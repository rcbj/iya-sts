// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/scim_filter_backtracking.js
//
// ---------------------------------------------------------------------------
// A SCIM CALLER CANNOT MAKE scimmy's FILTER TOKENISER BACKTRACK FOR SECONDS
// (#2916; 1.1.x #2915).
//
// Every text scimmy tokenises as a filter is a door: `filter`, `attributes`
// and `excludedAttributes` on a query string (every copy of a repeated
// one) or in a SearchRequest body,
// the resource id in the path, a PATCH path, the values of a PATCH
// `remove`, and the same inside a BulkRequest. `Scim.scimmyTextRefusal()`
// refuses a text holding more than `SCIM_FILTER_ESCAPES_MAX` escape
// characters before scimmy sees it (STS-SCIM-0092, invalidFilter).
//
// Each case is timed over HTTP against the real handlers, and must be a 400
// well inside BOUND_MS. The ordinary filters beside them still answer.
//
// A CHILD PROCESS, as tests/scim_conformance_fixes.js runs one: the protocol
// stack and a listener are loaded once, fresh, and nothing leaks into the
// runner.
// ---------------------------------------------------------------------------

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({ name: 'scim_filter_backtracking',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// The child's whole program, serialised with toString() and run by `node -e`
// — so it may use nothing from this file's scope, and (root CLAUDE.md, Code
// style) it is exempt from the Entering/Leaving rule and carries its errors
// on the result it writes.
function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.SB_ROOT;
  const OUT = process.env.SB_OUT;
  const http = require('http');
  const findings = [];
  // A refused request answered slower than this failed.
  const BOUND_MS = 1000;
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function request(port, method, urlPath, opts) {
    const o = opts || {};
    return new Promise(function (resolve) {
      const body = o.json !== undefined ? JSON.stringify(o.json) : '';
      const headers = Object.assign({}, o.headers || {});
      if (o.json !== undefined) {
        headers['content-type'] = 'application/scim+json';
        headers['content-length'] = Buffer.byteLength(body);
      }
      const started = Date.now();
      const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
                                 method: method, headers: headers },
                               function (res) {
        let text = '';
        res.on('data', function (c) {
          text += c;
        });
        res.on('end', function () {
          let parsed = null;
          try {
            parsed = JSON.parse(text);
          } catch (e) {
            parsed = { parseError: e.message };
          }
          resolve({ status: res.statusCode, text: text, json: parsed,
                    ms: Date.now() - started });
        });
      });
      req.end(body);
    });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const audit = require(ROOT + '/common/audit');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const USER = 'urn:ietf:params:scim:schemas:core:2.0:User';
    const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
    const SEARCH = 'urn:ietf:params:scim:api:messages:2.0:SearchRequest';
    const BULK = 'urn:ietf:params:scim:api:messages:2.0:BulkRequest';
    const CRAFTED = '\\a'.repeat(28);
    const codeSince = function (since) {
      const row = audit.list().filter(function (event) {
        return Number(event.at || 0) >= since &&
               event.errorCode === 'STS-SCIM-0092';
      })[0];
      return row ? row.errorCode : '';
    };

    await realms.run(realms.DEFAULT_REALM, async function () {
      ldap.createUser('sb-client', { invent: false });
      const auth = { authorization: 'Basic ' +
        Buffer.from('sb-client:whatever').toString('base64') };
      const scim = function (method, p, json) {
        return request(port, method, '/scim/v2' + p,
                       { json: json, headers: auth });
      };
      config.setOverride('scim.inventOnCreate', 'false');
      let r = await scim('POST', '/Users', { schemas: [USER],
                                             userName: 'sb-person' });
      const id = r.json && r.json.id;
      note(r.status === HttpStatus.CREATED && !!id,
           'a person to PATCH is created',
           r.status + ' ' + r.text.slice(0, 160));

      const refused = async function (label, method, p, json) {
        const since = Date.now() - 1;
        const res = await scim(method, p, json);
        const scimType = res.json && res.json.scimType;
        note(res.ms < BOUND_MS,
             label + ': answered in under ' + BOUND_MS + ' ms',
             res.ms + ' ms, ' + res.status + ' ' + res.text.slice(0, 160));
        note(res.status === HttpStatus.BAD_REQUEST &&
             scimType === 'invalidFilter' &&
             codeSince(since) === 'STS-SCIM-0092',
             label + ': refused 400 invalidFilter, STS-SCIM-0092',
             res.status + ' ' + scimType + ' ' + codeSince(since) + ' ' +
             res.text.slice(0, 160));
        return res;
      };
      const q = encodeURIComponent;

      // F. EVERY TEXT scimmy TOKENISES AS A FILTER
      await refused('F1. ?filter= with too many escapes',
                    'GET', '/Users?filter=' +
                    q('userName eq "' + CRAFTED));
      await refused('F2. ?attributes= with too many escapes',
                    'GET', '/Groups?attributes=' + q('"' + CRAFTED));
      await refused('F3. ?excludedAttributes= with too many escapes',
                    'GET', '/Users?excludedAttributes=' + q('"' + CRAFTED));
      await refused('F4. a /Users/.search body filter',
                    'POST', '/Users/.search',
                    { schemas: [SEARCH],
                      filter: 'userName eq "' + CRAFTED });
      await refused('F5. a root /.search body filter',
                    'POST', '/.search',
                    { schemas: [SEARCH],
                      filter: 'userName eq "' + CRAFTED });
      await refused('F6. a resource id',
                    'GET', '/Users/' +
                    q('x" and (a eq "' + CRAFTED + ') or b eq "x'));
      await refused('F7. a PATCH path\'s value filter',
                    'PATCH', '/Users/' + q(String(id)),
                    { schemas: [PATCH], Operations: [{
                      op: 'remove',
                      path: 'emails[value eq "' + CRAFTED + ']' }] });
      await refused('F8. the values of a PATCH remove',
                    'PATCH', '/Users/' + q(String(id)),
                    { schemas: [PATCH], Operations: [{
                      op: 'remove', path: 'emails',
                      value: [{ value: 'x" and (a eq "' + CRAFTED +
                                       ') or b eq "x' }] }] });
      await refused('F9. a PATCH inside a BulkRequest',
                    'POST', '/Bulk',
                    { schemas: [BULK], Operations: [{
                      method: 'PATCH', path: '/Users/' + id,
                      data: { schemas: [PATCH], Operations: [{
                        op: 'remove',
                        path: 'emails[value eq "' + CRAFTED + ']' }] } }] });

      // R. A REPEATED PARAMETER: every copy is asked, in either order
      const ordinary = { filter: 'userName eq "sb-person"',
                         attributes: 'userName',
                         excludedAttributes: 'userName' };
      const crafted = { filter: 'userName eq "' + CRAFTED,
                        attributes: '"' + CRAFTED,
                        excludedAttributes: '"' + CRAFTED };
      const names = ['filter', 'attributes', 'excludedAttributes'];
      for (let k = 0; k < names.length; k++) {
        const name = names[k];
        await refused('R' + (2 * k + 1) + '. a repeated ?' + name +
                      '=, the ordinary copy first', 'GET',
                      '/Users?' + name + '=' + q(ordinary[name]) + '&' +
                      name + '=' + q(crafted[name]));
        await refused('R' + (2 * k + 2) + '. a repeated ?' + name +
                      '=, the ordinary copy second', 'GET',
                      '/Users?' + name + '=' + q(crafted[name]) + '&' +
                      name + '=' + q(ordinary[name]));
      }

      // G. ORDINARY FILTERS STILL ANSWER
      r = await scim('GET', '/Users?filter=' + q('userName eq "sb-person"'));
      note(r.status === HttpStatus.OK && r.json.totalResults === 1 &&
           r.ms < BOUND_MS,
           'G1. an ordinary filter still finds the person',
           r.ms + ' ms, ' + r.status + ' ' + r.text.slice(0, 160));
      r = await scim('GET', '/Users?filter=' +
                     q('userName eq "a\\\\b\\\\c"'));
      note(r.status === HttpStatus.OK && r.json.totalResults === 0,
           'G2. a filter with a few backslashes is still evaluated',
           r.status + ' ' + r.text.slice(0, 160));
      r = await scim('POST', '/Users/.search',
                     { schemas: [SEARCH], filter: 'userName eq "sb-person"',
                       attributes: ['userName'] });
      note(r.status === HttpStatus.OK && r.json.totalResults === 1,
           'G3. an ordinary .search still answers',
           r.status + ' ' + r.text.slice(0, 160));

      // H. GROUPED CONDITIONS, AND A BULK WAITING FOR ITSELF (2026-12-22)
      const grouped = 'userName eq "sb-person" and userName eq "nobody" ' +
        'and (userName pr or userName eq "sb-client")';
      r = await scim('GET', '/Users?filter=' + q(grouped));
      note(r.status === HttpStatus.OK && r.json.totalResults === 0,
           'H1. A and B and (C or D) returns nobody who fails B',
           r.status + ' ' + r.text.slice(0, 160));
      r = await scim('POST', '/Users/.search',
                     { schemas: [SEARCH], filter: grouped });
      note(r.status === HttpStatus.OK && r.json.totalResults === 0,
           'H2. nor does a .search', r.status + ' ' + r.text.slice(0, 160));
      const coded = async function (label, code, method, p, json) {
        const since = Date.now() - 1;
        const res = await scim(method, p, json);
        const row = audit.list().filter(function (event) {
          return Number(event.at || 0) >= since && event.errorCode === code;
        })[0];
        note(res.status === HttpStatus.BAD_REQUEST && !!row, label,
             res.status + ' ' + res.text.slice(0, 160));
      };
      await coded('H3. a filter that cannot be evaluated is refused',
                  'STS-SCIM-0094', 'GET', '/Users?filter=' +
                  q('not (emails[type eq "work"])'));
      await coded('H4. and a grouped value filter in a PATCH path',
                  'STS-SCIM-0094', 'PATCH', '/Users/' + q(String(id)),
                  { schemas: [PATCH], Operations: [{ op: 'remove',
                    path: 'emails[type eq "work" and primary eq true and ' +
                          '(value pr or display pr)]' }] });
      await coded('H5. a Bulk operation naming its own bulkId is refused, ' +
                  'where it never answered', 'STS-SCIM-0095', 'POST', '/Bulk',
                  { schemas: [BULK], Operations: [{ method: 'POST',
                    path: '/Groups', bulkId: 'g1', data: {
                      schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'],
                      displayName: 'sb-self',
                      members: [{ value: 'bulkId:g1' }] } }] });
    });
    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify({ findings: findings }));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify({ findings: findings }));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'scim-filter-backtracking-' +
                        process.pid + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|SCIM_|OAUTH2_|LDAP_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(path.join(__dirname, '..', 'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', SB_ROOT: ROOT, SB_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
    });
  let report = null;
  try {
    report = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    report = null;
  }
  if (t.check(!!report, 'the child process reported',
              'exit ' + result.status + ' ' +
              String(result.stderr || '').slice(-800))) {
    report.findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'scim_filter_backtracking',
  describe: 'a SCIM caller cannot make scimmy\'s filter tokeniser ' +
            'backtrack for seconds: filter, attributes, ' +
            'excludedAttributes, .search, the resource id, PATCH paths and ' +
            'remove values, and Bulk are refused STS-SCIM-0092 in ' +
            'milliseconds; ordinary filters still answer',
  run: run
};
