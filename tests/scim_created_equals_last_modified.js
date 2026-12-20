// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/scim_created_equals_last_modified.js
//
// ---------------------------------------------------------------------------
// A NEW RESOURCE'S meta.lastModified IS ITS meta.created (#3093).
//
// RFC 7643 section 3.1: "If this resource has never been modified since its
// initial creation, the value MUST be the same as the value of `created`."
// Over SCIM those are the entry's createTimestamp and modifyTimestamp, whole
// seconds, and a create read the clock more than once: a writer took
// `created` before putEntry() and the modifyTimestamp after it, and a SCIM
// create is createUser(), then writePerson() merging the resource over it,
// then the credential claim fill — each stamping its own reading. So
// scim2/test-suite's created_equals_lastModified failed only when two of
// those readings fell either side of a second boundary.
//
// THE CLOCK HERE MOVES A WHOLE SECOND AT EVERY READING while a check runs,
// so every second reading of it is a different second: the defect shows on
// every run rather than one in many, and a fix that merely made the readings
// closer together would still fail. The checks:
//
//   C1. POST /Users, nothing invented: created === lastModified, in the 201
//       and on a GET;
//   C2. the same with scim.inventOnCreate on (createUser()'s fill and the
//       claim fill after the merge);
//   C3. POST /Groups;
//   C4. five creates at once, each equal;
//   C5. a PUT that changes the User moves lastModified past created — the
//       creation's instant does not hide a modification;
//   C6. createUser() alone (the console's and /admin-api's door) keeps one
//       instant;
//   C7. writePerson() told `completesCreate` about an entry that HAS been
//       modified stamps the clock: the exception is only for an entry that
//       still says it was never modified.
//
// A CHILD PROCESS, as tests/scim_conformance_fixes.js runs one: the protocol
// stack and a listener are loaded once, fresh, and the replaced Date leaks
// into nothing else.
// ---------------------------------------------------------------------------

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'scim_created_equals_last_modified',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

// The child's whole program, serialised with toString() and run by `node -e`
// — so it may use nothing from this file's scope, and (root CLAUDE.md, Code
// style) it is exempt from the Entering/Leaving rule and carries its errors
// on the result it writes.
function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.SC_ROOT;
  const OUT = process.env.SC_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  // THE TICKING CLOCK: while `ticking`, every reading of the time with no
  // argument is a second later than the one before. The offset is kept
  // when it stops, so the clock never goes backwards.
  const RealDate = Date;
  let ticking = false;
  let offset = 0;
  const reading = function () {
    if (ticking) {
      offset += 1000;
    }
    return RealDate.now() + offset;
  };
  class TickingDate extends RealDate {
    constructor(...args) {
      if (args.length === 0) {
        super(reading());
      } else {
        super(...args);
      }
    }
    static now() {
      return reading();
    }
  }
  global.Date = TickingDate;
  const ticked = async function (fn) {
    ticking = true;
    try {
      return await fn();
    } finally {
      ticking = false;
    }
  };

  function request(port, method, urlPath, opts) {
    const o = opts || {};
    return new Promise(function (resolve) {
      const body = o.json !== undefined ? JSON.stringify(o.json) : '';
      const headers = Object.assign({}, o.headers || {});
      if (o.json !== undefined) {
        headers['content-type'] = 'application/scim+json';
        headers['content-length'] = Buffer.byteLength(body);
      }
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
          resolve({ status: res.statusCode, text: text, json: parsed });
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
    const ldap = require(ROOT + '/ldap/ldap_server');
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const USER = 'urn:ietf:params:scim:schemas:core:2.0:User';
    const GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group';
    const meta = function (r) {
      const m = (r.json && r.json.meta) || {};
      return { created: m.created, lastModified: m.lastModified };
    };
    const same = function (r) {
      const m = meta(r);
      return !!m.created && m.created === m.lastModified;
    };
    const shown = function (r) {
      const m = meta(r);
      return r.status + ' created=' + m.created + ' lastModified=' +
             m.lastModified +
             (r.status >= HttpStatus.MULTIPLE_CHOICES
               ? ' ' + r.text.slice(0, 200) : '');
    };
    const stamps = function (dn) {
      const entry = ldap.readPerson(dn);
      const a = (entry && entry.attributes) || {};
      const pick = function (name) {
        const key = Object.keys(a).filter(function (k) {
          return k.toLowerCase() === name;
        })[0];
        return key ? [].concat(a[key])[0] : undefined;
      };
      return { created: pick('createtimestamp'),
               modified: pick('modifytimestamp') };
    };

    await realms.run(realms.DEFAULT_REALM, async function () {
      ldap.createUser('ce-client', { invent: false });
      require(ROOT + '/admin-ui/admin_rbac').grant('ce-client', 'write',
        { via: 'test', actor: 'test' });
      const auth = { authorization: 'Basic ' +
        Buffer.from('ce-client:whatever').toString('base64') };
      const scim = function (method, p, json) {
        return request(port, method, '/scim/v2' + p,
                       { json: json, headers: auth });
      };

      // C1. NOTHING INVENTED
      config.setOverride('scim.inventOnCreate', 'false');
      let r = await ticked(function () {
        return scim('POST', '/Users', { schemas: [USER],
          userName: 'ce-plain', name: { givenName: 'Ce', familyName: 'Plain' },
          emails: [{ value: 'ce-plain@example.invalid', type: 'work' }] });
      });
      note(r.status === HttpStatus.CREATED && same(r),
           'C1. a new User\'s lastModified is its created', shown(r));
      const plainId = r.json && r.json.id;
      r = await scim('GET', '/Users/' + plainId);
      note(r.status === HttpStatus.OK && same(r),
           'C1b. and still is on a GET', shown(r));

      // C2. INVENTED ON CREATE: createUser()'s fill, the merge, the claim
      // fill — three writes, one instant.
      config.setOverride('scim.inventOnCreate', 'true');
      r = await ticked(function () {
        return scim('POST', '/Users', { schemas: [USER],
                                        userName: 'ce-invented' });
      });
      note(r.status === HttpStatus.CREATED && same(r),
           'C2. with scim.inventOnCreate on, the same', shown(r));
      config.setOverride('scim.inventOnCreate', 'false');

      // C3. A GROUP
      r = await ticked(function () {
        return scim('POST', '/Groups', { schemas: [GROUP],
                                         displayName: 'ce-group' });
      });
      note(r.status === HttpStatus.CREATED && same(r),
           'C3. a new Group\'s lastModified is its created', shown(r));
      if (r.json && r.json.id) {
        r = await scim('GET', '/Groups/' + r.json.id);
        note(r.status === HttpStatus.OK && same(r),
             'C3b. and still is on a GET', shown(r));
      }

      // C4. FIVE AT ONCE
      const many = await ticked(function () {
        return Promise.all([0, 1, 2, 3, 4].map(function (i) {
          // Values the merge writes: a create carrying none rewrites
          // nothing, and writePerson() kept the stamp for that already.
          return scim('POST', '/Users', { schemas: [USER],
            userName: 'ce-many-' + i,
            name: { givenName: 'Ce', familyName: 'Many ' + i },
            emails: [{ value: 'ce-many-' + i + '@example.invalid',
                       type: 'work' }] });
        }));
      });
      const wrong = many.filter(function (one) {
        return !(one.status === HttpStatus.CREATED && same(one));
      });
      note(wrong.length === 0,
           'C4. five creates at once, each with lastModified equal to ' +
           'created', wrong.map(shown).join('; '));

      // C5. A MODIFICATION STILL MOVES IT
      r = await ticked(function () {
        return scim('PUT', '/Users/' + plainId, { schemas: [USER],
          userName: 'ce-plain', displayName: 'Ce Plain, changed',
          name: { givenName: 'Ce', familyName: 'Plain' },
          emails: [{ value: 'ce-plain@example.invalid', type: 'work' }] });
      });
      const after = meta(r);
      note(r.status === HttpStatus.OK && !!after.created &&
           !!after.lastModified &&
           after.lastModified > after.created,
           'C5. a PUT that changes the User moves lastModified past ' +
           'created', shown(r));

      // C6. createUser() ALONE
      const made = await ticked(function () {
        return ldap.createUser('ce-direct', { invent: true });
      });
      const direct = made && made.ok ? stamps(made.dn) : {};
      note(made && made.ok && !!direct.created &&
           direct.created === direct.modified,
           'C6. createUser() keeps one instant for both stamps',
           JSON.stringify(direct));

      // C7. THE EXCEPTION ASKS THE ENTRY
      const other = ldap.createUser('ce-guard', { invent: false });
      const guardDn = other && other.dn;
      const entry = guardDn ? ldap.readPerson(guardDn) : null;
      const attrs = Object.assign({}, (entry && entry.attributes) || {});
      await ticked(function () {
        return ldap.writePerson(guardDn,
          Object.assign({}, attrs, { title: ['first change'] }));
      });
      const modifiedOnce = stamps(guardDn);
      await ticked(function () {
        return ldap.writePerson(guardDn,
          Object.assign({}, attrs, { title: ['second change'] }),
          { completesCreate: true });
      });
      const modifiedTwice = stamps(guardDn);
      note(!!modifiedOnce.modified &&
           modifiedOnce.modified !== modifiedOnce.created &&
           modifiedTwice.modified > modifiedOnce.modified,
           'C7. completesCreate on an entry already modified stamps the ' +
           'clock, not the creation', JSON.stringify({ once: modifiedOnce,
                                                       twice: modifiedTwice }));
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
  const out = path.join(os.tmpdir(), 'scim-created-equals-last-modified-' +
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
                         { LOG_LEVEL: 'fatal', SC_ROOT: ROOT, SC_OUT: out }),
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
  name: 'scim_created_equals_last_modified',
  describe: 'a new SCIM User\'s and Group\'s meta.lastModified is its ' +
            'meta.created under a clock that moves a second at every ' +
            'reading (#3093, RFC 7643 section 3.1), and a modification ' +
            'still moves it',
  run: run
};
