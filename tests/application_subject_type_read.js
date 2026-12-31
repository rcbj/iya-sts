// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: application_subject_type_read.js
//
// ===========================================================================
// HOW A STORED `oauthSubjectType` IS READ, AND WHAT FOLLOWS FROM A VALUE THAT
// IS NO SUBJECT TYPE.
//
//   R. the one reading (`applications.subjectTypeReading()`), by class:
//      nothing or white space is public, `public` in any case is public, the
//      other two as they are spelt, and anything else is not known — which is
//      never pairwise;
//   K. a client whose value is known is told the `sub` its type says;
//   U. a client whose value is NOT known is served as public everywhere, and
//      never as pairwise: authorization, the grants, UserInfo, GNAP, and
//      what ends access;
//   C. corrected, it keeps the `sub` it had;
//   M. several values on one entry are judged by what they mean: those that
//      all mean public are public and not warned of; of those that differ the
//      first is served, all of them are kept by a write of something else, and
//      the warning names them;
//   O. a value under an attribute option is judged with the others for
//      the warning, and changes nothing that is served;
//   W. the warning (STS-REG-0396) names the application once per value and
//      realm, again when a corrected value comes back, and is bounded.
//
// IN PROCESS, in a child with the whole stack on a loopback port: the values
// are written straight to the entry.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'application_subject_type_read',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.STR_ROOT;
  const OUT = process.env.STR_OUT;
  const http = require('http');
  const urls = require(ROOT_DIR + '/tests/protocol/url_match.js');
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const findings = [];
  const jar = {};
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  // Every line the service logs, for W.
  const lines = [];
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = function (chunk) {
    lines.push(String(chunk));
    return write.apply(null, arguments);
  };
  function warned(text) {
    return lines.join('').split('\n').filter(function (line) {
      return line.indexOf('STS-REG-0396') >= 0 && line.indexOf(text) >= 0;
    });
  }
  let port = 0;
  function request(method, urlPath, opts) {
    const o = opts || {};
    const body = o.form ? new URLSearchParams(o.form).toString() : '';
    return new Promise(function (resolve) {
      const headers = Object.assign({}, o.headers || {});
      const live = Object.keys(jar).filter(function (k) { return jar[k]; });
      if (live.length && o.cookies !== false) {
        headers.cookie = live.map(function (k) {
          return k + '=' + jar[k];
        }).join('; ');
      }
      if (method !== 'GET') {
        headers['content-type'] = 'application/x-www-form-urlencoded';
        headers['content-length'] = Buffer.byteLength(body);
      }
      const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
                                 method: method, headers: headers },
                               function (res) {
        let text = '';
        (res.headers['set-cookie'] || []).forEach(function (line) {
          const pair = line.split(';')[0];
          const eq = pair.indexOf('=');
          jar[pair.slice(0, eq)] = /Max-Age=0/.test(line) ? ''
            : pair.slice(eq + 1);
        });
        res.on('data', function (c) { text += c; });
        res.on('end', function () {
          let parsed = null;
          try {
            parsed = JSON.parse(text);
          } catch {
            // Not JSON: `text` is what is read.
            parsed = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, text: text,
                    json: parsed || {} });
        });
      });
      req.end(method === 'GET' ? undefined : body);
    });
  }
  function claimsOf(token) {
    return token ? JSON.parse(Buffer.from(String(token).split('.')[1],
                                          'base64url').toString('utf8')) : {};
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const screen = require(ROOT_DIR + '/tests/tools/authn_screen');
    const applications = require(ROOT_DIR + '/common/applications');
    const config = require(ROOT_DIR + '/common/config');
    const realms = require(ROOT_DIR + '/common/realms');
    const helpers = require(ROOT_DIR + '/common/helpers');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    port = server.address().port;
    config.setOverride('oauth2.deviceAuthorization', true);
    config.setOverride('oauth2.consentRequired', false);

    const ALICE = 'str-alice';
    ldap.createUser(ALICE, { invent: false, attributes: {
      givenName: 'Alice', sn: 'Read', mail: 'alice@str.test' } });
    const publicSub = String(helpers.subjectForName(ALICE) || '');
    const SECRET = 'str-secret-0123456789abcdef0123456789';
    const redirectOf = function (id) {
      return 'https://' + id + '.example/cb';
    };
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
    const makeRp = function (id, extra) {
      const made = applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'],
        fields: Object.assign({ oauthClientId: id, oauthClientSecret: SECRET,
          oauthRedirectUri: [redirectOf(id)],
          oauthTokenEndpointAuthMethod: 'client_secret_basic',
          oauthGlobalConsent: ['openid', 'offline_access'] }, extra || {}) });
      note(made.ok !== false && applications.get(id), 'fixture: ' + id,
           JSON.stringify(made).slice(0, 300));
    };
    // A value written straight to the entry, and one under an option.
    const plant = function (id, value, optioned) {
      const directory = applications.directoryInstalled();
      const attributes = Object.assign({},
        directory.readApplication(id).attributes);
      Object.keys(attributes).forEach(function (key) {
        if (key.split(';')[0].toLowerCase() === 'oauthsubjecttype') {
          delete attributes[key];
        }
      });
      if (value !== null) {
        attributes.oauthSubjectType = [].concat(value);
      }
      if (optioned !== undefined) {
        attributes['oauthSubjectType;binary'] = [].concat(optioned);
      }
      directory.writeApplication(id, attributes);
    };
    const basic = function (id) {
      return { authorization: 'Basic ' + Buffer.from(id + ':' + SECRET)
        .toString('base64') };
    };
    const post = function (id, urlPath, form) {
      return request('POST', urlPath, { cookies: false, headers: basic(id),
                                        form: form });
    };
    const token = function (id, form) {
      return post(id, '/oauth2/token', form);
    };
    const authorize = async function (id, over) {
      const at = '/oauth2/authorize?' + new URLSearchParams(Object.assign({
        client_id: id, response_type: 'code', redirect_uri: redirectOf(id),
        scope: 'openid offline_access', state: 'st', nonce: 'n-1' },
        over || {})).toString();
      let r = await request('GET', at);
      const to = String(r.headers.location || '');
      if (/\/authn\/login/.test(to)) {
        const posted = await screen.submit({ port: port, jar: jar,
          at: to.replace(/^https?:\/\/[^/]+/, ''),
          fields: { action: 'login', username: ALICE,
                    password: 'anything' } });
        r = await request('GET', String(posted.headers.location || '')
          .replace(/^https?:\/\/[^/]+/, ''));
      }
      const loc = String(r.headers.location || '');
      const cut = loc.search(/[?#]/);
      return { status: r.status, location: loc,
               params: urls.isAt(loc, redirectOf(id)) && cut > 0
                 ? new URLSearchParams(loc.slice(cut + 1))
                 : new URLSearchParams('') };
    };
    const redeem = function (id, code) {
      return token(id, { grant_type: 'authorization_code', code: code,
                         redirect_uri: redirectOf(id) });
    };
    const tail = function (r) {
      return r.status + ' ' + String(r.text || r.location).slice(0, 260);
    };
    const settle = function () {
      return new Promise(function (r) { setTimeout(r, 40); });
    };

    // --- R. the reading --------------------------------------------------
    const CLASSES = [
      [undefined, 'public', true], [null, 'public', true],
      ['', 'public', true], [' \t ', 'public', true],
      ['public', 'public', true], [' public ', 'public', true],
      ['Public', 'public', true], ['PUBLIC', 'public', true],
      ['pairwise', 'pairwise', true], [' pairwise ', 'pairwise', true],
      ['ephemeral', 'ephemeral', true],
      ['pairwize', 'pairwize', false], ['Pairwise', 'Pairwise', false],
      ['EPHEMERAL', 'EPHEMERAL', false],
      ['public pairwise', 'public pairwise', false],
      ['constructor', 'constructor', false],
      // Several values: the first is what the client was told.
      [[], 'public', true], [['pairwise', ' pairwise'], 'pairwise', true],
      [['pairwise', 'public'], 'pairwise', false],
      [['public', 'pairwise'], 'public', false],
      // Judged by what they mean.
      [['public', 'Public'], 'public', true], [['', 'public'], 'public', true],
      [['PUBLIC', ' ', 'public'], 'public', true], [['', ' '], 'public', true],
      [['pairwise', ' '], 'pairwise', false],
      [['Public', '', 'pairwise'], 'public', false],
      [['pairwise', 'Pairwise'], 'pairwise', false]
    ];
    const misread = CLASSES.filter(function (one) {
      const got = applications.subjectTypeReading(one[0]);
      return got.type !== one[1] || got.known !== one[2];
    });
    note(misread.length === 0, 'R1. every class of stored value is read as ' +
         'it should be', JSON.stringify(misread));

    // --- K. known values are served -----------------------------------------
    const RP = 'str-rp';
    makeRp(RP, { oauthBackchannelLogoutUri: 'https://' + RP +
                 '.example/bc' });
    const stock = applications.clientConfigOf('str-nobody');
    note(stock.subject_type === 'public' && stock.subject_type_known === true,
         'K0. a client nobody registered is public', stock.subject_type);
    for (const value of [null, '', '  ', 'public', 'Public', ' PUBLIC ',
                         'pairwise', ' pairwise ', 'ephemeral']) {
      plant(RP, value);
      const at = await authorize(RP);
      const got = await redeem(RP, at.params.get('code'));
      const sub = String(claimsOf(got.json.id_token).sub || '');
      const info = await request('GET', '/oauth2/userinfo', { cookies: false,
        headers: { authorization: 'Bearer ' + got.json.access_token } });
      const type = applications.subjectTypeReading(value).type;
      note(got.status === HttpStatus.OK && sub && info.json.sub === sub &&
           (type === 'public') === (sub === publicSub),
           'K1. ' + JSON.stringify(value) + ' is served as ' + type,
           tail(at) + ' | ' + tail(got) + ' | ' + tail(info));
    }

    // --- U. a value that is not known -------------------------------------
    const BAD = 'pairwize';
    plant(RP, BAD);
    const served = function (label, r, sub) {
      note(r.status === HttpStatus.OK && r.json.access_token &&
           (!sub || claimsOf(r.json.id_token).sub === publicSub) &&
           r.text.indexOf(BAD) < 0, 'U. ' + label + ' is served, with the ' +
           'public sub', tail(r));
      return r.json;
    };
    const implicit = await authorize(RP, { response_type: 'id_token' });
    note(claimsOf(implicit.params.get('id_token')).sub === publicSub,
         'U. an implicit response carries the public sub', tail(implicit));
    const pushed = await post(RP, '/oauth2/par', { client_id: RP,
      response_type: 'code', scope: 'openid', redirect_uri: redirectOf(RP) });
    note(pushed.status === HttpStatus.CREATED, 'U. a pushed authorization ' +
         'request is taken', tail(pushed));
    const held = served('a code', await redeem(RP,
      (await authorize(RP)).params.get('code')), true);
    const next = served('a refresh', await token(RP, {
      grant_type: 'refresh_token', refresh_token: held.refresh_token }), true);
    served('client_credentials', await token(RP, {
      grant_type: 'client_credentials' }));
    served('the password grant', await token(RP, { grant_type: 'password',
      username: ALICE, password: 'anything', scope: 'openid' }), true);
    served('a token exchange', await token(RP, { grant_type: EXCHANGE,
      subject_token: held.access_token, subject_token_type:
        'urn:ietf:params:oauth:token-type:access_token' }));
    const device = await post(RP, '/oauth2/device_authorization',
                              { scope: 'openid' });
    const waiting = await token(RP, { grant_type: DEVICE,
      device_code: device.json.device_code });
    note(device.status === HttpStatus.OK &&
         waiting.json.error === 'authorization_pending',
         'U. a device is given its code', tail(device) + tail(waiting));
    const info = await request('GET', '/oauth2/userinfo', { cookies: false,
      headers: { authorization: 'Bearer ' + next.access_token } });
    note(info.status === HttpStatus.OK && info.json.sub === publicSub,
         'U. UserInfo names the public sub', tail(info));
    const subject = require(ROOT_DIR + '/gnap/gnap_subject');
    note(JSON.stringify(subject.subIdsFor(ALICE, ['iss_sub'], {
      issuer: 'https://sts.test', client: RP })).indexOf(publicSub) >= 0,
         'U. GNAP releases the public sub');

    // --- E. what ends access ------------------------------------------------
    const introspect = async function (value) {
      return (await post(RP, '/oauth2/introspect', { token: value })).json;
    };
    const active = await introspect(next.access_token);
    const revoked = await post(RP, '/oauth2/revoke',
                               { token: next.refresh_token });
    note(active.active === true && revoked.status === HttpStatus.OK &&
         (await introspect(next.refresh_token)).active === false,
         'E1. introspection answers, and a refresh token is revoked',
         tail(revoked));

    config.setOverride('ssf.enabled', 'true');
    config.setOverride('ssf.applicationStreamScope', 'all');
    const ssf = require(ROOT_DIR + '/ssf/ssf');
    const streams = require(ROOT_DIR + '/ssf/ssf_streams');
    const events = require(ROOT_DIR + '/ssf/ssf_events');
    const stream = streams.createStream({ delivery: {
      method: streams.DELIVERY_POLL }, events_requested: [
      events.RISC_PREFIX + 'account-disabled'] },
      { issuer: 'https://sts.test', principal: RP }).stream;
    const sent = await ssf.transmit(stream, { uri: events.RISC_PREFIX +
      'account-disabled', payload: {}, subject: { format: 'iss_sub',
        iss: 'https://sts.test', sub: publicSub } });
    note(sent.ok && JSON.stringify((sent.claims || {}).sub_id || {})
      .indexOf(publicSub) >= 0, 'E4. a Shared Signals event is sent, under ' +
         'the sub the client was told', JSON.stringify(sent).slice(0, 300));

    const commands = require(ROOT_DIR + '/oauth-oidc/provider_commands');
    note(commands.subjectFor(RP, ALICE) === publicSub,
         'E5. a command names the public sub');

    // --- C. corrected ------------------------------------------------------
    const fixed = applications.updateApplication(RP, {
      attribute: 'oauthSubjectType', mode: 'set', value: 'public' });
    const anew = (await redeem(RP, (await authorize(RP)).params.get('code')))
      .json;
    note(fixed.ok !== false && claimsOf(anew.id_token).sub === publicSub,
         'C1. corrected to public, the client keeps the sub it had',
         JSON.stringify(fixed).slice(0, 200));

    // --- M. several values --------------------------------------------------
    const heldTypes = function () {
      const attributes = applications.directoryInstalled()
        .readApplication(RP).attributes;
      return JSON.stringify(attributes[Object.keys(attributes).filter(
        function (key) { return key.toLowerCase() === 'oauthsubjecttype'; })[0]
      ]);
    };
    for (const values of [['pairwise', 'public'], ['public', 'pairwise'],
                          ['pairwise', '']]) {
      plant(RP, values);
      const got = await redeem(RP, (await authorize(RP)).params.get('code'));
      const sub = String(claimsOf(got.json.id_token).sub || '');
      note(sub && (values[0] === 'public') === (sub === publicSub),
           'M1. ' + JSON.stringify(values) + ' is served as ' + values[0],
           tail(got));
      applications.updateApplication(RP, { attribute: 'appName', mode: 'set',
        value: 'Renamed ' + values.join('-') });
      note(heldTypes() === JSON.stringify(values), 'M2. a write of another ' +
           'attribute keeps them all', heldTypes());
    }
    note(warned(' and ').length === 3, 'M3. each is named once, with every ' +
         'value it holds', warned(' and ').join('').slice(-600));
    applications.updateApplication(RP, { attribute: 'oauthSubjectType',
                                         mode: 'set', value: 'pairwise' });
    note(heldTypes() === '["pairwise"]' &&
         applications.clientConfigOf(RP).subject_type_known === true,
         'M4. and one of them, set, is the correction', heldTypes());
    plant(RP, ['public', 'public']);
    note(applications.clientConfigOf(RP).subject_type_known === true,
         'M5. one value held twice is one value');
    // M6: values that all mean public.
    const namedBefore = warned('').length;
    for (const values of [['public', 'Public'], ['', 'public']]) {
      plant(RP, values);
      const got = await redeem(RP, (await authorize(RP)).params.get('code'));
      note(claimsOf(got.json.id_token).sub === publicSub &&
           applications.clientConfigOf(RP).subject_type_known === true &&
           warned('').length === namedBefore, 'M6. ' + JSON.stringify(values) +
           ' is public, and is not warned of', tail(got));
      applications.updateApplication(RP, { attribute: 'appName', mode: 'set',
        value: 'Public ' + values.length });
      const after = applications.clientConfigOf(RP);
      note(after.subject_type === 'public' && after.subject_type_known === true,
           'M6. and is after a write of another attribute', heldTypes());
    }

    // --- O. a value under an attribute option ------------------------------
    // [the attribute's own, under `;binary`, the type, known].
    const OPTIONED = [
      [null, 'public', 'public', true], [null, 'pairwise', 'public', false],
      [null, 'ephemeral', 'public', false], [null, BAD, 'public', false],
      ['public', 'Public', 'public', true],
      ['public', 'pairwise', 'public', false],
      ['pairwise', 'pairwise', 'pairwise', true],
      ['pairwise', 'public', 'pairwise', false],
      ['pairwise', ['pairwise', BAD], 'pairwise', false]
    ];
    for (const one of OPTIONED) {
      const label = 'O1. ' + JSON.stringify(one[0]) + ' with ' +
        JSON.stringify(one[1]) + ' under an option ';
      plant(RP, one[0]);
      applications.clientConfigOf(RP);
      const lineCount = warned(RP).length;
      const without = await redeem(RP, (await authorize(RP)).params
        .get('code'));
      plant(RP, one[0], one[1]);
      // Before the sign-in, whose sighting writes the entry.
      const read = applications.clientConfigOf(RP);
      const got = await redeem(RP, (await authorize(RP)).params.get('code'));
      const sub = String(claimsOf(got.json.id_token).sub || '');
      note(sub && sub === claimsOf(without.json.id_token).sub &&
           (sub === publicSub) === (one[2] === 'public') &&
           read.subject_type === one[2] && read.subject_type_known === one[3],
           label + 'is served as it is without it, as ' + one[2], tail(got));
      note(warned(RP).length - lineCount === (one[3] ? 0 : 1) && (one[3] ||
           warned(RP).pop().indexOf('attribute option') > 0),
           label + (one[3] ? 'is not warned of' : 'is named once'),
           warned(RP).pop());
    }
    plant(RP, 'public', 'pairwise');
    applications.updateApplication(RP, { attribute: 'appName', mode: 'set',
                                         value: 'Optioned' });
    note(applications.clientConfigOf(RP).subject_type_known === true &&
         applications.clientConfigOf(RP).subject_type === 'public',
         'O2. a write of the application drops it, and leaves the value of ' +
         'the attribute', heldTypes());

    // --- E6. a sign-out, its client's value not known -----------------------
    plant(RP, BAD);
    const backchannel = require(ROOT_DIR + '/oauth-oidc/backchannel_logout');
    const queued = function () {
      return backchannel.list().filter(function (row) {
        return JSON.stringify(row).indexOf(RP) >= 0;
      });
    };
    const already = queued().length;
    const authn = require(ROOT_DIR + '/authn/authn');
    const live = authn.listSessions ? authn.listSessions().length : 0;
    const out = await request('GET', '/oauth2/logout?' + new URLSearchParams({
      id_token_hint: anew.id_token, client_id: RP }).toString());
    await settle();
    const rows = queued();
    note(out.status < HttpStatus.BAD_REQUEST && rows.length > already &&
         JSON.stringify(rows).indexOf(publicSub) >= 0,
         'E6. a sign-out queues its Logout Token, naming the sub the client ' +
         'was told', tail(out) + ' | ' + live + ' | ' +
         JSON.stringify(rows[0] || null));

    // --- W. the warning -----------------------------------------------------
    plant(RP, null);
    applications.clientConfigOf(RP);
    const started = warned(BAD).length;
    const namedAs = function (value) {
      plant(RP, value);
      for (let i = 0; i < 3; i++) {
        applications.clientConfigOf(RP);
      }
      return warned(BAD).length - started;
    };
    note(namedAs(BAD) === 1 && warned(BAD).pop().indexOf(RP) >= 0,
         'W1. one line names the application and the value, however often it ' +
         'is read', String(warned(BAD).pop()));
    note(namedAs('Nearly') === 1 && namedAs(BAD) === 1, 'W1. and none after ' +
         'another wrong value');
    note(namedAs('public') === 1 && namedAs(BAD) === 2, 'W1. corrected and ' +
         'broken again with the same value, it is named again',
         warned(BAD).length - started);
    plant(RP, 'Pairwise');
    applications.clientConfigOf(RP);
    applications.clientConfigOf(RP);
    note(warned('\\"Pairwise\\"').length === 1, 'W2. another value is named ' +
         'once too', warned('Pairwise').length);
    const made = realms.create({ id: 'str-realm', name: 'str-realm',
                                 description: 'Created by ' + __filename });
    realms.run(made.realm, function () {
      makeRp(RP);
      plant(RP, BAD);
      applications.clientConfigOf(RP);
      applications.clientConfigOf(RP);
    });
    note(warned(BAD).length === started + 3 &&
         warned('str-realm').length === 1,
         'W3. the same application of another realm is its own, and its ' +
         'realm is said', warned(BAD).join('').slice(-300));
    realms.remove('str-realm');
    const most = 1000;
    plant(RP, null);
    applications.clientConfigOf(RP);
    const wrong = function (value) {
      plant(RP, value);
      applications.clientConfigOf(RP);
    };
    const saidBefore = warned('').length;
    for (let i = 0; i < most + 5; i++) {
      wrong('x' + i);
    }
    const all = warned('').length;
    // The application of the removed realm is one of the bound's.
    note(all === saidBefore + most && warned('no more are named').length === 1,
         'W4. past the bound one last line says so, and none follows',
         all - saidBefore);
    wrong('public');
    wrong('x0');
    note(warned('').length === all + 1, 'W4. a correction makes room',
         warned('').length - all);

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'str-' + process.pid + '-' + Date.now() +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'warn', STS_LOG_LEVEL: 'warn',
                                  STR_ROOT: ROOT, STR_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT,
      maxBuffer: 64 * 1024 * 1024
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'application_subject_type_read',
  describe: 'a stored oauthSubjectType has one reading: a value that is no ' +
            'subject type is served as public, and one line names it ' +
            '(STS-REG-0396)',
  run: run
};
