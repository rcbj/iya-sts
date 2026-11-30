// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/derived_response_modes.js
//
// ===========================================================================
// A NEW CLIENT'S RESPONSE MODES ARE DERIVED FROM ITS RESPONSE TYPES (ASVS
// 5.0.0 10.4.12, rcbj's decision; `common/applications.js`'s
// responseModesFor()).
//
// The whole stack in a child process:
//
//   A. The derivation for each kind of response type set, and none.
//   B. Every door that writes the list: a create with response types (and
//      one naming its own list, and one with none), an RFC 7591 registration
//      over HTTP and through register(), an OpenID Federation registration
//      (the same register() door with `federation`), and the seed.
//   C. A derived list follows its response types (an RFC 7592 update, an
//      administrator's edit, the console's field-grid save); an edited list
//      and an empty one do not.
//   D. An entry with an empty list — every client stored before — is not
//      restricted, and a registration it makes does not restrict it; one
//      only a sighting made is given the list when it registers.
//   E. At /oauth2/authorize: a derived `code` client is refused `fragment`
//      (unauthorized_client, STS-OAUTH-1016) and allowed `query`,
//      `form_post` and `jwt`; a request an older check refuses (STS-OAUTH-0607,
//      0597) keeps that answer; the seeded console is allowed every mode its
//      runtime asks for and refused `form_post`; and the static surfaces'
//      runtime asks for no mode outside the seeded list.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'derived_response_modes',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// The child's whole program, serialised with toString() and run by `node -e`
// — exempt from the Entering/Leaving rule (root CLAUDE.md, Code style), and it
// carries its errors on the result it writes.
function childMain() {
  const ROOT = process.env.DRM_ROOT;
  const OUT = process.env.DRM_OUT;
  const http = require('http');
  const fs = require('fs');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  function ask(port, p, method, body) {
    return new Promise(function (resolve) {
      const req = http.request({ host: '127.0.0.1', port: port, path: p,
                                 method: method || 'GET', agent: false,
                                 headers: body ? {
                                   'Content-Type': 'application/json',
                                   'Content-Length': Buffer.byteLength(body)
                                 } : {} },
                               function (res) {
        let text = '';
        res.on('data', function (chunk) { text += chunk; });
        res.on('end', function () {
          resolve({ status: res.statusCode, text: text,
                    location: String(res.headers.location || '') });
        });
      });
      req.on('error', function (e) {
        resolve({ status: 0, text: e.message, location: '' });
      });
      if (body) {
        req.write(body);
      }
      req.end();
    });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const applications = require(ROOT + '/common/applications');
    const actions = require(ROOT + '/admin-core/admin_actions');
    const stsCrypto = require(ROOT + '/common/crypto');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const same = function (list, expected) {
      return JSON.stringify((list || []).slice(0).sort()) ===
        JSON.stringify(expected.slice(0).sort());
    };
    const modesOf = function (id) {
      return applications.allowedResponseModesOf(id) || [];
    };
    const QUERY = ['query', 'form_post', 'jwt', 'query.jwt', 'form_post.jwt'];
    const FRAGMENT = ['fragment', 'form_post', 'jwt', 'fragment.jwt',
                      'form_post.jwt'];
    const ALL = applications.FLOW_RESPONSE_MODES.slice(0);

    // --- A. The derivation ------------------------------------------------
    const rows = [
      [['code'], QUERY], [['none'], QUERY], [['code', 'none'], QUERY],
      [['id_token'], FRAGMENT], [['token'], FRAGMENT],
      [['id_token token'], FRAGMENT], [['code id_token'], FRAGMENT],
      [['token code'], FRAGMENT], [['code id_token token'], FRAGMENT],
      [['code', 'code id_token'], ALL], [['none', 'token'], ALL],
      [[], []], ['', []]
    ];
    rows.forEach(function (row) {
      const got = applications.responseModesFor(row[0]);
      note(same(got, row[1]),
           'A. ' + JSON.stringify(row[0]) + ' derives ' +
           JSON.stringify(row[1]), JSON.stringify(got));
    });
    note(JSON.stringify(applications.responseModesFor(['code'])) ===
           JSON.stringify(applications.FLOW_RESPONSE_MODES.filter(
             function (m) { return QUERY.indexOf(m) >= 0; })),
         'A. the derived list is in FLOW_RESPONSE_MODES\' order');

    // --- B. The doors -----------------------------------------------------
    const create = function (id, fields) {
      return applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'],
        fields: Object.assign({ oauthClientId: id,
                                oauthTokenEndpointAuthMethod: 'none',
                                oauthAllowedScope: ['openid'],
                                oauthRedirectUri: 'https://' + id +
                                  '.example/cb' }, fields || {}) });
    };
    let made = create('drm-code', { oauthResponseType: ['code'] });
    note(made.ok && same(modesOf('drm-code'), QUERY),
         'B1. a create declaring `code` stores the derived list',
         JSON.stringify([made.errors, modesOf('drm-code')]));
    made = create('drm-hybrid', { oauthResponseType: ['code id_token'] });
    note(made.ok && same(modesOf('drm-hybrid'), FRAGMENT),
         'B2. a create declaring `code id_token` stores the fragment family',
         JSON.stringify([made.errors, modesOf('drm-hybrid')]));
    made = create('drm-named', { oauthResponseType: ['code'],
                                 oauthResponseMode: ['form_post'] });
    note(made.ok && same(modesOf('drm-named'), ['form_post']),
         'B3. a create naming its own list keeps exactly that list',
         JSON.stringify([made.errors, modesOf('drm-named')]));
    made = create('drm-none');
    note(made.ok && applications.allowedResponseModesOf('drm-none') === null,
         'B4. a create declaring no response type stores no list',
         JSON.stringify([made.errors, modesOf('drm-none')]));

    const metadata = function (types) {
      // RFC 7591 section 2.1: `implicit` only beside a type that uses it.
      const implicit = types.some(function (one) {
        return /token/.test(one);
      });
      return { redirect_uris: ['https://drm-reg.example/cb'],
               grant_types: ['authorization_code']
                 .concat(implicit ? ['implicit'] : []),
               response_types: types,
               token_endpoint_auth_method: 'none',
               client_name: 'drm' };
    };
    let r = await ask(port, '/oauth2/register', 'POST',
                      JSON.stringify(metadata(['code'])));
    let registered = {};
    try {
      registered = JSON.parse(r.text);
    } catch (e) {
      registered = {};
    }
    note(r.status === 201 && registered.client_id &&
         same(modesOf(registered.client_id), QUERY),
         'B5. an RFC 7591 registration over HTTP stores the derived list',
         r.status + ' ' + r.text.slice(0, 300) + ' ' +
         JSON.stringify(modesOf(registered.client_id)));
    r = await ask(port, '/oauth2/register', 'POST', JSON.stringify(
      { redirect_uris: ['https://drm-reg.example/cb'],
        token_endpoint_auth_method: 'none' }));
    let defaulted = {};
    try {
      defaulted = JSON.parse(r.text);
    } catch (e) {
      defaulted = {};
    }
    note(r.status === 201 && same(modesOf(defaulted.client_id), QUERY),
         'B6. a registration omitting response_types takes RFC 7591\'s ' +
         '`code`, and so the query family',
         r.status + ' ' + JSON.stringify(modesOf(defaulted.client_id)));
    applications.register('drm-reg-direct',
                          metadata(['id_token token']));
    note(same(modesOf('drm-reg-direct'), FRAGMENT),
         'B7. register() derives from the registered response types',
         JSON.stringify(modesOf('drm-reg-direct')));
    applications.register('https://drm-fed.example',
      metadata(['code']), { federation: { type: 'automatic',
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        trustAnchor: 'https://ta.example' } });
    note(same(modesOf('https://drm-fed.example'), QUERY),
         'B8. an OpenID Federation registration is the same door',
         JSON.stringify(modesOf('https://drm-fed.example')));
    note(same(modesOf('sts-admin-console'),
              applications.STATIC_SURFACE_RESPONSE_MODES) &&
         same(modesOf('sts-user-portal'),
              applications.STATIC_SURFACE_RESPONSE_MODES) &&
         same(modesOf('sts-report'),
              applications.STATIC_SURFACE_RESPONSE_MODES),
         'B9. the three static surfaces are seeded with exactly the modes ' +
         'their runtime asks for',
         JSON.stringify([modesOf('sts-admin-console'),
                         modesOf('sts-user-portal'), modesOf('sts-report')]));
    note(!applications.get('sts-debugger-ui') ||
         same(modesOf('sts-debugger-ui'), ['query', 'jwt']),
         'B10. the debugger, where seeded, may use query and jwt',
         JSON.stringify(modesOf('sts-debugger-ui')));
    note(applications.allowedResponseModesOf('sts-api-client') === null,
         'B11. a seeded back-channel client (no response type) has no list');

    // --- C. Following the response types ----------------------------------
    applications.updateRegistration('drm-reg-direct',
                                    metadata(['code', 'id_token token']));
    note(same(modesOf('drm-reg-direct'), ALL),
         'C1. an RFC 7592 update re-derives a derived list',
         JSON.stringify(modesOf('drm-reg-direct')));
    let edit = applications.updateApplication('drm-code',
      { attribute: 'oauthResponseType', mode: 'add', value: 'id_token code' });
    note(edit.ok && same(modesOf('drm-code'), ALL),
         'C2. an administrator\'s response type edit re-derives it',
         JSON.stringify([edit.errors, modesOf('drm-code')]));
    edit = applications.updateApplication('drm-code',
      { attribute: 'oauthResponseType', mode: 'remove',
        value: 'code id_token' });
    note(edit.ok && same(modesOf('drm-code'), QUERY),
         'C3. and narrows it again when a response type goes',
         JSON.stringify([edit.errors, modesOf('drm-code')]));
    applications.updateApplication('drm-named',
      { attribute: 'oauthResponseType', mode: 'add', value: 'id_token' });
    note(same(modesOf('drm-named'), ['form_post']),
         'C4. a list the derivation did not write is kept',
         JSON.stringify(modesOf('drm-named')));
    applications.updateApplication('drm-hybrid',
      { attribute: 'oauthResponseMode', mode: 'remove',
        value: 'fragment.jwt' });
    applications.updateApplication('drm-hybrid',
      { attribute: 'oauthResponseType', mode: 'add', value: 'code' });
    note(same(modesOf('drm-hybrid'), ['fragment', 'form_post', 'jwt',
                                      'form_post.jwt']),
         'C5. an edited list is not re-derived',
         JSON.stringify(modesOf('drm-hybrid')));
    create('drm-grid', { oauthResponseType: ['code'] });
    let saved = actions.applicationsAction({ action: 'update-fields',
      application: 'drm-grid',
      fields: { oauthResponseType: ['code', 'code id_token'],
                oauthResponseMode: QUERY } }, [], {});
    note(saved && saved.ok && same(modesOf('drm-grid'), ALL),
         'C6. a field-grid save changing the types and posting the drawn ' +
         'list unchanged keeps the re-derived list',
         JSON.stringify([saved && saved.errors, modesOf('drm-grid')]));
    saved = actions.applicationsAction({ action: 'update-fields',
      application: 'drm-grid',
      fields: { oauthResponseType: ['code'],
                oauthResponseMode: ['query', 'form_post'] } }, [], {});
    note(saved && saved.ok && same(modesOf('drm-grid'),
                                   ['query', 'form_post']),
         'C7. a save that changes both writes exactly the list it posts',
         JSON.stringify([saved && saved.errors, modesOf('drm-grid')]));

    // --- D. The empty list ------------------------------------------------
    applications.updateApplication('drm-none',
      { attribute: 'oauthResponseType', mode: 'add', value: 'code' });
    note(applications.allowedResponseModesOf('drm-none') === null,
         'D1. an entry with no list is not given one by a response type ' +
         'edit (a client stored before keeps its empty list)',
         JSON.stringify(modesOf('drm-none')));
    applications.register('drm-none', metadata(['code']));
    note(applications.allowedResponseModesOf('drm-none') === null,
         'D2. nor by a registration of an entry that already existed',
         JSON.stringify(modesOf('drm-none')));

    applications.seen({ identifier: 'drm-seen', kind: 'oauth2-client',
      protocol: 'OAuth 2.0', fields: { oauthClientId: 'drm-seen' } });
    const sightedBefore = applications.allowedResponseModesOf('drm-seen');
    applications.register('drm-seen', metadata(['code']));
    note(sightedBefore === null && same(modesOf('drm-seen'), QUERY),
         'D3. a registration turning a sighting into a registered client ' +
         'is its creation: the derived list is stored',
         JSON.stringify(modesOf('drm-seen')));

    // --- E. At the authorization endpoint ----------------------------------
    const challenge = stsCrypto.digest('sha256',
      Buffer.from('drm-verifier-' + 'v'.repeat(40), 'ascii'))
      .toString('base64url');
    const authorize = function (id, redirect, mode, type) {
      return ask(port, '/oauth2/authorize?client_id=' +
        encodeURIComponent(id) +
        '&redirect_uri=' + encodeURIComponent(redirect) +
        '&scope=openid&state=s&nonce=n&code_challenge_method=S256' +
        '&code_challenge=' + challenge +
        '&response_type=' + encodeURIComponent(type || 'code') +
        (mode ? '&response_mode=' + encodeURIComponent(mode) : ''));
    };
    const refusedHere = function (one) {
      return /unauthorized_client/.test(one.location + one.text) &&
        /oauthResponseMode/.test(decodeURIComponent(
          (one.location + one.text).replace(/\+/g, ' ')));
    };
    const codeCb = 'https://drm-code.example/cb';
    r = await authorize('drm-code', codeCb, 'fragment');
    note(refusedHere(r) && r.location.indexOf(codeCb) === 0,
         'E1. a derived `code` client is refused the fragment ' +
         '(STS-OAUTH-1016), at its redirect',
         r.status + ' ' + (r.location || r.text).slice(0, 300));
    for (const mode of ['', 'query', 'form_post', 'jwt']) {
      r = await authorize('drm-code', codeCb, mode);
      note(!refusedHere(r) && r.status !== 0,
           'E2. and allowed response_mode="' + mode + '"',
           r.status + ' ' + (r.location || r.text).slice(0, 200));
    }
    // THE OLDER REFUSALS KEEP THEIR ANSWERS: the response-mode check is
    // asked after every other one, so a request one of them refuses is
    // answered exactly as before the list existed.
    const told = function (one) {
      const text = decodeURIComponent((one.location + ' ' + one.text)
        .replace(/\+/g, ' '));
      const m = /[?#&]error=([a-z_]+)/.exec(one.location);
      return { error: m ? m[1] : '', text: text };
    };
    const hybridCb = 'https://drm-hybrid.example/cb';
    r = await authorize('drm-hybrid', hybridCb, 'query', 'code id_token');
    let answer = told(r);
    note(answer.error === 'invalid_request' &&
         !/oauthResponseMode/.test(answer.text) &&
         r.location.indexOf(hybridCb + '#') === 0,
         'E1a. a hybrid client asking response_mode=query is still ' +
         'STS-OAUTH-0607\'s invalid_request, in the fragment, and not the ' +
         'response-mode refusal', r.status + ' ' + answer.text.slice(0, 300));
    r = await authorize('drm-code', codeCb, '', 'id_token');
    answer = told(r);
    note(answer.error === 'unauthorized_client' &&
         /declares response_types/.test(answer.text) &&
         !/oauthResponseMode/.test(answer.text),
         'E1b. a code client asking response_type=id_token is still ' +
         'STS-OAUTH-0597 (an undeclared response type), not the ' +
         'response-mode refusal', r.status + ' ' + answer.text.slice(0, 300));
    r = await authorize('drm-none', 'https://drm-none.example/cb',
                        'fragment');
    note(!refusedHere(r) && r.status !== 0,
         'E3. a client with an empty list is not restricted',
         r.status + ' ' + (r.location || r.text).slice(0, 200));
    const consoleEntry = applications.get('sts-admin-console');
    const consoleRedirect = String([].concat(((consoleEntry || {})
      .fields || {}).oauthRedirectUri || [])[0] || '');
    for (const mode of ['', 'fragment', 'jwt', 'query.jwt']) {
      r = await authorize('sts-admin-console', consoleRedirect, mode);
      note(!refusedHere(r) && r.status !== 0,
           'E4. the seeded console may use response_mode="' + mode + '"',
           r.status + ' ' + (r.location || r.text).slice(0, 200));
    }
    r = await authorize('sts-admin-console', consoleRedirect, 'form_post');
    note(refusedHere(r),
         'E5. and is refused one its runtime never asks for (form_post)',
         r.status + ' ' + (r.location || r.text).slice(0, 200));
    const spa = fs.readFileSync(ROOT + '/common/web_spa_client.ts', 'utf8');
    const asked = [];
    const shape = /response_mode\s*=\s*([^;]+);/g;
    let m = shape.exec(spa);
    while (m) {
      (m[1].match(/'([a-z_.]+)'/g) || []).forEach(function (one) {
        asked.push(one.replace(/'/g, ''));
      });
      m = shape.exec(spa);
    }
    note(asked.length >= 2 && asked.every(function (one) {
      return applications.STATIC_SURFACE_RESPONSE_MODES.indexOf(one) >= 0;
    }),
         'E6. every response mode the static surfaces\' runtime asks for ' +
         'is in the seeded list', JSON.stringify(asked));

    server.close();
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child threw',
                    detail: String((e && e.stack) || e) });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(1);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'drm-' + process.pid + '-' + Date.now() +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  DRM_ROOT: ROOT, DRM_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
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
  name: 'derived_response_modes',
  describe: 'a new client\'s oauthResponseMode derived from its response ' +
            'types at every door, following them, and an empty list left ' +
            'unrestricted (ASVS 5.0.0 10.4.12)',
  run: run
};
