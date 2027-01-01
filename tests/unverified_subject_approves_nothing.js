// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/unverified_subject_approves_nothing.js
//
// ===========================================================================
// NOTHING IS APPROVED ON A TOKEN ABOUT SOMEBODY ITS ISSUER DID NOT VERIFY, AND
// IN PRODUCT NO API OPENS TO ONE.
//
// In a CHILD PROCESS, over HTTP, in development and in a second realm that is
// in product, with a token that says `sts_unverified_subject` beside one of
// the same person that does not:
//   1. every operation `common/approving_acts.ts` names is a real one, and in
//      development each refuses the first token and not the second, while what
//      withdraws or says no, and what approves nothing, is not refused;
//   2. a CIBA request it tried to approve still waits, and the person's own
//      token approves it;
//   3. in product `/account-api`, `/admin-api` and `/report-api` refuse it,
//      also where a token of the development realm asks about the product one,
//      and so do SCIM, Shared Signals, the grant management API, the UMA
//      protection API and the credential endpoint; the second token passes
//      each of those checks;
//   4. UserInfo and introspection say it, and say nothing of the second;
//   5. a gateway that asks about a request is told in product that it is no
//      token.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'unverified_subject_approves_nothing',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Runs in the child, so it uses nothing of this file's scope.
function childMain() {
  const ROOT = process.env.USN_ROOT;
  const http = require('http');
  const HttpStatus = require(ROOT + '/common/http_status');
  const MARK = 'sts_unverified_subject';
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const helpers = require(ROOT + '/common/helpers');
    const realms = require(ROOT + '/common/realms');
    const codes = require(ROOT + '/common/error_codes');
    const applications = require(ROOT + '/common/applications');
    const directory = require(ROOT + '/ldap/ldap_server');
    const rbac = require(ROOT + '/admin-ui/admin_rbac');
    const oauth2 = require(ROOT + '/oauth-oidc/oauth2');
    const acts = require(ROOT + '/common/approving_acts');
    const kit = require(ROOT + '/tests/tools/console_dpop').consoleDpop(ROOT);
    // The code a response was refused under, which it never carries.
    let code = '';
    const end = http.ServerResponse.prototype.end;
    http.ServerResponse.prototype.end = function () {
      code = String(codes.codeOf(this) || '') || code;
      return end.apply(this, arguments);
    };
    const server = http.createServer(require(ROOT + '/common/app'));
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const base = 'http://127.0.0.1:' + server.address().port;
    const SECRET = 'usn-confidential-secret-0123456789abcdef';
    const WHO = 'usn-alice';
    const PRODUCT = 'usn-b';
    const prefixOf = function (id) {
      return id === realms.DEFAULT_ID ? '' : '/realm/' + id;
    };
    const within = function (id, fn) {
      return realms.run(realms.get(id), fn);
    };
    const mint = function (id, claims) {
      return within(id, function () {
        return oauth2.accessTokenAsync(base + prefixOf(id), Object.assign({
          jkt: kit.jkt, username: WHO, sub: helpers.subjectForName(WHO) },
          claims));
      });
    };
    const call = async function (method, at, token, body, form) {
      code = '';
      const headers = kit.headers(method, base + at.split('?')[0], token);
      if (body) {
        headers['content-type'] = form ? 'application/x-www-form-urlencoded'
          : 'application/json';
      }
      const r = await fetch(base + at, { method: method, headers: headers,
        body: !body ? undefined : (form ? new URLSearchParams(body)
          : JSON.stringify(body)) });
      const text = await r.text();
      let json = {};
      try {
        json = JSON.parse(text);
      } catch (e) {
        json = { unread: e.message };
      }
      return { status: r.status, text: text, json: json, code: code,
               said: r.status + ' ' + code + ' ' + text.slice(0, 400) };
    };
    const token = async function (form) {
      const r = await fetch(base + '/oauth2/' + (form.login_hint
        ? 'bc-authorize' : 'token'), { method: 'POST',
        body: new URLSearchParams(Object.assign({ client_id: 'usn-client',
          client_secret: SECRET }, form)) });
      const text = await r.text();
      return { text: text, json: JSON.parse(text) };
    };

    // --- What there is -------------------------------------------------------
    config.setOverride('oauth2.ciba', true);
    config.setOverride('oauth2.consentRequired', false);
    const CIBA = 'urn:openid:params:grant-type:ciba';
    const people = function (id) {
      directory.createUser(WHO, { invent: false });
      ['read', 'write'].forEach(function (role) {
        rbac.grant(WHO, role, { via: 'test', realm: id });
      });
    };
    people(realms.DEFAULT_ID);
    const clientOf = function () {
      return applications.createApplication({ identifier: 'usn-client',
        protocols: ['oauth2', 'oidc'], fields: { oauthClientId: 'usn-client',
        oauthClientSecret: SECRET,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthRedirectUri: ['https://usn-client.example/cb'],
        oauthAllowedScope: ['openid', 'profile'],
        oauthGlobalConsent: ['openid', 'profile'],
        oauthBackchannelTokenDeliveryMode: 'poll',
        oauthGrantType: ['password', CIBA] } });
    };
    const client = clientOf();
    const realm = realms.create({ id: PRODUCT, name: PRODUCT });
    within(PRODUCT, function () {
      people(PRODUCT);
      clientOf();
      config.setOverride('global.mode', 'product');
      config.setOverride('uma.enabled', true);
    });
    note(client && client.ok && realm.ok && within(PRODUCT, function () {
      return require(ROOT + '/common/mode').isProduct();
    }), 'precondition: a client, and a product realm',
         JSON.stringify([client, realm]).slice(0, 600));
    const forApi = function (id, api) {
      const audience = base + prefixOf(id) + '/' + api;
      return { 'account-api': { client_id: 'sts-user-portal',
                                scope: 'account:manage', audience: audience },
               'admin-api': { client_id: 'sts-admin-console',
                              scope: 'admin:read admin:write admin:console',
                              audience: audience },
               'report-api': { client_id: 'sts-report', scope: 'report:use',
                               audience: audience } }[api];
    };
    const pair = async function (id, claims) {
      return { verified: await mint(id, claims),
               not: await mint(id, Object.assign({ unverified_subject: true },
                                                 claims)) };
    };
    const HOME = realms.DEFAULT_ID;
    const mine = await pair(HOME, forApi(HOME, 'account-api'));
    const admin = await pair(HOME, forApi(HOME, 'admin-api'));

    // --- 1. The approving operations -----------------------------------------
    const seen = { account: {}, admin: {} };
    for (const [api, tokens] of [['account', mine], ['admin', admin]]) {
      const document = (await call('GET', '/' + api + '-api/openapi.json',
                                   tokens.verified)).json;
      Object.entries(document.paths || {}).forEach(function ([at, item]) {
        Object.entries(item).forEach(function ([method, operation]) {
          if (operation && operation.operationId) {
            seen[api][operation.operationId] = [method.toUpperCase(),
              at.indexOf('/' + api + '-api') === 0 ? at
                : '/' + api + '-api' + at];
          }
        });
      });
      const missing = acts.operations(api).filter(function (one) {
        return !seen[api][one];
      });
      note(!missing.length && Object.keys(seen[api]).length > 20, '1. every ' +
           'approving operation of the ' + api + ' API is one it has',
           missing.join(' ') + ' of ' + Object.keys(seen[api]).length);
    }
    const NONE = 'no-such-id';
    // The body that approves, and one of the same operation that does not.
    const BODIES = { account: {
      answerSignInRequest: [{ action: 'approve', id: NONE },
                            { action: 'deny', id: NONE },
                            { action: 'gnap-approve', id: NONE }],
      answerDeviceRequest: [{ action: 'approve', user_code: 'NOSUCHCODE' },
                            { action: 'deny', user_code: 'NOSUCHCODE' }],
      actShared: [{ action: 'share', resource: NONE },
                  { action: 'unshare', share: NONE },
                  { action: 'approve', pending: NONE },
                  { action: 'alfa', alfa: 'x' }],
      decideAccessRequest: [{ action: 'approve', request: NONE },
                            { action: 'deny', request: NONE }],
      setDelegate: [{ action: 'set', delegate: 'nobody' },
                    { action: 'clear' }],
      answerSignIn: [{ action: 'confirm', assessment: NONE },
                     { action: 'deny', assessment: NONE }],
      createCredentialOffer: [{ configuration: NONE, mode: 'cross-device' }],
      postSelfServiceMarketingAccept: [{ version: '2026-01' }],
      answerAgentApproval: [{ action: 'approve', id: NONE },
                            { action: 'deny', id: NONE }],
      answerAgentSponsorship: [{ action: 'accept', id: NONE },
                               { action: 'decline', id: NONE }],
      grantOwnAgentDelegation: [{ scopes: ['payroll.read'], expiresInDays: 30,
        agent: '00000000-0000-4000-8000-000000000000' }],
      actOnOwnAgentDelegation: [{ action: 'resume', id: NONE },
                                { action: 'suspend', id: NONE }],
      signAgentAccountabilityRecord: [{ digest: 'not-the-digest' }],
      superviseAgent: [{ on: 'agent', act: 'resume', id: NONE },
                       { on: 'agent', act: 'suspend', id: NONE },
                       { on: 'agent', act: 'review', id: NONE,
                         answer: 'confirm' }]
    }, admin: {
      approveHeldAct: [{ id: 'dc_no-such-request' }],
      answerUserCibaRequest: [{ user: WHO, id: NONE, approve: true },
                              { user: WHO, id: NONE, approve: false }],
      approveUmaRequest: [{ owner: 'photos-api', pending: NONE }],
      approveAuthzenAccessRequest: [{ request: 'arq_EXAMPLE' }],
      postRegistrationApprove: [{ username: NONE }],
      grantGlobalConsent: [{ client: NONE, scope: 'openid' }]
    } };
    const REFUSED = { account: 'STS-ACCOUNT-0105', admin: 'STS-API-0157' };
    for (const [api, tokens] of [['account', mine], ['admin', admin]]) {
      for (const operation of acts.operations(api)) {
        const [method, at] = seen[api][operation] || ['POST', '/none'];
        const bodies = BODIES[api][operation] || [];
        note(bodies.length > 0, '1. ' + operation + ' has a body here');
        for (let i = 0; i < bodies.length; i++) {
          const approves = i !== 1;
          const n = '1. ' + operation + ' ' + JSON.stringify(bodies[i]);
          const r = await call(method, at, tokens.not, bodies[i]);
          note(approves ? r.status === HttpStatus.FORBIDDEN &&
                 r.code === REFUSED[api]
               : r.code !== REFUSED[api], n + (approves ? ' is refused'
                 : ' is not refused for that'), r.said);
          if (approves) {
            const s = await call(method, at, tokens.verified, bodies[i]);
            note(s.code !== REFUSED[api], n + ': the person\'s own token is ' +
                 'judged as before', s.said);
          }
        }
      }
    }
    for (const [at, held] of [['/account-api/me', mine],
                              ['/admin-api/me', admin]]) {
      const r = await call('GET', at, held.not);
      note(r.status === HttpStatus.OK, '1. in development it reads ' + at,
           r.said);
    }

    // --- 2. A CIBA request ---------------------------------------------------
    const ciba = require(ROOT + '/oauth-oidc/ciba');
    const started = await token({ login_hint: WHO, scope: 'openid' });
    const poll = function () {
      return token({ grant_type: CIBA,
                     auth_req_id: started.json.auth_req_id });
    };
    const waiting = ciba.pendingFor(WHO)[0] || {};
    note(!!started.json.auth_req_id && !!waiting.key, 'precondition: a CIBA ' +
         'request', started.text);
    let r = await call('POST', '/account-api/ciba', mine.not,
                       { action: 'approve', id: waiting.key });
    let polled = await poll();
    note(r.code === 'STS-ACCOUNT-0105' && ciba.pendingFor(WHO).length === 1 &&
         polled.json.error === 'authorization_pending', '2. it still waits, ' +
         'and the client is given nothing', r.said + polled.text);
    config.setOverride('transactions.enforce', 'warn');
    r = await call('POST', '/account-api/ciba', mine.verified,
                   { action: 'approve', id: waiting.key });
    await new Promise(function (done) {
      setTimeout(done, 1000 * Number(started.json.interval || 5) + 500);
    });
    polled = await poll();
    note(r.status === HttpStatus.OK && !!polled.json.id_token, '2. their own ' +
         'token approves it', r.said + polled.text.slice(0, 300));

    // --- 3. Product ----------------------------------------------------------
    const THERE = prefixOf(PRODUCT);
    const DOORS = [
      ['account-api', '/account-api/me', 'STS-ACCOUNT-0104'],
      ['admin-api', '/admin-api/me', 'STS-API-0156'],
      ['report-api', '/report-api/me', 'STS-REPORT-0066']];
    for (const [api, at, wanted] of DOORS) {
      const held = await pair(PRODUCT, forApi(PRODUCT, api));
      const no = await call('GET', THERE + at, held.not);
      const yes = await call('GET', THERE + at, held.verified);
      note(no.status === HttpStatus.UNAUTHORIZED && no.code === wanted,
           '3. ' + at + ' refuses it in product', no.said);
      note(yes.status === HttpStatus.OK, '3. ' + at + ' answers the ' +
           'person\'s own', yes.said);
      if (api === 'account-api') {
        continue;
      }
      const from = await pair(HOME, forApi(HOME, api));
      const across = await call('GET', THERE + at, from.not);
      const own = await call('GET', THERE + at, from.verified);
      const home = await call('GET', at, from.not);
      note(across.status === HttpStatus.UNAUTHORIZED &&
           across.code === wanted && own.status === HttpStatus.OK &&
           home.status === HttpStatus.OK, '3. ' + at + ' of the product ' +
           'realm refuses one of the development realm, which its own takes',
           across.said + own.said + home.said);
    }
    const OTHERS = [
      ['SCIM', 'GET', '/scim/v2/Users?count=1', '/scim/v2',
       'scim:read', 'STS-OAUTH-1140'],
      ['Shared Signals', 'GET', '/ssf/stream', '/ssf',
       'ssf.read',
       'STS-OAUTH-1140'],
      ['grant management', 'GET', '/oauth2/grants/none', '/oauth2/grants',
       'grant_management_query', 'STS-OAUTH-1140'],
      ['the UMA protection API', 'GET', '/uma/rreg', '/uma', 'uma_protection',
       'STS-UMA-0508'],
      ['the credential endpoint', 'POST', '/oid4vci/credential',
       '/oid4vci/credential', 'openid', 'STS-OAUTH-1140']];
    for (const [what, method, at, audience, scope, wanted] of OTHERS) {
      for (const id of [HOME, PRODUCT]) {
        const held = await pair(id, { client_id: 'usn-client', scope: scope,
          audience: base + prefixOf(id) + audience });
        const body = method === 'POST' ? { credential_configuration_id: NONE }
          : null;
        const no = await call(method, prefixOf(id) + at, held.not, body);
        const yes = await call(method, prefixOf(id) + at, held.verified, body);
        note(id === PRODUCT ? no.status === HttpStatus.UNAUTHORIZED &&
               no.code === wanted && yes.code !== wanted
             : no.code !== wanted && no.status === yes.status, '3. ' + what +
             (id === PRODUCT ? ' refuses it in product'
               : ' takes it in development as before'), no.said + yes.said);
      }
    }

    // --- 4. What is told of one ----------------------------------------------
    const plain = await pair(HOME, { client_id: 'usn-client',
                                     scope: 'openid profile' });
    for (const [kind, held] of Object.entries(plain)) {
      const info = await call('GET', '/oauth2/userinfo', held);
      const read = await fetch(base + '/oauth2/introspect', { method: 'POST',
        body: new URLSearchParams({ client_id: 'usn-client',
          client_secret: SECRET, token: held }) });
      const told = await read.json();
      note(info.status === HttpStatus.OK && told.active === true &&
           (info.json[MARK] === true) === (kind === 'not') &&
           (told[MARK] === true) === (kind === 'not') &&
           (kind === 'not' || !(MARK in told) && !(MARK in info.json)),
           '4. UserInfo and introspection of ' + (kind === 'not'
             ? 'the one say so' : 'the person\'s own say nothing of it'),
           info.said + JSON.stringify(told));
    }

    // --- 5. A gateway --------------------------------------------------------
    const Gateway = require(ROOT + '/authzen/ext_authz_token');
    const API = 'https://api.usn.example';
    for (const id of [HOME, PRODUCT]) {
      const held = await pair(id, { client_id: 'usn-client', scope: 'read',
                                    audience: API });
      const codesOf = {};
      for (const [kind, one] of Object.entries(held)) {
        const about = kit.headers('GET', API + '/x', one);
        codesOf[kind] = await within(id, function () {
          return new Gateway(Object.assign(Gateway.defaultDeps(), {
            baseUrl: function () { return base + prefixOf(id); },
            audienceNames: function () { return true; }
          })).read({}, { scheme: 'https', host: 'api.usn.example' },
                   { method: 'GET', path: '/x', headers: about }, '', {}, '');
        });
      }
      note(codesOf.verified.subject && !codesOf.verified.refused &&
           (id === PRODUCT ? codesOf.not.code === 'STS-AUTHZEN-0208'
             : codesOf.not.subject && !codesOf.not.refused), '5. a gateway ' +
           'in ' + (id === PRODUCT ? 'product is told that it is no token'
             : 'development is answered as before'), JSON.stringify(codesOf)
        .slice(0, 900));
    }
  })().catch(function (e) {
    note(false, 'the child ran to its end', (e && e.stack) || e);
  }).then(function () {
    require('fs').writeFileSync(process.env.USN_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'usn-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { USN_ROOT: ROOT, USN_OUT: out,
    LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal', STS_HTTPS: 'false' });
  delete env.CONFIG_FILE;
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], { cwd: ROOT, env: env,
      encoding: 'utf8', timeout: 240000, maxBuffer: 1 << 28 });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // It died before it reported; the count below says so.
    findings = [];
  }
  fs.rmSync(dir, { recursive: true, force: true });
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  t.check(findings.length >= 60, 'every assertion ran', findings.length +
          ' ' + String(result.stderr || '').slice(-1500));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unverified_subject_approves_nothing',
  describe: 'a token about somebody its issuer did not verify approves ' +
            'nothing in any mode, and in product opens no API',
  run: run
};
