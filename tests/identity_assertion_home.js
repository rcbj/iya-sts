// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/identity_assertion_home.js
//
// WHOSE HOME IS ASKED BEFORE A GRANT FOR ANOTHER SERVER IS ISSUED (#98 D6,
// RFC 10092). A person homed in another cell is confirmed there first,
// whatever kind of token names them and however it does: an access token by
// `username`, or by `sub` alone, as a WS-Trust JWT; an ID Token; a refresh
// token; a SAML 2.0 assertion. One their home refuses is issued nothing, and
// nor is one who cannot be named, or who lost their access while home was
// asked.
//
// In a CHILD PROCESS serving the stack on a loopback port. The home cell's
// answer is supplied here; tests/cell_reads_first.js holds how it is asked.

const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'identity_assertion_home',
  level: process.env.LOG_LEVEL || 'info' });

const MARK = 'IAH-FINDINGS ';

function child() {
  const ROOT = process.env.IAH_ROOT;
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  (async function () {
    const app = require(ROOT + '/common/app');
    require(ROOT + '/common/protocol_stack');
    const HttpStatus = require(ROOT + '/common/http_status');
    const applications = require(ROOT + '/common/applications');
    const authn = require(ROOT + '/authn/authn');
    const cellSessions = require(ROOT + '/common/cell_sessions');
    const helpers = require(ROOT + '/common/helpers');
    const directory = require(ROOT + '/ldap/ldap_server');
    const server = require('http').createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const at = 'http://127.0.0.1:' + server.address().port;
    const T = 'urn:ietf:params:oauth:token-type:';
    const SECRET = 'iah-confidential-secret-0123456789abcdef';
    const API = 'https://api.iah.example';
    const OTHER = 'https://as.iah.example';
    const WHO = 'iah-alice';
    directory.createUser(WHO, { invent: false });
    const made = applications.createApplication({ identifier: 'iah-client',
      protocols: ['oauth2', 'oidc', 'wstrust', 'saml2'],
      fields: { samlEntityId: ['urn:iah-client'],
        oauthClientId: 'iah-client', oauthClientSecret: SECRET,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthRedirectUri: ['https://iah.example/cb'],
        oauthAllowedScope: ['openid', 'offline_access'],
        oauthGlobalConsent: ['openid', 'offline_access'],
        oauthAudience: [API], wstrustAppliesTo: [API],
        oauthIdentityAssertionAudience: [OTHER],
        oauthGrantType: ['password', 'refresh_token',
          'urn:ietf:params:oauth:grant-type:token-exchange'] } });
    note(made && made.ok, 'precondition: the client', JSON.stringify(made)
      .slice(0, 300));

    const post = async function (form) {
      const res = await fetch(at + '/oauth2/token', { method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(Object.assign({ client_id: 'iah-client',
          client_secret: SECRET }, form)).toString() });
      return { status: res.status, json: await res.json() };
    };
    const claimsOf = function (jwt) {
      return JSON.parse(Buffer.from(String(jwt || '.e30').split('.')[1],
                                    'base64url').toString('utf8'));
    };
    const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
    const WSSE = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-';
    const soap = await fetch(at + '/sts', { method: 'POST',
      headers: { 'content-type': 'application/soap+xml' },
      body: '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ' +
        'xmlns:o="' + WSSE + 'wssecurity-secext-1.0.xsd"><s:Header>' +
        '<o:Security><o:UsernameToken><o:Username>' + WHO +
        '</o:Username><o:Password Type="' + WSSE + 'username-token-profile-' +
        '1.0#PasswordText">anything</o:Password></o:UsernameToken>' +
        '</o:Security></s:Header><s:Body><w:RequestSecurityToken xmlns:w="' +
        WST + '"><w:RequestType>' + WST + '/Issue</w:RequestType>' +
        '<w:TokenType>' + T + 'jwt</w:TokenType><p:AppliesTo xmlns:p="http:' +
        '//schemas.xmlsoap.org/ws/2004/09/policy"><a:EndpointReference ' +
        'xmlns:a="http://www.w3.org/2005/08/addressing"><a:Address>' + API +
        '</a:Address></a:EndpointReference></p:AppliesTo>' +
        '</w:RequestSecurityToken></s:Body></s:Envelope>' });
    const answer = await soap.text();
    const jwt = String((answer.match(
      /eyJ[\w-]+\.[\w-]+\.[\w-]+/) || [])[0] || '');
    const person = String(helpers.subjectForName(WHO));
    note(claimsOf(jwt).sub === person && !('username' in claimsOf(jwt)),
         'precondition: a WS-Trust JWT names the person by sub alone',
         soap.status + ' ' + answer.slice(0, 400) +
         JSON.stringify(claimsOf(jwt)));
    const signedIn = (await post({ grant_type: 'password', username: WHO,
      password: 'anything', scope: 'openid offline_access' })).json;
    note(claimsOf(signedIn.access_token).username === WHO &&
         !!signedIn.id_token && !!signedIn.refresh_token,
         'precondition: an access token names them by username');

    // The assertion of a live SAML sign-in to the same application.
    const session = authn.startSession({ set: function () {}, req: null },
                                       WHO, ['pwd'], '1', 'SAML 2.0');
    const saml = require(ROOT + '/saml/saml2').buildSamlAssertion(WHO,
      'urn:iah-client', 5, {
        // One identifier names this realm in every protocol, and it is read
        // off the request: outside one it would be another.
        issuer: claimsOf(jwt).iss, sessionIndex: session.id,
        sign: true,
        authnInstant: new Date().toISOString() });

    const real = cellSessions.confirmSubject;
    let says = { ok: true, why: '' };
    let asked = [];
    cellSessions.confirmSubject = async function (_realm, who) {
      asked.push(who);
      return says;
    };
    const chain = async function (token, type) {
      asked = [];
      const r = await post({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        requested_token_type: T + 'jwt', audience: OTHER,
        subject_token: token, subject_token_type: T + type });
      return Object.assign(r, { issued: r.status === HttpStatus.OK &&
        !!r.json.access_token, asked: asked.slice() });
    };
    for (const one of [
      ['by an access token\'s username', signedIn.access_token,
        'access_token'],
      ['by an access token\'s sub alone', jwt, 'access_token'],
      ['by an ID Token', signedIn.id_token, 'id_token'],
      ['by a refresh token', signedIn.refresh_token, 'refresh_token'],
      ['by a SAML 2.0 assertion', Buffer.from(saml).toString('base64url'),
        'saml2']]) {
      says = { ok: true, why: '' };
      const yes = await chain(one[1], one[2]);
      note(yes.issued && yes.asked.join() === person, '1. a person named ' +
        one[0] + ' is confirmed at home, once, and the grant is issued',
           yes.status + ' ' + JSON.stringify([yes.asked, yes.json])
             .slice(0, 400));
      says = { ok: false, why: 'the account is disabled at home' };
      const no = await chain(one[1], one[2]);
      note(!no.issued && no.status === HttpStatus.BAD_REQUEST &&
           no.json.error === 'invalid_request' &&
           no.asked.join() === person, '2. and is issued nothing ' +
        'where home says no', no.status + ' ' + JSON.stringify([no.asked,
          no.json]).slice(0, 400));
      says = { ok: false, unanswered: true, why: 'home cannot be reached' };
      const later = await chain(one[1], one[2]);
      note(!later.issued && later.asked.join() === person &&
           later.json.error === 'temporarily_unavailable' &&
           later.status === HttpStatus.SERVICE_UNAVAILABLE, '3. nor where ' +
        'home does not answer', later.status + ' ' + JSON.stringify([
        later.asked, later.json]).slice(0, 400));
    }

    // A SAML sign-in exchanged for a refresh token.
    const refresh = async function () {
      asked = [];
      const r = await post({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        requested_token_type: T + 'refresh_token',
        subject_token: Buffer.from(saml).toString('base64url'),
        subject_token_type: T + 'saml2' });
      return Object.assign(r, { issued: !!r.json.access_token,
                                asked: asked.slice() });
    };
    says = { ok: true, why: '' };
    const given = await refresh();
    note(given.issued && given.asked.join() === person, '4. a SAML assertion ' +
      'becomes a refresh token once home has confirmed the person',
         given.status + ' ' + JSON.stringify([given.asked, given.json])
           .slice(0, 400));
    says = { ok: false, why: 'the account is disabled at home' };
    const refused = await refresh();
    note(!refused.issued && refused.json.error === 'invalid_request' &&
         refused.asked.join() === person, '5. and not where home says no',
         refused.status + ' ' + JSON.stringify([refused.asked,
           refused.json]).slice(0, 400));

    // What changes while home is asked is seen.
    const during = async function (act, token, type) {
      cellSessions.confirmSubject = async function () {
        act();
        return { ok: true, why: '' };
      };
      return chain(token, type);
    };
    const accounts = require(ROOT + '/common/account_state');
    const off = await during(function () {
      accounts.setDisabled(WHO, true);
    }, signedIn.id_token, 'id_token');
    note(!off.issued && accounts.isDisabled(WHO), '6. a person disabled ' +
      'while home is asked is issued nothing', off.status + ' ' +
      JSON.stringify(off.json).slice(0, 400));
    accounts.setDisabled(WHO, false);
    // Disabling ended what they held: signed in again for the rest.
    const again = (await post({ grant_type: 'password', username: WHO,
      password: 'anything', scope: 'openid offline_access' })).json;
    const stats = require(ROOT + '/common/admin_stats');
    const spent = await during(function () {
      stats.revoke(claimsOf(again.id_token).jti, 'test', { by: 'the test' });
    }, again.id_token, 'id_token');
    note(!!claimsOf(again.id_token).jti && !spent.issued, '7. nor from a ' +
      'token revoked while home is asked', spent.status + ' ' +
      JSON.stringify(spent.json).slice(0, 400));

    const audiences = applications.identityAssertionAudiencesOf;
    const fresh = (await post({ grant_type: 'password', username: WHO,
      password: 'anything', scope: 'openid offline_access' })).json;
    const barred = await during(function () {
      applications.identityAssertionAudiencesOf = function () {
        return [];
      };
    }, fresh.id_token, 'id_token');
    applications.identityAssertionAudiencesOf = audiences;
    note(!barred.issued && barred.json.error === 'invalid_target', '7. nor ' +
      'for a server the client may no longer ask for', barred.status + ' ' +
      JSON.stringify(barred.json).slice(0, 400));

    // Nobody named is nobody confirmed.
    const last = (await post({ grant_type: 'password', username: WHO,
      password: 'anything', scope: 'openid offline_access' })).json;
    cellSessions.confirmSubject = async function (_realm, who) {
      asked.push(who);
      return { ok: true, why: '' };
    };
    const named = helpers.nameForSubjectOrThrow;
    helpers.nameForSubjectOrThrow = function () {
      throw new Error('the directory could not be read');
    };
    const unread = await chain(last.id_token, 'id_token');
    helpers.nameForSubjectOrThrow = named;
    note(!unread.issued && unread.status === HttpStatus.SERVICE_UNAVAILABLE,
         '8. a subject the directory cannot look up is issued nothing yet',
         unread.status + ' ' + JSON.stringify(unread.json).slice(0, 400));
    const whole = await chain(last.id_token, 'id_token');
    note(whole.issued && whole.asked.join() === person, '9. and is once it can',
         whole.status + ' ' + JSON.stringify(whole.json).slice(0, 400));
    directory.deletePerson('uid=' + WHO + ',' + directory.usersDn());
    const gone = await chain(last.id_token, 'id_token');
    note(!gone.issued && gone.json.error === 'invalid_request' &&
         helpers.nameForSubject(person) === '', '10. a person who was ' +
      'deleted is issued nothing', gone.status + ' ' +
      JSON.stringify(gone.json).slice(0, 400));
    directory.createUser(WHO, { invent: false });
    const other = await chain(last.id_token, 'id_token');
    note(!other.issued && !!helpers.subjectForName(WHO), '11. nor for ' +
      'somebody new under the same name', other.status + ' ' +
      JSON.stringify(other.json).slice(0, 400));
    cellSessions.confirmSubject = real;

    // A PERSON RENAMED AT HOME, with home's own operations and the real
    // question: they are held here under one name and called another.
    const cells = require(ROOT + '/common/cells');
    const channel = require(ROOT + '/common/cell_channel');
    const kept = { isMulti: cells.isMulti, call: channel.call };
    const ops = {};
    new cellSessions.CellSessions({ directory: function () {
      return directory;
    }, channel: function () {
      return { registerOp: function (name, act) {
        ops[name] = act;
      } };
    } }).install();
    channel.call = async function (cell, op) {
      asked.push(op + ' ' + cell);
      throw new Error('unreachable');
    };
    const MOVED = 'iah-bob';
    directory.createUser(MOVED, { invent: false });
    const held = (await post({ grant_type: 'password', username: MOVED,
      password: 'anything', scope: 'openid offline_access' })).json;
    const entry = directory.existingUserEntry(MOVED);
    const from = { peer: 'b' };
    const projection = { dn: String(entry.dn), name: MOVED, home: 'b',
      uuid: String(helpers.subjectForName(MOVED)).replace('urn:uuid:', ''),
      attributes: Object.assign({}, entry.attributes) };
    cells.isMulti = function () {
      return true;
    };
    ops['adopt-session']({ realm: '', session: { id: 'iah-session',
      user: { username: MOVED }, events: [] }, projection: projection }, from);
    ops['refresh-projection']({ realm: '', projection: Object.assign({},
      projection, { attributes: Object.assign({}, projection.attributes,
        { uid: ['iah-robert', MOVED] }) }) }, from);
    note(helpers.nameForSubject('urn:uuid:' + projection.uuid) ===
         'iah-robert' && !cellSessions.isProjected('', 'name', 'iah-robert'),
         'precondition: renamed, and held under the old name');
    for (const one of ['id_token', 'refresh_token', 'access_token']) {
      const r = await chain(held[one], one);
      note(!r.issued && r.status === HttpStatus.SERVICE_UNAVAILABLE &&
           r.asked.join() === 'subject-state b', '12. a person renamed at ' +
        'home is asked about there, by ' + one, r.status + ' ' +
        JSON.stringify([r.asked, r.json]).slice(0, 400));
    }
    cells.isMulti = kept.isMulti;
    channel.call = kept.call;
    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    process.stdout.write('\n' + process.env.IAH_MARK +
                         JSON.stringify(findings) + '\n', function () {
      process.exit(0);
    });
  });
}

async function run(t) {
  log.debug("Entering run().");
  const ran = childProcess.spawnSync(process.execPath,
    ['-e', '(' + child.toString() + ')()'],
    { cwd: path.join(__dirname, '..'), encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      env: Object.assign({}, process.env, {
        IAH_ROOT: path.join(__dirname, '..'), IAH_MARK: MARK,
        STS_HTTPS: 'false', LOG_LEVEL: 'fatal' }) });
  const said = String(ran.stdout || '').split('\n').filter(function (line) {
    return line.indexOf(MARK) === 0;
  })[0];
  t.check(!!said, 'the child reported what it found',
          String(ran.stderr || '').slice(-1500));
  JSON.parse(said ? said.slice(MARK.length) : '[]').forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'identity_assertion_home',
  describe: 'a person\'s home cell is asked before a grant for another ' +
            'server is issued, whatever token names them',
  run: run
};
