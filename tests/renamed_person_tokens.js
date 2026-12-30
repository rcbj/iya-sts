// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/renamed_person_tokens.js
//
// A TOKEN IS ABOUT ITS SUBJECT, WHATEVER THEY ARE CALLED NOW.
//
// A person is renamed after they were issued tokens, and somebody else is
// then created under the old name.
//
//   1. What is exchanged or refreshed from those tokens names the person by
//      the name they have now, and introspection says it too.
//   2. So it does while the old name is another person's, who is disabled:
//      their account decides nothing about it.
//   3. The person themselves disabled, or deleted, nothing is issued, though
//      the other's account is in order.
//   4. A directory that cannot be read is no answer: 503, and the same
//      request is answered afterwards.
//   5. An actor_token is read the same way.
//   6. A GNAP grant's owner: continued, rotated and derived from under the
//      name they have now, and not for somebody deleted, disabled, or whose
//      home cell does not answer.
//
// In a CHILD PROCESS serving the stack on a loopback port.

const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'renamed_person_tokens',
  level: process.env.LOG_LEVEL || 'info' });

const MARK = 'RPT-FINDINGS ';

function child() {
  const ROOT = process.env.RPT_ROOT;
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  (async function () {
    const app = require(ROOT + '/common/app');
    require(ROOT + '/common/protocol_stack');
    const applications = require(ROOT + '/common/applications');
    const accountState = require(ROOT + '/common/account_state');
    const directory = require(ROOT + '/ldap/ldap_server');
    const helpers = require(ROOT + '/common/helpers');
    const HttpStatus = require(ROOT + '/common/http_status');
    const server = require('http').createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const at = 'http://127.0.0.1:' + server.address().port;
    const T = 'urn:ietf:params:oauth:token-type:';
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const SECRET = 'rpt-confidential-secret-0123456789abcdef';
    ['rpt-one', 'rpt-two'].forEach(function (id) {
      const made = applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'], fields: { oauthClientId: id,
          oauthClientSecret: SECRET,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthRedirectUri: ['https://' + id + '.example/cb'],
          oauthAllowedScope: ['openid', 'offline_access'],
          oauthGlobalConsent: ['openid', 'offline_access'],
          oauthGrantType: ['password', 'refresh_token', EXCHANGE] } });
      note(made && made.ok, 'precondition: ' + id,
           JSON.stringify(made).slice(0, 300));
    });
    const send = async function (to, form) {
      const res = await fetch(at + to, { method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(Object.assign({ client_id: 'rpt-one',
          client_secret: SECRET }, form)).toString() });
      const text = await res.text();
      return { status: res.status, json: text ? JSON.parse(text) : {},
               text: res.status + ' ' + text.slice(0, 250) };
    };
    const claims = function (r) {
      return r.json.access_token ? JSON.parse(Buffer.from(
        r.json.access_token.split('.')[1], 'base64url').toString()) : {};
    };
    const exchange = function (tokens, kind, extra) {
      return send('/oauth2/token', Object.assign({ grant_type: EXCHANGE,
        subject_token: tokens[kind], subject_token_type: T + kind,
        audience: 'rpt-two' }, extra));
    };

    // Only somebody with Admin Write may change a sign-in name.
    directory.createUser('rpt-operator', { invent: false });
    require(ROOT + '/admin-ui/admin_rbac').grant('rpt-operator', 'write',
      { via: 'test', actor: 'test' });
    const operator = directory.objectFor('rpt-operator').entry.dn;
    const rename = function (was, now) {
      const r = directory.performOperation('modifyDN', {
        dn: directory.objectFor(was).entry.dn, boundDn: operator,
        channel: 'ldaps', newRdn: 'uid=' + now, newSuperior: '',
        deleteOldRdn: true });
      note(r && r.ok !== false && helpers.subjectForName(now),
           'precondition: ' + was + ' is renamed', JSON.stringify(r)
             .slice(0, 200));
    };
    const signedIn = async function (name) {
      directory.createUser(name, { invent: false });
      const r = await send('/oauth2/token', { grant_type: 'password',
        username: name, password: 'x', scope: 'openid offline_access' });
      return Object.assign({ sub: helpers.subjectForName(name) }, r.json);
    };
    const disable = function (name) {
      accountState.setDisabled(name, true, { actor: 'test', via: 'test' });
      note(accountState.isDisabled(name), 'precondition: ' + name +
           ' is disabled');
    };
    const KINDS = ['access_token', 'id_token', 'refresh_token'];

    // --- 1 and 2.
    const ann = await signedIn('rpt-ann');
    let r = await exchange(ann, 'access_token');
    note(claims(r).username === 'rpt-ann', '1. before a rename an exchange ' +
         'names the person (the control)', r.text);
    rename('rpt-ann', 'rpt-anna');
    const about = async function (what) {
      for (const kind of KINDS) {
        const got = await exchange(ann, kind);
        note(claims(got).sub === ann.sub &&
             claims(got).username === 'rpt-anna', what + ', the ' + kind +
             ' exchanged names its person by their name now',
             claims(got).username + ' ' + got.text);
      }
      const seen = await send('/oauth2/introspect',
                              { token: ann.access_token });
      note(seen.json.active && seen.json.sub === ann.sub &&
           seen.json.username === 'rpt-anna', what +
           ', and so does introspection', seen.text);
    };
    await about('1. after a rename');
    directory.createUser('rpt-ann', { invent: false });
    note(helpers.subjectForName('rpt-ann') !== ann.sub,
         'precondition: the old name is somebody else\'s');
    await about('2. with the old name somebody else\'s');
    disable('rpt-ann');
    await about('2. with that other person disabled');
    r = await send('/oauth2/token', { grant_type: 'refresh_token',
                                      refresh_token: ann.refresh_token });
    note(claims(r).sub === ann.sub && claims(r).username === 'rpt-anna',
         '2. and a refresh is about its own person', r.text);

    // --- 4.
    const lookup = helpers.nameForSubjectOrThrow;
    helpers.nameForSubjectOrThrow = function () {
      throw new Error('the directory cannot be read');
    };
    r = await exchange(ann, 'access_token');
    helpers.nameForSubjectOrThrow = lookup;
    note(!r.json.access_token && r.status === HttpStatus.SERVICE_UNAVAILABLE &&
         r.json.error === 'temporarily_unavailable', '4. nobody is named ' +
         'from a directory that cannot be read', r.text);
    r = await exchange(ann, 'access_token');
    note(claims(r).username === 'rpt-anna', '4. and the same request is ' +
         'answered when it can', r.text);

    // --- 5.
    // With a token of the actor's addressed to the client that presents it.
    const cat = await signedIn('rpt-cat');
    const own = await exchange(cat, 'access_token', { audience: 'rpt-one' });
    const acting = { actor_token: own.json.access_token,
                     actor_token_type: T + 'access_token' };
    r = await exchange(ann, 'access_token', acting);
    note(r.json.access_token && claims(r).act &&
         claims(r).act.sub === cat.sub, '5. somebody acts for the person ' +
         '(the control)', r.text);
    rename('rpt-cat', 'rpt-cath');
    directory.createUser('rpt-cat', { invent: false });
    const judged = [];
    const isDisabled = accountState.disabledState;
    accountState.disabledState = function (name) {
      judged.push(String(name));
      return isDisabled.apply(accountState, arguments);
    };
    r = await exchange(ann, 'access_token', acting);
    accountState.disabledState = isDisabled;
    note(r.json.access_token && claims(r).act.sub === cat.sub &&
         judged.indexOf('rpt-cat') < 0, '5. renamed, they still do, and ' +
         'whoever has their old name is not asked about', judged.join() +
         ' ' + r.text);
    const sessionsOfCells = require(ROOT + '/common/cell_sessions');
    const homeSays = sessionsOfCells.confirmSubject;
    sessionsOfCells.confirmSubject = async function (realm, who) {
      return String(who).indexOf(cat.sub.slice(9)) >= 0
        ? { ok: false, unanswered: true, why: 'silent' } : { ok: true };
    };
    r = await exchange(ann, 'access_token', acting);
    sessionsOfCells.confirmSubject = homeSays;
    note(!r.json.access_token && r.status === HttpStatus.SERVICE_UNAVAILABLE &&
         r.json.error_description === 'silent', '5. an actor whose home ' +
         'does not answer does not act', r.text);
    helpers.nameForSubjectOrThrow = function (sub) {
      if (sub === cat.sub) {
        throw new Error('the directory cannot be read');
      }
      return lookup(sub);
    };
    r = await exchange(ann, 'access_token', acting);
    note(!r.json.access_token && r.status === HttpStatus.SERVICE_UNAVAILABLE,
         '5. an actor who cannot be read does not act', r.text);
    helpers.nameForSubjectOrThrow = function (sub) {
      return sub === cat.sub ? '' : lookup(sub);
    };
    r = await exchange(ann, 'access_token', acting);
    helpers.nameForSubjectOrThrow = lookup;
    note(!r.json.access_token && r.json.error === 'invalid_request',
         '5. nor one who is nobody now', r.text);

    // --- 3.
    const refusedFor = async function (tokens, what) {
      for (const kind of KINDS) {
        const got = await exchange(tokens, kind);
        note(!got.json.access_token && got.status === HttpStatus.BAD_REQUEST,
             '3. ' + what + ', nothing is issued from the ' + kind, got.text);
      }
      const renewed = await send('/oauth2/token', {
        grant_type: 'refresh_token', refresh_token: tokens.refresh_token });
      note(!renewed.json.access_token, '3. ' + what + ', nor a refresh',
           renewed.text);
    };
    for (const how of ['disabled', 'deleted']) {
      const old = 'rpt-' + how;
      const them = await signedIn(old);
      rename(old, old + '-now');
      directory.createUser(old, { invent: false });
      note((await exchange(them, 'access_token')).json.access_token,
           'precondition: ' + old + '\'s token is good');
      if (how === 'disabled') {
        disable(old + '-now');
      } else {
        directory.deletePerson(directory.objectFor(old + '-now').entry.dn);
      }
      note(!accountState.isDisabled(old), 'precondition: whoever has the ' +
           'old name is in order');
      await refusedFor(them, 'a renamed person ' + how);
    }

    // --- 6. GNAP.
    const nodeCrypto = require('crypto');
    const store = require(ROOT + '/gnap/gnap_store');
    const cellSessions = require(ROOT + '/common/cell_sessions');
    require(ROOT + '/common/config').setOverride('gnap.continueWaitS', 0);
    const minted = [];
    const engine = require(ROOT + '/tests/gnap_grant_ends')
      .engineOver({ minting: null });
    engine.deps.tokens = Object.assign({}, engine.deps.tokens, {
      mint: async function (format, model, about) {
        minted.push(Object.assign({ username: about.username }, model));
        return { value: 'minted-' + nodeCrypto.randomUUID() };
      } });
    const jwk = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
      .publicKey.export({ format: 'jwk' });
    const key = { proof: 'httpsig',
                  jwk: Object.assign(jwk, { alg: 'ES256', kid: 'k' }) };
    const req = { method: 'POST', headers: {}, query: {},
                  get: function () { return ''; } };
    const session = function (name) {
      return { id: 's-' + name, user: { username: name,
        sub: helpers.subjectForName(name) }, events: [] };
    };
    const granted = function (name) {
      const grant = store.newGrant({ state: 'pending', decision: {
        approved: true, subject: false, tokens: [{ bearer: true,
          access: [{ type: 'photos', actions: ['read'] }] }] },
        request: { tokens: [], multiple: false },
        client: { identifier: 'app', key: key },
        grantEndpoint: 'https://sts.test/gnap' });
      grant.ro = engine.resourceOwnerOf(name, session(name));
      store.issueContinuation(grant);
      return store.saveGrant(grant, 'made');
    };
    const go = async function (grant) {
      minted.length = 0;
      const said = await engine.continueAccepted(req, { grant: grant,
        body: { json: {}, hadContent: false } });
      const last = minted[minted.length - 1] || {};
      return { ok: said.ok && !!minted.length, status: said.status,
               code: said.errorCode, sub: last.sub, username: last.username,
               text: JSON.stringify([said, last]).slice(0, 300) };
    };
    const dana = 'rpt-dana';
    directory.createUser(dana, { invent: false });
    const danaSub = helpers.subjectForName(dana);
    r = await go(granted(dana));
    note(r.ok && r.sub === danaSub && r.username === dana, '6. a GNAP grant ' +
         'continues for its owner (the control)', r.text);
    const waiting = granted(dana);
    // One stored before the grant kept its owner's subject.
    const older = granted(dana);
    delete older.ro.sub;
    const issued = store.putToken({ jti: store.handle(16),
      format: 'macaroon', grantId: older.id, instanceId: 'app', key: key,
      access: [], iat: 1, username: dana, sub: danaSub, revoked: false,
      exp: Math.floor(Date.now() / 1000) + 600 }, 'rpt-older');
    store.saveToken(issued);
    older.tokens = [issued.jti];
    store.saveGrant(older, 'issued');
    rename(dana, 'rpt-dan');
    directory.createUser(dana, { invent: false });
    disable(dana);
    r = await go(waiting);
    note(r.ok && r.sub === danaSub && r.username === 'rpt-dan', '6. renamed, ' +
         'and their old name somebody else\'s, it is still about them',
         r.text);
    r = await go(older);
    note(r.ok && r.sub === danaSub && r.username === 'rpt-dan', '6. and so ' +
         'is one that remembers its owner only by a token it issued', r.text);
    const turn = async function (name, sub) {
      const grant = granted(name);
      const record = store.putToken({ jti: store.handle(16),
        format: 'macaroon', grantId: grant.id, instanceId: 'app',
        flags: ['bearer'], key: key, access: [], iat: 1, username: dana,
        sub: sub, exp: Math.floor(Date.now() / 1000) + 600, revoked: false },
                                    'the-token-' + nodeCrypto.randomUUID());
      const manage = store.issueManagement(record);
      store.saveToken(record);
      minted.length = 0;
      const said = await engine.manageToken(Object.assign({}, req,
        { token: manage }), record.manageHandle);
      const last = minted[minted.length - 1] || {};
      return { ok: said.ok && !!minted.length, code: said.errorCode,
               status: said.status, username: last.username, sub: last.sub,
               text: JSON.stringify([said, last]).slice(0, 300) };
    };
    r = await turn('rpt-dan', danaSub);
    note(r.ok && r.sub === danaSub && r.username === 'rpt-dan', '6. and a ' +
         'token of it is rotated for them', r.text);

    // Whether a grant or a token still stands, asked at each use.
    const revocation = require(ROOT + '/gnap/gnap_revocation');
    const problems = function (name, sub) {
      const grant = granted('rpt-dan');
      grant.ro = { username: name, sub: sub };
      return [revocation.grantProblem(grant), revocation.tokenProblem({
        jti: 'rpt-none', username: name, sub: sub, exp:
          Math.floor(Date.now() / 1000) + 600 })].map(function (one) {
        return one && /owner|disabled/i.test(one.code + one.why)
          ? String(one.code) : 'none';
      }).join();
    };
    note(accountState.isDisabled(dana) &&
         problems(dana, danaSub) === 'none,none', '6. nothing is held ' +
         'against either because of whoever has its owner\'s old name',
         problems(dana, danaSub));
    note(problems(dana, helpers.subjectForName(dana)).indexOf('none') < 0,
         '6. where the owner is the one disabled, both end',
         problems(dana, helpers.subjectForName(dana)));
    helpers.nameForSubjectOrThrow = function () {
      throw new Error('the directory cannot be read');
    };
    const unknown = problems(dana, danaSub);
    helpers.nameForSubjectOrThrow = lookup;
    note(unknown === 'STS-GNAP-0914,STS-GNAP-0914', '6. and neither is ' +
         'taken to stand while the owner cannot be read', unknown);

    // Another of the doors a grant goes on through: a token derived from
    // one, a grant modified, and one opened with a verified assertion.
    const original = 'rpt-original';
    store.saveToken(store.putToken({ jti: store.handle(16),
      format: 'macaroon', grantId: 'rpt-gone', instanceId: 'app', key: key,
      aud: [], access: [], iat: 1, username: dana, sub: danaSub,
      revoked: false, exp: Math.floor(Date.now() / 1000) + 600 }, original));
    const modified = [];
    engine.modifyGrant = async function () {
      modified.push(1);
      return { ok: true };
    };
    const trusted = applications.createApplication({
      identifier: 'rpt-trusted', kind: 'gnap-client', protocols: ['gnap'],
      fields: { gnapSkipInteraction: 'TRUE' } });
    note(trusted && trusted.ok, 'precondition: rpt-trusted',
         JSON.stringify(trusted).slice(0, 300));
    const create = function (name) {
      const own = require(ROOT + '/tests/gnap_grant_ends')
        .engineOver({ minting: null });
      own.deps.rights = require(ROOT + '/gnap/gnap_rights');
      own.deps.proof = Object.assign({}, own.deps.proof, {
        readBody: function () {
          return { ok: true, hadContent: true, json: { client: 'rpt-trusted',
            subject: { sub_id_formats: ['opaque'] },
            interact: { start: ['redirect'] } } };
        } });
      own.deps.subject = Object.assign({}, own.deps.subject, {
        resolveUser: function () {
          return { ok: true, username: name, verified: true };
        } });
      own.identifyCaller = async function () {
        return { ok: true, app: applications.get('rpt-trusted'),
          created: false, instanceId: 'rpt-instance', classId: null,
          display: { name: 'rpt-trusted', declared: [] },
          descriptor: { proof: { method: 'httpsig' }, value: null,
                        identity: 'rpt-key', format: 'reference' } };
      };
      return own.createGrant(Object.assign({}, req, { protocol: 'https',
        get: function () { return 'as.example'; },
        headers: { host: 'as.example' } }), null);
    };
    const confirm = cellSessions.confirmSubject;
    const home = function (answer) {
      cellSessions.confirmSubject = async function () {
        return answer;
      };
    };
    // How the owner stands is not for somebody who shows no key.
    const proves = engine.deps.proof;
    const homesAsked = [];
    cellSessions.confirmSubject = async function (realm, who) {
      homesAsked.push(who);
      return { ok: false, why: 'disabled' };
    };
    engine.deps.proof = Object.assign({}, proves, {
      verifyRequestOnce: async function () {
        return { ok: false, status: HttpStatus.UNAUTHORIZED,
                 errorCode: 'RPT-PROOF', why: 'no proof',
                 gnapError: 'invalid_client' };
      } });
    r = await turn('rpt-dan', danaSub);
    note(!r.ok && !homesAsked.length && !/disabled/.test(r.text), '6. ' +
         'without a proof of its key a rotation is told nothing of the owner',
         homesAsked.join() + ' ' + r.text);
    engine.deps.proof = proves;
    r = await turn('rpt-dan', danaSub);
    cellSessions.confirmSubject = confirm;
    note(!r.ok && homesAsked.length, '6. and with one it is refused for them',
         r.text);
    for (const one of [
      ['does not answer', { ok: false, unanswered: true, why: 'silent' },
       HttpStatus.SERVICE_UNAVAILABLE],
      ['refuses', { ok: false, why: 'disabled' }, HttpStatus.UNAUTHORIZED]]) {
      home(one[1]);
      const held = granted('rpt-dan');
      r = await go(held);
      note(!r.ok && r.code === 'STS-CELL-0056' && r.status === one[2],
           '6. where their home cell ' + one[0] + ' it does not continue',
           r.text);
      const turned = await turn('rpt-dan', danaSub);
      note(!turned.ok && turned.code === 'STS-CELL-0056' &&
           turned.status === one[2], '6. nor is a token of it rotated',
           turned.text);
      const shared = await engine.deriveToken(req,
        granted('rpt-dan'), { identifier: 'rs',
        fields: {} }, { existingAccessToken: original, tokens: [] });
      note(shared.errorCode === 'STS-CELL-0056' && shared.status === one[2],
           '6. nor another derived from it', JSON.stringify(shared));
      const more = await engine.continueAccepted(Object.assign({}, req,
        { method: 'PATCH' }), { grant: held, body: { json: {},
        hadContent: true } });
      note(more.errorCode === 'STS-CELL-0056' && !modified.length, '6. nor ' +
           'is it modified', JSON.stringify(more).slice(0, 200));
      const opened = await create('rpt-dan');
      note(!opened.ok && opened.errorCode === 'STS-CELL-0056' &&
           opened.gnapError === 'request_denied', '6. nor one opened with ' +
           'an assertion about them', JSON.stringify(opened).slice(0, 200));
      cellSessions.confirmSubject = confirm;
      const again = await engine.deriveToken(req,
        granted('rpt-dan'), { identifier: 'rs',
        fields: {} }, { existingAccessToken: original, tokens: [] });
      note(again.errorCode !== 'STS-CELL-0056' &&
           store.tokenByValue(original).username === 'rpt-dan', '6. each ' +
           'of which goes on once it does: a derived token, under the ' +
           'name they have now', JSON.stringify(again).slice(0, 200));
      await engine.continueAccepted(Object.assign({}, req,
        { method: 'PATCH' }), { grant: held, body: { json: {},
        hadContent: true } });
      note(modified.length === 1, '6. a modification');
      modified.length = 0;
      const made = await create('rpt-dan');
      note(made.ok, '6. and a new grant', JSON.stringify(made.why ||
        made.errorCode || made.ok));
      r = await go(held);
      note(r.ok, '6. and it goes on once home confirms them', r.text);
    }
    helpers.nameForSubjectOrThrow = function () {
      throw new Error('the directory cannot be read');
    };
    const unread = granted('rpt-dan');
    r = await go(unread);
    helpers.nameForSubjectOrThrow = lookup;
    note(!r.ok && r.code === 'STS-GNAP-0914' &&
         r.status === HttpStatus.SERVICE_UNAVAILABLE, '6. nor for an owner ' +
         'who cannot be read', r.text);
    const last = granted('rpt-dan');
    directory.deletePerson(directory.objectFor('rpt-dan').entry.dn);
    directory.createUser('rpt-dan', { invent: false });
    r = await go(last);
    note(!r.ok, '6. nor for one deleted, though the name is in use again',
         r.text);
    r = await turn('rpt-dan', danaSub);
    note(!r.ok && r.code === 'STS-GNAP-0914', '6. nor is their token rotated',
         r.text);
    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    process.stdout.write('\n' + process.env.RPT_MARK +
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
        RPT_ROOT: path.join(__dirname, '..'), RPT_MARK: MARK,
        STS_HTTPS: 'false', LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal' }) });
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
  name: 'renamed_person_tokens',
  describe: 'a token is about its subject, whatever they are called now and ' +
            'whoever has their old name',
  run: run
};
