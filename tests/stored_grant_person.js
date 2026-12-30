// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/stored_grant_person.js
//
// A GRANT REDEEMED LATER IS ABOUT THE PERSON IT WAS MADE FOR.
//
// An authorization code, a device code, a CIBA request and a credential
// offer are made at one moment and redeemed at another.
//
//   1. Redeemed, each is about its person.
//   2. Renamed since, and their old name somebody else's, it is still about
//      them, by the name they have now.
//   3. It waits for their home cell: 503 while that does not answer, and the
//      same grant is good afterwards (a code is spent by being presented,
//      and another is); refused where home refuses.
//   4. It waits for a directory that cannot be read, and is refused for
//      somebody deleted, though their name is in use again.
//   5. A CIBA request waits for the person it was made for, not for whoever
//      has their name when it is answered.
//   6. A refresh asks for consent under the name they have now, and
//      introspection says nothing it could not read.
//   7. So for a CIBA push, which no request of the client's asks for, and for
//      what a refresh token presented for something else stands on.
//
// In a CHILD PROCESS serving the stack on a loopback port.

const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'stored_grant_person',
  level: process.env.LOG_LEVEL || 'info' });

const MARK = 'SGP-FINDINGS ';

function child() {
  const ROOT = process.env.SGP_ROOT;
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  (async function () {
    const app = require(ROOT + '/common/app');
    require(ROOT + '/common/protocol_stack');
    const applications = require(ROOT + '/common/applications');
    const authn = require(ROOT + '/authn/authn');
    const cellSessions = require(ROOT + '/common/cell_sessions');
    const ciba = require(ROOT + '/oauth-oidc/ciba');
    const config = require(ROOT + '/common/config');
    const consent = require(ROOT + '/common/consent');
    const device = require(ROOT + '/oauth-oidc/device_authorization');
    const directory = require(ROOT + '/ldap/ldap_server');
    const helpers = require(ROOT + '/common/helpers');
    const stats = require(ROOT + '/common/admin_stats');
    const offers = require(ROOT + '/oid4vc/vc_offers');
    const LATER = 503;
    const REFUSED = 400;
    config.setOverride('oauth2.ciba', true);
    config.setOverride('oauth2.deviceAuthorization', true);
    const server = require('http').createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const at = 'http://127.0.0.1:' + server.address().port;
    const G = 'urn:ietf:params:oauth:grant-type:';
    const CIBA = 'urn:openid:params:grant-type:ciba';
    const CB = 'https://sgp.example/cb';
    const SECRET = 'sgp-confidential-secret-0123456789abcdef';
    const made = applications.createApplication({ identifier: 'sgp-client',
      protocols: ['oauth2', 'oidc'], fields: { oauthClientId: 'sgp-client',
        oauthClientSecret: SECRET,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthRedirectUri: [CB], oauthAllowedScope: ['openid',
                                                    'offline_access'],
        oauthGlobalConsent: ['openid', 'offline_access'],
        oauthGrantType: ['authorization_code', 'refresh_token', 'password',
                         G + 'device_code', G + 'pre-authorized_code',
                         CIBA],
        oauthBackchannelTokenDeliveryMode: 'poll' } });
    note(made && made.ok, 'precondition: sgp-client',
         JSON.stringify(made).slice(0, 300));
    const send = async function (to, form) {
      const res = await fetch(at + to, { method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(Object.assign({ client_id: 'sgp-client',
          client_secret: SECRET }, form)).toString() });
      const text = await res.text();
      const json = text ? JSON.parse(text) : {};
      const token = json.access_token
        ? JSON.parse(Buffer.from(json.access_token.split('.')[1],
                                 'base64url').toString()) : {};
      return { status: res.status, json: json, sub: token.sub,
               username: token.username,
               text: res.status + ' ' + text.slice(0, 250) };
    };
    directory.createUser('sgp-operator', { invent: false });
    require(ROOT + '/admin-ui/admin_rbac').grant('sgp-operator', 'write',
      { via: 'test', actor: 'test' });
    const operator = directory.objectFor('sgp-operator').entry.dn;
    const rename = function (was, now) {
      const r = directory.performOperation('modifyDN', {
        dn: directory.objectFor(was).entry.dn, boundDn: operator,
        channel: 'ldaps', newRdn: 'uid=' + now, newSuperior: '',
        deleteOldRdn: true });
      note(r && r.ok !== false && helpers.subjectForName(now),
           'precondition: ' + was + ' is renamed',
           JSON.stringify(r).slice(0, 200));
    };

    // Each makes a grant for a person and answers how it is redeemed.
    const facts = { acr: '1', amr: ['pwd'],
                    authTime: Math.floor(Date.now() / 1000) };
    const waiting = function (name) {
      return ciba.create({ clientId: 'sgp-client', username: name,
        scope: 'openid', mode: 'poll', base: at });
    };
    const KINDS = {
      'authorization code': async function (name) {
        const jar = {};
        const take = function (header, said) {
          [].concat(said).forEach(function (line) {
            const m = /^([^=;]+)=([^;]*)/.exec(String(line));
            if (m && /^set-cookie$/i.test(header)) {
              jar[m[1]] = m[2];
            }
          });
        };
        const res = { headersSent: false, append: take, set: take,
          setHeader: take, getHeader: function () { return undefined; },
          req: { headers: {}, query: {},
                 get: function () { return ''; } } };
        res.req.res = res;
        authn.startSession(res, name, ['pwd'], '1', 'the test',
                           { request: res.req });
        const said = await fetch(at + '/oauth2/authorize?' +
          new URLSearchParams({ client_id: 'sgp-client', nonce: 'n',
            response_type: 'code', redirect_uri: CB, scope: 'openid',
            state: 's', prompt: 'none', code_challenge_method: 'S256',
            code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM' }),
          { redirect: 'manual', headers: { cookie: Object.keys(jar)
            .map(function (one) {
              return one + '=' + jar[one];
            }).join('; ') } });
        const to = String(said.headers.get('location') || CB);
        return { grant_type: 'authorization_code', redirect_uri: CB,
          code: new URL(to).searchParams.get('code') || 'none: ' + to,
          code_verifier: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk' };
      },
      'device code': async function (name) {
        const record = device.create('sgp-client', 'sgp-client', 'openid',
                                     '');
        const said = await device.answer(record.userCode, name, true, facts);
        note(said.ok, 'precondition: a device is approved by ' + name,
             said.why);
        return { grant_type: G + 'device_code',
                 device_code: record.deviceCode };
      },
      'CIBA request': async function (name) {
        const request = waiting(name);
        const said = await ciba.answer(request.record.id, name, true, facts);
        note(said.ok, 'precondition: a CIBA request is approved by ' + name,
             said.why);
        return { grant_type: CIBA, auth_req_id: request.record.id };
      },
      'credential offer': async function (name) {
        const code = 'sgp-offer-' + require('crypto').randomUUID();
        offers.preAuthorizedCodes.set(code, { configurationIds: [],
          txCodeDigest: '', txCodeFailures: 0, sessionId: '',
          user: helpers.userFor(name), deferred: false, signingAlg: '',
          expires: Date.now() + 60000 });
        return { grant_type: G + 'pre-authorized_code',
                 'pre-authorized_code': code };
      }
    };
    const redeem = function (form) {
      return send('/oauth2/token', form);
    };
    const confirm = cellSessions.confirmSubject;
    const lookup = helpers.nameForSubjectOrThrow;
    let n = 0;
    for (const kind of Object.keys(KINDS)) {
      n += 1;
      const was = 'sgp-was-' + n;
      const now = 'sgp-now-' + n;
      directory.createUser(was, { invent: false });
      const sub = helpers.subjectForName(was);
      let r = await redeem(await KINDS[kind](was));
      note(r.sub === sub && r.username === was, '1. the ' + kind + ' is ' +
           'about its person (the control)', r.text);
      // A code is spent by being presented, whatever came of it, so each of
      // its requests has one of its own.
      const own = [await KINDS[kind](was)];
      if (kind === 'authorization code') {
        own.push(await KINDS[kind](was), await KINDS[kind](was));
      }
      const held = function () {
        return own.length > 1 ? own.shift() : own[0];
      };
      const refused = await KINDS[kind](was);
      const deleted = await KINDS[kind](was);
      rename(was, now);
      directory.createUser(was, { invent: false });

      // --- 3 and 4, then 2 with the same grant.
      const whom = [];
      cellSessions.confirmSubject = async function (realm, who) {
        whom.push(who);
        return { ok: false, unanswered: true, why: 'silent' };
      };
      r = await redeem(held());
      note(!r.json.access_token && r.status === LATER &&
           r.json.error === 'temporarily_unavailable' &&
           whom.length === 1 && whom[0].indexOf(sub.slice(9)) >= 0,
           '3. the ' + kind + ' waits for its person\'s home', whom.join() +
           ' ' + r.text);
      cellSessions.confirmSubject = async function () {
        return { ok: false, why: 'home did not confirm' };
      };
      r = await redeem(refused);
      note(!r.json.access_token && r.status === REFUSED &&
           r.json.error === 'invalid_grant', '3. and the ' + kind +
           ' is nothing where home refuses', r.text);
      cellSessions.confirmSubject = confirm;
      helpers.nameForSubjectOrThrow = function () {
        throw new Error('the directory cannot be read');
      };
      r = await redeem(held());
      helpers.nameForSubjectOrThrow = lookup;
      note(!r.json.access_token && r.status === LATER, '4. the ' + kind +
           ' waits for a directory that cannot be read', r.text);
      // A poll sent at once would be told to slow down.
      const later = Date.now;
      Date.now = function () {
        return later() + 20000;
      };
      const recorded = [];
      const record = stats.recordAuthentication;
      stats.recordAuthentication = function (event) {
        recorded.push(String(event.presented));
        return record.apply(stats, arguments);
      };
      r = await redeem(held());
      Date.now = later;
      stats.recordAuthentication = record;
      note(recorded.indexOf(was) < 0, '2. and nothing is recorded under ' +
           'the old name of whom the ' + kind + ' is about', recorded.join());
      note(r.sub === sub && r.username === now, '2. the ' + kind + ' of ' +
           'somebody renamed is about them, by the name they have now',
           r.username + ' ' + r.text);
      directory.deletePerson(directory.objectFor(now).entry.dn);
      directory.createUser(now, { invent: false });
      r = await redeem(deleted);
      note(!r.json.access_token && r.status === REFUSED &&
           r.json.error === 'invalid_grant', '4. the ' + kind + ' of ' +
           'somebody deleted is nothing, though their name is in use', r.text);
    }

    // --- 5.
    directory.createUser('sgp-eve', { invent: false });
    const mine = waiting('sgp-eve');
    note(ciba.pendingFor('sgp-eve').length === 1, '5. a request waits for ' +
         'its person (the control)');
    rename('sgp-eve', 'sgp-evelyn');
    directory.createUser('sgp-eve', { invent: false });
    note(!ciba.pendingFor('sgp-eve').length &&
         ciba.pendingFor('sgp-evelyn').length === 1, '5. renamed, it waits ' +
         'for them and not for whoever has the name');
    let said = await ciba.answer(mine.record.id, 'sgp-eve', true, facts);
    note(!said.ok, '5. who cannot answer it', JSON.stringify(said)
      .slice(0, 200));
    said = await ciba.answer(mine.record.id, 'sgp-evelyn', true, facts);
    note(said.ok, '5. and they can', said.why);

    // --- 6.
    directory.createUser('sgp-ivy', { invent: false });
    const ivy = (await send('/oauth2/token', { grant_type: 'password',
      username: 'sgp-ivy', password: 'x', scope: 'openid offline_access' }))
      .json;
    rename('sgp-ivy', 'sgp-iva');
    directory.createUser('sgp-ivy', { invent: false });
    const askedOf = [];
    const refusal = consent.refreshRefusal;
    consent.refreshRefusal = function (about) {
      askedOf.push(about.username);
      return refusal.apply(consent, arguments);
    };
    let r = await send('/oauth2/token', { grant_type: 'refresh_token',
      refresh_token: ivy.refresh_token });
    consent.refreshRefusal = refusal;
    note(r.json.access_token && askedOf.length &&
         askedOf.every(function (one) { return one === 'sgp-iva'; }),
         '6. a refresh asks for the consent of its person, by their name now',
         askedOf.join() + ' ' + r.text);
    const newer = r.json;
    r = await send('/oauth2/introspect', { token: newer.access_token });
    note(r.json.active === true && r.json.username === 'sgp-iva', '6. ' +
         'introspection names them (the control)', r.text);
    helpers.nameForSubjectOrThrow = function () {
      throw new Error('the directory cannot be read');
    };
    r = await send('/oauth2/introspect', { token: newer.access_token });
    const renewed = await send('/oauth2/token', {
      grant_type: 'refresh_token', refresh_token: newer.refresh_token });
    helpers.nameForSubjectOrThrow = lookup;
    note(r.status === LATER && r.json.active === undefined, '6. and answers ' +
         'nothing from a directory that cannot be read', r.text);
    note(renewed.status === LATER && !renewed.json.access_token, '6. nor is ' +
         'anything refreshed from one', renewed.text);
    r = await send('/oauth2/token', { grant_type: 'refresh_token',
      refresh_token: newer.refresh_token });
    note(r.json.access_token, '6. and that refresh token is good after',
         r.text);

    // --- 7. The doors with no request of the client's.
    const server_ = require(ROOT + '/oauth-oidc/oauth2').OAuth2Server;
    const engine = new server_(server_.defaultDeps());
    directory.createUser('sgp-gus', { invent: false });
    const gusSub = helpers.subjectForName('sgp-gus');
    const pushed = async function () {
      const request = waiting('sgp-gus');
      await ciba.answer(request.record.id, 'sgp-gus', true, facts);
      return Object.assign({}, ciba.byHandle
        ? ciba.byHandle(request.record.key) : request.record,
        { base: at, authReqId: request.record.id, approval: facts });
    };
    const push = async function (record) {
      try {
        const body = await engine.cibaPushTokens(record);
        return JSON.parse(Buffer.from(body.access_token.split('.')[1],
                                      'base64url').toString());
      } catch (e) {
        return { refused: e.message };
      }
    };
    const record = await pushed();
    let to = await push(record);
    note(to.sub === gusSub && to.username === 'sgp-gus', '7. a CIBA push is ' +
         'about its person (the control)', JSON.stringify(to).slice(0, 300));
    rename('sgp-gus', 'sgp-august');
    directory.createUser('sgp-gus', { invent: false });
    to = await push(record);
    note(to.sub === gusSub && to.username === 'sgp-august', '7. and still ' +
         'is once they are renamed', JSON.stringify(to).slice(0, 300));
    cellSessions.confirmSubject = async function () {
      return { ok: false, unanswered: true, why: 'silent' };
    };
    to = await push(record);
    cellSessions.confirmSubject = confirm;
    note(to.refused === 'silent', '7. and nothing is pushed without their ' +
         'home', JSON.stringify(to).slice(0, 300));
    const standing = function () {
      return engine.refreshStandingRefusal({ typ: 'Refresh', sub: gusSub,
        username: 'sgp-gus', client_id: 'sgp-client', scope: 'openid',
        grant_type: 'password', iat: facts.authTime,
        jti: 'sgp-standing' }, { headers: {}, get: function () {
        return '';
      } }, {}, 'sgp-client');
    };
    askedOf.length = 0;
    consent.refreshRefusal = function (about) {
      askedOf.push(about.username);
      return null;
    };
    standing();
    helpers.nameForSubjectOrThrow = function () {
      throw new Error('the directory cannot be read');
    };
    const unread = standing();
    helpers.nameForSubjectOrThrow = lookup;
    consent.refreshRefusal = refusal;
    note(askedOf.join() === 'sgp-august' && unread &&
         unread.error === 'temporarily_unavailable', '7. what a refresh ' +
         'token stands on is asked for its person, and of a directory that ' +
         'can be read', askedOf.join() + ' ' + JSON.stringify(unread));
    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    process.stdout.write('\n' + process.env.SGP_MARK +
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
        SGP_ROOT: path.join(__dirname, '..'), SGP_MARK: MARK,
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
  name: 'stored_grant_person',
  describe: 'a code, a device code, a CIBA request and a credential offer ' +
            'are redeemed for the person they were made for',
  run: run
};
