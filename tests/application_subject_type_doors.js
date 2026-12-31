// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: application_subject_type_doors.js
//
// ===========================================================================
// A CLIENT WHOSE STORED `oauthSubjectType` IS NOT KNOWN, AT GNAP AND AT THE
// OpenID4VCI CREDENTIAL ENDPOINTS (STS-OAUTH-1133).
//
//   G. GNAP over HTTP: a grant the person approved is not collected, a
//      modification of one is refused and ends no token, and a rotation is
//      refused; each is answered once the client is corrected, on the same
//      grant and the same approval. A token and a grant are revoked by their
//      client all the same. A value that changes while a request about the
//      grant is being answered loses nothing either;
//   S. a GNAP grant about the client itself, where nobody is asked and no
//      agent acts, goes on: made, narrowed and rotated. Anything of a person
//      asked for beside it is refused;
//   V. a credential, and a deferred one, are not issued on an access token
//      held from before; once the client is corrected the SAME request is
//      answered, so neither its c_nonce nor its transaction was spent.
//
// Every refusal is the protocol's own, names no code, and says that an
// administrator has to correct the registration.
//
// IN PROCESS, in `wallet_kit.js`'s child with the whole stack on a loopback
// port: the values are written straight to the entry, and G5 changes one in
// the middle of a request. The other endpoints are
// `application_subject_type_read.js`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const kit = require('./wallet_kit');

const log = require('bunyan').createLogger({
  name: 'application_subject_type_doors',
  level: process.env.LOG_LEVEL || 'info' });

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.WSI_ROOT;
  const OUT = process.env.WSI_OUT;
  const HTTP = require(ROOT + '/common/http_status');
  const crypto = require('crypto');
  const walletKit = require(ROOT + '/tests/wallet_kit');

  walletKit.boot().then(async function (w) {
    try {
      await sections(w, w.note, w.m);
    } catch (e) {
      w.note(false, 'the sections ran to the end', e && e.stack);
    }
    await w.finish(OUT);
    process.exit(0);
  }).catch(function (e) {
    require('fs').writeFileSync(OUT, JSON.stringify([
      { ok: false, what: 'the child booted', detail: e && e.stack }]));
    process.exit(0);
  });

  async function sections(w, note, m) {
    const screen = require(ROOT + '/tests/tools/authn_screen');
    const store = require(ROOT + '/gnap/gnap_store');
    const { GnapGrants } = require(ROOT + '/gnap/gnap_grants');
    const BAD = 'pairwize';
    const ALICE = 'std-alice';
    m.ldap.createUser(ALICE, { invent: false });
    w.provision();
    m.config.setOverride('gnap.continueWaitS', 0);

    // A value written straight to the entry.
    const plant = function (id, value) {
      const directory = m.applications.directoryInstalled();
      const attributes = Object.assign({},
        directory.readApplication(id).attributes);
      Object.keys(attributes).forEach(function (key) {
        if (key.toLowerCase() === 'oauthsubjecttype') {
          delete attributes[key];
        }
      });
      if (value !== null) {
        attributes.oauthSubjectType = [value];
      }
      directory.writeApplication(id, attributes);
    };
    const tail = function (r) {
      return r.status + ' [' + r.code + '] ' + String(r.text).slice(0, 300);
    };
    const quiet = function (r) {
      return r.code === 'STS-OAUTH-1133' && !/STS-[A-Z]/.test(r.text) &&
        r.text.indexOf(BAD) < 0 && /administrator/.test(r.text);
    };

    // --- G. GNAP -----------------------------------------------------------
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                              { alg: 'ES256', kid: 'std-key' });
    const digest = function (text) {
      return crypto.createHash('sha256').update(text).digest('base64url');
    };
    // One signed request (RFC 9635 section 7.3.3, `jwsd`).
    const gnap = function (method, uri, token, body) {
      const raw = body === undefined ? '' : JSON.stringify(body);
      const header = { typ: 'gnap-binding-jwsd', alg: 'ES256', kid: jwk.kid,
        htm: method, uri: uri, created: Math.floor(Date.now() / 1000),
        nonce: crypto.randomUUID() };
      if (token) {
        header.ath = digest(token);
      }
      const input = Buffer.from(JSON.stringify(header)).toString('base64url') +
        '.' + (raw ? digest(raw) : '');
      const headers = { 'detached-jws': input + '.' + crypto.sign('sha256',
        Buffer.from(input), { key: pair.privateKey,
                              dsaEncoding: 'ieee-p1363' })
        .toString('base64url') };
      if (token) {
        headers.authorization = 'GNAP ' + token;
      }
      if (raw) {
        headers['content-type'] = 'application/json';
      }
      return w.request(method, uri.slice(w.base.length),
                       { headers: headers, raw: raw });
    };
    const next = function (r, method, body) {
      const at = (r.json || {}).continue || {};
      return gnap(method || 'POST', at.uri, at.access_token.value, body);
    };
    const RS = 'https://rs.std.test/photos';
    m.applications.createApplication({ identifier: 'std-rs', kind:
      'gnap-resource-server', protocols: ['gnap'],
      fields: { gnapResourceServerUri: RS } });
    const wanted = function (actions) {
      return { access_token: { access: [{ type: 'std-photos',
        locations: [RS], actions: actions }] } };
    };
    const jar = {};
    const page = function (method, at, body, csrf) {
      return screen.call({ port: w.port, jar: jar, method: method, path: at,
        headers: Object.assign({ accept: 'application/json' }, body ? {
          'content-type': 'application/json', origin: w.origin,
          'x-csrf-token': csrf } : {}),
        body: body ? JSON.stringify(body) : undefined });
    };
    const ask = function (more) {
      return gnap('POST', w.base + '/gnap', '', Object.assign({
        client: { key: { proof: 'jwsd', jwk: jwk } },
        interact: { start: ['redirect'] } }, wanted(['read', 'write']), more));
    };
    let client = '';
    // A grant its person approved, not collected.
    const approved = async function () {
      const asked = await ask();
      const to = ((asked.json || {}).interact || {}).redirect;
      if (!to) {
        note(false, 'G. (a control: a grant is asked for)', tail(asked));
        return asked;
      }
      client = store.getGrant(asked.json.continue.uri.split('/').pop())
        .client.identifier;
      const started = await page('GET', to.slice(w.base.length));
      const at = String(started.headers.location || '')
        .replace(/^https?:\/\/[^/]+/, '');
      const shown = await page('GET', at);
      if (/\/authn\/login/.test(String(shown.headers.location))) {
        await screen.submit({ port: w.port, jar: jar,
          at: shown.headers.location.replace(/^https?:\/\/[^/]+/, ''),
          fields: { action: 'login', username: ALICE, password: 'x' } });
      }
      const decided = function () {
        const now = store.getGrant(asked.json.continue.uri.split('/').pop());
        return !!now.decision && now.decision.approved === true;
      };
      // What the person approved before is remembered, and not asked again.
      if (!decided()) {
        const api = at.replace('/gnap/', '/gnap-api/');
        const view = (await page('GET', api)).json || {};
        await page('POST', api, { action: 'allow', right: 't0r0',
          shown: (view.view || {}).shown }, String(view.csrf || ''));
      }
      note(decided(), 'G. (a control: the person approves)');
      return asked;
    };
    const refused = function (label, r, error) {
      note(r.status === HTTP.FORBIDDEN && quiet(r) &&
           r.json.error.code === (error || 'request_denied') &&
           !r.json.access_token && !!r.json.continue,
           label + ' is refused, and may be continued', tail(r));
    };
    const live = function (value) {
      const held = store.tokenByValue(value);
      return !!held && !held.revoked;
    };

    let grant = await ask();
    const waiting = store.getGrant(grant.json.continue.uri.split('/').pop());
    client = waiting.client.identifier;
    const polls = waiting.polls;
    plant(client, BAD);
    const early = await next(grant);
    refused('G0. a poll of a grant nobody answered yet', early);
    note(store.getGrant(waiting.id).polls === polls &&
         store.getGrant(waiting.id).state === 'pending', 'G0. and it is not ' +
         'counted as one', store.getGrant(waiting.id).polls);
    plant(client, 'public');
    const polled = await next(early);
    note(polled.status === HTTP.OK && !polled.json.access_token,
         'G0. corrected, the grant is still waiting', tail(polled));

    grant = await approved();
    plant(client, BAD);
    const created = await ask();
    note(created.status === HTTP.FORBIDDEN && quiet(created) &&
         created.json.error.code === 'request_denied', 'G1. a grant request ' +
         'is refused', tail(created));
    let r = await next(grant);
    refused('G2. collecting an approved grant', r);
    r = await next(r);
    refused('G2. and again', r);
    plant(client, 'public');
    r = await next(r);
    const token = ((r.json || {}).access_token || {});
    note(r.status === HTTP.OK && !!token.value && live(token.value),
         'G2. corrected, the approval is collected with nobody asked again',
         tail(r));

    plant(client, BAD);
    let held = await next(r, 'PATCH', wanted(['read']));
    refused('G3. a modification within the approval', held);
    note(live(token.value), 'G3. and the token held is not revoked');
    const rotated = await gnap('POST', (token.manage || {}).uri,
      ((token.manage || {}).access_token || {}).value);
    note(rotated.status >= HTTP.BAD_REQUEST && quiet(rotated) &&
         live(token.value), 'G3. nor is a rotation made', tail(rotated));
    plant(client, 'public');
    const turned = await gnap('POST', (token.manage || {}).uri,
      ((token.manage || {}).access_token || {}).value);
    const kept = (turned.json || {}).access_token || {};
    note(turned.status === HTTP.OK && live(kept.value), 'G3. corrected, the ' +
         'token rotates with the management token refused before',
         tail(turned));
    r = await next(held, 'PATCH', wanted(['read']));
    const narrow = (r.json || {}).access_token || {};
    note(r.status === HTTP.OK && live(narrow.value), 'G3. and the grant is ' +
         'modified', tail(r));

    plant(client, BAD);
    const dropped = await gnap('DELETE', (narrow.manage || {}).uri,
      ((narrow.manage || {}).access_token || {}).value);
    const over = await next(r, 'DELETE');
    note(dropped.status === HTTP.NO_CONTENT && !live(narrow.value) &&
         over.status === HTTP.NO_CONTENT, 'G4. while it is not known, the ' +
         'client revokes its token and its grant', tail(dropped) + ' | ' +
         tail(over));
    plant(client, 'public');

    // G5: the value changes while the request is being answered.
    const during = async function (method, act) {
      const real = GnapGrants.prototype[method];
      GnapGrants.prototype[method] = async function () {
        const answer = await real.apply(this, arguments);
        plant(client, BAD);
        return answer;
      };
      try {
        return await act();
      } finally {
        GnapGrants.prototype[method] = real;
        plant(client, 'public');
      }
    };
    grant = await approved();
    r = await during('askHomes', function () { return next(grant); });
    refused('G5. a collection the value changes in', r);
    r = await next(r);
    const got = (r.json || {}).access_token || {};
    note(r.status === HTTP.OK && live(got.value), 'G5. and it is collected ' +
         'at the next', tail(r));
    held = await during('judgeRequested', function () {
      return next(r, 'PATCH', wanted(['read']));
    });
    refused('G5. a modification the value changes in', held);
    note(live(got.value), 'G5. and it too leaves the token held');
    held = await during('askHomes', function () {
      return next(held, 'PATCH', wanted(['read']));
    });
    refused('G5. one the value changes in as its people are asked for', held);
    note(live(got.value), 'G5. and the token held is still held');
    // After the last question, the modification is finished.
    const revoke = GnapGrants.prototype.revokeTokens;
    GnapGrants.prototype.revokeTokens = function () {
      const answer = revoke.apply(this, arguments);
      plant(client, BAD);
      return answer;
    };
    try {
      r = await next(held, 'PATCH', wanted(['read']));
    } finally {
      GnapGrants.prototype.revokeTokens = revoke;
    }
    const narrowed = (r.json || {}).access_token || {};
    note(r.status === HTTP.OK && live(narrowed.value) && !live(got.value),
         'G5. one the value changes in once the tokens held are ended is ' +
         'answered with the new one', tail(r));
    held = await next(r, 'PATCH', wanted(['read']));
    refused('G5. and the request after it', held);
    note(live(narrowed.value), 'G5. which leaves the token held');
    plant(client, 'public');
    r = await next(held, 'PATCH', wanted(['read']));
    note(r.status === HTTP.OK && live(((r.json || {}).access_token || {})
      .value), 'G5. and the approval stands for the next', tail(r));

    // --- S. a grant about the client itself --------------------------------
    const trust = function (value) {
      m.applications.updateApplication(client, {
        attribute: 'gnapSkipInteraction', mode: 'set', value: value });
    };
    trust('TRUE');
    plant(client, BAD);
    r = await ask();
    let mine = (r.json || {}).access_token || {};
    const record = store.tokenByValue(mine.value) || {};
    note(r.status === HTTP.OK && live(mine.value) && !r.json.interact &&
         !r.json.subject, 'S1. a client trusted to ask nobody is given a ' +
         'token about itself', tail(r));
    note(!record.sub && !record.username && !record.act &&
         record.instanceId === client, 'S1. which names no person',
         JSON.stringify([record.sub, record.username, record.act]));
    const spun = await gnap('POST', (mine.manage || {}).uri,
      ((mine.manage || {}).access_token || {}).value);
    mine = (spun.json || {}).access_token || {};
    note(spun.status === HTTP.OK && live(mine.value), 'S2. it is rotated',
         tail(spun));
    r = await next(r, 'PATCH', wanted(['read']));
    mine = (r.json || {}).access_token || {};
    note(r.status === HTTP.OK && live(mine.value), 'S2. and narrowed',
         tail(r));
    r = await next(r, 'PATCH', Object.assign({
      interact: { start: ['redirect'] } }, wanted(['read', 'delete'])));
    refused('S3. modifying it to ask a person', r);
    note(live(mine.value) && !r.json.interact, 'S3. and the token is kept');
    const nobody = function (label, answer) {
      note(answer.status === HTTP.FORBIDDEN && quiet(answer) &&
           !answer.json.access_token && !answer.json.interact &&
           !answer.json.subject, label, tail(answer));
    };
    nobody('S4. subject information beside it is refused', await ask({
      subject: { sub_id_formats: ['opaque'] } }));
    nobody('S4. so is a person named', await ask({
      user: { sub_ids: [{ format: 'opaque', id: 'any' }] } }));
    const agents = require(ROOT + '/common/agents');
    const askAgents = agents.agentForOauthClient;
    agents.agentForOauthClient = function () {
      return { ok: true, agentId: 'urn:uuid:an-agent' };
    };
    nobody('S5. and a client that is an agent\'s', await ask());
    refused('S5. whose grant from before is held too',
            await next(r, 'PATCH', wanted(['read'])));
    agents.agentForOauthClient = askAgents;
    trust('FALSE');
    nobody('S6. nor is anything asked for a client not trusted so',
           await ask());

    // --- V. OpenID4VCI -----------------------------------------------------
    const WALLET = w.client.client_id;
    const holder = w.holderKey('ES256');
    const CONFIG = 'IdentityCredential';
    const credential = async function (token) {
      const nonce = (await w.request('POST', '/oid4vci/nonce', { form: {} }))
        .json.c_nonce;
      const proof = w.jws({ alg: holder.alg, typ: 'openid4vci-proof+jwt',
                            jwk: holder.jwk },
        { aud: w.base, iat: Math.floor(Date.now() / 1000), nonce: nonce },
        holder);
      return function () {
        return w.request('POST', '/oid4vci/credential', {
          headers: { authorization: 'Bearer ' + token },
          json: { credential_configuration_id: CONFIG,
                  proofs: { jwt: [proof] } } });
      };
    };
    const denied = function (label, answer) {
      note(answer.status === HTTP.BAD_REQUEST && quiet(answer) &&
           answer.json.error === 'credential_request_denied' &&
           !answer.json.credentials, label, tail(answer));
    };
    const issued = function (label, answer) {
      note(answer.status === HTTP.OK && answer.json.credentials &&
           !!answer.json.credentials[0].credential, label, tail(answer));
    };
    const access = await w.accessTokenFor(ALICE, { configId: CONFIG });
    const send = await credential(access.token);
    plant(WALLET, BAD);
    denied('V1. no credential is issued on an access token held from before',
           await send());
    plant(WALLET, null);
    issued('V2. corrected, the same request is answered: its c_nonce was ' +
           'not spent', await send());

    m.applications.createApplication({ identifier: 'std-own',
      protocols: ['oauth2'], fields: {
        oauthClientId: 'std-own', oauthClientSecret: 'std-own-secret',
        oauthTokenEndpointAuthMethod: 'client_secret_post' } });
    plant('std-own', BAD);
    const own = await w.request('POST', '/oauth2/token', { form: {
      grant_type: 'client_credentials', client_id: 'std-own',
      client_secret: 'std-own-secret',
      authorization_details: JSON.stringify([{ type: 'openid_credential',
        credential_configuration_id: CONFIG }]) } });
    note(own.status === HTTP.OK, 'V5. (a control: the client\'s own token)',
         tail(own));
    denied('V5. nor on the client\'s own token',
           await (await credential(own.json.access_token))());

    m.config.setOverride('oid4vci.deferredReadyMs', 0);
    const later = await w.accessTokenFor(ALICE, { configId: CONFIG });
    m.offers.deferredAccessTokens.add(later.token);
    const first = await (await credential(later.token))();
    const collect = function () {
      return w.request('POST', '/oid4vci/deferred_credential', {
        headers: { authorization: 'Bearer ' + later.token },
        json: { transaction_id: (first.json || {}).transaction_id } });
    };
    note(first.status === HTTP.ACCEPTED, 'V3. (a control: one is deferred)',
         tail(first));
    plant(WALLET, BAD);
    denied('V3. a deferred credential is not collected', await collect());
    plant(WALLET, null);
    issued('V4. and is, once the client is corrected', await collect());
  }
}

async function run(t) {
  log.debug("Entering run().");
  kit.inAChild(t, childMain, 'application-subject-type-doors');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'application_subject_type_doors',
  describe: 'a client whose stored oauthSubjectType is not known, at GNAP ' +
            'and OpenID4VCI: refused before an approval, a token, a c_nonce ' +
            'or a transaction is spent, and answered once corrected',
  run: run
};
