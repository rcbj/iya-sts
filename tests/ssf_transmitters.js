// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ssf_transmitters.js
//
// ===========================================================================
// A FEDERATION PARTNER'S SHARED SIGNALS (#153, #373, #374), in a child
// process with the whole stack loaded: real federation relationships in the
// real directory, this service's real signal-response policy, block store,
// account lock and subject decision, and a fake partner (its discovery
// document, token endpoint, stream endpoint and poll endpoint), a fake
// session list and a fake sign-out that records what it was asked to end.
//
//   A. the policy: a sign-in partner may end the sessions it started and
//      block and unblock; a signals-only partner may only lift its own
//      lock; either sets a device's compliance; this service's own
//      receivers get none of those;
//   B. discovery: a document naming another issuer is refused; the right
//      one is kept, and no secret is shown; a relationship whose signals
//      are off is refused every act;
//   C. a complex subject's session-revoked ends that one session the
//      partner started, and nothing else;
//   D. a polled account-disabled blocks the partner's sign-ins of the
//      person and ends the rest of its sessions — not a local one, not
//      another partner's — and the account stays enabled; acknowledged next;
//   E. the block refuses the person's federated sign-in through that
//      relationship (STS-FED-0156); its account-enabled lifts it;
//   F. refusals: a replay is not acted on twice; a bad signature is
//      recorded and not acted on (development), refused where signatures
//      are required; the wrong iss and aud are refused;
//   G. an email subject names nobody unless the relationship allows it;
//   H. an `ssf` relationship (#374): service-provider only, its fields its
//      signals alone, offered to no sign-in; its people named by links an
//      administrator writes (iss_sub and opaque); its account-disabled is
//      recorded and does nothing; its device-compliance-change sets the
//      device;
//   I. the push endpoint refuses a header it did not give, and a disabled
//      relationship;
//   J. deleting forgets the stream and lifts the blocks;
//   K. signal-revoke-grants (#432): a sign-in partner's session-revoked
//      revokes what was issued on the session it names, its account-disabled
//      everything the person delegated, through `logout.revokeGrantsOf()`;
//      ssf.signalsRevokeGrants off skips it, development observes it, and a
//      signals-only partner's and an unverified SET's revoke nothing;
//   L. what the conformance suite's receiver plans ask (#932): discovery
//      fetches the keys afresh, the token asks for ssf.read and ssf.manage,
//      a 401 asks for one fresh token, a replacement sends every
//      receiver-supplied property and moves the push header, the status is
//      read, a stream-updated is recorded, a stateless verification is
//      acknowledged and verifies nothing, and a session-revoked a policy
//      initiated ends the session;
//   Q. an AI agent a partner reports compromised is suspended (#3028), by
//      either kind of relationship and only from a verified SET;
//   N. one poll of a stream at a time (GitHub Actions run #493): a poll-now
//      and the poll job together reach the partner one after the other, and
//      a stream another process is polling is skipped by the job and waited
//      for by a poll-now.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'ssf_transmitters',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.FT_ROOT;
  // An address compared by parsing it (`protocol/url_match.js`),
  // required here: this function runs in a child of its own.
  const urls = require(ROOT + '/tests/protocol/url_match.js');
  const OUT = process.env.FT_OUT;
  const fs = require('fs');
  const crypto = require('crypto');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const pep = require(ROOT + '/xacml/xacml_signal_pep');
    const accountState = require(ROOT + '/common/account_state');
    const federation = require(ROOT + '/federation/federation');
    const fedLinks = require(ROOT + '/federation/federation_links');
    const fedBlocks = require(ROOT + '/federation/federation_blocks');
    const fedSp = require(ROOT + '/federation/federation_sp');
    const module_ = require(ROOT + '/ssf/ssf_transmitters');
    config.setOverride('ssf.actOnSignalsInDevelopment', true);
    const R = pep.RESPONSE;

    // --- A. the policy ------------------------------------------------------
    const reactions = function (event, family, surface, kind) {
      return pep.decide({ event: event, family: family, surface: surface,
                          level: '', kind: kind || '' }).reactions;
    };
    const has = function (list, one) {
      return list.indexOf(one) >= 0;
    };
    const p = 'federation:partner';
    const signIn = {
      revoked: reactions('session-revoked', 'caep', p, 'sign-in'),
      disabled: reactions('account-disabled', 'risc', p, 'sign-in'),
      enabled: reactions('account-enabled', 'risc', p, 'sign-in'),
      device: reactions('device-compliance-change', 'caep', p, 'sign-in')
    };
    const only = {
      disabled: reactions('account-disabled', 'risc', 'federation:mdm',
                          'signals-only'),
      revoked: reactions('session-revoked', 'caep', 'federation:mdm',
                         'signals-only'),
      enabled: reactions('account-enabled', 'risc', 'federation:mdm',
                         'signals-only'),
      device: reactions('device-compliance-change', 'caep', 'federation:mdm',
                        'signals-only')
    };
    const ownConsole = reactions('account-disabled', 'risc', 'admin-console');
    note(has(signIn.revoked, R.REVOKE_GRANTS) &&
         has(signIn.disabled, R.REVOKE_GRANTS) &&
         has(reactions('account-purged', 'risc', p, 'sign-in'),
             R.REVOKE_GRANTS) &&
         has(reactions('credential-compromise', 'risc', p, 'sign-in'),
             R.REVOKE_GRANTS) &&
         !has(signIn.enabled, R.REVOKE_GRANTS) &&
         !has(only.disabled, R.REVOKE_GRANTS) &&
         !has(ownConsole, R.REVOKE_GRANTS),
         'A4. a sign-in partner\'s session-revoked, account-disabled, ' +
         'account-purged and credential-compromise revoke the person\'s ' +
         'grants (#432); a signals-only partner\'s and this service\'s own ' +
         'receivers\' do not', JSON.stringify([signIn, only, ownConsole]));
    note(has(signIn.revoked, R.END_PARTNER_SESSIONS) &&
         !has(signIn.revoked, R.END_PERSON_SESSIONS) &&
         has(signIn.disabled, R.BLOCK_RELATIONSHIP) &&
         !has(signIn.disabled, R.DISABLE_ACCOUNT) &&
         has(signIn.enabled, R.UNBLOCK_RELATIONSHIP) &&
         has(signIn.device, R.SET_DEVICE_COMPLIANCE),
         'A1. a sign-in partner may end the sessions it started, block and ' +
         'unblock its sign-ins and set a device\'s compliance — and neither ' +
         'end every session nor lock the account',
         JSON.stringify(signIn));
    note(only.disabled.length === 0 && only.revoked.length === 0 &&
         JSON.stringify(only.enabled) ===
           JSON.stringify([R.ENABLE_ACCOUNT]) &&
         JSON.stringify(only.device) ===
           JSON.stringify([R.SET_DEVICE_COMPLIANCE]),
         'A2. a signals-only partner\'s events are recorded and nothing more ' +
         '(#374), but for lifting its own lock and a device\'s compliance',
         JSON.stringify(only));
    note(!has(ownConsole, R.BLOCK_RELATIONSHIP) &&
         !has(ownConsole, R.DISABLE_ACCOUNT) &&
         !has(ownConsole, R.END_PARTNER_SESSIONS),
         'A3. this service\'s own receivers get none of a partner\'s ' +
         'reactions', JSON.stringify(ownConsole));

    // --- the fake partner ----------------------------------------------------
    const ISS = 'https://tx.test/realm/partner';
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                              { kid: 'tx-1', alg: 'ES256', use: 'sig' });
    const sign = function (claims, over) {
      const header = Object.assign({ alg: 'ES256', kid: 'tx-1',
                                     typ: 'secevent+jwt' }, over || {});
      const input = Buffer.from(JSON.stringify(header)).toString('base64url') +
        '.' + Buffer.from(JSON.stringify(claims)).toString('base64url');
      const sig = crypto.sign('sha256', Buffer.from(input),
        { key: pair.privateKey, dsaEncoding: 'ieee-p1363' });
      return input + '.' + sig.toString('base64url');
    };
    const RISC = 'https://schemas.openid.net/secevent/risc/event-type/';
    const CAEP = 'https://schemas.openid.net/secevent/caep/event-type/';
    const set = function (event, subject, over, payload) {
      const claims = Object.assign({ iss: ISS, aud: 'realm-receiver',
        jti: crypto.randomBytes(8).toString('hex'),
        iat: Math.floor(Date.now() / 1000), sub_id: subject,
        events: {} }, over || {});
      claims.events[(/^(session-revoked|device-)/.test(event) ? CAEP
                                                               : RISC) +
                    event] = payload || {};
      return claims;
    };
    const requests = [];
    const polls = [];
    const doc = { issuer: ISS, jwks_uri: 'https://tx.test/jwks',
      configuration_endpoint: 'https://tx.test/stream',
      status_endpoint: 'https://tx.test/status',
      add_subject_endpoint: 'https://tx.test/subjects/add',
      remove_subject_endpoint: 'https://tx.test/subjects/remove',
      verification_endpoint: 'https://tx.test/verify',
      delivery_methods_supported: ['urn:ietf:rfc:8935',
                                   'urn:ietf:rfc:8936'] };
    let docIssuer = 'https://someone-else.test';
    const answer = function (status, json) {
      return Promise.resolve({ ok: status >= HttpStatus.OK &&
                             status < HttpStatus.MULTIPLE_CHOICES,
        status: status, body: Buffer.from(json ? JSON.stringify(json) : ''),
        why: status >= HttpStatus.MULTIPLE_CHOICES ? 'it answered ' + status :
          '' });
    };
    const fedHttp = { fetchPublished: function (url, opts) {
      const o = opts || {};
      requests.push({ url: url, method: o.method || 'GET',
                      body: o.body ? JSON.parse(o.body.charAt(0) === '{'
                        ? o.body : '{}') : null,
                      raw: o.body || '',
                      auth: (o.headers || {}).Authorization || '' });
      if (/^https:\/\/tx\.test\/.*ssf-configuration/.test(url)) {
        return answer(200, Object.assign({}, doc, { issuer: docIssuer }));
      }
      if (url === 'https://tx.test/token') {
        return answer(200, { access_token: 'tx-token', expires_in: 300 });
      }
      if (url === 'https://tx.test/stream' && o.method === 'POST') {
        return answer(201, { stream_id: 's-1', aud: 'realm-receiver',
          delivery: { method: 'urn:ietf:rfc:8936',
                      endpoint_url: 'https://tx.test/poll' } });
      }
      if (/^https:\/\/tx\.test\/stream\?/.test(url) &&
          o.method === 'DELETE') {
        return answer(204, null);
      }
      if (url === 'https://tx.test/poll') {
        const next = polls.shift() || { sets: {}, moreAvailable: false };
        return answer(200, next);
      }
      // L (#932): a second partner, keeping to the CAEP interoperability
      // profile — a token per request to its token endpoint, a token it has
      // forgotten answered 401, a PUT and a status endpoint.
      if (/^https:\/\/cf\.test\/\.well-known\/ssf-configuration/.test(url)) {
        return answer(200, cfDoc);
      }
      if (url === 'https://cf.test/token') {
        cfTokens += 1;
        return answer(200, { access_token: 'cf-token-' + cfTokens,
                             expires_in: 3600 });
      }
      if (/^https:\/\/cf\.test\//.test(url)) {
        const bearer = String((o.headers || {}).Authorization || '');
        if (cfForgotten.indexOf(bearer) >= 0) {
          return answer(401, { error: 'invalid_token' });
        }
      }
      if (url === 'https://cf.test/stream' && o.method === 'POST') {
        return answer(201, { stream_id: 'cf-1', aud: 'realm-rx',
                             delivery: JSON.parse(o.body).delivery });
      }
      if (url === 'https://cf.test/stream' && o.method === 'PUT') {
        return answer(200, Object.assign({ aud: 'realm-rx' },
                                         JSON.parse(o.body)));
      }
      if (/^https:\/\/cf\.test\/stream\?/.test(url)) {
        return answer(200, { stream_id: 'cf-1', aud: 'realm-rx',
          delivery: { method: 'urn:ietf:rfc:8935' } });
      }
      if (url === 'https://cf.test/status?stream_id=cf-1') {
        return answer(200, { stream_id: 'cf-1', status: 'paused' });
      }
      return answer(404, { error: 'not here' });
    } };
    const CF = 'https://cf.test';
    const cfDoc = { issuer: CF, jwks_uri: CF + '/jwks',
      configuration_endpoint: CF + '/stream', status_endpoint: CF + '/status',
      verification_endpoint: CF + '/verify',
      delivery_methods_supported: ['urn:ietf:rfc:8935',
                                   'urn:ietf:rfc:8936'] };
    let cfTokens = 0;
    const cfForgotten = [];
    const jwksForgotten = [];
    const jwks = { ensure: function () {
      return Promise.resolve({ ok: true, jwks: { keys: [jwk] }, why: '' });
    }, forget: function (uri) {
      jwksForgotten.push(uri);
      return true;
    } };
    // The sessions a partner started, and a local one, and another
    // partner's; and a sign-out that records what it is asked to end.
    const sessions = new Map();
    const ended = [];
    const session = function (id, relationship, sid) {
      sessions.set(id, { id: id, user: { username: 'ft-alice' },
        fedPartnerSession: relationship ? { relationship: relationship,
                                            sid: sid } : undefined });
    };
    session('s1', 'partner', 'sid-1');
    session('s2', 'partner', 'sid-2');
    session('s3', '', '');
    session('s4', 'other', 'sid-x');
    const authn = {
      sessions: sessions,
      sessionEnded: function (one) {
        return ended.indexOf(one.id) >= 0;
      },
      // The window-off walk: the real method pages partner_relationship
      // and then the sealed body. This stub is the map half of that.
      sessionsForRelationship: function (relationship) {
        const out = [];
        sessions.forEach(function (one) {
          const held = one && one.fedPartnerSession;
          if (held && held.relationship === relationship) {
            out.push(one);
          }
        });
        return out;
      }
    };
    const logout = {
      endPartnerSession: function (one) {
        ended.push(one.id);
        return { terminated: [one.id] };
      },
      terminate: function () {
        ended.push('EVERYTHING');
        return { terminated: [] };
      },
      // #432: what a signal-revoke-grants asked to revoke.
      revokeGrantsOf: function (key, opts) {
        revokedGrants.push({ key: key, sessionIds: opts.sessionIds || null,
                             entity: opts.initiatingEntity });
        return { terminated: [{ family: 'gnap' }, { family: 'token' }] };
      }
    };
    const revokedGrants = [];
    const compliance = [];
    const devices = {
      byId: function (id) {
        return id === 'dev-1' ? { id: 'dev-1' } : null;
      },
      setCompliance: function (id, status) {
        compliance.push(id + '=' + status);
      }
    };
    const stoppedAgents = [];
    const scoredAgents = [];
    const deps = Object.assign(module_.SsfTransmitters.defaultDeps(), {
      agents: function () {
        return { compromised: function (id, by) {
          if (id === 'urn:uuid:unknown') {
            return { ok: false, errors: ['No such agent.'] };
          }
          stoppedAgents.push(by.actor + ' ' + id);
          return { ok: true, suspended: true };
        }, one: function (id) {
          return id === 'unknown' ? null : { identifier: id };
        } };
      },
      agentFacts: function () {
        return { reported: function (said) {
          scoredAgents.push(said.source + ' ' + said.subject + ' ' +
                            said.level);
          return { ok: true, changed: said.level !== 'LOW' };
        } };
      },
      fedHttp: function () {
        return fedHttp;
      },
      jwks: function () {
        return jwks;
      },
      authn: function () {
        return authn;
      },
      logout: function () {
        return logout;
      },
      devices: function () {
        return devices;
      }
    });
    const rx = new module_.SsfTransmitters(deps);

    // --- the relationship, in the real directory ---------------------------
    ldap.createUser('ft-alice', { invent: false,
      attributes: { mail: 'alice@ft.test' } });
    ldap.createUser('ft-bob', { invent: false });
    const made = federation.create({ fedId: 'partner',
      fedRole: 'service-provider', fedProtocol: 'oidc', fedPeer: ISS });
    const setField = function (id, field, value) {
      return federation.update(id, { field: field, value: value });
    };
    [['fedEnabled', 'TRUE'], ['fedSignalsEnabled', 'TRUE'],
     ['fedSignalsTokenUrl', 'https://tx.test/token'],
     ['fedSignalsClientId', 'realm-receiver'],
     ['fedSignalsClientSecret', 'shh']].forEach(function (one) {
      setField('partner', one[0], one[1]);
    });
    federation.writeFederationLink('ft-alice',
      fedLinks.linkValue('partner', ISS, 'ext-alice'), true, {});
    const rel = function () {
      return federation.get('partner');
    };

    // --- B. discovery ---------------------------------------------------------
    const wrong = await rx.act({ action: 'signals-discover', id: 'partner' },
                               { actor: 'tester' });
    docIssuer = ISS;
    const found = await rx.act({ action: 'signals-discover', id: 'partner' },
                               { actor: 'tester' });
    federation.create({ fedId: 'quiet', fedRole: 'service-provider',
                        fedProtocol: 'oidc', fedPeer: ISS });
    const off = await rx.act({ action: 'signals-discover', id: 'quiet' },
                             { actor: 'tester' });
    note(made.ok && !wrong.ok && found.ok &&
         requests[0].url ===
           'https://tx.test/.well-known/ssf-configuration/realm/partner' &&
         found.signals.credential.secretHeld &&
         JSON.stringify(found).indexOf('shh') < 0 &&
         !off.ok && /fedSignalsEnabled/.test(off.errors[0]),
         'B1. discovery at the inserted path from fedPeer; a document ' +
         'naming another issuer is refused; the secret is held and never ' +
         'shown; a relationship whose signals are off is refused',
         JSON.stringify([made.errors, wrong.errors, found.ok, off.errors]));

    // --- C. a session-revoked naming one session ---------------------------
    const stream = await rx.act({ action: 'signals-create-stream',
                                  id: 'partner' }, { actor: 'tester' });
    const tokenCall = requests.filter(function (r) {
      return r.url === 'https://tx.test/token';
    })[0];
    const revoked = set('session-revoked', { format: 'complex',
      user: { format: 'iss_sub', iss: ISS, sub: 'ext-alice' },
      session: { format: 'opaque', id: 'sid-1' } },
      {}, { initiating_entity: 'user' });
    await rx.receive(rel(), sign(revoked), 'push');
    note(stream.ok && stream.signals.streamId === 's-1' && tokenCall &&
         /client_secret=shh/.test(tokenCall.raw) &&
         JSON.stringify(ended) === JSON.stringify(['s1']),
         'C1. the stream is created with the relationship\'s own signals ' +
         'client; a session-revoked naming one session the partner started ' +
         'ends that one and nothing else', JSON.stringify([stream.errors,
                                                           ended]));
    note(revokedGrants.length === 1 && revokedGrants[0].key === 'ft-alice' &&
         JSON.stringify(revokedGrants[0].sessionIds) ===
           JSON.stringify(['s1']) && revokedGrants[0].entity === 'policy',
         'C2. and it revokes what was issued on that one session — worked ' +
         'out before the session was ended — as policy (#432)',
         JSON.stringify(revokedGrants));

    // --- D. a polled account-disabled ---------------------------------------
    const disabled = set('account-disabled',
                         { format: 'iss_sub', iss: ISS, sub: 'ext-alice' });
    polls.push({ sets: { [disabled.jti]: sign(disabled) },
                 moreAvailable: false });
    const polled = await rx.act({ action: 'signals-poll-now',
                                  id: 'partner' }, { actor: 'tester' });
    const pollCalls = requests.filter(function (r) {
      return r.url === 'https://tx.test/poll';
    });
    note(polled.ok && !!fedBlocks.blockOf('partner', 'ft-alice') &&
         !accountState.isDisabled('ft-alice') &&
         JSON.stringify(ended) === JSON.stringify(['s1', 's2']) &&
         pollCalls.length >= 2 && pollCalls[0].auth === 'Bearer tx-token' &&
         JSON.stringify(pollCalls[1].body.ack) ===
           JSON.stringify([disabled.jti]),
         'D1. a polled account-disabled blocks the partner\'s sign-ins of ' +
         'the linked person and ends the rest of the sessions it started — ' +
         'not the local one, not another partner\'s — leaves the account ' +
         'enabled, and is acknowledged next',
         JSON.stringify([polled, ended, pollCalls.map(function (c) {
           return c.body;
         })]));

    note(revokedGrants.length === 2 && revokedGrants[1].key === 'ft-alice' &&
         revokedGrants[1].sessionIds === null,
         'D2. its account-disabled revokes everything the person delegated, ' +
         'not narrowed to a session (#432)', JSON.stringify(revokedGrants));

    // --- E. the block at sign-in --------------------------------------------
    const signInAs = function () {
      return fedSp.subjectDecision(rel(), { subject: 'ext-alice',
                                            issuer: ISS },
                                   { username: 'ext-alice' });
    };
    const blocked = signInAs();
    await rx.receive(rel(), sign(set('account-enabled',
      { format: 'iss_sub', iss: ISS, sub: 'ext-alice' })), 'push');
    const unblocked = signInAs();
    note(!blocked.ok && blocked.code === 'STS-FED-0156' && unblocked.ok &&
         unblocked.username === 'ft-alice' &&
         !fedBlocks.blockOf('partner', 'ft-alice'),
         'E1. the block refuses the person\'s sign-in through that ' +
         'relationship (STS-FED-0156); the partner\'s account-enabled lifts ' +
         'it', JSON.stringify([blocked, unblocked]));

    // --- F. refusals --------------------------------------------------------
    const again = await rx.receive(rel(), sign(disabled), 'push');
    const tampered = set('account-purged',
                         { format: 'iss_sub', iss: ISS, sub: 'ext-alice' });
    const bad = sign(tampered).slice(0, -6) + 'AAAAAA';
    const devBad = await rx.receive(rel(), bad, 'push');
    const devRow = rx.report({}).received.filter(function (r) {
      return r.jti === tampered.jti;
    })[0];
    config.setOverride('ssf.receiveRequireSignature', true);
    const tampered2 = set('account-purged',
                          { format: 'iss_sub', iss: ISS, sub: 'ext-alice' });
    const strictBad = await rx.receive(rel(),
      sign(tampered2).slice(0, -6) + 'AAAAAA', 'push');
    config.clearOverride('ssf.receiveRequireSignature');
    const wrongIss = await rx.receive(rel(), sign(set(
      'account-purged', { format: 'iss_sub', iss: ISS, sub: 'ext-alice' },
      { iss: 'https://evil.test' })), 'push');
    const wrongAud = await rx.receive(rel(), sign(set(
      'account-purged', { format: 'iss_sub', iss: ISS, sub: 'ext-alice' },
      { aud: 'somebody-else' })), 'push');
    note(revokedGrants.length === 2,
         'F2. neither the replay nor the unverified SETs revoked anything',
         JSON.stringify(revokedGrants));
    note(again.ok && again.duplicate &&
         devBad.ok && devRow && devRow.verified === false &&
         (devRow.reactions || []).length === 0 &&
         !strictBad.ok && strictBad.err === 'invalid_key' &&
         !wrongIss.ok && wrongIss.err === 'invalid_issuer' &&
         !wrongAud.ok && wrongAud.err === 'invalid_audience',
         'F1. a replay is acknowledged and not acted on; a bad signature ' +
         'is recorded and acted on in no way, and refused where signatures ' +
         'are required; the wrong iss and aud are refused',
         JSON.stringify([again, devBad, devRow, strictBad, wrongIss,
                         wrongAud]));

    // --- G. an email subject ------------------------------------------------
    const byMail = { format: 'email', email: 'alice@ft.test' };
    const refused = rx.personFor(rel(), byMail);
    setField('partner', 'fedSignalEmailMatch', 'TRUE');
    const allowed = rx.personFor(rel(), byMail);
    note(!refused.username && allowed.username === 'ft-alice',
         'G1. an email subject names nobody unless the relationship allows ' +
         'it', JSON.stringify([refused, allowed]));

    // --- H. a signals-only partner (#374) ----------------------------------
    const asIdp = federation.create({ fedId: 'mdm-idp',
      fedRole: 'identity-provider', fedProtocol: 'ssf' });
    const mdm = federation.create({ fedId: 'mdm',
      fedRole: 'service-provider', fedProtocol: 'ssf',
      fedPeer: 'https://mdm.test' });
    setField('mdm', 'fedEnabled', 'TRUE');
    const fields = federation.fieldsForRole('service-provider', 'set', 'ssf')
      .map(function (f) {
        return f.name;
      });
    const signInField = setField('mdm', 'fedSsoUrl', 'https://mdm.test/x');
    federation.writeFederationLink('ft-bob',
      fedLinks.linkValue('mdm', 'https://hr.test', 'emp-7'), true, {});
    federation.writeFederationLink('ft-bob',
      fedLinks.linkValue('mdm', 'opaque', 'badge-9'), true, {});
    const mdmRec = federation.get('mdm');
    const byIssSub = rx.personFor(mdmRec, { format: 'iss_sub',
      iss: 'https://hr.test', sub: 'emp-7' });
    const byOpaque = rx.personFor(mdmRec, { format: 'opaque',
                                            id: 'badge-9' });
    note(!asIdp.ok && mdm.ok && federation.signalsEnabled(mdmRec) &&
         !federation.signsIn(mdmRec) &&
         fields.indexOf('fedSignalsIssuer') >= 0 &&
         fields.indexOf('fedSsoUrl') < 0 && !signInField.ok &&
         federation.signInOptions().every(function (o) {
           return o.id !== 'mdm';
         }) &&
         byIssSub.username === 'ft-bob' && byOpaque.username === 'ft-bob',
         'H1. an ssf relationship is service-provider only, takes its ' +
         'signals fields alone, is offered to no sign-in, and names its ' +
         'people by the iss_sub and opaque links an administrator wrote',
         JSON.stringify([asIdp.errors, signInField.errors, byIssSub,
                         byOpaque]));
    rx['save'](Object.assign(rx.stateOf('mdm'), {
      config: Object.assign({}, doc, { issuer: 'https://mdm.test' }),
      streamAud: ['realm-receiver'], streamId: 'm-1', state: 'streaming' }));
    const mdmSet = function (event, subject, payload) {
      return sign(set(event, subject, { iss: 'https://mdm.test' }, payload));
    };
    const before = ended.length;
    await rx.receive(federation.get('mdm'), mdmSet('account-disabled',
      { format: 'opaque', id: 'badge-9' }), 'push');
    await rx.receive(federation.get('mdm'), mdmSet(
      'device-compliance-change', { format: 'iss_sub',
        iss: 'https://mdm.test', sub: 'dev-1' },
      { current_status: 'not-compliant', previous_status: 'compliant' }),
      'push');
    note(!accountState.isDisabled('ft-bob') &&
         !fedBlocks.blockOf('mdm', 'ft-bob') && ended.length === before &&
         revokedGrants.length === 2 &&
         JSON.stringify(compliance) === JSON.stringify(['dev-1=not-compliant']),
         'H2. a signals-only partner\'s account-disabled is recorded and ' +
         'does nothing; its device-compliance-change sets the device',
         JSON.stringify([ended, compliance]));

    // --- I. the push endpoint -----------------------------------------------
    const res = function () {
      return { statusCode: 0, body: null,
        status: function (s) {
          this.statusCode = s;
          return this;
        },
        json: function (b) {
          this.body = b;
          return this;
        },
        end: function () {
          return this;
        },
        set: function () {
          return this;
        },
        setHeader: function () {
          return this;
        },
        locals: {} };
    };
    rx['save'](Object.assign(rx.stateOf('partner'), {
      delivery: 'push', pushSecretDigest:
        module_.SsfTransmitters.digest('Bearer right') }));
    const wrongHeader = res();
    await rx.pushRoute({ params: { id: 'partner' },
                         headers: { authorization: 'Bearer wrong' },
                         body: 'x' }, wrongHeader);
    setField('partner', 'fedEnabled', 'FALSE');
    const disabledRel = res();
    await rx.pushRoute({ params: { id: 'partner' },
                         headers: { authorization: 'Bearer right' },
                         body: 'x' }, disabledRel);
    setField('partner', 'fedEnabled', 'TRUE');
    note(wrongHeader.statusCode === HttpStatus.UNAUTHORIZED &&
         wrongHeader.body.err === 'authentication_failed' &&
         disabledRel.statusCode === HttpStatus.NOT_FOUND,
         'I1. the push endpoint refuses an Authorization header it did not ' +
         'give, and a disabled relationship',
         JSON.stringify([wrongHeader.body, disabledRel.body]));

    // --- K. the switch and development (#432) --------------------------------
    const rowOf = function (jti) {
      return rx.report({}).received.filter(function (r) {
        return r.jti === jti;
      })[0] || {};
    };
    const grantsRow = function (row) {
      return (row.reactions || []).filter(function (x) {
        return x.reaction === R.REVOKE_GRANTS;
      })[0] || {};
    };
    config.setOverride('ssf.signalsRevokeGrants', false);
    const switchedOff = set('credential-compromise',
                    { format: 'iss_sub', iss: ISS, sub: 'ext-alice' });
    await rx.receive(rel(), sign(switchedOff), 'push');
    config.clearOverride('ssf.signalsRevokeGrants');
    config.setOverride('ssf.actOnSignalsInDevelopment', false);
    const watched = set('account-purged',
                        { format: 'iss_sub', iss: ISS, sub: 'ext-alice' });
    await rx.receive(rel(), sign(watched), 'push');
    config.setOverride('ssf.actOnSignalsInDevelopment', true);
    note(revokedGrants.length === 2 &&
         /signalsRevokeGrants/.test(
           grantsRow(rowOf(switchedOff.jti)).skipped || '') &&
         grantsRow(rowOf(watched.jti)).observed === true,
         'K1. ssf.signalsRevokeGrants off records the reaction as skipped ' +
         'and revokes nothing; in development without ' +
         'ssf.actOnSignalsInDevelopment it is observed and revokes nothing',
         JSON.stringify([rowOf(switchedOff.jti).reactions,
                         rowOf(watched.jti).reactions]));

    // --- Q. an agent reported compromised (#3028) ---------------------------
    const AGENT = 'urn:uuid:0b1f4d5e-1111-4222-8333-444455556666';
    const agentSet = function (iss, uri) {
      return set('x', { format: 'complex',
        agent: { format: 'uri', uri: uri } }, { iss: iss, events: {
        'urn:iya:sts:secevent:event-type:agent-runtime-compromised': {}
      } });
    };
    const reported = async function (id, claims, broken) {
      delete claims.events[RISC + 'x'];
      const text = sign(claims);
      await rx.receive(federation.get(id),
        broken ? text.slice(0, -6) + 'AAAAAA' : text, 'push');
      return (rowOf(claims.jti).reactions || [])[0] || {};
    };
    const fromPartner = await reported('partner', agentSet(ISS, AGENT));
    const fromMdm = await reported('mdm', agentSet('https://mdm.test', AGENT));
    const forged = await reported('partner', agentSet(ISS, AGENT), true);
    const nobody = await reported('partner',
                                  agentSet(ISS, 'urn:uuid:unknown'));
    config.setOverride('ssf.actOnSignalsInDevelopment', false);
    const seenOnly = await reported('partner', agentSet(ISS, AGENT));
    config.setOverride('ssf.actOnSignalsInDevelopment', true);
    note(JSON.stringify(stoppedAgents) === JSON.stringify([
      'federation:partner ' + AGENT, 'federation:mdm ' + AGENT]) &&
         fromPartner.done === true && fromMdm.done === true &&
         !forged.reaction && nobody.done === false &&
         /No such agent/.test(nobody.why || '') &&
         seenOnly.observed === true,
         'Q1. either kind of partner\'s verified agent-runtime-compromised ' +
         'suspends the agent it names; an unverified one does nothing, an ' +
         'unknown agent is said, and development only observes',
         JSON.stringify([stoppedAgents, fromPartner, fromMdm, forged, nobody,
                         seenOnly]));

    const riskSet = function (level, uri) {
      return Object.assign(agentSet(ISS, uri || AGENT), { events: {
        [CAEP + 'risk-level-change']: { principal: 'AGENT',
          current_level: level, previous_level: 'LOW' } } });
    };
    const raised = await reported('partner', riskSet('HIGH'));
    const lowered = await reported('partner', riskSet('LOW'));
    const forgedRisk = await reported('partner', riskSet('HIGH'), true);
    const noAgent = await reported('partner',
                                   riskSet('HIGH', 'urn:uuid:unknown'));
    config.setOverride('ssf.actOnSignalsInDevelopment', false);
    const seenRisk = await reported('partner', riskSet('HIGH'));
    config.setOverride('ssf.actOnSignalsInDevelopment', true);
    note(scoredAgents.join() === ['HIGH', 'LOW'].map(function (level) {
      return 'federation:partner ' + AGENT.slice('urn:uuid:'.length) + ' ' +
             level;
    }).join() && raised.done === true && raised.reaction === R.SCORE_AGENT &&
         lowered.done === false && !forgedRisk.reaction &&
         noAgent.done === false && /No such agent/.test(noAgent.why || '') &&
         seenRisk.observed === true,
         'Q2. a partner\'s verified risk-level-change about an agent is one ' +
         'more assessment of it; an unverified one is none, an unknown ' +
         'agent is said, and development only observes',
         JSON.stringify([scoredAgents, raised, lowered, forgedRisk, noAgent,
                         seenRisk]));

    // --- L. what the conformance suite's receiver plans ask (#932) --------
    const cfMade = federation.create({ fedId: 'conf',
      fedRole: 'service-provider', fedProtocol: 'ssf', fedPeer: CF });
    [['fedEnabled', 'TRUE'], ['fedSignalsTokenUrl', CF + '/token'],
     ['fedSignalsClientId', 'cf-rx'], ['fedSignalsClientSecret', 'cf-s'],
     ['fedSignalsDelivery', 'push'], ['fedSignalEmailMatch', 'TRUE']]
      .forEach(function (one) {
        setField('conf', one[0], one[1]);
      });
    federation.update('conf', { field: 'fedSignalsEvents', mode: 'add',
                                value: CAEP + 'session-revoked' });
    const cfRel = function () {
      return federation.get('conf');
    };
    const ctx = { actor: 'tester', base: 'https://rx.test/realm/r' };
    const cfFound = await rx.act({ action: 'signals-discover', id: 'conf' },
                                 ctx);
    const cfCreated = await rx.act({ action: 'signals-create-stream',
                                     id: 'conf' }, ctx);
    const cfTokenCall = requests.filter(function (r) {
      return r.url === CF + '/token';
    })[0] || { raw: '' };
    const created = requests.filter(function (r) {
      return r.url === CF + '/stream' && r.method === 'POST';
    })[0] || { body: {} };
    note(cfMade.ok && cfFound.ok && cfCreated.ok &&
         urls.holds(jwksForgotten, CF + '/jwks') &&
         /scope=ssf\.read\+ssf\.manage/.test(cfTokenCall.raw) &&
         created.body.delivery.endpoint_url ===
           'https://rx.test/realm/r/federation/signals/conf' &&
         JSON.stringify(created.body.events_requested) ===
           JSON.stringify([CAEP + 'session-revoked']),
         'L1. discovery fetches the keys afresh; the token asks for both ' +
         'of the CAEP interoperability profile\'s scopes; a push stream ' +
         'asks for fedSignalsEvents at the realm\'s push endpoint',
         JSON.stringify([cfMade.errors, cfFound.errors, cfCreated.errors,
                         jwksForgotten, cfTokenCall.raw, created.body]));

    // A token the partner has forgotten: one 401, one fresh token, and the
    // request again.
    cfForgotten.push('Bearer cf-token-1');
    const cfRead = await rx.act({ action: 'signals-read-stream', id: 'conf' },
                                ctx);
    const reads = requests.filter(function (r) {
      return /^https:\/\/cf\.test\/stream\?/.test(r.url) &&
             r.method === 'GET';
    });
    note(cfRead.ok && reads.length === 2 &&
         reads[0].auth === 'Bearer cf-token-1' &&
         reads[1].auth === 'Bearer cf-token-2',
         'L2. a 401 from the partner drops the cached token and the request ' +
         'is sent once more with a fresh one',
         JSON.stringify([cfRead.errors, reads.map(function (r) {
           return r.auth;
         })]));

    // The replacement: every receiver-supplied property, and a new header.
    const oldHeader = created.body.delivery.authorization_header;
    const cfReplaced = await rx.act({ action: 'signals-replace-stream',
                                      id: 'conf' }, ctx);
    const put = requests.filter(function (r) {
      return r.url === CF + '/stream' && r.method === 'PUT';
    })[0] || { body: { delivery: {} } };
    const newHeader = put.body.delivery.authorization_header;
    const pushWith = async function (header) {
      const r = res();
      await rx.pushRoute({ params: { id: 'conf' },
                           headers: { authorization: header }, body: 'x' }, r);
      return r.statusCode;
    };
    const oldStatus = await pushWith(oldHeader);
    const newStatus = await pushWith(newHeader);
    note(cfReplaced.ok && put.body.stream_id === 'cf-1' &&
         put.body.delivery.method === 'urn:ietf:rfc:8935' &&
         put.body.delivery.endpoint_url ===
           created.body.delivery.endpoint_url &&
         JSON.stringify(put.body.events_requested) ===
           JSON.stringify([CAEP + 'session-revoked']) &&
         !!put.body.description && !!newHeader && newHeader !== oldHeader &&
         oldStatus === 401 && newStatus === 400,
         'L3. a replacement PUTs the stream_id and every receiver-supplied ' +
         'property, and the push endpoint then takes only the new header ' +
         '(the old one 401, the new one past it to the SET)',
         JSON.stringify([cfReplaced.errors, put.body, oldStatus,
                         newStatus]));

    const cfStatus = await rx.act({ action: 'signals-read-status',
                                    id: 'conf' }, ctx);
    note(cfStatus.ok && cfStatus.signals.streamStatus === 'paused',
         'L4. the status is read from the status endpoint and held',
         JSON.stringify([cfStatus.errors, cfStatus.signals &&
                         cfStatus.signals.streamStatus]));

    // A stream-updated, and a verification the partner started.
    const SSF = 'https://schemas.openid.net/secevent/ssf/event-type/';
    const cfSet = function (uri, payload) {
      return sign({ iss: CF, aud: 'realm-rx',
        jti: crypto.randomBytes(8).toString('hex'),
        iat: Math.floor(Date.now() / 1000),
        sub_id: { format: 'opaque', id: 'cf-1' },
        events: { [uri]: payload } });
    };
    const updated = await rx.receive(cfRel(), cfSet(SSF + 'stream-updated',
      { status: 'disabled', reason: 'maintenance' }), 'push');
    const unsolicited = await rx.receive(cfRel(),
      cfSet(SSF + 'verification', {}), 'push');
    const cfRows = rx.report({ relationship: 'conf' }).received;
    note(updated.ok && unsolicited.ok &&
         rx.view(cfRel()).streamStatus === 'disabled' &&
         cfRows.some(function (r) {
           return (r.reactions || []).some(function (x) {
             return x.event === 'verification' &&
                    /transmitter-initiated/.test(x.why || '');
           });
         }) && !rx.view(cfRel()).verifiedAt,
         'L5. a stream-updated records the status the partner gives; a ' +
         'verification with no state is acknowledged and recorded, and ' +
         'verifies nothing',
         JSON.stringify([updated, unsolicited, cfRows]));

    // A session-revoked a POLICY initiated is a revocation (CAEP 1.0
    // sections 2 and 3.1), no longer dropped as an expiry.
    session('s5', 'partner', 'sid-5');
    const byPolicy = set('session-revoked', { format: 'complex',
      user: { format: 'iss_sub', iss: ISS, sub: 'ext-alice' },
      session: { format: 'opaque', id: 'sid-5' } },
      {}, { initiating_entity: 'policy',
            reason_admin: { en: 'Policy Violation: C076E822' } });
    await rx.receive(rel(), sign(byPolicy), 'push');
    note(ended.indexOf('s5') >= 0,
         'L6. a session-revoked whose initiating_entity is policy ends the ' +
         'session it names', JSON.stringify(ended));

    // --- N. one poll of a stream at a time (run #493) ----------------------
    // The conformance suite's CAEP interoperability module, by poll: the
    // acknowledgement of its verification makes it generate the profile's
    // events, a wait inside that very request, and a second poll in that
    // wait left them with nobody. This partner keeps the same shape and
    // counts a poll that arrives while another is still being answered.
    const SV = 'https://sv.test';
    const svQueue = [];
    const svAcked = [];
    const svMade = [];
    let svBusy = 0;
    let svOverlaps = 0;
    let svVerification = '';
    const svSet = function (uri, payload) {
      const jti = crypto.randomBytes(8).toString('hex');
      return { jti: jti, token: sign({ iss: SV, aud: 'realm-sv', jti: jti,
        iat: Math.floor(Date.now() / 1000),
        sub_id: { format: 'opaque', id: 'sv-1' },
        events: { [uri]: payload } }) };
    };
    const svWait = function (ms) {
      return new Promise(function (resolve) {
        setTimeout(resolve, ms);
      });
    };
    const svPoll = async function (body) {
      svBusy += 1;
      if (svBusy > 1) {
        svOverlaps += 1;
      }
      try {
        for (const jti of [].concat(body.ack || [])) {
          svAcked.push(jti);
          if (jti === svVerification && svMade.length === 0) {
            await svWait(60);
            [CAEP + 'session-revoked', CAEP + 'credential-change']
              .forEach(function (uri) {
                const one = svSet(uri, { initiating_entity: 'policy' });
                svMade.push(one.jti);
                svQueue.push(one);
              });
          }
        }
        await svWait(15);
        const sets = {};
        svQueue.splice(0, Number(body.maxEvents) || 0)
          .forEach(function (one) {
            sets[one.jti] = one.token;
          });
        return await answer(200, { sets: sets,
                                   moreAvailable: svQueue.length > 0 });
      } finally {
        svBusy -= 1;
      }
    };
    const svDoc = { issuer: SV, jwks_uri: SV + '/jwks',
      configuration_endpoint: SV + '/stream', status_endpoint: SV + '/status',
      verification_endpoint: SV + '/verify',
      delivery_methods_supported: ['urn:ietf:rfc:8936'] };
    const realFetch = fedHttp.fetchPublished;
    let svPolled = 0;
    fedHttp.fetchPublished = function (url, opts) {
      const o = opts || {};
      if (!/^https:\/\/sv\.test\//.test(url)) {
        return realFetch(url, opts);
      }
      const body = o.body && o.body.charAt(0) === '{' ? JSON.parse(o.body)
                                                     : {};
      if (/\/\.well-known\/ssf-configuration/.test(url)) {
        return answer(200, svDoc);
      }
      if (url === SV + '/token') {
        return answer(200, { access_token: 'sv-token', expires_in: 3600 });
      }
      if (url === SV + '/stream' && o.method === 'POST') {
        return answer(201, { stream_id: 'sv-1', aud: 'realm-sv',
          delivery: { method: 'urn:ietf:rfc:8936',
                      endpoint_url: SV + '/poll?stream_id=sv-1' } });
      }
      if (url === SV + '/verify') {
        const one = svSet(SSF + 'verification', { state: body.state });
        svVerification = one.jti;
        svQueue.push(one);
        return answer(204, null);
      }
      if (url === SV + '/poll?stream_id=sv-1') {
        svPolled += 1;
        return svPoll(body);
      }
      return answer(404, { error: 'not here' });
    };
    federation.create({ fedId: 'sv', fedRole: 'service-provider',
                        fedProtocol: 'ssf', fedPeer: SV });
    [['fedEnabled', 'TRUE'], ['fedSignalsTokenUrl', SV + '/token'],
     ['fedSignalsClientId', 'sv-rx'], ['fedSignalsClientSecret', 'sv-s'],
     ['fedSignalsDelivery', 'poll']].forEach(function (one) {
      setField('sv', one[0], one[1]);
    });
    await rx.act({ action: 'signals-discover', id: 'sv' }, ctx);
    const svStream = await rx.act({ action: 'signals-create-stream',
                                    id: 'sv' }, ctx);
    const svVerify = await rx.act({ action: 'signals-verify', id: 'sv' },
                                  ctx);
    // The administrator's poll-now and the scheduler job's run, together.
    const together = await Promise.all([
      rx.act({ action: 'signals-poll-now', id: 'sv' }, ctx),
      rx.pollAll()]);
    await rx.act({ action: 'signals-poll-now', id: 'sv' }, ctx);
    note(svStream.ok && svVerify.ok && together[0].ok && svOverlaps === 0 &&
         svMade.length === 2 && svQueue.length === 0 &&
         svMade.every(function (jti) {
           return svAcked.indexOf(jti) >= 0;
         }),
         'N1. a poll-now and the poll job together poll the stream one at a ' +
         'time, so the events the partner makes on the verification\'s ' +
         'acknowledgement are all received and acknowledged',
         JSON.stringify([svStream.errors, svVerify.errors,
                         together[0].errors, svOverlaps, svMade, svAcked,
                         svQueue.length]));

    // ANOTHER PROCESS'S poll, as its mark on the shared row: the job leaves
    // the stream to its next run, and a poll-now waits for the mark to go.
    const marked = rx.stateOf('sv');
    marked.pollingBy = 'another-process';
    marked.pollingUntil = Date.now() + 60000;
    rx.save(marked);
    svPolled = 0;
    await rx.pollAll();
    const skipped = svPolled === 0;
    const held = rx.stateOf('sv');
    held.pollingUntil = Date.now() + 400;
    rx.save(held);
    const waitedFrom = Date.now();
    const afterMark = await rx.act({ action: 'signals-poll-now', id: 'sv' },
                                   ctx);
    const waited = Date.now() - waitedFrom;
    const cleared = rx.stateOf('sv');
    note(skipped && afterMark.ok && svPolled > 0 && waited >= 300 &&
         !cleared.pollingBy,
         'N2. a stream another process is polling is skipped by the job, ' +
         'and a poll-now waits for that process\'s mark to end, then polls ' +
         'and leaves no mark of its own',
         JSON.stringify([skipped, afterMark.errors, svPolled, waited,
                         cleared.pollingBy, cleared.pollingUntil]));
    fedHttp.fetchPublished = realFetch;

    // --- J. forgetting ------------------------------------------------------
    fedBlocks.block('partner', 'ft-alice', { event: 'test' });

    // EVERY REACTION THIS FILE'S REAL RECEIVER WROTE, AGAINST THE PAGE'S MODEL
    // (#1353): a stream-updated's `status` was recorded and undeclared, so the
    // operator's Signals page answered 500 once a partner sent one.
    {
      const Ajv = require('ajv');
      const spec = require(ROOT + '/mgmt-api/admin_api_spec');
      const adminApi = require(ROOT + '/mgmt-api/admin_api');
      const document = spec.buildSpec(adminApi.ROUTES, { authRequired: true });
      const resolve = function (one) {
        return one.$ref ? document.components.schemas[
          one.$ref.split('/').pop()] : one;
      };
      let answer = null;
      Object.keys(document.paths).forEach(function (one) {
        const get = document.paths[one].get;
        if (get && get.operationId === 'getPartnerSignals') {
          answer = get.responses['200'].content['application/json'].schema;
        }
      });
      const validateRow = new Ajv({ strict: false, allErrors: true }).compile({
        allOf: [resolve(resolve(answer).properties.received).items],
        components: document.components });
      const seen = rx.arrivals();
      const refused = seen.filter(function (row) {
        return !validateRow(row);
      });
      const members = {};
      seen.forEach(function (row) {
        (row.reactions || []).forEach(function (one) {
          Object.keys(one).forEach(function (name) {
            members[name] = true;
          });
        });
      });
      note(seen.length > 0 && refused.length === 0 && members.status,
           'M1. every arrival the real receiver recorded, of every reaction ' +
           'above, meets the model the Signals page is held to',
           JSON.stringify(refused.slice(0, 2)) + ' members ' +
           Object.keys(members).join(','));
    }
    const forgot = await rx.forget(rel(), { actor: 'tester' });
    // Its stream state is a marker since #1590 (`ssf_stream_state.js` E):
    // no stream and no secret, and read as `new` wherever it is shown.
    const left = rx.stateOf('partner');
    note(forgot.blocks === 1 && !fedBlocks.blockOf('partner', 'ft-alice') &&
         left.deleted === true && !left.streamId &&
         !left.pushSecretDigest && !left.pollEndpoint,
         'J1. forgetting a relationship lifts its blocks and drops its ' +
         'stream state', JSON.stringify(forgot));

    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'ssf-transmitters-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', FT_ROOT: ROOT, FT_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // No report: the child died first; its exit and stderr are below.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'ssf_transmitters',
  describe: 'a federation partner\'s Shared Signals (#153, #373, #374): ' +
            'the policy by relationship kind, discovery, the partner\'s own ' +
            'sessions ended, the sign-in block and its lifting, refusals, ' +
            'the email rule, a signals-only partner, the push endpoint, ' +
            'forgetting',
  run: run
};
