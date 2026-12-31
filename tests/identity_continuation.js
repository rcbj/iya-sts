// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: identity_continuation.js
//
// ===========================================================================
// WORK CARRIED ON AT A FURTHER AUTHORIZATION SERVER (#3513,
// draft-mcguinness-oauth-id-continuation-assertion-02), both halves in one
// process: the identity provider that begins and continues a chain
// (`identity_continuation.ts`), and the server that accepted an ID-JAG and
// says so (`continuation_assertion_issuer.ts`).
//
// Each case changes one thing of a request that works, so what refuses it is
// that one thing.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  const kit = require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js');
  kit.inChild(async function (w) {
    const note = w.note;
    const helpers = w.load('common/helpers');
    const config = w.load('common/config');
    const crypto = w.load('common/crypto');
    const codes = w.load('common/error_codes');
    const applications = w.load('common/applications');
    const servers = w.load('oauth-oidc/authorization_servers');
    const Continuation = w.load('oauth-oidc/identity_continuation');
    const Attester = w.load('oauth-oidc/continuation_assertion_issuer');
    const Register = w.load('oauth-oidc/continuation_register');
    const Trusted = w.load('oauth-oidc/trusted_issuers');
    const T = 'urn:ietf:params:oauth:token-type:';
    const FIRST = w.outside.issuer('https://as.first-' + w.stamp +
      '.example');
    const OTHER = w.outside.issuer('https://as.other-' + w.stamp +
      '.example');
    const NEXT = 'https://as.next-' + w.stamp + '.example';
    const LAST = 'https://as.last-' + w.stamp + '.example';
    const alice = 'alice-' + w.stamp;
    const aliceSub = helpers.subjectForName(alice);
    const live = new Set(['s-1', 's-2']);
    let nth = 0;

    const client = function (name) {
      const id = 'ica-' + name + '-' + w.stamp;
      w.must(applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'], fields: { oauthClientId: [id] } }),
      'the client ' + name);
      return id;
    };
    const app = client('app');
    const gateway = client('gateway');
    const stranger = client('stranger');

    // Each server's keys, where its jwksUri is.
    const jwks = {};
    [FIRST, OTHER].forEach(function (one) {
      jwks[one.issuer + '/jwks'] = one.jwks;
    });
    w.load('oauth-oidc/client_jwks').ensure = async function (uri) {
      return jwks[uri] ? { ok: true, jwks: jwks[uri] }
        : { ok: false, jwks: null };
    };

    const read = function (token) {
      return JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
        .toString('utf8'));
    };
    const base = function (clientId, extra) {
      return Object.assign({ profileId: '', issuer: w.ISSUER,
        clientId: clientId, clientAuthenticated: true, resources: [],
        scope: w.READ, details: null, dpopJkt: w.JKT,
        permittedAudiences: [FIRST.issuer, NEXT, LAST],
        serverOf: function () {
          return null;
        },
        tokenKind: function () {
          return 'id_token';
        },
        boundIdTokenRefusal: function () {
          return null;
        },
        sessionLive: function (sid) {
          return live.has(sid);
        } }, extra || {});
    };
    // The first ID-JAG, from an ID Token of a sign-in.
    const root = async function (extra, claims) {
      const now = Math.floor(Date.now() / 1000);
      nth += 1;
      const made = await Continuation.issue(base(app, Object.assign({
        audiences: [FIRST.issuer], subjectTokenType: T + 'id_token',
        subjectToken: helpers.signJwt(Object.assign({ iss: w.ISSUER,
          sub: aliceSub, aud: app, iat: now, exp: now + 600, sid: 's-1',
          auth_time: now - 5, acr: '1', amr: ['pwd'], jti: 'it-' + nth },
        claims || {}), { grant: 'test', client_id: app }) }, extra || {})));
      return made.ok === true ? read(made.response.access_token)
        : { refused: made };
    };
    // What the first server says of it.
    const word = function (handle, claims, options) {
      const now = Math.floor(Date.now() / 1000);
      nth += 1;
      const said = Object.assign({ aud: w.ISSUER,
        identity_continuation_handle: handle,
        act: { iss: w.ISSUER, sub: gateway }, cnf: { jkt: w.JKT },
        iat: now, exp: now + 120, jti: 'ica-' + w.stamp + '-' + nth },
      claims || {});
      const o = options || {};
      return (o.by || FIRST).sign(said, { typ: o.typ || Continuation.TYP });
    };
    const go = function (assertion, extra) {
      return Continuation.issue(base(gateway, Object.assign({
        audiences: [NEXT], subjectTokenType: Continuation.TYPE,
        subjectToken: assertion }, extra || {})));
    };
    const refused = function (what, code, error, made) {
      note(made && made.ok === false && made.code === code &&
        made.error === error && !made.response &&
        String(made.sentence).indexOf('STS-') < 0, what + ' is refused',
      'wanted ' + code + ', got ' + JSON.stringify(made).slice(0, 400));
    };
    const allows = function (extra) {
      return Object.assign({ actors: [gateway, app], audiences: [NEXT, LAST],
        attesters: [{ issuer: FIRST.issuer,
                      jwksUri: FIRST.issuer + '/jwks' }] }, extra || {});
    };
    const record = function (continuation, more) {
      const rows = [continuation ? { issuer: FIRST.issuer,
        continuation: continuation } : { issuer: FIRST.issuer }]
        .concat(more || []);
      return servers.setMember(servers.DEFAULT_ID,
        'identity_assertion_targets', rows);
    };
    w.must(servers.create({ id: servers.DEFAULT_ID }), 'the server profile');

    // --- 1. When a chain begins.
    w.must(record(allows()), 'the record');
    note((await root()).identity_continuation_handle === undefined,
      '1. with the setting off, nothing is added to an ID-JAG');
    config.setOverride('oauth2.identityContinuation', '02');
    // One sign-in begins most of the chains here, and they are counted
    // together.
    config.setOverride('oauth2.continuationHops', 500);
    let first = await root();
    const HANDLE = /^[A-Za-z0-9_-]{43}$/;
    note(HANDLE.test(first.identity_continuation_handle),
      '1. on, the first ID-JAG carries a handle', JSON.stringify(first));
    note((await root()).identity_continuation_handle !==
      first.identity_continuation_handle, '1. each has its own');
    note((await root({}, { sid: undefined })).sub === aliceSub &&
      (await root({}, { sid: undefined })).identity_continuation_handle ===
        undefined, '1. a sign-in with no session begins none, and the ' +
        'ID-JAG is issued');
    note((await root({}, { sid: 's-gone' })).identity_continuation_handle ===
      undefined, '1. nor does a session that has ended');
    record(null);
    note((await root()).identity_continuation_handle === undefined,
      '1. nor a server whose record says nothing of it');
    record(allows({ clients: [stranger] }));
    note((await root()).identity_continuation_handle === undefined,
      '1. nor a client the record does not name');
    record(allows({ anchors: ['grant'] }));
    note((await root()).identity_continuation_handle === undefined,
      '1. nor a session where only a grant may');
    [{ actors: [] }, { audiences: undefined }, { audiences: ['nope'] },
     { anchors: ['cookie'] }, { colour: ['red'] },
     { attesters: [{ issuer: 'x' }] },
     { attesters: [{ issuer: 'x', jwks: { keys: [] } }] },
     { attesters: [{ issuer: 'x', jwks: { keys: [{ kty: 'EC', crv: 'P-256',
       x: 'AA', y: 'AA', d: 'AA' }] } }] },
     { attesters: [{ issuer: 'x', jwksUri: 'https://x.example/jwks',
       jwks: { keys: [{ kty: 'EC' }] } }] }, { attesters: undefined },
     { identities: [{ client: 'a', iss: 'b' }] }].forEach(function (one) {
      const out = record(allows(one));
      note(out.ok === false && codes.codeOf(out) === 'STS-ADMIN-1160',
        '1. a record with ' + JSON.stringify(one) + ' is not stored',
        JSON.stringify(out).slice(0, 200));
    });

    // --- 2. The next ID-JAG.
    w.must(record(allows()), 'the record again');
    first = await root();
    const handle = first.identity_continuation_handle;
    let made = await go(word(handle));
    let got = made.ok ? read(made.response.access_token) : {};
    note(got.sub === aliceSub && got.aud === NEXT && got.scope === w.READ &&
      got.client_id === gateway && got.cnf.jkt === w.JKT,
    '2. the gateway is given one for the next server, about the person',
    JSON.stringify(made).slice(0, 400));
    note(got.auth_time === first.auth_time && got.acr === '1' &&
      JSON.stringify(got.amr) === '["pwd"]',
    '2. with the sign-in the chain began with');
    note(JSON.stringify(got.act) === JSON.stringify({ iss: w.ISSUER,
      sub: gateway, act: { iss: w.ISSUER, sub: app } }),
    '2. and both who acted, the latest outermost', JSON.stringify(got.act));
    note(HANDLE.test(got.identity_continuation_handle) &&
      got.identity_continuation_handle !== handle &&
      made.response.token_type === 'N_A' && !made.response.refresh_token,
    '2. a handle of its own, and no refresh token');
    const rows = Register.list('').rows;
    note(JSON.stringify(rows).indexOf(handle) < 0 &&
      rows.some(function (one) {
        return one.hops.length === 2 && one.hops[1].parent === one.hops[0].id;
      }), '2. the register has the two steps and neither handle');

    // --- 3. The assertion.
    const signed = word(handle);
    const now = Math.floor(Date.now() / 1000);
    const wrong = [
      ['another typ', word(handle, {}, { typ: 'JWT' })],
      ['another signer', word(handle, {}, { by: OTHER })],
      ['a signer that says it is another', word(handle,
        { iss: FIRST.issuer }, { by: OTHER })],
      ['a changed payload', signed.replace(/\.[^.]+\./, '.' + Buffer.from(
        JSON.stringify(Object.assign(read(signed), { exp: now + 200 })))
        .toString('base64url') + '.')],
      ['a handle nobody issued', word('A'.repeat(43))],
      ['another audience', word(handle, { aud: NEXT })],
      ['a list of audiences', word(handle, { aud: [w.ISSUER] })],
      ['a subject', word(handle, { sub: aliceSub })],
      ['a scope', word(handle, { scope: w.READ })],
      ['no actor', word(handle, { act: undefined })],
      ['an actor with a chain', word(handle, { act: { iss: w.ISSUER,
        sub: gateway, act: { iss: 'x', sub: 'y' } } })],
      ['another actor', word(handle, { act: { iss: w.ISSUER,
        sub: stranger } })],
      ['an actor of another namespace', word(handle, { act: {
        iss: FIRST.issuer, sub: gateway } })],
      ['no key', word(handle, { cnf: undefined })],
      ['two keys', word(handle, { cnf: { jkt: w.JKT, 'x5t#S256': 'a' } })],
      ['no jti', word(handle, { jti: undefined })],
      ['a life too long', word(handle, { exp: now + 400 })],
      ['a time past', word(handle, { iat: now - 200, exp: now - 100 })],
      ['a time to come', word(handle, { iat: now + 100, exp: now + 200 })],
      ['an nbf to come', word(handle, { nbf: now + 100 })],
      ['five parts', signed + '.a.b']];
    for (const one of wrong) {
      refused('3. an assertion with ' + one[0], 'STS-AGENT-0955',
        'invalid_request', await go(one[1]));
    }
    note((await go(signed)).ok === true, '3. and the one they were made ' +
      'from is accepted, so none of them spent it');

    // --- 4. The request.
    refused('4. two audiences', 'STS-AGENT-0955', 'invalid_request',
      await go(word(handle), { audiences: [NEXT, LAST] }));
    refused('4. an actor_token', 'STS-AGENT-0955', 'invalid_request',
      await go(word(handle), { actorToken: true }));
    refused('4. a parameter sent twice', 'STS-AGENT-0955', 'invalid_request',
      await go(word(handle), { repeated: 'scope' }));
    refused('4. a client that did not authenticate', 'STS-AGENT-0900',
      'invalid_client', await go(word(handle),
        { clientAuthenticated: false }));
    refused('4. another key', 'STS-AGENT-0956', 'invalid_dpop_proof',
      await go(word(handle), { dpopJkt: 'C'.repeat(43) }));
    refused('4. no key', 'STS-AGENT-0956', 'invalid_dpop_proof',
      await go(word(handle), { dpopJkt: '' }));
    refused('4. a client the chain does not name', 'STS-AGENT-0957',
      'unauthorized_client', await go(word(handle, { act: { iss: w.ISSUER,
        sub: stranger } }), { clientId: stranger }));
    refused('4. a server the chain does not name', 'STS-AGENT-0959',
      'invalid_target', await go(word(handle),
        { audiences: ['https://elsewhere.example'] }));
    refused('4. a server the client may not have one for', 'STS-AGENT-0908',
      'invalid_target', await go(word(handle), { permittedAudiences: [] }));
    refused('4. no scope', 'STS-AGENT-0960', 'invalid_scope',
      await go(word(handle), { scope: '' }));
    refused('4. a person whose home refuses', 'STS-AGENT-0961',
      'unauthorized_client', await go(word(handle), { home: async () => {
        return { ok: false };
      } }));

    // --- 5. One assertion, one ID-JAG.
    const once = word(handle);
    const both = await Promise.all([go(once), go(once)]);
    note(both.filter((one) => one.ok === true).length === 1,
      '5. of two at once, one is answered', JSON.stringify(both)
        .slice(0, 300));
    const won = both.filter((one) => one.ok === true)[0];
    const again = await go(once);
    note(again.ok === true && again.response.access_token ===
      won.response.access_token, '5. sent again, it is given the same one');
    // A retry is asked what the first request was: home, and who it is about.
    const homes = [];
    refused('5. sent again, when home refuses', 'STS-AGENT-0961',
      'unauthorized_client', await go(once, { home: async (who) => {
        homes.push(who);
        return { ok: false };
      } }));
    note(homes.join() === aliceSub, '5. and home is asked by the subject',
      homes.join());
    refused('5. sent again, when home does not answer', 'STS-AGENT-0962',
      'temporarily_unavailable', await go(once, { home: async () => {
        return { ok: false, unanswered: true };
      } }));
    const naming = helpers.nameForSubjectOrThrow;
    helpers.nameForSubjectOrThrow = function () {
      return '';
    };
    refused('5. sent again, when the person is gone', 'STS-AGENT-0954',
      'invalid_continuation', await go(once));
    helpers.nameForSubjectOrThrow = function () {
      throw new Error('the directory could not be read');
    };
    refused('5. sent again, when the directory cannot be read',
      'STS-AGENT-0962', 'temporarily_unavailable', await go(once));
    helpers.nameForSubjectOrThrow = naming;
    refused('5. sent again for something else', 'STS-AGENT-0955',
      'invalid_request', await go(once, { audiences: [LAST] }));
    refused('5. sent again with another key', 'STS-AGENT-0956',
      'invalid_dpop_proof', await go(once, { dpopJkt: 'C'.repeat(43) }));
    config.setOverride('oauth2.continuationRetryS', 0);
    const single = word(handle);
    note((await go(single)).ok === true, '5. with no time for a retry');
    refused('5. a second use', 'STS-AGENT-0955', 'invalid_request',
      await go(single));
    config.clearOverride('oauth2.continuationRetryS');

    // --- 6. What the chain allows is fixed, and the record narrows it.
    record(allows({ scopes: [w.READ], resources: [w.AUDIENCE] }));
    const narrow = (await root()).identity_continuation_handle;
    record(allows({ scopes: [w.READ, w.WRITE] }));
    refused('6. a scope allowed after the chain began', 'STS-AGENT-0960',
      'invalid_scope', await go(word(narrow), { scope: w.WRITE }));
    note((await go(word(narrow))).ok === true, '6. and the first one is ' +
      'still allowed');
    record(allows({ audiences: [LAST] }));
    refused('6. a server taken out of the record', 'STS-AGENT-0959',
      'invalid_target', await go(word(handle)));
    record(allows({ attesters: [{ issuer: OTHER.issuer,
      jwksUri: OTHER.issuer + '/jwks' }] }));
    refused('6. a server no longer trusted to attest', 'STS-AGENT-0955',
      'invalid_request', await go(word(handle)));
    note((await go(word(handle, {}, { by: OTHER }))).ok === true,
      '6. another that is, is believed');
    record(allows({ attesters: [{ issuer: FIRST.issuer,
      jwksUri: 'https://gone.example/jwks' }] }));
    refused('6. keys that cannot be fetched', 'STS-AGENT-0963',
      'temporarily_unavailable', await go(word(handle)));

    record(allows({ attesters: [{ issuer: FIRST.issuer,
      jwks: jwks[FIRST.issuer + '/jwks'] }] }));
    note((await go(word(handle))).ok === true, '6. an attester\'s keys may ' +
      'be in the record itself');
    record(allows({ attesters: [{ issuer: FIRST.issuer,
      jwks: jwks[OTHER.issuer + '/jwks'] }] }));
    refused('6. and no others are believed', 'STS-AGENT-0955',
      'invalid_request', await go(word(handle)));

    // --- 7. A second step, its line, and the limits.
    const nextIs = w.outside.issuer(NEXT);
    jwks[NEXT + '/jwks'] = nextIs.jwks;
    const second = { issuer: NEXT, continuation: allows({
      audiences: [LAST], attesters: [{ issuer: NEXT,
        jwksUri: NEXT + '/jwks' }] }) };
    record(allows(), [second]);
    const start = (await root()).identity_continuation_handle;
    const child = read((await go(word(start))).response.access_token)
      .identity_continuation_handle;
    const onward = function (h, extra, claims) {
      return go(word(h, claims, { by: nextIs }), Object.assign({
        audiences: [LAST] }, extra || {}));
    };
    made = await onward(child);
    got = made.ok ? read(made.response.access_token) : {};
    note(got.aud === LAST && got.act.sub === gateway && got.act.act.sub ===
      app && got.act.act.act === undefined,
    '7. one actor twice in a row is one entry', JSON.stringify(made)
      .slice(0, 300));
    refused('7. an attestation by the server before', 'STS-AGENT-0955',
      'invalid_request', await go(word(child), { audiences: [LAST] }));
    record(allows(), [second, { issuer: LAST, actorDepth: 1 }]);
    got = read((await onward(child)).response.access_token);
    note(got.act.sub === gateway && got.act.act === undefined,
      '7. a server is shown no more of the line than its record says');
    config.setOverride('oauth2.actorChainDepth', 1);
    refused('7. more actors than allowed', 'STS-AGENT-0958', 'invalid_request',
      await onward(child));
    config.clearOverride('oauth2.actorChainDepth');
    config.setOverride('oauth2.continuationFanOut', 1);
    const branch = (await root({}, { sid: 's-2' }))
      .identity_continuation_handle;
    note((await go(word(branch))).ok === true, '7. one branch of one');
    refused('7. a second branch', 'STS-AGENT-0958', 'invalid_request',
      await go(word(branch)));
    config.clearOverride('oauth2.continuationFanOut');
    config.setOverride('oauth2.continuationHops', 3);
    const spent = word(branch);
    note((await go(word(branch))).ok === true, '7. the third step of three');
    refused('7. a fourth', 'STS-AGENT-0958', 'invalid_request',
      await go(spent));
    note((await root({}, { sid: 's-2' })).identity_continuation_handle ===
      undefined, '7. and beginning again is no way around it');
    config.setOverride('oauth2.continuationHops', 10);
    note((await go(spent)).ok === true, '7. the assertion a limit refused ' +
      'was not used up');
    config.setOverride('oauth2.continuationHops', 500);
    config.setOverride('oauth2.continuationRate', 1);
    const paced = [await go(word(start)), await go(word(start))];
    note(paced.some((one) => one.code === 'STS-AGENT-0958'),
      '7. more than the requests of a minute', JSON.stringify(paced)
        .slice(0, 200));
    config.clearOverride('oauth2.continuationRate');

    // The access token of a call, and this server's word for it, as section
    // 9 asks for them; section 8 asks for one client's.
    const access9 = function (clientId) {
      nth += 1;
      const at = Math.floor(Date.now() / 1000);
      return helpers.signJwt({ iss: w.ISSUER, sub: aliceSub, aud: gateway,
        client_id: clientId, typ: 'Bearer', scope: w.READ, iat: at,
        exp: at + 600, jti: 'at-' + w.stamp + '-' + nth }, { grant: 'test',
        client_id: clientId, continuation: { iss: w.ISSUER, handle: handle,
          jkt: w.JKT, eligible: true } });
    };
    const attest9 = function (given) {
      return Attester.issue({ issuer: w.ISSUER, resourceAs: { issuers: [
        { issuer: w.ISSUER, federation: 'f',
          continuation: { lifetime: 90 } }] }, clientId: gateway,
        clientAuthenticated: true, subjectToken: given,
        subjectTokenType: T + 'access_token', sent: [], repeated: '',
        dpopJkt: w.JKT, tokenKind: function () {
          return 'access_token';
        } });
    };

    // --- 8. The end.
    const chainOf = function (h) {
      return Register.find(h);
    };
    const ended = async function (what, h, by) {
      refused('8. ' + what, 'STS-AGENT-0954', 'invalid_continuation',
        await go(word(h, {}, { by: by }), by ? { audiences: [LAST] } : {}));
    };
    const sibling = read((await go(word(start))).response.access_token)
      .identity_continuation_handle;
    Register.revoke(chainOf(child).path[0].id);
    await ended('a step that was revoked', child, nextIs);
    note((await onward(sibling)).ok === true, '8. and its sibling goes on');
    Register.revoke(chainOf(start).path[0].id);
    await ended('a step below one that was revoked', sibling, nextIs);
    record(null, [second]);
    const lapsed = word(handle);
    refused('8. with no record, nobody may attest', 'STS-AGENT-0955',
      'invalid_request', await go(lapsed));
    record(allows(), [second]);
    const over = (await root({}, { sid: 's-2' }))
      .identity_continuation_handle;
    const kept = word(over);
    note((await go(kept)).ok === true, '8. a chain of a live session');
    live.delete('s-2');
    await ended('a chain whose session ended', over);
    refused('8. nor is the ID-JAG of a lost answer given then',
      'STS-AGENT-0954', 'invalid_continuation', await go(kept));
    live.add('s-2');
    await ended('it stays ended when the session is back', over);
    const last = (await root()).identity_continuation_handle;
    Register.end(chainOf(last).chain.id, 'administrator');
    await ended('a chain an administrator ended', last);

    // A client whose application is deleted: its step ends, and so does what
    // was continued from it. Nobody else's does (#3426).
    w.load('tests/tools/ended_check');
    const left = client('left');
    const theirs = await root({ clientId: left }, { aud: left });
    const beyond = read((await go(word(theirs.identity_continuation_handle)))
      .response.access_token).identity_continuation_handle;
    const leaving = access9(left);
    note(attest9(leaving).ok === true, '8. fixture: its access token is ' +
      'attested');
    w.must(applications.deleteApplication(left), 'the client is deleted');
    await ended('a chain that a deleted client began',
      theirs.identity_continuation_handle);
    await ended('and a step below that client\'s', beyond, nextIs);
    refused('8. an attestation from that client\'s access token',
      'STS-AGENT-0964', 'invalid_request', attest9(leaving));
    note((await go(word((await root()).identity_continuation_handle)))
      .ok === true, '8. and another client\'s chain goes on');

    // What descends from another client's token ends with that client: the
    // chain, whichever it hangs on, and it stays ended.
    const Origins = w.load('oauth-oidc/token_origins');
    const dpop = w.load('oauth-oidc/dpop');
    const Issue = w.load('oauth-oidc/identity_assertion_issue');
    const source = client('source');
    const from = function (at) {
      return { sts_origin_clients: [{ client_id: source, at: at }] };
    };
    const issuedAt = Date.now();
    const signed8 = await root({}, from(issuedAt));
    const step8 = await go(word(signed8.identity_continuation_handle));
    const next8 = step8.ok ? read(step8.response.access_token) : {};
    const listed8 = Origins.of(next8);
    note(Origins.of(signed8).length === 1 &&
      listed8.some((one) => one.client_id === source &&
                            one.at === issuedAt) &&
      listed8.some((one) => one.client_id === app && one.at >= issuedAt),
    '8. an ID-JAG of a later step lists what the first one descends from, ' +
      'and the client of each step above it', JSON.stringify(listed8));
    // The refresh token's grant, as `refreshClaims()` answers for one.
    const bcp = w.load('oauth-oidc/oauth2_bcp');
    const readGrant = bcp.grantMembersRead;
    bcp.grantMembersRead = function (family, jti) {
      return { unread: false, jtis: new Set([jti]) };
    };
    const opened = Issue.refreshClaims;
    Issue.refreshClaims = function () {
      nth += 1;
      return { ok: true, claims: Object.assign({ typ: 'Refresh',
        client_id: app, sub: aliceSub, username: alice, jti: 'rt-' + nth,
        scope: 'offline_access ' + w.READ, grant_at: issuedAt,
        iat: Math.floor(issuedAt / 1000),
        exp: Math.floor(issuedAt / 1000) + 600 }, from(issuedAt)) };
    };
    const granted = await root({ subjectTokenType: T + 'refresh_token' });
    Issue.refreshClaims = opened;
    const grantHandle = granted.identity_continuation_handle;
    note(!!grantHandle && chainOf(grantHandle).chain.anchor.kind ===
      'grant' && (await go(word(grantHandle))).ok === true,
    '8. fixture: a chain that hangs on a grant goes on',
    JSON.stringify(granted).slice(0, 300));
    const passed = function () {
      const now = Math.floor(Date.now() / 1000);
      nth += 1;
      const jti = 'at-txn-' + w.stamp + '-' + nth;
      helpers.signJwt({ iss: w.ISSUER, sub: aliceSub, aud: gateway,
        client_id: app, typ: 'Bearer', scope: w.READ, iat: now,
        exp: now + 600, jti: jti }, { grant: 'test', client_id: app,
        continuation: { iss: w.ISSUER, handle: handle, jkt: w.JKT,
                        eligible: true } });
      return helpers.signJwt(Object.assign({ iss: w.ISSUER, aud: w.ISSUER,
        iat: now, exp: now + 300, txn: 't-' + nth, sub: aliceSub,
        scope: w.READ, req_wl: gateway, rctx: { client: app },
        tctx: { subject_token: jti,
                identity_continuation: { handle: handle } } },
      from(issuedAt)), undefined, { header: {
        typ: helpers.TRANSACTION_TOKEN_TYPE } });
    };
    const attestTxn = function (given) {
      return Attester.issue({ issuer: w.ISSUER, resourceAs: { issuers: [
        { issuer: w.ISSUER, federation: 'f',
          continuation: { lifetime: 90 } }] }, clientId: gateway,
        clientAuthenticated: true, subjectToken: given,
        subjectTokenType: T + 'txn_token', sent: [], repeated: '',
        dpopJkt: w.JKT });
    };
    const txn = passed();
    const txnBefore = attestTxn(txn);
    note(txnBefore.ok === true, '8. fixture: a Transaction Token is ' +
      'attested', JSON.stringify(txnBefore).slice(0, 300));
    // THE LIST ENCRYPTED PER APPLICATION (#3587): plain by default, and
    // sealed for a server outside the realm where the client, or one it
    // lists, asks for it. It says and ends the same.
    const wants = function (id, value) {
      w.must(applications.updateApplication(id, { mode: 'set',
        attribute: 'oauthSealOriginClients', value: value }),
      'the option of ' + id);
    };
    const formOf = function (claims) {
      return [claims.sts_oc !== undefined,
              claims.sts_origin_clients !== undefined].join();
    };
    const step9 = async function (extra) {
      const got9 = await go(word(signed8.identity_continuation_handle),
                            extra);
      return got9.ok ? read(got9.response.access_token) : { bad: got9 };
    };
    note(formOf(signed8) === 'false,true' && formOf(next8) === 'false,true',
      '8. the list is readable by default');
    wants(app, 'FALSE');
    note(formOf(await step9()) === 'false,true', '8. and with FALSE');
    wants(app, 'TRUE');
    const hidden = await step9();
    note(formOf(hidden) === 'true,false' && JSON.stringify(Origins.of(hidden)
      .map((one) => one.client_id).sort()) === JSON.stringify([app, source]
      .sort()), '8. an earlier step\'s client has it encrypted on a later ' +
        'client\'s assertion', JSON.stringify(hidden).slice(0, 300));
    note(formOf(await root({}, from(issuedAt))) === 'true,false',
      '8. and on its own');
    const inside = function (realm) {
      return { serverOf: function () {
        return { trusts: true, realm: realm };
      } };
    };
    note(formOf(await step9(inside(w.load('common/realms').currentId()))) ===
      'false,true' && formOf(await step9(inside('another'))) ===
      'true,false', '8. a server of this realm reads it, and one of ' +
        'another realm does not');
    wants(app, '');
    wants(source, 'TRUE');
    note(formOf(await root({}, from(issuedAt))) === 'true,false',
      '8. nor where the application it came from asks');
    const bad = applications.updateApplication(app, { mode: 'set',
      attribute: 'oauthSealOriginClients', value: 'yes' });
    note(bad.ok === false && codes.codeOf(bad) === 'STS-REG-0121',
      '8. anything but TRUE or FALSE is refused', JSON.stringify(bad));
    w.must(applications.deleteApplication(source), 'the source is deleted');
    note(dpop.endedTokenCode(hidden) === 'STS-OAUTH-1060',
      '8. an encrypted list ends the assertion just the same');
    await ended('a session\'s chain that descends from a deleted client',
      signed8.identity_continuation_handle);
    await ended('a grant\'s chain that descends from it', grantHandle);
    note(chainOf(grantHandle).chain.ended === 'grant' &&
      chainOf(signed8.identity_continuation_handle).chain.ended ===
        'session', '8. and both are written down as ended');
    refused('8. an attestation from a Transaction Token that descends ' +
      'from it', 'STS-AGENT-0964', 'invalid_request', attestTxn(txn));
    note(dpop.endedTokenCode(next8) === 'STS-OAUTH-1060',
      '8. and so does the ID-JAG of the later step');
    bcp.grantMembersRead = readGrant;

    // --- 9. The server that accepted one.
    const row = Object.assign({ issuer: w.ISSUER, federation: 'f' },
      { continuation: { lifetime: 90, identities: [{ client: gateway,
        iss: w.ISSUER, sub: 'gw-there' }] } });
    const text = function (value) {
      return typeof value === 'string' && value ? value : null;
    };
    note(JSON.stringify(Trusted.stored(row, text)) === JSON.stringify(row),
      '9. a row that lets work go on is stored');
    note([{ lifetime: 301 }, { lifetime: 0 }, { colour: 1 }, true]
      .every(function (one) {
        return Trusted.stored(Object.assign({}, row, { continuation: one }),
          text) === null;
      }), '9. and one written wrong is not');
    const as = { issuers: [row] };
    const jag = { iss: w.ISSUER, identity_continuation_handle: handle,
                  cnf: { jkt: w.JKT } };
    const binding = Attester.bound(as, jag);
    note(binding && binding.handle === handle && binding.iss === w.ISSUER &&
      binding.eligible === true && binding.jkt === w.JKT,
    '9. an accepted ID-JAG is bound', JSON.stringify(binding));
    note(Attester.bound({ issuers: [{ issuer: w.ISSUER,
      federation: 'f' }] }, jag).eligible === false &&
      Attester.bound(as, { iss: w.ISSUER }) === undefined &&
      Attester.bound(as, Object.assign({}, jag, {
        identity_continuation_handle: 'short' })) === undefined,
    '9. not eligible without the row\'s word, and nothing without a handle');
    const access = function (claims, context) {
      nth += 1;
      return helpers.signJwt(Object.assign({ iss: w.ISSUER, sub: aliceSub,
        aud: gateway, client_id: app, typ: 'Bearer', scope: w.READ,
        iat: now, exp: Math.floor(Date.now() / 1000) + 600,
        jti: 'at-' + w.stamp + '-' + nth }, claims || {}),
      Object.assign({ grant: 'test', client_id: app,
        continuation: binding }, context || {}));
    };
    const attest = function (token, extra) {
      return Attester.issue(Object.assign({ issuer: w.ISSUER,
        resourceAs: as, clientId: gateway, clientAuthenticated: true,
        subjectToken: token, subjectTokenType: T + 'access_token', sent: [],
        repeated: '', dpopJkt: w.JKT,
        tokenKind: function () {
          return 'access_token';
        } }, extra || {}));
    };
    const token = access();
    made = attest(token);
    got = made.ok ? read(made.response.access_token) : {};
    note(got.aud === w.ISSUER && got.identity_continuation_handle ===
      handle && got.cnf.jkt === w.JKT && got.act.sub === 'gw-there' &&
      got.exp - got.iat === 90 && got.sub === undefined && !!got.jti &&
      made.response.identity_continuation_authorization_server === w.ISSUER &&
      !made.response.refresh_token,
    '9. the API that was called is given the server\'s word',
    JSON.stringify(made).slice(0, 400));
    note(helpers.peekJoseHeader(made.response.access_token).typ ===
      Continuation.TYP, '9. under its own typ');
    got = read(attest(access({ exp: Math.floor(Date.now() / 1000) + 30 }))
      .response.access_token);
    note(got.exp - got.iat <= 30, '9. it does not outlive the token');
    refused('9. the client the token was issued to', 'STS-AGENT-0964',
      'invalid_request', attest(token, { clientId: app }));
    refused('9. a token of no ID-JAG', 'STS-AGENT-0964', 'invalid_request',
      attest(access({}, { continuation: undefined })));
    const deal = [{ type: 'agent_transaction', transaction_id: 't1',
      actions: ['pay'], identifier: 'https://payroll.example/' }];
    const oneDeal = Attester.kept(binding, deal);
    note(oneDeal.eligible === false && oneDeal.handle === handle &&
      Attester.carried(oneDeal) === undefined && binding.eligible === true,
    '9. a token issued for one transaction keeps no word to go on');
    note(Attester.kept(binding, [{ type: 'other' }]) === binding &&
      Attester.kept(binding, undefined) === binding &&
      Attester.kept(null, deal) === null, '9. and any other keeps its own');
    refused('9. nor is there an attestation from it', 'STS-AGENT-0964',
      'invalid_request', attest(access({}, { continuation: oneDeal })));
    refused('9. a token that is not one', 'STS-AGENT-0964',
      'invalid_request', attest('x.y.z'));
    refused('9. an ID Token called an access token', 'STS-AGENT-0964',
      'invalid_request', attest(token, { tokenKind: function () {
        return 'id_token';
      } }));
    refused('9. a type it does not take', 'STS-AGENT-0964',
      'invalid_request', attest(token, { subjectTokenType: T + 'jwt' }));
    refused('9. a scope sent with it', 'STS-AGENT-0964', 'invalid_request',
      attest(token, { sent: ['scope'] }));
    refused('9. no DPoP proof', 'STS-AGENT-0966', 'invalid_dpop_proof',
      attest(token, { dpopJkt: '' }));
    refused('9. no client authentication', 'STS-AGENT-0900',
      'invalid_client', attest(token, { clientAuthenticated: false }));
    refused('9. a server that accepts none', 'STS-AGENT-0965',
      'unauthorized_client', attest(token, { resourceAs: null }));
    refused('9. a row that no longer allows it', 'STS-AGENT-0964',
      'invalid_request', attest(token, { resourceAs: { issuers: [
        { issuer: w.ISSUER, federation: 'f' }] } }));
    w.load('common/admin_stats').revoke(read(token).jti, 'a test');
    refused('9. a token that was revoked', 'STS-AGENT-0964',
      'invalid_request', attest(token));
    // --- What an administrator reads and ends.
    const { AgentContinuationsApi } =
      w.load('mgmt-api/agent_continuations_api');
    const audited = [];
    let admitted = true;
    const api = new AgentContinuationsApi(Object.assign(
      AgentContinuationsApi.defaultDeps(), {
        audit: { audit: function (row) {
          audited.push(row);
        } },
        door: { admit: function () {
          return admitted ? { name: 'an-admin' } : null;
        } },
        parseBody: function (req) {
          return req.body;
        } }));
    const answered = function (send) {
      const res = { set: function () {
        return res;
      }, type: function () {
        return res;
      }, status: function (code) {
        res.code = code;
        return res;
      }, send: function (text) {
        res.body = JSON.parse(text);
        return res;
      }, locals: {} };
      send(res);
      return res;
    };
    const every = function () {
      let all = [];
      let next = '';
      do {
        const page = answered(function (res) {
          api.list({ query: next ? { after: next } : {} }, res);
        }).body;
        all = all.concat(page.continuations);
        next = page.next;
      } while (next);
      return all;
    };
    const chainsNow = every();
    const open = chainsNow.filter(function (one) {
      return one.state === 'live' && one.steps.some(function (step) {
        return !step.revoked;
      });
    })[0];
    note(!!open && open.username && open.startedBy.sub &&
      open.steps[0].after === '' && open.steps[0].audience &&
      JSON.stringify(chainsNow).indexOf(handle) < 0,
    '10. an administrator reads the chains, and no handle',
    JSON.stringify(open).slice(0, 400));
    const send = function (action, id) {
      return answered(function (res) {
        api.act(action, { body: { id: id } }, res);
      });
    };
    const step = open.steps.filter(function (one) {
      return !one.revoked;
    })[0].id;
    admitted = false;
    note(send('end', open.id).code === undefined && every().some(
      function (one) {
        return one.id === open.id && one.state === 'live';
      }), '10. whom the policy refuses ends nothing');
    admitted = true;
    note(send('revoke', step).code === 200 && every().some(function (one) {
      return one.steps.some(function (held) {
        return held.id === step && held.revoked === true;
      });
    }), '10. a step is revoked');
    note(send('revoke', step).code === 404 && send('end', '').code === 404 &&
      send('end', 'nobody').code === 404, '10. once, and only one there is');
    note(send('end', open.id).code === 200 && every().some(function (one) {
      return one.id === open.id && one.state === 'ended';
    }) && send('end', open.id).code === 404, '10. and so is a chain ended');
    note(audited.map(function (one) {
      return one.action + ' ' + one.actor;
    }).join() === 'agent.continuation.revoked an-admin,' +
      'agent.continuation.ended an-admin' &&
      JSON.stringify(audited).indexOf(handle) < 0,
    '10. each is audited', JSON.stringify(audited));
    note(crypto.sha256Base64Url('a').length === 43 &&
      Register.purge() >= 0, '9. the purge runs');
    config.clearOverride('oauth2.continuationHops');
    config.clearOverride('oauth2.identityContinuation');
    refused('10. with the setting off again, the assertion',
      'STS-AGENT-0902', 'invalid_request', await go(word(handle)));
  });
}

module.exports = {
  name: 'identity_continuation',
  describe: 'Work is carried on at a further authorization server under the ' +
    'person\'s first authorization, once per assertion, until that ends ' +
    '(#3513)',
  run: kit.child(childMain, 'agk-ica', 90)
};
