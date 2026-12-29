// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_cells.js
//
// ---------------------------------------------------------------------------
// GNAP IN A SERVICE DEPLOYED AS CELLS (#98, `gnap/gnap_cells.ts`). The cell
// map, the inter-cell channel and the routing index are STUBBED — this
// process plays cell "a" of two, "a" and "b" — so what is held is the
// decision each door makes, not the network under it:
//
//   1. Single-cell mode stamps nothing and places nothing.
//   2. The handles a client, a resource server or a browser presents later
//      carry this cell's tag, and a handle carrying the OTHER cell's tag is
//      relayed there — with the body's bytes as they arrived, which is what
//      a GNAP proof covers.
//   3. A grant request is placed by its instance, then by a user reference
//      another cell holds, then by the person it names (their home) — an
//      assertion's person only once the assertion verifies (3b).
//   4. A token this cell does not hold: a jwt-signed token by its `jti`, any
//      other format by asking the other cells, by digest.
//   5. A grant moves once: surrendered with its rows, forgotten, forwarded;
//      a continuation that reaches the old cell relayed on, and one that was
//      relayed there already answered 503 with STS-CELL-0160.
//   6. A browser pinned here at a handle minted elsewhere pulls the grant.
//   7. The group's error codes are registered.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const stsCrypto = require('../common/crypto');

const log = require('bunyan').createLogger({ name: 'gnap_cells',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

// The two cells. `multi` is flipped by the tests below.
const PEER = { id: 'b', jurisdiction: 'ca', url: 'https://b.internal:9446',
               self: false };
const SELF = { id: 'a', jurisdiction: 'us', url: '', self: true };
let multi = false;

function stubCells() {
  log.debug("Entering stubCells().");
  const cells = require('../common/cells');
  cells.isMulti = function () {
    return multi;
  };
  cells.id = function () {
    return multi ? 'a' : '';
  };
  cells.peers = function () {
    return multi ? [PEER] : [];
  };
  cells.all = function () {
    return multi ? [SELF, PEER] : [SELF];
  };
  cells.get = function (id) {
    return id === 'a' ? SELF : (id === 'b' ? PEER : null);
  };
  log.debug("Leaving stubCells().");
}

// What the channel was asked to do, and what its `call()` answers.
const relays = [];
const calls = [];
let answer = function () {
  return {};
};

function stubChannel() {
  log.debug("Entering stubChannel().");
  const channel = require('../common/cell_channel');
  channel.relay = function (req, res, cellId, opts) {
    relays.push({ cell: cellId, reason: (opts || {}).reason,
                  body: (opts || {}).body });
    return Promise.resolve();
  };
  channel.call = function (cellId, name, body) {
    calls.push({ cell: cellId, name: name, body: body });
    return Promise.resolve(answer(cellId, name, body));
  };
  log.debug("Leaving stubChannel().");
}

function request(fields) {
  log.debug("Entering request().");
  const body = fields.json === undefined ? '' : JSON.stringify(fields.json);
  log.debug("Leaving request().");
  return Object.assign({
    method: 'POST', url: '/gnap', path: '/gnap', params: {}, query: {},
    headers: { 'content-type': 'application/json' },
    rawBody: Buffer.from(body, 'utf8'), body: body
  }, fields.req || {});
}

function response() {
  log.debug("Entering response().");
  const res = { statusCode: HttpStatus.OK, headers: {}, sent: null };
  res.status = function (s) {
    res.statusCode = s;
    return res;
  };
  res.set = function (k, v) {
    res.headers[String(k).toLowerCase()] = v;
    return res;
  };
  res.type = function () {
    return res;
  };
  res.send = function (b) {
    res.sent = b;
    return res;
  };
  log.debug("Leaving response().");
  return res;
}

// A value stamped as cell "b" would stamp it.
function stampedB(value) {
  log.debug("Entering stampedB().");
  log.debug("Leaving stampedB().");
  return value + require('../common/cell_locator').tagOf('b');
}

const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';

// An unsigned SAML 2.0 assertion naming `name`, written as given.
function assertionXml(id, name) {
  log.debug("Entering assertionXml().");
  const now = Date.now();
  const iso = function (ms) {
    log.debug("Entering iso().");
    log.debug("Leaving iso().");
    return new Date(now + ms).toISOString().replace(/\.\d+Z$/, 'Z');
  };
  log.debug("Leaving assertionXml().");
  return '<saml:Assertion xmlns:saml="' + NS_SAML + '" ID="' + id + '" ' +
    'Version="2.0" IssueInstant="' + iso(0) + '"><saml:Issuer>' +
    'https://idp.test</saml:Issuer><saml:Subject><saml:NameID>' + name +
    '</saml:NameID></saml:Subject><saml:Conditions NotBefore="' +
    iso(-60000) + '" NotOnOrAfter="' + iso(120000) + '">' +
    '<saml:AudienceRestriction><saml:Audience>https://rp.test' +
    '</saml:Audience></saml:AudienceRestriction></saml:Conditions>' +
    '</saml:Assertion>';
}

// 3b: the cell routing hint of a `user` member's assertions. What is held
// is that the hint is the SIGNED name or nothing: an unsigned assertion, a
// signed one wrapped beside an injected NameID, and a comment inside the
// NameID each name nobody but the signer's person; only the first assertion
// is tried; and a request verifies each assertion once, the hint and the
// grant's resolution together.
async function assertionHints(t, gnapCells, routing) {
  log.debug("Entering assertionHints().");
  const helpers = require('../common/helpers');
  const gnapSubject = require('../gnap/gnap_subject');
  const errorCodes = require('../common/error_codes');
  const STS = helpers.STS;
  const hintOf = function (assertion) {
    log.debug("Entering hintOf().");
    log.debug("Leaving hintOf().");
    return JSON.stringify(gnapCells.subjectHint({ assertions: [assertion] }));
  };
  const saml = function (xml) {
    log.debug("Entering saml().");
    log.debug("Leaving saml().");
    return { format: 'saml2',
             value: Buffer.from(xml, 'utf8').toString('base64url') };
  };
  const sign = function (xml) {
    log.debug("Entering sign().");
    log.debug("Leaving sign().");
    return stsCrypto.signXml(xml, {
      privateKeyPem: STS.xml.privateKeyPem, certPem: STS.xml.certPem,
      what: 'a test assertion' }).replace(/^<\?xml[^>]*\?>/, '');
  };
  const idToken = function (claims) {
    log.debug("Entering idToken().");
    log.debug("Leaving idToken().");
    return { format: 'id_token', value: helpers.signJwt(Object.assign({
      iss: 'https://sts.example', sub: 'urn:sts:user:alice', aud: 'c',
      azp: (claims && claims.aud) || 'c', jti: helpers.randomId(8),
      iat: helpers.nowSec(), exp: helpers.nowSec() + 60 }, claims), {}) };
  };
  const unsignedIdToken = function (claims) {
    log.debug("Entering unsignedIdToken().");
    log.debug("Leaving unsignedIdToken().");
    return { format: 'id_token', value: 'e30.' +
      Buffer.from(JSON.stringify(claims)).toString('base64url') + '.sig' };
  };
  const ALICE = JSON.stringify({ kind: 'name', value: 'alice' });

  // Unsigned: neither format hints.
  t.equal(hintOf(unsignedIdToken({ preferred_username: 'mallory',
    sub: 'urn:sts:user:mallory', aud: 'c' })), 'null',
    '3b. an unsigned ID Token gives no hint');
  const forged = idToken({ preferred_username: 'alice' });
  const parts = forged.value.split('.');
  t.equal(hintOf({ format: 'id_token', value: parts[0] + '.' +
    Buffer.from(JSON.stringify({ preferred_username: 'mallory',
      sub: 'urn:sts:user:mallory', aud: 'c' })).toString('base64url') +
    '.' + parts[2] }), 'null',
    '3b. an ID Token whose payload was changed after signing gives no hint');
  t.equal(hintOf(saml(assertionXml('_u', 'mallory'))), 'null',
          '3b. an unsigned SAML assertion gives no hint');

  // Signed, but not an ID Token this realm would accept: no hint.
  t.equal(hintOf(idToken({ preferred_username: 'alice', typ: 'Bearer' })),
          'null', '3b. a signed access token (typ set) gives no hint');
  t.equal(hintOf(idToken({ preferred_username: 'alice',
    iat: helpers.nowSec() - 3 * 86400, exp: helpers.nowSec() - 2 * 86400 })),
    'null', '3b. an ID Token expired past any grace gives no hint');
  const oddName = idToken({ preferred_username: { name: 'alice' } });
  t.equal(hintOf(oddName), 'null',
          '3b. a preferred_username that is not a string gives no hint');
  t.check(!gnapSubject.resolveUser({ assertions: [oddName] }, {}).ok,
          '3b. and the grant\'s resolution refuses it rather than reading ' +
          '"[object Object]"');

  // Signed: each hints its person.
  t.equal(hintOf(forged), ALICE,
          '3b. a signed ID Token hints its preferred_username');
  t.equal(hintOf(idToken({
    sub: 'urn:uuid:11111111-2222-3333-4444-555555555555' })),
    JSON.stringify({ kind: 'uuid',
                     value: '11111111-2222-3333-4444-555555555555' }),
    '3b. and, with none, its sub');
  t.equal(hintOf(idToken({ preferred_username: 'alice',
                           aud: 'another-client' })), ALICE,
          '3b. a signed ID Token for another audience still hints: routing ' +
          'does not ask the audience, the serving cell does (0073)');
  const alice = sign(assertionXml('_a', 'alice'));
  t.equal(hintOf(saml(alice)), ALICE,
          '3b. a signed SAML assertion hints its NameID');

  // Wrapped: an injected NameID ahead of the signed assertion, and an
  // unsigned root Assertion around it. The verifier requires the signed
  // Assertion to be the root, so each names nobody.
  const wrapper = '<x:Envelope xmlns:x="urn:test"><saml:NameID xmlns:saml="' +
    NS_SAML + '">mallory</saml:NameID>' + alice + '</x:Envelope>';
  t.equal(hintOf(saml(wrapper)), 'null',
          '3b. a signed assertion wrapped beside an injected NameID gives ' +
          'no hint');
  const advice = '<saml:Assertion xmlns:saml="' + NS_SAML + '" ID="_m" ' +
    'Version="2.0"><saml:Subject><saml:NameID>mallory</saml:NameID>' +
    '</saml:Subject><saml:Advice>' + alice + '</saml:Advice>' +
    '</saml:Assertion>';
  t.equal(hintOf(saml(advice)), 'null',
          '3b. an unsigned root Assertion naming another around the signed ' +
          'one gives no hint');

  // A comment inside the NameID: exclusive c14n drops it, so the signature
  // verifies, and the signed text is "mallory.example", not "mallory".
  const dotted = sign(assertionXml('_d', 'mallory.example'))
    .replace('mallory.example</saml:NameID>',
             'mallory<!-- cut -->.example</saml:NameID>');
  t.equal(hintOf(saml(dotted)),
          JSON.stringify({ kind: 'name', value: 'mallory.example' }),
          '3b. a NameID with a comment inside hints its canonical text');

  // Only the first assertion is tried.
  t.equal(JSON.stringify(gnapCells.subjectHint({ assertions: [
    saml(assertionXml('_u2', 'mallory')), saml(alice)] })), 'null',
    '3b. only the first assertion is tried for a hint');

  // The cost: N unverifiable SAML assertions are verified N times in one
  // request — once for the hint, the rest by the grant's resolution, which
  // reuses the hint's read through the request's memo. Never N + 1.
  const verifyOwnXml = helpers.verifyOwnXml;
  const homeOf = routing.homeOf;
  try {
    let verified = 0;
    helpers.verifyOwnXml = function () {
      verified += 1;
      return verifyOwnXml.apply(helpers, arguments);
    };
    const N = 3;
    const many = [];
    for (let i = 0; i < N; i++) {
      many.push(saml(assertionXml('_n' + i, 'mallory')));
    }
    const req = request({ json: { client: { key: { proof: 'httpsig' } },
                                  user: { assertions: many } } });
    t.equal(await gnapCells.placeGrantRequest(req, response()), false,
            '3b. unverifiable assertions are served where they arrive');
    t.equal(verified, 1, '3b. the hint verified only the first');
    t.check(req.stsGnapAssertionReads instanceof Map,
            '3b. and kept its read on the request');
    t.check(!gnapSubject.resolveUser({ assertions: many },
      { memo: req.stsGnapAssertionReads }).ok,
      '3b. the grant\'s resolution still refuses them');
    t.equal(verified, N, '3b. N assertions cost N verifications in the ' +
            'request (at most 1 + N), not 2N');
    t.check(gnapSubject.resolveUser({ assertions: [many[0]] }, {}) &&
            verified === N + 1,
            '3b. while a resolution without the memo verifies afresh: the ' +
            'memo is the request\'s, never shared');

    // The same through the engine: the hint at placement, then
    // `createGrant()`'s own resolution, which must hand the request's memo
    // to `resolveUser()`. Only what stands between the two is stubbed — the
    // caller's identity and the rights' policy — so the count is the
    // engine's.
    verified = 0;
    const engineAssertions = [];
    for (let i = 0; i < N; i++) {
      engineAssertions.push(saml(assertionXml('_g' + i, 'mallory')));
    }
    const instance = 'i'.repeat(24);
    const engineReq = request({ json: { client: instance,
      access_token: { access: ['x'] },
      user: { assertions: engineAssertions } } });
    t.equal(await gnapCells.placeGrantRequest(engineReq, response()), false,
            '3b. (engine) the grant request is served here');
    const { GnapGrants } = require('../gnap/gnap_grants');
    const engine = new GnapGrants(Object.assign(GnapGrants.defaultDeps(), {
      baseUrlOf: function () {
        return 'https://as.example';
      },
      loadOauth2: function () {
        return { issuerOf: function () {
          return 'https://as.example';
        } };
      }
    }));
    engine.capabilityList = function () {
      return null;
    };
    engine.identifyCaller = async function () {
      return { ok: true, app: { identifier: 'cells-client', fields: {} },
               created: false, instanceId: instance, classId: null,
               display: { name: 'cells-client', declared: [] },
               descriptor: { proof: { method: 'httpsig' }, value: null,
                             identity: 'cells-key', format: 'reference' } };
    };
    engine.judgeRequested = async function (r, o, app, tokens) {
      return { ok: true, tokens: tokens, narrowed: [],
               requirement: { interaction: 'skippable', acr: [],
                              always: [], byRight: {} } };
    };
    const made = await engine.createGrant(engineReq, null);
    t.check(made && !made.ok &&
            errorCodes.codeOf(made) === 'STS-GNAP-0071',
            '3b. (engine) createGrant() refuses the unverifiable assertions',
            JSON.stringify(made && (made.why || made.ok)));
    t.equal(verified, N, '3b. (engine) N assertions cost exactly N ' +
            'verifications through placement and createGrant(): the memo ' +
            'is passed on');
    helpers.verifyOwnXml = verifyOwnXml;

    // And the placement itself: a signed assertion naming a person homed in
    // the other cell is relayed there; an unsigned one naming them is not.
    routing.homeOf = function (realm, kind, value) {
      return Promise.resolve(kind === 'name' && value === 'alice' ? 'b' : '');
    };
    relays.length = 0;
    t.equal(await gnapCells.placeGrantRequest(request({ json: {
      client: { key: { proof: 'httpsig' } },
      user: { assertions: [saml(alice)] } } }), response()), true,
      '3b. a grant with a signed assertion is relayed to its person\'s home');
    t.equal(relays[0] && relays[0].cell, 'b', '3b. to that cell');
    relays.length = 0;
    t.equal(await gnapCells.placeGrantRequest(request({ json: {
      client: { key: { proof: 'httpsig' } },
      user: { assertions: [saml(assertionXml('_u3', 'alice')),
        unsignedIdToken({ preferred_username: 'alice' })] }
    } }), response()), false,
      '3b. one whose assertions are unsigned is served where it arrives');
    t.equal(relays.length, 0, '3b. and relayed nowhere');
    // A sub_id still routes as written: routing is not an authorization.
    t.equal(await gnapCells.placeGrantRequest(request({ json: {
      client: { key: { proof: 'httpsig' } },
      user: { sub_ids: [{ format: 'email', email: 'alice@example.com' }] }
    } }), response()), true,
      '3b. a sub_id is still a routing hint, read as written (RFC 9635 ' +
      'section 2.4)');
  } finally {
    helpers.verifyOwnXml = verifyOwnXml;
    routing.homeOf = homeOf;
  }
  log.debug("Leaving assertionHints().");
}

async function run(t) {
  log.debug("Entering run().");
  stubCells();
  stubChannel();
  const keystore = require('../common/keystore');
  t.check(keystore.useEphemeralKek(crypto.randomBytes(32).toString('hex')),
          'a service key is installed (the locator tags are keyed on it)');
  const locator = require('../common/cell_locator');
  const store = require('../gnap/gnap_store');
  const gnapCells = require('../gnap/gnap_cells');
  const routing = require('../common/cell_routing');
  const errorCodes = require('../common/error_codes');
  const placement = require('../common/cell_placement');
  // The agent register is the directory's, and an unreadable one refuses
  // (#3028).
  require('../ldap/ldap_server');

  // 1. Single-cell mode.
  multi = false;
  t.equal(store.handle(18).length, store.mint(18).length,
          'single-cell mode stamps nothing');
  t.equal(await gnapCells.placeGrantRequest(request({ json: {
    client: stampedB('x'.repeat(24)) } }), response()), false,
          'single-cell mode places nothing');
  t.equal(relays.length + calls.length, 0, 'and asks no other cell');

  // 2. Stamped handles.
  multi = true;
  locator.reset();
  const mine = store.handle(18);
  t.equal(locator.locate(mine), 'a', 'a handle minted here carries this ' +
          'cell\'s tag');
  t.check(/^[A-Za-z0-9_-]+$/.test(mine), 'and is still base64url');
  const grant = store.newGrant({ state: store.STATE.PENDING });
  t.equal(locator.locate(grant.id), 'a', 'a grant id (the continuation ' +
          'URI) is stamped');
  const theirs = stampedB('g'.repeat(24));
  const signed = '{"access_token":{"access":["x"]}, "client":"k"}';
  const cont = request({ req: { rawBody: Buffer.from(signed),
                                body: signed } });
  t.equal(await gnapCells.placeContinuation(cont, response(), theirs), true,
          'a continuation for a grant the other cell minted is relayed');
  t.check(relays.length === 1 && relays[0].cell === 'b' &&
          String(relays[0].body) === signed,
          'to that cell, with the body\'s bytes exactly as they arrived');
  t.equal(await gnapCells.placeContinuation(request({}), response(),
                                            grant.id), false,
          'a continuation for a grant held here is served here');

  // 3. The grant request.
  relays.length = 0;
  t.equal(await gnapCells.placeGrantRequest(request({ json: {
    client: stampedB('i'.repeat(24)), access_token: { access: ['x'] } } }),
    response()), true, 'an instance identifier minted by the other cell ' +
          'is relayed there');
  t.equal(relays[0] && relays[0].reason, 'gnap:instance', 'by its tag');
  relays.length = 0;
  answer = function (cellId, name, body) {
    return name === 'gnap-locate' && body.kind === 'user-ref'
      ? { held: true } : {};
  };
  t.equal(await gnapCells.placeGrantRequest(request({ json: {
    client: { key: { proof: 'httpsig' } }, user: 'someref' } }),
    response()), true, 'a user reference held by the other cell is relayed');
  t.check(calls.some(function (c) {
    return c.name === 'gnap-locate' && c.body.value === store.digest('someref');
  }), 'the other cell is asked by the reference\'s digest, not the value');
  relays.length = 0;
  answer = function () {
    return {};
  };
  const homeOf = routing.homeOf;
  routing.homeOf = function (realm, kind, value) {
    return Promise.resolve(kind === 'uuid' &&
      value === '11111111-2222-3333-4444-555555555555' ? 'b' : '');
  };
  t.equal(await gnapCells.placeGrantRequest(request({ json: {
    client: { key: { proof: 'httpsig' } },
    user: { sub_ids: [{ format: 'iss_sub', iss: 'https://x',
      sub: 'urn:uuid:11111111-2222-3333-4444-555555555555' }] } } }),
    response()), true, 'a grant naming a person homed in the other cell is ' +
          'relayed to their home');
  t.equal(await gnapCells.placeGrantRequest(request({ json: {
    client: { key: { proof: 'httpsig' } },
    user: { sub_ids: [{ format: 'account', uri: 'acct:nobody@x' }] } } }),
    response()), false, 'a person nobody routes is served here');
  routing.homeOf = homeOf;

  // 3b. An assertion hints only once it VERIFIES (2026-12-01), read through
  // the one reader the grant's own resolution uses.
  await assertionHints(t, gnapCells, routing);

  // 4. Tokens.
  relays.length = 0;
  const jws = 'e30.' + Buffer.from(JSON.stringify({
    jti: stampedB('j'.repeat(22)) })).toString('base64url') + '.sig';
  t.equal(await gnapCells.placeToken(request({}), response(), jws,
                                     'gnap:resource'), true,
          'a jwt-signed token minted by the other cell is placed by its jti');
  relays.length = 0;
  calls.length = 0;
  answer = function (cellId, name, body) {
    return name === 'gnap-locate' && body.kind === 'token'
      ? { held: true } : {};
  };
  t.equal(await gnapCells.placeToken(request({}), response(), 'opaque-mac',
                                     'gnap:resource'), true,
          'a token whose format hides its jti is found by asking');
  t.check(calls[0] && calls[0].body.value === store.digest('opaque-mac'),
          'by the digest of its value, never the value');
  answer = function () {
    return {};
  };
  relays.length = 0;
  t.equal(await gnapCells.placeToken(request({}), response(), 'unknown',
                                     'gnap:resource'), false,
          'a token no cell holds is served here, and refused here');

  // 5. A grant moves.
  const moving = store.newGrant({ state: store.STATE.PENDING,
    interaction: { approvalId: 'appr', expiresAt: 9999999999 } });
  store.putInteraction('approve:appr', moving.id);
  store.putUserCode('ABCDEFGH', moving.id);
  const handed = await gnapCells.surrender({ realm: '', key: 'approve:appr',
                                            to: 'b' });
  t.check(handed && handed.bundle && handed.bundle.grant.id === moving.id,
          'a waiting grant is surrendered with its rows');
  // Each under its digest (#614): the bundle carries the store's keys.
  t.check(handed.bundle.interactions['approve:' +
                                     stsCrypto.credentialDigest('appr')] &&
          handed.bundle.userCodes[stsCrypto.credentialDigest('ABCDEFGH')] &&
          !handed.bundle.interactions['approve:appr'] &&
          !handed.bundle.userCodes.ABCDEFGH,
          'its interaction handle and user code travel with it, as the ' +
          'digests they are held under');
  t.equal(store.getGrant(moving.id), null, 'and it is forgotten here');
  relays.length = 0;
  t.equal(await gnapCells.placeContinuation(request({}), response(),
                                            moving.id), true,
          'a continuation for it is forwarded to where it went');
  t.equal(relays[0] && relays[0].cell, 'b', 'to that cell');
  const again = response();
  t.equal(await gnapCells.placeContinuation(request({ req: {
    stsCellRelay: { from: 'c' } } }), again, moving.id), true,
          'one relayed here already is answered, not relayed again');
  t.check(again.statusCode === HttpStatus.SERVICE_UNAVAILABLE &&
          errorCodes.codeOf && errorCodes.codeOf(again) === 'STS-CELL-0160',
          'with 503 and STS-CELL-0160');
  const issued = store.newGrant({ state: store.STATE.PENDING,
    tokens: ['t'], interaction: { approvalId: 'appr2' } });
  store.putInteraction('approve:appr2', issued.id);
  const kept = await gnapCells.surrender({ realm: '', key: 'approve:appr2',
                                          to: 'b' });
  t.check(kept && !kept.bundle && store.getGrant(issued.id),
          'a grant that has issued tokens is not moved');

  // 6. A pinned browser pulls.
  const remote = stampedB('r'.repeat(24));
  const pulledGrant = { id: stampedB('p'.repeat(24)),
                        state: store.STATE.PENDING, tokens: [],
                        interaction: { approvalId: remote } };
  const approveKey = 'approve:' + remote;
  // What the minting cell's store holds and sends: the digested key (#614).
  const approveRow = 'approve:' + stsCrypto.credentialDigest(remote);
  answer = function (cellId, name) {
    return name === 'gnap-surrender-grant'
      ? { bundle: { grant: pulledGrant, continuation: null,
                    interactions: { [approveRow]: { grantId: pulledGrant.id,
                                                    at: 1 } },
                    userCodes: {} } } : {};
  };
  t.equal(await gnapCells.placeInteraction(request({}), response(),
                                           approveKey), false,
          'a browser pinned here at a handle minted elsewhere is served here');
  t.check(store.grantByInteraction(approveKey) &&
          store.grantByInteraction(approveKey).id === pulledGrant.id,
          'after the grant is pulled from the cell that minted it');
  answer = function () {
    return {};
  };

  // 7. Codes and rows.
  ['STS-CELL-0160', 'STS-CELL-0161', 'STS-CELL-0162', 'STS-CELL-0163',
   'STS-CELL-0164', 'STS-CELL-0165'].forEach(function (code) {
    t.check(errorCodes.isKnown(code), code + ' is registered');
  });
  t.equal(placement.rowFor('/gnap/continue/x').strategy, 'handler',
          'a continuation is placed by its handler');
  t.equal(placement.rowFor('/gnap/approve/x').segment, 3,
          'an approval handle is the path\'s third segment');
  t.equal(placement.rowFor('/acme/gnap/continue/x').strategy, 'handler',
          'a named authorization server is placed as the default one is');
  multi = false;
  keystore.reset();
  log.debug("Leaving run().");
}

module.exports = {
  name: 'gnap_cells',
  describe: 'GNAP between cells (#98): stamped handles, grant requests ' +
            'placed by instance, reference and person, tokens found by ' +
            'jti or by asking, a waiting grant moved to the resource ' +
            'owner\'s cell, and single-cell mode unchanged',
  run: run
};
