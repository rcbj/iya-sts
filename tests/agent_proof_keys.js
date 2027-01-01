// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_proof_keys.js
//
// ===========================================================================
// AN AGENT PROVES WHO IT IS WITH ITS OWN KEY OR ITS OWN CERTIFICATE (#3597,
// the second round), in process.
//
// `common/agent_proof.ts` over the real registers (`agent_authz_world.js`)
// in a throwaway realm that pins its public base URL and its issuer. Every
// agent, key and certificate is made here; nothing read is anybody else's.
// Three agents, E, F and M, name one host H (with no client of their own,
// so H's application stands in for each), so with no proof H's client is
// none of them (1039), and each proves itself apart:
//
//  1. A `public-key` credential: E's recorded as a JWK, F's as an SPKI PEM,
//     M's (ML-DSA-44) as its RFC 9278 thumbprint URI; each stored as that
//     URI, computed here independently. A private JWK, a symmetric one, a
//     text that is neither and one too long are refused (0009); the same
//     key on a second agent is 0010; two agents recording one new key at
//     once: one is recorded.
//  2. An actor token signed with E's key (ES256), F's (EdDSA) and M's
//     (ML-DSA-44), with H's client: that agent, on H, `actor-token`, its
//     credential, `expiresAt` its `exp` and `reference` its key's URI. Sent
//     again it is 1082; sent five times at once one is taken and four are
//     1082. A token refused for its host (1038) is not spent: with H's
//     client afterwards it is taken.
//  3. 1080, each alone: another token type, not a compact JWS, one over
//     32768 characters, no `jwk`, a
//     private `jwk`, `typ: dpop+jwt`, an `x5c`, an `alg` the key does not
//     allow, a signature by another key, a changed payload, another
//     service's token endpoint, no `aud`, expired, not yet valid, no `exp`,
//     no `iat`, an `iat` past the skew, a life past
//     `oauth2.jwtBearerMaxLifetimeS`, no `jti`; an expired one with a
//     `skewS` given (not applied). With the ceiling at zero a long one is
//     taken. A realm that pins neither base nor
//     issuer: 1045.
//  4. 1081: `sub` another agent's, `iss` not `sub`, an `act`.
//  5. 1084: a key nobody recorded; E's credential suspended (and taken
//     again once activated), F suspended. Resuming F leaves its key
//     suspended, and activating that key makes it F again. M's
//     credential revoked.
//  6. 1083: a history that answers full, and one that throws.
//  7. DPoP: E's verified answer is E (`dpop`, `reference`); not accepted,
//     a `jkt` the `jwk` does not thumbprint to, a malformed `jkt`, a private
//     `jwk`: 1086; a key nobody recorded: 1084.
//  8. Mutual TLS: E's own certificate on the connection is E (`mtls`,
//     `reference` its fingerprint); no certificate, a plain connection, one
//     refused on revocation, and (with the clock moved past it) one out of
//     its validity: 1085; one nobody recorded: 1084.
//  9. An agent with an OAuth client of its own (#3695) that names H: its
//     own actor token with its own client is it, `actor-token`, on H; E's
//     with that client is 1038.
// 10. With the register wrapped: one that throws is 1044; a credential the
//     check passed that the entry no longer holds is 1084.
// 11. `ofRequest` with E's actor token and F's refuses 1087 and spends
//     neither: each is taken afterwards with H's client.
// 12. `ofRequest` with no proof is ok and names no agent. `onRequest` for
//     that client is null, so `agentForOauthClient` keeps the count: one
//     agent on a host, and no proof, is still that agent.
// 13. A DPoP proof and a certificate are read off the request
//     (`stsDpopProof`, the connection) only when that key or certificate
//     is an agent's credential. The client's own prove nothing.
//     `stsDpopProof` is the door's answer: `verifyProof` is not called
//     again.
//
// The revert passes are in this file's row of `tests/CLAUDE.md`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const world = require('./tools/agent_authz_world');
const proofs = require('../common/agent_proof');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_proof_keys',
  level: process.env.LOG_LEVEL || 'info' });

const ADMIN = 'the-admin';
const CALLER = { administrator: true, name: ADMIN };
const PUBLIC_BASE = 'https://keys.proof.example';
const ISSUER = 'https://issuer.keys.proof.example/as';
const FORGED = 'https://forged.example';
const JWT_TYPE = 'urn:ietf:params:oauth:token-type:jwt';
const URI = 'urn:ietf:params:oauth:jwk-thumbprint:sha-256:';

function refusedWith(t, got, code, what) {
  log.debug('Entering refusedWith(). ' + code);
  t.check(!!got && got.ok === false && got.code === code &&
    errorCodes.codeOf(got) === code, what + ' (' + code + ')',
  JSON.stringify(got));
  log.debug('Leaving refusedWith().');
}

// A refusal by the register, which is marked with its code and carries none.
function actRefused(t, got, code, what) {
  log.debug('Entering actRefused(). ' + code);
  t.check(!!got && got.ok === false && errorCodes.codeOf(got) === code,
    what + ' (' + code + ')', JSON.stringify(got));
  log.debug('Leaving actRefused().');
}

function setRealm(k, key, value) {
  log.debug('Entering setRealm(). ' + key);
  const id = k.realms.currentId();
  const done = value === null ? k.realms.clearOverride(id, key)
    : k.realms.setOverride(id, key, value);
  world.must(done, 'realm setting ' + key);
  log.debug('Leaving setRealm().');
}

function stamp() {
  log.debug('Entering stamp().');
  log.debug('Leaving stamp().');
  return nodeCrypto.randomBytes(3).toString('hex');
}

function b64u(value) {
  log.debug('Entering b64u().');
  log.debug('Leaving b64u().');
  return Buffer.from(typeof value === 'string' ? value
    : JSON.stringify(value)).toString('base64url');
}

// RFC 7638, computed here rather than by the module under test.
function thumbprintUri(jwk) {
  log.debug('Entering thumbprintUri(). ' + jwk.kty);
  const members = { EC: ['crv', 'kty', 'x', 'y'], OKP: ['crv', 'kty', 'x'],
    RSA: ['e', 'kty', 'n'], AKP: ['alg', 'kty', 'pub'] }[jwk.kty];
  const canonical = '{' + members.map(function (m) {
    return JSON.stringify(m) + ':' + JSON.stringify(jwk[m]);
  }).join(',') + '}';
  log.debug('Leaving thumbprintUri().');
  return URI + nodeCrypto.createHash('sha256').update(canonical, 'utf8')
    .digest('base64url');
}

// A key pair this test signs with: `jwk` its public half as a JWK, and
// `sign(input)` the signature over the JWS signing input.
function keyPair(alg) {
  log.debug('Entering keyPair(). ' + alg);
  let out;
  if (alg === 'ML-DSA-44') {
    const pqJose = require('../common/pq_jose');
    const made = pqJose.generate(alg);
    out = { alg: alg, jwk: pqJose.akpPublicJwk(alg, made.pub),
      privateKey: made.priv };
  } else {
    const made = alg === 'EdDSA' ? nodeCrypto.generateKeyPairSync('ed25519')
      : nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    out = { alg: alg, jwk: made.publicKey.export({ format: 'jwk' }),
      privateKey: made.privateKey, publicKey: made.publicKey };
  }
  log.debug('Leaving keyPair().');
  return out;
}

// A compact JWS over these header and claims, signed with the pair's key.
function jws(pair, header, claims) {
  log.debug('Entering jws(). ' + pair.alg);
  const input = b64u(header) + '.' + b64u(claims);
  let signature;
  if (pair.alg === 'ML-DSA-44') {
    const stsCrypto = require('../common/crypto');
    const signed = stsCrypto.signJws(claims, pair.privateKey,
      { algorithm: pair.alg, header: header });
    log.debug('Leaving jws(). Post-quantum.');
    return signed;
  }
  if (pair.alg === 'EdDSA') {
    signature = nodeCrypto.sign(null, Buffer.from(input), pair.privateKey);
  } else {
    signature = nodeCrypto.sign('sha256', Buffer.from(input),
      { key: pair.privateKey, dsaEncoding: 'ieee-p1363' });
  }
  log.debug('Leaving jws().');
  return input + '.' + signature.toString('base64url');
}

// An actor token of `agent`, signed with `pair`, as this realm's profile
// asks, with `change` laid over the claims and `header` over the header.
function actorToken(w, pair, agent, change, header) {
  log.debug('Entering actorToken().');
  const now = Math.floor(Date.now() / 1000);
  const claims = Object.assign({ iss: agent.urn, sub: agent.urn,
    aud: w.token, iat: now, exp: now + 120,
    jti: 'apk-' + nodeCrypto.randomBytes(8).toString('hex') }, change || {});
  Object.keys(claims).forEach(function (name) {
    if (claims[name] === undefined) {
      delete claims[name];
    }
  });
  const head = Object.assign({ alg: pair.alg, typ: 'JWT', jwk: pair.jwk },
    header || {});
  Object.keys(head).forEach(function (name) {
    if (head[name] === undefined) {
      delete head[name];
    }
  });
  log.debug('Leaving actorToken().');
  return jws(pair, head, claims);
}

function asActor(token, extra) {
  log.debug('Entering asActor().');
  log.debug('Leaving asActor().');
  return Object.assign({ kind: 'actor-token', token: token,
    tokenType: JWT_TYPE }, extra || {});
}

// An active agent that names these hosts and has no client of its own.
function namer(k, owner, hosts) {
  log.debug('Entering namer().');
  const made = world.must(k.agents.act('create', { owner: owner.name,
    sponsor: owner.name, purpose: 'proves itself with a key',
    host: hosts }, ADMIN), 'agent');
  world.must(k.agents.act('activate', { id: made.agent.id }, ADMIN),
    'activate');
  log.debug('Leaving namer().');
  return { id: made.agent.id, urn: 'urn:uuid:' + made.agent.id };
}

// Records a credential, as the register answers it, and its id.
async function record(k, agent, kind, ref) {
  log.debug('Entering record(). ' + kind);
  const made = world.must(await k.agents.act('issueCredential',
    { id: agent.id, kind: kind, ref: ref }, ADMIN), kind + ' credential');
  const all = made.agent.credentials.filter(function (one) {
    return one.kind === kind && one.status !== 'revoked';
  });
  log.debug('Leaving record().');
  return all[all.length - 1];
}

// A request whose TLS connection presented this DER, or none.
function connection(der, revocation) {
  log.debug('Entering connection().');
  log.debug('Leaving connection().');
  return { headers: {}, certificateRevocation: revocation,
    socket: { authorized: false, getPeerCertificate: function () {
      return der ? { raw: der } : {};
    } } };
}

// 1.
async function recorded(t, w) {
  log.debug('Entering recorded().');
  const k = w.k;
  t.check(w.credE.ref === thumbprintUri(w.kE.jwk) &&
    w.credF.ref === thumbprintUri(w.kF.jwk) &&
    w.credM.ref === thumbprintUri(w.kM.jwk),
  '1. a JWK, an SPKI PEM and a thumbprint URI are each recorded as the ' +
  'key\'s RFC 9278 thumbprint URI', JSON.stringify([w.credE, w.credF,
    w.credM].map(function (one) {
    return one.ref;
  })));
  const held = JSON.stringify(k.agents.one(w.e.id));
  t.check(held.indexOf(w.kE.jwk.x) < 0,
    '1. and the key itself is not kept on the entry', '');
  const extra = namer(k, w.owner, [w.host]);
  const priv = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    .privateKey.export({ format: 'jwk' });
  for (const [ref, what] of [[JSON.stringify(priv), 'a private JWK'],
    [JSON.stringify({ kty: 'oct', k: 'c2VjcmV0' }), 'a symmetric JWK'],
    ['not a key', 'a text that is neither'],
    ['{"kty":"EC"' + ' '.repeat(1100) + '}', 'one longer than 1024']]) {
    const got = await k.agents.act('issueCredential', { id: extra.id,
      kind: 'public-key', ref: ref }, ADMIN);
    actRefused(t, got, 'STS-AGENT-0009', '1. ' + what + ' is refused');
  }
  actRefused(t, await k.agents.act('issueCredential', { id: extra.id,
    kind: 'public-key', ref: JSON.stringify(w.kE.jwk) }, ADMIN),
  'STS-AGENT-0010', '1. E\'s key on a second agent');
  const contested = keyPair('ES256');
  const other = namer(k, w.owner, [w.host]);
  const both = await Promise.all([extra, other].map(function (agent) {
    return k.agents.act('issueCredential', { id: agent.id,
      kind: 'public-key', ref: JSON.stringify(contested.jwk) }, ADMIN);
  }));
  const won = both.filter(function (one) {
    return one && one.ok === true;
  });
  t.check(won.length === 1 && both.filter(function (one) {
    return one && one.ok === false;
  }).length === 1, '1. two agents recording one new key at once: one is ' +
  'recorded', JSON.stringify(both.map(function (one) {
    return one && (one.ok === true ? 'ok' : errorCodes.codeOf(one));
  })));
  // Those two take no part in the rest: revoked, they are on H no longer.
  for (const agent of [extra, other]) {
    world.must(k.agents.act('revoke', { id: agent.id }, ADMIN), 'revoke');
  }
  log.debug('Leaving recorded().');
}

// 2.
async function actorTokens(t, w) {
  log.debug('Entering actorTokens().');
  refusedWith(t, await proofs.agentOf(null, w.client), 'STS-AGENT-1039',
    '2. precondition: with no proof H\'s client is none of its agents');
  for (const [pair, agent, cred, what] of [[w.kE, w.e, w.credE, 'ES256'],
    [w.kF, w.f, w.credF, 'EdDSA'], [w.kM, w.m, w.credM, 'ML-DSA-44']]) {
    const token = actorToken(w, pair, agent);
    const exp = JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
      .toString('utf8')).exp;
    const got = await proofs.agentOf(asActor(token), w.client);
    t.check(got.ok === true && got.agent === agent.urn &&
      got.host === w.host && got.hosts.length === 1 &&
      got.via === 'actor-token' && got.credential === cred.id &&
      got.expiresAt === exp && got.reference === cred.ref &&
      got.view === undefined && got.claim === undefined,
    '2. an actor token signed with ' + what + ' is that agent, on H',
    JSON.stringify(got));
    refusedWith(t, await proofs.agentOf(asActor(token), w.client),
      'STS-AGENT-1082', '2. and sent again it is refused');
  }
  const raced = actorToken(w, w.kE, w.e);
  const five = await Promise.all([1, 2, 3, 4, 5].map(function () {
    return proofs.agentOf(asActor(raced), w.client);
  }));
  t.check(five.filter(function (one) {
    return one.ok === true;
  }).length === 1 && five.filter(function (one) {
    return one.ok === false && one.code === 'STS-AGENT-1082';
  }).length === 4, '2. sent five times at once, one is taken and four are ' +
  'replays', JSON.stringify(five.map(function (one) {
    return one.ok === true ? 'ok' : one.code;
  })));
  const kept = actorToken(w, w.kE, w.e);
  refusedWith(t, await proofs.agentOf(asActor(kept), w.elsewhere.client),
    'STS-AGENT-1038', '2. a token sent with the client of a host E is not on');
  const later = await proofs.agentOf(asActor(kept), w.client);
  t.check(later.ok === true && later.agent === w.e.urn,
    '2. was not spent: with H\'s client afterwards it is taken',
    JSON.stringify(later));
  log.debug('Leaving actorTokens().');
}

// 3.
async function malformed(t, w) {
  log.debug('Entering malformed().');
  const k = w.k;
  const e = w.e;
  const now = Math.floor(Date.now() / 1000);
  const stranger = keyPair('ES256');
  // Its header's key is the whole private JWK of the key that signed it.
  const leaky = keyPair('ES256');
  const leakyHeader = { alg: 'ES256', typ: 'JWT',
    jwk: leaky.privateKey.export({ format: 'jwk' }) };
  const good = actorToken(w, w.kE, e);
  const parts = good.split('.');
  const body = JSON.parse(Buffer.from(parts[1], 'base64url')
    .toString('utf8'));
  body.sub = body.sub + '-changed';
  const changed = [parts[0], b64u(body), parts[2]].join('.');
  const signedByStranger = jws(stranger, { alg: 'ES256', typ: 'JWT',
    jwk: w.kE.jwk }, { iss: e.urn, sub: e.urn, aud: w.token, iat: now,
    exp: now + 60, jti: 'apk-x-' + stamp() });
  const cases = [
    [asActor(good, { tokenType: 'urn:ietf:params:oauth:token-type:' +
      'access_token' }), 'another token type'],
    [asActor('a.b'), 'not a compact JWS'],
    [asActor(actorToken(w, w.kE, e, { pad: 'x'.repeat(33000) })),
      'one longer than 32768 characters'],
    [asActor(actorToken(w, w.kE, e, null, { jwk: undefined })),
      'no jwk in its header'],
    [asActor(jws(leaky, leakyHeader, { iss: e.urn, sub: e.urn, aud: w.token,
      iat: now, exp: now + 60, jti: 'apk-l-' + stamp() })),
    'a private jwk in its header'],
    [asActor(actorToken(w, w.kE, e, null, { typ: 'dpop+jwt' })),
      'typ dpop+jwt'],
    [asActor(actorToken(w, w.kE, e, null, { x5c: ['AAAA'] })), 'an x5c'],
    [asActor(actorToken(w, w.kE, e, null, { alg: 'ES384' })),
      'an alg the key does not allow'],
    [asActor(signedByStranger), 'a signature by another key'],
    [asActor(changed), 'a payload changed after signing'],
    [asActor(actorToken(w, w.kE, e, { aud: FORGED +
      k.realms.currentPrefix() + '/oauth2/token' })),
    'another service\'s token endpoint'],
    [asActor(actorToken(w, w.kE, e, { aud: undefined })), 'no aud'],
    [asActor(actorToken(w, w.kE, e, { iat: now - 100, exp: now - 1 })),
      'expired'],
    [asActor(actorToken(w, w.kE, e, { nbf: now + 60 })), 'not yet valid'],
    [asActor(actorToken(w, w.kE, e, { exp: undefined })), 'no exp'],
    [asActor(actorToken(w, w.kE, e, { iat: undefined })), 'no iat'],
    [asActor(actorToken(w, w.kE, e, { iat: now + 120, exp: now + 180 })),
      'an iat past the clock skew'],
    [asActor(actorToken(w, w.kE, e, { exp: now + 3600 })),
      'a life past oauth2.jwtBearerMaxLifetimeS'],
    [asActor(actorToken(w, w.kE, e, { jti: undefined })), 'no jti']
  ];
  for (const [proof, what] of cases) {
    refusedWith(t, await proofs.agentOf(proof, w.client), 'STS-AGENT-1080',
      '3. ' + what);
  }
  refusedWith(t, await proofs.agentOf(asActor(actorToken(w, w.kE, e,
    { iat: now - 100, exp: now - 1 })), w.client, { skewS: 3600 }),
  'STS-AGENT-1080', '3. an expired one with a skewS given, not applied');
  setRealm(k, 'oauth2.jwtBearerMaxLifetimeS', 0);
  const long = await proofs.agentOf(asActor(actorToken(w, w.kE, e,
    { exp: now + 3600 })), w.client);
  t.check(long.ok === true && long.agent === e.urn,
    '3. with the ceiling at zero, a long one is taken', JSON.stringify(long));
  setRealm(k, 'oauth2.jwtBearerMaxLifetimeS', null);
  setRealm(k, 'global.publicBaseUrl', null);
  setRealm(k, 'oauth2.issuer', null);
  refusedWith(t, await proofs.agentOf(asActor(actorToken(w, w.kE, e)),
    w.client), 'STS-AGENT-1045', '3. a realm that pins neither base nor ' +
  'issuer');
  setRealm(k, 'global.publicBaseUrl', PUBLIC_BASE);
  setRealm(k, 'oauth2.issuer', ISSUER);
  const issuerToo = await proofs.agentOf(asActor(actorToken(w, w.kE, e,
    { aud: [ISSUER, 'https://other.example'] })), w.client);
  t.check(issuerToo.ok === true && issuerToo.agent === e.urn,
    '3. an audience list naming the pinned issuer is taken',
    JSON.stringify(issuerToo));
  log.debug('Leaving malformed().');
}

// 4.
async function notItsHolder(t, w) {
  log.debug('Entering notItsHolder().');
  for (const [change, what] of [[{ sub: w.f.urn, iss: w.f.urn },
    'F named, signed with E\'s key'], [{ iss: w.f.urn }, 'iss not sub'],
  [{ act: { sub: w.f.urn } }, 'an act']]) {
    refusedWith(t, await proofs.agentOf(asActor(actorToken(w, w.kE, w.e,
      change)), w.client), 'STS-AGENT-1081', '4. ' + what);
  }
  log.debug('Leaving notItsHolder().');
}

// 5.
async function notUsable(t, w) {
  log.debug('Entering notUsable().');
  const k = w.k;
  refusedWith(t, await proofs.agentOf(asActor(actorToken(w, keyPair('ES256'),
    w.e)), w.client), 'STS-AGENT-1084', '5. a key nobody recorded');
  world.must(k.agents.act('suspendCredential', { id: w.e.id,
    credential: w.credE.id }, ADMIN), 'suspend E\'s key');
  refusedWith(t, await proofs.agentOf(asActor(actorToken(w, w.kE, w.e)),
    w.client), 'STS-AGENT-1084', '5. E\'s key suspended');
  world.must(k.agents.act('activateCredential', { id: w.e.id,
    credential: w.credE.id }, ADMIN), 'activate E\'s key');
  const again = await proofs.agentOf(asActor(actorToken(w, w.kE, w.e)),
    w.client);
  t.check(again.ok === true && again.agent === w.e.urn,
    '5. activated again, it is E again', JSON.stringify(again));
  world.must(k.agents.act('suspend', { id: w.f.id }, ADMIN), 'suspend F');
  refusedWith(t, await proofs.agentOf(asActor(actorToken(w, w.kF, w.f)),
    w.client), 'STS-AGENT-1084', '5. F suspended');
  world.must(k.agents.act('resume', { id: w.f.id }, ADMIN), 'resume F');
  // Suspending the agent suspends its credentials. Resuming the agent
  // leaves those credentials suspended until each one is activated.
  refusedWith(t, await proofs.agentOf(asActor(actorToken(w, w.kF, w.f)),
    w.client), 'STS-AGENT-1084',
  '5. F resumed, its key still suspended');
  world.must(k.agents.act('activateCredential', { id: w.f.id,
    credential: w.credF.id }, ADMIN), 'activate F\'s key');
  const fAgain = await proofs.agentOf(asActor(actorToken(w, w.kF, w.f)),
    w.client);
  t.check(fAgain.ok === true && fAgain.agent === w.f.urn,
    '5. F\'s key activated, it is F again', JSON.stringify(fAgain));
  log.debug('Leaving notUsable().');
}

// 5, the end: M's credential revoked.
async function revoked(t, w) {
  log.debug('Entering revoked().');
  world.must(w.k.agents.act('revokeCredential', { id: w.m.id,
    credential: w.credM.id }, ADMIN), 'revoke M\'s key');
  refusedWith(t, await proofs.agentOf(asActor(actorToken(w, w.kM, w.m)),
    w.client), 'STS-AGENT-1084', '5. M\'s key revoked');
  log.debug('Leaving revoked().');
}

// 6.
async function unrecorded(t, w) {
  log.debug('Entering unrecorded().');
  for (const [claimOnce, what] of [[function () {
    return Promise.resolve({ ok: false, reason: 'full', cap: 1 });
  }, 'a history that is full'], [function () {
    return Promise.reject(new Error('the store is not there'));
  }, 'a history that throws']]) {
    const deps = proofs.AgentProof.defaultDeps();
    deps.claimOnce = claimOnce;
    refusedWith(t, await new proofs.AgentProof(deps).agentOf(
      asActor(actorToken(w, w.kE, w.e)), w.client), 'STS-AGENT-1083',
    '6. ' + what);
  }
  log.debug('Leaving unrecorded().');
}

// 7.
async function dpop(t, w) {
  log.debug('Entering dpop().');
  const jkt = thumbprintUri(w.kE.jwk).slice(URI.length);
  const got = await proofs.agentOf({ kind: 'dpop', proof: { ok: true,
    jkt: jkt, jwk: w.kE.jwk, claims: {} } }, w.client);
  t.check(got.ok === true && got.agent === w.e.urn && got.via === 'dpop' &&
    got.host === w.host && got.credential === w.credE.id &&
    got.reference === w.credE.ref && got.expiresAt === undefined,
  '7. a verified DPoP proof with E\'s key is E', JSON.stringify(got));
  const fJkt = thumbprintUri(w.kF.jwk).slice(URI.length);
  const priv = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    .privateKey.export({ format: 'jwk' });
  for (const [proof, what] of [
    [{ ok: false, jkt: jkt, jwk: w.kE.jwk }, 'an answer that refused it'],
    [{ ok: true, jkt: fJkt, jwk: w.kE.jwk }, 'a jkt its jwk is not'],
    [{ ok: true, jkt: jkt.slice(1), jwk: w.kE.jwk }, 'a malformed jkt'],
    [{ ok: true, jkt: thumbprintUri(priv).slice(URI.length), jwk: priv },
      'a private jwk'],
    [null, 'no answer']]) {
    refusedWith(t, await proofs.agentOf({ kind: 'dpop', proof: proof },
      w.client), 'STS-AGENT-1086', '7. ' + what);
  }
  const stranger = keyPair('ES256').jwk;
  refusedWith(t, await proofs.agentOf({ kind: 'dpop', proof: { ok: true,
    jwk: stranger, jkt: thumbprintUri(stranger).slice(URI.length) } },
  w.client), 'STS-AGENT-1084', '7. a key nobody recorded');
  log.debug('Leaving dpop().');
}

// 8.
async function mutualTls(t, w) {
  log.debug('Entering mutualTls().');
  const der = w.certE;
  const fingerprint = 'certificate-sha256:' + nodeCrypto.createHash('sha256')
    .update(der).digest('hex');
  const got = await proofs.agentOf({ kind: 'mtls', request: connection(der) },
    w.client);
  t.check(got.ok === true && got.agent === w.e.urn && got.via === 'mtls' &&
    got.host === w.host && got.reference === fingerprint &&
    got.credential === w.credCertE.id,
  '8. E\'s own certificate on the connection is E', JSON.stringify(got));
  for (const [request, what] of [[connection(null), 'no certificate'],
    [{ headers: {} }, 'a plain connection'],
    [connection(der, { refused: true, status: 'revoked' }),
      'one refused on revocation'], [undefined, 'no request']]) {
    refusedWith(t, await proofs.agentOf({ kind: 'mtls', request: request },
      w.client), 'STS-AGENT-1085', '8. ' + what);
  }
  const deps = proofs.AgentProof.defaultDeps();
  deps.nowS = function () {
    return Math.floor(Date.now() / 1000) + 3 * 366 * 86400;
  };
  refusedWith(t, await new proofs.AgentProof(deps).agentOf({ kind: 'mtls',
    request: connection(der) }, w.client), 'STS-AGENT-1085',
  '8. one out of its validity');
  refusedWith(t, await proofs.agentOf({ kind: 'mtls',
    request: connection(w.certStranger) }, w.client), 'STS-AGENT-1084',
  '8. one nobody recorded');
  log.debug('Leaving mutualTls().');
}

// 9.
async function ownClient(t, w) {
  log.debug('Entering ownClient().');
  const k = w.k;
  const own = 'apk-own-' + stamp();
  world.must(k.applications.createApplication({ identifier: own,
    kind: 'oauth2-client', name: own, fields: { oauthClientId: [own] } }),
  'own application');
  const o = namer(k, w.owner, [w.host]);
  world.must(await k.agents.act('issueCredential', { id: o.id,
    kind: 'oauth-client', ref: own }, ADMIN), 'own client');
  const key = keyPair('ES256');
  await record(k, o, 'public-key', JSON.stringify(key.jwk));
  const got = await proofs.agentOf(asActor(actorToken(w, key, o)), own);
  t.check(got.ok === true && got.agent === o.urn &&
    got.via === 'actor-token' && got.host === w.host,
  '9. an agent\'s own actor token with its own client is it, on H',
  JSON.stringify(got));
  refusedWith(t, await proofs.agentOf(asActor(actorToken(w, w.kE, w.e)),
    own), 'STS-AGENT-1038', '9. E\'s token with that agent\'s own client');
  log.debug('Leaving ownClient().');
}

// 10.
async function wrapped(t, w) {
  log.debug('Entering wrapped().');
  const k = w.k;
  const broken = proofs.AgentProof.defaultDeps();
  broken.agents = function () {
    throw new Error('the register is not there');
  };
  refusedWith(t, await new proofs.AgentProof(broken).agentOf(
    asActor(actorToken(w, w.kE, w.e)), w.client), 'STS-AGENT-1044',
  '10. a register that throws');
  const deps = proofs.AgentProof.defaultDeps();
  deps.agents = function () {
    return Object.assign({}, k.agents, { resolve: function (form) {
      const out = k.agents.resolve(form);
      const agent = out && out.agent ? Object.assign({}, out.agent, {
        credentials: out.agent.credentials.map(function (one) {
          return one.ref === form.ref ? Object.assign({}, one,
            { id: 'rotated-away-' + stamp() }) : one;
        }) }) : out.agent;
      return Object.assign({}, out, { agent: agent });
    } });
  };
  refusedWith(t, await new proofs.AgentProof(deps).agentOf(
    asActor(actorToken(w, w.kE, w.e)), w.client), 'STS-AGENT-1084',
  '10. a credential the check passed that the entry no longer holds');
  log.debug('Leaving wrapped().');
}

// 11.
async function twoAgents(t, w) {
  log.debug('Entering twoAgents().');
  // Section 5 suspends F, resumes it and activates its key again.
  const tokenE = actorToken(w, w.kE, w.e);
  const tokenF = actorToken(w, w.kF, w.f);
  const req = { headers: {} };
  refusedWith(t, await proofs.ofRequest({ client: w.client, request: req,
    proofs: [asActor(tokenE), asActor(tokenF)] }), 'STS-AGENT-1087',
  '11. two actor tokens name two agents');
  const laterE = await proofs.agentOf(asActor(tokenE), w.client);
  const laterF = await proofs.agentOf(asActor(tokenF), w.client);
  t.check(laterE.ok === true && laterE.agent === w.e.urn &&
    laterF.ok === true && laterF.agent === w.f.urn,
  '11. neither token was spent: each is taken afterwards',
  JSON.stringify([laterE, laterF]));
  log.debug('Leaving twoAgents().');
}

// 12. One agent on its own host, so the count has an answer to keep.
async function noProof(t, w) {
  log.debug('Entering noProof().');
  const k = w.k;
  const app = 'apk-one-' + stamp();
  world.must(k.applications.createApplication({ identifier: app,
    kind: 'oauth2-client', name: app, fields: { oauthClientId: [app] } }),
  'one host\'s application');
  const host = world.must(k.hosts.create(CALLER, { displayName: app,
    owners: [w.owner.dn], application: app }), 'one host').host.id;
  const one = namer(k, w.owner, [host]);
  const before = k.agents.agentForOauthClient(app);
  t.check(before.ok === true && before.agentId === one.urn && !before.via,
    '12. before any request, the host\'s one agent is the count',
    JSON.stringify(before));
  const req = { headers: {} };
  const header = require('../common/jose_certificate_header');
  // ofRequest stores its answer before it yields when nothing is claimed.
  // Read onRequest in this turn, while this request is still the ambient
  // one: that is what agentForOauthClient asks.
  await header.enterRequest(req, async function () {
    const pending = proofs.ofRequest({ client: app, request: req });
    t.check(proofs.onRequest(app) === null,
      '12. onRequest for that client is null');
    const whose = k.agents.agentForOauthClient(app);
    t.check(whose.ok === true && whose.agentId === one.urn && !whose.via,
      '12. so the count stands: one agent on a host, no proof, is still ' +
      'that agent', JSON.stringify(whose));
    const got = await pending;
    t.check(got.ok === true && got.agent === null,
      '12. ofRequest with no proof names no agent', JSON.stringify(got));
  });
  log.debug('Leaving noProof().');
}

// 13. The token endpoint's path: the door's DPoP answer, and the connection.
async function fromRequest(t, w) {
  log.debug('Entering fromRequest().');
  const dpop = require('../oauth-oidc/dpop');
  const was = dpop.verifyProof;
  let calls = 0;
  // The door already verified it. A second call would spend the proof's
  // jti, so this stands in and the count has to stay zero.
  dpop.verifyProof = function () {
    calls += 1;
    throw new Error('ofRequest verified a DPoP proof again');
  };
  try {
    const jkt = thumbprintUri(w.kE.jwk).slice(URI.length);
    const agentKey = { ok: true, jkt: jkt, jwk: w.kE.jwk, claims: {} };
    const own = keyPair('ES256');
    const ownProof = { ok: true,
      jkt: thumbprintUri(own.jwk).slice(URI.length), jwk: own.jwk,
      claims: {} };
    const named = await proofs.ofRequest({ client: w.client,
      request: { headers: {}, stsDpopProof: agentKey } });
    t.check(named.ok === true && !!named.agent &&
      named.agent.agent === w.e.urn && named.agent.via === 'dpop' &&
      named.agent.reference === w.credE.ref && calls === 0,
    '13. stsDpopProof is read as the door left it, and not verified again',
    JSON.stringify(named) + ' calls=' + calls);
    const byCert = await proofs.ofRequest({ client: w.client,
      request: connection(w.certE) });
    t.check(byCert.ok === true && !!byCert.agent &&
      byCert.agent.agent === w.e.urn && byCert.agent.via === 'mtls' &&
      byCert.agent.credential === w.credCertE.id && calls === 0,
    '13. the connection\'s certificate is read when it is an agent\'s',
    JSON.stringify(byCert));
    const clientsOwn = connection(w.certStranger);
    clientsOwn.stsDpopProof = ownProof;
    const none = await proofs.ofRequest({ client: w.client,
      request: clientsOwn });
    t.check(none.ok === true && none.agent === null && calls === 0,
      '13. a client\'s own key and its own certificate prove nothing',
      JSON.stringify(none));
    const keyOnly = connection(w.certStranger);
    keyOnly.stsDpopProof = agentKey;
    const fromKey = await proofs.ofRequest({ client: w.client,
      request: keyOnly });
    t.check(fromKey.ok === true && !!fromKey.agent &&
      fromKey.agent.agent === w.e.urn && fromKey.agent.via === 'dpop' &&
      calls === 0,
    '13. the client\'s certificate proves nothing beside the agent\'s key',
    JSON.stringify(fromKey));
    const certOnly = connection(w.certE);
    certOnly.stsDpopProof = ownProof;
    const fromCert = await proofs.ofRequest({ client: w.client,
      request: certOnly });
    t.check(fromCert.ok === true && !!fromCert.agent &&
      fromCert.agent.agent === w.e.urn && fromCert.agent.via === 'mtls' &&
      calls === 0,
    '13. the client\'s key proves nothing beside the agent\'s certificate',
    JSON.stringify(fromCert));
  } finally {
    dpop.verifyProof = was;
  }
  log.debug('Leaving fromRequest().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  const stsCrypto = require('../common/crypto');
  log.debug('Leaving run().');
  return world.inRealm(k, 'apk', async function () {
    setRealm(k, 'global.publicBaseUrl', PUBLIC_BASE);
    setRealm(k, 'oauth2.issuer', ISSUER);
    const owner = world.person(k, 'apk-owner');
    const app = 'apk-host-' + stamp();
    world.must(k.applications.createApplication({ identifier: app,
      kind: 'oauth2-client', name: app, fields: { oauthClientId: [app] } }),
    'host application');
    const host = world.must(k.hosts.create(CALLER, { displayName: app,
      owners: [owner.dn], application: app }), 'host').host.id;
    const w = { k: k, owner: owner, host: host, client: app,
      token: PUBLIC_BASE + k.realms.currentPrefix() + '/oauth2/token',
      e: namer(k, owner, [host]), f: namer(k, owner, [host]),
      m: namer(k, owner, [host]), elsewhere: world.agent(k, owner),
      kE: keyPair('ES256'), kF: keyPair('EdDSA'), kM: keyPair('ML-DSA-44') };
    w.credE = await record(k, w.e, 'public-key', JSON.stringify(w.kE.jwk));
    w.credF = await record(k, w.f, 'public-key', String(w.kF.publicKey
      .export({ type: 'spki', format: 'pem' })).trim());
    w.credM = await record(k, w.m, 'public-key', thumbprintUri(w.kM.jwk));
    const certPem = stsCrypto.selfSignedRsaCertificate({
      commonName: 'apk-agent-e', years: 1 }).certPem;
    w.certE = new nodeCrypto.X509Certificate(certPem).raw;
    w.certStranger = new nodeCrypto.X509Certificate(stsCrypto
      .selfSignedRsaCertificate({ commonName: 'apk-stranger', years: 1 })
      .certPem).raw;
    w.credCertE = await record(k, w.e, 'certificate', 'certificate-sha256:' +
      nodeCrypto.createHash('sha256').update(w.certE).digest('hex'));
    await recorded(t, w);
    await actorTokens(t, w);
    await malformed(t, w);
    await notItsHolder(t, w);
    await notUsable(t, w);
    await unrecorded(t, w);
    await dpop(t, w);
    await mutualTls(t, w);
    await ownClient(t, w);
    await wrapped(t, w);
    await twoAgents(t, w);
    await noProof(t, w);
    await fromRequest(t, w);
    await revoked(t, w);
  });
}

module.exports = {
  name: 'agent_proof_keys',
  describe: 'an agent is told apart on its host by its own key or ' +
            'certificate: an actor token it signed (once, for the realm\'s ' +
            'configured audience, current, its key in its header), its key ' +
            'as the DPoP key, or its certificate on the connection, each ' +
            'matching an active credential of one active agent (#3597)',
  run: run
};
