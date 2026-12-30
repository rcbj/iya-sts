// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_proof.js
//
// ===========================================================================
// AN AGENT PROVES WHO IT IS WITH A CREDENTIAL OF ITS OWN (#3597, the first
// round), in process.
//
// `common/agent_proof.ts` over the real registers (`agent_authz_world.js`)
// in a throwaway realm, with JWT-SVIDs minted by the realm's own SPIFFE
// authority and addressed to its token endpoint at a base this file names.
//
//  1. An SVID for agent A is A and A's host, from `svidAgent()` and from
//     `agentOf()` with A's host's client; both carry the SVID's `exp` as
//     `expiresAt`, in seconds.
//  2. An SVID whose SPIFFE ID is a suspended credential, or a revoked one,
//     is refused (STS-AGENT-1036), and so is one for a suspended agent.
//  3. An SVID for an agent whose host does not name the client is refused
//     by `agentOf()` (STS-AGENT-1038), while `svidAgent()` still answers.
//  4. No proof, and one agent on the client's host: that agent, `alone`.
//  5. No proof, and two agents on the host: refused (STS-AGENT-1039), and
//     still refused when the second one is suspended; with an SVID, each is
//     told apart. A client on no host is STS-AGENT-1040.
//  6. An SVID that does not verify (not a JWT, the wrong audience, a
//     changed payload, an SVID nobody is addressed by) is STS-AGENT-1035.
//  7. The kinds this round does not check, `actor-token`, `mtls` and
//     `dpop`, are STS-AGENT-1042; an unknown kind and no client are 1043.
//  8. A register that throws, and a realm that is not there, are 1044.
//
// The revert pass is in this file's row of `tests/CLAUDE.md`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const world = require('./tools/agent_authz_world');
const proofs = require('../common/agent_proof');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_proof',
  level: process.env.LOG_LEVEL || 'info' });

const ADMIN = 'the-admin';
const BASE = 'https://proof.example/sts';
const AUDIENCE = BASE + '/oauth2/token';

function refusedWith(t, got, code, what) {
  log.debug('Entering refusedWith(). ' + code);
  t.check(!!got && got.ok === false && got.code === code &&
    errorCodes.codeOf(got) === code && Array.isArray(got.errors) &&
    got.errors.length === 1, what + ' (' + code + ')', JSON.stringify(got));
  log.debug('Leaving refusedWith().');
}

// The `exp` an SVID carries, read off its payload.
function expOf(token) {
  log.debug('Entering expOf().');
  const payload = JSON.parse(Buffer.from(String(token).split('.')[1],
    'base64url').toString('utf8'));
  log.debug('Leaving expOf().');
  return Number(payload.exp);
}

// A SPIFFE ID in the realm's trust domain, bound to an agent as an active
// credential. Returns the ID and the credential's id.
function bindSpiffe(k, ca, agent, name) {
  log.debug('Entering bindSpiffe(). ' + name);
  const id = 'spiffe://' + ca.trustDomain(k.realms.currentId()) +
    '/agent/' + name + '-' + nodeCrypto.randomBytes(3).toString('hex');
  const made = world.must(k.agents.act('issueCredential', { id: agent.id,
    kind: 'spiffe', ref: id }, ADMIN), 'spiffe credential');
  const cred = made.agent.credentials.filter(function (one) {
    return one.kind === 'spiffe' && one.ref === id;
  })[0];
  log.debug('Leaving bindSpiffe().');
  return { spiffeId: id, credential: cred.id };
}

async function mint(ca, k, spiffeId, audiences) {
  log.debug('Entering mint().');
  const made = await ca.mintJwtSvid(spiffeId, audiences || [AUDIENCE],
    { realm: k.realms.currentId() });
  log.debug('Leaving mint().');
  return made.token;
}

// 1 and 3: the SVID of an agent with a host of its own.
async function ownHost(t, k, ca, a, b) {
  log.debug('Entering ownHost().');
  const sa = bindSpiffe(k, ca, a, 'a');
  const token = await mint(ca, k, sa.spiffeId);
  const exp = expOf(token);
  const got = await proofs.svidAgent(token, { base: BASE });
  t.check(got.ok === true && got.agent === a.urn && got.host === a.host &&
    got.hosts.length === 1 && got.hosts[0] === a.host &&
    got.via === 'jwt-svid' && got.credential === sa.credential &&
    got.spiffeId === sa.spiffeId,
  '1. an SVID for A is A, on A\'s host', JSON.stringify(got));
  t.check(got.ok === true && Number.isInteger(got.expiresAt) &&
    got.expiresAt === exp && got.expiresAt < 1e11 &&
    got.expiresAt > Date.now() / 1000,
  '1. and it carries the SVID\'s exp as expiresAt, in seconds',
  JSON.stringify({ expiresAt: got.expiresAt, exp: exp }));
  const viaClient = await proofs.agentOf({ kind: 'jwt-svid', svid: token },
    a.client, { base: BASE });
  t.check(viaClient.ok === true && viaClient.agent === a.urn &&
    viaClient.host === a.host && viaClient.via === 'jwt-svid' &&
    viaClient.expiresAt === exp,
  '1. agentOf() with A\'s host\'s client is A, with the same expiresAt',
  JSON.stringify(viaClient));
  const issuerToo = await proofs.svidAgent(await mint(ca, k, sa.spiffeId,
    [BASE]), { base: BASE + '/' });
  t.check(issuerToo.ok === true && issuerToo.agent === a.urn,
    '1. an SVID addressed to the issuer verifies too',
    JSON.stringify(issuerToo));
  const named = await proofs.svidAgent(token, { audiences: [AUDIENCE] });
  t.check(named.ok === true && named.agent === a.urn,
    '1. and so does one checked against audiences a door names',
    JSON.stringify(named));

  // 3. B's host does not name A's client, nor A's host B's.
  const elsewhere = await proofs.agentOf({ kind: 'jwt-svid', svid: token },
    b.client, { base: BASE });
  refusedWith(t, elsewhere, 'STS-AGENT-1038',
    '3. A\'s SVID with a client whose host A is not on is refused');
  const still = await proofs.svidAgent(token, { base: BASE });
  t.check(still.ok === true && still.agent === a.urn,
    '3. while svidAgent() still answers A', JSON.stringify(still));
  log.debug('Leaving ownHost().');
  return token;
}

// 2: a credential suspended or revoked, and an agent suspended.
async function stopped(t, k, ca, owner) {
  log.debug('Entering stopped().');
  const c = world.agent(k, owner);
  const sc = bindSpiffe(k, ca, c, 'c');
  const token = await mint(ca, k, sc.spiffeId);
  const before = await proofs.svidAgent(token, { base: BASE });
  t.check(before.ok === true && before.agent === c.urn,
    '2. precondition: C\'s SVID is C', JSON.stringify(before));
  world.must(k.agents.act('suspendCredential', { id: c.id,
    credential: sc.credential }, ADMIN), 'suspend credential');
  refusedWith(t, await proofs.svidAgent(token, { base: BASE }),
    'STS-AGENT-1036', '2. an SVID naming a suspended credential');
  refusedWith(t, await proofs.agentOf({ kind: 'jwt-svid', svid: token },
    c.client, { base: BASE }), 'STS-AGENT-1036',
  '2. and agentOf() with its own client');
  world.must(k.agents.act('activateCredential', { id: c.id,
    credential: sc.credential }, ADMIN), 'activate credential');
  const again = await proofs.svidAgent(token, { base: BASE });
  t.check(again.ok === true && again.agent === c.urn,
    '2. activated again, it is C again', JSON.stringify(again));
  world.must(k.agents.act('revokeCredential', { id: c.id,
    credential: sc.credential }, ADMIN), 'revoke credential');
  refusedWith(t, await proofs.svidAgent(token, { base: BASE }),
    'STS-AGENT-1036', '2. an SVID naming a revoked credential');

  const d = world.agent(k, owner);
  const sd = bindSpiffe(k, ca, d, 'd');
  world.must(k.agents.act('suspend', { id: d.id }, ADMIN), 'suspend agent');
  refusedWith(t, await proofs.svidAgent(await mint(ca, k, sd.spiffeId),
    { base: BASE }), 'STS-AGENT-1036',
  '2. an SVID of a suspended agent');
  log.debug('Leaving stopped().');
}

// 4 and 5: no proof, with one agent on the host and with two.
async function noProof(t, k, ca, owner, a) {
  log.debug('Entering noProof().');
  const alone = await proofs.agentOf(null, a.client, { base: BASE });
  t.check(alone.ok === true && alone.agent === a.urn &&
    alone.host === a.host && alone.via === 'alone' &&
    alone.expiresAt === undefined,
  '4. no proof, one agent on the host: that agent, alone',
  JSON.stringify(alone));

  const run = nodeCrypto.randomBytes(3).toString('hex');
  const app = 'proof-app-' + run;
  const x1 = app + '-one';
  const x2 = app + '-two';
  world.must(k.applications.createApplication({ identifier: app,
    kind: 'oauth2-client', name: app, fields: { oauthClientId: [x1, x2] } }),
  'application of two clients');
  const e = world.agent(k, owner, { client: false });
  const f = world.agent(k, owner, { client: false });
  world.must(k.agents.act('issueCredential', { id: e.id,
    kind: 'oauth-client', ref: x1 }, ADMIN), 'e client');
  world.must(k.agents.act('issueCredential', { id: f.id,
    kind: 'oauth-client', ref: x2 }, ADMIN), 'f client');
  const host = world.must(k.hosts.create({ administrator: true, name: ADMIN },
    { displayName: 'two', owners: [owner.dn], application: app }),
  'host of two').host.id;
  refusedWith(t, await proofs.agentOf(null, x1, { base: BASE }),
    'STS-AGENT-1039', '5. no proof, two agents on the host');
  refusedWith(t, await proofs.agentOf(null, x2, { base: BASE }),
    'STS-AGENT-1039', '5. whichever of its client ids is used');
  const se = bindSpiffe(k, ca, e, 'e');
  const sf = bindSpiffe(k, ca, f, 'f');
  const asE = await proofs.agentOf({ kind: 'jwt-svid',
    svid: await mint(ca, k, se.spiffeId) }, x2, { base: BASE });
  const asF = await proofs.agentOf({ kind: 'jwt-svid',
    svid: await mint(ca, k, sf.spiffeId) }, x2, { base: BASE });
  t.check(asE.ok === true && asE.agent === e.urn && asE.host === host &&
    asF.ok === true && asF.agent === f.urn && asF.host === host,
  '5. with an SVID each, the two are told apart on one client',
  JSON.stringify([asE, asF]));
  world.must(k.agents.act('suspend', { id: f.id }, ADMIN), 'suspend f');
  refusedWith(t, await proofs.agentOf(null, x1, { base: BASE }),
    'STS-AGENT-1039', '5. a suspended second agent still needs E to prove ' +
    'itself, or F\'s runtime could pass for E');
  refusedWith(t, await proofs.agentOf(null, 'nobody-' + run,
    { base: BASE }), 'STS-AGENT-1040', '5. a client on no host');
  log.debug('Leaving noProof().');
}

// 6: SVIDs that do not verify.
async function unverifiable(t, k, ca, a, token) {
  log.debug('Entering unverifiable().');
  refusedWith(t, await proofs.svidAgent('not-a-jwt', { base: BASE }),
    'STS-AGENT-1035', '6. not a JWT');
  refusedWith(t, await proofs.svidAgent('', { base: BASE }),
    'STS-AGENT-1035', '6. nothing');
  const spiffeId = (await proofs.svidAgent(token, { base: BASE })).spiffeId;
  refusedWith(t, await proofs.svidAgent(await mint(ca, k, spiffeId,
    ['https://elsewhere.example/oauth2/token']), { base: BASE }),
  'STS-AGENT-1035', '6. addressed to another audience');
  const parts = token.split('.');
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url')
    .toString('utf8'));
  claims.exp = claims.exp + 3600;
  const changed = [parts[0], Buffer.from(JSON.stringify(claims))
    .toString('base64url'), parts[2]].join('.');
  refusedWith(t, await proofs.svidAgent(changed, { base: BASE }),
    'STS-AGENT-1035', '6. a payload changed after signing');
  refusedWith(t, await proofs.agentOf({ kind: 'jwt-svid', svid: changed },
    a.client, { base: BASE }), 'STS-AGENT-1035',
  '6. and through agentOf()');
  refusedWith(t, await proofs.svidAgent(token, {}), 'STS-AGENT-1035',
    '6. with no audience to check it against');
  log.debug('Leaving unverifiable().');
}

// 7: the kinds a later round checks, and what is not a proof.
async function kinds(t, a, token) {
  log.debug('Entering kinds().');
  for (const kind of ['actor-token', 'mtls', 'dpop']) {
    const got = await proofs.agentOf({ kind: kind, svid: token }, a.client,
      { base: BASE });
    refusedWith(t, got, 'STS-AGENT-1042', '7. ' + kind + ' is not yet');
    t.check(got.ok === false && got.sentence.indexOf(kind) >= 0,
      '7. and the sentence names ' + kind, got.sentence);
  }
  refusedWith(t, await proofs.agentOf({ kind: 'password' }, a.client,
    { base: BASE }), 'STS-AGENT-1043', '7. an unknown kind');
  refusedWith(t, await proofs.agentOf('jwt-svid', a.client, { base: BASE }),
    'STS-AGENT-1043', '7. a proof that is not an object');
  refusedWith(t, await proofs.agentOf(null, '', { base: BASE }),
    'STS-AGENT-1043', '7. no client');
  log.debug('Leaving kinds().');
}

// 8: what cannot be read.
async function unreadable(t, a, token) {
  log.debug('Entering unreadable().');
  const deps = proofs.AgentProof.defaultDeps();
  deps.agents = function () {
    throw new Error('the register is not there');
  };
  const broken = new proofs.AgentProof(deps);
  refusedWith(t, await broken.svidAgent(token, { base: BASE }),
    'STS-AGENT-1044', '8. a register that throws, for an SVID');
  refusedWith(t, await broken.agentOf(null, a.client, { base: BASE }),
    'STS-AGENT-1044', '8. and for no proof');
  refusedWith(t, await proofs.svidAgent(token, { id: 'no-such-realm-' +
    nodeCrypto.randomBytes(3).toString('hex'), base: BASE }),
  'STS-AGENT-1044', '8. a realm that is not there');
  log.debug('Leaving unreadable().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  const ca = require('../spiffe/spiffe_ca');
  log.debug('Leaving run().');
  return world.inRealm(k, 'apf', async function (realm) {
    await ca.ready(realm.id);
    const owner = world.person(k, 'apf-owner');
    const a = world.agent(k, owner);
    const b = world.agent(k, owner);
    const token = await ownHost(t, k, ca, a, b);
    const inside = await proofs.svidAgent(token, { id: realm.id,
      base: BASE });
    t.check(inside.ok === true && inside.agent === a.urn,
      '1. naming the ambient realm by its id is the same',
      JSON.stringify(inside));
    await stopped(t, k, ca, owner);
    await noProof(t, k, ca, owner, a);
    await unverifiable(t, k, ca, a, token);
    await kinds(t, a, token);
    await unreadable(t, a, token);
  });
}

module.exports = {
  name: 'agent_proof',
  describe: 'an agent is told apart on its host by a credential of its own: ' +
            'a JWT-SVID names one active agent and its host, the host has ' +
            'to name the client, and with no proof only a host\'s single ' +
            'agent is taken (#3597)',
  run: run
};
