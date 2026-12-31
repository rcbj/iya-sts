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
// in a throwaway realm that pins its public base URL and its issuer, with
// JWT-SVIDs its own SPIFFE authority mints for the configured token endpoint.
//
//  1. An SVID for agent A is A and A's host, from `svidAgent()` and from
//     `agentOf()` with A's host's client; both carry the SVID's `exp` as
//     `expiresAt`, in seconds. One addressed to the issuer verifies too.
//  2. A suspended credential, a revoked one, a suspended agent, and an
//     attestation the realm requires and the agent lacks: STS-AGENT-1036.
//  3. An agent whose host is not the client's: 1038 from `agentOf()`, while
//     `svidAgent()` still answers. An agent on no host: 1037.
//  4. No proof and one agent: that agent, `alone`. Its binding suspended:
//     1041, its SVID with that client 1038, and on its own 1037.
//  5. No proof and two agents on one application of two client ids: 1039,
//     still with the second suspended; an SVID each tells them apart. A
//     client on no host: 1040.
//  6. An agent placed on A's host only by a platform registration: its SVID
//     with A's client is 1038, `svidAgent()` is 1037, and with no proof A is
//     still alone. Suspended, its registration places P to act nowhere
//     (`AgentPlatforms.hostFor()`'s default; a read decision for P is
//     STS-AGENT-0215 with no host counted, and with a hold at A's host the
//     hold is counted) and to stand on A's host:
//     `AgentQuestion.hostsOf()` keeps it there, A's host's own supervisor
//     and not the realm's supervises it, and it is on the host's agent list
//     and in the portal's supervision. The suspension keeps the host in
//     `agent_bound_hosts.ts` for the holds.
//  7. An agent on two hosts: `host` is '' and `hosts` both; with each
//     client, that client's host.
//  8. A host re-pointed at another application: the old client's agent is on
//     no host, the new one's is alone.
//  9. What does not verify is 1035: not a JWT, nothing, another service's
//     token endpoint (what a forged Host would name; a `base` given is not
//     read), a changed payload, another realm's SVID, an expired one (a
//     `skewS` given is not applied). A
//     realm that pins neither base nor issuer refuses every SVID (1045).
// 10. `actor-token`, `mtls` and `dpop` carrying nothing of their own (an
//     SVID in place of their token, connection or DPoP answer): 1080, 1085
//     and 1086 (`agent_proof_keys.js` has the rest of them). An unknown
//     kind, a proof that is not an object, no client: 1043. A realm id not
//     the ambient one: 1046.
// 11. With the registers wrapped: one that throws is 1044; a credential
//     rotated between the register's check and the read is 1036; an entry
//     that cannot be parsed on the client's host is 1044 and not `alone`; a
//     reference filed under two agents is 1036.
//
// The revert passes are in this file's row of `tests/CLAUDE.md`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const world = require('./tools/agent_authz_world');
const proofs = require('../common/agent_proof');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({ name: 'agent_proof',
  level: process.env.LOG_LEVEL || 'info' });

const ADMIN = 'the-admin';
const CALLER = { administrator: true, name: ADMIN };
const PUBLIC_BASE = 'https://proof.example';
const ISSUER = 'https://issuer.proof.example/as';
const FORGED = 'https://forged.example';

function refusedWith(t, got, code, what) {
  log.debug('Entering refusedWith(). ' + code);
  t.check(!!got && got.ok === false && got.code === code &&
    errorCodes.codeOf(got) === code && Array.isArray(got.errors) &&
    got.errors.length === 1, what + ' (' + code + ')', JSON.stringify(got));
  log.debug('Leaving refusedWith().');
}

function setRealm(k, key, value) {
  log.debug('Entering setRealm(). ' + key);
  const id = k.realms.currentId();
  const done = value === null ? k.realms.clearOverride(id, key)
    : k.realms.setOverride(id, key, value);
  world.must(done, 'realm setting ' + key);
  log.debug('Leaving setRealm().');
}

// The `exp` an SVID carries, read off its payload.
function expOf(token) {
  log.debug('Entering expOf().');
  const payload = JSON.parse(Buffer.from(String(token).split('.')[1],
    'base64url').toString('utf8'));
  log.debug('Leaving expOf().');
  return Number(payload.exp);
}

function stamp() {
  log.debug('Entering stamp().');
  log.debug('Leaving stamp().');
  return nodeCrypto.randomBytes(3).toString('hex');
}

// The id of an agent's credential of a kind.
function credentialOf(k, agent, kind) {
  log.debug('Entering credentialOf(). ' + kind);
  const found = k.agents.viewOf(k.agents.one(agent.id)).credentials
    .filter(function (one) {
      return one.kind === kind;
    })[0];
  log.debug('Leaving credentialOf().');
  return found ? found.id : '';
}

// A SPIFFE ID in the realm's trust domain, bound to an agent as an active
// credential.
function bindSpiffe(k, ca, agent, name) {
  log.debug('Entering bindSpiffe(). ' + name);
  const id = 'spiffe://' + ca.trustDomain(k.realms.currentId()) +
    '/agent/' + name + '-' + stamp();
  const made = world.must(k.agents.act('issueCredential', { id: agent.id,
    kind: 'spiffe', ref: id }, ADMIN), 'spiffe credential');
  const cred = made.agent.credentials.filter(function (one) {
    return one.kind === 'spiffe' && one.ref === id;
  })[0];
  log.debug('Leaving bindSpiffe().');
  return { spiffeId: id, credential: cred.id };
}

function bindClient(k, agent, client) {
  log.debug('Entering bindClient(). ' + client);
  world.must(k.agents.act('issueCredential', { id: agent.id,
    kind: 'oauth-client', ref: client }, ADMIN), 'client credential');
  log.debug('Leaving bindClient().');
}

// An application of these client ids and a host that names it.
function hostOf(k, owner, app, clients) {
  log.debug('Entering hostOf(). ' + app);
  world.must(k.applications.createApplication({ identifier: app,
    kind: 'oauth2-client', name: app, fields: { oauthClientId: clients } }),
  'application ' + app);
  const id = world.must(k.hosts.create(CALLER, { displayName: app,
    owners: [owner.dn], application: app }), 'host ' + app).host.id;
  log.debug('Leaving hostOf().');
  return id;
}

// The SVID an agent's workload is handed for the configured token endpoint,
// or for the audiences given.
async function mint(w, spiffeId, audiences, options) {
  log.debug('Entering mint().');
  const made = await w.ca.mintJwtSvid(spiffeId, audiences || [w.token],
    Object.assign({ realm: w.k.realms.currentId() }, options || {}));
  log.debug('Leaving mint().');
  return made.token;
}

// 1 and 3.
async function ownHost(t, w) {
  log.debug('Entering ownHost().');
  const a = w.a;
  const token = w.aToken;
  const exp = expOf(token);
  const got = await proofs.svidAgent(token);
  t.check(got.ok === true && got.agent === a.urn && got.host === a.host &&
    got.hosts.length === 1 && got.hosts[0] === a.host &&
    got.via === 'jwt-svid' && got.credential === w.sa.credential &&
    got.spiffeId === w.sa.spiffeId && got.view === undefined,
  '1. an SVID for A is A, on A\'s host', JSON.stringify(got));
  t.check(got.ok === true && Number.isInteger(got.expiresAt) &&
    got.expiresAt === exp && got.expiresAt < 1e11 &&
    got.expiresAt > Date.now() / 1000,
  '1. and it carries the SVID\'s exp as expiresAt, in seconds',
  JSON.stringify({ expiresAt: got.expiresAt, exp: exp }));
  const viaClient = await proofs.agentOf({ kind: 'jwt-svid', svid: token },
    a.client);
  t.check(viaClient.ok === true && viaClient.agent === a.urn &&
    viaClient.host === a.host && viaClient.via === 'jwt-svid' &&
    viaClient.expiresAt === exp && viaClient.view === undefined,
  '1. agentOf() with A\'s host\'s client is A, with the same expiresAt',
  JSON.stringify(viaClient));
  const issuerToo = await proofs.svidAgent(await mint(w, w.sa.spiffeId,
    [ISSUER]));
  t.check(issuerToo.ok === true && issuerToo.agent === a.urn,
    '1. an SVID addressed to the pinned issuer verifies too',
    JSON.stringify(issuerToo));
  const named = await proofs.svidAgent(token,
    { id: w.k.realms.currentId() });
  t.check(named.ok === true && named.agent === a.urn,
    '1. naming the ambient realm by its id is the same',
    JSON.stringify(named));

  refusedWith(t, await proofs.agentOf({ kind: 'jwt-svid', svid: token },
    w.b.client), 'STS-AGENT-1038',
  '3. A\'s SVID with a client whose host A is not on');
  const still = await proofs.svidAgent(token);
  t.check(still.ok === true && still.agent === a.urn,
    '3. while svidAgent() still answers A', JSON.stringify(still));
  for (const options of [{ host: false }, { client: false }]) {
    const n = world.agent(w.k, w.owner, options);
    const sn = bindSpiffe(w.k, w.ca, n, 'n');
    refusedWith(t, await proofs.svidAgent(await mint(w, sn.spiffeId)),
      'STS-AGENT-1037', '3. an agent ' + (options.host === false
        ? 'whose client is on no host' : 'with no client') +
      ' is on no host');
  }
  log.debug('Leaving ownHost().');
}

// 2.
async function stopped(t, w) {
  log.debug('Entering stopped().');
  const k = w.k;
  const c = world.agent(k, w.owner);
  const sc = bindSpiffe(k, w.ca, c, 'c');
  const token = await mint(w, sc.spiffeId);
  const before = await proofs.svidAgent(token);
  t.check(before.ok === true && before.agent === c.urn,
    '2. precondition: C\'s SVID is C', JSON.stringify(before));
  world.must(k.agents.act('suspendCredential', { id: c.id,
    credential: sc.credential }, ADMIN), 'suspend credential');
  refusedWith(t, await proofs.svidAgent(token), 'STS-AGENT-1036',
    '2. an SVID naming a suspended credential');
  refusedWith(t, await proofs.agentOf({ kind: 'jwt-svid', svid: token },
    c.client), 'STS-AGENT-1036', '2. and agentOf() with its own client');
  world.must(k.agents.act('activateCredential', { id: c.id,
    credential: sc.credential }, ADMIN), 'activate credential');
  const again = await proofs.svidAgent(token);
  t.check(again.ok === true && again.agent === c.urn,
    '2. activated again, it is C again', JSON.stringify(again));
  setRealm(k, 'agents.requireAttestation', true);
  refusedWith(t, await proofs.svidAgent(token), 'STS-AGENT-1036',
    '2. a realm that requires an attestation C has none of');
  setRealm(k, 'agents.requireAttestation', null);
  world.must(k.agents.act('revokeCredential', { id: c.id,
    credential: sc.credential }, ADMIN), 'revoke credential');
  refusedWith(t, await proofs.svidAgent(token), 'STS-AGENT-1036',
    '2. an SVID naming a revoked credential');

  const d = world.agent(k, w.owner);
  const sd = bindSpiffe(k, w.ca, d, 'd');
  world.must(k.agents.act('suspend', { id: d.id }, ADMIN), 'suspend agent');
  refusedWith(t, await proofs.svidAgent(await mint(w, sd.spiffeId)),
    'STS-AGENT-1036', '2. an SVID of a suspended agent');
  log.debug('Leaving stopped().');
}

// 4 and 5.
async function noProof(t, w) {
  log.debug('Entering noProof().');
  const k = w.k;
  const alone = await proofs.agentOf(null, w.a.client);
  t.check(alone.ok === true && alone.agent === w.a.urn &&
    alone.host === w.a.host && alone.via === 'alone' &&
    alone.expiresAt === undefined,
  '4. no proof, one agent on the host: that agent, alone',
  JSON.stringify(alone));
  const l = world.agent(k, w.owner);
  const sl = bindSpiffe(k, w.ca, l, 'l');
  world.must(k.agents.act('suspendCredential', { id: l.id,
    credential: credentialOf(k, l, 'oauth-client') }, ADMIN),
  'suspend l client');
  refusedWith(t, await proofs.agentOf(null, l.client), 'STS-AGENT-1041',
    '4. the one agent\'s binding suspended');
  refusedWith(t, await proofs.agentOf({ kind: 'jwt-svid',
    svid: await mint(w, sl.spiffeId) }, l.client), 'STS-AGENT-1038',
  '4. and its SVID with that client');
  refusedWith(t, await proofs.svidAgent(await mint(w, sl.spiffeId)),
    'STS-AGENT-1037', '4. and svidAgent() puts it on no host');

  const run = stamp();
  const app = 'proof-app-' + run;
  const x1 = app + '-one';
  const x2 = app + '-two';
  const e = world.agent(k, w.owner, { client: false });
  const f = world.agent(k, w.owner, { client: false });
  const host = hostOf(k, w.owner, app, [x1, x2]);
  bindClient(k, e, x1);
  bindClient(k, f, x2);
  refusedWith(t, await proofs.agentOf(null, x1), 'STS-AGENT-1039',
    '5. no proof, two agents on the host');
  refusedWith(t, await proofs.agentOf(null, x2), 'STS-AGENT-1039',
    '5. whichever of its client ids is used');
  const se = bindSpiffe(k, w.ca, e, 'e');
  const sf = bindSpiffe(k, w.ca, f, 'f');
  const asE = await proofs.agentOf({ kind: 'jwt-svid',
    svid: await mint(w, se.spiffeId) }, x2);
  const asF = await proofs.agentOf({ kind: 'jwt-svid',
    svid: await mint(w, sf.spiffeId) }, x2);
  t.check(asE.ok === true && asE.agent === e.urn && asE.host === host &&
    asF.ok === true && asF.agent === f.urn && asF.host === host,
  '5. with an SVID each, the two are told apart on one client',
  JSON.stringify([asE, asF]));
  world.must(k.agents.act('suspend', { id: f.id }, ADMIN), 'suspend f');
  refusedWith(t, await proofs.agentOf(null, x1), 'STS-AGENT-1039',
    '5. a suspended second agent still needs E to prove itself, or F\'s ' +
    'runtime could pass for E');
  refusedWith(t, await proofs.agentOf(null, 'nobody-' + run),
    'STS-AGENT-1040', '5. a client on no host');
  log.debug('Leaving noProof().');
}

// A host's page from the management API, as `{ status, body }`.
async function hostPage(id) {
  log.debug('Entering hostPage().');
  const api = require('../mgmt-api/agent_hosts_api');
  const door = new api.AgentHostsApi(api.AgentHostsApi.defaultDeps());
  const out = { status: 0, body: null };
  const res = { statusCode: HttpStatus.OK, headersSent: false,
    setHeader: function () {}, getHeader: function () {},
    status: function (code) {
      out.status = code;
      return res;
    },
    type: function () {
      return res;
    },
    set: function () {
      return res;
    },
    send: function (text) {
      out.body = JSON.parse(text);
      return res;
    } };
  await door.list({ query: { host: id } }, res, function (e) {
    out.body = { thrown: String((e && e.message) || e) };
  });
  log.debug('Leaving hostPage(). ' + out.status);
  return out;
}

// A supervisor's list in the portal, as `{ status, body }`.
async function supervision(who, show) {
  log.debug('Entering supervision(). ' + show);
  const portal = require('../portal/portal_agent_supervision');
  const i18n = require('../common/i18n');
  const out = { status: 0, code: '', body: null };
  const ctx = { BASE: '/account-api', PORTAL: '/portal',
    translatorFor: function () {
      return i18n.translator(['en']);
    },
    json: function (res, status, body) {
      out.status = status;
      out.body = body;
    },
    refuse: function (res, status, code, errors) {
      out.status = status;
      out.code = code;
      out.body = { ok: false, errors: errors };
    } };
  const row = portal.accountOperations(ctx).find(function (one) {
    return one.operationId === 'getAgentSupervision';
  });
  await row.handler({}, {}, { username: who }, { query: { show: show } });
  log.debug('Leaving supervision(). ' + out.status);
  return out;
}

// 6: an agent a platform registration places on A's host.
async function platformPlaced(t, w) {
  log.debug('Entering platformPlaced().');
  const k = w.k;
  const platforms = require('../common/agent_platforms');
  const question = require('../common/agent_question');
  const bound = require('../common/agent_bound_hosts');
  const other = world.person(k, 'apf-other-' + stamp());
  const p = world.agent(k, other, { client: false });
  const sp = bindSpiffe(k, w.ca, p, 'p');
  const issuer = 'https://platform-' + stamp() + '.example';
  const jwk = Object.assign(nodeCrypto.generateKeyPairSync('ec',
    { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }),
  { kid: 'apf-' + stamp(), alg: 'ES256', use: 'sig' });
  const site = world.must(platforms.act('register', { name: 'apf ' + issuer,
    profile: 'wag', issuer: issuer, jwks: JSON.stringify({ keys: [jwk] }),
    sponsor: other.name, host: w.a.host, scopes: ['read'],
    audiences: [world.RESOURCE], operations: ['read'] }, ADMIN),
  'platform').platform;
  world.must(k.agents.act('issueCredential', { id: p.id, kind: 'workload',
    issuer: issuer, subject: 'worker' }, ADMIN), 'workload credential');
  t.check(platforms.hostFor(issuer, '') === w.a.host,
    '6. precondition: the active registration places P on A\'s host',
    platforms.hostFor(issuer, ''));
  const placed = question.hostsOf(p.id);
  t.check(Array.isArray(placed) && placed.indexOf(w.a.host) >= 0,
    '6. and AgentQuestion.hostsOf() says so', JSON.stringify(placed));
  const token = await mint(w, sp.spiffeId);
  refusedWith(t, await proofs.agentOf({ kind: 'jwt-svid', svid: token },
    w.a.client), 'STS-AGENT-1038',
  '6. P\'s SVID with A\'s client: P holds no binding to it');
  refusedWith(t, await proofs.svidAgent(token), 'STS-AGENT-1037',
    '6. and svidAgent() puts P on no host');
  const alone = await proofs.agentOf(null, w.a.client);
  t.check(alone.ok === true && alone.agent === w.a.urn &&
    alone.via === 'alone',
  '6. with no proof A is still the host\'s one agent',
  JSON.stringify(alone));

  world.session(k, p.urn, world.grant(k, other.dn, p.urn).id);
  const before = world.ask(k, p.urn);
  t.check(before && before.facts && before.facts.hostCount === 1 &&
    before.code !== 'STS-AGENT-0215',
  '6. precondition: a read decision for P counts A\'s host',
  JSON.stringify(before));
  const sup = world.person(k, 'apf-sup-' + stamp());
  world.must(k.hosts.update(CALLER, w.a.host, { supervisors: [sup.dn] }),
    'A\'s host names a supervisor of its own');
  world.must(platforms.act('suspend', { id: site.id }, ADMIN), 'suspend');
  t.check(platforms.hostFor(issuer, '') === '',
    '6. a suspended registration places no agent to act (hostFor)',
    platforms.hostFor(issuer, ''));
  t.check(platforms.hostFor(issuer, '', ['active', 'suspended']) ===
    w.a.host, '6. it still places P to stand there (hostFor, both)',
  platforms.hostFor(issuer, '', ['active', 'suspended']));
  t.check(platforms.hostFor(issuer, '', null) === w.a.host,
    '6. and null is any status', platforms.hostFor(issuer, '', null));
  refusedWith(t, await proofs.svidAgent(token), 'STS-AGENT-1037',
    '6. suspended, svidAgent() still puts P on no host');
  const after = question.hostsOf(p.id);
  t.check(Array.isArray(after) && after.indexOf(w.a.host) >= 0,
    '6. AgentQuestion.hostsOf() still puts P on A\'s host',
    JSON.stringify(after));
  const asked = world.ask(k, p.urn);
  t.check(asked && asked.permit === false &&
    asked.code === 'STS-AGENT-0215' && asked.facts.hostCount === 0,
  '6. suspended, a read decision for P is refused on no host',
  JSON.stringify(asked));
  world.must(await k.holds.place({ userId: other.dn, hostId: w.a.host,
    hosts: [{ id: w.a.host }] }, ADMIN), 'a hold at A\'s host');
  const held = world.ask(k, p.urn);
  t.check(held && held.permit === false && held.facts.holds > 0,
    '6. with a hold at A\'s host, still refused, and the hold is counted',
    JSON.stringify(held));
  const supervisors = require('../common/agent_supervisors');
  const ownership = require('../common/ownership');
  t.check(supervisors.supervisesAgent({ keys: [ownership.dnKey(sup.dn)] },
    p.id), '6. A\'s host\'s own supervisor still supervises P');
  t.check(!supervisors.supervisesAgent({ keys: [], realmSupervisor: true },
    p.id), '6. and the realm\'s supervisor does not');
  const page = await hostPage(w.a.host);
  const rows = (page.body && page.body.agents) || [];
  t.check(page.status === HttpStatus.OK && rows.some((row) => row.id === p.id),
    '6. P is still on the agent list of A\'s host',
    JSON.stringify(page).slice(0, 600));
  world.must(k.agents.act('quarantine', { id: p.id }, ADMIN), 'quarantine');
  const seen = await supervision(sup.name, 'quarantined');
  t.check(seen.status === HttpStatus.OK && seen.body.rows.some((row) =>
    row.id === p.id), '6. and in the portal\'s supervision of A\'s host',
  JSON.stringify(seen).slice(0, 600));
  t.check(bound.platformHostsOf(issuer, '').indexOf(w.a.host) >= 0,
    '6. the suspension kept the host under the issuer, for the holds',
    JSON.stringify(bound.platformHostsOf(issuer, '')));
  world.must(platforms.act('resume', { id: site.id }, ADMIN), 'resume');
  t.check(platforms.hostFor(issuer, '') === w.a.host,
    '6. resumed, it places P there again', platforms.hostFor(issuer, ''));
  log.debug('Leaving platformPlaced().');
}

// 7 and 8.
async function hostsMoving(t, w) {
  log.debug('Entering hostsMoving().');
  const k = w.k;
  const run = stamp();
  const m = world.agent(k, w.owner, { client: false });
  const m1 = 'proof-m1-' + run;
  const m2 = 'proof-m2-' + run;
  const h1 = hostOf(k, w.owner, m1, [m1]);
  const h2 = hostOf(k, w.owner, m2, [m2]);
  bindClient(k, m, m1);
  bindClient(k, m, m2);
  const sm = bindSpiffe(k, w.ca, m, 'm');
  const token = await mint(w, sm.spiffeId);
  const both = await proofs.svidAgent(token);
  t.check(both.ok === true && both.host === '' && both.hosts.length === 2 &&
    both.hosts.indexOf(h1) >= 0 && both.hosts.indexOf(h2) >= 0,
  '7. an agent on two hosts: host is \'\' and hosts names both',
  JSON.stringify(both));
  const on1 = await proofs.agentOf({ kind: 'jwt-svid', svid: token }, m1);
  const on2 = await proofs.agentOf({ kind: 'jwt-svid', svid: token }, m2);
  t.check(on1.ok === true && on1.host === h1 && on1.hosts.length === 1 &&
    on2.ok === true && on2.host === h2,
  '7. and with each client, that client\'s host', JSON.stringify([on1, on2]));

  const r = world.agent(k, w.owner, { client: false });
  const s = world.agent(k, w.owner, { client: false });
  const p1 = 'proof-p1-' + run;
  const p2 = 'proof-p2-' + run;
  const host = hostOf(k, w.owner, p1, [p1]);
  world.must(k.applications.createApplication({ identifier: p2,
    kind: 'oauth2-client', name: p2, fields: { oauthClientId: [p2] } }),
  'application ' + p2);
  bindClient(k, r, p1);
  bindClient(k, s, p2);
  const sr = bindSpiffe(k, w.ca, r, 'r');
  const ss = bindSpiffe(k, w.ca, s, 's');
  const rToken = await mint(w, sr.spiffeId);
  const sToken = await mint(w, ss.spiffeId);
  const beforeR = await proofs.agentOf({ kind: 'jwt-svid', svid: rToken },
    p1);
  t.check(beforeR.ok === true && beforeR.agent === r.urn,
    '8. precondition: R is on the host', JSON.stringify(beforeR));
  world.must(k.hosts.update(CALLER, host, { application: p2 }), 're-point');
  refusedWith(t, await proofs.agentOf({ kind: 'jwt-svid', svid: rToken },
    p1), 'STS-AGENT-1040', '8. re-pointed: R\'s old client is on no host');
  refusedWith(t, await proofs.svidAgent(rToken), 'STS-AGENT-1037',
    '8. and R is on no host');
  const sAlone = await proofs.agentOf(null, p2);
  const sNamed = await proofs.agentOf({ kind: 'jwt-svid', svid: sToken },
    p2);
  t.check(sAlone.ok === true && sAlone.agent === s.urn &&
    sAlone.host === host && sNamed.ok === true && sNamed.agent === s.urn,
  '8. and S, whose client the host now names, is its agent',
  JSON.stringify([sAlone, sNamed]));
  log.debug('Leaving hostsMoving().');
}

// 9.
async function unverifiable(t, w) {
  log.debug('Entering unverifiable().');
  const k = w.k;
  const token = w.aToken;
  refusedWith(t, await proofs.svidAgent('not-a-jwt'), 'STS-AGENT-1035',
    '9. not a JWT');
  refusedWith(t, await proofs.svidAgent(''), 'STS-AGENT-1035',
    '9. nothing');
  const forged = await mint(w, w.sa.spiffeId, [FORGED + k.realms
    .currentPrefix() + '/oauth2/token']);
  refusedWith(t, await proofs.svidAgent(forged), 'STS-AGENT-1035',
    '9. addressed to another service\'s token endpoint, as a forged Host ' +
    'would name it');
  refusedWith(t, await proofs.agentOf({ kind: 'jwt-svid', svid: forged },
    w.a.client, { base: FORGED }), 'STS-AGENT-1035',
  '9. and a base named beside it is not read');
  const parts = token.split('.');
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url')
    .toString('utf8'));
  claims.exp = claims.exp + 3600;
  const changed = [parts[0], Buffer.from(JSON.stringify(claims))
    .toString('base64url'), parts[2]].join('.');
  refusedWith(t, await proofs.svidAgent(changed), 'STS-AGENT-1035',
    '9. a payload changed after signing');
  const elsewhere = await w.ca.mintJwtSvid('spiffe://' +
    w.ca.trustDomain(w.otherRealm) + '/agent/a', [w.token],
  { realm: w.otherRealm });
  refusedWith(t, await proofs.svidAgent(elsewhere.token), 'STS-AGENT-1035',
    '9. another realm\'s SVID, for this realm\'s token endpoint');
  const brief = await mint(w, w.sa.spiffeId, null, { ttl: 1 });
  await new Promise(function (resolve) {
    setTimeout(resolve, 2200);
  });
  refusedWith(t, await proofs.svidAgent(brief), 'STS-AGENT-1035',
    '9. an expired SVID');
  refusedWith(t, await proofs.svidAgent(brief, { skewS: 3600 }),
    'STS-AGENT-1035', '9. and with a `skewS` given, which is not applied');
  setRealm(k, 'global.publicBaseUrl', null);
  const issuerOnly = await proofs.svidAgent(await mint(w, w.sa.spiffeId,
    [ISSUER]));
  t.check(issuerOnly.ok === true && issuerOnly.agent === w.a.urn,
    '9. with only the issuer pinned, an SVID for it verifies',
    JSON.stringify(issuerOnly));
  refusedWith(t, await proofs.svidAgent(token), 'STS-AGENT-1035',
    '9. and one for the token endpoint is no longer addressed here');
  setRealm(k, 'oauth2.issuer', null);
  refusedWith(t, await proofs.svidAgent(token), 'STS-AGENT-1045',
    '9. a realm that pins neither refuses every SVID');
  setRealm(k, 'global.publicBaseUrl', PUBLIC_BASE);
  setRealm(k, 'oauth2.issuer', ISSUER);
  log.debug('Leaving unverifiable().');
}

// 10.
async function kinds(t, w) {
  log.debug('Entering kinds().');
  const a = w.a;
  const own = { 'actor-token': 'STS-AGENT-1080', mtls: 'STS-AGENT-1085',
    dpop: 'STS-AGENT-1086' };
  for (const kind of Object.keys(own)) {
    refusedWith(t, await proofs.agentOf({ kind: kind, svid: w.aToken },
      a.client), own[kind], '10. ' + kind + ' with an SVID in place of ' +
      'what it carries');
  }
  refusedWith(t, await proofs.agentOf({ kind: 'password' }, a.client),
    'STS-AGENT-1043', '10. an unknown kind');
  refusedWith(t, await proofs.agentOf('jwt-svid', a.client),
    'STS-AGENT-1043', '10. a proof that is not an object');
  refusedWith(t, await proofs.agentOf(null, ''), 'STS-AGENT-1043',
    '10. no client');
  refusedWith(t, await proofs.svidAgent(w.aToken, { id: w.otherRealm }),
    'STS-AGENT-1046', '10. another realm that exists');
  refusedWith(t, await proofs.agentOf(null, a.client,
    { id: 'no-such-realm-' + stamp() }), 'STS-AGENT-1046',
  '10. a realm that is not there');
  log.debug('Leaving kinds().');
}

// 11: the registers wrapped.
async function wrapped(t, w) {
  log.debug('Entering wrapped().');
  const k = w.k;
  const a = w.a;
  const withAgents = function (changes) {
    log.debug('Entering withAgents().');
    const deps = proofs.AgentProof.defaultDeps();
    deps.agents = function () {
      return Object.assign({}, k.agents, changes);
    };
    log.debug('Leaving withAgents().');
    return new proofs.AgentProof(deps);
  };
  const deps = proofs.AgentProof.defaultDeps();
  deps.agents = function () {
    throw new Error('the register is not there');
  };
  const broken = new proofs.AgentProof(deps);
  refusedWith(t, await broken.svidAgent(w.aToken), 'STS-AGENT-1044',
    '11. a register that throws, for an SVID');
  refusedWith(t, await broken.agentOf(null, a.client), 'STS-AGENT-1044',
    '11. and for no proof');

  const rotated = withAgents({ workload: function (urn, ref) {
    return Object.assign({}, k.agents.workload(urn, ref),
      { credential: 'rotated-away-' + stamp() });
  } });
  refusedWith(t, await rotated.svidAgent(w.aToken), 'STS-AGENT-1036',
    '11. a credential the check passed that the entry no longer holds');

  const corrupt = Object.assign({}, k.agents.one(a.id),
    { identifier: 'apf-corrupt', records: '{"credentials": [' });
  const unparsable = withAgents({ holders: function (kind, ref) {
    const out = k.agents.holders(kind, ref);
    return ref === a.client ? out.concat([corrupt]) : out;
  } });
  refusedWith(t, await unparsable.agentOf(null, a.client), 'STS-AGENT-1044',
    '11. an entry on the host that cannot be parsed, and A is not alone');

  const twice = withAgents({ agentForReference: function () {
    return { ok: false };
  } });
  refusedWith(t, await twice.svidAgent(w.aToken), 'STS-AGENT-1036',
    '11. a reference the index files under two agents');
  log.debug('Leaving wrapped().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  const ca = require('../spiffe/spiffe_ca');
  const otherRealm = 'apfz' + stamp();
  world.must(k.realms.create({ id: otherRealm, name: otherRealm,
    domain: otherRealm + '.example', description: 'Created by a test' }),
  'other realm');
  await ca.ready(otherRealm);
  log.debug('Leaving run().');
  try {
    return await world.inRealm(k, 'apf', async function (realm) {
      await ca.ready(realm.id);
      setRealm(k, 'global.publicBaseUrl', PUBLIC_BASE);
      setRealm(k, 'oauth2.issuer', ISSUER);
      const owner = world.person(k, 'apf-owner');
      const w = { k: k, ca: ca, owner: owner, otherRealm: otherRealm,
        token: PUBLIC_BASE + k.realms.currentPrefix() + '/oauth2/token',
        a: world.agent(k, owner), b: world.agent(k, owner) };
      w.sa = bindSpiffe(k, ca, w.a, 'a');
      w.aToken = await mint(w, w.sa.spiffeId);
      await ownHost(t, w);
      await stopped(t, w);
      await noProof(t, w);
      await platformPlaced(t, w);
      await hostsMoving(t, w);
      await unverifiable(t, w);
      await kinds(t, w);
      await wrapped(t, w);
    });
  } finally {
    k.realms.remove(otherRealm);
  }
}

module.exports = {
  name: 'agent_proof',
  describe: 'an agent is told apart on its host by a credential of its own: ' +
            'a JWT-SVID for the realm\'s configured audience names one ' +
            'active agent, which needs an active binding to the host\'s ' +
            'client, and with no proof only a host\'s single agent is ' +
            'taken (#3597)',
  run: run
};
