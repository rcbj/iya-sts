// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: oid4vc_agent_credential.js
//
// ===========================================================================
// THE AGENT AND DELEGATION CREDENTIALS (#3028, section 20), in process,
// against the issuer and the real register. `sts_agent_credential.js` drives
// the endpoints.
//
//   1. off by default: neither configuration is offered and none is issued;
//   2. WHO: the agent, its owner directly or through the owning group, an
//      administrator; not a stranger, an operator, a sponsor, another agent,
//      an ordinary application, nor a token unverified or revoked, nor one
//      an agent holds for somebody. The access-control policy decides, and
//      the agent policies whether the agent is good now: only the policy
//      changes in a row of each;
//   3. WHICH: an exact id, never a part of one;
//   4. WHAT: an SD-JWT VC signed by the realm, its own type, a status, an end
//      no later than the agent's, and no row that could sign anybody in;
//   5. the status follows the register: suspended, valid again, invalid.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const nodeCrypto = require('crypto');
const config = require('../common/config');
const stats = require('../common/admin_stats');
const roles = require('../common/roles');
const ldap = require('../ldap/ldap_server');
const applications = require('../common/applications');
const agents = require('../common/agents');
const hosts = require('../common/agent_hosts');
const holds = require('../common/agent_holds');
const world = require('./tools/agent_authz_world');
const accountState = require('../common/account_state');
const store = require('../xacml/xacml_store');
const templates = require('../xacml/xacml_templates');
const xacmlXml = require('../xacml/xacml_xml');
// Requiring it gives the access gate its PDP.
require('../xacml/xacml_access_pep');
const delegations = require('../common/agent_delegations');
const configs = require('../oid4vc/vc_configs');
const issuer = require('../oid4vc/vc_issuer');
const vcIssued = require('../oid4vc/vc_issued');
const vcStatus = require('../oid4vc/vc_status');
const VcAgent = require('../oid4vc/vc_agent');

const log = require('bunyan').createLogger({
  name: 'oid4vc_agent_credential',
  level: process.env.LOG_LEVEL || 'info'
});

const ISSUER = 'https://issuer.example';
const VALID = 0;
const INVALID = 1;
const SUSPENDED = 2;
const door = new VcAgent(VcAgent.defaultDeps());

const HOLDER = (function () {
  const jwk = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    .publicKey.export({ format: 'jwk' });
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
})();

function partOf(jwt, i) {
  log.debug("Entering partOf().");
  log.debug("Leaving partOf().");
  return JSON.parse(Buffer.from(jwt.split('.')[i], 'base64url')
    .toString('utf8'));
}

// One issuance for a token with these claims, as the endpoint makes it:
// `{ built }`, or `{ code }` for a refusal.
async function issue(configId, claims, body, token) {
  log.debug("Entering issue(). " + configId);
  const presented = Object.assign({ verified: true,
    claims: Object.assign({ iss: ISSUER }, claims) }, token || {});
  let out;
  try {
    out = { built: await issuer.buildCredentialFor(configId,
      { sub: 'urn:uuid:not-this', given_name: 'Nor this' }, HOLDER, ISSUER,
      '', 'holder', 'person', '', '', door.requestOf(presented, body)) };
  } catch (e) {
    log.debug("Caught in issue(): " + ((e && e.message) || e));
    out = { code: e.code || String(e.stack), denied:
      e.credentialRequestDenied === true, text: e.message };
  }
  log.debug("Leaving issue(). " + (out.code || 'issued'));
  return out;
}

function person(name) {
  log.debug("Entering person(). " + name);
  const made = ldap.createUser(name, { invent: false });
  log.debug("Leaving person().");
  return { name: name, dn: made.dn,
           sub: 'urn:uuid:' + ldap.resourceIdOfDn(made.dn) };
}

// The world the sections share.
function prepare(t) {
  log.debug("Entering prepare().");
  const stamp = process.pid + nodeCrypto.randomBytes(3).toString('hex');
  const w = {};
  ['owner', 'member', 'operator', 'sponsor', 'admin', 'other']
    .forEach(function (one) {
      w[one] = person('vca-' + one + '-' + stamp);
    });
  const writeGroup = String(config.value('admin.writeGroup'));
  if (!ldap.readGroupEntry(ldap.groupDnFor(writeGroup))) {
    ldap.createGroup(writeGroup, { members: [] });
  }
  ldap.addGroupMember(writeGroup, w.admin.name, { actor: 'test' });
  const team = 'vca-team-' + stamp;
  ldap.createGroup(team, { members: [] });
  ldap.addGroupMember(team, w.member.name, { actor: 'test' });
  const make = function (owner, expiresAt) {
    const made = agents.act('create', { owner: owner,
      sponsor: w.sponsor.name, operators: [w.operator.dn],
      displayName: 'Guide', purpose: 'tours', expiresAt: expiresAt },
    'the-admin');
    agents.act('activate', { id: made.agent.id }, 'the-admin');
    const client = 'vca-client-' + nodeCrypto.randomBytes(4).toString('hex');
    // The application registers its client id, which finds the host
    // (#3521).
    applications.createApplication({ identifier: client,
      protocols: ['oauth2'], fields: { oauthClientId: [client] } });
    const held = agents.act('issueCredential', { id: made.agent.id,
      kind: 'oauth-client', ref: client }, 'the-admin');
    const host = hosts.create({ administrator: true, name: 'the-admin' },
      { displayName: 'host', owners: [w.owner.dn], clientId: client });
    t.check(made.ok === true && held.ok === true && host.ok === true,
      'precondition: an agent, its client and its host',
      JSON.stringify([made, held, host]));
    return { id: made.agent.id, dn: made.agent.dn, client: client,
             urn: 'urn:uuid:' + made.agent.id,
             host: host.ok ? host.host.id : '' };
  };
  w.soon = new Date(Date.now() + 1800 * 1000).toISOString();
  w.agent = make(w.owner.dn);
  w.short = make(w.owner.dn, w.soon);
  w.shared = make(ldap.groupDnFor(team));
  w.app = 'vca-app-' + stamp;
  applications.createApplication({ identifier: w.app });
  const granted = delegations.grant({ delegator: w.other.dn,
    delegate: w.agent.dn, sponsor: w.sponsor.dn, operations: ['read'],
    scopes: ['a.read'],
    heldScopes: ['a.read'], audiences: ['https://a.example'],
    expiresAt: '2099-01-01T00:00:00.000Z' });
  t.check(granted.ok === true, 'precondition: a delegation to the agent',
    JSON.stringify(granted));
  w.delegation = granted.relationship.id;
  log.debug("Leaving prepare().");
  return w;
}

function as(client) {
  log.debug("Entering as().");
  log.debug("Leaving as().");
  return { sub: client, client_id: client };
}

async function who(t, w) {
  log.debug("Entering who().");
  const CASES = [
    ['the agent, naming nothing', as(w.agent.client), {}, ''],
    ['the agent, by its namespaced client subject',
      { sub: 'urn:sts:client:' + w.agent.client,
        client_id: w.agent.client }, {}, ''],
    ['its owner', { sub: w.owner.sub, client_id: w.app },
      { agent_id: w.agent.id }, ''],
    ['its owner, naming it by its urn', { sub: w.owner.sub,
      client_id: w.app }, { agent_id: w.agent.urn }, ''],
    ['a member of the group that owns another', { sub: w.member.sub,
      client_id: w.app }, { agent_id: w.shared.id }, ''],
    ['an administrator', { sub: w.admin.sub, client_id: w.app },
      { agent_id: w.agent.id }, ''],
    ['the agent for its owner, itself', { sub: w.owner.sub,
      client_id: w.agent.client, sts_agent: w.agent.urn },
    { agent_id: w.agent.id }, 'STS-AGENT-0675'],
    ['the agent, a party of its owner\'s token', { sub: w.owner.sub,
      client_id: w.app, act: { sub: w.agent.urn } },
    { agent_id: w.agent.id }, 'STS-AGENT-0675'],
    ['the agent for its owner, another of that owner\'s agents',
      { sub: w.owner.sub, client_id: w.agent.client,
        sts_agent: w.agent.urn }, { agent_id: w.short.id },
      'STS-AGENT-0675'],
    ['the agent\'s client for an administrator', { sub: w.admin.sub,
      client_id: w.agent.client }, { agent_id: w.short.id },
    'STS-AGENT-0675'],
    ['a token that names two agents', { sub: w.short.urn,
      client_id: w.agent.client, sts_agent: w.agent.urn },
    { agent_id: w.agent.id }, 'STS-AGENT-0675'],
    ['another agent', as(w.short.client), { agent_id: w.agent.id },
      'STS-AGENT-0675'],
    ['a stranger', { sub: w.other.sub, client_id: w.app },
      { agent_id: w.agent.id }, 'STS-AGENT-0675'],
    ['an operator', { sub: w.operator.sub, client_id: w.app },
      { agent_id: w.agent.id }, 'STS-AGENT-0675'],
    ['the sponsor', { sub: w.sponsor.sub, client_id: w.app },
      { agent_id: w.agent.id }, 'STS-AGENT-0675'],
    ['the owner of the other agent only', { sub: w.member.sub,
      client_id: w.app }, { agent_id: w.agent.id }, 'STS-AGENT-0675'],
    ['an ordinary application', as(w.app), { agent_id: w.agent.id },
      'STS-AGENT-0675'],
    ['a username for a subject', { sub: w.owner.name, client_id: w.app },
      { agent_id: w.agent.id }, 'STS-AGENT-0675'],
    ['the owner, naming no agent', { sub: w.owner.sub, client_id: w.app },
      {}, 'STS-AGENT-0676'],
    ['the owner, naming a part of the id', { sub: w.owner.sub,
      client_id: w.app }, { agent_id: w.agent.id.slice(0, 35) },
    'STS-AGENT-0676'],
    ['the owner, naming themselves in the request', { sub: w.other.sub,
      client_id: w.app }, { agent_id: w.agent.id, caller: w.owner.sub,
      administrator: true }, 'STS-AGENT-0675']
  ];
  for (const one of CASES) {
    const got = await issue('AgentCredential', one[1], one[2]);
    t.check((got.code || '') === one[3] && (!one[3] || (got.denied &&
      got.text.indexOf('STS-') < 0)), '2. ' + one[0] + ': ' +
      (one[3] || 'issued'), JSON.stringify([got.code, got.text]));
  }
  const claims = { sub: w.owner.sub, client_id: w.app, jti: 'vca-jti' +
    process.pid };
  const forged = await issue('AgentCredential', claims,
    { agent_id: w.agent.id }, { verified: false });
  stats.revoke(claims.jti);
  const gone = await issue('AgentCredential', claims,
    { agent_id: w.agent.id });
  t.check(forged.code === 'STS-AGENT-0675' && gone.code === forged.code,
    '2. a token unverified or revoked names nobody',
    JSON.stringify([forged.code, gone.code]));
  roles.write('ADMIN_WRITE', Object.assign({}, roles.read('ADMIN_WRITE'),
    { applications: [w.app] }));
  const provisioner = await issue('AgentCredential', as(w.app),
    { agent_id: w.agent.id });
  t.check(!provisioner.code, '2. an application holding ADMIN_WRITE: issued',
    provisioner.code);
  const rows = [
    ['its delegate', as(w.agent.client), ''],
    ['the delegate\'s owner', { sub: w.owner.sub, client_id: w.app }, ''],
    ['another agent', as(w.short.client), 'STS-AGENT-0675'],
    ['a stranger', { sub: w.member.sub, client_id: w.app },
      'STS-AGENT-0675']];
  for (const one of rows) {
    const got = await issue('DelegationCredential', one[1],
      { delegation_id: w.delegation });
    t.check((got.code || '') === one[2], '2. a delegation, to ' + one[0],
      got.code);
  }
  log.debug("Leaving who().");
}

// What is asked of somebody the facts above would let through.
async function gates(t, w) {
  log.debug("Entering gates().");
  const owner = { sub: w.member.sub, client_id: 'vca-none' };
  const wanted = { agent_id: w.shared.id };
  // THE PDP DECIDES: only the realm's access policy changes here.
  const policy = function (answers, options) {
    const built = templates.build('access-control', answers,
      { name: 'access-control' });
    return store.write('access-control',
      xacmlXml.writePolicy(built.policy), options).ok === true;
  };
  const byAdmin = { sub: w.admin.sub, client_id: 'vca-none' };
  let written;
  let said;
  try {
    written = [policy({ agentCredentialRelations: 'self' })];
    said = [await issue('AgentCredential', owner, wanted),
      await issue('AgentCredential', byAdmin, wanted),
      await issue('AgentCredential', as(w.agent.client), {})];
    written.push(policy({ agentCredentialRelations: 'owner, operator' }));
    said.push(await issue('AgentCredential', { sub: w.operator.sub,
      client_id: 'vca-none' }, wanted),
    await issue('AgentCredential', as(w.agent.client), {}));
    written.push(policy({}, { enabled: false }));
    said.push(await issue('AgentCredential', owner, wanted),
      await issue('AgentCredential', byAdmin, wanted));
  } finally {
    store.remove('access-control');
  }
  said.push(await issue('AgentCredential', owner, wanted));
  const codes = said.map(function (one) {
    return one.code || 'issued';
  });
  t.check(written.join() === 'true,true,true' && codes.slice(0, 3).join() ===
    'STS-AGENT-0675,issued,issued',
  '2. not to an owner the access policy leaves out', codes.join());
  t.check(codes.slice(3, 5).join() === 'issued,STS-AGENT-0675',
    '2. and to an operator, and not the agent, where the policy says so',
    codes.join());
  t.check(codes.slice(5).join() === 'STS-AGENT-0518,STS-AGENT-0518,issued',
    '2. to no owner and no administrator with no policy to say Permit',
    codes.join());
  accountState.setDisabled(w.member.name, true, { actor: 'test' });
  const disabled = await issue('AgentCredential', owner, wanted);
  accountState.setDisabled(w.member.name, false, { actor: 'test' });
  t.check(disabled.code === 'STS-AGENT-0675',
    '2. nor to an owner whose account is disabled', disabled.code);
  const token = as(w.shared.client);
  const before = await issue('AgentCredential', token, {});
  const held = agents.list({ agent: w.shared.id }).agent.credentials[0];
  const moved = agents.act('suspendCredential', { id: w.shared.id,
    credential: held.id }, 'the-admin');
  const after = await issue('AgentCredential', token, {});
  t.check(!before.code && moved.ok === true &&
    after.code === 'STS-AGENT-0675',
  '2. nor to an agent whose client\'s credential is suspended',
  JSON.stringify([before.code, moved.ok, after.code]));
  // THE AGENT POLICIES: the realm's own, and a fact of the register's.
  const k = world.registers();
  const both = async function () {
    return [await issue('AgentCredential', as(w.agent.client), {}),
      await issue('DelegationCredential', as(w.agent.client),
        { delegation_id: w.delegation })].map(function (one) {
      return one.code || 'issued';
    }).join();
  };
  const seen = [await both()];
  try {
    world.editPolicy(k, { lifecycles: 'restricted' });
    seen.push(await both());
  } finally {
    world.editPolicy(k);
  }
  seen.push(await both());
  // A hold on its owner's agents. The delegation is somebody else's.
  const hold = await holds.place({ userId: w.owner.dn, hostId: w.agent.host,
    hosts: [{ id: w.agent.host }] }, 'the-admin');
  seen.push(await both());
  const lifted = await holds.restore({ holdId: hold.hold.id,
    hosts: [{ id: w.agent.host }] }, 'the-admin');
  seen.push(await both());
  t.check(lifted.ok === true && JSON.stringify(seen) ===
    JSON.stringify(['issued,issued',
    'STS-AGENT-0433,STS-AGENT-0433', 'issued,issued',
    'STS-AGENT-0223,issued', 'issued,issued']),
  '2. nor where the agent policies refuse the agent: by the realm\'s ' +
    'policy, and by a hold on its owner\'s agents', JSON.stringify(seen));
  log.debug("Leaving gates().");
}

async function what(t, w) {
  log.debug("Entering what().");
  const got = await issue('AgentCredential', as(w.short.client), {});
  const built = got.built || {};
  const jwt = String(built.credential || '').split('~')[0];
  const header = jwt ? partOf(jwt, 0) : {};
  const claims = jwt ? partOf(jwt, 1) : {};
  const said = {};
  (built.disclosures || []).forEach(function (d) {
    said[d.name] = d.value;
  });
  t.check(header.typ === 'dc+sd-jwt' && header.alg && header.alg !== 'none' &&
    jwt.split('.')[2].length > 60 && claims.vct === VcAgent.AGENT_VCT &&
    claims.sub === w.short.urn && claims.cnf.jwk.x === HOLDER.x,
  '4. an SD-JWT VC of its own type, signed, about the agent and bound to ' +
    'the holder key', JSON.stringify([header, claims]));
  t.check(said.agent_name === 'Guide' && said.agent_owner === w.owner.sub &&
    said.agent_sponsor === w.sponsor.sub && !said.given_name &&
    JSON.stringify([said, claims]).indexOf('ou=') < 0,
  '4. it says the register\'s facts, no DN and nobody\'s personal claims',
  JSON.stringify(said));
  t.check(claims.exp * 1000 <= Date.parse(w.soon) &&
    claims.status.status_list.uri.indexOf(ISSUER) === 0,
  '4. it ends no later than the agent, and names a status list',
  JSON.stringify(claims));
  t.check(!vcIssued.lookup(built.credential),
    '4. it is not on the register of credentials that sign somebody in');
  const about = await issue('DelegationCredential', as(w.agent.client),
    { delegation_id: 'urn:uuid:' + w.delegation });
  const rel = about.built ? partOf(about.built.credential, 1) : {};
  t.check(rel.vct === VcAgent.DELEGATION_VCT && rel.sub === w.agent.urn &&
    rel.delegation_id === 'urn:uuid:' + w.delegation && !rel.scope,
  '4. a delegation\'s names the delegate and the delegation, and carries no ' +
    'scope', JSON.stringify(rel));
  log.debug("Leaving what().");
}

async function status(t, w) {
  log.debug("Entering status().");
  const one = await issue('AgentCredential', as(w.agent.client), {});
  const two = await issue('DelegationCredential', as(w.agent.client),
    { delegation_id: w.delegation });
  const both = function () {
    return [one, two].map(function (got) {
      return vcStatus.statusOf(got.built.statusKey);
    }).join();
  };
  const seen = [both()];
  delegations.suspend(w.delegation);
  seen.push(both());
  delegations.resume(w.delegation);
  agents.act('suspend', { id: w.agent.id }, 'the-admin');
  seen.push(both());
  const held = await issue('AgentCredential', { sub: w.owner.sub,
    client_id: w.app }, { agent_id: w.agent.id });
  agents.act('resume', { id: w.agent.id }, 'the-admin');
  seen.push(String(vcStatus.statusOf(one.built.statusKey)));
  agents.act('revoke', { id: w.agent.id }, 'the-admin');
  seen.push(both());
  t.check(JSON.stringify(seen) === JSON.stringify([
    [VALID, VALID].join(), [VALID, SUSPENDED].join(),
    [SUSPENDED, SUSPENDED].join(), String(VALID),
    [INVALID, INVALID].join()]),
  '5. the status follows the register', JSON.stringify(seen));
  t.check(held.code === 'STS-AGENT-0302',
    '5. none is issued about a suspended agent', held.code);
  log.debug("Leaving status().");
}

async function run(t) {
  log.debug("Entering run().");
  const w = prepare(t);
  const role = roles.read('ADMIN_WRITE');
  try {
    const off = await issue('AgentCredential', as(w.agent.client), {});
    t.check(off.code === 'STS-AGENT-0675' &&
      configs.vciConfigIds().indexOf('AgentCredential') < 0 &&
      configs.vciConfigIds().indexOf('DelegationCredential') < 0,
    '1. off by default: not offered and not issued', off.code);
    config.setOverride('oid4vci.agentCredentials', 'true');
    t.check(configs.vciConfigIds().indexOf('AgentCredential') >= 0,
      '1. on: offered');
    await who(t, w);
    await gates(t, w);
    await what(t, w);
    await status(t, w);
  } finally {
    config.clearOverride('oid4vci.agentCredentials');
    if (role) {
      roles.write('ADMIN_WRITE', role);
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'oid4vc_agent_credential',
  describe: 'the agent and delegation credentials (#3028): who is issued ' +
    'one, what it says, and a status that follows the register',
  run: require('./tools/operation_classes').during('read=read',
    run)
};
