// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_unattended.js
//
// ===========================================================================
// AN AGENT THAT RUNS WITH NOBODY PRESENT DOES IT ON ITS SPONSOR'S DELEGATION
// (#3028).
//
// "May run with nobody present" is a limit on a delegation, off unless the
// agent's sponsor says so. The token endpoint is asked over HTTP, and GNAP and
// WS-Trust through their real engines, over the real registers and policies.
//
// 1. An agent nobody let has a token of its own, as before.
// 2. One that was let is decided on that delegation: the token carries it,
//    and has what the delegation has and no more.
// 3. A delegation that is over, or whose term was withdrawn, refuses. The
//    agent does not fall back to a token of its own, and a token it had stops.
// 4. Several are named by the request, or refused.
// 5. Only the agent's sponsor grants it, and a child has it only where its
//    parent does and it is asked for.
// 6. An operation that needs a person's approval still needs it.
// 7. The realm's own policy can read that nobody is present.
// 8. A refusal on that delegation is told to its standing approvals, by its
//    code, whichever part of the token endpoint or of GNAP refused.
// ===========================================================================

const http = require('http');
const nodeCrypto = require('crypto');
const kit = require('./tools/agent_authz_world');
const { ownProcess } = require('./tools/own_process');

const HttpStatus = { OK: 200, BAD_REQUEST: 400 };

const log = require('bunyan').createLogger({
  name: 'agent_unattended', level: process.env.LOG_LEVEL || 'info' });

const API = kit.RESOURCE;
const OTHER = 'https://ledger.example/api';
const JWT = 'urn:ietf:params:oauth:token-type:jwt';

function post(port, realm, where, form) {
  log.debug('Entering post().');
  const body = new URLSearchParams(form).toString();
  log.debug('Leaving post().');
  return new Promise(function (resolve, reject) {
    const req = http.request({ host: '127.0.0.1', port: port,
      path: '/realm/' + realm.id + where, method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded',
                 'Content-Length': Buffer.byteLength(body) } },
    function (res) {
      let text = '';
      res.on('data', function (d) {
        text += d;
      });
      res.on('end', function () {
        const json = JSON.parse(text);
        resolve({ status: res.statusCode, text: text, json: json,
          claims: json.access_token ? JSON.parse(Buffer.from(
            json.access_token.split('.')[1], 'base64url')) : {} });
      });
    });
    req.on('error', reject);
    req.end(body);
  });
}

// One realm's world: `alone()` asks the token endpoint as the agent itself.
function worldOf(k, realm, port) {
  log.debug('Entering worldOf().');
  const audit = require('../common/audit');
  const owner = kit.person(k, 'owner-' +
    nodeCrypto.randomBytes(3).toString('hex'));
  const w = { k: k, realm: realm, owner: owner,
    alone: function (agent, extra) {
      return post(port, realm, '/oauth2/token', Object.assign({
        grant_type: 'client_credentials', client_id: agent.client,
        client_secret: 'x', scope: 'openid', resource: API }, extra || {}));
    },
    active: async function (got) {
      return (await post(port, realm, '/oauth2/introspect',
        { token: got.json.access_token })).json.active;
    },
    // A refusal, and the code it was recorded under. The answer has no code.
    refused: async function (t, what, code, asked, error) {
      const before = audit.list().filter((one) =>
        one.errorCode === code).length;
      const got = await asked();
      const after = audit.list().filter((one) =>
        one.errorCode === code).length;
      t.check(got.status === HttpStatus.BAD_REQUEST &&
        got.json.error === (error || 'invalid_grant') &&
        !got.json.access_token && got.text.indexOf('STS-') < 0 &&
        after > before, what, got.status + ' ' + got.text.slice(0, 300) +
        ' ' + JSON.stringify(audit.list().slice(-3).map((one) =>
        one.errorCode + ' ' + one.action)));
      return got;
    },
    let: function (agent, terms) {
      return kit.grant(k, owner.dn, agent.urn,
        Object.assign({ unattended: true }, terms || {}));
    } };
  log.debug('Leaving worldOf().');
  return w;
}

async function itself(t, w) {
  log.debug('Entering itself().');
  const agent = kit.agent(w.k, w.owner);
  const before = await w.alone(agent);
  t.check(before.status === HttpStatus.OK &&
    before.claims.sts_agent === agent.urn &&
    before.claims.relationshipId === undefined,
  '1. an agent nobody let has a token of its own', before.text);
  const plain = kit.grant(w.k, w.owner.dn, agent.urn);
  t.check(plain.unattended === false,
    '1. a delegation does not have the term unless it is asked for',
    JSON.stringify(plain));
  const after = await w.alone(agent);
  t.check(after.status === HttpStatus.OK &&
    after.claims.relationshipId === undefined,
    '1. and an ordinary delegation changes nothing', after.text);
  // An ID Token is about a person, and nobody is present (#3705).
  const bare = kit.agent(w.k, w.owner, { host: false });
  const trusted = kit.agent(w.k, w.owner);
  w.let(trusted);
  const host = 'host-' + nodeCrypto.randomBytes(4).toString('hex');
  kit.application(w.k, host);
  kit.must(w.k.hosts.create({ administrator: true, name: 'the-admin' },
    { displayName: 'a host', owners: [w.owner.dn], clientId: host }), host);
  for (const [who, client] of [['an agent on a host', agent.client],
    ['an agent on none', bare.client], ['an agent let', trusted.client],
    ['a host\'s own client', host]]) {
    const got = await w.alone({ client: client });
    t.check(got.status === HttpStatus.OK && !!got.json.access_token &&
      !('id_token' in got.json), '1. ' + who + ' asks for openid and is ' +
      'issued no ID Token', got.text);
  }
  // Who the token is about, as the delegation policy reads it when a gateway
  // exchanges it: product mode refuses a subject without the roles that the
  // applications require.
  const party = require('../common/delegation_policy').partyFacts;
  const own = party(agent.client);
  const asAgent = party(agent.urn, agent.client);
  t.check(asAgent.id === agent.urn && asAgent.registered === true &&
    asAgent.roles.indexOf('EVERYBODY') >= 0 &&
    JSON.stringify(asAgent.roles) === JSON.stringify(own.roles),
  '1. the delegation policy knows an agent by the roles of its client',
  JSON.stringify([asAgent, own]));
  const stranger = party('urn:uuid:' + nodeCrypto.randomUUID());
  t.check(stranger.registered === false && !stranger.roles.length,
    '1. and nobody by none', JSON.stringify(stranger));
  await w.refused(t, '1. one that does not have it cannot be named for it',
    'STS-AGENT-0790', () => w.alone(agent, { agent_delegation: plain.id }));
  log.debug('Leaving itself().');
}

// What a gateway's exchange of an agent's own token is decided on in product
// mode, and that nobody is let through by it who was stopped.
async function known(t, w) {
  log.debug('Entering known().');
  const policy = require('../common/delegation_policy');
  const config = require('../common/config');
  const { agents, applications } = w.k;
  const tag = nodeCrypto.randomBytes(3).toString('hex');
  const ROLE = 'needed-' + tag;
  const app = function (name, fields) {
    return kit.must(applications.createApplication({ identifier: name,
      protocols: ['oauth2'], fields: Object.assign({ oauthClientId: name },
        fields || {}) }), name);
  };
  const back = 'back-' + tag;
  const front = 'front-' + tag;
  app(back, { oauthAudience: ['https://' + back + '.example/'] });
  app(front, { appAllowedToDelegateTo: [back] });
  const ask = function (urn, client, from) {
    return policy.decide({ protocol: 'OAuth 2.0', targetKind: 'audience',
      requested: 'delegation', actor: from || front,
      source: [from || front], subject: urn, subjectClient: client,
      targets: ['https://' + back + '.example/'] });
  };
  const allowed = function (got, what) {
    t.check(got.allowed === true, what, JSON.stringify(got));
  };
  const refused = function (got, what) {
    t.check(got.allowed === false && got.enforced === true &&
      got.refusal === 'authority', what, JSON.stringify(got));
  };
  config.setOverride('global.mode', 'product');
  try {
    for (const act of ['suspend', 'quarantine', 'revoke', 'terminate',
                       'expire', 'compromised', 'suspendCredential',
                       'revokeCredential', 'client deleted']) {
      const agent = kit.agent(w.k, w.owner);
      allowed(ask(agent.urn, agent.client), '9. ' + act + ': before it, ' +
        'the exchange is allowed');
      if (act === 'compromised') {
        kit.must(agents.compromised(agent.id, { actor: 'a report' }), act);
      } else if (act === 'client deleted') {
        kit.must(applications.deleteApplication(agent.client), act);
      } else {
        kit.must(agents.act(act, { id: agent.id, reason: 'policy-violation',
          credential: /Credential$/.test(act)
            ? agents.views().filter((one) => one.id === agent.id)[0]
              .credentials[0].id : undefined }, 'the-admin'), act);
      }
      refused(ask(agent.urn, agent.client), '9. ' + act + ': and refused ' +
        'after it');
      refused(ask(agent.urn, ''), '9. ' + act + ': also where the token ' +
        'names no client');
    }
    // Two clients, of which one holds the role a gateway requires.
    const strict = 'strict-' + tag;
    app(strict, { appAllowedToDelegateTo: [back],
                  appRequiredRole: [ROLE] });
    const two = kit.agent(w.k, w.owner);
    const second = 'second-' + tag;
    app(second);
    allowed(ask(two.urn, ''), '9. one client: it is the only one, so a ' +
      'token that names none is known');
    allowed(ask(two.urn, front), '9. and so is one that somebody exchanged');
    kit.must(agents.act('issueCredential', { id: two.id,
      kind: 'oauth-client', ref: second }, 'the-admin'), second);
    const roles = require('../common/roles');
    const real = roles.rolesOf;
    const seen = [];
    const spy = new policy.DelegationPolicy(Object.assign(
      policy.DelegationPolicy.defaultDeps(), { roles: Object.assign(
        Object.create(roles), { rolesOf: function (who) {
          seen.push(who.name);
          return real(who).concat(who.name === second ? [ROLE] : []);
        } }) }));
    const rolesBy = function (client) {
      return spy.partyFacts(two.urn, client).roles.indexOf(ROLE) >= 0;
    };
    t.check(rolesBy(second) === true && rolesBy(two.client) === false &&
      seen.indexOf(two.client) >= 0,
    '9. two clients: the roles are those of the one the token was issued to',
    JSON.stringify(seen));
    refused(ask(two.urn, ''), '9. and with nothing to say which, nobody\'s');
    refused(ask(two.urn, front), '9. nor where it names somebody else\'s');
    refused(ask(two.urn, two.client, strict),
      '9. a gateway that requires a role the client has not may not');
    kit.must(agents.act('suspendCredential', { id: two.id, credential:
      agents.views().filter((one) => one.id === two.id)[0].credentials
        .filter((one) => one.ref === second)[0].id }, 'the-admin'), second);
    refused(ask(two.urn, second), '9. the one that was stopped is not ' +
      'replaced by the other');
    allowed(ask(two.urn, two.client), '9. which still works');
  } finally {
    config.clearOverride('global.mode');
  }
  log.debug('Leaving known().');
}

async function decided(t, w) {
  log.debug('Entering decided().');
  const agent = kit.agent(w.k, w.owner);
  const old = await w.alone(agent);
  const row = w.let(agent);
  t.check(row.unattended === true && w.k.delegations.read(row.id)
    .relationship.unattended === true, '2. the delegation says so',
  JSON.stringify(row));
  t.check(await w.active(old) === false, '2. the token of its own that the ' +
    'agent had before is not active any more');
  const got = await w.alone(agent, { scope: 'openid profile' });
  const c = got.claims;
  t.check(got.status === HttpStatus.OK && c.sub === agent.urn &&
    c.sts_agent === agent.urn && c.relationshipId === row.id &&
    !!c.sessionId && c.situation === 'agent-for-sponsor' &&
    !c.act && !/profile/.test(got.json.scope + c.scope) &&
    [].concat(c.aud).join() === API &&
    JSON.stringify([].concat(c.operation || c.operations)) === '["read"]' &&
    !got.json.refresh_token, '2. the token is the agent\'s, on the ' +
    'delegation, with what it lists', JSON.stringify(c) + got.text);
  t.check(await w.active(got) === true, '2. and it is active');
  const unnamed = await w.alone(agent, { resource: '' });
  t.check(unnamed.status === HttpStatus.OK &&
    [].concat(unnamed.claims.aud).join() === API,
  '2. naming no resource, it is for the one the delegation has',
  JSON.stringify(unnamed.claims));
  await w.refused(t, '2. it is refused for an API the delegation does not ' +
    'have', 'STS-AGENT-0106', () => w.alone(agent, { resource: OTHER }));
  // Nobody is present in that session, so a request with a person there has
  // one of its own.
  const attended = await kit.exchange({ owner: w.owner, agent: agent });
  t.check(attended.refused !== true && !!attended.sessionId &&
    attended.sessionId !== c.sessionId, '2. a person\'s exchange does not ' +
    'join the session', JSON.stringify(attended));
  log.debug('Leaving decided().');
}

async function over(t, w) {
  log.debug('Entering over().');
  const k = w.k;
  const ways = {
    'suspended': (id) => k.delegations.suspend(id),
    'revoked': (id) => k.delegations.revoke(id),
    'without the term any more': (id) =>
      k.delegations.narrow(id, { unattended: false }, 'the-admin')
  };
  for (const name of Object.keys(ways)) {
    const agent = kit.agent(k, w.owner);
    const row = w.let(agent);
    const got = await w.alone(agent);
    const done = ways[name](row.id);
    t.check(got.status === HttpStatus.OK && done.ok === true,
      '3. fixture: a delegation that is ' + name, JSON.stringify(done));
    t.check(await w.active(got) === false, '3. a token on a delegation ' +
      'that is ' + name + ' is not active');
    const again = await w.alone(agent);
    t.check(again.status === HttpStatus.BAD_REQUEST &&
      again.json.error === 'invalid_grant' &&
      again.text.indexOf('STS-') < 0, '3. and the next run is refused, ' +
      'with no token of the agent\'s own', again.text);
    if (name !== 'suspended') {
      k.delegations.revoke(row.id);
      const plain = kit.grant(k, w.owner.dn, agent.urn);
      const still = await w.alone(agent);
      t.check(plain.unattended === false &&
        still.status === HttpStatus.BAD_REQUEST,
        '3. nor after the pair is granted again without the term',
        still.text);
      k.delegations.revoke(plain.id);
      w.let(agent);
      const back = await w.alone(agent);
      t.check(back.status === HttpStatus.OK,
        '3. granted again with it, it runs',
        back.text);
    } else {
      k.delegations.resume(row.id);
      t.check((await w.alone(agent)).status === HttpStatus.OK,
        '3. resumed, it runs');
    }
  }
  const brief = kit.agent(k, w.owner);
  w.let(brief, { expiresAt: new Date(Date.now() + 3000).toISOString() });
  const early = await w.alone(brief);
  await new Promise((resolve) => setTimeout(resolve, 3100));
  const late = await w.alone(brief);
  t.check(early.status === HttpStatus.OK &&
    late.status === HttpStatus.BAD_REQUEST,
    '3. an expired one refuses', early.text + late.text);
  log.debug('Leaving over().');
}

async function several(t, w) {
  log.debug('Entering several().');
  const k = w.k;
  const agent = kit.agent(k, w.owner);
  const first = w.let(agent);
  const second = kit.person(k, 'next-' +
    nodeCrypto.randomBytes(3).toString('hex'));
  const wrote = k.agents.act('update', { id: agent.id,
    sponsor: second.name }, 'the-admin');
  t.check(wrote.ok === true, '4. fixture: another sponsor',
    JSON.stringify(wrote));
  await w.refused(t, '4. what the former sponsor let stops with them',
    'STS-AGENT-0793', () => w.alone(agent));
  const next = kit.grant(k, second.dn, agent.urn, { unattended: true });
  await w.refused(t, '4. with two, the request has to name one',
    'STS-AGENT-0792', () => w.alone(agent));
  const named = await w.alone(agent, { agent_delegation: next.id });
  t.check(named.status === HttpStatus.OK &&
    named.claims.relationshipId === next.id,
    '4. the one it names is the one it is on', named.text);
  const again = await w.alone(agent,
    { agent_session: named.claims.sessionId });
  t.check(again.status === HttpStatus.OK &&
    again.claims.sessionId === named.claims.sessionId,
  '4. and its session names it too', again.text);
  const rival = kit.agent(k, w.owner);
  const theirs = w.let(rival);
  const stolen = await w.alone(agent, { agent_delegation: theirs.id });
  t.check(stolen.status === HttpStatus.BAD_REQUEST,
    '4. another agent\'s cannot be named',
    stolen.text);
  k.delegations.revoke(first.id);
  t.check((await w.alone(agent)).claims.relationshipId === next.id,
    '4. with one left there is nothing to name');
  log.debug('Leaving several().');
}

async function granting(t, w) {
  log.debug('Entering granting().');
  const k = w.k;
  const code = (got) => k.errorCodes.codeOf(got);
  const terms = { scopes: ['openid'], audiences: [API], resources: [API],
    operations: ['read'], approval: 'none', expiresAt: kit.FUTURE };
  const agent = kit.agent(k, w.owner);
  const other = kit.person(k, 'other-' +
    nodeCrypto.randomBytes(3).toString('hex'));
  const by = (from, to, more) => k.delegations.grant(Object.assign({
    delegator: from, delegate: to, sponsor: w.owner.dn }, terms, more));
  const theirs = by(other.dn, agent.urn, { sponsor: other.dn,
                                           unattended: true });
  t.check(theirs.ok !== true && code(theirs) === 'STS-AGENT-0793',
    '5. a person who is not its sponsor cannot grant it',
    JSON.stringify(theirs) + code(theirs));
  const odd = by(w.owner.dn, agent.urn, { unattended: 'true' });
  t.check(odd.ok !== true, '5. a word is not a yes', JSON.stringify(odd));
  const child = kit.agent(k, w.owner);
  const third = kit.agent(k, w.owner);
  const parent = by(w.owner.dn, agent.urn, { depth: 2,
    delegates: [child.urn, third.urn] });
  const wider = by(agent.urn, child.urn, { parent: parent.relationship.id,
    unattended: true });
  t.check(parent.ok === true && wider.ok !== true &&
    code(wider) === 'STS-AGENT-0073', '5. a child is not given what its ' +
    'parent lacks', JSON.stringify(wider) + code(wider));
  k.delegations.revoke(parent.relationship.id);
  const able = by(w.owner.dn, agent.urn, { depth: 2, unattended: true,
    delegates: [child.urn, third.urn] });
  const quiet = by(agent.urn, child.urn, { parent: able.relationship.id });
  const said = by(agent.urn, third.urn, { parent: able.relationship.id,
    unattended: true });
  t.check(quiet.ok === true && quiet.relationship.unattended === false &&
    said.ok === true && said.relationship.unattended === true,
  '5. where the parent has it, a child has it when it is asked for',
  JSON.stringify([quiet, said]));
  const alone = await w.alone(third);
  t.check(alone.status === HttpStatus.OK && !alone.claims.relationshipId,
    '5. what another agent passed on takes no token from it', alone.text);
  const onIt = await w.alone(third, { agent_delegation: said.relationship.id });
  t.check(onIt.status === HttpStatus.OK &&
    onIt.claims.relationshipId === said.relationship.id,
  '5. and it runs on that one when it names it', onIt.text);
  const more = k.delegations.narrow(quiet.relationship.id,
    { unattended: true }, 'the-admin');
  t.check(more.ok !== true, '5. a review does not add it',
    JSON.stringify(more));
  log.debug('Leaving granting().');
}

async function approved(t, w) {
  log.debug('Entering approved().');
  const agent = kit.agent(w.k, w.owner);
  w.let(agent, { operations: ['read', 'pay'] });
  const type = 'agent_transaction';
  const pay = JSON.stringify([{ type: type, actions: ['pay'],
    identifier: API, transaction_id: 'run-' + nodeCrypto.randomUUID() }]);
  const asked = () => w.alone(agent, { authorization_details: pay });
  const first = await asked();
  t.check(first.status === HttpStatus.BAD_REQUEST && !first.json.access_token &&
    first.json.error === 'authorization_pending', '6. a payment waits for ' +
    'a person, with nobody present', first.text);
  const plain = 'client-' + nodeCrypto.randomBytes(4).toString('hex');
  kit.application(w.k, plain);
  const others = [await w.alone({ client: plain },
    { authorization_details: pay }), await w.alone(kit.agent(w.k, w.owner),
    { authorization_details: pay })];
  t.check(others.every((one) => one.status === HttpStatus.BAD_REQUEST &&
    one.json.error === 'invalid_authorization_details'), '6. an ordinary ' +
    'client, and an agent nobody let, cannot carry one',
  others.map((one) => one.text).join());
  const read = await w.alone(agent);
  t.check(read.status === HttpStatus.OK &&
    JSON.stringify(read.claims).indexOf('"pay"') < 0, '6. and a token ' +
    'without one does not carry it', read.text + JSON.stringify(read.claims));
  log.debug('Leaving approved().');
}

async function policy(t, w) {
  log.debug('Entering policy().');
  const k = w.k;
  const agent = kit.agent(k, w.owner);
  w.let(agent);
  const AgentToolPolicy = k.policy.AgentToolPolicy;
  const seen = [];
  const real = AgentToolPolicy.prototype.buildRequest;
  AgentToolPolicy.prototype.buildRequest = function (facts) {
    const out = real.call(this, facts);
    seen.push(JSON.stringify(out));
    return out;
  };
  try {
    await w.alone(agent);
    const alone = seen.splice(0);
    await kit.exchange({ owner: w.owner, agent: agent });
    const attended = seen.splice(0);
    const said = (list, value) => list.length > 0 && list.every((one) =>
      new RegExp('nobody-present"[^}]*' + value).test(one));
    t.check(said(alone, 'true') && said(attended, 'false'),
      '7. the realm\'s policy is told whether anybody is present',
      String(alone[0]).slice(0, 1500));
  } finally {
    AgentToolPolicy.prototype.buildRequest = real;
  }
  log.debug('Leaving policy().');
}

async function told(t, w) {
  log.debug('Entering told().');
  const standing = require('../common/agent_standing');
  const said = [];
  standing.noteError = function (id, code) {
    said.push(id + ' ' + code);
    return Promise.resolve(0);
  };
  try {
    const agent = kit.agent(w.k, w.owner);
    const row = w.let(agent);
    await w.alone(agent);
    t.equal(said.length, 0, '8. a run that is issued tells nothing');
    await w.alone(agent, { resource: OTHER });
    t.equal(said.join(), row.id + ' STS-AGENT-0106',
      '8. one outside the delegation is told, by its code');
    said.length = 0;
    await w.alone(agent, { authorization_details: JSON.stringify([
      { type: 'agent_transaction', actions: ['read'], identifier: API,
        transaction_id: 'run-' + nodeCrypto.randomUUID() }]) });
    t.equal(said.length, 1, '8. and one refused after that was decided');
    t.check(said.every((one) => one.indexOf(row.id + ' STS-') === 0),
      '8. on the same delegation', said.join());
    const gnap = require('../gnap/gnap_grants');
    const got = new gnap.GnapGrants(gnap.GnapGrants.defaultDeps())
      .agentItself({ client: { identifier: agent.client,
        instanceId: agent.client }, grantEndpoint: 'https://sts.example/gnap',
      request: {}, decision: { tokens: [{ access: [{ type: 'api',
        actions: ['openid'], locations: [OTHER] }] }] } },
      w.k.applications.get(agent.client), { ok: true, agentId: agent.urn });
    t.check(!!got.refused && got.relationshipId === row.id,
      '8. GNAP\'s refusal says on which delegation', JSON.stringify(got));
  } finally {
    // It is the class's own method.
    delete standing.noteError;
  }
  log.debug('Leaving told().');
}

async function doors(t, w) {
  log.debug('Entering doors().');
  const k = w.k;
  const gnap = require('../gnap/gnap_grants');
  const wst = require('../ws-trust/wstrust');
  const app = (agent) => k.applications.get(agent.client);
  const ask = {
    'GNAP': function (agent, more) {
      const grant = { client: { identifier: agent.client,
        instanceId: agent.client }, grantEndpoint: 'https://sts.example/gnap',
        request: Object.assign({}, more), decision: { tokens: [{ access: [{
          type: 'api', actions: ['openid'], locations: [API] }] }] } };
      const got = new gnap.GnapGrants(gnap.GnapGrants.defaultDeps())
        .agentItself(grant, app(agent), { ok: true, agentId: agent.urn });
      return { code: got.refused ? got.refused.errorCode : '',
               asks: !!got.approval,
               claims: grant.agentClaims || {} };
    },
    'WS-Trust': function (agent) {
      const got = new wst.WsTrust(wst.WsTrust.defaultDeps())
        .agentItself([agent.client], API, JWT, null);
      return { code: got.errorCode, claims: got.own
        ? { relationshipId: got.own.relationshipId,
            sessionId: got.own.sessionId, situation: got.own.situation,
            sts_agent: got.own.stsAgent } : {} };
    }
  };
  for (const name of Object.keys(ask)) {
    const agent = kit.agent(k, w.owner);
    const own = ask[name](agent);
    t.check(own.code === '' && own.claims.sts_agent === agent.urn &&
      !own.claims.relationshipId, name + ': an agent nobody let has a ' +
      'token of its own', JSON.stringify(own));
    const row = w.let(agent);
    const got = ask[name](agent);
    t.check(got.code === '' && got.claims.relationshipId === row.id &&
      got.claims.situation === 'agent-for-sponsor' && !!got.claims.sessionId,
    name + ': one that was let is on the delegation', JSON.stringify(got));
    k.delegations.revoke(row.id);
    const gone = ask[name](agent);
    t.check(!!gone.code, name + ': and refused once it is revoked',
      JSON.stringify(gone));
    const paid = kit.agent(k, w.owner);
    w.let(paid, { approval: 'ciba' });
    const waits = ask[name](paid);
    t.check(!!waits.code || waits.asks === true, name + ': one that needs ' +
      'an approval is not issued without', JSON.stringify(waits));
  }
  log.debug('Leaving doors().');
}

async function inside(t) {
  log.debug('Entering inside().');
  require('../common/protocol_stack');
  const k = kit.registers();
  const server = http.createServer(require('../common/app'));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    await kit.inRealm(k, 'unattended', async function (realm) {
      const w = worldOf(k, realm, server.address().port);
      for (const at of [API, OTHER]) {
        kit.must(k.applications.createApplication({
          identifier: 'api-' + nodeCrypto.randomBytes(4).toString('hex'),
          protocols: ['oauth2'], fields: { oauthAudience: [at] } }), at);
      }
      for (const part of [itself, known, decided, over, several, granting,
                          approved, policy, told, doors]) {
        try {
          await part(t, w);
        } catch (e) {
          log.debug('Caught in inside(): ' + ((e && e.message) || e));
          t.check(false, part.name + ' ran to its end', e && e.stack);
        }
      }
    });
  } finally {
    server.close();
  }
  log.debug('Leaving inside().');
}

function run(t) {
  log.debug('Entering run().');
  ownProcess(t, __filename, 61);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_unattended',
  describe: 'An agent runs with nobody present only on its sponsor\'s ' +
    'delegation (#3028)',
  run: run,
  inside: inside
};
