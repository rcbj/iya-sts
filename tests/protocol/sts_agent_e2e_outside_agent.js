// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_outside_agent.js
//
// ===========================================================================
// USE CASE 8 OF THE AGENT WHITE PAPER (14.8), END TO END (#3028): an agent of
// another organization reads a person's records in this one, over every
// gateway of the run (`agent_e2e_kit.js`).
//
// The person signs in at an issuer that is not this service. The agent has
// that issuer make an assertion about them, addressed to this realm (an
// Identity Assertion Authorization Grant), and redeems it here for a token
// bound to a key the agent holds. Its requests leave by its own
// organization's gateway and arrive at this one's.
//
// THAT THE ISSUER IS TRUSTED SAYS WHO SOMEBODY IS, AND NOTHING MORE: before
// the person delegates, the same good assertion is refused. After it, each
// thing that is wrong with one is refused beside the one that is right.
//
// `issued()` runs before a gateway that takes no token of the realm's too.
// There it ends at that gap: the outside agent is let in by nothing it has.
//
// A service, a scope and a person are this file's words. Nothing in the
// service, the companion or the kit knows them.
//
// `local: true`. Each gateway's realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const e2e = require('./agent_e2e_kit.js');
const kit = require('./agent_job_kit.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_e2e_outside_agent',
  level: process.env.LOG_LEVEL || 'info' });

const TASK = 'Which purchase orders are open?';
const APPROVE = 'Approve the order.';
const FOUND = 'Forty chairs, not delivered.';
const NOBODY = 'No person acts at this step.';
const PLATFORMS = '/admin/agent-platforms';
const LOGIN = 'login';
const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

const WORLD = {
  // The supplier's issuer binds its assertions to no key, which product mode
  // refuses unless the realm says otherwise (#3513). This one does: most
  // gateways here are shown a token that is bound to none.
  overrides: { 'oauth2.identityAssertionBinding': 'optional' },
  people: ['alice', 'security'],
  agents: ['procurement', 'courier'],
  issuers: [{ name: LOGIN, people: ['alice'] }],
  classes: ['orders.read=read', 'orders.approve=reversible'],
  services: [{ name: 'orders', tools: [
    { name: 'orders-read', description: 'Reads purchase orders.',
      scope: 'orders.read', operation: 'orders.read', collection: 'orders' },
    { name: 'orders-approve', description: 'Approves an order.',
      scope: 'orders.approve', operation: 'orders.approve', effect: 'append',
      collection: 'approved' }],
  records: { orders: [{ id: 'po-1', text: FOUND }], approved: [] } }],
  rules: [{ when: TASK, calls: [{ tool: 'orders-read', arguments: {} }],
            say: 'Open: {results}' },
  { when: APPROVE, calls: [{ tool: 'orders-approve',
    arguments: { id: 'po-1' } }], say: '{results}' }]
};

function told(said) {
  log.debug('Entering told().');
  log.debug('Leaving told().');
  return JSON.stringify(said).slice(0, 2000);
}

function answered(said) {
  log.debug('Entering answered().');
  log.debug('Leaving answered().');
  return String(said.answer).indexOf(FOUND) >= 0;
}

// One task of the supplier's agent, for Alice as `who` says she is there.
function task(who, more) {
  log.debug('Entering task().');
  const m = more || {};
  log.debug('Leaving task().');
  return Object.assign({ message: TASK, services: ['orders'],
    scopes: ['orders.read'], outbound: 'supplier', ownModel: true,
    holds: true }, m, { identity: Object.assign({ issuer: LOGIN,
    token: who.token }, m.identity) });
}

function ask(s, who, more, agent) {
  log.debug('Entering ask().');
  log.debug('Leaving ask().');
  return s.ask(agent || 'procurement', task(who, more));
}

// The step where the realm answered the assertion.
function redeemed(said) {
  log.debug('Entering redeemed().');
  log.debug('Leaving redeemed().');
  return said.steps.filter(function (one) {
    return one.step === 'token';
  })[0] || {};
}

// A task that has to be refused at the realm, under one code.
async function notIssued(s, name, code, who, more, agent) {
  log.debug('Entering notIssued(). ' + code);
  const before = await kit.coded(s.base, code);
  const said = await ask(s, who, more, agent);
  const arrived = await s.reached('service:orders');
  // The row is written after the answer.
  let after = await kit.coded(s.base, code);
  for (let i = 0; i < 20 && after <= before; i += 1) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 250);
    });
    after = await kit.coded(s.base, code);
  }
  s.check(name, function () {
    assert.ok(said.steps[0].step === 'assertion' && said.steps[0].ok,
              told(said));
    assert.ok(redeemed(said).error && !redeemed(said).claims, told(said));
    assert.ok(!answered(said) && !arrived.length, told([said, arrived]));
    assert.ok(after > before, 'no audit row carries ' + code + ': ' +
              told(said));
  });
  log.debug('Leaving notIssued().');
  return said;
}

async function registered(s) {
  log.debug('Entering registered().');
  let page = '';
  for (const name of ['courier', 'procurement']) {
    page = await s.register(name, { purpose: 'Follows up orders for a ' +
      'supplier', owner: 'alice', sponsor: 'alice' });
  }
  await s.step({ number: '0', say: 'An administrator registered the ' +
    'supplier\'s agents, so that the realm knows them.',
  facts: { agents: ['procurement'], outcome: 'done' },
  page: { who: 'admin', text: page, shows: [s.agents.procurement.client,
    s.agents.procurement.displayName] },
  token: { none: 'Nothing was issued yet.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'agent.update', q: s.agents.procurement.id } });

  await kit.admin(s.base, '/rbac/grant', {
    username: s.people.security.username, role: 'security' });
  await kit.admin(s.base, '/federation/create', { id: LOGIN,
    role: 'service-provider', protocol: 'oidc',
    peer: s.issuers[LOGIN].issuer });
  const security = s.people.security;
  const name = 'Supplier sign-in ' + s.stamp;
  await security.open(PLATFORMS);
  page = await security.press('trusting the issuer', {
    hidden: { action: 'register' }, values: { name: name,
      profile: 'id-jag', issuer: s.issuers[LOGIN].issuer,
      jwks: JSON.stringify(s.issuers[LOGIN].jwks), federation: LOGIN,
      audiences: [s.audience],
      scopes: s.permissions(s.audience, ['orders.read', 'orders.approve'])
        .join(' ') } });
  const problem = (await security.told()).error;
  assert.strictEqual(problem, '', 'the issuer was refused: ' + problem);
  await security.open(PLATFORMS);
  const list = await kit.call('GET', s.base + '/admin-api/agent-platforms');
  const platform = (list.json.platforms || [])[0] || {};
  await s.step({ number: 'A', say: 'A security administrator let the ' +
    'issuer where Alice signs in vouch for people here, for one gateway ' +
    'and the scopes of purchase orders.',
  facts: { outcome: 'done' },
  page: { who: 'security', shows: [name, s.issuers[LOGIN].issuer,
    'orders.read'] },
  token: { none: 'Trusting an issuer issues nothing.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'agent.platform', q: platform.id } });
  log.debug('Leaving registered().');
  return platform;
}

async function scenario(s) {
  log.debug('Entering scenario().');
  const platform = await registered(s);
  const who = await s.signInAt('alice', LOGIN, 'procurement');
  const courier = await s.signInAt('alice', LOGIN, 'courier');
  // Who she is in this realm, for the facts below.
  await s.signIn('alice');

  await notIssued(s, 'a person the realm knows nobody by is nobody',
                  'STS-AGENT-0622', who);
  await kit.admin(s.base, '/users/federation-link', {
    user: s.people.alice.username, relationship: LOGIN,
    subject: who.subject });
  const early = await notIssued(s, 'trusting the issuer lets the agent do ' +
    'nothing: Alice delegated to nobody', 'STS-AGENT-0398', who);
  await s.step({ number: 'B', say: 'The supplier\'s agent came with a good ' +
    'assertion that it is there for Alice. She had not let it do anything, ' +
    'so Iya-STS issued no token.',
  facts: { tool: 'orders-read', outcome: 'refused' },
  page: { who: 'alice', open: '/portal/agent-delegations',
          hides: [s.agents.procurement.urn] },
  token: { none: 'None was issued: ' + redeemed(early).error + '.' },
  received: { at: 'service:orders' }, audit: { none: 'The refusal is ' +
    'STS-AGENT-0398, checked above.' } });

  const direct = !s.gateway.can.exchanges;
  const grant = await s.grant('alice', 'procurement', {
    scopes: ['orders.read'], services: ['orders'], operations: ['orders.read'],
    days: 1 });
  // Behind a gateway with a key of its own that grant is to the gateway, and
  // the agent needs one of its own to be issued anything.
  const own = !direct ? grant.id : await s.people.alice.grant({
    agent: s.agents.procurement.urn,
    scopes: s.permissions(s.audience, ['orders.read']),
    audiences: s.audience, operations: 'orders.read', expiresInDays: 1 });
  await s.step({ number: 'C', say: 'Alice let the supplier\'s agent read ' +
    'purchase orders for one day.',
  facts: { person: 'alice', agents: ['procurement'],
           scopes: ['orders.read'], delegation: own, outcome: 'done' },
  page: { who: 'alice', delegation: own, shows: ['Active'],
          hides: ['orders.approve'] },
  token: { none: 'A grant issues nothing.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'delegation.grant', q: own } });
  await s.connect('alice', 'procurement');

  s.world.keyed = { agent: 'procurement', asked: task(who) };
  const said = await issued(s, who, own);
  if (!await s.can('takesToken')) {
    const arrived = await s.reached('service:orders');
    s.check('the outside agent\'s token opens nothing here', function () {
      assert.ok(!answered(said) && !arrived.length, told([said, arrived]));
    });
    await s.can('checksKey');
    log.debug('Leaving scenario(). No way in.');
    return;
  }
  await steps(s, grant, said);
  await notTheirs(s, who);
  await s.can('checksKey');
  await refusals(s, who, courier, platform);
  await ends(s, who, grant);
  log.debug('Leaving scenario().');
}

// Steps 1 and 2, which are the realm's and the same before every gateway.
async function issued(s, who, delegation) {
  log.debug('Entering issued().');
  const said = await ask(s, who);
  const assertion = said.steps[0].claims || {};
  s.check('the assertion says who she is there, for this realm and this ' +
    'agent', function () {
    assert.strictEqual(assertion.iss, s.issuers[LOGIN].issuer);
    assert.strictEqual(assertion.aud, s.metadata.issuer);
    assert.strictEqual(assertion.sub, who.subject);
    assert.strictEqual(assertion.client_id, s.agents.procurement.client);
  });
  await s.step({ number: 1, say: 'Alice signed in at her identity provider, ' +
    'which is not Iya-STS. The supplier\'s agent exchanged that sign-in ' +
    'there for an assertion addressed to her company\'s Iya-STS.',
  facts: { outcome: 'done' },
  page: { who: 'alice', text: who.shown.text, picture: who.shown.picture,
          shows: [s.issuers[LOGIN].issuer, s.agents.procurement.client] },
  token: { none: 'The assertion is the other issuer\'s, for ' +
    assertion.aud + '.' },
  received: { none: 'Nothing was called yet.' },
  audit: { none: 'It happened somewhere else.' } });
  const claims = redeemed(said).claims;
  s.check('the token is bound to the agent\'s key, says who she is at the ' +
    'other issuer, and ends with the assertion', function () {
    assert.ok(claims, told(said));
    assert.ok(claims.cnf && claims.cnf.jkt, told(claims));
    assert.deepStrictEqual(claims.sts_origin, {
      iss: s.issuers[LOGIN].issuer, sub: who.subject });
    assert.ok(claims.exp <= assertion.exp + 1, told([claims, assertion]));
  });
  await s.step({ number: 2, say: 'The agent redeemed the assertion at ' +
    'Iya-STS for a token of its own, for Alice as this company knows her, ' +
    'to the gateway.',
  facts: { person: 'alice', agents: ['procurement'], audience: 'gateway',
           scopes: ['orders.read'], delegation: delegation,
           outcome: 'done', signedIn: false },
  token: claims, received: { none: 'The token is for the gateway.' },
  audit: { action: 'agent.session.opened', session: claims.sessionId } });
  log.debug('Leaving issued().');
  return said;
}

async function steps(s, grant, said) {
  log.debug('Entering steps().');
  const arrived = await s.ran('orders-read');
  s.check('the supplier\'s agent has its answer', function () {
    assert.ok(answered(said), told(said));
    assert.ok(arrived, told(said));
  });
  const out = await s.reached('outbound:supplier-orders');
  await s.step({ number: 3, say: 'The supplier\'s agent sent its request ' +
    'through the supplier\'s own gateway.',
  facts: { outcome: 'done' }, page: { none: NOBODY },
  token: { none: 'That gateway reads no token. It is step 2\'s.' },
  received: { at: 'outbound:supplier-orders', times: out.length },
  audit: { none: 'It happened somewhere else.' } });
  // Alice signed in nowhere here: the agent's first token came from another
  // organization's assertion, so no client of this one is beneath it.
  const facts = { person: 'alice', scopes: ['orders.read'],
                  tool: 'orders-read', outcome: 'done', signedIn: false };
  await s.step({ number: 4, say: 'The company\'s gateway took the token of ' +
    'Iya-STS, and Iya-STS was asked whether the agent may.',
  facts: facts, token: { none: 'The token is step 2\'s.' },
  received: { at: 'service:orders' },
  audit: Object.assign({ action: 'authzen.decision' },
    s.decided('procurement', said, arrived)) });
  await s.step({ number: 5, say: 'The gateway read Alice\'s purchase orders ' +
    'for her, with a token for that service alone. It names the gateway, ' +
    'and the supplier\'s agent behind it.',
  facts: Object.assign({ agents: s.acting('procurement'),
    audience: 'orders', delegation: grant.onward }, facts),
  page: { none: NOBODY }, token: 'received',
  received: { at: 'service:orders', arguments: {} },
  audit: { action: 'agent.session.opened',
           session: arrived.claims.sessionId } });
  s.check('and the service can still tell that she came from elsewhere',
    function () {
      assert.deepStrictEqual(arrived.claims.sts_origin,
                             redeemed(said).claims.sts_origin);
    });
  log.debug('Leaving steps().');
}

// Step 4's other half: what the supplier's side signed opens nothing here.
async function notTheirs(s, who) {
  log.debug('Entering notTheirs().');
  const got = await s.at('/issuers/' + LOGIN + '/token', {
    grant_type: EXCHANGE, requested_token_type: ID_JAG,
    subject_token: who.token, client_id: s.agents.procurement.client,
    audience: s.metadata.issuer, resource: s.audience,
    scope: s.permissions(s.audience, ['orders.read'])[0] });
  assert.ok(got.json.access_token, got.text.slice(0, 300));
  const at = s.gateway.place(s, s.services.orders);
  const tokens = { 'her identity token there': who.token,
                   'the assertion itself': got.json.access_token };
  for (const name of Object.keys(tokens)) {
    const headers = Object.assign({}, at.headers);
    [].concat(s.gateway.header || 'Authorization').forEach(function (one) {
      headers[one] = 'Bearer ' + tokens[name];
    });
    const before = (await s.reached('service:orders')).length;
    const r = await s.at('/agents/procurement/call', { url: at.url,
      access: { headers: headers }, body: { jsonrpc: '2.0', id: 1,
        method: 'tools/call', params: { name: s.gateway.toolName(
          s.services.orders, 'orders-read'), arguments: {} } } });
    const rows = (await s.reached('service:orders')).slice(before);
    s.check('the company\'s gateway refuses ' + name, function () {
      assert.ok(r.json.status === HttpStatus.UNAUTHORIZED ||
        r.json.status === HttpStatus.FORBIDDEN, r.text.slice(0, 500));
      assert.ok(!rows.length, told(rows));
    });
  }
  log.debug('Leaving notTheirs().');
}

async function refusals(s, who, courier, platform) {
  log.debug('Entering refusals().');
  if (s.gateway.can.checksKey) {
    for (const row of [['none', 'without the proof of its key'],
      ['other', 'with the proof of another key'],
      ['same', 'with one proof used twice']]) {
      const said = await ask(s, who, { proof: row[0] });
      const ran = await s.ran('orders-read');
      s.check('a token ' + row[1] + ' is refused', function () {
        assert.ok(redeemed(said).claims, told(said));
        assert.ok(!answered(said) && !ran, told([said, ran]));
      });
    }
  }
  await notIssued(s, 'another agent cannot redeem an assertion made for ' +
    'this one', 'STS-AGENT-0621', who, { identity: {
    client: s.agents.procurement.client } }, 'courier');
  await notIssued(s, 'nor its own, where Alice let it do nothing',
                  'STS-AGENT-0398', courier, {}, 'courier');
  await notIssued(s, 'a scope the issuer may vouch for and Alice did not ' +
    'give is refused', 'STS-AGENT-0106', who, {
    message: APPROVE, scopes: ['orders.approve'] });
  const past = Math.floor(Date.now() / 1000) - 3600;
  const old = await ask(s, who, { identity: { claims: { iat: past,
    exp: past + 60 } } });
  const elsewhere = await ask(s, who, { identity: { claims: {
    aud: 'https://somewhere-else.example.com' } } });
  s.check('an assertion that has expired, and one for another ' +
    'authorization server, are refused', function () {
    [old, elsewhere].forEach(function (said) {
      assert.ok(said.steps[0].ok && redeemed(said).error, told(said));
      assert.ok(!redeemed(said).claims && !answered(said), told(said));
    });
  });

  for (const party of ['issuer:' + LOGIN, 'outbound:supplier-orders',
    'service:orders']) {
    await s.fault(party, 'down');
    const said = await ask(s, who);
    await s.fault(party, '');
    s.check('with ' + party + ' down there is no answer, and none is made ' +
      'up', function () {
      assert.ok(!answered(said), told(said));
    });
  }

  // The security administrator stops trusting the issuer, and starts again.
  const security = s.people.security;
  const act = async function (action) {
    log.debug('Entering act(). ' + action);
    await security.open(PLATFORMS + '?platform=' +
                        encodeURIComponent(platform.id));
    await security.press(action + ' the issuer', { hidden: {
      action: action, id: platform.id } });
    const problem = (await security.told()).error;
    assert.strictEqual(problem, '', action + ': ' + problem);
    log.debug('Leaving act().');
  };
  await act('suspend');
  const held = await ask(s, who);
  await act('resume');
  const again = await ask(s, who);
  s.check('while the issuer is not trusted its assertion is refused, and ' +
    'then taken again', function () {
    assert.ok(redeemed(held).error && !answered(held), told(held));
    assert.ok(answered(again), told(again));
  });
  log.debug('Leaving refusals().');
}

// Revoked while the task waits. The agent has its token, and the other
// organization was told nothing.
async function ends(s, who, grant) {
  log.debug('Entering ends().');
  const waiting = await ask(s, who, { pauseAfter: 0 });
  s.check('the agent waits, with its token', function () {
    assert.strictEqual(waiting.status, 'waiting', told(waiting));
    assert.ok(redeemed(waiting).claims, told(waiting));
  });
  const page = await s.people.alice.delegation(grant.id, 'revoke');
  const picture = await s.people.alice.screenshot();
  const after = await s.goOn('procurement', waiting);
  s.check('its next call fails', function () {
    assert.ok(!answered(after), told(after));
  });
  await s.step({ number: 'D', say: 'Alice revoked the grant while the ' +
    'supplier\'s agent was working. Its next call was refused, with the ' +
    'token and the key it already had.',
  facts: { person: 'alice', tool: 'orders-read', outcome: 'refused' },
  page: { who: 'alice', text: page, picture: picture, shows: ['Revoked'] },
  token: { none: 'It asked for no other.' },
  received: { at: 'service:orders' },
  audit: { action: 'delegation.revoke', q: grant.id,
           outcome: 'success' } });
  // The delegation is there and ended, which is not the same as none.
  await notIssued(s, 'and a new assertion gets it nothing',
                  'STS-AGENT-0077', who);
  log.debug('Leaving ends().');
}

e2e.play({ name: 'outside-agent', paper: '14.8',
  title: 'An agent from another organization',
  needs: ['takesToken', 'exchanges', 'asksAuthzen'], world: WORLD,
  run: scenario });
