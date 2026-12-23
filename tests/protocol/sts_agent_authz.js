// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_authz.js
//
// ===========================================================================
// WHAT AN AGENT MAY DO, DECIDED BY THE REALM'S POLICY (#3028, section 10),
// OVER HTTP.
//
// An enforcement point asks `POST /access/v1/evaluation` over mutual TLS, as
// a gateway in front of an API does. The people, the agents, their
// delegations and sessions, and the policy are written through /admin-api.
//
// 1. The delegation covers the question and the policy permits it. The
//    answer names the decision, the policy and its revision, the delegation
//    and the session.
// 2. What the delegation does not name is denied, a capability included, and
//    so is a subject that says it is an agent and is not.
// 3. An edit of the policy turns the same question to a denial at once, in
//    every process that answers, and an edit back turns it again.
// 4. That denial is a Deny rule beside a Permit rule that applies: another
//    operation of the same agent is still permitted. (No door records a risk
//    yet; `tests/agent_tool_policy.js` holds that a HIGH one is denied.)
// 5. No policy, a disabled one and one that cannot be evaluated each refuse.
// 6. Two people delegate to one agent. A question that names neither is
//    refused; one that names a session is decided by that session's
//    delegation, and no other's.
// 7. Each decision is read back at `/admin-api/agent-decisions` by its id,
//    its agent and its session, and is what it was after the policy changed.
//    An answer carries neither the reason nor an error code.
// 8. The audit log has the decision's id.
// 9. A batch answers each of its questions.
// 10. A transaction nobody approved is refused; approved, it is permitted, and
//     asking spends nothing.
// 11. A hold on the person refuses. A revoked delegation refuses, and so does
//     a suspended agent, in a realm that sends nobody an event.
// 12. Another realm reads none of the decisions, and does not know the agent.
//
// `local: true`. The realms and the trust anchor are removed.
// ===========================================================================

const assert = require('assert');
const https = require('https');
const { URL } = require('url');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const credentials = require('../tools/pep-credential.js');
const transactions = require('../tools/agent_transaction.js');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const portalSignin = require('./portal_signin.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_authz',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('aga' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const NEXT = 'b' + REALM.slice(0, 29);
const BASE = ROOT + '/realm/' + REALM;
const ALICE = 'aga-alice-' + STAMP;
const BOB = 'aga-bob-' + STAMP;
const PEP = 'aga-pep-' + STAMP;
const APPLICATION = 'aga-app';
const API = 'https://aga-' + STAMP + '.example.com/api';
const POLICY = 'agent-authorization';
const AT_ONCE = 12;

// The realm's own policy lets every AuthZEN question through, so a denial
// here is the agent decision's.
const OPEN = [
  'namespace aga {',
  '    attribute protocol { category = environmentCat',
  '        id = "urn:sts:xacml:protocol" type = string }',
  '    policy open {',
  '        apply firstApplicable',
  '        target clause protocol == "authzen"',
  '        rule all { permit }',
  '    }',
  '}'].join('\n');

const job = kit.counter(log);
const world = { anchors: [] };

// One request with the enforcement point's certificate.
function pep(path, body) {
  log.debug('Entering pep(). ' + path);
  const target = new URL(BASE + path);
  const data = JSON.stringify(body);
  log.debug('Leaving pep().');
  return new Promise(function (resolve, reject) {
    const request = https.request({ host: target.hostname,
      port: target.port || 443, path: target.pathname, method: 'POST',
      ca: serviceTrust.trustedCa(), cert: world.pep.certPem,
      key: world.pep.keyPem, headers: { 'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(data) } }, function (response) {
      let text = '';
      response.on('data', function (chunk) {
        text += chunk;
      });
      response.on('end', function () {
        let json = {};
        try {
          json = JSON.parse(text);
        } catch (e) {
          // Not JSON; `text` says what it was.
          log.debug('Caught in pep(): ' + ((e && e.message) || e));
        }
        resolve({ status: response.statusCode, json: json, text: text });
      });
    });
    request.on('error', reject);
    request.end(data);
  });
}

function question(agent, over) {
  log.debug('Entering question().');
  const o = over || {};
  const body = { subject: { type: 'agent', id: agent.urn },
    action: { name: o.operation || 'read' },
    resource: { type: 'api', id: o.resource || API },
    context: { application: APPLICATION } };
  if (o.named) {
    body.context.sts_agent = o.named;
  }
  log.debug('Leaving question().');
  return body;
}

function evaluate(agent, over) {
  log.debug('Entering evaluate().');
  log.debug('Leaving evaluate().');
  return pep('/access/v1/evaluation', question(agent, over));
}

function named(r) {
  log.debug('Entering named().');
  log.debug('Leaving named().');
  return (r.json.context || {}).sts_agent || {};
}

// Holds that a question was answered `decision`, with a decision id and no
// code, and returns the answer.
function answered(r, decision, what) {
  log.debug('Entering answered(). ' + what);
  job.check(what, function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
    assert.strictEqual(r.json.decision, decision, r.text.slice(0, 400));
    assert.ok(named(r).decision_id, 'no decision id: ' + r.text);
    assert.ok(r.text.indexOf('STS-') < 0, 'a code was sent: ' + r.text);
  });
  log.debug('Leaving answered().');
  return r;
}

async function decisions(base, query) {
  log.debug('Entering decisions(). ' + query);
  const r = await kit.call('GET', base + '/admin-api/agent-decisions' +
    query);
  log.debug('Leaving decisions(). ' + r.status);
  return r;
}

async function why(r) {
  log.debug('Entering why().');
  const got = await decisions(BASE, '?id=' + named(r).decision_id);
  assert.strictEqual(got.status, HttpStatus.OK, got.text.slice(0, 300));
  log.debug('Leaving why().');
  return got.json.decision;
}

// Writes the realm's agent policy from its template again.
function policy(params) {
  log.debug('Entering policy().');
  const body = { template: POLICY, name: POLICY };
  Object.keys(params || {}).forEach(function (name) {
    body['p_' + name] = params[name];
  });
  log.debug('Leaving policy().');
  return kit.admin(BASE, '/xacml/create-from-template', body);
}

async function session(agent, delegation, audience) {
  log.debug('Entering session().');
  const made = await kit.admin(BASE, '/agent-sessions/open', {
    agentId: agent.urn, delegationId: delegation.id, audience: audience });
  log.debug('Leaving session().');
  return made.session.id;
}

async function person(name) {
  log.debug('Entering person(). ' + name);
  await kit.admin(BASE, '/users/create', { username: name, invent: false,
    attributes: { cn: name, sn: name, givenName: name,
                  mail: name + '@example.com' } });
  log.debug('Leaving person().');
  return kit.personDn(BASE, name);
}

// An agent on a host of its own, with one delegation from `from` and one
// session.
async function readyAgent(name, owner, from, terms) {
  log.debug('Entering readyAgent(). ' + name);
  const client = 'aga-' + name + '-' + STAMP;
  await kit.admin(BASE, '/applications/create', { identifier: client,
    kind: 'oauth2-client', name: client, protocols: ['oauth2'],
    fields: { oauthClientId: [client], oauthConfidential: 'TRUE',
              oauthClientSecret: 'Secret-' + kit.stamp() + kit.stamp(),
              oauthGrantType: ['client_credentials'] } });
  const it = await kit.agent(BASE, owner, client, name + ' ' + STAMP);
  it.host = (await kit.host(BASE, from, it.client)).id;
  it.delegation = await delegate(from, it, terms);
  it.session = await session(it, it.delegation, API);
  log.debug('Leaving readyAgent().');
  return it;
}

function delegate(from, agent, terms) {
  log.debug('Entering delegate().');
  log.debug('Leaving delegate().');
  return kit.delegate(BASE, from, agent.urn, from, Object.assign({
    scopes: ['openid'], audiences: [API], resources: [API],
    operations: ['read', 'list'], approval: 'none' }, terms || {}));
}

async function setUp() {
  log.debug('Entering setUp().');
  for (const id of [REALM, NEXT]) {
    await kit.admin(ROOT, '/realms/create', { id: id,
      domain: id + '.example.net', name: 'agent authorization (#3028)',
      overrides: { 'mail.transport': 'off' } });
    await kit.classify(ROOT + '/realm/' + id);
  }
  world.alice = await person(ALICE);
  world.bob = await person(BOB);
  world.pep = await credentials.mint({
    subject: 'CN=' + PEP + ',OU=agents,O=iya-sts tests' });
  const trusted = await credentials.trustRecorded(ROOT,
    world.pep.anchorPem, world.anchors);
  assert.ok(trusted.ok, 'the trust anchor was refused: ' + trusted.status);
  const http = {
    get: async function (url) {
      const r = await kit.call('GET', url);
      return { status: r.status, body: r.json, text: r.text };
    },
    post: async function (url, body) {
      const r = await kit.call('POST', url, body);
      return { status: r.status, body: r.json, text: r.text };
    }
  };
  await credentials.storeOnEntry(http, ROOT, '/realm/' + REALM, PEP,
                                 world.pep.leaf.pem);
  await kit.admin(BASE, '/groups/add-member',
    { group: 'authzen-peps', member: PEP });
  await kit.admin(BASE, '/xacml/authzen/set-scope',
    { caller: PEP, applications: [APPLICATION] });
  await kit.admin(BASE, '/xacml/import-alfa', { name: 'aga-open',
                                                alfa: OPEN });
  await kit.admin(BASE, '/xacml/set-root', { name: 'aga-open' });
  // The API its delegations are for.
  await kit.admin(BASE, '/applications/create', { identifier: 'aga-api-' +
    STAMP, kind: 'oauth2-client', name: 'aga-api-' + STAMP,
  protocols: ['oauth2'], fields: { oauthClientId: ['aga-api-' + STAMP],
    oauthAudience: [API] } });
  world.a = await readyAgent('a', ALICE, world.alice);
  log.debug('Leaving setUp().');
}

async function permitted() {
  log.debug('Entering permitted().');
  const r = answered(await evaluate(world.a), true,
    '1. the delegation covers it and the policy permits it');
  const says = named(r);
  job.check('1. the answer names the policy, its revision, the delegation ' +
    'and the session', function () {
    assert.ok(says.policy, r.text);
    assert.ok(says.policy_revision >= 1, r.text);
    assert.strictEqual(says.max_age, 0, 'a Permit may be kept: ' + r.text);
    assert.strictEqual(says.delegation, world.a.delegation.id);
    assert.strictEqual(says.session, world.a.session);
  });
  world.first = await why(r);
  job.check('7. and the decision is read back whole', function () {
    const d = world.first;
    assert.strictEqual(d.id, says.decision_id);
    assert.deepStrictEqual([d.decision, d.outcome, d.agentId, d.operation,
      d.resource, d.relationshipId, d.sessionId, d.depth, d.risk,
      d.lifecycle, d.approval, d.policy.name, d.policy.id, d.policy.revision],
    ['permit', 'permit', world.a.urn, 'read', API, world.a.delegation.id,
      world.a.session, 1, 'LOW', 'active', 'not-required', POLICY,
      says.policy, says.policy_revision]);
    assert.strictEqual(d.principal.toLowerCase(),
                       world.alice.toLowerCase());
    assert.deepStrictEqual(d.hostIds, [world.a.host]);
    assert.ok(d.why && d.policy.digest && d.at, JSON.stringify(d));
    assert.ok(r.text.indexOf(d.why) < 0, 'the reason was sent');
  });
  const row = await kit.call('GET', BASE + '/admin-api/audit?per=200&q=' +
    encodeURIComponent(says.decision_id));
  job.check('8. the audit row carries the decision\'s id', function () {
    assert.strictEqual(row.status, HttpStatus.OK, row.text.slice(0, 300));
    assert.ok(row.text.indexOf(says.decision_id) >= 0 &&
      row.text.indexOf('authzen.decision') >= 0, row.text.slice(0, 600));
  });
  log.debug('Leaving permitted().');
}

async function uncovered() {
  log.debug('Entering uncovered().');
  await kit.refusedAs(BASE, 'STS-AGENT-0124', async function () {
    return answered(await evaluate(world.a, { operation: 'pay' }), false,
      '2. an operation the delegation does not name');
  }, function (r) {
    return r.json.decision === false;
  });
  answered(await evaluate(world.a, { resource: API + '/x' }), true,
    '2. a resource beneath the one it names is covered');
  answered(await evaluate(world.a, { resource: API + 'x' }), false,
    '2. one that only begins with the same letters is not');
  answered(await evaluate(world.a, { operation: 'pay',
    named: { delegation: world.a.delegation.id } }), false,
  '2. naming the delegation does not widen it');
  const lied = question({ urn: 'urn:uuid:11111111-2222-4333-8444-' +
    '555555555555' });
  answered(await pep('/access/v1/evaluation', lied), false,
    '2. an "agent" the realm does not have');
  const claims = question(world.a);
  claims.context.sts_agent = { delegation: world.a.delegation.id };
  claims.action.name = 'pay';
  claims.subject.type = 'client';
  claims.subject.id = world.a.client;
  answered(await pep('/access/v1/evaluation', claims), false,
    '2. the agent\'s OAuth client is the agent');
  log.debug('Leaving uncovered().');
}

function many(agent) {
  log.debug('Entering many().');
  log.debug('Leaving many().');
  return Promise.all(Array.from({ length: AT_ONCE }, function () {
    return evaluate(agent);
  }));
}

async function edited() {
  log.debug('Entering edited().');
  await policy({ deniedOperations: 'read' });
  const no = await many(world.a);
  job.check('3. an edit denies the same question, twelve at once',
    function () {
      assert.deepStrictEqual(no.map(function (r) {
        return r.json.decision;
      }), no.map(function () {
        return false;
      }), no[0].text);
      assert.ok(no.every(function (r) {
        return named(r).policy_revision > world.first.policy.revision;
      }), no[0].text);
    });
  answered(await evaluate(world.a, { operation: 'list' }), true,
    '4. and the other operation is still permitted: the deny won');
  const denied = await why(no[0]);
  const again = await decisions(BASE, '?id=' + world.first.id);
  job.check('7. the denial says what denied it, and the first decision is ' +
    'what it was', function () {
    assert.strictEqual(denied.decision, 'deny');
    assert.notStrictEqual(denied.policy.digest, world.first.policy.digest);
    assert.deepStrictEqual(again.json.decision, world.first);
  });
  await policy();
  const yes = await many(world.a);
  job.check('3. edited back, it is permitted again', function () {
    assert.ok(yes.every(function (r) {
      return r.json.decision === true;
    }), yes[0].text);
  });
  log.debug('Leaving edited().');
}

async function unusable() {
  log.debug('Entering unusable().');
  const cases = [
    ['a disabled policy', 'STS-AGENT-0431', function () {
      return kit.admin(BASE, '/xacml/disable', { name: POLICY });
    }],
    ['one that cannot be evaluated', 'STS-AGENT-0434', function () {
      return policy({ maximumDepth: 'many' });
    }],
    ['one with no rule for this agent', 'STS-AGENT-0433', function () {
      return policy({ lifecycles: 'restricted' });
    }],
    ['no policy', 'STS-AGENT-0430', function () {
      return kit.admin(BASE, '/xacml/delete', { name: POLICY });
    }]];
  for (const one of cases) {
    await one[2]();
    await kit.refusedAs(BASE, one[1], function () {
      return evaluate(world.a);
    }, function (r) {
      return r.status === HttpStatus.OK && r.json.decision === false;
    });
    job.check('5. ' + one[0] + ' refuses', function () {});
  }
  await policy();
  answered(await evaluate(world.a), true, '5. and with one, it is permitted');
  log.debug('Leaving unusable().');
}

async function twoPeople() {
  log.debug('Entering twoPeople().');
  const theirs = await delegate(world.bob, world.a);
  await kit.refusedAs(BASE, 'STS-AGENT-0438', function () {
    return evaluate(world.a);
  }, function (r) {
    return r.json.decision === false;
  });
  const bobs = await session(world.a, theirs, API);
  const a = answered(await evaluate(world.a,
    { named: { session: world.a.session } }), true, '6. Alice\'s, named');
  const b = answered(await evaluate(world.a, { named: { session: bobs } }),
    true, '6. Bob\'s, named');
  const rows = [await why(a), await why(b)];
  job.check('6. each decision is on its own person\'s delegation',
    function () {
      assert.deepStrictEqual(rows.map(function (d) {
        return [d.relationshipId, d.sessionId, d.principal.toLowerCase()];
      }), [[world.a.delegation.id, world.a.session,
        world.alice.toLowerCase()],
      [theirs.id, bobs, world.bob.toLowerCase()]]);
    });
  answered(await evaluate(world.a, { named: { session: bobs,
    delegation: world.a.delegation.id } }), false,
  '6. a session of one and the delegation of the other');
  const mine = await decisions(BASE, '?session=' + bobs);
  job.check('7. by session, only that session\'s', function () {
    assert.ok(mine.json.total >= 1 &&
      mine.json.decisions.every(function (d) {
        return d.sessionId === bobs;
      }), mine.text.slice(0, 400));
  });
  await kit.admin(BASE, '/agent-delegations/revoke', { id: theirs.id });
  answered(await evaluate(world.a, { named: { delegation: theirs.id } }),
    false, '11. a revoked delegation');
  answered(await evaluate(world.a), true, '11. and the other one stands');
  // Nobody is told of any of it: the realm has no Shared Signals stream.
  const c = await readyAgent('c', BOB, world.bob);
  answered(await evaluate(c), true, '11. another agent is permitted');
  await kit.admin(BASE, '/agents/suspend', { id: c.id });
  answered(await evaluate(c), false, '11. and suspended, it is not');
  log.debug('Leaving twoPeople().');
}

async function reading() {
  log.debug('Entering reading().');
  const b = await readyAgent('b', BOB, world.bob);
  answered(await evaluate(b), true, 'the second agent is permitted');
  const mine = await decisions(BASE, '?agent=' + b.id);
  const all = await decisions(BASE, '');
  const both = await decisions(BASE, '?agent=' + b.id + '&session=x');
  const none = await decisions(BASE, '?id=no-such');
  job.check('7. by agent, only that agent\'s; two filters and an unknown ' +
    'id are refused', function () {
    assert.strictEqual(mine.json.total, 1, mine.text.slice(0, 400));
    assert.strictEqual(mine.json.decisions[0].agentId, b.urn);
    assert.ok(all.json.total > mine.json.total);
    assert.strictEqual(both.status, HttpStatus.BAD_REQUEST);
    assert.strictEqual(none.status, HttpStatus.NOT_FOUND);
    [both, none].forEach(function (r) {
      assert.ok(r.text.indexOf('STS-') < 0, r.text);
    });
  });
  const batch = await pep('/access/v1/evaluations', { evaluations: [
    question(b), question(b, { operation: 'pay' }), question(world.a)] });
  job.check('9. a batch decides each question', function () {
    assert.strictEqual(batch.status, HttpStatus.OK, batch.text);
    assert.deepStrictEqual(batch.json.evaluations.map(function (one) {
      return one.decision;
    }), [true, false, true], batch.text);
    assert.strictEqual(new Set(batch.json.evaluations.map(function (one) {
      return one.context.sts_agent.decision_id;
    })).size, 3, batch.text);
  });
  await kit.admin(BASE, '/agent-holds/place', { userId: world.bob,
                                                hostId: b.host });
  answered(await evaluate(b), false, '11. a hold on the person refuses');
  answered(await evaluate(world.a), true, '11. and nobody else');
  log.debug('Leaving reading().');
}

async function otherRealm() {
  log.debug('Entering otherRealm().');
  const other = ROOT + '/realm/' + NEXT;
  const all = await decisions(other, '');
  const one = await decisions(other, '?id=' + world.first.id);
  const agent = await decisions(other, '?agent=' + world.a.id);
  job.check('12. another realm reads none of them', function () {
    assert.strictEqual(all.json.total, 0, all.text.slice(0, 300));
    assert.strictEqual(agent.json.total, 0, agent.text.slice(0, 300));
    assert.strictEqual(one.status, HttpStatus.NOT_FOUND);
  });
  log.debug('Leaving otherRealm().');
}

// One transaction: refused until its person approves it, permitted as often as
// it is asked after that, and still there for the exchange to spend.
async function approval() {
  log.debug('Entering approval().');
  const w = await exchangeKit.world(BASE);
  const portal = await portalSignin.signInToThePortal(BASE, w.username,
    null, { password: w.password });
  const agent = await w.agent('ask', true);
  agent.delegation = await kit.delegate(BASE, w.dn, agent.urn, w.dn, {
    scopes: [w.scope], heldScopes: [w.scope],
    audiences: [w.audience], resources: [w.audience],
    operations: ['read'], approval: 'ciba' });
  // On the API the delegation is for: an approval is of one resource.
  const there = { identifier: w.audience };
  const asked = Object.assign(transactions.whole('t-1'), there);
  const subject = await w.signIn();
  const exchange = function () {
    return w.exchange(agent.client, subject,
      { authorization_details: JSON.stringify([asked]) });
  };
  const ask = function (another) {
    return evaluate(agent, { resource: w.audience, named: {
      delegation: agent.delegation.id, scopes: [w.scope],
      audiences: [w.audience],
      transaction: another || asked } });
  };
  const waits = await exchange();
  assert.strictEqual(waits.json.error, 'authorization_pending',
                     waits.text.slice(0, 300));
  await kit.refusedAs(BASE, 'STS-AGENT-0443', function () {
    return ask();
  }, function (r) {
    return r.json.decision === false;
  });
  job.check('10. a transaction nobody approved is refused', function () {});
  const page = await portal.page('/portal/agent-approvals');
  const row = page.json.rows.filter(function (one) {
    return transactions.idOf(one) === 't-1';
  })[0];
  assert.ok(row, 'nothing waits: ' + page.text.slice(0, 300));
  const said = await portal.api('POST', '/account-api/agent-approvals',
    { action: 'approve', id: row.id });
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  const yes = answered(await ask(), true, '10. approved, it is permitted');
  answered(await ask(), true, '10. and again, since asking spends nothing');
  const read = await why(yes);
  job.check('10. the decision says it was approved', function () {
    assert.strictEqual(read.approval, 'approved', JSON.stringify(read));
  });
  answered(await ask(Object.assign(transactions.other('t-1'), there)), false,
    '10. one that says something else is not what was approved');
  const got = await exchange();
  job.check('10. and the exchange still has it to spend', function () {
    assert.ok(exchangeKit.issued(got), got.text.slice(0, 300));
  });
  log.debug('Leaving approval().');
}

async function main() {
  log.debug('Entering main().');
  let failed = null;
  try {
    await setUp();
    await permitted();
    await uncovered();
    await edited();
    await unusable();
    await twoPeople();
    await reading();
    await otherRealm();
    await approval();
  } catch (e) {
    log.debug('Caught in main(): ' + ((e && e.message) || e));
    failed = e;
  }
  // Rethrows `failed` once the anchors are gone.
  await credentials.settleAnchors(ROOT, world.anchors, failed);
  assert.ok(job.checks >= 30, 'only ' + job.checks + ' checks ran');
  for (const id of [REALM, NEXT]) {
    await kit.admin(ROOT, '/realms/remove', { id: id });
  }
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
