// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gnap_approval.js
//
// ===========================================================================
// ONE GNAP GRANT, ONE APPROVAL FOR EACH ACTION (#3028, sections 12 and 13),
// OVER HTTP.
//
// In a realm this job creates, whose clients may poll every second. An agent
// deletes export files for a person who delegated that to it, with an
// approval required. The person approves the grant on the approval page
// (RFC 9635) and each action in the portal.
//
//   1. a derived grant (RFC 9767) waits for the person, is issued what they
//      approved, and nothing once the token it came from has ended;
//   2. a grant whose rights were approved issues nothing until the action
//      was too, and the token then says what was approved;
//   3. the action is spent once, and the grant goes on (section 5.3);
//   4. a denied action is told as `user_denied`, and the grant goes on;
//   5. an action that is not whole, or that the delegation does not cover,
//      asks nobody;
//   6. approved to repeat, the next run is issued at once and the person is
//      asked nothing;
//   7. outside its limits the grant is pending again, and the person
//      answers that one action;
//   8. a hold issues nothing, takes no run and leaves the grant;
//   9. eight runs at once on eight grants take no run twice, and pass no
//      limit;
//  10. revoked, the next run asks; and a delegation revoked ends the grant.
//
// `local: true`: the right is ours. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./gnap_chain_kit.js');
const exchange = require('./token_exchange_chain_kit.js');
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

const log = require('bunyan').createLogger({
  name: 'sts_agent_gnap_approval',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = exchange.serviceBase();
const STAMP = kit.stamp();
const REALM = ('gna' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const TAG = 'gna' + STAMP;
const DELEGATES = { semantics: ['delegation'], default: 'delegation' };
const POLICY = 'repeat';
const TYPE = 'agent_transaction';
const RUNS = 12;
const AT_ONCE = 8;
const CHECKS = 25;
// `wait` is counted in whole seconds.
const SLACK_MS = 1100;

const job = kit.counter(log);
let transactions = 0;

function fresh() {
  log.debug('Entering fresh().');
  transactions += 1;
  log.debug('Leaving fresh().');
  return 'run-' + transactions;
}

// One action, as the right that names it. `changed` is what differs from
// the one every step starts from.
function action(audience, id, changed) {
  log.debug('Entering action(). ' + id);
  log.debug('Leaving action().');
  return Object.assign({ type: TYPE, transaction_id: id,
    actions: ['delete'], identifier: audience + 'exports',
    details: { reason: 'expired', megabytes: '500' } }, changed || {});
}

function issued(r) {
  log.debug('Entering issued().');
  log.debug('Leaving issued().');
  return r.status === HttpStatus.OK && !!(r.json.access_token || {}).value;
}

// Nothing issued, nothing refused, and a way to come back.
function waiting(r) {
  log.debug('Entering waiting().');
  log.debug('Leaving waiting().');
  return r.status === HttpStatus.OK && !r.json.access_token &&
    !r.json.error && !!(r.json.continue || {}).uri;
}

// Refused under a GNAP error, with the grant still there to go on with.
function refusal(r, code) {
  log.debug('Entering refusal().');
  const error = (r.json || {}).error || {};
  log.debug('Leaving refusal().');
  return r.status >= HttpStatus.BAD_REQUEST && !r.json.access_token &&
    (error.code || error) === code;
}

function carried(token) {
  log.debug('Entering carried().');
  log.debug('Leaving carried().');
  return (token.access || []).filter(function (right) {
    return right && right.type === TYPE;
  });
}

// One client's grant, as the client sees it: the last `continue` it was
// given is the one it goes on with.
class Held {
  constructor(tier, answer) {
    this.tier = tier;
    this.next = null;
    this.keep(answer);
  }

  keep(r) {
    log.debug('Entering keep().');
    if (r.json && r.json.continue) {
      this.next = r.json.continue;
    }
    log.debug('Leaving keep().');
    return r;
  }

  async go(method, body) {
    log.debug('Entering go(). ' + method);
    await new Promise((resolve) => {
      setTimeout(resolve, Number(this.next.wait) * 1000 + SLACK_MS);
    });
    const r = await this.tier.client.send(method, this.next.uri, {
      token: this.next.access_token.value, json: body });
    log.debug('Leaving go().');
    return this.keep(r);
  }

  poll() {
    log.debug('Entering poll().');
    log.debug('Leaving poll().');
    return this.go('POST', {});
  }

  // RFC 9635 section 5.3: the same rights, and the next action.
  ask(rights, one) {
    log.debug('Entering ask().');
    log.debug('Leaving ask().');
    return this.go('PATCH', { access_token: {
      access: rights.concat(one ? [one] : []) } });
  }
}

async function tasks(alice, id) {
  log.debug('Entering tasks(). ' + id);
  const r = await alice.page('/portal/agent-approvals');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving tasks().');
  return r.json.rows.filter(function (row) {
    return row.transactionId === id;
  });
}

async function say(alice, act, id, extra) {
  log.debug('Entering say(). ' + act);
  const found = await tasks(alice, id);
  assert.strictEqual(found.length, 1, id + ' is in the portal ' +
    found.length + ' times');
  const r = await alice.api('POST', '/account-api/agent-approvals',
    Object.assign({ action: act, id: found[0].id }, extra || {}));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving say().');
  return found[0];
}

async function standingOf(G, agent) {
  log.debug('Entering standingOf().');
  const r = await kit.call('GET', G.base + '/admin-api/agent-standing');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving standingOf().');
  return r.json.standing.filter(function (row) {
    return row.agentId === agent.urn;
  });
}

function introspected(G, tier, value) {
  log.debug('Entering introspected().');
  log.debug('Leaving introspected().');
  return tier.client.send('POST', G.h.realmBase + '/gnap/introspect',
    { json: { access_token: value,
              resource_server: { key: tier.client.keyObject() } } });
}

function delegated(G, person, agent, audience) {
  log.debug('Entering delegated().');
  log.debug('Leaving delegated().');
  return kit.delegate(G.base, person, agent.urn, person, {
    scopes: [audience + 'read'], audiences: [audience],
    operations: ['delete', 'archive'], approval: 'ciba' });
}

// ---------------------------------------------------------------------------
// 1. The API gateway is the agent. It holds a token the person's application
// was given, and derives one from it.
// ---------------------------------------------------------------------------
async function derivation(G, cast, person, alice) {
  log.debug('Entering derivation().');
  const tier = cast.gateway;
  const agent = await kit.agent(G.base, cast.user, tier.identifier,
    'gateway ' + TAG);
  // The host names the party's application, which registers its
  // identifier as the client id the host is found by (#3521).
  await kit.hostApplication(G.base, tier.identifier);
  await kit.host(G.base, person, tier.identifier);
  const relationship = await delegated(G, person, agent, cast.esb.uri);
  const original = await chain.approvedGrant(G, cast);
  const derive = async function (id) {
    log.debug('Entering derive().');
    const r = await tier.client.send('POST', G.h.GRANT, { json: {
      client: { key: tier.client.keyObject() },
      existing_access_token: original.value,
      access_token: { access: chain.rightsFor(cast, cast.esb)
        .concat([action(cast.esb.uri, id)]) } } });
    log.debug('Leaving derive().');
    return r;
  };
  const id = fresh();
  const asked = await derive(id);
  job.check('1. a derivation waits for the person', function () {
    assert.ok(waiting(asked), asked.status + ' ' + asked.text.slice(0, 400));
  });
  const grant = new Held(tier, asked);
  const task = await say(alice, 'approve', id);
  const given = await grant.poll();
  job.check('1. and is issued what they approved', function () {
    assert.strictEqual(task.operation, 'delete', JSON.stringify(task));
    assert.ok(issued(given), given.status + ' ' + given.text.slice(0, 400));
    assert.strictEqual(carried(given.json.access_token)[0].transaction_id,
                       id);
  });
  const seen = await introspected(G, cast.esb, given.json.access_token.value);
  job.check('1. on the delegation it was asked under', function () {
    assert.strictEqual(seen.json.active, true, seen.text.slice(0, 400));
    assert.strictEqual(seen.json.relationshipId, relationship.id, seen.text);
  });
  const late = fresh();
  const other = new Held(tier, await derive(late));
  await say(alice, 'approve', late);
  const gone = await cast.webapp.client.send('DELETE', original.manage.uri,
    { token: original.manage.access_token.value });
  assert.ok(gone.status < HttpStatus.BAD_REQUEST, gone.text.slice(0, 300));
  const stopped = await other.poll();
  job.check('1. and nothing once the token it came from has ended',
    function () {
      assert.ok(refusal(stopped, 'request_denied'),
        stopped.status + ' ' + stopped.text.slice(0, 400));
    });
  await kit.admin(G.base, '/agents/terminate', { id: agent.id });
  log.debug('Leaving derivation().');
}

// A grant of the agent's whose rights the person approved on the page, with
// its first action still to be answered.
async function opened(G, cast, id, changed) {
  log.debug('Entering opened(). ' + id);
  const done = await G.h.redirectGrant(cast.webapp.client, cast.user, {
    access_token: { access: chain.rightsFor(cast, cast.gateway)
      .concat([action(cast.gateway.uri, id, changed)]) } });
  log.debug('Leaving opened().');
  return { grant: new Held(cast.webapp, { json: done.released }),
           released: done.released };
}

// ---------------------------------------------------------------------------
// 2 to 5. One approval, one action.
// ---------------------------------------------------------------------------
async function oneByOne(w) {
  log.debug('Entering oneByOne().');
  const { G, cast, alice, rights, audience } = w;
  const id = fresh();
  const { grant, released } = await opened(G, cast, id);
  job.check('2. the approved grant issues nothing for an action nobody ' +
    'approved', function () {
    assert.ok(!released.access_token && released.continue,
              JSON.stringify(released).slice(0, 400));
  });
  const still = await grant.poll();
  const rows = await tasks(alice, id);
  job.check('2. a poll waits, and asks the person nothing more',
    function () {
      assert.ok(waiting(still), still.text.slice(0, 400));
      assert.strictEqual(rows.length, 1);
      assert.deepStrictEqual([rows[0].operation, rows[0].resource],
        ['delete', audience + 'exports']);
    });
  await say(alice, 'approve', id);
  const given = await grant.poll();
  const token = given.json.access_token || {};
  const seen = await introspected(G, cast.gateway, token.value);
  job.check('2. approved, the token says what was approved', function () {
    assert.ok(issued(given), given.status + ' ' + given.text.slice(0, 400));
    assert.deepStrictEqual(carried(token), [action(audience, id)]);
    assert.ok(token.expires_in > 0 && token.expires_in <= 300,
              String(token.expires_in));
  });
  job.check('2. and so does the resource server\'s introspection',
    function () {
      assert.strictEqual(seen.json.active, true, seen.text.slice(0, 400));
      assert.deepStrictEqual(carried(seen.json), [action(audience, id)],
                             seen.text.slice(0, 600));
    });

  const twice = await grant.ask(rights, action(audience, id));
  job.check('3. the same action is not issued twice', function () {
    assert.ok(refusal(twice, 'request_denied') && twice.json.continue,
              twice.status + ' ' + twice.text.slice(0, 400));
    assert.ok(twice.text.indexOf('STS-') < 0, twice.text.slice(0, 300));
  });
  const second = fresh();
  const next = await grant.ask(rights, action(audience, second));
  job.check('3. the next one is asked about on the same grant',
    function () {
      assert.ok(waiting(next), next.status + ' ' + next.text.slice(0, 400));
    });

  await say(alice, 'deny', second);
  const no = await grant.poll();
  job.check('4. denied, the client is told and the grant goes on',
    function () {
      assert.ok(refusal(no, 'user_denied') && no.json.continue,
                no.status + ' ' + no.text.slice(0, 400));
    });

  for (const [what, one] of [
    ['no resource', action(audience, fresh(), { identifier: undefined })],
    ['a member nobody would be shown',
      action(audience, fresh(), { note: 'x' })],
    ['no action at all', null]]) {
    await kit.refusedAs(G.base, 'STS-AGENT-0490', function () {
      return grant.ask(rights, one);
    }, function (r) {
      return refusal(r, 'invalid_request');
    });
    job.check('5. refused: ' + what, function () {});
  }
  const beyond = action(audience, fresh(), { actions: ['publish'] });
  const outside = await grant.ask(rights, beyond);
  const nobody = await tasks(alice, beyond.transaction_id);
  job.check('5. an operation outside the delegation asks nobody',
    function () {
      assert.ok(outside.status >= HttpStatus.BAD_REQUEST &&
        !outside.json.access_token, outside.text.slice(0, 400));
      assert.deepStrictEqual(nobody, []);
    });
  log.debug('Leaving oneByOne().');
  return grant;
}

// ---------------------------------------------------------------------------
// 6 to 8. Approved to repeat.
// ---------------------------------------------------------------------------
async function repeated(w, grant) {
  log.debug('Entering repeated().');
  const { G, alice, rights, audience, agent } = w;
  const first = fresh();
  await grant.ask(rights, action(audience, first));
  await say(alice, 'approve', first, { standing: 'yes', days: '7',
    runs: String(RUNS), limits: ['exact:reason', 'up-to:megabytes'] });
  const given = await grant.poll();
  assert.ok(issued(given), given.text.slice(0, 400));
  const small = { details: { reason: 'expired', megabytes: '20' } };
  const second = fresh();
  const run = await grant.ask(rights, action(audience, second, small));
  const none = await tasks(alice, second);
  job.check('6. a run inside the limits is issued at once', function () {
    assert.ok(issued(run), run.status + ' ' + run.text.slice(0, 400));
    assert.deepStrictEqual(carried(run.json.access_token),
                           [action(audience, second, small)]);
    assert.deepStrictEqual(none, []);
  });
  const again = await grant.ask(rights, action(audience, second, small));
  job.check('6. and that run once', function () {
    assert.ok(refusal(again, 'request_denied'), again.text.slice(0, 400));
  });

  for (const [what, changed] of [
    ['a larger size', { details: { reason: 'expired', megabytes: '501' } }],
    ['another operation', Object.assign({}, small,
      { actions: ['archive'] })]]) {
    const id = fresh();
    const asked = await grant.ask(rights, action(audience, id, changed));
    const rows = await tasks(alice, id);
    job.check('7. pending again: ' + what, function () {
      assert.ok(waiting(asked), asked.status + ' ' +
                asked.text.slice(0, 400));
      assert.strictEqual(rows.length, 1);
    });
    await say(alice, 'approve', id);
    const one = await grant.poll();
    job.check('7. and issued once she approved that one', function () {
      assert.ok(issued(one), one.status + ' ' + one.text.slice(0, 400));
    });
  }
  let row = (await standingOf(G, agent))[0];
  job.check('7. neither of which was a run', function () {
    assert.deepStrictEqual([row.state, row.runs], ['active', 2]);
  });

  const hold = await kit.hold(G.base, w.person, w.host.id);
  const stopped = await grant.ask(rights, action(audience, fresh(), small));
  await kit.admin(G.base, '/agent-holds/restore', { holdId: hold });
  row = (await standingOf(G, agent))[0];
  const lifted = await grant.ask(rights, action(audience, fresh(), small));
  job.check('8. a hold issues nothing and takes no run', function () {
    assert.ok(refusal(stopped, 'request_denied') && stopped.json.continue,
              stopped.status + ' ' + stopped.text.slice(0, 400));
    assert.deepStrictEqual([row.state, row.runs], ['active', 2]);
  });
  job.check('8. and the grant goes on once it is lifted', function () {
    assert.ok(issued(lifted), lifted.status + ' ' +
              lifted.text.slice(0, 400));
  });
  log.debug('Leaving repeated().');
}

// ---------------------------------------------------------------------------
// 9 and 10. Several grants at once, and the end of it.
// ---------------------------------------------------------------------------
async function many(w, grant) {
  log.debug('Entering many().');
  const { G, cast, alice, rights, audience, agent } = w;
  const small = { details: { reason: 'expired', megabytes: '5' } };
  const grants = [];
  // Each opens with a run, so what is left to take is known.
  for (let i = 0; i < AT_ONCE; i += 1) {
    const one = await opened(G, cast, fresh(), small);
    assert.ok(one.released.access_token,
              JSON.stringify(one.released).slice(0, 400));
    grants.push(one.grant);
  }
  const before = (await standingOf(G, agent))[0].runs;
  const got = await Promise.all(grants.map(function (one) {
    return one.ask(rights, action(audience, fresh(), small));
  }));
  const row = (await standingOf(G, agent))[0];
  job.check('9. at once, they take the runs that are left and no more',
    function () {
      assert.strictEqual(before, 3 + AT_ONCE);
      assert.strictEqual(got.filter(issued).length, RUNS - before,
        got.map(function (r) {
          return r.status + ' ' + r.text.slice(0, 120);
        }).join('\n'));
      assert.strictEqual(got.filter(waiting).length,
                         AT_ONCE - (RUNS - before));
      assert.deepStrictEqual([row.state, row.runs], ['ended', RUNS]);
    });

  const start = fresh();
  await grant.ask(rights, action(audience, start, small));
  await say(alice, 'approve', start, { standing: 'yes' });
  assert.ok(issued(await grant.poll()), 'the second standing approval');
  assert.ok(issued(await grant.ask(rights, action(audience, fresh(), small))),
            'a run of the second standing approval');
  const live = (await standingOf(G, agent)).filter(function (one) {
    return one.state === 'active';
  });
  assert.strictEqual(live.length, 1);
  const revoked = await alice.api('POST', '/account-api/agent-approvals',
    { action: 'revoke', id: live[0].id });
  assert.strictEqual(revoked.status, HttpStatus.OK,
                     revoked.text.slice(0, 300));
  const asks = await grant.ask(rights, action(audience, fresh(), small));
  job.check('10. revoked, the next run asks her', function () {
    assert.ok(waiting(asks), asks.status + ' ' + asks.text.slice(0, 400));
  });
  await kit.admin(G.base, '/agent-delegations/revoke',
    { id: w.relationship.id });
  const over = await grant.poll();
  job.check('10. a revoked delegation ends the grant', function () {
    assert.ok(refusal(over, 'request_denied') && !over.json.continue,
              over.status + ' ' + over.text.slice(0, 400));
  });
  log.debug('Leaving many().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'GNAP approvals (#3028)',
    // An hour's wait over so many polls is a second's.
    overrides: { 'mail.transport': 'off', 'gnap.continueWaitS': 0,
                 'gnap.maxPolls': 10000 } });
  const { G, cast } = await chain.start(TAG, REALM);
  kit.addresses(cast);
  await chain.provisionCast(G, cast, { apigw1: DELEGATES },
    { finish: G.h.FINISH });
  await kit.permissions(G.base, cast, ['read']);
  await kit.classify(G.base);
  const person = await kit.personDn(G.base, cast.user);
  const signIn = function () {
    return portalSignin.signInToThePortal(G.base, cast.user, null,
      { password: cast.password });
  };
  await derivation(G, cast, person, await signIn());
  await kit.admin(G.base, '/xacml/create-from-template',
    { template: 'agent-approval', name: POLICY, p_personChooses: 'yes',
      p_administratorChooses: 'yes' });
  const agent = await kit.agent(G.base, cast.user, cast.webapp.identifier,
    'exports ' + TAG);
  await kit.admin(G.base, '/agents/setApprovalPolicy',
    { id: agent.id, policy: POLICY });
  await kit.hostApplication(G.base, cast.webapp.identifier);
  const host = await kit.host(G.base, person, cast.webapp.identifier);
  const audience = cast.gateway.uri;
  const w = { G: G, cast: cast, person: person, agent: agent, host: host,
              audience: audience, rights: chain.rightsFor(cast, cast.gateway),
              relationship: await delegated(G, person, agent, audience),
              alice: await signIn() };
  const grant = await oneByOne(w);
  // Approving needs a recent sign-in, and this job is longer than that.
  w.alice = await signIn();
  await repeated(w, grant);
  w.alice = await signIn();
  await many(w, grant);
  assert.ok(job.checks >= CHECKS, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
