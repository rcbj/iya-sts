// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_workload.js
//
// ===========================================================================
// USE CASE 10 OF THE AGENT WHITE PAPER (14.10), END TO END (#3028): a tool
// that changes something is only called by an agent that showed, in this run,
// the credential of the workload it runs in. Over every gateway of the run
// (`agent_e2e_kit.js`).
//
// The credential is a JWT-SVID of the realm's own Workload API, asked for as
// a workload asks. The paper has the gateway present it. Here the AGENT does,
// in its own exchange, because the actor token of an exchange is the client
// that exchanges: what the agent showed stays on its session, and the
// gateway's follows that session.
//
// The realm's policy demands it for operations that change something and for
// no others, so each refusal stands beside a read that goes through: no
// credential, another agent's, one nobody bound, one that ran out in the
// middle of a run, one an administrator suspended in the middle of a run, and
// a valid one with no delegation.
//
// A gateway that takes a key of its own and not the realm's token has no
// token of the agent's to go on from, so nothing it calls has evidence. That
// is asserted, and is a refusal.
//
// The Workload API answers over TCP, on one named address and by the address
// a workload calls from, which is what product mode asks of it. The policy
// that wants the credential is this job's own act in either mode: no realm
// has it unless an administrator made it.
// `local: true`. Each gateway's realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const dns = require('dns');
const e2e = require('./agent_e2e_kit.js');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const facts = require('./service_facts.js');
const { declineToRun } = require('./expectation.js');
const { place: workloadApi, svid, from } = require('./agent_svid_kit.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_e2e_workload',
  level: process.env.LOG_LEVEL || 'info' });

const AGENT = 'operator';
const OTHER = 'neighbor';
const READ = 'Which release is running?';
const DEPLOY = 'Deploy the new release.';
const RUNNING = 'Release 41 is running.';
const POLICY = 'agent-authorization';
const NEEDED = 'STS-AGENT-0795';
const LONG_S = 900;
const BRIEF_S = 30;
const BASE = chain.serviceBase();

// The one address the realms' Workload API is served on. main() finds it.
let served = '';

const WORLD = {
  // Read once for each gateway's realm. A realm that failed is kept, and its
  // port with it.
  get overrides() {
    return { 'spiffe.workloadPort': 20000 + crypto.randomInt(9000),
             'spiffe.grpcHost': served,
             'spiffe.workloadTcpSourceAuthenticated': true,
             'spiffe.serverPort': 0, 'spiffe.brokerPort': 0,
             'spiffe.workloadSocketEnabled': false };
  },
  people: ['alice'],
  agents: [AGENT, OTHER],
  classes: ['releases.read=read', 'releases.deploy=reversible'],
  services: [{ name: 'releases', tools: [
    { name: 'releases-read', description: 'Says which release runs.',
      scope: 'releases.read', operation: 'releases.read',
      collection: 'releases' },
    { name: 'releases-deploy', description: 'Deploys a release.',
      scope: 'releases.deploy', operation: 'releases.deploy', effect: 'append',
      collection: 'deployed' },
    { name: 'releases-remove', description: 'Removes a release.',
      scope: 'releases.remove', operation: 'releases.remove', effect: 'append',
      collection: 'removed' }],
  records: { releases: [{ id: 'r-41', text: RUNNING }], deployed: [],
             removed: [] } }],
  rules: [{ when: READ, calls: [{ tool: 'releases-read', arguments: {} }],
            say: '{results}' },
  { when: DEPLOY, calls: [{ tool: 'releases-deploy',
    arguments: { release: '42' } }], say: '{results}' }]
};

function told(said) {
  log.debug('Entering told().');
  log.debug('Leaving told().');
  return JSON.stringify(said).slice(0, 1500);
}

function run(s, message, workload, more) {
  log.debug('Entering run().');
  log.debug('Leaving run().');
  return s.ask(AGENT, Object.assign({ person: 'alice', message: message,
    services: ['releases'], workload: workload }, more || {}));
}

async function deployed(s) {
  log.debug('Entering deployed().');
  const rows = await s.reached('service:releases');
  log.debug('Leaving deployed().');
  return rows.filter(function (row) {
    return row.tool === 'releases-deploy';
  })[0];
}

function notDeployed(s, what, said) {
  log.debug('Entering notDeployed().');
  s.check(what, function () {
    assert.ok(said.steps.every(function (one) {
      return one.step !== 'call' || !one.ok;
    }), told(said));
    assert.ok(told(said).indexOf('STS-') < 0, 'a code was sent');
  });
  log.debug('Leaving notDeployed().');
}

// The realm's Workload API and policy, and the workloads it knows.
async function realm(s) {
  log.debug('Entering realm().');
  await kit.admin(BASE, '/realms/set', {
    id: s.base.split('/').pop(), key: 'spiffe.enabled', value: true });
  const about = await kit.call('GET', s.base + '/admin-api/spiffe');
  const domain = (about.json || {}).trustDomain;
  assert.ok(domain, about.text.slice(0, 300));
  const settings = await facts.settings(s.base + '/admin-api');
  const place = workloadApi(served + ':' + settings['spiffe.workloadPort']);
  s.workloads = Object.assign(place, {
    root: 'spiffe://' + domain + '/agents/',
    selectors: 'transport:tcp, peer:' + await from(place) });
  for (const row of [[AGENT, LONG_S], [OTHER, LONG_S], ['unbound', LONG_S],
    ['brief', BRIEF_S]]) {
    await kit.admin(s.base, '/spiffe/entries/create', {
      spiffeId: s.workloads.root + row[0],
      selectors: s.workloads.selectors, jwtSvidTtl: row[1] });
  }
  await kit.admin(s.base, '/xacml/create-from-template', { name: POLICY,
    template: POLICY, p_evidenceClasses: 'reversible, consequential' });
  log.debug('Leaving realm().');
}

function credentialOf(s, name) {
  log.debug('Entering credentialOf(). ' + name);
  log.debug('Leaving credentialOf().');
  return svid(s.workloads, s.workloads.root + name, s.base +
    '/oauth2/token');
}

async function bound(s, agent, name) {
  log.debug('Entering bound(). ' + name);
  const ref = s.workloads.root + name;
  const page = await s.people.admin.agent(s.agents[agent].id,
    'issueCredential', { kind: 'spiffe', ref: ref });
  const held = await kit.call('GET', s.base + '/admin-api/agents?agent=' +
    encodeURIComponent(s.agents[agent].id));
  const one = (((held.json || {}).agent || {}).credentials || [])
    .filter(function (row) {
      return row.ref === ref;
    })[0];
  assert.ok(one, held.text.slice(0, 500));
  log.debug('Leaving bound().');
  return { page: page, id: one.id, ref: ref };
}

async function scenario(s) {
  log.debug('Entering scenario().');
  await realm(s);
  await s.register(AGENT, { purpose: 'Looks after releases',
    owner: 'alice', sponsor: 'alice' });
  await s.register(OTHER, { purpose: 'Something else', owner: 'alice',
                            sponsor: 'alice' });
  const own = await bound(s, AGENT, AGENT);
  const brief = await bound(s, AGENT, 'brief');
  await bound(s, OTHER, OTHER);
  await s.step({ number: '0', say: 'An administrator registered the ' +
    'operator agent and bound it to the workload it runs in.',
  facts: { agents: [AGENT], outcome: 'done' },
  page: { who: 'admin', text: own.page, shows: [own.ref, 'spiffe'] },
  token: { none: 'Nothing was issued yet.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'agent.credential', q: s.agents[AGENT].id } });

  const terms = { scopes: ['releases.read', 'releases.deploy'],
    services: ['releases'], operations: ['releases.read', 'releases.deploy'],
    days: 1 };
  const grant = await s.grant('alice', AGENT, terms);
  await s.connect('alice', AGENT);
  s.check('Alice let it work on releases', function () {
    assert.ok(grant.id);
  });

  const shown = await credentialOf(s, AGENT);
  await s.step({ number: 1, say: 'The host asked the Workload API for the ' +
    'credential of the workload it runs, and was issued a JWT-SVID.',
  facts: { outcome: 'done' },
  token: { none: 'An SVID says which workload this is. It lets nobody in.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'spiffe.svid.issue', has: own.ref } });

  if (await s.can('takesToken')) {
    await s.can('exchanges');
    await throughGateway(s, grant, own, brief, shown);
  } else {
    await s.can('exchanges');
    await nothingToGoOn(s, shown);
  }
  log.debug('Leaving scenario().');
}

// A gateway that never sees the agent's token.
async function nothingToGoOn(s, shown) {
  log.debug('Entering nothingToGoOn().');
  const read = await run(s, READ, shown);
  s.check('a read needs no credential', function () {
    assert.ok(String(read.answer).indexOf(RUNNING) >= 0, told(read));
  });
  const said = await run(s, DEPLOY, shown);
  const tried = await deployed(s);
  notDeployed(s, 'and nothing is deployed, whatever the agent holds', said);
  await s.step({ number: 'A', say: 'The gateway called with a token of its ' +
    'own, which no run of the agent stands behind. The deployment was ' +
    'refused.',
  facts: { tool: 'releases-deploy', outcome: 'refused' },
  token: { none: 'No token for deploying was issued.' },
  received: { at: 'service:releases' },
  audit: Object.assign({ action: 'authzen.decision' },
    s.decided(AGENT, said, tried), { code: NEEDED }) });
  log.debug('Leaving nothingToGoOn().');
}

async function throughGateway(s, grant, own, brief, shown) {
  log.debug('Entering throughGateway().');
  const said = await run(s, DEPLOY, shown);
  const arrived = await deployed(s);
  s.check('the release was deployed', function () {
    assert.strictEqual(said.status, 'done', told(said));
    assert.ok(arrived, 'the tool never ran: ' + told(said));
  });
  const facts10 = { person: 'alice', outcome: 'done',
                    scopes: ['releases.read', 'releases.deploy'] };
  const token = s.tokenFor(said, 'releases');
  await s.step({ number: 2, say: 'The agent exchanged Alice\'s token for ' +
    'one for the gateway, and showed the credential of its workload as the ' +
    'actor token. Iya-STS checked that it is this agent\'s.',
  facts: Object.assign({ agents: [AGENT], audience: 'gateway',
                         delegation: grant.id }, facts10),
  token: token, received: { none: 'The token is for the gateway.' },
  audit: { action: 'agent.workload', agent: AGENT, has: own.ref } });
  const session = await kit.call('GET', s.base + '/admin-api/agent-' +
    'sessions?session=' + encodeURIComponent(token.sessionId));
  s.check('the agent\'s session says what was shown', function () {
    const row = (session.json || {}).session || {};
    assert.strictEqual(row.workload, own.ref, session.text.slice(0, 500));
    assert.ok(Date.parse(row.workloadExpiresAt) > Date.now());
  });
  const acting = s.acting(AGENT);
  const carried = Object.assign({}, facts10, { agents: acting,
    audience: 'releases', delegation: grant.onward, tool: 'releases-deploy',
    scopes: s.carries(AGENT, 'releases-deploy') });
  await s.step({ number: 3, say: 'The gateway exchanged that token for one ' +
    'for the release service. It showed no credential of the agent\'s: its ' +
    'session goes on from the agent\'s, which has it.',
  facts: carried, token: 'received', received: { at: 'service:releases' },
  audit: { action: 'agent.session.opened',
           session: arrived.claims.sessionId } });
  await s.step({ number: 4, say: 'The release service asked Iya-STS, which ' +
    'found the credential in the run, and deployed the release.',
  facts: carried, token: 'received',
  received: { at: 'service:releases', arguments: { release: '42' } },
  audit: Object.assign({ action: 'authzen.decision' },
    s.decided(AGENT, said, arrived)) });
  await refusals(s, brief, own, shown);
  log.debug('Leaving throughGateway().');
}

// The same agent, delegation and task, and something wrong with what it shows.
async function refusals(s, brief, own, shown) {
  log.debug('Entering refusals().');
  const bare = await run(s, DEPLOY);
  const tried = await deployed(s);
  notDeployed(s, 'without the credential nothing is deployed', bare);
  await s.step({ number: 'A', say: 'The agent asked for the same deployment ' +
    'and showed no credential. Nothing was deployed.',
  facts: { tool: 'releases-deploy', outcome: 'refused' },
  token: { none: 'No token for deploying was issued.' },
  received: { at: 'service:releases' },
  audit: Object.assign({ action: 'authzen.decision' },
    s.decided(AGENT, bare, tried), { code: NEEDED }) });
  const read = await run(s, READ);
  s.check('a read needs none', function () {
    assert.ok(String(read.answer).indexOf(RUNNING) >= 0, told(read));
  });

  for (const row of [['another agent\'s credential', OTHER],
    ['one bound to nobody', 'unbound']]) {
    const taken = await run(s, READ, await credentialOf(s, row[1]));
    s.check('with ' + row[0] + ' the agent is issued nothing', function () {
      assert.strictEqual(s.tokenFor(taken, 'releases'), null, told(taken));
      assert.strictEqual(taken.steps[0].error, 'invalid_grant', told(taken));
    });
  }

  await s.fault('service:releases', 'cut-off');
  const cut = await run(s, DEPLOY, shown);
  await s.fault('service:releases', '');
  notDeployed(s, 'a service that cannot ask the realm deploys nothing', cut);

  // It runs out while the run waits. The token is still good.
  const short = await credentialOf(s, 'brief');
  const by = Date.now() + BRIEF_S * 1000;
  const waits = await run(s, DEPLOY, short, { pauseAfter: 0 });
  s.check('a run waits', function () {
    assert.strictEqual(waits.status, 'waiting', told(waits));
    assert.ok(Date.now() < by, 'the run took longer than the credential');
  });
  await new Promise(function (resolve) {
    setTimeout(resolve, Math.max(0, by - Date.now()) + 1500);
  });
  notDeployed(s, 'the credential ran out in the middle of the run, and ' +
    'nothing is deployed', await s.goOn(AGENT, waits));

  const going = await run(s, DEPLOY, shown, { pauseAfter: 0 });
  s.check('another run waits, with a credential that lasts', function () {
    assert.strictEqual(going.status, 'waiting', told(going));
  });
  const page = await s.people.admin.agent(s.agents[AGENT].id,
    'suspendCredential', {}, { credential: own.id });
  const picture = await s.people.admin.screenshot();
  const stopped = await s.goOn(AGENT, going);
  notDeployed(s, 'nothing is deployed once it is suspended', stopped);
  await s.step({ number: 'B', say: 'An administrator suspended the ' +
    'credential while a run was going on. The run could deploy nothing, ' +
    'with the token it already had.',
  facts: { agents: [AGENT], tool: 'releases-deploy', outcome: 'refused' },
  page: { who: 'admin', text: page, picture: picture, shows: [own.ref] },
  token: { none: 'It asked for no other.' },
  received: { at: 'service:releases' },
  audit: { action: 'agent.credential', q: s.agents[AGENT].id,
           outcome: 'success' } });
  await s.people.admin.agent(s.agents[AGENT].id, 'activateCredential', {},
                             { credential: own.id });
  const again = await run(s, DEPLOY, shown);
  s.check('made active, the next run deploys', function () {
    assert.ok(again.steps.some(function (one) {
      return one.step === 'call' && one.ok;
    }), told(again));
  });

  // It says who the workload is, and lets nobody do anything.
  await s.people.alice.delegation(s.grants[AGENT].id, 'revoke');
  const alone = await run(s, READ, shown);
  s.check('with no delegation a valid credential gets nothing', function () {
    assert.strictEqual(s.tokenFor(alone, 'releases'), null, told(alone));
  });
  log.debug('Leaving refusals().');
}

async function main() {
  log.debug('Entering main().');
  const api = BASE + '/admin-api';
  if (process.env.STS_SPIFFE_WORKLOAD_URL ||
      String(process.env.STS_TEST_UNPUBLISHED || '').split(',')
        .indexOf('spiffe') >= 0) {
    declineToRun(log, 'this deployment does not serve a realm\'s Workload ' +
      'API to this job over TCP.');
    log.debug('Leaving main(). Skipped.');
    return;
  }
  // A named address of the service, where it is on every address.
  const host = String(await facts.setting(api, 'spiffe.grpcHost') || '');
  served = host && !/^(0\.0\.0\.0|::|\[::\])$/.test(host) ? host
    : (await dns.promises.lookup(new URL(BASE).hostname, { family: 4 }))
      .address;
  await e2e.play({ name: 'workload', paper: '14.10',
    title: 'Workload evidence is required',
    needs: ['takesToken', 'exchanges', 'asksAuthzen', 'model',
            'modelTakesToken'], world: WORLD, run: scenario });
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
