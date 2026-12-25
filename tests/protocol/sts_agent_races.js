// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_races.js
//
// ===========================================================================
// ACTS ON ONE AGENT AT ONCE (#3028).
//
// Every act rewrites the agent's whole entry, and where requests are spread
// over workers or nodes, two of them decide on the same copy of it. Whatever
// was answered as done must still be there afterwards.
//
// 1. New credentials, attestations, changed texts and a suspend at once:
//    each one accepted is stored, the agent is suspended and no credential
//    of it is active.
// 2. A revoke among resumes: revoked, and it stays so.
// 3. A credential revoked among activations: revoked.
// 4. A suspend beside a restriction: suspended, and where the restriction
//    was accepted, resumed to restricted.
// 5. One credential reference for six agents, asked for at the nodes
//    `STS_TEST_NODE_URLS` names in turn: one agent has it and the others are
//    told. Revoked, it is another's at once. In another realm it is another
//    reference, bound there at the same moment.
//
// Only what holds in any order is asserted, so the job is right on one
// process too. `tests/agent_register_races.js` arranges the order itself.
// `local: true`: the register is ours.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_races',
  level: process.env.LOG_LEVEL || 'info' });

const BASE = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = 'agr' + STAMP;
const SITE = BASE + '/realm/' + REALM;
const SECOND = REALM + '2';
const OWNER = 'agr-o-' + STAMP;
const FUTURE = '2099-01-01T00:00:00Z';
const ROUNDS = 6;
const AGENTS = 6;
const SITES = String(process.env.STS_TEST_NODE_URLS || BASE).split(',')
  .map(function (one) {
    return one.trim().replace(/\/+$/, '');
  }).filter(Boolean).map((one) => one + '/realm/' + REALM);
const job = kit.counter(log);
// The agent of the other realm.
let away = '';

function act(action, body, site) {
  log.debug('Entering act(). ' + action);
  log.debug('Leaving act().');
  return kit.call('POST', (site || SITE) + '/admin-api/agents/' + action,
                  body);
}

function accepted(r) {
  log.debug('Entering accepted().');
  log.debug('Leaving accepted().');
  return r.status === HttpStatus.OK && r.json.ok === true;
}

async function agentOf(id) {
  log.debug('Entering agentOf().');
  const r = await kit.call('GET', SITE + '/admin-api/agents?agent=' + id);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving agentOf().');
  return r.json.agent;
}

// The agent once `ready` says every node has it, and as it is after that.
async function settled(id, ready) {
  log.debug('Entering settled().');
  let last = await agentOf(id);
  for (let i = 0; i < 50 && !ready(last); i += 1) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 200);
    });
    last = await agentOf(id);
  }
  log.debug('Leaving settled().');
  return last;
}

function workload(name) {
  log.debug('Entering workload().');
  log.debug('Leaving workload().');
  return { kind: 'spiffe',
           ref: 'spiffe://example.test/' + name + '/' + STAMP };
}

async function active(name) {
  log.debug('Entering active(). ' + name);
  const made = await kit.admin(SITE, '/agents/create', { owner: OWNER,
    sponsor: OWNER, purpose: name });
  const id = made.agent.id;
  await kit.admin(SITE, '/agents/activate', { id: id });
  const held = await kit.admin(SITE, '/agents/issueCredential',
    Object.assign({ id: id }, workload(name)));
  log.debug('Leaving active().');
  return { id: id, credential: held.agent.credentials[0].id };
}

async function everything(round) {
  log.debug('Entering everything(). ' + round);
  const a = await active('all-' + round);
  const issues = [1, 2, 3, 4].map(function (i) {
    return act('issueCredential', Object.assign({ id: a.id },
      workload('new-' + round + '-' + i)));
  });
  const attests = [1, 2, 3, 4].map(function (i) {
    return act('attestWorkload', { id: a.id, credential: a.credential,
      attestation: 'race-' + round + '-' + i + '-' + STAMP,
      expiresAt: FUTURE });
  });
  const text = act('update', { id: a.id, description: 'said ' + round });
  const suspend = act('suspend', { id: a.id });
  const issued = await Promise.all(issues);
  const attested = await Promise.all(attests);
  const said = await text;
  const stopped = await suspend;
  const last = await settled(a.id, function (x) {
    return x.lifecycle === 'suspended' && x.credentials.length === 5 &&
      x.attestations.length === 4;
  });
  job.check('1. round ' + round + ': what was accepted is stored, and the ' +
    'agent is suspended with nothing active', function () {
    [stopped, said].concat(issued, attested).forEach(function (r) {
      assert.ok(accepted(r), r.status + ' ' + r.text.slice(0, 300));
    });
    const shown = JSON.stringify(last).slice(0, 2000);
    assert.strictEqual(last.lifecycle, 'suspended', shown);
    assert.strictEqual(last.description, 'said ' + round, shown);
    assert.strictEqual(last.credentials.length, 5, shown);
    assert.strictEqual(last.attestations.length, 4, shown);
    assert.ok(last.credentials.every(function (one) {
      return one.status !== 'active' && one.usable === false;
    }), shown);
  });
  await kit.admin(SITE, '/agents/resume', { id: a.id });
  const resumed = await settled(a.id, function (x) {
    return x.lifecycle === 'active';
  });
  job.check('1. round ' + round + ': and it is resumed afterwards',
    function () {
      assert.strictEqual(resumed.lifecycle, 'active');
    });
  log.debug('Leaving everything().');
}

async function revoked(round) {
  log.debug('Entering revoked(). ' + round);
  const a = await active('end-' + round);
  await kit.admin(SITE, '/agents/suspend', { id: a.id });
  const answers = await Promise.all(['resume', 'revoke', 'resume', 'resume']
    .map(function (action) {
      return act(action, { id: a.id });
    }));
  const last = await settled(a.id, function (x) {
    return x.lifecycle === 'revoked';
  });
  const again = await act('resume', { id: a.id });
  job.check('2. round ' + round + ': a revoke among resumes stands',
    function () {
      assert.ok(accepted(answers[1]), answers[1].text.slice(0, 300));
      assert.strictEqual(last.lifecycle, 'revoked');
      assert.ok(last.credentials.every(function (one) {
        return one.status === 'revoked';
      }), JSON.stringify(last.credentials));
      assert.strictEqual(again.status, HttpStatus.BAD_REQUEST);
    });
  const b = await active('credential-' + round);
  const body = { id: b.id, credential: b.credential };
  await kit.admin(SITE, '/agents/suspendCredential', body);
  const moved = await Promise.all(['activateCredential', 'revokeCredential',
    'activateCredential'].map(function (action) {
    return act(action, body);
  }));
  const after = await settled(b.id, function (x) {
    return x.credentials[0].status === 'revoked';
  });
  job.check('3. round ' + round + ': a credential revoked among ' +
    'activations is revoked', function () {
    assert.ok(accepted(moved[1]), moved[1].text.slice(0, 300));
    assert.strictEqual(after.credentials[0].status, 'revoked');
    assert.strictEqual(after.lifecycle, 'active');
  });
  log.debug('Leaving revoked().');
}

async function tightened(round) {
  log.debug('Entering tightened(). ' + round);
  const a = await active('tight-' + round);
  // Whichever is decided second sees the other, or does not.
  const pair = round % 2 ? ['suspend', 'restrict'] : ['restrict', 'suspend'];
  const answers = await Promise.all(pair.map(function (action) {
    return act(action, { id: a.id });
  }));
  const limited = accepted(answers[pair.indexOf('restrict')]);
  const last = await settled(a.id, function (x) {
    return x.lifecycle === 'suspended';
  });
  await kit.admin(SITE, '/agents/resume', { id: a.id });
  const want = limited ? 'restricted' : 'active';
  const after = await settled(a.id, function (x) {
    return x.lifecycle === want;
  });
  job.check('4. round ' + round + ': a suspend beside a restriction ' +
    'stands, and a resume lifts no restriction', function () {
    assert.ok(accepted(answers[pair.indexOf('suspend')]));
    assert.strictEqual(last.lifecycle, 'suspended');
    assert.strictEqual(after.lifecycle, want);
  });
  log.debug('Leaving tightened().');
}

async function oneReference(round) {
  log.debug('Entering oneReference(). ' + round);
  const shared = workload('shared-' + round);
  const agents = [];
  for (let i = 0; i < AGENTS; i += 1) {
    agents.push(await active('shared-' + round + '-' + i));
  }
  const bind = (one, i) => act('issueCredential',
    Object.assign({ id: one.id }, shared), SITES[i % SITES.length]);
  const elsewhere = kit.call('POST', BASE + '/realm/' + SECOND +
    '/admin-api/agents/issueCredential',
    Object.assign({ id: away }, shared));
  const answers = await Promise.all(agents.map(bind));
  const there = await elsewhere;
  const holding = async function () {
    const out = [];
    for (const one of agents) {
      const found = (await agentOf(one.id)).credentials.filter((cred) =>
        cred.ref === shared.ref && cred.status !== 'revoked');
      if (found.length) {
        out.push({ id: one.id, credential: found[0].id });
      }
    }
    return out;
  };
  const held = await holding();
  const shown = answers.map((r) => r.status + ' ' + r.text.slice(0, 200))
    .join(' | ');
  job.check('5. round ' + round + ': one reference is one agent\'s, and the ' +
    'others are told', function () {
    assert.strictEqual(answers.filter(accepted).length, 1, shown);
    assert.ok(answers.every((r) => accepted(r) ||
      ([HttpStatus.BAD_REQUEST, HttpStatus.SERVICE_UNAVAILABLE]
        .includes(r.status) && !!(r.json.errors || [])[0] &&
       r.text.indexOf('STS-') < 0)), shown);
    assert.deepStrictEqual(held.map((one) => one.id),
      [agents[answers.findIndex(accepted)].id], shown);
  });
  job.check('5. round ' + round + ': and it is free in another realm',
    function () {
      assert.ok(accepted(there), there.status + ' ' +
                there.text.slice(0, 300));
    });
  await kit.admin(SITE, '/agents/revokeCredential', held[0]);
  const next = agents.findIndex((one) => one.id !== held[0].id);
  const again = await bind(agents[next], next + 1);
  job.check('5. round ' + round + ': revoked, it is another\'s at once',
    function () {
      assert.ok(accepted(again), again.status + ' ' +
                again.text.slice(0, 300));
    });
  log.debug('Leaving oneReference().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(BASE, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent races (#3028)',
    overrides: { 'mail.transport': 'off' } });
  await registry.ensurePerson(SITE, OWNER, 'Race-' + STAMP + '-9a!B');
  await kit.admin(BASE, '/realms/create', { id: SECOND,
    domain: SECOND + '.example.net', name: 'agent races, the other (#3028)',
    overrides: { 'mail.transport': 'off' } });
  const other = BASE + '/realm/' + SECOND;
  await registry.ensurePerson(other, OWNER, 'Race-' + STAMP + '-9a!B');
  away = (await kit.admin(other, '/agents/create', { owner: OWNER,
    sponsor: OWNER, purpose: 'the other realm\'s' })).agent.id;
  await kit.admin(other, '/agents/activate', { id: away });
  for (let round = 0; round < ROUNDS; round += 1) {
    await everything(round);
    await revoked(round);
    await tightened(round);
    await oneReference(round);
  }
  assert.strictEqual(job.checks, ROUNDS * 8);
  // Kept when a check failed, to be looked at.
  await kit.admin(BASE, '/realms/remove', { id: REALM });
  await kit.admin(BASE, '/realms/remove', { id: SECOND });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
