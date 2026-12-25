// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_watch.js
//
// ===========================================================================
// THE REVIEW, THE PAUSE RULES AND THE SHUTDOWN DRILL OF AN AGENT (#3028,
// section 23), through the real registers and policies. Each section runs in
// a trust realm of its own. `tests/protocol/sts_agent_governance.js` sees the
// same over HTTP.
//
//   1. how a pause rule is written; a stored one nobody can read refuses the
//      agent, and stops nothing by itself
//   2. each rule stops an agent once and is named, when two nodes look at
//      the same moment; quarantine comes before suspension, and an agent
//      somebody resumed starts to count again
//   3. a review is announced once before it is due and once after, by two
//      nodes together
//   4. a review answers for each live delegation, only takes away, and is
//      somebody else's than the owner's
//   5. a drill suspends, times the doors and restores what it took; one that
//      is cut off, or that somebody overtook, leaves the agent stopped
//   6. a run of either job reads the agents it has something to do for, and
//      not the realm's; many refusals are one row
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');
const PauseRules = require('../common/agent_pause_rules');

const log = require('bunyan').createLogger({ name: 'agent_watch',
  level: process.env.LOG_LEVEL || 'info' });

const DAY = 24 * 60 * 60 * 1000;
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };

function codeOf(result) {
  log.debug('Entering codeOf().');
  log.debug('Leaving codeOf().');
  return require('../common/error_codes').codeOf(result) || '';
}

function view(k, id) {
  log.debug('Entering view().');
  log.debug('Leaving view().');
  return k.agents.list({ agent: id }).agent;
}

// Writes part of an agent's governance as time would have left it.
function put(k, id, part) {
  log.debug('Entering put().');
  const held = k.agents.one(id);
  world.must({ ok: k.agents.write(Object.assign({}, held, {
    governance: Object.assign({}, held.governance, part) })) }, 'write');
  log.debug('Leaving put().');
}

function update(k, id, body) {
  log.debug('Entering update().');
  log.debug('Leaving update().');
  return world.must(k.agents.act('update', Object.assign({ id: id }, body),
                                 ADMIN), 'update').agent;
}

// The job as two nodes run it at one moment.
async function twice(name) {
  log.debug('Entering twice(). ' + name);
  const { AgentWatch } = require('../common/agent_watch');
  const out = await Promise.all([new AgentWatch()[name](),
                                 new AgentWatch()[name]()]);
  log.debug('Leaving twice().');
  return out;
}

function lines(t, k) {
  log.debug('Entering lines().');
  t.log.info('=== 1. the rules ===');
  ['suspend:risk', 'quarantine:refusals=1/60', 'suspend:review',
    'suspend:review=14', 'quarantine:drill=90'].forEach(function (line) {
    t.equal(JSON.stringify(PauseRules.take([line])), JSON.stringify([line]),
            '1. ' + line);
  });
  [['stop:risk'], ['suspend:risk=LOW'], ['suspend:refusals=0/60'],
    ['suspend:refusals=5/59'], ['suspend:drill'], ['suspend:drill=0'],
    ['suspend:risk', 'suspend:risk'], [7],
    ['suspend:review', 'suspend:review=3']].forEach(function (list) {
    t.equal(PauseRules.take(list), null, '1. not ' + JSON.stringify(list));
  });
  const w = world.ready(k);
  t.equal(codeOf(k.agents.act('update', { id: w.agent.id,
    pauseRules: ['suspend:maybe'] }, ADMIN)), 'STS-AGENT-0007',
  '1. one that is not a rule is not stored');
  t.equal(world.ask(k, w.agent.urn).code, '', '1. fixture: it may act');
  put(k, w.agent.id, { pauseRules: ['suspend:maybe'] });
  const said = world.ask(k, w.agent.urn);
  t.check(said.permit !== true && !!said.code,
    '1. a stored one nobody can read refuses it', JSON.stringify(said.code));
  log.debug('Leaving lines().');
}

// One agent with one rule, met by `meet`: stopped once by two nodes.
async function met(t, k, rule, state, meet) {
  log.debug('Entering met(). ' + rule);
  const w = world.ready(k);
  update(k, w.agent.id, { pauseRules: [rule] });
  await twice('pause');
  t.equal(view(k, w.agent.id).lifecycle, 'active', '2. ' + rule +
    ' is not met');
  await meet(w);
  const ran = await twice('pause');
  const now = view(k, w.agent.id);
  t.equal(ran[0].stopped + ran[1].stopped, 1, '2. ' + rule + ' stops it ' +
    'once, by two nodes');
  t.equal(now.lifecycle, state, '2. ' + rule + ': ' + state);
  t.check(String(now.lifecycleChange.reason).indexOf(rule) >= 0,
    '2. and the record names it', JSON.stringify(now.lifecycleChange));
  const again = await twice('pause');
  t.equal(again[0].stopped + again[1].stopped, 0, '2. and not again');
  log.debug('Leaving met().');
  return w;
}

async function refusedTimes(w, times) {
  log.debug('Entering refusedTimes(). ' + times);
  for (let i = 0; i < times; i += 1) {
    const got = await world.exchange(w, { audiences: ['https://no.example'],
      resources: ['https://no.example'] });
    if (!got.refused) {
      throw new Error('fixture: the exchange was not refused');
    }
  }
  log.debug('Leaving refusedTimes().');
}

// A rule about the risk, over the assessments themselves.
async function risks(t, k) {
  log.debug('Entering risks().');
  const score = (w, value) => world.must(k.facts.record({
    subject: w.agent.urn, score: value, source: 'administrator',
    settles: true, by: 'a-tester' }), 'an assessment');
  const state = (w) => view(k, w.agent.id).lifecycle;
  const act = (w, action) => world.must(k.agents.act(action,
    { id: w.agent.id }, ADMIN), action);
  const ruled = function (rules) {
    log.debug('Entering ruled().');
    const w = world.ready(k);
    update(k, w.agent.id, { pauseRules: rules });
    log.debug('Leaving ruled().');
    return w;
  };
  let given = null;
  const w = await met(t, k, 'suspend:risk', 'suspended', async function (one) {
    score(one, 3);
    await twice('pause');
    t.equal(state(one), 'active', '2. MEDIUM is not HIGH');
    given = score(one, 10);
  });
  t.check(view(k, w.agent.id).lifecycleChange.reason
    .endsWith(given.assessmentId), '2. nor which assessment it was');
  act(w, 'resume');
  await twice('pause');
  t.equal(state(w), 'active', '2. resumed over an assessment, it is not ' +
    'stopped for the same one');
  score(w, 10);
  await twice('pause');
  t.equal(state(w), 'suspended', '2. and is for the next');
  const both = ruled(['suspend:risk', 'quarantine:risk']);
  score(both, 10);
  await twice('pause');
  t.equal(state(both), 'quarantined', '2. of two consequences the firmer one');
  const limited = ruled(['suspend:risk']);
  act(limited, 'restrict');
  score(limited, 10);
  await twice('pause');
  t.equal(state(limited), 'suspended', '2. a rule stops a restricted agent ' +
    'too');
  act(limited, 'resume');
  t.equal(state(limited), 'restricted', '2. and resuming it does not lift ' +
    'the restriction');
  const marked = ruled(['suspend:risk']);
  score(marked, 0);
  world.must(k.facts.compromise({ subject: marked.agent.urn }), 'a mark');
  await twice('pause');
  t.equal(state(marked), 'suspended', '2. a compromise mark meets it at a ' +
    'score of 0');
  act(marked, 'resume');
  await twice('pause');
  t.equal(state(marked), 'suspended', '2. for as long as it is on');
  const unknown = ruled(['suspend:risk']);
  world.must(k.agents.act('setUnassessedRisk', { id: unknown.agent.id,
    risk: 'refuse' }, 'the-admin'), 'its own');
  t.equal(world.ask(k, unknown.agent.urn).permit, false,
    '2. fixture: an agent nobody assessed is refused');
  await twice('pause');
  t.equal(state(unknown), 'active', '2. and is not one of a HIGH risk');
  const dark = ruled(['suspend:risk']);
  score(dark, 10);
  const real = k.facts.standing;
  k.facts.standing = function () {
    throw new Error('the register is down');
  };
  try {
    await twice('pause');
  } finally {
    k.facts.standing = real;
  }
  t.equal(state(dark), 'active', '2. a fact nobody can read stops nothing');
  log.debug('Leaving risks().');
}

async function pauses(t, k) {
  log.debug('Entering pauses().');
  t.log.info('=== 2. each rule ===');
  const past = new Date(Date.now() - 20 * DAY).toISOString();
  const counted = await met(t, k, 'suspend:refusals=3/3600', 'suspended',
    async function (w) {
      await refusedTimes(w, 2);
      await twice('pause');
      t.equal(view(k, w.agent.id).lifecycle, 'active',
        '2. two refusals of three stop nothing');
      await refusedTimes(w, 1);
    });
  world.must(k.agents.act('resume', { id: counted.agent.id }, ADMIN),
             'resume');
  await twice('pause');
  t.equal(view(k, counted.agent.id).lifecycle, 'active',
    '2. a resumed agent starts to count again');
  await met(t, k, 'quarantine:review=14', 'quarantined', async function (w) {
    put(k, w.agent.id, { review: JSON.stringify({ everyDays: 30,
      due: new Date(Date.now() - 13 * DAY).toISOString(), told: '',
      last: null }) });
    await twice('pause');
    t.equal(view(k, w.agent.id).lifecycle, 'active',
      '2. thirteen days overdue is not fourteen');
    put(k, w.agent.id, { review: JSON.stringify({ everyDays: 30, due: past,
      told: '', last: null }) });
  });
  await met(t, k, 'suspend:drill=10', 'suspended', async function (w) {
    put(k, w.agent.id, { drill: JSON.stringify({ id: 'd', at: past, by: 'x',
      from: 'active', state: 'restored', longestMs: 1, doors: [],
      completedAt: past }) });
  });
  await risks(t, k);
  log.debug('Leaving pauses().');
}

async function reminders(t, k) {
  log.debug('Entering reminders().');
  t.log.info('=== 3. the review is due ===');
  const w = world.ready(k);
  const notices = require('../common/agent_notices');
  const mine = () => notices.list(w.owner.name).filter((one) =>
    one.kind === 'review-due').length;
  update(k, w.agent.id, { reviewEveryDays: 30 });
  const review = view(k, w.agent.id).review;
  t.check(review.everyDays === 30 && review.overdue === false &&
    Math.abs(Date.parse(review.due) - Date.now() - 30 * DAY) < 60000,
  '3. an interval dates the next one', JSON.stringify(review));
  await twice('reviews');
  t.equal(mine(), 0, '3. thirty days before it nobody is told');
  for (const [days, stage] of [[10, 'reminded'], [-1, 'overdue']]) {
    put(k, w.agent.id, { review: JSON.stringify({ everyDays: 30,
      due: new Date(Date.now() + days * DAY).toISOString(),
      told: days < 0 ? 'reminded' : '', last: null }) });
    const before = mine();
    const ran = await twice('reviews');
    t.equal(ran[0][stage] + ran[1][stage], 1, '3. ' + stage + ' once, by ' +
      'two nodes');
    t.equal(mine() - before, 1, '3. and the owner has one notice');
    const again = await twice('reviews');
    t.equal(again[0][stage] + again[1][stage], 0, '3. and not again');
  }
  t.check(view(k, w.agent.id).review.overdue === true &&
    view(k, w.agent.id).lifecycle === 'active',
  '3. an overdue review by itself stops nothing');
  log.debug('Leaving reminders().');
}

async function reviews(t, k) {
  log.debug('Entering reviews().');
  t.log.info('=== 4. the answer ===');
  const w = world.ready(k, { operations: ['read', 'archive'] });
  const id = w.agent.id;
  const second = world.grant(k, world.person(k, 'second').dn, w.agent.urn);
  update(k, id, { reviewEveryDays: 30 });
  put(k, id, { review: JSON.stringify({ everyDays: 30,
    due: new Date(Date.now() - DAY).toISOString(), told: 'overdue',
    last: null }) });
  const send = (body, actor) => k.agents.act('review',
    Object.assign({ id: id }, body), actor || ADMIN);
  const confirm = (one) => ({ id: one, answer: 'confirm' });
  const rows = [[{ answer: 'confirm', delegations: [
    confirm(w.relationship)] }, 'STS-AGENT-0722', 'one that is left out'],
  [{ answer: 'confirm', delegations: [confirm(w.relationship),
    confirm(second.id), confirm('other')] }, 'STS-AGENT-0722',
  'one that is not the agent\'s'],
  [{ answer: 'yes', delegations: [] }, 'STS-AGENT-0721', 'another word'],
  [{ answer: 'confirm', delegations: [confirm(second.id), {
    id: w.relationship, answer: 'narrow',
    operations: ['read', 'shred'] }] }, 'STS-AGENT-0073',
  'one that adds an operation']];
  for (const [body, code, what] of rows) {
    const said = await send(body);
    t.check(said.ok === false && codeOf(said) === code, '4. refused: ' +
      what, JSON.stringify([codeOf(said), said.errors]));
  }
  const administration = require('../common/agent_administration');
  const owner = administration.fromPortal({ username: w.owner.name });
  owner.standing = ['administrator'];
  owner.door = 'admin-api';
  t.equal(codeOf(await send({ answer: 'confirm', delegations: [
    confirm(w.relationship), confirm(second.id)] }, owner)),
  'STS-AGENT-0720', '4. the owner does not review it, an administrator too');
  t.check(view(k, id).review.overdue === true, '4. and it is still due');
  const both = await Promise.all([1, 2].map(() => send({ answer: 'narrow',
    note: 'less', delegations: [{ id: w.relationship, answer: 'narrow',
      operations: ['read'] }, { id: second.id, answer: 'end' }] })));
  t.equal(both.filter((one) => one.ok === true).length, 1,
    '4. of two at once one is recorded: ' + both.map(codeOf).join());
  const now = view(k, id);
  t.check(now.lifecycle === 'restricted' && now.review.overdue === false &&
    now.review.last.answer === 'narrow' && now.review.last.note === 'less' &&
    now.review.last.by === ADMIN.name,
  '4. the agent is restricted and the next one dated',
  JSON.stringify(now.review));
  const kept = k.delegations.read(w.relationship).relationship;
  t.check(kept.operations.join() === 'read' && kept.status === 'active',
    '4. the first delegation lost an operation', JSON.stringify(kept));
  t.equal(k.delegations.read(second.id).relationship.status, 'revoked',
    '4. and the second ended');
  // Two that change nothing, so that only the claim tells them apart.
  const w2 = world.ready(k);
  const same = await Promise.all([1, 2].map(() => k.agents.act('review',
    { id: w2.agent.id, answer: 'confirm',
      delegations: [confirm(w2.relationship)] }, ADMIN)));
  t.equal(same.map(codeOf).sort().join(), ',STS-AGENT-0723',
    '4. of two that only confirm at once one is recorded');
  log.debug('Leaving reviews().');
}

function shape(k, w) {
  log.debug('Entering shape().');
  const now = view(k, w.agent.id);
  log.debug('Leaving shape().');
  return JSON.stringify([now.lifecycle, now.effectiveLifecycle,
    now.credentials.map((one) => one.status),
    k.delegations.read(w.relationship).relationship.status]);
}

// The request that runs a drill is answered after it, and another process
// hears of a write when the store holds it. So each half is stored by itself.
async function drillStored(t, k, caller) {
  log.debug('Entering drillStored().');
  const writeScope = require('../persistence/write_scope');
  const { AgentDrills } = require('../common/agent_drills');
  const run = async function (failsAt) {
    log.debug('Entering run(). ' + failsAt);
    const w = world.ready(k);
    const seen = [];
    writeScope.setCommitter(async function () {
      seen.push('stored ' + view(k, w.agent.id).lifecycle);
      return { failed: seen.length === failsAt ? ['the store is away'] : [],
               lost: [] };
    });
    const drill = new AgentDrills({ wait: async function () {
      seen.push('held');
      await new Promise((resolve) => setTimeout(resolve, 1000));
    } });
    let said = null;
    try {
      await writeScope.unit('POST /admin-api/agents/runDrill',
        async function () {
          said = await drill.run(k.agents.one(w.agent.id), { seconds: 1 },
                                 caller);
          seen.push('answered');
        });
    } finally {
      writeScope.setCommitter(null);
    }
    log.debug('Leaving run().');
    return codeOf(said) + ' ' + seen.filter((one, i) =>
      one !== seen[i - 1]).join();
  };
  t.equal(await run(0), ' stored suspended,held,stored active,answered',
    '5. the suspension is stored before the agent is held, and the ' +
    'restoration before the answer');
  t.equal(await run(1), 'STS-AGENT-0006 stored suspended,answered',
    '5. one whose suspension is not stored is not run');
  t.equal(await run(3), 'STS-AGENT-0727 stored suspended,held,' +
    'stored active,answered',
    '5. one whose restoration is not stored says so');
  log.debug('Leaving drillStored().');
}

async function drills(t, k) {
  log.debug('Entering drills().');
  t.log.info('=== 5. the drill ===');
  const { AgentDrills } = require('../common/agent_drills');
  for (const state of ['active', 'restricted']) {
    const w = world.ready(k);
    if (state === 'restricted') {
      world.must(k.agents.act('restrict', { id: w.agent.id }, ADMIN), 'act');
      // That ended its session, and AuthZEN asks for a live one.
      world.session(k, w.agent.urn, w.relationship);
    }
    const before = shape(k, w);
    const both = await Promise.all([1, 2].map(() => k.agents.act('runDrill',
      { id: w.agent.id, seconds: 0 }, ADMIN)));
    t.equal(both.map(codeOf).sort().join(), ',STS-AGENT-0725',
      '5. of two at once one runs');
    const drill = view(k, w.agent.id).lastDrill;
    t.check(drill.state === 'restored' && drill.by === ADMIN.name &&
      typeof drill.longestMs === 'number' && ['token endpoint, client',
      'token endpoint, delegation', 'introspection', 'AuthZEN']
      .every((name) => drill.doors.some((one) =>
        one.door.indexOf(name) === 0 && typeof one.ms === 'number')),
    '5. every door refused, and when', JSON.stringify(drill));
    t.equal(shape(k, w), before, '5. an agent that was ' + state +
      ' is as it was');
  }

  const cut = world.ready(k);
  const caller = require('../common/agent_administration').describe({
    name: ADMIN.name, realm: 'default', kind: 'person',
    standing: ['administrator'] });
  const run = (w, wait) => new AgentDrills({ wait: wait }).run(
    k.agents.one(w.agent.id), { seconds: 1 }, caller);
  let problem = '';
  try {
    await run(cut, () => Promise.reject(new Error('the node stopped')));
  } catch (e) {
    log.debug('Caught in drills(): ' + e.message);
    problem = e.message;
  }
  const left = view(k, cut.agent.id);
  t.check(problem === 'the node stopped' && left.lifecycle === 'suspended' &&
    left.lastDrill.state === 'running',
  '5. one that is cut off leaves it suspended', JSON.stringify(left.lastDrill));
  put(k, cut.agent.id, { drill: JSON.stringify(Object.assign({},
    left.lastDrill, { at: new Date(Date.now() - DAY).toISOString() })) });
  t.equal(view(k, cut.agent.id).lastDrill.state, 'unfinished',
    '5. and says so');

  const taken = world.ready(k);
  const said = await run(taken, async function () {
    if (view(k, taken.agent.id).lifecycle === 'suspended') {
      world.must(k.agents.act('quarantine', { id: taken.agent.id }, ADMIN),
                 'quarantine');
    }
  });
  t.check(codeOf(said) === 'STS-AGENT-0727' &&
    view(k, taken.agent.id).lifecycle === 'quarantined' &&
    view(k, taken.agent.id).lastDrill.state === 'not-restored',
  '5. what somebody else stopped meanwhile stays stopped',
  JSON.stringify(said));

  const lost = world.ready(k);
  const real = k.agents.resumeDelegation;
  k.agents.resumeDelegation = () => ({ ok: false, errors: ['no'] });
  try {
    t.equal(codeOf(await k.agents.act('runDrill', { id: lost.agent.id,
      seconds: 0 }, ADMIN)), 'STS-AGENT-0727',
    '5. one that cannot give a delegation back says so');
  } finally {
    k.agents.resumeDelegation = real;
  }
  t.equal(view(k, lost.agent.id).lifecycle, 'suspended',
    '5. and the agent is suspended');
  t.equal(codeOf(await k.agents.act('runDrill', { id: lost.agent.id },
    ADMIN)), 'STS-AGENT-0726', '5. a stopped agent has no drill');
  t.equal(codeOf(await k.agents.act('runDrill', { id: lost.agent.id,
    seconds: 31 }, ADMIN)), 'STS-AGENT-0007', '5. nor one of 31 seconds');
  await drillStored(t, k, caller);
  log.debug('Leaving drills().');
}

async function costs(t, k) {
  log.debug('Entering costs().');
  t.log.info('=== 6. what a run reads ===');
  const { AgentRefusals } = require('../common/agent_refusals');
  const AgentStore = require('../common/agent_store');
  const owner = world.person(k, 'many');
  const some = [];
  for (let i = 0; i < 40; i += 1) {
    some.push(world.agent(k, owner, { client: false }));
  }
  update(k, some[0].id, { pauseRules: ['suspend:refusals=1000/3600'] });
  update(k, some[1].id, { reviewEveryDays: 5 });
  const directory = require('../common/credentials').directoryInstalled();
  const by = directory.agentEntriesBySlot;
  const real = {};
  let rows = 0;
  let lists = 0;
  directory.agentEntriesBySlot = function () {
    const answer = by.apply(this, arguments);
    rows += answer.rows.length;
    return answer;
  };
  const walks = Object.keys(directory).filter((name) =>
    /^(list|all).*Agent/i.test(name));
  walks.forEach(function (name) {
    real[name] = directory[name];
    directory[name] = function () {
      lists += 1;
      return real[name].apply(this, arguments);
    };
  });
  t.check(walks.length > 0, '6. fixture: the call that lists the register',
          Object.keys(directory).filter((one) => /agent/i.test(one)).join());
  try {
    const watch = new (require('../common/agent_watch').AgentWatch)();
    await watch.pause();
    t.equal(rows, 1, '6. of 40 agents the pause job reads the one with a ' +
      'rule');
    rows = 0;
    await watch.reviews();
    t.equal(rows, 1, '6. and the review job the one whose review is near');
    t.equal(lists, 0, '6. and neither lists the register');
  } finally {
    directory.agentEntriesBySlot = by;
    walks.forEach(function (name) {
      directory[name] = real[name];
    });
  }

  let now = Date.now();
  const store = AgentStore.local(AgentRefusals.ROWS);
  const at = (name) => new AgentRefusals({ store: store, process: name,
    now: () => now });
  const [one, two] = [at('one'), at('two')];
  for (let i = 0; i < 500; i += 1) {
    one.note(some[0].urn, 'STS-AGENT-0302');
    two.note(some[0].urn, 'STS-AGENT-0302');
    one.note(some[2].urn, 'STS-AGENT-0302');
    one.note(some[0].urn, 'STS-AGENT-0711');
  }
  const held = k.agents.one(some[0].id);
  t.equal(store.size(), 2, '6. a thousand refusals at two processes are two ' +
    'rows, and an agent with no such rule has none');
  t.equal(one.count(held, 3600), 1000, '6. and none is lost, nor is one ' +
    'that asks for an approval counted');
  now += 30 * 60 * 1000;
  one.note(some[0].urn, 'STS-AGENT-0302');
  t.equal(two.count(held, 3600), 1001, '6. half the period later all count');
  now += 32 * 60 * 1000;
  t.equal(two.count(held, 3600), 1, '6. past it only the later one');
  t.check(store.all().every((row) => row.parts.length <= 62),
    '6. a row holds the parts of one period');
  log.debug('Leaving costs().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  const config = require('../common/config');
  const classes = config.value('agents.operationClasses');
  world.must(config.setOverride('agents.operationClasses',
    'read=read,archive=reversible'), 'classes');
  try {
    for (const [name, body] of [['wlines', lines], ['wpause', pauses],
      ['wremind', reminders], ['wreview', reviews], ['wdrill', drills],
      ['wcost', costs]]) {
      await world.inRealm(k, name, function () {
        return body(t, k);
      });
    }
  } finally {
    config.setOverride('agents.operationClasses', classes);
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_watch',
  describe: 'the reviews, the pause rules and the shutdown drills of an ' +
            'agent (#3028)',
  run: run
};
