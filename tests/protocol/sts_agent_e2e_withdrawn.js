// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_withdrawn.js
//
// ===========================================================================
// USE CASE 7 OF THE AGENT WHITE PAPER (14.7), END TO END (#3028): authority
// is withdrawn while an agent works, over every gateway of the run
// (`agent_e2e_kit.js`).
//
// EACH WAY IS THE SAME FOUR MOMENTS. The agent has its token and its tools and
// waits; somebody withdraws; the agent goes on and is refused; what can be
// given back is given back, and it works again. Each way is done where a
// person does it: the portal, the agent's console page, the account's, the
// risk page. A hold has no page, so it is an administrator's API call.
//
//   suspended   the person suspends the delegation
//   held        an administrator holds the person's agents on one host
//   agent       an administrator suspends the agent
//   account     a manager has the person's account disabled
//   revoked     the person revokes the delegation, and grants another
//   compromised the agent's workload is reported compromised, which is last
//
// TOLD, OR ASKING. A gateway the realm tells (`hearsSignals`) refuses before
// it asks anybody. The same gateway is then made deaf, and refuses because it
// asks at each use. The products are not told, which the kit proves, and
// refuse by asking, or by the service that does.
//
// AND ONE THAT NEVER ASKS. The lab's gateway is made to take a token on its
// signature, and an agent whose grant is suspended has the model answer until
// its token expires. That is what the rest of the file is for.
//
// A service, a tool and a person are this file's words. `local: true`. Each
// gateway's realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const e2e = require('./agent_e2e_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_e2e_withdrawn',
  level: process.env.LOG_LEVEL || 'info' });

const READ = 'Summarize this week\'s payroll exceptions.';
const FOUND = 'One late timesheet.';
const TOOL = 'payroll-read';
const AT = 'service:payroll';
const EVENT_MS = 10000;
// The shortest life a token may have, and what a reader's clock may be off by.
const LIFE_S = 30;
const SKEW_S = 60;

const WORLD = {
  people: ['alice'],
  agents: ['assistant'],
  classes: ['payroll.read=read', 'pay=reversible'],
  services: [{ name: 'payroll', tools: [
    { name: TOOL, description: 'Reads payroll exceptions.',
      scope: 'payroll.read', operation: 'payroll.read',
      collection: 'exceptions' },
    { name: 'payroll-pay', description: 'Pays somebody.',
      scope: 'payroll.read', operation: 'pay', effect: 'append',
      collection: 'payments' }],
  records: { exceptions: [{ id: 'ex-1', text: FOUND }], payments: [] } }],
  rules: [{ when: READ, calls: [{ tool: TOOL, arguments: {} }],
            say: 'This week: {results}' }]
};

function told(value) {
  log.debug('Entering told().');
  log.debug('Leaving told().');
  return JSON.stringify(value).slice(0, 1800);
}

function ask(s, more) {
  log.debug('Entering ask().');
  log.debug('Leaving ask().');
  return s.ask('assistant', Object.assign({ person: 'alice', message: READ,
    services: ['payroll'] }, more || {}));
}

// The agent the realm knows behind this gateway.
function known(s) {
  log.debug('Entering known().');
  log.debug('Leaving known().');
  return s.gateway.can.exchanges ? 'assistant' : 'gateway';
}

async function grant(s) {
  log.debug('Entering grant().');
  const made = await s.grant('alice', 'assistant', { scopes: ['payroll.read'],
    services: ['payroll'], operations: ['payroll.read'], days: 1 });
  await s.connect('alice', 'assistant');
  log.debug('Leaving grant().');
  return made;
}

// What the realm told the gateway, once it came: an event of this type that
// stops somebody, or one that lets `lifts` go on.
async function heard(s, type, lifts) {
  log.debug('Entering heard(). ' + (lifts || type));
  const until = Date.now() + EVENT_MS;
  let rows = [];
  let found = null;
  while (!found && Date.now() < until) {
    rows = await s.reached('signals');
    found = rows.filter(function (row) {
      return row.ok && row.events.some(function (one) {
        return lifts ? one.lifts === lifts
          : one.type === type && one.stops;
      });
    })[0] || null;
    if (!found) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 200);
      });
    }
  }
  assert.ok(found, 'the gateway was not told ' + (lifts || type) + ': ' +
    told(rows));
  log.debug('Leaving heard().');
  return found;
}

// The agent works again, after what was taken was given back. `lifted` is whom
// the gateway has to be told about first, where it was told of the stop.
async function works(s, what, lifted) {
  log.debug('Entering works(). ' + what);
  for (const one of s.gateway.can.hearsSignals ? lifted || [] : []) {
    await heard(s, '', one);
  }
  if (lifted && !s.gateway.can.keepsGrant) {
    s.resumed = { said: await ask(s), rows: await s.reached(AT) };
    await s.can('keepsGrant');
    await s.connect('alice', 'assistant');
  }
  const said = await ask(s);
  s.check(what, function () {
    assert.strictEqual(said.status, 'done', told(said));
    assert.ok(said.answer.indexOf(FOUND) >= 0, told(said));
  });
  log.debug('Leaving works().');
}

/**
 * One way to withdraw it, from an agent that waits to an agent that is
 * refused.
 *
 * @param {object} s - the scenario's side of the world
 * @param {object} way - `number` and `say`, for the report; `act()`, which
 *   withdraws and answers `{ who, text, shows }` for a page or `{ none }`;
 *   `audit`, the row of the act; `event`, the type the gateway is told;
 *   `deaf`, whether the event is to be lost
 */
async function withdraw(s, way) {
  log.debug('Entering withdraw(). ' + way.number);
  const begun = await ask(s, { pauseAt: 'call' });
  s.check(way.number + ': the agent has begun', function () {
    assert.strictEqual(begun.status, 'waiting', told(begun));
  });
  const hears = s.gateway.can.hearsSignals;
  if (way.deaf) {
    await s.fault('signals', 'down');
  }
  const page = await way.act();
  if (page.who) {
    page.picture = await s.people[page.who].screenshot();
  }
  if (hears && !way.deaf) {
    const event = await heard(s, way.event);
    s.check(way.number + ': the gateway was told, and of nobody\'s name',
      function () {
        const text = JSON.stringify(event);
        assert.strictEqual(text.indexOf(s.people.alice.username), -1, text);
      });
  }
  const after = await s.goOn('assistant', begun);
  const calls = (await s.reached(AT)).filter(function (row) {
    return row.tool === TOOL;
  });
  const model = await s.reached('model');
  s.afterwards = { said: after, model: model };
  s.check(way.number + ': the call was refused, and nothing was read',
    function () {
      assert.ok(after.steps.some(function (one) {
        return one.step === 'call' && !one.ok;
      }), told(after));
      assert.ok(String(after.answer).indexOf(FOUND) < 0, told(after));
      assert.ok(calls.every(function (row) {
        return !row.ok;
      }), told(calls));
    });
  await s.step({ number: way.number, say: way.say,
    facts: { tool: TOOL, outcome: 'refused' }, page: page,
    token: { none: 'It went on with what it had.' },
    received: { at: AT },
    audit: Object.assign({ outcome: 'success' }, way.audit()) });
  if (hears) {
    const all = (await s.at('/_calls')).json.calls;
    const last = all.filter(function (one) {
      return one.kind === 'refusal' || one.kind === 'decision';
    }).pop();
    s.check(way.number + ': ' + (way.deaf ? 'it was told nothing, asked, ' +
      'and was told no' : 'it asked nobody'), function () {
      assert.strictEqual(last.ok, false, told(last));
      assert.strictEqual(last.why === 'stopped', !way.deaf, told(last));
    });
  }
  if (await s.can('rereadsAtModel')) {
    s.check(way.number + ': and the model is shut to it too', function () {
      assert.strictEqual(after.steps[after.steps.length - 1].step, 'model');
      assert.deepStrictEqual(model, [], told(model));
      assert.strictEqual(after.status, 'failed', told(after));
    });
  }
  if (way.deaf) {
    await s.fault('signals', '');
  }
  log.debug('Leaving withdraw().');
}

/**
 * What a gateway lets through that checks a token's signature and asks
 * nobody whether it still stands.
 *
 * @param {object} s - the scenario's side of the world
 * @param {object} given - the delegation
 */
async function careless(s, given) {
  log.debug('Entering careless().');
  const life = { key: 'oauth2.accessTokenTtlS' };
  await kit.admin(s.base, '/config/set', Object.assign({ value: LIFE_S },
                                                       life));
  const begun = await ask(s, { pauseAt: 'call' });
  await kit.admin(s.base, '/config/reset', life);
  const exp = begun.steps.filter(function (one) {
    return one.step === 'token' && one.ok;
  })[0].claims.exp;
  // One question to the model, with the token the waiting task has.
  const model = async function () {
    log.debug('Entering model().');
    await s.reached('model');
    const r = await s.at('/agents/assistant/call', { run: begun.run,
      url: s.gateway.modelPlace(s).url + '/chat/completions',
      access: { audience: s.audience }, body: { model: s.model.name,
        messages: [{ role: 'user', content: READ }] } });
    log.debug('Leaving model(). ' + r.json.status);
    return r.json.status;
  };
  await s.fault('signals', 'down');
  const page = await s.people.alice.delegation(given.id, 'suspend');
  const picture = await s.people.alice.screenshot();
  const asks = await model();
  await s.fault('gateway', 'signature-only');
  const never = await model();
  await s.step({ number: 'What not to do', say: 'Alice suspended it once ' +
    'more. A gateway that only checks a token\'s signature let the agent ' +
    'use the model all the same.',
  facts: { outcome: 'done' },
  page: { who: 'alice', text: page, picture: picture, shows: ['Suspended'] },
  token: { none: 'It is the one the agent had, and nobody asked about it.' },
  received: { none: 'The model was asked, as the check below holds.' },
  audit: { action: 'delegation.suspend', q: given.id, outcome: 'success' } });
  const left = (exp + SKEW_S + 1) * 1000 - Date.now();
  assert.ok(left > 0, 'the token expired before it was tried');
  await new Promise(function (resolve) {
    setTimeout(resolve, left);
  });
  const later = await model();
  await s.fault('gateway', '');
  await s.fault('signals', '');
  s.check('a gateway that asks refuses the token, one that never asks takes ' +
    'it, and only until it expires', function () {
    assert.deepStrictEqual([asks, never, later], [HttpStatus.UNAUTHORIZED,
      HttpStatus.OK, HttpStatus.UNAUTHORIZED]);
  });
  await s.people.alice.delegation(given.id, 'resume');
  await works(s, 'asking again, and resumed, it works again',
              ['delegation ' + given.id]);
  log.debug('Leaving careless().');
}

async function scenario(s) {
  log.debug('Entering scenario().');
  await s.register('assistant', { purpose: 'Answers questions about payroll',
                                  owner: 'alice', sponsor: 'alice' });
  let given = await grant(s);
  if (await s.can('hearsSignals')) {
    const stream = await s.gateway.subscribe(s);
    s.check('the gateway has a stream at the realm', function () {
      assert.ok(stream);
    });
  }
  await works(s, 'the agent works, before anything is taken');
  const agent = known(s);
  const id = s.agents[agent].id;
  const admin = s.people.admin;

  const suspension = {
    number: '1 to 4, the delegation', event: 'agent-delegation-changed',
    say: 'Alice suspended what she had let the agent do, while it was ' +
      'working. Its next call was refused.',
    act: async function () {
      log.debug('Entering act(). suspend');
      const text = await s.people.alice.delegation(given.id, 'suspend');
      log.debug('Leaving act().');
      return { who: 'alice', text: text, shows: ['Suspended'] };
    },
    audit: function () {
      log.debug('Entering audit().');
      log.debug('Leaving audit().');
      return { action: 'delegation.suspend', q: given.id };
    } };
  await withdraw(s, suspension);
  await s.people.alice.delegation(given.id, 'resume');
  await works(s, 'resumed, it works again', ['delegation ' + given.id]);

  if (s.gateway.can.hearsSignals) {
    await withdraw(s, Object.assign({}, suspension, { deaf: true,
      number: '1 to 4, the delegation, and the event is lost',
      say: 'Alice suspended it again, and the gateway never got the event. ' +
        'The next call was refused all the same, because the realm is asked ' +
        'at each use.' }));
    await s.people.alice.delegation(given.id, 'resume');
    await works(s, 'resumed again, it works again',
                ['delegation ' + given.id]);
    await careless(s, given);
  }

  let hold = '';
  await withdraw(s, { number: '1 to 4, a hold', event: 'agent-hold-changed',
    say: 'An administrator held Alice\'s agents on the host this one runs ' +
      'on. This was done through the API: there is no page for it. The ' +
      'agent\'s next call was refused.',
    act: async function () {
      log.debug('Entering act(). hold');
      hold = await kit.hold(s.base, s.people.alice.username,
                            s.agents[agent].host);
      log.debug('Leaving act().');
      return { none: 'Done through the API, as a hold has no page.' };
    },
    audit: function () {
      log.debug('Entering audit().');
      log.debug('Leaving audit().');
      return { action: 'agent.hold.placed', contains: [hold] };
    } });
  await kit.admin(s.base, '/agent-holds/restore', { holdId: hold });
  await works(s, 'the hold lifted, it works again',
              ['person ' + s.people.alice.sub]);

  await withdraw(s, { number: '1 to 4, the agent',
    event: 'agent-status-changed',
    say: 'An administrator suspended the agent itself. Its next call was ' +
      'refused.',
    act: async function () {
      log.debug('Entering act(). agent');
      const text = await admin.agent(id, 'suspend',
                                     { reason: 'Looked at by security' });
      log.debug('Leaving act().');
      return { who: 'admin', text: text, shows: ['suspended'] };
    },
    audit: function () {
      log.debug('Entering audit().');
      log.debug('Leaving audit().');
      return { action: 'agent.lifecycle', q: id };
    } });
  await works(s, 'the agent resumed, it works again', await resumed(s, given));

  // Her manager is an administrator of the realm here.
  await withdraw(s, { number: '1 to 4, her account',
    event: 'agent-delegation-changed',
    say: 'Alice\'s manager had her account disabled. The agent that works ' +
      'for her was refused at its next call.',
    act: async function () {
      log.debug('Entering act(). account');
      const text = await account(s, 'disable');
      log.debug('Leaving act().');
      return { who: 'admin', text: text, shows: [s.people.alice.username] };
    },
    audit: function () {
      log.debug('Entering audit().');
      log.debug('Leaving audit().');
      return { action: 'account.disable', q: s.people.alice.username };
    } });
  await account(s, 'enable');
  await s.people.alice.close();
  await works(s, 'the account enabled, the agent works again',
              await resumed(s, given));

  await withdraw(s, { number: '1 to 4, for good',
    event: 'agent-delegation-changed',
    say: 'Alice revoked it while the agent was working. Its next call was ' +
      'refused.',
    act: async function () {
      log.debug('Entering act(). revoke');
      const text = await s.people.alice.delegation(given.id, 'revoke');
      log.debug('Leaving act().');
      return { who: 'alice', text: text, shows: ['Revoked'] };
    },
    audit: function () {
      log.debug('Entering audit().');
      log.debug('Leaving audit().');
      return { action: 'delegation.revoke', q: given.id };
    } });
  given = await grant(s);
  await works(s, 'with another grant, it works again');

  const risk = '/admin/agent-risk?agent=' + encodeURIComponent(id);
  await withdraw(s, { number: '1 to 4, the workload',
    event: 'agent-runtime-compromised',
    say: 'The security team reported the agent\'s workload compromised. Its ' +
      'next call was refused.',
    act: async function () {
      log.debug('Entering act(). compromise');
      await admin.open(risk);
      await admin.press('reporting it', { hidden: { action: 'compromise' },
        values: { reason: 'An unexplained export' } });
      assert.strictEqual((await admin.told()).error, '');
      await admin.open(risk);
      log.debug('Leaving act().');
      return { who: 'admin', text: await admin.shows(),
               shows: ['Marked as compromised'],
               hides: ['Mark as compromised and suspend'] };
    },
    audit: function () {
      log.debug('Entering audit().');
      log.debug('Leaving audit().');
      return { action: 'agent.risk.compromised', q: id };
    } });
  const later = await ask(s).catch(function (e) {
    log.debug('Caught in scenario(): ' + ((e && e.message) || e));
    return { answer: '', refused: String((e && e.message) || e) };
  });
  s.check('and a new task of a compromised agent gets nothing', function () {
    assert.ok(String(later.answer).indexOf(FOUND) < 0, told(later));
  });
  log.debug('Leaving scenario().');
}

// A form of the person's own page on the console.
async function account(s, action) {
  log.debug('Entering account(). ' + action);
  const at = '/admin/users?user=' +
    encodeURIComponent(s.people.alice.username);
  await s.people.admin.open(at);
  await s.people.admin.press(action, { hidden: { action: action } });
  await s.people.admin.open(at);
  log.debug('Leaving account().');
  return s.people.admin.shows();
}

// What was suspended with an agent or with the person who sponsors it. None
// of it comes back by itself: an administrator resumes each agent and its
// credentials on the console, and then the delegations. Answers what the
// gateway is told of it.
async function resumed(s, given) {
  log.debug('Entering resumed().');
  const out = [];
  // The gateway is an application, never an agent (rcbj, 2026-12-28): there
  // is nothing of its own to resume.
  for (const one of Object.values(s.agents).filter(function (it) {
    return !it.standsIn;
  })) {
    const agent = (await kit.call('GET', s.base + '/admin-api/agents?agent=' +
      encodeURIComponent(one.id))).json.agent;
    log.info('agent ' + one.urn + ' is ' + agent.lifecycle);
    if (agent.lifecycle === 'suspended') {
      await s.people.admin.agent(one.id, 'resume',
                                 { reason: 'Nothing was found' });
      for (const held of agent.credentials.filter(function (cred) {
        return cred.status === 'suspended';
      })) {
        await s.people.admin.agent(one.id, 'activateCredential', null,
                                   { credential: held.id });
      }
      out.push('agent ' + one.urn);
    }
  }
  for (const id of Array.from(new Set([given.id, given.onward]))) {
    const r = await kit.call('GET', s.base +
      '/admin-api/agent-delegations?relationship=' + encodeURIComponent(id));
    const status = ((r.json || {}).relationship || {}).status;
    log.info('delegation ' + id + ' is ' + status);
    if (status === 'suspended') {
      await kit.admin(s.base, '/agent-delegations/resume', { id: id });
      if (id === given.id) {
        out.push('delegation ' + id);
      }
    }
  }
  log.debug('Leaving resumed().');
  return out;
}

e2e.play({ name: 'withdrawn', paper: '14.7',
  title: 'Authority is withdrawn while an agent is running',
  needs: ['takesToken', 'exchanges', 'asksAuthzen'], world: WORLD,
  run: scenario });
