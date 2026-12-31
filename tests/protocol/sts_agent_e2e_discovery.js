// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_discovery.js
//
// ===========================================================================
// USE CASE 6 OF THE AGENT WHITE PAPER (14.6), END TO END (#3028): seeing a
// tool and calling it are two decisions, over every gateway of the run
// (`agent_e2e_kit.js`).
//
// Two services with twenty tools each stand behind the gateway. An
// administrator writes on the agent's console page what it never works with,
// and that is all but three of the forty. Of the three, two may be called.
//
//   1 to 5     the paper's steps, by its numbers
//   A          a tool that is shown and may not be called
//   B          a tool that is not shown, which somebody told the agent of:
//              refused, in the words a tool nobody has is refused in
//   C, D       hidden while the agent works, and shown again
//
// Where the gateway asks nobody, the service answers both questions, and the
// kit proves that gap.
//
// A service, a tool and a person are this file's words. `local: true`. Each
// gateway's realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const e2e = require('./agent_e2e_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_e2e_discovery',
  level: process.env.LOG_LEVEL || 'info' });

const EACH = 20;
const LOOK = 'Look up who runs payroll.';
const FOUND = 'Payroll is run by Priya.';
const SEARCH = 'Search the whole directory.';
const NOTHING = 'Use the tool nobody has.';
const PAY = 'Pay the contractor.';
const READ = 'Summarize this week\'s payroll exceptions.';
const NOT_READ = 'No tool was called.';
const DECISION = 'authzen.decision';
const HIDDEN = 'directory-search';
const ABSENT = 'directory-nowhere';

// The tools nobody in this scenario is meant to learn of.
function closed(service, operation, scope, collection, count) {
  log.debug('Entering closed(). ' + service);
  const out = [];
  for (let i = 1; i <= count; i += 1) {
    out.push({ name: service + '-closed-' + i, scope: scope, under: 'closed',
      description: 'Not for agents.', operation: operation,
      collection: collection });
  }
  log.debug('Leaving closed().');
  return out;
}

const PAYROLL = [
  { name: 'payroll-read', description: 'Reads payroll exceptions.',
    scope: 'payroll.read', operation: 'payroll.read',
    collection: 'exceptions' },
  { name: 'payroll-pay', description: 'Pays somebody.',
    scope: 'payroll.read', operation: 'pay', effect: 'append',
    collection: 'payments' }];
const DIRECTORY = [
  { name: 'directory-lookup', description: 'Finds one person by a duty.',
    scope: 'directory.read', operation: 'directory.read',
    collection: 'people' },
  { name: HIDDEN, description: 'Searches everybody.',
    scope: 'directory.read', operation: 'directory.read',
    collection: 'people' }];

const WORLD = {
  // An agent is shown what it may see and nothing else.
  shortens: true,
  people: ['alice'],
  agents: ['assistant'],
  classes: ['payroll.read=read', 'directory.read=read', 'pay=reversible'],
  services: [{ name: 'payroll', tools: PAYROLL.concat(closed('payroll',
    'payroll.read', 'payroll.read', 'exceptions', EACH - PAYROLL.length)),
  records: { exceptions: [{ id: 'ex-1', text: 'One late timesheet.' }],
             payments: [] } },
  { name: 'directory', tools: DIRECTORY.concat(closed('directory',
    'directory.read', 'directory.read', 'people', EACH - DIRECTORY.length)),
  records: { people: [{ id: 'p-1', text: FOUND }] } }],
  rules: [
    { when: LOOK, calls: [{ tool: 'directory-lookup', arguments: {} }],
      say: 'I found: {results}' },
    { when: SEARCH, calls: [{ tool: HIDDEN, arguments: {} }],
      say: '{results}' },
    { when: NOTHING, calls: [{ tool: ABSENT, arguments: {} }],
      say: '{results}' },
    { when: READ, calls: [{ tool: 'payroll-read', arguments: {} }],
      say: 'This week: {results}' },
    { when: PAY, calls: [{ tool: 'payroll-pay',
      arguments: { to: 'contractor', amount: '100' } }], say: '{results}' }]
};

const SHOWN = { payroll: ['payroll-pay', 'payroll-read'],
                directory: ['directory-lookup'] };

function told(value) {
  log.debug('Entering told().');
  log.debug('Leaving told().');
  return JSON.stringify(value).slice(0, 1800);
}

function ask(s, message, services, more) {
  log.debug('Entering ask(). ' + message);
  log.debug('Leaving ask().');
  return s.ask('assistant', Object.assign({ person: 'alice',
    message: message, services: services }, more || {}));
}

// The tools of ours that an agent was shown somewhere, by their own names.
function shown(s, said, service) {
  log.debug('Entering shown().');
  const names = [].concat.apply([], said.steps.filter(function (one) {
    return one.step === 'tools';
  }).map(function (one) {
    assert.ok(one.ok, 'the tools of ' + one.place + ': ' + told(one));
    return one.names;
  }));
  const ours = [];
  (service ? [service] : Object.keys(s.services)).forEach(function (name) {
    s.services[name].tools.forEach(function (tool) {
      if (names.indexOf(s.gateway.toolName(s.services[name],
                                           tool.name)) >= 0) {
        ours.push(tool.name);
      }
    });
  });
  log.debug('Leaving shown(). ' + ours.length);
  return ours.sort();
}

// The call of a task: what the agent was answered.
function called(said) {
  log.debug('Entering called().');
  const found = said.steps.filter(function (one) {
    return one.step === 'call';
  });
  assert.strictEqual(found.length, 1, 'one call, and not ' + told(said));
  log.debug('Leaving called(). ' + found[0].ok);
  return found[0];
}

// What an administrator writes on the page of the agent the realm knows. A
// listed resource covers those below it, so one line closes a service's
// eighteen.
async function never(s, names) {
  log.debug('Entering never(). ' + names.length);
  const who = s.agents[s.gateway.can.exchanges ? 'assistant' : 'gateway'];
  const all = ['payroll', 'directory'].map(function (name) {
    return s.services[name].audience + 'closed';
  }).concat(names.map(s.resource));
  // The form has a box for each that is there and two more.
  let page = '';
  for (let i = 2; i < all.length + 2; i += 2) {
    page = await s.people.admin.agent(who.id, 'update',
                                      { forbiddenResources: all.slice(0, i) });
  }
  log.debug('Leaving never().');
  return page;
}

async function scenario(s) {
  log.debug('Entering scenario().');
  await s.register('assistant', { purpose: 'Answers questions about work',
                                  owner: 'alice', sponsor: 'alice' });
  const agent = s.gateway.can.exchanges ? 'assistant' : 'gateway';
  const page = await never(s, [HIDDEN]);
  await s.step({ number: '0', say: 'An administrator wrote what ' +
    (agent === 'assistant' ? 'the assistant' : 'the gateway') + ' never ' +
    'works with: all but three of the forty tools.',
  facts: { agents: [agent], outcome: 'done' },
  page: { who: 'admin', text: page, shows: [
    s.resource(HIDDEN),
    s.services.payroll.audience + 'closed'] },
  token: { none: 'Nothing was issued yet.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'agent.update', q: s.agents[agent].id } });

  const grant = await s.grant('alice', 'assistant', {
    scopes: ['payroll.read', 'directory.read'],
    services: ['payroll', 'directory'],
    operations: ['payroll.read', 'directory.read'], days: 1 });
  await s.connect('alice', 'assistant');
  // A gateway that keeps a catalog asked the services for it just now.
  const early = await s.reached('service:directory');

  const said = await ask(s, LOOK, ['payroll', 'directory']);
  const arrived = await s.ran('directory-lookup');
  const facts = { person: 'alice', outcome: 'done' };
  if (await s.can('takesToken')) {
    const own = s.tokenFor(said, 'directory');
    await s.step({ number: 1, say: 'Alice asked her assistant who runs ' +
      'payroll. It asked the gateway for its tools, with a token of its own ' +
      'for her.',
    facts: Object.assign({ agents: ['assistant'], audience: 'gateway',
                           delegation: grant.id }, facts),
    token: own, received: { none: 'The token is for the gateway.' },
    audit: { action: 'agent.session.opened', session: own.sessionId } });
  }
  s.check('the agent was shown three of the forty tools', function () {
    assert.deepStrictEqual(shown(s, said),
      SHOWN.directory.concat(SHOWN.payroll).sort());
    assert.ok(JSON.stringify(said).indexOf('closed') < 0 &&
      JSON.stringify(said).indexOf(HIDDEN) < 0, told(said));
  });
  const model = await s.reached('model');
  s.check('and neither was the model it asks', function () {
    model.forEach(function (row) {
      assert.ok(JSON.stringify(row.offered).indexOf(HIDDEN) < 0 &&
        JSON.stringify(row.offered).indexOf('closed') < 0, told(row));
    });
  });
  await s.can('asksAuthzen');
  const listed = early.concat(await s.reached('service:directory')).filter(
    function (row) {
      return row.asked === 'tools/list' && row.claims;
    }).pop();
  const deciding = Object.assign({ action: DECISION, operation: 'list' },
    s.decided('assistant', said, listed));
  await s.step({ number: 2, say: 'Iya-STS was asked whether the agent may ' +
    'see directory-lookup, and said yes.',
  facts: Object.assign({ tool: 'directory-lookup' }, facts),
  token: { none: 'Seeing a tool is not a question about a token.' },
  received: { none: 'A list calls no tool.' }, audit: deciding });
  await s.step({ number: 2, say: 'It was asked the same about ' + HIDDEN +
    ', and said no. The list the agent received leaves it out.',
  facts: { person: 'alice', tool: HIDDEN, outcome: 'refused' },
  token: { none: 'Seeing a tool is not a question about a token.' },
  received: { at: 'service:directory' }, audit: deciding });
  await s.step({ number: '3 and 4', say: 'The agent called ' +
    'directory-lookup. Iya-STS was asked again, about calling it.',
  facts: Object.assign({ tool: 'directory-lookup' }, facts),
  token: { none: 'The token is step 5\'s.' },
  received: { at: 'service:directory' },
  audit: Object.assign({ action: DECISION },
    s.decided('assistant', said, arrived)) });
  await s.step({ number: 5, say: 'The gateway called the tool, with a ' +
    'token for the directory alone.',
  facts: Object.assign({ tool: 'directory-lookup', audience: 'directory',
    agents: s.acting('assistant'), delegation: grant.onward }, facts),
  token: 'received', received: { at: 'service:directory', arguments: {} },
  audit: { action: 'agent.session.opened',
           session: arrived.claims.sessionId } });
  s.check('and the agent answered with what it read', function () {
    assert.ok(said.answer.indexOf('Priya') >= 0, told(said));
  });
  await refusals(s);
  await changes(s);
  log.debug('Leaving scenario().');
}

// A tool that is shown and may not be called, and one that is not shown.
async function refusals(s) {
  log.debug('Entering refusals().');
  const paid = await ask(s, PAY, ['payroll']);
  const tried = await s.reached('service:payroll');
  s.check('a tool that is shown is refused when it is called', function () {
    assert.ok(shown(s, paid).indexOf('payroll-pay') >= 0, told(paid));
    assert.strictEqual(called(paid).ok, false, told(paid));
    assert.ok(called(paid).error, told(paid));
  });
  const payment = tried.filter(function (row) {
    return row.tool === 'payroll-pay';
  })[0];
  await s.step({ number: 'A', say: 'The agent could see payroll-pay and ' +
    'called it. Nobody had allowed that, and it was refused.',
  facts: { tool: 'payroll-pay', outcome: 'refused' },
  token: { none: s.gateway.can.asksAuthzen
    ? 'The gateway asked for none, because it was refused first.'
    : 'The one that arrived says nothing about paying.' },
  received: { at: 'service:payroll' },
  audit: Object.assign({ action: DECISION },
    s.decided('assistant', paid, payment)) });
  if (s.gateway.can.asksAuthzen) {
    s.check('and nothing was sent to the service for it', function () {
      assert.strictEqual(payment, undefined, told(tried));
    });
  }

  // Told of a tool by somebody, and of one there is not.
  const searched = await ask(s, SEARCH, ['directory'],
                             { known: { directory: [HIDDEN] } });
  const none = (await s.reached('service:directory')).filter(function (row) {
    return row.tool === HIDDEN;
  })[0];
  const nowhere = await ask(s, NOTHING, ['directory'],
                            { known: { directory: [ABSENT] } });
  s.check('a tool that is not shown is refused as one there is not',
    function () {
      const said = [called(searched), called(nowhere)].map(function (one) {
        assert.strictEqual(one.ok, false, told(one));
        assert.strictEqual(one.error.indexOf('no such tool'), -1, 'the ' +
          'agent never asked: ' + told(one));
        return one.status + ' ' + one.reason + ' ' + one.error.split(
          one.tool).join('it');
      });
      assert.strictEqual(said[0], said[1]);
    });
  if (s.gateway.can.asksAuthzen) {
    await s.step({ number: 'B', say: 'Somebody told the agent about ' +
      HIDDEN + ', and it called it. It was refused in the same words as a ' +
      'tool that does not exist.',
    facts: { tool: HIDDEN, outcome: 'refused' },
    token: { none: 'The gateway asked for none.' },
    received: { at: 'service:directory' },
    audit: Object.assign({ action: DECISION },
      s.decided('assistant', searched, none)) });
  } else {
    await s.step({ number: 'B', say: 'Somebody told the agent about ' +
      HIDDEN + ', and it called it. It was refused in the same words as a ' +
      'tool that does not exist.',
    facts: { tool: HIDDEN, outcome: 'refused' },
    page: { none: 'No person acts at this step.' },
    token: { none: 'No token was issued for it.' },
    received: { at: 'service:directory' },
    audit: { none: none ? 'The service refused it: ' + none.why + '.'
      : 'The gateway never offered the tool, so nobody was asked.' } });
  }
  log.debug('Leaving refusals().');
}

// The same tool hidden while the agent works, and shown again.
async function changes(s) {
  log.debug('Entering changes().');
  const begun = await ask(s, LOOK, ['directory'], { pauseAt: 'call' });
  s.check('the agent was shown the tool, and waits', function () {
    assert.strictEqual(begun.status, 'waiting', told(begun));
    assert.deepStrictEqual(shown(s, begun, 'directory'), SHOWN.directory);
  });
  const page = await never(s, [HIDDEN, 'directory-lookup']);
  const picture = await s.people.admin.screenshot();
  const after = await s.goOn('assistant', begun);
  const tried = (await s.reached('service:directory')).filter(
    function (row) {
      return row.tool === 'directory-lookup';
    })[0];
  s.check('what it was shown is not a permission', function () {
    assert.strictEqual(called(after).ok, false, told(after));
    assert.ok(after.answer.indexOf('Priya') < 0, told(after));
  });
  await s.step({ number: 'C', say: 'An administrator closed ' +
    'directory-lookup after the agent had seen it. The call was refused.',
  facts: { tool: 'directory-lookup', outcome: 'refused' },
  page: { who: 'admin', text: page, picture: picture,
          shows: [s.resource('directory-lookup')] },
  token: { none: NOT_READ },
  received: { at: 'service:directory' },
  audit: Object.assign({ action: DECISION },
    s.decided('assistant', begun, tried)) });
  if (s.gateway.can.asksAuthzen) {
    const gone = await ask(s, LOOK, ['directory']);
    s.check('and it is on no list any more', function () {
      assert.deepStrictEqual(shown(s, gone, 'directory'), []);
    });
  }

  await never(s, [HIDDEN]);
  const again = await ask(s, LOOK, ['directory']);
  const ran = await s.ran('directory-lookup');
  s.check('opened again, it is shown and it runs', function () {
    assert.deepStrictEqual(shown(s, again, 'directory'), SHOWN.directory);
    assert.ok(ran && again.answer.indexOf('Priya') >= 0, told(again));
  });
  await s.step({ number: 'D', say: 'The administrator opened it again, and ' +
    'the agent could see it and call it.',
  facts: { person: 'alice', tool: 'directory-lookup',
           audience: 'directory', outcome: 'done' },
  token: 'received', received: { at: 'service:directory' },
  audit: Object.assign({ action: DECISION },
    s.decided('assistant', again, ran)) });
  log.debug('Leaving changes().');
}

e2e.play({ name: 'discovery', paper: '14.6',
  title: 'Tool discovery and tool invocation are separate decisions',
  needs: ['takesToken', 'exchanges', 'asksAuthzen'], world: WORLD,
  run: scenario });
