// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_hand_off.js
//
// ===========================================================================
// USE CASE 3 OF THE AGENT WHITE PAPER (14.3), END TO END (#3028): a person's
// assistant hands part of its task to another agent, over A2A, through every
// gateway of the run (`agent_e2e_kit.js`).
//
// The realm lets a person allow three agents in a row
// (`agents.personDelegationDepth`), so she grants the whole chain on her own
// page. She lets her assistant read and pay; it hands on reading alone.
//
// The paper's six steps by its numbers. Then what may not happen: a hand-off
// that is wider, longer, deeper, back to an agent in the chain, or to one she
// did not name; a hand-off that ran out; an agent that is down; and a grant
// revoked between two messages of one task, which ends all of it.
//
// A GATEWAY THAT EXCHANGES NOTHING cannot tell the two agents apart, and
// `sameToIt()` holds that: behind it the specialist can do all that the
// gateway may.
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

const log = require('bunyan').createLogger({ name: 'sts_agent_e2e_hand_off',
  level: process.env.LOG_LEVEL || 'info' });

const TASK = 'Find this week\'s payroll anomalies.';
const TWICE = 'Find the anomalies, and then check them again.';
const LOOK = 'Look for anomalies in the payroll.';
const HAVE_PAID = 'Have the contractor paid.';
const PAY = 'Pay the contractor.';
const REFER = 'Get a second opinion.';
const PASS_ON = 'Ask the helper as well.';
const FOUND = 'One employee was paid twice.';
const NOBODY = 'No person acts at this step.';
const PORTAL = '/portal/agent-delegations';
// Long enough for one task, and no longer.
const SHORT_MS = 40 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

const LOOKS = { tool: 'specialist', arguments: { message: LOOK } };
const WORLD = {
  people: ['alice'],
  agents: ['assistant', 'specialist', 'helper'],
  overrides: { 'agents.personDelegationDepth': 3 },
  classes: ['payroll.read=read', 'payroll.pay=reversible',
            'payroll.close=reversible'],
  services: [{ name: 'payroll', tools: [
    { name: 'payroll-read', description: 'Reads payroll entries.',
      scope: 'payroll.read', operation: 'payroll.read', collection: 'entries' },
    { name: 'payroll-pay', description: 'Pays somebody.',
      scope: 'payroll.pay', operation: 'payroll.pay', effect: 'append',
      collection: 'payments' },
    { name: 'payroll-close', description: 'Closes the month.',
      scope: 'payroll.close', operation: 'payroll.close', effect: 'append',
      collection: 'closed' }],
  records: { entries: [{ id: 'en-1', text: FOUND }], payments: [],
             closed: [] } }],
  peers: [{ name: 'specialist', agent: 'specialist', scope: 'payroll.read',
    scopes: ['payroll.read'], services: ['payroll'], peers: ['helper'],
    description: 'Finds anomalies.' },
  { name: 'helper', agent: 'helper', scope: 'payroll.read',
    scopes: ['payroll.read'], services: ['payroll'],
    description: 'Has a second opinion.' }],
  rules: [
    { when: TASK, calls: [LOOKS], say: 'The specialist said: {results}' },
    { when: TWICE, calls: [LOOKS, LOOKS], say: '{results}' },
    { when: LOOK, calls: [{ tool: 'payroll-read', arguments: {} }],
      say: 'I found {results}' },
    { when: HAVE_PAID, calls: [{ tool: 'specialist',
      arguments: { message: PAY } }], say: '{results}' },
    { when: PAY, calls: [{ tool: 'payroll-pay',
      arguments: { to: 'contractor', amount: '100' } }], say: '{results}' },
    { when: REFER, calls: [{ tool: 'specialist',
      arguments: { message: PASS_ON } }], say: '{results}' },
    { when: PASS_ON, calls: [{ tool: 'helper',
      arguments: { message: LOOK } }], say: '{results}' }]
};

// The assistant's own task: it has the specialist to ask and no tool.
function ask(s, message, more) {
  log.debug('Entering ask().');
  log.debug('Leaving ask().');
  return s.ask('assistant', Object.assign({ person: 'alice',
    message: message || TASK, peers: ['specialist'] }, more || {}));
}

function told(said) {
  log.debug('Entering told().');
  log.debug('Leaving told().');
  return JSON.stringify(said).slice(0, 2500);
}

function answered(said) {
  log.debug('Entering answered().');
  log.debug('Leaving answered().');
  return String(said.answer).indexOf(FOUND) >= 0;
}

// What the specialist did in the task it was last handed.
async function theirs(s) {
  log.debug('Entering theirs().');
  const tasks = await s.peerTasks();
  log.debug('Leaving theirs(). ' + tasks.length);
  return tasks[tasks.length - 1] || { steps: [] };
}

async function called(s, tool) {
  log.debug('Entering called(). ' + tool);
  const rows = (await s.reached('service:payroll')).filter(function (row) {
    return row.tool === tool;
  });
  log.debug('Leaving called(). ' + rows.length);
  return rows;
}

async function registered(s) {
  log.debug('Entering registered().');
  const said = { assistant: 'Answers questions about payroll',
    specialist: 'Finds anomalies in payroll',
    helper: 'Gives a second opinion' };
  let page = '';
  for (const name of Object.keys(said)) {
    page = await s.register(name, { purpose: said[name], owner: 'alice',
                                    sponsor: 'alice' });
  }
  await s.step({ number: '0', say: 'An administrator registered three ' +
    'agents: Alice\'s assistant, a specialist, and a helper that she lets ' +
    'nobody use.',
  facts: { agents: ['helper'], outcome: 'done' },
  page: { who: 'admin', text: page, shows: [s.agents.helper.client,
    s.agents.helper.displayName] },
  token: { none: 'Nothing was issued yet.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'agent.credential', q: s.agents.helper.id } });
  log.debug('Leaving registered().');
}

// More agents in a row than the realm lets a person allow.
async function tooMany(s) {
  log.debug('Entering tooMany().');
  const code = 'STS-AGENT-0770';
  const before = await kit.coded(s.base, code);
  await s.people.alice.open(PORTAL + '?agent=' +
    encodeURIComponent(s.agents.assistant.urn));
  // The form takes no more than the realm allows. Without that the answer is
  // the policy's.
  const most = await s.people.alice.script('const f = document.' +
    'querySelector("input[name=depth]"); const m = f.max; ' +
    'f.removeAttribute("max"); return m;');
  await s.people.alice.press('a grant for four agents in a row', {
    form: '#agent-by-hand form', values: {
      scopes: s.permissions(s.audience, ['payroll.read']).join(' '),
      audiences: s.audience, operations: 'payroll.read', expiresInDays: '1',
      delegates: s.agents.specialist.urn, depth: '4' } });
  const said = (await s.people.alice.told()).error;
  const after = await kit.coded(s.base, code);
  await s.people.alice.open(PORTAL);
  const list = await s.people.alice.shows();
  s.check('the portal refuses a person four agents in a row where the ' +
    'realm allows three, and nothing is granted', function () {
    assert.strictEqual(most, '3');
    assert.ok(/agents in a row/.test(said), said);
    assert.strictEqual(after, before + 1);
    assert.ok(/You have delegated nothing/.test(list), list.slice(0, 600));
  });
  log.debug('Leaving tooMany().');
}

// A child of a grant, as an administrator would write it for the assistant.
function child(s, grant, to, changed) {
  log.debug('Entering child(). ' + to);
  const alice = s.people.alice.dn;
  log.debug('Leaving child().');
  return kit.call('POST', s.base + '/admin-api/agent-delegations/grant',
    Object.assign({ delegator: s.agents.assistant.urn,
      delegate: s.agents[to].urn, sponsor: alice, parent: grant.id,
      scopes: s.permissions(s.audience, ['payroll.read']),
      operations: ['payroll.read'], audiences: [s.audience],
      resources: [s.audience], depth: 1, approval: 'none',
      expiresAt: new Date(Date.now() + 60 * 1000).toISOString() },
    changed || {}));
}

function refused(r) {
  log.debug('Entering refused().');
  log.debug('Leaving refused().');
  return r.status === HttpStatus.BAD_REQUEST;
}

// Every way a hand-off could be more than what was granted.
async function noWider(s, grant) {
  log.debug('Entering noWider().');
  const rows = [
    ['a scope Alice did not give', 'specialist', 'STS-AGENT-0073',
     { scopes: s.permissions(s.audience, ['payroll.read', 'payroll.close']) }],
    ['an operation she did not give', 'specialist', 'STS-AGENT-0073',
     { operations: ['payroll.read', 'payroll.close'] }],
    ['an audience she did not give', 'specialist', 'STS-AGENT-0073',
     { audiences: [s.audience, s.peers.helper.audience] }],
    ['a longer time', 'specialist', 'STS-AGENT-0073',
     { expiresAt: new Date(Date.now() + 3 * DAY_MS).toISOString() }],
    ['an agent she did not name', 'helper', 'STS-AGENT-0076', {}],
    ['as many agents in a row as she allowed the first one', 'specialist',
     'STS-AGENT-0074', { depth: grant.depth }]];
  for (const row of rows) {
    await kit.refusedAs(s.base, row[2], function () {
      log.debug('Entering fn().');
      log.debug('Leaving fn().');
      return child(s, grant, row[1], row[3]);
    }, refused);
    s.check('a hand-off with ' + row[0] + ' is refused', function () {
      assert.ok(row[2]);
    });
  }
  log.debug('Leaving noWider().');
}

async function scenario(s) {
  log.debug('Entering scenario().');
  const exchanges = s.gateway.can.exchanges;
  await registered(s);
  await tooMany(s);

  const terms = { scopes: ['payroll.read', 'payroll.pay'],
    services: ['payroll'], peers: ['specialist'],
    operations: ['payroll.read', 'payroll.pay'], delegates: ['specialist'],
    days: 1 };
  if (!s.gateway.can.a2a) {
    // What stands in front of tools alone has no part in a hand-off.
    delete terms.peers;
    delete terms.delegates;
    await s.grant('alice', 'assistant', terms);
    await s.connect('alice', 'assistant');
    s.check('without a place for the specialist there is no hand-off here',
      function () {
        assert.strictEqual(s.gateway.can.a2aCarries, false);
      });
    log.debug('Leaving scenario(). No A2A.');
    return;
  }

  const grant = await s.grant('alice', 'assistant', Object.assign(terms,
    exchanges ? { depth: 3 } : {}));
  // What the assistant asks another agent on.
  const from = grant.own || grant;
  await s.step({ number: 'A', say: 'Alice let her assistant read and pay in ' +
    'payroll for one day, and pass it on to the specialist' + (exchanges
    ? ', with three agents in a row.' : '.'),
  // Where the gateway holds what is used at payroll, the assistant's own
  // delegation is for the specialist, which offers reading and no more.
  facts: { person: 'alice', agents: ['assistant'],
           scopes: exchanges ? ['payroll.read', 'payroll.pay']
             : ['payroll.read'], delegation: from.id,
           outcome: 'done' },
  page: { who: 'alice', delegation: from.id, shows: ['Active',
    s.agents.specialist.displayName] },
  token: { none: 'A grant issues nothing.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'delegation.grant', q: from.id } });
  await noWider(s, Object.assign({}, from));
  const handed = await s.handOff('assistant', 'specialist', {
    scopes: ['payroll.read'], operations: ['payroll.read'] });
  await s.step({ number: 'B', say: 'The assistant\'s hand-off to the ' +
    'specialist was written below Alice\'s grant: reading, and no paying. ' +
    'She sees it on her page.',
  facts: { agents: ['specialist'], scopes: ['payroll.read'],
           delegation: handed.id, outcome: 'done' },
  page: { who: 'alice', text: await s.people.alice.delegation(from.id),
    shows: ['What the agent passed on', s.agents.specialist.displayName] },
  token: { none: 'A hand-off issues nothing.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'delegation.grant', q: handed.id } });
  await kit.refusedAs(s.base, 'STS-AGENT-0075', function () {
    log.debug('Entering fn().');
    log.debug('Leaving fn().');
    return child(s, handed, 'assistant', {
      delegator: s.agents.specialist.urn });
  }, refused);
  s.check('the specialist cannot hand the task back to the assistant',
    function () {
      assert.ok(handed.id);
    });

  await s.connect('alice', 'assistant');
  await steps(s, grant, from, handed);
  await notAddressed(s);
  await limits(s, grant, handed);
  await ends(s, grant, from, handed);
  log.debug('Leaving scenario().');
}

async function steps(s, grant, from, handed) {
  log.debug('Entering steps().');
  const exchanges = s.gateway.can.exchanges;
  const said = await ask(s);
  const read = await s.ran('payroll-read');
  const their = await theirs(s);
  s.check('the assistant answered with what the specialist found',
    function () {
      assert.strictEqual(said.status, 'done', told([said, their]));
      assert.ok(answered(said), told([said, their]));
      assert.ok(read, 'the tool never ran: ' + told([said, their]));
    });
  const own = s.tokenFor(said, 'specialist');
  const facts = { person: 'alice', scopes: ['payroll.read'],
                  outcome: 'done' };
  const first = Object.assign({ agents: ['assistant'],
    audience: 'specialist', delegation: from.id }, facts);
  await s.step({ number: 1, say: 'The assistant exchanged Alice\'s token ' +
    'for one addressed to the specialist. Iya-STS checked that her grant ' +
    'lets it ask another agent.',
  facts: first, page: { none: NOBODY }, token: own,
  received: { none: 'The token is for the specialist.' },
  audit: { action: 'agent.session.opened', session: own.sessionId } });
  await s.step({ number: '2 and 3', say: 'The assistant sent the task, with ' +
    'that token, through the agent gateway, which passed it on.',
  facts: first, page: { none: NOBODY }, token: 'received',
  received: { at: 'peer:specialist' },
  audit: { action: 'agent.session.opened', session: own.sessionId } });

  const asked = Object.assign({ action: 'authzen.decision' }, exchanges
    ? s.decided('specialist', their, read) : {
      session: read.claims.sessionId, agent: 'gateway',
      delegation: grant.onward });
  await s.step({ number: 4, say: 'The specialist called the payroll tool ' +
    'through the MCP gateway, and Iya-STS was asked whether it may.',
  facts: Object.assign({ tool: 'payroll-read' }, facts, exchanges ? {}
    : { scopes: undefined }),
  token: { none: 'The token is step 5\'s.' },
  received: { at: 'service:payroll' }, audit: asked });
  const carried = { person: 'alice', audience: 'payroll',
    agents: s.acting('specialist', 'assistant'), tool: 'payroll-read',
    delegation: exchanges ? handed.onward : grant.onward, outcome: 'done' };
  if (exchanges) {
    carried.scopes = ['payroll.read'];
  }
  await s.step({ number: 5, say: exchanges
    ? 'The MCP gateway exchanged the specialist\'s token for one addressed ' +
      'to payroll. It names Alice, and the whole chain: the gateway, for ' +
      'the specialist, for the assistant.'
    : 'The MCP gateway used the token Alice signed in for. It names Alice ' +
      'and the gateway, and neither the specialist nor the assistant.',
  facts: carried, page: { none: NOBODY }, token: 'received',
  received: { at: 'service:payroll', arguments: {} },
  audit: { action: 'agent.session.opened',
           session: read.claims.sessionId } });
  log.debug('Leaving steps().');
}

// Step 3's other half: what the gateway in front of the specialist does with
// a message that has no token for the specialist.
async function notAddressed(s) {
  log.debug('Entering notAddressed().');
  const checks = await s.can('a2aChecks');
  const junk = await s.stranger('specialist');
  s.check('a message with no token of the realm\'s is refused', function () {
    assert.ok(checks ? !junk.row : junk.row && !junk.row.ok,
              told([junk.answer, junk.row]));
  });
  if (!await s.can('takesToken')) {
    log.debug('Leaving notAddressed(). No token for the gateway.');
    return;
  }
  // The assistant's own good token, for the gateway and not the specialist.
  const at = s.gateway.peerPlace(s, s.peers.specialist);
  const gate = at.gate ? { header: s.gateway.header } : {};
  const send = async function (method, url, body) {
    log.debug('Entering send(). ' + method);
    // A card is anybody's to read where the gateway has no door of its own,
    // and that door refuses a wrong token at the card already.
    const shown = !!body || !!at.gate;
    const r = await s.at('/agents/assistant/call', { url: url,
      method: method, body: body,
      subjectToken: shown ? await s.signIn('alice') : undefined,
      access: Object.assign(shown ? { audience: s.audience,
        scope: s.permissions(s.audience, ['payroll.read'])[0] } : {}, {
        headers: Object.assign({
        'A2A-Version': '1.0' }, at.headers) }, shown ? gate : {}) });
    assert.ok(!shown || r.json.claims, 'no token for the gateway: ' +
              r.text.slice(0, 400));
    log.debug('Leaving send(). ' + r.json.status);
    return r.json;
  };
  const url = at.url || JSON.parse((await send('GET', at.card)).text)
    .supportedInterfaces[0].url;
  const before = (await s.reached('peer:specialist')).length;
  const r = await send('POST', url, { jsonrpc: '2.0', id: '1',
    method: 'SendMessage', params: { message: { messageId: '1',
      role: 'ROLE_USER', parts: [{ text: LOOK }] } } });
  const rows = (await s.reached('peer:specialist')).slice(before);
  s.check('and so is one with a token of the assistant\'s for somebody else',
    function () {
      assert.ok(checks ? !rows.length : rows.length && rows.every(
        function (row) {
          return !row.ok && row.why === 'another-audience';
        }), told([r, rows]));
    });
  log.debug('Leaving notAddressed().');
}

// Step 6: the specialist can read, and that is all it can do.
async function limits(s, grant, handed) {
  log.debug('Entering limits().');
  const exchanges = s.gateway.can.exchanges;
  const paid = await ask(s, HAVE_PAID);
  const their = await theirs(s);
  const tried = (await called(s, 'payroll-pay'))[0];
  if (exchanges) {
    s.check('the specialist paid nobody', function () {
      assert.ok(their.steps.every(function (one) {
        return one.step !== 'call' || !one.ok;
      }), told([paid, their]));
    });
    await s.step({ number: '6, a call to pay', say: 'The assistant asked ' +
      'the specialist to pay somebody. The assistant may pay. What it ' +
      'handed on does not, so the call was refused.',
    facts: { tool: 'payroll-pay', outcome: 'refused' },
    token: { none: 'No token for paying was issued.' },
    received: { at: 'service:payroll' },
    audit: Object.assign({ action: 'authzen.decision' },
      s.decided('specialist', their, tried)) });
  } else {
    await sameToIt(s, grant, handed, tried);
  }

  await ask(s, REFER);
  const passing = await theirs(s);
  const helper = await s.reached('peer:helper');
  s.check('the specialist cannot pass the task on again: it is issued no ' +
    'token for the helper', function () {
    assert.ok(!helper.length, told(helper));
    const token = passing.steps.filter(function (one) {
      return one.step === 'token' && one.place === 'helper';
    })[0];
    assert.ok(token && !token.ok && token.error, told(passing));
  });
  await kit.refusedAs(s.base, 'STS-AGENT-0074', function () {
    log.debug('Entering fn().');
    log.debug('Leaving fn().');
    return child(s, handed, 'helper', { depth: handed.depth,
      delegator: s.agents.specialist.urn });
  }, refused);
  await kit.refusedAs(s.base, exchanges ? 'STS-AGENT-0076'
    : 'STS-AGENT-0074', function () {
    log.debug('Entering fn().');
    log.debug('Leaving fn().');
    return child(s, handed, 'helper', {
      delegator: s.agents.specialist.urn });
  }, refused);
  s.check('nor can a hand-off to the helper be written below its own',
    function () {
      assert.ok(handed.id);
    });

  await s.fault('peer:specialist', 'down');
  const down = await ask(s);
  await s.fault('peer:specialist', '');
  s.check('a specialist that is down is a hand-off that failed, and no ' +
    'answer made up', function () {
    assert.ok(!answered(down), told(down));
  });
  log.debug('Leaving limits().');
}

// Behind a gateway that exchanges nothing the specialist IS the gateway: it
// pays, though it was handed reading alone.
async function sameToIt(s, grant, handed, tried) {
  log.debug('Entering sameToIt().');
  await s.can('exchanges');
  s.check('the payment names the gateway and not the specialist',
    function () {
      assert.ok(tried && tried.ok, told(tried));
      assert.ok(JSON.stringify(tried.claims).indexOf(
        s.agents.specialist.urn) < 0, told(tried.claims));
    });
  await s.step({ number: '6, not held here', say: 'The specialist paid ' +
    'somebody, though it was handed reading alone. This gateway uses one ' +
    'key for every agent behind it, so Iya-STS was asked about the gateway, ' +
    'which Alice lets pay.',
  facts: { person: 'alice', agents: ['gateway'], tool: 'payroll-pay',
           delegation: grant.onward, outcome: 'done' },
  token: 'received', received: { at: 'service:payroll' },
  audit: { action: 'authzen.decision', session: tried.claims.sessionId,
           agent: 'gateway' } });
  assert.notStrictEqual(handed.id, grant.onward);
  log.debug('Leaving sameToIt().');
}

async function revoke(s, id) {
  log.debug('Entering revoke().');
  await kit.admin(s.base, '/agent-delegations/revoke', { id: id });
  log.debug('Leaving revoke().');
}

// A hand-off that ran out, and a grant that was revoked half way.
async function ends(s, grant, from, handed) {
  log.debug('Entering ends().');
  const exchanges = s.gateway.can.exchanges;
  let last = handed;
  if (exchanges) {
    await revoke(s, handed.id);
    const alone = await ask(s);
    s.check('a revoked hand-off stops the specialist', function () {
      assert.strictEqual(alone.steps.filter(function (one) {
        return one.step === 'token' && one.place === 'specialist' && one.ok;
      }).length, 1, 'the assistant\'s own grant stands: ' + told(alone));
      assert.ok(!answered(alone), told(alone));
    });
    const until = Date.now() + SHORT_MS;
    const short = await s.handOff('assistant', 'specialist', {
      scopes: ['payroll.read'], operations: ['payroll.read'],
      expiresAt: new Date(until).toISOString() });
    const during = await ask(s);
    s.check('one for less than a minute works while it lasts', function () {
      assert.ok(answered(during), told(during));
    });
    await new Promise(function (resolve) {
      setTimeout(resolve, Math.max(0, until - Date.now()) + 1000);
    });
    const after = await ask(s);
    const read = await called(s, 'payroll-read');
    s.check('and not after it', function () {
      assert.ok(short.id !== handed.id);
      assert.ok(!answered(after) && read.every(function (row) {
        return !row.ok;
      }), told([after, read]));
    });
    last = await s.handOff('assistant', 'specialist', {
      scopes: ['payroll.read'], operations: ['payroll.read'] });
  }

  // Between the two messages the assistant keeps its token for the
  // specialist, which nobody took back.
  const waiting = await ask(s, TWICE, { pauseAfter: 1 });
  const once = await s.ran('payroll-read');
  s.check('the first of two messages was answered', function () {
    assert.strictEqual(waiting.status, 'waiting', told(waiting));
    assert.ok(once, told(waiting));
  });
  const page = await s.people.alice.delegation(from.id, 'revoke');
  const picture = await s.people.alice.screenshot();
  if (!exchanges) {
    // The grant to the gateway is another one, and it still stands.
    const still = await s.goOn('assistant', waiting);
    const read = await s.ran('payroll-read');
    s.check('the gateway\'s own grant outlives the assistant\'s, so the ' +
      'specialist still reads', function () {
      assert.ok(read, told(still));
      assert.deepStrictEqual(read.claims.relationshipId, grant.onward);
    });
    await s.people.alice.delegation(grant.id, 'revoke');
    const stopped = await ask(s);
    s.check('with both revoked the assistant can ask nobody', function () {
      assert.ok(!answered(stopped), told(stopped));
      assert.ok(!s.tokenFor(stopped, 'specialist'), told(stopped));
    });
  } else {
    await s.goOn('assistant', waiting);
  }
  const late = await called(s, 'payroll-read');
  s.check('and nothing more was read', function () {
    assert.ok(late.every(function (row) {
      return !row.ok;
    }), told(late));
  });
  await s.step({ number: 'C', say: 'Alice revoked her grant between the two ' +
    'messages of one task. The hand-off ended with it, and the specialist ' +
    'got nothing more.',
  facts: { person: 'alice', tool: 'payroll-read', outcome: 'refused' },
  page: { who: 'alice', text: page, picture: picture, shows: ['Revoked',
    s.agents.specialist.displayName], hides: ['Active'] },
  token: { none: 'None was issued after it.' },
  received: { at: 'service:payroll' },
  audit: { action: 'delegation.revoke', q: last.id, contains: [from.id],
           outcome: 'success' } });
  log.debug('Leaving ends().');
}

e2e.play({ name: 'hand-off', paper: '14.3',
  title: 'An agent hands part of its task to another agent',
  needs: ['a2a', 'takesToken', 'exchanges', 'a2aChecks', 'asksAuthzen'],
  world: WORLD, run: scenario });
