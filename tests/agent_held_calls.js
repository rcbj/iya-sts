// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_held_calls.js
//
// ===========================================================================
// A CALL THAT WAITS FOR A PERSON, SENT AGAIN AT EITHER OF TWO NODES (#3328).
//
//   A  a call is asked about once: with its state, a wrong one or none, it
//      waits, and nobody is told again
//   B  approved, it goes through with a state it was given, once. With a
//      wrong one it is given another, and nothing is spent
//   C  a state is good for nothing with another agent, session, delegation,
//      audience, scope, operation, resource or argument: the answer is the
//      one a wrong state gets
//   D  used: the same call without a state is a new request, and with one it
//      is refused. Denied, or out of time: refused either way
//   E  another node: asked again there before anybody answered, there is one
//      request and one message; both at once, too; approved, one of the two
//      goes through
//   F  a node that cannot hear the others decides nothing
//   G  the state is kept as a hash, and only the newest eight
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'agent_held_calls',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'agents.approvals';
const ASSERTIONS = 29;
const AGENT = 'urn:uuid:66666666-6666-4666-8666-666666666666';
const OTHER = 'urn:uuid:77777777-7777-4777-8777-777777777777';
const WRONG = 'sts-hold.' + 'x'.repeat(43);

const LIVE = {
  approvers: {
    agents: function () {
      return ['urn:uuid:one'];
    },
    nameOf: function () {
      return '';
    },
    of: function () {
      return { person: 'alice', group: '' };
    },
    available: function () {
      return true;
    },
    memberOf: function () {
      return false;
    },
    members: function () {
      return Promise.resolve([]);
    }
  },
  ended: function () {
    return null;
  },
  covers: function () {
    return true;
  },
  // No delegation is registered, so the kind is said here. '' is not
  // an approval, and answer() would leave the request pending (#3328).
  kindOf: function () {
    return 'ciba';
  },
  schemas: function () {
    return require('./tools/agent_schemas_open');
  }
};

function asking(resource, more) {
  log.debug('Entering asking(). ' + resource);
  log.debug('Leaving asking().');
  return Object.assign({ agentId: AGENT, relationshipId: 'rel-1',
    sessionId: 'session-1', scopes: ['pay'],
    audiences: ['https://bank.example'],
    transaction: { actions: ['pay'], identifier: resource,
                   details: { invoice: '7' } },
    approval: 'ciba', subject: 'uid=alice', risk: 'LOW',
    refusal: function () {
      return null;
    } }, more || {});
}

const EXACT = '{"invoice":"7"}';

async function body(t, node) {
  log.debug('Entering body().');
  require('../common/protocol_stack');
  const approvals = require('../common/agent_approvals');
  const { AgentHeldCalls } = require('../common/agent_held_calls');
  const Approvals = approvals.constructor;
  const mail = [];
  const live = Object.assign({ mail: function () {
    return { send: function (message) {
      mail.push(message);
    } };
  } }, LIVE);
  const here = new Approvals(live);
  const rows = Approvals.localStore();
  const there = new Approvals(Object.assign({ store: rows }, live));
  let clock = 0;
  let hears = true;
  // What the other node does before it answers about a request it has not.
  let arrives = async function () {
    log.debug('Entering arrives(). Leaving arrives().');
  };
  const held = function (register) {
    return new AgentHeldCalls({ approvals: register,
      catchUp: async function () {
        await arrives(register);
        return hears;
      }, now: function () {
        return Date.now() + clock;
      } });
  };
  const near = held(here);
  const far = held(there);
  const about = function (resource) {
    return approvals.deps.store.all().concat(rows.all())
      .filter(function (row) {
        return row.transaction.identifier === resource;
      });
  };
  const answer = function (resource, yes) {
    return here.answer(here.waitingFor('alice').filter(function (row) {
      return row.resource === resource;
    })[0].id, 'alice', yes, {});
  };
  const waits = function (out) {
    return out.ok === false && /^sts-hold\./.test(out.state || '');
  };
  const brief = function (out) {
    return JSON.stringify(out);
  };

  // --- A.
  let one = asking('a');
  const first = await near.settle(one, EXACT, '');
  t.check(waits(first), 'A. the first call waits', brief(first));
  const again = await near.settle(one, EXACT, first.state);
  t.equal(again.state, first.state, 'A. sent again, it still waits');
  const lost = await near.settle(one, EXACT, WRONG);
  const none = await near.settle(one, EXACT, '');
  const own = await near.settle(one, EXACT, 'a-tool\'s-own');
  t.check([lost, none, own].every(waits) && lost.state !== WRONG,
    'A. with a wrong state, with none, and with a tool\'s own, it waits',
    brief([lost, none, own]));
  t.check(about('a').length === 1 && mail.length === 1,
    'A. and that is one request and one message',
    about('a').length + ' ' + mail.length);

  // --- B.
  await answer('a', true);
  const wrong = await near.settle(one, EXACT, WRONG);
  t.check(waits(wrong) && about('a')[0].state === 'approved',
    'B. approved, a wrong state spends nothing', brief(wrong));
  const many = await Promise.all(Array.from({ length: 10 }, function () {
    return near.settle(one, EXACT, first.state);
  }));
  t.equal(many.filter(function (out) {
    return out.ok;
  }).length, 1, 'B. sent ten times at once with its state, one goes through');
  t.check(many.every(function (out) {
    return out.ok || !out.state;
  }), 'B. and no other waits', brief(many));

  // --- C.
  one = asking('c');
  const mine = await near.settle(one, EXACT, '');
  await answer('c', true);
  const sent = mail.length;
  const others = {
    agent: [asking('c', { agentId: OTHER }), EXACT],
    session: [asking('c', { sessionId: 'session-2' }), EXACT],
    delegation: [asking('c', { relationshipId: 'rel-2' }), EXACT],
    audience: [asking('c', { audiences: ['https://b.example'] }), EXACT],
    scope: [asking('c', { scopes: ['pay', 'more'] }), EXACT],
    operation: [asking('c', { transaction: Object.assign({}, one.transaction,
      { actions: ['read'] }) }), EXACT],
    resource: [asking('c2'), EXACT],
    argument: [asking('c', { transaction: Object.assign({}, one.transaction,
      { details: { invoice: '8' } }) }), '{"invoice":"8"}'],
    type: [one, '{"invoice":7}']
  };
  for (const name of Object.keys(others)) {
    const [asked, exact] = others[name];
    const got = await near.settle(asked, exact, mine.state);
    const guess = await near.settle(asked, exact, WRONG);
    t.check(got.ok === false && !got.state &&
      got.code === AgentHeldCalls.CODE_GONE && brief(got) === brief(guess),
    'C. the state does nothing with another ' + name, brief([got, guess]));
  }
  t.check(mail.length === sent && about('c').length === 1,
    'C. and nobody was asked', mail.length + ' ' + about('c').length);

  // --- D.
  t.equal((await near.settle(one, EXACT, mine.state)).ok, true,
    'D. the call itself goes through');
  t.equal((await near.settle(one, EXACT, mine.state)).code,
    Approvals.CODE_SPENT, 'D. and not again with its state');
  const next = await near.settle(one, EXACT, '');
  t.check(waits(next) && about('c').length === 2 && mail.length === sent + 1,
    'D. without a state it is a new call, which a person is asked about',
    brief(next));
  await answer('c', false);
  const denied = [await near.settle(one, EXACT, next.state),
                  await near.settle(one, EXACT, ''),
                  await near.settle(one, EXACT, WRONG)];
  t.check(denied.every(function (out) {
    return !out.ok && !out.state && out.code === Approvals.CODE_DENIED;
  }) && about('c').length === 2 && mail.length === sent + 1,
  'D. denied, it is refused with any state and none, and nobody is asked',
  brief(denied));
  const slow = asking('d');
  const old = await near.settle(slow, EXACT, '');
  clock = about('d')[0].expiresAt - Date.now() + 1;
  const late = [await near.settle(slow, EXACT, old.state),
                await near.settle(slow, EXACT, '')];
  clock = 0;
  t.check(late.every(function (out) {
    return !out.ok && !out.state && out.code === Approvals.CODE_EXPIRED;
  }) && about('d').length === 1, 'D. and so is one nobody answered in time',
  brief(late));

  // --- E. The other node hears of a request when it catches up.
  one = asking('e');
  let before = mail.length;
  const asked = await near.settle(one, EXACT, '');
  await node.minted.flush();
  const key = about('e')[0].key;
  arrives = async function (register) {
    if (register === there && !rows.get(key)) {
      rows.put(key, node.stored(HANDLE, key));
    }
  };
  const elsewhere = await far.settle(one, EXACT, asked.state);
  t.check(elsewhere.state === asked.state && mail.length === before + 1 &&
    about('e').length === 2 && about('e')[0].id === about('e')[1].id,
  'E. sent again at the other node, it is the same request and one message',
  brief([elsewhere, mail.length - before]));
  const alsoNew = await far.settle(one, EXACT, '');
  t.check(waits(alsoNew) && mail.length === before + 1,
    'E. and so it is with no state', brief(alsoNew));
  await answer('e', true);
  await node.minted.flush();
  rows.put(key, node.stored(HANDLE, key));
  const both = await Promise.all([near.settle(one, EXACT, asked.state),
                                  far.settle(one, EXACT, asked.state)]);
  t.equal(both.filter(function (out) {
    return out.ok;
  }).length, 1, 'E. approved, and sent to both at once: one goes through');

  arrives = async function () {
    log.debug('Entering arrives(). Leaving arrives().');
  };
  one = asking('e2');
  before = mail.length;
  const together = await Promise.all([near.settle(one, EXACT, ''),
                                      far.settle(one, EXACT, '')]);
  t.check(together.every(waits) && about('e2').length === 1 &&
    mail.length === before + 1,
  'E. two nodes that hear of a call at once ask once', brief(together));

  // --- F.
  hears = false;
  one = asking('f');
  const deaf = [await near.settle(one, EXACT, ''),
                await near.settle(one, EXACT, WRONG)];
  hears = true;
  t.check(deaf.every(function (out) {
    return !out.ok && !out.state && out.unknown === true;
  }) && about('f').length === 0, 'F. not hearing the others, it says so',
  brief(deaf));

  // --- G.
  one = asking('g');
  const states = [(await near.settle(one, EXACT, '')).state];
  for (let i = 0; i < 10; i += 1) {
    states.push((await near.settle(one, EXACT, '')).state);
  }
  const row = about('g')[0];
  const text = JSON.stringify(approvals.deps.store.all());
  t.check(row.tickets.length === 8 && states.every(function (state) {
    return text.indexOf(state) < 0 && text.indexOf(state.slice(9)) < 0;
  }), 'G. no state is kept, and eight of their hashes are',
  String(row.tickets.length));
  t.equal((await near.settle(one, EXACT, states[10])).state, states[10],
    'G. the newest is known');
  log.debug('Leaving body().');
}

function run(t) {
  log.debug('Entering run().');
  harness.runInChild(t, __filename, ASSERTIONS);
  log.debug('Leaving run().');
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
}

module.exports = {
  name: 'agent_held_calls',
  describe: 'A call that waits for a person is asked about once and goes ' +
    'through once, at either of two nodes (#3328)',
  run: run
};
