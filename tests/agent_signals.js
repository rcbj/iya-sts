// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_signals.js
//
// ===========================================================================
// AGENT SIGNALS (#3028, section 16), in process.
//
// The module queues an event only when emit is called, and transmit
// hands it to the sender this instance was built with. An unknown
// type is refused. The 129th unhanded event is accepted by discarding
// the oldest, and that subject is blocked until clear: the next token
// use and the next authorization are refused, and a cached permit is
// not returned. A handed event is what gets dropped once one exists,
// so more than 128 events still all reach the sender across transmit
// calls. A permit older than the instance's bound is not returned.
// A runtime-compromise event suspends that agent through the
// register. A delegation-suspended event does not.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const fs = require('fs');
const path = require('path');
const Module = require('module');

const agentSignals = require('../ssf/agent_signals');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_signals',
  level: process.env.LOG_LEVEL || 'info' });

const TYPES = [
  'delegation-created',
  'delegation-suspended',
  'delegation-revoked',
  'credential-issued',
  'credential-rotated',
  'hold-placed',
  'hold-restored',
  'runtime-compromise'
];

const UNKNOWN_TYPE = 'That event type is not one this emitter sends.';
const NO_SUBJECT = 'Name the subject.';
const NO_REALM = 'Name the realm.';
const NO_SENDER = 'Name the sender.';
const SEND_FAILED = 'The sender did not take the event. It stays ' +
  'unhanded.';
const NO_STORE = 'The event could not be stored. Nothing already ' +
  'stored was dropped.';
const NO_TIME = 'Name when the permit was cached and what time it ' +
  'is now.';
const TOKEN_BLOCKED = 'The next token use is refused until the ' +
  'block is cleared.';
const AUTHZ_BLOCKED = 'The next authorization is refused until the ' +
  'block is cleared.';

const CAP = 128;

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function make(options) {
  log.debug('Entering make().');
  const AgentSignals = agentSignals.constructor;
  const made = new AgentSignals(options || {});
  log.debug('Leaving make().');
  return made;
}

function emitMany(signals, count, realm, type, subjectAt) {
  log.debug('Entering emitMany().');
  const results = [];
  let failed = null;
  for (let i = 0; i < count; i++) {
    const emitted = signals.emit({
      type: type,
      subject: subjectAt(i),
      realm: realm
    });
    results.push(emitted);
    if (!emitted.ok && !failed) {
      failed = emitted;
    }
  }
  log.debug('Leaving emitMany().');
  return { results: results, failed: failed };
}

function run(t) {
  log.debug('Entering run().');
  onlyWhenAsked(t);
  knownTypes(t);
  refusedInputs(t);
  discardBlocks(t);
  handedFirst(t);
  manyReachSender(t);
  senderFailures(t);
  noSharedSignals(t);
  permitAge(t);
  separateInboxes(t);
  compromiseSuspends(t);
  log.debug('Leaving run().');
}

function onlyWhenAsked(t) {
  log.debug('Entering onlyWhenAsked().');
  t.log.info('=== 1. an event is queued only by emit ===');
  const got = [];
  const signals = make({
    sender: function (event) {
      got.push(event);
    }
  });
  t.equal(typeof signals.registerRoutes, 'undefined',
    '1a. the module registers no route');
  t.check(signals.transmit().ok === true && got.length === 0 &&
    signals.tokenUse('agent-1', 'realm-a').ok === true &&
    signals.authorize('agent-1', 'realm-a').ok === true &&
    signals.permit('agent-1', 'realm-a', 0, 1) === null,
    '1b. transmit, token use, authorization and permit emit nothing',
    JSON.stringify(got));
  const queued = signals.emit({
    type: 'credential-issued',
    subject: 'agent-1',
    realm: 'realm-a'
  });
  t.check(queued.ok === true && queued.suspendAgent === false &&
    got.length === 0 && clean(queued),
    '1c. emit queues and does not call the sender',
    JSON.stringify([queued, got]));
  const sent = signals.transmit();
  t.check(sent.ok === true && got.length === 1 &&
    got[0].type === 'credential-issued' &&
    got[0].subject === 'agent-1' && got[0].realm === 'realm-a' &&
    got[0].id === queued.id,
    '1d. transmit hands that event to the sender',
    JSON.stringify(got));
  log.debug('Leaving onlyWhenAsked().');
}

function knownTypes(t) {
  log.debug('Entering knownTypes().');
  t.log.info('=== 2. the eight types, and runtime-compromise ===');
  const AgentSignals = agentSignals.constructor;
  t.check(JSON.stringify(AgentSignals.TYPES) === JSON.stringify(TYPES),
    '2a. the type list is the section\'s eight',
    JSON.stringify(AgentSignals.TYPES));
  const got = [];
  const signals = make({
    sender: function (event) {
      got.push(event.type);
    }
  });
  let suspends = 0;
  let other = 0;
  let bad = null;
  for (let i = 0; i < TYPES.length; i++) {
    const emitted = signals.emit({
      type: TYPES[i],
      subject: 'agent-' + i,
      realm: 'realm-a'
    });
    if (!emitted.ok) {
      bad = emitted;
    } else if (emitted.suspendAgent === true) {
      suspends += 1;
      if (TYPES[i] !== 'runtime-compromise') {
        other += 1;
      }
    } else if (emitted.suspendAgent !== false) {
      other += 1;
    }
  }
  const sent = signals.transmit();
  t.check(!bad && suspends === 1 && other === 0 && sent.ok === true &&
    JSON.stringify(got) === JSON.stringify(TYPES),
    '2b. each type is handed, and only runtime-compromise suspends',
    JSON.stringify([bad, suspends, other, got]));
  log.debug('Leaving knownTypes().');
}

function refusedInputs(t) {
  log.debug('Entering refusedInputs().');
  t.log.info('=== 3. a missing input or an unknown type is refused ===');
  const got = [];
  const signals = make({
    sender: function (event) {
      got.push(event);
    }
  });
  expect(t, signals.emit({
    type: 'delegation-revoked', realm: 'realm-a'
  }), 'STS-AGENT-0231', NO_SUBJECT,
    '3a. a missing subject is refused');
  expect(t, signals.emit({
    type: 'delegation-revoked', subject: '   ', realm: 'realm-a'
  }), 'STS-AGENT-0231', NO_SUBJECT,
    '3b. a blank subject is refused');
  expect(t, signals.emit({
    type: 'delegation-revoked', subject: 'agent-1'
  }), 'STS-AGENT-0232', NO_REALM,
    '3c. a missing realm is refused, not taken as the default');
  expect(t, signals.emit({
    type: 'delegation-revoked', subject: 'agent-1', realm: 1
  }), 'STS-AGENT-0232', NO_REALM,
    '3d. a realm that is not a string is refused');
  expect(t, signals.emit({
    subject: 'agent-1', realm: 'realm-a'
  }), 'STS-AGENT-0230', UNKNOWN_TYPE,
    '3e. a missing type is refused');
  expect(t, signals.emit({
    type: 'Runtime-compromise', subject: 'agent-1', realm: 'realm-a'
  }), 'STS-AGENT-0230', UNKNOWN_TYPE,
    '3f. an unknown type is refused');
  const queued = signals.emit({
    type: 'hold-restored', subject: 'agent-1', realm: ''
  });
  t.check(queued.ok === true && queued.realm === '' && got.length === 0 &&
    signals.blocked('agent-1', '') === false &&
    signals.blocked('', 'realm-a') === false,
    '3g. the default realm is the empty string, and nothing is blocked',
    JSON.stringify(queued));
  expect(t, signals.tokenUse('', 'realm-a'), 'STS-AGENT-0239',
    NO_SUBJECT, '3h. a token use with no subject is refused');
  expect(t, signals.tokenUse('agent-1'), 'STS-AGENT-0240', NO_REALM,
    '3i. a token use with no realm is refused');
  expect(t, signals.authorize('', 'realm-a'), 'STS-AGENT-0242',
    NO_SUBJECT, '3j. an authorization with no subject is refused');
  expect(t, signals.authorize('agent-1', null), 'STS-AGENT-0243',
    NO_REALM, '3k. an authorization with no realm is refused');
  log.debug('Leaving refusedInputs().');
}

function discardBlocks(t) {
  log.debug('Entering discardBlocks().');
  t.log.info('=== 4. a discarded event blocks the next use ===');
  const got = [];
  const signals = make({
    maxPermitAgeMs: 1000,
    sender: function (event) {
      got.push(event);
    }
  });
  const realm = 'realm-a';
  const first = emitMany(signals, CAP, realm, 'delegation-revoked',
    function (i) {
      return 'agent-' + i;
    });
  t.check(!first.failed &&
    signals.blocked('agent-0', realm) === false &&
    signals.tokenUse('agent-0', realm).ok === true,
    '4a. a full inbox of unhanded events has not blocked anyone',
    JSON.stringify(first.failed));
  const extra = signals.emit({
    type: 'delegation-suspended',
    subject: 'agent-extra',
    realm: realm
  });
  t.check(extra.ok === true && extra.suspendAgent === false &&
    clean(extra) && signals.blocked('agent-0', realm) === true &&
    signals.blocked('agent-1', realm) === false &&
    signals.blocked('agent-extra', realm) === false &&
    signals.blocked('agent-0', 'realm-b') === false,
    '4b. the 129th is accepted and the oldest subject is blocked',
    JSON.stringify(extra));
  expect(t, signals.tokenUse('agent-0', realm), 'STS-AGENT-0241',
    TOKEN_BLOCKED, '4c. the next token use is refused');
  expect(t, signals.authorize('agent-0', realm), 'STS-AGENT-0244',
    AUTHZ_BLOCKED, '4d. the next authorization is refused');
  t.check(signals.tokenUse('agent-1', realm).ok === true &&
    signals.authorize('agent-extra', realm).ok === true,
    '4e. a subject that was kept is not refused');
  t.equal(signals.permit('agent-0', realm, 5000, 5000), null,
    '4f. a cached permit for the blocked subject is not returned');
  const other = signals.permit('agent-0', 'realm-b', 5000, 5000);
  t.check(other && other.decision === 'Permit' &&
    other.subject === 'agent-0' && other.realm === 'realm-b',
    '4g. the same subject in another realm is not blocked',
    JSON.stringify(other));
  const sent = signals.transmit();
  const ids = got.map(function (event) { return event.id; });
  t.check(sent.ok === true && got.length === CAP &&
    ids[0] === 2 && ids[ids.length - 1] === CAP + 1 &&
    signals.blocked('agent-0', realm) === true,
    '4h. transmit hands the kept events and the block remains',
    JSON.stringify([got.length, ids[0], ids[ids.length - 1]]));
  expect(t, signals.clear('', realm), 'STS-AGENT-0231', NO_SUBJECT,
    '4i. clearing no subject is refused');
  expect(t, signals.clear('agent-0'), 'STS-AGENT-0232', NO_REALM,
    '4j. clearing with no realm is refused');
  t.equal(signals.blocked('agent-0', realm), true,
    '4k. a refused clear leaves the block');
  const cleared = signals.clear('agent-0', realm);
  t.check(cleared.ok === true &&
    signals.blocked('agent-0', realm) === false &&
    signals.tokenUse('agent-0', realm).ok === true &&
    signals.authorize('agent-0', realm).ok === true,
    '4l. clear lifts the block, and the next use is allowed',
    JSON.stringify(cleared));
  const again = signals.permit('agent-0', realm, 5000, 5000);
  t.check(again && again.decision === 'Permit' &&
    again.cachedAt === 5000,
    '4m. after clear a young permit is returned',
    JSON.stringify(again));
  log.debug('Leaving discardBlocks().');
}

function handedFirst(t) {
  log.debug('Entering handedFirst().');
  t.log.info('=== 5. room is made by dropping a handed event ===');
  const got = [];
  const signals = make({
    sender: function (event) {
      got.push(event.id);
    }
  });
  const realm = 'realm-a';
  const wave = emitMany(signals, CAP, realm, 'credential-rotated',
    function (i) {
      return 'kept-' + i;
    });
  const firstSend = signals.transmit();
  const extra = signals.emit({
    type: 'hold-placed',
    subject: 'kept-extra',
    realm: realm
  });
  const secondSend = signals.transmit();
  const blocked = signals.blocked('kept-0', realm);
  t.check(!wave.failed && firstSend.ok === true && extra.ok === true &&
    secondSend.ok === true && blocked === false &&
    got.length === CAP + 1 && got[0] === 1 &&
    got[got.length - 1] === extra.id &&
    signals.tokenUse('kept-0', realm).ok === true,
    '5. the 129th drops the oldest handed event and does not block',
    JSON.stringify([extra, got.length, got[0], blocked]));
  log.debug('Leaving handedFirst().');
}

function manyReachSender(t) {
  log.debug('Entering manyReachSender().');
  t.log.info('=== 6. more than 128 events all reach the sender ===');
  const got = [];
  const signals = make({
    sender: function (event) {
      got.push(event.id);
    }
  });
  const realm = 'realm-a';
  const total = CAP + 72;
  let failed = null;
  for (let i = 0; i < total; i++) {
    const emitted = signals.emit({
      type: 'credential-issued',
      subject: 'agent-burst',
      realm: realm
    });
    if (!emitted.ok && !failed) {
      failed = emitted;
    }
    if ((i + 1) % CAP === 0) {
      const sent = signals.transmit();
      if (!sent.ok && !failed) {
        failed = sent;
      }
    }
  }
  const tail = signals.transmit();
  let gap = false;
  for (let n = 0; n < got.length; n++) {
    if (got[n] !== n + 1) {
      gap = true;
    }
  }
  t.check(!failed && tail.ok === true && got.length === total &&
    gap === false && signals.blocked('agent-burst', realm) === false &&
    signals.tokenUse('agent-burst', realm).ok === true,
    '6. 200 events are handed across transmit calls, none discarded',
    JSON.stringify([failed, got.length, gap]));
  log.debug('Leaving manyReachSender().');
}

function senderFailures(t) {
  log.debug('Entering senderFailures().');
  t.log.info('=== 7. a sender that is missing or throws ===');
  const store = {};
  const waiting = make({ store: store });
  const queued = waiting.emit({
    type: 'hold-placed',
    subject: 'agent-1',
    realm: 'realm-a'
  });
  expect(t, waiting.transmit(), 'STS-AGENT-0233', NO_SENDER,
    '7a. transmit without a sender is refused');
  t.equal(waiting.blocked('agent-1', 'realm-a'), false,
    '7b. a refused transmit does not block');
  const got = [];
  let fail = true;
  const signals = make({
    store: store,
    sender: function (event) {
      if (fail) {
        fail = false;
        throw new Error('down');
      }
      got.push(event.id);
    }
  });
  const second = signals.emit({
    type: 'hold-restored',
    subject: 'agent-2',
    realm: 'realm-a'
  });
  expect(t, signals.transmit(), 'STS-AGENT-0234', SEND_FAILED,
    '7c. a sender that throws leaves the event unhanded');
  t.check(got.length === 0 && second.ok === true &&
    signals.blocked('agent-1', 'realm-a') === false,
    '7d. the throw did not hand or block',
    JSON.stringify([got, second]));
  const again = signals.transmit();
  t.check(again.ok === true && JSON.stringify(got) ===
    JSON.stringify([queued.id, second.id]),
    '7e. the next transmit hands both, the first one first',
    JSON.stringify(got));
  const broken = {
    nextId: 0,
    inboxes: new Proxy({}, {
      get: function () {
        throw new Error('inbox');
      }
    }),
    blocks: {},
    closed: {}
  };
  const unstored = make({ store: broken, sender: function () {} });
  expect(t, unstored.emit({
    type: 'delegation-created',
    subject: 'agent-1',
    realm: 'realm-a'
  }), 'STS-AGENT-0235', NO_STORE,
    '7f. an inbox that cannot be written is refused');
  t.equal(unstored.blocked('agent-1', 'realm-a'), false,
    '7g. a refused emit blocks nobody');
  const hostile = {
    blocks: new Proxy(Object.create(null), {
      set: function () {
        throw new Error('block');
      }
    })
  };
  const partial = make({
    store: hostile,
    sender: function (event) {
      got.push(event.id);
    }
  });
  const kept = emitMany(partial, CAP, 'realm-b', 'delegation-created',
    function (i) {
      return 'row-' + i;
    });
  expect(t, partial.emit({
    type: 'delegation-created',
    subject: 'row-extra',
    realm: 'realm-b'
  }), 'STS-AGENT-0235', NO_STORE,
    '7h. a discard whose block cannot be stored is not performed');
  t.equal(partial.blocked('row-0', 'realm-b'), false,
    '7i. the oldest subject was not discarded');
  const flushed = partial.transmit();
  t.check(!kept.failed && flushed.ok === true,
    '7j. the events that were stored are still handed',
    JSON.stringify([kept.failed, flushed]));
  log.debug('Leaving senderFailures().');
}

function noSharedSignals(t) {
  log.debug('Entering noSharedSignals().');
  t.log.info('=== 8. transmit does not load shared signals ===');
  const sourcePath = path.join(__dirname, '..', 'ssf', 'agent_signals.ts');
  const source = fs.readFileSync(sourcePath, 'utf8');
  const start = source.indexOf('transmit(): Json {');
  const end = source.indexOf('blocked(subject: string');
  const body = source.slice(start, end);
  t.check(start >= 0 && end > start &&
    body.indexOf('require.cache') < 0 &&
    body.indexOf('ssf/ssf') < 0 &&
    body.indexOf('require(') < 0 &&
    body.indexOf('require.resolve') < 0 &&
    source.indexOf('require.cache') < 0 &&
    source.indexOf('ssf/ssf') < 0,
    '8a. transmit does not name the shared-signals module',
    'start=' + start + ' end=' + end);
  const got = [];
  const signals = make({
    sender: function (event) {
      got.push(event.type);
    }
  });
  signals.emit({
    type: 'delegation-created',
    subject: 'agent-1',
    realm: 'realm-a'
  });
  const original = Module.prototype.require;
  const seen = [];
  Module.prototype.require = function (id) {
    seen.push(String(id));
    return original.apply(this, arguments);
  };
  let sent = null;
  try {
    sent = signals.transmit();
  } finally {
    Module.prototype.require = original;
  }
  const named = seen.filter(function (id) {
    return id.indexOf('ssf') >= 0;
  });
  t.check(sent && sent.ok === true && got.length === 1 &&
    named.length === 0,
    '8b. the sender is called and no ssf module is loaded',
    JSON.stringify([sent, got, named, seen]));
  log.debug('Leaving noSharedSignals().');
}

function permitAge(t) {
  log.debug('Entering permitAge().');
  t.log.info('=== 9. a permit older than the bound is not returned ===');
  const strict = make({ sender: function () {} });
  const loose = make({ maxPermitAgeMs: 100, sender: function () {} });
  const negative = make({ maxPermitAgeMs: -5, sender: function () {} });
  t.equal(strict.permit('agent-1', 'realm-a', 0, 1), null,
    '9a. the default bound returns nothing cached earlier');
  const same = strict.permit('agent-1', 'realm-a', 5, 5);
  t.check(same && same.decision === 'Permit' && same.cachedAt === 5 &&
    same.subject === 'agent-1' && clean(same),
    '9b. a permit cached at this instant is returned',
    JSON.stringify(same));
  const atBound = loose.permit('agent-1', 'realm-a', 0, 100);
  const older = loose.permit('agent-1', 'realm-a', 0, 101);
  const future = loose.permit('agent-1', 'realm-a', 10, 9);
  t.check(atBound && atBound.decision === 'Permit' &&
    atBound.realm === 'realm-a' && older === null && future === null,
    '9c. the bound is the instance\'s, and a future cache is not returned',
    JSON.stringify([atBound, older, future]));
  t.equal(negative.permit('agent-1', 'realm-a', 0, 1), null,
    '9d. a negative bound is not a permit that never expires');
  expect(t, loose.permit('', 'realm-a', 0, 0), 'STS-AGENT-0236',
    NO_SUBJECT, '9e. a permit with no subject is refused');
  expect(t, loose.permit('agent-1', 2, 0, 0), 'STS-AGENT-0237',
    NO_REALM, '9f. a permit with no realm is refused');
  expect(t, loose.permit('agent-1', 'realm-a', 0, undefined),
    'STS-AGENT-0238', NO_TIME,
    '9g. a missing time is refused, not read off the clock');
  const other = make({ maxPermitAgeMs: 0, sender: function () {} });
  t.equal(other.permit('agent-1', 'realm-a', 0, 1), null,
    '9h. another instance does not inherit a looser bound');
  log.debug('Leaving permitAge().');
}

function separateInboxes(t) {
  log.debug('Entering separateInboxes().');
  t.log.info('=== 10. realms do not share an inbox or a block ===');
  const got = [];
  const store = {};
  const one = make({
    store: store,
    sender: function (event) {
      got.push(event.realm + ':' + event.subject);
    }
  });
  const two = make({ store: store, sender: function () {} });
  const home = emitMany(one, CAP, '', 'hold-placed', function (i) {
    return 'home-' + i;
  });
  const away = emitMany(one, CAP, 'realm-b', 'hold-placed',
    function (i) {
      return 'away-' + i;
    });
  const extra = one.emit({
    type: 'hold-placed',
    subject: 'away-extra',
    realm: 'realm-b'
  });
  t.check(!home.failed && !away.failed && extra.ok === true &&
    one.blocked('away-0', 'realm-b') === true &&
    two.blocked('away-0', 'realm-b') === true &&
    one.blocked('home-0', '') === false &&
    two.blocked('home-0', '') === false,
    '10a. the other realm\'s oldest is blocked, and a second ' +
    'instance sees it',
    JSON.stringify(extra));
  const alone = make({ sender: function () {} });
  t.equal(alone.blocked('away-0', 'realm-b'), false,
    '10b. an instance with its own store does not see the block');
  const cleared = two.clear('away-0', 'realm-b');
  t.check(cleared.ok === true &&
    one.blocked('away-0', 'realm-b') === false,
    '10c. clear on the shared store lifts the block',
    JSON.stringify(cleared));
  one.emit({
    type: 'hold-placed', subject: 'away-0', realm: 'realm-b'
  });
  const sent = one.transmit();
  let homeKept = 0;
  for (let i = 0; i < got.length; i++) {
    if (got[i].indexOf(':home-') === 0) {
      homeKept += 1;
    }
  }
  t.check(sent.ok === true && homeKept === CAP,
    '10d. the default realm\'s events are all handed',
    JSON.stringify([got.length, homeKept]));
  log.debug('Leaving separateInboxes().');
}

function storedAgent(agents, id) {
  log.debug('Entering storedAgent().');
  const row = agents.list({ agent: id });
  const agent = row && row.agent ? row.agent : null;
  log.debug('Leaving storedAgent().');
  return agent;
}

function quietSignal(agents, type, subject) {
  log.debug('Entering quietSignal().');
  let threw = '';
  try {
    agents.signal(type, subject);
  } catch (e) {
    // signal() must not throw. The message is the assertion, and the
    // lifecycle checks below still run.
    log.debug('Caught in quietSignal(): ' + ((e && e.message) || e));
    threw = (e && e.message) || String(e);
  }
  log.debug('Leaving quietSignal().');
  return threw;
}

function countedType(seen, type, subject) {
  log.debug('Entering countedType().');
  let n = 0;
  seen.forEach(function (event) {
    if (event && event.type === type && event.subject === subject) {
      n += 1;
    }
  });
  log.debug('Leaving countedType().');
  return n;
}

function compromiseSuspends(t) {
  log.debug('Entering compromiseSuspends().');
  t.log.info('=== 11. runtime-compromise suspends the agent ===');
  const nodeCrypto = require('crypto');
  const ldap = require('../ldap/ldap_server');
  const agents = require('../common/agents');
  const delegations = require('../common/agent_delegations');
  const signals = require('../ssf/agent_signals');
  const stamp = String(process.pid) + 'x' +
    nodeCrypto.randomBytes(3).toString('hex');
  const who = 'agt-cmp-' + stamp;
  const made = ldap.createUser(who, { invent: false, attributes: {
    givenName: 'Signal', sn: 'Agent',
    mail: who + '@example.test', cn: 'Signal Agent'
  } });
  const live = agents.act('create', {
    owner: who, sponsor: who, purpose: 'live ' + stamp
  }, 'the-admin');
  const liveId = live.agent && live.agent.id;
  const activated = agents.act('activate', { id: liveId }, 'the-admin');
  const person = agents.person(who);
  const dn = person && person.dn ? person.dn : '';
  const granted = agents.delegate({
    delegator: dn,
    delegate: 'urn:uuid:' + liveId,
    sponsor: dn,
    expiresAt: '2099-01-01T00:00:00Z',
    operations: ['read'],
    scopes: ['payroll.read'],
    audiences: ['https://payroll.example'],
    resources: ['acct:1'],
    heldScopes: ['payroll.read'],
    depth: 1
  });
  const relId = granted.relationship && granted.relationship.id;
  const other = agents.act('create', {
    owner: who, sponsor: who, purpose: 'other ' + stamp
  }, 'the-admin');
  const otherId = other.agent && other.agent.id;
  const otherActive = agents.act('activate', { id: otherId },
    'the-admin');
  const aging = agents.act('create', {
    owner: who, sponsor: who, purpose: 'old ' + stamp,
    expiresAt: '2000-01-01T00:00:00Z'
  }, 'the-admin');
  const agingId = aging.agent && aging.agent.id;
  const agingActive = agents.act('activate', { id: agingId },
    'the-admin');
  const dead = agents.act('create', {
    owner: who, sponsor: who, purpose: 'dead ' + stamp
  }, 'the-admin');
  const deadId = dead.agent && dead.agent.id;
  const deadActive = agents.act('activate', { id: deadId }, 'the-admin');
  const revoked = agents.act('revoke', { id: deadId }, 'the-admin');
  const plain = agents.act('create', {
    owner: who, sponsor: who, purpose: 'plain ' + stamp
  }, 'the-admin');
  const plainId = plain.agent && plain.agent.id;
  const plainActive = agents.act('activate', { id: plainId },
    'the-admin');
  const ordinary = agents.act('suspend', { id: plainId }, 'the-admin');
  const got = [];
  const previous = signals.sender;
  signals.sender = function (event) {
    got.push(event);
  };
  let first = '';
  let delegated = '';
  let again = '';
  let aged = '';
  let stayed = '';
  let sent = null;
  try {
    first = quietSignal(agents, 'runtime-compromise', liveId);
    const suspended = storedAgent(agents, liveId);
    const change = suspended && suspended.lifecycleChange;
    const rel = relId ? delegations.read(relId) : null;
    const text = JSON.stringify(suspended || {});
    t.check(made && made.ok !== false && live.ok === true &&
      activated.ok === true && granted.ok === true &&
      first === '' && suspended &&
      suspended.lifecycle === 'suspended' &&
      suspended.effectiveLifecycle === 'suspended' &&
      change && change.actor === '' && change.from === 'active' &&
      change.to === 'suspended' &&
      change.reason === 'runtime-compromise' &&
      text.indexOf('access_token') < 0 && text.indexOf('STS-') < 0 &&
      rel && rel.ok === true && rel.authority === false &&
      rel.relationship && rel.relationship.status === 'suspended',
      '11a. runtime-compromise suspends the live agent and grants ' +
      'nothing',
      JSON.stringify({ first: first, agent: suspended, rel: rel,
        granted: granted.ok }));
    delegated = quietSignal(agents, 'delegation-suspended', otherId);
    const still = storedAgent(agents, otherId);
    t.check(other.ok === true && otherActive.ok === true &&
      delegated === '' && still && still.lifecycle === 'active',
      '11b. delegation-suspended does not suspend an active agent',
      JSON.stringify({ delegated: delegated, agent: still }));
    again = quietSignal(agents, 'runtime-compromise', liveId);
    const twice = storedAgent(agents, liveId);
    const twiceChange = twice && twice.lifecycleChange;
    t.check(again === '' && twice &&
      twice.lifecycle === 'suspended' &&
      twiceChange && twiceChange.from === 'active' &&
      twiceChange.actor === '',
      '11c. a second runtime-compromise leaves the agent suspended',
      JSON.stringify({ again: again, agent: twice }));
    aged = quietSignal(agents, 'runtime-compromise', agingId);
    stayed = quietSignal(agents, 'runtime-compromise', deadId);
    const old = storedAgent(agents, agingId);
    const gone = storedAgent(agents, deadId);
    const plainNow = storedAgent(agents, plainId);
    sent = signals.transmit();
    t.check(aging.ok === true && agingActive.ok === true &&
      dead.ok === true && deadActive.ok === true &&
      revoked.ok === true && plain.ok === true &&
      plainActive.ok === true && ordinary.ok === true &&
      aged === '' && stayed === '' &&
      old && old.lifecycle === 'active' &&
      old.effectiveLifecycle === 'expired' &&
      gone && gone.lifecycle === 'revoked' &&
      plainNow && plainNow.lifecycle === 'suspended' &&
      sent && sent.ok === true &&
      countedType(got, 'runtime-compromise', liveId) === 2 &&
      countedType(got, 'runtime-compromise', otherId) === 0 &&
      countedType(got, 'runtime-compromise', plainId) === 0 &&
      countedType(got, 'runtime-compromise', agingId) === 1 &&
      countedType(got, 'runtime-compromise', deadId) === 1 &&
      countedType(got, 'delegation-suspended', otherId) === 1,
      '11d. an expired or revoked agent is left, and an ordinary ' +
      'suspend is not a runtime-compromise',
      JSON.stringify({ aged: aged, stayed: stayed, old: old,
        gone: gone, plain: plainNow, sent: sent,
        types: got.map(function (event) { return event.type; }) }));
  } finally {
    signals.sender = previous;
    log.debug('Leaving compromiseSuspends().');
  }
}

module.exports = {
  name: 'agent_signals',
  describe: 'Agent signals (#3028 section 16): eight event types, an ' +
    'inbox that accepts a 129th by dropping the oldest handed event, ' +
    'a discarded event that blocks the next token use and ' +
    'authorization until clear, a permit older than the bound not ' +
    'returned, transmit calling the sender it was built with, and a ' +
    'runtime-compromise event suspending the agent',
  run: require('./tools/operation_classes').during('read=read',
    run)
};
