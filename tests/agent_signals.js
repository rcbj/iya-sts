// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_signals.js
//
// ===========================================================================
// WHICH SHARED SIGNALS EVENT EACH CHANGE TO AN AGENT IS (#3028, section 16),
// in process. `tests/protocol/sts_agent_signals.js` causes each through its
// door and receives it; here is what that job cannot see:
//
//   1. every type a register may name becomes a valid event of the
//      catalogue, and every `agent-*` type of the catalogue has one;
//   2. a CAEP type is held to `caep.autoEmitTypes`, this service's own is not;
//   3. a transmitter that throws or rejects fails nothing;
//   4. which applications an event concerns, and that a register which
//      cannot be read withholds it.
// ===========================================================================

const signals = require('../ssf/agent_signals');
const events = require('../ssf/ssf_events');
const subjects = require('../ssf/ssf_subjects');
const sessions = require('../ssf/application_sessions');
const { ENDED_GRACE_MS } = require('../ssf/properties');

const log = require('bunyan').createLogger({ name: 'agent_signals',
  level: process.env.LOG_LEVEL || 'info' });

const AGENT = '0a9e7c52-3a3c-4f0e-9d53-6a1f3b1c2d4e';
const URN = 'urn:uuid:' + AGENT;
const ALICE = { dn: 'uid=sig-alice,ou=users,dc=sig,dc=test',
                username: 'sig-alice', sub: 'urn:uuid:' +
                '7b1d6c1e-52a5-4b7e-8a55-0f1c2d3e4f50' };

// What a register says beside the type, for the types that say more.
const SAID = {
  'credential-issued': { kind: 'certificate' },
  'session-ended': { session: 'ses-1' },
  'risk-level': { current: 'HIGH', previous: 'LOW', reason: 'drift' },
  'agent-status': { current: 'suspended', previous: 'active' },
  'hold-placed': { subject: ALICE.dn, holdId: 'h-1', hostId: 'host-1' },
  'hold-restored': { subject: ALICE.dn, holdId: 'h-1', hostId: 'host-1' }
};

function eventOf(type) {
  log.debug('Entering eventOf(). ' + type);
  const about = /^(delegation|approval)-/.test(type)
    ? { subject: 'row-1', agent: URN } : { subject: AGENT };
  log.debug('Leaving eventOf().');
  return Object.assign({ type: type }, about, SAID[type] || {});
}

// The library over a transmitter that keeps what it is asked to send.
function libraryOver(sent, over) {
  log.debug('Entering libraryOver().');
  const keep = function (family) {
    return function (asked) {
      sent.push(Object.assign({ family: family }, asked));
      return Promise.resolve({ sent: 1, streams: 1 });
    };
  };
  const lib = new signals.AgentSignals(Object.assign(
    signals.AgentSignals.defaultDeps(), {
      ssf: function () {
        return { issuerFor: function () {
          return 'https://sig.test';
        }, emitProtocolEvent: keep('caep'), emitOwnEvent: keep('sts') };
      },
      caep: function () {
        return { autoEmitActs: function () {
          return ['credential', 'revoked', 'risk'];
        } };
      },
      person: function (name) {
        return name === ALICE.dn || name === ALICE.username ? ALICE : null;
      },
      subjectForName: function (name) {
        return name === ALICE.username ? ALICE.sub : '';
      },
      nameForSubject: function (sub) {
        return sub === ALICE.sub ? ALICE.username : '';
      }
    }, over || {}));
  log.debug('Leaving libraryOver().');
  return lib;
}

async function mapped(t) {
  log.debug('Entering mapped().');
  // The library below is given a transmitter; this is what it asks of the
  // real one.
  const real = require('../ssf/ssf');
  t.check(['issuerFor', 'emitProtocolEvent', 'emitOwnEvent'].every(
    function (name) {
      return typeof real[name] === 'function';
    }), '1. the real transmitter has what this asks of it');
  const sent = [];
  const lib = libraryOver(sent);
  const own = {};
  for (const type of signals.TYPES) {
    sent.length = 0;
    await lib.announce(eventOf(type));
    const one = sent[0] || {};
    const uri = (one.family === 'caep' ? events.CAEP_PREFIX
      : events.STS_PREFIX) + one.type;
    const row = events.EVENT_BY_URI[uri];
    const verdict = row ? events.validateEvent(uri,
      row.generate(one.values)) : { ok: false, errors: ['no such type'] };
    const about = subjects.validateSubjectId(one.subject);
    t.check(sent.length === 1 && verdict.ok && about.ok !== false,
      '1. ' + type + ' is sent once, as a valid ' + (one.type || 'event') +
      ' about somebody', JSON.stringify({ sent: sent, verdict: verdict,
        subject: about }));
    if (one.family === 'sts') {
      own[uri] = true;
    }
  }
  const declared = events.STS_EVENTS.map(function (row) {
    return row.uri;
  }).filter(function (uri) {
    return uri.indexOf(events.STS_PREFIX + 'agent-') === 0;
  });
  t.equal(declared.sort().join(), Object.keys(own).sort().join(),
    '1. the catalogue declares the agent events something sends, and no ' +
    'other');
  sent.length = 0;
  await lib.announce(eventOf('credential-issued'));
  await lib.announce(eventOf('credential-revoked'));
  await lib.announce(eventOf('session-ended'));
  await lib.announce(eventOf('hold-placed'));
  const stopped = events.EVENT_BY_URI[events.STS_PREFIX +
    'agent-status-changed'].generate({ current_status: 'quarantined',
    previous_status: 'active' });
  t.equal(stopped.current_status, 'quarantined',
    '1. a quarantined agent is told as quarantined');
  t.equal(JSON.stringify([sent[0].values, sent[1].values.change_type,
    sent[2].subject, sent[3].subject]), JSON.stringify([
    { change_type: 'create', credential_type: 'x509' }, 'revoke',
    { format: 'complex', agent: { format: 'uri', uri: URN },
      session: { format: 'opaque', id: 'ses-1' } },
    { format: 'complex', user: { format: 'iss_sub',
      iss: 'https://sig.test', sub: ALICE.sub },
      agent_host: { format: 'opaque', id: 'host-1' } }]),
  '1. a credential says what happened to it, a session is named beside its ' +
    'agent, and a hold names the person and the host');
  log.debug('Leaving mapped().');
}

async function heldBack(t) {
  log.debug('Entering heldBack().');
  const sent = [];
  const lib = libraryOver(sent, { caep: function () {
    return { autoEmitActs: function () {
      return [];
    } };
  } });
  await lib.announce(eventOf('credential-revoked'));
  await lib.announce(eventOf('agent-status'));
  t.equal(sent.map(function (one) {
    return one.type;
  }).join(), 'agent-status-changed',
  '2. caep.autoEmitTypes holds back the CAEP event and not this service\'s ' +
    'own');
  log.debug('Leaving heldBack().');
}

async function failing(t) {
  log.debug('Entering failing().');
  const outcomes = [];
  const broken = [
    libraryOver([], { ssf: function () {
      throw new Error('no transmitter');
    } }),
    libraryOver([], { ssf: function () {
      return { emitOwnEvent: function () {
        return Promise.reject(new Error('push refused'));
      } };
    } })
  ];
  for (const lib of broken) {
    let threw = '';
    try {
      lib.emit(eventOf('agent-status'));
    } catch (e) {
      log.debug('Caught in failing(): ' + ((e && e.message) || e));
      threw = e.message;
    }
    const answer = await lib.announce(eventOf('agent-status'));
    outcomes.push(threw + '|' + answer.sent + '|' + answer.why);
  }
  const nobody = await libraryOver([]).announce({ type: 'agent-status',
    subject: 'not-an-agent', current: 'active' });
  const unknown = await libraryOver([]).announce({ type: 'agent-exploded',
    subject: AGENT });
  t.equal(outcomes.join(' ; '),
    '|0|no transmitter ; |0|push refused',
    '3. a transmitter that throws, or refuses, fails nothing');
  t.check(nobody.sent === 0 && /names nobody/.test(nobody.why) &&
    unknown.sent === 0 && /no such event type/.test(unknown.why),
  '3. an event about nobody, and one nothing declares, are not sent',
  JSON.stringify([nobody, unknown]));
  log.debug('Leaving failing().');
}

function concerned(t) {
  log.debug('Entering concerned().');
  const row = function (audience, status, agoMs) {
    log.debug('Entering row().');
    log.debug('Leaving row().');
    return { audiences: [audience], resources: [], status: status,
             history: [{ at: new Date(Date.now() - agoMs).toISOString() }] };
  };
  const listed = { ok: true, relationships: [
    row('https://live.test/', 'suspended', 0),
    row('https://just.test/', 'revoked', 1000),
    row('https://past.test/', 'revoked', ENDED_GRACE_MS + 1000)] };
  let readable = true;
  const answer = function () {
    return readable ? listed : { ok: false, errors: ['down'] };
  };
  const lib = libraryOver([], {
    delegations: function () {
      return { delegatorsOf: answer, delegatesOf: answer };
    },
    agents: function () {
      return { clientsOf: function () {
        return ['its-client'];
      } };
    },
    hosts: function () {
      return { get: function (id) {
        return { ok: true, host: { clientId: id + '-client' } };
      } };
    },
    applicationOf: function (target) {
      return target.replace(/^https:\/\/(.*)\/$/, '$1');
    }
  });
  const agent = lib.subjectOf(eventOf('agent-status'));
  const hold = lib.subjectOf(eventOf('hold-placed'));
  const who = function (subject) {
    log.debug('Entering who().');
    log.debug('Leaving who().');
    return ['live.test', 'just.test', 'past.test', 'its-client',
            'host-1-client', 'stranger'].filter(function (name) {
      return lib.covers([name], subject);
    }).join();
  };
  t.equal(who(agent), 'live.test,just.test,its-client',
    '4. an agent concerns what its delegations are for, one just revoked ' +
    'included, and its own client');
  t.equal(who(hold), 'live.test,just.test,host-1-client',
    '4. a hold concerns what the person delegated for, and the host\'s ' +
    'client');
  // The same question through the scope every stream is asked by.
  const scope = new sessions.ApplicationSessions(Object.assign(
    sessions.ApplicationSessions.defaultDeps(), {
      config: { value: function () {
        return 'active-sessions';
      } },
      agentSignals: function () {
        return lib;
      },
      loadApplications: function () {
        return { ssfAllowedEventsFor: function (id) {
          return { identifier: id, names: [id], kinds: [] };
        } };
      }
    }));
  const other = libraryOver([]).subjectOf({ type: 'agent-status',
    subject: '11111111-2222-4333-8444-555555555555' });
  const before = [scope.scope({ createdBy: 'live.test' }, agent),
                  scope.scope({ createdBy: 'stranger' }, agent)];
  readable = false;
  const unread = scope.scope({ createdBy: 'live.test' }, other);
  t.equal(JSON.stringify([before, unread]), '[[true,false],false]',
    '4. an application\'s stream is asked that, and an unreadable register ' +
    'withholds the event');
  log.debug('Leaving concerned().');
}

async function run(t) {
  log.debug('Entering run().');
  await mapped(t);
  await heldBack(t);
  await failing(t);
  concerned(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_signals',
  describe: 'What happens to an AI agent as Shared Signals events (#3028): ' +
    'each change is one valid event, no declared type is without one, a ' +
    'failing transmitter fails nothing, and only the applications concerned ' +
    'hear',
  run: run
};
