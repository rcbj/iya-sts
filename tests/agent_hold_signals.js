// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hold_signals.js
//
// ===========================================================================
// A HOLD TELLS THE AGENT SIGNALS (#3028, section 16).
//
// The production holds instance emits hold-placed and hold-restored
// through ssf/agent_signals. The subject is the hold's user id, with the
// hold and the host it is on. A subject on the body is not read. The spy
// is restored even when an assertion fails. The hold is restored before
// the file ends.
// ===========================================================================

delete process.env.CONFIG_FILE;

const ldap = require('../ldap/ldap_server');
const holds = require('../common/agent_holds');
const agentSignals = require('../ssf/agent_signals');

const log = require('bunyan').createLogger({
  name: 'agent_hold_signals',
  level: process.env.LOG_LEVEL || 'info'
});

const USER = 'hold-signal-user';
const AGENT = 'hold-signal-agent';
const FORGED_SUBJECT = 'forged-subject';

function hostList() {
  log.debug('Entering hostList().');
  const list = [{ id: 'Host-1' }, { id: 'Host-2' }];
  log.debug('Leaving hostList().');
  return list;
}

function placeBody(user, agent) {
  log.debug('Entering placeBody().');
  const body = {
    userId: user,
    hostId: '  HOST-1 ',
    hosts: hostList(),
    agentId: agent,
    actor: 'forged',
    subject: FORGED_SUBJECT,
    status: 'cleared',
    at: 1,
    realm: 'somewhere-else',
    standingApprovalIds: ['keep-me']
  };
  log.debug('Leaving placeBody().');
  return body;
}

function remember(seen, body) {
  log.debug('Entering remember().');
  const event = body && typeof body === 'object' ? body : {};
  seen.push({
    type: event.type,
    subject: event.subject,
    realm: event.realm,
    holdId: event.holdId,
    hostId: event.hostId
  });
  log.debug('Leaving remember().');
}

function restoreEmit(signals, owned, original) {
  log.debug('Entering restoreEmit().');
  if (owned) {
    signals.emit = original;
  } else {
    delete signals.emit;
  }
  log.debug('Leaving restoreEmit().');
}

async function run(t) {
  log.debug('Entering run().');
  const made = ldap.createUser(USER, { invent: false, attributes: { cn: USER,
    givenName: 'Hold', sn: 'Signal', mail: USER + '@example.test' } });
  const person = String((made && made.dn) || '');
  const seen = [];
  const owned = Object.prototype.hasOwnProperty.call(
    agentSignals, 'emit');
  const original = agentSignals.emit;
  let holdId = '';
  agentSignals.emit = function (body) {
    remember(seen, body);
  };
  try {
    const placed = await holds.place(placeBody(USER, AGENT), 'ada');
    const hold = placed && placed.ok ? placed.hold : null;
    if (hold && hold.id) {
      holdId = hold.id;
    }
    const first = seen[0] || {};
    t.check(placed && placed.ok === true && seen.length === 1 &&
      first.type === 'hold-placed' &&
      person && first.subject === person &&
      first.subject !== FORGED_SUBJECT &&
      first.subject !== 'forged' &&
      hold && first.realm === hold.realm &&
      first.realm !== 'somewhere-else' &&
      first.holdId === hold.id && first.hostId === hold.hostId,
      '1. place emits one hold-placed, subject the user, naming the ' +
        'hold and its host',
      JSON.stringify({ seen: seen, placed: placed }));
    const cleared = await holds.restore({
      holdId: holdId,
      hosts: hostList(),
      actor: 'forged',
      subject: FORGED_SUBJECT,
      realm: 'somewhere-else'
    }, 'bea');
    if (cleared && cleared.ok === true) {
      holdId = '';
    }
    const again = seen[1] || {};
    const placedEvent = seen[0] || {};
    t.check(cleared && cleared.ok === true && seen.length === 2 &&
      again.type === 'hold-restored' &&
      again.subject === person &&
      again.subject !== FORGED_SUBJECT &&
      again.holdId === placedEvent.holdId &&
      placedEvent.type === 'hold-placed',
      '2. restore emits hold-restored for that hold',
      JSON.stringify({ seen: seen, cleared: cleared }));
  } finally {
    if (holdId) {
      try {
        await holds.restore({
          holdId: holdId,
          hosts: hostList()
        }, 'bea');
      } catch (e) {
        // The spy is restored below even when this restore throws.
        // A held row would cover later checks for this user.
        log.debug('Caught in run(): ' + ((e && e.message) || e));
      }
    }
    restoreEmit(agentSignals, owned, original);
    log.debug('Leaving run().');
  }
}

module.exports = {
  name: 'agent_hold_signals',
  describe: 'A hold tells the agent signals (#3028): place and restore ' +
    'each emit one event naming the person, the hold and the host',
  run: run
};
