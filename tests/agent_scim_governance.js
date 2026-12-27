// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_scim_governance.js
//
// ---------------------------------------------------------------------------
// THE GOVERNANCE EXTENSION OF THE SCIM AGENT RESOURCE (#3028, section 23).
//
//   1. Each lifecycle in the draft's words.
//   2. Each written state is the act of the register that reaches it, or is
//      refused with a sentence, from every lifecycle. Every pair is listed.
//   3. No write lifts a restriction, a reason alone restricts and nothing
//      else, and what a client read can be written back.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({ name: 'agent_scim_governance',
  level: process.env.LOG_LEVEL || 'info' });

const Governance = require('../scim/scim_agent_governance');

const LIVES = ['pending', 'active', 'restricted', 'suspended', 'expired',
  'quarantined', 'revoked', 'terminated'];

const SAID = {
  pending: 'established/', active: 'active/why',
  restricted: 'active/restricted', suspended: 'suspended/why',
  expired: 'suspended/expired', quarantined: 'quarantined/why',
  revoked: 'archived/revoked', terminated: 'archived/terminated'
};

// From, then the act each state written asks for: `-` none, `x` refused.
const ACTS = {
  pending: { established: '-', active: 'activate', suspended: 'x',
    quarantined: 'x', archived: 'revoke' },
  active: { established: 'x', active: '-', suspended: 'suspend',
    quarantined: 'quarantine', archived: 'revoke' },
  restricted: { established: 'x', active: '-', suspended: 'suspend',
    quarantined: 'quarantine', archived: 'revoke' },
  suspended: { established: 'x', active: 'resume', suspended: '-',
    quarantined: 'quarantine', archived: 'revoke' },
  // The register refuses the resume, in its own words.
  expired: { established: 'x', active: 'resume', suspended: '-',
    quarantined: 'x', archived: 'revoke' },
  quarantined: { established: 'x', active: 'x',
    suspended: 'releaseQuarantine', quarantined: '-', archived: 'revoke' },
  revoked: { established: 'x', active: 'x', suspended: 'x',
    quarantined: 'x', archived: '-' },
  terminated: { established: 'x', active: 'x', suspended: 'x',
    quarantined: 'x', archived: '-' }
};

function ask(life, state, reason, over) {
  log.debug('Entering ask(). ' + life + ' ' + state);
  const before = Governance.said(life, 'why');
  const now = Object.assign({ stored: life, effective: life }, over || {});
  const out = Governance.act({ state: state,
    reason: reason === undefined ? before.reason : reason }, before, now,
  !!(over && over.limited));
  log.debug('Leaving ask().');
  return out;
}

function run(t) {
  log.debug('Entering run().');
  const said = {};
  const acts = {};
  LIVES.forEach(function (life) {
    const one = Governance.said(life, 'why');
    said[life] = one.state + '/' + one.reason;
    acts[life] = {};
    Object.keys(ACTS[life]).forEach(function (state) {
      const got = ask(life, state);
      acts[life][state] = got.refused ? 'x' : got.action || '-';
    });
  });
  t.equal(JSON.stringify(said), JSON.stringify(SAID),
    '1. each lifecycle in the draft\'s words');
  LIVES.forEach(function (life) {
    t.equal(JSON.stringify(acts[life]), JSON.stringify(ACTS[life]),
      '2. what a written state asks of an agent that is ' + life);
  });
  t.equal(ask('active', 'archived', 'terminated').action, 'terminate',
    '2. archived with the reason terminated terminates');
  const why = ask('active', 'suspended', 'Its supplier asked.');
  t.equal(why.action + '/' + why.reason, 'suspend/Its supplier asked.',
    '2. a reason of the writer\'s is passed on');
  t.check(!!ask('active', 'nonsense').refused, '2. an unknown state is none');

  t.equal(ask('active', 'active', 'restricted').action, 'restrict',
    '3. the reason restricted restricts an active agent');
  ['', 'other', 'restricted'].forEach(function (reason) {
    const got = ask('restricted', 'active', reason);
    t.equal(got.action, '', '3. nothing written lifts it: ' + reason);
  });
  t.check(!!ask('suspended', 'active', 'restricted').refused &&
    ask('suspended', 'active', 'restricted', { limited: true }).action ===
      'resume',
  '3. resumed as restricted only where that is what a resume does');
  t.check(!!ask('suspended', 'suspended', 'another reason').refused,
    '3. a reason is not changed alone');
  const early = { stored: 'active', effective: 'pending' };
  t.equal(ask('pending', 'suspended', '', early).action, 'suspend',
    '3. an active agent before its start can be suspended');
  const moved = Governance.act({ state: 'suspended', reason: '' },
    Governance.said('active', ''),
    { stored: 'suspended', effective: 'suspended' }, false);
  t.equal(moved.action + moved.refused, '',
    '3. what somebody else has done meanwhile is not done again');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_scim_governance',
  describe: 'The governance extension of the SCIM Agent resource (#3028): ' +
    'the lifecycle in the draft\'s words and the act each write asks for',
  run: run
};
