// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_token_standing.js
//
// ===========================================================================
// A STANDING APPROVAL IS NOT A CLAIM (#3028, section 13), in process.
//
// `projectTokenExchange()` once ran whatever approval the SUBJECT TOKEN
// named. This holds that it does not: a claim naming one neither runs it nor
// stands in for the approval the delegation requires. And a refusal about a
// delegation is told to what stands under it, by its code.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_token_standing',
  level: process.env.LOG_LEVEL || 'info' });

async function cases(t, k, state) {
  log.debug('Entering cases().');
  const claimed = async function (w, over) {
    return world.exchange(w, Object.assign({ subject: { sub: w.owner.name,
      username: w.owner.name, jti: 'jti-' + nodeCrypto.randomUUID(),
      standingApprovalId: 'stand-1' } }, over || {}), 'agentProjection');
  };
  const w = world.ready(k, { approval: 'ciba' });
  const refused = await claimed(w);
  t.check(refused.refused === true && refused.code === 'STS-AGENT-0490' &&
    state.runs === 0 &&
    state.told.join() === w.relationship + ' STS-AGENT-0490' &&
    refused.relationshipId === undefined,
  'a claim that names a standing approval is no approval',
  JSON.stringify([refused, state.runs, state.told]));
  const plain = await claimed(world.ready(k));
  t.check(plain.refused === false && plain.approved === undefined &&
    state.runs === 0, 'and where none is required, it runs nothing',
  JSON.stringify([plain, state.runs]));
  state.told.length = 0;
  const outside = await claimed(w, { scope: 'openid-not-held' });
  t.check(outside.code === 'STS-AGENT-0106' &&
    state.told.join() === w.relationship + ' STS-AGENT-0106',
  'a refusal is told to what stands under that delegation, by its code',
  JSON.stringify([outside, state.told]));
  log.debug('Leaving cases().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  const standing = require('../common/agent_standing');
  const state = { runs: 0, told: [] };
  const had = { noteError: standing.noteError, take: standing.take };
  standing.noteError = function (relationshipId, code) {
    state.told.push(relationshipId + ' ' + code);
    return Promise.resolve(0);
  };
  standing.take = function () {
    state.runs += 1;
    return Promise.resolve({ ok: true, run: state.runs });
  };
  try {
    await world.inRealm(k, 'standing', function () {
      return cases(t, k, state);
    });
  } finally {
    // They are the class's own methods.
    delete standing.noteError;
    delete standing.take;
    if (standing.noteError !== had.noteError) {
      Object.assign(standing, had);
    }
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_token_standing',
  describe: 'a standing approval named by a subject token approves nothing ' +
            '(#3028)',
  run: run
};
