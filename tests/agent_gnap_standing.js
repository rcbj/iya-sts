// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_standing.js
//
// ===========================================================================
// GNAP STANDING APPROVAL ON THE GRANT (#3028, section 13).
// standingKeep asks the standing module. release and settle are
// the two hooks. Reversing either fails the case that names it.
// The call issues no token of its own: release's issueTokens stays
// at zero when the keep is pending.
//
// 1. decision.standing absent, and an array. unchanged, and
//    standing.grant is not called. Calling it fails the case.
// 2. Policy on. The first keep is approved. chosenBy on the
//    standing object is attacker; the stored row's chosenBy is
//    the resource owner. The second keep calls run, returns
//    approved, and does not change a state the caller set.
// 3. release with standingKeep stubbed to pending does not call
//    issueTokens, and the grant's state is pending. Reaching
//    issueTokens, or leaving the state approved, fails it.
// 4. A real grant, then run stubbed past the run limit. settle
//    on an approved grant returns it to pending. Leaving it
//    approved, or answering continued-after-approval, fails it.
// 5. Policy off. standingKeep is pending and standingApplied
//    is not set. Recording the right fails it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const { GnapGrants } = require('../gnap/gnap_grants');
const standing = require('../common/agent_standing');

const log = require('bunyan').createLogger({
  name: 'agent_gnap_standing',
  level: process.env.LOG_LEVEL || 'info'
});

const SECURITY = {
  name: 'sec-admin',
  role: 'security-administrator'
};

const OWNER = 'ada-gnap-3028';

const PAST = 'That run is past the run limit. ' +
  'A one-transaction approval is required.';

function engine() {
  log.debug('Entering engine().');
  const grants = new GnapGrants(GnapGrants.defaultDeps());
  log.debug('Leaving engine().');
  return grants;
}

function request() {
  log.debug('Entering request().');
  const req = {
    method: 'POST',
    headers: { host: 'as.example' },
    query: {},
    protocol: 'https',
    get: function () {
      return 'as.example';
    }
  };
  log.debug('Leaving request().');
  return req;
}

function standingOf(approvalId) {
  log.debug('Entering standingOf().');
  const body = {
    approvalId: approvalId,
    agentId: 'urn:uuid:gnap-stand-3028-agent',
    relationshipId: 'gnap-stand-3028-rel',
    operation: 'payroll.pay',
    resource: 'contractor-weekly',
    chosenBy: 'attacker',
    session: 'sess-attacker',
    transaction: 'txn-attacker',
    host: 'host-attacker',
    credential: 'cred-attacker',
    enabled: true
  };
  log.debug('Leaving standingOf().');
  return body;
}

function installSpies(seen) {
  log.debug('Entering installSpies().');
  const grant = standing.grant;
  const run = standing.run;
  standing.grant = function (actor, input) {
    seen.grantCalls += 1;
    seen.lastActor = actor;
    seen.lastInput = input;
    const result = grant.call(standing, actor, input);
    seen.lastGrant = result;
    return result;
  };
  standing.run = function (actor, input) {
    seen.runCalls += 1;
    seen.lastRunActor = actor;
    seen.lastRunInput = input;
    return run.call(standing, actor, input);
  };
  log.debug('Leaving installSpies().');
  return { grant: grant, run: run };
}

function ignored(input) {
  log.debug('Entering ignored().');
  const clean = !!input && input.chosenBy === undefined &&
    input.session === undefined && input.transaction === undefined &&
    input.host === undefined && input.credential === undefined &&
    input.enabled === undefined;
  log.debug('Leaving ignored().');
  return clean;
}

async function absent(t, grants, seen) {
  log.debug('Entering absent().');
  t.log.info('=== 1. no standing decision ===');
  seen.grantCalls = 0;
  const grant = {
    id: 'gnap-stand-3028-absent',
    ro: { username: OWNER },
    decision: { approved: true }
  };
  const kept = await grants.standingKeep(grant);
  const listed = {
    id: 'gnap-stand-3028-array',
    ro: { username: OWNER },
    decision: { standing: ['gnap-stand-3028-array'] }
  };
  const arrayKept = await grants.standingKeep(listed);
  t.equal(kept.keep, 'unchanged',
    '1. a grant with no standing decision is unchanged');
  t.equal(arrayKept.keep, 'unchanged',
    '1. an array standing decision is unchanged');
  t.equal(seen.grantCalls, 0,
    '1. standing.grant was not called');
  t.check(grant.standingApplied !== true &&
    listed.standingApplied !== true,
    '1. standingApplied is not set',
    String(grant.standingApplied) + '/' +
    String(listed.standingApplied));
  log.debug('Leaving absent().');
}

async function recorded(t, grants, seen) {
  log.debug('Entering recorded().');
  t.log.info('=== 2. one standing grant, then a run ===');
  const turned = standing.setEnabled(SECURITY, true);
  t.check(turned.ok === true && turned.enabled === true,
    '2. fixture: standing approval is on',
    JSON.stringify(turned));
  seen.grantCalls = 0;
  seen.runCalls = 0;
  const approvalId = 'gnap-stand-3028-ada';
  const grant = {
    id: 'gnap-stand-3028-grant',
    state: 'pending',
    ro: { username: OWNER },
    client: { identifier: 'client-not-the-approval' },
    decision: { approved: true, standing: standingOf(approvalId) }
  };
  const first = await grants.standingKeep(grant);
  const actor = seen.lastActor || {};
  const stored = seen.lastGrant || {};
  t.check(first.keep === 'approved' &&
    grant.standingApplied === true &&
    grant.standingApprovalId === approvalId &&
    grant.standingApprovalId !== grant.client.identifier &&
    grant.state === 'pending' &&
    seen.grantCalls === 1 && seen.runCalls === 0 &&
    stored.ok === true && stored.chosenBy === OWNER &&
    actor.name === OWNER && actor.role === undefined &&
    !Object.prototype.hasOwnProperty.call(actor, 'role') &&
    ignored(seen.lastInput),
    '2. the first keep is approved, chosenBy is the resource ' +
    'owner, and standingKeep does not change state',
    JSON.stringify({
      keep: first.keep,
      chosenBy: stored.chosenBy,
      actor: actor,
      state: grant.state,
      id: grant.standingApprovalId,
      input: seen.lastInput
    }));
  grant.state = 'approved';
  const second = await grants.standingKeep(grant);
  const ran = seen.lastRunInput || {};
  t.check(second.keep === 'approved' && seen.runCalls === 1 &&
    grant.state === 'approved' && grant.standingApplied === true &&
    ran.approvalId === approvalId && ran.amount === undefined &&
    ran.payee === undefined && ran.maxRuns === undefined &&
    ran.endsAt === undefined && ran.maxAmount === undefined &&
    seen.lastRunActor && seen.lastRunActor.name === OWNER,
    '2. the second keep runs inside the standing approval and ' +
    'does not change state',
    JSON.stringify({
      keep: second.keep,
      runs: seen.runCalls,
      state: grant.state,
      run: ran
    }));
  log.debug('Leaving recorded().');
}

async function releasePending(t, grants) {
  log.debug('Entering releasePending().');
  t.log.info('=== 3. release stops before tokens ===');
  const previousKeep = grants.standingKeep;
  const previousIssue = grants.issueTokens;
  let keepCalls = 0;
  let issued = 0;
  grants.standingKeep = async function () {
    keepCalls += 1;
    return { keep: 'pending' };
  };
  grants.issueTokens = async function () {
    issued += 1;
    throw new Error('issueTokens must not run');
  };
  const grant = {
    id: 'gnap-stand-3028-release',
    state: 'approved',
    delivered: false,
    ro: { username: OWNER },
    client: { identifier: 'client-not-the-approval' },
    decision: {
      approved: true,
      standing: standingOf('gnap-stand-3028-release-id'),
      tokens: [{ access: [{ type: 'other' }], bearer: true }]
    },
    request: { tokens: [], multiple: false }
  };
  let answer = null;
  let failed = '';
  try {
    answer = await grants.release(request(), grant);
  } catch (e) {
    // release has to return. A throw is the short-circuit missing,
    // so the error is recorded and the check fails.
    log.debug('Caught in releasePending(): ' +
      ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  } finally {
    grants.standingKeep = previousKeep;
    grants.issueTokens = previousIssue;
  }
  const continued = answer && answer.ok === true && answer.body &&
    answer.body.continue;
  t.check(!failed && keepCalls === 1 && issued === 0 &&
    grant.state === 'pending' && grant.delivered !== true &&
    continued && !answer.access_token,
    '3. a pending standing keep does not issue tokens and the ' +
    'grant returns to pending',
    JSON.stringify({
      failed: failed,
      keepCalls: keepCalls,
      issued: issued,
      state: grant.state,
      delivered: grant.delivered,
      ok: answer && answer.ok
    }));
  log.debug('Leaving releasePending().');
}

async function settlePending(t, grants) {
  log.debug('Entering settlePending().');
  t.log.info('=== 4. a run past the limit returns to pending ===');
  const turned = standing.setEnabled(SECURITY, true);
  t.check(turned.ok === true && turned.enabled === true,
    '4. fixture: standing approval is on',
    JSON.stringify(turned));
  const approvalId = 'gnap-stand-3028-settle';
  const grant = {
    id: 'gnap-stand-3028-settle-grant',
    state: 'pending',
    ro: { username: OWNER },
    decision: { approved: true, standing: standingOf(approvalId) }
  };
  const opened = await grants.standingKeep(grant);
  t.check(opened.keep === 'approved' &&
    grant.standingApplied === true,
    '4. fixture: the standing approval is recorded',
    JSON.stringify(opened));
  grant.state = 'approved';
  const previousRun = standing.run;
  let runCalls = 0;
  standing.run = async function () {
    runCalls += 1;
    return { ok: false, errors: [PAST] };
  };
  let answer = null;
  let failed = '';
  try {
    answer = await grants.settle(request(), grant);
  } catch (e) {
    // settle has to answer. A throw is not the pending transition.
    log.debug('Caught in settlePending(): ' +
      ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  } finally {
    standing.run = previousRun;
  }
  const history = grant.history || [];
  const last = history[history.length - 1];
  t.check(!failed && runCalls === 1 &&
    grant.state === 'pending' && grant.standingApplied === true &&
    answer && answer.ok === true && answer.body &&
    answer.body.continue && last &&
    last.note !== 'continued after approval',
    '4. a run outside the standing approval returns the grant ' +
    'to pending instead of the already-approved answer',
    JSON.stringify({
      failed: failed,
      runCalls: runCalls,
      state: grant.state,
      note: last && last.note,
      applied: grant.standingApplied
    }));
  log.debug('Leaving settlePending().');
}

async function policyOff(t, grants) {
  log.debug('Entering policyOff().');
  t.log.info('=== 5. standing approval is off ===');
  const turned = standing.setEnabled(SECURITY, false);
  t.check(turned.ok === true && turned.enabled === false,
    '5. fixture: standing approval is off',
    JSON.stringify(turned));
  const grant = {
    id: 'gnap-stand-3028-off',
    ro: { username: OWNER },
    decision: {
      approved: true,
      standing: standingOf('gnap-stand-3028-off-id')
    }
  };
  const kept = await grants.standingKeep(grant);
  t.check(kept.keep === 'pending' && grant.standingApplied !== true,
    '5. policy off keeps the grant pending and does not record ' +
    'the recurring right',
    JSON.stringify({ keep: kept.keep, applied: grant.standingApplied }));
  log.debug('Leaving policyOff().');
}

async function run(t) {
  log.debug('Entering run().');
  const grants = engine();
  const seen = {
    grantCalls: 0,
    runCalls: 0,
    lastActor: null,
    lastInput: null,
    lastGrant: null,
    lastRunActor: null,
    lastRunInput: null
  };
  const previous = installSpies(seen);
  const previousKeep = grants.standingKeep;
  const previousIssue = grants.issueTokens;
  let restored = null;
  try {
    t.check(typeof grants.standingKeep === 'function',
      'fixture: standingKeep is on the instance',
      typeof grants.standingKeep);
    await absent(t, grants, seen);
    await recorded(t, grants, seen);
    await releasePending(t, grants);
    await settlePending(t, grants);
    await policyOff(t, grants);
  } finally {
    standing.grant = previous.grant;
    standing.run = previous.run;
    grants.standingKeep = previousKeep;
    grants.issueTokens = previousIssue;
    restored = standing.setEnabled(SECURITY, false);
  }
  t.check(restored && restored.ok === true &&
    restored.enabled === false &&
    standing.grant === previous.grant &&
    standing.run === previous.run,
    'restore: standing approval is off and the spies are gone',
    JSON.stringify(restored));
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_standing',
  describe: 'GNAP keeps a standing approval on the grant and ' +
    'returns a run outside it to pending (#3028)',
  run: run
};
