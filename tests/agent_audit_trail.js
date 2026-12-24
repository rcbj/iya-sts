// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/agent_audit_trail.js
//
// ---------------------------------------------------------------------------
// THE EXPORT OF AN AGENT'S AUDIT TRAIL (#3028, section 23), against
// `common/agent_audit_trail.ts` with real keys of the realm, and checked by
// `tests/protocol/agent_trail_verifier.js`, which shares no code with it.
//
//   1. Off by default. A query names one agent or one session and a period.
//   2. The chain verifies, names what happened, and holds no name, resource
//      or sentence.
//   3. A record changed, removed, moved or added fails, and so does a tail
//      that was cut off.
//   4. A record is L2 only where the delegation it names is in the file.
//   5. More events than it takes are refused, and a source that cannot be
//      read exports nothing.
//   6. A realm that signs with one algorithm signs with that one.
// ---------------------------------------------------------------------------

process.env.STS_LOG_LEVEL = process.env.STS_LOG_LEVEL || 'fatal';

const errorCodes = require('../common/error_codes');
const helpers = require('../common/helpers');
const trails = require('../common/agent_audit_trail');
const verifier = require('./protocol/agent_trail_verifier');

const log = require('bunyan').createLogger({ name: 'agent_audit_trail',
  level: process.env.LOG_LEVEL || 'info' });

const { AgentAuditTrail } = trails;
const AGENT = 'aa000000-0000-4000-8000-000000000001';
const SESSION = 'bb000000-0000-4000-8000-000000000002';
const GRANT = 'cc000000-0000-4000-8000-000000000003';
const OLD = 'dd000000-0000-4000-8000-000000000004';
const PERSON = 'uid=olga,ou=users,dc=example,dc=com';
const PLACE = 'https://records.example/people/olga-berg';
const T0 = Date.parse('2026-12-01T09:00:00Z');

function decision(at, delegation, outcome) {
  log.debug('Entering decision().');
  log.debug('Leaving decision().');
  return { id: 'e' + at, at: T0 + at, expiresAt: Infinity,
    agentId: 'urn:uuid:' + AGENT, operation: 'file', resource: PLACE,
    relationshipId: delegation, delegator: PERSON, principal: PERSON,
    sessionId: SESSION, policyId: 'agent-authorization', policyDigest: 'p1',
    outcome: outcome, why: 'the delegation does not allow it' };
}

function row(at, action, target, detail, outcome) {
  log.debug('Entering row().');
  log.debug('Leaving row().');
  return { at: T0 + at, seq: at, origin: 'n1', action: action,
    target: target, actor: 'olga', outcome: outcome || 'success',
    summary: 'olga did it', detail: detail || {} };
}

function world(extra) {
  log.debug('Entering world().');
  const session = { id: SESSION, agentId: 'urn:uuid:' + AGENT,
    delegationId: GRANT, openedAt: new Date(T0 + 30).toISOString() };
  const w = { on: true, decisions: [decision(50, GRANT, 'permit'),
    decision(60, OLD, 'deny'), decision(70, '', 'error')],
  audit: [row(80, 'agent.lifecycle', AGENT, { from: 'active',
    to: 'suspended', reason: 'olga asked for it' }),
  row(65, 'agent.approval.requested', 'urn:uuid:' + AGENT,
    { sessionId: SESSION, relationshipId: GRANT, asked: 'olga' }),
  row(40, 'delegation.grant', GRANT, { delegate: 'urn:uuid:' + AGENT }),
  row(41, 'agent.lifecycle', 'ee000000-0000-4000-8000-000000000005', {}),
  row(42, 'agent.host.created', AGENT, {}),
  row(43, 'authentication', AGENT, {})] };
  w.trail = new AgentAuditTrail(Object.assign({
    on: () => w.on,
    register: () => ({
      one: (id) => id === AGENT ? { identifier: AGENT, owner: PERSON,
        createdAt: new Date(T0).toISOString() } : null,
      missing: () => errorCodes.mark({ ok: false, errors: ['No.'] },
                                     'STS-AGENT-0010') }),
    sessions: () => ({ get: (id) => id === SESSION
      ? { ok: true, session: session }
      : errorCodes.mark({ ok: false, errors: ['No.'] },
                        'STS-AGENT-0010') }),
    delegations: () => ({
      delegatorsOf: () => ({ ok: true, relationships: [{ id: GRANT }] }),
      delegatesOf: () => ({ ok: true, relationships: [] }) }),
    explanations: () => ({ rowsOf: () => w.decisions,
                           retention: () => ({ droppedEarly: 7 }) }),
    audit: async () => w.audit,
    who: (name) => ({ type: 'human', id: 'urn:test:' + name.length }),
    component: () => 'urn:iya-sts:realm:default',
    now: () => T0 + 1000 }, extra || {}));
  log.debug('Leaving world().');
  return w;
}

async function keys() {
  log.debug('Entering keys().');
  const all = await helpers.allSigningKeysAsync();
  log.debug('Leaving keys().');
  return all.map((one) => one.publicJwk);
}

function copy(value) {
  log.debug('Entering copy().');
  log.debug('Leaving copy().');
  return JSON.parse(JSON.stringify(value));
}

async function run(t) {
  log.debug('Entering run().');
  const w = world();
  w.on = false;
  t.equal(errorCodes.codeOf(await w.trail.export({ agent: AGENT })),
    'STS-AGENT-0735', '1. off, nothing is exported');
  t.equal(require('../common/config').value('agents.auditTrailExport'),
    false, '1. and off is the default');
  w.on = true;
  for (const query of [{}, { agent: AGENT, session: SESSION },
    { agent: AGENT, from: 'yesterday' },
    { agent: AGENT, from: '2026-12-02T00:00:00Z',
      to: '2026-12-01T00:00:00Z' }]) {
    t.equal(errorCodes.codeOf(await w.trail.export(query)),
      'STS-AGENT-0736', '1. refused: ' + JSON.stringify(query));
  }
  t.equal(errorCodes.codeOf(await w.trail.export({ agent: SESSION })),
    'STS-AGENT-0010', '1. and an agent the realm has not');

  const jwks = await keys();
  const made = await w.trail.export({ agent: AGENT });
  t.check(made.ok === true, '2. an agent\'s trail is made',
          JSON.stringify(made.errors));
  const text = trails.lines(made.records);
  const seen = await verifier.verify(text, jwks);
  t.check(seen.ok && seen.complete, '2. and verifies', seen.why);
  ['olga', 'uid=olga,ou=users,dc=example,dc=com', ''].forEach((name) =>
    t.check(/^urn:/.test(trails.AgentAuditTrail.whoIs(name).id),
      '2. who did it is a URI: ' + JSON.stringify(name)));
  t.equal(made.records.map((one) => one.action_type).join(),
    'lifecycle,delegation,decision,decision,escalation,decision,lifecycle,' +
    'lifecycle', '2. each thing that happened, in order, and nothing of ' +
    'another agent, a host or a sign-in');
  t.equal(made.records.map((one) => one.outcome).join(),
    'success,success,success,denied,escalated,failure,success,success',
    '2. with what came of it');
  ['olga', PLACE, 'uid=', 'does not allow'].forEach((word) =>
    t.check(text.indexOf(word) < 0, '2. no ' + word + ' in it'));
  const last = made.records[made.records.length - 1].action_detail;
  t.check(last.realm_decisions_removed_early === 7 &&
    last.record_count === made.records.length,
  '2. the last says what was gone before', JSON.stringify(last));

  t.equal(made.records.map((one) => one.trust_level).join(),
    'L1,L1,L2,L1,L2,L1,L1,L1',
    '4. L2 only where the delegation is in the file');
  t.check(made.records[2].principal.authority_ref ===
    made.records[1].record_id &&
    made.records[3].principal.authority_ref === 'urn:uuid:' + OLD &&
    made.records[3].trust_assignment.downgraded === true,
  '4. and the record names it');

  const wrong = async function (what, change) {
    const records = copy(made.records);
    const out = change(records) || records;
    const said = await verifier.verify(trails.lines(out), jwks);
    t.check(!said.ok || !said.complete, '3. ' + what + ' fails', said.why);
  };
  for (let i = 0; i < made.records.length; i += 1) {
    await wrong('record ' + i + ' changed', (all) => {
      all[i].outcome = 'timeout';
    });
    await wrong('record ' + i + ' removed', (all) => {
      all.splice(i, 1);
    });
  }
  await wrong('two records in another order', (all) => {
    all.splice(2, 2, all[3], all[2]);
  });
  await wrong('a record twice', (all) => {
    all.splice(2, 0, copy(all[2]));
  });
  await wrong('a chain made again without the key', (all) => {
    all[2].outcome = 'denied';
    return verifier.rechain(all);
  });

  const one = await w.trail.export({ session: SESSION });
  t.check(one.ok && one.records.every((r) => r.session_id === SESSION) &&
    (await verifier.verify(trails.lines(one.records), jwks)).ok,
  '2. a session\'s trail is that session\'s, and verifies');
  const later = await w.trail.export({ agent: AGENT,
    from: new Date(T0 + 65).toISOString() });
  t.equal(later.records.length, 5, '1. a period holds what is in it');

  const many = world();
  many.decisions = Array.from({ length: AgentAuditTrail.RECORDS_MAX },
    (_one, i) => decision(i, GRANT, 'permit'));
  t.equal(errorCodes.codeOf(await many.trail.export({ agent: AGENT })),
    'STS-AGENT-0736', '5. too many are refused, not cut');
  const unread = world({ audit: () => Promise.reject(new Error('gone')) });
  const failed = await unread.trail.export({ agent: AGENT });
  t.check(errorCodes.codeOf(failed) === 'STS-AGENT-0737' && !failed.records,
    '5. a log that cannot be read exports nothing');

  for (const alg of ['ES256', 'ML-DSA-65']) {
    const single = world({ signers: async () =>
      (await AgentAuditTrail.realmSigners()).filter((s) => s.alg === alg) });
    const got = await single.trail.export({ agent: AGENT });
    const said = await verifier.verify(trails.lines(got.records), jwks);
    t.check(said.ok && got.records[0].sig_alg === alg &&
      got.records[0].signature_classical === undefined,
    '6. with ' + alg + ' alone it verifies', said.why);
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_audit_trail',
  describe: 'the export of an agent\'s audit trail (#3028)',
  run: run
};
