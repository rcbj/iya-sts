// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_tool_policy.js
//
// ===========================================================================
// THE STORED TOOL POLICY (#3028, section 10).
//
// `judge` is called on the module, not only through `AgentDecision`.
// The relationship is the one `grant` stored. A relationship, a
// policy, a revision and a gateway on the call are not that row.
// `replaceDeny` writes the repository again, and the explanation
// recorded before that write keeps the revision it was decided under.
// The permit clause names the delegation attribute. A description of
// what the agent can do is not a permit, and there is no laboratory
// decision in this module.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const toolPolicy = require('../xacml/agent_tool_policy');
const errorCodes = require('../common/error_codes');
const delegations = require('../common/agent_delegations');
const xacmlStore = require('../xacml/xacml_store');

// The tool policy is written through the XACML store, which is the
// embedded directory. Requiring it fills the store's slot and seeds
// the repository. It registers routes and binds nothing.
require('../ldap/ldap_server');

const log = require('bunyan').createLogger({
  name: 'agent_tool_policy',
  level: process.env.LOG_LEVEL || 'info' });

const CAPABILITY = 'A capability is a description. It grants nothing.';
const DENY_WINS = 'An explicit deny wins over the delegation.';
const NAME_OPERATION = 'Name the operation.';
const PERSON = 'uid=alice,ou=users,dc=example,dc=com';
const SPONSOR = 'uid=bob,ou=users,dc=example,dc=com';
const FUTURE = '2099-01-01T00:00:00Z';
const AUDIENCE = 'https://payroll.example/api';
const SUBJECT = 'urn:uuid:11111111-2222-4333-8444-555555555561';
const REALM = 'az-tool-policy';
const QUIET = 'az-tool-policy-quiet';
const MARK = 'agent-deny|payroll.read|payroll';
const POLICY = 'agent-tool';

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
  const keys = result ? Object.keys(result).sort().join(',') : '';
  t.check(codeOf(result) === code && result && result.ok === false &&
    result.decision === 'deny' && keys === 'decision,errors,ok' &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function grant(t) {
  log.debug('Entering grant().');
  const made = delegations.grant({
    delegator: PERSON,
    delegate: SUBJECT,
    sponsor: SPONSOR,
    scopes: ['payroll.read'],
    heldScopes: ['payroll.read'],
    audiences: [AUDIENCE],
    operations: ['payroll.read'],
    resources: ['payroll'],
    expiresAt: FUTURE
  });
  const id = made && made.ok === true && made.relationship ?
    made.relationship.id : '';
  t.check(!!id, 'the stored relationship', JSON.stringify(made));
  log.debug('Leaving grant().');
  return id;
}

async function installed(t) {
  log.debug('Entering installed().');
  let written = null;
  let failed = '';
  try {
    written = toolPolicy.install(REALM);
    if (written && typeof written.then === 'function') {
      written = await written;
    }
    await xacmlStore.settleRevisions();
  } catch (e) {
    log.debug('Caught in installed(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  const revision = failed ? null : xacmlStore.revision();
  t.check(!failed && written && written.ok === true &&
    typeof revision === 'number',
    'install writes the tool policy',
    JSON.stringify({ failed: failed, written: written,
      revision: revision }));
  log.debug('Leaving installed().');
  return failed ? null : revision;
}

function judge(relationshipId, operation, extra) {
  log.debug('Entering judge().');
  const body = {
    subject: SUBJECT,
    operation: operation,
    resource: 'payroll',
    relationshipId: relationshipId,
    capabilities: [],
    realm: REALM,
    high: false
  };
  const asked = Object.assign(body, extra || {});
  const result = toolPolicy.judge(asked);
  log.debug('Leaving judge().');
  return result;
}

function documentOf() {
  log.debug('Entering documentOf().');
  const row = xacmlStore.read(POLICY);
  const text = row && typeof row.document === 'string' ?
    row.document : '';
  log.debug('Leaving documentOf().');
  return text;
}

async function capabilityIgnored(t, relationshipId, revision) {
  log.debug('Entering capabilityIgnored().');
  const denied = judge(relationshipId, 'payroll.pay', {
    capabilities: ['payroll.pay'],
    relationship: {
      id: 'caller-relationship',
      operations: ['payroll.pay'],
      resources: ['payroll']
    },
    policy: { revision: 99, deny: [] },
    gateway: { permit: true }
  });
  expect(t, denied, 'STS-AGENT-0120', CAPABILITY,
    '1. payroll.pay on the call, and not in the stored ' +
      'relationship, is denied');
  const rows = toolPolicy.explanations(REALM);
  const quiet = toolPolicy.explanations(QUIET);
  t.check(rows.length === 1 && rows[0].revision === revision &&
    rows[0].revision !== 99 && rows[0].decision === 'deny' &&
    quiet.length === 0,
    '1. the explanation keeps the repository revision, and ' +
      'another realm has none',
    JSON.stringify({ revision: revision, rows: rows, quiet: quiet }));
  log.debug('Leaving capabilityIgnored().');
}

async function missingOperation(t, relationshipId) {
  log.debug('Entering missingOperation().');
  const before = toolPolicy.explanations(REALM).length;
  const denied = judge(relationshipId, '   ', {});
  expect(t, denied, 'STS-AGENT-0123', NAME_OPERATION,
    '2. a blank operation is a missing input');
  const rows = toolPolicy.explanations(REALM);
  t.check(rows.length === before + 1,
    '2. the missing operation is recorded',
    JSON.stringify({ before: before, rows: rows.length }));
  log.debug('Leaving missingOperation().');
}

async function edited(t, relationshipId, prior) {
  log.debug('Entering edited().');
  let written = null;
  let failed = '';
  try {
    written = toolPolicy.replaceDeny(REALM, [
      { operation: 'payroll.read', resource: 'payroll' },
      { operation: 'payroll.read|other', resource: 'payroll' }
    ]);
    if (written && typeof written.then === 'function') {
      written = await written;
    }
    await xacmlStore.settleRevisions();
  } catch (e) {
    log.debug('Caught in edited(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  const revision = xacmlStore.revision();
  const document = documentOf();
  t.check(!failed && written && written.ok === true &&
    revision !== prior && document.indexOf(MARK) >= 0 &&
    document.indexOf('payroll.read|other') < 0,
    '3. replaceDeny writes the mark and drops a mark that ' +
      'cannot be stored',
    JSON.stringify({ failed: failed, written: written,
      prior: prior, revision: revision,
      marked: document.indexOf(MARK) }));
  const denied = judge(relationshipId, 'payroll.read', {
    capabilities: [],
    policy: { revision: 99, deny: [] }
  });
  expect(t, denied, 'STS-AGENT-0122', DENY_WINS,
    '3. the next decision sees the stored deny');
  const rows = toolPolicy.explanations(REALM);
  const first = rows[0];
  const last = rows[rows.length - 1];
  t.check(first && first.revision === prior &&
    last && last.revision === revision && last.decision === 'deny' &&
    last.revision !== 99 && last.revision !== prior,
    '3. the earlier explanation still names its own revision',
    JSON.stringify({ prior: prior, revision: revision, rows: rows }));
  if (first) {
    first.revision = 99;
    first.decision = 'permit';
    first.why = 'mutated';
  }
  const again = toolPolicy.explanations(REALM);
  const kept = again[0];
  t.check(!!first && kept && kept.revision === prior &&
    kept.decision === 'deny' && kept.why === CAPABILITY,
    '3. a mutated explanation does not change the store',
    JSON.stringify(kept));
  log.debug('Leaving edited().');
}

function sourceSays(t) {
  log.debug('Entering sourceSays().');
  const file = path.join(__dirname, '..', 'xacml',
    'agent_tool_policy.ts');
  const text = fs.readFileSync(file, 'utf8');
  const at = text.indexOf('rule allowDelegated');
  const permit = at < 0 ? '' : text.slice(at, at + 220);
  t.check(text.indexOf('decideLab') < 0 &&
    permit.indexOf('capabilities') < 0 &&
    permit.indexOf('delegated == "true"') >= 0,
    '4. the permit names the delegation attribute and there is ' +
      'no laboratory decision',
    permit);
  log.debug('Leaving sourceSays().');
}

async function run(t) {
  log.debug('Entering run().');
  const relationshipId = grant(t);
  if (!relationshipId) {
    log.debug('Leaving run().');
    return;
  }
  const revision = await installed(t);
  if (revision === null) {
    log.debug('Leaving run().');
    return;
  }
  await capabilityIgnored(t, relationshipId, revision);
  await missingOperation(t, relationshipId);
  await edited(t, relationshipId, revision);
  sourceSays(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_tool_policy',
  describe: 'The stored agent tool policy denies a capability, sees ' +
    'a repository edit on the next decision, and keeps the earlier ' +
    'explanation revision (#3028)',
  run: run
};
