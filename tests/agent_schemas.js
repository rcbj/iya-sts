// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/agent_schemas.js
//
// ===========================================================================
// THE JSON SCHEMAS ON AN AGENT'S ENTRY (#3267), over the real directory, the
// real registers and the real approvals.
//
//   A  the registration stores version 1, and nobody supplied it
//   B  a delegation makes the next versions: per operation, with its
//      resources and its class, and none for an operation never allowed
//   C  a request is held to its operation's newest version before anybody is
//      asked; it only refuses more than today's checks do
//   D  an approval keeps its version, and is refused by what is true now
//   E  an agent from before: a missing reason is recorded, until a version
//      is registered
//   F  a closer schema: what it takes, what it refuses, and the page
//   G  nobody changes, removes or adds a value: the directory refuses it
//   H  what cannot be read, and an answer of ours that is wrong, refuse as
//      unavailable, and spend nothing
//   I  the bounds: resources, versions, bytes, patterns, the claim
//
// WHY IN PROCESS: an unreadable value, a full entry and an agent from before
// cannot be made over HTTP, because no door writes these attributes.
// `tests/protocol/sts_agent_schemas.js` is the HTTP half.
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_schemas',
  level: process.env.LOG_LEVEL || 'info' });

const HOME = world.RESOURCE;
let run = 0;

function schemasOf() {
  log.debug('Entering schemasOf().');
  log.debug('Leaving schemasOf().');
  return require('../common/agent_schemas');
}

// One request of an agent that is about to be put to a person.
function asking(w, over, more) {
  log.debug('Entering asking().');
  run += 1;
  log.debug('Leaving asking().');
  return Object.assign({ agentId: w.agent.urn,
    relationshipId: w.relationship, sessionId: w.session,
    scopes: ['openid'], audiences: [HOME], approval: 'ciba',
    subject: w.owner.dn, risk: 'LOW',
    transaction: Object.assign({ transaction_id: 'tx-' + run,
      actions: ['delete_records'], identifier: HOME,
      details: { reason: 'They are old' } }, over || {}),
    refusal: function () {
      return null;
    } }, more || {});
}

function says(t, result, error, code, what) {
  log.debug('Entering says().');
  t.check(!!result && result.ok === false && result.error === error &&
    errorCodes.codeOf(result) === code &&
    JSON.stringify(result).indexOf('STS-') < 0, what,
  JSON.stringify(result) + ' ' + errorCodes.codeOf(result || {}));
  log.debug('Leaving says().');
}

function versions(k, w, operation, use) {
  log.debug('Entering versions().');
  const view = schemasOf().view(k.agents.one(w.agent.id));
  log.debug('Leaving versions().');
  return view.versions.filter(function (one) {
    return one.operation === operation && one.use === (use || 'request');
  });
}

// Another person, who may delegate to the same agent.
function another(k) {
  log.debug('Entering another().');
  run += 1;
  log.debug('Leaving another().');
  return world.person(k, 'other-' + run).dn;
}

function terms(more) {
  log.debug('Entering terms().');
  log.debug('Leaving terms().');
  return Object.assign({ approval: 'ciba', operations: ['delete_records',
    'pay', 'look'], operationClasses: ['delete_records=consequential',
    'pay=consequential'] }, more || {});
}

async function registration(t, k) {
  log.debug('Entering registration().');
  const owner = world.person(k, 'reg' + run);
  const it = world.agent(k, owner, { client: false });
  const w = { agent: it };
  const one = versions(k, w, '*')[0];
  t.check(!!one && one.version === 1 && one.source === 'generated' &&
    one.by === 'iya-sts' && one.reason === 'required' &&
    versions(k, w, '*', 'issued').length === 1 &&
    versions(k, w, '*', 'pending').length === 1,
  'A. an agent is registered with version 1 of its request and answers',
  JSON.stringify(one));
  const stored = k.agents.one(it.id);
  t.check(stored.requestSchemas.length === 1 &&
    JSON.parse(one.schema).$schema ===
      'https://json-schema.org/draft/2020-12/schema',
  'A. in the write that made it, as JSON Schema 2020-12');
  t.check(JSON.stringify(k.agents.list({ agent: it.id }).agent)
    .indexOf('chema') < 0, 'A. and whoever registers it is told nothing ' +
    'of them');
  // Another act on the agent writes the whole entry.
  world.must(k.agents.act('update', { id: it.id, purpose: 'other' },
                          'the-admin'), 'update');
  world.must(k.agents.act('suspend', { id: it.id }, 'the-admin'), 'suspend');
  t.equal(k.agents.one(it.id).requestSchemas.join(),
    stored.requestSchemas.join(), 'A. another act on the agent keeps them');
  log.debug('Leaving registration().');
}

async function delegated(t, k) {
  log.debug('Entering delegated().');
  const w = world.ready(k, terms());
  world.must(await schemasOf().ensure(w.agent.urn), 'ensure');
  const first = versions(k, w, 'delete_records');
  const said = JSON.parse(first[0].schema);
  t.check(first.length === 1 && first[0].reason === 'required' &&
    said.properties.actions.items.const === 'delete_records' &&
    said.properties.identifier.anyOf[0].enum.join() === HOME,
  'B. an operation of a delegation has a schema of its own',
  first[0].schema);
  t.equal(versions(k, w, 'look')[0].reason, 'none',
    'B. one that is not consequential asks for no reason');
  t.equal((await schemasOf().ensure(w.agent.urn)).ok &&
    versions(k, w, 'delete_records').length, 1,
  'B. asked again, nothing is added');
  const other = 'https://other.example/api';
  world.grant(k, another(k), w.agent.urn, terms({ resources: [other],
    audiences: [other], operations: ['delete_records', 'wipe'],
    operationClasses: [] }));
  k.agents.act('update', { id: w.agent.id,
    forbiddenOperations: ['WIPE'] }, 'the-admin');
  world.must(await schemasOf().ensure(w.agent.urn), 'ensure');
  const next = versions(k, w, 'delete_records');
  t.check(next.length === 2 && next[0].version === 2 && next[0].current &&
    !next[1].current && next[1].digest === first[0].digest &&
    JSON.parse(next[0].schema).properties.identifier.anyOf[0].enum.length ===
      2, 'B. a new resource makes the next version, and leaves the first',
  JSON.stringify(next.map((one) => [one.version, one.digest])));
  t.equal(versions(k, w, 'wipe').length, k.agents.one(w.agent.id).governance
    .forbiddenOperations.length ? 0 : -1,
  'B. an operation the agent may never use has none');
  log.debug('Leaving delegated().');
}

async function requests(t, k) {
  log.debug('Entering requests().');
  const approvals = require('../common/agent_approvals');
  const w = world.ready(k, terms());
  const bad = 'invalid_authorization_details';
  const none = await approvals.settle(asking(w, { details: { count: '3' } }));
  says(t, none, bad, 'STS-AGENT-0852',
    'C. a consequential operation that does not say why is refused');
  t.check(/reason/.test(none.errors[0]) && none.errors[0].indexOf('3') < 0,
    'C. and the answer names the member and not what was sent',
    none.errors[0]);
  says(t, await approvals.settle(asking(w, { details: undefined })), bad,
    'STS-AGENT-0852', 'C. so is one with no details');
  t.equal(approvals.waitingFor(w.owner.name).length, 0,
    'C. nobody was asked');
  says(t, await approvals.settle(asking(w,
    { identifier: 'https://else.example/api' })), bad, 'STS-AGENT-0505',
  'C. what the delegation refuses is refused as it was');
  says(t, await approvals.settle(asking(w)), 'authorization_pending',
    'STS-AGENT-0492', 'C. with a reason a person is asked');
  says(t, await approvals.settle(asking(w, { identifier: HOME + '/deeper' })),
    'authorization_pending', 'STS-AGENT-0492',
    'C. a resource beneath a delegated address is that delegation\'s too');
  says(t, await approvals.settle(asking(w, { actions: ['pay'],
    details: undefined, payee: 'Acme', amount: '1.00', currency: 'EUR' })),
  'authorization_pending', 'STS-AGENT-0492',
  'C. a payment says its payee, amount and currency, and no reason');
  says(t, await approvals.settle(asking(w, { actions: ['look'],
    details: undefined })), 'authorization_pending', 'STS-AGENT-0492',
  'C. nor does an operation that is not consequential');
  const shown = approvals.waitingFor(w.owner.name)[0];
  t.check(shown.details[0].name === 'reason' &&
    shown.details[0].checked === false, 'C. a detail the schema does not ' +
    'describe is shown as not checked', JSON.stringify(shown.details));
  log.debug('Leaving requests().');
}

async function approved(t, k) {
  log.debug('Entering approved().');
  const approvals = require('../common/agent_approvals');
  const w = world.ready(k, terms());
  const one = asking(w, { details: { reason: 'Old', count: '4' } });
  await approvals.settle(one);
  const row = approvals.waitingFor(w.owner.name)[0];
  const held = () => approvals.deps.store.all().filter(function (each) {
    return each.id === row.id;
  })[0];
  const asked = held().schemas.request;
  t.equal(asked.digest, versions(k, w, 'delete_records')[0].digest,
    'D. an approval records the version it was checked with');
  world.must(await k.agents.act('registerSchema', { id: w.agent.id,
    operation: 'delete_records', schema: JSON.stringify({ type: 'object',
      properties: { count: { type: 'integer', maximum: 3 } },
      required: ['count'] }) }, 'the-admin'), 'closer');
  says(t, await approvals.settle(asking(w, { details:
    { reason: 'Old', count: '4' } })), 'invalid_authorization_details',
  'STS-AGENT-0852', 'D. a new request is held to the new version');
  says(t, await approvals.settle(one), 'authorization_pending',
    'STS-AGENT-0492', 'D. the one that waits keeps its own');
  world.must(await approvals.answer(row.id, w.owner.name, true, {}), 'yes');
  const stopped = errorCodes.mark({ ok: false, errors: ['No.'] },
                                  'STS-AGENT-0302');
  t.equal(await approvals.settle(Object.assign({}, one, {
    refusal: () => stopped })), stopped,
  'D. and what is refused today refuses it, whatever its version says');
  t.equal(held().state, 'approved', 'D. which spends nothing');
  const got = await approvals.settle(one);
  t.check(got.ok === true && held().state === 'spent' &&
    held().schemas.request.digest === asked.digest,
  'D. then it is spent, by the version it was asked with',
  JSON.stringify(got));
  const again = asking(w, { details: { reason: 'Old', count: '2' } });
  await approvals.settle(again);
  world.must(await approvals.answer(approvals.waitingFor(w.owner.name)[0].id,
    w.owner.name, true, {}), 'yes');
  world.must(k.delegations.revoke(w.relationship), 'revoke');
  says(t, await approvals.settle(again), 'invalid_authorization_details',
    'STS-AGENT-0505', 'D. a version never outlives the delegation');
  log.debug('Leaving approved().');
}

// The entry as an agent registered before #3267 has it, or with other values.
function without(k, w, request, response) {
  log.debug('Entering without().');
  const stored = k.ldap.locateEntry(w.agent.dn).stored;
  [['stsagentrequestschema', request],
   ['stsagentresponseschema', response]].forEach(function (one) {
    delete stored.attributes[one[0]];
    if (one[1]) {
      stored.attributes[one[0]] = one[1];
    }
  });
  log.debug('Leaving without().');
}

async function older(t, k) {
  log.debug('Entering older().');
  const approvals = require('../common/agent_approvals');
  const audit = require('../common/audit');
  const w = world.ready(k, terms());
  world.must(await schemasOf().ensure(w.agent.urn), 'ensure');
  without(k, w);
  t.equal(k.agents.one(w.agent.id).requestSchemas.length, 0,
    'E. fixture: an agent with none');
  t.equal(schemasOf().view(k.agents.one(w.agent.id)).reasonOnlyRecorded,
    true, 'E. the page says a missing reason is only recorded');
  says(t, await approvals.settle(asking(w, { details: { count: '1' } })),
    'authorization_pending', 'STS-AGENT-0492',
    'E. an agent from before may leave the reason out');
  const rows = audit.list().filter((one) => one.action ===
    'agent.schema.warned');
  t.check(JSON.stringify(rows).indexOf(w.agent.id) >= 0,
    'E. which is recorded', JSON.stringify(rows).slice(0, 400));
  t.check(versions(k, w, 'delete_records')[0].reason === 'warn' &&
    versions(k, w, '*').length === 1,
  'E. its versions were made without an act of anybody');
  world.must(await k.agents.act('registerSchema', { id: w.agent.id,
    operation: '*' }, 'the-admin'), 'registerSchema');
  says(t, await approvals.settle(asking(w, { details: { count: '1' } })),
    'invalid_authorization_details', 'STS-AGENT-0852',
    'E. one act of a security administrator makes it a refusal');
  const view = schemasOf().view(k.agents.one(w.agent.id));
  t.check(view.reasonOnlyRecorded === false &&
    versions(k, w, 'delete_records').length === 2,
  'E. by new versions, and the page no longer says so');
  log.debug('Leaving older().');
}

async function closer(t, k) {
  log.debug('Entering closer().');
  const approvals = require('../common/agent_approvals');
  const { AgentSchemas } = schemasOf();
  const w = world.ready(k, terms());
  const tool = { $schema: 'http://json-schema.org/draft-07/schema#',
    type: 'object', title: 'Delete', properties: {
      count: { type: 'integer', minimum: 1, maximum: 50, default: 1 },
      table: { type: 'string', enum: ['orders', 'carts'] },
      dry: { type: 'boolean' },
      filter: { type: 'object', properties: {} } },
    required: ['count', 'table'] };
  const done = await k.agents.act('registerSchema', { id: w.agent.id,
    operation: 'delete_records', source: 'mcp',
    schema: JSON.stringify(tool) }, 'the-admin');
  t.check(done.ok === true && versions(k, w, 'delete_records')[0].source ===
    'mcp' && versions(k, w, 'delete_records')[0].by === 'the-admin',
  'F. a tool\'s inputSchema is the next version', JSON.stringify(done));
  const ask = (details) => approvals.settle(asking(w, { details: details }));
  const good = { count: '12', table: 'orders', dry: 'true', reason: 'Old' };
  says(t, await ask(good), 'authorization_pending', 'STS-AGENT-0492',
    'F. details that are what it says are asked about');
  t.check(approvals.waitingFor(w.owner.name)[0].details.every((one) =>
    one.checked === true), 'F. and shown as checked');
  const refused = [['no count', { count: undefined }], ['text for a number',
    { count: 'twelve' }], ['too many', { count: '51' }],
  ['a fraction', { count: '1.5' }], ['a number in another notation',
    { count: '1e1' }], ['another table', { table: 'people' }],
  ['a boolean that is not one', { dry: 'yes' }],
  ['a member nobody described', { also: 'this' }],
  ['the member that could not be described', { filter: 'x' }],
  ['no reason', { reason: undefined }]];
  for (const row of refused) {
    const details = JSON.parse(JSON.stringify(Object.assign({}, good,
                                                            row[1])));
    says(t, await ask(details), 'invalid_authorization_details',
      'STS-AGENT-0852', 'F. ' + row[0] + ' is refused');
  }
  // A new resource keeps the closer schema.
  const other = 'https://other.example/api';
  world.grant(k, another(k), w.agent.urn, terms({ resources: [other],
    audiences: [other] }));
  world.must(await schemasOf().ensure(w.agent.urn), 'ensure');
  const last = versions(k, w, 'delete_records')[0];
  t.check(last.version === 3 && last.source === 'mcp' && JSON.parse(
    last.schema).properties.details.additionalProperties === false,
  'F. the version a delegation makes afterwards keeps it');
  world.must(await k.agents.act('registerSchema', { id: w.agent.id,
    operation: 'delete_records', use: 'result', source: 'mcp',
    schema: '{"type":"object"}' }, 'the-admin'), 'result');
  t.equal(versions(k, w, 'delete_records', 'result')[0].enforced, false,
    'F. an outputSchema is kept, and said not to be checked');
  const no = [['not JSON', '{'], ['a list', '[]'],
    ['a reference', { type: 'object', properties: { a: {
      $ref: 'https://x.example/s' } }, required: ['a'] }],
    ['a combinator', { type: 'object', anyOf: [], properties: {
      a: { type: 'string' } } }],
    ['a required object', { type: 'object', required: ['a'],
      properties: { a: { type: 'object' } } }],
    ['a pattern that runs long', { type: 'object', properties: {
      a: { type: 'string', pattern: '^(a+)+$' } } }],
    ['a member of a payment', { type: 'object', properties: {
      Amount: { type: 'string' } } }],
    ['no member', { type: 'object', properties: {} }],
    ['a value that is no JSON Schema', { type: 'object', properties: {
      a: { type: 'string', minLength: 'x' } } }],
    ['a member it does not name', { type: 'object', required: ['b'],
      properties: { a: { type: 'string' } } }],
    ['more text than is taken', ' '.repeat(20000)]];
  const count = k.agents.one(w.agent.id).requestSchemas.length;
  for (const row of no) {
    const answer = await k.agents.act('registerSchema', { id: w.agent.id,
      operation: 'delete_records', schema: typeof row[1] === 'string'
        ? row[1] : JSON.stringify(row[1]) }, 'the-admin');
    t.equal(errorCodes.codeOf(answer), 'STS-AGENT-0855',
      'F. ' + row[0] + ' is not registered');
  }
  const elsewhere = await k.agents.act('registerSchema', { id: w.agent.id,
    operation: 'fly' }, 'the-admin');
  t.equal(errorCodes.codeOf(elsewhere), 'STS-AGENT-0855',
    'F. nor is one for an operation no delegation names');
  t.equal(k.agents.one(w.agent.id).requestSchemas.length, count,
    'F. and nothing was stored');
  t.check(!AgentSchemas.closer(JSON.stringify(tool)).error, 'F. control');
  log.debug('Leaving closer().');
}

function kept(t, k) {
  log.debug('Entering kept().');
  const ProtectedFields = require('../common/protected_fields');
  const w = world.ready(k, terms());
  const entry = k.ldap.locateEntry(w.agent.dn).stored;
  const now = entry.attributes;
  const values = now.stsagentrequestschema;
  const admin = { door: 'ldap', who: 'cn=admin',
                  holdsAdminWrite: () => true };
  const asked = function (list) {
    return ProtectedFields.as(admin, () => ProtectedFields.refusal(entry.dn,
      now, Object.assign({}, now, { stsagentrequestschema: list })));
  };
  const other = values[0].replace('"version":1', '"version":2');
  [['removes', []], ['replaces', [other]], ['adds', values.concat(other)],
   ['changes the case of', [values[0].toUpperCase()]]].forEach(
    function (row) {
      t.check(!!asked(row[1]), 'G. an administrator who ' + row[0] +
        ' a version is refused by the directory');
    });
  t.check(asked(values) === null, 'G. one who writes them back is not');
  t.check(!!ProtectedFields.asDirectory(() => ProtectedFields.refusal(
    entry.dn, now, Object.assign({}, now, { stsagentrequestschema: [] }))),
  'G. nor may this service\'s own code remove one');
  t.check(!!ProtectedFields.appending(() => ProtectedFields.refusal(
    entry.dn, now, Object.assign({}, now, { stsagentrequestschema:
      [other] }))), 'G. nor the register, when it adds one');
  t.equal(ProtectedFields.appendOnlyIn(['stsAgentRequestSchema;x',
    'STSAGENTRESPONSESCHEMA', 'cn']).length, 2,
  'G. an LDAP write that names either is told apart');
  log.debug('Leaving kept().');
}

async function unavailable(t, k) {
  log.debug('Entering unavailable().');
  const approvals = require('../common/agent_approvals');
  const Approvals = approvals.constructor;
  const { AgentSchemas } = schemasOf();
  const gone = 'temporarily_unavailable';
  const w = world.ready(k, terms());
  world.must(await schemasOf().ensure(w.agent.urn), 'ensure');
  const held = k.agents.one(w.agent.id);
  const good = [held.requestSchemas.slice(), held.responseSchemas.slice()];
  const loosened = good[0].map((one) => one.replace(/"required"\]/g, ']')
    .replace('"maxLength":256', '"maxLength":999'));
  for (const row of [['text that is not JSON', ['{']],
    ['a schema changed under its digest', loosened]]) {
    without(k, w, row[1], good[1]);
    says(t, await approvals.settle(asking(w)), gone, 'STS-AGENT-0853',
      'H. ' + row[0] + ' refuses as unavailable');
    t.equal(schemasOf().view(k.agents.one(w.agent.id)).unreadable, true,
      'H. and the page says so');
  }
  without(k, w, good[0], good[1]);
  // An approval, and an answer of ours that is not what it should be.
  const one = asking(w);
  await approvals.settle(one);
  world.must(await approvals.answer(approvals.waitingFor(w.owner.name)[0].id,
    w.owner.name, true, {}), 'yes');
  let wrong = 'issued';
  const book = new Approvals({ store: approvals.deps.store,
    schemas: () => new AgentSchemas({ answer: (use, transaction) =>
      Object.assign(AgentSchemas.answerOf(use, transaction),
                    use === wrong ? { extra: 1 } : {}) }) });
  for (const use of ['issued', 'pending']) {
    wrong = use;
    const answer = await book.settle(one);
    says(t, answer, gone, 'STS-AGENT-0854', 'H. an ' + use + ' answer that ' +
      'is not what its schema says is this service\'s fault');
    t.check(answer.errors[0].indexOf('extra') < 0,
      'H. of which the agent is told nothing');
  }
  t.equal(approvals.deps.store.all().filter((row) => row.agentId ===
    w.agent.urn && row.state === 'spent').length, 0,
  'H. and no approval was spent');
  t.equal((await approvals.settle(one)).ok, true,
    'H. which is there once the answer is right');
  const { NO_ERROR } = require('../common/agent_standing').constructor;
  t.check(NO_ERROR.test('STS-AGENT-0853') && NO_ERROR.test('STS-AGENT-0854') &&
    !NO_ERROR.test('STS-AGENT-0852'),
  'H. neither ends a standing approval, and a bad request does');
  log.debug('Leaving unavailable().');
}

async function bounds(t, k) {
  log.debug('Entering bounds().');
  const { AgentSchemas } = schemasOf();
  const properties = require('../common/properties');
  const need = { operation: 'a', resources: [], consequential: false };
  let all = AgentSchemas.first('required', 1);
  for (let i = 0; i < 100; i += 1) {
    all = all.concat(AgentSchemas.missing(all, Object.assign({}, need,
      { resources: ['https://r' + i + '.example'] }), i));
  }
  const mine = all.filter((one) => one.use === 'request' &&
    one.operation === 'a');
  t.check(mine.length <= properties.AGENT_SCHEMA_CLOSED_VERSIONS + 1 &&
    !mine[mine.length - 1].schema.properties.identifier.anyOf,
  'I. resources that keep coming end in a version that leaves them to the ' +
    'delegation', String(mine.length));
  t.equal(AgentSchemas.missing(all, Object.assign({}, need,
    { resources: ['https://z.example'] }), 1).length, 0,
  'I. after which none is made for one');
  const w = world.ready(k, terms());
  const waits = [];
  const make = (over) => new AgentSchemas(Object.assign({
    wait: (ms) => {
      waits.push(ms);
      return Promise.resolve();
    } }, over));
  let taken = 2;
  const real = require('../common/registration_lock');
  const later = await make({ lock: () => ({ withLock: (id, fn, scope) => {
    taken -= 1;
    return taken >= 0 ? Promise.resolve({ ok: false, locked: 'busy' })
      : real.withLock(id, fn, scope);
  } }) }).register(w.agent.id, { operation: '*' }, 'x');
  t.check(later.ok === true && waits.length > 0,
    'I. a request waits for another that numbers a version',
    JSON.stringify([later, waits.length]));
  for (const reason of ['busy', 'store']) {
    says(t, await make({ lock: () => ({ withLock: () => Promise.resolve(
      { ok: false, locked: reason }) }) }).register(w.agent.id,
      { operation: '*' }, 'x'), 'temporarily_unavailable', 'STS-AGENT-0853',
    'I. a claim that is never given (' + reason + ') is unavailable');
  }
  says(t, await make({ lock: () => ({ withLock: (id, fn) => Promise.resolve(
    fn({ caughtUp: false })) }) }).register(w.agent.id, { operation: '*' },
                                            'x'),
  'temporarily_unavailable', 'STS-AGENT-0853',
  'I. nor is a number given by a node that has not caught up');
  const entry = k.agents.one(w.agent.id);
  const percent = AgentSchemas.fullness({ responseSchemas: [],
    requestSchemas: ['x'.repeat(properties.AGENT_SCHEMA_TOTAL_MAX)] });
  t.equal(percent, 100, 'I. the characters of both attributes are counted');
  const before = properties.AGENT_SCHEMA_MAX;
  properties.AGENT_SCHEMA_MAX = entry.requestSchemas.length;
  try {
    const full = await schemasOf().register(w.agent.id,
      { operation: 'delete_records' }, 'x');
    says(t, full, 'invalid_request', 'STS-AGENT-0856',
      'I. a full agent takes no other version');
    t.check(full.errors[0].indexOf(String(
      properties.AGENT_SCHEMA_TOTAL_MAX)) >= 0, 'I. and is told its bounds');
  } finally {
    properties.AGENT_SCHEMA_MAX = before;
  }
  t.equal(k.agents.one(w.agent.id).requestSchemas.join(),
    entry.requestSchemas.join(), 'I. and none of the others made room');
  await room(t, k);
  log.debug('Leaving bounds().');
}

// What a delegation makes stops before the bound, and a request makes nothing.
async function room(t, k) {
  log.debug('Entering room().');
  const approvals = require('../common/agent_approvals');
  const properties = require('../common/properties');
  const w = world.ready(k, terms());
  world.must(await schemasOf().ensure(w.agent.urn), 'ensure');
  const held = () => {
    const one = k.agents.one(w.agent.id);
    return one.requestSchemas.concat(one.responseSchemas).join();
  };
  const full = held();
  for (let i = 0; i < 24; i += 1) {
    await approvals.settle(asking(w, [
      { actions: ['made-up-' + i] }, { identifier: HOME + '/' + i },
      { details: { reason: 'r' + i, ['d' + i]: 'x' } },
      { identifier: 'https://r' + i + '.example' }][i % 4]));
  }
  t.equal(held(), full, 'I. many different requests store no version');
  const before = properties.AGENT_SCHEMA_MAX;
  const now = k.agents.one(w.agent.id);
  properties.AGENT_SCHEMA_MAX = 1 + Math.max(now.requestSchemas.length,
                                             now.responseSchemas.length);
  try {
    world.grant(k, another(k), w.agent.urn, terms({
      operations: ['archive'], operationClasses: [] }));
    const wanting = () => approvals.settle(asking(w, {
      actions: ['archive'] }, { relationshipId: k.delegations.delegatorsOf(
      w.agent.urn).relationships.filter((one) => one.operations.indexOf(
      'archive') >= 0)[0].id }));
    says(t, await wanting(), 'invalid_request', 'STS-AGENT-0856',
      'I. past three quarters a delegation makes no version');
    t.equal(held(), full, 'I. and the versions are as they were');
    says(t, await approvals.settle(asking(w)), 'authorization_pending',
      'STS-AGENT-0492', 'I. an operation that has its version goes on');
    const said = await k.agents.act('registerSchema', { id: w.agent.id,
      operation: 'archive' }, 'the-admin');
    t.check(said.ok === true && versions(k, w, 'archive')[0].by ===
      'the-admin', 'I. a security administrator uses the room that is kept',
    JSON.stringify(said));
    says(t, await wanting(), 'authorization_pending', 'STS-AGENT-0492',
      'I. which is the way out for that operation');
  } finally {
    properties.AGENT_SCHEMA_MAX = before;
  }
  log.debug('Leaving room().');
}

async function body(t) {
  log.debug('Entering body().');
  const k = world.registers();
  await world.inRealm(k, 'agreed', async function () {
    await registration(t, k);
    await delegated(t, k);
    await requests(t, k);
    await approved(t, k);
    await older(t, k);
    await closer(t, k);
    kept(t, k);
    await unavailable(t, k);
    await bounds(t, k);
  });
  log.debug('Leaving body().');
}

module.exports = {
  name: 'agent_schemas',
  describe: 'the versioned JSON Schemas on an agent\'s entry, which its ' +
    'requests and this service\'s answers are held to (#3267)',
  run: body
};
