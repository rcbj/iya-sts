// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/authzen-request-vectors.js
//
// ---------------------------------------------------------------------------
// THE ACCESS REQUESTS' RULES, AS NODE KEEPS THEM (#444): the part of
// `authzen-node.json` that `rust/crates/sts-authzen/tests/request_vectors.rs`
// reads.
//
//   terms     termsOf(): what the advice of a denial says may be requested;
//   tuples    bound(), relevant(), canonical() and the binding's input;
//   merges    mergeTasks(), every pair of a set of copies, in both orders;
//   asked     requestedAccess(), by a PEP and by the form;
//   same      sameAugmentations();
//   actors    actorOf(): who a caller may say acts;
//   backs     callbackOf() and standingCallbackOf();
//   shown     handleOf(), bodyOf(), viewOf(), approvalClaims();
//   bundles   bundleBody() and aggregateOf().
//
// The module's own class, over dependencies that say what a realm set and
// what time it is. A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');

const NOW = 1800000000;
const PREFIX = 'urn:sts:xacml:advice:access-request';
const STRING = 'http://www.w3.org/2001/XMLSchema#string';
const BOOLEAN = 'http://www.w3.org/2001/XMLSchema#boolean';
const INTEGER = 'http://www.w3.org/2001/XMLSchema#integer';
const BASE = 'https://sts.example';

function copy(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function advice(rows, id) {
  return { id: id || PREFIX, assignments: rows.map(function (row) {
    return { attributeId: row[0].indexOf('urn:') === 0 ? row[0]
      : PREFIX + ':' + row[0], type: row[2] || STRING, value: row[1] };
  }) };
}

function terms(module) {
  const many = [];
  for (let i = 0; i < 80; i += 1) {
    many.push(['approver-role', 'ROLE' + i], ['entitlement', 'e' + i]);
  }
  return [
    [], [advice([], 'urn:x:other')], [advice([])],
    [advice([['approver-role', ' R '], ['approver-role', 'R'],
             ['approver-role', ''], ['approver-group', 'G'],
             ['approver-owners', true, BOOLEAN],
             ['approver-actor-owners', 'true'],
             ['max-approval-seconds', 3600, INTEGER],
             ['max-approval-seconds', 60, INTEGER],
             ['max-approval-seconds', -1, INTEGER],
             ['emergency', 'true'], ['context-member', 'ticket'],
             ['template', 't'.repeat(200)], ['template', 'second'],
             ['reason', 'why'], ['urn:x:not-ours', 'x'],
             ['unknown', 'x']])],
    [advice([['approver-owners', 'yes'], ['emergency', 'TRUE'],
             ['max-approval-seconds', '12.9'],
             ['max-approval-seconds', 'many'],
             ['approver-actor-owners', 'no']])],
    [advice([['display-title', 'T'.repeat(300)],
             ['display-description', 'D'.repeat(1100)]]),
     advice([['display-title', 'later'], ['approver-role', 'Q']])],
    [advice([['entitlement', 'read|Read it'], ['entitlement', 'read|again'],
             ['entitlement', 'write'], ['entitlement', '|none'],
             ['entitlement', 'x|'], ['entitlement-risk', 'read|high'],
             ['entitlement-risk', 'read|low'], ['entitlement-risk', 'write'],
             ['entitlement-risk', 'write|' + 'r'.repeat(80)],
             ['entitlement-owner', 'read|the owner'],
             ['entitlement-owner', 'nobody|x'],
             ['entitlement-scope', 'read|eu|Europe|and more'],
             ['entitlement-scope', 'read|eu|again'],
             ['entitlement-scope', 'read|us'],
             ['entitlement-scope', 'gone|us'],
             ['entitlement-scope', '|us'],
             ['entitlement-scope', 'read|']])],
    [advice([['entitlement-scope', 'gone|us']])],
    [advice([['entitlement', '|']])],
    [advice(many)]
  ].map(function (given) {
    return { advice: copy(given), terms: module.termsOf(given) };
  });
}

function tuples(module) {
  const subjects = [undefined, null, 'text', [], {},
    { type: 'user', id: 'a' },
    { type: 'user', id: 'a', extra: 1, properties: { act: { sub: 'x' } } },
    { id: 'a', type: 'user', properties: { act: {}, b: 1, a: [2, { z: 1,
      y: null }] } }];
  const contexts = [undefined, null, 'x', [], {},
    { ticket: 'T-1', other: 2, approval: { id: 'x' } },
    { ticket: null, supported_obligations: ['x'], application: 'app' }];
  const members = [[], ['ticket'], ['ticket', 'approval', 'application',
                                    'supported_obligations', 'none']];
  const out = [];
  subjects.forEach(function (subject) {
    contexts.forEach(function (context) {
      members.forEach(function (names) {
        const bound = module.bound('subject', subject);
        const relevant = module.relevant(context, names);
        out.push({ subject: subject, context: context, members: names,
                   bound: bound, relevant: relevant,
                   canonical: module.canonical({ s: bound, c: relevant }),
                   hash: module.bindingHash(bound, { type: 'r', id: '1' },
                                            undefined, relevant) });
      });
    });
  });
  return out;
}

// A task as it is stored, with what a case changes.
function task(more) {
  return Object.assign({
    id: 'arq_1', status: 'pending', realm: '', base: BASE,
    requester: 'pep', requesterKind: 'client', client: null,
    application: 'app', evaluationId: 'evl_1',
    subject: { type: 'user', id: 'alice' },
    resource: { type: 'doc', id: '1' }, action: { name: 'read' },
    context: { ticket: 'T' }, contextMembers: ['ticket'],
    terms: { roles: ['R'], groups: ['G'], owners: true, maxSeconds: 0,
             emergency: true, contextMembers: ['ticket'], template: '',
             reason: '' },
    requestedUntil: 0, emergency: false, justification: 'because',
    entitlement: '', entitlementScope: '', callback: null,
    createdAt: NOW - 100, expiresAt: NOW + 1000, keepUntil: NOW + 87400,
    approval: null, decidedBy: '', idempotency: null
  }, more || {});
}

function approved(more, approval) {
  return task(Object.assign({
    status: 'approved', finishedAt: NOW, decidedBy: 'bob',
    keepUntil: NOW + 86400,
    approval: Object.assign({ id: 'apr_1', approvedAt: NOW,
      approvedUntil: NOW + 3600, approver: 'bob', door: 'portal',
      state: 'signed.approval.state', revokedAt: 0 }, approval || {})
  }, more || {}));
}

const TRIED = { at: NOW + 1, status: 503, ok: false, why: 'HTTP 503',
                code: 'STS-AUTHZEN-0091' };
const SENT = { at: NOW + 2, status: 200, ok: true, why: '', code: '' };

function delivery(more) {
  return Object.assign({ event: 'approved', state: 'pending', bound: 5,
                         backoffS: 60, nextAt: NOW + 60, attempts: [] },
                       more || {});
}

function copies() {
  return [
    task(), task({ keepUntil: NOW + 99999 }), approved(),
    approved({ decidedOnce: true }),
    approved({ decidedOnce: true, decidedBy: 'carol' },
             { id: 'apr_2', approver: 'carol' }),
    approved({}, { revokedAt: NOW + 5 }), approved({}, { revokedAt: NOW + 3 }),
    approved({}, { state: '' }),
    approved({ callbackDelivery: delivery() }),
    approved({ callbackDelivery: delivery({ attempts: [TRIED] }) }),
    approved({ callbackDelivery: delivery({ state: 'delivered',
                                            attempts: [TRIED, SENT] }) }),
    approved({ callbackDelivery: delivery({ state: 'failed',
                                            attempts: [TRIED] }) }),
    approved({ signalled: { approved: NOW + 9 } }),
    approved({ subjectDeletedAt: NOW + 7 }),
    approved({ subjectDeletedAt: NOW + 4 }, { revokedAt: NOW + 4 }),
    task({ status: 'denied', finishedAt: NOW, decidedBy: 'eve' }),
    task({ status: 'denied', finishedAt: NOW + 1, decidedBy: 'eve',
           decidedOnce: true }),
    task({ status: 'cancelled', finishedAt: NOW, decidedOnce: true }),
    task({ status: 'expired', finishedAt: NOW + 2,
           callbackDelivery: delivery({ event: 'expired',
                                        state: 'delivered',
                                        attempts: [SENT] }) }),
    task({ status: 'failed', finishedAt: NOW, subjectDeletedAt: NOW })
  ];
}

function merges(module) {
  const all = copies();
  const out = [];
  all.forEach(function (mine) {
    all.forEach(function (theirs) {
      out.push({ mine: mine, theirs: theirs,
                 merged: module.mergeTasks(copy(mine), copy(theirs)) });
    });
  });
  return out;
}

// The module over what a realm set, a caller an administrator registered,
// and a clock that stands.
function instance(module, on, registered) {
  const numbers = { 'authzen.callbackAttempts': 5,
                    'authzen.callbackBackoffS': 60 };
  const one = new module(Object.assign(module.defaultDeps(), {
    now: function () {
      return NOW * 1000;
    },
    config: { value: function (key) {
      return numbers[key] === undefined ? on.indexOf(key) >= 0
        : numbers[key];
    } },
    loadAdmin: function () {
      return { callerOf: function () {
        return registered || null;
      } };
    }
  }));
  return one;
}

const ALL = ['', 's', 'Catalogs', 'CatalogItemFields', 'CatalogScopes',
             'Actor', 'ActorRouting', 'ActorAssertions', 'Bulk',
             'BulkCallbacks', 'StandingCallbacks'].map(function (name) {
  return 'authzen.accessRequest' + name;
});
const PLAIN = ['authzen.accessRequests'];

const LISTED = { emergency: true,
  entitlements: [{ value: 'read', label: 'R' }, { value: 'write',
                                                  label: 'W' }],
  entitlementScopes: [{ entitlement: 'read', value: 'eu', label: 'E' }] };

function asked(module) {
  const wanted = [undefined, null, 'x', [], {}, { emergency: true },
    { emergency: 'true' }, { emergency: false },
    { requested_until: '2027-02-01T00:00:00Z' },
    { requested_until: '2027-02-01T00:00:00.500+02:00' },
    { requested_until: '2020-01-01T00:00:00Z' }, { requested_until: 'soon' },
    { requested_until: 5 }, { requested_until: '' },
    { entitlement: 'read' }, { entitlement: 'read', entitlement_scope: 'eu' },
    { entitlement: 'read', entitlement_scope: 'us' },
    { entitlement: 'write' }, { entitlement: 'write',
                                entitlement_scope: 'eu' },
    { entitlement: 'none' }, { entitlement: 7 },
    { entitlement_scope: 'eu' }, { other: 1 }];
  const contexts = [undefined, {}, { business_justification: '  why  ' },
                    { business_justification: 'w'.repeat(1100) },
                    { business_justification: 5 }];
  const out = [];
  [PLAIN, ALL].forEach(function (on) {
    const one = instance(module, on);
    [{}, LISTED].forEach(function (terms) {
      wanted.forEach(function (want) {
        contexts.forEach(function (context) {
          [false, true].forEach(function (byForm) {
            const given = { requested_access: want, context: context };
            const answer = one.requestedAccess(copy(given), terms, byForm);
            out.push({ on: on, terms: terms, given: given, byForm: byForm,
                       answer: answer });
          });
        });
      });
    });
  });
  return out;
}

function same(module) {
  const one = instance(module, ALL);
  const at = 1801440000;
  const tasks = [task(), task({ requestedUntil: at }),
                 task({ emergency: true, justification: 'why' }),
                 task({ terms: LISTED, entitlement: 'read',
                        entitlementScope: 'eu', justification: '' })];
  const given = [{}, { context: {} },
    { context: { business_justification: 'because' } },
    { requested_access: {} },
    { requested_access: { requested_until: '2027-02-01T00:00:00Z' },
      context: { business_justification: 'because' } },
    { requested_access: { emergency: true },
      context: { business_justification: 'why' } },
    { requested_access: { entitlement: 'read', entitlement_scope: 'eu' } },
    { requested_access: { entitlement: 'read' } },
    { requested_access: 'x' }];
  const out = [];
  tasks.forEach(function (held) {
    given.forEach(function (body) {
      out.push({ task: held, given: body,
                 same: one.sameAugmentations(held, copy(body)) });
    });
  });
  return out;
}

function actors(module) {
  const deep = function (n) {
    let act;
    for (let i = n; i > 0; i -= 1) {
      act = { sub: 's' + i, act: act };
    }
    return { id: 'pep', act: act };
  };
  const clients = [undefined, null, 'x', {}, { source: 'x' },
    { source: { session_id: 's', integration_id: 'i',
                external_url: 'https://a.example/x' } },
    { source: { external_url: 'http://a.example' } },
    { source: { session_id: 5 } }, { source: {} },
    { source: { session_id: 'x'.repeat(257) } },
    { actor: 'x' }, { actor: {} }, { actor: { id: 5 } },
    { actor: { id: 'pep' } }, { actor: { id: 'pep-id' } },
    { actor: { id: 'pep', issuer: BASE } },
    { actor: { id: 'pep', issuer: 'https://iss.example' } },
    { actor: { id: 'pep', issuer: 'https://other.example' } },
    { actor: { id: 'pep', type: 'agent' } },
    { actor: { id: 'pep', type: 'x'.repeat(65) } },
    { actor: { id: 'other' } }, { actor: { id: 'agent' } },
    { actor: { id: 'agent', act: { sub: 'boss' } } },
    { actor: { id: 'agent', act: { sub: 'boss',
                                   iss: 'https://far.example' } } },
    { actor: { id: 'agent', act: { id: 'boss' } } },
    { actor: { id: 'said', act: { sub: 'before' } } },
    { actor: { id: 'said', issuer: 'https://far.example',
               act: { sub: 'before' } } },
    { actor: deep(3) }, { actor: deep(40) }
  ];
  const callers = [
    { name: 'pep', clientId: 'pep-id', identifier: '', iss: '' },
    { name: 'pep', clientId: 'pep-id', iss: 'https://iss.example',
      act: { sub: 'agent', act: { sub: 'boss',
                                  iss: 'https://far.example' } } },
    { name: 'pep', iss: '', actorAssertion: { chain: [
      { id: 'said', issuer: 'https://far.example' },
      { id: 'before', issuer: 'https://older.example' }] } }
  ];
  const out = [];
  [PLAIN, ALL, ALL.filter(function (key) {
    return !/Assertions$/.test(key);
  })].forEach(function (on) {
    const one = instance(module, on);
    callers.forEach(function (caller) {
      clients.forEach(function (client) {
        out.push({ on: on, caller: caller, client: client,
                   answer: one.actorOf(copy(client), copy(caller), BASE) });
      });
    });
  });
  return out;
}

function backs(module) {
  const url = 'https://pep.example/cb';
  const callers = [null,
    { kind: 'application', name: 'pep', callbacks: [], callbackConfigs: [] },
    { kind: 'application', name: 'pep',
      callbacks: [url, 'http://plain.example/'],
      callbackConfigs: [url + ' attempts=9 backoff=120 subscribe'] },
    { kind: 'application', name: 'pep', callbacks: [url],
      callbackConfigs: [url + ' attempts=99 backoff=1', url + ' subscribe'] },
    { kind: 'service-account', name: 'pep', callbacks: [url],
      callbackConfigs: [url + ' subscribe attempts=x'] }];
  const asks = [undefined, null, 'x', {}, { endpoint: url },
    { endpoint: url, events: ['approved'] },
    { endpoint: url, events: ['approved', 'partial', 'odd'] },
    { endpoint: url, events: [] }, { endpoint: url, events: 'approved' },
    { endpoint: url, state: 's'.repeat(1100) }, { endpoint: url, state: 5 },
    { endpoint: url + '/other' }, { endpoint: 'http://plain.example/' },
    { endpoint: 5 }];
  const out = [];
  callers.forEach(function (registered) {
    const one = instance(module, ALL, registered);
    asks.forEach(function (ask) {
      [false, true].forEach(function (bulk) {
        out.push({ registered: registered, given: ask, bulk: bulk,
                   answer: one.callbackOf(copy(ask),
                                          { name: 'pep' }, bulk),
                   standing: one.standingCallbackOf({ name: 'pep' }) });
      });
    });
  });
  return out;
}

function views(module) {
  const one = instance(module, PLAIN);
  const more = copies().concat([
    task({ origin: 'form', formSubmittedBy: 'alice', entitlement: 'read',
           entitlementScope: 'eu', source: { session_id: 's' },
           client: { id: 'c', name: 'C' }, emergency: true }),
    task({ actor: { chain: [{ id: 'a', issuer: 'https://i.example' }],
                    verifiedBy: 'assertion', local: [] } }),
    task({ actor: { chain: [{ id: 'pep' }], verifiedBy: 'caller',
                    local: [0] } })]);
  return more.map(function (row) {
    return { task: row, body: one.bodyOf(copy(row)),
             view: one.viewOf(copy(row)),
             claims: row.approval ? one.approvalClaims(row, row.approval)
                                  : null };
  });
}

function bundles(module) {
  const one = instance(module, PLAIN);
  const denied = task({ status: 'denied', keepUntil: NOW + 5 });
  const failed = task({ status: 'failed', keepUntil: NOW + 6 });
  const cancelled = task({ status: 'cancelled', keepUntil: NOW + 7 });
  const expired = task({ status: 'expired', keepUntil: NOW + 8 });
  return [[task()], [task(), approved()], [approved(), approved()],
          [approved(), denied], [denied, denied], [denied, cancelled],
          [failed, denied], [cancelled, cancelled], [expired, cancelled],
          [expired, expired], [failed, failed], [null, approved()],
          [null, null], [null, task()], [approved(), expired],
          [denied, expired], [denied, failed, cancelled, expired]
  ].map(function (tasks) {
    const row = { id: 'arb_1', base: BASE };
    return { row: row, tasks: tasks, aggregate: module.aggregateOf(tasks),
             body: one.bundleBody({ row: row, tasks: copy(tasks) }, null) };
  });
}

function build(root) {
  const module = require(path.join(root, 'authzen',
                                   'authzen_access_request')).AccessRequests;
  return { now: NOW, base: BASE, terms: terms(module), tuples: tuples(module),
           merges: merges(module), asked: asked(module), same: same(module),
           actors: actors(module), backs: backs(module),
           shown: views(module), bundles: bundles(module) };
}

module.exports = { build: build };
