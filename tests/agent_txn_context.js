// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_txn_context.js
//
// ===========================================================================
// WHAT A CALLER MAY HAVE CARRIED IN A TRANSACTION TOKEN, AND WHO MAY ASK FOR
// ONE (#3028, section 22).
//
//   A  `transaction_token_context.ts`: an object of a bounded size and
//      depth, with no credential in a value or a name
//   B  `transaction_token_policy.ts` over the real engine: the default, the
//      realm's own entry, and an entry that cannot be used refuses
// ===========================================================================

delete process.env.CONFIG_FILE;

const context = require('../oauth-oidc/transaction_token_context');
const properties = require('../oauth-oidc/properties');
const policies = require('../xacml/transaction_token_policy');
const templates = require('../xacml/xacml_templates');
const xml = require('../xacml/xacml_xml');

const log = require('bunyan').createLogger({ name: 'agent_txn_context',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'opaque-handle-of-this-realm';
const KNOWN = { presented: ['', 'client-pass-phrase'],
  issued: function (value) {
    return value === HANDLE;
  } };

function deep(levels) {
  log.debug('Entering deep(). ' + levels);
  log.debug('Leaving deep().');
  return levels ? { a: deep(levels - 1) } : 1;
}

function contexts(t) {
  log.debug('Entering contexts().');
  const go = function (value) {
    return context.read('request_details', typeof value === 'string'
      ? value : JSON.stringify(value), KNOWN);
  };
  const good = { order: 7, note: 'two boxes, by Friday',
                 lines: [{ sku: 'x-1', count: 2 }], urgent: true };
  t.equal(JSON.stringify(go(good)),
    JSON.stringify({ value: good, error: '' }), 'A. an ordinary object');
  t.equal(JSON.stringify(go('')), '{"value":null,"error":""}',
    'A. nothing sent is nothing');
  t.check(!go(deep(properties.TXN_CONTEXT_DEPTH)).error,
    'A. as deep as it may be');
  const room = properties.TXN_CONTEXT_BYTES - '{"a":""}'.length;
  t.check(!go({ a: 'x'.repeat(room) }).error, 'A. and as long');
  const jws = 'eyJhbGciOiJub25lIn0.e30.';
  const wrong = {
    'not JSON': '{',
    'a string': '"x"',
    'a list': [1],
    'null': 'null',
    'too deep': deep(properties.TXN_CONTEXT_DEPTH + 1),
    'too long': { a: 'x'.repeat(room + 1) },
    'long in bytes and not in characters': { a: '\u20ac'.repeat(room / 2) },
    'a JWT': { a: jws },
    'a JWT inside a text': { a: 'see ' + jws + ' there' },
    'a JWT in a list in a member': { a: { b: [1, jws] } },
    'a JWT as a name': { [jws]: 1 },
    'an HTTP credential': { a: 'Bearer abcdef' },
    'a private key': { a: '-----BEGIN PRIVATE KEY-----' },
    'what this request presented': { a: 'x client-pass-phrase x' },
    'a handle this realm issued': { a: ' ' + HANDLE },
    'a name that says credential': { access_token: 'x' },
    'one further down': { a: { clientSecret: 'x' } }
  };
  Object.keys(wrong).forEach(function (name) {
    const got = go(wrong[name]);
    t.check(got.value === null && !!got.error, 'A. refused: ' + name,
      JSON.stringify(got));
    t.check(got.error.indexOf('client-pass-phrase') < 0 &&
      got.error.indexOf(HANDLE) < 0 && got.error.indexOf('.e30.') < 0,
    'A. and not repeated');
  });
  log.debug('Leaving contexts().');
}

function judge(row, facts) {
  log.debug('Entering judge().');
  const store = require('../xacml/xacml_store');
  const Policy = policies.TransactionTokenPolicy;
  const policy = new Policy(Object.assign(Policy.defaultDeps(), {
    store: function () {
      return { read: function () {
        return row;
      }, parseDocument: store.parseDocument.bind(store),
      repository: store.repository.bind(store) };
    } }));
  const got = policy.judge(Object.assign({ clientId: 'worker',
    hostId: 'host-1', action: 'issue', audience: 'https://sts.example',
    relation: 'issued-to', requested: ['read'], scopes: ['read', 'write'],
    signOn: '', replacement: 0 }, facts || {}));
  log.debug('Leaving judge(). ' + got.why);
  return got.permit ? 'permit' : got.code.slice(-4);
}

function entry(params, enabled) {
  log.debug('Entering entry().');
  const built = templates.build(policies.POLICY_NAME, params || {},
                                { name: policies.POLICY_NAME });
  if (!built.ok) {
    throw new Error(JSON.stringify(built));
  }
  log.debug('Leaving entry().');
  return { enabled: enabled !== false,
           document: xml.writePolicy(built.policy) };
}

function policy(t) {
  log.debug('Entering policy().');
  const unbound = { hostId: '' };
  const facts = [
    ['a client on a host', {}, 'permit'],
    ['any other client', unbound, '0641'],
    ['another client\'s token', { relation: 'none' }, '0652'],
    ['a token addressed to the client', { relation: 'addressed-to' },
     'permit'],
    ['a relation nobody stated', { relation: '' }, '0641'],
    ['no scope', { requested: [] }, '0648'],
    ['a scope the token has not', { requested: ['read', 'x'] }, '0648'],
    ['a live sign-on session', { signOn: 'live' }, 'permit'],
    ['an ended one', { signOn: 'ended' }, '0653'],
    ['the eighth replacement', { action: 'replace', replacement: 8,
      relation: 'transaction' }, 'permit'],
    ['the ninth', { action: 'replace', replacement: 9,
      relation: 'transaction' }, '0655'],
    ['another client replacing one', { action: 'replace', replacement: 1,
      relation: 'transaction', hostId: '' }, '0641']
  ];
  facts.forEach(function (one) {
    t.equal(judge(null, one[1]), one[2], 'B. the built-in one: ' + one[0]);
  });
  t.equal(judge(entry({ clients: 'worker' }), unbound), 'permit',
    'B. a realm\'s entry may name a client');
  t.equal(judge(entry({ clients: 'another' }), unbound), '0641',
    'B. and that one only');
  t.equal(judge(entry({ boundClients: 'no', clients: 'another' })), '0641',
    'B. or take none for being on a host');
  t.equal(judge(entry({ maximumReplacements: '1' }), { replacement: 2 }),
    '0655', 'B. or allow fewer replacements');
  t.equal(judge(entry({ maximumReplacements: 'many' })), '0641',
    'B. a limit that is no number refuses');
  t.equal(judge(entry({}, false)), '0641',
    'B. a disabled entry is not the default');
  t.equal(judge({ enabled: true, document: 'not a policy' }), '0641',
    'B. nor is one that does not load');
  log.debug('Leaving policy().');
}

async function run(t) {
  log.debug('Entering run().');
  contexts(t);
  policy(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_txn_context',
  describe: 'what a caller may have carried in a Transaction Token, and ' +
            'which clients may ask (#3028)',
  run: run
};
