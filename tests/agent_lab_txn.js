// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_lab_txn.js
//
// ===========================================================================
// WHAT THE LAB'S TOOL ASKS OF A TRANSACTION TOKEN (#3028, section 22), over
// tokens of a key this file makes: the shapes a realm never issues.
// `tests/protocol/sts_agent_txn_token.js` puts real ones through a gateway.
//
//   A  each claim and header of either token, wrong or missing
//   B  the action and the approved one, compared both ways
//   C  the delegation of the access token is the Transaction Token's or one
//      below it, by the realm's own claims, and the check the lab's tools ask
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const lab = require('../companion/agent_lab_txn');

const log = require('bunyan').createLogger({ name: 'agent_lab_txn',
  level: process.env.LOG_LEVEL || 'info' });

const ISSUER = 'https://sts.example';
const TOOL = 'https://tool.example';
const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                          { kid: 'one' });
const FILES = { operation: 'delete', resource: TOOL + '/exports',
                details: { reason: 'expired' } };
const PAID = { operation: 'pay', resource: TOOL + '/accounts/1',
               payee: 'Acme Ltd', amount: '125.00', currency: 'EUR' };

function signed(typ, claims, header) {
  log.debug('Entering signed().');
  const now = Math.floor(Date.now() / 1000);
  const text = [Object.assign({ alg: 'ES256', kid: 'one', typ: typ },
    header || {}), Object.assign({ iss: ISSUER, sub: 'urn:uuid:1', iat: now,
    exp: now + 60 }, claims)].map(function (one) {
    return Buffer.from(JSON.stringify(one)).toString('base64url');
  }).join('.');
  log.debug('Leaving signed().');
  return text + '.' + crypto.sign('sha256', Buffer.from(text),
    { key: pair.privateKey, dsaEncoding: 'ieee-p1363' })
    .toString('base64url');
}

function access(claims, header) {
  log.debug('Entering access().');
  log.debug('Leaving access().');
  return signed('at+jwt', Object.assign({ aud: TOOL,
    relationshipId: 'rel-1' }, claims || {}), header);
}

function txn(claims, header) {
  log.debug('Entering txn().');
  log.debug('Leaving txn().');
  return signed('txntoken+jwt', Object.assign({ aud: ISSUER, txn: 't-1',
    scope: 'read', req_wl: 'worker', tctx: { delegation: 'rel-1' } },
  claims || {}), header);
}

async function ask(one, two, action, needsApproval) {
  log.debug('Entering ask().');
  const tool = new lab.TransactionTool({ issuer: ISSUER,
    trustDomain: ISSUER, audience: TOOL, scope: 'read',
    needsApproval: needsApproval, keys: function () {
      return Promise.resolve({ keys: [jwk] });
    } });
  const out = await tool.decide(lab.forward(one, two), action || FILES);
  log.debug('Leaving ask().');
  return out.ok ? 'done' : out.status + ' ' + out.reason;
}

async function tokens(t) {
  log.debug('Entering tokens().');
  const past = Math.floor(Date.now() / 1000) - 5;
  t.equal(await ask(access(), txn()), 'done', 'A. both as they should be');
  const cases = [
    [access({ aud: 'https://other.example' }), txn(), 'another tool'],
    [access({ exp: past }), txn(), 'access token has expired'],
    [access({ iss: 'https://x.example' }), txn(), 'another issuer'],
    [access({}, { kid: 'two' }), txn(), 'signature'],
    [access({}, { alg: 'none' }), txn(), 'signature'],
    [access({}, { alg: 'RS256' }), txn(), 'signature'],
    [access({ sub: 'urn:uuid:2' }), txn(), 'one delegation'],
    [access({ relationshipId: 'rel-2' }), txn(), 'one delegation'],
    [access({ relationshipId: undefined }), txn(), 'one delegation'],
    [access(), txn({ aud: 'https://other.example' }), 'trust domain'],
    [access(), txn({ aud: [ISSUER] }), 'trust domain'],
    [access(), txn({ exp: past }), 'has expired'],
    [access(), txn({ exp: undefined }), 'has expired'],
    [access(), txn({ iat: undefined }), 'has expired'],
    [access(), txn({ iss: 'https://x.example' }), 'another issuer'],
    [access(), txn({ txn: undefined }), 'has no txn'],
    [access(), txn({ req_wl: undefined }), 'has no req_wl'],
    [access(), txn({ scope: undefined }), 'has no scope'],
    [access(), txn({ sub: '' }), 'has no sub'],
    [access(), txn({ scope: 'write' }), 'this tool\'s scope'],
    [access(), txn() + 'x', 'signature'],
    [access(), 'a.b.c', 'cannot be read'],
    [access(), access(), 'no Transaction Token'],
    [txn(), txn(), 'no access token']
  ];
  for (const one of cases) {
    const got = await ask(one[0], one[1]);
    t.check(got.indexOf(one[2]) >= 0, 'A. refused: ' + one[2], got);
  }
  log.debug('Leaving tokens().');
}

async function actions(t) {
  log.debug('Entering actions().');
  for (const action of [FILES, PAID]) {
    const token = txn({ tctx: { delegation: 'rel-1',
      transaction: Object.assign({ id: 'one' }, action),
      requested: { transaction: { operation: 'all' } } } });
    t.equal(await ask(access(), token, action, true), 'done',
      'B. ' + action.operation + ', as approved');
    for (const name of Object.keys(action)) {
      const less = Object.assign({}, action);
      delete less[name];
      const other = Object.assign({}, action, { [name]: name === 'details'
        ? { reason: 'other' } : 'other' });
      t.check(/not the approved/.test(await ask(access(), token, less)) &&
        /not the approved/.test(await ask(access(), token, other)),
      'B. ' + action.operation + ' without its ' + name + ', or another');
    }
    t.check(/not the approved/.test(await ask(access(), token,
      Object.assign({}, action, { details: Object.assign({ more: 'x' },
        action.details) }))), 'B. or with a detail nobody approved');
  }
  t.check(/nobody approved/.test(await ask(access(), txn(), FILES, true)),
    'B. an action that needs an approval and has none');
  log.debug('Leaving actions().');
}

async function chains(t) {
  log.debug('Entering chains().');
  const under = function (id, above, more) {
    return access(Object.assign({ relationshipId: id,
      relationshipAncestors: above }, more || {}));
  };
  const good = [['a child', under('rel-2', ['rel-1'])],
    ['a grandchild', under('rel-3', ['rel-2', 'rel-1'])],
    ['one between its own parent and a child', under('rel-2',
      ['rel-1', 'rel-0'])]];
  for (const one of good) {
    t.equal(await ask(one[1], txn()), 'done', 'C. ' + one[0]);
  }
  const act = { sub: 'gateway', act: { sub: 'worker' } };
  const bad = [
    ['the one above it', under('rel-0', undefined)],
    ['a sibling, on one parent', under('rel-2', ['rel-0'])],
    ['an unrelated one', under('rel-9', ['rel-8'])],
    ['another between the same parties, whatever `act` says',
     under('rel-2', ['rel-1b'], { act: act })],
    ['a child of another person\'s', under('rel-2', ['rel-1'],
      { sub: 'urn:uuid:2' })],
    ['ancestors on a token of no delegation', under(undefined, ['rel-1'])],
    ['ancestors that are not a list', under('rel-2', 'rel-1')],
    ['ancestors that are objects', under('rel-2', [{ id: 'rel-1' }])]];
  for (const one of bad) {
    t.check(/one delegation/.test(await ask(one[1], txn(
      { tctx: { delegation: 'rel-1', act: act } }))),
    'C. refused: ' + one[0]);
  }
  const none = txn({ tctx: {} });
  t.check(await ask(access({ relationshipId: undefined }), none) === 'done' &&
    /one delegation/.test(await ask(under('rel-2', ['rel-1', '']), none)),
  'C. a Transaction Token of no delegation goes with an access token of ' +
    'none, and no other');

  const check = lab.toolCheck({ issuer: ISSUER, realmKeys: function () {
    return Promise.resolve([jwk]);
  } });
  const claims = { sub: 'urn:uuid:1', relationshipId: 'rel-2',
                   relationshipAncestors: ['rel-1'] };
  const call = function (token, args, more) {
    return Object.assign({ claims: claims, arguments: args || {},
      headers: token === undefined ? {} : { 'txn-token': token },
      tool: Object.assign({ audience: TOOL, scope: 'read',
        operation: 'pay', resource: PAID.resource }, more || {}) });
  };
  const whole = call(txn());
  t.check(await check(whole) === '' && whole.txn === 't-1' &&
    await check(call(undefined)) === '',
  'C. the lab\'s check takes a call with a good one, and one without');
  t.check(/no Transaction Token/.test(await check(call(undefined, {},
    { transactionToken: true }))) &&
    /no Transaction Token/.test(await check(call(''))),
  'C. but not without where the tool asks for one, nor an empty one');
  // A realm in product mode: the tool's scope is a permission of its API's.
  const declared = { audience: TOOL + '/', scope: TOOL + '/read' };
  t.check(await check(call(txn(), {}, declared)) === '' &&
    /this tool's scope/.test(await check(call(txn({ scope: 'write' }), {},
                                              declared))),
  'C. a declared permission is the name its API gave it');
  const paid = txn({ tctx: { delegation: 'rel-1',
    transaction: Object.assign({ details: { note: 'n' } }, PAID) } });
  const args = { payee: 'Acme Ltd', amount: '125.00', currency: 'EUR',
                 note: 'n' };
  t.equal(await check(call(paid, args)), '',
    'C. an approved payment, sent as plain arguments');
  const hidden = txn({ tctx: { delegation: 'rel-1',
    transaction: Object.assign({ details: { payee: 'Other Ltd' } },
      PAID) } });
  const wrong = [await check(call(paid, Object.assign({}, args,
    { payee: 'Other Ltd' }))), await check(call(paid, { note: 'n' })),
  await check(call(hidden, { payee: 'Other Ltd', amount: '125.00',
    currency: 'EUR' }))];
  t.check(wrong.every(function (why) {
    return /not the approved/.test(why);
  }), 'C. and not with another payee, without it, or with a detail in its ' +
    'place', wrong.join());
  log.debug('Leaving chains().');
}

async function run(t) {
  log.debug('Entering run().');
  await tokens(t);
  await actions(t);
  await chains(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_lab_txn',
  describe: 'the lab\'s tool takes an access token and a Transaction Token ' +
            'together, and does what was approved (#3028)',
  run: run
};
