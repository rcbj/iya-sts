// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_a2a_agent_cards.js
//
// ===========================================================================
// THE A2A AGENT CARDS OF A REALM, OVER HTTP (#3721).
//
// 1. An administrator stores a card and it is shown to nobody. The agent's
//    owner does not store one until the access policy lets owners.
// 2. In the registry it is found by its tag, by an application with a token
//    of the realm; without a token it is a 404, and the registry a 401.
// 3. For everybody it needs no token. Its signature is checked here, with
//    this job's own code and the keys at its `jku`.
// 4. Each skill becomes a permission, and the card asks for its scope.
// 5. The check of a card says yes to this realm's own, and no to a changed
//    one.
// 6. A suspended agent's card is gone.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const nodeCrypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const door = require('./agent_door_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_a2a_agent_cards',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const job = kit.counter(log);

// RFC 8785 for what is in these cards: texts, booleans, lists and objects.
function canonical(value) {
  log.debug('Entering canonical().');
  let out = JSON.stringify(value);
  if (Array.isArray(value)) {
    out = '[' + value.map(canonical).join(',') + ']';
  } else if (value && typeof value === 'object') {
    out = '{' + Object.keys(value).sort().map((name) =>
      JSON.stringify(name) + ':' + canonical(value[name])).join(',') + '}';
  }
  log.debug('Leaving canonical().');
  return out;
}

// Whether the card's first signature is by a key of the set. The one empty
// list a card of this job can have is a requirement's scopes, which is a
// message at its default and so is signed as {}.
async function signed(card) {
  log.debug('Entering signed().');
  const one = card.signatures[0];
  const header = JSON.parse(Buffer.from(one.protected, 'base64url'));
  const set = await kit.call('GET', header.jku);
  const jwk = set.json.keys.filter((key) => key.kid === header.kid)[0];
  const payload = JSON.parse(JSON.stringify(card), function (name, value) {
    return name === 'signatures' || (name === 'list' &&
      Array.isArray(value) && !value.length) ? undefined : value;
  });
  const good = !!jwk && nodeCrypto.verify('sha256', Buffer.from(
    one.protected + '.' + Buffer.from(canonical(payload))
      .toString('base64url')),
  { key: nodeCrypto.createPublicKey({ key: jwk, format: 'jwk' }),
    dsaEncoding: 'ieee-p1363' }, Buffer.from(one.signature, 'base64url'));
  log.debug('Leaving signed(). ' + good);
  return good;
}

// Where a card holds an empty text, list or map. The official A2A SDK takes
// each out before it checks a signature, so a card with one is refused there.
function empties(value, at) {
  log.debug('Entering empties(). ' + at);
  let out = [];
  if (value === '' || (value && typeof value === 'object' &&
      !Object.keys(value).length)) {
    out = [at];
  } else if (value && typeof value === 'object') {
    out = [].concat(...Object.keys(value).map((name) =>
      empties(value[name], at + '/' + name)));
  }
  log.debug('Leaving empties().');
  return out;
}

async function test() {
  log.debug('Entering test().');
  const R = await door.realm(root, 'a2ac', ['openid', 'owner:read',
    'owner:write']);
  const owner = await R.person('owner');
  const reader = await R.client('reader');
  const desk = await R.client('console', {
    oauthRedirectUri: [R.redirect], oauthResponseType: ['code'],
    oauthGrantType: ['authorization_code'],
    oauthDelegatedPermission: ['urn:sts:admin-api:owner:read',
      'urn:sts:admin-api:owner:write'] });
  const own = await R.client('ledger', {
    oauthPermissionBaseUri: 'api://ledger/' });
  const made = await kit.admin(R.base, '/agents/create', {
    owner: owner.username, sponsor: owner.username, purpose: 'ledger',
    displayName: 'Ledger agent' });
  const id = made.agent.id;
  await kit.admin(R.base, '/agents/activate', { id: id });
  await kit.admin(R.base, '/agents/issueCredential', { id: id,
    kind: 'oauth-client', ref: own });
  const card = { name: 'Ledger agent', description: 'Posts entries.',
    version: '1.0.0', supportedInterfaces: [{
      url: 'https://ledger.example/a2a', protocolBinding: 'JSONRPC',
      protocolVersion: '1.0' }], capabilities: { streaming: true },
    defaultInputModes: ['application/json'],
    defaultOutputModes: ['application/json'], skills: [{ id: 'post-entry',
      name: 'Post an entry', description: 'Posts one.',
      tags: ['ledger'] }] };
  const url = R.base + '/a2a/agents/' + id + '/agent-card.json';
  const set = (more) => kit.admin(R.base, '/agents/setCard',
    Object.assign({ id: id }, more));

  // --- 1.
  await set({ card: JSON.stringify(card) });
  const hidden = await kit.call('GET', url);
  const none = await kit.call('GET', R.base + '/a2a/agents/' +
    nodeCrypto.randomUUID() + '/agent-card.json');
  const wrong = await kit.call('POST', R.base + '/admin-api/agents/setCard',
    { id: id, card: '{"name":"half"}' });
  job.check('1. a stored card is shown to nobody, as if there were none',
    function () {
      assert.strictEqual(hidden.status, HttpStatus.NOT_FOUND, hidden.text);
      assert.strictEqual(hidden.text, none.text);
      assert.strictEqual(wrong.status, HttpStatus.BAD_REQUEST, wrong.text);
      assert.strictEqual(wrong.text.indexOf('STS-'), -1, wrong.text);
    });
  const steward = await R.personToken(owner.username,
    'openid owner:read owner:write',
    { client: desk, resource: R.base + '/admin-api' });
  const byOwner = () => kit.call('POST', R.base + '/admin-api/agents/setCard',
    { id: id, visibility: 'registry' },
    { authorization: 'Bearer ' + steward });
  const barred = await byOwner();
  await R.policy('access-control', { ownerAgentActions: 'read, setCard' });
  const allowed = await byOwner();
  await R.policy('access-control', null);
  job.check('1. its owner shows it once the access policy lets owners',
    function () {
      assert.strictEqual(barred.status, HttpStatus.FORBIDDEN, barred.text);
      assert.strictEqual(allowed.status, HttpStatus.OK, allowed.text);
    });

  // --- 2.
  const bearer = { authorization: 'Bearer ' + await R.clientToken(reader,
    'openid', R.base + '/resource') };
  const registry = R.base + '/a2a/registry/agents?tag=ledger';
  const found = await kit.call('GET', registry, undefined, bearer);
  const bare = await kit.call('GET', registry);
  const unseen = await kit.call('GET', url);
  const seen = await kit.call('GET', url, undefined, bearer);
  job.check('2. the registry finds it for a token of the realm', function () {
    assert.strictEqual(found.status, HttpStatus.OK, found.text);
    assert.deepStrictEqual(found.json.agents.map((one) => one.id), [id]);
    assert.strictEqual(found.json.next, null);
    assert.strictEqual(found.json.agents[0].url, url);
    assert.strictEqual(bare.status, HttpStatus.UNAUTHORIZED, bare.text);
    assert.strictEqual(unseen.status, HttpStatus.NOT_FOUND, unseen.text);
    assert.strictEqual(seen.status, HttpStatus.OK, seen.text);
  });

  // --- 3.
  await set({ visibility: 'everybody',
    card: JSON.stringify(Object.assign({}, card, { capabilities: {} })) });
  const open = await kit.call('GET', url);
  const good = await signed(open.json);
  const changed = await signed(Object.assign({}, open.json,
    { name: 'Another' }));
  job.check('3. for everybody it needs no token, and its signature verifies',
    function () {
      assert.strictEqual(open.status, HttpStatus.OK, open.text);
      assert.strictEqual(good, true, open.text);
      assert.strictEqual(changed, false);
      assert.strictEqual(open.json.securitySchemes.openIdConnect
        .openIdConnectSecurityScheme.openIdConnectUrl,
      R.base + '/.well-known/openid-configuration');
    });

  job.check('3. nothing in it is empty, with no permission and no capability',
    function () {
      assert.deepStrictEqual(empties(open.json, ''), [], open.text);
    });

  // --- 4.
  await kit.admin(R.base, '/agents/importCardSkills', { id: id });
  const scoped = await kit.call('GET', url);
  job.check('4. the skill asks for the scope that is its permission',
    function () {
      assert.deepStrictEqual(scoped.json.skills[0].securityRequirements[0]
        .schemes.oauth2.list, ['api://ledger/post-entry'], scoped.text);
    });

  // --- 5.
  const checked = await kit.admin(R.base, '/agents/verifyCard',
    { card: JSON.stringify(scoped.json) });
  const other = await kit.admin(R.base, '/agents/verifyCard',
    { card: JSON.stringify(Object.assign({}, scoped.json,
      { description: 'Another.' })) });
  job.check('5. the check knows this realm\'s card from a changed one',
    function () {
      assert.strictEqual(checked.verified, true, JSON.stringify(checked));
      assert.strictEqual(checked.conforms, true, JSON.stringify(checked));
      assert.strictEqual(other.verified, false, JSON.stringify(other));
    });

  // --- 6.
  await kit.admin(R.base, '/agents/suspend', { id: id });
  const stopped = await kit.call('GET', url);
  const left = await kit.call('GET', registry, undefined, bearer);
  job.check('6. a suspended agent\'s card is gone', function () {
    assert.strictEqual(stopped.status, HttpStatus.NOT_FOUND, stopped.text);
    assert.deepStrictEqual(left.json.agents, [], left.text);
  });
  log.info(job.checks + ' checks passed.');
  log.debug('Leaving test().');
  return R;
}

door.main(log, test);
