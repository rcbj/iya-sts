// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_a2a_agent_card_console.js
//
// ===========================================================================
// AN AGENT'S A2A AGENT CARD IN THE CONSOLE (#3721), IN A BROWSER.
//
// 1. An administrator writes a card in the agent's Agent Card tab and shows
//    it to everybody. The tab then has the address it is published at, and
//    the card is there.
// 2. What is no card is refused, with what is wrong, and the card stays.
// 3. Its skills are made permissions, and the published card asks for one.
// 4. On the page of an agent platform, a card signed with the platform's key
//    is verified, and the same card changed is not.
// 5. Saved empty, the card is gone.
//
// `local: true`. The runner removes the realm when the job passed.
// ===========================================================================

const assert = require('assert');
const nodeCrypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const door = require('./agent_door_kit.js');
const people = require('./agent_e2e_people.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({
  name: 'sts_a2a_agent_card_console',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const job = kit.counter(log);

const CARD = { capabilities: { streaming: true },
  defaultInputModes: ['application/json'],
  defaultOutputModes: ['application/json'], description: 'Posts entries.',
  name: 'Ledger agent', skills: [{ description: 'Posts one.',
    id: 'post-entry', name: 'Post an entry', tags: ['ledger'] }],
  supportedInterfaces: [{ protocolBinding: 'JSONRPC', protocolVersion: '1.0',
    url: 'https://ledger.example/a2a' }], version: '1.0.0' };

// CARD signed with a key of the platform's. Its members are written in the
// order RFC 8785 puts them in, so its JSON is its canonical form.
function signed(key, kid) {
  log.debug('Entering signed().');
  const part = Buffer.from(JSON.stringify({ alg: 'ES256', kid: kid,
    typ: 'JOSE' })).toString('base64url');
  const signature = nodeCrypto.sign('sha256', Buffer.from(part + '.' +
    Buffer.from(JSON.stringify(CARD)).toString('base64url')),
  { key: key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  log.debug('Leaving signed().');
  return Object.assign({}, CARD, { signatures: [
    { protected: part, signature: signature }] });
}

async function test() {
  log.debug('Entering test().');
  const R = await door.realm(root, 'a2acc', ['openid']);
  const owner = await R.person('owner');
  const admin = { username: R.id + '-admin',
                  password: 'Person-' + kit.stamp() + '-9a!B' };
  await registry.ensurePerson(R.base, admin.username, admin.password);
  await kit.admin(R.base, '/rbac/grant', { username: admin.username,
                                           role: 'write' });
  const client = await R.client('ledger', {
    oauthPermissionBaseUri: 'api://ledger/' });
  const made = await kit.admin(R.base, '/agents/create', {
    owner: owner.username, sponsor: owner.username, purpose: 'ledger' });
  const id = made.agent.id;
  await kit.admin(R.base, '/agents/activate', { id: id });
  await kit.admin(R.base, '/agents/issueCredential', { id: id,
    kind: 'oauth-client', ref: client });
  const host = await kit.host(R.base, owner.dn, client);
  const pair = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const platform = await kit.admin(R.base, '/agent-platforms/register', {
    name: 'Cards', profile: 'wag', sponsor: owner.username, host: host.id,
    issuer: 'https://agents.example/' + R.id, scopes: ['openid'],
    audiences: ['https://ledger.example/'], jwks: JSON.stringify({ keys: [
      Object.assign({ kid: 'one', alg: 'ES256', use: 'sig' },
        pair.publicKey.export({ format: 'jwk' }))] }) });
  const url = R.base + '/a2a/agents/' + id + '/agent-card.json';
  const page = '/admin/agents?agent=' + id;
  const save = { action: 'setCard', id: id };
  const who = people.person({ base: R.base, name: 'admin',
    username: admin.username, password: admin.password });
  try {
    // --- 1.
    await who.open(page);
    await who.press('saving the card', { hidden: save, values: {
      card: JSON.stringify(CARD), visibility: 'everybody' } });
    await who.open(page);
    const tab = await who.script('return document.body.textContent;');
    const open = await kit.call('GET', url);
    job.check('1. a card written in the tab is published', function () {
      assert.ok(tab.indexOf(url) >= 0, 'the tab has no address');
      assert.strictEqual(open.status, HttpStatus.OK, open.text);
      assert.strictEqual(open.json.name, CARD.name);
    });

    // --- 2.
    await who.press('saving no card', { hidden: save, values: {
      card: '{"name":"half"}' } });
    const no = await who.told();
    const kept = await kit.call('GET', url);
    job.check('2. what is no card is refused, and the card stays',
      function () {
        assert.ok(/description/.test(no.error), JSON.stringify(no));
        assert.strictEqual(no.error.indexOf('STS-'), -1, no.error);
        assert.strictEqual(kept.json.name, CARD.name, kept.text);
      });

    // --- 3.
    await who.open(page);
    await who.press('making the skills permissions', { hidden: {
      action: 'importCardSkills', id: id } });
    const scoped = await kit.call('GET', url);
    job.check('3. the skills are permissions of the application', function () {
      assert.deepStrictEqual(scoped.json.skills[0].securityRequirements[0]
        .schemes.oauth2.list, ['api://ledger/post-entry'], scoped.text);
    });

    // --- 4.
    const checked = async function (card) {
      await who.open('/admin/agent-platforms?platform=' +
        platform.platform.id);
      await who.press('checking a card', { hidden: { action: 'verifyCard' },
        values: { card: JSON.stringify(card) } });
      return who.script('return Array.from(document.querySelectorAll(' +
        '".ok, .err, .warn")).map(function (one) { return one.className + ' +
        '": " + one.textContent; });');
    };
    const card = signed(pair.privateKey, 'one');
    const good = await checked(card);
    const bad = await checked(Object.assign({}, card, { name: 'Another' }));
    job.check('4. a card of the platform is told from a changed one, which ' +
      'is no success', function () {
      assert.ok(good.some((one) => /^ok: .* verifies with the key one/
        .test(one)), JSON.stringify(good));
      assert.ok(bad.some((one) => /^err: No signature/.test(one)),
        JSON.stringify(bad));
    });

    // --- 5.
    await who.open(page);
    await who.press('taking the card away', { hidden: save,
                                              values: { card: '' } });
    const gone = await kit.call('GET', url);
    job.check('5. saved empty, the card is gone', function () {
      assert.strictEqual(gone.status, HttpStatus.NOT_FOUND, gone.text);
    });
  } finally {
    await who.close();
  }
  log.info(job.checks + ' checks passed.');
  log.debug('Leaving test().');
  return R;
}

door.main(log, test);
