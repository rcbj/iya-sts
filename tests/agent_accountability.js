// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/agent_accountability.js
//
// ---------------------------------------------------------------------------
// THE SIGNED ACCOUNTABILITY RECORD (#3028, section 23), against
// `common/agent_accountability.ts` with the real store, the real claims, the
// real policy and a real key of the realm. The rows are this file's own.
//
//   1. Nobody has signed: `none`. The named person signs what they were shown,
//      and the record and every row are `signed`.
//   2. A change of any member of any row shows, on that row and on the whole.
//   3. An agent added or removed shows, and so does the realm's own list.
//   4. Somebody else, an old sign-in and a weak one sign nothing.
//   5. A digest that is no longer the record's signs nothing.
//   6. Of several signings at once one is stored; a claim held elsewhere
//      stops a signing.
//   8. The person the realm names is an entry and not a username (#3404): they
//      are followed through a rename, and nobody has their place after them.
//   7. The statement is no token, and one changed in the store proves nothing.
// ---------------------------------------------------------------------------

process.env.STS_LOG_LEVEL = process.env.STS_LOG_LEVEL || 'fatal';

const errorCodes = require('../common/error_codes');
const helpers = require('../common/helpers');
const claims = require('../cluster/cluster_claims');
const administration = require('../common/agent_administration');
const inventory = require('../common/agent_inventory');
const accountability = require('../common/agent_accountability');

const log = require('bunyan').createLogger({ name: 'agent_accountability',
  level: process.env.LOG_LEVEL || 'info' });

const { AgentAccountability } = accountability;
const NAMED = 'uid=vera,ou=users,dc=example,dc=com';
const FRESH = { age: 5, limit: 300, classes: ['phr'], methods: ['webauthn'],
                at: '2026-12-23T10:00:00.000Z' };
const AGENTS = 30;

function rowOf(n) {
  log.debug('Entering rowOf().');
  const id = n.toString(16).padStart(2, '0') +
    '000000-0000-4000-8000-000000000000';
  log.debug('Leaving rowOf().');
  return { id: id, name: 'filing agent ' + n, purpose: 'files records',
    state: 'active', owner: 'uid=olga,ou=users,dc=example,dc=com',
    ownerState: 'active', deputy: '', sponsor: NAMED,
    sponsorState: 'active', operators: [], autonomyLevel: 'supervised',
    validFrom: '', expiresAt: '2099-01-01T00:00:00Z',
    runsAs: ['oauth-client filer-' + n], hosts: [],
    reach: [{ id: 'd-' + n, from: NAMED, sponsor: NAMED, scopes: ['file'],
      audiences: ['https://records.example'], resources: [],
      operations: ['file=reversible'], approval: 'none', approvers: [],
      depth: 1, delegates: [], expiresAt: '2099-01-01T00:00:00Z' }],
    never: ['destroy'], pauseConditions: ['The archive is closed.'],
    pauseRules: [], lastDrill: null, lastReview: null, reviewDue: '',
    lastSession: '' };
}

// The record over this file's rows, which a test changes.
function world() {
  log.debug('Entering world().');
  const rows = new Map();
  for (let n = 0; n < AGENTS; n += 1) {
    rows.set(rowOf(n).id, rowOf(n));
  }
  const rules = { never: { operations: ['wipe'], resources: [] },
                  classes: ['file=reversible'],
                  policy: { name: 'agent-authorization', digest: 'p1' } };
  const deps = {
    inventory: { rowOf: (held) => rows.get(held.identifier),
      accountable: inventory.accountable,
      each: async function (visit) {
        for (const id of Array.from(rows.keys()).sort()) {
          await visit({ identifier: id });
        }
        return rows.size;
      } },
    register: () => ({ ids: () => Array.from(rows.keys()).sort(),
      one: (id) => rows.has(id) ? { identifier: id } : null }),
    rules: () => rules,
    person: () => 'vera',
    governance: () => ({ dnOf: () => NAMED }) };
  log.debug('Leaving world().');
  return { rows: rows, rules: rules, deps: deps,
           record: new AgentAccountability(deps) };
}

function caller(dn) {
  log.debug('Entering caller().');
  const out = Object.assign(administration.describe({ name: 'vera',
    realm: require('../common/realms').currentId(),
    kind: 'person', standing: ['person'], door: 'portal' }),
  // No directory entry is behind them, now or when they are asked about again.
  { kind: 'person', dn: dn, keys: [String(dn).toLowerCase()],
    again: undefined });
  log.debug('Leaving caller().');
  return out;
}

async function run(t) {
  log.debug('Entering run().');
  const w = world();
  const vera = caller(NAMED);
  const before = await w.record.check();
  t.check(before.state === 'none' && before.agents === AGENTS,
    '1. nobody has signed it', JSON.stringify(before));

  const none = await w.record.sign(caller('uid=eve,ou=users,dc=example,' +
    'dc=com'), before.digest, FRESH);
  t.equal(errorCodes.codeOf(none), 'STS-AGENT-0732',
    '4. somebody the realm does not name signs nothing');
  for (const [what, signIn] of [
    ['an old sign-in', Object.assign({}, FRESH, { age: 301 })],
    ['one of unknown age', Object.assign({}, FRESH, { age: null })],
    ['a password', Object.assign({}, FRESH, { classes: [] })]]) {
    const said = await w.record.sign(vera, before.digest, signIn);
    t.equal(errorCodes.codeOf(said), 'STS-AGENT-0728',
      '4. ' + what + ' signs nothing');
  }
  for (const digest of ['', 'not-the-digest']) {
    t.equal(errorCodes.codeOf(await w.record.sign(vera, digest, FRESH)),
      'STS-AGENT-0729', '5. nor does another digest: ' + (digest || 'none'));
  }
  const held = await claims.claim({ scope: 'agents.record', value: 'record',
                                    ttlMs: 60000 });
  t.equal(errorCodes.codeOf(await w.record.sign(vera, before.digest, FRESH)),
    'STS-AGENT-0731', '6. while another node signs, this one does not');
  await claims.release(held.handle);
  t.check((await w.record.check()).state === 'none',
    '4. and nothing was stored by any of them');

  // The realm names somebody else while the record is computed.
  let names = NAMED;
  const moved = new AgentAccountability(Object.assign({}, w.deps, {
    governance: () => ({ dnOf: () => names }),
    inventory: Object.assign({}, w.deps.inventory, {
      each: async function (visit) {
        const count = await w.deps.inventory.each(visit);
        names = 'uid=eve,ou=users,dc=example,dc=com';
        return count;
      } }) }));
  t.equal(errorCodes.codeOf(await moved.sign(vera, before.digest, FRESH)),
    'STS-AGENT-0732', '4. who may sign is asked again before it is stored');
  t.check((await w.record.check()).state === 'none',
    '4. and then nothing is stored');

  const other = new AgentAccountability(w.deps);
  const all = await Promise.all([w.record, other, w.record, other].map(
    (one) => one.sign(vera, before.digest, FRESH)));
  const done = all.filter((one) => one.ok === true);
  t.check(done.length >= 1 && all.every((one) => one.ok === true ||
    errorCodes.codeOf(one) === 'STS-AGENT-0731'),
  '6. of four at once each is stored whole or refused',
  all.map((one) => one.ok ? 'ok' : errorCodes.codeOf(one)).join());
  const signed = await w.record.check();
  t.check(signed.state === 'signed' && signed.digest === before.digest &&
    !signed.changed && !signed.added && !signed.removed,
  '1. the record is as signed', JSON.stringify(signed));
  const page = await w.record.view({ page: 2, check: 'true' });
  t.check(page.rows.length === 5 && page.rows.every((row) => row.signed) &&
    page.record.valid && page.record.signer === NAMED &&
    page.record.agents === AGENTS && page.paging.pages === 2,
  '1. and so is each row, with who signed', JSON.stringify(page.record));

  const id = rowOf(3).id;
  const stated = Object.keys(inventory.accountable(rowOf(3)))
    .filter((name) => name !== 'id');
  for (const name of stated) {
    const row = rowOf(3);
    row[name] = Array.isArray(row[name]) ? row[name].concat('changed')
      : name.indexOf('last') === 0 ? { at: 'changed' } : 'changed';
    w.rows.set(id, row);
    const now = await w.record.check();
    t.check(now.state === 'changed' && now.changed === 1 &&
      !w.record.holds(row, w.record.signed()) &&
      w.record.holds(rowOf(4), w.record.signed()),
    '2. a change of ' + name + ' shows as unsigned', JSON.stringify(now));
  }
  const reach = rowOf(3);
  reach.reach[0].operations.push('sign=consequential');
  w.rows.set(id, reach);
  t.check((await w.record.check()).changed === 1,
    '2. and so does one more operation of a delegation');
  w.rows.set(id, rowOf(3));
  t.equal((await w.record.check()).state, 'signed',
    '2. put back, it is signed again');

  w.rows.delete(id);
  const less = await w.record.check();
  t.check(less.state === 'changed' && less.removed === 1,
    '3. an agent that is gone shows', JSON.stringify(less));
  w.rows.set(id, rowOf(3));
  w.rows.set(rowOf(99).id, rowOf(99));
  const more = await w.record.check();
  t.check(more.state === 'changed' && more.added === 1 &&
    !w.record.holds(rowOf(99), w.record.signed()),
  '3. and so does a new one', JSON.stringify(more));
  w.rows.delete(rowOf(99).id);
  w.rules.never.operations.push('publish');
  const realm = await w.record.check();
  t.check(realm.state === 'changed' && realm.changed === 0,
    '3. and a change of what the realm says of every agent',
    JSON.stringify(realm));
  w.rules.never.operations.pop();

  const statement = w.record.signed().statement;
  const head = JSON.parse(Buffer.from(statement.split('.')[0], 'base64url'));
  t.equal(head.typ, accountability.TYPE,
    '7. the statement says what it is, and is no token');
  const said = helpers.verifyOwnJws(statement, {});
  t.check(said.digest === before.digest && said.signer === NAMED &&
    said.aud === undefined && said.sub === undefined &&
    said.signIn.methods[0] === 'webauthn',
  '7. a key of the realm proves the statement', JSON.stringify(said));
  const forged = new AgentAccountability(Object.assign({}, w.deps, {
    verify: (text) => helpers.verifyOwnJws(text.slice(0, -4) + 'AAAA', {})
  }));
  t.check((await forged.check()).state === 'unverifiable' &&
    !forged.holds(rowOf(4), forged.signed()),
  '7. a signature that does not verify leaves every row unsigned');
  await named(t);
  log.debug('Leaving run().');
}

// The real directory and setting, in a trust realm of its own.
async function named(t) {
  log.debug('Entering named().');
  const world = require('./tools/agent_authz_world');
  const config = require('../common/config');
  const writeScope = require('../persistence/write_scope');
  const KEY = 'agents.accountablePerson';
  const k = world.registers();
  await world.inRealm(k, 'accountable', async function () {
    const set = function (value) {
      log.debug('Entering set().');
      log.debug('Leaving set().');
      return writeScope.unit('POST /admin-api/config', async function () {
        world.must(config.setOverride(KEY, value), 'setting');
      });
    };
    const admin = world.person(k, 'an-admin');
    require('../admin-ui/admin_rbac').grant('an-admin', 'write',
      { via: 'test', actor: 'test', realm: k.realms.currentId() });
    const at = (dn) => String(dn).toLowerCase();
    const mine = (name) => administration.fromPortal({ username: name });
    const signs = (name) => errorCodes.codeOf(accountability.refusal(
      mine(name), 'sign', FRESH) || {}) || '';
    const first = world.person(k, 'vera');
    await set('vera');
    t.equal(at(accountability.accountable()), at(first.dn),
      '8. the person who has the username when it is set');
    t.equal(signs('vera'), '', '8. they may sign');
    const moved = await k.ldap.performOperation('modifyDN', { dn: first.dn,
      newRdn: 'uid=vera-moved', newSuperior: '', deleteOldRdn: true,
      boundDn: admin.dn, channel: 'ldaps' });
    const now = first.dn.replace(/^uid=vera/i, 'uid=vera-moved');
    t.equal(at(accountability.accountable()), at(now),
      '8. is that person under another one ' + JSON.stringify(moved));
    const second = world.person(k, 'vera');
    t.equal(at(accountability.accountable()), at(now),
      '8. also when somebody else has the first');
    t.equal(signs('vera'), 'STS-AGENT-0732', '8. who signs nothing');
    await set('vera');
    t.equal(at(accountability.accountable()), at(now),
      '8. nor after the same name is written again');
    k.ldap.deletePerson(now);
    t.equal(accountability.accountable(), '',
      '8. once the entry is gone the realm names nobody');
    t.equal(signs('vera'), 'STS-AGENT-0732', '8. and nobody signs');
    await set('');
    await set('vera');
    t.equal(at(accountability.accountable()), at(second.dn),
      '8. emptied and written again, it names who has it now');

    // Nobody asks between these two.
    const third = world.person(k, 'wanda');
    await set('wanda');
    k.ldap.deletePerson(third.dn);
    const fourth = world.person(k, 'wanda');
    t.equal(accountability.accountable(), '',
      '8. the entry is kept when the name is written, not when it is read');
    await set('nobody-yet');
    t.equal(accountability.accountable(), '', '8. a name nobody has is ' +
      'nobody');
    const late = world.person(k, 'nobody-yet');
    t.equal(at(accountability.accountable()), at(late.dn),
      '8. until somebody has it');
    await set('wanda');
    t.equal(at(accountability.accountable()), at(fourth.dn),
      '8. and another name is another entry');

    // A name that came with the configuration: no request wrote it.
    await set('');
    const fifth = world.person(k, 'given');
    const record = new AgentAccountability({ person: () => 'given' });
    t.equal(at(record.accountable()), at(fifth.dn),
      '8. a name of a configuration file is resolved when it is needed');
    k.ldap.deletePerson(fifth.dn);
    world.person(k, 'given');
    t.equal(record.accountable(), '', '8. once');
    const away = new AgentAccountability({ person: () => 'given',
      governance: () => ({ dnOf: function () {
        throw new Error('the directory cannot be read');
      } }) });
    let thrown = '';
    try {
      away.accountable();
    } catch (e) {
      log.debug('Caught in named(): ' + e.message);
      thrown = e.message;
    }
    t.check(!!thrown, '8. a directory that cannot be read is not nobody');
  });
  log.debug('Leaving named().');
}

module.exports = {
  name: 'agent_accountability',
  describe: 'the signed accountability record of a realm\'s agents (#3028)',
  run: run
};
