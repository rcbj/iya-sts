// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: database_login_rotation.js
// ===========================================================================
// THE SERVICE'S OWN DATABASE LOGIN, ROTATED AS A SERVICE ACCOUNT (#2412,
// ASVS 5.0.0 13.3.4).
//
// In process, over fakes of the store, the destination and the database,
// except section G, which dials a REAL database when one is named. Held here:
//   A. the verifiers `common/crypto.js` hands the database are the ones the
//      servers compute (an RFC 7677 salt and password worked independently;
//      MariaDB's documented `password` hash), and a password SASLprep would
//      change is refused rather than prepared differently;
//   B. the rotation's ORDER for a database login: claim, the accepted
//      password found by a login, push (the password's own secret, the
//      accepted one beside the new), then the database, then the entry; a
//      failed push changes nothing; a refusal (not the default realm,
//      nowhere to push, another location, cells, a secret shared with the
//      key or with the global tier) claims and pushes nothing; MariaDB on
//      another plugin, or no password the database accepts, pushes nothing;
//   C. the database's answer: a change that answered no but whose login
//      works is finished; one that did not happen pushes the held password
//      back (STS-SVCACCT-0072); a push back that fails too is an alarm at
//      once (STS-SVCACCT-0073);
//   D. where the password is pushed is where it is read: Vault's mount,
//      name and field from the read path, a location shared with the key
//      refused in every provider, AWS and the others only in the JSON form,
//      the `file` and `none` providers refused;
//   E. a NEW connection the database refuses for its login reads the
//      password again and is tried ONCE more — only when the string moved,
//      never for another error, never twice;
//   F. TWO NODES: both run the rotation at once, exactly one rotates (the
//      claim), the database's password changes once, and the other node's
//      next connection is refused, reads the store and connects with the
//      new password;
//   H. a bridge's thread that is asked for its connection is dialled again
//      after the password changes, and one handed a fixed connection is not;
//      and a thread's refused login starts the recovery;
//   I. THE CRASH WINDOW: a node that dies between the push and the change
//      leaves the store holding a password the database refuses; a changed
//      password is adopted only after a login with it, a refused one falls
//      back to the previous value beside it (a restart too), and the next
//      rotation repairs the store;
//   G. against PostgreSQL (`STS_TEST_POSTGRES_URL`) and MariaDB
//      (`STS_TEST_MARIADB_URL`), when named: the driver changes the role's
//      own password with the verifier, an open connection keeps working, a
//      new login with the old password is refused and with the new one
//      accepted, and a second driver still holding the old one connects
//      after its one re-read.
// ===========================================================================

const crypto = require('crypto');
const { log } = require('../common/helpers');
const errorCodes = require('../common/error_codes');
const stsCrypto = require('../common/crypto');
const { ServiceAccountRotation } =
  require('../common/service_account_rotation');
const { DatabaseLogin } = require('../common/database_login');
const knexStore = require('../persistence/knex_store');

const DEFAULT = 'default';

// An answer a turn of the event loop later, as a network round trip is.
function later(fn) {
  log.debug('Entering later().');
  log.debug('Leaving later().');
  return new Promise(function (resolve) {
    setImmediate(function () {
      resolve(fn());
    });
  });
}

// The realms module, as far as these two classes ask it.
function fakeRealms(current) {
  log.debug('Entering fakeRealms().');
  const realm = { id: current || DEFAULT };
  log.debug('Leaving fakeRealms().');
  return {
    DEFAULT_ID: DEFAULT, DEFAULT_REALM: { id: DEFAULT },
    currentId: function () {
      return realm.id;
    },
    get: function () {
      return null;
    },
    run: function (_r, fn) {
      return fn();
    }
  };
}

// A shared secret store: versions, and the value every node reads.
function fakeStore(initial) {
  log.debug('Entering fakeStore().');
  log.debug('Leaving fakeStore().');
  return { value: initial, versions: [initial], failPush: false,
           failPushBack: false, pushes: 0 };
}

// A shared database: the one password it accepts, and its changes.
function fakeDatabase(initial) {
  log.debug('Entering fakeDatabase().');
  log.debug('Leaving fakeDatabase().');
  return { password: initial, changes: 0, refuseChange: false,
           commitThenLoseAnswer: false };
}

// The rotation's deps for one node, over the shared store and database.
function nodeDeps(shared, node, events, opts) {
  log.debug('Entering nodeDeps().');
  const o = opts || {};
  // ONE ENTRY, read by every node: each read is a copy, as the
  // directory's is, and a rotation recorded is seen by the next read.
  if (!shared.facts) {
    shared.facts = Object.assign({
      username: 'sts-database-login', dn: 'uid=sts-database-login',
      destination: 'cn=sts-database-password', secretName: 'sts-database',
      rotatedAt: '', target: 'database-login', policy: 'database-login',
      rotation: { failures: 0, lastError: '', lastAttempt: 0 } },
      o.facts || {});
  }
  const facts = shared.facts;
  const persistence = {
    databaseLoginFacts: function () {
      return { database: true, engine: o.engine || 'postgres',
               provider: 'vault', canChange: true };
    },
    heldDatabasePassword: function () {
      return node.held;
    },
    databaseLoginPlugin: function () {
      return Promise.resolve(o.plugin || { ok: true, native: true,
                                           plugin: 'mysql_native_password' });
    },
    changeDatabasePassword: function (password) {
      events.push(node.name + ':alter');
      if (shared.db.crash) {
        // THE PROCESS DIES HERE: nothing reaches the database, and the
        // rotation never records itself.
        shared.db.crash = false;
        return new Promise(function () {});
      }
      if (shared.db.refuseChange) {
        return Promise.resolve({ ok: false, code: 'STS-STORE-0184',
                                 error: 'refused' });
      }
      // A round trip: the other node runs meanwhile.
      return later(function () {
        shared.db.password = password;
        shared.db.changes += 1;
        return shared.db.commitThenLoseAnswer
          ? { ok: false, code: 'STS-STORE-0184', error: 'connection lost' }
          : { ok: true };
      });
    },
    tryDatabasePassword: function (password) {
      events.push(node.name + ':try');
      return Promise.resolve({ ok: password === shared.db.password });
    },
    readDatabasePasswordAgain: function () {
      events.push(node.name + ':reread');
      node.held = shared.store.value;
      return Promise.resolve({ read: true, changed: true });
    }
  };
  const destinations = {
    get: function () {
      return o.row === undefined
        ? { id: 'cn=sts-database-password', provider: 'vault',
            location: { endpoint: 'https://openbao:8200', mount: 'secret',
                        field: 'databasePassword' } }
        : o.row;
    },
    push: function (_id, _name, value, options) {
      // A PUSH BACK carries no previous value; a rotation's push always
      // carries the accepted one.
      const back = !value.previous;
      events.push(node.name + ':' + (back ? 'pushback' : 'push') +
                  (options && options.ownSecret ? ':own' : ''));
      if ((back && shared.store.failPushBack) ||
          (!back && shared.store.failPush)) {
        return Promise.resolve({ ok: false, code: 'STS-SECDEST-0005',
                                 error: 'refused' });
      }
      return later(function () {
        shared.store.value = value.password;
        shared.store.previous = String(value.previous || '');
        shared.store.versions.push(value.password);
        shared.store.pushes += 1;
        return { ok: true, version: String(shared.store.versions.length) };
      });
    }
  };
  const realms = fakeRealms(o.realm);
  const db = new DatabaseLogin({
    log: log, errorCodes: errorCodes, now: Date.now,
    realms: function () {
      return realms;
    },
    config: function () {
      return { value: function (key) {
        return (o.config || {})[key] || '';
      } };
    },
    persistence: function () {
      return persistence;
    },
    secrets: function () {
      return {
        databasePasswordLocation: function () {
          return Object.assign({ provider: 'vault',
                                 where: 'secret/data/sts-database',
                                 borrowed: false, field: 'databasePassword',
                                 vault: 'https://openbao:8200', region: '',
                                 caPath: '', others: [] }, o.location || {});
        },
        readDatabasePassword: function () {
          return Promise.resolve(shared.store.value);
        },
        readDatabasePasswordPrevious: function () {
          return Promise.resolve(shared.store.previous || '');
        }
      };
    },
    serviceAccounts: function () {
      return null;
    },
    policy: function () {
      return null;
    },
    destinations: function () {
      return destinations;
    },
    applications: function () {
      return null;
    },
    directory: function () {
      return null;
    },
    readFile: function () {
      return '';
    },
    crypto: function () {
      return stsCrypto;
    }
  });
  const accounts = {
    of: function () {
      return Object.assign({}, facts);
    },
    recordFailure: function (_u, code) {
      events.push(node.name + ':failure:' + code);
      return 1;
    },
    recordRotated: function (_u, _h, _e, at) {
      events.push(node.name + ':recorded');
      facts.rotatedAt = at;
      return true;
    }
  };
  log.debug('Leaving nodeDeps().');
  return {
    log: log, errorCodes: errorCodes, now: Date.now,
    realms: function () {
      return realms;
    },
    serviceAccounts: function () {
      return accounts;
    },
    policy: function () {
      return {
        rotation: function () {
          return { enabled: true, intervalMs: 30 * 86400000, overlapMs: 0,
                   generatedLength: 32, alarmFailures: 3 };
        },
        profileForReference: function () {
          return {};
        }
      };
    },
    passwordPolicy: function () {
      return {
        profileFor: function () {
          return {};
        },
        generate: function () {
          return 'Rot-' + crypto.randomBytes(12).toString('hex');
        },
        generalizedTime: function () {
          return '20261201120000Z';
        }
      };
    },
    credentials: function () {
      return { setPassword: function () {
        events.push(node.name + ':setPassword');
        return { ok: true };
      } };
    },
    destinations: function () {
      return destinations;
    },
    claims: function () {
      return shared.claims;
    },
    scheduler: function () {
      return null;
    },
    accountSignals: function () {
      return null;
    },
    audit: function () {
      return { record: function () {} };
    },
    databaseLogin: function () {
      return db;
    }
  };
}

// The cluster's claims: one holder per value at a time, as cluster_claims.
function fakeClaims(events) {
  log.debug('Entering fakeClaims().');
  const held = new Set();
  log.debug('Leaving fakeClaims().');
  return {
    claim: function (c) {
      events.push('claim');
      return new Promise(function (resolve) {
        setImmediate(function () {
          if (held.has(c.value)) {
            resolve({ ok: false, reason: 'held' });
            return;
          }
          held.add(c.value);
          resolve({ ok: true, handle: c.value });
        });
      });
    },
    release: function (handle) {
      held.delete(handle);
    }
  };
}

function shared(initial) {
  log.debug('Entering shared().');
  log.debug('Leaving shared().');
  return { store: fakeStore(initial), db: fakeDatabase(initial),
           claims: null };
}

// ---------------------------------------------------------------------------
async function verifiers(t) {
  log.debug('Entering verifiers().');
  t.log.info('=== A. the verifiers ===');
  const salt = Buffer.from('W22ZaJ0SNY7soEsUEjb6gQ==', 'base64');
  t.equal(stsCrypto.scramSha256Verifier('pencil', { salt: salt }),
          'SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$' +
          'WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:' +
          'wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=',
          'A1. the SCRAM-SHA-256 verifier for RFC 7677\'s password and salt ' +
          'is the one worked independently');
  t.equal(stsCrypto.mysqlNativePasswordHash('password'),
          '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19',
          'A2. mysql_native_password\'s hash of "password" is MariaDB\'s');
  const a = stsCrypto.scramSha256Verifier('same');
  const b = stsCrypto.scramSha256Verifier('same');
  t.check(a !== b && /^SCRAM-SHA-256\$4096:/.test(a),
          'A3. each verifier has a salt of its own', a.slice(0, 30));
  let refused = '';
  try {
    stsCrypto.scramSha256Verifier('pässword');
  } catch (e) {
    refused = String(e.message);
  }
  t.check(/printable ASCII/.test(refused),
          'A4. a password SASLprep would change is refused', refused);
  log.debug('Leaving verifiers().');
}

// ---------------------------------------------------------------------------
async function ordering(t) {
  log.debug('Entering ordering().');
  t.log.info('=== B. the order ===');
  let s = shared('old');
  let events = [];
  s.claims = fakeClaims(events);
  let node = { name: 'a', held: 'old' };
  let r = new ServiceAccountRotation(nodeDeps(s, node, events));
  let out = await r.rotateOne('sts-database-login', { trigger: 'manual' });
  t.check(out.ok && out.target === 'database-login' &&
          events.join(',') ===
            'claim,a:try,a:push:own,a:alter,a:reread,a:recorded' &&
          s.db.password === s.store.value && s.db.password !== 'old' &&
          s.store.previous === 'old' && node.held === s.db.password,
          'B1. claim, the accepted password found by a login, PUSH to the ' +
          'password\'s own secret with that one beside it, then the ' +
          'database, then this process reads it again, then the entry — and ' +
          'no directory password is set', events.join(','));
  s = shared('old');
  events = [];
  s.claims = fakeClaims(events);
  s.store.failPush = true;
  node = { name: 'a', held: 'old' };
  r = new ServiceAccountRotation(nodeDeps(s, node, events));
  out = await r.rotateOne('sts-database-login', {});
  t.check(!out.ok && s.db.changes === 0 && s.db.password === 'old' &&
          events.indexOf('a:alter') < 0 &&
          events.indexOf('a:failure:STS-SECDEST-0005') >= 0,
          'B2. a failed push changes nothing at the database, and is counted',
          events.join(','));
  const refusals = [
    [{ realm: 'acme' }, 'STS-SVCACCT-0069', 'another realm'],
    [{ location: { provider: 'file' } }, 'STS-SVCACCT-0070', 'a file'],
    [{ row: { id: 'x', provider: 'vault',
              location: { endpoint: 'https://elsewhere:8200',
                          mount: 'secret', field: 'databasePassword' } } },
     'STS-SVCACCT-0071', 'another location'],
    [{ config: { 'cells.id': 'usw2' } }, 'STS-SVCACCT-0070',
     'a service of cells'],
    [{ location: { others: ['kek'] } }, 'STS-SVCACCT-0070',
     'a secret holding the key-encryption key beside the password'],
    [{ location: { where: 'secret/data/sts', kekWhere: 'secret/data/sts' } },
     'STS-SVCACCT-0070', 'the key-encryption key\'s own location'],
    [{ location: { globalProvider: 'vault',
                   globalWhere: 'secret/data/sts-database' } },
     'STS-SVCACCT-0071', 'a secret the global tier reads too']
  ];
  for (const one of refusals) {
    s = shared('old');
    events = [];
    s.claims = fakeClaims(events);
    r = new ServiceAccountRotation(nodeDeps(s, { name: 'a', held: 'old' },
                                            events, one[0]));
    out = await r.rotateOne('sts-database-login', {});
    t.check(!out.ok && out.code === one[1] && events.indexOf('claim') < 0 &&
            s.store.pushes === 0 && s.db.changes === 0,
            'B3. ' + one[2] + ' is refused (' + one[1] + ') before any ' +
            'claim or push', JSON.stringify(out) + ' ' + events.join(','));
  }
  // B4. MariaDB on another plugin: refused before anything is pushed.
  s = shared('old');
  events = [];
  s.claims = fakeClaims(events);
  r = new ServiceAccountRotation(nodeDeps(s, { name: 'a', held: 'old' },
    events, { engine: 'mariadb',
              plugin: { ok: true, native: false, plugin: 'ed25519' } }));
  out = await r.rotateOne('sts-database-login', {});
  t.check(!out.ok && out.code === 'STS-SVCACCT-0070' &&
          s.store.pushes === 0 && s.db.changes === 0 &&
          /ed25519/.test(String(out.error || '')),
          'B4. a MariaDB account on another plugin is refused before ' +
          'anything is pushed (0070)', JSON.stringify(out));
  // B5. Nothing the database accepts: refused before anything is pushed.
  s = shared('old');
  s.db.password = 'somebody-else-changed-it';
  events = [];
  s.claims = fakeClaims(events);
  r = new ServiceAccountRotation(nodeDeps(s, { name: 'a', held: 'old' },
                                          events));
  out = await r.rotateOne('sts-database-login', {});
  t.check(!out.ok && out.code === 'STS-SVCACCT-0075' &&
          s.store.pushes === 0 && s.db.changes === 0,
          'B5. no password the database accepts (store, previous, held): ' +
          'nothing is pushed (0075)', JSON.stringify(out));
  // B6. The store's value refused, the held one accepted: that is what goes
  // beside the new one, not the store's.
  s = shared('old');
  s.store.value = 'stale-in-store';
  events = [];
  s.claims = fakeClaims(events);
  node = { name: 'a', held: 'old' };
  r = new ServiceAccountRotation(nodeDeps(s, node, events));
  out = await r.rotateOne('sts-database-login', {});
  t.check(out.ok && s.store.previous === 'old' &&
          s.db.password === s.store.value,
          'B6. the password pushed beside the new one is the one the ' +
          'database ACCEPTS (here the held one), not the store\'s stale one',
          JSON.stringify({ previous: s.store.previous }));
  log.debug('Leaving ordering().');
}

// ---------------------------------------------------------------------------
async function failures(t) {
  log.debug('Entering failures().');
  t.log.info('=== C. when the database does not answer yes ===');
  let s = shared('old');
  let events = [];
  s.claims = fakeClaims(events);
  s.db.commitThenLoseAnswer = true;
  let r = new ServiceAccountRotation(nodeDeps(s, { name: 'a', held: 'old' },
                                              events));
  let out = await r.rotateOne('sts-database-login', {});
  t.check(out.ok && events.filter(function (e) {
    return e === 'a:try';
  }).length === 2 && events.indexOf('a:pushback') < 0 &&
          s.db.password === s.store.value,
          'C1. a change whose answer was lost, but whose login works, is ' +
          'finished and nothing is pushed back', events.join(','));
  s = shared('old');
  events = [];
  s.claims = fakeClaims(events);
  s.db.refuseChange = true;
  r = new ServiceAccountRotation(nodeDeps(s, { name: 'a', held: 'old' },
                                          events));
  out = await r.rotateOne('sts-database-login', {});
  t.check(!out.ok && out.code === 'STS-SVCACCT-0072' &&
          events.indexOf('a:pushback:own') >= 0 &&
          s.store.value === 'old' && s.db.password === 'old' &&
          events.indexOf('a:recorded') < 0,
          'C2. a change that did not happen pushes the held password back, ' +
          'so the store holds what the database accepts (STS-SVCACCT-0072)',
          events.join(','));
  s = shared('old');
  events = [];
  s.claims = fakeClaims(events);
  s.db.refuseChange = true;
  s.store.failPushBack = true;
  r = new ServiceAccountRotation(nodeDeps(s, { name: 'a', held: 'old' },
                                          events));
  out = await r.rotateOne('sts-database-login', {});
  t.check(!out.ok && out.code === 'STS-SVCACCT-0073' && out.alarm === true &&
          s.store.value !== s.db.password,
          'C3. a push back that fails too is an alarm at once ' +
          '(STS-SVCACCT-0073): the store holds what the database refuses',
          JSON.stringify(out));
  // C4. The process holds a stale password; the one pushed back is the one
  // the database ACCEPTS, found by a login before the push.
  s = shared('old');
  events = [];
  s.claims = fakeClaims(events);
  s.db.refuseChange = true;
  r = new ServiceAccountRotation(nodeDeps(s, { name: 'a', held: 'stale' },
                                          events));
  out = await r.rotateOne('sts-database-login', {});
  t.check(!out.ok && out.code === 'STS-SVCACCT-0072' &&
          s.store.value === 'old' && s.db.password === 'old',
          'C4. a refused change pushes back the password the database ' +
          'accepts, not a stale one this process holds',
          JSON.stringify({ store: s.store.value }));
  log.debug('Leaving failures().');
}

// ---------------------------------------------------------------------------
async function locations(t) {
  log.debug('Entering locations().');
  t.log.info('=== D. where it is pushed is where it is read ===');
  const make = function (location) {
    log.debug('Entering make().');
    log.debug('Leaving make().');
    return new DatabaseLogin(Object.assign(
      nodeDeps(shared('x'), { name: 'a', held: 'x' }, [], {}), {
        secrets: function () {
          return { databasePasswordLocation: function () {
            return Object.assign({ provider: 'vault',
              where: 'secret/data/sts-database',
              borrowed: false, field: 'databasePassword',
              vault: 'https://openbao:8200/', region: 'us-west-2',
              caPath: '' }, location);
          } };
        },
        config: function () {
          return { value: function () {
            return '';
          } };
        },
        readFile: function () {
          return '';
        }
      }));
  };
  const vault = make({}).intended();
  t.check(!vault.problem && vault.secretName === 'sts-database' &&
          vault.location.mount === 'secret' &&
          vault.location.endpoint === 'https://openbao:8200' &&
          vault.location.field === 'databasePassword',
          'D1. Vault: the path\'s mount and name, and the field',
          JSON.stringify(vault));
  const shared1 = make({ borrowed: true }).intended();
  const shared2 = make({ others: ['kek'] }).intended();
  const shared3 = make({ previousKekWhere: 'secret/data/sts-database' })
    .intended();
  t.check(/shares its secret/.test(shared1.problem) &&
          /shares its secret/.test(shared2.problem) &&
          /shares its secret/.test(shared3.problem) &&
          shared1.reasonKey === 'consoleSecrets.login.why.sharedWithKek',
          'D2. a secret shared with the key — borrowed, holding another ' +
          'member, or the previous key\'s — is refused, naming the fix',
          JSON.stringify([shared1, shared2, shared3]));
  const own = make({ provider: 'aws', where: 'prod/db', field: 'password' })
    .intended();
  t.check(!own.problem && own.secretName === 'prod/db' &&
          own.location.region === 'us-west-2' &&
          own.location.payload === 'json',
          'D3. an AWS secret of its own, in the region it is read from, ' +
          'written as the rotation\'s JSON document', JSON.stringify(own));
  const bare = make({ provider: 'aws', where: 'prod/db', field: '' })
    .intended();
  t.check(/JSON document/.test(bare.problem) &&
          bare.reasonKey === 'consoleSecrets.login.why.notJson',
          'D3b. an AWS secret read as a bare value is refused: the previous ' +
          'password could not ride beside it', bare.problem);
  const gcp = make({ provider: 'gcp', field: 'password',
                     where: 'projects/p1/secrets/db/versions/latest' })
    .intended();
  t.check(gcp.secretName === 'db' && gcp.location.project === 'p1',
          'D4. a Secret Manager resource name', JSON.stringify(gcp));
  t.check(!!make({ provider: 'file' }).intended().problem &&
          !!make({ provider: 'none' }).intended().problem &&
          /no \/data\//.test(make({ where: 'secret/sts' }).intended().problem),
          'D5. `file`, `none` and a Vault path with no /data/ have nowhere ' +
          'to push to');
  log.debug('Leaving locations().');
}

// ---------------------------------------------------------------------------
// E. A real StorePool, its dial replaced: refused, recovered, tried once.
// ---------------------------------------------------------------------------
function poolOver(dial) {
  log.debug('Entering poolOver().');
  const pool = knexStore.openPool({ connectionString:
    'postgres://sts_app:old@db.invalid:5432/sts' }, { max: 1 });
  pool.knex.client.acquireConnection = function () {
    return dial(pool);
  };
  log.debug('Leaving poolOver().');
  return pool;
}

function refusal(code) {
  log.debug('Entering refusal().');
  const e = new Error('password authentication failed');
  e.code = code;
  log.debug('Leaving refusal().');
  return e;
}

async function retryOnce(t) {
  log.debug('Entering retryOnce().');
  t.log.info('=== E. a refused login reads again and is tried once ===');
  const dials = [];
  const accepted = 'postgres://sts_app:new@db.invalid:5432/sts';
  const database = function (pool) {
    log.debug('Entering database().');
    log.debug('Leaving database().');
    const url = pool.settings.connectionString;
    dials.push(url);
    return url === accepted ? Promise.resolve({ conn: url })
      : Promise.reject(refusal('28P01'));
  };
  let pool = poolOver(database);
  let recovered = 0;
  pool.setLoginRecovery(function () {
    recovered += 1;
    pool.setConnectionString(accepted);
    return Promise.resolve();
  });
  const got = await pool.acquire().catch(function (e) {
    return { error: e };
  });
  t.check(got && got.conn === accepted && recovered === 1 &&
          dials.length === 2,
          'E1. refused (28P01), read again, the string moved, and the one ' +
          'retry connects with the new password', JSON.stringify(dials));
  await pool.end();
  pool = poolOver(database);
  recovered = 0;
  dials.length = 0;
  pool.setLoginRecovery(function () {
    recovered += 1;
    return Promise.resolve();
  });
  const unchanged = await pool.acquire().catch(function (e) {
    return { error: e };
  });
  t.check(unchanged.error && unchanged.error.code === '28P01' &&
          recovered === 1 && dials.length === 1,
          'E2. a read that changed nothing is the refusal it was: no retry',
          JSON.stringify(dials));
  await pool.end();
  pool = poolOver(function (p) {
    dials.push(p.settings.connectionString);
    return Promise.reject(Object.assign(new Error('down'),
                                        { code: 'ECONNREFUSED' }));
  });
  recovered = 0;
  dials.length = 0;
  pool.setLoginRecovery(function () {
    recovered += 1;
    pool.setConnectionString(accepted);
    return Promise.resolve();
  });
  const down = await pool.acquire().catch(function (e) {
    return { error: e };
  });
  t.check(down.error && recovered === 0 && dials.length === 1,
          'E3. an error that is not a refused login is not read again');
  await pool.end();
  let flips = 0;
  pool = poolOver(function (p) {
    dials.push(p.settings.connectionString);
    return Promise.reject(refusal('ER_ACCESS_DENIED_ERROR'));
  });
  dials.length = 0;
  pool.setLoginRecovery(function () {
    flips += 1;
    pool.setConnectionString('postgres://sts_app:v' + flips +
                             '@db.invalid:5432/sts');
    return Promise.resolve();
  });
  const twice = await pool.acquire().catch(function (e) {
    return { error: e };
  });
  t.check(twice.error && flips === 1 && dials.length === 2,
          'E4. MariaDB\'s refusal is read again too, and a dial is retried ' +
          'once, never twice', JSON.stringify(dials));
  await pool.end();
  log.debug('Leaving retryOnce().');
}

// ---------------------------------------------------------------------------
// F. Two nodes, one store, one database, one claim table.
// ---------------------------------------------------------------------------
async function twoNodes(t) {
  log.debug('Entering twoNodes().');
  t.log.info('=== F. two nodes ===');
  const s = shared('old');
  const events = [];
  s.claims = fakeClaims(events);
  const a = { name: 'a', held: 'old' };
  const b = { name: 'b', held: 'old' };
  const ra = new ServiceAccountRotation(nodeDeps(s, a, events));
  const rb = new ServiceAccountRotation(nodeDeps(s, b, events));
  const both = await Promise.all([
    ra.rotateOne('sts-database-login', { trigger: 'schedule' }),
    rb.rotateOne('sts-database-login', { trigger: 'schedule' })]);
  const rotated = both.filter(function (one) {
    return one.ok;
  });
  const other = both.filter(function (one) {
    return !one.ok;
  })[0] || {};
  t.check(rotated.length === 1 &&
          (other.code === 'STS-SVCACCT-0043' ||
           other.code === 'STS-SVCACCT-0076') &&
          s.db.changes === 1 && s.store.pushes === 1,
          'F1. both nodes run it at once and exactly one rotates: one push, ' +
          'one change at the database', JSON.stringify(both));
  // The node that did not rotate holds the old password; its pool dials
  // with it, is refused, reads the store and connects with the new one.
  const idle = a.held === 'old' ? a : b;
  const url = function (password) {
    log.debug('Entering url().');
    log.debug('Leaving url().');
    return 'postgres://sts_app:' + password + '@db.invalid:5432/sts';
  };
  const pool = knexStore.openPool({ connectionString: url(idle.held) },
                                  { max: 1 });
  pool.knex.client.acquireConnection = function () {
    const held = new URL(pool.settings.connectionString).password;
    return held === s.db.password ? Promise.resolve({ as: held })
      : Promise.reject(refusal('28P01'));
  };
  pool.setLoginRecovery(function () {
    idle.held = s.store.value;
    pool.setConnectionString(url(idle.held));
    return Promise.resolve();
  });
  const conn = await pool.acquire().catch(function (e) {
    return { error: e };
  });
  t.check(conn && conn.as === s.db.password && idle.held === s.db.password,
          'F2. the other node\'s next connection is refused, reads the new ' +
          'password from the store and connects with it',
          JSON.stringify(conn));
  await pool.end();
  log.debug('Leaving twoNodes().');
}

// ---------------------------------------------------------------------------
// H. A bridge's thread is dialled again with the new password.
// ---------------------------------------------------------------------------
async function bridges(t) {
  log.debug('Entering bridges().');
  t.log.info('=== H. the bridges\' threads ===');
  const path = require('path');
  const SyncQuery = require('../common/sync_query');
  const kit = path.join(__dirname, 'sync_query_kit.js');
  let asked = 0;
  const following = new SyncQuery({ backend: kit,
    timeoutMs: function () {
      return 2000;
    },
    connectionOf: function () {
      asked += 1;
      return { connectionString: 'postgres://a:p' + asked + '@db/x' };
    } });
  const fixed = new SyncQuery({ backend: kit,
    timeoutMs: function () {
      return 2000;
    } });
  try {
    following.query('echo', [1]);
    fixed.query('echo', [1]);
    following.query('echo', [2]);
    const before = [following.stats().started, fixed.stats().started];
    SyncQuery.connectionsChanged();
    following.query('echo', [3]);
    fixed.query('echo', [3]);
    t.check(before[0] === 1 && before[1] === 1 &&
            following.stats().started === 2 && asked === 2 &&
            fixed.stats().started === 1,
            'H1. after the password changes, a bridge that is asked for its ' +
            'connection starts a new thread with it at its next question; ' +
            'one handed a fixed connection keeps its thread',
            JSON.stringify({ before: before, after: following.stats().started,
                             asked: asked }));
  } finally {
    await following.stop();
    await fixed.stop();
  }
  log.debug('Leaving bridges().');
}

// ---------------------------------------------------------------------------
// H2. A bridge thread's refused login starts the recovery.
// ---------------------------------------------------------------------------
async function bridgeRefusal(t) {
  log.debug('Entering bridgeRefusal().');
  const path = require('path');
  const SyncQuery = require('../common/sync_query');
  const kit = path.join(__dirname, 'sync_query_kit.js');
  const asked = [];
  SyncQuery.onLoginRefused(function (why) {
    asked.push(why);
    return Promise.resolve();
  });
  const bridge = new SyncQuery({ backend: kit,
    timeoutMs: function () {
      return 2000;
    } });
  try {
    let refused = '';
    try {
      bridge.query('refuseLogin', ['28P01']);
    } catch (e) {
      refused = String(e.message);
    }
    let other = '';
    try {
      bridge.query('refuseLogin', ['42P01']);
    } catch (e) {
      other = String(e.message);
    }
    t.check(!!refused && !!other && asked.length === 1,
            'H2. a bridge thread refused its login (28P01) starts the ' +
            'password recovery; another refusal does not',
            JSON.stringify(asked));
  } finally {
    SyncQuery.onLoginRefused(null);
    await bridge.stop();
  }
  log.debug('Leaving bridgeRefusal().');
}

// ---------------------------------------------------------------------------
// I. The crash window.
// ---------------------------------------------------------------------------
async function crashWindow(t) {
  log.debug('Entering crashWindow().');
  t.log.info('=== I. the crash window ===');
  const persistence = require('../persistence/persistence');
  const url = function (password) {
    log.debug('Entering url().');
    log.debug('Leaving url().');
    return 'postgres://sts_app:' + password + '@db.invalid:5432/sts';
  };
  // The rotation dies between its push and the change.
  const s = shared('old');
  const events = [];
  s.claims = fakeClaims(events);
  s.db.crash = true;
  const a = { name: 'a', held: 'old' };
  const r = new ServiceAccountRotation(nodeDeps(s, a, events));
  const dying = r.rotateOne('sts-database-login', { trigger: 'schedule' });
  for (let i = 0; i < 20 && events.indexOf('a:alter') < 0; i++) {
    await new Promise(function (resolve) {
      setImmediate(resolve);
    });
  }
  t.check(events.indexOf('a:alter') >= 0 && s.store.value !== 'old' &&
          s.store.previous === 'old' && s.db.password === 'old' &&
          !s.facts.rotatedAt,
          'I1. a node dying between the push and the change leaves the ' +
          'store holding a password the database refuses, with the one it ' +
          'accepts beside it, and no rotation recorded',
          JSON.stringify({ store: s.store.value === 'old',
                           previous: s.store.previous }));
  void dying;
  const tryLogin = function (candidate) {
    return Promise.resolve({ ok: new URL(candidate).password ===
                                 encodeURIComponent(s.db.password) });
  };
  const choose = function (held, refused) {
    return persistence.pickDatabaseUrl({
      url: url(s.store.value), held: url(held), refused: refused,
      tryLogin: tryLogin,
      readPrevious: function () {
        return Promise.resolve(s.store.previous);
      },
      withPassword: url });
  };
  // Another node, still dialling the old password, reads the store.
  const running = await choose('old', false);
  t.check(running.url === url('old') && running.kept === true,
          'I2. a running node does not adopt a changed password the ' +
          'database refuses: it keeps the one it holds',
          JSON.stringify(running));
  // A node restarted: it read the store's (refused) password at start.
  const restarted = await choose(s.store.value, true);
  t.check(restarted.url === url('old') && restarted.previous === true,
          'I3. a restarted node, refused with the store\'s password, ' +
          'falls back to the previous one beside it',
          JSON.stringify(restarted));
  const unchecked = await persistence.pickDatabaseUrl({
    url: url(s.store.value), held: url('old'), refused: false,
    tryLogin: null, readPrevious: function () {
      return Promise.resolve('');
    }, withPassword: url });
  t.check(unchecked.url === url(s.store.value),
          'I4. a driver that cannot make a login of its own adopts as before',
          JSON.stringify(unchecked));
  // The next run rotates it again (rotatedAt never moved) and repairs it.
  const events2 = [];
  s.claims = fakeClaims(events2);
  const b = { name: 'b', held: 'old' };
  const r2 = new ServiceAccountRotation(nodeDeps(s, b, events2));
  const repaired = await r2.rotateOne('sts-database-login',
                                      { trigger: 'schedule' });
  t.check(repaired.ok && s.db.password === s.store.value &&
          s.store.previous === 'old' && !!s.facts.rotatedAt,
          'I5. the next run finds the accepted (previous) password, rotates ' +
          'again, and the store and the database agree',
          JSON.stringify(repaired) + ' ' + events2.join(','));
  log.debug('Leaving crashWindow().');
}

// ---------------------------------------------------------------------------
// G. A real database, when one is named.
// ---------------------------------------------------------------------------
async function realDatabase(t, url, engine) {
  log.debug('Entering realDatabase(). ' + engine);
  t.log.info('=== G. against a real ' + engine + ' ===');
  const pg = require('../persistence/persistence_postgres');
  const withPassword = function (password) {
    log.debug('Entering withPassword().');
    log.debug('Leaving withPassword().');
    const u = new URL(url);
    u.password = encodeURIComponent(password);
    return u.toString();
  };
  const old = decodeURIComponent(new URL(url).password);
  const next = 'Rot-' + crypto.randomBytes(12).toString('hex') + '.Aa1';
  const a = pg.create({ url: url, engine: engine, log: log, poolMax: 2 });
  const b = pg.create({ url: url, engine: engine, log: log, poolMax: 2 });
  const dialled = pg.dialOptions(url, false, '', engine, null);
  const open = knexStore.openConnection({ engine: engine,
    connectionString: dialled.connectionString, ssl: dialled.ssl });
  try {
    await open.connect();
    await open.query('SELECT 1', []);
    const changed = await a.changeOwnPassword(engine === 'mariadb'
      ? { mariadb: stsCrypto.mysqlNativePasswordHash(next) }
      : { postgres: stsCrypto.scramSha256Verifier(next) });
    t.check(changed.ok, 'G1. ' + engine + ': the role changed its own ' +
            'password to the verifier', JSON.stringify(changed));
    const still = await open.query('SELECT 1 AS one', []);
    t.check(still && still.rows && still.rows.length === 1,
            'G2. ' + engine + ': a connection opened before the change keeps ' +
            'working');
    const oldLogin = await a.tryLogin(withPassword(old));
    const newLogin = await a.tryLogin(withPassword(next));
    t.check(!oldLogin.ok && newLogin.ok,
            'G3. ' + engine + ': a NEW login with the old password is ' +
            'refused and with the new one accepted',
            JSON.stringify([oldLogin, newLogin]));
    let reread = 0;
    b.onLoginRefused(function () {
      reread += 1;
      b.useConnectionString(withPassword(next));
      return Promise.resolve();
    });
    const clock = await b.clusterClock();
    t.check(reread === 1 && !!clock,
            'G4. ' + engine + ': a driver still holding the old password is ' +
            'refused, reads it again and connects on its one retry',
            String(reread));
    const plugin = await a.ownLoginPlugin();
    t.check(plugin.ok && plugin.native,
            'G5. ' + engine + ': the role\'s own login plugin is asked with ' +
            'no grant, and the hash the change set keeps it ' +
            'mysql_native_password', JSON.stringify(plugin));
    // G6. THE CRASH WINDOW AGAINST THE SERVER: the store holds a password
    // the role never got, the previous one beside it is what it has.
    const chosen = await require('../persistence/persistence')
      .pickDatabaseUrl({ url: withPassword('never-' + next),
        held: withPassword('never-' + next), refused: true,
        tryLogin: function (candidate) {
          return a.tryLogin(candidate);
        },
        readPrevious: function () {
          return Promise.resolve(next);
        },
        withPassword: withPassword });
    t.check(chosen.previous === true && chosen.url === withPassword(next),
            'G6. ' + engine + ': refused with a password the role never got, ' +
            'the previous one the server accepts is chosen',
            JSON.stringify({ previous: chosen.previous }));
  } finally {
    // The role's password put back, so the database is as it was.
    await a.changeOwnPassword(engine === 'mariadb'
      ? { mariadb: stsCrypto.mysqlNativePasswordHash(old) }
      : { postgres: stsCrypto.scramSha256Verifier(old) })
      .catch(function (e) {
        log.debug('Caught in realDatabase(): ' + ((e && e.message) || e));
      });
    await open.end();
    await a.close().catch(function () {});
    await b.close().catch(function () {});
  }
  log.debug('Leaving realDatabase().');
}

async function run(t) {
  log.debug('Entering run().');
  await verifiers(t);
  await ordering(t);
  await failures(t);
  await locations(t);
  await retryOnce(t);
  await twoNodes(t);
  await bridges(t);
  await bridgeRefusal(t);
  await crashWindow(t);
  const pgUrl = process.env.STS_TEST_POSTGRES_URL || '';
  if (pgUrl) {
    await realDatabase(t, pgUrl, 'postgres');
  } else {
    t.log.info('=== G. PostgreSQL skipped: STS_TEST_POSTGRES_URL names ' +
               'no database ===');
  }
  const mariaUrl = process.env.STS_TEST_MARIADB_URL || '';
  if (mariaUrl) {
    await realDatabase(t, mariaUrl, 'mariadb');
  } else {
    t.log.info('=== G. MariaDB skipped: STS_TEST_MARIADB_URL names no ' +
               'database ===');
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'database_login_rotation',
  describe: 'the service rotates its own database login as a service ' +
            'account: push first, then the database, verified, pushed back, ' +
            'one node, and a refused login read again (#2412)',
  run: run
};
