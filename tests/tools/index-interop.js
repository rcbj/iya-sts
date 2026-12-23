// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/index-interop.js
//
// ---------------------------------------------------------------------------
// NODE'S HALF OF THE LARGE STORES' PROOF (#444, #820): that Node finds, by
// family and by session, the tokens the Rust runtime wrote.
//
//   node tests/tools/index-interop.js read <dir>
//
// Node reads the token register, the refresh tokens and what was issued with
// them on demand: once `$index-complete$` is written for a store, a row is
// found by its row in `sts_minted_index` and by nothing else. `store-interop.js`
// holds the index's rows to each other for a store of the proof's own; this
// asks Node's own questions — the one a sign-out asks (`revokeWhere()` with the
// session's index key), and the one a revoked grant asks (`grantMembersOf()`)
// — of the stores themselves, written by the whole Rust runtime
// (`rust/bins/sts-runtime/src/minted_index_tests.rs`,
// `rust_writes_tokens_node_looks_up`, which says what it wrote in
// <dir>/index-interop-rust.json).
//
// The database is STS_TEST_DATABASE_URL, on either engine by the URL's scheme;
// its certificate is not verified, a throwaway container's. <dir> holds the
// key-encryption key and is never committed.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const DIR = process.argv[3];
const URL = process.env.STS_TEST_DATABASE_URL || '';
const ENGINE = /^(mariadb|mysql):/i.test(URL) ? 'mariadb' : 'postgres';

process.env.STS_MODE = 'product';
process.env.STS_KEYS_SOURCE = 'persisted';
process.env.STS_KEYS_KEK_PROVIDER = 'file';
process.env.STS_KEYS_KEK_FILE = path.join(String(DIR), 'interop-kek.txt');
process.env.STS_ALLOW_LOCAL_SECRETS = 'true';
process.env.STS_DATABASE_TLS_REJECT_UNAUTHORIZED = 'false';
process.env.STS_LOG_LEVEL = process.env.STS_LOG_LEVEL || 'fatal';

const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'index-interop',
                                  level: process.env.STS_LOG_LEVEL });

// The stores asked about, each complete as a store Node has served from is.
const HANDLES = ['admin_stats.tokens', 'oauth2_bcp.refreshTokens',
                 'oauth2_bcp.grantTokens'];

/**
 * Node's minted persistence over the store.
 *
 * @returns {Promise<any>} `{ driver, minted }`
 */
async function started() {
  log.debug('Entering started().');
  const config = require(path.join(ROOT, 'common', 'config.js'));
  const realValue = config.value.bind(config);
  config.value = function (key) {
    if (key === 'persistence.minted' || key === 'secrets.allowLocalSecrets') {
      return true;
    }
    return key === 'global.mode' ? 'product'
      : realValue.apply(null, arguments);
  };
  const driver = require(path.join(ROOT, 'persistence',
                                   'persistence_postgres.js'))
    .create({ url: URL, log: log, engine: ENGINE });
  await driver.open();
  const keystore = require(path.join(ROOT, 'common', 'keystore.js'));
  keystore.setStore(driver);
  await keystore.start();
  const minted = require(path.join(ROOT, 'persistence',
                                   'persistence_minted.js'));
  minted.setDriver(driver, ENGINE);
  log.debug('Leaving started().');
  return { driver: driver, minted: minted };
}

/**
 * Asks Node's own questions of what Rust wrote.
 *
 * @returns {Promise<void>}
 */
async function read() {
  log.debug('Entering read().');
  const v = JSON.parse(fs.readFileSync(
    path.join(DIR, 'index-interop-rust.json'), 'utf8'));
  const stats = require(path.join(ROOT, 'common', 'admin_stats.js'));
  const bcp = require(path.join(ROOT, 'oauth-oidc', 'oauth2_bcp.js'));
  const realms = require(path.join(ROOT, 'common', 'realms.js'));
  // Whether a store is read on demand is the reader's to say.
  let reader = null;
  const install = realms.setOnDemandReader.bind(realms);
  realms.setOnDemandReader = function (one) {
    reader = one;
    return install(one);
  };
  const s = await started();
  for (const handle of HANDLES) {
    await s.driver.markMintedIndexed(handle);
  }
  await s.minted.restore();
  const failures = [];
  // What is proved is the lookup: a store held whole is walked instead, as
  // each is on MariaDB, where Node reads nothing on demand (the driver has
  // no `bridgeConnection()` there).
  const demanded = ENGINE === 'postgres';
  HANDLES.forEach(function (handle) {
    if (demanded !== !!(reader && reader.active(handle))) {
      failures.push(handle + ' is ' + (demanded ? 'not ' : '') +
                    'read on demand, which is not what was to be proved');
    }
  });
  const sorted = function (list) {
    return JSON.stringify(Array.from(new Set(list)).sort());
  };
  v.realms.forEach(function (one) {
    realms.run(realms.get(one.realm), function () {
      const of = 'realm "' + one.realm + '": ';
      const family = bcp.grantMembersOf(one.family, '');
      if (sorted(family) !== sorted(one.members)) {
        failures.push(of + 'the family is ' + sorted(family) + ', Rust wrote ' +
                      sorted(one.members));
      }
      const seen = [];
      const revoked = stats.revokeWhere(function (record) {
        if (record.sessionId === one.session) {
          seen.push(record.jti);
        }
        return record.sessionId === one.session;
      }, 'the interop proof', { initiatingEntity: 'system' },
      ['sid:' + one.session]);
      if (revoked !== one.tokens.length ||
          sorted(seen) !== sorted(one.tokens)) {
        failures.push(of + 'the sign-out revoked ' + revoked + ', ' +
                      sorted(seen) + ', of ' + sorted(one.tokens));
      }
    });
  });
  await s.driver.close();
  if (failures.length) {
    console.error('index-interop: ' + failures.length + ' difference(s):\n' +
                  failures.join('\n'));
    process.exitCode = 1;
  } else {
    console.log('index-interop: Node found every token by its family and by ' +
                'its session, in ' + v.realms.length + ' realm(s), ' +
                (demanded ? 'read on demand.' : 'held whole.'));
  }
  log.debug('Leaving read().');
}

if (require.main === module) {
  if (!URL || !DIR || process.argv[2] !== 'read') {
    console.error('usage: STS_TEST_DATABASE_URL=… node ' +
                  'tests/tools/index-interop.js read <dir>');
    process.exit(2);
  }
  read().then(function () {
    process.exit(process.exitCode || 0);
  }, function (e) {
    console.error(e);
    process.exit(1);
  });
}
