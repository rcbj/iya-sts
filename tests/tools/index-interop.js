// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/index-interop.js
//
// ---------------------------------------------------------------------------
// NODE'S HALF OF THE LARGE STORES' PROOF (#444, #820): that Node finds, by
// family and by session, the tokens the Rust runtime wrote; and that Rust
// revokes by family and by session what Node wrote.
//
//   node tests/tools/index-interop.js read <dir>     after Rust wrote
//   node tests/tools/index-interop.js write <dir>    before Rust revokes
//   node tests/tools/index-interop.js revoked <dir>  after it did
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
// <dir>/index-interop-rust.json). `write` records tokens through the register
// and the rotation's bookkeeping, `rust_revokes_what_node_wrote` revokes one
// session's and one family's, and `revoked` asks Node which are.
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
  demand();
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
  for (const handle of HANDLES) {
    await driver.markMintedIndexed(handle);
  }
  await minted.restore();
  log.debug('Leaving started().');
  return { driver: driver, minted: minted };
}

// Whether a store is read on demand is the reader's to say.
let reader = null;

/**
 * Keeps the reader that the minted persistence installs.
 *
 * @returns {void}
 */
function demand() {
  log.debug('Entering demand().');
  const realms = require(path.join(ROOT, 'common', 'realms.js'));
  const install = realms.setOnDemandReader.bind(realms);
  realms.setOnDemandReader = function (one) {
    reader = one;
    return install(one);
  };
  log.debug('Leaving demand().');
}

/**
 * Records tokens as this service does when it issues them: two of alice's
 * session and one of bob's, a chain that rotates and one of somebody else's.
 *
 * @returns {Promise<void>}
 */
async function write() {
  log.debug('Entering write().');
  const stats = require(path.join(ROOT, 'common', 'admin_stats.js'));
  const bcp = require(path.join(ROOT, 'oauth-oidc', 'oauth2_bcp.js'));
  const realms = require(path.join(ROOT, 'common', 'realms.js'));
  const s = await started();
  const now = Math.floor(Date.now() / 1000);
  const record = function (jti, typ, who) {
    log.debug('Entering record().');
    stats.recordJwt({ typ: typ, jti: jti, sub: 'urn:uuid:of-' + who,
                      username: who, client_id: 'app-one', iat: now,
                      exp: now + 3600, scope: 'openid' }, 'x.y.z',
                    { sessionId: 'sid-' + who });
    log.debug('Leaving record().');
  };
  await realms.run(realms.get('default'), async function () {
    record('n-session-a', 'Bearer', 'alice');
    record('n-session-r', 'Refresh', 'alice');
    record('n-other', 'Bearer', 'bob');
    // Its own session, so that only its family says it is revoked.
    record('n-family-r1', 'Refresh', 'carol');
    record('n-family-a1', 'Bearer', 'carol');
    record('n-family-r2', 'Refresh', 'carol');
    record('n-family-a2', 'Bearer', 'carol');
    bcp.noteRefreshIssued('n-family-r1', '', 'app-one', 'n-family',
                          { access: 'n-family-a1', expSec: now + 3600 });
    bcp.noteRefreshIssued('n-family-r2', 'n-family-r1', 'app-one', 'n-family',
                          { access: 'n-family-a2', expSec: now + 3600 });
  });
  await s.minted.flush();
  await s.driver.close();
  const family = ['n-family-r1', 'n-family-a1', 'n-family-r2', 'n-family-a2'];
  fs.writeFileSync(path.join(DIR, 'index-interop-node.json'), JSON.stringify({
    realm: 'default', session: 'sid-alice',
    tokens: ['n-session-a', 'n-session-r'], family: 'n-family',
    members: family, kept: ['n-other'] }));
  console.log('index-interop: Node wrote ' + (family.length + 3) + ' tokens.');
  log.debug('Leaving write().');
}

/**
 * That Node refuses what Rust revoked of the tokens it wrote, and no other.
 *
 * @returns {Promise<void>}
 */
async function revoked() {
  log.debug('Entering revoked().');
  const v = JSON.parse(fs.readFileSync(
    path.join(DIR, 'index-interop-node.json'), 'utf8'));
  const stats = require(path.join(ROOT, 'common', 'admin_stats.js'));
  const realms = require(path.join(ROOT, 'common', 'realms.js'));
  const s = await started();
  const wrong = realms.run(realms.get(v.realm), function () {
    return v.tokens.concat(v.members).filter(function (jti) {
      return !stats.isRevoked(jti);
    }).concat(v.kept.filter(function (jti) {
      return stats.isRevoked(jti);
    }));
  });
  await s.driver.close();
  if (wrong.length) {
    console.error('index-interop: Node says otherwise than Rust left it of ' +
                  wrong.join(', '));
    process.exitCode = 1;
  } else {
    console.log('index-interop: Node refuses every token Rust revoked.');
  }
  log.debug('Leaving revoked().');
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
  const s = await started();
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
  const act = { read: read, write: write,
                revoked: revoked }[process.argv[2]];
  if (!URL || !DIR || !act) {
    console.error('usage: STS_TEST_DATABASE_URL=… node ' +
                  'tests/tools/index-interop.js read|write|revoked <dir>');
    process.exit(2);
  }
  act().then(function () {
    process.exit(process.exitCode || 0);
  }, function (e) {
    console.error(e);
    process.exit(1);
  });
}
