// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: revocation_covers_every_token.js
//
// ===========================================================================
// A REVOCATION COVERS EVERY TOKEN IT NAMES (#3413).
//
// The token register over the real reader of `persistence_minted.js` and a
// store that answers in key order from a cursor. A revoked token stays filed,
// as it does until it expires.
//
//   A  an act that can wait (`revokeUnderAsync()`) revokes every token there
//      is, whatever is revoked already, and one that it cannot read makes it
//      reject with all the others revoked
//   B  a change of an authorization: the write and the job revoke every
//      token between them, each run of the job going on where the last one
//      stopped, whatever is revoked already
//   C  a row that will not open in the middle of that: the others are
//      revoked, and it is once it opens
//   D  two nodes at once: two runs of the job, and beside them an act over
//      the same tokens; each token is revoked once, and the change is
//      recorded once
//   E  whether somebody holds a live token (`holdsLiveIssuance()`) is asked
//      of every one, and "could not be read" is not "none"; and
//      `revokeFiledUnder()` revokes them all in the call where it is asked to
//
// D is two instances in one process over one store and one set of claims,
// neither holding a row between two runs. Two processes need a database.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const nodeCrypto = require('crypto');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'revocation_covers_every_token',
  level: process.env.LOG_LEVEL || 'info' });

const TOKENS = 'admin_stats.tokens';
const OUT = 'REVOCATION_COVERS_EVERY_TOKEN_OUT';
const ASSERTIONS = 17;
const AT_ONCE = 20;
const PAGE = 10;
const ROWS_PER_RUN = 25;
const ROLE = 'rbp-role';
const RUNS_AT_MOST = 40;

// The store: every row the module writes, and its two index questions.
function storeOf() {
  log.debug("Entering storeOf().");
  const rows = new Map();
  const asked = [];
  const idOf = function (row) {
    return [row.handle, row.realm, row.key].join('|');
  };
  const under = function (args, wanted, limit, after) {
    const most = Math.min(Number(limit) || AT_ONCE, AT_ONCE);
    return Array.from(rows.values()).filter(function (row) {
      return row.handle === args[0] && row.realm === args[1] &&
        wanted.every(function (one) {
          return (row.lookups || []).indexOf(one) >= 0;
        }) && row.key > String(after || '');
    }).sort(function (a, b) {
      return a.key < b.key ? -1 : 1;
    }).slice(0, most);
  };
  const query = function (name, args) {
    asked.push({ name: name, after: String((name === 'minted.byIndex'
      ? args[4] : args[5]) || '') });
    if (name === 'minted.read') {
      return rows.get(args.slice(0, 3).join('|')) || null;
    }
    return name === 'minted.byIndex'
      ? under(args, [args[2]], args[3], args[4])
      : under(args, [args[2], args[3]], args[4], args[5]);
  };
  log.debug("Leaving storeOf().");
  return { rows: rows, asked: asked, query: query, driver: {
    origin: function () {
      return 'rbp-node';
    },
    loadMinted: async function () {
      return [];
    },
    saveMinted: async function (written, gone) {
      (written || []).forEach(function (row) {
        // One written without them keeps where it is filed.
        rows.set(idOf(row), Object.assign({}, row, { lookups: row.lookups ||
          (rows.get(idOf(row)) || {}).lookups }));
      });
      (gone || []).forEach(function (row) {
        rows.delete(idOf(row));
      });
    },
    readMinted: async function (handle, realm, key) {
      return rows.get([handle, realm, key].join('|')) || null;
    },
    readMintedMany: async function (wanted) {
      return wanted.map(function (row) {
        return rows.get(idOf(row));
      }).filter(Boolean);
    },
    mintedQuery: async function (name, args) {
      // As a database answers: later, and other work goes on meanwhile.
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
      return query(name, args);
    },
    purgeMinted: async function () {
      return 0;
    },
    purgeExpiredMinted: async function () {
      return 0;
    }
  } };
}

async function arm(dir) {
  log.debug("Entering arm().");
  const keystore = require('../common/keystore');
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  Object.assign(process.env, { STS_KEYS_SOURCE: 'persisted',
    STS_KEYS_KEK_PROVIDER: 'file', STS_KEYS_KEK_FILE: kekFile,
    STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true' });
  keystore.reset();
  const nothing = async function () {
    return [];
  };
  keystore.setStore({ loadKeys: nothing, saveKeys: nothing,
                      deleteKeys: nothing });
  await keystore.start();
  log.debug("Leaving arm().");
  return keystore;
}

async function sections(check, dir) {
  log.debug("Entering sections().");
  // Before anything reads them.
  const limits = require('../persistence/properties');
  limits.PAGE_LIMIT = PAGE;
  limits.BY_INDEX_LIMIT = AT_ONCE;
  const keystore = await arm(dir);
  const config = require('../common/config');
  const realms = require('../common/realms');
  const stats = require('../common/admin_stats');
  const audit = require('../common/audit');
  const minted = require('../persistence/persistence_minted');
  const mod = require('../oauth-oidc/authorization_revocation');
  config.setOverride('global.mode', 'product');
  config.setOverride('persistence.minted', true);
  config.setOverride('oauth2.revokeOnAuthorizationChange', 'on');
  const store = storeOf();
  minted.reset();
  // The module's own journal door, for the rows written here directly.
  let noted = null;
  const install = realms.setPersistObserver;
  realms.setPersistObserver = function (observer) {
    noted = observer;
    install(observer);
  };
  minted.setDriver(store.driver, 'postgres');
  realms.setPersistObserver = install;
  minted.setDemandBridge({ query: store.query });
  realms.setOnDemandReader({
    active: function (handle) {
      return handle === TOKENS;
    },
    read: minted.onDemandRead,
    readMany: minted.onDemandReadMany,
    byIndex: minted.onDemandByIndex,
    byIndexAsync: minted.onDemandByIndexAsync,
    indexPageAsync: minted.onDemandIndexPageAsync,
    journalled: function () {
      return false;
    }
  });
  const held = realms.handleFor(TOKENS).partition(realms.DEFAULT_ID);
  // Written to the store, and held here no longer.
  const settle = async function () {
    await minted.flush();
    held.clear();
    store.asked.length = 0;
  };
  let made = 0;
  const give = async function (name, count) {
    const out = [];
    for (let i = 0; i < count; i++) {
      const jti = 'rbp-' + (++made);
      held.set(jti, { jti: jti, kind: 'access_token', revocable: true,
        revoked: false, username: name, sub: 'rbp-sub-' + name,
        client_id: 'rbp-client', issuedAt: Date.now() - 60000,
        exp: Math.floor(Date.now() / 1000) + 3600, roles: [ROLE] });
      noted(TOKENS, realms.DEFAULT_ID, jti);
      out.push(jti);
    }
    await settle();
    return out;
  };
  const live = function (jtis) {
    return jtis.filter(function (jti) {
      return !stats.isRevoked(jti);
    }).length;
  };
  // The order the store answers them in.
  const inOrder = function (jtis) {
    const column = function (jti) {
      return minted.keyColumnOf(TOKENS, realms.DEFAULT_ID, jti);
    };
    return jtis.slice().sort(function (a, b) {
      return column(a) < column(b) ? -1 : 1;
    });
  };
  const shut = function (jti) {
    const row = store.rows.get([TOKENS, realms.DEFAULT_ID,
      minted.keyColumnOf(TOKENS, realms.DEFAULT_ID, jti)].join('|'));
    const body = row.body;
    row.body = 'not a sealed body';
    return function () {
      row.body = body;
    };
  };
  const any = function () {
    return true;
  };
  const act = async function (name) {
    try {
      return { count: await stats.revokeUnderAsync(['u:' + name], '', any,
                                                   'a test', {}) };
    } catch (e) {
      log.debug("Caught in act(): " + ((e && e.message) || e));
      return { count: Number(e.revoked), unread: e.unread === true,
               unopened: Number(e.unopened) || 0 };
    }
  };

  // --- A -------------------------------------------------------------------
  const ann = await give('rbp-ann', 57);
  const first = await act('rbp-ann');
  check(first.count === 57 && !first.unread && live(ann) === 0,
        'A1. every token is revoked',
        JSON.stringify([first, live(ann)]));
  await settle();
  const second = await act('rbp-ann');
  check(second.count === 0 && !second.unread,
        'A2. and once they are, asking again is done, not "unread"',
        JSON.stringify(second));
  const ben = await give('rbp-ben', 57);
  inOrder(ben).slice(0, 45).forEach(function (jti) {
    stats.revoke(jti, 'a test', {});
  });
  await settle();
  const third = await act('rbp-ben');
  check(third.count === 12 && live(ben) === 0,
        'A3. so is every other token where some are revoked already',
        JSON.stringify([third, live(ben)]));
  const cid = await give('rbp-cid', 57);
  shut(inOrder(cid)[30]);
  const fourth = await act('rbp-cid');
  check(fourth.unread === true && fourth.unopened === 1 &&
        fourth.count === 56 && live(cid) === 1,
        'A4. one that will not open is said, with all the others revoked',
        JSON.stringify([fourth, live(cid)]));

  // --- E -------------------------------------------------------------------
  const flo = await give('rbp-flo', 57);
  inOrder(flo).slice(0, 56).forEach(function (jti) {
    stats.revoke(jti, 'a test', {});
  });
  await settle();
  const oneLeft = await stats.holdsLiveIssuance('rbp-flo', '');
  const openFlo = shut(inOrder(flo)[56]);
  held.clear();
  const unsure = await stats.holdsLiveIssuance('rbp-flo', '');
  openFlo();
  stats.revoke(inOrder(flo)[56], 'a test', {});
  await settle();
  const none = await stats.holdsLiveIssuance('rbp-flo', '');
  check(oneLeft === true && none === false,
        'E1. one live token is found among all of a person\'s, and none is ' +
        'none', JSON.stringify([oneLeft, none]));
  const ivy = await give('rbp-ivy', 57);
  const whole = stats.revokeFiledUnder(['u:rbp-ivy'], any, 'a test', {}, true);
  check(whole === 57 && live(ivy) === 0,
        'E3. a caller that has to know all are revoked is told so in the ' +
        'call', JSON.stringify([whole, live(ivy)]));
  check(unsure === true, 'E2. one that cannot be read is not "none"', unsure);

  // --- B -------------------------------------------------------------------
  const { RETRY_MAX_MS } = require('../oauth-oidc/properties');
  let skew = 0;
  const node = function () {
    return new mod.AuthorizationRevocation(Object.assign(
      mod.AuthorizationRevocation.defaultDeps(), {
        rowsPerSlice: ROWS_PER_RUN,
        now: function () {
          return Date.now() + skew;
        } }));
  };
  const narrowed = function (on, name) {
    on.authorizationNarrowed({ change: 'role', target: name,
      carried: { roles: [ROLE] }, people: [{ username: name }],
      why: 'a test' });
  };
  const rowsOf = function (name) {
    return audit.list().filter(function (row) {
      return row.action === 'oauth2.authorization-change-revoked' &&
        row.target === name;
    }).map(function (row) {
      return (row.errorCode || 'done') + ':' + row.detail.revoked;
    });
  };
  // Runs until nothing waits: what was live after each, and where each began.
  const runs = async function (on, jtis) {
    const out = { live: [], from: [] };
    while (on.pendingIn('') && out.live.length < RUNS_AT_MOST) {
      await settle();
      skew += RETRY_MAX_MS + 1;
      await on.drain('');
      out.from.push(store.asked.filter(function (one) {
        return one.name === 'minted.byIndex';
      }).map(function (one) {
        return one.after;
      })[0]);
      out.live.push(live(jtis));
    }
    return out;
  };
  const one = node();
  const dee = await give('rbp-dee', 97);
  narrowed(one, 'rbp-dee');
  const after = live(dee);
  check(after === 97 - AT_ONCE && one.pendingIn('') === 1 &&
        rowsOf('rbp-dee')[0] === 'STS-OAUTH-1022:' + AT_ONCE,
        'B1. the write revokes what it read, and leaves the rest as not ' +
        'done', JSON.stringify([after, rowsOf('rbp-dee')]));
  const done = await runs(one, dee);
  check(live(dee) === 0 && one.pendingIn('') === 0 &&
        rowsOf('rbp-dee')[0] === 'done:' + after,
        'B2. the job revokes every one of them',
        JSON.stringify([done.live, rowsOf('rbp-dee')]));
  check(done.live.length > 2 && done.live.length < 10 &&
        done.live.every(function (n, i) {
          return n <= (i ? done.live[i - 1] : after);
        }), 'B3. over several runs, each going further',
        JSON.stringify(done.live));
  check(done.from[0] === '' && new Set(done.from.slice(0, 3)).size === 3,
        'B4. and each going on where the last one stopped',
        JSON.stringify(done.from.map(function (at) {
          return String(at).slice(0, 6);
        })));
  const eve = await give('rbp-eve', 97);
  inOrder(eve).slice(0, 80).forEach(function (jti) {
    stats.revoke(jti, 'a test', {});
  });
  await settle();
  narrowed(one, 'rbp-eve');
  const behind = await runs(one, eve);
  check(live(eve) === 0 && rowsOf('rbp-eve')[0] === 'done:17',
        'B5. and so where most of them are revoked already',
        JSON.stringify([behind.live, rowsOf('rbp-eve')]));

  // --- C -------------------------------------------------------------------
  const fay = await give('rbp-fay', 57);
  const open = shut(inOrder(fay)[30]);
  narrowed(one, 'rbp-fay');
  for (let i = 0; i < 6; i++) {
    await settle();
    skew += RETRY_MAX_MS + 1;
    await one.drain('');
  }
  const waits = [live(fay), one.pendingIn('')];
  open();
  await runs(one, fay);
  check(waits.join() === '1,1' && live(fay) === 0 &&
        one.pendingIn('') === 0,
        'C. a row that will not open keeps only itself waiting, and is ' +
        'revoked once it opens', JSON.stringify([waits, live(fay)]));

  // --- D -------------------------------------------------------------------
  const other = node();
  const gus = await give('rbp-gus', 157);
  narrowed(one, 'rbp-gus');
  const began = live(gus);
  const both = [];
  for (let i = 0; i < RUNS_AT_MOST && one.pendingIn(''); i++) {
    await settle();
    skew += RETRY_MAX_MS + 1;
    both.push(await Promise.all([one.drain(''), other.drain('')]));
  }
  const total = both.reduce(function (sum, pair) {
    return sum + pair[0].revoked + pair[1].revoked;
  }, 0);
  check(live(gus) === 0 && total === began,
        'D1. two nodes\' runs at once revoke every token, each once',
        JSON.stringify([live(gus), total, began]));
  check(rowsOf('rbp-gus').length === 2 &&
        rowsOf('rbp-gus')[0] === 'done:' + began &&
        both.every(function (pair) {
          return !(pair[0].slices && pair[1].slices);
        }), 'D2. no part is done by both, and the change is recorded once',
        JSON.stringify([rowsOf('rbp-gus'), both.length]));
  const hal = await give('rbp-hal', 157);
  narrowed(one, 'rbp-hal');
  const start = live(hal);
  await settle();
  skew += RETRY_MAX_MS + 1;
  const beside = await Promise.all([act('rbp-hal'), one.drain(''),
                                    other.drain('')]);
  check(live(hal) === 0 && beside[0].count + beside[1].revoked +
          beside[2].revoked === start && !beside[0].unread,
        'D3. an act over the same tokens beside them: all are revoked, ' +
        'each counted once', JSON.stringify([start, beside]));
  await runs(one, hal);
  check(one.pendingIn('') === 0,
        'D4. and the job then ends', String(one.pendingIn('')));
  keystore.reset();
  log.debug("Leaving sections().");
}

async function childMain() {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    await sections(check, path.dirname(process.env[OUT]));
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    check(false, 'the child threw', e && e.stack);
  }
  fs.writeFileSync(process.env[OUT], JSON.stringify(out));
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-covers-'));
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'fatal' });
  env[OUT] = path.join(dir, 'out.json');
  const child = childProcess.spawnSync(process.execPath, [__filename], {
    env: env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
    timeout: 120000 });
  let rows = [];
  try {
    rows = JSON.parse(fs.readFileSync(env[OUT], 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.log.info(String(child.stderr || child.stdout).slice(-2000));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.equal(rows.length, ASSERTIONS, 'every assertion of the child ran');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'revocation_covers_every_token',
  describe: 'a revocation covers every token it names, over several runs ' +
            'of the job and on two nodes',
  run: run
};

if (process.env[OUT]) {
  childMain();
}
