// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/transactions-interop.js
//
// ---------------------------------------------------------------------------
// NODE'S TRANSACTION REGISTRY BESIDE THE RUST RUNTIME'S, ON ONE DATABASE
// (#444): one act of `common/transactions.ts`, over the rows in
// `sts_transactions`, for one caller. The Rust half,
// `rust/crates/sts-transactions/tests/on_a_store.rs`, runs it as another
// node would run it (`STS_TEST_NODE_TRANSACTIONS`).
//
//   node tests/tools/transactions-interop.js create <realm> <who>
//   node tests/tools/transactions-interop.js enforce <realm> <who> <id>
//   node tests/tools/transactions-interop.js status <realm> <who> <handle>
//   node tests/tools/transactions-interop.js revoke <realm> <who> <handle>
//
// The last line printed is the answer, as JSON: a decision's body, or what
// the door was told. An `enforce` that is allowed is an operation that
// answered 200. The database is STS_TEST_DATABASE_URL, on either engine by
// the URL's scheme; its certificate is not verified (a throwaway
// container's). A tool is not service code, and logs nothing.
// ---------------------------------------------------------------------------

process.env.STS_DATABASE_TLS_REJECT_UNAUTHORIZED = 'false';
process.env.STS_LOG_LEVEL = process.env.STS_LOG_LEVEL || 'fatal';

const path = require('path');

const ROOT = process.env.STS_ROOT || path.join(__dirname, '..', '..');
const URL = process.env.STS_TEST_DATABASE_URL || '';
const PROBE = 'postTransactionsProbe';

function store() {
  const at = function (name) {
    return require(path.join(ROOT, 'persistence', name));
  };
  const engine = /^(mariadb|mysql):/i.test(URL) ? 'mariadb' : 'postgres';
  const pool = at('knex_store').openPool(
    { connectionString: URL, engine: engine,
      ssl: { rejectUnauthorized: false } }, { max: 2 });
  return { pool: pool,
           rows: at('transactions_portable').forDriver(
             { dialect: at('sql_dialect').create(engine), pool: pool }) };
}

// The registry's own dependencies, but for the store, the budget and the
// session a token was issued in.
function registry(rows) {
  const Transactions = require(path.join(ROOT, 'common', 'transactions'))
    .Transactions;
  const deps = Object.assign({}, Transactions.defaultDeps(), {
    persistence: function () {
      return { clusterStore: function () {
        return rows;
      } };
    },
    websecurity: function () {
      return { subjectActShared: function () {
        return Promise.resolve({ ok: true });
      } };
    },
    stats: function () {
      return { sessionIdOfJti: function (jti) {
        return 'sid-' + jti;
      } };
    }
  });
  return new Transactions(deps);
}

async function main() {
  const [verb, realm, who, given] = process.argv.slice(2);
  const { pool, rows } = store();
  const reg = registry(rows);
  const caller = { sub: who, realm: realm, clientId: 'sts-user-portal',
                   scopes: ['account:manage'], jti: 'jti-' + who };
  const body = { statusHandle: given };
  let out = null;
  if (verb === 'create') {
    const made = await reg.create({ document: 'account', req: {},
      caller: caller, body: { operation: PROBE, type: 'api' } });
    out = made.body || made;
  } else if (verb === 'status') {
    const seen = await reg.statusOf({ caller: caller, body: body });
    out = seen.body || seen;
  } else if (verb === 'revoke') {
    const done = await reg.revoke({ caller: caller, body: body });
    out = done.body || done;
  } else {
    const heard = {};
    const res = { statusCode: 200, headers: {}, locals: {},
                  once: function (event, act) {
                    heard[event] = act;
                  },
                  set: function (name, value) {
                    res.headers[name] = value;
                    return res;
                  } };
    out = {};
    out.allowed = await reg.enforce({
      document: 'account', operationId: PROBE, method: 'POST',
      req: { headers: { 'iya-transaction-id': given }, socket: {} },
      res: res, caller: caller,
      refuse: function (r, status, code) {
        out.status = status;
        out.code = code;
      }
    });
    if (out.allowed) {
      res.writableFinished = true;
      heard.finish();
      // The outcome is written beside the answer.
      await new Promise(function (resolve) {
        setTimeout(resolve, 300);
      });
    }
  }
  console.log(JSON.stringify(out));
  await pool.end();
}

main().then(function () {
  process.exit(0);
}).catch(function (e) {
  console.error((e && e.stack) || e);
  process.exit(1);
});
