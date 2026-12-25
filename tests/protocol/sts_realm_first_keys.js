// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_realm_first_keys.js
//
// ---------------------------------------------------------------------------
// A NEW REALM'S FIRST KEYS, ASKED FOR AT EVERY NODE AT ONCE (#3251).
//
// Neither the create of a realm nor the first reader of its JWKS waits for
// certificates of keys that sign nothing yet. The keys still have to be one
// set, wherever they are asked for. For a product realm and a development one,
// just created at the first node:
//
//   1. eight readers at once, half at each node, are all answered;
//   2. once the nodes agree, each publishes the same keys, and still does when
//      asked again;
//   3. for each algorithm the current and the next key are there, together.
//
// How long the first read took is reported and not held to a limit.
//
// The nodes are STS_TEST_NODE_URLS (as `sts_cluster_single_use.js` reads it).
// Unset, both are the job's own base. `tests/realm_first_key_read.js` holds
// what the event loop does and what a signature carries.
//
// OWNED HERE (local: true). Its realms are removed when it passes, and kept
// when it fails.
// ---------------------------------------------------------------------------

const assert = require("assert");
const names = require("./random_username.js");
const HttpStatus = require("../../common/http_status");

const log = require("bunyan").createLogger({ name: "sts_realm_first_keys",
  level: process.env.LOG_LEVEL || "info" });

const stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
const base = String(process.env.OID4VCI_ISSUER_URL ||
                    stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const NODES = String(process.env.STS_TEST_NODE_URLS || "").split(",")
  .map(function (one) {
    return one.trim().replace(/\/+$/, "");
  }).filter(Boolean);
const NODE_A = NODES[0] || base;
const NODE_B = NODES[1] || NODE_A;
const STAMP = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(-16);
// How long a node is given to hear of the realm, and of its keys.
const WAIT_MS = 120000;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

async function call(method, url, payload) {
  log.debug("Entering call(). " + method + " " + url);
  const r = await fetch(url, { method: method,
    headers: { "Content-Type": "application/json",
               Accept: "application/json" },
    body: payload === undefined ? undefined : JSON.stringify(payload) });
  const raw = await r.text();
  let body = null;
  try {
    body = JSON.parse(raw);
  } catch (e) {
    // Not JSON; the caller shows `raw`.
    log.debug("Caught in call(): " + ((e && e.message) || e));
  }
  log.debug("Leaving call(). " + r.status);
  return { status: r.status, body: body, raw: raw };
}

async function until(what, ask) {
  log.debug("Entering until(). " + what);
  const end = Date.now() + WAIT_MS;
  let last = await ask();
  while (!last.done && Date.now() < end) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 200);
    });
    last = await ask();
  }
  assert.ok(last.done, what + ": " + JSON.stringify(last).slice(0, 600));
  log.debug("Leaving until().");
  return last;
}

function kidsOf(answer) {
  log.debug("Entering kidsOf().");
  log.debug("Leaving kidsOf().");
  return ((answer.body || {}).keys || []).map(function (one) {
    return one.kid;
  }).sort().join();
}

async function realmOf(mode) {
  log.debug("Entering realmOf(). " + mode);
  const id = "first-" + mode.slice(0, 3) + "-" + STAMP;
  const made = await call("POST", NODE_A + "/admin-api/realms/create",
    { id: id, name: id, overrides: { "global.mode": mode } });
  assert.ok(made.status === HttpStatus.OK && made.body.ok !== false,
            made.status + " " + made.raw.slice(0, 400));
  const at = function (node) {
    return node + "/realm/" + id + "/oauth2/jwks";
  };
  // The other node hears of the realm first: a 404 is not about its keys.
  await until("node B knows the realm", async function () {
    const r = await call("GET", NODE_B + "/realm/" + id +
                         "/.well-known/openid-configuration");
    return { done: r.status === HttpStatus.OK, status: r.status };
  });
  const began = Date.now();
  const first = await Promise.all([0, 1, 2, 3, 4, 5, 6, 7].map(function (i) {
    return call("GET", at(i % 2 ? NODE_B : NODE_A));
  }));
  log.info(mode + ": eight first readers were answered within " +
           (Date.now() - began) + " ms.");
  check(mode + ": 1. every first reader is answered with keys", function () {
    first.forEach(function (one) {
      assert.strictEqual(one.status, HttpStatus.OK, one.raw.slice(0, 300));
      assert.ok(one.body.keys.length > 0, one.raw.slice(0, 300));
    });
  });
  const agreed = await until("the nodes publish one set", async function () {
    const a = await call("GET", at(NODE_A));
    const b = await call("GET", at(NODE_B));
    return { done: kidsOf(a) === kidsOf(b) && !!kidsOf(a), keys: a.body.keys,
             a: kidsOf(a), b: kidsOf(b) };
  });
  const again = await Promise.all([NODE_A, NODE_B, NODE_A, NODE_B].map(
    function (node) {
      return call("GET", at(node));
    }));
  check(mode + ": 2. both nodes publish one key set, and go on doing so",
    function () {
      again.forEach(function (one) {
        assert.strictEqual(kidsOf(one), agreed.a);
      });
    });
  check(mode + ": 3. the current and the next key of each algorithm",
    function () {
      const count = {};
      agreed.keys.filter(function (one) {
        return one.use === "sig";
      }).forEach(function (one) {
        const kind = one.kty + " " + (one.alg || "") + " " + (one.crv || "");
        count[kind] = (count[kind] || 0) + 1;
      });
      const kinds = Object.keys(count);
      assert.ok(kinds.some(function (kind) {
        return kind.indexOf("AKP") === 0;
      }) && kinds.every(function (kind) {
        return count[kind] >= 2;
      }), JSON.stringify(count));
    });
  log.debug("Leaving realmOf().");
  return id;
}

async function test() {
  log.debug("Entering test(). " + NODE_A + " " + NODE_B);
  const made = [];
  for (const mode of ["product", "development"]) {
    made.push(await realmOf(mode));
  }
  for (const id of made) {
    const gone = await call("POST", NODE_A + "/admin-api/realms/remove",
                            { id: id });
    log.info("removed the realm " + id + ": " + gone.status);
  }
  log.info(checks + " checks passed.");
  log.debug("Leaving test().");
}

test().then(function () {
  log.info("Test completed successfully.");
}).catch(function (e) {
  const cause = e && e.cause;
  log.error("sts_realm_first_keys FAILED: " + ((e && e.stack) || e) +
            (cause ? " (cause: " + (cause.code || "") + " " +
                     (cause.message || cause) + ")" : ""));
  process.exit(1);
});
