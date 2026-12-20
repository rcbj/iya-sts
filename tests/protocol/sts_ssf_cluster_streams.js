// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_cluster_streams.js
//
// ---------------------------------------------------------------------------
// A SHARED SIGNALS STREAM CHANGED AT ONE NODE WHILE ANOTHER USES IT (#1590).
//
// A stream is one row, written whole, and every request that names it writes
// it: its last activity, its counts. So a node that had not yet heard of a
// pause could write the stream back as enabled, and one that had not heard
// of a delete could bring it back. The store merges the two copies now
// (`ssf/ssf_stream_rows.ts`).
//
// The nodes are STS_TEST_NODE_URLS (one base URL each, as in
// `sts_cluster_single_use.js`); unset, both are the job's own base. In a
// throwaway realm, with a burst of polls at NODE B around each change:
//
//   a. a pause, an enable and a PATCH made at A are what BOTH nodes answer
//      afterwards, round after round
//   b. a stream deleted at A is a 404 at both nodes, and stays one
//
// THE RACE IS WON ONLY SOMETIMES, so a pass of one round proves little and
// there are many. The rule itself, with the interleaving forced, is
// `tests/cluster_lww_stores.js` E and `tests/ssf_stream_rows.js`.
//
// NOT HERE: this service's OWN receivers (`ssf-internal-…`) leave no
// tombstone, because they are made again under the id they had. One deleted
// at a node can be brought back by another's older copy; `ssf/CLAUDE.md`
// records it.
//
// OWNED HERE (local: true): this repository's transmitter.
// ---------------------------------------------------------------------------

const assert = require("assert");
const { usernameFor } = require("./random_username.js");
const ssfRoles = require("./ssf_roles.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_ssf_cluster_streams",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const NODES = String(process.env.STS_TEST_NODE_URLS || "").split(",")
  .map(function (one) {
    return one.trim().replace(/\/+$/, "");
  }).filter(Boolean);
const NODE_A = NODES[0] || base;
const NODE_B = NODES[1] || NODES[0] || base;
const REALM = usernameFor("ssfcluster").replace(/[^a-z0-9-]/g, "")
  .slice(0, 30);
const realmApi = base + "/realm/" + REALM + "/admin-api";
const RECEIVER = "ssf-cluster-" + REALM;
const SECRET = "ssf-cluster-" + String(Date.now()).slice(-8);
const POLL = "urn:ietf:rfc:8936";
const VERIFICATION =
  "https://schemas.openid.net/secevent/ssf/event-type/verification";

const ROUNDS = 12;
const DELETES = 6;
// How many polls go to B around one change, and how far apart.
const BURST = 24;
const APART_MS = 15;
// How long both nodes may take to agree, and how long they must then go on
// agreeing: a row written back arrives by the change log, after the fact.
const AGREE_MS = 10000;
const STAY_MS = 1500;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function sleep(ms) {
  log.debug("Entering sleep().");
  log.debug("Leaving sleep().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

async function call(method, url, body, headers) {
  log.debug("Entering call(). " + method + " " + url);
  const r = await fetch(url, { method: method,
    headers: Object.assign({ "Content-Type": "application/json" },
                           headers || {}),
    body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in call(): " + ((e && e.message) || e));
    // Not JSON; `text` carries it into the message.
    json = null;
  }
  log.debug("Leaving call(). " + r.status);
  return { status: r.status, json: json, text: text };
}

async function ok(url, body, what) {
  log.debug("Entering ok().");
  const r = await call("POST", url, body);
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
            what + ": " + r.status + " " + r.text.slice(0, 400));
  log.debug("Leaving ok().");
  return r.json;
}

async function receiverToken() {
  log.debug("Entering receiverToken().");
  await ssfRoles.mapApplication(ssfRoles.callPost(call), realmApi, RECEIVER,
                                "ssf.read ssf.manage");
  const r = await fetch(base + "/realm/" + REALM + "/oauth2/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "client_credentials",
      client_id: RECEIVER, client_secret: SECRET,
      scope: "ssf.read ssf.manage" }).toString() });
  const json = await r.json();
  assert.ok(json.access_token, "a token: " + JSON.stringify(json));
  log.debug("Leaving receiverToken().");
  return json.access_token;
}

// A 503 is this service asking to be asked again.
async function settled(ask) {
  log.debug("Entering settled().");
  let r = await ask();
  for (let i = 0; i < 5 && r.status === HttpStatus.SERVICE_UNAVAILABLE;
       i += 1) {
    await sleep(200);
    r = await ask();
  }
  log.debug("Leaving settled(). " + r.status);
  return r;
}

async function test() {
  log.debug("Entering test().");
  log.info("Nodes: " + NODE_A + " and " + NODE_B);
  await ok(base + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "SSF cluster streams" },
    "created the realm");
  await ok(realmApi + "/applications/create", { identifier: RECEIVER,
    kind: "oauth2-client", name: RECEIVER, protocols: ["oauth2", "ssf"],
    fields: { oauthClientId: [RECEIVER],
              oauthAllowedScope: ["ssf.read", "ssf.manage"],
              oauthClientSecret: SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_post" } },
    "created the receiver's application");
  const auth = { Authorization: "Bearer " + (await receiverToken()) };
  const at = function (node, method, path, body) {
    log.debug("Entering at().");
    log.debug("Leaving at().");
    return call(method, node + "/realm/" + REALM + path, body, auth);
  };

  const make = async function () {
    log.debug("Entering make().");
    const r = await settled(function () {
      return at(NODE_A, "POST", "/ssf/stream", { delivery: { method: POLL },
        events_requested: [VERIFICATION] });
    });
    assert.strictEqual(r.status, HttpStatus.CREATED, r.text);
    const id = r.json.stream_id;
    // Until B has it, B has nothing to write.
    for (let i = 0; i < 100; i += 1) {
      const seen = await at(NODE_B, "GET", "/ssf/stream?stream_id=" + id);
      if (seen.status === HttpStatus.OK) {
        break;
      }
      await sleep(100);
    }
    log.debug("Leaving make(). " + id);
    return id;
  };

  // `change` at A in the middle of a burst of polls at B.
  const race = async function (id, change) {
    log.debug("Entering race().");
    const polls = Array.from({ length: BURST }, async function (_none, i) {
      await sleep(i * APART_MS);
      const r = await at(NODE_B, "POST", "/ssf/poll",
        { stream_id: id, returnImmediately: true, maxEvents: 0 });
      return r.status;
    });
    await sleep(BURST * APART_MS / 3);
    const changed = await settled(change);
    const statuses = await Promise.all(polls);
    assert.ok(statuses.every(function (status) {
      return status < HttpStatus.INTERNAL_SERVER_ERROR ||
        status === HttpStatus.SERVICE_UNAVAILABLE;
    }), "a poll failed: " + statuses.join(" "));
    log.debug("Leaving race().");
    return changed;
  };

  // Both nodes answer `wanted`, and go on doing so.
  const agree = async function (what, look, wanted) {
    log.debug("Entering agree(). " + what);
    const both = async function () {
      return Promise.all([look(NODE_A), look(NODE_B)]);
    };
    const until = Date.now() + AGREE_MS;
    let got = await both();
    while (got.some(function (one) {
      return one !== wanted;
    }) && Date.now() < until) {
      await sleep(100);
      got = await both();
    }
    assert.deepStrictEqual(got, [wanted, wanted], what + ": the nodes " +
      "never agreed");
    await sleep(STAY_MS);
    got = await both();
    assert.deepStrictEqual(got, [wanted, wanted], what + ": it did not stay");
    log.debug("Leaving agree().");
  };

  const statusAt = function (id) {
    log.debug("Entering statusAt().");
    log.debug("Leaving statusAt().");
    return async function (node) {
      const r = await at(node, "GET", "/ssf/status?stream_id=" + id);
      return r.json && r.json.status ? r.json.status : String(r.status);
    };
  };

  const stream = await make();
  for (let i = 0; i < ROUNDS; i += 1) {
    const wanted = i % 2 ? "enabled" : "paused";
    const r = await race(stream, function () {
      return at(NODE_A, "POST", "/ssf/status", { stream_id: stream,
        status: wanted, reason: "round " + i });
    });
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    await agree("round " + i, statusAt(stream), wanted);
  }
  check("a. a stream paused or enabled at one node while another is polled " +
        "stays so at both, " + ROUNDS + " times", function () {});

  const patched = await race(stream, function () {
    return at(NODE_A, "PATCH", "/ssf/stream", { stream_id: stream,
      description: "changed at A" });
  });
  assert.strictEqual(patched.status, HttpStatus.OK, patched.text);
  await agree("the PATCH", async function (node) {
    const r = await at(node, "GET", "/ssf/stream?stream_id=" + stream);
    return r.json && r.json.description;
  }, "changed at A");
  check("a. and so does a PATCH", function () {});

  for (let i = 0; i < DELETES; i += 1) {
    const doomed = i ? await make() : stream;
    const r = await race(doomed, function () {
      return at(NODE_A, "DELETE", "/ssf/stream?stream_id=" + doomed);
    });
    assert.ok(r.status === HttpStatus.NO_CONTENT ||
              r.status === HttpStatus.NOT_FOUND, r.status + " " + r.text);
    await agree("delete " + i, async function (node) {
      const seen = await at(node, "GET", "/ssf/stream?stream_id=" + doomed);
      return seen.status;
    }, HttpStatus.NOT_FOUND);
  }
  check("b. a stream deleted at one node while another is polled stays " +
        "deleted at both, " + DELETES + " times", function () {});

  assert.strictEqual(checks, 3, "a section has stopped being called");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

test().catch(function (e) {
  // fetch() says only "fetch failed"; what failed is its `cause` (a
  // reset, a refused connection, a certificate), which #3019 needed.
  const cause = e && e.cause;
  log.error("Test failed: " + ((e && e.stack) || e) +
            (cause ? " (cause: " + (cause.code || "") + " " +
                     (cause.message || cause) + ")" : ""));
  process.exit(1);
});
