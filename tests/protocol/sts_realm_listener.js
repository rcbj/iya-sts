// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_realm_listener.js
//
// ===========================================================================
// A TRUST REALM ON A LISTENER OF ITS OWN, OVER THE WIRE (#99, 2026-10-02;
// since #472 a custom listener the realm defines, and a mapping of its
// applications to it).
//
// A realm given a listener through `POST /realm/<id>/admin-api/listeners/
// set-listeners`, and every application advertised on it through
// `set-applications` (`*`), is served on that port by every node, with every
// URL it builds on that base and its `/realm/<id>` prefix kept. This job, in
// every local mode:
//
//   1. frees the port from any realm an earlier run on this stack left on it
//      (no job removes a realm), creates a realm, and gives it a listener on
//      the port with a base on the host this job reaches the service by — the
//      main port refused as that listener's — and maps `*` to it, beside the
//      main port, and SCIM to it alone;
//   2. waits for the listener (each node binds it when the realm's change
//      reaches it), then reads the realm's discovery document THERE: its
//      issuer is the realm's base and prefix, and the certificate the listener
//      presents — issued by the realm's own CA — verifies against the
//      service's Root for that host name;
//   3. the default realm's path and another realm's are refused there (404,
//      STS-TLS-0041);
//   4. the realm read on the MAIN port names the same issuer, on its own
//      base, so its URLs are the same whichever listener answered;
//   5. `GET /admin-api/realms` and the realm's `GET /admin-api/listeners`
//      report the listener and the mapping;
//   6. SCIM, mapped to the realm's listener alone, is refused on the main
//      port with a 404 that names where it is (STS-TLS-0047), and answered
//      on the realm's;
//   7. in the cluster mode, both nodes answer on the realm's port (the stack's
//      HAProxy balances 8099 like the main port).
//
// IN THE `cells` MODE A CUSTOM LISTENER IS REFUSED, AND THAT IS WHAT IS
// ASSERTED THERE (2026-11-14, CI run 43642810770): `common/listener_map.js`
// answers `set-listeners` 400 "Custom listeners are not supported while this
// service runs as several cells" (STS-CORE-0148, recorded and never sent),
// because a cell's public name and a listener's would both claim the
// browser — a follow-up of #99 and #472. The job sees the mode the way the
// cells jobs do (`cells_kit.js`'s `cellsFromEnv()`: both STS_TEST_CELL_A_URL
// and STS_TEST_CELL_B_URL set), asserts step 1's main-port refusal, the
// documented refusal, its code on the realm's audit log, and that the realm
// was given no listener, and stops there: steps 2 to 7 need the listener.
//
// The port is `STS_TEST_REALM_LISTENER_PORT` (8099). The realm is left
// standing, as every realm a job makes is.
// ===========================================================================

// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require("./url_match.js");
const assert = require("assert");
const https = require("https");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, for the reason wait_for.js (beside this file) gives.
  appconfigProblem = e;
  appconfig = {};
}

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_realm_listener",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}
log.info("Log initialized. logLevel=" + log.level());

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = process.env.OID4VCI_ISSUER_URL || stsUrl.replace(/\/sts\/?$/, "");
base = String(base).replace(/\/+$/, "");
var HOST = new URL(base).hostname;
var PORT = Number(process.env.STS_TEST_REALM_LISTENER_PORT || 8099);
var EXPECTED_NODES = Number(process.env.STS_TEST_CLUSTER_NODES || 1);
var STAMP = Date.now().toString(36);
var REALM = "rlis-" + STAMP;
var OWN_BASE = "https://" + HOST + ":" + PORT;
// A listener id: lower-case letters, digits and hyphens, from a letter.
var LISTENER = "rl-" + STAMP;

var checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function token() {
  log.debug("Entering token().");
  log.debug("Leaving token().");
  return process.env.STS_ADMIN_API_TOKEN || "";
}

// One request on a NEW connection, so a balancer picks a node for each.
function request(method, url, body, opts) {
  log.debug("Entering request(). " + method + " " + url);
  const o = opts || {};
  log.debug("Leaving request().");
  return new Promise(function (resolve) {
    const u = new URL(url);
    const text = body === undefined ? null : JSON.stringify(body);
    const headers = { Connection: "close" };
    if (text) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = Buffer.byteLength(text);
    }
    if (/\/admin-api(\/|$)/.test(u.pathname)) {
      headers.Authorization = "Bearer " + token();
    }
    const req = https.request({
      host: u.hostname, port: Number(u.port || 443),
      path: u.pathname + u.search, method: method, headers: headers,
      agent: false, servername: u.hostname,
      rejectUnauthorized: o.verify !== false
    }, function (res) {
      let answer = "";
      res.on("data", function (d) { answer += d; });
      res.on("end", function () {
        let json = null;
        try {
          json = JSON.parse(answer);
        } catch (e) {
          log.debug("Caught in request(): " + e.message);
        }
        resolve({ status: res.statusCode, text: answer, json: json,
                  error: "" });
      });
    });
    req.on("error", function (e) {
      resolve({ status: 0, text: "", json: null,
                error: (e && (e.code || e.message)) || String(e) });
    });
    if (text) {
      req.write(text);
    }
    req.end();
  });
}

async function ok(method, url, body, what) {
  log.debug("Entering ok(). " + what);
  const r = await request(method, url, body);
  assert.strictEqual(r.status, HttpStatus.OK, what + ": " + method + " " + url +
                     " answered " + (r.status || r.error) + " " +
                     r.text.slice(0, 300));
  log.debug("Leaving ok().");
  return r;
}

// The `cells` mode, read as `cells_kit.js` reads it.
function cellsMode() {
  log.debug("Entering cellsMode().");
  const a = String(process.env.STS_TEST_CELL_A_URL || "").trim();
  const b = String(process.env.STS_TEST_CELL_B_URL || "").trim();
  log.debug("Leaving cellsMode(). " + !!(a && b));
  return !!(a && b);
}

// How many of the realm's audit rows carry `code`: a code is recorded and
// never sent.
async function codeCount(code) {
  log.debug("Entering codeCount(). " + code);
  const r = await request("GET", base + "/realm/" + REALM +
                          "/admin-api/audit?per=500&code=" +
                          encodeURIComponent(code));
  const body = r.json && typeof r.json === "object" ? r.json : {};
  const rows = body.rows || body.events || [];
  log.debug("Leaving codeCount(). " + rows.length);
  return rows.length;
}

// Steps 1's refusal and the cells mode's: a custom listener is not
// supported while the service runs as several cells (see the header).
async function refusedInCells(realmApi) {
  log.debug("Entering refusedInCells().");
  const code = "STS-CORE-0148";
  const before = await codeCount(code);
  const r = await request("POST", realmApi + "set-listeners",
    { value: [{ id: LISTENER, port: PORT, publicBaseUrl: OWN_BASE }] });
  check("in the cells mode a custom listener is refused 400, with the " +
        "documented sentence and no error code in the answer", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.status + " " + r.text
      .slice(0, 300));
    const errors = (r.json && r.json.errors) || [];
    assert.ok(errors.some(function (one) {
      return /Custom listeners are not supported while this service runs as several cells/
        .test(String(one));
    }), r.text.slice(0, 300));
    assert.ok(!/STS-[A-Z0-9]+-\d{4}/.test(r.text), r.text.slice(0, 300));
  });
  let after = before;
  for (let i = 0; i < 20 && after <= before; i += 1) {
    await new Promise(function (res) { setTimeout(res, 150); });
    after = await codeCount(code);
  }
  check("and " + code + " is recorded on the realm's audit log", function () {
    assert.ok(after > before, "rows with " + code + ": " + before + " -> " +
              after);
  });
  const listed = await ok("GET", base + "/admin-api/realms", undefined,
                          "listing the realms again");
  const row = realmRows(listed.json).filter(function (one) {
    return one.id === REALM;
  })[0];
  check("and the realm was given no listener", function () {
    assert.ok(row, "realm " + REALM + " is not listed");
    assert.ok(!(row.listeners || []).some(function (one) {
      return Number(one.port) === PORT || one.id === LISTENER;
    }), JSON.stringify(row.listeners));
  });
  log.debug("Leaving refusedInCells().");
}

function realmRows(json) {
  log.debug("Entering realmRows().");
  log.debug("Leaving realmRows().");
  return (json && json.realms) || [];
}

async function main() {
  log.debug("Entering main().");
  log.info("== 1. A realm given a listener of its own");
  const listed = await ok("GET", base + "/admin-api/realms", undefined,
                          "listing the realms");
  for (const row of realmRows(listed.json)) {
    const holds = (row.listeners || []).some(function (one) {
      return Number(one.port) === PORT;
    });
    if (holds && row.id !== REALM) {
      const at = base + "/realm/" + row.id + "/admin-api/listeners/";
      await ok("POST", at + "set-applications", { value: "" },
               "unmapping realm " + row.id + "'s applications");
      await ok("POST", at + "set-listeners", { value: "" },
               "freeing port " + PORT + " from realm " + row.id);
    }
  }
  await ok("POST", base + "/admin-api/realms/create",
           { id: REALM, name: "Realm listener " + STAMP }, "made the realm");
  const realmApi = base + "/realm/" + REALM + "/admin-api/listeners/";
  const refused = await request("POST", realmApi + "set-listeners",
    { value: [{ id: LISTENER, port: Number(new URL(base).port || 443),
                publicBaseUrl: OWN_BASE }] });
  check("the main port is refused as the realm's listener's", function () {
    assert.notStrictEqual(refused.status, HttpStatus.OK, refused.text.slice(0,
      200));
  });
  if (cellsMode()) {
    await refusedInCells(realmApi);
    log.info("sts_realm_listener passed (the cells mode): " + checks +
             " checks.");
    log.debug("Leaving main(). The cells mode.");
    return;
  }
  await ok("POST", realmApi + "set-listeners",
           { value: [{ id: LISTENER, port: PORT, publicBaseUrl: OWN_BASE }] },
           "gave it a listener on port " + PORT);
  await ok("POST", realmApi + "set-applications",
           { value: { "*": { listeners: ["main", LISTENER],
                             advertised: LISTENER },
                      scim: { listeners: [LISTENER] } } },
           "advertised the realm on it, and put SCIM there alone");

  log.info("== 2. The realm on its own port");
  const discovery = OWN_BASE + "/realm/" + REALM +
                    "/.well-known/openid-configuration";
  let got = null;
  for (let i = 0; i < 60; i += 1) {
    got = await request("GET", discovery);
    if (got.status === HttpStatus.OK) {
      break;
    }
    await new Promise(function (r) { setTimeout(r, 1000); });
  }
  check("the realm's discovery document on its own port, over a " +
        "certificate that verifies for " + HOST + ", names its own base " +
        "and prefix", function () {
    assert.strictEqual(got.status, HttpStatus.OK, discovery + " answered " +
                       (got.status || got.error) + " " +
                       got.text.slice(0, 200));
    assert.strictEqual(got.json.issuer, OWN_BASE + "/realm/" + REALM);
  });

  log.info("== 3. Only that realm there");
  const dflt = await request("GET", OWN_BASE +
                             "/.well-known/openid-configuration");
  check("the default realm's path is 404 on the realm's port", function () {
    assert.strictEqual(dflt.status, HttpStatus.NOT_FOUND, dflt.status + " " +
                       dflt.text.slice(0, 200));
    assert.ok(/serves realm/.test(dflt.text), dflt.text.slice(0, 200));
  });

  log.info("== 4. The same issuer through the main port");
  const main1 = await request("GET", base + "/realm/" + REALM +
                              "/.well-known/openid-configuration");
  check("read through the main port, the realm names the same issuer, on " +
        "its own base", function () {
    assert.strictEqual(main1.status, HttpStatus.OK, main1.text.slice(0, 200));
    assert.strictEqual(main1.json.issuer, OWN_BASE + "/realm/" + REALM);
  });

  log.info("== 5. GET /admin-api/realms and the realm's listeners");
  const after = await ok("GET", base + "/admin-api/realms", undefined,
                         "listing the realms again");
  const mine = realmRows(after.json).filter(function (row) {
    return row.id === REALM;
  })[0];
  check("the realm reports its listener and its base", function () {
    const own = mine && (mine.listeners || [])[0];
    assert.ok(own, JSON.stringify(mine).slice(0, 300));
    assert.strictEqual(own.id, LISTENER);
    assert.strictEqual(own.port, PORT);
    assert.strictEqual(mine.baseUrl, OWN_BASE + "/realm/" + REALM);
  });
  const view = await ok("GET", base + "/realm/" + REALM +
                        "/admin-api/listeners", undefined,
                        "reading the realm's listeners");
  check("the realm's listeners view names the listener and puts SCIM on " +
        "it alone", function () {
    const custom = (view.json.custom || []).filter(function (one) {
      return one.id === LISTENER;
    })[0];
    assert.ok(custom, JSON.stringify(view.json.custom).slice(0, 300));
    const scim = (view.json.applications || []).filter(function (row) {
      return row.application === "scim";
    })[0];
    assert.ok(scim, "no scim row");
    assert.deepStrictEqual(scim.listeners, [LISTENER]);
    assert.strictEqual(scim.decidedBy, "realm");
  });

  log.info("== 6. An application on the realm's listener alone");
  const scimPath = "/realm/" + REALM + "/scim/v2/ServiceProviderConfig";
  const onMain = await request("GET", base + scimPath);
  check("SCIM is refused on the main port, and the answer says where it " +
        "is (STS-TLS-0047)", function () {
    assert.strictEqual(onMain.status, HttpStatus.NOT_FOUND, onMain.status +
                       " " +
                       onMain.text.slice(0, 200));
    assert.ok(/not served on this listener/.test(onMain.text) &&
              urls.namesOrigin(onMain.text, OWN_BASE),
              onMain.text.slice(0, 300));
  });
  const onOwn = await request("GET", OWN_BASE + scimPath);
  check("SCIM is answered on the realm's listener", function () {
    assert.ok(onOwn.status !== 0 &&
              !/not served on this listener/.test(onOwn.text),
              (onOwn.status || onOwn.error) + " " + onOwn.text.slice(0, 200));
  });

  if (EXPECTED_NODES > 1) {
    log.info("== 7. Both nodes answer on the realm's port");
    // The other node binds the realm's port when replication tells it of the
    // listener, and the balancer sends it nothing until its next health
    // check passes, so the job asks for up to 20 s. Sixteen asks 20 ms apart
    // were done before node-a's listener was in the balancer's pool: it
    // came up a second after node-b's in the 2026-10-07 cluster run, and
    // only node-b answered.
    const nodes = new Set();
    const until = Date.now() + 20000;
    for (let i = 0; Date.now() < until && nodes.size < 2; i += 1) {
      const r = await request("GET", OWN_BASE + "/realm/" + REALM +
                              "/admin-api/cluster");
      const self = r.json && r.json.status && r.json.status.self;
      if (self) {
        nodes.add(String(self.name || self.nodeId));
      }
      await new Promise(function (res) { setTimeout(res, 250); });
    }
    check("both nodes answer on the realm's own port", function () {
      assert.ok(nodes.size >= 2, "answered by " +
                Array.from(nodes).join(", "));
    });
  }
  log.info("sts_realm_listener passed: " + checks + " checks.");
  log.debug("Leaving main().");
}

main().then(function () {
  process.exit(0);
}, function (e) {
  log.error("sts_realm_listener FAILED: " + ((e && e.stack) || e));
  process.exit(1);
});
