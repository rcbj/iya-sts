// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_admin_risk.js
//
// ===========================================================================
// RISK DATASETS AND THE FAILURE HISTORY OVER HTTP, IN EVERY MODE (#62 P1,
// 2026-09-22).
//
// `tests/risk_datasets.js` holds the datasets to their rules in process, on
// the memory store. This job holds the RUNNING service to them through the
// two surfaces an operator uses — Monitoring → Risk (`/admin/risk`) and
// `/admin-api/risk` — so that in `single-node` and `cluster` it is the
// postgres driver's `sts_risk_*` tables that answer:
//
//   1. THE VIEW: every dataset in the catalogue, the store named, and the
//      page drawn with its lookup form; the FIDO metadata's lookup of a
//      key (#1080) saying why nothing is listed;
//   2. IMPORT AND LOOK UP: an operator deny list imported through the API is
//      active, and a lookup of an address inside it names the list and the
//      version that answered;
//   3. A VERSION IS VERIFIED: a SHA-256 that does not match is refused and
//      the refused version is kept with its reason, the active one untouched;
//   4. A SECOND VERSION, THEN ROLLBACK: lookups follow each — through the
//      balancer in the `cluster` mode, so a version activated on one node is
//      answered by BOTH, which is the `risk-dataset` change row at work;
//   5. RULE 7: an unknown action is refused in the sentence the API's own
//      tests parse, and a superseded version's rows can be deleted — and,
//      since #1152, the active one's, which unloads the dataset, and since
//      #1155 an administrator imports the removed version again;
//   5b. TERMS: every provider is listed with its terms; accepting FireHOL's
//      through the API is recorded, GeoLite2's cannot be, and a FireHOL list
//      then imports (the second licence review on #62);
//   6. THE FAILURE HISTORY: a refused SCIM Basic password (the reserved
//      password `invalid`, refused in every mode) is recorded for the door,
//      under a digest of a name that matched nobody — and the typed name is
//      nowhere in the answer.
//   7. SIGN-INS ARE ASSESSED (P2), AND THE ISSUANCE POLICY DECIDED ON THEM
//      (P3): the console sign-in this job made is an assessment, with the
//      decision it met written on it and its person's standing kept.
//   8. THE SCORING MEASURED: `/admin-api/risk/metrics` counts that sign-in,
//      and its counts by level, score band and bucket each add up to the
//      total — in `single-node` and `cluster` that is the postgres driver's
//      GROUP BY, held to what `tests/risk_metrics.js` holds the memory
//      store to; Monitoring → Risk Scoring is drawn.
//   9. THE BADGE: the signed-in administrator's own Directory → Users page
//      opens with their current risk, and `/admin-api/users?user=` carries
//      the same standing.
//
// Every list here is the default realm's own operator deny list, and each
// run's content differs (the stamp is in a comment), so a run against a
// store an earlier run used loads new versions rather than finding its own.
// ===========================================================================

const assert = require("assert");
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

const bunyan = require("bunyan");
const log = bunyan.createLogger({ name: "sts_admin_risk",
                                  level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}
const crypto = require("crypto");
const signin = require("./console_signin");

const stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
const base = String(process.env.OID4VCI_ISSUER_URL ||
                    stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = Date.now().toString(36) + crypto.randomBytes(3).toString("hex");
const DATASET = "iplist.operator-deny";
const REALM = "default";

// Five /24 networks in 198.18.0.0/15 (RFC 2544, reserved for benchmarking):
// synthetic, as every fixture here is, and never dialled. The comment carries
// the stamp, so the content — and the version, which is its SHA-256 by
// default — is new on every run.
function listOf(third) {
  log.debug("Entering listOf().");
  const lines = ["# sts_admin_risk " + STAMP + " " + third];
  for (let i = 0; i < 5; i++) {
    lines.push("198.18." + (third + i) + ".0/24");
  }
  log.debug("Leaving listOf().");
  return lines.join("\n") + "\n";
}

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  ✓ " + what);
  log.debug("Leaving check().");
}

async function call(method, url, options) {
  log.debug("Entering call(). " + method + " " + url);
  const opts = Object.assign({ method: method, redirect: "manual" },
                             options || {});
  const r = await fetch(url, opts);
  const text = await r.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in call(): " + ((e && e.message) || e));
    // Not JSON — a page or an empty body. The text is kept.
    body = null;
  }
  log.debug("Leaving call(). status=" + r.status);
  return { status: r.status, body: body, text: text };
}

async function api(method, path, payload) {
  log.debug("Entering api(). " + method + " " + path);
  const options = payload === undefined ? {}
    : { headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload) };
  const reply = await call(method, base + path, options);
  log.debug("Leaving api().");
  return reply;
}

async function until(what, fn, limitMs) {
  log.debug("Entering until(). " + what);
  const deadline = Date.now() + (limitMs || 30000);
  for (;;) {
    const got = await fn();
    if (got) {
      log.debug("Leaving until(). Met.");
      return got;
    }
    if (Date.now() > deadline) {
      log.debug("Leaving until(). Timed out.");
      assert.fail("timed out waiting for " + what);
    }
    await new Promise(function (resolve) { setTimeout(resolve, 500); });
  }
}

async function lookup(address) {
  log.debug("Entering lookup(). " + address);
  const r = await api("GET", "/admin-api/risk?address=" +
                      encodeURIComponent(address));
  assert.strictEqual(r.status, HttpStatus.OK, "GET /admin-api/risk answered " +
                     r.status + " " + r.text.slice(0, 300));
  log.debug("Leaving lookup().");
  return r.body;
}

function denyVersionIn(view) {
  log.debug("Entering denyVersionIn().");
  log.debug("Leaving denyVersionIn().");
  return (view.lookup && view.lookup.datasets &&
          view.lookup.datasets[DATASET]) || "";
}

async function theView(consoleClient) {
  log.debug("Entering theView().");
  log.info("=== 1. the view ===");
  const r = await api("GET", "/admin-api/risk");
  check("GET /admin-api/risk lists every dataset and names its store",
        function () {
          assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
          const ids = r.body.datasets.map(function (d) {
            return d.dataset;
          });
          ["geo.city", "geo.country", "asn", "iplist.tor-exit",
           "iplist.reputation", "iplist.operator-deny",
           "iplist.operator-allow"].forEach(function (id) {
            assert.ok(ids.indexOf(id) >= 0, id + " is not in " +
                      ids.join(", "));
          });
          assert.ok(r.body.store && typeof r.body.store.database === "boolean",
                    JSON.stringify(r.body.store));
        });
  log.info("  (the risk store: " + JSON.stringify(r.body.store) + ")");
  const page = await consoleClient.get("/admin/risk");
  check("Monitoring → Risk is drawn, with its lookup form", function () {
    assert.strictEqual(page.status, HttpStatus.OK, page.text.slice(0, 300));
    assert.ok(page.text.indexOf('id="risk-lookup"') >= 0,
              "no lookup form on the page");
  });
  // #1080: the FIDO metadata's lookup, the API twin of the page's second
  // form. Whether a BLOB is loaded depends on the stack, so an unlisted
  // AAGUID may be either reason; a string that is no key is always said.
  const notAKey = await api("GET", "/admin-api/risk?authenticator=" +
                            encodeURIComponent("not a key"));
  const unlisted = await api("GET", "/admin-api/risk?authenticator=" +
                             "00000000-1111-4222-8333-444444444444");
  check("GET /admin-api/risk?authenticator= says why nothing is listed",
        function () {
          assert.strictEqual(notAKey.status, HttpStatus.OK, notAKey.text
            .slice(0, 300));
          const a = notAKey.body.authenticatorLookup;
          assert.ok(a && a.why === "not-a-key" && a.listed === false,
                    JSON.stringify(a));
          const u = unlisted.body.authenticatorLookup;
          assert.ok(u && u.keyKind === "aaguid" && u.listed === false &&
                    ["no-blob", "not-listed"].indexOf(u.why) >= 0,
                    JSON.stringify(u));
        });
  log.debug("Leaving theView().");
  return r.body;
}

async function importAndLookUp() {
  log.debug("Entering importAndLookUp().");
  log.info("=== 2. import, and look up ===");
  const first = await api("POST", "/admin-api/risk/import", {
    dataset: DATASET, realm: REALM, format: "ip-list", content: listOf(10),
    version: "run-" + STAMP + "-a" });
  check("an operator deny list imported through the API is active",
        function () {
          assert.strictEqual(first.status, HttpStatus.OK, first.text.slice(0,
            400));
          assert.strictEqual(first.body.rows, 5, first.text.slice(0, 400));
          assert.strictEqual(first.body.activated, true);
        });
  const found = await until("the lookup to see version a", async function () {
    const v = await lookup("198.18.12.34");
    return denyVersionIn(v) === "run-" + STAMP + "-a" ? v : null;
  });
  check("a lookup of an address inside it names the list and the version",
        function () {
          assert.ok(found.lookup.lists.some(function (l) {
            return l.category === "operator-deny";
          }), JSON.stringify(found.lookup));
        });
  const outside = await lookup("198.18.99.1");
  check("and an address outside it is on no list of it", function () {
    assert.ok(!outside.lookup.lists.some(function (l) {
      return l.dataset === DATASET;
    }), JSON.stringify(outside.lookup));
  });
  log.debug("Leaving importAndLookUp().");
}

async function aVersionIsVerified() {
  log.debug("Entering aVersionIsVerified().");
  log.info("=== 3. a version is verified ===");
  const version = "run-" + STAMP + "-bad";
  const refused = await api("POST", "/admin-api/risk/import", {
    dataset: DATASET, realm: REALM, format: "ip-list", content: listOf(30),
    version: version, sha256: "0".repeat(64) });
  check("a SHA-256 that does not match is refused (400)", function () {
    assert.strictEqual(refused.status, HttpStatus.BAD_REQUEST, refused.text
      .slice(0, 300));
    assert.ok(/SHA-256/.test(refused.body.errors[0]), refused.text);
  });
  const view = await lookup("198.18.12.34");
  const row = view.datasets.filter(function (d) {
    return d.dataset === DATASET;
  })[0];
  const kept = row.versions.filter(function (v) {
    return v.version === version;
  })[0];
  check("the refused version is kept, with its reason, and the active one " +
        "is untouched", function () {
          assert.ok(kept, "no row for " + version);
          assert.strictEqual(kept.state, "refused");
          assert.ok(/SHA-256/.test(kept.refusal), kept.refusal);
          assert.strictEqual(row.activeVersion, "run-" + STAMP + "-a");
        });
  log.debug("Leaving aVersionIsVerified().");
}

async function aSecondVersionThenRollback() {
  log.debug("Entering aSecondVersionThenRollback().");
  log.info("=== 4. a second version, then rollback ===");
  const second = await api("POST", "/admin-api/risk/import", {
    dataset: DATASET, realm: REALM, format: "ip-list", content: listOf(20),
    version: "run-" + STAMP + "-b" });
  check("a second version is active", function () {
    assert.strictEqual(second.status, HttpStatus.OK, second.text.slice(0, 300));
  });
  // Asked several times, so that in the `cluster` mode both nodes behind the
  // balancer have answered.
  for (let i = 0; i < 4; i++) {
    await until("every node to see version b", async function () {
      const v = await lookup("198.18.22.1");
      return denyVersionIn(v) === "run-" + STAMP + "-b" &&
        v.lookup.lists.some(function (l) {
          return l.category === "operator-deny";
        }) ? v : null;
    });
  }
  check("lookups follow it, on every node that answers", function () {});
  const back = await api("POST", "/admin-api/risk/rollback",
                         { dataset: DATASET, realm: REALM });
  check("rollback makes version a active again", function () {
    assert.strictEqual(back.status, HttpStatus.OK, back.text.slice(0, 300));
    assert.strictEqual(back.body.version, "run-" + STAMP + "-a");
  });
  for (let i = 0; i < 4; i++) {
    await until("every node to see version a again", async function () {
      const v = await lookup("198.18.22.1");
      return denyVersionIn(v) === "run-" + STAMP + "-a" &&
        !v.lookup.lists.some(function (l) {
          return l.dataset === DATASET;
        }) ? v : null;
    });
  }
  check("and lookups follow the rollback, on every node that answers",
        function () {});
  log.debug("Leaving aSecondVersionThenRollback().");
}

async function ruleSeven() {
  log.debug("Entering ruleSeven().");
  log.info("=== 5. rule 7 ===");
  const unknown = await api("POST", "/admin-api/risk/explode",
                            { dataset: DATASET });
  check("an unknown action is refused in the sentence the API's tests parse",
        function () {
          assert.strictEqual(unknown.status, HttpStatus.BAD_REQUEST, unknown
            .text.slice(0, 300));
          assert.strictEqual(unknown.body.errors[0],
                             'Unknown action "explode". The 7 are: import, ' +
                             'activate, rollback, delete, reload, ' +
                             'accept-terms, upload.');
        });
  const deleted = await api("POST", "/admin-api/risk/delete", {
    dataset: DATASET, realm: REALM, version: "run-" + STAMP + "-b" });
  check("a superseded version's rows are deleted, and its record stays",
        function () {
          assert.strictEqual(deleted.status, HttpStatus.OK, deleted.text
            .slice(0, 300));
          assert.strictEqual(deleted.body.rows, 5, deleted.text);
        });
  // REMOVE ON THE ACTIVE VERSION (#1152): version a is unloaded — the
  // dataset has no active version afterwards, on every node, and its record
  // stays. putBack() restores whatever was active before this job.
  const removed = await api("POST", "/admin-api/risk/delete", {
    dataset: DATASET, realm: REALM, version: "run-" + STAMP + "-a" });
  check("the ACTIVE version is removed: its rows go and it is unloaded",
        function () {
          assert.strictEqual(removed.status, HttpStatus.OK, removed.text
            .slice(0, 300));
          assert.strictEqual(removed.body.unloaded, true, removed.text);
        });
  for (let i = 0; i < 4; i++) {
    await until("every node to stop reading the removed version",
                async function () {
      const v = await lookup("198.18.22.1");
      return denyVersionIn(v) === "" ? v : null;
    });
  }
  const view = await api("GET", "/admin-api/risk");
  const row = (view.body.datasets || []).filter(function (d) {
    return d.dataset === DATASET;
  })[0] || {};
  const record = (row.versions || []).filter(function (v) {
    return v.version === "run-" + STAMP + "-a";
  })[0] || {};
  check("and the dataset has no active version, nothing activated in its " +
        "place, the version's record kept as deleted", function () {
    assert.strictEqual(row.state, "empty", JSON.stringify(row).slice(0, 300));
    assert.strictEqual(row.activeVersion, "",
                       JSON.stringify(row.activeVersion));
    assert.strictEqual(record.state, "deleted", JSON.stringify(record));
  });
  // UPLOADED AGAIN (#1155): the administrator's import of the removed
  // version loads it once more — the postgres driver's ON CONFLICT DO
  // UPDATE … WHERE state = 'deleted' — and every node reads it again.
  const again = await api("POST", "/admin-api/risk/import", {
    dataset: DATASET, realm: REALM, format: "ip-list", content: listOf(10),
    version: "run-" + STAMP + "-a" });
  check("the removed version imported again by an administrator is loaded " +
        "and active", function () {
          assert.strictEqual(again.status, HttpStatus.OK, again.text.slice(0,
            400));
          assert.ok(!again.body.duplicate, again.text.slice(0, 400));
          assert.strictEqual(again.body.rows, 5, again.text.slice(0, 400));
          assert.strictEqual(again.body.activated, true);
        });
  for (let i = 0; i < 4; i++) {
    await until("every node to read the reloaded version", async function () {
      const v = await lookup("198.18.12.34");
      return denyVersionIn(v) === "run-" + STAMP + "-a" ? v : null;
    });
  }
  check("and every node reads it again", function () {});
  log.debug("Leaving ruleSeven().");
}

async function theTermsAreAccepted() {
  log.debug("Entering theTermsAreAccepted().");
  log.info("=== 5b. a provider's terms are accepted, and recorded ===");
  const view = await api("GET", "/admin-api/risk");
  const firehol = (view.body.providers || []).filter(function (p) {
    return p.provider === "firehol";
  })[0];
  check("every provider is listed with its terms, their digest and whether " +
        "they need accepting", function () {
          assert.ok(firehol && firehol.termsDigest && firehol.needsAcceptance,
                    JSON.stringify(firehol));
        });
  const accepted = await api("POST", "/admin-api/risk/accept-terms",
                             { provider: "firehol" });
  check("POST /admin-api/risk/accept-terms records an acceptance of " +
        "FireHOL's terms", function () {
          assert.strictEqual(accepted.status, HttpStatus.OK, accepted.text
            .slice(0, 300));
          assert.strictEqual(accepted.body.acceptance.provider, "firehol");
          assert.ok(/management API/.test(accepted.body.acceptance.acceptedVia),
                    accepted.text.slice(0, 300));
        });
  const nothing = await api("POST", "/admin-api/risk/accept-terms",
                            { provider: "maxmind-geolite2" });
  check("GeoLite2's terms cannot be accepted: it is not supported",
        function () {
          assert.strictEqual(nothing.status, HttpStatus.BAD_REQUEST, nothing
            .text.slice(0, 300));
        });
  const loaded = await api("POST", "/admin-api/risk/import", {
    dataset: "iplist.reputation", format: "ip-list",
    content: listOf(40), version: "run-" + STAMP + "-rep" });
  check("and a FireHOL-provider list then imports", function () {
    assert.strictEqual(loaded.status, HttpStatus.OK, loaded.text.slice(0, 400));
  });
  log.debug("Leaving theTermsAreAccepted().");
}

async function theFailureHistory() {
  log.debug("Entering theFailureHistory().");
  log.info("=== 6. the failure history ===");
  const typed = "risk-probe-" + STAMP;
  const before = await api("GET", "/admin-api/risk");
  const scim = await call("GET", base + "/scim/v2/Users", {
    headers: { Authorization: "Basic " +
      Buffer.from(typed + ":invalid").toString("base64") } });
  check("a SCIM Basic request with the reserved password is refused (401)",
        function () {
          assert.strictEqual(scim.status, HttpStatus.UNAUTHORIZED, scim.text
            .slice(0, 300));
        });
  const after = await until("the failure to be recorded", async function () {
    const r = await api("GET", "/admin-api/risk");
    const mine = (r.body.failures.rows || []).filter(function (row) {
      return row.door === "SCIM HTTP Basic" && !row.subject &&
        row.at >= Date.now() - 120000;
    });
    return r.body.failures.total > before.body.failures.total && mine.length
      ? r : null;
  });
  check("it is recorded for the door, under a digest of a name that " +
        "matched nobody", function () {
          const row = after.body.failures.rows.filter(function (one) {
            return one.door === "SCIM HTTP Basic";
          })[0];
          assert.ok(/^digest /.test(row.name), JSON.stringify(row));
          assert.ok(row.prefix, JSON.stringify(row));
          assert.ok(row.errorCode, JSON.stringify(row));
        });
  check("and the typed name is nowhere in the answer", function () {
    assert.ok(after.text.indexOf(typed) < 0, "the name is in the view");
  });
  log.info("  (failures held in the database: " +
           after.body.failures.store.database + ")");
  log.debug("Leaving theFailureHistory().");
}

async function signInsAreAssessed(_consoleClient) {
  log.debug("Entering signInsAreAssessed().");
  log.info("=== 7. sign-ins are assessed and decided on (#62 P2, P3) ===");
  const found = await until("the console sign-in's assessment",
                            async function () {
    const r = await api("GET", "/admin-api/risk");
    const rows = (r.body.assessments && r.body.assessments.rows) || [];
    return rows.length ? r.body : null;
  });
  check("the console sign-in above was assessed, the issuance policy's " +
        "decision is written on it, and its standing kept", function () {
          const a = found.assessments.rows[0];
          // permit (or, in development, `observe:` what a risk rule would
          // have done); `observe` alone for a door assessed after the fact.
          assert.ok(/^(permit|observe)/.test(String(a.decision)),
                    JSON.stringify(a));
          assert.ok(a.level, JSON.stringify(a));
          assert.ok(found.subjects.length > 0, JSON.stringify(found.subjects));
          // Each person named by username as well as by subject.
          assert.ok(a.username, JSON.stringify(a));
          assert.ok(found.subjects.every(function (p) {
            return typeof p.username === 'string';
          }), JSON.stringify(found.subjects));
        });
  // Both lists are paged, each on a parameter of its own with `per` shared
  // (2026-09-26): one row a page, and the second page of each asked for.
  const paged = await api("GET", "/admin-api/risk?per=1&assessmentsPage=2" +
                          "&subjectsPage=2");
  check("the assessments and the standings are paged, each on its own " +
        "parameter, clamped past the end", function () {
          const b = paged.body;
          const a = b.assessmentsPaging;
          const s = b.subjectsPaging;
          assert.ok(a && s, JSON.stringify(Object.keys(b)));
          assert.strictEqual(a.perPage, 1, JSON.stringify(a));
          assert.strictEqual(s.perPage, 1, JSON.stringify(s));
          assert.ok(b.assessments.rows.length <= 1 &&
                    b.subjects.length <= 1, JSON.stringify(b.subjects));
          assert.strictEqual(a.total, b.assessments.total, JSON.stringify(a));
          // Asked for page 2: page 2, or page 1 when there is only one.
          assert.strictEqual(a.page, Math.min(2, a.pages), JSON.stringify(a));
          assert.strictEqual(s.page, Math.min(2, s.pages), JSON.stringify(s));
          assert.ok(s.total >= 1 && b.subjects.length === 1,
                    JSON.stringify(s));
        });
  log.debug("Leaving signInsAreAssessed().");
}

// The values of a count table, added up.
function sumOf(table) {
  log.debug("Entering sumOf().");
  log.debug("Leaving sumOf().");
  return Object.keys(table || {}).reduce(function (s, k) {
    return s + Number(table[k]);
  }, 0);
}

async function theScoringMeasured(consoleClient) {
  log.debug("Entering theScoringMeasured().");
  log.info("=== 8. the scoring measured ===");
  const r = await api("GET", "/admin-api/risk/metrics?window=24h");
  check("GET /admin-api/risk/metrics answers the window, the signals with " +
        "their factors, and this process", function () {
          assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
          assert.strictEqual(r.body.window, "24h", JSON.stringify(r.body));
          assert.ok(Array.isArray(r.body.signals) &&
                    r.body.signals.every(function (s) {
                      return typeof s.factor === "number" &&
                             typeof s.fired === "number";
                    }), JSON.stringify(r.body.signals));
          assert.ok(r.body.process &&
                    typeof r.body.process.assessed === "number",
                    JSON.stringify(r.body.process));
        });
  check("and what this process screened against the breached passwords",
        function () {
          const b = r.body.process.breachedPasswords;
          assert.ok(b && typeof b.enabled === "boolean", JSON.stringify(b));
          ["screened", "breached", "unanswered", "fromCache"]
            .forEach(function (k) {
              assert.ok(Number.isInteger(b[k]) && b[k] >= 0,
                        k + ": " + JSON.stringify(b));
            });
        });
  const a = r.body.assessments;
  check("its counts by level, by score band and per bucket each add up to " +
        "the total", function () {
          assert.strictEqual(sumOf(a.byLevel), a.total, JSON.stringify(a));
          assert.strictEqual(sumOf(a.byBand), a.total, JSON.stringify(a));
          assert.strictEqual(a.series.reduce(function (s, b) {
            return s + b.total;
          }, 0), a.total, JSON.stringify(a.series));
        });
  check("and it counts the console sign-in this job made", function () {
    assert.ok(a.total >= 1 && a.subjects >= 1, JSON.stringify(a));
  });
  const page = await consoleClient.get("/admin/risk-scoring?window=24h");
  check("Monitoring → Risk Scoring is drawn, with its timeline and signals",
        function () {
          assert.strictEqual(page.status, HttpStatus.OK, page.text.slice(0,
            300));
          assert.ok(page.text.indexOf('id="risk-timeline"') >= 0 &&
                    page.text.indexOf('id="risk-signals"') >= 0,
                    "no timeline or signals table on the page");
        });
  log.debug("Leaving theScoringMeasured().");
}

async function theBadge(consoleClient, admin) {
  log.debug("Entering theBadge().");
  log.info("=== 9. the risk badge on a user page ===");
  const r = await api("GET", "/admin-api/users?user=" +
                      encodeURIComponent(admin));
  check("/admin-api/users?user= carries the person's current standing",
        function () {
          assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
          assert.ok(r.body.risk && r.body.risk.level,
                    JSON.stringify(r.body.risk));
        });
  const page = await consoleClient.get("/admin/users?user=" +
                                       encodeURIComponent(admin));
  check("and their Directory → Users page opens with it, in its level's " +
        "colour", function () {
          assert.strictEqual(page.status, HttpStatus.OK, page.text.slice(0,
            300));
          // The level's colours are its class (`risk-badge rb-HIGH`), not
          // a style attribute, since the console allows no inline style.
          const at = page.text.indexOf('class="risk-badge rb-' +
                                       r.body.risk.level + '"');
          assert.ok(at >= 0, "no " + r.body.risk.level +
                    " risk badge on the page");
          assert.ok(page.text.indexOf(">" + r.body.risk.level + "<", at) > 0,
                    "the badge does not name " + r.body.risk.level);
        });
  log.debug("Leaving theBadge().");
}

// WHAT THIS JOB FOUND IS WHAT IT LEAVES (#311). Every version this job
// imports into the default realm becomes ACTIVE, and on a shared environment
// that replaced the operator's own list for good — the next run's
// sts_admin_risk was then refused by the shrink guard against a suite
// version. So the active version of each dataset this job touches is read
// before it starts and made active again when it ends, pass or fail.
// deploy/aws/reset-environment.js is the backstop for a job that is killed.
async function activeVersions(datasets) {
  log.debug("Entering activeVersions().");
  const r = await call("GET", base + "/admin-api/risk");
  const found = {};
  ((r.body && r.body.datasets) || []).forEach(function (d) {
    if (datasets.indexOf(d.dataset) >= 0) {
      found[d.dataset] = String(d.activeVersion || "");
      found[d.dataset + "@realm"] = String(d.realm || "default");
    }
  });
  log.debug("Leaving activeVersions().");
  return found;
}

async function putBack(saved) {
  log.debug("Entering putBack().");
  const datasets = Object.keys(saved).filter(function (k) {
    return k.indexOf("@realm") < 0;
  });
  const now = await activeVersions(datasets);
  for (const dataset of datasets) {
    const was = saved[dataset];
    if (!was || now[dataset] === was) {
      continue;
    }
    const r = await call("POST", base + "/admin-api/risk/activate",
                         { headers: { "Content-Type": "application/json" },
                           body: JSON.stringify({
                             dataset: dataset, version: was,
                             // Versions are held per realm; an activate naming
                             // none looks in realm '' and finds nothing.
                             realm: saved[dataset + "@realm"] || "default" }) });
    log.info("put " + dataset + " back to " + was + " (it was " +
             (now[dataset] || "none") + "): " + r.status);
  }
  log.debug("Leaving putBack().");
}

async function main() {
  log.debug("Entering main().");
  const admin = "risk-admin-" + STAMP;
  // The static console's sign-in (#446): a client of the operations its
  // pages are drawn from, which also leaves this job's sign-in assessed.
  const consoleClient = await signin.signInToTheConsole(base, admin, log,
                                                        { grant: "write" });
  const saved = await activeVersions([DATASET, "iplist.reputation"]);
  try {
    await theView(consoleClient);
    await importAndLookUp();
    await aVersionIsVerified();
    await aSecondVersionThenRollback();
    await ruleSeven();
    await theTermsAreAccepted();
    await theFailureHistory();
    await signInsAreAssessed(consoleClient);
    await theScoringMeasured(consoleClient);
    await theBadge(consoleClient, admin);
  } finally {
    await putBack(saved);
  }
  log.info("sts_admin_risk: " + checks + " check(s) passed.");
  log.debug("Leaving main().");
}

main().catch(function (e) {
  log.error("sts_admin_risk FAILED: " + ((e && e.stack) || e));
  process.exit(1);
});
