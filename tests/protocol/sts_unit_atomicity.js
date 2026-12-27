// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_unit_atomicity.js
//
// ---------------------------------------------------------------------------
// AN OPERATION IS SEEN WHOLE OR NOT AT ALL, FROM EITHER NODE, ASKED OVER THE
// WIRE (#1590 P6, rcbj's decision of 2026-12-14).
//
// The in-process files hold the units themselves: a failure part way rolls
// every write back (`tests/unit_atomicity.js`, `tests/write_scope.js`), a send
// leaves only once its operation commits (`tests/unit_outbox.js`), a flush's
// realms, settings and directory are one transaction
// (`tests/flush_one_transaction.js`), a lost COMMIT is resolved by reading
// (`tests/commit_outcome.js`) and a page of the change log ends where its
// transactions end (`tests/replication_txn_groups.js`). WHAT THIS JOB ADDS
// IS THE VIEW FROM OUTSIDE, which no in-process file has: the running service,
// on one node or two, through `/admin-api` only.
//
// It was designed to make an operation fail part way by answering it badly
// from `tests/peer`. That cannot work since P6 part 1, because nothing an
// operation sends leaves before it commits, and a fault-injection setting in
// the product would be test code shipped to every deployment (rcbj, 12-14:
// no fault hook). So it asks only what can be asked of a correct service:
//
//   A. A REALM CREATED WITH ITS OVERRIDES AND ITS SEEDED DIRECTORY IS WHOLE
//      AT THE OTHER NODE. At node A the realm is created; node B is asked
//      until it knows the realm, and then until its groups, its
//      applications and its overrides are A's. Every sighting at B of the
//      realm with less than that is COUNTED AND LOGGED, not failed: rows of
//      one page are still applied one at a time with a read between them, so
//      until "a page is applied in one turn" lands (#2931) a request
//      can land between the realm's row and its entries. SO A IS A
//      LIVENESS CHECK until then. What IS failed is a realm at B that never
//      becomes whole, or one holding a group or an application A still
//      does not hold when asked again.
//   B. A REFUSED FIELD-GRID SAVE CHANGES NOTHING, AT EITHER NODE. A person's
//      tab save that sets `title` and gives two values to an attribute
//      that holds one is refused with nothing changed; A still answers the old
//      title, and B — asked only after a LATER save has reached it, so it is
//      past the refused one — never shows the refused title.
//      And the entry was not WRITTEN: its modifyTimestamp is held across
//      the refusal, which a by-hand put-back (#1555, before P7's
//      savepoints) moves, though it leaves the same title.
//
// The third check rcbj named, a send queued by a refused operation never
// reaching the other party, is step 3 of `sts_scim_client.js`, which already
// has a party at the other end (another realm's own /scim/v2); tests/peer has
// no SCIM door.
//
// The nodes are STS_TEST_NODE_URLS (as `sts_cluster_single_use.js` reads
// it): comma-separated base URLs, each reaching one node. Unset, both "nodes"
// are the job's own base — the balancer in `cluster` with a new connection
// per request, or one node twice. IN THE `cells` MODE (STS_TEST_CELL_A_URL
// set) section A is not asserted: a realm's seeded directory is written in
// the cell that created it, and what another cell lists of it is the cells
// design's question, not this one's. Section B runs at cell A only.
//
// Its realm is removed at the end only under STS_TEST_REMOVE_REALMS=1.
//
// OWNED HERE (local: true): this repository's own `/admin-api`.
// ---------------------------------------------------------------------------

const assert = require("assert");
const names = require("./random_username.js");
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
var log = bunyan.createLogger({ name: "sts_unit_atomicity",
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
const CELLS = Boolean(process.env.STS_TEST_CELL_A_URL);
const NODE_A = CELLS
  ? String(process.env.STS_TEST_CELL_A_URL).replace(/\/+$/, "")
  : NODES[0] || base;
const NODE_B = NODES[1] || NODES[0] || base;
const STAMP = names.runStamp();
const REALM = ("unit-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
  .slice(0, 31);
const PERSON = ("unit" + STAMP).toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(0, 30);
// How long a node is given to catch up, and how often it is asked.
const WAIT_MS = Number(process.env.STS_UNIT_ATOMICITY_WAIT_MS || 120000);
const ASK_EVERY_MS = 100;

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

async function call(method, url, payload) {
  log.debug("Entering call(). " + method + " " + url);
  const r = await fetch(url, {
    method: method,
    headers: { "Content-Type": "application/json",
               Accept: "application/json" },
    body: payload === undefined ? undefined : JSON.stringify(payload) });
  const raw = await r.text();
  let body = null;
  try {
    body = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in call(): " + ((e && e.message) || e));
    // Not JSON; the caller reads `raw`.
    body = null;
  }
  log.debug("Leaving call(). " + r.status);
  return { status: r.status, body: body, raw: raw };
}

async function ok(method, url, payload, what) {
  log.debug("Entering ok().");
  const r = await call(method, url, payload);
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok !== false,
            what + ": " + r.status + " " + r.raw.slice(0, 400));
  log.debug("Leaving ok().");
  return r.body;
}

function api(node) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return node + "/realm/" + REALM + "/admin-api";
}

// Every `dn` in an answer, sorted: what a list of groups or applications
// names, whatever else each row carries (counts and timestamps differ
// between nodes and say nothing about whether the realm is whole).
function dnsOf(body) {
  log.debug("Entering dnsOf().");
  const out = [];
  const walk = function (value) {
    if (Array.isArray(value)) {
      value.forEach(walk);
    } else if (value && typeof value === "object") {
      Object.keys(value).forEach(function (key) {
        if (key === "dn" && typeof value[key] === "string") {
          out.push(value[key].toLowerCase());
        } else {
          walk(value[key]);
        }
      });
    }
  };
  walk(body);
  out.sort();
  log.debug("Leaving dnsOf(). " + out.length);
  return out;
}

// What a node holds of the realm: null while it does not know it.
async function realmAt(node) {
  log.debug("Entering realmAt().");
  // A page of 300, the cap: a new realm's seeded directory is far smaller.
  const groups = await call("GET", api(node) + "/groups?per=300");
  if (groups.status !== HttpStatus.OK || !groups.body) {
    log.debug("Leaving realmAt(). Not known. " + groups.status);
    return null;
  }
  const apps = await call("GET", api(node) + "/applications?per=300");
  const known = await call("GET", node + "/admin-api/realms");
  const row = ((known.body && known.body.realms) || []).filter(function (r) {
    return r && r.id === REALM;
  })[0] || null;
  // The settings the realm sets, as the realms list draws them: strings.
  const settings = {};
  ((row && row.settings) || []).forEach(function (one) {
    settings[one.key] = String(one.value);
  });
  log.debug("Leaving realmAt().");
  return { groups: dnsOf(groups.body),
           applications: apps.status === HttpStatus.OK
             ? dnsOf(apps.body) : null,
           settings: settings };
}

function missing(whole, seen) {
  log.debug("Entering missing().");
  const out = whole.filter(function (one) {
    return seen.indexOf(one) < 0;
  });
  log.debug("Leaving missing(). " + out.length);
  return out;
}

async function sectionA() {
  log.debug("Entering sectionA().");
  log.info("=== A. a realm created at node A is whole at node B (" +
           NODE_A + " then " + NODE_B + ") ===");
  await ok("POST", NODE_A + "/admin-api/realms/create",
           { id: REALM, domain: REALM + ".example.net",
             name: "Units " + STAMP,
             overrides: { "global.mode": "development",
                          "risk.assessSignIns": false } },
           "created " + REALM + " at node A");
  const whole = await realmAt(NODE_A);
  check("A. node A holds the realm it created, with groups, " +
        "applications and the override it was created with", function () {
    assert.ok(whole && whole.groups.length > 0 && whole.applications &&
              whole.settings["risk.assessSignIns"] !== undefined,
              JSON.stringify(whole));
  });
  if (CELLS) {
    log.warn("  [skip] section A at node B — cells mode: a realm's seeded " +
             "directory is its creating cell's");
    log.debug("Leaving sectionA(). Cells.");
    return;
  }
  const until = Date.now() + WAIT_MS;
  let partial = 0;
  let last = null;
  let seenWhole = null;
  while (Date.now() < until) {
    last = await realmAt(NODE_B);
    if (last) {
      let extraGroups = missing(last.groups, whole.groups);
      let extraApps = missing(last.applications || [], whole.applications);
      if (extraGroups.length || extraApps.length) {
        // A's snapshot was taken once, right after the create; something
        // seeded after it is A's too. Only what A STILL lacks fails.
        const again = await realmAt(NODE_A);
        extraGroups = missing(extraGroups, (again && again.groups) || []);
        extraApps = missing(extraApps,
                            (again && again.applications) || []);
        if (again) {
          whole.groups = again.groups;
          whole.applications = again.applications || whole.applications;
        }
      }
      assert.ok(extraGroups.length === 0 && extraApps.length === 0,
                "node B holds what node A does not: " +
                JSON.stringify({ groups: extraGroups,
                                 applications: extraApps }));
      const lacks = missing(whole.groups, last.groups).length +
        missing(whole.applications, last.applications || []).length +
        (last.applications ? 0 : 1) +
        (last.settings["risk.assessSignIns"] ===
         whole.settings["risk.assessSignIns"] ? 0 : 1);
      if (lacks === 0) {
        seenWhole = last;
        break;
      }
      partial += 1;
      log.info("  node B knows the realm and lacks " + lacks +
               " of it (sighting " + partial + ")");
    }
    await sleep(ASK_EVERY_MS);
  }
  check("A. node B holds the realm whole: its groups, its applications " +
        "and its overrides", function () {
    assert.ok(seenWhole, "after " + (WAIT_MS / 1000) + "s node B holds " +
              JSON.stringify(last).slice(0, 2000));
  });
  // A LIVENESS CHECK UNTIL #2931: a partial sighting is counted, not
  // failed, until a page of the change log is applied in one turn.
  log.info("  partial sightings at node B before it was whole: " + partial +
           " (counted, not failed, until #2931 applies a page in one turn)");
  log.debug("Leaving sectionA().");
}

// The person's current value of one attribute at a node, as the editor
// lists it: null while the node does not know the person.
async function attributeAt(node, name) {
  log.debug("Entering attributeAt(). " + name);
  const r = await call("GET", api(node) + "/users?user=" +
                       encodeURIComponent(PERSON));
  const rows = (r.body && r.body.attributeEditor &&
                r.body.attributeEditor.attributes) || null;
  if (r.status !== HttpStatus.OK || !rows) {
    log.debug("Leaving attributeAt(). Not known.");
    return null;
  }
  const row = rows.filter(function (one) {
    return one.name === name;
  })[0];
  log.debug("Leaving attributeAt().");
  return { values: row ? row.values.map(String) : [], rows: rows };
}

// The person's modifyTimestamp at a node, as the console's directory view
// draws it: '' while the node does not know the person.
async function modifiedAt(node) {
  log.debug("Entering modifiedAt().");
  const r = await call("GET", api(node) + "/users?user=" +
                       encodeURIComponent(PERSON));
  const entry = r.body && r.body.ldap && r.body.ldap.entry;
  const stamp = entry && entry.attributes &&
    [].concat(entry.attributes.modifyTimestamp || [])[0];
  log.debug("Leaving modifiedAt().");
  return String(stamp || "");
}

async function waitAt(node, name, value, what) {
  log.debug("Entering waitAt(). " + name);
  const until = Date.now() + WAIT_MS;
  let last = null;
  while (Date.now() < until) {
    last = await attributeAt(node, name);
    if (last && last.values.indexOf(value) >= 0) {
      log.debug("Leaving waitAt(). Seen.");
      return last;
    }
    await sleep(ASK_EVERY_MS * 5);
  }
  log.debug("Leaving waitAt(). Timed out.");
  throw new Error("waited " + (WAIT_MS / 1000) + "s for " + what + "; " +
                  "the node holds " + JSON.stringify(last && last.values));
}

async function sectionB() {
  log.debug("Entering sectionB().");
  // IN CELLS MODE B RUNS AT CELL A ONLY (the header): the person is homed
  // in the cell that made it, and "the other node" is the same cell.
  const OTHER = CELLS ? NODE_A : NODE_B;
  log.info("=== B. a refused field-grid save changes nothing, at either " +
           "node ===");
  const before = "Before " + STAMP;
  const refused = "Refused " + STAMP;
  const after = "After " + STAMP;
  await ok("POST", api(NODE_A) + "/users/create", {
    username: PERSON, invent: false,
    attributes: { givenName: "Unit", sn: PERSON, title: before,
                  mail: PERSON + "@" + REALM + ".example.net" } },
    "created " + PERSON + " at node A");
  const editor = await waitAt(NODE_A, "title", before,
                              "the title at node A");
  // THE REFUSAL: two values for an attribute that holds one. Every
  // attribute the editor lists may be editable (a development realm's
  // are), so "not edited here" is not a refusal a job can count on.
  const single = editor.rows.filter(function (one) {
    return one.editable === true && one.multi === false &&
      ["title", "mail", "uid", "cn", "sn", "givenName"]
        .indexOf(one.name) < 0;
  })[0];
  check("B. the editor lists an attribute that holds one value",
        function () {
    assert.ok(single, JSON.stringify(editor.rows.map(function (one) {
      return one.name + ":" + one.editable + ":" + one.multi;
    })));
  });
  // The marker of section B's later save: an attribute the editor edits
  // that the refused save does not touch, `employeeType` where it is listed.
  const marks = editor.rows.filter(function (one) {
    return one.editable === true && one.name !== "title" &&
      one.name !== single.name &&
      ["mail", "uid", "cn", "sn", "givenName"].indexOf(one.name) < 0;
  });
  const mark = marks.filter(function (one) {
    return one.name === "employeeType";
  })[0] || marks[0];
  check("B. the editor lists an attribute to mark a later save with",
        function () {
    assert.ok(mark, JSON.stringify(editor.rows.map(function (one) {
      return one.name + ":" + one.editable;
    })));
  });
  await waitAt(OTHER, "title", before, "the person at node B");

  // THE ENTRY'S modifyTimestamp IS HELD ACROSS THE REFUSAL (the review
  // of #2930). Final states alone pass on a build without P7's savepoints,
  // because #1555's put-back writes the old title back by hand before the
  // 400: two writes, and the entry's modifyTimestamp moves. A savepoint
  // puts the image back, timestamp included. The stamp has a resolution
  // of one second, so the refused save is sent in a later second than the
  // last write.
  const stampBefore = await modifiedAt(NODE_A);
  await sleep(1100);
  const fields = { title: refused };
  fields[single.name] = ["refused-1-" + STAMP, "refused-2-" + STAMP];
  const r = await call("POST", api(NODE_A) + "/users/update-fields",
                       { user: PERSON, fields: fields });
  check("B. the save that sets title and two values of " + single.name +
        " is refused with nothing changed", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.raw.slice(0, 600));
    assert.ok(r.body && r.body.ok === false &&
              (r.body.changed || []).length === 0, r.raw.slice(0, 600));
  });
  const atA = await attributeAt(NODE_A, "title");
  check("B. node A still holds the old title", function () {
    assert.deepStrictEqual(atA.values, [before], JSON.stringify(atA.values));
  });
  const stampAfter = await modifiedAt(NODE_A);
  check("B. and the entry was not written at all: its modifyTimestamp " +
        "is the one before the refused save", function () {
    assert.ok(stampBefore && stampAfter === stampBefore,
              JSON.stringify({ before: stampBefore, after: stampAfter }));
  });

  // A LATER SAVE IS THE MARKER: once B holds it, B is past the refused one,
  // so the title B holds then is what the refused save left there.
  const later = {};
  later[mark.name] = after;
  await ok("POST", api(NODE_A) + "/users/update-fields",
           { user: PERSON, fields: later },
           "a later save of " + mark.name + " at node A");
  await waitAt(OTHER, mark.name, after, "the later save at node B");
  const atB = await attributeAt(OTHER, "title");
  check("B. node B, past the refused save, holds the old title", function () {
    assert.deepStrictEqual(atB.values, [before], JSON.stringify(atB.values));
  });
  log.debug("Leaving sectionB().");
}

async function test() {
  log.debug("Entering test().");
  await sectionA();
  await sectionB();
  log.info(checks + " checks passed.");
  log.debug("Leaving test().");
}

// THE REALM THIS JOB MADE, REMOVED AT ITS END ONLY WHEN ASKED
// (STS_TEST_REMOVE_REALMS=1), as `sts_cluster_single_use.js` does: no job
// removes a realm on a shared run (tests/CLAUDE.md).
async function removeRealm() {
  log.debug("Entering removeRealm().");
  if (process.env.STS_TEST_REMOVE_REALMS !== "1") {
    log.debug("Leaving removeRealm(). Not asked.");
    return;
  }
  try {
    const r = await call("POST", base + "/admin-api/realms/remove",
                         { id: REALM });
    log.info("removed the realm " + REALM + ": " + r.status);
  } catch (e) {
    log.debug("Caught in removeRealm(): " + ((e && e.message) || e));
    // A realm left behind is litter, not a failure of what was tested.
    log.warn("could not remove the realm " + REALM);
  }
  log.debug("Leaving removeRealm().");
}

test().finally(removeRealm).then(function () {
  log.info("Test completed successfully.");
}).catch(function (e) {
  // fetch() says only "fetch failed"; what failed is its `cause` (a
  // reset, a refused connection, a certificate), which #3019 needed.
  const cause = e && e.cause;
  log.error("sts_unit_atomicity FAILED: " + ((e && e.stack) || e) +
            (cause ? " (cause: " + (cause.code || "") + " " +
                     (cause.message || cause) + ")" : ""));
  process.exit(1);
});
