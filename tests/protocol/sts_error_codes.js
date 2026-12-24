// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_error_codes.js
//
// ===========================================================================
// THE ERROR-CODE TABLE, `GET /admin-api/error-codes` (#444, D23), in one
// throwaway realm it leaves behind:
//
//   1. the whole table, page by page: every code once, the counts of the
//      subsystems adding up to it, and none of them empty of a meaning;
//   2. the filters: one subsystem in either case, a word of a summary, a
//      whole code, and nothing for what no row holds;
//   3. what this realm's audit log has seen: a refusal made three times is
//      three more on its code, `seen=1` lists it, and a page asked for past
//      the last one is the last one.
//
// `local: true` (tests/protocol/MANIFEST.js): this repository's own API.
// ===========================================================================

const assert = require("assert");
const bunyan = require("bunyan");
const HttpStatus = require('../../common/http_status');
const names = require("./random_username.js");

const log = bunyan.createLogger({ name: "sts_error_codes",
                                  level: process.env.LOG_LEVEL || "info" });

const stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
const base = String(process.env.OID4VCI_ISSUER_URL ||
                    stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const REALM = ("codes-" + names.runStamp()).toLowerCase()
  .replace(/[^a-z0-9-]/g, "").slice(0, 31);
const api = base + "/realm/" + REALM + "/admin-api";
const REFUSALS = 3;
const PER_PAGE = 300;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

async function send(method, url, payload) {
  log.debug("Entering send(). " + method + " " + url);
  const options = { method: method, signal: AbortSignal.timeout(60000) };
  if (payload !== undefined) {
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(payload);
  }
  const r = await fetch(url, options);
  const text = await r.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in send(): " + ((e && e.message) || e));
  }
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, body: body, text: text };
}

async function codes(query) {
  log.debug("Entering codes(). " + query);
  const r = await send("GET", api + "/error-codes?" + query);
  assert.strictEqual(r.status, HttpStatus.OK, "GET /error-codes?" + query +
                     " answered " + r.status + " " + r.text.slice(0, 300));
  log.debug("Leaving codes().");
  return r.body;
}

async function wholeTable() {
  log.debug("Entering wholeTable().");
  const first = await codes("per=" + PER_PAGE);
  let rows = first.codes;
  for (let page = 2; page <= first.pages; page += 1) {
    const more = await codes("per=" + PER_PAGE + "&page=" + page);
    assert.strictEqual(more.page, page);
    rows = rows.concat(more.codes);
  }
  check("the pages together hold every registered code once", function () {
    assert.strictEqual(rows.length, first.registered);
    assert.strictEqual(new Set(rows.map(function (r) {
      return r.code;
    })).size, first.registered);
    assert.strictEqual(first.matched, first.registered);
    assert.strictEqual(first.shown, first.codes.length);
    assert.strictEqual(rows.filter(function (r) {
      return r.retired;
    }).length, first.retired);
  });
  check("every code says what happened and stands under its subsystem",
        function () {
          rows.forEach(function (r) {
            assert.ok(r.summary, r.code + " has no meaning");
            assert.ok(r.code.indexOf("STS-" + r.subsystem + "-") === 0,
                      r.code + " is under " + r.subsystem);
          });
        });
  check("the subsystems' counts add up to the table", function () {
    assert.strictEqual(first.subsystemCount, first.subsystems.length);
    first.subsystems.forEach(function (s) {
      assert.strictEqual(s.prefix, "STS-" + s.id);
      assert.strictEqual(s.codes, rows.filter(function (r) {
        return r.subsystem === s.id;
      }).length, s.id);
    });
  });
  const last = await codes("per=" + PER_PAGE + "&page=99999");
  check("a page past the last is the last", function () {
    assert.strictEqual(last.page, first.pages);
    assert.strictEqual(last.paging.page, first.pages);
    assert.strictEqual(last.lastRow, first.registered);
  });
  log.debug("Leaving wholeTable().");
  return rows;
}

async function filters(rows) {
  log.debug("Entering filters().");
  const ldap = rows.filter(function (r) {
    return r.subsystem === "LDAP";
  });
  const upper = await codes("per=" + PER_PAGE + "&subsystem=LDAP");
  const lower = await codes("per=" + PER_PAGE + "&subsystem=ldap");
  check("one subsystem is its own codes, whatever the case", function () {
    assert.strictEqual(upper.matched, ldap.length);
    assert.deepStrictEqual(lower.codes, upper.codes);
    assert.strictEqual(lower.filter.subsystem, "LDAP");
  });
  const one = ldap[0];
  const named = await codes("q=" + one.code.toLowerCase());
  check("a code pasted into the box is found", function () {
    assert.ok(named.codes.some(function (r) {
      return r.code === one.code;
    }));
  });
  const none = await codes("q=no-such-words-" + REALM);
  check("what no row holds is an empty first page", function () {
    assert.deepStrictEqual([none.matched, none.shown, none.page, none.pages,
                            none.firstRow, none.lastRow],
                           [0, 0, 1, 1, 0, 0]);
  });
  log.debug("Leaving filters().");
}

async function sightings() {
  log.debug("Entering sightings().");
  const refuse = async function () {
    log.debug("Entering refuse().");
    const r = await send("POST", api + "/groups/no-such-action", {});
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.text);
    log.debug("Leaving refuse().");
  };
  await refuse();
  const audit = await send("GET", api + "/audit?per=50");
  assert.strictEqual(audit.status, HttpStatus.OK, audit.text.slice(0, 300));
  const row = (audit.body.events || audit.body.rows || []).find(function (r) {
    return r.errorCode;
  });
  assert.ok(row, "the refusal is on the audit log with its code");
  const seenOf = async function () {
    log.debug("Entering seenOf().");
    const view = await codes("seen=1&q=" + row.errorCode);
    const found = view.codes.find(function (r) {
      return r.code === row.errorCode;
    });
    log.debug("Leaving seenOf().");
    return found ? found.seen : 0;
  };
  const before = await seenOf();
  for (let i = 0; i < REFUSALS; i += 1) {
    await refuse();
  }
  const after = await seenOf();
  check("a refusal made " + REFUSALS + " times is " + REFUSALS + " more on " +
        row.errorCode, function () {
    assert.ok(before >= 1, "the first was not counted");
    assert.strictEqual(after - before, REFUSALS);
  });
  const seen = await codes("per=" + PER_PAGE + "&seen=true");
  check("only what was seen is listed, and it adds up", function () {
    assert.strictEqual(seen.filter.seen, true);
    const listed = seen.codes.reduce(function (sum, r) {
      assert.ok(r.seen > 0 && r.lastSeenAt > 0, r.code);
      return sum + r.seen;
    }, 0);
    const unknown = seen.unregisteredSeen.reduce(function (sum, r) {
      return sum + r.seen;
    }, 0);
    assert.strictEqual(listed + unknown, seen.auditRowsWithCode);
    assert.strictEqual(seen.matched + seen.unregisteredSeen.length,
                       seen.distinctCodesSeen);
    assert.ok(seen.auditRowsHeld >= seen.auditRowsWithCode);
  });
  log.debug("Leaving sightings().");
}

async function test() {
  log.debug("Entering test().");
  const made = await send("POST", base + "/admin-api/realms/create",
                          { id: REALM, name: REALM,
                            domain: REALM + ".example.net" });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 300));
  const rows = await wholeTable();
  await filters(rows);
  await sightings();
  if (process.env.STS_TEST_REMOVE_REALMS === "1") {
    const gone = await send("POST", base + "/admin-api/realms/remove",
                            { id: REALM, realm: REALM, confirm: REALM });
    log.info("the realm's removal answered " + gone.status);
  }
  log.info(checks + " checks passed.");
  log.debug("Leaving test().");
}

test().catch(function (e) {
  log.error("sts_error_codes failed: " + ((e && e.stack) || e));
  process.exitCode = 1;
});
