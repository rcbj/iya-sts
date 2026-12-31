// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ldap_application_flags.js
//
// ---------------------------------------------------------------------------
// AN APPLICATION'S TRUE-OR-FALSE ATTRIBUTE, WRITTEN OVER THE DIRECTORY'S OWN
// SOCKET (#3619).
//
// In a development realm of its own, bound as its administrator, for every
// field the management API calls a boolean
// (`GET /admin-api/applications/new`), over 389:
//
//   1. an add and a modify carrying a value that is neither are 19
//      (constraintViolation), with STS-REG-0394 in the realm's audit log and
//      no code in the answer, and nothing is stored;
//   2. `true` in lower case is stored as written;
//   3. an add of a second value is 19 and leaves the first;
//   4. a replace with nothing clears it;
//   5. `POST /admin-api/applications/set` refuses the same wrong value (400).
//
// An entry that already HOLDS a wrong value stays in process
// (`tests/application_flag_grammar.js`): no door of a running service stores
// one to begin from.
//
// OWNED HERE (local: true). It needs LDAP reachable as `sts_ldap_rules.js`
// does. The realm is left behind, or removed with STS_TEST_REMOVE_REALMS=1.
// ---------------------------------------------------------------------------
const assert = require("assert");
const { Command, Option } = require("commander");
const ldapjs = require("ldapjs");
const names = require("./random_username.js");
const HttpStatus = require('../../common/http_status');

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_ldap_application_flags",
  level: process.env.LOG_LEVEL || "info" });

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = process.env.OID4VCI_ISSUER_URL || stsUrl.replace(/\/sts\/?$/, "");
base = String(base).replace(/\/+$/, "");

const STAMP = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(-12);
const REALM = "laf" + STAMP;
const API = base + "/realm/" + REALM + "/admin-api";
const CODE = "STS-REG-0394";
const CONSTRAINT_VIOLATION = 19;
const WRONG = "maybe";
const FLOOR_FLAGS = 40;
const ADMIN = "laf-admin-" + STAMP;

function ldapUrl() {
  log.debug("Entering ldapUrl().");
  log.debug("Leaving ldapUrl().");
  return process.env.STS_LDAP_URL ||
    ("ldap://" + new URL(base).hostname + ":" +
     (process.env.STS_LDAP_PORT || 389));
}

async function call(method, url, body) {
  log.debug("Entering call(). " + method + " " + url);
  const r = await fetch(url, { method: method, redirect: "manual",
    headers: { "Content-Type": "application/json" },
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

// One LDAP operation's result code and text, 0 for success.
function settle(fn) {
  log.debug("Entering settle().");
  log.debug("Leaving settle().");
  return new Promise(function (resolve) {
    fn(function (e) {
      resolve({ code: e ? e.code : 0,
                text: e ? String(e.message) + " " +
                          String(e.diagnosticMessage || "") : "" });
    });
  });
}

function modify(client, dn, operation, type, values) {
  log.debug("Entering modify(). " + operation + " " + type);
  log.debug("Leaving modify().");
  return settle(function (done) {
    client.modify(dn, [new ldapjs.Change({ operation: operation,
      modification: new ldapjs.Attribute({ type: type, values: values }) })],
      done);
  });
}

// `entry` with [type, value] rows after its own, which may name an attribute
// again.
function addRows(client, dn, entry, rows) {
  log.debug("Entering addRows(). " + dn);
  log.debug("Leaving addRows().");
  return settle(function (done) {
    client.add(dn, Object.entries(entry).concat(rows).map(function (one) {
      return new ldapjs.Attribute({ type: one[0],
                                    values: [].concat(one[1]) });
    }), done);
  });
}

// The values `dn` holds of `type`, or null when there is no such entry.
function held(client, dn, type) {
  log.debug("Entering held(). " + type);
  log.debug("Leaving held().");
  return new Promise(function (resolve, reject) {
    let found = null;
    client.search(dn, { scope: "base", filter: "(objectClass=*)" },
                  function (e, res) {
      if (e) {
        reject(e);
        return;
      }
      res.on("searchEntry", function (entry) {
        const row = (entry.pojo || entry).attributes.filter(function (a) {
          return String(a.type).toLowerCase() === type.toLowerCase();
        })[0];
        found = row ? [].concat(row.values).map(String) : [];
      });
      res.on("error", function (err) {
        if (err.code === 32) {
          resolve(null);
        } else {
          reject(err);
        }
      });
      res.on("end", function () {
        resolve(found);
      });
    });
  });
}

async function oneFlag(client, flag, index, applicationsDn) {
  log.debug("Entering oneFlag(). " + flag);
  const entry = function (name, value) {
    log.debug("Entering entry().");
    log.debug("Leaving entry().");
    return { objectClass: ["top", "applicationProcess"], cn: name,
             appIdentifier: name, [flag]: value };
  };
  const badName = "laf-bad-" + index + "-" + STAMP;
  const badDn = "cn=" + badName + "," + applicationsDn;
  let r = await settle(function (done) {
    client.add(badDn, entry(badName, WRONG), done);
  });
  assert.strictEqual(r.code, CONSTRAINT_VIOLATION, flag + " on an add: " +
                     r.code + " " + r.text);
  // An empty value is a value: the one read would be it, not TRUE.
  const pair = await settle(function (done) {
    client.add(badDn, entry(badName, ["", "TRUE"]), done);
  });
  assert.strictEqual(pair.code, CONSTRAINT_VIOLATION, flag + ", an empty " +
                     "value and TRUE on an add: " + pair.code + " " +
                     pair.text);
  assert.ok(!/STS-[A-Z]/.test(r.text), "the answer carries a code: " + r.text);
  assert.strictEqual(await held(client, badDn, "cn"), null,
                     flag + ": the refused add stored an entry");

  const name = "laf-" + index + "-" + STAMP;
  const dn = "cn=" + name + "," + applicationsDn;
  r = await settle(function (done) {
    client.add(dn, entry(name, "true"), done);
  });
  assert.strictEqual(r.code, 0, flag + " true on an add: " + r.text);
  assert.deepStrictEqual(await held(client, dn, flag), ["true"]);
  r = await modify(client, dn, "replace", flag, [WRONG]);
  assert.strictEqual(r.code, CONSTRAINT_VIOLATION, flag + " on a replace: " +
                     r.code + " " + r.text);
  r = await modify(client, dn, "add", flag, ["FALSE"]);
  assert.strictEqual(r.code, CONSTRAINT_VIOLATION, flag + ", a second " +
                     "value: " + r.code + " " + r.text);
  r = await modify(client, dn, "replace", flag, ["", "TRUE"]);
  assert.strictEqual(r.code, CONSTRAINT_VIOLATION, flag + ", an empty " +
                     "value and TRUE on a replace: " + r.code + " " + r.text);
  assert.deepStrictEqual(await held(client, dn, flag), ["true"]);
  const plain = entry(badName, "true");
  delete plain[flag];
  for (const rows of [[[flag, "TRUE"], [flag, "FALSE"]],
                      [[flag, "TRUE"], [flag.toUpperCase(), "FALSE"]],
                      [[flag + ";binary", "TRUE"]]]) {
    r = await addRows(client, badDn, plain, rows);
    assert.strictEqual(r.code, CONSTRAINT_VIOLATION, "an add of " +
                       JSON.stringify(rows) + ": " + r.code + " " + r.text);
    assert.strictEqual(await held(client, badDn, "cn"), null,
                       flag + ": the refused add stored an entry");
  }
  for (const again of [flag, flag.toUpperCase()]) {
    const emptyName = name + (again === flag ? "-empty" : "-empty-upper");
    const emptyDn = "cn=" + emptyName + "," + applicationsDn;
    const rest = entry(emptyName, "true");
    delete rest[flag];
    r = await addRows(client, emptyDn, rest, [[flag, "TRUE"], [again, []]]);
    assert.strictEqual(r.code, 0, flag + " and " + again + " with no value: " +
                       r.text);
    assert.deepStrictEqual(await held(client, emptyDn, flag), ["TRUE"]);
  }
  r = await modify(client, dn, "replace", flag, ["false"]);
  assert.strictEqual(r.code, 0, flag + " false on a replace: " + r.text);
  assert.deepStrictEqual(await held(client, dn, flag), ["false"]);
  r = await modify(client, dn, "replace", flag, []);
  assert.strictEqual(r.code, 0, flag + " cleared: " + r.text);
  assert.deepStrictEqual(await held(client, dn, flag), []);

  const set = await call("POST", API + "/applications/set",
    { application: name, attribute: flag, value: WRONG });
  assert.strictEqual(set.status, HttpStatus.BAD_REQUEST, flag + " on the " +
                     "management API: " + set.status + " " +
                     set.text.slice(0, 300));
  assert.deepStrictEqual(await held(client, dn, flag), []);
  log.info("  [ok] " + flag);
  log.debug("Leaving oneFlag().");
  return badDn;
}

// The audit row is written as the operation answers; a moment's grace for a
// cluster node behind is all it needs.
async function assertRecorded(dn) {
  log.debug("Entering assertRecorded(). " + dn);
  for (let i = 0; i < 25; i += 1) {
    const r = await call("GET", API + "/audit?per=500&code=" + CODE);
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    if (((r.json && r.json.events) || []).some(function (row) {
      return String(row.target).toLowerCase() === dn.toLowerCase();
    })) {
      log.debug("Leaving assertRecorded().");
      return;
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 150);
    });
  }
  assert.fail("no " + CODE + " row names " + dn);
}

async function test() {
  log.debug("Entering test().");
  const made = await call("POST", base + "/admin-api/realms/create",
    { id: REALM, domain: REALM + ".example.net",
      name: "LDAP application flags",
      overrides: { "global.mode": "development" } });
  assert.ok(made.status === HttpStatus.OK && made.json &&
            made.json.ok !== false, "created the realm: " + made.status + " " +
            made.text.slice(0, 300));
  // Some of these flags are protected fields, which only an administrator may
  // change on an entry that is there, so every write is bound as one.
  const person = await call("POST", API + "/users/create",
    { username: ADMIN, invent: false });
  assert.ok(person.status === HttpStatus.OK && person.json && person.json.dn,
            "created " + ADMIN + ": " + person.status + " " +
            person.text.slice(0, 300));
  const granted = await call("POST", API + "/rbac/grant",
    { username: ADMIN, role: "write" });
  assert.ok(granted.status === HttpStatus.OK && granted.json &&
            granted.json.ok !== false, "granted Admin Write: " +
            granted.status + " " + granted.text.slice(0, 300));
  const where = await call("GET", API + "/groups");
  assert.strictEqual(where.status, HttpStatus.OK, where.text.slice(0, 300));
  const applicationsDn = "ou=applications," + String(where.json.baseDn);
  const form = await call("GET", API + "/applications/new");
  assert.strictEqual(form.status, HttpStatus.OK, form.text.slice(0, 300));
  const flags = (form.json.fields || []).filter(function (row) {
    return row.type === "boolean";
  }).map(function (row) {
    return row.attribute;
  });
  assert.ok(flags.length >= FLOOR_FLAGS, "only " + flags.length +
            " boolean fields were listed");
  const client = ldapjs.createClient({ url: ldapUrl(), reconnect: false,
                                       timeout: 20000,
                                       connectTimeout: 15000 });
  client.on("error", function (e) {
    // ldapjs emits on the client as well as calling back; the operation in
    // flight reports it.
    log.debug("The LDAP client emitted an error: " + e.message);
  });
  try {
    // A development realm checks no password.
    const bound = await settle(function (done) {
      client.bind(String(person.json.dn), "anything", done);
    });
    assert.strictEqual(bound.code, 0, "binding as " + ADMIN + ": " +
                       bound.text);
    let last = "";
    for (let i = 0; i < flags.length; i += 1) {
      last = await oneFlag(client, flags[i], i, applicationsDn);
    }
    await assertRecorded(last);
  } finally {
    client.destroy();
  }
  log.info(flags.length + " flags passed, and " + CODE + " was recorded.");
  log.debug("Leaving test().");
}

async function removeRealm() {
  log.debug("Entering removeRealm().");
  if (process.env.STS_TEST_REMOVE_REALMS === "1") {
    const r = await call("POST", base + "/admin-api/realms/remove",
                         { id: REALM });
    log.info("  (removed the realm " + REALM + ": " + r.status + ")");
  }
  log.debug("Leaving removeRealm().");
}

const program = new Command();
program.addOption(new Option("-u, --url <url>",
                  "ignored; kept for a uniform CLI across the suite"));
program.parse(process.argv);

test().then(async function () {
  await removeRealm();
  log.info("Test completed successfully.");
}).catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
