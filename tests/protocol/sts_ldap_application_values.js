// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ldap_application_values.js
//
// ---------------------------------------------------------------------------
// AN APPLICATION'S SUBJECT TYPE AND STEP-UP REQUIREMENT, WRITTEN OVER THE
// DIRECTORY'S OWN SOCKET.
//
// In a development realm of its own, bound as its administrator, over 389, for
// `oauthSubjectType`, `oauthStepUpAcrValues` and `oauthStepUpMaxAge`:
//
//   1. an add and a modify carrying a value the console does not take are 19
//      (constraintViolation), with STS-REG-0395 in the realm's audit log and
//      no code in the answer, and nothing is stored;
//   2. each right value is stored as written;
//   3. an add of a second value is 19 and leaves the first;
//   4. a replace with nothing clears it;
//   5. `POST /admin-api/applications/set` refuses the same wrong value (400)
//      and takes the same right one.
//
//   6. an add naming the attribute twice, in one spelling or two, and a write
//      under an attribute option are 19 and store nothing;
//   7. an add, a modify and a rename giving an attribute a name every object
//      answers to (`constructor`, `__proto__`) are 17 (undefinedAttributeType),
//      with STS-LDAP-0313 in the audit log, and change nothing; a compare and
//      a delete of one are 16, and a filter on one finds nobody. The whole of
//      it is `tests/ldap_attribute_names.js`'s.
//
// This job does not start from an entry that already holds a wrong value;
// `tests/application_value_grammar.js` does.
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
var log = bunyan.createLogger({ name: "sts_ldap_application_values",
  level: process.env.LOG_LEVEL || "info" });

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = process.env.OID4VCI_ISSUER_URL || stsUrl.replace(/\/sts\/?$/, "");
base = String(base).replace(/\/+$/, "");

const STAMP = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(-12);
const REALM = "lav" + STAMP;
const API = base + "/realm/" + REALM + "/admin-api";
const CODE = "STS-REG-0395";
const CONSTRAINT_VIOLATION = 19;
const NAME_CODE = "STS-LDAP-0313";
const UNDEFINED_ATTRIBUTE_TYPE = 17;
const NO_SUCH_ATTRIBUTE = 16;
const ADMIN = "lav-admin-" + STAMP;
const CASES = [
  { attribute: "oauthSubjectType", wrong: ["pairwize", "Pairwise"],
    right: ["pairwise", "ephemeral", "public"] },
  { attribute: "oauthStepUpAcrValues", wrong: ["mf\"a", "mfa back\\slash"],
    right: ["mfa", "phr mfa"] },
  { attribute: "oauthStepUpMaxAge", wrong: ["10m", "-5"],
    right: ["600", "0"] }
];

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

async function setOnConsole(name, attribute, value) {
  log.debug("Entering setOnConsole(). " + attribute);
  log.debug("Leaving setOnConsole().");
  return call("POST", API + "/applications/set",
              { application: name, attribute: attribute, value: value });
}

async function oneAttribute(client, row, index, applicationsDn) {
  log.debug("Entering oneAttribute(). " + row.attribute);
  const attribute = row.attribute;
  const entry = function (name, value) {
    log.debug("Entering entry().");
    log.debug("Leaving entry().");
    return { objectClass: ["top", "applicationProcess"], cn: name,
             appIdentifier: name, appAllowedProtocol: ["oauth2", "oidc"],
             [attribute]: value };
  };
  const refused = function (r, what) {
    log.debug("Entering refused().");
    assert.strictEqual(r.code, CONSTRAINT_VIOLATION, attribute + ", " + what +
                       ": " + r.code + " " + r.text);
    assert.ok(!/STS-[A-Z]/.test(r.text), "the answer carries a code: " +
              r.text);
    log.debug("Leaving refused().");
  };
  const [first, second] = row.right;
  const name = "lav-" + index + "-" + STAMP;
  const dn = "cn=" + name + "," + applicationsDn;
  let r = await settle(function (done) {
    client.add(dn, entry(name, first), done);
  });
  assert.strictEqual(r.code, 0, attribute + " on an add: " + r.text);
  assert.deepStrictEqual(await held(client, dn, attribute), [first]);
  let badDn = "";
  for (let i = 0; i < row.wrong.length; i += 1) {
    const wrong = row.wrong[i];
    const badName = "lav-bad-" + index + "-" + i + "-" + STAMP;
    badDn = "cn=" + badName + "," + applicationsDn;
    r = await settle(function (done) {
      client.add(badDn, entry(badName, wrong), done);
    });
    refused(r, wrong + " on an add");
    assert.strictEqual(await held(client, badDn, "cn"), null,
                       attribute + ": the refused add stored an entry");
    refused(await modify(client, dn, "replace", attribute, [wrong]),
            wrong + " on a replace");
    const set = await setOnConsole(name, attribute, wrong);
    assert.strictEqual(set.status, HttpStatus.BAD_REQUEST, attribute + " " +
                       wrong + " on the management API: " + set.status + " " +
                       set.text.slice(0, 300));
    assert.deepStrictEqual(await held(client, dn, attribute), [first]);
  }
  refused(await modify(client, dn, "add", attribute, [second]),
          "a second value");
  assert.deepStrictEqual(await held(client, dn, attribute), [first]);
  const upper = attribute.toUpperCase();
  const twice = [[[attribute, first], [attribute, second]],
                 [[attribute, first], [upper, second]],
                 [[attribute + ";binary", first]],
                 [[attribute, first], [attribute + ";lang-en", second]]];
  for (let i = 0; i < twice.length; i += 1) {
    const twiceName = "lav-twice-" + index + "-" + i + "-" + STAMP;
    const twiceDn = "cn=" + twiceName + "," + applicationsDn;
    const plain = entry(twiceName, first);
    delete plain[attribute];
    refused(await addRows(client, twiceDn, plain, twice[i]),
            "an add of " + JSON.stringify(twice[i]));
    assert.strictEqual(await held(client, twiceDn, "cn"), null,
                       attribute + ": the refused add stored an entry");
  }
  // Named with a value and again with none: the value is what is stored.
  const empties = [[[attribute, first], [attribute, []]],
                   [[attribute, first], [upper, []]]];
  for (let i = 0; i < empties.length; i += 1) {
    const emptyName = "lav-empty-" + index + "-" + i + "-" + STAMP;
    const emptyDn = "cn=" + emptyName + "," + applicationsDn;
    const plain = entry(emptyName, first);
    delete plain[attribute];
    r = await addRows(client, emptyDn, plain, empties[i]);
    assert.strictEqual(r.code, 0, "an add of " + JSON.stringify(empties[i]) +
                       ": " + r.text);
    assert.deepStrictEqual(await held(client, emptyDn, attribute), [first],
                           "an add of " + JSON.stringify(empties[i]));
  }
  for (const operation of ["add", "replace"]) {
    refused(await modify(client, dn, operation, attribute + ";binary",
                         [second]), operation + " under ;binary");
  }
  assert.deepStrictEqual(await held(client, dn, attribute), [first]);
  assert.deepStrictEqual(await held(client, dn, attribute + ";binary"), []);
  for (const value of row.right) {
    r = await modify(client, dn, "replace", attribute, []);
    assert.strictEqual(r.code, 0, attribute + " cleared: " + r.text);
    assert.deepStrictEqual(await held(client, dn, attribute), []);
    r = await modify(client, dn, "add", attribute, [value]);
    assert.strictEqual(r.code, 0, attribute + " " + value + ": " + r.text);
    assert.deepStrictEqual(await held(client, dn, attribute), [value]);
    const set = await setOnConsole(name, attribute, value);
    assert.strictEqual(set.status, HttpStatus.OK, attribute + " " + value +
                       " on the management API: " + set.status + " " +
                       set.text.slice(0, 300));
  }
  log.info("  [ok] " + attribute);
  log.debug("Leaving oneAttribute().");
  return badDn;
}

// How many entries under `dn` a filter on one attribute finds.
function countOf(client, dn, filter) {
  log.debug("Entering countOf(). " + dn);
  log.debug("Leaving countOf().");
  return new Promise(function (resolve, reject) {
    let count = 0;
    client.search(dn, { scope: "sub", filter: filter }, function (e, res) {
      if (e) {
        reject(e);
        return;
      }
      res.on("searchEntry", function () {
        count += 1;
      });
      res.on("error", reject);
      res.on("end", function () {
        resolve(count);
      });
    });
  });
}

// 7. Answers the DN its refusals name.
async function attributeNames(client, applicationsDn) {
  log.debug("Entering attributeNames().");
  const entry = function (name) {
    log.debug("Entering entry().");
    log.debug("Leaving entry().");
    return { objectClass: ["top", "applicationProcess"], cn: name,
             appIdentifier: name, appAllowedProtocol: ["oauth2", "oidc"] };
  };
  const answered = function (r, code, what) {
    log.debug("Entering answered().");
    assert.strictEqual(r.code, code, what + ": " + r.code + " " + r.text);
    assert.ok(!/STS-[A-Z]/.test(r.text), "the answer carries a code: " +
              r.text);
    log.debug("Leaving answered().");
  };
  const name = "lav-names-" + STAMP;
  const dn = "cn=" + name + "," + applicationsDn;
  answered(await addRows(client, dn, entry(name), []), 0, "an add");
  for (const type of ["constructor", "Constructor;lang-en", "__proto__"]) {
    const badName = "lav-named-" + STAMP;
    const badDn = "cn=" + badName + "," + applicationsDn;
    answered(await addRows(client, badDn, entry(badName), [[type, "one"]]),
             UNDEFINED_ATTRIBUTE_TYPE, "an add giving " + type);
    assert.strictEqual(await held(client, badDn, "cn"), null,
                       type + ": the refused add stored an entry");
    for (const operation of ["add", "replace"]) {
      answered(await modify(client, dn, operation, type, ["one"]),
               UNDEFINED_ATTRIBUTE_TYPE, operation + " " + type);
    }
    assert.deepStrictEqual(await held(client, dn, type), []);
    answered(await modify(client, dn, "delete", type, []),
             NO_SUCH_ATTRIBUTE, "a delete of " + type);
    answered(await settle(function (done) {
      client.compare(dn, type, "one", done);
    }), NO_SUCH_ATTRIBUTE, "a compare of " + type);
    // Without the option: the library reads none in a filter.
    const bare = type.split(";")[0];
    for (const filter of [
      new ldapjs.EqualityFilter({ attribute: bare, value: "one" }),
      new ldapjs.PresenceFilter({ attribute: bare })]) {
      assert.strictEqual(await countOf(client, applicationsDn, filter), 0,
                         String(filter) + " found an entry");
    }
  }
  answered(await settle(function (done) {
    client.modifyDN(dn, "constructor=" + name, done);
  }), UNDEFINED_ATTRIBUTE_TYPE, "a rename to constructor=");
  assert.deepStrictEqual(await held(client, dn, "cn"), [name]);
  log.info("  [ok] the names of attributes");
  log.debug("Leaving attributeNames().");
  return dn;
}

// The audit row is written as the operation answers; a moment's grace for a
// cluster node behind is all it needs.
async function assertRecorded(dn, code) {
  log.debug("Entering assertRecorded(). " + dn);
  for (let i = 0; i < 25; i += 1) {
    const r = await call("GET", API + "/audit?per=500&code=" + code);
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
  assert.fail("no " + code + " row names " + dn);
}

async function test() {
  log.debug("Entering test().");
  const made = await call("POST", base + "/admin-api/realms/create",
    { id: REALM, domain: REALM + ".example.net",
      name: "LDAP application values",
      overrides: { "global.mode": "development" } });
  assert.ok(made.status === HttpStatus.OK && made.json &&
            made.json.ok !== false, "created the realm: " + made.status + " " +
            made.text.slice(0, 300));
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
    for (let i = 0; i < CASES.length; i += 1) {
      await assertRecorded(await oneAttribute(client, CASES[i], i,
                                              applicationsDn), CODE);
    }
    await assertRecorded(await attributeNames(client, applicationsDn),
                         NAME_CODE);
  } finally {
    client.destroy();
  }
  log.info(CASES.length + " attributes passed, and " + CODE + " was recorded.");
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
