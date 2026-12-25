// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_directory_made_again.js
//
// ---------------------------------------------------------------------------
// A DIRECTORY ENTRY DELETED, MADE AGAIN UNDER ITS NAME AND CHANGED AT ONCE,
// OVER THE WIRE (#3327).
//
// Each request below may be answered by another request worker, or by another
// node. A worker that had not yet seen the delete took the new entry and its
// copy of the old one for one entry created twice, and wrote the old
// entryUUID over the new entry; a change made to the new one was then dropped
// and had been answered 200. One round in four lost it.
//
//   A. A POLICY made, deleted, made again and disabled: every read after the
//      disable says disabled.
//   B. A GROUP the same way, with a member added to the new one: every read
//      holds that member and none of the old group's, and the entryUUID the
//      creation answered.
//   C. A PERSON with a telephone number and a group, deleted and made again
//      without: the entryUUID and the subject the creation answered, at every
//      read, no number, no group, and the attribute set last. (Not the
//      password: development mode gives every person made one.)
//
// A change may be answered 503 (another process changed the entry first): it
// is then sent again, as a client would, and what must hold is that a change
// answered 200 is what every read says.
//
// `tests/directory_entry_made_again.js` plays the order of events one at a
// time, in process. OWNED HERE (local: true). Everything is made in a realm
// of its own, removed on pass with STS_TEST_REMOVE_REALMS=1.
// ---------------------------------------------------------------------------
const assert = require("assert");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // No appconfig file: the log level falls back to info, and the reason is
  // reported once the logger exists.
  appconfigProblem = e.message;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_directory_made_again",
  level: appconfig.logLevel || appconfig.LOG_LEVEL ||
         process.env.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("No appconfig file was read: " + appconfigProblem);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = process.env.OID4VCI_ISSUER_URL || stsUrl.replace(/\/sts\/?$/, "");
base = String(base).replace(/\/+$/, "");

const STAMP = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(-12);
const REALM = "dma" + STAMP;
const PASSWORD = "Dma-" + STAMP + "-Correct.Horse-42";
const ROUNDS = 20;
const READS = 6;
// A change refused 503 is sent again this often before it is a failure.
const TRIES = 5;

let checks = 0;
let resent = 0;
function check(what, fn) {
  log.debug("Entering check(). " + what);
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

async function call(root, path, body) {
  log.debug("Entering call(). " + path);
  const r = await fetch(root + "/admin-api" + path, {
    method: body === undefined ? "GET" : "POST", redirect: "manual",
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

// An operation in the realm that must be answered 200, sent again when it is
// answered 503.
async function ok(path, body) {
  log.debug("Entering ok(). " + path);
  let r = null;
  for (let i = 0; i < TRIES; i += 1) {
    r = await call(base + "/realm/" + REALM, path, body);
    if (r.status !== HttpStatus.SERVICE_UNAVAILABLE) {
      break;
    }
    resent += 1;
    await sleep(200);
  }
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
            path + ": " + r.status + " " + r.text.slice(0, 400));
  log.debug("Leaving ok().");
  return r.json;
}

// A group deleted by its entryUUID, over SCIM: the management API has no
// operation for it.
async function deleteGroup(id) {
  log.debug("Entering deleteGroup().");
  let status = 0;
  for (let i = 0; i < TRIES; i += 1) {
    const r = await fetch(base + "/realm/" + REALM + "/scim/v2/Groups/" + id, {
      method: "DELETE", headers: { Authorization: "Basic " +
        Buffer.from("dma-first:" + PASSWORD).toString("base64") } });
    status = r.status;
    if (status !== HttpStatus.SERVICE_UNAVAILABLE) {
      break;
    }
    resent += 1;
    await sleep(200);
  }
  assert.strictEqual(status, HttpStatus.NO_CONTENT, "the group's delete");
  log.debug("Leaving deleteGroup().");
}

// What READS reads say, half of them at once and half after a pause, each
// through `of`; answers those that are not `wanted`.
async function readsNot(path, of, wanted) {
  log.debug("Entering readsNot(). " + path);
  const wrong = [];
  for (let i = 0; i < READS; i += 1) {
    if (i === READS / 2) {
      await sleep(300);
    }
    const said = of(await ok(path));
    if (JSON.stringify(said) !== JSON.stringify(wanted)) {
      wrong.push(said);
    }
  }
  log.debug("Leaving readsNot(). " + wrong.length);
  return wrong;
}

function uuidOf(made) {
  log.debug("Entering uuidOf().");
  const attributes = (made.entry && made.entry.attributes) || {};
  const value = [].concat(attributes.entryuuid || attributes.entryUUID ||
                          [])[0];
  assert.ok(value, "no entryUUID answered: " + JSON.stringify(made)
    .slice(0, 300));
  log.debug("Leaving uuidOf().");
  return String(value);
}

async function policies() {
  log.debug("Entering policies().");
  const name = "access-control";
  const create = { template: name, name: name };
  const lost = [];
  for (let i = 0; i < ROUNDS; i += 1) {
    await ok("/xacml/create-from-template", create);
    await ok("/xacml/delete", { name: name });
    await ok("/xacml/create-from-template", create);
    await ok("/xacml/disable", { name: name });
    const wrong = await readsNot("/xacml/policies", function (list) {
      const one = (list.policies || []).filter(function (policy) {
        return policy.name === name;
      })[0];
      return one ? one.enabled : "not there";
    }, false);
    if (wrong.length) {
      lost.push(i + ": " + JSON.stringify(wrong));
    }
    await ok("/xacml/delete", { name: name });
  }
  check("A. a policy made again and disabled is disabled at every read, " +
        ROUNDS + " times", function () {
    assert.deepStrictEqual(lost, []);
  });
  log.debug("Leaving policies().");
}

async function groups() {
  log.debug("Entering groups().");
  const first = String((await ok("/users/create",
    { username: "dma-first", invent: false, credential: "password",
      password: PASSWORD })).dn).toLowerCase();
  const second = String((await ok("/users/create",
    { username: "dma-second", invent: false })).dn).toLowerCase();
  const lost = [];
  for (let i = 0; i < ROUNDS; i += 1) {
    const old = await ok("/groups/create", { group: "dma-group" });
    await ok("/groups/add-member",
             { group: "dma-group", member: "dma-first" });
    await deleteGroup(uuidOf(old));
    const made = await ok("/groups/create", { group: "dma-group" });
    await ok("/groups/add-member",
             { group: "dma-group", member: "dma-second" });
    assert.notStrictEqual(uuidOf(made), uuidOf(old));
    const wrong = await readsNot("/groups?group=" +
      encodeURIComponent(made.dn), function (one) {
      const attributes = (one.group && one.group.attributes) || {};
      return [String(attributes.entryUUID),
              [].concat(attributes.member || []).map(function (dn) {
                return String(dn).toLowerCase();
              }).sort(), String(attributes.stsEntryUuidAlias || "")];
    }, [uuidOf(made), [second], ""]);
    if (wrong.length) {
      lost.push(i + ": " + JSON.stringify(wrong));
    }
    await deleteGroup(uuidOf(made));
  }
  check("B. a group made again keeps its new entryUUID and the member added " +
        "to it, and has none of the old one's (" + first + "), " + ROUNDS +
        " times", function () {
    assert.deepStrictEqual(lost, []);
  });
  log.debug("Leaving groups().");
}

async function people() {
  log.debug("Entering people().");
  await ok("/groups/create", { group: "dma-old" });
  const lost = [];
  for (let i = 0; i < ROUNDS; i += 1) {
    const old = await ok("/users/create",
                         { username: "dma-person", invent: false });
    await ok("/users/update-fields", { user: "dma-person",
      fields: { telephoneNumber: "+1 555 0100" } });
    await ok("/groups/add-member",
             { group: "dma-old", member: "dma-person" });
    await ok("/users/delete", { user: "dma-person" });
    const made = await ok("/users/create",
                          { username: "dma-person", invent: false });
    await ok("/users/update-fields", { user: "dma-person",
                                       fields: { title: "round " + i } });
    assert.notStrictEqual(uuidOf(made), uuidOf(old));
    const wrong = await readsNot("/users?user=dma-person", function (one) {
      const attributes = (one.ldap && one.ldap.entry &&
                          one.ldap.entry.attributes) || {};
      return [String(one.subject), String(attributes.entryUUID),
              String(attributes.title),
              String(attributes.telephoneNumber || ""),
              [].concat(attributes.memberOf || []),
              String(attributes.stsEntryUuidAlias || "")];
    }, ["urn:uuid:" + uuidOf(made), uuidOf(made), "round " + i, "", [], ""]);
    if (wrong.length) {
      lost.push(i + ": " + JSON.stringify(wrong));
    }
    await ok("/users/delete", { user: "dma-person" });
  }
  check("C. a person made again is a new subject with nothing of the old " +
        "one's, and the attribute set last, at every read, " + ROUNDS +
        " times", function () {
    assert.deepStrictEqual(lost, []);
  });
  log.debug("Leaving people().");
}

async function test() {
  log.debug("Entering test().");
  const made = await call(base, "/realms/create",
    { id: REALM, domain: REALM + ".example.net",
      name: "Directory entries made again",
      overrides: { "global.mode": "development" } });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 400));
  await policies();
  await groups();
  await people();
  assert.strictEqual(checks, 3, "a section stopped running");
  log.info(checks + " checks passed; " + resent + " request(s) were " +
           "answered 503 and sent again.");
  if (process.env.STS_TEST_REMOVE_REALMS === "1") {
    await call(base, "/realms/remove", { id: REALM });
  }
  log.debug("Leaving test().");
}

const program = new Command();
program.addOption(new Option("-u, --url <url>",
                  "ignored; kept for a uniform CLI across the suite"));
program.parse(process.argv);

test().then(function () {
  log.info("Test completed successfully.");
}).catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
