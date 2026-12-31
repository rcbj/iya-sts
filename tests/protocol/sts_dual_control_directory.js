// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_dual_control_directory.js
//
// ---------------------------------------------------------------------------
// TWO-PERSON APPROVAL AND THE DIRECTORY'S OWN DOORS (#3279).
//
// With `admin.dualControl` on in a realm, an administrator role is given on
// the console, where the act is held for a second administrator. LDAP and
// SCIM cannot hold an act, so both refuse a change that would give one. Asked
// of a running service, in a realm of each mode, as an administrator who may
// otherwise make every one of these changes. A development realm asks no
// second administrator (#3670): after A, both doors make the change, the
// audit log records STS-ADMIN-1161, the control is switched off at once,
// and B to F are the product realm's:
//
//   A. THE CONTROL OFF: the same change is made over each door, so what B and
//      C see is the setting and nothing else.
//   B. LDAP: a member added to each of the three role groups (by add, by
//      replace, by memberUid), a role group added with a member in it, a
//      group with members renamed onto one, and an application added to a
//      role's entry. Each 53, STS-LDAP-0310 in the audit log, a text that
//      names the console and carries no code, and the entry unchanged.
//   C. SCIM, with `scim.protectAdministrators` OFF: a PATCH with and without
//      a path, a replace, a PUT, a create, a rename and one inside a Bulk.
//      Each 403, STS-SCIM-0097, the same text.
//   D. WHAT GIVES NOBODY A ROLE is unchanged at both doors: another group's
//      members, a role's member taken away, its members as they are.
//   E. `scim.protectAdministrators` is switched on at once, and switched off
//      only by a second administrator (202, and still on).
//   F. THE CONTROL ITSELF is switched off the same way: asked for, approved
//      by the second administrator as the console does it, and off. Last,
//      because a realm that has it on is removed only by two administrators,
//      and a passing job's realms are removed by the run.
//
// OWNED HERE (local: true). It needs LDAPS reachable, as `sts_ldap_rules.js`
// does.
// ---------------------------------------------------------------------------
const assert = require("assert");
const crypto = require("crypto");
const { Command, Option } = require("commander");
const ldapjs = require("ldapjs");
const names = require("./random_username.js");
const ownPassword = require("./own_password");
const consoleSignIn = require("./console_signin.js");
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
var log = bunyan.createLogger({ name: "sts_dual_control_directory",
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
const ADMIN = "dcd-admin-" + STAMP;
const SECOND = "dcd-second-" + STAMP;
const PERSON = "dcd-person-" + STAMP;
const CREW = "dcd-crew-" + STAMP;
const CLIENT = "dcd-client-" + STAMP;
const BOTH = "dcd-both-" + STAMP;
const PASSWORD = "Dc-" + crypto.randomBytes(9).toString("base64url") +
                 "-Correct.Horse-42";
// The checks of the product realm, and of the development one, which holds
// nothing (#3670).
const FLOOR = 33;
const DEVELOPMENT_FLOOR = 7;
const ONE_WORD_CODE = "STS-ADMIN-1161";
const LDAP_CODE = "STS-LDAP-0310";
const SCIM_CODE = "STS-SCIM-0097";
const GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const BULK = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";

// REMOVAL IS OPT-IN (STS_TEST_REMOVE_REALMS=1). tests/CLAUDE.md's *No job
// removes a realm* is the rule for a shared run, where what a job leaves is
// there to be read afterwards; a hand run against a private service sets the
// variable, and the realms this job made are removed at its end, pass or
// fail, so a long series of runs does not fill the directory's ceiling.
const MADE_REALMS = [];

async function removeRealms() {
  log.debug("Entering removeRealms().");
  if (process.env.STS_TEST_REMOVE_REALMS !== "1") {
    log.debug("Leaving removeRealms(). Not asked to.");
    return;
  }
  for (const id of MADE_REALMS) {
    try {
      const r = await fetch(base + "/admin-api/realms/remove", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: id }) });
      log.info("  (removed the realm " + id + ": " + r.status + ")");
    } catch (e) {
      log.debug("Caught in removeRealms(): " + ((e && e.message) || e));
      // A realm that cannot be removed is left, as a shared run leaves it.
    }
  }
  log.debug("Leaving removeRealms().");
}

let checks = 0;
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

function hostOf(url) {
  log.debug("Entering hostOf().");
  log.debug("Leaving hostOf().");
  return new URL(url).hostname;
}

function ldapsUrl() {
  log.debug("Entering ldapsUrl().");
  log.debug("Leaving ldapsUrl().");
  return process.env.STS_LDAPS_URL ||
    ("ldaps://" + hostOf(base) + ":" + (process.env.STS_LDAPS_PORT || 636));
}

function realmBase(id) {
  log.debug("Entering realmBase().");
  log.debug("Leaving realmBase().");
  return base + "/realm/" + id;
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

async function ok(url, body, what) {
  log.debug("Entering ok().");
  const r = await call("POST", url, body);
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
            what + ": " + r.status + " " + r.text.slice(0, 400));
  log.debug("Leaving ok().");
  return r.json;
}

async function codeRows(realm, code) {
  log.debug("Entering codeRows(). " + realm + " " + code);
  const r = await call("GET", realmBase(realm) +
                       "/admin-api/audit?per=500&code=" +
                       encodeURIComponent(code));
  assert.strictEqual(r.status, HttpStatus.OK, "GET audit answered " + r.status +
                     " " +
                     r.text.slice(0, 300));
  log.debug("Leaving codeRows().");
  return (r.json && r.json.events) || [];
}

async function codeCount(realm, code, target) {
  log.debug("Entering codeCount().");
  const rows = await codeRows(realm, code);
  const want = target === undefined ? null : lower(target);
  log.debug("Leaving codeCount().");
  return rows.filter(function (row) {
    return want === null || lower(row.target) === want;
  }).length;
}

async function recorded(realm, code, target, before) {
  log.debug("Entering recorded(). " + code);
  let now = before;
  for (let i = 0; i < 25 && now <= before; i += 1) {
    now = await codeCount(realm, code, target);
    if (now <= before) {
      await sleep(150);
    }
  }
  log.debug("Leaving recorded(). " + before + " -> " + now);
  return now > before;
}

function connect(url) {
  log.debug("Entering connect(). " + url);
  const client = ldapjs.createClient({
    url: url, reconnect: false, timeout: 20000, connectTimeout: 15000,
    // Verified, with the trust this runner has for the service (the
    // launcher's NODE_EXTRA_CA_CERTS), as sts_ldaps.js does.
    tlsOptions: { rejectUnauthorized: true, servername: hostOf(url) }
  });
  client.on("error", function (e) {
    // ldapjs emits on the client as well as calling back, and an unhandled
    // 'error' is a process-level throw. The operation in flight reports it.
    log.debug("The LDAP client emitted an error: " + e.message);
  });
  log.debug("Leaving connect().");
  return client;
}

function settle(fn) {
  log.debug("Entering settle().");
  log.debug("Leaving settle().");
  return new Promise(function (resolve) {
    fn(function (e, extra) {
      resolve({ code: e ? e.code : 0, message: e ? String(e.message) : "",
                diagnostic: e ? String(e.diagnosticMessage || "") : "",
                extra: extra });
    });
  });
}

function bind(client, dn, password) {
  log.debug("Entering bind(). " + dn);
  log.debug("Leaving bind().");
  return settle(function (done) {
    client.bind(dn, password, done);
  });
}

function change(operation, type, values) {
  log.debug("Entering change().");
  log.debug("Leaving change().");
  return new ldapjs.Change({ operation: operation,
    modification: new ldapjs.Attribute({ type: type,
                                         values: [].concat(values) }) });
}

function modify(client, dn, changes) {
  log.debug("Entering modify(). " + dn);
  log.debug("Leaving modify().");
  return settle(function (done) {
    client.modify(dn, changes.map(function (c) {
      return change(c[0], c[1], c[2]);
    }), done);
  });
}

function add(client, dn, attributes) {
  log.debug("Entering add(). " + dn);
  log.debug("Leaving add().");
  return settle(function (done) {
    client.add(dn, attributes, done);
  });
}

function rename(client, dn, newDn) {
  log.debug("Entering rename(). " + dn);
  log.debug("Leaving rename().");
  return settle(function (done) {
    client.modifyDN(dn, newDn, done);
  });
}

function del(client, dn) {
  log.debug("Entering del(). " + dn);
  log.debug("Leaving del().");
  return settle(function (done) {
    client.del(dn, done);
  });
}

function unbind(client) {
  log.debug("Entering unbind().");
  log.debug("Leaving unbind().");
  return new Promise(function (resolve) {
    try {
      client.unbind(function () {
        resolve(true);
      });
    } catch (e) {
      log.debug("Caught in unbind(): " + ((e && e.message) || e));
      // A connection the server already closed cannot be unbound, and that
      // is not what any check here is about.
      resolve(false);
    }
  });
}

async function once(dn, password, fn, url) {
  log.debug("Entering once().");
  const client = connect(url || ldapsUrl());
  try {
    if (dn !== null) {
      const r = await bind(client, dn, password);
      assert.strictEqual(r.code, 0, "binding as " + dn + " answered " +
                         r.code + " " + r.message);
    }
    const answer = await fn(client);
    log.debug("Leaving once().");
    return answer;
  } finally {
    await unbind(client);
  }
}

function lower(dn) {
  log.debug("Entering lower().");
  log.debug("Leaving lower().");
  return String(dn || "").toLowerCase().replace(/,\s+/g, ",");
}

async function setRealm(realm, key, value) {
  log.debug("Entering setRealm(). " + key);
  await ok(realmBase(realm) + "/admin-api/config/set",
           { key: key, value: value }, "set " + key + " in " + realm);
  log.debug("Leaving setRealm().");
}

// What both doors tell the caller: where it is done, and never a code.
function saysWhere(text) {
  log.debug("Entering saysWhere().");
  log.debug("Leaving saysWhere().");
  return /on the console, where it is held for a second administrator/
    .test(text) && !/STS-[A-Z]+-\d/.test(text);
}

// Who a group lists, as `/admin-api` reads it.
async function membersOf(r, cn) {
  log.debug("Entering membersOf(). " + cn);
  const answer = await call("GET", r.api + "/groups?group=" +
                            encodeURIComponent("cn=" + cn + "," + r.groups));
  assert.strictEqual(answer.status, HttpStatus.OK, answer.text.slice(0, 300));
  log.debug("Leaving membersOf().");
  return lower(answer.text);
}

function scim(r, method, path, body) {
  log.debug("Entering scim(). " + method + " " + path);
  log.debug("Leaving scim().");
  return fetch(realmBase(r.realm) + "/scim/v2" + path, { method: method,
    redirect: "manual",
    headers: { "Content-Type": "application/scim+json",
               Accept: "application/scim+json",
               Authorization: "Bearer " + r.token },
    body: body === undefined ? undefined : JSON.stringify(body)
  }).then(async function (answer) {
    const text = await answer.text();
    return { status: answer.status, text: text,
             json: text ? JSON.parse(text) : null };
  });
}

async function scimId(r, type, attribute, value) {
  log.debug("Entering scimId(). " + value);
  const answer = await scim(r, "GET", "/" + type + "?filter=" +
    encodeURIComponent(attribute + ' eq "' + value + '"'));
  const found = ((answer.json && answer.json.Resources) || [])[0];
  assert.ok(found && found.id, "no " + type + " " + value + " over SCIM: " +
            answer.status + " " + answer.text.slice(0, 300));
  log.debug("Leaving scimId().");
  return found.id;
}

function patch(operations) {
  log.debug("Entering patch().");
  log.debug("Leaving patch().");
  return { schemas: [PATCH], Operations: operations };
}

// `act` refused over LDAP, as the header's B says.
async function ldapRefuses(r, target, what, act) {
  log.debug("Entering ldapRefuses(). " + what);
  const before = await codeCount(r.realm, LDAP_CODE, target);
  const answer = await once(r[ADMIN], PASSWORD, act);
  const seen = await recorded(r.realm, LDAP_CODE, target, before);
  check(r.mode + ", LDAP: " + what + " is refused", function () {
    assert.strictEqual(answer.code, 53, what + " answered " + answer.code +
                       " " + answer.message);
    assert.ok(saysWhere(answer.diagnostic), answer.diagnostic);
    assert.ok(seen, "no new " + LDAP_CODE + " row for " + target);
  });
  log.debug("Leaving ldapRefuses().");
}

// `act` refused over SCIM, as the header's C says.
async function scimRefuses(r, what, act) {
  log.debug("Entering scimRefuses(). " + what);
  const before = await codeCount(r.realm, SCIM_CODE);
  const answer = await act();
  const seen = await recorded(r.realm, SCIM_CODE, undefined, before);
  check(r.mode + ", SCIM: " + what + " is refused", function () {
    assert.strictEqual(answer.status, HttpStatus.FORBIDDEN,
                       answer.text.slice(0, 400));
    assert.ok(saysWhere(answer.text), answer.text.slice(0, 400));
    assert.ok(seen, "no new " + SCIM_CODE + " row");
  });
  log.debug("Leaving scimRefuses().");
}

async function done(r, what, act) {
  log.debug("Entering done(). " + what);
  const answer = await act();
  check(r.mode + ": " + what, function () {
    assert.ok(answer.code === 0 ||
              (answer.status >= HttpStatus.OK &&
               answer.status < HttpStatus.MULTIPLE_CHOICES),
              JSON.stringify(answer).slice(0, 400));
  });
  log.debug("Leaving done().");
}

// A SCIM caller that may change a group's members: a registered client with
// both SCIM scopes, a member of ADMIN_WRITE. Its access token.
async function provisioner(r) {
  log.debug("Entering provisioner().");
  await setRealm(r.realm, "oauth2.openRegistration", "true");
  const made = await call("POST", realmBase(r.realm) + "/oauth2/register", {
    grant_types: ["client_credentials"],
    token_endpoint_auth_method: "client_secret_basic",
    client_name: "Provisioning" });
  assert.strictEqual(made.status, HttpStatus.CREATED,
                     "registration: " + made.text.slice(0, 300));
  const id = made.json.client_id;
  for (const scope of ["scim:read", "scim:write"]) {
    await ok(r.api + "/applications/add", { application: id,
      attribute: "oauthAllowedScope", value: scope }, "declared " + scope);
  }
  await ok(r.api + "/roles/add-member", { role: "ADMIN_WRITE",
    kind: "application", member: id }, "made the client a role member");
  const answer = await fetch(realmBase(r.realm) + "/oauth2/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded",
               Authorization: "Basic " + Buffer.from(id + ":" +
                 made.json.client_secret).toString("base64") },
    body: new URLSearchParams({ grant_type: "client_credentials",
      scope: "scim:read scim:write",
      resource: realmBase(r.realm) + "/resource" }).toString() });
  const token = await answer.json();
  assert.strictEqual(answer.status, HttpStatus.OK,
                     "token: " + JSON.stringify(token).slice(0, 300));
  log.debug("Leaving provisioner().");
  return token.access_token;
}

async function setUp(realm, mode) {
  log.debug("Entering setUp(). " + realm);
  await ok(base + "/admin-api/realms/create",
           { id: realm, domain: realm + ".example.net",
             name: "Two-person approval, " + mode,
             overrides: { "global.mode": mode } },
           "created the " + mode + " realm " + realm);
  MADE_REALMS.push(realm);
  if (mode === "product") {
    await setRealm(realm, "authn.allowOptionalSecondFactor", "true");
  }
  const r = { realm: realm, mode: mode, api: realmBase(realm) + "/admin-api" };
  for (const who of [ADMIN, SECOND, PERSON]) {
    const made = await ok(r.api + "/users/create", {
      username: who, invent: false, credential: "password",
      password: ownPassword.temporaryFor(PASSWORD),
      attributes: { cn: "DC " + who, givenName: "DC", sn: who,
                    mail: who + "@dc.test" } }, "created " + who);
    r[who] = String(made.dn);
    // An LDAP bind refuses a temporary password (#2160).
    await ownPassword.ownPassword(realmBase(realm), who, PASSWORD,
      function (one, value) {
        return call("POST", r.api + "/users/set-password",
                    { user: one, password: value });
      });
  }
  const where = await call("GET", r.api + "/groups");
  assert.strictEqual(where.status, HttpStatus.OK, where.text.slice(0, 300));
  r.groups = String(where.json.groupsDn);
  r.base = String(where.json.baseDn);
  // Two of each role: a role is never left to nobody, and an act of the last
  // administrator alone would not be held.
  for (const who of [ADMIN, SECOND]) {
    for (const role of ["write", "security"]) {
      await ok(r.api + "/rbac/grant", { username: who, role: role },
               "granted " + who + " " + role);
    }
  }
  r.roleGroups = ["admin-read", "admin-write", "security-admin"];
  for (const cn of r.roleGroups.concat(CREW)) {
    // One that is there already is refused, and is what was wanted.
    const made = await call("POST", r.api + "/groups/create", { group: cn });
    log.info("  (the group " + cn + ": " + made.status + ")");
  }
  await ok(r.api + "/groups/add-member", { group: CREW, member: PERSON },
           "put the person in an ordinary group");
  await ok(r.api + "/applications/create",
           { identifier: CLIENT, kind: "oauth2-client" },
           "created an application");
  r.token = await provisioner(r);
  await setRealm(realm, "scim.protectAdministrators", "false");
  log.debug("Leaving setUp().");
  return r;
}

// F: the control switched off by two administrators, so the realm can go.
async function switchedOff(r) {
  log.debug("Entering switchedOff(). " + r.realm);
  const asked = await call("POST", r.api + "/config/set",
                           { key: "admin.dualControl", value: "false" });
  assert.strictEqual(asked.status, HttpStatus.ACCEPTED,
                     asked.text.slice(0, 400));
  const second = await consoleSignIn.signInToTheConsole(realmBase(r.realm),
    SECOND, log, { password: PASSWORD });
  const approved = await second.api("POST", "/admin-api/approvals/approve",
                                    { id: asked.json.approval.id });
  // Held while the control is on, as E saw; made at once now.
  const now = await call("POST", r.api + "/config/set",
                         { key: "scim.protectAdministrators",
                           value: "false" });
  check(r.mode + ": the control is switched off once a second administrator " +
        "approves it", function () {
    assert.strictEqual(approved.status, HttpStatus.OK,
                       approved.text.slice(0, 400));
    assert.strictEqual(now.status, HttpStatus.OK, now.text.slice(0, 400));
  });
  log.debug("Leaving switchedOff().");
}

// DEVELOPMENT MODE ASKS NO SECOND ADMINISTRATOR (#3670): with the control
// on, LDAP and SCIM make the change and the audit log says nobody else
// approved it, and the control itself is switched off at once.
async function oneWord(r, ldapAs, readId, joins) {
  log.debug("Entering oneWord(). " + r.realm);
  const read = "cn=admin-read," + r.groups;
  const before = await codeCount(r.realm, ONE_WORD_CODE);
  await done(r, "with the control on, an LDAP modify adds a member to a " +
             "role's group", ldapAs(function (c) {
    return modify(c, read, [["add", "member", r[PERSON]]]);
  }));
  const ldapSeen = await recorded(r.realm, ONE_WORD_CODE, undefined, before);
  const writeId = await scimId(r, "Groups", "displayName", "admin-write");
  await done(r, "and a SCIM PATCH adds one to Admin Write's", function () {
    return scim(r, "PATCH", "/Groups/" + writeId, joins);
  });
  const read2 = await membersOf(r, "admin-write");
  const off = await call("POST", r.api + "/config/set",
                         { key: "admin.dualControl", value: "false" });
  check(r.mode + ": each change is recorded as made on one word, and the " +
        "control is switched off at once", function () {
    assert.ok(ldapSeen, "no new " + ONE_WORD_CODE + " row");
    assert.ok(read2.indexOf(lower(PERSON)) >= 0, read2.slice(0, 600));
    assert.strictEqual(off.status, HttpStatus.OK, off.text.slice(0, 400));
  });
  log.debug("Leaving oneWord(). " + readId);
}

async function everything(mode, realm) {
  log.debug("Entering everything(). " + mode);
  log.info("=== " + mode + " (" + realm + ") ===");
  const r = await setUp(realm, mode);
  const person = r[PERSON];
  const read = "cn=admin-read," + r.groups;
  const write = "cn=admin-write," + r.groups;
  const crew = "cn=" + CREW + "," + r.groups;
  const ldapAs = function (act) {
    return function () {
      return once(r[ADMIN], PASSWORD, act);
    };
  };
  const personId = await scimId(r, "Users", "userName", PERSON);
  const crewId = await scimId(r, "Groups", "displayName", CREW);
  const readId = await scimId(r, "Groups", "displayName", "admin-read");
  const joins = patch([{ op: "add", path: "members",
                         value: [{ value: personId }] }]);
  const leaves = patch([{ op: "remove",
                          path: 'members[value eq "' + personId + '"]' }]);

  // A. OFF
  await done(r, "with the control off, an LDAP modify adds a member to a " +
             "role's group", ldapAs(function (c) {
    return modify(c, read, [["add", "member", person]]);
  }));
  await done(r, "and takes it away", ldapAs(function (c) {
    return modify(c, read, [["delete", "member", person]]);
  }));
  await done(r, "and a SCIM PATCH adds it", function () {
    return scim(r, "PATCH", "/Groups/" + readId, joins);
  });
  await setRealm(realm, "admin.dualControl", "true");
  await done(r, "with the control on, SCIM takes a member away",
             function () {
    return scim(r, "PATCH", "/Groups/" + readId, leaves);
  });
  if (mode === "development") {
    await oneWord(r, ldapAs, readId, joins);
    log.debug("Leaving everything(). Development mode.");
    return;
  }

  // B. LDAP
  for (const cn of r.roleGroups) {
    const dn = "cn=" + cn + "," + r.groups;
    await ldapRefuses(r, dn, "a member added to " + cn, function (c) {
      return modify(c, dn, [["add", "member", person]]);
    });
    await ldapRefuses(r, dn, "the members of " + cn + " replaced",
                      function (c) {
      return modify(c, dn, [["replace", "member",
                             [r[ADMIN], r[SECOND], person]]]);
    });
    await ldapRefuses(r, dn, "a memberUid added to " + cn, function (c) {
      return modify(c, dn, [["add", "memberUid", PERSON]]);
    });
  }
  const role = "cn=ADMIN_WRITE,ou=roles," + r.base;
  await ldapRefuses(r, role, "an application added to ADMIN_WRITE",
                    function (c) {
    return modify(c, role, [["add", "roleMemberApplication", CLIENT]]);
  });
  await done(r, "an empty role group is deleted over LDAP",
             ldapAs(function (c) {
    return del(c, read);
  }));
  await ldapRefuses(r, read, "a role's group added with a member",
                    function (c) {
    return add(c, read, { objectClass: ["top", "groupOfNames"],
                          cn: "admin-read", member: person });
  });
  await ldapRefuses(r, crew, "a group with members renamed onto a role's",
                    function (c) {
    return rename(c, crew, read);
  });

  // C. SCIM
  await scimRefuses(r, "a role's group created with a member", function () {
    return scim(r, "POST", "/Groups", { schemas: [GROUP],
      displayName: "admin-read", members: [{ value: personId }] });
  });
  await scimRefuses(r, "a group with members renamed onto a role's",
                    function () {
    return scim(r, "PATCH", "/Groups/" + crewId, patch([
      { op: "replace", path: "displayName", value: "admin-read" }]));
  });
  await done(r, "a role's group is added over LDAP with nobody in it",
             ldapAs(function (c) {
    return add(c, read, { objectClass: ["top", "groupOfNames"],
                          cn: "admin-read" });
  }));
  const writeId = await scimId(r, "Groups", "displayName", "admin-write");
  const now = (await scim(r, "GET", "/Groups/" + writeId)).json;
  const kept = (now.members || []).map(function (one) {
    return { value: one.value };
  });
  await scimRefuses(r, "a PATCH adding a member by path", function () {
    return scim(r, "PATCH", "/Groups/" + writeId, joins);
  });
  await scimRefuses(r, "a PATCH adding a member with no path", function () {
    return scim(r, "PATCH", "/Groups/" + writeId, patch([
      { op: "add", value: { members: [{ value: personId }] } }]));
  });
  await scimRefuses(r, "a PATCH replacing the members", function () {
    return scim(r, "PATCH", "/Groups/" + writeId, patch([
      { op: "replace", path: "members",
        value: kept.concat({ value: personId }) }]));
  });
  await scimRefuses(r, "a PUT with one member more", function () {
    return scim(r, "PUT", "/Groups/" + writeId, { schemas: [GROUP],
      displayName: "admin-write",
      members: kept.concat({ value: personId }) });
  });
  // A person's entry that is a group too, given a role's group's name.
  await done(r, "a person who is a group with a member is added over LDAP",
             ldapAs(function (c) {
    return add(c, "uid=" + BOTH + ",ou=users," + r.base, {
      objectClass: ["top", "inetOrgPerson", "groupOfNames"], uid: BOTH,
      cn: BOTH, sn: BOTH, givenName: BOTH, mail: BOTH + "@example.net",
      member: person });
  }));
  const bothId = await scimId(r, "Users", "userName", BOTH);
  await scimRefuses(r, "a User who is a group given a role's group's name",
                    function () {
    return scim(r, "PATCH", "/Users/" + bothId, patch([
      { op: "replace", path: "name.formatted", value: "admin-read" }]));
  });
  const before = await codeCount(realm, SCIM_CODE);
  const bulk = await scim(r, "POST", "/Bulk", { schemas: [BULK], Operations: [
    { method: "PATCH", path: "/Groups/" + writeId, data: joins },
    { method: "PATCH", path: "/Groups/" + crewId, data: joins }] });
  const row = await recorded(realm, SCIM_CODE, undefined, before);
  check(mode + ", SCIM: a Bulk is refused that operation alone", function () {
    const statuses = ((bulk.json && bulk.json.Operations) || []).map(
      function (one) {
        return String(one.status);
      });
    assert.strictEqual(statuses[0], "403", bulk.text.slice(0, 500));
    assert.ok(/^2/.test(statuses[1] || ""), bulk.text.slice(0, 500));
    assert.ok(saysWhere(JSON.stringify(bulk.json.Operations[0])),
              bulk.text.slice(0, 500));
    assert.ok(row, "no new " + SCIM_CODE + " row");
  });
  const roster = [await membersOf(r, "admin-read"),
                  await membersOf(r, "admin-write"),
                  await membersOf(r, "security-admin")];
  check(mode + ": after all of it the person holds no administrator role",
        function () {
    roster.forEach(function (text) {
      assert.ok(text.indexOf(lower(PERSON)) < 0, text.slice(0, 600));
    });
  });

  // D. UNCHANGED
  await done(r, "an LDAP modify adds a member to another group",
             ldapAs(function (c) {
    return modify(c, crew, [["add", "member", r[SECOND]]]);
  }));
  await done(r, "a SCIM PUT writes a role's members as they are",
             function () {
    return scim(r, "PUT", "/Groups/" + writeId, { schemas: [GROUP],
      displayName: "admin-write", members: kept });
  });
  await done(r, "an LDAP modify leaves a role with members it had",
             ldapAs(function (c) {
    return modify(c, write, [["replace", "member", [r[SECOND], r[ADMIN]]]]);
  }));

  // E. THE SWITCH
  const key = "scim.protectAdministrators";
  await setRealm(realm, key, "true");
  const off = await call("POST", r.api + "/config/set",
                         { key: key, value: "false" });
  const still = await scim(r, "PATCH", "/Groups/" + writeId, leaves);
  check(mode + ": switching off " + key + " waits for a second administrator",
        function () {
    assert.strictEqual(off.status, HttpStatus.ACCEPTED,
                       off.text.slice(0, 400));
    assert.ok(off.json.pending === true && off.json.approval.id,
              off.text.slice(0, 400));
    assert.strictEqual(still.status, HttpStatus.FORBIDDEN,
                       still.text.slice(0, 300));
    assert.ok(/scim\.protectAdministrators/.test(still.text),
              still.text.slice(0, 300));
  });
  await switchedOff(r);
  log.debug("Leaving everything().");
}

async function test() {
  log.debug("Entering test().");
  await everything("development", "dcd" + STAMP);
  const inDevelopment = checks;
  await everything("product", "dcp" + STAMP);
  assert.ok(inDevelopment >= DEVELOPMENT_FLOOR &&
            checks - inDevelopment >= FLOOR,
    "only " + inDevelopment + " and " + (checks - inDevelopment) +
    " checks ran; a section stopped running.");
  log.info(checks + " checks passed.");
  log.debug("Leaving test().");
}

const program = new Command();
program.addOption(new Option("-u, --url <url>",
                  "ignored; kept for a uniform CLI across the suite"));
program.parse(process.argv);

test().then(async function () {
  await removeRealms();
  log.info("Test completed successfully.");
}).catch(async function (e) {
  log.error(e.stack || e.message);
  await removeRealms();
  process.exit(1);
});
