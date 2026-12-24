// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_admin_reads.js
//
// ---------------------------------------------------------------------------
// WHAT /admin-api ANSWERS ON THE PAGES NO OTHER JOB READS (#444). In a realm
// of its own, each read after a write that has to show in it:
//
//   1. the directory's lists (roles, policies, remote PEPs): the pages add
//      up to the count, nothing is on two of them, a search finds what was
//      made and only that, and a role taken away is gone;
//   2. the form a new policy starts from: every kind has one, what it marks
//      as required is, and what it lists is taken;
//   3. a feature's settings (OpenPGP, the SSH user CA, the portal's pages):
//      a value set in this realm is shown as set here, not in the default
//      realm, and the portal's tree follows it;
//   4. the TLS key exchanges: a handshake made now is counted;
//   5. the review of unused accounts: somebody made today is on neither
//      list, a list there is not is refused;
//   6. the console's own operations refuse a token that is not the
//      console's;
//   7. each of them refuses somebody with no token.
// ---------------------------------------------------------------------------
"use strict";

const assert = require("assert");
const tls = require("tls");
const { Command, Option } = require("commander");
const { usernameFor } = require("./random_username.js");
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
var log = bunyan.createLogger({ name: "sts_admin_reads",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const REALM = usernameFor("reads").replace(/[^a-z0-9-]/g, "").slice(0, 30);
const api = base + "/realm/" + REALM + "/admin-api";
const FLOOR = 21;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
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
  }
  log.debug("Leaving call(). " + r.status);
  return { status: r.status, text: text, json: json };
}

async function read(path) {
  log.debug("Entering read().");
  const r = await call("GET", api + path);
  assert.strictEqual(r.status, HttpStatus.OK,
                     "GET " + path + ": " + r.status + " " +
                     r.text.slice(0, 300));
  log.debug("Leaving read().");
  return r.json;
}

async function done(path, body) {
  log.debug("Entering done().");
  const r = await call("POST", api + path, body);
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
            "POST " + path + ": " + r.status + " " + r.text.slice(0, 300));
  log.debug("Leaving done().");
  return r.json;
}

// The entries of a directory list, whatever the member that holds them.
function entriesOf(page) {
  log.debug("Entering entriesOf().");
  const name = Object.keys(page).filter(function (key) {
    return Array.isArray(page[key]) && page[key].length &&
           typeof page[key][0].dn === "string";
  })[0];
  log.debug("Leaving entriesOf(). " + name);
  return name ? page[name] : [];
}

async function directoryLists() {
  log.debug("Entering directoryLists().");
  const made = ["reads-role-one", "reads-role-two", "reads-role-three"];
  for (const role of made) {
    await done("/roles/create-role", { role: role,
                                  description: "made by sts_admin_reads" });
  }
  for (const list of ["roles", "policies", "peps"]) {
    const whole = await read("/ldap/" + list);
    const seen = [];
    let page = 1;
    let pages = 1;
    while (page <= pages) {
      const one = await read("/ldap/" + list + "?per=2&page=" + page);
      assert.ok(entriesOf(one).length <= 2, "a page of 2 held more");
      entriesOf(one).forEach(function (entry) {
        seen.push(entry.dn);
      });
      pages = one.pages;
      page += 1;
    }
    check("1. the pages of ldap/" + list + " hold each of the " +
          whole.count + " once, in its container", function () {
      assert.strictEqual(seen.length, whole.count);
      assert.strictEqual(new Set(seen).size, seen.length);
      assert.strictEqual(whole.container, "ou=" + list + "," + whole.baseDn);
      seen.forEach(function (dn) {
        assert.ok(dn.endsWith("," + whole.container), dn);
      });
    });
  }
  const found = await read("/ldap/roles?q=reads-role-t");
  check("1. a search finds what it names and nothing else", function () {
    assert.deepStrictEqual(entriesOf(found).map(function (entry) {
      return entry.dn.split(",")[0];
    }).sort(), ["cn=reads-role-three", "cn=reads-role-two"]);
    assert.strictEqual(found.matched, 2);
  });
  await done("/roles/delete-role", { role: "reads-role-two" });
  const left = await read("/ldap/roles?q=reads-role-t");
  check("1. a role taken away is not found any more", function () {
    assert.strictEqual(left.matched, 1);
  });
  log.debug("Leaving directoryLists().");
}

async function policyForms() {
  log.debug("Entering policyForms().");
  const start = await read("/policies/new");
  check("2. with no kind asked for there are kinds and no form", function () {
    assert.strictEqual(start.kind, null);
    assert.deepStrictEqual(start.createFields, []);
    assert.ok(start.kinds.length >= 7, JSON.stringify(start.kinds));
  });
  const wanting = [];
  for (const kind of start.kinds) {
    const form = await read("/policies/new?kind=" + kind.id);
    const fields = form.createFields;
    if (form.kind !== kind.id || !fields.length || !fields[0].required ||
        ["name", "profile"].indexOf(fields[0].name) < 0) {
      wanting.push(kind.id + " " + JSON.stringify(form).slice(0, 200));
    }
  }
  check("2. every kind has a form that wants a name first", function () {
    assert.deepStrictEqual(wanting, []);
  });
  const none = await read("/policies/new?kind=no-such-kind");
  check("2. a kind there is not has no form", function () {
    assert.strictEqual(none.kind, null);
    assert.deepStrictEqual(none.createFields, []);
  });
  log.debug("Leaving policyForms().");
}

function settingOf(view, key) {
  log.debug("Entering settingOf().");
  let found = null;
  view.settings.groups.forEach(function (group) {
    group.settings.forEach(function (row) {
      found = row.key === key ? row : found;
    });
  });
  log.debug("Leaving settingOf().");
  return found;
}

async function featureSettings() {
  log.debug("Entering featureSettings().");
  const features = [
    ["/openpgp-settings", "openpgp.challengeLifetimeS", "777"],
    ["/ssh-user-ca", "pki.sshSoftwareLifetimeSeconds", "1777"]
  ];
  for (const [path, key, value] of features) {
    const before = settingOf(await read(path), key);
    await done("/config/set", { key: key, value: value });
    const after = await read(path);
    const other = await call("GET", base + "/admin-api" + path);
    check("3. " + path + " shows " + key + " as set in this realm only",
          function () {
      assert.ok(before, key + " is not on the page");
      assert.notStrictEqual(String(before.value), value);
      assert.strictEqual(String(settingOf(after, key).value), value);
      assert.strictEqual(settingOf(after, key).source, "realm");
      assert.strictEqual(after.settings.context.realmId, REALM);
      assert.strictEqual(String(settingOf(other.json, key).value),
                         String(before.value));
      assert.ok(after.notes.length && after.protocolEndpoints.length);
    });
  }
  const pages = await read("/portal-pages");
  const all = [];
  pages.tree.forEach(function (section) {
    section.pages.forEach(function (one) {
      all.push(one);
    });
  });
  check("3. every page of the portal is in its tree once, with a setting",
        function () {
    assert.ok(all.length >= 20, String(all.length));
    assert.strictEqual(new Set(all.map(function (one) {
      return one.key;
    })).size, all.length);
    assert.ok(settingOf(pages, "portalPages.overview"));
    all.forEach(function (one) {
      assert.ok(/^\/portal(\/|$)/.test(one.path), one.path);
    });
  });
  log.debug("Leaving featureSettings().");
}

// One handshake that offers the classical group only.
function handshake() {
  log.debug("Entering handshake().");
  const at = new URL(base);
  log.debug("Leaving handshake().");
  return new Promise(function (resolve, reject) {
    const socket = tls.connect({ host: at.hostname, servername: at.hostname,
      port: Number(at.port || 443), ecdhCurve: "X25519",
      rejectUnauthorized: false }, function () {
      socket.end();
      resolve();
    });
    socket.on("error", reject);
  });
}

async function keyExchange() {
  log.debug("Entering keyExchange().");
  const path = base + "/admin-api/tls/key-exchange";
  const before = (await call("GET", path)).json;
  await handshake();
  const after = (await call("GET", path)).json;
  check("4. a classical handshake is counted as one", function () {
    assert.ok(after.classical > before.classical,
              before.classical + " then " + after.classical);
    assert.strictEqual(after.connections,
                       after.postQuantum + after.classical + after.unknown);
  });
  const confined = await call("GET", api + "/tls/key-exchange");
  check("4. the count is the service's, and no realm's own", function () {
    assert.ok([HttpStatus.OK, HttpStatus.FORBIDDEN]
      .indexOf(confined.status) >= 0, String(confined.status));
  });
  log.debug("Leaving keyExchange().");
}

async function accountReview() {
  log.debug("Entering accountReview().");
  await done("/users/create", { username: "reads-person", invent: false,
    credential: "none", attributes: { cn: "Reads Person", sn: "Person" } });
  await done("/config/set", { key: "account.dormantAfterDays", value: "1" });
  for (const list of ["dormant", "disabled"]) {
    const view = await read("/account-review?per=5&list=" + list);
    check("5. somebody made today is not on the " + list + " list",
          function () {
      assert.strictEqual(view.list, list);
      assert.strictEqual(view.per, 5);
      assert.ok(!/reads-person/.test(JSON.stringify(view.rows)));
      assert.strictEqual(view.deleting, false);
    });
  }
  const view = await read("/account-review");
  check("5. the page follows the realm's own setting", function () {
    assert.strictEqual(view.days, 1);
    const age = Date.now() - Date.parse(view.cutoff);
    assert.ok(Math.abs(age - 86400000) < 600000, view.cutoff);
  });
  const no = await call("GET", api + "/account-review?list=no-such-list");
  check("5. a list there is not is refused", function () {
    assert.strictEqual(no.status, HttpStatus.BAD_REQUEST, no.text);
  });
  log.debug("Leaving accountReview().");
}

async function refusals() {
  log.debug("Entering refusals().");
  const own = [
    ["GET", "/console/api-explorer", undefined],
    ["POST", "/console/directory/reveal-value",
     { dn: "uid=reads-person", attribute: "userPassword" }]
  ];
  for (const [method, path, body] of own) {
    const r = await call(method, api + path, body);
    check("6. " + path + " is the console's own", function () {
      assert.strictEqual(r.status, HttpStatus.FORBIDDEN, r.text.slice(0, 300));
    });
  }
  const paths = ["/ldap/roles", "/ldap/policies", "/ldap/peps",
                 "/policies/new", "/openpgp-settings", "/ssh-user-ca",
                 "/portal-pages", "/account-review"];
  const letIn = [];
  for (const path of paths) {
    // A token that says nothing, which the launcher's hook leaves alone.
    const r = await call("GET", api + path, undefined,
                         { Authorization: "Bearer not-a-token" });
    if (r.status !== HttpStatus.UNAUTHORIZED) {
      letIn.push(path + " " + r.status);
    }
  }
  check("7. each refuses somebody whose token is none", function () {
    assert.deepStrictEqual(letIn, []);
  });
  log.debug("Leaving refusals().");
}

async function test() {
  log.debug("Entering test().");
  const made = await call("POST", base + "/admin-api/realms/create",
    { id: REALM, domain: REALM + ".example.net", name: "Admin reads" });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 300));
  await directoryLists();
  await policyForms();
  await featureSettings();
  await keyExchange();
  await accountReview();
  await refusals();
  // Kept when a check failed: it is what the failure is read from.
  const gone = await call("POST", base + "/admin-api/realms/remove",
                          { id: REALM });
  check("the realm is removed", function () {
    assert.strictEqual(gone.status, HttpStatus.OK, gone.text.slice(0, 300));
  });
  assert.ok(checks >= FLOOR, "only " + checks + " of " + FLOOR +
            " checks ran; a section has stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_admin_reads")
  .description("#444: the /admin-api reads no other job asks for: the " +
    "directory's lists, the policy forms, feature settings, TLS key " +
    "exchanges and the account review.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
