// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// ===========================================================================
// sts_token_standing.js — A TOKEN IS JUDGED IN THE REALM THAT ISSUED IT.
//
// The default realm's administrators reach every realm's management API and
// reports with a token the default realm issued. What that token stands on —
// whether it is revoked, its account, its sign-on session, its roles — is
// the default realm's to say, whichever realm the request is about
// (`common/token_standing.ts`). Each is changed here and the SAME token used
// again at both realms, for a read, a write and the console's own frame:
//
//   A. a service administrator's console token: revoked, its account
//      disabled, signed out, its role taken away, its account deleted;
//   B. the same for a token issued on no sign-on session, from the password
//      grant (development only: product has no such grant);
//   C. a realm's own administrator, at their own realm: revoked, and
//      disabled; and the default realm refuses to revoke their token,
//      because a token is revoked in the realm that issued it;
//   D. a service administrator's report token, revoked (development only:
//      product's policy refuses the sign-in this job makes there).
//
// `tests/token_standing.js` holds what no request can reach: a register that
// cannot be read. `local: true`: the realms and their administrators are
// this service's own.
//
// Its realm, its people and its application are removed when it passes. A
// second administrator stands in each roster throughout, so a role taken
// away is never the last one.
// ===========================================================================

"use strict";

const assert = require("assert");
const { usernameFor, runStamp } = require("./random_username.js");
const consoleSignIn = require("./console_signin.js");
const reportSignIn = require("./report_signin.js");
const registry = require("./sts_applications.js");
const HttpStatus = require("../../common/http_status");

const bunyan = require("bunyan");
const log = bunyan.createLogger({ name: "sts_token_standing",
                                  level: process.env.STS_LOG_LEVEL || "info" });

const base = String(registry.stsBaseFromEnv() || "https://localhost:8081")
  .replace(/\/+$/, "");
const STAMP = runStamp();
const REALM = "ts-" + STAMP;
const R = "/realm/" + REALM;
const APP = "ts-app-" + STAMP;
const people = [];

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  ✓ " + what);
  log.debug("Leaving check().");
}

// The management API as the run's own administrator (the preload's token).
async function admin(method, path, payload, tolerate) {
  log.debug("Entering admin(). " + method + " " + path);
  const r = await fetch(base + path, {
    method: method,
    headers: payload ? { "content-type": "application/json" } : {},
    body: payload ? JSON.stringify(payload) : undefined
  });
  const text = await r.text();
  assert.ok(tolerate || r.status === HttpStatus.OK, method + " " + path +
            " answered " + r.status + " " + text.slice(0, 300));
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in admin(): " + ((e && e.message) || e));
    json = null;
  }
  log.debug("Leaving admin(). " + r.status);
  return { status: r.status, json: json, text: text };
}

// One request with a token this file holds, and never another: a client
// that renewed a refused token would hide what is being asked.
async function ask(held, method, path, payload) {
  log.debug("Entering ask(). " + method + " " + path);
  const url = base + path;
  let status = 0;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const headers = held.key
      ? { authorization: "DPoP " + held.token,
          dpop: held.key.proof(method, url, held.token) }
      : { authorization: "Bearer " + held.token };
    if (payload) {
      headers["content-type"] = "application/json";
    }
    const r = await fetch(url, { method: method, headers: headers,
      body: payload ? JSON.stringify(payload) : undefined });
    if (held.key) {
      held.key.keepNonce(r);
    }
    await r.text();
    status = r.status;
    if (!/use_dpop_nonce/.test(r.headers.get("www-authenticate") || "")) {
      break;
    }
  }
  log.debug("Leaving ask(). " + status);
  return status;
}

// The statuses of the same requests at both realms: a read in each, then a
// write and (for a console token) the frame in the other one.
async function everywhere(held) {
  log.debug("Entering everywhere().");
  const out = [
    await ask(held, "GET", "/admin-api/users?per=1"),
    await ask(held, "GET", R + "/admin-api/users?per=1"),
    await ask(held, "POST", R + "/admin-api/config/set",
              { key: "groups.claim", value: "true" })];
  if (held.key) {
    out.push(await ask(held, "GET", R + "/admin-api/console"));
  }
  log.debug("Leaving everywhere(). " + out.join(" "));
  return out;
}

function all(statuses, wanted) {
  log.debug("Entering all().");
  log.debug("Leaving all().");
  return statuses.every(function (one) {
    return one === wanted;
  });
}

let made = 0;
async function administrator(prefix) {
  log.debug("Entering administrator().");
  made += 1;
  const user = usernameFor("ts" + String.fromCharCode(96 + made));
  people.push({ prefix: prefix, user: user });
  await consoleSignIn.ensureConsoleAccount(base + prefix, user,
                                           log.info.bind(log));
  await admin("POST", prefix + "/admin-api/rbac/grant",
              { username: user, role: "write" });
  log.debug("Leaving administrator(). " + user);
  return user;
}

async function consoleToken(prefix, user) {
  log.debug("Entering consoleToken().");
  // The console's document first: serving it registers its callback.
  await (await fetch(base + prefix + "/admin")).text();
  const client = await consoleSignIn.signInToTheConsole(base + prefix, user,
                                                        log);
  log.debug("Leaving consoleToken().");
  return { token: client.token, key: client.key };
}

async function passwordToken(secret, user) {
  log.debug("Entering passwordToken().");
  const r = await fetch(base + "/oauth2/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded",
      authorization: "Basic " + Buffer.from(APP + ":" + secret)
        .toString("base64") },
    body: new URLSearchParams({ grant_type: "password", username: user,
      password: consoleSignIn.consolePasswordFor(user),
      scope: "admin:read admin:write", resource: base + "/admin-api" })
      .toString()
  });
  const body = await r.json();
  assert.ok(body.access_token, "the password grant answered " + r.status +
            " " + JSON.stringify(body).slice(0, 300));
  log.debug("Leaving passwordToken().");
  return { token: body.access_token, key: null };
}

// What ends a token, by the administrator's own operations.
const ENDS = [
  ["revoked", function (prefix, user, token) {
    return admin("POST", prefix + "/admin-api/tokens/revoke",
                 { target: token });
  }],
  ["its account disabled", function (prefix, user) {
    return admin("POST", prefix + "/admin-api/users/disable",
                 { user: user, reason: "sts_token_standing" });
  }],
  ["signed out", function (prefix, user) {
    return admin("POST", prefix + "/admin-api/logout/global", { user: user });
  }],
  ["its role taken away", function (prefix, user) {
    return admin("POST", prefix + "/admin-api/rbac/revoke",
                 { username: user, role: "write" });
  }],
  ["its account deleted", function (prefix, user) {
    return admin("POST", prefix + "/admin-api/users/delete", { user: user });
  }]
];

async function eachEnd(section, tokenFor, open) {
  log.debug("Entering eachEnd(). " + section);
  for (const [what, act] of ENDS) {
    if (open && what === "its role taken away") {
      // Development's console is open until its bootstrap window is claimed,
      // and then a role taken away takes nothing.
      log.info("  - " + section + what + ": the console is open to anyone");
      continue;
    }
    const user = await administrator("");
    const held = await tokenFor(user);
    const before = await everywhere(held);
    await act("", user, held.token);
    const after = await everywhere(held);
    check(section + what + ": the token stops at both realms", function () {
      assert.ok(all(before, HttpStatus.OK), "before: " + before.join(" "));
      if (what === "its role taken away") {
        assert.ok(after.slice(0, 3).every(function (one) {
          return one === HttpStatus.UNAUTHORIZED ||
                 one === HttpStatus.FORBIDDEN;
        }), "after: " + after.join(" "));
        return;
      }
      if (what === "its account deleted") {
        // A deletion takes the roles and the token, two facts that reach
        // each request worker in turn: the first door asked may know only
        // that the roles are gone, and refuses for that.
        assert.ok(after.every(function (one) {
          return one === HttpStatus.UNAUTHORIZED ||
                 one === HttpStatus.FORBIDDEN;
        }), "after: " + after.join(" "));
        return;
      }
      assert.ok(all(after, HttpStatus.UNAUTHORIZED),
                "after: " + after.join(" "));
    });
  }
  log.debug("Leaving eachEnd().");
}

async function test() {
  log.debug("Entering test().");
  const product = await registry.isProduct(base);
  await admin("POST", "/admin-api/realms/create",
              { id: REALM, domain: REALM + ".example.net", name: REALM });
  await administrator("");
  await administrator(R);
  const roster = await admin("GET", "/admin-api/rbac");
  const open = !!(roster.json && roster.json.openToAnyone);

  log.info("=== A. a service administrator's console token ===");
  await eachEnd("A. ", function (user) {
    return consoleToken("", user);
  }, open);

  if (product) {
    log.info("=== B. skipped: product has no password grant ===");
  } else {
    log.info("=== B. a token issued on no sign-on session ===");
    await admin("POST", "/admin-api/applications/create", {
      identifier: APP, name: APP, protocols: ["oauth2"], fields: {
        oauthTokenEndpointAuthMethod: "client_secret_basic",
        oauthGrantType: ["password"],
        oauthGlobalConsent: ["admin:read", "admin:write"],
        oauthDelegatedPermission: ["urn:sts:admin-api:admin:read",
                                   "urn:sts:admin-api:admin:write"] } });
    const secret = (await admin("POST",
      "/admin-api/applications/regenerate-secret", { application: APP }))
      .json.clientSecret;
    await eachEnd("B. ", function (user) {
      return passwordToken(secret, user);
    }, open);
  }

  log.info("=== C. a realm's own administrator ===");
  const local = await administrator(R);
  const localHeld = await consoleToken(R, local);
  const own = await ask(localHeld, "GET", R + "/admin-api/users?per=1");
  const away = await ask(localHeld, "GET", "/admin-api/users?per=1");
  const elsewhere = await admin("POST", "/admin-api/tokens/revoke",
                                { target: localHeld.token }, true);
  const ownStill = await ask(localHeld, "GET", R + "/admin-api/users?per=1");
  check("C. the default realm refuses to revoke it, names the realm that " +
        "can, and the token still stands", function () {
    assert.strictEqual(elsewhere.status, HttpStatus.BAD_REQUEST,
                       elsewhere.text);
    assert.ok(elsewhere.text.indexOf(REALM) >= 0, elsewhere.text);
    assert.ok(elsewhere.text.indexOf(localHeld.token) < 0,
              "the answer repeats the token");
    assert.strictEqual(ownStill, HttpStatus.OK);
  });
  await admin("POST", R + "/admin-api/tokens/revoke",
              { target: localHeld.token });
  const ownAfter = await ask(localHeld, "GET", R + "/admin-api/users?per=1");
  check("C. their token is their realm's alone, and stops there", function () {
    assert.deepStrictEqual([own, away, ownAfter],
      [HttpStatus.OK, HttpStatus.UNAUTHORIZED, HttpStatus.UNAUTHORIZED]);
  });

  const locked = await administrator(R);
  const lockedHeld = await consoleToken(R, locked);
  const lockedBefore = await ask(lockedHeld, "GET",
                                 R + "/admin-api/users?per=1");
  await admin("POST", R + "/admin-api/users/disable",
              { user: locked, reason: "sts_token_standing" });
  const lockedAfter = await ask(lockedHeld, "GET",
                                R + "/admin-api/users?per=1");
  check("C. an administrator whose account is disabled is refused at their " +
        "own realm", function () {
    assert.deepStrictEqual([lockedBefore, lockedAfter],
                           [HttpStatus.OK, HttpStatus.UNAUTHORIZED]);
  });

  log.info("=== D. a service administrator's report token ===");
  let report = null;
  if (product) {
    // The report kit's sign-in is refused by policy there.
    log.info("  - D. skipped: product's policy refuses this sign-in");
  } else {
    const reader = await administrator("");
    report = await reportSignIn.signInToReport(base, reader, null,
      { password: consoleSignIn.consolePasswordFor(reader) });
  }
  if (report) {
    const held = { token: report.token, key: report.key };
    const catalogs = async function () {
      return [await ask(held, "GET", "/report-api/catalog"),
              await ask(held, "GET", R + "/report-api/catalog")];
    };
    const before = await catalogs();
    await admin("POST", "/admin-api/tokens/revoke", { target: held.token });
    const after = await catalogs();
    check("D. revoked, it stops at both realms' reports", function () {
      assert.ok(all(before, HttpStatus.OK), "before: " + before.join(" "));
      assert.ok(all(after, HttpStatus.UNAUTHORIZED),
                "after: " + after.join(" "));
    });
  }

  // Passed: what this made is removed. A person of the realm goes with it.
  for (const one of people) {
    if (!one.prefix) {
      await admin("POST", "/admin-api/users/delete", { user: one.user }, true);
    }
  }
  if (!product) {
    await registry.forget(base, APP);
  }
  await admin("POST", "/admin-api/realms/remove", { id: REALM });
  log.info(checks + " checks passed.");
  log.debug("Leaving test().");
}

test().then(function () {
  log.info("Test completed successfully.");
}, function (e) {
  log.error("Test failed: " + ((e && e.stack) || e));
  process.exit(1);
});
