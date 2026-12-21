// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_audit_session.js
//
// ---------------------------------------------------------------------------
// ONE SESSION'S AUDIT ROWS, OVER THE WIRE (#1332).
//
// In a development realm of its own, two people sign in in browsers of
// their own. GET /admin-api/audit?session= returns the rows whose
// detail.sessionId is that browser's stable sid and not the other
// person's. An unknown sid is an empty list. A leading space is trimmed.
// The cookie handle is not the filter value: the sid is the part of
// sts_session before the first dot.
//
// OWNED HERE (local: true). Not a #444 job, so it is not behind
// STS_TEST_444.
// ---------------------------------------------------------------------------

const urls = require("./url_match.js");
const authnSignin = require("./authn_signin");
const nodeCrypto = require("crypto");
const names = require("./random_username.js");
const HttpStatus = require('../../common/http_status');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  appconfigProblem = e;
  appconfig = {};
}
const bunyan = require("bunyan");
const log = bunyan.createLogger({ name: "sts_audit_session",
                                  level: appconfig.LOG_LEVEL ||
                                         process.env.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is " +
            "empty: " + appconfigProblem.message);
}

const stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
const base = String(process.env.OID4VCI_ISSUER_URL ||
                    stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(-10);
const PASSWORD = "AudSes-" + nodeCrypto.randomBytes(9).toString("base64url") +
  "-9a!";
const AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 " +
  "sts_audit_session/1.0 (" + STAMP + ")";

let checks = 0;
const failures = [];

async function check(what, fn) {
  log.debug("Entering check(). " + what);
  try {
    await fn();
    checks += 1;
    log.info("  [ok] " + what);
  } catch (e) {
    log.debug("Caught in check(): " + ((e && e.message) || e));
    failures.push(what + " — " + ((e && e.message) || e));
    log.error("  [FAILED] " + what + "  — " + ((e && e.message) || e));
  }
  log.debug("Leaving check().");
}

function must(condition, message) {
  log.debug("Entering must().");
  if (!condition) {
    log.debug("Leaving must(). Refused.");
    throw new Error("SETUP: " + message);
  }
  log.debug("Leaving must().");
}

function expect(condition, message) {
  log.debug("Entering expect().");
  if (!condition) {
    log.debug("Leaving expect(). Refused.");
    throw new Error(String(message));
  }
  log.debug("Leaving expect().");
}

function form(o) {
  log.debug("Entering form().");
  log.debug("Leaving form().");
  return new URLSearchParams(o).toString();
}

function realmBase(realm) {
  log.debug("Entering realmBase().");
  log.debug("Leaving realmBase().");
  return base + "/realm/" + realm;
}

async function send(url, options) {
  log.debug("Entering send(). url=" + url);
  const r = await fetch(url, Object.assign({ redirect: "manual" },
                                           options || {}));
  const raw = await r.text();
  let body = null;
  try {
    body = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in send(): " + ((e && e.message) || e));
    body = null;
  }
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, body: body, raw: raw,
           location: r.headers.get("location") || "", headers: r.headers };
}

function postJson(url, payload) {
  log.debug("Entering postJson().");
  log.debug("Leaving postJson().");
  return send(url, { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}) });
}

function api(realm, method, p, payload) {
  log.debug("Entering api(). " + method + " " + p);
  const url = (realm ? realmBase(realm) : base) + "/admin-api" + p;
  log.debug("Leaving api().");
  if (method === "GET") {
    return send(url);
  }
  return postJson(url, payload);
}

async function apiOk(realm, p, payload, what) {
  log.debug("Entering apiOk(). " + p);
  const r = await api(realm, "POST", p, payload);
  must(r.status === HttpStatus.OK && r.body && r.body.ok !== false,
       (what || p) + " answered " + r.status + " " + r.raw.slice(0, 400));
  log.debug("Leaving apiOk().");
  return r.body;
}

const MADE = [];
async function makeRealm(stem) {
  log.debug("Entering makeRealm(). " + stem);
  const id = (stem + "-" + STAMP).slice(0, 31);
  await apiOk(null, "/realms/create", { id: id, domain: id + ".example.net",
    name: stem + " " + STAMP }, "created the realm " + id);
  MADE.push(id);
  await apiOk(null, "/realms/set", { id: id, key: "global.mode",
    value: "development" }, "set " + id + " to development");
  log.debug("Leaving makeRealm(). " + id);
  return id;
}

async function createPerson(realm, username) {
  log.debug("Entering createPerson(). " + username);
  await apiOk(realm, "/users/create", {
    username: username, invent: false,
    attributes: { cn: "Probe " + username, givenName: "Probe",
                  sn: username, mail: username + "@" + realm + ".example" },
    credential: "password", password: PASSWORD }, "created " + username);
  log.debug("Leaving createPerson().");
}

function browser() {
  log.debug("Entering browser().");
  const jar = {};
  const self = {
    jar: jar,
    cookie: function cookieOf() {
      log.debug("Entering cookieOf().");
      log.debug("Leaving cookieOf().");
      return Object.keys(jar).map(function (k) {
        return k + "=" + jar[k];
      }).join("; ");
    },
    go: async function go(method, url, body, extra) {
      log.debug("Entering go(). " + method + " " + url);
      const headers = Object.assign({ "User-Agent": AGENT }, extra || {});
      const cookie = self.cookie();
      if (cookie) {
        headers.cookie = cookie;
      }
      if (body !== undefined) {
        headers["Content-Type"] = "application/x-www-form-urlencoded";
      }
      const absolute = /^https?:\/\//i.test(url) ? url : base + url;
      const r = await fetch(absolute, { method: method, redirect: "manual",
                                        headers: headers, body: body });
      const set = r.headers.getSetCookie ? r.headers.getSetCookie() : [];
      set.forEach(function (one) {
        const pair = String(one).split(";")[0];
        const at = pair.indexOf("=");
        if (at <= 0) {
          return;
        }
        const value = pair.slice(at + 1);
        if (value === "" || /Expires=Thu, 01 Jan 1970/i.test(String(one))) {
          delete jar[pair.slice(0, at)];
        } else {
          jar[pair.slice(0, at)] = value;
        }
      });
      const text = await r.text();
      log.debug("Leaving go(). status=" + r.status);
      return { status: r.status, location: r.headers.get("location") || "",
               text: text, url: absolute };
    }
  };
  log.debug("Leaving browser().");
  return self;
}

function sentToSignIn(r) {
  log.debug("Entering sentToSignIn().");
  log.debug("Leaving sentToSignIn().");
  return (r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) &&
    /\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(r.location);
}

function pkce() {
  log.debug("Entering pkce().");
  const verifier = nodeCrypto.randomBytes(32).toString("base64url");
  log.debug("Leaving pkce().");
  return { verifier: verifier,
           challenge: nodeCrypto.createHash("sha256").update(verifier)
             .digest("base64url") };
}

function authorizeUrl(extra) {
  log.debug("Entering authorizeUrl().");
  const p = pkce();
  log.debug("Leaving authorizeUrl().");
  return realmBase(REALM) + "/oauth2/authorize?" + form(Object.assign({
    client_id: APP, response_type: "code", redirect_uri: REDIRECT,
    scope: "openid", state: "s", nonce: "n" + Date.now() +
    nodeCrypto.randomBytes(8).toString("hex"), code_challenge: p.challenge,
    code_challenge_method: "S256" }, extra || {}));
}

function gotCode(r) {
  log.debug("Entering gotCode().");
  log.debug("Leaving gotCode().");
  return (r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) &&
    urls.isAt(r.location, REDIRECT) && /[?&]code=/.test(r.location);
}

async function signIn(who) {
  log.debug("Entering signIn(). " + who);
  const br = browser();
  const start = await br.go("GET", authorizeUrl());
  if (!sentToSignIn(start)) {
    log.debug("Leaving signIn(). No screen.");
    return { b: br, ok: gotCode(start),
             shown: start.status + " " + start.location };
  }
  const sent = await authnSignin.signInWithJar(realmBase(REALM),
    new URL(start.location, realmBase(REALM) + "/").toString(),
    { action: "login", username: who, password: PASSWORD }, br.jar,
    { ignoreOffer: true, headers: { "User-Agent": AGENT } });
  let landed = null;
  if (sent.status === HttpStatus.SEE_OTHER && sent.location) {
    landed = await br.go("GET", new URL(sent.location,
                                        realmBase(REALM) + "/").toString());
  }
  const out = { b: br, ok: !!landed && gotCode(landed),
    shown: sent.status + " " + (sent.answer && sent.answer.next) + " " +
           (landed ? landed.status + " " + landed.location : "") };
  log.debug("Leaving signIn(). " + out.shown);
  return out;
}

function sidOf(jar) {
  log.debug("Entering sidOf().");
  const raw = String(jar.sts_session || jar["__Host-sts_session"] || "");
  const dot = raw.indexOf(".");
  log.debug("Leaving sidOf().");
  return dot > 0 ? raw.slice(0, dot) : raw;
}

async function auditFor(session) {
  log.debug("Entering auditFor().");
  const r = await api(REALM, "GET", "/audit?per=300&session=" +
                      encodeURIComponent(session));
  log.debug("Leaving auditFor().");
  return r;
}

function eventsOf(r) {
  log.debug("Entering eventsOf().");
  const body = r && r.body && typeof r.body === "object" ? r.body : {};
  const events = Array.isArray(body.events) ? body.events : [];
  log.debug("Leaving eventsOf().");
  return events;
}

async function removeRealms() {
  log.debug("Entering removeRealms().");
  if (process.env.STS_TEST_REMOVE_REALMS !== "1") {
    log.debug("Leaving removeRealms(). Not asked to.");
    return;
  }
  for (const id of MADE) {
    const r = await postJson(base + "/admin-api/realms/remove", { id: id });
    log.info("removed the realm " + id + " (" + r.status + ")");
  }
  log.debug("Leaving removeRealms().");
}

const APP = "auds-" + STAMP;
const REDIRECT = "https://rp-" + STAMP + ".auds.example/cb";
const PEOPLE = ["asa", "asb"].map(function (stem) {
  return names.usernameFor(stem);
});
let REALM = "";

async function test() {
  log.debug("Entering test().");
  REALM = await makeRealm("ases");
  await createPerson(REALM, PEOPLE[0]);
  await createPerson(REALM, PEOPLE[1]);
  await apiOk(REALM, "/applications/create", { identifier: APP, name: APP,
    kind: "oauth2-client", protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: [APP], oauthRedirectUri: [REDIRECT],
              oauthGrantType: ["authorization_code"],
              oauthResponseType: ["code"], oauthAllowedScope: ["openid"],
              oauthTokenEndpointAuthMethod: "none" } }, "the client");
  await apiOk(REALM, "/consent/grant-global-consent",
              { client: APP, scope: "openid" }, "consented openid");

  const alice = await signIn(PEOPLE[0]);
  const bob = await signIn(PEOPLE[1]);
  must(alice.ok, "alice signed in: " + alice.shown);
  must(bob.ok, "bob signed in: " + bob.shown);
  const aliceSid = sidOf(alice.b.jar);
  const bobSid = sidOf(bob.b.jar);
  must(aliceSid && bobSid && aliceSid !== bobSid,
       "two sids: " + aliceSid + " / " + bobSid);

  const aliceAudit = await auditFor(aliceSid);
  const bobAudit = await auditFor(bobSid);
  await check("alice's session returns her rows and not bob's",
              async function () {
    expect(aliceAudit.status === HttpStatus.OK, aliceAudit.raw.slice(0, 300));
    expect(aliceAudit.body && aliceAudit.body.filter &&
           aliceAudit.body.filter.session === aliceSid,
           JSON.stringify(aliceAudit.body && aliceAudit.body.filter));
    const events = eventsOf(aliceAudit);
    expect(events.length >= 1 &&
           Number(aliceAudit.body.matched) >= 1, "no rows");
    expect(events.every(function (row) {
      return row.detail && row.detail.sessionId === aliceSid;
    }), JSON.stringify(events.map(function (row) {
      return row.detail && row.detail.sessionId;
    })));
    expect(events.some(function (row) {
      return row.action === "session.start";
    }), "no session.start");
    expect(!events.some(function (row) {
      return row.detail && row.detail.sessionId === bobSid;
    }), "bob's sid was in alice's list");
  });
  await check("bob's session returns his rows and not alice's",
              async function () {
    const events = eventsOf(bobAudit);
    expect(bobAudit.status === HttpStatus.OK && events.length >= 1, "no rows");
    expect(events.every(function (row) {
      return row.detail && row.detail.sessionId === bobSid;
    }), "a row named somebody else");
    const aliceSeqs = eventsOf(aliceAudit).map(function (row) {
      return row.seq;
    });
    expect(!events.some(function (row) {
      return aliceSeqs.indexOf(row.seq) >= 0;
    }), "a sequence number was in both lists");
  });

  const unknown = "nosuch-" + STAMP;
  const none = await auditFor(unknown);
  await check("a sid nobody holds is an empty list", async function () {
    expect(none.status === HttpStatus.OK, none.raw.slice(0, 200));
    expect(none.body && none.body.filter &&
           none.body.filter.session === unknown,
           JSON.stringify(none.body && none.body.filter));
    expect(eventsOf(none).length === 0 && none.body.matched === 0,
           JSON.stringify({ matched: none.body && none.body.matched,
                            n: eventsOf(none).length }));
  });

  const spaced = await auditFor(" " + aliceSid);
  await check("a leading space is trimmed and still matches",
              async function () {
    expect(spaced.status === HttpStatus.OK && spaced.body && spaced.body
      .filter &&
           spaced.body.filter.session === aliceSid,
           JSON.stringify(spaced.body && spaced.body.filter));
    expect(spaced.body.matched === aliceAudit.body.matched,
           String(spaced.body.matched) + " vs " +
           String(aliceAudit.body.matched));
  });

  if (aliceSid.toUpperCase() !== aliceSid) {
    const folded = await auditFor(aliceSid.toUpperCase());
    await check("the match is case-sensitive", async function () {
      expect(folded.status === HttpStatus.OK && folded.body &&
             folded.body.matched === 0,
             JSON.stringify(folded.body && folded.body.matched));
    });
  }
  log.debug("Leaving test().");
}

async function main() {
  log.debug("Entering main().");
  let failure = null;
  try {
    await test();
  } catch (e) {
    log.debug("Caught in main(): " + ((e && e.message) || e));
    failure = e;
  }
  try {
    await removeRealms();
  } catch (e) {
    log.debug("Caught in main(): " + ((e && e.message) || e));
    log.warn("removing the realms failed: " + ((e && e.message) || e));
  }
  if (failure) {
    log.error("Test failed: " + ((failure && failure.stack) || failure));
    log.debug("Leaving main(). Failed.");
    process.exit(1);
  }
  if (failures.length) {
    log.error(failures.length + " check(s) FAILED:\n  " +
              failures.join("\n  "));
    log.debug("Leaving main(). Failed.");
    process.exit(1);
  }
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving main().");
}

main();
