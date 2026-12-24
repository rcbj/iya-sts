// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_session_management_signed_in.js
//
// ---------------------------------------------------------------------------
// OPENID CONNECT SESSION MANAGEMENT 1.0 WITH SOMEBODY SIGNED IN (#121; #444).
//
// `sts_session_management.js` asks what needs no session. This is the rest
// of what `tests/session_management.js` holds in process and a client can
// see, in two throwaway realms, one account in a browser
// (`authn.multipleAccounts` off; the list of several is
// `sts_multi_account_rules.js`'s):
//
//   a. OFF: a sign-in's answer has no session_state and writes no browser
//      state.
//   b. ON: a sign-in's session_state is section 3's hash over the browser
//      state written beside it, in a cookie a script can read, SameSite=None
//      and Secure over TLS and Lax without; prompt=none keeps the state;
//      form_post, the fragment and a JWT-secured response carry it too; a
//      request without openid neither carries nor writes one.
//   c. A sign-out clears the cookie, prompt=none is then login_required over
//      the empty state in every mode, and the next sign-in has a new state.
//   d. The iframe may be framed by the origins of the realm's own redirect
//      URIs, each once, and not by another realm's; every other page still
//      says frame-ancestors 'none'.
//   e. THE SERVED SCRIPT, run in a VM as a browser would: `unchanged` for the
//      state it holds, `changed` for another origin, another state, none, or
//      a tampered value, `error` for what is no message; the same with no
//      Web Crypto and with one whose digest rejects (#187); and the same
//      from the script a realm with several accounts to a browser serves.
//
// THE REALMS are throwaway and inherit the process's mode.
// OWNED HERE (local: true).
// ---------------------------------------------------------------------------

const assert = require("assert");
const nodeCrypto = require("crypto");
const vm = require("vm");
const { Command, Option } = require("commander");
// An address compared by parsing it, not searched for as text.
const urls = require("./url_match.js");
const names = require("./random_username.js");
const registry = require("./sts_applications.js");
const authnSignin = require("./authn_signin");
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
var log = bunyan.createLogger({ name: "sts_session_management_signed_in",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const ORIGIN = new URL(base).origin;
const STAMP = names.runStamp();
const TAG = STAMP.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 12);
const REALM = "smi-" + TAG;
const OTHER_REALM = "smi-other-" + TAG;
const PERSON = names.usernameFor("smi-person");
const PASSWORD = "Smi-" + nodeCrypto.randomBytes(9).toString("base64url") +
  "-Aa1!";
const APP = "smi-app-" + TAG;
const SECRET = "smi-secret-" + TAG + "-" +
  nodeCrypto.randomBytes(16).toString("hex");
const RP = "https://" + APP + ".example.test";
const REDIRECT = RP + "/cb";
const SECOND_RP = "https://second-" + TAG + ".example.test:8443";
const OTHER_RP = "https://other-" + TAG + ".example.test";
const COOKIE = "sts_op_browser_state";
// The fewest checks a full run makes: a section that stops being called
// fails the job rather than passing quietly.
const FLOOR = 27;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function realmBase(realm) {
  log.debug("Entering realmBase().");
  log.debug("Leaving realmBase().");
  return base + "/realm/" + (realm || REALM);
}

async function ok(url, body, what) {
  log.debug("Entering ok().");
  const r = await fetch(url, { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body) });
  const text = await r.text();
  assert.ok(r.status === HttpStatus.OK && !/"ok":\s*false/.test(text),
            what + ": " + r.status + " " + text.slice(0, 400));
  log.debug("Leaving ok().");
}

async function setting(realm, key, value) {
  log.debug("Entering setting(). " + realm + " " + key);
  await ok(realmBase(realm) + "/admin-api/config/set",
           { key: key, value: value }, "set " + key + " in " + realm);
  log.debug("Leaving setting().");
}

// ---------------------------------------------------------------------------
// ONE BROWSER: a cookie jar, and requests with redirects left to the caller.
// ---------------------------------------------------------------------------
const jar = {};

function cookieOf() {
  log.debug("Entering cookieOf().");
  log.debug("Leaving cookieOf().");
  return Object.keys(jar).map(function (k) {
    return k + "=" + jar[k];
  }).join("; ");
}

// The browser state's name on the wire: product mode puts a prefix on it.
function isState(name) {
  log.debug("Entering isState().");
  log.debug("Leaving isState().");
  return String(name).replace(/^__(?:Host|Secure)-/, "") === COOKIE;
}

function browserState() {
  log.debug("Entering browserState().");
  const name = Object.keys(jar).filter(isState)[0];
  log.debug("Leaving browserState().");
  return name ? jar[name] : "";
}

async function go(method, url, body) {
  log.debug("Entering go(). " + method);
  const headers = {};
  if (Object.keys(jar).length) {
    headers.cookie = cookieOf();
  }
  if (body !== undefined) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
  }
  const absolute = new URL(String(url), base + "/").toString();
  const r = await fetch(absolute, { method: method, redirect: "manual",
                                    headers: headers, body: body });
  const lines = r.headers.getSetCookie();
  lines.forEach(function (one) {
    const pair = one.split(";")[0];
    const at = pair.indexOf("=");
    if (/Max-Age=0/i.test(one) || at === pair.length - 1) {
      delete jar[pair.slice(0, at)];
    } else {
      jar[pair.slice(0, at)] = pair.slice(at + 1);
    }
  });
  const location = r.headers.get("location");
  const out = { status: r.status, text: await r.text(), lines: lines,
                headers: r.headers,
                location: location ? new URL(location, absolute).toString()
                                   : "" };
  log.debug("Leaving go(). status=" + r.status);
  return out;
}

function stateLines(r) {
  log.debug("Entering stateLines().");
  log.debug("Leaving stateLines().");
  return r.lines.filter(function (one) {
    return isState(one.split("=")[0]);
  });
}

// ---------------------------------------------------------------------------
// THE FLOW.
// ---------------------------------------------------------------------------
function authorizeUrl(extra) {
  log.debug("Entering authorizeUrl().");
  const url = realmBase() + "/oauth2/authorize?" + new URLSearchParams(
    Object.assign({
      response_type: "code", client_id: APP, redirect_uri: REDIRECT,
      scope: "openid", state: "st-" + TAG,
      nonce: "n-" + nodeCrypto.randomBytes(9).toString("base64url"),
      code_challenge: nodeCrypto.createHash("sha256")
        .update(nodeCrypto.randomBytes(32)).digest("base64url"),
      code_challenge_method: "S256" }, extra || {})).toString();
  log.debug("Leaving authorizeUrl().");
  return url;
}

// What the client is sent, whichever way the response travels.
function answered(r) {
  log.debug("Entering answered().");
  let found = new URLSearchParams();
  if (r.location && urls.isAt(r.location, REDIRECT)) {
    const at = new URL(r.location);
    found = at.hash ? new URLSearchParams(at.hash.slice(1)) : at.searchParams;
  } else if (r.status === HttpStatus.OK) {
    (r.text.match(/<input type="hidden"[^>]*>/g) || []).forEach(
      function (tag) {
        const name = /name="([^"]+)"/.exec(tag);
        const value = /value="([^"]*)"/.exec(tag);
        if (name) {
          found.set(name[1], value ? value[1].replace(/&amp;/g, "&") : "");
        }
      });
  }
  if (found.get("response")) {
    const claims = JSON.parse(Buffer.from(
      found.get("response").split(".")[1], "base64url").toString("utf8"));
    found = new URLSearchParams();
    Object.keys(claims).forEach(function (k) {
      found.set(k, String(claims[k]));
    });
  }
  log.debug("Leaving answered().");
  return found;
}

async function signIn() {
  log.debug("Entering signIn().");
  let r = await go("GET", authorizeUrl());
  assert.ok(/\/authn\/login/.test(r.location), "the request should go to the " +
            "sign-in screen: " + r.status + " " + r.location + " " +
            r.text.slice(0, 200));
  r = await authnSignin.signInWithJar(realmBase(), r.location,
    { action: "login", username: PERSON, password: PASSWORD }, jar,
    { ignoreOffer: true });
  for (let hops = 0; hops < 8 && r.location &&
       new URL(r.location, base).origin === ORIGIN; hops += 1) {
    r = await go("GET", r.location);
  }
  log.debug("Leaving signIn(). " + r.status);
  return r;
}

async function signOut() {
  log.debug("Entering signOut().");
  const url = realmBase() + "/oauth2/logout";
  let r = await go("GET", url);
  if (/name="confirm_for"/.test(r.text)) {
    const token = /name="confirm_for" value="([^"]*)"/.exec(r.text);
    r = await go("POST", url, new URLSearchParams({ confirm: "yes",
      confirm_for: token ? token[1].replace(/&amp;/g, "&") : "" })
      .toString());
  }
  log.debug("Leaving signOut(). " + r.status);
  return r;
}

// Section 3's formula, written here rather than read from the service.
function holds(sessionState, state) {
  log.debug("Entering holds().");
  const text = String(sessionState || "");
  const salt = text.slice(text.lastIndexOf(".") + 1);
  const digest = nodeCrypto.createHash("sha256")
    .update(APP + " " + RP + " " + state + " " + salt, "utf8")
    .digest("base64url");
  log.debug("Leaving holds().");
  return salt !== "" && text === digest + "." + salt;
}

const MODES = [["query", {}], ["form_post", { response_mode: "form_post" }],
  ["fragment", { response_type: "code id_token" }],
  ["jwt", { response_mode: "jwt" }]];

async function application(realm, id, redirects) {
  log.debug("Entering application(). " + id);
  await ok(realmBase(realm) + "/admin-api/applications/create", {
    identifier: id, name: "Session Management " + id,
    protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: [id], oauthRedirectUri: redirects,
              oauthClientSecret: SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_basic",
              oauthGrantType: ["authorization_code", "implicit"],
              oauthResponseType: ["code", "code id_token"] } },
    "created the application " + id + " in " + realm);
  log.debug("Leaving application().");
}

async function setUp() {
  log.debug("Entering setUp().");
  for (const realm of [REALM, OTHER_REALM]) {
    await ok(base + "/admin-api/realms/create",
             { id: realm, domain: realm + ".example.net",
               name: "Session Management " + realm }, "created " + realm);
  }
  // One address signing in again and again is what risk scoring counts.
  await setting(REALM, "risk.assessSignIns", false);
  await setting(REALM, "authn.multipleAccounts", false);
  await registry.ensurePerson(realmBase(), PERSON, PASSWORD);
  await application(REALM, APP, [REDIRECT]);
  await application(REALM, "smi-second-" + TAG,
                    [SECOND_RP + "/a", SECOND_RP + "/b"]);
  await application(OTHER_REALM, "smi-elsewhere-" + TAG, [OTHER_RP + "/cb"]);
  for (const scope of ["openid", "profile"]) {
    await ok(realmBase() + "/admin-api/consent/grant-global-consent",
             { client: APP, scope: scope }, "consented to " + scope);
  }
  log.debug("Leaving setUp().");
}

async function partOff() {
  log.debug("Entering partOff().");
  log.info("=== a. off ===");
  const r = await signIn();
  const got = answered(r);
  check("a. off: a sign-in's answer has no session_state, and no browser " +
        "state is written", function () {
    assert.ok(got.get("code"), r.status + " " + r.location);
    assert.strictEqual(got.get("session_state"), null);
    assert.strictEqual(browserState(), "");
  });
  await signOut();
  log.debug("Leaving partOff().");
}

async function partOn() {
  log.debug("Entering partOn().");
  log.info("=== b. on ===");
  let r = await signIn();
  let got = answered(r);
  const first = browserState();
  check("b1. a sign-in: session_state over the browser state written beside " +
        "it", function () {
    assert.ok(got.get("code"), r.status + " " + r.location);
    assert.ok(first, r.lines.join(" | "));
    assert.ok(holds(got.get("session_state"), first), r.location);
  });
  const lines = stateLines(r);
  check("b2. the cookie is one a script reads, at /, SameSite=None and " +
        "Secure over TLS and Lax without", function () {
    assert.strictEqual(lines.length, 1, r.lines.join(" | "));
    assert.ok(!/HttpOnly/i.test(lines[0]), lines[0]);
    assert.ok(/; Path=\/(?:;|$)/.test(lines[0]), lines[0]);
    if (base.indexOf("https:") === 0) {
      assert.ok(/; SameSite=None/.test(lines[0]) &&
                /; Secure/.test(lines[0]), lines[0]);
    } else {
      assert.ok(/; SameSite=Lax/.test(lines[0]) &&
                !/; Secure/.test(lines[0]), lines[0]);
    }
  });
  for (const [name, extra] of MODES) {
    r = await go("GET", authorizeUrl(Object.assign({ prompt: "none" },
                                                   extra)));
    got = answered(r);
    check("b3. prompt=none, " + name + ": a code, and a session_state over " +
          "the same browser state", function () {
      assert.ok(got.get("code"), r.status + " " + r.location + " " +
                r.text.slice(0, 300));
      assert.ok(holds(got.get("session_state"), first),
                String(got.get("session_state")));
      assert.strictEqual(browserState(), first);
    });
  }
  r = await go("GET", authorizeUrl({ prompt: "none", scope: "profile" }));
  got = answered(r);
  check("b4. a request without openid carries no session_state and writes " +
        "no browser state", function () {
    assert.ok(got.get("code"), r.status + " " + r.location);
    assert.strictEqual(got.get("session_state"), null);
    assert.deepStrictEqual(stateLines(r), []);
  });

  log.info("=== c. the sign-out ===");
  r = await signOut();
  check("c1. a sign-out clears the browser state", function () {
    assert.ok(stateLines(r).some(function (one) {
      return /=; Path=\/; Max-Age=0/.test(one);
    }), r.status + " " + r.lines.join(" | "));
    assert.strictEqual(browserState(), "");
  });
  for (const [name, extra] of MODES) {
    r = await go("GET", authorizeUrl(Object.assign({ prompt: "none" },
                                                   extra)));
    got = answered(r);
    check("c2. prompt=none, " + name + ": login_required over the empty " +
          "state", function () {
      assert.strictEqual(got.get("error"), "login_required",
                         r.status + " " + r.location);
      assert.ok(holds(got.get("session_state"), ""),
                String(got.get("session_state")));
    });
  }
  r = await signIn();
  got = answered(r);
  check("c3. signing in again makes a new browser state", function () {
    assert.ok(browserState() && browserState() !== first, browserState());
    assert.ok(holds(got.get("session_state"), browserState()), r.location);
  });
  log.debug("Leaving partOn().");
}

function ancestorsOf(r) {
  log.debug("Entering ancestorsOf().");
  const found = /(?:^|; )frame-ancestors ([^;]*)/.exec(
    String(r.headers.get("content-security-policy") || ""));
  log.debug("Leaving ancestorsOf().");
  return found ? found[1].split(" ") : [];
}

async function partFraming() {
  log.debug("Entering partFraming().");
  log.info("=== d. who may frame it ===");
  await setting(OTHER_REALM, "oauth2.sessionManagement", true);
  const here = await go("GET", realmBase() + "/oauth2/check_session");
  const there = await go("GET", realmBase(OTHER_REALM) +
                         "/oauth2/check_session");
  const count = function (r, origin) {
    log.debug("Entering count().");
    log.debug("Leaving count().");
    return ancestorsOf(r).filter(function (one) {
      return one === origin;
    }).length;
  };
  check("d1. the origins of the realm's own redirect URIs, each once, and " +
        "none of another realm's", function () {
    assert.strictEqual(here.status, HttpStatus.OK);
    assert.strictEqual(there.status, HttpStatus.OK);
    assert.deepStrictEqual([count(here, RP), count(here, SECOND_RP),
                            count(here, OTHER_RP)], [1, 1, 0],
                           ancestorsOf(here).join(" "));
    assert.deepStrictEqual([count(there, RP), count(there, SECOND_RP),
                            count(there, OTHER_RP)], [0, 0, 1],
                           ancestorsOf(there).join(" "));
    ancestorsOf(here).concat(ancestorsOf(there)).forEach(function (one) {
      assert.strictEqual(new URL(one).origin, one);
    });
  });
  const post = authorizeUrl({ prompt: "none", response_mode: "form_post" });
  for (const url of [realmBase() + "/", post,
                     realmBase() + "/oauth2/authorize",
                     realmBase() + "/oauth2/check_session.js"]) {
    const r = await go("GET", url);
    check("d2. " + new URL(url).pathname.replace(REALM, "<realm>") +
          " (" + r.status + ") may be framed by nobody", function () {
      assert.deepStrictEqual(ancestorsOf(r), ["'none'"]);
      assert.strictEqual(r.headers.get("x-frame-options"), "DENY");
    });
  }
  log.debug("Leaving partFraming().");
}

// Runs the served script with `cookie` as document.cookie, sends it one
// message from `origin`, and reads what it posts back and to whom.
async function askScript(script, cookie, origin, data, webCrypto) {
  log.debug("Entering askScript().");
  let handler = null;
  const window = { crypto: webCrypto,
                   addEventListener: function (type, fn) {
                     handler = type === "message" ? fn : handler;
                   } };
  vm.runInContext(script, vm.createContext({ window: window,
    document: { cookie: cookie }, btoa: btoa, TextEncoder: TextEncoder }));
  const answer = await new Promise(function (resolve) {
    const late = setTimeout(function () {
      resolve("(no answer)");
    }, 5000);
    handler({ data: data, origin: origin,
              source: { postMessage: function (text, to) {
                clearTimeout(late);
                resolve(text + " to " + to);
              } } });
  });
  log.debug("Leaving askScript(). " + answer);
  return answer;
}

function stateFor(client, origin, state) {
  log.debug("Entering stateFor().");
  const salt = nodeCrypto.randomBytes(16).toString("base64url");
  log.debug("Leaving stateFor().");
  return nodeCrypto.createHash("sha256")
    .update(client + " " + origin + " " + state + " " + salt, "utf8")
    .digest("base64url") + "." + salt;
}

async function partScript() {
  log.debug("Entering partScript().");
  log.info("=== e. the script ===");
  const rejecting = { subtle: { digest: function () {
    return Promise.reject(new Error("not implemented"));
  } } };
  const engines = [["Web Crypto", nodeCrypto.webcrypto],
    ["no Web Crypto", undefined], ["a digest that rejects", rejecting]];
  const evil = "https://evil.example";
  // Longer than a hash's block, a space in it, and not all ASCII.
  const long = "my client \u00e9\u20ac " + "x".repeat(150);
  for (const several of [false, true]) {
    await setting(REALM, "authn.multipleAccounts", several);
    const page = await go("GET", realmBase() + "/oauth2/check_session");
    const found = /<script\b[^>]*>([\s\S]*?)<\/script\s*>/i.exec(page.text);
    const script = found ? found[1] : "";
    const which = several ? "several accounts" : "one account";
    const held = stateFor(APP, RP, "BS1");
    const none = stateFor(APP, RP, "");
    const spaced = stateFor(long, RP, "BS1");
    const tampered = (held[0] === "Z" ? "Y" : "Z") + held.slice(1);
    const cookie = "other=1; " + COOKIE + "=BS1; x=y";
    const cases = [["its own state", cookie, RP, APP + " " + held,
                    "unchanged"],
      ["under the wire's prefix", "__Host-" + COOKIE + "=BS1", RP,
       APP + " " + held, "unchanged"],
      ["another origin", cookie, evil, APP + " " + held, "changed"],
      ["another state", COOKIE + "=BS2", RP, APP + " " + held, "changed"],
      ["signed out", "", RP, APP + " " + held, "changed"],
      ["signed out as it was", "", RP, APP + " " + none, "unchanged"],
      ["a long client_id with spaces", cookie, RP, long + " " + spaced,
       "unchanged"],
      ["a tampered value", cookie, RP, APP + " " + tampered, "changed"]];
    for (const [engine, webCrypto] of engines) {
      const wrong = [];
      for (const [name, jarred, origin, message, expected] of cases) {
        const got = await askScript(script, jarred, origin, message,
                                    webCrypto);
        if (got !== expected + " to " + origin) {
          wrong.push(name + ": " + got);
        }
      }
      check("e1. " + which + ", " + engine + ": " + cases.length +
            " questions answered, each to the origin that asked",
            function () {
        assert.deepStrictEqual(wrong, []);
      });
    }
    const errors = [];
    for (const bad of ["nospace", APP + " nodot", APP + " abc.",
                       " abc.def", { not: "a string" }]) {
      errors.push(await askScript(script, cookie, RP, bad,
                                  nodeCrypto.webcrypto));
    }
    check("e2. " + which + ": what is no message is `error`", function () {
      assert.deepStrictEqual(errors, errors.map(function () {
        return "error to " + RP;
      }));
    });
  }
  log.debug("Leaving partScript().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Session Management with a session at " + base + ", realms " +
           REALM + " and " + OTHER_REALM);
  await setUp();
  await partOff();
  await setting(REALM, "oauth2.sessionManagement", true);
  await partOn();
  await partFraming();
  await partScript();
  assert.ok(checks >= FLOOR, "only " + checks + " checks ran; a section " +
            "has stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_session_management_signed_in")
  .description("OpenID Connect Session Management 1.0 with somebody signed " +
               "in: session_state in every mode, the browser state's cookie, " +
               "a sign-out, and who may frame the iframe.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
