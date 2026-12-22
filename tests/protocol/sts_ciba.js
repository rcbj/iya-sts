// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ciba.js
//
// ---------------------------------------------------------------------------
// OPENID CONNECT CIBA CORE 1.0 (#131, 2026-09-23), over HTTP, in a throwaway
// realm with oauth2.ciba on.
//
//   1. DISCOVERY: the endpoint, the three modes, the grant.
//   2. THE ENDPOINT'S REFUSALS: no client authentication; a client with no
//      delivery mode; no openid; two hints; a name nobody holds
//      (unknown_user_id, in both modes).
//   3. POLL: the acknowledgement; authorization_pending, then slow_down;
//      the person approves on /portal/ciba, where the binding message is
//      shown; the tokens, once.
//   4. DENY on the portal: access_denied.
//   5. THE USER CODE: missing, wrong, then set by the person on the portal
//      and accepted.
//   6. PING AND PUSH (development only — product will not dial this job's
//      listener, an internal address): the ping names the request with the
//      client's Bearer and the token request answers; the push carries the
//      tokens, the ID Token naming the request.
//   7. THE REQUEST'S LIFE AND ITS REGISTRATION (D12, #444: carries over
//      `tests/ciba.js`): section 4's registration rules at RFC 7591
//      registration (an unknown delivery mode, ping with no notification
//      endpoint, and a ping client's members echoed); the per-person bound
//      (`oauth2.cibaMaxPendingPerPerson`) refusing access_denied; another
//      client's poll finding nothing; only the hinted person answering, and
//      once; a request nobody answered expiring (expired_token); and in
//      development the notification's fate — 503, 503, 204 delivered on the
//      third attempt, 400 not retried, and the sweep telling a push client
//      its unanswered request expired. NOT carried: the user code's hash and
//      the stores' digests (`ciba.js` 3 and 6, store internals, class (d)).
//
// OWNED HERE (local: true): this repository's authorization server and
// portal. The portal is a static application since #568: the person signs
// in to it as its public client and answers through `/account-api`.
// ---------------------------------------------------------------------------

const assert = require("assert");
const crypto = require("crypto");
const https = require("https");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const registry = require("./sts_applications.js");
const facts = require("./service_facts.js");
const testCa = require("./outbound_test_ca.js");
const portalSignin = require("./portal_signin.js");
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
var log = bunyan.createLogger({ name: "sts_ciba",
                                level: appconfig.LOG_LEVEL ||
                                       process.env.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var root = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp();
const REALM = ("ciba-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                             .slice(0, 31);
const base = root + "/realm/" + REALM;
const api = base + "/admin-api";
const HOLDER = names.usernameFor("ciba-holder");
const PASSWORD = "Ciba-holder-" + crypto.randomBytes(9).toString("base64url") +
                 "-Aa1!";
const SECRET = "ciba-secret-" + crypto.randomBytes(12).toString("hex");
const GRANT = "urn:openid:params:grant-type:ciba";

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function payloadOf(jwt) {
  log.debug("Entering payloadOf().");
  log.debug("Leaving payloadOf().");
  return JSON.parse(Buffer.from(String(jwt).split(".")[1], "base64url")
    .toString("utf8"));
}

function jar() {
  log.debug("Entering jar().");
  const cookies = {};
  log.debug("Leaving jar().");
  return {
    header: function header() {
      log.debug("Entering header().");
      log.debug("Leaving header().");
      return Object.keys(cookies).map(function (k) {
        return k + "=" + cookies[k];
      }).join("; ");
    },
    take: function take(response) {
      log.debug("Entering take().");
      const set = typeof response.headers.getSetCookie === "function"
        ? response.headers.getSetCookie() : [];
      set.forEach(function (line) {
        const pair = line.split(";")[0];
        const eq = pair.indexOf("=");
        const name = pair.slice(0, eq).trim();
        const value = pair.slice(eq + 1).trim();
        if (/Max-Age=0/i.test(line) || value === "") {
          delete cookies[name];
        } else {
          cookies[name] = value;
        }
      });
      log.debug("Leaving take().");
      return set;
    }
  };
}

async function hop(who, method, url, opts) {
  log.debug("Entering hop(). " + method + " " + url);
  const o = opts || {};
  const headers = Object.assign({}, o.headers || {});
  let body;
  if (o.form) {
    body = new URLSearchParams(o.form).toString();
    headers["content-type"] = "application/x-www-form-urlencoded";
  } else if (o.json !== undefined) {
    body = JSON.stringify(o.json);
    headers["content-type"] = "application/json";
  }
  if (who && who.header()) {
    headers.cookie = who.header();
  }
  const absolute = new URL(url, base).toString();
  const r = await fetch(absolute, { method: method, headers: headers,
                                    body: body, redirect: "manual" });
  if (who) {
    who.take(r);
  }
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in hop(): " + ((e && e.message) || e));
    json = null;
  }
  const location = r.headers.get("location") || "";
  log.debug("Leaving hop(). " + r.status);
  return { status: r.status, text: text, json: json,
           location: location ? new URL(location, absolute).toString() :
                                "" };
}

async function ok(url, payload, what) {
  log.debug("Entering ok().");
  const r = await hop(null, "POST", url, { json: payload || {} });
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
    "POST " + url + " should have " + what + "; it answered " + r.status +
    " " + r.text.slice(0, 400));
  log.debug("Leaving ok().");
  return r.json;
}

// `oauth2.ciba-sweep` run now, through the scheduler (202 and a run id),
// and its run waited for until the scheduler records it ended. A manual run
// held behind another run of the job waits for it (STS-SCHED-0024), so the
// bound is the run's, not a guess at the schedule.
async function sweepNow() {
  log.debug("Entering sweepNow().");
  const queued = await hop(null, "POST", api + "/scheduler/run",
                           { json: { job: "oauth2.ciba-sweep" } });
  assert.ok((queued.status === HttpStatus.OK || queued
    .status === HttpStatus.ACCEPTED) &&
            queued.json && queued.json.runId,
            "oauth2.ciba-sweep did not run: " + queued.status + " " +
            queued.text.slice(0, 300));
  let detail = null;
  for (let i = 0; i < 600; i += 1) {
    const d = await hop(null, "GET", api + "/scheduler?run=" +
                        encodeURIComponent(queued.json.runId));
    detail = (d.json && d.json.detail) || null;
    if (detail && (detail.state === "succeeded" ||
                   detail.state === "failed")) {
      break;
    }
    await new Promise(function (resolve) { setTimeout(resolve, 200); });
  }
  assert.ok(detail && detail.state === "succeeded",
            "oauth2.ciba-sweep did not succeed: " +
            JSON.stringify(detail).slice(0, 400));
  log.debug("Leaving sweepNow().");
}

// THE PERSON'S PORTAL (#568): the static portal's own sign-in — the public
// client `sts-user-portal`, PKCE and a DPoP-bound token — with the password,
// once, and kept: the page is `/account-api`'s answer drawn by the portal's
// renderers, and an answer is the form's operation. The portal holds no
// cookie of its own, so the browser jar a section passes is not needed.
let portalClient = null;
async function portal(who, path) {
  log.debug("Entering portal(). " + path);
  if (!portalClient) {
    portalClient = await portalSignin.signInToThePortal(base, HOLDER, null,
      { password: PASSWORD });
  }
  const drawn = await portalClient.draw(path);
  log.debug("Leaving portal(). " + drawn.status);
  return { status: drawn.status, text: drawn.html, json: drawn.json };
}

async function authorize(client, fields) {
  log.debug("Entering authorize(). " + client);
  const r = await hop(null, "POST", base + "/oauth2/bc-authorize", { form:
    Object.assign({ client_id: client, client_secret: SECRET,
                    scope: "openid" }, fields) });
  log.debug("Leaving authorize(). " + r.status);
  return r;
}

async function token(client, id) {
  log.debug("Entering token(). " + client);
  const r = await hop(null, "POST", base + "/oauth2/token", { form: {
    grant_type: GRANT, auth_req_id: id, client_id: client,
    client_secret: SECRET } });
  log.debug("Leaving token(). " + r.status);
  return r;
}

async function answerOnPortal(browser, id, action) {
  log.debug("Entering answerOnPortal(). " + action);
  const page = await portal(browser, "/portal/ciba");
  const r = await portalClient.act("/portal/ciba", { action: action, id: id });
  log.debug("Leaving answerOnPortal(). " + r.status);
  return { page: page, answer: r };
}

async function provision(id, extra) {
  log.debug("Entering provision(). " + id);
  await registry.provision(base, {
    identifier: id, name: "CIBA job " + id, protocols: ["oauth2", "oidc"],
    fields: Object.assign({ oauthClientId: id, oauthClientSecret: SECRET,
      oauthTokenEndpointAuthMethod: "client_secret_post",
      oauthGrantType: [GRANT], oauthScope: ["openid"] }, extra || {}),
    why: "a CIBA client of sts_ciba.js"
  });
  log.debug("Leaving provision().");
}

// SECTION 7 (D12, #444): what tests/ciba.js held in process.
async function lifeSection(product, browser) {
  log.debug("Entering lifeSection().");
  log.info("=== 7. the request's life and its registration ===");
  await ok(api + "/config/set", { key: "oauth2.openRegistration",
                                  value: true },
           "opened dynamic registration in the realm");
  const register = function (members) {
    return hop(null, "POST", base + "/oauth2/register", { json:
      Object.assign({ redirect_uris: ["https://rp.ciba.example/cb"],
                      grant_types: [GRANT] }, members) });
  };
  let r = await register({ backchannel_token_delivery_mode:
                             "carrier-pigeon" });
  check("7.1a. registration: an unknown delivery mode is refused " +
        "invalid_client_metadata", function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.text.slice(0, 300));
    assert.strictEqual(r.json.error, "invalid_client_metadata");
  });
  r = await register({ backchannel_token_delivery_mode: "ping" });
  check("7.1b. and ping with no client_notification_endpoint (section 4)",
        function () {
    assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.text.slice(0, 300));
    assert.strictEqual(r.json.error, "invalid_client_metadata");
  });
  r = await register({ backchannel_token_delivery_mode: "ping",
    backchannel_client_notification_endpoint: "https://rp.ciba.example/n",
    backchannel_user_code_parameter: true });
  check("7.1c. a ping client's members are kept and read back", function () {
    assert.strictEqual(r.status, HttpStatus.CREATED, r.text.slice(0, 300));
    assert.strictEqual(r.json.backchannel_token_delivery_mode, "ping");
    assert.strictEqual(r.json.backchannel_client_notification_endpoint,
                       "https://rp.ciba.example/n");
    assert.strictEqual(r.json.backchannel_user_code_parameter, true);
  });

  await ok(api + "/config/set", { key: "oauth2.cibaMaxPendingPerPerson",
                                  value: 1 }, "bounded pending requests");
  const OTHER = names.usernameFor("ciba-other");
  await registry.ensurePerson(base, OTHER, PASSWORD);
  const firstOne = await authorize("ciba-poll", { login_hint: OTHER });
  const second = await authorize("ciba-poll", { login_hint: OTHER });
  await ok(api + "/config/reset", { key: "oauth2.cibaMaxPendingPerPerson" },
           "put the bound back");
  check("7.2b. past the per-person bound, access_denied (403, CIBA Core " +
        "section 13)", function () {
    assert.strictEqual(firstOne.status, HttpStatus.OK, firstOne.text.slice(0,
      300));
    assert.strictEqual(second.status, HttpStatus.FORBIDDEN, second.text.slice(0,
      300));
    assert.strictEqual(second.json.error, "access_denied");
  });
  const otherId = firstOne.json.auth_req_id;
  const foreign = await token("ciba-code", otherId);
  check("7.2c. another client's poll finds nothing", function () {
    assert.strictEqual(foreign.json.error, "invalid_grant", foreign.text);
  });
  await portal(browser, "/portal/ciba");
  const notHers = await portalClient.act("/portal/ciba",
                                         { action: "approve", id: otherId });
  const stillPending = await token("ciba-poll", otherId);
  check("7.2e. only the hinted person answers: another person's approval " +
        "is refused and the request is still pending", function () {
    assert.ok(!(notHers.json && notHers.json.ok), notHers.text.slice(0, 300));
    assert.ok(/authorization_pending|slow_down/.test(String(
      stillPending.json && stillPending.json.error)), stillPending.text);
  });
  r = await authorize("ciba-poll", { login_hint: HOLDER });
  const onceId = r.json.auth_req_id;
  const yes = await answerOnPortal(browser, onceId, "approve");
  const no = await portalClient.act("/portal/ciba",
                                    { action: "deny", id: onceId });
  check("7.2f. approved, and once: a second answer is refused", function () {
    assert.ok(yes.answer.json && yes.answer.json.ok,
              yes.answer.text.slice(0, 300));
    assert.ok(!(no.json && no.json.ok), no.text.slice(0, 300));
  });
  r = await authorize("ciba-poll", { login_hint: HOLDER,
                                     requested_expiry: "10" });
  const lateId = r.json.auth_req_id;
  check("7.2h0. a requested expiry is the acknowledgement's expires_in",
        function () {
    assert.strictEqual(r.json.expires_in, 10, r.text.slice(0, 200));
  });
  await new Promise(function (resolve) { setTimeout(resolve, 11500); });
  const late = await token("ciba-poll", lateId);
  check("7.2h. past its expiry, expired_token", function () {
    assert.strictEqual(late.json.error, "expired_token", late.text);
  });

  if (product) {
    log.info("[skip] 7.4: product mode will not dial this job's listener.");
    log.debug("Leaving lifeSection(). Product.");
    return;
  }
  const host = process.env.CIBA_NOTIFY_HOST ||
               process.env.GNAP_PUSH_HOST || "localhost";
  const credential = await testCa.selfSignedCertificate(host);
  const received = [];
  const scripts = { "/flaky": [503, 503, 204], "/refuse": [400],
                    "/push": [204] };
  const listener = https.createServer({ key: credential.key,
                                        cert: credential.cert },
    function (req, res) {
      let text = "";
      req.on("data", function (c) { text += c; });
      req.on("end", function () {
        received.push({ path: req.url, auth: req.headers.authorization,
                        body: text ? JSON.parse(text) : {} });
        const script = scripts[req.url] || [404];
        res.writeHead(script.length > 1 ? script.shift() : script[0]);
        res.end();
      });
    });
  await new Promise(function (resolve) {
    listener.listen(Number(process.env.CIBA_LISTENER_PORT || 0), "0.0.0.0",
                    resolve);
  });
  try {
    const at = "https://" + host + ":" + listener.address().port;
    await ok(api + "/config/set", { key: "oauth2.cibaNotifyBackoffMs",
                                    value: 0 }, "no backoff between tries");
    await ok(api + "/config/set", { key: "oauth2.cibaNotifyAttempts",
                                    value: 3 }, "three tries");
    await ok(api + "/config/set", { key: "oauth2.cibaSweepS", value: 5 },
             "a five-second sweep");
    await provision("ciba-flaky", { oauthBackchannelTokenDeliveryMode: "ping",
      oauthBackchannelClientNotificationEndpoint: at + "/flaky" });
    await provision("ciba-refuse", {
      oauthBackchannelTokenDeliveryMode: "ping",
      oauthBackchannelClientNotificationEndpoint: at + "/refuse" });
    await provision("ciba-push2", { oauthBackchannelTokenDeliveryMode: "push",
      oauthBackchannelClientNotificationEndpoint: at + "/push" });
    const posted = function (p) {
      return received.filter(function (one) {
        return one.path === p;
      });
    };
    for (const id of ["ciba-flaky", "ciba-refuse"]) {
      const made = await authorize(id, { login_hint: HOLDER,
        client_notification_token: "nt-" + id });
      await answerOnPortal(browser, made.json.auth_req_id, "approve");
    }
    for (let i = 0; i < 40 && posted("/flaky").length < 3; i += 1) {
      await new Promise(function (resolve) { setTimeout(resolve, 500); });
    }
    await new Promise(function (resolve) { setTimeout(resolve, 3000); });
    check("7.4a. 503, 503, 204: the ping is retried and lands on the third " +
          "attempt, with the client's Bearer each time", function () {
      assert.strictEqual(posted("/flaky").length, 3,
                         JSON.stringify(received).slice(0, 400));
      assert.ok(posted("/flaky").every(function (one) {
        return one.auth === "Bearer nt-ciba-flaky";
      }));
    });
    check("7.4c. a 400 is not worth retrying: one POST, and no more",
          function () {
      assert.strictEqual(posted("/refuse").length, 1);
    });
    const pushed = await authorize("ciba-push2", { login_hint: HOLDER,
      client_notification_token: "nt-push2", requested_expiry: "10" });
    const pushedId = pushed.json.auth_req_id;
    // THE SWEEP IS RUN, NOT WAITED FOR (run #300): the scheduled sweep could
    // be held behind another run of it (STS-SCHED-0024) past any fixed
    // wait, so once the request's ten seconds are over this job runs
    // `oauth2.ciba-sweep` itself and waits on that run's own state; a run
    // that ends after the expiry has expired the request and pushed.
    const asked = Date.now();
    for (let i = 0; i < 30 && !posted("/push").length &&
         Date.now() - asked < 11000; i += 1) {
      await new Promise(function (resolve) { setTimeout(resolve, 500); });
    }
    for (let round = 0; round < 3 && !posted("/push").length; round += 1) {
      await sweepNow();
      for (let i = 0; i < 20 && !posted("/push").length; i += 1) {
        await new Promise(function (resolve) { setTimeout(resolve, 250); });
      }
    }
    const told = posted("/push")[0];
    check("7.5a. the sweep expires an unanswered request, and a push client " +
          "is told so: expired_token, naming the request", function () {
      assert.ok(told, "nothing was pushed: " + JSON.stringify(received)
        .slice(0, 300));
      assert.strictEqual(told.body.error, "expired_token",
                         JSON.stringify(told.body));
      assert.strictEqual(told.body.auth_req_id, pushedId);
      assert.strictEqual(told.auth, "Bearer nt-push2");
    });
  } finally {
    listener.close();
    for (const key of ["oauth2.cibaNotifyBackoffMs",
                       "oauth2.cibaNotifyAttempts", "oauth2.cibaSweepS"]) {
      await ok(api + "/config/reset", { key: key }, "reset " + key);
    }
  }
  log.debug("Leaving lifeSection().");
}

async function test() {
  log.debug("Entering test().");
  const product = await facts.isProduct(root + "/admin-api");
  log.info("=== 0. a throwaway realm " + REALM + " (" +
           (product ? "product" : "development") + ") ===");
  await ok(root + "/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "CIBA " + STAMP },
    "created the realm");
  await ok(api + "/config/set", { key: "oauth2.ciba", value: true },
           "turned CIBA on in the realm");
  await provision("ciba-poll", { oauthBackchannelTokenDeliveryMode: "poll" });
  await provision("ciba-code", { oauthBackchannelTokenDeliveryMode: "poll",
                                 oauthBackchannelUserCodeParameter: "TRUE" });
  await provision("ciba-none", {});
  await registry.ensurePerson(base, HOLDER, PASSWORD);

  log.info("=== 1. discovery ===");
  let r = await hop(null, "GET", base + "/.well-known/openid-configuration");
  check("the endpoint, the three modes and the grant are published",
        function () {
    assert.strictEqual(r.json.backchannel_authentication_endpoint,
                       base + "/oauth2/bc-authorize");
    assert.deepStrictEqual(r.json.backchannel_token_delivery_modes_supported,
                           ["poll", "ping", "push"]);
    assert.ok(r.json.grant_types_supported.indexOf(GRANT) >= 0);
    assert.strictEqual(r.json.backchannel_user_code_parameter_supported, true);
  });

  log.info("=== 2. the endpoint's refusals ===");
  const refusals = [
    ["no client authentication", 401, "invalid_client",
     hop(null, "POST", base + "/oauth2/bc-authorize", { form: {
       client_id: "ciba-poll", scope: "openid", login_hint: HOLDER } })],
    ["a client with no delivery mode", 400, "unauthorized_client",
     authorize("ciba-none", { login_hint: HOLDER })],
    ["no openid in the scope", 400, "invalid_scope",
     authorize("ciba-poll", { scope: "profile", login_hint: HOLDER })],
    ["two hints", 400, "invalid_request",
     authorize("ciba-poll", { login_hint: HOLDER, id_token_hint: "x.y.z" })],
    ["a name nobody holds (unknown_user_id, in both modes)", 400,
     "unknown_user_id", authorize("ciba-poll", { login_hint:
       "nobody-" + STAMP })]
  ];
  for (const one of refusals) {
    const got = await one[3];
    check("refused: " + one[0], function () {
      assert.strictEqual(got.status, one[1], got.text.slice(0, 300));
      assert.strictEqual(got.json.error, one[2], got.text.slice(0, 300));
    });
  }

  log.info("=== 3. poll ===");
  const binding = "BIND-" + crypto.randomBytes(3).toString("hex");
  r = await authorize("ciba-poll", { login_hint: HOLDER,
                                     binding_message: binding });
  const id = r.json && r.json.auth_req_id;
  check("the acknowledgement: auth_req_id, expires_in and interval",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    // 32 random octets, and in the `cells` mode the minting cell's
    // twelve-character locator after them (common/cell_locator.ts, stamp()).
    assert.ok(/^[A-Za-z0-9_-]{43}(?:[A-Za-z0-9_-]{12})?$/.test(id), id);
    assert.ok(r.json.expires_in > 0 && r.json.interval > 0);
  });
  const pending = await token("ciba-poll", id);
  const fast = await token("ciba-poll", id);
  check("authorization_pending, then slow_down when asked again at once",
        function () {
    assert.strictEqual(pending.json.error, "authorization_pending",
                       pending.text);
    assert.strictEqual(fast.json.error, "slow_down", fast.text);
  });
  const browser = jar();
  const approved = await answerOnPortal(browser, id, "approve");
  check("the person sees the request with its binding message on " +
        "/portal/ciba, and approves it", function () {
    assert.strictEqual(approved.page.status, HttpStatus.OK,
                       approved.page.text.slice(0, 300));
    assert.ok(approved.page.text.indexOf(binding) >= 0, "no binding message");
    assert.strictEqual(approved.answer.status, HttpStatus.OK,
                       approved.answer.text.slice(0, 300));
    assert.ok(approved.answer.json && approved.answer.json.ok,
              approved.answer.text.slice(0, 300));
  });
  await new Promise(function (resolve) { setTimeout(resolve, 11000); });
  const tokens = await token("ciba-poll", id);
  const again = await token("ciba-poll", id);
  check("the tokens, once: an ID Token for the person", function () {
    assert.strictEqual(tokens.status, HttpStatus.OK, tokens.text.slice(0, 300));
    assert.ok(/^urn:uuid:/.test(payloadOf(tokens.json.id_token).sub));
    assert.strictEqual(again.json.error, "invalid_grant", again.text);
  });

  log.info("=== 4. deny ===");
  r = await authorize("ciba-poll", { login_hint: HOLDER });
  const deniedId = r.json.auth_req_id;
  await answerOnPortal(browser, deniedId, "deny");
  const denied = await token("ciba-poll", deniedId);
  check("a denied request is access_denied", function () {
    assert.strictEqual(denied.json.error, "access_denied", denied.text);
  });

  log.info("=== 5. the user code ===");
  const missing = await authorize("ciba-code", { login_hint: HOLDER });
  await portal(browser, "/portal/ciba");
  const set = await portalClient.act("/portal/ciba",
                                     { action: "set-code",
                                       code: "blue-horse-7" });
  const wrong = await authorize("ciba-code", { login_hint: HOLDER,
                                               user_code: "red-horse-7" });
  const right = await authorize("ciba-code", { login_hint: HOLDER,
                                               user_code: "blue-horse-7" });
  check("missing_user_code, the person sets one, invalid_user_code for " +
        "another, and the right one is accepted", function () {
    assert.strictEqual(missing.json.error, "missing_user_code",
                       missing.text);
    assert.strictEqual(set.status, HttpStatus.OK, set.text.slice(0, 300));
    assert.strictEqual(wrong.json.error, "invalid_user_code", wrong.text);
    assert.strictEqual(right.status, HttpStatus.OK, right.text.slice(0, 300));
  });

  log.info("=== 6. ping and push ===");
  if (product) {
    log.info("[skip] section 6: this listener's certificate arrangement " +
             "is the development delivery. Product dials a private address " +
             "when security.outboundAllowedHosts admits it.");
  } else {
    const host = process.env.CIBA_NOTIFY_HOST ||
                 process.env.GNAP_PUSH_HOST || "localhost";
    const credential = await testCa.selfSignedCertificate(host);
    const received = [];
    const listener = https.createServer({ key: credential.key,
                                          cert: credential.cert },
      function (req, res) {
        let text = "";
        req.on("data", function (c) { text += c; });
        req.on("end", function () {
          received.push({ path: req.url, auth: req.headers.authorization,
                          body: text ? JSON.parse(text) : {} });
          res.writeHead(HttpStatus.NO_CONTENT);
          res.end();
        });
      });
    await new Promise(function (resolve) {
      listener.listen(0, "0.0.0.0", resolve);
    });
    const at = "https://" + host + ":" + listener.address().port;
    await ok(api + "/config/set", { key:
      "federation.outboundSkipTlsVerification", value: true },
      "let the realm reach this job's self-signed listener");
    await provision("ciba-ping", { oauthBackchannelTokenDeliveryMode: "ping",
      oauthBackchannelClientNotificationEndpoint: at + "/ping" });
    await provision("ciba-push", { oauthBackchannelTokenDeliveryMode: "push",
      oauthBackchannelClientNotificationEndpoint: at + "/push" });
    r = await authorize("ciba-ping", { login_hint: HOLDER,
                                       client_notification_token: "nt-ping" });
    const pingId = r.json.auth_req_id;
    await answerOnPortal(browser, pingId, "approve");
    await new Promise(function (resolve) { setTimeout(resolve, 2000); });
    const pinged = received.filter(function (one) {
      return one.path === "/ping";
    })[0];
    const pingTokens = await token("ciba-ping", pingId);
    check("the ping names the request, with the client's Bearer, and the " +
          "token request answers", function () {
      assert.ok(pinged, JSON.stringify(received));
      assert.strictEqual(pinged.auth, "Bearer nt-ping");
      assert.strictEqual(pinged.body.auth_req_id, pingId);
      assert.strictEqual(pingTokens.status, HttpStatus.OK, pingTokens.text);
    });
    r = await authorize("ciba-push", { login_hint: HOLDER,
                                       client_notification_token: "nt-push" });
    const pushId = r.json.auth_req_id;
    await answerOnPortal(browser, pushId, "approve");
    await new Promise(function (resolve) { setTimeout(resolve, 2000); });
    const pushed = received.filter(function (one) {
      return one.path === "/push";
    })[0];
    const pushToken = await token("ciba-push", pushId);
    check("the push carries the tokens, its ID Token naming the request, " +
          "and a push client may not poll", function () {
      assert.ok(pushed && pushed.body.access_token, JSON.stringify(received));
      assert.strictEqual(pushed.auth, "Bearer nt-push");
      assert.strictEqual(payloadOf(pushed.body.id_token)[
        "urn:openid:params:jwt:claim:auth_req_id"], pushId);
      assert.strictEqual(pushToken.json.error, "unauthorized_client");
    });
    listener.close();
  }

  await lifeSection(product, browser);

  assert.ok(checks >= 12, "only " + checks + " checks ran");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

new Command()
  .description("OpenID Connect CIBA (#131): discovery, the endpoint's " +
    "refusals, poll with an approval on /portal/ciba, deny, the user code, " +
    "and ping and push in development.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
