// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_ssf_owed_signals.js
//
// ===========================================================================
// A RECEIVED SIGNAL THE POLICY COULD NOT ANSWER IS ANSWERED LATER, OVER THE
// WIRE (#62, #373).
//
// The realm's own `signal-response` policy targets an attribute nobody
// supplies, marked must-be-present, so every question it is asked is
// Indeterminate. While it stands:
//
//   W1. a federation partner's session-revoked, collected by poll, and its
//       account-disabled for somebody else, pushed, end nothing yet; both
//       are accepted, for the partner here never sends an event twice;
//   W2. a credential-compromise this service's own portal collects leaves
//       the person's portal token working;
//
// and with the built-in policy back:
//
//   W3. the partner's next event about the same person is not acted on
//       before the one that waits: account-enabled after account-disabled
//       leaves nobody blocked, and the session ended;
//   W4. the scheduler's `ssf.owed-signals` job answers the others: the
//       session the poll named ends, the portal's token is revoked;
//   W5. a session begun after the event, and one the event did not name,
//       are left alone, and a second run of the job changes nothing.
//
// The partner is a stand-in SSF transmitter in THIS process, as in
// `sts_ssf_transmitters.js`; it signs its people in by an ID Token.
//
// OWNED HERE (local: true). Its realm is removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const http = require("http");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_ssf_owed_signals");
const HttpStatus = require("../../common/http_status");

const log = K.log;
const RISC = "https://schemas.openid.net/secevent/risc/event-type/";
const CAEP = "https://schemas.openid.net/secevent/caep/event-type/";
const TX_KEY = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const TX_JWK = Object.assign(TX_KEY.publicKey.export({ format: "jwk" }),
                             { kid: "tx-1", alg: "ES256", use: "sig" });
const ID_KEY = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const CLIENT = "ssfo-client-" + K.STAMP;
const PASSWORD = "Ssfo-Passw0rd!-" + K.rand(3);
const JOB = "ssf.owed-signals";
const UNDECIDED = [
  "namespace owe {",
  "    attribute opinion { category = environmentCat",
  "        id = \"urn:test:nobody-supplies-this\"",
  "        type = string }",
  "    policy cannotSay {",
  "        id = \"urn:test:cannot-say\"",
  "        target clause opinion[mustbepresent] == \"given\"",
  "        apply denyUnlessPermit",
  "        rule all { permit }",
  "    }",
  "}"
].join("\n");
let SP = null;
let ROOT = "";
const tx = { requests: [], polls: [], pushAt: {}, streams: 0 };

function issuerOf(partner) {
  log.debug("Entering issuerOf(). " + partner);
  log.debug("Leaving issuerOf().");
  return ROOT + "/realm/" + partner;
}

// THE TRANSMITTER. A hot path: every request is in `tx.requests`.
function transmitter(req, res) {
  const url = new URL(req.url, "http://x");
  let body = "";
  req.on("data", function (c) {
    body += c;
  });
  req.on("end", function () {
    tx.requests.push({ path: url.pathname, body: body });
    const json = function (status, value) {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(value));
    };
    const found = /^\/\.well-known\/ssf-configuration\/realm\/(\w+)/
      .exec(url.pathname);
    if (found) {
      json(200, { issuer: issuerOf(found[1]), jwks_uri: ROOT + "/jwks",
        configuration_endpoint: ROOT + "/stream/" + found[1],
        delivery_methods_supported: ["urn:ietf:rfc:8935",
                                     "urn:ietf:rfc:8936"] });
      return;
    }
    if (url.pathname === "/jwks") {
      json(200, { keys: [TX_JWK] });
      return;
    }
    if (url.pathname === "/token") {
      json(200, { access_token: "tx-token", token_type: "Bearer",
                  expires_in: 300 });
      return;
    }
    const stream = /^\/stream\/(\w+)$/.exec(url.pathname);
    if (stream && req.method === "POST") {
      const asked = JSON.parse(body).delivery || {};
      const push = asked.method === "urn:ietf:rfc:8935";
      if (push) {
        tx.pushAt = asked;
      }
      tx.streams += 1;
      json(201, { stream_id: "s-" + tx.streams, iss: issuerOf(stream[1]),
        aud: "realm-receiver",
        delivery: push ? { method: asked.method,
                           endpoint_url: asked.endpoint_url }
          : { method: "urn:ietf:rfc:8936", endpoint_url: ROOT + "/poll" } });
      return;
    }
    if (url.pathname === "/poll") {
      json(200, tx.polls.shift() || { sets: {}, moreAvailable: false });
      return;
    }
    json(404, { error: "not here" });
  });
}

function setOf(partner, event, subject) {
  log.debug("Entering setOf(). " + event);
  const claims = { iss: issuerOf(partner), aud: "realm-receiver",
    jti: nodeCrypto.randomBytes(8).toString("hex"),
    iat: Math.floor(Date.now() / 1000), sub_id: subject, events: {} };
  claims.events[(event === "session-revoked" ? CAEP : RISC) + event] = {};
  const input = Buffer.from(JSON.stringify({ alg: "ES256", kid: "tx-1",
    typ: "secevent+jwt" })).toString("base64url") + "." +
    Buffer.from(JSON.stringify(claims)).toString("base64url");
  const sig = nodeCrypto.sign("sha256", Buffer.from(input),
    { key: TX_KEY.privateKey, dsaEncoding: "ieee-p1363" });
  log.debug("Leaving setOf().");
  return { jti: claims.jti, jwt: input + "." + sig.toString("base64url") };
}

function person(partner, sub) {
  log.debug("Entering person().");
  log.debug("Leaving person().");
  return { format: "iss_sub", iss: issuerOf(partner), sub: sub };
}

async function relationship(id, settings) {
  log.debug("Entering relationship(). " + id);
  const idJwk = Object.assign(ID_KEY.publicKey.export({ format: "jwk" }),
                              { kid: "id-1", alg: "RS256", use: "sig" });
  await K.ok(K.rb(SP) + "/admin-api/federation/create", { id: id,
    role: "service-provider", protocol: "oidc", peer: issuerOf(id) },
  "created " + id);
  const all = Object.assign({ fedSsoUrl: issuerOf(id) + "/authorize",
    fedClientId: CLIENT, fedResponseType: "id_token", fedScope: "openid",
    fedJwks: JSON.stringify({ keys: [idJwk] }),
    fedSubjectPolicy: "pre-linked", fedSignalsEnabled: "TRUE",
    fedSignalsTokenUrl: ROOT + "/token", fedSignalsClientId: "realm-receiver",
    fedSignalsClientSecret: "tx-secret-" + K.STAMP }, settings);
  for (const field of Object.keys(all)) {
    await K.ok(K.rb(SP) + "/admin-api/federation/set", { id: id,
      field: field, value: all[field] }, "set " + field);
  }
  await K.ok(K.rb(SP) + "/admin-api/federation/enable", { id: id },
             "enabled " + id);
  for (const act of ["signals-discover", "signals-create-stream"]) {
    await K.ok(K.rb(SP) + "/admin-api/federation/" + act, { id: id }, act);
  }
  log.debug("Leaving relationship().");
}

async function signIn(partner, sub, sid) {
  log.debug("Entering signIn(). " + sid);
  const b = K.browser();
  const begun = await b.go(K.rb(SP) + "/federation/login/" + partner);
  const asked = new URL(begun.location);
  const now = Math.floor(Date.now() / 1000);
  const input = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT",
    kid: "id-1" })).toString("base64url") + "." +
    Buffer.from(JSON.stringify({ iss: issuerOf(partner), aud: CLIENT,
      sub: sub, sid: sid, iat: now, exp: now + 300,
      nonce: asked.searchParams.get("nonce") })).toString("base64url");
  const token = input + "." + nodeCrypto.sign("sha256", Buffer.from(input),
    ID_KEY.privateKey).toString("base64url");
  let r = await b.go(K.rb(SP) + "/federation/acs/" + partner, { form: {
    id_token: token, state: asked.searchParams.get("state") } });
  for (let i = 0; i < 4 && r.status >= HttpStatus.MULTIPLE_CHOICES &&
       r.status < HttpStatus.BAD_REQUEST && r.location; i += 1) {
    r = await b.go(new URL(r.location, K.base).toString());
  }
  log.debug("Leaving signIn(). " + r.status);
  return b;
}

async function live(b) {
  log.debug("Entering live().");
  const r = await b.go(K.rb(SP) + "/logout",
                       { headers: { accept: "application/json" } });
  log.debug("Leaving live(). " + r.status);
  return r.status === HttpStatus.OK;
}

// Whether a browser's session has ended. Another process than the one that
// ended it may be asked, and learns of it a moment later.
async function gone(b) {
  log.debug("Entering gone().");
  let ended = !(await live(b));
  for (let i = 0; i < 20 && !ended; i += 1) {
    await K.sleep(250);
    ended = !(await live(b));
  }
  log.debug("Leaving gone(). " + ended);
  return ended;
}

// One SET handed over on a poll. Answers whether it was acknowledged.
async function polled(one) {
  log.debug("Entering polled().");
  const sets = {};
  sets[one.jti] = one.jwt;
  tx.polls.push({ sets: sets, moreAvailable: false });
  tx.requests = [];
  await K.ok(K.rb(SP) + "/admin-api/federation/signals-poll-now",
             { id: "polls" }, "polled");
  const acked = tx.requests.some(function (r) {
    return r.path === "/poll" &&
           (JSON.parse(r.body).ack || []).indexOf(one.jti) >= 0;
  });
  log.debug("Leaving polled(). " + acked);
  return acked;
}

async function pushed(one) {
  log.debug("Entering pushed().");
  const r = await K.send(new URL(tx.pushAt.endpoint_url, K.base).toString(),
    { method: "POST", raw: one.jwt, headers: {
      authorization: tx.pushAt.authorization_header,
      "content-type": "application/secevent+jwt" } });
  log.debug("Leaving pushed(). " + r.status);
  return r.status;
}

// The job asked for and waited for. Answers how it ended, or the refusal.
async function runJob(id) {
  log.debug("Entering runJob(). " + id);
  const r = await K.send(K.base + "/admin-api/scheduler/run",
                         { json: { job: id } });
  if (!r.json || !r.json.ok) {
    log.debug("Leaving runJob(). Refused.");
    return K.shown(r);
  }
  let state = "";
  for (let i = 0; i < 300 && !/^(succeeded|failed)$/.test(state); i += 1) {
    await K.sleep(200);
    const d = await K.send(K.base + "/admin-api/scheduler?run=" +
                           encodeURIComponent(r.json.runId));
    state = String(((d.json || {}).detail || {}).state || "");
  }
  log.debug("Leaving runJob(). " + state);
  return state;
}

// What the portal shows its reader of the signals it has taken in, asked
// until one matches or thirty seconds have gone: its status and whether.
async function portalHeld(portal, event) {
  log.debug("Entering portalHeld(). " + event);
  let r = { status: 0, held: false };
  for (let i = 0; i < 60 && !r.held; i += 1) {
    await K.sleep(500);
    const got = await portal.draw("/portal/signals");
    r = { status: got.status, held: got.status === HttpStatus.OK &&
            JSON.stringify(got.json).indexOf(event) >= 0 };
    if (got.status !== HttpStatus.OK) {
      break;
    }
  }
  log.debug("Leaving portalHeld(). " + r.status + " " + r.held);
  return r;
}

async function test() {
  log.debug("Entering test().");
  const server = http.createServer(transmitter);
  await new Promise(function (resolve) {
    server.listen(0, "0.0.0.0", resolve);
  });
  ROOT = "http://" + K.HOST + ":" + server.address().port;
  try {
    await scenario();
  } finally {
    server.close();
  }
  log.debug("Leaving test().");
}

async function scenario() {
  log.debug("Entering scenario().");
  SP = await K.realm("ssfo", "development", {
    "federation.outboundAllowHttp": "true",
    "ssf.actOnSignalsInDevelopment": "true" });
  await relationship("polls", { fedSignalsDelivery: "poll" });
  await relationship("pushes", { fedSignalsDelivery: "push" });
  for (const [who, partner] of [["ssfo-ann", "polls"],
                                ["ssfo-bea", "pushes"]]) {
    await K.person(SP, who, PASSWORD);
    await K.ok(K.rb(SP) + "/admin-api/users/federation-link", {
      user: who, relationship: partner, subject: "ext-" + who },
    "linked " + who);
  }
  await K.person(SP, "ssfo-cid", PASSWORD);
  // A signal ends what began within its own second, and making the person
  // sends some.
  await K.sleep(1100);
  const portal = await require("./portal_signin.js").signInToThePortal(
    K.rb(SP), "ssfo-cid", null, { password: PASSWORD });
  const portalWorks = async function () {
    log.debug("Entering portalWorks().");
    const r = await portal.draw("/portal/signals");
    log.debug("Leaving portalWorks(). " + r.status);
    return r.status;
  };
  const ann1 = await signIn("polls", "ext-ssfo-ann", "sid-1");
  const ann2 = await signIn("polls", "ext-ssfo-ann", "sid-2");
  const bea1 = await signIn("pushes", "ext-ssfo-bea", "sid-3");
  const before = [await live(ann1), await live(ann2), await live(bea1),
                  await portalWorks()];
  assert.deepStrictEqual(before, [true, true, true, HttpStatus.OK]);

  await K.ok(K.rb(SP) + "/admin-api/xacml/import-alfa",
             { name: "signal-response", alfa: UNDECIDED },
             "a signal-response policy that cannot say");
  // A session is kept to the second it began in.
  await K.sleep(1100);
  const acked = await polled(setOf("polls", "session-revoked",
    { format: "complex", user: person("polls", "ext-ssfo-ann"),
      session: { format: "opaque", id: "sid-1" } }));
  const status = await pushed(setOf("pushes", "account-disabled",
                                    person("pushes", "ext-ssfo-bea")));
  const waiting = [await live(ann1), await live(ann2), await live(bea1)];
  K.check("W1. a partner's events are accepted while the policy cannot " +
          "say, and end nothing yet", function () {
    assert.strictEqual(acked, true, "the poll did not acknowledge it");
    assert.strictEqual(status, HttpStatus.ACCEPTED);
    assert.deepStrictEqual(waiting, [true, true, true]);
  });
  await K.ok(K.rb(SP) + "/admin-api/risc/emit",
             { type: "credential-compromise", account_id: "ssfo-cid" },
             "sent about ssfo-cid");
  const taken = await portalHeld(portal, "credential-compromise");
  K.check("W2. the portal collects a credential-compromise and its token " +
          "still works", function () {
    assert.deepStrictEqual(taken, { status: HttpStatus.OK, held: true });
  });
  await K.sleep(1100);
  const ann3 = await signIn("polls", "ext-ssfo-ann", "sid-1");
  const bea2 = await signIn("pushes", "ext-ssfo-bea", "sid-4");

  await K.ok(K.rb(SP) + "/admin-api/xacml/delete",
             { name: "signal-response" }, "the built-in policy back");
  const lifted = await pushed(setOf("pushes", "account-enabled",
                                    person("pushes", "ext-ssfo-bea")));
  const beaEnded = await gone(bea1);
  const beaNow = await live(await signIn("pushes", "ext-ssfo-bea", "sid-5"));
  K.check("W3. the next event about somebody waits for the one before it: " +
          "disabled then enabled ends the session and blocks nobody",
          function () {
    assert.strictEqual(lifted, HttpStatus.ACCEPTED);
    assert.strictEqual(beaEnded, true, "the older session is still live");
    assert.strictEqual(beaNow, true, "the sign-ins are still blocked");
  });
  const ran = await runJob(JOB);
  const later = [await gone(ann1), await portalWorks()];
  K.check("W4. the " + JOB + " job answers the rest: the session named " +
          "ends, and the portal's token is revoked", function () {
    assert.deepStrictEqual(later, [true, HttpStatus.UNAUTHORIZED]);
    assert.strictEqual(ran, "succeeded");
  });
  const kept = [await live(ann2), await live(ann3), await live(bea2)];
  const again = await runJob(JOB);
  const still = [await live(ann2), await live(ann3), await live(bea2)];
  K.check("W5. a session not named, and one begun after the event, are " +
          "left alone, then and at a second run", function () {
    assert.deepStrictEqual(kept, [true, true, true]);
    assert.strictEqual(again, "succeeded");
    assert.deepStrictEqual(still, kept);
  });
  log.debug("Leaving scenario().");
}

K.main(test, 5);
