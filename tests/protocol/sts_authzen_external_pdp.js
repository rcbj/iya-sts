// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_authzen_external_pdp.js
//
// ===========================================================================
// AN EXTERNAL AUTHZEN PDP ASKED BEFORE A TOKEN EXCHANGE ISSUES (#1200, D12 of
// #444), over the wire.
//
// `tests/authzen_external_pdp.js` holds the question and the reading of the
// answer with an injected dial, and one real dial in a child of its own. This
// job runs the decision point itself, an https listener that asks for a
// client certificate, and exchanges a token at a running service:
//
//   O. OFF: the exchange issues and nobody is asked.
//   F. WHAT CANNOT BE ASKED IS REFUSED: 503 with no address, an http one, no
//      certificate, or nobody there; each by its code. Nothing is issued in
//      place of an answer.
//   A. ASKED: one batch for each exchange, over mutual TLS, naming the
//      subject, the party, the target and each scope, and never the token.
//   N. IT MAY ONLY NARROW: a scope refused is not issued, a lifetime caps the
//      token's own `exp`, and a capped exchange carries no refresh token.
//   R. REFUSED: invalid_target for a named audience, STS-AUTHZEN-0125, and
//      the refused act on /admin-api/delegation.
//
// F needs no listener. The rest needs a directory shared with the service
// (`outbound_test_ca.js`) and is SKIPPED, saying so, where there is none.
//
// OWNED HERE (local: true): AuthZEN exists in this repository.
// ===========================================================================

const assert = require("assert");
const fs = require("fs");
const https = require("https");
const nodeCrypto = require("crypto");
const path = require("path");
const K = require("./oauth_wire_kit.js").kit("sts_authzen_external_pdp");
const testCa = require("./outbound_test_ca.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TYPE = "urn:ietf:params:oauth:token-type:access_token";
const REFRESH_TYPE = "urn:ietf:params:oauth:token-type:refresh_token";
const HOST = process.env.OUTBOUND_TEST_HOST || "127.0.0.1";
const S = K.STAMP.slice(-7).toLowerCase();
const FRONT = "axp-front-" + S;
const BACK = "axp-back-" + S;
const PERSON = "axp-ann-" + S;
const PASSWORD = "Axp-" + K.rand(12) + "-Aa1!";
const SECRET = "axp-secret-" + K.rand(12);
const LIFETIME_S = 45;
// The target's own: OpenID Connect's scopes are not for another resource
// server's token.
const READ = "axp.read";
const WRITE = "axp.write";
let realm = null;
let subjectToken = null;

function token(form) {
  log.debug("Entering token().");
  log.debug("Leaving token().");
  return K.send(K.rb(realm) + "/oauth2/token", {
    headers: { Authorization: K.basic(FRONT, SECRET) }, form: form });
}

function exchange(more) {
  log.debug("Entering exchange().");
  log.debug("Leaving exchange().");
  return token(Object.assign({ grant_type: EXCHANGE,
    subject_token: subjectToken, subject_token_type: ACCESS_TYPE,
    audience: BACK, scope: READ + " " + WRITE }, more || {}));
}

function scopesOf(answer) {
  log.debug("Entering scopesOf().");
  log.debug("Leaving scopesOf().");
  return String(K.decode(answer.json.access_token).payload.scope || "")
    .split(" ").filter(Boolean).sort();
}

// The decision point: every batch asked is kept, and `decide(evaluation)`
// answers each evaluation in it.
async function decisionPoint() {
  log.debug("Entering decisionPoint().");
  const ca = await testCa.makeCa();
  const server = await testCa.listenerCertificate(ca, HOST);
  const client = await testCa.listenerCertificate(ca, "axp-authorization");
  const where = testCa.caLocation();
  const files = {};
  const contents = { ca: ca.certPem, cert: client.cert, key: client.key };
  fs.mkdirSync(where.dir, { recursive: true });
  Object.keys(contents).forEach(function (one) {
    const name = "axp-" + one + "-" + S + ".pem";
    fs.writeFileSync(path.join(where.dir, name), contents[one],
                     { mode: 0o644 });
    files[one] = path.posix.join(path.posix.dirname(where.serviceFile), name);
  });
  // The kit makes listeners' certificates, so the peer is known by the
  // certificate itself and not by a chain made for client authentication.
  const known = new nodeCrypto.X509Certificate(client.cert).fingerprint256;
  const point = { asked: [], files: files, known: known, decide: function () {
    return { decision: true };
  } };
  const listening = https.createServer({ key: server.key, cert: server.cert,
    requestCert: true, rejectUnauthorized: false },
    function (req, res) {
      const parts = [];
      req.on("data", function (part) {
        parts.push(part);
      });
      req.on("end", function () {
        const text = Buffer.concat(parts).toString("utf8");
        const body = JSON.parse(text);
        point.asked.push({ text: text, body: body, url: req.url,
          peer: req.socket.getPeerCertificate().fingerprint256 });
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ evaluations: body.evaluations.map(
          function (one) {
            return point.decide(one);
          }) }));
      });
    });
  await new Promise(function (resolve) {
    listening.listen(0, "0.0.0.0", resolve);
  });
  point.url = "https://" + HOST + ":" + listening.address().port +
    "/access/v1/evaluations";
  point.close = function () {
    log.debug("Entering close().");
    Object.keys(files).forEach(function (one) {
      fs.rmSync(path.join(where.dir, path.posix.basename(files[one])),
                { force: true });
    });
    listening.closeAllConnections();
    log.debug("Leaving close().");
    return new Promise(function (resolve) {
      listening.close(resolve);
    });
  };
  log.debug("Leaving decisionPoint().");
  return point;
}

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("axp", "development", {
    "oauth2.tokenExchangeRefreshToken": "when-requested" });
  await K.app(realm, FRONT, { oauthClientId: [FRONT],
    oauthClientSecret: [SECRET],
    oauthRedirectUri: ["https://axp.example.net/cb"] });
  await K.app(realm, BACK, { oauthClientId: [BACK], oauthAudience: [BACK] });
  await K.person(realm, PERSON, PASSWORD);
  const signed = await token({ grant_type: "password", username: PERSON,
                               password: PASSWORD, scope: READ + " " + WRITE });
  assert.strictEqual(signed.status, HttpStatus.OK, K.shown(signed));
  subjectToken = signed.json.access_token;
  log.debug("Leaving setUp().");
}

async function refusedAs(code, what) {
  log.debug("Entering refusedAs(). " + code);
  const c = await K.coded(realm, code, function () {
    return exchange();
  });
  check(what, function () {
    assert.strictEqual(c.answer.status, HttpStatus.SERVICE_UNAVAILABLE,
                       K.shown(c.answer));
    assert.strictEqual(c.answer.json.error, "temporarily_unavailable");
    assert.ok(!c.answer.json.access_token, K.shown(c.answer));
    assert.ok(c.answer.text.indexOf("STS-") < 0, "no code is sent");
    assert.ok(c.rose >= 1, code + " rose " + c.rose);
  });
  log.debug("Leaving refusedAs().");
}

async function faults() {
  log.debug("Entering faults().");
  log.info("=== O and F. off, and what cannot be asked ===");
  const off = await exchange();
  check("O1. off: the exchange issues", function () {
    assert.strictEqual(off.status, HttpStatus.OK, K.shown(off));
    assert.deepStrictEqual(scopesOf(off), [READ, WRITE]);
  });
  await K.set(realm, "authzen.externalPdp", true);
  await refusedAs("STS-AUTHZEN-0123", "F1. on, with no address: 503");
  await K.set(realm, "authzen.externalPdpUrl",
              "http://127.0.0.1:9/access/v1/evaluations");
  await refusedAs("STS-AUTHZEN-0123", "F2. an http address: 503");
  await K.set(realm, "authzen.externalPdpUrl",
              "https://127.0.0.1:9/access/v1/evaluations");
  await refusedAs("STS-AUTHZEN-0127", "F3. no client certificate: 503");
  log.debug("Leaving faults().");
}

async function asked(point) {
  log.debug("Entering asked().");
  log.info("=== A, N and R. the decision point asked ===");
  await K.set(realm, "authzen.externalPdpClientCertFile", point.files.cert);
  await K.set(realm, "authzen.externalPdpClientKeyFile", point.files.key);
  await K.set(realm, "authzen.externalPdpCaFile", point.files.ca);
  await refusedAs("STS-AUTHZEN-0124", "F4. nobody at the address: 503");
  await K.set(realm, "authzen.externalPdpUrl", point.url);

  const all = await exchange({ requested_token_type: REFRESH_TYPE });
  check("A1. permitted: issued as the realm's own policy left it", function () {
    assert.strictEqual(all.status, HttpStatus.OK, K.shown(all));
    assert.deepStrictEqual(scopesOf(all), [READ, WRITE]);
    assert.ok(all.json.refresh_token, "the refresh token asked for");
  });
  check("A2. one batch, over mutual TLS, naming who, for whom and what",
        function () {
    assert.strictEqual(point.asked.length, 1);
    const one = point.asked[0];
    assert.strictEqual(one.peer, point.known);
    assert.strictEqual(one.url, "/access/v1/evaluations");
    assert.strictEqual(one.body.resource.id, BACK, one.text);
    const of = one.body.evaluations.map(function (each) {
      return each.subject.type + " " + each.subject.id;
    });
    assert.ok(of.indexOf("user " + PERSON) >= 0, one.text);
    assert.ok(of.indexOf("client " + FRONT) >= 0, one.text);
    const actions = one.body.evaluations.map(function (each) {
      return each.action.name;
    });
    assert.ok(actions.indexOf(READ) >= 0, one.text);
    assert.ok(actions.indexOf(WRITE) >= 0, one.text);
  });
  check("A3. and never the token itself", function () {
    assert.ok(point.asked[0].text.indexOf(subjectToken) < 0);
    assert.ok(point.asked[0].text.indexOf(
      subjectToken.split(".")[2]) < 0);
  });

  point.decide = function (one) {
    return { decision: one.action.name !== WRITE };
  };
  const narrowed = await exchange();
  check("N1. a scope it refuses is not issued", function () {
    assert.strictEqual(narrowed.status, HttpStatus.OK, K.shown(narrowed));
    assert.deepStrictEqual(scopesOf(narrowed), [READ]);
  });
  point.decide = function () {
    return { decision: true, context: { issuance: {
      token_lifetime: LIFETIME_S } } };
  };
  const capped = await exchange({ requested_token_type: REFRESH_TYPE });
  check("N2. a lifetime caps the token, and no refresh token outlives it",
        function () {
    assert.strictEqual(capped.status, HttpStatus.OK, K.shown(capped));
    assert.ok(capped.json.expires_in <= LIFETIME_S, K.shown(capped));
    const claims = K.decode(capped.json.access_token).payload;
    assert.ok(claims.exp - claims.iat <= LIFETIME_S, JSON.stringify(claims));
    assert.strictEqual(capped.json.refresh_token, undefined);
  });

  point.decide = function (one) {
    return { decision: one.subject.type !== "client" };
  };
  const no = await K.coded(realm, "STS-AUTHZEN-0125", function () {
    return exchange();
  });
  check("R1. the party refused: 400 invalid_target, and nothing issued",
        function () {
    assert.strictEqual(no.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(no.answer));
    assert.strictEqual(no.answer.json.error, "invalid_target");
    assert.ok(!no.answer.json.access_token);
    assert.ok(no.rose >= 1, "STS-AUTHZEN-0125 rose " + no.rose);
  });
  const acts = await K.send(K.rb(realm) + "/admin-api/delegation?per=50");
  check("R2. and the refused act is on /admin-api/delegation", function () {
    assert.strictEqual(acts.status, HttpStatus.OK, K.shown(acts));
    const rows = JSON.stringify(acts.json);
    assert.ok(/"outcome":\s*"refused"/.test(rows), rows.slice(0, 900));
  });
  log.debug("Leaving asked().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  await faults();
  if (!testCa.caLocation()) {
    log.warn("A, N and R: " + testCa.skipReason());
    log.debug("Leaving test(). No shared directory.");
    return;
  }
  const point = await decisionPoint();
  try {
    await asked(point);
  } finally {
    await point.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 4);
