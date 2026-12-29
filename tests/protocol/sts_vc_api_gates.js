// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_vc_api_gates.js
//
// ===========================================================================
// WHO REACHES THE W3C VC API, AND WHAT IT REFUSES, BY CODE.
//
// D12 (#444): what `tests/vc_api.js` holds that a running service can show,
// beside `sts_vc_api_product.js`, which holds the surface at work. In a
// development and a product realm, each refusal found under its code:
//
//   1. off, every route answers 501 whatever it is sent (STS-VC-0120);
//   2. on, the token: none, another realm's and one revoked are 401; one
//      without the scope is 403 and one whose client no longer declares it
//      401 (STS-VC-0101);
//   3. an unknown issuer (0104), a body that is not JSON (0108), a
//      credential naming another issuer (0102), and an option nobody knows
//      or that carries a private key (0122);
//   4. past `vcApi.maxPerWindow` it is 429 with Retry-After (0121).
//
// OWNED HERE (local: true). Its realms are left standing.
// ===========================================================================

const assert = require("assert");
const { Command, Option } = require("commander");
const HttpStatus = require('../../common/http_status');
const K = require("./oauth_wire_kit.js").kit("sts_vc_api_gates");

const { log, check } = K;
const CLIENT = "vc-coordinator";
// The one whose scope is taken away.
const NARROWED = "vc-narrowed";
const SECRET = "vc-coordinator-" + K.rand(16);
const SCOPES = ["vc-api:issue", "vc-api:verify"];
const VERIFY = "/vc-api/credentials/verify";
const ISSUE = "/vc-api/issuers/eddsa-rdfc-2022/credentials/issue";
const ROUTES = [["GET", "/vc-api/issuers"], ["POST", ISSUE],
  ["POST", VERIFY], ["POST", "/vc-api/presentations/verify"],
  ["POST", "/vc-api/credentials/status"],
  ["GET", "/vc-api/resolve?did=did:example:1"]];
const FLOOR = 26;

async function tokenFor(id, scope, client) {
  log.debug("Entering tokenFor(). " + scope);
  const r = await K.send(K.rb(id) + "/oauth2/token", { form: {
    grant_type: "client_credentials", client_id: client || CLIENT,
    client_secret: SECRET, scope: scope } });
  assert.ok(r.json && r.json.access_token, "a token: " + K.shown(r));
  log.debug("Leaving tokenFor().");
  return r.json.access_token;
}

function ask(id, method, path, token, body) {
  log.debug("Entering ask(). " + method + " " + path);
  log.debug("Leaving ask().");
  return K.send(K.rb(id) + path, Object.assign({ method: method,
    headers: Object.assign({ "Content-Type": "application/json" },
      token ? { authorization: "Bearer " + token } : {}) },
    method === "POST" ? { raw: typeof body === "string" ? body
      : JSON.stringify(body || {}) } : {}));
}

// Refused at `status` under `code`.
async function refused(id, what, code, status, act) {
  log.debug("Entering refused(). " + code);
  const r = await K.coded(id, code, act);
  check(what, function () {
    assert.strictEqual(r.answer.status, status, K.shown(r.answer));
    assert.ok(r.rose > 0, "no row carries " + code);
  });
  log.debug("Leaving refused().");
  return r.answer;
}

async function made(id, client) {
  log.debug("Entering made(). " + id);
  await K.app(id, client, { oauthClientId: [client],
    oauthClientSecret: SECRET, oauthGrantType: ["client_credentials"],
    oauthTokenEndpointAuthMethod: "client_secret_post",
    oauthAllowedScope: SCOPES }, { protocols: ["oauth2"] });
  log.debug("Leaving made().");
}

async function tokens(id, mode, elsewhere) {
  log.debug("Entering tokens().");
  log.info("=== 2. the token, " + mode + " ===");
  const verify = await tokenFor(id, "vc-api:verify");
  const both = await tokenFor(id, SCOPES.join(" "));
  const list = function (token) {
    log.debug("Entering list().");
    log.debug("Leaving list().");
    return ask(id, "GET", "/vc-api/issuers", token);
  };
  const taken = await list(both);
  check(mode + ": a token that carries the scope is taken", function () {
    assert.strictEqual(taken.status, HttpStatus.OK, K.shown(taken));
  });
  const none = await list("");
  check(mode + ": none is 401", function () {
    assert.strictEqual(none.status, HttpStatus.UNAUTHORIZED);
  });
  await refused(id, mode + ": one without the scope is 403", "STS-VC-0101",
                HttpStatus.FORBIDDEN, function () {
    return list(verify);
  });
  const foreign = await list(elsewhere);
  check(mode + ": another realm's is 401", function () {
    assert.strictEqual(foreign.status, HttpStatus.UNAUTHORIZED,
                       K.shown(foreign));
  });
  const revoked = await tokenFor(id, SCOPES.join(" "));
  await K.ok(K.rb(id) + "/admin-api/tokens/revoke", { token: revoked },
             "revoked it");
  const gone = await list(revoked);
  check(mode + ": a revoked one is 401", function () {
    assert.strictEqual(gone.status, HttpStatus.UNAUTHORIZED, K.shown(gone));
  });
  const narrowed = await tokenFor(id, SCOPES.join(" "), NARROWED);
  await K.ok(K.rb(id) + "/admin-api/applications/remove", {
    application: NARROWED, attribute: "oauthAllowedScope",
    value: "vc-api:issue" }, "took a scope off the client");
  await refused(id, mode + ": one whose client no longer declares the " +
                "scope is 401", "STS-VC-0101", HttpStatus.UNAUTHORIZED,
                function () {
    return list(narrowed);
  });
  log.debug("Leaving tokens().");
}

async function rules(id, mode) {
  log.debug("Entering rules().");
  log.info("=== 3. what it is sent, " + mode + " ===");
  const token = await tokenFor(id, SCOPES.join(" "));
  const credential = { "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiableCredential"], issuer: "did:example:someone-else",
    credentialSubject: { id: "did:example:subject" } };
  await refused(id, mode + ": an unknown issuer is 404", "STS-VC-0104",
                HttpStatus.NOT_FOUND, function () {
    return ask(id, "POST", "/vc-api/issuers/no-such-issuer/credentials/issue",
               token, { credential: credential });
  });
  await refused(id, mode + ": a body that is not JSON is 400", "STS-VC-0108",
                HttpStatus.BAD_REQUEST, function () {
    return ask(id, "POST", ISSUE, token, "not json");
  });
  await refused(id, mode + ": a credential naming another issuer is 400",
                "STS-VC-0102", HttpStatus.BAD_REQUEST, function () {
    return ask(id, "POST", ISSUE, token, { credential: credential });
  });
  const options = [["an option the issuer does not know", ISSUE,
    { credential: credential, options: { frobnicate: true } }],
    ["one the verifier does not", VERIFY, { verifiableCredential: credential,
      options: { securedByEnvelope: true } }],
    ["a private key as the verification method", VERIFY,
      { verifiableCredential: credential, options: { verificationMethod: {
        publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: "AA", d: "AA" } } } }]];
  for (const one of options) {
    await refused(id, mode + ": " + one[0] + " is 400", "STS-VC-0122",
                  HttpStatus.BAD_REQUEST, function () {
      return ask(id, "POST", one[1], token, one[2]);
    });
  }
  log.debug("Leaving rules().");
}

async function limited(id, mode) {
  log.debug("Entering limited().");
  log.info("=== 4. the limit, " + mode + " ===");
  const token = await tokenFor(id, SCOPES.join(" "));
  await K.set(id, "vcApi.maxPerWindow", 1);
  await ask(id, "GET", "/vc-api/issuers", token);
  const r = await refused(id, mode + ": past vcApi.maxPerWindow it is 429",
                          "STS-VC-0121", HttpStatus.TOO_MANY_REQUESTS,
                          function () {
    return ask(id, "GET", "/vc-api/issuers", token);
  });
  check(mode + ": and says when to come again", function () {
    assert.ok(Number(r.headers.get("retry-after")) > 0,
              r.headers.get("retry-after"));
  });
  await K.unset(id, "vcApi.maxPerWindow");
  log.debug("Leaving limited().");
}

async function test() {
  log.debug("Entering test().");
  const other = await K.realm("vcg-other", "development");
  await made(other, CLIENT);
  const elsewhere = await tokenFor(other, SCOPES.join(" "));
  for (const mode of ["development", "product"]) {
    const id = await K.realm("vcg-" + mode.slice(0, 4), mode);
    log.info("=== 1. off, " + mode + " ===");
    const off = await K.coded(id, "STS-VC-0120", async function () {
      const seen = [];
      for (const route of ROUTES) {
        seen.push((await ask(id, route[0], route[1], "")).status);
      }
      return seen;
    });
    check(mode + ": every route answers 501 while vcApi.enabled is off",
          function () {
      assert.deepStrictEqual(off.answer, ROUTES.map(function () {
        return HttpStatus.NOT_IMPLEMENTED;
      }));
      assert.ok(off.rose > 0, "no row carries STS-VC-0120");
    });
    await K.set(id, "vcApi.enabled", true);
    await made(id, CLIENT);
    await made(id, NARROWED);
    await tokens(id, mode, elsewhere);
    await rules(id, mode);
    await limited(id, mode);
  }
  log.debug("Leaving test().");
}

new Command()
  .description("Who reaches the W3C VC API and what it refuses, by code " +
               "(#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.main(test, FLOOR);
