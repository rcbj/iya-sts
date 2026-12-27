// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: credential_fuzz_plan.js
//
// ===========================================================================
// #2248'S CREDENTIAL MUTATION PLAN, ASSERTED WITHOUT A STACK.
// ===========================================================================

const kit = require("./protocol/credential_fuzz_kit.js");
const jws = require("./protocol/jws.js");
const HttpStatus = require("../common/http_status");

async function run(t) {
  t.log.debug("Entering credential_fuzz_plan.run().");
  const kinds = kit.CREDENTIALS.map(function (one) { return one.kind; });
  t.equal(kinds.join(","), ["oauth-access-jwt", "oauth-access-opaque",
    "oidc-id-token", "oauth-refresh-token", "gnap-access-token",
    "saml-1.1-assertion", "saml-2.0-assertion", "kerberos-ap-req"].join(","),
    "the plan names every credential family in #2248");
  const missingTargets = kit.CREDENTIALS.filter(function (one) {
    return !Array.isArray(kit.TARGETS[one.targetKey]) ||
      !kit.TARGETS[one.targetKey].length;
  });
  t.equal(missingTargets.length, 0,
    "each credential family has at least one consumer target",
    JSON.stringify(missingTargets));
  t.equal(Object.keys(kit.MUTATIONS_BY_KIND).sort().join(","),
    kinds.slice().sort().join(","),
    "each credential family has a format-specific mutation list");
  ["expired-exp", "zero-exp", "future-nbf", "zero-nbf", "future-iat",
   "zero-iat", "wrong-iss", "wrong-aud", "wrong-azp", "missing-signature",
   "wrong-signature", "alg-none", "swapped-key", "forged-cnf-jkt",
   "replayed-jti", "wrong-subject", "truncated", "garbage", "foreign-realm",
   "wrong-scope"].forEach(function (name) {
    t.check(kit.MUTATIONS.indexOf(name) >= 0,
      "the mutation corpus includes " + name);
  });

  const key = jws.generateKey("RS256");
  const good = jws.signJws({ algId: "RS256", privateKey: key.privateKey,
    payload: { iss: "https://issuer.test", sub: "alice", aud: "api",
      azp: "client", iat: 100, nbf: 100, exp: 200, jti: "once",
      scope: "read", cnf: { jkt: "original" } } }).serialized;
  const changed = kit.mutateJwt(good, "wrong-aud");
  const originalPayload = JSON.parse(Buffer.from(good.split(".")[1],
    "base64url").toString("utf8"));
  const changedPayload = JSON.parse(Buffer.from(changed.split(".")[1],
    "base64url").toString("utf8"));
  t.equal(originalPayload.aud, "api", "the source JWT stays untouched");
  t.equal(changedPayload.aud, "credential-fuzz-foreign-audience",
    "JWT claim mutations make the wrong information explicit");
  t.check(!jws.verifyJws({ jws: changed, algId: "RS256",
    publicKey: key.publicKey }).valid,
    "without a trusted signer the changed JWT is also signature-invalid");
  const resigned = kit.mutateJwt(good, "wrong-aud", function (one) {
    return jws.signJws({ algId: one.header.alg, privateKey: key.privateKey,
      payload: one.claims }).serialized;
  });
  t.check(jws.verifyJws({ jws: resigned, algId: "RS256",
    publicKey: key.publicKey }).valid,
    "a supplied trusted signer preserves the signature for claim checks");
  t.equal(JSON.parse(Buffer.from(resigned.split(".")[1], "base64url")
    .toString("utf8")).aud, "credential-fuzz-foreign-audience",
    "the correctly signed mutation retains the wrong audience");
  const swapped = kit.mutateJwt(good, "swapped-key", undefined,
    { swappedKid: "a-key-from-another-realm" });
  const swappedHeader = JSON.parse(Buffer.from(swapped.split(".")[0],
    "base64url").toString("utf8"));
  t.equal(swappedHeader.kid, "a-key-from-another-realm",
    "a swapped-key vector names a different verification key");
  t.check(!jws.verifyJws({ jws: swapped, algId: "RS256",
    publicKey: key.publicKey }).valid,
    "the original signature does not verify after the key id is swapped");

  const assertion = "<saml:Assertion><saml:Issuer>realm</saml:Issuer>" +
    "<saml:Conditions NotBefore=\"2026-01-01T00:00:00.000Z\" " +
    "NotOnOrAfter=\"2027-01-01T00:00:00.000Z\"><saml:Audience>api" +
    "</saml:Audience></saml:Conditions><saml:Subject><saml:NameID>alice" +
    "</saml:NameID></saml:Subject><ds:Signature><ds:SignatureValue>YQ==" +
    "</ds:SignatureValue></ds:Signature></saml:Assertion>";
  const expiredAssertion = kit.mutateSaml(assertion, "expired-exp");
  const expiredAt = /NotOnOrAfter="([^"]+)/.exec(expiredAssertion);
  t.check(!!expiredAt && Date.parse(expiredAt[1]) < Date.now(),
    "the SAML expiry vector makes NotOnOrAfter expired");
  t.check(!/<ds:Signature>/.test(kit.mutateSaml(assertion,
    "missing-signature")), "the SAML missing-signature vector removes it");
  const accepted = kit.classifyPresentation({ status: HttpStatus.FOUND,
    body: "", location: "https://sts.example/authn?next=1" });
  t.equal(accepted.status, HttpStatus.OK,
    "a redirect onward counts as the credential having been accepted");
  const hinted = kit.classifyPresentation({
    status: HttpStatus.SEE_OTHER, body: "",
    location: "https://app.example/cb?error=invalid_request" });
  t.equal(hinted.status, HttpStatus.BAD_REQUEST,
    "a redirect carrying an OAuth error counts as a refusal");
  t.equal(kit.classifyPresentation({ status: HttpStatus.BAD_REQUEST,
    body: "invalid_request" }).status, HttpStatus.BAD_REQUEST,
    "an explicit client error stays a refusal");

  const refusal = kit.assertRefusal({ status: HttpStatus.UNAUTHORIZED,
    body: "invalid_token" }, "a rejected token");
  t.equal(refusal.status, HttpStatus.UNAUTHORIZED,
    "a refusal status is returned to the caller");
  [[500, "fault"], [401, "STS-OAUTH-0554"], [200, "accepted"]]
    .forEach(function (one) {
      let threw = false;
      try {
        kit.assertRefusal({ status: one[0], body: one[1] });
      } catch (e) {
        threw = true;
        t.log.debug("Caught in credential_fuzz_plan.run(): " +
          ((e && e.message) || e));
      }
      t.check(threw, "the gate rejects status " + one[0] +
        " with body " + one[1]);
    });
  let sent = 0;
  const driven = await kit.run({
    source: async function (credential, target) {
      return { value: credential.kind + ":" + target.path,
        mutationOptions: {}, mutate: function (name) { return name; } };
    },
    send: async function (credential, target, name, value, fixture, attempt) {
      sent += 1;
      t.equal(value, name, "the adapter receives the selected mutation " + name);
      return { status: attempt && attempt.prime ? HttpStatus.OK
        : HttpStatus.UNAUTHORIZED,
        body: "invalid credential" };
    },
    audit: async function (_credential, _target, _name) {
      return { recorded: true, code: "STS-AUTHN-0001" };
    }
  });
  const expectedRuns = kit.CREDENTIALS.reduce(function (sum, credential) {
    return sum + kit.TARGETS[credential.targetKey].reduce(function (count,
      target) {
      const skipped = new Set(target.skipMutations || []);
      return count + kit.MUTATIONS_BY_KIND[credential.kind].filter(
        function (name) { return !skipped.has(name); }).length;
    }, 0);
  }, 0);
  const replayRuns = kit.CREDENTIALS.reduce(function (sum, credential) {
    return sum + kit.TARGETS[credential.targetKey].filter(function (target) {
      return (target.skipMutations || []).indexOf("replayed-jti") < 0;
    }).length * Number(kit.MUTATIONS_BY_KIND[credential.kind]
      .includes("replayed-jti"));
  }, 0);
  t.equal(sent, expectedRuns + replayRuns,
    "every vector runs once, and replay vectors are presented twice");
  t.equal(driven.length, expectedRuns,
    "every wire response has a refusal and operator-audit result");
  t.log.debug("Leaving credential_fuzz_plan.run().");
}

module.exports = {
  name: "credential_fuzz_plan",
  describe: "the credential mutation plan and refusal gate (#2248)",
  run: run
};
