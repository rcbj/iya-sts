// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oid4vp_wallet_factors.js
//
// ===========================================================================
// HOW MANY FACTORS A WALLET IS.
//
// D12 (#444): what `tests/oid4vp_wallet_mfa.js` holds that a running service
// can show, read off the relying party's ID Token (`amr`, `acr`), in a
// development and a product realm:
//
//   1. a request that demands two factors, answered with a wallet, is asked
//      for a second: the password, or the authenticator app of a person who
//      holds one; the realm's own requirement asks for one too; and with no
//      demand a wallet is one factor (the app and the requirement in
//      development alone);
//   2. the wallet is a second factor after a password — the same person's:
//      somebody else's credential is refused (STS-VC-0084);
//   3. a key attestation the issuer verified raises what the sign-in says:
//      `hwk` for attested key storage, and two factors where the user's
//      authentication is attested too; one nobody trusts is refused, one is
//      refused for want of it where `oid4vci.keyAttestationRequired` says
//      so, and the `attestation` proof type issues for the attested key;
//   4. an authentication policy that allows the wallet alone sends its
//      application's people to the wallet door, and to the sign-in screen,
//      which says why, while that door is shut.
//
// OWNED HERE (local: true). Its realms are left standing.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const { Command, Option } = require("commander");
const HttpStatus = require('../../common/http_status');
const authnSignin = require("./authn_signin.js");
const testCa = require("./outbound_test_ca.js");
const K = require("./vc_wire_kit.js").vcKit("sts_oid4vp_wallet_factors");

const { log, check } = K;
const TWO = { extra: { acr_values: "mfa" } };
const MODERATE = "iso_18045_moderate";
const HIGH = "iso_18045_high";
const FLOOR = 27;

// RFC 6238 with HMAC-SHA-1, six digits, thirty seconds.
function totp(secret, offset) {
  log.debug("Entering totp().");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of String(secret).replace(/[\s=]/g, "").toUpperCase()) {
    bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) +
                                  (offset || 0)));
  const mac = nodeCrypto.createHmac("sha1", Buffer.from(bytes))
    .update(message).digest();
  const at = mac[mac.length - 1] & 0xf;
  log.debug("Leaving totp().");
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1000000)
    .padStart(6, "0");
}

// The second factor's page, as the browser opens it.
function stepOf(b, location) {
  log.debug("Entering stepOf().");
  log.debug("Leaving stepOf().");
  return authnSignin.step(location, { cookie: b.header() });
}

// A step answered, and the browser going on: the ID Token's claims.
async function finish(id, b, step, op, body, verifier) {
  log.debug("Entering finish(). " + op);
  const answer = await authnSignin.stepAct(step, op, body,
                                           { cookie: b.header() });
  assert.strictEqual(answer.next, "redirect", answer.text.slice(0, 300));
  K.keep(b.jar, answer.setCookies);
  log.debug("Leaving finish().");
  return K.complete(id, b, answer.location, verifier);
}

function factors(who, amr, acr) {
  log.debug("Entering factors().");
  assert.ok(who, "no ID Token");
  assert.deepStrictEqual(who.amr, amr);
  assert.strictEqual(String(who.acr), acr);
  log.debug("Leaving factors().");
}

// The password typed at a waiting request, up to the second factor's page.
async function passwordFirst(id, b, username) {
  log.debug("Entering passwordFirst(). " + username);
  const request = await K.waiting(id, b, TWO.extra);
  const r = await authnSignin.signInWithJar(K.rb(id), request.first.location,
    { action: "login", username: username, password: K.PASSWORD }, b.jar);
  assert.strictEqual(r.answer.next, "mfa", K.shown(r));
  log.debug("Leaving passwordFirst().");
  return { request: request, step: await stepOf(b, r.answer.location) };
}

async function enrolTotp(id, username) {
  log.debug("Entering enrolTotp(). " + username);
  await K.api(id, "/users/require-mfa", { user: username }, "required one");
  const b = K.browser();
  const request = await K.waiting(id, b);
  const r = await authnSignin.signInWithJar(K.rb(id), request.first.location,
    { action: "login", username: username, password: K.PASSWORD }, b.jar);
  const opened = await stepOf(b, r.answer.location);
  const begun = await authnSignin.stepAct(opened, "setup/totp", {},
                                          { cookie: b.header() });
  const shown = await stepOf(b, begun.location);
  const secret = ((shown.view.setup || {}).totp || {}).secret || "";
  const done = await authnSignin.stepAct(shown, "setup/confirm",
                                         { code: totp(secret, 0) },
                                         { cookie: b.header() });
  assert.strictEqual(done.next, "redirect", done.text.slice(0, 300));
  await K.api(id, "/users/stop-requiring-mfa", { user: username },
              "stopped requiring one");
  log.debug("Leaving enrolTotp().");
  return secret;
}

// The realm's authentication policy saved whole, as its page saves it, with
// the requirement given.
async function requirement(id, value) {
  log.debug("Entering requirement(). " + value);
  const authn = (await K.read(id, "/policies")).authn;
  const body = {};
  authn.fields.forEach(function (field) {
    body[field.key] = authn.profile[field.key];
  });
  body.requireSecondFactor = value;
  await K.api(id, "/policies/save-authn-policy", body, "saved the policy");
  log.debug("Leaving requirement().");
}

async function walletFirst(id, mode, alice, bob) {
  log.debug("Entering walletFirst().");
  log.info("=== 1. a wallet first, " + mode + " ===");
  const plain = await K.signInWith(id, alice.held);
  check(mode + ": with no demand a wallet is one factor", function () {
    factors(plain.who, ["pop"], "1");
  });
  const forced = await K.signInWith(id, alice.held, TWO);
  const step = await stepOf(forced.b, forced.page.location);
  check(mode + ": a demand for two asks for the password after the wallet, " +
        "and nobody is signed in yet", function () {
    assert.strictEqual(forced.who, null);
    assert.strictEqual(step.view.page, "password", step.text);
  });
  const both = await finish(id, forced.b, step, "password",
                            { password: K.PASSWORD },
                            forced.s.request.verifier);
  check(mode + ": which makes it two", function () {
    factors(both, ["pop", "pwd"], "mfa");
    assert.strictEqual(both.sub, alice.sub);
  });
  if (mode === "development") {
    await withAnApp(id, mode, bob);
  }
  log.debug("Leaving walletFirst().");
}

// In development alone: a product realm keeps an app's secret sealed under a
// key-encryption key, which the service under test may not have been given.
async function withAnApp(id, mode, bob) {
  log.debug("Entering withAnApp().");
  const secret = await enrolTotp(id, "vc-bob");
  const app = await K.signInWith(id, bob.held, TWO);
  const appStep = await stepOf(app.b, app.page.location);
  check(mode + ": a person with an authenticator app is asked for its code",
        function () {
    assert.strictEqual(appStep.view.page, "totp", appStep.text);
  });
  const coded = await finish(id, app.b, appStep, "totp",
                             { code: totp(secret, 1) },
                             app.s.request.verifier);
  check(mode + ": and no password is claimed that nobody typed", function () {
    factors(coded, ["pop", "otp"], "mfa");
  });
  await requirement(id, "always");
  const asked = await K.signInWith(id, bob.held);
  const askedStep = await stepOf(asked.b, asked.page.location);
  await requirement(id, "if-held");
  check(mode + ": the realm's requirement asks for one with no demand from " +
        "the request", function () {
    assert.strictEqual(asked.who, null);
    assert.strictEqual(askedStep.view.page, "totp", askedStep.text);
  });
  log.debug("Leaving withAnApp().");
}

async function walletSecond(id, mode, alice, carol) {
  log.debug("Entering walletSecond().");
  log.info("=== 2. a wallet second, " + mode + " ===");
  const b = K.browser();
  const first = await passwordFirst(id, b, "vc-alice");
  check(mode + ": after a password the wallet is offered as the second " +
        "factor", function () {
    assert.strictEqual(first.step.view.links.wallet, true, first.step.text);
  });
  const got = await K.signInWith(id, alice.held, { browser: b,
    query: { mfa: first.step.id } });
  const who = await K.complete(id, b, got.page.location,
                               first.request.verifier);
  check(mode + ": and finishes the sign-in with two", function () {
    factors(who, ["pwd", "pop"], "mfa");
    assert.strictEqual(who.sub, alice.sub);
  });
  const other = K.browser();
  const second = await passwordFirst(id, other, "vc-alice");
  await K.refusedWith(id, "STS-VC-0084", carol.held, { browser: other,
    query: { mfa: second.step.id } });
  check(mode + ": somebody else's credential is not her second factor",
        function () {
    assert.ok(true);
  });
  log.debug("Leaving walletSecond().");
}

// A key attestation (OpenID4VCI 1.0 Appendix D) for `key` by `by`.
function attestation(key, levels, by) {
  log.debug("Entering attestation().");
  log.debug("Leaving attestation().");
  return function (nonce) {
    log.debug("Entering an attestation.");
    const claims = Object.assign({ iss: "https://wallet.example",
      iat: K.now(), exp: K.now() + 300, attested_keys: [key.jwk],
      nonce: nonce }, levels);
    log.debug("Leaving an attestation.");
    return K.jws("RS256", { typ: "key-attestation+jwt" }, claims,
                 { privateKey: by.key });
  };
}

async function attested(id, mode, carol) {
  log.debug("Entering attested().");
  log.info("=== 3. key attestations, " + mode + " ===");
  const provider = await testCa.selfSignedCertificate("vc-provider.example");
  const nobody = await testCa.selfSignedCertificate("vc-nobody.example");
  await K.set(id, "oid4vci.keyAttestationTrustedCertificates", provider.cert);
  const key = K.holderKey();
  const full = await K.held(id, carol.token, { key: key,
    attestation: attestation(key, { key_storage: [MODERATE],
      user_authentication: [MODERATE] }, provider) });
  const one = await K.signInWith(id, full);
  const demanded = await K.signInWith(id, full, TWO);
  check(mode + ": attested key storage and user authentication are hwk and " +
        "two factors, which answer a demand for two alone", function () {
    factors(one.who, ["pop", "hwk", "mfa"], "mfa");
    factors(demanded.who, ["pop", "hwk", "mfa"], "mfa");
  });
  const storeKey = K.holderKey();
  const stored = await K.signInWith(id, await K.held(id, carol.token, {
    key: storeKey, attestation: attestation(storeKey,
      { key_storage: [MODERATE] }, provider) }));
  check(mode + ": attested key storage alone is hwk and one factor",
        function () {
    factors(stored.who, ["pop", "hwk"], "1");
  });
  const badKey = K.holderKey();
  const bad = await K.issue(id, carol.token, badKey, {
    attestation: attestation(badKey, { key_storage: [HIGH] }, nobody) });
  check(mode + ": an attestation nobody trusts is refused and nothing is " +
        "issued", function () {
    assert.strictEqual(bad.answer.status, HttpStatus.BAD_REQUEST);
    assert.strictEqual(bad.answer.json.error, "invalid_proof");
    assert.strictEqual(bad.credential, null);
  });
  const otherKey = K.holderKey();
  const others = await K.issue(id, carol.token, otherKey, {
    attestation: attestation(K.holderKey(), { key_storage: [HIGH] },
                             provider) });
  check(mode + ": nor is one for another key than the proof's", function () {
    assert.strictEqual(others.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(others.answer));
    assert.strictEqual(others.credential, null);
  });
  await K.set(id, "oid4vci.keyAttestationRequired", true);
  const bare = await K.issue(id, carol.token, K.holderKey());
  const types = (await K.metadata(id)).credential_configurations_supported
    .IdentityCredential.proof_types_supported;
  check(mode + ": required, a proof without one is refused and the metadata " +
        "says so", function () {
    assert.strictEqual(bare.answer.json.error, "invalid_proof",
                       K.shown(bare.answer));
    assert.ok(types.jwt.key_attestations_required, JSON.stringify(types));
    assert.ok(types.attestation, JSON.stringify(types));
  });
  const onlyKey = K.holderKey();
  const only = await K.signInWith(id, await K.held(id, carol.token, {
    key: onlyKey, proofType: "attestation",
    attestation: attestation(onlyKey, { key_storage: [HIGH],
      user_authentication: [HIGH] }, provider) }));
  check(mode + ": the attestation proof type issues for the attested key, " +
        "which signs in", function () {
    factors(only.who, ["pop", "hwk", "mfa"], "mfa");
    assert.strictEqual(only.who.sub, carol.sub);
  });
  await K.unset(id, "oid4vci.keyAttestationRequired");
  await K.unset(id, "oid4vci.keyAttestationTrustedCertificates");
  log.debug("Leaving attested().");
}

async function walletOnly(id, mode) {
  log.debug("Entering walletOnly().");
  log.info("=== 4. a policy that allows the wallet alone, " + mode + " ===");
  await K.api(id, "/policies/save-named-authn-policy",
              { name: "vc-wallet-only", mechanisms: ["wallet"],
                secondFactors: [] }, "saved the policy");
  await K.app(id, "vc-only", { oauthClientId: "vc-only",
    oauthGrantType: ["authorization_code"], oauthRedirectUri: [K.RP_REDIRECT],
    oauthTokenEndpointAuthMethod: "none", oauthConfidential: "FALSE",
    oauthResponseType: ["code"], oauthScope: ["openid"],
    oauthAllowedScope: ["openid"], appAuthnPolicy: "vc-wallet-only" });
  const extra = { client_id: "vc-only" };
  const open = await K.waiting(id, K.browser(), extra);
  check(mode + ": its people are sent straight to the wallet door",
        function () {
    assert.ok(/\/authn\/wallet[?#]/.test(open.first.location),
              open.first.location);
  });
  await K.set(id, "oid4vp.signIn", false);
  const b = K.browser();
  const shut = await K.waiting(id, b, extra);
  const screen = await authnSignin.screen(K.rb(id), shut.first.location, {});
  check(mode + ": and to the screen, which says why, while it is shut",
        function () {
    assert.ok(/\/authn\/login[?#]/.test(shut.first.location),
              shut.first.location);
    assert.ok(/oid4vp\.signIn is off/.test(String(screen.view.error)),
              JSON.stringify(screen.view.error));
  });
  await K.set(id, "oid4vp.signIn", true);
  log.debug("Leaving walletOnly().");
}

async function test() {
  log.debug("Entering test().");
  for (const mode of ["development", "product"]) {
    const id = await K.realmWithWallet("vcf-" + mode.slice(0, 4), mode,
                                       ["vc-alice", "vc-bob", "vc-carol"]);
    const people = {};
    for (const one of ["alice", "bob", "carol"]) {
      people[one] = await K.tokenFor(id, "vc-" + one);
      people[one].held = await K.held(id, people[one].token);
    }
    await walletFirst(id, mode, people.alice, people.bob);
    await walletSecond(id, mode, people.alice, people.carol);
    await attested(id, mode, people.carol);
    await walletOnly(id, mode);
  }
  log.debug("Leaving test().");
}

new Command()
  .description("How many factors a wallet sign-in is (#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.main(test, FLOOR);
