// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oid4vp_signin_refusals.js
//
// ===========================================================================
// WHO A WALLET SIGNS IN, AND WHOM IT DOES NOT, BY CODE.
//
// D12 (#444): what `tests/oid4vp_sign_in.js` and
// `tests/oid4vp_sign_in_formats.js` hold that a running service can show,
// beside `sts_oid4vp_wallet.js`, which holds the good sign-in and the
// refusals a wallet can see. Here each refusal is also found under its code
// on the realm's audit log, in a development and a product realm:
//
//   1. the door: closed (STS-VC-0052), with nothing waiting (0053), and
//      open to a request that demands two factors;
//   2. the transaction: another browser (0055), a wrong `response_code`
//      (0065), a second answer (0057), a second collection (0062), one that
//      expired (0056), and one a sign-out withdrew (0070);
//   3. a presentation without the holder's proof, for another nonce, for
//      another audience, or by another key (0061), in both JOSE formats;
//      and a request narrowed to one format;
//   4. a credential nobody signs in with: another realm's (0061), a trusted
//      foreign issuer's (0058), one on a token this realm did not issue
//      (0059, development, where such a token is taken), a deleted
//      person's (0060, or 0071 where the delete disowned it), a disabled
//      person's, and one whose person the application's required role
//      refuses (0064);
//   5. a disowned credential (0071): suspended and reinstated on the status
//      list, revoked for good, ended as a row of the sign-out page's, and
//      by an administrator's global sign-out — while an ordinary sign-out
//      disowns nothing and a credential issued afterwards signs in;
//   6. a sign-in in a browser somebody else is signed in at is the wallet's
//      person's from then on.
//
// OWNED HERE (local: true). Its realms are left standing.
// ===========================================================================

const assert = require("assert");
const { Command, Option } = require("commander");
const HttpStatus = require('../../common/http_status');
const testCa = require("./outbound_test_ca.js");
const walletSignin = require("./wallet_signin.js");
const K = require("./vc_wire_kit.js").vcKit("sts_oid4vp_signin_refusals");

const { log, check } = K;
const FORMATS = ["dc+sd-jwt", "jwt_vc_json"];
const TTL_S = 30;
const FLOOR = 70;

function inAs(got, person) {
  log.debug("Entering inAs().");
  assert.strictEqual(got.page.status, HttpStatus.SEE_OTHER,
                     K.shown(got.page));
  assert.ok(got.who, "no ID Token");
  assert.strictEqual(got.who.sub, person.sub);
  assert.deepStrictEqual(got.who.amr, ["pop"]);
  log.debug("Leaving inAs().");
}

// `act()` refused at `status`, under `code`.
async function refusal(id, code, status, act) {
  log.debug("Entering refusal(). " + code);
  const got = await K.coded(id, code, act);
  assert.strictEqual(got.answer.status, status, K.shown(got.answer));
  assert.ok(got.rose > 0, "no row carries " + code);
  log.debug("Leaving refusal().");
  return got.answer;
}

async function door(id, mode) {
  log.debug("Entering door().");
  log.info("=== 1. the door, " + mode + " ===");
  const b = K.browser();
  const request = await K.waiting(id, b);
  await K.set(id, "oid4vp.signIn", false);
  const closed = await refusal(id, "STS-VC-0052", HttpStatus.FORBIDDEN,
                               async function () {
    return (await K.ask(id, b, { request: request })).door;
  });
  check(mode + ": with oid4vp.signIn off the door refuses and binds no " +
        "browser", function () {
    assert.ok(closed);
    assert.ok(!Object.keys(b.jar).some(function (one) {
      return /wallet_binding/.test(one);
    }), Object.keys(b.jar).join(", "));
  });
  await K.set(id, "oid4vp.signIn", true);
  await refusal(id, "STS-VC-0053", HttpStatus.BAD_REQUEST,
                async function () {
    return (await K.ask(id, K.browser(), {
      query: { authn: "nothing-pending" } })).door;
  });
  check(mode + ": a door with nothing waiting refuses", function () {
    assert.ok(true);
  });
  const demanding = await K.ask(id, K.browser(),
                                { extra: { acr_values: "mfa" } });
  check(mode + ": a request that demands two factors is taken", function () {
    assert.strictEqual(demanding.door.status, HttpStatus.SEE_OTHER,
                       K.shown(demanding.door));
  });
  log.debug("Leaving door().");
}

async function transaction(id, mode, alice, one) {
  log.debug("Entering transaction().");
  log.info("=== 2. the transaction, " + mode + " ===");
  await K.set(id, "oid4vp.signInTtlS", TTL_S);
  const late = K.browser();
  const lateOne = await K.ask(id, late);
  const lateFrom = Date.now();
  await K.unset(id, "oid4vp.signInTtlS");
  const b = K.browser();
  const s = await K.ask(id, b);
  const answered = await K.respond(s, one);
  check(mode + ": the wallet's answer is taken and names the page to go on " +
        "to", function () {
    assert.strictEqual(answered.status, HttpStatus.OK, K.shown(answered));
    assert.ok(walletSignin.fromWaitUrl(answered.json.redirect_uri)
      .responseCode, answered.text);
  });
  await refusal(id, "STS-VC-0057", HttpStatus.BAD_REQUEST, function () {
    return K.respond(s, one);
  });
  check(mode + ": a second answer is refused", function () {
    assert.ok(true);
  });
  const other = K.browser();
  await K.ask(id, other);
  await refusal(id, "STS-VC-0055", HttpStatus.FORBIDDEN, function () {
    return K.collect(id, other, answered.json.redirect_uri);
  });
  check(mode + ": another browser does not collect it, response_code or no",
        function () {
    assert.ok(true);
  });
  await refusal(id, "STS-VC-0065", HttpStatus.FORBIDDEN, function () {
    return K.collect(id, b, answered.json.redirect_uri,
                     { responseCode: "wrong" });
  });
  check(mode + ": a wrong response_code is refused", function () {
    assert.ok(true);
  });
  const page = await K.collect(id, b, answered.json.redirect_uri);
  const who = await K.complete(id, b, page.location, s.request.verifier);
  check(mode + ": the browser that started it is signed in as the " +
        "credential's person, amr [\"pop\"] and acr 1", function () {
    inAs({ page: page, who: who }, alice);
    assert.strictEqual(String(who.acr), "1");
  });
  const next = await K.waiting(id, b, { prompt: "login" });
  await walletSignin.refreshCsrf(K.rb(id), b, next.authn);
  await refusal(id, "STS-VC-0062", HttpStatus.BAD_REQUEST, function () {
    return K.collect(id, b, answered.json.redirect_uri);
  });
  check(mode + ": it is finished once", function () {
    assert.ok(true);
  });
  // A sign-out between the wallet's answer and the browser's collection.
  const waiting = K.browser();
  const waitingOne = await K.ask(id, waiting);
  await K.respond(waitingOne, one);
  const rows = await signOutRows(id, alice.name, "wallet-signin");
  check(mode + ": the sign-out page lists the answered sign-in, by a handle",
        function () {
    assert.strictEqual(rows.length, 1, JSON.stringify(rows));
    assert.ok(JSON.stringify(rows).indexOf(waitingOne.state) < 0);
  });
  await K.api(id, "/logout/end", { user: alice.name,
                                   select: [rows[0].id] }, "withdrew it");
  await refusal(id, "STS-VC-0070", HttpStatus.FORBIDDEN, function () {
    return K.collect(id, waiting, waitingOne);
  });
  check(mode + ": ending that row withdraws the sign-in", function () {
    assert.ok(true);
  });
  await K.sleep(Math.max(0, lateFrom + (TTL_S + 2) * 1000 - Date.now()));
  const tooLate = await K.respond(lateOne, one);
  await refusal(id, "STS-VC-0056", HttpStatus.BAD_REQUEST, function () {
    return K.collect(id, late, lateOne);
  });
  check(mode + ": an expired sign-in is neither answered nor collected",
        function () {
    assert.strictEqual(tooLate.status, HttpStatus.BAD_REQUEST,
                       K.shown(tooLate));
  });
  log.debug("Leaving transaction().");
}

async function signOutRows(id, username, family) {
  log.debug("Entering signOutRows(). " + family);
  const answer = await K.read(id, "/logout?user=" +
                              encodeURIComponent(username));
  const families = (answer.inventory || answer).families || [];
  const mine = families.filter(function (one) {
    return one.id === family;
  })[0];
  log.debug("Leaving signOutRows().");
  return (mine && mine.rows) || [];
}

async function presentations(id, mode, alice) {
  log.debug("Entering presentations().");
  log.info("=== 3. the presentation, " + mode + " ===");
  const kept = {};
  for (const format of FORMATS) {
    const one = await K.held(id, alice.token, { format: format });
    kept[format] = one;
    inAs(await K.signInWith(id, one), alice);
    const wrong = [["for another nonce", { nonce: "not-this-nonce" }],
                   ["for another audience", { aud: "https://else.example" }],
                   ["by a key the credential is not bound to",
                    { key: K.holderKey() }]];
    if (format === "dc+sd-jwt") {
      wrong.push(["without the holder's proof", { noProof: true }]);
    }
    for (const way of wrong) {
      const got = await K.refusedWith(id, "STS-VC-0061", one, way[1]);
      check(mode + ", " + format + ": a presentation " + way[0] +
            " signs nobody in", function () {
        assert.strictEqual(got.wallet.status, HttpStatus.BAD_REQUEST,
                           K.shown(got.wallet));
        assert.strictEqual(got.wallet.json.error, "invalid_request");
      });
    }
  }
  await K.set(id, "oid4vp.signInFormats", "jwt_vc_json");
  const narrow = await K.ask(id, K.browser());
  check(mode + ": oid4vp.signInFormats narrows the request to one query and " +
        "no credential set", function () {
    assert.deepStrictEqual(narrow.ro.dcql_query.credentials
      .map(function (one) {
        return one.format;
      }), ["jwt_vc_json"]);
    assert.strictEqual(narrow.ro.dcql_query.credential_sets, undefined);
  });
  const sd = kept["dc+sd-jwt"];
  const query = narrow.ro.dcql_query.credentials[0].id;
  const token = {};
  token[query] = [K.present(sd, narrow.ro.nonce, narrow.ro.client_id)];
  const misplaced = await K.send(narrow.ro.response_uri, { form:
    walletSignin.answerForm(narrow.ro, { state: narrow.ro.state,
                                         vp_token: JSON.stringify(token) }) });
  check(mode + ": an SD-JWT under a jwt_vc_json query is refused as the " +
        "wrong format", function () {
    assert.strictEqual(misplaced.status, HttpStatus.BAD_REQUEST,
                       K.shown(misplaced));
    assert.ok(/jwt_vc_json/.test(misplaced.text), misplaced.text);
  });
  await K.set(id, "oid4vp.signInFormats", FORMATS.join(","));
  log.debug("Leaving presentations().");
  return kept;
}

async function strangers(id, mode, alice, elsewhere) {
  log.debug("Entering strangers().");
  log.info("=== 4. credentials nobody signs in with, " + mode + " ===");
  await K.refusedWith(id, "STS-VC-0061", elsewhere);
  check(mode + ": another realm's credential signs nobody in", function () {
    assert.ok(true);
  });
  const partner = await testCa.selfSignedCertificate("vc-partner.example");
  await K.set(id, "oid4vp.trustedIssuerCertificates", partner.cert);
  await K.set(id, "oid4vp.requireStatusReference", "own-only");
  const vct = K.decode(alice.held.credential.split("~")[0]).payload.vct;
  const key = K.holderKey();
  const foreign = { format: "dc+sd-jwt", key: key,
    credential: K.jws("RS256", { typ: "dc+sd-jwt" }, {
      iss: "https://vc-partner.example", vct: vct, sub: alice.sub,
      cnf: { jwk: key.jwk }, nbf: K.now() - 5, exp: K.now() + 600,
      _sd_alg: "sha-256", _sd: [] },
                      { privateKey: partner.key }) + "~" };
  const trusted = await K.refusedWith(id, "STS-VC-0058", foreign);
  check(mode + ": a trusted foreign issuer's credential verifies and signs " +
        "nobody in", function () {
    assert.strictEqual(trusted.wallet.status, HttpStatus.OK,
                       K.shown(trusted.wallet));
  });
  await K.unset(id, "oid4vp.trustedIssuerCertificates");
  await K.unset(id, "oid4vp.requireStatusReference");
  const strange = K.keyPair("RS256", "vc-strange");
  const forged = K.jws("RS256", { typ: "at+jwt", kid: "vc-strange" }, {
    iss: "https://elsewhere.example", sub: alice.sub,
    scope: "identity_credential", iat: K.now(), exp: K.now() + 300 }, strange);
  const onForged = await K.issue(id, forged, key);
  if (mode === "product") {
    check(mode + ": a token this realm did not issue gets no credential",
          function () {
      assert.strictEqual(onForged.answer.status, HttpStatus.UNAUTHORIZED,
                         K.shown(onForged.answer));
      assert.strictEqual(onForged.credential, null);
    });
  } else {
    const got = await K.refusedWith(id, "STS-VC-0059", {
      format: "dc+sd-jwt", key: key, credential: onForged.credential });
    check(mode + ": a credential on a token this realm did not issue " +
          "verifies and signs nobody in", function () {
      assert.strictEqual(got.wallet.status, HttpStatus.OK,
                         K.shown(got.wallet));
    });
  }
  const gone = await K.tokenFor(id, "vc-gone");
  const goneOne = await K.held(id, gone.token);
  await K.api(id, "/users/delete", { user: "vc-gone" }, "deleted vc-gone");
  // The delete signs them out too, which may have disowned it first.
  await K.refusedWith(id, ["STS-VC-0060", "STS-VC-0071"], goneOne);
  check(mode + ": a deleted person's credential signs nobody in",
        function () {
    assert.ok(true);
  });
  const barred = await K.tokenFor(id, "vc-barred");
  const barredOne = await K.held(id, barred.token);
  await K.api(id, "/users/disable", { user: "vc-barred" },
              "disabled vc-barred");
  const shut = await K.signInWith(id, barredOne);
  check(mode + ": a disabled person's credential signs nobody in",
        function () {
    assert.strictEqual(shut.page.status, HttpStatus.FORBIDDEN,
                       K.shown(shut.page));
    assert.strictEqual(shut.who, null);
  });
  await K.api(id, "/users/enable", { user: "vc-barred" }, "enabled them");
  const again = await K.held(id, (await K.tokenFor(id, "vc-barred")).token);
  inAs(await K.signInWith(id, again), barred);
  check(mode + ": enabled again, a credential issued since signs them in",
        function () {
    assert.ok(true);
  });
  await K.app(id, "vc-closed", { oauthClientId: "vc-closed",
    oauthGrantType: ["authorization_code"], oauthRedirectUri: [K.RP_REDIRECT],
    oauthTokenEndpointAuthMethod: "none", oauthConfidential: "FALSE",
    oauthResponseType: ["code"], oauthScope: ["openid"],
    oauthAllowedScope: ["openid"], appRequiredRole: ["vc-nobody-holds"] });
  await K.refusedWith(id, "STS-VC-0064", alice.held,
                      { extra: { client_id: "vc-closed" } });
  check(mode + ": a person the application's required role refuses is not " +
        "signed in", function () {
    assert.ok(true);
  });
  log.debug("Leaving strangers().");
}

async function statusIndex(credential) {
  log.debug("Entering statusIndex().");
  const status = K.decode(credential.split("~")[0]).payload.status;
  log.debug("Leaving statusIndex().");
  return status.status_list.idx;
}

async function disowned(id, mode, alice) {
  log.debug("Entering disowned().");
  log.info("=== 5. a disowned credential, " + mode + " ===");
  const one = await K.held(id, alice.token);
  const first = await K.signInWith(id, one);
  inAs(first, alice);
  const out = await first.b.go(K.rb(id) + "/oauth2/logout");
  inAs(await K.signInWith(id, one), alice);
  check(mode + ": an ordinary sign-out disowns nothing", function () {
    assert.ok(out.status < HttpStatus.INTERNAL_SERVER_ERROR, K.shown(out));
  });
  const idx = await statusIndex(one.credential);
  await K.api(id, "/vc-status/suspend", { idx: idx }, "suspended it");
  const suspended = await K.refusedWith(id, "STS-VC-0071", one);
  check(mode + ": a suspended credential signs nobody in, and the wallet " +
        "is told so and is offered no new one", function () {
    const said = suspended.wallet.json.error_description;
    assert.ok(/SUSPENDED/.test(said), said);
    assert.ok(said.indexOf("/portal/wallet") < 0, said);
  });
  await K.api(id, "/vc-status/reinstate", { idx: idx }, "reinstated it");
  inAs(await K.signInWith(id, one), alice);
  check(mode + ": reinstated, it signs in again", function () {
    assert.ok(true);
  });
  await K.api(id, "/vc-status/revoke", { idx: idx }, "revoked it");
  const revoked = await K.refusedWith(id, "STS-VC-0071", one);
  const back = await K.send(K.rb(id) + "/admin-api/vc-status/reinstate",
                            { json: { idx: idx } });
  check(mode + ": a revoked one signs nobody in, the wallet is told where " +
        "a new one is issued, and it is not reinstated", function () {
    const said = revoked.wallet.json.error_description;
    assert.ok(/INVALID/.test(said), said);
    assert.ok(said.indexOf("/portal/wallet") > 0, said);
    assert.strictEqual(back.status, HttpStatus.BAD_REQUEST, K.shown(back));
  });
  const second = await K.held(id, alice.token);
  inAs(await K.signInWith(id, second), alice);
  const rows = await signOutRows(id, alice.name, "wallet-credential");
  check(mode + ": the sign-out page lists the credentials that sign in, " +
        "and none of them itself", function () {
    assert.ok(rows.length >= 1, JSON.stringify(rows));
    assert.ok(JSON.stringify(rows).indexOf(second.credential) < 0);
  });
  await K.api(id, "/logout/end", { user: alice.name,
    select: rows.map(function (row) {
      return row.id;
    }) }, "ended the credentials");
  const ended = await K.refusedWith(id, "STS-VC-0071", second);
  check(mode + ": ended there, it signs nobody in", function () {
    assert.ok(/INVALID/.test(ended.wallet.json.error_description),
              ended.wallet.text);
  });
  const third = await K.held(id, (await K.tokenFor(id, alice.name)).token);
  inAs(await K.signInWith(id, third), alice);
  check(mode + ": one issued afterwards signs in", function () {
    assert.ok(true);
  });
  await K.api(id, "/logout/global", { user: alice.name }, "signed out");
  const swept = await K.refusedWith(id, "STS-VC-0071", third);
  check(mode + ": an administrator's global sign-out disowns it, and the " +
        "wallet is told which act did", function () {
    assert.ok(/global sign-out/.test(swept.wallet.json.error_description),
              swept.wallet.text);
  });
  log.debug("Leaving disowned().");
}

async function replaced(id, mode, alice) {
  log.debug("Entering replaced().");
  log.info("=== 6. a browser somebody else is signed in at, " + mode +
           " ===");
  const b = K.browser();
  const first = await K.waiting(id, b);
  const bob = await K.signIn(id, b, first.first, "vc-bob", K.PASSWORD);
  const bobIs = await K.complete(id, b, bob.location, first.verifier);
  const got = await K.signInWith(id, alice.held,
                                 { browser: b, extra: { prompt: "login" } });
  const after = await K.waiting(id, b);
  const now = await K.complete(id, b, after.first.location, after.verifier);
  check(mode + ": the wallet's person takes the browser over", function () {
    assert.ok(bobIs && bobIs.sub !== alice.sub);
    inAs(got, alice);
    assert.strictEqual(now.sub, alice.sub);
  });
  log.debug("Leaving replaced().");
}

async function test() {
  log.debug("Entering test().");
  const people = ["vc-alice", "vc-bob", "vc-gone", "vc-barred"];
  const other = await K.realmWithWallet("vcr-other", "development",
                                        ["vc-alice"]);
  const elsewhere = await K.held(other, (await K.tokenFor(other,
                                                          "vc-alice")).token);
  for (const mode of ["development", "product"]) {
    const id = await K.realmWithWallet("vcr-" + mode.slice(0, 4), mode,
                                       people);
    const alice = await K.tokenFor(id, "vc-alice");
    alice.name = "vc-alice";
    await door(id, mode);
    const kept = await presentations(id, mode, alice);
    alice.held = kept["dc+sd-jwt"];
    await transaction(id, mode, alice, alice.held);
    await strangers(id, mode, alice, elsewhere);
    await replaced(id, mode, alice);
    await disowned(id, mode, alice);
  }
  log.debug("Leaving test().");
}

new Command()
  .description("Whom a wallet signs in and whom it does not, by code (#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.main(test, FLOOR);
