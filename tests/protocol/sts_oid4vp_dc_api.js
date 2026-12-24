// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oid4vp_dc_api.js
//
// ===========================================================================
// A WALLET SIGN-IN OVER THE DIGITAL CREDENTIALS API (OpenID4VP 1.0
// Appendix A), THE PAGE'S HALF PLAYED HERE.
//
// D12 (#444): what `tests/oid4vp_dc_api.js` holds that a running service can
// show, in a development and a product realm:
//
//   1. the request the wait page carries: signed, for this origin, with no
//      address to answer at, encryption keys of its own, and the nonce and
//      the query of the same-device request;
//   2. an encrypted answer signs that browser in, in both JOSE formats, and
//      the audience is `origin:<origin>` — not the Client Identifier
//      (STS-VC-0061);
//   3. where it may come from: not another site (STS-AUTHN-0326), nor
//      another browser (STS-VC-0055); and once (0062), whichever way it was
//      answered first (0057);
//   4. in the clear, or in another exchange protocol (0073), or with nothing
//      in it (0081) it is refused; and `oid4vp.signInDcApiResponseMode`
//      `dc_api` asks for it in the clear.
//
// Encrypting to the X-Wing key and presenting `ldp_vc` need the service's
// own code, and stay in the in-process file; the answer from another of the
// service's own origins (STS-VC-0074) needs a second listener, and does too.
//
// OWNED HERE (local: true). Its realms are left standing.
// ===========================================================================

const assert = require("assert");
const { Command, Option } = require("commander");
const HttpStatus = require('../../common/http_status');
const walletSignin = require("./wallet_signin.js");
const K = require("./vc_wire_kit.js").vcKit("sts_oid4vp_dc_api");

const { log, check } = K;
const ORIGIN = new URL(K.base).origin;
const FLOOR = 28;

async function signedInAs(id, b, s, page) {
  log.debug("Entering signedInAs().");
  const who = page.status === HttpStatus.SEE_OTHER
    ? await K.complete(id, b, page.location, s.request.verifier) : null;
  log.debug("Leaving signedInAs().");
  return who;
}

// `act()` refused at `status` under `code`.
async function refusal(id, code, status, act) {
  log.debug("Entering refusal(). " + code);
  const got = await K.coded(id, code, act);
  assert.strictEqual(got.answer.status, status, K.shown(got.answer));
  assert.ok(got.rose > 0, "no row carries " + code + ": " +
            K.shown(got.answer));
  log.debug("Leaving refusal().");
  return got.answer;
}

async function request(id, mode) {
  log.debug("Entering request().");
  log.info("=== 1. the request, " + mode + " ===");
  const s = await K.ask(id, K.browser());
  const dc = s.dc;
  check(mode + ": the page carries one signed request (openid4vp-v1-signed)",
        function () {
    assert.strictEqual(s.view.dcRequest.protocol, "openid4vp-v1-signed");
    assert.strictEqual(typeof s.view.dcRequest.data.request, "string");
  });
  check(mode + ": it names this origin and the client_id, and no address " +
        "to answer at", function () {
    assert.deepStrictEqual(dc.expected_origins, [ORIGIN]);
    assert.strictEqual(dc.client_id, s.ro.client_id);
    assert.strictEqual(dc.response_mode, "dc_api.jwt");
    ["response_uri", "redirect_uri", "state"].forEach(function (name) {
      assert.strictEqual(dc[name], undefined, name);
    });
  });
  check(mode + ": it offers an ECDH-ES key, every key for encryption under " +
        "its own kid, and the content encryptions it takes", function () {
    const keys = dc.client_metadata.jwks.keys;
    assert.ok(keys.some(function (key) {
      return key.alg === "ECDH-ES" && key.crv === "P-256";
    }), JSON.stringify(keys));
    assert.ok(keys.every(function (key) {
      return key.use === "enc" && key.kid && key.d === undefined;
    }));
    assert.strictEqual(new Set(keys.map(function (key) {
      return key.kid;
    })).size, keys.length);
    assert.deepStrictEqual(
      dc.client_metadata.encrypted_response_enc_values_supported,
      ["A128GCM", "A256GCM"]);
  });
  check(mode + ": it is the same transaction as the same-device request: " +
        "one nonce, one query", function () {
    assert.strictEqual(dc.nonce, s.ro.nonce);
    assert.deepStrictEqual(dc.dcql_query, s.ro.dcql_query);
  });
  log.debug("Leaving request().");
}

async function answers(id, mode, alice, held) {
  log.debug("Entering answers().");
  log.info("=== 2. the answer, " + mode + " ===");
  for (const one of held) {
    const b = K.browser();
    const s = await K.ask(id, b);
    const page = await K.answerDc(id, b, s, one);
    const who = await signedInAs(id, b, s, page);
    check(mode + ", " + one.format + ": an encrypted answer signs that " +
          "browser in, and the waiting request carries on", function () {
      assert.ok(who, K.shown(page));
      assert.strictEqual(who.sub, alice.sub);
      assert.deepStrictEqual(who.amr, ["pop"]);
    });
    const wrong = K.browser();
    const wrongOne = await K.ask(id, wrong);
    await refusal(id, "STS-VC-0061", HttpStatus.FORBIDDEN, function () {
      return K.answerDc(id, wrong, wrongOne, one,
                        { aud: wrongOne.dc.client_id });
    });
    check(mode + ", " + one.format + ": one made for the Client Identifier " +
          "signs nobody in", function () {
      assert.ok(true);
    });
  }
  log.debug("Leaving answers().");
}

async function provenance(id, mode, alice, one) {
  log.debug("Entering provenance().");
  log.info("=== 3. where it comes from, " + mode + " ===");
  const b = K.browser();
  const s = await K.ask(id, b);
  await refusal(id, "STS-AUTHN-0326", HttpStatus.FORBIDDEN, function () {
    return K.answerDc(id, b, s, one, { origin: "https://attacker.example" });
  });
  check(mode + ": an answer sent from another site is refused at the door",
        function () {
    assert.ok(true);
  });
  const stranger = K.browser();
  await K.ask(id, stranger);
  await refusal(id, "STS-VC-0055", HttpStatus.FORBIDDEN, function () {
    return K.answerDc(id, stranger, s, one);
  });
  check(mode + ": one posted by a browser that did not start the sign-in " +
        "is refused", function () {
    assert.ok(true);
  });
  const page = await K.answerDc(id, b, s, one);
  const who = await signedInAs(id, b, s, page);
  const next = await K.waiting(id, b, { prompt: "login" });
  await walletSignin.refreshCsrf(K.rb(id), b, next.authn);
  await refusal(id, "STS-VC-0062", HttpStatus.BAD_REQUEST, function () {
    return K.answerDc(id, b, s, one);
  });
  check(mode + ": neither spent the sign-in, which is then finished once",
        function () {
    assert.ok(who, K.shown(page));
    assert.strictEqual(who.sub, alice.sub);
  });
  const mixed = K.browser();
  const mixedOne = await K.ask(id, mixed);
  const posted = await K.respond(mixedOne, one);
  await refusal(id, "STS-VC-0057", HttpStatus.BAD_REQUEST, function () {
    return K.answerDc(id, mixed, mixedOne, one);
  });
  check(mode + ": a sign-in answered by direct_post takes no second answer " +
        "here", function () {
    assert.strictEqual(posted.status, HttpStatus.OK, K.shown(posted));
  });
  log.debug("Leaving provenance().");
}

async function shapes(id, mode, alice, one) {
  log.debug("Entering shapes().");
  log.info("=== 4. what is refused as it stands, " + mode + " ===");
  const ways = [["in the clear", "STS-VC-0073", { encrypt: false }],
                ["naming another exchange protocol", "STS-VC-0073",
                 { protocol: "openid4vp-v1-unsigned" }],
                ["with nothing in it", "STS-VC-0081", { empty: true }]];
  for (const way of ways) {
    const b = K.browser();
    const s = await K.ask(id, b);
    const got = await refusal(id, way[1], HttpStatus.BAD_REQUEST,
                              function () {
      return K.answerDc(id, b, s, one, way[2]);
    });
    check(mode + ": an answer " + way[0] + " is refused", function () {
      if (way[2].empty) {
        assert.ok(/same-device link/.test(got.text), got.text);
        assert.ok(/request_uri=/.test(s.view.sameDevice), s.view.sameDevice);
      }
    });
  }
  await K.set(id, "oid4vp.signInDcApiResponseMode", "dc_api");
  const b = K.browser();
  const s = await K.ask(id, b);
  const page = await K.answerDc(id, b, s, one);
  const who = await signedInAs(id, b, s, page);
  check(mode + ": asked for in the clear, the request offers no key and the " +
        "answer signs in", function () {
    assert.strictEqual(s.dc.response_mode, "dc_api");
    assert.strictEqual((s.dc.client_metadata || {}).jwks, undefined);
    assert.ok(who, K.shown(page));
    assert.strictEqual(who.sub, alice.sub);
  });
  await K.unset(id, "oid4vp.signInDcApiResponseMode");
  log.debug("Leaving shapes().");
}

async function test() {
  log.debug("Entering test().");
  for (const mode of ["development", "product"]) {
    const id = await K.realmWithWallet("vcd-" + mode.slice(0, 4), mode,
                                       ["vc-alice"]);
    const alice = await K.tokenFor(id, "vc-alice");
    const held = [await K.held(id, alice.token),
                  await K.held(id, alice.token, { format: "jwt_vc_json" })];
    await request(id, mode);
    await answers(id, mode, alice, held);
    await provenance(id, mode, alice, held[0]);
    await shapes(id, mode, alice, held[0]);
  }
  log.debug("Leaving test().");
}

new Command()
  .description("A wallet sign-in over the Digital Credentials API (#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.main(test, FLOOR);
