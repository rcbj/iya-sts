// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_portal_wallet.js
//
// ===========================================================================
// THE WALLET PAGE OF A PERSON'S OWN ACCOUNT, OVER `/account-api`.
//
// D12 (#444): what `tests/portal_wallet.js`, `portal_wallet_batch.js`,
// `portal_wallet_history.js` and `portal_wallet_signing_alg.js` hold that a
// running service can show, in a development and a product realm, by two
// people signed in as the static portal signs in:
//
//   1. what may be offered, and with which signing algorithms — the ones the
//      issuer's metadata lists;
//   2. an offer is for the person asking, whoever the body names, comes with
//      its Transaction Code beside it and never in it, by value and by
//      reference, and redeems for a token about them; the scheme it is
//      handed over with is `oid4vci.walletInvocation`'s; an unknown
//      configuration (STS-PORTAL-0589), a mode that is not this page's and
//      an algorithm the configuration does not allow (0592) are refused, and
//      no token is refused;
//   3. a credential is signed with the algorithm its offer chose;
//   4. a batch is one issuance with its copies, each naming its key; the
//      wallet's notification reaches every copy and revokes nothing;
//      somebody else removes none (0591); a copy is removed alone, and then
//      the rest, which the published status and the sign-in show;
//   5. the history is twenty issuances to a page, newest first.
//
// How the page is drawn, and the QR code, stay in the in-process files.
//
// OWNED HERE (local: true). Its realms are left standing.
// ===========================================================================

const assert = require("assert");
const { Command, Option } = require("commander");
const HttpStatus = require('../../common/http_status');
const portal = require("./portal_signin.js");
const K = require("./vc_wire_kit.js").vcKit("sts_portal_wallet");

const { log, check } = K;
const PRE_AUTHORIZED =
  "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const SD = "IdentityCredential";
const REMOVE = "/portal/remove-wallet-credential";
const FLOOR = 40;

function person(id, username) {
  log.debug("Entering person(). " + username);
  log.debug("Leaving person().");
  return portal.signInToThePortal(K.rb(id), username, null,
                                  { password: K.PASSWORD });
}

async function wallet(who, page) {
  log.debug("Entering wallet().");
  const r = await who.page("/portal/wallet", page ? { page: page } : {});
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug("Leaving wallet().");
  return r.json;
}

function offerOf(made) {
  log.debug("Entering offerOf().");
  const offer = (made.json && made.json.offer) || {};
  const grant = ((offer.credentialOffer || {}).grants || {})[PRE_AUTHORIZED];
  log.debug("Leaving offerOf().");
  return { offer: offer, code: (grant || {})["pre-authorized_code"] || "" };
}

// The offer's token, as a wallet that names no client redeems it.
async function redeemed(id, made) {
  log.debug("Entering redeemed().");
  const got = offerOf(made);
  const r = await K.send(K.rb(id) + "/oauth2/token", { form: {
    grant_type: PRE_AUTHORIZED, "pre-authorized_code": got.code,
    tx_code: got.offer.txCode } });
  assert.ok(r.json && r.json.access_token, "the offer's token: " +
            K.shown(r));
  log.debug("Leaving redeemed().");
  return r.json.access_token;
}

async function offerable(id, mode, alice) {
  log.debug("Entering offerable().");
  log.info("=== 1. what may be offered, " + mode + " ===");
  const view = await wallet(alice);
  const listed = (await K.metadata(id)).credential_configurations_supported;
  const byId = {};
  view.configurations.forEach(function (one) {
    byId[one.id] = one;
  });
  check(mode + ": the issuer's configurations, named as its metadata names " +
        "them, and the two pre-authorized modes", function () {
    assert.deepStrictEqual(Object.keys(byId).sort(),
                           Object.keys(listed).sort());
    assert.strictEqual(byId[SD].format, "dc+sd-jwt");
    assert.strictEqual(byId[SD].name, "Identity Credential");
    assert.deepStrictEqual(view.modes, ["cross-device", "deferred"]);
  });
  const algs = function (one) {
    return byId[one].signingAlgs.map(function (alg) {
      return alg.alg;
    });
  };
  check(mode + ": each with the signing algorithms its metadata lists, the " +
        "configured one first and the default", function () {
    [SD, "IdentityCredentialDid"].forEach(function (one) {
      assert.deepStrictEqual(algs(one),
        listed[one].credential_signing_alg_values_supported);
      assert.strictEqual(byId[one].defaultSigningAlg, algs(one)[0]);
    });
    ["ES256", "ML-DSA-44", "SLH-DSA-SHA2-128s", "ML-DSA-44-ES256"]
      .forEach(function (alg) {
        assert.ok(algs(SD).indexOf(alg) >= 0, alg);
      });
    assert.ok(algs(SD).indexOf("HS256") < 0);
    assert.deepStrictEqual(algs("IdentityCredentialLdpVc"), ["bbs-2023"]);
  });
  check(mode + ": an algorithm says where it is specified, a draft as a " +
        "draft", function () {
    const spec = function (alg) {
      return String(byId[SD].signingAlgs.find(function (one) {
        return one.alg === alg;
      }).spec);
    };
    assert.strictEqual(spec("ML-DSA-44"), "RFC 9964");
    assert.ok(/draft/.test(spec("SLH-DSA-SHA2-128s")));
  });
  log.debug("Leaving offerable().");
  return algs(SD)[0];
}

async function offers(id, mode, alice, mallory, subs) {
  log.debug("Entering offers().");
  log.info("=== 2. an offer, " + mode + " ===");
  const ask = { configuration: SD, mode: "cross-device" };
  const made = await alice.act("/portal/wallet", ask);
  const got = offerOf(made);
  const byReference = got.offer.byReference || {};
  check(mode + ": it comes with its Transaction Code beside it, not in it, " +
        "by value and by reference, and with its end", function () {
    assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 300));
    assert.ok(got.code && /^\d{4,}$/.test(got.offer.txCode));
    assert.ok(JSON.stringify(got.offer.credentialOffer)
      .indexOf(got.offer.txCode) < 0);
    assert.ok(/^openid-credential-offer:\/\/\?credential_offer=/
      .test(got.offer.byValue.offerUri), got.offer.byValue.offerUri);
    assert.ok(/^openid-credential-offer:\/\/\?credential_offer_uri=/
      .test(byReference.offerUri), byReference.offerUri);
    assert.ok(Date.parse(got.offer.expiresAt) > Date.now());
    assert.strictEqual(got.offer.byValue.walletUrl, "");
  });
  const fetched = await K.send(byReference.credentialOfferUri);
  check(mode + ": the reference serves the same offer", function () {
    assert.deepStrictEqual(fetched.json, got.offer.credentialOffer);
  });
  const wrong = await K.send(K.rb(id) + "/oauth2/token", { form: {
    grant_type: PRE_AUTHORIZED, "pre-authorized_code": got.code,
    tx_code: got.offer.txCode === "00000" ? "11111" : "00000" } });
  const token = await redeemed(id, made);
  check(mode + ": it redeems with that code alone, for a token about the " +
        "person who asked", function () {
    assert.strictEqual(wrong.json.error, "invalid_grant", K.shown(wrong));
    assert.strictEqual(K.decode(token).payload.sub, subs.alice);
  });
  const named = await mallory.act("/portal/wallet", Object.assign({
    user: "vc-alice", username: "vc-alice", sub: subs.alice }, ask));
  const about = named.status === HttpStatus.OK
    ? K.decode(await redeemed(id, named)).payload.sub : null;
  check(mode + ": a body naming somebody else is refused or is still about " +
        "the caller", function () {
    assert.ok(about === subs.mallory ||
              named.status === HttpStatus.BAD_REQUEST,
              named.status + " " + about);
  });
  await K.set(id, "oid4vci.walletInvocation", "haip-vci");
  const haip = offerOf(await alice.act("/portal/wallet", ask)).offer;
  await K.unset(id, "oid4vci.walletInvocation");
  check(mode + ": oid4vci.walletInvocation names the scheme it is handed " +
        "over with", function () {
    assert.ok(/^haip-vci:\/\/\?credential_offer=/
      .test(haip.byValue.offerUri), haip.byValue.offerUri);
  });
  const refused = [
    ["an unknown configuration", "STS-PORTAL-0589",
     { configuration: "NoSuchConfiguration", mode: "cross-device" }],
    ["an algorithm the configuration does not allow", "STS-PORTAL-0592",
     Object.assign({ signingAlg: "HS256" }, ask)],
    ["one the DID-named configuration does not allow", "STS-PORTAL-0592",
     { configuration: "IdentityCredentialDid", mode: "cross-device",
       signingAlg: "ES512" }]];
  for (const one of refused) {
    const r = await K.coded(id, one[1], function () {
      return alice.act("/portal/wallet", one[2]);
    });
    check(mode + ": " + one[0] + " is refused", function () {
      assert.strictEqual(r.answer.status, HttpStatus.BAD_REQUEST,
                         r.answer.text.slice(0, 300));
      assert.strictEqual(r.answer.json.ok, false);
      assert.ok(r.rose > 0, "no row carries " + one[1]);
    });
  }
  const sameDevice = await alice.act("/portal/wallet",
    { configuration: SD, mode: "same-device" });
  const bare = await K.send(K.rb(id) + "/account-api/credentials/offers",
                            { json: ask });
  check(mode + ": so is a same-device offer, and a caller with no token",
        function () {
    assert.strictEqual(sameDevice.status, HttpStatus.BAD_REQUEST);
    assert.strictEqual(bare.status, HttpStatus.UNAUTHORIZED);
  });
  log.debug("Leaving offers().");
}

async function algorithms(id, mode, alice, configured) {
  log.debug("Entering algorithms().");
  log.info("=== 3. the algorithm chosen, " + mode + " ===");
  for (const alg of ["ES256", "ML-DSA-44", ""]) {
    const made = await alice.act("/portal/wallet", Object.assign({
      configuration: SD, mode: "cross-device" },
                                 alg ? { signingAlg: alg } : {}));
    const one = await K.held(id, await redeemed(id, made));
    check(mode + ": an offer choosing " + (alg || "nothing") + " is signed " +
          "with " + (alg || "the configured algorithm"), function () {
      assert.strictEqual(offerOf(made).offer.signingAlg, alg || configured);
      assert.strictEqual(K.decode(one.credential.split("~")[0]).header.alg,
                         alg || configured);
    });
  }
  log.debug("Leaving algorithms().");
}

async function batches(id, mode, bob, mallory, token) {
  log.debug("Entering batches().");
  log.info("=== 4. a batch, its copies and Remove, " + mode + " ===");
  const keys = [K.holderKey(), K.holderKey(), K.holderKey(), K.holderKey()];
  const got = await K.issue(id, token, null, { keys: keys });
  const held = got.credentials.map(function (one, at) {
    return { credential: one, key: keys[at], format: "dc+sd-jwt" };
  });
  const first = await wallet(bob);
  const one = first.issued[0];
  check(mode + ": four copies are one issuance, valid and removable, each " +
        "naming the key it was issued to", function () {
    assert.strictEqual(held.length, 4, K.shown(got.answer));
    assert.strictEqual(first.issued.length, 1, JSON.stringify(first.issued));
    assert.strictEqual(first.batchSize, 4);
    assert.strictEqual(one.status, "valid");
    assert.strictEqual(one.removable, true);
    assert.deepStrictEqual(one.copies.map(function (copy) {
      return copy.keyThumbprint;
    }), keys.map(function (key) {
      return K.thumbprint(key.jwk);
    }));
    assert.ok(JSON.stringify(first).indexOf(held[0].credential) < 0);
  });
  const told = await K.send(K.rb(id) + "/oid4vci/notification", {
    headers: { authorization: "Bearer " + token },
    json: { notification_id: got.answer.json.notification_id,
            event: "credential_deleted" } });
  const after = (await wallet(bob)).issued[0];
  check(mode + ": the wallet's notification is shown on every copy and " +
        "revokes nothing", function () {
    assert.strictEqual(told.status, HttpStatus.NO_CONTENT, K.shown(told));
    assert.ok(after.copies.every(function (copy) {
      return copy.walletEvent === "credential_deleted" &&
             copy.status === "valid";
    }), JSON.stringify(after));
  });
  for (const target of [one.id, one.copies[1].id]) {
    const r = await K.coded(id, "STS-PORTAL-0591", function () {
      return mallory.act(REMOVE, { id: target });
    });
    assert.strictEqual(r.answer.status, HttpStatus.BAD_REQUEST);
    assert.ok(r.rose > 0, "no row carries STS-PORTAL-0591");
  }
  const still = (await wallet(bob)).issued[0];
  check(mode + ": somebody else removes neither the issuance nor a copy",
        function () {
    assert.strictEqual(still.status, "valid");
  });
  const removed = await bob.act(REMOVE, { id: one.copies[1].id });
  const mixed = (await wallet(bob)).issued[0];
  check(mode + ": Remove on a copy takes that copy alone", function () {
    assert.strictEqual(removed.status, HttpStatus.OK, removed.text);
    assert.strictEqual(mixed.status, "mixed");
    assert.deepStrictEqual(mixed.copies.map(function (copy) {
      return copy.status;
    }), ["valid", "removed", "valid", "valid"]);
  });
  await K.refusedWith(id, ["STS-VC-0071", "STS-VC-0072"], held[1]);
  const other = await K.signInWith(id, held[0]);
  check(mode + ": which signs nobody in from then on, and another copy does",
        function () {
    assert.ok(other.who, K.shown(other.page));
  });
  const rest = await bob.act(REMOVE, { id: one.id });
  const gone = (await wallet(bob)).issued[0];
  const again = await bob.act(REMOVE, { id: one.id });
  for (const copy of [held[0], held[2], held[3]]) {
    await K.refusedWith(id, ["STS-VC-0071", "STS-VC-0072"], copy);
  }
  check(mode + ": Remove on the issuance takes the rest, once and for all",
        function () {
    assert.strictEqual(rest.status, HttpStatus.OK, rest.text);
    assert.strictEqual(gone.status, "removed");
    assert.strictEqual(gone.removable, false);
    assert.strictEqual(again.status, HttpStatus.OK, again.text);
    assert.strictEqual(again.json.ok, true);
  });
  log.debug("Leaving batches().");
  return one.id;
}

async function history(id, mode, bob, token, oldest) {
  log.debug("Entering history().");
  log.info("=== 5. the history, " + mode + " ===");
  let last = null;
  for (let i = 0; i < 20; i += 1) {
    last = await K.held(id, token);
  }
  const first = await wallet(bob);
  const second = await wallet(bob, 2);
  const past = await wallet(bob, 9);
  check(mode + ": twenty issuances to a page, newest first, and a page past " +
        "the end is the last", function () {
    assert.ok(last);
    assert.strictEqual(first.issued.length, 20);
    assert.strictEqual(first.paging.total, 21);
    assert.strictEqual(first.paging.pages, 2);
    assert.strictEqual(second.issued.length, 1);
    assert.strictEqual(second.issued[0].id, oldest);
    assert.strictEqual(past.paging.page, 2);
  });
  const fromTwo = await bob.act(REMOVE, { id: first.issued[19].id,
                                          page: "2" });
  check(mode + ": a Remove sent from page 2 answers page 2", function () {
    assert.strictEqual(fromTwo.status, HttpStatus.OK, fromTwo.text);
    assert.strictEqual(fromTwo.json.view.paging.page, 2);
  });
  log.debug("Leaving history().");
}

async function test() {
  log.debug("Entering test().");
  for (const mode of ["development", "product"]) {
    const id = await K.realmWithWallet("vcp-" + mode.slice(0, 4), mode,
                                       ["vc-alice", "vc-bob", "vc-mallory"]);
    const alice = await person(id, "vc-alice");
    const bob = await person(id, "vc-bob");
    const mallory = await person(id, "vc-mallory");
    const token = (await K.tokenFor(id, "vc-bob")).token;
    const subs = { alice: K.decode(alice.token).payload.sub,
                   mallory: K.decode(mallory.token).payload.sub };
    const configured = await offerable(id, mode, alice);
    await offers(id, mode, alice, mallory, subs);
    await algorithms(id, mode, alice, configured);
    const oldest = await batches(id, mode, bob, mallory, token);
    await history(id, mode, bob, token, oldest);
  }
  log.debug("Leaving test().");
}

new Command()
  .description("The portal's wallet page, over /account-api (#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.main(test, FLOOR);
