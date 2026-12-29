// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_gnap_restrictions.js
//
// ===========================================================================
// A CONDITIONAL ACCESS CAP BINDS WHAT GNAP ISSUES, over the wire.
//
// A policy's `restrict-token` action caps the lifetime of a token and names
// the scopes it may carry. In a development realm of its own:
//
//   1. a GNAP grant with no policy: the plain lifetime and both rights;
//   2. under a cap on this application: `expires_in`, the token's own `exp`
//      and the ID Token's `exp` are within it, and only the right whose name
//      is on the list is issued;
//   3. another GNAP application's token has no cap;
//   4. a list that names none of the rights: no token (STS-GNAP-0913).
//
// OWNED HERE (local: true): GNAP exists in this repository and nowhere else.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_gnap_restrictions");
const G = require("./gnap_wire_kit.js").gnapKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;
const PASSWORD = "Gnap-Cap-Passw0rd!-" + String(Date.now()).slice(-6);
const KEPT = "gcr-photos";
const DROPPED = "gcr-ledger";
const LIFETIME_S = 45;
const ASKED = [{ type: KEPT, actions: ["read"] },
               { type: DROPPED, actions: ["read"] }];

function claimsOf(value) {
  log.debug("Entering claimsOf().");
  log.debug("Leaving claimsOf().");
  return JSON.parse(Buffer.from(String(value).split(".")[1], "base64url")
    .toString("utf8"));
}

function typesOf(token) {
  log.debug("Entering typesOf().");
  log.debug("Leaving typesOf().");
  return token.access.map(function (right) {
    return right.type;
  }).sort();
}

async function test() {
  log.debug("Entering test().");
  const made = await G.gnapRealm("gcr", "development",
    { "conditionalAccess.enabled": true }, PASSWORD);
  const id = made.id;
  const h = made.h;
  const ADA = "gcr-ada-" + K.STAMP;
  await h.ensurePerson(ADA);
  await G.resourceServer(h, "gcr-rs-" + K.STAMP, G.client(),
                         "https://gcr-rs.gnap.test/api",
                         [{ type: KEPT, actions: ["read"] },
                          { type: DROPPED, actions: ["read"] }]);
  const APP = "gcr-gnap-" + K.STAMP;
  const OTHER = "gcr-other-" + K.STAMP;
  const mine = G.client();
  const other = G.client();
  await G.entry(h, APP, "gnap-client", mine, { gnapFinishUri: [h.FINISH] });
  await G.entry(h, OTHER, "gnap-client", other,
                { gnapFinishUri: [h.FINISH] });
  const cap = async function (scopes) {
    log.debug("Entering cap().");
    const r = await K.send(K.rb(id) + "/admin-api/conditional-access/save", {
      json: { policy: { id: "gcr-cap", name: "gcr-cap", effect: "permit",
        assignments: { applications: [APP] },
        actions: [{ type: "restrict-token",
                    maxLifetimeSeconds: LIFETIME_S, scopes: scopes }] } } });
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    log.debug("Leaving cap().");
  };
  const plain = (await h.redirectGrant(mine, ADA,
    { access_token: { access: ASKED } })).released.access_token;
  check("1. with no policy: the plain lifetime and both rights", function () {
    assert.ok(plain.expires_in > LIFETIME_S, JSON.stringify(plain));
    assert.deepStrictEqual(typesOf(plain), [DROPPED, KEPT]);
  });

  await cap([KEPT]);
  const capped = (await h.redirectGrant(mine, ADA, {
    access_token: { access: ASKED },
    subject: { sub_id_formats: ["opaque"],
               assertion_formats: ["id_token"] } })).released;
  check("2a. under the cap: the lifetime said, and the token's own exp",
        function () {
    assert.ok(capped.access_token.expires_in <= LIFETIME_S,
              JSON.stringify(capped.access_token.expires_in));
    const claims = claimsOf(capped.access_token.value);
    assert.ok(claims.exp - claims.iat <= LIFETIME_S, JSON.stringify(claims));
  });
  check("2b. only the right on the list, in the answer and the token",
        function () {
    assert.deepStrictEqual(typesOf(capped.access_token), [KEPT]);
    assert.deepStrictEqual(typesOf(claimsOf(capped.access_token.value)),
                           [KEPT]);
  });
  check("2c. the ID Token's exp is within the cap", function () {
    const held = ((capped.subject && capped.subject.assertions) || [])
      .filter(function (one) {
        return one.format === "id_token";
      })[0];
    assert.ok(held, JSON.stringify(capped.subject));
    const claims = claimsOf(held.value);
    assert.ok(claims.exp - claims.iat <= LIFETIME_S, JSON.stringify(claims));
  });

  const theirs = (await h.redirectGrant(other, ADA,
    { access_token: { access: ASKED } })).released.access_token;
  check("3. another application's token has no cap", function () {
    assert.strictEqual(theirs.expires_in, plain.expires_in);
    assert.deepStrictEqual(typesOf(theirs), [DROPPED, KEPT]);
  });

  await cap(["gcr-something-else"]);
  let released = null;
  const c = await K.coded(id, "STS-GNAP-0913", async function () {
    released = (await h.redirectGrant(mine, ADA,
      { access_token: { access: ASKED } })).released;
  });
  check("4. a list naming none of the rights: no token (STS-GNAP-0913)",
        function () {
    assert.ok(!(released && released.access_token), JSON.stringify(released));
    assert.ok(c.rose >= 1, "STS-GNAP-0913 rose " + c.rose);
  });
  log.debug("Leaving test().");
}

K.main(test, 6);
