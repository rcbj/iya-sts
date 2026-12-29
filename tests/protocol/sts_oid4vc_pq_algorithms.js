// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oid4vc_pq_algorithms.js
//
// ===========================================================================
// POST-QUANTUM ALGORITHMS IN OPENID4VP AND THE JOSE CREDENTIALS, AND THE
// WALLET COMPATIBILITY MODE.
//
// D12 (#444): what `tests/oid4vc_pq_algorithms.js`,
// `tests/vc_mdoc_pq.js` and `tests/oid4vp_sign_in_formats.js` hold that a
// running service can show, in one development realm:
//
//   1. a verification's Request Object signed with each of the twelve
//      post-quantum and composite algorithms, by the key of the certificate
//      it carries (`oid4vp.x509SigningAlgorithm`) and by the key the realm
//      publishes under its `kid` (`oid4vp.requestObjectSigningAlgorithm`);
//      with the DID prefix the DID document lists that key, and a verifier
//      attestation confirms it;
//   2. a credential bound to an ML-DSA holder key, and one signed with the
//      realm's ML-DSA key, issued, verified and signed in with, in both
//      JOSE formats;
//   3. `oid4vc.walletCompatibility`: the metadata names none of the twelve,
//      a request (STS-VC-0152) or a credential named for one is refused and
//      so is a holder's proof by one, at issuance and at a presentation;
//      a classical credential is issued and taken as before.
//
// The ML-DSA signatures are checked with this directory's own verifier
// (`pqc.js`); for SLH-DSA and the composites the algorithm, the key
// they are under and its certificate are, and the signature in process.
//
// OWNED HERE (local: true). Its realm is left standing.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const { Command, Option } = require("commander");
const HttpStatus = require('../../common/http_status');
const mdoc = require("./mdoc_wallet_kit.js");
const K = require("./vc_wire_kit.js").vcKit("sts_oid4vc_pq_algorithms");

const { log, check } = K;
const ML_DSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const PQ = ML_DSA.concat(["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
  "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384",
  "ML-DSA-87-ES384", "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519",
  "ML-DSA-87-Ed448"]);
const FORMATS = ["dc+sd-jwt", "jwt_vc_json"];
const X509_ALG = "oid4vp.x509SigningAlgorithm";
const REQUEST_ALG = "oid4vp.requestObjectSigningAlgorithm";
const CREDENTIAL_ALG = "oid4vci.credentialSigningAlgorithm";
const COMPATIBLE = "oid4vc.walletCompatibility";
// id-MLDSA44-ECDSA-P256-SHA256 (RFC 10073).
const COMPOSITE_OID = "1.3.6.1.5.5.7.6.40";
const FLOOR = 34;

function pqHolder(name) {
  log.debug("Entering pqHolder(). " + name);
  const key = mdoc.deviceKey(name);
  log.debug("Leaving pqHolder().");
  return { alg: name, jwk: key.jwk, sign: key.sign };
}

// An ML-DSA JWS against a raw public key.
function verifies(jws, name, pub) {
  log.debug("Entering verifies(). " + name);
  const parts = jws.split(".");
  log.debug("Leaving verifies().");
  return mdoc.verifyPq(name, pub, Buffer.from(parts[0] + "." + parts[1]),
                       Buffer.from(parts[2], "base64url"));
}

async function request(id, extra) {
  log.debug("Entering request().");
  const s = await K.verification(id, undefined, extra);
  assert.ok(s.ro, "a verification: " + K.shown(s.started));
  log.debug("Leaving request().");
  return s;
}

async function requests(id) {
  log.debug("Entering requests().");
  log.info("=== 1. the Request Object ===");
  for (const alg of PQ) {
    await K.set(id, X509_ALG, alg);
    const s = await request(id, { client_id_prefix: "x509_hash" });
    const header = K.decode(s.jws).header;
    const leaf = Buffer.from(header.x5c[0], "base64");
    check("x509_hash, " + alg + ": signed under the certificate it carries, " +
          "whose hash is the client", function () {
      assert.strictEqual(header.alg, alg);
      assert.strictEqual(header.typ, "oauth-authz-req+jwt");
      assert.strictEqual(s.ro.client_id, "x509_hash:" + nodeCrypto
        .createHash("sha256").update(leaf).digest("base64url"));
      if (ML_DSA.indexOf(alg) >= 0) {
        assert.ok(verifies(s.jws, alg, mdoc.certificate(leaf).key));
      }
    });
  }
  await K.unset(id, X509_ALG);
  await K.set(id, "oid4vp.clientIdPrefix", "pre-registered");
  const keys = (await K.send(K.rb(id) + "/oauth2/jwks")).json.keys;
  const wrong = [];
  for (const alg of PQ) {
    await K.set(id, REQUEST_ALG, alg);
    const s = await request(id);
    const header = K.decode(s.jws).header;
    const jwk = keys.find(function (one) {
      return one.kid === header.kid && one.alg === alg;
    });
    if (header.alg !== alg || !jwk || (ML_DSA.indexOf(alg) >= 0 &&
        !verifies(s.jws, alg, Buffer.from(jwk.pub, "base64url")))) {
      wrong.push(alg);
    }
  }
  check("pre-registered: signed with each of the twelve by the key the " +
        "realm publishes under its kid", function () {
    assert.deepStrictEqual(wrong, []);
  });
  await K.set(id, REQUEST_ALG, "ML-DSA-65");
  const byDid = await request(id,
    { client_id_prefix: "decentralized_identifier" });
  const didKid = K.decode(byDid.jws).header.kid;
  const document = (await K.send(K.rb(id) + "/did.json")).json;
  const method = (document.verificationMethod || []).find(function (one) {
    return one.id === didKid;
  });
  check("decentralized_identifier: the DID document lists the key it is " +
        "signed with", function () {
    assert.ok(/^did:web:/.test(didKid), didKid);
    assert.ok(method, JSON.stringify(document).slice(0, 300));
    assert.ok(verifies(byDid.jws, "ML-DSA-65",
                       Buffer.from(method.publicKeyJwk.pub, "base64url")));
  });
  const attested = await request(id,
    { client_id_prefix: "verifier_attestation" });
  const header = K.decode(attested.jws).header;
  check("verifier_attestation: the attestation confirms that key",
        function () {
    const cnf = K.decode(header.jwt).payload.cnf.jwk;
    assert.strictEqual(cnf.alg, "ML-DSA-65");
    assert.ok(verifies(attested.jws, "ML-DSA-65",
                       Buffer.from(cnf.pub, "base64url")));
  });
  await K.unset(id, REQUEST_ALG);
  const plain = await request(id);
  check("with neither set, it is signed ES384", function () {
    assert.strictEqual(K.decode(plain.jws).header.alg, "ES384");
  });
  log.debug("Leaving requests().");
}

// The issuer's keys (SD-JWT VC's issuer metadata).
async function issuerKeys(id) {
  log.debug("Entering issuerKeys().");
  const r = await K.send(K.rb(id) + "/.well-known/jwt-vc-issuer");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  const keys = r.json.jwks ? r.json.jwks.keys
    : (await K.send(r.json.jwks_uri)).json.keys;
  log.debug("Leaving issuerKeys().");
  return keys;
}

async function credentials(id, alice) {
  log.debug("Entering credentials().");
  log.info("=== 2. holders and issuer ===");
  await K.api(id, "/verifier-request/select", { claims: [] },
              "the Verifier asks for no claim");
  for (const format of FORMATS) {
    const one = await K.held(id, alice.token, { format: format,
      key: pqHolder("ML-DSA-44") });
    const verified = await K.verified(id, one);
    const signedIn = await K.signInWith(id, one);
    check(format + ": an ML-DSA-44 holder's credential is verified and " +
          "signs them in", function () {
      assert.strictEqual(verified.status, HttpStatus.OK, K.shown(verified));
      assert.ok(signedIn.who, K.shown(signedIn.page));
      assert.strictEqual(signedIn.who.sub, alice.sub);
    });
    await K.refusedWith(id, "STS-VC-0061", one,
                        { key: pqHolder("ML-DSA-44") });
    check(format + ": and another ML-DSA-44 key does not", function () {
      assert.ok(true);
    });
  }
  for (const alg of ML_DSA) {
    await K.set(id, CREDENTIAL_ALG, alg);
    for (const format of FORMATS) {
      const one = await K.held(id, alice.token, { format: format });
      const jws = one.credential.split("~")[0];
      const header = K.decode(jws).header;
      // Read after the issue: the issuer's key is made when first needed.
      const jwk = (await issuerKeys(id)).find(function (key) {
        return key.kid === header.kid;
      });
      const signedIn = alg === "ML-DSA-44" ? await K.signInWith(id, one)
        : null;
      check(format + ": a credential signed " + alg + " verifies against " +
            "the key the realm publishes" + (signedIn ? ", and signs in"
                                                       : ""), function () {
        assert.strictEqual(header.alg, alg);
        assert.ok(jwk, "no published key " + header.kid);
        assert.ok(verifies(jws, alg, Buffer.from(jwk.pub, "base64url")));
        if (signedIn) {
          assert.strictEqual(signedIn.who.sub, alice.sub);
        }
      });
    }
  }
  await K.set(id, CREDENTIAL_ALG, "ML-DSA-44-ES256");
  const composite = await K.held(id, alice.token);
  const signed = K.decode(composite.credential.split("~")[0]).header;
  check("one signed with a composite carries the certificate of that key",
        function () {
    assert.strictEqual(signed.alg, "ML-DSA-44-ES256");
    assert.ok((signed.x5c || []).length, JSON.stringify(signed));
    assert.strictEqual(mdoc.certificate(Buffer.from(signed.x5c[0],
      "base64")).keyOid, COMPOSITE_OID);
  });
  await K.unset(id, CREDENTIAL_ALG);
  log.debug("Leaving credentials().");
}

async function compatible(id, alice) {
  log.debug("Entering compatible().");
  log.info("=== 3. the wallet compatibility mode ===");
  const bound = await K.held(id, alice.token,
                             { key: pqHolder("ML-DSA-44") });
  await K.set(id, COMPATIBLE, true);
  const configs = (await K.metadata(id)).credential_configurations_supported;
  const named = [];
  Object.keys(configs).forEach(function (one) {
    if (FORMATS.indexOf(configs[one].format) >= 0) {
      named.push(...configs[one].credential_signing_alg_values_supported,
                 ...configs[one].proof_types_supported.jwt
                   .proof_signing_alg_values_supported);
    }
  });
  const formats = (await request(id)).ro.client_metadata.vp_formats_supported;
  named.push(...formats["dc+sd-jwt"]["sd-jwt_alg_values"],
             ...formats["dc+sd-jwt"]["kb-jwt_alg_values"]);
  check("neither the issuer nor the Verifier names one of the twelve for " +
        "the JOSE formats, and both still name ES256", function () {
    assert.deepStrictEqual(named.filter(function (alg) {
      return PQ.indexOf(alg) >= 0;
    }), []);
    assert.ok(named.indexOf("ES256") >= 0);
  });
  for (const way of [[X509_ALG, { client_id_prefix: "x509_hash" }],
                     [REQUEST_ALG, {}]]) {
    await K.set(id, way[0], "ML-DSA-65");
    const r = await K.coded(id, "STS-VC-0152", function () {
      return K.verification(id, undefined, way[1]);
    });
    check(way[0] + " naming one refuses the request and signs none in its " +
          "place", function () {
      assert.strictEqual(r.answer.ro, null);
      assert.strictEqual(r.answer.started.status,
                         HttpStatus.INTERNAL_SERVER_ERROR,
                         K.shown(r.answer.started));
      assert.ok(r.rose > 0, "no row carries STS-VC-0152");
    });
    await K.unset(id, way[0]);
  }
  const presented = await K.verified(id, bound);
  check("a Key Binding JWT signed with one is refused", function () {
    assert.strictEqual(presented.status, HttpStatus.BAD_REQUEST);
    assert.ok(/ML-DSA-44/.test(presented.text), presented.text);
  });
  const proof = await K.issue(id, alice.token, pqHolder("ML-DSA-44"));
  check("and so is a proof of possession", function () {
    assert.strictEqual(proof.answer.status, HttpStatus.BAD_REQUEST);
    assert.strictEqual(proof.credential, null);
    assert.ok(/wallet compatibility/.test(proof.answer.text),
              proof.answer.text);
  });
  await K.set(id, CREDENTIAL_ALG, "ML-DSA-65");
  const named65 = await K.coded(id, "STS-VC-0152", function () {
    return K.issue(id, alice.token, K.holderKey());
  });
  check("a credential named for one is not issued", function () {
    assert.strictEqual(named65.answer.answer.json.error,
                       "credential_request_denied",
                       K.shown(named65.answer.answer));
    assert.ok(named65.rose > 0, "no row carries STS-VC-0152");
  });
  await K.set(id, CREDENTIAL_ALG, "ES256");
  const classical = await K.held(id, alice.token);
  const taken = await K.verified(id, classical);
  check("a classical one is issued and taken as before", function () {
    assert.strictEqual(K.decode(classical.credential.split("~")[0]).header
      .alg, "ES256");
    assert.strictEqual(taken.status, HttpStatus.OK, K.shown(taken));
  });
  log.debug("Leaving compatible().");
}

async function test() {
  log.debug("Entering test().");
  const id = await K.realmWithWallet("vcq", "development", ["vc-alice"]);
  const alice = await K.tokenFor(id, "vc-alice");
  await requests(id);
  await credentials(id, alice);
  await compatible(id, alice);
  log.debug("Leaving test().");
}

new Command()
  .description("Post-quantum algorithms in OpenID4VC, and the wallet " +
               "compatibility mode (#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.main(test, FLOOR);
