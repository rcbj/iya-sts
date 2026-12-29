// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_gnap_pq_key_proofs.js
//
// ===========================================================================
// A GNAP CLIENT WHOSE KEY IS POST-QUANTUM, OVER THE WIRE (#2709; #444 D12,
// phase 8).
//
// `tests/gnap_pq_key_proofs.js` calls the verifier in process. This job
// sends the same requests to `/gnap` in a development realm of its own with
// `keys.postQuantumSigning` on. A grant request answered with an
// interaction is a key that was read and a proof that verified.
//
//   1. every post-quantum JOSE algorithm (ML-DSA, SLH-DSA, the composites)
//      as an AKP JWK (RFC 9964), by httpsig, jwsd and jws;
//   2. the same as a `cert` key, read out of the certificate;
//   3. the refusals, by code: a `pub` of the wrong length (STS-GNAP-0014),
//      an AKP key under a classical alg (0013), a certificate holding an
//      ML-KEM key (0015), a proof by another key of the same algorithm
//      (0270 by jwsd and jws), one naming another algorithm (0264), and with
//      keys.postQuantumSigning off the policy's own codes (STS-KEYS-0176 for
//      httpsig, STS-KEYS-0157 for jwsd and jws).
//
// The one SLH-DSA over SHAKE signs in seconds here, so it is asked by one
// method. NOT HERE: an ML-DSA key by mutual TLS, which is the listener's
// certificate handling and not the proof's.
//
// OWNED HERE (local: true): GNAP exists in this repository and nowhere else.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const path = require("path");
const HttpStatus = require("../../common/http_status");
const K = require("./oauth_wire_kit.js").kit("sts_gnap_pq_key_proofs");
const G = require("./gnap_wire_kit.js").gnapKit(K);

const log = K.log;
const gnap = G.gnap;
const REPO = process.env.MOCK_STS_DIR || path.join(__dirname, "..", "..");
const pq = require(path.join(REPO, "common", "pq_jose.js"));
const x509 = require(path.join(REPO, "common", "crypto_impl", "x509.js"));
const keys = require(path.join(REPO, "common", "crypto_impl",
                               "key_material.js"));
const pqX509 = require(path.join(REPO, "common", "crypto_impl",
                                 "pqc_x509.js"));
const registry = require(path.join(REPO, "common", "crypto_impl",
                                   "algorithm_registry.js"));

const METHODS = ["httpsig", "jwsd", "jws"];
const SLOW = "SLH-DSA-SHAKE-128s";

let h = null;
let realm = null;
let issuer = null;

// A key of gnap_client.js's shape, signing with this repository's
// post-quantum implementation.
function pqKey(alg) {
  log.debug("Entering pqKey(). " + alg);
  const made = pq.generate(alg);
  const kid = "k-" + alg + "-" + K.rand(3);
  log.debug("Leaving pqKey().");
  return { alg: alg, kid: kid,
           publicJwk: { kty: "AKP", alg: alg, kid: kid,
                        pub: made.pub.toString("base64url") },
           pub: made.pub,
           sign: function (bytes) {
             return pq.sign(alg, made.priv, bytes);
           } };
}

// A client of `key` proving by `method`; `presents` is the key object it
// puts in the request where that is not the key's own JWK.
function client(key, method, presents) {
  log.debug("Entering client(). " + method);
  const c = new gnap.Client({ key: key, proof: method });
  if (presents) {
    c.keyObject = function () {
      return Object.assign({ proof: method }, presents);
    };
  }
  log.debug("Leaving client().");
  return c;
}

function ask(c) {
  log.debug("Entering ask().");
  log.debug("Leaving ask().");
  return c.send("POST", h.GRANT, { json: h.grantBody(c, {
    access_token: { access: [{ type: "gpq-photos", actions: ["read"] }] } }) });
}

async function certificateOver(publicPem, cn) {
  log.debug("Entering certificateOver(). " + cn);
  if (!issuer) {
    const pair = await keys.generateKeyPair("rsa-3072");
    const root = await x509.issueCertificate({
      subject: [{ name: "CN", value: "gpq ca" }],
      subjectPublicKey: pair.publicPem, signatureAlg: "sha256-rsa",
      profile: "root-ca",
      issuer: { privateKeyPem: pair.privatePem, keyAlg: "rsa-3072" },
      extensions: { basicConstraints: { present: true, critical: true,
                                        ca: true } } });
    issuer = { certificatePem: root.pem, privateKeyPem: pair.privatePem,
               keyAlg: "rsa-3072" };
  }
  const made = await x509.issueCertificate({
    subject: [{ name: "CN", value: cn }], subjectPublicKey: publicPem,
    signatureAlg: "sha256-rsa", profile: "tls-client", issuer: issuer,
    extensions: { basicConstraints: { present: true, critical: true,
                                      ca: false } } });
  log.debug("Leaving certificateOver().");
  return made.pem;
}

async function certOf(key) {
  log.debug("Entering certOf(). " + key.alg);
  const pem = await certificateOver(pqX509.publicPem(
    String(registry.spelling(key.alg, "x509")), key.pub), "gpq-" + key.alg);
  log.debug("Leaving certOf().");
  return pem;
}

function accepted(r, what) {
  log.debug("Entering accepted().");
  assert.strictEqual(r.status, HttpStatus.OK, what + ": " +
                     String(r.text).slice(0, 300));
  assert.ok(r.json && r.json.interact, what + ": no interaction");
  log.debug("Leaving accepted().");
}

async function refused(what, code, act) {
  log.debug("Entering refused(). " + code);
  const r = await K.coded(realm, code, act);
  K.check(what + " (" + code + ")", function () {
    assert.ok(r.answer.status >= HttpStatus.BAD_REQUEST &&
              r.answer.status < HttpStatus.INTERNAL_SERVER_ERROR,
              r.answer.status + " " + String(r.answer.text).slice(0, 300));
    assert.ok(r.rose >= 1, "no " + code + " row: " +
              String(r.answer.text).slice(0, 300));
    assert.ok(String(r.answer.text).indexOf(code) < 0, "the code was sent");
  });
  log.debug("Leaving refused().");
}

async function everyAlgorithm() {
  log.debug("Entering everyAlgorithm().");
  log.info("=== 1. every post-quantum algorithm as a JWK ===");
  const held = [];
  for (const alg of pq.PQ_ALGS) {
    const methods = alg === SLOW ? ["httpsig"] : METHODS;
    const answers = [];
    const key = pqKey(alg);
    for (const method of methods) {
      answers.push([method, await ask(client(key, method))]);
    }
    held.push(key);
    K.check("1. " + alg + " proves a grant request by " +
            methods.join(", "), function () {
      answers.forEach(function (one) {
        accepted(one[1], alg + " by " + one[0]);
      });
    });
  }
  log.info("=== 2. every post-quantum algorithm as a certificate ===");
  for (const key of held) {
    const cert = await certOf(key);
    const method = METHODS[held.indexOf(key) % METHODS.length];
    const r = await ask(client(key, method, { cert: cert }));
    K.check("2. " + key.alg + " given as a cert key proves one by " + method,
    function () {
      accepted(r, key.alg);
    });
  }
  log.debug("Leaving everyAlgorithm().");
}

async function refusals() {
  log.debug("Entering refusals().");
  log.info("=== 3. what is refused ===");
  const good = pqKey("ML-DSA-65");
  await refused("3a. an AKP key whose pub is of the wrong length",
                "STS-GNAP-0014", function () {
    return ask(client(good, "httpsig", { jwk: Object.assign({},
      good.publicJwk, { pub: good.publicJwk.pub.slice(0, 100) }) }));
  });
  await refused("3b. an AKP key under a classical alg", "STS-GNAP-0013",
                function () {
    return ask(client(good, "httpsig", { jwk: Object.assign({},
      good.publicJwk, { alg: "ES256" }) }));
  });
  const kem = await keys.generateKeyPair("ml-kem-768");
  const kemCert = await certificateOver(kem.publicPem, "gpq-kem");
  await refused("3c. a certificate holding an ML-KEM key", "STS-GNAP-0015",
                function () {
    return ask(client(good, "httpsig", { cert: kemCert }));
  });
  const impostor = Object.assign({}, pqKey("ML-DSA-65"), { kid: good.kid });
  const goodCert = await certOf(good);
  for (const [form, presents] of [["JWK", { jwk: good.publicJwk }],
                                  ["cert", { cert: goodCert }]]) {
    for (const method of ["jwsd", "jws"]) {
      await refused("3d. a proof by another key than the " + form + "'s, by " +
                    method, "STS-GNAP-0270", function () {
        return ask(client(impostor, method, presents));
      });
    }
    const r = await ask(client(impostor, "httpsig", presents));
    K.check("3d. and by httpsig, for the " + form, function () {
      assert.ok(r.status >= HttpStatus.BAD_REQUEST &&
                r.status < HttpStatus.INTERNAL_SERVER_ERROR,
                r.status + " " + r.text.slice(0, 300));
    });
  }
  const smaller = Object.assign({}, pqKey("ML-DSA-44"), { kid: good.kid });
  for (const method of ["jwsd", "jws"]) {
    await refused("3e. a proof in another algorithm than the key's, by " +
                  method, "STS-GNAP-0264", function () {
      return ask(client(smaller, method, { jwk: good.publicJwk }));
    });
  }
  await K.set(realm, "keys.postQuantumSigning", false);
  for (const [form, presents] of [["JWK", null],
                                  ["cert", { cert: goodCert }]]) {
    for (const method of METHODS) {
      await refused("3f. with keys.postQuantumSigning off, a " + form +
                    "'s proof by " + method, method === "httpsig"
        ? "STS-KEYS-0176" : "STS-KEYS-0157", function () {
        return ask(client(good, method, presents));
      });
    }
  }
  await K.set(realm, "keys.postQuantumSigning", true);
  const again = await ask(client(good, "httpsig"));
  K.check("3g. and it is taken again once the setting is on", function () {
    accepted(again, "again");
  });
  log.debug("Leaving refusals().");
}

async function test() {
  log.debug("Entering test().");
  const made = await G.gnapRealm("gpq", "development",
                                 { "keys.postQuantumSigning": true });
  realm = made.id;
  h = made.h;
  await G.resourceServer(h, "gpq-rs-" + nodeCrypto.randomBytes(3)
    .toString("hex"), G.client(), "https://gpq-rs.gnap.test/api",
  [{ type: "gpq-photos", actions: "read" }]);
  await everyAlgorithm();
  await refusals();
  log.debug("Leaving test().");
}

K.main(test, 42);
