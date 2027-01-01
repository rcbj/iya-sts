// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oid4vp_mdoc_pq.js
//
// ===========================================================================
// A POST-QUANTUM mdoc, ISSUED AND PRESENTED OVER THE WIRE (#2716, the
// follow-up of #2687 / PR #2693, under #2683).
//
// #2687 lets a realm's issuer sign an mdoc's Mobile Security Object under
// `oid4vci.mdocSigningAlgorithm` — ML-DSA-44/65/87 (RFC 9964, COSE -48 to
// -50) or one of the five composites of draft-ietf-jose-pq-composite-sigs-07
// (provisional COSE -54 to -58). ML-DSA-87 is the default (#3753). The
// Verifier accepts them on issuerAuth and DeviceAuth while
// `keys.postQuantumSigning` is on and
// `oid4vc.walletCompatibility` is off. `tests/vc_mdoc_pq.js` holds that in
// process; nothing had driven it end to end, because the only mdoc wallet the
// protocol suite had was the OpenID Foundation suite's (see THE HAIP PLAN,
// below). This job is that wallet (`mdoc_wallet_kit.js`), in a development
// realm of its own:
//
//   1. ES256, NAMED: the configuration offers -7 first and
//      no post-quantum proof algorithm; a portal offer redeemed, a c_nonce,
//      an ES256 proof of possession, an mso_mdoc; its MSO signed -7 by a
//      document signer whose certificate chains to the P-256 IACA
//      `GET /oid4vci/mdoc-iaca` publishes FIRST, its device key the wallet's
//      EC2 key, every element's digest in the MSO; presented through
//      `POST /admin-api/verifications/start` by `direct_post` with an ES256
//      DeviceAuth over the request's session transcript, and accepted.
//   2. ML-DSA-65, THEN ML-DSA-87-ES384: the setting written through
//      `/admin-api/realms/set`; the configuration offers the chosen COSE
//      identifier first and the algorithm as a proof algorithm; the wallet
//      proves possession of a device key of THE SAME algorithm and gets an
//      mdoc whose MSO is signed in it; the job checks that signature
//      INDEPENDENTLY with the document signer's key read out of its
//      certificate, and checks the certificate's chain by hand — the
//      leaf's ML-DSA-87 signature by the second IACA, the IACA's by itself,
//      the leaf's issuer the IACA's subject — and the device key in the MSO
//      as an AKP COSE_Key (kty 7) of the wallet's key; then presents it with
//      a DeviceAuth in that algorithm, accepted.
//   3. THE WALLET COMPATIBILITY MODE ON: the configuration back to -7 first,
//      no post-quantum proof algorithm; an issue under the post-quantum
//      setting refused credential_request_denied (STS-VC-0152, never an
//      ES256 mdoc in its place), a post-quantum proof refused; and each held
//      post-quantum mdoc presented and refused invalid_request, its verdict
//      failing the issuer signature.
//   4. `keys.postQuantumSigning` OFF: the same three, the issue's refusal
//      naming the setting (STS-VC-0195).
//   5. THE DEFAULT, once the setting is taken off: ML-DSA-87 (#3753),
//      offered first, issued and presented, its chain the ML-DSA-87 IACA.
//
// EVERY SIGNATURE THE JOB MAKES OR CHECKS is node's crypto or
// @noble/post-quantum and @noble/curves through `pqc.js`; the CBOR, the DER
// and the session transcript are `mdoc_wallet_kit.js`'s. Nothing is borrowed
// from the service: a wallet sharing its reading of ISO/IEC 18013-5 would
// agree with it where both are wrong.
//
// THE HAIP PLAN (`sts_oid4vp_conformance.js`'s `vp-haip-mdoc`) CANNOT RUN
// AGAINST A POST-QUANTUM mdoc, and is not made to: in that plan the WALLET
// and the mdoc's ISSUER are both the suite's — it issues its own mDL under
// its own IACA and signs issuerAuth and DeviceAuth with its own ES256 keys
// — so no mdoc this realm issues ever reaches it, and its wallet has no
// ML-DSA or composite key to sign a DeviceAuth with. What the plan certifies
// (the Verifier's handling of HAIP's request, response and an ES256 mdoc) is
// unchanged by #2687; what #2687 added is held here.
//
// OWNED HERE (local: true): this repository's issuer and Verifier.
// ===========================================================================

const assert = require("assert");
const portal = require("./portal_signin.js");
const W = require("./mdoc_wallet_kit.js");
const K = require("./oauth_wire_kit.js").kit("sts_oid4vp_mdoc_pq");
const HttpStatus = require("../../common/http_status");
const log = K.log;

const PASSWORD = "Mdpq-" + K.rand(6) + "-correct-horse!";
const PRE_AUTH = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const CONFIG = "IdentityCredentialMdoc";
const SETTING = "oid4vci.mdocSigningAlgorithm";
// The two post-quantum choices the job drives (#2716): an ML-DSA, and the
// composite of the strongest pair.
const CHOICES = ["ML-DSA-65", "ML-DSA-87-ES384"];

// The issuer's metadata, and its mdoc configuration.
async function metadata(id) {
  log.debug("Entering metadata().");
  const r = await K.send(K.rb(id) + "/.well-known/openid-credential-issuer");
  assert.strictEqual(r.status, HttpStatus.OK,
                     "the issuer metadata: " + K.shown(r));
  const entry = (r.json.credential_configurations_supported || {})[CONFIG];
  assert.ok(entry, "the metadata has no " + CONFIG);
  log.debug("Leaving metadata().");
  return { meta: r.json, entry: entry,
           coseAlgs: entry.credential_signing_alg_values_supported || [],
           proofAlgs: ((entry.proof_types_supported || {}).jwt || {})
             .proof_signing_alg_values_supported || [] };
}

// An access token for an mdoc, the way a holder gets one: a pre-authorized
// code from an offer the person makes on the portal (#589), redeemed by an
// anonymous wallet (OpenID4VCI section 6.1).
async function accessToken(id, user) {
  log.debug("Entering accessToken().");
  const client = await portal.signInToThePortal(K.rb(id), user, null,
                                                { password: PASSWORD });
  const made = await client.act("/portal/wallet",
    { configuration: CONFIG, mode: "cross-device" });
  assert.ok(made.status === HttpStatus.OK && made.json && made.json.offer,
            "the portal's offer: " + made.status + " " +
            String(made.text || JSON.stringify(made.json)).slice(0, 300));
  const offer = made.json.offer;
  const grant = ((offer.credentialOffer || {}).grants || {})[PRE_AUTH] || {};
  const r = await K.send(K.rb(id) + "/oauth2/token", { form: {
    grant_type: PRE_AUTH, "pre-authorized_code": grant["pre-authorized_code"],
    tx_code: String(offer.txCode || "") } });
  assert.ok(r.status === HttpStatus.OK && r.json.access_token,
            "the pre-authorized code: " + K.shown(r));
  log.debug("Leaving accessToken().");
  return r.json.access_token;
}

// OpenID4VCI's credential request for the mdoc, proved with `key`: a
// c_nonce, a `jwt` proof (Appendix F.1) naming the key in its header, the
// request. Answers the raw response.
async function requestMdoc(id, user, key) {
  log.debug("Entering requestMdoc(). " + key.name);
  const md = await metadata(id);
  const token = await accessToken(id, user);
  const nonce = await K.send(md.meta.nonce_endpoint, { method: "POST" });
  assert.ok(nonce.status === HttpStatus.OK && nonce.json.c_nonce,
            "the nonce endpoint: " + K.shown(nonce));
  const proof = W.jws(key, { typ: "openid4vci-proof+jwt", jwk: key.jwk },
                      { aud: md.meta.credential_issuer,
                        iat: Math.floor(Date.now() / 1000),
                        nonce: nonce.json.c_nonce });
  const r = await K.send(md.meta.credential_endpoint, {
    headers: { authorization: "Bearer " + token },
    json: { credential_configuration_id: CONFIG,
            proofs: { jwt: [proof] } } });
  log.debug("Leaving requestMdoc(). " + r.status);
  return r;
}

async function issueMdoc(id, user, key) {
  log.debug("Entering issueMdoc(). " + key.name);
  const r = await requestMdoc(id, user, key);
  const one = r.status === HttpStatus.OK &&
              r.json && (r.json.credentials || [])[0];
  assert.ok(one && one.credential, "the mdoc in " + key.name + ": " +
            K.shown(r));
  log.debug("Leaving issueMdoc().");
  return String(one.credential);
}

// The IACA bundle the realm publishes.
async function iacas(id) {
  log.debug("Entering iacas().");
  const r = await K.send(K.rb(id) + "/oid4vci/mdoc-iaca");
  assert.strictEqual(r.status, HttpStatus.OK, "the IACA bundle: " + K.shown(r));
  const out = W.pemCertificates(r.text);
  log.debug("Leaving iacas(). " + out.length);
  return out;
}

// THE INDEPENDENT CHECK OF AN ISSUED mdoc: the MSO's COSE_Sign1 under the
// leaf of its x5chain, the leaf under the IACA it names (found in the
// published bundle by subject), the IACA under itself, the device key and
// the digests. `name` is the algorithm the MSO should be signed in.
async function checkIssued(id, name, key, credential) {
  log.debug("Entering checkIssued(). " + name);
  const read = W.readMdoc(credential);
  const nodeCrypto = require("crypto");
  const signed = W.sigStructure(read.protectedBytes, read.payload);
  const leaf = W.certificate(read.x5chain[0]);
  const bundle = await iacas(id);
  const iacaDer = bundle.find(function (der) {
    return W.certificate(der).subject.equals(leaf.issuer);
  });
  const iaca = iacaDer ? W.certificate(iacaDer) : null;
  let msoOk;
  let chainOk;
  if (name === "ES256") {
    const leafKey = new nodeCrypto.X509Certificate(read.x5chain[0]).publicKey;
    msoOk = nodeCrypto.verify("sha256", signed, { key: leafKey,
      dsaEncoding: "ieee-p1363" }, Buffer.from(read.signature));
    chainOk = !!iacaDer && leaf.keyOid === W.OID.ecPublicKey &&
      leaf.signatureOid === W.OID.ecdsaWithSha256 &&
      new nodeCrypto.X509Certificate(read.x5chain[0]).verify(
        new nodeCrypto.X509Certificate(iacaDer).publicKey) &&
      bundle[0].equals(iacaDer);
  } else {
    msoOk = W.verifyPq(name, leaf.key, signed, read.signature);
    chainOk = !!iaca && leaf.keyOid === W.OID[name] &&
      leaf.signatureOid === W.OID["ML-DSA-87"] &&
      iaca.keyOid === W.OID["ML-DSA-87"] &&
      W.verifyPq("ML-DSA-87", iaca.key, leaf.tbs, leaf.signature) &&
      W.verifyPq("ML-DSA-87", iaca.key, iaca.tbs, iaca.signature) &&
      // Not the P-256 IACA, which stays first in the bundle.
      !bundle[0].equals(iacaDer);
  }
  K.check(name + ": the MSO is a COSE_Sign1 with COSE " + W.COSE_ALG[name] +
          " that verifies independently under its document signer's key",
          function () {
    assert.strictEqual(read.alg, W.COSE_ALG[name]);
    assert.ok(msoOk, "the MSO signature did not verify");
  });
  K.check(name + ": the document signer's certificate holds a " + name +
          " key and chains to " + (name === "ES256"
            ? "the P-256 IACA, first in the published bundle"
            : "the ML-DSA-87 IACA, its signature and the IACA's checked " +
              "with ML-DSA-87"), function () {
    assert.ok(read.x5chain.length >= 1, "no x5chain");
    assert.ok(chainOk, "leaf " + leaf.keyOid + " signed " +
              leaf.signatureOid + ", IACA " + (iaca && iaca.keyOid) +
              ", bundle of " + bundle.length);
  });
  const device = read.mso.get("deviceKeyInfo").get("deviceKey");
  const digests = W.digestsMatch(read);
  K.check(name + ": the MSO binds the wallet's device key and every " +
          "issued element's digest", function () {
    if (name === "ES256") {
      assert.strictEqual(device.get(1), 2);
      assert.strictEqual(Buffer.from(device.get(-2)).toString("base64url"),
                         key.jwk.x);
      assert.strictEqual(Buffer.from(device.get(-3)).toString("base64url"),
                         key.jwk.y);
    } else {
      assert.strictEqual(device.get(1), 7, "kty AKP");
      assert.strictEqual(device.get(3), W.COSE_ALG[name]);
      assert.ok(Buffer.from(device.get(-1)).equals(key.pub), "pub");
    }
    assert.ok(digests.ok, JSON.stringify(digests));
  });
  log.debug("Leaving checkIssued().");
}

// A verification started at the realm's Verifier (#587), for an mdoc, by
// `direct_post`, and its Request Object read.
async function startVerification(id) {
  log.debug("Entering startVerification().");
  const started = await K.send(K.rb(id) + "/admin-api/verifications/start",
    { json: { by: "reference", format: "mso_mdoc",
              response_mode: "direct_post" } });
  assert.strictEqual(started.status, HttpStatus.OK,
                     "the start: " + K.shown(started));
  const requestUri = new URL(String(started.json.walletUrl))
    .searchParams.get("request_uri");
  const got = await K.send(requestUri);
  assert.strictEqual(got.status, HttpStatus.OK,
                     "the Request Object: " + K.shown(got));
  const ro = JSON.parse(Buffer.from(String(got.text).split(".")[1],
                                    "base64url").toString("utf8"));
  // In the clear: the session transcript's thumbprint is then null
  // (OpenID4VP 1.0 Appendix B.2.6.1).
  assert.strictEqual(ro.response_mode, "direct_post", JSON.stringify(ro));
  log.debug("Leaving startVerification().");
  return ro;
}

// The wallet's answer: the DeviceResponse under the DCQL query's id, posted
// to the Response URI; and the Verifier's verdict, read back.
async function present(id, credential, key, opts) {
  log.debug("Entering present(). " + key.name);
  const ro = await startVerification(id);
  const query = ((ro.dcql_query || {}).credentials || []).find(function (q) {
    return q.format === "mso_mdoc";
  });
  assert.ok(query, "the request asks for no mso_mdoc: " +
            JSON.stringify(ro.dcql_query));
  const wanted = (query.claims || []).map(function (c) {
    return c.path;
  });
  const transcript = W.sessionTranscript(ro.client_id, ro.nonce, null,
                                         ro.response_uri);
  const vpToken = {};
  vpToken[query.id] = [W.deviceResponse(credential, key, transcript, wanted,
                                        opts)];
  const r = await K.send(ro.response_uri, { form: {
    state: ro.state, vp_token: JSON.stringify(vpToken) } });
  const v = await K.send(K.rb(id) + "/admin-api/verifications?state=" +
                         encodeURIComponent(ro.state));
  log.debug("Leaving present(). " + r.status);
  return { answer: r, verdict: (v.json && v.json.verdict) || null,
           wanted: wanted };
}

function failed(verdict) {
  log.debug("Entering failed().");
  const out = ((verdict && verdict.checks) || []).filter(function (c) {
    return !c.ok;
  }).map(function (c) {
    return c.name + ": " + c.detail;
  });
  log.debug("Leaving failed(). " + out.length);
  return out;
}

async function presentedAndAccepted(id, name, credential, key) {
  log.debug("Entering presentedAndAccepted(). " + name);
  const p = await present(id, credential, key);
  K.check(name + ": presented by direct_post with a DeviceAuth the wallet " +
          "signed in " + key.name + ", the Verifier accepts it", function () {
    assert.strictEqual(p.answer.status, HttpStatus.OK, K.shown(p.answer));
    assert.ok(p.verdict && p.verdict.ok === true,
              failed(p.verdict).join(" | ") || JSON.stringify(p.verdict));
    assert.ok(p.wanted.length > 0, "the request named no element");
  });
  log.debug("Leaving presentedAndAccepted().");
}

// The shipped default since #3753: ML-DSA-87, then -7 and -9.
async function shippedDefault(id, user, label) {
  log.debug("Entering shippedDefault(). " + label);
  log.info("=== " + label + " ===");
  const name = "ML-DSA-87";
  const md = await metadata(id);
  K.check(label + ": the mdoc configuration offers COSE " +
          W.COSE_ALG[name] + " first, then -7 and -9", function () {
    assert.deepStrictEqual(md.coseAlgs, [W.COSE_ALG[name], -7, -9]);
    assert.ok(md.proofAlgs.indexOf(name) >= 0 &&
              md.proofAlgs.indexOf("ES256") >= 0,
              JSON.stringify(md.proofAlgs));
  });
  const key = W.deviceKey(name);
  const credential = await issueMdoc(id, user, key);
  await checkIssued(id, name, key, credential);
  await presentedAndAccepted(id, name, credential, key);
  log.debug("Leaving shippedDefault().");
}

// ES256, which the list names: offered, issued, checked, presented.
async function classical(id, user, label) {
  log.debug("Entering classical(). " + label);
  log.info("=== " + label + " ===");
  const md = await metadata(id);
  K.check(label + ": the mdoc configuration offers -7 first and no " +
          "post-quantum proof algorithm", function () {
    assert.strictEqual(md.coseAlgs[0], -7, JSON.stringify(md.coseAlgs));
    assert.deepStrictEqual(md.proofAlgs, ["ES256"]);
  });
  const key = W.deviceKey("ES256");
  const credential = await issueMdoc(id, user, key);
  await checkIssued(id, "ES256", key, credential);
  await presentedAndAccepted(id, "ES256", credential, key);
  log.debug("Leaving classical().");
}

// One post-quantum choice, end to end. Answers what the refusals present.
async function postQuantum(id, user, name) {
  log.debug("Entering postQuantum(). " + name);
  log.info("=== " + SETTING + " = " + name + " ===");
  await K.set(id, SETTING, name);
  const md = await metadata(id);
  K.check(name + ": the configuration offers COSE " + W.COSE_ALG[name] +
          " first, then -7 and -9, and " + name + " as a proof algorithm",
          function () {
    assert.deepStrictEqual(md.coseAlgs, [W.COSE_ALG[name], -7, -9]);
    assert.ok(md.proofAlgs.indexOf(name) >= 0 &&
              md.proofAlgs.indexOf("ES256") >= 0,
              JSON.stringify(md.proofAlgs));
  });
  const key = W.deviceKey(name);
  const credential = await issueMdoc(id, user, key);
  await checkIssued(id, name, key, credential);
  await presentedAndAccepted(id, name, credential, key);
  log.debug("Leaving postQuantum().");
  return { name: name, key: key, credential: credential };
}

// With a setting that forbids a post-quantum MSO: nothing offered, nothing
// issued in its place, and what is held refused at the Verifier.
async function refusedWhile(id, user, setting, value, held, why) {
  log.debug("Entering refusedWhile(). " + setting);
  log.info("=== " + setting + " = " + value + " ===");
  await K.set(id, setting, value);
  try {
    const md = await metadata(id);
    K.check(setting + " " + value + ": the configuration offers -7 first " +
            "and no post-quantum proof algorithm, though " + SETTING +
            " still names " + held[held.length - 1].name, function () {
      assert.strictEqual(md.coseAlgs[0], -7, JSON.stringify(md.coseAlgs));
      assert.deepStrictEqual(md.proofAlgs, ["ES256"]);
    });
    const denied = await requestMdoc(id, user, W.deviceKey("ES256"));
    K.check(setting + " " + value + ": an issue under the post-quantum " +
            "setting is refused credential_request_denied, and no ES256 " +
            "mdoc is issued in its place", function () {
      assert.strictEqual(denied.status, HttpStatus.BAD_REQUEST,
                         K.shown(denied));
      assert.strictEqual(denied.json.error, "credential_request_denied");
      assert.ok(why.test(String(denied.json.error_description)),
                K.shown(denied));
      assert.ok(!denied.json.credentials);
    });
    const pqProof = await requestMdoc(id, user, W.deviceKey(CHOICES[0]));
    K.check(setting + " " + value + ": a proof of possession signed " +
            CHOICES[0] + " is refused", function () {
      assert.strictEqual(pqProof.status, HttpStatus.BAD_REQUEST,
                         K.shown(pqProof));
      assert.ok(!(pqProof.json && pqProof.json.credentials),
                K.shown(pqProof));
    });
    for (const one of held) {
      const p = await present(id, one.credential, one.key);
      K.check(setting + " " + value + ": the held " + one.name + " mdoc " +
              "is refused invalid_request, the verdict failing its issuer " +
              "signature", function () {
        assert.strictEqual(p.answer.status, HttpStatus.BAD_REQUEST,
                           K.shown(p.answer));
        assert.strictEqual(p.answer.json && p.answer.json.error,
                           "invalid_request");
        assert.ok(p.verdict && p.verdict.ok === false,
                  JSON.stringify(p.verdict));
        assert.ok(failed(p.verdict).some(function (line) {
          return /^Issuer signature/.test(line);
        }), failed(p.verdict).join(" | "));
      });
    }
  } finally {
    await K.unset(id, setting);
  }
  log.debug("Leaving refusedWhile().");
}

async function test() {
  log.debug("Entering test().");
  const id = await K.realm("mdpq", "development");
  const user = "mdpq-holder-" + K.STAMP;
  await K.person(id, user, PASSWORD);
  await K.set(id, SETTING, "ES256");
  await classical(id, user, "1. ES256, named");
  const held = [];
  for (const name of CHOICES) {
    held.push(await postQuantum(id, user, name));
  }
  await refusedWhile(id, user, "oid4vc.walletCompatibility", true, held,
                     /wallet compatibility/);
  await refusedWhile(id, user, "keys.postQuantumSigning", false, held,
                     /keys\.postQuantumSigning is off/);
  await K.unset(id, SETTING);
  await shippedDefault(id, user, "5. the default, " + SETTING + " unset");
  log.debug("Leaving test().");
}

// Five checks per default run, five per choice, and per refusing setting
// three plus one per held mdoc.
K.main(test, 5 * 2 + 5 * CHOICES.length + 2 * (3 + CHOICES.length));
