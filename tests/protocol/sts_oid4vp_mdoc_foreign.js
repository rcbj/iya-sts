// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oid4vp_mdoc_foreign.js
//
// ===========================================================================
// ANOTHER AUTHORITY'S mdoc AT THE VERIFIER, AND THIS REALM'S OWN ONCE IT IS
// REVOKED.
//
// D12 (#444): what `tests/vc_mdoc.js` and `tests/vc_mdoc_own_status.js` hold
// that a running service can show. The issuing authority, its document
// signer, the mdoc and the wallet are this file's and
// `mdoc_wallet_kit.js`'s; in a development and a product realm:
//
//   1. the request names the expected document type and each claim as a
//      namespace and an element;
//   2. an mdoc of a trusted authority is accepted over `direct_post.jwt` and
//      `direct_post`, with its elements; tagged, by a fully specified
//      algorithm identifier, and with an element of the device's that its
//      issuer allowed;
//   3. each refusal by its own check: another nonce, encryption key or
//      Response URI, an element changed or never signed, a forged issuer
//      signature, another document type, one out of its time, a deviceMac,
//      a device element nobody allowed, two documents, bytes that are none,
//      another authority's, and any when none is trusted;
//   4. one that names no status, by `oid4vp.requireStatusReference`;
//   5. the profile of a document signer, where `pki.paranoid` is on;
//   6. this realm's own mdoc: accepted, and refused once revoked.
//
// `sts_oid4vp_mdoc_pq.js` holds the post-quantum algorithms.
//
// OWNED HERE (local: true). Its realms are left standing.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const path = require("path");
const { Command, Option } = require("commander");
const HttpStatus = require('../../common/http_status');
const walletSignin = require("./wallet_signin.js");
const W = require("./mdoc_wallet_kit.js");
const K = require("./vc_wire_kit.js").vcKit("sts_oid4vp_mdoc_foreign");

const REPO = process.env.MOCK_STS_DIR || path.join(__dirname, "..", "..");
const x509 = require(path.join(REPO, "common", "crypto_impl", "x509.js"));
const material = require(path.join(REPO, "common", "crypto_impl",
                                   "key_material.js"));

const { log, check } = K;
const DOCTYPE = "org.example.permit.1";
const NAMESPACE = "org.example.permit.1.fields";
const DOCUMENT_SIGNER = "1.0.18013.5.1.2";
const ENCODED = 24;
const COSE_SIGN1 = 18;
const DATE_TIME = 0;
const FULL_DATE = 1004;
const X5CHAIN = 33;
const ES256 = -7;
const ESP256 = -9;
const HMAC_256 = 5;
const HOUR = 3600000;
const FLOOR = 54;

// An issuing authority and its document signer, marked as one or not.
async function authority(label, marked) {
  log.debug("Entering authority(). " + label);
  const from = new Date(Date.now() - HOUR).toISOString();
  const until = new Date(Date.now() + 24 * HOUR).toISOString();
  const named = function (name) {
    return [{ name: "C", value: "US" }, { name: "CN", value: name }];
  };
  const caPair = await material.generateKeyPair("ec-p256");
  const ca = await x509.issueCertificate({
    subject: named(label + " IACA"), subjectPublicKey: caPair.publicPem,
    issuerPrivateKey: caPair.privatePem, signatureAlg: "sha256-ecdsa",
    serial: nodeCrypto.randomBytes(8).toString("hex"),
    notBefore: from, notAfter: until,
    extensions: {
      basicConstraints: { present: true, critical: true, ca: true,
                          pathLen: 0 },
      keyUsage: { present: true, critical: true,
                  usages: ["keyCertSign", "cRLSign"] },
      subjectKeyIdentifier: { present: true } } });
  const pair = await material.generateKeyPair("ec-p256");
  const signer = await x509.issueCertificate({
    subject: named(label + " document signer"),
    subjectPublicKey: pair.publicPem,
    issuer: { certificatePem: ca.pem, privateKeyPem: caPair.privatePem,
              keyAlg: "ec-p256" },
    signatureAlg: "sha256-ecdsa",
    serial: nodeCrypto.randomBytes(8).toString("hex"),
    notBefore: from, notAfter: until,
    extensions: Object.assign({
      keyUsage: { present: true, critical: true,
                  usages: ["digitalSignature"] },
      subjectKeyIdentifier: { present: true },
      authorityKeyIdentifier: { present: true }
    }, marked ? { extKeyUsage: { present: true,
                                 usages: [DOCUMENT_SIGNER] } } : {}) });
  log.debug("Leaving authority().");
  return { ca: ca.pem, key: nodeCrypto.createPrivateKey(pair.privatePem),
           der: new nodeCrypto.X509Certificate(signer.pem).raw };
}

function encoded(value) {
  log.debug("Entering encoded().");
  log.debug("Leaving encoded().");
  return new W.Tagged(ENCODED, W.encode(value));
}

function item(id, name, value) {
  log.debug("Entering item(). " + name);
  log.debug("Leaving item().");
  return encoded(new Map([["digestID", id],
    ["random", nodeCrypto.randomBytes(16)], ["elementIdentifier", name],
    ["elementValue", value]]));
}

// The DeviceResponse of an mdoc `by` signed for `wallet`, over the request
// `at`; `o` changes one thing.
function present(by, wallet, at, o) {
  log.debug("Entering present().");
  const opts = o || {};
  const when = function (ms) {
    return new W.Tagged(DATE_TIME, new Date(ms).toISOString()
      .replace(/\.\d+Z$/, "Z"));
  };
  const now = Date.now();
  const items = [item(0, "given_name", "Erika"),
    item(1, "family_name", "Mustermann"),
    item(2, "birth_date", new W.Tagged(FULL_DATE, "1971-09-01"))];
  const digests = new Map(items.map(function (one, index) {
    return [index, nodeCrypto.createHash("sha256").update(W.encode(one))
      .digest()];
  }));
  if (opts.changed) {
    items[0] = item(0, "given_name", "Mallory");
  }
  if (opts.unsigned) {
    items.push(item(9, "age_over_18", true));
  }
  const keyInfo = new Map([["deviceKey", new Map([[1, 2], [-1, 1],
    [-2, Buffer.from(wallet.jwk.x, "base64url")],
    [-3, Buffer.from(wallet.jwk.y, "base64url")]])]]);
  if (opts.allowed) {
    keyInfo.set("keyAuthorizations", new Map([["dataElements",
      new Map([[NAMESPACE, ["nickname"]]])]]));
  }
  const payload = W.encode(encoded(new Map([
    ["version", "1.0"], ["digestAlgorithm", "SHA-256"],
    ["valueDigests", new Map([[NAMESPACE, digests]])],
    ["deviceKeyInfo", keyInfo], ["docType", opts.docType || DOCTYPE],
    ["validityInfo", new Map([["signed", when(now - 60000)],
      ["validFrom", when(now - 60000)],
      ["validUntil", when(opts.expired ? now - 1000 : now + HOUR)]])]])));
  const header = W.encode(new Map([[1, ES256]]));
  const signature = nodeCrypto.sign("sha256",
    W.sigStructure(header, payload),
    { key: by.key, dsaEncoding: "ieee-p1363" });
  if (opts.forged) {
    signature[5] ^= 0xff;
  }
  const issuerAuth = [header, new Map([[X5CHAIN, by.der]]), payload,
                      signature];
  const deviceNames = encoded(opts.own
    ? new Map([[NAMESPACE, new Map([["nickname", "E"]])]]) : new Map());
  const said = function (name) {
    return opts[name] === undefined ? at[name] : opts[name];
  };
  const authentication = W.encode(encoded(["DeviceAuthentication",
    W.sessionTranscript(at.clientId, said("nonce"), said("thumbprint"),
                        said("responseUri")), DOCTYPE, deviceNames]));
  const deviceHeader = W.encode(new Map([[1, opts.coseAlg || ES256]]));
  const deviceAuth = opts.mac
    ? ["deviceMac", [W.encode(new Map([[1, HMAC_256]])), new Map(), null,
                     nodeCrypto.randomBytes(32)]]
    : ["deviceSignature", [deviceHeader, new Map(), null,
                           wallet.sign(W.sigStructure(deviceHeader,
                                                      authentication))]];
  const document = new Map([["docType", DOCTYPE],
    ["issuerSigned", new Map([["nameSpaces", new Map([[NAMESPACE, items]])],
      ["issuerAuth", opts.tagged ? new W.Tagged(COSE_SIGN1, issuerAuth)
        : issuerAuth]])],
    ["deviceSigned", new Map([["nameSpaces", deviceNames],
      ["deviceAuth", new Map([deviceAuth])]])]]);
  log.debug("Leaving present().");
  return W.encode(new Map([["version", "1.0"],
    ["documents", opts.two ? [document, document] : [document]],
    ["status", 0]])).toString("base64url");
}

// RFC 7638's thumbprint of an EC key, as bytes.
function thumbprint(jwk) {
  log.debug("Entering thumbprint().");
  log.debug("Leaving thumbprint().");
  return nodeCrypto.createHash("sha256").update(JSON.stringify({
    crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest();
}

// A verification of an mdoc by `mode`, answered with what `make` says over
// it: the Response Endpoint's answer and the Verifier's verdict.
async function verify(id, mode, make) {
  log.debug("Entering verify(). " + mode);
  const s = await K.verification(id, "mso_mdoc", { response_mode: mode });
  assert.ok(s.ro, "a verification: " + K.shown(s.started));
  assert.strictEqual(s.ro.response_mode, mode);
  const query = s.ro.dcql_query.credentials[0];
  const key = (((s.ro.client_metadata || {}).jwks || {}).keys || [])
    .find(function (one) {
      return one.alg === "ECDH-ES";
    });
  const at = { clientId: s.ro.client_id, nonce: s.ro.nonce,
    responseUri: s.ro.response_uri,
    thumbprint: mode === "direct_post.jwt" ? thumbprint(key) : null };
  const token = {};
  token[query.id] = [make(at, query)];
  const answer = await K.send(s.ro.response_uri, { form:
    walletSignin.answerForm(s.ro, { state: s.ro.state,
                                    vp_token: JSON.stringify(token) }) });
  const read = await K.send(K.rb(id) + "/admin-api/verifications?state=" +
                            encodeURIComponent(s.ro.state));
  log.debug("Leaving verify(). " + answer.status);
  return { answer: answer, query: query, ro: s.ro,
           verdict: (read.json && read.json.verdict) || {} };
}

function accepted(what, r) {
  log.debug("Entering accepted().");
  check(what, function () {
    assert.strictEqual(r.answer.status, HttpStatus.OK, K.shown(r.answer) +
                       JSON.stringify(r.verdict.checks));
    assert.strictEqual(r.verdict.ok, true);
  });
  log.debug("Leaving accepted().");
}

function refused(what, r, name) {
  log.debug("Entering refused().");
  check(what + ": refused by \"" + name + "\"", function () {
    assert.strictEqual(r.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(r.answer));
    assert.ok((r.verdict.checks || []).some(function (one) {
      return !one.ok && one.name === name;
    }), JSON.stringify(r.verdict.checks));
  });
  log.debug("Leaving refused().");
}

async function taken(id, mode, by, wallet) {
  log.debug("Entering taken().");
  log.info("=== 1 and 2. asked for and accepted, " + mode + " ===");
  const jwt = await verify(id, "direct_post.jwt", function (at) {
    return present(by, wallet, at);
  });
  check(mode + ": the request names the document type and each claim as a " +
        "namespace and an element", function () {
    assert.strictEqual(jwt.query.meta.doctype_value, DOCTYPE);
    assert.deepStrictEqual(jwt.query.claims.map(function (one) {
      return one.path;
    }), [[NAMESPACE, "given_name"], [NAMESPACE, "family_name"],
         [NAMESPACE, "birth_date"]]);
    const offered = jwt.ro.client_metadata.vp_formats_supported.mso_mdoc;
    assert.ok(offered.issuerauth_alg_values.indexOf(ES256) >= 0);
    assert.ok(offered.deviceauth_alg_values.indexOf(ESP256) >= 0);
  });
  accepted(mode + ": over direct_post.jwt, its transcript naming the " +
           "encryption key", jwt);
  check(mode + ": with the elements it disclosed", function () {
    assert.strictEqual(jwt.verdict.claims.given_name, "Erika");
    assert.strictEqual(jwt.verdict.claims.birth_date, "1971-09-01");
  });
  accepted(mode + ": over direct_post", await verify(id, "direct_post",
    function (at) {
      return present(by, wallet, at);
    }));
  accepted(mode + ": tagged, and signed ESP256 by the device",
           await verify(id, "direct_post", function (at) {
    return present(by, wallet, at, { tagged: true, coseAlg: ESP256 });
  }));
  accepted(mode + ": with an element of the device's its issuer allowed",
           await verify(id, "direct_post", function (at) {
    return present(by, wallet, at, { own: true, allowed: true });
  }));
  log.debug("Leaving taken().");
}

async function refusals(id, mode, by, other, wallet) {
  log.debug("Entering refusals().");
  log.info("=== 3. refused, " + mode + " ===");
  const cases = [
    ["another nonce", { nonce: "not-this-one" }, "Device signature"],
    ["another encryption key", { thumbprint: Buffer.alloc(32, 7) },
     "Device signature"],
    ["another Response URI", { responseUri: "https://rp.example/r" },
     "Device signature"],
    ["an element changed", { changed: true }, "Element digests"],
    ["an element its issuer never signed", { unsigned: true },
     "Element digests"],
    ["a forged issuer signature", { forged: true }, "Issuer signature"],
    ["another document type in what is signed",
     { docType: "org.example.other" }, "Mobile Security Object"],
    ["one out of its time", { expired: true }, "Validity window"],
    ["a deviceMac", { mac: true }, "Device signature"],
    ["a device element nobody allowed", { own: true }, "Device signature"],
    ["two documents", { two: true }, "Format"]];
  for (const one of cases) {
    refused(mode + ": " + one[0], await verify(id, "direct_post.jwt",
      function (at) {
        return present(by, wallet, at, one[1]);
      }), one[2]);
  }
  refused(mode + ": bytes that are no mdoc", await verify(id, "direct_post",
    function () {
      return "not!base64url";
    }), "Format");
  const plain = function (from) {
    log.debug("Entering plain().");
    log.debug("Leaving plain().");
    return verify(id, "direct_post", function (at) {
      return present(from, wallet, at);
    });
  };
  refused(mode + ": another authority's", await plain(other),
          "Issuer certificate chain");
  await K.unset(id, "oid4vp.mdocTrustAnchors");
  refused(mode + ": any, where no authority is trusted", await plain(by),
          "Issuer certificate chain");
  await K.set(id, "oid4vp.mdocTrustAnchors", by.ca);

  log.info("=== 4. one that names no status, " + mode + " ===");
  await K.set(id, "oid4vp.requireStatusReference", "all");
  refused(mode + ": under `all`", await plain(by), "Credential status");
  await K.set(id, "oid4vp.requireStatusReference", "own-only");
  accepted(mode + ": and accepted under `own-only`", await plain(by));

  log.info("=== 5. the document signer's profile, " + mode + " ===");
  const bare = await authority("Bare", false);
  await K.set(id, "pki.revocationCheck", "soft-fail");
  await K.set(id, "pki.paranoid", "on");
  accepted(mode + ": one marked as a document signer is accepted",
           await plain(by));
  await K.set(id, "oid4vp.mdocTrustAnchors", bare.ca);
  refused(mode + ": one that is not", await plain(bare),
          "Issuer certificate chain");
  for (const key of ["pki.paranoid", "pki.revocationCheck",
                     "oid4vp.mdocTrustAnchors", "oid4vp.expectedDoctype",
                     "oid4vp.mdocNamespace"]) {
    await K.unset(id, key);
  }
  log.debug("Leaving refusals().");
}

async function own(id, mode, token) {
  log.debug("Entering own().");
  log.info("=== 6. this realm's own, " + mode + " ===");
  await K.set(id, "oid4vp.requireStatusReference", "all");
  await K.api(id, "/verifier-request/select", { claims: ["given_name"] },
              "the Verifier asks for a name alone");
  const wallet = W.deviceKey("ES256");
  const issued = await K.issue(id, token, { alg: "ES256", jwk: wallet.jwk,
    sign: wallet.sign }, { format: "mso_mdoc" });
  assert.ok(issued.credential, K.shown(issued.answer));
  const shown = function () {
    log.debug("Entering shown().");
    log.debug("Leaving shown().");
    return verify(id, "direct_post", function (at, query) {
      return W.deviceResponse(issued.credential, wallet,
        W.sessionTranscript(at.clientId, at.nonce, null, at.responseUri),
        query.claims.map(function (one) {
          return one.path;
        }));
    });
  };
  accepted(mode + ": accepted, its status read", await shown());
  const status = W.readMdoc(issued.credential).mso.get("status")
    .get("status_list");
  check(mode + ": it names this realm's own list", function () {
    assert.ok(status.get("uri").indexOf(K.rb(id) + "/") === 0,
              status.get("uri"));
  });
  await K.api(id, "/vc-status/revoke", { idx: status.get("idx") },
              "revoked it");
  refused(mode + ": and revoked", await shown(), "Credential status");
  log.debug("Leaving own().");
}

async function test() {
  log.debug("Entering test().");
  const by = await authority("Permit", true);
  const other = await authority("Another", true);
  const wallet = W.deviceKey("ES256");
  for (const mode of ["development", "product"]) {
    const id = await K.realmWithWallet("vcm-" + mode.slice(0, 4), mode,
                                       ["vc-alice"]);
    const alice = await K.tokenFor(id, "vc-alice");
    await K.set(id, "oid4vp.expectedDoctype", DOCTYPE);
    await K.set(id, "oid4vp.mdocNamespace", NAMESPACE);
    await K.set(id, "oid4vp.mdocTrustAnchors", by.ca);
    await K.set(id, "oid4vp.requireStatusReference", "own-only");
    await K.api(id, "/verifier-request/select", { claims: ["given_name",
      "family_name", "birthdate"] }, "what the Verifier asks for");
    await taken(id, mode, by, wallet);
    await refusals(id, mode, by, other, wallet);
    await own(id, mode, alice.token);
  }
  log.debug("Leaving test().");
}

new Command()
  .description("Another authority's mdoc at the Verifier, and this realm's " +
               "own once revoked (#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.main(test, FLOOR);
