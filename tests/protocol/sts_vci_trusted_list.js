// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_vci_trusted_list.js
//
// ---------------------------------------------------------------------------
// THE ISSUER'S LIST OF TRUSTED ENTITIES (ETSI TS 119 602) AT
// /oid4vci/trusted-list, AND THE SIZE OF THE KEY A WALLET ENCRYPTS ITS
// CREDENTIAL REQUEST TO, OVER THE WIRE.
//
// D12 (#444): carries over `tests/vc_trusted_list.js`, in throwaway realms:
//
//   1. the list is a compact JWS (application/jwt), ES256, verified with the
//      key of its `x5c` leaf; `x5t#S256` is that leaf's digest, and the
//      chain ends under a certificate that is the Root the list names and is
//      not in the chain;
//   2. it says what the standard asks in its JSON binding: a sequence
//      number, ListIssueDateTime and NextUpdate `oid4vci.trustedListLifetimeH`
//      apart, its own distribution point and pointer, no territory where
//      none is set, and one entity whose Issuance and Revocation services
//      each name the Root;
//   3. it is KEPT: the same bytes, and If-None-Match answers 304;
//   4. it is signed again, with a higher sequence number, when what it says
//      changes: the issuer's name, and `oid4vci.trustedListTerritory`, said
//      of the scheme and of the pointer to it;
//   5. with `oid4vci.trustedListCertificateHeader` at `none` there is no
//      chain to sign it with, and it is not served (503);
//   6. `oid4vci.requestEncryptionKeyBits` is the modulus of the key that a
//      realm made under it publishes in `credential_request_encryption`.
//
// OWNED HERE (local: true).
// ---------------------------------------------------------------------------

const assert = require("assert");
const nodeCrypto = require("crypto");
const HttpStatus = require('../../common/http_status');
const urls = require("./url_match.js");
const kit = require("./oauth_wire_kit.js").kit("sts_vci_trusted_list");
const { log, check, send } = kit;

const PATH = "/oid4vci/trusted-list";
const HOUR_MS = 3600 * 1000;
const LIFE_H = 6;

function part(compact, i) {
  log.debug("Entering part().");
  log.debug("Leaving part().");
  return JSON.parse(Buffer.from(String(compact).split(".")[i], "base64url")
                          .toString("utf8"));
}

// The list as it is served now: the answer, its scheme and its number.
async function listOf(id) {
  log.debug("Entering listOf().");
  const got = await send(kit.rb(id) + PATH);
  assert.strictEqual(got.status, HttpStatus.OK, kit.shown(got));
  const lote = part(got.text, 1).LoTE;
  log.debug("Leaving listOf().");
  return { got: got, lote: lote, scheme: lote.ListAndSchemeInformation,
           number: lote.ListAndSchemeInformation.LoTESequenceNumber };
}

async function partList() {
  log.debug("Entering partList().");
  const id = await kit.realm("vctl", "development",
                             { "oid4vci.trustedListLifetimeH": LIFE_H });
  // A realm made a moment ago may have its keys certified a moment later.
  for (let i = 0; i < 40; i += 1) {
    const early = await send(kit.rb(id) + PATH);
    if (early.status === HttpStatus.OK &&
        part(early.text, 0).alg === "ES256") {
      break;
    }
    await kit.sleep(250);
  }
  const first = await listOf(id);
  const header = part(first.got.text, 0);
  const listUrl = first.scheme.DistributionPoints[0];
  const services = first.lote.TrustedEntitiesList[0].TrustedEntityServices
    .map(function (s) {
      return s.ServiceInformation;
    });
  const rootB64 = services[0].ServiceDigitalIdentity.X509Certificates[0].val;
  const chain = (header.x5c || []).map(function (b64) {
    return new nodeCrypto.X509Certificate(Buffer.from(b64, "base64"));
  });

  check("1. a compact JWS, application/jwt, ES256, verified with the key in " +
        "its x5c leaf", function () {
    assert.match(String(first.got.headers.get("content-type")),
                 /^application\/jwt/);
    assert.strictEqual(header.alg, "ES256");
    const parts = first.got.text.split(".");
    assert.ok(nodeCrypto.verify("sha256",
      Buffer.from(parts[0] + "." + parts[1]),
      { key: chain[0].publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(parts[2], "base64url")));
    assert.strictEqual(header["x5t#S256"], nodeCrypto.createHash("sha256")
      .update(chain[0].raw).digest("base64url"));
  });
  check("1. the chain ends under the Root the list names, which is not in it",
        function () {
    const root = new nodeCrypto.X509Certificate(Buffer.from(rootB64,
                                                            "base64"));
    assert.ok(chain[chain.length - 1].verify(root.publicKey));
    assert.ok(header.x5c.indexOf(rootB64) < 0);
  });
  check("2. its times are the lifetime apart, and it says no territory",
        function () {
    assert.strictEqual(first.scheme.LoTEVersionIdentifier, 1);
    assert.ok(first.number >= 1);
    assert.strictEqual(Date.parse(first.scheme.NextUpdate) -
      Date.parse(first.scheme.ListIssueDateTime), LIFE_H * HOUR_MS);
    assert.strictEqual(first.got.text.indexOf("SchemeTerritory"), -1);
    assert.strictEqual(JSON.stringify(first.lote).indexOf("SchemeTerritory"),
                       -1);
  });
  check("2. it is its own distribution point and pointer, its URIs under " +
        "its URL", function () {
    assert.ok(new URL(listUrl).pathname.endsWith("/realm/" + id + PATH),
              listUrl);
    assert.strictEqual(first.scheme.PointersToOtherLoTE[0].LoTELocation,
                       listUrl);
    assert.ok(urls.isUnder(first.scheme.LoTEType, listUrl + "/"));
  });
  check("2. one entity, whose Issuance and Revocation services name the Root",
        function () {
    assert.strictEqual(first.lote.TrustedEntitiesList.length, 1);
    assert.deepStrictEqual(services.map(function (s) {
      return s.ServiceTypeIdentifier.split("/").pop();
    }), ["Issuance", "Revocation"]);
    services.forEach(function (s) {
      assert.deepStrictEqual(s.ServiceDigitalIdentity.X509Certificates,
                             [{ val: rootB64 }]);
    });
  });

  const again = await listOf(id);
  const etag = String(first.got.headers.get("etag"));
  const same = await send(kit.rb(id) + PATH,
                          { headers: { "If-None-Match": etag } });
  check("3. asked again it is the same signed list, and If-None-Match " +
        "answers 304", function () {
    assert.strictEqual(again.got.text, first.got.text);
    assert.strictEqual(first.got.headers.get("cache-control"), "no-cache");
    assert.strictEqual(same.status, HttpStatus.NOT_MODIFIED);
    assert.strictEqual(same.text, "");
  });

  await kit.set(id, "oid4vci.issuerDisplayName", "Another Issuer Name");
  const named = await listOf(id);
  check("4. another issuer name signs it again with a higher number",
        function () {
    assert.ok(named.number > first.number);
    assert.strictEqual(named.scheme.SchemeOperatorName[0].value,
                       "Another Issuer Name");
  });
  await kit.set(id, "oid4vci.trustedListTerritory", "EU");
  const placed = await listOf(id);
  check("4. a territory signs it again and is said of the scheme and of " +
        "the pointer", function () {
    assert.ok(placed.number > named.number);
    assert.strictEqual(placed.scheme.SchemeTerritory, "EU");
    assert.strictEqual(placed.scheme.PointersToOtherLoTE[0]
      .LoTEQualifiers[0].SchemeTerritory, "EU");
  });

  await kit.set(id, "oid4vci.trustedListCertificateHeader", "none");
  const none = await send(kit.rb(id) + PATH);
  await kit.unset(id, "oid4vci.trustedListCertificateHeader");
  const back = await listOf(id);
  check("5. with no certificate header it is not served, and it is again " +
        "with one", function () {
    assert.strictEqual(none.status, HttpStatus.SERVICE_UNAVAILABLE);
    assert.strictEqual(none.text.indexOf("STS-"), -1);
    assert.strictEqual(back.got.text, placed.got.text);
  });
  log.debug("Leaving partList().");
}

// The modulus, in bits, of the key a realm publishes for requests.
async function requestKeyBits(id) {
  log.debug("Entering requestKeyBits().");
  const origin = new URL(kit.base);
  const url = origin.origin + "/.well-known/openid-credential-issuer" +
    origin.pathname.replace(/\/$/, "") + "/realm/" + id;
  const got = await send(url);
  assert.ok(got.status === HttpStatus.OK && got.json, kit.shown(got));
  const key = got.json.credential_request_encryption.jwks.keys[0];
  assert.strictEqual(key.kty, "RSA");
  log.debug("Leaving requestKeyBits().");
  return Buffer.from(key.n, "base64url").length * 8;
}

async function partKeySize() {
  log.debug("Entering partKeySize().");
  const bits = {};
  for (const size of [2048, 3072]) {
    const id = await kit.realm("vckb" + size, "development",
      { "oid4vci.requestEncryptionKeyBits": size });
    bits[size] = await requestKeyBits(id);
  }
  check("6. a realm's request encryption key has the size set when it was " +
        "made", function () {
    assert.deepStrictEqual(bits, { 2048: 2048, 3072: 3072 });
  });
  log.debug("Leaving partKeySize().");
}

async function main() {
  log.debug("Entering main().");
  await partList();
  await partKeySize();
  assert.ok(kit.count() >= 9, "only " + kit.count() + " checks ran");
  log.info(kit.count() + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving main().");
}

main().catch(function (e) {
  log.error((e && e.stack) || e);
  process.exit(1);
});
