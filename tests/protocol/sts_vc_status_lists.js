// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_vc_status_lists.js
//
// ===========================================================================
// WHAT THE CREDENTIAL ISSUER PUBLISHES ABOUT WHAT IT ISSUED: ITS STATUS LISTS
// AND ITS LIST OF TRUSTED ENTITIES.
//
// D12 (#444): what `tests/vc_status_list.js` and `tests/vc_trusted_list.js`
// hold that a running service can show, in a development and a product realm,
// the lists read by this file's own decoding:
//
//   1. the Token Status List as a JWT and, by `Accept`, a CWT, its signature
//      against the realm's published key, its caching and its aggregation; a
//      historical request (STS-VC-0077) and an unknown purpose (0078)
//      refused; the Bitstring Status List credential of each purpose;
//   2. the reference in every format: a `status` claim, two
//      `credentialStatus` entries, or both;
//   3. a revocation and a suspension, each in its own list, and the Verifier
//      refusing the credential a verification is shown (STS-VC-0072);
//   4. a trusted foreign issuer's own list, fetched and kept for its time;
//      its bit honoured; and none that can be fetched is a refusal;
//   5. the trusted list (ETSI TS 119 602): signed by a chain that ends under
//      a Root it does not carry and names as the anchor, kept, and numbered
//      again when what it says changes.
//
// `sts_oid4vp_status_reference.js` holds the credential that names no status.
//
// OWNED HERE (local: true). Its realms are left standing.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const zlib = require("zlib");
const { Command, Option } = require("commander");
const HttpStatus = require('../../common/http_status');
const testCa = require("./outbound_test_ca.js");
const mdoc = require("./mdoc_wallet_kit.js");
const K = require("./vc_wire_kit.js").vcKit("sts_vc_status_lists");

const { log, check } = K;
const LIST = "/oid4vci/status-lists/1";
const BITSTRING = "/oid4vci/status-lists/bitstring/";
const COSE_SIGN1 = 18;
const MINIMUM_ENTRIES = 131072;
const FOREIGN_INDEX = 7;
const FLOOR = 42;

// The two bits of `index` (draft-ietf-oauth-status-list section 4.1: the
// least significant bits of a byte first).
function tokenStatus(claims, index) {
  log.debug("Entering tokenStatus().");
  const bytes = zlib.inflateSync(Buffer.from(claims.status_list.lst,
                                             "base64url"));
  const bits = claims.status_list.bits;
  const perByte = 8 / bits;
  log.debug("Leaving tokenStatus().");
  return (bytes[Math.floor(index / perByte)] >>
          ((index % perByte) * bits)) & ((1 << bits) - 1);
}

// A Bitstring Status List's bytes, and one entry (the most significant bit
// of a byte first).
function bitstring(answer) {
  log.debug("Entering bitstring().");
  const encoded = K.decode(answer.text).payload.credentialSubject.encodedList;
  assert.strictEqual(encoded[0], "u", encoded.slice(0, 8));
  log.debug("Leaving bitstring().");
  return zlib.gunzipSync(Buffer.from(encoded.slice(1), "base64url"));
}

function bitAt(bytes, index) {
  log.debug("Entering bitAt().");
  log.debug("Leaving bitAt().");
  return (bytes[index >> 3] >> (7 - (index & 7))) & 1;
}

function get(id, path, headers) {
  log.debug("Entering get(). " + path);
  log.debug("Leaving get().");
  return K.send(K.rb(id) + path, { headers: headers || {} });
}

async function publishedKeyVerifies(id, jws) {
  log.debug("Entering publishedKeyVerifies().");
  const read = K.decode(jws);
  const keys = (await get(id, "/oauth2/jwks")).json.keys;
  const jwk = keys.find(function (one) {
    return one.kid === read.header.kid;
  });
  assert.ok(jwk, "no published key " + read.header.kid);
  const input = Buffer.from(read.parts[0] + "." + read.parts[1]);
  const key = nodeCrypto.createPublicKey({ key: jwk, format: "jwk" });
  const options = jwk.kty === "EC" ? { key: key, dsaEncoding: "ieee-p1363" }
    : (/^PS/.test(read.header.alg) ? { key: key,
        padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING } : key);
  log.debug("Leaving publishedKeyVerifies().");
  return nodeCrypto.verify("sha" + read.header.alg.slice(2), input, options,
                           Buffer.from(read.parts[2], "base64url"));
}

async function lists(id, mode) {
  log.debug("Entering lists().");
  log.info("=== 1. the lists, " + mode + " ===");
  const uri = K.rb(id) + LIST;
  const jwt = await get(id, LIST);
  const read = K.decode(jwt.text);
  const verifies = await publishedKeyVerifies(id, jwt.text);
  check(mode + ": the Token Status List is a statuslist+jwt under its own " +
        "URI, two bits a credential, by the realm's published key",
        function () {
    assert.strictEqual(jwt.status, HttpStatus.OK, K.shown(jwt));
    assert.ok(/^application\/statuslist\+jwt/
      .test(jwt.headers.get("content-type")));
    assert.strictEqual(read.header.typ, "statuslist+jwt");
    assert.strictEqual(read.payload.sub, uri);
    assert.strictEqual(read.payload.status_list.bits, 2);
    assert.ok(read.payload.exp > read.payload.iat);
    assert.ok(verifies);
  });
  check(mode + ": it is kept for the time it names, by the form asked for",
        function () {
    assert.strictEqual(jwt.headers.get("cache-control"),
                       "max-age=" + read.payload.ttl);
    assert.ok(/\bAccept\b/i.test(jwt.headers.get("vary") || ""),
              jwt.headers.get("vary"));
  });
  const cwt = await fetch(uri, { headers: {
    accept: "application/statuslist+cwt" } });
  const cose = mdoc.decode(Buffer.from(await cwt.arrayBuffer()));
  check(mode + ": asked for as a CWT it is a tagged COSE_Sign1",
        function () {
    assert.ok(/^application\/statuslist\+cwt/
      .test(cwt.headers.get("content-type")));
    assert.strictEqual(cose.tag, COSE_SIGN1);
    assert.strictEqual(cose.value.length, 4);
  });
  const all = await get(id, "/oid4vci/status-lists");
  check(mode + ": the aggregation names the realm's one list", function () {
    assert.deepStrictEqual(all.json.status_lists, [uri]);
  });
  const refusals = [["a historical request", "STS-VC-0077",
                     LIST + "?time=1686925000", HttpStatus.NOT_IMPLEMENTED],
                    ["a purpose nobody publishes", "STS-VC-0078",
                     BITSTRING + "nonsense", HttpStatus.NOT_FOUND]];
  for (const one of refusals) {
    const r = await K.coded(id, one[1], function () {
      return get(id, one[2]);
    });
    check(mode + ": " + one[0] + " is refused", function () {
      assert.strictEqual(r.answer.status, one[3], K.shown(r.answer));
      assert.ok(r.rose > 0, "no row carries " + one[1]);
    });
  }
  for (const purpose of ["revocation", "suspension"]) {
    const answer = await get(id, BITSTRING + purpose);
    const vc = K.decode(answer.text).payload;
    check(mode + ": the " + purpose + " list is a credential of at least " +
          "131,072 entries", function () {
      assert.ok(/^application\/vc\+jwt/
        .test(answer.headers.get("content-type")));
      assert.ok(vc.type.indexOf("BitstringStatusListCredential") >= 0);
      assert.strictEqual(vc.credentialSubject.type, "BitstringStatusList");
      assert.strictEqual(vc.credentialSubject.statusPurpose, purpose);
      assert.ok(bitstring(answer).length * 8 >= MINIMUM_ENTRIES);
    });
  }
  log.debug("Leaving lists().");
}

async function references(id, mode, token) {
  log.debug("Entering references().");
  log.info("=== 2. the reference, " + mode + " ===");
  const uri = K.rb(id) + LIST;
  const purposes = function (entries) {
    return entries.map(function (one) {
      assert.strictEqual(one.type, "BitstringStatusListEntry");
      assert.strictEqual(one.statusListCredential,
                         K.rb(id) + BITSTRING + one.statusPurpose);
      assert.ok(/^\d+$/.test(one.statusListIndex));
      return one.statusPurpose;
    });
  };
  const sd = await K.held(id, token);
  const sdRef = K.decode(sd.credential.split("~")[0]).payload.status
    .status_list;
  const jwt = await K.held(id, token, { format: "jwt_vc_json" });
  const jwtClaims = K.decode(jwt.credential).payload;
  const ldp = await K.issue(id, token, K.holderKey(), {
    format: "ldp_vc" });
  check(mode + ": an SD-JWT VC names the list and its index in the clear",
        function () {
    assert.strictEqual(typeof sdRef.idx, "number");
    assert.strictEqual(sdRef.uri, uri);
  });
  check(mode + ": a jwt_vc_json names it both ways, at one index",
        function () {
    assert.strictEqual(jwtClaims.status.status_list.uri, uri);
    assert.deepStrictEqual(purposes(jwtClaims.vc.credentialStatus),
                           ["revocation", "suspension"]);
    assert.strictEqual(Number(jwtClaims.vc.credentialStatus[0]
      .statusListIndex), jwtClaims.status.status_list.idx);
  });
  check(mode + ": an ldp_vc names the two bitstring lists", function () {
    assert.ok(ldp.credential, K.shown(ldp.answer));
    assert.deepStrictEqual(purposes(ldp.credential.credentialStatus),
                           ["revocation", "suspension"]);
  });
  log.debug("Leaving references().");
  return { sd: sd, sdIdx: sdRef.idx, jwt: jwt,
           jwtIdx: jwtClaims.status.status_list.idx };
}

async function flipped(id, mode, held) {
  log.debug("Entering flipped().");
  log.info("=== 3. a status set, " + mode + " ===");
  await K.api(id, "/verifier-request/select", { claims: [] },
              "the Verifier asks for no claim");
  const good = [await K.verified(id, held.sd), await K.verified(id, held.jwt)];
  check(mode + ": a verification takes both while they are valid",
        function () {
    good.forEach(function (r) {
      assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    });
  });
  const before = K.decode((await get(id, LIST)).text).payload;
  await K.api(id, "/vc-status/revoke", { idx: held.sdIdx }, "revoked one");
  await K.api(id, "/vc-status/suspend", { idx: held.jwtIdx },
              "suspended the other");
  const after = K.decode((await get(id, LIST)).text).payload;
  const revocation = bitstring(await get(id, BITSTRING + "revocation"));
  const suspension = bitstring(await get(id, BITSTRING + "suspension"));
  check(mode + ": the Token Status List says INVALID and SUSPENDED where it " +
        "said VALID", function () {
    assert.deepStrictEqual([tokenStatus(before, held.sdIdx),
      tokenStatus(before, held.jwtIdx), tokenStatus(after, held.sdIdx),
      tokenStatus(after, held.jwtIdx)], [0, 0, 1, 2]);
  });
  check(mode + ": and each bitstring list the one of its own purpose",
        function () {
    assert.deepStrictEqual([bitAt(revocation, held.sdIdx),
      bitAt(revocation, held.jwtIdx), bitAt(suspension, held.sdIdx),
      bitAt(suspension, held.jwtIdx)], [1, 0, 0, 1]);
  });
  for (const one of [held.sd, held.jwt]) {
    const r = await K.coded(id, "STS-VC-0072", function () {
      return K.verified(id, one);
    });
    check(mode + ", " + one.format + ": a verification refuses it now",
          function () {
      assert.strictEqual(r.answer.status, HttpStatus.BAD_REQUEST,
                         K.shown(r.answer));
      assert.ok(r.rose > 0, "no row carries STS-VC-0072");
    });
  }
  log.debug("Leaving flipped().");
}

// In development alone: the list is served by this file, over plain HTTP.
async function foreign(id, vct) {
  log.debug("Entering foreign().");
  log.info("=== 4. a trusted foreign issuer's list ===");
  const partner = await testCa.selfSignedCertificate("vc-issuer.example");
  const by = { privateKey: partner.key };
  let value = 0;
  const ways = {};
  const server = await K.listener(ways);
  ["/one", "/two"].forEach(function (path) {
    ways[path] = function (req, res) {
      log.debug("Entering a status list route.");
      const bytes = Buffer.alloc(16);
      bytes[FOREIGN_INDEX >> 2] = value << ((FOREIGN_INDEX & 3) * 2);
      res.writeHead(HttpStatus.OK,
                    { "content-type": "application/statuslist+jwt" });
      res.end(K.jws("RS256", { typ: "statuslist+jwt" }, {
        sub: server.origin + path, iat: K.now(), exp: K.now() + 600, ttl: 300,
        status_list: { bits: 2, lst: zlib.deflateSync(bytes)
          .toString("base64url") } }, by));
      log.debug("Leaving a status list route.");
    };
  });
  await K.set(id, "oid4vp.trustedIssuerCertificates", partner.cert);
  await K.set(id, "federation.outboundAllowHttp", true);
  const key = K.holderKey();
  const naming = function (path) {
    log.debug("Entering naming(). " + path);
    log.debug("Leaving naming().");
    return { format: "dc+sd-jwt", key: key, credential: K.jws("RS256",
      { typ: "dc+sd-jwt" }, { iss: "https://vc-issuer.example", vct: vct,
        sub: "urn:uuid:somebody-elsewhere", cnf: { jwk: key.jwk },
        nbf: K.now() - 5, exp: K.now() + 600, _sd_alg: "sha-256", _sd: [],
        status: { status_list: { idx: FOREIGN_INDEX,
                                 uri: server.origin + path } } }, by) + "~" };
  };
  try {
    const first = await K.verified(id, naming("/one"));
    const again = await K.verified(id, naming("/one"));
    check("its credential is taken once its list was fetched and says " +
          "VALID, and the list is kept for its time", function () {
      assert.strictEqual(first.status, HttpStatus.OK, K.shown(first));
      assert.strictEqual(again.status, HttpStatus.OK, K.shown(again));
      assert.deepStrictEqual(server.hits, ["/one"]);
    });
    value = 1;
    const revoked = await K.coded(id, "STS-VC-0072", function () {
      return K.verified(id, naming("/two"));
    });
    check("one its list calls INVALID is refused", function () {
      assert.strictEqual(revoked.answer.status, HttpStatus.BAD_REQUEST);
      assert.ok(/INVALID/.test(revoked.answer.text), revoked.answer.text);
      assert.ok(revoked.rose > 0, "no row carries STS-VC-0072");
    });
    const gone = await K.verified(id, naming("/none"));
    check("and so is one whose list cannot be had", function () {
      assert.strictEqual(gone.status, HttpStatus.BAD_REQUEST);
      assert.ok(/no statement about its status/.test(gone.text), gone.text);
    });
  } finally {
    server.close();
    await K.unset(id, "federation.outboundAllowHttp");
    await K.unset(id, "oid4vp.trustedIssuerCertificates");
  }
  log.debug("Leaving foreign().");
}

async function trustedList(id, mode) {
  log.debug("Entering trustedList().");
  log.info("=== 5. the trusted list, " + mode + " ===");
  const path = "/oid4vci/trusted-list";
  const uri = K.rb(id) + path;
  const got = await get(id, path);
  assert.strictEqual(got.status, HttpStatus.OK, K.shown(got));
  const read = K.decode(got.text);
  const chain = read.header.x5c.map(function (one) {
    return new nodeCrypto.X509Certificate(Buffer.from(one, "base64"));
  });
  const lote = read.payload.LoTE;
  const scheme = lote.ListAndSchemeInformation;
  const services = lote.TrustedEntitiesList[0].TrustedEntityServices
    .map(function (one) {
      return one.ServiceInformation;
    });
  const anchors = services.map(function (one) {
    const held = one.ServiceDigitalIdentity.X509Certificates;
    assert.strictEqual(held.length, 1);
    return held[0].val;
  });
  const root = new nodeCrypto.X509Certificate(Buffer.from(anchors[0],
                                                          "base64"));
  check(mode + ": it is signed ES256 by a chain ending under the Root it " +
        "names, which it does not carry", function () {
    assert.ok(/^application\/jwt/.test(got.headers.get("content-type")));
    assert.strictEqual(read.header.alg, "ES256");
    assert.ok(nodeCrypto.verify("sha256",
      Buffer.from(read.parts[0] + "." + read.parts[1]),
      { key: chain[0].publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(read.parts[2], "base64url")));
    assert.strictEqual(read.header["x5t#S256"], nodeCrypto
      .createHash("sha256").update(chain[0].raw).digest("base64url"));
    chain.forEach(function (one, at) {
      assert.ok(one.verify((chain[at + 1] || root).publicKey), "link " + at);
    });
    assert.ok(read.header.x5c.indexOf(anchors[0]) < 0);
    assert.ok(root.verify(root.publicKey));
  });
  check(mode + ": it says where it is, until when, and one entity whose " +
        "Issuance and Revocation both end under that Root", function () {
    assert.strictEqual(scheme.LoTEVersionIdentifier, 1);
    assert.deepStrictEqual(scheme.DistributionPoints, [uri]);
    assert.strictEqual(scheme.PointersToOtherLoTE[0].LoTELocation, uri);
    assert.strictEqual(Date.parse(scheme.NextUpdate) -
                       Date.parse(scheme.ListIssueDateTime), 86400000);
    assert.strictEqual(lote.TrustedEntitiesList.length, 1);
    assert.deepStrictEqual(services.map(function (one) {
      return one.ServiceTypeIdentifier.split("/").pop();
    }), ["Issuance", "Revocation"]);
    assert.strictEqual(anchors[0], anchors[1]);
  });
  const again = await get(id, path);
  const unchanged = await get(id, path,
                              { "if-none-match": got.headers.get("etag") });
  check(mode + ": it is kept, and answered 304 to who has it", function () {
    assert.strictEqual(again.text, got.text);
    assert.strictEqual(unchanged.status, HttpStatus.NOT_MODIFIED);
  });
  await K.set(id, "oid4vci.issuerDisplayName", "Another Issuer Name");
  const renamed = K.decode((await get(id, path)).text).payload.LoTE
    .ListAndSchemeInformation;
  check(mode + ": what it says changing numbers it again", function () {
    assert.strictEqual(renamed.LoTESequenceNumber,
                       scheme.LoTESequenceNumber + 1);
    assert.strictEqual(renamed.SchemeOperatorName[0].value,
                       "Another Issuer Name");
  });
  await K.unset(id, "oid4vci.issuerDisplayName");
  await K.set(id, "oid4vci.trustedListCertificateHeader", "none");
  const none = await get(id, path);
  await K.unset(id, "oid4vci.trustedListCertificateHeader");
  check(mode + ": with no certificate header to sign it with, it is not " +
        "served", function () {
    assert.strictEqual(none.status, HttpStatus.SERVICE_UNAVAILABLE);
  });
  log.debug("Leaving trustedList().");
}

async function test() {
  log.debug("Entering test().");
  for (const mode of ["development", "product"]) {
    const id = await K.realmWithWallet("vcs-" + mode.slice(0, 4), mode,
                                       ["vc-alice"]);
    const alice = await K.tokenFor(id, "vc-alice");
    await lists(id, mode);
    const held = await references(id, mode, alice.token);
    await flipped(id, mode, held);
    if (mode === "development") {
      await foreign(id, K.decode(held.sd.credential.split("~")[0]).payload
        .vct);
    }
    await trustedList(id, mode);
  }
  log.debug("Leaving test().");
}

new Command()
  .description("The issuer's status lists and its trusted list (#444).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

K.main(test, FLOOR);
