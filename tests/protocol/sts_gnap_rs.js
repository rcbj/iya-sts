// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_gnap_rs.js
//
// ---------------------------------------------------------------------------
// GNAP RESOURCE SERVER CONNECTIONS (RFC 9767) AGAINST A RUNNING SERVICE: THE
// FIVE TOKEN FORMATS, CHECKED BY CODE THAT IS NOT THE SERVICE'S; INTROSPECTION,
// ACTIVE AND EVERY WAY OF BEING INACTIVE; RESOURCE SET REGISTRATION; TOKEN
// DERIVATION AND THE ACTOR CHAIN A DERIVED TOKEN CARRIES IN EVERY FORMAT; AND
// A KEY PROVED BY MUTUAL TLS.
//
// `sts_gnap_core.js` drives the client instance's half of RFC 9635. This is the
// other party: a resource server with a key of its own, registered on an
// application entry the way an operator would register one, which registers a
// resource set, receives tokens issued for it, introspects them, and derives a
// downstream token from one.
//
// **EACH FORMAT IS CHECKED BY THIS FILE, NOT BY ASKING THE SERVICE.** Asking
// introspection whether a token is good proves the authorization server agrees
// with itself. So:
//
//   jwt-signed     the JWS verified against /oauth2/jwks with node's crypto, and
//                  `cnf.jkt` recomputed from the client's JWK by RFC 7638
//   jwt-encrypted  the JWE opened with THIS FILE'S private key (RSA-OAEP-256 +
//                  A256GCM, written out here), then the inner JWS as above
//   macaroon       the V2 binary format decoded here and the HMAC-SHA256 chain
//                  recomputed from the root key on the resource server's entry
//   biscuit        the protobuf walked here and the authority block's Ed25519
//                  signature verified against the published root key, and the
//                  proof's next secret shown to be the next key's private half
//   zcap           eddsa-jcs-2022, which this job names (#3753: the shipped
//                  default is mldsa44-jcs-2024, and this file verifies
//                  Ed25519 with node's crypto): the verification method
//                  resolved through the published controller document to a
//                  Multikey that is the published Ed25519 key, then the
//                  Data Integrity proof verified HERE —
//                  RFC 8785 written out below, SHA-256 of the proof
//                  configuration and of the capability, and node's Ed25519.
//                  Until 2026-09-22 the proof was Ed25519Signature2020, which
//                  needs RDF dataset canonicalization this file does not
//                  carry, so its signature was the service's word; with a
//                  JCS suite none of the five formats is.
//
// **SEEING A REVOCATION WITHOUT INTROSPECTION (#432, section 8)** is checked
// the same way: the access-token Status List Token is fetched from the URI
// the JWT names, its JWS verified against /oauth2/jwks here, its ZLIB list
// inflated here and the token's bit read here (index 0 in the least
// significant bit, draft-ietf-oauth-status-list section 4.1); and a biscuit's
// revocation identifier is computed here — the authority block's signature,
// hex — before it is looked for on /gnap/biscuit/revocations.
//
// **THE RESOURCE SERVER A TOKEN IS PRESENTED AT IS THE TEST PEER'S (#586)**,
// in every mode — the demonstration one was deleted by #593. It
// is registered in the realm as an ordinary GNAP resource server
// (`gnap_flow.js`, `peer: true`), judges every token by RFC 9767
// introspection and checks the key proof itself; section 6's mutual-TLS
// calls go to its TLS listener. What it made of each presentation is read
// back from it where it matters (the jwt-encrypted token it was handed).
// A run with no peer — an AWS target — reports this job SKIPPED
// (`testPeer` in MANIFEST.js).
//
// Everything runs in a THROWAWAY TRUST REALM that is left behind.
//
// OWNED HERE (local: true): GNAP exists in this repository and nowhere else.
// ---------------------------------------------------------------------------

const assert = require("assert");
const nodeCrypto = require("crypto");
const { Command, Option } = require("commander");
const { usernameFor } = require("./random_username.js");
const gnap = require("./gnap_client.js");
const serviceTrust = require("../tools/service_trust.js");
const flowLib = require("./gnap_flow.js");
const testPeer = require("./test_peer.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_gnap_rs",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is empty: ' +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const h = flowLib.harness({
  base: base,
  realm: usernameFor("gnaprs").replace(/[^a-z0-9-]/g, "").slice(0, 30),
  password: "gnap-rs-Passw0rd!-" + String(Date.now()).slice(-6),
  log: log,
  // The resource server tokens are presented at is the test peer's (#586).
  peer: true
});
const check = h.check;
const OWNER = usernameFor("gnap-rs-owner");
const FORMATS = ["jwt-signed", "jwt-encrypted", "macaroon", "biscuit", "zcap"];

// ---------------------------------------------------------------------------
// INDEPENDENT VERIFIERS.
// ---------------------------------------------------------------------------
function b64json(segment) {
  log.debug("Entering b64json().");
  log.debug("Leaving b64json().");
  return JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
}

function verifyJws(compact, jwks) {
  log.debug("Entering verifyJws().");
  const parts = String(compact).split(".");
  assert.strictEqual(parts.length, 3, "a JWS compact serialization has three " +
                                      "parts");
  const header = b64json(parts[0]);
  const jwk =
      jwks.keys.filter(function (k) { return k.kid === header.kid; })[0];
  assert.ok(jwk, "the JWS kid " + header.kid + " is in the published JWKS");
  const hash = "sha" + String(header.alg).slice(2);
  const signed = Buffer.from(parts[0] + "." + parts[1]);
  const signature = Buffer.from(parts[2], "base64url");
  const key = nodeCrypto.createPublicKey({ key: jwk, format: "jwk" });
  let good;
  if (/^PS/.test(header.alg)) {
    good = nodeCrypto.verify(hash, signed,
                             { key: key, padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING,
                                             saltLength: nodeCrypto.constants.RSA_PSS_SALTLEN_DIGEST }, signature);
  } else if (/^ES/.test(header.alg)) {
    good = nodeCrypto.verify(hash, signed,
                             { key: key, dsaEncoding: "ieee-p1363" },
                             signature);
  } else {
    good = nodeCrypto.verify(hash, signed, key, signature);
  }
  assert.ok(good,
            "the JWS signature verifies against the JWKS (" + header.alg + ")");
  log.debug("Leaving verifyJws().");
  return { header: header, claims: b64json(parts[1]) };
}

// RFC 7638: the required members in lexicographic order, no whitespace.
function jwkThumbprint(jwk) {
  log.debug("Entering jwkThumbprint().");
  const members = { EC: ["crv", "kty", "x", "y"], RSA: ["e", "kty", "n"],
                    OKP: ["crv", "kty", "x"] }[jwk.kty];
  const canonical = "{" +
                    members.map(function (m) {
                      return JSON.stringify(m) + ":" + JSON.stringify(jwk[m]);
                    })
    .join(",") + "}";
  log.debug("Leaving jwkThumbprint().");
  return gnap.b64u(gnap.sha("sha256", Buffer.from(canonical)));
}

// RFC 7516 compact, RSA-OAEP-256 key wrap, AES-GCM content encryption.
function openJwe(compact, privateKey) {
  log.debug("Entering openJwe().");
  const parts = String(compact).split(".");
  assert.strictEqual(parts.length, 5, "a JWE compact serialization has five " +
                                      "parts");
  const header = b64json(parts[0]);
  assert.strictEqual(header.alg, "RSA-OAEP-256", "encrypted to the resource " +
                                                 "server's RSA key");
  const cek = nodeCrypto.privateDecrypt({ key: privateKey, oaepHash: "sha256",
                                         padding: nodeCrypto.constants.RSA_PKCS1_OAEP_PADDING },
                                       Buffer.from(parts[1], "base64url"));
  const bits = { A128GCM: 128, A192GCM: 192, A256GCM: 256 }[header.enc];
  assert.ok(bits, "a GCM content encryption: " + header.enc);
  const decipher = nodeCrypto.createDecipheriv("aes-" + bits + "-gcm", cek,
                                               Buffer.from(parts[2],
                                                           "base64url"));
  decipher.setAAD(Buffer.from(parts[0], "ascii"));
  decipher.setAuthTag(Buffer.from(parts[4], "base64url"));
  const plain = Buffer.concat([decipher.update(Buffer.from(parts[3],
                                                           "base64url")),
                               decipher.final()]);
  log.debug("Leaving openJwe().");
  return { header: header, plaintext: plain.toString("utf8") };
}

function uvarint(buf, at) {
  log.debug("Entering uvarint().");
  let value = 0;
  let shift = 0;
  let i = at;
  let byte;
  do {
    byte = buf[i++];
    value += (byte & 0x7f) * Math.pow(2, shift);
    shift += 7;
  } while (byte & 0x80);
  log.debug("Leaving uvarint().");
  return { value: value, next: i };
}

// libmacaroons' V2 binary format: a version byte, then fields of
// (type varint, length varint, bytes) with an EOS field (type 0, no length)
// closing the header, each caveat and the caveat list.
function decodeMacaroonV2(bytes) {
  log.debug("Entering decodeMacaroonV2().");
  assert.strictEqual(bytes[0], 2,
                     "a V2 macaroon starts with the version byte 2");
  let i = 1;
  function field() {
    log.debug("Entering field().");
    const type = uvarint(bytes, i);
    i = type.next;
    if (type.value === 0) {
      log.debug("Leaving field().");
      return { type: 0 };
    }
    const length = uvarint(bytes, i);
    const data = bytes.slice(length.next, length.next + length.value);
    i = length.next + length.value;
    log.debug("Leaving field().");
    return { type: type.value, data: data };
  }
  const out = { location: null, identifier: null, caveats: [],
                signature: null };
  let f = field();
  while (f.type !== 0) {
    if (f.type === 1) { out.location = f.data.toString("utf8"); }
    if (f.type === 2) { out.identifier = f.data; }
    f = field();
  }
  for (;;) {
    f = field();
    if (f.type === 0) {
      break;
    }
    const caveat = { identifier: null, vid: null };
    while (f.type !== 0) {
      if (f.type === 2) { caveat.identifier = f.data; }
      if (f.type === 4) { caveat.vid = f.data; }
      f = field();
    }
    out.caveats.push(caveat);
  }
  f = field();
  assert.strictEqual(f.type, 6, "the signature field follows the caveats");
  out.signature = f.data;
  log.debug("Leaving decodeMacaroonV2().");
  return out;
}

function hmac(key, data) {
  log.debug("Entering hmac().");
  log.debug("Leaving hmac().");
  return nodeCrypto.createHmac("sha256", key).update(data).digest();
}

// The libmacaroons chain: the root key is first turned into a signing key with
// the fixed generator string, then each first-party caveat re-keys the MAC.
function macaroonSignature(rootKey, decoded) {
  log.debug("Entering macaroonSignature().");
  let sig = hmac(hmac(Buffer.from("macaroons-key-generator"), rootKey),
                 decoded.identifier);
  decoded.caveats.forEach(function (caveat) {
    assert.ok(!caveat.vid, "only first-party caveats are minted");
    sig = hmac(sig, caveat.identifier);
  });
  log.debug("Leaving macaroonSignature().");
  return sig;
}

// A protobuf message as [fieldNumber, bytes|varint] pairs.
function protoFields(buf) {
  log.debug("Entering protoFields().");
  const out = [];
  let i = 0;
  while (i < buf.length) {
    const key = uvarint(buf, i);
    i = key.next;
    const number = Math.floor(key.value / 8);
    const wire = key.value & 7;
    if (wire === 2) {
      const length = uvarint(buf, i);
      out.push([number, buf.slice(length.next, length.next + length.value)]);
      i = length.next + length.value;
    } else if (wire === 0) {
      const v = uvarint(buf, i);
      out.push([number, v.value]);
      i = v.next;
    } else {
      throw new Error("unexpected protobuf wire type " + wire);
    }
  }
  log.debug("Leaving protoFields().");
  return out;
}

function protoOne(fields, number) {
  log.debug("Entering protoOne().");
  const hit = fields.filter(function (f) { return f[0] === number; })[0];
  log.debug("Leaving protoOne().");
  return hit ? hit[1] : undefined;
}

function ed25519PublicFromRaw(raw) {
  log.debug("Entering ed25519PublicFromRaw().");
  log.debug("Leaving ed25519PublicFromRaw().");
  return nodeCrypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519",
                                             x: gnap.b64u(raw) },
                                      format: "jwk" });
}

// Biscuit: Biscuit{authority=2 SignedBlock, proof=4}; SignedBlock{block=1,
// nextKey=2 PublicKey{algorithm=1, key=2}, signature=3, version=5};
// Proof{nextSecret=1}. A version 0 signature (what biscuit-wasm wrote) covers
// block || algorithm (u32 LE) || nextKey.key; a version 1 signature (what the
// service's own engine writes since #2413) covers the same three fields, each
// behind its tag: "\0BLOCK\0\0VERSION\0" le32(1) "\0PAYLOAD\0" block
// "\0ALGORITHM\0" le32(alg) "\0NEXTKEY\0" key. The authority block has no
// previous signature and no external one, so no other tag is in its payload.
function biscuitTag(name) {
  log.debug("Entering biscuitTag().");
  log.debug("Leaving biscuitTag().");
  return Buffer.from("\0" + name + "\0", "latin1");
}

function biscuitAuthorityPayload(version, block, le, nextPublic) {
  log.debug("Entering biscuitAuthorityPayload().");
  if (!version) {
    log.debug("Leaving biscuitAuthorityPayload().");
    return Buffer.concat([block, le, nextPublic]);
  }
  const one = Buffer.alloc(4);
  one.writeUInt32LE(1);
  log.debug("Leaving biscuitAuthorityPayload().");
  return Buffer.concat([biscuitTag("BLOCK"), biscuitTag("VERSION"), one,
                        biscuitTag("PAYLOAD"), block,
                        biscuitTag("ALGORITHM"), le,
                        biscuitTag("NEXTKEY"), nextPublic]);
}

function verifyBiscuit(value, rootRaw) {
  log.debug("Entering verifyBiscuit().");
  const top = protoFields(Buffer.from(value, "base64url"));
  const authority = protoFields(protoOne(top, 2));
  const block = protoOne(authority, 1);
  const nextKey = protoFields(protoOne(authority, 2));
  const algorithm = protoOne(nextKey, 1) || 0;
  const nextPublic = protoOne(nextKey, 2);
  const signature = protoOne(authority, 3);
  const version = protoOne(authority, 5) || 0;
  const le = Buffer.alloc(4);
  le.writeUInt32LE(algorithm);
  const good = nodeCrypto.verify(null,
                                 biscuitAuthorityPayload(version, block, le,
                                                         nextPublic),
                                 ed25519PublicFromRaw(rootRaw),
                                 signature);
  const proof = protoFields(protoOne(top, 4));
  const nextSecret = protoOne(proof, 1);
  let proofMatches = false;
  if (nextSecret) {
    const derived = nodeCrypto.createPrivateKey({ key: Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"), nextSecret]),
                                                  format: "der",
                                                  type: "pkcs8" });
    const pub = nodeCrypto.createPublicKey(derived).export({ format: "jwk" }).x;
    proofMatches = pub === gnap.b64u(nextPublic);
  }
  log.debug("Leaving verifyBiscuit().");
  return { signatureVerifies: good, proofMatches: proofMatches,
           algorithm: algorithm, block: block,
           // The authority block's revocation identifier (#432): a biscuit
           // names each block by the signature that sealed it.
           revocationId: Buffer.from(signature).toString("hex"),
           blocks: top.filter(function (f) { return f[0] === 3; }).length };
}

// RFC 8785, the JSON Canonicalization Scheme: members sorted by UTF-16 code
// unit (what Array.prototype.sort() compares), every primitive as
// JSON.stringify() writes it — the RFC adopts ECMAScript's serialisation of
// strings and numbers.
function jcs(value) {
  log.debug("Entering jcs().");
  let out;
  if (value === null || typeof value !== "object") {
    out = JSON.stringify(value);
  } else if (Array.isArray(value)) {
    out = "[" + value.map(jcs).join(",") + "]";
  } else {
    out = "{" + Object.keys(value).sort().map(function (k) {
      return JSON.stringify(k) + ":" + jcs(value[k]);
    }).join(",") + "}";
  }
  log.debug("Leaving jcs().");
  return out;
}

// W3C Data Integrity EdDSA Cryptosuites v1.0, section 3.3.2 (eddsa-jcs-2022):
// the proof's @context is the document's, hashData is SHA-256(JCS(proof
// configuration)) || SHA-256(JCS(document without proof)), and the proof
// value is a base58-btc Ed25519 signature over it.
function verifyEddsaJcs(cap, publicRaw) {
  log.debug("Entering verifyEddsaJcs().");
  const proof = cap.proof;
  const unsecured = Object.assign({}, cap);
  delete unsecured.proof;
  const config = Object.assign({}, proof);
  delete config.proofValue;
  assert.strictEqual(jcs(config["@context"]), jcs(cap["@context"]),
                     "the proof carries the capability's @context");
  const sha = function (text) {
    return nodeCrypto.createHash("sha256").update(text, "utf8").digest();
  };
  const hashData = Buffer.concat([sha(jcs(config)), sha(jcs(unsecured))]);
  assert.ok(/^z/.test(proof.proofValue), "a base58-btc proof value");
  const signature = base58btc(String(proof.proofValue).slice(1));
  assert.strictEqual(signature.length, 64, "a 64-byte Ed25519 signature");
  const key = nodeCrypto.createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: gnap.b64u(publicRaw) },
    format: "jwk" });
  const good = nodeCrypto.verify(null, hashData, key, signature);
  log.debug("Leaving verifyEddsaJcs(). " + good);
  return good;
}

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58btc(text) {
  log.debug("Entering base58btc().");
  let n = 0n;
  for (const c of text) {
    const i = BASE58.indexOf(c);
    assert.ok(i >= 0, "a base58btc character");
    n = n * 58n + BigInt(i);
  }
  let hex = n.toString(16);
  if (hex.length % 2) { hex = "0" + hex; }
  let bytes = Buffer.from(hex, "hex");
  let zeros = 0;
  while (text[zeros] === "1") { zeros++; }
  log.debug("Leaving base58btc().");
  return Buffer.concat([Buffer.alloc(zeros), bytes]);
}

// ---------------------------------------------------------------------------
// A RESOURCE SERVER CALL: a signed POST from the RS's own key.
// ---------------------------------------------------------------------------
function introspect(rs, token, extra) {
  log.debug("Entering introspect().");
  log.debug("Leaving introspect().");
  return rs.send("POST", h.realmBase + "/gnap/introspect", {
    json: Object.assign({ access_token: token,
                          resource_server: { key: rs.keyObject() } },
                        extra || {}) });
}

// ---------------------------------------------------------------------------
// THE ACCESS-TOKEN STATUS LIST, READ BY THIS FILE (#432). `ref` is a JWT's
// `status.status_list`. Answers the token's bit, after checking the list as
// section 8.3 asks: its own JWS against the JWKS, `typ`, `sub` equal to the
// reference's `uri`, not expired.
// ---------------------------------------------------------------------------
async function statusBit(ref, jwks) {
  log.debug("Entering statusBit().");
  const r = await gnap.rawRequest("GET", ref.uri, {});
  assert.strictEqual(r.status, HttpStatus.OK, "the status list answers: " + r
    .text);
  const v = verifyJws(r.text, jwks);
  assert.strictEqual(v.header.typ, "statuslist+jwt", "section 5.1's typ");
  assert.strictEqual(v.claims.sub, ref.uri, "the list's sub is the uri the " +
                                            "token names");
  assert.ok(v.claims.exp > Date.now() / 1000, "the list has not expired");
  const bits = v.claims.status_list.bits;
  const bytes = require("zlib").inflateSync(
      Buffer.from(v.claims.status_list.lst, "base64url"));
  const perByte = 8 / bits;
  const byte = bytes[Math.floor(ref.idx / perByte)];
  assert.ok(byte !== undefined, "the index is inside the list");
  const shift = (ref.idx % perByte) * bits;
  log.debug("Leaving statusBit().");
  return (byte >> shift) & ((1 << bits) - 1);
}

// The bit, asked again until it is `want` or a bound passes: revocation
// reaches another worker or node by replication, as `sts_gnap_signals.js`
// argues for delivery.
async function statusBitBecomes(ref, jwks, want) {
  log.debug("Entering statusBitBecomes().");
  const deadline = Date.now() + 15000;
  let bit = await statusBit(ref, jwks);
  while (bit !== want && Date.now() < deadline) {
    await new Promise(function (resolve) { setTimeout(resolve, 250); });
    bit = await statusBit(ref, jwks);
  }
  log.debug("Leaving statusBitBecomes().");
  return bit;
}

// THE MACAROON ROOT KEY, read the one way there is since #446: GET
// /admin-api/applications masks every credential, so the key a registration
// wrote onto a resource server's entry is read with reveal-secret.
async function macaroonRootOf(h, identifier) {
  log.debug("Entering macaroonRootOf(). " + identifier);
  const r = await h.apiPost(h.realmApi + "/applications/reveal-secret",
                            { application: identifier,
                              secret: "gnapMacaroonKey" });
  log.debug("Leaving macaroonRootOf(). status=" + r.status);
  return r;
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving RFC 9767 at " + h.realmBase);

  // =========================================================================
  // 0. THE REALM, A RESOURCE OWNER, A RESOURCE SERVER REGISTERED BY HAND.
  // =========================================================================
  log.info("=== 0. the realm and a registered resource server ===");
  await h.createRealm("GNAP resource servers");
  await h.setting("gnap.continueWaitS", 0);
  // This file verifies the zcap proof with node's Ed25519. The shipped
  // default is mldsa44-jcs-2024 (#3753), so the suite is named here.
  await h.setting("gnap.zcapCryptosuite", "eddsa-jcs-2022");
  // The resource server sections 2, 2b and 6 present tokens at (#586).
  await h.usePeer();
  await h.ensurePerson(OWNER);
  const rsKey = new gnap.Client({ key: gnap.newKey("ES256") });
  const rsJwe = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rsJweJwk = Object.assign(rsJwe.publicKey.export({ format: "jwk" }),
                                 { alg: "RSA-OAEP-256", use: "enc" });
  const RS_ID = "gnap-rs-" + h.realm;
  const RS_URI = "https://rs.gnap.test/api";
  await h.ok(h.realmApi + "/applications/create", {
    identifier: RS_ID, kind: "gnap-resource-server", protocols: ["gnap"],
    fields: { gnapKey: JSON.stringify(rsKey.keyObject()),
              gnapJweKey: JSON.stringify(rsJweJwk),
              gnapResourceServerUri: RS_URI,
              // The photos type is CATALOGUED (#432 phase 4): product mode
              // refuses a type nobody declares. Owned here, answering at the
              // downstream resource server's address too (section 4b).
              oauthAuthorizationDetailsType: [JSON.stringify({
                type: "https://rs.gnap.test/photos",
                locations: ["https://rs2.gnap.test/api"] })] } },
             "registered the resource server");
  const client = new gnap.Client({ key: gnap.newKey("ES256") });

  // =========================================================================
  // 1. RESOURCE SET REGISTRATION (RFC 9767 section 3.4).
  // =========================================================================
  log.info("=== 1. resource set registration ===");
  const references = {};
  for (const format of FORMATS) {
    const r = await rsKey.send("POST", h.realmBase + "/gnap/resource", { json: {
      access: [{ type: "https://rs.gnap.test/photos", actions: ["read"],
                 locations: [RS_URI] }],
      resource_server: { key: rsKey.keyObject() }, token_formats_supported: [
        format] } });
    check("registering a resource set that only accepts " + format + " " +
        "answers a reference", function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.ok(r.json.resource_reference, r.text);
      assert.strictEqual(r.json.introspection_endpoint,
                         h.realmBase + "/gnap/introspect");
    });
    references[format] = r.json.resource_reference;
  }
  let r = await rsKey.send("POST", h.realmBase + "/gnap/resource", { json: {
    access: [{ type: "https://rs.gnap.test/photos", actions: ["read"],
               locations: [RS_URI] }],
    resource_server: { key: rsKey.keyObject() }, token_formats_supported: [
      "macaroon"] } });
  check("the same set registered again answers the SAME reference (section 3.4)", function () {
    assert.strictEqual(r.json.resource_reference, references.macaroon);
  });
  check("five formats gave five different references", function () {
    assert.strictEqual(new Set(Object.values(references)).size, 5);
  });
  r = await rsKey.send("POST", h.realmBase + "/gnap/resource", { json: {
    access: ["x"], resource_server: { key: rsKey.keyObject() },
    token_formats_supported: ["paseto"] } });
  check("a set whose only token format this AS does not issue is " +
        "invalid_request", function () {
    h.refused(r, "invalid_request", "an unsupported format");
  });
  r = await rsKey.send("POST", h.realmBase + "/gnap/resource", { json: {
    access: [], resource_server: { key: rsKey.keyObject() } } });
  check("an empty access list is invalid_request", function () {
    h.refused(r, "invalid_request", "no access");
  });
  r = await rsKey.send("POST", h.realmBase + "/gnap/resource",
                       { json: { access: ["x"] } });
  check("a registration naming no resource server is invalid_resource_server " +
        "(section 3.2)", function () {
    h.refused(r, "invalid_resource_server", "no resource_server");
  });
  r = await rsKey.send("POST", h.realmBase + "/gnap/resource", { json: {
    access: ["x"], resource_server: { key: rsKey.keyObject() } },
                                                                 sign: false });
  check("an unsigned registration is refused as the resource server's failure",
        function () {
    h.refused(r, "invalid_resource_server", "an unsigned registration");
  });
  r = await rsKey.send("POST", h.realmBase + "/gnap/resource", { json: {
    access: ["x"], resource_server: { key: rsKey.keyObject() },
    token_introspection_required: "yes" } });
  check("a non-boolean token_introspection_required fails the JSON Schema",
        function () {
    h.refused(r, "invalid_request", "a string where a boolean belongs");
  });

  const entry = await macaroonRootOf(h, RS_ID);
  let macaroonRoot;
  check("registration wrote the macaroon root key onto the resource server's " +
        "own entry", function () {
    assert.strictEqual(entry.status, HttpStatus.OK, entry.raw.slice(0, 300));
    assert.ok(entry.body && entry.body.value, entry.raw.slice(0, 300));
    macaroonRoot = Buffer.from(String(entry.body.value), "base64url");
    assert.strictEqual(macaroonRoot.length, 32);
  });

  // =========================================================================
  // 2. FIVE FORMATS, EACH CHECKED BY THIS FILE (the header says how).
  // =========================================================================
  log.info("=== 2. the five token formats ===");
  const jwks = await (await fetch(h.realmBase + "/oauth2/jwks")).json();
  const material = (await gnap.rawRequest("GET", h.realmBase + "/gnap/keys",
                                          {})).json;
  const controllerDoc = await gnap.rawRequest("GET",
                                              h.realmBase +
                                              "/gnap/zcap/controller", {});
  check("the verification material and the controller document are published " +
        "no-store", function () {
    assert.ok(material && material.biscuit && material.zcap,
              JSON.stringify(material));
    assert.strictEqual(controllerDoc.status, HttpStatus.OK, controllerDoc.text);
    assert.strictEqual(controllerDoc.headers["cache-control"], "no-store");
  });
  const rootRaw = Buffer.from(String(material.biscuit.root_public_key).replace(
      /^ed25519\//, ""), "hex");
  const clientJkt = jwkThumbprint(client.key.publicJwk);
  const issued = {};
  for (const format of FORMATS) {
    const done = await h.redirectGrant(client, OWNER,
                                       { access_token: {
                                         access: [references[format]] } });
    const token = done.released.access_token;
    issued[format] = token.value;
    r = await introspect(rsKey, token.value);
    check(format + ": introspection by its resource server is active with " +
                   "the section 2.1 model", function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.strictEqual(r.json.active, true, r.text);
      assert.strictEqual(r.json.format, format);
      assert.strictEqual(r.json.aud, RS_ID);
      assert.strictEqual(r.json.iss, h.GRANT);
      assert.ok(r.json.key && r.json.key.jwk,
                "a bound token's key is returned");
      assert.deepStrictEqual(r.json.access, [references[format]]);
    });
    switch (format) {
      case "jwt-signed":
        check("jwt-signed: the JWS verifies against /oauth2/jwks here, and " +
              "cnf.jkt is the client's RFC 7638 thumbprint computed " +
              "here", function () {
                const v = verifyJws(token.value, jwks);
                // #157: the header is the type (RFC 8725 section 3.11); the
                // payload's typ is this service's private marker.
                assert.strictEqual(v.header.typ, "gnap-at+jwt");
                assert.strictEqual(v.claims.typ, "GNAP");
                assert.strictEqual(v.claims.aud, RS_ID);
                assert.deepStrictEqual(v.claims.cnf, { jkt: clientJkt });
                assert.ok(v.claims.exp > v.claims.iat);
              });
        // #2694: /gnap/keys said `alg: RS256` whatever signed the token. It
        // must name the alg and kid of the JWS a resource server is handed,
        // which is what it reads to pick its verification key.
        check("jwt-signed: /gnap/keys names the alg and kid the token's JWS " +
              "header carries", function () {
                const v = verifyJws(token.value, jwks);
                assert.ok(material.jwt, JSON.stringify(material));
                assert.strictEqual(material.jwt.alg, v.header.alg);
                assert.strictEqual(material.jwt.kid, v.header.kid);
              });
        break;
      case "jwt-encrypted":
        check("jwt-encrypted: this file's RSA private key opens the JWE, and " +
              "the JWS inside verifies", function () {
          const opened = openJwe(token.value, rsJwe.privateKey);
          assert.strictEqual(opened.header.cty, "JWT");
          const v = verifyJws(opened.plaintext, jwks);
          assert.strictEqual(v.header.typ, "gnap-at+jwt");
          assert.strictEqual(v.claims.aud, RS_ID);
          assert.deepStrictEqual(v.claims.cnf, { jkt: clientJkt });
        });
        check("jwt-encrypted: a different RSA key cannot open it", function () {
          const other = nodeCrypto.generateKeyPairSync("rsa",
                                                       { modulusLength: 2048 });
          assert.throws(function () { openJwe(token.value,
            other.privateKey); });
        });
        break;
      case "macaroon":
        check("macaroon: the V2 binary decodes here and the HMAC chain " +
              "recomputed from the root key on the entry equals the " +
              "signature", function () {
                const decoded = decodeMacaroonV2(Buffer.from(token.value,
                                                             "base64url"));
                assert.ok(decoded.caveats.length >= 5,
                  "caveats carry the model");
                const caveats = decoded.caveats.map(
                    function (c) { return c.identifier.toString("utf8"); });
                assert.ok(caveats.indexOf("gnap:aud=" + RS_ID) >= 0,
                          caveats.join(" " +
                    "| "));
                assert.ok(caveats.indexOf("gnap:cnf=jkt:" + clientJkt) >= 0,
                          caveats.join(" " +
                    "| "));
                assert.ok(macaroonSignature(macaroonRoot, decoded).equals(
                    decoded.signature),
                          "the recomputed MAC matches");
                assert.ok(!macaroonSignature(nodeCrypto.randomBytes(32),
                                             decoded).equals(decoded.signature),
                          "and a different root key does not");
              });
        check("macaroon: appending a caveat without re-keying breaks the chain " +
              "(the attenuation rule)", function () {
          const decoded = decodeMacaroonV2(Buffer.from(token.value,
            "base64url"));
          decoded.caveats.push({ identifier: Buffer.from("gnap:label=forged"),
                                 vid: null });
          assert.ok(!macaroonSignature(macaroonRoot, decoded).equals(
              decoded.signature));
        });
        break;
      case "biscuit":
        check("biscuit: the authority block's Ed25519 signature verifies here " +
              "against the published root key, and the proof's next secret is " +
              "the next key's private half", function () {
                const v = verifyBiscuit(token.value, rootRaw);
                assert.ok(v.signatureVerifies, "the authority signature");
                assert.ok(v.proofMatches, "the sealed-or-open proof");
                assert.ok(v.block.toString("latin1").indexOf(clientJkt) >= 0,
                          "the " +
                    "block carries the binding");
                const wrong = verifyBiscuit(token.value,
                                            nodeCrypto.randomBytes(32));
                assert.ok(!wrong.signatureVerifies,
                  "a different root key does " +
                                                    "not verify");
              });
        break;
      case "zcap":
        check("zcap: an eddsa-jcs-2022 Data Integrity proof whose verification " +
              "method resolves through the published controller document to " +
              "the published Ed25519 key, and whose signature verifies HERE " +
              "over RFC 8785", function () {
                const cap = JSON.parse(Buffer.from(token.value, "base64url")
                                             .toString("utf8"));
                assert.ok(cap.proof && !Array.isArray(cap.proof),
                          "exactly one proof");
                const proof = cap.proof;
                assert.strictEqual(material.zcap.cryptosuite, "eddsa-jcs-2022",
                                   "/gnap/keys names the suite this job set");
                assert.strictEqual(proof.type, "DataIntegrityProof");
                assert.strictEqual(proof.cryptosuite, "eddsa-jcs-2022");
                assert.strictEqual(proof.proofPurpose, "capabilityDelegation");
                assert.deepStrictEqual(proof.capabilityChain,
                                       [cap.parentCapability],
                                       "a one-link chain from the root");
                assert.deepStrictEqual(cap["@context"].slice(0, 2),
                                       ["https://w3id.org/zcap/v1",
                                        "https://w3id.org/security/" +
                                        "data-integrity/v2"],
                                       "ZCAP-LD v0.4's context order");
                assert.deepStrictEqual(controllerDoc.json["@context"],
                                       ["https://www.w3.org/ns/cid/v1"],
                                       "a Controlled Identifiers v1.0 document");
                const methods = [].concat(controllerDoc.json.verificationMethod ||
                                          [],
                                          controllerDoc.json.assertionMethod ||
                                          [],
                                          controllerDoc.json.capabilityInvocation || [],
                                          controllerDoc.json.capabilityDelegation || []);
                const method = methods.filter(function (m) {
                  return m && typeof m === "object" &&
                         m.id === proof.verificationMethod;
                })[0];
                assert.ok(method,
                          "the controller document names " +
                          proof.verificationMethod);
                assert.strictEqual(method.type, "Multikey");
                assert.ok((controllerDoc.json.capabilityDelegation || [])
                            .indexOf(proof.verificationMethod) >= 0,
                          "the key is authorized for capabilityDelegation");
                const multikey =
                    base58btc(String(method.publicKeyMultibase).slice(1));
                assert.strictEqual(multikey.slice(0, 2).toString("hex"), "ed01",
                                   "an " +
                    "Ed25519 multikey");
                assert.strictEqual(gnap.b64u(multikey.slice(2)),
                                   material.biscuit.jwk.x,
                                   "the same key /gnap/keys publishes");
                assert.ok(verifyEddsaJcs(cap, multikey.slice(2)),
                          "the Ed25519 signature over the JCS hash data " +
                          "verifies");
                const touched = JSON.parse(JSON.stringify(cap));
                touched.gnapLabel = String(touched.gnapLabel || "") + "!";
                assert.ok(!verifyEddsaJcs(touched, multikey.slice(2)),
                          "and a changed member does not");
              });
        break;
    }
    r = await client.send("GET", h.RS, { token: token.value });
    check(format + ": a token issued for one resource server is refused at " +
                   "another (the test peer's)",
          function () {
            assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.text);
          });
  }

  // =========================================================================
  // 2b. EVERY FORMAT THROUGH THE WHOLE LIFECYCLE AT A RESOURCE SERVER.
  //
  // Section 2 proves each format is minted correctly; it presents four of the
  // five only where they are REFUSED. So each format is also ACCEPTED here, by
  // a resource server that is not this service — the test peer's (#586),
  // which judges each by introspection and checks the key proof itself —
  // then narrowed, rotated, revoked and allowed to expire, because rotation
  // and modification RE-MINT in the token's own format. The rights asked for
  // are of the type the peer declares, so the token is audienced to it; the
  // peer registered no gnapJweKey, so `jwt-encrypted` is encrypted to this
  // authorization server (dir), which is its other mode — and the peer,
  // which cannot open it, is asked what it was handed.
  // =========================================================================
  log.info("=== 2b. each format accepted, narrowed, rotated, revoked and " +
           "expired ===");
  const thief = new gnap.Client({ key: gnap.newKey("ES256") });
  for (const format of FORMATS) {
    await h.setting("gnap.accessTokenFormat", format);
    const life = await h.redirectGrant(client, OWNER);
    const first = life.released.access_token;
    const seenFrom = await testPeer.mark(h.peer.tenant);
    r = await client.send("GET", h.RS, { token: first.value });
    check(format + ": the resource server ACCEPTS it for read, and says " +
                   "which format it judged", function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.strictEqual(r.json.format, format);
      assert.strictEqual(r.json.method, "httpsig");
      assert.deepStrictEqual(r.json.token.cnf, { jkt: clientJkt });
    });
    if (format === "jwt-encrypted") {
      check("jwt-encrypted: with no resource server key it is encrypted to " +
            "this authorization server (dir)",
            function () {
              const header = JSON.parse(Buffer.from(first.value.split(".")[0],
                                                    "base64url")
                                              .toString("utf8"));
              assert.strictEqual(header.alg, "dir", JSON.stringify(header));
            });
      const seen = await testPeer.received(h.peer.tenant, "gnap", seenFrom);
      check("jwt-encrypted: what the peer was handed is that token, which it " +
            "cannot open, and introspection told it the format and that it " +
            "is active for it", function () {
        const accepted = seen.events.filter(function (one) {
          return one.ok === true && one.action === "read";
        });
        assert.strictEqual(accepted.length, 1, JSON.stringify(seen.events));
        assert.strictEqual(accepted[0].format, "jwt-encrypted",
                           JSON.stringify(accepted[0]));
        assert.strictEqual(accepted[0].method, "httpsig",
                           JSON.stringify(accepted[0]));
      });
    }
    r = await client.send("POST", h.RS,
                          { token: first.value, json: { write: format } });
    check(format + ": and for write, which the grant also carries",
          function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.strictEqual(r.json.action, "write");
    });
    r = await thief.send("GET", h.RS, { token: first.value });
    check(format + ": the same value proved by another key is refused (401)",
          function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.text);
    });
    r = await client.send("GET", h.RS, { token: first.value, sign: false });
    check(format + ": the bound value with no proof is refused (401)",
          function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.text);
    });

    r = await client.send("PATCH", life.released.continue.uri, {
      token: life.released.continue.access_token.value,
      json: { access_token: { access: [{ type: h.DEMO,
                                         actions: ["read"] }] } } });
    check(format + ": modifying the grant to read only issues a new token",
          function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.notStrictEqual(r.json.access_token.value, first.value);
    });
    const narrowed = r.json.access_token;
    r = await client.send("GET", h.RS, { token: narrowed.value });
    check(format + ": the narrowed token is re-minted in the same format and " +
                   "reads", function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.strictEqual(r.json.format, format);
    });
    r = await client.send("POST", h.RS,
                          { token: narrowed.value, json: { write: format } });
    check(format + ": and may not write — 403 insufficient_scope, decided on " +
                   "the format's own access", function () {
      assert.strictEqual(r.status, HttpStatus.FORBIDDEN, r.text);
      assert.strictEqual(r.json.error, "insufficient_scope");
    });
    r = await client.send("GET", h.RS, { token: first.value });
    check(format + ": the token from before the modification no longer works",
          function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.text);
    });

    r = await client.send("POST", narrowed.manage.uri,
                          { token: narrowed.manage.access_token.value });
    check(format + ": rotating it answers a new value in the same format",
          function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.notStrictEqual(r.json.access_token.value, narrowed.value);
    });
    const rotated = r.json.access_token;
    r = await client.send("GET", h.RS, { token: rotated.value });
    check(format + ": the rotated value is accepted, as " + format,
          function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.strictEqual(r.json.format, format);
    });
    r = await client.send("GET", h.RS, { token: narrowed.value });
    check(format + ": and the value it replaced is refused", function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.text);
    });
    r = await client.send("DELETE", rotated.manage.uri,
                          { token: rotated.manage.access_token.value });
    assert.strictEqual(r.status, HttpStatus.NO_CONTENT, r.text);
    r = await client.send("GET", h.RS, { token: rotated.value });
    check(format + ": revoked at its manage URI, it is refused at the RS",
          function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.text);
    });

    const carried = await h.redirectGrant(client, OWNER,
      { access_token: { access: h.readAccess(), flags: ["bearer"] } });
    r = await gnap.rawRequest("GET", h.RS,
                              { Authorization: "Bearer " +
                                               carried.released.access_token.value });
    check(format + ": a BEARER token in this format works with the Bearer " +
                   "scheme and no proof", function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.strictEqual(r.json.format, format);
      assert.strictEqual(r.json.token.cnf, null);
    });

    await h.setting("gnap.accessTokenLifetimeS", 1);
    const brief = await h.redirectGrant(client, OWNER);
    await h.ok(h.realmApi + "/config/reset",
               { key: "gnap.accessTokenLifetimeS" }, "reset " +
        "the lifetime");
    await new Promise(function (resolve) { setTimeout(resolve, 2100); });
    r = await client.send("GET", h.RS,
                          { token: brief.released.access_token.value });
    check(format + ": a token past its one-second lifetime is refused",
          function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.text);
    });
  }
  await h.ok(h.realmApi + "/config/reset", { key: "gnap.accessTokenFormat" },
             "reset " +
      "the format");

  // =========================================================================
  // 3. INTROSPECTION: EVERY WAY OF BEING INACTIVE (RFC 9767 section 3.3).
  // =========================================================================
  log.info("=== 3. introspection answers inactive ===");
  const stranger = new gnap.Client({ key: gnap.newKey("ES256") });
  r = await introspect(stranger, issued["jwt-signed"]);
  check("another resource server introspecting the token is told only " +
        "active: false", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.deepStrictEqual(r.json, { active: false });
  });
  r = await introspect(rsKey, issued["jwt-signed"], { proof: "mtls" });
  check("naming a proof method the token is not bound with is active: false",
        function () {
    assert.deepStrictEqual(r.json, { active: false });
  });
  r = await introspect(rsKey, issued["jwt-signed"], { proof: "httpsig" });
  check("…and naming the method it IS bound with is active", function () {
    assert.strictEqual(r.json.active, true, r.text);
  });
  r = await introspect(rsKey, issued["jwt-signed"],
                       { access: ["something-else"] });
  check("asking about access the token does not carry is active: false",
        function () {
    assert.deepStrictEqual(r.json, { active: false });
  });
  r = await introspect(rsKey, "not-a-token-this-as-issued");
  check("a value this AS never issued is active: false", function () {
    assert.deepStrictEqual(r.json, { active: false });
  });
  r = await rsKey.send("POST", h.realmBase + "/gnap/introspect", { json: {
    access_token: issued.macaroon,
    resource_server: { key: rsKey.keyObject() } }, sign: false });
  check("an unsigned introspection call is invalid_resource_server",
        function () {
    h.refused(r, "invalid_resource_server", "an unsigned introspection");
  });
  r = await rsKey.send("POST", h.realmBase + "/gnap/introspect", { json: {
    resource_server: { key: rsKey.keyObject() } } });
  check("an introspection call with no access_token is invalid_request",
        function () {
    h.refused(r, "invalid_request", "no access_token");
  });
  r = await rsKey.send("POST", h.realmBase + "/gnap/introspect", { json: {
    access_token: 7, resource_server: { key: rsKey.keyObject() } } });
  check("an access_token that is not a string fails the JSON Schema",
        function () {
    h.refused(r, "invalid_request", "a numeric access_token");
  });

  // =========================================================================
  // 4. TOKEN DERIVATION (RFC 9767 section 4).
  // =========================================================================
  log.info("=== 4. token derivation ===");
  const upstream = await h.redirectGrant(client, OWNER,
                                         { access_token: {
                                           access: [
                                             references["jwt-signed"]] } });
  const upstreamValue = upstream.released.access_token.value;
  r = await rsKey.send("POST", h.GRANT, { json: {
    client: { key: rsKey.keyObject() }, existing_access_token: upstreamValue,
    access_token: { access: [references["jwt-signed"]] } } });
  check("the resource server derives a token from the one it was handed, " +
        "with no interaction", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.ok(r.json.access_token && r.json.access_token.value, r.text);
    assert.ok(!r.json.interact);
    assert.notStrictEqual(r.json.access_token.value, upstreamValue);
  });
  const derived = r.json.access_token.value;
  r = await introspect(rsKey, derived);
  check("the derived token names the resource server as its client and the " +
        "same resource owner", function () {
    assert.strictEqual(r.json.active, true, r.text);
    assert.strictEqual(r.json.instance_id, RS_ID);
    // A person's subject is `urn:uuid:<entryUUID>` since 2026-09-14.
    assert.ok(/gnap-rs-owner|^urn:uuid:[0-9a-f-]{36}$/.test(String(r.json.sub)),
              String(r.json.sub));
  });
  r = await rsKey.send("POST", h.GRANT, { json: {
    client: { key: rsKey.keyObject() }, existing_access_token: upstreamValue,
    access_token: { access: [references["jwt-signed"],
                             { type: "https://rs.gnap.test/admin",
                               actions: ["delete"] }] } } });
  check("deriving MORE access than the existing token carries is request_denied", function () {
    h.refused(r, "request_denied", "a widening derivation");
  });
  r = await rsKey.send("POST", h.GRANT, { json: {
    client: { key: rsKey.keyObject() }, existing_access_token: upstreamValue,
    access_token: { access: [references["jwt-signed"]],
                    flags: ["bearer"] } } });
  check("deriving a bearer token from a key-bound one is request_denied",
        function () {
    h.refused(r, "request_denied", "a bearer token from a key-bound one");
    assert.ok(!r.json.access_token, r.text);
  });
  const carried = await h.redirectGrant(client, OWNER, { access_token: {
    access: [references["jwt-signed"]], flags: ["bearer"] } });
  r = await rsKey.send("POST", h.GRANT, { json: {
    client: { key: rsKey.keyObject() },
    existing_access_token: carried.released.access_token.value,
    access_token: { access: [references["jwt-signed"]],
                    flags: ["bearer"] } } });
  check("and one from a bearer token is issued", function () {
    assert.deepStrictEqual(r.json.access_token && r.json.access_token.flags,
                           ["bearer"], r.text);
  });
  r = await stranger.send("POST", h.GRANT, { json: {
    client: { key: stranger.keyObject() }, existing_access_token: upstreamValue,
    access_token: { access: [references["jwt-signed"]] } } });
  check("a resource server the token was not issued for cannot derive from it",
        function () {
    h.refused(r, "request_denied", "a derivation by another resource server");
  });
  r = await rsKey.send("POST", h.GRANT, { json: {
    client: { key: rsKey.keyObject() }, existing_access_token: "never-issued",
    access_token: { access: [references["jwt-signed"]] } } });
  check("deriving from a token that is not active is invalid_request",
        function () {
    h.refused(r, "invalid_request", "an inactive existing token");
  });
  r = await rsKey.send("POST", h.GRANT, { json: {
    client: { key: rsKey.keyObject() }, existing_access_token: 42,
    access_token: { access: [references["jwt-signed"]] } } });
  check("an existing_access_token that is not a string fails the JSON Schema",
        function () {
    h.refused(r, "invalid_request", "a numeric existing_access_token");
  });
  await h.setting("gnap.tokenDerivation", false);
  r = await rsKey.send("POST", h.GRANT, { json: {
    client: { key: rsKey.keyObject() }, existing_access_token: upstreamValue,
    access_token: { access: [references["jwt-signed"]] } } });
  check("with gnap.tokenDerivation off a derivation is request_denied",
        function () {
    h.refused(r, "request_denied", "derivation switched off");
  });
  await h.setting("gnap.tokenDerivation", true);

  // =========================================================================
  // 4b. THE ACTOR CHAIN ON A DERIVED TOKEN, IN EVERY FORMAT, CHECKED HERE
  // (#432 phase 1).
  //
  // A derived token names the resource server that derived it — RFC 8693
  // section 4.1's `act` — and each format carries it in its own vocabulary:
  // the claim in both JWT formats, a `gnap:act=` caveat in the macaroon's
  // AUTHORITY section (before the `gnap:access=` boundary, where only the
  // root key's holder writes), `actor(i, sub)` facts in the biscuit's
  // authority block, and a `gnapActor` member of the zcap capability. Each is
  // read by THIS file's decoders, under the signature or MAC this file
  // verifies, so a chain the format does not protect would fail here.
  //
  // The derivation is to a SECOND resource server, so this resource server
  // is given the relationship #186's policy asks for (appAllowedToDelegateTo)
  // and the job passes in either mode; the refusal without it is
  // `sts_gnap_delegation.js`'s.
  // =========================================================================
  log.info("=== 4b. the actor chain on a derived token ===");
  const rs2Key = new gnap.Client({ key: gnap.newKey("ES256") });
  const rs2Jwe = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const RS2_ID = "gnap-rs2-" + h.realm;
  const RS2_URI = "https://rs2.gnap.test/api";
  await h.ok(h.realmApi + "/applications/create", {
    identifier: RS2_ID, kind: "gnap-resource-server", protocols: ["gnap"],
    fields: { gnapKey: JSON.stringify(rs2Key.keyObject()),
              gnapJweKey: JSON.stringify(Object.assign(
                rs2Jwe.publicKey.export({ format: "jwk" }),
                { alg: "RSA-OAEP-256", use: "enc" })),
              gnapResourceServerUri: RS2_URI } },
             "registered the downstream resource server");
  await h.ok(h.realmApi + "/applications/add", {
    application: RS_ID, attribute: "appAllowedToDelegateTo", value: RS2_ID },
             "the resource server may delegate to the downstream one");
  r = await rs2Key.send("POST", h.realmBase + "/gnap/resource", { json: {
    access: [{ type: "https://rs.gnap.test/photos", actions: ["read"],
               locations: [RS2_URI] }],
    resource_server: { key: rs2Key.keyObject() } } });
  check("the downstream resource server registers a set (which writes its " +
        "macaroon root key)", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
  });
  const rs2Entry = await macaroonRootOf(h, RS2_ID);
  const rs2MacaroonRoot = Buffer.from(String(rs2Entry.body.value),
                                      "base64url");
  const both = { type: "https://rs.gnap.test/photos", actions: ["read"],
                 locations: [RS_URI, RS2_URI] };
  const toRs2 = { type: "https://rs.gnap.test/photos", actions: ["read"],
                  locations: [RS2_URI] };
  const chained = await h.redirectGrant(client, OWNER,
                                        { access_token: { access: [both] } });
  const chainedValue = chained.released.access_token.value;
  const rsJkt = jwkThumbprint(rsKey.key.publicJwk);
  // THE CHAIN EVERY FORMAT MUST CARRY (#526): the deriving resource server
  // over the original client — the instance the chained token was issued
  // to, read from its introspection — each `urn:sts:client:<id>` with the
  // GNAP issuer, the grant endpoint.
  const before = await introspect(rsKey, chainedValue);
  const originalInstance = before.json && before.json.instance_id;
  check("the chained token names the client instance it was issued to",
        function () {
    assert.ok(originalInstance, before.text);
  });
  const expectedAct = { sub: "urn:sts:client:" + RS_ID, iss: h.GRANT,
                        act: { sub: "urn:sts:client:" + originalInstance,
                               iss: h.GRANT } };
  for (const format of FORMATS) {
    await h.setting("gnap.accessTokenFormat", format);
    r = await rsKey.send("POST", h.GRANT, { json: {
      client: { key: rsKey.keyObject() }, existing_access_token: chainedValue,
      access_token: { access: [toRs2] } } });
    const value = r.json && r.json.access_token ? r.json.access_token.value
                                                : "";
    check(format + ": the resource server derives a token for the " +
          "downstream one", function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.ok(value, r.text);
    });
    switch (format) {
      case "jwt-signed":
      case "jwt-encrypted":
        check(format + ": the JWS verifies here and its act names the " +
              "deriving resource server (RFC 8693 section 4.1)", function () {
          const jws = format === "jwt-signed" ? value
            : openJwe(value, rs2Jwe.privateKey).plaintext;
          const v = verifyJws(jws, jwks);
          assert.deepStrictEqual(v.claims.act, expectedAct);
          assert.strictEqual(v.claims.aud, RS2_ID);
          assert.deepStrictEqual(v.claims.cnf, { jkt: rsJkt });
        });
        break;
      case "macaroon":
        check("macaroon: a gnap:act= caveat in the AUTHORITY section names " +
              "the deriving resource server, under an HMAC chain recomputed " +
              "here from the downstream entry's root key", function () {
          const decoded = decodeMacaroonV2(Buffer.from(value, "base64url"));
          const caveats = decoded.caveats.map(function (c) {
            return c.identifier.toString("utf8");
          });
          const at = caveats.findIndex(function (c) {
            return c.indexOf("gnap:act=") === 0;
          });
          const boundary = caveats.findIndex(function (c) {
            return c.indexOf("gnap:access=") === 0;
          });
          assert.ok(at >= 0 && at < boundary, caveats.join(" | "));
          assert.deepStrictEqual(JSON.parse(Buffer.from(
            caveats[at].slice("gnap:act=".length), "base64url")
                                                  .toString("utf8")),
                                 expectedAct);
          assert.ok(macaroonSignature(rs2MacaroonRoot, decoded).equals(
            decoded.signature), "the recomputed MAC matches");
        });
        break;
      case "biscuit":
        check("biscuit: the authority block, whose signature verifies here, " +
              "carries the actor fact naming the deriving resource server",
              function () {
          const v = verifyBiscuit(value, rootRaw);
          assert.ok(v.signatureVerifies, "the authority signature");
          const text = v.block.toString("latin1");
          assert.ok(text.indexOf("actor") >= 0, "an actor fact");
          assert.ok(text.indexOf("urn:sts:client:" + RS_ID) >= 0,
                    "naming urn:sts:client:" + RS_ID);
          assert.ok(text.indexOf("actor_iss") >= 0 &&
                    text.indexOf(h.GRANT) >= 0,
                    "and its issuer, in an actor_iss fact (#526)");
        });
        break;
      case "zcap":
        check("zcap: gnapActor names the deriving resource server, under the " +
              "eddsa-jcs-2022 proof verified here — and a changed actor does " +
              "not verify", function () {
          const cap = JSON.parse(Buffer.from(value, "base64url")
                                       .toString("utf8"));
          assert.deepStrictEqual(cap.gnapActor, expectedAct);
          const raw = Buffer.from(material.biscuit.jwk.x, "base64url");
          assert.ok(verifyEddsaJcs(cap, raw), "the proof verifies");
          const touched = JSON.parse(JSON.stringify(cap));
          touched.gnapActor = { sub: "somebody-else" };
          assert.ok(!verifyEddsaJcs(touched, raw), "a forged chain does not");
        });
        break;
    }
    r = await introspect(rs2Key, value);
    check(format + ": introspection by the downstream resource server " +
          "returns the chain", function () {
      assert.strictEqual(r.json.active, true, r.text);
      assert.deepStrictEqual(r.json.act, expectedAct);
    });
  }
  await h.setting("gnap.accessTokenFormat", "jwt-signed");

  // =========================================================================
  // 5. REVOCATION REACHES INTROSPECTION.
  // =========================================================================
  log.info("=== 5. revoked tokens ===");
  const manage = upstream.released.access_token.manage;
  r = await client.send("DELETE", manage.uri,
                        { token: manage.access_token.value });
  check("the client revokes its token at the manage URI", function () {
    assert.strictEqual(r.status, HttpStatus.NO_CONTENT, r.text);
  });
  r = await introspect(rsKey, upstreamValue);
  check("…and the resource server's introspection now says active: false",
        function () {
    assert.deepStrictEqual(r.json, { active: false });
  });
  r = await rsKey.send("POST", h.GRANT, { json: {
    client: { key: rsKey.keyObject() }, existing_access_token: upstreamValue,
    access_token: { access: [references["jwt-signed"]] } } });
  check("…and it can no longer derive a token", function () {
    h.refused(r, "invalid_request", "a derivation from a revoked token");
  });

  // =========================================================================
  // 6. MUTUAL TLS (RFC 9635 section 7.3.2), with a self-signed certificate.
  // =========================================================================
  log.info("=== 6. mutual TLS ===");
  // THE PINNED MODEL, SAID (#107): this section's certificate is SELF-SIGNED,
  // which `gnap.mtlsTrust=pki` — product's `auto` — refuses. The PKI model and
  // both modes' defaults are `sts_gnap_mtls.js`'s; what this section asks is
  // how a bound token behaves at the RS, so the realm pins, in both modes.
  await h.setting("gnap.mtlsTrust", "pinned");
  const forge = require("node-forge");
  const pair = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = pair.publicKey;
  cert.serialNumber = "01" + nodeCrypto.randomBytes(8).toString("hex");
  cert.validity.notBefore = new Date(Date.now() - 60000);
  cert.validity.notAfter = new Date(Date.now() + 3600000);
  cert.setSubject([{ name: "commonName", value: "gnap-mtls-client" }]);
  cert.setIssuer([{ name: "commonName", value: "gnap-mtls-client" }]);
  cert.sign(pair.privateKey, forge.md.sha256.create());
  const certPem = forge.pki.certificateToPem(cert);
  const keyPem = forge.pki.privateKeyToPem(pair.privateKey);
  const certDer = Buffer.from(forge.asn1.toDer(forge.pki.certificateToAsn1(
      cert)).getBytes(), "binary");
  // ITS CONNECTIONS ARE VERIFIED, to both servers it dials: the service's
  // chain (tools/service_trust.js) for the grant, and the peer's CA for
  // the resource at `h.RS_TLS`. One truststore holds both.
  const mtlsClient = new gnap.Client({ key: { alg: "RS256" }, proof: "mtls",
    tls: { cert: certPem, key: keyPem, certDer: certDer,
           ca: serviceTrust.trustedCa().concat(h.peerCaPem ? [h.peerCaPem]
                                                          : []) } });
  const mtlsFlow = await h.redirectGrant(mtlsClient, OWNER);
  // AT THE PEER'S TLS LISTENER (#586): the proof is the client certificate
  // on the connection, so the resource is its https address, verified
  // against the peer's CA where this job makes the connection itself.
  r = await mtlsClient.send("GET", h.RS_TLS,
                            { token: mtlsFlow.released.access_token.value });
  check("a certificate key proved by mutual TLS obtains a token and presents " +
        "it at the RS", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.strictEqual(r.json.method, "mtls");
  });
  r = await gnap.rawRequest("GET", h.RS_TLS,
    { Authorization: "GNAP " + mtlsFlow.released.access_token.value },
    null, { ca: h.peerCaPem });
  check("the same token on a connection with no client certificate is refused",
        function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.text);
  });
  const otherPair = forge.pki.rsa.generateKeyPair(2048);
  const otherCert = forge.pki.createCertificate();
  otherCert.publicKey = otherPair.publicKey;
  otherCert.serialNumber = "02" + nodeCrypto.randomBytes(8).toString("hex");
  otherCert.validity.notBefore = new Date(Date.now() - 60000);
  otherCert.validity.notAfter = new Date(Date.now() + 3600000);
  otherCert.setSubject([{ name: "commonName", value: "gnap-mtls-thief" }]);
  otherCert.setIssuer([{ name: "commonName", value: "gnap-mtls-thief" }]);
  otherCert.sign(otherPair.privateKey, forge.md.sha256.create());
  r = await gnap.rawRequest("GET", h.RS_TLS,
    { Authorization: "GNAP " + mtlsFlow.released.access_token.value },
    null, { cert: forge.pki.certificateToPem(otherCert),
            key: forge.pki.privateKeyToPem(otherPair.privateKey),
            ca: h.peerCaPem });
  check("…and on a connection presenting a DIFFERENT certificate", function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.text);
  });
  r = await gnap.rawRequest("POST", h.GRANT,
                            { "Content-Type": "application/json" },
                            Buffer.from(JSON.stringify(
                                h.grantBody(mtlsClient))));
  check("a grant request naming a certificate key proved by mtls, on a " +
        "connection with no certificate, is invalid_client", function () {
    h.refused(r, "invalid_client", "an mtls key with no client certificate");
  });
  await h.setting("gnap.mtlsTrust", "auto");

  // =========================================================================
  // 8. A REVOCATION SEEN WITHOUT INTROSPECTION (#432; RFC 9767 section 6.3).
  // =========================================================================
  log.info("=== 8. the access-token status list and revoked biscuits ===");
  r = await gnap.rawRequest("GET", h.realmBase + "/.well-known/gnap-as-rs", {});
  const rsDoc = r.json;
  check("the RS-facing discovery names the access-token status list's " +
        "aggregation and the revoked-biscuit list", function () {
    assert.strictEqual(rsDoc.status_list_aggregation_endpoint,
                       h.realmBase + "/status-lists", JSON.stringify(rsDoc));
    assert.strictEqual(rsDoc.biscuit_revocation_endpoint,
                       h.realmBase + "/gnap/biscuit/revocations");
  });
  r = await gnap.rawRequest("GET", rsDoc.status_list_aggregation_endpoint, {});
  const listUri = h.realmBase + "/status-lists/access-tokens";
  check("the aggregation lists the realm's one access-token list",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.deepStrictEqual(r.json.status_lists, [listUri]);
  });
  for (const format of ["jwt-signed", "jwt-encrypted"]) {
    const done = await h.redirectGrant(client, OWNER,
                                       { access_token: {
                                         access: [references[format]] } });
    const token = done.released.access_token;
    const claims = format === "jwt-signed"
      ? verifyJws(token.value, jwks).claims
      : verifyJws(openJwe(token.value, rsJwe.privateKey).plaintext,
                  jwks).claims;
    const ref = (claims.status || {}).status_list || {};
    check(format + ": the token carries status.status_list naming the " +
          "realm's list (draft-ietf-oauth-status-list section 6.1)",
          function () {
      assert.strictEqual(ref.uri, listUri, JSON.stringify(claims.status));
      assert.ok(Number.isInteger(ref.idx) && ref.idx >= 0,
                JSON.stringify(claims.status));
    });
    const before = await statusBit(ref, jwks);
    check(format + ": its bit in the list, read and verified here, is 0",
          function () {
      assert.strictEqual(before, 0);
    });
    r = await client.send("DELETE", token.manage.uri,
                          { token: token.manage.access_token.value });
    assert.strictEqual(r.status, HttpStatus.NO_CONTENT, r.text);
    const after = await statusBitBecomes(ref, jwks, 1);
    check(format + ": revoked at its manage URI, its bit is 1 — a resource " +
          "server checking on its own now refuses it", function () {
      assert.strictEqual(after, 1);
    });
  }
  const biscuitDone = await h.redirectGrant(client, OWNER,
                                            { access_token: {
                                              access: [references.biscuit] } });
  const biscuitToken = biscuitDone.released.access_token;
  const revocationId = verifyBiscuit(biscuitToken.value, rootRaw).revocationId;
  const revocationsUri = h.realmBase + "/gnap/biscuit/revocations";
  r = await gnap.rawRequest("GET", revocationsUri, {});
  check("a live biscuit's authority revocation identifier, computed here, is " +
        "not on the revoked list", function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    assert.ok(Array.isArray(r.json.revocation_ids), r.text);
    assert.ok(r.json.revocation_ids.indexOf(revocationId) < 0, r.text);
  });
  r = await client.send("DELETE", biscuitToken.manage.uri,
                        { token: biscuitToken.manage.access_token.value });
  assert.strictEqual(r.status, HttpStatus.NO_CONTENT, r.text);
  let listed = [];
  const biscuitDeadline = Date.now() + 15000;
  for (;;) {
    r = await gnap.rawRequest("GET", revocationsUri, {});
    listed = (r.json && r.json.revocation_ids) || [];
    if (listed.indexOf(revocationId) >= 0 || Date.now() > biscuitDeadline) {
      break;
    }
    await new Promise(function (resolve) { setTimeout(resolve, 250); });
  }
  check("revoked at its manage URI, the biscuit's identifier is on " +
        "/gnap/biscuit/revocations", function () {
    assert.ok(listed.indexOf(revocationId) >= 0, JSON.stringify(listed));
    assert.ok(/^max-age=\d+$/.test(String(r.headers["cache-control"])),
              String(r.headers["cache-control"]));
  });

  // =========================================================================
  // 7. THE RESOURCE SERVER DISCOVERY DOCUMENT FOLLOWS THE SETTINGS.
  // =========================================================================
  log.info("=== 7. discovery follows the settings ===");
  await h.setting("gnap.introspection", false);
  r = await gnap.rawRequest("GET", h.realmBase + "/.well-known/gnap-as-rs", {});
  const offDoc = r.json;
  r = await introspect(rsKey, issued.biscuit);
  check("with gnap.introspection off the document drops the endpoint and the " +
        "endpoint refuses", function () {
    assert.strictEqual(offDoc.introspection_endpoint, undefined,
                       JSON.stringify(offDoc));
    assert.strictEqual(r.status, HttpStatus.NOT_FOUND, r.text);
  });
  await h.setting("gnap.introspection", true);
  await h.setting("gnap.resourceRegistration", false);
  r = await rsKey.send("POST", h.realmBase + "/gnap/resource", { json: {
    access: ["x"], resource_server: { key: rsKey.keyObject() } } });
  check("with gnap.resourceRegistration off registration answers 404",
        function () {
    assert.strictEqual(r.status, HttpStatus.NOT_FOUND, r.text);
  });
  await h.setting("gnap.resourceRegistration", true);

  assert.ok(h.checks >= 100, "only " + h.checks + " checks ran; a section " +
                                                  "has stopped being called.");
  log.info(h.checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_gnap_rs")
  .description("GNAP resource server connections (RFC 9767): the five token " +
    "formats verified by this file's own code, introspection active and " +
    "inactive, resource set registration, token derivation, revocation " +
    "reaching introspection, and a key proved by mutual TLS.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
