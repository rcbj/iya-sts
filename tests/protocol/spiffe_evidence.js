// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: spiffe_evidence.js
//
// ===========================================================================
// A NODE'S SIDE OF SPIRE'S NODE ATTESTATION, IN SOFTWARE (#444, D12) — A
// HELPER, NOT A JOB, for `sts_spiffe_attestation.js`.
//
// Three clients, each made of this file's own keys and none of the service's
// code for the exchange it proves:
//
//   * x509pop — a leaf certificate and a signature over the two nonces, by
//     RSA-PSS, ECDSA or ML-DSA;
//   * sshpop — an OpenSSH host certificate, encoded and signed here;
//   * tpm_devid — a software TPM: public areas and names by TPM 2.0 Part 2,
//     TPM2_ActivateCredential with a KDFa of its own.
//
// It carries over what `tests/spiffe_attestors.js` holds in process, where
// the structures are explained.
//
// OWNED HERE (MANIFEST.js's LOCAL_HELPERS).
// ===========================================================================

const nodeCrypto = require("crypto");
const path = require("path");
const bunyan = require("bunyan");

const log = bunyan.createLogger({ name: "spiffe_evidence",
  level: process.env.LOG_LEVEL || "info" });

const REPO = process.env.MOCK_STS_DIR || path.join(__dirname, "..", "..");
const x509 = require(path.join(REPO, "common", "crypto_impl", "x509.js"));
const pqc = require(path.join(REPO, "common", "crypto_impl", "pqc_x509.js"));

const PSS = nodeCrypto.constants.RSA_PKCS1_PSS_PADDING;

function bytes(text) {
  log.debug("Entering bytes().");
  log.debug("Leaving bytes().");
  return Buffer.from(text, "base64");
}

function sha(name, data) {
  log.debug("Entering sha(). " + name);
  log.debug("Leaving sha().");
  return nodeCrypto.createHash(name).update(data).digest();
}

function privatePem(key) {
  log.debug("Entering privatePem().");
  log.debug("Leaving privatePem().");
  return key.export({ type: "pkcs8", format: "pem" });
}

function publicPem(key) {
  log.debug("Entering publicPem().");
  log.debug("Leaving publicPem().");
  return key.export({ type: "spki", format: "pem" });
}

// A key pair by the kind of leaf it is for: ecdsa, rsa or pqc.
async function keyFor(kind) {
  log.debug("Entering keyFor(). " + kind);
  if (kind === "pqc") {
    const pair = await pqc.generateKeyPair("ML-DSA-44");
    log.debug("Leaving keyFor(). ML-DSA-44.");
    return { kind: kind, publicPem: pqc.publicPem("ML-DSA-44", pair.pub),
             privatePem: pqc.privatePem("ML-DSA-44", pair.priv) };
  }
  const pair = kind === "rsa"
    ? nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 })
    : nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  log.debug("Leaving keyFor().");
  return { kind: kind, publicKey: pair.publicKey,
           privateKey: pair.privateKey, publicPem: publicPem(pair.publicKey),
           privatePem: privatePem(pair.privateKey) };
}

// A certificate for `key` under `issuer` (`{ key, cert }`), or self-signed.
async function issue(subject, key, issuer, profile, extras) {
  log.debug("Entering issue(). " + subject);
  const by = issuer ? issuer.key : key;
  const out = await x509.issueCertificate({
    subject: subject, subjectPublicKey: key.publicPem, profile: profile,
    extensions: Object.assign(x509.defaultExtensions(profile), extras || {}),
    signatureAlg: by.kind === "rsa" ? "sha256-rsa" : "sha256-ecdsa",
    issuer: issuer ? { certificatePem: issuer.cert.pem,
                       privateKeyPem: by.privatePem } : null,
    issuerPrivateKey: by.privatePem });
  log.debug("Leaving issue().");
  return { pem: out.pem, der: Buffer.from(out.der),
           serialHex: out.serialHex };
}

// A root of this job's: `{ key, cert }`.
async function root(subject, kind) {
  log.debug("Entering root(). " + subject);
  const key = await keyFor(kind || "ecdsa");
  const cert = await issue(subject, key, null, "root-ca");
  log.debug("Leaving root().");
  return { key: key, cert: cert };
}

// A leaf of `issuer`'s: `{ key, cert }`.
async function leaf(subject, issuer, kind, extras, profile) {
  log.debug("Entering leaf(). " + subject);
  const key = await keyFor(kind);
  const cert = await issue(subject, key, issuer,
                           profile || "digital-signature", extras);
  log.debug("Leaving leaf().");
  return { key: key, cert: cert };
}

// ------------------------------------------------------------------ x509pop

function x509Payload(der) {
  log.debug("Entering x509Payload().");
  log.debug("Leaving x509Payload().");
  return Buffer.from(JSON.stringify({
    certificates: [der.toString("base64")] }));
}

// The answer to an x509pop challenge by `key`. `seen` takes the algorithm a
// post-quantum challenge offered; `tamper` signs another nonce than it sends.
function x509Answer(key, tamper, seen) {
  log.debug("Entering x509Answer(). " + key.kind);
  log.debug("Leaving x509Answer().");
  return async function (challengeBytes) {
    const challenge = JSON.parse(challengeBytes.toString("utf8"));
    const member = challenge.rsa_signature || challenge.ecdsa_signature ||
                   challenge.pqc_signature;
    const mine = nodeCrypto.randomBytes(32);
    const data = Buffer.concat([bytes(member.nonce), mine]);
    if (tamper) {
      mine[0] ^= 1;
    }
    const nonce = mine.toString("base64");
    if (key.kind === "rsa") {
      return Buffer.from(JSON.stringify({ rsa_signature: { nonce: nonce,
        signature: nodeCrypto.sign("sha256", data, { key: key.privateKey,
          padding: PSS, saltLength: 32 }).toString("base64") } }));
    }
    if (key.kind === "ecdsa") {
      const sig = nodeCrypto.sign("sha256", data, { key: key.privateKey,
        dsaEncoding: "ieee-p1363" });
      return Buffer.from(JSON.stringify({ ecdsa_signature: { nonce: nonce,
        r: sig.subarray(0, 32).toString("base64"),
        s: sig.subarray(32).toString("base64") } }));
    }
    if (seen) {
      seen.algorithm = member.algorithm;
    }
    const sig = await x509.signBytes(x509.sigAlg("ml-dsa-44"),
                                     key.privatePem, null,
                                     sha("sha256", data));
    return Buffer.from(JSON.stringify({ pqc_signature: { nonce: nonce,
      signature: Buffer.from(sig).toString("base64") } }));
  };
}

// ------------------------------------------------------------------- sshpop

function u16(n) {
  log.debug("Entering u16().");
  const out = Buffer.alloc(2);
  out.writeUInt16BE(n, 0);
  log.debug("Leaving u16().");
  return out;
}

function u32(n) {
  log.debug("Entering u32().");
  const out = Buffer.alloc(4);
  out.writeUInt32BE(n, 0);
  log.debug("Leaving u32().");
  return out;
}

function u64(n) {
  log.debug("Entering u64().");
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(n), 0);
  log.debug("Leaving u64().");
  return out;
}

function sshString(value) {
  log.debug("Entering sshString().");
  const body = Buffer.isBuffer(value) ? value : Buffer.from(value, "utf8");
  log.debug("Leaving sshString().");
  return Buffer.concat([u32(body.length), body]);
}

function mpint(value) {
  log.debug("Entering mpint().");
  let v = Buffer.from(value);
  while (v.length > 1 && v[0] === 0 && !(v[1] & 0x80)) {
    v = v.subarray(1);
  }
  if (v[0] & 0x80) {
    v = Buffer.concat([Buffer.from([0]), v]);
  }
  log.debug("Leaving mpint().");
  return sshString(v);
}

// An SSH certificate authority: its key, its public blob and the line a
// truststore or the setting takes.
function sshAuthority() {
  log.debug("Entering sshAuthority().");
  const pair = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = pair.publicKey.export({ format: "jwk" });
  const blob = Buffer.concat([sshString("ecdsa-sha2-nistp256"),
    sshString("nistp256"), sshString(Buffer.concat([Buffer.from([4]),
      Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]))]);
  log.debug("Leaving sshAuthority().");
  return { privateKey: pair.privateKey, blob: blob,
           line: "ecdsa-sha2-nistp256 " + blob.toString("base64") +
                 " test-ca" };
}

// A node with an Ed25519 host key.
function sshHost() {
  log.debug("Entering sshHost().");
  const pair = nodeCrypto.generateKeyPairSync("ed25519");
  log.debug("Leaving sshHost().");
  return { privateKey: pair.privateKey, raw: Buffer.from(
    pair.publicKey.export({ format: "jwk" }).x, "base64url") };
}

// A certificate for `host` naming `authority`, signed by `o.signer` (the
// authority's key when absent). `o.kind` is 2 for a host, 1 for a user;
// `o.after` and `o.before` are seconds from now.
function sshCertificate(host, authority, o) {
  log.debug("Entering sshCertificate().");
  const want = o || {};
  const now = Math.floor(Date.now() / 1000);
  const none = sshString(Buffer.alloc(0));
  const body = Buffer.concat([
    sshString("ssh-ed25519-cert-v01@openssh.com"),
    sshString(nodeCrypto.randomBytes(32)), sshString(host.raw), u64(7),
    u32(want.kind || 2), sshString("node1"),
    sshString(sshString("node1.example.org")),
    u64(now + (want.after === undefined ? -60 : want.after)),
    u64(now + (want.before === undefined ? 3600 : want.before)),
    none, none, none, sshString(authority.blob)]);
  const raw = nodeCrypto.sign("sha256", body, {
    key: want.signer || authority.privateKey, dsaEncoding: "ieee-p1363" });
  const sig = Buffer.concat([mpint(raw.subarray(0, 32)),
                             mpint(raw.subarray(32))]);
  log.debug("Leaving sshCertificate().");
  return Buffer.concat([body, sshString(Buffer.concat([
    sshString("ecdsa-sha2-nistp256"), sshString(sig)]))]);
}

function sshPayload(certificate) {
  log.debug("Entering sshPayload().");
  log.debug("Leaving sshPayload().");
  return Buffer.from(JSON.stringify({
    Certificate: certificate.toString("base64") }));
}

function sshAnswer(host, tamper) {
  log.debug("Entering sshAnswer().");
  log.debug("Leaving sshAnswer().");
  return function (challengeBytes) {
    const theirs = bytes(JSON.parse(challengeBytes.toString("utf8")).Nonce);
    const mine = nodeCrypto.randomBytes(32);
    const sig = nodeCrypto.sign(null,
      sha("sha256", Buffer.concat([theirs, mine])), host.privateKey);
    if (tamper) {
      sig[0] ^= 1;
    }
    return Buffer.from(JSON.stringify({ Nonce: mine.toString("base64"),
      Signature: { Format: "ssh-ed25519", Blob: sig.toString("base64"),
                   Rest: null } }));
  };
}

// ---------------------------------------------------------------- tpm_devid

const TPM_AK = 0x00050072;
const TPM_RESTRICTED = 0x00010000;
const TPM_FIXED_TPM = 0x00000002;
const TPM_FIXED_PARENT = 0x00000010;
const RSASSA = Buffer.concat([u16(0x0014), u16(0x000b)]);
const RSAPSS = Buffer.concat([u16(0x0016), u16(0x000b)]);
const NO_ALG = u16(0x0010);

function tpm2b(value) {
  log.debug("Entering tpm2b().");
  log.debug("Leaving tpm2b().");
  return Buffer.concat([u16(value.length), value]);
}

function rsaArea(publicKey, attributes, symmetric, scheme) {
  log.debug("Entering rsaArea().");
  const jwk = publicKey.export({ format: "jwk" });
  log.debug("Leaving rsaArea().");
  return Buffer.concat([u16(0x0001), u16(0x000b), u32(attributes),
    tpm2b(Buffer.alloc(0)), symmetric, scheme, u16(2048), u32(0),
    tpm2b(Buffer.from(jwk.n, "base64url"))]);
}

function ekArea(publicKey) {
  log.debug("Entering ekArea().");
  log.debug("Leaving ekArea().");
  return rsaArea(publicKey, 0x000300b2,
    Buffer.concat([u16(0x0006), u16(128), u16(0x0043)]), NO_ALG);
}

function eccArea(publicKey) {
  log.debug("Entering eccArea().");
  const jwk = publicKey.export({ format: "jwk" });
  log.debug("Leaving eccArea().");
  return Buffer.concat([u16(0x0023), u16(0x000b), u32(0x00040072),
    tpm2b(Buffer.alloc(0)), NO_ALG, u16(0x0018), u16(0x000b), u16(0x0003),
    NO_ALG, tpm2b(Buffer.from(jwk.x, "base64url")),
    tpm2b(Buffer.from(jwk.y, "base64url"))]);
}

function nameOf(area) {
  log.debug("Entering nameOf().");
  log.debug("Leaving nameOf().");
  return Buffer.concat([u16(0x000b), sha("sha256", area)]);
}

function kdfa(key, label, context, bits) {
  log.debug("Entering kdfa(). " + label);
  const blocks = [];
  for (let i = 1; blocks.length * 32 < bits / 8; i++) {
    blocks.push(nodeCrypto.createHmac("sha256", key).update(u32(i))
      .update(Buffer.from(label + "\0", "latin1")).update(context)
      .update(u32(bits)).digest());
  }
  log.debug("Leaving kdfa().");
  return Buffer.concat(blocks).subarray(0, bits / 8);
}

// A SOFTWARE TPM of `manufacturer`'s with a DevID under `devidCa`.
async function tpm(manufacturer, devidCa) {
  log.debug("Entering tpm().");
  const ek = await keyFor("rsa");
  const ak = await keyFor("rsa");
  const devid = await leaf("CN=device-42", devidCa, "ecdsa");
  const rsaDevid = await leaf("CN=device-rsa", devidCa, "rsa");
  const ekCert = await issue("CN=EK", ek, manufacturer, "key-encipherment",
    { subjectAltName: { present: true, critical: true, names: [
      { kind: "dirName", value: "CN=tpm-model" }] } });
  const akArea = rsaArea(ak.publicKey, TPM_AK, NO_ALG, RSASSA);
  const devidArea = eccArea(devid.key.publicKey);

  // An attestation key of this TPM's whose public area says something else.
  function akWith(attributes, pss) {
    log.debug("Entering akWith().");
    log.debug("Leaving akWith().");
    return { pss: !!pss, area: rsaArea(ak.publicKey, attributes, NO_ALG,
                                       pss ? RSAPSS : RSASSA) };
  }

  // The AK's certification of `area`: `{ attest, signature }`.
  function certify(area, signer) {
    log.debug("Entering certify().");
    const by = signer || { area: akArea, pss: false };
    const attest = Buffer.concat([u32(0xff544347), u16(0x8017),
      tpm2b(nameOf(by.area)), tpm2b(Buffer.alloc(0)), Buffer.alloc(17),
      Buffer.alloc(8), tpm2b(nameOf(area)), tpm2b(nameOf(area))]);
    const sig = nodeCrypto.sign("sha256", attest, by.pss
      ? { key: ak.privateKey, saltLength: 32, padding: PSS }
      : { key: ak.privateKey,
          padding: nodeCrypto.constants.RSA_PKCS1_PADDING });
    log.debug("Leaving certify().");
    return { attest: attest, signature: Buffer.concat([
      u16(by.pss ? 0x0016 : 0x0014), u16(0x000b), tpm2b(sig)]) };
  }

  // The attestation payload. `o` replaces a part: `certified` a certify(),
  // `ak` an akWith(), `area` and `devid` the DevID's, `ekPublic` a key.
  function payload(o) {
    log.debug("Entering payload().");
    const want = o || {};
    const area = want.area || devidArea;
    const c = want.certified || certify(area, want.ak);
    log.debug("Leaving payload().");
    return Buffer.from(JSON.stringify({
      DevIDCert: [(want.devid || devid).cert.der.toString("base64")],
      DevIDPub: (want.sized ? tpm2b(area) : area).toString("base64"),
      EKCert: ekCert.der.toString("base64"),
      EKPub: ekArea(want.ekPublic || ek.publicKey).toString("base64"),
      AKPub: (want.ak ? want.ak.area : akArea).toString("base64"),
      CertifiedDevID: c.attest.toString("base64"),
      CertificationSignature: c.signature.toString("base64") }));
  }

  // TPM2_ActivateCredential; null where the integrity value is wrong.
  function activate(credential, secret, area) {
    log.debug("Entering activate().");
    const seed = nodeCrypto.privateDecrypt({ key: ek.privateKey,
      padding: nodeCrypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256", oaepLabel: Buffer.from("IDENTITY\0", "latin1") },
      secret);
    const size = credential.readUInt16BE(0);
    const sealed = credential.subarray(2 + size);
    const expected = nodeCrypto.createHmac("sha256",
      kdfa(seed, "INTEGRITY", Buffer.alloc(0), 256))
      .update(sealed).update(nameOf(area)).digest();
    if (!expected.equals(credential.subarray(2, 2 + size))) {
      log.debug("Leaving activate(). Not this TPM's.");
      return null;
    }
    const decipher = nodeCrypto.createDecipheriv("aes-128-cfb",
      kdfa(seed, "STORAGE", nameOf(area), seed.length * 8),
      Buffer.alloc(16));
    const plain = Buffer.concat([decipher.update(sealed), decipher.final()]);
    log.debug("Leaving activate().");
    return plain.subarray(2, 2 + plain.readUInt16BE(0));
  }

  // The answer: the DevID's signature and the activated secret. `o.wrong`
  // answers another secret, `o.ak` and `o.devid` are as payload()'s; `seen`
  // takes whether the credential was activated.
  function answer(o, seen) {
    log.debug("Entering answer().");
    const want = o || {};
    log.debug("Leaving answer().");
    return function (challengeBytes) {
      const challenge = JSON.parse(challengeBytes.toString("utf8"));
      const recovered = activate(
        bytes(challenge.CredActivation.Credential),
        bytes(challenge.CredActivation.Secret),
        want.ak ? want.ak.area : akArea);
      if (seen) {
        seen.activated = !!recovered;
      }
      const secret = want.wrong || !recovered ? nodeCrypto.randomBytes(32)
                                              : recovered;
      return Buffer.from(JSON.stringify({
        DevID: nodeCrypto.sign("sha256", bytes(challenge.DevID),
          (want.devid || devid).key.privateKey).toString("base64"),
        CredActivation: secret.toString("base64") }));
    };
  }

  log.debug("Leaving tpm().");
  return { devid: devid, rsaDevid: rsaDevid,
           rsaDevidArea: rsaArea(rsaDevid.key.publicKey, 0x00040072, NO_ALG,
                                 RSASSA),
           akWith: akWith, certify: certify, payload: payload,
           answer: answer };
}

module.exports = {
  keyFor: keyFor, root: root, leaf: leaf, sha: sha,
  x509Payload: x509Payload, x509Answer: x509Answer,
  sshAuthority: sshAuthority, sshHost: sshHost,
  sshCertificate: sshCertificate, sshPayload: sshPayload,
  sshAnswer: sshAnswer, tpm: tpm, eccArea: eccArea,
  TPM_AK: TPM_AK, TPM_RESTRICTED: TPM_RESTRICTED,
  TPM_FIXED_TPM: TPM_FIXED_TPM, TPM_FIXED_PARENT: TPM_FIXED_PARENT
};
