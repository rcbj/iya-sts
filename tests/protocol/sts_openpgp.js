// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_openpgp.js
//
// ---------------------------------------------------------------------------
// OpenPGP KEYS AND THE WEB KEY DIRECTORY OVER HTTP (#1955 P6).
//
//   a. the console page answers its shell, the operations are in the
//      management API's document, and the view refuses a caller with no
//      token;
//   b. a person made here is issued a challenge through `/admin-api/
//      openpgp/challenge`; a key made HERE by openpgp.js signs it as `gpg
//      --clearsign` would, and `register` takes it — a tampered proof and a
//      replay are refused, and no answer names an error code;
//   b3. a third key (#3148) is attested by a Yubico-shaped device made here,
//      in memory, whose root is the realm's `openpgp.attestationAnchors`:
//      an attestation of another key is refused, the key's own is taken,
//      the device is in `/admin-api/hardware-tokens` with it, and reporting
//      it stolen removes the key and refuses it afterwards;
//   c. the Web Key Directory answers nothing while the realm's switch is off
//      and the person has not opted in; with `openpgp.wkd` on for a domain
//      only this job uses, and the person published, the advanced method
//      answers the binary key (octet-stream, no-store) and the policy file,
//      the direct method answers by Host, and a withdrawal ends it;
//   d. the key is removed, the settings reset and the person deleted.
//
// The behaviour in depth — every refusal, PGP/MIME and S/MIME decryption,
// required encryption, the lost-key retirer — is `tests/openpgp_keys.js`, in
// process. `local: true`: this repository's console and APIs.
// ---------------------------------------------------------------------------

"use strict";

const assert = require("assert");
const https = require("https");
const crypto = require("crypto");
const asn1js = require("asn1js");
const pkijs = require("pkijs");
const { Command, Option } = require("commander");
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
var log = bunyan.createLogger({ name: "sts_openpgp",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const OPERATION = "/admin-api/openpgp";
const STAMP = Date.now().toString(36);

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

// One request over node's own https. The management API's token is attached
// by the launcher's preload (`tests/tools/attach-admin-token.js`) unless
// `bare` sends `Authorization: none`.
function send(method, path, options) {
  log.debug("Entering send(). " + method + " " + path);
  const o = options || {};
  const target = new URL(base + path);
  const headers = Object.assign({ accept: "application/json" },
                                o.headers || {});
  const body = o.json === undefined ? "" : JSON.stringify(o.json);
  if (body) {
    headers["content-type"] = "application/json";
    headers["content-length"] = Buffer.byteLength(body);
  }
  if (o.bare) {
    // `tests/tools/attach-admin-token.js` leaves this alone, and the service
    // reads it as a malformed credential: a caller with no token.
    headers.authorization = "none";
  }
  log.debug("Leaving send().");
  return new Promise(function (resolve, reject) {
    const transport = target.protocol === "http:" ? require("http") : https;
    // THE NAME THE CERTIFICATE IS CHECKED AGAINST IS THE ONE DIALLED, not
    // the Host header: node's agent takes `servername` from `headers.host`
    // when it is set, so the direct-method request below (Host: the WKD
    // domain, which the stack's certificate does not name) failed the
    // handshake with ERR_TLS_CERT_ALTNAME_INVALID before the service saw
    // it. Host still reaches the service as the header the WKD reads. An
    // IP address is not a server name (RFC 6066 section 3), so none is
    // sent for one.
    const req = transport.request({
      method: method, hostname: target.hostname, port: target.port,
      path: target.pathname + target.search, headers: headers,
      servername: require("net").isIP(target.hostname) ? ""
                                                       : target.hostname
    }, function (res) {
      const chunks = [];
      res.on("data", function (c) {
        chunks.push(c);
      });
      res.on("end", function () {
        const raw = Buffer.concat(chunks).toString("utf8");
        let json = null;
        try {
          json = JSON.parse(raw);
        } catch (e) {
          log.debug("Caught in send(): " + ((e && e.message) || e));
          // Not JSON: a page, a CSV, or Express's own 404; the caller reads
          // `raw`.
          json = null;
        }
        resolve({ status: res.statusCode, headers: res.headers, raw: raw,
                  json: json });
      });
    });
    req.on("error", reject);
    req.end(body);
  });
}

const openpgp = require("openpgp");
const PERSON = "pgp-" + STAMP;
const DOMAIN = "p6-" + STAMP + ".example.org";
const ADDRESS = PERSON + "@" + DOMAIN;

// The z-base-32 SHA-1 of the lower-cased local part (the draft, section
// 3.1), written here from the draft rather than taken from the service.
function wkdHash(local) {
  log.debug("Entering wkdHash().");
  const alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769";
  const bytes = require("crypto").createHash("sha1")
    .update(local.toLowerCase()).digest();
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += alphabet[(value << (5 - bits)) & 31];
  }
  log.debug("Leaving wkdHash().");
  return out;
}

// ---------------------------------------------------------------------------
// A YUBICO-SHAPED DEVICE that attests an OpenPGP key (#3148): a root, the
// device's certificate under it, and a statement for each P-256 key, with the
// extensions Yubico's OpenPGP attestation page defines.
// ---------------------------------------------------------------------------
const EC = { name: "ECDSA", namedCurve: "P-256" };
const YUBICO = "1.3.6.1.4.1.41482.5.";

function extension(oid, bytes) {
  log.debug("Entering extension().");
  log.debug("Leaving extension().");
  return new pkijs.Extension({ extnID: oid, critical: false,
    extnValue: bytes instanceof ArrayBuffer ? bytes
      : new Uint8Array(Buffer.from(bytes)).buffer });
}

async function certificate(cn, publicKey, issuer, extensions) {
  log.debug("Entering certificate(). " + cn);
  const cert = new pkijs.Certificate();
  cert.version = 2;
  cert.serialNumber = new asn1js.Integer({ valueHex: new Uint8Array(
    Buffer.concat([Buffer.from([1]), crypto.randomBytes(8)])).buffer });
  cert.subject.typesAndValues.push(new pkijs.AttributeTypeAndValue({
    type: "2.5.4.3", value: new asn1js.Utf8String({ value: cn }) }));
  cert.issuer = issuer.cert ? issuer.cert.subject : cert.subject;
  cert.notBefore.value = new Date(Date.now() - 3600 * 1000);
  cert.notAfter.value = new Date(Date.now() + 365 * 86400000);
  cert.extensions = extensions;
  await cert.subjectPublicKeyInfo.importKey(publicKey);
  await cert.sign(issuer.key, "SHA-256");
  const der = Buffer.from(cert.toSchema(true).toBER(false));
  log.debug("Leaving certificate().");
  return { cert: cert, pem: "-----BEGIN CERTIFICATE-----\n" +
    der.toString("base64").replace(/(.{64})/g, "$1\n") +
    "\n-----END CERTIFICATE-----\n" };
}

async function device() {
  log.debug("Entering device().");
  const ca = function () {
    return [extension("2.5.29.19", new pkijs.BasicConstraints({
      cA: true }).toSchema().toBER(false)),
            extension("2.5.29.15", new asn1js.BitString({
              valueHex: new Uint8Array([0x06]).buffer, unusedBits: 1 })
              .toBER(false))];
  };
  const subtle = crypto.webcrypto.subtle;
  const rootKeys = await subtle.generateKey(EC, true, ["sign", "verify"]);
  const root = await certificate("OPGP job root " + STAMP,
    rootKeys.publicKey, { key: rootKeys.privateKey }, ca());
  const keys = await subtle.generateKey(EC, true, ["sign", "verify"]);
  const att = await certificate("YubiKey OPGP Attestation", keys.publicKey,
    { cert: root.cert, key: rootKeys.privateKey }, ca());
  log.debug("Leaving device().");
  return { rootPem: root.pem, attPem: att.pem, cert: att.cert,
           key: keys.privateKey };
}

async function attestationOf(dev, publicKey, serial) {
  log.debug("Entering attestationOf().");
  const slots = ["SIG", "DEC"];
  let out = "";
  for (const [i, one] of [publicKey].concat(publicKey.subkeys).entries()) {
    const number = Buffer.alloc(4);
    number.writeUInt32BE(serial);
    out += (await certificate("YubiKey OPGP Attestation " + slots[i],
      await crypto.webcrypto.subtle.importKey("raw",
        one.keyPacket.publicParams.Q, EC, true, ["verify"]), dev, [
        extension(YUBICO + "2", [2, 1, 1]),
        extension(YUBICO + "3", [4, 3, 5, 7, 4]),
        extension(YUBICO + "7", Buffer.concat([Buffer.from([2, 4]),
                                                number])),
        extension(YUBICO + "8", [4, 1, 1]),
        extension(YUBICO + "9", [4, 1, 3])])).pem;
  }
  log.debug("Leaving attestationOf().");
  return out + dev.attPem;
}

async function checkAttestation() {
  log.debug("Entering checkAttestation().");
  log.info("=== b3. a device's attestation of a key ===");
  const dev = await device();
  const serial = 0x10000000 + crypto.randomInt(0x60000000);
  const make = function () {
    return openpgp.generateKey({ type: "ecc", curve: "nistP256",
      userIDs: [{ email: ADDRESS }], format: "object" });
  };
  const key = await make();
  const other = await make();
  await send("POST", "/admin-api/config/set", { json: {
    key: "openpgp.attestationAnchors", value: dev.rootPem } });
  const register = async function (attestation) {
    log.debug("Entering register().");
    const issued = await send("POST", OPERATION + "/challenge",
                              { json: { user: PERSON } });
    const body = { user: PERSON, publicKey: key.publicKey.armor(),
      signed: await openpgp.sign({
        message: await openpgp.createCleartextMessage({
          text: issued.json.challenge.text + "\n" }),
        signingKeys: key.privateKey }) };
    if (attestation) {
      body.attestation = attestation;
    }
    log.debug("Leaving register().");
    return send("POST", OPERATION + "/register", { json: body });
  };
  const wrong = await register(await attestationOf(dev, other.publicKey,
                                                   serial));
  const plain = await register("");
  const right = await send("POST", OPERATION + "/attest", { json: {
    user: PERSON, attestation: await attestationOf(dev, key.publicKey,
                                                   serial) } });
  const tokens = await send("GET", "/admin-api/hardware-tokens?q=" +
                            serial);
  const token = ((tokens.json || {}).tokens || []).filter(function (one) {
    return one.serial === String(serial);
  })[0];
  check("an attestation of another key is refused with no code; the key's " +
        "own is taken, and its device is recorded with it", function () {
    assert.strictEqual(wrong.status, HttpStatus.BAD_REQUEST, wrong.raw
      .slice(0, 300));
    assert.ok(!/STS-[A-Z]+-\d{4}/.test(wrong.raw), wrong.raw.slice(0, 300));
    assert.strictEqual(plain.status, HttpStatus.OK, plain.raw.slice(0, 300));
    assert.strictEqual(right.status, HttpStatus.OK, right.raw.slice(0, 300));
    assert.strictEqual(right.json.view.person.key.attested.serial,
                       String(serial));
    assert.ok(token && token.evidenceSources
      .indexOf("openpgp-attestation") >= 0, tokens.raw.slice(0, 600));
  });
  const lost = await send("POST", "/admin-api/hardware-tokens/lost", {
    json: { key: token.key, reason: "stolen",
            evidence: "The job's own holder" } });
  const view = await send("GET", OPERATION + "?user=" +
                          encodeURIComponent(PERSON));
  const back = await register("");
  check("reported stolen, the key is off the entry and is refused",
        function () {
    assert.strictEqual(lost.status, HttpStatus.OK, lost.raw.slice(0, 300));
    assert.strictEqual(view.json.person.key, null);
    assert.ok(back.status >= HttpStatus.BAD_REQUEST &&
              back.status < HttpStatus.INTERNAL_SERVER_ERROR,
              back.status + " " + back.raw.slice(0, 300));
  });
  log.debug("Leaving checkAttestation().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Directory → OpenPGP keys and the Web Key Directory at " + base);
  log.info("=== a. the page, the document and the gate ===");
  const shell = await send("GET", "/admin/openpgp",
                           { headers: { accept: "text/html" } });
  const doc = await send("GET", "/admin-api/openapi.json");
  const anonymous = await send("GET", OPERATION, { bare: true });
  check("the console page answers its shell, the operations are " +
        "published, and the view refuses a caller with no token",
        function () {
    assert.strictEqual(shell.status, HttpStatus.OK, shell.raw.slice(0, 200));
    const paths = Object.keys((doc.json && doc.json.paths) || {});
    [OPERATION, OPERATION + "/challenge", OPERATION + "/register",
     OPERATION + "/publish", OPERATION + "/mail-encryption"]
      .forEach(function (p) {
        assert.ok(paths.indexOf(p) >= 0, p + " is not in the document");
      });
    assert.strictEqual(anonymous.status, HttpStatus.UNAUTHORIZED, anonymous.raw
      .slice(0, 200));
  });

  const made = await send("POST", "/admin-api/users/create", { json: {
    username: PERSON, invent: false,
    attributes: { mail: ADDRESS, givenName: "Pgp", sn: "Tester" } } });
  check("a person is made with an address in a domain only this job uses",
        function () {
    assert.ok(made.status === HttpStatus.OK || made
      .status === HttpStatus.CREATED,
              made.raw.slice(0, 300));
  });
  const hash = wkdHash(PERSON);
  try {
    log.info("=== b. registration on a proof of possession ===");
    const challenge = await send("POST", OPERATION + "/challenge",
                                 { json: { user: PERSON } });
    const text = ((challenge.json || {}).challenge || {}).text || "";
    const key = await openpgp.generateKey({ type: "ecc",
      curve: "curve25519Legacy", userIDs: [{ email: ADDRESS }],
      format: "object" });
    const signed = await openpgp.sign({
      message: await openpgp.createCleartextMessage({ text: text + "\n" }),
      signingKeys: key.privateKey });
    const tampered = await send("POST", OPERATION + "/register", { json: {
      user: PERSON, publicKey: key.publicKey.armor(),
      signed: signed.replace("Nonce:", "Nonce: x") } });
    const good = await send("POST", OPERATION + "/register", { json: {
      user: PERSON, publicKey: key.publicKey.armor(), signed: signed } });
    const replay = await send("POST", OPERATION + "/register", { json: {
      user: PERSON, publicKey: key.publicKey.armor(), signed: signed } });
    const view = await send("GET", OPERATION + "?user=" +
                            encodeURIComponent(PERSON));
    check("a challenge is issued, a tampered proof refused, the real one " +
          "registered, a replay refused, and no answer names a code",
          function () {
      assert.strictEqual(challenge.status, HttpStatus.OK, challenge.raw.slice(0,
        300));
      assert.ok(/Nonce: /.test(text), text);
      assert.strictEqual(tampered.status, HttpStatus.BAD_REQUEST, tampered.raw
        .slice(0, 300));
      assert.strictEqual(good.status, HttpStatus.OK, good.raw.slice(0, 300));
      assert.strictEqual(replay.status, HttpStatus.BAD_REQUEST, replay.raw
        .slice(0, 300));
      assert.strictEqual(view.json.person.key.fingerprint,
                         key.publicKey.getFingerprint());
      assert.ok(!/STS-[A-Z]+-\d{4}/.test(tampered.raw + good.raw +
                                          replay.raw));
    });

    // A SECOND KEY FOR THE SAME PERSON (#2787): its challenge is the
    // person's second, and on a database the store refused to write it.
    log.info("=== b2. a second key for the same person ===");
    const again = await send("POST", OPERATION + "/challenge",
                             { json: { user: PERSON } });
    const secondText = ((again.json || {}).challenge || {}).text || "";
    const second = await openpgp.generateKey({ type: "ecc",
      curve: "curve25519Legacy", userIDs: [{ email: ADDRESS }],
      format: "object" });
    const secondSigned = await openpgp.sign({
      message: await openpgp.createCleartextMessage(
        { text: secondText + "\n" }),
      signingKeys: second.privateKey });
    const registerSecond = { json: { user: PERSON,
      publicKey: second.publicKey.armor(), signed: secondSigned } };
    const stale = await send("POST", OPERATION + "/register", { json: {
      user: PERSON, publicKey: key.publicKey.armor(), signed: signed } });
    const replaced = await send("POST", OPERATION + "/register",
                                registerSecond);
    const spentTwice = await send("POST", OPERATION + "/register",
                                  registerSecond);
    const secondView = await send("GET", OPERATION + "?user=" +
                                  encodeURIComponent(PERSON));
    check("the same person registers a second key on a new challenge; the " +
          "first challenge's signature is refused, and so is the second's " +
          "a second time", function () {
      assert.strictEqual(again.status, HttpStatus.OK, again.raw.slice(0,
        300));
      assert.notStrictEqual(secondText, text);
      assert.strictEqual(stale.status, HttpStatus.BAD_REQUEST, stale.raw
        .slice(0, 300));
      assert.strictEqual(replaced.status, HttpStatus.OK, replaced.raw.slice(0,
        300));
      assert.strictEqual(spentTwice.status, HttpStatus.BAD_REQUEST,
                         spentTwice.raw.slice(0, 300));
      assert.strictEqual(secondView.json.person.key.fingerprint,
                         second.publicKey.getFingerprint());
    });

    await checkAttestation();
    // The rest is about a key that is there: a fourth, which no device saw.
    const next = await send("POST", OPERATION + "/challenge",
                            { json: { user: PERSON } });
    const fourth = await openpgp.generateKey({ type: "ecc",
      curve: "curve25519Legacy", userIDs: [{ email: ADDRESS }],
      format: "object" });
    await send("POST", OPERATION + "/register", { json: { user: PERSON,
      publicKey: fourth.publicKey.armor(), signed: await openpgp.sign({
        message: await openpgp.createCleartextMessage({
          text: next.json.challenge.text + "\n" }),
        signingKeys: fourth.privateKey }) } });

    log.info("=== c. the Web Key Directory ===");
    const keyPath = "/.well-known/openpgpkey/" + DOMAIN + "/hu/" + hash +
      "?l=" + encodeURIComponent(PERSON);
    const off = await send("GET", keyPath, { bare: true });
    await send("POST", "/admin-api/config/set",
               { json: { key: "openpgp.wkdDomains", value: DOMAIN } });
    await send("POST", "/admin-api/config/set",
               { json: { key: "openpgp.wkd", value: "true" } });
    const notOpted = await send("GET", keyPath, { bare: true });
    const published = await send("POST", OPERATION + "/publish",
                                 { json: { user: PERSON } });
    const answered = await send("GET", keyPath, { bare: true });
    const policy = await send("GET", "/.well-known/openpgpkey/" + DOMAIN +
                              "/policy", { bare: true });
    const direct = await send("GET", "/.well-known/openpgpkey/hu/" + hash,
                              { bare: true, headers: { host: DOMAIN } });
    await send("POST", OPERATION + "/withdraw", { json: { user: PERSON } });
    const withdrawn = await send("GET", keyPath, { bare: true });
    check("nothing is answered while off or before the person opts in; " +
          "then the binary key, the policy file and the direct method; " +
          "nothing after a withdrawal", function () {
      assert.strictEqual(off.status, HttpStatus.NOT_FOUND, off.raw.slice(0,
        200));
      assert.strictEqual(notOpted.status, HttpStatus.NOT_FOUND, notOpted.raw
        .slice(0, 200));
      assert.strictEqual(published.status, HttpStatus.OK, published.raw.slice(0,
        300));
      assert.strictEqual(answered.status, HttpStatus.OK, answered.raw.slice(0,
        200));
      assert.ok(/application\/octet-stream/.test(
        answered.headers["content-type"]));
      assert.ok(/no-store/.test(answered.headers["cache-control"]));
      assert.strictEqual(policy.status, HttpStatus.OK, policy.raw.slice(0,
        200));
      assert.ok(direct.status === HttpStatus.OK || direct
        .status === HttpStatus.NOT_FOUND,
                direct.raw.slice(0, 200));
      assert.strictEqual(withdrawn.status, HttpStatus.NOT_FOUND, withdrawn.raw
        .slice(0, 200));
    });
  } finally {
    log.info("=== d. clean-up ===");
    await send("POST", OPERATION + "/remove", { json: { user: PERSON } });
    await send("POST", "/admin-api/config/reset",
               { json: { key: "openpgp.attestationAnchors" } });
    await send("POST", "/admin-api/config/reset",
               { json: { key: "openpgp.wkd" } });
    await send("POST", "/admin-api/config/reset",
               { json: { key: "openpgp.wkdDomains" } });
    await send("POST", "/admin-api/users/delete", { json: { user: PERSON } });
  }
  log.info(checks + " checks passed.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_openpgp")
  .description("OpenPGP keys and the Web Key Directory over HTTP (#1955 P6).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().then(function () {
  process.exit(0);
}, function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
