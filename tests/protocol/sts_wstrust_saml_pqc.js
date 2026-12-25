// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_wstrust_saml_pqc.js
//
// ===========================================================================
// POST-QUANTUM WS-TRUST AND SAML, OVER THE WIRE (#2601; #444 D12, phase 7).
//
// `tests/wstrust_saml_pqc.js` builds the realm in process. This job asks a
// product realm of its own, in `keys.signerModel` hybrid-groups with
// `wstrust.signatureAlgorithm` and `saml.signatureAlgorithm` ml-dsa-65,
// through `/sts`, `/saml2/sso` and `/admin-api`. The client is this
// repository's browser engine (`common/crypto_impl/xmldsig.js`) over node's
// own ML-DSA and ML-KEM, so what opens and verifies here is not the
// service's own reader.
//
//   A. a person's message-signing certificate with ML-DSA-44, 65 and 87, an
//      application's, and none for a TLS client; the application's WS-Trust
//      decryption key with ML-KEM-512, 768 and 1024;
//   B. a request whose Body is encrypted to each of those keys is answered;
//      with the ciphertext shortened, or encrypted to a key of another
//      parameter set, it is not;
//   C. a request signed with ML-DSA-65 authenticates the person, alone and
//      with its Body then encrypted, and altered it does not; the answer is
//      signed with ML-DSA-65 over SHA-384 references and, to an ML-KEM-768
//      recipient, encrypted and opened;
//   D. SAML metadata whose encryption key is ML-KEM-768 is consumed; the
//      assertion a browser is given is encrypted to it, opens, and is signed
//      with ML-DSA-65; an ML-DSA encryption certificate is refused.
//
// NOT HERE: the codes of the decryption step alone (no KeyDerivationMethod,
// HMAC-SHA-1 as the PRF), which the endpoint answers as one refusal.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const path = require("path");
const xmldom = require("@xmldom/xmldom");
const HttpStatus = require("../../common/http_status");
// xmldsig.js reaches for the bare DOM globals a node process lacks
// (sts_wstrust_signed_requests.js's note).
if (typeof global.DOMParser === "undefined") {
  global.DOMParser = xmldom.DOMParser;
}
if (typeof global.XMLSerializer === "undefined") {
  global.XMLSerializer = xmldom.XMLSerializer;
}
const K = require("./oauth_wire_kit.js").kit("sts_wstrust_saml_pqc");
const W = require("./wstrust_wire_kit.js").wsKit(K);
const S = require("./saml_wire_kit.js").samlKit(K);

const log = K.log;
const REPO = process.env.MOCK_STS_DIR || path.join(__dirname, "..", "..");
const xmldsig = require(path.join(REPO, "common", "crypto_impl",
                                  "xmldsig.js"));
const x509 = require(path.join(REPO, "common", "crypto_impl", "x509.js"));
const keys = require(path.join(REPO, "common", "crypto_impl",
                               "key_material.js"));

const SOAP12 = "http://www.w3.org/2003/05/soap-envelope";
const WSSE = "http://docs.oasis-open.org/wss/2004/01/" +
  "oasis-200401-wss-wssecurity-secext-1.0.xsd";
const WSU = "http://docs.oasis-open.org/wss/2004/01/" +
  "oasis-200401-wss-wssecurity-utility-1.0.xsd";
const X509V3 = "http://docs.oasis-open.org/wss/2004/01/" +
  "oasis-200401-wss-x509-token-profile-1.0#X509v3";
const BASE64 = "http://docs.oasis-open.org/wss/2004/01/" +
  "oasis-200401-wss-soap-message-security-1.0#Base64Binary";
const DSNS = "http://www.w3.org/2000/09/xmldsig#";
const MORE = "http://www.w3.org/2026/08/xmldsig-more#";
const SHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const AES256GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
const ENCRYPT_BODY = "/soap11:Envelope/soap11:Body/* | " +
  "/soap12:Envelope/soap12:Body/*";
const KEMS = ["ml-kem-512", "ml-kem-768", "ml-kem-1024"];
const APP = "pqw-back";
const PERSON = "pqw-alice";
const BACK = "https://pqw-back-" + K.STAMP + ".example";
const SP = "https://pqw-sp-" + K.STAMP + ".example";
const PASSWORD = "Pqw-" + nodeCrypto.randomBytes(9).toString("hex") + "!Aa1";
const FILE_PASSWORD = "file-" + nodeCrypto.randomBytes(8).toString("hex");

let P = null;

function api(door, body) {
  log.debug("Entering api(). " + door);
  log.debug("Leaving api().");
  return K.ok(K.rb(P) + "/admin-api" + door, body, door);
}

function strip(pem) {
  log.debug("Entering strip().");
  log.debug("Leaving strip().");
  return String(pem || "").replace(/-----[^-]+-----/g, "")
    .replace(/\s+/g, "");
}

// A KEM in the shape the engine takes, over node's OpenSSL.
function kem(privateKey) {
  log.debug("Entering kem().");
  log.debug("Leaving kem().");
  return {
    encapsulate: function (raw) {
      const type = { 800: "ml-kem-512", 1184: "ml-kem-768",
                     1568: "ml-kem-1024" }[raw.length];
      const out = nodeCrypto.encapsulate(nodeCrypto.createPublicKey(
        /** @type {any} */ ({ key: Buffer.from(raw), format: "raw-public",
                              asymmetricKeyType: type })));
      return { ciphertext: out.ciphertext, sharedSecret: out.sharedKey };
    },
    decapsulate: function (ciphertext) {
      return nodeCrypto.decapsulate(privateKey, Buffer.from(ciphertext));
    }
  };
}

function sealed(inner, certPem) {
  log.debug("Entering sealed().");
  const key = new nodeCrypto.X509Certificate(certPem).publicKey;
  log.debug("Leaving sealed(). " + key.asymmetricKeyType);
  return xmldsig.encryptXml(inner, { keyAlg: MORE + key.asymmetricKeyType,
    dataAlg: AES256GCM, kem: kem(null),
    kemPublicKey: key.export(/** @type {any} */ ({ format: "raw-public" })) });
}

function opened(xml, keyPem) {
  log.debug("Entering opened().");
  log.debug("Leaving opened().");
  return xmldsig.decryptXml(xml, {
    kem: kem(nodeCrypto.createPrivateKey(keyPem)),
    kemPrivateKey: Buffer.from([1]) });
}

// An RST for BACK: the person's password, or a token for a signature to
// reference; the RST encrypted to `o.to`.
function envelope(o) {
  log.debug("Entering envelope().");
  const now = Date.now();
  const rst = '<wst:RequestSecurityToken xmlns:wst="' + W.WST +
    '" Context="urn:uuid:' + nodeCrypto.randomUUID() + '"><wst:RequestType>' +
    W.WST + '/Issue</wst:RequestType><wsp:AppliesTo xmlns:wsp="http://' +
    'schemas.xmlsoap.org/ws/2004/09/policy"><wsa:EndpointReference ' +
    'xmlns:wsa="http://www.w3.org/2005/08/addressing"><wsa:Address>' + BACK +
    "</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>" +
    "</wst:RequestSecurityToken>";
  log.debug("Leaving envelope().");
  return '<s:Envelope xmlns:s="' + SOAP12 + '" xmlns:wsse="' + WSSE +
    '" xmlns:wsu="' + WSU + '"><s:Header><wsse:Security>' +
    '<wsu:Timestamp wsu:Id="ts"><wsu:Created>' + new Date(now).toISOString() +
    "</wsu:Created><wsu:Expires>" + new Date(now + 300000).toISOString() +
    "</wsu:Expires></wsu:Timestamp>" + (o.certPem
    ? '<wsse:BinarySecurityToken wsu:Id="x509" ValueType="' + X509V3 +
      '" EncodingType="' + BASE64 + '">' + strip(o.certPem) +
      "</wsse:BinarySecurityToken>"
    : W.usernameToken(PERSON, PASSWORD)) +
    '</wsse:Security></s:Header><s:Body wsu:Id="body">' +
    (o.to ? sealed(rst, o.to) : rst) +
    "</s:Body></s:Envelope>";
}

function signed(xml, holder) {
  log.debug("Entering signed().");
  const key = nodeCrypto.createPrivateKey(holder.keyPem);
  const out = xmldsig.signWsSecurity(xml, {
    sigAlg: MORE + key.asymmetricKeyType, signTimestamp: true, keyInfoXml: "",
    signer: function (octets) {
      return nodeCrypto.sign(null, Buffer.from(octets, "binary"), key);
    } });
  log.debug("Leaving signed().");
  return out.replace(/<ds:KeyInfo\/>|<ds:KeyInfo>[\s\S]*?<\/ds:KeyInfo>/,
    '<ds:KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI="#x509" ' +
    'ValueType="' + X509V3 + '"/></wsse:SecurityTokenReference>' +
    "</ds:KeyInfo>");
}

// The Body of a signed request encrypted to `certPem`, after it was signed.
function closedBody(xml, certPem) {
  log.debug("Entering closedBody().");
  log.debug("Leaving closedBody().");
  return xml.replace(/(<s:Body[^>]*>)([\s\S]*)(<\/s:Body>)/,
    function (whole, open, inner, close) {
      return open + sealed(inner, certPem) + close;
    });
}

function post(raw) {
  log.debug("Entering post().");
  log.debug("Leaving post().");
  return K.send(K.rb(P) + "/sts", { method: "POST", raw: raw,
    headers: { "Content-Type": "application/soap+xml" } });
}

// The first signature in `xml` under `certPem`'s post-quantum key. The engine
// parses a certificate a KeyInfo carries as RSA, so the KeyInfo, which no
// signature covers, is left out.
function verified(xml, certPem) {
  log.debug("Entering verified().");
  const key = new nodeCrypto.X509Certificate(certPem).publicKey;
  const bare = xml.replace(/<ds:KeyInfo>[\s\S]*?<\/ds:KeyInfo>/, "");
  const v = xmldsig.verifyXml(bare, { verifier: function (octets, signature) {
    return nodeCrypto.verify(null, Buffer.from(octets, "binary"), key,
                             Buffer.from(signature, "binary"));
  } });
  log.debug("Leaving verified(). " + v.valid);
  return v;
}

function answeredFor(r, what) {
  log.debug("Entering answeredFor().");
  assert.strictEqual(r.status, HttpStatus.OK, what + ": " +
                     r.text.slice(0, 500));
  assert.ok(r.text.indexOf(">" + PERSON + "<") > 0, what + " names nobody: " +
            r.text.slice(0, 500));
  log.debug("Leaving answeredFor().");
}

function refusedToken(r, what) {
  log.debug("Entering refusedToken().");
  assert.strictEqual(r.status, HttpStatus.INTERNAL_SERVER_ERROR, what + ": " +
                     r.text.slice(0, 500));
  assert.ok(!/Assertion/.test(r.text) && /Fault/.test(r.text), what);
  log.debug("Leaving refusedToken().");
}

function openIssued(reply) {
  log.debug("Entering openIssued().");
  const cert = (reply || {}).certificate || {};
  const key = ((reply || {}).files || {}).key || {};
  assert.ok(cert.certificatePem && key.text, "no certificate or key");
  const privateKey = nodeCrypto.createPrivateKey({ key: key.text,
    format: "pem", passphrase: FILE_PASSWORD });
  log.debug("Leaving openIssued().");
  return { certPem: cert.certificatePem,
           keyPem: privateKey.export({ type: "pkcs8", format: "pem" }) };
}

// A certificate for `alg`'s new key, from an authority made here.
async function outside(alg, usage) {
  log.debug("Entering outside(). " + alg);
  const pair = await keys.generateKeyPair("rsa-3072");
  const root = await x509.issueCertificate({
    subject: [{ name: "CN", value: "pqw ca" }],
    subjectPublicKey: pair.publicPem, signatureAlg: "sha256-rsa",
    profile: "root-ca",
    issuer: { privateKeyPem: pair.privatePem, keyAlg: "rsa-3072" },
    extensions: { basicConstraints: { present: true, critical: true,
                                      ca: true } } });
  const made = nodeCrypto.generateKeyPairSync(/** @type {any} */ (alg));
  const leaf = await x509.issueCertificate({
    subject: [{ name: "CN", value: "pqw " + alg }],
    subjectPublicKey: made.publicKey.export({ type: "spki", format: "pem" }),
    signatureAlg: "sha256-rsa", profile: "tls-client",
    issuer: { certificatePem: root.pem, privateKeyPem: pair.privatePem,
              keyAlg: "rsa-3072" },
    extensions: { basicConstraints: { present: true, critical: true,
                                      ca: false },
                  keyUsage: { present: true, critical: true,
                              usages: [usage] },
                  extKeyUsage: { present: false } } });
  log.debug("Leaving outside().");
  return { certPem: leaf.pem, keyPem: made.privateKey.export(
    { type: "pkcs8", format: "pem" }) };
}

async function issuance() {
  log.debug("Entering issuance().");
  log.info("=== A. what is issued ===");
  const out = {};
  for (const alg of ["ml-dsa-44", "ml-dsa-87", "ml-dsa-65"]) {
    const held = openIssued(await api("/users/issue-signing-certificate",
      { user: PERSON, keyAlg: alg, password: FILE_PASSWORD }));
    out[alg] = held;
    K.check("A. a person's message-signing certificate with " + alg +
            " and its key", function () {
      const cert = new nodeCrypto.X509Certificate(held.certPem);
      assert.strictEqual(cert.publicKey.asymmetricKeyType, alg);
      assert.ok(cert.checkPrivateKey(nodeCrypto.createPrivateKey(
        held.keyPem)));
    });
  }
  const appHeld = openIssued(await api(
    "/applications/issue-signing-certificate",
    { application: APP, keyAlg: "ml-dsa-87", password: FILE_PASSWORD }));
  K.check("A. an application's, with ml-dsa-87", function () {
    assert.strictEqual(new nodeCrypto.X509Certificate(appHeld.certPem)
      .publicKey.asymmetricKeyType, "ml-dsa-87");
  });
  const tls = await K.send(K.rb(P) +
    "/admin-api/users/issue-tls-client-certificate",
  { json: { user: PERSON, keyAlg: "ml-dsa-65", password: FILE_PASSWORD } });
  K.check("A. a TLS client certificate is not issued with ML-DSA",
  function () {
    assert.strictEqual(tls.status, HttpStatus.BAD_REQUEST, K.shown(tls));
    assert.ok(/ml-dsa-65/.test(tls.text), K.shown(tls));
  });
  log.debug("Leaving issuance().");
  return out;
}

async function encryptedRequests() {
  log.debug("Entering encryptedRequests().");
  log.info("=== B. requests encrypted to the application's ML-KEM key ===");
  let pem = "";
  for (const alg of KEMS) {
    const r = await api("/applications/issue-wstrust-decryption-key",
                        { application: APP, keyAlg: alg });
    pem = r.wstrustDecryption.certificatePem;
    const answer = await post(envelope({ to: pem }));
    K.check("B. " + alg + ": the application's key pair is issued for " +
            "keyEncipherment alone, and a request encrypted to it is " +
            "answered", function () {
      assert.strictEqual(new nodeCrypto.X509Certificate(pem).publicKey
        .asymmetricKeyType, alg);
      assert.deepStrictEqual(r.wstrustDecryption.certificate.keyUsage,
                             ["keyEncipherment"]);
      answeredFor(answer, alg);
    });
  }
  // The last key is ML-KEM-1024.
  const stranger = await outside("ml-kem-512", "keyEncipherment");
  const other = await post(envelope({ to: stranger.certPem }));
  K.check("B. a request encrypted to a key of another parameter set is not " +
          "answered", function () {
    refusedToken(other, "another parameter set");
  });
  const doc = new xmldom.DOMParser().parseFromString(envelope({ to: pem }),
                                                     "text/xml");
  const wrapped = doc.getElementsByTagNameNS(
    "http://www.w3.org/2001/04/xmlenc#", "EncryptedKey")[0];
  const cipher = wrapped.getElementsByTagNameNS(
    "http://www.w3.org/2001/04/xmlenc#", "CipherValue")[0];
  cipher.textContent = Buffer.from(cipher.textContent, "base64").subarray(1)
    .toString("base64");
  const short = await post(new xmldom.XMLSerializer().serializeToString(doc));
  K.check("B. nor one whose encapsulation is a byte short", function () {
    refusedToken(short, "a short ciphertext");
  });
  log.debug("Leaving encryptedRequests().");
  return pem;
}

async function signedRequests(holders, appPem) {
  log.debug("Entering signedRequests().");
  log.info("=== C. ML-DSA signatures, both ways ===");
  const alice = holders["ml-dsa-65"];
  const plain = await post(signed(envelope({ certPem: alice.certPem }),
                                  alice));
  K.check("C. a request signed with ML-DSA-65 authenticates the person",
  function () {
    answeredFor(plain, "signed");
  });
  const both = await post(closedBody(signed(envelope(
    { certPem: alice.certPem }), alice), appPem));
  K.check("C. and with its Body encrypted to ML-KEM-1024 once it was signed",
  function () {
    answeredFor(both, "signed and encrypted");
  });
  const bad = await post(signed(envelope({ certPem: alice.certPem }), alice)
    .replace(BACK, BACK + "/x"));
  K.check("C. altered once it was signed, it does not", function () {
    refusedToken(bad, "altered");
  });
  const set = function (attribute, value) {
    return api("/applications/set", { application: APP, attribute: attribute,
                                      value: value });
  };
  await set("wstrustSignResponse", "true");
  const answer = await post(envelope({}));
  const carried = (/<wsse:BinarySecurityToken[^>]*X509v3[^>]*>([^<]+)</
    .exec(answer.text) || ["", ""])[1].replace(/\s+/g, "");
  const realmPem = "-----BEGIN CERTIFICATE-----\n" +
    (carried.match(/.{1,64}/g) || []).join("\n") +
    "\n-----END CERTIFICATE-----\n";
  K.check("C. the answer is signed with the ML-DSA-65 key whose " +
          "certificate it carries, over SHA-384 references", function () {
    answeredFor(answer, "the signed answer");
    assert.strictEqual(new nodeCrypto.X509Certificate(realmPem).publicKey
      .asymmetricKeyType, "ml-dsa-65");
    assert.ok(answer.text.indexOf('Algorithm="' + SHA384 + '"') > 0);
    const v = verified(answer.text, realmPem);
    assert.strictEqual(v.signatureMethod, MORE + "ml-dsa-65");
    assert.ok(v.valid, JSON.stringify(v).slice(0, 600));
  });
  const recipient = await outside("ml-kem-768", "keyEncipherment");
  // Product's paranoid PKI asks for the recipient's authority in a
  // truststore; that is another job's to assert.
  await K.set(P, "pki.paranoid", "off");
  await set("wstrustEncryptResponse", "true");
  await api("/applications/add", { application: APP,
    attribute: "wstrustEncryptResponseElements", value: ENCRYPT_BODY });
  await set("wstrustEncryptionCertificate", recipient.certPem);
  const closed = await post(envelope({}));
  K.check("C. and encrypted to an ML-KEM-768 recipient, whose key alone " +
          "opens the token", function () {
    assert.strictEqual(closed.status, HttpStatus.OK, closed.text
      .slice(0, 500));
    assert.ok(closed.text.indexOf(PERSON) < 0, "the token was readable");
    assert.ok(closed.text.indexOf('Algorithm="' + MORE + 'ml-kem-768"') > 0);
    const inside = opened(closed.text, recipient.keyPem);
    assert.ok(inside.indexOf(">" + PERSON + "<") > 0, inside.slice(0, 400));
    const stranger = nodeCrypto.generateKeyPairSync(
      /** @type {any} */ ("ml-kem-768"));
    assert.throws(function () {
      opened(closed.text, stranger.privateKey.export({ type: "pkcs8",
                                                       format: "pem" }));
    });
  });
  log.debug("Leaving signedRequests().");
}

function metadataOf(entity, certPem) {
  log.debug("Entering metadataOf().");
  log.debug("Leaving metadataOf().");
  return '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:' +
    'metadata" ID="_m' + K.rand(8) + '" entityID="' + entity + '">' +
    '<md:SPSSODescriptor protocolSupportEnumeration="' + S.NS_SAMLP + '">' +
    '<md:KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="' + DSNS +
    '"><ds:X509Data><ds:X509Certificate>' + strip(certPem) +
    "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" +
    '<md:AssertionConsumerService Binding="' + S.BINDING_POST +
    '" Location="' + entity + '/acs" index="0"/></md:SPSSODescriptor>' +
    "</md:EntityDescriptor>";
}

async function saml(holders) {
  log.debug("Entering saml().");
  log.info("=== D. SAML ===");
  const recipient = await outside("ml-kem-768", "keyEncipherment");
  const sender = await S.credential("pqw sp", "rsa", 3072);
  await api("/applications/create", { identifier: SP, name: SP,
    protocols: ["saml2"], fields: { samlEntityId: SP,
      samlSigningCertificate: [S.b64cert(sender.certificatePem)] } });
  const wrong = await K.send(K.rb(P) + "/admin-api/saml2/upload-metadata",
    { json: { sp: SP, document: metadataOf(SP,
      holders["ml-dsa-65"].certPem) } });
  const taken = await K.send(K.rb(P) + "/admin-api/saml2/upload-metadata",
    { json: { sp: SP, document: metadataOf(SP, recipient.certPem) } });
  K.check("D. metadata whose encryption key is ML-KEM-768 is consumed; an " +
          "ML-DSA one is no encryption certificate", function () {
    assert.ok(wrong.status >= HttpStatus.BAD_REQUEST, K.shown(wrong));
    assert.strictEqual(taken.status, HttpStatus.OK, K.shown(taken));
  });
  await K.set(P, "saml2.encryptAssertion", true);
  const endpoint = K.rb(P) + "/saml2/sso";
  const request = S.authnRequestXml({ issuer: SP, acs: SP + "/acs",
                                      destination: endpoint });
  const walk = await S.drive(P, K.browser(), S.redirect(endpoint,
    request.xml, { sign: sender }), { username: PERSON, password: PASSWORD });
  const published = (await K.send(K.rb(P) + "/saml2/metadata", {})).text;
  K.check("D. the assertion a browser is given is encrypted to that key, " +
          "opens with it, and is signed with ML-DSA-65 as /saml2/metadata " +
          "publishes", function () {
    assert.ok(walk.response, K.shown(walk.final));
    const xml = walk.response.xml;
    assert.ok(/EncryptedAssertion/.test(xml) && xml.indexOf(PERSON) < 0,
              xml.slice(0, 500));
    assert.ok(xml.indexOf('Algorithm="' + MORE + 'ml-kem-768"') > 0);
    const inside = opened(xml, recipient.keyPem);
    assert.ok(/<saml:Assertion/.test(inside) && inside.indexOf(PERSON) > 0,
              inside.slice(0, 400));
    const signing = (/<ds:X509Certificate>([^<]+)</.exec(inside) ||
      ["", ""])[1].replace(/\s+/g, "");
    assert.ok(signing, "the assertion names no certificate: " +
              inside.slice(0, 1500));
    assert.ok(published.replace(/\s+/g, "").indexOf(signing) > 0,
              "the metadata does not publish it");
    const v = verified(inside, "-----BEGIN CERTIFICATE-----\n" +
      signing.match(/.{1,64}/g).join("\n") +
      "\n-----END CERTIFICATE-----\n");
    assert.ok(v.signatureMethod, String(v.error));
    assert.strictEqual(v.signatureMethod, MORE + "ml-dsa-65");
    assert.ok(v.valid, JSON.stringify(v).slice(0, 600));
  });
  log.debug("Leaving saml().");
}

async function test() {
  log.debug("Entering test().");
  P = await K.realm("pqw", "product", {
    "keys.signerModel": "hybrid-groups",
    "saml.signatureAlgorithm": "ml-dsa-65",
    "wstrust.signatureAlgorithm": "ml-dsa-65" });
  await K.person(P, PERSON, PASSWORD);
  await api("/applications/create", { identifier: APP, name: APP,
    protocols: ["wstrust"], fields: { oauthClientId: [APP],
      wstrustAppliesTo: [BACK], wstrustAcceptEncryptedElements: "TRUE" } });
  const holders = await issuance();
  const appPem = await encryptedRequests();
  await signedRequests(holders, appPem);
  await saml(holders);
  log.debug("Leaving test().");
}

K.main(test, 17);
