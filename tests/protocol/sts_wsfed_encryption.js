// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_wsfed_encryption.js
//
// ===========================================================================
// A WS-FEDERATION RELYING PARTY'S METADATA CONSUMED, AND ITS TOKEN ENCRYPTED
// TO WHAT THAT DOCUMENT SAID, OVER THE WIRE (#2993, #2981; #444 D12,
// phase 7).
//
// `tests/wsfed_rp_metadata.js` calls the admin action in process and
// `tests/wsfed_token_encryption.js` drives the stack in a child. Here both
// are asked of a running service through `POST /admin-api/wsfed/upload-
// metadata` and `/realm/<id>/wsfed`, in realms of the job's own.
//
//   A. WHAT IS WRITTEN: the use="encryption" key and never a use="signing"
//      one, a key with no use, the passive endpoint only where the entry has
//      no reply address, an aggregate, the console's file shape;
//   B. WHAT IS REFUSED, each with its code on the audit log and the entry
//      unchanged;
//   C. THE SIGNATURE against the entry's trust anchor;
//   D. the action's own refusals (STS-ADMIN-1134);
//   E. A TOKEN of both SAML versions encrypted to a relationship of this
//      service's in another realm, in development and in product, which
//      decrypts it and signs the person in; an EC key by ECDH-ES; with no
//      certificate the token in clear, which the product party refuses
//      (STS-FED-0140);
//   F. a certificate that cannot be encrypted to: in clear in development,
//      refused in product (STS-WSFED-0034); one that may not encipher
//      refused under paranoid PKI mode (STS-WSFED-0033).
//
// NOT HERE: that the refused party is not recorded on the session (a read
// of the session's own record).
//
// ENVIRONMENT: a product relationship's key is SEALED, so the process must
// hold a key-encryption key and persist keys, which every stack's product
// and store modes do; a private probe needs STS_KEYS_SOURCE=persisted, a KEK
// file and a database.
//
// OWNED HERE (local: true). Its realms are left standing.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const path = require("path");
const xmldom = require("@xmldom/xmldom");
const HttpStatus = require("../../common/http_status");
const K = require("./oauth_wire_kit.js").kit("sts_wsfed_encryption");

const log = K.log;
const REPO = process.env.MOCK_STS_DIR || path.join(__dirname, "..", "..");
// The XML signature engine is written for a browser.
if (!global.DOMParser) {
  global.DOMParser = xmldom.DOMParser;
  global.XMLSerializer = xmldom.XMLSerializer;
}
const x509 = require(path.join(REPO, "common", "crypto_impl", "x509.js"));
const keys = require(path.join(REPO, "common", "crypto_impl",
                               "key_material.js"));
const xmldsig = require(path.join(REPO, "common", "crypto_impl",
                                  "xmldsig.js"));

const FED = "http://docs.oasis-open.org/wsfed/federation/200706";
const MD = "urn:oasis:names:tc:SAML:2.0:metadata";
const DS = "http://www.w3.org/2000/09/xmldsig#";
const XSI = "http://www.w3.org/2001/XMLSchema-instance";
const XENC = "http://www.w3.org/2001/04/xmlenc#";
const XENC11 = "http://www.w3.org/2009/xmlenc11#";
const REPLY = "https://rp.wsfed-encryption.example/wsfed";
const KEPT = "https://registered.wsfed-encryption.example/wsfed";
const PASSWORD = "Wse-" + nodeCrypto.randomBytes(9).toString("hex") + "!Aa1";

let I = null;
let ca = null;

function derOf(pem) {
  log.debug("Entering derOf().");
  log.debug("Leaving derOf().");
  return String(pem || "").replace(/-----[^-]+-----/g, "")
    .replace(/\s+/g, "");
}


// A certificate authority, and a leaf under it (`alg`, `usages`).
async function certificate(cn, alg, usages, issuer) {
  log.debug("Entering certificate(). " + cn);
  const pair = await keys.generateKeyPair(alg);
  const made = await x509.issueCertificate({
    subject: [{ name: "CN", value: cn }],
    subjectPublicKey: pair.publicPem, signatureAlg: "sha256-rsa",
    profile: issuer ? "tls-client" : "root-ca",
    issuer: issuer
      ? { certificatePem: issuer.pem, privateKeyPem: issuer.key,
          keyAlg: "rsa-3072" }
      : { privateKeyPem: pair.privatePem, keyAlg: "rsa-3072" },
    extensions: {
      basicConstraints: { present: true, critical: true, ca: !issuer },
      keyUsage: { present: true, critical: true, usages: usages }
    }
  });
  log.debug("Leaving certificate().");
  return { pem: made.pem, key: pair.privatePem, der: derOf(made.pem) };
}

function epr(address) {
  log.debug("Entering epr().");
  log.debug("Leaving epr().");
  return "<wsa:EndpointReference xmlns:wsa=\"http://www.w3.org/2005/08/" +
    "addressing\"><wsa:Address>" + address +
    "</wsa:Address></wsa:EndpointReference>";
}

// A relying party's metadata document. `keys` is a list of
// `[use, base64]` ("" for none), `reply` the passive endpoints.
function rpDocument(entityId, o) {
  log.debug("Entering rpDocument().");
  const opts = o || {};
  const held = (opts.keys || []).map(function (one) {
    return "<md:KeyDescriptor" + (one[0] ? " use=\"" + one[0] + "\"" : "") +
      "><ds:KeyInfo xmlns:ds=\"" + DS + "\"><ds:X509Data>" +
      "<ds:X509Certificate>" + one[1] + "</ds:X509Certificate>" +
      "</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>";
  }).join("");
  const replies = (opts.reply || []).map(function (address) {
    return "<fed:PassiveRequestorEndpoint>" + epr(address) +
      "</fed:PassiveRequestorEndpoint>";
  }).join("");
  const role = opts.noRole ? "" :
    "<md:RoleDescriptor xmlns:xsi=\"" + XSI + "\" xmlns:fed=\"" +
    (opts.fedNs || FED) + "\" xsi:type=\"fed:" +
    (opts.type || "ApplicationServiceType") + "\"" +
    (opts.noProtocol ? "" : " protocolSupportEnumeration=\"" + FED + "\"") +
    ">" + held + "<fed:ApplicationServiceEndpoint>" +
    epr("https://rp.wsfed-encryption.example/app") +
    "</fed:ApplicationServiceEndpoint>" + replies + "</md:RoleDescriptor>";
  const open = "<md:EntityDescriptor" +
    (opts.aggregate ? "" : " xmlns:md=\"" + MD + "\"") +
    " ID=\"_rp1\" entityID=\"" + entityId + "\"" +
    (opts.validUntil ? " validUntil=\"" + opts.validUntil + "\"" : "") + ">";
  const entity = open + role + "</md:EntityDescriptor>";
  log.debug("Leaving rpDocument().");
  return opts.aggregate
    ? "<md:EntitiesDescriptor xmlns:md=\"" + MD + "\">" + entity +
      "<md:EntityDescriptor entityID=\"urn:somebody:else\"/>" +
      "</md:EntitiesDescriptor>"
    : entity;
}

function named(what) {
  log.debug("Entering named().");
  log.debug("Leaving named().");
  return "urn:wsfed-encryption:" + K.STAMP + ":" + what;
}

async function party(realm, what, fields, protocols) {
  log.debug("Entering party(). " + what);
  const id = /^(urn:|https?:)/.test(what) ? what : named(what);
  await K.app(realm, id, fields || {},
              { protocols: protocols || ["wsfed"] });
  log.debug("Leaving party().");
  return id;
}

function upload(realm, body) {
  log.debug("Entering upload().");
  log.debug("Leaving upload().");
  return K.send(K.rb(realm) + "/admin-api/wsfed/upload-metadata",
                { json: body });
}

// An application's field, as /admin-api shows it now.
async function field(realm, id, name) {
  log.debug("Entering field(). " + name);
  const r = await K.send(K.rb(realm) + "/admin-api/applications?" +
                         new URLSearchParams({ application: id }));
  const seen = [];
  const walk = function (node) {
    if (Array.isArray(node)) {
      node.forEach(walk);
    } else if (node && typeof node === "object") {
      if (Object.prototype.hasOwnProperty.call(node, name)) {
        seen.push(node[name]);
      }
      if (node.attribute === name && node.values !== undefined) {
        seen.push(node.values);
      }
      Object.keys(node).forEach(function (k) {
        walk(node[k]);
      });
    }
  };
  walk(r.json);
  log.debug("Leaving field().");
  return [].concat(seen[0] || []).map(function (one) {
    return String((one && one.value) || one || "");
  }).filter(Boolean);
}

async function certOf(realm, id) {
  log.debug("Entering certOf().");
  const held = await field(realm, id, "samlEncryptionCertificate");
  log.debug("Leaving certOf().");
  return derOf(held[0]);
}

async function repliesOf(realm, id) {
  log.debug("Entering repliesOf().");
  const held = await field(realm, id, "wsfedReplyUrl");
  log.debug("Leaving repliesOf().");
  return held.join(" ");
}

async function refused(id, body, code, what) {
  log.debug("Entering refused(). " + code);
  const r = await K.coded(I, code, function () {
    return upload(I, body);
  });
  const cert = id ? await certOf(I, id) : "";
  const replies = id ? await repliesOf(I, id) : "";
  K.check(what + " (" + code + "), and nothing is written", function () {
    assert.strictEqual(r.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(r.answer));
    assert.ok(r.rose >= 1, "no " + code + " row");
    assert.ok(r.answer.text.indexOf(code) < 0, "the code was sent");
    assert.strictEqual(cert + replies, "");
  });
  log.debug("Leaving refused().");
}

// ------------------------------------------------------------------ A
async function written(enc, sign) {
  log.debug("Entering written().");
  log.info("=== A. what a consumed document writes ===");
  const a1 = await party(I, "a1");
  const r1 = await upload(I, { rp: a1, document: rpDocument(a1, {
    keys: [["signing", sign.der], ["encryption", enc.der]],
    reply: [REPLY] }) });
  const c1 = await certOf(I, a1);
  const to1 = await repliesOf(I, a1);
  K.check("A1. the use=\"encryption\" key and never the signing one, and " +
          "the passive endpoint as the reply address", function () {
    assert.strictEqual(r1.status, HttpStatus.OK, K.shown(r1));
    assert.strictEqual(r1.json.certificateUse, "encryption");
    assert.strictEqual(r1.json.replyUrlState, "added");
    assert.strictEqual(r1.json.signature, "unsigned");
    assert.strictEqual(c1, enc.der);
    assert.strictEqual(to1, REPLY);
  });
  const a2 = await party(I, "a2");
  const r2 = await upload(I, { rp: a2, document: rpDocument(a2, {
    keys: [["signing", sign.der]], reply: [REPLY] }) });
  const c2 = await certOf(I, a2);
  K.check("A2. a document with only a signing key writes no encryption " +
          "certificate", function () {
    assert.strictEqual(r2.status, HttpStatus.OK, K.shown(r2));
    assert.strictEqual(r2.json.certificateUse, "");
    assert.strictEqual(c2, "");
  });
  const a3 = await party(I, "a3");
  const r3 = await upload(I, { rp: a3, document: rpDocument(a3, {
    keys: [["", enc.der]] }) });
  const c3 = await certOf(I, a3);
  K.check("A3. a key with no use serves both and is written", function () {
    assert.strictEqual(r3.json.certificateUse, "unspecified", K.shown(r3));
    assert.strictEqual(c3, enc.der);
  });
  const a4 = await party(I, "a4", { wsfedReplyUrl: [KEPT] });
  const r4 = await upload(I, { rp: a4, document: rpDocument(a4, {
    keys: [["encryption", enc.der]], reply: [REPLY] }) });
  const to4 = await repliesOf(I, a4);
  K.check("A4. an entry with a reply address keeps it, and is told so",
  function () {
    assert.strictEqual(r4.json.replyUrlState, "kept", K.shown(r4));
    assert.strictEqual(to4, KEPT);
    assert.ok((r4.json.skipped || []).length > 0);
  });
  const a5 = await party(I, "a5");
  const both = await Promise.all([REPLY, KEPT].map(function (address) {
    return upload(I, { rp: a5, document: rpDocument(a5, {
      reply: [address] }) });
  }));
  const to5 = await repliesOf(I, a5);
  K.check("A5. of two documents consumed at once one adds its address and " +
          "the other finds it", function () {
    const states = both.map(function (r) {
      return (r.json || {}).replyUrlState;
    }).sort().join(" ");
    assert.strictEqual(states, "added kept",
                       both.map(K.shown).join(" / "));
    assert.ok(to5 === REPLY || to5 === KEPT, to5);
  });
  const a6 = await party(I, "a6");
  const r6 = await upload(I, { rp: a6, document: rpDocument(a6, {
    aggregate: true, keys: [["encryption", enc.der]] }) });
  const c6 = await certOf(I, a6);
  K.check("A6. an EntitiesDescriptor is read for this application's entity",
  function () {
    assert.strictEqual(r6.status, HttpStatus.OK, K.shown(r6));
    assert.strictEqual(c6, enc.der);
  });
  const a7 = await party(I, "a7");
  const r7 = await upload(I, { rp: a7, file: { name: "rp.xml",
    text: rpDocument(a7, { reply: [REPLY] }) } });
  const to7 = await repliesOf(I, a7);
  K.check("A7. the console's file shape is read", function () {
    assert.strictEqual(r7.status, HttpStatus.OK, K.shown(r7));
    assert.strictEqual(to7, REPLY);
  });
  log.debug("Leaving written().");
}

// ------------------------------------------------------------------ B
async function refusals(enc, ed) {
  log.debug("Entering refusals().");
  log.info("=== B. what is refused ===");
  const opts = { keys: [["encryption", enc.der]], reply: [REPLY] };
  const nobody = named("nobody");
  await refused("", { rp: nobody, document: rpDocument(nobody, opts) },
                "STS-WSFED-0035", "B1. an application that does not exist");
  const other = await party(I, "b-oauth", {}, ["oauth2"]);
  await refused(other, { rp: other, document: rpDocument(other, opts) },
                "STS-WSFED-0035", "B2. one not declared for WS-Federation");
  const b = await party(I, "b");
  const doc = function (more) {
    return { rp: b, document: rpDocument(b, Object.assign({}, opts,
                                                          more)) };
  };
  await refused(b, { rp: b, document: rpDocument("urn:somebody:else",
                                                 opts) },
                "STS-WSFED-0038", "B3. a document for another entityID");
  await refused(b, doc({ validUntil: "2001-01-01T00:00:00Z" }),
                "STS-WSFED-0039", "B4. an expired document");
  await refused(b, doc({ noRole: true }), "STS-WSFED-0037",
                "B5. no relying party role");
  await refused(b, doc({ type: "RelyingPartyServiceType" }),
                "STS-WSFED-0037", "B6. a role type WS-Federation does not " +
                "define");
  await refused(b, doc({ fedNs: "urn:not:wsfed" }), "STS-WSFED-0037",
                "B7. an xsi:type whose prefix is bound elsewhere");
  await refused(b, doc({ noProtocol: true }), "STS-WSFED-0037",
                "B8. a role that does not name WS-Federation in " +
                "protocolSupportEnumeration");
  await refused(b, { rp: b, document: "<md:EntityDescriptor" },
                "STS-WSFED-0037", "B9. a document that is not XML");
  await refused(b, doc({ keys: [["encryption", ed.der]] }),
                "STS-WSFED-0041", "B10. an encryption key no token can be " +
                "encrypted to (Ed25519)");
  await K.set(I, "saml2.spMetadataMaxBytes", 1024);
  await refused(b, doc(), "STS-WSFED-0036",
                "B11. a document over saml2.spMetadataMaxBytes");
  await K.unset(I, "saml2.spMetadataMaxBytes");
  const passed = await upload(I, { rp: b, document: rpDocument(b, {
    keys: [["", ed.der]] }) });
  const held = await certOf(I, b);
  K.check("B12. an unqualified Ed25519 key is passed over, not refused",
  function () {
    assert.strictEqual(passed.status, HttpStatus.OK, K.shown(passed));
    assert.strictEqual(held, "");
    assert.ok((passed.json.skipped || []).length > 0);
  });
  log.debug("Leaving refusals().");
}

// ------------------------------------------------------------------ C, D
async function signatures(enc, sign, stranger) {
  log.debug("Entering signatures().");
  log.info("=== C. the signature, D. the action ===");
  const opts = { keys: [["encryption", enc.der]], reply: [REPLY] };
  const by = function (xml, key) {
    log.debug("Entering by().");
    log.debug("Leaving by().");
    return xmldsig.signEnveloped(xml, { privateKeyPem: key.key,
      certPem: key.pem, refUri: "#_rp1", placement: "first",
      includeKeyInfo: true });
  };
  const c = await party(I, "c",
                        { samlSpMetadataSigningCertificate: sign.pem });
  const plain = rpDocument(c, opts);
  await refused(c, { rp: c, document: plain }, "STS-WSFED-0040",
                "C1. with an anchor on the entry, an unsigned document");
  await refused(c, { rp: c, document: by(plain, stranger) },
                "STS-WSFED-0040", "C2. one signed by another key");
  const good = await upload(I, { rp: c, document: by(plain, sign) });
  const held = await certOf(I, c);
  K.check("C3. one the anchor signed is consumed, its signature verified",
  function () {
    assert.strictEqual(good.status, HttpStatus.OK, K.shown(good));
    assert.strictEqual(good.json.signature, "verified");
    assert.strictEqual(held, enc.der);
  });
  const c4 = await party(I, "c4");
  const loose = await upload(I, { rp: c4,
    document: by(rpDocument(c4, opts), stranger) });
  K.check("C4. with no anchor a signature is recorded as not verified",
  function () {
    assert.strictEqual(loose.status, HttpStatus.OK, K.shown(loose));
    assert.strictEqual(loose.json.signature, "signed-not-verified");
  });
  const d1 = await K.coded(I, "STS-ADMIN-1134", function () {
    return upload(I, { rp: c, file: { text: "  " } });
  });
  K.check("D1. no document is refused (STS-ADMIN-1134)", function () {
    assert.strictEqual(d1.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(d1.answer));
    assert.ok(d1.rose >= 1);
  });
  log.debug("Leaving signatures().");
}

// ------------------------------------------------------------------ E
function unescaped(text) {
  log.debug("Entering unescaped().");
  log.debug("Leaving unescaped().");
  return String(text).replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, "\"").replace(/&apos;/g, "'").replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&");
}

// The section 13.2.2 form: where it posts, and wresult and wctx decoded.
function formOf(r) {
  log.debug("Entering formOf().");
  const text = String((r && r.text) || "");
  const hidden = function (name) {
    const m = new RegExp("name=\"" + name + "\" value=\"([^\"]*)\"")
      .exec(text);
    return m ? unescaped(m[1]) : "";
  };
  const action = /<form method="post" action="([^"]*)"/.exec(text);
  log.debug("Leaving formOf().");
  return { action: action ? unescaped(action[1]) : "",
           wresult: hidden("wresult"), wctx: hidden("wctx") };
}

function signInUrl(realm, rp, reply, extra) {
  log.debug("Entering signInUrl().");
  log.debug("Leaving signInUrl().");
  return K.rb(realm) + "/wsfed?" + new URLSearchParams(Object.assign({
    wa: "wsignin1.0", wtrealm: rp, wreply: reply, wctx: "wse" },
  extra || {}));
}

// A WS-Federation relationship to this job's identity provider in `realm`,
// and the application its own metadata makes at the identity provider.
async function relyingParty(idp, realm, mode, id, ec) {
  log.debug("Entering relyingParty(). " + id);
  const at = K.rb(realm) + "/admin-api/federation/";
  await K.ok(at + "create", { id: id, role: "service-provider",
                              protocol: "wsfed", peer: idp.entity },
             "created " + id);
  const fields = Object.assign({ fedSsoUrl: K.rb(I) + "/wsfed",
    fedSigningCertificate: idp.certificate, fedAllowUnsolicited: "on",
    fedAutocreateUsers: "on" },
  ec ? { fedEncryptionKeyType: "ec-p256",
         fedKeyManagementAlgorithm: "ecdh-es" } : {});
  for (const name of Object.keys(fields)) {
    await K.ok(at + "set", { id: id, field: name, value: fields[name] },
               "set " + name + " on " + id);
  }
  await K.ok(at + "enable", { id: id }, "enabled " + id);
  const meta = await K.send(K.rb(realm) + "/federation/metadata/" + id);
  const entity = (/entityID="([^"]+)"/.exec(meta.text) || [])[1] || "";
  const acs = (/<fed:PassiveRequestorEndpoint>[\s\S]*?<wsa:Address>([^<]+)</
    .exec(meta.text) || [])[1] || "";
  const described = (/<md:KeyDescriptor use="encryption">[\s\S]*?<\/md:KeyDescriptor>/
    .exec(meta.text) || [])[0] || "";
  const der = ((/X509Certificate>([^<]+)</.exec(described) || [])[1] || "")
    .replace(/\s+/g, "");
  await party(I, entity);
  const read = await upload(I, { rp: entity, document: meta.text });
  const held = await certOf(I, entity);
  const replies = await repliesOf(I, entity);
  K.check("E1. [" + mode + (ec ? ", EC" : "") + "] a relationship's own " +
          "metadata is consumed onto its application at the identity " +
          "provider", function () {
    assert.ok(entity && acs && der, meta.text.slice(0, 400));
    assert.strictEqual(read.status, HttpStatus.OK, K.shown(read));
    assert.strictEqual(read.json.certificateUse, "encryption");
    assert.strictEqual(held, der);
    assert.strictEqual(replies, acs);
  });
  log.debug("Leaving relyingParty().");
  return { realm: realm, mode: mode, entity: entity, acs: acs };
}

function deliver(rp, form) {
  log.debug("Entering deliver().");
  log.debug("Leaving deliver().");
  return K.browser().go(rp.acs, { form: { wa: "wsignin1.0",
    wresult: form.wresult, wctx: form.wctx } });
}

// The relying party's "Signed in" page, or a redirect with its cookie.
function signedIn(r) {
  log.debug("Entering signedIn().");
  log.debug("Leaving signedIn().");
  return (r.status === HttpStatus.OK &&
          /<title>Signed in<\/title>/.test(r.text)) ||
    (r.status >= HttpStatus.MULTIPLE_CHOICES &&
     r.status < HttpStatus.BAD_REQUEST &&
     !/[?&]error=/.test(String(r.location || "")));
}

async function identityProvider() {
  log.debug("Entering identityProvider().");
  const meta = await K.send(K.rb(I) +
    "/FederationMetadata/2007-06/FederationMetadata.xml");
  const signing = (/<md:KeyDescriptor[^>]*use="signing"[\s\S]*?X509Certificate>([^<]+)</
    .exec(meta.text) || [])[1] || "";
  const idp = { entity: (/entityID="([^"]+)"/.exec(meta.text) || [])[1] || "",
                certificate: signing.replace(/\s+/g, "") };
  assert.ok(idp.entity && idp.certificate, K.shown(meta));
  log.debug("Leaving identityProvider().");
  return idp;
}

async function encrypted(SD, SP) {
  log.debug("Entering encrypted().");
  log.info("=== E. a token encrypted to the relying party ===");
  const idp = await identityProvider();
  const dev = await relyingParty(idp, SD, "development", "wse-idp", false);
  const prod = await relyingParty(idp, SP, "product", "wse-idp", false);
  const ec = await relyingParty(idp, SD, "development", "wse-idp-ec", true);
  const b = K.browser();
  await K.person(I, "wse-ann", PASSWORD);
  await K.signIn(I, b, await b.go(signInUrl(I, dev.entity, dev.acs)),
                 "wse-ann", PASSWORD);
  for (const rp of [dev, prod]) {
    for (const [kind, extra] of [["SAML 1.1", {}],
                                 ["SAML 2.0", { tokenType: "saml2" }]]) {
      const r = await b.go(signInUrl(I, rp.entity, rp.acs, extra));
      const form = formOf(r);
      const token = form.wresult;
      K.check("E2. [" + rp.mode + "] " + kind + ": the token goes to its " +
              "reply address encrypted under aes256-gcm and rsa-oaep, no " +
              "assertion in clear", function () {
        assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
        assert.strictEqual(form.action, rp.acs);
        assert.ok((kind === "SAML 2.0"
          ? /<saml:EncryptedAssertion[\s>][\s\S]*<xenc:EncryptedData/
          : /<t:RequestedSecurityToken><xenc:EncryptedData /).test(token),
        token.slice(0, 400));
        assert.ok(token.indexOf("\"" + XENC11 + "aes256-gcm\"") > 0);
        assert.ok(token.indexOf("\"" + XENC11 + "rsa-oaep\"") > 0);
        assert.ok(token.indexOf("\"" + XENC + "aes256-cbc\"") < 0);
        assert.ok(!/<(\w+:)?Assertion[\s>]/.test(token));
      });
      const answered = await deliver(rp, form);
      K.check("E3. [" + rp.mode + "] " + kind + ": the relying party " +
              "decrypts it and signs the person in", function () {
        assert.ok(signedIn(answered), K.shown(answered));
      });
    }
  }
  const viaEc = formOf(await b.go(signInUrl(I, ec.entity, ec.acs,
                                            { tokenType: "saml2" })));
  const opened = await deliver(ec, viaEc);
  K.check("E4. to an EC key the content key is agreed by ECDH-ES, and the " +
          "relying party opens it", function () {
    assert.ok(viaEc.wresult.indexOf("\"" + XENC11 + "ECDH-ES\"") > 0,
              viaEc.wresult.slice(0, 400));
    assert.ok(signedIn(opened), K.shown(opened));
  });
  for (const rp of [dev, prod]) {
    const cleared = await K.appSet(I, rp.entity, "samlEncryptionCertificate",
                                   "");
    const form = formOf(await b.go(signInUrl(I, rp.entity, rp.acs)));
    const got = await K.coded(rp.realm, "STS-FED-0140", function () {
      return deliver(rp, form);
    });
    K.check("E5. [" + rp.mode + "] with no certificate the token goes in " +
            "clear, and " + (rp === prod
      ? "the product party refuses it (STS-FED-0140)"
      : "the development party accepts it"), function () {
      assert.strictEqual(cleared.status, HttpStatus.OK, K.shown(cleared));
      assert.ok(/<saml:Assertion[\s>]/.test(form.wresult));
      assert.ok(form.wresult.indexOf("EncryptedData") < 0);
      if (rp === prod) {
        assert.strictEqual(got.answer.status, HttpStatus.UNAUTHORIZED,
                           K.shown(got.answer));
        assert.ok(got.rose >= 1);
      } else {
        assert.ok(signedIn(got.answer), K.shown(got.answer));
      }
    });
  }
  log.debug("Leaving encrypted().");
  return b;
}

// ------------------------------------------------------------------ F
async function unusable(b, P, ed, signsOnly) {
  log.debug("Entering unusable().");
  log.info("=== F. a certificate that cannot be encrypted to ===");
  const fields = function (cert) {
    log.debug("Entering fields().");
    log.debug("Leaving fields().");
    return Object.assign({ wsfedReplyUrl: [REPLY] },
                         cert ? { samlEncryptionCertificate: cert } : {});
  };
  const edRp = await party(I, "ed25519", fields(ed.pem));
  const signsRp = await party(I, "signs", fields(signsOnly.pem));
  const f1 = await b.go(signInUrl(I, edRp, REPLY));
  K.check("F1. [development] a certificate with an Ed25519 key sends the " +
          "token in clear", function () {
    const token = formOf(f1).wresult;
    assert.ok(/<saml:Assertion[\s>]/.test(token), K.shown(f1));
    assert.ok(token.indexOf("EncryptedData") < 0);
  });
  await K.set(I, "pki.paranoid", "on");
  const f2 = await K.coded(I, "STS-WSFED-0033", function () {
    return b.go(signInUrl(I, signsRp, REPLY));
  });
  await K.unset(I, "pki.paranoid");
  K.check("F2. under paranoid PKI mode a certificate that may not encipher " +
          "is refused in development too (STS-WSFED-0033)", function () {
    assert.strictEqual(f2.answer.status, HttpStatus.INTERNAL_SERVER_ERROR,
                       K.shown(f2.answer));
    assert.strictEqual(formOf(f2.answer).wresult, "");
    assert.ok(f2.rose >= 1);
  });
  const plainP = await party(P, "plain", fields(""));
  const edP = await party(P, "ed25519", fields(ed.pem));
  await K.person(P, "wse-paula", PASSWORD);
  const paula = K.browser();
  const first = await K.signIn(P, paula,
    await paula.go(signInUrl(P, plainP, REPLY)), "wse-paula", PASSWORD);
  const f3 = await K.coded(P, "STS-WSFED-0034", function () {
    return paula.go(signInUrl(P, edP, REPLY));
  });
  K.check("F3. [product] an Ed25519 certificate refuses the sign-in " +
          "(STS-WSFED-0034), and a party with none still gets its token",
  function () {
    assert.ok(/<saml:Assertion[\s>]/.test(formOf(first).wresult),
              K.shown(first));
    assert.strictEqual(f3.answer.status, HttpStatus.INTERNAL_SERVER_ERROR,
                       K.shown(f3.answer));
    assert.strictEqual(formOf(f3.answer).wresult, "");
    assert.ok(f3.rose >= 1);
  });
  log.debug("Leaving unusable().");
}

async function test() {
  log.debug("Entering test().");
  I = await K.realm("wse-i", "development", { "wsfed.ssoConsent": false });
  const SD = await K.realm("wse-d", "development");
  // The development realm signs with a key product would ask to be longer;
  // what is tested is the encryption.
  const SP = await K.realm("wse-p", "product", {
    "saml.xmlSignatureMinRsaBits": 2048, "keys.peerRsaMinBits": 2048 });
  const P = await K.realm("wse-o", "product", { "wsfed.ssoConsent": false });
  ca = await certificate("wse ca " + K.STAMP, "rsa-3072",
                         ["keyCertSign", "cRLSign"]);
  const both = ["digitalSignature", "keyEncipherment"];
  const enc = await certificate("wse enc", "rsa-3072", both, ca);
  const sign = await certificate("wse sign", "rsa-3072", both, ca);
  const stranger = await certificate("wse stranger", "rsa-3072", both, ca);
  const ed = await certificate("wse ed", "ed25519", ["keyEncipherment"], ca);
  const signsOnly = await certificate("wse signs", "rsa-3072",
                                      ["digitalSignature"], ca);
  await written(enc, sign);
  await refusals(enc, ed);
  await signatures(enc, sign, stranger);
  const b = await encrypted(SD, SP);
  await unusable(b, P, ed, signsOnly);
  log.debug("Leaving test().");
}

K.main(test, 41);
