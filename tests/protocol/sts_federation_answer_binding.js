// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_federation_answer_binding.js
//
// ===========================================================================
// A PARTNER'S ANSWER BELONGS TO ONE SIGN-IN, ONE BROWSER AND ONE PLACE.
//
// `/federation/acs/{id}` is reached by a browser carrying a signed document,
// and every refusal here is of a GENUINE document, signed by the partner the
// relationship names, that is in the wrong place. A development and a product
// realm, against a partner written here:
//
//   1. an assertion that signed somebody in is spent, whatever status the
//      answer had, and for as long as it would still be accepted; one that
//      states no end is accepted for a sign-in's lifetime and no longer;
//   2. an instant nobody can read is not a validity window;
//   3. a WS-Federation answer is this relationship's, this browser's
//      (product) and recent, as a SAML answer is;
//   4. a SAML 2.0 assertion's own Issuer, Recipient, NotOnOrAfter and
//      InResponseTo are read from the SIGNED assertion, and a Response's
//      Destination is this address (saml-profiles-2.0-os section 4.1.4);
//   5. an address a browser is sent to is http or https, and a subject
//      pattern whose brackets close its own anchors is refused.
//
// ENVIRONMENT: as sts_federation_encryption_codes.js, a product realm needs a
// process holding a key-encryption key and a store that keeps keys.
//
// OWNED HERE (local: true). Its realms are removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const zlib = require("zlib");
const xmldsig = require("./saml_xmldsig.js");
const K = require("./oauth_wire_kit.js").kit("sts_federation_answer_binding");
const HttpStatus = require('../../common/http_status');
const S = require("./saml_wire_kit.js").samlKit(K);

const log = K.log;
const SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
const ISSUER = "urn:test:fab-partner:" + K.STAMP;
const SSO = "https://fab-" + K.STAMP + ".invalid/sso";
const SUBJECT = "fab-subject-" + K.STAMP;
const ELSEWHERE = "https://fab-elsewhere-" + K.STAMP + ".invalid/acs";
const HOUR = 3600 * 1000;

function api(w, path, body) {
  log.debug("Entering api(). " + path);
  log.debug("Leaving api().");
  return K.send(K.rb(w.SP) + "/admin-api" + path, { json: body });
}

async function relationship(w, id, protocol) {
  log.debug("Entering relationship(). " + id);
  const root = K.rb(w.SP) + "/admin-api/";
  await K.ok(root + "federation/create", { id: id, role: "service-provider",
    protocol: protocol, peer: ISSUER }, "created " + id);
  const fields = { fedSsoUrl: SSO, fedSubjectPolicy: "pre-linked",
    fedSigningCertificate: S.b64cert(w.signer.certificatePem) };
  if (protocol !== "saml11") {
    // SAML 1.1 has no encryption construct, so the field is not its.
    fields.fedAllowUnencrypted = "TRUE";
  }
  for (const field of Object.keys(fields)) {
    await K.ok(root + "federation/set", { id: id, field: field,
      value: fields[field] }, "set " + field + " on " + id);
  }
  await K.ok(root + "federation/enable", { id: id }, "enabled " + id);
  await K.ok(root + "users/federation-link", { user: w.person,
    relationship: id, subject: SUBJECT }, "linked " + id);
  const view = await K.send(root + "federation?relationship=" + id);
  w.acs[id] = view.json.endpoints.assertionConsumerService;
  log.debug("Leaving relationship().");
}

async function world(mode) {
  log.debug("Entering world(). " + mode);
  const w = { mode: mode, acs: {} };
  w.SP = await K.realm("fab-" + mode.slice(0, 1), mode);
  w.person = "fab-" + mode.slice(0, 1) + "-" + K.rand(3);
  await K.ok(K.rb(w.SP) + "/admin-api/users/create", { username: w.person,
    invent: false, credential: "none", attributes: {
      cn: "Answer " + w.person, givenName: "Answer", sn: w.person,
      mail: w.person + "@" + w.SP + ".example.net" } }, "created the person");
  // EC, because product refuses the RSA-2048 the kit would make.
  w.signer = await S.credential("fab partner " + K.STAMP, "ec");
  await relationship(w, "fab-two", "saml2");
  await relationship(w, "fab-two-b", "saml2");
  await relationship(w, "fab-one", "saml11");
  await relationship(w, "fab-ws", "wsfed");
  await relationship(w, "fab-ws-b", "wsfed");
  log.debug("Leaving world().");
  return w;
}

// STARTS A SIGN-IN in the browser `b`; what the partner was sent.
async function begin(w, id, b, returnTo) {
  log.debug("Entering begin(). " + id);
  const r = await b.go(K.rb(w.SP) + "/federation/login/" + id +
    (returnTo ? "?returnTo=" + encodeURIComponent(returnTo) : ""));
  assert.strictEqual(r.status, HttpStatus.FOUND, K.shown(r));
  const sent = new URL(r.location).searchParams;
  const request = sent.get("SAMLRequest");
  const xml = request ? zlib.inflateRawSync(Buffer.from(request, "base64"))
    .toString("utf8") : "";
  log.debug("Leaving begin().");
  return { handle: sent.get("RelayState") || sent.get("wctx") || "",
           target: sent.get("TARGET") || "",
           requestId: (/ ID="([^"]+)"/.exec(xml) || [])[1] || "" };
}

// A signed SAML 2.0 assertion for `id`; `o` overrides what a good one says.
function assertion2(w, id, o) {
  log.debug("Entering assertion2().");
  const opts = Object.assign({ issuer: ISSUER, subject: SUBJECT,
    audience: w.acs[id], recipient: w.acs[id], authnStatement: true },
  o || {});
  const built = xmldsig.buildAssertion(opts);
  if (opts.inResponseTo) {
    built.xml = built.xml.replace("<saml:SubjectConfirmationData ",
      "<saml:SubjectConfirmationData InResponseTo=\"" + opts.inResponseTo +
      "\" ");
  }
  if (opts.authnInstant) {
    built.xml = built.xml.replace(/AuthnInstant="[^"]*"/,
      "AuthnInstant=\"" + opts.authnInstant + "\"");
  }
  log.debug("Leaving assertion2().");
  return xmldsig.sign(built, w.signer.privateKeyPem, "");
}

function encoded(xml) {
  log.debug("Entering encoded().");
  log.debug("Leaving encoded().");
  return Buffer.from(xml, "utf8").toString("base64");
}

// The UNSIGNED Response around it: only the assertion carries a signature,
// as an identity provider that signs assertions sends it.
function response2(signed, o) {
  log.debug("Entering response2().");
  log.debug("Leaving response2().");
  return encoded("<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:" +
    "protocol\" ID=\"" + xmldsig.id() + "\" Version=\"2.0\" IssueInstant=\"" +
    xmldsig.iso(0) + "\" Destination=\"" + o.destination +
    "\" InResponseTo=\"" + o.inResponseTo + "\"><saml:Issuer xmlns:saml=\"" +
    SAML + "\">" + ISSUER + "</saml:Issuer><samlp:Status><samlp:StatusCode " +
    "Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>" +
    signed + "</samlp:Response>");
}

function response11(w, o) {
  log.debug("Entering response11().");
  const built = xmldsig.buildAssertion11(Object.assign({ issuer: ISSUER,
    subject: SUBJECT, audience: w.acs["fab-one"] }, o || {}));
  log.debug("Leaving response11().");
  return encoded("<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:1.0:" +
    "protocol\" ResponseID=\"" + xmldsig.id() + "\" MajorVersion=\"1\" " +
    "MinorVersion=\"1\" IssueInstant=\"" + xmldsig.iso(0) + "\"><samlp:" +
    "Status><samlp:StatusCode Value=\"samlp:Success\"/></samlp:Status>" +
    xmldsig.sign(built, w.signer.privateKeyPem, "", { at: "end" }) +
    "</samlp:Response>");
}

function wresult(signed) {
  log.debug("Entering wresult().");
  log.debug("Leaving wresult().");
  return "<t:RequestSecurityTokenResponse xmlns:t=\"http://schemas.xmlsoap." +
    "org/ws/2005/02/trust\"><t:RequestedSecurityToken>" + signed +
    "</t:RequestedSecurityToken></t:RequestSecurityTokenResponse>";
}

// POSTS an answer and checks it: accepted where `code` is null, otherwise
// refused 401 with `code` on the audit log.
async function answer(w, id, b, form, code, what) {
  log.debug("Entering answer(). " + id);
  const act = function () {
    return b.go(w.acs[id], { form: form });
  };
  const got = code ? await K.coded(w.SP, code, act)
                   : { answer: await act(), rose: 1 };
  K.check("[" + w.mode + "] " + what + (code ? " (401, " + code + ")" : ""),
          function () {
            if (code) {
              assert.strictEqual(got.answer.status, HttpStatus.UNAUTHORIZED,
                                 K.shown(got.answer));
              assert.ok(got.rose >= 1, "no " + code + " row");
            } else {
              assert.ok(got.answer.status < HttpStatus.BAD_REQUEST,
                        K.shown(got.answer));
            }
          });
  log.debug("Leaving answer(). " + got.answer.status);
  return got.answer;
}

// ------------------------------------------------------------------- 1, 2
async function onceAndWindow(w) {
  log.debug("Entering onceAndWindow().");
  log.info("=== 1, 2. [" + w.mode + "] once, and a readable window ===");
  const post = function (xml, code, what, more, b) {
    log.debug("Entering post().");
    log.debug("Leaving post().");
    return answer(w, "fab-one", b || K.browser(),
                  Object.assign({ SAMLResponse: xml }, more || {}), code,
                  what);
  };
  const b = K.browser();
  const flow = await begin(w, "fab-one", b, "/realm/" + w.SP + "/portal/");
  let xml = response11(w);
  const first = await post(xml, null, "1a. a SAML 1.1 answer signs in",
                           { TARGET: flow.target }, b);
  K.check("[" + w.mode + "] 1b. and resumes with a redirect", function () {
    assert.strictEqual(first.status, HttpStatus.SEE_OTHER, K.shown(first));
  });
  await post(xml, "STS-FED-0239", "1c. the same assertion again, in another " +
             "browser, is refused");
  xml = response11(w, { notOnOrAfter: xmldsig.iso(-3000) });
  await post(xml, null, "1d. one just past its NotOnOrAfter is accepted " +
             "inside the clock skew");
  await post(xml, "STS-FED-0239", "1e. once");
  xml = response11(w, { notOnOrAfter: null });
  await post(xml, null, "1f. a fresh one with no NotOnOrAfter is accepted");
  await post(xml, "STS-FED-0239", "1g. once");
  await post(response11(w, { notOnOrAfter: null,
                             issueInstant: xmldsig.iso(-24 * HOUR) }),
             "STS-FED-0018", "1h. a day-old one with none is refused");
  await post(response11(w, { notOnOrAfter: "never" }), "STS-FED-0018",
             "2a. an unreadable NotOnOrAfter is refused");
  await post(response11(w, { notBefore: "whenever" }), "STS-FED-0017",
             "2b. an unreadable NotBefore is refused");
  log.debug("Leaving onceAndWindow().");
}

// ------------------------------------------------------------------- 3
async function wsfed(w) {
  log.debug("Entering wsfed().");
  log.info("=== 3. [" + w.mode + "] WS-Federation ===");
  const post = async function (o, code, what) {
    log.debug("Entering post().");
    const b = K.browser();
    const flow = await begin(w, o.startAt || "fab-ws", b);
    await answer(w, "fab-ws", o.other ? K.browser() : b, {
      wa: "wsignin1.0", wctx: flow.handle,
      wresult: wresult(assertion2(w, "fab-ws", o.assertion)) }, code, what);
    log.debug("Leaving post().");
  };
  await post({}, null, "3a. an answer to its own sign-in is accepted");
  await post({ startAt: "fab-ws-b" }, "STS-FED-0238",
             "3b. one carrying another relationship's flow is refused");
  if (w.mode === "product") {
    await post({ other: true }, "STS-FED-0237",
               "3c. one arriving in another browser is refused");
  }
  await K.set(w.SP, "federation.maxPartnerAuthAgeS", 60);
  await post({ assertion: { authnInstant: xmldsig.iso(-HOUR) } },
             "STS-FED-0240", "3d. a person the partner authenticated too " +
             "long ago is refused");
  await K.unset(w.SP, "federation.maxPartnerAuthAgeS");
  log.debug("Leaving wsfed().");
}

// ------------------------------------------------------------------- 4
async function saml2(w) {
  log.debug("Entering saml2().");
  log.info("=== 4. [" + w.mode + "] SAML 2.0 ===");
  const id = "fab-two";
  const post = async function (o, code, what) {
    log.debug("Entering post().");
    const b = K.browser();
    const flow = await begin(w, o.startAt || id, b);
    const signed = assertion2(w, id, Object.assign(
      { inResponseTo: flow.requestId }, o.assertion || {}));
    await answer(w, id, b, { RelayState: flow.handle,
      SAMLResponse: response2(signed, {
        destination: o.destination || w.acs[id],
        inResponseTo: flow.requestId }) }, code, what);
    log.debug("Leaving post().");
  };
  await post({}, null, "4a. a conforming answer is accepted");
  await post({ assertion: { issuer: ELSEWHERE } }, "STS-FED-0015",
             "4b. the signed assertion's own Issuer is compared, not only " +
             "the unsigned Response's");
  await post({ assertion: { recipient: ELSEWHERE } }, "STS-FED-0020",
             "4c. another address as the Recipient is refused");
  await post({ assertion: { recipient: null } }, "STS-FED-0020",
             "4d. and so is none");
  await post({ assertion: { confirmationNotOnOrAfter: xmldsig.iso(-HOUR) } },
             "STS-FED-0018", "4e. a confirmation that has expired is refused");
  await post({ assertion: { confirmationNotOnOrAfter: null } },
             "STS-FED-0018", "4f. and so is one that states no end");
  await post({ assertion: { inResponseTo: "" } }, "STS-FED-0023",
             "4g. an InResponseTo that only the unsigned Response carries " +
             "answers nothing");
  await post({ destination: ELSEWHERE }, "STS-FED-0020",
             "4h. a Response addressed elsewhere is refused");
  await post({ startAt: "fab-two-b" }, "STS-FED-0238",
             "4i. another relationship's flow is refused");
  log.debug("Leaving saml2().");
}

// ------------------------------------------------------------------- 5
async function fields(w) {
  log.debug("Entering fields().");
  log.info("=== 5. [" + w.mode + "] what a relationship may hold ===");
  const cases = [
    ["fedSsoUrl", "javascript:alert(1)", "STS-FED-0275"],
    ["fedSsoUrl", "data:text/html,x", "STS-FED-0275"],
    ["fedSsoUrl", "//fab.invalid/sso", "STS-FED-0275"],
    ["fedSloUrl", "javascript:alert(1)", "STS-FED-0275"],
    ["fedSubjectPattern", "a)(b", "STS-FED-0103"]
  ];
  for (const one of cases) {
    const got = await K.coded(w.SP, one[2], function () {
      return api(w, "/federation/set", { id: "fab-two", field: one[0],
                                         value: one[1] });
    });
    K.check("[" + w.mode + "] 5. " + one[0] + "=" + one[1] + " is refused (" +
            one[2] + "), no code in the answer", function () {
      assert.strictEqual(got.answer.status, HttpStatus.BAD_REQUEST,
                         got.answer.text.slice(0, 200));
      assert.ok(got.rose >= 1, "no " + one[2] + " row");
      assert.ok(got.answer.text.indexOf(one[2]) < 0);
    });
  }
  log.debug("Leaving fields().");
}

async function test() {
  log.debug("Entering test().");
  for (const mode of ["development", "product"]) {
    const w = await world(mode);
    await onceAndWindow(w);
    await wsfed(w);
    await saml2(w);
    await fields(w);
  }
  log.debug("Leaving test().");
}

K.main(test, 55);
