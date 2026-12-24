// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_federation_newcomers.js
//
// ===========================================================================
// THE PERSON A PARTNER'S SIGN-IN CREATES, IN THE PROTOCOLS THE OPENID CONNECT
// JOB DOES NOT DRIVE, OVER THE WIRE (#358, #2979, #2980; #444 D12, phase 7).
//
// `tests/federation_jit.js` posts a partner's assertions to a child process.
// Its OpenID Connect half is `sts_federation_rules.js` J; the rest is here,
// against partners written HERE: SAML assertions signed by this job's key,
// and an OAuth 2.0 authorization server on this runner, dialled at
// OUTBOUND_TEST_HOST in a development realm with
// `federation.outboundAllowHttp` on.
//
//   A. SAML 2.0, SAML 1.1 (unsolicited, which that protocol's create turns
//      on), WS-Federation and OAuth 2.0 each make one entry named
//      `<relationship>~<subject>` with one link, and with
//      `fedAutocreateUsers` off refuse the next newcomer (403,
//      STS-FED-0090), making nobody (1, 5-5b, 6, 7a-7b);
//   B. two e-mail addresses that share a local part are two people (2);
//   C. `fedProvisionCap` at the count refuses the next newcomer and the
//      linked person still signs in (3);
//   D. a SAML 1.1 sign-in sends `shire` as the plain ACS address and its
//      flow only on TARGET; the ACS finds the flow from the posted TARGET,
//      and a TARGET that is another resource is an unsolicited response
//      which spends no flow (5c-5e);
//   E. an OAuth 2.0 partner's JWT access token is held to RFC 9068 section
//      4: its header typ (STS-FED-0272), its aud (STS-FED-0273); an
//      audience that is an absolute URI is sent as RFC 8707's `resource`,
//      and a name is not; keys without an audience are not ready and the
//      sign-in does not start (7c-7j);
//   F. `federation.provision-idle` disables the person whose only way in is
//      the relationship and who has not been seen for
//      `fedProvisionIdleMinutes`, and leaves one seen since, one with a
//      password and one with a second link; run again it changes nothing
//      (4, 4b). This one waits a minute.
//
// NOT HERE: the idle sweep's person with no time of a last sign-in at all —
// a sign-in always writes one, and nothing outside can take it away — and
// the job's five minutes, which `sts_scheduler.js` reads with every job's.
//
// OWNED HERE (local: true). Its realm is removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const xmldsig = require("./saml_xmldsig.js");
const K = require("./oauth_wire_kit.js").kit("sts_federation_newcomers");
const S = require("./saml_wire_kit.js").samlKit(K);
const HttpStatus = require('../../common/http_status');

const log = K.log;
const NOT_PROVISIONED = "STS-FED-0090";
const ENTITY = "https://fnc-" + K.STAMP + ".example.test/sp";
const AUDIENCE = "https://fnc-" + K.STAMP + ".example.test/api";
const PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const SAML2 = "fnc-saml2";
const SAML11 = "fnc-saml11";
const WSFED = "fnc-wsfed";
const OAUTH = "fnc-oauth";
const OAUTH_KEY = nodeCrypto.generateKeyPairSync("rsa",
                                                 { modulusLength: 3072 });
let SP = null;
let partnerKey = null;
// What the OAuth 2.0 partner answers with, and what it was asked.
const partner = { subject: "", typ: "at+jwt", aud: AUDIENCE,
                  authorizeResource: null, tokenResource: null, asked: 0 };

function issuerOf(rel) {
  log.debug("Entering issuerOf(). " + rel);
  log.debug("Leaving issuerOf().");
  return "https://" + rel + "-" + K.STAMP + ".example.test/idp";
}

function api(path, body) {
  log.debug("Entering api(). " + path);
  log.debug("Leaving api().");
  return K.send(K.rb(SP) + "/admin-api" + path,
                body === undefined ? {} : { json: body });
}

function act(path, body, what) {
  log.debug("Entering act(). " + path);
  log.debug("Leaving act().");
  return K.ok(K.rb(SP) + "/admin-api" + path, body, what);
}

function setRel(rel, field, value) {
  log.debug("Entering setRel(). " + field);
  log.debug("Leaving setRel().");
  return act("/federation/set", { id: rel, field: field, value: value },
             "set " + field + " on " + rel);
}

function viewOf(rel) {
  log.debug("Entering viewOf(). " + rel);
  log.debug("Leaving viewOf().");
  return api("/federation?relationship=" + rel);
}

async function relationship(rel, protocol, fields) {
  log.debug("Entering relationship(). " + rel);
  await act("/federation/create", { id: rel, role: "service-provider",
    protocol: protocol, peer: issuerOf(rel) }, "created " + rel);
  const all = Object.assign({ fedLocalEntityId: ENTITY,
    fedSubjectPolicy: "jit-namespaced", fedAutocreateUsers: "TRUE" }, fields);
  for (const field of Object.keys(all)) {
    await setRel(rel, field, all[field]);
  }
  await act("/federation/enable", { id: rel }, "enabled " + rel);
  log.debug("Leaving relationship().");
}

async function person(rel, subject) {
  log.debug("Entering person(). " + subject);
  const name = rel + "~" + subject;
  const r = await api("/users?user=" + encodeURIComponent(name));
  const ldap = (r.json && r.json.ldap) || {};
  const attrs = (ldap.found && ldap.entry && ldap.entry.attributes) || {};
  const locked = Object.keys(attrs).some(function (key) {
    return key.toLowerCase() === "pwdaccountlockedtime" &&
           [].concat(attrs[key]).length > 0;
  });
  log.debug("Leaving person(). " + !!ldap.found);
  return { found: !!ldap.found, uid: String([].concat(attrs.uid || "")[0]),
           locked: locked, name: name,
           links: ((r.json && r.json.federationLinks) || []).length };
}

function acsOf(rel) {
  log.debug("Entering acsOf(). " + rel);
  log.debug("Leaving acsOf().");
  return K.rb(SP) + "/federation/acs/" + rel;
}

function signed(rel, subject) {
  log.debug("Entering signed(). " + rel);
  const built = xmldsig.buildAssertion({ issuer: issuerOf(rel),
    subject: subject, audience: ENTITY, recipient: acsOf(rel),
    nameIdFormat: PERSISTENT, authnStatement: true });
  log.debug("Leaving signed().");
  return xmldsig.sign(built, partnerKey.privateKeyPem, "");
}

// What the partner of `rel` posts to say that `subject` signed in.
function answerForm(rel, subject) {
  log.debug("Entering answerForm(). " + rel);
  const id = "_r" + nodeCrypto.randomBytes(12).toString("hex");
  const now = new Date().toISOString();
  let form = null;
  if (rel === WSFED) {
    form = { wa: "wsignin1.0", wresult:
      "<trust:RequestSecurityTokenResponse xmlns:trust=" +
      "\"http://schemas.xmlsoap.org/ws/2005/02/trust\">" +
      "<trust:RequestedSecurityToken>" + signed(rel, subject) +
      "</trust:RequestedSecurityToken>" +
      "</trust:RequestSecurityTokenResponse>" };
  } else if (rel === SAML11) {
    const built = xmldsig.buildAssertion11({ issuer: issuerOf(rel),
      subject: subject, audience: ENTITY });
    form = { SAMLResponse: Buffer.from(
      "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:1.0:protocol\"" +
      " ResponseID=\"" + id + "\" MajorVersion=\"1\" MinorVersion=\"1\"" +
      " IssueInstant=\"" + now + "\"><samlp:Status>" +
      "<samlp:StatusCode Value=\"samlp:Success\"/></samlp:Status>" +
      xmldsig.sign(built, partnerKey.privateKeyPem, "", { at: "end" }) +
      "</samlp:Response>").toString("base64") };
  } else {
    form = { SAMLResponse: Buffer.from(
      "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\"" +
      " ID=\"" + id + "\" Version=\"2.0\" IssueInstant=\"" + now +
      "\"><samlp:Status><samlp:StatusCode Value=" +
      "\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>" +
      signed(rel, subject) + "</samlp:Response>").toString("base64") };
  }
  log.debug("Leaving answerForm().");
  return form;
}

// ONE SIGN-IN that `rel`'s partner says `subject` made: the last answer.
async function signIn(rel, subject, extra) {
  log.debug("Entering signIn(). " + rel + " " + subject);
  const b = K.browser();
  if (rel !== OAUTH) {
    const posted = await b.go(acsOf(rel), { form: Object.assign(
      answerForm(rel, subject), extra || {}) });
    log.debug("Leaving signIn(). " + posted.status);
    return posted;
  }
  partner.subject = subject;
  partner.asked = 0;
  partner.authorizeResource = null;
  partner.tokenResource = null;
  let r = await b.go(K.rb(SP) + "/federation/login/" + rel);
  for (let i = 0; i < 8 && r.status >= HttpStatus.MULTIPLE_CHOICES &&
       r.status < HttpStatus.BAD_REQUEST && r.location; i += 1) {
    const next = new URL(r.location, K.base).toString();
    // The partner is another site: it is sent none of this one's cookies.
    r = next.indexOf(partner.origin) === 0 ? await K.send(next)
                                           : await b.go(next);
  }
  log.debug("Leaving signIn(). " + r.status);
  return r;
}

function accessToken() {
  log.debug("Entering accessToken().");
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", kid: "fnc-1" };
  const claims = { iss: issuerOf(OAUTH), sub: partner.subject, iat: now,
                   exp: now + 300 };
  if (partner.typ !== null) {
    header.typ = partner.typ;
  }
  if (partner.aud !== null) {
    claims.aud = partner.aud;
  }
  const input = Buffer.from(JSON.stringify(header)).toString("base64url") +
    "." + Buffer.from(JSON.stringify(claims)).toString("base64url");
  log.debug("Leaving accessToken().");
  return input + "." + nodeCrypto.sign("sha256", Buffer.from(input),
    OAUTH_KEY.privateKey).toString("base64url");
}

// The OAuth 2.0 partner: it asks nobody anything and says `partner.subject`.
function startPartner() {
  log.debug("Entering startPartner().");
  const routes = {
    "/authorize": function (req, res) {
      const q = new URL(req.url, "http://partner.invalid").searchParams;
      partner.asked += 1;
      partner.authorizeResource = q.get("resource");
      res.writeHead(HttpStatus.FOUND, { Location: q.get("redirect_uri") +
        "?code=fnc-code&state=" + encodeURIComponent(q.get("state") || "") });
      res.end();
    },
    "/token": function (req, res) {
      let text = "";
      req.on("data", function (chunk) {
        text += chunk;
      });
      req.on("end", function () {
        partner.tokenResource = new URLSearchParams(text).get("resource");
        res.writeHead(HttpStatus.OK, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ access_token: accessToken(),
                                 token_type: "Bearer" }));
      });
    }
  };
  log.debug("Leaving startPartner().");
  return K.listener(routes);
}

async function setUp() {
  log.debug("Entering setUp().");
  SP = await K.realm("fnc", "development",
                     { "federation.outboundAllowHttp": "true" });
  await K.set(SP, "security.rateLimitPerAddress", 10000);
  await K.set(SP, "security.rateLimitPerIdentity", 1000);
  partnerKey = await S.credential("fnc partner " + K.STAMP, "rsa", 3072);
  const listener = await startPartner();
  partner.origin = listener.origin;
  const xml = { fedSigningCertificate: S.b64cert(partnerKey.certificatePem) };
  const at = function (rel) {
    return { fedSsoUrl: issuerOf(rel) + "/sso" };
  };
  await relationship(SAML2, "saml2", Object.assign(at(SAML2), xml,
    { fedAllowUnencrypted: "TRUE", fedAllowUnsolicited: "TRUE" }));
  // SAML 1.1 has no encryption, and its create allows the unsolicited.
  await relationship(SAML11, "saml11", Object.assign(at(SAML11), xml));
  await relationship(WSFED, "wsfed", Object.assign(at(WSFED), xml,
    { fedAllowUnencrypted: "TRUE", fedAllowUnsolicited: "TRUE" }));
  const jwk = Object.assign(OAUTH_KEY.publicKey.export({ format: "jwk" }),
                            { kid: "fnc-1", alg: "RS256", use: "sig" });
  await relationship(OAUTH, "oauth2", { fedClientId: "fnc-client",
    fedSsoUrl: listener.origin + "/authorize",
    fedTokenUrl: listener.origin + "/token",
    fedJwks: JSON.stringify({ keys: [jwk] }),
    fedAccessTokenAudience: AUDIENCE });
  log.debug("Leaving setUp().");
  return listener;
}

// ------------------------------------------------------------------- A
async function eachProtocol() {
  log.debug("Entering eachProtocol().");
  log.info("=== A. one entry for a newcomer, and none with the switch off ===");
  const names = {};
  names[SAML2] = "SAML 2.0";
  names[SAML11] = "SAML 1.1";
  names[WSFED] = "WS-Federation";
  names[OAUTH] = "OAuth 2.0";
  for (const rel of [SAML2, SAML11, WSFED, OAUTH]) {
    const r = await signIn(rel, "first");
    const made = await person(rel, "first");
    K.check("A1. " + names[rel] + " makes the newcomer " + rel +
            "~first, with one link", function () {
      assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
      assert.ok(made.found, "nobody was made");
      assert.strictEqual(made.uid, made.name);
      assert.strictEqual(made.links, 1);
    });
    await setRel(rel, "fedAutocreateUsers", "FALSE");
    const got = await K.coded(SP, NOT_PROVISIONED, function () {
      return signIn(rel, "second");
    });
    const nobody = await person(rel, "second");
    const again = await signIn(rel, "first");
    await setRel(rel, "fedAutocreateUsers", "TRUE");
    K.check("A2. " + names[rel] + " with fedAutocreateUsers off refuses the " +
            "next (403, " + NOT_PROVISIONED + "), makes nobody, and the " +
            "first still signs in", function () {
      assert.strictEqual(got.answer.status, HttpStatus.FORBIDDEN,
                         K.shown(got.answer));
      assert.ok(got.rose >= 1, "no " + NOT_PROVISIONED);
      assert.ok(/not been provisioned/.test(got.answer.text),
                K.shown(got.answer));
      assert.ok(!nobody.found, "somebody was made");
      assert.strictEqual(again.status, HttpStatus.OK, K.shown(again));
    });
  }
  log.debug("Leaving eachProtocol().");
}

// ---------------------------------------------------------------- B, C
async function wholeSubjectAndCap() {
  log.debug("Entering wholeSubjectAndCap().");
  log.info("=== B. a subject is taken whole; C. the cap ===");
  const a = await signIn(SAML2, "fnc-ada@a.example");
  const b = await signIn(SAML2, "fnc-ada@b.example");
  const one = await person(SAML2, "fnc-ada@a.example");
  const two = await person(SAML2, "fnc-ada@b.example");
  const short = await person(SAML2, "fnc-ada");
  K.check("B1. two e-mail addresses that share a local part are two people",
          function () {
            assert.strictEqual(a.status, HttpStatus.OK, K.shown(a));
            assert.strictEqual(b.status, HttpStatus.OK, K.shown(b));
            assert.strictEqual(one.uid, one.name);
            assert.strictEqual(two.uid, two.name);
            assert.ok(!short.found, "they were made one");
          });
  // Three were made through this relationship: `first` and these two.
  await setRel(SAML2, "fedProvisionCap", "3");
  const got = await K.coded(SP, NOT_PROVISIONED, function () {
    return signIn(SAML2, "over-the-cap");
  });
  const nobody = await person(SAML2, "over-the-cap");
  const linked = await signIn(SAML2, "first");
  await setRel(SAML2, "fedProvisionCap", "4");
  const room = await signIn(SAML2, "over-the-cap");
  K.check("C1. fedProvisionCap at the count refuses the next newcomer (403, " +
          NOT_PROVISIONED + "), the linked person still signs in, and with " +
          "room for one more the newcomer is made", function () {
    assert.strictEqual(got.answer.status, HttpStatus.FORBIDDEN,
                       K.shown(got.answer));
    assert.ok(got.rose >= 1 && !nobody.found);
    assert.strictEqual(linked.status, HttpStatus.OK, K.shown(linked));
    assert.strictEqual(room.status, HttpStatus.OK, K.shown(room));
  });
  await setRel(SAML2, "fedProvisionCap", "");
  log.debug("Leaving wholeSubjectAndCap().");
}

// ------------------------------------------------------------------- D
async function begunSaml11(returnTo) {
  log.debug("Entering begunSaml11().");
  const r = await K.send(K.rb(SP) + "/federation/login/" + SAML11 +
    (returnTo ? "?returnTo=" + encodeURIComponent(returnTo) : ""));
  const sent = new URL(r.location).searchParams;
  log.debug("Leaving begunSaml11().");
  return { r: r, shire: sent.get("shire"), target: sent.get("TARGET") || "",
           providerId: sent.get("providerId") };
}

async function flowInTarget() {
  log.debug("Entering flowInTarget().");
  log.info("=== D. SAML 1.1: the flow travels in TARGET ===");
  const acs = acsOf(SAML11);
  const begun = await begunSaml11("");
  const target = new URL(begun.target);
  K.check("D1. a SAML 1.1 sign-in sends shire as the plain ACS address and " +
          "its flow only on TARGET", function () {
    assert.strictEqual(begun.r.status, HttpStatus.FOUND, K.shown(begun.r));
    assert.ok(begun.r.location.indexOf(issuerOf(SAML11) + "/sso?") === 0,
              begun.r.location);
    assert.strictEqual(begun.shire, acs);
    assert.strictEqual(target.origin + target.pathname, acs);
    assert.ok(/^fed-[A-Za-z0-9_-]{1,64}$/.test(
      String(target.searchParams.get("fedctx"))), begun.target);
    assert.strictEqual(begun.providerId, ENTITY);
  });
  const back = "/home/fnc-" + K.STAMP;
  const returned = function (r) {
    return r.status === HttpStatus.SEE_OTHER && r.location.indexOf(back) >= 0;
  };
  const second = await begunSaml11(back);
  const found = await signIn(SAML11, "by-target", { TARGET: second.target });
  K.check("D2. the ACS finds the flow from the posted TARGET: the sign-in " +
          "ends where it was asked to return", function () {
    assert.ok(returned(found), K.shown(found) + " " + found.location);
  });
  const third = await begunSaml11(back);
  const handle = new URL(third.target).searchParams.get("fedctx");
  const other = await signIn(SAML11, "elsewhere", { TARGET:
    "https://app.example.test/landing?fedctx=" + encodeURIComponent(handle) });
  const after = await signIn(SAML11, "after", { TARGET: third.target });
  K.check("D3. a TARGET that is another resource is an unsolicited response " +
          "and spends no flow", function () {
    assert.strictEqual(other.status, HttpStatus.OK, K.shown(other));
    assert.ok(returned(after), K.shown(after) + " " + after.location);
  });
  log.debug("Leaving flowInTarget().");
}

// ------------------------------------------------------------------- E
async function accessTokenRules() {
  log.debug("Entering accessTokenRules().");
  log.info("=== E. an OAuth 2.0 partner's access token, RFC 9068 ===");
  const plain = await signIn(OAUTH, "first");
  const sent = [partner.authorizeResource, partner.tokenResource];
  K.check("E1. an audience that is an absolute URI is sent as `resource` in " +
          "the authorization and the token request", function () {
    assert.strictEqual(plain.status, HttpStatus.OK, K.shown(plain));
    assert.deepStrictEqual(sent, [AUDIENCE, AUDIENCE]);
  });
  const refused = async function (code) {
    log.debug("Entering refused(). " + code);
    const got = await K.coded(SP, code, function () {
      return signIn(OAUTH, "first");
    });
    log.debug("Leaving refused().");
    return got;
  };
  const typs = [["typ JWT", "JWT"], ["no typ", null],
                ["typ application/at+jwt+x", "application/at+jwt+x"]];
  for (const one of typs) {
    partner.typ = one[1];
    const got = await refused("STS-FED-0272");
    K.check("E2. an access token with " + one[0] + " is refused (401, " +
            "STS-FED-0272)", function () {
      assert.strictEqual(got.answer.status, HttpStatus.UNAUTHORIZED,
                         K.shown(got.answer));
      assert.ok(got.rose >= 1, "no STS-FED-0272");
    });
  }
  partner.typ = "Application/AT+JWT";
  const media = await signIn(OAUTH, "first");
  partner.typ = "at+jwt";
  const elsewhere = "https://partner.example.test/another-api";
  const auds = [["another API", elsewhere], ["nobody", null],
                ["a near miss and another API", [AUDIENCE + "/", elsewhere]]];
  for (const one of auds) {
    partner.aud = one[1];
    const got = await refused("STS-FED-0273");
    K.check("E3. an access token for " + one[0] + " is refused (401, " +
            "STS-FED-0273)", function () {
      assert.strictEqual(got.answer.status, HttpStatus.UNAUTHORIZED,
                         K.shown(got.answer));
      assert.ok(got.rose >= 1, "no STS-FED-0273");
    });
  }
  partner.aud = [elsewhere, AUDIENCE];
  const among = await signIn(OAUTH, "first");
  K.check("E4. application/at+jwt in any case, and an aud list holding the " +
          "audience, are accepted", function () {
    assert.strictEqual(media.status, HttpStatus.OK, K.shown(media));
    assert.strictEqual(among.status, HttpStatus.OK, K.shown(among));
  });
  await setRel(OAUTH, "fedAccessTokenAudience", "fnc-api");
  partner.aud = "fnc-api";
  const named = await signIn(OAUTH, "first");
  const asked = partner.asked;
  const unsent = [partner.authorizeResource, partner.tokenResource];
  K.check("E5. an audience that is a name is held to and not sent as " +
          "`resource`", function () {
    assert.strictEqual(named.status, HttpStatus.OK, K.shown(named));
    assert.strictEqual(asked, 1);
    assert.deepStrictEqual(unsent, [null, null]);
  });
  await setRel(OAUTH, "fedAccessTokenAudience", "");
  const view = await viewOf(OAUTH);
  const unready = await signIn(OAUTH, "first");
  K.check("E6. keys without an audience are not ready, and the sign-in does " +
          "not start", function () {
    assert.ok(/"fedAccessTokenAudience[^"]*"/.test(
      JSON.stringify(view.json.missing || view.json)), K.shown(view));
    assert.strictEqual(view.json.ready, false, K.shown(view));
    assert.notStrictEqual(unready.status, HttpStatus.OK);
    assert.strictEqual(partner.asked, 0);
  });
  log.debug("Leaving accessTokenRules().");
}

// ------------------------------------------------------------------- F
async function runIdleSweep() {
  log.debug("Entering runIdleSweep().");
  const job = "federation.provision-idle";
  const r = await api("/scheduler/run", { job: job, realm: SP });
  assert.ok((r.status === HttpStatus.OK || r.status === HttpStatus.ACCEPTED) &&
            r.json && r.json.ok, job + " was not queued: " + K.shown(r));
  let detail = null;
  for (let i = 0; i < 150; i += 1) {
    const d = await api("/scheduler?run=" + encodeURIComponent(r.json.runId));
    detail = (d.json && d.json.detail) || null;
    if (detail && (detail.state === "succeeded" ||
                   detail.state === "failed")) {
      break;
    }
    await K.sleep(200);
  }
  assert.ok(detail && detail.state === "succeeded", job +
            " did not succeed: " + JSON.stringify(detail).slice(0, 400));
  log.debug("Leaving runIdleSweep().");
}

async function idle() {
  log.debug("Entering idle().");
  log.info("=== F. the idle sweep ===");
  const people = ["idle-gone", "idle-seen", "idle-password", "idle-linked"];
  for (const who of people) {
    const r = await signIn(WSFED, who);
    assert.strictEqual(r.status, HttpStatus.OK, who + ": " + K.shown(r));
  }
  await act("/users/set-password", { user: WSFED + "~idle-password",
    password: "Fnc-Battery.42-" + K.rand(6) }, "gave one a password");
  await act("/users/federation-link", { user: WSFED + "~idle-linked",
    relationship: SAML2, subject: "idle-linked" }, "gave one a second link");
  await K.sleep(62000);
  const seen = await signIn(WSFED, "idle-seen");
  assert.strictEqual(seen.status, HttpStatus.OK, K.shown(seen));
  // `first` of A came by this relationship too, and is as long gone.
  await setRel(WSFED, "fedProvisionIdleMinutes", "1");
  await runIdleSweep();
  const after = {};
  for (const who of people.concat(["first"])) {
    after[who] = await person(WSFED, who);
  }
  const shut = await signIn(WSFED, "idle-gone");
  K.check("F1. the idle sweep disables whoever has not been seen and has no " +
          "other way in, keeping the entry and its link", function () {
    assert.ok(after["idle-gone"].locked, JSON.stringify(after));
    assert.ok(after.first.locked, JSON.stringify(after));
    assert.strictEqual(after["idle-gone"].links, 1);
    assert.ok(shut.status >= HttpStatus.BAD_REQUEST, K.shown(shut));
  });
  K.check("F2. it leaves one seen since, one with a password and one with a " +
          "second link", function () {
    assert.ok(!after["idle-seen"].locked && !after["idle-password"].locked &&
              !after["idle-linked"].locked, JSON.stringify(after));
  });
  await act("/users/enable", { user: WSFED + "~first" }, "let one back in");
  await setRel(WSFED, "fedProvisionIdleMinutes", "");
  await runIdleSweep();
  const free = await person(WSFED, "first");
  K.check("F3. with fedProvisionIdleMinutes empty it disables nobody",
          function () {
            assert.ok(!free.locked, JSON.stringify(free));
          });
  log.debug("Leaving idle().");
}

async function test() {
  log.debug("Entering test().");
  const listener = await setUp();
  try {
    await eachProtocol();
    await wholeSubjectAndCap();
    await flowInTarget();
    await accessTokenRules();
    await idle();
  } finally {
    listener.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 26);
