// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_person_name_resolution.js
//
// ---------------------------------------------------------------------------
// A PERSON IS READ BY THE WHOLE NAME THE DIRECTORY HOLDS (#3215).
//
// Two people, one named as the other's name plus a domain, in a development
// realm and in a product realm, each with a group of their own:
//
//   A. RFC 7523 and RFC 7522 assertions from a declared issuer: each name
//      gives its own person, subject and groups, and a name nobody holds is
//      nobody's (product refuses it; development, which provisions, makes it
//      a person of its own);
//   B. the sign-in screen, both ways, and a name nobody holds: product
//      refuses it, development signs in the name before the "@", which it
//      always did, and never where an entry holds the whole name;
//   C. an administrator's sign-out and disable reach the person named and
//      the other's session and account stay;
//   D. Kerberos over SPNEGO, between two realms with a trust: a principal of
//      the realm's own Kerberos realm is that realm's person, and one of the
//      other realm is a person of its own, or nobody.
//
// `tests/person_name_resolution.js` holds the same rule module by module.
//
// OWNED HERE (local: true). Its realms are left standing unless
// STS_TEST_REMOVE_REALMS=1. INVENTED FIXTURES: the names, the two domains
// two.example and nobody.example, and the issuers.
// ---------------------------------------------------------------------------

const assert = require("assert");
const crypto = require("crypto");
const names = require("./random_username.js");
const authnSignin = require("./authn_signin.js");
const saml = require("./saml_xmldsig.js");
const wire = require("./krb5_wire.js");
// The values common/http_status names on a later line.
const HttpStatus = { OK: 200, MULTIPLE_CHOICES: 300, BAD_REQUEST: 400 };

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
var log = bunyan.createLogger({ name: "sts_person_name_resolution",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
  .slice(-10);
const APP = "pnr-app-" + STAMP;
const SECRET = "pnr-" + STAMP + "-" + crypto.randomBytes(8).toString("hex");
const JWT_ISS = "https://pnr-jwt.example/" + STAMP;
const SAML_ISS = "https://pnr-saml.example/" + STAMP;
const JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const SAML_GRANT = "urn:ietf:params:oauth:grant-type:saml2-bearer";
const PW_ONE = "Pnr-" + STAMP + "-First.Horse.Battery.42";
const PW_TWO = "Pnr-" + STAMP + "-Second.Horse.Battery.43";
const ONE = "pnr" + STAMP;
const TWO = ONE + "@two.example";
const NOBODY = ONE + "@nobody.example";

let checks = 0;
const failed = [];
// Every check runs and the job fails at the end, so one door's answer does
// not hide the next one's.
function check(what, fn) {
  log.debug("Entering check().");
  checks += 1;
  try {
    fn();
    log.info("  [ok] " + what);
  } catch (e) {
    log.debug("Caught in check(): " + ((e && e.message) || e));
    failed.push(what + ": " + String((e && e.message) || e).slice(0, 400));
    log.error("  [FAILED] " + what + ": " +
              String((e && e.message) || e).slice(0, 400));
  }
  log.debug("Leaving check().");
}

async function send(url, options) {
  log.debug("Entering send(). url=" + url);
  const r = await fetch(url, Object.assign({ redirect: "manual" },
                                           options || {}));
  const raw = await r.text();
  let body = null;
  try {
    body = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in send(): " + ((e && e.message) || e));
    // Not JSON — an empty answer or a page; the caller reads `raw`.
    body = null;
  }
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, body: body, raw: raw, headers: r.headers };
}

function postJson(url, payload, headers) {
  log.debug("Entering postJson().");
  log.debug("Leaving postJson().");
  return send(url, { method: "POST",
    headers: Object.assign({ "Content-Type": "application/json" },
                           headers || {}),
    body: JSON.stringify(payload || {}) });
}

async function ok(url, payload, what) {
  log.debug("Entering ok().");
  const r = await postJson(url, payload);
  assert.ok(r.status >= HttpStatus.OK && r
    .status < HttpStatus.MULTIPLE_CHOICES && r.body &&
            r.body.ok !== false,
    "POST " + url + " should have " + what + "; it answered " + r.status +
    " " + String(r.raw).slice(0, 400));
  log.debug("Leaving ok().");
  return r.body;
}

async function makeRealm(id, mode) {
  log.debug("Entering makeRealm(). " + id);
  await ok(base + "/admin-api/realms/create", { id: id,
    domain: id + ".example.net", name: "D12 " + id }, "created " + id);
  if (mode) {
    await ok(base + "/admin-api/realms/set", { id: id, key: "global.mode",
      value: mode }, "set the mode of " + id);
  }
  log.debug("Leaving makeRealm().");
  return base + "/realm/" + id;
}

function realmSet(id, key, value) {
  log.debug("Entering realmSet(). " + key + "=" + value);
  log.debug("Leaving realmSet().");
  return ok(base + "/admin-api/realms/set", { id: id, key: key,
    value: String(value) }, "set " + key + " on " + id);
}

// An authorization request; answers `{ status, location, verifier }` with
// the location absolute.
async function authorize(rb, clientId, cookie, extra) {
  log.debug("Entering authorize(). " + clientId);
  const verifier = crypto.randomBytes(32).toString("base64url");
  const r = await fetch(rb + "/oauth2/authorize?" + new URLSearchParams(
    Object.assign({ response_type: "code", client_id: clientId,
      redirect_uri: "https://rp.example/" + clientId + "/cb",
      scope: "openid", state: "s" + STAMP,
      nonce: "n" + crypto.randomBytes(4).toString("hex"),
      code_challenge: crypto.createHash("sha256").update(verifier)
        .digest("base64url"),
      code_challenge_method: "S256" }, extra || {})).toString(),
    { redirect: "manual", headers: cookie ? { cookie: cookie } : {} });
  await r.text();
  const where = r.headers.get("location") || "";
  log.debug("Leaving authorize(). " + r.status);
  return { status: r.status, verifier: verifier,
           location: where ? new URL(where, rb).toString() : "" };
}

function basic() {
  log.debug("Entering basic().");
  log.debug("Leaving basic().");
  return "Basic " + Buffer.from(APP + ":" + SECRET).toString("base64");
}

function form(rb, body) {
  log.debug("Entering form().");
  log.debug("Leaving form().");
  return send(rb + "/oauth2/token", { method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded",
               authorization: basic() },
    body: new URLSearchParams(body).toString() });
}

// The claims of the access token a token answer carries, or null.
function claimsOf(r) {
  log.debug("Entering claimsOf().");
  const token = r && r.body && r.body.access_token;
  log.debug("Leaving claimsOf().");
  return token ? JSON.parse(Buffer.from(String(token).split(".")[1],
                                        "base64url").toString("utf8")) : null;
}

function subjectOf(rb, who) {
  log.debug("Entering subjectOf().");
  log.debug("Leaving subjectOf().");
  return send(rb + "/admin-api/users?user=" + encodeURIComponent(who))
    .then(function (r) {
      return String((r.body && r.body.subject) || "");
    });
}

async function person(rb, name, password) {
  log.debug("Entering person(). " + name);
  await ok(rb + "/admin-api/users/create", { username: name, invent: false,
    attributes: { cn: name, sn: name, givenName: ["Pnr"],
                  mail: [name.replace("@", ".") + "@mail.example"] },
    credential: "password", password: password }, "created " + name);
  log.debug("Leaving person().");
}

async function setUp(id, mode) {
  log.debug("Entering setUp(). " + id);
  // Built in development and then set to its mode: a process with no
  // key-encryption key cannot issue the RFC 7522 key pair in product.
  const rb = await makeRealm(id, "development");
  await realmSet(id, "risk.assessSignIns", false);
  await realmSet(id, "security.rateLimitPerAddress", 10000);
  await ok(rb + "/admin-api/pki/build", { organisation: "Pnr",
    country: "US" }, "built a certificate authority");
  await person(rb, ONE, PW_ONE);
  await person(rb, TWO, PW_TWO);
  await ok(rb + "/admin-api/groups/create", { group: "pnr-one" }, "a group");
  await ok(rb + "/admin-api/groups/create", { group: "pnr-two" }, "a group");
  await ok(rb + "/admin-api/groups/add-member", { group: "pnr-one",
    member: ONE }, "one in pnr-one");
  await ok(rb + "/admin-api/groups/add-member", { group: "pnr-two",
    member: TWO }, "two in pnr-two");
  const pair = crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
  const jwk = Object.assign(pair.publicKey.export({ format: "jwk" }),
                            { kid: "pnr-1", alg: "RS256", use: "sig" });
  await ok(rb + "/admin-api/applications/create", { identifier: APP,
    name: APP, protocols: ["oauth2", "oidc"], fields: {
      oauthClientId: [APP], oauthClientSecret: SECRET,
      oauthRedirectUri: ["https://rp.example/" + APP + "/cb"],
      oauthTokenEndpointAuthMethod: "client_secret_basic",
      oauthGrantType: ["authorization_code", JWT_GRANT, SAML_GRANT],
      oauthAllowedScope: ["openid", "profile"],
      oauthAssertionIssuer: [JWT_ISS],
      oauthAssertionJwks: JSON.stringify({ keys: [jwk] }),
      oauthSamlAssertionIssuer: [SAML_ISS] } }, "registered " + APP);
  await ok(rb + "/admin-api/consent/grant-global-consent",
           { client: APP, scope: "openid" }, "consented openid");
  await ok(rb + "/admin-api/pki/issue", { identifier: APP, purpose: "saml" },
           "issued an RFC 7522 key pair");
  const view = await send(rb + "/admin-api/applications?application=" +
                          encodeURIComponent(APP));
  const fields = ((view.body.application || view.body).fields) || {};
  const samlKey = (await ok(rb + "/admin-api/applications/reveal-secret",
    { application: APP, secret: "oauthSamlAssertionPrivateKey" },
    "revealed the RFC 7522 private key")).value;
  if (mode === "product") {
    await realmSet(id, "authn.allowOptionalSecondFactor", true);
    await realmSet(id, "global.mode", "product");
  }
  log.debug("Leaving setUp().");
  return { rb: rb, key: pair.privateKey, samlKey: samlKey,
           samlCert: fields.oauthSamlAssertionCertificate };
}

function jwtFor(w, sub) {
  log.debug("Entering jwtFor().");
  const at = Math.floor(Date.now() / 1000);
  const part = function (o) {
    return Buffer.from(JSON.stringify(o)).toString("base64url");
  };
  const input = part({ alg: "RS256", typ: "JWT", kid: "pnr-1" }) + "." +
    part({ iss: JWT_ISS, sub: sub, aud: w.rb + "/oauth2/token", iat: at,
           exp: at + 120, jti: crypto.randomBytes(9).toString("hex") });
  log.debug("Leaving jwtFor().");
  return input + "." + crypto.sign("sha256", Buffer.from(input), w.key)
    .toString("base64url");
}

function samlFor(w, sub) {
  log.debug("Entering samlFor().");
  const at = w.rb + "/oauth2/token";
  log.debug("Leaving samlFor().");
  return saml.b64u(saml.sign(saml.buildAssertion({ issuer: SAML_ISS,
    subject: sub, audience: at, recipient: at }), w.samlKey, w.samlCert, {}));
}

function groupsIn(claims) {
  log.debug("Entering groupsIn().");
  log.debug("Leaving groupsIn().");
  return [].concat((claims && claims.groups) || []).map(String).filter(
    function (one) {
      return /pnr-/.test(one);
    }).sort().join();
}

// The person a token is about: their own subject, name and group.
function assertPerson(claims, sub, name, group) {
  log.debug("Entering assertPerson().");
  assert.ok(claims, "no token");
  assert.strictEqual(claims.sub, sub, "sub");
  assert.strictEqual(claims.username, name, "username");
  assert.ok(new RegExp(group).test(groupsIn(claims)) &&
            groupsIn(claims).indexOf(",") < 0,
            "groups " + JSON.stringify(claims.groups));
  log.debug("Leaving assertPerson().");
}

async function doors(id, mode) {
  log.debug("Entering doors(). " + mode);
  const P = mode === "product";
  const tag = "[" + mode + "] ";
  const w = await setUp(id, mode);
  const subOne = await subjectOf(w.rb, ONE);
  const subTwo = await subjectOf(w.rb, TWO);
  check(tag + "0. two people, two subjects", function () {
    assert.ok(/^urn:uuid:/.test(subOne) && /^urn:uuid:/.test(subTwo) &&
              subOne !== subTwo, subOne + " " + subTwo);
  });

  // B first: a name nobody holds must be nobody's before section A, whose
  // development half provisions it.
  log.info("=== " + tag + "B. the sign-in screen ===");
  const one = await signIn(w.rb, ONE, PW_ONE);
  const two = await signIn(w.rb, TWO, PW_TWO);
  check(tag + "B1. each signs in as themselves, by their own name",
        function () {
          assertPerson(one.claims, subOne, ONE, "pnr-one");
          assertPerson(two.claims, subTwo, TWO, "pnr-two");
        });
  const typed = await signIn(w.rb, NOBODY, PW_ONE);
  check(tag + "B2. a typed name nobody holds " + (P
    ? "is refused, with the right password of the name before the @"
    : "signs in the name before the @, as development always has"),
        function () {
          if (P) {
            assert.strictEqual(typed.claims, null,
                               JSON.stringify(typed.claims));
          } else {
            assertPerson(typed.claims, subOne, ONE, "pnr-one");
          }
        });
  if (P) {
    const crossed = [await signIn(w.rb, TWO, PW_ONE),
                     await signIn(w.rb, ONE, PW_TWO)];
    check(tag + "B3. neither signs in with the other's password",
          function () {
            assert.deepStrictEqual(crossed.map(function (r) {
              return r.claims;
            }), [null, null]);
          });
  }

  log.info("=== " + tag + "A. an assertion's subject ===");
  for (const kind of ["RFC 7523", "RFC 7522"]) {
    const grant = function (sub) {
      return form(w.rb, { scope: "openid",
        grant_type: kind === "RFC 7523" ? JWT_GRANT : SAML_GRANT,
        assertion: kind === "RFC 7523" ? jwtFor(w, sub) : samlFor(w, sub) });
    };
    const forOne = await grant(ONE);
    const forTwo = await grant(TWO);
    const forNobody = await grant(NOBODY);
    check(tag + "A1. " + kind + ": each name gives its own person",
          function () {
            assert.strictEqual(forOne.status, HttpStatus.OK, forOne.raw);
            assertPerson(claimsOf(forOne), subOne, ONE, "pnr-one");
            assertPerson(claimsOf(forTwo), subTwo, TWO, "pnr-two");
          });
    check(tag + "A2. " + kind + ": a name nobody holds is " + (P
      ? "refused invalid_grant" : "a person of its own, with no group"),
          function () {
            if (P) {
              assert.strictEqual(forNobody.status, HttpStatus.BAD_REQUEST,
                                 JSON.stringify(claimsOf(forNobody)));
              assert.strictEqual(forNobody.body.error, "invalid_grant");
              return;
            }
            const claims = claimsOf(forNobody);
            assert.ok(claims, forNobody.raw);
            assert.strictEqual(claims.username, NOBODY);
            assert.ok(claims.sub !== subOne && claims.sub !== subTwo,
                      claims.sub);
            assert.strictEqual(groupsIn(claims), "");
          });
  }

  log.info("=== " + tag + "C. an administrator's acts ===");
  const again = async function (cookie) {
    const r = await authorize(w.rb, APP, cookie);
    return !/\/authn\/login/.test(r.location);
  };
  check(tag + "C0. both sessions answer", await (async function () {
    const live = [await again(one.cookie), await again(two.cookie)];
    return function () {
      assert.deepStrictEqual(live, [true, true]);
    };
  })());
  await ok(w.rb + "/admin-api/logout/global", { user: TWO }, "signed out");
  const afterTwo = [await again(one.cookie), await again(two.cookie)];
  check(tag + "C1. signing " + TWO + " out ends theirs and no other",
        function () {
          assert.deepStrictEqual(afterTwo, [true, false]);
        });
  const twoAgain = await signIn(w.rb, TWO, PW_TWO);
  await ok(w.rb + "/admin-api/logout/global", { user: ONE }, "signed out");
  const afterOne = [await again(one.cookie), await again(twoAgain.cookie)];
  check(tag + "C2. and signing " + ONE + " out ends theirs and no other",
        function () {
          assert.deepStrictEqual(afterOne, [false, true]);
        });
  await ok(w.rb + "/admin-api/users/disable", { user: ONE, reason: "pnr" },
           "disabled one");
  const disabled = [await signIn(w.rb, ONE, PW_ONE),
                    await signIn(w.rb, TWO, PW_TWO)];
  check(tag + "C3. disabling " + ONE + " refuses them, and " + TWO +
        " still signs in", function () {
    assert.strictEqual(disabled[0].claims, null);
    assertPerson(disabled[1].claims, subTwo, TWO, "pnr-two");
  });
  await ok(w.rb + "/admin-api/users/enable", { user: ONE }, "enabled one");
  await ok(w.rb + "/admin-api/users/disable", { user: TWO, reason: "pnr" },
           "disabled two");
  const other = [await signIn(w.rb, ONE, PW_ONE),
                 await signIn(w.rb, TWO, PW_TWO)];
  check(tag + "C4. and the other way round", function () {
    assertPerson(other[0].claims, subOne, ONE, "pnr-one");
    assert.strictEqual(other[1].claims, null);
  });
  log.debug("Leaving doors().");
}

// ---------------------------------------------------------------------------
// D. Two realms with Kerberos on and a trust between them. The person signs
// in at the first realm's KDC in development, whose accounts share one
// password, and presents a ticket to the second realm's SPNEGO door.
// ---------------------------------------------------------------------------
async function spnego(home, there, tgt, realmName) {
  log.debug("Entering spnego(). " + realmName);
  const door = there.rb + "/authn/spnego";
  const asked = await send(door);
  const spn = String(asked.headers.get("x-krb5-service-principal") || "")
    .split("@")[0];
  const sname = { type: 2, name: spn.split("/") };
  const transport = wire.proxyTransport(there.rb);
  let ticket = await wire.tgsExchange(home === there ? transport
    : wire.proxyTransport(home.rb), tgt, sname, home.krb);
  if (ticket.ok && ticket.sname.name[0] === "krbtgt") {
    ticket = await wire.tgsExchange(transport, ticket, sname, there.krb);
  }
  assert.ok(ticket.ok, "no ticket to " + spn + ": " +
            JSON.stringify(ticket.error || ticket).slice(0, 300));
  const built = await wire.apRequest(ticket);
  const token = await wire.negTokenInit(built, { mic: true });
  const r = await send(door, { headers: {
    Authorization: "Negotiate " + Buffer.from(token).toString("base64") } });
  const cookies = r.headers.getSetCookie ? r.headers.getSetCookie() : [];
  const cookie = cookies.map(function (one) {
    return (/(?:__Host-)?sts_session=([^;]+)/.exec(one) || [])[1] || "";
  }).filter(Boolean)[0] || "";
  const sessions = await send(there.rb + "/admin-api/sessions?per=500");
  const row = cookie && ((sessions.body && sessions.body.sessions) || [])
    .filter(function (one) {
      return one.sessionId === cookie.split(".")[0];
    })[0];
  log.debug("Leaving spnego().");
  return { status: r.status, session: row || null, cookie: cookie, spn: spn };
}

async function kerberos() {
  log.debug("Entering kerberos().");
  log.info("=== D. Kerberos ===");
  const who = "pnrk" + STAMP;
  const make = async function (letter) {
    const id = "pnr" + letter + "-" + STAMP;
    const krb = ("PNR" + letter + STAMP + ".TEST").toUpperCase();
    await ok(base + "/admin-api/realms/create", { id: id,
      domain: id + ".example.net", name: "Pnr " + id,
      overrides: { "global.mode": "development", "krb5.enabled": true,
                   "krb5.realm": krb,
                   // Two domains, or the PAC may not cross the trust.
                   "krb5.domainSid": "S-1-5-21-" + [0, 1, 2].map(function () {
                     return crypto.randomInt(1000000, 2000000000);
                   }).join("-") } }, "created " + id);
    const rb = base + "/realm/" + id;
    await person(rb, who, PW_ONE);
    return { id: id, krb: krb, rb: rb };
  };
  const A = await make("a");
  const B = await make("b");
  await ok(A.rb + "/admin-api/kerberos/trusts/pair", { otherRealm: B.id },
           "paired the two realms");
  const foreign = who + "@" + A.krb;
  // A principal of another realm holds only what it was granted.
  await ok(B.rb + "/admin-api/roles/create-role", { role: "pnr-guests" },
           "a role");
  await ok(B.rb + "/admin-api/roles/add-member", { role: "pnr-guests",
    kind: "user", member: foreign }, "granted the role");
  const door = await send(B.rb + "/authn/spnego");
  const spn = String(door.headers.get("x-krb5-service-principal") || "")
    .split("@")[0];
  // The service's own entry, where the realm has none yet.
  const service = spn + "@" + B.krb;
  const created = await postJson(B.rb + "/admin-api/applications/create", {
    identifier: service, kind: "kerberos-service", protocols: ["krb5"],
    fields: { appRequiredRole: ["EVERYBODY", "pnr-guests"] } });
  if (created.status !== HttpStatus.OK) {
    await ok(B.rb + "/admin-api/applications/add", { application: service,
      attribute: "appRequiredRole", value: "pnr-guests" },
      "admitted the role to " + service + " (" + created.raw + ")");
  }
  const password = String(((await send(base +
    "/admin-api/settings?key=krb5.userPassword")).body || {}).value ||
    "password!");
  const tgtFrom = async function (realm) {
    const got = await wire.asExchange(wire.proxyTransport(realm.rb),
      realm.krb, who, { password: password });
    assert.ok(got.tgt, "no TGT for " + who + "@" + realm.krb + ": " +
              JSON.stringify(got.second || got.first).slice(0, 300));
    return got.tgt;
  };
  const subject = await subjectOf(B.rb, who);
  const own = await spnego(B, B, await tgtFrom(B), B.krb);
  check("D1. a principal of the realm's own Kerberos realm is that realm's " +
        "person", function () {
          assert.ok(own.session, "HTTP " + own.status);
          assert.strictEqual(own.session.username, who);
          assert.strictEqual(own.session.sub, subject);
        });
  await realmSet(B.id, "ldap.autocreateUsers", false);
  const refused = await spnego(A, B, await tgtFrom(A), A.krb);
  check("D2. one of the other realm, whom the directory does not hold, " +
        "starts no session", function () {
          assert.strictEqual(refused.cookie, "", "a session for " +
                             JSON.stringify(refused.session));
        });
  await realmSet(B.id, "ldap.autocreateUsers", true);
  const made = await spnego(A, B, await tgtFrom(A), A.krb);
  check("D3. and with provisioning on they are a person of their own, by " +
        "their whole name", function () {
          assert.ok(made.session, "HTTP " + made.status);
          assert.strictEqual(made.session.username, foreign);
          assert.notStrictEqual(made.session.sub, subject);
        });
  log.debug("Leaving kerberos().");
}

async function test() {
  log.debug("Entering test().");
  await doors("pnrd-" + STAMP, "development");
  await doors("pnrp-" + STAMP, "product");
  await kerberos();
  assert.strictEqual(failed.length, 0, failed.length +
                     " check(s) failed:\n  " + failed.join("\n  "));
  log.debug("Leaving test().");
}

// A code-flow sign-in: `{ answer, cookie, claims }`; `answer` the screen's
// or null when the session answered, `claims` null when nobody signed in.
async function signIn(rb, who, password, cookie) {
  log.debug("Entering signIn(). " + who);
  const start = await authorize(rb, APP, cookie);
  let at = start;
  let answer = null;
  let jar = cookie || "";
  if (/\/authn\/login(\?[^#]*)?[?&#]authn=/.test(start.location)) {
    answer = await authnSignin.signIn(rb, start.location,
      { action: "login", username: who, password: password },
      { cookie: jar });
    if (answer.next !== "redirect") {
      log.debug("Leaving signIn(). Refused: " + answer.next);
      return { answer: answer, cookie: answer.cookie, claims: null };
    }
    jar = answer.cookie;
    const r = await fetch(answer.location, { redirect: "manual",
                                             headers: { cookie: jar } });
    await r.text();
    at = { location: new URL(String(r.headers.get("location") || ""),
                             rb).toString(), verifier: start.verifier };
  }
  const code = new URL(at.location).searchParams.get("code");
  if (!code) {
    log.debug("Leaving signIn(). No code: " + at.location);
    return { answer: answer, cookie: jar, claims: null };
  }
  const t = await form(rb, { grant_type: "authorization_code", code: code,
    redirect_uri: "https://rp.example/" + APP + "/cb",
    code_verifier: start.verifier });
  log.debug("Leaving signIn(). " + t.status);
  return { answer: answer, cookie: jar, claims: claimsOf(t) };
}

// REMOVAL IS OPT-IN: with STS_TEST_REMOVE_REALMS=1 (a private probe that
// would otherwise fill its directory) every realm this run made — each id
// carries the run's STAMP — is removed at the end, pass or fail. A suite run
// leaves them standing (tests/CLAUDE.md, *No job removes a realm*).
async function removeRealms() {
  log.debug("Entering removeRealms().");
  if (process.env.STS_TEST_REMOVE_REALMS !== "1") {
    log.debug("Leaving removeRealms(). Not asked to.");
    return;
  }
  const listed = await send(base + "/admin-api/realms?per=500");
  const mine = ((listed.body && listed.body.realms) || []).filter(
    function (one) {
      return one.id !== "default" && one.id.indexOf(STAMP) >= 0;
    });
  for (const one of mine) {
    const r = await postJson(base + "/admin-api/realms/remove",
                             { id: one.id });
    log.info("removed the realm " + one.id + " (" + r.status + ")");
  }
  log.debug("Leaving removeRealms().");
}

async function main() {
  log.debug("Entering main().");
  let failure = null;
  try {
    await test();
  } catch (e) {
    log.debug("Caught in main(): " + ((e && e.message) || e));
    // Reported below, after the realms are removed.
    failure = e;
  }
  try {
    await removeRealms();
  } catch (e) {
    log.debug("Caught in main() removing realms: " + ((e && e.message) || e));
    // A removal that fails does not hide the test's own verdict.
    log.info("could not remove the realms: " + e.message);
  }
  if (failure) {
    log.error("FAILED after " + checks + " check(s): " +
              (failure.stack || failure));
    log.debug("Leaving main(). Failed.");
    process.exit(1);
  }
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving main().");
}

main();
