// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_xacml_pep_doors.js
//
// ===========================================================================
// WHAT A REMOTE PEP'S REVERSE PROXY ASKS THE SERVICE, OVER THE WIRE (#444).
//
// The container's proxy (#1760) pulls its routes and settings, has what a
// request brings validated, and is handed the identity the application is to
// see. `sts_xacml_remote_pep.js` drives those doors through a container and
// so runs only where there is one; this job asks them itself, on the PEP's
// own DPoP-bound token, in a realm of its own:
//
//   G. THE GATE: every door refuses a caller with no credential and a token
//      with another scope, and a PEP taken out of the group;
//   P. THE PULLS: a proxy and settings given by an administrator, each with
//      its token, and 304 on that token; a cluster's routes on a member's
//      pull, and none after a release that empties it;
//   V. THE VALIDATIONS: a Basic credential, an access token, a SAML
//      assertion and a session, each good and bad;
//   I. THE IDENTITY: the claims of a headers route and no others, a token
//      and an assertion for the route's application, and the refusals, a
//      conditional access policy's among them;
//   Q. a policy information request about a person;
//   A. who joins `remote-peps` is a service account;
//   L. a listener's certificate, certified from the PEP's own request;
//   C. THE DOORS OF XACML_USER, by a client certificate the realm issued:
//      none, one whose holder has no role, one whose holder has it, the same
//      once they are deleted, and that it is no PEP's credential here.
//
// OWNED HERE (local: true): the PEP control plane and /admin-api are ours.
// ===========================================================================

const assert = require("assert");
const https = require("https");
const path = require("path");
const K = require("./oauth_wire_kit.js").kit("sts_xacml_pep_doors");
const credentials = require("../tools/pep-credential.js");
const est = require("./est_client.js");
const HttpStatus = require('../../common/http_status');

const REPO = process.env.MOCK_STS_DIR || path.join(__dirname, "..", "..");
const x509 = require(path.join(REPO, "common", "crypto_impl", "x509.js"));
const keyMaterial = require(path.join(REPO, "common", "crypto_impl",
                                      "key_material.js"));

const log = K.log;
const check = K.check;

const TAG = K.STAMP.slice(-8).toLowerCase();
const PEP = "pep-door-" + TAG;
const APP = "door-app-" + TAG;
const ROLE = "door-users-" + TAG;
const PERSON = "door-person-" + TAG;
const PASSWORD = "Correct-horse-9-" + TAG;
const ENTITY = "urn:" + APP;
const CLUSTER = "door-cluster-" + TAG;
const SCOPES = { "xacml:pep": "/xacml/pep", "authzen:evaluate": "/access/v1" };
const XACML = "urn:oasis:names:tc:xacml:";
const SUBJECT = XACML + "1.0:subject-category:access-subject";
const TEXT = "http://www.w3.org/2001/XMLSchema#string";
const DOORS = [["GET", "/xacml/pep/policies"], ["GET", "/xacml/pep/proxy"],
  ["GET", "/xacml/pep/settings"], ["POST", "/xacml/pep/register"],
  ["POST", "/xacml/pep/heartbeat"], ["POST", "/xacml/pep/introspect"],
  ["POST", "/xacml/pep/basic"], ["POST", "/xacml/pep/saml"],
  ["POST", "/xacml/pep/session"], ["POST", "/xacml/pep/identity"],
  ["POST", "/xacml/pep/listener-certificate"], ["POST", "/xacml/pip"]];

let realm = null;
let key = null;
const tokens = {};

function api(path) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return K.rb(realm) + "/admin-api" + path;
}

// A request on one of the PEP's tokens, DPoP-bound to its key.
async function asPep(method, path, body, more) {
  log.debug("Entering asPep(). " + method + " " + path);
  const url = K.rb(realm) + path;
  const o = more || {};
  const headers = Object.assign(credentials.dpopHeaders(key.privateKeyPem,
    method, url.split("?")[0], tokens[o.scope || "xacml:pep"]), o.headers);
  const r = await K.send(url, Object.assign({ method: method,
    headers: headers }, body === undefined ? {} : body));
  log.debug("Leaving asPep(). " + r.status);
  return r;
}

function post(path, body) {
  log.debug("Entering post(). " + path);
  log.debug("Leaving post().");
  return asPep("POST", "/xacml/pep/" + path, { json: body });
}

function identity(route, evidence, more) {
  log.debug("Entering identity(). " + route);
  log.debug("Leaving identity().");
  return post("identity", Object.assign({ route: route, evidence: evidence },
                                        more || {}));
}

function route(id, path, identityOf) {
  log.debug("Entering route(). " + id);
  log.debug("Leaving route().");
  return { id: id, path: path, match: "prefix", methods: ["GET"],
           mechanisms: ["basic"],
           application: APP, identity: identityOf, signals: false,
           authorization: { kind: "simple", actionModel: "read-write",
                            roles: { read: [ROLE] } },
           forwardCredentials: false };
}

function proxy(routes) {
  log.debug("Entering proxy().");
  log.debug("Leaving proxy().");
  return { enabled: true, upstream: "http://app.internal:3000",
           publicBaseUrl: "https://pep.example:9444",
           upstreamTimeoutMs: 10000, maxBodyBytes: 1048576, routes: routes };
}

const HEADERS = { mode: "headers", separator: ",",
  headers: [{ name: "X-User", claim: "username" },
            { name: "X-Mail", claim: "email" },
            { name: "X-Amr", claim: "amr" }] };

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("pepdoor", "development");
  await K.ok(api("/users/create"), { username: PERSON, invent: false,
    password: PASSWORD, attributes: { cn: PERSON, sn: "Person",
      givenName: "Door", mail: PERSON + "@door.test" } }, "created " + PERSON);
  await K.ok(api("/roles/create-role"), { role: ROLE }, "created " + ROLE);
  await K.app(realm, APP, {
    oauthClientId: [APP], oauthAudience: ["https://" + APP + ".test/api"],
    oauthRedirectUri: ["https://pep.example:9444/.iya-pep/callback"],
    oauthResponseType: ["code"],
    oauthGrantType: ["authorization_code", "refresh_token"],
    oauthAllowedScope: ["openid", "profile", "email"],
    samlEntityId: [ENTITY],
    samlAssertionConsumerService: ["https://pep.example:9444/acs"]
  }, { protocols: ["oauth2", "oidc", "saml2"] });
  // THE PEP'S ACCOUNT: a person put in `remote-peps`, which makes it a
  // service account (#1760), with its own key certified from its request.
  await K.ok(api("/users/create"), { username: PEP, invent: false,
    attributes: { cn: PEP, sn: "PEP", givenName: "Door",
                  mail: PEP + "@door.test" } }, "created " + PEP);
  await K.ok(api("/groups/add-member"), { group: "remote-peps", member: PEP },
             "put " + PEP + " in remote-peps");
  const told = await K.send(api("/service-accounts"));
  const mine = JSON.stringify(told.json || "").includes(PEP);
  const hers = JSON.stringify(told.json || "").includes(PERSON);
  check("A1. who joins remote-peps is a service account from then on, and " +
        "nobody else is", function () {
    assert.strictEqual(told.status, HttpStatus.OK, told.text);
    assert.deepStrictEqual([mine, hers], [true, false],
                           String(told.text).slice(0, 600));
  });
  key = await credentials.assertionRequest({ keyAlg: "ec-p256", name: PEP });
  await credentials.issueAssertionCredential({
    post: async function (url, payload) {
      log.debug("Entering post().");
      const r = await K.send(url, { json: payload });
      log.debug("Leaving post().");
      return { status: r.status, body: r.json, text: r.text };
    }
  }, K.base, "/realm/" + realm, PEP, key.csrPem);
  for (const scope of Object.keys(SCOPES)) {
    const got = await credentials.pepAccessToken(K.rb(realm), PEP,
      key.privateKeyPem, scope, SCOPES[scope]);
    assert.ok(got.status === HttpStatus.OK && got.token, "the PEP's " + scope +
              " token answered " + got.status + " " +
              String(got.text).slice(0, 300));
    tokens[scope] = got.token;
  }
  log.debug("Leaving setUp().");
}

function refused(r) {
  log.debug("Entering refused().");
  log.debug("Leaving refused().");
  return r.status === HttpStatus.UNAUTHORIZED ||
         r.status === HttpStatus.FORBIDDEN;
}

async function gate() {
  log.debug("Entering gate().");
  log.info("=== G. the gate ===");
  const open = [];
  const crossed = [];
  for (const [method, path] of DOORS) {
    const body = method === "GET" ? undefined : { json: { name: PEP } };
    const bare = await K.send(K.rb(realm) + path,
                              Object.assign({ method: method }, body));
    if (!refused(bare)) {
      open.push(method + " " + path + " " + bare.status);
    }
    const other = await asPep(method, path, body,
                              { scope: "authzen:evaluate" });
    if (!refused(other)) {
      crossed.push(method + " " + path + " " + other.status);
    }
  }
  check("G1. every door refuses a caller with no credential", function () {
    assert.deepStrictEqual(open, []);
  });
  check("G2. every door refuses a token with another scope", function () {
    assert.deepStrictEqual(crossed, []);
  });
  log.debug("Leaving gate().");
}

async function pulls() {
  log.debug("Entering pulls().");
  log.info("=== P. the pulls ===");
  const made = await post("register", { name: PEP, version: "1.0.0",
                                        bias: "deny" });
  check("P1. the PEP registers under its own name", function () {
    assert.ok(made.status === HttpStatus.CREATED ||
              made.status === HttpStatus.OK, K.shown(made));
    assert.strictEqual(made.json.name, PEP);
  });
  await K.ok(api("/xacml/set-pep-proxy"), { name: PEP, proxy: proxy([
    { id: "pub", path: "/pub", match: "prefix", methods: ["GET"],
      authorization: { kind: "public" } },
    route("heads", "/heads", HEADERS), route("jwt", "/jwt", { mode: "jwt" }),
    route("saml", "/saml", { mode: "saml" })]) }, "gave " + PEP + " a proxy");
  const pulled = await asPep("GET", "/xacml/pep/proxy");
  const etag = String(pulled.headers.get("etag") || "");
  const same = await asPep("GET", "/xacml/pep/proxy", undefined,
                           { headers: { "If-None-Match": etag } });
  check("P2. the proxy pull carries the administrator's four routes, and " +
        "its own token answers 304", function () {
    assert.strictEqual(pulled.status, HttpStatus.OK, K.shown(pulled));
    const config = pulled.json.proxy || pulled.json;
    assert.deepStrictEqual((config.routes || []).map(function (one) {
      return one.id;
    }), ["pub", "heads", "jwt", "saml"], K.shown(pulled));
    assert.ok(etag, "no ETag");
    assert.strictEqual(same.status, HttpStatus.NOT_MODIFIED, K.shown(same));
  });
  await K.ok(api("/xacml/set-pep-settings"),
             { name: PEP, settings: { pollIntervalMs: 7000 } },
             "gave " + PEP + " a poll interval");
  const settings = await asPep("GET", "/xacml/pep/settings");
  check("P3. the settings pull carries what an administrator set",
        function () {
    assert.strictEqual(settings.status, HttpStatus.OK, K.shown(settings));
    assert.ok(/"pollIntervalMs"\s*:\s*7000/.test(settings.text),
              K.shown(settings));
  });
  log.debug("Leaving pulls().");
}

async function validations() {
  log.debug("Entering validations().");
  log.info("=== V. the validations ===");
  const good = await post("basic", { username: PERSON, password: PASSWORD });
  const bad = await post("basic", { username: PERSON, password: "invalid" });
  check("V1. a Basic credential is valid with a ticket, and a wrong one is " +
        "not and has none", function () {
    assert.strictEqual(good.status, HttpStatus.OK, K.shown(good));
    assert.strictEqual(good.json.valid, true);
    assert.strictEqual(good.json.username, PERSON);
    assert.ok(good.json.ticket);
    assert.strictEqual(bad.status, HttpStatus.OK, K.shown(bad));
    assert.deepStrictEqual(bad.json, { valid: false });
  });
  const odd = [];
  for (const [door, body] of [["introspect", { token: "nope" }],
    ["session", { sid: "nope" }],
    ["saml", { assertion: "PGEvPg==", audience: ENTITY }]]) {
    const r = await post(door, body);
    if (r.status !== HttpStatus.OK ||
        [r.json.active, r.json.live, r.json.valid].indexOf(false) < 0) {
      odd.push(door + ": " + K.shown(r));
    }
  }
  check("V2. a token, a session and an assertion this realm never issued " +
        "are not valid", function () {
    assert.deepStrictEqual(odd, []);
  });
  log.debug("Leaving validations().");
  return { kind: "ticket", value: good.json.ticket };
}

async function identities(ticket) {
  log.debug("Entering identities().");
  log.info("=== I. the identity ===");
  const heads = await identity("heads", ticket);
  const narrowed = await identity("heads", ticket, { claims: ["username"] });
  check("I1. a headers route's claims are the ones its headers name, and " +
        "`claims` narrows them", function () {
    assert.strictEqual(heads.status, HttpStatus.OK, K.shown(heads));
    const claims = heads.json.claims;
    assert.deepStrictEqual(Object.keys(claims).sort(),
                           ["amr", "email", "username"]);
    assert.strictEqual(claims.username, PERSON);
    assert.strictEqual(String(claims.email).indexOf(PERSON + "@"), 0);
    assert.deepStrictEqual(claims.amr, ["pwd"]);
    assert.deepStrictEqual(narrowed.json.claims, { username: PERSON });
  });
  const denied = [];
  for (const [what, r] of [
    ["a claim no header names",
     await identity("heads", ticket, { claims: ["groups"] })],
    ["a public route", await identity("pub", ticket)],
    ["no such route", await identity("nope", ticket)],
    ["an invented ticket",
     await identity("heads", { kind: "ticket", value: "nope" })],
    ["an invented token",
     await identity("heads", { kind: "access_token", value: "nope" })]]) {
    if (r.status < HttpStatus.BAD_REQUEST ||
        r.status >= HttpStatus.INTERNAL_SERVER_ERROR) {
      denied.push(what + ": " + K.shown(r));
    }
  }
  check("I2. a claim no header names, a public or unknown route, and " +
        "evidence this service never gave are refused", function () {
    assert.deepStrictEqual(denied, []);
  });
  const minted = await identity("jwt", ticket);
  const token = String((minted.json && minted.json.accessToken) || "");
  const read = await post("introspect", { token: token });
  const broken = await post("introspect", { token: token.slice(0, -6) +
                                            "AAAAAA" });
  check("I3. a jwt route's token is for its application and the person, and " +
        "is active here until its signature is touched", function () {
    assert.strictEqual(minted.status, HttpStatus.OK, K.shown(minted));
    const claims = JSON.parse(Buffer.from(token.split(".")[1], "base64url")
      .toString());
    assert.ok([].concat(claims.aud).indexOf("https://" + APP +
                                            ".test/api") >= 0,
              JSON.stringify(claims));
    assert.strictEqual(read.json.active, true, K.shown(read));
    assert.strictEqual(read.json.sub, claims.sub);
    assert.strictEqual(broken.json.active, false, K.shown(broken));
  });
  const answered = await identity("saml", ticket);
  const xml = Buffer.from(String((answered.json &&
    answered.json.samlResponse) || ""), "base64").toString();
  const found = /<(?:\w+:)?Assertion[\s\S]*<\/(?:\w+:)?Assertion>/.exec(xml);
  const assertion = found ? found[0] : "";
  const ask = function (text, audience) {
    return post("saml", { audience: audience,
      assertion: Buffer.from(text).toString("base64") });
  };
  const held = await ask(assertion, ENTITY);
  const elsewhere = await ask(assertion, "urn:somebody-else");
  const altered = await ask(assertion.split(PERSON).join("somebody-else"),
                            ENTITY);
  check("I4. a saml route's assertion is valid for its application, and not " +
        "for another audience or with a name changed", function () {
    assert.strictEqual(answered.status, HttpStatus.OK, K.shown(answered));
    assert.ok(assertion.indexOf(PERSON) > 0, xml.slice(0, 400));
    assert.strictEqual(held.json.valid, true, K.shown(held));
    assert.strictEqual(elsewhere.json.valid, false, K.shown(elsewhere));
    assert.strictEqual(altered.json.valid, false, K.shown(altered));
  });
  await K.set(realm, "conditionalAccess.enabled", true);
  await K.ok(api("/conditional-access/save"), { policy: { id: "door",
    name: "door", effect: "deny", actions: [{ type: "deny" }],
    assignments: { applications: [APP, ENTITY] } } }, "saved a policy");
  const refused = await K.coded(realm, "STS-CA-0003", async function () {
    return [await identity("jwt", ticket), await identity("saml", ticket)];
  });
  await K.ok(api("/conditional-access/remove"), { id: "door" },
             "removed the policy");
  const after = await identity("jwt", ticket);
  await K.unset(realm, "conditionalAccess.enabled");
  check("I5. a conditional access policy that denies the application " +
        "refuses its token and its assertion (STS-CA-0003), until it is " +
        "removed", function () {
    refused.answer.forEach(function (r) {
      assert.strictEqual(r.status, HttpStatus.FORBIDDEN, K.shown(r));
      assert.strictEqual(r.json.error, "access_denied", K.shown(r));
      assert.ok(r.text.indexOf("STS-") < 0, K.shown(r));
    });
    assert.ok(refused.rose >= 2, "STS-CA-0003 rows: " + refused.rose);
    assert.strictEqual(after.status, HttpStatus.OK, K.shown(after));
  });
  log.debug("Leaving identities().");
}

async function information() {
  log.debug("Entering information().");
  log.info("=== Q. a policy information request ===");
  const core = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
  const query = '<PIPRequest xmlns="urn:sts:xacml:pip:1.0"><Request xmlns="' +
    core + '" CombinedDecision="false" ReturnPolicyIdList="false">' +
    '<Attributes Category="' + SUBJECT + '"><Attribute AttributeId="' +
    XACML + '1.0:subject:subject-id" IncludeInResult="false">' +
    '<AttributeValue DataType="' + TEXT + '">' + PERSON +
    '</AttributeValue></Attribute></Attributes></Request>' +
    '<AttributeDesignator xmlns="' + core + '" Category="' + SUBJECT +
    '" AttributeId="mail" DataType="' + TEXT + '" MustBePresent="false"/>' +
    '</PIPRequest>';
  const xml = { raw: query };
  const headers = { headers: { "Content-Type": "application/xacml+xml" } };
  const r = await asPep("POST", "/xacml/pip", xml, headers);
  const bad = await asPep("POST", "/xacml/pip", { raw: "<a" }, headers);
  check("Q1. it answers the person's mail, and refuses what is not XML",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    assert.ok(r.text.indexOf(PERSON + "@door.test") > 0, K.shown(r));
    assert.strictEqual(bad.status, HttpStatus.BAD_REQUEST, K.shown(bad));
  });
  log.debug("Leaving information().");
}

async function certificates() {
  log.debug("Entering certificates().");
  log.info("=== L. a listener's certificate ===");
  await K.ok(api("/xacml/set-pep-listener"), { name: PEP, listener: {
    id: "extra", protocol: "https", purpose: "proxy", address: "0.0.0.0",
    port: 9643, keyAlg: "ec-p256" } }, "gave " + PEP + " a listener");
  const asked = await credentials.assertionRequest({ keyAlg: "ec-p256",
                                                     name: PEP });
  const r = await post("listener-certificate", { listener: "extra",
                                                 csr: asked.csrPem });
  const nope = await post("listener-certificate", { listener: "nope",
                                                    csr: asked.csrPem });
  check("L1. a listener it was given is certified, and no other",
        function () {
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    assert.ok(/BEGIN CERTIFICATE/.test(r.text), K.shown(r));
    assert.ok(nope.status >= HttpStatus.BAD_REQUEST &&
              nope.status < HttpStatus.INTERNAL_SERVER_ERROR, K.shown(nope));
  });
  log.debug("Leaving certificates().");
}

async function clustered() {
  log.debug("Entering clustered().");
  log.info("=== P. a cluster's routes ===");
  await K.ok(api("/xacml/create-pep-cluster"), { cluster: CLUSTER },
             "created " + CLUSTER);
  await K.ok(api("/xacml/add-pep-cluster-member"), { cluster: CLUSTER,
    pep: PEP, publicBaseUrl: "https://pep.example:9444", discard: true },
    "put " + PEP + " in " + CLUSTER);
  await K.ok(api("/xacml/set-pep-cluster-proxy"), { cluster: CLUSTER,
    proxy: proxy([route("shared", "/shared", HEADERS)]) },
    "gave " + CLUSTER + " a proxy");
  const member = await asPep("GET", "/xacml/pep/proxy");
  await K.ok(api("/xacml/delete-pep-cluster"),
             { cluster: CLUSTER, release: "empty" }, "deleted " + CLUSTER);
  const released = await asPep("GET", "/xacml/pep/proxy");
  check("P4. a member pulls its cluster's routes, and none after a release " +
        "that empties it", function () {
    assert.strictEqual(member.status, HttpStatus.OK, K.shown(member));
    assert.ok(member.text.indexOf('"shared"') > 0, K.shown(member));
    assert.ok(member.text.indexOf('"heads"') < 0, K.shown(member));
    assert.ok(released.text.indexOf('"shared"') < 0, K.shown(released));
  });
  log.debug("Leaving clustered().");
}

// A TLS client certificate for the person, enrolled over EST with the
// chain it is presented with.
async function enrol() {
  log.debug("Entering enrol().");
  const pair = await keyMaterial.generateKeyPair("ec-p256");
  const csr = await x509.certificationRequest({ subject: "CN=" + PERSON,
    publicKeyPem: pair.publicPem, privateKeyPem: pair.privatePem });
  const root = K.rb(realm) + "/.well-known/est/tls-client/";
  const r = await est.send({ method: "POST", url: root + "simpleenroll",
    headers: { "Content-Type": "application/pkcs10",
               "Content-Transfer-Encoding": "base64" },
    body: est.requestBody(csr.der), basic: [PERSON, PASSWORD] });
  assert.strictEqual(r.status, HttpStatus.OK, "EST answered " + r.status +
                     " " + String(r.body).slice(0, 300));
  const read = function (body) {
    return est.parseCertsOnly(Buffer.from(String(body).replace(/\s+/g, ""),
                                          "base64")).certificates;
  };
  const chain = await est.send({ method: "GET", url: root + "cacerts" });
  log.debug("Leaving enrol().");
  return { cert: read(r.body)[0] + read(chain.body).join(""),
           key: pair.privatePem };
}

// One request on a connection of its own, presenting `tls` where given.
function over(tls, method, where, body) {
  log.debug("Entering over(). " + method + " " + where);
  const sent = body === undefined ? "" : JSON.stringify(body);
  const u = new URL(K.rb(realm) + where);
  const headers = { accept: "application/json" };
  if (sent) {
    headers["content-type"] = "application/json";
    headers["content-length"] = Buffer.byteLength(sent);
  }
  log.debug("Leaving over().");
  return new Promise(function (resolve, reject) {
    const req = https.request(Object.assign({ host: u.hostname,
      port: u.port, path: u.pathname + u.search, method: method,
      headers: headers, agent: false }, tls || {}), function (res) {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", function (chunk) {
        text += chunk;
      });
      res.on("end", function () {
        resolve({ status: res.statusCode, text: text });
      });
    });
    req.on("error", reject);
    req.end(sent || undefined);
  });
}

// A person deleted, over SCIM.
async function deleted(name) {
  log.debug("Entering deleted(). " + name);
  const id = "door-scim-" + K.STAMP;
  const secret = "Door-" + K.rand(24);
  await K.app(realm, id, { oauthClientId: [id], oauthClientSecret: secret,
    oauthTokenEndpointAuthMethod: "client_secret_post",
    oauthAllowedScope: ["scim:read", "scim:write"],
    oauthGrantType: ["client_credentials"] },
  { protocols: ["oauth2"], kind: "oauth2-client" });
  const got = await K.send(K.rb(realm) + "/oauth2/token", { form: {
    grant_type: "client_credentials", client_id: id, client_secret: secret,
    scope: "scim:read scim:write" } });
  assert.strictEqual(got.status, HttpStatus.OK, "a SCIM token: " +
                     String(got.text).slice(0, 300));
  const headers = { Authorization: "Bearer " + got.json.access_token,
                    "Content-Type": "application/scim+json" };
  const users = K.rb(realm) + "/scim/v2/Users";
  const found = await K.send(users + "?filter=" +
    encodeURIComponent("userName eq \"" + name + "\""),
  { headers: headers });
  const row = ((found.json && found.json.Resources) || [])[0];
  assert.ok(row, "SCIM found no " + name + ": " +
            String(found.text).slice(0, 300));
  const r = await K.send(users + "/" + row.id,
                         { method: "DELETE", headers: headers });
  assert.strictEqual(r.status, HttpStatus.NO_CONTENT, "deleting " + name +
                     " answered " + r.status + " " +
                     String(r.text).slice(0, 300));
  log.debug("Leaving deleted().");
}

async function byCertificate() {
  log.debug("Entering byCertificate().");
  log.info("=== C. the doors of XACML_USER ===");
  const question = { Request: { Resource: { Attribute: [{ AttributeId:
    XACML + "1.0:resource:resource-id", Value: "thing" }] } } };
  const doors = [["GET", "/xacml"], ["GET", "/xacml/policies"],
                 ["POST", "/xacml/pdp", question]];
  const ask = async function (tls) {
    const out = [];
    for (const [method, where, body] of doors) {
      const r = await over(tls, method, where, body);
      out.push(r.status);
    }
    return out;
  };
  const tls = await enrol();
  const nobody = await ask(null);
  const roleless = await ask(tls);
  await K.ok(api("/groups/add-member"), { group: "xacml-users",
                                          member: PERSON },
             "put " + PERSON + " in xacml-users");
  const holding = await ask(tls);
  const pep = await over(tls, "GET", "/xacml/pep/policies");
  await deleted(PERSON);
  const gone = await ask(tls);
  const each = function (statuses) {
    return statuses.map(function () {
      return true;
    });
  };
  const denied = function (statuses) {
    return statuses.map(function (status) {
      return refused({ status: status });
    });
  };
  check("C1. a caller with no certificate, and one whose certificate's " +
        "holder has no role, are refused at each", function () {
    assert.deepStrictEqual(denied(nobody), each(doors), String(nobody));
    assert.deepStrictEqual(denied(roleless), each(doors), String(roleless));
  });
  check("C2. the holder of XACML_USER is answered at each, and not at a " +
        "PEP's door", function () {
    assert.deepStrictEqual(holding, doors.map(function () {
      return HttpStatus.OK;
    }));
    assert.ok(refused(pep), String(pep.status));
  });
  check("C3. the holder deleted, the same certificate is refused at each",
        function () {
    assert.deepStrictEqual(denied(gone), each(doors), String(gone));
  });
  log.debug("Leaving byCertificate().");
}

async function takenOut() {
  log.debug("Entering takenOut().");
  log.info("=== G. out of the group ===");
  await K.ok(api("/users/disable"), { username: PEP }, "disabled " + PEP);
  const r = await asPep("GET", "/xacml/pep/policies");
  check("G3. a PEP whose account is disabled is refused on the token it " +
        "holds", function () {
    assert.ok(refused(r), K.shown(r));
  });
  log.debug("Leaving takenOut().");
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  await gate();
  await pulls();
  const ticket = await validations();
  await identities(ticket);
  await information();
  await certificates();
  await clustered();
  await byCertificate();
  await takenOut();
  log.debug("Leaving test().");
}

K.main(test, 20);
