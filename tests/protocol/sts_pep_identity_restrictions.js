// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_pep_identity_restrictions.js
//
// ===========================================================================
// WHAT CONDITIONAL ACCESS RESTRICTS BINDS THE TOKEN A REMOTE PEP IS GIVEN
// FOR AN APPLICATION (#1396, #1760).
//
// `POST /xacml/pep/identity` issues an access token about the person a
// PEP's proxy let in. In a throwaway realm, asked with the PEP's own token:
//
//   1. with no policy the token lives as long as the application's do;
//   2. with a policy that restricts the application's tokens to a lifetime,
//      it lives no longer, and says so in `expiresIn`;
//   3. the policy removed, it is as before.
//
// OWNED HERE (local: true): the PEP control plane and /admin-api are ours.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_pep_identity_restrictions");
const credentials = require("../tools/pep-credential.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const check = K.check;

const TAG = K.STAMP.slice(-8).toLowerCase();
const PEP = "pep-cap-" + TAG;
const APP = "cap-app-" + TAG;
const ROLE = "cap-users-" + TAG;
const PERSON = "cap-person-" + TAG;
const PASSWORD = "Correct-horse-9-" + TAG;
const ENTITY = "urn:" + APP;
const SCOPES = { "xacml:pep": "/xacml/pep" };
const LIFE_S = 120;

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

async function setUp() {
  log.debug("Entering setUp().");
  realm = await K.realm("pepcap", "development",
                        { "conditionalAccess.enabled": true });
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
  await post("register", { name: PEP, version: "1.0.0", bias: "deny" });
  await K.ok(api("/xacml/set-pep-proxy"), { name: PEP,
    proxy: { enabled: true, upstream: "http://app.internal:3000",
      publicBaseUrl: "https://pep.example:9444", upstreamTimeoutMs: 10000,
      maxBodyBytes: 1048576, routes: [route("jwt", "/jwt",
                                            { mode: "jwt" })] } },
             "gave " + PEP + " a proxy");
  log.debug("Leaving setUp().");
}

// How long the token lives that the PEP is given for the person: what the
// answer says and what the token says.
async function life(ticket) {
  log.debug("Entering life().");
  const r = await post("identity", { route: "jwt", evidence: {
    kind: "ticket", value: ticket } });
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  const claims = JSON.parse(Buffer.from(
    String(r.json.accessToken).split(".")[1], "base64url").toString());
  log.debug("Leaving life().");
  return { says: r.json.expiresIn, is: claims.exp - claims.iat };
}

async function test() {
  log.debug("Entering test().");
  await setUp();
  const good = await post("basic", { username: PERSON, password: PASSWORD });
  assert.ok(good.json && good.json.ticket, K.shown(good));
  const ticket = good.json.ticket;
  const before = await life(ticket);
  check("1. with no policy the token lives as the application's do",
        function () {
    assert.ok(before.is > LIFE_S, JSON.stringify(before));
  });
  await K.ok(api("/conditional-access/save"), { policy: { id: "short",
    name: "short", effect: "permit",
    actions: [{ type: "restrict-token", maxLifetimeSeconds: LIFE_S }],
    assignments: { applications: [APP] } } }, "saved a policy");
  const under = await life(ticket);
  check("2. under a policy that restricts it, it lives no longer than the " +
        "policy says", function () {
    assert.ok(under.is <= LIFE_S, JSON.stringify(under));
    assert.ok(under.says <= LIFE_S, JSON.stringify(under));
  });
  await K.ok(api("/conditional-access/remove"), { id: "short" },
             "removed the policy");
  const after = await life(ticket);
  check("3. and as before once the policy is removed", function () {
    assert.strictEqual(after.is, before.is);
  });
  log.debug("Leaving test().");
}

K.main(test, 3);
