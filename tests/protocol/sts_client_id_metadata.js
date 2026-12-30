// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_client_id_metadata.js
//
// ===========================================================================
// A CLIENT THAT DESCRIBES ITSELF AT ITS OWN client_id, OVER HTTP (#3516,
// draft-ietf-oauth-client-id-metadata-document-03).
//
// The documents are on an https listener this job runs, which the service
// dials at OUTBOUND_TEST_HOST. `tests/client_id_metadata.js` has every
// refusal of a document and many requests at once; this is the flow a client
// and a person go through.
//
// 1. A realm says it takes such clients only once it is told to, and dials
//    nothing for one that is not on the administrator's list.
// 2. The code flow with PKCE, by a client that authenticates with its key.
//    The consent screen names the client's host and says it is unchecked,
//    and asks again the next time.
// 3. Another key, no key, a redirect and another client's document are
//    refused. No redirect is followed.
// 4. A public client completes the same flow (development).
// 5. It is issued an identity assertion for an authorization server the
//    administrator listed for it, naming the same client_id.
// 6. The client replaces its key: the old one is refused after the document
//    is fetched again, and so is what the old key was issued.
// 7. An administrator makes it an agent's client, and it redeems another
//    issuer's identity assertion for a person who delegated to the agent.
//    Until then the same grant is refused: a document registers no agent.
// 8. Product mode: the flow of 2, with a pushed authorization request, a
//    DPoP-bound token and the listener's certificate verified.
// 9. A client registered from its document once, which is not fetched again,
//    and a document this realm publishes for a client under development.
//
// 8 is SKIPPED where no directory is shared with the service. `local: true`.
// ===========================================================================

const assert = require("assert");
const https = require("https");
const K = require("./oauth_wire_kit.js").kit("sts_client_id_metadata");
const testCa = require("./outbound_test_ca.js");
const agents = require("./agent_job_kit.js");
const exchanges = require("./agent_exchange_kit.js");
const platforms = require("./agent_platform_kit.js");
const consentScreen = require("./authn_signin.js");
const HttpStatus = require("../../common/http_status");

const log = K.log;
const ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const PASSWORD = "Client-" + K.rand(6) + "-9a!B";
const CODE = "authorization_code";
const JWT = "application/json";

// The https host the documents are on. `documents` maps a path to an object,
// or to `{ status, headers }`; `hits` is every path asked for.
async function documentHost(credential) {
  log.debug("Entering documentHost().");
  const documents = {};
  const hits = [];
  const server = https.createServer({ key: credential.key,
    cert: credential.cert }, function (req, res) {
    const path = String(req.url || "");
    hits.push(path);
    const held = Object.prototype.hasOwnProperty.call(documents, path)
      ? documents[path] : { status: HttpStatus.NOT_FOUND };
    if (held.status) {
      res.writeHead(held.status, held.headers || {});
      res.end();
      return;
    }
    res.writeHead(HttpStatus.OK, { "Content-Type": JWT });
    res.end(JSON.stringify(held));
  });
  await new Promise(function (resolve) {
    server.listen(0, "0.0.0.0", resolve);
  });
  const origin = "https://" + K.HOST + ":" + server.address().port;
  log.debug("Leaving documentHost(). " + origin);
  return { origin: origin, documents: documents, hits: hits,
           put: function (path, members) {
             documents[path] = Object.assign({ client_id: origin + path },
                                             members);
             return origin + path;
           } };
}

function signed(realm, clientId, key, claims) {
  log.debug("Entering signed().");
  const now = Math.floor(Date.now() / 1000);
  log.debug("Leaving signed().");
  return { client_assertion_type: ASSERTION,
    client_assertion: K.jws("ES256", { typ: "client-authentication+jwt",
                                       kid: key.kid },
      Object.assign({ iss: clientId, sub: clientId, jti: K.rand(12),
                      aud: realm.issuer, iat: now, exp: now + 60 }, claims),
      key) };
}

function token(realm, form, headers) {
  log.debug("Entering token(). " + form.grant_type);
  log.debug("Leaving token().");
  return K.send(realm.base + "/oauth2/token", { form: form,
                                                headers: headers });
}

async function metadata(id) {
  log.debug("Entering metadata().");
  const r = await K.send(K.rb(id) + "/.well-known/oauth-authorization-server");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving metadata().");
  return r.json;
}

async function realmFor(prefix, mode, host, overrides) {
  log.debug("Entering realmFor(). " + mode);
  const id = await K.realm(prefix, mode, Object.assign({
    "mail.transport": "off" }, overrides));
  const realm = { id: id, base: K.rb(id), person: prefix + "-" + K.STAMP,
                  pushes: mode === "product",
                  holder: K.keyPair("ES256", "holder") };
  await K.person(id, realm.person, PASSWORD);
  const before = await metadata(id);
  realm.issuer = before.issuer;
  K.check("1. " + mode + ": a realm that was not told to takes no such " +
          "client, and does not say it does", function () {
    assert.ok(!("client_id_metadata_document_supported" in before));
  });
  // The kit turns consent off, and this job is about what a person is shown.
  await K.set(id, "oauth2.consentRequired", true);
  await K.set(id, "oauth2.clientIdMetadataInternalAddresses", true);
  await K.set(id, "oauth2.clientIdMetadataDocuments", true);
  const after = await metadata(id);
  K.check("1. " + mode + ": told to, its metadata says so", function () {
    assert.strictEqual(after.client_id_metadata_document_supported, true);
  });
  const count = host.hits.length;
  const r = await authorize(realm, host.origin + "/client", K.browser());
  K.check("1. " + mode + ": a client the administrator did not list is " +
          "refused, and nothing is dialled", function () {
    assert.ok(r.status >= HttpStatus.BAD_REQUEST && !r.location, K.shown(r));
    assert.strictEqual(host.hits.length, count);
  });
  await K.set(id, "oauth2.clientIdMetadataAllowed", host.origin);
  log.debug("Leaving realmFor().");
  return realm;
}

function redirectOf(clientId) {
  log.debug("Entering redirectOf().");
  log.debug("Leaving redirectOf().");
  return new URL("/cb", clientId).href;
}

// The authorization request in a browser, pushed first (RFC 9126) in product,
// which requires it. `form` is how the client authenticates there.
async function authorize(realm, clientId, b, form) {
  log.debug("Entering authorize().");
  const proof = K.pkce();
  b.proof = proof;
  let asked = { response_type: "code", client_id: clientId,
    redirect_uri: redirectOf(clientId), scope: "openid", state: "s1",
    code_challenge: proof.challenge, code_challenge_method: "S256" };
  if (realm.pushes) {
    const pushed = await K.send(realm.base + "/oauth2/par",
      { form: Object.assign({}, asked, form ? form() : {}) });
    if (pushed.status !== HttpStatus.CREATED) {
      log.debug("Leaving authorize(). Not taken.");
      return pushed;
    }
    asked = { client_id: clientId, request_uri: pushed.json.request_uri };
  }
  log.debug("Leaving authorize().");
  return b.go(realm.base + "/oauth2/authorize?" +
              new URLSearchParams(asked));
}

// The flow up to the token response; `form` is how the client authenticates.
async function codeFlow(realm, clientId, form) {
  log.debug("Entering codeFlow().");
  const b = K.browser();
  const first = await authorize(realm, clientId, b, form);
  assert.ok(K.toSignIn(first), "sent to sign in: " + K.shown(first));
  let r = await K.signIn(realm.id, b, first, realm.person, PASSWORD);
  assert.ok(r.consent, "asked for consent: " + K.shown(r));
  r = await K.consent(b, r.consent);
  const answer = K.answerAt(r, redirectOf(clientId));
  assert.ok(answer && answer.get("code"), "a code: " + K.shown(r));
  const got = await token(realm, Object.assign({ grant_type: CODE,
    code: answer.get("code"), redirect_uri: redirectOf(clientId),
    client_id: clientId, code_verifier: b.proof.verifier }, form()),
  realm.pushes ? { DPoP: K.dpop(realm.holder, "POST",
                                realm.base + "/oauth2/token") } : {});
  log.debug("Leaving codeFlow().");
  return { opened: r.opened, token: got, browser: b };
}

async function keyClient(realm, host, mode, section) {
  log.debug("Entering keyClient(). " + mode);
  const key = K.keyPair("ES256", "k1");
  const path = "/client-" + mode;
  const clientId = host.put(path, { client_name: "Records reader",
    client_uri: host.origin + "/", redirect_uris: [host.origin + "/cb"],
    grant_types: [CODE, "refresh_token", exchanges.EXCHANGE,
                  platforms.GRANT],
    response_types: ["code"], token_endpoint_auth_method: "private_key_jwt",
    token_endpoint_auth_signing_alg: "ES256", jwks: { keys: [key.jwk] } });
  const done = await codeFlow(realm, clientId, function () {
    return signed(realm, clientId, key);
  });
  K.check(section + ". " + mode + ": the code flow with PKCE, by a client " +
          "that signs with its key", function () {
    assert.ok(done.token.status === HttpStatus.OK &&
              done.token.json.access_token && done.token.json.id_token,
              K.shown(done.token));
    assert.strictEqual(K.decode(done.token.json.id_token).payload.aud,
                       clientId);
  });
  K.check(section + ". " + mode + ": the consent screen names the client's " +
          "host and says its name is unchecked", function () {
    const text = JSON.stringify(done.opened);
    assert.ok(text.indexOf(new URL(clientId).host) >= 0 &&
              /"reviewed":false/.test(text), text.slice(0, 600));
  });
  const again = await authorize(realm, clientId, done.browser, function () {
    return signed(realm, clientId, key);
  });
  let hop = again;
  for (let i = 0; i < 4 && hop.location &&
       !consentScreen.isConsent(hop.location) &&
       hop.location.indexOf(host.origin) !== 0; i += 1) {
    hop = await done.browser.go(hop.location);
  }
  K.check(section + ". " + mode + ": and it is asked again the next time",
          function () {
    assert.ok(consentScreen.isConsent(hop.location || ""), K.shown(hop));
  });
  K.check(section + ". " + mode + ": one document served all of it",
          function () {
    assert.strictEqual(host.hits.filter(function (one) {
      return one === path;
    }).length, 1);
  });
  log.debug("Leaving keyClient().");
  return { id: clientId, path: path, key: key, token: done.token.json };
}

async function refusals(realm, host, client) {
  log.debug("Entering refusals().");
  const refresh = { grant_type: "refresh_token", client_id: client.id,
                    refresh_token: client.token.refresh_token };
  const other = K.keyPair("ES256", client.key.kid);
  const cases = [["another key", signed(realm, client.id, other)],
                 ["no authentication", {}],
                 ["a secret", { client_secret: "guess" }]];
  for (const one of cases) {
    const r = await token(realm, Object.assign({}, refresh, one[1]));
    K.check("3. " + one[0] + " is refused", function () {
      assert.ok(r.status === HttpStatus.UNAUTHORIZED &&
                r.json.error === "invalid_client", K.shown(r));
    });
  }
  host.documents["/moved"] = { status: HttpStatus.FOUND,
    headers: { Location: client.id } };
  host.documents["/theirs"] = host.documents[client.path];
  for (const path of ["/moved", "/theirs"]) {
    const before = host.hits.length;
    const r = await authorize(realm, host.origin + path, K.browser());
    K.check("3. " + (path === "/moved" ? "a redirect to a good document"
      : "a document naming another client_id") + " is refused, the " +
            "browser is not sent there, and nothing else is dialled",
    function () {
      assert.ok(r.status >= HttpStatus.BAD_REQUEST && !r.location,
                K.shown(r));
      assert.deepStrictEqual(host.hits.slice(before), [path]);
    });
  }
  log.debug("Leaving refusals().");
}

async function publicClient(realm, host) {
  log.debug("Entering publicClient().");
  const clientId = host.put("/public", { client_name: "Notes",
    redirect_uris: [host.origin + "/cb"],
    token_endpoint_auth_method: "none" });
  const done = await codeFlow(realm, clientId, function () {
    return {};
  });
  K.check("4. a public client completes the flow", function () {
    assert.ok(done.token.status === HttpStatus.OK &&
              done.token.json.access_token, K.shown(done.token));
  });
  log.debug("Leaving publicClient().");
}

async function assertionIssued(realm, client) {
  log.debug("Entering assertionIssued().");
  const audience = "https://records-" + K.STAMP + ".example.com";
  const ask = function () {
    return token(realm, Object.assign({ grant_type: exchanges.EXCHANGE,
      client_id: client.id, requested_token_type: exchanges.TYPE + "id-jag",
      subject_token: client.token.id_token,
      subject_token_type: exchanges.TYPE + "id_token", audience: audience },
    signed(realm, client.id, client.key)));
  };
  const before = await ask();
  K.check("5. an authorization server nobody listed for the client is " +
          "refused", function () {
    assert.ok(before.status === HttpStatus.BAD_REQUEST &&
              before.json.error === "invalid_target", K.shown(before));
  });
  await agents.admin(realm.base, "/applications/add", {
    application: client.id, attribute: "oauthIdentityAssertionAudience",
    value: audience });
  const got = await ask();
  K.check("5. listed, the client is issued an identity assertion naming " +
          "its URL", function () {
    assert.ok(got.status === HttpStatus.OK &&
              got.json.issued_token_type === exchanges.TYPE + "id-jag",
              K.shown(got));
    const claims = K.decode(got.json.access_token).payload;
    assert.strictEqual(claims.client_id, client.id);
    assert.strictEqual(claims.aud, audience);
  });
  log.debug("Leaving assertionIssued().");
}

async function assertionRedeemed(realm, client) {
  log.debug("Entering assertionRedeemed().");
  const world = await exchanges.world(realm.base);
  const login = "login-" + K.STAMP;
  const outside = platforms.issuer("https://login-" + K.STAMP +
                                   ".example.com");
  const holder = platforms.issuer("holder");
  const subject = "person-" + K.STAMP;
  await agents.admin(realm.base, "/federation/create", { id: login,
    role: "service-provider", protocol: "oidc", peer: outside.issuer });
  await agents.admin(realm.base, "/agent-platforms/register", {
    name: "Partner sign-in", profile: "id-jag", issuer: outside.issuer,
    jwks: JSON.stringify(outside.jwks), federation: login,
    scopes: [world.scope], audiences: [world.audience] });
  await agents.admin(realm.base, "/users/federation-link", {
    user: world.username, relationship: login, subject: subject });
  // What the administrator, not the document, lets this client do.
  for (const one of [
    [client.id, "appAllowedToDelegateTo", world.tool],
    [client.id, "oauthDelegatedPermission", world.scope],
    [client.id, "oauthAllowedScope", world.scope],
    [world.tool, "appAllowedToActOnBehalfOf", client.id]]) {
    await agents.admin(realm.base, "/applications/add", {
      application: one[0], attribute: one[1], value: one[2] });
  }
  const redeem = function () {
    return token(realm, Object.assign({ grant_type: platforms.GRANT,
      client_id: client.id, scope: world.scope, resource: world.audience,
      assertion: outside.sign({ aud: realm.issuer, sub: subject,
        client_id: client.id }, { typ: platforms.ID_JAG }) },
    signed(realm, client.id, client.key)),
    { DPoP: holder.proof(realm.base + "/oauth2/token") });
  };
  const before = await redeem();
  K.check("7. a client no administrator made an agent's redeems nothing",
          function () {
    assert.ok(before.status === HttpStatus.BAD_REQUEST &&
              !before.json.access_token, K.shown(before));
  });
  const agent = await agents.agent(realm.base, world.username, client.id,
                                   "reader " + K.STAMP);
  await agents.host(realm.base, world.dn, client.id);
  await world.delegation(agent);
  const got = await redeem();
  K.check("7. made one, it is issued the person's token, by the agent",
          function () {
    assert.ok(exchanges.issued(got), K.shown(got));
    const claims = exchanges.claimsOf(got.json.access_token);
    assert.strictEqual(claims.username, world.username);
    assert.strictEqual(claims.act.sub, agent.urn);
    assert.strictEqual(claims.client_id, client.id);
  });
  log.debug("Leaving assertionRedeemed().");
}

async function changedKey(realm, host, client) {
  log.debug("Entering changedKey().");
  const next = K.keyPair("ES256", "k2");
  host.documents[client.path] = Object.assign({},
    host.documents[client.path], { jwks: { keys: [next.jwk] } });
  const refresh = function (key) {
    return token(realm, Object.assign({ grant_type: "refresh_token",
      client_id: client.id, refresh_token: client.token.refresh_token },
    signed(realm, client.id, key)));
  };
  await agents.admin(realm.base, "/applications/refresh-client-document",
                     { application: client.id });
  // Nothing is issued until the margin of the end, a minute, has passed.
  let held = await refresh(next);
  K.check("6. every key replaced: the client is told to try again",
          function () {
    assert.ok(held.status === HttpStatus.SERVICE_UNAVAILABLE &&
              held.json.error === "temporarily_unavailable", K.shown(held));
  });
  for (let i = 0; i < 90 && held.status === HttpStatus.SERVICE_UNAVAILABLE;
       i += 1) {
    await new Promise(function (resolve) { setTimeout(resolve, 1000); });
    held = await refresh(next);
  }
  const old = await refresh(client.key);
  K.check("6. after the client replaced its key, the old one is refused",
          function () {
    assert.ok(old.status === HttpStatus.UNAUTHORIZED &&
              old.json.error === "invalid_client", K.shown(old));
  });
  const kept = await refresh(next);
  K.check("6. and what the old key was issued is not the new key's",
          function () {
    assert.ok(kept.status === HttpStatus.BAD_REQUEST &&
              kept.json.error === "invalid_grant", K.shown(kept));
  });
  const fresh = await codeFlow(realm, client.id, function () {
    return signed(realm, client.id, next);
  });
  K.check("6. a person who signs in again is served with the new key",
          function () {
    assert.ok(fresh.token.json.access_token, K.shown(fresh.token));
  });
  client.key = next;
  log.debug("Leaving changedKey().");
}

// Section 9.2, a client registered from its document once; and section 10.13,
// a document this realm publishes for a client under development.
async function administered(realm, host) {
  log.debug("Entering administered().");
  const once = host.put("/once", { client_name: "Reports",
    redirect_uris: [host.origin + "/cb"],
    token_endpoint_auth_method: "none" });
  const made = await agents.admin(realm.base,
    "/applications/register-client-document", { application: once });
  const count = host.hits.length;
  await codeFlow(realm, once, function () {
    return {};
  });
  K.check("9. a client registered from its document is not fetched again",
          function () {
    assert.strictEqual(made.identifier, once);
    assert.strictEqual(host.hits.length, count);
  });
  await K.set(realm.id, "oauth2.clientIdMetadataService", true);
  const published = await agents.admin(realm.base,
    "/applications/publish-client-document", { document: JSON.stringify({
      client_name: "Being built",
      redirect_uris: [host.origin + "/cb"] }) });
  const shown = await K.send(published.clientId);
  K.check("9. a published document is served at the client_id it was given",
          function () {
    assert.ok(shown.status === HttpStatus.OK, K.shown(shown));
    assert.strictEqual(shown.json.client_id, published.clientId);
  });
  await agents.admin(realm.base, "/applications/unpublish-client-document",
                     { application: published.clientId });
  const gone = await K.send(published.clientId);
  K.check("9. and withdrawn, it is gone", function () {
    assert.strictEqual(gone.status, HttpStatus.NOT_FOUND);
  });
  log.debug("Leaving administered().");
}

async function test() {
  log.debug("Entering test().");
  const plain = await documentHost(
    await testCa.selfSignedCertificate(K.HOST));
  const dev = await realmFor("cimd", "development", plain, {
    "federation.outboundSkipTlsVerification": "true" });
  const client = await keyClient(dev, plain, "development", "2");
  await refusals(dev, plain, client);
  await publicClient(dev, plain);
  await assertionIssued(dev, client);
  await changedKey(dev, plain, client);
  await assertionRedeemed(dev, client);
  await administered(dev, plain);
  const ca = await testCa.makeCa();
  const caFile = testCa.publishCa(ca);
  if (caFile) {
    const certified = await documentHost(
      await testCa.listenerCertificate(ca, K.HOST));
    const product = await realmFor("cimdp", "product", certified, {
      "authn.allowOptionalSecondFactor": "true",
      "federation.outboundCaFile": caFile,
      "security.outboundAllowedHosts": "private,loopback," + K.HOST });
    await keyClient(product, certified, "product", "8");
  } else {
    log.warn("8. " + testCa.skipReason());
  }
  log.debug("Leaving test().");
}

K.main(test, 23);
