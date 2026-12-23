// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_federation_home_realm.js
//
// ===========================================================================
// WHERE A SIGN-IN GOES WHEN A PARTNER MAKES IT (#444 D23): what an
// application's entry, a brokering relationship and a `domain_hint` each do
// to an authorization request nobody is signed in for.
//
// In a development realm of its own, with usable OpenID Connect
// relationships to partners that are never dialled:
//
//   1. an entry naming ONE usable partner sends the browser to
//      /federation/login/{id}, with the request in `returnTo` and the
//      application named, and that address goes on to the partner;
//   2. appFederationAutoRedirect off keeps the screen, with that partner's
//      button and no other, whatever federation.loginButtons says;
//   3. TWO usable partners are the chooser's: its view has both, each
//      address naming the application; one of them disabled meanwhile, the
//      chooser sends the browser to the screen, and the API says so too;
//   4. a value nothing can use is said on the screen, in place of silence;
//   5. a policy allowing `federation` and a password draws the screen with
//      both; one allowing `federation` alone, of an application naming no
//      partner, says so;
//   6. an identity-provider-side relationship that names the application
//      decides before the application's entry does: a password and a key,
//      onward to a partner, and a partner it cannot use;
//   7. a `domain_hint` one usable relationship lists goes to it, in any
//      case; one that two list, or none, goes to the screen;
//   8. federation.loginButtons offers every usable partner, of either
//      protocol's names, to an application naming none;
//   9. somebody signed in is not sent anywhere.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_federation_home_realm");
const authnSignin = require("./authn_signin");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const T = K.rand(3);
const CB = "https://rp.home-realm.example/cb";
const APP = "hr-app-" + T;
const ONE = "hr-one-" + T;
const TWO = "hr-two-" + T;
const OFF = "hr-off-" + T;
const BROKER = "hr-broker-" + T;
const SHARED = "shared-" + T + ".example";
const POLICY = "hr-policy-" + T;
let R = null;

function admin(path, body) {
  log.debug("Entering admin(). " + path);
  log.debug("Leaving admin().");
  return K.ok(K.rb(R) + "/admin-api/" + path, body, path);
}

function set(id, field, value) {
  log.debug("Entering set(). " + field);
  log.debug("Leaving set().");
  return admin("federation/set", { id: id, field: field, value: value });
}

async function partner(id, domain) {
  log.debug("Entering partner(). " + id);
  const at = "https://" + id + ".example";
  await admin("federation/create", { id: id, role: "service-provider",
    protocol: "oidc", peer: at });
  const jwk = Object.assign({}, K.keyPair("ES256", "p1").jwk,
                            { use: "sig", alg: "ES256" });
  const fields = { fedAllowUnencrypted: "TRUE", fedSsoUrl: at + "/authorize",
    fedScope: "openid", fedUsernameSource: "preferred_username",
    fedClientId: id, fedResponseType: "id_token",
    fedJwks: JSON.stringify({ keys: [jwk] }) };
  for (const field of Object.keys(fields)) {
    await set(id, field, fields[field]);
  }
  await admin("federation/add-value", { id: id, field: "fedHomeRealmDomain",
                                        value: domain.toUpperCase() });
  await admin("federation/add-value", { id: id, field: "fedHomeRealmDomain",
                                        value: SHARED });
  log.debug("Leaving partner().");
  return admin("federation/enable", { id: id });
}

// The entry's partners, in the order given.
let named = [];
async function names(ids) {
  log.debug("Entering names(). " + ids);
  const change = function (act, id) {
    log.debug("Entering change(). " + act + " " + id);
    log.debug("Leaving change().");
    return admin("applications/" + act, { application: APP,
      attribute: "appFederationRelationship", value: id });
  };
  for (const id of named) {
    await change("remove", id);
  }
  for (const id of ids) {
    await change("add", id);
  }
  named = ids;
  log.debug("Leaving names().");
}

// The authorization request, asked again from the start; answers where the
// browser is sent, the realm's address left off.
async function asked(more, browser) {
  log.debug("Entering asked().");
  const q = new URLSearchParams(Object.assign({ response_type: "code",
    client_id: APP, redirect_uri: CB, scope: "openid", state: K.rand(6),
    nonce: K.rand(6), code_challenge: K.pkce().challenge,
    code_challenge_method: "S256" }, more || {}));
  const r = await (browser || K.browser())
    .go(K.rb(R) + "/oauth2/authorize?" + q);
  const at = new URL(r.location || "about:blank", K.rb(R) + "/");
  const own = new URL(K.rb(R)).pathname;
  log.debug("Leaving asked(). " + r.status);
  return { status: r.status, location: r.location, state: q.get("state"),
           path: at.pathname.replace(own, ""), query: at.searchParams };
}

async function screenOf(sent, page) {
  log.debug("Entering screenOf().");
  assert.strictEqual(sent.path, "/authn/" + (page || "login"),
                     sent.status + " " + sent.location);
  const got = await authnSignin.screen(K.rb(R), sent.query.get("authn"),
                                       { page: page });
  log.debug("Leaving screenOf(). " + got.status);
  return got;
}

function straightTo(sent, id) {
  log.debug("Entering straightTo(). " + id);
  assert.strictEqual(sent.path, "/federation/login/" + id,
                     sent.status + " " + sent.location);
  assert.strictEqual(sent.query.get("application"), APP);
  const back = String(sent.query.get("returnTo"));
  assert.ok(/^\/(?!\/).*oauth2\/authorize\?/.test(back) &&
            back.indexOf("state=" + sent.state) >= 0, back);
  log.debug("Leaving straightTo().");
}

function idsOf(partners) {
  log.debug("Entering idsOf().");
  log.debug("Leaving idsOf().");
  return ((partners || {}).options || partners || []).map(function (one) {
    return one.id;
  });
}

async function byEntry() {
  log.debug("Entering byEntry().");
  await names([ONE]);
  const sent = await asked();
  const on = await K.send(new URL(sent.location, K.rb(R) + "/").href);
  K.check("1. one usable partner: straight to it, the request and the " +
          "application with the browser", function () {
    straightTo(sent, ONE);
    assert.ok(on.status === HttpStatus.FOUND ||
              on.status === HttpStatus.SEE_OTHER ||
              on.status === HttpStatus.OK, K.shown(on));
    assert.ok((on.location + on.text).indexOf(ONE + ".example") >= 0,
              K.shown(on));
  });
  await K.appSet(R, APP, "appFederationAutoRedirect", "FALSE");
  await K.set(R, "federation.loginButtons", false);
  let view = (await screenOf(await asked())).view;
  K.check("2. auto-redirect off: the screen, that partner's button and no " +
          "other", function () {
    assert.strictEqual(view.partners.kind, "own-one", JSON.stringify(view));
    assert.deepStrictEqual(idsOf(view.partners), [ONE]);
    const one = view.partners.options[0];
    assert.strictEqual(one.category, "enterprise");
    assert.ok(one.href.indexOf("/federation/login/" + ONE + "?returnTo=%2F")
              === 0, one.href);
    assert.ok(view.password, "the password is still there");
  });
  await names([ONE, TWO]);
  view = (await screenOf(await asked())).view;
  K.check("2b. and with two, both, on the screen", function () {
    assert.strictEqual(view.partners.kind, "own-many");
    assert.deepStrictEqual(idsOf(view.partners), [ONE, TWO]);
  });
  await K.appSet(R, APP, "appFederationAutoRedirect", "TRUE");
  const choose = await asked();
  let got = await screenOf(choose, "select-idp");
  K.check("3. two usable partners: the chooser, each naming the application",
          function () {
    assert.strictEqual(got.shellStatus, HttpStatus.OK);
    assert.strictEqual(got.view.application, APP);
    assert.deepStrictEqual(got.view.problems, []);
    assert.deepStrictEqual(idsOf(got.view.partners), [ONE, TWO]);
    got.view.partners.forEach(function (one) {
      assert.ok(one.href.indexOf("&application=" + APP) > 0, one.href);
    });
    assert.ok(got.csrf, "the CSRF token of the page's acts");
  });
  await admin("federation/disable", { id: TWO });
  got = await screenOf(choose, "select-idp");
  K.check("3b. one disabled meanwhile: both the page and the API send the " +
          "browser to the screen", function () {
    assert.strictEqual(got.shellStatus, HttpStatus.SEE_OTHER);
    assert.strictEqual(got.view || null, null);
    assert.ok(/^\/authn\/login\?authn=/.test(got.json.go),
              JSON.stringify(got.json));
  });
  view = (await authnSignin.screen(K.rb(R), choose.query.get("authn"))).view;
  K.check("3c. and the screen offers the one left, and says what is wrong " +
          "with the other", function () {
    assert.deepStrictEqual(idsOf(view.partners), [ONE]);
    assert.ok(JSON.stringify(view).indexOf("DISABLED") > 0,
              JSON.stringify(view));
  });
  await admin("federation/enable", { id: TWO });
  await names([OFF, "hr-nobody-" + T]);
  view = (await screenOf(await asked())).view;
  K.check("4. an entry naming nothing usable: the screen, saying so of each",
          function () {
    assert.strictEqual(view.partners, null);
    const said = JSON.stringify(view);
    assert.ok(said.indexOf(OFF) > 0 && said.indexOf("DISABLED") > 0, said);
    assert.ok(said.indexOf("hr-nobody-" + T) > 0, said);
  });
  log.debug("Leaving byEntry().");
}

function policy(mechanisms) {
  log.debug("Entering policy(). " + mechanisms);
  log.debug("Leaving policy().");
  return admin("policies/save-named-authn-policy", { name: POLICY,
    description: "sts_federation_home_realm", mechanisms: mechanisms,
    secondFactors: ["totp"], precedence: 10 });
}

async function byPolicy() {
  log.debug("Entering byPolicy().");
  await names([ONE]);
  await policy(["federation", "password"]);
  await admin("applications/set", { application: APP,
    attribute: "appAuthnPolicy", value: POLICY });
  let view = (await screenOf(await asked())).view;
  K.check("9. a policy allowing a partner and a password: the screen with " +
          "both", function () {
    assert.deepStrictEqual(idsOf(view.partners), [ONE]);
    assert.ok(view.password, JSON.stringify(view));
  });
  await policy(["federation"]);
  const sent = await asked();
  K.check("9b. allowing a partner alone: straight to it", function () {
    straightTo(sent, ONE);
  });
  await names([]);
  view = (await screenOf(await asked())).view;
  K.check("9c. and naming none: the screen says what is to be set",
          function () {
    assert.ok(JSON.stringify(view).indexOf("Set appFederationRelationship")
              > 0, JSON.stringify(view));
    assert.strictEqual(view.partners, null);
  });
  await K.appSet(R, APP, "appAuthnPolicy", "");
  log.debug("Leaving byPolicy().");
}

async function byBroker() {
  log.debug("Entering byBroker().");
  await names([TWO]);
  await admin("federation/create", { id: BROKER, role: "identity-provider",
    protocol: "oidc", peer: APP });
  await set(BROKER, "fedApplication", APP);
  await set(BROKER, "fedAuthnMechanism", "password-mfa");
  let sent = await asked();
  K.check("5. a relationship that is not enabled decides nothing",
          function () {
    straightTo(sent, TWO);
  });
  await admin("federation/enable", { id: BROKER });
  let view = (await screenOf(await asked())).view;
  K.check("5b. enabled, it decides before the entry: two factors, and who " +
          "says so", function () {
    assert.strictEqual(view.demands.mfa, true, JSON.stringify(view.demands));
    assert.strictEqual(view.demands.via, BROKER);
  });
  await set(BROKER, "fedAuthnMechanism", "federation");
  await set(BROKER, "fedAuthnRelationship", ONE);
  sent = await asked();
  K.check("5c. and sends its partner's people on to the one it names",
          function () {
    straightTo(sent, ONE);
  });
  await set(BROKER, "fedAuthnRelationship", OFF);
  view = (await screenOf(await asked())).view;
  K.check("5d. one it cannot use: the screen, saying so, and the entry's " +
          "own partner is not put in its place", function () {
    const said = JSON.stringify(view);
    assert.ok(said.indexOf(BROKER) > 0 && said.indexOf("DISABLED") > 0,
              said);
    assert.strictEqual(view.partners, null);
  });
  await admin("federation/disable", { id: BROKER });
  log.debug("Leaving byBroker().");
}

async function byDomain() {
  log.debug("Entering byDomain().");
  await names([]);
  const of = function (id) {
    log.debug("Entering of().");
    log.debug("Leaving of().");
    return "Home-" + id + ".Example";
  };
  const one = await asked({ domain_hint: of(ONE) });
  const off = await asked({ domain_hint: of(OFF) });
  const both = await asked({ domain_hint: SHARED });
  const none = await asked({ domain_hint: "nowhere-" + T + ".example" });
  K.check("6. a domain_hint goes to the one usable partner listing it, and " +
          "to the screen for two, none or a disabled one", function () {
    straightTo(one, ONE);
    [off, both, none].forEach(function (sent) {
      assert.strictEqual(sent.path, "/authn/login", sent.location);
    });
  });
  await names([TWO]);
  const own = await asked({ domain_hint: of(ONE) });
  await names([ONE, TWO]);
  const among = await asked({ domain_hint: of(TWO) });
  K.check("6b. the application's one partner goes before the hint, and the " +
          "hint before the choice between several", function () {
    straightTo(own, TWO);
    straightTo(among, TWO);
  });
  await names([]);
  log.debug("Leaving byDomain().");
}

async function byRegister() {
  log.debug("Entering byRegister().");
  let view = (await screenOf(await asked())).view;
  K.check("7. federation.loginButtons off: no button", function () {
    assert.strictEqual(view.partners, null);
  });
  await K.set(R, "federation.loginButtons", true);
  view = (await screenOf(await asked())).view;
  K.check("7b. on: every usable partner, and no application is named, for " +
          "none is configured", function () {
    assert.strictEqual(view.partners.kind, "any");
    assert.deepStrictEqual(idsOf(view.partners), [ONE, TWO]);
    view.partners.options.forEach(function (one) {
      assert.ok(one.href.indexOf("application=") < 0, one.href);
    });
  });
  await K.set(R, "federation.loginButtons", false);
  log.debug("Leaving byRegister().");
}

async function signedIn() {
  log.debug("Entering signedIn().");
  const person = "hr-person-" + T;
  const password = "Hr-" + K.rand(9) + "-Aa1!";
  await K.person(R, person, password);
  const b = K.browser();
  await K.signIn(R, b, await asked({}, b), person, password);
  await names([ONE]);
  const sent = await asked({}, b);
  K.check("8. somebody signed in is not sent to a partner", function () {
    assert.ok(sent.path.indexOf("/federation/") !== 0, sent.location);
  });
  log.debug("Leaving signedIn().");
}

async function test() {
  log.debug("Entering test().");
  R = await K.realm("fhr", "development");
  await K.set(R, "federation.enabled", true);
  for (const id of [ONE, TWO, OFF]) {
    await partner(id, "home-" + id + ".example");
  }
  await admin("federation/disable", { id: OFF });
  await K.app(R, APP, { oauthClientId: [APP], oauthRedirectUri: [CB],
    oauthTokenEndpointAuthMethod: "none" });
  await byEntry();
  await byBroker();
  await byDomain();
  await byRegister();
  await signedIn();
  await byPolicy();
  log.debug("Leaving test().");
}

K.main(test, 19);
