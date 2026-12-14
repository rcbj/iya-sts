// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_claims_locales.js
//
// ===========================================================================
// LANGUAGE-TAGGED CLAIMS, OVER HTTP (#1328). `local: true`.
//
// A realm of its own, so the default realm's discovery document stays
// en-US. One requested language replaces the untagged claim. Several add
// claim#tag. A tag that is not stored is omitted, and a tag that is not
// well-formed is not an error. UserInfo's claims_locales overrides the
// token's. The person and an administrator write one cell each.
//
// Development invents the untagged English name, so the checks assert the
// stored French and Japanese values and never a particular English one.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const { Command, Option } = require("commander");
const { usernameFor } = require("./random_username.js");
const urls = require("./url_match.js");
const authnSignin = require("./authn_signin.js");
const consentScreen = require("./consent_screen.js");
const portal = require("./portal_signin.js");
const ownPassword = require("./own_password");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  appconfigProblem = e;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_claims_locales",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");

const FR = "Durand-fr-1328";
const JA = "Yamada-kana-1328";
const NOM = "Nom-fr-1328";
const NICK = "Surnom-fr-1328";
const REDIRECT = "https://rp.claims-locales.example.test/cb";

function stamp(prefix) {
  log.debug("Entering stamp().");
  log.debug("Leaving stamp().");
  return usernameFor(prefix).replace(/[^a-z0-9-]/g, "").slice(0, 20);
}

const REALM = stamp("c1328");
const WHO = stamp("c1328p");
const CLIENT = stamp("c1328c");
const SECRET = "c1328-" + CLIENT + "-0123456789abcdef0123456789";
const PASSWORD = "C1328-" + String(Date.now()).slice(-8) + "-xQ9!pZ";

let checks = 0;

function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function realmBase() {
  log.debug("Entering realmBase().");
  log.debug("Leaving realmBase().");
  return base + "/realm/" + REALM;
}

function absolute(location) {
  log.debug("Entering absolute().");
  log.debug("Leaving absolute().");
  return /^https?:\/\//i.test(String(location || ""))
    ? String(location) : realmBase() + String(location || "");
}

function form(fields) {
  log.debug("Entering form().");
  log.debug("Leaving form().");
  return new URLSearchParams(fields).toString();
}

async function call(method, url, body, headers) {
  log.debug("Entering call().");
  const sent = Object.assign({}, headers || {});
  if (body !== undefined && !sent["Content-Type"]) {
    sent["Content-Type"] = "application/json";
  }
  const r = await fetch(absolute(url), { method: method, redirect: "manual",
    headers: sent,
    body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in call(): " + ((e && e.message) || e));
    json = null;
  }
  log.debug("Leaving call().");
  return { status: r.status, json: json, text: text,
           location: r.headers.get("location") || "" };
}

async function ok(url, body, what) {
  log.debug("Entering ok().");
  const r = await call("POST", url, body);
  assert.ok(r.status === HttpStatus.OK && r.json && r.json.ok !== false,
            what + ": " + r.status + " " + r.text.slice(0, 400));
  log.debug("Leaving ok().");
  return r.json;
}

function decode(jwt) {
  log.debug("Entering decode().");
  const part = String(jwt || "").split(".")[1] || "";
  const json = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  log.debug("Leaving decode().");
  return json;
}

function jarHeader(b) {
  log.debug("Entering jarHeader().");
  log.debug("Leaving jarHeader().");
  return Object.keys(b.jar).map(function (key) {
    return key + "=" + b.jar[key];
  }).join("; ");
}

function keepCookies(b, answer) {
  log.debug("Entering keepCookies().");
  const set = answer.headers && answer.headers.getSetCookie
    ? answer.headers.getSetCookie() : [];
  set.forEach(function (one) {
    const pair = String(one).split(";")[0];
    const at = pair.indexOf("=");
    if (at <= 0) {
      return;
    }
    const value = pair.slice(at + 1);
    if (value === "") {
      delete b.jar[pair.slice(0, at)];
    } else {
      b.jar[pair.slice(0, at)] = value;
    }
  });
  log.debug("Leaving keepCookies().");
}

function browser() {
  log.debug("Entering browser().");
  const jar = {};
  const self = {
    jar: jar,
    async go(method, path, body) {
      log.debug("Entering go(). " + method + " " + path);
      const headers = {};
      const cookie = jarHeader(self);
      if (cookie) {
        headers.cookie = cookie;
      }
      if (body !== undefined) {
        headers["Content-Type"] = "application/x-www-form-urlencoded";
      }
      const r = await fetch(absolute(path), { method: method,
        redirect: "manual", headers: headers, body: body });
      const set = r.headers.getSetCookie ? r.headers.getSetCookie() : [];
      set.forEach(function (one) {
        const pair = String(one).split(";")[0];
        const at = pair.indexOf("=");
        if (at <= 0) {
          return;
        }
        const value = pair.slice(at + 1);
        if (value === "" ||
            /Expires=Thu, 01 Jan 1970/i.test(String(one))) {
          delete jar[pair.slice(0, at)];
        } else {
          jar[pair.slice(0, at)] = value;
        }
      });
      const text = await r.text();
      log.debug("Leaving go(). status=" + r.status);
      return { status: r.status, location: r.headers.get("location") || "",
               text: text };
    }
  };
  log.debug("Leaving browser().");
  return self;
}

function atClient(r) {
  log.debug("Entering atClient().");
  if (!(r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) ||
      !urls.isAt(r.location, REDIRECT)) {
    log.debug("Leaving atClient(). Not at the client.");
    return null;
  }
  const url = new URL(r.location);
  const fragment = url.hash ? new URLSearchParams(url.hash.slice(1)) : null;
  log.debug("Leaving atClient().");
  return fragment && Array.from(fragment.keys()).length
    ? fragment : url.searchParams;
}

async function signIn(b, location) {
  log.debug("Entering signIn().");
  const answer = await authnSignin.submit(realmBase(), location,
    { action: "login", username: WHO, password: PASSWORD },
    { cookie: jarHeader(b) });
  assert.ok(answer.view, "the sign-in screen: " + answer.status + " " +
            JSON.stringify(answer.errors));
  keepCookies(b, answer);
  const posted = await authnSignin.asFormAnswer(answer, function (m, u) {
    return b.go(m, u);
  });
  log.debug("Leaving signIn().");
  return posted;
}

async function authorize(b, params) {
  log.debug("Entering authorize().");
  let r = await b.go("GET", "/oauth2/authorize?" + form(params));
  if ((r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) &&
      /\/authn\/login/.test(r.location)) {
    const signed = await signIn(b, r.location);
    r = await b.go("GET", signed.location);
  }
  if ((r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) && r
    .location &&
      !urls.isAt(r.location, REDIRECT)) {
    const settled = await consentScreen.settleAuthorization({
      base: realmBase(), location: r.location, cookie: jarHeader(b) });
    if (settled.location) {
      r = await b.go("GET", settled.location);
    }
  }
  log.debug("Leaving authorize(). " + r.status);
  return r;
}

function idTokenOf(r, what) {
  log.debug("Entering idTokenOf().");
  const back = atClient(r);
  assert.ok(back && back.get("id_token") && !back.get("error"),
            what + ": " + r.status + " " + r.location + " " +
            r.text.slice(0, 240));
  const claims = decode(back.get("id_token"));
  log.debug("Leaving idTokenOf().");
  return claims;
}

async function implicit(params) {
  log.debug("Entering implicit().");
  const r = await authorize(browser(), Object.assign({
    response_type: "id_token", client_id: CLIENT, redirect_uri: REDIRECT,
    scope: "openid profile", nonce: "n-" + nodeCrypto.randomBytes(4)
      .toString("hex"), state: "s-1328" }, params || {}));
  log.debug("Leaving implicit().");
  return r;
}

async function test() {
  log.debug("Entering test().");
  await ok(base + "/admin-api/realms/create",
           { id: REALM, domain: REALM + ".example.net",
             name: "claims locales (#1328)" },
           "created the realm");
  const discovery = await call("GET",
    realmBase() + "/.well-known/openid-configuration");
  check("discovery lists claims_locales_supported, en-US first", function () {
    assert.strictEqual(discovery.status, HttpStatus.OK, discovery.text.slice(0,
      200));
    const tags = discovery.json.claims_locales_supported;
    assert.ok(Array.isArray(tags) && tags[0] === "en-US",
              JSON.stringify(tags));
  });

  const temporary = ownPassword.temporaryFor(PASSWORD);
  await ok(realmBase() + "/admin-api/users/create",
           { username: WHO, invent: false,
             attributes: { givenName: "Ada", sn: "Directory", cn: "Ada D",
                           mail: WHO + "@" + REALM + ".example.net" },
             credential: "password", password: temporary,
             passwordConfirm: temporary },
           "created the person");
  await ownPassword.ownPassword(realmBase(), WHO, PASSWORD,
    function (one, value) {
      return call("POST", realmBase() + "/admin-api/users/set-password",
                  { user: one, password: value });
    });

  await ok(realmBase() + "/admin-api/users/set-localized-claims",
           { user: WHO, claim: "family_name", locale: "fr", value: FR },
           "stored the French family name");
  await ok(realmBase() + "/admin-api/users/set-localized-claims",
           { user: WHO, claim: "family_name", locale: "ja-Kana-JP",
             value: JA },
           "stored the Japanese family name");
  await ok(realmBase() + "/admin-api/users/set-localized-claims",
           { user: WHO, claim: "name", locale: "fr", value: NOM },
           "stored the French name");
  const bad = await call("POST",
    realmBase() + "/admin-api/users/set-localized-claims",
    { user: WHO, claim: "name", locale: "!!!", value: "x" });
  check("a tag that is not well-formed is a 400 and stores nothing",
        function () {
    assert.strictEqual(bad.status, HttpStatus.BAD_REQUEST, bad.text.slice(0,
      300));
    assert.ok((bad.json.errors || []).join(" ")
      .indexOf("not well-formed") >= 0, bad.text.slice(0, 300));
  });

  const again = await call("GET",
    realmBase() + "/.well-known/openid-configuration");
  check("discovery adds a stored tag after the offer", function () {
    const tags = (again.json && again.json.claims_locales_supported) || [];
    assert.strictEqual(tags[0], "en-US", JSON.stringify(tags));
    assert.ok(tags.indexOf("fr") > 0 && tags.indexOf("ja-Kana-JP") > 0,
              JSON.stringify(tags));
  });

  await ok(realmBase() + "/admin-api/applications/create", {
    identifier: CLIENT, name: CLIENT, kind: "oauth2-client",
    protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: [CLIENT], oauthClientSecret: SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_basic",
              oauthRedirectUri: [REDIRECT],
              oauthGrantType: ["authorization_code", "implicit",
                               "refresh_token"],
              oauthResponseType: ["code", "id_token"],
              oauthAllowedScope: ["openid", "profile"] } },
    "created the client");
  await ok(realmBase() + "/admin-api/consent/grant-global-consent",
           { client: CLIENT, scope: "openid" }, "consented openid");
  await ok(realmBase() + "/admin-api/consent/grant-global-consent",
           { client: CLIENT, scope: "profile" }, "consented profile");

  const one = idTokenOf(await implicit({ claims_locales: "fr" }),
    "one language");
  check("one language replaces the untagged claim and adds no tag",
        function () {
    assert.strictEqual(one.family_name, FR, JSON.stringify(one));
    assert.strictEqual(one.name, NOM, JSON.stringify(one));
    assert.strictEqual(one["family_name#fr"], undefined);
    assert.strictEqual(one.claims_locales, undefined,
                       "claims_locales is not an ID Token claim");
  });

  const many = idTokenOf(await implicit({
    claims_locales: "fr ja-Kana-JP" }), "several languages");
  check("several languages return the first stored value and each tag",
        function () {
    assert.strictEqual(many.family_name, FR, JSON.stringify(many));
    assert.strictEqual(many["family_name#fr"], FR);
    assert.strictEqual(many["family_name#ja-Kana-JP"], JA);
    assert.strictEqual(many["name#fr"], NOM);
    assert.strictEqual(many["name#ja-Kana-JP"], undefined);
  });

  const asked = idTokenOf(await implicit({
    scope: "openid",
    claims: JSON.stringify({ id_token: { "family_name#fr": null,
                                         "family_name#de": null } }) }),
    "a claims request");
  check("family_name#fr is the stored value and family_name#de is omitted",
        function () {
    assert.strictEqual(asked["family_name#fr"], FR, JSON.stringify(asked));
    assert.strictEqual(asked["family_name#de"], undefined);
  });

  const skipped = idTokenOf(await implicit({ claims_locales: "!!!" }),
    "an unusable tag");
  check("an ill-formed claims_locales is not an error and adds no tag",
        function () {
    assert.notStrictEqual(skipped.family_name, FR, JSON.stringify(skipped));
    assert.strictEqual(skipped["family_name#fr"], undefined);
  });

  const verifier = nodeCrypto.randomBytes(32).toString("base64url");
  const challenge = nodeCrypto.createHash("sha256").update(verifier)
    .digest("base64url");
  const coded = await authorize(browser(), {
    response_type: "code", client_id: CLIENT, redirect_uri: REDIRECT,
    scope: "openid profile", state: "c-1328",
    nonce: "nc-" + nodeCrypto.randomBytes(3).toString("hex"),
    code_challenge: challenge, code_challenge_method: "S256",
    claims_locales: "fr" });
  const code = atClient(coded);
  assert.ok(code && code.get("code"), "a code: " + coded.status + " " +
            coded.location + " " + coded.text.slice(0, 240));
  const basic = "Basic " + Buffer.from(encodeURIComponent(CLIENT) + ":" +
                                       encodeURIComponent(SECRET))
    .toString("base64");
  const tokenReply = await fetch(realmBase() + "/oauth2/token", {
    method: "POST", redirect: "manual",
    headers: { Authorization: basic,
               "Content-Type": "application/x-www-form-urlencoded" },
    body: form({ grant_type: "authorization_code",
                 code: code.get("code"), redirect_uri: REDIRECT,
                 code_verifier: verifier }) });
  const tokenText = await tokenReply.text();
  let tokenJson = null;
  try {
    tokenJson = JSON.parse(tokenText);
  } catch (e) {
    log.debug("Caught in test(): " + ((e && e.message) || e));
    tokenJson = null;
  }
  assert.strictEqual(tokenReply.status, HttpStatus.OK, tokenText.slice(0, 400));
  const access = decode(tokenJson.access_token);
  const idt = decode(tokenJson.id_token);
  check("the access token carries claims_locales and the ID Token does not",
        function () {
    assert.deepStrictEqual(access.claims_locales, ["fr"],
                           JSON.stringify(access.claims_locales));
    assert.strictEqual(idt.claims_locales, undefined);
  });

  async function userinfo(query) {
    log.debug("Entering userinfo().");
    const url = realmBase() + "/oauth2/userinfo" + (query || "");
    const r = await fetch(url, { headers: { Authorization: "Bearer " +
      tokenJson.access_token } });
    const text = await r.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in userinfo(): " + ((e && e.message) || e));
      json = null;
    }
    log.debug("Leaving userinfo().");
    return { status: r.status, json: json, text: text };
  }
  const info = await userinfo("");
  check("UserInfo uses the language the authorization request asked for",
        function () {
    assert.strictEqual(info.status, HttpStatus.OK, info.text.slice(0, 300));
    assert.strictEqual(info.json.family_name, FR);
    assert.strictEqual(info.json["family_name#fr"], undefined);
  });
  const over = await userinfo("?claims_locales=ja-Kana-JP");
  check("a UserInfo claims_locales overrides the token", function () {
    assert.strictEqual(over.status, HttpStatus.OK, over.text.slice(0, 300));
    assert.strictEqual(over.json.family_name, JA);
    assert.strictEqual(over.json["family_name#ja-Kana-JP"], undefined);
  });
  const empty = await userinfo("?claims_locales=");
  check("an empty UserInfo claims_locales overrides the token too",
        function () {
    assert.strictEqual(empty.status, HttpStatus.OK, empty.text.slice(0, 300));
    assert.notStrictEqual(empty.json.family_name, FR);
    assert.strictEqual(empty.json["family_name#fr"], undefined);
  });

  const signed = await portal.signInToThePortal(realmBase(), WHO, null,
                                               { password: PASSWORD });
  const listed = await signed.api("GET", "/account-api/localized-claims");
  check("the account API reads the signed-in person's languages",
        function () {
    assert.strictEqual(listed.status, HttpStatus.OK, listed.text.slice(0, 300));
    assert.strictEqual(listed.json.claims.family_name.fr, FR);
    assert.ok((listed.json.offered || []).indexOf("en-US") >= 0,
              JSON.stringify(listed.json.offered));
  });
  const saved = await signed.api("POST", "/account-api/localized-claims",
    { claim: "nickname", locale: "fr", value: NICK });
  check("the account API stores one cell for that person", function () {
    assert.strictEqual(saved.status, HttpStatus.OK, saved.text.slice(0, 300));
    assert.strictEqual(saved.json.ok, true);
  });
  const after = await signed.api("GET", "/account-api/localized-claims");
  check("the stored nickname is on the next read", function () {
    assert.strictEqual(after.json.claims.nickname.fr, NICK,
                       after.text.slice(0, 300));
  });
  const accountBad = await signed.api("POST",
    "/account-api/localized-claims",
    { claim: "nickname", locale: "!!!", value: "x" });
  check("the account API refuses a tag that is not well-formed",
        function () {
    assert.strictEqual(accountBad.status, HttpStatus.BAD_REQUEST, accountBad
      .text.slice(0, 300));
    assert.ok((accountBad.json.errors || []).join(" ")
      .indexOf("not well-formed") >= 0, accountBad.text.slice(0, 300));
  });

  assert.ok(checks >= 12, "only " + checks + " checks ran");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_claims_locales")
  .description("#1328: claims_locales selects a stored language, over HTTP.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
