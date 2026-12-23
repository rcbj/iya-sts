// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_connected_accounts.js
//
// ===========================================================================
// A PERSON'S CONNECTED ACCOUNTS, AS THE PORTAL ASKS FOR THEM OVER THE WIRE
// (#565; #444): `/account-api/connected-accounts` with the portal's own
// DPoP-bound token, and the provider's answer at `/federation/acs/{id}`.
//
//   A. the page: the realm's providers, and which are the person's;
//   B. a connect: where the browser is sent, the cookie it is bound by, and
//      that connecting starts no session;
//   C. what connects nobody: another browser (STS-FED-0111), a provider's
//      account that is somebody else's (STS-FED-0182), a sign-in that has
//      ended (STS-FED-0181), a relationship that is unknown or disabled
//      (STS-FED-0184);
//   D. `federation.connectRecentAuthMinutes`: an older sign-in is asked for
//      again, and the setting raised lets the same one through;
//   E. a disconnect: what is not connected (STS-PORTAL-0613), the only way
//      in (STS-PORTAL-0614), and two at once leaving one.
//
// The providers are two shapes in THIS process, Google's and Discord's,
// dialled at OUTBOUND_TEST_HOST.
//
// OWNED HERE (local: true). Its realms are removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const http = require("http");
const nodeCrypto = require("crypto");
const portal = require("./portal_signin.js");
const K = require("./oauth_wire_kit.js").kit("sts_connected_accounts");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const AT = "/account-api/connected-accounts";
const PAGE = "/portal/connected-accounts";
const ONE = "ca-google";
const TWO = "ca-discord";
let SP = null;
let PBASE = "";
const grants = {};
const person = { google: {}, discord: {} };
const KEY = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const JWK = Object.assign(KEY.publicKey.export({ format: "jwk" }),
                          { kid: "ca-1", alg: "RS256", use: "sig" });

function idToken(claims) {
  log.debug("Entering idToken().");
  const input = K.b64u(JSON.stringify({ alg: "RS256", typ: "JWT",
                                        kid: "ca-1" })) + "." +
    K.b64u(JSON.stringify(claims));
  log.debug("Leaving idToken().");
  return input + "." + nodeCrypto.sign("sha256", Buffer.from(input),
                                       KEY.privateKey).toString("base64url");
}

// The two providers under a path prefix each. A hot path: no log line.
function provider(req, res) {
  const url = new URL(req.url, "http://x");
  const who = url.pathname.split("/")[1];
  const what = url.pathname.split("/").slice(2).join("/");
  let body = "";
  req.on("data", function (c) {
    body += c;
  });
  req.on("end", function () {
    const json = function (status, value) {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(value));
    };
    if (what === "authorize") {
      const code = nodeCrypto.randomBytes(8).toString("hex");
      grants[code] = { nonce: url.searchParams.get("nonce") || "",
                       clientId: url.searchParams.get("client_id"),
                       person: Object.assign({}, person[who]) };
      const back = new URL(url.searchParams.get("redirect_uri"));
      back.searchParams.set("code", code);
      back.searchParams.set("state", url.searchParams.get("state"));
      res.writeHead(HttpStatus.FOUND, { location: back.toString() });
      res.end();
      return;
    }
    if (what === "token") {
      const grant = grants[new URLSearchParams(body).get("code")];
      if (!grant) {
        json(HttpStatus.BAD_REQUEST, { error: "invalid_grant" });
        return;
      }
      const token = nodeCrypto.randomBytes(8).toString("hex");
      grants[token] = grant;
      const answer = { access_token: token, token_type: "Bearer" };
      if (who === "google") {
        const now = Math.floor(Date.now() / 1000);
        answer.id_token = idToken(Object.assign({ iss: PBASE + "/google",
          aud: grant.clientId, nonce: grant.nonce, iat: now, exp: now + 300 },
        grant.person));
      }
      json(HttpStatus.OK, answer);
      return;
    }
    if (what === "jwks") {
      json(HttpStatus.OK, { keys: [JWK] });
      return;
    }
    const grant = grants[String(req.headers.authorization || "")
      .replace(/^Bearer /, "")];
    json(grant ? HttpStatus.OK : HttpStatus.UNAUTHORIZED,
         grant ? grant.person : { error: "invalid_token" });
  });
}

// An address the service named, as this process reaches it.
function reached(location) {
  log.debug("Entering reached().");
  log.debug("Leaving reached().");
  return new URL(location, K.base).toString()
    .replace("//" + K.HOST + ":", "//127.0.0.1:");
}

async function signIn(id) {
  log.debug("Entering signIn(). " + id);
  const b = K.browser();
  let r = await b.go(K.rb(SP) + "/federation/login/" + id);
  for (let i = 0; i < 6 && r.location; i += 1) {
    r = await b.go(reached(r.location));
  }
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving signIn().");
  return b;
}

async function relationship(id, who, more) {
  log.debug("Entering relationship(). " + id);
  const at = K.rb(SP) + "/admin-api/federation/";
  await K.ok(at + "create", { id: id, provider: who }, "created " + id);
  const fields = Object.assign({ fedSsoUrl: PBASE + "/" + who + "/authorize",
    fedTokenUrl: PBASE + "/" + who + "/token", fedClientId: "client",
    fedClientSecret: "secret" }, more);
  for (const field of Object.keys(fields)) {
    await K.ok(at + "set", { id: id, field: field, value: fields[field] },
               "set " + field);
  }
  await K.ok(at + "enable", { id: id }, "enabled " + id);
  log.debug("Leaving relationship().");
}

// Somebody signed in through a provider, and the portal in that browser.
async function opened(id) {
  log.debug("Entering opened().");
  const b = await signIn(id);
  const cookie = Object.keys(b.jar).map(function (name) {
    return name + "=" + b.jar[name];
  }).join("; ");
  const client = await portal.signInToThePortal(K.rb(SP), "", log,
                                                { cookie: cookie });
  log.debug("Leaving opened().");
  return { b: b, client: client };
}

async function mine(who) {
  log.debug("Entering mine().");
  const r = await who.client.api("GET", AT);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug("Leaving mine().");
  return r.json.providers.filter(function (one) {
    return one.connected;
  }).map(function (one) {
    return one.id;
  }).sort();
}

function act(who, action, id) {
  log.debug("Entering act(). " + action + " " + id);
  log.debug("Leaving act().");
  return who.client.api("POST", AT, { action: action, id: id });
}

// A connect begun: the provider's address, and the cookie put in the
// person's own browser.
async function begin(who, id) {
  log.debug("Entering begin().");
  const r = await act(who, "connect", id);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  assert.strictEqual(r.json.ok, true, r.text.slice(0, 300));
  const set = r.headers.getSetCookie().filter(function (one) {
    return /^sts_fed_link=[^;]/.test(one);
  });
  assert.strictEqual(set.length, 1, "one binding cookie");
  who.b.jar.sts_fed_link = set[0].split(";")[0].split("=").slice(1).join("=");
  log.debug("Leaving begin().");
  return { answer: r.json, cookie: set[0] };
}

// The provider's answer brought back by the browser `b`.
async function answered(b, begun) {
  log.debug("Entering answered().");
  const sent = await K.browser().go(reached(begun.answer.location));
  const r = await b.go(reached(sent.location));
  log.debug("Leaving answered().");
  return r;
}

function problem(r) {
  log.debug("Entering problem().");
  const at = new URL(r.location || "/", K.base);
  assert.ok(at.pathname.endsWith(PAGE), K.shown(r));
  log.debug("Leaving problem().");
  return at.searchParams.get("problem") || "";
}

function session(b) {
  log.debug("Entering session().");
  log.debug("Leaving session().");
  return JSON.stringify(Object.keys(b.jar).filter(function (name) {
    return name !== "sts_fed_link";
  }).sort().map(function (name) {
    return [name, b.jar[name]];
  }));
}

async function connects() {
  log.debug("Entering connects().");
  person.google = { sub: "g-1", name: "Ann One", given_name: "Ann",
                    family_name: "One" };
  const ann = await opened(ONE);
  const view = (await ann.client.api("GET", AT)).json;
  K.check("A1. the page lists the realm's providers and which is theirs",
          function () {
            assert.deepStrictEqual(view.providers.map(function (one) {
              return [one.id, one.provider, one.connected];
            }).sort(), [[TWO, "discord", false], [ONE, "google", true]]);
            assert.strictEqual(view.connected, 1);
          });
  const said = (await ann.client.api("GET", AT + "?done=Discord&problem=p"))
    .json;
  K.check("A2. what became of a connect is said on the page", function () {
    assert.ok(/Discord/.test(said.notice), said.notice);
    assert.strictEqual(said.problem, "p");
  });

  person.discord = { id: "d-1", username: "ann", global_name: "Ann One" };
  const first = await begin(ann, TWO);
  K.check("B1. a connect answers the provider's address and binds the browser",
          function () {
            const to = new URL(first.answer.location);
            assert.strictEqual(to.origin + to.pathname,
                               PBASE + "/discord/authorize");
            assert.ok(to.searchParams.get("state"));
            assert.strictEqual(to.searchParams.get("code_challenge_method"),
                               "S256");
            assert.ok(/; HttpOnly/.test(first.cookie) &&
                      /; SameSite=Lax/.test(first.cookie) &&
                      /; Path=\//.test(first.cookie), first.cookie);
          });
  const elsewhere = K.browser();
  const other = await K.coded(SP, "STS-FED-0111", function () {
    return answered(elsewhere, first);
  });
  const none = await mine(ann);
  K.check("C1. the provider's answer in another browser connects nobody and " +
          "signs nobody in", function () {
    assert.ok(/another browser/.test(problem(other.answer)));
    assert.ok(!/STS-/.test(other.answer.location));
    assert.ok(other.rose >= 1);
    assert.strictEqual(session(elsewhere), "[]");
    assert.deepStrictEqual(none, [ONE]);
  });

  // Somebody else holds that account of the provider's.
  person.discord = { id: "d-2", username: "bob", global_name: "Bob" };
  await signIn(TWO);
  const theirs = await begin(ann, TWO);
  const taken = await K.coded(SP, "STS-FED-0182", function () {
    return answered(ann.b, theirs);
  });
  const still = await mine(ann);
  K.check("C2. a provider's account that is somebody else's is refused",
          function () {
            assert.ok(/already connected/.test(problem(taken.answer)));
            assert.ok(taken.rose >= 1);
            assert.deepStrictEqual(still, [ONE]);
          });
  const unknown = await K.coded(SP, "STS-FED-0184", function () {
    return act(ann, "connect", "nobody");
  });
  await K.ok(K.rb(SP) + "/admin-api/federation/disable", { id: TWO },
             "disabled " + TWO);
  const off = await act(ann, "connect", TWO);
  await K.ok(K.rb(SP) + "/admin-api/federation/enable", { id: TWO },
             "enabled " + TWO);
  K.check("C3. a relationship that is unknown or disabled is not connectable",
          function () {
            [unknown.answer, off].forEach(function (r) {
              assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.text);
              assert.ok(!/STS-/.test(r.text), r.text);
            });
            assert.ok(unknown.rose >= 1);
          });

  const lonely = await K.coded(SP, "STS-PORTAL-0614", function () {
    return act(ann, "disconnect", ONE);
  });
  const absent = await K.coded(SP, "STS-PORTAL-0613", function () {
    return act(ann, "disconnect", TWO);
  });
  K.check("E1. the only way in stays, and what is not connected is not taken " +
          "away", function () {
    assert.strictEqual(lonely.answer.status, HttpStatus.CONFLICT,
                       lonely.answer.text);
    assert.ok(lonely.rose >= 1);
    assert.strictEqual(absent.answer.status, HttpStatus.BAD_REQUEST,
                       absent.answer.text);
    assert.ok(absent.rose >= 1);
  });

  person.discord = { id: "d-1", username: "ann", global_name: "Ann One" };
  const before = session(ann.b);
  const done = await answered(ann.b, await begin(ann, TWO));
  const both = await mine(ann);
  K.check("B2. in the browser it was begun in it connects, and starts no " +
          "session", function () {
    assert.strictEqual(done.status, HttpStatus.SEE_OTHER, K.shown(done));
    assert.strictEqual(problem(done), "");
    assert.ok(new URL(done.location, K.base).searchParams.get("done"));
    assert.strictEqual(session(ann.b), before);
    assert.deepStrictEqual(both, [TWO, ONE]);
  });
  const two = await Promise.all([act(ann, "disconnect", ONE),
                                 act(ann, "disconnect", TWO)]);
  const left = (await K.send(K.rb(SP) + "/admin-api/users?user=" +
                             encodeURIComponent(ONE + "~g-1"))).json;
  // Taking Google's away ends the session it opened, the one that asks: the
  // other request is then nobody's rather than refused.
  K.check("E2. both taken away at once leave one way in", function () {
    const status = two.map(function (r) {
      return r.status;
    }).sort();
    assert.strictEqual(status[0], HttpStatus.OK, String(status));
    assert.ok([HttpStatus.CONFLICT, HttpStatus.UNAUTHORIZED]
      .indexOf(status[1]) >= 0, String(status));
    assert.strictEqual(left.federationLinks.length, 1,
                       JSON.stringify(left.federationLinks));
  });
  log.debug("Leaving connects().");
}

async function recent() {
  log.debug("Entering recent().");
  person.google = { sub: "g-3", name: "Cy Three",
                    auth_time: Math.floor(Date.now() / 1000) - 1800 };
  const cy = await opened(ONE);
  const old = await act(cy, "connect", TWO);
  K.check("D1. a sign-in older than the setting is asked for again",
          function () {
            assert.strictEqual(old.status, HttpStatus.OK, old.text);
            assert.strictEqual(old.json.ok, false);
            assert.deepStrictEqual(old.json.stepUp,
                                   { prompt: "login", maxAge: 600 });
            assert.strictEqual(old.json.location, undefined);
          });
  await K.set(SP, "federation.connectRecentAuthMinutes", "60");
  person.discord = { id: "d-3", username: "cy", global_name: "Cy" };
  const begun = await begin(cy, TWO);
  K.check("D2. with the setting raised the same sign-in connects",
          function () {
            assert.ok(begun.answer.location);
          });
  await K.ok(K.rb(SP) + "/admin-api/logout/global", { user: ONE + "~g-3" },
             "ended their sessions");
  const ended = await K.coded(SP, "STS-FED-0181", function () {
    return answered(cy.b, begun);
  });
  K.check("C4. a connect whose sign-in has ended connects nobody",
          function () {
            assert.ok(/has ended/.test(problem(ended.answer)));
            assert.ok(ended.rose >= 1);
          });
  log.debug("Leaving recent().");
}

async function test() {
  log.debug("Entering test().");
  const server = http.createServer(provider);
  await new Promise(function (resolve) {
    server.listen(0, "0.0.0.0", resolve);
  });
  PBASE = "http://" + K.HOST + ":" + server.address().port;
  try {
    SP = await K.realm("cac", "development", {
      "federation.outboundAllowHttp": "true",
      "federation.consumerProviders": "true" });
    await relationship(ONE, "google", { fedJwksUri: PBASE + "/google/jwks",
                                        fedPeer: PBASE + "/google" });
    await relationship(TWO, "discord",
                       { fedUserinfoUrl: PBASE + "/discord/me" });
    await connects();
    await recent();
  } finally {
    server.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 12);
