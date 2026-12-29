// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: vc_wire_kit.js
//
// ===========================================================================
// WHAT THE OPENID4VC JOBS OF #444 SHARE: A WALLET THAT KNOWS ONLY THE WIRE.
//
// A HELPER AND NOT A JOB, over `oauth_wire_kit.js` (the realm, the requests,
// the browser and the audit counts are its) and `wallet_signin.js` (the
// wallet pages' protocol). `K.realmWithWallet()` makes a throwaway realm with
// a relying party `RP`, a public wallet client `WALLET` and people; a person
// gets credentials through the authorization code flow (`tokenFor()`,
// `issue()`); `ask()` starts a wallet sign-in a relying party's authorization
// request waits on; `present()` and `respond()` are the wallet's answer; and
// `complete()` is the browser going on, down to the ID Token.
//
// THE WALLET IS INDEPENDENT: every key, signature and digest is made with
// node's own `crypto`.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const urls = require("./url_match.js");
const registry = require("./sts_applications.js");
const authnSignin = require("./authn_signin.js");
const walletSignin = require("./wallet_signin.js");
const oauthKit = require("./oauth_wire_kit.js");
const HttpStatus = require('../../common/http_status');

const PASSWORD = "Correct-Horse-9!battery";
const SD_JWT = "IdentityCredential";
const CONFIG_FOR = { "dc+sd-jwt": SD_JWT,
                     "jwt_vc_json": "IdentityCredentialJwtVcJson",
                     "ldp_vc": "IdentityCredentialLdpVc",
                     "mso_mdoc": "IdentityCredentialMdoc" };
const RP = "vc-rp";
const WALLET = "vc-wallet";
const SECRET = "vc-rp-Secret-" + nodeCrypto.randomBytes(12).toString("hex");
const RP_REDIRECT = "https://vc-rp.example.test/callback";
const WALLET_REDIRECT = "https://vc-wallet.example.test/callback";
const DC_PROTOCOL = "openid4vp-v1-signed";

function vcKit(name) {
  const K = oauthKit.kit(name);
  const log = K.log;
  log.debug("Entering vcKit(). " + name);

  function now() {
    log.debug("Entering now().");
    log.debug("Leaving now().");
    return Math.floor(Date.now() / 1000);
  }

  // A browser: `oauth_wire_kit.js`'s jar, with the two members
  // `wallet_signin.js` asks of one.
  function browser() {
    log.debug("Entering browser().");
    const b = K.browser();
    b.header = function () {
      log.debug("Entering header().");
      log.debug("Leaving header().");
      return Object.keys(b.jar).map(function (one) {
        return one + "=" + b.jar[one];
      }).join("; ");
    };
    b.take = function (response) {
      log.debug("Entering take().");
      const lines = response.headers.getSetCookie();
      K.keep(b.jar, lines);
      log.debug("Leaving take().");
      return lines;
    };
    log.debug("Leaving browser().");
    return b;
  }

  // A holder's key: ES256, its public JWK with no other member.
  function holderKey() {
    log.debug("Entering holderKey().");
    const pair = nodeCrypto.generateKeyPairSync("ec",
                                                { namedCurve: "P-256" });
    log.debug("Leaving holderKey().");
    return { alg: "ES256", privateKey: pair.privateKey,
             jwk: pair.publicKey.export({ format: "jwk" }) };
  }

  // A JWS by a holder's key, or by a key with a `sign` of its own.
  function signed(header, claims, key) {
    log.debug("Entering signed().");
    if (typeof key.sign === "function") {
      const input = K.b64u(Object.assign({ alg: key.alg }, header)) + "." +
                    K.b64u(claims);
      log.debug("Leaving signed(). By the key's own.");
      return input + "." + Buffer.from(key.sign(Buffer.from(input)))
        .toString("base64url");
    }
    log.debug("Leaving signed().");
    return K.jws(key.alg, header, claims, key);
  }

  async function api(id, path, body, what) {
    log.debug("Entering api(). " + path);
    const r = await K.ok(K.rb(id) + "/admin-api" + path, body, what);
    log.debug("Leaving api().");
    return r;
  }

  async function read(id, path) {
    log.debug("Entering read(). " + path);
    const r = await K.send(K.rb(id) + "/admin-api" + path);
    assert.strictEqual(r.status, HttpStatus.OK, path + ": " + K.shown(r));
    log.debug("Leaving read().");
    return r.json;
  }

  async function metadata(id) {
    log.debug("Entering metadata().");
    const r = await K.send(K.rb(id) +
                           "/.well-known/openid-credential-issuer");
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    log.debug("Leaving metadata().");
    return r.json;
  }

  // The realm, its two clients and `people`; `o.formats` are the formats a
  // sign-in asks in, `o.settings` further settings by key.
  async function realmWithWallet(prefix, mode, people, o) {
    log.debug("Entering realmWithWallet(). " + prefix);
    const opts = o || {};
    const id = await K.realm(prefix, mode);
    const settings = Object.assign({ "oid4vp.signIn": true,
      "oid4vp.signInFormats": opts.formats || "dc+sd-jwt,jwt_vc_json",
      // One session a browser, so the address a sign-in goes on to is the
      // request's own.
      "authn.multipleAccounts": false }, opts.settings || {});
    for (const key of Object.keys(settings)) {
      await K.set(id, key, settings[key]);
    }
    const configs = (await metadata(id)).credential_configurations_supported;
    const scopes = Object.keys(configs).map(function (one) {
      return configs[one].scope;
    }).filter(function (one, at, all) {
      return one && all.indexOf(one) === at;
    });
    await K.app(id, RP, { oauthClientId: RP, oauthClientSecret: SECRET,
      oauthGrantType: ["authorization_code"],
      oauthTokenEndpointAuthMethod: "client_secret_basic",
      oauthRedirectUri: [RP_REDIRECT], oauthResponseType: ["code"],
      oauthScope: ["openid"], oauthAllowedScope: ["openid"] });
    await K.app(id, WALLET, { oauthClientId: WALLET,
      oauthGrantType: ["authorization_code"],
      oauthTokenEndpointAuthMethod: "none", oauthConfidential: "FALSE",
      oauthRedirectUri: [WALLET_REDIRECT], oauthResponseType: ["code"],
      oauthScope: scopes, oauthAllowedScope: scopes },
                { protocols: ["oauth2", "oid4vci"] });
    for (const one of people) {
      await K.person(id, one, PASSWORD);
    }
    log.debug("Leaving realmWithWallet(). " + id);
    return id;
  }

  // An access token for every credential scope, the person signed in at the
  // wallet's own request.
  async function tokenFor(id, username) {
    log.debug("Entering tokenFor(). " + username);
    const configs = (await metadata(id)).credential_configurations_supported;
    const scope = Object.keys(configs).map(function (one) {
      return configs[one].scope;
    }).filter(function (one, at, all) {
      return one && all.indexOf(one) === at;
    }).join(" ");
    const got = await registry.authorizationCode(K.rb(id), {
      clientId: WALLET, redirectUri: WALLET_REDIRECT, username: username,
      password: PASSWORD, scope: scope });
    const r = await K.send(K.rb(id) + "/oauth2/token", { form: {
      grant_type: "authorization_code", code: got.code,
      redirect_uri: WALLET_REDIRECT, client_id: WALLET,
      code_verifier: got.verifier } });
    assert.ok(r.json && r.json.access_token, "a wallet's token: " +
              K.shown(r));
    log.debug("Leaving tokenFor().");
    return { token: r.json.access_token, cookie: got.cookie,
             sub: K.decode(r.json.access_token).payload.sub };
  }

  // A Credential Request. `o.format` or `o.configId`; `o.keys` for a batch;
  // `o.attestation(nonce)` a key attestation, in the proof's header or, with
  // `o.proofType` `attestation`, as the proof; `o.header` further header
  // members.
  async function issue(id, token, key, o) {
    log.debug("Entering issue().");
    const opts = o || {};
    const nonce = (await K.send(K.rb(id) + "/oid4vci/nonce",
                                { form: {} })).json.c_nonce;
    let proofs;
    if (opts.proofType === "attestation") {
      proofs = { attestation: [opts.attestation(nonce)] };
    } else {
      proofs = { jwt: (opts.keys || [key]).map(function (one) {
        const header = Object.assign({ typ: "openid4vci-proof+jwt",
                                       jwk: one.jwk }, opts.header || {});
        if (opts.attestation) {
          header.key_attestation = opts.attestation(nonce);
        }
        return signed(header, { iss: WALLET, aud: K.rb(id), iat: now(),
                                nonce: nonce }, one);
      }) };
    }
    const r = await K.send(K.rb(id) + "/oid4vci/credential", {
      headers: { authorization: "Bearer " + token },
      json: { credential_configuration_id: opts.configId ||
                CONFIG_FOR[opts.format || "dc+sd-jwt"], proofs: proofs } });
    const credentials = ((r.json && r.json.credentials) || [])
      .map(function (one) {
        return one.credential;
      });
    log.debug("Leaving issue(). " + r.status);
    return { answer: r, credentials: credentials,
             credential: credentials[0] || null };
  }

  // A person's credential, issued and asserted: { credential, key }.
  async function held(id, token, o) {
    log.debug("Entering held().");
    const key = (o && o.key) || holderKey();
    const got = await issue(id, token, key, o);
    assert.ok(got.credential, "a credential: " + K.shown(got.answer));
    log.debug("Leaving held().");
    return { credential: got.credential, key: key,
             format: (o && o.format) || "dc+sd-jwt" };
  }

  // An authorization request of the relying party's by `b`: the pending
  // sign-in's id, and the PKCE verifier its code is redeemed with.
  async function waiting(id, b, extra) {
    log.debug("Entering waiting().");
    const pair = K.pkce();
    const r = await b.go(K.rb(id) + "/oauth2/authorize?" +
      new URLSearchParams(Object.assign({ response_type: "code",
        client_id: RP, redirect_uri: RP_REDIRECT, scope: "openid",
        state: "s-" + K.rand(), nonce: "n-" + K.rand(),
        code_challenge: pair.challenge, code_challenge_method: "S256" },
                                        extra || {})).toString());
    log.debug("Leaving waiting(). " + r.status);
    return { first: r, authn: authnSignin.pendingIdOf(r.location),
             verifier: pair.verifier };
  }

  // A wallet sign-in started in `b` for a waiting request (`o.query` for a
  // second factor's step): `wallet_signin.js`'s `start()` with the decoded
  // Request Object (`ro`) and the Digital Credentials API's (`dc`).
  async function ask(id, b, o) {
    log.debug("Entering ask().");
    const opts = o || {};
    const request = opts.request || (opts.query ? null
      : await waiting(id, b, opts.extra));
    const s = await walletSignin.start(K.rb(id), b, opts.query ||
                                       { authn: request.authn });
    s.request = request;
    if (s.requestUri) {
      const got = await K.send(s.requestUri);
      s.ro = (K.decode(got.text) || {}).payload;
    }
    const dc = s.view && s.view.dcRequest;
    s.dc = dc ? (K.decode(dc.data.request) || {}).payload : null;
    log.debug("Leaving ask(). " + s.door.status);
    return s;
  }

  // The presentation of `held` for `nonce` and `aud`. `o.key` signs in place
  // of the holder's, and `o.noProof` leaves the holder's proof out.
  function present(one, nonce, aud, o) {
    log.debug("Entering present(). " + one.format);
    const opts = o || {};
    const key = opts.key || one.key;
    let out;
    if (one.format === "jwt_vc_json") {
      out = signed({ typ: "JWT" }, { iss: "urn:example:holder", aud: aud,
        nonce: nonce, iat: now(),
        vp: { "@context": ["https://www.w3.org/2018/credentials/v1"],
              type: ["VerifiablePresentation"],
              verifiableCredential: [one.credential] } }, key);
    } else {
      out = String(one.credential).split("~")[0] + "~";
      if (!opts.noProof) {
        out += signed({ typ: "kb+jwt" }, { iat: now(), nonce: nonce, aud: aud,
          sd_hash: nodeCrypto.createHash("sha256").update(out)
            .digest("base64url") }, key);
      }
    }
    log.debug("Leaving present().");
    return out;
  }

  function vpToken(request, format, presentation) {
    log.debug("Entering vpToken().");
    const query = request.dcql_query.credentials.find(function (one) {
      return one.format === format;
    });
    assert.ok(query, "the request asks for no " + format);
    const out = {};
    out[query.id] = [presentation];
    log.debug("Leaving vpToken().");
    return out;
  }

  // The wallet's `direct_post`. `o` as present()'s, with `nonce` and `aud`
  // in place of the request's.
  async function respond(s, one, o) {
    log.debug("Entering respond().");
    const opts = o || {};
    const token = vpToken(s.ro, one.format, present(one,
      opts.nonce || s.ro.nonce, opts.aud || s.ro.client_id, opts));
    const r = await K.send(s.ro.response_uri, { form:
      walletSignin.answerForm(s.ro, { state: s.ro.state,
                                      vp_token: JSON.stringify(token) }) });
    log.debug("Leaving respond(). " + r.status);
    return r;
  }

  // The answer of the browser's own API, as the wait page sends it.
  // `o.encrypt` false sends it in the clear; `o.protocol`, `o.origin` and
  // `o.empty` as the refusals want them; `o.keyAlg` the offered key.
  function answerDc(id, b, s, one, o) {
    log.debug("Entering answerDc().");
    const opts = o || {};
    if (opts.empty) {
      log.debug("Leaving answerDc(). Empty.");
      return walletSignin.answerDcApi(K.rb(id), b, s, "", opts);
    }
    const payload = { vp_token: vpToken(s.dc, one.format, present(one,
      s.dc.nonce, opts.aud || "origin:" + new URL(K.base).origin, opts)) };
    const keys = ((s.dc.client_metadata || {}).jwks || {}).keys || [];
    const key = keys.find(function (candidate) {
      return candidate.alg === "ECDH-ES";
    });
    const data = s.dc.response_mode === "dc_api.jwt" && opts.encrypt !== false
      ? { response: walletSignin.encryptEcdhEs(JSON.stringify(payload), key) }
      : payload;
    log.debug("Leaving answerDc().");
    return walletSignin.answerDcApi(K.rb(id), b, s, JSON.stringify({
      protocol: opts.protocol || DC_PROTOCOL, data: data }), opts);
  }

  function collect(id, b, s, o) {
    log.debug("Entering collect().");
    log.debug("Leaving collect().");
    return walletSignin.collect(K.rb(id), b, s, o);
  }

  // A VERIFICATION AN ADMINISTRATOR STARTS, asking for `format` and signing
  // nobody in: its Request Object, or the refusal's answer. `o` are further
  // members of the start.
  async function verification(id, format, o) {
    log.debug("Entering verification().");
    const started = await K.send(K.rb(id) +
      "/admin-api/verifications/start", { json: Object.assign({
      by: "reference", format: format }, o || {}) });
    if (!started.json || !started.json.walletUrl) {
      log.debug("Leaving verification(). Not started.");
      return { started: started, ro: null };
    }
    const at = new URL(started.json.walletUrl).searchParams
      .get("request_uri");
    const got = await K.send(at);
    log.debug("Leaving verification().");
    return { started: started, jws: got.text,
             ro: (K.decode(got.text) || {}).payload };
  }

  // `one` presented to such a verification: the Response Endpoint's answer.
  async function verified(id, one, o) {
    log.debug("Entering verified().");
    const s = await verification(id, one.format);
    assert.ok(s.ro, "a verification: " + K.shown(s.started));
    log.debug("Leaving verified().");
    return respond(s, one, o);
  }

  // Whom the browser is signed in as at the relying party: the redirects
  // from `location` followed to the code, and the ID Token's claims.
  async function complete(id, b, location, verifier) {
    log.debug("Entering complete().");
    let at = location || "";
    for (let hops = 0; hops < 8 && at &&
                       !urls.isAt(at, RP_REDIRECT); hops += 1) {
      const r = await b.go(at);
      at = r.location ? new URL(r.location, K.base).toString() : "";
    }
    const code = at ? new URL(at).searchParams.get("code") : null;
    if (!code) {
      log.debug("Leaving complete(). No code.");
      return null;
    }
    const r = await K.send(K.rb(id) + "/oauth2/token", {
      headers: { authorization: K.basic(RP, SECRET) },
      form: { grant_type: "authorization_code", code: code,
              redirect_uri: RP_REDIRECT, code_verifier: verifier } });
    assert.ok(r.json && r.json.id_token, "an ID Token: " + K.shown(r));
    log.debug("Leaving complete().");
    return K.decode(r.json.id_token).payload;
  }

  // One whole sign-in: started, answered, collected, completed. Answers
  // { b, s, wallet, page, who } with `who` the ID Token's claims or null.
  async function signInWith(id, one, o) {
    log.debug("Entering signInWith().");
    const opts = o || {};
    const b = opts.browser || browser();
    const s = await ask(id, b, opts);
    assert.strictEqual(s.door.status, HttpStatus.SEE_OTHER,
                       "the wallet door: " + K.shown(s.door));
    const wallet = await respond(s, one, opts);
    const page = await collect(id, b, wallet.json && wallet.json.redirect_uri
      ? wallet.json.redirect_uri : s);
    const step = page.answer && page.answer.json &&
                 page.answer.json.next === "mfa";
    const who = page.status === HttpStatus.SEE_OTHER && !step && s.request
      ? await complete(id, b, page.location, s.request.verifier) : null;
    log.debug("Leaving signInWith(). " + page.status);
    return { b: b, s: s, wallet: wallet, page: page, who: who };
  }

  // A sign-in refused under `code` (or under one of a list): nobody is
  // signed in, and one audit row or more carries the code.
  async function refusedWith(id, code, one, o) {
    log.debug("Entering refusedWith(). " + code);
    const codes = [].concat(code);
    const before = [];
    for (const each of codes) {
      before.push(await K.codeCount(id, each));
    }
    const got = await signInWith(id, one, o);
    assert.strictEqual(got.page.status, HttpStatus.FORBIDDEN,
                       K.shown(got.page));
    assert.strictEqual(got.who, null);
    let rose = false;
    for (let i = 0; i < 20 && !rose; i += 1) {
      for (let at = 0; at < codes.length && !rose; at += 1) {
        rose = await K.codeCount(id, codes[at]) > before[at];
      }
      if (!rose) {
        await K.sleep(150);
      }
    }
    assert.ok(rose, "no row carries " + codes.join(" or ") + ": " +
              K.shown(got.page));
    log.debug("Leaving refusedWith().");
    return got;
  }

  log.debug("Leaving vcKit().");
  return Object.assign({}, K, { now: now, browser: browser,
    holderKey: holderKey,
    signed: signed, api: api, read: read, metadata: metadata,
    realmWithWallet: realmWithWallet, tokenFor: tokenFor, issue: issue,
    held: held, waiting: waiting, ask: ask, present: present,
    vpToken: vpToken, respond: respond, answerDc: answerDc, collect: collect,
    verification: verification, verified: verified,
    complete: complete, signInWith: signInWith, refusedWith: refusedWith,
    PASSWORD: PASSWORD, RP: RP, WALLET: WALLET, RP_REDIRECT: RP_REDIRECT,
    CONFIG_FOR: CONFIG_FOR });
}

module.exports = { vcKit: vcKit };
