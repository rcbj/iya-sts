// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: gnap_flow.js
//
// ---------------------------------------------------------------------------
// WHAT THE GNAP JOBS SHARE BESIDES THE CLIENT: A THROWAWAY REALM, A PERSON WITH
// A REAL PASSWORD, A COOKIE-JAR BROWSER, AND THE REDIRECT GRANT DANCE.
//
// `gnap_client.js` is the independent client instance; this is the RESOURCE
// OWNER and the harness around both. It was the top third of
// `sts_gnap_core.js` until a second and third GNAP job needed the same sign-in
// and approval, and three copies of a function that reads a CSRF token out of a
// page are three places for a markup change to be half-fixed.
//
// Every refusal is read as its GNAP ERROR CODE (RFC 9635 section 3.6), never by
// its status alone, and every response a refusal arrives in must be `no-store`.
//
// THE RESOURCE SERVER, WITH `peer: true` (#586). The service's
// demonstration resource server (`/gnap/rs/resource`, `/gnap/rs/spend`) was
// development only since #585 and was deleted by #593, so a job that
// presents its tokens at a resource server asks for the TEST PEER's
// (tests/peer/peer_gnap.js): `h.RS`, `h.SPEND` and `h.DEMO` then name the
// peer's resource, spend operation and access type, and `h.usePeer()`, once
// the realm exists, configures a peer tenant for it and REGISTERS the peer
// there as an ordinary GNAP resource server — its key, its address, and the
// type declared with the spend limits — so a right of that type naming no
// location is audienced to the peer. `h.RS_TLS` is the same resource on the
// peer's TLS listener — the one a mutual-TLS proof is made on — and
// `h.peerCaPem`, once `usePeer()` has run, the anchor to verify that
// listener with. Without the option, or with no peer, `h.RS`, `h.SPEND`
// and `h.RS_TLS` are null: there is no resource server of the service's own
// to fall back to (#593), and `h.DEMO` is the peer's type, which no
// resource server in the realm declares until `usePeer()` — a grant for it
// is refused `invalid_request` (STS-GNAP-0904).
//
// It is a LOCAL HELPER (tests/protocol/MANIFEST.js), owned here. Its
// requires are `assert`, node's crypto, `gnap_client.js` and `test_peer.js`.
// ---------------------------------------------------------------------------

// The sign-in screen over `/authn-api` (#571).
const authnSignin = require("./authn_signin");
const ownPassword = require("./own_password");
const assert = require("assert");
const nodeCrypto = require("crypto");
const gnap = require("./gnap_client.js");
const testPeer = require("./test_peer.js");
const HttpStatus = require('../../common/http_status');

// The access type the peer's resource server serves, declared in the realm
// by the job (`usePeer()`); the peer's default, so a tenant configured
// without one agrees.
const PEER_TYPE = "urn:iya-sts:test-peer:resource";

// `options`: { base, realm, password, log, peer }. Answers the harness bound
// to them. An EMPTY realm is the DEFAULT realm (#497): the chain jobs leave
// their entries there, as the other protocols' chain jobs do, for the
// delegation picture. `realmBase` and `realmApi` are then the service's own.
// `peer` puts the resource server on the test peer (above).
function harness(options) {
  const base = options.base;
  const REALM = options.realm || "";
  const PASSWORD = options.password;
  const log = options.log;
  const api = base + "/admin-api";
  const realmBase = REALM ? base + "/realm/" + REALM : base;
  const realmApi = realmBase + "/admin-api";
  const GRANT = realmBase + "/gnap";
  const FINISH = "https://client.gnap.test/callback";
  const self = { base: base, api: api, realm: REALM, realmBase: realmBase,
                 realmApi: realmApi,
                 GRANT: GRANT, FINISH: FINISH, DEMO: PEER_TYPE, RS: null,
                 SPEND: null,
                 RS_TLS: null,
                 peerCaPem: null,
                 peer: null,
                 checks: 0 };
  // The peer's names are fixed NOW, before any request, because the jobs
  // copy `h.RS` and `h.DEMO` into constants at load. The URLs are built on
  // STS_TEST_PEER_URL — the address this runner dials and so the one its
  // signatures cover.
  const peerTenant = options.peer && testPeer.available()
    ? testPeer.tenantId("gnap-" + (REALM || "default")) : null;
  if (peerTenant) {
    const at = testPeer.url() + "/t/" + encodeURIComponent(peerTenant);
    self.RS = at + "/gnap/resource";
    self.SPEND = at + "/gnap/spend";
    self.RS_TLS = self.RS.replace(/^http:/, "https:");
  }
  const accessType = self.DEMO;

  // Every finish URI a key is registered with (2026-09-21). Product mode uses
  // only a registered one (STS-GNAP-0101), so a job finishing anywhere but
  // FINISH pushes the address here BEFORE that key's first request.
  self.finishUris = [FINISH];

  // THE REGISTRAR gnap_client.js asks before a key's first request
  // (2026-09-18): the key goes onto an application entry, in the realm the
  // request is addressed to, as `gnapKey` — which is how a request by value is
  // matched to its entry. One entry per key, named after its thumbprint-free
  // kid, created once.
  // One spelling of a key object — a JSON string or an object — so a key the
  // job registered and the key a client presents compare equal.
  function canonicalKey(key) {
    log.debug("Entering canonicalKey().");
    let value = key;
    if (typeof value === "string") {
      try {
        value = JSON.parse(value);
      } catch (e) {
        log.debug("Caught in canonicalKey(): " + ((e && e.message) || e));
        // Not JSON: compared as the string it is.
        log.debug("Leaving canonicalKey().");
        return value;
      }
    }
    const jwk = (value && value.jwk) || {};
    log.debug("Leaving canonicalKey().");
    return JSON.stringify([value && value.proof, jwk.kty, jwk.crv, jwk.x,
                           jwk.y, jwk.n, jwk.e, value && value.cert]);
  }

  const registered = new Set();
  // Keys a JOB registered itself, through /applications/create with a
  // gnapKey (self.apiPost notes them): those entries carry the identifier,
  // kind and finish URI the job asserts on, so the registrar must not file
  // the same key a second time under another name.
  const jobKeys = new Set();
  self.noteJobKey = function (body) {
    log.debug("Entering noteJobKey().");
    const key = body && body.fields && body.fields.gnapKey;
    if (key) {
      jobKeys.add(canonicalKey(key));
    }
    log.debug("Leaving noteJobKey().");
  };
  gnap.setRegistrar(async function (client, url, keyObject) {
    log.debug("Entering the GNAP registrar.");
    if (jobKeys.has(canonicalKey(keyObject))) {
      log.debug("Leaving the GNAP registrar. The job registered this key.");
      return;
    }
    const m = /\/realm\/([^/]+)\//.exec(new URL(url).pathname);
    const where = m ? base + "/realm/" + m[1] + "/admin-api" : api;
    const kid = (client.key && client.key.kid) ||
                nodeCrypto.randomBytes(6).toString("hex");
    const identifier = "gnap-key-" + kid;
    if (registered.has(where + " " + identifier)) {
      log.debug("Leaving the GNAP registrar. Already registered.");
      return;
    }
    await self.ok(where + "/applications/create", {
      identifier: identifier, name: "GNAP job key " + kid,
      protocols: ["gnap"],
      fields: { gnapKey: JSON.stringify(keyObject),
                gnapFinishUri: self.finishUris.slice() }
    }, "provisioned the GNAP key " + kid);
    registered.add(where + " " + identifier);
    log.debug("Leaving the GNAP registrar.");
  });

  self.check = function (what, fn) {
    log.debug("Entering check().");
    fn();
    self.checks += 1;
    log.info("  [ok] " + what);
    log.debug("Leaving check().");
  };

  self.apiPost = async function (url, body) {
    log.debug("Entering apiPost().");
    if (/\/applications\/create$/.test(url)) {
      self.noteJobKey(body);
    }
    const r = await fetch(url,
                          { method: "POST",
                                 headers:
                                   { "Content-Type": "application/json" },
                                 body: JSON.stringify(body) });
    const raw = await r.text();
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.debug("Caught in apiPost(): " + ((e && e.message) || e));
      // Not JSON: an HTML error page. `raw` carries it into the message.
      parsed = raw;
    }
    log.debug("Leaving apiPost().");
    return { status: r.status, body: parsed, raw: raw };
  };

  self.apiGet = async function (url) {
    log.debug("Entering apiGet().");
    const r = await fetch(url);
    const raw = await r.text();
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.debug("Caught in apiGet(): " + ((e && e.message) || e));
      // Not JSON; the caller asserts on `raw`.
      parsed = raw;
    }
    log.debug("Leaving apiGet().");
    return { status: r.status, body: parsed, raw: raw };
  };

  self.ok = async function (url, body, what) {
    log.debug("Entering ok().");
    const r = await self.apiPost(url, body);
    assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok !== false,
      what + ": " + url + " answered " + r.status + " " +
      String(r.raw).slice(0, 400));
    log.debug("Leaving ok().");
    return r.body;
  };

  self.setting = async function (key, value) {
    log.debug("Entering setting().");
    await self.ok(realmApi + "/config/set", { key: key, value: String(value) },
                  "set " + key);
    log.debug("Leaving setting().");
  };

  // A refusal read as the GNAP error CODE (section 3.6).
  self.refused = function (r, code, what) {
    log.debug("Entering refused().");
    const error = r.json && r.json.error;
    const got = error && typeof error === "object" ? error.code : error;
    assert.strictEqual(got, code, what + " should be refused " + code + "; " +
        "it answered " + r.status +
                       " " + String(r.text).slice(0, 400));
    assert.ok(r.headers["cache-control"] === "no-store", what + ": section 3 " +
        "requires no-store");
    log.debug("Leaving refused().");
    return r.json;
  };

  self.absolute = function (location) {
    log.debug("Entering absolute().");
    log.debug("Leaving absolute().");
    return /^https?:\/\//i.test(String(location || "")) ? String(location)
                                                         : base +
                                                             String(
                                                                 location ||
                                                                     "");
  };

  // A BROWSER: manual redirects and a cookie jar kept BY NAME, so every
  // assertion is about which page came back.
  self.browser = function () {
    log.debug("Entering browser().");
    const b = {
      jar: {},
      async go(method, url, form) {
        log.debug("Entering go().");
        const headers = {};
        const cookie = Object.keys(b.jar)
                             .map(function (k) { return k + "=" + b.jar[k]; })
                             .join("; ");
        if (cookie) {
          headers.cookie = cookie;
        }
        let body;
        if (form) {
          headers["Content-Type"] = "application/x-www-form-urlencoded";
          body = typeof form === "string" ? form :
                 new URLSearchParams(form).toString();
        }
        const r = await fetch(self.absolute(url),
                              { method: method, redirect: "manual",
                                                    headers: headers,
                                                    body: body });
        (r.headers.getSetCookie ? r.headers.getSetCookie() : []).forEach(
            function (one) {
          const pair = String(one).split(";")[0];
          const name = pair.split("=")[0];
          b.jar[name] = pair.slice(name.length + 1);
        });
        log.debug("Leaving go().");
        return { status: r.status, location: r.headers.get("location") || "",
                 text: await r.text() };
      },
      // A REQUEST TO `/gnap-api` (#578), as the interaction surface's page
      // sends it: JSON, the cookies, and — for an act — this service's
      // Origin and the view's CSRF token.
      async json(method, url, body, csrf) {
        log.debug("Entering json().");
        const headers = { accept: "application/json" };
        const cookie = Object.keys(b.jar)
                             .map(function (k) { return k + "=" + b.jar[k]; })
                             .join("; ");
        if (cookie) {
          headers.cookie = cookie;
        }
        if (method !== "GET") {
          headers["content-type"] = "application/json";
          headers.origin = new URL(self.absolute(url)).origin;
          headers["x-csrf-token"] = csrf || "";
        }
        const r = await fetch(self.absolute(url),
                              { method: method, redirect: "manual",
                                headers: headers,
                                body: method === "GET" ? undefined
                                                       : JSON.stringify(body) });
        (r.headers.getSetCookie ? r.headers.getSetCookie() : []).forEach(
            function (one) {
          const pair = String(one).split(";")[0];
          const name = pair.split("=")[0];
          b.jar[name] = pair.slice(name.length + 1);
        });
        const text = await r.text();
        let json = null;
        try {
          json = JSON.parse(text);
        } catch (e) {
          log.debug("Caught in json(): " + ((e && e.message) || e));
          // Not JSON: the caller reads the status and the text.
          json = null;
        }
        log.debug("Leaving json().");
        return { status: r.status, text: text, json: json };
      }
    };
    log.debug("Leaving browser().");
    return b;
  };

  // ===========================================================================
  // THE INTERACTION PAGES ARE A STATIC SURFACE (#578). `/gnap/approve/{id}`
  // answers a shell whose page the browser draws from
  // `GET /gnap-api/approve/{id}`, and the answer is `POST` there — JSON,
  // this service's Origin, `X-CSRF-Token` the view's `csrf`. A page that
  // only says something (a refusal, a decision made on the GET, a request
  // sent to its owner) is the shell carrying its view in `data-sts-state`.
  // The jobs read the VIEW where they read the page's markup, and an act's
  // answer as the 303 it replaced: `location` — the client's finish URI with
  // hash and interact_ref, or the page again — is `{ status: 303, location
  // }`; a view drawn in place is `{ status, json }`.
  // ===========================================================================
  self.stateOf = function (text) {
    log.debug("Entering stateOf().");
    const m = /data-sts-state="([^"]*)"/.exec(String(text || ""));
    if (!m) {
      log.debug("Leaving stateOf(). None.");
      return null;
    }
    const state = JSON.parse(m[1].replace(/&quot;/g, "\"")
      .replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
      .replace(/&amp;/g, "&"));
    log.debug("Leaving stateOf().");
    return state && state.view ? state.view : null;
  };

  // The approval page's operation on `/gnap-api`, under the same realm.
  self.apiOf = function (approve) {
    log.debug("Entering apiOf().");
    log.debug("Leaving apiOf().");
    return String(approve).replace("/gnap/approve/", "/gnap-api/approve/");
  };

  // The user code page (#578): its shell (which mints the arrival cookie),
  // its view (the CSRF token), and the code sent to `/gnap-api/code`. The
  // answer read as the form's was: the approval page as a 303, or a refusal.
  self.enterCode = async function (b, code) {
    log.debug("Entering enterCode().");
    await b.go("GET", realmBase + "/gnap/code");
    const view = await b.json("GET", realmBase + "/gnap-api/code");
    const r = await b.json("POST", realmBase + "/gnap-api/code",
                           { code: code }, view.json && view.json.csrf);
    log.debug("Leaving enterCode().");
    return self.asPage(r);
  };

  // An act's answer, read as the 303 or the page it replaced.
  self.asPage = function (r) {
    log.debug("Entering asPage().");
    const j = r.json || {};
    log.debug("Leaving asPage().");
    return j.location
      ? { status: HttpStatus.SEE_OTHER, location: String(j.location), text: r
        .text, json: j }
      : { status: r.status, location: "", text: r.text, json: j,
          view: j.view || null };
  };

  // From an interaction start URI, through sign-in, to the approval page.
  self.reachApproval = async function (b, startUrl, who) {
    log.debug("Entering reachApproval().");
    let r = await b.go("GET", startUrl);
    assert.ok(r.status === HttpStatus.SEE_OTHER &&
              /\/gnap\/approve\//.test(r.location),
      "an interaction start URI forwards to the approval page; got " +
      r.status + " " + r.location +
      " " + r.text.slice(0, 200));
    const approve = r.location;
    r = await b.go("GET", approve);
    if (r.status === HttpStatus.SEE_OTHER && /\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(r.location)) {
      // THE SCREEN OVER `/authn-api` (#571), through the one helper, with
      // this browser's cookies kept in its jar.
      const signedIn = await authnSignin.submit(realmBase, r.location,
        { action: "login", username: who, password: PASSWORD },
        { cookie: Object.keys(b.jar).map(function (k) {
          return k + "=" + b.jar[k];
        }).join("; ") });
      signedIn.setCookies.forEach(function (one) {
        const pair = String(one).split(";")[0];
        const name = pair.split("=")[0];
        b.jar[name] = pair.slice(name.length + 1);
      });
      assert.ok(signedIn.next === "redirect",
                "the sign-in answers where to go back to; got " +
                signedIn.status + " " + JSON.stringify(signedIn.json));
      r = await b.go("GET", signedIn.location);
    }
    // THE PAGE'S VIEW (#578): where the GET answered the shell with
    // nothing in it, the page is drawn from `/gnap-api`; where it carried a
    // view, that is the page.
    const state = r.status === HttpStatus.OK || r
      .status === HttpStatus.BAD_REQUEST
      ? self.stateOf(r.text) : null;
    let view = state;
    let csrf = "";
    if (r.status === HttpStatus.OK && !state) {
      const asked = await b.json("GET", self.apiOf(approve));
      view = (asked.json && asked.json.view) || null;
      csrf = (asked.json && asked.json.csrf) || "";
      r.api = asked;
    }
    r.view = view;
    log.debug("Leaving reachApproval().");
    return { approve: approve, page: r, view: view, csrf: csrf };
  };

  // Tick every right and answer — over `/gnap-api` since #578, as the page
  // sends it. An approval REMEMBERED from an earlier grant (the consent
  // register) skips the page and goes straight to the finish. `extra` is
  // more of the act's body: a lowered limit (`lim_t<k>r<r>_<member>`).
  self.answer = async function (b, approval, action, untick, extra) {
    log.debug("Entering answer().");
    const page = approval.page;
    const view = approval.view;
    if (action === "allow" &&
        ((page.status === HttpStatus.SEE_OTHER && /hash=/.test(page
          .location)) ||
         (page.status === HttpStatus.OK && view && view.kind === "done" &&
          view.approved))) {
      log.debug("Leaving answer().");
      return page;
    }
    assert.ok(page.status === HttpStatus.OK && view && view.kind === "approve",
      "the approval page is drawn; got " + page.status + " " +
      JSON.stringify(view || page.text.slice(0, 300)));
    const rights = [];
    (view.tokens || []).forEach(function (token) {
      (token.rights || []).forEach(function (one) {
        if (!untick || untick.indexOf(one.field) < 0) {
          rights.push(one.field);
        }
      });
    });
    const body = Object.assign({ action: action, right: rights },
                               view.subject ? { subject: "yes" } : {},
                               action === "allow" ? { shown: view.shown } : {},
                               extra || {});
    const r = await b.json("POST", self.apiOf(approval.approve), body,
                           approval.csrf);
    log.debug("Leaving answer().");
    return self.asPage(r);
  };

  // A right's text on the approval page, as its renderer draws it: the
  // type or reference, then its dimensions (`web_gnap_interact_views.ts`).
  self.rightsText = function (view) {
    log.debug("Entering rightsText().");
    const out = [];
    ((view && view.tokens) || []).forEach(function (token) {
      (token.rights || []).forEach(function (one) {
        const r = one.right || {};
        out.push(r.reference !== undefined ? String(r.reference)
          : String(r.type) + " " + (r.dimensions || []).map(function (d) {
            return d.name + ": " + d.values.join(", ");
          }).join("; ") + (r.identifier ? "; identifier: " + r.identifier
                                        : ""));
      });
    });
    ((view && view.narrowed) || []).forEach(function (one) {
      out.push(String(one.type) + ": " + (one.changes || []).map(
        function (c) {
          return c.dimension + " " + (c.values || []).join(", ");
        }).join("; "));
    });
    log.debug("Leaving rightsText().");
    return out.join("\n");
  };

  self.finishParams = function (location, response) {
    log.debug("Entering finishParams().");
    assert.ok(/^https?:\/\//.test(String(location || "")),
      "the approval should redirect to the client's finish URI; got " +
      (response ? response.status + " " + String(response.text).slice(0, 600) :
       String(location)));
    const u = new URL(location);
    log.debug("Leaving finishParams().");
    return { hash: u.searchParams.get("hash"),
             ref: u.searchParams.get("interact_ref") };
  };

  self.readAccess = function (action) {
    log.debug("Entering readAccess().");
    log.debug("Leaving readAccess().");
    return [{ type: accessType, actions: [action || "read", "write"] }];
  };

  // A grant request from `client` with the usual interaction.
  self.grantBody = function (client, extra, displayName) {
    log.debug("Entering grantBody().");
    log.debug("Leaving grantBody().");
    return Object.assign({
      access_token: { access: self.readAccess() },
      client: { key: client.keyObject(),
                display: { name: displayName || "GNAP " +
          "job",
                                                    uri: "https://client.gnap.test/" } },
      interact: { start: ["redirect"],
                  finish: { method: "redirect", uri: FINISH, nonce: "n-" +
                  nodeCrypto.randomBytes(8).toString("hex") } }
    }, extra || {});
  };

  // The whole redirect / redirect-finish dance, returning the released
  // response.
  self.redirectGrant = async function (client, who, extra, opts) {
    log.debug("Entering redirectGrant().");
    const body = self.grantBody(client, extra);
    const url = (opts && opts.grant) || GRANT;
    let r = await client.send("POST", url, { json: body });
    assert.strictEqual(r.status, HttpStatus.OK,
                       "the grant request is accepted: " +
                       r.text.slice(0, 400));
    const pending = r.json;
    const b = (opts && opts.browser) || self.browser();
    const approval = await self.reachApproval(b, pending.interact.redirect,
                                              who);
    r = await self.answer(b, approval, "allow");
    const finished = self.finishParams(r.location, r);
    const expected = gnap.interactionHash(body.interact.finish.nonce,
                                          pending.interact.finish,
                                          finished.ref, url);
    assert.strictEqual(finished.hash, expected, "the interaction hash " +
                                                "(section 4.2.3) verifies");
    r = await client.send("POST", pending.continue.uri,
                          { token: pending.continue.access_token.value,
                                                          json: {
                                                            interact_ref:
                                                              finished.ref } });
    // SECTION 5's WAIT, honoured (#497): a realm that has not set
    // `gnap.continueWaitS` to 0 — the default realm a chain job uses, whose
    // settings are not a job's to change — answers too_fast to a client
    // that continues early, with the `wait` it asked for. The client waits
    // and continues once more, as section 5 says it should.
    const early = r.json && r.json.error &&
      (r.json.error.code || r.json.error) === "too_fast";
    if (early) {
      const wait = Number((r.json.continue || {}).wait ||
                          pending.continue.wait || 5);
      log.info("the continuation was too fast; waiting " + wait + " s " +
               "(RFC 9635 section 5)");
      await new Promise(function (resolve) {
        setTimeout(resolve, wait * 1000 + 250);
      });
      const again = r.json.continue || pending.continue;
      r = await client.send("POST", again.uri,
                            { token: again.access_token.value,
                              json: { interact_ref: finished.ref } });
    }
    assert.strictEqual(r.status, HttpStatus.OK,
                       "the continuation releases the grant: " +
                       r.text.slice(0, 400));
    log.debug("Leaving redirectGrant().");
    return { pending: pending, released: r.json, browser: b, body: body,
             interactRef: finished.ref };
  };

  self.ensurePerson = async function (who) {
    log.debug("Entering ensurePerson().");
    // Temporary, then the person's own (#2160, `own_password.js`).
    const r = await self.apiPost(realmApi + "/users/create", {
      username: who, invent: false, credential: "password",
      password: ownPassword.temporaryFor(PASSWORD),
      attributes: { cn: "GNAP " + who, sn: who, givenName: "GNAP",
                    displayName: "GNAP " + who,
                    mail: who + "@gnap.test" } });
    assert.ok(r.status === HttpStatus.OK && r.body.ok,
              "created " + who + ": " + r.raw.slice(0, 300));
    await ownPassword.ownPassword(realmBase, who, PASSWORD,
      function (one, value) {
        return self.apiPost(realmApi + "/users/set-password",
                            { user: one, password: value });
      });
    log.debug("Leaving ensurePerson().");
  };

  // A PERSON'S SUBJECT, as every token issued to them carries it
  // (2026-09-14): `urn:uuid:<entryUUID>`, read off `GET /admin-api/users` in
  // this realm. It is not derivable from the name any more, so a job asserting
  // `sub` asks the service rather than building the string.
  self.subjectOf = async function (who) {
    log.debug("Entering subjectOf().");
    const r = await self.apiGet(realmApi + "/users?user=" +
                                encodeURIComponent(who));
    const subject = r.body && typeof r.body === "object" ? r.body.subject : "";
    assert.ok(/^urn:uuid:[0-9a-f-]{36}$/.test(String(subject || "")),
              "the subject of " + who + " from /admin-api/users: " +
              String(r.raw).slice(0, 200));
    log.debug("Leaving subjectOf().");
    return subject;
  };

  // THE PEER, REGISTERED IN A REALM (#586): a tenant configured for
  // `realmBaseOf`, and a GNAP resource-server application in that realm
  // with the tenant's key and address, declaring the peer's type with the
  // spend limits. Answers the tenant's view. `usePeer()` is
  // this harness's realm, under the names fixed above; `peerFor(base, api)`
  // is any other — the default realm, to show it is another authorization
  // server.
  const registerPeer = async function (tenantName, realmBaseOf, realmApiOf) {
    log.debug("Entering registerPeer(). " + tenantName);
    const view = await testPeer.tenant(tenantName, realmBaseOf, base,
                                       { gnap: { type: PEER_TYPE } });
    const identifier = "gnap-peer-rs-" + tenantName;
    await self.ok(realmApiOf + "/applications/create", {
      identifier: identifier, kind: "gnap-resource-server",
      name: "Test peer resource server " + tenantName,
      protocols: ["gnap", "oauth2"],
      fields: testPeer.gnapResourceServerFields(view)
    }, "registered the test peer's resource server " + identifier);
    await self.ok(realmApiOf + "/applications/set-access-type", {
      application: identifier, type: PEER_TYPE, actions: view.gnap.actions,
      limits: testPeer.SPEND_LIMITS }, "declared " + PEER_TYPE + " on " +
      identifier);
    log.debug("Leaving registerPeer().");
    return Object.assign({ identifier: identifier }, view);
  };
  self.usePeer = async function () {
    log.debug("Entering usePeer().");
    assert.ok(peerTenant, "this job's resource server is the test peer, " +
      "and there is none: " + testPeer.skipReason("the GNAP resource " +
      "server"));
    self.peer = await registerPeer(peerTenant, realmBase, realmApi);
    self.peerCaPem = self.peer.caPem;
    log.debug("Leaving usePeer().");
    return self.peer;
  };
  self.peerFor = async function (otherBase, otherApi) {
    log.debug("Entering peerFor().");
    const view = await registerPeer(testPeer.tenantId("gnap-other"),
                                    otherBase, otherApi);
    log.debug("Leaving peerFor().");
    return Object.assign({ RS: testPeer.url() + "/t/" +
                               encodeURIComponent(view.tenant) +
                               "/gnap/resource" }, view);
  };

  self.createRealm = async function (name) {
    log.debug("Entering createRealm().");
    await self.ok(api + "/realms/create", { id: REALM,
                                            domain: REALM + ".example.net",
                                            name: name },
                  "created " +
        "the realm");
    log.debug("Leaving createRealm().");
  };

  return self;
}

module.exports = { harness: harness };
