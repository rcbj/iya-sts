// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: console_signin.js
//
// ===========================================================================
// SIGNING IN AS THE STATIC ADMIN CONSOLE, OVER HTTP, AND ASKING WHAT ITS
// PAGES ASK (#446, 2026-10-05).
//
// **THIS IS A HELPER AND NOT A JOB**, and it is OURS: it was copied from the
// parent project on 2026-09-06 and has been written here since (it is in
// `MANIFEST.js`'s LOCAL_HELPERS). It has no assertions of its own beyond the
// ones that say the flow did not happen.
//
// ---------------------------------------------------------------------------
// WHAT CHANGED AT THE CUTOVER, AND SO WHAT THIS DOES.
//
// The console was a relying party that kept a session cookie, and a job read
// a page with that cookie and `?format=json`. Since #446 the console is a
// static page: every `/admin/*` path answers the same document, and the page
// signs in IN THE BROWSER as the public client `sts-admin-console` — the
// code flow with PKCE S256, `resource` the realm's `/admin-api`, a token
// that is always DPoP-bound — and draws each page from its `/admin-api`
// operation's answer. So a job signs in the same way and asks the same
// operations:
//
//   GET  /oauth2/authorize?…code_challenge…     -> 302 /authn/login?authn=…
//   the sign-in screen, over /authn-api (#571)  -> back to authorize
//   GET  /oauth2/authorize                      -> 302 /admin/callback?code=…
//   POST /oauth2/token (DPoP)                   -> a DPoP-bound access token
//
// The callback itself is not fetched: it is the console's own page, and what
// it does with the code — the token request — is done here.
//
// **THE CLIENT IT ANSWERS** reaches a console path through the operation
// that MIRRORS it, read off the index `GET /admin-api` answers (every
// operation names the console control it mirrors — rule 7), the way the
// console's runtime does (`admin-ui/web_forms.ts`):
//
//   * `page(path, query)` — the operation a page is drawn from, asked with
//     the page's query: what `?format=json` used to answer.
//   * `draw(path, query)` — that answer drawn by the console's own
//     renderers (`admin-ui/console.bundle.js`), for a job that reads a page.
//   * `act(path, fields)` — the POST operation the form at `path` with this
//     `action` is, sent its fields as JSON.
//   * `api(method, path, body)` — any `/admin-api` path, as the console.
//   * `raw(method, path, bytes, contentType)` — bytes as the body, as the
//     console sends a file to an operation that takes one.
//   * `refresh()` — the refresh grant with the same DPoP key, as the
//     console renews; `token` and `refreshToken` are the current pair.
//   * `get(url)` — a console URL as the jobs wrote one before the cutover,
//     answered `{ status, body, text }`: `body` what `?format=json` was,
//     `text` the page drawn.
//
// Each request carries a fresh DPoP proof with `ath`, and a `use_dpop_nonce`
// refusal is retried once with the server's nonce (RFC 9449 section 8).
//
// **IT KEEPS EVERY COOKIE, BY NAME**, for the sign-on session the walk sets
// (`sts_session`); `client.cookie` is that header, for a job that also needs
// the person's browser session.
// ===========================================================================

const assert = require("assert");
// The sign-in screen over `/authn-api` (#571).
const authnSignin = require("./authn_signin");
const ownPassword = require("./own_password");

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'console_signin',
  level: process.env.LOG_LEVEL || 'info' });
// Not common/http_status: this file also runs where only that module's
// .ts exists (a checkout on the host or a CI runner, /repo inside a
// container, or an image built from its own directory alone), and node
// cannot load it there. The values are that class's.
const HttpStatus = { OK: 200, FOUND: 302, SEE_OTHER: 303, BAD_REQUEST: 400,
  UNAUTHORIZED: 401, FORBIDDEN: 403 };

// The jar, and the two things a caller does with it.
function jar() {
  log.debug("Entering jar().");
  const held = {};
  log.debug("Leaving jar().");
  return {
    keep: function (response) {
      log.debug("Entering keep().");
      const set = response.headers.getSetCookie
        ? response.headers.getSetCookie() : [];
      set.forEach(function (one) {
        const pair = String(one).split(";")[0];
        const name = pair.split("=")[0];
        const value = pair.slice(name.length + 1);
        // An empty value is a cookie being CLEARED — what a sign-out sends —
        // and it has to remove the entry rather than store an empty one, or
        // the jar goes on presenting a name with nothing after it.
        if (value === "") {
          delete held[name];
        } else {
          held[name] = value;
        }
      });
      log.debug("Leaving keep().");
    },
    header: function () {
      log.debug("Entering header().");
      log.debug("Leaving header().");
      return Object.keys(held).map(function (k) {
        return k + "=" + held[k];
      }).join("; ");
    },
    names: function () {
      log.debug("Entering names().");
      log.debug("Leaving names().");
      return Object.keys(held);
    },
    get: function (name) {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      return held[name] || "";
    }
  };
}

// ---------------------------------------------------------------------------
// THE PERSON WHO SIGNS IN IS CREATED FIRST, WITH A PASSWORD AND THE ATTRIBUTES
// A REAL ACCOUNT CARRIES (2026-09-12).
//
// This walk used to type a name nobody had created and a password equal to it,
// and it worked because development mode checks no password and creates a
// person — with an INVENTED persona on the entry — for any name that signs in.
// Product mode does neither: it verifies the password against the person's own
// entry and invents no `sn`, `mail` or `displayName`. So the account is made
// through `POST /admin-api/users/create` with `invent: false`, its own
// attributes and a password of at least twelve characters, and that is the
// password typed. A name already taken (a second job, or a second run against a
// kept stack) gets the same password SET rather than a second entry, because
// one entry per person is the directory's rule and the sign-in below has to
// present a password that entry holds.
//
// The management API is reached with whatever credential the run's preload
// attaches (`tests/tools/attach-admin-token.js`); nothing here mints one.
// ---------------------------------------------------------------------------
// THE PASSWORD IS RANDOM PER PROCESS, AND STABLE WITHIN IT (2026-09-18).
// It was derived from the name — `Console-signin-<user>-Passw0rd!` — which is
// harmless on a stack torn down after the run and a published credential on
// a deployment that outlives it: testidp, where a signed-in console account may
// hold a console role (see `grant` below). Stable within the process because a
// job signs the same account in twice (admin_api.js asks for it again), and a
// new random one per process means an account a previous run left behind has
// a password nobody holds.
const consolePasswords = {};
// The accounts this process has already given their password (#2160), by
// realm base and name.
const consoleSettled = {};

function consolePasswordFor(user) {
  log.debug("Entering consolePasswordFor().");
  const name = String(user);
  if (!consolePasswords[name]) {
    consolePasswords[name] = "Console-signin-" +
      require("crypto").randomBytes(12).toString("base64url") + "-Aa1!";
  }
  log.debug("Leaving consolePasswordFor().");
  return consolePasswords[name];
}

async function ensureConsoleAccount(base, user, say) {
  log.debug("Entering ensureConsoleAccount().");
  const password = consolePasswordFor(user);
  const domain = "console-signin.test";
  async function apiPost(path, payload) {
    log.debug("Entering apiPost().");
    const r = await fetch(base + "/admin-api" + path, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const raw = await r.text();
    let body = {};
    try {
      body = JSON.parse(raw);
    } catch (e) {
      log.debug("Caught in apiPost(): " + ((e && e.message) || e));
      // Not JSON — an HTML error page. Kept as the raw text for the message.
      body = { raw: raw };
    }
    log.debug("Leaving apiPost().");
    return { status: r.status, body: body };
  }
  // THE PASSWORD IS MADE THE PERSON'S OWN (#2160): an administrator's typed
  // password is temporary in product, so the account is created with a
  // temporary one and `own_password.js` has the person choose `password` at
  // the change step (in development, it sets it). Once per account per
  // process: a job signs the same account in twice, and the second time
  // the password history would refuse the same value.
  const setPassword = function (who, value) {
    log.debug("Entering setPassword().");
    log.debug("Leaving setPassword().");
    return apiPost("/users/set-password", { user: who, password: value });
  };
  const settledKey = base + " " + user;
  const created = await apiPost("/users/create", {
    username: user, invent: false,
    attributes: { cn: "Console " + user, givenName: "Console", sn: String(user),
                  displayName: "Console " + user,
                  mail: String(user) + "@" + domain },
    credential: "password", password: ownPassword.temporaryFor(password)
  });
  if (created.status === HttpStatus.OK && created.body && created.body.ok) {
    await ownPassword.ownPassword(base, user, password, setPassword);
    consoleSettled[settledKey] = true;
    say("[console] created " + user + " with a password of its own and its " +
        "attributes before signing in.");
    log.debug("Leaving ensureConsoleAccount().");
    return password;
  }
  if (created.body && created.body.existing) {
    if (!consoleSettled[settledKey]) {
      await ownPassword.ownPassword(base, user, password, setPassword);
      consoleSettled[settledKey] = true;
      say("[console] " + user + " already existed and now holds a password " +
          "of its own from this process.");
    }
    log.debug("Leaving ensureConsoleAccount().");
    return password;
  }
  assert.fail("creating the console account " + user + " through POST " +
    "/admin-api/users/create answered " + created.status + " " +
    JSON.stringify(created.body).slice(0, 300));
  log.debug("Leaving ensureConsoleAccount().");
}

// --- DPoP and PKCE, with node's crypto -------------------------------------

function b64u(buffer) {
  log.debug("Entering b64u().");
  log.debug("Leaving b64u().");
  return Buffer.from(buffer).toString("base64")
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// A P-256 key per sign-in, as the console makes one per page load, and the
// RFC 9449 proof it signs: `typ` dpop+jwt, the public key in the header,
// `htu` without query or fragment, `ath` beside an access token, `nonce`
// once a server has given one. node signs ECDSA as r || s with
// `dsaEncoding: "ieee-p1363"`, which is JOSE's ES256 form.
function dpopKey() {
  log.debug("Entering dpopKey().");
  const crypto = require("crypto");
  const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = pair.publicKey.export({ format: "jwk" });
  const state = { nonce: "" };
  log.debug("Leaving dpopKey().");
  return {
    publicJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
    keepNonce: function (response) {
      const nonce = response.headers.get("dpop-nonce");
      if (nonce) {
        state.nonce = nonce;
      }
    },
    proof: function (method, url, accessToken) {
      const header = { typ: "dpop+jwt", alg: "ES256", jwk: this.publicJwk };
      const claims = { jti: b64u(crypto.randomBytes(16)),
                       htm: String(method).toUpperCase(),
                       htu: String(url).replace(/[?#].*$/, ""),
                       iat: Math.floor(Date.now() / 1000) };
      if (accessToken) {
        claims.ath = b64u(crypto.createHash("sha256").update(accessToken)
          .digest());
      }
      if (state.nonce) {
        claims.nonce = state.nonce;
      }
      const input = b64u(JSON.stringify(header)) + "." +
                    b64u(JSON.stringify(claims));
      const signature = crypto.sign("sha256", Buffer.from(input),
        { key: pair.privateKey, dsaEncoding: "ieee-p1363" });
      return input + "." + b64u(signature);
    }
  };
}

// --- which operation a console path is --------------------------------------

// The console paths a `mirrors` declaration names after one method.
function mirroredPaths(mirrors, method) {
  log.debug("Entering mirroredPaths().");
  const out = [];
  const re = new RegExp(method + " (\\/admin[^\\s,;)]*)", "g");
  let m = re.exec(String(mirrors || ""));
  while (m) {
    out.push(m[1].replace(/[.:]+$/, ""));
    m = re.exec(String(mirrors || ""));
  }
  log.debug("Leaving mirroredPaths().");
  return out;
}

// Of several operations that mirror one control, the one in the page's own
// area wins — `/admin/users`'s list is `/admin-api/users`, not the many that
// name it — which is `web_forms.ts`'s rule.
function preferOwn(rows, path) {
  log.debug("Entering preferOwn().");
  const own = "/admin-api" + path.slice("/admin".length);
  const mine = rows.filter(function (row) {
    return row.path === own || row.path.indexOf(own + "/") === 0;
  });
  log.debug("Leaving preferOwn().");
  return (mine.length ? mine : rows)[0] || null;
}

// THE CONSOLE'S RENDERERS, as a browser loads them: `admin-ui/
// console.bundle.js`, the image build's esbuild output of `web_pages.ts`,
// run in a context with no require, process or Buffer — what a browser has —
// as `tests/console_web_bundle.js` runs it. Its page table says which
// operation a page is drawn from and with what query, and `render()` draws
// it. Loaded once, the first time a job asks.
let bundle = null;
function consoleBundle() {
  log.debug("Entering consoleBundle().");
  if (!bundle) {
    const fs = require("fs");
    const path = require("path");
    const vm = require("vm");
    const file = path.join(__dirname, "..", "..", "admin-ui",
                           "console.bundle.js");
    const code = fs.readFileSync(file, "utf8");
    bundle = vm.runInContext(code + "\n;StsConsole;", vm.createContext({}),
                             { filename: "console.bundle.js" });
  }
  log.debug("Leaving consoleBundle().");
  return bundle;
}

// `base` is the service's base URL (with a realm's prefix for a realm);
// `user` is the name to sign in as. `log` is optional and says what was done.
//
// `options.grant` — "read" or "write" — GIVES the account that console role
// first (2026-09-18). A development stack with an empty roster admits anybody;
// a deployment with an administrator admits only a holder, and a job that
// reads console pages answers 403 for want of a role rather than for anything
// it tests. Opt-in, because sts_realm_administrators.js grants and confines
// roles itself. "write" grants both. Since #645 it may also be "security" or
// a list (`["write", "security"]`), for a job whose writes are the Security
// Administrator's. The role goes to an account whose password only this
// process holds.
//
// Answers the client described at the top of this file.
// The DPoP key an account signs in with, kept for the process (#2179).
const dpopKeys = {};

function dpopKeyFor(user) {
  log.debug("Entering dpopKeyFor().");
  const name = String(user);
  if (!dpopKeys[name]) {
    dpopKeys[name] = dpopKey();
  }
  log.debug("Leaving dpopKeyFor().");
  return dpopKeys[name];
}

// The label this helper's devices carry, so a later run removes its own and
// nothing else.
const DEVICE_LABEL = "console_signin.js device";

// The accounts whose device this process has registered already.
const registeredDevices = {};

// THE ADMINISTRATIVE SURFACE NEEDS A COMPLIANT REGISTERED DEVICE (#2179) where
// `devices.requireCompliantDeviceForAdmin` is in force — `auto` is on in
// product — so every console sign-in this helper makes proves one: the DPoP
// key it signs the token request with is registered as the account's device
// (`jwk`, by value — an administrator's act, in both modes) and marked
// compliant, and the token endpoint recognises the device by that key's
// thumbprint (`common/device_recognition.ts`). The realm's answer says
// whether it is in force; where it is not (development's default), nothing
// is registered, so a development stack's accounts hold no device and their
// risk scoring is what it was. A device this helper left in an earlier run
// is removed first, so the per-person cap is never reached.
async function ensureCompliantDevice(base, user, key, say) {
  log.debug("Entering ensureCompliantDevice().");
  const name = String(user);
  if (registeredDevices[name]) {
    log.debug("Leaving ensureCompliantDevice(). Registered already.");
    return;
  }
  async function apiCall(method, path, payload) {
    log.debug("Entering apiCall().");
    const r = await fetch(base + "/admin-api" + path, {
      method: method,
      headers: payload ? { "Content-Type": "application/json" } : {},
      body: payload ? JSON.stringify(payload) : undefined
    });
    const raw = await r.text();
    let body = {};
    try {
      body = JSON.parse(raw);
    } catch (e) {
      log.debug("Caught in apiCall(): " + ((e && e.message) || e));
      // Not JSON: kept raw for the message.
      body = { raw: raw };
    }
    log.debug("Leaving apiCall().");
    return { status: r.status, body: body };
  }
  const registration = await apiCall("GET", "/device-registration");
  const state = registration.body && registration.body.decisions &&
    registration.body.decisions.adminDevice;
  if (!state || !state.inForce) {
    say("[console] the realm requires no device of its administrators.");
    log.debug("Leaving ensureCompliantDevice(). Not in force.");
    return;
  }
  const held = await apiCall("GET", "/devices?owner=" +
                             encodeURIComponent(name) + "&per=100");
  const mine = ((held.body && held.body.devices) || [])
    .filter(function (d) {
      return d && d.label === DEVICE_LABEL;
    });
  for (const old of mine) {
    await apiCall("POST", "/devices/remove", { id: old.id });
  }
  const created = await apiCall("POST", "/devices/create", {
    owner: name, label: DEVICE_LABEL, keyKind: "jwk",
    key: key.publicJwk });
  assert.ok(created.status === HttpStatus.OK && created.body && created.body
    .ok &&
            created.body.device,
    "registering " + name + "'s console device through POST " +
    "/admin-api/devices/create answered " + created.status + " " +
    JSON.stringify(created.body).slice(0, 300));
  const marked = await apiCall("POST", "/devices/set-compliance", {
    id: created.body.device.id, status: "compliant",
    reason: "console_signin.js: the device management's report" });
  assert.ok(marked.status === HttpStatus.OK && marked.body && marked.body.ok,
    "marking " + name + "'s console device compliant through POST " +
    "/admin-api/devices/set-compliance answered " + marked.status + " " +
    JSON.stringify(marked.body).slice(0, 300));
  registeredDevices[name] = created.body.device.id;
  say("[console] " + name + " holds compliant device " +
      created.body.device.id + ", proven by the sign-in's DPoP key.");
  log.debug("Leaving ensureCompliantDevice(). Registered.");
}

async function signInToTheConsole(base, user, log2, options) {
  log.debug("Entering signInToTheConsole().");
  const say = (log2 && log2.info) ? log2.info.bind(log2) : function () {};
  const opts = options || {};
  const cookies = jar();
  const crypto = require("crypto");
  // ONE KEY PER ACCOUNT PER PROCESS (#2179), as the passwords are: it is the
  // key registered as the account's device below, so a job signing the same
  // account in twice proves the same device rather than registering another.
  const key = dpopKeyFor(user);

  function fromLocation(location) {
    return new URL(String(location || ""), base).toString();
  }

  async function fetchKeeping(url, init) {
    const sent = Object.assign({ redirect: "manual" }, init || {});
    sent.headers = Object.assign({ cookie: cookies.header() },
                                 sent.headers || {});
    const r = await fetch(url, sent);
    cookies.keep(r);
    return r;
  }

  // `options.password` signs in an account that EXISTS with that password —
  // `portal_signin.js`'s rule (its line "opts.password || ensureConsoleAccount")
  // — so a caller that manages the account's password itself (the #1299 fuzz
  // kit re-sets it per cell) is not fought by ensureConsoleAccount's own
  // set-password of a stable value, which the realm's password history would
  // then refuse, leaving the account on the caller's password and this sign-in
  // on the wrong one. With no `options.password` the account is created here
  // with a random password this process holds, exactly as before.
  const password = opts.password || await ensureConsoleAccount(base, user, say);
  // A LIST AS WELL SINCE #645: `["write", "security"]` adds the Security
  // Administrator, which a job saving a policy needs — the console asks
  // admin:security at sign-in, and it is narrowed off a person without the
  // role. "write" still means read and write.
  const asked = [].concat(opts.grant || []);
  const roles = [];
  asked.forEach(function (one) {
    const wanted = one === "write" ? ["read", "write"]
      : (one === "read" || one === "security") ? [one] : [];
    wanted.forEach(function (role) {
      if (roles.indexOf(role) < 0) {
        roles.push(role);
      }
    });
  });
  if (roles.length) {
    for (const role of roles) {
      const r = await fetch(base + "/admin-api/rbac/grant", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: user, role: role })
      });
      assert.ok(r.status === HttpStatus.OK, "granting Admin " + role + " to " +
                user +
        " through POST /admin-api/rbac/grant answered " + r.status + " " +
        (await r.text()).slice(0, 200));
    }
    say("[console] " + user + " holds Admin " + roles.join(" and ") + ".");
  }

  // A COMPLIANT REGISTERED DEVICE (#2179), where the realm requires one of
  // its administrators — product's default. Done the way a managed
  // deployment does it: the device is registered to the person, and the
  // device management (here this process's management credential, a
  // program, which the rule never asks) marks it compliant.
  // `options.noDevice` signs in with NO registered device whatever the
  // realm requires — what sts_admin_device_requirement.js asks to see the
  // unarmed admission and the armed refusal.
  if (!opts.noDevice) {
    await ensureCompliantDevice(base, user, key, say);
  }

  // THE SHELL FIRST, as a browser opens the console: serving it registers
  // this realm's `/admin/callback` on the seeded console client
  // (`oidcRp.ensureConsoleCallback()`), which the authorization request
  // below must name.
  // `?realm=default` past the realm chooser a bare `/admin` draws on the
  // default realm once realms exist; under a realm's prefix it is ignored.
  const shell = await fetchKeeping(base + "/admin?realm=default");
  assert.ok(shell.status === HttpStatus.OK,
    "GET " + base + "/admin should answer the console's shell; it answered " +
    shell.status);

  const redirectUri = base + "/admin/callback";
  const resource = base + "/admin-api";
  const tokenUrl = base + "/oauth2/token";

  // THE CODE FLOW, from the authorization request to the token. `fresh`
  // (#2161) is the re-sign-in a family of /admin-api operations asks for
  // with a 401 insufficient_user_authentication on a sign-in older than
  // account.recentAuthMinutes: the screen is asked again with prompt=login,
  // with the same password, and the new token's auth_time is now.
  async function codeFlow(fresh) {
    log.debug("Entering codeFlow().");
    // THE AUTHORIZATION REQUEST, as the console's page sends it.
    const verifier = b64u(crypto.randomBytes(32));
    const state = b64u(crypto.randomBytes(16));
    const authorize = base + "/oauth2/authorize?" + new URLSearchParams({
      response_type: "code", client_id: "sts-admin-console",
      redirect_uri: redirectUri,
      // admin:security since #645, as the console's runtime asks.
      scope: "openid admin:read admin:write admin:security admin:console",
      state: state, code_challenge: b64u(crypto.createHash("sha256")
        .update(verifier).digest()),
      code_challenge_method: "S256", resource: resource,
      // A FRESH SIGN-IN (#2161) asks the screen again whatever the session,
      // as the console's popup does after insufficient_user_authentication.
      prompt: fresh ? "login" : undefined,
      // OpenID Connect's nonce, derived from the verifier as the runtime
      // derives it (`SpaClient.nonceFor()`); FAPI 1.0 requires one.
      nonce: crypto.createHash("sha256").update("nonce:" + verifier)
        .digest("base64url") }).toString().replace(/&prompt=undefined/, "");
    const toScreen = await fetchKeeping(authorize);
    const where = toScreen.headers.get("location") || "";
    const authn = (where.match(/[?&#]authn=([^&]+)/) || [])[1];
    assert.ok(authn,
      "the console's authorization request should send a browser with no " +
      "sign-on session to the sign-in screen carrying the id of the request " +
      "waiting there; it answered " + toScreen.status + " to \"" + where +
      "\". The console signs in as the seeded public client " +
      "sts-admin-console, with PKCE.");

    // THE SIGN-IN SCREEN, OVER `/authn-api` (#571), through the one helper:
    // the shell, the view and the act, with this walk's cookies — and an
    // administrator's OFFERED second factor (#246) ignored there, as rcbj
    // asked ("update tests to just click ignore for the time being").
    const signedIn = await authnSignin.signIn(base, fromLocation(where),
      { action: "login", username: user, password: password },
      { cookie: cookies.header() });
    cookies.keep(signedIn);
    if (signedIn.ignored) {
      say("[console] " + user + " was offered a second factor and ignored it.");
    }
    assert.ok(signedIn.next === "redirect" &&
              (cookies.get("sts_session") ||
               cookies.get("__Host-sts_session")),
      "signing in at /authn/login should set the sign-on session cookie and " +
      "answer where to go; it answered " + signedIn.status + " " +
      signedIn.next + " " + JSON.stringify(signedIn.errors));

    // Back through the authorization endpoint — which now has a session —
    // until it answers the callback with a code. Bounded, so a loop fails as
    // a loop; the callback is the console's page and is not fetched.
    let at = null;
    let location = signedIn.location;
    for (let i = 0; i < 5 && !/\/admin\/callback\?/.test(location) &&
         (!at || at.status === HttpStatus.FOUND || at
           .status === HttpStatus.SEE_OTHER); i++) {
      at = await fetchKeeping(fromLocation(location));
      location = at.headers.get("location") || "";
    }
    const back = new URL(fromLocation(location));
    const code = back.searchParams.get("code");
    assert.ok(/\/admin\/callback$/.test(back.pathname) && code &&
              back.searchParams.get("state") === state,
      "the authorization endpoint should answer the console's callback with " +
      "a code and the state it was sent; it answered " +
      (at ? at.status : signedIn.status) + " to \"" +
      location + "\"");

    // THE TOKEN REQUEST, DPoP-bound, retried once with a nonce.
    let tokenAnswer = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      const r = await fetch(tokenUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded",
                   dpop: key.proof("POST", tokenUrl, "") },
        body: new URLSearchParams({
          grant_type: "authorization_code", code: code,
          redirect_uri: redirectUri, client_id: "sts-admin-console",
          code_verifier: verifier, resource: resource }).toString()
      });
      key.keepNonce(r);
      tokenAnswer = { status: r.status, json: await r.json().catch(function () {
        return {};
      }) };
      if (!(r.status === HttpStatus.BAD_REQUEST && tokenAnswer.json
        .error === "use_dpop_nonce")) {
        break;
      }
    }
    assert.ok(tokenAnswer.status === HttpStatus.OK && tokenAnswer.json
      .access_token &&
              /^dpop$/i.test(String(tokenAnswer.json.token_type || "")),
      "the console's code should redeem for a DPoP-bound access token; the " +
      "token endpoint answered " + tokenAnswer.status + " " +
      JSON.stringify(tokenAnswer.json).slice(0, 300));
    log.debug("Leaving codeFlow().");
    return tokenAnswer.json;
  }
  const first = await codeFlow(false);
  let token = first.access_token;
  let refreshToken = first.refresh_token || "";

  // THE REFRESH GRANT WITH THE SAME KEY, as the console renews: the refresh
  // token rotated, the new access token taking the old one's place.
  async function refresh() {
    log.debug("Entering refresh().");
    let answer = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      const r = await fetch(tokenUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded",
                   dpop: key.proof("POST", tokenUrl, "") },
        body: new URLSearchParams({
          grant_type: "refresh_token", refresh_token: refreshToken,
          client_id: "sts-admin-console", resource: resource }).toString()
      });
      key.keepNonce(r);
      answer = { status: r.status,
                 json: await r.json().catch(function () {
                   return {};
                 }) };
      if (!(r.status === HttpStatus.BAD_REQUEST && answer.json
        .error === "use_dpop_nonce")) {
        break;
      }
    }
    if (answer.status === HttpStatus.OK && answer.json.access_token) {
      token = answer.json.access_token;
      refreshToken = answer.json.refresh_token || refreshToken;
    }
    log.debug("Leaving refresh().");
    return answer;
  }

  // The scopes a second authorization was asked for and not issued (#2236).
  const notIssued = {};

  // ONE REQUEST TO THE API AS THE CONSOLE, retried once with a nonce.
  // `extra` is headers the console's runtime adds to one request — an
  // `Iya-Transaction-ID` (#2447) — sent on every attempt.
  async function api(method, path, body, extra) {
    log.debug("Entering api().");
    const url = /^https?:/.test(path) ? path : base + path;
    let answer = null;
    // A step (a renewal, a sign-in again, a second authorization) is made
    // once per request; the nonce retry may follow it.
    let stepped = false;
    for (let attempt = 0; attempt < 3; attempt++) {
      const headers = Object.assign({}, extra || {}, {
        authorization: "DPoP " + token,
        dpop: key.proof(method, url, token),
        accept: "application/json" });
      const init = { method: method, headers: headers };
      if (body !== undefined) {
        headers["content-type"] = "application/json";
        init.body = JSON.stringify(body);
      }
      const r = await fetch(url, init);
      key.keepNonce(r);
      const text = await r.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch (e) {
        log.debug("Caught in api(): " + ((e && e.message) || e));
        // Not JSON: a document, a file; answered as its text.
        json = null;
      }
      answer = { status: r.status, json: json, text: text,
                 headers: r.headers };
      const challenge = String(r.headers.get("www-authenticate") || "");
      // AN EXPIRED TOKEN IS RENEWED AND THE REQUEST SENT AGAIN, as the
      // console does: a long job outlives the access token's lifetime.
      if (r.status === HttpStatus.UNAUTHORIZED &&
          /invalid_token/.test(challenge) &&
          refreshToken && !stepped) {
        stepped = true;
        const renewed = await refresh();
        if (renewed.status === HttpStatus.OK) {
          continue;
        }
      }
      // A SIGN-IN TOO OLD FOR THIS OPERATION (#1538, #2161) is made again,
      // as the console's popup makes it, and the request sent again.
      if (r.status === HttpStatus.UNAUTHORIZED &&
          /insufficient_user_authentication/.test(challenge) &&
          !stepped) {
        stepped = true;
        say("[console] " + user + " signs in again: " + method + " " +
            path + " asks for a recent sign-in.");
        const again = await codeFlow(true);
        token = again.access_token;
        refreshToken = again.refresh_token || refreshToken;
        continue;
      }
      // A SCOPE THIS TOKEN DOES NOT CARRY (#2168, #2236): RFC 6750's
      // `insufficient_scope`, which the console answers with a second
      // authorization for that scope. Here the authorization is asked again
      // for the scopes this helper always asks, which a person holding the
      // role is now issued, and the request sent again. A 403 without the
      // challenge is a refusal, and is the caller's to read; so is one for a
      // scope a second authorization was already not issued (a reader asking
      // a write), which is asked no more in this process: a job sending a
      // reader's writes on purpose is not signed in again for each.
      const wanted = (challenge.match(/scope="([^"]*)"/) || [])[1] || "";
      if (r.status === HttpStatus.FORBIDDEN &&
          /insufficient_scope/.test(challenge) &&
          !stepped && wanted && !notIssued[wanted]) {
        stepped = true;
        say("[console] " + user + " authorizes again: " + method + " " +
            path + " asks for " + wanted + ", which the token does not " +
            "carry.");
        const again = await codeFlow(true);
        token = again.access_token;
        refreshToken = again.refresh_token || refreshToken;
        const granted = String(again.scope || "").split(/\s+/);
        if (wanted.split(/\s+/).some(function (one) {
          return granted.indexOf(one) < 0;
        })) {
          notIssued[wanted] = true;
        }
        continue;
      }
      if (!(r.status === HttpStatus.UNAUTHORIZED &&
            /use_dpop_nonce/.test(challenge))) {
        break;
      }
    }
    log.debug("Leaving api().");
    return answer;
  }

  // BYTES AS THE BODY, as the console sends a file to an operation that
  // takes one (the risk dataset upload): the same proof, a content type of
  // the caller's.
  async function raw(method, path, bytes, contentType) {
    log.debug("Entering raw().");
    const url = /^https?:/.test(path) ? path : base + path;
    let answer = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      const r = await fetch(url, { method: method, body: bytes,
        headers: { authorization: "DPoP " + token,
                   dpop: key.proof(method, url, token),
                   accept: "application/json",
                   "content-type": contentType } });
      key.keepNonce(r);
      const text = await r.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch (e) {
        log.debug("Caught in raw(): " + ((e && e.message) || e));
        // Not JSON: answered as its text.
        json = null;
      }
      answer = { status: r.status, json: json, text: text,
                 headers: r.headers };
      const challenge = String(r.headers.get("www-authenticate") || "");
      if (!(r.status === HttpStatus.UNAUTHORIZED &&
            /use_dpop_nonce/.test(challenge))) {
        break;
      }
    }
    log.debug("Leaving raw().");
    return answer;
  }

  // A STATIC FILE A PAGE IS DRAWN OVER (#444 phase 2b), as the runtime's
  // `asset()` fetches it: public, on this origin under the realm's prefix,
  // no token, kept once read and not kept when it failed. The answer is
  // `null` when it could not be read, and the renderer then says so.
  const assets = {};
  async function staticAsset(path) {
    log.debug("Entering staticAsset(). " + path);
    if (Object.prototype.hasOwnProperty.call(assets, path)) {
      log.debug("Leaving staticAsset(). Kept.");
      return assets[path];
    }
    let held = null;
    try {
      const r = await fetch(base + path);
      held = r.ok ? await r.json() : null;
    } catch (e) {
      log.debug("Caught in staticAsset(): " + ((e && e.message) || e));
      // The page drawn without it says what it could not draw, which is
      // what a job reading the page then asserts against.
      held = null;
    }
    if (held !== null) {
      assets[path] = held;
    }
    log.debug("Leaving staticAsset().");
    return held;
  }

  let index = null;
  async function operations() {
    log.debug("Entering operations().");
    if (!index) {
      const answer = await api("GET", "/admin-api");
      assert.ok(answer.status === HttpStatus.OK && answer.json &&
                Array.isArray(answer.json.operations),
        "GET /admin-api should answer the index of operations; it answered " +
        answer.status);
      index = answer.json.operations;
    }
    log.debug("Leaving operations().");
    return index;
  }

  say("[console] signed in as " + user + " as the static console: PKCE, a " +
      "DPoP-bound token for " + resource + ".");
  log.debug("Leaving signInToTheConsole().");
  return {
    user: user,
    get token() {
      return token;
    },
    get refreshToken() {
      return refreshToken;
    },
    cookie: cookies.header(),
    // The DPoP key this sign-in is bound to, so a caller that forwards its
    // own requests (the Schemathesis auth proxy, #1299) can sign a fresh
    // proof for each one; `portal_signin.js` already exposes its key the same
    // way. `key.proof(method, url, token)` signs, `key.keepNonce(response)`
    // adopts a `use_dpop_nonce` challenge's nonce.
    key: key,
    api: api,
    raw: raw,
    refresh: refresh,
    // The operation a console page is drawn from, asked with its query as
    // the console asks it (the page table's names and fixed members); a
    // path the table does not hold is found by what mirrors it.
    page: async function (path, query) {
      const asked = Object.assign({}, query || {});
      delete asked.format;
      const table = consoleBundle();
      const known = table.pageFor(path);
      let operation = known ? known.operation : "";
      let q = known ? table.operationQuery(path, asked) : asked;
      // `?format=json` is the page's file, which is the whole answer
      // (`ConsoleRuntime.documentOf()`): what the page asks so as to be sent
      // less is not asked for it (#3398).
      if (query && query.format === "json") {
        Object.keys((known && known.fixed) || {}).forEach(function (name) {
          delete q[name];
        });
      }
      if (!operation) {
        const rows = (await operations()).filter(function (row) {
          return row.method === "GET" &&
                 mirroredPaths(row.mirrors, "GET").indexOf(path) >= 0;
        });
        const row = preferOwn(rows, path);
        assert.ok(row, "no /admin-api operation mirrors GET " + path);
        operation = row.path;
        q = asked;
      }
      const qs = new URLSearchParams(q).toString();
      const answer = await api("GET", operation + (qs ? "?" + qs : ""));
      // A COMBINED PAGE IS SEVERAL ANSWERS (2026-10-11): the SAML, Kerberos,
      // XACML, VC, OAuth and SSF pages draw their tabs from the `compose`
      // members their page row names, fetched beside the main operation and
      // merged in under each member's name — what the runtime's draw does.
      // Without them the renderer throws "missing a tab view".
      // Each member is asked as the runtime asks it (`composeRequests()`,
      // 2026-10-12): under the names its own operation reads, which on
      // Protocols → Cert issuance are not the page's.
      if (known && known.compose && answer.status === HttpStatus.OK && answer
        .json) {
        const members = table.composeRequests(known, asked);
        const answers = await Promise.all(members.map(function (one) {
          const search = new URLSearchParams(one.params).toString();
          return api("GET", one.operation + (search ? "?" + search : ""));
        }));
        const json = Object.assign({}, answer.json);
        answers.forEach(function (one, index) {
          assert.ok(table.composeKept(known, members[index].member, one),
                    members[index].operation + " answered " +
                    one.status + " composing " + path);
          json[members[index].member] = one.json != null ? one.json : one.body;
        });
        return Object.assign({}, answer, { json: json });
      }
      return answer;
    },
    // THE READER'S LANGUAGE FOR A BUNDLE A JOB LOADED ITSELF (#539): the
    // shell's `locale` member, asked once, built into that bundle's
    // translator and made its default, as the runtime's applyLocale() does.
    // A job that draws with its own bundle calls this once before drawing.
    localize: async function (table) {
      if (this.localeData === undefined) {
        const shell = await api("GET", "/admin-api/console");
        this.localeData = shell.json && shell.json.locale
          ? shell.json.locale : null;
      }
      if (!this.localeData || !table || !table.messages) {
        return null;
      }
      const translator =
        table.messages.WebTranslator.fromData(this.localeData);
      table.messages.WebTranslator.setDefault(function () {
        return translator;
      });
      return translator;
    },
    // The page drawn, as the console draws it for this token's reader:
    // `{ status, json, html }`, `html` empty when the operation refused.
    draw: async function (path, query) {
      const answer = await this.page(path, query);
      const table = consoleBundle();
      // DRAWN FOR WHAT THE READER MAY DO, NOT WHAT THIS TOKEN CARRIES, as
      // the console's runtime draws (`drawView()`, #2168): `GET
      // /admin-api/me`'s `write`, or ADMIN_WRITE among the roles it says the
      // person `holds` — a write is then one second authorization away, which
      // act() makes. Asked once. Until #2236 it was `write` alone: where the
      // token was issued before the role it was asked for had reached the
      // node that issued it (a dispatching service), the person's page was
      // drawn without the forms the console draws for them.
      if (this.mayWrite === undefined) {
        const me = await api("GET", "/admin-api/me");
        const holds = (me.json && Array.isArray(me.json.holds))
          ? me.json.holds : [];
        this.mayWrite = !!(me.json && me.json.write) ||
          holds.indexOf("ADMIN_WRITE") >= 0;
        // #645: the Security Administrator's role, as the runtime asks it.
        this.maySecure = !!(me.json && me.json.security) ||
          holds.indexOf("SECURITY_ADMIN") >= 0;
      }
      // AND IN THE READER'S LANGUAGE, as the console's runtime draws it
      // (#539): a translator built by the bundle from the shell's `locale`
      // member, asked once. Without it every message renders as its key.
      if (this.translator === undefined) {
        const shell = await api("GET", "/admin-api/console");
        this.translator = table.messages && shell.json && shell.json.locale
          ? table.messages.WebTranslator.fromData(shell.json.locale) : null;
      }
      // AND IT IS THE DEFAULT, as the runtime's applyLocale() makes it: a
      // helper the renderers call with no translator (the pager, a pane)
      // falls back to it, and without this drew keys here and English in a
      // browser. Set on every draw, because two clients share one bundle.
      if (this.translator && table.messages) {
        const translator = this.translator;
        table.messages.WebTranslator.setDefault(function () {
          return translator;
        });
      }
      const asked = Object.assign({}, query || {});
      delete asked.format;
      // AND OVER THE STATIC FILES ITS PAGE ROW NAMES (#444 phase 2b,
      // 2026-11-14), as the runtime's draw merges them in: Geolocation's
      // map is laid out in the browser over `/admin/geo-outlines.json`, and
      // without it the renderer says the map could not be drawn. Fetched
      // without a token, as the runtime does, and once per process. Only
      // the drawing sees them: `json` stays the operation's own answer.
      let drawnFrom = answer.json;
      const known = table.pageFor(path);
      if (known && known.assets && answer.status === HttpStatus.OK && answer
        .json) {
        drawnFrom = Object.assign({}, answer.json);
        for (const member of Object.keys(known.assets)) {
          const held = await staticAsset(known.assets[member]);
          if (held !== null) {
            drawnFrom[member] = held;
          }
        }
      }
      const html = answer.status === HttpStatus.OK && answer.json
        ? table.render(path, drawnFrom,
                       table.kit.context(asked, this.mayWrite,
                                         this.translator || undefined,
                                         this.maySecure)) ||
          "" : "";
      return { status: answer.status, json: answer.json, html: html };
    },
    // A CONSOLE URL AS THE JOBS WROTE ONE — `/admin/scheduler?per=200`,
    // `?format=json` or not, with or without `base` — answered as a page
    // read was: `body` the operation's answer (what `?format=json` was),
    // `text` the page drawn from it.
    get: async function (url) {
      const u = new URL(String(url), base + "/");
      const prefix = new URL(base + "/").pathname.replace(/\/$/, "");
      const path = u.pathname.indexOf(prefix + "/admin") === 0
        ? u.pathname.slice(prefix.length) : u.pathname;
      const query = {};
      u.searchParams.forEach(function (value, name) {
        query[name] = value;
      });
      const drawn = await this.draw(path, query);
      return { status: drawn.status, body: drawn.json || {}, json: drawn.json,
               text: drawn.html };
    },
    // The POST operation the form at `path` with this `action` is.
    act: async function (path, fields) {
      const body = Object.assign({}, fields || {});
      const action = String(body.action || "");
      delete body.action;
      const rows = (await operations()).filter(function (row) {
        return row.method === "POST" &&
               mirroredPaths(row.mirrors, "POST").indexOf(path) >= 0;
      });
      const named = action ? rows.filter(function (row) {
        return row.path.split("/").pop() === action;
      }) : rows;
      const row = named.length > 1 ? preferOwn(named, path)
        : (named[0] || null);
      assert.ok(row, "no /admin-api operation is the console form POST " +
        path + (action ? " action=" + action : ""));
      return api("POST", row.path, body);
    }
  };
}

// The id of the compliant device this process registered for an account
// (#2179), or '' where it registered none.
function deviceOf(user) {
  log.debug("Entering deviceOf().");
  log.debug("Leaving deviceOf().");
  return String(registeredDevices[String(user)] || "");
}

module.exports = { signInToTheConsole: signInToTheConsole, jar: jar,
                   ensureConsoleAccount: ensureConsoleAccount,
                   consolePasswordFor: consolePasswordFor,
                   deviceOf: deviceOf };
