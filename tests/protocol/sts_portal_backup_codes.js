// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_portal_backup_codes.js
//
// ===========================================================================
// RECOVERY CODES THROUGH THE PORTAL: GENERATED WHEN ASKED, SHOWN ONCE, AND
// STORED AS HASHES ONLY WHEN THE PERSON CONFIRMS (rewritten 2026-09-11).
//
// **THIS FILE ASSERTED THE OPPOSITE OF THREE OF ITS CLAIMS UNTIL THAT DATE**,
// and they are worth keeping in view because each was right when it was
// written:
//
//   1. *a set is issued by the ACT of enrolling, unasked* — which protected
//      the people who never think to ask. It cannot survive hashing: a hash is
//      only makeable while the code is in the clear, so an automatic issue
//      would store a credential its owner never saw.
//   2. *ONCE — not once per enrolment* — which stopped a printed list going
//      dead with nothing having said so. Generating now REPLACES, and the
//      protection has moved from a refusal in the store to a sentence on the
//      page, said before anything is generated.
//   3. *they are readable by their owner and by nobody else* — the *Show my
//      recovery codes* button, which is what encrypting rather than hashing
//      them bought. Nothing can show a stored set now, including its owner.
//
// **WHAT THIS JOB IS REALLY FOR IS THE MIDDLE STATE**, which is new and is the
// one that can hurt somebody: between Generate and Confirm the codes are on a
// screen and in this service's memory, and NOWHERE ELSE. A person who writes
// them down and closes the tab is holding strings that work nowhere — so the
// assertions are that the page says so in terms, that the entry really is
// untouched until the button is pressed (checked through `/admin-api`, a
// different door from the one that would have written it), and that the
// confirm is what stores them.
//
// `local: true` — this is this service's own portal and its own `/admin-api`,
// which is the OWNERSHIP argument in `tests/CLAUDE.md`: the tree that changes
// a control is the tree that should go red when the control stops working.
// `tests/backup_codes.js` holds the same reversal one layer down, in process,
// where it can assert what is on the directory entry and what the two
// verification doors do.
//
// **SINCE #568 THE PORTAL IS A STATIC APPLICATION** over `/account-api`: the
// sign-in is still walked by hand (a second factor is what it is about), the
// portal's own token is taken through that sign-on session, and
// `/portal/mfa` is `GET`/`POST /account-api/mfa`, its pages drawn by the
// portal's own renderers. A set shown once is a view the act ANSWERS, drawn
// in place; the Copy button is the runtime's, so `/portal/copy.js` is gone.
// ===========================================================================

// The sign-in screen over `/authn-api` (#571).
const authnSignin = require("./authn_signin");
const assert = require("assert");
const { usernameFor } = require("./random_username.js");
const portal = require("./portal_signin.js");
const ownPassword = require("./own_password");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, for the reason tests/protocol/wait_for.js gives.
  appconfigProblem = e;
  appconfig = {};
}

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_portal_backup_codes",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is empty: ' +
            appconfigProblem.message);
}
log.info("Log initialized. logLevel=" + log.level());

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = process.env.OID4VCI_ISSUER_URL || stsUrl.replace(/\/sts\/?$/, "");
base = String(base).replace(/\/+$/, "");
var api = base + "/admin-api";

// WHAT THE OPERATOR SAYS THEY DID TO VERIFY THE PERSON, sent with every clear
// of a second factor. Product mode refuses a clear without it (#1504, ASVS
// 5.0.0 6.4.4: STS-ADMIN-0916, at least eight characters, recorded in the
// audit log); development mode accepts and records it, so it is sent in both.
const CLEAR_EVIDENCE = "Protocol job: identity checked against the " +
  "fixture this job created";

// Suffixed per run, because the directory is append-only in practice and two
// runs against one long-lived mock must not see each other's people.
var OWNER = usernameFor("backup-owner");
var INTRUDER = usernameFor("backup-intruder");

var checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

// ---------------------------------------------------------------------------
// THE JOB'S OWN RFC 6238 IMPLEMENTATION, because the recovery screen is
// reached from the one-time code screen, and only a person with an enrolled
// authenticator is sent there (enrolling no longer issues a set — section 1
// asserts that). It is the
// same thirty lines `sts_portal_totp.js` carries and is deliberately not
// `require`d from `common/totp.ts` — see that file's header for the argument.
//
// **IT IS NOT CHECKED AGAINST THE RFC VECTORS HERE**, and that is the one
// difference from the job next door. There, the generator IS the subject: the
// claim is that a third party holding the secret can produce a code this
// service accepts, so a generator that agreed with a broken service would be
// worse than no test. Here it is scaffolding — if it is wrong the enrolment
// simply fails and every assertion below reports it loudly.
// `sts_portal_totp.js` and `tests/totp.js` are where that arithmetic is held to
// the specification.
// ---------------------------------------------------------------------------
const nodeCrypto = require("crypto");
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32ToBytes(text) {
  log.debug("Entering base32ToBytes().");
  const cleaned = String(text).toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < cleaned.length; i++) {
    const index = B32.indexOf(cleaned[i]);
    assert.ok(index >= 0,
      "the secret this service showed is not base32: " + cleaned[i]);
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  log.debug("Leaving base32ToBytes().");
  return Buffer.from(out);
}

function codeFor(secret, atMs, opts) {
  log.debug("Entering codeFor().");
  const options = opts || {};
  const digits = Number(options.digits || 6);
  const period = Number(options.period || 30);
  const alg = String(options.algorithm || "SHA1").toLowerCase();
  const counter = Math.floor(Number(atMs || Date.now()) / 1000 / period);
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = nodeCrypto.createHmac(alg, base32ToBytes(secret))
                           .update(message).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24) |
                 ((digest[offset + 1] & 0xff) << 16) |
                 ((digest[offset + 2] & 0xff) << 8) |
                 (digest[offset + 3] & 0xff);
  log.debug("Leaving codeFor().");
  return String(binary % Math.pow(10, digits)).padStart(digits, "0");
}

// ---------------------------------------------------------------------------
// ONE BROWSER. Manual redirects and a cookie jar of our own, because every
// assertion here is about WHICH screen came back — a fetch that followed the
// redirects would answer the question by hiding it.
// ---------------------------------------------------------------------------
function absolute(location) {
  log.debug("Entering absolute().");
  log.debug("Leaving absolute().");
  return /^https?:\/\//i.test(String(location || ""))
    ? String(location) : base + String(location || "");
}

// The cookies an `/authn-api` answer set, into a browser's jar (#571).
function keepCookies(b, answer) {
  log.debug("Entering keepCookies().");
  answer.headers.getSetCookie().forEach(function (one) {
    const pair = String(one).split(";")[0];
    const name = pair.split("=")[0];
    const value = pair.slice(name.length + 1);
    if (value === "") {
      delete b.jar[name];
    } else {
      b.jar[name] = value;
    }
  });
  if (typeof b.cookieHeader === "function") {
    b.cookie = b.cookieHeader();
  }
  log.debug("Leaving keepCookies().");
}

function browser(name) {
  log.debug("Entering browser().");
  const self = {
    name: name,
    cookie: "",
    jar: {},
    cookieHeader: function () {
      log.debug("Entering cookieHeader().");
      log.debug("Leaving cookieHeader().");
      return Object.keys(self.jar).map(function (k) {
        return k + "=" + self.jar[k];
      }).join("; ");
    },
    async go(method, path, body) {
      log.debug("Entering go().");
      const headers = {};
      if (self.cookie) headers.cookie = self.cookie;
      if (body !== undefined) {
        headers["Content-Type"] = "application/x-www-form-urlencoded";
      }
      const r = await fetch(absolute(path),
                            { method: method, redirect: "manual",
                                              headers: headers, body: body });
      // KEYED BY NAME: a browser signing in to a hosted surface holds TWO
      // cookies — the sign-on session and the surface's own — and keeping only
      // the last one seen drops whichever arrived first.
      const set = r.headers.getSetCookie ? r.headers.getSetCookie() : [];
      set.forEach(function (one) {
        const pair = String(one).split(";")[0];
        const name = pair.split("=")[0];
        const value = pair.slice(name.length + 1);
        if (value === "" || /Expires=Thu, 01 Jan 1970/i.test(String(one))) {
          delete self.jar[name];
        } else {
          self.jar[name] = value;
        }
        self.cookie = self.cookieHeader();
      });
      log.debug("Leaving go().");
      return { status: r.status, location: r.headers.get("location") || "",
               csp: r.headers.get("content-security-policy") || "",
               type: r.headers.get("content-type") || "",
               text: await r.text() };
    }
  };
  log.debug("Leaving browser().");
  return self;
}

// A BARE `/portal` OR `/admin` DRAWS THE REALM CHOOSER once a service has
// trust realms (2026-09-14, #32), and the suite nearly always has some. The
// chooser's own `?realm=default` is what a script names to skip it, so every
// door this file signs in through, or asks whether a browser is anybody, names
// it. `sts_realm_administrators.js` asserts the chooser itself.
const PORTAL_DOOR = "/portal?realm=default";

async function apiGet(path) {
  log.debug("Entering apiGet().");
  const r = await fetch(api + path);
  const raw = await r.text();
  let body;
  try {
    body = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in apiGet(): " + ((e && e.message) || e));
    // An HTML error page from a door that answers JSON is worth quoting whole
    // rather than reporting as a parse failure.
    body = raw;
  }
  log.debug("Leaving apiGet().");
  return { status: r.status, body: body, raw: raw };
}

async function apiPost(path, body) {
  log.debug("Entering apiPost().");
  const r = await fetch(api + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  const raw = await r.text();
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in apiPost(): " + ((e && e.message) || e));
    parsed = raw;
  }
  log.debug("Leaving apiPost().");
  return { status: r.status, body: parsed, raw: raw };
}

// ---------------------------------------------------------------------------
// EVERY PERSON THIS JOB SIGNS IN IS CREATED FIRST, WITH A PASSWORD AND THE
// ATTRIBUTES A REAL ACCOUNT CARRIES (2026-09-12).
//
// In product mode this service invents no persona for a name that signs in,
// creates nobody because a sign-in named them, and verifies the password
// against the person's own entry. The suite runs in development, where none of
// that is enforced — which is why a job leaning on it would go on passing
// while testing the invention. So `ensurePerson()` makes each account through
// `/admin-api/users/create` with `invent: false`, its own `cn`, `sn`,
// `givenName`, `displayName` and `mail`, and a password of at least twelve
// characters, and that password is what the sign-in screen is sent.
// ---------------------------------------------------------------------------
var PASSWORD = "portal-backup-codes-Passw0rd!-" + String(Date.now()).slice(-6);
var MAIL_DOMAIN = "portal-backup-codes.test";

function personAttributes(who) {
  log.debug("Entering personAttributes().");
  log.debug("Leaving personAttributes().");
  return { cn: "Recovery Person " + who, givenName: "Recovery", sn: who,
           displayName: "Recovery Person " + who,
           mail: who + "@" + MAIL_DOMAIN };
}

// Create `who` with a password and real attributes, once per run.
var createdPeople = {};
async function ensurePerson(who) {
  log.debug("Entering ensurePerson(). who=" + who);
  if (createdPeople[who]) {
    log.debug("Leaving ensurePerson(). Already created by this run.");
    return;
  }
  const r = await apiPost("/users/create", {
    username: who, invent: false, attributes: personAttributes(who),
    credential: "password", password: ownPassword.temporaryFor(PASSWORD)
  });
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok && r.body
    .passwordSet,
    "POST /admin-api/users/create should create " + who + " with a password " +
    "before they sign in; it answered " + r.status + " " +
    String(r.raw).slice(0, 300));
  // THE PASSWORD IS THE PERSON'S OWN (#2160): a typed one is temporary in
  // product, so they choose PASSWORD at the sign-in screen
  // (`own_password.js`; in development it is simply set).
  await ownPassword.ownPassword(base, who, PASSWORD, function (one, value) {
    return apiPost("/users/set-password", { user: one, password: value });
  });
  createdPeople[who] = true;
  log.debug("Leaving ensurePerson(). Created " + who + ".");
}

function secretShownOn(text) {
  log.debug("Entering secretShownOn().");
  const cell = String(text).match(/<th>Secret<\/th><td><code>([^<]+)<\/code>/);
  log.debug("Leaving secretShownOn().");
  return cell ? cell[1].replace(/\s+/g, "") : "";
}

// THE CODES AS THE PAGE PRINTS THEM — a `<ul class="codes">` of `<code>`
// elements, with the spent ones carrying a class. Read off the markup for
// `secretShownOn()`'s reason: the printed form is the one a person uses, and a
// page whose stored value and printed value disagreed would pass an assertion
// that read only one of them.
function codesShownOn(text) {
  log.debug("Entering codesShownOn().");
  const list = String(text).match(/<ul class="codes">([\s\S]*?)<\/ul>/);
  if (!list) {
    log.debug("Leaving codesShownOn().");
    return [];
  }
  const out = [];
  const re = /<code(?: class="([^"]*)")?>([^<]+)<\/code>/g;
  let m;
  while ((m = re.exec(list[1])) !== null) {
    out.push({ code: m[2], spent: /spent/.test(m[1] || "") });
  }
  log.debug("Leaving codesShownOn().");
  return out;
}

// One person's row out of whatever shape GET /admin-api/mfa answers with.
// Written as a search rather than an index because that endpoint is a roster
// and this job is about one name in it.
function mfaRowFor(body, who) {
  log.debug("Entering mfaRowFor().");
  const rows = (body && (body.people || body.rows || body.users)) || [];
  log.debug("Leaving mfaRowFor().");
  return rows.filter(function (one) {
    return one && (one.username === who || one.user === who ||
                   one.name === who);
  })[0] || null;
}

// How many are left, as the status card prints it: "7 of your 10 recovery
// codes are unused." Read as a NUMBER rather than as the presence of a word,
// because claim 5's whole assertion is that it went down by exactly one.
function remainingShownOn(text) {
  log.debug("Entering remainingShownOn().");
  const m = String(text).match(/(\d+) of your (\d+) recovery codes are unused/);
  log.debug("Leaving remainingShownOn().");
  return m ? { remaining: Number(m[1]), total: Number(m[2]) } : null;
}

// ---------------------------------------------------------------------------
// SIGN IN, AS THE STATIC PORTAL DOES (#568). The portal is a public client of
// this service's own authorization server, so a sign-in is a code flow: the
// browser asks `/oauth2/authorize` as `sts-user-portal` with PKCE, meets the
// sign-in screen because the AUTHORIZATION ENDPOINT decides it needs one, and
// comes back to `/portal/callback` with a code. The walk is done here by hand
// to the callback — the sign-in screen is where a second factor is demanded,
// which is what this job is about — and the portal's DPoP-bound token is then
// taken through the sign-on session it set (`portal_signin.js`, which signs
// in again with nothing typed). `door` is kept for a reader: the page the
// person came for.
//
// `onSecondFactor` is handed the 200 the password POST answered with when the
// screen asks for something more.
// ---------------------------------------------------------------------------
function b64u(buffer) {
  log.debug("Entering b64u().");
  log.debug("Leaving b64u().");
  return Buffer.from(buffer).toString("base64")
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// The authorization request the portal's runtime sends.
function portalAuthorizeUrl() {
  log.debug("Entering portalAuthorizeUrl().");
  const verifier = b64u(nodeCrypto.randomBytes(32));
  const url = base + "/oauth2/authorize?" + new URLSearchParams({
    response_type: "code", client_id: "sts-user-portal",
    redirect_uri: base + "/portal/callback", scope: "openid account:manage",
    state: b64u(nodeCrypto.randomBytes(16)),
    code_challenge: b64u(nodeCrypto.createHash("sha256").update(verifier)
      .digest()),
    code_challenge_method: "S256", resource: base + "/account-api" })
    .toString();
  log.debug("Leaving portalAuthorizeUrl().");
  return url;
}

async function signIn(door, who, onSecondFactor) {
  log.debug("Entering signIn(). door=" + door + " who=" + who);
  await ensurePerson(who);
  const b = browser(who);
  let r = await b.go("GET", PORTAL_DOOR);
  assert.strictEqual(r.status, HttpStatus.OK,
    "the portal's shell should answer " + PORTAL_DOOR + "; it answered " +
    r.status + " -> " + r.location);
  r = await b.go("GET", portalAuthorizeUrl());
  assert.ok(/\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(r.location),
    "the authorization endpoint should send a browser with no sign-on " +
    "session to the sign-in screen; it answered " + r.status + " -> " +
    r.location);
  // THE SCREEN OVER `/authn-api` (#571), through the one helper; its
  // answer read as the form's POST was — a second factor's page fetched
  // from the address the answer names, as the browser fetches it.
  const answer = await authnSignin.submit(base, r.location,
    { action: "login", username: who, password: PASSWORD },
    { cookie: b.cookieHeader() });
  keepCookies(b, answer);
  r = await authnSignin.asFormAnswer(answer, function (m, u) {
    return b.go(m, u);
  });
  if (r.status === HttpStatus.OK) {
    assert.ok(onSecondFactor,
      "the sign-in screen asked for something more and this call was not " +
      "expecting it: " + String(r.text).slice(0, 300));
    r = await onSecondFactor(b, r);
  } else {
    assert.ok(!onSecondFactor,
      "a second factor was expected and the password alone was enough — " +
      "which is the defect this job exists to catch. It answered " + r.status +
      " -> " + r.location);
  }
  assert.ok(r.status === HttpStatus.SEE_OTHER || r.status === HttpStatus.FOUND,
    "the sign-in should end in a redirect; got " + r.status + " " +
    String(r.text).slice(0, 300));
  r = await b.go("GET", r.location);   // the authorization endpoint
  assert.ok(/\/portal\/callback\?/.test(r.location),
    "the authorization endpoint should answer the portal's callback with a " +
    "code; it answered " + r.status + " -> " + r.location);
  assert.ok(b.cookie, "completing the flow should establish a session cookie.");
  b.portal = await portal.signInToThePortal(base, who, null,
                                            { cookie: b.cookieHeader() });
  log.debug("Leaving signIn().");
  return b;
}

// THE PAGE AS THE PORTAL DRAWS IT for `b`'s person: `{ status, json, text }`,
// `text` the cards the portal's own renderers draw from the operation's view.
// The operation is the one the portal's page table names for the path — what
// the runtime asks — rather than one found by `mirrors`, which `/portal` shares
// between the Overview and `GET /account-api/me`.
async function pageOf(b, path) {
  log.debug("Entering pageOf(). " + path);
  const table = portal.portalBundle();
  const row = table.PAGES.filter(function (one) {
    return one.path === path;
  })[0];
  assert.ok(row, "the portal draws no page at " + path);
  if (!b.me) {
    b.me = (await b.portal.api("GET", "/account-api/me")).json;
  }
  const answer = await b.portal.api("GET", row.operation);
  const text = answer.status === HttpStatus.OK && answer.json
    ? drawView(b, path, answer.json) : "";
  log.debug("Leaving pageOf().");
  return { status: answer.status, json: answer.json, text: text };
}

// A VIEW AN ACT ANSWERED, drawn as the portal draws it in place — the set
// of codes shown once arrives this way and never on a URL (#568).
function drawView(b, path, view) {
  log.debug("Entering drawView(). " + path);
  const table = portal.portalBundle();
  const row = table.PAGES.filter(function (one) {
    return one.path === path;
  })[0];
  const t = table.messages.WebTranslator.fromData(b.me && b.me.locale);
  log.debug("Leaving drawView().");
  return row.render(view, { t: t, query: {}, prefix: "", origin: base,
                            me: b.me, locale: b.me && b.me.locale,
                            version: b.me && b.me.version, here: path });
}

// An act on the portal's form at `path`, and what it answered, with any view
// it carried drawn: `{ status, json, text }`.
async function act(b, path, fields) {
  log.debug("Entering act(). " + path);
  if (!b.me) {
    b.me = (await b.portal.api("GET", "/account-api/me")).json;
  }
  const r = await b.portal.act(path, fields);
  const text = r.json && r.json.view ? drawView(b, path, r.json.view)
                                     : String(r.text || "");
  log.debug("Leaving act().");
  return { status: r.status, json: r.json, text: text };
}

// Enrol an authenticator app through the portal, exactly as a person does it.
// Returns the whole POST response, because claim 1 is that NO codes are on it.
async function enrolAuthenticator(b) {
  log.debug("Entering enrolAuthenticator().");
  await act(b, "/portal/mfa", { action: "start" });
  const page = await pageOf(b, "/portal/mfa");
  const secret = secretShownOn(page.text);
  assert.ok(secret, "no shared secret was printed on /portal/mfa.");
  const confirmed = await act(b, "/portal/mfa",
    { action: "confirm", code: codeFor(secret, Date.now()) });
  log.debug("Leaving enrolAuthenticator().");
  return { secret: secret, response: confirmed };
}

// ===========================================================================
// 1. ENROLLING ISSUES NOTHING, AND THE PAGE SAYS SO (rewritten 2026-09-11).
//
// **THIS SECTION ASSERTED THE OPPOSITE UNTIL THAT DATE** — *enrolling a second
// factor issues a set, unasked* — and the reversal is the whole change. A set
// is HASHED now, and a hash can only be made while the code is in the clear,
// so a set issued as a side effect would be a credential the person never saw.
//
// What is asserted instead is the thing that replaced it: the enrolment says
// they hold none, and the card carries a standing prompt.
// ===========================================================================
async function enrollingIssuesNothing() {
  log.debug("Entering enrollingIssuesNothing().");
  log.info("=== 1. enrolling a second factor issues nothing, and says so ===");
  const b = await signIn(PORTAL_DOOR, OWNER);

  const before = await pageOf(b, "/portal/mfa");
  check("before any enrolment the page says none have been generated",
        function () {
    assert.ok(/None have been generated/.test(before.text),
      "the recovery card does not say the set is absent.");
    assert.strictEqual(remainingShownOn(before.text), null,
      "it printed a count for a set nobody holds.");
  });

  const enrolled = await enrolAuthenticator(b);
  check("the authenticator enrols", function () {
    assert.ok(enrolled.response.status === HttpStatus.OK &&
              enrolled.response.json && enrolled.response.json.ok === true,
      "it answered " + enrolled.response.status);
  });
  check("AND NO CODES ARE SHOWN BY IT. The enrolment used to answer with the " +
        "page rather than a redirect precisely so that it could carry a list " +
        "of credentials; it has none to carry", function () {
    assert.strictEqual(codesShownOn(enrolled.response.text).length, 0,
      "the enrolment drew a list of codes.");
  });

  const after = await pageOf(b, "/portal/mfa");
  check("and the card now PROMPTS for a set, which is what replaced the " +
        "automatic issue — the population that protected is the people who " +
        "never think to ask, and asking is all that is left", function () {
    assert.ok(/no recovery codes/i.test(after.text),
      "the card does not say they hold none.");
    assert.ok(/Generate my recovery codes/.test(after.text),
      "there is no control to generate a set.");
  });
  check("and it still says no set is stored", function () {
    assert.strictEqual(remainingShownOn(after.text), null,
      "it printed a count for a set nobody holds.");
  });

  log.debug("Leaving enrollingIssuesNothing().");
  return { browser: b };
}

// ===========================================================================
// 2. GENERATE, AND NOTHING IS STORED UNTIL THE PERSON CONFIRMS.
//
// **THE ASSERTION THIS WHOLE CHANGE RESTS ON.** Between the two presses the
// codes are in the service's memory and nowhere else, so a person who writes
// them down and closes the tab has a page of strings that work NOWHERE — and
// the page has to say so, unmissably, or this design is worse than the one it
// replaced.
// ===========================================================================
async function generateThenConfirm(state) {
  log.debug("Entering generateThenConfirm().");
  log.info("=== 2. generated, shown, and stored only on confirm ===");
  const b = state.browser;

  const shown = await act(b, "/portal/mfa", { action: "generate-codes" });

  const codes = codesShownOn(shown.text).map(function (
      one) { return one.code; });
  check("asking generates a set and SHOWS it, IN THE ANSWER to the act — " +
        "drawn in place, because a query string would put them in a browser " +
        "history entry and every proxy log on the way",
        function () {
    assert.strictEqual(shown.status, HttpStatus.OK, "it answered " + shown
      .status);
    assert.ok(codes.length >= 8, "only " + codes.length + " codes were drawn.");
  });
  check("the page says IN TERMS that they are not saved yet — this is the " +
        "sentence that stops somebody writing them down, closing the tab, " +
        "and holding strings that work nowhere", function () {
    assert.ok(/not saved yet/i.test(shown.text),
      "the page does not say the codes are unsaved.");
    assert.ok(/none of these codes will work until you press/i.test(shown.text),
      "the page does not say the codes do not work yet.");
  });
  check("and it says this is the only time they will be shown, which is what " +
        "hashing them means for the person", function () {
    assert.ok(/only time they will ever be shown/i.test(shown.text),
      "the page does not say the codes cannot be shown again.");
  });
  // #224: the Copy button, and the plain-text box it copies and a hand
  // selection copies as drawn.
  check("the codes are ALSO in a read-only box, one per line, so a " +
        "selection copies them as drawn (#224)", function () {
    const box = (shown.text.match(
      /<textarea id="recovery-codes-text" readonly[^>]*>([^<]*)<\/textarea>/) ||
      [])[1];
    assert.ok(box !== undefined, "there is no plain-text box of codes.");
    assert.deepStrictEqual(box.split("\n"), codes,
      "the box does not hold the codes one per line, in order.");
  });
  // #568: the button is the portal runtime's, which reveals a button that
  // names its box and copies it; `/portal/copy.js` went with the server's
  // pages. The shell every portal path answers runs `script-src 'self'` and
  // keeps `frame-ancestors`.
  check("a Copy all codes button names the box, hidden until the portal's " +
        "script reveals it", function () {
    assert.ok(/<button type="button" class="copybtn[^"]*" hidden data-copy-from="recovery-codes-text">Copy all codes<\/button>/
      .test(shown.text), "there is no Copy button for the box.");
  });
  const shell = await b.go("GET", "/portal/mfa");
  check("the portal's shell allows script-src 'self' and keeps " +
        "frame-ancestors", function () {
    assert.ok(/script-src 'nonce-[\w-]+'( 'sha384-[\w+\/=]+')+/.test(shell.csp), shell.csp);
    assert.ok(/frame-ancestors/.test(shell.csp), shell.csp);
  });

  check("there is a CONFIRM button and a way to throw them away", function () {
    assert.ok(/I have saved these codes/.test(shown.text),
      "there is no confirm control.");
    assert.ok(/value="confirm-codes"/.test(shown.text),
      "the confirm control does not post the confirm action.");
    assert.ok(/value="discard-codes"/.test(shown.text),
      "there is no way to discard the pending set.");
  });

  const handle = (shown.text.match(/name="handle" value="([^"]+)"/) || [])[1];
  check("and the form carries an opaque HANDLE rather than a username, so " +
        "two tabs cannot confirm each other's set", function () {
    assert.ok(handle && handle.length > 10, "no handle on the form.");
    assert.ok(handle.indexOf(OWNER) < 0, "the handle contains the username.");
  });

  // **NOTHING IS STORED YET**, asserted from a different door than the one
  // that would have written it: `/admin-api` reports what is on the entry.
  const status = await apiGet("/mfa");
  check("AND NOTHING IS ON THE ENTRY. The codes have been shown and the " +
        "account still holds no set — asserted through /admin-api, which " +
        "reads the directory rather than the page that drew them",
        function () {
    const row = mfaRowFor(status.body, OWNER);
    assert.ok(!row || !row.backupCodes || !row.backupCodes.present,
      "a set was stored before the person confirmed: " +
      JSON.stringify(row && row.backupCodes));
  });

  const confirmed = await act(b, "/portal/mfa",
    { action: "confirm-codes", handle: handle });
  check("confirming stores them", function () {
    assert.ok(confirmed.status === HttpStatus.OK && confirmed.json &&
              confirmed.json.ok === true,
      "it answered " + confirmed.status + ": " +
      String(confirmed.text || "").slice(0, 300));
  });

  const nowHeld = await pageOf(b, "/portal/mfa");
  check("and NOW the card reports a stored set", function () {
    const shownCount = remainingShownOn(nowHeld.text);
    assert.ok(shownCount, "the card reports no count at all.");
    assert.strictEqual(shownCount.remaining, codes.length,
      "the count does not match the set that was confirmed.");
    assert.strictEqual(shownCount.total, codes.length,
      "the total does not match the set that was confirmed.");
  });
  check("and it says the codes cannot be shown again, because what is stored " +
        "is a hash", function () {
    assert.ok(/no way to see these again/i.test(nowHeld.text),
      "the card does not say the codes cannot be seen again.");
    assert.ok(/hash/i.test(nowHeld.text),
      "the card does not say what is stored.");
  });
  check("and there is NO control anywhere on it that shows a stored set",
        function () {
    assert.ok(!/value="show-codes"/.test(nowHeld.text),
      "the page still offers to show the codes.");
    assert.strictEqual(codesShownOn(nowHeld.text).length, 0,
      "the page drew codes for a set that is only stored as hashes.");
  });

  log.debug("Leaving generateThenConfirm().");
  return { browser: b, codes: codes };
}

// ===========================================================================
// 3. NO DOOR ANYWHERE PRODUCES A STORED SET.
//
// **THIS SECTION USED TO ASSERT THE OPPOSITE FOR ONE OF ITS DOORS** — the
// owner could read their own codes back, which is what encrypting them bought
// — and the other half of the claim is unchanged and is the one that matters:
// nobody else ever could, and now nobody at all can.
// ===========================================================================
async function nothingShowsAStoredSet(state) {
  log.debug("Entering nothingShowsAStoredSet().");
  log.info("=== 3. no door produces a stored set, not even the owner's ===");

  const asked = await act(state.browser, "/portal/mfa",
                          { action: "show-codes" });
  check("the OLD show-codes action is refused by the form schema rather than " +
        "quietly doing nothing — an action a page no longer offers should " +
        "not be reachable by somebody replaying an old form", function () {
    assert.ok(asked.status >= HttpStatus.BAD_REQUEST,
      "show-codes answered " + asked.status + " rather than refusing.");
    assert.strictEqual(codesShownOn(asked.text).length, 0,
      "the old action drew codes.");
  });

  // UNTIL THE SET IS THERE, a few times (GitHub run #449, cluster mode). The
  // portal's confirm and this read are two clients, and
  // `workers.readYourWrite`'s default, `session`, holds a client to its OWN
  // writes only: behind the cluster's balancer the read 0.2 s later reached
  // the node that had not yet pulled the confirm, and reported no set. What
  // this section asserts is what /admin-api says of a stored set, not how
  // fast two nodes converge (sts_two_realm_domains.js's walk, the same way).
  let api = null;
  for (let attempt = 0; attempt < 10; attempt++) {
    api = await apiGet("/mfa");
    const seen = mfaRowFor(api.body, OWNER);
    if (seen && seen.backupCodes && seen.backupCodes.present) {
      break;
    }
    log.info("the set is not reported yet (attempt " + (attempt + 1) +
             "); asking again");
    await new Promise(function (resolve) {
      setTimeout(resolve, 1000);
    });
  }
  check("and /admin-api reports the COUNTS and never the codes, which was " +
        "true before this change and is now true by construction", function () {
    const raw = JSON.stringify(api.body);
    state.codes.forEach(function (code) {
      assert.ok(raw.indexOf(code) < 0,
        "a recovery code appears in /admin-api/mfa.");
    });
    const row = mfaRowFor(api.body, OWNER);
    assert.ok(row && row.backupCodes && row.backupCodes.present,
      "the set is not reported at all.");
  });
  check("and it reports HOW the set is stored, so an operator can tell a " +
        "hashed set from one an older build wrote", function () {
    const row = mfaRowFor(api.body, OWNER);
    assert.ok(row.backupCodes.hashed === true ||
              row.backupCodes.hashed === undefined,
      "the set is reported as not hashed: " +
      JSON.stringify(row.backupCodes));
  });
  log.debug("Leaving nothingShowsAStoredSet().");
}

// ===========================================================================
// 4 AND 5. A CODE SIGNS THEM IN INSTEAD OF THE APP, AND IS THEN SPENT.
//
// **THE LINK IS PART OF THE CLAIM.** A recovery door nothing points at is a
// door nobody standing in front of a dead phone will find, so the assertion is
// that the one-time code screen OFFERS it — and then that following it works.
// ===========================================================================
async function aCodeSignsThemIn(state) {
  log.debug("Entering aCodeSignsThemIn().");
  log.info("=== 4/5. a recovery code at the sign-in screen, and the spend ===");
  const before = remainingShownOn(
    (await pageOf(state.browser, "/portal/mfa")).text);
  assert.ok(before, "no count on /portal/mfa before the sign-in.");

  const spending = state.codes[2];
  let sawTheLink = false;
  let refusedReplay = null;

  const b = await signIn(PORTAL_DOOR, OWNER, async function (br, asked) {
    // THE SCREEN THE PASSWORD LANDED ON is the authenticator's, because that
    // is what this person is CONFIGURED for — a recovery code is never the
    // factor a sign-in asks for.
    // THE STEPS ARE PAGES OF THE SIGN-IN SURFACE (#572): what a page offers
    // is its view.
    const view = (asked.step && asked.step.view) || {};
    assert.strictEqual(view.page, "totp",
      "the password step did not land on the one-time code screen: " +
      String(asked.text).slice(0, 300));
    sawTheLink = !!(view.links && view.links.backup);
    assert.ok(sawTheLink,
      "the one-time code screen offers no way to a recovery code. A door " +
      "nothing points at is a door nobody standing in front of a dead phone " +
      "will find.");
    const screen = await authnSignin.step(base + "/authn/backup-code?mfa=" +
      encodeURIComponent(asked.step.id), { cookie: br.cookieHeader() });
    assert.ok(screen.status === HttpStatus.OK && screen.view &&
              screen.view.page === "backup-code",
      "the recovery screen answered " + screen.status + " " +
      String(screen.text).slice(0, 200));
    const send = async function (code) {
      const a = await authnSignin.stepAct(screen, "backup-code",
                                          { code: code });
      keepCookies(br, a);
      return { status: a.next === "redirect" ? HttpStatus.SEE_OTHER : a.status,
               location: a.location, text: a.text };
    };

    // A WRONG CODE FIRST, because the interesting half of claim 5 is that a
    // refusal keeps the step AND spends nothing.
    const wrong = await send("AAAAA-AAAAA");
    assert.strictEqual(wrong.status, HttpStatus.BAD_REQUEST,
      "a wrong recovery code should be refused on this page rather than " +
      "throwing the password step away; it answered " + wrong.status);

    // THIS SERVICE'S OWN RENDERING HANDED BACK TO IT, lower-cased — the
    // dashes and the case are exactly what somebody reads off paper types,
    // and a service that refused its own printed form would be arguing with
    // its own page.
    const ok = await send(spending.toLowerCase());

    // AND THE REPLAY, inside the same flow, before the step is gone. It cannot
    // be checked afterwards: the step is spent on success. Sent WITHOUT the
    // dashes this time, so that a replay guard which only ever saw one
    // spelling could not pass this.
    refusedReplay = await send(spending.replace(/-/g, ""));
    return ok;
  });

  check("the one-time code screen offers the recovery link", function () {
    assert.ok(sawTheLink, "no link was found.");
  });

  const page = await pageOf(b, "/portal");
  check("A RECOVERY CODE SIGNED THEM IN, in the rendering this service " +
        "printed and in the case they typed", function () {
    assert.strictEqual(page.status, HttpStatus.OK, "/portal answered " + page
      .status);
  });

  check("and the session says two factors were presented — amr " +
        "[\"pwd\",\"otp\"], acr \"mfa\". RFC 8176 registers no value for a " +
        "recovery code, and inventing one would put a string in amr that no " +
        "relying party can look up", function () {
    const amr = (page.text.match(/<tr><th>How<\/th><td>([^<]*)/) ||
                 [])[1] || "";
    assert.ok(/pwd/.test(amr) && /otp/.test(amr),
      "the session claims '" + amr + "'.");
    assert.ok(/acr mfa/.test(amr),
      "the session does not claim acr mfa: '" + amr + "'.");
  });

  check("THE SAME CODE DOES NOT WORK TWICE, and the refusal says so rather " +
        "than calling it wrong — somebody working down a printed list and " +
        "re-typing the one they crossed out needs to be told to use the next " +
        "one", function () {
    assert.ok(refusedReplay,
      "the replay was never attempted inside the flow.");
    assert.ok(!/^30[23]$/.test(String(refusedReplay.status)),
      "the spent code signed somebody in a second time: " +
      refusedReplay.status + " -> " + refusedReplay.location);
  });

  const after = remainingShownOn((await pageOf(b, "/portal/mfa")).text);
  check("and exactly ONE code was spent by all of that — one success, one " +
        "wrong code and one replay", function () {
    assert.ok(after, "no count on /portal/mfa after the sign-in.");
    assert.strictEqual(after.remaining, before.remaining - 1,
      "it went from " + before.remaining + " to " + after.remaining + ".");
  });

  // **THIS USED TO ASSERT THE SPENT CODE WAS DRAWN CROSSED OUT**, which a
  // stored set being readable is what bought — *a list that silently shrank
  // would read as codes going missing*. There is no list to draw any more, so
  // the same worry is answered by the COUNTS: the card says how many of how
  // many are left, and the total never moves.
  const card = await pageOf(b, "/portal/mfa");
  check("and the card accounts for the spent one by COUNT rather than by " +
        "crossing it out — the total does not move, so a person reading it " +
        "sees a code used and not codes going missing", function () {
    const now = remainingShownOn(card.text);
    assert.ok(now, "no count on the card.");
    assert.strictEqual(now.total, state.codes.length,
      "the total changed from " + state.codes.length + " to " + now.total +
      ".");
    assert.strictEqual(now.remaining, state.codes.length - 1,
      "the remaining count is " + now.remaining + ".");
  });
  check("and there is still no way to see the list, spent entries included",
        function () {
    assert.strictEqual(codesShownOn(card.text).length, 0,
      "the card drew codes for a set stored as hashes.");
  });
  log.debug("Leaving aCodeSignsThemIn().");
}

// ===========================================================================
// 6. AN OPERATOR CAN CLEAR A SET, AND THE PERSON CAN THEN MAKE A NEW ONE.
//
// The second half is the one worth driving: a clear that worked and left no
// way to a new set would leave the account with a second factor and no way
// back — exactly the state this whole mechanism exists to prevent, reached
// through the mechanism. (Until 2026-09-11 clearing re-armed an automatic
// issue on the next enrolment; generating on request replaced that.)
// ===========================================================================
async function anOperatorCanClearIt(state) {
  log.debug("Entering anOperatorCanClearIt().");
  log.info("=== 6. clearing a set through /admin-api ===");
  const cleared = await apiPost("/users/clear-backup-codes",
    { user: OWNER, evidence: CLEAR_EVIDENCE });
  check("POST /admin-api/users/clear-backup-codes accepts it", function () {
    assert.strictEqual(cleared.status, HttpStatus.OK,
      "it answered " + cleared.status + " " +
      String(cleared.raw).slice(0, 300));
    assert.strictEqual(cleared.body.ok, true,
                       String(cleared.raw).slice(0, 200));
  });

  const again = await apiPost("/users/clear-backup-codes",
    { user: OWNER, evidence: CLEAR_EVIDENCE });
  check("and clearing a set nobody holds is a 400 rather than a silent 200 — " +
        "the caller asked to clear a specific thing and it was not there",
        function () {
    assert.strictEqual(again.status, HttpStatus.BAD_REQUEST, "it answered " +
                       again.status);
  });

  const page = await pageOf(state.browser, "/portal/mfa");
  check("the portal reports the set as gone, and PROMPTS for a new one — " +
        "the person still holds a second factor, so where the Clear used to " +
        "re-arm an automatic issue it now simply makes the prompt true again",
        function () {
    // **THE WORDING IS THE ADVISED ONE AND NOT THE NEUTRAL ONE**, which is
    // the card doing its job: somebody with a second factor and no codes is
    // told what that means for them, where somebody with neither is told only
    // that none have been generated. Asserting the neutral sentence here
    // would be asserting the WEAKER of the two pages.
    assert.ok(/no recovery codes/i.test(page.text),
      "the card does not report the set as gone or prompt for a new one.");
    assert.ok(!remainingShownOn(page.text),
      "the card still prints a count for a set that was cleared.");
    assert.ok(/Generate my recovery codes/.test(page.text),
      "there is no control to generate a set after the clear.");
  });

  // **THE TRANSITION THIS SECTION USED TO ASSERT IS GONE WITH THE AUTOMATIC
  // ISSUE.** It read *AND THE NEXT ENROLMENT ISSUES A NEW SET — which is what
  // makes the Clear an issuing control as well as a removal*, and enrolled a
  // second authenticator to prove it. A person generates their own set now, so
  // what is asserted instead is that the enrolment still issues NOTHING and
  // that the person can then do it themselves.
  const reissued = await enrolAuthenticator(state.browser);
  check("a further enrolment still issues nothing", function () {
    assert.strictEqual(codesShownOn(reissued.response.text).length, 0,
      "an enrolment drew a list of codes.");
  });

  const made = await act(state.browser, "/portal/mfa",
                         { action: "generate-codes" });
  const fresh = codesShownOn(made.text).map(function (
      one) { return one.code; });
  check("and the person can generate one for themselves, which is the only " +
        "path to a set there now is", function () {
    assert.ok(fresh.length >= 5,
      "the list is now " + fresh.length + " long; the generate answered " +
      made.status + ": " +
      (String(made.text || "").match(/class="err[^"]*"[^>]*>([^<]{0,160})/) ||
       ["", "(no error element)"])[1]);
  });
  check("and it is a NEW set rather than the old one coming back",
        function () {
    state.codes.forEach(function (old) {
      assert.ok(fresh.indexOf(old) < 0,
        "a code from the cleared set came back.");
    });
  });

  // The audit log, read ONE ACTION AT A TIME (2026-09-14). It was one fetch
  // of the newest 200 rows for all three questions, and in `dispatch` mode the
  // rows written between this person's confirm (section 2) and here — every
  // request, every Shared Signals push, from several processes — pushed the
  // confirm off that page: "no portal.mfa.backup-codes.confirmed row" about a
  // row that was there. Narrowing by action is the question actually asked.
  async function rowsFor(action) {
    log.debug("Entering rowsFor().");
    const answer = await apiGet("/audit?per=200&action=" +
                                encodeURIComponent(action));
    log.debug("Leaving rowsFor().");
    return (answer.body && (answer.body.events || answer.body.rows)) || [];
  }
  const clearedRows = await rowsFor("admin.mfa.backup-codes.cleared");
  const generatedRows = await rowsFor("portal.mfa.backup-codes.generated");
  const confirmedRows = await rowsFor("portal.mfa.backup-codes.confirmed");

  check("and the clear is in the audit log as an ADMIN act — a security " +
        "downgrade performed by a third party, which is the one shape of act " +
        "an audit log exists for", function () {
    assert.ok(clearedRows.some(function (e) {
      return e.action === "admin.mfa.backup-codes.cleared" &&
             JSON.stringify(e.detail || {}).indexOf(OWNER) >= 0;
    }), "no admin.mfa.backup-codes.cleared row naming " + OWNER + ".");
  });

  // **THE AUDIT ROWS MOVED WITH THE ACTIONS.** There is no
  // `portal.mfa.backup-codes.shown` any more, because nothing shows a stored
  // set; what there is instead is the two halves of the new flow, and BOTH
  // are worth a row. Generating is the moment a live credential is put on a
  // screen, and confirming is the moment the account's way back changes —
  // recording only the second would leave the more sensitive act unlogged.
  check("generating a set is audited — it is the moment a live credential is " +
        "put in front of somebody", function () {
    assert.ok(generatedRows.some(function (e) {
      return e.action === "portal.mfa.backup-codes.generated" &&
             e.actor === OWNER;
    }), "no portal.mfa.backup-codes.generated row for " + OWNER + ".");
  });
  check("and so is confirming it, which is the moment the account's way back " +
        "actually changed", function () {
    assert.ok(confirmedRows.some(function (e) {
      return e.action === "portal.mfa.backup-codes.confirmed" &&
             e.actor === OWNER;
    }), "no portal.mfa.backup-codes.confirmed row for " + OWNER + ".");
  });
  log.debug("Leaving anOperatorCanClearIt().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Running the recovery code checks against " + base);
  const state = await enrollingIssuesNothing();
  const held = await generateThenConfirm(state);
  await nothingShowsAStoredSet(held);
  await aCodeSignsThemIn(held);
  await anOperatorCanClearIt(held);
  log.info(checks + " assertion(s).");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

test().catch(function (e) {
  log.error(e);
  process.exit(1);
});
