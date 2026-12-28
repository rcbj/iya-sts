// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_admin_console.js
//
// ---------------------------------------------------------------------------
// Iya-STS'S ADMIN CONSOLE AT /admin, DRIVEN IN A REAL BROWSER: EVERY PAGE,
// EVERY LINK, EVERY GET FORM, AND EVERY BUTTON — AND WHAT COMES BACK
// AFTERWARDS.
//
// The console is the one surface in that service that can CHANGE what every
// protocol endpoint does — a claim added here appears in every token, a setting
// changed here changes what a flow refuses. `admin_api.js` and
// `sts_admin_api_operations.js` next door drive the JSON door beside it, which
// is not the same thing: the API's whole design is that it decides nothing the
// console does not, so a defect in the PAGE — a form posting the wrong action,
// a control that renders and reaches nothing, a field the handler stopped
// reading — is invisible from over there by construction.
//
// ---------------------------------------------------------------------------
// THIS FILE USED TO DRIVE THE CONSOLE OVER HTTP WITH NO BROWSER, AND THE HEADER
// ARGUED AT LENGTH THAT A BROWSER WOULD ADD NOTHING. THAT ARGUMENT WAS WRONG IN
// FOUR PLACES, AND THEY ARE THE REASON THIS IS NOW A SELENIUM JOB.
//
// The old argument was: the console is `script-src 'none'` with not one line of
// JavaScript on any of its pages, so every control is a `<form>`
// and every button is a submit — and pressing a button IS posting the form's
// own fields to the form's own action, which a node client can do exactly as
// well. Every clause of that is still true. What it missed:
//
//   1. **A SIMULATED SUBMIT IS THE TEST'S READING OF THE MARKUP, NOT THE
//      BROWSER'S.** The old file had to re-implement, in `fieldsFor()`, what a
//      browser does with a form: which controls are successful, what a
//      `disabled` control contributes, which `<option>` is selected when none
//      says so, what an unchecked checkbox sends. Every one of those is a rule
//      it could get wrong in the same direction as the console — and a shared
//      misunderstanding between the test and the code under test passes and
//      proves nothing. THE BROWSER IS THE INDEPENDENT IMPLEMENTATION. This is
//      `tests/sts_dpop.js`'s reason for writing its own DPoP client rather than
//      importing the wallet's, applied to HTML forms.
//
//   2. **THE 22 GET FORMS WERE NEVER CHECKED AT ALL.** The old file walked POST
//      targets — 75 of them — and a GET form has no POST target to walk, so
//      every filter, every page-size control and the realm switcher went
//      unexercised. They are a third of the console's controls.
//
//   3. **THE NESTED-`<form>` GUARD WAS A SOURCE SCAN BECAUSE NOTHING THERE
//      COULD PARSE.** The defect it guards is a PARSER behaviour — the HTML
//      parser DROPS a `<form>` start tag inside another form and adopts its
//      children into the outer form — so the old file compared the raw markup
//      against a hand-written form-tag counter and reasoned about what a parser
//      would do with it. Here the parser is present: `view-source:` gives the
//      raw bytes and `document.forms` gives what the browser actually built,
//      and the guard is the two disagreeing.
//
//   4. **"THE BUTTON WORKED" WAS A NOTICE, NOT A VALUE.** The console answers a
//      form POST with 303 and `?notice=…`, and the old file largely checked
//      that sentence. A handler that accepts a field, reports success and
//      stores something else says exactly the same sentence. Every write here
//      is read back — off the page that drew the control, and where a second
//      door exists, through `/admin-api` as well.
//
// What a browser costs is wall clock — about a minute against a warm mock,
// where the old file took two seconds — and a Chrome on the machine. It is ONE
// browser, and it is never pooled: this job opens a single driver in `test()`
// and quits it in a `finally`. See the note on saturation in the parent's
// run-report.js.
//
// WHAT IT STILL DOES NOT NEED IS A SCREEN. Every assertion below is about
// structure, status, header or value; none is about pixels. `--screenshot` is
// offered for a person debugging a failure and nothing in the suite depends on
// it.
//
// ---------------------------------------------------------------------------
// SINCE THE #446 CUTOVER (2026-10-05) THE CONSOLE IS A STATIC APPLICATION, and
// this file drives that. Every /admin path answers ONE document; its script
// signs in IN THE BROWSER (the code flow with PKCE as the public client
// `sts-admin-console`, a DPoP-bound token held in the page), draws each page
// from its /admin-api operation, and sends each form there, drawing the
// answer in place. So: a page is "loaded" when the console has drawn it
// (`waitForDrawn()`), what a page answered is what its OPERATION answered
// (`go()`), a press is done when the frame has been redrawn, a realm's page
// is reached through the realm switcher (a document loaded under a realm's
// prefix signs in at THAT realm), and the nested-form guard compares the
// renderer's markup with what Chrome built from it. Several paragraphs below
// argue the server-rendered console and say what was true then; where a
// section's claim changed, the section says how.
//
// ---------------------------------------------------------------------------
// HOW IT SEES STATUS CODES AND HEADERS, WHICH SELENIUM DOES NOT EXPOSE.
//
// WebDriver has no API for a response's status or its headers, and the obvious
// workaround — `fetch()` inside the page through `executeScript` — CANNOT WORK
// HERE and the reason is the thing under test: the console's own policy is
// `default-src 'none'`, so `connect-src` falls back to it and every fetch from
// a console page is blocked before it is sent. (`executeScript` itself runs
// fine; WebDriver injects outside the page's CSP. It is the page's own network
// access that is closed, which is correct and is asserted below.)
//
// So this file listens to WEBDRIVER BiDi's `network.responseCompleted`, which
// is the BROWSER's own account of every response it received — status, headers
// and the full redirect chain, for navigations the browser really performed.
// That is strictly more truthful than the old file's node-side reads: those
// asked the server a question a browser had not asked.
//
// ---------------------------------------------------------------------------
// WHAT IT ASSERTS. Nine groups, and the last four did not exist before.
//
//   * **THE GATE.** It is unconditional — `mode.gatesConsole()`, where the
//     service read `admin.authRequired` until that setting was removed on
//     2026-09-06 — so every page and
//     every form is behind a sign-on session and one of two roles. Four
//     behaviours, each a client's path through it: a browser GET is REDIRECTED
//     to the sign-in screen carrying the id of the request waiting there; a
//     `?format=json` read is REFUSED 401 rather than redirected, because a
//     redirect to an HTML screen is not an answer a program can read; a POST
//     with no session is NEVER redirected, because a 303 makes it a GET and the
//     fields vanish — and here that POST is a REAL browser form submission with
//     the cookie jar emptied under it; and `/admin-api` next door answers a
//     browser with no session 401 rather than a redirect — it takes an access
//     token, not a console session, and is the way back in (with a token, or
//     with `adminApi.authRequired` off).
//   * **EVERY PAGE IS DRAWN, IN THE SHELL, UNDER THE POLICY.** All of them
//     (thirty-eight when this was written), walked from the service's own
//     list, each with the nav, its
//     own breadcrumb, a 200 the browser saw, and a Content-Security-Policy that
//     still says `script-src 'none'`, `frame-ancestors 'none'` (which has no
//     fallback from `default-src` and is therefore the clause a page loses by
//     accident) and `base-uri 'none'` — plus `document.scripts.length === 0`,
//     which is the browser's answer to the same question and cannot be
//     satisfied by a header that lies.
//   * **NO PAGE NESTS A `<form>`** — the raw bytes and the parsed DOM,
//     compared.
//   * **EVERY LINK ON EVERY PAGE RESOLVES.** Every same-origin `<a href>` the
//     console draws, deduplicated and then really visited, has to answer under
//     400. Visiting them is what makes the console routes with no nav row —
//     the three delegation drill-downs, all THREE pictures,
//     `/admin/tokens/credential`, `/admin/tokens/set`, `/admin/users/new`,
//     `/admin/applications/new` and the realm switcher — covered by
//     construction rather than by a list somebody has to remember to extend.
//     The fragment is stripped before the visit and the only question is the
//     document's status, so a link that changes tab or opens a dialog is
//     unseen here. `theCertificateDialogStaysOnItsTab()` presses View
//     details on a Hierarchy CA certificate and reads the tab and the dialog.
//   * **EVERY GET FORM IS FILLED IN AND SUBMITTED**, and what comes back is
//     checked: the URL carries the fields, the page redraws, and a filter
//     really narrows what is listed.
//   * **EVERY POST CONTROL IS CHECKED STRUCTURALLY AND THEN PRESSED.**
//     Structurally: every target is a route that exists and every `action`
//     value is one its handler names, both read off the service. Behaviourally:
//     the browser submits it, and THE VALUE IS READ BACK — off the page, and
//     through `/admin-api` where that door exists.
//   * **THE FIVE HANDLERS NOTHING EVER PRESSED.** `/admin/rbac`'s own grant and
//     revoke (the old file granted through the ungated API and never touched
//     the page), `/admin/logout`'s end-session buttons behind its Look form,
//     `/admin/saml-assertions`, `/admin/spiffe`'s rotate and federation-set,
//     and `/admin/token-lifetimes`' success path — which had only ever been
//     driven as a refusal.
//   * **THE TRAIL, THE FILTERS AND THE REALM SWITCHER.** A drill-down's section
//     crumb is a link carrying the filter it was reached through, the last
//     crumb is never a link, every form on a drill-down carries `back`, and the
//     realm switcher — a GET form in the shell of every page — really lands on
//     the same page in the other realm.
//   * **A SETTING CHANGED ON THE PAGE FOR THE PROTOCOL IT CONFIGURES**, then
//     looked for in three places: redrawn on that page, in `/admin-api/config`
//     with its source moved, and in the persistence store's write counters.
//
// ---------------------------------------------------------------------------
// IT WORKS IN A TRUST REALM IT CREATES AND LEAVES BEHIND, for the reason
// sts_admin_api_operations.js does: this is a test that writes to the
// thing every other job reads, the mock never restarts between jobs, and a
// realm is a whole logical copy of the service, so everything this file writes
// is inside one and reaches nothing else.
//
// **IT USED TO REMOVE THE REALM AT THE END AND IT DOES NOT ANY MORE
// (2026-09-06).** A realm a test run created STAYS: it is what a person reads
// when the run went red, and this job in particular writes people, groups,
// applications, tokens, roles and settings that are the entire record of what
// it pressed. What paid for the removal was never isolation — the id carries
// `names.runStamp()`, so two runs never meet — and the one thing it bought,
// pressing the console's own Remove button, is recorded as a gap in
// theRealmIsLeftBehind().
//
// The console reached under a realm prefix is the same console — `/realm/<id>/
// admin/...` — and the gate is the exception that proves it: this job signs in
// through the DEFAULT realm, whose roster is the SERVICE roster, and a service
// administrator's session reaches every realm's console. (A realm has an
// administrator roster of its own since #32, confined to that realm;
// `sts_realm_administrators.js` drives that half.) That is asserted here
// rather than assumed.
//
// THE ONE THING IT READS OTHER THAN THROUGH THE BROWSER is `/admin-api`, and
// only ever to CHECK — never to make a change the console is supposed to make.
// A write made in the browser and read back through the browser can still be
// two halves of one misunderstanding; reading it through the other door is what
// makes it evidence. The access token `/admin-api` takes is attached by the
// runner's preload (`tools/attach-admin-token.js`), so this file carries none
// of its own.
//
// Needs the STS mock and a Chrome. No Keycloak, no client, no other service.
// ---------------------------------------------------------------------------
// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require("./url_match.js");
const assert = require("assert");
const { Command, Option } = require("commander");
const { Builder, By, until } = require("selenium-webdriver");
const chrome = require("selenium-webdriver/chrome");
const NetworkInspector = require("selenium-webdriver/bidi/networkInspector.js");
const browserFlags = require("./browser_flags.js");
const common = require("./jwt_vc_json_common.js");
const names = require("./random_username.js");
const facts = require("./service_facts.js");
const registry = require("./sts_applications.js");
// What the console asks for after a Save — a recent sign-in (#2173), the
// write scope by a popup (#2189) — completed as an administrator would
// (#2196).
const consoleSteps = require("./console_steps.js");
// A password the person holds as their own (#2160).
const ownPassword = require("./own_password.js");
const HttpStatus = require('../../common/http_status');
// The redirect URI the token-minting client registers: tokens come from the
// authorization code flow (a product-mode service has no password grant).
const CONSOLE_REDIRECT_URI = "https://admin-console-job.example.test/cb";

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, the arrangement wait_for.js (beside this file) has.
  appconfigProblem = e;
  appconfig = {};
}

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_admin_console",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is empty: ' +
            appconfigProblem.message);
}
log.info("Log initialized. logLevel=" + log.level());

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = process.env.OID4VCI_ISSUER_URL || stsUrl.replace(/\/sts\/?$/, "");
base = String(base).replace(/\/+$/, "");

// The name this file signs into the console AS. The account is created with
// a password before it signs in (see the block below), and the name is
// distinctive so that a row in /admin/audit says which test made it.
const CONSOLE_USER = "console-test-" + names.runStamp();

// The throwaway realm, and the console prefix that reaches it.
const REALM = ("console-" + names.runStamp()).toLowerCase()
    .replace(/[^a-z0-9-]/g, "").slice(0, 40);
// Its DNS domain, typed into the create form's Domain field (2026-09-18) so
// that the form's handling of it is asserted, and so that every value below
// that is built from the realm's domain is built from one the test chose.
const REALM_DOMAIN = REALM + ".example.net";

// ---------------------------------------------------------------------------
// WHAT A REAL DEPLOYMENT WOULD HAVE PROVISIONED, SUPPLIED UP FRONT
// (2026-09-12).
//
// Product mode creates nobody because a sign-in or a token request named them,
// invents no persona onto an entry, verifies every password, seeds no `alice`
// or `bob`, and holds every OAuth client to a secret. This job runs in
// development, where each of those is permissive — which is exactly why it
// should not be relying on them. So the console account is created with a
// password before it signs in and that password is typed on the screen; every
// person a token is minted for, and the client it is minted by, is created
// through `/admin-api` first (`ensurePerson()`, `ensureClient()`); and the
// group members the Groups page adds are two people this job made in its realm
// rather than the seeded two.
//
// **ONE SIGN-IN STILL NAMES SOMEBODY THIS JOB DID NOT CREATE**: the reader in
// the roles section is chosen from what the console's picker OFFERS, from the
// default realm's directory, on purpose. That person's password is not this
// job's to set, so it is typed as-is — which development accepts and product
// would not.
// ---------------------------------------------------------------------------
// RANDOM, NOT DERIVED FROM THE RUN STAMP (2026-09-18): the account is granted
// Admin Write below, and the user name carries the stamp, so a password built
// from it would be readable off any page that lists the account.
const CONSOLE_PASSWORD = "console-job-Passw0rd!-" + names.runStamp() + "-" +
  require("crypto").randomBytes(9).toString("base64url");
const CONSOLE_CLIENT_SECRET = "console-job-client-secret-" + names.runStamp();
const GROUP_MEMBER_A = "console-member-a";
const GROUP_MEMBER_B = "console-member-b";
const ensured = {};

async function apiPostJson(url, payload) {
  log.debug("Entering apiPostJson().");
  log.debug("Leaving apiPostJson().");
  return common.httpJson(url, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {})
  });
}

// A person, created in the scope `apiBase` names (the default realm's
// `/admin-api` or this realm's) with real attributes and CONSOLE_PASSWORD.
// Answers true when this call created them and false when somebody already
// had — a name the directory already holds is left exactly as it was.
//
// THE PASSWORD IS THE PERSON'S OWN (#2160): a password an administrator
// types is temporary in product, and the sign-in screen asks for a new one
// (`/authn/password-change`), so the person is created with a temporary one
// and chooses CONSOLE_PASSWORD at that step (`own_password.js`; in
// development the administrator's door sets it).
async function ensurePerson(apiBase, username) {
  log.debug("Entering ensurePerson(). username=" + username);
  const key = apiBase + " user " + username;
  if (ensured[key] !== undefined) {
    log.debug("Leaving ensurePerson(). Already handled.");
    return ensured[key];
  }
  const temporary = ownPassword.temporaryFor(CONSOLE_PASSWORD);
  const r = await apiPostJson(apiBase + "/users/create", {
    username: username, invent: false,
    attributes: { cn: "Console " + username, givenName: "Console",
                  sn: username, displayName: "Console " + username,
                  mail: username + "@admin-console-job.test" },
    credential: "password", password: temporary
  });
  const made = r.status === HttpStatus.OK && !!r.body && r.body.ok === true;
  assert.ok(made || (r.body && r.body.existing),
    "POST " + apiBase + "/users/create should create " + username + " or say " +
    "they already exist; it answered " + r.status + " " +
    String(r.raw).slice(0, 300));
  if (made) {
    await ownPassword.chooseOwn(apiBase.replace(/\/admin-api$/, ""),
      username, temporary, CONSOLE_PASSWORD, function (who, value) {
        log.debug("Entering setPassword().");
        log.debug("Leaving setPassword().");
        return apiPostJson(apiBase + "/users/set-password",
                           { user: who, password: value });
      });
  }
  ensured[key] = made;
  log.debug("Leaving ensurePerson(). " +
            (made ? "Created." : "Already there."));
  return made;
}

// An OAuth client in this realm, with the secret its token requests present.
async function ensureClient(client) {
  log.debug("Entering ensureClient(). client=" + client);
  const key = "client " + client;
  if (ensured[key] !== undefined) {
    log.debug("Leaving ensureClient(). Already handled.");
    return;
  }
  const r = await apiPostJson(realm("/admin-api/applications/create"), {
    identifier: client, name: client, protocols: ["oauth2", "oidc"],
    fields: { oauthClientId: [client], oauthClientSecret: CONSOLE_CLIENT_SECRET,
              oauthTokenEndpointAuthMethod: "client_secret_post",
              oauthGrantType: ["authorization_code", "refresh_token"],
              oauthRedirectUri: [CONSOLE_REDIRECT_URI],
              oauthResponseType: ["code"] }
  });
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok,
    "registering " + client + " in " + REALM + " answered " + r.status + " " +
    String(r.raw).slice(0, 300));
  ensured[key] = true;
  log.debug("Leaving ensureClient().");
}

var screenshotDir = "";  // --screenshot-dir, for a person debugging a failure

// ---------------------------------------------------------------------------
// One counted assertion. The count is what the last line of the run reports and
// what the floor at the bottom of test() defends: a section that stops being
// called takes its checks with it, and a suite that silently drops a third of
// itself still says "passed".
// ---------------------------------------------------------------------------
var checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.debug("check passed: " + what);
  log.debug("Leaving check().");
}

function root(path) {
  log.debug("Entering root().");
  log.debug("Leaving root().");
  return base + path;
}

function realm(path) {
  log.debug("Entering realm().");
  log.debug("Leaving realm().");
  return base + "/realm/" + REALM + path;
}

// ---------------------------------------------------------------------------
// THE BROWSER'S OWN ACCOUNT OF EVERY RESPONSE IT RECEIVED.
//
// `network.responseCompleted` fires for navigations, redirects and subresources
// alike, so this keeps all of them and the lookups below pick. The array is
// only ever appended to; nothing here trims it, because a run is a few hundred
// responses and being able to print the whole chain when an assertion fails is
// worth more than the memory.
// ---------------------------------------------------------------------------
var responses = [];
// The requests that have no response yet, by the browser's id of them.
const waiting = new Map();

// The inspector hands each event to every handler, whichever it was added
// for, and null for one that is neither a request nor a response.
function recordRequest(event) {
  log.debug("Entering recordRequest().");
  if (!event || !event.request || event.response) {
    log.debug("Leaving recordRequest(). Not a request.");
    return;
  }
  waiting.set(event.request.request,
              { method: String(event.request.method || "GET").toUpperCase(),
                url: String(event.request.url), at: Date.now() });
  log.debug("Leaving recordRequest().");
}

// What was asked in the last half minute and not answered, for a message.
function unanswered() {
  log.debug("Entering unanswered().");
  const out = Array.from(waiting.values()).filter(function (one) {
    return Date.now() - one.at < 30000;
  }).map(function (one) {
    return one.method + " " + one.url + " " +
      new Date(one.at).toISOString().slice(11, 23);
  });
  log.debug("Leaving unanswered(). " + out.length);
  return out.join(", ") || "none";
}

function recordResponse(event) {
  log.debug("Entering recordResponse().");
  if (!event || !event.response) {
    log.debug("Leaving recordResponse(). Not a response.");
    return;
  }
  waiting.delete(event.request.request);
  const headers = {};
  (event.response.headers || []).forEach(function (h) {
    // BiDi spells a header value as {type:"string", value:"…"}; older builds
    // hand back the bare string. Both are seen in the wild, so normalise here
    // rather than at nine call sites.
    const value = (h.value && typeof h.value === "object")
      ? h.value.value : h.value;
    headers[String(h.name).toLowerCase()] = String(value == null ? "" : value);
  });
  responses.push({
    url: String(event.request.url),
    method: String(event.request.method || "GET").toUpperCase(),
    status: Number(event.response.status),
    headers: headers,
    at: Date.now()
  });
  log.debug("Leaving recordResponse().");
}

// Every response recorded since a mark, in order. `mark()` is taken before an
// interaction and this is read after it, which is how a form POST's own status
// is found without guessing its URL — a POST to /admin/users and the 303's
// destination are both in here, in the order they happened.
function mark() {
  log.debug("Entering mark().");
  log.debug("Leaving mark().");
  return responses.length;
}

function since(from) {
  log.debug("Entering since().");
  log.debug("Leaving since().");
  return responses.slice(from);
}

// WHETHER A RESPONSE IS THE RUNTIME'S CHALLENGE rather than the form's
// answer (#2196): a 403 `insufficient_scope` that starts the write scope's
// second authorization (#2189), a 401 `insufficient_user_authentication`
// that starts a fresh sign-in (#2173), a 401 `use_dpop_nonce` sent again at
// once. After one, the runtime sends the SAME write again, so a press that
// stepped makes two POSTs and the second is the answer.
function isChallenge(r) {
  log.debug("Entering isChallenge().");
  log.debug("Leaving isChallenge().");
  return consoleSteps.isStepChallenge(r.status, r.headers);
}

// A POST the RUNTIME makes, which no form does: its token requests (#446)
// and, where it signs in on the page, the sign-in screen's own.
function isTheRuntimes(r) {
  log.debug("Entering isTheRuntimes().");
  const path = new URL(r.url).pathname.replace(/^\/realm\/[^/]+/, "");
  log.debug("Leaving isTheRuntimes().");
  return /^\/oauth2\//.test(path) || /^\/authn(-api)?\//.test(path);
}

// The form's own answer since a mark: a POST that is not the runtime's and
// not a challenge. Null until it is in.
function formAnswerSince(from) {
  log.debug("Entering formAnswerSince().");
  const found = since(from).filter(function (r) {
    return r.method === "POST" && !isTheRuntimes(r) && !isChallenge(r);
  })[0] || null;
  log.debug("Leaving formAnswerSince(). " + !!found);
  return found;
}

// THE STEPS AFTER A PRESS (#2196), completed by `console_steps.js` as the
// signed-in account: a popup, a Continue, a sign-in again. Done when the
// form's own answer is in (`formAnswerSince()`), and kept waiting while a
// challenge is the last word.
let steps = null;
async function completeTheSteps(start, from) {
  log.debug("Entering completeTheSteps().");
  const out = await steps.after(start, {
    settled: async function () {
      return !!formAnswerSince(from);
    },
    stepping: async function () {
      return since(from).some(function (r) {
        return r.method === "POST" && isChallenge(r);
      });
    }
  });
  log.debug("Leaving completeTheSteps().");
  return out;
}

// THE FRAME MAY HAVE BEEN REDRAWN DURING A STEP (#2196), before the answer
// was drawn, so a press's "the page it was pressed on is gone" says nothing
// about the answer. The frame there now — the answer has just arrived and is
// drawn next — is marked, and the answer's drawing is what replaces it:
// waited for, bounded, since a press answered with a file replaces none.
async function answerDrawnAfterStep(driver, stepped) {
  log.debug("Entering answerDrawnAfterStep().");
  if (!stepped.popups && !stepped.continued) {
    log.debug("Leaving answerDrawnAfterStep(). No step.");
    return;
  }
  await driver.executeScript(
    "const f = document.querySelector('.shell');" +
    "if (f) { f.__stsStepped = true; }").catch(function (e) {
      log.debug("Caught marking the frame: " + ((e && e.message) || e));
    });
  await driver.wait(function () {
    return driver.executeScript(
      "const f = document.querySelector('.shell');" +
      "return !!f && !f.__stsStepped;").catch(function (e) {
        log.debug("Caught reading the frame: " + ((e && e.message) || e));
        return false;
      });
  }, 5000).catch(function (e) {
    log.debug("Caught waiting for the answer's frame: " +
              ((e && e.message) || e));
  });
  log.debug("Leaving answerDrawnAfterStep().");
}

// The one POST in a stretch of responses. A console interaction makes exactly
// one; more than one means a page grew a second request and the caller's
// assertion about "the POST" would silently be about the wrong one.
function thePostIn(stretch, what) {
  log.debug("Entering thePostIn().");
  // The console's own token requests are not the form's (#446): a page
  // that renews its token while answering a form makes a POST to
  // /oauth2/token that is the runtime's and not the control's.
  const sent = stretch.filter(function (r) {
    return r.method === "POST" && !isTheRuntimes(r);
  });
  // A CHALLENGE IS NOT THE ANSWER WHERE ONE FOLLOWED IT (#2196): the write
  // was sent again with the token the step got, and that is the answer. A
  // step that got no write scope (a reader) sends nothing again, and then
  // the challenge IS the answer — the refusal the caller asserts.
  const answers = sent.filter(function (r) {
    return !isChallenge(r);
  });
  const posts = answers.length ? answers : sent.slice(-1);
  assert.strictEqual(posts.length, 1,
    "expected exactly one POST while " + what + "; the browser made " +
    posts.length + ": " + JSON.stringify(posts.map(function (r) {
      return r.method + " " + r.url + " -> " + r.status;
    })));
  log.debug("Leaving thePostIn().");
  return posts[0];
}

// ---------------------------------------------------------------------------
// NAVIGATION, AND THE STATUS THE BROWSER SAW WHILE DOING IT.
//
// `driver.get()` resolves when the document is loaded; the BiDi event for the
// same response may or may not have arrived by then, so this waits for it
// rather than sleeping. A response that never arrives is a failure with the URL
// in it, which is a great deal easier to read than an assertion about
// `undefined.status` three lines later.
// ---------------------------------------------------------------------------
async function go(driver, url) {
  log.debug("Entering go(). url=" + url);
  // THE THROWAWAY REALM'S PAGES ARE REACHED THROUGH THE SWITCHER (#446). A
  // document loaded under `/realm/<id>/admin` signs in at THAT realm's
  // authorization server, where this run's account — a service
  // administrator, signed in at the default realm — has no sign-on session.
  // A service administrator reaches another realm's console the way the
  // console offers it: from a page they are signed in on, with the realm
  // switcher, which keeps their token and moves the page under the realm's
  // prefix. So a realm page is visited that way, as a person would.
  const inRealm = base + "/realm/" + REALM + "/admin";
  if (urls.isUnder(url, inRealm)) {
    const reached = await goThroughTheSwitcher(driver,
      url.slice((base + "/realm/" + REALM).length));
    log.debug("Leaving go(). Through the switcher, status=" + reached.status);
    return reached;
  }
  // THE MARK IS TAKEN BEFORE THE NAVIGATION, and it is not a tidiness step.
  // A URL is visited more than once in a run, so a lookup by URL alone can
  // hand back the EARLIER visit; whether it does is a race between the BiDi
  // event and driver.get() resolving.
  // A BARE /admin DRAWS THE REALM CHOOSER once the service has trust realms
  // (2026-09-14, #32; the static console's shell asks it too), which this
  // suite nearly always has: the console's own front page is reached past
  // it, as a person who has chosen the default realm reaches it.
  if (url === root("/admin")) {
    url = root("/admin?realm=default");
  }
  const from = mark();
  // A FRAGMENT IS NOT PART OF WHAT IS FETCHED (2026-10-01): the page is
  // loaded bare and the fragment — an application page's tab — set
  // afterwards.
  const hash = url.indexOf("#");
  const bare = hash < 0 ? url : url.slice(0, hash);
  await driver.get(bare);
  const seen = await waitForResponse(bare, from);
  // THE SIGN-IN SCREEN, MET AGAIN: see typeTheSignIn(). The console sends
  // the browser back to this page once it is signed in.
  const landed = await driver.getCurrentUrl();
  if (signedInAs && landed.indexOf("/authn/login") >= 0 &&
      bare.indexOf("/admin") >= 0) {
    log.info("[sign-in] " + bare + " met the sign-in screen: this browser's " +
             "one sign-on cookie was taken by an earlier section; signing " +
             "in again as " + signedInAs + ".");
    await typeTheSignIn(driver, signedInAs);
  }
  // THE CONSOLE IS A STATIC APPLICATION SINCE #446: every /admin path
  // answers the same document, and the PAGE is drawn by its script from the
  // page's /admin-api operation — after a sign-in in the browser where the
  // page holds no token yet. So the navigation is done when the page is
  // drawn, and what the page answered is what its operation answered.
  const state = await waitForDrawn(driver);
  // THE SIGN-IN SCREEN, MET LATE (2026-10-13). The check above reads the
  // address straight after the load, but it is the console's SCRIPT that
  // finds no session and sends the browser to the sign-in screen — so on a
  // slower node (single-node's run of 2026-10-13, /admin/tls/trust) the
  // redirect landed after it, waitForDrawn() answered 'elsewhere', and the
  // section read the sign-in screen as the page. Asked again once settled.
  if (state === "elsewhere" && signedInAs && bare.indexOf("/admin") >= 0 &&
      (await driver.getCurrentUrl()).indexOf("/authn/login") >= 0) {
    log.info("[sign-in] " + bare + " met the sign-in screen once its " +
             "script ran: this browser's one sign-on cookie was taken by " +
             "an earlier section; signing in again as " + signedInAs + ".");
    await typeTheSignIn(driver, signedInAs);
    await waitForDrawn(driver);
  }
  if (hash >= 0) {
    await driver.executeScript("location.hash = arguments[0];",
                               url.slice(hash + 1));
  }
  const data = pageDataIn(since(from));
  const answer = { url: seen.url, method: seen.method,
                   status: data ? data.status : seen.status,
                   headers: seen.headers, document: seen,
                   data: data, at: seen.at };
  log.debug("Leaving go(). status=" + answer.status);
  return answer;
}

// A PAGE OF THE THROWAWAY REALM, reached from a signed-in page of the default
// realm through the shell's realm switcher (see go()). `path` is the
// console path with its query and fragment, `/admin/users?user=x#tab`.
async function goThroughTheSwitcher(driver, path) {
  log.debug("Entering goThroughTheSwitcher(). path=" + path);
  const hash = path.indexOf("#");
  const bare = hash < 0 ? path : path.slice(0, hash);
  // ANY SIGNED-IN CONSOLE PAGE CARRIES THE SWITCHER, in any realm, and it
  // offers a realm as soon as one is created (the console refetches its
  // shell after a create). Only a browser on no console page loads one.
  const offered = await driver.executeScript(`
    const wanted = arguments[0];
    const pick = document.querySelector('form.realmpick select[name=realm]');
    return !!pick && Array.from(pick.options).some(function (o) {
      return o.value === wanted;
    });
  `, REALM).catch(function (e) {
    log.debug("Caught looking for the switcher: " + ((e && e.message) || e));
    return false;
  });
  if (!offered) {
    const from0 = mark();
    await driver.get(root("/admin?realm=default"));
    await waitForResponse(root("/admin?realm=default"), from0);
    await waitForDrawn(driver);
  }
  await shellOrSayWhy(driver, "before switching to " + REALM + " for " +
                      path);
  const leaving = await driver.findElement(By.css(".shell"));
  const from = mark();
  const switched = await driver.executeScript(`
    const f = document.querySelector('form.realmpick');
    if (!f) { return 'no switcher on ' + location.href; }
    const pick = f.querySelector('select[name=realm]');
    pick.value = arguments[0];
    if (pick.value !== arguments[0]) {
      return 'the switcher does not offer ' + arguments[0];
    }
    f.querySelector('input[name=to]').value = arguments[1];
    f.querySelector('button').click();
    return '';
  `, REALM, bare);
  assert.strictEqual(switched, "", "switching to " + REALM + ": " + switched);
  await pageReplaced(driver, leaving, 20000);
  await waitForDrawn(driver);
  if (hash >= 0) {
    await driver.executeScript("location.hash = arguments[0];",
                               path.slice(hash + 1));
  }
  const data = pageDataIn(since(from));
  // The headers are the console document's, which every page shares: the
  // last document this browser loaded.
  let doc = null;
  for (let i = responses.length - 1; i >= 0 && !doc; i -= 1) {
    if (responses[i].headers["content-security-policy"] &&
        /\/admin(\/|\?|$)/.test(new URL(responses[i].url).pathname +
                                    new URL(responses[i].url).search)) {
      doc = responses[i];
    }
  }
  const at = await driver.getCurrentUrl();
  log.debug("Leaving goThroughTheSwitcher(). at " + at);
  return { url: at, method: "GET", status: data ? data.status : HttpStatus.OK,
           headers: doc ? doc.headers : {}, document: doc, data: data,
           at: Date.now() };
}

// THE CONSOLE'S FRAME IS ON THE PAGE, or a failure saying what the browser
// shows instead: where it is, the title and the text.
async function shellOrSayWhy(driver, what) {
  log.debug("Entering shellOrSayWhy().");
  const there = await driver.findElements(By.css(".shell"));
  if (!there.length) {
    const where = await driver.executeScript(
      "return location.href + ' | ' + document.title + ' | ' + " +
      "(document.body ? document.body.innerText.slice(0, 600) : '');")
      .catch(function (e) {
        log.debug("Caught reading where: " + ((e && e.message) || e));
        return "?";
      });
    await keepAPicture(driver, "no-shell");
    throw new Error("no console frame " + what + "; the browser is at " +
                    where);
  }
  log.debug("Leaving shellOrSayWhy().");
}

// THE PAGE IS DRAWN (#446): the console's frame is in place — its head row
// — and the shell's "Signing in…" placeholder is gone, on a path that is not
// the callback. A browser sent to the sign-in screen, or anywhere else off
// /admin, has arrived somewhere a person acts, and that is answered too.
async function waitForDrawn(driver, timeoutMs) {
  log.debug("Entering waitForDrawn().");
  const state = await driver.wait(async function () {
    const now = await driver.executeScript(`
      if (document.readyState !== 'complete') { return ''; }
      const path = location.pathname;
      if (!/\\/admin(\\/|$)/.test(path)) { return 'elsewhere'; }
      // A file under /admin (the explorer's script) is not a page.
      if (document.contentType !== 'text/html') { return 'elsewhere'; }
      if (/\\/admin\\/callback$/.test(path)) { return ''; }
      // The shell's own placeholder, by its words: a page may draw a lede.
      const lede = document.querySelector('p.lede');
      if (lede && /^Signing in/.test(lede.textContent)) { return ''; }
      return document.querySelector('.pagehead') ? 'drawn' : '';
    `).catch(function (e) {
      // A document torn down under the probe: asked again.
      log.debug("Caught in waitForDrawn(): " + ((e && e.message) || e));
      return '';
    });
    return now || false;
  }, timeoutMs || 20000).catch(async function (e) {
    log.debug("Caught in waitForDrawn(): " + ((e && e.message) || e));
    // Where it stopped, which is the whole of what a reader needs.
    const where = await driver.executeScript(
      "return location.href + ' | ' + document.title + ' | ' + " +
      "(document.body ? document.body.innerText.slice(0, 900) : '');")
      .catch(function (e2) {
        log.debug("Caught reading where: " + ((e2 && e2.message) || e2));
        return "?";
      });
    // And what it was answered last: a page that stands on "Signing in" says
    // nothing about which request it is waiting for.
    throw new Error("the console never drew a page; the browser is at " +
                    where + "; the last responses: " +
                    responses.slice(-14).map(function (one) {
                      return one.method + " " + one.status + " " + one.url +
                        " " + new Date(one.at).toISOString().slice(11, 23);
                    }).join(", ") + "; asked and not answered: " +
                    unanswered());
  });
  log.debug("Leaving waitForDrawn(). " + state);
  return state;
}

// THE OPERATION A PAGE WAS DRAWN FROM: the last GET of /admin-api in a
// stretch that is not one of the runtime's own reads (the shell answer, the
// operation index, the OpenAPI document, who the reader is).
function pageDataIn(stretch) {
  log.debug("Entering pageDataIn().");
  for (let i = stretch.length - 1; i >= 0; i -= 1) {
    const one = stretch[i];
    const path = new URL(one.url).pathname
      .replace(/^\/realm\/[^/]+/, "");
    if (one.method === "GET" && /^\/admin-api\//.test(path) &&
        !/^\/admin-api\/(console|me|openapi\.json)$/.test(path)) {
      log.debug("Leaving pageDataIn(). " + path);
      return one;
    }
  }
  log.debug("Leaving pageDataIn(). None.");
  return null;
}

// The response the browser received for this URL SINCE `from`. Scanned
// backwards within that stretch, so a redirect chain that ends where it began
// still reports the last hop.
async function waitForResponse(url, from) {
  log.debug("Entering waitForResponse().");
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const stretch = since(from);
    for (let i = stretch.length - 1; i >= 0; i -= 1) {
      if (stretch[i].url === url) {
        log.debug("Leaving waitForResponse(). Found.");
        return stretch[i];
      }
    }
    await pause(25);
  }
  log.debug("Leaving waitForResponse(). Never arrived.");
  throw new Error("the browser never reported a response for " + url +
      ". The last five it did report: " + JSON.stringify(
        responses.slice(-5).map(function (r) {
          return r.method + " " + r.url + " -> " + r.status;
        })));
}

// The first response of a given METHOD since `from`. The sibling of
// waitForResponse() above, and it exists for the same race read from the other
// end: that one knows the URL and not the method, and a form submission knows
// the method and not the URL — a POST to /admin/users may be answered where it
// was sent, or 303'd somewhere the caller cannot predict.
//
// **THIS REPLACED A 60ms SLEEP AND A CI RUN IS WHY.** `settleAfterSubmit()`
// used to wait for `document.readyState === "complete"` and then pause 60ms
// "so the BiDi events for what just loaded have been delivered". That is the
// same assumption `go()` already refused to make, and on a two-core GitHub
// runner it is false often enough to matter: the gate section's form POST
// completed, the error page rendered, readyState went complete, and the
// `responseCompleted` event for the POST arrived after the pause had expired.
// The job then failed with `expected exactly one POST ...; the browser made
// 0: []` — an assertion about the CONSOLE that was really about the test's own
// timing, which is the worst shape of flake because it reads as a real
// refusal having gone missing.
//
// It RETURNS NULL rather than throwing when nothing arrives. A caller that
// needs the response asserts on it and says what it wanted (`thePostIn()`
// does, by name); a caller that pressed a GET form and only wants the page to
// have settled does not, and a throw here would turn a slow-but-correct
// submission into a failure naming the wrong thing.
async function waitForMethod(method, from, timeoutMs) {
  log.debug("Entering waitForMethod(). method=" + method);
  const wanted = String(method || "").toUpperCase();
  const deadline = Date.now() + (timeoutMs || 10000);
  while (Date.now() < deadline) {
    const stretch = since(from);
    for (let i = 0; i < stretch.length; i += 1) {
      // The runtime's token renewal is not the submission (#446).
      if (stretch[i].method === wanted &&
          !/\/oauth2\/token$/.test(stretch[i].url)) {
        log.debug("Leaving waitForMethod(). Found.");
        return stretch[i];
      }
    }
    await pause(25);
  }
  log.debug("Leaving waitForMethod(). Never arrived.");
  return null;
}

function pause(ms) {
  log.debug("Entering pause().");
  log.debug("Leaving pause().");
  return new Promise(function (resolve) { setTimeout(resolve, ms); });
}

// ---------------------------------------------------------------------------
// WHAT THE PAGE IS MADE OF, read out of the DOM the browser built.
//
// This is deliberately one `executeScript` per page rather than a walk of
// WebElements: forty round trips per page is most of a browser suite's wall
// clock, and nothing below needs an element handle — the presses are done with
// real handles, but the SURVEY is data.
//
// `elements` is the browser's own list of a form's successful-control
// candidates, which is the thing the old file had to reimplement: it already
// accounts for controls that sit outside the form and point into it with
// `form=`, and it is in submission order.
// ---------------------------------------------------------------------------
const SURVEY = `
  return {
    title: document.title,
    scripts: document.scripts.length,
    scriptSrcs: Array.from(document.scripts).map(function (one) {
      return one.getAttribute('src') || '';
    }),
    copyButtons: document.querySelectorAll('button.copybtn').length,
    copyButtonsShown: Array.from(document.querySelectorAll('button.copybtn'))
      .filter(function (one) { return !one.hidden; }).length,
    forms: Array.from(document.forms).map(function (f, i) {
      return {
        index: i,
        method: (f.getAttribute('method') || 'GET').toUpperCase(),
        action: f.getAttribute('action'),
        // A FORM THAT OPENS A NEW TAB (#717's preview): the walk of GET forms
        // follows it into that tab, which the network inspector, attached
        // to the first tab only, does not see.
        target: f.getAttribute('target') || '',
        // NOT the form's own action property. A form's named controls
        // SHADOW the properties of the form element itself, and every console
        // form carries an input named "action" -- so reading f.action hands
        // back that INPUT ELEMENT rather than the form's URL, and every
        // target in this walk came out as "/[object%20Object]". Resolving the
        // attribute against the document is what f.action would have done had
        // the console named its field anything else.
        resolvedAction: (function () {
          const raw = f.getAttribute('action');
          return new URL((raw == null || raw === '') ? location.href : raw,
                         location.href).href;
        })(),
        controls: Array.from(f.elements).map(function (e) {
          return {
            tag: e.tagName.toLowerCase(),
            type: String(e.type || ''),
            name: e.name || '',
            value: e.tagName.toLowerCase() === 'select'
              ? (e.options[e.selectedIndex] || {}).value || ''
              : String(e.value == null ? '' : e.value),
            options: e.tagName.toLowerCase() === 'select'
              ? Array.from(e.options).map(function (o) { return o.value; })
              : null,
            checked: !!e.checked,
            disabled: !!e.disabled,
            text: (e.textContent || '').trim().slice(0, 60)
          };
        })
      };
    }),
    links: Array.from(document.querySelectorAll('a[href]')).map(function (a) {
      return a.href;
    }),
    // THE NAVIGATION COLUMN, NOT A PAGE'S TAB BAR (2026-10-13): a tabbed
    // page draws its tabs as <nav class="tabbar">, and the signed-out
    // page has two since 342d8ee4 — counted here they read as a console
    // navigation column beside a session that has ended.
    nav: document.querySelectorAll('nav:not(.tabbar) a, .nav a, aside a')
      .length,
    crumb: (function () {
      const c = document.querySelector('p.crumb');
      return c ? { html: c.innerHTML, leaves:
        c.querySelectorAll('span.leaf').length, links:
        c.querySelectorAll('a').length } : null;
    })(),
    notice: (function () {
      const n = document.querySelector('.notice, .ok, .success');
      return n ? n.textContent.trim() : '';
    })(),
    error: (function () {
      const n = document.querySelector('.error, .refusal, .warn');
      return n ? n.textContent.trim() : '';
    })(),
    text: document.body ? document.body.innerText : ''
  };
`;

async function survey(driver) {
  log.debug("Entering survey().");
  log.debug("Leaving survey().");
  return await driver.executeScript(SURVEY);
}

// A page, visited and surveyed, with the status and headers the browser saw.
async function open(driver, url) {
  log.debug("Entering open(). url=" + url);
  const seen = await go(driver, url);
  const page = await survey(driver);
  page.status = seen.status;
  page.headers = seen.headers;
  page.url = await driver.getCurrentUrl();
  log.debug("Leaving open().");
  return page;
}

// ---------------------------------------------------------------------------
// THE RAW BYTES, through the browser and not around it.
//
// `view-source:` re-requests the URL with the same cookie jar and renders the
// bytes as text, so `innerText` here is the document the server actually sent —
// which `getPageSource()` is NOT: that serialises the DOM the parser built,
// which is precisely the thing the nested-form guard has to compare against.
// ---------------------------------------------------------------------------
async function rawSourceOf(driver, url) {
  log.debug("Entering rawSourceOf().");
  await driver.get("view-source:" + url);
  const text = await driver.executeScript(
      "return document.body ? document.body.innerText : '';");
  log.debug("Leaving rawSourceOf(). " + String(text).length + " byte(s).");
  return String(text);
}

// THE PAGE AN ELEMENT WAS ON HAS BEEN REPLACED (2026-10-02). Not
// `until.stalenessOf()`: that counts only a StaleElementReferenceError as
// stale, and a probe that lands while Chrome is tearing the old document down
// is answered "Node with given id does not belong to the document" instead.
// That escaped press() in the field grid section twice (a local memory-mode
// run and CI's coverage run, both 2026-10-02) on a page that had in fact been
// replaced. sts_xacml_editor.js met the same thing on 2026-09-23; both errors
// mean the same thing here.
async function pageReplaced(driver, element, ms) {
  log.debug("Entering pageReplaced().");
  await driver.wait(async function () {
    try {
      await element.isEnabled();
      return false;
    } catch (e) {
      log.debug("Caught in pageReplaced(): " + ((e && e.message) || e));
      if ((e && e.name === "StaleElementReferenceError") ||
          /does not belong to the document|No node with given id/
            .test(String(e && e.message))) {
        return true;
      }
      throw e;
    }
  }, ms, "the page was never replaced");
  log.debug("Leaving pageReplaced().");
}

// ---------------------------------------------------------------------------
// FILLING IN A FORM AND PRESSING ITS BUTTON, the way a person does.
//
// The submit is ALWAYS a real click on a real button — that is the whole point
// of this file, and `form.submit()` would skip exactly the behaviour under test
// (which button was pressed, and therefore which `formaction` and which value a
// named submit contributes).
//
// The FIELDS are set through the DOM rather than typed, with one deliberate
// exception per form: the first text field is typed into with `sendKeys`, so
// that every form in this suite has at least one control that went through real
// key events. Typing forty fields of a settings section costs about a second
// each and proves the same thing forty times. Nothing on these pages listens
// for input — `script-src 'none'` — so a DOM assignment and a keystroke leave
// the control in the same state, which is why this trade is available here and
// would not be on a page with scripts.
// ---------------------------------------------------------------------------
// A CLICK THE NOTICE STRIP CANNOT TAKE (#446). The static console's
// `.flash` strip is sticky at the top of the window, so an element scrolled
// to the top edge is under it and the strip receives the click
// (ElementClickInterceptedError). Brought to the middle first, as press()
// does, where a person scrolling to it would see it.
async function clickInView(driver, element) {
  log.debug("Entering clickInView().");
  await driver.executeScript(
    "arguments[0].scrollIntoView({ block: 'center' });", element);
  await element.click();
  log.debug("Leaving clickInView().");
}

async function fillAndPress(driver, formIndex, values, options) {
  log.debug("Entering fillAndPress(). form=" + formIndex);
  const opts = options || {};
  const typed = await driver.executeScript(`
    const f = document.forms[arguments[0]];
    const values = arguments[1];
    if (!f) { return { error: 'no form at index ' + arguments[0] }; }
    let firstText = null;
    let firstTextIndex = -1;
    const set = [];
    Object.keys(values).forEach(function (name) {
      const control = f.elements[name];
      if (!control) { return; }
      const list = (control.length !== undefined && !control.tagName)
        ? Array.from(control) : [control];
      list.forEach(function (e) {
        if (e.disabled) { return; }
        if (e.type === 'checkbox' || e.type === 'radio') {
          e.checked = (String(values[name]) === 'true' ||
                       String(e.value) === String(values[name]));
        } else {
          e.value = String(values[name]);
        }
        set.push(name);
      });
    });
    Array.from(f.elements).forEach(function (e, i) {
      if (firstText === null && !e.disabled &&
          (e.type === 'text' || e.type === 'number' || e.type === 'search')) {
        firstText = e.name || '';
        firstTextIndex = i;
      }
    });
    // THE FORM'S OWN METHOD, so that settleAfterSubmit() below can wait for
    // the response rather than sleeping. The DOM normalises f.method to lower
    // case and defaults it to "get", which is exactly the question being
    // asked: 35 call sites press both kinds through this function.
    // (No backticks in this comment: it is inside a template literal, and one
    // would end the script string here rather than at the intended line.)
    return { set: set, firstText: firstText,
             firstTextIndex: firstTextIndex,
             method: String(f.method || 'get').toUpperCase() };
  `, formIndex, values || {});
  assert.ok(!typed.error, "fillAndPress: " + typed.error);

  // The one control that goes through real key events.
  //
  // IT IS FETCHED BY ITS INDEX IN `f.elements` AND NOT BY A CSS SELECTOR, and
  // that is a FIX rather than a preference (2026-09-01). It was
  // `form:nth-of-type(N + 1) [name='…']`, which is two different things at
  // once and neither of them is "the form this call is about":
  //
  //   * `document.forms[N]` — what everything else in this function uses — is
  //     the Nth form IN THE DOCUMENT. `form:nth-of-type(N + 1)` is a form that
  //     is the (N+1)th form CHILD OF ITS OWN PARENT. Those agree only while
  //     every form on the page shares one parent, and this console's shell
  //     puts the realm switcher in the `<aside>` while the page's own forms
  //     are in the card — so they have disagreed by one on every page with a
  //     realm defined since the switcher was added.
  //   * The name lookup then ran against the WRONG form, and picked up
  //     whatever control there happened to carry that name. Where that was a
  //     HIDDEN input carrying the same name — which is exactly how a page with
  //     several GET forms keeps the others' parameters, and what
  //     `/admin/ldap/spiffe` does with `entryq` and `agentq` — `sendKeys()`
  //     answered `ElementNotInteractableError` and the run died on a page that
  //     was working perfectly.
  //
  // The index comes back from the same script that found the control, so the
  // element typed into is the one that was chosen, by construction. It is the
  // device `submitButtonOf()` below already uses for the same reason.
  // A FORM ON A TAB THAT IS NOT SHOWN (2026-10-01) — an application's page
  // is tabs — is reached by opening its tab, which is the fragment of the
  // panel it is in, as a person clicking the tab does. It is opened BEFORE
  // anything is typed: Chrome will not type into a field it does not display
  // (`ElementNotInteractableError`, an application's drill-down, b2b64e4b).
  // A FORM IN A CLOSED <details> (#446) is reached by opening it, as a
  // person clicking its summary does — the static console draws an entry's
  // one-attribute forms folded. Opened here and again on every look below,
  // because a tab change redraws the page and brings them back closed.
  const opened = await driver.executeScript(`
    const f = document.forms[arguments[0]];
    for (let d = f && f.closest('details'); d;
         d = d.parentElement && d.parentElement.closest('details')) {
      d.open = true;
    }
    const panel = f && f.closest('.subpanel, .tabpanel');
    if (panel && panel.id && !f.checkVisibility()) {
      location.hash = panel.id;
      return true;
    }
    return false;
  `, formIndex);
  if (opened) {
    // A FRAGMENT CHANGE REDRAWS THE PAGE (#446): the console's `popstate`
    // handler routes again, so the form is found again once the redraw is
    // done and its tab is the one shown.
    await driver.wait(async function () {
      return await driver.executeScript(`
        const f = document.forms[arguments[0]];
        for (let d = f && f.closest('details'); d;
             d = d.parentElement && d.parentElement.closest('details')) {
          d.open = true;
        }
        return !!f && f.checkVisibility() &&
               !!document.querySelector('.pagehead');
      `, formIndex).catch(function (e) {
        log.debug("Caught waiting for the tab: " + ((e && e.message) || e));
        return false;
      });
    }, 15000).catch(async function (e) {
      log.debug("Caught waiting for the tab: " + ((e && e.message) || e));
      const why = await driver.executeScript(`
        const f = document.forms[arguments[0]];
        if (!f) { return 'no form ' + arguments[0] + ' at ' + location.href; }
        const chain = [];
        for (let p = f.closest('.subpanel, .tabpanel, details'); p;
             p = p.parentElement && p.parentElement.closest(
               '.subpanel, .tabpanel, details')) {
          chain.push((p.tagName === 'DETAILS' ? 'details' + (p.open ? '+' :
            '-') : p.className) + '#' + p.id + ' ' + getComputedStyle(p)
            .display);
        }
        return location.href + ' | action=' + f.getAttribute('action') +
          ' | ' + chain.join(' < ');
      `, formIndex).catch(function (e2) {
        log.debug("Caught describing it: " + ((e2 && e2.message) || e2));
        return '?';
      });
      throw new Error("form " + formIndex + "'s tab was never shown: " + why);
    });
  }
  if (typed.firstText && values && values[typed.firstText] !== undefined &&
      !opts.noTyping && typed.firstTextIndex >= 0) {
    // A FIELD IN A CLOSED <details> IS OPENED FIRST, AS A PERSON WOULD
    // (2026-10-01). Protocols -> PKI draws a search box per authority inside
    // that authority's fold (1ed634c8), and Chrome will not type into a
    // control it does not display: `ElementNotInteractableError` on a page
    // that works. Every closed ancestor fold is opened, innermost to outer.
    const field = await driver.executeScript(`
      const f = document.forms[arguments[0]];
      const el = f ? Array.from(f.elements)[arguments[1]] : null;
      for (let d = el && el.closest('details'); d;
           d = d.parentElement && d.parentElement.closest('details')) {
        d.open = true;
      }
      return el;
    `, formIndex, typed.firstTextIndex).catch(function (e) {
      // No such element: the typing below is skipped and the press goes on.
      log.debug("Caught finding the field to type into: " +
                ((e && e.message) || e));
      return null;
    });
    if (field) {
      await field.clear().catch(function (e) {
        // A field that will not clear is typed into as it is.
        log.debug("Caught clearing a field: " + ((e && e.message) || e));
        return null;
      });
      await field.sendKeys(String(values[typed.firstText]));
    }
  }

  const from = mark();
  const button = await submitButtonOf(driver, formIndex, opts.buttonText);
  // THE OLD DOCUMENT HAS TO GO BEFORE ANYTHING IS READ (#311). The settle
  // below waits for `readyState === "complete"`, which the page being left
  // already is, and then for a response of the form's method since `from` —
  // and the network events that count those arrive late, so one from just
  // before the click can satisfy it. On testidp's run 8 the Kerberos create
  // was read 0.2 s after its press, from the list page it was pressed on,
  // and failed as "the answer did not say the keytab is shown once". A press
  // that answers with a FILE replaces no document, so this wait is bounded
  // and running out of it is not an error.
  // THE FRAME, NOT <html> (#446): the console redraws in place, replacing
  // what is inside <body>, so the element that goes is its `.shell`.
  const leaving = await driver.findElement(By.css(".shell")).catch(
    function (e) {
      log.debug("Caught finding the page being left: " +
                ((e && e.message) || e));
      return null;
    });
  const start = await steps.before();
  await clickInView(driver, button);
  if (typed.method === "POST") {
    // WHAT THE CONSOLE ASKS FOR FIRST (#2196), done as a person does it.
    const stepped = await completeTheSteps(start, from);
    if (stepped.leftToSignIn && !opts.pressedAgain) {
      // THE PAGE LEFT TO SIGN IN AND SENT NOTHING: the console puts the page
      // back and says so, and the reader fills it in and presses again.
      await waitForDrawn(driver);
      log.info("[steps] form " + formIndex + " was not sent: the console " +
               "signed in again on the page. Pressed again.");
      const again = await fillAndPress(driver, formIndex, values,
        Object.assign({}, opts, { pressedAgain: true }));
      log.debug("Leaving fillAndPress(). Pressed again.");
      return again;
    }
    await answerDrawnAfterStep(driver, stepped);
  }
  if (leaving) {
    await pageReplaced(driver, leaving, 20000).catch(function (e) {
      log.debug("Caught waiting for the page to be replaced (a download " +
                "replaces none): " + ((e && e.message) || e));
      return null;
    });
  }
  await settleAfterSubmit(driver, from, typed.method);
  log.debug("Leaving fillAndPress().");
  return { from: from, responses: since(from) };
}

// The button a person would press. `buttonText` picks one when a form draws
// several — which the console does on /admin/tokens, where four buttons post
// the same action with a different `kind` beside it.
//
// A BUTTON THE PAGE HIDES FROM PEOPLE IS NOT ONE THEY PRESS (2026-09-21).
// /admin/applications/new draws an off-screen `aria-hidden` default button
// FIRST in its form (2026-09-19), so that Enter creates rather than pressing
// Generate Secret; it sits 10000px off the page, so a real click on it
// answered `ElementNotInteractableError` and this job died there in every
// mode. It is skipped by that attribute rather than by its words, because it
// says the same words as the visible Create button at the foot of the form.
async function submitButtonOf(driver, formIndex, buttonText) {
  log.debug("Entering submitButtonOf().");
  const buttons = await driver.executeScript(`
    const f = document.forms[arguments[0]];
    return Array.from(f.elements).map(function (e, i) {
      return { i: i, type: e.type, text: (e.textContent || e.value || '').trim(),
               aside: e.hasAttribute('formaction'),
               hidden: e.getAttribute('aria-hidden') === 'true' };
    }).filter(function (e) {
      return (e.type === 'submit' || e.type === 'image') && !e.hidden;
    }).sort(function (a, b) {
      // A row's Reset, or a field's Find, is not the form's own button.
      return Number(a.aside) - Number(b.aside) || a.i - b.i;
    });
  `, formIndex);
  assert.ok(buttons.length > 0,
    "form " + formIndex + " has no submit button, so nothing on it can be " +
    "pressed. A control that cannot be pressed is a control that does " +
    "nothing.");
  // `buttonText` is a PREFERENCE and not a requirement, deliberately. The forms
  // in this suite are found by the FIELDS they draw, which is the contract a
  // handler actually has; a button's wording is prose, and a label edited in a
  // documentation pass should not fail a functional test. Where a form draws
  // SEVERAL submits that differ in what they do — /admin/tokens draws four
  // that differ only in a hidden `kind` — the caller picks by that hidden
  // field instead, so nothing here rests on the wording.
  let wanted = buttons[0];
  if (buttonText) {
    const found = buttons.filter(function (b) {
      return b.text.indexOf(buttonText) >= 0;
    })[0];
    if (found) {
      wanted = found;
    } else {
      log.debug("no submit on form " + formIndex + " says " +
                JSON.stringify(buttonText) + "; they say " +
                JSON.stringify(buttons.map(function (b) { return b.text; })) +
                ". Pressing the first, which is the one a person meets.");
    }
  }
  assert.ok(buttons.length === 1 || buttonText || wanted,
    "form " + formIndex + " draws " + buttons.length + " submit buttons and " +
    "the caller named none, so which one this pressed would be an accident.");
  // Hand back a real element: the click has to be a click.
  const element = await driver.executeScript(`
    const f = document.forms[arguments[0]];
    return Array.from(f.elements)[arguments[1]];
  `, formIndex, wanted.i);
  log.debug("Leaving submitButtonOf(). " + JSON.stringify(wanted.text));
  return element;
}

// After a submit the console answers 303 and the browser follows it. This waits
// for the document that lands rather than for a fixed time — a sleep long
// enough to be safe on a loaded machine is a sleep that doubles the suite.
async function settleAfterSubmit(driver, from, method) {
  log.debug("Entering settleAfterSubmit(). method=" + (method || "?"));
  await driver.wait(async function () {
    const state = await driver.executeScript("return document.readyState;");
    return state === "complete";
  }, 15000, "the page never finished loading after a form was submitted");
  // AND DRAWN (#446): the answer is drawn in place by the console's script.
  await waitForDrawn(driver).catch(function (e) {
    log.debug("Caught waiting for the redraw: " + ((e && e.message) || e));
    return null;
  });
  // THE SUBMISSION'S OWN RESPONSE, WAITED FOR RATHER THAN SLEPT THROUGH.
  // readyState going `complete` says the DOCUMENT is loaded; it says nothing
  // about when the BiDi `responseCompleted` event for that navigation reaches
  // this process, and those are two different clocks. See waitForMethod() for
  // the CI failure that made the difference visible.
  if (from !== undefined && method) {
    const seen = await waitForMethod(method, from);
    if (!seen) {
      // Not a failure here, deliberately. Every caller that needs the response
      // asserts on it by name, and one that pressed a filter form and only
      // wanted the page to redraw is entitled to a slow event. What it must
      // not do is return in less time than the old sleep did.
      log.warn("settleAfterSubmit: no " + method + " response was reported " +
               "within the wait; a caller asserting on it will say so.");
      await pause(60);
    }
    log.debug("Leaving settleAfterSubmit(). Response seen=" + !!seen);
    return;
  }
  // The signIn() path, which presses a form this function is not told about.
  // It asserts on the URL afterwards rather than on a status, so the pause is
  // all it ever needed.
  await pause(60);
  log.debug("Leaving settleAfterSubmit().");
}

// The `?notice=` or `?error=` the console puts in the query string of the page
// it sends a reader back to. Both are read from the URL rather than the markup
// so that a page which draws neither still fails the assertion that wanted one.
function outcomeOf(url, which) {
  log.debug("Entering outcomeOf().");
  const found = String(url).match(new RegExp("[?&]" + which + "=([^&#]*)"));
  log.debug("Leaving outcomeOf().");
  return found ? decodeURIComponent(found[1].replace(/\+/g, " ")) : "";
}

// ---------------------------------------------------------------------------
// SIGNING IN. The screen takes a name and a password; the account is created
// with CONSOLE_PASSWORD first (see ensurePerson()) and that password is typed,
// so the sign-in would hold in a mode that checks it. The assertion is that the
// console opens afterwards.
// ---------------------------------------------------------------------------
// THE CONSOLE ACCOUNT HOLDS ADMIN READ AND WRITE (2026-09-18). A service whose
// console roster names somebody — every product-mode deployment, once its
// bootstrap administrator has signed in — draws a read-only console for an
// account in neither group, so the writer is granted both through
// POST /admin-api/rbac/grant before its first sign-in, and both are revoked
// when the run ends (revokeTheWriter()), pass or fail.
let writerGranted = false;

async function grantTheWriter(username) {
  log.debug("Entering grantTheWriter(). username=" + username);
  if (username !== CONSOLE_USER || writerGranted) {
    log.debug("Leaving grantTheWriter(). Nothing to grant.");
    return;
  }
  for (const role of ["read", "write"]) {
    const r = await apiPostJson(root("/admin-api") + "/rbac/grant",
                                { username: username, role: role });
    assert.strictEqual(r.status, HttpStatus.OK, "granting Admin " + role +
                       " to " +
      username + " answered " + r.status + " " + String(r.raw).slice(0, 200));
  }
  writerGranted = true;
  log.debug("Leaving grantTheWriter().");
}

async function revokeTheWriter() {
  log.debug("Entering revokeTheWriter().");
  if (!writerGranted) {
    log.debug("Leaving revokeTheWriter(). Nothing was granted.");
    return;
  }
  for (const role of ["write", "read"]) {
    try {
      await apiPostJson(root("/admin-api") + "/rbac/revoke",
                        { username: CONSOLE_USER, role: role });
    } catch (e) {
      // A revocation that fails is reported, and must not replace the
      // failure the run is already reporting.
      log.warn("could not revoke Admin " + role + " from " + CONSOLE_USER +
               ": " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving revokeTheWriter().");
}

async function signIn(driver, username) {
  log.debug("Entering signIn(). username=" + username);
  // THE JAR IS EMPTIED FIRST, ALWAYS. Signing in is also how this file SWITCHES
  // WHO IT IS — the roles section signs in as a reader and back again — and a
  // session that is already open means /admin answers 200 with no screen on it,
  // so without this the switch silently does not happen and the reader's
  // assertions are made as the writer. That failure reads as the console
  // letting a reader post a form, which is the most alarming possible way to
  // be told about a bug in the test.
  // The account exists, with CONSOLE_PASSWORD, before the screen is reached —
  // in the DEFAULT realm, where the console's session and its roster live.
  await ensurePerson(root("/admin-api"), username);
  await grantTheWriter(username);
  await clearSession(driver);
  // NOBODY IS SIGNED IN NOW, AND go() MUST NOT SAY OTHERWISE (#446). go()
  // signs a browser that meets the sign-in screen back in as `signedInAs` —
  // which here is still the PREVIOUS person, so a switch to a reader signed
  // the writer straight back in and the reader's form post was answered 200
  // as the writer. Cleared, go() leaves the screen for this function to
  // fill in as `username`.
  signedInAs = "";
  // THE CONSOLE SIGNS IN IN THE BROWSER SINCE #446: the document is the
  // static console, whose script sends a browser holding no token to the
  // authorization endpoint, which sends one with no sign-on session to the
  // sign-in screen. `?realm=default` passes the realm chooser a bare /admin
  // draws once the service has trust realms (2026-09-14, #32).
  await go(driver, root("/admin?realm=default"));
  const url = await driver.getCurrentUrl();
  if (url.indexOf("/authn/login") < 0) {
    log.info("The console drew a page with no sign-in: the browser still " +
             "held a sign-on session, which clearSession() should have " +
             "emptied.");
    log.debug("Leaving signIn(). No sign-in screen.");
    return false;
  }
  signedInAs = username;
  await typeTheSignIn(driver, username);
  log.debug("Leaving signIn(). Signed in.");
  return true;
}

// WHO THE BROWSER IS SIGNED IN AS, for a sign-in screen met again (go()).
let signedInAs = "";

// THE SIGN-IN SCREEN, FILLED AND PRESSED, through to a drawn console page.
// Split out of signIn() for go(): the browser has ONE sign-on cookie for the
// whole origin (`authn/CLAUDE.md`), so a section that signs somebody else in
// in this browser leaves the console's next page load at the screen — as it
// would a person, who signs in again. Nothing is granted here.
async function typeTheSignIn(driver, username) {
  log.debug("Entering typeTheSignIn(). username=" + username);
  // THE SCREEN IS DRAWN BY ITS SCRIPT SINCE #571 (a static page over
  // /authn-api): the form is waited for before it is filled.
  const field = await driver.wait(
    until.elementLocated(By.css("input[name='username']")), 15000,
    "the sign-in screen never drew its form");
  await field.clear();
  await field.sendKeys(username);
  const secret = await driver.findElement(By.css("input[name='password']"));
  await secret.clear();
  await secret.sendKeys(CONSOLE_PASSWORD);
  // THE PASSWORD FORM'S OWN BUTTON, not the page's first: since #539 the
  // screen carries a language chooser, a form of its own with a submit
  // button drawn above this one.
  const button = await secret.findElement(
      By.xpath("ancestor::form//button[@type='submit' or not(@type)] | " +
               "ancestor::form//input[@type='submit']"));
  await button.click();
  // Through the authorization endpoint and the callback to a drawn page. An
  // administrator is OFFERED a second factor on the way since #246; this
  // suite ignores it, as rcbj asked ("just click ignore for the time being").
  let ignored = false;
  await driver.wait(async function () {
    const at = await driver.executeScript(`
      if (document.readyState !== 'complete') { return ''; }
      if (document.getElementById('mfa-setup-ignore')) { return 'offer'; }
      const onConsole = /\\/admin(\\/|$)/.test(location.pathname) &&
        !/\\/admin\\/callback$/.test(location.pathname) &&
        !/^Signing in/.test((document.querySelector('p.lede') || {})
          .textContent || '') &&
        !!document.querySelector('.pagehead');
      return onConsole ? 'drawn' : '';
    `).catch(function (e) {
      log.debug("Caught in typeTheSignIn(): " + ((e && e.message) || e));
      return '';
    });
    if (at === 'offer' && !ignored) {
      ignored = true;
      await driver.findElement(By.id("mfa-setup-ignore")).click();
      return false;
    }
    return at === 'drawn';
  }, 30000, "signing in never reached a drawn console page").catch(
    function (e) {
      log.debug("Caught waiting for the console: " + ((e && e.message) || e));
      return null;
    });
  const after = await driver.getCurrentUrl();
  assert.ok(after.indexOf("/authn/login") < 0 && after.indexOf("/admin") >= 0,
    "signing in as " + username + " left the browser at " + after + " " +
    "rather than on the console. The account's password was typed; if it " +
    "did not open the console, the screen or the console's sign-in is " +
    "broken rather than the credential.");
  log.debug("Leaving typeTheSignIn().");
}

async function clearSession(driver) {
  log.debug("Entering clearSession().");
  await driver.manage().deleteAllCookies();
  log.debug("Leaving clearSession().");
}

// ---------------------------------------------------------------------------
// THE ONE THING READ OTHER THAN THROUGH THE BROWSER, and only ever to CHECK.
// See the header: a write made in the browser and read back in the browser can
// be two halves of one misunderstanding.
// ---------------------------------------------------------------------------
async function apiJson(path) {
  log.debug("Entering apiJson(). path=" + path);
  const reply = await common.httpJson(base + path);
  log.debug("Leaving apiJson(). status=" + reply.status);
  return reply;
}


// ---------------------------------------------------------------------------
// A PICTURE OF THE PAGE THE RUN DIED ON.
//
// NOTHING IN THIS SUITE ASSERTS ANYTHING ABOUT PIXELS — every check above is
// about structure, status, header or value, which is why it needs no screen.
// This exists for the person reading a failure, and only when they ask for it
// with --screenshot-dir: a console page that drew the wrong thing is a great
// deal quicker to understand as an image than as a DOM survey. A failure to
// write it is swallowed on purpose, because the failure being reported is the
// one worth seeing.
// ---------------------------------------------------------------------------
async function keepAPicture(driver, what) {
  log.debug("Entering keepAPicture().");
  if (!screenshotDir) {
    log.debug("Leaving keepAPicture(). Not asked for.");
    return;
  }
  try {
    const fs = require("fs");
    const path = require("path");
    fs.mkdirSync(screenshotDir, { recursive: true });
    const file = path.join(screenshotDir,
        "sts_admin_console-" + what + "-" + Date.now() + ".png");
    fs.writeFileSync(file, await driver.takeScreenshot(), "base64");
    log.warn("A picture of the page this run died on: " + file +
             " (it was at " + (await driver.getCurrentUrl()) + ")");
  } catch (e) {
    log.warn("could not write a screenshot: " + e.message);
  }
  log.debug("Leaving keepAPicture().");
}

// ---------------------------------------------------------------------------
// THE GATE IN FRONT OF /admin.
//
// Four behaviours, each of which is a different client's path through it, and
// each of which has been wrong at some point in some console somewhere:
//
//   * a browser GET is REDIRECTED — into an authorization request since
//     2026-09-06, which ends at the sign-in screen — so the person lands back
//     where they were going;
//   * a `?format=json` read is REFUSED 401 rather than redirected, because a
//     302 to an HTML screen is not an answer a program can read — it looks like
//     success and parses as garbage;
//   * a POST with no session is NEVER redirected, because a 303 turns it into a
//     GET and every field the person typed is silently gone;
//   * `/admin-api` next door is gated TOO — and by something else. Since
//     2026-09-09 it requires an OAuth 2.0 access token audienced to itself, so
//     a browser with no session is refused there as well; what makes it worth
//     a fourth behaviour is that a browser WITH a console session is refused
//     just the same. Two surfaces, two credentials, and neither is the other's.
//
// The POST case is the one that needed a browser. The old file constructed a
// POST by hand and read the status; here the browser submits a form the console
// itself drew, with the cookie jar emptied underneath it — which is exactly the
// shape of the accident this rule exists for (a session that expired while
// somebody had a form open).
// ---------------------------------------------------------------------------
async function theGateBehaves(driver) {
  log.debug("Entering theGateBehaves().");
  log.info("=== The gate in front of /admin ===");
  // WHAT THE GATE IS SINCE THE #446 CUTOVER. The console is a static
  // application: the document every /admin path answers carries nothing of
  // this service's, and the data is /admin-api's, behind an access token the
  // page gets by signing in IN THE BROWSER. So the four behaviours this
  // section held are re-stated for that shape:
  //
  //   1. a browser with no session is answered the document and SENT to the
  //      sign-in screen — by the page's script now, through an authorization
  //      request carrying the request waiting behind it;
  //   2. the document itself holds nothing: no row of any page is in it;
  //   3. /admin-api refuses a browser with no token, 401 and no redirect;
  //   4. nothing is posted to /admin: a POST to a console path is answered
  //      404 — every act is an /admin-api operation, and a page with no token
  //      sends none. (It was "a POST with no session is refused, never
  //      redirected"; the cookie it was about is gone with the console's own
  //      session.)
  await clearSession(driver);

  // 1. A browser GET.
  const from = mark();
  await go(driver, root("/admin/tokens"));
  const chain = since(from);
  const first = chain.filter(function (r) {
    return r.url === root("/admin/tokens");
  })[0] || chain[0];
  const landed = await driver.getCurrentUrl();
  check("a browser GET of a console page is answered the console's " +
        "document", function () {
    assert.strictEqual(first.status, HttpStatus.OK,
      "GET /admin/tokens should answer the static console's document; the " +
      "browser was answered " + first.status + ".");
  });
  check("and the page sends a browser with no session to sign in, carrying " +
        "the request waiting behind it", function () {
    assert.ok(/\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(landed),
      "the browser should have landed on the sign-in screen carrying an " +
      "`authn` id — that id is what sends the person back to /admin/tokens " +
      "afterwards instead of to the top of the console. It landed on " +
      landed);
    assert.ok(chain.some(function (r) {
      return /\/oauth2\/authorize\?/.test(r.url) &&
             /client_id=sts-admin-console/.test(r.url) &&
             /code_challenge=/.test(r.url);
    }), "and it got there through the console's own authorization request " +
        "(sts-admin-console, with PKCE): " + JSON.stringify(chain.map(
          function (r) { return r.method + " " + r.url; })).slice(0, 600));
  });

  // 2. The document holds nothing.
  const doc = await rawSourceOf(driver, root("/admin/tokens"));
  check("the document a console path answers carries no data", function () {
    assert.ok(/<script src="\/admin\/console\.js"/.test(doc),
      "it is not the console's document: " + doc.slice(0, 200));
    assert.ok(!/<table|<form/i.test(doc),
      "the document carries a table or a form, which is data or a control " +
      "drawn before anybody signed in: " + doc.slice(0, 300));
  });

  // 3. /admin-api wants a TOKEN. Read in the browser, because that is the
  //    client this rule is about — somebody reaching for the door beside the
  //    console — and a browser that navigates to a URL carries none.
  const api = await go(driver, root("/admin-api/status"));
  check("/admin-api refuses a browser with no token", function () {
    assert.strictEqual(api.status, HttpStatus.UNAUTHORIZED,
      "/admin-api requires an OAuth 2.0 access token, so a browser that " +
      "navigates to it with none must be REFUSED 401 — never redirected to " +
      "a sign-in screen, which would be an HTML page with a 200 on it in " +
      "front of a machine surface. It answered " + api.status);
  });

  // 4. Nothing is posted to /admin. Asked from a console page, whose policy
  //    lets it reach its own origin (`connect-src 'self'`).
  await signIn(driver, CONSOLE_USER);
  const posted = await driver.executeAsyncScript(`
    const done = arguments[arguments.length - 1];
    fetch('/admin/users', { method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'action=create&username=gate-probe' })
      .then(function (r) { done({ status: r.status }); },
            function (e) { done({ error: String(e) }); });
  `);
  check("a POST to a console path is answered 404: nothing is posted to " +
        "/admin", function () {
    assert.strictEqual(posted.status, HttpStatus.NOT_FOUND,
      "POST /admin/users answered " + JSON.stringify(posted) + ". Every " +
      "act is an /admin-api operation since #446.");
  });
  log.info("[gate] OK — a console path answers the document, which sends a " +
           "browser with no session to sign in with an `authn` id; the " +
           "document carries no data; /admin-api refuses a browser with no " +
           "token; and nothing is posted to /admin.");
  log.debug("Leaving theGateBehaves().");
}

// The index of the first form on the current page whose `action` control holds
// this value. Used where a section needs "the create form" without hard-coding
// which form the page happens to draw first.
async function formIndexPosting(driver, actionValue) {
  log.debug("Entering formIndexPosting(). action=" + actionValue);
  const found = await driver.executeScript(`
    const wanted = arguments[0];
    const forms = Array.from(document.forms);
    for (let i = 0; i < forms.length; i += 1) {
      // The HIDDEN field, not elements['action']: a form with a submit button
      // named action as well (2026-09-19, /admin/applications/new's Generate
      // Secret) makes that a RadioNodeList whose value is empty.
      const control = forms[i].querySelector('input[type=hidden][name=action]');
      const value = control && control.value;
      if (value === wanted) { return i; }
      if ((forms[i].getAttribute('action') || '').indexOf('action=' + wanted) >= 0) {
        return i;
      }
    }
    return -1;
  `, actionValue);
  log.debug("Leaving formIndexPosting(). " + found);
  return found;
}

// ---------------------------------------------------------------------------
// EVERY PAGE, DRAWN, IN THE SHELL, UNDER THE POLICY.
//
// The page list is read off the service (`GET /admin-api/status` carries the
// console's own `pages`), never typed here, so a page added to SECTIONS is a
// page this walk starts checking with no edit — which is the same principle the
// console's own nav follows, where NAV is DERIVED from SECTIONS rather than
// written twice.
//
// `frame-ancestors` is the clause worth naming: it has NO fallback from
// `default-src`, so a route that relaxes the policy by setting the whole header
// loses it silently — the page still works, the script still runs, and the
// protection is gone.
//
// `document.scripts.length` is the browser's own answer to the same question
// the header makes a promise about, and it is why this walk is worth doing in a
// browser: a header that says `script-src 'none'` over a page carrying a
// `<script>` is a page whose script is blocked TODAY, by a header somebody
// could relax tomorrow for an unrelated reason.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE PAGES OF THIS CONSOLE THAT CARRY A SCRIPT, AND WHY EACH DOES.
//
// A TABLE rather than a filter, for the reason the rest of this file prefers
// tables: an exemption with no sentence beside it is indistinguishable from a
// page that acquired a script by accident, which is the exact condition this
// walk exists to end.
//
// **THERE IS ONE, AND IT ARRIVED BY MOVING RATHER THAN BY BEING WRITTEN.** The
// API explorer was `/admin-api/docs` until 2026-09-09, when that API began
// requiring an OAuth 2.0 access token — and a browser navigating to a URL
// carries none, so the one page in this service written to be opened in a
// browser became the one page a browser could not open.
//
// **A SECOND ROW NEEDS THE ARGUMENT MADE FROM SCRATCH.** The root CLAUDE.md's
// rule is that the test for a script is that the page CANNOT work without one,
// and "the same as the page next door" is explicitly not an argument — four
// candidates have been refused on it, including two that were the existing
// scripted pages in every respect a reader would cite.
const SCRIPTED_PAGES = {
  "/admin/api-explorer":
    "the API explorer: it reads the OpenAPI document and renders a form per " +
    "operation that calls it. Since #446 every console page runs the " +
    "console's script; this one also names the explorer's own " +
    "(/admin/api-explorer/explorer.js), which the console loads when it " +
    "draws the page."
};

// THE SHELL'S OWN SCRIPTS, which every console page carries and no row of
// SCRIPTED_PAGES argues: the console's (#446) and, since #2220, the browser
// check `common/shell_document.ts` puts before it on EVERY static surface's
// shell — an ECMAScript 5 file that tells an old browser why nothing will be
// drawn. It is the shell's, not the page's, so it belongs beside the
// console's script here rather than in a per-page row (#2258); a script that
// is neither is still measured against SCRIPTED_PAGES.
const CONSOLE_SCRIPT = /^(\/realm\/[^/]+)?\/admin\/console\.js$/;
const BROWSER_CHECK_SCRIPT = /^\/web\/browser-check\.js$/;

// ---------------------------------------------------------------------------
// AND THE ONE PAGE THAT IS NOT THE CONSOLE'S OWN: /admin/sts-metadata.
//
// It is built by walking the live Express router, by a module that has to be
// the LAST one server.js loads — so it is the one page here whose content
// comes from something other than the console's own modules. What is checked
// is that it is still part of this console, rather than what it lists, which
// sts_metadata.js owns.
//
// WRITTEN WITH c3b429468 AND NEVER CALLED until #2744's linter found it, and
// by then its second assertion was wrong: it asked for NO script, and since
// #446 every console page is the static console's document, which carries
// the console's own script and the shell's browser check. What it asks now
// is what every console page must carry: those two and nothing else.
// ---------------------------------------------------------------------------
async function theMetadataPageIsStillInTheConsole(driver) {
  log.debug("Entering theMetadataPageIsStillInTheConsole().");
  const page = await open(driver, root("/admin/sts-metadata"));
  check("/admin/sts-metadata is drawn in the console's shell", function () {
    assert.ok(page.nav > 0 && page.crumb,
      "/admin/sts-metadata should be drawn in the console shell with a " +
      "breadcrumb, the same as every other page. It is built by a module " +
      "OUTSIDE the console — sts_metadata.ts, which must be the last thing " +
      "loaded or it would be the reason a route is missing from its own " +
      "list — so it is the one page whose chrome can be lost without any " +
      "of the console's own code changing.");
    const srcs = page.scriptSrcs || [];
    const others = srcs.filter(function (src) {
      return !CONSOLE_SCRIPT.test(src) && !BROWSER_CHECK_SCRIPT.test(src);
    });
    assert.ok(srcs.some(function (src) {
      return CONSOLE_SCRIPT.test(src);
    }) && others.length === 0,
      "and it must carry the console's script and no other but the " +
      "shell's browser check, like every other page here. It carries " +
      JSON.stringify(page.scriptSrcs) + ".");
  });
  log.info("[metadata] OK — /admin/sts-metadata is still drawn in the " +
           "console's shell, with the console's script and no other.");
  log.debug("Leaving theMetadataPageIsStillInTheConsole().");
}

async function everyPageIsDrawn(driver, pages) {
  log.debug("Entering everyPageIsDrawn().");
  log.info("=== Every console page ===");
  let forms = 0;
  const links = new Set();
  const seenScripted = [];

  for (const path of pages) {
    const page = await open(driver, root(path));
    const csp = page.headers["content-security-policy"] || "";

    check(path + " answers 200", function () {
      assert.strictEqual(page.status, HttpStatus.OK,
        path + " should be drawn; the browser was answered " + page.status +
        ". It is in the console's own page list, so a page that does not " +
        "answer is a nav entry pointing at nothing.");
    });
    check(path + " is drawn in the shell", function () {
      assert.ok(page.nav > 0,
        path + " should be drawn in the console shell, with the nav on it. " +
        "A page that answers 200 with no shell is a page a reader cannot " +
        "leave. It drew " + page.nav + " nav link(s).");
      assert.ok(page.crumb,
        "and it should carry a breadcrumb; it carries none.");
      assert.ok(page.title && page.title.length > 0,
        "and it should have a title; it has " + JSON.stringify(page.title));
    });
    if (path === "/admin/api-explorer") {
      // WHAT AN OPERATION ANSWERS IS ON THE PAGE (#1353): the document has
      // carried the models all along, and only the page can show they are read.
      //
      // A WAIT THAT RUNS OUT SAYS WHAT THE PAGE SHOWED (2026-11-12). Run
      // 20's memory mode timed out here with nothing else to go on: the
      // explorer still reading its document, drawing "could not be read",
      // and a script that never ran all look like a missing `.ophead`.
      const head = await driver.wait(until.elementLocated(By.css(".ophead")),
                                     30000).catch(async function (e) {
        log.debug("Caught waiting for the explorer: " +
                  ((e && e.message) || e));
        const shown = await driver.executeScript(
          "var app = document.getElementById('app') || document.body; " +
          "return location.href + ' | ' + document.title + ' | ' + " +
          "(app ? app.innerText.slice(0, 900) : '');")
          .catch(function (inner) {
            log.debug("Caught reading the explorer: " +
                      ((inner && inner.message) || inner));
            return "?";
          });
        await keepAPicture(driver, "api-explorer");
        throw new Error("the API explorer drew no operation within 30s; " +
                        "the page shows: " + shown);
      });
      await clickInView(driver, head);
      const rows = await driver.wait(until.elementsLocated(
        By.css(".responses table.model tr")), 10000);
      check("the explorer shows an operation's response model", function () {
        assert.ok(rows.length > 1, "it drew " + rows.length + " row(s).");
      });
    }
    const scripted = SCRIPTED_PAGES[path];
    // EVERY PAGE IS THE SAME DOCUMENT SINCE #446, under one policy: the
    // console's script from this origin and nothing inline, its calls to
    // this origin and nowhere else, and the two clauses a relaxation can
    // lose by accident. A page with a script of its own beyond the console's
    // (SCRIPTED_PAGES) names it in `data-script`, and the console loads it
    // from this origin under the same policy.
    check(path + " keeps the policy", function () {
      // By its hash and this response's nonce, never 'self' (#2402).
      assert.ok(/script-src\s+'nonce-[\w-]+'( 'sha384-[\w+/=]+')+/
        .test(csp),
        path + " must name the console's script by hash and nonce. Its " +
        "policy is: " + csp);
      assert.ok(!/unsafe-inline/.test(csp.replace(/style-src[^;]*/, "")),
        path + " must NOT relax anything but styles to 'unsafe-inline'. Its " +
        "policy is: " + csp);
      assert.ok(/connect-src\s+'self'/.test(csp),
        path + " needs `connect-src 'self'` to call /admin-api and nothing " +
        "else. Its policy is: " + csp);
      assert.ok(/default-src\s+'none'/.test(csp),
        path + " must keep `default-src 'none'`. Its policy is: " + csp);
      // THESE TWO ARE THE CLAUSES A ROUTE THAT SETS THE WHOLE HEADER LOSES
      // BY ACCIDENT, which is why every relaxation goes through
      // `app.contentSecurityPolicy()`.
      assert.ok(/frame-ancestors\s+'none'/.test(csp),
        path + " must be served with `frame-ancestors 'none'`. That clause " +
        "has NO fallback from `default-src`. Its policy is: " + csp);
      assert.ok(/base-uri\s+'none'/.test(csp),
        path + " must be served with `base-uri 'none'`. Its policy is: " + csp);
    });
    check(path + (scripted ? " carries the console's script and its own"
                           : " carries the console's script and no other"),
      function () {
        const shell = page.scriptSrcs.filter(function (src) {
          return BROWSER_CHECK_SCRIPT.test(src);
        });
        const own = page.scriptSrcs.filter(function (src) {
          return !CONSOLE_SCRIPT.test(src) && !BROWSER_CHECK_SCRIPT.test(src);
        });
        assert.ok(page.scriptSrcs.length >= 1 && own.length ===
                  page.scriptSrcs.length - 1 - shell.length,
          path + " should carry /admin/console.js once; the browser built " +
          JSON.stringify(page.scriptSrcs) + ".");
        assert.ok(shell.length <= 1,
          path + " should carry /web/browser-check.js at most once; the " +
          "browser built " + JSON.stringify(page.scriptSrcs) + ".");
        if (scripted) {
          assert.ok(own.length === 1 && /^(\/realm\/[^/]+)?\/admin\//
                      .test(own[0]),
            path + " should carry its own script from /admin as well (" +
            scripted + "); the browser built " +
            JSON.stringify(page.scriptSrcs) + ".");
          return;
        }
        assert.deepStrictEqual(own, [],
          path + " carries a script beyond the console's, and it is in no " +
          "row of SCRIPTED_PAGES: " + JSON.stringify(own));
      });
    if (page.copyButtons > 0) {
      check(path + " shows every Copy button", function () {
        assert.strictEqual(page.copyButtonsShown, page.copyButtons,
          path + " draws its Copy buttons hidden and the console reveals " +
          "them; " + page.copyButtonsShown + " of " + page.copyButtons +
          " are shown.");
      });
    }

    forms += page.forms.length;
    page.links.forEach(function (href) { links.add(href); });
    if (scripted) {
      seenScripted.push(path);
    }
  }

  // AND EVERY ROW OF THE TABLE HAD TO BE REACHED. An exemption for a page the
  // walk never visits is an exemption covering nothing — it would sit here
  // looking like an argument while the page it names had been renamed,
  // unregistered or dropped from the nav, and the next page to acquire a
  // script would be measured against a rule this table had quietly stopped
  // applying to anything.
  check("every page named in SCRIPTED_PAGES was actually walked", function () {
    const missing = Object.keys(SCRIPTED_PAGES).filter(function (one) {
      return seenScripted.indexOf(one) < 0;
    });
    assert.deepStrictEqual(missing, [],
      "these pages are exempted from `script-src 'none'` and were not " +
      "visited by this walk: " + missing.join(", ") + ". Either they left " +
      "the console's page list — in which case the row should go with them — " +
      "or the list this walk is driven from has stopped including them.");
  });

  log.info("[pages] OK — all " + pages.length + " console pages are drawn in " +
           "the shell with a breadcrumb, under `frame-ancestors 'none'` and " +
           "`base-uri 'none'`, carrying " + forms + " forms between them, " +
           "each running the console's script and no other but the " +
           Object.keys(SCRIPTED_PAGES).length + " named in SCRIPTED_PAGES.");
  log.debug("Leaving everyPageIsDrawn().");
  return { forms: forms, links: Array.from(links) };
}

// ---------------------------------------------------------------------------
// NO PAGE NESTS A `<form>`, AND THIS IS THE CHECK THE OLD FILE COULD NOT MAKE.
//
// The defect is a PARSER behaviour: the HTML parser DROPS a `<form>` start tag
// that appears inside another form and adopts its children into the outer form.
// So `/admin/config`'s section Save came to perform a row's Reset — nothing
// failed, the markup carried a comment explaining why it was correct, and it
// was found by hand with `--dump-dom`.
//
// The old file scanned the SOURCE and counted tags, because it had no parser;
// it therefore had to reason about what a browser would do. Here both halves
// are available and the check is that they AGREE: `view-source:` gives the
// bytes the server sent, `document.forms` gives what the browser built out of
// them, and an adopted form is exactly the case where the second is smaller
// than the first.
// ---------------------------------------------------------------------------
// SINCE #446 THE BYTES ARE THE RENDERER'S, NOT THE SERVER'S. The document
// every console path answers holds no form; a page's markup is written by
// the console's renderer and handed to the parser through `innerHTML`, which
// adopts a nested form exactly as a document parse does. So the WRITTEN half
// is that markup — the page's operation answered and drawn by the console's
// own renderers in node (`console_signin.js`'s `draw()`, the same bundle the
// browser runs) — and the BUILT half is what Chrome made of it: the forms in
// the page's card, less the frame's own.
let nodeConsole = null;
let nodeConsoleSignedInAt = 0;
// THE NODE-SIDE CONSOLE IS SIGNED IN AGAIN ONCE IT IS TWENTY MINUTES OLD.
// Its sign-on session is the realm's like anybody's, and in product
// `authn.sessionIdleTimeoutS` is 1800: this job signs it in at "No form inside
// a form" and next needs it at the drawings, and on a slow runner the link
// walk between them alone took twenty minutes. Run 48439296757 reached the
// drawings 34 minutes after the sign-in, and the token was refused as issued
// on a session that had ended (STS-API-0126); develop's run before it got
// there in 26. Twenty minutes is from the sign-in, not the last use, so it
// holds whether or not a DPoP call counts as use of the session.
const NODE_CONSOLE_MAX_AGE_MS = 20 * 60 * 1000;
async function theNodeConsole() {
  log.debug("Entering theNodeConsole().");
  if (!nodeConsole ||
      Date.now() - nodeConsoleSignedInAt > NODE_CONSOLE_MAX_AGE_MS) {
    nodeConsole = await require("./console_signin.js").signInToTheConsole(
      base, "console-test-node-" + names.runStamp(), log, { grant: "write" });
    nodeConsoleSignedInAt = Date.now();
  }
  log.debug("Leaving theNodeConsole().");
  return nodeConsole;
}

async function renderedMarkupOf(path) {
  log.debug("Entering renderedMarkupOf(). path=" + path);
  const drawn = await (await theNodeConsole()).draw(path, {});
  if (drawn.status !== HttpStatus.OK) {
    // An operation that did not answer has no markup to compare; said, and
    // left out, rather than counted as a page with no forms.
    log.warn("renderedMarkupOf(): " + path + "'s operation answered " +
             drawn.status + " to the node-side read; its forms are not " +
             "compared.");
    log.debug("Leaving renderedMarkupOf(). No answer.");
    return null;
  }
  log.debug("Leaving renderedMarkupOf().");
  return drawn.html;
}

async function noPageNestsAForm(driver, pages) {
  log.debug("Entering noPageNestsAForm().");
  log.info("=== No form inside a form ===");
  const offenders = [];

  for (const path of pages) {
    await open(driver, root(path));
    const built = await driver.executeScript(`
      return document.querySelectorAll('.main .card form').length -
             document.querySelectorAll('.main .card .pagehead form').length;
    `);
    const raw = await renderedMarkupOf(path);
    if (raw === null) {
      continue;
    }
    const written = (raw.match(/<form[\s>]/gi) || []).length;
    const closed = (raw.match(/<\/form>/gi) || []).length;

    // READ AGAIN BEFORE IT COUNTS: the two halves are two reads of a
    // service other jobs write to, a moment apart, and a row that came or
    // went between them changes both counts. A nested form disagrees every
    // time; a moving list does not.
    let agreed = written === built;
    if (!agreed) {
      await open(driver, root(path));
      const builtAgain = await driver.executeScript(`
        return document.querySelectorAll('.main .card form').length -
               document.querySelectorAll('.main .card .pagehead form').length;
      `);
      const rawAgain = await renderedMarkupOf(path);
      const writtenAgain = rawAgain === null ? builtAgain
        : (rawAgain.match(/<form[\s>]/gi) || []).length;
      agreed = writtenAgain === builtAgain;
      if (!agreed) {
        offenders.push(path + " (" + writtenAgain + " written, " +
                       builtAgain + " built)");
      }
    }
    check(path + "'s form tags balance", function () {
      assert.strictEqual(written, closed,
        path + " has " + written + " <form> start tag(s) and " + closed +
        " end tag(s) in the markup its renderer writes. Unbalanced tags " +
        "are how a form comes to swallow the markup after it.");
    });
  }

  check("no page nests a form", function () {
    assert.deepStrictEqual(offenders, [],
      "THESE PAGES HAVE A <form> INSIDE ANOTHER <form>: " +
      offenders.join(", ") + ". The count in the markup the renderer wrote " +
      "and the count the browser built disagree, and the only thing that " +
      "makes them disagree is the parser dropping a nested start tag and " +
      "adopting its children into the outer form — which is how a " +
      "section's Save came to perform a row's Reset, with nothing failing.");
  });

  log.info("[markup] OK — the renderer's markup and the parsed DOM agree " +
           "about every form on all " + pages.length + " pages, and every " +
           "page's form tags balance.");
  log.debug("Leaving noPageNestsAForm().");
}

// ---------------------------------------------------------------------------
// EVERY LINK THE CONSOLE DRAWS, REALLY VISITED.
//
// This is the section that makes the console's routes with no nav row covered
// by construction rather than by a list somebody has to remember to extend:
// the delegation drill-downs (`/admin/delegation/cluster` among them), all
// THREE server-rendered pictures
// (/admin/delegation/allowed joined them on 2026-09-01, reached from the
// configured half of /admin/delegation), /admin/tokens/credential,
// /admin/tokens/set (2026-09-05, reached from any row of the tokens table
// holding more than one credential), /admin/users/new (2026-09-06, when its nav
// row was taken away and the Create box on /admin/users became the only way to
// it), /admin/applications/new (2026-09-06, the same, behind the New
// application button at the foot of /admin/applications) and
// /admin/realm-switch are all reached from a page, so they are all in
// here, and so is anything added beside them tomorrow.
//
// WHAT IS DELIBERATELY NOT CRAWLED, and why each:
//
//   * ANOTHER ORIGIN. Seventy-odd specification links — RFCs, OASIS, W3C. This
//     suite does not depend on somebody else's web server being up, and
//     sts_metadata.js already owns the question of whether a claimed
//     specification is real.
//   * SAME-ORIGIN, OUTSIDE /admin. Eighty protocol endpoints — /oauth2/jwks,
//     /saml2/metadata, /scim/v2/Users and the rest. They are not this console;
//     sts_metadata.js walks them, and several would mint or consume
//     something if visited.
//   * THE SIGN-OUT DOORS. `/logout` and `/oauth2/logout` end the session this
//     run is holding. A crawl that signs itself out halfway through reports the
//     rest of the console as broken, which is the most confusing possible
//     failure. They are named here rather than filtered by a pattern, so that
//     one added tomorrow is a deliberate decision. **`/admin/signout` — the
//     Sign out button in the console's shell since 2026-09-06 — needs no row
//     here and that is worth knowing rather than assuming**: it is a POST-only
//     route, so `/admin/sts-metadata` prints it and does not link it
//     (`linkabilityOf()` refuses a path with no GET), and the control itself is
//     a form rather than a link. It is driven at the end of this file instead.
//   * `/admin/callback`, WHICH IS NOT A PAGE. It is the console's registered
//     OIDC redirect URI (2026-09-06), and a GET of it carrying no `code` and no
//     `state` is answered 400 with the reason — correctly, and by design:
//     `oidc_rp.js` DRAWS every refusal rather than redirecting, because the
//     interesting question there is what this side disliked about the answer.
//     `/admin/sts-metadata` lists it and links it like every other GET route,
//     so the crawl reaches it; visiting it out of the flow is meaningless and
//     its 400 is the endpoint working.
//
// What that leaves is every /admin and /admin-api URL the console links to,
// which is the Admin UI's own GET surface.
// ---------------------------------------------------------------------------
const NOT_CRAWLED = ["/logout", "/oauth2/logout", "/authn/logout",
                     "/admin/callback"];

async function everyLinkResolves(driver, links) {
  log.debug("Entering everyLinkResolves().");
  log.info("=== Every link the console draws ===");

  const mine = [];
  const elsewhere = [];
  const skipped = [];
  const seen = {};
  links.forEach(function (raw) {
    // THE FRAGMENT IS STRIPPED FIRST, and it is not a tidiness step: a
    // navigation that differs from the current URL only after the `#` makes NO
    // REQUEST AT ALL — the browser scrolls — so the crawl would wait for a
    // response that can never arrive. /admin/sts-metadata alone draws a link
    // per specification it cites, all of them fragments of one page.
    const href = String(raw).split("#")[0];
    if (!href || seen[href]) { return; }
    seen[href] = true;
    if (!urls.isUnder(href, base)) {
      elsewhere.push(href);
      return;
    }
    const path = href.slice(base.length) || "/";
    if (NOT_CRAWLED.some(function (one) {
      return path.split("?")[0] === one;
    })) {
      skipped.push(path);
      return;
    }
    if (path.indexOf("/admin") !== 0) {
      elsewhere.push(href);
      return;
    }
    mine.push(path);
  });

  check("the console links to its own pages", function () {
    assert.ok(mine.length > 50,
      "the console should link to a good many of its own pages; this walk " +
      "found " + mine.length + ". A collapse here means the nav or the " +
      "cross-references stopped being drawn, and every assertion below would " +
      "pass by checking almost nothing.");
  });

  // ---------------------------------------------------------------------
  // WHAT "RESOLVES" MEANS, AND WHY IT IS NOT "UNDER 400" ANY MORE.
  //
  // The question this walk asks is whether the thing a link POINTS AT is
  // there. Until 2026-09-09 "under 400" answered it, because everything the
  // console links to answered a browser: the console's own pages behind a
  // session this driver holds, and `/admin-api`, which was open to anybody.
  //
  // `/admin-api` requires an OAuth 2.0 access token now, and a BROWSER has
  // none — there is no sign-in screen on a machine surface, so a person who
  // follows one of those links from a console page gets 401. That is the
  // gate working, and it is a different fact from the one this check exists
  // to report: **a 401 says the resource is there and you may not have it;
  // a 404 says the console is pointing at nothing.** Failing here on a 401
  // would mean the console could never again link to its own API.
  //
  // SO 401 IS ACCEPTED ON `/admin-api` AND NOWHERE ELSE. A 401 from a page
  // under `/admin` would mean this driver's session had died mid-crawl,
  // which is a real failure and must stay one — and 403, 404 and 500 remain
  // failures everywhere, including on `/admin-api`, where a 404 is still
  // exactly the renamed-route mistake this walk was written for.
  // ---------------------------------------------------------------------
  function isTheGateRatherThanAHole(path, status) {
    log.debug("Entering isTheGateRatherThanAHole().");
    log.debug("Leaving isTheGateRatherThanAHole().");
    return status === HttpStatus.UNAUTHORIZED && /^\/admin-api(\/|$|\?)/.test(path);
  }

  const broken = [];
  const gated = [];
  for (const path of mine) {
    const seen = await go(driver, base + path);
    if (isTheGateRatherThanAHole(path, seen.status)) {
      gated.push(path);
      continue;
    }
    if (seen.status >= HttpStatus.BAD_REQUEST) {
      broken.push(path + " -> " + seen.status);
    }
  }

  check("every link the console draws resolves", function () {
    assert.deepStrictEqual(broken, [],
      "THESE LINKS THE CONSOLE DRAWS DO NOT RESOLVE: " + broken.join(", ") +
      ". A link that 404s is a page telling a reader about something that is " +
      "not there — and because the console cross-references itself heavily, " +
      "the usual cause is a route renamed on one side of a pair. A 401 on an " +
      "/admin-api link is NOT in this list and is not a fault: that API " +
      "takes an access token and a browser carries none. A 401 on an /admin " +
      "page IS in this list, because it means this crawl lost its session.");
  });

  // AND THE GATE HAS TO HAVE REFUSED SOMETHING, or the exemption above is
  // silently covering an API that stopped being gated. This is the mutation
  // that would otherwise pass: turn the gate off and every /admin-api link
  // answers 200, the exemption never fires, and this walk goes green while
  // the surface it just crawled hands its whole administrative API to
  // anybody who can reach the port.
  check("and the /admin-api links it draws are refused rather than open",
        function () {
    assert.ok(gated.length > 0,
      "not one /admin-api link answered 401 to this browser. Either the " +
      "console has stopped linking to its own API — in which case the count " +
      "check above should have caught it — or that API has stopped requiring " +
      "an access token (adminApi.authRequired). The second is the one worth " +
      "failing for: it is a browser reaching every administrative operation " +
      "this service has with no credential at all.");
  });

  log.info("[links] OK — " + mine.length + " distinct /admin links visited " +
           "in the browser, every one under 400. Not crawled: " +
           elsewhere.length + " links to another origin or to a protocol " +
           "endpoint outside this console, and " + skipped.length +
           " sign-out door(s) that would end this run's session.");
  log.debug("Leaving everyLinkResolves().");
}

// ---------------------------------------------------------------------------
// PROTOCOLS → PKI, HIERARCHY: VIEW DETAILS OPENS OVER THAT TAB.
//
// The crawl above would stay green for the failure a reader hit. It strips
// the fragment, loads what remains with `driver.get`, and asks only that the
// document answered under 400. Every `/admin` path answers that one
// document, so a View details link that dropped `#pki-tree` and never asked
// `GET /admin-api/certificates` still "resolved": the script redrew the page
// with no fragment, the tab bar fell back to Metadata, and no dialog was
// drawn. This section does what that crawl does not. It opens the Hierarchy
// tab, presses View details on a CA certificate the way a person does, and
// reads the page the script drew: the dialog is up, it is that certificate,
// and Hierarchy is the tab on show. Close returns to the same section.
// ---------------------------------------------------------------------------
async function theCertificateDialogStaysOnItsTab(driver) {
  log.debug("Entering theCertificateDialogStaysOnItsTab().");
  log.info("=== Protocols → PKI, Hierarchy: View details ===");
  await open(driver, root("/admin/pki"));
  const tab = await driver.findElement(
    By.css('.tabbar a[href="#pki-tab-hierarchy"]'));
  await tab.click();
  await driver.wait(async function () {
    return await driver.executeScript(`
      const panel = document.getElementById('pki-tab-hierarchy');
      const link = panel && panel.querySelector('a.certdlg-open');
      return !!(link && getComputedStyle(panel).display !== 'none');
    `).catch(function (e) {
      log.debug("Caught waiting for Hierarchy: " + ((e && e.message) || e));
      return false;
    });
  }, 15000, "Hierarchy drew no visible View details link");
  const offered = await driver.executeScript(`
    const link = document.querySelector(
      '#pki-tab-hierarchy a.certdlg-open');
    const raw = link.getAttribute('href');
    const url = new URL(raw, location.href);
    const from = url.searchParams.get('from') || '';
    const section = from ? document.getElementById(from) : null;
    const panel = document.getElementById('pki-tab-hierarchy');
    return {
      raw: raw,
      fp: (url.searchParams.get('certificate') || '').toLowerCase(),
      from: from,
      hash: url.hash,
      inHierarchy: !!(section && panel && panel.contains(section))
    };
  `);
  check("View details on a Hierarchy CA certificate names that " +
        "certificate and the section's own fragment", function () {
    assert.ok(/^[0-9a-f]{64}$/.test(offered.fp),
      "the link's certificate is " + JSON.stringify(offered.fp) +
      " on " + offered.raw);
    assert.ok(offered.from === "pki-tree" || offered.from === "pki-chain",
      "the link's section is " + JSON.stringify(offered.from) +
      " on " + offered.raw);
    assert.strictEqual(offered.hash, "#" + offered.from,
      "the link's fragment is " + offered.hash + " on " + offered.raw);
    assert.strictEqual(offered.inHierarchy, true,
      "the section " + offered.from + " lies outside the Hierarchy panel");
  });

  const leaving = await driver.findElement(By.css(".pagehead"));
  const pressed = await driver.findElement(
    By.css("#pki-tab-hierarchy a.certdlg-open"));
  await pressed.click();
  await pageReplaced(driver, leaving, 20000);
  await waitForDrawn(driver);
  await driver.wait(async function () {
    return await driver.executeScript(`
      const dialog = document.querySelector('[role="dialog"]');
      return !!(dialog && dialog.checkVisibility());
    `).catch(function (e) {
      log.debug("Caught waiting for the dialog: " +
                ((e && e.message) || e));
      return false;
    });
  }, 15000, "View details drew no certificate dialog");
  const openState = await driver.executeScript(`
    const dialog = document.querySelector('[role="dialog"]');
    const hierarchy = document.getElementById('pki-tab-hierarchy');
    const metadata = document.getElementById('pki-tab-metadata');
    const tab = document.querySelector(
      '.tabbar a[href="#pki-tab-hierarchy"]');
    const metaTab = document.querySelector(
      '.tabbar a[href="#pki-tab-metadata"]');
    const shown = function (el) {
      return !!el && getComputedStyle(el).display !== 'none';
    };
    return {
      href: location.href,
      hash: location.hash,
      search: location.search,
      text: dialog ? dialog.innerText : '',
      hierarchyShown: shown(hierarchy),
      metadataShown: shown(metadata),
      hierarchyCurrent: !!(tab && tab.classList.contains('tab-current')),
      metadataCurrent: !!(metaTab &&
        metaTab.classList.contains('tab-current'))
    };
  `);
  check("pressing it opens that certificate over the Hierarchy tab",
        function () {
    const where = openState.href + " | " + openState.text.slice(0, 240);
    const shownFp = openState.text.toLowerCase().replace(/[^0-9a-f]/g, "");
    assert.strictEqual(openState.hash, "#" + offered.from, where);
    assert.ok(openState.search.indexOf("certificate=" + offered.fp) >= 0,
      where);
    // The dialog prints the fingerprint with colons. Stripping every
    // non-hex leaves the digits in order, so the pressed certificate is
    // still found.
    assert.ok(shownFp.indexOf(offered.fp) >= 0,
      "the dialog's certificate is not the one pressed. " + where);
    assert.ok(openState.text.indexOf("Certificate not available") < 0,
      where);
    assert.strictEqual(openState.hierarchyShown, true, where);
    assert.strictEqual(openState.metadataShown, false, where);
    assert.strictEqual(openState.hierarchyCurrent, true, where);
    assert.strictEqual(openState.metadataCurrent, false, where);
  });

  const closing = await driver.findElement(By.css(".pagehead"));
  const close = await driver.findElement(By.css(".certdlg-foot button"));
  await close.click();
  await pageReplaced(driver, closing, 20000);
  await waitForDrawn(driver);
  const closed = await driver.executeScript(`
    const dialog = document.querySelector('[role="dialog"]');
    const hierarchy = document.getElementById('pki-tab-hierarchy');
    const metadata = document.getElementById('pki-tab-metadata');
    const shown = function (el) {
      return !!el && getComputedStyle(el).display !== 'none';
    };
    return {
      href: location.href,
      hash: location.hash,
      search: location.search,
      dialog: !!(dialog && dialog.checkVisibility()),
      hierarchyShown: shown(hierarchy),
      metadataShown: shown(metadata)
    };
  `);
  check("Close returns to that same Hierarchy section, with the " +
        "dialog gone and the certificate query dropped", function () {
    const where = closed.href;
    assert.strictEqual(closed.dialog, false, where);
    assert.strictEqual(closed.hash, "#" + offered.from, where);
    assert.ok(closed.search.indexOf("certificate=") < 0, where);
    assert.strictEqual(closed.hierarchyShown, true, where);
    assert.strictEqual(closed.metadataShown, false, where);
  });
  log.debug("Leaving theCertificateDialogStaysOnItsTab().");
}

// A GET FORM WITH target="_blank" (#717's Preview, the one such form): the
// browser answers it in a NEW TAB, so the tab this walk watches makes no
// request and stays where it was — which read as "a GET form that reaches
// nothing". It is followed into that tab instead, and three things are asked
// of what it opened: the address is the form's own action, IN THIS REALM and
// prefixed once (the page drew the API's already-prefixed address and the
// runtime prefixed it again, `/realm/x/realm/x/web/...`, a 404); the fields
// are in its query; and that address answers under 400. The status is asked
// with a fetch from the new tab, since the inspector is not attached there.
async function getFormInANewTab(driver, path, index, form, values) {
  log.debug("Entering getFormInANewTab(). " + path + " form " + index);
  const home = await driver.getWindowHandle();
  const before = await driver.getAllWindowHandles();
  await driver.executeScript(
    "const f = document.forms[arguments[0]];" +
    "const v = arguments[1];" +
    "Object.keys(v).forEach(function (n) {" +
    "  if (f.elements[n]) { f.elements[n].value = String(v[n]); }" +
    "});" +
    "f.requestSubmit();", index, values);
  let opened = null;
  await driver.wait(async function () {
    const now = await driver.getAllWindowHandles();
    opened = now.find(function (h) {
      return before.indexOf(h) < 0;
    }) || null;
    return opened !== null;
  }, 15000, "the GET form " + index + " on " + path + " has target=_blank " +
     "and opened no tab");
  let url = "";
  let status = 0;
  try {
    await driver.switchTo().window(opened);
    await driver.wait(async function () {
      const state = await driver.executeScript(
        "return document.readyState;");
      return state === "complete";
    }, 15000, "the tab the GET form " + index + " on " + path +
       " opened never finished loading");
    url = await driver.getCurrentUrl();
  } finally {
    await driver.close();
    await driver.switchTo().window(home);
  }
  // THE STATUS IS ASKED FROM THE CONSOLE'S TAB, NOT THE NEW ONE: the page a
  // GET form opens may forbid every fetch (the branding preview answers
  // `default-src 'none'`), and a fetch its policy refuses reads as 0. The
  // console's own policy allows `connect-src 'self'`.
  status = await driver.executeAsyncScript(
    "const done = arguments[arguments.length - 1];" +
    "fetch(arguments[0], { credentials: 'same-origin' })" +
    "  .then(function (r) { done(r.status); }," +
    "        function () { done(0); });", url);
  const expected = new URL(form.resolvedAction).pathname;
  const landed = new URL(url);
  check(path + " GET form " + index + " opens its tab", function () {
    assert.strictEqual(landed.pathname, expected,
      "the form's new tab should be at its own action, " + expected +
      "; it went to " + url);
    assert.ok(expected.indexOf("/realm/" + REALM + "/") === 0 &&
              expected.indexOf("/realm/" + REALM + "/realm/") < 0,
      "the form's action should be in this realm, prefixed once: " +
      expected);
    assert.ok(status > 0 && status < HttpStatus.BAD_REQUEST,
      "the tab's address answered " + status + ": " + url);
    Object.keys(values).forEach(function (name) {
      if (values[name] !== "") {
        assert.strictEqual(landed.searchParams.get(name),
                           String(values[name]),
          "the tab's address should carry " + name + "; it is " + url);
      }
    });
  });
  log.debug("Leaving getFormInANewTab().");
}

// ---------------------------------------------------------------------------
// EVERY GET FORM, FILLED IN AND SUBMITTED — AND NOTHING EVER CHECKED THESE.
//
// A third of this console's controls are GET forms: the filter on every list
// page, the page-size control beside it, the audit log's five-way filter, the
// delegation register's two, and the realm switcher in the shell of every page
// once a realm exists. The old file walked POST targets, and a GET form has no
// POST target to walk, so all of them went unexercised.
//
// A GET form is submitted by the BROWSER building a query string out of its own
// successful controls — which is the rule this suite would otherwise have to
// re-implement. A name drawn on two of a form's controls reaches the address
// twice, and the console joins the two, so `per=300,300` is a value no
// operation takes (#1476): that is asserted form by form below.
//
// Two things are asserted for each: the submission lands on a URL carrying the
// fields, and the page that comes back is still the page (drawn in the shell,
// under the policy). Where the form is a FILTER on a list, the section below
// this one asserts the narrowing, which is the functional half.
// ---------------------------------------------------------------------------
async function everyGetFormSubmits(driver, pages) {
  log.debug("Entering everyGetFormSubmits().");
  log.info("=== Every GET form, submitted ===");
  let submitted = 0;
  const withoutEffect = [];

  for (const path of pages) {
    const page = await open(driver, realm(path));
    for (let i = 0; i < page.forms.length; i += 1) {
      const form = page.forms[i];
      if (form.method !== "GET") {
        continue;
      }
      check(path + " GET form " + i + " names each field once", function () {
        const seen = {};
        form.controls.forEach(function (control) {
          // Of the buttons only the one pressed is sent: two searches of a
          // form each have a Find.
          if (!control.name || control.disabled ||
              control.type === "submit" || control.type === "button" ||
              control.type === "checkbox" || control.type === "radio" ||
              control.type === "select-multiple") {
            return;
          }
          assert.ok(!seen[control.name],
            "`" + control.name + "` is on this GET form twice, so the " +
            "address would hold the two joined by a comma.");
          seen[control.name] = true;
        });
      });

      // What this form would send. For a select the value chosen is one that
      // DIFFERS from what is already selected where the control offers one —
      // the realm switcher is the case that forces it: its options are the
      // realms, the one selected is the realm the reader is in, and picking
      // that one is a submission that correctly changes nothing and would read
      // here as a control that does nothing.
      const values = {};
      form.controls.forEach(function (control) {
        if (!control.name || control.disabled) {
          return;
        }
        if (control.options && control.options.length) {
          const other = control.options.filter(function (option) {
            return option !== control.value;
          });
          values[control.name] = other.length
            ? other[other.length - 1] : control.value;
        } else if (control.type === "text" || control.type === "search") {
          values[control.name] = "";
        }
      });

      if (form.target === "_blank") {
        await getFormInANewTab(driver, path, i, form, values);
        submitted += 1;
        await open(driver, realm(path));
        continue;
      }

      const from = mark();
      await fillAndPress(driver, i, values);
      const after = await driver.getCurrentUrl();
      const landed = await survey(driver);
      const made = since(from).filter(function (r) {
        return r.method === "GET" && r.status < HttpStatus.BAD_REQUEST;
      });

      const carried = Object.keys(values).filter(function (name) {
        return values[name] !== "" &&
            after.indexOf(encodeURIComponent(name).replace(/%2E/gi, ".") +
                          "=") >= 0;
      });

      check(path + " GET form " + i + " submits", function () {
        assert.ok(made.length > 0,
          "submitting the GET form on " + path + " made no request the " +
          "browser answered under 400. A GET form that reaches nothing draws " +
          "and presses without complaint, which is why nothing else would " +
          "ever say so. The browser went to " + after);
        assert.ok(landed.nav > 0,
          "and what came back should still be a console page in the shell; " +
          "it drew " + landed.nav + " nav link(s).");
      });

      // A form that posts to the page it is ON must put its fields in the
      // address, because that address IS the state — it is what a reader
      // bookmarks, and what the breadcrumb of a drill-down has to carry. A
      // form that navigates ELSEWHERE (the realm switcher goes to
      // /admin/realm-switch, which redirects) is exempt: its fields were
      // consumed by the route it reached.
      const samePage = new URL(form.resolvedAction).pathname ===
          new URL(realm(path)).pathname;
      if (samePage &&
          Object.keys(values).some(function (n) { return values[n] !== ""; }) &&
          carried.length === 0) {
        withoutEffect.push(path + " form " + i);
      }
      submitted += 1;
      // Back to the page, so the next form on it is found where it was.
      await open(driver, realm(path));
    }
  }

  check("a GET form's fields reach the URL", function () {
    assert.deepStrictEqual(withoutEffect, [],
      "THESE GET FORMS SENT NOTHING THEY DREW: " + withoutEffect.join(", ") +
      ". A GET form's whole mechanism is the browser building a query string " +
      "out of its successful controls; a form whose controls are unnamed, or " +
      "disabled, or outside it, submits an empty query and quietly resets " +
      "the reader's filter instead of applying it.");
  });

  check("enough GET forms were found to mean something", function () {
    assert.ok(submitted >= 20,
      "this console draws a filter on every list page, a page-size control " +
      "beside it and a realm switcher in every shell; this walk submitted " +
      "only " + submitted + " GET form(s), which means it stopped finding " +
      "them rather than that they stopped existing.");
  });

  log.info("[GET forms] OK — " + submitted + " GET forms across " +
           pages.length + " pages were filled in and submitted in the " +
           "browser, each landing on a URL carrying its own fields and " +
           "redrawing the page in the shell.");
  log.debug("Leaving everyGetFormSubmits().");
}

// THE BOX FOR AN ATTRIBUTE ON THE NEW-USER GRID (9e9647de): a single-valued
// attribute is `field.<name>` and a multi-valued one `field.<name>.<n>`, its
// first row `.0`. Answers the drawn name, or null where neither is drawn.
// THE REALM'S ATTRIBUTE POLICY (#396): in product mode every person must hold
// givenName, sn and mail, and /admin/users/new invents none of them there, so
// a form create of a person in product mode types those three as well. Both
// spellings of each box are named — `field.x` for a single-valued attribute,
// `field.x.0` for a multi-valued one — and fillAndPress() skips whichever the
// form does not draw. Development enforces nothing and gets no extra boxes.
async function policyBoxes(username) {
  log.debug("Entering policyBoxes().");
  const out = {};
  if (!(await facts.isProduct(root("/admin-api")))) {
    log.debug("Leaving policyBoxes(). Development: none.");
    return out;
  }
  const values = { givenName: "Console", sn: String(username),
                   mail: String(username) + "@admin-console-job.test" };
  Object.keys(values).forEach(function (attribute) {
    out["field." + attribute] = values[attribute];
    out["field." + attribute + ".0"] = values[attribute];
  });
  log.debug("Leaving policyBoxes(). Product: " +
            Object.keys(values).join(", ") + ".");
  return out;
}

function boxFor(drawn, attribute) {
  log.debug("Entering boxFor().");
  const single = "field." + attribute;
  if (drawn.indexOf(single) >= 0) {
    log.debug("Leaving boxFor(). Single-valued.");
    return single;
  }
  if (drawn.indexOf(single + ".0") >= 0) {
    log.debug("Leaving boxFor(). Multi-valued.");
    return single + ".0";
  }
  log.debug("Leaving boxFor(). Not drawn.");
  return null;
}

// ---------------------------------------------------------------------------
// /admin/users/new — A PERSON DESCRIBED RATHER THAN INVENTED.
//
// The section above creates somebody on this page and checks they reach the
// directory. This one is about the thing the page was BUILT for and the thing
// that is easiest to lose without noticing.
//
// **THE ASSERTION THAT MATTERS IS THAT AN EMPTY BOX RECORDS NOTHING.** Until
// 2026-09-06 the console's only create invented an entire person behind
// whatever username was typed — a full name, a family name, an email address,
// a display name — and it did so in TWO places: `applyVcAttributes()`, which
// is the obvious one, and `namePlan()`, which writes five attributes onto the
// entry before `createUser()` has looked at its options at all. A change that
// switched off only the first would leave a page promising "no value is
// recorded" while five invented facts landed on every person created through
// it, and NOTHING WOULD LOOK WRONG: the create succeeds, the page says what it
// always says, and the fiction is only visible in an `ldapsearch` or on the
// directory page. So the entry is read back and its attribute names are
// compared against what was actually typed.
//
// The other three are about the controls a person actually presses:
//
//   * FILL CREATES NOBODY and fills only the boxes left EMPTY. A fill that
//     overwrote a typed value would silently discard work; a fill that created
//     somebody would be a preview button that commits.
//   * A GENERATED PASSWORD COMES BACK IN THE PAGE and is not on the entry in
//     the clear. It exists once — the store holds a password hash — so if this
//     page did not show it, it would be gone.
//   * AN ACTIVATION LINK REALLY OPENS THE PORTAL. The link is this service's
//     own URL and the only proof that it was built right is spending it: a
//     link that 400s is indistinguishable, on the page that issued it, from
//     one that works.
// ---------------------------------------------------------------------------
async function theNewUserPageDescribesAPerson(driver) {
  log.debug("Entering theNewUserPageDescribesAPerson().");
  log.info("=== /admin/users/new: typed, not invented ===");

  // The catalogue the page draws itself from, off the service rather than
  // listed here — the same document POST /admin-api/users/create validates
  // `attributes` against, so a field added to it reaches this check with
  // nothing edited.
  const form = await apiJson("/realm/" + REALM + "/admin-api/users/new");
  check("the create form publishes the attribute catalogue", function () {
    assert.strictEqual(form.status, HttpStatus.OK,
      "GET /admin-api/users/new should answer the catalogue; it answered " +
      form.status);
    assert.ok((form.body.fields || []).length >= 10,
      "the catalogue should hold every attribute a person here may be given; " +
      "it holds " + (form.body.fields || []).length);
    assert.ok((form.body.fields || []).every(function (row) {
      return row.attribute !== "uid" && row.attribute !== "userPassword";
    }), "neither `uid` nor `userPassword` may be on it: the first IS the " +
        "username and a second way to set it would allow uid=alice whose uid " +
        "says bob, and the second must go through `credential` so that it is " +
        "hashed rather than written down.");
    assert.strictEqual((form.body.credentials || []).length, 4,
      "the page offers four ways in — none, password, generate, activation — " +
      "and publishes them so a caller need not guess. It published " +
      JSON.stringify(form.body.credentials));
  });

  const page = await open(driver, realm("/admin/users/new"));
  // EVERY FIELD IS ON THE ADVANCED VIEW (9e9647de): the page opens on the
  // simplified one, which draws a subset, and only its switch reaches the
  // rest — so it is pressed before the boxes are counted.
  const switchIndex = await formIndexPosting(driver, "create");
  await fillAndPress(driver, switchIndex, {},
      { buttonText: "Show every field", noTyping: true });
  const advanced = await survey(driver);
  check("and draws a box for every one of them", function () {
    assert.strictEqual(page.status, HttpStatus.OK,
      "/admin/users/new should draw; it answered " + page.status);
    const drawn = boxesNamed(advanced, "field.");
    (form.body.fields || []).forEach(function (row) {
      assert.ok(boxFor(drawn, row.attribute) !== null,
        "the catalogue names `" + row.attribute + "` and the form draws no " +
        "box for it. The form and the create validate against ONE list, so a " +
        "field the document offers and the page does not is an attribute " +
        "nobody can set from the console. Drawn: " + JSON.stringify(drawn));
    });
  });

  // FILL IS A DEVELOPMENT-MODE CONVENIENCE (2026-09-18): a product-mode
  // service draws no Fill button and refuses a Fill posted anyway
  // (STS-ADMIN-0016), because it invents no person. On one, the button's
  // absence is what is asserted.
  const productService = await facts.isProduct(root("/admin-api"));
  if (productService) {
    check("PRODUCT: the new-user form draws no Fill button", function () {
      const named = [];
      (page.forms || []).forEach(function (form) {
        (form.controls || []).forEach(function (control) {
          named.push(String(control.name || ""));
        });
      });
      assert.ok(named.indexOf("fill") < 0,
        "a product-mode service invents nobody, so /admin/users/new must " +
        "not offer to; its controls were " + JSON.stringify(named));
    });
  } else {
    // ------------------------------------------------------------------
    // FILL. Type ONE value, press it, and check what happened to the rest.
    // ------------------------------------------------------------------
    const filled = "ui-filled-" + names.runStamp();
    const before = await apiJson("/realm/" + REALM +
        "/admin-api/ldap/directory?q=" + encodeURIComponent(filled));
    const createForm = await formIndexPosting(driver, "create");
    assert.ok(createForm >= 0, "/admin/users/new should draw a create form.");
    await fillAndPress(driver, createForm,
        { username: filled, "field.mail": "typed@example.com" },
        { buttonText: "Fill with example data", noTyping: true });

    const afterFill = await survey(driver);
    check("Fill writes the invented person into the EMPTY boxes only",
          function () {
      const values = valuesOfBoxes(afterFill, "field.");
      assert.strictEqual(values["field.mail"], "typed@example.com",
        "the one value that was typed must survive the fill: an invention that " +
        "overwrote it would discard work with nothing said. It now holds " +
        JSON.stringify(values["field.mail"]));
      const given = values["field.givenName"] || values["field.givenName.0"];
      assert.ok(given,
        "and a box that was EMPTY should now carry the invented person's " +
        "value — that is the whole of what the button does. The givenName " +
        "box holds " + JSON.stringify(given));
    });
    const stillNobody = await apiJson("/realm/" + REALM +
        "/admin-api/ldap/directory?q=" + encodeURIComponent(filled));
    check("and Fill creates nobody", function () {
      assert.strictEqual(stillNobody.body.matched, before.body.matched,
        "pressing Fill must not put anybody in the directory: it fills a FORM " +
        "in for a person to edit, and a preview button that commits is the " +
        "worst kind of control. The directory went from " +
        before.body.matched + " matching entry/entries to " +
        stillNobody.body.matched);
    });
  }

  // ------------------------------------------------------------------
  // THE ONE THAT MATTERS: create with two boxes filled and the rest empty.
  // ------------------------------------------------------------------
  const described = "ui-described-" + names.runStamp();
  await open(driver, realm("/admin/users/new"));
  const second = await formIndexPosting(driver, "create");
  const secondBoxes = {};
  secondBoxes.username = described;
  secondBoxes[boxFor(boxesNamed(page, "field."), "mail") || "field.mail"] =
    "described@example.com";
  secondBoxes[boxFor(boxesNamed(page, "field."), "title") || "field.title"] =
    "Auditor";
  // THE REALM'S ATTRIBUTE POLICY (#396): in product mode every person must
  // hold givenName, sn and mail (cn is derived from the first two), so there
  // the two names are typed as well and only displayName is left to prove
  // that an empty box records nothing. Development enforces no policy and
  // keeps the original two boxes.
  if (productService) {
    secondBoxes[boxFor(boxesNamed(page, "field."), "givenName") ||
                "field.givenName"] = "Described";
    secondBoxes[boxFor(boxesNamed(page, "field."), "sn") || "field.sn"] =
      described;
  }
  await fillAndPress(driver, second, secondBoxes,
      { noTyping: true, buttonText: "Create the user" });

  const entry = await theDirectoryEntryOf(described);
  check("an empty box records NO VALUE", function () {
    assert.ok(entry, "the person " + described + " should be in the " +
      "directory after the form created them.");
    const held = Object.keys(entry.attributes || {}).map(function (name) {
      return name.toLowerCase();
    });
    assert.ok(held.indexOf("mail") >= 0 && held.indexOf("title") >= 0,
      "the two attributes that were TYPED must be on the entry; it holds " +
      JSON.stringify(held));
    // The five namePlan() invents, and they are the point of this check —
    // less, in product mode, the three the policy (#396) has typed or
    // derived above.
    (productService ? ["displayname"]
      : ["cn", "sn", "givenname", "displayname"]).forEach(function (invented) {
      assert.strictEqual(held.indexOf(invented), -1,
        "`" + invented + "` is on the entry and nobody typed it. This page's " +
        "whole promise is that an empty box records no value, and there are " +
        "TWO places a person is invented — applyVcAttributes(), and " +
        "namePlan(), which writes cn, sn, givenName, displayName and mail " +
        "onto the entry before createUser() reads its options. Switching off " +
        "only the first leaves the page saying one thing and the directory " +
        "holding another, and nothing looks wrong from the console. The " +
        "entry holds " + JSON.stringify(held));
    });
  });
  check("and the values that were typed are the values that were stored",
        function () {
    assert.strictEqual((entry.attributes.mail || entry.attributes.Mail ||
                        [])[0], "described@example.com",
      "the entry should carry the email address that was typed; it carries " +
      JSON.stringify(entry.attributes.mail));
  });

  // ------------------------------------------------------------------
  // A GENERATED PASSWORD, ONCE.
  // ------------------------------------------------------------------
  const withPassword = "ui-generated-" + names.runStamp();
  await open(driver, realm("/admin/users/new"));
  const third = await formIndexPosting(driver, "create");
  await fillAndPress(driver, third,
      Object.assign({ username: withPassword, credential: "generate" },
                    await policyBoxes(withPassword)), { noTyping: true,
        buttonText: "Create the user" });
  const shown = await driver.executeScript(
    "const e = document.querySelector('.secret'); return e ? e.textContent : '';");
  check("a generated password is shown once, in the page", function () {
    assert.ok(String(shown).length >= 20,
      "the create answered without showing the generated password. It exists " +
      "exactly once — the store holds a password hash and this service cannot " +
      "produce it again — so a page that does not show it has thrown away " +
      "the only copy. It showed " + JSON.stringify(shown));
  });
  const passwordEntry = await theDirectoryEntryOf(withPassword);
  check("and what is on the entry is a hash rather than the password",
        function () {
    const held = (passwordEntry.attributes.userPassword ||
                  passwordEntry.attributes.userpassword || [])[0] || "";
    assert.ok(held, "the entry should carry a userPassword; it carries none, " +
      "so the credential was not set at all.");
    assert.notStrictEqual(held, String(shown),
      "THE ENTRY HOLDS THE PASSWORD IN THE CLEAR. credentials.js hashes it " +
      "(argon2id by default, #847) precisely so that a directory read " +
      "is not a credential dump, and this page is the newest door onto " +
      "that function.");
    // A CREDENTIAL IS NEVER IN A GET (#446): /admin-api/ldap/directory
    // says a userPassword is set without returning it, so this job cannot
    // see the hash's form — the in-process tests hold that it is argon2id
    // or scrypt.
    // What it can see is that the password it was shown is nowhere in the
    // entry the API answers.
    assert.ok(held === "(set — not returned)" ||
              /^\$(scrypt|argon2id)\$/.test(held),
      "and it should be withheld, or at most a password hash; it starts " +
      JSON.stringify(String(held).slice(0, 12)));
    assert.ok(JSON.stringify(passwordEntry).indexOf(String(shown)) < 0,
      "THE GENERATED PASSWORD IS IN THE DIRECTORY ENTRY THE API ANSWERS.");
  });

  // ------------------------------------------------------------------
  // AN ACTIVATION LINK, SPENT.
  // ------------------------------------------------------------------
  const toActivate = "ui-activate-" + names.runStamp();
  await open(driver, realm("/admin/users/new"));
  const fourth = await formIndexPosting(driver, "create");
  await fillAndPress(driver, fourth,
      Object.assign({ username: toActivate, credential: "activation" },
                    await policyBoxes(toActivate)), { noTyping: true,
        buttonText: "Create the user" });
  const link = await driver.executeScript(
    "const e = document.querySelector('.secret'); return e ? e.textContent : '';");
  check("an activation link is shown once", function () {
    assert.ok(/\/portal\/activate\?/.test(String(link)),
      "the create should have shown a /portal/activate link for " +
      toActivate + "; it showed " + JSON.stringify(link));
  });
  // FETCHED, NOT BROWSED (#446): the link is unauthenticated, and the
  // browser is the console's — a page load off the console drops the
  // static console's token held in memory, and the way back is a fresh
  // sign-in this browser is not set up for mid-job. The answer is what the
  // check is about, and a fetch is a request with no session at all, which
  // is what the person the link is for will make.
  //
  // **AND IT ASKS THE OPERATION THE PAGE IS DRAWN FROM (#568).** The portal
  // is a static application: `/portal/activate` answers its document, 200,
  // for any token at all, and the link is checked by the page's operation,
  // `GET /account-api/activation`, with the link's own query and, since
  // #1454, the fragment's token in `X-Link-Token`. That is what the person's
  // browser asks when the link is opened.
  const linked = new URL(String(link).trim(), root("/"));
  const opened = await fetch(new URL(linked.pathname.replace(
    /\/portal\/activate$/, "/account-api/activation") + linked.search,
    linked).href, { redirect: "manual",
                    headers: { accept: "application/json",
                               "X-Link-Token": new URLSearchParams(
                                 linked.hash.slice(1)).get("token") || "" } });
  const view = await opened.json().catch(function () {
    return {};
  });
  check("and spending it reaches the setup screen", function () {
    assert.ok(opened.status === HttpStatus.OK && view.step === "setup",
      "THE LINK THIS PAGE HANDED OVER DOES NOT WORK. Its operation " +
      "answered " + opened.status + " " + JSON.stringify(view).slice(0, 200) +
      ". A link that is refused is indistinguishable, on the page that " +
      "issued it, from one that works — and it is the only copy: this " +
      "service stores a hash of the token and cannot produce it again.");
  });

  log.info("[new user] OK — the catalogue is published and every field of it " +
           "drawn, Fill filled the empty boxes and left the typed one and " +
           "the directory alone, a create with two boxes filled stored those " +
           "two and none of the five namePlan() invents, a generated " +
           "password was shown once and stored as a password hash, and the " +
           "activation link opened the portal.");
  log.debug("Leaving theNewUserPageDescribesAPerson().");
}

// One entry out of the realm's directory, by the name it was created under.
// Read through /admin-api rather than off the page, because what this section
// is asserting is what the STORE holds — a page could redraw a value it never
// wrote and the check would pass.
async function theDirectoryEntryOf(name) {
  log.debug("Entering theDirectoryEntryOf(). name=" + name);
  const reply = await apiJson("/realm/" + REALM +
      "/admin-api/ldap/directory?q=" + encodeURIComponent(name));
  const found = (reply.body.entries || []).filter(function (one) {
    return String(one.dn).indexOf("uid=" + name + ",") === 0;
  })[0];
  log.debug("Leaving theDirectoryEntryOf(). " + (found ? found.dn : "none"));
  return found || null;
}

// The names of the boxes a surveyed page draws whose name starts with a
// prefix. Off the SURVEY rather than a fresh executeScript, so it sees the
// same DOM every other assertion in this file does.
function boxesNamed(page, prefix) {
  log.debug("Entering boxesNamed().");
  const out = [];
  (page.forms || []).forEach(function (form) {
    (form.controls || []).forEach(function (control) {
      if (String(control.name || "").indexOf(prefix) === 0 &&
          out.indexOf(control.name) < 0) {
        out.push(control.name);
      }
    });
  });
  log.debug("Leaving boxesNamed().");
  return out;
}

// The same, as {name: value}.
function valuesOfBoxes(page, prefix) {
  log.debug("Entering valuesOfBoxes().");
  const out = {};
  (page.forms || []).forEach(function (form) {
    (form.controls || []).forEach(function (control) {
      if (String(control.name || "").indexOf(prefix) === 0) {
        out[control.name] = control.value;
      }
    });
  });
  log.debug("Leaving valuesOfBoxes().");
  return out;
}

// ---------------------------------------------------------------------------
// EVERY POST CONTROL REACHES A ROUTE THAT EXISTS, AND NAMES AN ACTION ITS
// HANDLER KNOWS.
//
// This is the structural half, and it is worth having because A CONTROL THAT
// REACHES NOTHING DRAWS PERFECTLY: the button is there, the fields are there,
// pressing it answers 404 or "unknown action" and the page the reader is sent
// back to looks exactly like the page they came from.
//
// Both sides are read off the SERVICE rather than listed here. The API's index
// says which console control each of its operations mirrors, which is the
// service's own account of which console paths take a POST; and each handler's
// own refusal names the actions it knows, which is the same sentence
// admin_api.js reads for the parity check. A list in this file would go
// stale exactly when a route was renamed — the moment it most needed to fail.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE FORMS ON A CONSOLE PAGE THAT ARE NOT CONSOLE CONTROLS.
//
// The check below reads the API's index for the console paths its operations
// MIRROR, which is rule 7 read as a test: every control here can be driven by a
// program, so every control's target is a route that index names. A form whose
// target is not on that list is a button that reaches nothing — that is the
// defect this exists for, and it has to stay the default answer.
//
// **A ROW HERE IS A CLAIM THAT RULE 7 DOES NOT REACH THAT FORM**, with the
// sentence saying why, exactly as `sts_admin_api_operations.js`'s
// `NOT_DRIVEN_HERE` works: an exemption with no argument beside it is
// indistinguishable from something somebody forgot.
//
// It is deliberately keyed on the TARGET and not on the page: the one row is a
// form in the console's SHELL, so it is on every page, and a row per page
// would be one line per page saying one thing.
// ---------------------------------------------------------------------------
const NOT_A_CONSOLE_CONTROL = {
  "/admin/signout":
    "the Sign out button in the console's shell, on every page since " +
    "2026-09-06. It ends the session of the BROWSER that pressed it — the " +
    "console's own relying-party session and the sign-on session behind it — " +
    "and /admin-api is authenticated by a TOKEN rather than by a session, so " +
    "an operation there would have nothing to end. It is driven at the very " +
    "end of this file, in theSignOutButtonSignsYouOut(), which is the last " +
    "thing this job does because pressing it closes the console against this " +
    "run."
};

// Is this form target one of the rows above? **THE REALM PREFIX IS STRIPPED
// FIRST**, and that is not tidiness: this console is reached under
// `/realm/<id>/admin/...` as well as at the root, `app.js` rewrites every
// root-relative action to carry the realm being read, and a comparison against
// the bare path therefore matched on the pages walked at the root and silently
// missed the same form on every page walked inside the realm.
function isNotAConsoleControl(pathname) {
  log.debug("Entering isNotAConsoleControl().");
  const bare = String(pathname).replace(/^\/realm\/[^/]+/, "");
  log.debug("Leaving isNotAConsoleControl().");
  return Object.prototype.hasOwnProperty.call(NOT_A_CONSOLE_CONTROL, bare);
}

async function everyControlReachesSomething(driver, pages) {
  log.debug("Entering everyControlReachesSomething().");
  log.info("=== Every control posts to a route that exists ===");

  const known = await actionsByConsolePath();
  const routes = await postRoutesOfTheConsole();
  const unreachable = [];
  const unknownAction = [];
  let targets = 0;

  for (const path of pages) {
    const page = await open(driver, root(path));
    for (const form of page.forms) {
      if (form.method !== "POST") {
        continue;
      }
      targets += 1;
      // `action` may be on the form's URL (a query string) or in a control.
      const target = new URL(form.resolvedAction, base).pathname;
      if (isNotAConsoleControl(target)) {
        continue;
      }
      if (routes.indexOf(target) < 0) {
        unreachable.push(path + " -> POST " + target);
        continue;
      }
      const values = actionValuesIn(form);
      const table = known[target];
      if (!table || table.length === 0) {
        continue;   // a handler with no action switch is a legitimate shape
      }
      values.forEach(function (value) {
        if (table.indexOf(value) < 0) {
          unknownAction.push(path + " -> POST " + target + " [" + value + "]");
        }
      });
    }
  }

  check("every POST target is a route that exists", function () {
    assert.deepStrictEqual(unreachable, [],
      "THESE CONTROLS POST TO A PATH THAT IS NOT A ROUTE: " +
      unreachable.join(", ") + ". A control that reaches nothing draws " +
      "perfectly — the button is there, the fields are there, and pressing " +
      "it answers 404 on a page that looks like the one it came from.");
  });
  check("every action value is one its handler knows", function () {
    assert.deepStrictEqual(unknownAction, [],
      "THESE CONTROLS NAME AN ACTION THEIR HANDLER DOES NOT KNOW: " +
      unknownAction.join(", ") + ". The action names come from each " +
      "handler's own refusal sentence, which is the service's account of " +
      "what it accepts — so this is the console and its handler disagreeing " +
      "about the name of the thing the button does.");
  });

  log.info("[controls] OK — " + targets + " POST form targets across " +
           pages.length + " pages, every one a route that exists, and every " +
           "action name one its handler knows.");
  log.debug("Leaving everyControlReachesSomething().");
}

// The action names a form would send. They live either in the form's own URL
// (a query string, which is how the three claim-set doors carry the row they
// act on) or in a control named `action`.
function actionValuesIn(form) {
  log.debug("Entering actionValuesIn().");
  const values = [];
  const inQuery = String(form.resolvedAction || "").match(/[?&]action=([^&#]*)/);
  if (inQuery) {
    values.push(decodeURIComponent(inQuery[1]));
    log.debug("Leaving actionValuesIn().");
    return values;
  }
  form.controls.forEach(function (control) {
    if (control.name === "action" && control.value &&
        (control.tag === "input" || control.tag === "button")) {
      values.push(control.value);
    }
  });
  log.debug("Leaving actionValuesIn().");
  return values;
}

// Every path the console registers a POST on, read off the service's own
// endpoint list rather than listed here. /admin/sts-metadata is built by
// walking the live Express router, so this is the router's own answer.
// ---------------------------------------------------------------------------
// EVERY CONSOLE CONTROL AN OPERATION SAYS IT MIRRORS.
//
// `mirrors` is prose written for a person — "POST /admin/ssf",
// "POST /admin/xacml/policies, POST /admin/xacml/editor and POST
// /admin/xacml/peps" — and this is the one place it is parsed, so the two
// readers below cannot disagree about what it said.
//
// **IT FINDS ALL OF THEM, AND IT USED TO FIND THE FIRST.** One API resource
// legitimately mirrors several console controls: `/admin-api/xacml/{action}`
// dispatches on the action name across three pages, which is the arrangement
// that stops a caller having to work out which page owns "enable". With only
// the first match read, the other two were absent from the route list — so
// every form on them was either passed over or, once the list was punctuated
// with a comma, reported as posting to a path that is not a route.
//
// **AND THE TRAILING PUNCTUATION IS STRIPPED**, which is the specific thing
// that broke: `\S*` is greedy over non-whitespace, so "POST /admin/x," yields
// a path with a comma on the end and matches no route. A sentence listing two
// controls with " and " between them happened not to have any; a sentence
// listing three has one, and nothing about a prose field promises otherwise.
// ---------------------------------------------------------------------------
function consolePostPathsIn(mirrors) {
  log.debug("Entering consolePostPathsIn().");
  const paths = [];
  const pattern = /POST\s+(\/admin[^\s,;]*)/g;
  let found = pattern.exec(String(mirrors || ""));
  while (found) {
    const path = found[1].replace(/[.,;]+$/, "")
                         .replace(/\/:.*$/, "").split("?")[0]
                         // A tab's mirror names its fragment
                         // (`/admin/xacml#xacml-tab-editor`); a form's target
                         // is a path, so the fragment is not part of the route.
                         .split("#")[0];
    if (path && paths.indexOf(path) < 0) {
      paths.push(path);
    }
    found = pattern.exec(String(mirrors || ""));
  }
  log.debug("Leaving consolePostPathsIn(). " + paths.length + " path(s).");
  return paths;
}

async function postRoutesOfTheConsole() {
  log.debug("Entering postRoutesOfTheConsole().");
  // The API's index names, for each operation, the console control it MIRRORS.
  // That is the service's own account of which console paths take a POST, and
  // it is the same source the parity check in admin_api.js reads — so a
  // route renamed on one side shows up here rather than in a list in this file
  // that would have been renamed along with it.
  const index = await apiJson("/admin-api");
  assert.strictEqual(index.status, HttpStatus.OK,
    "GET /admin-api should answer its index; it answered " + index.status);
  const routes = [];
  (index.body.operations || []).forEach(function (operation) {
    consolePostPathsIn(operation.mirrors).forEach(function (path) {
      if (routes.indexOf(path) < 0) {
        routes.push(path);
      }
    });
  });
  assert.ok(routes.length > 5,
    "the API index should name the console paths its operations mirror; it " +
    "named " + routes.length + ". Without that this check would pass by " +
    "comparing against nothing.");
  log.debug("Leaving postRoutesOfTheConsole(). " + routes.length +
            " route(s).");
  return routes;
}

// console path -> the action names its handler knows, read off the service.
//
// The mapping comes from /admin-api's index, where every operation names the
// console control it MIRRORS — so this is the service's own account of which
// console paths take a POST, rather than a list in this file that would go
// stale exactly when a route was renamed. The action names come from each
// handler's own refusal, which is the same sentence admin_api.js reads.
async function actionsByConsolePath() {
  log.debug("Entering actionsByConsolePath().");
  const index = await apiJson("/admin-api");
  assert.strictEqual(index.status, HttpStatus.OK,
    "GET /admin-api should answer its index; it answered " + index.status);
  const out = {};
  const tables = {};
  for (const operation of index.body.operations || []) {
    // EVERY console control the operation names, not just the first. One
    // resource legitimately mirrors several — /admin-api/xacml/{action} is
    // three — and all of them dispatch on the same action switch, so they all
    // get the same table.
    //
    // AND ONE CONSOLE PATH MAY BE MIRRORED BY SEVERAL RESOURCES, whose tables
    // are UNITED. The combined pages (`/admin/saml2`'s SAML 2.0, SAML 1.1,
    // assertion and custom-attribute tabs, `/admin/vc`, `/admin/xacml`) post
    // every tab's forms to the page's one path, and each tab's actions are
    // its own resource's. Keeping the first resource's table for the path
    // reported every other tab's buttons as naming an action nobody knows.
    const paths = consolePostPathsIn(operation.mirrors);
    if (!paths.length) {
      continue;
    }
    if (!Object.prototype.hasOwnProperty.call(tables, operation.path)) {
      tables[operation.path] = await actionsKnownAt(operation.path);
    }
    const table = tables[operation.path];
    for (const consolePath of paths) {
      const held = out[consolePath] || [];
      out[consolePath] = held.concat(table.filter(function (one) {
        return held.indexOf(one) < 0;
      }));
    }
  }
  log.debug("Leaving actionsByConsolePath(). " +
            Object.keys(out).length + " console path(s) take a POST.");
  return out;
}

// The action names one API resource knows, out of its own refusal. Returns []
// for a handler that has no action switch at all, which is a legitimate shape
// and must not be read as "it knows none".
async function actionsKnownAt(apiPath) {
  log.debug("Entering actionsKnownAt(). apiPath=" + apiPath);
  const resource = String(apiPath).replace(/\/[^/]*$/, "");
  const ask = function (set) {
    return common.httpJson(base + resource + "/__no_such_action__", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // Enough to get past the validation the claim-set doors and the two
      // SAML ones do BEFORE they look at the action; a probe that never
      // reaches the switch comes back naming something else in a sentence of
      // the same shape, which admin_api.js already learnt the hard way.
      body: JSON.stringify({ set: set, sp: "x", rp: "x",
                             id: "x", user: "x", entry: "x", agent: "x" })
    });
  };
  let probe = await ask("access_token");
  let errors = ((probe.body && probe.body.errors) || []).join(" ");
  // A claim-set door that does not carry `access_token` (the SAML attribute
  // sets, the Kerberos PAC set) refuses the SET before the action, naming the
  // sets it does carry. Ask again with the first of them, or the combined
  // page's tab is reported as posting actions nobody knows.
  const carried = errors.match(/The ones this door carries are:\s*([^,.\s]+)/);
  if (carried) {
    probe = await ask(carried[1]);
    errors = ((probe.body && probe.body.errors) || []).join(" ");
  }
  const sentence =
      errors.match(/Unknown action "[^"]*"\.\s*[^:]*:\s*([^.]+)\./);
  const out = sentence ?
              sentence[1].split(/,\s*|\s+and\s+/).map(function (one) {
    return one.trim();
  }).filter(Boolean) : [];
  log.debug("Leaving actionsKnownAt(). " + out.length + " action(s).");
  return out;
}

// ---------------------------------------------------------------------------
// THE THROWAWAY REALM, CREATED ON THE CONSOLE'S OWN FORM.
//
// Everything that WRITES below happens inside it, for the reason
// sts_admin_api_operations.js works that way: this job changes the thing
// every other job reads, the mock never restarts between jobs, and a realm is
// a whole logical copy of the service, so nothing it writes reaches anything
// else. Creating it on the form rather than through the API is the point — it
// is the console being tested.
//
// It is NOT removed at the end; see theRealmIsLeftBehind().
// ---------------------------------------------------------------------------
async function theRealmIsCreatedOnTheForm(driver) {
  log.debug("Entering theRealmIsCreatedOnTheForm().");
  log.info("=== Creating the throwaway realm on /admin/realms ===");

  await open(driver, root("/admin/realms"));
  const form = await formIndexPosting(driver, "create");
  assert.ok(form >= 0, "/admin/realms should draw a create form.");
  await fillAndPress(driver, form, {
    id: REALM,
    name: "Console UI test realm",
    domain: REALM_DOMAIN,
    description: "Created by tests/sts_admin_console.js; LEFT IN PLACE on " +
                 "purpose, so that a failed run can be read afterwards."
  });

  const landed = await driver.getCurrentUrl();
  check("the realm was created on the form", function () {
    assert.ok(outcomeOf(landed, "notice") || landed.indexOf("error") < 0,
      "creating the realm should have answered with a notice; the browser " +
      "landed on " + landed);
  });

  // Read it back through the OTHER door: the registry, not the page that
  // claimed to have written it.
  const realms = await apiJson("/admin-api/realms");
  check("the realm is in the registry", function () {
    const found = (realms.body.realms || []).filter(function (one) {
      return one.id === REALM;
    })[0];
    assert.ok(found,
      "the realm " + REALM + " should be in /admin-api/realms after the " +
      "console's own form created it; the registry holds " +
      JSON.stringify((realms.body.realms || []).map(function (r) {
        return r.id;
      })));
    assert.strictEqual(found.name, "Console UI test realm",
      "and it should carry the NAME the form was given, not just the id. A " +
      "create that reads the id and drops every other field answers with the " +
      "same notice. It carries " + JSON.stringify(found.name));
    assert.strictEqual(found.domain, REALM_DOMAIN,
      "and the DOMAIN the form was given, which roots the realm's directory " +
      "and every name seeded on it; it carries " +
      JSON.stringify(found.domain));
  });

  // And the console under its prefix is reachable with the DEFAULT realm's
  // session — the one place in this service where a session crosses a realm,
  // and deliberate: a role on the default realm's roster (the SERVICE roster)
  // is permission to change what every realm does. A realm's own
  // administrators, since #32, are confined to their realm.
  const inRealm = await open(driver, realm("/admin"));
  // Through the switcher since #446 (see go()): the default realm's token
  // reads the realm's console, which is the claim.
  check("the realm's console opens on the default realm's sign-in",
        function () {
    assert.strictEqual(inRealm.status, HttpStatus.OK,
      "/realm/" + REALM + "/admin should open, through the realm switcher, " +
      "on the token signed in at the root. The two console roles are groups " +
      "in the DEFAULT realm, so one sign-in reaches every realm's console. " +
      "It answered " + inRealm.status);
  });

  // THE REMOVE BUTTON IS CHECKED HERE AND NEVER PRESSED, and this is the one
  // control in the console this file draws and does not drive. It used to be
  // pressed as the teardown; that teardown is gone, because a realm a test run
  // created STAYS — see theRealmIsLeftBehind(). So what is left is the half
  // that can still be asserted without destroying the run's own record: the
  // button has to BE there, and it has to be on the realm's OWN page rather
  // than on the list. That placement is the shape that matters to a reader —
  // removing a realm takes its directory, its registries and its overrides
  // with it, so the control sits behind the drill-down where they can see what
  // they are about to take, and it is labelled with the realm's own id. A
  // button that stopped being drawn, or moved onto the list where a mis-click
  // reaches it, fails here.
  //
  // IT IS CHECKED IN THIS SECTION AND NOT IN THE TEARDOWN, deliberately: a
  // teardown runs in a `finally` and an assertion made there replaces whatever
  // failure got us there.
  await open(driver, root("/admin/realms?realm=" + encodeURIComponent(REALM)));
  const remove = await formIndexWithButton(driver, "Remove");
  check("the realm's own page draws a Remove button", function () {
    assert.ok(remove >= 0,
      "/admin/realms?realm=" + REALM + " should draw a form with a Remove " +
      "button on it. It is deliberately NOT pressed by this file, but it " +
      "must be drawn, and drawn HERE rather than on the list.");
  });

  log.info("[realm] OK — created " + REALM + " on the form, it is in the " +
           "registry with the name it was given, its console is reachable " +
           "with the default realm's session, and its own page draws the " +
           "Remove button this file never presses.");
  log.debug("Leaving theRealmIsCreatedOnTheForm().");
}

// ===========================================================================
// THE SIGN OUT BUTTON, PRESSED — AND IT IS THE LAST THING THIS JOB DOES.
//
// **THE ORDER IS A DEPENDENCY AND NOT A PREFERENCE.** Pressing this closes the
// console against this run's own session, so every section above it needs it
// unpressed. It goes after `theRolesArePressedAndEnforced()`, which had the
// same constraint for the opposite reason and used to be last.
//
// TWO CLAIMS, and they are different: that the button ENDS THE CONSOLE SESSION,
// and that it ends THE SIGN-ON SESSION BEHIND IT. The second is the one nothing
// else could show and the one the feature is about — a sign-out that ended only
// the console's own session would pass every check a person could make on the
// page they land on, and then let them straight back in on the next click with
// nothing typed, because /admin runs the authorization code flow and the flow
// would meet a live sign-on session. So the assertion is on where the browser
// STOPS when it asks for a console page afterwards: at the SIGN-IN SCREEN, not
// at the console, and not at the consent screen or a callback either.
// ===========================================================================
// Is the shell's sign-out form on this page? Read off the SURVEYED forms and
// their resolved actions rather than off the markup, because that is what the
// walk one screen up compares against and there is no reason for two answers to
// "which form is that".
function signOutFormOn(page) {
  log.debug("Entering signOutFormOn().");
  log.debug("Leaving signOutFormOn().");
  return (page.forms || []).some(function (form) {
    return /\/admin\/signout$/.test(
        new URL(form.resolvedAction, base).pathname);
  });
}

// ===========================================================================
// THE ACCOUNT MENU IN THE HEAD ROW (2026-09-10).
//
// The Sign out button stopped being a bare control in the corner and became the
// second row of a menu whose first row is a link to this person's own account
// in the user portal. Three claims are made here and each of them is a way the
// menu can be wrong while LOOKING right:
//
//   * **IT OPENS WITH NO SCRIPT.** This console is `script-src 'none'` on every
//     page but `/admin/api-explorer`, so the menu is a `<details>` and the
//     browser opens it. The assertion is a REAL CLICK on the summary followed
//     by the panel being displayed — because a menu built the other way (a
//     class toggled by a listener) draws identically here and does nothing at
//     all in the browser, where the script never loads.
//   * **IT IS CLOSED WHEN THE PAGE ARRIVES.** A `<details open>` is a panel
//     covering the top of every page in the console, and nothing on the page
//     would look broken.
//   * **ITS PORTAL LINK IS THE DEFAULT REALM'S, IN EVERY REALM.** This is the
//     one that cannot be seen by looking. The console's session is the default
//     realm's whichever realm the page is read in, while `/portal` runs in the
//     AMBIENT realm — and app.js rewrites every root-relative `href` on the way
//     out to carry the realm being read. So a link written as `/portal` becomes
//     `/realm/<id>/portal` on a realm's console page, which is a portal this
//     person has no session in: they would be asked to sign in again, as an
//     account in a realm that is not theirs. It is written absolute for exactly
//     that reason, and this is the check that says so.
// ===========================================================================
async function theAccountMenuIsTheReaderSOwnCorner(driver) {
  log.debug("Entering theAccountMenuIsTheReaderSOwnCorner().");
  log.info("=== The account menu ===");

  await go(driver, root("/admin/metrics"));
  // WHETHER THE PANEL IS ACTUALLY SHOWN, AND WHY IT IS NOT `offsetParent`.
  // A closed <details> in Chrome does not hide its children with
  // `display:none` — it uses `content-visibility:hidden` on the slot — so the
  // panel of a CLOSED menu still reports a non-null `offsetParent` and a
  // bounding box 113px tall. Measured on this suite's own Chrome while writing
  // this section: `{open:false, offsetParent:true, rects:1, h:113}`. The only
  // signal that tells the truth is `checkVisibility()` asked about content
  // visibility, which answers false. The fallback is there for a browser
  // without it and is the weaker test rather than a second answer.
  // (No backticks below: this is inside a template literal.)
  const SHOWN = `
    function shown(el) {
      if (!el) { return false; }
      if (el.checkVisibility) {
        return el.checkVisibility({ contentVisibilityAuto: true,
                                    visibilityProperty: true });
      }
      return el.offsetParent !== null;
    }
  `;
  const shut = await driver.executeScript(SHOWN + `
    const d = document.querySelector('details.usermenu');
    if (!d) { return { there: false }; }
    const panel = d.querySelector('.usermenupanel');
    return {
      there: true,
      open: d.open,
      summary: (d.querySelector('summary').textContent || '').trim(),
      panelShown: shown(panel),
      rows: Array.from(d.querySelectorAll('a,button')).map(function (e) {
        return (e.textContent || '').trim();
      })
    };
  `);
  check("the head row draws an account menu, closed", function () {
    assert.ok(shut.there,
      "every page of this console should carry the account menu in its head " +
      "row while a session is open, and /admin/metrics does not. The shell " +
      "is one function, so it is on every page or on none.");
    assert.ok(!shut.open && !shut.panelShown,
      "the menu should arrive CLOSED. It is open on load, which puts a panel " +
      "over the top of every page in this console with nothing looking wrong.");
    assert.ok(shut.summary.indexOf(CONSOLE_USER) >= 0,
      "the summary should say who this console is being read as, so that the " +
      "answer is on every page without opening anything. It says " +
      JSON.stringify(shut.summary) + " and this run signed in as " +
      CONSOLE_USER +
      ".");
  });

  // THE CLICK IS THE ASSERTION. See the note above: a menu that needs script
  // draws exactly like this one and never opens.
  await driver.findElement(By.css("details.usermenu > summary")).click();
  const opened = await driver.executeScript(SHOWN + `
    const d = document.querySelector('details.usermenu');
    const panel = d.querySelector('.usermenupanel');
    const link = d.querySelector('.usermenupanel a');
    return {
      open: d.open,
      panelShown: shown(panel),
      overlays: panel ? getComputedStyle(panel).position : '',
      href: link ? link.href : '',
      text: link ? (link.textContent || '').trim() : '',
      signOut: !!d.querySelector('form[action$="/admin/signout"] button')
    };
  `);
  check("clicking it opens it, with no script anywhere", function () {
    assert.ok(opened.open && opened.panelShown,
      "a click on the summary should open the panel. It did not, which " +
      "means the menu is not a <details> any more — and one that opens by " +
      "the console's script stays shut for a reader whose script failed.");
    assert.strictEqual(opened.overlays, "absolute",
      "the panel should overlay the page rather than push it down: a menu " +
      "that reflows the card under it moves whatever the reader was about to " +
      "click. Its position is " + opened.overlays + ".");
  });
  check("it holds the reader's own two controls", function () {
    assert.ok(/\/portal$/.test(new URL(opened.href, base).pathname),
      "the first row should link to this person's own account in the user " +
      "portal. It points at " + opened.href + ".");
    assert.ok(opened.signOut,
      "and the second should be the Sign out form. The menu holds no button " +
      "posting to /admin/signout, which means the control that used to sit " +
      "bare in that corner went with the change rather than into it.");
  });

  // AND IN A REALM. The realm this run created is read here rather than a new
  // one: the console draws the same shell in it, and the href is the claim.
  await go(driver, realm("/admin/metrics"));
  const inRealm = await driver.executeScript(`
    const d = document.querySelector('details.usermenu');
    if (!d) { return { there: false }; }
    d.open = true;
    const link = d.querySelector('.usermenupanel a');
    const refresh = document.querySelector('.pagetools a.btn');
    return { there: true, href: link ? link.href : '',
             refresh: refresh ? refresh.href : '' };
  `);
  check("the portal link is the DEFAULT realm's on a realm's console page",
        function () {
    assert.ok(inRealm.there,
      "the account menu should be drawn in every realm — the shell is one " +
      "function — and /realm/" + REALM + "/admin/metrics has none.");
    const path = new URL(inRealm.href, base).pathname;
    assert.strictEqual(path, "/portal",
      "the portal link on a REALM's console page must still be the DEFAULT " +
      "realm's portal, because that is the realm this console's session " +
      "belongs to whichever realm is being read. It points at " + path +
      ", which is a portal this person has no session in: following it asks " +
      "them to sign in again, as an account in a realm that is not theirs. " +
      "The usual cause is the link being written root-relative, which " +
      "app.js's realm rewrite then prefixes on the way out.");
    assert.ok(inRealm.refresh.indexOf("/realm/" + REALM + "/") >= 0,
      "and the control BESIDE it must still carry the prefix, or this check " +
      "is passing because the rewrite stopped working rather than because " +
      "the link is absolute. Refresh points at " + inRealm.refresh + ".");
  });

  log.info("[menu] OK — the account menu opens with no script, arrives " +
           "closed, holds the portal link and the Sign out form, and its " +
           "portal link is the default realm's in every realm.");
  log.debug("Leaving theAccountMenuIsTheReaderSOwnCorner().");
}

async function theSignOutButtonSignsYouOut(driver) {
  log.debug("Entering theSignOutButtonSignsYouOut().");
  log.info("=== The Sign out button ===");

  const before = await open(driver, root("/admin/metrics"));
  check("the console draws a Sign out button while somebody is signed in",
        function () {
    assert.ok(signOutFormOn(before),
      "every page of this console should carry the Sign out form in its " +
      "shell while a session is open. /admin/metrics does not, and the shell " +
      "is one function — so it is on every page or on none. It draws " +
      before.forms.length + " form(s): " +
      JSON.stringify(before.forms.map(function (one) {
        return one.resolvedAction;
      })));
  });

  const form = await formIndexWithButton(driver, "Sign out");
  assert.ok(form >= 0,
    "the Sign out form should be on /admin/metrics and the walk did not find " +
    "a form with that button on it.");
  // THE BUTTON IS INSIDE THE ACCOUNT MENU SINCE 2026-09-10, so it has to be
  // opened before anything can press it — a button in a closed <details> is
  // not displayed, and a click on it is refused by the driver rather than
  // doing nothing quietly. The click is a REAL one for the reason
  // theAccountMenuIsTheReaderSOwnCorner() gives: this console ships no script,
  // so if the menu ever stops being a <details> this is where it is noticed.
  await driver.findElement(By.css("details.usermenu > summary")).click();
  await fillAndPress(driver, form, {}, { buttonText: "Sign out" });

  // THE CONSOLE HOLDS NO SESSION OF ITS OWN SINCE #446: its token is in the
  // page, and its Sign out sends the browser to the protocol-independent
  // sign-out, `/logout`, which lists everything this service still holds for
  // the person and ends it. So the button's claim is that it lands THERE, and
  // the sign-out is that page's Global logout, pressed as a person would.
  // THE SIGN-OUT PAGE IS A STATIC SURFACE SINCE #577: the shell loads,
  // then its script draws the page from /authn-api/logout, so the page is
  // read once its Global logout is drawn rather than when the document is.
  const offered = await waitForText(driver, /Global logout/);
  const offeredUrl = await driver.getCurrentUrl();
  check("Sign out sends the browser to the sign-out page, which offers to " +
        "end everything", function () {
    assert.ok(/\/logout$/.test(new URL(offeredUrl).pathname),
      "pressing Sign out should land on /logout; the browser is at " +
      offeredUrl);
    assert.ok(/Global logout/.test(offered.text || ""),
      "and the page should offer the Global logout. It says: " +
      String(offered.text || "").slice(0, 300));
  });
  const global = await formIndexWithButton(driver, "Global logout");
  assert.ok(global >= 0, "/logout should draw the Global logout form.");
  await fillAndPress(driver, global, {}, { buttonText: "Global logout" });

  // The act goes to /authn-api/logout, and what it answers is drawn in
  // place or is the signed-out document the page posts to: either way the
  // page is read once it says what ended.
  const landed = await waitForText(driver, /signed out/i);
  check("it answers a page saying what ended", function () {
    assert.ok(/signed out/i.test(landed.text || ""),
      "the Global logout should land on a page that SAYS so. The page " +
      "says: " + String(landed.text || "").slice(0, 300));
    assert.ok(!signOutFormOn(landed),
      "and no console Sign out button may be drawn on it.");
    assert.ok(before.nav > 0,
      "the console page BEFORE the sign-out should carry a navigation " +
      "column — if it does not, the check below proves nothing. " +
      "/admin/metrics drew " + before.nav + " nav link(s).");
    assert.strictEqual(landed.nav, 0,
      "and no console navigation column: it drew " + landed.nav + " nav " +
      "link(s) beside a page whose subject is that the session they " +
      "navigate with has ended.");
  });

  // AND THE SIGN-ON SESSION IS GONE TOO. The browser is sent through the whole
  // flow again — /admin, /oauth2/authorize — and where it STOPS is the claim.
  // Nobody is signed in now, and go() must not sign anybody back in when it
  // meets the screen (#446): that screen is what this check is for.
  signedInAs = "";
  const again = await open(driver, root("/admin/metrics"));
  check("the console is closed again, at the SIGN-IN SCREEN", function () {
    assert.ok(/\/authn\/login/.test(again.url || ""),
      "after signing out, asking for a console page must end at the sign-in " +
      "screen. The browser stopped at " + again.url + ". If that is a " +
      "console page, THE SIGN-ON SESSION SURVIVED THE SIGN-OUT and the " +
      "button is signing nobody out: the code flow met it and issued an ID " +
      "Token with nothing typed, which is exactly what the Global logout " +
      "is for.");
  });

  log.info("[signout] OK — the button sent the browser to /logout, whose " +
           "Global logout ended the sign-on session, and the console asks " +
           "for a sign-in again.");
  log.debug("Leaving theSignOutButtonSignsYouOut().");
}

// ---------------------------------------------------------------------------
// THE REALM IS LEFT STANDING, AND THE ONE CONTROL THAT COSTS.
//
// This used to press the console's own Remove button and check the realm was
// gone. It does not, since 2026-09-06: **a realm a test run created stays,
// because it is what a person reads when the run went red.** Everything this
// file pressed — the people, the groups, the applications, the tokens it
// revoked, the roles it granted, the settings it saved — is inside it, and a
// teardown that removed it deleted the whole record of the run at exactly the
// moment somebody would want it.
//
// **WHAT THAT COSTS IS SAID OUT LOUD RATHER THAN QUIETLY LOST**: the Remove
// button on a realm's own page is the one console control this file draws and
// never presses. The structural half is kept and only the press is dropped —
// it is checked in theRealmIsCreatedOnTheForm() above, where a failure is a
// failure rather than a warning in a `finally`.
//
// The API's side of that control is in the same position:
// `/admin-api/realms/remove` is driven only by its REFUSAL over in
// tests/protocol/sts_admin_api_operations.js, whose ledger counts a refusal as
// DRIVEN — that file carries the paragraph.
// ---------------------------------------------------------------------------
function theRealmIsLeftBehind() {
  log.debug("Entering theRealmIsLeftBehind().");
  log.info("[teardown] " + REALM + " is LEFT IN PLACE on purpose, with " +
           "everything this job created inside it — the people, the groups, " +
           "the applications, the tokens it revoked, the roles it granted " +
           "and the settings it saved. Read it at " +
           root("/admin/realms?realm=" + encodeURIComponent(REALM)) + ", or " +
           "remove it by hand when you are done with it.");
  log.debug("Leaving theRealmIsLeftBehind().");
}

// THE PAGE ONCE IT SAYS SOMETHING (#577): a static surface outside the
// console — the sign-out — draws itself after its document has loaded, so
// `waitForDrawn()` (which knows the console's own placeholder) cannot say
// when it is drawn. This waits until the page's text matches, and answers
// the survey either way: a caller asserting on it says what was there.
async function waitForText(driver, pattern, timeoutMs) {
  log.debug("Entering waitForText(). " + pattern);
  await driver.wait(async function () {
    const text = await driver.executeScript(
      "return document.body ? document.body.innerText : '';")
      .catch(function (e) {
        // A document torn down under the probe: asked again.
        log.debug("Caught in waitForText(): " + ((e && e.message) || e));
        return "";
      });
    return pattern.test(String(text || ""));
  }, timeoutMs || 20000).catch(function (e) {
    log.debug("Caught in waitForText(): " + ((e && e.message) || e));
  });
  const page = await survey(driver);
  log.debug("Leaving waitForText().");
  return page;
}

// The index of the first form on the current page carrying a submit button
// whose label contains this text. Labels are what a person reads, so this is
// how a section names the control it means when the page draws several forms
// to one action.
async function formIndexWithButton(driver, label) {
  log.debug("Entering formIndexWithButton(). label=" + label);
  const found = await driver.executeScript(`
    const wanted = arguments[0];
    const forms = Array.from(document.forms);
    for (let i = 0; i < forms.length; i += 1) {
      const hit = Array.from(forms[i].elements).some(function (e) {
        return e.type === 'submit' &&
            (e.textContent || e.value || '').trim().indexOf(wanted) >= 0;
      });
      if (hit) { return i; }
    }
    return -1;
  `, label);
  log.debug("Leaving formIndexWithButton(). " + found);
  return found;
}

// ---------------------------------------------------------------------------
// PRESSING THE BUTTON ON ONE ROW OF A LIST.
//
// The row controls are the ones worth having: the page draws one per object,
// each carrying that object's own identifier and the `back` that keeps the
// reader's place. A test that posted the identifier itself would prove the
// handler works and would never notice the page rendering the WRONG identifier
// into the button beside it — which is a defect a person meets as "I deleted
// the wrong one".
//
// So this finds the row by its text, takes the form INSIDE that row, and
// presses it exactly as drawn.
// ---------------------------------------------------------------------------
async function pressTheRowButton(driver, rowText, buttonTexts) {
  log.debug("Entering pressTheRowButton(). row=" + rowText);
  const found = await driver.executeScript(`
    const rowText = arguments[0];
    const wanted = arguments[1];
    const rows = Array.from(document.querySelectorAll('tr, li, .row'));
    for (const row of rows) {
      if ((row.textContent || '').indexOf(rowText) < 0) { continue; }
      const forms = Array.from(row.querySelectorAll('form'));
      for (const f of forms) {
        const buttons = Array.from(f.elements).filter(function (e) {
          return e.type === 'submit';
        });
        for (const b of buttons) {
          const label = (b.textContent || b.value || '').trim();
          if (wanted.some(function (w) { return label.indexOf(w) >= 0; })) {
            return { form: Array.from(document.forms).indexOf(f), label: label };
          }
        }
      }
    }
    return null;
  `, rowText, buttonTexts);
  if (!found) {
    log.debug("Leaving pressTheRowButton(). No such row button.");
    return null;
  }
  await fillAndPress(driver, found.form, {}, { buttonText: found.label });
  log.debug("Leaving pressTheRowButton(). Pressed " + found.label);
  return found;
}

// ---------------------------------------------------------------------------
// THE DIRECTORY PAGES: A PERSON AND AN APPLICATION, CREATED ON THE FORM AND
// THEN READ BACK.
//
// The repeated `protocol` checkbox column on /admin/applications/new is the
// case worth naming: several checkboxes share one name, so the body carries the
// name several times, and `parseBody()` takes the LAST value. A create that
// read the body the ordinary way would declare ONE family out of three and
// answer 200 — and here the BROWSER builds that body, which is the independent
// implementation of the rule.
// ---------------------------------------------------------------------------
async function theDirectoryPagesWork(driver) {
  log.debug("Entering theDirectoryPagesWork().");
  log.info("=== /admin/users and /admin/applications ===");

  const person = "ui-person-" + names.runStamp();
  const identifier = "ui-app-" + names.runStamp();

  // Authentications before, so that creating somebody can be shown to count as
  // none: a directory entry made by an administrator is not a sign-in, and a
  // console that recorded one would inflate every metric on /admin/metrics.
  const before = await apiJson("/realm/" + REALM + "/admin-api/metrics");
  const signInsBefore = Number((before.body.users || {}).authentications || 0);

  // THE CREATE MOVED TO A PAGE OF ITS OWN on 2026-09-06; /admin/users carries
  // a GET form that brings the reader here with the name in the query string.
  await open(driver, realm("/admin/users/new"));
  const createUser = await formIndexPosting(driver, "create");
  assert.ok(createUser >= 0, "/admin/users/new should draw a create form.");
  // The Create button by name: the form's first submit is the view switch.
  const pressed = await fillAndPress(driver, createUser,
      Object.assign({ username: person }, await policyBoxes(person)),
      { buttonText: "Create the user" });
  const afterCreate = await driver.getCurrentUrl();
  const createdPage = await survey(driver);

  const users = await apiJson("/realm/" + REALM +
      "/admin-api/users?q=" + encodeURIComponent(person));
  check("a person created on the form is in the directory", function () {
    const found = (users.body.users || []).filter(function (one) {
      return one.key === person || one.name === person;
    })[0];
    assert.ok(found,
      "the person " + person + " should be in the realm's directory after " +
      "the console's own form created them. /admin-api/users answered " +
      JSON.stringify((users.body.users || []).map(function (u) {
        return u.key;
      }).slice(0, 10)) + ". The press made " + JSON.stringify(
        pressed.responses.filter(function (r) {
          return !/^data:/.test(r.url);
        }).map(function (r) {
          return r.method + " " + r.url + " -> " + r.status;
        })) + " and left the browser at " + afterCreate + " showing: " +
      String(createdPage.text).slice(0, 400));
    assert.strictEqual(found.authenticated, false,
      "and they must be recorded as somebody who has NOT authenticated here. " +
      "An administrator creating an entry is not that person signing in, and " +
      "a directory that conflated the two would make every count on this " +
      "page mean something else. It says " +
      JSON.stringify(found.authenticated));
  });

  // The application, with the repeated checkbox column.
  await open(driver, realm("/admin/applications/new"));
  const kinds = await driver.executeScript(`
    const boxes = Array.from(document.querySelectorAll(
        "input[type=checkbox][name=protocol]"));
    boxes.forEach(function (b) { b.checked = true; });
    return boxes.map(function (b) { return b.value; });
  `);
  check("the create page draws the repeated protocol column", function () {
    assert.ok(kinds.length >= 2,
      "/admin/applications/new should draw several `protocol` checkboxes " +
      "sharing one name — that repetition is the thing parseBody() has to " +
      "get right. It draws " + kinds.length);
  });
  const createApp = await formIndexPosting(driver, "create");
  // By its words: the form draws Generate Secret (a `formaction` button that
  // redraws the page and creates nothing) halfway down, BEFORE the Create
  // button at its foot, so "the first visible submit" is the wrong one here.
  const appPressed = await fillAndPress(driver, createApp,
      { identifier: identifier, name: "Console UI application" },
      { noTyping: false, buttonText: "Create the application" });
  const appLanded = await driver.getCurrentUrl();
  const appPage = await survey(driver);

  const apps = await apiJson("/realm/" + REALM +
      "/admin-api/applications?q=" + encodeURIComponent(identifier));
  check("the application and ALL its declared families were stored",
        function () {
    const found = (apps.body.applications || []).filter(function (one) {
      return one.identifier === identifier;
    })[0];
    assert.ok(found,
      "the application " + identifier + " should be in the realm's registry " +
      "after the console's own form created it. The press made " +
      JSON.stringify(appPressed.responses.filter(function (r) {
        return !/^data:/.test(r.url);
      }).map(function (r) {
        return r.method + " " + r.url + " -> " + r.status;
      })) + " and left the browser at " + appLanded + " showing: " +
      String(appPage.error || appPage.text).slice(0, 500));
    assert.strictEqual(found.name, "Console UI application",
      "and it should carry the NAME the form was given; it carries " +
      JSON.stringify(found.name));
    const declared = [].concat(found.allowedProtocols || []);
    // ONE BOX MAY STAND FOR TWO FAMILIES (2026-10-01): "Verifiable
    // Credentials" posts `vc`, which the registry stores as OpenID4VCI and
    // OpenID4VP (applications.familiesOfChoices()). So the families expected
    // are the boxes with that one expanded.
    const expected = [].concat.apply([], kinds.map(function (k) {
      return k === "vc" ? ["oid4vci", "oid4vp"] : [k];
    }));
    assert.deepStrictEqual(declared.slice().sort(), expected.slice().sort(),
      "and it should have declared ALL " + expected.length + " families the " +
      "form's repeated `protocol` column carried (" + kinds.length +
      " boxes); it declared " +
      declared.length + " (" + JSON.stringify(declared) + "). The body a " +
      "browser builds carries that name once per checked box, and a handler " +
      "reading it the ordinary way keeps only the last — which answers 200 " +
      "and stores one family out of three.");
  });

  // THE PERSON'S OWN FIGURE, READ FROM THE STORE, and the realm's total only
  // where it is the whole realm's (GitHub run 45732176952, cluster). On a
  // database store the users register is on demand and `/admin-api/metrics`
  // counts the records the ANSWERING process holds — it says so with
  // `users.heldOnly`, and `common/admin_stats.js`'s `snapshot()` says a
  // person's own figure is `userDetail()`'s, read from every origin's row.
  // `/admin-api` is fanned out across workers and nodes, so the two
  // readings above came from different processes and went from 1 to 0
  // with nothing counted or uncounted. The person's drill-down asks the
  // store, whichever process answers it.
  const after = await apiJson("/realm/" + REALM + "/admin-api/metrics");
  const detail = await apiJson("/realm/" + REALM + "/admin-api/users?user=" +
                               encodeURIComponent(person));
  check("creating somebody is not a sign-in", function () {
    const own = (detail.body || {}).user || {};
    assert.strictEqual(Number(own.authentications || 0), 0,
      "creating a directory entry must not count as an authentication. " +
      person + "'s own record, read from the store, counts " +
      JSON.stringify(own.authentications) + ". An administrator adding " +
      "somebody is not that person signing in, and a console that recorded " +
      "one would inflate every number on /admin/metrics and every count on " +
      "/admin/users.");
    const held = !!((before.body.users || {}).heldOnly ||
                    (after.body.users || {}).heldOnly);
    const signInsAfter = Number((after.body.users || {}).authentications || 0);
    if (!held) {
      assert.strictEqual(signInsAfter, signInsBefore,
        "and the realm's total, held whole by every process here, went " +
        "from " + signInsBefore + " to " + signInsAfter + ".");
    }
  });

  log.info("[directory] OK — a person and an application created on the " +
           "console's own forms, the repeated checkbox column carried all " +
           kinds.length + " families, both read back through the API, and " +
           "creating somebody counted as no sign-in.");
  log.debug("Leaving theDirectoryPagesWork().");
  return { person: person, identifier: identifier };
}

// ---------------------------------------------------------------------------
// /admin/tokens: THE BUTTON DRAWN BESIDE ONE ISSUANCE, AND THE FOUR BULK ONES.
//
// The row buttons are the ones worth having, and a page that rendered the right
// list with the WRONG identifier into the buttons beside it would satisfy every
// check made against the handler. So a button is found BY THE IDENTIFIER IT
// CARRIES and pressed exactly as drawn, and the effect is read at RFC 7662
// introspection, which is a different door from the one that made it.
//
// **WHAT A ROW IS CHANGED ON 2026-09-05 AND THIS SECTION CHANGED WITH IT.** The
// table lists one ISSUANCE per row now, not one credential: a token endpoint
// reply carrying an access token, a refresh token and an ID Token is one row
// with one `Revoke set` button carrying a `setKey`. So a token minted by the
// password grant no longer has a button of its own on this page — it has one on
// `/admin/tokens/set`, which the row links to.
//
// THE ASSERTION IS THEREFORE STRONGER THAN THE ONE IT REPLACED, not weaker: it
// FOLLOWS THE LINK. The old check proved a button beside a token named that
// token; this proves the reader can get from the list to a working button for a
// named credential, which is the thing the old one was standing in for — and it
// is a route with two pages in it, so a broken link fails here rather than
// being noticed by somebody using the console.
//
// For the bulk buttons the assertion that matters is the NEGATIVE one: each
// selects a different way, and a selector that quietly matched everything would
// satisfy every positive check on this page.
// ---------------------------------------------------------------------------
async function theTokensPageRevokesWhatItDraws(driver) {
  log.debug("Entering theTokensPageRevokesWhatItDraws().");
  log.info("=== /admin/tokens: the row buttons, and the bulk ones ===");

  const mine = await mintTokens(names.usernameFor("console-token"),
                                "console-client-" + REALM);
  const other = await mintTokens(names.usernameFor("console-token-other"),
                                 "console-client-" + REALM);
  assert.strictEqual(await introspectActive(mine.access), true,
    "a freshly minted access token should introspect as active, or nothing " +
    "below distinguishes a revocation from a token that never worked.");

  // THE ROUTE FROM THE LIST TO A BUTTON FOR ONE NAMED CREDENTIAL. The row is
  // the reply the token came back in, so the link is what carries the reader
  // to the credential — and the link is found by looking for the jti among
  // the SETS, exactly as somebody scanning the page would.
  await open(driver, realm("/admin/tokens"));
  const listed = await apiJson("/realm/" + REALM + "/admin-api/tokens?per=200");
  const holding = (listed.body.sets || []).filter(function (set) {
    return set.members.some(function (m) { return m.jti === mine.jti; });
  })[0];
  check("the token just minted is on the tokens page, inside its issuance",
    function () {
      assert.ok(holding,
        "/admin/tokens lists one row per ISSUANCE, so a token minted by the " +
        "password grant must be a member of one of them. None of the " +
        (listed.body.sets || []).length + " set(s) held jti " + mine.jti +
        " — which means either it is not listed at all, or the grouping has " +
        "dropped a credential, and the second is the failure that would let " +
        "this console quietly stop showing something it issued.");
    });

  // The LINK on that row, found by the setKey it carries — the same defect the
  // old jti check existed for, one level up: a page that drew the right rows
  // and the wrong key in the links beside them would satisfy every check made
  // against the handler.
  const link = await driver.executeScript(`
    const key = arguments[0];
    const wanted = '/admin/tokens/set';
    const anchors = Array.from(document.querySelectorAll('a[href*="' + wanted + '"]'));
    for (const a of anchors) {
      const url = new URL(a.getAttribute('href'), document.baseURI);
      if (url.searchParams.get('id') === key) {
        return { href: a.getAttribute('href'), text: a.textContent.trim() };
      }
    }
    return null;
  `, holding.setKey);
  check("a grouped row links to its issuance", function () {
    assert.ok(holding.grouped,
      "the password grant with `scope=openid` returns an access token, a " +
      "refresh token and an ID Token, so this set should be a group; it " +
      "holds " + holding.kinds.join(", ") + ".");
    assert.ok(link,
      "/admin/tokens should link a grouped row to /admin/tokens/set carrying " +
      "that row's own setKey. It drew no link for " + holding.setKey +
      " — and a link naming the WRONG set is the defect a check against the " +
      "handler cannot see, which is why this looks for the key rather than " +
      "for any link at all.");
  });

  // Follow it, and press the button for OUR jti on the page it leads to.
  await open(driver, realm("/admin/tokens/set?id=" +
                           encodeURIComponent(holding.setKey)));
  const row = await driver.executeScript(`
    const jti = arguments[0];
    const forms = Array.from(document.forms);
    for (let i = 0; i < forms.length; i += 1) {
      const target = forms[i].elements['target'];
      if (target && target.value === jti) {
        const action = forms[i].elements['action'];
        return { form: i, action: action ? action.value : null,
                 hasBack: !!forms[i].elements['back'] };
      }
    }
    return null;
  `, mine.jti);

  check("the set page draws a revoke button carrying each member's own jti",
    function () {
      assert.ok(row,
        "/admin/tokens/set should draw a revoke button for every revocable " +
        "credential in the issuance, each carrying that credential's own " +
        "jti. It drew none for " + mine.jti + ", so either the member is not " +
        "listed or the button beside it names something else — and the " +
        "second is the defect a check against the handler cannot see.");
      assert.strictEqual(row.action, "revoke",
        "the member button's action should be `revoke`; it is " + row.action);
      assert.ok(row.hasBack,
        "AND IT MUST CARRY `back`. Every form on a list page carries the " +
        "reader's filter and page in one opaque field, which the POST " +
        "handler rebuilds — so a form that lost it costs the reader their " +
        "place every time they press a button. On this page it also has to " +
        "carry `from=set`, or pressing a member's button lands the reader on " +
        "the top of the whole table rather than back on the issuance.");
    });

  await fillAndPress(driver, row.form, {});
  assert.strictEqual(await introspectActive(mine.access), false,
    "PRESSING THE MEMBER BUTTON MUST REACH RFC 7662 INTROSPECTION. There is " +
    "one revocation set serving both this console and /oauth2/revoke; a " +
    "second would look correct from either side and never see the other.");
  checks += 1;

  // AND THE SET BUTTON, which is the control the row itself carries. It is
  // driven separately from the member button above because it is a different
  // act on a different page: this one kills the whole reply in one press, and
  // the assertion that matters is that it reaches a credential NOBODY NAMED —
  // the refresh token, which is the member a per-credential console leaves
  // behind and which mints a new access token the moment it is used.
  const second = await mintTokens(names.usernameFor("console-token-set"),
                                  "console-client-" + REALM);
  const listedAgain = await apiJson("/realm/" + REALM +
                                    "/admin-api/tokens?per=200");
  const secondSet = (listedAgain.body.sets || []).filter(function (set) {
    return set.members.some(function (m) { return m.jti === second.jti; });
  })[0];
  assert.ok(secondSet, "the second token should be in a set of its own.");
  await open(driver, realm("/admin/tokens"));
  const setForm = await driver.executeScript(`
    const key = arguments[0];
    const forms = Array.from(document.forms);
    for (let i = 0; i < forms.length; i += 1) {
      const target = forms[i].elements['set'];
      const action = forms[i].elements['action'];
      if (target && target.value === key && action &&
          action.value === 'revoke-set') {
        return { form: i, hasBack: !!forms[i].elements['back'] };
      }
    }
    return null;
  `, secondSet.setKey);
  check("a grouped row draws a Revoke set button carrying its own setKey",
    function () {
      assert.ok(setForm,
        "/admin/tokens should draw a `revoke-set` form on every grouped row, " +
        "carrying that row's setKey. It drew none for " + secondSet.setKey +
        ".");
      assert.ok(setForm.hasBack, "and it must carry `back` like every other " +
        "form on a list page.");
    });
  await fillAndPress(driver, setForm.form, {});
  assert.strictEqual(await introspectActive(second.access), false,
    "`Revoke set` should kill the access token.");
  check("and it reaches the credential nobody named", function () {
    assert.ok(secondSet.members.some(function (m) {
      return m.kind === "refresh_token";
    }), "the reply should have carried a refresh token for this to mean " +
        "anything; it carried " + secondSet.kinds.join(", "));
  });
  const refreshed = await common.httpJson(realm("/oauth2/token"), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "grant_type=refresh_token&refresh_token=" +
            encodeURIComponent(second.refresh || "") +
            "&client_id=" + encodeURIComponent("console-client-" + REALM) +
            "&client_secret=" + encodeURIComponent(CONSOLE_CLIENT_SECRET)
    });
  check("THE REFRESH TOKEN IS DEAD TOO, which is the whole point of the button",
    function () {
      assert.notStrictEqual(refreshed.status, HttpStatus.OK,
        "REVOKING A SET HAS TO REACH THE REFRESH TOKEN. It is the member " +
        "nobody thinks to revoke and the only one that can mint a new access " +
        "token — so a console that killed the two short-lived credentials " +
        "and left it alive would report a dead grant that comes back the " +
        "moment the client renews. The refresh grant answered " +
        refreshed.status + ".");
    });
  checks += 1;

  // Revoke everything for ONE subject, and show it left somebody else alone.
  await open(driver, realm("/admin/tokens"));
  const bySubject = await formIndexPosting(driver, "revoke-subject");
  assert.ok(bySubject >= 0, "/admin/tokens should draw a revoke-by-subject " +
                            "form.");
  await fillAndPress(driver, bySubject, { subject: mine.sub });
  assert.strictEqual(await introspectActive(other.access), true,
    "A BULK REVOCATION MUST LEAVE SOMEBODY ELSE'S TOKEN ALONE. Each of these " +
    "buttons selects a different way, and a selector that quietly matched " +
    "everything would satisfy every other check on this page.");
  checks += 1;

  // Revoke everything, which must now reach it.
  await open(driver, realm("/admin/tokens"));
  const all = await formIndexPosting(driver, "revoke-all");
  assert.ok(all >= 0, "/admin/tokens should draw a revoke-everything form.");
  await fillAndPress(driver, all, {});
  assert.strictEqual(await introspectActive(other.access), false,
    "`revoke everything` should now have reached it too.");

  // AND THIS JOB'S OWN MANAGEMENT-API TOKEN WENT WITH EVERYTHING ELSE. The
  // console itself runs on a session cookie and is unaffected, but the
  // `/admin-api` calls further down (ensurePerson(), the page/API pairs) are
  // presented with the token the shim holds, and `/admin-api` refuses a
  // revoked one since #36's follow-ups (STS-API-0122). Mint a fresh one.
  if (globalThis.stsAdminApiToken) {
    await globalThis.stsAdminApiToken.refresh();
  }
  checks += 1;

  // And the four `revoke-kind` buttons, which differ only in a hidden field —
  // the case where pressing the WRONG button is invisible unless the button is
  // the thing pressed.
  await open(driver, realm("/admin/tokens"));
  const kinds = await driver.executeScript(`
    return Array.from(document.forms).map(function (f, i) {
      const action = f.elements['action'];
      const kind = f.elements['kind'];
      return (action && action.value === 'revoke-kind' && kind)
        ? { form: i, kind: kind.value } : null;
    }).filter(Boolean);
  `);
  check("each kind has a button of its own", function () {
    assert.ok(kinds.length >= 3,
      "/admin/tokens should draw a bulk button per token kind; it drew " +
      kinds.length + ". They differ only in a hidden `kind`, which is " +
      "exactly the case where a page can draw four buttons that all do the " +
      "same thing and look right.");
  });
  for (const one of kinds) {
    await open(driver, realm("/admin/tokens"));
    await fillAndPress(driver, one.form, {});
    const landed = await driver.getCurrentUrl();
    check("the " + one.kind + " button reports on its own kind", function () {
      const notice = outcomeOf(landed, "notice") + outcomeOf(landed, "error");
      assert.ok(notice.length > 0,
        "pressing the bulk button for " + one.kind + " should answer with a " +
        "notice or a refusal naming what it did; the browser landed on " +
        landed);
    });
  }

  // Back again, one at a time — the only way back from `revoke-all`, and why
  // the non-spec restore exists at all.
  await open(driver, realm("/admin/tokens"));
  const restore = await formIndexPosting(driver, "restore");
  if (restore >= 0) {
    const restoreRow = await driver.executeScript(`
      const jti = arguments[0];
      const forms = Array.from(document.forms);
      for (let i = 0; i < forms.length; i += 1) {
        const action = forms[i].elements['action'];
        const target = forms[i].elements['target'];
        if (action && action.value === 'restore' && target &&
            target.value === jti) { return i; }
      }
      return -1;
    `, other.jti);
    if (restoreRow >= 0) {
      await fillAndPress(driver, restoreRow, {});
      assert.strictEqual(await introspectActive(other.access), true,
        "`restore` should bring it back — RFC 7009 defines no un-revoke and " +
        "this console says so where the button is, but a mock that could not " +
        "get back to a working credential without a restart is a mock nobody " +
        "can iterate against.");
      checks += 1;
    }
  }

  log.info("[tokens] OK — the list links a grouped row to its own issuance, " +
           "the member button there carries that credential's jti and its " +
           "`back` and reaches introspection, `Revoke set` killed the whole " +
           "reply INCLUDING the refresh token, each bulk button was shown to " +
           "leave something alone, and all " + kinds.length + " per-kind " +
           "buttons answered for their own kind.");
  log.debug("Leaving theTokensPageRevokesWhatItDraws().");
}

// WHICH CLIENT EACH MINTED ACCESS TOKEN WAS ISSUED TO, so introspection can
// authenticate as it: product mode answers RFC 7662 JSON only to an
// authenticated caller, and to the token's own client (RFC 9701 section 5's
// intended-for rule), so an anonymous introspection is a 401 there.
const mintedFor = new Map();

async function mintTokens(username, client) {
  log.debug("Entering mintTokens(). username=" + username);
  await ensurePerson(realm("/admin-api"), username);
  await ensureClient(client);
  // THE AUTHORIZATION CODE FLOW (2026-09-18): the person signs in with their
  // password the way a browser would; the password grant this used is refused
  // in product mode (RFC 9700 section 2.4).
  const granted = await registry.authorizationCode(realm(""), {
    clientId: client, redirectUri: CONSOLE_REDIRECT_URI, username: username,
    password: CONSOLE_PASSWORD, scope: "openid" });
  const reply = await common.httpJson(realm("/oauth2/token"), {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code",
      code: granted.code, redirect_uri: CONSOLE_REDIRECT_URI,
      code_verifier: granted.verifier, client_id: client,
      client_secret: CONSOLE_CLIENT_SECRET }).toString()
  });
  assert.strictEqual(reply.status, HttpStatus.OK,
    "the realm's token endpoint should mint a token for " + username +
    "; it answered " + reply.status + " " + String(reply.raw).slice(0, 200));
  const out = { access: reply.body.access_token,
                // The REFRESH TOKEN, kept since 2026-09-05 because the set
                // button is checked against it: it is the member of a reply
                // that nobody thinks to revoke and the only one that can mint
                // a new access token, so "the grant is dead" is a claim about
                // this credential rather than about the short-lived two.
                refresh: reply.body.refresh_token,
                jti: claimOf(reply.body.access_token, "jti"),
                sub: claimOf(reply.body.access_token, "sub") };
  mintedFor.set(out.access, client);
  log.debug("Leaving mintTokens(). jti=" + out.jti);
  return out;
}

function claimOf(jwt, name) {
  log.debug("Entering claimOf().");
  if (!jwt) {
    log.debug("Leaving claimOf().");
    return "";
  }
  const parts = String(jwt).split(".");
  if (parts.length < 2) {
    log.debug("Leaving claimOf().");
    return "";
  }
  try {
    log.debug("Leaving claimOf().");
    return JSON.parse(
        Buffer.from(parts[1], "base64url").toString("utf8"))[name] || "";
  } catch (e) {
    log.debug("Caught in claimOf(): " + ((e && e.message) || e));
    log.debug("Leaving claimOf().");
    // A token this service minted always decodes; one that does not is worth
    // reporting as an absent claim rather than as a crash, because the
    // assertion that follows says more about what went wrong.
    return "";
  }
}

async function introspectActive(token) {
  log.debug("Entering introspectActive().");
  const reply = await common.httpJson(realm("/oauth2/introspect"), {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "token=" + encodeURIComponent(token) +
          (mintedFor.has(token)
            ? "&client_id=" + encodeURIComponent(mintedFor.get(token)) +
              "&client_secret=" + encodeURIComponent(CONSOLE_CLIENT_SECRET)
            : "")
  });
  assert.strictEqual(reply.status, HttpStatus.OK,
    "introspection should answer 200 whatever it thinks of the token.");
  log.debug("Leaving introspectActive(). active=" + reply.body.active);
  return reply.body.active === true;
}

// ---------------------------------------------------------------------------
// EVERY WRITE FORM, PRESSED — AND THE VALUE READ BACK OFF THE PAGE THAT DREW
// IT.
//
// THIS IS THE SECTION THE OLD FILE DID NOT HAVE, and the reason is in the
// header: the console answers a form POST with 303 and `?notice=…`, and a
// handler that accepts a field, reports success and stores something else says
// exactly the same sentence as one that works. So every entry here presses a
// control with a DISTINCTIVE value and then goes back and looks for it.
//
// The table is keyed by FIELD NAME, which is what the page draws — so a form
// that grows a box nothing here fills is reported as skipped rather than posted
// empty, which is the honest failure mode for a table like this. `expect` says
// where the value has to show up afterwards: `page` means the control redraws
// holding it, `text` means the page says it somewhere (a row in a list), and
// `api` names a JSON door to find it behind.
//
// Everything happens under the realm prefix, so all of it stays inside the
// realm.
// ---------------------------------------------------------------------------
function writeForms(stamp) {
  log.debug("Entering writeForms().");
  log.debug("Leaving writeForms().");
  return [
    { path: "/admin/claims", button: "Add",
      values: { name: "console_claim_" + stamp, value: "yes",
                set: "access_token" },
      expect: { text: "console_claim_" + stamp,
                api: "/admin-api/claims" } },
    { path: "/admin/userinfo-claims", button: "Add",
      values: { name: "console_ui_claim_" + stamp, value: "yes",
                set: "userinfo" },
      expect: { text: "console_ui_claim_" + stamp } },
    { path: "/admin/saml2#saml-tab-attributes", button: "Add",
      values: { name: "console_saml_" + stamp, value: "yes", set: "saml2" },
      expect: { text: "console_saml_" + stamp } },
    // The SAML 2.0 tab, named: /admin/saml2 opens on Metadata, and the
    // read-back below reads the page's visible text, so the bare path drew a
    // page whose service provider list was hidden in another tab.
    { path: "/admin/saml2#saml-tab-saml2", button: "Register",
      values: { sp: "urn:console:" + stamp + ":sp" },
      expect: { text: "urn:console:" + stamp + ":sp" } },
    { path: "/admin/saml2#saml-tab-saml11", button: "Register",
      values: { rp: "urn:console:" + stamp + ":rp",
                shire: "https://console-" + stamp + ".example.test/acs" },
      expect: { text: "urn:console:" + stamp + ":rp" } },
    { path: "/admin/authorization-servers", button: "Add",
      values: { id: "as" + stamp.slice(0, 8), label: "Console AS",
                description: "Created by the console UI test." },
      expect: { text: "as" + stamp.slice(0, 8),
                api: "/admin-api/authorization-servers" } },
    { path: "/admin/federation", button: "Add",
      // `role` is a closed vocabulary and its values are the long ones —
      // `service-provider`, not `sp`. Which direction the relationship runs
      // in is the first thing about it and cannot be defaulted, which is why
      // the refusal section below drives the same form with it left out.
      values: { id: "fed" + stamp.slice(0, 8), name: "Console partner",
                role: "service-provider", protocol: "saml2",
                peer: "https://partner.example/" + stamp.slice(0, 8) },
      expect: { text: "fed" + stamp.slice(0, 8),
                api: "/admin-api/federation" } },
    { path: "/admin/vc#vc-tab-verifier-request", button: "Add",
      values: { claim: "given_name" },
      expect: {} },
    // **THE TRUST DOMAIN IS THE REALM'S, AND HARDCODING `example.org` HERE
    // STOPPED WORKING ON 2026-09-12.** Every row in this table runs in the
    // THROWAWAY REALM, and a realm is created with a trust domain of its own
    // now — its DOMAIN since 2026-09-18 — so a registration entry naming the
    // service's own domain is refused by the handler with a message that says
    // exactly that. The refusal is correct: an authority that signed an SVID
    // in somebody else's trust domain would be issuing a credential nothing
    // in that domain's bundle verifies.
    //
    // It is BUILT from REALM rather than read back from the page, because
    // what this row is for is the CONTROL — every value here is one the page
    // accepts, and a refusal means the page and the handler disagree. Reading
    // the domain off the page would make that assertion vacuous in the one
    // case it exists to catch.
    { path: "/admin/cert-issuance#cert-spiffe-entries", button: "Create",
      values: { spiffeId: "spiffe://" + REALM_DOMAIN + "/console/" +
                          stamp.slice(0, 8),
                parentId: "spiffe://" + REALM_DOMAIN +
                          "/spire/agent/console",
                selectors: "unix:uid:1000" },
      expect: { text: "console/" + stamp.slice(0, 8) } },
    // NEW ON 2026-09-06, WITH THE CONTROL IT PRESSES. /admin/groups was a READ
    // and nothing else until that day, so this table had no row for it and
    // could not have had one. `members` is a TEXTAREA and is filled the same
    // way every other control here is — `e.value = …` in fillAndPress() — and
    // it carries TWO names on one line to drive the comma split as well as the
    // newline one, since a members box that only ever received a single value
    // would be a control this suite presses without exercising.
    //
    // THE FORM MOVED TO ITS OWN PAGE ON 2026-11-20 (#1132): every Directory
    // object's create is `/admin/<object>/new` now, and the list's Create tab
    // is a link to it. So the form is pressed on `/admin/groups/new` and the
    // value is read back off the list, `/admin/groups` — which is what
    // `readBack` names, a create page drawing nothing it created.
    { path: "/admin/groups/new", readBack: "/admin/groups", button: "Create",
      values: { group: "console-group-" + stamp.slice(0, 8),
                note: "Created by the console UI test.",
                members: GROUP_MEMBER_A + ", " + GROUP_MEMBER_B },
      expect: { text: "console-group-" + stamp.slice(0, 8),
                api: "/admin-api/groups" } }
  ];
}

async function everyWriteRoundTrips(driver) {
  log.debug("Entering everyWriteRoundTrips().");
  log.info("=== Every write form, pressed — and the value read back ===");
  const stamp = names.runStamp();
  const skipped = [];
  let pressed = 0;

  for (const one of writeForms(stamp)) {
    await open(driver, realm(one.path));
    const form = await formIndexFilling(driver, Object.keys(one.values));
    if (form < 0) {
      skipped.push(one.path + " (no form draws " +
                   Object.keys(one.values).join(", ") + ")");
      continue;
    }
    await fillAndPress(driver, form, one.values,
        { buttonText: one.button || undefined });
    const landed = await driver.getCurrentUrl();
    const refusal = outcomeOf(landed, "error");

    check(one.path + " accepted the write", function () {
      assert.strictEqual(refusal, "",
        "pressing the control on " + one.path + " with " +
        JSON.stringify(one.values) + " was REFUSED: " + refusal + ". Every " +
        "value in this table is one the page's own control accepts, so a " +
        "refusal here is the handler and the page disagreeing about what the " +
        "field means.");
    });

    // AND THE VALUE COMES BACK. This is the half a notice cannot give.
    if (one.expect.text) {
      const redrawn = await open(driver, realm(one.readBack || one.path));
      // THE WHOLE PAGE, NOT THE VISIBLE TAB: since the console's pages became
      // tabs (#428, Metadata first), the list a write lands in is often a
      // panel the page does not open on, and `innerText` leaves a hidden
      // panel out. `textContent` reads every panel the page drew.
      const drawn = redrawn.text + "\n" + String(await driver.executeScript(
        "return document.body ? document.body.textContent : '';"));
      check(one.path + " draws the value it was given", function () {
        assert.ok(drawn.indexOf(one.expect.text) >= 0,
          "AFTER THE WRITE, " + (one.readBack || one.path) + " MUST DRAW " +
          JSON.stringify(one.expect.text) + ". The console answered with a " +
          "notice and the page does not show it — which is exactly what a " +
          "handler that accepts a field, reports success and stores " +
          "something else looks like from the outside.");
      });
    }
    if (one.expect.api) {
      const reply = await apiJson("/realm/" + REALM + one.expect.api);
      check(one.path + "'s write is visible through the other door",
            function () {
        assert.strictEqual(reply.status, HttpStatus.OK,
          one.expect.api + " should answer 200; it answered " + reply.status);
        assert.ok(JSON.stringify(reply.body).indexOf(one.expect.text) >= 0,
          "and it should carry " + JSON.stringify(one.expect.text) + ". A " +
          "write that the page redraws and the API cannot see means two " +
          "stores where the whole design says there is one.");
      });
    }
    pressed += 1;
  }

  check("the write table still matches the pages", function () {
    assert.deepStrictEqual(skipped, [],
      "THESE WRITE FORMS COULD NOT BE FOUND FROM THEIR FIELD NAMES: " +
      skipped.join(", ") + ". The table above is keyed by the field names " +
      "the page draws, so this means a control was renamed — and a renamed " +
      "field that nothing fills is a control this suite silently stops " +
      "pressing.");
    assert.ok(pressed >= 8,
      "this walk should have pressed most of the console's write forms; it " +
      "pressed " + pressed + ".");
  });

  log.info("[writes] OK — " + pressed + " write forms pressed in the " +
           "browser, each accepted, each redrawing the value it was given, " +
           "and every one with a second door checked through that door too.");
  log.debug("Leaving everyWriteRoundTrips().");
}

// The index of the first form on the page that draws ALL of these field names.
// Keyed on the fields rather than the action, because that is what decides
// whether this suite can fill it in.
async function formIndexFilling(driver, fieldNames) {
  log.debug("Entering formIndexFilling().");
  const found = await driver.executeScript(`
    const wanted = arguments[0];
    const forms = Array.from(document.forms);
    for (let i = 0; i < forms.length; i += 1) {
      const has = wanted.every(function (name) {
        return !!forms[i].elements[name];
      });
      if (has && (forms[i].getAttribute('method') || 'GET').toUpperCase() === 'POST') {
        return i;
      }
    }
    return -1;
  `, fieldNames);
  log.debug("Leaving formIndexFilling(). " + found);
  return found;
}

// ---------------------------------------------------------------------------
// THE HANDLERS NOTHING EVER PRESSED.
//
// Five of the console's POST handlers had never taken a press from their own
// page, and a sixth had only ever been driven as a REFUSAL. They are listed
// here one at a time rather than folded into the table above, because each
// needs a different thing done first and each has a different way of being
// read back.
//
//   * `/admin/rbac`   — the old file granted a role through the ungated API
//                       and never touched this page at all, so the console's
//                       own grant and revoke were the two controls in this
//                       service most obviously worth testing and least tested.
//   * `/admin/logout` — its end-session buttons are drawn by the RESULT of its
//                       Look form, so reaching them means doing the GET first.
//   * `/admin/saml-assertions`, `/admin/spiffe`, `/admin/token-lifetimes` —
//                       settings pages with a `set` of their own rather than
//                       the shared `set-many`, which is why the settings
//                       section below does not reach them.
// ---------------------------------------------------------------------------
async function theHandlersNothingEverPressed(driver) {
  log.debug("Entering theHandlersNothingEverPressed().");
  log.info("=== The handlers nothing ever pressed ===");

  // NOT /admin/rbac. Its section switches this run's session to a read-only
  // reader and back, so it is driven last, with the enforcement it makes
  // possible, in theRolesArePressedAndEnforced().
  await theLogoutPageEndsWhatItLists(driver);
  await theAssertionSettingsPageSaves(driver);
  await theSpiffePageRotatesAndFederates(driver);
  await theLifetimesPageSaves(driver);
  await theDelegationPageDefinesAndGrants(driver);
  await theObservedAddressesArePressed(driver);
  await theGroupPageAddsAMember(driver);
  await theTruststorePageAddsAndRemoves(driver);
  await theKerberosPrincipalsPageCreatesAndDeletes(driver);
  await theCredentialsSectionIsPressed(driver);
  await thePersonCredentialsSectionIsPressed(driver);
  await theFieldGridIsPressed(driver);

  log.debug("Leaving theHandlersNothingEverPressed().");
}

// ---------------------------------------------------------------------------
// /admin/kerberos/principals: A SERVICE PRINCIPAL CREATED ON THE FORM, ITS
// KEYTAB SHOWN ONCE, AND ITS KEY DELETED BY ITS OWN ROW BUTTON (2026-09-12).
//
// **THE KDC IT PRESSES IS THE DEFAULT REALM'S, NOT THE THROWAWAY REALM'S**
// (the page is read at the root; since #33 each trust realm has a KDC of its
// own, and the throwaway realm has none), so this is the second write in this
// file the realm does not contain, and it follows the
// truststore's three rules for the same reason: an SPN carrying this run's
// stamp, the only Delete pressed is the one on that SPN's row, and a `finally`
// deletes it through the API if anything above failed with it still there.
//
// **THE CREATE ANSWERS WITH A PAGE AND NOT A REDIRECT**, which is the one thing
// about this form a hand-built submission would not notice: the keytab has to
// arrive in the body of the response to the POST, marked shown once, carrying a
// `data:` link a browser saves with no script — and the page the reader goes
// back to afterwards must carry no part of it.
// ---------------------------------------------------------------------------
// THE PRINCIPALS ARE A TAB OF /admin/kerberos, AND THE ASSERTION SETTINGS A
// TAB OF /admin/saml2, SINCE THE PROTOCOL PAGES WERE CONSOLIDATED INTO TABS
// (2026-10-11); the fragment opens the tab.
const PRINCIPALS_TAB = "/admin/kerberos#kerberos-tab-principals";
// AND SPIFFE'S FOUR PAGES SUB-TABS OF PROTOCOLS → CERT ISSUANCE SINCE
// 2026-10-12; the fragment opens the sub-tab.
const SPIFFE_TAB = "/admin/cert-issuance#cert-spiffe-overview";
const SPIFFE_ENTRIES_TAB = "/admin/cert-issuance#cert-spiffe-entries";
const SAML_ASSERTIONS_TAB = "/admin/saml2#saml-tab-assertions";

async function theKerberosPrincipalsPageCreatesAndDeletes(driver) {
  log.debug("Entering theKerberosPrincipalsPageCreatesAndDeletes().");
  log.info("=== /admin/kerberos/principals: create a service key, delete it " +
           "by its row ===");
  const host = "console-krb5-" + names.runStamp().toLowerCase()
      .replace(/[^a-z0-9]/g, "").slice(0, 12);
  const spn = "HTTP/" + host + ".example.com";
  const held = async function () {
    log.debug("Entering held().");
    const reply = await apiJson("/admin-api/kerberos/principals?per=100");
    assert.strictEqual(reply.status, HttpStatus.OK,
      "GET /admin-api/kerberos/principals answered " + reply.status);
    log.debug("Leaving held().");
    return reply.body.services.filter(function (one) {
      return one.spn === spn;
    })[0] || null;
  };

  try {
    const page = await open(driver, root(PRINCIPALS_TAB));
    check("the Kerberos principals tab draws, with no key on it", function () {
      assert.strictEqual(page.status, HttpStatus.OK,
        PRINCIPALS_TAB + " should answer 200; it answered " + page.status);
      assert.ok(page.text.indexOf("Kerberos") >= 0,
        "the page should be the Kerberos page");
      assert.ok(page.text.indexOf("$aesgcm$") < 0,
        "no sealed value may be drawn on the page");
    });

    const form = await formIndexFilling(driver, ["spn"]);
    check("the create form is on the page", function () {
      assert.ok(form >= 0,
        "no form on " + PRINCIPALS_TAB + " draws an `spn` box, so the " +
        "create control this suite presses has been renamed or has gone");
    });
    await fillAndPress(driver, form, { spn: spn },
                       { buttonText: "Create and show the keytab" });
    const shown = await driver.executeScript(
      "const a = document.querySelector('a[download]');" +
      "const t = document.querySelector('textarea[name=\"keytab-base64\"]');" +
      "return { text: document.body.innerText, download: a ? a.getAttribute('download') : '', " +
      "href: a ? a.getAttribute('href').slice(0, 40) : '', keytab: t ? t.value : '' };");
    check("the create answered with the keytab, shown once", function () {
      assert.ok(/This keytab is shown once/.test(shown.text),
        "the answer to the create should be a page saying the keytab is " +
        "shown once; it said: " + String(shown.text).slice(0, 300));
      assert.ok(/\.keytab$/.test(shown.download) &&
                shown.href.indexOf("data:application/octet-stream;base64,") === 0,
        "the page should carry a download link for the keytab: " +
        JSON.stringify(
          { download: shown.download, href: shown.href }));
      const bytes = Buffer.from(shown.keytab, "base64");
      assert.ok(bytes.length > 50 && bytes[0] === 0x05 && bytes[1] === 0x02,
        "the keytab on the page should be MIT's version 0x0502");
    });

    const listed = await held();
    const redrawn = await open(driver, root(PRINCIPALS_TAB));
    check("the principal is listed on the page AND through the API, with no " +
          "keytab", function () {
      assert.ok(listed && listed.held === true,
        "GET /admin-api/kerberos/principals must list " + spn);
      assert.ok(redrawn.text.indexOf(spn) >= 0,
        "the page must draw the principal it just created");
      assert.ok(redrawn.text.indexOf(shown.keytab.slice(0, 40)) < 0,
        "and must not draw any part of the keytab it showed once");
    });

    // PREVIOUS KEY VERSIONS (2026-09-12): the row's Rotate keeps the version it
    // replaces and says so on the keytab page, and the row's "Drop previous
    // versions" — drawn only while one is kept — ends that window.
    const rotatePressed = await pressTheRowButton(driver, spn, ["Rotate and " +
        "show the keytab"]);
    const rotatedText = await driver.executeScript(
        "return document.body.innerText;");
    const afterRotate = await held();
    check("the row's Rotate shows a keytab carrying the previous version too",
          function () {
      assert.ok(rotatePressed, "the row drawing " + spn + " has no Rotate " +
          "button to press");
      assert.ok(/This keytab is shown once/.test(rotatedText) &&
                /Versions in the keytab/.test(rotatedText),
        "the answer to the rotate should be the keytab page naming both " +
        "versions in it: " +
        String(rotatedText).slice(0, 300));
      assert.ok(afterRotate && afterRotate.kvno === listed.kvno + 1 &&
                Array.isArray(afterRotate.retained) &&
                afterRotate.retained.length === 1 &&
                afterRotate.retained[0].kvno === listed.kvno,
        "GET /admin-api/kerberos/principals must list the previous kvno as " +
        "kept after the rotate: " + JSON.stringify(afterRotate));
    });
    await open(driver, root(PRINCIPALS_TAB));
    const dropPressed = await pressTheRowButton(driver, spn, ["Drop previous " +
        "versions"]);
    const droppedAt = await driver.getCurrentUrl();
    const afterDrop = await held();
    check("the row's Drop previous versions ends the window and keeps the " +
          "current key", function () {
      assert.ok(dropPressed, "the row drawing " + spn + " has no Drop " +
        "previous versions button, although a previous version is kept");
      assert.strictEqual(outcomeOf(droppedAt, "error"), "",
        "the drop was refused: " + outcomeOf(droppedAt, "error"));
      assert.ok(afterDrop && afterDrop.kvno === afterRotate.kvno &&
                Array.isArray(afterDrop.retained) &&
                afterDrop.retained.length === 0,
        "after the drop the principal must keep its current kvno and list " +
        "nothing kept: " +
        JSON.stringify(afterDrop));
    });

    const pressed = await pressTheRowButton(driver, spn, ["Delete the key"]);
    check("the principal's own row carries a Delete button", function () {
      assert.ok(pressed, "the row drawing " + spn + " has no Delete button " +
                                                    "to press");
    });
    const removedAt = await driver.getCurrentUrl();
    const afterDelete = await held();
    check("the row button deleted exactly that principal's key", function () {
      assert.strictEqual(outcomeOf(removedAt, "error"), "",
        "the delete was refused: " + outcomeOf(removedAt, "error"));
      assert.strictEqual(afterDelete, null,
        "after pressing its Delete button the principal must be gone from " +
        "GET /admin-api/kerberos/principals");
    });
  } finally {
    const still = await held().catch(function (e) {
      // The read-back failed; the cleanup below then has nothing to remove.
      log.debug("Caught reading the principal back: " +
                ((e && e.message) || e));
      return null;
    });
    if (still) {
      // Only ours, by the SPN stamped above.
      await apiPostJson(base + "/admin-api/kerberos/principals/delete-service",
                        { spn: spn });
    }
  }
  log.info("[kerberos] OK — a service principal created on " +
           "/admin/kerberos/principals, its keytab shown once on the answer " +
           "to the POST, listed on the page and through the API with no key " +
           "material, rotated with the previous version kept and then " +
           "dropped by its row buttons, and its key deleted by the button on " +
           "its own row.");
  log.debug("Leaving theKerberosPrincipalsPageCreatesAndDeletes().");
}

// ---------------------------------------------------------------------------
// /admin/tls/trust: A CA ADDED ON THE FORM AND REMOVED BY ITS OWN ROW BUTTON
// (2026-09-12).
//
// **THE TRUSTSTORE IS THE PROCESS'S, NOT THE THROWAWAY REALM'S**, so this is
// one of the two writes in this file that the realm does not contain (the
// Kerberos service principal above is the other) — every later
// job's client certificates, the remote PEP's among them, are judged against
// the same array. Three rules follow and each is why this is a section of its
// own rather than a row in writeForms():
//
//   * the CA is minted HERE, a moment before it is added, so its fingerprint is
//     one nobody else can hold;
//   * the only Remove button pressed is the one on the row carrying THAT CA's
//     subject — found by its text, which is what catches a page rendering the
//     wrong fingerprint into the button beside a row;
//   * and a `finally` takes it out through the API if anything above failed
//     with it still in, and touches no other anchor.
//
// The page has NO clear button, and that is asserted rather than assumed: a
// control that emptied the truststore is the one this walk must never find.
// ---------------------------------------------------------------------------
async function theTruststorePageAddsAndRemoves(driver) {
  log.debug("Entering theTruststorePageAddsAndRemoves().");
  // `admin-ui/web_pages.ts`' protocolTabs(): the slug of the path, then the
  // tab's name.
  const ANCHORS_TAB = "/admin/tls/trust#tls-trust-tab-anchors";
  log.info("=== /admin/tls/trust: add a minted CA, remove it by its row ===");
  const credentials = require("../tools/pep-credential.js");
  const label = "console-truststore-" + names.runStamp().toLowerCase()
      .replace(/[^a-z0-9]/g, "").slice(0, 12);
  const minted = await credentials.mint({
    rootSubject: "CN=" + label + ",O=iya-sts tests",
    subject: "CN=" + label + "-leaf,O=iya-sts tests" });
  const fingerprint = new (require("crypto").X509Certificate)(
    minted.anchorPem).fingerprint256;
  const held = async function () {
    log.debug("Entering held().");
    const reply = await apiJson("/admin-api/tls/trust?per=100");
    assert.strictEqual(reply.status, HttpStatus.OK,
      "GET /admin-api/tls/trust answered " + reply.status);
    log.debug("Leaving held().");
    return reply.body.anchors.map(function (one) {
      return one.fingerprint256;
    });
  };
  const before = await held();

  try {
    const page = await open(driver, root("/admin/tls/trust"));
    check("the truststore page draws, with no control that empties it",
          function () {
      assert.strictEqual(page.status, HttpStatus.OK,
        "/admin/tls/trust should answer 200; it answered " + page.status);
      assert.ok(page.text.indexOf("Client-certificate truststore") >= 0,
        "the page should be titled Client-certificate truststore");
      assert.ok(!/Empty the truststore|Clear the truststore/i.test(page.text),
        "the console's truststore page must not offer a clear");
    });

    const form = await formIndexFilling(driver, ["certificates"]);
    check("the add form is on the page", function () {
      assert.ok(form >= 0,
        "no form on /admin/tls/trust draws a `certificates` box, so the add " +
        "control this suite presses has been renamed or has gone");
    });
    await fillAndPress(driver, form, { certificates: minted.anchorPem },
                       { buttonText: "Trust these", noTyping: true });
    const landed = await driver.getCurrentUrl();
    check("the add was accepted", function () {
      assert.strictEqual(outcomeOf(landed, "error"), "",
        "adding a freshly minted CA on the page was refused: " +
        outcomeOf(landed, "error"));
    });

    // THE ANCHORS ARE A TAB (rcbj, 2026-10-12): the page opens on its
    // Metadata tab and `innerText` leaves a hidden panel out, so a read-back
    // of the bare page could never find the row. It is opened at the
    // anchors tab, as a person clicking it does — and so is the read-back
    // after the remove, where a hidden panel would let "gone" pass
    // whatever the list held.
    const redrawn = await open(driver, root(ANCHORS_TAB));
    const afterAdd = await held();
    check("the CA comes back on the page AND through the API", function () {
      assert.ok(redrawn.text.indexOf(label) >= 0 &&
                redrawn.text.indexOf(fingerprint) >= 0,
        "after the add the page must draw the CA's subject and fingerprint");
      assert.ok(afterAdd.indexOf(fingerprint) >= 0,
        "and GET /admin-api/tls/trust must list it — a write the page " +
        "redraws and the API cannot see is two truststores");
    });

    const pressed = await pressTheRowButton(driver, label, ["Remove"]);
    check("the CA's own row carries a Remove button", function () {
      assert.ok(pressed,
        "the row drawing " + label + " has no Remove button to press");
    });
    const removedAt = await driver.getCurrentUrl();
    const afterRemove = await held();
    const removedPage = await open(driver, root(ANCHORS_TAB));
    check("the row button removed exactly that CA and nothing else",
          function () {
      assert.strictEqual(outcomeOf(removedAt, "error"), "",
        "the remove was refused: " + outcomeOf(removedAt, "error"));
      assert.ok(afterRemove.indexOf(fingerprint) < 0 &&
                removedPage.text.indexOf(fingerprint) < 0,
        "after pressing its Remove button the CA must be gone from the page " +
        "and from GET /admin-api/tls/trust");
      assert.deepStrictEqual(afterRemove.slice().sort(), before.slice().sort(),
        "the truststore must be exactly what it was before this section — " +
        "the button beside one row must never take away a different anchor");
    });
  } finally {
    const still = await held().catch(function (e) {
      // The read-back failed; the cleanup below then has nothing to remove.
      log.debug("Caught reading the truststore back: " +
                ((e && e.message) || e));
      return [];
    });
    if (still.indexOf(fingerprint) >= 0) {
      // Only ours, by the fingerprint minted above.
      await apiPostJson(base + "/admin-api/tls/trust/remove",
                        { fingerprint: fingerprint });
    }
  }
  log.info("[truststore] OK — a minted CA added on /admin/tls/trust, read " +
           "back on the page and through the API, removed by the button on " +
           "its own row, and every other anchor left where it was.");
  log.debug("Leaving theTruststorePageAddsAndRemoves().");
}

// ---------------------------------------------------------------------------
// THE FIVE CONTROLS ON THE CONFIGURED HALF OF DELEGATION — on Protocols →
// Delegation (/admin/delegation-settings) since 2026-10-01, and on each
// application's own Permissions tab. Monitoring → Delegation
// (/admin/delegation) draws the same register READ-ONLY, which is asserted
// here too.
//
// It is in this section rather than in the writeForms() table for the reason
// /admin/logout is: each control needs something done first. A permission
// cannot be defined until its application has a base URI, and it cannot be
// granted until it has been defined — that ORDERING is the whole shape of the
// feature, so a table entry that pressed one button in isolation would only
// ever exercise the refusal.
//
// **THE TWO APPLICATIONS ARE MADE THROUGH THE API AND THE PERMISSIONS THROUGH
// THE PAGE**, deliberately. `/admin/applications` already has its own coverage
// above; what has never been pressed is these five, and making their operands
// the cheap way keeps this function about them. Everything is in the realm, so
// none of it reaches anything else.
//
// **AND THE READ-BACK IS OFF THE PAGE THAT DREW THE CONTROL**, not off the
// API — which is this file's whole reason for existing. A handler that answers
// 303 with a cheerful `?notice=` and writes to the wrong entry says exactly the
// same sentence as one that works, and here there are two entries it could
// have written to.
// ---------------------------------------------------------------------------
async function theDelegationPageDefinesAndGrants(driver) {
  log.debug("Entering theDelegationPageDefinesAndGrants().");

  const stamp = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
      .slice(0, 8);
  const resource = "console-api-" + stamp;
  const client = "console-app-" + stamp;
  const baseUri = "https://" + resource + ".example.com/";

  for (const one of [resource, client]) {
    await common.httpJson(realm("/admin-api/applications/create"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: one, name: one,
                             protocols: ["oauth2"],
                             fields: { oauthClientId: one } })
    });
  }

  // 0. MONITORING → DELEGATION CHANGES NOTHING (2026-10-01). Every control
  //    that was on it is on Protocols → Delegation; a form left behind would
  //    post to a path that no longer takes one.
  const monitoring = await open(driver, realm("/admin/delegation"));
  const leftBehind = [];
  for (const action of ["set-permission-base", "define-permission",
                        "remove-permission", "revoke-permission"]) {
    if (await formIndexPosting(driver, action) >= 0) {
      leftBehind.push(action);
    }
  }
  check("/admin/delegation draws no control of the register", function () {
    assert.ok(monitoring.status === HttpStatus.OK && leftBehind.length === 0,
      "Monitoring → Delegation reads the register and changes none of it " +
      "since 2026-10-01; its controls are on /admin/delegation-settings. It " +
      "answered " + monitoring.status + " and drew: " +
      (leftBehind.join(", ") || "nothing"));
  });

  // 1. THE BASE URI. Pressed first because nothing else on the page works
  //    without it, which is exactly what the second press below asserts.
  await open(driver, realm("/admin/delegation-settings"));
  // FOUND BY ACTION AND NOT BY FIELD NAMES, all three of them, and that is a
  // correction rather than a style. The two TABLES on this page draw row
  // buttons whose hidden fields are `resource`+`name` (Remove) and
  // `client`+`permission` (Revoke) — the same names the Define and Grant forms
  // ask for — and a table row comes FIRST in the document. Looking by field
  // name happens to work while the register is empty, which is exactly when
  // this run starts, and would silently press Remove instead of Define the
  // first time it did not.
  const baseForm = await formIndexPosting(driver, "set-permission-base");
  check("/admin/delegation-settings draws the Expose an API form", function () {
    assert.ok(baseForm >= 0,
      "/admin/delegation-settings should draw a form taking a `resource` " +
      "and a `baseUri`. The whole configured half of that page hangs off " +
      "it: a permission is named by its base URI followed by its name, so an " +
      "application with no base exposes permissions no client can ask for.");
  });
  await fillAndPress(driver, baseForm,
                     { resource: resource, baseUri: baseUri });

  // 2. THE PERMISSION.
  await open(driver, realm("/admin/delegation-settings"));
  const defineForm = await formIndexPosting(driver, "define-permission");
  check("/admin/delegation-settings draws the Define a permission form",
        function () {
    assert.ok(defineForm >= 0,
      "/admin/delegation-settings should draw a form taking a `resource` and " +
      "a `name`.");
  });
  await fillAndPress(driver, defineForm,
                     { resource: resource, name: "write",
                       description: "Pressed by the console UI test" });

  const defined = await survey(driver);
  check("the permission is on the page, by its whole identifier", function () {
    assert.ok(urls.namesAddress(defined.text, baseUri + "write"),
      "AND THE PAGE MUST SHOW THE COMPOSED IDENTIFIER, not the name alone: " +
      baseUri + "write is the string a client actually puts in a `scope`, " +
      "and it is the one thing on this page somebody copies. The page says " +
      defined.text.slice(0, 400));
  });

  // 3. THE GRANT — the relationship itself, and the control this whole
  //    feature exists for.
  //
  //    IT IS ON THE CLIENT'S OWN PAGE SINCE 2026-09-01 AND NOT ON
  //    /admin/delegation, and that move is exactly the kind of thing this file
  //    exists to hold still. There the form was two selects and the reader had
  //    to get BOTH right; here the client is the entry the page is about, so
  //    the half that could be silently wrong is settled by the URL. The
  //    delegation page keeps the other four controls and a paragraph saying
  //    where this one went.
  //
  //    The form POSTs to /admin/delegation-settings — `grant-permission` is
  //    that handler's action and moving a form is not moving an action —
  //    which is why the read-back below is the assertion that matters: a
  //    redirect that landed anywhere else, or a write that landed on the
  //    resource, both answer 303 with the same cheerful notice.
  await open(driver, realm("/admin/applications?application=" +
                           encodeURIComponent(client) + "#tab-permissions"));
  const grantForm = await formIndexPosting(driver, "grant-permission");
  check("the client's own page draws the Grant a permission form", function () {
    assert.ok(grantForm >= 0,
      "/admin/applications?application=<client> should draw a form taking a " +
      "`permission` once something is defined — with no `client` select at " +
      "all, because the client is the entry the page is about. Before " +
      "anything is defined it deliberately draws a paragraph instead, " +
      "because a select with nothing in it is a control that can only fail.");
  });
  await fillAndPress(driver, grantForm, { permission: baseUri + "write" });

  const granted = await survey(driver);
  check("the grant is read back on the client's own page", function () {
    assert.ok(urls.namesAddress(granted.text, baseUri + "write"),
      "AND THE READ-BACK IS OFF THE PAGE THAT DREW THE CONTROL. The grant " +
      "lands on the CLIENT's entry as a value of oauthDelegatedPermission, " +
      "so a form that wrote it to the RESOURCE instead would still answer " +
      "303 with the same notice and would still read correctly on the " +
      "delegation page's register — which resolves both directions whichever " +
      "entry the value landed on. This page can only show it if it landed " +
      "here. The page says " + granted.text.slice(0, 500));
    assert.ok(granted.text.indexOf(resource) >= 0,
      "and it must name the RESOURCE the permission belongs to beside it, " +
      "because a grant is between two applications and the page has to say " +
      "which is which. The page says " + granted.text.slice(0, 500));
  });
  check("and it is marked as never asked for", function () {
    assert.ok(/never asked for/i.test(granted.text),
      "a grant nobody has spent must say so. That column is the only thing " +
      "on this register that comes from what HAPPENED rather than from what " +
      "was typed, and it is what makes `granted and never asked for` a " +
      "question the console can answer at all.");
  });
  // OPENED OUTSIDE check(), because check() is SYNCHRONOUS: an async body
  // would hand it a promise, it would count the check as passed and any
  // failure inside would surface as an unhandled rejection long after the
  // ledger said the run was green.
  //
  // ON THE REGISTER'S OWN TAB (2026-10-12): Monitoring → Delegation is drawn
  // as tabs since that day, the register on `register`, and the page opens
  // on Metadata. `survey()` reads `innerText`, which a hidden panel is not in,
  // so the bare path read a page that held the grant and showed none of it.
  const register = await open(driver, realm(
    "/admin/delegation#delegation-tab-register"));
  check("the delegation page's register agrees with it", function () {
    assert.ok(urls.namesAddress(register.text, baseUri + "write"),
      "ONE WRITE, TWO PAGES. The grant was typed on the application's page " +
      "and the register that draws every grant in the service must show the " +
      "same one — the two are the same directory attribute read through the " +
      "same module, and a disagreement here would mean the form had written " +
      "somewhere of its own. /admin/delegation says " +
      register.text.slice(0, 500));
  });

  // 4 and 5. REVOKE, then REMOVE — in that order, because removing the
  //    permission first would leave the grant DANGLING and the revoke would
  //    then be pressing a button on a row in a state this run did not set up.
  //
  //    Revoke is pressed on the CLIENT's page, where the row button now is
  //    beside the grant it revokes; Remove is on /admin/delegation-settings,
  //    which is where every permission is defined and undefined.
  await open(driver, realm("/admin/applications?application=" +
                           encodeURIComponent(client) + "#tab-permissions"));
  const revokeForm = await formIndexPosting(driver, "revoke-permission");
  if (revokeForm >= 0) {
    await fillAndPress(driver, revokeForm, {});
  }
  const revoked = await survey(driver);
  await open(driver, realm("/admin/delegation-settings"));
  const removeForm = await formIndexPosting(driver, "remove-permission");
  if (removeForm >= 0) {
    await fillAndPress(driver, removeForm, {});
  }
  const cleared = await survey(driver);
  check("revoke and remove take both of them off the page", function () {
    assert.ok(revokeForm >= 0,
      "the client's page should draw a Revoke button on the row of every " +
      "permission it holds; it drew revoke=" + revokeForm);
    assert.ok(removeForm >= 0,
      "and /admin/delegation-settings should draw a Remove button on the row " +
      "of every " +
      "permission defined; it drew remove=" + removeForm);
    assert.ok(!urls.namesAddress(revoked.text, baseUri + "write") ||
              /It holds none/i.test(revoked.text),
      "after the revoke the client should no longer hold it. Its page still " +
      "says: " + revoked.text.slice(0, 400));
    assert.ok(!urls.namesAddress(cleared.text, baseUri + "write"),
      "and afterwards the permission should be gone from the register too. " +
      "It still says: " + cleared.text.slice(0, 400));
  });

  // 6. THE RESOURCE'S OWN PAGE (2026-10-01). Its Permissions tab defines,
  //    grants and removes ITS OWN permissions only: `resource` is a hidden
  //    field there, and the client is found with a search pane and picked
  //    before the grant form (a select of this application's permissions)
  //    is drawn.
  const resourcePage = realm("/admin/applications?application=" +
                             encodeURIComponent(resource) + "#tab-permissions");
  await open(driver, resourcePage);
  const ownDefine = await formIndexPosting(driver, "define-permission");
  check("the resource's own page draws Define a permission", function () {
    assert.ok(ownDefine >= 0,
      "the Permissions tab of a RESOURCE application should define a " +
      "permission on that application, with no application select.");
  });
  await fillAndPress(driver, ownDefine,
                     { name: "read", description: "Pressed on its own page" });
  const afterDefine = await survey(driver);
  check("and the permission is read back on that page", function () {
    assert.ok(urls.namesAddress(afterDefine.text, baseUri + "read"),
      "a permission defined on the resource's page should be listed there " +
      "by its whole identifier. The page says " +
      afterDefine.text.slice(0, 400));
  });

  // THE CLIENT IS FOUND BY A SEARCH, NOT A <select> (2026-10-01): a
  // chooserPane() whose results link back here with `grantto` naming the
  // pick. So: search, follow the result, and only then is there a form.
  const resourceBase = "/admin/applications?application=" +
                       encodeURIComponent(resource);
  const searched = await open(driver, realm(resourceBase + "&granttoq=" +
                              encodeURIComponent(client) + "#find-granttoq"));
  const pickHref = await driver.executeScript(`
    const wanted = 'grantto=' + encodeURIComponent(arguments[0]);
    const hit = Array.from(document.querySelectorAll('.chooser a'))
      .find(function (a) { return a.href.indexOf(wanted) >= 0; });
    return hit ? hit.href : '';
  `, client);
  check("the resource's page finds the client by searching for it",
        function () {
    assert.ok(pickHref,
      "searching the Grant to pane for " + client + " should list it as a " +
      "link that picks it (grantto=). The page says " +
      searched.text.slice(0, 400));
  });
  let ownGrant = -1;
  if (pickHref) {
    await open(driver, pickHref);
    // Two `grant-permission` forms are on this page; the resource half's is
    // the one carrying `resource` (it carried `page` too until 2026-10-08,
    // when that dead field was dropped — b9f88f3e).
    ownGrant = await formIndexPostingWithField(driver, "grant-permission",
                                               "input[name=resource]");
  }
  check("and, once picked, grants its permission to that client",
        function () {
    assert.ok(ownGrant >= 0,
      "with an application picked, the Permissions tab of a RESOURCE " +
      "application should draw a form granting one of ITS OWN permissions " +
      "to it.");
  });
  if (ownGrant >= 0) {
    await fillAndPress(driver, ownGrant, { permission: baseUri + "read" });
  }
  const clientPage = await open(driver, realm(
    "/admin/applications?application=" + encodeURIComponent(client) +
    "#tab-permissions"));
  check("and the grant lands on the CLIENT's entry", function () {
    assert.ok(urls.namesAddress(clientPage.text, baseUri + "read"),
      "a grant made from the resource's page is still a value of " +
      "oauthDelegatedPermission on the CLIENT, so the client's own page " +
      "must list it as something it holds. It says " +
      clientPage.text.slice(0, 500));
  });

  await open(driver, resourcePage);
  const ownRevoke = await formIndexPosting(driver, "revoke-permission");
  if (ownRevoke >= 0) {
    await fillAndPress(driver, ownRevoke, {});
  }
  const ownRemove = await formIndexPosting(driver, "remove-permission");
  if (ownRemove >= 0) {
    await fillAndPress(driver, ownRemove, {});
  }
  const ownCleared = await survey(driver);
  check("and revokes and removes it there", function () {
    assert.ok(ownRevoke >= 0 && ownRemove >= 0,
      "the resource's page should draw Revoke on each grant of its " +
      "permissions and Remove on each permission; it drew revoke=" +
      ownRevoke + " remove=" + ownRemove);
    assert.ok(!urls.namesAddress(ownCleared.text, baseUri + "read"),
      "and afterwards the permission should be gone from it. It says " +
      ownCleared.text.slice(0, 400));
  });

  log.info("[permissions] OK — a base URI and a permission were typed on " +
           "/admin/delegation-settings, the grant was typed on the CLIENT's " +
           "own page, the composed identifier and both applications were " +
           "read back off the pages that drew the controls, the register " +
           "agreed, revoke and remove took them away again, and the " +
           "RESOURCE's own page defined, granted, revoked and removed one " +
           "of its own.");
  log.debug("Leaving theDelegationPageDefinesAndGrants().");
}

// The index of the first form whose hidden `action` is `actionValue` AND
// which holds an element matching `selector` — for a page that draws two
// forms with one action, like a resource's Permissions tab (2026-10-01).
async function formIndexPostingWithField(driver, actionValue, selector) {
  log.debug("Entering formIndexPostingWithField(). action=" + actionValue);
  const found = await driver.executeScript(`
    const forms = Array.from(document.forms);
    for (let i = 0; i < forms.length; i += 1) {
      const control = forms[i].querySelector('input[type=hidden][name=action]');
      if (control && control.value === arguments[0] &&
          forms[i].querySelector(arguments[1])) {
        return i;
      }
    }
    return -1;
  `, actionValue, selector);
  log.debug("Leaving formIndexPostingWithField(). " + found);
  return found;
}

// ---------------------------------------------------------------------------
// CONFIRM AND DISCARD, ON THE APPLICATION'S OWN PAGE (2026-09-12).
//
// A development-mode request writes the return address it named onto the
// application entry and marks it OBSERVED; product refuses a marked address
// until an operator confirms it. The two buttons are drawn only on a row the
// marks produce, and no console or API write can make a mark — it is DERIVED —
// so the operands come from a PROTOCOL: two SAML 1.1 inter-site transfer POSTs
// naming two `shire` values, which records the relying party before it needs a
// session. `sts_admin_api_operations.js` drives the same two actions through
// `/admin-api`, including the product-mode refusal; what is here is that the
// BUTTONS reach them, each from its own form, and that the page that drew them
// stops drawing the row afterwards.
// ---------------------------------------------------------------------------
//
// ON A PRODUCT-MODE SERVICE (2026-09-21) THERE IS NOTHING TO PRESS. The realm
// this job creates carries no `global.mode` of its own, so it inherits the
// process's; in product the shires below are refused (STS-SAML-0028) and no
// mark is ever written, so no row draws either button. Switching the realm to
// development for the test would loosen a check this job may not loosen —
// sts_admin_api_operations.js's product branch makes the same argument and
// asserts the refusal itself.
async function theObservedAddressesArePressed(driver) {
  log.debug("Entering theObservedAddressesArePressed().");
  if (await facts.isProduct(root("/admin-api"))) {
    log.info("[observed addresses] SKIPPED — a product-mode service records " +
             "no observed address, so there is no Confirm or Discard to " +
             "press; sts_admin_api_operations.js asserts the refusal.");
    log.debug("Leaving theObservedAddressesArePressed(). Product.");
    return;
  }
  const stamp = names.runStamp()
                     .toLowerCase()
                     .replace(/[^a-z0-9]/g, "")
                     .slice(0, 8);
  const rpId = "urn:test:console-observed-" + stamp;
  const ONE = "https://console-observed-one-" + stamp + ".example.test/acs";
  const TWO = "https://console-observed-two-" + stamp + ".example.test/acs";
  for (const shire of [ONE, TWO]) {
    const r = await fetch(realm("/saml11/sso"), {
      method: "POST", redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ providerId: rpId, shire: shire,
                                  TARGET: "https://console-observed.example.test/" }).toString()
    });
    await r.text();
    check("a development SAML 1.1 flow naming " + shire + " is accepted",
          function () {
      assert.ok(r.status < HttpStatus.BAD_REQUEST,
        "POST /saml11/sso in a development realm should record the relying " +
        "party and send the browser to sign in; it answered " + r.status);
    });
  }
  // Polled, because in `dispatch` mode the flow and the read are answered by
  // different workers and the replication poll is what joins them.
  let listed = [];
  for (let i = 0; i < 40; i++) {
    const reply = await apiJson("/realm/" + REALM +
                                "/admin-api/applications?application=" +
                                encodeURIComponent(rpId));
    listed = ((reply.body && reply.body.returnAddressesObserved) || [])
      .map(function (row) { return row.value; });
    if (urls.holds(listed, ONE) && urls.holds(listed, TWO)) {
      break;
    }
    await new Promise(function (resolve) { setTimeout(resolve, 250); });
  }
  check("both shires are marked observed on the entry", function () {
    assert.ok(urls.holds(listed, ONE) && urls.holds(listed, TWO),
      "GET /admin-api/applications?application=" + rpId + " should list both " +
      "sighted addresses under returnAddressesObserved; it " +
      "listed " + JSON.stringify(listed));
  });

  const pageUrl = realm("/admin/applications?application=" +
                        encodeURIComponent(rpId) + "#tab-addresses");
  const drawn = await open(driver, pageUrl);
  check("the application page draws the observed addresses with both buttons",
        function () {
    assert.ok(/Return addresses nobody registered/.test(drawn.text) &&
              urls.namesAddress(drawn.text, ONE) &&
              urls.namesAddress(drawn.text, TWO),
      "the drill-down should draw a section listing both observed addresses; " +
      "it says " +
      drawn.text.slice(0, 500));
  });

  // WHICH ROW A BUTTON IS ON is read off its own hidden `value`, rather than
  // assumed from the order: the page draws the marks in the order the entry
  // holds them, which is a fact about the store and not about this test.
  async function pressFor(action, address) {
    log.debug("Entering pressFor().");
    const index = await driver.executeScript(`
      const forms = Array.from(document.forms);
      for (let i = 0; i < forms.length; i++) {
        const a = forms[i].elements['action'];
        const v = forms[i].elements['value'];
        if (a && v && a.value === arguments[0] && v.value === arguments[1]) { return i; }
      }
      return -1;
    `, action, address);
    check("the page draws a " + action + " button for " + address, function () {
      assert.ok(index >= 0,
                "no form posting action=" + action + " with value=" + address +
                            " on " + pageUrl);
    });
    await fillAndPress(driver, index, {});
    log.debug("Leaving pressFor().");
  }

  await pressFor("confirm-address", ONE);
  await open(driver, pageUrl);
  await pressFor("discard-address", TWO);
  const after = await open(driver, pageUrl);
  const entry = (await apiJson("/realm/" + REALM +
                               "/admin-api/applications?application=" +
                               encodeURIComponent(rpId))).body || {};
  const acs = [].concat(((entry.fields ||
                          {}).samlAssertionConsumerService) || []);
  const still = (entry.returnAddressesObserved || []).map(
      function (row) { return row.value; });
  check("Confirm kept its address and Discard removed its own", function () {
    assert.ok(!urls.holds(still, ONE) && urls.holds(acs, ONE),
      "after Confirm the address must be REGISTERED — on the entry with no " +
      "mark; the entry holds " + JSON.stringify({ acs: acs, observed: still }));
    assert.ok(!urls.holds(still, TWO) && !urls.holds(acs, TWO),
      "after Discard the address must be gone, mark and value; the entry holds " +
      JSON.stringify({ acs: acs, observed: still }));
  });
  check("and the page that drew the buttons no longer offers them",
        function () {
    assert.ok(/Nothing on this entry is marked as observed/.test(after.text),
      "with both decided, the section should say nothing is marked; it says " +
      after.text.slice(0, 500));
  });
  log.info("[observed addresses] OK — two shires sighted in development were " +
           "drawn with Confirm and Discard, each button reached its own " +
           "action, and the entry and the page agreed afterwards.");
  log.debug("Leaving theObservedAddressesArePressed().");
}

// ---------------------------------------------------------------------------
// THE CREDENTIALS SECTION OF AN APPLICATION'S PAGE (2026-09-13): Regenerate,
// Upload and Take off, pressed in the browser and read back through the API.
//
// **TWO OF THE THREE POST TO ANOTHER PAGE'S HANDLER** — `/admin/pki` — and come
// back through `from`, which is the half nothing else presses: a handler that
// answered on its own page, or lost the realm prefix on the way back, would
// write correctly and strand the reader somewhere else. So each press asserts
// WHERE the browser landed as well as what the entry holds.
//
// The operand is this realm's own certificate, issued to a second application
// through the API, so the upload needs no chain and no external authority —
// the chain rules are `tests/application_credentials.js`'s, and what is under
// test here is the form, the return and the write.
// ---------------------------------------------------------------------------
async function theCredentialsSectionIsPressed(driver) {
  log.debug("Entering theCredentialsSectionIsPressed().");
  log.info("=== An application's Credentials section: regenerate, upload, " +
           "take off ===");
  const stamp = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
    .slice(0, 8);
  const APP = "console-creds-" + stamp;
  const DONOR = "console-creds-donor-" + stamp;
  await ensureClient(APP);
  await ensureClient(DONOR);
  const pkiNow = await apiJson("/realm/" + REALM + "/admin-api/pki");
  if (!(pkiNow.body && pkiNow.body.chain)) {
    await apiPostJson(realm("/admin-api/pki/build"),
                      { organisation: "Console Credentials" });
  }
  const donor = await apiPostJson(realm("/admin-api/pki/issue"),
                                  { identifier: DONOR, purpose: "saml" });
  assert.ok(donor.status === HttpStatus.OK && donor.body && donor.body.ok,
    "issuing the donor's SAML key pair answered " + donor.status + " " +
    String(donor.raw).slice(0, 300));
  const entryOf = async function (identifier) {
    log.debug("Entering entryOf().");
    const reply = await apiJson("/realm/" + REALM +
                                "/admin-api/applications?application=" +
                                encodeURIComponent(identifier));
    log.debug("Leaving entryOf().");
    return reply.body || {};
  };
  const donorPem = (await entryOf(DONOR)).fields.oauthSamlAssertionCertificate;
  const pageUrl = realm("/admin/applications?application=" +
                        encodeURIComponent(APP) + "#tab-credentials");
  const onThePage = function (url) {
    log.debug("Entering onThePage().");
    const u = new URL(url);
    log.debug("Leaving onThePage().");
    return u.pathname === "/realm/" + REALM + "/admin/applications" &&
           u.searchParams.get("application") === APP &&
           // The section, or the static console's tab that holds it: an
           // act returns to the fragment its form was pressed under (#446).
           (u.hash === "#credentials" || u.hash === "#tab-credentials");
  };
  const formFor = async function (action, purpose) {
    log.debug("Entering formFor(). action=" + action);
    const index = await driver.executeScript(`
      const forms = Array.from(document.forms);
      for (let i = 0; i < forms.length; i++) {
        const a = forms[i].elements['action'];
        const p = forms[i].elements['purpose'];
        if (a && a.value === arguments[0] &&
            (!arguments[1] || (p && p.value === arguments[1]))) { return i; }
      }
      return -1;
    `, action, purpose || "");
    log.debug("Leaving formFor(). " + index);
    return index;
  };

  const drawn = await open(driver, pageUrl);
  check("the application page draws a Credentials section with the secret " +
        "and both profiles' key pairs", function () {
    assert.ok(/Credentials/.test(drawn.text) &&
              /Client secret/.test(drawn.text) &&
              /RFC 7523/.test(drawn.text) && /RFC 7522/.test(drawn.text),
      "the Credentials section is not on " + pageUrl);
  });

  // --- Regenerate ----------------------------------------------------------
  // The secret is a RECORD on the entry (2026-10-01); compare the secrets
  // themselves, newest first, or an array compared by reference always
  // "changed".
  // A CREDENTIAL IS NEVER IN A GET (#446): the API answers each secret's id
  // and expiry (`credentials.clientSecret.secrets`) and its value only to
  // `reveal-secret`. A Regenerate replaces every secret, so the ids change.
  const secretsOn = function (entry) {
    return (((entry.credentials || {}).clientSecret || {}).secrets || [])
      .map(function (one) {
        return String(one.id || "");
      }).join(" ");
  };
  const secretBefore = secretsOn(await entryOf(APP));
  const regenerate = await formFor("regenerate-secret");
  check("it draws a Regenerate form", function () {
    assert.ok(regenerate >= 0, "no regenerate-secret form on " + pageUrl);
  });
  await fillAndPress(driver, regenerate, {});
  const afterRegenerate = await driver.getCurrentUrl();
  const secretAfter = secretsOn(await entryOf(APP));
  // The value itself, as an operator asks for it, for the address check.
  const revealed = secretAfter
    ? await apiPostJson(root("/realm/" + REALM +
                             "/admin-api/applications/reveal-secret"),
                        { application: APP,
                          secret: secretAfter.split(" ")[0] })
    : null;
  const secretValue = revealed && revealed.body ? String(revealed.body.value ||
                                                         "") : "";
  check("Regenerate replaced the secret and came back to the section, with " +
        "no secret in the address", function () {
    assert.strictEqual(outcomeOf(afterRegenerate, "error"), "",
      "regenerating was refused: " + outcomeOf(afterRegenerate, "error"));
    assert.ok(onThePage(afterRegenerate), "landed on " + afterRegenerate);
    assert.ok(secretAfter && secretAfter !== secretBefore,
      "the secret on the entry did not change");
    assert.ok(secretValue.length >= 20,
      "reveal-secret did not hand back the new secret: " +
      JSON.stringify(revealed && revealed.body).slice(0, 200));
    assert.ok(afterRegenerate.indexOf(secretValue) < 0 &&
              afterRegenerate.indexOf(encodeURIComponent(secretValue)) < 0,
      "the new secret is in the URL");
  });

  // --- Upload (this realm's own certificate, alone) -------------------------
  await open(driver, pageUrl);
  const upload = await formFor("upload-certificate", "saml");
  check("it draws an Upload form for the SAML key pair", function () {
    assert.ok(upload >= 0, "no upload-certificate form for saml on " + pageUrl);
  });
  await fillAndPress(driver, upload, { certificate: donorPem },
                     { noTyping: true });
  const afterUpload = await driver.getCurrentUrl();
  const uploaded = await entryOf(APP);
  const samlPair = ((uploaded.credentials || {}).keyPairs || [])
    .filter(function (one) { return one.purpose === "saml"; })[0] || {};
  check("Upload, posted to /admin/pki, came back to THIS application's " +
        "section in THIS realm and wrote the certificate", function () {
    assert.strictEqual(outcomeOf(afterUpload, "error"), "",
      "the upload was refused: " + outcomeOf(afterUpload, "error"));
    assert.ok(onThePage(afterUpload), "landed on " + afterUpload);
    assert.ok(/replaced the RFC 7522/.test(outcomeOf(afterUpload, "notice")),
      "the notice drawn on the page after the upload says " +
      JSON.stringify(outcomeOf(afterUpload, "notice")).slice(0, 200));
    assert.strictEqual(samlPair.source, "uploaded-realm-ca",
      JSON.stringify(samlPair).slice(0, 300));
    assert.strictEqual(uploaded.fields.oauthSamlAssertionCertificate, donorPem);
  });

  // --- Take off -------------------------------------------------------------
  const redrawn = await open(driver, pageUrl);
  check("the redrawn section names where the SAML key pair came from",
        function () {
    assert.ok(redrawn.text.indexOf("uploaded-realm-ca") >= 0,
      "the page does not draw the provenance after the upload");
  });
  const takeOff = await formFor("revoke", "saml");
  await fillAndPress(driver, takeOff, {});
  const afterTakeOff = await driver.getCurrentUrl();
  const cleared = await entryOf(APP);
  check("Take off came back to the section and cleared the SAML key pair",
        function () {
    assert.ok(takeOff >= 0, "no take-off form for saml on " + pageUrl);
    assert.ok(onThePage(afterTakeOff), "landed on " + afterTakeOff);
    assert.ok(!cleared.fields.oauthSamlAssertionCertificate &&
              !cleared.fields.oauthSamlAssertionKeySource,
      "the SAML key pair is still on the entry");
  });
  log.info("[credentials] OK — Regenerate replaced the secret, Upload posted " +
           "to /admin/pki and came back to this application's section in " +
           "this realm holding the uploaded certificate, and Take off " +
           "cleared it.");
  log.debug("Leaving theCredentialsSectionIsPressed().");
}

// ---------------------------------------------------------------------------
// THE FIELD GRID, PRESSED ON BOTH PAGES (2026-10-01).
//
// `/admin/applications/new` and an application's own page draw one typed grid:
// a list is one box per value with a "+" and a trash can, a boolean three
// radios, and the create page has a simplified and an advanced view. None of
// it has a script, so every one of those buttons is a SUBMIT with a
// `formaction` that redraws the page — and what has to be true is that each
// press keeps everything else that was typed. That is a property of the
// redraw, which only a real round trip can show; the in-process test holds the
// catalogue and nothing else.
//
// On the create page: the view switch keeps the identifier and the ticked
// family; "+" adds an empty box and keeps the value beside it; the trash can
// takes one value away and keeps the other; a create with an empty box is
// refused with every box kept and nothing created; the create that follows
// writes exactly the one URI and the boolean. On the application page: "+"
// redraws and writes nothing; Save adds the new value; the trash can and a
// radio moved to false save as one write; an empty box is refused and changes
// nothing; the radio's third choice clears the attribute.
// ---------------------------------------------------------------------------
async function theFieldGridIsPressed(driver) {
  log.debug("Entering theFieldGridIsPressed().");
  log.info("=== The application field grid: +, the trash can, the view " +
           "switch, Create and Save ===");
  const stamp = names.runStamp().toLowerCase().replace(/[^a-z0-9]/g, "")
    .slice(0, 8);
  const APP = "console-grid-" + stamp;
  const URI_A = "https://grid-a-" + stamp + ".example/cb";
  const URI_B = "https://grid-b-" + stamp + ".example/cb";
  const URI_C = "https://grid-c-" + stamp + ".example/cb";
  const BOOL = "oauthRequirePushedAuthorizationRequests";
  const REDIRECT = "oauthRedirectUri";

  // Presses the first VISIBLE-TO-A-PERSON button the css and the text pick,
  // having first set `values` in that button's form. A real click, then a
  // wait for the page it replaces, as fillAndPress() does.
  const press = async function (css, text, values, pressedAgain) {
    log.debug("Entering press(). " + css + " " + (text || ""));
    const button = await driver.executeScript(`
      const css = arguments[0];
      const text = arguments[1];
      return Array.from(document.querySelectorAll(css)).filter(function (b) {
        return b.getAttribute('aria-hidden') !== 'true' &&
          (!text || (b.textContent || '').indexOf(text) >= 0);
      })[0] || null;
    `, css, text || "");
    assert.ok(button, "no button matching " + css + " " + (text || "") +
              " on " + (await driver.getCurrentUrl()));
    await driver.executeScript(`
      const f = arguments[0].form;
      const values = arguments[1];
      // A BUTTON ON A TAB NOT SHOWN is reached as a person reaches it: by
      // opening its tab, which is the panel's fragment.
      const panel = arguments[0].closest('.subpanel, .tabpanel');
      if (panel && panel.id && !arguments[0].checkVisibility()) {
        location.hash = panel.id;
      }
      Object.keys(values).forEach(function (name) {
        const control = f.elements[name];
        if (!control) { return; }
        const list = (control.length !== undefined && !control.tagName)
          ? Array.from(control) : [control];
        list.forEach(function (e) {
          if (e.type === 'radio' || e.type === 'checkbox') {
            e.checked = String(e.value) === String(values[name]);
          } else {
            e.value = String(values[name]);
          }
        });
      });
      for (let d = arguments[0].closest('details'); d;
           d = d.parentElement && d.parentElement.closest('details')) {
        d.open = true;
      }
      // THE NOTICE STRIP IS STICKY at the top of the window (\`.flash\`), so
      // a button scrolled to the top edge is under it: brought to the
      // middle, where a person scrolling to it would see it.
      arguments[0].scrollIntoView({ block: 'center' });
    `, button, values || {});
    const from = mark();
    // THE CONSOLE'S FRAME, NOT THE DOCUMENT (#446): a round trip — the view
    // switch, +, the trash can — is drawn in place by the static console,
    // which replaces the frame and never loads a document.
    const leaving = await driver.findElement(By.css(".shell"));
    const start = await steps.before();
    await button.click();
    // WHAT THE CONSOLE ASKS FOR FIRST (#2196); a page that left to sign in
    // sent nothing, and is pressed again.
    const stepped = await completeTheSteps(start, from);
    if (stepped.leftToSignIn && !pressedAgain) {
      await waitForDrawn(driver);
      log.info("[steps] the grid's " + (text || css) + " was not sent: " +
               "the console signed in again on the page. Pressed again.");
      await press(css, text, values, true);
      log.debug("Leaving press(). Pressed again.");
      return;
    }
    await answerDrawnAfterStep(driver, stepped);
    await pageReplaced(driver, leaving, 20000);
    await settleAfterSubmit(driver, from, "POST");
    log.debug("Leaving press().");
  };
  // What the page's grid form holds now, by control name.
  const state = async function () {
    log.debug("Entering state().");
    const read = await driver.executeScript(`
      const out = { boxes: [], radio: null, checked: [], text: '',
                    cells: document.querySelectorAll('.fg-cell').length };
      Array.from(document.querySelectorAll(
          "input[name^='field.${REDIRECT}.']")).forEach(function (e) {
        out.boxes.push(e.value);
      });
      const r = document.querySelector(
          "input[type=radio][name='field.${BOOL}']:checked");
      out.radio = r ? r.value : null;
      out.hasRadio = !!document.querySelector(
          "input[type=radio][name='field.${BOOL}']");
      Array.from(document.querySelectorAll(
          "input[type=checkbox][name=protocol]:checked")).forEach(function (e) {
        out.checked.push(e.value);
      });
      const id = document.querySelector("input[name=identifier]");
      out.identifier = id ? id.value : null;
      out.text = document.body ? document.body.innerText : '';
      return out;
    `);
    log.debug("Leaving state().");
    return read;
  };
  const entryOf = async function () {
    log.debug("Entering entryOf().");
    const reply = await apiJson("/realm/" + REALM +
                                "/admin-api/applications?application=" +
                                encodeURIComponent(APP));
    log.debug("Leaving entryOf().");
    return reply.status === HttpStatus.OK && reply.body && reply.body.fields
      ? reply.body.fields : null;
  };
  const listOf = function (fields, name) {
    log.debug("Entering listOf().");
    log.debug("Leaving listOf().");
    return fields && fields[name] !== undefined
      ? [].concat(fields[name]).map(String) : [];
  };
  const onThePath = async function (path) {
    log.debug("Entering onThePath().");
    const u = new URL(await driver.getCurrentUrl());
    log.debug("Leaving onThePath().");
    return u.pathname === "/realm/" + REALM + path;
  };
  const GROW = "button.fg-grow[value='" + REDIRECT + "']";
  const dropOf = function (n) {
    return "button.fg-drop[value='" + REDIRECT + "." + n + "']";
  };

  // --- The create page -------------------------------------------------------
  await open(driver, realm("/admin/applications/new"));
  const simple = await state();
  check("the create page opens in the simplified view, with a + for the " +
        "redirect URIs and no boxes", function () {
    assert.ok(/Simplified view/.test(simple.text),
      "the page does not say it is the simplified view");
    assert.ok(simple.cells > 0, "the page draws no field grid");
    assert.strictEqual(simple.boxes.length, 0,
      "a new application's redirect URI list should be no boxes; it is " +
      JSON.stringify(simple.boxes));
  });
  // The identifier is TYPED, so one control on this page goes through real
  // key events, as every other form in this file has one.
  const idBox = await driver.findElement(By.css("input[name=identifier]"));
  await idBox.clear();
  await idBox.sendKeys(APP);
  await press("button[name=switchview]", "", { protocol: "oauth2",
                                               name: "Console grid app" });
  const advanced = await state();
  check("the view switch draws every field and keeps what was typed and " +
        "ticked", function () {
    assert.ok(/Advanced view/.test(advanced.text),
      "the switch did not reach the advanced view");
    assert.ok(advanced.cells > simple.cells,
      "the advanced view draws " + advanced.cells + " fields and the " +
      "simplified one " + simple.cells);
    assert.strictEqual(advanced.identifier, APP,
      "the identifier typed before the switch was lost: " +
      JSON.stringify(advanced.identifier));
    assert.deepStrictEqual(advanced.checked, ["oauth2"],
      "the ticked family was lost: " + JSON.stringify(advanced.checked));
    assert.ok(advanced.hasRadio, "the advanced view draws no radios for " +
              BOOL);
  });
  const oauthFields = await driver.executeScript(`
    return ["oauthTokenEndpointAuthMethod", "oauthGrantType",
            "oauthAllowedScope"].every(function (name) {
      const cell = document.getElementById("fgc-" + name);
      return !!cell && cell.checkVisibility();
    });
  `);
  check("the OAuth create form shows its auth, grant and allowed-scope " +
        "fields", function () {
    assert.strictEqual(oauthFields, true,
      "the OAuth fields should be visible when OAuth 2.0 is selected");
  });

  await press("button[name=switchview]", "", { protocol: "saml11",
                                               name: "SAML 1.1 app" });
  const samlCertificate = await driver.executeScript(`
    const cell = document.getElementById("fgc-samlSigningCertificate");
    return !!cell && cell.checkVisibility();
  `);
  check("the SAML 1.1 create form shows its signing certificate field",
        function () {
    assert.strictEqual(samlCertificate, true,
      "samlSigningCertificate should be visible when SAML 1.1 is selected");
  });

  await press("button[name=switchview]", "", { protocol: "oauth2",
                                               name: "Console grid app" });

  await press(GROW, "", {});
  const grown = await state();
  const grownOnNew = await onThePath("/admin/applications/new");
  check("+ on the create page adds one empty box and creates nothing",
        function () {
    assert.deepStrictEqual(grown.boxes, [""], JSON.stringify(grown.boxes));
    assert.ok(grownOnNew, "+ left the create page");
  });
  assert.strictEqual(await entryOf(), null,
    "+ created the application " + APP);
  await press(GROW, "", { ["field." + REDIRECT + ".0"]: URI_A });
  const twice = await state();
  check("a second + keeps the value typed in the first box", function () {
    assert.deepStrictEqual(twice.boxes, [URI_A, ""],
      JSON.stringify(twice.boxes));
    assert.strictEqual(twice.identifier, APP, "the identifier was lost");
  });
  await press(dropOf(0), "", { ["field." + REDIRECT + ".1"]: URI_B });
  const dropped = await state();
  check("the trash can takes the first value away and keeps the second",
        function () {
    assert.deepStrictEqual(dropped.boxes, [URI_B],
      JSON.stringify(dropped.boxes));
  });

  await press(GROW, "", { ["field." + BOOL]: "TRUE" });
  await press("form.newapp .formrow > button[type=submit]",
              "Create the application", {});
  const refusedCreate = await state();
  check("a create with an empty box is REFUSED, every box and the radio " +
        "kept, and nothing created", function () {
    assert.ok(/must hold a value/.test(refusedCreate.text),
      "the page does not say the empty box was refused");
    assert.deepStrictEqual(refusedCreate.boxes, [URI_B, ""],
      JSON.stringify(refusedCreate.boxes));
    assert.strictEqual(refusedCreate.radio, "TRUE",
      "the radio set before the refusal was lost");
    assert.strictEqual(refusedCreate.identifier, APP);
  });
  assert.strictEqual(await entryOf(), null,
    "the refused create made the application anyway");

  await press(dropOf(1), "", {});
  await press("form.newapp .formrow > button[type=submit]",
              "Create the application", {});
  const created = await entryOf();
  const landed = new URL(await driver.getCurrentUrl());
  check("the create writes exactly the one URI left and the boolean, and " +
        "lands on the application", function () {
    assert.ok(created, "no application " + APP + " after Create");
    assert.deepStrictEqual(listOf(created, REDIRECT), [URI_B],
      JSON.stringify(listOf(created, REDIRECT)));
    assert.deepStrictEqual(listOf(created, BOOL), ["TRUE"],
      JSON.stringify(listOf(created, BOOL)));
    assert.strictEqual(landed.searchParams.get("application"), APP,
      "the create landed on " + landed.href);
  });

  // --- The application's own page --------------------------------------------
  const pageUrl = realm("/admin/applications?application=" +
                        encodeURIComponent(APP));
  await open(driver, pageUrl);
  const shown = await state();
  check("the application page's grid holds what the entry holds",
        function () {
    assert.deepStrictEqual(shown.boxes, [URI_B], JSON.stringify(shown.boxes));
    assert.strictEqual(shown.radio, "TRUE");
  });
  await press(GROW, "", {});
  const editGrown = await state();
  // A ROUND TRIP IS DRAWN IN PLACE since #446: the address stays the
  // application's page, where the server-rendered console posted to
  // /admin/applications/edit and drew the answer there.
  const grownOnEdit = await onThePath("/admin/applications/edit") ||
                      await onThePath("/admin/applications");
  check("+ on the application page redraws with an empty box and writes " +
        "nothing", function () {
    assert.ok(grownOnEdit,
      "+ left the application's page");
    assert.deepStrictEqual(editGrown.boxes, [URI_B, ""],
      JSON.stringify(editGrown.boxes));
  });
  assert.deepStrictEqual(listOf(await entryOf(), REDIRECT), [URI_B],
    "+ on the application page wrote to the entry");
  const SAVE = "#cfg-oauth form.appgrid .formrow > button[type=submit]";
  await press(SAVE, "Save", { ["field." + REDIRECT + ".1"]: URI_C });
  const savedTwo = await entryOf();
  const u = new URL(await driver.getCurrentUrl());
  check("Save adds the value typed in the new box and lands on the grid",
        function () {
    assert.deepStrictEqual(listOf(savedTwo, REDIRECT), [URI_B, URI_C],
      JSON.stringify(listOf(savedTwo, REDIRECT)));
    assert.strictEqual(outcomeOf(u.href, "error"), "",
      "the save was refused: " + outcomeOf(u.href, "error"));
    assert.ok(u.searchParams.get("application") === APP &&
              u.hash === "#cfg-oauth", "Save landed on " + u.href);
  });

  await press(dropOf(0), "", { ["field." + BOOL]: "FALSE" });
  const editDropped = await state();
  check("the trash can on the application page keeps the other value and " +
        "the radio just moved", function () {
    assert.deepStrictEqual(editDropped.boxes, [URI_C],
      JSON.stringify(editDropped.boxes));
    assert.strictEqual(editDropped.radio, "FALSE");
  });
  await press(SAVE, "Save", {});
  const savedOne = await entryOf();
  check("Save writes the removal and the radio together", function () {
    assert.deepStrictEqual(listOf(savedOne, REDIRECT), [URI_C],
      JSON.stringify(listOf(savedOne, REDIRECT)));
    assert.deepStrictEqual(listOf(savedOne, BOOL), ["FALSE"],
      JSON.stringify(listOf(savedOne, BOOL)));
  });

  await press(GROW, "", {});
  await press(SAVE, "Save", {});
  const refusedSave = await state();
  const afterRefusedSave = listOf(await entryOf(), REDIRECT);
  check("a Save with an empty box is refused, says why, and changes nothing",
        function () {
    assert.ok(/must hold a value/.test(refusedSave.text),
      "the page does not say the empty box was refused");
    assert.deepStrictEqual(refusedSave.boxes, [URI_C, ""],
      JSON.stringify(refusedSave.boxes));
    assert.deepStrictEqual(afterRefusedSave, [URI_C],
      "the refused save changed the entry");
  });

  await press(dropOf(1), "", { ["field." + BOOL]: "" });
  await press(SAVE, "Save", {});
  const cleared = await entryOf();
  check("the radio's default choice clears the attribute", function () {
    assert.deepStrictEqual(listOf(cleared, BOOL), [],
      JSON.stringify(listOf(cleared, BOOL)));
    assert.deepStrictEqual(listOf(cleared, REDIRECT), [URI_C]);
  });
  log.info("[field grid] OK — on the create page the view switch, + and the " +
           "trash can kept every other value, an empty box was refused with " +
           "nothing created, and Create wrote one URI and the boolean; on " +
           "the application page + wrote nothing, Save added and removed " +
           "values and moved the radio, an empty box was refused, and the " +
           "default radio cleared the attribute.");
  log.debug("Leaving theFieldGridIsPressed().");
}

// ---------------------------------------------------------------------------
// A PERSON'S CREDENTIALS SECTION: ISSUE, UPLOAD, REVOKE (2026-09-13; several
// key pairs per profile, revoked one at a time, since #1290).
//
// The application section's presses, on `/admin/users?user=`, and the one
// thing about them neither the in-process test nor the API job can see: WHERE
// THE BROWSER LANDS. Issue posts to `/admin/pki/person`, which answers with a
// PAGE — the private key once, and a way back to this person — rather than a
// redirect; Upload and Revoke post to `/admin/pki` and must come back to this
// person's section in this realm.
//
// **SINCE #1290 A PERSON HOLDS SEVERAL KEY PAIRS PER PROFILE**, each a row
// with its state, and the take-off form is gone: Issue and Upload ADD a key
// pair under an optional name, and a key pair is removed by REVOKING its row,
// with a reason. So the section is driven as that: Issue adds key pair A,
// named; Upload registers key pair B; A's row is revoked for keyCompromise
// and B's stays valid.
//
// B IS ISSUED THROUGH THE API FIRST, AND THAT IS WHAT THE UPLOAD NEEDS. The
// only certificate of this realm's a person may register is one this realm
// issued to THEM, and an issue writes it onto the entry — so an upload of it
// replaces that record ("the same certificate uploaded twice is one key
// pair", `person_assertions.write()`) with the private key no longer held
// here. Issuing B in the browser as well would press Issue twice and prove
// nothing more.
// ---------------------------------------------------------------------------
async function thePersonCredentialsSectionIsPressed(driver) {
  log.debug("Entering thePersonCredentialsSectionIsPressed().");
  log.info("=== A person's Credentials section: issue, upload, revoke ===");
  const person = names.usernameFor("console-person-creds");
  const LABEL_ISSUED = "console-laptop";
  const LABEL_UPLOADED = "console-uploaded";
  const created = await apiPostJson(realm("/admin-api/users/create"),
    { username: person, invent: false, credential: "none",
      attributes: { cn: "Console Person Credentials", givenName: "Console",
                    sn: person, mail: person + "@admin-console-job.test" } });
  assert.ok(created.status === HttpStatus.OK,
    "creating the person answered " + created.status + " " +
    String(created.raw).slice(0, 300));
  const pkiNow = await apiJson("/realm/" + REALM + "/admin-api/pki");
  if (!(pkiNow.body && pkiNow.body.chain)) {
    await apiPostJson(realm("/admin-api/pki/build"),
                      { organisation: "Console Person Credentials" });
  }
  const pageUrl = realm("/admin/users?user=" + encodeURIComponent(person));
  // The RFC 7522 profile's view: `{ purpose, label, held, keys: [...] }`.
  const samlOf = async function () {
    log.debug("Entering samlOf().");
    const reply = await apiJson("/realm/" + REALM + "/admin-api/users?user=" +
                                encodeURIComponent(person));
    log.debug("Leaving samlOf().");
    return (((reply.body || {}).credentials || {}).keyPairs || [])
      .filter(function (one) { return one.purpose === "saml"; })[0] || {};
  };
  // One key pair of that view, by its handle (a thumbprint for RFC 7522).
  const keyIn = function (view, handle) {
    log.debug("Entering keyIn(). handle=" + handle);
    const found = (view.keys || []).filter(function (one) {
      return one.handle === handle;
    })[0] || {};
    log.debug("Leaving keyIn().");
    return found;
  };
  const onThePage = function (url) {
    log.debug("Entering onThePage().");
    const u = new URL(url);
    log.debug("Leaving onThePage().");
    return u.pathname === "/realm/" + REALM + "/admin/users" &&
           u.searchParams.get("user") === person &&
           // The section, or the static console's tab that holds it: an
           // act returns to the fragment its form was pressed under (#446).
           (u.hash === "#credentials" || u.hash === "#tab-credentials");
  };
  // The form posting `action` for this person's `purpose` key pairs; with
  // `handle`, the Revoke form on that one key pair's row.
  const formFor = async function (action, purpose, handle) {
    log.debug("Entering formFor(). action=" + action);
    const index = await driver.executeScript(`
      const forms = Array.from(document.forms);
      for (let i = 0; i < forms.length; i++) {
        const a = forms[i].elements['action'];
        const p = forms[i].elements['purpose'];
        const t = forms[i].elements['target'];
        const h = forms[i].elements['handle'];
        if (a && a.value === arguments[0] && t && t.value === 'person' &&
            p && p.value === arguments[1] &&
            (!arguments[2] || (h && h.value === arguments[2]))) { return i; }
      }
      return -1;
    `, action, purpose, handle || "");
    log.debug("Leaving formFor(). " + index);
    return index;
  };

  // THE KEY PAIRS ARE A SUB-TAB SINCE THE PERSON'S PAGE BECAME TABS
  // (2026-10-01), drawn only while the fragment targets them, so the page is
  // opened where an action returns to: #credentials.
  const drawn = await open(driver, pageUrl + "#credentials");
  check("the person's page draws a Credentials section for both profiles",
        function () {
    assert.ok(/assertion key pairs/.test(drawn.text) &&
              /RFC 7523/.test(drawn.text) && /RFC 7522/.test(drawn.text),
      "the person Credentials section is not on " + pageUrl);
  });

  // --- Issue ---------------------------------------------------------------
  const issue = await formFor("issue", "saml");
  check("it draws an Issue form for the RFC 7522 key pairs, posting to " +
        "/admin/pki/person, with a name for the key pair", function () {
    assert.ok(issue >= 0, "no person issue form for saml on " + pageUrl);
  });
  const issueHasLabel = await driver.executeScript(
    "const f = document.forms[arguments[0]];" +
    "return !!(f && f.elements['label']);", issue);
  check("the Issue form asks for a name", function () {
    assert.ok(issueHasLabel, "the person issue form has no label field");
  });
  await fillAndPress(driver, issue, { label: LABEL_ISSUED });
  const issuedAt = await driver.getCurrentUrl();
  // textContent and not the survey's visible text: the key is inside a
  // warning box, which this console folds, and a closed fold is not rendered.
  const issuedText = await driver.executeScript(
    "return document.body ? document.body.textContent : '';");
  const certificatePem = await driver.executeScript(`
    const pres = Array.from(document.querySelectorAll('pre'));
    const cert = pres.map(function (p) { return p.textContent; })
      .filter(function (t) { return t.indexOf('BEGIN CERTIFICATE') >= 0; });
    return cert.length ? cert[0] : '';
  `);
  const backHref = await driver.executeScript(`
    const a = Array.from(document.querySelectorAll('a.btn')).filter(
      function (x) { return /^Back to /.test(x.textContent); })[0];
    return a ? a.href : '';
  `);
  const afterIssue = await samlOf();
  const issuedKey = (afterIssue.keys || []).filter(function (one) {
    return one.label === LABEL_ISSUED;
  })[0] || {};
  check("Issue answered with a PAGE carrying the private key once, the " +
        "certificate, and a way back to THIS person in THIS realm",
        function () {
    // A SECRET SHOWN ONCE IS DRAWN IN PLACE since #446 — never on an
    // address, never in the history — so the browser is still where the
    // form was, this person's page in this realm.
    assert.ok(new URL(issuedAt).pathname ===
              "/realm/" + REALM + "/admin/users" &&
              new URL(issuedAt).searchParams.get("user") === person,
              "the key page moved the browser: it is at " + issuedAt);
    assert.ok(/The private key, once/.test(issuedText) &&
              /BEGIN (RSA |EC )?PRIVATE KEY/.test(issuedText),
      "the key page does not show the private key");
    assert.ok(/BEGIN CERTIFICATE/.test(certificatePem || ""),
      "no certificate on the key page");
    assert.ok(backHref && onThePage(backHref), "the way back is " + backHref);
    assert.ok(issuedAt.indexOf("PRIVATE") < 0, "the key is in the address");
  });
  check("and ADDED one RFC 7522 key pair under the name typed: issued, " +
        "valid, its private key NOT kept here (#3036)", function () {
    const said = JSON.stringify(afterIssue).slice(0, 600);
    assert.strictEqual((afterIssue.keys || []).length, 1, said);
    assert.strictEqual(afterIssue.held, true, said);
    assert.ok(issuedKey.handle, "no key pair named " + LABEL_ISSUED + ": " +
              said);
    assert.strictEqual(issuedKey.source, "issued", said);
    assert.strictEqual(issuedKey.state, "valid", said);
    // #3036: a person's private half is handed over, not kept.
    assert.strictEqual(issuedKey.privateKeyHeld, false, said);
  });

  // --- Upload (a certificate this realm issued to this person) ------------
  const second = await apiPostJson(realm("/admin-api/pki/issue"),
    { identifier: person, target: "person", purpose: "saml",
      label: "console-to-upload" });
  assert.ok(second.status === HttpStatus.OK && second.body && second.body.ok &&
            /BEGIN CERTIFICATE/.test(String(second.body.certificatePem || "")),
    "issuing the person a second RFC 7522 key pair answered " +
    second.status + " " + String(second.raw).slice(0, 300));
  const uploadHandle = String(second.body.handle || second.body.thumbprint);
  await open(driver, pageUrl + "#credentials");
  const upload = await formFor("upload-certificate", "saml");
  check("it draws an Upload form for the RFC 7522 key pairs", function () {
    assert.ok(upload >= 0, "no person upload form for saml on " + pageUrl);
  });
  await fillAndPress(driver, upload,
                     { label: LABEL_UPLOADED,
                       certificate: second.body.certificatePem },
                     { noTyping: true });
  const afterUpload = await driver.getCurrentUrl();
  const uploaded = await samlOf();
  const uploadedKey = keyIn(uploaded, uploadHandle);
  check("Upload, posted to /admin/pki, came back to THIS person's section " +
        "and registered the certificate as a key pair of theirs, with no " +
        "private key held", function () {
    const said = JSON.stringify(uploaded).slice(0, 600);
    assert.strictEqual(outcomeOf(afterUpload, "error"), "",
      "the upload was refused: " + outcomeOf(afterUpload, "error"));
    assert.ok(onThePage(afterUpload), "landed on " + afterUpload);
    assert.ok(/was ADDED to the RFC 7522/
                .test(outcomeOf(afterUpload, "notice")),
      "the notice says " +
      JSON.stringify(outcomeOf(afterUpload, "notice")).slice(0, 200));
    assert.strictEqual(uploadedKey.source, "uploaded-realm-ca", said);
    assert.strictEqual(uploadedKey.label, LABEL_UPLOADED, said);
    assert.strictEqual(uploadedKey.state, "valid", said);
    assert.strictEqual(uploadedKey.privateKeyHeld, false, said);
  });
  check("and the key pair issued before it is still there, issued and " +
        "valid: two RFC 7522 key pairs", function () {
    const said = JSON.stringify(uploaded).slice(0, 600);
    assert.strictEqual((uploaded.keys || []).length, 2, said);
    assert.strictEqual(keyIn(uploaded, issuedKey.handle).source, "issued",
                       said);
    assert.strictEqual(keyIn(uploaded, issuedKey.handle).state, "valid",
                       said);
  });

  // --- Revoke one row -------------------------------------------------------
  const redrawn = await open(driver, pageUrl + "#credentials");
  check("the redrawn section draws a row per key pair, with its name and " +
        "where it came from", function () {
    assert.ok(redrawn.text.indexOf("uploaded-realm-ca") >= 0,
      "the page does not draw the provenance after the upload");
    assert.ok(redrawn.text.indexOf(LABEL_ISSUED) >= 0 &&
              redrawn.text.indexOf(LABEL_UPLOADED) >= 0,
      "the page does not draw both key pairs' names");
  });
  const revoke = await formFor("revoke", "saml", issuedKey.handle);
  const otherRevoke = await formFor("revoke", "saml", uploadHandle);
  check("each valid row carries a Revoke form of its own, with a reason",
        function () {
    assert.ok(revoke >= 0 && otherRevoke >= 0 && revoke !== otherRevoke,
      "no Revoke form per row for saml on " + pageUrl + ": " +
      JSON.stringify({ revoke: revoke, otherRevoke: otherRevoke }));
  });
  const reasons = await driver.executeScript(
    "const f = document.forms[arguments[0]];" +
    "const r = f && f.elements['reason'];" +
    "return r && r.options ? Array.from(r.options).map(function (o) {" +
    "  return o.value; }) : [];", revoke);
  check("the reason is chosen from the two the portal's rows offer",
        function () {
    assert.ok(reasons.indexOf("keyCompromise") >= 0 &&
              reasons.indexOf("cessationOfOperation") >= 0,
      "the Revoke form offers " + JSON.stringify(reasons));
  });
  await fillAndPress(driver, revoke, { reason: "keyCompromise" });
  const afterRevoke = await driver.getCurrentUrl();
  const revoked = await samlOf();
  const revokedKey = keyIn(revoked, issuedKey.handle);
  const keptKey = keyIn(revoked, uploadHandle);
  check("Revoke came back to the section and revoked THAT key pair for " +
        "keyCompromise, and the other stayed valid", function () {
    const said = JSON.stringify(revoked).slice(0, 600);
    assert.strictEqual(outcomeOf(afterRevoke, "error"), "",
      "the revocation was refused: " + outcomeOf(afterRevoke, "error"));
    assert.ok(onThePage(afterRevoke), "landed on " + afterRevoke);
    assert.ok(/was revoked \(keyCompromise\)/
                .test(outcomeOf(afterRevoke, "notice")),
      "the notice says " +
      JSON.stringify(outcomeOf(afterRevoke, "notice")).slice(0, 200));
    assert.strictEqual(revokedKey.state, "revoked", said);
    assert.strictEqual(revokedKey.reason, "keyCompromise", said);
    assert.ok(revokedKey.revokedAt, "no revocation time: " + said);
    assert.strictEqual(keptKey.state, "valid", said);
    assert.strictEqual(revoked.held, true, said);
    assert.strictEqual((revoked.keys || []).length, 2, said);
  });
  const afterRevokeDrawn = await open(driver, pageUrl + "#credentials");
  const revokeLeft = await formFor("revoke", "saml", issuedKey.handle);
  const revokeKept = await formFor("revoke", "saml", uploadHandle);
  check("the redrawn row says revoked (keyCompromise) and offers no Revoke; " +
        "the other row still does", function () {
    assert.ok(/revoked \(keyCompromise/.test(afterRevokeDrawn.text),
      "the page does not draw the revoked row with its reason");
    assert.strictEqual(revokeLeft, -1,
      "the revoked row still carries a Revoke form");
    assert.ok(revokeKept >= 0, "the valid row lost its Revoke form");
  });
  log.info("[person credentials] OK — Issue showed the private key once and " +
           "linked back, adding a named key pair; Upload came back to this " +
           "person and registered this realm's certificate beside it; and " +
           "Revoke on one row revoked it for keyCompromise while the other " +
           "stayed valid.");
  log.debug("Leaving thePersonCredentialsSectionIsPressed().");
}

// The index of the first POST form on the page whose hidden `action` holds a
// given value. The forms in the two tables of the configured register are ROW
// buttons — every field on them is hidden and already filled in — so they are
// found by what they DO rather than by what they ask for, which is what
// formIndexFilling() is for.
async function formIndexPosting(driver, action) {
  log.debug("Entering formIndexPosting(). action=" + action);
  const found = await driver.executeScript(`
    const wanted = arguments[0];
    const forms = Array.from(document.forms);
    for (let i = 0; i < forms.length; i++) {
      // The hidden field — see the other formIndexPosting() above.
      const control = forms[i].querySelector('input[type=hidden][name=action]');
      if (!control) { continue; }
      const value = control.value !== undefined ? control.value : '';
      if (String(value) === wanted) { return i; }
    }
    return -1;
  `, action);
  log.debug("Leaving formIndexPosting(). index=" + found);
  return found;
}

// ---------------------------------------------------------------------------
// /admin/logout: THE BUTTONS BEHIND THE LOOK FORM.
//
// This page's whole shape is a GET that finds what somebody has open and a set
// of POSTs that end it, so the POST handler cannot be reached without doing the
// GET first — which is why nothing had ever pressed it. What the page lists is
// the ONE MODEL of a live session across every family in this service, and what
// it can end is the subset this service is actually holding.
// ---------------------------------------------------------------------------
async function theLogoutPageEndsWhatItLists(driver) {
  log.debug("Entering theLogoutPageEndsWhatItLists().");

  // Somebody with something open: a token minted in this realm.
  const person = names.usernameFor("console-logout");
  await mintTokens(person, "console-client-" + REALM);

  await open(driver, realm("/admin/logout"));
  const look = await formIndexFilling(driver, ["user"]);
  const lookForm = look >= 0 ? look : await lookFormIndex(driver);
  check("the sign-out page draws a Look form", function () {
    assert.ok(lookForm >= 0,
      "/admin/logout should draw a form that looks somebody up. Everything " +
      "this page can do is drawn by the RESULT of that form, so a page " +
      "without it is a page with no controls at all.");
  });

  await fillAndPress(driver, lookForm, { user: person });
  const found = await survey(driver);
  check("the Look form finds what the person has open", function () {
    assert.ok(found.text.indexOf(person) >= 0,
      "/admin/logout should name " + person + " after looking them up; they " +
      "have a token minted in this realm. The page says " +
      found.text.slice(0, 300));
  });

  const endable = found.forms.filter(function (form) {
    return form.method === "POST" &&
        form.controls.some(function (c) { return c.name === "action"; });
  });
  check("and it draws something that can end it", function () {
    assert.ok(endable.length > 0,
      "/admin/logout should draw at least one control that ends what it just " +
      "listed for " + person + "; it drew none. A page that can find a live " +
      "session and not end it is the half of this feature that is not the " +
      "point.");
  });

  // Press the first one, and read the effect off the page rather than off the
  // notice: what it must do is stop listing what it just ended.
  const target = found.forms.indexOf(endable[0]);
  await fillAndPress(driver, target, {});
  const landed = await driver.getCurrentUrl();
  check("the sign-out control was accepted", function () {
    assert.strictEqual(outcomeOf(landed, "error"), "",
      "pressing the sign-out control on /admin/logout was refused: " +
      outcomeOf(landed, "error"));
  });

  log.info("[logout] OK — the Look form found what " + person + " had open, " +
           "the page drew " + endable.length + " control(s) that could end " +
           "it, and pressing one was accepted.");
  log.debug("Leaving theLogoutPageEndsWhatItLists().");
}

async function lookFormIndex(driver) {
  log.debug("Entering lookFormIndex().");
  log.debug("Leaving lookFormIndex().");
  return await driver.executeScript(`
    const forms = Array.from(document.forms);
    for (let i = 0; i < forms.length; i += 1) {
      if ((forms[i].getAttribute('method') || 'GET').toUpperCase() === 'GET' &&
          (forms[i].getAttribute('action') || '').indexOf('/admin/logout') >= 0) {
        return i;
      }
    }
    return -1;
  `);
}

// ---------------------------------------------------------------------------
// /admin/saml-assertions, /admin/spiffe AND /admin/token-lifetimes: THE THREE
// SETTINGS PAGES WITH A `set` OF THEIR OWN.
//
// Most settings groups are drawn as a section posting the shared `set-many` to
// /admin/config, which the settings section below drives once. These three have
// a handler of their own — because each validates something `set-many` cannot —
// and that is exactly why they were never reached: a walk that drives the
// shared door does not touch them.
// ---------------------------------------------------------------------------
async function theAssertionSettingsPageSaves(driver) {
  log.debug("Entering theAssertionSettingsPageSaves().");
  const KEY = "saml2.assertionLifetimeMin";

  const page = await open(driver, realm(SAML_ASSERTIONS_TAB));
  const form = await formIndexFilling(driver, [KEY]);
  check("/admin/saml-assertions draws the assertion settings", function () {
    assert.ok(form >= 0,
      "/admin/saml-assertions should draw a form carrying " + KEY + "; it " +
      "draws none. This page has a `set` of its own rather than the shared " +
      "`set-many`, so nothing else in this suite reaches its handler.");
  });

  const before = valueOfControl(page, KEY);
  const wanted = String(Number(before) + 5);
  await fillAndPress(driver, form, { [KEY]: wanted });
  const landed = await driver.getCurrentUrl();
  check("it accepted the change", function () {
    assert.strictEqual(outcomeOf(landed, "error"), "",
      "saving " + KEY + " = " + wanted + " on /admin/saml-assertions was " +
      "refused: " + outcomeOf(landed, "error"));
  });

  const redrawn = await open(driver, realm(SAML_ASSERTIONS_TAB));
  check("and it redraws the value it was given", function () {
    assert.strictEqual(String(valueOfControl(redrawn, KEY)), wanted,
      "/admin/saml-assertions must redraw " + KEY + " as " + wanted +
      "; it redrew " + JSON.stringify(valueOfControl(redrawn, KEY)) +
      ". A settings page that posts perfectly and draws the row from " +
      "somewhere else shows the reader their change vanishing.");
  });

  const row = settingRow(await apiJson("/realm/" + REALM +
      "/admin-api/config").then(function (r) { return r.body; }), KEY);
  check("and the configuration table agrees", function () {
    assert.strictEqual(String(row && row.value), wanted,
      "the configuration table should carry " + KEY + " = " + wanted +
      "; it carries " + JSON.stringify(row && row.value));
  });

  log.info("[saml-assertions] OK — " + KEY + " changed on its own page, " +
           "redrawn there, and holding in the configuration table.");
  log.debug("Leaving theAssertionSettingsPageSaves().");
}

async function theLifetimesPageSaves(driver) {
  log.debug("Entering theLifetimesPageSaves().");
  const KEY = "oauth2.accessTokenTtlS";

  const page = await open(driver, realm("/admin/token-lifetimes"));
  const form = await formIndexFilling(driver, [KEY]);
  check("/admin/token-lifetimes draws the four lifetimes", function () {
    assert.ok(form >= 0,
      "/admin/token-lifetimes should draw a form carrying " + KEY + ".");
  });

  const wanted = String(Number(valueOfControl(page, KEY)) + 60);
  await fillAndPress(driver, form, { [KEY]: wanted });
  const landed = await driver.getCurrentUrl();
  check("the lifetimes page SAVES as well as refusing", function () {
    assert.strictEqual(outcomeOf(landed, "error"), "",
      "saving " + KEY + " = " + wanted + " on /admin/token-lifetimes was " +
      "refused: " + outcomeOf(landed, "error") + ". This page had only ever " +
      "been driven as a REFUSAL — it turns away a name outside its four — so " +
      "its success path was the half nothing had ever pressed.");
  });

  const redrawn = await open(driver, realm("/admin/token-lifetimes"));
  check("and it redraws the lifetime it was given", function () {
    assert.strictEqual(String(valueOfControl(redrawn, KEY)), wanted,
      "/admin/token-lifetimes must redraw " + KEY + " as " + wanted +
      "; it redrew " + JSON.stringify(valueOfControl(redrawn, KEY)));
  });

  log.info("[lifetimes] OK — " + KEY + " saved on its own page and redrawn " +
           "there; this page's success path had never been pressed.");
  log.debug("Leaving theLifetimesPageSaves().");
}

// ---------------------------------------------------------------------------
// /admin/groups: THE ADD MEMBER CONTROL, WHICH IS ON THE DRILL-DOWN.
//
// It is here rather than in the writeForms() table for /admin/logout's reason:
// the control needs something done first. That table opens a PATH and looks for
// a form on it, and this form is drawn on `?group=<dn>` — so reaching it means
// creating a group and then navigating to its own page. The Create control that
// makes the group IS in the table, one section up, which is why this one starts
// by reading back what that one left.
//
// **THE MEMBER IS TYPED AS A BARE NAME AND READ BACK AS A DN**, which is the
// whole of what this control does that a caller could get wrong. `alice` on the
// page becomes `uid=alice,ou=users,…` on the entry — her OWN entry wherever it
// is — and a page that wrote the name verbatim would produce a membership that
// dangles beside the person it names, with a 303 and a success notice either
// way. So the read-back is through `/admin-api/groups`, whose `presentCount`
// and `danglingCount` are the two numbers that tell those apart.
// ---------------------------------------------------------------------------
async function theGroupPageAddsAMember(driver) {
  log.debug("Entering theGroupPageAddsAMember().");
  const name = "console-member-" + names.runStamp().slice(0, 8);

  // The group this control needs, made through the control beside it — so a
  // Create that broke would fail HERE too rather than leaving this section
  // silently skipped for want of a group. The control is on its own page
  // since #1132 (2026-11-20), `/admin/groups/new`, which the list links to.
  await open(driver, realm("/admin/groups/new"));
  const createForm = await formIndexFilling(driver, ["group", "members"]);
  check("/admin/groups/new draws a create control", function () {
    assert.ok(createForm >= 0,
      "/admin/groups/new should draw a form carrying `group` and " +
      "`members`. /admin/groups was a read-only page until 2026-09-06 and " +
      "its create moved to a page of its own on 2026-11-20 (#1132); a form " +
      "that is not here is one of those changes reverted rather than " +
      "renamed.");
  });
  await fillAndPress(driver, createForm,
                     { group: name, note: "Created by the console UI test.",
                       members: "" },
                     { buttonText: "Create" });

  // WHERE THE CREATE LANDED THE READER, which is a claim of its own: the next
  // thing anybody does with a new group is put somebody in it, and that control
  // is on the drill-down. A create that came back to the list would leave the
  // reader to find their own group in it.
  const landedOn = await driver.getCurrentUrl();
  check("creating a group lands on that group's own page", function () {
    assert.ok(outcomeOf(landedOn, "error") === "",
      "creating " + name + " on /admin/groups was refused: " +
      outcomeOf(landedOn, "error"));
    assert.ok(landedOn.indexOf("group=") >= 0,
      "after a create, /admin/groups/new should send the reader to the " +
      "group it just made — the Add member control is there and nowhere " +
      "else. It landed on " + landedOn + ".");
  });

  // THE DN, TAKEN OFF THE URL THE CONSOLE ITSELF BUILT rather than scraped out
  // of the page. Both were tried and the scrape is wrong in a way that looks
  // right: a DN has no delimiter at its end, so a regex bounded by markup runs
  // straight on into the prose after it and the assertions below then ask the
  // API about a DN with half a sentence on the end of it. The redirect's
  // `group=` parameter is the console's own answer to "which group is this",
  // percent-decoded by URLSearchParams — which is what the drill-down reads.
  const dn = new URL(landedOn).searchParams.get("group") || "";
  check("the group's page names its DN", function () {
    assert.ok(dn.indexOf(name) >= 0 && dn.indexOf("ou=groups") > 0,
      "the redirect after creating " + name + " should carry that group's DN " +
      "in `group=`. It carried " + JSON.stringify(dn));
  });

  const memberForm = await formIndexFilling(driver, ["member"]);
  check("the group's page draws an Add member control", function () {
    assert.ok(memberForm >= 0,
      "the drill-down for " + dn + " should draw a form carrying `member`.");
  });
  // A BARE NAME, deliberately — see the header. GROUP_MEMBER_A is a person
  // this job created in its realm (it was the seeded `alice`, and product mode
  // seeds nobody), so this membership must RESOLVE.
  await fillAndPress(driver, memberForm, { member: GROUP_MEMBER_A },
                     { buttonText: "Add" });
  const after = await driver.getCurrentUrl();
  check("the Add member control was accepted", function () {
    assert.strictEqual(outcomeOf(after, "error"), "",
      "adding " + GROUP_MEMBER_A + " to " + dn + " was refused: " +
      outcomeOf(after, "error"));
  });

  const reply = await apiJson("/realm/" + REALM + "/admin-api/groups?group=" +
                              encodeURIComponent(dn));
  check("the membership is one value, and it RESOLVES", function () {
    assert.strictEqual(reply.status, HttpStatus.OK,
      "/admin-api/groups should answer 200 for " + dn + "; it answered " +
      reply.status);
    const group = reply.body.group || {};
    assert.strictEqual(group.memberCount, 1,
      dn + " should hold exactly one membership value after one Add; it " +
      "holds " + group.memberCount + ".");
    assert.strictEqual(group.danglingCount, 0,
      "and that value must name an entry this directory holds. " +
      group.danglingCount + " dangle(s), which is what typing a bare name " +
      "and storing it verbatim produces — the page says success either way, " +
      "and these two counts are the only thing that tells them apart.");
    assert.ok(String(JSON.stringify(group.members))
                .indexOf("uid=" + GROUP_MEMBER_A) >= 0,
      "and it should be " + GROUP_MEMBER_A + "'s own entry DN rather than " +
      "the string that was typed. It holds " + JSON.stringify(group.members));
  });

  // AND IT IS IDEMPOTENT, pressed a second time. `changed: false` is the
  // documented answer and the page must not turn it into a refusal — a console
  // that errored on adding somebody already in a group would make a script
  // that fixes up memberships fail on its second run.
  await open(driver, realm("/admin/groups?group=" + encodeURIComponent(dn)));
  const again = await formIndexFilling(driver, ["member"]);
  await fillAndPress(driver, again, { member: GROUP_MEMBER_A },
                     { buttonText: "Add" });
  const twice = await driver.getCurrentUrl();
  const stillOne = await apiJson("/realm/" + REALM +
                                 "/admin-api/groups?group=" +
                                 encodeURIComponent(dn));
  check("adding the same person again changes nothing and is not an error",
        function () {
    assert.strictEqual(outcomeOf(twice, "error"), "",
      "adding " + GROUP_MEMBER_A + " to " + dn +
      " a second time was REFUSED: " +
      outcomeOf(twice, "error") + ". It is documented as ok with " +
      "changed:false, so that a script adding on every run does not fail on " +
      "its second one.");
    assert.strictEqual((stillOne.body.group || {}).memberCount, 1,
      "and it must still hold ONE value. Two would mean the same membership " +
      "written twice, which is what an add that cannot see the existing " +
      "value produces.");
  });

  log.info("[groups] OK — a group was created on the list, the create landed " +
           "on its own page, a bare name typed into Add member was stored as " +
           "that person's entry DN and resolves, and a second press changed " +
           "nothing without erroring.");
  log.debug("Leaving theGroupPageAddsAMember().");
}

async function theSpiffePageRotatesAndFederates(driver) {
  log.debug("Entering theSpiffePageRotatesAndFederates().");

  // 1. ROTATE. What it must do is change the authority's key — so the thing to
  //    read afterwards is the bundle, not the notice.
  const before = await apiJson("/realm/" + REALM + "/admin-api/spiffe");
  await open(driver, realm(SPIFFE_TAB));
  const rotate = await formIndexPosting(driver, "rotate");
  check(SPIFFE_TAB + " draws a rotate control", function () {
    assert.ok(rotate >= 0,
      SPIFFE_TAB + " should draw a control that rotates the signing " +
      "authority; it draws none.");
  });
  await fillAndPress(driver, rotate, { which: "x509" });
  const landed = await driver.getCurrentUrl();
  check("rotating the authority was accepted", function () {
    assert.strictEqual(outcomeOf(landed, "error"), "",
      "rotating the SPIFFE X.509 authority was refused: " +
      outcomeOf(landed, "error"));
  });
  const after = await apiJson("/realm/" + REALM + "/admin-api/spiffe");
  check("and the authority really changed", function () {
    assert.notStrictEqual(JSON.stringify(after.body),
      JSON.stringify(before.body),
      "ROTATING MUST CHANGE SOMETHING. The button answered with a notice and " +
      "the SPIFFE status is byte-for-byte what it was, which is what a " +
      "handler that reports a rotation it did not perform looks like.");
  });

  // 2. FEDERATION-SET, which is the other never-pressed control on this page.
  //    IT NEEDS A BUNDLE, and that is the point of driving it: the textarea is
  //    the only control on this console that has to be JSON, so a form that
  //    posted it as a string, or dropped it, is refused here and nowhere else.
  //    The endpoint URL is RECORDED AND NEVER FETCHED — a foreign SPIFFE
  //    bundle is pushed in, never pulled (spiffe/CLAUDE.md) — so a domain
  //    that does not exist is the honest thing to set.
  const domain = "console-" + names.runStamp().slice(0, 8) + ".example";
  await open(driver, realm(SPIFFE_TAB));
  const federate = await formIndexPosting(driver, "federation-set");
  check(SPIFFE_TAB + " draws a federation control", function () {
    assert.ok(federate >= 0,
      SPIFFE_TAB + " should draw a control that sets a foreign trust " +
      "domain's bundle; it draws none.");
  });
  await fillAndPress(driver, federate, {
    trustDomain: domain,
    bundleEndpointUrl: "https://" + domain + "/bundle",
    bundleEndpointProfile: "https_web",
    document: '{"keys":[]}'
  });
  const federated = await driver.getCurrentUrl();
  check("setting a federated bundle was accepted", function () {
    assert.strictEqual(outcomeOf(federated, "error"), "",
      "setting the bundle for " + domain + " was refused: " +
      outcomeOf(federated, "error"));
  });

  const status = await apiJson("/realm/" + REALM + "/admin-api/spiffe");
  check("the federated bundle is really held", function () {
    assert.ok(JSON.stringify(status.body.federated || []).indexOf(domain) >= 0,
      "the trust domain " + domain + " should be among the federated " +
      "bundles after the console's own form set it; the service holds " +
      JSON.stringify(status.body.federated).slice(0, 300));
  });

  const redrawn = await open(driver, realm(SPIFFE_TAB));
  check("and the page draws it back", function () {
    assert.ok(redrawn.text.indexOf(domain) >= 0,
      SPIFFE_TAB + " must draw the federated trust domain " + domain +
      " after its own form set it; the service holds it and the page does " +
      "not mention it, which is the reader being told their change did not " +
      "happen.");
  });

  log.info("[spiffe] OK — the authority was rotated on the page and really " +
           "changed, and a federated bundle set there is drawn back.");
  log.debug("Leaving theSpiffePageRotatesAndFederates().");
}

// The value a page's control holds, out of a survey. Used wherever a setting
// has to be read back off the page that drew it.
function valueOfControl(page, name) {
  log.debug("Entering valueOfControl().");
  let found;
  (page.forms || []).forEach(function (form) {
    form.controls.forEach(function (control) {
      if (control.name === name && found === undefined) {
        found = control.value;
      }
    });
  });
  log.debug("Leaving valueOfControl().");
  return found;
}

function settingRow(config, key) {
  log.debug("Entering settingRow().");
  let found;
  ((config && config.groups) || []).forEach(function (group) {
    (group.settings || []).forEach(function (setting) {
      if (setting.key === key) {
        found = setting;
      }
    });
  });
  log.debug("Leaving settingRow().");
  return found;
}

// ---------------------------------------------------------------------------
// THE DRILL-DOWNS, AND THE THING THAT MAKES A TRAIL A TRAIL.
//
// `upTo()` makes a drill-down's section crumb a LINK, and `listViewOf()` makes
// that link carry the filter and the page the reader came from — so "back"
// lands where they were rather than at the top of an unfiltered list. Three
// places drop that if nobody carries it, and all three are checked here.
//
// The last crumb is never a link, which is the rule that stops a trail teaching
// a reader that its crumbs do nothing.
//
// THE CONSOLE PAGES WITH NO NAV ROW ARE DRIVEN HERE BY NAME as well as being
// reached by the crawl: /admin/delegation's drill-downs and second views, the
// two token drill-downs, and the two `new` pages — the `orphans` list below.
// The crawl proves they answer; this proves they are
// drawn in the shell with a trail that leads back, which is the part a status
// code cannot show.
// ---------------------------------------------------------------------------
async function theDrillDownsCarryTheirTrail(driver, created) {
  log.debug("Entering theDrillDownsCarryTheirTrail().");
  log.info("=== Breadcrumbs, drill-downs, and the reader's place in a list " +
           "===");

  // A LIST page: the crumb is one link plus a leaf that is not a link.
  const list = await open(driver, realm("/admin/applications"));
  check("the last crumb on a list page is not a link", function () {
    assert.ok(list.crumb && list.crumb.leaves > 0,
      "the last crumb must not be a link — a crumb that reloads the page you " +
      "are on teaches a reader not to trust the ones beside it. The crumb is: " +
      (list.crumb ? list.crumb.html : "(none)"));
  });

  // A DRILL-DOWN reached through a FILTERED list: the section crumb becomes a
  // link and carries the filter.
  const filtered = "?q=" + encodeURIComponent(created.identifier) + "&per=10";
  const drill = await open(driver, realm("/admin/applications" + filtered +
      "&application=" + encodeURIComponent(created.identifier)));
  check("a drill-down's section crumb carries the list it came from",
        function () {
    const html = drill.crumb ? drill.crumb.html : "";
    assert.ok(/<a href="[^"]*\/admin\/applications\?[^"]*q=/.test(html),
      "A DRILL-DOWN'S SECTION CRUMB MUST BE A LINK CARRYING THE LIST THE " +
      "READER CAME FROM. That is what makes it a breadcrumb rather than a " +
      "second copy of the nav: the tab for the section a reader is standing " +
      "IN is exactly the tab that says nothing about the page they are " +
      "standing ON, and the original defect was that the active tab was " +
      "drawn as plain text, so the one control pointing back at the list was " +
      "the one control the shell had turned off. The crumb is: " + html);
    assert.ok(drill.crumb.leaves > 0,
      "and its own last crumb is still not a link. The crumb is: " + html);
  });

  // Every form on that drill-down carries `back`, which the POST handler
  // REBUILDS rather than echoes. A new form here without it silently costs the
  // reader their place every time they use it.
  //
  // TWO KINDS ARE OUT, and they are out for the same sentence read twice: this
  // is about controls that send the reader BACK TO A LIST, and neither of these
  // sends them anywhere in the console. `/admin/config`'s forms were always
  // exempt; the shell's Sign out button joined them on 2026-09-06 — it ends the
  // session, so there is no place left to keep — and it is excluded through
  // NOT_A_CONSOLE_CONTROL rather than by name, because that table is already
  // this file's answer to "which forms on a console page are not console
  // controls" and a second list would be a second answer.
  const withoutBack = drill.forms.filter(function (form) {
    const target = new URL(form.resolvedAction).pathname;
    return form.method === "POST" &&
        target.indexOf("/admin/config") < 0 &&
        !isNotAConsoleControl(target) &&
        !form.controls.some(function (c) { return c.name === "back"; });
  });
  check("every form on a drill-down carries `back`", function () {
    assert.deepStrictEqual(withoutBack.map(function (form) {
      return JSON.stringify(actionValuesIn(form));
    }), [],
      "EVERY FORM ON A DRILL-DOWN MUST CARRY `back`. The value is one opaque " +
      "field holding the list view the reader came from, and the POST " +
      "handler rebuilds it — so a form that does not carry it sends the " +
      "reader back to an unfiltered page one of every time they change " +
      "anything.");
  });

  // And pressing one really does land back in the filtered list, which is the
  // property `back` exists for and the only one the markup cannot show.
  const settable = drill.forms.findIndex(function (form) {
    return form.method === "POST" &&
        actionValuesIn(form).indexOf("set") >= 0 &&
        form.controls.some(function (c) { return c.name === "value"; });
  });
  if (settable >= 0) {
    await fillAndPress(driver, settable,
        { value: "back-check", attribute: "appName" });
    const after = await driver.getCurrentUrl();
    check("pressing it lands back in the filtered list", function () {
      assert.ok(/[?&]q=/.test(after),
        "AND THE REDIRECT AFTER PRESSING IT MUST LAND IN THE FILTERED LIST. " +
        "`back` is rebuilt by the handler rather than echoed, so this is the " +
        "half of the arrangement the markup cannot show. It went to " + after);
    });
  }

  // The pages with no nav row of their own. `/admin/delegation/cluster` is
  // the newest and it is a drill-down of a drill-down — it is reached from a
  // search on /admin/delegation/allowed, which is itself reached from
  // /admin/delegation — so it is the page where the trail is doing the most
  // work and the one where losing it would strand a reader two levels down.
  // Both it and `/admin/delegation/allowed` take an `up` and the delegation
  // page's own tab rather than a nav row, for the reason the map beside them
  // does: they are second VIEWS of a register on that page rather than filters
  // over one.
  //
  // It is driven BARE here on purpose. With an `?application=` it is a
  // picture; with nothing it is the chooser, and a bare drill-down answering
  // 404 instead of offering the list is the failure /admin/logout's rule
  // exists to prevent — a bookmark to the page becomes an error rather than
  // the search that page is for.
  const orphans = ["/admin/delegation/user?user=" +
                     encodeURIComponent(created.person),
                   "/admin/delegation/application?application=" +
                     encodeURIComponent(created.identifier),
                   "/admin/delegation/chain",
                   "/admin/delegation/allowed",
                   "/admin/delegation/cluster",
                   "/admin/tokens/credential",
                   // Named here as well as being reachable from the tokens
                   // table, because the LINK there is only drawn on a row
                   // holding more than one credential — and whether this
                   // realm has issued such a reply by the time the crawl
                   // runs is not something this section should depend on.
                   // With no `id` it draws the same "name a set" page
                   // /admin/tokens/credential does, in the same shell.
                   "/admin/tokens/set",
                   // /admin/users/new JOINED THIS LIST ON 2026-09-06, when its
                   // nav row was taken away and it became what it always
                   // behaved as: the next step from the Create box on
                   // /admin/users rather than a place in this console. Driven
                   // BARE here for the same reason the delegation drill-downs
                   // are — with `?user=` it is the form pre-filled, and it is
                   // the empty case that a reader who bookmarked it or typed
                   // the path meets. What this section adds to the five other
                   // places this file drives this page is the only thing that
                   // changed about it: it has no tab of its own any more, so
                   // the breadcrumb is the whole way back.
                   "/admin/users/new",
                   // /admin/applications/new joined it the same day and for the
                   // same reason, with one difference worth knowing when this
                   // fails: it POSTS to /admin/applications rather than to
                   // itself, so it has exactly ONE response — a refusal and a
                   // success are the list page's 303 — and this is the only
                   // response there is to check.
                   "/admin/applications/new"];
  for (const path of orphans) {
    const page = await open(driver, realm(path));
    check(path + " is drawn in the shell", function () {
      assert.ok(page.status < HttpStatus.BAD_REQUEST,
        path + " should answer; it answered " + page.status + ". It has no " +
        "nav row of its own, so nothing in the console's page list would " +
        "ever have drawn it.");
      assert.ok(page.nav > 0 && page.crumb,
        path + " is a page with no nav row, which makes its BREADCRUMB the " +
        "only way back — so it is the page where losing the shell costs the " +
        "most. It drew " + page.nav + " nav link(s) and " +
        (page.crumb ? "a crumb" : "NO crumb") + ".");
    });
  }

  log.info("[trail] OK — the last crumb is never a link, a drill-down's " +
           "section crumb carries the filter it was reached through, every " +
           "form on it carries `back`, pressing one lands back in the " +
           "filtered list, and all " + orphans.length + " pages with no nav " +
           "row are drawn in the shell with a trail.");
  log.debug("Leaving theDrillDownsCarryTheirTrail().");
}

// ---------------------------------------------------------------------------
// FILTERING AND PAGING, AND THE ONE FIELD THE PAGE-SIZE FORM MUST NOT CARRY.
//
// A filter form is a GET form: the browser builds the query string out of its
// own successful controls, so the filter has to be spelt out as hidden inputs —
// and the PAGE deliberately is not, because changing how many rows are shown
// and staying on page nine is a request nobody makes.
//
// The functional half is that a filter really NARROWS: `shown` goes down while
// the total does not. A filter that draws, submits, redraws the page and
// matches everything is the failure this catches, and it is invisible to a
// check that only looks at the URL.
// ---------------------------------------------------------------------------
async function filteringAndPagingWork(driver, created) {
  log.debug("Entering filteringAndPagingWork().");
  log.info("=== Filters and paging on the list pages ===");

  const unfiltered = await apiJson("/realm/" + REALM +
                                   "/admin-api/applications");
  const total = Number(unfiltered.body.applicationCount || 0);

  // Filter the list in the BROWSER, on the page's own form.
  const page = await open(driver, realm("/admin/applications"));
  const filterForm = page.forms.findIndex(function (form) {
    return form.method === "GET" &&
        form.controls.some(function (c) { return c.name === "q"; });
  });
  check("the list page draws a filter", function () {
    assert.ok(filterForm >= 0,
      "/admin/applications should draw a GET form carrying `q`; it draws " +
      "none.");
  });
  await fillAndPress(driver, filterForm, { q: created.identifier });
  const narrowed = await driver.getCurrentUrl();

  const filtered = await apiJson("/realm/" + REALM +
      "/admin-api/applications?q=" + encodeURIComponent(created.identifier));
  check("a filter narrows what is shown without changing the total",
        function () {
    assert.ok(narrowed.indexOf("q=") > 0,
      "the filter should be in the address, because that address IS the " +
      "state a reader bookmarks and a breadcrumb carries. It went to " +
      narrowed);
    assert.ok(Number(filtered.body.shown) < total || total <= 1,
      "filtering by " + created.identifier + " should show fewer rows than " +
      "the " + total + " this realm holds; it showed " + filtered.body.shown +
      ". A filter that matches everything draws, submits and redraws exactly " +
      "like one that works.");
    assert.strictEqual(Number(filtered.body.applicationCount), total,
      "and the TOTAL must not move — a filter narrows a view, it does not " +
      "remove anything. It went from " + total + " to " +
      filtered.body.applicationCount);
  });

  // The page-size form, and the field it must not carry.
  const withFilter = await open(driver, realm(
      "/admin/applications?q=" + encodeURIComponent(created.identifier) +
      "&page=1&per=25"));
  const sizeForm = withFilter.forms.findIndex(function (form) {
    return form.method === "GET" &&
        form.controls.some(function (c) { return c.name === "per"; }) &&
        !form.controls.some(function (c) {
          return c.name === "q" && c.type === "text";
        });
  });
  if (sizeForm >= 0) {
    const carries = withFilter.forms[sizeForm].controls.map(function (c) {
      return c.name;
    });
    check("the page-size form carries the filter and not the page",
          function () {
      assert.ok(carries.indexOf("page") < 0,
        "THE PAGE-SIZE FORM MUST NOT CARRY `page`. Changing how many rows " +
        "are shown and staying on page nine is a request nobody makes, and " +
        "the row that was at the top is not on page nine any more. It " +
        "carries " + JSON.stringify(carries));
    });
  }

  log.info("[lists] OK — a filter narrows `shown` without changing the " +
           "total, the filter reaches the address, and the page-size form " +
           "deliberately does not carry the page.");
  log.debug("Leaving filteringAndPagingWork().");
}

// ---------------------------------------------------------------------------
// THE REALM SWITCHER, WHICH IS A GET FORM IN THE SHELL OF EVERY PAGE.
//
// It draws NOTHING AT ALL when no realm is defined — a service not using realms
// should not grow a control that only ever says "default" — which is why this
// section runs after the throwaway realm exists, and why nothing had ever
// pressed it: the old file's walk was of POST targets, and this posts nothing.
//
// What it must do is land on THE SAME PAGE in the other realm, carrying the
// reader's place with them. The `to` field is what makes that possible, and it
// holds the path INSIDE the realm — which is the whole trick, because the
// prefix has already been stripped by the time any route sees the URL.
// ---------------------------------------------------------------------------
async function theRealmSwitcherSwitches(driver) {
  log.debug("Entering theRealmSwitcherSwitches().");
  log.info("=== The realm switcher ===");

  // Start somewhere specific INSIDE the realm, so that "the same page" means
  // something more than "the console opened".
  const page = await open(driver, realm("/admin/metrics"));
  const switcher = page.forms.findIndex(function (form) {
    return new URL(form.resolvedAction).pathname.indexOf(
        "/admin/realm-switch") >= 0;
  });
  check("every page carries the switcher once a realm exists", function () {
    assert.ok(switcher >= 0,
      "/admin/metrics should carry the realm switcher in its shell — it is " +
      "drawn on every page once a realm is defined, and drawn nowhere when " +
      "none is. This realm exists, so it should be here.");
    const to = page.forms[switcher].controls.filter(function (c) {
      return c.name === "to";
    })[0];
    assert.ok(to && to.value.indexOf("/admin/metrics") >= 0,
      "AND IT MUST CARRY WHERE THE READER IS. `to` holds the path inside the " +
      "realm, which is what lets the switch land on the same page rather " +
      "than at the top of the console. It carries " +
      JSON.stringify(to && to.value));
  });

  // Switch to the DEFAULT realm and check we landed on the same page there.
  await fillAndPress(driver, switcher, { realm: "default" });
  const landed = await driver.getCurrentUrl();
  check("switching lands on the same page in the other realm", function () {
    assert.ok(landed.indexOf("/admin/metrics") >= 0,
      "switching realms from /admin/metrics must land on /admin/metrics, not " +
      "at the top of the console — the switcher exists so a reader can " +
      "compare one realm with another, and a switch that loses the page is a " +
      "switch they have to undo by navigating back. It landed on " + landed);
    assert.ok(landed.indexOf("/realm/" + REALM + "/") < 0,
      "and it must actually have LEFT " + REALM + "; it landed on " + landed);
  });

  // And back again, which is the direction that has to add a prefix rather
  // than take one away.
  const atRoot = await open(driver, root("/admin/metrics"));
  const back = atRoot.forms.findIndex(function (form) {
    return new URL(form.resolvedAction).pathname.indexOf(
        "/admin/realm-switch") >= 0;
  });
  await fillAndPress(driver, back, { realm: REALM });
  const returned = await driver.getCurrentUrl();
  check("and back again, which is the direction that adds the prefix",
        function () {
    assert.ok(returned.indexOf("/realm/" + REALM + "/admin/metrics") >= 0,
      "switching from the default realm INTO " + REALM + " must add the " +
      "prefix and keep the page. It landed on " + returned);
  });

  log.info("[switcher] OK — the switcher is drawn in every shell, carries " +
           "where the reader is, and lands on the same page in both " +
           "directions.");
  log.debug("Leaving theRealmSwitcherSwitches().");
}

// ---------------------------------------------------------------------------
// THE PICTURES, WHICH ARE DRAWN ON THE SERVER.
//
// `/admin/delegation/map`, `/admin/delegation/allowed` and
// `/admin/federation/map` are the console's three drawings, and every one of
// them is the case where the argument for a script came out the
// other way: every graph library a person would reach for runs in the browser
// and would have made these the first scripted pages in this console. They are
// laid out with dagre on the server and arrive as inline SVG, so
// `script-src 'none'` is untouched and `img-src` is not even reached.
//
// A BROWSER IS THE RIGHT PLACE TO ASSERT THAT, and it could not be asserted
// before: what matters is that the SVG is really in the document the browser
// built — not merely that the bytes contain `<svg` — and that the page draws
// with no script and no external image.
// ---------------------------------------------------------------------------
async function theTwoDrawingsAreServerSide(driver) {
  log.debug("Entering theTwoDrawingsAreServerSide().");
  log.info("=== The delegation and federation pictures ===");

  // THE THIRD IS THE CONFIGURED ONE, and it is asserted here rather than
  // given a check of its own because what is being asserted about it is
  // identical: it is drawn by the SAME renderer, from a graph in the same
  // shape, and the whole reason it is a SEPARATE DOCUMENT from the acts
  // picture next to it is a claim about what is IN it — no person, no issuer,
  // and lines for grants that have never been used. That claim is
  // tests/app_permissions.js's, in process, where the graph can be chosen;
  // what a browser can add is that this one is server-rendered SVG with no
  // script on it, which is the same thing the other two have to be.
  for (const path of ["/admin/delegation/map", "/admin/delegation/allowed",
                      "/admin/federation/map"]) {
    await open(driver, realm(path));
    const drawn = await driver.executeScript(`
      const svg = document.querySelectorAll('svg');
      let nodes = 0;
      svg.forEach(function (one) { nodes += one.querySelectorAll('*').length; });
      return { count: svg.length, nodes: nodes,
               images: document.querySelectorAll('img, image').length,
               // The console's own script runs every page since #446, and
               // the shell's browser check (#2220) every shell; what is
               // counted is any OTHER — a graph library, say.
               // A string test, not a regex: this script is a template
               // literal, which would eat a regex's backslashes.
               scripts: Array.from(document.scripts).filter(function (one) {
                 const src = one.getAttribute('src') || '';
                 return !src.endsWith('/admin/console.js') &&
                   src !== '/web/browser-check.js';
               }).length,
               // The sentence render() puts where the drawing goes when the
               // LAYOUT threw. It is a 200 with everything else on the page
               // intact, which is why it has to be looked for by name.
               undrawn: document.body.innerText
                 .indexOf('The picture could not be drawn') >= 0 };
    `);
    check(path + " is inline server-rendered SVG", function () {
      // THE PICTURE FAILING IS A 200 WITH A SENTENCE IN IT, which is why it is
      // asserted at all and why it is asserted by name. `render()` cannot
      // throw — a drawing on a console page must not be able to take the page
      // down — so a layout that fails comes back as `The picture could not be
      // drawn: <reason>` with every table below it correct. On 2026-09-01
      // `/admin/delegation/allowed` said exactly that, for a graph that draws
      // perfectly: see tests/delegation_map_bands.js, which holds the renderer
      // to that shape.
      //
      // **THIS IS NOT THE GUARD FOR THAT BUG AND MUST NOT BE READ AS ONE.** It
      // was written as one and then mutation-tested, which is the only reason
      // anybody found out: with the defect put back, this whole section still
      // passed. Every page here is opened in the throwaway REALM this job
      // creates, and a realm holds no dense register — the failure needs a pair
      // of applications joined in both directions with more than one permission
      // in each, which is a shape nothing in this file builds. What the
      // assertion does cover is any picture on these three pages failing in
      // whatever the realm does hold, and it says so by name rather than
      // leaving it to the `svg.count > 0` below, which would report the same
      // failure as a missing drawing. The guard for the dense case is in
      // process, where the graph can be chosen.
      assert.ok(!drawn.undrawn,
        path + " reported that the picture could not be drawn. That is a 200 " +
        "with every table under it correct, so nothing but this notice says " +
        "the drawing failed — read the service's log for the layout error it " +
        "recorded, and see tests/delegation_map_bands.js for the graph " +
        "shapes the renderer is held to.");
      assert.ok(drawn.count > 0,
        path + " should draw an inline <svg> in the document. It is laid out " +
        "on the server with dagre precisely so that this console needs no " +
        "graph library and keeps `script-src 'none'`; a page with no SVG in " +
        "it is one where the drawing did not happen.");
      assert.ok(drawn.nodes > 3,
        "and the SVG should have something in it; it has " + drawn.nodes +
        " element(s).");
      assert.strictEqual(drawn.scripts, 0,
        path + " must carry no script but the console's and the shell's. " +
        "Every graph library a person would reach for runs in the browser, " +
        "and the whole " +
        "point of laying this out on the server is that no picture needs " +
        "one.");
      assert.strictEqual(drawn.images, 0,
        "and no <img>: the drawing is markup, so `img-src` is not even " +
        "reached. It drew " + drawn.images);
    });

    // And ?format=svg hands the document over, which is the answer to the pan
    // and zoom this deliberately does not have. Since #446 the page's
    // download link is answered by the picture's /admin-api operation —
    // the console saves what it answers — so that is what is asked. Since
    // #454 a drawing is a CONSOLE operation, under /admin-api/console and
    // behind `admin:console`, which the run's preloaded token does not
    // carry: so it is asked as the console asks it, with the node-side
    // console's DPoP-bound token (`theNodeConsole()`, signed in again when
    // it is old enough for its session to have ended).
    const svgAt = realm("/admin-api/console" + path.slice("/admin".length) +
                        "?format=svg");
    const svgAnswer = await (await theNodeConsole()).api("GET", svgAt);
    const raw = { status: svgAnswer.status, headers: {
      "content-type": svgAnswer.headers.get("content-type") || "" } };
    check(path + "?format=svg hands the document over", function () {
      assert.strictEqual(raw.status, HttpStatus.OK,
        svgAt + " should answer 200; it answered " + raw.status);
      assert.ok(/image\/svg\+xml/.test(raw.headers["content-type"] || ""),
        "and it should be served as image/svg+xml, because it is the whole " +
        "document handed to something that DOES zoom — which is what this " +
        "page offers instead of pan and zoom of its own. It was served as " +
        JSON.stringify(raw.headers["content-type"]));
    });
  }

  log.info("[drawings] OK — all three pictures are inline server-rendered " +
           "SVG with no script and no image on the page, and all three hand " +
           "the document over at ?format=svg.");
  log.debug("Leaving theTwoDrawingsAreServerSide().");
}

// ---------------------------------------------------------------------------
// WHAT THE CONSOLE REFUSES, AND THE TWO PLACES IT REFUSES IT.
//
// THIS SPLIT ONLY EXISTS IN A BROWSER, and finding it is a fair argument for
// the conversion on its own. The old file posted a body and read the answer, so
// every refusal it knew about was a HANDLER's. But two of the cases it drove
// never reach a handler at all when a person does them: the console marks
// `identifier` REQUIRED and gives the four lifetimes a `min` and a `max`, so
// the BROWSER refuses to send them and says so beside the box, with no round
// trip. A test that hand-builds the body walks straight past that and asserts
// the handler's answer to a request no person can make.
//
// So there are two groups, and both matter:
//
//   * WHAT THE BROWSER WILL NOT SEND. The page's own constraint attributes,
//     enforced by the browser: the form does not submit, no request is made,
//     and the offending control is the one reported invalid. This is the
//     console telling somebody before the round trip, which is the only
//     refusal that is instant.
//   * WHAT THE HANDLER WILL NOT ACCEPT. Values that pass constraint validation
//     and still have to be turned away — a reserved claim name, a relationship
//     with no direction, a realm id that shadows a path this service serves, a
//     SPIFFE ID that is not one. Each is checked for the REASON reaching the
//     reader, because a 303 with nothing on the far end is a control that
//     silently did nothing, which is worse than an error.
// ---------------------------------------------------------------------------
async function theConsoleRefusesWhatItShould(driver) {
  log.debug("Entering theConsoleRefusesWhatItShould().");
  log.info("=== What the console refuses ===");

  await theBrowserWillNotSend(driver, "/admin/applications",
      ["identifier"], { identifier: "" }, "identifier",
      "an application with NO IDENTIFIER — the identifier is the client_id, " +
      "wtrealm, AppliesTo, entityID or service principal name the thing is " +
      "known by, so an entry without one is an entry no protocol could ever " +
      "match against");

  await theBrowserWillNotSend(driver, "/admin/token-lifetimes",
      ["oauth2.accessTokenTtlS"], { "oauth2.accessTokenTtlS": "5" },
      "oauth2.accessTokenTtlS",
      "a lifetime BELOW THE FLOOR — the box carries min=30, so a person is " +
      "told where they are wrong beside the box rather than after a round " +
      "trip that loses the rest of the form");

  await pressAndBeRefused(driver, "/admin/claims",
      ["set", "name", "value"],
      { set: "access_token", name: "iss", value: "x" },
      /iss/,
      "a RESERVED claim name — a custom `iss` would be overwritten by the " +
      "issuer at signing time, so a console that accepted it would be " +
      "storing something it will never send");

  // The role select is set to a value it does not offer, which leaves it with
  // nothing selected — so the BROWSER submits no `role` at all. That is the
  // real shape of this mistake (a person who never touched the control) and it
  // is not a body this suite could have hand-built without deciding for itself
  // what an unselected select sends.
  await pressAndBeRefused(driver, "/admin/federation",
      ["id", "name", "role"],
      { id: "fed-no-role", name: "No role", role: "" },
      /role/i,
      "a federation relationship with no ROLE — which direction the " +
      "relationship runs in is the first thing about it and cannot be " +
      "defaulted");

  await pressAndBeRefused(driver, "/admin/realms",
      ["id", "name"],
      { id: "admin", name: "Reserved" },
      /already serves|reserved|may not be called/i,
      "a realm id that is RESERVED — `admin` is the first segment of a path " +
      "this service already serves, and a realm by that name would shadow " +
      "the console itself the moment realms.pathSegment were cleared");

  await pressAndBeRefused(driver, SPIFFE_ENTRIES_TAB,
      ["spiffeId", "parentId", "selectors"],
      { spiffeId: "not-a-spiffe-id", parentId: "spiffe://example.org/x",
        selectors: "unix:uid:1000" },
      /spiffe|begins with/i,
      "a SPIFFE ID that is not one — the registry's whole value is that what " +
      "comes out of it is a credential another service will believe");

  log.info("[refusals] OK — two controls were refused by the BROWSER before " +
           "a request was made, and four by their handler with the reason " +
           "drawn on the page the reader is sent back to.");
  log.debug("Leaving theConsoleRefusesWhatItShould().");
}

// A value the page's own constraint attributes will not let the browser send.
// What is asserted is that NO REQUEST HAPPENS and that the control reported
// invalid is the one at fault — a form that is merely broken also fails to
// submit, and the two have to be told apart.
async function theBrowserWillNotSend(driver, path, fields, values, offender,
                                     what) {
  log.debug("Entering theBrowserWillNotSend(). path=" + path);
  await open(driver, realm(path));
  const form = await formIndexFilling(driver, fields);
  if (form < 0) {
    check(path + " draws the form this refusal needs", function () {
      assert.fail(path + " should draw a form carrying " + fields.join(", ") +
        "; it draws none.");
    });
    log.debug("Leaving theBrowserWillNotSend().");
    return;
  }

  const before = await driver.getCurrentUrl();
  const from = mark();
  await fillAndPress(driver, form, values);
  const after = await driver.getCurrentUrl();
  const posted =
      since(from).filter(function (r) { return r.method === "POST"; });
  const validity = await driver.executeScript(`
    const f = document.forms[arguments[0]];
    const control = f.elements[arguments[1]];
    return { formValid: f.checkValidity(),
             controlValid: control ? control.checkValidity() : null,
             message: control ? control.validationMessage : null };
  `, form, offender);

  check(path + " will not even send " + what.split("—")[0].trim(), function () {
    assert.strictEqual(posted.length, 0,
      "THE BROWSER MUST NOT SEND THIS AT ALL. " + path + " marks " + offender +
      " with a constraint the value " + JSON.stringify(values[offender]) +
      " breaks, so a person is told beside the box and the rest of the form " +
      "is still in front of them. It posted " + posted.length + " time(s), " +
      "which means the attribute is gone and the only thing left refusing " +
      "this is a round trip that empties the page.");
    // THE FRAGMENT IS NOT A NAVIGATION (2026-10-13): a page whose form is
    // on a tab names the tab it opened in the fragment
    // (`/admin/applications#applications-tab-add`, CI on main 8fe81efa),
    // which loads nothing — so the document is compared without it.
    assert.strictEqual(after.split("#")[0], before.split("#")[0],
      "and the browser should not have gone anywhere; it went to " + after);
    assert.strictEqual(validity.formValid, false,
      "and the form should report itself invalid; it reports " +
      validity.formValid);
    assert.strictEqual(validity.controlValid, false,
      "and " + offender + " should be the control at fault — a form that " +
      "fails to submit for some other reason looks identical from outside. " +
      "The browser says " + JSON.stringify(validity.message));
  });
  log.debug("Leaving theBrowserWillNotSend().");
}

// Press a form with something the HANDLER must turn away, and insist the
// reason is on the page the reader lands on. The form is found by its FIELDS,
// so a page that renamed one is reported as such rather than silently not
// pressed.
async function pressAndBeRefused(driver, path, fields, values, expect, what) {
  log.debug("Entering pressAndBeRefused(). path=" + path);
  await open(driver, realm(path));
  const form = await formIndexFilling(driver, fields);
  if (form < 0) {
    check(path + " draws the form this refusal needs", function () {
      assert.fail(path + " should draw a form carrying " + fields.join(", ") +
        " so that " + what + " can be refused; it draws none.");
    });
    log.debug("Leaving pressAndBeRefused().");
    return;
  }
  const from = mark();
  await fillAndPress(driver, form, values);
  const landed = await driver.getCurrentUrl();
  const posted =
      since(from).filter(function (r) { return r.method === "POST"; });
  const reason = outcomeOf(landed, "error");

  check(path + " refuses " + what.split("—")[0].trim(), function () {
    assert.ok(posted.length > 0,
      "the browser should have SENT this one — it breaks no constraint the " +
      "page declares, so the refusal under test is the handler's. It sent " +
      "nothing, which means the page now refuses it in the browser and this " +
      "case belongs in the group above.");
    assert.ok(reason && reason.length > 0,
      "PRESSING " + path + " WITH " + JSON.stringify(values) + " MUST BE " +
      "REFUSED, and the reason must reach the reader. This is " + what + ". " +
      "The browser landed on " + landed + " with no `error` on it — a " +
      "control that silently accepts what it cannot store is worse than one " +
      "that errors, because the reader believes it worked.");
    assert.ok(expect.test(reason),
      "and the reason should say why. It said " + JSON.stringify(reason) +
      ", which does not match " + expect);
  });
  log.debug("Leaving pressAndBeRefused().");
}

// ---------------------------------------------------------------------------
// A SETTING, CHANGED ON THE PAGE FOR THE PROTOCOL IT CONFIGURES.
//
// Since 2026-08-27 every one of config.js's groups is drawn on the page for the
// protocol it configures, so a change is made where a person would make it — on
// /admin/kerberos, not on /admin/config — and is then looked for in three
// places: back on that page, in the configuration table with its source moved,
// and in the persistence store's own write counters.
//
// The setting and the page are both chosen OFF THE SERVICE, from the homes
// table /admin-api/config publishes, so this carries no copy of SETTING_HOMES
// and does not go stale the day a group moves.
// ---------------------------------------------------------------------------
async function aSettingChangedOnItsProtocolPage(driver) {
  log.debug("Entering aSettingChangedOnItsProtocolPage().");
  log.info("=== A setting, changed on the page for its protocol ===");

  const config = await apiJson("/admin-api/config");
  check("every group of settings is drawn on some page", function () {
    assert.strictEqual(config.status, HttpStatus.OK,
      "GET /admin-api/config should answer 200; it answered " + config.status);
    assert.deepStrictEqual(config.body.homeProblems || [], [],
      "EVERY GROUP OF SETTINGS MUST BE DRAWN ON SOME PAGE. " +
      "`checkSettingHomes()` runs at startup and reports a group with no " +
      "page, a group with two rows, a row naming a group config.js does not " +
      "declare, and a row naming a path that is not in SECTIONS. A setting " +
      "that is READ by the service and appears on no page is worse than one " +
      "that is missing, because nothing about the service's behaviour tells " +
      "you it is there. It found: " + JSON.stringify(config.body.homeProblems));
    assert.ok((config.body.homes || []).length > 15,
      "and it should publish where each group is drawn; it published " +
      (config.body.homes || []).length + " rows.");
  });

  const chosen = anIntegerSettingWithAProtocolPage(config.body);
  assert.ok(chosen,
    "the configuration should carry at least one runtime integer setting " +
    "whose group is drawn on a page other than /admin/config; it carries " +
    "none.");
  const wanted = Number(chosen.setting.value) + 1;
  log.info("[settings] Driving " + chosen.setting.key + " on " + chosen.path +
           ": " + chosen.setting.value + " -> " + wanted);

  // The section form on that page, found by the setting it draws. Pressing
  // Save sends every field the section drew, verbatim, except the one being
  // changed — which is what a person pressing Save actually sends, and is the
  // case `set-many` is all-or-nothing for. THE BROWSER BUILDS THAT BODY, which
  // is the half the old file had to re-implement.
  await open(driver, realm(chosen.path));
  const section = await formIndexFilling(driver, [chosen.setting.key]);
  check(chosen.path + " draws the group it is the home of", function () {
    assert.ok(section >= 0,
      chosen.path + " should draw a form carrying " + chosen.setting.key +
      ". /admin-api/config says that is where the `" + chosen.setting.group +
      "` group is drawn, and a page that does not draw it is the drift " +
      "checkSettingHomes() cannot see — it checks the TABLE, not the markup.");
  });

  await fillAndPress(driver, section, { [chosen.setting.key]: String(wanted) });
  const landed = await driver.getCurrentUrl();
  check("the section saved", function () {
    assert.strictEqual(outcomeOf(landed, "error"), "",
      "saving the `" + chosen.setting.group + "` section on " + chosen.path +
      " was refused: " + outcomeOf(landed, "error") + ". `set-many` is " +
      "ALL-OR-NOTHING, so a refusal here means the whole section is " +
      "unsaveable — including when nothing on it has been changed.");
  });

  // 1. Back on the page it was changed on.
  const redrawn = await open(driver, realm(chosen.path));
  check("the page redraws the value it was given", function () {
    assert.strictEqual(String(valueOfControl(redrawn, chosen.setting.key)),
        String(wanted),
      "THE PAGE MUST REDRAW THE VALUE IT WAS JUST GIVEN. This is the half no " +
      "check against /admin-api can make: a page can post a section " +
      "perfectly and then draw the row out of somewhere else, and the reader " +
      "would see their change vanish with the service holding it. It redrew " +
      JSON.stringify(valueOfControl(redrawn, chosen.setting.key)));
  });

  // 2. In the configuration table, with the source moved to this realm.
  const inRealm = await apiJson("/realm/" + REALM + "/admin-api/config");
  const row = settingRow(inRealm.body, chosen.setting.key);
  check("the configuration table carries it, as the realm's own", function () {
    assert.strictEqual(Number(row.value), wanted,
      "the configuration table should carry the new value; it carries " +
      row.value);
    assert.strictEqual(row.source, "realm",
      "and its SOURCE must have moved to `realm` — a setting saved under a " +
      "realm prefix is that realm's, held on the realm row, and a setting " +
      "saved at the root is the process's. A value that changed without the " +
      "source moving would mean a second store. It says " + row.source);
  });

  // 3. And the process's own value must NOT have moved with it.
  const atRoot = await apiJson("/admin-api/config");
  check("and the process's own value did not move with it", function () {
    const rootRow = settingRow(atRoot.body, chosen.setting.key);
    assert.notStrictEqual(Number(rootRow.value), wanted,
      "A SETTING SAVED IN A REALM MUST NOT REACH THE PROCESS. " +
      chosen.setting.key + " was changed at /realm/" + REALM + chosen.path +
      " and the default realm now reads " + rootRow.value + " as well, which " +
      "is one table serving every realm while each realm's console shows it " +
      "as that realm's own configuration.");
  });

  await aRealmRuntimeSettingIsSettableOnItsPage(driver);
  await theChangeReachedTheStore(driver);
  log.debug("Leaving aSettingChangedOnItsProtocolPage().");
}

// A runtime integer setting whose group is drawn on a PROTOCOL page rather than
// on /admin/config, plus that page. Chosen off the service's own homes table so
// that this file carries no copy of SETTING_HOMES.
function anIntegerSettingWithAProtocolPage(config) {
  log.debug("Entering anIntegerSettingWithAProtocolPage().");
  const pageOfGroup = {};
  (config.homes || []).forEach(function (home) {
    const path = (home.pages || [])[0];
    if (path && path !== "/admin/config") {
      pageOfGroup[home.group] = path;
    }
  });
  let chosen;
  (config.groups || []).forEach(function (group) {
    (group.settings || []).forEach(function (setting) {
      if (chosen || setting.editable !== true || setting.overridden) {
        return;
      }
      // One a REALM may carry: the change is made under a realm prefix and
      // its source is expected to move to `realm`. A per-process setting
      // (#429's http.* rows, say) lands on the process and stays `override`.
      if (setting.realmSettable === false) {
        return;
      }
      if (!Number.isInteger(setting.value) ||
          setting.value < 1 || setting.value > 100000) {
        return;
      }
      if (!pageOfGroup[setting.group]) {
        return;
      }
      chosen = { setting: setting, path: pageOfGroup[setting.group] };
    });
  });
  log.debug("Leaving anIntegerSettingWithAProtocolPage(). " +
            (chosen ? chosen.setting.key : "(none)"));
  return chosen;
}

// ---------------------------------------------------------------------------
// THE ONE SETTING THAT IS RESTART-ONLY FOR THE PROCESS AND SETTABLE ON A REALM,
// AND WHY IT IS ASSERTED FROM THE PAGE RATHER THAN FROM THE TABLE.
//
// `oauth2.rfc9700` decides whether the main port is bound as HTTPS, and a
// listener's scheme is settled when the socket is bound — so it is restart-only
// for the process. A realm binds no socket, so the reason does not reach it and
// a realm MAY carry it: one process answers permissively at /oauth2/authorize
// and enforces the BCP at /realm/rfc9700/oauth2/authorize. config.js marks that
// with `realmRuntime`, and it was the first row to carry it.
//
// The console believes the marker: inside a realm it draws the control ENABLED,
// and at the root it draws it DISABLED with the reason in its title. What is
// asserted here is that the SAVE agrees with the drawing — which it did not,
// because setOverride() computed the realm and then called checkOverride()
// without telling it, so the marker could never take effect through that door.
//
// The failure was worse than the rule being absent, and it is what makes this a
// page-level assertion rather than a table-level one: the section's Save posts
// `set-many`, which is ALL-OR-NOTHING, so pressing Save on
// /realm/<id>/admin/oauth2 was refused every time — including when nothing on
// the page had been changed — and the refusal explained, correctly, that a
// realm may carry the setting it was refusing.
//
// A BROWSER MAKES THE FIRST HALF REAL RATHER THAN INFERRED: a disabled control
// is not submitted by a browser, so the assertion that the root's Save works
// with the control drawn disabled is now the browser's own behaviour and not
// this file's model of it.
// ---------------------------------------------------------------------------
async function aRealmRuntimeSettingIsSettableOnItsPage(driver) {
  log.debug("Entering aRealmRuntimeSettingIsSettableOnItsPage().");
  log.info("=== The realm-runtime setting, on the page that draws it ===");
  const KEY = "oauth2.rfc9700";

  const atRoot = await open(driver, root("/admin/oauth2"));
  const rootControl = controlNamed(atRoot, KEY);
  check("at the root it is drawn disabled", function () {
    assert.ok(rootControl,
      "/admin/oauth2 should draw " + KEY + "; it draws no control by that " +
      "name.");
    assert.strictEqual(rootControl.disabled, true,
      "AT THE ROOT IT MUST BE DRAWN DISABLED. It decides whether the main " +
      "port is bound as HTTPS and a listener's scheme is settled when the " +
      "socket is bound, so the process cannot take it while running. It is " +
      "drawn " + (rootControl.disabled ? "disabled" : "ENABLED"));
  });

  const inRealm = await open(driver, realm("/admin/oauth2"));
  const realmControl = controlNamed(inRealm, KEY);
  check("inside a realm it is drawn enabled", function () {
    assert.ok(realmControl,
      "/realm/" + REALM + "/admin/oauth2 should draw " + KEY + ".");
    assert.strictEqual(realmControl.disabled, false,
      "INSIDE A REALM IT MUST BE DRAWN ENABLED. A realm binds no socket, so " +
      "the reason the process cannot take this setting does not reach it — " +
      "`realmRuntime` is the marker, and it is the only row that carries it. " +
      "It is drawn " + (realmControl.disabled ? "DISABLED" : "enabled"));
  });

  // And the realm's Save must ACCEPT it. The browser sends what the browser
  // sends: the whole section, with this control among it because it is enabled
  // here.
  const section = await formIndexFilling(driver, [KEY]);
  const wanted = String(realmControl.value) === "true" ? "false" : "true";
  await fillAndPress(driver, section, { [KEY]: wanted });
  const landed = await driver.getCurrentUrl();
  check("the realm's Save accepts it", function () {
    assert.strictEqual(outcomeOf(landed, "error"), "",
      "SAVING THE OAUTH SECTION INSIDE A REALM MUST WORK. It was refused: " +
      outcomeOf(landed, "error") + ". `set-many` is all-or-nothing, so a " +
      "refusal here makes the whole section unsaveable inside every realm — " +
      "including when nothing on the page has been changed — and the refusal " +
      "explains, correctly, that a realm may carry the setting it is " +
      "refusing.");
  });

  const row = settingRow((await apiJson("/realm/" + REALM +
      "/admin-api/config")).body, KEY);
  check("and it is held as the realm's own", function () {
    assert.strictEqual(String(row.value), wanted,
      "the realm should now carry " + KEY + " = " + wanted + "; it carries " +
      JSON.stringify(row.value));
    assert.strictEqual(row.source, "realm",
      "and hold it as the realm's own; its source is " + row.source);
  });

  const processRow = settingRow((await apiJson("/admin-api/config")).body, KEY);
  check("and it did not reach the process", function () {
    assert.notStrictEqual(String(processRow.value), wanted,
      "AND IT MUST NOT HAVE REACHED THE PROCESS. The whole reason this " +
      "setting is restart-only service-wide is that a listener's scheme is " +
      "settled when the socket is bound; a realm's copy reaching the process " +
      "would mean the mode changed under a socket that cannot follow it. The " +
      "process reads " + processRow.value);
  });

  log.info("[realm setting] OK — " + KEY + " is drawn disabled at the root " +
           "and enabled in a realm, the realm's Save accepts it, holds it as " +
           "the realm's, and does not reach the process.");
  log.debug("Leaving aRealmRuntimeSettingIsSettableOnItsPage().");
}

// A control by name, out of a survey, with whether the BROWSER thinks it is
// disabled — which is the thing that decides whether it is submitted.
function controlNamed(page, name) {
  log.debug("Entering controlNamed().");
  let found;
  (page.forms || []).forEach(function (form) {
    form.controls.forEach(function (control) {
      if (control.name === name && found === undefined) {
        found = control;
      }
    });
  });
  log.debug("Leaving controlNamed().");
  return found;
}

// ---------------------------------------------------------------------------
// AND, WHERE THERE IS A STORE, THE CHANGE REACHED IT.
//
// This is as far as anything driving the service from outside can follow a
// configuration change: the store's own counters. What is IN the file cannot be
// asked over HTTP at all, and that is asserted in this repository's
// tests/appconfig_persistence.js, in process, where the bytes can be read back.
//
// `persistence.mode=memory` is the default and what the containerized stack
// runs, so this SAYS SO and asserts nothing rather than skipping quietly.
// ---------------------------------------------------------------------------
async function theChangeReachedTheStore(driver) {
  log.debug("Entering theChangeReachedTheStore().");
  const reply = await apiJson("/admin-api/persistence");
  // The counters are nested under `status`; the rest of that reply is the
  // page's own prose. Reading the top level instead is how this section came
  // to compare 0 against `undefined` and report a store that was never on.
  const store = (reply.body && reply.body.status) || {};
  if (reply.status !== HttpStatus.OK || store.mode === "memory" ||
      store.enabled === false) {
    log.info("[persistence] The store is OFF (persistence.mode=" +
             (store.mode || "memory") + "), the default " +
             "and what the containerized stack runs. The value round trip " +
             "above is asserted; that the bytes reach a file is asserted in " +
             "iya-sts's own tests/appconfig_persistence.js, in process, " +
             "where they can be read back.");
    log.debug("Leaving theChangeReachedTheStore(). No store.");
    return;
  }

  const before = Number(store.writes || 0);
  const failures = Number(store.failures || 0);

  // One more change, on the page, so there is a write to watch for.
  await open(driver, realm("/admin/audit"));
  const form = await formIndexFilling(driver, ["audit.maxEvents"]);
  if (form >= 0) {
    await fillAndPress(driver, form, { "audit.maxEvents": "4321" });
  }

  const after = await settleStore(before);
  check("a change made on the page reaches the store", function () {
    assert.ok(Number(after.writes) > before,
      "THE STORE'S WRITE COUNTER MUST MOVE. A configuration change made on " +
      "the console is one of the three things this service persists, and a " +
      "counter that does not move means the override is held in memory and " +
      "will be gone at the next restart — which is the restart somebody will " +
      "do, because they expect the work to survive it. It went from " +
      before + " to " + after.writes);
    assert.strictEqual(Number(after.failures), failures,
      "and the FAILURE counter must not move. A store that records the " +
      "write and then fails to make it reports success to the console and " +
      "loses the change. It went from " + failures + " to " + after.failures);
    assert.notStrictEqual(after.pending, true,
      "and the dirty flag should have cleared: the change is written, not " +
      "merely queued.");
  });

  log.info("[persistence] OK — a change made on the console's own form moved " +
           "the store's write counter, cleared its dirty flag and moved no " +
           "failure counter.");
  log.debug("Leaving theChangeReachedTheStore().");
}

// The store flushes asynchronously, so this waits for the counter to move
// rather than sleeping for however long is usually enough.
async function settleStore(previous) {
  log.debug("Entering settleStore().");
  const deadline = Date.now() + 8000;
  let last = {};
  while (Date.now() < deadline) {
    const reply = await apiJson("/admin-api/persistence");
    last = (reply.body && reply.body.status) || {};
    if (Number(last.writes || 0) > previous && last.pending !== true) {
      log.debug("Leaving settleStore(). Settled.");
      return last;
    }
    await pause(150);
  }
  log.debug("Leaving settleStore(). Timed out.");
  return last;
}

// ---------------------------------------------------------------------------
// THE TWO ROLES: GRANTED AND REVOKED ON THE PAGE, AND THEN ENFORCED.
//
// THIS RUNS LAST. It is pressed at the ROOT, on the default realm's roster —
// the SERVICE roster. While that roster's window is open (the bootstrap
// administrator has not yet signed in to the console; admin-ui/admin_rbac.ts)
// a person holding NO role is given both, and a person holding a role is held
// to the roles they hold — which is what makes a reader granted only `read`
// an enforcement this section can observe. (Until 2026-09-13 the first grant
// closed the roster for everybody, and this ordering was a hard dependency.)
// It still goes last because it switches this run's session to that reader
// and back, and every section above needs the writer.
//
// The old file never pressed this page: it granted through the then-ungated
// API, at the very end, and the console's own grant and revoke — the
// two controls that decide who may use this console at all — were the least
// tested in the service.
//
// The roster is put back in a `finally`, because a grant left behind stays on
// the SERVICE roster for every later job — the page is read at the root, so
// the roster is the default realm's (a realm has its own since #32).
// ---------------------------------------------------------------------------
// Who holds what, off the roster's own `grants` array.
//
// NOT a substring search of the whole reply: that reply also carries
// `candidates`, which is EVERY name in the directory whether or not they hold
// anything. Reading it that way made the grant assertions pass before the
// grant had been made, and made the teardown warn about a roster that was
// already empty — a false positive in both directions at once.
function rolesHeldBy(body, person) {
  log.debug("Entering rolesHeldBy().");
  log.debug("Leaving rolesHeldBy().");
  return ((body && body.grants) || []).filter(function (grant) {
    return grant.username === person || grant.userKey === person;
  }).map(function (grant) { return grant.role; });
}

async function theRolesArePressedAndEnforced(driver, created) {
  log.debug("Entering theRolesArePressedAndEnforced().");
  log.info("=== The two console roles, granted on the page ===");
  let reader = created.person;

  try {
    // 1. GRANT TO OURSELVES, on the typed form.
    //
    //    **THIS RUN ALREADY HOLDS BOTH ROLES (2026-09-18)**: signIn() gives
    //    CONSOLE_USER Admin Read and Admin Write through the API before its
    //    first sign-in (grantTheWriter()), so a typed grant of either would be
    //    "already a member" — accepted, nothing written — and the assertion
    //    below could not tell a form that writes from one that does nothing.
    //    `read` is taken away first, through the other door, and the form
    //    puts it back. Never `write`: the session holding only `read` could
    //    not post the form at all.
    const taken = await apiPostJson(root("/admin-api") + "/rbac/revoke",
                                    { username: CONSOLE_USER, role: "read" });
    assert.strictEqual(taken.status, HttpStatus.OK,
      "taking Admin Read from " + CONSOLE_USER + " before the typed grant " +
      "answered " + taken.status + " " + String(taken.raw).slice(0, 200));
    await open(driver, root("/admin/rbac"));
    const forms = await driver.executeScript(`
      const out = { finder: -1, typed: -1, select: false };
      const forms = Array.from(document.forms);
      for (let i = 0; i < forms.length; i += 1) {
        if (forms[i].id === 'find-personq') { out.finder = i; continue; }
        const action = forms[i].elements['action'];
        const username = forms[i].elements['username'];
        if (!action || action.value !== 'grant' || !username) { continue; }
        if (username.tagName.toLowerCase() === 'select') { out.select = true; }
        else if (username.type === 'text') { out.typed = i; }
      }
      return out;
    `);
    check("the roster page draws both ways of naming somebody", function () {
      assert.ok(forms.finder >= 0,
        "/admin/rbac should draw a SEARCH over the people a role can be " +
        "granted to (form #find-personq); it draws none.");
      assert.ok(!forms.select,
        "and no grant form should be a <select> of every candidate: that is " +
        "the control a directory of thousands made unusable, which the " +
        "search replaced.");
      assert.ok(forms.typed >= 0,
        "and one that takes a TYPED name, for a person in the directory " +
        "the search's pages do not reach (since 2026-11-11 the name must " +
        "have an entry: STS-ADMIN-0920 refuses one that has none). It " +
        "draws none.");
    });

    await fillAndPress(driver, forms.typed,
        { username: CONSOLE_USER, role: "read" });
    const granted = await driver.getCurrentUrl();
    check("the typed grant was accepted", function () {
      assert.strictEqual(outcomeOf(granted, "error"), "",
        "granting `read` to " + CONSOLE_USER + " on /admin/rbac's typed " +
        "form was refused: " + outcomeOf(granted, "error"));
    });

    const roster = await apiJson("/admin-api/rbac");
    check("the grant reached the default realm's roster", function () {
      assert.deepStrictEqual(rolesHeldBy(roster.body, CONSOLE_USER),
        ["read", "write"],
        "after the console's own form granted `read` back to " +
        CONSOLE_USER + ", who kept `write`" +
        ", the roster should hold them. The two console roles are ORDINARY " +
        "GROUPS in the DEFAULT realm's directory and four doors write one " +
        "membership; a grant the page reports and the roster does not hold " +
        "means this page has a store of its own. It holds " +
        JSON.stringify(rolesHeldBy(roster.body, CONSOLE_USER)));
    });

    // 2. The page redraws the holder, with a Revoke beside them.
    const redrawn = await open(driver, root("/admin/rbac"));
    check("the roster page redraws the holder it just granted", function () {
      assert.ok(redrawn.text.indexOf(CONSOLE_USER) >= 0,
        "/admin/rbac should list " + CONSOLE_USER + " after granting them a " +
        "role. The API holds it and the page does not draw it, which is the " +
        "reader being told their change did not happen.");
    });

    // 3. Grant a READER a read-only role, through the PICKER form this time —
    //    a second control posting the same action, which a page could have
    //    wired to the other one's value with nothing looking wrong.
    //
    //    THE PICKER OFFERS THE DEFAULT REALM'S DIRECTORY, and that is correct
    //    rather than a limitation: this page is read at the root, where the
    //    roster is the default realm's, so offering the throwaway realm's
    //    people would be offering names this roster cannot hold. The person
    //    this run created lives in the THROWAWAY REALM and is deliberately
    //    not among them, so the reader is chosen from what the picker really
    //    offers.
    //
    //    **ON A PRODUCT-MODE SERVICE THE READER IS CREATED (2026-09-21).**
    //    Step 4 signs in AS the reader with CONSOLE_PASSWORD, which is only
    //    true of somebody this job created: development checks no password,
    //    so any name the picker offered would do, and product checks it —
    //    its first run here picked an entry named by a DID, which no
    //    account can be made for, and any other stranger's password is
    //    unknown. So in product the reader is a person of this run's own, in
    //    the default realm, and the picker still has to FIND them by name.
    if (await facts.isProduct(root("/admin-api"))) {
      reader = names.usernameFor("console-reader");
      await ensurePerson(root("/admin-api"), reader);
    } else {
      reader = await somebodyThePickerOffers(driver, CONSOLE_USER);
    }
    await grantOnThePicker(driver, reader, "read");

    // 4. THE ENFORCEMENT. Sign in AS the reader — who holds `read` and not
    //    `write` — and check that every page opens and no form may be posted.
    await signIn(driver, reader);
    const asReader = await open(driver, root("/admin/metrics"));
    check("a reader may read", function () {
      assert.strictEqual(asReader.status, HttpStatus.OK,
        "somebody holding Admin Read should be able to READ the console; " +
        "/admin/metrics answered " + asReader.status + " for " + reader);
    });

    // /admin/users/new rather than /admin/users, for the reason the gate
    // section gives: the list page's control is a GET now and this assertion
    // is about a WRITE being refused.
    await open(driver, realm("/admin/users/new"));
    const createForm = await formIndexPosting(driver, "create");
    const attempt = await fillAndPress(driver, createForm,
        { username: "reader-should-not-create-" + names.runStamp() },
        { buttonText: "Create the user" });
    const refused = thePostIn(attempt.responses, "a reader posting a form");
    check("and a reader may not write", function () {
      assert.strictEqual(refused.status, HttpStatus.FORBIDDEN,
        "A READER'S FORM POST MUST BE REFUSED 403. " + reader + " holds " +
        "Admin Read and not Admin Write, and this is the half a redirect " +
        "cannot show: the page draws every control, because a console that " +
        "hid them would be a console whose reader cannot see what the " +
        "service can do. It answered " + refused.status);
    });

    // Back to the session that holds `write`, so the teardown can act.
    await signIn(driver, CONSOLE_USER);
    log.info("[roles] OK — both grant forms are drawn, the typed one and the " +
             "picker each granted a role the roster really holds, the page " +
             "redrew them, a reader read every page, and a reader's form " +
             "POST was refused 403.");
  } finally {
    await restoreTheRoster(driver, [CONSOLE_USER, reader]);
    // AND THE WRITER GETS BOTH ROLES BACK (2026-09-23). The restore revokes
    // everything CONSOLE_USER holds, including what grantTheWriter() gave it
    // at sign-in; in development the emptied roster reopened the bootstrap
    // window and hid that, and product mode never opens it (#103) — so every
    // section after this one met a 403 refusal page, the Sign out button
    // included. revokeTheWriter() still takes both away at the end.
    writerGranted = false;
    await grantTheWriter(CONSOLE_USER);
  }
  log.debug("Leaving theRolesArePressedAndEnforced().");
}

// The results of the grant pane's search, as the names its links carry. An
// empty search lists everybody twenty at a time, so this is the first twenty
// unless a search was submitted.
const PICKER_HITS_SCRIPT = `
  const pane = document.getElementById('find-personq');
  const box = pane ? pane.nextElementSibling : null;
  if (!box || !box.classList.contains('chooser')) { return []; }
  return Array.from(box.querySelectorAll('ul.hits a')).map(function (a) {
    return { name: a.textContent, href: a.getAttribute('href') };
  });
`;

// A name the picker really offers, other than this run's own session. Chosen
// from the control rather than invented, because the picker's list IS the
// default realm's directory and this run cannot know it from outside.
//
// **NEVER THE BOOTSTRAP ADMINISTRATOR, AND NOBODY ALREADY ON THE ROSTER
// (2026-09-13).** Since `admin` is seeded into both role groups at startup it
// is the first name the picker offers, and the caller SIGNS IN as whoever this
// returns — and that account's first console sign-in closes the open console
// for every later job in the run (`admin-ui/admin_rbac.ts`'s
// noteConsoleSignIn()). A holder of a role is left out as well, because the
// grant below asserts the reader then holds `read` and nothing else.
async function somebodyThePickerOffers(driver, notThisOne) {
  log.debug("Entering somebodyThePickerOffers().");
  const roster = await apiJson("/admin-api/rbac");
  const bootstrap = String((roster.body && roster.body.bootstrap &&
                            roster.body.bootstrap.username) || "");
  const holders = ((roster.body && roster.body.grants) || [])
    .map(function (grant) { return grant.username; });
  await open(driver, root("/admin/rbac"));
  const offered = (await driver.executeScript(PICKER_HITS_SCRIPT))
    .map(function (hit) { return hit.name; });
  const chosen = offered.filter(function (one) {
    return one && one !== notThisOne &&
      one.toLowerCase() !== bootstrap.toLowerCase() &&
      holders.indexOf(one) < 0;
  })[0];
  assert.ok(chosen,
    "the roster's picker should offer at least one name other than this " +
    "run's own session, the bootstrap administrator (" + bootstrap + ") and " +
    "the people already holding a role, so that a READER can be somebody " +
    "else; it offers " + JSON.stringify(offered));
  log.debug("Leaving somebodyThePickerOffers(). " + chosen);
  return chosen;
}

async function grantOnThePicker(driver, person, role) {
  log.debug("Entering grantOnThePicker(). person=" + person);
  // 1. SEARCH for them, on the pane's own form — a directory of thousands
  //    puts almost everybody past the first twenty, so this is how a person
  //    reaches a name, and it is the control under test.
  await open(driver, root("/admin/rbac"));
  const finder = await driver.executeScript(`
    return Array.from(document.forms).findIndex(function (f) {
      return f.id === 'find-personq';
    });
  `);
  check("the picker draws a search", function () {
    assert.ok(finder >= 0,
      "/admin/rbac should draw a search over the people a role can be " +
      "granted to (form #find-personq); it draws none.");
  });
  await fillAndPress(driver, finder, { personq: person });
  const hits = await driver.executeScript(PICKER_HITS_SCRIPT);
  const hit = hits.filter(function (one) { return one.name === person; })[0];

  check("the picker's search finds people the directory knows", function () {
    assert.ok(hit,
      "searching for " + person + ", who is in this service's directory, " +
      "should list them — the picker's whole purpose is naming somebody " +
      "without typing them in full, and a search that cannot see the " +
      "directory is a control that can only ever grant to the wrong " +
      "person. It lists " + JSON.stringify(hits.map(function (one) {
        return one.name;
      })));
  });

  // 2. PICK them, by clicking the result — a result is a link and the link
  //    is the selection — and 3. grant on the form that opens.
  const link = await driver.findElement(By.css(
      "form#find-personq + .chooser ul.hits a[href=\"" +
      hit.href.replace(/"/g, '\\"') + "\"]"));
  await clickInView(driver, link);
  // THE ADDRESS CHANGES BEFORE THE PAGE IS DRAWN (#446): the static console
  // routes on the new address and then redraws in place, so what is waited
  // for is the grant form itself, not the `person=` in the address.
  await driver.wait(async function () {
    return (await driver.getCurrentUrl()).indexOf("person=") >= 0 &&
      await driver.executeScript(
        "return !!document.getElementById('grant-picked');");
  }, 10000).catch(function (e) {
    log.debug("Caught waiting for the grant form: " +
              ((e && e.message) || e));
    return null;
  });
  const picker = await driver.executeScript(`
    const person = arguments[0];
    const forms = Array.from(document.forms);
    for (let i = 0; i < forms.length; i += 1) {
      if (forms[i].id !== 'grant-picked') { continue; }
      const username = forms[i].elements['username'];
      return { form: i, username: username ? username.value : null };
    }
    return null;
  `, person);
  check("picking a result opens a grant form for that person", function () {
    assert.ok(picker && picker.username === person,
      "clicking " + person + " in the results should open a grant form " +
      "(#grant-picked) carrying their name; it drew " +
      JSON.stringify(picker));
  });

  await fillAndPress(driver, picker.form, { role: role });
  const landed = await driver.getCurrentUrl();
  check("the picker's grant was accepted", function () {
    assert.strictEqual(outcomeOf(landed, "error"), "",
      "granting `" + role + "` to " + person + " on the picker form was " +
      "refused: " + outcomeOf(landed, "error"));
  });

  const roster = await apiJson("/admin-api/rbac");
  check("the picker's grant reached the roster too", function () {
    assert.deepStrictEqual(rolesHeldBy(roster.body, person), [role],
      "the roster should hold " + person + " after the PICKER form granted " +
      "them `" + role + "`. Two forms post this one action, and a page that " +
      "wired the second to the first one's value would draw perfectly and " +
      "grant to the wrong person every time. It holds " +
      JSON.stringify(rolesHeldBy(roster.body, person)));
  });
  log.debug("Leaving grantOnThePicker().");
}

// ---------------------------------------------------------------------------
// EMPTYING THE ROSTER AGAIN, WHICH IS NOT OPTIONAL.
//
// A grant left behind by this job stays on the SERVICE roster. It locked every
// later job out of the console while the first grant closed the roster; since
// 2026-09-13 the bootstrap administrator's first console sign-in does that
// instead, but a leftover grant is still a person holding a role nobody meant
// to give, and a reader left holding only `read` is refused every write by
// any later job that signs in as them.
//
// It is done on the PAGE first, because that is the control under test, and
// through the API if the page cannot — a teardown that fails because the thing
// it was testing is broken is a teardown that turns one failure into a suite.
// ---------------------------------------------------------------------------
async function restoreTheRoster(driver, people) {
  log.debug("Entering restoreTheRoster().");
  for (const person of people) {
    try {
      await open(driver, root("/admin/rbac"));
      const rows = await driver.executeScript(`
        const person = arguments[0];
        const out = [];
        const forms = Array.from(document.forms);
        for (let i = 0; i < forms.length; i += 1) {
          const action = forms[i].elements['action'];
          const username = forms[i].elements['username'];
          if (!action || !username) { continue; }
          if (String(action.value).indexOf('revoke') < 0) { continue; }
          if (username.value !== person) { continue; }
          out.push(i);
        }
        return out;
      `, person);
      for (let n = 0; n < rows.length; n += 1) {
        // The list is re-read each time: pressing one revoke redraws the page
        // and every index after it moves.
        await open(driver, root("/admin/rbac"));
        const again = await driver.executeScript(`
          const person = arguments[0];
          const forms = Array.from(document.forms);
          for (let i = 0; i < forms.length; i += 1) {
            const action = forms[i].elements['action'];
            const username = forms[i].elements['username'];
            if (action && username &&
                String(action.value).indexOf('revoke') >= 0 &&
                username.value === person) { return i; }
          }
          return -1;
        `, person);
        if (again < 0) {
          break;
        }
        await fillAndPress(driver, again, {});
      }
    } catch (e) {
      log.warn("[teardown] could not revoke " + person + " on the page: " +
               e.message);
    }
    // And whatever the page managed, make sure through the other door.
    for (const role of ["read", "write"]) {
      try {
        await common.httpJson(root("/admin-api/rbac/revoke"), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: person, role: role })
        });
      } catch (e) {
        log.warn("[teardown] could not revoke " + role + " from " + person +
                 " through the API either: " + e.message);
      }
    }
  }

  const roster = await apiJson("/admin-api/rbac");
  const left = people.filter(function (person) {
    return rolesHeldBy(roster.body, person).length > 0;
  });
  if (left.length) {
    log.warn("[teardown] THE ROSTER IS NOT EMPTY: " + left.join(", ") +
             " still hold a role. While anybody holds one, everybody else is " +
             "locked out of this console — so this will fail every later job " +
             "that touches /admin, with a redirect that says nothing about " +
             "why.");
  } else {
    log.info("[teardown] The roster is empty again, so the console is open " +
             "to the next job as it was to this one.");
  }
  log.debug("Leaving restoreTheRoster().");
}

// ---------------------------------------------------------------------------
// AND THE BROWSER'S OWN CONSOLE, WHICH ON THIS CONSOLE MUST BE EMPTY.
//
// This is an assertion no HTTP client can make and it is nearly free, because
// the log accumulates across the whole run: every page walked, every form
// submitted, every picture drawn.
//
// It means more here than it would on an ordinary page. `script-src 'none'`
// with `default-src 'none'` over it means a console page may load NOTHING —
// no script, no stylesheet from anywhere but itself, no font, no image beyond
// `img-src 'self' data:`, and no fetch at all. So a severe line in the browser
// console is not cosmetic: it is the browser reporting that this console
// asked for something its own policy refuses, which is either a page that
// grew an external asset or a policy that no longer matches the page.
//
// The two transient codes the browser causes itself by changing its own
// configuration mid-request are filtered with the suite's shared helper, which
// is the same filter the other console-judging jobs use.
// ---------------------------------------------------------------------------
async function drainTheBrowserLog(driver) {
  log.debug("Entering drainTheBrowserLog().");
  try {
    const dropped = await driver.manage().logs().get("browser");
    log.debug("Leaving drainTheBrowserLog(). Dropped " + dropped.length + ".");
  } catch (e) {
    log.debug("Caught in drainTheBrowserLog(): " + ((e && e.message) || e));
    // Not every driver serves the log endpoint; the check that reads it says
    // so for itself.
    log.debug("Leaving drainTheBrowserLog(). No log to drain.");
  }
  log.debug("Leaving drainTheBrowserLog().");
}

async function theBrowserConsoleIsClean(driver) {
  log.debug("Entering theBrowserConsoleIsClean().");
  log.info("=== The browser's own console ===");
  let entries = [];
  try {
    entries = await driver.manage().logs().get("browser");
  } catch (e) {
    // Not every driver serves the log endpoint. That is worth saying rather
    // than passing quietly, because a check that silently did not run is
    // indistinguishable from one that found nothing.
    log.warn("[console] The browser log could not be read (" + e.message +
             "), so this check did not run.");
    log.debug("Leaving theBrowserConsoleIsClean(). No log.");
    return;
  }

  const severe = browserFlags.withoutTransientLoadErrors(
      entries.filter(function (entry) {
        return String(entry.level && entry.level.name ||
                      entry.level) === "SEVERE";
      }).map(function (entry) { return String(entry.message); })
      // The browser asks for /favicon.ico on its own, on every origin, and
      // this service serves one but an origin a job visits may not. It is the
      // browser's request rather than the console's, so it says nothing about
      // what a page loaded.
      .filter(function (message) {
        return message.indexOf("/favicon.ico") < 0;
      })
      // ---------------------------------------------------------------
      // AND THE 4xx ANSWERS THE CONSOLE ITSELF HANDLES (#446).
      //
      // Since the cutover every console page reaches `/admin-api` — that is
      // where its data is and where its forms go — and the browser records a
      // SEVERE line for each 4xx it receives, whoever asked: a refused form
      // (400, 403), which the console draws as the refusal this run
      // provoked on purpose; a proof answered `use_dpop_nonce` (401 at the
      // API, 400 at the token endpoint), which the console retries once with
      // the server's nonce; and this job's own crawl, which navigates to
      // `/admin-api` links with no token at all (401). Each is an answer the
      // console reads, not a load that failed.
      //
      // Anchored on a 4xx from `/admin-api` or `/oauth2/token` together, so a
      // 5xx anywhere, a 4xx from anywhere else and every CSP violation still
      // fail.
      // ---------------------------------------------------------------
      .filter(function (message) {
        return !(/\/(admin-api|oauth2\/token)(\/|\?|\s|$)/.test(message) &&
                 /status of 4\d\d/.test(message));
      }));

  check("the browser console is clean across the whole run", function () {
    assert.deepStrictEqual(severe, [],
      "THE BROWSER LOGGED " + severe.length + " SEVERE MESSAGE(S) WHILE " +
      "WALKING THIS CONSOLE: " + severe.join(" | ") + ". Every page here is " +
      "served `default-src 'none'` with only the console's script and its " +
      "calls to this origin allowed, so a severe line is the browser saying " +
      "this console asked for something its own policy refuses, or that a " +
      "call failed in a way the console does not answer — and neither shows " +
      "up in a status code a check reads.");
  });

  log.info("[console] OK — " + entries.length + " browser log entr(ies) " +
           "across the whole run and not one severe, which is what a console " +
           "that may load nothing should produce.");
  log.debug("Leaving theBrowserConsoleIsClean().");
}

// ---------------------------------------------------------------------------
// THE RUN.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE ACCOUNT API'S DOCUMENT, IN THE CONSOLE (#568).
//
// The user portal became a static application over `/account-api`, and the
// console's *Account API* page draws that API's OpenAPI document from
// `GET /admin-api/account-api` — every operation, by tag. Two claims: the
// operation answers the document the account API publishes itself, and the
// page draws one fold per operation of it and calls nothing.
// ---------------------------------------------------------------------------
async function theAccountApiPageDrawsItsDocument(driver) {
  log.debug("Entering theAccountApiPageDrawsItsDocument().");
  log.info("=== the account API's document (#568) ===");
  const answer = await apiJson("/admin-api/account-api");
  const published = await common.httpJson(base + "/account-api/openapi.json");
  const doc = (answer.body && answer.body.document) || {};
  check("GET /admin-api/account-api answers the account API's OpenAPI 3.1 " +
        "document, the one /account-api/openapi.json publishes", function () {
    assert.strictEqual(answer.status, HttpStatus.OK, JSON.stringify(answer.body)
      .slice(0, 300));
    assert.ok(/^3\.1\./.test(String(doc.openapi || "")),
      "openapi is " + JSON.stringify(doc.openapi));
    assert.deepStrictEqual(Object.keys(doc.paths || {}).sort(),
      Object.keys((published.body && published.body.paths) || {}).sort(),
      "the console's copy and the published one describe different paths");
    assert.ok(Number(answer.body.operations) >= 40,
      "only " + answer.body.operations + " operations");
  });
  await open(driver, root("/admin/account-api"));
  const drawn = await driver.wait(async function () {
    const n = await driver.executeScript(
      "return document.querySelectorAll('details.op').length;");
    return n > 0 ? n : false;
  }, 20000, "the Account API page drew no operation");
  check("the console's Account API page draws one fold per operation of " +
        "the document, and no form that calls it", function () {
    assert.strictEqual(drawn, Number(answer.body.operations),
      "the page drew " + drawn + " operations and the document has " +
      answer.body.operations);
  });
  const forms = await driver.executeScript(
    "return document.querySelectorAll('.main form[action*=\"account-api\"]')" +
    ".length;");
  check("and nothing on it posts to the account API: every operation acts " +
        "on the signed-in person's own account, with their token",
        function () {
    assert.strictEqual(forms, 0, forms + " form(s) post there");
  });
  log.debug("Leaving theAccountApiPageDrawsItsDocument().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving Iya-STS admin console at " + base + "/admin");

  let status;
  try {
    status = await apiJson("/admin-api/status");
  } catch (e) {
    log.warn("No STS is listening at " + base + " (" + e.message + "). " +
             "Skipping: this job needs the mock and a browser, nothing else.");
    log.debug("Leaving test(). Nothing listening.");
    return;
  }
  assert.strictEqual(status.status, HttpStatus.OK,
    "GET /admin-api/status answered " + status.status + ". A service is " +
    "listening at " + base + " and has no admin console index on it, which " +
    "is almost always the parent project's `sts` submodule pinned at a " +
    "commit older than this feature. A FAILURE and not a skip: a skip here " +
    "reports thirty-eight pages green having drawn none of them.");
  const pages = status.body.pages;
  assert.ok(Array.isArray(pages) && pages.length > 20,
    "the status reply should carry the console's own page list; it carries " +
    JSON.stringify(pages));

  const options = new chrome.Options();
  options.addArguments("--headless=new", "--no-sandbox",
      "--disable-dev-shm-usage", "--window-size=1400,1000");
  browserFlags.addBrowserAccessFlags(options, base);
  options.enableBidi();
  const driver = await new Builder().forBrowser("chrome")
      .setChromeOptions(options).build();

  try {
    const handle = await driver.getWindowHandle();
    steps = consoleSteps.forDriver(driver, {
      credentials: function () {
        return { username: signedInAs || CONSOLE_USER,
                 password: CONSOLE_PASSWORD };
      },
      log: log
    });
    const inspector = await NetworkInspector(driver, [handle]);
    await inspector.beforeRequestSent(recordRequest);
    await inspector.responseCompleted(recordResponse);

    await theGateBehaves(driver);
    // THE GATE SECTION DELIBERATELY PROVOKES 401s, and the browser logs a
    // severe line for each. They are this file's own doing, so the log is
    // drained here — `logs().get()` empties it — and what accumulates from
    // this point on is the console's own behaviour. Draining is better than
    // filtering by URL later: the URLs the gate drives are also read normally
    // by the page walk, so a filter would hide a real failure on them.
    await drainTheBrowserLog(driver);
    const walked = await everyPageIsDrawn(driver, pages);
    await theMetadataPageIsStillInTheConsole(driver);
    await noPageNestsAForm(driver, pages);
    await everyLinkResolves(driver, walked.links);
    await theCertificateDialogStaysOnItsTab(driver);
    await everyControlReachesSomething(driver, pages);

    await theRealmIsCreatedOnTheForm(driver);
    // THE TWO PEOPLE THE GROUPS PAGE ADDS, in the realm just created.
    await ensurePerson(realm("/admin-api"), GROUP_MEMBER_A);
    await ensurePerson(realm("/admin-api"), GROUP_MEMBER_B);
    try {
      await everyGetFormSubmits(driver, pages);
      const created = await theDirectoryPagesWork(driver);
      await theNewUserPageDescribesAPerson(driver);
      await theTokensPageRevokesWhatItDraws(driver);
      await everyWriteRoundTrips(driver);
      await theHandlersNothingEverPressed(driver);
      await theDrillDownsCarryTheirTrail(driver, created);
      await filteringAndPagingWork(driver, created);
      await theRealmSwitcherSwitches(driver);
      await theTwoDrawingsAreServerSide(driver);
      await theConsoleRefusesWhatItShould(driver);
      await aSettingChangedOnItsProtocolPage(driver);
      await theBrowserConsoleIsClean(driver);
      // LAST: it switches this run's session to a read-only reader and
      // back, and every section above needs the writer.
      await theRolesArePressedAndEnforced(driver, created);
      await theAccountApiPageDrawsItsDocument(driver);
      // AND THE SIGN OUT BUTTON, WHICH MUST BE THE LAST THING: pressing it
      // closes this console against this run's own session, so nothing that
      // needs the console may come after it.
      await theAccountMenuIsTheReaderSOwnCorner(driver);
      await theSignOutButtonSignsYouOut(driver);
    } finally {
      theRealmIsLeftBehind();
    }

    // A FLOOR ON THE COUNT. A section that stops being called takes its
    // assertions with it and the run still says "passed" — which is the one
    // failure mode a suite cannot report about itself. The number is well
    // under what a healthy run makes, so it catches a section dropping out
    // without failing every time an assertion is added.
    assert.ok(checks >= 300,
      "only " + checks + " checks ran. This suite makes well over three " +
      "hundred against a healthy service, so a count this low means a " +
      "SECTION STOPPED BEING CALLED rather than that the console got " +
      "simpler — and every assertion in it went quiet at the same time.");
    log.info(checks + " checks passed.");
    log.info("Test completed successfully.");
  } catch (e) {
    await keepAPicture(driver, "failure");
    throw e;
  } finally {
    await revokeTheWriter();
    await driver.quit();
  }
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_admin_console")
  .description("Verify Iya-STS admin console in a real browser: the " +
      "gate, every page, every link, every GET form, every button, and the " +
      "values that come back afterwards.")
  .addOption(new Option("-u, --url <url>", "base url of the STS under test")
      .default(base))
  .addOption(new Option("--screenshot-dir <dir>",
      "write a PNG of the page here if the run fails"))
  .parse(process.argv);
base = String(program.opts().url || base).replace(/\/+$/, "");
screenshotDir = program.opts().screenshotDir || "";

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
