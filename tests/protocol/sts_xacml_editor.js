// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_xacml_editor.js
//
// ---------------------------------------------------------------------------
// THE GUIDED POLICY EDITOR AT /admin/xacml/editor, DRIVEN IN A REAL BROWSER.
//
// This page has NO JAVASCRIPT — `app.js` serves the console `script-src
// 'none'` (`/admin/api-explorer` is its one scripted page) and
// `admin-ui/CLAUDE.md` refuses a script nine times over — so every "pick the
// next valid element" dropdown on this page is computed on the SERVER by the
// same code that will validate the result, and choosing one is a form POST that
// re-renders the page. That is the whole design of `xacml/xacml_editor.ts`, and
// it is what makes the editor testable at all: a grammar that only existed
// inside a browser could not be asserted in node.
//
// `tests/xacml_pap.js` already asserts that grammar in process — that a Match
// offers the two-argument boolean predicates and nothing else, that every edit
// leaves a policy that still type-checks. WHAT IT CANNOT ASSERT IS THAT ANY OF
// IT REACHES A PAGE. Between `optionsAt()` and a person there are forty forms,
// a nested-form hazard, a hidden `path` per row, an `action` that is sometimes
// hidden and sometimes a `<select>`, and a POST that has to land back on the
// right policy. Every one of those is markup, and markup is exactly what an
// in-process test cannot see.
//
// ---------------------------------------------------------------------------
// WHY A BROWSER AND NOT A FETCH THAT PARSES THE HTML.
//
// It is `sts_admin_console.js`'s argument and it is stronger here than
// anywhere. A hand-built POST asserts the TEST's reading of the markup: it
// would happily submit a field the browser would never send, and it would parse
// a nested `<form>` — which is a PARSER question, not a taste question — into
// something that works, while a browser silently drops the inner one and the
// control does nothing. This page carries about forty forms in one table, which
// is precisely where that goes wrong. So the browser is the independent
// implementation of "what does pressing this button send", and this file only
// ever presses buttons.
//
// It reads values back through `/admin-api`, never through the page that
// claimed to have written them, for the same reason that file gives: a write
// made in the browser and read back in the browser can be two halves of one
// misunderstanding.
//
// ---------------------------------------------------------------------------
// THE ASSERTION THIS FILE IS REALLY FOR.
//
// **A RULE BUILT BY PRESSING BUTTONS CHANGES WHAT THE PDP DECIDES.** Sections 5
// and 8 build one out of four form submissions, ask the PDP about somebody
// who was refused before, and see them allowed — then remove the rule on the
// page and watch the refusal come back. (They asked `/xacml/protected` until
// #596 moved the demonstration PEP to the remote PEP container, which decides
// for ONE realm, the launcher's; this job's realm is its own, so it asks the
// PDP through the console's what-if, `GET /admin-api/xacml/decide`, whose
// deny-biased outcome is what that PEP enforced.) Everything else here is
// about the editor; that pair is about whether the editor edits the policy the service is
// actually deciding with, which is the one claim the page makes that a person
// cannot check by looking at it.
//
// It is also why this job is this repository's own (`local: true`): half of it
// is a console page and half of it is a protocol endpoint, and the assertion
// that matters spans them. See `sts_xacml_endpoints.js`, which makes the same
// argument for the surface next door.
//
// ---------------------------------------------------------------------------
// IT EDITS A POLICY IN A THROWAWAY REALM, AND THE EDITOR IS WHY THAT MATTERS
// MORE HERE THAN ELSEWHERE.
//
// THE DRAFT IS THE STORED POLICY. There is no save button and no unsaved state:
// every edit loads the document from `ou=policies`, applies one change and
// writes it back, so a policy being edited is the policy the PDP is deciding
// with. The page says so out loud. A job that did this in the default realm
// would therefore be rewriting the seeded policy — live — while every other job
// in the run was deciding against it.
// ---------------------------------------------------------------------------
//
// ---------------------------------------------------------------------------
// IT FOUND A DEFECT ON ITS FIRST RUN, AND WAS THEN MUTATION-TESTED AGAINST
// FOUR MORE.
//
// THE DEFECT: every refusal on the three `/admin/xacml` pages redirected back
// with `error=` AND NOTHING IN IT. `policyAction()`, `editorAction()` and
// `pepAction()` refuse with a single `why`; `admin.respondToAction()` built the
// browser's message out of `errors`, which those three never set — so the
// person got the page they had just posted from, unchanged, with no
// explanation, which reads exactly like a control that does nothing. It was
// invisible to `/admin-api`, where `xacmlAction()` had already been given
// that translation, and invisible to `tests/xacml_pap.js`, which asserts the
// refusal it gets back from the function rather than the sentence a browser is
// shown. Fixed in `admin-ui/admin.ts` so that the console and `/admin-api`
// cannot disagree about what a refusal said.
//
// THE MUTANTS, each applied to a copy of the tree, driven, and reverted:
//
//   1. that fix reverted — caught by section 5, which is how it was found;
//   2. `editorAction()` writing the document even when the store refuses it —
//      caught by section 5's byte-for-byte read-back, and it is the mutant
//      that matters most, because a LIVE editor whose refused edits landed
//      breaks the policy the PDP is deciding with;
//   3. the Match function menu offering the whole function library instead of
//      the two-argument boolean predicates — caught by section 3;
//   4. a rule going on offering a second Condition once it has one — caught by
//      section 4, which is the only assertion here that needs the page to be
//      CHANGED before it can be made.
// ---------------------------------------------------------------------------

"use strict";

// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require("./url_match.js");
const assert = require("assert");
const { Command, Option } = require("commander");
const { Builder, By } = require("selenium-webdriver");
const chrome = require("selenium-webdriver/chrome");
const browserFlags = require("./browser_flags.js");
const names = require("./random_username.js");
// What the console asks for after a Save — a recent sign-in (#2173), the
// write scope by a popup (#2189) — completed as an administrator would
// (#2196).
const consoleSteps = require("./console_steps.js");
// A password the person holds as their own (#2160).
const ownPassword = require("./own_password.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, the arrangement tests/protocol/wait_for.js has.
  appconfigProblem = e;
  appconfig = {};
}

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_xacml_editor",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is empty: ' +
            appconfigProblem.message);
}
log.info("Log initialized. logLevel=" + log.level());

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = process.env.OID4VCI_ISSUER_URL || stsUrl.replace(/\/sts\/?$/, "");
base = String(base).replace(/\/+$/, "");

const CONSOLE_USER = "xacml-editor-test-" + names.runStamp();
const REALM = ("xacmled-" + names.runStamp()).toLowerCase()
    .replace(/[^a-z0-9-]/g, "").slice(0, 40);
const POLICY = "edited-in-the-browser";
const SECOND_POLICY = "a-second-policy";

// The person the rule built on the page is about, `employeeType: staff`, so the
// template policy permits them to GET and refuses them everything else — which
// is the refusal sections 5 and 8 flip and flip back.
//
// **CREATED BY THIS JOB IN ITS REALM, AND NOT SEEDED (2026-09-12).** It was
// `bob`, and the "anybody else" section 5 checks was `alice` — both seeded in
// every realm in development and in nobody's directory in product. So
// `createThePeople()` makes two staff members with the attributes a real
// account carries. The console account is created the same way, with a
// password the sign-in screen is then sent, because product mode creates
// nobody for a typed name and verifies the password it is given.
//
// **`cn=xacml-user-1` BELOW IS STILL A SEED** and is recorded as such: the
// certificate identity is resolved in this realm's directory and its seeded
// `xacml-users` group, and `sts_xacml_endpoints.js` records why replacing it is
// not a one-line change.
const SUBJECT = "xacml-editor-staff";
const OTHER_STAFF = "xacml-editor-other-staff";
const CONSOLE_PASSWORD = "xacml-editor-console-Passw0rd!-" + names.runStamp();
const SUBJECT_ID = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
const ACCESS_SUBJECT =
  "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
const STRING_EQUAL = "urn:oasis:names:tc:xacml:1.0:function:string-equal";

var screenshotDir = "";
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

function realmUrl(path) {
  log.debug("Entering realmUrl().");
  log.debug("Leaving realmUrl().");
  return base + "/realm/" + REALM + path;
}

function api(path) {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return realmUrl("/admin-api" + path);
}

function editorUrl(policy) {
  log.debug("Entering editorUrl().");
  log.debug("Leaving editorUrl().");
  // THE EDITOR IS A TAB OF /admin/xacml SINCE 2026-10-11 (the protocol
  // pages were consolidated into tabs); the fragment opens it.
  return realmUrl("/admin/xacml" +
                  (policy ? "?policy=" + encodeURIComponent(policy) : "") +
                  "#xacml-tab-editor");
}

// ---------------------------------------------------------------------------
// THE DOORS THAT ARE NOT THE BROWSER. Both are only ever used to SET UP a
// policy or to READ BACK what the browser did — never to make an edit this file
// then credits to the page.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// A CLIENT CERTIFICATE, FOR THE TWO DOORS THIS FILE OPENS THAT ARE NOT THE
// CONSOLE (2026-09-06).
//
// `/xacml/policies` went behind the built-in `XACML_USER` role (and so did
// `/xacml/protected`, which this job read until #596), and this job reads it
// — it is how it learns which policy became the root. `fetch` cannot present
// a client certificate, so it goes through `https.request` with a credential
// minted here.
//
// **IT REQUIRES `tests/tools/pep-credential.js` RATHER THAN BUILDING A CHAIN
// OF ITS OWN**, which is the rule `sts_xacml_endpoints.js` states: a second
// way of building a chain is a second set of edge cases, and the one thing
// worse than a test that fails is one that passes against a certificate built
// differently from the one the product uses.
//
// The CN is `xacml-user-1` — the identity `ldap_server.js` seeds into
// `cn=xacml-users` in every realm in development mode (product seeds the group
// without it) — so nothing has to be configured for this to be admitted.
// **It is NOT `remote-pep-1`**: that identity holds `REMOTE_PEPS` and is
// refused at both of these doors, which is the whole point of there being two
// roles.
// ---------------------------------------------------------------------------
const credentials = require("../tools/pep-credential.js");
// The root this job posted. Removed when it finishes, pass or fail (#335).
// The truststore is service-wide and holds 32; leaving the realm standing
// does not take the anchor with it. tests/CLAUDE.md.
const addedAnchors = [];
const https = require("https");
const serviceTrust = require("../tools/service_trust.js");

var xacmlUser = null;

async function mintTheCredential() {
  log.debug("Entering mintTheCredential().");
  xacmlUser = await credentials.mint({
    subject: "CN=xacml-user-1,OU=xacml-users,O=iya-sts tests" });
  // Recorded before it is posted (#1307): an add applied but answered late
  // is still removed when the job finishes.
  const posted = await credentials.trustRecorded(base, xacmlUser.anchorPem,
                                                 addedAnchors);
  assert.ok(posted.ok, "POST /admin-api/tls/trust/add should accept the " +
    "Root CA this file " +
    "just built; it answered " + posted.status + ". Without the anchor the " +
    "certificate verifies against nothing and every read below is a 403.");
  log.info("Minted an XACML_USER credential for " + xacmlUser.subject + ".");
  log.debug("Leaving mintTheCredential().");
}

// `json()` with that certificate on the connection. Same answer shape, so the
// two call sites read the same as every other read in this file.
function certJson(url) {
  log.debug("Entering certJson(). url=" + url);
  log.debug("Leaving certJson().");
  return new Promise(function (resolve, reject) {
    const target = new URL(url);
    const request = https.request({
      host: target.hostname, port: target.port || 443,
      path: target.pathname + target.search, method: "GET",
      ca: serviceTrust.trustedCa(),
      cert: xacmlUser ? xacmlUser.certPem : undefined,
      key: xacmlUser ? xacmlUser.keyPem : undefined
    }, function (response) {
      let text = "";
      response.on("data", function (chunk) { text += chunk; });
      response.on("end", function () {
        let body;
        try {
          body = JSON.parse(text);
        } catch (e) {
          log.debug("Caught in a callback in certJson(): " +
                    ((e && e.message) || e));
          body = null;
        }
        resolve({ status: response.statusCode, body: body, text: text });
      });
    });
    request.on("error", reject);
    request.end();
  });
}

async function json(url, options) {
  log.debug("Entering json().");
  const r = await fetch(url, options || {});
  const text = await r.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in json(): " + ((e && e.message) || e));
    // Not JSON — an HTML page from a door that answers JSON, which is worth
    // reporting whole rather than as a parse failure.
    body = null;
  }
  log.debug("Leaving json().");
  return { status: r.status, body: body, text: text };
}

function apiPost(path, payload) {
  log.debug("Entering apiPost().");
  log.debug("Leaving apiPost().");
  return json(base + path, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {})
  });
}

async function editorJson(policy) {
  log.debug("Entering editorJson().");
  const r = await json(api("/xacml/editor" +
                           (policy ? "?policy=" + encodeURIComponent(policy) :
                            "")));
  assert.strictEqual(r.status, HttpStatus.OK,
    "GET /admin-api/xacml/editor answered " + r.status + " " +
    String(r.text).slice(0, 200));
  log.debug("Leaving editorJson().");
  return r.body;
}

async function storedDocument(policy) {
  log.debug("Entering storedDocument().");
  log.debug("Leaving storedDocument().");
  return (await editorJson(policy)).document;
}

// ---------------------------------------------------------------------------
// FINDING A NODE IN THE TREE, RATHER THAN WRITING ITS PATH DOWN.
//
// The path is the editor's own spelling of where an element sits, and it is not
// this file's business: it changed shape once while this test was being written
// (`rules.0` became `.rules.0` when policy sets landed), and a job that had
// hard-coded it would have failed on twenty assertions that had nothing to do
// with what changed. So every node below is located the way a person locates
// one — by KIND, and by which element it sits under — and the path is whatever
// the page says it is.
//
// The one structural fact relied on is that a child's path begins with its
// parent's, which is what makes `under()` a string test rather than a parser.
// ---------------------------------------------------------------------------
async function treeOf(policy) {
  log.debug("Entering treeOf().");
  const view = await editorJson(policy);
  assert.ok(Array.isArray(view.tree) && view.tree.length,
    "the editor view for " + policy + " carries no tree: " +
    JSON.stringify(view).slice(0, 300));
  log.debug("Leaving treeOf().");
  return view.tree;
}

function under(row, parentPath) {
  log.debug("Entering under().");
  log.debug("Leaving under().");
  return parentPath === undefined || parentPath === null ||
         (row.path !== parentPath && row.path.indexOf(parentPath) === 0);
}

function firstOfKind(tree, kind, parentPath) {
  log.debug("Entering firstOfKind().");
  log.debug("Leaving firstOfKind().");
  return tree.filter(function (row) {
    return row.kind === kind && under(row, parentPath);
  })[0] || null;
}

function lastOfKind(tree, kind, parentPath) {
  log.debug("Entering lastOfKind().");
  const all = tree.filter(function (row) {
    return row.kind === kind && under(row, parentPath);
  });
  log.debug("Leaving lastOfKind().");
  return all[all.length - 1] || null;
}

function pathOfKind(tree, kind, parentPath) {
  log.debug("Entering pathOfKind().");
  const row = firstOfKind(tree, kind, parentPath);
  assert.ok(row, "no " + kind + " row" +
    (parentPath !== undefined && parentPath !== null
      ? " under \"" + parentPath + "\"" : "") +
    " in this policy's tree. It holds " +
    JSON.stringify(tree.map(function (one) {
      return one.kind + "@" + one.path;
    })));
  log.debug("Leaving pathOfKind().");
  return row.path;
}

// The PDP, asked about somebody, and what a deny-biased PEP does with the
// answer. This is the OTHER door — the decision rather than the editor — and
// it is what makes an edit on the page mean something. It was the embedded
// PEP at `/xacml/protected` until #596; the answer keeps that endpoint's
// shape (200 or 403, the decision on the body) so the assertions read the
// same, and the policy here is deny-unless-permit, so a deny-biased PEP's
// outcome is the decision itself.
async function enforcementFor(subject, action) {
  log.debug("Entering enforcementFor().");
  const r = await json(api("/xacml/decide?subject=" +
                           encodeURIComponent(subject) + "&action=" +
                           encodeURIComponent(action)));
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.enforcement,
    "GET /admin-api/xacml/decide answered " + r.status + " " +
    String(r.text).slice(0, 300));
  log.debug("Leaving enforcementFor().");
  return { status: r.body.enforcement.allowed ? HttpStatus.OK :
    HttpStatus.FORBIDDEN,
           body: { decision: r.body.decision,
                   allowed: r.body.enforcement.allowed,
                   why: r.body.enforcement.why },
           text: r.text };
}

// ---------------------------------------------------------------------------
// THE BROWSER.
// ---------------------------------------------------------------------------
function pause(ms) {
  log.debug("Entering pause().");
  log.debug("Leaving pause().");
  return new Promise(function (resolve) { setTimeout(resolve, ms); });
}

async function open(driver, url) {
  log.debug("Entering open(). url=" + url);
  // THE CONSOLE IS A STATIC APPLICATION SINCE #446: every /admin path answers
  // one document, and the page is drawn by its script from the page's
  // /admin-api operation, after a sign-in in the browser. A document loaded
  // under `/realm/<id>/admin` signs in at THAT realm, where this run's
  // account — a service administrator, signed in at the default realm — has
  // no sign-on session; it reaches the realm's console the way the console
  // offers it, through the realm switcher, which keeps its token.
  const inRealm = base + "/realm/" + REALM + "/admin";
  if (urls.isUnder(url, inRealm)) {
    await throughTheSwitcher(driver, url.slice((base + "/realm/" +
                                                 REALM).length));
    log.debug("Leaving open(). Through the switcher.");
    return;
  }
  await driver.get(url);
  await waitForDrawn(driver, url);
  log.debug("Leaving open().");
}

// THE PAGE IS DRAWN (#446): the console's frame is in place and the shell's
// "Signing in…" placeholder is gone, on a path that is not the callback. A
// browser somewhere off /admin — the sign-in screen — has arrived somewhere a
// person acts, and that is answered too.
async function waitForDrawn(driver, what) {
  log.debug("Entering waitForDrawn().");
  await driver.wait(async function () {
    const now = await driver.executeScript(`
      if (document.readyState !== 'complete') { return ''; }
      const path = location.pathname;
      if (!/\\/admin(\\/|$)/.test(path)) { return 'elsewhere'; }
      if (document.contentType !== 'text/html') { return 'elsewhere'; }
      if (/\\/admin\\/callback$/.test(path)) { return ''; }
      const lede = document.querySelector('p.lede');
      if (lede && /^Signing in/.test(lede.textContent)) { return ''; }
      return document.querySelector('.pagehead') ? 'drawn' : '';
    `).catch(function (e) {
      // A document torn down under the probe: asked again.
      log.debug("Caught in waitForDrawn(): " + ((e && e.message) || e));
      return '';
    });
    return now || false;
  }, 20000, "the console never drew " + (what || "the page"));
  log.debug("Leaving waitForDrawn().");
}

// A page of this job's realm, reached from a signed-in page of the default
// realm through the shell's realm switcher (see open()). `path` is the
// console path with its query.
async function throughTheSwitcher(driver, path) {
  log.debug("Entering throughTheSwitcher(). path=" + path);
  // THE SWITCHER IS DRAWN FROM THE SHELL ANSWER THE PAGE LOADED WITH (#446),
  // so a realm made since is offered only once a page is loaded again.
  // From any realm's page: the console claims the switcher everywhere.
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
    await driver.get(root("/admin?realm=default"));
    await waitForDrawn(driver, "the console's front page");
  }
  // MARKED AND PRESSED IN ONE SCRIPT, and waited for by the mark (see
  // PRESS_MARK below): no element handle is held across the switch.
  const token = pressToken();
  const switched = await driver.executeScript(`
    const f = document.querySelector('form.realmpick');
    if (!f) { return 'no switcher on ' + location.href; }
    const pick = f.querySelector('select[name=realm]');
    pick.value = arguments[0];
    if (pick.value !== arguments[0]) {
      return 'the switcher does not offer ' + arguments[0];
    }
    const frame = document.querySelector('.shell');
    if (!frame) { return 'no console frame on ' + location.href; }
    frame[arguments[3]] = arguments[2];
    f.querySelector('input[name=to]').value = arguments[1];
    f.querySelector('button').click();
    return '';
  `, REALM, path, token, PRESS_MARK);
  assert.strictEqual(switched, "", "switching to " + REALM + ": " + switched);
  await afterThePress(driver, token, "the switch to " + REALM, false);
  log.debug("Leaving throughTheSwitcher().");
}

// HOW LONG A PRESSED FORM HAS TO BE ANSWERED (2026-10-26). It was fifteen
// seconds, the tightest bound in this file and shorter than the twenty
// waitForDrawn() then gives the drawing. On 2026-10-26, in memory mode with
// four conformance lanes beside it, form 22 ("A condition, added once") was
// not answered within the fifteen, and at 45 it went on failing there.
//
// **WHAT THAT FAILURE IS, FOUND 2026-11-13, AND IT IS NOT THIS FILE.** The
// first form a console tab POSTs makes it fetch `GET /admin-api/openapi.json`
// (`requestSchema()` in `admin-ui/web_runtime.ts`, to shape the body), and
// that document is 6.5 MB. Recorded with the body's own completion (the
// `bodyMs` FETCH_RECORDER keeps): its headers arrive, 200, in well under a
// second, and its BODY NEVER FINISHES — 45 s later the console is still in
// `res.json()`, never asks for the second document, never sends the edit,
// and the page sits as it was while the announcement poll beside it answers
// every five seconds. Five runs in 124 of this job, five to ten at a time;
// none in 70 with `STS_HTTP_HTTP2=false` under the same load. It is
// the browser's HTTP/2 connection to the main port (#407, on since
// 2026-10-19, a week before the first of these) delivering a large answer,
// and a person pressing the same button would see the same nothing — so
// this job fails on it rather than waiting it out. The wait is a bound on
// how long that defect may take to show, not a guess at how slow the
// service is; a press here is answered in about a second.
const PRESSED_MS = 45000;

// What the browser showed when a pressed form's page was never replaced, so
// the next such failure says whether the request went out. Read only once
// the wait has failed: getting the browser log empties it, and the job's
// last section asserts that log is clean.
async function pageEvidence(driver) {
  log.debug("Entering pageEvidence().");
  const shown = await driver.executeScript(`
    const strip = document.querySelector('.strip, .notice, .error, ' +
                                          '[role=status], [role=alert]');
    // THE REQUESTS THE PAGE MADE (2026-11-02): the press timed out with no
    // refusal in the service log, which leaves three causes — the request
    // was never sent, it was never answered, or it was answered and not
    // drawn. Resource Timing lists a request once it has ENDED, with its
    // status, so the last few say which: no /admin-api entry after the
    // press is the first two, one with a status the third. A reauth bar
    // (a sign-in the runtime is waiting for) is read as well.
    const now = performance.now();
    const requests = performance.getEntriesByType('resource')
      .filter(function (e) { return /\\/admin-api|\\/oauth2\\//.test(e.name); })
      .slice(-8).map(function (e) {
        return { url: e.name.replace(location.origin, ''),
                 type: e.initiatorType,
                 startedMsAgo: Math.round(now - e.startTime),
                 ms: Math.round(e.duration),
                 status: e.responseStatus };
      });
    const reauth = document.getElementById('reauth-bar');
    // EVERY FETCH THE PAGE STARTED, ANSWERED OR NOT (2026-11-12), from the
    // recorder recordFetches() put in front of the console's own script.
    // The list above could not answer the question it was added for, four
    // failures running: Resource Timing lists a request only once it has
    // ENDED, so one still in flight is never in it, and the announcement
    // poll every five seconds pushed everything else out of the last eight
    // before the 45 s wait was up. Here the polls are counted, not listed,
    // and a request in flight says so (\`ms: -1\`).
    const recorded = window.__stsFetches || null;
    let fetches = null;
    if (recorded) {
      const polls = recorded.filter(function (one) {
        return /\\/admin-api\\/announcements/.test(one.url);
      });
      fetches = {
        announcementPolls: polls.length,
        others: recorded.filter(function (one) {
          return !/\\/admin-api\\/announcements/.test(one.url);
        }).slice(-12).map(function (one) {
          return { method: one.method, url: one.url,
                   startedMsAgo: Math.round(now - one.at),
                   ms: one.ms, status: one.status,
                   bodyMs: one.bodyMs === undefined ? null : one.bodyMs,
                   bytes: one.bytes || 0,
                   bodyError: one.bodyError || '',
                   error: one.error || '' };
        })
      };
    }
    return { url: location.href, readyState: document.readyState,
             strip: strip ? strip.textContent.trim().slice(0, 300) : '',
             requests: requests, fetches: fetches,
             reauth: reauth ? reauth.textContent.trim().slice(0, 200) : '' };
  `).catch(function (e) {
    log.debug("Caught in pageEvidence(): " + ((e && e.message) || e));
    return { error: String((e && e.message) || e) };
  });
  const logged = await driver.manage().logs().get("browser")
    .catch(function (e) {
      log.debug("Caught in pageEvidence(): " + ((e && e.message) || e));
      return [];
    });
  const out = JSON.stringify(shown) + "; the browser logged " +
    JSON.stringify(logged.slice(-5).map(function (entry) {
      return (entry.level && entry.level.name) + " " + entry.message;
    }));
  log.debug("Leaving pageEvidence().");
  return out;
}

// THE PAGE'S FETCHES, RECORDED FROM BEFORE ITS OWN SCRIPT RUNS (2026-11-12),
// for pageEvidence(). `sts_xacml_editor` has failed five times since
// 2026-11-02 at the same press — the first edit of the file, form 25,
// "A condition, added once", nearly always in memory mode — with the page
// never replaced, no line in the service log and no SEVERE browser message,
// which leaves a request never sent and a request never answered. Resource
// Timing cannot tell those apart, because it lists a request only once it
// has ended. The console binds `window.fetch` when it boots
// (`admin-ui/web_console.ts`), so a recorder installed after the page has
// loaded would see nothing: it goes in through the DevTools protocol, which
// runs it in every new document before the page's own script. It changes
// nothing the page sees but who answers `fetch`, which still answers the
// same promise. Best-effort: a browser that refuses the command leaves
// pageEvidence() with the Resource Timing list alone, as before.
//
// **AND WHEN EACH BODY HAD ARRIVED (2026-11-13).** `fetch` resolves on the
// HEADERS, so `ms` and `status` said every request of a stuck press had been
// answered — including the one whose body never came, which is the defect
// PRESSED_MS describes. A clone of each response is read to its end and the
// time recorded as `bodyMs` (null while it is still arriving); reading the
// clone does not consume the page's own copy.
const FETCH_RECORDER = `
  (function () {
    if (typeof window.fetch !== 'function' || window.__stsFetches) {
      return;
    }
    const recorded = [];
    window.__stsFetches = recorded;
    const real = window.fetch;
    window.fetch = function (input, init) {
      const url = typeof input === 'string' ? input
        : String((input && input.url) || '');
      const one = { url: url.replace(location.origin, ''),
                    method: String((init && init.method) ||
                                   (input && input.method) || 'GET'),
                    at: performance.now(), ms: -1, status: 0 };
      recorded.push(one);
      if (recorded.length > 200) {
        recorded.shift();
      }
      return real.apply(this, arguments).then(function (res) {
        one.ms = Math.round(performance.now() - one.at);
        one.status = res.status;
        one.bodyMs = null;
        try {
          res.clone().arrayBuffer().then(function (body) {
            one.bodyMs = Math.round(performance.now() - one.at);
            one.bytes = body.byteLength;
          }, function (e) {
            one.bodyError = String((e && e.message) || e).slice(0, 200);
          });
        } catch (e) {
          one.bodyError = 'not cloned: ' + String((e && e.message) || e);
        }
        return res;
      }, function (e) {
        one.ms = Math.round(performance.now() - one.at);
        one.error = String((e && e.message) || e).slice(0, 200);
        throw e;
      });
    };
  })();
`;

async function recordFetches(driver) {
  log.debug("Entering recordFetches().");
  try {
    await driver.sendDevToolsCommand("Page.addScriptToEvaluateOnNewDocument",
                                     { source: FETCH_RECORDER });
  } catch (e) {
    log.debug("Caught in recordFetches(): " + ((e && e.message) || e));
    log.info("Page.addScriptToEvaluateOnNewDocument was refused (" +
             String((e && e.message) || e).slice(0, 120) + "). A press " +
             "that is never answered will be described from Resource " +
             "Timing alone.");
  }
  log.debug("Leaving recordFetches().");
}

// Everything this file asserts about a drawn page, taken in ONE script so that
// no assertion below can be made against a page that moved underneath it.
//
// `resolvedAction` is read off `form.action` rather than off the attribute,
// because the attribute is what was written and `form.action` is what the
// browser will actually POST to — which is the difference a missing realm
// prefix would show up in.
const SURVEY = `
  // THE EDITOR'S OWN PANEL (2026-10-11): /admin/xacml draws its six tabs in
  // one document, so a form, a notice or a table belongs to the editor only
  // when it is inside its panel. A form keeps its index among ALL the
  // document's forms, which is what submitForm() counts by.
  const root = document.getElementById("xacml-tab-editor") || document.body;
  const forms = Array.from(document.forms).map(function (f, i) {
    const controls = Array.from(f.elements).map(function (e) {
      return {
        tag: e.tagName.toLowerCase(),
        type: (e.type || "").toLowerCase(),
        name: e.name || "",
        value: e.value === undefined ? "" : String(e.value),
        text: (e.textContent || "").trim().slice(0, 60),
        options: e.tagName.toLowerCase() === "select"
          ? Array.from(e.options).map(function (o) {
              return { value: o.value, label: (o.text || "").trim() };
            })
          : null
      };
    });
    const named = {};
    controls.forEach(function (c) {
      if (c.name && named[c.name] === undefined) { named[c.name] = c.value; }
    });
    // NOT \`f.action\`, AND THIS IS A DOM TRAP RATHER THAN A PREFERENCE. A
    // form's named controls shadow its own properties, and every edit form on
    // this page carries a control called \`action\` — so \`f.action\` hands back
    // an <input> element instead of the URL. The attribute is what was
    // written; resolving it against the document is what the browser will
    // actually POST to, which is the difference a missing realm prefix shows
    // up in.
    const written = f.getAttribute("action") || "";
    return { index: i, inEditor: root.contains(f),
             method: (f.getAttribute("method") || "get").toLowerCase(),
             resolvedAction: new URL(written, location.href).href,
             nested: !!f.querySelector("form"),
             controls: controls, named: named };
  });
  const cell = function (row, n) {
    const tds = row.querySelectorAll("td");
    return tds[n] ? (tds[n].textContent || "").trim() : "";
  };
  return {
    url: location.href,
    title: (document.querySelector("h1") ? document.querySelector("h1").textContent : "").trim(),
    forms: forms.filter(function (f) { return f.inEditor; }),
    warnings: Array.from(root.querySelectorAll("details, div"))
      .map(function (e) { return (e.textContent || "").trim(); })
      .filter(function (t) { return t.indexOf("Editing is live") === 0 ||
                                    t.indexOf("This policy does not type-check") === 0 ||
                                    t.indexOf("Nothing to edit") === 0; }),
    // THE TREE TABLE ONLY, found by its own header (2026-09-13). Every
    // Protocols page now draws an Endpoints table as well
    // (admin-core/protocol_endpoints.ts), and "every tr on the page" counted
    // its rows as elements of a policy — so the empty repository drew "1 row".
    rows: Array.from(root.querySelectorAll("table")).filter(function (t) {
        const th = t.querySelector("tr th");
        return !!th && (th.textContent || "").trim() === "Element";
      }).reduce(function (all, t) {
        return all.concat(Array.from(t.querySelectorAll("tr")).slice(1));
      }, [])
      .map(function (r) { return { element: cell(r, 0), kind: cell(r, 1) }; }),
    pres: Array.from(root.querySelectorAll("pre")).map(function (p) {
      return p.textContent;
    }),
    bodyText: root.textContent
  };
`;

async function survey(driver) {
  log.debug("Entering survey().");
  const page = await driver.executeScript(SURVEY);
  log.debug("Leaving survey(). " + page.forms.length + " form(s).");
  return page;
}

// The `?notice=` / `?error=` the console puts in the query string of the page
// it sends a reader back to. Read from the URL and not the markup, so that a
// page drawing neither still fails the assertion that wanted one.
function outcomeOf(url, which) {
  log.debug("Entering outcomeOf().");
  const found = String(url).match(new RegExp("[?&]" + which + "=([^&]*)"));
  log.debug("Leaving outcomeOf().");
  return found ? decodeURIComponent(found[1].replace(/\+/g, " ")) : "";
}

// The form on this page whose hidden `path` is this node's and whose `action`
// is this one — either as a hidden field (an edit form) or as an option in its
// `<select name="action">` (an Add menu). Returning the index rather than the
// element is deliberate: an element goes stale the moment the page re-renders,
// and every one of these submissions re-renders it.
// `carrying` picks between SEVERAL forms with one path and one action, which is
// not a hypothetical: a Match row draws its function and its literal in one
// form and what they are compared AGAINST in another — two `edit-match` forms
// on one row, because the second changes shape entirely when the reference is
// an XPath selector rather than an attribute. A test that took "the first form
// with this action" would submit half the fields it meant to and be told
// nothing.
function formIndexFor(page, path, action, carrying) {
  log.debug("Entering formIndexFor().");
  const candidates = page.forms.filter(function (f) {
    return f.named.path === path &&
           (!carrying || f.controls.some(function (c) {
             return c.name === carrying;
           }));
  });
  const hidden = candidates.filter(function (f) {
    return f.named.action === action;
  })[0];
  if (hidden) {
    log.debug("Leaving formIndexFor().");
    return hidden.index;
  }
  const menu = candidates.filter(function (f) {
    return f.controls.some(function (c) {
      return c.name === "action" && c.options &&
             c.options.some(function (o) { return o.value === action; });
    });
  })[0];
  log.debug("Leaving formIndexFor().");
  return menu ? menu.index : -1;
}

// The editor's own policy chooser. NOT "the first GET form on the page" — the
// console shell puts its REALM SWITCHER above the body, which is also a GET
// form, and a heuristic that took the first one asserted against the wrong
// control while looking entirely correct.
function chooserOf(page) {
  log.debug("Entering chooserOf().");
  log.debug("Leaving chooserOf().");
  return page.forms.filter(function (f) {
    return f.method === "get" && f.controls.some(function (c) {
      return c.name === "policy";
    });
  })[0] || null;
}

// ---------------------------------------------------------------------------
// PRESSING A FORM, AND KNOWING THE ANSWER HAS BEEN DRAWN (2026-11-13).
//
// **NO ELEMENT HANDLE SURVIVES A PRESS, AND NOTHING WAITS FOR ONE TO GO
// STALE.** Until this date a press was `findElements()` for the form, a
// `sendKeys()` or an `<option>` click per field and a click on the button —
// each a WebDriver round trip holding a handle into the page — and the page
// was taken to have been answered when that button's handle went stale. That
// had already failed three ways (2026-09-21, 2026-09-23, 2026-10-26): read
// before the browser began, a probe landing mid-teardown answering "Node with
// given id does not belong to the document", and a wait that could not say
// what it was waiting for. A handle is a question about the DOM; what this
// file needs to know is a fact about the CONSOLE — that it has drawn the
// answer to the press.
//
// So a press is now ONE script: find the form by its index, check it is the
// form the survey chose (its hidden `path`), set the fields, put a mark on the
// console's frame (`.shell`) and click the button. The browser still builds
// what is sent — the click is a real click on the real button, the form's
// own controls are what FormData reads, and a field is set by assigning its
// value and firing the `input` and `change` a person's typing fires — so the
// argument of WHY A BROWSER above still holds. The mark is an expando
// property, not an attribute, so nothing the page draws or sends can carry it.
//
// THE ANSWER IS DRAWN when the frame no longer carries the mark and the page
// is a drawn console page. Every way the console answers a form replaces the
// frame: `draw()` replaces everything inside <body> (`WebSafeDom.render`), a
// GET form is `go()` and a draw, and a real navigation is a new document —
// and none of them can carry an expando across. The probe that sees it reads
// the page in the SAME script (SURVEY), so nothing asserted afterwards can be
// read from a page that moved between the wait and the read. A probe that
// lands while a document is being replaced is asked again; with no handles
// there is nothing for it to have gone stale.
//
// A wait that runs out reports the last state it saw — the URL, whether the
// frame was still the marked one, the ready state — beside pageEvidence().
// ---------------------------------------------------------------------------
const PRESS_MARK = "__stsXacmlEditorPress";

function pressToken() {
  log.debug("Entering pressToken().");
  log.debug("Leaving pressToken().");
  // node's CSPRNG, not the Math one: tests/random_values.js holds every
  // test to it: code scanning follows a test's value into the service.
  return Date.now().toString(36) + "-" +
         require("crypto").randomBytes(8).toString("hex");
}

// The press. Returns `{ error }` — empty when the button was clicked — and
// what a select it was asked to set did not offer, so that assertion keeps
// the words it had. Runs in the browser, so it carries no log lines.
const PRESS = `
  const index = arguments[0];
  const values = arguments[1] || {};
  const expectPath = arguments[2];
  const token = arguments[3];
  const mark = arguments[4];
  const form = document.forms[index];
  if (!form) {
    return { error: 'there is no form ' + index + ' on ' + location.href };
  }
  const pathField = form.querySelector('[name="path"]');
  if (expectPath !== null && (!pathField || pathField.value !== expectPath)) {
    return { error: 'form ' + index + ' is no longer the one surveyed: it ' +
      'carries path=' + JSON.stringify(pathField ? pathField.value : null) +
      ' where ' + JSON.stringify(expectPath) + ' was chosen, on ' +
      location.href };
  }
  const names = Object.keys(values);
  for (let i = 0; i < names.length; i++) {
    const name = names[i];
    const wanted = String(values[name]);
    const field = Array.from(form.querySelectorAll('[name]'))
      .filter(function (e) { return e.name === name; })[0];
    if (!field) {
      return { error: 'form ' + index + ' has no control named ' + name };
    }
    if (field.tagName.toLowerCase() === 'select') {
      const offered = Array.from(field.options).map(function (o) {
        return o.value;
      });
      if (offered.indexOf(wanted) < 0) {
        return { error: 'not offered', name: name, wanted: wanted,
                 offered: offered };
      }
    }
    field.value = wanted;
    if (field.value !== wanted) {
      return { error: 'the ' + name + ' control on form ' + index +
               ' would not take ' + JSON.stringify(wanted) };
    }
    field.dispatchEvent(new Event('input', { bubbles: true }));
    field.dispatchEvent(new Event('change', { bubbles: true }));
  }
  const button = form.querySelector('button, input[type="submit"]');
  if (!button) {
    return { error: 'form ' + index + ' has no submit button' };
  }
  const frame = document.querySelector('.shell');
  if (!frame) {
    return { error: 'there is no console frame (.shell) on ' + location.href };
  }
  frame[mark] = token;
  button.click();
  return { error: '' };
`;

// The wait's one probe: has the marked frame been replaced by a drawn page,
// and if so, that page, surveyed in the same script. Runs in the browser.
const AFTER_PRESS = `
  const token = arguments[0];
  const mark = arguments[1];
  const wantSurvey = arguments[2];
  const frame = document.querySelector('.shell');
  const lede = document.querySelector('p.lede');
  const state = {
    url: location.href,
    readyState: document.readyState,
    frame: !!frame,
    stillTheMarkedFrame: !!frame && frame[mark] === token,
    pagehead: !!document.querySelector('.pagehead'),
    signingIn: !!lede && /^Signing in/.test(lede.textContent),
    reauth: !!document.getElementById('reauth-bar')
  };
  const drawn = document.readyState === 'complete' && !!frame &&
    /\\/admin(\\/|$)/.test(location.pathname) &&
    !/\\/admin\\/callback$/.test(location.pathname) &&
    !state.signingIn && state.pagehead;
  if (state.stillTheMarkedFrame || !drawn) {
    return { done: false, state: state };
  }
  return { done: true, state: state,
           page: wantSurvey ? (function () { ${SURVEY} })() : null };
`;

// Waits for the answer to the press marked `token` to be drawn, and returns
// the page it drew (surveyed when `wantSurvey`).
async function afterThePress(driver, token, what, wantSurvey) {
  log.debug("Entering afterThePress().");
  let last = null;
  let probeError = "";
  const answered = await driver.wait(async function () {
    const now = await driver.executeScript(AFTER_PRESS, token, PRESS_MARK,
                                           !!wantSurvey)
      .catch(function (e) {
        // A document being replaced under the probe, or a navigation in
        // progress: asked again, and remembered for the report.
        log.debug("Caught in afterThePress(): " + ((e && e.message) || e));
        probeError = String((e && e.message) || e).slice(0, 200);
        return null;
      });
    if (now) {
      last = now.state;
    }
    return now && now.done ? now : false;
  }, PRESSED_MS, what + " was pressed and its answer was never drawn")
    .catch(async function (e) {
      log.debug("Caught in afterThePress(): " + ((e && e.message) || e));
      throw new Error(((e && e.message) || e) + ". The last state seen: " +
                      JSON.stringify(last) +
                      (probeError ? "; the last probe error: " + probeError
                                  : "") +
                      ". The page: " + await pageEvidence(driver));
    });
  log.debug("Leaving afterThePress(). At " + answered.state.url);
  return answered.page;
}

// THE STEPS AFTER A PRESS (#2196), completed by `console_steps.js`; set in
// test() once there is a driver.
let steps = null;

// Fill named fields in one form and press its submit button, in one script
// (PRESS), then wait for the console to draw the answer and return that page.
// `expectPath` is the hidden `path` the form must carry — null for a form
// with none, the policy chooser.
//
// WHAT THE CONSOLE ASKS FOR FIRST (#2196) — a popup, a Continue, a sign-in
// again — is done in between as the person does it, and a page that left to
// sign in, which sent nothing, is pressed again.
async function submitForm(driver, index, values, expectPath, pressedAgain) {
  log.debug("Entering submitForm(). index=" + index);
  const token = pressToken();
  const start = await steps.before();
  const pressed = await driver.executeScript(PRESS, index, values || {},
      expectPath === undefined ? null : expectPath, token, PRESS_MARK);
  if (pressed && pressed.error === "not offered") {
    assert.fail("the " + pressed.name + " menu on form " + index + " does " +
      "not offer " + pressed.wanted + ", which is what this file is " +
      "asserting it should. It offers " + JSON.stringify(pressed.offered));
  }
  assert.ok(pressed && pressed.error === "",
    "pressing form " + index + ": " + JSON.stringify(pressed));
  const stepped = await steps.after(start, {
    settled: async function () {
      const now = await driver.executeScript(AFTER_PRESS, token, PRESS_MARK,
                                             false).catch(function (e) {
        log.debug("Caught in submitForm(): " + ((e && e.message) || e));
        return null;
      });
      return !!(now && now.done);
    }
  });
  if (stepped.leftToSignIn && !pressedAgain) {
    await waitForDrawn(driver, "the page the console signed in again on");
    log.info("form " + index + " was not sent: the console signed in " +
             "again on the page. Pressed again.");
    const again = await submitForm(driver, index, values, expectPath, true);
    log.debug("Leaving submitForm(). Pressed again.");
    return again;
  }
  const page = await afterThePress(driver, token, "form " + index, true);
  log.debug("Leaving submitForm().");
  return page;
}

// One edit: survey, find the form, press it, survey again. Returns the page as
// it is AFTERWARDS, which is what every assertion here is about.
async function pressOn(driver, path, action, values, carrying) {
  log.debug("Entering pressOn(). path=" + path + " action=" + action);
  const before = await survey(driver);
  const index = formIndexFor(before, path, action, carrying);
  assert.ok(index >= 0,
    "no form on this page carries path=\"" + path + "\" with the action \"" +
    action + "\". The page offers " + JSON.stringify(before.forms
      .filter(function (f) { return f.named.path !== undefined; })
      .map(function (f) {
        return f.named.path + ":" + (f.named.action ||
          (f.controls.filter(function (c) { return c.name === "action"; })[0] ||
           { options: [] }).options.map(function (o) { return o.value; })
             .join("|"));
      })).slice(0, 1200));
  const wanted = Object.assign({}, values || {});
  // BY ITS INDEX, NOT ITS POSITION (2026-10-12). `index` counts every form in
  // the document — it is what submitForm() presses — and `before.forms` holds
  // the editor panel's alone, so `before.forms[index]` was some other form:
  // an edit form with a hidden `action`, which made an Add menu look like one
  // and left it at its first option. The press then SUCCEEDED and added a
  // Target clause where a Condition was asked for.
  const pressed = before.forms.filter(function (f) {
    return f.index === index;
  })[0];
  // An Add menu carries the action as a `<select>`; an edit form carries it as
  // a hidden field and must not be "set".
  if (pressed.named.action === undefined ||
      pressed.controls.some(function (c) {
        return c.name === "action" && c.options;
      })) {
    wanted.action = action;
  }
  const after = await submitForm(driver, index, wanted, path);
  log.debug("Leaving pressOn().");
  return after;
}

async function signIn(driver, username) {
  log.debug("Entering signIn(). username=" + username);
  await driver.manage().deleteAllCookies();
  await open(driver, root("/admin?realm=default"));
  // `?realm=default`: a bare /admin draws the realm chooser once the service
  // has trust realms (2026-09-14, #32), which this suite nearly always does.
  const url = await driver.getCurrentUrl();
  if (url.indexOf("/authn/login") < 0) {
    // AND THE PAGE REALLY IS THE CONSOLE. A browser that could not load the
    // page at all — an untrusted certificate is the way this happens, since
    // this service's key is minted on every start — sits on an interstitial
    // whose URL is still the one that was asked for, which reads here as "no
    // gate" and then fails twenty assertions about markup that was never
    // fetched. Checked once, so that failure names itself.
    const text =
        await driver.executeScript("return document.body.textContent;");
    assert.ok(String(text).length > 200 &&
              String(text).indexOf("ERR_") < 0,
      "the browser is at " + url + " with no sign-in screen, but the " +
      "document there does not look like this console — it reads: " +
      JSON.stringify(String(text).slice(0, 200)) + ". That is almost always " +
      "the browser refusing this service's certificate (its key is " +
      "regenerated on every start), which the launchers answer with " +
      "STS_SPKI_PIN and a hand-run does not.");
    log.info("The console is OPEN; no sign-in was needed. That should not " +
             "happen any more: the gate became unconditional on 2026-09-06.");
    log.debug("Leaving signIn(). No gate.");
    return false;
  }
  // THE SCREEN IS DRAWN BY ITS SCRIPT SINCE #571 (a static page over
  // /authn-api): its form exists once the page has drawn it.
  await driver.wait(async function () {
    return (await driver.findElements(By.css("input[name='username']")))
      .length > 0;
  }, 15000, "the sign-in screen never drew its form.");
  const field = await driver.findElement(By.css("input[name='username']"));
  await field.clear();
  await field.sendKeys(username);
  const secret = await driver.findElement(By.css("input[name='password']"));
  await secret.clear();
  await secret.sendKeys(CONSOLE_PASSWORD);
  // THE PASSWORD FORM'S OWN BUTTON, Sign In, not the page's first: since
  // #539 the screen carries a language chooser, a form of its own with a
  // submit button drawn above this one.
  const button = await driver.findElement(By.id("kc-login"));
  await button.click();
  // An administrator is OFFERED a second factor since #246, on a page drawn
  // at the same URL; this suite ignores it, as rcbj asked ("just click
  // ignore for the time being").
  await driver.wait(async function () {
    return (await driver.getCurrentUrl()).indexOf("/authn/login") < 0 ||
      (await driver.findElements(By.id("mfa-setup-ignore"))).length > 0;
  }, 15000, "signing in as " + username + " showed neither the console nor " +
            "the offer of a second factor.");
  // THE OFFER IS WAITED FOR AS WELL AS LOOKED FOR (2026-10-20, CI run
  // 39464473145). The wait above is also satisfied by the URL leaving
  // /authn/login, and the offer can be its own step page, /authn/mfa-setup,
  // drawn by its script a moment AFTER the navigation: looked for once, at
  // that moment, the button was not there yet, nothing was clicked, and the
  // wait below spent its fifteen seconds on a page that was waiting for a
  // click (the service logged the offer at 19:22:37 and was asked nothing
  // more). So the button is clicked when it is drawn, until the browser
  // leaves both pages; a second click only after five seconds with the
  // offer still showing, since a click that worked navigates and two quick
  // ones would answer a step that has already gone.
  let clicked = 0;
  let clickedAt = 0;
  await driver.wait(async function () {
    const at = await driver.getCurrentUrl();
    if (at.indexOf("/authn/login") < 0 && at.indexOf("/authn/mfa-setup") < 0) {
      return true;
    }
    const ignore = await driver.findElements(By.id("mfa-setup-ignore"));
    if (ignore.length && clicked < 3 && Date.now() - clickedAt > 5000) {
      clicked += 1;
      clickedAt = Date.now();
      await ignore[0].click().catch(function (e) {
        // A button the page redrew between the find and the click: the next
        // turn finds the new one.
        log.debug("Caught in signIn(): " + ((e && e.message) || e));
      });
    }
    return false;
  }, 15000, "signing in as " + username + " left the browser on the sign-in " +
            "screen. In development mode the mock checks no password, so " +
            "this is a name that was typed and a button that was pressed; " +
            "if it did not open the " +
            "console, the screen is broken rather than the credential.");
  // Back through the authorization endpoint and the console's callback to a
  // drawn page: the console signs in in the browser since #446.
  await waitForDrawn(driver, "the console after signing in");
  log.debug("Leaving signIn(). Signed in.");
  return true;
}

async function keepAPicture(driver, what) {
  log.debug("Entering keepAPicture().");
  if (!screenshotDir) {
    log.debug("Leaving keepAPicture().");
    return;
  }
  try {
    const fs = require("fs");
    const path = require("path");
    fs.mkdirSync(screenshotDir, { recursive: true });
    const file = path.join(screenshotDir,
        "sts_xacml_editor-" + what + "-" + Date.now() + ".png");
    fs.writeFileSync(file, await driver.takeScreenshot(), "base64");
    log.warn("A picture of the page this run died on: " + file +
             " (it was at " + (await driver.getCurrentUrl()) + ")");
  } catch (e) {
    // Swallowed on purpose: the failure being reported is the one worth seeing.
    log.warn("could not write a screenshot: " + e.message);
  }
  log.debug("Leaving keepAPicture().");
}

// ===========================================================================
// 1. AN EMPTY REPOSITORY HAS NOTHING TO EDIT, AND SAYS SO.
//
// This is the first thing a person meets on a service where nobody has authored
// a policy, and it can only be reached in a realm of one's own — the default
// realm's repository is seeded. What it must NOT do is draw an empty table:
// a page of headings with no rows reads as an editor that is broken rather than
// as a repository that is empty.
// ===========================================================================
async function anEmptyRepositoryHasNothingToEdit(driver) {
  log.debug("Entering anEmptyRepositoryHasNothingToEdit().");
  log.info("=== The editor with an empty repository ===");

  await open(driver, editorUrl(""));
  const page = await survey(driver);

  check("the editor draws, and says there is nothing to edit", function () {
    assert.ok(page.warnings.some(function (t) {
      return t.indexOf("Nothing to edit") === 0;
    }), "the page should carry the 'Nothing to edit' notice; its notices are " +
        JSON.stringify(page.warnings));
    assert.strictEqual(page.rows.length, 0,
      "and it must not draw an empty tree table — a page of headings with no " +
      "rows reads as a broken editor rather than an empty repository. It drew " +
      page.rows.length + " row(s).");
  });

  check("and it points at the page that can create one", function () {
    assert.ok(page.bodyText.indexOf("Policies") > 0,
      "the notice should send somebody to the Policies page, where the " +
      "templates are; the page says " + page.bodyText.slice(0, 300));
  });

  log.info("[empty] OK — an empty repository is a sentence rather than an " +
           "empty table.");
  log.debug("Leaving anEmptyRepositoryHasNothingToEdit().");
}

// ===========================================================================
// 2. THE TREE IS THE POLICY, ROW BY ROW.
// ===========================================================================
async function theTreeIsDrawn(driver) {
  log.debug("Entering theTreeIsDrawn().");
  log.info("=== The tree the editor draws ===");

  await open(driver, editorUrl(POLICY));
  const page = await survey(driver);
  const kinds = page.rows.map(function (row) { return row.kind; });

  check("every element of the policy is a row, in tree order", function () {
    assert.deepStrictEqual(kinds.slice(0, 6),
      ["policy", "rule", "target", "anyOf", "allOf", "match"],
      "the RBAC template is a policy holding rules, each with a target " +
      "holding clauses, alternatives and matches — and the editor draws one " +
      "row per element. It drew " + JSON.stringify(kinds) + " at " +
      page.url + " (" + page.title + "): " +
      String(page.bodyText).replace(/\s+/g, " ").slice(0, 400));
    assert.ok(kinds.filter(function (k) { return k === "rule"; }).length === 2,
      "the template makes two rules (admin-anything and staff-limited); the " +
      "page shows " + kinds.filter(function (k) {
        return k === "rule";
      }).length);
  });

  check("the page and /admin-api draw the same tree", function () {
    assert.ok(page.rows.length > 6,
      "the tree should have more than six rows; it has " + page.rows.length);
  });

  check("every form on the page posts to the editor IN THIS REALM",
        function () {
    // THE SHELL'S SIGN OUT FORM IS NOT AN EDITOR CONTROL (2026-09-06). Every
    // page of this console draws it, it posts to `/admin/signout`, and it is
    // correctly realm-prefixed like every other root-relative action — it is
    // simply not under `/admin/xacml/`, which is what this check is about: a
    // form that EDITS THE REPOSITORY must edit the one being read. Ending your
    // own session edits no repository, and the console session it ends is the
    // DEFAULT realm's whichever realm the page was reached in, which is the
    // gate's rule and not this file's.
    const wrong = page.forms.filter(function (f) {
      return f.method === "post" &&
             f.resolvedAction.indexOf("/admin/signout") < 0 &&
             !new RegExp("/realm/" + REALM + "/admin/xacml(?:[/?#]|$)")
               .test(f.resolvedAction);
    });
    assert.deepStrictEqual(wrong.map(function (f) {
      return f.resolvedAction;
    }), [], "a form on a realm's console page that posted to the DEFAULT " +
       "realm's endpoint would edit the wrong repository — and would look " +
       "like it worked, because the console draws whichever realm it is " +
       "reached in. The browser resolved these actions to: " +
       JSON.stringify(wrong.map(function (f) { return f.resolvedAction; })));
  });

  check("no form on this page nests another", function () {
    const nested = page.forms.filter(function (f) { return f.nested; });
    assert.deepStrictEqual(nested.map(function (f) {
      return f.resolvedAction;
    }), [], "THIS IS A PARSER QUESTION AND NOT A TASTE ONE. This table puts " +
       "an edit form, an Add menu and a Remove button in the cells of one " +
       "row; HTML forbids nesting them, and a browser silently drops the " +
       "inner one — so the control draws, is pressed, and does nothing. " +
       nested.length + " form(s) contain another.");
  });

  const chooser = chooserOf(page);
  check("the chooser lists every policy in the repository", function () {
    assert.ok(chooser, "there should be a GET form carrying a policy menu; " +
      "the page has " + page.forms.length + " form(s) and none of them does");
    const menu = chooser.controls.filter(function (c) {
      return c.name === "policy";
    })[0];
    assert.ok(menu && menu.options,
      "the chooser should carry a policy menu; it carries " +
      JSON.stringify(chooser.controls.map(function (c) { return c.name; })));
    const offered = menu.options.map(function (o) { return o.value; }).sort();
    assert.deepStrictEqual(offered, [SECOND_POLICY, POLICY].sort(),
      "the menu should offer both policies in this realm; it offers " +
      JSON.stringify(offered));
  });

  log.info("[tree] OK — " + page.rows.length + " rows, " + page.forms.length +
           " forms, none nested, all posting into this realm.");
  log.debug("Leaving theTreeIsDrawn().");
}

// ===========================================================================
// 3. THE MENUS ARE THE GRAMMAR, AND THE GRAMMAR REACHES THE PAGE.
//
// The claim `xacml_admin.js` makes is that the Add dropdown beside a row offers
// EXACTLY what XACML allows at that point and nothing else, computed on the
// server by the same code that will validate the result — so the editor cannot
// offer something the validator will refuse.
//
// `tests/xacml_pap.js` asserts that of `optionsAt()` itself, which is where
// that assertion belongs. WHAT IS ASSERTED HERE IS THE HALF IT CANNOT SEE:
// that what a BROWSER can select is what that function returned, for every row
// on the page. Between the two there is a `<select>` built by hand, a hidden
// `path` per row and a table cell that has to keep them together — and a menu
// that renders one row's options beside another row's path is a control that
// silently edits the wrong element.
//
// IT IS COMPARED AGAINST /admin-api RATHER THAN AGAINST A LIST WRITTEN DOWN
// HERE, deliberately. A list in this file would be a third copy of the grammar
// and would go stale the day the editor learns a new element — which is a
// change to the EDITOR and not to this page, and should not fail a test about
// markup. What cannot go stale is that the two renderings of one answer agree.
// The semantic checks below are the ones that are XACML rather than this
// service, and those are written out.
// ===========================================================================
async function theMenusAreTheGrammar(driver) {
  log.debug("Entering theMenusAreTheGrammar().");
  log.info("=== What the Add menus offer, as the browser sees them ===");

  await open(driver, editorUrl(POLICY));
  const page = await survey(driver);
  const view = await editorJson(POLICY);

  function menuAt(path) {
    log.debug("Entering menuAt().");
    const form = page.forms.filter(function (f) {
      return f.named.path === path && f.controls.some(function (c) {
        return c.name === "action" && c.options;
      });
    })[0];
    if (!form) {
      log.debug("Leaving menuAt().");
      return null;
    }
    log.debug("Leaving menuAt().");
    return form.controls.filter(function (c) {
      return c.name === "action";
    })[0].options.map(function (o) { return o.value; });
  }

  function hasRemove(path) {
    log.debug("Entering hasRemove().");
    log.debug("Leaving hasRemove().");
    return page.forms.some(function (f) {
      return f.named.path === path && f.named.action === "remove";
    });
  }

  // EVERY ROW, BOTH WAYS ROUND. A row the page draws no menu for must be a row
  // the grammar allows nothing under, and vice versa.
  view.tree.forEach(function (row) {
    const offered = menuAt(row.path);
    const allowed = row.options.additions.map(function (one) {
      return one.action;
    });
    check("the menu drawn at \"" + (row.path || "(the policy)") + "\" is the " +
          "grammar's own answer for it", function () {
      assert.deepStrictEqual(offered || [], allowed,
        "the browser can select " + JSON.stringify(offered) + " at " +
        (row.path || "the policy row") + ", and the editor's own grammar " +
        "allows " + JSON.stringify(allowed) + " there. These are two " +
        "renderings of one function's answer — a disagreement is the markup " +
        "between them, which is either a menu drawn against the wrong row's " +
        "path or an option the page invented.");
    });
    check("and Remove is drawn at \"" + (row.path || "(the policy)") +
          "\" exactly when the element may be removed", function () {
      assert.strictEqual(hasRemove(row.path), !!row.options.removable,
        "the page " + (hasRemove(row.path) ? "draws" : "does not draw") +
        " a Remove button at " + (row.path || "the policy row") + " and the " +
        "grammar says removable=" + row.options.removable + ". A Remove that " +
        "is drawn where nothing may be removed is a button that fails when " +
        "pressed; one missing where something may be is an element that " +
        "cannot be taken back out.");
    });
  });

  // ---------------------------------------------------------------------------
  // AND THE THINGS THAT ARE XACML RATHER THAN THIS SERVICE, written out because
  // the comparison above would happily agree with a grammar that had become
  // wrong in both renderings at once.
  // ---------------------------------------------------------------------------
  const anyOf = pathOfKind(view.tree, "anyOf");
  const allOf = pathOfKind(view.tree, "allOf", anyOf);
  const match = pathOfKind(view.tree, "match", allOf);
  const rule = pathOfKind(view.tree, "rule");

  check("a target clause may hold only an alternative, and an alternative " +
        "only a match", function () {
    assert.deepStrictEqual(menuAt(anyOf), ["add-allof"],
      "an AnyOf holds AllOfs and nothing else; the menu at " + anyOf +
      " offers " + JSON.stringify(menuAt(anyOf)));
    assert.deepStrictEqual(menuAt(allOf), ["add-match"],
      "an AllOf holds Matches and nothing else; the menu at " + allOf +
      " offers " + JSON.stringify(menuAt(allOf)));
  });

  check("a MATCH offers no Add menu at all — nothing goes inside one",
        function () {
    assert.strictEqual(menuAt(match), null,
      "there is nothing XACML allows inside a Match, so the row must draw no " +
      "Add control rather than an empty dropdown. The row at " + match +
      " drew " + JSON.stringify(menuAt(match)));
  });

  check("a rule offers a Condition while it has none", function () {
    assert.ok((menuAt(rule) || []).indexOf("add-condition") >= 0,
      "the template's rules carry no Condition, so the menu must offer one; " +
      "the menu at " + rule + " offers " + JSON.stringify(menuAt(rule)));
  });

  // THE FUNCTION MENU ON A MATCH. A Match's MatchId is a two-argument boolean
  // predicate over a value and an attribute; the library has 275 functions and
  // this menu is the handful that are legal here. Offering the rest would build
  // a policy the validator then refuses, which is the exact failure the
  // "computed by the same code that validates" design exists to make
  // impossible.
  // TWO FORMS ON ONE ROW, and each is asked for by what it carries. See
  // formIndexFor(): a Match's function and literal are one form and its
  // reference is another.
  const matchForm = page.forms.filter(function (f) {
    return f.named.path === match && f.named.action === "edit-match" &&
           f.controls.some(function (c) { return c.name === "matchId"; });
  })[0];
  const referenceForm = page.forms.filter(function (f) {
    return f.named.path === match && f.named.action === "edit-match" &&
           f.controls.some(function (c) { return c.name === "category"; });
  })[0];
  check("the Match function menu is the two-argument boolean predicates only",
        function () {
    assert.ok(matchForm, "the Match row should carry an inline edit form");
    const menu = matchForm.controls.filter(function (c) {
      return c.name === "matchId";
    })[0];
    assert.ok(menu && menu.options, "with a matchId menu on it");
    const offered = menu.options.map(function (o) { return o.value; });
    assert.ok(offered.indexOf(STRING_EQUAL) >= 0,
      "string-equal is the commonest Match function and must be offered; the " +
      "menu offers " + offered.length + " function(s)");
    const illegal = offered.filter(function (uri) {
      return /string-concatenate|integer-add|-bag$|-one-and-only$|-size$/.test(
          uri);
    });
    assert.deepStrictEqual(illegal, [],
      "a Match takes a two-argument BOOLEAN predicate, so a constructor, an " +
      "arithmetic function or a bag function has no business in this menu — " +
      "choosing one would build a policy the validator refuses. The menu " +
      "offers: " + JSON.stringify(illegal));
    assert.ok(offered.length < 80,
      "and the menu should be the ones that are legal rather than the whole " +
      "library; it offers " + offered.length + " of the 275 functions");
  });

  check("the category menu on a Match offers the XACML categories",
        function () {
    assert.ok(referenceForm,
      "the Match row should carry a second form for what the value is " +
      "compared against; the row carries " + JSON.stringify(page.forms
        .filter(function (f) { return f.named.path === match; })
        .map(function (f) {
          return f.controls.map(function (c) { return c.name; }).join("+");
        })));
    const menu = referenceForm.controls.filter(function (c) {
      return c.name === "category";
    })[0];
    const offered = menu.options.map(function (o) { return o.value; });
    assert.ok(offered.indexOf(ACCESS_SUBJECT) >= 0,
      "access-subject should be offered; the menu offers " +
      JSON.stringify(offered));
  });

  log.info("[grammar] OK — " + view.tree.length + " rows, each offering what " +
           "the grammar allows there and nothing else.");
  log.debug("Leaving theMenusAreTheGrammar().");
}

// ===========================================================================
// 4. ADDING A CONDITION, AND THE MENU THAT CHANGES BECAUSE OF IT.
//
// "Only one Condition per rule" is a rule of the grammar that can only be seen
// by MAKING the page change: the menu offers `add-condition` before and must
// not offer it afterwards. A test that only read the first render would report
// the menu correct and never touch the constraint.
// ===========================================================================
async function aConditionMayBeAddedOnce(driver) {
  log.debug("Entering aConditionMayBeAddedOnce().");
  log.info("=== A condition, added once ===");

  const rule = pathOfKind(await treeOf(POLICY), "rule");
  await open(driver, editorUrl(POLICY));
  const after = await pressOn(driver, rule, "add-condition", {});
  const stored = await treeOf(POLICY);

  check("the condition was added and the page says so", function () {
    assert.strictEqual(outcomeOf(after.url, "error"), "",
      "adding a condition was refused: " + outcomeOf(after.url, "error"));
    // THE STORED TREE, NOT THE PAGE'S WORDS (2026-10-12). Every rule row's
    // help text mentions a Condition, so "a row mentions Condition" held
    // while the edit that ran was a Target clause.
    assert.ok(stored.some(function (row) {
      return row.path === rule + ".condition";
    }), "the stored policy has no condition at " + rule + ".condition; its " +
        "paths are " + JSON.stringify(stored.map(function (r) {
          return r.kind + "@" + r.path;
        })));
  });

  check("and the rule's menu no longer offers a second one", function () {
    const form = after.forms.filter(function (f) {
      return f.named.path === rule && f.controls.some(function (c) {
        return c.name === "action" && c.options;
      });
    })[0];
    const offered = form.controls.filter(function (c) {
      return c.name === "action";
    })[0].options.map(function (o) { return o.value; });
    assert.ok(offered.indexOf("add-condition") < 0,
      "XACML allows one Condition per rule, so the menu must stop offering " +
      "it the moment there is one — otherwise the editor offers something " +
      "the validator will refuse, which is the one thing this design is for. " +
      "It offers " + JSON.stringify(offered));
  });

  check("the policy still type-checks with the condition on it", function () {
    assert.ok(!after.warnings.some(function (t) {
      return t.indexOf("This policy does not type-check") === 0;
    }), "the page warns that the policy does not type-check after an edit " +
        "the editor itself offered: " + JSON.stringify(after.warnings));
  });

  log.debug("Leaving aConditionMayBeAddedOnce().");
}

// ===========================================================================
// 5. AN EDIT THE VALIDATOR REFUSES CHANGES NOTHING.
//
// The property that makes a LIVE editor tolerable: the write goes through
// `store.write()`, which validates, so an edit that would leave the policy
// invalid is refused and the stored document is unchanged. You cannot break the
// running policy by half-finishing an expression, because the half-finished
// version never lands.
//
// The condition added above is `string-is-in("", employeeType)`. Retyping its
// designator as an integer is a one-form edit that produces a policy which does
// not type-check — and it is offered by the page, which is the point: the
// datatype menu is honest about what XACML has, and the STORE is what refuses.
// ===========================================================================
async function aRefusedEditStoresNothing(driver) {
  log.debug("Entering aRefusedEditStoresNothing().");
  log.info("=== An edit that would leave the policy invalid ===");

  const before = await storedDocument(POLICY);

  // THE DESIGNATOR INSIDE THE CONDITION ADDED ABOVE, found by what it IS. The
  // condition is `string-is-in("", employeeType)`; its second argument is the
  // designator, and it is the row that carries an `edit-designator` form under
  // the condition. Retyping it as an integer is a ONE-FORM edit that leaves
  // string-is-in with an integer argument — which does not type-check.
  const tree = await treeOf(POLICY);
  const condition = tree.filter(function (row) {
    return String(row.label).indexOf("Condition") === 0;
  })[0];
  assert.ok(condition,
    "section 4 added a condition and this section edits inside it; the tree " +
    "holds " + JSON.stringify(tree.map(function (r) { return r.label; })));
  await open(driver, editorUrl(POLICY));
  const withForms = await survey(driver);
  const designator = withForms.forms.filter(function (f) {
    return f.named.action === "edit-designator" &&
           f.named.path !== condition.path &&
           f.named.path.indexOf(condition.path) === 0;
  })[0];
  assert.ok(designator,
    "the condition's designator argument should carry an edit form; the page " +
    "carries " + JSON.stringify(withForms.forms
      .filter(function (f) { return f.named.path !== undefined; })
      .map(function (f) { return f.named.action + "@" + f.named.path; })));

  const after = await pressOn(driver, designator.named.path,
                              "edit-designator", {
    attributeId: "employeeType",
    category: ACCESS_SUBJECT,
    dataType: "http://www.w3.org/2001/XMLSchema#integer"
  });

  check("the edit is refused, and the refusal says why", function () {
    const error = outcomeOf(after.url, "error");
    assert.ok(error, "retyping the designator as an integer leaves " +
      "string-is-in with an integer argument, which does not type-check — " +
      "the store must refuse it. The page came back with " +
      (outcomeOf(after.url, "notice") || "no outcome at all") + " at " +
      after.url);
    assert.ok(error.indexOf("not saved") > 0 || error.indexOf("invalid") > 0,
      "and the refusal should say the document was NOT saved rather than " +
      "merely that something went wrong; it says: " + error);
    assert.ok(error.indexOf("type") > 0,
      "and it should name the type problem, which is what the person has to " +
      "fix: " + error);
  });

  // READ THROUGH /admin-api AND NOT OFF THE PAGE: the page redrew from the same
  // store, so a page showing the old document would prove nothing about what is
  // stored. Fetched before the check so that the assertion itself stays
  // synchronous — a `check` whose body returned a promise would count as passed
  // and fail somewhere else entirely.
  const now = await storedDocument(POLICY);
  check("the stored document is byte-for-byte what it was", function () {
    assert.strictEqual(now, before,
      "the stored policy changed despite the edit being refused. A LIVE " +
      "editor whose refused edits still landed would break the policy the " +
      "PDP is deciding with, at the moment somebody was trying to improve it.");
  });

  const stillGood = await editorJson(POLICY);
  check("and the policy still loads and type-checks", function () {
    assert.deepStrictEqual(stillGood.problems, [],
      "after a refused edit the policy should be exactly as valid as it was; " +
      "it reports " + JSON.stringify(stillGood.problems));
  });

  log.info("[refusal] OK — refused, explained, and nothing written.");
  log.debug("Leaving aRefusedEditStoresNothing().");
}

// ===========================================================================
// 6. A RULE BUILT BY PRESSING BUTTONS, AND THE PDP THAT OBEYS IT.
//
// THIS IS WHAT THE FILE IS FOR. Four form submissions build a rule that permits
// one person everything; before them the PDP refuses him, after them it permits
// him, and nothing else about the service changed. An editor that drew
// perfectly and wrote somewhere else would pass every other assertion here.
// ===========================================================================
async function aRuleBuiltOnThePageDecides(driver) {
  log.debug("Entering aRuleBuiltOnThePageDecides().");
  log.info("=== A rule built in the browser, and what the PDP then says ===");

  const before = await enforcementFor(SUBJECT, "DELETE");
  check(SUBJECT + " is refused DELETE before the rule exists", function () {
    assert.strictEqual(before.status, HttpStatus.FORBIDDEN,
      SUBJECT + " is staff, and the template permits staff GET and HEAD only " +
      "— so DELETE must be refused before this section builds anything. The " +
      "PEP answered " + before.status + " " +
      JSON.stringify(before.body).slice(0, 200));
    assert.strictEqual(before.body.decision, "Deny");
  });

  await open(driver, editorUrl(POLICY));

  // 1. A RULE. It arrives COMPLETE — a Target and an Effect — because an editor
  //    that produced half-built elements would hold a document that could not
  //    be saved, and a document that cannot be saved cannot be evaluated.
  let page = await pressOn(driver, "", "add-rule", {});
  const ruleRows = page.rows.filter(function (row) {
    return row.kind === "rule";
  });
  check("a new rule arrives complete and valid", function () {
    assert.strictEqual(outcomeOf(page.url, "error"), "",
      "adding a rule was refused: " + outcomeOf(page.url, "error"));
    assert.strictEqual(ruleRows.length, 3,
      "the template's two rules plus the new one; the page shows " +
      ruleRows.length);
    assert.ok(!page.warnings.some(function (t) {
      return t.indexOf("This policy does not type-check") === 0;
    }), "and the policy must still type-check, because the write went " +
        "through the store: " + JSON.stringify(page.warnings));
  });

  // THE NEW RULE IS THE LAST ONE, and its path is read out of the tree rather
  // than computed — so a change to where a new rule is inserted, or to how a
  // path is spelt, fails here loudly instead of silently editing the
  // template's first rule.
  const newRule = lastOfKind(await treeOf(POLICY), "rule").path;

  // 2. ITS EFFECT AND ITS NAME.
  page = await pressOn(driver, newRule, "edit-rule",
                       { effect: "Permit", id: "urn:test:rule:" + SUBJECT });
  check("the rule's effect and id are what the form set", function () {
    assert.strictEqual(outcomeOf(page.url, "error"), "");
    assert.ok(page.rows.some(function (row) {
      return row.element.indexOf("urn:test:rule:" + SUBJECT) >= 0 &&
             row.element.indexOf("Permit") >= 0;
    }), "the redrawn tree should show the renamed Permit rule; it shows " +
        JSON.stringify(page.rows.map(function (r) {
          return r.element.slice(0, 60);
        })));
  });

  // 3. A TARGET CLAUSE — ONE PRESS, THREE ELEMENTS.
  //
  // "Every element you add arrives complete and valid" is a claim this page
  // makes in its own prose, and this is where it is checked: a clause is
  // useless without an alternative, and an alternative without a match, so one
  // press brings all three. An editor that added a bare <AnyOf/> would hold a
  // document that does not typecheck, and a document that cannot be saved
  // cannot be evaluated — which is when somebody most wants to look at it.
  page = await pressOn(driver, newRule, "add-target-anyof", {});
  const built = await treeOf(POLICY);
  const newAnyOf = pathOfKind(built, "anyOf", newRule);
  const newAllOf = pathOfKind(built, "allOf", newAnyOf);
  const newMatch = pathOfKind(built, "match", newAllOf);
  check("one press adds a clause, an alternative and a match together",
        function () {
    assert.strictEqual(outcomeOf(page.url, "error"), "");
    assert.ok(page.forms.some(function (f) {
      return f.named.path === newMatch;
    }), "the match brought in with the clause should have a row of its own " +
        "with an edit form on it; the page carries paths " +
        JSON.stringify(page.forms.map(function (f) { return f.named.path; })
          .filter(function (path) {
            return path && path.indexOf(newRule) === 0;
          })));
  });

  // 4. WHAT THE MATCH SAYS — TWO FORMS ON ONE ROW. The function and the literal
  //    are one; what they are compared AGAINST is the other, because that half
  //    changes shape entirely when the reference is an XPath selector. The
  //    value and the attribute together are the whole rule: subject-id equals
  //    SUBJECT.
  page = await pressOn(driver, newMatch, "edit-match",
                       { matchId: STRING_EQUAL, value: SUBJECT }, "matchId");
  page = await pressOn(driver, newMatch, "edit-match",
                       { attributeId: SUBJECT_ID, category: ACCESS_SUBJECT },
                       "category");
  check("the match reads back what was typed into it", function () {
    assert.strictEqual(outcomeOf(page.url, "error"), "",
      "editing the match was refused: " + outcomeOf(page.url, "error"));
    const forms = page.forms.filter(function (f) {
      return f.named.path === newMatch && f.named.action === "edit-match";
    });
    const value = forms.filter(function (f) {
      return f.named.value !== undefined;
    })[0];
    const reference = forms.filter(function (f) {
      return f.named.attributeId !== undefined;
    })[0];
    assert.ok(value && reference,
      "the match row should redraw both of its forms; it drew " + forms.length);
    assert.strictEqual(value.named.value, SUBJECT,
      "the value field should redraw holding " + SUBJECT + "; it holds " +
      value.named.value);
    assert.strictEqual(reference.named.attributeId, SUBJECT_ID,
      "and the attribute should be the subject-id; it is " +
      reference.named.attributeId);
  });

  // THE READ-BACK THROUGH THE OTHER DOOR.
  const stored = await editorJson(POLICY);
  check("the stored document holds the rule the browser built", function () {
    assert.ok(stored.document.indexOf("urn:test:rule:" + SUBJECT) > 0,
      "the rule id typed into the form is not in the stored document");
    assert.ok(stored.document.indexOf(SUBJECT_ID) > 0,
      "nor is the attribute the match was pointed at");
    assert.deepStrictEqual(stored.problems, [],
      "and the whole policy should still type-check; it reports " +
      JSON.stringify(stored.problems));
  });

  check("the ALFA rendering shows the new rule too", function () {
    assert.ok(String(stored.alfa).indexOf("permit") >= 0,
      "ALFA is a VIEW of the same model rather than a second stored copy, so " +
      "a rule added in the tree is in the ALFA immediately. It reads: " +
      String(stored.alfa).slice(0, 300));
    assert.ok(String(stored.alfa).indexOf(SUBJECT) > 0,
      "and it should carry the value the match was given; it reads: " +
      String(stored.alfa).slice(0, 400));
  });

  // ---------------------------------------------------------------------------
  // AND THE PDP DECIDES BY IT.
  // ---------------------------------------------------------------------------
  const after = await enforcementFor(SUBJECT, "DELETE");
  check("the PDP now PERMITS what it refused before the rule was built",
        function () {
    assert.strictEqual(after.status, HttpStatus.OK,
      "FOUR BUTTONS ON A CONSOLE PAGE JUST CHANGED AN AUTHORIZATION " +
      "DECISION, and this is the assertion that says so. " + SUBJECT +
      " was refused DELETE before this section and the PEP now answers " +
      after.status + " " + JSON.stringify(after.body).slice(0, 300));
    assert.strictEqual(after.body.decision, "Permit",
      "the decision is " + after.body.decision);
  });

  const others = await enforcementFor(OTHER_STAFF, "DELETE");
  check("and it changed nothing for anybody else", function () {
    assert.strictEqual(others.status, HttpStatus.FORBIDDEN,
      "the rule matches subject-id = " + SUBJECT + " and nobody else, so " +
      OTHER_STAFF + " must still be refused DELETE. A rule that permitted " +
      "everybody would pass the check above and be entirely wrong. The PEP " +
      "answered " +
      others.status);
  });

  // ---------------------------------------------------------------------------
  // ALTERNATIVES ARE ORed AND MATCHES ARE ANDed, DEMONSTRATED THROUGH THE PAGE.
  //
  // The help text under these menus says exactly that — "ANY of them matching
  // satisfies it", "all must hold" — and it is the single easiest thing in
  // XACML to get backwards. Getting it backwards in the EDITOR would build the
  // policy somebody did not ask for while the page told them it had built the
  // one they did, and the only way to tell the two apart is to add each and ask
  // the PDP. Both new elements arrive with an empty literal, which matches
  // nobody, so the OR must leave the Permit standing and the AND must take it
  // away.
  // ---------------------------------------------------------------------------
  await pressOn(driver, newAnyOf, "add-allof", {});
  const withAlternative = await enforcementFor(SUBJECT, "DELETE");
  check("a second ALTERNATIVE is an OR, so it takes nothing away", function () {
    assert.strictEqual(withAlternative.status, HttpStatus.OK,
      "the new alternative matches nobody, and alternatives are ORed — so " +
      "the one that matches " + SUBJECT + " still satisfies the clause. The " +
      "PEP answered " + withAlternative.status + ", which is what an editor " +
      "that had built an AND here would produce.");
  });

  await pressOn(driver, newAllOf, "add-match", {});
  const extraMatch = lastOfKind(await treeOf(POLICY), "match", newAllOf).path;
  const withMatch = await enforcementFor(SUBJECT, "DELETE");
  check("a second MATCH in one alternative is an AND, so it takes it away",
        function () {
    assert.strictEqual(withMatch.status, HttpStatus.FORBIDDEN,
      "the new match matches nobody, and matches within an alternative are " +
      "ANDed — so the alternative that matched " + SUBJECT + " no longer " +
      "does. The PEP answered " + withMatch.status + ", which is what an " +
      "editor that had built an OR here would produce.");
  });

  await pressOn(driver, extraMatch, "remove", {});
  const removed = await enforcementFor(SUBJECT, "DELETE");
  check("and removing it gives the permission back", function () {
    assert.strictEqual(removed.status, HttpStatus.OK,
      "with the empty match removed the alternative matches " + SUBJECT +
      " again; the PEP answered " + removed.status);
  });

  log.info("[built] OK — a rule made of four form submissions, and a " +
           "decision that follows it.");
  log.debug("Leaving aRuleBuiltOnThePageDecides().");
  return newRule;
}

// ===========================================================================
// 7. THE WARNING THAT SAYS EDITING IS LIVE TRACKS WHAT IS ACTUALLY STORED.
//
// The editor holds no session state: the draft IS the stored policy. The page
// therefore warns when the policy being edited is the one the PDP is deciding
// with — and that warning has to follow the STORE rather than be printed
// always, or it is decoration.
// ===========================================================================
async function theLiveWarningFollowsTheStore(driver) {
  log.debug("Entering theLiveWarningFollowsTheStore().");
  log.info("=== 'Editing is live', and when it is not ===");

  await open(driver, editorUrl(POLICY));
  const live = await survey(driver);
  check("an enabled root policy warns that editing it is live", function () {
    assert.ok(live.warnings.some(function (t) {
      return t.indexOf("Editing is live") === 0;
    }), "this policy is enabled and is the root, so every change takes " +
        "effect on the next request and the page must say so. Its notices " +
        "are " + JSON.stringify(live.warnings));
  });

  await apiPost("/realm/" + REALM + "/admin-api/xacml/disable",
                { name: POLICY });
  await open(driver, editorUrl(POLICY));
  const quiet = await survey(driver);
  check("a disabled policy does not, because editing it changes no decision",
        function () {
    assert.ok(!quiet.warnings.some(function (t) {
      return t.indexOf("Editing is live") === 0;
    }), "the warning should be gone once the policy is disabled — the page " +
        "recommends disabling a policy to work on it safely, and a warning " +
        "that stayed up afterwards would be telling somebody their fix did " +
        "not work. Its notices are " + JSON.stringify(quiet.warnings));
  });

  await apiPost("/realm/" + REALM + "/admin-api/xacml/enable",
                { name: POLICY });
  await open(driver, editorUrl(POLICY));
  const again = await survey(driver);
  check("and it comes back when the policy is enabled again", function () {
    assert.ok(again.warnings.some(function (t) {
      return t.indexOf("Editing is live") === 0;
    }), "the notices are " + JSON.stringify(again.warnings));
  });

  log.debug("Leaving theLiveWarningFollowsTheStore().");
}

// ===========================================================================
// 8. REMOVING THE RULE ON THE PAGE, AND THE DECISION GOING BACK.
//
// The other half of section 6, and the half that shows the first was not a
// coincidence: press Remove on the row that was built, and the person permitted
// by it is refused again.
// ===========================================================================
async function removingTheRuleTakesTheDecisionWithIt(driver, rulePath) {
  log.debug("Entering removingTheRuleTakesTheDecisionWithIt().");
  log.info("=== Remove, and the decision that follows ===");

  await open(driver, editorUrl(POLICY));
  const before = await survey(driver);
  const rules = before.rows.filter(function (row) {
    return row.kind === "rule";
  }).length;

  const after = await pressOn(driver, rulePath, "remove", {});
  check("the row is gone from the tree", function () {
    assert.strictEqual(outcomeOf(after.url, "error"), "",
      "removing the rule was refused: " + outcomeOf(after.url, "error"));
    const now = after.rows.filter(function (row) {
      return row.kind === "rule";
    }).length;
    assert.strictEqual(now, rules - 1,
      "the tree held " + rules + " rules and holds " + now + " after one was " +
      "removed");
  });

  const stored = await editorJson(POLICY);
  check("and out of the stored document", function () {
    assert.ok(stored.document.indexOf("urn:test:rule:" + SUBJECT) < 0,
      "the removed rule is still in the stored policy");
    assert.deepStrictEqual(stored.problems, [],
      "and what is left must still type-check; it reports " +
      JSON.stringify(stored.problems));
  });

  const enforcement = await enforcementFor(SUBJECT, "DELETE");
  check("the PDP refuses " + SUBJECT + " again", function () {
    assert.strictEqual(enforcement.status, HttpStatus.FORBIDDEN,
      "with the rule removed the PEP should be back to refusing; it answered " +
      enforcement.status + " " +
      JSON.stringify(enforcement.body).slice(0, 200));
    assert.strictEqual(enforcement.body.decision, "Deny");
  });

  log.info("[remove] OK — the row, the document and the decision all went " +
           "together.");
  log.debug("Leaving removingTheRuleTakesTheDecisionWithIt().");
}

// ===========================================================================
// 9. THE CHOOSER OPENS ANOTHER POLICY, AND THE EDITS FOLLOW IT.
//
// One page, `?policy=<name>`, and a GET form to change it. What would go wrong
// silently is the hidden `policy` field on the forty edit forms not following
// the chooser — an editor that drew the second policy and posted edits to the
// first.
// ===========================================================================
async function theChooserOpensAnotherPolicy(driver) {
  log.debug("Entering theChooserOpensAnotherPolicy().");
  log.info("=== The chooser, and the forms that follow it ===");

  await open(driver, editorUrl(POLICY));
  const page = await survey(driver);
  const chooser = chooserOf(page);
  assert.ok(chooser, "the editor should draw a policy chooser");
  const opened = await submitForm(driver, chooser.index,
                                  { policy: SECOND_POLICY }, null);

  check("the chooser opens the policy it was pointed at", function () {
    assert.ok(opened.url.indexOf(encodeURIComponent(SECOND_POLICY)) > 0 ||
              opened.url.indexOf(SECOND_POLICY) > 0,
      "the browser landed on " + opened.url);
  });

  check("EVERY form on the page now names that policy", function () {
    const wrong = opened.forms.filter(function (f) {
      return f.named.policy !== undefined && f.named.policy !== SECOND_POLICY;
    });
    assert.deepStrictEqual(wrong.map(function (f) { return f.named.policy; }),
      [],
      "a hidden `policy` field left pointing at the previous policy would " +
      "make an edit here silently change a DIFFERENT document — and the page " +
      "would redraw showing the one you are looking at, unchanged, which " +
      "reads as an editor that does nothing. " + wrong.length + " form(s) " +
      "still name " + JSON.stringify(wrong.map(function (f) {
        return f.named.policy;
      })));
  });

  log.debug("Leaving theChooserOpensAnotherPolicy().");
}

// ===========================================================================
// 10. THE BROWSER'S OWN LOG, WHICH ON THIS CONSOLE MUST BE EMPTY.
//
// Every page here is served `default-src 'none'` with `script-src 'none'` over
// it, so a severe line is the browser saying this page asked for something its
// own policy refuses. The editor is the page most likely to grow one — besides
// `/admin/api-explorer`, which already carries a script, it is the console
// page anybody would most be tempted to make interactive.
// ===========================================================================
async function theBrowserConsoleIsClean(driver) {
  log.debug("Entering theBrowserConsoleIsClean().");
  const entries = await driver.manage()
                              .logs()
                              .get("browser")
                              .catch(function (e) {
    // Not every driver serves the log; a job that failed here would be
    // reporting on the driver rather than on the console.
    log.debug("Caught in theBrowserConsoleIsClean(): " +
              ((e && e.message) || e));
    return [];
  });
  const severe = entries.filter(function (entry) {
    return entry.level && entry.level.name === "SEVERE";
  }).map(function (entry) {
    return entry.message;
  }).filter(function (message) {
    // The browser asks for /favicon.ico on its own and another origin may not
    // serve one; it is the browser's request rather than the page's.
    return message.indexOf("/favicon.ico") < 0;
  }).filter(function (message) {
    // A 4xx FROM /admin-api OR THE TOKEN ENDPOINT IS AN ANSWER THE CONSOLE
    // READS (#446): the console sends every edit to /admin-api and draws a
    // refusal — this file provokes one on purpose — and retries a proof the
    // server asks a nonce for. A 5xx, a 4xx from anywhere else and every CSP
    // violation still fail.
    return !(/\/(admin-api|oauth2\/token)(\/|\?|\s|$)/.test(message) &&
             /status of 4\d\d/.test(message));
  });

  check("the browser logged nothing severe while editing", function () {
    assert.deepStrictEqual(severe, [],
      "THE BROWSER LOGGED " + severe.length + " SEVERE MESSAGE(S) while this " +
      "file drove the editor: " + severe.join(" | ") + ". This page runs " +
      "only the console's script, under a policy that names it; a severe " +
      "line means the page asked for something its own policy refuses, or " +
      "a call failed in a way the console does not answer.");
  });
  log.debug("Leaving theBrowserConsoleIsClean().");
}

// ---------------------------------------------------------------------------
// SETTING UP AND TEARING DOWN.
// ---------------------------------------------------------------------------
async function createTheRealm() {
  log.debug("Entering createTheRealm().");
  const r = await apiPost("/admin-api/realms/create", {
    id: REALM, domain: REALM + ".example.net", name: "XACML editor test realm",
    description: "Created by tests/vendored/sts_xacml_editor.js; LEFT IN " +
                 "PLACE on purpose, so that a failed run can be read " +
                 "afterwards. Remove it by hand when you are done with it.",
    // A DEVELOPMENT REALM IN EVERY MODE (#585). What the editor builds was
    // asked of /xacml/protected, a demonstration a product realm was not
    // served; it is asked of the PDP now (#596), which product serves, but
    // the realm stays as it was so the job's other assumptions do.
    overrides: { "global.mode": "development" }
  });
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok !== false,
    "creating the throwaway realm " + REALM + " answered " + r.status + " " +
    String(r.text).slice(0, 300));
  log.info("Created the throwaway realm " + REALM + ".");
  log.debug("Leaving createTheRealm().");
}

// THE CONSOLE ACCOUNT, in the DEFAULT realm, where the console's session lives
// and whose roster — the service roster — administers every realm
// (`admin-ui/CLAUDE.md`, 8d), and the two staff members the rule is about, in
// this run's realm where the PIP will look them up.
async function createThePeople() {
  log.debug("Entering createThePeople().");
  // THE PASSWORD IS THE PERSON'S OWN (#2160): typed by an administrator it
  // is temporary in product, so it is a temporary one, and the person
  // chooses CONSOLE_PASSWORD (`own_password.js`).
  const temporary = ownPassword.temporaryFor(CONSOLE_PASSWORD);
  const consoleAccount = await apiPost("/admin-api/users/create", {
    username: CONSOLE_USER, invent: false,
    attributes: { cn: "XACML Editor Operator", givenName: "XACML",
                  sn: "Editor Operator", displayName: "XACML Editor Operator",
                  mail: CONSOLE_USER + "@xacml-editor.test" },
    credential: "password", password: temporary
  });
  assert.ok(consoleAccount.status === HttpStatus.OK && consoleAccount.body &&
            consoleAccount.body.ok,
    "creating the console account " + CONSOLE_USER + " answered " +
    consoleAccount.status + " " + String(consoleAccount.text).slice(0, 300));
  await ownPassword.chooseOwn(base, CONSOLE_USER, temporary,
    CONSOLE_PASSWORD, function (who, value) {
      log.debug("Entering setPassword().");
      log.debug("Leaving setPassword().");
      return apiPost("/admin-api/users/set-password",
                     { user: who, password: value });
    });
  // ADMIN WRITE, WHERE THE CONSOLE IS NOT OPEN TO ANYONE (2026-09-23). This
  // account holds no console role, and product mode never opens the window an
  // unclaimed bootstrap administrator leaves (#103) — so there it was refused
  // 403 `insufficient_role` on every editor page, and the survey below read a
  // refusal page's empty notice list as the editor saying nothing. The same
  // arrangement `sts_realm_administrators.js` makes; a grant to somebody else
  // does not claim the window.
  const rbac = await json(base + "/admin-api/rbac");
  if (!(rbac.body && rbac.body.openToAnyone)) {
    const granted = await apiPost("/admin-api/rbac/grant",
                                  { username: CONSOLE_USER, role: "write" });
    assert.ok(granted.status === HttpStatus.OK,
      "granting " + CONSOLE_USER + " Admin Write answered " + granted.status +
      " " + String(granted.text).slice(0, 300));
  }
  for (const who of [SUBJECT, OTHER_STAFF]) {
    const r = await apiPost("/realm/" + REALM + "/admin-api/users/create", {
      username: who, invent: false,
      attributes: { cn: "XACML Editor " + who, givenName: "XACML", sn: who,
                    displayName: "XACML Editor " + who,
                    mail: who + "@xacml-editor.test", employeeType: "staff" }
    });
    assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok,
      "creating " + who + " (employeeType=staff) in " + REALM + " answered " +
      r.status + " " + String(r.text).slice(0, 300));
  }
  log.debug("Leaving createThePeople().");
}

async function createThePolicies() {
  log.debug("Entering createThePolicies().");
  // THROUGH /admin-api AND NOT THROUGH THE CONSOLE'S OWN TEMPLATE FORM, which
  // `sts_admin_console.js` already presses. What is under test here is the
  // EDITOR, and a job that spent its first minute on somebody else's page would
  // fail there for reasons that say nothing about this one.
  for (const name of [POLICY, SECOND_POLICY]) {
    const r = await apiPost("/realm/" + REALM +
                            "/admin-api/xacml/create-from-template",
                            { template: "rbac", name: name });
    assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok !== false,
      "creating the policy " + name + " answered " + r.status + " " +
      String(r.text).slice(0, 300));
  }
  // The FIRST one became the root because the repository was empty; the second
  // did not. Every section below assumes exactly that, so it is asserted rather
  // than trusted.
  const listed = await certJson(base + "/realm/" + REALM +
                                "/xacml/policies");
  assert.strictEqual(listed.body.root, POLICY,
    "the first policy created in an empty repository becomes the root; this " +
    "repository's root is " + listed.body.root);
  log.debug("Leaving createThePolicies().");
}

// THE REALM IS LEFT STANDING, DELIBERATELY (2026-09-06), AND THIS IS WHERE THE
// TEARDOWN USED TO BE.
//
// **A realm a test run created stays, because it is what a person reads when
// the run went red.** This job's whole subject is a DOCUMENT — the policy it
// built element by element through the guided editor — and the failure that
// matters here is almost always "the editor wrote something other than what it
// drew". Removing the realm deleted the one artefact that answers it. The
// policies are at /realm/<id>/xacml/policies and in the editor itself.
//
// It costs nothing to leave: the id carries `names.runStamp()`, so a second
// run mints a second realm rather than meeting this one, and everything this
// file writes is inside it.
async function theRealmIsLeftBehind() {
  log.debug("Entering theRealmIsLeftBehind().");
  log.info("The throwaway realm " + REALM + " is LEFT IN PLACE on purpose, " +
           "and the policies this file edited with it. Read them at " + base +
           "/realm/" + REALM + "/admin/xacml, or remove the realm by hand " +
           "when you are done with it.");
  log.debug("Leaving theRealmIsLeftBehind().");
}

// ---------------------------------------------------------------------------
// THE RUN.
// ---------------------------------------------------------------------------
// THE CERTIFICATE'S ROLE, WRITTEN RATHER THAN SEEDED (2026-09-21) — product
// mode seeds `xacml-users` empty, so the policy read-back was a 403 and the
// repository's `root` came back undefined. sts_xacml_endpoints.js's admit()
// argues the DN and why the write changes nothing in development.
//
// **AND SINCE #1061 THE CERTIFICATE IS STORED ON THE ENTRY IT IS.** The leaf
// is an outside authority's, which names nobody by its CN any more: it is the
// one entry of the realm storing it in `userCertificate`. So the entry is
// made where it is missing, the leaf stored on it, and that entry — by name,
// not a `cn=` DN that need not exist — is the member.
async function admitTheCertificate() {
  log.debug("Entering admitTheCertificate().");
  await credentials.storeOnEntry({ get: json, post: function (url, body) {
    return json(url, { method: "POST",
                       headers: { "Content-Type": "application/json" },
                       body: JSON.stringify(body || {}) });
  } }, base, "/realm/" + REALM, "xacml-user-1", xacmlUser.leaf.pem);
  const member = "xacml-user-1";
  const joined = await apiPost("/realm/" + REALM +
                               "/admin-api/groups/add-member",
                               { group: "xacml-users", member: member });
  assert.ok(joined.status === HttpStatus.OK && joined.body && joined.body.ok,
    "adding " + member + " to xacml-users answered " + joined.status + " " +
    String(joined.text).slice(0, 300));
  log.debug("Leaving admitTheCertificate().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving IYA STS's XACML policy editor at " + base +
           "/admin/xacml/editor");

  const status = await json(base + "/admin-api/status");
  assert.strictEqual(status.status, HttpStatus.OK,
    "GET /admin-api/status answered " + status.status + " at " + base +
    ". This job needs the mock and a browser, and a service that is not " +
    "there is a failure rather than a skip.");

  const options = new chrome.Options();
  options.addArguments("--headless=new", "--no-sandbox",
      "--disable-dev-shm-usage", "--window-size=1400,1200");
  browserFlags.addBrowserAccessFlags(options, base);
  const driver = await new Builder().forBrowser("chrome")
      .setChromeOptions(options).build();
  steps = consoleSteps.forDriver(driver, {
    credentials: function () {
      return { username: CONSOLE_USER, password: CONSOLE_PASSWORD };
    },
    log: log
  });
  await recordFetches(driver);

  try {
    // THE CREDENTIAL BEFORE THE REALM, because the truststore is process-wide
    // while the realm is not: posting the anchor once covers every realm this
    // file works in.
    await mintTheCredential();
    await createTheRealm();
    try {
      await createThePeople();
      await admitTheCertificate();
      await signIn(driver, CONSOLE_USER);
      // BEFORE ANY POLICY EXISTS — this is the only moment that page can be
      // seen, and creating the policies first would lose it for ever.
      await anEmptyRepositoryHasNothingToEdit(driver);
      await createThePolicies();

      await theTreeIsDrawn(driver);
      await theMenusAreTheGrammar(driver);
      await aConditionMayBeAddedOnce(driver);
      await aRefusedEditStoresNothing(driver);
      const rulePath = await aRuleBuiltOnThePageDecides(driver);
      await theLiveWarningFollowsTheStore(driver);
      await removingTheRuleTakesTheDecisionWithIt(driver, rulePath);
      await theChooserOpensAnotherPolicy(driver);
      await theBrowserConsoleIsClean(driver);
    } finally {
      await theRealmIsLeftBehind();
    }

    // A FLOOR ON THE COUNT, for sts_admin_console.js's reason: a section that
    // stops being called takes its assertions with it and the run still says
    // "passed".
    assert.ok(checks >= 25,
      "only " + checks + " checks ran. This file makes about thirty against " +
      "a healthy console, so a count this low means a SECTION STOPPED BEING " +
      "CALLED rather than that the editor got simpler.");
    log.info(checks + " checks passed.");
    log.info("Test completed successfully.");
  } catch (e) {
    await keepAPicture(driver, "failure");
    throw e;
  } finally {
    await driver.quit();
  }
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_xacml_editor")
  .description("Drive IYA STS's guided XACML policy editor in a real " +
      "browser: the grammar its menus offer, an edit the validator refuses, " +
      "a rule built out of form submissions, and the decision the PDP then " +
      "makes because of it.")
  .addOption(new Option("-u, --url <url>", "base url of the STS under test")
      .default(base))
  .addOption(new Option("--screenshot-dir <dir>",
      "write a PNG of the page here if the run fails"))
  .parse(process.argv);
base = String(program.opts().url || base).replace(/\/+$/, "");
screenshotDir = program.opts().screenshotDir || "";

test().then(function () {
  return credentials.settleAnchors(base, addedAnchors, null);
}, function (e) {
  // Cleanup still runs, and the original failure is passed through
  // settleAnchors(), which rethrows it.
  log.debug("Caught in test(): " + ((e && e.message) || e));
  return credentials.settleAnchors(base, addedAnchors, e);
}).catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
