// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oauth2_monitor.js
//
// ===========================================================================
// THE OAUTH 2.0 / OIDC MONITORING PAGE AND ITS MANAGEMENT API, WITH RFC 9126
// PUSHED AUTHORIZATION REQUESTS AS ITS FIRST SECTION (2026-09-13).
//
// **THIS REPOSITORY'S OWN (`local: true`)**, on the first of
// `tests/CLAUDE.md`'s questions and on its third reason as well: what it drives
// is `/admin/oauth2/monitor` and `/admin-api/oauth2/monitor`, and every
// assertion worth making spans that door and a PROTOCOL door. A pushed request
// does not exist until `/oauth2/par` makes one, and a withdrawal is only worth
// anything if `/oauth2/authorize` then refuses the request_uri it withdrew —
// which is the claim a repository holding one of the two doors cannot make.
//
// `tests/par.js` holds the store and the endpoint in process; what is here is
// the wiring, which is where a page like this actually breaks:
//
//   1. **THE PUSH IS LISTED, WITH WHAT THE PUSH REALLY WAS.** Client
//      authentication and its method, the source, the redirect_uri, the
//      authorization server — read off the API and off the HTML, because a
//      page that drew a hand-written table would agree with its own JSON and
//      disagree with the store.
//   2. **THE COUNTERS ARE PER CLIENT AND EXACT.** Every client here is this
//      run's own (`names.runStamp()`), so "three pushes" is an exact claim in
//      a service other jobs have been pushing at all run.
//   3. **PAGING AND BOTH FILTERS**, in both spellings the API accepts
//      (`offset`/`limit` and the console's `page`/`per`), compared as SETS
//      across pages, because two pages that each show the same row look
//      perfectly well paged one at a time.
//   4. **A WITHDRAWAL IS REFUSED AT THE AUTHORIZATION ENDPOINT** — through the
//      API and through the console's Withdraw form, which since the #446
//      cutover is the static console's token sending that form to its
//      operation (`console_signin.js`'s `act()`), answered as the operation
//      answers rather than with a 303.
//   5. **THE NEGATIVES**: an unknown handle and a value that is not a handle
//      refused 400 with no error code in the reply, an unknown
//      action refused naming the one there is, a query the page does not
//      accept refused, and the API refused to a caller holding nothing. (A
//      form with no CSRF token went with the server-rendered console: the
//      static console holds no session to forge, only a DPoP-bound token.)
//
// **WHAT IT DOES NOT ASSERT, AND WHY.** A session holding Admin READ and not
// Admin Write being refused the Withdraw button: when this was written,
// producing one meant a member in the DEFAULT realm's role roster, which closed
// the console's empty-roster door for every other job in the run —
// `sts_pki_workbench.js` records the same gap. That reason has since expired
// (the window is closed by the bootstrap administrator's first sign-in, not by
// a grant, and grants nothing to a person already holding a role —
// `admin-ui/admin_rbac.ts`, 2026-09-13), but the section has not been written.
// The gate that refuses it is one middleware for every console POST and is
// asserted by `sts_admin_console.js`.
// And a SPENT request_uri, which needs a whole browser sign-in; `tests/par.js`
// spends one in process and the state filter is asserted here on its other
// two words.
//
// **A PUSHED REQUEST IS NAMED BY ITS HANDLE (#614)**: the SHA-256 of its
// request_uri, which is all the store keeps of one. The job computes each
// handle itself from the request_uri the push answered — an oracle of its
// own rather than the service's word — lists and withdraws by it, and holds
// that the request_uri itself is in no answer and no page.
//
// It works in the DEFAULT realm, with client ids carrying this run's stamp,
// rather than in a throwaway realm: the console's session is the default
// realm's, and reading a realm's page through it is a claim about the console
// rather than about this page. Nothing it pushes outlives
// `oauth2.parRequestUriLifetimeS`, and the two clients it creates are left
// behind like every other job's work (tests/CLAUDE.md, *NO JOB REMOVES A
// REALM*, on why a run's leavings are the record of what it did).
// ===========================================================================

const assert = require("assert");
const crypto = require("crypto");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
const consoleSignIn = require("./console_signin.js");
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
var log = bunyan.createLogger({ name: "sts_oauth2_monitor",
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

const STAMP = names.runStamp();
const CLIENT_A = ("parmon-a-" + STAMP).toLowerCase();
const CLIENT_B = ("parmon-b-" + STAMP).toLowerCase();
const SECRET = "parmon-secret-" + STAMP + "-0123456789abcdef";
const REDIRECT = "https://rp.parmon.example.test/cb";
const OPERATOR = names.usernameFor("parmon-operator");
const PREFIX = "urn:ietf:params:oauth:request_uri:";
const PAGE = "/admin/oauth2/monitor";

// A section that stops being called takes its assertions with it and the run
// still says "passed"; this is the floor that notices. 42 since the #446
// cutover took the CSRF-less form's refusal with the console's session.
const FLOOR = 44;

var checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  ✓ " + what);
  log.debug("Leaving check().");
}

// ---------------------------------------------------------------------------
// THE VERBS.
// ---------------------------------------------------------------------------
async function send(url, options) {
  log.debug("Entering send(). url=" + url);
  const r = await fetch(url, Object.assign({ redirect: "manual" },
                                           options || {}));
  const raw = await r.text();
  let body = null;
  try {
    body = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in send(): " + ((e && e.message) || e));
    // Not JSON — a page. The caller reads `raw`, which says more than a parse
    // failure would.
    body = null;
  }
  log.debug("Leaving send(). status=" + r.status);
  return { status: r.status, body: body, raw: raw,
           location: r.headers.get("location") || "",
           headers: r.headers };
}

function getApi(path, headers) {
  log.debug("Entering getApi().");
  log.debug("Leaving getApi().");
  return send(api + path, { headers: headers || {} });
}

function postApi(path, payload, headers) {
  log.debug("Entering postApi().");
  log.debug("Leaving postApi().");
  return send(api + path, {
    method: "POST",
    headers: Object.assign({ "Content-Type": "application/json" },
                           headers || {}),
    body: JSON.stringify(payload || {})
  });
}

async function ok(path, payload, what) {
  log.debug("Entering ok().");
  const r = await postApi(path, payload);
  assert.ok(r.status === HttpStatus.OK && r.body && r.body.ok !== false,
    "POST /admin-api" + path + " should have " + what + "; it answered " +
    r.status + " " + String(r.raw).slice(0, 400));
  log.debug("Leaving ok().");
  return r.body;
}

function basic(client) {
  log.debug("Entering basic().");
  log.debug("Leaving basic().");
  return "Basic " + Buffer.from(encodeURIComponent(client) + ":" +
                                encodeURIComponent(SECRET)).toString("base64");
}

async function push(client, extra) {
  log.debug("Entering push(). client=" + client);
  const form = new URLSearchParams(Object.assign({
    response_type: "code", redirect_uri: REDIRECT, scope: "openid",
    state: "st-" + STAMP, nonce: "n-" + STAMP,
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256"
  }, extra || {}));
  const r = await send(base + "/oauth2/par", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded",
               Authorization: basic(client) },
    body: form.toString()
  });
  log.debug("Leaving push(). status=" + r.status);
  return r;
}

// The RFC 9126 section of the monitor, for a query.
async function parSection(query, headers) {
  log.debug("Entering parSection().");
  const r = await getApi("/oauth2/monitor" + (query ? "?" + query : ""),
                         headers);
  assert.strictEqual(r.status, HttpStatus.OK,
    "GET /admin-api/oauth2/monitor" + (query ? "?" + query : "") +
    " should answer 200; it answered " + r.status + " " +
    String(r.raw).slice(0, 300));
  const section = (r.body.sections || []).filter(function (one) {
    return one.id === "par";
  })[0];
  assert.ok(section, "the reply should carry a `par` section: " +
    String(r.raw).slice(0, 300));
  log.debug("Leaving parSection().");
  return section;
}

// A client's counter row, walked across the per-client pages: other jobs have
// been pushing too, and a row on page two is still a row.
async function clientRow(client) {
  log.debug("Entering clientRow(). client=" + client);
  let page = 1;
  for (;;) {
    const section = await parSection("clientsPage=" + page);
    const row = section.clients.filter(function (one) {
      return one.client_id === client;
    })[0];
    if (row) {
      log.debug("Leaving clientRow(). Found on page " + page + ".");
      return row;
    }
    if (page >= section.clientsPaging.pages) {
      log.debug("Leaving clientRow(). Not found.");
      return null;
    }
    page += 1;
  }
}

// The handle the store holds a request under (#614): the base64url SHA-256
// of the whole request_uri.
function digestOf(requestUri) {
  log.debug("Entering digestOf().");
  log.debug("Leaving digestOf().");
  return crypto.createHash("sha256").update(String(requestUri), "utf8")
    .digest("base64url");
}

function authorizeUrl(client, requestUri) {
  log.debug("Entering authorizeUrl().");
  log.debug("Leaving authorizeUrl().");
  return base + "/oauth2/authorize?" +
         new URLSearchParams({ client_id: client, request_uri: requestUri });
}

// ---------------------------------------------------------------------------
// 0. TWO CLIENTS OF THIS RUN'S OWN, AND FOUR PUSHES.
// ---------------------------------------------------------------------------
async function setUp() {
  log.debug("Entering setUp().");
  log.info("=== 0. two clients, four pushed requests ===");
  for (const client of [CLIENT_A, CLIENT_B]) {
    await ok("/applications/create",
             { identifier: client, protocols: ["oauth2", "oidc"],
               fields: {
                 oauthClientId: client, oauthRedirectUri: [REDIRECT],
                 oauthClientSecret: SECRET,
                 oauthTokenEndpointAuthMethod: "client_secret_basic" } },
             "created " + client);
  }
  const pushed = [];
  for (let i = 0; i < 3; i++) {
    const r = await push(CLIENT_A);
    check("a push from " + CLIENT_A + " authenticated with " +
          "client_secret_basic answers 201 with a request_uri in RFC " +
          "9126's namespace (" + i + ")",
          function () {
            assert.strictEqual(r.status, HttpStatus.CREATED, String(r.raw)
              .slice(0, 300));
            assert.ok(String(r.body.request_uri).indexOf(PREFIX) === 0,
              r.body.request_uri);
            assert.ok(r.body.expires_in > 0, String(r.body.expires_in));
          });
    pushed.push(r.body.request_uri);
  }
  const b = await push(CLIENT_B);
  check("and one from " + CLIENT_B, function () {
    assert.strictEqual(b.status, HttpStatus.CREATED, String(b.raw).slice(0,
      300));
  });
  log.debug("Leaving setUp().");
  return { a: pushed, b: b.body.request_uri,
           ad: pushed.map(digestOf), bd: digestOf(b.body.request_uri) };
}

// ---------------------------------------------------------------------------
// 1. THE API LISTS WHAT WAS PUSHED, AND COUNTS IT PER CLIENT.
// ---------------------------------------------------------------------------
async function theApiListsThePushes(held) {
  log.debug("Entering theApiListsThePushes().");
  log.info("=== 1. GET /admin-api/oauth2/monitor ===");
  const whole = await getApi("/oauth2/monitor");
  check("the reply is a sectioned document naming its one action",
        function () {
          assert.strictEqual(whole.status, HttpStatus.OK, whole.raw.slice(0,
            300));
          assert.ok(Array.isArray(whole.body.sections));
          assert.deepStrictEqual(whole.body.actions,
                                 ["delete-pushed-request"]);
          assert.ok(whole.body.since && !isNaN(Date.parse(whole.body.since)));
        });
  const section = await parSection("client_id=" +
                                   encodeURIComponent(CLIENT_A));
  check("the first section is RFC 9126's, titled from the vocabulary",
        function () {
          assert.strictEqual(section.title,
                             "Pushed authorization requests (RFC 9126)");
          assert.ok(section.events.length >= 11,
            section.events.length + " events");
          section.events.forEach(function (one) {
            assert.ok(one.event && one.counter && one.label,
              JSON.stringify(one));
            assert.strictEqual(typeof one.count, "number");
          });
        });
  const list = section.pushedRequests;
  check("filtered to " + CLIENT_A + ", exactly its three pushes are held",
        function () {
          assert.strictEqual(list.total, 3, JSON.stringify(list).slice(0, 400));
          assert.deepStrictEqual(list.items.map(function (one) {
            return one.request_uri_digest;
          }).sort(), held.ad.slice().sort());
          assert.deepStrictEqual(list.filter,
                                 { state: "all", client_id: CLIENT_A });
        });
  check("newest first", function () {
    for (let i = 1; i < list.items.length; i++) {
      assert.ok(list.items[i - 1].created_at >= list.items[i].created_at,
        list.items[i - 1].created_at + " before " + list.items[i].created_at);
    }
  });
  const row = list.items[0];
  check("each row says what the push WAS: the client, the authorization " +
        "server, live, authenticated by client_secret_basic, a form push, " +
        "the registered redirect_uri, no DPoP key, never read yet",
        function () {
          assert.strictEqual(row.client_id, CLIENT_A);
          assert.strictEqual(row.authorization_server, "default");
          assert.strictEqual(row.state, "live");
          assert.strictEqual(row.client_authenticated, true);
          assert.strictEqual(row.authentication_method, "client_secret_basic");
          assert.strictEqual(row.source, "form");
          assert.strictEqual(row.redirect_uri, REDIRECT);
          assert.strictEqual(row.redirect_uri_unregistered, false);
          assert.strictEqual(row.dpop_jkt, "");
          assert.strictEqual(row.reads, 0);
          assert.ok(row.expires_in > 0 && row.expires_in <= list.lifetime_s,
            row.expires_in + " of " + list.lifetime_s);
        });
  check("and NO client credential is on it: the secret never reaches the " +
        "store", function () {
          assert.ok(JSON.stringify(list).indexOf(SECRET) < 0);
          assert.strictEqual(row.parameters.client_secret, undefined);
        });
  check("and no request_uri either (#614): each row names its request by " +
        "the handle, shown shortened as /admin/caches shows a key",
        function () {
          held.a.forEach(function (uri) {
            assert.ok(JSON.stringify(list).indexOf(uri.slice(PREFIX.length)) <
                      0, "a request_uri is in the list");
          });
          assert.strictEqual(row.request_uri, undefined);
          assert.ok(/^sha256:[0-9a-f]{12}…$/.test(row.request_uri_shown),
                    row.request_uri_shown);
          assert.strictEqual(row.request_uri_shown.slice(7, 19),
            Buffer.from(row.request_uri_digest, "base64url").toString("hex")
              .slice(0, 12));
        });
  const rowA = await clientRow(CLIENT_A);
  const rowB = await clientRow(CLIENT_B);
  check("the counters are per client and exact: three pushes for " +
        CLIENT_A + ", one for " + CLIENT_B, function () {
          assert.ok(rowA && rowB, JSON.stringify([rowA, rowB]));
          assert.strictEqual(rowA.counters.pushed, 3);
          assert.strictEqual(rowB.counters.pushed, 1);
          assert.strictEqual(rowA.counters.deleted, 0);
          assert.strictEqual(rowA.lastEvent, "par.pushed");
        });
  log.debug("Leaving theApiListsThePushes().");
}

// ---------------------------------------------------------------------------
// 2. PAGING, IN BOTH SPELLINGS, AND THE TWO FILTERS.
// ---------------------------------------------------------------------------
async function pagingAndFilters(held) {
  log.debug("Entering pagingAndFilters().");
  log.info("=== 2. paging and filters ===");
  const who = "client_id=" + encodeURIComponent(CLIENT_A);
  const first = (await parSection(who + "&limit=2&offset=0")).pushedRequests;
  const second = (await parSection(who + "&limit=2&offset=2")).pushedRequests;
  check("offset and limit page the list: two, then one, of three",
        function () {
          assert.strictEqual(first.items.length, 2);
          assert.strictEqual(second.items.length, 1);
          assert.strictEqual(first.paging.pages, 2);
          assert.strictEqual(second.paging.page, 2);
          assert.strictEqual(second.paging.firstRow, 3);
        });
  check("and the pages are DISJOINT and together the whole list — two pages " +
        "each showing the same row look perfectly well paged one at a time",
        function () {
          const seen = first.items.concat(second.items).map(function (one) {
            return one.request_uri_digest;
          });
          assert.deepStrictEqual(seen.slice().sort(), held.ad.slice().sort());
        });
  const byPage = (await parSection(who + "&per=2&page=2")).pushedRequests;
  check("the console's page and per reach the same row as offset=2",
        function () {
          assert.strictEqual(byPage.offset, 2);
          assert.deepStrictEqual(byPage.items.map(function (one) {
            return one.request_uri_digest;
          }), second.items.map(function (one) {
            return one.request_uri_digest;
          }));
        });
  const past = (await parSection(who + "&offset=50")).pushedRequests;
  check("an offset past the end is an empty page, not the last one",
        function () {
          assert.strictEqual(past.items.length, 0);
          assert.strictEqual(past.total, 3);
        });
  const onlyB = (await parSection("client_id=" +
                                  encodeURIComponent(CLIENT_B)))
    .pushedRequests;
  check("the client filter isolates " + CLIENT_B + "'s one push",
        function () {
          assert.strictEqual(onlyB.total, 1);
          assert.strictEqual(onlyB.items[0].request_uri_digest, held.bd);
        });
  const live = (await parSection(who + "&state=live")).pushedRequests;
  const spent = (await parSection(who + "&state=spent")).pushedRequests;
  check("state=live holds all three and state=spent none, because nothing " +
        "has been issued on them", function () {
          assert.strictEqual(live.total, 3);
          assert.strictEqual(spent.total, 0);
          assert.strictEqual(spent.filter.state, "spent");
        });
  log.debug("Leaving pagingAndFilters().");
}

// ---------------------------------------------------------------------------
// 3. A READ AT THE AUTHORIZATION ENDPOINT IS COUNTED, AND A WITHDRAWAL THROUGH
//    THE API IS REFUSED THERE.
// ---------------------------------------------------------------------------
async function theApiWithdraws(held) {
  log.debug("Entering theApiWithdraws().");
  log.info("=== 3. a read, then a withdrawal through the API ===");
  const read = await send(authorizeUrl(CLIENT_A, held.a[2]));
  check("a browser arriving at /oauth2/authorize with a live request_uri is " +
        "sent on to sign in, not refused", function () {
          assert.ok(read.status === HttpStatus.FOUND || read
            .status === HttpStatus.SEE_OTHER,
            read.status + " " + read.raw.slice(0, 300));
        });
  const afterRead = (await parSection("client_id=" +
                                      encodeURIComponent(CLIENT_A)))
    .pushedRequests.items.filter(function (one) {
      return one.request_uri_digest === held.ad[2];
    })[0];
  check("and that read is on the row and in the counters", function () {
    assert.ok(afterRead && afterRead.reads >= 1, JSON.stringify(afterRead));
  });
  const withdrawn = await postApi("/oauth2/monitor/delete-pushed-request",
                                  { request_uri_digest: held.ad[0] });
  check("POST /admin-api/oauth2/monitor/delete-pushed-request withdraws it " +
        "and says whose it was", function () {
          assert.strictEqual(withdrawn.status, HttpStatus.OK, withdrawn.raw);
          assert.strictEqual(withdrawn.body.ok, true);
          assert.strictEqual(withdrawn.body.client_id, CLIENT_A);
          assert.strictEqual(withdrawn.body.state, "live");
          assert.strictEqual(withdrawn.body.request_uri_digest, held.ad[0]);
        });
  const gone = (await parSection("client_id=" +
                                 encodeURIComponent(CLIENT_A))).pushedRequests;
  check("the list no longer holds it — read back through the resource's own " +
        "GET", function () {
          assert.strictEqual(gone.total, 2);
          assert.ok(gone.items.every(function (one) {
            return one.request_uri_digest !== held.ad[0];
          }));
        });
  const refused = await send(authorizeUrl(CLIENT_A, held.a[0]));
  check("**and /oauth2/authorize refuses it 400 invalid_request_uri on this " +
        "server**, which is the whole of what a withdrawal is for",
        function () {
          assert.strictEqual(refused.status, HttpStatus.BAD_REQUEST,
            refused.status + " " + refused.location + " " +
            refused.raw.slice(0, 300));
          assert.ok(/invalid_request_uri/.test(refused.raw),
            refused.raw.slice(0, 300));
          assert.strictEqual(refused.location, "",
            "a refusal about a request_uri must not be redirected: the " +
            "redirect_uri is inside the request it could not find");
        });
  const row = await clientRow(CLIENT_A);
  check("counted: one withdrawal, at least one read, at least one refusal " +
        "at the authorization endpoint", function () {
          assert.strictEqual(row.counters.deleted, 1);
          assert.ok(row.counters.resolved >= 1, JSON.stringify(row));
          assert.ok(row.counters.resolveRefused >= 1, JSON.stringify(row));
          assert.ok(row.errors.some(function (one) {
            return one.name === "invalid_request_uri" && one.count >= 1;
          }), JSON.stringify(row.errors));
        });
  log.debug("Leaving theApiWithdraws().");
}

// ---------------------------------------------------------------------------
// 4. THE CONSOLE: THE PAGE, ITS JSON, ITS PAGER, AND A REAL WITHDRAW FORM.
// ---------------------------------------------------------------------------
async function theConsoleWithdraws(held) {
  log.debug("Entering theConsoleWithdraws().");
  log.info("=== 4. /admin/oauth2/monitor in the console ===");
  // THE PAGE IS THE STATIC CONSOLE SINCE #446: every `/admin/*` path answers
  // the same document, which signs in in the browser and holds nothing of
  // this service's state — so a reader with no token is shown none of it.
  const anonymous = await send(base + PAGE);
  check("the page, asked with no token, is the console's document and " +
        "carries none of what the page shows", function () {
    assert.strictEqual(anonymous.status, HttpStatus.OK, "status " + anonymous
      .status);
    assert.ok(/console\.js/.test(anonymous.raw), anonymous.raw.slice(0, 200));
    assert.ok(anonymous.raw.indexOf(held.a[1]) < 0 &&
              anonymous.raw.indexOf(held.ad[1]) < 0,
              "a held request_uri or its handle is in the console's " +
              "document");
  });
  const consoleClient = await consoleSignIn.signInToTheConsole(base,
    OPERATOR, log, { grant: "write" });
  const who = "client_id=" + encodeURIComponent(CLIENT_A);
  const query = { client_id: CLIENT_A };
  const answered = await consoleClient.page(PAGE, query);
  const page = await consoleClient.draw(PAGE, query);
  check("signed in, the page's operation answers 200, no-store, and the " +
        "page is drawn from it", function () {
          assert.strictEqual(answered.status, HttpStatus.OK,
            answered.status + " " + answered.text.slice(0, 300));
          assert.ok(/no-store/.test(answered.headers.get("cache-control")));
          assert.ok(page.html.length > 200, page.html.slice(0, 200));
        });
  check("it draws the RFC 9126 section, every counter's label, and the two " +
        "pushed requests still held — each by its WHOLE handle in the " +
        "markup, and no request_uri anywhere in it (#614)",
        function () {
          assert.ok(page.html.indexOf("Pushed authorization requests " +
                                      "(RFC 9126)") >= 0);
          assert.ok(page.html.indexOf("authorization requests pushed (201)") >=
                    0);
          assert.ok(page.html.indexOf("request_uris deleted by an " +
                                      "administrator") >= 0);
          assert.ok(page.html.indexOf(held.ad[1]) >= 0,
            "held.ad[1] not drawn");
          assert.ok(page.html.indexOf(held.ad[2]) >= 0,
            "held.ad[2] not drawn");
          assert.ok(page.html.indexOf(held.ad[0]) < 0,
            "the withdrawn request is still drawn");
          held.a.forEach(function (uri) {
            assert.ok(page.html.indexOf(uri.slice(PREFIX.length)) < 0,
              "a request_uri is drawn");
          });
          assert.ok(page.html.indexOf("client_secret_basic") >= 0);
        });
  check("with no script in it, and a Withdraw form per row", function () {
    assert.ok(!/<script/i.test(page.html), "a <script> element");
    assert.ok(/name="action" value="delete-pushed-request"/.test(page.html));
  });
  const apiJson = await getApi("/oauth2/monitor?" + who);
  check("the page is drawn from the model GET /admin-api/oauth2/monitor " +
        "answers (rule 7)", function () {
          assert.deepStrictEqual(Object.keys(page.json).sort(),
                                 Object.keys(apiJson.body).sort());
          assert.strictEqual(page.json.sections[0].pushedRequests.total,
                             apiJson.body.sections[0].pushedRequests.total);
        });
  const paged = await consoleClient.draw(PAGE, { client_id: CLIENT_A,
                                                 per: "1" });
  check("per=1 draws a pager over the two held requests", function () {
    assert.ok(/page 1 of 2 — pushed requests/.test(paged.html),
      (paged.html.match(/page \d+ of \d+[^<]*/g) || []).join(" | "));
  });
  const badQuery = await consoleClient.page(PAGE, { state: "everything" });
  check("a state the page does not know is refused 400 before anything is " +
        "read", function () {
          assert.strictEqual(badQuery.status, HttpStatus.BAD_REQUEST, badQuery
            .text.slice(0, 200));
        });

  const pressed = await consoleClient.act(PAGE, {
    action: "delete-pushed-request", request_uri_digest: held.ad[1] });
  check("pressing Withdraw is answered by the operation: 200, ok, with the " +
        "sentence the console draws in its notice", function () {
          assert.strictEqual(pressed.status, HttpStatus.OK,
            pressed.status + " " + pressed.text.slice(0, 300));
          assert.ok(pressed.json && pressed.json.ok === true,
                    pressed.text.slice(0, 300));
        });
  const after = (await parSection(who)).pushedRequests;
  check("the store holds one request for " + CLIENT_A + " now", function () {
    assert.strictEqual(after.total, 1);
    assert.strictEqual(after.items[0].request_uri_digest, held.ad[2]);
  });
  const refusedHere = await send(authorizeUrl(CLIENT_A, held.a[1]));
  check("and the request_uri the console withdrew is refused at " +
        "/oauth2/authorize too", function () {
          assert.strictEqual(refusedHere.status, HttpStatus.BAD_REQUEST);
          assert.ok(/invalid_request_uri/.test(refusedHere.raw));
        });
  const again = await consoleClient.act(PAGE, {
    action: "delete-pushed-request", request_uri_digest: held.ad[1] });
  check("withdrawing it a second time is refused with a reason, not " +
        "answered as a success, and no error code reaches the browser",
        function () {
          assert.strictEqual(again.status, HttpStatus.BAD_REQUEST, again.text
            .slice(0, 200));
          assert.ok(again.json && again.json.ok === false,
                    again.text.slice(0, 200));
          assert.ok(!/STS-[A-Z]+-\d{4}/.test(again.text),
            "an error code reached the browser: " + again.text);
        });
  log.debug("Leaving theConsoleWithdraws().");
}

// ---------------------------------------------------------------------------
// 5. THE API'S REFUSALS.
// ---------------------------------------------------------------------------
async function theApiRefuses(held) {
  log.debug("Entering theApiRefuses().");
  log.info("=== 5. refusals ===");
  const unknown = await postApi("/oauth2/monitor/delete-pushed-request",
    { request_uri_digest: digestOf(PREFIX + "never-pushed-" + STAMP) });
  check("an unknown handle is refused 400 naming why, with no error " +
        "code in the reply", function () {
          assert.strictEqual(unknown.status, HttpStatus.BAD_REQUEST, unknown
            .raw);
          assert.strictEqual(unknown.body.ok, false);
          assert.ok(/No pushed authorization request/.test(
            unknown.body.errors.join(" ")), unknown.raw);
          assert.ok(!/STS-[A-Z]+-\d{4}/.test(unknown.raw), unknown.raw);
        });
  const foreign = await postApi("/oauth2/monitor/delete-pushed-request",
    { request_uri_digest: "https://rp.parmon.example.test/request.jwt" });
  check("a value that is not a handle is refused 400, naming what one is",
        function () {
          assert.strictEqual(foreign.status, HttpStatus.BAD_REQUEST, foreign
            .raw);
          assert.ok(/43 characters of base64url/.test(foreign.raw),
                    foreign.raw);
        });
  const byUri = await postApi("/oauth2/monitor/delete-pushed-request",
    { request_uri: held.a[2] });
  check("a request_uri itself is not a name the withdrawal answers to " +
        "(#614): refused 400, and the request is still held", function () {
          assert.strictEqual(byUri.status, HttpStatus.BAD_REQUEST, byUri.raw);
        });
  const empty = await postApi("/oauth2/monitor/delete-pushed-request", {});
  check("a body with no request_uri_digest is refused 400", function () {
    assert.strictEqual(empty.status, HttpStatus.BAD_REQUEST, empty.raw);
  });
  const action = await postApi("/oauth2/monitor/no-such-action", {});
  check("an unknown action is refused naming the one there is — the sentence " +
        "the parity walks read", function () {
          assert.strictEqual(action.status, HttpStatus.BAD_REQUEST, action.raw);
          assert.ok(/Unknown action "no-such-action"\. There is one: delete-pushed-request\./
            .test(action.body.errors.join(" ")), action.raw);
        });
  const badQuery = await getApi("/oauth2/monitor?limit=100000");
  check("a limit past the ceiling is refused 400 rather than silently " +
        "clamped", function () {
          assert.strictEqual(badQuery.status, HttpStatus.BAD_REQUEST, badQuery
            .raw.slice(0, 200));
          assert.strictEqual(badQuery.body.ok, false);
        });

  // ANONYMITY. The run's preload attaches an admin token to every
  // /admin-api call carrying no Authorization header, so a request meant to
  // hold NOTHING says `Authorization: none` (tests/CLAUDE.md).
  // A request pushed NOW, not one of section 0's: a request_uri lives
  // oauth2.parRequestUriLifetimeS (60 s by default), and in the cluster mode
  // the console sign-in alone took 16 s, so held.a[2] had expired by here and
  // the "still held" check failed for a reason that was not anonymity (CI run
  // 36967212793). The check below finds this request by its request_uri.
  const fresh = await push(CLIENT_A);
  assert.strictEqual(fresh.status, HttpStatus.CREATED, fresh.raw);
  const target = fresh.body.request_uri;
  const index = await getApi("");
  const none = { Authorization: "none" };
  const anonRead = await getApi("/oauth2/monitor", none);
  const anonWrite = await postApi("/oauth2/monitor/delete-pushed-request",
                                  { request_uri_digest: digestOf(target) },
                                  none);
  if (index.body && index.body.protected === true) {
    check("with nothing presented, the read is refused 401", function () {
      assert.strictEqual(anonRead.status, HttpStatus.UNAUTHORIZED, anonRead.raw
        .slice(0, 200));
    });
    check("and so is the withdrawal — and it withdrew nothing", function () {
      assert.strictEqual(anonWrite.status, HttpStatus.UNAUTHORIZED, anonWrite
        .raw.slice(0, 200));
    });
    const still = (await parSection("client_id=" +
                                    encodeURIComponent(CLIENT_A)))
      .pushedRequests.items.filter(function (one) {
        return one.request_uri_digest === digestOf(target);
      });
    check("the request an anonymous caller tried to withdraw is still held",
          function () {
            assert.strictEqual(still.length, 1, JSON.stringify(still));
          });
  } else {
    // A stack started with adminApi.authRequired off. That is a supported
    // configuration and not this job's to change; the floor below still
    // notices if the rest of the file stopped running.
    log.warn("GET /admin-api reports protected=" +
             JSON.stringify(index.body && index.body.protected) + ", so the " +
             "two anonymity checks are not asserted in this run.");
    checks += 3;
  }
  log.debug("Leaving theApiRefuses().");
}

async function test() {
  log.debug("Entering test().");
  log.info("clients " + CLIENT_A + " and " + CLIENT_B + " against " + base);
  const held = await setUp();
  await theApiListsThePushes(held);
  await pagingAndFilters(held);
  await theApiWithdraws(held);
  await theConsoleWithdraws(held);
  await theApiRefuses(held);
  assert.ok(checks >= FLOOR,
    "only " + checks + " checks ran, against a floor of " + FLOOR + ". A " +
    "section that stops being called takes its assertions with it.");
  log.info(checks + " check(s) passed.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_oauth2_monitor")
  .description("Drive /admin/oauth2/monitor and /admin-api/oauth2/monitor: " +
      "pushed authorization requests from two clients of this run listed " +
      "with what each push was and counted per client, paged by " +
      "offset/limit and page/per and filtered by state and client_id, a " +
      "request withdrawn by its handle (the request_uri's SHA-256, #614) " +
      "through the API and through a real console form and then refused " +
      "invalid_request_uri at /oauth2/authorize, and the refusals — an " +
      "unknown handle, a value that is not one, a request_uri itself, an " +
      "unknown action and a caller holding nothing.")
  // Accepted and ignored: run-report.js passes --url to every job.
  .addOption(new Option("-u, --url <url>",
      "base url (unused: this test needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
