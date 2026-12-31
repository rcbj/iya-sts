// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: app.js
//
// ---------------------------------------------------------------------------
// The express application and everything that must be in place BEFORE a single
// route is registered: the security headers, the Private Network Access answer,
// CORS, the body parser and the call log.
//
// It is a module of its own, and the reason is the registration order. Each
// protocol module used to register its endpoints as a side effect of being
// required (`const app = require('./app')` then `app.get(...)` at its top
// level), which kept every handler exactly where it was written instead of
// wrapped in a register() function and re-indented. Since #50's R1
// (2026-09-16) a module converted to TypeScript exports `registerRoutes(app)`
// instead and `common/protocol_stack.ts` calls it; the JavaScript ones still
// register when required. Either way, Express applies middleware in the order
// it was added and only to routes added AFTER it, so the middleware has to be
// installed before the first route is registered — i.e. here, in the module
// every route module requires and every registration is made against, rather
// than in server.js, which loads them.
//
// The consequence to remember when adding a module: `common/protocol_stack.ts`
// (which server.js and every request worker load) requires the protocol
// modules and calls their `registerRoutes(app)` in a deliberate order, and
// that order is the route order.
// Nothing here has overlapping paths, so it does not currently matter — but a
// new module that registers a wildcard would matter a great deal.
// ---------------------------------------------------------------------------

const express = require('express');
const bodyParser = require('body-parser');
const helpers = require('./helpers');
const HttpStatus = require('./http_status');
// The response door: header contributors and error handlers. Requires
// bunyan and config, both already loaded through helpers, and registers
// no route.
const ResponseHandler = require('./response_handler');
const { log, headersOf, bodyOf } = helpers;
// TRUST REALMS. Required here rather than anywhere else because the realm has
// to be established BEFORE any other middleware runs — the call log records the
// realm's statistics, the audit log records the realm's rows, and the CORS
// decision reads the realm's applications and asks oauth2_bcp.js which path is
// an authorization endpoint — both questions with a different answer in each
// realm. It requires config.js and the error-code table and nothing else here,
// so it cannot join a cycle; helpers.js above has already pulled it in anyway.
const realms = require('./realms');
// WHICH HOSTED APPLICATION A PATH IS, AND WHICH LISTENERS ANSWER IT (#472):
// `enterListener()`, below the realm. Two LEAVES.
const hostedApplications = require('./hosted_applications');
const listenerMap = require('./listener_map');
// The service's own record of what it has done. Required HERE, and the position
// is load-bearing twice over: the call log below is where the per-endpoint
// statistics are collected, so this is a real dependency — and because every
// protocol module requires this file, requiring it here means admin_stats.js
// has installed its JWT recorder into helpers.js before any route exists and
// therefore before any token can be minted. See the comment on setJwtRecorder
// in helpers.js for why that installation is a hook rather than a require in
// the other direction.
const stats = require('./admin_stats');
// THE CORS ALLOWLIST. A library (rule 3) registering no route; it requires the
// application registry, which `admin_stats.js` on the line above has just
// loaded, and `oauth2_bcp.js` for RFC 9700 section 2.6 — neither of which
// requires this file — so the require closes no cycle and moves no route.
// Below the realm module because the registry it reads is the ambient realm's.
const corsPolicy = require('./cors');
const cookieWire = require('./cookie_wire');
// The service's account of WHAT HAPPENED, as against how much of it. Required
// here for the same reason admin_stats.js is and with the same consequence: the
// call log below is the single place every answered request passes through, so
// one call there covers three of the audit categories — the admin console,
// the management API and every protocol endpoint — instead of a recording site
// in each of forty route handlers, thirty-seven of which would never be added.
// It is a library like admin_stats.js (it registers no route) and it requires
// only helpers, config, realms, the error-code table and the replication
// fan-in — none of which requires it back — which is what keeps it out of the
// cycles rule 2 exists to avoid.
const audit = require('./audit');
// Where a signed token's `x5u` points. A library (rule 3) that `helpers.js`
// has already loaded, so this is a cache hit; the middleware below is its one
// use here.
const certificateHeader = require('./jose_certificate_header');

// The input guard. A LEAF (rule 3) — it registers no route of its own and
// requires only `config`, the error-code table and npm packages (bunyan, zod,
// xmldom), so requiring it here closes no cycle and moves nothing in the route
// order. `common/validation.js` is where every decision about what a value
// from outside may be is argued.
const validation = require('./validation');
// A refusal made ahead of every route, answered in the error shape of the API
// its path belongs to (2026-11-16). A LEAF that requires nothing of this
// service, so it closes no cycle and moves no route.
const SurfaceRefusals = require('./surface_refusals');
// The registry of failure codes, a LEAF.
const errorCodes = require('./error_codes');
// The request worker pool. A LIBRARY as far as rule 1 goes — it registers no
// route, and at load it requires only `config`, `keystore`, the error-code
// table, `client_address` and node builtins (the modules that register routes
// only lazily, inside functions), so it can neither join a cycle nor move a
// route. Its middleware is installed below the realm one.
const requestPool = require('./request_pool');
// THE CLUSTER BARRIER (2026-09-14, #46). A LIBRARY with a middleware, and a
// LEAF as far as the require order goes: it requires config, the error-code
// table and the capability table at load, and `persistence.js` only inside a
// request. Installed directly below the pool's middleware — see there.
const clusterBarrier = require('../cluster/cluster_barrier');
// A LEAF (#1590 P1): the call log's writes are independent of the
// request's unit of work.
const writeScope = require('../persistence/write_scope');
// --- express app -----------------------------------------------------------
// ADAPTED FOR HTTP/2 (#407), so that the same application answers a request
// that arrived over HTTP/2 on the main port: plain express throws on the
// first HTTP/2 body it reads. `common/http2_express.ts` gives THIS app its
// own router `init`, which picks the request's and response's prototypes by
// protocol (an HTTP/1.1 request gets exactly express's own), builds `host`
// from `:authority`, and refuses a request whose two disagree. Nothing on the
// express module is changed, so no other app in the process is touched.
const app = require('./http2_express').adapt(express());
// AND NO `X-Powered-By` (#407). Nothing here or in the suite reads it, the
// debugger's own app has never sent one, and it tells every caller which
// framework parses its requests.
app.disable('x-powered-by');
// EVERY REQUEST IS AN ACTIVITY OF THE THREAD HANDLING IT (#2614), so that a
// blocked event loop's report (persistence.js, STS-STORE-0192) can say what
// the thread had in flight. It wraps `app.handle` rather than registering a
// middleware, so nothing is above the realm one, and it costs a Map set and
// delete per request. `common/thread_activity.ts` argues it.
require('./thread_activity').watchApp(app);

// ---------------------------------------------------------------------------
// THE TRUST REALM. FIRST OF ALL, AND NOTHING MAY BE REGISTERED ABOVE IT.
//
// A trust realm is a whole logical copy of this service, reached on the same
// sockets and told apart by a segment at the front of the path — see
// realms.js, which argues the whole design. This middleware is the only place
// in this service that knows that, and what it does is three things:
//
//   1. STRIPS THE PREFIX. `/realm/acme/oauth2/token` becomes `/oauth2/token`
//      before the router ever sees it, so every one of this service's route
//      registrations matches unchanged. That is the trick the whole feature
//      rests on: no protocol module has a realm-aware path, because no
//      protocol module has a realm-aware anything.
//
//   2. ENTERS THE REALM, for the request and for everything it awaits. Every
//      `config.value()` below this line answers the realm's value, every store
//      declared with realms.map() reads the realm's partition, and every
//      signature is made with the realm's key. Ambient rather than threaded —
//      realms.js says why, at length, and the short version is that the
//      alternative is several hundred call sites that each silently work when
//      the argument is dropped.
//
//   3. PUTS THE PREFIX BACK ON THE WAY OUT, in the two places a path leaves
//      this service without going through baseUrlOf(): a redirect target and a
//      root-relative link in an HTML page. See below — each is argued where it
//      is done.
//
// **ALL THREE ARE NO-OPS IN THE DEFAULT REALM**, which is the contract
// realms.js opens with: `currentPrefix()` is the empty string there,
// `matchPath()` answers null when no realm is defined, and the two wrappers
// below return before touching anything. A service with no realms defined does
// not merely behave as it did — it runs the same code it did, with two
// comparisons added.
// ---------------------------------------------------------------------------
//
// **IT IS A NAMED FUNCTION BECAUSE `request_pool.js` ASKS IT AGAIN
// (2026-09-15).** A request the front process answers itself waits for other
// processes' writes before it is routed — and a realm another process created a
// moment ago is one of those writes. This middleware runs BEFORE that wait, so
// such a request found no realm, kept its `/realm/<id>` prefix, and reached the
// router as a path nothing registers: `sts_admin_api_operations` got
// `Cannot POST /realm/adminapi-…/admin-api/tls/trust/…` 270ms after creating
// the realm on a worker, in `dispatch` mode only. The pool is handed this
// function and applies it once more after catching up, to a request it had not
// placed in a realm. It wraps `res.location` and `res.send` only on a match, so
// asking twice cannot wrap them twice.
// What a response carries before anything has decided what it is.
const EARLY_POLICY = "default-src 'none'; frame-ancestors 'none'; " +
                     "base-uri 'none'; object-src 'none'";

/**
 * Enters the realm a request's path names: strips the `/realm/<id>` prefix,
 * runs the rest of the request in that realm, and puts the prefix back on
 * redirects and root-relative links.
 *
 * A no-op in the default realm. On an active-active node it catches up with the
 * cluster before deciding a realm is unknown.
 *
 * @param req - the request
 * @param res - the response
 * @param next - the next middleware
 */
// `authzen/ext_authz.ts`'s CHECK_PATH; a test holds the two equal.
const EXT_AUTHZ_PATH = '/envoy.service.auth.v3.Authorization/Check';
// RFC 9728's well-known path, which a realm's own listener serves for that
// realm's resources (`oauth-oidc/oauth2.ts`).
const PROTECTED_RESOURCE_PATH = '/.well-known/oauth-protected-resource';

function enterRealm(req, res, next) {
  log.debug("Entering enterRealm().");
  // Every response leaves through the handler, including a refusal this
  // middleware writes itself before the security-headers middleware runs.
  // Nothing may be registered above this middleware, so the bind is here
  // rather than in a middleware of its own.
  ResponseHandler.bind(req, res);
  // THE FIRST THING THAT HAPPENS TO A RESPONSE (ASVS 5.0.0 3.4.3, 3.4.4, 3.4.6).
  // This is the first middleware, so a refusal written before the
  // security-headers middleware below still carries them, and that middleware
  // replaces them for everything else.
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', EARLY_POLICY);
  const pathname = String(req.url || '').split('?')[0];
  const match = realms.matchPath(pathname);
  // A REALM'S OWN LISTENER ANSWERS THAT REALM AND NOTHING ELSE (#99,
  // 2026-10-02; a realm's `listeners.realm` since #472). `tls/listeners.js`
  // marks every socket a realm's listener accepts with its realm; a path that
  // is not under that realm's prefix — another realm's, or the default
  // realm's unprefixed one — is not served there, so a realm's host and load
  // balancer front that realm alone. The main port and the service's own
  // custom listeners carry no realm mark and serve every realm; WHICH
  // APPLICATIONS each serves is `enterListener()`, below.
  const own = req.socket && req.socket.stsRealmListener;
  // A gateway's check has no realm in its path (#3257): here it is the
  // listener's.
  if (own && !match && pathname === EXT_AUTHZ_PATH && realms.get(own)) {
    log.debug("Leaving enterRealm(). The listener's realm.");
    enterNamedRealm(req, res, next, realms.get(own));
    return;
  }
  // RFC 9728 section 3 puts the well-known segment BEFORE the resource's
  // path (#3028), so the metadata of `https://h/realm/<own>/api` is at
  // `/.well-known/oauth-protected-resource/realm/<own>/api`, which does not
  // open with the prefix. Only that route reads it, and its handler enters
  // the realm the path names; a realm's listener lets through its own alone.
  const metadataOf = PROTECTED_RESOURCE_PATH + '/realm/' + own;
  if (own && !match && realms.get(own) &&
      (pathname === metadataOf || pathname.indexOf(metadataOf + '/') === 0)) {
    log.debug("Leaving enterRealm(). The listener's resource metadata.");
    next();
    return;
  }
  if (own && !(match && match.realm && match.realm.id === own)) {
    require('./error_codes').mark(res, 'STS-TLS-0041');
    res.status(HttpStatus.NOT_FOUND).type('text/plain')
      .send('Not found: this listener serves realm "' + own + '" only, ' +
            'under ' + realms.prefixOf(realms.get(own) || undefined) + '.');
    log.debug("Leaving enterRealm(). Off this realm's listener.");
    return;
  }

  // Not in a realm — including a path that opens with the realm SEGMENT and an
  // id nobody defined. That case deliberately falls through to Express's own
  // 404 rather than being refused here: `Cannot GET /realm/nope/oauth2/token`
  // is how this repository's own tests/protocol/sts_metadata.js tells an
  // unrouted path from an endpoint legitimately answering 404, and a friendlier
  // refusal for unknown realms would break that distinction for every path
  // under the segment. `GET /realms` is where somebody finds out what the
  // realms are.
  //
  // ---------------------------------------------------------------------
  // **UNLESS ANOTHER NODE HAS JUST DEFINED IT (2026-09-14, #46).** This
  // middleware runs before the cluster barrier — nothing may be registered
  // above it — so on an active-active node a realm created on the other node
  // a moment ago was not here yet when its first request was matched, and
  // `/realm/<new>/admin-api/status` answered Express's 404 two times in six.
  // So when the node is active-active and the path names a realm id this
  // process does not hold, the barrier is run HERE, and the path matched
  // again. A realm that still does not exist falls through exactly as before,
  // to the same `Cannot GET` body. The barrier middleware below is told, so
  // one request catches up once.
  //
  // **AND IN A FRONT PROCESS WITH REQUEST WORKERS (2026-11-15)**, for the
  // same reason one process over: a worker creates a realm, and this process
  // learns of it from the change log. Until then everything the front decides
  // here is decided in the DEFAULT realm — above all `cookie_wire.ts`'s
  // names, which follow the realm's mode. A realm created in development
  // under a product process (the job's own throwaway realm in every product
  // mode) had its cookies prefixed and translated as the default realm's
  // while this process was behind, and NOT once it caught up, so the cookie
  // set on one answer arrived at the worker under its wire name on the next
  // and was not found: `sts_est_attestation_freshness` in GitHub Actions run
  // 43672106260's mariadb mode, "The request carried no EST nonce cookie"
  // (STS-DEVICE-0016) three seconds after the realm was made.
  // ---------------------------------------------------------------------
  if (!match && realms.unknownRealmPath(pathname) &&
      (clusterBarrier.isActive() || requestPool.frontWithWorkers())) {
    clusterBarrier.syncShared().then(function (answer) {
      clusterBarrier.markSynced(req, answer);
      const again = realms.matchPath(pathname);
      if (!again) {
        log.debug("Leaving enterRealm(). Still in no realm.");
        next();
        return;
      }
      log.debug("Leaving enterRealm(). The realm arrived.");
      enterMatchedRealm(req, res, next, again);
    });
    log.debug("Leaving enterRealm(). Catching up first.");
    return;
  }
  if (!match) {
    log.debug("Leaving enterRealm(). Not in a realm.");
    next();
    return;
  }
  log.debug("Leaving enterRealm().");
  enterMatchedRealm(req, res, next, match);
}

// The realm middleware's work once a path has matched a realm.
// Enters a realm that the path does not name. The path is given its prefix, so
// that a request worker and another cell enter the same one.
function enterNamedRealm(req, res, next, realm) {
  log.debug("Entering enterNamedRealm().");
  const rest = String(req.url || '');
  req.originalUrl = realms.prefixOf(realm) + rest;
  log.debug("Leaving enterNamedRealm(). In realm " + realm.id + ".");
  enterMatchedRealm(req, res, next, { realm: realm,
                                      rest: rest.split('?')[0] });
}

function enterMatchedRealm(req, res, next, match) {
  log.debug("Entering enterMatchedRealm().");
  const query = String(req.url || '').slice(String(req.url || '').split(
      '?')[0].length);
  // `req.originalUrl` is left ALONE and that is deliberate twice over: the call
  // log and the audit log record what was asked for rather than what the router
  // was shown, and Express's 404 body — the one the test above reads — is built
  // from it, so an unrouted path inside a realm still names the realm.
  req.url = match.rest + query;
  req.realm = match.realm;

  // ---------------------------------------------------------------------
  // A REDIRECT TARGET. `res.redirect('/authn/login?...')` is how six modules
  // here send a browser to the sign-in screen, and the string is written the
  // way the route is registered — without a realm, because no route here has
  // one. Left alone it would send somebody signing in to realm `acme` to the
  // DEFAULT realm's login screen, they would sign in there, and the flow would
  // come back to a realm that had never heard of them. The symptom is an
  // authorization request that loops.
  //
  // Only a ROOT-RELATIVE target is touched. An absolute one names a host —
  // a client's redirect_uri, a wallet — and this service is not entitled to
  // put its own realm segment into somebody else's URL. `res.location()` is
  // wrapped as well as `res.redirect()` because the latter calls the former,
  // and because three places here set a Location header without redirecting.
  // ---------------------------------------------------------------------
  const location = res.location;
  res.location = function (url) {
    log.debug("Entering location().");
    log.debug("Leaving location().");
    return location.call(res, realms.href(url));
  };

  // ---------------------------------------------------------------------
  // A ROOT-RELATIVE LINK IN AN HTML PAGE.
  //
  // The console draws several hundred hrefs, every one of them written as the
  // path the route is registered at. The login screen posts to /authn/login.
  // The four autopost pages load /oauth2/autopost.js and its siblings. None of
  // them can know about a realm, and threading one through every one of them
  // is the several-hundred-call-sites problem this whole design exists to
  // avoid — with the extra property that a missed one is a link that silently
  // leaves the realm rather than a link that breaks.
  //
  // So it is done ONCE, here, on the way out. Three attributes and nothing
  // else — href, action and src — and only where the value starts with a
  // single `/`, which is what makes `//cdn.example` and `https://…` and every
  // relative path untouched. It runs on `text/html` responses only, so no JSON
  // body, no XML assertion, no JWT and no script is rewritten; and it runs in
  // a non-default realm only, so the default realm's bytes are not merely
  // unchanged but untouched.
  //
  // THE HONEST LIMITATION, said here rather than discovered later: a URL this
  // service builds inside a SCRIPT or a JSON island in an HTML page is not
  // rewritten. There is one such page — /admin/api-explorer, whose explorer
  // builds request URLs in JavaScript — and it is handled in
  // mgmt-api/admin_api_explorer.js by being given the prefix as a value rather
  // than by having its markup rewritten. Another page that builds URLs in a
  // script would need the same treatment and would not get it for free.
  // (It was /admin-api/docs
  // until 2026-09-09; the page moved into the console, the limitation did
  // not move with it.)
  // ---------------------------------------------------------------------
  const send = res.send;
  res.send = function (body) {
    log.debug("Entering send().");
    const type = String(res.get('Content-Type') || '');
    if (typeof body === 'string' && /html/i.test(type)) {
      arguments[0] = withRealmLinks(body, realms.currentPrefix());
    }
    log.debug("Leaving send().");
    return send.apply(res, arguments);
  };

  log.debug("Leaving enterMatchedRealm(). In realm " + match.realm.id + ".");
  realms.run(match.realm, next);
}

app.use(enterRealm);

// HSTS AND COOKIE NAMES, in the process holding the socket, before anything
// routes on a cookie's name (#1438, #1441): `common/cookie_wire.ts`.
app.use(cookieWire.middleware());

// ---------------------------------------------------------------------------
// WHICH HOSTED APPLICATION A LISTENER ANSWERS (#472, 2026-10-07).
//
// An administrator maps each hosted application — the console, the
// management API, the portal, the sign-in service, each protocol — to the
// listeners that answer it (`common/listener_map.js`). A path of an
// application that is not mapped to the listener the request arrived on is
// refused here, with a 404 that names where the application is (STS-TLS-0047)
// — in the front process, before anything is dispatched, and again in a
// request worker, which is told the listener (`request_pool.js`). Placed
// BELOW the realm, because the mapping is per realm and the path is matched
// without its prefix; nothing else is above it.
//
// AND A LINK THAT CROSSES TO ANOTHER LISTENER IS MADE ABSOLUTE. Six modules
// send a browser to `/authn/login` with a root-relative redirect, the console
// to `/oauth2/authorize`, and pages link `/portal/...` and `/logout`: on one
// listener those stay where they are, and once the application they name is
// not on the listener the browser is on, they would land on this very
// refusal. So, on the way out, a root-relative `Location`, and a root-relative
// `href`, `action`, `formaction` or `src` in an HTML page, whose application
// is not on THIS listener, is rewritten to that application's advertised
// base (`helpers.urlOf()`); one whose application is here is left alone, for
// the realm middleware above to prefix as it always did. JSON, JWTs and XML
// are never rewritten: a URL inside a signed document is built on the right
// base where it is built. A service with no custom listener skips all of it.
// ---------------------------------------------------------------------------
function enterListener(req, res, next) {
  log.debug("Entering enterListener().");
  if (listenerMap.isTrivial()) {
    log.debug("Leaving enterListener(). No custom listener.");
    next();
    return;
  }
  const at = listenerMap.listenerOf(req);
  const path = String(req.url || '').split('?')[0];
  if (path === EXT_AUTHZ_PATH && !req.realm && !req.stsRealmChosen) {
    log.debug("Leaving enterListener(). Asked once its realm is known.");
    next();
    return;
  }
  const application = hostedApplications.classify(path);
  if (!listenerMap.admits(at, application)) {
    let where = '';
    try {
      where = helpers.urlOf(req, path);
    } catch (e) {
      log.debug("Caught in enterListener(): " + ((e && e.message) || e));
    }
    // ITS OWN AUDIT ROW (2026-11-14, found by #444's D12): this is above the
    // call log's middleware, which is what writes a marked refusal's row, so
    // the refusal reached neither the audit log nor the service's log. It is
    // written here, as the body parsers' refusals below write theirs.
    audit.failure('STS-TLS-0047', {
      protocol: 'HTTP', channel: req.secure ? 'https' : 'http',
      address: require('./client_address').clientAddressOf(req),
      target: audit.redactedPath(path),
      summary: 'A request for ' + hostedApplications.labelOf(application) +
               ' was refused on the "' + at + '" listener, which does not ' +
               'serve it.',
      outcome: 'refused'
    });
    require('./error_codes').mark(res, 'STS-TLS-0047');
    res.status(HttpStatus.NOT_FOUND).type('text/plain')
      .send('Not found: ' + hostedApplications.labelOf(application) +
            ' is not served on this listener ("' + at + '").' +
            (where ? ' It is at ' + where + '.' : ''));
    log.debug("Leaving enterListener(). Not on this listener.");
    return;
  }
  // Whether this listener answers an application, asked once per application
  // per response: a console page carries hundreds of links to a handful.
  // `answers()` and `away()` are a HOT PATH — called for every link of every
  // page — so neither has an Entering/Leaving pair, which would drown the
  // log around a table lookup; `enterListener()` brackets them.
  const here = {};
  const answers = function (target) {
    if (!Object.prototype.hasOwnProperty.call(here, target)) {
      here[target] = listenerMap.admits(at, target);
    }
    return here[target];
  };
  // The absolute address of a root-relative URL whose application is not on
  // this listener; the URL unchanged otherwise.
  const away = function (url) {
    if (typeof url !== 'string' || url.charAt(0) !== '/' ||
        url.charAt(1) === '/') {
      return url;
    }
    const cut = url.search(/[?#]/);
    const own = cut < 0 ? url : url.slice(0, cut);
    const rest = cut < 0 ? '' : url.slice(cut);
    const matched = realms.matchPath(own);
    const bare = matched ? matched.rest : own;
    const target = hostedApplications.classify(bare);
    if (!target || target === hostedApplications.EVERYWHERE ||
        answers(target)) {
      return url;
    }
    return helpers.urlOf(req, bare) + rest;
  };
  const location = res.location;
  res.location = function (url) {
    log.debug("Entering location(). (listener)");
    log.debug("Leaving location(). (listener)");
    return location.call(res, away(url));
  };
  const send = res.send;
  res.send = function (body) {
    log.debug("Entering send(). (listener)");
    const type = String(res.get('Content-Type') || '');
    if (typeof body === 'string' && /html/i.test(type)) {
      arguments[0] = body.replace(
        /\b(href|action|formaction|src)="(\/(?!\/)[^"]*)"/g,
        function (whole, attribute, url) {
          return attribute + '="' + away(url) + '"';
        });
    }
    log.debug("Leaving send(). (listener)");
    return send.apply(res, arguments);
  };
  log.debug("Leaving enterListener().");
  next();
}

app.use(enterListener);

// A CDN EDGE WITHOUT THIS DEPLOYMENT'S SECRET (#1336, common/client_address.js)
// is answered here, in the front process and before dispatch, so it costs no
// worker and reaches nothing. Below the realm middleware, which nothing may be
// registered above. Above the security headers, so it sets its own policy.
app.use(function refuseForeignEdge(req, res, next) {
  log.debug("Entering refuseForeignEdge().");
  if (!require('./client_address').edgeRefused(req)) {
    log.debug("Leaving refuseForeignEdge().");
    return next();
  }
  // ITS OWN AUDIT ROW, AND WITH IT THE LOG LINE (2026-11-14, found by #444's
  // D12): above the call log, this refusal reached neither. The row names
  // the path and not the header, whose value is a secret or a guess at one.
  audit.failure('STS-CORE-0165', {
    protocol: 'HTTP', channel: req.secure ? 'https' : 'http',
    address: require('./client_address').clientAddressOf(req),
    target: audit.redactedPath(String(req.originalUrl || req.url || '')
      .split('?')[0]),
    summary: 'A request from a CDN edge address (global.edgeProxies) ' +
             'without this deployment\'s edge secret was refused 403.',
    outcome: 'refused'
  });
  require('./error_codes').mark(res, 'STS-CORE-0165');
  res.status(HttpStatus.FORBIDDEN).type('text/plain').set({
    'Cache-Control': 'no-store',
    'Content-Security-Policy':
      "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
  });
  log.debug("Leaving refuseForeignEdge().");
  return res.send('Forbidden\n');
});

// ---------------------------------------------------------------------------
// THE CHAIN OF A SESSION RESUMED FROM ANOTHER NODE, AND ITS VERDICT
// (#406, 2026-10-02). The main port shares the cluster's session-ticket key,
// so a TLS session made on one node resumes on another — and a resumed
// session hands over the client certificate without its chain, which is
// replicated from the node that saw it. This waits for it, bounded by
// `tls.resumedChainWaitMs`, before the request is answered here or handed to
// a worker (whose copy of the chain the pool builds from this process's).
// `common/revocation_status.js` argues it; it calls next() at once for every
// connection that is not a resumed one holding a verified certificate, which
// is every browser that declined to send one. Required at the first request,
// so this file's own load order does not change.
//
// **ABOVE THE CELL PLACEMENT, NOT BELOW IT (#3105, 2026-12-21).** The wait
// also SETTLES a resumed session's verdict — paranoid PKI mode's hold
// (#1360), the chain guards' (#3082) and the path rules' (#3105) — and until
// it has, `socket.authorized` is still OpenSSL's `true`. Below the
// placement, a request relayed to another cell was sent with
// `x-sts-peer-authorized: yes` (`request_pool.peerOf()`) before its socket
// was settled, so a chain this cell had demoted was trusted in the cell it
// was relayed to. Here every reader below — the relay, the pool, the routes
// — sees the settled verdict, and a relay carries the chain this wait
// brought in. `peerOf()` also refuses a socket still marked as pending.
//
// **AND ABOVE THE RFC 9440 ADOPTER (#3105, third review).** That middleware
// reads the PROXY's socket — `authorized` — to decide whether to trust the
// certificate it forwards, and then replaces `req.socket` with a view that
// carries no pending mark, so below it neither this wait nor `peerOf()`
// would ever see a proxy whose own resumed session was still unsettled. So
// this runs directly below the edge refusal (which reads no certificate and
// should cost a foreign edge no wait) and the realm middleware (which
// nothing may be registered above), and above every reader of
// `socket.authorized` in this file: the adopter, the edge's empty view, the
// cell placement, the pool. `ForwardedClientCertificate.fromTrustedProxy()`
// also refuses a proxy socket still marked pending.
// ---------------------------------------------------------------------------
//
// **A PROXY'S OWN SESSION WAITS ONLY FOR A PENDING VERDICT (#3105, fourth
// review).** Here, above the adopter and the edge view, the socket is the
// raw one of an edge proxy (`global.edgeProxies`) or an RFC 9440 proxy (at
// a `tls.trustedProxyAddresses` address with a pinned certificate), whose
// chain the view below discards or does not use. Waiting for that chain to
// replicate would stall every resumed proxy connection for nothing, which
// nothing did before #3105. An ordinary client from inside the proxy range
// is not one, and keeps the chain wait the revocation check needs. So
// for such a peer, only a socket marked pending is waited on, and for its
// verdict alone (`verdictOnly`); one with no mark goes straight on
// (`revocation_status.resumedChainMiddleware()`, which decides it).
// ---------------------------------------------------------------------------
let resumedChainWait = null;
// A HOT PATH: every request passes it, so no Entering/Leaving pair. The
// proxy case is `revocation_status.resumedChainMiddleware()`'s.
app.use(function awaitResumedChainLazily(req, res, next) {
  if (!resumedChainWait) {
    resumedChainWait = require('./revocation_status').resumedChainMiddleware();
  }
  resumedChainWait(req, res, next);
});

// ---------------------------------------------------------------------------
// A CLIENT CERTIFICATE A TLS-TERMINATING PROXY FORWARDED (RFC 9440, #2012).
// From a proxy named by both its certificate and its address
// (`tls.trustedProxyCertificates`, `tls.trustedProxyAddresses`), the
// forwarded certificate is verified here and the request's socket is replaced
// by a view answering it, for every door below; from anybody else the
// headers are removed. Here, in the front process, so a request worker is
// handed the forwarded certificate (`request_pool.js`'s `peerOf()` reads the
// view) and never the headers; below the realm, the edge refusal and the
// resumed-chain wait, which settles the proxy's own socket before this reads
// it and replaces it with a view (#3105).
// `common/forwarded_client_certificate.ts` argues it. Built at the first
// request, so this file's own load order does not change.
// ---------------------------------------------------------------------------
let forwardedCertificate = null;
// A HOT PATH: every request passes it, so no Entering/Leaving pair.
app.use(function forwardedClientCertificateLazily(req, res, next) {
  if (!forwardedCertificate) {
    forwardedCertificate =
      require('./forwarded_client_certificate').middleware();
  }
  forwardedCertificate(req, res, next);
});

// ---------------------------------------------------------------------------
// AN EDGE'S HANDSHAKE CERTIFICATE IS NOT A VIEWER'S (#1342). After the RFC
// 9440 adopter, which has already refused to adopt a header from an edge,
// and before cell placement and the request pool, so the snapshot the pool
// sends is this view. Not applied to every trustedProxies address, and not
// on a request worker (peerInEdgeProxies is false there). The property is
// defined, not assigned: an HTTP/2 socket getter has no setter. A HOT PATH.
// ---------------------------------------------------------------------------
app.use(function emptyEdgeCertificate(req, res, next) {
  let edge = false;
  try {
    edge = require('./client_address').peerInEdgeProxies(req);
  } catch (e) {
    // A peer that cannot be classified keeps the socket it arrived on.
    log.debug("Caught in emptyEdgeCertificate(): " +
              ((e && e.message) || e));
    edge = false;
  }
  if (edge && req.socket) {
    const view = require('./forwarded_client_certificate')
      .emptyView(req.socket);
    Object.defineProperty(req, 'socket', { value: view, configurable: true,
                                           writable: true });
    Object.defineProperty(req, 'connection', { value: view,
                                               configurable: true,
                                               writable: true });
  }
  next();
});

// ---------------------------------------------------------------------------
// THE REALM OF A GATEWAY'S CHECK (#3257). Its path is fixed by its protocol
// and has no realm in it, so it is the realm that issued the gateway's client
// certificate (`authzen/ext_authz.ts`, realmOf()). Below the two adopters of a
// certificate above, and above everything that depends on the realm. The
// listener is asked here, in that realm: `enterListener()` waited for it. A
// HOT PATH: every request passes it, so no Entering/Leaving pair.
// ---------------------------------------------------------------------------
app.use(function extAuthzRealm(req, res, next) {
  if (req.realm || String(req.url || '').split('?')[0] !== EXT_AUTHZ_PATH) {
    next();
    return;
  }
  const realm = require('../authzen/ext_authz').realmOf(req);
  // On that path: no Entering/Leaving pair either.
  const listener = function () {
    enterListener(req, res, next);
  };
  req.stsRealmChosen = true;
  if (realm) {
    enterNamedRealm(req, res, listener, realm);
  } else {
    listener();
  }
});

// ---------------------------------------------------------------------------
// THE AMBIENT REQUEST, for the one thing a signer needs a request for and
// cannot be handed one: the ORIGIN of the `x5u` address a signed token carries
// (common/jose_certificate_header.js, 2026-09-13). Entered for the life of the
// request exactly as the realm above is, and for the realm's reason — the
// alternative is a request threaded through a dozen signers to build one URL.
// It is BELOW the realm middleware, which nothing may be registered above.
// ---------------------------------------------------------------------------
//
// AND THE AUDIT LOG'S SOURCE (2026-09-18), entered in the same place and for
// the same reason: every row an HTTP request causes — an authentication, a
// refused sign-in, a consent, a sign-out — carries the client's address,
// though almost none of the code that writes one was handed the request.
// `common/audit.js` resolves the address from it only when a row is written.
//
// AND A CONSOLE REQUEST'S DIRECTORY BUDGET (#359). The synchronous bridge
// holds this process's event loop for every question, and a page of many
// questions held a surface worker for their sum. The budget is the most
// one `/admin` or `/admin-api` request may wait in all. It is entered
// here, below the realm middleware, and only for those paths: SCIM and an
// LDAP operation keep the per-question bound and no page budget. The
// settings and the bridge are required inside the helpers, so this
// middleware does not move a load.
/**
 * Whether `req` is a console or management-API request, after the realm
 * prefix has been stripped.
 *
 * @param req - the request
 * @returns true for `/admin` and `/admin-api`
 */
function consoleRequest(req) {
  log.debug("Entering consoleRequest().");
  const path = String((req && req.url) || '').split('?')[0];
  const onConsole = path === '/admin' || path.indexOf('/admin/') === 0 ||
    path === '/admin-api' || path.indexOf('/admin-api/') === 0;
  log.debug("Leaving consoleRequest().");
  return onConsole;
}

/**
 * The per-request directory budget, clamped to its setting's range.
 *
 * @returns the budget, in milliseconds
 */
function directoryBudgetMs() {
  log.debug("Entering directoryBudgetMs().");
  const config = require('./config');
  const n = Number(config.value('ldap.workerDirectoryBudgetMs'));
  const ms = isFinite(n) && n >= 10 ? Math.min(n, 20000) : 5000;
  log.debug("Leaving directoryBudgetMs().");
  return ms;
}

app.use(function (req, res, next) {
  log.debug("Entering the ambient-request middleware.");
  log.debug("Leaving the ambient-request middleware.");
  const proceed = function () {
    return certificateHeader.enterRequest(req, function () {
      return audit.withSource({ req: req }, next);
    });
  };
  if (!consoleRequest(req)) {
    return proceed();
  }
  // The response ends the budget: a timer or job this request starts and
  // that outlives it asks with none (`common/sync_query.ts`).
  return require('./sync_query').runWithBudget(directoryBudgetMs(),
                                                proceed, res);
});

// The rewrite itself. A function rather than an inline regex so that the ONE
// pattern that decides what a link is has one home and one test: `="/` and not
// `="//`, which is a protocol-relative URL to another host.
//
// `formaction` IS A LINK TOO (2026-09-18). `\baction` never matched it — the
// `m` before it is a word character, so there is no boundary — and a button
// carrying one posted to the DEFAULT realm from inside any other: the export
// on /admin/pki, the reset on /admin/config, and Generate Secret on
// /admin/applications/new, which is where it was noticed.
//
// **A LINK THAT ALREADY CARRIES THE PREFIX IS LEFT ALONE (2026-11-14, found
// by #444's D12)**, as `realms.href()` leaves a redirect target alone. The
// authorization error page drew its portal link as `currentPrefix() +
// '/portal'` and this added the prefix again, `/realm/<id>/realm/<id>/portal`,
// a 404. That page now draws `/portal` like every other page; this is so that
// the next one written the other way still links where it means to.
/**
 * Prefixes every root-relative `href`, `action`, `formaction` and `src` in a
 * page with a realm's path prefix, except one that already carries it.
 *
 * @param html - the page
 * @param prefix - the realm's prefix, or '' for the default realm
 * @returns the page, rewritten
 */
function withRealmLinks(html, prefix) {
  log.debug("Entering withRealmLinks().");
  if (!prefix) {
    log.debug("Leaving withRealmLinks().");
    return html;
  }
  const own = String(prefix).slice(1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const link = new RegExp('\\b(href|action|formaction|src)="\\/(?!\\/)' +
                          '(?!' + own + '(?:[/?#"]))', 'g');
  log.debug("Leaving withRealmLinks().");
  return html.replace(link, '$1="' + prefix + '/');
}

// WHICH REALM IDS ARE ALREADY SPOKEN FOR — the first path segment of every
// route registered against this app. Installed as a FUNCTION because this file
// is loaded before a single route exists (it has to be: middleware applies only
// to routes added after it), so the answer is only complete at the moment a
// realm is being created, which is when this is called. See realms.js's
// reserve().
realms.reserve(function () {
  const router = app._router || app.router;
  const stack = (router && router.stack) || [];
  const seen = {};
  stack.forEach(function (layer) {
    const path = layer.route && layer.route.path;
    if (!path) {
      return;
    }
    (Array.isArray(path) ? path : [path]).forEach(function (one) {
      const first = String(one).split('/')[1];
      if (first && /^[a-z0-9-]+$/i.test(first)) {
        seen[first.toLowerCase()] = true;
      }
    });
  });
  return Object.keys(seen);
});

// ---------------------------------------------------------------------------
// AND HERE THE FRONT PROCESS STOPS HANDLING THE REQUEST AND STARTS PROXYING IT.
//
// `request_pool.js` argues the whole arrangement; this is where it is
// installed, and the POSITION belongs in this file because two things pin it,
// from opposite sides.
//
// **BELOW THE REALM MIDDLEWARE**, because that one decides which realm a
// request is in and must go on doing so here — the call log, the audit row and
// the flush-time check below all read `req.realm`. What the worker is sent is
// `req.originalUrl`, which still carries the `/realm/<id>` prefix, so the
// worker derives the same realm by the same rule rather than being told it.
//
// **ABOVE THE BODY PARSERS**, and that one is not a preference: `bodyParser`
// CONSUMES the request stream. Installed after it, this middleware would pipe
// an already-drained `req` to the worker and every POST in the service would
// arrive there with an empty body — a failure that would look like a
// validation bug in whichever handler happened to notice first.
//
// So everything between here and the routes runs IN THE WORKER for a
// dispatched request: the private-network preflight, CORS, the security
// headers, the body parsers, the call log and the validation guard. That is
// the point rather than a side effect — the front process is meant to be doing
// request/response I/O and nothing else.
//
// **THE ANSWER IS PIPED, WHICH IS WHY `res.send()`'s OVERRIDE BELOW DOES NOT
// FIRE TWICE.** That override rewrites root-relative links and re-checks the
// CSP; the proxy writes the worker's bytes through `res.write()`/`res.end()`
// and never calls `res.send()`, so a body the worker has already rewritten is
// not rewritten again. The flush-time CSP check still runs here over the header
// the worker set, which is defence in depth rather than duplication.
//
// With `workers.dispatch` empty — the default — this calls next() for
// everything and the service behaves exactly as it did.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// AND JUST ABOVE IT, WHICH CELL SERVES THE REQUEST (#98, 2026-09-28).
//
// In a service deployed as cells a request that belongs to another cell — a
// browser pinned to its home, an artifact another cell minted, a token its
// minting cell must check — is relayed there WHOLE, before this process reads
// its body or hands it to a worker, which is why this is the one position
// that works: below the realm middleware (the placement is per realm) and
// above the pool and the body parsers (a relay pipes the request untouched).
// `common/cell_placement.ts` argues the table; single-cell mode calls next()
// for everything. Required HERE rather than at the top of this file for the
// reason the pool is: it is a library of the front process's edge.
// ---------------------------------------------------------------------------
app.use(require('./cell_placement').middleware());

app.use(require('./request_budget').middleware());
app.use(requestPool.middleware({ enterRealm: enterRealm }));

// ---------------------------------------------------------------------------
// AND DIRECTLY BELOW IT, THE CLUSTER BARRIER (2026-09-14, #46).
//
// Below the pool's middleware so that it runs in the process that SERVES the
// request — a worker, or this process for a request it keeps — and never in a
// front process that only proxies. Above everything else, because every
// middleware below here may read a store: the arrival session, the CSRF check,
// the rate limiter. Its first rule (catch up with other nodes) runs only
// when the node is active-active; its second (answer a write after its
// commit, 503 when the commit fails) wherever the store is a database, one
// node or many (#351). cluster/cluster_barrier.js argues both rules.
//
// **WHY A WRAPPED `res.end()` AND NOT A HOOK IN EVERY HANDLER**: it is
// installed here, above every route, so every route is covered, including
// the ones written after it — the only way nobody can forget it. Express's
// `res.send()`, `res.json()` and `res.redirect()` all finish through
// `res.end()`, so a redirect is held (and its `Location` discarded on a
// refusal) like any other answer.
// ---------------------------------------------------------------------------
app.use(clusterBarrier.middleware());

// ---------------------------------------------------------------------------
// A SESSION EXPORTED TO THE CELL A TRAVELLER IS REACHING (#98 D4), where the
// transfer policy permits holding it there. Below the barrier, in the process
// that serves the request, because it reads the session store; a no-op for
// everything but a request another cell relayed here.
// `common/cell_sessions.ts` argues it.
// ---------------------------------------------------------------------------
app.use(require('./cell_sessions').middleware());

// ---------------------------------------------------------------------------
// AND THE REQUEST'S REALM'S KEY SET, MADE OFF THE EVENT LOOP BEFORE A HANDLER
// READS IT (2026-09-14, #46).
//
// A realm this process holds no keys for — one created at runtime, here or on
// another node — used to have them generated inside the first handler that
// read `STS`: four RSA generations, ~470ms of a stopped process. A burst of
// such requests, or one list of such realms, stopped a cluster node past its
// membership lifetime and it exited. `helpers.prepareKeySet()` argues it.
//
// BELOW THE BARRIER, so a set another node already wrote has been adopted and
// there is nothing to make; in the process that SERVES the request, for the
// barrier's reason. After the first request a realm's keys are held, so this
// is one map lookup — the reason it is a bare callback and logs nothing (a
// hot path: an Entering/Leaving pair on every request would drown the log).
// ---------------------------------------------------------------------------
app.use(function (req, res, next) {
  helpers.prepareKeySet(realms.currentId()).then(function () {
    next();
  });
});

// Chrome Private Network Access: when a PUBLIC page calls a LOCAL (loopback)
// server — which is exactly the live-site test setup, an HTTPS page on
// idptools.com calling this mock on localhost:8081 — Chrome may send a
// CORS preflight carrying Access-Control-Request-Private-Network and require
// this header on the response. Answer it so the call isn't blocked. Registered
// BEFORE the CORS preflight so the header is set before the preflight
// response is sent; a no-op for the containerized suite (both sides on the
// same bridge network).
app.use(function (req, res, next) {
  if (req.headers['access-control-request-private-network']) {
    res.setHeader('Access-Control-Allow-Private-Network', 'true');
  }
  next();
});

// The response hardening that actually applies to this service.
//
// Almost everything here answers `application/json`, and the values in those
// responses are echoed from what a caller sent — an error_description quoting a
// bad grant_type, a client name from a registration request. Escaping that
// content is NOT the control: JSON.stringify already encodes it unambiguously,
// and running an HTML sanitizer over it would corrupt legitimate values while
// protecting nothing (a JSON string is not markup). The way such a body turns
// into script is a browser deciding to treat it as HTML anyway, so the control
// is to forbid that decision:
//
//   X-Content-Type-Options: nosniff   honour the declared Content-Type, never
//                                     sniff a JSON body as text/html
//   Content-Security-Policy           no script runs even if some response were
//                                     rendered as a document after all
//   X-Frame-Options: DENY             no framing of the login screen the
//                                     authorization endpoint serves
//
// The HTML this service does emit (the login screen, the console, the portal,
// the credential-offer and verifier pages) builds its markup from server-side
// values, and where a caller-supplied value appears in it, it is escaped at
// that point with xmlEscape().
//
// The policy is as tight as these pages allow, and it is worth saying what each
// clause is for, because a stricter-looking one would break them:
//   script-src 'none'   the pages under it contain no <script> at all, inline
//                       or external — so this is the clause that makes the
//                       whole family of js/reflected-xss reports moot rather
//                       than merely unlikely: a JSON body rendered as a
//                       document still runs nothing. The few pages that need
//                       one name a single 'self' resource through
//                       contentSecurityPolicy() below (the root CLAUDE.md
//                       lists them).
//   style-src           many pages carry an inline <style> block, so
//                       'unsafe-inline' is required; extracting them to files
//                       would buy nothing here since no untrusted value reaches
//                       a style.
//   img-src data:       the QR pages (the Credential Offer, the verifier's
//                       request, the authenticator-app setup, the wallet
//                       sign-in's wait page) embed the code as a data: URI
//                       produced by the qrcode library server-side.
//
// NOT present, and it must not be added back: **form-action**. It looks
// obviously right here — the only form posts to /authn/login, which is
// same-origin — but Chrome enforces form-action against the whole REDIRECT
// CHAIN that follows a submission, not just its immediate target. This is an
// authorization server: signing in POSTs the login form and the response is a
// 302 to the client's redirect_uri, which is by definition another origin.
// `form-action 'self'` therefore blocks the browser from ever reaching the
// client, and the symptom is remote from the cause — the sign-in appears to
// succeed and the wallet simply never comes back. It cost a full SD-JWT VC
// issuance run to find, and the parent project's tests/sd_jwt_vc_issuance.js
// is what catches it (H.1 signs in here). Enumerating allowed redirect origins
// is not a fix either: in development mode this service accepts arbitrary
// redirect_uris on purpose.
const CSP_DIRECTIVES = {
  'default-src': "'none'",
  'script-src': "'none'",
  'style-src': "'unsafe-inline'",
  'img-src': "'self' data:",
  'base-uri': "'none'",
  'frame-ancestors': "'none'",
  'object-src': "'none'"
};

// ---------------------------------------------------------------------------
// THE CLAUSES NO PAGE MAY DROP — RFC 9700 section 4.14, clickjacking.
//
// A page framed invisibly over another one collects a click the person meant
// for something else, and on a sign-in screen or an authorization page that
// click IS the decision. `frame-ancestors 'none'` is what prevents it —
// X-Frame-Options is set beside it for the browsers that still read it, but
// that header is obsolete and the CSP directive is the one that governs.
//
// **`frame-ancestors` HAS NO FALLBACK.** `default-src` covers most fetch
// directives and not this one, so a page that sets `Content-Security-Policy:
// default-src 'none'` and nothing else is framable as far as CSP is concerned.
// That is the trap this list exists to close: several routes here relax the
// policy — most so they can load a named script — each by SETTING THE WHOLE
// HEADER, and any of them could have left this clause out without anything
// failing — the page works, the script runs, and the protection is quietly
// gone.
//
// So a relaxation goes through `contentSecurityPolicy()` below, which starts
// from the base and re-adds the framing clauses whatever the caller asked for.
// A caller CANNOT turn them off, which is deliberate: there is no page in an
// authorization server that should be framable, and a mock that let one be
// would be teaching the opposite of what section 4.14 is for.
// ---------------------------------------------------------------------------
const UNDROPPABLE = ['frame-ancestors', 'base-uri'];

/**
 * Builds a Content-Security-Policy header value from the base policy with some
 * directives relaxed.
 *
 * `frame-ancestors` and `base-uri` are always the base policy's, whatever the
 * caller asks for.
 *
 * @param overrides - directive names to values; null or undefined drops a
 *   directive
 * @returns the header value
 */
function contentSecurityPolicy(overrides) {
  log.debug("Entering contentSecurityPolicy().");
  const merged = Object.assign({}, CSP_DIRECTIVES, overrides || {});
  UNDROPPABLE.forEach(function (name) {
    merged[name] = CSP_DIRECTIVES[name];
  });
  log.debug("Leaving contentSecurityPolicy().");
  return Object.keys(merged).filter(function (name) {
    return merged[name] !== null && merged[name] !== undefined;
  }).map(function (name) {
    return name + ' ' + merged[name];
  }).join('; ');
}

/**
 * The base Content-Security-Policy every response carries.
 */
const CONTENT_SECURITY_POLICY = contentSecurityPolicy({});

// ---------------------------------------------------------------------------
// A RESPONSE THAT IS NOT A PAGE NEEDS NO STYLE AND NO IMAGE (Qualys QID
// 150207, 2026-11-10). The base policy keeps `style-src 'unsafe-inline'` and
// `img-src data:` for the server-drawn pages that carry an inline <style> or
// a QR code, and until now a JSON answer, a metadata document or a plain-text
// refusal carried them too, where they permit nothing anybody wanted. So at
// the flush (`writeHead()` below) a response still holding the base policy
// whose type is JSON, XML or plain text gets this one instead. An SVG keeps
// the base policy: it is XML, and it may style itself. A route that set its
// own policy is left alone.
//
// **AND THE CERTIFICATE AND CMS BODIES ARE NOT PAGES EITHER (#2236).** The
// EST, SCEP, ACME, CRL and OCSP answers — a certs-only PKCS#7, a PKCS#8, a
// CSR attributes list, a CRL, an OCSP response, a PEM chain, and EST's
// server-key multipart — are read by enrollment clients and never rendered.
// They had the page policy and, since #2164, `Reporting-Endpoints` too, and
// with #2181's CORP that was one header too many for libest's estclient,
// Cisco's reference EST client: it reads AT MOST SIXTEEN header lines
// (`MAX_HEADERS` in `est_client_http.c`) and counts the seventeenth, and the
// blank line after it, as the body, so every dispatched product answer failed
// "Content Length (5470) and body length (5491) mismatch" — 21 bytes, which
// is `Connection: close` and two CRLFs. The declared length was right; the
// client stopped reading headers early. tests/est_wire_headers.js holds the
// count.
// ---------------------------------------------------------------------------
const NOT_A_PAGE_POLICY = contentSecurityPolicy({
  'style-src': null,
  'img-src': null
});
const NOT_A_PAGE_TYPES = new RegExp(
  '^\\s*(?:application\\/(?:[^\\s;]+\\+)?(?:json|xml)|text\\/(?:plain|xml)|' +
  'application\\/(?:pkcs7-mime|pkcs8|pkcs10|pkix-cert|pkix-crl|' +
  'pkix-pkipath|ocsp-response|csrattrs|pem-certificate-chain|' +
  'x-pki-message|x-x509-ca-cert|x-x509-ca-ra-cert|x-x509-next-ca-cert|' +
  'x-pkcs7-certificates)|multipart\\/mixed)\\s*(?:;|$)', 'i');

// ---------------------------------------------------------------------------
// THE BROWSER FEATURES A PAGE OF THIS SERVICE MAY USE (Qualys QID 150248,
// 2026-11-10): WebAuthn (the sign-in, the portal's passkeys, the console's
// re-authentication), the Digital Credentials API (the wallet sign-in), the
// clipboard (the console's copy buttons) and full screen, each for this
// origin only, and nothing else for anybody. A page this service frames
// (the OP iframe) inherits the same list. The geolocation page is a map drawn
// on the server and never asks the browser where it is.
// ---------------------------------------------------------------------------
const PERMISSIONS_POLICY = [
  'publickey-credentials-get=(self)', 'publickey-credentials-create=(self)',
  'digital-credentials-get=(self)', 'clipboard-write=(self)',
  'fullscreen=(self)', 'camera=()', 'microphone=()', 'geolocation=()',
  'payment=()', 'usb=()', 'serial=()', 'hid=()', 'bluetooth=()', 'midi=()',
  'display-capture=()', 'accelerometer=()', 'gyroscope=()',
  'magnetometer=()', 'browsing-topics=()'
].join(', ');

// ---------------------------------------------------------------------------
// THE ONE PAGE THAT MAY BE FRAMED, AND ONLY BY NAMED ORIGINS (#121).
//
// OpenID Connect Session Management 1.0's OP iframe exists to be loaded in a
// hidden iframe by a relying party, so `frame-ancestors 'none'` would make it
// unusable by definition. The clause is NARROWED here, never dropped: it names
// the origins given — the registered relying parties' redirect-URI origins,
// rcbj's decision — and a list that is empty, or holds anything that is not
// an http or https origin (`*`, a scheme source, a path), is `'none'`. A
// caller cannot reach `*` through this function. `base-uri` stays `'none'`.
// `contentSecurityPolicy()` above keeps its rule unchanged: this is a second,
// named door, so that a relaxation cannot grow into a framing permission by
// accident.
//
// **ITS `script-src` NAMES SCRIPTS EXACTLY, OR NOT AT ALL** (#1297). The OP
// iframe carries its script inline under the SHA-256 of that text (rcbj's
// option A, `oauth-oidc/CLAUDE.md` 3ax), so this door must take a hash
// source — and a framed page is exactly where `'unsafe-inline'` would hurt
// most. So the only tokens it passes in `script-src` are `'none'`, `'self'`
// and `'sha256-…'` / `'sha384-…'` / `'sha512-…'`; anything else
// (`'unsafe-inline'`, `'unsafe-eval'`, `*`, a host, a scheme, a nonce) is
// dropped, and nothing left is `'none'`. Nothing calls it with one today;
// the rule is here so nothing can.
// ---------------------------------------------------------------------------
const FRAMED_SCRIPT_SOURCE =
  /^'(?:none|self|sha(?:256|384|512)-[A-Za-z0-9+/]+={0,2})'$/;

/**
 * Narrows a `script-src` value to the sources that name a script exactly.
 *
 * @param value - the value asked for, or null/undefined for the base's
 * @returns the value with every other token dropped, `'none'` when empty
 */
function exactScriptSources(value) {
  log.debug("Entering exactScriptSources().");
  const kept = String(value === null || value === undefined
    ? CSP_DIRECTIVES['script-src'] : value)
    .split(/\s+/)
    .filter(function (one) {
      return FRAMED_SCRIPT_SOURCE.test(one);
    });
  // `'none'` beside a source is meaningless (CSP3 section 2.3.1), so it
  // goes when anything else is kept.
  const sources = kept.filter(function (one) {
    return one !== "'none'";
  });
  log.debug("Leaving exactScriptSources(). " + sources.length + " kept.");
  return sources.length ? sources.join(' ') : "'none'";
}

/**
 * Builds the policy for the one page that may be framed (the OpenID Connect
 * Session Management OP iframe), with `frame-ancestors` narrowed to named
 * origins.
 *
 * Anything that is not an http or https origin is dropped, and an empty list is
 * `'none'`. `script-src` keeps only `'self'` and hash sources (#1297): never
 * `'unsafe-inline'`.
 *
 * @param origins - the origins that may frame the page
 * @param overrides - directive names to values, as for
 *   `contentSecurityPolicy()`
 * @returns the header value
 */
function framedContentSecurityPolicy(origins, overrides) {
  log.debug("Entering framedContentSecurityPolicy().");
  const allowed = (Array.isArray(origins) ? origins : [])
    .map(String)
    .filter(function (one) {
      return /^https?:\/\/[A-Za-z0-9.\-[\]:]+$/.test(one);
    });
  const merged = Object.assign({}, CSP_DIRECTIVES, overrides || {});
  merged['base-uri'] = CSP_DIRECTIVES['base-uri'];
  merged['script-src'] = exactScriptSources(merged['script-src']);
  merged['frame-ancestors'] = allowed.length ? allowed.join(' ')
                                             : CSP_DIRECTIVES['frame-ancestors'];
  log.debug("Leaving framedContentSecurityPolicy(). " + allowed.length +
            " origin(s).");
  return Object.keys(merged).filter(function (name) {
    return merged[name] !== null && merged[name] !== undefined;
  }).map(function (name) {
    return name + ' ' + merged[name];
  }).join('; ');
}

// THE TYPES ASVS 5.0.0 4.1.1 NAMES (#1439): `text/*`, `application/xml` and
// `*/*+xml`. JSON is left out on purpose: RFC 8259 section 11 registers no
// charset parameter for it, and `application/jrd+json` is a JSON type.
const CHARSET_TYPES =
  /^\s*(?:text\/[^\s;]+|application\/xml|[^\s;/]+\/[^\s;]+\+xml)\s*(?:;|$)/i;

// ---------------------------------------------------------------------------
// CROSS-ORIGIN ISOLATION ON EVERY RESPONSE (#2181, ASVS 5.0.0 3.4.8, 3.5.8).
//
// `Cross-Origin-Resource-Policy: same-site` on every response that names
// none, so another site cannot embed what this service answers (an image, a
// script, a document) in a page of its own with the user's cookies. SITE,
// not origin: this host's other listeners are other ORIGINS (another port)
// of the same site, and a page on one loads from another today. A response
// that names its own keeps it: the three applications' `same-origin`
// (`shell_document.ts`), a profile photo's and the sign-in logo's
// `cross-origin`.
//
// `Cross-Origin-Opener-Policy: same-origin` on every HTML DOCUMENT that names
// none, EXCEPT a document a relying party may show in a popup of its own.
// COOP on a document opened by another site's window puts it in a browsing
// context group of its own and SEVERS it from its opener, for good: a
// relying party that signs a person in through a popup would never get its
// answer back. Every endpoint on that path keeps no COOP, as it had none
// before (the sign-in screens' reason, `shell_document.ts`): the
// authorization endpoint and its auto-post, the sign-in and consent
// screens, every SAML, WS-Federation, GNAP and federation page, the
// identity-provider-initiated launch, sign-out and the OP iframe.
// ---------------------------------------------------------------------------
const POPUP_PATH_PREFIXES = ['/oauth2/authorize', '/oauth2/autopost',
  '/oauth2/consent', '/oauth2/logout', '/oauth2/check_session', '/authn',
  '/saml2', '/saml11', '/wsfed', '/gnap', '/federation', '/launch',
  '/logout', '/tls/sign-in'];

// A HOT PATH: asked by `writeHead()` for every HTML response, so no
// Entering/Leaving pair, which would put two debug lines on every page served.
/**
 * Tells whether a path is one a relying party may open in a popup of its own
 * (#2181): such a document carries no Cross-Origin-Opener-Policy.
 *
 * @param path - the request's path, the realm's prefix already stripped
 * @returns true for the authorization and sign-in path
 */
function opensInRelyingPartyPopup(path) {
  const p = String(path || '');
  return POPUP_PATH_PREFIXES.some(function (prefix) {
    return p === prefix || p.indexOf(prefix + '/') === 0 ||
           p.indexOf(prefix + '?') === 0;
  });
}

app.use(function (req, res, next) {
  log.debug("Entering the security-headers middleware.");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', CONTENT_SECURITY_POLICY);
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', PERMISSIONS_POLICY);
  // ---------------------------------------------------------------------
  // NO RESPONSE LEAVES THIS SERVICE WITHOUT `frame-ancestors`, INCLUDING THE
  // ONES THIS SERVICE DID NOT WRITE.
  //
  // Setting the header above is not enough, and the gap is one nothing in this
  // repository could have shown: **Express's own 404 handler replaces the
  // Content-Security-Policy with `default-src 'none'`** on its way out.
  // `frame-ancestors` has no fallback from `default-src`, so every unrouted
  // path — every typo, every probe, and every error page a framework generates
  // — came back framable as far as CSP was concerned, protected only by the
  // obsolete X-Frame-Options. RFC 9700 section 4.14 names error pages
  // specifically, and this is why.
  //
  // So the header is re-checked at the moment it is flushed. The test is
  // deliberately "does it still carry the clause" rather than "is it still the
  // value I set": several routes here legitimately relax the policy, and
  // every one of them goes through contentSecurityPolicy(), which cannot drop
  // the framing clauses, or (mgmt-api/admin_api_docs.ts, a leaf) writes them
  // out itself — so a policy without them was set by something that is not
  // us, and the base policy is put back.
  //
  // Wrapping writeHead rather than adding a final 404 handler is deliberate
  // too. A handler would have to reproduce Express's body byte for byte:
  // `Cannot GET /path` is how this repository's own
  // tests/protocol/sts_metadata.js tells an unrouted path from an endpoint
  // legitimately answering 404, and a prettier 404 here would silently break
  // that distinction.
  // ---------------------------------------------------------------------
  const writeHead = res.writeHead;
  res.writeHead = function () {
    log.debug("Entering writeHead().");
    // Contributors run before the checks below, so a header they add is
    // kept and one those checks own is still put back here. bind() wraps
    // writeHead as well; prepare() runs once.
    ResponseHandler.prepare(req, res);
    const current = String(res.getHeader('Content-Security-Policy') || '');
    if (current.indexOf('frame-ancestors') < 0) {
      res.setHeader('Content-Security-Policy', CONTENT_SECURITY_POLICY);
      res.setHeader('X-Frame-Options', 'DENY');
    }
    // NOT A PAGE (`NOT_A_PAGE_POLICY` above): read after the line above, so
    // a policy just put back is narrowed too.
    const shown = String(res.getHeader('Content-Type') || '');
    if (String(res.getHeader('Content-Security-Policy') || '') ===
        CONTENT_SECURITY_POLICY && NOT_A_PAGE_TYPES.test(shown)) {
      res.setHeader('Content-Security-Policy', NOT_A_PAGE_POLICY);
    }
    // EVERY PAGE REPORTS A VIOLATION (#2164, ASVS 5.0.0 3.4.7), with the
    // same guarantee as `frame-ancestors` and for its reason: the base
    // policy, a route's relaxation through contentSecurityPolicy(), the OP
    // iframe's framedContentSecurityPolicy(), a policy written out by a leaf
    // and one put back above all pass through here, so the two directives and
    // `Reporting-Endpoints` are added HERE, once, rather than in each door.
    // To the realm's own path (`common/csp_reports.ts`), because a realm's
    // listener answers nothing else. A response that is not a page — the
    // type test above — runs nothing and reports nothing, so it is left as
    // it is; so is a policy that already names a report-uri.
    const policy = String(res.getHeader('Content-Security-Policy') || '');
    if (policy && policy.indexOf('report-uri') < 0 &&
        !NOT_A_PAGE_TYPES.test(shown)) {
      const cspReports = require('./csp_reports');
      const prefix = realms.prefixOf(req.realm);
      res.setHeader('Content-Security-Policy',
                    policy + '; ' + cspReports.directives(prefix));
      res.setHeader('Reporting-Endpoints',
                    cspReports.reportingEndpoints(prefix));
    }
    // A REFUSAL BY ONE OF THIS SERVICE'S OWN APIS SAYS WHERE A TOKEN FOR IT
    // COMES FROM (RFC 9728 section 5.1, #3716).
    if (res.getHeader('WWW-Authenticate')) {
      require('../oauth-oidc/own_resource_metadata').point(req, res);
    }
    // A SIGN-IN STEP'S ID LEAVES THE ADDRESS (#1454): `common/step_address.ts`.
    const location = res.getHeader('Location');
    if (typeof location === 'string' && location.indexOf('?') > 0) {
      const authn = require('../authn/authn');
      const stepAddress = require('./step_address');
      // SPNEGO's has no script to read a fragment (#1487).
      const spnego = stepAddress.spnegoStep(location);
      if (spnego) {
        res.append('Set-Cookie', stepAddress.stepCookie(spnego.id));
        res.setHeader('Location', spnego.location);
      } else {
        res.setHeader('Location', stepAddress.hide(location,
          authn.stepApplication));
      }
    }
    // `Pragma: no-cache` ON EVERY TOKEN-ENDPOINT ANSWER (#3682). RFC 6749
    // section 5.1 says MUST, beside `Cache-Control: no-store`, and RFC 8693
    // section 2.2 and the ID-JAG draft answer with that response, success
    // and error alike. It is added HERE, once, rather than in each grant and
    // each error helper, which is where it would be forgotten. Only the
    // token endpoint: every other response's headers are unchanged, which
    // the families' wire snapshots hold. `Pragma` is obsolete in HTTP/1.1
    // (RFC 9111 section 5.4) and costs nothing; a value a route set stands.
    if (!res.getHeader('Pragma') &&
        /\/oauth2\/token\/?$/.test(String(req.path || ''))) {
      res.setHeader('Pragma', 'no-cache');
    }
    // CROSS-ORIGIN ISOLATION (#2181), above: a value a route set stands.
    if (!res.getHeader('Cross-Origin-Resource-Policy')) {
      res.setHeader('Cross-Origin-Resource-Policy', 'same-site');
    }
    if (!res.getHeader('Cross-Origin-Opener-Policy') &&
        /^\s*text\/html/i.test(shown) && !opensInRelyingPartyPopup(req.path)) {
      res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    }
    const type = res.getHeader('Content-Type');
    if (typeof type === 'string' && CHARSET_TYPES.test(type) &&
        !/;\s*charset=/i.test(type)) {
      res.setHeader('Content-Type', type + '; charset=utf-8');
    }
    log.debug("Leaving writeHead().");
    return writeHead.apply(res, arguments);
  };
  log.debug("Leaving the security-headers middleware.");
  next();
});

// ---------------------------------------------------------------------------
// CORS: AN ALLOWLIST ON EVERY PATH (2026-09-13), DECIDED IN `common/cors.js`.
//
// This was `origin: '*'` everywhere, with `/oauth2/authorize` carved out in
// RFC 9700 mode. It is now the origins this service calls its own plus the
// ones applications list in `appCorsOrigin` — per client where a request
// names one, across the realm where it names none — and that module's header
// argues every part of it. This file only installs it, in two places:
//
//   * `cors.preflight()` HERE, for every OPTIONS request, and again as the
//     `app.options('*')` route `/admin/sts-metadata` lists (GNAP's discovery is
//     an OPTIONS request that must reach its route — see that module);
//   * `cors.response()` BELOW THE BODY PARSERS, for everything else, because a
//     `client_id` is usually in the body and nothing has read it up here.
//
// A preflight has no body, which is why it can be answered above them.
// ---------------------------------------------------------------------------
app.use(corsPolicy.preflight());

app.options('*', corsPolicy.preflight());

// ---------------------------------------------------------------------------
// BINARY BODIES FIRST, AND THE TEXT PARSER BELOW TAKES EVERYTHING ELSE.
//
// **THIS ORDER IS A FIX RATHER THAN A TIDY-UP (2026-09-05).** The text parser
// below claims EVERY content type — `type: () => true` — which is right for a
// service whose bodies are SOAP, form encodings, JSON and XML, and silently
// wrong for the one endpoint here whose body is neither text nor meant to be:
// `POST /KdcProxy`, MS-KKDCP's KDC-PROXY-MESSAGE, which is DER.
//
// What that cost was total and invisible: a DER body decoded as UTF-8 is
// CORRUPTED — every byte outside ASCII becomes U+FFFD and no length prefix
// survives — and it arrives at the handler as a `string`, so
// `prim.toBytes()` throws `expected bytes, got string` and the endpoint
// answers `400 the KDC-PROXY-MESSAGE does not decode`. **MS-KKDCP has
// therefore never worked**, while `/admin/sts-metadata` advertised it and
// `krb5_kdc.js` carried a complete and correct implementation behind it. No
// test drove it, which is how it survived: the Kerberos jobs in this suite talk
// to the KDC on raw TCP 88, where there is no body parser.
//
// `application/kerberos` is what MS-KKDCP section 2.1 specifies and what the
// endpoint answers with; `application/octet-stream` is beside it because a
// caller that sends the bytes without knowing the specific type should not be
// handed a corrupted body either. Anything else still reaches the text parser
// exactly as before, so no other endpoint in this service changes.
//
// **`application/ocsp-request` JOINED THEM ON 2026-09-11 AND IT IS THE SAME
// DEFECT A SECOND TIME.** The OCSP responder at `/pki/ocsp/{scope}/{ca}` takes
// a DER body, and without a row here it met the TEXT parser below — which
// takes EVERY content type. Two things went wrong at once and only the second
// is the one anybody would have predicted:
//
//   * **the request HUNG.** The handler read the body off the stream, and by
//     the time it ran the text parser had already drained it — so `end` never
//     fired again and nothing ever answered. Every POST to that endpoint
//     timed out with no error anywhere: `curl` reported `000`, the access log
//     recorded nothing, and the service went on answering everything else in
//     milliseconds.
//   * **and the bytes would have been CORRUPTED even once it answered**,
//     because the text parser decodes as UTF-8 and DER is not text. That is
//     the failure the Kerberos row above was added for, and the comment there
//     spells it out.
//
// The handler reads `req.body` now, like every other endpoint here.
// **`application/pkcs10` JOINED THEM ON 2026-09-13, FOR EST.** An EST body is
// base64 text rather than DER (RFC 8951), so the text parser would not corrupt
// it — but it would strip a byte-order mark and replace an invalid byte with
// U+FFFD before `est/est.ts` could refuse the body for containing one, which
// turns a malformed request into a different malformed request. Taken raw, the
// bytes EST checks are the bytes the client sent.
// **`application/x-pki-message` JOINED THEM THE SAME DAY, FOR SCEP.** A
// PKIOperation POST (RFC 8894 section 4.3) is a binary CMS SignedData, which
// is the OCSP case exactly: the text parser would drain the stream and decode
// DER as UTF-8, so `scep/scep.ts` would verify a signature over bytes the
// client never signed and refuse every correct request as badMessageCheck.
//
// **AND THE TWO DATASET UPLOAD PATHS ARE EXEMPT FROM BOTH (#215, 2026-09-24).**
// Both parsers read the WHOLE body into memory, capped at 5 MB — right for a
// SOAP envelope or a form, and wrong for the one thing here whose body is
// meant to be large: a risk dataset file, which is several hundred megabytes
// for a DB-IP city file. `POST /admin/risk/upload` (a multipart form) and
// `POST /admin-api/risk/upload` (the file as the body) read their own body
// as a STREAM, to disk, in `risk/risk_upload.ts` — and a handler that reads
// a stream the parser has already drained waits for ever (the OCSP hang
// above, exactly). So the exemption is here, and it is EXACT:
//
//   * **the method and the path, and nothing else** — `isStreamedUpload()`
//     below, read off `req.path` after the realm middleware has taken the
//     `/realm/<id>` prefix off, so a realm's upload is the same path. It
//     matches the way express will route: case-insensitively and with an
//     optional trailing slash, express's defaults, because a request the
//     exemption missed and the route caught would be a drained body at the
//     handler. The handler refuses one (STS-RISK-0031) rather than hang.
//   * **authentication still comes first.** Nothing about the exemption
//     reads a byte: the body is left in the socket for the route, and the
//     console's gate and the API's token gate run on the headers before the
//     route does. The two things the console gate would have read from the
//     BODY — the CSRF token and a realm administrator's reach — are checked
//     by the upload handler from the form's fields, before the file part is
//     written (the gate is told to leave the token to it by the same
//     predicate).
//   * **no other path changes.** A request that is not a POST to one of the
//     two is handed to the parsers exactly as before.
//
// The dispatch path needs no exemption: `request_pool.js` PIPES a body to
// its worker (`proxy()`), and the parsers run in the worker, where this
// exemption applies again.
const STREAMED_UPLOAD_PATH = /^\/admin(?:-api)?\/risk\/upload\/?$/i;

// Whether this request is one of the two uploads. A hot path — every request
// asks it, twice — so no Entering/Leaving pair. `baseUrl` as well as `path`,
// because the console's gate asks from inside `app.use('/admin', …)`, where
// express has taken the mount off `req.path`.
/**
 * Says whether a request is one of the two risk dataset uploads the body
 * parsers leave unread.
 *
 * @param req - the request
 * @returns true for a POST to `/admin/risk/upload` or `/admin-api/risk/upload`
 */
function isStreamedUpload(req) {
  return req.method === 'POST' &&
    STREAMED_UPLOAD_PATH.test(String(req.baseUrl || '') +
                              String(req.path || ''));
}

// A parser, skipped for the two uploads. See the block above.
function unlessStreamedUpload(parser) {
  log.debug("Entering unlessStreamedUpload().");
  log.debug("Leaving unlessStreamedUpload().");
  return function (req, res, next) {
    if (isStreamedUpload(req)) {
      next();
      return;
    }
    parser(req, res, next);
  };
}

// `common/csp_reports.ts`'s PATH, below a realm's prefix; a test holds the
// two equal.
const CSP_REPORT_PATH = '/web/csp-report';

// A CSP VIOLATION REPORT IS READ BEFORE THE PARSERS BELOW (#2164): their
// limit is 5 MB, and a report's is 16 KiB, decided with the per-address
// limit and the encoding before a byte is kept. `common/csp_reports.ts`'s
// intake() answers a refusal itself; on success the parsers find the body
// already read and leave it alone. Lazily, so this file's load order does not
// change. Hot path: every request asks. No Entering/Leaving pair — one would
// drown the log; intake() logs its own.
app.use(function cspReportIntake(req, res, next) {
  if (req.method !== 'POST' || req.path !== CSP_REPORT_PATH) {
    return next();
  }
  return require('./csp_reports').intake(req, res, next);
});

// A GATEWAY'S CHECK IS READ BEFORE THE PARSERS TOO (#3257): it is one binary
// message with a bound of its own. Hot path, as above.
app.use(function extAuthzIntake(req, res, next) {
  if (req.method !== 'POST' || req.path !== EXT_AUTHZ_PATH) {
    return next();
  }
  return require('../authzen/ext_authz').intake(req, res, next);
});

app.use(unlessStreamedUpload(bodyParser.raw({
  type: ['application/kerberos', 'application/octet-stream',
         'application/ocsp-request', 'application/pkcs10',
         'application/x-pki-message'],
  limit: '5mb'
})));

// Accept any content-type as raw text (SOAP arrives as text/xml or
// application/soap+xml). It runs AFTER the raw parser above, and body-parser
// leaves a body alone once one of them has taken it.
//
// **THE BYTES ARE KEPT BESIDE THE STRING (2026-09-12), FOR ONE READER: GNAP.**
// RFC 9635 section 7.3.1 makes a client sign a `Content-Digest` (RFC 9530) of
// the request content, and section 7.3.3's detached JWS signs a SHA-256 of it —
// both over the BYTES ON THE WIRE. `req.body` is those bytes decoded as UTF-8,
// and a decode is not reversible in general: body-parser strips a byte-order
// mark and turns an invalid sequence into U+FFFD, so re-encoding the string
// would compare a digest over something the client never sent, and a correct
// client would be refused for it.
//
// `verify` is body-parser's hook for exactly this — it is called with the
// buffer BEFORE the decode (body-parser 2.x, lib/read.js) — and it only
// ASSIGNS, so it cannot refuse a body and cannot change what any other endpoint
// here sees. One caveat is inherent rather than fixable here: with a
// `Content-Encoding` the stream is inflated first, so the buffer is the decoded
// content, which is also what RFC 9530's `Content-Digest` is defined over.
app.use(unlessStreamedUpload(bodyParser.text({
  type: function () {
    log.debug("Entering type().");
    log.debug("Leaving type().");
    return true;
  },
  limit: '5mb',
  verify: function (req, res, buffer) {
    log.debug("Entering verify().");
    req.rawBody = buffer;
    log.debug("Leaving verify().");
  }
})));

// The CORS decision for every request that is not OPTIONS, now that a body has
// been read. See `common/cors.js`; it refuses nothing, it decides a header.
app.use(corsPolicy.response());

// ---------------------------------------------------------------------------
// A BODY THE PARSERS REFUSED, WRITTEN DOWN — AND, ON A JSON API, ANSWERED.
//
// A body too large, in a charset or content encoding body-parser does not
// read, or cut off before its Content-Length arrived is refused by the parser
// with `next(err)`, and Express's final handler answers it. That refusal
// reaches NO RECORD: the call log below is registered after the parsers (it has
// to be — see its own comment), so an error raised here skips it along with
// every other ordinary middleware, and a 413 or a 415 left no audit row at all.
//
// So this one error middleware writes the failure row itself, with the code for
// the condition, and it cannot throw, because audit.failure() cannot. The
// target is the PATH only: a query string on this service carries codes and
// hints the audit log redacts.
//
// **AND ON A JSON API IT ANSWERS, IN THAT API'S OWN ERROR SHAPE (2026-11-16).**
// Handed on, a 413, a 415 or a 400 reached Express's final handler, which
// answers with an HTML page: on `/admin-api`, `/xacml/pep/*` or `/scim/v2` a
// body no client of the API reads and no model of it declares (the fuzzing of
// the PEP control plane, PR #1858). `common/surface_refusals.ts` knows each
// API's shape from the path and argues the list; any other path, and any
// error of 500 or more, is handed on exactly as before, so a page and an
// unrouted path answer as they did. The code is marked on the response and
// written on the row; it is never in the body.
// ---------------------------------------------------------------------------
const surfaceRefusals = new SurfaceRefusals({ log: helpers.log });

// The sentence for a body the parsers refused, by body-parser's `type`.
const BODY_REFUSALS = {
  'entity.too.large': 'The request body is larger than the 5 MB this ' +
    'service reads.',
  'charset.unsupported': 'The request body is in a character set this ' +
    'service does not read. Send it as UTF-8.',
  'encoding.unsupported': 'The request body is in a content encoding this ' +
    'service does not read. Send it as identity, gzip, deflate or br.',
  'request.aborted': 'The request body ended before it was complete.',
  'request.size.invalid': 'The request body did not match its ' +
    'Content-Length.'
};

app.use(function (err, req, res, next) {
  // The request's unit of work is rolled back when its answer goes (ASVS
  // 5.0.0 2.3.3, #1590 P1), whatever status this handler answers with.
  clusterBarrier.noteFailure(res, err);
  // A gateway's check has a reader and a fault answer of its own (#3257).
  if (req.method === 'POST' && req.path === EXT_AUTHZ_PATH) {
    return next(err);
  }
  // Plug-ins registered for `parser` run first. The function below is the
  // built-in: the same audit row, the same mark, and the same JSON answer
  // on a 4xx of a published API. Anything it declines is still next(err).
  if (ResponseHandler.offer('parser', err, req, res, function () {
    const type = String((err && err.type) || '');
    let code = 'STS-HTTP-0014';
    switch (type) {
      case 'entity.too.large':
        code = 'STS-HTTP-0004';
        break;
      case 'charset.unsupported':
      case 'encoding.unsupported':
        code = 'STS-HTTP-0012';
        break;
      case 'request.aborted':
      case 'request.size.invalid':
        code = 'STS-HTTP-0013';
        break;
    }
    audit.failure(code, {
      protocol: 'HTTP', channel: 'http',
      target: audit.redactedPath(String(req.originalUrl || req.url || '')
        .split('?')[0]),
      summary: 'The request body of ' + req.method + ' was refused before ' +
               'any endpoint saw it (' + (type || 'unclassified') +
               ', HTTP ' +
               ((err && (err.status || err.statusCode)) || 500) + ').',
      outcome: (err && (err.status || err.statusCode) >= 500) ? 'error' :
                'refused'
    });
    const status = Number((err && (err.status || err.statusCode)) || 500);
    errorCodes.mark(res, code);
    if (status >= HttpStatus.BAD_REQUEST &&
        status < HttpStatus.INTERNAL_SERVER_ERROR &&
        surfaceRefusals.answer(req, res, status,
                               Object.prototype.hasOwnProperty.call(
                                 BODY_REFUSALS, type) ? BODY_REFUSALS[type] :
                                 'The request body could not be read.',
                               { part: 'body' })) {
      return true;
    }
    return false;
  })) {
    return;
  }
  next(err);
});

// ---------------------------------------------------------------------------
// Record every call into every endpoint: the path, the request (headers and
// body), the response (headers, body and status), and how long it took.
//
// Registered AFTER the body parser on purpose: before that runs req.body is
// undefined, and every request would be recorded as empty.
//
// res.send / res.json / res.end are wrapped rather than hooked on 'finish',
// because by the time the response has been flushed the body is gone. Two
// entries are written per call — one when the request arrives, one when the
// answer goes out — so a request that never gets answered is still visible.
// ---------------------------------------------------------------------------
app.use(function (req, res, next) {
  log.debug("Entering the call-log middleware.");
  const started = Date.now();
  // A capability in the path (#571's `/authn-api` ids) is not logged, and
  // in product nor is a credential in its query (#2403, `loggedPath()`).
  const request = {
    path: audit.loggedPath(String(req.originalUrl || '')),
    method: req.method,
    // And the capabilities in its query (#574): the pending sign-in, the
    // step, the wallet's transaction; in product the credentials too.
    query: audit.loggedQuery(req.query),
    headers: headersOf(req.headers),
    body: bodyOf(req.body)
  };
  log.debug({ request: request },
            'Request: ' + req.method + ' ' + request.path);

  let responseBody = '';
  const send = res.send;
  const json = res.json;
  const end = res.end;
  res.send = function (body) {
    log.debug("Entering send().");
    responseBody = bodyOf(body);
    log.debug("Leaving send().");
    return send.apply(res, arguments);
  };
  res.json = function (body) {
    log.debug("Entering json().");
    responseBody = bodyOf(body);
    log.debug("Leaving json().");
    return json.apply(res, arguments);
  };
  // ---------------------------------------------------------------------
  // THE CALL IS RECORDED WHEN THE ANSWER IS HANDED OVER, NOT WHEN IT HAS GONE
  // (2026-09-14, #46). It was recorded from `finish`, and with a cluster that
  // is too late in one precise way: the barrier holds a writing response until
  // its writes have committed (cluster/cluster_barrier.js, rule 2), and a row
  // recorded after the response left was never one of them. A refused
  // `POST /healthcheck` on node A answered 404 and its audit row was committed
  // a moment later — after the client had already asked node B for the audit
  // log, which did not list it (the `admin_api` job, in the suite's `cluster`
  // mode). Recorded here, in `end()`, the row is in the journal when the
  // barrier decides, so a request that wrote anyway carries its row in the
  // commit it was already waiting for, and a REFUSAL — the row somebody opens
  // the audit log to find — is held for its row's commit even when it wrote
  // nothing else. What the barrier does with it is argued there.
  //
  // Everything the old comment said about the timing still holds: the status
  // is set before `end()`, `req.route` holds the matched pattern, and the
  // elapsed time is taken here. `finish` records a call that somehow reached
  // it without `end()` passing through here, and logs the response as before.
  // ---------------------------------------------------------------------
  let recorded = false;
  // INDEPENDENT OF THE REQUEST'S UNIT OF WORK (#1590 P1): the call's row
  // and its count are facts about an attempt, and a request that fails is
  // rolled back without taking them with it.
  const recordTheCall = realms.bind(req.realm, function () {
    return writeScope.independent(recordTheCallNow);
  });
  const recordTheCallNow = function () {
    // Counted when the answer goes out rather than at the top of the
    // middleware because the two things worth counting — the status code and
    // how long it took — do not exist before. `req.route` is set by Express
    // when it dispatches into a route, so by now it holds the PATTERN that
    // matched ("/oauth2/register/:client_id") rather than the URL that was
    // requested; the metrics table is keyed on it so that one row means one
    // endpoint instead of one row per client id. A request that matched
    // nothing has no pattern, which is what `matched` records: those are 404s,
    // and they are the ones the table's cap collapses when a scanner starts
    // inventing paths.
    log.debug("Entering recordTheCallNow().");
    if (recorded) {
      log.debug("Leaving recordTheCallNow(). Already recorded.");
      return null;
    }
    recorded = true;
    const matchedPath = (req.route && req.route.path) || '';
    stats.recordCall({
      method: req.method,
      path: matchedPath ||
            audit.redactedPath(String(req.originalUrl || '/').split('?')[0]),
      matched: !!matchedPath,
      status: res.statusCode,
      durationMs: Date.now() - started
    });
    // The same event, as one ROW rather than as a number that went up. `req`
    // is live, which is what lets audit.js resolve the signed-in user without
    // that having to be threaded through every handler.
    //
    // Nothing out of the request or response BODY is recorded, deliberately:
    // those carry passwords, bearer tokens and assertions on this service, and
    // the debug log above is where a person who wants them looks. The one field
    // read out of an admin body is `action`, by name — see audit.js.
    log.debug("Leaving recordTheCallNow().");
    return audit.recordHttp(req, res, {
      route: matchedPath,
      matched: !!matchedPath,
      durationMs: Date.now() - started
    });
  };

  // A RESPONSE WHOSE COMMIT FAILED IS RECORDED AGAIN, AS WHAT WAS SENT (#351).
  // The row above is written before the barrier decides, with the handler's
  // status; when the commit then fails the client is answered 503 instead
  // (cluster/cluster_barrier.js, rule 2), and this second row — the 503 and
  // STS-STORE-0066 — is the one an operator needs beside it.
  clusterBarrier.onCommitRefused(res, realms.bind(req.realm, function () {
    const matchedPath = (req.route && req.route.path) || '';
    audit.recordHttp(req, res, {
      route: matchedPath,
      matched: !!matchedPath,
      durationMs: Date.now() - started
    });
  }));

  res.end = function (chunk) {
    log.debug("Entering end().");
    if (!responseBody && chunk) {
      responseBody = bodyOf(Buffer.isBuffer(chunk) ?
                            chunk.toString('utf8') : chunk);
    }
    if (!recorded) {
      clusterBarrier.callLogStarts(res);
      const row = recordTheCall();
      clusterBarrier.callLogRecorded(res, !!(row && row.errorCode));
    }
    log.debug("Leaving end().");
    return end.apply(res, arguments);
  };

  // ---------------------------------------------------------------------
  // THE REALM IS RE-ENTERED, EXPLICITLY, AND IT IS NOT BELT AND BRACES.
  //
  // A `finish` listener runs in the async context of whatever EMITTED the
  // event — not the one it was added in. The realm middleware's
  // AsyncLocalStorage therefore may or may not still be entered by the time
  // it fires, depending on whether the response was flushed synchronously or
  // from a socket write callback, and a row recorded there would land in
  // whichever realm the process happened to be in. `recordTheCall` is bound
  // to `req.realm` for that reason, and so is `end()`'s call of it: a handler
  // may answer from a callback outside the realm's context too.
  // ---------------------------------------------------------------------
  res.on('finish', realms.bind(req.realm, function () {
    recordTheCall();
    log.debug({ response: { path: request.path,
                            method: req.method,
                            status: res.statusCode,
                            durationMs: Date.now() - started,
                            headers: headersOf(res.getHeaders()),
                            body: responseBody } },
              'Response: ' + res.statusCode + ' ' + req.method + ' ' +
              request.path +
              ' in ' + (Date.now() - started) + 'ms');
  }));
  log.debug("Leaving the call-log middleware. The call will be recorded " +
            "when the answer is handed over.");
  next();
});

// ---------------------------------------------------------------------------
// THE VALIDATION GUARD, AND WHY IT IS HERE RATHER THAN THREE MIDDLEWARES UP.
//
// It refuses the two things no caller of any protocol this service speaks ever
// sends: a parameter NAMED `__proto__`/`constructor`/`prototype`, and a control
// character in a query-string value. Everything else about input validation is
// per endpoint and lives in the schema that endpoint declares —
// `common/validation.js` argues the split, and in particular argues why a
// REPEATED parameter is deliberately NOT refused here.
//
// **AFTER THE CALL LOG ON PURPOSE.** A refusal is exactly the request an
// operator wants to find afterwards, and the middleware above is what puts a
// request in `/admin/audit`. Registered ahead of it, every refusal this makes
// would be invisible — which is the same argument `common/websecurity.ts` makes
// about a rate-limit lockout nobody can see being a support call with no
// evidence in it.
//
// It is BELOW the security-headers middleware too, so a refusal still carries
// the CSP and `X-Content-Type-Options` every other response does.
// ---------------------------------------------------------------------------
app.use(validation.guard());

// ---------------------------------------------------------------------------
// A SAML OR WS-FEDERATION PARAMETER GIVEN MORE THAN ONCE, ON A PATH NO DOOR
// JUDGES (#3077, ASVS 5.0.0 15.3.7). In product, every path under `/saml2`,
// `/saml11` and `/wsfed` refuses a parameter repeated in the query, in a form
// body, or in both (STS-CORE-0173); the doors that answer in a protocol's own
// shape declare themselves and are stepped round. `common/protocol_repeats.ts`
// argues it.
//
// **HERE, AND NOT AT ITS PRE-#3041 PLACE ABOVE THE POOL**: there it ran in a
// front process that had read no body, which is how it missed every repeat
// inside a POST. Below the pool it runs in the process that answers; below the
// body parsers it reads the body; below the call log its refusal is recorded;
// above every route, which is the only place a middleware can cover them.
// ---------------------------------------------------------------------------
app.use(require('./protocol_repeats').middleware());

// ---------------------------------------------------------------------------
// A PERSON CREATED IN A SERVICE DEPLOYED AS CELLS (#98 D1): the console's
// new-user form and `POST /admin-api/users/create` claim the login name in the
// global routing index before anything is created, and a creation naming a
// home cell other than this one is relayed there. Here, below the body
// parsers and above every route, because both doors' handlers are
// synchronous past this point. SCIM claims in its own ingress. A no-op in
// single-cell mode. `common/cell_placement.ts` argues it.
// ---------------------------------------------------------------------------
app.use(require('./cell_placement').creationClaim());

// WHETHER THE PEOPLE BEHIND AN AGENT STAND, asked of their home cells (#3259)
// before a door reads them: the directory's reads are synchronous. Below the
// body parsers, whose names it reads, and above every door. A no-op in a
// service of one cell. `common/cell_people.ts` argues it.
app.use(require('./cell_people').middleware());

// ---------------------------------------------------------------------------
// THE REVOCATION STATUS OF A PRESENTED CLIENT CERTIFICATE (2026-09-12).
//
// The doors on this port that accept a certificate — `mtls.peerVerified()`,
// SCIM's client-certificate scheme and RFC 8705 client authentication — are
// synchronous, and a certificate from a foreign authority may need its CRL
// fetched. So the verdict is computed ONCE here, before any route, onto
// `req.certificateRevocation`, and those doors read it. **It refuses nothing
// itself**: a request that reaches no door reading it is unaffected, which is
// what keeps the refusal at the point the certificate is USED.
//
// **BELOW `requestPool.middleware()` ON PURPOSE**, so a dispatched request is
// checked in the worker that evaluates its certificate, where the register is
// visible because it is a `pki:` row every process holds. A plain-HTTP request
// and one that presented nothing pass straight through.
//
// The module is required LAZILY: it requires `common/pki.js`, and this file is
// at position 2 of the require order, above everything that module is built
// on. By the time a request arrives every one of those is loaded.
// `common/revocation_status.js` argues the rest.
// ---------------------------------------------------------------------------
app.use(function (req, res, next) {
  const socket = req.socket;
  if (!socket || typeof socket.getPeerCertificate !== 'function') {
    next();
    return;
  }
  require('./revocation_status').annotateRequest(req).then(function () {
    next();
  }, function (e) {
    // `annotateRequest()` never rejects; a rejection here is a defect in it,
    // and a request must not hang for one. Nothing was annotated, which every
    // door reads as "not consulted".
    log.warn('app: the revocation annotation rejected and was skipped: ' +
             e.message);
    next();
  });
});

app.get('/healthcheck', function (req, res) {
  log.debug("Entering the healthcheck endpoint.");
  res.status(HttpStatus.OK).json({ message: 'Success' });
  log.debug("Leaving the healthcheck endpoint.");
});

// The app, with its members hung off it. One `Object.assign` rather than an
// assignment followed by four more (#50, 2026-09-16): the same object either
// way, and the type checker accepts only this form.
/**
 * The express application, with the security headers, realm entry, CORS, body
 * parsers and call log installed before any route is registered.
 *
 * Every route is registered against it; middleware applies only to routes added
 * after it.
 */
module.exports = Object.assign(app, {
  // The policy builder, for the routes that relax it. Exported off the app
  // object rather than as a second module because every one of them already
  // requires this file — and because a relaxation belongs beside the policy
  // it relaxes, where the next reader will find both.
  contentSecurityPolicy: contentSecurityPolicy,
  opensInRelyingPartyPopup: opensInRelyingPartyPopup,
  framedContentSecurityPolicy: framedContentSecurityPolicy,
  CONTENT_SECURITY_POLICY: CONTENT_SECURITY_POLICY,
  // For the one page that builds URLs in a script and therefore cannot have
  // its markup rewritten. See the comment on res.send above.
  withRealmLinks: withRealmLinks,
  // For tests/front_process_realm_arrival.js, which drives it beside the
  // request pool's second ask; nothing in the service calls it off the
  // export.
  enterRealm: enterRealm,
  // The two dataset uploads the body parsers leave alone (#215): the
  // console's gate asks it too, to leave the CSRF token — which is in the
  // unread body — to the upload handler.
  isStreamedUpload: isStreamedUpload
});
