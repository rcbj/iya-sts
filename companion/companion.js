#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/companion.js
//
// ===========================================================================
// iya-sts-companion — THE CLICK-THROUGH DEMONSTRATIONS, OUTSIDE THE SERVICE
// (#594, phase 3 of #591).
//
// rcbj's decision 1 on #591: the demonstrations a PERSON clicks through —
// and the embedded debugger points a person at — move into a
// development-only companion container, like the test peer (#586) but for
// people rather than jobs, and the service ships none of them.
// `companion/CLAUDE.md` argues the design; this file is the shell every
// demonstration is mounted on:
//
//   GET  /                 the start page: every demonstration's links
//   GET  /companion.css    the one stylesheet
//   GET  /healthz          JSON: up, and whether the service answered
//   /social, /social/*     a dummy of each named social provider (#1689)
//   /pep-app, /pep-app/*   the application the remote XACML PEP protects as
//                          a reverse proxy (#1760), echoing what reached it
//   /agent-lab/...         agents, a gateway and tools (#3028)
//   ...                    each demonstration's own routes (`DEMOS`)
//
// **A DEMONSTRATION IS A MODULE WITH `describe()` AND `mount(router)`.** The
// OpenID4VC issuer and verifier are the first (`demo_oid4vc.js`); the
// Kerberos and SPNEGO demonstration (#595, `demo_kerberos.js`) is the
// second, and the one with a socket of its own — the protected TCP service —
// which a demonstration's optional `listen()` starts, called from `listen()`
// here once the pages listen, as the service starts its own sockets: a bind
// can fail, and a require must not.
//
// **SESSIONS.** A browser gets one cookie, `companion_sid` (HttpOnly,
// SameSite=Lax), naming a session in memory: its CSRF token and what it
// started. The store is bounded (`MAX_SESSIONS`, the oldest evicted on an
// insert) and a session past `SESSION_TTL_MS` is never answered — checked
// where it is read, so nothing here runs on a timer.
//
// **EVERY POST IS BOUND**: its form's `csrf` must be the session's token,
// and an `Origin` it carries must be the companion's own. A POST under
// `/social` is the exception, dispatched before that check: the service,
// not a browser, posts the token request, Steam's check and Bluesky's
// push, and it carries no session cookie. `companion/CLAUDE.md` argues it.
// `/pep-app` (#1760) is dispatched before the SESSION as well: the remote
// PEP, not a browser, sends those requests, and the application echoes
// every header it received, so a session cookie set on its answers would
// be one more header for the protocol job to explain. `/agent-lab` (#3028)
// is dispatched there too: jobs, agents and gateways call it, not browsers.
// ===========================================================================

const http = require("http");
const nodeCrypto = require("crypto");
const util = require("./companion_util.js");
const { StsClient } = require("./sts_client.js");
const { Oid4vcDemo } = require("./demo_oid4vc.js");
const { KerberosDemo } = require("./demo_kerberos.js");
const { SocialIdps } = require("./social_idps.js");
const pepApp = require("./pep_app.js");
const agentLab = require("./agent_lab.js");
const { Payroll } = require("./payroll.js");
// Not common/http_status: this file also runs where only that module's
// .ts exists (a checkout on the host or a CI runner, /repo inside a
// container, or an image built from its own directory alone), and node
// cannot load it there. The values are that class's.
const HttpStatus = { OK: 200 };

const log = util.logger("iya-sts-companion");

const CompanionProperties = require("./properties");
const MAX_SESSIONS = CompanionProperties.MAX_SESSIONS;
const SESSION_TTL_MS = CompanionProperties.SESSION_TTL_MS;
const COOKIE = "companion_sid";

/**
 * The configuration, from the environment.
 *
 * @param {object} env - the environment
 * @returns {object} the settings
 */
function settingsFrom(env) {
  log.debug("Entering settingsFrom().");
  const port = Number(env.COMPANION_PORT || 9700);
  const stsPublicUrl = String(env.COMPANION_STS_PUBLIC_URL ||
                              env.COMPANION_STS_URL ||
                              "https://localhost:8081");
  const out = {
    port: port,
    publicUrl: util.stripTrailingSlashes(env.COMPANION_PUBLIC_URL ||
      ("http://localhost:" + port)),
    stsUrl: String(env.COMPANION_STS_URL || stsPublicUrl),
    stsPublicUrl: stsPublicUrl,
    caFile: String(env.COMPANION_STS_CA_FILE || ""),
    insecure: String(env.COMPANION_STS_TLS_INSECURE || "") === "true",
    clientId: String(env.COMPANION_CLIENT_ID || ""),
    clientSecret: String(env.COMPANION_CLIENT_SECRET || ""),
    bootstrapSecret: String(env.COMPANION_BOOTSTRAP_SECRET || ""),
    walletUrl: String(env.COMPANION_WALLET_URL || ""),
    // #2441: the payroll application's client, which an operator registers
    // with /payroll/callback as its redirect URI ("payroll" by default).
    payrollClientId: String(env.COMPANION_PAYROLL_CLIENT_ID || "payroll"),
    // #595: the Kerberos demonstration's principal ('' is HTTP/<the public
    // URL's host>), its TCP socket ('off' for none) and where its keytab is
    // written ('' is a fresh directory under the system's temporary one).
    krb5Spn: String(env.COMPANION_KRB5_SPN || ""),
    krb5ServicePort: String(env.COMPANION_KRB5_SERVICE_PORT || "") === "off"
      ? null : Number(env.COMPANION_KRB5_SERVICE_PORT || 8888),
    krb5KeytabDir: String(env.COMPANION_KRB5_KEYTAB_DIR || ""),
    // #3028: the gateways the lab's agents may dial besides the companion
    // itself, origins separated by commas.
    agentOrigins: String(env.COMPANION_AGENT_ORIGINS || "").split(",")
      .map(function (one) {
        return one.trim();
      }).filter(Boolean)
  };
  log.debug("Leaving settingsFrom().");
  return out;
}

/**
 * The bounded session store.
 */
class Sessions {
  constructor() {
    log.debug("Entering Sessions.constructor().");
    this.map = new Map();
    log.debug("Leaving Sessions.constructor().");
  }

  /**
   * The session a request's cookie names, or a new one.
   *
   * @param {object} req - the request
   * @returns {object} `{ session, fresh }`
   */
  of(req) {
    log.debug("Entering Sessions.of().");
    const sid = util.cookiesOf(req)[COOKIE] || "";
    const found = sid ? this.map.get(sid) : null;
    if (found && found.expires > Date.now()) {
      log.debug("Leaving Sessions.of(). Known.");
      return { session: found, fresh: false };
    }
    if (found) {
      this.map.delete(sid);
    }
    while (this.map.size >= MAX_SESSIONS) {
      this.map.delete(this.map.keys().next().value);
    }
    const session = { id: nodeCrypto.randomBytes(24).toString("base64url"),
                      csrf: nodeCrypto.randomBytes(24).toString("base64url"),
                      expires: Date.now() + SESSION_TTL_MS,
                      verifications: [] };
    this.map.set(session.id, session);
    log.debug("Leaving Sessions.of(). New.");
    return { session: session, fresh: true };
  }
}

/**
 * The companion: its settings, its demonstrations and its listener.
 */
class Companion {
  /**
   * @param {object} settings - `settingsFrom()`'s answer
   * @param {object} [deps] - `sts`, a stand-in for the service's client;
   *   `gss`, a stand-in for the Kerberos acceptor; `payrollIdentity`, a
   *   stand-in for payroll's ID Token verifier
   */
  constructor(settings, deps) {
    log.debug("Entering Companion.constructor().");
    this.settings = settings;
    this.sessions = new Sessions();
    this.routes = { GET: new Map(), POST: new Map() };
    const oid4vc = new Oid4vcDemo({ sessions: this.sessions,
                                    publicUrl: settings.publicUrl,
                                    walletUrl: settings.walletUrl,
                                    sts: null });
    this.sts = (deps && deps.sts) || new StsClient({
      stsUrl: settings.stsUrl, stsPublicUrl: settings.stsPublicUrl,
      caFile: settings.caFile, insecure: settings.insecure,
      clientId: settings.clientId, clientSecret: settings.clientSecret,
      bootstrapSecret: settings.bootstrapSecret,
      redirectUris: [oid4vc.completionUrl()] });
    oid4vc.sts = this.sts;
    const kerberos = new KerberosDemo({
      sts: this.sts, publicUrl: settings.publicUrl, spn: settings.krb5Spn,
      servicePort: settings.krb5ServicePort === undefined
        ? null : settings.krb5ServicePort,
      keytabDir: settings.krb5KeytabDir, gss: deps && deps.gss });
    const social = new SocialIdps({ publicUrl: settings.publicUrl });
    this.social = social;
    // #1760: the remote PEP's upstream application, dispatched by prefix.
    // It dials only the service's two configured origins, and never with
    // verification off: `insecure` is the demonstrations' switch, not its.
    this.pepApp = new pepApp.PepApp({ caFile: settings.caFile,
                                      origins: [settings.stsUrl,
                                                settings.stsPublicUrl] });
    // #2441: an application people sign in to, for the passkey
    // demonstrations. It verifies the ID Token as /pep-app does, so it
    // dials only the same two origins.
    const payroll = new Payroll({ sts: this.sts,
                                  publicUrl: settings.publicUrl,
                                  clientId: settings.payrollClientId,
                                  caFile: settings.caFile,
                                  origins: [settings.stsUrl,
                                            settings.stsPublicUrl],
                                  identity: deps && deps.payrollIdentity });
    // #3028: dials the same two origins, for a realm `_setup` names.
    this.agentLab = new agentLab.AgentLab({ caFile: settings.caFile,
                                            origins: [settings.stsUrl,
                                              settings.stsPublicUrl],
                                            publicUrl: settings.publicUrl,
                                            agentOrigins: [
                                              settings.publicUrl].concat(
                                              settings.agentOrigins || [])
                                          });
    // THE DEMONSTRATIONS. oid4vc stays first: /healthz's demos[0] is it.
    this.demos = [oid4vc, kerberos, social, this.pepApp, payroll,
                  this.agentLab];
    const router = {
      get: (path, handler) => {
        this.routes.GET.set(path, handler);
      },
      post: (path, handler) => {
        this.routes.POST.set(path, handler);
      }
    };
    this.demos.forEach(function (demo) {
      demo.mount(router);
    });
    log.debug("Leaving Companion.constructor().");
  }

  /**
   * The start page.
   *
   * @param {object} res - the response
   */
  index(res) {
    log.debug("Entering Companion.index().");
    const cards = this.demos.map(function (demo) {
      const d = demo.describe();
      return "<div class=\"card\" id=\"demo-" + util.esc(d.id) + "\"><h2>" +
        util.esc(d.title) + "</h2><ul>" + d.links.map(function (link) {
          return "<li><a href=\"" + util.esc(link.href) + "\">" +
                 util.esc(link.text) + "</a></li>";
        }).join("") + "</ul></div>";
    }).join("");
    util.sendHtml(res, 200, util.page("iya-sts companion",
      "<div class=\"card\"><h1>iya-sts companion</h1><p class=\"sub\">" +
      "Demonstrations of <code>" + util.esc(this.sts.publicBase) +
      "</code>, played by a separate party.</p></div>" + cards));
    log.debug("Leaving Companion.index().");
  }

  /**
   * Whether a POST is bound to its session: the form's token, and the
   * Origin when one is sent.
   *
   * @param {object} req - the request
   * @param {object} ctx - its context, the form read
   * @returns {string} '' when bound, else why not
   */
  unbound(req, ctx) {
    log.debug("Entering Companion.unbound().");
    const origin = String(req.headers.origin || "");
    if (origin && origin !== new URL(this.settings.publicUrl).origin) {
      log.debug("Leaving Companion.unbound(). Origin.");
      return "This form was sent from another site (" + origin + ").";
    }
    const presented = Buffer.from(String((ctx.form || {}).csrf || ""));
    const expected = Buffer.from(ctx.session.csrf);
    if (ctx.fresh || presented.length !== expected.length ||
        !nodeCrypto.timingSafeEqual(presented, expected)) {
      log.debug("Leaving Companion.unbound(). Token.");
      return "This form is not this browser's. Load the page again.";
    }
    log.debug("Leaving Companion.unbound(). Bound.");
    return "";
  }

  /**
   * Answers one request.
   *
   * @param {object} req - the request
   * @param {object} res - the response
   */
  async handle(req, res) {
    log.debug("Entering Companion.handle(). " + req.method + " " +
              util.stripQuery(req.url));
    const url = new URL(req.url, "http://companion.invalid");
    // #1760: by the RAW path, before the session, so a dot segment the
    // proxy forwarded reaches the echo as it was sent.
    if (pepApp.owns(req.url) || agentLab.owns(req.url)) {
      const lab = agentLab.owns(req.url);
      const app = lab ? "agent-lab" : "pep-app";
      try {
        await (lab ? this.agentLab : this.pepApp).handle(req, res);
      } catch (e) {
        log.debug("Caught in Companion.handle(): " + ((e && e.message) || e));
        log.error("companion: " + app + " " + req.method + " " +
                  pepApp.rawPathOf(req.url) + " failed: " +
                  ((e && e.stack) || e));
        if (!res.headersSent) {
          // Fixed: the error and its stack are in the line above, and an
          // answer carries nothing an exception said (CodeQL
          // js/stack-trace-exposure).
          util.sendJson(res, 500, { app: app,
                                    error: "the application failed; the " +
                                           "companion's log says why" });
        }
      }
      log.debug("Leaving Companion.handle(). " + app + ".");
      return;
    }
    const found = this.sessions.of(req);
    if (found.fresh) {
      res.setHeader("Set-Cookie", COOKIE + "=" + found.session.id +
                    "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" +
                    Math.floor(SESSION_TTL_MS / 1000) +
                    (this.settings.publicUrl.indexOf("https:") === 0
                      ? "; Secure" : ""));
    }
    const ctx = { query: url.searchParams, session: found.session,
                  fresh: found.fresh, form: null };
    try {
      if (req.method === "GET" && url.pathname === "/") {
        this.index(res);
      } else if (req.method === "GET" && url.pathname === "/companion.css") {
        res.writeHead(HttpStatus.OK, { "Content-Type":
                      "text/css; charset=utf-8",
                             "Cache-Control": "max-age=300" });
        res.end(util.CSS);
      } else if (req.method === "GET" && url.pathname === "/healthz") {
        util.sendJson(res, 200, { ok: true, sts: this.sts.publicBase,
                                  demos: this.demos.map(function (d) {
                                    return d.describe().id;
                                  }) });
      } else if (url.pathname === "/social" ||
                 url.pathname.indexOf("/social/") === 0) {
        // Before the CSRF check. The service posts here with no cookie.
        await this.social.handle(req, res);
      } else if (this.routes[req.method] &&
                 this.routes[req.method].has(url.pathname)) {
        if (req.method === "POST") {
          ctx.form = util.formOf(await util.readBody(req));
          const why = this.unbound(req, ctx);
          if (why) {
            util.sendError(res, 403, "Refused", why);
            log.debug("Leaving Companion.handle(). Unbound.");
            return;
          }
        }
        await this.routes[req.method].get(url.pathname)(req, res, ctx);
      } else {
        util.sendError(res, 404, "Not here", "The companion has no page at " +
                       url.pathname + ".");
      }
    } catch (e) {
      log.debug("Caught in Companion.handle(): " + ((e && e.message) || e));
      log.error("companion: " + req.method + " " + url.pathname +
                " failed: " + ((e && e.stack) || e));
      if (!res.headersSent) {
        util.sendError(res, 502, "The service did not answer",
                       String((e && e.message) || e));
      }
    }
    log.debug("Leaving Companion.handle().");
  }

  /**
   * Starts the listener, then every demonstration's own sockets.
   *
   * @returns {Promise<object>} the http server, listening; `sockets` on it
   *   holds what the demonstrations started
   */
  listen() {
    log.debug("Entering Companion.listen().");
    const server = http.createServer((req, res) => {
      this.handle(req, res);
    });
    log.debug("Leaving Companion.listen().");
    return new Promise((resolve, reject) => {
      server.on("error", reject);
      server.listen(this.settings.port, () => {
        log.info("companion: listening on " + server.address().port +
                 " as " + this.settings.publicUrl + ", in front of " +
                 this.sts.publicBase);
        resolve(server);
      });
    }).then((server) => {
      // A demonstration's socket: a failed bind is the demonstration's to
      // record and show, never the companion's to die of.
      return Promise.all(this.demos.map(function (demo) {
        return typeof demo.listen === "function" ? demo.listen() : null;
      })).then(function (sockets) {
        server.sockets = sockets.filter(Boolean);
        server.on("close", function () {
          server.sockets.forEach(function (one) {
            one.close();
          });
        });
        return server;
      });
    });
  }
}

module.exports = { Companion: Companion, Sessions: Sessions,
                   settingsFrom: settingsFrom };

if (require.main === module) {
  new Companion(settingsFrom(process.env)).listen().catch(function (e) {
    log.debug("Caught in the companion's start: " + ((e && e.message) || e));
    log.error("companion: could not listen: " + ((e && e.message) || e));
    process.exitCode = 1;
  });
}
