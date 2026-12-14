// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/payroll.js
//
// ===========================================================================
// PAYROLL: A DUMMY APPLICATION THAT SIGNS PEOPLE IN WITH THE SERVICE (#2441).
//
// The PQC passkey demonstrations needed an application a person signs in to
// that is not the service itself: video 6 shows a realm requiring a
// post-quantum passkey for ONE application, and what the person sees when
// they arrive at it with a classical one. Until this module the demonstration
// sent the browser back to the service's front door with the code in the
// address bar, which no person would recognise as "being in payroll". rcbj's
// direction (2026-12-05): build a real dummy payroll application, in the
// companion, so any later demonstration may use it too.
//
//   GET  /payroll           signed out: what payroll is and a Sign in button;
//                           signed in: the person's payslip, and how they
//                           signed in (the ID Token's amr and acr)
//   POST /payroll/login     the authorization request: state, nonce and an
//                           RFC 7636 S256 pair made here, then a 303 to the
//                           service's /oauth2/authorize
//   GET  /payroll/callback  the redirect URI: the state checked and spent,
//                           the code exchanged at /oauth2/token, the ID Token
//                           checked, the person's name read from UserInfo,
//                           the person kept in this browser's companion
//                           session
//   POST /payroll/logout    forgets the person here; the service's own
//                           sign-out is a link on the page
//
// **IT IS A PUBLIC CLIENT, REGISTERED BY AN OPERATOR.** `COMPANION_PAYROLL_
// CLIENT_ID` (`payroll` by default) names an application somebody created in
// the realm with this page's callback as its redirect URI and `none` as its
// token endpoint authentication: PKCE is the proof of possession, and the
// companion holds no secret for it. It does not register itself, unlike the
// companion's own `/admin-api` client: an application's registration is the
// operator's act the demonstrations are ABOUT (its passkey policy, its
// consent), so it stays where the operator can see and change it.
//
// **THE ID TOKEN IS CHECKED, NOT ONLY READ** — the signature against the
// realm's JWKS by `pep_app_identity.js`'s verifier (the same origins rule:
// only the service's two configured origins are dialled, always over
// verified TLS), and `iss`, `aud`, `nonce` and `exp` here. An ID Token that
// fails any of them signs nobody in; the page says which check failed.
//
// **A STATE IS SPENT BEFORE ITS CODE IS EXCHANGED**, so two callbacks
// carrying one state (a reload, a replay) exchange at most one code: the
// first takes it out of the session, the second finds nothing. A session
// keeps at most `MAX_PENDING` authorization requests, the oldest dropped.
//
// No script (`CLAUDE.md`, *The pages carry no script*): the sign-in and the
// sign-out are forms bound to the session's CSRF token, like every POST here.

const nodeCrypto = require("crypto");
const util = require("./companion_util.js");
const { PepAppIdentity } = require("./pep_app_identity.js");
// Not common/http_status: this file also runs where only that module's
// .ts exists (a checkout on the host or a CI runner, /repo inside a
// container, or an image built from its own directory alone), and node
// cannot load it there. The values are that class's.
const HttpStatus = { OK: 200 };

const log = util.logger("iya-sts-companion");

const CompanionProperties = require("./properties");
const MAX_PENDING = CompanionProperties.MAX_PENDING;
const PENDING_TTL_MS = CompanionProperties.PENDING_TTL_MS;
const CLOCK_SKEW_S = CompanionProperties.CLOCK_SKEW_S;

// The payslip every person is shown: invented, and the same for everybody,
// because what the demonstration is about is who got in, and how.
const PAYSLIP = [
  ["Gross salary", "8,250.00"],
  ["Federal income tax", "-1,402.50"],
  ["State income tax", "-412.50"],
  ["Social Security", "-511.50"],
  ["Medicare", "-119.63"],
  ["401(k)", "-660.00"],
  ["Health insurance", "-185.00"]
];
const NET = "4,958.87";

/**
 * A random value for a URL, base64url.
 *
 * @param {number} bytes - how many random bytes
 * @returns {string} the value
 */
function randomValue(bytes) {
  log.debug("Entering randomValue().");
  log.debug("Leaving randomValue().");
  return nodeCrypto.randomBytes(bytes).toString("base64url");
}

/**
 * Whether two strings are equal, in constant time for equal lengths.
 *
 * @param {string} a - one
 * @param {string} b - the other
 * @returns {boolean} equal
 */
function sameValue(a, b) {
  log.debug("Entering sameValue().");
  const x = Buffer.from(String(a || ""));
  const y = Buffer.from(String(b || ""));
  const out = x.length === y.length && x.length > 0 &&
    nodeCrypto.timingSafeEqual(x, y);
  log.debug("Leaving sameValue(). " + out);
  return out;
}

/**
 * The payroll application.
 */
class Payroll {
  /**
   * @param {object} opts - `sts` (the service's client), `publicUrl` (the
   *   companion's), `clientId`, `scope`, `caFile`, `origins` (the service's
   *   two configured URLs), and `identity` (a stand-in for the ID Token
   *   verifier, for a test)
   */
  constructor(opts) {
    log.debug("Entering Payroll.constructor().");
    const o = opts || {};
    this.sts = o.sts;
    this.publicUrl = util.stripTrailingSlashes(String(o.publicUrl || ""));
    this.clientId = String(o.clientId || "payroll");
    this.scope = String(o.scope || "openid profile");
    this.identity = o.identity || new PepAppIdentity({
      caFile: o.caFile, origins: o.origins });
    log.debug("Leaving Payroll.constructor().");
  }

  /**
   * The redirect URI the application is registered with.
   *
   * @returns {string} the URL
   */
  callbackUrl() {
    log.debug("Entering Payroll.callbackUrl().");
    log.debug("Leaving Payroll.callbackUrl().");
    return this.publicUrl + "/payroll/callback";
  }

  /**
   * The start page's card.
   *
   * @returns {object} `{ id, title, links }`
   */
  describe() {
    log.debug("Entering Payroll.describe().");
    log.debug("Leaving Payroll.describe().");
    return { id: "payroll",
             title: "Payroll — an application people sign in to",
             links: [{ href: "/payroll",
                       text: "Payroll (OpenID Connect client " +
                             this.clientId + ")" }] };
  }

  /**
   * Mounts the pages.
   *
   * @param {object} router - `get(path, handler)`, `post(path, handler)`
   */
  mount(router) {
    log.debug("Entering Payroll.mount().");
    router.get("/payroll", (req, res, ctx) => this.home(req, res, ctx));
    router.post("/payroll/login", (req, res, ctx) => this.login(req, res,
                                                                ctx));
    router.get("/payroll/callback", (req, res, ctx) => this.callback(req,
                                                                     res,
                                                                     ctx));
    router.post("/payroll/logout", (req, res, ctx) => this.logout(req, res,
                                                                  ctx));
    log.debug("Leaving Payroll.mount().");
  }

  /**
   * This session's payroll state, made on first use.
   *
   * @param {object} session - the companion session
   * @returns {object} `{ pending: Map, person }`
   */
  stateOf(session) {
    log.debug("Entering Payroll.stateOf().");
    if (!session.payroll) {
      session.payroll = { pending: new Map(), person: null };
    }
    log.debug("Leaving Payroll.stateOf().");
    return session.payroll;
  }

  /**
   * A page in payroll's own frame.
   *
   * @param {string} title - the title
   * @param {string} body - the card's inner HTML
   * @returns {string} the document
   */
  page(title, body) {
    log.debug("Entering Payroll.page().");
    const html = util.page(title, "<div class=\"card\"><p class=\"sub\">" +
      "<strong>Payroll</strong> · a demonstration application that signs " +
      "people in with <code>" + util.esc(this.sts.publicBase) +
      "</code></p>" + body + "</div>");
    log.debug("Leaving Payroll.page().");
    return html;
  }

  /**
   * A form posting to one of payroll's doors, bound to the session.
   *
   * @param {object} ctx - the request's context
   * @param {string} action - the path
   * @param {string} label - the button
   * @returns {string} the form
   */
  form(ctx, action, label) {
    log.debug("Entering Payroll.form(). " + action);
    log.debug("Leaving Payroll.form().");
    return "<form method=\"post\" action=\"" + util.esc(action) + "\">" +
      "<input type=\"hidden\" name=\"csrf\" value=\"" +
      util.esc(ctx.session.csrf) + "\"><button type=\"submit\">" +
      util.esc(label) + "</button></form>";
  }

  /**
   * `GET /payroll`: the payslip, or the way in.
   *
   * @param {object} req - the request
   * @param {object} res - the response
   * @param {object} ctx - its context
   */
  home(req, res, ctx) {
    log.debug("Entering Payroll.home().");
    const person = this.stateOf(ctx.session).person;
    if (!person) {
      util.sendHtml(res, 200, this.page("Payroll", "<h1>Payroll</h1>" +
        "<p>Your payslips, your tax forms and your bank details. Sign in " +
        "with your company account to see them.</p>" +
        this.form(ctx, "/payroll/login", "Sign in")));
      log.debug("Leaving Payroll.home(). Signed out.");
      return;
    }
    const rows = PAYSLIP.map(function (row) {
      return "<tr><td>" + util.esc(row[0]) + "</td><td class=\"num\">" +
             util.esc(row[1]) + "</td></tr>";
    }).join("");
    const how = "<table><tr><th>Signed in as</th><td>" +
      util.esc(person.name) + (person.name === person.sub ? "" :
        " <code>" + util.esc(person.sub) + "</code>") + "</td></tr>" +
      "<tr><th>Methods (amr)</th><td><code>" +
      util.esc(person.amr.join(", ") || "none") + "</code></td></tr>" +
      "<tr><th>Assurance (acr)</th><td><code>" +
      util.esc(person.acr || "none") + "</code></td></tr>" +
      "<tr><th>ID Token</th><td><code>" + util.esc(person.alg) +
      "</code>, signature verified against the realm's JWKS</td></tr>" +
      "</table>";
    util.sendHtml(res, 200, this.page("Payroll — your payslip",
      "<h1>December 2026 payslip</h1><p>" + util.esc(person.name) +
      " · paid 2026-12-31</p><table>" + rows + "<tr><th>Net pay</th>" +
      "<th class=\"num\">" + NET + "</th></tr></table>" +
      "<h2>How you signed in</h2>" + how +
      this.form(ctx, "/payroll/logout", "Sign out of payroll") +
      "<p class=\"sub\"><a href=\"" +
      util.esc(this.sts.publicBase + "/logout") + "\">Sign out of " +
      "everything at the identity service</a></p>"));
    log.debug("Leaving Payroll.home(). Signed in.");
  }

  /**
   * `POST /payroll/login`: the authorization request.
   *
   * @param {object} req - the request
   * @param {object} res - the response
   * @param {object} ctx - its context
   */
  login(req, res, ctx) {
    log.debug("Entering Payroll.login().");
    const held = this.stateOf(ctx.session);
    const state = randomValue(24);
    const verifier = randomValue(32);
    const nonce = randomValue(24);
    while (held.pending.size >= MAX_PENDING) {
      held.pending.delete(held.pending.keys().next().value);
    }
    held.pending.set(state, { verifier: verifier, nonce: nonce,
                              expires: Date.now() + PENDING_TTL_MS });
    const params = new URLSearchParams({
      response_type: "code",
      client_id: this.clientId,
      redirect_uri: this.callbackUrl(),
      scope: this.scope,
      state: state,
      nonce: nonce,
      code_challenge: nodeCrypto.createHash("sha256").update(verifier)
        .digest("base64url"),
      code_challenge_method: "S256"
    });
    util.redirect(res, this.sts.publicBase + "/oauth2/authorize?" +
                  params.toString());
    log.debug("Leaving Payroll.login().");
  }

  /**
   * The ID Token's claims checked against this request, or why not.
   *
   * @param {object} checked - the verifier's answer
   * @param {object} pending - the authorization request's values
   * @returns {string} '' when every check passed, else the failed one
   */
  idTokenRefusal(checked, pending) {
    log.debug("Entering Payroll.idTokenRefusal().");
    const claims = (checked && checked.payload) || {};
    const now = Math.floor(Date.now() / 1000);
    const aud = [].concat(claims.aud || []).map(String);
    let why = "";
    if (!checked) {
      why = "the token response carried no ID Token";
    } else if (!checked.verified) {
      why = "its signature: " + (checked.why || "not verified");
    } else if (String(claims.iss || "") !== this.sts.publicBase) {
      why = "its issuer " + claims.iss + " is not " + this.sts.publicBase;
    } else if (aud.indexOf(this.clientId) < 0) {
      why = "its audience does not name " + this.clientId;
    } else if (!sameValue(claims.nonce, pending.nonce)) {
      why = "its nonce is not this request's";
    } else if (typeof claims.exp !== "number" ||
               claims.exp + CLOCK_SKEW_S < now) {
      why = "it has expired";
    }
    log.debug("Leaving Payroll.idTokenRefusal(). " + (why || "accepted"));
    return why;
  }

  /**
   * The person's profile claims from UserInfo, which is where this service
   * puts them for the `profile` scope rather than in the ID Token; `{}`
   * when it does not answer, or answers for another subject (OpenID
   * Connect Core section 5.3.4: the `sub` MUST match the ID Token's).
   *
   * @param {string} accessToken - the token response's access token
   * @param {string} sub - the ID Token's subject
   * @returns {Promise<object>} the claims, or `{}`
   */
  async userInfo(accessToken, sub) {
    log.debug("Entering Payroll.userInfo().");
    if (!accessToken) {
      log.debug("Leaving Payroll.userInfo(). No access token.");
      return {};
    }
    const answer = await this.sts.request("GET", "/oauth2/userinfo",
                                          { token: accessToken });
    const claims = answer.json || {};
    if (answer.status !== HttpStatus.OK || String(claims.sub || "") !== sub) {
      log.warn("payroll: UserInfo answered " + answer.status +
               (answer.status === HttpStatus.OK ? " for another subject" : ""));
      log.debug("Leaving Payroll.userInfo(). Not used.");
      return {};
    }
    log.debug("Leaving Payroll.userInfo().");
    return claims;
  }

  /**
   * `GET /payroll/callback`: the code exchanged, the person kept.
   *
   * @param {object} req - the request
   * @param {object} res - the response
   * @param {object} ctx - its context
   */
  async callback(req, res, ctx) {
    log.debug("Entering Payroll.callback().");
    const held = this.stateOf(ctx.session);
    const state = String(ctx.query.get("state") || "");
    // Spent before anything else, so a second callback with this state
    // finds nothing to exchange.
    const pending = state ? held.pending.get(state) : null;
    if (pending) {
      held.pending.delete(state);
    }
    if (!pending || pending.expires < Date.now()) {
      util.sendError(res, 400, "Payroll could not sign you in",
                     "This answer is not one payroll is waiting for in " +
                     "this browser, or it waited too long. Sign in again " +
                     "from /payroll.");
      log.debug("Leaving Payroll.callback(). Unknown state.");
      return;
    }
    if (ctx.query.get("error")) {
      util.sendError(res, 400, "The identity service did not sign you in",
                     String(ctx.query.get("error")) + ": " +
                     String(ctx.query.get("error_description") || ""));
      log.debug("Leaving Payroll.callback(). Error answer.");
      return;
    }
    const answer = await this.sts.request("POST", "/oauth2/token", {
      form: { grant_type: "authorization_code",
              code: String(ctx.query.get("code") || ""),
              redirect_uri: this.callbackUrl(),
              client_id: this.clientId,
              code_verifier: pending.verifier } });
    const tokens = answer.json || {};
    if (answer.status !== HttpStatus.OK || !tokens.id_token) {
      log.warn("payroll: the token request answered " + answer.status + " " +
               answer.text.slice(0, 300));
      util.sendError(res, 502, "Payroll could not sign you in",
                     "The identity service refused the code (" +
                     answer.status + " " + String(tokens.error || "") + ").");
      log.debug("Leaving Payroll.callback(). Token refused.");
      return;
    }
    const checked = await this.identity.bearerJwt("Bearer " +
                                                  tokens.id_token);
    const why = this.idTokenRefusal(checked, pending);
    if (why) {
      util.sendError(res, 502, "Payroll could not sign you in",
                     "The ID Token was refused: " + why + ".");
      log.debug("Leaving Payroll.callback(). ID Token refused.");
      return;
    }
    const claims = checked.payload;
    const profile = await this.userInfo(tokens.access_token,
                                        String(claims.sub || ""));
    held.person = { sub: String(claims.sub || ""),
                    name: String(profile.name || claims.name ||
                                 profile.preferred_username ||
                                 claims.preferred_username ||
                                 claims.sub || ""),
                    amr: [].concat(claims.amr || []).map(String),
                    acr: String(claims.acr || ""),
                    alg: String(checked.header.alg || "") };
    log.info("payroll: " + held.person.sub + " signed in (amr " +
             held.person.amr.join(",") + ").");
    util.redirect(res, "/payroll");
    log.debug("Leaving Payroll.callback(). Signed in.");
  }

  /**
   * `POST /payroll/logout`: forgets the person here.
   *
   * @param {object} req - the request
   * @param {object} res - the response
   * @param {object} ctx - its context
   */
  logout(req, res, ctx) {
    log.debug("Entering Payroll.logout().");
    this.stateOf(ctx.session).person = null;
    util.redirect(res, "/payroll");
    log.debug("Leaving Payroll.logout().");
  }
}

module.exports = { Payroll: Payroll, MAX_PENDING: MAX_PENDING };
