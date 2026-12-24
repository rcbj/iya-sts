// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_issuers.js
//
// ===========================================================================
// ANOTHER ORGANIZATION'S ISSUER (#3028): a key of its own, its JWKS at
// `/agent-lab/labs/{lab}/issuers/{name}/jwks`, and assertions signed with it
// about that organization's people and agents.
//
// A PERSON SIGNS IN THERE TOO, for an agent that works for them:
//
//   GET  issuers/{name}/authorize   a page with a button for each person
//                                   `_setup` named. There is no password:
//                                   what is tested is what comes after
//   POST issuers/{name}/token       the code, with its PKCE verifier, for an
//                                   identity token; and that token (RFC 8693)
//                                   for an Identity Assertion Authorization
//                                   Grant addressed to one authorization
//                                   server, for the client it was issued to
//
// `claims` on that last request goes over what the grant says, for a test of
// one that is wrong.
//
// `_setup` names it and its issuer identifier, and is answered the JWKS, for
// the realm to be told whom it trusts. What an assertion says, its `typ`
// included, is the task's: a Workload Authorization Grant, an Identity
// Assertion Authorization Grant and a plain JWT are three sets of claims and
// no code. The key leaves neither this process nor an answer.
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");
const CompanionProperties = require("./properties");

const HttpStatus = { OK: 200, FOUND: 302, BAD_REQUEST: 400 };

const log = util.logger("iya-sts-companion-agent-issuers");

const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ID_JAG = "urn:ietf:params:oauth:token-type:id-jag";
const JAG_TYPE = "oauth-id-jag+jwt";

/**
 * A value as the base64url of its JSON.
 *
 * @param {object} value - the value
 * @returns {string} the text
 */
function segment(value) {
  log.debug("Entering segment().");
  log.debug("Leaving segment().");
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

/**
 * The outside issuers of one lab.
 */
class AgentIssuers {
  /**
   * @param {object} [lab] - the lab: `origin`
   */
  constructor(lab) {
    log.debug("Entering AgentIssuers.constructor().");
    this.lab = lab || { origin: "" };
    this.held = new Map();
    this.codes = new Map();
    log.debug("Leaving AgentIssuers.constructor().");
  }

  /**
   * Makes a key for each issuer that has none yet.
   *
   * @param {object[]} given - `[{ name, issuer, people }]`, `people` the
   *   subjects who can sign in there
   * @returns {object} each one's JWKS by its name
   */
  setup(given) {
    log.debug("Entering AgentIssuers.setup(). " + given.length);
    const out = {};
    given.forEach((one) => {
      const name = String(one.name || "");
      if (!this.held.has(name)) {
        const pair = crypto.generateKeyPairSync("ec",
                                                { namedCurve: "P-256" });
        this.held.set(name, { privateKey: pair.privateKey,
          jwk: Object.assign(pair.publicKey.export({ format: "jwk" }),
            { kid: crypto.randomUUID(), alg: "ES256", use: "sig" }) });
      }
      this.held.get(name).issuer = String(one.issuer || "");
      this.held.get(name).people = [].concat(one.people || []).map(String);
      out[name] = this.jwks(name);
    });
    log.debug("Leaving AgentIssuers.setup().");
    return out;
  }

  /**
   * An issuer's keys.
   *
   * @param {string} name - the issuer
   * @returns {object|null} the JWKS
   */
  jwks(name) {
    log.debug("Entering AgentIssuers.jwks(). " + name);
    const held = this.held.get(name);
    log.debug("Leaving AgentIssuers.jwks(). " + !!held);
    return held ? { keys: [held.jwk] } : null;
  }

  /**
   * One assertion.
   *
   * @param {object} asked - `{ issuer, typ, claims }`, `issuer` the name
   *   `_setup` gave; a member of `claims` goes over the default
   * @returns {string} the JWT
   */
  sign(asked) {
    log.debug("Entering AgentIssuers.sign().");
    const held = this.held.get(String(asked.issuer));
    if (!held) {
      throw new Error("no issuer " + asked.issuer);
    }
    const now = Math.floor(Date.now() / 1000);
    const signed = segment({ alg: "ES256", typ: String(asked.typ || "JWT"),
      kid: held.jwk.kid }) + "." + segment(Object.assign({
      iss: held.issuer, iat: now, jti: crypto.randomUUID(),
      exp: now + CompanionProperties.ASSERTION_LIFE_S }, asked.claims));
    const signature = crypto.sign("sha256", Buffer.from(signed),
      { key: held.privateKey, dsaEncoding: "ieee-p1363" });
    log.debug("Leaving AgentIssuers.sign().");
    return signed + "." + signature.toString("base64url");
  }

  /**
   * What one of this issuer's own identity tokens says, when it is one.
   *
   * @param {object} held - the issuer
   * @param {string} token - the token
   * @param {string} client - who it has to be for
   * @returns {object|null} its claims
   */
  static identity(held, token, client) {
    log.debug("Entering AgentIssuers.identity().");
    const parts = String(token || "").split(".");
    let claims = null;
    try {
      if (parts.length === 3 && crypto.verify("sha256",
        Buffer.from(parts[0] + "." + parts[1]), {
          key: crypto.createPublicKey({ key: held.jwk, format: "jwk" }),
          dsaEncoding: "ieee-p1363" }, Buffer.from(parts[2], "base64url"))) {
        claims = JSON.parse(Buffer.from(parts[1], "base64url")
          .toString("utf8"));
      }
    } catch (e) {
      // Not a token of its own.
      log.debug("Caught in AgentIssuers.identity(): " +
                ((e && e.message) || e));
    }
    const good = !!claims && claims.aud === client &&
      claims.exp > Date.now() / 1000;
    log.debug("Leaving AgentIssuers.identity(). " + good);
    return good ? claims : null;
  }

  /**
   * The sign-in page, and where its button goes.
   *
   * @param {object} held - the issuer
   * @param {object} request - the request
   * @returns {object} the answer
   */
  authorize(held, request) {
    log.debug("Entering AgentIssuers.authorize().");
    const asked = new URL(request.url, "http://lab").searchParams;
    const person = asked.get("person");
    const landing = this.lab.origin + "/landed";
    // It sends a browser nowhere else.
    if (asked.get("redirect_uri") !== landing || !asked.get("client_id") ||
        asked.get("code_challenge_method") !== "S256" ||
        !asked.get("code_challenge") ||
        (person && held.people.indexOf(person) < 0)) {
      log.debug("Leaving AgentIssuers.authorize(). Refused.");
      return { status: HttpStatus.BAD_REQUEST,
               body: { error: "invalid_request" } };
    }
    if (!person) {
      const fields = Array.from(asked.entries()).map(function (one) {
        return "<input type=\"hidden\" name=\"" + util.esc(one[0]) +
          "\" value=\"" + util.esc(one[1]) + "\">";
      }).join("");
      log.debug("Leaving AgentIssuers.authorize(). The page.");
      return { status: HttpStatus.OK, html: { title: "Sign in",
        body: "<div class=\"card consent\"><h1>" + util.esc(held.issuer) +
          "</h1><p>" + util.esc(asked.get("client_id")) +
          " would like to know who you are.</p>" +
          held.people.map(function (one) {
            return "<form method=\"get\">" + fields +
              "<button name=\"person\" value=\"" + util.esc(one) +
              "\">Allow, as " + util.esc(one) + "</button></form>";
          }).join("") + "</div>" } };
    }
    const code = crypto.randomBytes(24).toString("base64url");
    while (this.codes.size >= CompanionProperties.LAB_CODES) {
      this.codes.delete(this.codes.keys().next().value);
    }
    this.codes.set(code, { issuer: held, person: person,
      client: asked.get("client_id"), challenge: asked.get("code_challenge"),
      until: Date.now() + CompanionProperties.ASSERTION_LIFE_S * 1000 });
    log.debug("Leaving AgentIssuers.authorize(). Signed in.");
    return { status: HttpStatus.FOUND, body: null, headers: {
      Location: landing + "?" + new URLSearchParams({ code: code,
        state: asked.get("state") || "" }) } };
  }

  /**
   * The token endpoint.
   *
   * @param {string} name - the issuer
   * @param {object} held - the same
   * @param {object} form - the parameters
   * @returns {object} the answer
   */
  token(name, held, form) {
    log.debug("Entering AgentIssuers.token(). " + form.grant_type);
    const client = String(form.client_id || "");
    if (form.grant_type === "authorization_code") {
      const code = this.codes.get(String(form.code));
      this.codes.delete(String(form.code));
      const good = !!code && code.issuer === held && code.client === client &&
        code.until > Date.now() && crypto.createHash("sha256").update(
        String(form.code_verifier || "")).digest("base64url") ===
          code.challenge;
      log.debug("Leaving AgentIssuers.token(). A code: " + good);
      return good ? { status: HttpStatus.OK, body: { token_type: "N_A",
        id_token: this.sign({ issuer: name, claims: { sub: code.person,
          aud: client, exp: Math.floor(Date.now() / 1000) +
            CompanionProperties.SIGN_IN_LIFE_S } }) } }
        : { status: HttpStatus.BAD_REQUEST,
            body: { error: "invalid_grant" } };
    }
    const who = form.grant_type === EXCHANGE &&
      form.requested_token_type === ID_JAG && form.audience
      ? AgentIssuers.identity(held, form.subject_token, client) : null;
    log.debug("Leaving AgentIssuers.token(). An exchange: " + !!who);
    return who ? { status: HttpStatus.OK, body: { token_type: "N_A",
      issued_token_type: ID_JAG, expires_in:
        CompanionProperties.ASSERTION_LIFE_S,
      access_token: this.sign({ issuer: name, typ: JAG_TYPE,
        claims: Object.assign({ sub: who.sub, aud: form.audience,
          client_id: client, resource: form.resource, scope: form.scope },
        form.claims) }) } }
      : { status: HttpStatus.BAD_REQUEST, body: { error: "invalid_grant" } };
  }

  /**
   * One request to an issuer.
   *
   * @param {string} name - the issuer
   * @param {string} path - what follows its address
   * @param {object} request - `{ method, url, text, body }`
   * @returns {object|null} the answer, or null when there is no such path
   */
  handle(name, path, request) {
    log.debug("Entering AgentIssuers.handle(). " + name + path);
    const held = this.held.get(name);
    let out = null;
    if (held && path === "/jwks") {
      out = { status: HttpStatus.OK, body: this.jwks(name) };
    } else if (held && path === "/authorize" && request.method === "GET") {
      out = this.authorize(held, request);
    } else if (held && path === "/token" && request.method === "POST") {
      out = this.token(name, held, request.body ||
        Object.fromEntries(new URLSearchParams(request.text)));
    }
    log.debug("Leaving AgentIssuers.handle(). " + !!out);
    return out;
  }
}

module.exports = { AgentIssuers: AgentIssuers };
