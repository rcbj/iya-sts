// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_lab_service.js
//
// ===========================================================================
// WHAT THE AGENT LAB ASKS OF THE REALM (#3028, section 11): its JWKS, its
// token endpoint and its AuthZEN evaluation endpoint.
//
// It dials as `pep_app_identity.js` does, whose class it extends: only the
// origins the companion was started with, and always with the service's
// certificate verified.
//
// EVERY CLIENT AUTHENTICATES WITH `private_key_jwt`, EXCEPT a film that
// names an endpoint: that call sends the sign-in client's secret. The key
// is made here when `_setup` names the client, and only its public half
// leaves. No token, key or assertion is logged.
//
// It keeps no decision. Its own `authzen:evaluate` token is the one thing it
// uses twice.
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");
const { PepAppIdentity } = require("./pep_app_identity.js");
const { ProofCheck } = require("./agent_key.js");
const CompanionProperties = require("./properties");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, UNAUTHORIZED: 401, SERVICE_UNAVAILABLE: 503 };

// Why a token was not let in where the realm's keys could not be read. It is
// no word against the token, so whoever refuses with it answers 503.
const NOT_ASKED = "not-asked";

const log = util.logger("iya-sts-companion-agent-lab-service");

const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";
const JWT = "urn:ietf:params:oauth:token-type:jwt";
const ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const EVALUATE = "authzen:evaluate";
const FOR_SPONSOR = "agent-for-sponsor";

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
 * One realm, as the lab's clients reach it.
 */
class AgentLabService extends PepAppIdentity {
  /**
   * @param {object} [opts] - `caFile` and `origins`, as `PepAppIdentity`
   */
  constructor(opts) {
    log.debug("Entering AgentLabService.constructor().");
    super(opts);
    this.base = "";
    this.issuer = "";
    this.keys = new Map();
    this.secrets = new Map();
    // The AuthZEN token each caller holds, by its client: the gateway's own
    // and each service's own. There is no client that asks for them all
    // (rcbj, 2026-12-30: one application per party).
    this.held = new Map();
    this.proofs = new ProofCheck();
    // The issuer of each film token endpoint a client posts to with its key.
    this.issuers = new Map();
    log.debug("Leaving AgentLabService.constructor().");
  }

  /**
   * Takes the realm the lab is for, and reads its issuer.
   *
   * @param {object} asked - `base` and `caPem`
   * @returns {Promise<string>} why it was refused, or ''
   */
  async connect(asked) {
    log.debug("Entering AgentLabService.connect().");
    const base = util.stripTrailingSlashes(asked.base);
    const why = this.refusalOf(base);
    if (why) {
      log.debug("Leaving AgentLabService.connect(). Refused.");
      return why;
    }
    const caPem = String(asked.caPem || "");
    if (caPem && caPem.indexOf("-----BEGIN CERTIFICATE-----") < 0) {
      log.debug("Leaving AgentLabService.connect(). Not a PEM.");
      return "caPem holds no PEM certificate";
    }
    this.config = { audience: "", certificates: [], caPem: caPem,
                    jwksUrl: base + "/oauth2/jwks" };
    this.jwks.clear();
    this.held.clear();
    const about = JSON.parse(await this.fetchText(
      base + "/.well-known/openid-configuration"));
    this.base = base;
    this.issuer = String(about.issuer || "");
    log.debug("Leaving AgentLabService.connect().");
    return this.issuer ? "" : "the realm names no issuer";
  }

  /**
   * The public key of a client, made on the first call.
   *
   * @param {string} client - the client id
   * @returns {object} the JWK
   */
  keyOf(client) {
    log.debug("Entering AgentLabService.keyOf(). " + client);
    if (!this.keys.has(client)) {
      const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-384" });
      this.keys.set(client, { privateKey: pair.privateKey,
        jwk: Object.assign(pair.publicKey.export({ format: "jwk" }),
          { kid: crypto.randomUUID(), alg: "ES384", use: "sig" }) });
    }
    log.debug("Leaving AgentLabService.keyOf().");
    return this.keys.get(client).jwk;
  }

  /**
   * A client assertion (RFC 7523) for the realm, used once.
   *
   * @param {string} client - the client id, one `keyOf()` made a key for
   * @param {string} [audience] - the issuer it is for, the realm's unless
   *   said
   * @returns {string} the JWT
   */
  assertion(client, audience) {
    log.debug("Entering AgentLabService.assertion(). " + client);
    const held = this.keys.get(client);
    const now = Math.floor(Date.now() / 1000);
    const signed = segment({ alg: "ES384", typ: "JWT", kid: held.jwk.kid }) +
      "." + segment({ iss: client, sub: client,
        aud: audience || this.issuer,
        jti: crypto.randomUUID(), iat: now,
        exp: now + CompanionProperties.ASSERTION_LIFE_S });
    const signature = crypto.sign("sha384", Buffer.from(signed),
      { key: held.privateKey, dsaEncoding: "ieee-p1363" });
    log.debug("Leaving AgentLabService.assertion().");
    return signed + "." + signature.toString("base64url");
  }

  /**
   * The keys the realm signs with.
   *
   * @returns {Promise<object[]>} the JWKs
   */
  realmKeys() {
    log.debug("Entering AgentLabService.realmKeys().");
    log.debug("Leaving AgentLabService.realmKeys().");
    return this.keysAt(this.config.jwksUrl);
  }

  /**
   * One request to the token endpoint, as a client.
   *
   * @param {string} client - the client id
   * @param {object} form - the grant's parameters
   * @param {AgentKey} [key] - a key to bind the token to
   * @param {string} [endpoint] - a film's token URL; the client then
   *   authenticates with the secret `filmIdentity` stored, or with its key
   *   where it stored none
   * @param {object} [server] - another authorization server of the realm,
   *   `{ endpoint, issuer }`, where the client still authenticates with its
   *   key, by an assertion addressed to that server
   * @returns {Promise<object>} `{ token, expiresIn }`, or `{ error }`: the
   *   OAuth error, `no-key`, or `no-answer`
   */
  async token(client, form, key, endpoint, server) {
    log.debug("Entering AgentLabService.token(). " + client);
    const other = server && server.endpoint ? server : null;
    // An explicit endpoint is the film's sign-in client, which keeps a
    // secret or a key. Every other caller authenticates with private_key_jwt.
    // A key is proven either way: a redemption of an identity assertion
    // has to prove the key its token is bound to.
    const posted = endpoint ? String(endpoint) : "";
    if (!posted && !this.keys.has(client)) {
      log.debug("Leaving AgentLabService.token(). No key.");
      return { error: "no-key" };
    }
    // A film client with no secret signs in with its key, for the issuer of
    // the endpoint it posts to.
    const keyed = posted && !this.secrets.has(client) &&
      this.keys.has(client);
    if (posted && !keyed && !this.secrets.has(client)) {
      log.debug("Leaving AgentLabService.token(). No secret.");
      return { error: "no-key" };
    }
    let out = { error: "no-answer" };
    try {
      const url = posted || (other ? String(other.endpoint)
        : this.base + "/oauth2/token");
      const auth = posted && !keyed ? {
        client_secret: this.secrets.get(client) } : {
        client_assertion_type: ASSERTION,
        client_assertion: this.assertion(client, other ? String(other.issuer)
          : (posted ? String(this.issuers.get(posted) || "") : "")) };
      const r = await this.send(url, {
        method: "POST",
        headers: Object.assign({
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json" }, key ? {
          DPoP: key.proof("POST", url) } : {}),
        body: new URLSearchParams(Object.assign({ client_id: client },
          auth, form)).toString() });
      const json = JSON.parse(r.text);
      out = r.status === HttpStatus.OK && json.access_token
        ? { token: String(json.access_token),
            expiresIn: Number(json.expires_in) || 0 }
        : { error: String(json.error || "no-answer") };
    } catch (e) {
      log.debug("Caught in AgentLabService.token(): " +
                ((e && e.message) || e));
      log.warn("agent lab: the token endpoint did not answer " + client +
               ": " + ((e && e.stack) || e));
    }
    log.debug("Leaving AgentLabService.token(). " + (out.error || "Issued."));
    return out;
  }

  /**
   * An RFC 8693 exchange for a token addressed to one audience.
   *
   * @param {string} client - the exchanging agent's client
   * @param {string} subject - the token it was handed
   * @param {object} wanted - `audience`, `scope`, `details`, the RFC 9396
   *   entries, when there are any, `type`, the `requested_token_type`, where
   *   it is not an access token, `workload`, a JWT-SVID the agent shows
   *   as the actor token, and `server`, as `token()`'s, to exchange at
   *   another authorization server of the realm
   * @returns {Promise<object>} as `token()`
   */
  exchange(client, subject, wanted) {
    log.debug("Entering AgentLabService.exchange().");
    const form = { grant_type: EXCHANGE, subject_token: subject,
      subject_token_type: wanted.subjectTokenType || ACCESS_TOKEN,
      resource: wanted.audience, scope: wanted.scope };
    if (wanted.type) {
      form.requested_token_type = wanted.type;
    }
    if (wanted.details) {
      form.authorization_details = JSON.stringify(wanted.details);
    }
    if (wanted.workload) {
      form.actor_token = wanted.workload;
      form.actor_token_type = JWT;
    }
    log.debug("Leaving AgentLabService.exchange().");
    return this.token(client, form, undefined, undefined, wanted.server);
  }

  /**
   * What the realm says of a token now (RFC 7662), as a client of its own.
   *
   * @param {string} client - the client that asks
   * @param {string} token - the token
   * @returns {Promise<object|null>} the answer, or null when there was none
   */
  async introspect(client, token) {
    log.debug("Entering AgentLabService.introspect(). " + client);
    let out = null;
    try {
      const r = await this.send(this.base + "/oauth2/introspect", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded",
                   Accept: "application/json" },
        body: new URLSearchParams(Object.assign({ client_id: client,
          token: token }, this.secrets.has(client) ? {
          client_secret: this.secrets.get(client) } : {
          client_assertion_type: ASSERTION,
          client_assertion: this.assertion(client) })).toString() });
      out = r.status === HttpStatus.OK ? JSON.parse(r.text) : null;
    } catch (e) {
      log.debug("Caught in AgentLabService.introspect(): " +
                ((e && e.message) || e));
      log.warn("agent lab: introspection did not answer " + client + ": " +
               ((e && e.stack) || e));
    }
    log.debug("Leaving AgentLabService.introspect(). " + !!out);
    return out;
  }

  /**
   * One AuthZEN evaluation. Anything but a plain yes is a no.
   *
   * @param {object} question - the evaluation request
   * @param {string} requestId - the id the realm records the decision under
   * @param {string} caller - the client that asks: the gateway's own, or
   *   the service's own where the service asks for itself. Each is the one
   *   application of the party asking, and holds the evaluate permission
   * @returns {Promise<object>} `{ permit, context, obligations }`
   */
  async evaluate(question, requestId, caller) {
    log.debug("Entering AgentLabService.evaluate(). " + caller);
    let out = { permit: false, answered: false, context: {}, obligations: [] };
    const asking = String(caller || "");
    try {
      let held = this.held.get(asking) || { token: "", until: 0 };
      if (held.until <= Date.now()) {
        const got = await this.token(asking, { scope: EVALUATE,
          grant_type: "client_credentials",
          resource: this.base + "/access/v1" });
        held = { token: got.token || "",
          until: got.token ? Date.now() + (got.expiresIn - 20) * 1000 : 0 };
        this.held.set(asking, held);
      }
      const r = await this.send(this.base + "/access/v1/evaluation", {
        method: "POST",
        headers: { "Content-Type": "application/json",
                   Accept: "application/json", "X-Request-ID": requestId,
                   Authorization: "Bearer " + held.token },
        body: JSON.stringify(question) });
      if (r.status !== HttpStatus.OK) {
        log.warn("agent lab: AuthZEN answered " + r.status);
        this.held.delete(asking);
      } else {
        const json = JSON.parse(r.text);
        out = { permit: json.decision === true, answered: true,
                context: (json.context || {}).sts_agent || {},
                obligations: (json.context || {}).obligations || [] };
      }
    } catch (e) {
      log.debug("Caught in AgentLabService.evaluate(): " +
                ((e && e.message) || e));
      log.warn("agent lab: AuthZEN did not answer: " + ((e && e.stack) || e));
    }
    log.debug("Leaving AgentLabService.evaluate(). " + out.permit);
    return out;
  }

  /**
   * What a bearer token of this realm says, checked: the signature by the
   * realm's own JWKS, the issuer, the expiry, and that it is addressed to
   * exactly one audience, this one.
   *
   * @param {string} authorization - the header
   * @param {string} audience - whose token it has to be
   * @returns {Promise<object>} `{ claims, token }`, or `{ why }`
   */
  async bearer(authorization, audience) {
    log.debug("Entering AgentLabService.bearer().");
    const read = await this.bearerJwt(authorization);
    let why = "";
    if (!read) {
      why = "no-token";
    } else if (read.unread) {
      why = NOT_ASKED;
    } else if (!read.verified) {
      why = "not-signed-by-the-realm";
    } else if (read.payload.iss !== this.issuer &&
               read.payload.iss !== String(this.resourceIssuer || "")) {
      why = "another-issuer";
    } else if (read.expired || typeof read.payload.exp !== "number") {
      why = "expired";
    } else if (!audience ||
               [].concat(read.payload.aud || []).join("\n") !== audience) {
      why = "another-audience";
    }
    log.debug("Leaving AgentLabService.bearer(). " + (why || "Accepted."));
    return why ? { why: why } : { claims: read.payload,
      token: String(authorization).replace(/^Bearer\s+/i, "") };
  }

  /**
   * As `bearer()`, for a token an AGENT holds on a delegation. A person's own
   * token names no delegation and no actor, and is refused.
   *
   * A TOKEN BOUND TO A KEY is let in only with a proof of that key for this
   * one request (RFC 9449), and never as a plain bearer. Where a caller says
   * nothing about the request there can be no proof.
   *
   * @param {string} authorization - the header
   * @param {string} audience - whose token it has to be
   * @param {object} [shown] - `{ proof, method, url }`: the `DPoP` header and
   *   what it has to be for
   * @returns {Promise<object>} `{ claims, token, caller }`, or `{ why }`;
   *   `caller` is `{ subject, agent, chain, delegation, client, session }`
   */
  async agentBearer(authorization, audience, shown) {
    log.debug("Entering AgentLabService.agentBearer().");
    const proven = /^DPoP\s+/i.test(String(authorization || ""));
    const read = await this.bearer(proven ? String(authorization)
      .replace(/^DPoP/i, "Bearer") : authorization, audience);
    const jkt = read.why ? "" : (read.claims.cnf || {}).jkt;
    const why = !jkt ? "" : (proven
      ? this.proofs.refusal(read.token, jkt, shown) : "no-proof");
    if (why) {
      log.debug("Leaving AgentLabService.agentBearer(). " + why);
      return { why: why };
    }
    if (read.why) {
      log.debug("Leaving AgentLabService.agentBearer(). " + read.why);
      return read;
    }
    const c = read.claims;
    const chain = [];
    for (let act = c.act; act && act.sub; act = act.act) {
      chain.push(String(act.sub));
    }
    // An agent with nobody behind it is the subject, and names no actor.
    if (!chain.length && c.situation === FOR_SPONSOR) {
      chain.push(String(c.sub));
    }
    if (!chain.length || !c.relationshipId || !c.sessionId) {
      log.debug("Leaving AgentLabService.agentBearer(). No agent.");
      return { why: "not-an-agent" };
    }
    // WHOM THE DECISION IS ABOUT (#3683): the realm's top-level `actor`, the
    // agent acting under the delegation the token was issued on, where the
    // token has an `act` and names one; else the current actor, the
    // outermost `act.sub`. RFC 8693 section 4.1 lets a consumer use the
    // top-level claims and the current actor, and never a nested `act`, so
    // `chain` beyond its first entry is shown and never decided on. Where
    // `actor` is not the current actor, a gateway registered as an
    // application stands in, and the current actor has to be the token's own
    // client; the realm then checks that client is one the agent's
    // application names (`sts_agent.client`, `permits()`).
    const current = chain[0];
    const actor = c.act && typeof c.actor === "string" ? c.actor.trim() : "";
    const client = String(c.client_id || "");
    if (actor && actor !== current && !(client && (current === client ||
        current === "urn:sts:client:" + client))) {
      log.debug("Leaving AgentLabService.agentBearer(). Another client.");
      return { why: "not-an-agent" };
    }
    log.debug("Leaving AgentLabService.agentBearer().");
    return Object.assign(read, { caller: { subject: String(c.sub),
      agent: actor || current, chain: chain,
      delegation: String(c.relationshipId), client: client,
      session: String(c.sessionId) } });
  }
}

/**
 * What a door answers a caller whose token it did not let in.
 *
 * @param {string} why - as `bearer()` says it
 * @returns {number} 503 where the token could not be looked at, else 401
 */
function refusalStatus(why) {
  log.debug("Entering refusalStatus(). " + why);
  log.debug("Leaving refusalStatus().");
  return why === NOT_ASKED ? HttpStatus.SERVICE_UNAVAILABLE
    : HttpStatus.UNAUTHORIZED;
}

module.exports = { AgentLabService: AgentLabService, NOT_ASKED: NOT_ASKED,
                   refusalStatus: refusalStatus };
