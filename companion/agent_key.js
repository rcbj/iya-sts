// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_key.js
//
// ===========================================================================
// A KEY AN AGENT HOLDS, AND THE PROOF OF IT (#3028, RFC 9449): what an agent
// signs for each request it makes with a token that is bound to its key, and
// what a gateway asks before it takes such a token.
//
// `refusal()` asks everything section 4.3 does of one proof: its type, its
// own signature, the method and the address, that it is recent and was not
// used before, the token it goes with, and that its key is the token's.
//
// The private half stays in this process, and no proof is logged.
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");
const CompanionProperties = require("./properties");

const log = util.logger("iya-sts-companion-agent-key");

const TYPE = "dpop+jwt";
const ALG = "ES256";

/**
 * The base64url of a SHA-256.
 *
 * @param {string} text - the text
 * @returns {string} the hash
 */
function hash(text) {
  log.debug("Entering hash().");
  log.debug("Leaving hash().");
  return crypto.createHash("sha256").update(text).digest("base64url");
}

/**
 * RFC 7638's thumbprint of an EC key.
 *
 * @param {object} jwk - the public key
 * @returns {string} the thumbprint
 */
function thumbprint(jwk) {
  log.debug("Entering thumbprint().");
  log.debug("Leaving thumbprint().");
  return hash(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x,
                               y: jwk.y }));
}

/**
 * One key.
 */
class AgentKey {
  constructor() {
    log.debug("Entering AgentKey.constructor().");
    const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.privateKey = pair.privateKey;
    this.jwk = pair.publicKey.export({ format: "jwk" });
    log.debug("Leaving AgentKey.constructor().");
  }

  /**
   * A proof for one request.
   *
   * @param {string} method - the method
   * @param {string} url - where the token is presented
   * @param {string} [token] - the token, for a request that has one
   * @returns {string} the proof
   */
  proof(method, url, token) {
    log.debug("Entering AgentKey.proof().");
    const part = function (value) {
      return Buffer.from(JSON.stringify(value)).toString("base64url");
    };
    const signed = part({ typ: TYPE, alg: ALG, jwk: this.jwk }) + "." +
      part(Object.assign({ jti: crypto.randomUUID(), htm: method,
        htu: util.stripQuery(url), iat: Math.floor(Date.now() / 1000) },
      token ? { ath: hash(token) } : {}));
    log.debug("Leaving AgentKey.proof().");
    return signed + "." + crypto.sign("sha256", Buffer.from(signed),
      { key: this.privateKey, dsaEncoding: "ieee-p1363" })
      .toString("base64url");
  }
}

/**
 * What one gateway knows of proofs it took.
 */
class ProofCheck {
  constructor() {
    log.debug("Entering ProofCheck.constructor().");
    this.spent = new Map();
    log.debug("Leaving ProofCheck.constructor().");
  }

  /**
   * Why a proof does not let a token in, or ''.
   *
   * @param {string} token - the token
   * @param {string} jkt - the thumbprint it is bound to
   * @param {object} shown - `{ proof, method, url }`, of the request
   * @returns {string} the reason
   */
  refusal(token, jkt, shown) {
    log.debug("Entering ProofCheck.refusal().");
    const now = Date.now() / 1000;
    this.spent.forEach((until, id) => {
      if (until < now) {
        this.spent.delete(id);
      }
    });
    const parts = String((shown || {}).proof || "").split(".");
    let why = "no-proof";
    if (parts.length === 3) {
      why = "bad-proof";
      try {
        const read = parts.slice(0, 2).map(function (one) {
          return JSON.parse(Buffer.from(one, "base64url").toString("utf8"));
        });
        const [header, claims] = read;
        const life = CompanionProperties.PROOF_LIFE_S;
        const good = header.typ === TYPE && header.alg === ALG &&
          !header.jwk.d && crypto.verify("sha256",
          Buffer.from(parts[0] + "." + parts[1]), {
            key: crypto.createPublicKey({ key: header.jwk, format: "jwk" }),
            dsaEncoding: "ieee-p1363" }, Buffer.from(parts[2], "base64url"));
        if (good && thumbprint(header.jwk) !== jkt) {
          why = "another-key";
        } else if (good && (claims.htm !== shown.method ||
                   claims.htu !== shown.url || claims.ath !== hash(token))) {
          why = "proof-of-another-request";
        } else if (good && Math.abs(now - claims.iat) <= life &&
                   typeof claims.jti === "string" && claims.jti) {
          // Its own key's id: nobody else can spend it.
          const id = jkt + " " + hash(claims.jti);
          why = this.spent.has(id) ? "proof-used" : "";
          this.spent.set(id, claims.iat + life);
        }
      } catch (e) {
        // Not a proof. The caller is told that and no more.
        log.debug("Caught in ProofCheck.refusal(): " +
                  ((e && e.message) || e));
      }
    }
    log.debug("Leaving ProofCheck.refusal(). " + why);
    return why;
  }
}

module.exports = { AgentKey: AgentKey, ProofCheck: ProofCheck,
                   thumbprint: thumbprint };
