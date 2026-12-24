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
// `_setup` names it and its issuer identifier, and is answered the JWKS, for
// the realm to be told whom it trusts. What an assertion says, its `typ`
// included, is the task's: a Workload Authorization Grant, an Identity
// Assertion Authorization Grant and a plain JWT are three sets of claims and
// no code. The key leaves neither this process nor an answer.
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");
const CompanionProperties = require("./properties");

const log = util.logger("iya-sts-companion-agent-issuers");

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
  constructor() {
    log.debug("Entering AgentIssuers.constructor().");
    this.held = new Map();
    log.debug("Leaving AgentIssuers.constructor().");
  }

  /**
   * Makes a key for each issuer that has none yet.
   *
   * @param {object[]} given - `[{ name, issuer }]`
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
}

module.exports = { AgentIssuers: AgentIssuers };
