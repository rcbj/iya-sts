// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_lab_txn.js
//
// ===========================================================================
// A TRANSACTION TOKEN AT A GATEWAY AND AT A TOOL (#3028, section 22;
// draft-ietf-oauth-transaction-tokens-11 sections 12.1 and 12.2).
//
// `forward()` is the gateway's half: the tool's own access token in
// `Authorization`, and the Transaction Token in `Txn-Token`, as it came.
//
// `TransactionTool` is the tool's half. It takes both or neither:
//
//   1. the ACCESS TOKEN says the caller may use this tool: signed by the
//      realm, an `at+jwt`, unexpired and addressed to this tool. A
//      Transaction Token in its place is refused, and so is an access token
//      for another tool;
//   2. the TRANSACTION TOKEN says why: exactly one, signed by the realm, a
//      `txntoken+jwt`, unexpired and addressed to the trust domain, with the
//      claims section 9 requires, about the same subject and delegation, and
//      with this tool's scope;
//   3. the ACTION is the approved one. `tctx.transaction` is what a person
//      approved, read by the realm from its own record. The operation, the
//      resource and every detail, a payment's payee, amount and currency
//      among them, are compared both ways: one that differs, one that is
//      missing and one nobody approved each refuse. `tctx.requested` is the
//      caller's word and is not read.
//
// A tool that acts only on an approval says `needsApproval`. Any other takes
// a token without a transaction and still refuses one that names another.
//
// Section 11's gateway calls these two. Node built-ins only, as the companion
// is. Nothing here binds a port or dials: the caller hands in the keys.
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");

const log = util.logger("agent-lab-txn");

// Not common/http_status: the companion's image holds none of the service.
const HttpStatus = { UNAUTHORIZED: 401, FORBIDDEN: 403 };

// The algorithms a realm signs with that node verifies by itself, by the key
// type each one belongs to.
const ALGORITHMS = {
  RS256: { kty: "RSA", hash: "sha256" },
  RS384: { kty: "RSA", hash: "sha384" },
  RS512: { kty: "RSA", hash: "sha512" },
  PS256: { kty: "RSA", hash: "sha256", pss: true },
  PS384: { kty: "RSA", hash: "sha384", pss: true },
  PS512: { kty: "RSA", hash: "sha512", pss: true },
  ES256: { kty: "EC", hash: "sha256", ec: true },
  ES384: { kty: "EC", hash: "sha384", ec: true },
  ES512: { kty: "EC", hash: "sha512", ec: true },
  EdDSA: { kty: "OKP", hash: null }
};

const REQUIRED = ["txn", "sub", "scope", "req_wl"];

/**
 * What a gateway sends a tool. The Transaction Token is not opened, changed
 * or copied into anything else (section 12.1).
 *
 * @param {string} accessToken - the access token issued for this tool
 * @param {string} txnToken - the Transaction Token as the realm issued it
 * @returns {object} the two request headers
 */
function forward(accessToken, txnToken) {
  log.debug("Entering forward().");
  log.debug("Leaving forward().");
  return { authorization: "Bearer " + accessToken, "txn-token": txnToken };
}

/** One tool, and what it asks before it acts. */
class TransactionTool {
  /**
   * @param {object} options - `issuer`, the realm; `trustDomain`, the
   *   Transaction Token's audience; `audience`, this tool's own; `scope`,
   *   what the action needs; `needsApproval`; and `keys()`, a promise of the
   *   realm's JWK Set
   */
  constructor(options) {
    log.debug("Entering TransactionTool.constructor().");
    this.options = options;
    log.debug("Leaving TransactionTool.constructor().");
  }

  /**
   * Whether the tool may do one action for one request.
   *
   * @param {object} headers - the request's headers, names in lower case
   * @param {object} action - `operation`, `resource`, and `details`, or a
   *   payment's `payee`, `amount` and `currency`
   * @returns {Promise<object>} `{ ok: true, txn, sub }`, or
   *   `{ ok: false, status, reason }`
   */
  async decide(headers, action) {
    log.debug("Entering TransactionTool.decide().");
    let out;
    try {
      const access = await this.accessToken(headers);
      const txn = await this.transactionToken(headers);
      this.together(access, txn);
      this.approved(txn.tctx || {}, action || {});
      out = { ok: true, txn: txn.txn, sub: txn.sub };
    } catch (e) {
      log.debug("Caught in TransactionTool.decide(): " + e.message);
      out = { ok: false, status: e.status || HttpStatus.UNAUTHORIZED,
              reason: e.message };
    }
    log.debug("Leaving TransactionTool.decide(). " + out.ok);
    return out;
  }

  // Throws the refusal decide() answers.
  refuse(status, reason) {
    log.debug("Entering TransactionTool.refuse(). " + reason);
    log.debug("Leaving TransactionTool.refuse().");
    throw Object.assign(new Error(reason), { status: status });
  }

  async accessToken(headers) {
    log.debug("Entering TransactionTool.accessToken().");
    const sent = /^Bearer ([^\s,]+)$/i.exec(String(
      headers.authorization || ""));
    if (!sent) {
      this.refuse(HttpStatus.UNAUTHORIZED, "no access token");
    }
    const claims = await this.verify(sent[1], "at+jwt", "access token");
    if ([].concat(claims.aud || []).indexOf(this.options.audience) < 0) {
      this.refuse(HttpStatus.UNAUTHORIZED,
                  "the access token is for another tool");
    }
    log.debug("Leaving TransactionTool.accessToken().");
    return claims;
  }

  async transactionToken(headers) {
    log.debug("Entering TransactionTool.transactionToken().");
    const sent = String(headers["txn-token"] || "");
    // Node joins a header sent twice with a comma, and no JWT has one.
    if (!/^[A-Za-z0-9_.-]+$/.test(sent)) {
      this.refuse(HttpStatus.UNAUTHORIZED, sent ? "not one Transaction Token"
        : "no Transaction Token");
    }
    const claims = await this.verify(sent, "txntoken+jwt",
                                     "Transaction Token");
    if (claims.aud !== this.options.trustDomain) {
      this.refuse(HttpStatus.UNAUTHORIZED,
                  "the Transaction Token is for another trust domain");
    }
    REQUIRED.forEach((name) => {
      if (typeof claims[name] !== "string" || !claims[name]) {
        this.refuse(HttpStatus.UNAUTHORIZED,
                    "the Transaction Token has no " + name);
      }
    });
    if (claims.scope.split(" ").indexOf(this.options.scope) < 0) {
      this.refuse(HttpStatus.FORBIDDEN,
                  "the Transaction Token has not this tool's scope");
    }
    log.debug("Leaving TransactionTool.transactionToken().");
    return claims;
  }

  // The two are about one subject, and one delegation where both name one.
  together(access, txn) {
    log.debug("Entering TransactionTool.together().");
    const delegation = (txn.tctx || {}).delegation || "";
    if (access.sub !== txn.sub ||
        (access.relationshipId || "") !== delegation) {
      this.refuse(HttpStatus.FORBIDDEN,
                  "the two tokens are not about one delegation");
    }
    log.debug("Leaving TransactionTool.together().");
  }

  // The action asked for, against the one that was approved.
  approved(tctx, action) {
    log.debug("Entering TransactionTool.approved().");
    const agreed = tctx.transaction;
    if (!agreed) {
      if (this.options.needsApproval) {
        this.refuse(HttpStatus.FORBIDDEN, "nobody approved this action");
      }
      log.debug("Leaving TransactionTool.approved(). None is needed.");
      return;
    }
    const asked = this.members(action);
    const held = this.members(agreed);
    new Set(Object.keys(asked).concat(Object.keys(held)))
      .forEach((name) => {
        if (asked[name] !== held[name]) {
          this.refuse(HttpStatus.FORBIDDEN,
                      "the " + name + " is not the approved one");
        }
      });
    log.debug("Leaving TransactionTool.approved().");
  }

  // One flat list of what an action says, so that both sides are compared by
  // the same names.
  members(action) {
    log.debug("Entering TransactionTool.members().");
    const out = Object.create(null);
    ["operation", "resource", "payee", "amount", "currency"]
      .forEach(function (name) {
        if (action[name] !== undefined) {
          out[name] = String(action[name]);
        }
      });
    Object.keys(action.details || {}).forEach(function (name) {
      out["detail " + name] = String(action.details[name]);
    });
    log.debug("Leaving TransactionTool.members().");
    return out;
  }

  // The claims of a JWT the realm signed, of one `typ`, that is in date.
  async verify(token, typ, what) {
    log.debug("Entering TransactionTool.verify(). " + what);
    const parts = token.split(".");
    let header = {};
    let claims = {};
    try {
      header = JSON.parse(Buffer.from(parts[0], "base64url").toString());
      claims = JSON.parse(Buffer.from(parts[1], "base64url").toString());
    } catch (e) {
      log.debug("Caught in TransactionTool.verify(): " + e.message);
      this.refuse(HttpStatus.UNAUTHORIZED, "the " + what + " cannot be read");
    }
    if (String(header.typ).toLowerCase() !== typ) {
      this.refuse(HttpStatus.UNAUTHORIZED, "that is no " + what);
    }
    const jwks = await this.options.keys();
    const jwk = (jwks.keys || []).find(function (one) {
      return one.kid === header.kid;
    });
    if (parts.length !== 3 || !jwk ||
        !this.signed(parts, header.alg, jwk)) {
      this.refuse(HttpStatus.UNAUTHORIZED,
                  "the signature of the " + what + " is not good");
    }
    const now = Math.floor(Date.now() / 1000);
    if (claims.iss !== this.options.issuer) {
      this.refuse(HttpStatus.UNAUTHORIZED,
                  "the " + what + " is another issuer's");
    }
    if (!Number.isFinite(claims.exp) || claims.exp <= now ||
        !Number.isFinite(claims.iat)) {
      this.refuse(HttpStatus.UNAUTHORIZED, "the " + what + " has expired");
    }
    log.debug("Leaving TransactionTool.verify().");
    return claims;
  }

  signed(parts, alg, jwk) {
    log.debug("Entering TransactionTool.signed(). " + alg);
    const known = Object.prototype.hasOwnProperty.call(ALGORITHMS,
                                                       String(alg));
    const spec = known ? ALGORITHMS[alg] : null;
    let good = false;
    if (spec && spec.kty === jwk.kty) {
      const key = { key: crypto.createPublicKey({ key: jwk,
                                                  format: "jwk" }) };
      if (spec.pss) {
        key.padding = crypto.constants.RSA_PKCS1_PSS_PADDING;
        key.saltLength = crypto.constants.RSA_PSS_SALTLEN_DIGEST;
      }
      if (spec.ec) {
        key.dsaEncoding = "ieee-p1363";
      }
      good = crypto.verify(spec.hash, Buffer.from(parts[0] + "." + parts[1]),
                           key, Buffer.from(parts[2], "base64url"));
    }
    log.debug("Leaving TransactionTool.signed(). " + good);
    return good;
  }
}

module.exports = { forward: forward, TransactionTool: TransactionTool };
