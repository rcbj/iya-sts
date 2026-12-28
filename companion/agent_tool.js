// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_tool.js
//
// ===========================================================================
// A TOOL AN AGENT CALLS, AS THE RESOURCE SERVER IT IS (#3028, section 11):
// `POST /agent-lab/tools/{name}`, once for each tool `_setup` named.
//
// It trusts nobody in front of it, the lab's own gateway included. A call
// needs a bearer token that:
//
//   * the realm signed, for this tool and no other audience, unexpired;
//   * an agent holds on a delegation, so a person's token is refused even
//     when it was issued for this very tool;
//   * carries the tool's scope, and its operation where it names any;
//   * is, where it carries an approved transaction, for this operation on
//     this resource with exactly the arguments that are being sent, and has
//     not been used here before.
//
// The checks run in the order of `CHECKS`. Each is given the call and
// answers why it refuses, or ''. ANOTHER CHECK IS ADDED BY `check()`, and
// reads the request's headers: a Transaction Token arrives in `Txn-Token`,
// beside the access token and never in place of it, and the lab adds
// `agent_lab_txn.js`'s check of it.
//
// It answers what it was called with. It does nothing: what a real tool
// would do is not what is shown.
// ===========================================================================

const util = require("./companion_util.js");
const { NOT_ASKED, refusalStatus } = require("./agent_lab_service.js");
const CompanionProperties = require("./properties");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, FORBIDDEN: 403 };

const log = util.logger("iya-sts-companion-agent-tool");

/**
 * Whether a call is the approved transaction: its operation, its resource,
 * and exactly the arguments it was approved with.
 *
 * @param {object} tool - the tool
 * @param {object} args - the arguments
 * @param {object[]} details - the token's `authorization_details`
 * @returns {boolean} whether it is
 */
function approved(tool, args, details) {
  log.debug("Entering approved().");
  const one = details.length === 1 && details[0] ? details[0] : {};
  // Whatever else the entry says about the act is an argument of it too.
  const said = Object.assign({}, one, one.details);
  ["type", "transaction_id", "actions", "identifier", "details"].forEach(
    function (name) {
      delete said[name];
    });
  const names = Object.keys(said);
  const out = [].concat(one.actions || []).join("\n") === tool.operation &&
    one.identifier === tool.resource &&
    names.length === Object.keys(args).length &&
    names.every(function (name) {
      return Object.prototype.hasOwnProperty.call(args, name) &&
        said[name] === args[name];
    });
  log.debug("Leaving approved(). " + out);
  return out;
}

/**
 * The scope a token addressed to a tool has to carry. A permission is asked
 * for by its full identifier, which begins with its API's address, and a
 * token for that one API carries its name.
 *
 * @param {object} tool - the tool
 * @returns {string} the scope
 */
function carried(tool) {
  log.debug("Entering carried().");
  const own = /\/$/.test(tool.audience) &&
    tool.scope.indexOf(tool.audience) === 0;
  log.debug("Leaving carried().");
  return own ? tool.scope.slice(tool.audience.length) : tool.scope;
}

const CHECKS = [
  function scope(call) {
    log.debug("Entering scope().");
    log.debug("Leaving scope().");
    return String(call.claims.scope || "").split(" ")
      .indexOf(carried(call.tool)) < 0 ? "another-scope" : "";
  },
  function operation(call) {
    log.debug("Entering operation().");
    // The claim lists what runs alone. Where a gateway asks about each call,
    // one that a person approved is not in it.
    const named = call.tool.gatewayAsks ? null : call.claims.operations;
    log.debug("Leaving operation().");
    return Array.isArray(named) && named.indexOf(call.tool.operation) < 0
      ? "another-operation" : "";
  },
  function transaction(call) {
    log.debug("Entering transaction().");
    const details = call.claims.authorization_details;
    log.debug("Leaving transaction().");
    return Array.isArray(details) && details.length &&
      !approved(call.tool, call.arguments, details) ?
      "not-what-was-approved" : "";
  }
];

/**
 * The lab's tools.
 */
class AgentTool {
  /**
   * @param {object} lab - the lab: `service`, `tool(name)` and `note(row)`
   */
  constructor(lab) {
    log.debug("Entering AgentTool.constructor().");
    this.lab = lab;
    this.checks = CHECKS.slice();
    // The approved tokens already used, by `jti`, until they expire.
    this.spent = new Map();
    log.debug("Leaving AgentTool.constructor().");
  }

  /**
   * Adds a check, asked after the ones above.
   *
   * @param {Function} fn - given `{ tool, claims, caller, arguments,
   *   headers }`, it answers why the call is refused, or '', or a promise
   *   of either
   */
  check(fn) {
    log.debug("Entering AgentTool.check().");
    this.checks.push(fn);
    log.debug("Leaving AgentTool.check().");
  }

  /**
   * Uses an approved transaction's token up.
   *
   * @param {object} claims - the token's claims
   * @returns {string} why it is refused, or ''
   */
  spend(claims) {
    log.debug("Entering AgentTool.spend().");
    if (!Array.isArray(claims.authorization_details) ||
        !claims.authorization_details.length) {
      log.debug("Leaving AgentTool.spend(). No transaction.");
      return "";
    }
    const now = Date.now();
    this.spent.forEach((until, jti) => {
      if (until <= now) {
        this.spent.delete(jti);
      }
    });
    const jti = String(claims.jti || "");
    // Full of live ones: refused rather than one of them forgotten.
    if (!jti || this.spent.has(jti) ||
        this.spent.size >= CompanionProperties.LAB_SPENT) {
      log.debug("Leaving AgentTool.spend(). Used.");
      return "already-used";
    }
    this.spent.set(jti, claims.exp * 1000);
    log.debug("Leaving AgentTool.spend().");
    return "";
  }

  /**
   * One call.
   *
   * @param {string} name - the tool
   * @param {object} headers - the request's headers, names in lower case
   * @param {object} body - `{ arguments }`
   * @param {object} [known] - the token, where the caller of this has read it
   *   with `agentBearer()`: a proof of its key is good once, so it cannot be
   *   read here again
   * @returns {Promise<object>} `{ status, body }`
   */
  async call(name, headers, body, known) {
    log.debug("Entering AgentTool.call(). " + name);
    const tool = this.lab.tool(name);
    const args = (body && body.arguments) || {};
    const read = !tool ? { why: "no-such-tool" } : (known ||
      await this.lab.service.agentBearer(headers.authorization,
                                         tool.audience));
    let why = read.why || "";
    const call = { tool: tool, claims: read.claims, caller: read.caller,
                   arguments: args, headers: headers };
    for (let i = 0; !why && i < this.checks.length; i += 1) {
      why = await this.checks[i](call);
    }
    // The last thing asked, so a refused call uses nothing up.
    why = why || this.spend(read.claims);
    this.lab.note(Object.assign({ kind: "tool", tool: name, ok: !why,
      why: why, requestId: String(headers["x-request-id"] || ""),
      bearer: headers.authorization }, read.caller, tool && !why
      ? { audience: tool.audience } : {}));
    log.debug("Leaving AgentTool.call(). " + (why || "Called."));
    const no = read.why || why === NOT_ASKED ? refusalStatus(why)
      : HttpStatus.FORBIDDEN;
    return why ? { status: no,
                   body: { ok: false, reason: why } }
      : { status: HttpStatus.OK, body: Object.assign({ ok: true, tool: name,
          arguments: args, operation: tool.operation,
          resource: tool.resource, audience: tool.audience,
          scope: read.claims.scope, txn: call.txn || "",
          transaction: (read.claims.authorization_details || [])[0] || null },
        read.caller) };
  }
}

module.exports = { AgentTool: AgentTool, carried: carried };
