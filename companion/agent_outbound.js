// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_outbound.js
//
// ===========================================================================
// THE GATEWAY AN AGENT'S REQUESTS LEAVE ANOTHER ORGANIZATION BY (#3028):
// `POST /agent-lab/labs/{lab}/outbound/{route}`.
//
// It passes a request on to the one address its route names, as it arrived,
// and the answer back. It reads no token and asks nobody: whether the request
// is let in is for the organization it goes to. A proof the agent signed is
// for that address, so it is passed on too.
//
// `_outbound` names the routes, and each only where the companion was told
// that an agent may dial.
// ===========================================================================

const util = require("./companion_util.js");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { BAD_REQUEST: 400, BAD_GATEWAY: 502,
                     METHOD_NOT_ALLOWED: 405 };

const log = util.logger("iya-sts-companion-agent-outbound");

// What belongs to one connection, and not to the message.
const HOP = ["host", "connection", "content-length", "transfer-encoding",
             "keep-alive", "accept-encoding"];
const BACK = ["content-type", "mcp-session-id", "www-authenticate"];

/**
 * The outbound gateway of one lab.
 */
class AgentOutbound {
  /**
   * @param {object} lab - the lab: `arrivals` and `assistant`
   */
  constructor(lab) {
    log.debug("Entering AgentOutbound.constructor().");
    this.lab = lab;
    this.routes = new Map();
    log.debug("Leaving AgentOutbound.constructor().");
  }

  /**
   * Takes the routes.
   *
   * @param {object[]} given - `[{ name, url }]`
   * @returns {string} why they were refused, or ''
   */
  setup(given) {
    log.debug("Entering AgentOutbound.setup(). " + given.length);
    const why = given.map((one) => {
      return one.name ? this.lab.assistant.dialer.refusalOf(String(one.url))
        : "a route is { name, url }";
    }).filter(Boolean)[0] || "";
    if (!why) {
      this.routes = new Map(given.map(function (one) {
        return [String(one.name), String(one.url)];
      }));
    }
    log.debug("Leaving AgentOutbound.setup(). " + why);
    return why;
  }

  /**
   * One request on its way out.
   *
   * @param {string} name - the route
   * @param {object} request - `{ method, url, headers, text }`
   * @returns {Promise<object|null>} `{ status, headers, text }`, or null
   *   when there is no such route
   */
  async handle(name, request) {
    log.debug("Entering AgentOutbound.handle(). " + name);
    const url = this.routes.get(name);
    if (!url) {
      log.debug("Leaving AgentOutbound.handle(). No such route.");
      return null;
    }
    const row = this.lab.arrivals.add("outbound:" + name, request);
    if (request.method !== "POST") {
      row.why = "only-post";
      log.debug("Leaving AgentOutbound.handle(). Not a POST.");
      return { status: HttpStatus.METHOD_NOT_ALLOWED, headers: {}, text: "" };
    }
    const headers = {};
    Object.keys(request.headers).forEach(function (one) {
      if (HOP.indexOf(one) < 0) {
        headers[one] = request.headers[one];
      }
    });
    let r = null;
    try {
      r = await this.lab.assistant.dial(url, { method: "POST",
        headers: headers, body: request.text });
    } catch (e) {
      log.debug("Caught in AgentOutbound.handle(): " +
                ((e && e.message) || e));
      log.warn("agent lab: outbound " + name + " got no answer: " +
               ((e && e.stack) || e));
    }
    row.ok = !!r && r.status < HttpStatus.BAD_REQUEST;
    row.why = row.ok ? "" : (r ? "answered-" + r.status : "no-answer");
    const back = {};
    BACK.forEach(function (one) {
      if (r && r.headers[one]) {
        back[one] = r.headers[one];
      }
    });
    log.debug("Leaving AgentOutbound.handle(). " + row.ok);
    return r ? { status: r.status, headers: back, text: r.text }
      : { status: HttpStatus.BAD_GATEWAY, headers: {}, text: "" };
  }
}

module.exports = { AgentOutbound: AgentOutbound };
