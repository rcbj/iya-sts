// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_arrivals.js
//
// ===========================================================================
// WHAT REACHED EACH PARTY OF A LAB (#3028): every request a service, the
// model provider, an agent or the back end was sent, as it arrived.
//
// A test asserts on this and never on what somebody says they sent. A row
// says who it reached, whether it was let in and why not, the claims of the
// token that came with it, and what was asked.
//
// NO ROW THAT IS ANSWERED CARRIES A CREDENTIAL. The raw request is kept in
// memory for one question only: `POST _arrived` names values it knows
// (`{ secrets: { name: value } }`), and each row answers the NAMES of those
// that were in it, in the address, in a header, in the body or inside a
// Basic credential. The values are compared and dropped, never logged.
// ===========================================================================

const util = require("./companion_util.js");
const CompanionProperties = require("./properties");

const log = util.logger("iya-sts-companion-agent-arrivals");

/**
 * The requests that reached one lab's parties.
 */
class AgentArrivals {
  constructor() {
    log.debug("Entering AgentArrivals.constructor().");
    this.rows = [];
    this.next = 1;
    log.debug("Leaving AgentArrivals.constructor().");
  }

  /**
   * Keeps one request. The caller completes the row it is handed.
   *
   * @param {string} party - who it reached, as `service:payroll`
   * @param {object} request - `{ method, url, headers, text }`
   * @returns {object} the row: `ok`, `why`, `claims`, `asked` are its
   *   caller's to set
   */
  add(party, request) {
    log.debug("Entering AgentArrivals.add(). " + party);
    const headers = request.headers || {};
    const basic = /^Basic (\S+)$/i.exec(headers.authorization || "");
    const row = { seq: this.next, at: new Date().toISOString(),
      party: party, method: String(request.method || "POST"),
      headers: Object.keys(headers).sort(), ok: false, why: "",
      asked: "", claims: null };
    this.next += 1;
    // Not enumerable, so no answer and no log line can carry it.
    Object.defineProperty(row, "raw", { enumerable: false, value: [
      String(request.url || ""), JSON.stringify(headers),
      String(request.text || ""),
      basic ? Buffer.from(basic[1], "base64").toString("utf8") : ""
    ].join("\n") });
    this.rows.push(row);
    this.rows.splice(0, this.rows.length - CompanionProperties.LAB_ARRIVALS);
    log.debug("Leaving AgentArrivals.add().");
    return row;
  }

  /**
   * The rows after one, each with the names of the values that were in it.
   *
   * @param {object} asked - `{ after, party, secrets }`, all optional
   * @returns {object} `{ last, rows }`
   */
  answer(asked) {
    log.debug("Entering AgentArrivals.answer().");
    const secrets = asked.secrets && typeof asked.secrets === "object"
      ? asked.secrets : {};
    const names = Object.keys(secrets).filter(function (name) {
      return String(secrets[name]).length > 0;
    });
    const after = Number(asked.after) || 0;
    const rows = this.rows.filter(function (row) {
      return row.seq > after && (!asked.party || row.party === asked.party);
    }).map(function (row) {
      return Object.assign({}, row, { holds: names.filter(function (name) {
        return row.raw.indexOf(String(secrets[name])) >= 0;
      }) });
    });
    log.debug("Leaving AgentArrivals.answer(). " + rows.length);
    return { last: this.next - 1, rows: rows };
  }
}

module.exports = { AgentArrivals: AgentArrivals };
