// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_mcp.js
//
// ===========================================================================
// THE MODEL CONTEXT PROTOCOL OVER HTTP (#3028), both ends: the messages a
// tool server answers, and a client. Written from the public specification,
// for both of the ways it has worked:
//
//   2025-11-25 and earlier   `initialize`, then `notifications/initialized`,
//                            and an `Mcp-Session-Id` where a server gives one
//   2026-07-28               no handshake and no session. Each request says
//                            its version, in `_meta` and in the
//                            `MCP-Protocol-Version` header, and its method in
//                            `Mcp-Method`. `server/discover` is answered.
//
// THE CLIENT speaks the earlier one, which every gateway the tests run
// takes, unless it is told the later. The server answers whichever it is
// spoken to in.
//
// In the later one a call can be answered "input required" with a
// `requestState`: nothing ran, and the client sends the same call again with
// that state (Multi Round-Trip Requests). `request()` answers that result as
// any other, and whoever called decides when to send it again.
//
// Neither end knows what a tool does or who may call it: the server is given
// `list()` and `call()`, and the client a function that sends.
// ===========================================================================

const util = require("./companion_util.js");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, ACCEPTED: 202, BAD_REQUEST: 400,
                     NOT_FOUND: 404 };

const log = util.logger("iya-sts-companion-agent-mcp");

const LEGACY = ["2025-11-25", "2025-06-18", "2025-03-26"];
const MODERN = "2026-07-28";
const META = "io.modelcontextprotocol/";
const ABOUT = { name: "companion-agent", version: "1.0.0" };
const RPC = { PARSE: -32700, REQUEST: -32600, METHOD: -32601,
              PARAMS: -32602, REFUSED: -32001, HEADERS: -32020,
              VERSION: -32022 };

/**
 * One JSON-RPC answer.
 *
 * @param {number} status - the HTTP status
 * @param {object} message - the request
 * @param {object} member - `{ result }` or `{ error }`
 * @returns {object} `{ status, body }`
 */
function reply(status, message, member) {
  log.debug("Entering reply(). " + status);
  log.debug("Leaving reply().");
  return { status: status, body: Object.assign({ jsonrpc: "2.0",
    id: message && message.id !== undefined ? message.id : null },
  member) };
}

/**
 * Why a 2026-07-28 request is not one, or null.
 *
 * @param {object} headers - the request's headers, names in lower case
 * @param {object} message - the message
 * @param {string} asked - the version it says it speaks
 * @returns {object|null} the JSON-RPC error
 */
function mismatch(headers, message, asked) {
  log.debug("Entering mismatch().");
  let out = null;
  if (asked !== MODERN) {
    out = { code: RPC.VERSION, message: "Unsupported protocol version",
      data: { supported: [MODERN].concat(LEGACY), requested: asked } };
  } else if (headers["mcp-protocol-version"] !== asked ||
             headers["mcp-method"] !== message.method ||
             (message.method === "tools/call" &&
              headers["mcp-name"] !== (message.params || {}).name)) {
    out = { code: RPC.HEADERS, message: "The headers and the message differ" };
  }
  log.debug("Leaving mismatch(). " + (out ? out.code : "None."));
  return out;
}

/**
 * Answers one message for a tool server.
 *
 * @param {object} server - `{ name, list(), call(name, arguments) }`; `list`
 *   answers the tools, `call` answers `{ result }` or `{ error }`
 * @param {object} headers - the request's headers, names in lower case
 * @param {object|null} message - the message, null when it could not be read
 * @returns {Promise<object>} `{ status, body }`
 */
async function serve(server, headers, message) {
  log.debug("Entering serve(). " + (message && message.method));
  if (!message || message.jsonrpc !== "2.0" ||
      typeof message.method !== "string") {
    log.debug("Leaving serve(). Not a request.");
    return reply(HttpStatus.BAD_REQUEST, message, { error: {
      code: message ? RPC.REQUEST : RPC.PARSE,
      message: "Not a JSON-RPC request." } });
  }
  if (message.id === undefined) {
    log.debug("Leaving serve(). A notification.");
    return { status: HttpStatus.ACCEPTED, body: null };
  }
  const params = message.params && typeof message.params === "object"
    ? message.params : {};
  const asked = (params._meta || {})[META + "protocolVersion"];
  const wrong = asked === undefined ? null
    : mismatch(headers, message, String(asked));
  if (wrong) {
    log.debug("Leaving serve(). " + wrong.code);
    return reply(HttpStatus.BAD_REQUEST, message, { error: wrong });
  }
  const about = { name: server.name, version: "1.0.0" };
  const modern = asked !== undefined;
  let out = null;
  if (message.method === "server/discover" && modern) {
    out = { result: { supportedVersions: [MODERN].concat(LEGACY),
      capabilities: { tools: {} }, ttlMs: 0, cacheScope: "private" } };
  } else if (message.method === "initialize" && !modern) {
    out = { result: { protocolVersion:
      LEGACY.indexOf(params.protocolVersion) >= 0 ? params.protocolVersion
        : LEGACY[0],
    capabilities: { tools: { listChanged: false } }, serverInfo: about } };
  } else if (message.method === "ping" && !modern) {
    out = { result: {} };
  } else if (message.method === "tools/list") {
    out = { result: Object.assign({ tools: await server.list() },
      modern ? { ttlMs: 0, cacheScope: "private" } : {}) };
  } else if (message.method === "tools/call") {
    out = await server.call(String(params.name || ""),
                            params.arguments || {});
  }
  if (out && out.result && modern) {
    out.result.resultType = "complete";
    out.result._meta = { [META + "serverInfo"]: about };
  }
  log.debug("Leaving serve(). " + (out ? "Answered." : "No such method."));
  return out ? reply(HttpStatus.OK, message, out)
    : reply(modern ? HttpStatus.NOT_FOUND : HttpStatus.OK, message,
            { error: { code: RPC.METHOD, message: "No such method." } });
}

/**
 * The message with an id in an answer that is JSON or an event stream.
 *
 * @param {string} text - the body
 * @param {*} id - the request's id
 * @returns {object} the message, or {} when there is none
 */
function messageIn(text, id) {
  log.debug("Entering messageIn().");
  const frames = text.split(/\r?\n/).filter(function (line) {
    return line.indexOf("data:") === 0;
  }).map(function (line) {
    return line.slice(5).trim();
  });
  let found = {};
  (frames.length ? frames : [text]).forEach(function (one) {
    try {
      const value = JSON.parse(one);
      if (value && value.id === id) {
        found = value;
      }
    } catch (e) {
      // Not a message. The caller reads that there was none.
      log.debug("Caught in messageIn(): " + ((e && e.message) || e));
    }
  });
  log.debug("Leaving messageIn().");
  return found;
}

/**
 * A client of one MCP endpoint.
 */
class McpClient {
  /**
   * @param {Function} send - `(url, options)` answering `{ status, headers,
   *   text }`
   * @param {string} url - the endpoint
   * @param {object} headers - sent with every message
   * @param {string} [version] - "2026-07-28" to speak that one
   */
  constructor(send, url, headers, version) {
    log.debug("Entering McpClient.constructor().");
    this.send = send;
    this.url = url;
    this.headers = headers;
    this.session = "";
    this.modern = version === MODERN;
    this.version = this.modern ? MODERN : LEGACY[1];
    this.next = 0;
    log.debug("Leaving McpClient.constructor().");
  }

  /**
   * One message.
   *
   * @param {string} method - the method
   * @param {object|null} params - its parameters; null sends a notification
   * @returns {Promise<object>} `{ status, result, error }`
   */
  async request(method, params) {
    log.debug("Entering McpClient.request(). " + method);
    const message = { jsonrpc: "2.0", method: method };
    if (params) {
      this.next += 1;
      Object.assign(message, { id: this.next, params: this.modern
        ? Object.assign({}, params, { _meta: Object.assign({},
          params._meta, { [META + "protocolVersion"]: MODERN,
            [META + "clientInfo"]: ABOUT,
            [META + "clientCapabilities"]: {} }) }) : params });
    }
    const named = !this.modern ? {} : Object.assign({ "Mcp-Method": method },
      params && params.name ? { "Mcp-Name": params.name } : {});
    const r = await this.send(this.url, { method: "POST",
      headers: Object.assign({ "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": this.version },
      this.session ? { "Mcp-Session-Id": this.session } : {}, named,
      this.headers),
      body: JSON.stringify(message) });
    this.session = String((r.headers || {})["mcp-session-id"] ||
                          this.session);
    const said = messageIn(r.text, message.id);
    log.debug("Leaving McpClient.request(). " + r.status);
    // An approval demand is a short JSON object that has to stay whole.
    // Anything else is still cut, so a refusal cannot carry a token.
    const keep = r.text.indexOf("approval_required") >= 0 ? 1200 : 300;
    return { status: r.status, result: said.result || null,
      error: said.error || (said.result || !params ? null
        : { message: r.text.slice(0, keep) }) };
  }

  /**
   * The handshake, where the version has one.
   *
   * @returns {Promise<object>} what `initialize` answered
   */
  async open() {
    log.debug("Entering McpClient.open().");
    if (this.modern) {
      log.debug("Leaving McpClient.open(). None.");
      return { status: HttpStatus.OK, result: {}, error: null };
    }
    const r = await this.request("initialize", {
      protocolVersion: this.version, capabilities: {},
      clientInfo: ABOUT });
    if (r.result) {
      this.version = r.result.protocolVersion || this.version;
      await this.request("notifications/initialized", null);
    }
    log.debug("Leaving McpClient.open(). " + r.status);
    return r;
  }
}

module.exports = { serve: serve, McpClient: McpClient, RPC: RPC };
