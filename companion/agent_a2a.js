// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_a2a.js
//
// ===========================================================================
// AN AGENT THAT OTHER AGENTS CAN ASK (#3028), over the Agent2Agent protocol,
// version 1.0, written from its public specification:
//
//   GET  /agent-lab/labs/{lab}/peers/{name}/.well-known/agent-card.json
//   POST /agent-lab/labs/{lab}/peers/{name}
//
// The card says where it is asked and with which binding (JSON-RPC), and
// that it takes a token of the realm. `SendMessage` hands it a task in
// words, and it answers a finished one. `GetTask` answers one again to the
// agent that sent it.
//
// IT TAKES ONLY A TOKEN ADDRESSED TO IT. It works on the authority that
// token carries: `agent_assistant.js` does the task, and exchanges that
// token for each of its own. So what it can reach is what was handed on.
//
// `ask()` is the other end, for an agent that has such a peer.
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");
const { NOT_ASKED, refusalStatus } = require("./agent_lab_service.js");
const CompanionProperties = require("./properties");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, UNAUTHORIZED: 401, BAD_REQUEST: 400 };

const log = util.logger("iya-sts-companion-agent-a2a");

const VERSION = "1.0";
const BINDING = "JSONRPC";
const CARD = "/.well-known/agent-card.json";
const INFO = "type.googleapis.com/google.rpc.ErrorInfo";
const RPC = { PARSE: -32700, REQUEST: -32600, METHOD: -32601,
              PARAMS: -32602, NO_TASK: -32001, VERSION: -32009 };

/**
 * The text of a message's or an artifact's parts.
 *
 * @param {object} holder - what has `parts`
 * @returns {string} the text
 */
function textOf(holder) {
  log.debug("Entering textOf().");
  const parts = (holder || {}).parts;
  log.debug("Leaving textOf().");
  return (Array.isArray(parts) ? parts : []).map(function (part) {
    return String((part || {}).text || "");
  }).join("");
}

/**
 * The agents of one lab that others can ask.
 */
class AgentPeers {
  /**
   * @param {object} lab - the lab: `service`, `arrivals`, `faultOf(party)`
   *   and `assistant`
   */
  constructor(lab) {
    log.debug("Entering AgentPeers.constructor().");
    this.lab = lab;
    this.peers = new Map();
    this.tasks = new Map();
    log.debug("Leaving AgentPeers.constructor().");
  }

  /**
   * Takes the peers a caller names.
   *
   * @param {object[]} given - `[{ name, agent, audience, description,
   *   skills, task, api }]`: `agent` is the lab's agent that does the work,
   *   `task` what it does it with, as `agent_assistant.js` takes it, and
   *   `api` (`{ client, secret }`) the application a token for it names,
   *   which is who a realm in product mode answers about that token: its
   *   agent's own, which signs with its key where no secret is given
   * @param {string} origin - the companion's address, with the lab's path
   * @returns {string} why they were refused, or ''
   */
  setup(given, origin) {
    log.debug("Entering AgentPeers.setup(). " + given.length);
    const whole = given.every((one) => {
      return one.name && one.task && this.lab.agent(String(one.agent));
    });
    if (whole) {
      this.peers = new Map(given.map(function (one) {
        const url = origin + "/peers/" + one.name;
        const row = Object.assign({}, one, { url: url,
          audience: String(one.audience || url),
          asksAs: String((one.api || {}).client || "") });
        delete row.api;
        return [String(one.name), row];
      }));
      given.forEach((one) => {
        // A peer that asks as its agent's own client signs with the key
        // the lab holds for it, and has no secret to keep.
        if (one.api && one.api.secret) {
          this.lab.service.secrets.set(String(one.api.client),
                                       String(one.api.secret));
        }
      });
    }
    log.debug("Leaving AgentPeers.setup(). " + whole);
    return whole ? "" : "a peer is { name, agent, task }";
  }

  /**
   * A peer's card.
   *
   * @param {object} peer - the peer
   * @returns {object} the AgentCard
   */
  card(peer) {
    log.debug("Entering AgentPeers.card().");
    log.debug("Leaving AgentPeers.card().");
    return { name: peer.name,
      description: String(peer.description || peer.name),
      version: "1.0.0",
      supportedInterfaces: [{ url: peer.url, protocolBinding: BINDING,
                              protocolVersion: VERSION }],
      capabilities: { streaming: false, pushNotifications: false },
      securitySchemes: { realm: { openIdConnectSecurityScheme: {
        openIdConnectUrl: this.lab.service.issuer +
          "/.well-known/openid-configuration" } } },
      securityRequirements: [{ schemes: { realm: { list: [] } } }],
      defaultInputModes: ["text/plain"], defaultOutputModes: ["text/plain"],
      skills: Array.isArray(peer.skills) && peer.skills.length ? peer.skills
        : [{ id: peer.name, name: peer.name, tags: ["agent"],
             description: String(peer.description || peer.name) }] };
  }

  /**
   * One request to a peer.
   *
   * @param {string} name - the peer
   * @param {string} path - what follows its address
   * @param {object} request - `{ method, url, headers, text, body }`
   * @returns {Promise<object|null>} `{ status, body, headers }`, or null
   *   when there is no such peer or path
   */
  async handle(name, path, request) {
    log.debug("Entering AgentPeers.handle(). " + name + path);
    const peer = this.peers.get(name);
    if (!peer || (request.method === "GET" ? path !== CARD
      : path !== "" && path !== "/")) {
      log.debug("Leaving AgentPeers.handle(). No such path.");
      return null;
    }
    if (request.method === "GET") {
      log.debug("Leaving AgentPeers.handle(). The card.");
      return { status: HttpStatus.OK, body: this.card(peer) };
    }
    const row = this.lab.arrivals.add("peer:" + name, request);
    const message = request.body;
    row.asked = String((message || {}).method || "");
    const read = await this.lab.service.agentBearer(
      request.headers.authorization, peer.audience);
    row.claims = read.claims || null;
    row.why = read.why || "";
    if (row.why) {
      log.debug("Leaving AgentPeers.handle(). " + row.why);
      if (row.why === NOT_ASKED) {
        return { status: refusalStatus(row.why), headers: {},
                 body: { error: "temporarily_unavailable" } };
      }
      return { status: HttpStatus.UNAUTHORIZED,
        body: { error: "invalid_token" },
        headers: { "WWW-Authenticate": "Bearer error=\"invalid_token\"" } };
    }
    const out = await this.answer(peer, read, request.headers, message);
    row.ok = !!out.result;
    row.why = out.error ? out.error.message : "";
    log.debug("Leaving AgentPeers.handle(). " + row.ok);
    return { status: HttpStatus.OK, body: Object.assign({ jsonrpc: "2.0",
      id: (message || {}).id === undefined ? null : message.id }, out) };
  }

  /**
   * One JSON-RPC message of an agent that was let in.
   *
   * @param {object} peer - the peer
   * @param {object} read - the caller's token
   * @param {object} headers - the request's headers
   * @param {object|null} message - the message
   * @returns {Promise<object>} `{ result }` or `{ error }`
   */
  async answer(peer, read, headers, message) {
    log.debug("Entering AgentPeers.answer().");
    const no = function (code, text, reason) {
      return { error: Object.assign({ code: code, message: text }, reason ? {
        data: [{ "@type": INFO, reason: reason, domain: "a2a-protocol.org" }]
      } : {}) };
    };
    if (!message || message.jsonrpc !== "2.0" ||
        typeof message.method !== "string") {
      log.debug("Leaving AgentPeers.answer(). Not a request.");
      return no(message ? RPC.REQUEST : RPC.PARSE, "Not a request.");
    }
    if (String(headers["a2a-version"] || "0.3") !== VERSION) {
      log.debug("Leaving AgentPeers.answer(). Another version.");
      return no(RPC.VERSION, "Version not supported.",
                "VERSION_NOT_SUPPORTED");
    }
    const params = message.params || {};
    const owner = JSON.stringify([peer.name, read.caller.subject,
                                  read.caller.agent]);
    if (message.method === "GetTask") {
      const held = this.tasks.get(String(params.id));
      log.debug("Leaving AgentPeers.answer(). GetTask.");
      return held && held.owner === owner ? { result: held.task }
        : no(RPC.NO_TASK, "Task not found.", "TASK_NOT_FOUND");
    }
    if (message.method !== "SendMessage") {
      log.debug("Leaving AgentPeers.answer(). No such method.");
      return no(RPC.METHOD, "No such method.");
    }
    const text = textOf(params.message);
    if (!text || !params.message.messageId ||
        params.message.role !== "ROLE_USER") {
      log.debug("Leaving AgentPeers.answer(). Not a message.");
      return no(RPC.PARAMS, "message needs a messageId, a role and text.");
    }
    const done = (await this.lab.assistant.run(String(peer.agent),
      Object.assign({}, peer.task, { message: text,
                                     subjectToken: read.token }))).body;
    const finished = done.status === "done";
    const task = { id: crypto.randomUUID(),
      contextId: String(params.message.contextId || crypto.randomUUID()),
      status: { state: finished ? "TASK_STATE_COMPLETED"
        : "TASK_STATE_FAILED", timestamp: new Date().toISOString() },
      artifacts: finished ? [{ artifactId: crypto.randomUUID(),
        name: "answer", parts: [{ text: done.answer }] }] : [] };
    while (this.tasks.size >= CompanionProperties.LAB_RUNS) {
      this.tasks.delete(this.tasks.keys().next().value);
    }
    this.tasks.set(task.id, { owner: owner, task: task,
                              steps: done.steps || [] });
    log.debug("Leaving AgentPeers.answer(). " + task.status.state);
    return { result: { task: task } };
  }

  /**
   * What each peer's agent did in its tasks, for the test.
   *
   * @returns {object[]} `[{ id, state, steps }]`
   */
  steps() {
    log.debug("Entering AgentPeers.steps().");
    log.debug("Leaving AgentPeers.steps().");
    return Array.from(this.tasks.values()).map(function (one) {
      return { id: one.task.id, state: one.task.status.state,
               steps: one.steps };
    });
  }
}

/**
 * Asks an agent something, by its card.
 *
 * @param {Function} send - `(url, options)` answering `{ status, text }`
 * @param {object} peer - `card`, the card's address; `url`, where it is
 *   asked when the gateway in front leaves the card's address as it was
 * @param {object} headers - what lets the caller in
 * @param {string} text - what is asked
 * @returns {Promise<object>} `{ status, text }`, or `{ status, error }`
 */
async function ask(send, peer, headers, text) {
  log.debug("Entering ask().");
  const said = Object.assign({ "A2A-Version": VERSION,
                               Accept: "application/json" }, headers);
  const got = await send(peer.card, { headers: said });
  if (got.status !== HttpStatus.OK) {
    log.debug("Leaving ask(). No card.");
    return { status: got.status, error: "no card: " +
      got.text.slice(0, 200) };
  }
  const way = (JSON.parse(got.text).supportedInterfaces || []).filter(
    function (one) {
      return one.protocolBinding === BINDING &&
        one.protocolVersion === VERSION;
    })[0];
  if (!way) {
    log.debug("Leaving ask(). No way to ask.");
    return { status: got.status, error: "the card offers no JSON-RPC 1.0" };
  }
  const r = await send(peer.url || way.url, { method: "POST",
    headers: Object.assign({ "Content-Type": "application/json" }, said),
    body: JSON.stringify({ jsonrpc: "2.0", id: crypto.randomUUID(),
      method: "SendMessage", params: { message: { role: "ROLE_USER",
        messageId: crypto.randomUUID(), parts: [{ text: text }] } } }) });
  let answer = {};
  try {
    answer = JSON.parse(r.text);
  } catch (e) {
    // Not JSON: a refusal by whoever is in front. The status says it.
    log.debug("Caught in ask(): " + ((e && e.message) || e));
  }
  const task = (answer.result || {}).task;
  const ended = task && task.status.state === "TASK_STATE_COMPLETED";
  log.debug("Leaving ask(). " + ended);
  return ended ? { status: r.status, text: (task.artifacts || [])
    .map(textOf).join("\n") } : { status: r.status,
    error: String((answer.error || {}).message || (task
      ? task.status.state : "refused")) };
}

module.exports = { AgentPeers: AgentPeers, ask: ask };
