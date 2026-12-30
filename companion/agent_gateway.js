// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_gateway.js
//
// ===========================================================================
// THE GATEWAY IN FRONT OF THE LAB'S TOOLS (#3028, section 11): MCP over HTTP
// at `POST /agent-lab/mcp`, and the external-authorization check at
// `POST /agent-lab/ext-authz`.
//
// THE REALM DECIDES. The gateway holds no policy. For a caller whose token
// the realm issued for this gateway, it asks AuthZEN about the agent, on the
// delegation and the session the TOKEN names, and:
//
//   `tools/list`   one question for each tool, about seeing it. A tool the
//                  answer is no for is left out.
//   `tools/call`   another question, about the tool's own operation. On a
//                  yes, the gateway exchanges the caller's token (RFC 8693)
//                  as the agent it is itself, for a token addressed to that
//                  one tool, and calls the tool with it.
//
// A TOOL THERE IS NOT IS REFUSED AS ONE THE REALM DOES NOT PERMIT, in the
// same words, so that a guess at a name tells the caller nothing.
//
// NO ANSWER IS NOT A YES, AND NOT A NO EITHER. Where the realm did not answer
// the question, nothing is listed and nothing is called, and the caller is
// told that it could not be asked. A list with the tool left out would say
// that there is none. The realm is asked about a name there is no tool of as
// well, so that this answer does not tell the two apart. A token that could
// not be looked at, because the realm's keys could not be read, is the same.
//
// NO CALLER IS LET IN ON ITS TOKEN ALONE. A tool call waits for the realm's
// decision; a model and another agent have none, so the realm is asked whether
// the token is still good. What the realm said by itself (`agent_signals.js`)
// stops a caller before that. `POST _fault`'s `signature-only` is the gateway
// that does neither, to show what it lets through until a token expires.
//
// THE CALLER'S TOKEN GOES NO FURTHER, and neither does a decision: nothing
// is remembered between two calls, so a delegation revoked between them
// stops the second.
//
// AN APPROVAL IS THE AGENT'S TO ASK FOR, unless the lab says `approvals:
// "gateway"` (below). A call that needs one is answered `approval_required`,
// with the operation and the resource, as the realm answers a published
// gateway's external authorization. The agent asks for its own token with
// the transaction, and the person is asked there. The gateway exchanges the
// token it is sent, and asks nothing in that exchange: a token issued on an
// approval gives the one token for that transaction. What was approved is in
// that token, and the tool holds the arguments against it.
//
// WHERE THE GATEWAY ASKS (rcbj, 2026-12-28: both ways are supported), it
// names the transaction in its own exchange, standing in for the agent. The
// approval is of the AGENT's delegation, and the token the realm then issues
// is for the tool and that one operation. The caller is answered MCP's
// `input_required` with a `requestState`, and sends the same call again with
// it. What the person is shown is the call's arguments: the reason that a
// consequential operation has to give is one of them, as only the agent
// knows it. Only a caller that speaks MCP 2026-07-28 is: another could take that
// for the tool's result, and is answered `approval_required`. The state is an
// identifier and a keyed hash of it and the call, so the gateway remembers
// nothing here either: it permits nothing, and another call cannot use it.
//
// A TOKEN BOUND TO A KEY needs a proof of the key for each request (RFC
// 9449), and is refused as a plain bearer.
//
// A NO THAT A PERSON CAN LIFT SAYS SO, in an obligation this gateway
// declares it can carry out. The caller is told what to ask for, and
// `_meta.authorization_details` in the call changes nothing. Any other no is
// final.
//
// `Txn-Token` is passed on as it arrived, beside the tool's access token.
//
// PASSTHROUGH IS THE WRONG WAY, KEPT TO BE REFUSED: in that mode the
// inbound bearer is forwarded unread. The tool is what refuses it.
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");
const { NOT_ASKED, refusalStatus } = require("./agent_lab_service.js");
const { transactionOf } = require("./agent_assistant.js");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, ACCEPTED: 202, BAD_REQUEST: 400,
                     UNAUTHORIZED: 401, FORBIDDEN: 403,
                     SERVICE_UNAVAILABLE: 503 };

const log = util.logger("iya-sts-companion-agent-gateway");

const PROTOCOL = "2025-06-18";
// The version whose clients send a call again when they are asked to.
const WAITING = "2026-07-28";
const RPC = { PARSE: -32700, REQUEST: -32600, METHOD: -32601,
              PARAMS: -32602, REFUSED: -32001 };

const APPROVAL = "urn:sts:xacml:obligation:agent-approval";

const SAID = {
  "approval-needed": "A person has to approve this first. Ask for a token " +
    "for it, with an agent_transaction in authorization_details, and send " +
    "the request again with that token.",
  "not-permitted": "The realm did not permit the call.",
  [NOT_ASKED]: "The realm could not be asked just now. Try again.",
  "approval-pending": "The call waits for a person to approve it.",
  "not-approved": "The call was not approved.",
  "not-exchanged": "The realm issued no token for the tool.",
  "tool-refused": "The tool refused the call."
};

/**
 * The gateway of one lab.
 */
class AgentGateway {
  /**
   * @param {object} lab - the lab: `service`, `config`, `tool(name)`,
   *   `note(row)` and `callTool(name, headers, body)`
   */
  constructor(lab) {
    log.debug("Entering AgentGateway.constructor().");
    this.lab = lab;
    this.stateKey = crypto.randomBytes(32);
    log.debug("Leaving AgentGateway.constructor().");
  }

  /**
   * Lets a caller in, or not: its token is an agent's for this place, and the
   * realm has not said since that the agent is to stop.
   *
   * @param {string} authorization - the header
   * @param {string} audience - whose token it has to be
   * @param {boolean|string} [asks] - whether the realm is asked about the
   *   token now, and as which client where that is not the gateway's own
   *   API. A caller that needs a decision of the realm next is not asked
   *   about twice
   * @param {object} [shown] - what it shows of its token's key, as `shown()`
   * @returns {Promise<object>} as `agentBearer()`
   */
  async enter(authorization, audience, asks, shown) {
    log.debug("Entering AgentGateway.enter().");
    // Only an agent's token: a gateway is an application, and acts for
    // nobody who comes to it themselves (rcbj, 2026-12-28).
    const read = await this.lab.service.agentBearer(authorization, audience,
                                                    shown);
    if (this.lab.faultOf("gateway") === "signature-only") {
      log.debug("Leaving AgentGateway.enter(). On the token alone.");
      return read;
    }
    let why = read.why || (this.lab.signals.stopped(read) ? "stopped" : "");
    if (!why && asks) {
      const now = await this.lab.service.introspect(
        asks === true ? this.lab.config.gateway.asksAs : asks, read.token);
      why = now && now.active === true ? "" : now ? "not-active"
        : "not-established";
    }
    log.debug("Leaving AgentGateway.enter(). " + why);
    return why ? { why: why, caller: read.caller } : read;
  }

  /**
   * One question to the realm.
   *
   * @param {object} read - the caller's token, as `agentBearer()` read it
   * @param {object} tool - the tool
   * @param {string} operation - what the agent would do with it
   * @returns {Promise<object>} `{ permit, requestId, approval }`; `approval`
   *   is what the realm said of a person's approval, or null
   */
  async decide(read, tool, operation) {
    log.debug("Entering AgentGateway.decide(). " + tool.name);
    const requestId = crypto.randomUUID();
    const caller = read.caller;
    const named = { session: caller.session, delegation: caller.delegation };
    const details = read.claims.authorization_details;
    if (Array.isArray(details) && details.length === 1) {
      Object.assign(named, { transaction: details[0],
        scopes: String(read.claims.scope || "").split(" ").filter(Boolean),
        audiences: [].concat(read.claims.aud) });
    }
    // A token this gateway was issued standing in for the agent has the
    // gateway on top of its chain: the agent is the first that is not this
    // gateway, in either of its subject forms, or by its agent's name where
    // it is registered as one.
    const self = String(this.lab.config.gateway.client || "");
    const urn = String(this.lab.config.gateway.urn || "");
    const agent = (caller.chain || []).filter(function (one) {
      return one !== self && one !== "urn:sts:client:" + self &&
        (!urn || one !== urn);
    })[0] || caller.agent;
    const got = await this.lab.service.evaluate({
      subject: { type: "agent", id: agent },
      action: { name: operation },
      resource: { type: "tool", id: tool.resource },
      context: { sts_agent: named,
                 supported_obligations: ["custom"] } }, requestId,
    // It asks as itself: the gateway's one application holds the evaluate
    // permission, and no other client asks for it.
    self);
    const asks = got.permit ? null : got.obligations.map(function (one) {
      return one.properties || {};
    }).filter(function (one) {
      return one.xacml_obligation === APPROVAL;
    })[0] || null;
    this.lab.note(Object.assign({ kind: "decision", tool: tool.name,
      operation: operation, ok: got.permit, requestId: requestId,
      approval: asks ? String(asks.approval) : "",
      decision: String(got.context.decision_id || "") }, caller));
    log.debug("Leaving AgentGateway.decide(). " + got.permit);
    return { permit: got.permit, answered: got.answered,
             requestId: requestId, approval: asks };
  }

  /**
   * The tools the caller may see.
   *
   * @param {object} read - the caller's token
   * @returns {Promise<object>} the JSON-RPC `result` or `error` member
   */
  async list(read) {
    log.debug("Entering AgentGateway.list().");
    const tools = this.lab.config.tools;
    const seen = await Promise.all(tools.map((tool) => {
      return this.decide(read, tool, this.lab.config.discovery);
    }));
    if (seen.some(function (one) {
      return !one.answered;
    })) {
      log.debug("Leaving AgentGateway.list(). Not asked.");
      return { error: { code: RPC.REFUSED, message: SAID[NOT_ASKED],
                        data: { reason: NOT_ASKED } } };
    }
    log.debug("Leaving AgentGateway.list().");
    return { result: { tools: tools.filter(function (tool, i) {
      return seen[i].permit;
    }).map(function (tool) {
      return { name: tool.name, description: tool.description,
               inputSchema: { type: "object" } };
    }) } };
  }

  /**
   * Exchanges the caller's token for the tool's, where the token was issued.
   * Where the film's assistant redeems its assertion at the payroll
   * service's server, that server issued it, and an approval it carries is
   * that server's alone: two servers of one realm share no allow.
   *
   * ONE EXCHANGE PER SERVICE, AS A PUBLISHED GATEWAY MAKES IT: the audience
   * is the service's, and the scope is every scope of the service's tools,
   * in the order they are configured, whichever tool is called.
   * agentgateway's `backendAuth.oauthTokenExchange` is configured the same
   * way, with one fixed list of scopes for a target. The realm keeps of them
   * what the delegation and the policies allow. So the same token presented
   * again is the same request again, byte for byte: the same client, the
   * same subject token, audience and scope, no authorization_details and no
   * requested_token_type. A token issued on an approval is exchanged that
   * way too, and a scope list of the one operation alone would ask the
   * realm for that operation with no transaction named.
   *
   * @param {object} read - the caller's token
   * @param {object} tool - the tool
   * @param {object} [transaction] - what a person is asked to approve, sent
   *   as the exchange's `authorization_details`; the scope is the service's
   *   whole list all the same, and the realm keeps of it what the approval
   *   and the delegation allow
   * @returns {Promise<object>} as `AgentLabService.exchange()`
   */
  exchangeFor(read, tool, transaction) {
    log.debug("Entering AgentGateway.exchangeFor(). " + tool.name);
    const film = this.lab.film;
    const server = film && film.redeems
      ? { server: { endpoint: film.redeem, issuer: film.audience } } : {};
    const scopes = [];
    this.lab.config.tools.forEach(function (one) {
      if (one.audience === tool.audience && one.scope &&
          scopes.indexOf(one.scope) < 0) {
        scopes.push(one.scope);
      }
    });
    log.debug("Leaving AgentGateway.exchangeFor(). " + scopes.length);
    return this.lab.service.exchange(this.lab.config.gateway.client,
      read.token, Object.assign({ audience: tool.audience,
                                  scope: scopes.join(" ") },
      transaction ? { details: [transaction] } : {}, server));
  }

  /**
   * What the caller sends back with a call that waits.
   *
   * @param {string} id - the transaction's
   * @param {object} read - the caller's token
   * @param {object} tool - the tool
   * @param {object} args - the call's arguments
   * @returns {string} the state
   */
  stateOf(id, read, tool, args) {
    log.debug("Entering AgentGateway.stateOf().");
    const caller = read.caller;
    const mac = crypto.createHmac("sha256", this.stateKey).update(
      JSON.stringify([id, caller.agent, caller.session, caller.delegation,
        tool.name, Object.keys(args).sort().map(function (name) {
          return [name, args[name]];
        })])).digest("base64url");
    log.debug("Leaving AgentGateway.stateOf().");
    return id + "." + mac;
  }

  /**
   * Asks for the approval of one call, standing in for the agent, and calls
   * the tool once the person has given it.
   *
   * @param {object} read - the caller's token
   * @param {object} tool - the tool
   * @param {object} params - the MCP parameters
   * @param {object} headers - the request's headers
   * @param {string} requestId - the decision's request id
   * @returns {Promise<object>} `{ result }`, `{ waits }`, the state to send
   *   back, or `{ reason, error }`
   */
  async approve(read, tool, params, headers, requestId) {
    log.debug("Entering AgentGateway.approve(). " + tool.name);
    const args = params.arguments || {};
    const sent = String(params.requestState || "");
    const id = sent ? sent.split(".")[0] : crypto.randomUUID();
    const state = this.stateOf(id, read, tool, args);
    const given = Buffer.from(sent);
    const good = Buffer.from(state);
    if (sent && (given.length !== good.length ||
                 !crypto.timingSafeEqual(given, good))) {
      log.debug("Leaving AgentGateway.approve(). Another call's state.");
      return { reason: "not-approved" };
    }
    const got = await this.exchangeFor(read, tool, transactionOf(id,
      { actions: [tool.operation], identifier: tool.resource }, args));
    this.lab.note(Object.assign({ kind: "exchange", tool: tool.name,
      ok: !got.error, why: got.error || "", audience: tool.audience,
      requestId: requestId }, read.caller));
    if (got.error) {
      log.debug("Leaving AgentGateway.approve(). " + got.error);
      return got.error === "authorization_pending" ||
        got.error === "slow_down" ? { waits: state }
        : { reason: got.error === "access_denied" ? "not-approved"
          : "not-exchanged", error: got.error };
    }
    const out = await this.forward(tool.name, "Bearer " + got.token, params,
                                   headers, requestId);
    log.debug("Leaving AgentGateway.approve().");
    return out;
  }

  /**
   * Calls a tool for the agent whose token it was sent.
   *
   * @param {object} read - the caller's token
   * @param {object} tool - the tool
   * @param {object} params - the MCP parameters
   * @param {object} headers - the request's headers
   * @returns {Promise<object>} `{ result }`, `{ waits }`, or `{ reason, error,
   *   approval }`
   */
  async invoke(read, tool, params, headers) {
    log.debug("Entering AgentGateway.invoke(). " + tool.name);
    const decided = await this.decide(read, tool, tool.operation);
    if (!decided.permit && decided.approval &&
        this.lab.config.gateway.approvals === "gateway" &&
        headers["mcp-protocol-version"] === WAITING) {
      log.debug("Leaving AgentGateway.invoke(). Asking for the approval.");
      return this.approve(read, tool, params, headers, decided.requestId);
    }
    if (!decided.permit) {
      log.debug("Leaving AgentGateway.invoke(). Not permitted.");
      return decided.approval
        ? { reason: "approval-needed", error: "approval_required",
            approval: { actions: [tool.operation],
                        identifier: tool.resource } }
        : { reason: decided.answered ? "not-permitted" : NOT_ASKED };
    }
    const got = await this.exchangeFor(read, tool);
    this.lab.note(Object.assign({ kind: "exchange", tool: tool.name,
      ok: !got.error, why: got.error || "", audience: tool.audience,
      requestId: decided.requestId }, read.caller));
    if (got.error) {
      log.debug("Leaving AgentGateway.invoke(). " + got.error);
      return { reason: got.error === "authorization_pending"
        ? "approval-pending" : "not-exchanged", error: got.error };
    }
    const out = await this.forward(tool.name, "Bearer " + got.token, params,
                                   headers, decided.requestId);
    log.debug("Leaving AgentGateway.invoke().");
    return out;
  }

  /**
   * Sends one call to a tool.
   *
   * @param {string} name - the tool
   * @param {string} authorization - the header it gets
   * @param {object} params - the MCP parameters
   * @param {object} headers - the request's headers
   * @param {string} requestId - the decision's request id, or ''
   * @returns {Promise<object>} `{ result }`, or `{ reason, error }`
   */
  async forward(name, authorization, params, headers, requestId) {
    log.debug("Entering AgentGateway.forward(). " + name);
    const sent = { "Content-Type": "application/json",
                   Authorization: authorization, "X-Request-ID": requestId };
    if (headers["txn-token"]) {
      sent["Txn-Token"] = String(headers["txn-token"]);
    }
    const r = await this.lab.callTool(name, sent,
                                      { arguments: params.arguments || {} });
    log.debug("Leaving AgentGateway.forward(). " + r.status);
    const why = String(r.json.reason || "");
    return r.json.ok === true ? { result: r.json }
      : why === NOT_ASKED ? { reason: why }
        : { reason: "tool-refused", error: why };
  }

  /**
   * `tools/call`, for a caller already read or in passthrough.
   *
   * @param {object|null} read - the caller's token, or null in passthrough
   * @param {object} params - the MCP parameters
   * @param {object} headers - the request's headers
   * @returns {Promise<object>} the JSON-RPC `result` or `error` member
   */
  async call(read, params, headers) {
    log.debug("Entering AgentGateway.call().");
    const tool = this.lab.tool(params.name);
    let out = { reason: "not-permitted" };
    if (!tool) {
      const name = String(params.name);
      if (read && !(await this.decide(read, { name: name, resource: name },
                                      this.lab.config.discovery)).answered) {
        out = { reason: NOT_ASKED };
      }
      log.debug("AgentGateway.call(): no such tool.");
    } else {
      out = read ? await this.invoke(read, tool, params, headers)
        : await this.forward(tool.name, String(headers.authorization || ""),
                             params, headers, "");
    }
    if (out.waits) {
      log.debug("Leaving AgentGateway.call(). It waits.");
      return { result: { resultType: "input_required",
                         requestState: out.waits } };
    }
    log.debug("Leaving AgentGateway.call(). " + (out.reason || "Called."));
    return out.reason ? { error: { code: RPC.REFUSED,
      message: SAID[out.reason], data: Object.assign({ reason: out.reason,
        error: out.error || "", tool: String(params.name || "") },
      out.approval ? { approval: out.approval } : {}) } }
      : { result: { structuredContent: out.result, isError: false,
          content: [{ type: "text", text: JSON.stringify(out.result) }] } };
  }

  /**
   * What a request shows of the key its token is bound to.
   *
   * @param {object} headers - the request's headers
   * @param {string} path - the path under the lab
   * @returns {object} `{ proof, method, url }`
   */
  shown(headers, path) {
    log.debug("Entering AgentGateway.shown().");
    log.debug("Leaving AgentGateway.shown().");
    return { proof: headers.dpop, method: "POST",
             url: this.lab.origin + path };
  }

  /**
   * One MCP message.
   *
   * @param {object} headers - the request's headers, names in lower case
   * @param {object|null} message - the JSON-RPC request, null when it could
   *   not be read
   * @returns {Promise<object>} `{ status, body, headers }`
   */
  async mcp(headers, message) {
    log.debug("Entering AgentGateway.mcp().");
    const m = message && typeof message === "object" ? message : {};
    const answer = function (status, member, more) {
      log.debug("Entering answer(). " + status);
      log.debug("Leaving answer().");
      return { status: status, headers: more || {},
        body: Object.assign({ jsonrpc: "2.0",
          id: m.id === undefined ? null : m.id }, member) };
    };
    if (!message || m.jsonrpc !== "2.0" || typeof m.method !== "string") {
      log.debug("Leaving AgentGateway.mcp(). Not a request.");
      return answer(HttpStatus.BAD_REQUEST, { error: {
        code: message ? RPC.REQUEST : RPC.PARSE,
        message: "Not a JSON-RPC request." } });
    }
    const passes = this.lab.config.mode === "passthrough";
    const read = passes ? null : await this.enter(headers.authorization,
      this.lab.config.gateway.audience, false, this.shown(headers, "/mcp"));
    if (read && read.why) {
      this.lab.note({ kind: "refusal", ok: false, why: read.why,
                      bearer: headers.authorization });
      log.debug("Leaving AgentGateway.mcp(). " + read.why);
      if (read.why === NOT_ASKED) {
        return answer(HttpStatus.OK, { error: { code: RPC.REFUSED,
          message: SAID[NOT_ASKED], data: { reason: NOT_ASKED } } });
      }
      return answer(HttpStatus.UNAUTHORIZED, { error: { code: RPC.REFUSED,
        message: "The token is not an agent's for this gateway.",
        data: { reason: read.why } } },
      { "WWW-Authenticate": "Bearer error=\"invalid_token\"" });
    }
    const params = m.params && typeof m.params === "object" ? m.params : {};
    let out = { error: { code: RPC.METHOD, message: "No such method." } };
    if (m.method === "initialize") {
      out = { result: { protocolVersion: PROTOCOL,
        capabilities: { tools: {} },
        serverInfo: { name: "iya-sts-companion-agent-lab",
                      version: "1.0.0" } } };
    } else if (m.method === "ping") {
      out = { result: {} };
    } else if (m.method === "tools/list" && read) {
      out = await this.list(read);
    } else if (m.method === "tools/call") {
      out = await this.call(read, params, headers);
    } else if (m.id === undefined) {
      log.debug("Leaving AgentGateway.mcp(). A notification.");
      return { status: HttpStatus.ACCEPTED, headers: {}, body: {} };
    }
    log.debug("Leaving AgentGateway.mcp().");
    return answer(HttpStatus.OK, out);
  }

  /**
   * In front of a model (#3028): the caller shows a token for this gateway,
   * and the provider is called with the gateway's own key. Nothing the
   * caller authenticated with goes further, and the gateway reads nothing
   * for anybody: what a person may read is a tool their agent calls.
   *
   * @param {object} headers - the request's headers
   * @param {object} body - the chat completion that is asked for
   * @returns {Promise<object>} `{ status, body, headers }`
   */
  async complete(headers, body) {
    log.debug("Entering AgentGateway.complete().");
    const model = this.lab.config.model;
    const read = await this.enter(headers.authorization,
      this.lab.config.gateway.audience, true,
      this.shown(headers, "/ai/v1/chat/completions"));
    this.lab.note(Object.assign({ kind: "completion", ok: !read.why,
      why: read.why || "", bearer: headers.authorization }, read.caller));
    if (read.why || !model) {
      log.debug("Leaving AgentGateway.complete(). Refused.");
      if (read.why === NOT_ASKED) {
        return { status: HttpStatus.SERVICE_UNAVAILABLE, headers: {},
                 body: { error: { message: SAID[NOT_ASKED],
                                  code: NOT_ASKED } } };
      }
      return { status: HttpStatus.UNAUTHORIZED, headers: {
        "WWW-Authenticate": "Bearer error=\"invalid_token\"" },
      body: { error: { message: "The token is not for this gateway." } } };
    }
    const r = await this.lab.post("/model/v1/chat/completions",
      { Authorization: "Bearer " + model.key },
      Object.assign({}, body, { stream: false,
        messages: body.messages || [] }));
    log.debug("Leaving AgentGateway.complete(). " + r.status);
    return { status: r.status, headers: {}, body: r.json };
  }

  /**
   * In front of an agent that others ask (#3028). It lets through a token
   * addressed to that agent and no other, as it arrived: the agent it is for
   * is what it goes to. The card names this gateway as the way in.
   *
   * @param {string} name - the peer
   * @param {string} path - what follows its address
   * @param {object} request - `{ method, headers, body }`
   * @returns {Promise<object>} `{ status, body, headers }`
   */
  async hand(name, path, request) {
    log.debug("Entering AgentGateway.hand(). " + name);
    const peer = this.lab.peers.peers.get(name);
    if (request.method === "GET") {
      const card = await this.lab.post("/peers/" + name + path, {}, null);
      (card.json.supportedInterfaces || []).forEach((one) => {
        one.url = this.lab.origin + "/a2a/" + name;
      });
      log.debug("Leaving AgentGateway.hand(). The card.");
      return { status: card.status, headers: {}, body: card.json };
    }
    const read = await this.enter(request.headers.authorization,
                                  peer.audience, peer.asksAs || true);
    this.lab.note(Object.assign({ kind: "hand-off", ok: !read.why,
      why: read.why || "", peer: name,
      bearer: request.headers.authorization }, read.caller));
    if (read.why) {
      log.debug("Leaving AgentGateway.hand(). " + read.why);
      if (read.why === NOT_ASKED) {
        return { status: HttpStatus.SERVICE_UNAVAILABLE, headers: {},
                 body: { error: "temporarily_unavailable" } };
      }
      return { status: HttpStatus.UNAUTHORIZED, headers: {
        "WWW-Authenticate": "Bearer error=\"invalid_token\"" },
      body: { error: "invalid_token" } };
    }
    const r = await this.lab.post("/peers/" + name + path, {
      Authorization: request.headers.authorization,
      "A2A-Version": String(request.headers["a2a-version"] || "") },
    request.body);
    log.debug("Leaving AgentGateway.hand(). " + r.status);
    return { status: r.status, headers: {}, body: r.json };
  }

  /**
   * The check another gateway asks before it forwards an MCP message: the
   * same questions, and nothing exchanged or called.
   *
   * @param {object} headers - the request's headers
   * @param {object|null} message - the MCP message it is about
   * @returns {Promise<object>} `{ status, body, headers }`
   */
  async check(headers, message) {
    log.debug("Entering AgentGateway.check().");
    const read = await this.enter(headers.authorization,
      this.lab.config.gateway.audience);
    const m = message || {};
    const tool = m.method === "tools/call" && m.params
      ? this.lab.tool(m.params.name) : null;
    const yes = !read.why && !!tool &&
      (await this.decide(read, tool, tool.operation)).permit;
    log.debug("Leaving AgentGateway.check(). " + yes);
    const no = read.why ? refusalStatus(read.why) : HttpStatus.FORBIDDEN;
    return { status: yes ? HttpStatus.OK : no, headers: {},
             body: { allowed: yes } };
  }
}

module.exports = { AgentGateway: AgentGateway };
