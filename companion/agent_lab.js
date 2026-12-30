// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_lab.js
//
// ===========================================================================
// THE AGENT LAB (#3028, section 11), at `/agent-lab`: agents, a gateway and
// tools that use one realm of the service as outside parties do.
//
//   POST /agent-lab/_setup              the realm, the tools and the clients
//   GET  /agent-lab/_calls              every decision, exchange and call
//   POST /agent-lab/agents/{name}/run   an agent plays a script
//   POST /agent-lab/a2a/tasks           a task one agent hands another
//   POST /agent-lab/mcp                 the gateway
//   POST /agent-lab/ext-authz           the gateway's question, for another
//   POST /agent-lab/tools/{name}        a tool
//   POST /agent-lab/llm/v1/chat/completions
//                                       a model that calls the first tool
//   GET  /agent-lab/                    this list, for a person
//
// `agent_runner.js`, `agent_gateway.js` and `agent_tool.js` are the three
// parties, and each reaches the next over HTTP, so a test can stand where
// any of them does. `agent_lab_service.js` is what they ask of the realm.
//
// AND THE PARTIES OF A WHOLE SCENARIO, for a gateway nobody here wrote as
// well as for the lab's own:
//
//   POST agents/{name}/task             an agent with a model and tools
//                                       (agent_assistant.js)
//   POST agents/{name}/call             one request with a token of its own
//   *    services/{name}/mcp            a service with records
//                                       (agent_services.js)
//   *    model/v1/...                   a model provider (agent_model.js)
//   *    peers/{name}                   an agent others ask, over A2A
//                                       (agent_a2a.js)
//   *    issuers/{name}/...             another organization's issuer: its
//                                       jwks, authorize and token
//                                       (agent_issuers.js)
//   POST outbound/{route}               the gateway another organization's
//                                       requests leave by
//                                       (agent_outbound.js)
//   POST ai/v1/chat/completions, *  a2a/{peer}
//                                       the gateway, in front of the model
//                                       and in front of a peer
//   POST signals                        what the realm tells the gateway
//                                       (agent_signals.js), and `_signals`,
//                                       the stream it comes on
//   POST _subscribe                     `{ scope, stream }`: the gateway
//                                       makes its own stream at the realm,
//                                       as its own client, and takes it
//   POST bus/{name}, backends/{name}    a back end that knows no token of
//                                       this kind, and the bus in front
//                                       (agent_backends.js). A service's tool
//                                       that names one reaches it through
//                                       agent_bridge.js
//   GET  landed                         where a sign-in for an application
//                                       of the lab ends
//   POST _peers                         names the peers, once a caller knows
//                                       where the gateways are
//   POST _outbound                      names the outbound routes
//   POST _arrived                       what reached each party
//                                       (agent_arrivals.js)
//   POST _fault                         `{ party, fault }`: `down`,
//                                       `cut-off`, `signature-only` or ''.
//                                       `signature-only` is a gateway or a
//                                       service that checks a token and never
//                                       asks whether it still stands
//   POST _as-gateway                    `{ subjectToken, audience, scope }`:
//                                       one exchange as the lab's gateway,
//                                       with its own key, answered with the
//                                       token's claims (a test asks for more
//                                       than a call needs)
//
// SEVERAL LABS AT ONCE. `_setup` may name one, whose paths are then
// `/agent-lab/labs/{lab}/...`; the paths above are the lab called "default".
// Two jobs at once so have a realm, clients and a call log each. The oldest
// lab is dropped for a new one past the cap.
//
// `_setup` IS UNAUTHENTICATED, as `/pep-app`'s is, in this development-only
// container. It makes each client's private key here and answers the public
// half, which the caller registers. A second `_setup` of a lab keeps its
// keys. It can point the lab only at an origin the companion was started
// with.
//
// DISPATCHED BEFORE THE COMPANION'S SESSION AND CSRF CHECK, like `/pep-app`:
// a job, an agent or a gateway calls it, and none has a browser's session.
//
// NOTHING HERE NAMES A TOOL, a resource or an operation: they are all
// `_setup`'s. No answer and no log line carries a token; the call log has the
// first characters of a bearer's SHA-256, enough to tell two apart.
// ===========================================================================

const crypto = require("crypto");
const http = require("http");
const util = require("./companion_util.js");
const { AgentLabService } = require("./agent_lab_service.js");
const { AgentGateway } = require("./agent_gateway.js");
const { AgentTool } = require("./agent_tool.js");
const { AgentRunner } = require("./agent_runner.js");
const { toolCheck } = require("./agent_lab_txn.js");
const { AgentArrivals } = require("./agent_arrivals.js");
const { AgentAssistant } = require("./agent_assistant.js");
const { AgentIssuers } = require("./agent_issuers.js");
const { AgentModel } = require("./agent_model.js");
const { AgentOutbound } = require("./agent_outbound.js");
const { AgentPeers } = require("./agent_a2a.js");
const { AgentSignals } = require("./agent_signals.js");
const agentBackends = require("./agent_backends.js");
const { AgentBridge } = require("./agent_bridge.js");
const agentServices = require("./agent_services.js");
const CompanionProperties = require("./properties");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, CREATED: 201, BAD_REQUEST: 400, NOT_FOUND: 404,
                     CONFLICT: 409 };

const log = util.logger("iya-sts-companion-agent-lab");

const PREFIX = "/agent-lab";
const DEFAULT = "default";
const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MODES = ["enforce", "passthrough"];
const TOOL_MEMBERS = ["audience", "scope", "operation"];
const FAULTS = ["", "down", "cut-off", "signature-only"];

/**
 * Whether a request target is the lab's.
 *
 * @param {string} target - `req.url`
 * @returns {boolean} whether it is under `/agent-lab`, or RFC 9728's
 *   document about a service that is
 */
function owns(target) {
  log.debug("Entering owns().");
  const p = util.stripQuery(target);
  log.debug("Leaving owns().");
  return p === PREFIX || p.indexOf(PREFIX + "/") === 0 ||
    p.indexOf(agentServices.METADATA + PREFIX + "/") === 0;
}

/**
 * The list a member of a body holds.
 *
 * @param {*} value - the member
 * @returns {object[]} its objects; anything else is left out
 */
function rows(value) {
  log.debug("Entering rows().");
  log.debug("Leaving rows().");
  return (Array.isArray(value) ? value : []).filter(function (one) {
    return !!one && typeof one === "object";
  });
}

/**
 * What stands where a model would, for an agent framework or a model gateway
 * to call: an OpenAI-shaped answer with one call, of the first tool it was
 * offered, or a word when it was offered none.
 *
 * @param {object} b - the request
 * @returns {object} the completion
 */
function completion(b) {
  log.debug("Entering completion().");
  const tool = rows(b.tools).map(function (one) {
    return String((one.function || {}).name || "");
  }).filter(Boolean)[0];
  const message = { role: "assistant", content: tool ? null : "Done." };
  if (tool) {
    message.tool_calls = [{ id: "call-" + crypto.randomUUID(),
      type: "function", function: { name: tool, arguments: "{}" } }];
  }
  log.debug("Leaving completion().");
  return { id: "chatcmpl-" + crypto.randomUUID(), object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model: String(b.model || "agent-lab"),
    choices: [{ index: 0, message: message,
                finish_reason: tool ? "tool_calls" : "stop" }],
    usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 } };
}

/**
 * One lab: its realm, its parties and its call log.
 */
class Lab {
  /**
   * @param {string} name - the lab's name
   * @param {object} opts - `caFile` and `origins`; `agentOrigins`, the
   *   gateways an agent may dial; `publicUrl`, the companion's own address
   */
  constructor(name, opts) {
    log.debug("Entering Lab.constructor(). " + name);
    this.name = name;
    this.path = name === DEFAULT ? PREFIX : PREFIX + "/labs/" + name;
    this.service = new AgentLabService(opts);
    this.config = null;
    this.port = 0;
    this.calls = [];
    this.gateway = new AgentGateway(this);
    this.tools = new AgentTool(this);
    this.tools.check(toolCheck(this.service));
    this.runner = new AgentRunner(this);
    this.origin = String((opts || {}).publicUrl || "") + this.path;
    this.arrivals = new AgentArrivals();
    this.signals = new AgentSignals(this);
    this.backends = new agentBackends.AgentBackends(this, (opts || {}).gss);
    this.bridge = new AgentBridge(this);
    this.faults = new Map();
    this.services = new agentServices.AgentServices(this);
    this.model = new AgentModel(this);
    this.issuers = new AgentIssuers(this);
    this.assistant = new AgentAssistant(this, {
      caFile: (opts || {}).caFile,
      origins: (opts || {}).agentOrigins });
    this.peers = new AgentPeers(this);
    this.outbound = new AgentOutbound(this);
    log.debug("Leaving Lab.constructor().");
  }

  /**
   * What `_setup` asked for, read.
   *
   * @param {object} b - the body
   * @param {string} origin - the lab's own address
   * @returns {object} `{ config }`, or `{ why }`
   */
  static read(b, origin) {
    log.debug("Entering Lab.read().");
    const gateway = Object.assign({}, b.gateway);
    const tools = rows(b.tools).map(function (one) {
      return { name: String(one.name || ""),
        description: String(one.description || ""),
        audience: String(one.audience || ""),
        scope: String(one.scope || ""),
        operation: String(one.operation || ""),
        transactionToken: one.transactionToken === true,
        resource: String(one.resource || one.audience || "") };
    });
    const agents = rows(b.agents).map(function (one) {
      return { name: String(one.name || ""),
               client: String(one.client || ""),
               // Its own address, for a token another agent hands it. Left
               // out, it is handed one for the gateway.
               audience: String(one.audience || "") };
    });
    const mode = String(b.mode || MODES[0]);
    const services = agentServices.read(rows(b.services), origin);
    const legacy = agentBackends.read(rows(b.backends));
    const model = b.model && typeof b.model === "object" ? {
      name: String(b.model.name || "agent-lab"),
      key: String(b.model.key || ""), rules: rows(b.model.rules) } : null;
    const named = tools.concat(agents).every(function (one) {
      return NAME.test(one.name);
    });
    const whole = tools.every(function (one) {
      return TOOL_MEMBERS.every(function (member) {
        return !!one[member];
      });
    }) && agents.every(function (one) {
      return !!one.client;
    });
    const audiences = tools.map(function (one) {
      return one.audience;
    }).concat(String(gateway.audience || ""));
    let why = "";
    if (!(tools.length + services.services.length) || !agents.length ||
        !named || !whole ||
        tools.length + agents.length + services.services.length >
          CompanionProperties.LAB_NAMES) {
      why = "name each tool with its audience, scope and operation, and " +
            "each agent with its client";
    } else if (!gateway.audience || !gateway.client) {
      // No `pep`: whoever asks AuthZEN asks as its own client, the
      // gateway's or a service's. A `pep` a caller still sends is ignored.
      why = "gateway is { audience, client }";
    } else if (new Set(audiences).size !== audiences.length) {
      why = "each tool, and the gateway, has an audience of its own";
    } else if (MODES.indexOf(mode) < 0) {
      why = "mode is " + MODES.join(" or ");
    } else if (services.why || legacy.why || (model && !model.key)) {
      why = services.why || legacy.why || "a model provider has a key";
    } else if (services.services.some(function (service) {
      return service.tools.some(function (tool) {
        return tool.backend && !legacy.backends.some(function (one) {
          return one.name === tool.backend;
        });
      });
    })) {
      why = "a tool names a back end there is not";
    }
    log.debug("Leaving Lab.read(). " + (why || "Read."));
    // The lab's own gateway offers a service's tools beside its own.
    services.services.forEach(function (service) {
      service.tools.forEach(function (tool) {
        tools.push(Object.assign({}, tool, { service: service.name,
          remote: tool.name, name: service.name + "-" + tool.name }));
      });
    });
    return why ? { why: why } : { config: { mode: mode, tools: tools,
      agents: agents, discovery: String(b.discovery || "list"),
      services: services.services, backends: legacy.backends, model: model,
      gateway: { audience: String(gateway.audience),
                 client: String(gateway.client),
                 // Its own name in a token's chain where it is registered
                 // as an agent, beside its client's.
                 urn: String(gateway.urn || ""),
                 // The resource server a token for the gateway names, where
                 // that is another client. A realm in product mode answers
                 // nobody else about the token.
                 asksAs: String((gateway.api || {}).client || gateway.client),
                 // Who asks for a person's approval of a call: "agent", or
                 // "gateway" (agent_gateway.js, `approve()`).
                 approvals: gateway.approvals === "gateway" ? "gateway"
                   : "agent",
                 // What an agent asks for at the gateway; left out, it is
                 // the scope of the tool it is about to call.
                 scope: String(gateway.scope || "") } } };
  }

  /**
   * Sets the lab up. A setup that is refused leaves the last one in force.
   *
   * @param {object} b - `{ base, caPem, mode, discovery, gateway, tools,
   *   agents, services, model, issuers }`
   * @returns {Promise<object>} `{ status, body }`
   */
  async setup(b) {
    log.debug("Entering Lab.setup().");
    const read = Lab.read(b, this.origin);
    const why = read.why || await this.service.connect({ base: b.base,
      caPem: b.caPem });
    if (why) {
      log.debug("Leaving Lab.setup(). Refused.");
      return { status: HttpStatus.BAD_REQUEST, body: { ok: false, why: why } };
    }
    this.config = read.config;
    this.service.secrets.clear();
    if (b.gateway.api) {
      this.service.secrets.set(String(b.gateway.api.client),
                               String(b.gateway.api.secret || ""));
    }
    this.services.setup(read.config.services);
    this.backends.setup(read.config.backends);
    delete this.config.backends;
    this.faults.clear();
    const issuers = this.issuers.setup(rows(b.issuers));
    const keys = {};
    [b.gateway.client].concat(read.config.agents,
      read.config.services).map(function (one) {
      return typeof one === "string" ? one : one.client;
    }).forEach((client) => {
      keys[client] = this.service.keyOf(String(client));
    });
    log.info("agent lab " + this.name + ": " + read.config.tools.length +
             " tool(s) of " + this.service.issuer + ", " + read.config.mode);
    log.debug("Leaving Lab.setup().");
    return { status: HttpStatus.OK, body: { ok: true, lab: this.name,
      path: this.path,
      issuer: this.service.issuer, mode: read.config.mode, keys: keys,
      issuers: issuers, origin: this.origin,
      services: read.config.services.map(function (one) {
        return { name: one.name, url: one.url, audience: one.audience };
      }) } };
  }

  /**
   * What is wrong with a party on purpose.
   *
   * @param {string} party - as `agent_arrivals.js` names it
   * @returns {string} one of `FAULTS`
   */
  faultOf(party) {
    log.debug("Entering Lab.faultOf(). " + party);
    log.debug("Leaving Lab.faultOf().");
    return this.faults.get(party) || "";
  }

  /**
   * The gateway's own stream at the realm (SSF 1.0): it asks for a token as
   * its own client, which holds the key, and makes the stream with it. A
   * gateway is an application (rcbj, 2026-12-28), and what a delegation is
   * for is its application, so the stream is that application's.
   *
   * @param {object} b - `scope`, the scopes the stream is made with, and
   *   `stream`, the body of `POST /ssf/stream`, whose delivery names this
   *   lab's `signals` and the header the realm is to send
   * @returns {Promise<object>} `{ status, body }`: `{ ok, status, stream }`
   */
  async subscribe(b) {
    log.debug("Entering Lab.subscribe().");
    const stream = b.stream && typeof b.stream === "object" ? b.stream : {};
    const header = String((stream.delivery || {}).authorization_header ||
                          "");
    const got = header ? await this.service.token(
      this.config.gateway.client, { grant_type: "client_credentials",
                                    scope: String(b.scope || "") })
      : { error: "a stream has a delivery with an authorization_header" };
    if (!got.token) {
      log.debug("Leaving Lab.subscribe(). " + got.error);
      return { status: HttpStatus.BAD_REQUEST,
               body: { ok: false, why: String(got.error) } };
    }
    let r = null;
    let made = {};
    try {
      r = await this.service.send(this.service.base + "/ssf/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json",
                   Accept: "application/json",
                   Authorization: "Bearer " + got.token },
        body: JSON.stringify(stream) });
      made = JSON.parse(r.text);
    } catch (e) {
      log.debug("Caught in Lab.subscribe(): " + ((e && e.message) || e));
      made = {};
    }
    const status = r ? r.status : 0;
    const why = status === HttpStatus.CREATED ? this.signals.setup({
      audience: [].concat(made.aud || [])[0], authorization: header })
      : "the realm answered " + status;
    log.debug("Leaving Lab.subscribe(). " + (why || "Made."));
    return { status: why ? HttpStatus.BAD_REQUEST : HttpStatus.OK,
             body: { ok: !why, why: why, status: status, stream: made } };
  }

  /**
   * What a test asks of the lab itself.
   *
   * @param {string} path - the path under the lab
   * @param {object} b - the body
   * @returns {object|null} `{ status, body }`, or null when there is no such
   *   path
   */
  asked(path, b) {
    log.debug("Entering Lab.asked(). " + path);
    let out = null;
    if (path === "/_arrived") {
      out = { ok: true, tasks: this.peers.steps(),
              arrived: this.arrivals.answer(b) };
    } else if (path === "/_peers") {
      const why = this.peers.setup(rows(b.peers), this.origin);
      out = { ok: !why, why: why };
    } else if (path === "/_outbound") {
      const why = this.outbound.setup(rows(b.routes));
      out = { ok: !why, why: why };
    } else if (path === "/_signals") {
      const why = this.signals.setup(b);
      out = { ok: !why, why: why };
    } else if (path === "/_fault") {
      const fault = String(b.fault || "");
      const known = FAULTS.indexOf(fault) >= 0 && !!b.party;
      if (known) {
        this.faults.set(String(b.party), fault);
      }
      out = { ok: known, why: known ? "" : "a fault is { party, fault }" };
    }
    log.debug("Leaving Lab.asked().");
    return out ? { status: out.ok ? HttpStatus.OK : HttpStatus.BAD_REQUEST,
                   body: out } : null;
  }

  /**
   * One request to a party of a scenario, whatever its method.
   *
   * @param {string} path - the path under the lab
   * @param {object} request - `{ method, url, headers, text, body }`
   * @returns {Promise<object|null>} `{ status, body, headers }`, `text` for
   *   a body that is not JSON of ours, `html` for a page, `{ events
   *   }` for a stream, `{ gone: true }` for a party that is down, or null
   *   when there is no such path
   */
  async party(path, request) {
    log.debug("Entering Lab.party(). " + path);
    const found = new RegExp("^/(services|model|peers|issuers|a2a|" +
      "outbound|signals|bus|backends)(?:/([^/]*)(.*))?$").exec(path) || [];
    const name = decodeURIComponent(found[2] || "");
    const rest = found[3] || "";
    const party = { services: "service:" + name, model: "model",
                    peers: "peer:" + name, issuers: "issuer:" + name,
                    outbound: "outbound:" + name, signals: "signals",
                    bus: "bus", backends: "backend:" + name }[found[1]];
    let out = null;
    if (party && this.faultOf(party) === "down") {
      this.arrivals.add(party, request).why = "down";
      out = { gone: true };
    } else if (found[1] === "services" && /^\/mcp\/?$/.test(rest)) {
      out = await this.services.handle(name, request);
    } else if (found[1] === "model") {
      out = this.model.handle("/" + name + rest, request);
    } else if (found[1] === "peers") {
      out = await this.peers.handle(name, rest, request);
    } else if (found[1] === "bus") {
      out = await this.backends.carry(name, request);
    } else if (found[1] === "backends") {
      out = await this.backends.handle(name, request,
                                       agentServices.AgentServices.effect);
    } else if (found[1] === "issuers") {
      out = this.issuers.handle(name, rest, request);
    } else if (found[1] === "outbound" && !rest) {
      out = await this.outbound.handle(name, request);
    } else if (path === "/signals" && request.method === "POST") {
      out = await this.signals.receive(request);
    } else if (found[1] === "a2a" && this.peers.peers.has(name)) {
      out = await this.gateway.hand(name, rest, request);
    } else if (path === "/landed" && request.method === "GET") {
      out = { page: true };
    }
    log.debug("Leaving Lab.party(). " + !!out);
    return out;
  }

  /**
   * A tool by its name.
   *
   * @param {string} name - the name
   * @returns {object|null} the tool
   */
  tool(name) {
    log.debug("Entering Lab.tool().");
    log.debug("Leaving Lab.tool().");
    return this.config.tools.filter(function (one) {
      return one.name === name;
    })[0] || null;
  }

  /**
   * An agent by its name.
   *
   * @param {string} name - the name
   * @returns {object|null} the agent
   */
  agent(name) {
    log.debug("Entering Lab.agent().");
    log.debug("Leaving Lab.agent().");
    return this.config.agents.filter(function (one) {
      return one.name === name;
    })[0] || null;
  }

  /**
   * Adds a row to the call log, the oldest leaving when it is full.
   *
   * @param {object} row - what happened; `bearer`, the header, is replaced
   *   by its hash
   */
  note(row) {
    log.debug("Entering Lab.note(). " + row.kind);
    const kept = Object.assign({ at: new Date().toISOString() }, row);
    delete kept.bearer;
    if (row.bearer) {
      kept.bearerHash = crypto.createHash("sha256").update(
        String(row.bearer).replace(/^(Bearer|DPoP)\s+/i, "")).digest("hex")
        .slice(0, 16);
    }
    this.calls.push(kept);
    this.calls.splice(0, this.calls.length - CompanionProperties.LAB_CALLS);
    log.debug("Leaving Lab.note().");
  }

  /**
   * One request from a party of the lab to another, over the companion's own
   * listener.
   *
   * @param {string} path - the path under the lab
   * @param {object} headers - the headers
   * @param {object|null} body - the JSON body; null is a GET
   * @returns {Promise<object>} `{ status, json }`
   */
  async post(path, headers, body) {
    log.debug("Entering Lab.post(). " + path);
    const r = await this.send(path, body === null ? null
      : JSON.stringify(body), Object.assign({
      "Content-Type": "application/json" }, headers));
    let json = {};
    try {
      json = JSON.parse(r.text);
    } catch (e) {
      // Not JSON, so nothing the caller can use: it reads a refusal.
      log.debug("Caught in Lab.post(): " + ((e && e.message) || e));
    }
    log.debug("Leaving Lab.post(). " + r.status);
    return { status: r.status, json: json };
  }

  /**
   * As `post()`, for a body and an answer that are text.
   *
   * @param {string} path - the path under the lab
   * @param {string|null} body - the body; null is a GET
   * @param {object} headers - the headers
   * @returns {Promise<object>} `{ status, text }`
   */
  send(path, body, headers) {
    log.debug("Entering Lab.send(). " + path);
    const options = { host: "127.0.0.1", port: this.port,
      method: body === null ? "GET" : "POST",
      path: this.path + path, timeout: CompanionProperties.FETCH_TIMEOUT_MS,
      headers: Object.assign({
        "Content-Length": Buffer.byteLength(body || "") }, headers) };
    log.debug("Leaving Lab.send().");
    return new Promise(function (resolve, reject) {
      const request = http.request(options, function (res) {
        const chunks = [];
        res.on("data", function (chunk) {
          chunks.push(chunk);
        });
        res.on("end", function () {
          resolve({ status: res.statusCode,
                    text: Buffer.concat(chunks).toString("utf8") });
        });
      });
      request.on("timeout", function () {
        request.destroy(new Error("the lab did not answer itself in time"));
      });
      request.on("error", reject);
      request.end(body || "");
    });
  }

  /**
   * The gateway's call to a tool.
   *
   * @param {string} name - the tool
   * @param {object} headers - the headers
   * @param {object} body - `{ arguments }`
   * @returns {Promise<object>} `{ status, json }`
   */
  async callTool(name, headers, body) {
    log.debug("Entering Lab.callTool().");
    const tool = this.tool(name);
    if (!tool || !tool.service) {
      log.debug("Leaving Lab.callTool().");
      return this.post("/tools/" + name, headers, body);
    }
    const r = await this.post("/services/" + tool.service + "/mcp", headers,
      { jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: tool.remote, arguments: body.arguments } });
    const result = r.json.result;
    log.debug("Leaving Lab.callTool(). A service's.");
    return { status: r.status, json: result ? Object.assign({ ok: true },
      result.structuredContent) : { ok: false,
      reason: String(((r.json.error || {}).data || {}).reason ||
                     r.json.error || "refused") } };
  }

  /**
   * An agent's call to the gateway.
   *
   * @param {string} authorization - the header
   * @param {object} message - the MCP message
   * @returns {Promise<object>} `{ status, json }`
   */
  callGateway(authorization, message) {
    log.debug("Entering Lab.callGateway().");
    log.debug("Leaving Lab.callGateway().");
    return this.post("/mcp", { Authorization: authorization }, message);
  }

  /**
   * One request to a lab that is set up.
   *
   * @param {string} path - the path under the lab
   * @param {object} headers - the headers
   * @param {object|null} body - the JSON body, null when it is not JSON
   * @returns {Promise<object|null>} `{ status, body, headers }`, or null
   *   when there is no such path
   */
  async answer(path, headers, body) {
    log.debug("Entering Lab.answer(). " + path);
    const b = body && typeof body === "object" ? body : {};
    const agent = /^\/agents\/([^/]+)\/(run|task|call)$/.exec(path);
    const tool = /^\/tools\/([^/]+)$/.exec(path);
    let out = null;
    if (path === "/mcp") {
      out = await this.gateway.mcp(headers, body);
    } else if (path === "/ext-authz") {
      out = await this.gateway.check(headers, body);
    } else if (path === "/a2a/tasks") {
      out = await this.runner.task(String(headers.authorization || ""), b);
    } else if (path === "/ai/v1/chat/completions") {
      out = await this.gateway.complete(headers, b);
    } else if (path === "/llm/v1/chat/completions") {
      out = { status: HttpStatus.OK, body: completion(b) };
    } else if (agent) {
      const who = agent[2] === "call" && this.agent(agent[1]);
      out = who && b.access ? await this.assistant.call(who, b)
        : await (agent[2] === "run" ? this.runner : this.assistant)
          .run(agent[1], b);
    } else if (tool) {
      out = await this.tools.call(tool[1], headers, b);
    }
    log.debug("Leaving Lab.answer(). " + (out ? out.status : "No path."));
    return out;
  }

  /**
   * The film's sign-in client and the server it redeems at. A protocol
   * job never posts this.
   *
   * @param {object} asked - `client`, `secret`, `audience`, `issue`,
   *   `redeem`, `redeems`
   * @returns {object} the answer
   */
  filmIdentity(asked) {
    log.debug("Entering Lab.filmIdentity().");
    const body = asked && typeof asked === "object" ? asked : {};
    const client = String(body.client || "");
    const secret = String(body.secret || "");
    if (!client || !body.audience || !body.redeem) {
      log.debug("Leaving Lab.filmIdentity(). Incomplete.");
      return { status: HttpStatus.BAD_REQUEST,
               body: { ok: false, why: "incomplete" } };
    }
    // `redeems`: the assistant redeems the assertion at that server for
    // the token it shows the gateway, as the draft has it.
    this.film = { client: client, audience: String(body.audience),
      issue: String(body.issue || ""), redeem: String(body.redeem),
      redeems: body.redeems === true };
    // The payroll token is issued by that server, so its issuer is not
    // the realm's default. The service accepts that one issuer as well.
    this.service.resourceIssuer = this.film.audience;
    // With no secret the client signs in with a key of its own, which the
    // realm has to be told of (a realm that asks every client for a public
    // key, `oauth2.requirePublicKeyClientAuthentication`). Its assertion is
    // for the issuer of the endpoint it is posted to.
    if (secret) {
      this.service.secrets.set(client, secret);
    } else {
      this.service.secrets.delete(client);
    }
    this.service.issuers.set(this.film.issue, this.service.issuer);
    this.service.issuers.set(this.film.redeem, this.film.audience);
    log.debug("Leaving Lab.filmIdentity().");
    return { status: HttpStatus.OK, body: { ok: true,
      jwk: secret ? null : this.service.keyOf(client) } };
  }

  /**
   * One exchange as the lab's gateway, asked by the test with a token and
   * a scope of its choosing: what a gateway would be issued if it asked
   * for more than its calls need. The gateway's client authenticates as it
   * always does (`private_key_jwt`, with the key only this companion
   * holds), and at the server its calls exchange at (`exchangeFor()`). The
   * answer is the token's claims, never the token.
   *
   * @param {object} asked - `subjectToken`, `audience`, `scope`
   * @returns {Promise<object>} the answer: `{ ok, claims, error }`
   */
  async asGateway(asked) {
    log.debug("Entering Lab.asGateway().");
    const body = asked && typeof asked === "object" ? asked : {};
    if (!body.subjectToken || !body.audience) {
      log.debug("Leaving Lab.asGateway(). Incomplete.");
      return { status: HttpStatus.BAD_REQUEST,
               body: { ok: false, why: "incomplete" } };
    }
    const film = this.film;
    const server = film && film.redeems
      ? { server: { endpoint: film.redeem, issuer: film.audience } } : {};
    const got = await this.service.exchange(this.config.gateway.client,
      String(body.subjectToken), Object.assign({
        audience: String(body.audience), scope: String(body.scope || "") },
      server));
    let claims = null;
    try {
      claims = got.token ? JSON.parse(Buffer.from(String(got.token)
        .split(".")[1], "base64url").toString("utf8")) : null;
    } catch (e) {
      // An opaque token says nothing.
      log.debug("Caught in Lab.asGateway(): " + ((e && e.message) || e));
    }
    log.debug("Leaving Lab.asGateway(). " + (got.error || "Issued."));
    return { status: HttpStatus.OK, body: { ok: !!got.token,
      claims: claims, error: String(got.error || "") } };
  }
}

/**
 * The labs of the companion.
 */
class AgentLab {
  /**
   * @param {object} [opts] - `caFile` and `origins`: how, and only where,
   *   a lab dials the service; `agentOrigins` and `publicUrl`, as `Lab`
   */
  constructor(opts) {
    log.debug("Entering AgentLab.constructor().");
    this.opts = opts || {};
    this.labs = new Map();
    log.debug("Leaving AgentLab.constructor().");
  }

  /**
   * For the companion's start page.
   *
   * @returns {object} `{ id, title, links }`
   */
  describe() {
    log.debug("Entering AgentLab.describe().");
    log.debug("Leaving AgentLab.describe().");
    return { id: "agent-lab",
      title: "Agents, a gateway and tools (#3028)",
      links: [{ href: PREFIX + "/", text: "What the lab answers" }] };
  }

  /**
   * Nothing to mount on the exact-path router: `handle()` is dispatched by
   * prefix, before the session.
   *
   * @param {object} router - the companion's router
   */
  mount(router) {
    log.debug("Entering AgentLab.mount().");
    log.info("agent lab: served under " + PREFIX + " (" +
             (router ? "mounted" : "no router") + ").");
    log.debug("Leaving AgentLab.mount().");
  }

  /**
   * The page a person opens.
   *
   * @param {object} res - the response
   */
  index(res) {
    log.debug("Entering AgentLab.index().");
    util.sendHtml(res, HttpStatus.OK, util.page("Agent lab",
      "<div class=\"card\"><h1>Agent lab</h1><p class=\"sub\">Agents, a " +
      "gateway and tools that use one realm of the service as outside " +
      "parties.</p><ul>" + ["POST _setup", "GET _calls",
        "POST agents/{name}/run", "POST a2a/tasks", "POST mcp",
        "POST ext-authz", "POST tools/{name}",
        "POST llm/v1/chat/completions", "POST agents/{name}/task",
        "POST agents/{name}/call",
        "services/{name}/mcp", "model/v1/chat/completions", "peers/{name}",
        "issuers/{name}/{jwks, authorize, token}",
        "ai/v1/chat/completions", "a2a/{peer}", "POST outbound/{route}",
        "POST signals", "POST _signals", "POST _peers", "POST _outbound",
        "POST _arrived",
        "POST _fault", "POST _as-gateway"].map(function (one) {
        return "<li><code>" + util.esc(one) + "</code></li>";
      }).join("") + "</ul><h2>Scripts</h2><ul>" +
      Object.keys(AgentRunner.SCRIPTS).map(function (one) {
        return "<li><code>" + util.esc(one) + "</code></li>";
      }).join("") + "</ul></div>"));
    log.debug("Leaving AgentLab.index().");
  }

  /**
   * `_setup`: the lab it names, made when it is new.
   *
   * @param {string} name - the lab's name
   * @param {object} body - the setup
   * @returns {Promise<object>} `{ status, body }`
   */
  async setup(name, body) {
    log.debug("Entering AgentLab.setup(). " + name);
    const lab = this.labs.get(name) || new Lab(name, this.opts);
    const out = await lab.setup(body);
    if (out.body.ok) {
      this.labs.delete(name);
      while (this.labs.size >= CompanionProperties.LABS) {
        this.labs.delete(this.labs.keys().next().value);
      }
      this.labs.set(name, lab);
    }
    log.debug("Leaving AgentLab.setup().");
    return out;
  }

  /**
   * Answers one request under `/agent-lab`.
   *
   * @param {object} req - the request
   * @param {object} res - the response
   */
  async handle(req, res) {
    log.debug("Entering AgentLab.handle().");
    const whole = util.stripQuery(req.url);
    const about = whole.indexOf(agentServices.METADATA + PREFIX) === 0;
    const path = (about ? whole.slice(agentServices.METADATA.length)
      : whole).slice(PREFIX.length);
    const named = /^\/labs\/([^/]+)(\/.*)$/.exec(path);
    const under = named ? named[2] : path;
    if (req.method === "GET" && (path === "" || path === "/")) {
      this.index(res);
      log.debug("Leaving AgentLab.handle(). The page.");
      return;
    }
    let body = null;
    let text = "";
    if (req.method === "POST") {
      try {
        text = (await util.readBody(req)).toString("utf8");
        body = JSON.parse(text);
      } catch (e) {
        // The gateway answers a parse error of its own; the rest a refusal.
        log.debug("Caught in AgentLab.handle(): " + ((e && e.message) || e));
      }
    }
    const given = body && typeof body === "object" ? body : {};
    const name = named ? named[1] : String((under === "/_setup" &&
      given.lab) || DEFAULT);
    const lab = this.labs.get(name);
    let out = null;
    if (!NAME.test(name)) {
      out = { status: HttpStatus.BAD_REQUEST,
              body: { ok: false, why: "no such lab" } };
    } else if (req.method === "POST" && under === "/_setup") {
      out = await this.setup(name, given);
    } else if (!lab) {
      out = { status: HttpStatus.CONFLICT,
              body: { ok: false, why: "the lab is not set up" } };
    } else if (req.method === "POST" && under === "/_subscribe") {
      out = await lab.subscribe(given);
    } else if (req.method === "POST" && under === "/film-identity") {
      out = lab.filmIdentity(given);
    } else if (req.method === "POST" && under === "/_as-gateway") {
      out = await lab.asGateway(given);
    } else if (about) {
      out = lab.services.metadata(
        (/^\/services\/([^/]+)\/mcp\/?$/.exec(under) || [])[1]);
    } else if (req.method === "GET" && under === "/_calls") {
      out = { status: HttpStatus.OK, body: { ok: true, calls: lab.calls } };
    } else {
      lab.port = req.socket.localPort;
      out = await lab.party(under, { method: req.method, url: req.url,
        headers: req.headers, text: text, body: body });
      if (!out && req.method === "POST") {
        out = lab.asked(under, given) ||
          await lab.answer(under, req.headers, body);
      }
    }
    if (out && out.page) {
      // Where a person's browser ends after a sign-in for an application of
      // the lab. The application is the test, which reads the address.
      util.sendHtml(res, HttpStatus.OK, util.page("Signed in",
        "<div class=\"card\"><h1>You are signed in</h1><p class=\"sub\">" +
        "The application has what it needs. You can go back to it.</p>" +
        "</div>"));
      log.debug("Leaving AgentLab.handle(). Landed.");
      return;
    }
    if (out && out.gone) {
      req.socket.destroy();
      log.debug("Leaving AgentLab.handle(). Down.");
      return;
    }
    out = out || { status: HttpStatus.NOT_FOUND,
                   body: { ok: false, why: "no such path" } };
    Object.keys(out.headers || {}).forEach(function (one) {
      res.setHeader(one, out.headers[one]);
    });
    if (out.html) {
      util.sendHtml(res, out.status, util.page(out.html.title,
                                               out.html.body));
    } else if (out.text !== undefined) {
      res.writeHead(out.status);
      res.end(out.text);
    } else if (out.events) {
      res.writeHead(out.status, { "Content-Type": "text/event-stream",
                                  "Cache-Control": "no-store" });
      res.end(out.events.map(function (one) {
        return "data: " + (typeof one === "string" ? one
          : JSON.stringify(one)) + "\n\n";
      }).join(""));
    } else if (out.xml !== undefined) {
      res.writeHead(out.status, { "Content-Type": "application/soap+xml" });
      res.end(out.xml);
    } else if (out.body === null) {
      res.writeHead(out.status);
      res.end();
    } else {
      util.sendJson(res, out.status, out.body);
    }
    log.debug("Leaving AgentLab.handle(). " + out.status);
  }
}

module.exports = { AgentLab: AgentLab, owns: owns };
