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
const CompanionProperties = require("./properties");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, BAD_REQUEST: 400, NOT_FOUND: 404, CONFLICT: 409 };

const log = util.logger("iya-sts-companion-agent-lab");

const PREFIX = "/agent-lab";
const DEFAULT = "default";
const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MODES = ["enforce", "passthrough"];
const TOOL_MEMBERS = ["audience", "scope", "operation"];

/**
 * Whether a request target is the lab's.
 *
 * @param {string} target - `req.url`
 * @returns {boolean} whether it is under `/agent-lab`
 */
function owns(target) {
  log.debug("Entering owns().");
  const p = util.stripQuery(target);
  log.debug("Leaving owns().");
  return p === PREFIX || p.indexOf(PREFIX + "/") === 0;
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
   * @param {object} opts - `caFile` and `origins`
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
    log.debug("Leaving Lab.constructor().");
  }

  /**
   * What `_setup` asked for, read.
   *
   * @param {object} b - the body
   * @returns {object} `{ config }`, or `{ why }`
   */
  static read(b) {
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
    if (!tools.length || !agents.length || !named || !whole ||
        tools.length + agents.length > CompanionProperties.LAB_NAMES) {
      why = "name each tool with its audience, scope and operation, and " +
            "each agent with its client";
    } else if (!gateway.audience || !gateway.client || !gateway.pep) {
      why = "gateway is { audience, client, pep }";
    } else if (new Set(audiences).size !== audiences.length) {
      why = "each tool, and the gateway, has an audience of its own";
    } else if (MODES.indexOf(mode) < 0) {
      why = "mode is " + MODES.join(" or ");
    }
    log.debug("Leaving Lab.read(). " + (why || "Read."));
    return why ? { why: why } : { config: { mode: mode, tools: tools,
      agents: agents, discovery: String(b.discovery || "list"),
      gateway: { audience: String(gateway.audience),
                 client: String(gateway.client),
                 // What an agent asks for at the gateway; left out, it is
                 // the scope of the tool it is about to call.
                 scope: String(gateway.scope || "") } } };
  }

  /**
   * Sets the lab up. A setup that is refused leaves the last one in force.
   *
   * @param {object} b - `{ base, caPem, mode, discovery, gateway, tools,
   *   agents }`
   * @returns {Promise<object>} `{ status, body }`
   */
  async setup(b) {
    log.debug("Entering Lab.setup().");
    const read = Lab.read(b);
    const why = read.why || await this.service.connect({ base: b.base,
      caPem: b.caPem, pep: b.gateway.pep });
    if (why) {
      log.debug("Leaving Lab.setup(). Refused.");
      return { status: HttpStatus.BAD_REQUEST, body: { ok: false, why: why } };
    }
    this.config = read.config;
    const keys = {};
    [b.gateway.client, b.gateway.pep].concat(read.config.agents.map(
      function (one) {
        return one.client;
      })).forEach((client) => {
      keys[client] = this.service.keyOf(String(client));
    });
    log.info("agent lab " + this.name + ": " + read.config.tools.length +
             " tool(s) of " + this.service.issuer + ", " + read.config.mode);
    log.debug("Leaving Lab.setup().");
    return { status: HttpStatus.OK, body: { ok: true, lab: this.name,
      path: this.path,
      issuer: this.service.issuer, mode: read.config.mode, keys: keys } };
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
        String(row.bearer).replace(/^Bearer\s+/i, "")).digest("hex")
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
   * @param {object} body - the JSON body
   * @returns {Promise<object>} `{ status, json }`
   */
  post(path, headers, body) {
    log.debug("Entering Lab.post(). " + path);
    const text = JSON.stringify(body);
    const options = { host: "127.0.0.1", port: this.port, method: "POST",
      path: this.path + path, timeout: CompanionProperties.FETCH_TIMEOUT_MS,
      headers: Object.assign({ "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(text) }, headers) };
    log.debug("Leaving Lab.post().");
    return new Promise(function (resolve, reject) {
      const request = http.request(options, function (res) {
        const chunks = [];
        res.on("data", function (chunk) {
          chunks.push(chunk);
        });
        res.on("end", function () {
          let json = {};
          try {
            json = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          } catch (e) {
            // Not JSON, so nothing the caller can use: it reads a refusal.
            log.debug("Caught in Lab.post(): " + ((e && e.message) || e));
          }
          resolve({ status: res.statusCode, json: json });
        });
      });
      request.on("timeout", function () {
        request.destroy(new Error("the lab did not answer itself in time"));
      });
      request.on("error", reject);
      request.end(text);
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
  callTool(name, headers, body) {
    log.debug("Entering Lab.callTool().");
    log.debug("Leaving Lab.callTool().");
    return this.post("/tools/" + name, headers, body);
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
    const agent = /^\/agents\/([^/]+)\/run$/.exec(path);
    const tool = /^\/tools\/([^/]+)$/.exec(path);
    let out = null;
    if (path === "/mcp") {
      out = await this.gateway.mcp(headers, body);
    } else if (path === "/ext-authz") {
      out = await this.gateway.check(headers, body);
    } else if (path === "/a2a/tasks") {
      out = await this.runner.task(String(headers.authorization || ""), b);
    } else if (path === "/llm/v1/chat/completions") {
      out = { status: HttpStatus.OK, body: completion(b) };
    } else if (agent) {
      out = await this.runner.run(agent[1], b);
    } else if (tool) {
      out = await this.tools.call(tool[1], headers, b);
    }
    log.debug("Leaving Lab.answer(). " + (out ? out.status : "No path."));
    return out;
  }
}

/**
 * The labs of the companion.
 */
class AgentLab {
  /**
   * @param {object} [opts] - `caFile` and `origins`: how, and only where,
   *   a lab dials the service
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
        "POST llm/v1/chat/completions"].map(function (one) {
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
    const path = util.stripQuery(req.url).slice(PREFIX.length);
    const named = /^\/labs\/([^/]+)(\/.*)$/.exec(path);
    const under = named ? named[2] : path;
    if (req.method === "GET" && (path === "" || path === "/")) {
      this.index(res);
      log.debug("Leaving AgentLab.handle(). The page.");
      return;
    }
    let body = null;
    if (req.method === "POST") {
      try {
        body = JSON.parse((await util.readBody(req)).toString("utf8"));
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
    } else if (req.method === "GET" && under === "/_calls") {
      out = { status: HttpStatus.OK, body: { ok: true, calls: lab.calls } };
    } else if (req.method === "POST") {
      lab.port = req.socket.localPort;
      out = await lab.answer(under, req.headers, body);
    }
    out = out || { status: HttpStatus.NOT_FOUND,
                   body: { ok: false, why: "no such path" } };
    Object.keys(out.headers || {}).forEach(function (one) {
      res.setHeader(one, out.headers[one]);
    });
    util.sendJson(res, out.status, out.body);
    log.debug("Leaving AgentLab.handle(). " + out.status);
  }
}

module.exports = { AgentLab: AgentLab, owns: owns };
