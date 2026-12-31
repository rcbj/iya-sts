// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_services.js
//
// ===========================================================================
// THE SERVICES A LAB'S AGENTS WORK WITH (#3028): MCP tool servers with
// records behind them, each at `/agent-lab/labs/{lab}/services/{name}/mcp`.
//
// `_setup` says what a service is. One tool reads a collection of records,
// another adds to one, and a tool that is `owned` answers a person's own
// records and nobody else's. So a payroll, a ledger and a document store are
// three setups and no code.
//
// EVERY REQUEST IS HELD TO THE RULES OF `agent_tool.js`, whose checks these
// are: a token the realm signed, for this service alone, held by an agent on
// a delegation, with the tool's scope and its approved transaction. Then the
// realm is asked, with the service's own client:
//
//   introspection   whether the token still stands (RFC 7662). A revoked
//                   delegation and a hold are seen here at once.
//   AuthZEN         only where `asks` is set, for a gateway that asks
//                   nobody: may the agent see, and may it call, this tool.
//                   It asks as the service's own client too.
//                   One there is not is refused in the same words.
//
// WHERE THE REALM CANNOT BE ASKED, NOTHING IS DONE. `POST _fault` makes that
// happen on purpose: `cut-off` is a service that cannot reach the realm, and
// `down` one that does not answer. `signature-only` is the mistake of a service
// that never asks: it takes a token until the token expires.
//
// What arrived is kept by `agent_arrivals.js`, whether it was let in or not.
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");
const { NOT_ASKED, refusalStatus } = require("./agent_lab_service.js");
const mcp = require("./agent_mcp.js");
const { AgentTool } = require("./agent_tool.js");
const { toolCheck } = require("./agent_lab_txn.js");
const CompanionProperties = require("./properties");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, NO_CONTENT: 204, UNAUTHORIZED: 401,
                     NOT_FOUND: 404, METHOD_NOT_ALLOWED: 405 };

const log = util.logger("iya-sts-companion-agent-services");

const EFFECTS = ["read", "append"];
const METADATA = "/.well-known/oauth-protected-resource";
const SCHEMA = { type: "object" };
// What the realm says of a no that a person's approval would change, and the
// words an agent is told that in.
const APPROVAL = "urn:sts:xacml:obligation:agent-approval";
const APPROVAL_REQUIRED = "approval_required";

/**
 * What `_setup` said of the services, read.
 *
 * @param {object[]} given - the `services` member
 * @param {string} origin - the companion's own address, with the lab's path
 * @returns {object} `{ why, services }`
 */
function read(given, origin) {
  log.debug("Entering read().");
  let why = "";
  const services = given.map(function (one) {
    const url = origin + "/services/" + String(one.name) + "/mcp/";
    const audience = String(one.audience || url);
    const tools = (Array.isArray(one.tools) ? one.tools : []).map(
      function (tool) {
        return { name: String(tool.name || ""), audience: audience,
          description: String(tool.description || tool.name || ""),
          scope: String(tool.scope || ""),
          operation: String(tool.operation || ""),
          gatewayAsks: tool.gatewayAsks === true,
          resource: String(tool.resource || audience),
          effect: String(tool.effect || EFFECTS[0]),
          collection: String(tool.collection || ""),
          backend: String(tool.backend || ""),
          owned: tool.owned === true,
          transactionToken: tool.transactionToken === true,
          inputSchema: tool.inputSchema || SCHEMA };
      });
    const bad = tools.some(function (tool) {
      return !tool.name || !tool.scope || !tool.operation ||
        EFFECTS.indexOf(tool.effect) < 0 || !(tool.backend ||
          (one.records && Array.isArray(one.records[tool.collection])));
    });
    if (!one.name || !one.client || !tools.length || bad) {
      why = "a service is { name, client, tools, records }, and a tool of " +
        "it { name, scope, operation, effect, collection }";
    }
    return { name: String(one.name || ""), url: url, audience: audience,
      application: String(one.application || ""),
      client: String(one.client || ""), asks: one.asks === true,
      secret: String(one.secret || ""),
      tools: tools,
      records: JSON.parse(JSON.stringify(one.records || {})) };
  });
  log.debug("Leaving read(). " + (why || services.length));
  return { why: why, services: services };
}

/**
 * The services of one lab.
 */
class AgentServices {
  /**
   * @param {object} lab - the lab: `service`, `config`, `arrivals` and
   *   `faultOf(party)`
   */
  constructor(lab) {
    log.debug("Entering AgentServices.constructor().");
    this.lab = lab;
    this.held = new Map();
    log.debug("Leaving AgentServices.constructor().");
  }

  /**
   * Takes the services a setup named, their records as it gave them.
   *
   * @param {object[]} services - as `read()` answers them
   */
  setup(services) {
    log.debug("Entering AgentServices.setup(). " + services.length);
    this.held.clear();
    services.forEach((service) => {
      const checks = new AgentTool({ service: this.lab.service,
        tool: function (name) {
          return service.tools.filter(function (one) {
            return one.name === name;
          })[0] || null;
        },
        note: function () {
          // `agent_arrivals.js` keeps what these calls were.
          log.debug("a service's own call log is not kept");
        } });
      checks.check(toolCheck(this.lab.service));
      this.held.set(service.name, { service: service, checks: checks });
    });
    log.debug("Leaving AgentServices.setup().");
  }

  /**
   * Whether the realm says the token stands, when it can be asked.
   *
   * @param {object} service - the service
   * @param {string} token - the token
   * @returns {Promise<string>} why it is refused, or ''
   */
  async stands(service, token) {
    log.debug("Entering AgentServices.stands().");
    const fault = this.lab.faultOf("service:" + service.name);
    if (fault === "signature-only") {
      log.debug("Leaving AgentServices.stands(). It does not ask.");
      return "";
    }
    const said = fault === "cut-off" ? null
      : await this.lab.service.introspect(service.client, token);
    log.debug("Leaving AgentServices.stands().");
    return !said ? "not-established" : (said.active === true ? ""
      : "not-active");
  }

  /**
   * Whether the realm lets the caller see, or call, a tool.
   *
   * @param {object} service - the service
   * @param {object} tool - the tool
   * @param {object} read - the token, as `agentBearer()` read it
   * @param {string} operation - what the agent would do
   * @returns {Promise<object>} `{ permit, approval }`: `permit` is true
   *   where the service leaves the question to the gateway, and `approval`
   *   is whether the no is one that a person's approval would change
   */
  async permits(service, tool, read, operation) {
    log.debug("Entering AgentServices.permits(). " + tool.name);
    if (!service.asks) {
      log.debug("Leaving AgentServices.permits(). Not its question.");
      return { permit: true, approval: false };
    }
    const caller = read.caller;
    const details = read.claims.authorization_details;
    const got = await this.lab.service.evaluate({
      subject: { type: "agent", id: caller.agent },
      action: { name: operation },
      resource: { type: "tool", id: tool.resource },
      context: { application: service.application ||
        this.lab.config.gateway.client,
        supported_obligations: ["custom"],
        sts_agent: Object.assign({ session: caller.session,
          delegation: caller.delegation },
        // The client the token came through, which the realm checks is the
        // agent's own or a gateway its application names (#3683).
        caller.client ? { client: caller.client } : {},
        Array.isArray(details) && details.length === 1 ? {
          transaction: details[0],
          scopes: String(read.claims.scope || "").split(" "),
          audiences: [].concat(read.claims.aud) } : {}) } },
    crypto.randomUUID(),
    // It asks as itself, with the service's own client: its one
    // application holds the evaluate permission too.
    service.client);
    log.debug("Leaving AgentServices.permits(). " + got.permit);
    return { permit: got.permit,
      approval: !got.permit && got.obligations.some(function (one) {
        return (one.properties || {}).xacml_obligation === APPROVAL;
      }) };
  }

  /**
   * What a call is answered with that a person has to approve first: a
   * tool's own error, which a gateway that asks no decision point hands to
   * its caller unread. The body is the one this service's ext_authz answers
   * a gateway that asks with, so an agent reads one thing in both places.
   *
   * @param {object} tool - the tool
   * @returns {object} `{ result }`
   */
  static approvalRequired(tool) {
    log.debug("Entering AgentServices.approvalRequired(). " + tool.name);
    log.debug("Leaving AgentServices.approvalRequired().");
    return { result: { isError: true, content: [{ type: "text",
      text: JSON.stringify({ error: APPROVAL_REQUIRED,
        approval: { identifier: tool.resource,
                    actions: [tool.operation] } }) }] } };
  }

  /**
   * What a tool does to its records.
   *
   * @param {object} service - the service
   * @param {object} tool - the tool
   * @param {object} args - the arguments
   * @param {string} subject - who the token is about
   * @returns {object} the structured result
   */
  static effect(service, tool, args, subject) {
    log.debug("Entering AgentServices.effect(). " + tool.effect);
    const records = service.records[tool.collection];
    if (tool.effect === "append") {
      const record = Object.assign({}, args, { by: subject,
                                               at: new Date().toISOString() });
      records.push(record);
      records.splice(0, records.length - CompanionProperties.LAB_RECORDS);
      log.debug("Leaving AgentServices.effect(). Added.");
      return { added: record };
    }
    const found = records.filter(function (one) {
      return (!tool.owned || one.owner === subject) &&
        Object.keys(args).every(function (name) {
          return !Object.prototype.hasOwnProperty.call(one, name) ||
            one[name] === args[name];
        });
    });
    log.debug("Leaving AgentServices.effect(). " + found.length);
    return { records: found };
  }

  /**
   * One `tools/call`.
   *
   * @param {object} held - `{ service, checks }`
   * @param {object} read - the token
   * @param {object} request - `{ headers }`
   * @param {object} row - the arrival, completed here
   * @param {string} name - the tool
   * @param {object} args - the arguments
   * @returns {Promise<object>} `{ result }` or `{ error }`
   */
  async call(held, read, request, row, name, args) {
    log.debug("Entering AgentServices.call(). " + name);
    const service = held.service;
    const tool = service.tools.filter(function (one) {
      return one.name === name;
    })[0];
    Object.assign(row, { ok: false, tool: name, arguments: args });
    const decided = tool
      ? await this.permits(service, tool, read, tool.operation) : null;
    if (!tool) {
      row.why = "no-such-tool";
    } else if (!decided.permit) {
      row.why = decided.approval ? "approval-needed" : "not-permitted";
    } else {
      const said = await held.checks.call(name, request.headers,
                                          { arguments: args }, read);
      row.why = said.body.ok ? "" : said.body.reason;
      row.transaction = said.body.transaction || null;
    }
    let result = null;
    if (!row.why && tool.backend) {
      const done = await this.lab.bridge.call(service, tool, read.token, args);
      row.why = done.why || "";
      result = done.result;
    }
    if (row.why === "approval-needed") {
      log.debug("Leaving AgentServices.call(). A person has to approve it.");
      return AgentServices.approvalRequired(tool);
    }
    if (row.why) {
      log.debug("Leaving AgentServices.call(). " + row.why);
      return { error: { code: mcp.RPC.REFUSED, message: "Not permitted.",
        data: { reason: tool ? row.why : "not-permitted" } } };
    }
    row.ok = true;
    result = result || AgentServices.effect(service, tool, args,
                                            read.caller.subject);
    log.debug("Leaving AgentServices.call(). Done.");
    return { result: { isError: false, structuredContent: result,
      content: [{ type: "text", text: JSON.stringify(result) }] } };
  }

  /**
   * RFC 9728's document about a service, for a gateway that discovers its
   * authorization server.
   *
   * @param {string} name - the service
   * @returns {object|null} `{ status, body }`
   */
  metadata(name) {
    log.debug("Entering AgentServices.metadata(). " + name);
    const held = this.held.get(name);
    log.debug("Leaving AgentServices.metadata(). " + !!held);
    return held ? { status: HttpStatus.OK, body: {
      resource: held.service.audience,
      authorization_servers: [this.lab.service.issuer],
      bearer_methods_supported: ["header"],
      scopes_supported: Array.from(new Set(held.service.tools.map(
        function (one) {
          return one.scope;
        }))) } } : null;
  }

  /**
   * One request to a service.
   *
   * @param {string} name - the service
   * @param {object} request - `{ method, url, headers, text, body }`
   * @returns {Promise<object|null>} `{ status, body, headers }`, or null
   *   when there is no such service
   */
  async handle(name, request) {
    log.debug("Entering AgentServices.handle(). " + name);
    const held = this.held.get(name);
    if (!held) {
      log.debug("Leaving AgentServices.handle(). No such service.");
      return null;
    }
    const service = held.service;
    const row = this.lab.arrivals.add("service:" + name, request);
    row.asked = String((request.body || {}).method || request.method);
    const read = await this.lab.service.agentBearer(
      request.headers.authorization, service.audience,
      { proof: request.headers.dpop, method: request.method,
        url: service.url });
    row.claims = read.claims || null;
    row.why = read.why || await this.stands(service, read.token);
    if (row.why) {
      log.debug("Leaving AgentServices.handle(). " + row.why);
      if (row.why === NOT_ASKED) {
        return { status: refusalStatus(row.why), headers: {},
                 body: { error: "temporarily_unavailable" } };
      }
      return { status: HttpStatus.UNAUTHORIZED,
        body: { error: "invalid_token" },
        headers: { "WWW-Authenticate": (/^DPoP\s/i.test(
          String(request.headers.authorization || "")) ? "DPoP" : "Bearer") +
          " error=\"invalid_token\", " +
          "resource_metadata=\"" + service.url.replace(/^(https?:\/\/[^/]+)/,
            "$1" + METADATA) + "\"" } };
    }
    row.ok = true;
    if (request.method !== "POST") {
      const ends = request.method === "DELETE";
      log.debug("Leaving AgentServices.handle(). " + request.method);
      return { status: ends ? HttpStatus.NO_CONTENT
        : HttpStatus.METHOD_NOT_ALLOWED, body: {} };
    }
    const out = await mcp.serve({ name: name,
      list: async () => {
        const shown = [];
        for (const tool of service.tools) {
          if ((await this.permits(service, tool, read,
                                  this.lab.config.discovery)).permit) {
            shown.push({ name: tool.name, description: tool.description,
                         inputSchema: tool.inputSchema });
          }
        }
        row.shown = shown.map(function (one) {
          return one.name;
        });
        return shown;
      },
      call: (tool, args) => {
        return this.call(held, read, request, row, tool, args);
      } }, request.headers, request.body);
    log.debug("Leaving AgentServices.handle(). " + out.status);
    return out;
  }
}

module.exports = { AgentServices: AgentServices, read: read,
                   METADATA: METADATA };
