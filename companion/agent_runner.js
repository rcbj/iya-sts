// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_runner.js
//
// ===========================================================================
// THE LAB'S AGENTS (#3028, section 11): `POST /agent-lab/agents/{name}/run`,
// and the tasks one agent hands another at `POST /agent-lab/a2a/tasks`.
//
// AN AGENT HERE IS A STATE MACHINE AND NOT A MODEL. It plays one of the
// scripts below and says what happened. It decides nothing, and what a step
// came to is reported and never judged: whoever plays the script knows what
// it should have been.
//
// It is handed a person's access token for one run and authenticates as its
// own client. For every call it exchanges that token for a new one of its
// own, addressed to the gateway, so an agent whose delegation has ended is
// stopped before it reaches the gateway. No refresh token is ever asked for.
//
// A SCRIPT THAT WAITS answers `status: "waiting"` and a `run` id. A body of
// `{ run }` goes on from there. Whatever the script is about happens in
// between: a person approves, or somebody revokes. A run is kept ten minutes
// and only so many are.
//
// The tool, its arguments and the transaction are the caller's. No script
// names any.
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");
const { refusalStatus } = require("./agent_lab_service.js");
const CompanionProperties = require("./properties");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, BAD_REQUEST: 400 };

const log = util.logger("iya-sts-companion-agent-runner");

const LIST = "list";
const CALL = "call";
// What a token handed to another agent asks for: whose work it is.
const IDENTITY = "openid";
// As CALL, with a token for the run's own tool and the name of another one.
const OUTSIDE = "outside";
// The person's own token, sent to the gateway as it is.
const PERSON = "person";
const CHILD = "child";
const WAIT = "wait";

const SCRIPTS = Object.freeze({
  "list-and-read": [LIST, CALL],
  "call-needs-approval": [CALL, WAIT, CALL],
  "delegate-child": [CHILD],
  "call-outside-delegation": [LIST, OUTSIDE],
  "forward-human-token": [PERSON],
  "replay-approval": [CALL, WAIT, CALL, CALL],
  "use-after-revoke": [CALL, WAIT, CALL]
});

/**
 * The agents of one lab.
 */
class AgentRunner {
  /** The scripts, by name. */
  static SCRIPTS = SCRIPTS;

  /**
   * @param {object} lab - the lab: `service`, `config`, `tool(name)`,
   *   `agent(name)`, `note(row)` and `callGateway(authorization, message)`
   */
  constructor(lab) {
    log.debug("Entering AgentRunner.constructor().");
    this.lab = lab;
    this.runs = new Map();
    log.debug("Leaving AgentRunner.constructor().");
  }

  /**
   * An agent's own token for the gateway.
   *
   * @param {object} agent - the agent
   * @param {string} subject - the token it was handed
   * @param {object} tool - the tool it is about to call
   * @returns {Promise<object>} `{ token }`, or `{ error }`
   */
  gatewayToken(agent, subject, tool) {
    log.debug("Entering AgentRunner.gatewayToken(). " + agent.name);
    log.debug("Leaving AgentRunner.gatewayToken().");
    return this.lab.service.exchange(agent.client, subject,
      { audience: this.lab.config.gateway.audience,
        scope: this.lab.config.gateway.scope || tool.scope });
  }

  /**
   * One MCP request, and what came back.
   *
   * @param {string} token - the bearer
   * @param {string} method - the MCP method
   * @param {object} params - its parameters
   * @returns {Promise<object>} `{ ok, result, reason, error }`
   */
  async ask(token, method, params) {
    log.debug("Entering AgentRunner.ask(). " + method);
    const r = await this.lab.callGateway("Bearer " + token, {
      jsonrpc: "2.0", id: crypto.randomUUID(), method: method,
      params: params });
    const error = r.json.error;
    const data = (error && error.data) || {};
    const out = r.json.result ? { ok: true, result: r.json.result }
      : { ok: false, reason: String(data.reason || "refused"),
          error: String(data.error || "") };
    log.debug("Leaving AgentRunner.ask(). " + out.ok);
    return out;
  }

  /**
   * One `tools/call`, by an agent, on the token it was handed.
   *
   * @param {object} agent - the agent
   * @param {string} subject - that token
   * @param {object} tool - the tool
   * @param {object} asked - `arguments` and `transaction`
   * @param {object} [named] - the tool the token is asked for, when it is
   *   not the one called
   * @returns {Promise<object>} what happened
   */
  async call(agent, subject, tool, asked, named) {
    log.debug("Entering AgentRunner.call(). " + tool.name);
    const got = await this.gatewayToken(agent, subject, named || tool);
    if (got.error) {
      log.debug("Leaving AgentRunner.call(). " + got.error);
      return { ok: false, reason: "no-token", error: got.error };
    }
    const out = await this.ask(got.token, "tools/call",
                               this.params(tool, asked));
    log.debug("Leaving AgentRunner.call().");
    return out;
  }

  /**
   * The parameters of a `tools/call`.
   *
   * @param {object} tool - the tool
   * @param {object} asked - `arguments` and `transaction`
   * @returns {object} the parameters
   */
  params(tool, asked) {
    log.debug("Entering AgentRunner.params().");
    log.debug("Leaving AgentRunner.params().");
    return Object.assign({ name: tool.name,
      arguments: asked.arguments || {} }, asked.transaction
      ? { _meta: { authorization_details: [asked.transaction] } } : {});
  }

  /**
   * Hands the call to another agent, which exchanges this one's token for
   * its own and takes it to the task endpoint.
   *
   * @param {object} agent - the agent that hands it on
   * @param {object} run - the run
   * @returns {Promise<object>} what happened
   */
  async handOn(agent, run) {
    log.debug("Entering AgentRunner.handOn().");
    const child = this.lab.agent(run.asked.child);
    const mine = child.audience ? await this.lab.service.exchange(
      agent.client, run.subject, { audience: child.audience, scope: IDENTITY })
      : await this.gatewayToken(agent, run.subject, run.tool);
    const theirs = mine.error ? mine
      : await this.gatewayToken(child, mine.token, run.tool);
    if (theirs.error) {
      log.debug("Leaving AgentRunner.handOn(). " + theirs.error);
      return { ok: false, reason: "no-token", error: theirs.error };
    }
    const out = await this.task("Bearer " + theirs.token, {
      tool: run.tool.name, arguments: run.asked.arguments });
    log.debug("Leaving AgentRunner.handOn().");
    return out.body;
  }

  /**
   * A task an agent was handed. The token is that agent's own and has to say
   * another agent handed it on.
   *
   * @param {string} authorization - the header
   * @param {object} body - `{ tool, arguments }`
   * @returns {Promise<object>} `{ status, body }`
   */
  async task(authorization, body) {
    log.debug("Entering AgentRunner.task().");
    const read = await this.lab.service.agentBearer(authorization,
      this.lab.config.gateway.audience);
    const why = read.why ||
      (read.caller.chain.length < 2 ? "not-handed-on" : "");
    const tool = this.lab.tool(body.tool);
    this.lab.note(Object.assign({ kind: "task", ok: !why, why: why,
      tool: tool ? tool.name : "", bearer: authorization }, read.caller));
    if (why || !tool) {
      log.debug("Leaving AgentRunner.task(). Refused.");
      return { status: why ? refusalStatus(why) : HttpStatus.BAD_REQUEST,
               body: { ok: false, reason: why || "no-such-tool" } };
    }
    const out = await this.ask(read.token, "tools/call",
                               this.params(tool, body));
    log.debug("Leaving AgentRunner.task().");
    return { status: HttpStatus.OK, body: Object.assign(out,
                                              { chain: read.caller.chain }) };
  }

  /**
   * One step of a script.
   *
   * @param {string} kind - one of the words above
   * @param {object} run - the run
   * @returns {Promise<object>} what happened
   */
  async step(kind, run) {
    log.debug("Entering AgentRunner.step(). " + kind);
    let out = null;
    if (kind === LIST) {
      const got = await this.gatewayToken(run.agent, run.subject, run.tool);
      out = got.error ? { ok: false, reason: "no-token", error: got.error }
        : await this.ask(got.token, "tools/list", {});
    } else if (kind === CHILD) {
      out = await this.handOn(run.agent, run);
    } else if (kind === PERSON) {
      out = await this.ask(run.subject, "tools/call",
                           this.params(run.tool, run.asked));
    } else {
      out = await this.call(run.agent, run.subject,
        kind === OUTSIDE ? run.outside : run.tool, run.asked, run.tool);
    }
    log.debug("Leaving AgentRunner.step(). " + out.ok);
    return Object.assign({ step: kind }, out);
  }

  /**
   * Why a run may not begin, or ''.
   *
   * @param {object} asked - the body
   * @param {object|null} agent - the agent
   * @returns {string} the reason
   */
  refusal(asked, agent) {
    log.debug("Entering AgentRunner.refusal().");
    const steps = Object.prototype.hasOwnProperty.call(SCRIPTS,
      String(asked.script)) ? SCRIPTS[asked.script] : null;
    let why = "";
    if (!agent) {
      why = "no-such-agent";
    } else if (!steps) {
      why = "no-such-script";
    } else if (typeof asked.subjectToken !== "string" ||
               !asked.subjectToken) {
      why = "no-subject-token";
    } else if (!this.lab.tool(asked.tool) || (steps.indexOf(OUTSIDE) >= 0 &&
               !this.lab.tool(asked.outsideTool))) {
      why = "no-such-tool";
    } else if (steps.indexOf(CHILD) >= 0 && !this.lab.agent(asked.child)) {
      why = "no-such-agent";
    }
    log.debug("Leaving AgentRunner.refusal(). " + why);
    return why;
  }

  /**
   * Begins a script, or goes on with one that waits.
   *
   * @param {string} name - the agent
   * @param {object} asked - `{ script, subjectToken, tool, arguments,
   *   transaction, outsideTool, child }`, or `{ run }`
   * @returns {Promise<object>} `{ status, body }`
   */
  async run(name, asked) {
    log.debug("Entering AgentRunner.run(). " + name);
    const now = Date.now();
    this.runs.forEach((one, id) => {
      if (one.until <= now) {
        this.runs.delete(id);
      }
    });
    const agent = this.lab.agent(name);
    let run = asked.run ? this.runs.get(String(asked.run)) : null;
    if (asked.run) {
      // Taken before it is played, so two requests cannot both go on.
      this.runs.delete(String(asked.run));
    }
    const why = asked.run ? (run && run.agent === agent ? ""
      : "no-such-run") : this.refusal(asked, agent);
    if (why) {
      log.debug("Leaving AgentRunner.run(). " + why);
      return { status: HttpStatus.BAD_REQUEST,
               body: { ok: false, ran: false, reason: why } };
    }
    if (!run) {
      run = { id: crypto.randomUUID(), script: asked.script, at: 0,
        agent: agent, subject: asked.subjectToken, asked: asked, steps: [],
        tool: this.lab.tool(asked.tool),
        outside: this.lab.tool(asked.outsideTool),
        until: now + CompanionProperties.LAB_RUN_TTL_MS };
    }
    const kinds = SCRIPTS[run.script];
    while (run.at < kinds.length && kinds[run.at] !== WAIT) {
      run.steps.push(await this.step(kinds[run.at], run));
      run.at += 1;
    }
    const waits = run.at < kinds.length;
    if (waits) {
      run.at += 1;
      while (this.runs.size >= CompanionProperties.LAB_RUNS) {
        this.runs.delete(this.runs.keys().next().value);
      }
      this.runs.set(run.id, run);
    }
    log.debug("Leaving AgentRunner.run(). " + (waits ? "Waits." : "Done."));
    return { status: HttpStatus.OK, body: { ok: true, ran: true,
      script: run.script,
      run: run.id, status: waits ? "waiting" : "done", steps: run.steps } };
  }
}

module.exports = { AgentRunner: AgentRunner };
