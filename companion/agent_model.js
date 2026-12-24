// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_model.js
//
// ===========================================================================
// WHAT STANDS WHERE A MODEL PROVIDER WOULD (#3028): the OpenAI-shaped chat
// completions API with tool calls, which is what an AI gateway forwards to,
// at `/agent-lab/labs/{lab}/model/v1/chat/completions` and `/models`.
//
// IT TAKES ITS OWN KEY AND NOTHING ELSE. `_setup` says the key. A request
// with any other credential is refused, and `agent_arrivals.js` keeps what
// each one carried, so a test asserts that a person's token never came.
//
// IT IS A TABLE AND NOT A MODEL. `_setup` gives rules, `{ when, calls, say
// }`. The first whose `when` is in the last thing the user said is played:
// one call of `calls` for each turn, then `say`, in which `{results}` is what
// the tools answered, and `{context}` what the system messages say. It holds
// nothing between two requests: the turn is counted in the conversation it is
// sent, as a real one is.
//
// A CALL NAMES A TOOL BY WHAT IT IS CALLED AT ITS SERVICE. A gateway may show
// it under a longer name (`payroll-read`, `payroll_read`), so the tool
// offered whose name ends with it is the one called. Where none is, the
// answer says so, and nothing is called.
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, BAD_REQUEST: 400, UNAUTHORIZED: 401 };

const log = util.logger("iya-sts-companion-agent-model");

/**
 * The text of one message, whichever way it is written.
 *
 * @param {object} message - a chat message
 * @returns {string} its text
 */
function textOf(message) {
  log.debug("Entering textOf().");
  const content = (message || {}).content;
  log.debug("Leaving textOf().");
  return Array.isArray(content) ? content.map(function (part) {
    return String((part || {}).text || "");
  }).join("") : String(content || "");
}

/**
 * The offered tool a planned call means.
 *
 * @param {object[]} offered - the request's `tools`
 * @param {string} name - the tool's own name
 * @returns {string} the name it is offered under, or ''
 */
function offeredAs(offered, name) {
  log.debug("Entering offeredAs(). " + name);
  const names = offered.map(function (one) {
    return String(((one || {}).function || {}).name || "");
  });
  const tail = "(^|[^A-Za-z0-9])" + name.replace(/[^A-Za-z0-9]/g, "[-_.]") +
    "$";
  log.debug("Leaving offeredAs().");
  return names.filter(function (one) {
    return new RegExp(tail).test(one);
  })[0] || "";
}

/**
 * The next message of a conversation.
 *
 * @param {object[]} rules - `[{ when, calls: [{ tool, arguments }], say }]`
 * @param {object} asked - the request
 * @returns {object} the assistant's message
 */
function next(rules, asked) {
  log.debug("Entering next().");
  const messages = Array.isArray(asked.messages) ? asked.messages : [];
  const at = messages.map(function (one) {
    return (one || {}).role;
  }).lastIndexOf("user");
  const said = textOf(messages[at]);
  const since = messages.slice(at + 1);
  const rule = rules.filter(function (one) {
    return said.indexOf(String(one.when)) >= 0;
  })[0];
  const turn = since.filter(function (one) {
    return one.role === "assistant" && Array.isArray(one.tool_calls) &&
      one.tool_calls.length;
  }).length;
  const planned = rule && (rule.calls || [])[turn];
  const answer = { role: "assistant", content: null };
  if (planned) {
    const name = offeredAs(Array.isArray(asked.tools) ? asked.tools : [],
                           String(planned.tool));
    if (name) {
      answer.tool_calls = [{ id: "call-" + crypto.randomUUID(),
        type: "function", function: { name: name,
          arguments: JSON.stringify(planned.arguments || {}) } }];
    } else {
      answer.content = "I was not offered a tool called " + planned.tool +
        ".";
    }
  } else {
    answer.content = String(rule ? rule.say || "{results}"
      : "I have no answer to that.").replace("{results}", function () {
      return since.filter(function (one) {
        return one.role === "tool";
      }).map(textOf).join("\n");
    }).replace("{context}", function () {
      return messages.filter(function (one) {
        return (one || {}).role === "system";
      }).map(textOf).join("\n");
    });
  }
  log.debug("Leaving next(). " + (answer.tool_calls ? "A call." : "Words."));
  return answer;
}

/**
 * The model provider of one lab.
 */
class AgentModel {
  /**
   * @param {object} lab - the lab: `config` and `arrivals`
   */
  constructor(lab) {
    log.debug("Entering AgentModel.constructor().");
    this.lab = lab;
    log.debug("Leaving AgentModel.constructor().");
  }

  /**
   * One request to the provider.
   *
   * @param {string} path - the path under `/model`
   * @param {object} request - `{ method, url, headers, text, body }`
   * @returns {object|null} `{ status, body }` or, for a stream, `{ status,
   *   events }`; null when there is no such path
   */
  handle(path, request) {
    log.debug("Entering AgentModel.handle(). " + path);
    const model = this.lab.config.model;
    if (!model || ["/v1/models", "/v1/chat/completions"].indexOf(path) < 0) {
      log.debug("Leaving AgentModel.handle(). No such path.");
      return null;
    }
    const row = this.lab.arrivals.add("model", request);
    const asked = request.body && typeof request.body === "object"
      ? request.body : {};
    row.asked = path;
    row.offered = (Array.isArray(asked.tools) ? asked.tools : [])
      .map(function (one) {
        return String(((one || {}).function || {}).name || "");
      });
    if (request.headers.authorization !== "Bearer " + model.key) {
      row.why = "another-credential";
      log.debug("Leaving AgentModel.handle(). Not its key.");
      return { status: HttpStatus.UNAUTHORIZED, body: { error: {
        message: "Incorrect API key provided.",
        type: "invalid_request_error", code: "invalid_api_key" } } };
    }
    row.ok = true;
    if (path === "/v1/models") {
      log.debug("Leaving AgentModel.handle(). The models.");
      return { status: HttpStatus.OK, body: { object: "list", data: [
        { id: model.name, object: "model", created: 0,
          owned_by: "agent-lab" }] } };
    }
    if (!Array.isArray(asked.messages)) {
      log.debug("Leaving AgentModel.handle(). No messages.");
      return { status: HttpStatus.BAD_REQUEST, body: { error: {
        message: "messages is required.",
        type: "invalid_request_error" } } };
    }
    const message = next(model.rules, asked);
    const reason = message.tool_calls ? "tool_calls" : "stop";
    const about = { id: "chatcmpl-" + crypto.randomUUID(),
      created: Math.floor(Date.now() / 1000),
      model: String(asked.model || model.name) };
    const usage = { prompt_tokens: 1, completion_tokens: 1,
                    total_tokens: 2 };
    if (asked.stream === true) {
      const delta = Object.assign({}, message, message.tool_calls ? {
        tool_calls: message.tool_calls.map(function (one, i) {
          return Object.assign({ index: i }, one);
        }) } : {});
      const chunk = function (choice, more) {
        return Object.assign({ object: "chat.completion.chunk" }, about,
          { choices: choice ? [Object.assign({ index: 0 }, choice)] : [] },
          more || {});
      };
      log.debug("Leaving AgentModel.handle(). A stream.");
      return { status: HttpStatus.OK, events: [
        chunk({ delta: delta, finish_reason: null }),
        chunk({ delta: {}, finish_reason: reason }),
        chunk(null, { usage: usage }), "[DONE]"] };
    }
    log.debug("Leaving AgentModel.handle().");
    return { status: HttpStatus.OK, body: Object.assign({
      object: "chat.completion" }, about, { choices: [{ index: 0,
        message: message, finish_reason: reason }], usage: usage }) };
  }
}

module.exports = { AgentModel: AgentModel, textOf: textOf };
