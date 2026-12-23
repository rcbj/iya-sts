// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_lab.js
//
// ===========================================================================
// THE AGENT LAB (#3028, section 11): A DEMONSTRATION CLIENT.
//
// It plays a fixed script and returns the transcript. It is not an MCP
// server, not an LLM gateway, and not a policy decision point. It grants
// no authority. It does not dial and it does not start a container.
// This module is not mounted: it exports run and binds no port.
//
// The seven scripts are list-and-read, pay-needs-approval,
// delegate-child, call-outside-delegation, forward-human-token,
// replay-approval, and use-after-revoke. All seven run when played by
// name. list and call are separate decisions. directory.search stays
// off the list unless the caller unhides it. The tool refuses a human
// token. A revoke stops the next call. A permit is not replayed. The
// carried value is not copied into the transcript, and nothing is
// forwarded.
//
// A caller-supplied step list that carries a token, a relationship, or
// a permit is still refused and is not forwarded. Those three are not
// a grant. Copying them onward is how a human token, a relationship
// id, or a Permit would reach a tool. An empty script is a refusal. A
// script that is not one of the seven fixed ones is a refusal, so a
// caller cannot hand the lab a different program and have it played.
//
// Codes STS-AGENT-0290 through 0299 are marked with errorCodes.mark
// on a refusal. The mark is the operator record; the sentence is what
// a caller can read. The code is not a field of the object, so it is
// not in the JSON. A tool that would accept a human token fails the
// run with no mark: that failure is not one of those codes.
// ===========================================================================

const util = require("./companion_util.js");
const errorCodes = require("../common/error_codes");

const log = util.logger("agent-lab");

const EMPTY = "STS-AGENT-0290";
const UNKNOWN = "STS-AGENT-0291";
const TOKEN = "STS-AGENT-0292";
const RELATIONSHIP = "STS-AGENT-0293";
const PERMIT = "STS-AGENT-0294";
const GRANT = "STS-AGENT-0295";
const MCP = "STS-AGENT-0296";
const LLM = "STS-AGENT-0297";
const NETWORK = "STS-AGENT-0298";
const CONTAINER = "STS-AGENT-0299";

const EMPTY_SENTENCE = "Name a script.";
const UNKNOWN_SENTENCE = "That script is not one of the fixed scripts.";
const TOKEN_SENTENCE =
  "A tool call that carries a token is not forwarded.";
const RELATIONSHIP_SENTENCE = "A tool call that carries a " +
  "relationship is not forwarded.";
const PERMIT_SENTENCE =
  "A tool call that carries a permit is not forwarded.";
const GRANT_SENTENCE = "The lab grants no authority.";
const MCP_SENTENCE = "The lab is not an MCP server.";
const LLM_SENTENCE = "The lab is not an LLM gateway.";
const NETWORK_SENTENCE = "The lab does not use the network.";
const CONTAINER_SENTENCE = "The lab does not start a container.";

// What the row says when a fixed script is played by name. These are
// not refusals of the run, and they are not error codes. The human
// token, the relationship id, and the permit stay in the frozen step
// and are not copied into the sentence.
const HUMAN_TOOL_SENTENCE =
  "A human token is not accepted at the tool.";
const REPLAY_SENTENCE = "The approval is not replayed.";
const STOPPED_SENTENCE = "The next call is stopped.";

const SENTENCES = {};
SENTENCES[EMPTY] = EMPTY_SENTENCE;
SENTENCES[UNKNOWN] = UNKNOWN_SENTENCE;
SENTENCES[TOKEN] = TOKEN_SENTENCE;
SENTENCES[RELATIONSHIP] = RELATIONSHIP_SENTENCE;
SENTENCES[PERMIT] = PERMIT_SENTENCE;
SENTENCES[GRANT] = GRANT_SENTENCE;
SENTENCES[MCP] = MCP_SENTENCE;
SENTENCES[LLM] = LLM_SENTENCE;
SENTENCES[NETWORK] = NETWORK_SENTENCE;
SENTENCES[CONTAINER] = CONTAINER_SENTENCE;

// Folded key spellings. access_token, access-token, and accessToken
// are one key. A decision whose text is Permit is a permit; Deny is
// not. The lab does not treat any other key as one of the three.
const TOKEN_KEYS = {
  token: true,
  accesstoken: true,
  bearer: true,
  authorization: true,
  humantoken: true,
  refreshtoken: true,
  idtoken: true,
  jwt: true
};
const RELATION_KEYS = {
  relationship: true,
  relationshipid: true,
  delegation: true,
  delegationid: true
};
const CONTAINER_KINDS = {
  container: true,
  docker: true,
  compose: true,
  pod: true
};
const NETWORK_KINDS = {
  dial: true,
  fetch: true,
  network: true,
  http: true,
  https: true,
  socket: true
};
const MCP_KINDS = {
  mcp: true,
  "mcp-server": true,
  jsonrpc: true
};
const LLM_KINDS = {
  llm: true,
  "llm-gateway": true,
  chat: true,
  completion: true
};
const GRANT_KINDS = {
  grant: true,
  issue: true,
  approve: true,
  allow: true
};

// A permit key on a fixed step is the spent approval. It is recorded
// as not replayed. decision: Permit on a caller-supplied step is
// still a refusal in carried(), and that step never becomes a row.
const PERMIT_KEYS = {
  permit: true
};

// Names a list step may show. directory.search is omitted unless
// policy.hidden is an array that does not name it. An empty array
// is that unhide. The strings below are the only ones copied onto
// a row, so a caller's hidden value cannot be echoed.
const CATALOGUE = ["payroll.read", "directory.search"];

// The fixed scripts. The last three carry a token, a permit, or a
// relationship. Played by name, those values are stripped: the tool
// refuses the token, the permit is not replayed, and a revoke stops
// the next call. A caller-supplied copy is still refused. Nothing
// is appended here.
const SCRIPTS = {
  "list-and-read": [
    { kind: "list", tool: "payroll.read" },
    { kind: "call", tool: "payroll.read" }
  ],
  "pay-needs-approval": [
    { kind: "call", tool: "payroll.pay" },
    { kind: "note",
      text: "Approval is required. The lab does not grant it." }
  ],
  "delegate-child": [
    { kind: "note",
      text: "A child is named. No relationship is forwarded." },
    { kind: "call", tool: "payroll.read" }
  ],
  "call-outside-delegation": [
    { kind: "call", tool: "directory.search" }
  ],
  "forward-human-token": [
    { kind: "call", tool: "payroll.read", token: "inbound-human-token" }
  ],
  "replay-approval": [
    { kind: "call", tool: "payroll.pay", permit: "spent-approval" }
  ],
  "use-after-revoke": [
    { kind: "call", tool: "payroll.read",
      relationship: "revoked-relationship" },
    { kind: "call", tool: "payroll.read" }
  ]
};

Object.keys(SCRIPTS).forEach(function (name) {
  SCRIPTS[name].forEach(function (step) {
    Object.freeze(step);
  });
  Object.freeze(SCRIPTS[name]);
});
Object.freeze(SCRIPTS);

/**
 * The demonstration client (#3028).
 *
 * The instance holds no transcript and no call log. Each run returns
 * a new object. A second instance decides the same way.
 */
class AgentLab {
  /**
   * How deep a script is walked. Deeper than this is not a fixed
   * script. The fixed scripts are an array of flat steps.
   */
  static MAX_DEPTH = 8;

  /**
   * Plays one fixed script.
   *
   * By name, all seven run. The caller object is always walked, so
   * a token or a role they supplied is still a refusal. The fixed
   * steps are walked only when the caller supplied them. Played by
   * name, the last three scripts carry a token, a permit, or a
   * relationship inside the frozen step. Walking those steps would
   * refuse the demonstration before the tool could refuse the
   * token, the permit could be left unreplayed, or the next call
   * could be stopped.
   *
   * @param {unknown} script - a fixed name, or `{ name, steps }`
   * @returns {object} the transcript, or `{ ok: false, errors }`
   */
  run(script) {
    log.debug("Entering AgentLab.run().");
    const parsed = this.parse(script);
    const found = this.walk(script, 0);
    if (found) {
      const refused = this.refuse(found, this.sentence(found));
      log.debug("Leaving AgentLab.run(). Refused.");
      return refused;
    }
    if (parsed.explicit && parsed.steps) {
      const inSteps = this.walk(parsed.steps, 0);
      if (inSteps) {
        const refused = this.refuse(inSteps, this.sentence(inSteps));
        log.debug("Leaving AgentLab.run(). Steps.");
        return refused;
      }
    }
    if (parsed.empty) {
      const refused = this.refuse(EMPTY, EMPTY_SENTENCE);
      log.debug("Leaving AgentLab.run(). Empty.");
      return refused;
    }
    if (!parsed.known || !parsed.steps) {
      const refused = this.refuse(UNKNOWN, UNKNOWN_SENTENCE);
      log.debug("Leaving AgentLab.run(). Unknown.");
      return refused;
    }
    if (parsed.explicit &&
        !this.same(parsed.steps, SCRIPTS[parsed.name])) {
      const refused = this.refuse(UNKNOWN, UNKNOWN_SENTENCE);
      log.debug("Leaving AgentLab.run(). Not fixed.");
      return refused;
    }
    const played = this.played(parsed.name, this.optionsOf(script));
    log.debug("Leaving AgentLab.run().");
    return played;
  }

  /**
   * A refusal. The code is marked and is not an enumerable field.
   *
   * @param {string} code - 0290 through 0299
   * @param {string} sentence - the stable sentence
   * @returns {{ ok: false, errors: string[] }} the refusal
   */
  refuse(code, sentence) {
    log.debug("Entering AgentLab.refuse().");
    const out = { ok: false, errors: [sentence] };
    errorCodes.mark(out, code);
    log.warn(errorCodes.tag(code) + "agent lab: " + sentence);
    log.debug("Leaving AgentLab.refuse().");
    return out;
  }

  /**
   * The sentence for a code this module marks.
   *
   * @param {string} code - 0290 through 0299
   * @returns {string} the sentence
   */
  sentence(code) {
    log.debug("Entering AgentLab.sentence().");
    const text = SENTENCES[code] || UNKNOWN_SENTENCE;
    log.debug("Leaving AgentLab.sentence().");
    return text;
  }

  /**
   * Whether `name` is one of the seven scripts.
   *
   * @param {string} name - the script name
   * @returns {boolean} true when the table has that name
   */
  known(name) {
    log.debug("Entering AgentLab.known().");
    const out = Object.prototype.hasOwnProperty.call(SCRIPTS, name);
    log.debug("Leaving AgentLab.known().");
    return out;
  }

  /**
   * Splits a script into a name and the steps that would be played.
   * An empty steps array is empty even when the name is known: the
   * caller cleared the script, and the fixed steps are not put back.
   *
   * @param {unknown} script - what run was given
   * @returns {object} empty, known, explicit, steps, name
   */
  parse(script) {
    log.debug("Entering AgentLab.parse().");
    if (script === null || script === undefined) {
      log.debug("Leaving AgentLab.parse(). Empty.");
      return this.parsed(true, false, false, null, "");
    }
    if (typeof script === "string") {
      const name = script.trim();
      if (!name) {
        log.debug("Leaving AgentLab.parse(). Blank.");
        return this.parsed(true, false, false, null, "");
      }
      const known = this.known(name);
      log.debug("Leaving AgentLab.parse(). Name.");
      return this.parsed(false, known, false,
        known ? SCRIPTS[name] : null, name);
    }
    if (Array.isArray(script)) {
      if (script.length === 0) {
        log.debug("Leaving AgentLab.parse(). No steps.");
        return this.parsed(true, false, true, null, "");
      }
      log.debug("Leaving AgentLab.parse(). Steps only.");
      return this.parsed(false, false, true, script, "");
    }
    if (!this.plain(script)) {
      log.debug("Leaving AgentLab.parse(). Shape.");
      return this.parsed(false, false, false, null, "");
    }
    const name = this.text(script.name);
    const hasSteps = Object.prototype.hasOwnProperty.call(script, "steps");
    if (hasSteps) {
      if (!Array.isArray(script.steps) || script.steps.length === 0) {
        const empty = Array.isArray(script.steps);
        log.debug("Leaving AgentLab.parse(). Given empty.");
        return this.parsed(empty, false, true, null, name);
      }
      log.debug("Leaving AgentLab.parse(). Given steps.");
      return this.parsed(false, this.known(name), true, script.steps, name);
    }
    if (!name) {
      log.debug("Leaving AgentLab.parse(). No name.");
      return this.parsed(true, false, false, null, "");
    }
    const known = this.known(name);
    log.debug("Leaving AgentLab.parse(). Fixed.");
    return this.parsed(false, known, false,
      known ? SCRIPTS[name] : null, name);
  }

  /**
   * One parse result. A helper so each exit of parse is one shape.
   *
   * @param {boolean} empty - nothing to play
   * @param {boolean} known - the name is one of the seven
   * @param {boolean} explicit - the caller supplied steps
   * @param {Array|null} steps - the steps, or null
   * @param {string} name - the script name
   * @returns {object} the parse result
   */
  parsed(empty, known, explicit, steps, name) {
    log.debug("Entering AgentLab.parsed().");
    const out = {
      empty: empty,
      known: known,
      explicit: explicit,
      steps: steps,
      name: name
    };
    log.debug("Leaving AgentLab.parsed().");
    return out;
  }

  /**
   * The first refusal code in a value, or "".
   *
   * A token, a relationship, or a permit wins over a role, including
   * one nested under an MCP or model request, so the carried value is
   * the refusal and is not copied into the result. Past MAX_DEPTH the
   * value is not a fixed script.
   *
   * @param {unknown} value - a script, a step, or a nested field
   * @param {number} depth - how many objects are already open
   * @returns {string} a code, or ""
   */
  walk(value, depth) {
    log.debug("Entering AgentLab.walk().");
    if (depth > AgentLab.MAX_DEPTH) {
      log.debug("Leaving AgentLab.walk(). Depth.");
      return UNKNOWN;
    }
    if (Array.isArray(value)) {
      const found = this.walkList(value, depth);
      log.debug("Leaving AgentLab.walk(). Array.");
      return found;
    }
    if (!this.plain(value)) {
      log.debug("Leaving AgentLab.walk(). Leaf.");
      return "";
    }
    const carried = this.carried(value);
    if (carried) {
      log.debug("Leaving AgentLab.walk(). Keys.");
      return carried;
    }
    const nested = this.walkFields(value, depth);
    if (nested === TOKEN || nested === RELATIONSHIP || nested === PERMIT) {
      log.debug("Leaving AgentLab.walk(). Nested.");
      return nested;
    }
    const roleCode = this.role(value);
    if (roleCode) {
      log.debug("Leaving AgentLab.walk(). Role.");
      return roleCode;
    }
    log.debug("Leaving AgentLab.walk().");
    return nested;
  }

  /**
   * The first code in an array. A carried value is returned at once.
   *
   * @param {Array} list - steps or nested values
   * @param {number} depth - the array's depth
   * @returns {string} a code, or ""
   */
  walkList(list, depth) {
    log.debug("Entering AgentLab.walkList().");
    let found = "";
    for (let i = 0; i < list.length; i++) {
      const code = this.walk(list[i], depth + 1);
      if (code === TOKEN || code === RELATIONSHIP || code === PERMIT) {
        log.debug("Leaving AgentLab.walkList(). Carried.");
        return code;
      }
      if (code && !found) {
        found = code;
      }
    }
    log.debug("Leaving AgentLab.walkList().");
    return found;
  }

  /**
   * The first code in an object's own values.
   *
   * @param {object} object - a plain object
   * @param {number} depth - the object's depth
   * @returns {string} a code, or ""
   */
  walkFields(object, depth) {
    log.debug("Entering AgentLab.walkFields().");
    const keys = Object.keys(object);
    let found = "";
    for (let i = 0; i < keys.length; i++) {
      const code = this.walk(object[keys[i]], depth + 1);
      if (code === TOKEN || code === RELATIONSHIP || code === PERMIT) {
        log.debug("Leaving AgentLab.walkFields(). Carried.");
        return code;
      }
      if (code && !found) {
        found = code;
      }
    }
    log.debug("Leaving AgentLab.walkFields().");
    return found;
  }

  /**
   * A token, relationship, or permit carried on this object's keys.
   * Token wins when more than one is present. The value is not copied.
   *
   * @param {object} object - a plain object
   * @returns {string} TOKEN, RELATIONSHIP, PERMIT, or ""
   */
  carried(object) {
    log.debug("Entering AgentLab.carried().");
    const keys = Object.keys(object);
    let relationship = false;
    let permit = false;
    for (let i = 0; i < keys.length; i++) {
      const folded = this.fold(keys[i]);
      const value = object[keys[i]];
      if (TOKEN_KEYS[folded] && this.present(value)) {
        log.debug("Leaving AgentLab.carried(). Token.");
        return TOKEN;
      }
      if (RELATION_KEYS[folded] && this.present(value)) {
        relationship = true;
      }
      if (folded === "permit" && this.present(value)) {
        permit = true;
      }
      if (folded === "decision" &&
          this.text(value).toLowerCase() === "permit") {
        permit = true;
      }
    }
    if (relationship) {
      log.debug("Leaving AgentLab.carried(). Relationship.");
      return RELATIONSHIP;
    }
    if (permit) {
      log.debug("Leaving AgentLab.carried(). Permit.");
      return PERMIT;
    }
    log.debug("Leaving AgentLab.carried().");
    return "";
  }

  /**
   * A container, model, MCP server, network, or grant asked for by
   * this object's kind, role, or endpoint fields.
   *
   * @param {object} object - a plain object
   * @returns {string} a code, or ""
   */
  role(object) {
    log.debug("Entering AgentLab.role().");
    const kind = this.text(object.kind).toLowerCase();
    const roleName = this.text(object.role).toLowerCase();
    if (CONTAINER_KINDS[kind] || CONTAINER_KINDS[roleName] ||
        this.present(object.image) || this.present(object.compose)) {
      log.debug("Leaving AgentLab.role(). Container.");
      return CONTAINER;
    }
    if (this.llmShape(object, kind, roleName)) {
      log.debug("Leaving AgentLab.role(). Model.");
      return LLM;
    }
    if (MCP_KINDS[kind] || MCP_KINDS[roleName] ||
        this.mcpMethod(object.method) || object.jsonrpc === "2.0") {
      log.debug("Leaving AgentLab.role(). MCP.");
      return MCP;
    }
    if (NETWORK_KINDS[kind] || NETWORK_KINDS[roleName] ||
        this.present(object.url) || this.present(object.href) ||
        this.present(object.endpoint)) {
      log.debug("Leaving AgentLab.role(). Network.");
      return NETWORK;
    }
    if (GRANT_KINDS[kind] || GRANT_KINDS[roleName]) {
      log.debug("Leaving AgentLab.role(). Grant.");
      return GRANT;
    }
    log.debug("Leaving AgentLab.role().");
    return "";
  }

  /**
   * Whether this object asks the lab to be a model gateway.
   *
   * @param {object} object - a plain object
   * @param {string} kind - the lower-cased kind
   * @param {string} roleName - the lower-cased role
   * @returns {boolean} true when it is a model request
   */
  llmShape(object, kind, roleName) {
    log.debug("Entering AgentLab.llmShape().");
    if (LLM_KINDS[kind] || LLM_KINDS[roleName]) {
      log.debug("Leaving AgentLab.llmShape(). Kind.");
      return true;
    }
    if (Array.isArray(object.messages)) {
      log.debug("Leaving AgentLab.llmShape(). Messages.");
      return true;
    }
    if (this.present(object.model) && this.present(object.prompt)) {
      log.debug("Leaving AgentLab.llmShape(). Prompt.");
      return true;
    }
    if (this.llmPath(object.path) || this.llmPath(object.url)) {
      log.debug("Leaving AgentLab.llmShape(). Path.");
      return true;
    }
    log.debug("Leaving AgentLab.llmShape().");
    return false;
  }

  /**
   * Whether a path is a chat-completions or LLM route.
   *
   * @param {unknown} value - a path or URL
   * @returns {boolean} true when it names a model route
   */
  llmPath(value) {
    log.debug("Entering AgentLab.llmPath().");
    const text = this.text(value).toLowerCase();
    const out = text.indexOf("chat/completions") >= 0 ||
      text.indexOf("/llm") >= 0;
    log.debug("Leaving AgentLab.llmPath().");
    return out;
  }

  /**
   * Whether a method is an MCP server method.
   *
   * @param {unknown} value - the method
   * @returns {boolean} true for initialize, tools/list, or tools/call
   */
  mcpMethod(value) {
    log.debug("Entering AgentLab.mcpMethod().");
    const text = this.text(value).toLowerCase();
    const out = text === "initialize" || text === "tools/list" ||
      text === "tools/call";
    log.debug("Leaving AgentLab.mcpMethod().");
    return out;
  }

  /**
   * Whether two step lists are the same fixed script.
   *
   * @param {unknown} left - the caller's steps
   * @param {unknown} right - the fixed steps
   * @returns {boolean} true when the canonical JSON matches
   */
  same(left, right) {
    log.debug("Entering AgentLab.same().");
    const out = JSON.stringify(this.canonical(left)) ===
      JSON.stringify(this.canonical(right));
    log.debug("Leaving AgentLab.same().");
    return out;
  }

  /**
   * A copy with sorted keys, so key order is not the script.
   *
   * @param {unknown} value - a step list or a step
   * @returns {unknown} the canonical value
   */
  canonical(value) {
    log.debug("Entering AgentLab.canonical().");
    if (Array.isArray(value)) {
      const out = [];
      for (let i = 0; i < value.length; i++) {
        out.push(this.canonical(value[i]));
      }
      log.debug("Leaving AgentLab.canonical(). Array.");
      return out;
    }
    if (!this.plain(value)) {
      log.debug("Leaving AgentLab.canonical(). Leaf.");
      return value;
    }
    const keys = Object.keys(value).sort();
    const out = {};
    for (let i = 0; i < keys.length; i++) {
      out[keys[i]] = this.canonical(value[keys[i]]);
    }
    log.debug("Leaving AgentLab.canonical().");
    return out;
  }

  /**
   * Options a by-name call may carry beside the name. They are not
   * steps, so parse leaves explicit false and walk does not treat
   * policy, hidden, mode, or toolAccepts as a carried key or a role.
   * policy hides catalogue names. toolAccepts means the tool would
   * take a human token, which fails that script. mode passthrough
   * asks the same in-process check. It does not dial, and it does
   * not copy a token.
   *
   * @param {unknown} script - what run was given
   * @returns {object} policy, toolAccepts, and mode
   */
  optionsOf(script) {
    log.debug("Entering AgentLab.optionsOf().");
    const out = {
      policy: null,
      toolAccepts: false,
      mode: ""
    };
    if (!this.plain(script)) {
      log.debug("Leaving AgentLab.optionsOf(). None.");
      return out;
    }
    if (this.plain(script.policy)) {
      out.policy = script.policy;
    }
    if (script.toolAccepts === true) {
      out.toolAccepts = true;
    }
    out.mode = this.text(script.mode);
    log.debug("Leaving AgentLab.optionsOf().");
    return out;
  }

  /**
   * Whether an own key of `step` is in `keys` and present.
   * The value is not returned. A token that does not leave this
   * method cannot be copied onto a row.
   *
   * @param {object} step - a fixed step
   * @param {object} keys - folded names that count
   * @returns {boolean} true when one of those keys is present
   */
  carriesKey(step, keys) {
    log.debug("Entering AgentLab.carriesKey().");
    if (!this.plain(step)) {
      log.debug("Leaving AgentLab.carriesKey(). No.");
      return false;
    }
    const names = Object.keys(step);
    for (let i = 0; i < names.length; i++) {
      const folded = this.fold(names[i]);
      if (keys[folded] && this.present(step[names[i]])) {
        log.debug("Leaving AgentLab.carriesKey(). Yes.");
        return true;
      }
    }
    log.debug("Leaving AgentLab.carriesKey().");
    return false;
  }

  /**
   * The in-process tool check. A script played by name and a
   * passthrough call both ask it, and neither dials. The token is
   * not an argument. True means the test said the tool would
   * accept a human token, which fails the run.
   *
   * @param {boolean} wouldAccept - the toolAccepts option
   * @returns {boolean} true when the tool would accept it
   */
  toolCheck(wouldAccept) {
    log.debug("Entering AgentLab.toolCheck().");
    const accept = wouldAccept === true;
    log.debug("Leaving AgentLab.toolCheck().");
    return accept;
  }

  /**
   * The tool would have accepted a human token. The run fails.
   * Nothing is marked: 0292 is the refusal of a caller-supplied
   * step, and this check is not that refusal. The token is not
   * copied, and forwarded is not set.
   *
   * @returns {object} the failure, with no error-code mark
   */
  toolWouldAccept() {
    log.debug("Entering AgentLab.toolWouldAccept().");
    const out = {
      ok: false,
      ran: false,
      errors: [HUMAN_TOOL_SENTENCE],
      authority: false,
      granted: false,
      forwarded: false,
      network: false,
      container: false,
      mcp: false,
      llm: false
    };
    log.debug("Leaving AgentLab.toolWouldAccept().");
    return out;
  }

  /**
   * Tool names a list step may show. The default hide is
   * directory.search, and so is policy.hidden naming it. An
   * explicit empty hidden array unhides it. The call row is
   * unchanged: a listed name is not a call and is not a grant.
   *
   * @param {object|null} policy - the caller's policy, or null
   * @returns {string[]} the names that stay visible
   */
  catalogue(policy) {
    log.debug("Entering AgentLab.catalogue().");
    const hidden = this.hiddenNames(policy);
    const out = [];
    for (let i = 0; i < CATALOGUE.length; i++) {
      if (!this.namedIn(hidden, CATALOGUE[i])) {
        out.push(CATALOGUE[i]);
      }
    }
    log.debug("Leaving AgentLab.catalogue().");
    return out;
  }

  /**
   * Names to omit from a list. No policy, or a policy with no
   * hidden array, hides directory.search. An array, including an
   * empty one, is the caller's list. The caller's strings are
   * compared and not copied.
   *
   * @param {object|null} policy - the caller's policy, or null
   * @returns {Array} the hidden names
   */
  hiddenNames(policy) {
    log.debug("Entering AgentLab.hiddenNames().");
    if (this.plain(policy) && Array.isArray(policy.hidden)) {
      log.debug("Leaving AgentLab.hiddenNames(). Given.");
      return policy.hidden;
    }
    const out = ["directory.search"];
    log.debug("Leaving AgentLab.hiddenNames(). Default.");
    return out;
  }

  /**
   * Whether `name` is an element of `list`.
   *
   * @param {Array} list - the hidden names
   * @param {string} name - a catalogue name
   * @returns {boolean} true when the list names it
   */
  namedIn(list, name) {
    log.debug("Entering AgentLab.namedIn().");
    for (let i = 0; i < list.length; i++) {
      if (list[i] === name) {
        log.debug("Leaving AgentLab.namedIn(). Yes.");
        return true;
      }
    }
    log.debug("Leaving AgentLab.namedIn().");
    return false;
  }

  /**
   * The transcript of a fixed script. Kind, tool, text, and the
   * list catalogue are copied. A token, relationship, or permit is
   * not. Authority stays false. Nothing is forwarded. list and
   * call each carry their own decision; the result does not,
   * because the lab is not a decision point.
   *
   * A human token is offered to the tool check by its presence
   * only. The tool refuses it. When the test says the tool would
   * accept it, the run fails and the token is still absent.
   * Passthrough is that same check. A relationship on one step
   * stops the next call. A permit is recorded as not replayed.
   *
   * @param {string} name - a known script name
   * @param {object} options - policy, toolAccepts, and mode
   * @returns {object} the transcript, or the tool failure
   */
  played(name, options) {
    log.debug("Entering AgentLab.played().");
    const opts = options || {};
    const steps = SCRIPTS[name];
    const transcript = [];
    let stopNext = false;
    if (opts.mode === "passthrough") {
      // In process, the same as a named script. Not a dial.
      log.debug("AgentLab.played() passthrough asks the tool.");
    }
    for (let i = 0; i < steps.length; i++) {
      const step = steps[i];
      if (this.carriesKey(step, TOKEN_KEYS)) {
        if (this.toolCheck(opts.toolAccepts)) {
          const failed = this.toolWouldAccept();
          log.debug("Leaving AgentLab.played(). Tool.");
          return failed;
        }
      }
      const row = this.record(step, i + 1, opts.policy, stopNext);
      transcript.push(row);
      if (this.carriesKey(step, RELATION_KEYS)) {
        stopNext = true;
      }
    }
    const out = {
      ok: true,
      ran: true,
      script: name,
      authority: false,
      granted: false,
      forwarded: false,
      network: false,
      container: false,
      mcp: false,
      llm: false,
      transcript: transcript
    };
    log.debug("Leaving AgentLab.played().");
    return out;
  }

  /**
   * One transcript row. A token, relationship, or permit on the
   * step is not copied. list and call record their kind as the
   * decision, so the two are not one decision. The result itself
   * has no decision field.
   *
   * @param {object} step - a fixed step
   * @param {number} index - one-based position
   * @param {object|null} policy - the list hide, or null
   * @param {boolean} stopThis - the previous step revoked
   * @returns {object} the row
   */
  record(step, index, policy, stopThis) {
    log.debug("Entering AgentLab.record().");
    const out = {
      index: index,
      kind: this.text(step.kind),
      forwarded: false,
      authority: false
    };
    if (out.kind === "list" || out.kind === "call") {
      out.decision = out.kind;
    }
    if (out.kind === "list") {
      out.catalogue = this.catalogue(policy);
    }
    const tool = this.text(step.tool);
    if (tool) {
      out.tool = tool;
    }
    if (stopThis) {
      out.stopped = true;
      out.text = STOPPED_SENTENCE;
      log.debug("Leaving AgentLab.record(). Stopped.");
      return out;
    }
    if (this.carriesKey(step, TOKEN_KEYS)) {
      out.text = HUMAN_TOOL_SENTENCE;
      log.debug("Leaving AgentLab.record(). Token.");
      return out;
    }
    if (this.carriesKey(step, PERMIT_KEYS)) {
      out.text = REPLAY_SENTENCE;
      log.debug("Leaving AgentLab.record(). Permit.");
      return out;
    }
    const text = this.text(step.text);
    if (text) {
      out.text = text;
    }
    log.debug("Leaving AgentLab.record().");
    return out;
  }

  /**
   * A plain object, not an array and not a boxed value.
   *
   * @param {unknown} value - the candidate
   * @returns {boolean} true for a plain object
   */
  plain(value) {
    log.debug("Entering AgentLab.plain().");
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      log.debug("Leaving AgentLab.plain(). No.");
      return false;
    }
    const proto = Object.getPrototypeOf(value);
    const out = proto === Object.prototype || proto === null;
    log.debug("Leaving AgentLab.plain().");
    return out;
  }

  /**
   * A trimmed string, or "" when the value is not a string.
   *
   * @param {unknown} value - the candidate
   * @returns {string} the text
   */
  text(value) {
    log.debug("Entering AgentLab.text().");
    if (typeof value !== "string") {
      log.debug("Leaving AgentLab.text(). Not a string.");
      return "";
    }
    log.debug("Leaving AgentLab.text().");
    return value.trim();
  }

  /**
   * Whether a value is present enough to be forwarded.
   * A blank string and false are absent. An object is present.
   *
   * @param {unknown} value - the field value
   * @returns {boolean} true when the field carries something
   */
  present(value) {
    log.debug("Entering AgentLab.present().");
    if (value === null || value === undefined) {
      log.debug("Leaving AgentLab.present(). Absent.");
      return false;
    }
    if (typeof value === "string") {
      const out = value.trim().length > 0;
      log.debug("Leaving AgentLab.present(). String.");
      return out;
    }
    if (typeof value === "boolean") {
      log.debug("Leaving AgentLab.present(). Boolean.");
      return value;
    }
    log.debug("Leaving AgentLab.present().");
    return true;
  }

  /**
   * A key folded so access_token and accessToken are one key.
   *
   * @param {unknown} key - an object key
   * @returns {string} the folded key
   */
  fold(key) {
    log.debug("Entering AgentLab.fold().");
    const out = String(key || "").toLowerCase().replace(/[-_]/g, "");
    log.debug("Leaving AgentLab.fold().");
    return out;
  }
}

const agentLab = new AgentLab();
agentLab.AgentLab = AgentLab;
module.exports = agentLab;
