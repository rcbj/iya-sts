// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_assistant.js
//
// ===========================================================================
// AN AGENT AT WORK (#3028): `POST /agent-lab/labs/{lab}/agents/{name}/task`.
// It asks a model what to do, does what the model says through a gateway,
// and answers in words. Unlike `agent_runner.js`, whose agents play a script
// against the lab's own gateway, this one speaks to any gateway.
//
// THE TASK SAYS WITH WHAT (every member the caller's, nothing named here):
//
//   message      what somebody asked it, in words
//   subjectToken a person's token, or `self: true` for an agent that runs
//                with nobody present, or `assertion` for one that another
//                organization vouches for
//   tools        the MCP endpoints: `[{ name, url, access }]`. `known` in one
//                is the names of tools somebody told it of, which it tries
//                though the endpoint did not list them. `version` is the
//                MCP version to speak there, the earlier one without it
//   model        `{ url, name, access }`, the chat completions base address
//   peers        other agents, over A2A: `[{ name, card, url, access }]`, each
//                shown to the model as a tool that takes a `message`
//   identity     `{ issuer, token }`: what another organization's issuer
//                gave the agent when a person signed in there. It is
//                exchanged there for an assertion addressed to this realm
//                (`agent_issuers.js`), and that is redeemed here
//   holds        the agent's tokens are bound to a key of its own, and it
//                proves the key with every request (`agent_key.js`).
//                `proof` is how it goes wrong: `none`, `other` (another
//                key's) or `same` (one proof for every request)
//   pauseAfter   how many calls to make before it waits, for what happens
//                in the middle of a task
//
// `access` is how it gets in: `{ audience, scope, details }` for a token of
// its own, exchanged from the one above, or `{ headers }` for a credential
// the gateway made itself. `access.subjectToken` stands in for the task's:
// the realm holds a token to the first audience it was exchanged for.
//
// ONE TASK, ONE TOKEN FOR EACH PLACE. It asks once and keeps the token until
// the task ends, so a task that goes on after its delegation was revoked
// carries a token somebody has to refuse.
//
// WHAT IT ANSWERS says what each step came to and what each of its tokens
// SAYS. No token is answered, logged or shown to the model.
//
// `pauseAt: "call"` has a task wait once the model has said what to call, and
// before it is called; `pauseAfter` is a number of turns, so with 0 the model
// was not asked yet.
//
// A task that waits answers `status: "waiting"` and a `run`, and a body of
// `{ run }` goes on from there. It also waits by itself, where a gateway says
// that a person has to approve a call: going on makes that call again, with
// the `requestState` it was given where the answer was "input required".
// ===========================================================================

const crypto = require("crypto");
const util = require("./companion_util.js");
const { McpClient } = require("./agent_mcp.js");
const { AgentKey } = require("./agent_key.js");
const a2a = require("./agent_a2a.js");
const { PepAppIdentity } = require("./pep_app_identity.js");
const CompanionProperties = require("./properties");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, BAD_REQUEST: 400 };

const log = util.logger("iya-sts-companion-agent-assistant");

const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const JWT_DPOP = "urn:ietf:params:oauth:grant-type:jwt-dpop";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token";
const ID_JAG = "urn:ietf:params:oauth:token-type:id-jag";
// What the lab's gateway answers while a person has not approved a call.
const PENDING = "approval-pending";
const NOT_ASKED = "not-asked";
const PEER = { type: "object", required: ["message"],
               properties: { message: { type: "string" } } };

/**
 * What a token says, for the record. It is not checked here.
 *
 * @param {string} token - a JWT
 * @returns {object|null} its claims
 */
function claimsOf(token) {
  log.debug("Entering claimsOf().");
  let out = null;
  try {
    out = JSON.parse(Buffer.from(String(token).split(".")[1], "base64url")
      .toString("utf8"));
  } catch (e) {
    // An opaque token says nothing.
    log.debug("Caught in claimsOf(): " + ((e && e.message) || e));
  }
  log.debug("Leaving claimsOf().");
  return out;
}

// The grant an assertion is presented under: one that names a DPoP key has a
// grant of its own.
function grantOf(assertion) {
  log.debug("Entering grantOf().");
  const bound = ((claimsOf(assertion) || {}).cnf || {}).jkt;
  log.debug("Leaving grantOf(). " + !!bound);
  return bound ? JWT_DPOP : JWT_BEARER;
}

// The film's sign-in client is named in the ID token. A later call that
// carries that token and forgets the type is still that token.
function issuedTo(token, client) {
  log.debug("Entering issuedTo().");
  const claims = claimsOf(token);
  const aud = [].concat(claims && claims.aud !== undefined ? claims.aud : []);
  const ok = !!client && aud.indexOf(client) >= 0;
  log.debug("Leaving issuedTo(). " + ok);
  return ok;
}

/**
 * The arguments of a model's call.
 *
 * @param {string} text - the JSON the model wrote
 * @returns {object} the arguments, {} when they cannot be read
 */
function argumentsOf(text) {
  log.debug("Entering argumentsOf().");
  let out = {};
  try {
    const value = JSON.parse(text || "{}");
    out = value && typeof value === "object" ? value : {};
  } catch (e) {
    // A model may write anything. The tool refuses what it needs and lacks.
    log.debug("Caught in argumentsOf(): " + ((e && e.message) || e));
  }
  log.debug("Leaving argumentsOf().");
  return out;
}

// The body a gateway handed on when a person has to approve the call.
// The published gateway returns the authorization server's JSON as the
// HTTP body. The lab's own gateway names its reason beside that body. A tool
// service that asks for itself answers it as its tool's error (`result`).
function approvalOf(error, result) {
  log.debug("Entering approvalOf().");
  const texts = result && result.isError === true
    ? [].concat(result.content || []).map(function (one) {
      return String((one || {}).text || "");
    }) : [];
  if (error && error.message) {
    texts.push(String(error.message));
  }
  if (error && error.data) {
    texts.push(typeof error.data === "string" ? error.data
      : JSON.stringify(error.data));
  }
  let found = null;
  texts.forEach(function (text) {
    if (found || text.indexOf("approval_required") < 0) {
      return;
    }
    const start = text.indexOf("{");
    const end = text.lastIndexOf("}");
    const slice = start >= 0 && end > start ? text.slice(start, end + 1)
      : text;
    try {
      const value = JSON.parse(slice);
      const body = value && value.error === "approval_required" ? value
        : (value && value.data &&
           value.data.error === "approval_required" ? value.data : null);
      if (body && body.approval) {
        found = body;
      }
    } catch (e) {
      // Cut off, or not JSON. The call stays a refusal.
      log.debug("Caught in approvalOf(): " + ((e && e.message) || e));
    }
  });
  log.debug("Leaving approvalOf(). " + !!found);
  return found;
}

// One agent_transaction. The operation and the resource are what the
// authorization server named. A payment's three members stand beside
// details, and every other argument is shown inside details.
function transactionOf(id, approval, args) {
  log.debug("Entering transactionOf().");
  const actions = approval && approval.actions;
  const identifier = approval && String(approval.identifier || "");
  let out = null;
  if (Array.isArray(actions) && actions.length === 1 && identifier) {
    out = { type: "agent_transaction", transaction_id: id,
      actions: [String(actions[0])], identifier: identifier };
    const extra = {};
    const paying = { payee: true, amount: true, currency: true };
    Object.keys(args || {}).forEach(function (name) {
      const value = args[name];
      const text = typeof value === "string" ? value
        : JSON.stringify(value);
      if (!text) {
        return;
      }
      if (paying[name]) {
        out[name] = text;
      } else {
        extra[name] = text;
      }
    });
    if (Object.keys(extra).length) {
      out.details = extra;
    }
  }
  log.debug("Leaving transactionOf(). " + !!out);
  return out;
}

/**
 * The agents of one lab that work with a model.
 */
class AgentAssistant {
  /**
   * @param {object} lab - the lab: `service`, `config` and `agent(name)`
   * @param {object} opts - `caFile`, and `origins`, all an agent may dial
   */
  constructor(lab, opts) {
    log.debug("Entering AgentAssistant.constructor().");
    this.lab = lab;
    this.dialer = new PepAppIdentity(opts);
    this.runs = new Map();
    log.debug("Leaving AgentAssistant.constructor().");
  }

  /**
   * One request to a gateway or a peer.
   *
   * @param {string} url - the address
   * @param {object} options - as `PepAppIdentity.send()`
   * @returns {Promise<object>} `{ status, headers, text }`
   */
  dial(url, options) {
    log.debug("Entering AgentAssistant.dial().");
    this.dialer.config.caPem = this.lab.service.config.caPem;
    log.debug("Leaving AgentAssistant.dial().");
    return this.dialer.send(url, Object.assign({
      timeoutMs: CompanionProperties.AGENT_TIMEOUT_MS }, options));
  }

  /**
   * The headers that let a run in somewhere, a token asked for once.
   *
   * @param {object} run - the run
   * @param {string} place - what the token is for, for the record
   * @param {object} access - `{ headers }` or `{ audience, scope, details }`,
   *   or `{ unaddressed: true, scope, details }` for a token that names no
   *   audience.
   *   `header`, one or a list, is where the token goes when not only in
   *   `Authorization`, and
   *   `gate` another access, for a gateway that has to be let in at too.
   *   `target` is where a proof is for, when it is dialled another way, and
   *   `scheme` how a token bound to a key is sent, `DPoP` unless said
   * @returns {Promise<object>} `{ headers, send }` or `{ error }`; `send` is
   *   `dial()`, with a proof for each request where there is a key
   */
  async enter(run, place, access) {
    log.debug("Entering AgentAssistant.enter(). " + place);
    const given = access || {};
    const gate = given.gate ? await this.enter(run, "gate " + place, given.gate)
      : { headers: {} };
    // `unaddressed` asks for a token that names no audience at all, which
    // the realm decides from the scope alone.
    if (gate.error || (!given.audience && given.unaddressed !== true)) {
      log.debug("Leaving AgentAssistant.enter(). " + (gate.error ||
                "The gateway's own."));
      return gate.error ? gate
        : { headers: Object.assign({}, gate.headers, given.headers),
            send: this.dial.bind(this) };
    }
    const held = JSON.stringify([given.audience, given.scope || "",
      given.details || null, given.subjectToken || ""]);
    if (!run.tokens.has(held)) {
      const got = await this.token(run, given);
      const claims = claimsOf(got.token);
      run.steps.push({ step: "token", place: place, ok: !got.error,
        error: got.error || "", audience: given.audience, claims: claims });
      if (got.error) {
        log.debug("Leaving AgentAssistant.enter(). " + got.error);
        return { error: got.error };
      }
      run.tokens.set(held, got.token);
    }
    log.debug("Leaving AgentAssistant.enter().");
    const headers = Object.assign({}, gate.headers, given.headers);
    [].concat(given.header || "Authorization").forEach(function (name) {
      headers[String(name)] = (run.key ? given.scheme || "DPoP" : "Bearer") +
        " " + run.tokens.get(held);
    });
    return { headers: headers,
             send: this.proving(run, run.tokens.get(held), given.target) };
  }

  /**
   * `dial()` for a run whose token is bound to a key: each request with a
   * proof of its own, or with what the task says is wrong with it.
   *
   * @param {object} run - the run
   * @param {string} token - the token
   * @param {string} [target] - where the proof is for
   * @returns {Function} as `dial()`
   */
  proving(run, token, target) {
    log.debug("Entering AgentAssistant.proving().");
    const wrong = String(run.asked.proof || "");
    const key = wrong === "other" ? new AgentKey() : run.key;
    let last = "";
    log.debug("Leaving AgentAssistant.proving().");
    return (url, options) => {
      const o = options || {};
      if (run.key && wrong !== "none") {
        last = wrong === "same" && last ? last
          : key.proof(o.method || "GET", target || url, token);
      }
      return this.dial(url, Object.assign({}, o, { headers: Object.assign({},
        o.headers, last ? { DPoP: last } : {}) }));
    };
  }

  /**
   * An assertion about a person who signed in at another organization, from
   * that organization's issuer.
   *
   * @param {object} run - the run
   * @param {object} access - `{ audience, scope }`, what it is wanted for
   * @returns {Promise<string>} the assertion, or ''
   */
  async assertion(run, access) {
    log.debug("Entering AgentAssistant.assertion().");
    const identity = run.asked.identity;
    const r = await this.lab.post("/issuers/" + encodeURIComponent(
      identity.issuer) + "/token", {}, Object.assign({
      grant_type: EXCHANGE, requested_token_type: ID_JAG,
      subject_token: identity.token, subject_token_type: ID_TOKEN,
      client_id: identity.client || run.agent.client,
      audience: this.lab.service.issuer, resource: access.audience,
      scope: access.scope || "" }, identity.claims
      ? { claims: identity.claims } : {}));
    const got = String(r.json.access_token || "");
    run.steps.push({ step: "assertion", place: identity.issuer, ok: !!got,
      error: got ? "" : String(r.json.error || "refused"),
      claims: claimsOf(got) });
    log.debug("Leaving AgentAssistant.assertion(). " + !!got);
    return got;
  }

  /**
   * A token of the agent's own for one audience.
   *
   * @param {object} run - the run
   * @param {object} access - `{ audience, scope, details, subjectToken }`
   * @returns {Promise<object>} `{ token }` or `{ error }`
   */
  async token(run, access) {
    log.debug("Entering AgentAssistant.token().");
    const client = run.agent.client;
    const subject = access.subjectToken || run.asked.subjectToken;
    const form = { scope: access.scope || "" };
    if (access.audience) {
      form.resource = access.audience;
    }
    if (access.details) {
      form.authorization_details = JSON.stringify(access.details);
    }
    if (run.asked.identity) {
      const assertion = await this.assertion(run, access);
      log.debug("Leaving AgentAssistant.token(). By an assertion.");
      return assertion ? this.lab.service.token(client, Object.assign(form, {
        grant_type: grantOf(assertion), assertion: assertion }), run.key)
        : { error: "no-assertion" };
    }
    log.debug("Leaving AgentAssistant.token().");
    if (run.asked.self === true) {
      return this.lab.service.token(client, Object.assign(form,
        { grant_type: "client_credentials" }), run.key);
    }
    if (run.asked.assertion) {
      return this.lab.service.token(client, Object.assign(form, {
        grant_type: JWT_BEARER,
        assertion: this.lab.issuers.sign(run.asked.assertion) }), run.key);
    }
    // The film asks with the ID token. The sign-in application, which the
    // token names, is issued an identity assertion. The access token that
    // comes back is what the gateway is shown, and this server issues it.
    if (this.lab.film &&
        (/id_token$/.test(String(access.subjectTokenType || "")) ||
         issuedTo(subject, this.lab.film.client))) {
      log.debug("Leaving AgentAssistant.token(). By the ID token.");
      return this.identityAssertion(run, access, subject, this.lab.film);
    }
    return this.lab.service.exchange(client, subject, Object.assign({},
      access, { workload: run.asked.workload }));
  }

  /**
   * An identity assertion from this realm's ID token, and the access
   * token the gateway is shown.
   *
   * Where the film redeems (`film.redeems`), this is the draft's flow
   * (draft-ietf-oauth-identity-assertion-authz-grant-06): the assertion
   * is asked for the resource authorization server, for the resource the
   * caller named, with its scope and any one transaction, and the access
   * token is the one that server issues when it is redeemed there. The
   * redemption names no scope and no resource: what was signed is what
   * is asked for. Until a transaction is approved it answers
   * `authorization_pending`.
   *
   * Otherwise the assertion is only issued, and the access token is
   * exchanged for the ID token here: the gateway then exchanges at this
   * realm's default authorization server.
   *
   * @param {object} run - the run
   * @param {object} access - `{ audience, scope, details }`
   * @param {string} subject - the ID token
   * @param {object} film - `client`, `audience`, `issue`, `redeem`,
   *   `redeems`
   * @returns {Promise<object>} `{ token }` or `{ error }`
   */
  async identityAssertion(run, access, subject, film) {
    log.debug("Entering AgentAssistant.identityAssertion().");
    const asked = film.redeems ? Object.assign({
      resource: String(access.audience || ""),
      scope: String(access.scope || "") }, access.details ? {
      authorization_details: JSON.stringify(access.details) } : {}) : {};
    // Bound to the assistant's own key: this server redeems an assertion
    // only with a proof of possession, and the token it issues is bound
    // to that key. Every call with that token proves it too. An assertion
    // that is only shown is bound to a key of its own, so that the tokens
    // of the run stay as they were asked for.
    if (film.redeems && !run.key) {
      run.key = new AgentKey();
    }
    const issued = await this.lab.service.token(film.client, Object.assign({
      grant_type: EXCHANGE, requested_token_type: ID_JAG,
      subject_token: subject, subject_token_type: ID_TOKEN,
      audience: film.audience }, asked), film.redeems ? run.key
      : new AgentKey(), film.issue);
    const assertion = String(issued.token || "");
    run.steps.push({ step: "assertion", place: film.audience,
      ok: !!assertion, error: issued.error || "",
      subjectTokenType: ID_TOKEN, claims: claimsOf(assertion) });
    if (!assertion) {
      log.debug("Leaving AgentAssistant.identityAssertion(). " +
                (issued.error || "refused"));
      return { error: issued.error || "no-assertion" };
    }
    if (film.redeems) {
      const redeemed = await this.lab.service.token(film.client, {
        grant_type: grantOf(assertion), assertion: assertion }, run.key,
      film.redeem);
      run.steps.push({ step: "redeem", place: film.redeem,
        ok: !!redeemed.token, error: redeemed.error || "",
        claims: claimsOf(String(redeemed.token || "")) });
      log.debug("Leaving AgentAssistant.identityAssertion(). Redeemed: " +
                (redeemed.token ? "yes" : (redeemed.error || "no")));
      return redeemed;
    }
    // What the gateway is shown is a token this authorization server
    // issued, for the gateway. The assertion's audience is the resource
    // authorization server, and that server refuses an audience mapped
    // here. The payroll exchange is the gateway's own, at that server.
    log.debug("Leaving AgentAssistant.identityAssertion().");
    return this.lab.service.token(film.client, {
      grant_type: EXCHANGE, subject_token: subject,
      subject_token_type: ID_TOKEN, resource: access.audience,
      scope: access.scope || "" }, null, film.issue);
  }

  /**
   * Opens every place the task works with, and lists what the model may
   * call.
   *
   * @param {object} run - the run
   */
  async open(run) {
    log.debug("Entering AgentAssistant.open().");
    for (const place of run.asked.tools || []) {
      const step = { step: "tools", place: place.name, ok: false, error: "",
                     names: [] };
      const entered = await this.enter(run, place.name, place.access);
      if (entered.error) {
        step.error = entered.error;
      } else {
        const client = new McpClient(entered.send, place.url,
                                     entered.headers, place.version);
        // A call that has to be approved asks for a second token for this
        // same place, from the access the first token was asked with.
        client.access = place.access || {};
        const opened = await client.open();
        const listed = opened.result ? await client.request("tools/list", {})
          : opened;
        step.status = listed.status;
        step.ok = !!listed.result;
        step.error = listed.error ? String(listed.error.message || "refused")
          : "";
        step.reason = String(((listed.error || {}).data || {}).reason || "");
        ((listed.result || {}).tools || []).forEach(function (tool) {
          step.names.push(tool.name);
          run.offered.push({ name: tool.name, place: place.name,
            description: tool.description || tool.name,
            parameters: tool.inputSchema || { type: "object" },
            client: client, meta: (place.meta || {})[tool.name] });
        });
        (place.known || []).map(String).filter(function (name) {
          return step.ok && step.names.indexOf(name) < 0;
        }).forEach(function (name) {
          run.offered.push({ name: name, place: place.name,
            description: name, parameters: { type: "object" },
            client: client });
        });
      }
      run.steps.push(step);
    }
    (run.asked.peers || []).forEach(function (peer) {
      run.offered.push({ name: peer.name, place: peer.name, peer: peer,
        description: "Asks another agent.", parameters: PEER });
    });
    log.debug("Leaving AgentAssistant.open(). " + run.offered.length);
  }

  /**
   * Asks the model for the next message.
   *
   * @param {object} run - the run
   * @returns {Promise<object|null>} the message, or null where it was
   *   refused
   */
  async think(run) {
    log.debug("Entering AgentAssistant.think().");
    const model = run.asked.model;
    const step = { step: "model", place: "model", ok: false, error: "" };
    run.steps.push(step);
    const entered = await this.enter(run, "model", model.access);
    if (entered.error) {
      step.error = entered.error;
      log.debug("Leaving AgentAssistant.think(). No way in.");
      return null;
    }
    const asked = { model: model.name, messages: run.messages };
    if (run.offered.length) {
      asked.tools = run.offered.map(function (one) {
        return { type: "function", function: { name: one.name,
          description: one.description, parameters: one.parameters } };
      });
    }
    const r = await entered.send(util.stripTrailingSlashes(model.url) +
      "/chat/completions", { method: "POST",
      headers: Object.assign({ "Content-Type": "application/json",
                               Accept: "application/json" },
      entered.headers), body: JSON.stringify(asked) });
    step.status = r.status;
    let message = null;
    try {
      message = r.status === HttpStatus.OK
        ? JSON.parse(r.text).choices[0].message : null;
    } catch (e) {
      // Not a completion. The step carries what it was.
      log.debug("Caught in AgentAssistant.think(): " +
                ((e && e.message) || e));
    }
    step.ok = !!message;
    step.error = message ? "" : r.text.slice(0, 300);
    log.debug("Leaving AgentAssistant.think(). " + step.ok);
    return message;
  }

  /**
   * The same transaction, for as long as this run retries one call.
   *
   * @param {object} run - the run
   * @param {string} name - the tool
   * @param {object} args - the call's arguments
   * @returns {string} the transaction id
   */
  approvalId(run, name, args) {
    log.debug("Entering AgentAssistant.approvalId().");
    if (!run.approvals) {
      run.approvals = new Map();
    }
    const key = name + "\n" + JSON.stringify(args || {});
    let id = run.approvals.get(key);
    if (!id) {
      id = "tx-" + crypto.randomBytes(8).toString("hex");
      run.approvals.set(key, id);
    }
    log.debug("Leaving AgentAssistant.approvalId().");
    return id;
  }

  /**
   * Puts a token a person approved onto the client that sends the call.
   * A token bound to the run's key is sent with a proof of THAT token
   * (RFC 9449 section 4.2, `ath`), so the client's sender changes with it.
   *
   * @param {object} run - the run
   * @param {object} tool - the offered tool
   * @param {string} token - the access token
   */
  present(run, tool, token) {
    log.debug("Entering AgentAssistant.present().");
    const headers = (tool.client && tool.client.headers) || {};
    const scheme = String(headers.Authorization || "").split(" ")[0] ||
      "Bearer";
    headers.Authorization = scheme + " " + token;
    tool.client.headers = headers;
    if (run.key) {
      tool.client.send = this.proving(run, token,
        (tool.client.access || {}).target);
    }
    log.debug("Leaving AgentAssistant.present().");
  }

  /**
   * Asks for the one token a call that has to be approved is sent with.
   * The identity assertion is not this exchange: that assertion carries
   * no authorization details, and a second one would be a second record.
   *
   * @param {object} run - the run
   * @param {object} tool - the offered tool
   * @param {object} args - the call's arguments
   * @param {object} response - what `tools/call` answered
   * @returns {Promise<object|null>} `{ pending }` or `{ token }`, or null
   *   when the answer was not a demand for an approval
   */
  async askApproval(run, tool, args, response) {
    log.debug("Entering AgentAssistant.askApproval().");
    const body = approvalOf((response || {}).error,
                            (response || {}).result);
    if (!body) {
      log.debug("Leaving AgentAssistant.askApproval(). Not one.");
      return null;
    }
    // The agent's own name for the transaction, where the call says it in
    // its `_meta`, so asking again about one it already named is the same
    // transaction, and a new name is a new one.
    const said = ((tool.meta || {}).authorization_details || [])[0] || {};
    const named = typeof said.transaction_id === "string" &&
      said.transaction_id ? said.transaction_id : "";
    const detail = transactionOf(named ||
      this.approvalId(run, tool.name, args), body.approval, args);
    if (!detail) {
      log.debug("Leaving AgentAssistant.askApproval(). Unreadable.");
      return null;
    }
    const access = (tool.client && tool.client.access) || {};
    const subject = access.subjectToken || run.asked.subjectToken;
    const film = this.lab.film;
    let got;
    if (film && film.client && film.redeems) {
      got = await this.identityAssertion(run, Object.assign({}, access,
        { details: [detail] }), subject, film);
    } else if (film && film.client && film.issue) {
      got = await this.lab.service.token(film.client, {
        grant_type: EXCHANGE, subject_token: subject,
        subject_token_type: ID_TOKEN,
        resource: String(access.audience || ""),
        scope: String(access.scope || ""),
        authorization_details: JSON.stringify([detail]) }, null,
      film.issue);
    } else {
      got = await this.token(run, Object.assign({}, access, {
        details: [detail], subjectToken: subject }));
    }
    const recorded = { step: "token", place: "approval", ok: !!got.token,
      error: got.error || "", audience: String(access.audience || ""),
      tool: tool.name };
    if (got.error === "authorization_pending") {
      recorded.reason = PENDING;
    }
    run.steps.push(recorded);
    log.debug("Leaving AgentAssistant.askApproval(). " +
              (got.token ? "Issued." : (got.error || "refused")));
    return got.error === "authorization_pending" ? { pending: true }
      : (got.token ? { token: got.token } : { error: got.error || "" });
  }

  /**
   * Does what the model said to.
   *
   * @param {object} run - the run
   * @param {object} call - one of the message's `tool_calls`
   * @returns {Promise<string>} what the model is told
   */
  async act(run, call) {
    log.debug("Entering AgentAssistant.act().");
    const name = String((call.function || {}).name || "");
    const args = argumentsOf((call.function || {}).arguments);
    const tool = run.offered.filter(function (one) {
      return one.name === name;
    })[0];
    const step = { step: "call", place: tool ? tool.place : "", tool: name,
                   arguments: args, ok: false, error: "", result: null };
    run.steps.push(step);
    if (!tool) {
      step.error = "no such tool";
    } else if (tool.peer) {
      const entered = await this.enter(run, tool.place, tool.peer.access);
      const said = entered.error ? { error: entered.error }
        : await a2a.ask(entered.send, tool.peer,
                        entered.headers, String(args.message || ""));
      Object.assign(step, { ok: !said.error, status: said.status,
        error: said.error || "", result: said.text || null });
    } else {
      const callFor = function () {
        log.debug("Entering callFor().");
        log.debug("Leaving callFor().");
        return Object.assign({ name: name, arguments: args },
          tool.meta ? { _meta: tool.meta } : {},
          run.state ? { requestState: run.state } : {});
      };
      let r = await tool.client.request("tools/call", callFor());
      // A gateway that holds the call for a person answers "input required"
      // with a requestState, which the next call sends back (#3328).
      const read = function (answered) {
        log.debug("Entering read().");
        const waits = !!answered.result &&
          answered.result.resultType === "input_required";
        run.state = waits ? String(answered.result.requestState || "") : "";
        const result = waits ? null : answered.result;
        step.status = answered.status;
        step.ok = !!result && result.isError !== true;
        step.error = answered.error
          ? String(answered.error.message || "refused")
          : (waits ? "It waits for a person."
            : (step.ok ? "" : JSON.stringify(result).slice(0, 300)));
        step.reason = waits ? PENDING
          : String(((answered.error || {}).data || {}).reason || "");
        step.result = step.ok ? result.structuredContent || result.content
          : null;
        log.debug("Leaving read(). " + step.ok);
      };
      read(r);
      // A hard refusal is left as it is. A demand for an approval is a
      // token asked for here, and the same call is sent once that token
      // has been issued. Until then the run waits.
      if (!step.ok && step.reason !== PENDING) {
        const asked = await this.askApproval(run, tool, args, r);
        if (asked && asked.pending) {
          step.reason = PENDING;
        } else if (asked && asked.token) {
          this.present(run, tool, asked.token);
          r = await tool.client.request("tools/call", callFor());
          read(r);
        }
      }
    }
    log.debug("Leaving AgentAssistant.act(). " + step.ok);
    return step.ok ? (typeof step.result === "string" ? step.result
      : JSON.stringify(step.result)) : "It was refused: " + step.error;
  }

  /**
   * The headers with a token a waiting task has, whatever became of it since.
   *
   * @param {object} agent - the agent
   * @param {object} asked - `{ run, access: { audience } }`
   * @returns {object} `{ headers }` or `{ error }`
   */
  again(agent, asked) {
    log.debug("Entering AgentAssistant.again().");
    const kept = this.runs.get(String(asked.run));
    const audience = String((asked.access || {}).audience || "");
    const held = kept && kept.agent.name === agent.name
      ? Array.from(kept.tokens.keys()).filter(function (one) {
        return JSON.parse(one)[0] === audience;
      })[0] : undefined;
    log.debug("Leaving AgentAssistant.again(). " + !!held);
    return held ? { headers: { Authorization: (kept.key ? "DPoP " :
      "Bearer ") + kept.tokens.get(held) },
    send: this.proving(kept, kept.tokens.get(held)) }
      : { error: "no-such-token" };
  }

  /**
   * One request the agent makes with a token of its own, and no model asked:
   * what an operator has an agent do once, and what a test has it try.
   *
   * @param {object} agent - the agent
   * @param {object} asked - `{ url, method, body, access }`, and who the
   *   token is from, as a task's. `run` is a task of its that waits, whose
   *   token for `access.audience` it uses again and asks for no other
   * @returns {Promise<object>} `{ status, body }`
   */
  async call(agent, asked) {
    log.debug("Entering AgentAssistant.call(). " + agent.name);
    const run = { agent: agent, asked: asked, tokens: new Map(), steps: [],
                  key: asked.holds === true ? new AgentKey() : null };
    const entered = asked.run ? this.again(agent, asked)
      : await this.enter(run, "call", asked.access);
    let r = { status: 0, text: "" };
    if (!entered.error) {
      r = await entered.send(String(asked.url), {
        method: asked.method || "POST",
        headers: Object.assign({ "Content-Type": "application/json",
          Accept: "application/json, text/event-stream" }, entered.headers),
        body: asked.method === "GET" ? undefined
          : JSON.stringify(asked.body || {}) });
    }
    log.debug("Leaving AgentAssistant.call(). " + r.status);
    return { status: HttpStatus.OK, body: { ok: !entered.error,
      error: entered.error || "", claims: (run.steps[0] || {}).claims || null,
      status: r.status, text: r.text.slice(0, CompanionProperties
        .LAB_CALL_CHARACTERS) } };
  }

  /**
   * Goes on until the model has no more to ask, or the task waits.
   *
   * @param {object} run - the run
   * @returns {Promise<object>} the answer, as `run()`'s `body`
   */
  async go(run) {
    log.debug("Entering AgentAssistant.go().");
    while (run.turns < CompanionProperties.LAB_TURNS && !run.answer) {
      const pause = Number(run.asked.pauseAfter);
      if (run.asked.pauseAfter !== undefined && run.turns === pause &&
          !run.paused) {
        run.paused = true;
        log.debug("Leaving AgentAssistant.go(). Waits.");
        return this.wait(run);
      }
      if (!run.calls.length) {
        const message = await this.think(run);
        if (!message) {
          log.debug("Leaving AgentAssistant.go(). No model.");
          return AgentAssistant.told(run, "failed");
        }
        run.messages.push(message);
        run.calls = (message.tool_calls || []).slice();
        run.answer = run.calls.length ? "" : String(message.content || "");
      }
      if (run.asked.pauseAt === "call" && run.calls.length && !run.paused) {
        run.paused = true;
        log.debug("Leaving AgentAssistant.go(). Waits with a call to make.");
        return this.wait(run);
      }
      while (run.calls.length) {
        const call = run.calls[0];
        const content = await this.act(run, call);
        if (run.steps[run.steps.length - 1].reason === PENDING) {
          log.debug("Leaving AgentAssistant.go(). Waits for a person.");
          return this.wait(run);
        }
        run.calls.shift();
        run.messages.push({ role: "tool", tool_call_id: call.id,
                            content: content });
      }
      run.turns += 1;
    }
    log.debug("Leaving AgentAssistant.go().");
    return AgentAssistant.told(run, run.answer ? "done" : "failed");
  }

  /**
   * Keeps a run until somebody has it go on.
   *
   * @param {object} run - the run
   * @returns {object} the body
   */
  wait(run) {
    log.debug("Entering AgentAssistant.wait().");
    while (this.runs.size >= CompanionProperties.LAB_RUNS) {
      this.runs.delete(this.runs.keys().next().value);
    }
    this.runs.set(run.id, run);
    log.debug("Leaving AgentAssistant.wait().");
    return AgentAssistant.told(run, "waiting");
  }

  /**
   * What a run says of itself.
   *
   * @param {object} run - the run
   * @param {string} status - `done`, `waiting` or `failed`
   * @returns {object} the body
   */
  static told(run, status) {
    log.debug("Entering AgentAssistant.told(). " + status);
    log.debug("Leaving AgentAssistant.told().");
    return { ok: true, run: run.id, status: status,
             answer: run.answer || "", steps: run.steps };
  }

  /**
   * Why a task may not begin, or ''.
   *
   * @param {object} asked - the task
   * @param {object|null} agent - the agent
   * @returns {string} the reason
   */
  refusal(asked, agent) {
    log.debug("Entering AgentAssistant.refusal().");
    const places = (asked.tools || []).map(function (one) {
      return one.url;
    }).concat((asked.peers || []).map(function (one) {
      return one.card;
    }), (asked.model || {}).url);
    let why = "";
    if (!agent) {
      why = "no-such-agent";
    } else if (typeof asked.message !== "string" || !asked.message) {
      why = "no-message";
    } else {
      why = places.map((one) => {
        return this.dialer.refusalOf(one);
      }).filter(Boolean)[0] || "";
    }
    log.debug("Leaving AgentAssistant.refusal(). " + why);
    return why;
  }

  /**
   * Begins a task, or goes on with one that waits.
   *
   * @param {string} name - the agent
   * @param {object} asked - the task, or `{ run }`
   * @returns {Promise<object>} `{ status, body }`
   */
  async run(name, asked) {
    log.debug("Entering AgentAssistant.run(). " + name);
    const now = Date.now();
    this.runs.forEach((one, id) => {
      if (one.until <= now) {
        this.runs.delete(id);
      }
    });
    const agent = this.lab.agent(name);
    let run = null;
    let why = "";
    if (asked.run) {
      run = this.runs.get(String(asked.run)) || null;
      // Taken before it goes on, so two requests cannot both.
      this.runs.delete(String(asked.run));
      why = run && run.agent.name === name ? "" : "no-such-run";
    } else {
      why = this.refusal(asked, agent);
    }
    if (why) {
      log.debug("Leaving AgentAssistant.run(). " + why);
      return { status: HttpStatus.BAD_REQUEST,
               body: { ok: false, reason: why } };
    }
    try {
      if (!run) {
        run = { id: crypto.randomUUID(), agent: agent, asked: asked,
          steps: [], tokens: new Map(), offered: [], turns: 0,
          key: asked.holds === true ? new AgentKey() : null,
          paused: false, answer: "", calls: [],
          messages: [{ role: "user", content: asked.message }],
          until: now + CompanionProperties.LAB_RUN_TTL_MS };
        await this.open(run);
        const unasked = run.steps.filter(function (one) {
          return one.reason === NOT_ASKED;
        })[0];
        if (unasked) {
          // The model would say that there is no such tool.
          run.answer = unasked.error;
          log.debug("Leaving AgentAssistant.run(). Not asked.");
          return { status: HttpStatus.OK,
                   body: AgentAssistant.told(run, "failed") };
        }
      }
      const body = await this.go(run);
      log.debug("Leaving AgentAssistant.run(). " + body.status);
      return { status: HttpStatus.OK, body: body };
    } catch (e) {
      log.debug("Caught in AgentAssistant.run(): " + ((e && e.message) || e));
      // Somebody it dialled did not answer. That is what the task came to.
      log.warn("agent lab: " + name + "'s task ended: " +
               ((e && e.stack) || e));
      run.steps.push({ step: "unreachable", place: "", ok: false,
                       error: "somebody did not answer" });
      log.debug("Leaving AgentAssistant.run(). Unreachable.");
      return { status: HttpStatus.OK,
               body: AgentAssistant.told(run, "failed") };
    }
  }
}

module.exports = { AgentAssistant: AgentAssistant, claimsOf: claimsOf,
                   transactionOf: transactionOf };
