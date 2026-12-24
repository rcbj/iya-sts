// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_bridge.js
//
// ===========================================================================
// BETWEEN AN AGENT'S TOKEN AND A BACK END THAT KNOWS NONE (#3028). A tool of
// a service that names a `backend` is not done by the service: it asks the
// realm for the credential that back end takes, and calls it through the bus.
//
//   saml       WS-Trust 1.4: a RequestSecurityToken with the agent's token in
//              `ActAs`, answered with a SAML 2.0 assertion
//   kerberos   RFC 8693, with `requested_token_type` a Kerberos AP-REQ; or
//              WS-Trust, with that `TokenType`, where the back end's `over`
//              is `ws-trust`
//
// It is an agent of its own to the realm, with a delegation of its own below
// the caller's: the same policy decides as for a JWT, and refuses here as it
// does there. It holds no account at the back end, and nothing is kept
// between two calls.
//
// NOTHING IS TRANSLATED HERE. The realm says who the person is and who acts;
// this file carries the answer.
// ===========================================================================

const util = require("./companion_util.js");
const backends = require("./agent_backends.js");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, INTERNAL_SERVER_ERROR: 500 };

const log = util.logger("iya-sts-companion-agent-bridge");

const WST = "http://docs.oasis-open.org/ws-sx/ws-trust/200512";
const WST14 = "http://docs.oasis-open.org/ws-sx/ws-trust/200802";
const WSP = "http://schemas.xmlsoap.org/ws/2004/09/policy";
const WSA = "http://www.w3.org/2005/08/addressing";
const JWT = "urn:ietf:params:oauth:token-type:jwt";
const SAML = "http://docs.oasis-open.org/wss/oasis-wss-saml-token-" +
  "profile-1.1#SAMLV2.0";
const TICKET = "http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-" +
  "profile-1.1#GSS_Kerberosv5_AP_REQ";
const ISSUED = new RegExp("<(?:[A-Za-z0-9_-]+:)?RequestedSecurityToken>" +
  "([\\s\\S]*?)</(?:[A-Za-z0-9_-]+:)?RequestedSecurityToken>");

const SEALED = new RegExp("<(?:[A-Za-z0-9_-]+:)?BinarySecurityToken[^>]*>" +
  "([^<]+)<");

/**
 * The bridge of one lab.
 */
class AgentBridge {
  /**
   * @param {object} lab - the lab: `service`, `backends` and `send()`
   */
  constructor(lab) {
    log.debug("Entering AgentBridge.constructor().");
    this.lab = lab;
    log.debug("Leaving AgentBridge.constructor().");
  }

  /**
   * What the realm's security token service issues for a back end, from the
   * token a call came with.
   *
   * @param {object} service - the service, with its `client` and `secret`
   * @param {string} token - the token
   * @param {string} audience - the back end's
   * @param {string} type - the `TokenType`
   * @returns {Promise<string>} what is in `RequestedSecurityToken`, or '' when
   *   the realm refused
   */
  async issued(service, token, audience, type) {
    log.debug("Entering AgentBridge.issued().");
    const esc = util.esc;
    const r = await this.lab.service.send(this.lab.service.base + "/sts", {
      method: "POST", headers: { Accept: "application/soap+xml",
        "Content-Type": "application/soap+xml" },
      body: backends.envelope("<wsse:UsernameToken><wsse:Username>" +
        esc(service.client) + "</wsse:Username><wsse:Password>" +
        esc(service.secret) + "</wsse:Password></wsse:UsernameToken>",
      "<wst:RequestSecurityToken xmlns:wst=\"" + WST + "\">" +
        "<wst:RequestType>" + WST + "/Issue</wst:RequestType>" +
        "<wst:TokenType>" + type + "</wst:TokenType><wsp:AppliesTo " +
        "xmlns:wsp=\"" + WSP + "\"><wsa:EndpointReference xmlns:wsa=\"" +
        WSA + "\"><wsa:Address>" + esc(audience) + "</wsa:Address>" +
        "</wsa:EndpointReference></wsp:AppliesTo><wst14:ActAs " +
        "xmlns:wst14=\"" + WST14 + "\"><wsse:BinarySecurityToken " +
        "xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-" +
        "wss-wssecurity-secext-1.0.xsd\" ValueType=\"" + JWT + "\">" +
        esc(token) + "</wsse:BinarySecurityToken></wst14:ActAs>" +
        "</wst:RequestSecurityToken>") });
    const issued = r.status === HttpStatus.OK ? ISSUED.exec(r.text) : null;
    log.debug("Leaving AgentBridge.issued(). " + r.status);
    return issued ? issued[1].trim() : "";
  }

  /**
   * A Kerberos AP-REQ for a back end, from the token a call came with.
   *
   * @param {object} service - the service, with its `client`
   * @param {string} token - the token
   * @param {object} backend - the back end
   * @param {string} scope - the tool's
   * @returns {Promise<object>} `{ authorization }` or `{ error }`
   */
  async ticket(service, token, backend, scope) {
    log.debug("Entering AgentBridge.ticket().");
    const audience = backend.audience;
    if (backend.over === "ws-trust") {
      const found = SEALED.exec(await this.issued(service, token, audience,
                                                  TICKET));
      log.debug("Leaving AgentBridge.ticket(). " + !!found);
      return found ? { authorization: "Negotiate " +
        found[1].replace(/\s/g, "") } : { error: "refused" };
    }
    const got = await this.lab.service.exchange(service.client, token, {
      audience: audience, scope: scope, type: TICKET });
    log.debug("Leaving AgentBridge.ticket(). " + (got.error || ""));
    return got.error ? { error: got.error } : { authorization: "Negotiate " +
      Buffer.from(got.token, "base64url").toString("base64") };
  }

  /**
   * Has a back end do what a tool says.
   *
   * @param {object} service - the service
   * @param {object} tool - its tool, with a `backend`
   * @param {string} token - the token the call came with
   * @param {object} args - the arguments
   * @returns {Promise<object>} `{ result }`, or `{ why }`: `no-credential`,
   *   `back-end-refused` or `back-end-gone`
   */
  async call(service, tool, token, args) {
    log.debug("Entering AgentBridge.call(). " + tool.backend);
    const backend = this.lab.backends.held.get(tool.backend);
    let given = { error: "no-answer" };
    try {
      if (backend.kind === "kerberos") {
        given = await this.ticket(service, token, backend, tool.scope);
      } else {
        const assertion = await this.issued(service, token, backend.audience,
                                            SAML);
        given = assertion ? { security: assertion } : { error: "refused" };
      }
    } catch (e) {
      log.debug("Caught in AgentBridge.call(): " + ((e && e.message) || e));
      log.warn("agent lab: the realm did not answer the bridge " +
               service.client + ": " + ((e && e.stack) || e));
    }
    this.lab.note({ kind: "bridge", tool: tool.name, backend: backend.name,
                    ok: !given.error, why: given.error || "" });
    if (given.error) {
      log.debug("Leaving AgentBridge.call(). No credential.");
      return { why: "no-credential", error: given.error };
    }
    let r = null;
    try {
      r = await this.lab.send("/bus/" + backend.name, backends.envelope(
        given.security || "", backends.callOf(tool.name, args)),
      Object.assign({ "Content-Type": "application/soap+xml" },
        given.authorization ? { Authorization: given.authorization } : {}));
    } catch (e) {
      // The bus is down. The agent is told that nothing was done.
      log.debug("Caught in AgentBridge.call(): " + ((e && e.message) || e));
    }
    const result = r && r.status === HttpStatus.OK
      ? backends.AgentBackends.resultOf(r.text) : null;
    log.debug("Leaving AgentBridge.call(). " + (r ? r.status : "gone"));
    return result ? { result: result } : {
      why: !r || r.status >= HttpStatus.INTERNAL_SERVER_ERROR
        ? "back-end-gone" : "back-end-refused" };
  }
}

module.exports = { AgentBridge: AgentBridge };
