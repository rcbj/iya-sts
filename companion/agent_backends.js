// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_backends.js
//
// ===========================================================================
// WHAT WAS THERE BEFORE OAUTH (#3028): back ends that take a SAML 2.0
// assertion or a Kerberos ticket, and the bus in front of them. `_setup`
// names each:
//
//   { name, kind, audience, records, keytab, principal, over }
//
//   POST backends/{name}   the back end itself
//   POST bus/{name}        the bus, which hands a message on as it came
//
// kind `saml`      SOAP 1.2, with the assertion in `wsse:Security`. The
//                  realm's signature, its issuer, the audience and the
//                  conditions are checked
// kind `kerberos`  SOAP 1.2 over HTTP with `Authorization: Negotiate` (RFC
//                  4559), accepted by MIT Kerberos with the keytab `_setup`
//                  gave. A ticket for another principal is refused though the
//                  library would take it
//
// `over` is for the bridge: `ws-trust` where a ticket is asked for so.
//
// NEITHER KNOWS WHAT A JWT IS. A request with one is refused as a request
// with nothing, which is why something has to translate (`agent_bridge.js`).
//
// WHAT IT SAW is kept in `agent_arrivals.js` as `{ format, sub, act, aud }`,
// in the credential's own names. MIT Kerberos tells its caller who the client
// is and no more, so the row has no delegate. It has the ticket, which only
// the holder of the back end's key can read and nobody can use without the
// session key: a test opens it to see who the realm wrote there.
//
// A message is `<b:Call operation=""><b:Argument name="">text`, and the
// answer `<b:Result>` with JSON in it. A back end does with its records what
// a service does (`AgentServices.effect()`).
// ===========================================================================

const fs = require("fs");
const os = require("os");
const path = require("path");
const util = require("./companion_util.js");
const { MitAcceptor } = require("./demo_kerberos.js");
const { PepAppIdentity } = require("./pep_app_identity.js");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { OK: 200, UNAUTHORIZED: 401, FORBIDDEN: 403,
                     BAD_GATEWAY: 502 };

const log = util.logger("iya-sts-companion-agent-backends");

const KINDS = ["saml", "kerberos"];
const SOAP = "http://www.w3.org/2003/05/soap-envelope";
const WSSE = "http://docs.oasis-open.org/wss/2004/01/" +
  "oasis-200401-wss-wssecurity-secext-1.0.xsd";
const BODY = "urn:iya:companion:back-end";
const ASSERTION =
  /<((?:[A-Za-z0-9_-]+:)?)Assertion[\s>][\s\S]*<\/\1Assertion>/;

/**
 * A SOAP message.
 *
 * @param {string} security - what is in `wsse:Security`, or ''
 * @param {string} body - the body's XML
 * @returns {string} the envelope
 */
function envelope(security, body) {
  log.debug("Entering envelope().");
  log.debug("Leaving envelope().");
  return "<s:Envelope xmlns:s=\"" + SOAP + "\"><s:Header>" + (security
    ? "<wsse:Security xmlns:wsse=\"" + WSSE + "\">" + security +
      "</wsse:Security>" : "") + "</s:Header><s:Body>" + body +
    "</s:Body></s:Envelope>";
}

/**
 * A call, as a back end reads it.
 *
 * @param {string} operation - the tool's name at the back end
 * @param {object} args - the arguments, each sent as text
 * @returns {string} the body
 */
function callOf(operation, args) {
  log.debug("Entering callOf(). " + operation);
  log.debug("Leaving callOf().");
  return "<b:Call xmlns:b=\"" + BODY + "\" operation=\"" +
    util.esc(operation) + "\">" + Object.keys(args).map(function (name) {
    return "<b:Argument name=\"" + util.esc(name) + "\">" +
      util.esc(String(args[name])) + "</b:Argument>";
  }).join("") + "</b:Call>";
}

/**
 * The elements of a message with one name, whatever their prefix.
 *
 * @param {string} xml - the message
 * @param {string} name - the local name, in this file's namespace
 * @returns {object[]} the elements
 */
function elements(xml, name) {
  log.debug("Entering elements(). " + name);
  const { DOMParser } = require("@xmldom/xmldom");
  let found = [];
  try {
    found = Array.from(new DOMParser().parseFromString(String(xml),
      "text/xml").getElementsByTagNameNS(BODY, name));
  } catch (e) {
    // Not XML, so not a call: the caller refuses it.
    log.debug("Caught in elements(): " + ((e && e.message) || e));
  }
  log.debug("Leaving elements(). " + found.length);
  return found;
}

/**
 * One element of a DER value: its tag, and where its contents are.
 *
 * @param {Buffer} bytes - the value
 * @param {number} at - where the element begins
 * @returns {object} `{ tag, from, to }`; it throws where it runs past the end
 */
function der(bytes, at) {
  log.debug("Entering der().");
  let from = at + 2;
  let length = bytes[at + 1];
  if (length > 0x80) {
    const count = length - 0x80;
    length = bytes.readUIntBE(from, count);
    from += count;
  }
  if (length === undefined || from + length > bytes.length) {
    throw new Error("the DER value is cut short");
  }
  log.debug("Leaving der().");
  return { tag: bytes[at], from: from, to: from + length };
}

/**
 * The ticket in a GSS Kerberos token (RFC 4121 section 4.1, RFC 4120 section
 * 5.5.1), without the authenticator beside it.
 *
 * @param {Buffer} token - the token
 * @returns {string} the ticket's DER as base64, or '' when there is none
 */
function ticketOf(token) {
  log.debug("Entering ticketOf().");
  let out = "";
  try {
    const whole = der(token, 0);
    const oid = der(token, whole.from);
    const request = der(token, oid.to + 2);
    const fields = der(token, request.from);
    for (let at = fields.from; at < fields.to && !out;) {
      const field = der(token, at);
      if (field.tag === 0xa3) {
        out = token.subarray(field.from, field.to).toString("base64");
      }
      at = field.to;
    }
  } catch (e) {
    // The acceptor took it, so this file reads it wrongly: say so.
    log.warn("agent lab: a ticket could not be cut out: " +
             ((e && e.stack) || e));
  }
  log.debug("Leaving ticketOf(). " + out.length);
  return out;
}

/**
 * What `_setup` said of the back ends, read.
 *
 * @param {object[]} given - the `backends` member
 * @returns {object} `{ why, backends }`
 */
function read(given) {
  log.debug("Entering read().");
  let why = "";
  const backends = given.map(function (one) {
    const kind = String(one.kind || "");
    if (!one.name || !one.audience || KINDS.indexOf(kind) < 0 ||
        (kind === "kerberos" && !(one.keytab && one.principal))) {
      why = "a back end is { name, kind, audience, records }, and one of " +
        "Kerberos has { keytab, principal }";
    }
    return { name: String(one.name || ""), kind: kind,
      audience: String(one.audience || ""),
      principal: String(one.principal || ""),
      keytab: String(one.keytab || ""),
      over: String(one.over || ""),
      records: JSON.parse(JSON.stringify(one.records || {})) };
  });
  log.debug("Leaving read(). " + why);
  return { why: why, backends: backends };
}

/**
 * The back ends of one lab, and the bus.
 */
class AgentBackends {
  /**
   * @param {object} lab - the lab: `service`, `config`, `arrivals`,
   *   `faultOf(party)` and `post(path, headers, body)`
   * @param {object} [gss] - a stand-in for MIT Kerberos's acceptor
   */
  constructor(lab, gss) {
    log.debug("Entering AgentBackends.constructor().");
    this.lab = lab;
    this.gss = gss || new MitAcceptor();
    this.held = new Map();
    log.debug("Leaving AgentBackends.constructor().");
  }

  /**
   * Takes the back ends a setup named.
   *
   * @param {object[]} backends - as `read()` answers them
   */
  setup(backends) {
    log.debug("Entering AgentBackends.setup().");
    this.held.forEach(function (one) {
      // The keys of the setup before this one.
      if (one.file) {
        fs.rmSync(path.dirname(one.file), { recursive: true, force: true });
      }
    });
    this.held.clear();
    backends.forEach((one) => {
      const kept = Object.assign({}, one);
      delete kept.keytab;
      if (one.keytab) {
        kept.file = path.join(fs.mkdtempSync(path.join(os.tmpdir(),
          "agent-lab-krb5-")), "back-end.keytab");
        fs.writeFileSync(kept.file, Buffer.from(one.keytab, "base64"),
                         { mode: 0o600 });
      }
      this.held.set(one.name, kept);
    });
    log.debug("Leaving AgentBackends.setup().");
  }

  /**
   * Who an assertion is about, checked as a relying party checks one.
   *
   * @param {object} backend - the back end
   * @param {object} request - `{ text }`
   * @returns {Promise<object>} `{ claims }` or `{ why }`
   */
  async assertion(backend, request) {
    log.debug("Entering AgentBackends.assertion().");
    const xml = (ASSERTION.exec(request.text) || [])[0];
    if (!xml) {
      log.debug("Leaving AgentBackends.assertion(). None.");
      return { why: "no-assertion" };
    }
    const reader = new PepAppIdentity();
    reader.config = Object.assign({}, reader.config, {
      audience: backend.audience, certificates: [
        await this.lab.service.fetchText(this.lab.service.base +
                                         "/sts/cert")] });
    const said = reader.checkResponse(Buffer.from(xml).toString("base64"));
    if (!said.ok) {
      log.info("agent lab: " + backend.name + " refused an assertion: " +
               said.why);
      log.debug("Leaving AgentBackends.assertion(). Refused.");
      return { why: "assertion-refused", detail: said.why };
    }
    let act = null;
    // The first delegate is the farthest from this use of the assertion.
    said.delegates.forEach(function (name) {
      act = act ? { sub: name, act: act } : { sub: name };
    });
    log.debug("Leaving AgentBackends.assertion().");
    return { claims: { format: "saml", iss: said.issuer, sub: said.nameId,
                       act: act, aud: backend.audience } };
  }

  /**
   * Who a ticket is about, as MIT Kerberos says it.
   *
   * @param {object} backend - the back end
   * @param {object} request - `{ headers }`
   * @returns {Promise<object>} `{ claims, ticket }` or `{ why }`
   */
  async ticket(backend, request) {
    log.debug("Entering AgentBackends.ticket().");
    const given = /^Negotiate\s+(\S+)$/i.exec(
      String(request.headers.authorization || ""));
    if (!given) {
      log.debug("Leaving AgentBackends.ticket(). None.");
      return { why: "no-ticket" };
    }
    const token = Buffer.from(given[1], "base64");
    const said = await this.gss.accept(token, backend.file);
    const target = String(said.target || "").replace("@", "/")
      .toLowerCase();
    const own = backend.principal.replace(/@[^@]*$/, "").toLowerCase();
    let why = "";
    if (!said.ok) {
      why = "ticket-refused";
    } else if (target.replace(/\/[^/]*$/, "") !== own && target !== own) {
      why = "another-principal";
    }
    if (why) {
      log.info("agent lab: " + backend.name + " refused a ticket: " +
               (said.error || said.target));
      log.debug("Leaving AgentBackends.ticket(). " + why);
      return { why: why, detail: said.error || said.target };
    }
    log.debug("Leaving AgentBackends.ticket().");
    return { ticket: ticketOf(token), claims: { format: "kerberos",
      sub: said.client, act: null, aud: backend.principal } };
  }

  /**
   * One message to a back end.
   *
   * @param {string} name - the back end
   * @param {object} request - `{ method, url, headers, text }`
   * @param {Function} effect - what a call does to the records
   * @returns {Promise<object|null>} `{ status, headers, body }`, the body as
   *   text (`xml`), or null when there is no such back end
   */
  async handle(name, request, effect) {
    log.debug("Entering AgentBackends.handle(). " + name);
    const backend = this.held.get(name);
    if (!backend) {
      log.debug("Leaving AgentBackends.handle(). No such back end.");
      return null;
    }
    const row = this.lab.arrivals.add("backend:" + name, request);
    const call = elements(request.text, "Call")[0];
    row.asked = call ? String(call.getAttribute("operation")) : "";
    const kerberos = backend.kind === "kerberos";
    const said = await (kerberos ? this.ticket(backend, request)
      : this.assertion(backend, request));
    Object.assign(row, { why: said.why || "", detail: said.detail || "",
      claims: said.claims || null, ticket: said.ticket });
    const tool = this.operation(name, row.asked);
    if (!row.why && !tool) {
      row.why = "no-such-operation";
    }
    if (row.why) {
      log.debug("Leaving AgentBackends.handle(). " + row.why);
      return { status: said.why && kerberos ? HttpStatus.UNAUTHORIZED
        : HttpStatus.FORBIDDEN, headers: said.why && kerberos
        ? { "WWW-Authenticate": "Negotiate" } : {},
      xml: envelope("", "<s:Fault xmlns:s=\"" + SOAP + "\"><s:Code>" +
        "<s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text " +
        "xml:lang=\"en\">Refused.</s:Text></s:Reason></s:Fault>") };
    }
    const args = {};
    Array.from(call.getElementsByTagNameNS(BODY, "Argument")).forEach(
      function (one) {
        args[String(one.getAttribute("name"))] = String(one.textContent);
      });
    Object.assign(row, { ok: true, tool: row.asked, arguments: args });
    const result = effect({ records: backend.records }, tool, args,
                          row.claims.sub);
    log.debug("Leaving AgentBackends.handle(). Done.");
    return { status: HttpStatus.OK, headers: {}, xml: envelope("",
      "<b:Result xmlns:b=\"" + BODY + "\">" + util.esc(
        JSON.stringify(result)) + "</b:Result>") };
  }

  /**
   * The tool a back end does as one of its operations.
   *
   * @param {string} name - the back end
   * @param {string} operation - what the call names
   * @returns {object|null} the tool
   */
  operation(name, operation) {
    log.debug("Entering AgentBackends.operation(). " + operation);
    let found = null;
    this.lab.config.services.forEach(function (service) {
      service.tools.forEach(function (tool) {
        if (tool.backend === name && tool.name === operation) {
          found = tool;
        }
      });
    });
    log.debug("Leaving AgentBackends.operation(). " + !!found);
    return found;
  }

  /**
   * The bus: it finds the back end by its name and hands the message on, with
   * the credential that came with it and none of its own.
   *
   * @param {string} name - the back end
   * @param {object} request - `{ method, url, headers, text }`
   * @returns {Promise<object|null>} as `handle()`
   */
  async carry(name, request) {
    log.debug("Entering AgentBackends.carry(). " + name);
    if (!this.held.has(name)) {
      log.debug("Leaving AgentBackends.carry(). No such back end.");
      return null;
    }
    const row = this.lab.arrivals.add("bus", request);
    row.asked = name;
    let out = { status: HttpStatus.BAD_GATEWAY, headers: {},
                xml: envelope("", "") };
    try {
      const r = await this.lab.send("/backends/" + name, request.text,
        Object.assign({ "Content-Type": "application/soap+xml" },
          request.headers.authorization
            ? { Authorization: request.headers.authorization } : {}));
      out = { status: r.status, headers: {}, xml: r.text };
      row.ok = r.status === HttpStatus.OK;
    } catch (e) {
      log.debug("Caught in AgentBackends.carry(): " + ((e && e.message) ||
                                                       e));
      // A back end that is down. What sent the message is told so.
      row.why = "no-answer";
    }
    log.debug("Leaving AgentBackends.carry(). " + out.status);
    return out;
  }

  /**
   * What a back end's answer says.
   *
   * @param {string} xml - the message
   * @returns {object|null} the result, or null where there is none
   */
  static resultOf(xml) {
    log.debug("Entering AgentBackends.resultOf().");
    const found = elements(xml, "Result")[0];
    log.debug("Leaving AgentBackends.resultOf(). " + !!found);
    return found ? JSON.parse(String(found.textContent)) : null;
  }
}

module.exports = { AgentBackends: AgentBackends, read: read,
                   envelope: envelope, callOf: callOf, ticketOf: ticketOf };
