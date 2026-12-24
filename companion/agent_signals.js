// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: companion/agent_signals.js
//
// ===========================================================================
// WHAT A GATEWAY IS TOLD (#3028, section 23): the receiving end of a Shared
// Signals stream, by push (RFC 8935), at `POST signals`.
//
//   POST _signals   `{ audience, authorization }`: the `aud` of the stream
//                   the gateway has at the realm, and the header the realm
//                   sends with each event. The caller makes the stream, with
//                   this lab's `/signals` as its endpoint
//   POST signals    one Security Event Token. The realm's signature, the
//                   issuer and the audience are checked before it is read
//
// A STOP IS A MOMENT. An event says who is stopped and when, and the gateway
// takes no token of theirs that was issued up to then. A token issued later
// was issued by a realm that knew, so nothing has to be taken back here when
// an agent is let go on.
//
// IT DECIDES NOTHING ALONE. A gateway that missed an event still asks the
// realm at each use (`agent_gateway.js`); one that got it need not.
//
// A hold names a person and an agent host. A token names no host, so the
// person's agents are all stopped until each has a new token.
//
// No timer: a stop leaves when a newer one needs its place.
// ===========================================================================

const util = require("./companion_util.js");
const CompanionProperties = require("./properties");
// Not common/http_status, for `pep_app_identity.js`'s reason.
const HttpStatus = { ACCEPTED: 202, BAD_REQUEST: 400, UNAUTHORIZED: 401 };

const log = util.logger("iya-sts-companion-agent-signals");

const PARTY = "signals";
const TYPE = "secevent+jwt";
const CAEP = "https://schemas.openid.net/secevent/caep/event-type/";
const RISC = "https://schemas.openid.net/secevent/risc/event-type/";
const OWN = "urn:iya:sts:secevent:event-type:";

// Which events stop somebody, by what the event says. A type that is not here
// is received and stops nobody.
const STOPS = {
  [CAEP + "session-revoked"]: function () {
    return true;
  },
  [RISC + "account-disabled"]: function () {
    return true;
  },
  [OWN + "agent-runtime-compromised"]: function () {
    return true;
  },
  [OWN + "agent-status-changed"]: function (event) {
    return event.current_status !== "active";
  },
  [OWN + "agent-delegation-changed"]: function (event) {
    return ["suspended", "revoked"].indexOf(event.change) >= 0;
  },
  [OWN + "agent-hold-changed"]: function (event) {
    return event.change === "placed";
  }
};

/**
 * The signals the gateway of one lab receives.
 */
class AgentSignals {
  /**
   * @param {object} lab - the lab: `service` and `arrivals`
   */
  constructor(lab) {
    this.lab = lab;
    this.stream = { audience: "", authorization: "" };
    this.stops = new Map();
  }

  /**
   * Takes what the realm said of the gateway's stream.
   *
   * @param {object} asked - `audience` and `authorization`
   * @returns {string} why it was refused, or ''
   */
  setup(asked) {
    log.debug("Entering AgentSignals.setup().");
    const stream = { audience: String(asked.audience || ""),
                     authorization: String(asked.authorization || "") };
    const why = stream.audience && stream.authorization ? ""
      : "a stream is { audience, authorization }";
    if (!why) {
      this.stream = stream;
      this.stops.clear();
    }
    log.debug("Leaving AgentSignals.setup(). " + why);
    return why;
  }

  /**
   * Whom an event is about, as a token names them. A session or a delegation
   * is narrower than its agent, so it alone is stopped.
   *
   * @param {object} subject - the event's `sub_id`
   * @param {object} event - what it says
   * @returns {string} the key, or ''
   */
  static keyOf(subject, event) {
    log.debug("Entering AgentSignals.keyOf().");
    const session = (subject.session || {}).id;
    const agent = (subject.agent || {}).uri;
    const user = subject.user || (subject.agent ? {} : subject);
    let out = "";
    if (agent && session) {
      out = "session " + session;
    } else if (agent && event.delegation_id) {
      out = "delegation " + event.delegation_id;
    } else if (agent) {
      out = "agent " + agent;
    } else if (user.sub) {
      out = "person " + user.sub;
    }
    log.debug("Leaving AgentSignals.keyOf().");
    return out;
  }

  /**
   * One event the realm pushed.
   *
   * @param {object} request - `{ method, headers, text }`
   * @returns {Promise<object>} `{ status, body, headers }`, RFC 8935's
   */
  async receive(request) {
    log.debug("Entering AgentSignals.receive().");
    const row = this.lab.arrivals.add(PARTY, request);
    const refuse = function (status, err, why) {
      log.debug("Entering refuse(). " + why);
      row.why = why;
      log.debug("Leaving refuse().");
      return { status: status, headers: {},
               body: { err: err, description: "The event was refused." } };
    };
    const read = await this.lab.service.bearerJwt("Bearer " +
      String(request.text || "").trim());
    let refused = null;
    if (!this.stream.authorization ||
        request.headers.authorization !== this.stream.authorization) {
      refused = refuse(HttpStatus.UNAUTHORIZED, "authentication_failed",
                       "not-the-stream");
    } else if (!read || read.header.typ !== TYPE) {
      refused = refuse(HttpStatus.BAD_REQUEST, "invalid_request", "no-event");
    } else if (!read.verified) {
      refused = refuse(HttpStatus.BAD_REQUEST, "invalid_key",
                       "not-signed-by-the-realm");
    } else if (read.payload.iss !== this.lab.service.issuer) {
      refused = refuse(HttpStatus.BAD_REQUEST, "invalid_issuer",
                       "another-issuer");
    } else if ([].concat(read.payload.aud || [])
      .indexOf(this.stream.audience) < 0) {
      refused = refuse(HttpStatus.BAD_REQUEST, "invalid_audience",
                       "another-audience");
    }
    if (refused) {
      log.debug("Leaving AgentSignals.receive(). Refused.");
      return refused;
    }
    const events = read.payload.events || {};
    const subject = read.payload.sub_id || {};
    row.ok = true;
    row.events = Object.keys(events).map((type) => {
      const event = events[type] || {};
      const key = STOPS[type] && STOPS[type](event)
        ? AgentSignals.keyOf(subject, event) : "";
      if (key) {
        this.stop(key, read.payload, event);
      }
      return { type: type.split(/[/:]/).pop(), subject: subject,
               said: event, stops: key };
    });
    log.debug("Leaving AgentSignals.receive(). Taken.");
    return { status: HttpStatus.ACCEPTED, headers: {}, body: null };
  }

  /**
   * Keeps one stop, the oldest leaving when there are too many.
   *
   * @param {string} key - who
   * @param {object} claims - the event token's
   * @param {object} event - the event; its `event_timestamp` is in seconds
   */
  stop(key, claims, event) {
    log.debug("Entering AgentSignals.stop().");
    const at = Number(event.event_timestamp || claims.iat) || 0;
    const held = this.stops.get(key) || 0;
    this.stops.delete(key);
    while (this.stops.size >= CompanionProperties.LAB_STOPS) {
      this.stops.delete(this.stops.keys().next().value);
    }
    this.stops.set(key, Math.max(held, at));
    log.debug("Leaving AgentSignals.stop().");
  }

  /**
   * Whether the holder of a token was stopped after it was issued.
   *
   * @param {object} read - the token, as `agentBearer()` read it
   * @returns {boolean} whether it is not to be taken
   */
  stopped(read) {
    log.debug("Entering AgentSignals.stopped().");
    const caller = read.caller;
    const issued = Number(read.claims.iat) || 0;
    const yes = ["session " + caller.session,
      "delegation " + caller.delegation, "person " + caller.subject]
      .concat(caller.chain.map(function (agent) {
        return "agent " + agent;
      })).some((key) => {
        return this.stops.has(key) && issued <= this.stops.get(key);
      });
    log.debug("Leaving AgentSignals.stopped(). " + yes);
    return yes;
  }
}

module.exports = { AgentSignals: AgentSignals };
