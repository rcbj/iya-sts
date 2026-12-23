// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_workload_grant.ts
//
// ---------------------------------------------------------------------------
// WORKLOAD AUTHORIZATION GRANT, THE CHECK ONLY (#3028, section 20).
//
// Whether the assertion can be used at all: its times, the holder it is bound
// to, and that it asks for something. WHAT OF IT IS DELEGATED IS NOT DECIDED
// HERE. The delegation boundary (`xacml/agent_boundary.ts`) says whether the
// delegation is live, who its agent is, and which scopes and audiences it
// covers, and oauth2.ts asks it next. What leaves here is what was asked for.
//
// nbf and iat are refused when they are after now. A missing nbf or
// iat is not a future time. An unreadable one is a refusal. A number
// below 1e11 is seconds when now is milliseconds, and the reverse, so
// a JWT NumericDate and Date.now() compare as the same instant.
//
// holderJkt is required unless the caller passes holderRequired
// false. That is a realm that does not require a DPoP proof. The
// default refuses a missing thumbprint. This module does not check
// a proof. A thumbprint the caller did pass is not returned: the
// caller binds the token to it.
//
// stsAgent is the relationship's delegate. A field on the request is
// not the agent. Nothing here issues a token, registers a route, or
// reads a store.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import errorCodes = require('../common/error_codes');

const MISSING_RELATIONSHIP = 'STS-AGENT-0275';
const EMPTY_CODE = 'STS-AGENT-0106';
const JKT_CODE = 'STS-AGENT-0279';
const NBF_CODE = 'STS-AGENT-0280';
const IAT_CODE = 'STS-AGENT-0281';

const NAME_RELATIONSHIP = 'Name the relationship.';
const EMPTY = 'The intersection of the request and the relationship ' +
  'is empty.';
const JKT = 'Name the holder confirmation.';
const NBF_FUTURE = 'The not-before time is in the future.';
const NBF_BAD = 'The not-before time cannot be read.';
const IAT_FUTURE = 'The issued-at time is in the future.';
const IAT_BAD = 'The issued-at time cannot be read.';
const CLOCK = 'The clock cannot be read.';

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const NUMBER = /^-?\d+(\.\d+)?$/;

interface ErrorCodes {
  mark(target: object, code: string): object;
  tag(code: string): string;
}

interface Refused {
  ok: false;
  errors: string[];
}

interface Granted {
  ok: true;
  scopes: string[];
  audiences: string[];
  stsAgent: string;
}

interface ListRead {
  ok: boolean;
  values: string[];
}

type When = 'absent' | 'bad' | 'future' | 'ready';

const codes: ErrorCodes = errorCodes;

const log = bunyan.createLogger({
  name: 'sts-agent-workload-grant',
  level: process.env.LOG_LEVEL || 'info'
});

/**
 * The pure Workload Authorization Grant check (#3028).
 *
 * The instance the module exports is the one a caller uses. It holds
 * no rows. A second instance decides the same way.
 */
class AgentWorkloadGrant {
  /**
   * A NumericDate below this is seconds when now is milliseconds.
   * 1e11 seconds is year 5138. 1e11 ms is 1973, so a year-2000
   * millisecond instant is not read as seconds.
   */
  static readonly MS_BOUND = 100000000000;

  /**
   * Whether the assertion can be used, and what it asks for.
   *
   * @param input - relationship, requestedScope, requestedAudience,
   *   holderJkt, optional holderRequired, and optional nbf, iat, now
   * @returns the scopes and audiences asked for and the delegate, or a
   *   refusal
   */
  issue(input: unknown): Granted | Refused {
    log.debug("Entering AgentWorkloadGrant.issue().");
    const body = this.record(input);
    if (!body) {
      const refused = this.refuse(MISSING_RELATIONSHIP, NAME_RELATIONSHIP);
      log.debug("Leaving AgentWorkloadGrant.issue(). Input.");
      return refused;
    }
    const now = this.clock(body.now);
    if (now === null) {
      const refused = this.refuse(NBF_CODE, CLOCK);
      log.debug("Leaving AgentWorkloadGrant.issue(). Clock.");
      return refused;
    }
    const relationship = this.record(body.relationship);
    if (!relationship) {
      const refused = this.refuse(MISSING_RELATIONSHIP, NAME_RELATIONSHIP);
      log.debug("Leaving AgentWorkloadGrant.issue(). Relationship.");
      return refused;
    }
    if (body.holderRequired !== false &&
        !this.thumbprint(body.holderJkt)) {
      const refused = this.refuse(JKT_CODE, JKT);
      log.debug("Leaving AgentWorkloadGrant.issue(). Confirmation.");
      return refused;
    }
    const nbf = this.when(body.nbf, now);
    if (nbf === 'bad') {
      const refused = this.refuse(NBF_CODE, NBF_BAD);
      log.debug("Leaving AgentWorkloadGrant.issue(). Not-before.");
      return refused;
    }
    if (nbf === 'future') {
      const refused = this.refuse(NBF_CODE, NBF_FUTURE);
      log.debug("Leaving AgentWorkloadGrant.issue(). Not-before.");
      return refused;
    }
    const iat = this.when(body.iat, now);
    if (iat === 'bad') {
      const refused = this.refuse(IAT_CODE, IAT_BAD);
      log.debug("Leaving AgentWorkloadGrant.issue(). Issued-at.");
      return refused;
    }
    if (iat === 'future') {
      const refused = this.refuse(IAT_CODE, IAT_FUTURE);
      log.debug("Leaving AgentWorkloadGrant.issue(). Issued-at.");
      return refused;
    }
    const scopes = this.requestList(body.requestedScope);
    const audiences = this.requestList(body.requestedAudience);
    if (!scopes.ok || !audiences.ok || !scopes.values.length ||
        !audiences.values.length) {
      const refused = this.refuse(EMPTY_CODE, EMPTY);
      log.debug("Leaving AgentWorkloadGrant.issue(). Nothing is asked.");
      return refused;
    }
    const out: Granted = {
      ok: true,
      scopes: [...new Set(scopes.values)],
      audiences: [...new Set(audiences.values)],
      stsAgent: this.text(relationship.delegate)
    };
    log.debug("Leaving AgentWorkloadGrant.issue().");
    return out;
  }

  /**
   * A plain object, or null. An array is not a relationship.
   *
   * @param input - the caller's value
   * @returns the object, or null
   */
  private record(input: unknown): Record<string, unknown> | null {
    log.debug("Entering AgentWorkloadGrant.record().");
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      log.debug("Leaving AgentWorkloadGrant.record(). None.");
      return null;
    }
    log.debug("Leaving AgentWorkloadGrant.record().");
    return input as Record<string, unknown>;
  }

  /**
   * @param value - a caller's string
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    log.debug("Entering AgentWorkloadGrant.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentWorkloadGrant.text().");
    return out;
  }

  /**
   * now, or Date.now() when the caller left it out. Zero is a clock.
   *
   * @param value - the caller's now
   * @returns the instant in the caller's unit, or null
   */
  private clock(value: unknown): number | null {
    log.debug("Entering AgentWorkloadGrant.clock().");
    if (value === undefined || value === null) {
      const now = Date.now();
      log.debug("Leaving AgentWorkloadGrant.clock(). Default.");
      return now;
    }
    const at = this.instant(value);
    log.debug("Leaving AgentWorkloadGrant.clock().");
    return at;
  }

  /**
   * A finite number, a numeric string, or an ISO-8601 instant.
   *
   * @param value - the caller's time
   * @returns the number as given, ISO as milliseconds, or null
   */
  private instant(value: unknown): number | null {
    log.debug("Entering AgentWorkloadGrant.instant().");
    let out: number | null = null;
    if (typeof value === 'number' && Number.isFinite(value)) {
      out = value;
    } else if (typeof value === 'string') {
      const text = value.trim();
      if (NUMBER.test(text)) {
        const parsed = Number(text);
        if (Number.isFinite(parsed)) {
          out = parsed;
        }
      } else if (ISO.test(text)) {
        const parsed = Date.parse(text);
        if (Number.isFinite(parsed)) {
          out = parsed;
        }
      }
    }
    log.debug("Leaving AgentWorkloadGrant.instant().");
    return out;
  }

  /**
   * Puts a NumericDate into the same unit as now.
   *
   * @param value - the instant, unscaled
   * @param now - the clock
   * @returns the instant in now's unit
   */
  private align(value: number, now: number): number {
    log.debug("Entering AgentWorkloadGrant.align().");
    const bound = AgentWorkloadGrant.MS_BOUND;
    let out = value;
    if (now >= bound && value < bound) {
      out = value * 1000;
    } else if (now < bound && value >= bound) {
      out = value / 1000;
    }
    log.debug("Leaving AgentWorkloadGrant.align().");
    return out;
  }

  /**
   * Absent, unreadable, still in the future, or usable.
   *
   * @param value - nbf or iat
   * @param now - the clock
   * @returns which of the four it is
   */
  private when(value: unknown, now: number): When {
    log.debug("Entering AgentWorkloadGrant.when().");
    if (value === undefined || value === null) {
      log.debug("Leaving AgentWorkloadGrant.when(). Absent.");
      return 'absent';
    }
    const at = this.instant(value);
    if (at === null) {
      log.debug("Leaving AgentWorkloadGrant.when(). Bad.");
      return 'bad';
    }
    let out: When = 'ready';
    if (this.align(at, now) > now) {
      out = 'future';
    }
    log.debug("Leaving AgentWorkloadGrant.when(). " + out);
    return out;
  }

  /**
   * @param value - holderJkt
   * @returns whether a confirmation thumbprint was named
   */
  private thumbprint(value: unknown): boolean {
    log.debug("Entering AgentWorkloadGrant.thumbprint().");
    const ok = this.text(value).length > 0;
    log.debug("Leaving AgentWorkloadGrant.thumbprint(). " + ok);
    return ok;
  }

  /**
   * The ask. Missing and garbage are not a list. A string is split
   * on whitespace, because a scope is a sequence of whole tokens.
   *
   * @param value - requestedScope or requestedAudience
   * @returns the tokens, or not a list
   */
  private requestList(value: unknown): ListRead {
    log.debug("Entering AgentWorkloadGrant.requestList().");
    if (value === undefined || value === null) {
      const missing: ListRead = { ok: false, values: [] };
      log.debug("Leaving AgentWorkloadGrant.requestList(). Missing.");
      return missing;
    }
    const read = this.tokens(value);
    log.debug("Leaving AgentWorkloadGrant.requestList().");
    return read;
  }

  /**
   * @param value - a string or an array of strings
   * @returns the tokens, or not a list
   */
  private tokens(value: unknown): ListRead {
    log.debug("Entering AgentWorkloadGrant.tokens().");
    if (typeof value === 'string') {
      const out: ListRead = { ok: true, values: this.split(value) };
      log.debug("Leaving AgentWorkloadGrant.tokens(). Text.");
      return out;
    }
    if (!Array.isArray(value)) {
      const bad: ListRead = { ok: false, values: [] };
      log.debug("Leaving AgentWorkloadGrant.tokens(). Shape.");
      return bad;
    }
    const values: string[] = [];
    for (let i = 0; i < value.length; i++) {
      if (typeof value[i] !== 'string') {
        const bad: ListRead = { ok: false, values: [] };
        log.debug("Leaving AgentWorkloadGrant.tokens(). Item.");
        return bad;
      }
      const parts = this.split(value[i]);
      for (let j = 0; j < parts.length; j++) {
        values.push(parts[j]);
      }
    }
    const out: ListRead = { ok: true, values: values };
    log.debug("Leaving AgentWorkloadGrant.tokens().");
    return out;
  }

  /**
   * @param text - one scope string
   * @returns the non-empty tokens
   */
  private split(text: string): string[] {
    log.debug("Entering AgentWorkloadGrant.split().");
    const parts = text.split(/\s+/);
    const out: string[] = [];
    for (let i = 0; i < parts.length; i++) {
      if (parts[i]) {
        out.push(parts[i]);
      }
    }
    log.debug("Leaving AgentWorkloadGrant.split().");
    return out;
  }

  /**
   * A refusal. The code is marked and not enumerable, so it is not in
   * the JSON a caller stringifies.
   *
   * @param code - the code to record
   * @param sentence - the stable sentence
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string): Refused {
    log.debug("Entering AgentWorkloadGrant.refuse().");
    const out: Refused = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.warn(codes.tag(code) + 'workload grant: ' + sentence);
    log.debug("Leaving AgentWorkloadGrant.refuse().");
    return out;
  }
}

const agentWorkloadGrant = new AgentWorkloadGrant();

export = agentWorkloadGrant;
