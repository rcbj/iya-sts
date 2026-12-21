// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_identity_assertion.ts
//
// ---------------------------------------------------------------------------
// IDENTITY ASSERTION AUTHORIZATION GRANT, THE CHECK ONLY (#3028,
// section 20).
//
// The draft's agent example treats the agent as an OAuth client. This
// realm does not. clientId is the credential that authenticated. It
// is not the agent, and it is not looked up. The agent is agentId.
// A clientId that equals the delegate, the delegator, a scope, or the
// relationship id does not select the agent. Leaving agentId out and
// hoping the client id is enough is a refusal, not a fallback.
//
// The relationship has to be a live human-to-agent delegation: the
// delegator is a person and the delegate is that agent. A person is a
// DN whose second RDN is ou=users. An agent is urn:uuid: or a DN whose
// second RDN is exactly ou=agents. ou=secret-agents and ou=agentsmith
// are not agents. A DN under ou=users is a person even when a later
// RDN is ou=agents. Agent-to-agent is a different grant. A prefix of a
// DN, including `cn=<id>,`, is not a match.
//
// holderJkt is required unless the caller passes holderRequired
// false, the same opt-out as the workload grant. The default
// refuses a missing thumbprint. This module does not check a proof.
//
// A success names the agent. It does not copy the relationship's
// scopes or audiences, and it does not issue a token. oauth2.ts
// calls map() and binds the token to the same holderJkt when one
// was passed. The agent claim is stsAgent, never clientId. The
// scope and the audience are the workload grant's intersection.
//
// The codes 0283 through 0289 are marked and are not registered in
// common/error_codes.js by this change. mark() still records them.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import errorCodes = require('../common/error_codes');

const CLIENT_CODE = 'STS-AGENT-0283';
const AGENT_CODE = 'STS-AGENT-0284';
const RELATIONSHIP_CODE = 'STS-AGENT-0285';
const MATCH_CODE = 'STS-AGENT-0286';
const JKT_CODE = 'STS-AGENT-0287';
const PERSON_CODE = 'STS-AGENT-0288';
const DELEGATE_CODE = 'STS-AGENT-0289';

const CLIENT = 'Name the client credential.';
const AGENT = 'Name the agent.';
const NAME_RELATIONSHIP = 'Name the relationship.';
const NOT_LIVE = 'The relationship is not live.';
const CLOCK = 'The clock cannot be read.';
const MATCH = 'The named agent is not the delegate.';
const JKT = 'Name the holder confirmation.';
const PERSON = 'The delegator is not a person.';
const DELEGATE = 'The delegate is not an agent.';

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const NUMBER = /^-?\d+(\.\d+)?$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const URN_PREFIX = 'urn:uuid:';

const KINDS: Record<string, string> = {
  'ou=users': 'person',
  'ou=groups': 'group',
  'ou=applications': 'application',
  'ou=agents': 'agent'
};

interface ErrorCodes {
  mark(target: object, code: string): object;
  tag(code: string): string;
}

interface Refused {
  ok: false;
  errors: string[];
}

interface Mapped {
  ok: true;
  agentId: string;
  stsAgent: string;
  clientId: string;
}

interface Party {
  kind: string;
  identity: string;
}

const codes: ErrorCodes = errorCodes;

const log = bunyan.createLogger({
  name: 'sts-agent-identity-assertion',
  level: process.env.LOG_LEVEL || 'info'
});

/**
 * The pure Identity Assertion grant check (#3028).
 *
 * The instance the module exports is the one a caller uses. It holds
 * no rows and reads no client registry. clientId is never resolved.
 */
class AgentIdentityAssertion {
  /**
   * A NumericDate below this is seconds when now is milliseconds.
   * 1e11 seconds is year 5138. 1e11 ms is 1973, so a year-2000
   * millisecond instant is not read as seconds.
   */
  static readonly MS_BOUND = 100000000000;

  /**
   * The agent a live human-to-agent relationship names.
   *
   * clientId is required and then ignored for the match. The delegate
   * has to be agentId. holderJkt is required and is not returned: the
   * caller already holds it and binds the token to it.
   *
   * @param input - clientId, agentId, relationship, holderJkt,
   *   optional holderRequired, and optional now
   * @returns the agent, or a refusal
   */
  map(input: unknown): Mapped | Refused {
    log.debug("Entering AgentIdentityAssertion.map().");
    const body = this.record(input);
    if (!body) {
      const refused = this.refuse(RELATIONSHIP_CODE, NAME_RELATIONSHIP);
      log.debug("Leaving AgentIdentityAssertion.map(). Input.");
      return refused;
    }
    const now = this.clock(body.now);
    if (now === null) {
      const refused = this.refuse(RELATIONSHIP_CODE, CLOCK);
      log.debug("Leaving AgentIdentityAssertion.map(). Clock.");
      return refused;
    }
    if (body.holderRequired !== false && !this.named(body.holderJkt)) {
      const refused = this.refuse(JKT_CODE, JKT);
      log.debug("Leaving AgentIdentityAssertion.map(). Confirmation.");
      return refused;
    }
    const clientId = this.text(body.clientId);
    if (!clientId) {
      const refused = this.refuse(CLIENT_CODE, CLIENT);
      log.debug("Leaving AgentIdentityAssertion.map(). Client.");
      return refused;
    }
    const agentId = this.text(body.agentId);
    if (!agentId) {
      const refused = this.refuse(AGENT_CODE, AGENT);
      log.debug("Leaving AgentIdentityAssertion.map(). Agent.");
      return refused;
    }
    const relationship = this.record(body.relationship);
    if (!relationship) {
      const refused = this.refuse(RELATIONSHIP_CODE, NAME_RELATIONSHIP);
      log.debug("Leaving AgentIdentityAssertion.map(). Relationship.");
      return refused;
    }
    if (!this.live(relationship, now)) {
      const refused = this.refuse(RELATIONSHIP_CODE, NOT_LIVE);
      log.debug("Leaving AgentIdentityAssertion.map(). Live.");
      return refused;
    }
    if (this.kindOf(relationship.delegator) !== 'person') {
      const refused = this.refuse(PERSON_CODE, PERSON);
      log.debug("Leaving AgentIdentityAssertion.map(). Delegator.");
      return refused;
    }
    const delegate = this.text(relationship.delegate);
    if (this.kindOf(delegate) !== 'agent') {
      const refused = this.refuse(DELEGATE_CODE, DELEGATE);
      log.debug("Leaving AgentIdentityAssertion.map(). Delegate.");
      return refused;
    }
    if (!this.sameAgent(agentId, delegate)) {
      const refused = this.refuse(MATCH_CODE, MATCH);
      log.debug("Leaving AgentIdentityAssertion.map(). Match.");
      return refused;
    }
    const out: Mapped = {
      ok: true,
      agentId: delegate,
      stsAgent: delegate,
      clientId: clientId
    };
    log.debug("Leaving AgentIdentityAssertion.map().");
    return out;
  }

  /**
   * @param input - the caller's value
   * @returns the object, or null
   */
  private record(input: unknown): Record<string, unknown> | null {
    log.debug("Entering AgentIdentityAssertion.record().");
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      log.debug("Leaving AgentIdentityAssertion.record(). None.");
      return null;
    }
    log.debug("Leaving AgentIdentityAssertion.record().");
    return input as Record<string, unknown>;
  }

  /**
   * @param value - a caller's string
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    log.debug("Entering AgentIdentityAssertion.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentIdentityAssertion.text().");
    return out;
  }

  /**
   * @param value - holderJkt or another required name
   * @returns whether it is a non-empty string
   */
  private named(value: unknown): boolean {
    log.debug("Entering AgentIdentityAssertion.named().");
    const ok = this.text(value).length > 0;
    log.debug("Leaving AgentIdentityAssertion.named(). " + ok);
    return ok;
  }

  /**
   * now, or Date.now() when the caller left it out. Zero is a clock.
   *
   * @param value - the caller's now
   * @returns the instant in the caller's unit, or null
   */
  private clock(value: unknown): number | null {
    log.debug("Entering AgentIdentityAssertion.clock().");
    if (value === undefined || value === null) {
      const now = Date.now();
      log.debug("Leaving AgentIdentityAssertion.clock(). Default.");
      return now;
    }
    const at = this.instant(value);
    log.debug("Leaving AgentIdentityAssertion.clock().");
    return at;
  }

  /**
   * @param value - the caller's time
   * @returns the number as given, ISO as milliseconds, or null
   */
  private instant(value: unknown): number | null {
    log.debug("Entering AgentIdentityAssertion.instant().");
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
    log.debug("Leaving AgentIdentityAssertion.instant().");
    return out;
  }

  /**
   * @param value - the instant, unscaled
   * @param now - the clock
   * @returns the instant in now's unit
   */
  private align(value: number, now: number): number {
    log.debug("Entering AgentIdentityAssertion.align().");
    const bound = AgentIdentityAssertion.MS_BOUND;
    let out = value;
    if (now >= bound && value < bound) {
      out = value * 1000;
    } else if (now < bound && value >= bound) {
      out = value / 1000;
    }
    log.debug("Leaving AgentIdentityAssertion.align().");
    return out;
  }

  /**
   * Active, and expiring after now. A missing expiry is not live.
   *
   * @param relationship - the caller's relationship
   * @param now - the clock
   * @returns whether the delegation can still be mapped
   */
  private live(relationship: Record<string, unknown>, now: number): boolean {
    log.debug("Entering AgentIdentityAssertion.live().");
    if (this.text(relationship.status) !== 'active') {
      log.debug("Leaving AgentIdentityAssertion.live(). Status.");
      return false;
    }
    const at = this.instant(relationship.expiresAt);
    if (at === null) {
      log.debug("Leaving AgentIdentityAssertion.live(). Expiry.");
      return false;
    }
    const ok = this.align(at, now) > now;
    log.debug("Leaving AgentIdentityAssertion.live(). " + ok);
    return ok;
  }

  /**
   * The kind of party, or '' when the text is a client id or not a name.
   *
   * @param value - a delegator, a delegate, or an agent id
   * @returns person, group, application, agent, or ''
   */
  private kindOf(value: unknown): string {
    log.debug("Entering AgentIdentityAssertion.kindOf().");
    const parsed = this.party(value);
    const kind = parsed ? parsed.kind : '';
    log.debug("Leaving AgentIdentityAssertion.kindOf(). " + kind);
    return kind;
  }

  /**
   * Whether both names are the same agent. A client id is not tried.
   * Comparison is the party identity, so a urn and a DN with that uuid
   * as cn are the same agent, and a shorter DN is not.
   *
   * @param agentId - the agent the caller named
   * @param delegate - the relationship's delegate
   * @returns whether they are one agent
   */
  private sameAgent(agentId: string, delegate: string): boolean {
    log.debug("Entering AgentIdentityAssertion.sameAgent().");
    const named = this.party(agentId);
    const stored = this.party(delegate);
    let ok = false;
    if (named && stored && named.kind === 'agent' &&
        stored.kind === 'agent') {
      ok = named.identity === stored.identity;
    }
    log.debug("Leaving AgentIdentityAssertion.sameAgent(). " + ok);
    return ok;
  }

  /**
   * A person, a group, an application, or an agent. Null for a client
   * id, a DN under any other OU, or a prefix that is not a name.
   *
   * The second RDN decides. ou=users, ou=groups, ou=applications, or
   * exactly ou=agents. A later ou=agents does not reclassify a person.
   *
   * @param value - the caller's text
   * @returns the party, or null
   */
  private party(value: unknown): Party | null {
    log.debug("Entering AgentIdentityAssertion.party().");
    if (typeof value !== 'string') {
      log.debug("Leaving AgentIdentityAssertion.party(). Not text.");
      return null;
    }
    const text = value.trim();
    if (!text) {
      log.debug("Leaving AgentIdentityAssertion.party(). Empty.");
      return null;
    }
    const lower = text.toLowerCase();
    if (lower.indexOf(URN_PREFIX) === 0) {
      const id = lower.slice(URN_PREFIX.length);
      if (!UUID.test(id)) {
        log.debug("Leaving AgentIdentityAssertion.party(). Bad urn.");
        return null;
      }
      const urn: Party = { kind: 'agent', identity: 'agent:' + id };
      log.debug("Leaving AgentIdentityAssertion.party(). Urn.");
      return urn;
    }
    if (text.indexOf('=') < 0 || text.indexOf(',') < 0) {
      log.debug("Leaving AgentIdentityAssertion.party(). Not a DN.");
      return null;
    }
    const parts = this.rdns(text);
    if (parts.length < 2) {
      log.debug("Leaving AgentIdentityAssertion.party(). Short.");
      return null;
    }
    const second = this.rdnKey(parts[1]);
    const kind = KINDS[second];
    if (!kind) {
      log.debug("Leaving AgentIdentityAssertion.party(). Other OU.");
      return null;
    }
    const normalized: string[] = [];
    for (let i = 0; i < parts.length; i++) {
      normalized.push(this.rdnKey(parts[i]));
    }
    let identity = kind + ':' + normalized.join(',');
    if (kind === 'agent') {
      const first = this.rdnKey(parts[0]);
      const eq = first.indexOf('=');
      const cn = eq < 0 ? '' : first.slice(eq + 1);
      if (UUID.test(cn)) {
        identity = 'agent:' + cn.toLowerCase();
      }
    }
    const party: Party = { kind: kind, identity: identity };
    log.debug("Leaving AgentIdentityAssertion.party(). " + kind);
    return party;
  }

  /**
   * Splits a DN on unescaped commas.
   *
   * @param dn - the distinguished name
   * @returns the RDNs
   */
  private rdns(dn: string): string[] {
    log.debug("Entering AgentIdentityAssertion.rdns().");
    const parts: string[] = [];
    let current = '';
    for (let i = 0; i < dn.length; i++) {
      const ch = dn.charAt(i);
      if (ch === '\\' && i + 1 < dn.length) {
        current += ch + dn.charAt(i + 1);
        i += 1;
      } else if (ch === ',') {
        parts.push(current);
        current = '';
      } else {
        current += ch;
      }
    }
    parts.push(current);
    log.debug("Leaving AgentIdentityAssertion.rdns().");
    return parts;
  }

  /**
   * @param rdn - one RDN
   * @returns type=value, lower case, or ''
   */
  private rdnKey(rdn: string): string {
    log.debug("Entering AgentIdentityAssertion.rdnKey().");
    const eq = rdn.indexOf('=');
    if (eq < 0) {
      log.debug("Leaving AgentIdentityAssertion.rdnKey(). None.");
      return '';
    }
    const type = rdn.slice(0, eq).trim().toLowerCase();
    const value = rdn.slice(eq + 1).trim().toLowerCase();
    const key = type + '=' + value;
    log.debug("Leaving AgentIdentityAssertion.rdnKey().");
    return key;
  }

  /**
   * A refusal. The code is marked and not enumerable, so it is not in
   * the JSON a caller stringifies.
   *
   * @param code - 0283 through 0289
   * @param sentence - the stable sentence
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string): Refused {
    log.debug("Entering AgentIdentityAssertion.refuse().");
    const out: Refused = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.warn(codes.tag(code) + 'identity assertion: ' + sentence);
    log.debug("Leaving AgentIdentityAssertion.refuse().");
    return out;
  }
}

const agentIdentityAssertion = new AgentIdentityAssertion();

export = agentIdentityAssertion;
