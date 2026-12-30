// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_grant.ts
//
// ---------------------------------------------------------------------------
// THE KAIF DELEGATION GRANT (#3625; draft-lundholm-kaif-00 sections 2.2 and
// 3.1): a signed statement that an agent may act for a person, which the
// agent exchanges, with its own JWT-SVID, for access tokens.
//
// IT IS ISSUED INSIDE A DELEGATION THAT EXISTS, AND MAKES NONE (rcbj,
// 2026-12-29). The draft has the ID token create the authority, and every
// application a person signs in to holds an ID token of theirs: it does not
// show that they agreed. So the person, in the portal, or an administrator
// makes the delegation first (`common/agent_delegations.ts`), and this names
// it (`delegation_id`), narrows it to the scopes and the time asked for, and
// ends with it. An exchange reads the delegation again.
//
// WHO MAY HAVE ONE IS THE POLICY'S QUESTION (`xacml/agent_verdicts.ts`, asked
// through `agents.issuanceRefusal()` and `agent_delegations.intersect()`).
// Code here verifies and compares.
//
// THE ID TOKEN IS THIS REALM'S OWN, issued to the client that asks, unexpired
// within KAIF's clock skew, not revoked, of a client that still stands, and
// of a sign-on session that still lives where it names one.
//
// EVERY ANSWER ABOUT THE AGENT IS ONE SENTENCE. An agent that is not there,
// one the person delegated nothing to and one that may not act now read the
// same, so an ID token finds out nothing about the register. The code says
// which it was, in the audit log.
//
// `sub` IS THIS SERVICE'S SUBJECT AND NEVER AN ADDRESS; the address is
// `email`. The grant's `typ` is its own (`helpers.KAIF_GRANT_TYPE`), so no
// other door takes it.
//
// A LIBRARY: it registers no route and stores nothing. `oauth2.ts` calls
// `provision()`.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import KaifAudit = require('./kaif_audit');
import TokenOrigins = require('./token_origins');
import KaifRules = require('./kaif_rules');
import KaifSettings = require('./kaif_settings');
import OauthOidcProperties = require('./properties');

const { log } = helpers;

type Json = any;

/** A refusal: the code to record, the OAuth error, its status and words. */
interface Refusal {
  code: string;
  error: string;
  status: number;
  sentence: string;
}

/** What the endpoint knows about one request. */
interface Asked {
  body: Json;
  /** The client, authenticated or a public one that named itself. */
  clientId: string;
  issuer: string;
  algorithm: string;
  /** `ownTokenKind()` of the token endpoint. */
  tokenKind(token: string, claims: Json): string;
  /** Why a key-bound ID Token may not be used here, or null. */
  boundIdTokenRefusal(claims: Json): Json | null;
  /** Whether a sign-on session is live, and that person's. */
  sessionIsLive(id: string, username: string): boolean;
  /** The username of a verified ID Token's subject, or ''. */
  personOf(claims: Json): string;
  /** Why the cell a person is homed in refuses them, or ''. */
  homeRefusal(username: string): Promise<string>;
  /** The person's address, or ''. */
  emailOf(username: string): string;
}

interface GrantDeps {
  now(): number;
  isRevoked(jti: string): boolean;
  endedTokenCode(claims: Json): string;
  agents(): Json;
  delegations(): Json;
  /** The DN of a person of this realm, or ''. */
  dnOf(username: string): string;
  subjectOf(username: string): string;
  audit(): Json;
}

type Opened = { claims: Json, username: string, dn: string };
type Named = { id: string, spiffeId: string };

const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const UNREADABLE = ['STS-AGENT-0330', 'STS-AGENT-0181'];

const NOT_ALLOWED = 'This person has no delegation in force that lets that ' +
  'agent do this. The person or an administrator sets one up first.';

/**
 * Issues a delegation grant from a delegation that is already in force.
 */
class KaifGrant {
  /**
   * Builds it over the registers it asks.
   *
   * @param deps - what a test replaces of the defaults
   */
  private readonly deps: GrantDeps;

  constructor(deps?: Partial<GrantDeps>) {
    log.debug("Entering KaifGrant.constructor().");
    this.deps = Object.assign(KaifGrant.defaultDeps(), deps || {});
    log.debug("Leaving KaifGrant.constructor().");
  }

  /**
   * The registers of this process.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): GrantDeps {
    log.debug("Entering KaifGrant.defaultDeps().");
    log.debug("Leaving KaifGrant.defaultDeps().");
    return {
      now: (): number => Date.now(),
      isRevoked: (jti: string): boolean =>
        require('../common/admin_stats').isRevoked(jti) === true,
      endedTokenCode: (claims: Json): string =>
        require('./dpop').endedTokenCode(claims),
      agents: () => require('../common/agents'),
      delegations: () => require('../common/agent_delegations'),
      dnOf: (username: string): string =>
        require('../common/token_party').dnOf({ kind: 'person',
                                                name: username }),
      subjectOf: (username: string): string =>
        helpers.subjectForName(username),
      audit: () => require('../common/audit')
    };
  }

  private refuse(code: string, error: string, status: number,
      sentence: string): Refusal {
    log.debug("Entering KaifGrant.refuse(). " + code);
    log.debug("Leaving KaifGrant.refuse().");
    return { code: code, error: error, status: status, sentence: sentence };
  }

  private denied(code: string): Refusal {
    log.debug("Entering KaifGrant.denied(). " + code);
    log.debug("Leaving KaifGrant.denied().");
    return this.refuse(code, 'access_denied', 403, NOT_ALLOWED);
  }

  private unread(): Refusal {
    log.debug("Entering KaifGrant.unread().");
    log.debug("Leaving KaifGrant.unread().");
    return this.refuse('STS-KAIF-0010', 'temporarily_unavailable', 503,
      'What this grant rests on could not be read. Try again.');
  }

  /**
   * Answers one request of `POST /provision`.
   *
   * @param asked - the request, and what the endpoint knows about it
   * @returns a promise of the draft's response, or of a refusal
   */
  async provision(asked: Asked):
      Promise<{ refused?: Refusal, response?: Json }> {
    log.debug("Entering KaifGrant.provision().");
    let out: { refused?: Refusal, response?: Json };
    try {
      out = await this.issue(asked);
    } catch (e) {
      // A register that cannot be read has not said yes.
      log.error(errorCodes.tag('STS-KAIF-0010') + 'KAIF: a grant could ' +
        'not be decided: ' + ((e && (e as Error).message) || e));
      out = { refused: this.unread() };
    }
    log.debug("Leaving KaifGrant.provision(). " + !out.refused);
    return out;
  }

  private async issue(asked: Asked):
      Promise<{ refused?: Refusal, response?: Json }> {
    log.debug("Entering KaifGrant.issue().");
    const body = asked.body || {};
    const shape = this.shapeRefusal(body);
    const opened = shape ? null : this.open(asked);
    if (shape || !opened) {
      log.debug("Leaving KaifGrant.issue(). Malformed, or no ID Token.");
      return { refused: shape || this.refuse('STS-KAIF-0004',
        'invalid_grant', 400, 'The id_token is not one this authorization ' +
        'server issued to this client and still stands by.') };
    }
    if (await asked.homeRefusal(opened.username)) {
      log.debug("Leaving KaifGrant.issue(). Their home cell refused.");
      return { refused: this.denied('STS-KAIF-0011') };
    }
    const agent = this.agentOf(String(body.agent_id).trim());
    const scopes = String(body.scope).split(/ +/).filter(Boolean);
    const rests = agent ? this.rest(opened, agent, scopes, body) : null;
    if (!agent || !rests || rests.refused) {
      log.debug("Leaving KaifGrant.issue(). Not allowed.");
      return { refused: (rests && rests.refused) ||
        this.denied('STS-KAIF-0005') };
    }
    const response = await this.sign(asked, opened, agent, scopes,
                                     rests.relationship);
    log.debug("Leaving KaifGrant.issue(). Issued.");
    return { response: response };
  }

  // What is refused before any token is read.
  private shapeRefusal(body: Json): Refusal | null {
    log.debug("Entering KaifGrant.shapeRefusal().");
    const words = ['id_token', 'agent_id', 'scope'].every((name) =>
      typeof body[name] === 'string' && body[name].trim() !== '');
    const scopes = words ? body.scope.split(/ +/).filter(Boolean) : [];
    const ttl = String(body.ttl_seconds === undefined ? ''
      : body.ttl_seconds);
    const onward = body.may_sub_delegate;
    let out: Refusal | null = null;
    if (!words || !scopes.length ||
        scopes.length > OauthOidcProperties.KAIF_SCOPES_MAX ||
        !scopes.every((one: string) => KaifRules.covers([one], one))) {
      out = this.refuse('STS-KAIF-0002', 'invalid_request', 400,
        'id_token, agent_id and scope are required, and each scope is ' +
        'segments joined by colons, where a segment may be *.');
    } else if (!/^\d{1,6}$/.test(ttl) ||
               Number(ttl) < OauthOidcProperties.KAIF_GRANT_TTL_MIN_S ||
               Number(ttl) > OauthOidcProperties.KAIF_GRANT_TTL_MAX_S) {
      out = this.refuse('STS-KAIF-0003', 'invalid_request', 400,
        'ttl_seconds must be a whole number from ' +
        OauthOidcProperties.KAIF_GRANT_TTL_MIN_S + ' to ' +
        OauthOidcProperties.KAIF_GRANT_TTL_MAX_S + '.');
    } else if ([undefined, null, true, false, 'true', 'false']
        .indexOf(onward) < 0) {
      out = this.refuse('STS-KAIF-0002', 'invalid_request', 400,
        'may_sub_delegate is true or false.');
    }
    log.debug("Leaving KaifGrant.shapeRefusal(). " + !out);
    return out;
  }

  // The ID Token, verified, and the person it names. Null for anything else.
  private open(asked: Asked): Opened | null {
    log.debug("Entering KaifGrant.open().");
    const token = String(asked.body.id_token).trim();
    let claims: Json = null;
    try {
      claims = helpers.verifyOwnJws(token, {
        clockTolerance: KaifSettings.clockSkew(asked.clientId) });
    } catch (e) {
      log.debug("Caught in KaifGrant.open(): " +
        ((e && (e as Error).message) || e));
      claims = null;
    }
    const good = !!claims && !!asked.clientId &&
      claims.iss === asked.issuer &&
      [].concat(claims.aud || []).map(String)
        .indexOf(asked.clientId) >= 0 &&
      typeof claims.exp === 'number' && !!claims.jti &&
      asked.tokenKind(token, claims) === 'id_token' &&
      // Only a sign-in at this client is the person's own word. One from an
      // exchange says which clients' tokens it came from, and one issued on
      // somebody else's assertion names no session of this service.
      !!claims.sid &&
      !TokenOrigins.of(claims).length && claims.sts_oc === undefined &&
      !this.deps.isRevoked(String(claims.jti)) &&
      !this.deps.endedTokenCode(claims) &&
      !asked.boundIdTokenRefusal(claims);
    const username = good ? asked.personOf(claims) : '';
    const dn = username &&
      asked.sessionIsLive(String(claims.sid), username)
      ? this.deps.dnOf(username) : '';
    log.debug("Leaving KaifGrant.open(). " + !!dn);
    return dn ? { claims: claims, username: username, dn: dn } : null;
  }

  // The agent named, by its id or its SPIFFE ID, with the one SPIFFE ID the
  // grant is addressed to. Null where there is no such agent, it has no
  // usable SPIFFE ID, or it has several and the request names none of them.
  private agentOf(named: string): Named | null {
    log.debug("Entering KaifGrant.agentOf().");
    const agents = this.deps.agents();
    const spiffe = /^spiffe:\/\//i.test(named);
    const held = spiffe ? agents.agentForReference('spiffe', named)
      : { ok: true, agentId: named };
    const id = held && held.ok === true
      ? String(held.agentId || '').replace(/^urn:uuid:/i, '') : '';
    const row = UUID.test(id) ? agents.one(id.toLowerCase()) : null;
    const usable: string[] = !row ? [] : agents.viewOf(row).credentials
      .filter((one: Json) => one.kind === 'spiffe' && one.usable === true)
      .map((one: Json) => String(one.ref));
    const found = spiffe
      ? usable.filter((one) => one === named) : usable;
    log.debug("Leaving KaifGrant.agentOf(). " + found.length);
    return row && found.length === 1
      ? { id: id.toLowerCase(), spiffeId: found[0] } : null;
  }

  // The delegation the grant is issued inside, or why there is none for this.
  private rest(opened: Opened, agent: Named, scopes: string[], body: Json):
      { refused?: Refusal, relationship?: Json } {
    log.debug("Entering KaifGrant.rest().");
    const delegations = this.deps.delegations();
    const urn = 'urn:uuid:' + agent.id;
    const live = delegations.live(opened.dn, urn);
    const relationship = live && live.ok === true ? live.relationship : null;
    let refused: Refusal | null = null;
    if (!relationship) {
      refused = UNREADABLE.indexOf(errorCodes.codeOf(live || {})) >= 0
        ? this.unread() : this.denied('STS-KAIF-0006');
    } else {
      const barred = this.deps.agents().issuanceRefusal(urn, relationship);
      refused = barred ? this.said(barred, 'STS-KAIF-0008')
        : this.outside(relationship, scopes);
    }
    if (!refused && relationship &&
        String(body.may_sub_delegate) === 'true' &&
        !(Number(relationship.depth) > 1)) {
      refused = this.denied('STS-KAIF-0009');
    }
    log.debug("Leaving KaifGrant.rest(). " + !refused);
    return refused ? { refused: refused } : { relationship: relationship };
  }

  // A register's refusal: that it could not be read, or no.
  private said(answer: Json, code: string): Refusal {
    log.debug("Entering KaifGrant.said().");
    const unread = UNREADABLE.indexOf(errorCodes.codeOf(answer || {})) >= 0;
    log.debug("Leaving KaifGrant.said(). " + unread);
    return unread ? this.unread() : this.denied(code);
  }

  // Why the delegation does not cover the scopes, or null: each has to be
  // inside one it lists that the links still pass on. What may be done with
  // them now is asked at the exchange, which is what gives a token.
  private outside(relationship: Json, scopes: string[]): Refusal | null {
    log.debug("Entering KaifGrant.outside().");
    const under = KaifRules.under((relationship.scopes || []).map(String),
                                  scopes);
    let refused: Refusal | null = null;
    if (!under.every(Boolean)) {
      refused = this.denied('STS-KAIF-0007');
    } else {
      const passed = this.deps.delegations().intersect(relationship,
        { scopes: Array.from(new Set(under)) });
      if (!passed || passed.ok !== true) {
        refused = this.said(passed, 'STS-KAIF-0007');
      } else if (!under.every((one) => passed.scopes.indexOf(one) >= 0)) {
        refused = this.denied('STS-KAIF-0007');
      }
    }
    log.debug("Leaving KaifGrant.outside(). " + !refused);
    return refused;
  }

  // Signs it and says so. It ends no later than the delegation does.
  private async sign(asked: Asked, opened: Opened, agent: Named,
      scopes: string[], relationship: Json): Promise<Json> {
    log.debug("Entering KaifGrant.sign().");
    const now = Math.floor(this.deps.now() / 1000);
    const end = Math.floor(Date.parse(relationship.expiresAt) / 1000);
    const email = asked.emailOf(opened.username);
    const scope = scopes.join(' ');
    const payload: Json = {
      iss: asked.issuer,
      sub: this.deps.subjectOf(opened.username) || opened.claims.sub,
      aud: agent.spiffeId,
      iat: now,
      exp: Math.min(now + Number(asked.body.ttl_seconds), end),
      jti: stsCrypto.randomUuid(),
      scope: scope,
      client_id: asked.clientId,
      delegation_id: String(relationship.id),
      may_act: { sub: agent.spiffeId },
      may_sub_delegate: String(asked.body.may_sub_delegate) === 'true'
    };
    if (email) {
      payload.email = email;
    }
    const token = await helpers.signJwtAsOffLoop(payload, asked.algorithm,
      undefined, { header: { typ: helpers.KAIF_GRANT_TYPE },
                   certificateHeader: 'access-token' });
    KaifAudit.record({ action: 'DELEGATION_PROVISIONED',
      actor: opened.username, claims: payload, agent: agent.spiffeId },
    this.deps.audit());
    log.debug("Leaving KaifGrant.sign().");
    return { delegation_id: payload.delegation_id, delegation_token: token,
             expires_at: payload.exp, agent_id: String(asked.body.agent_id)
               .trim(), scope: scope };
  }
}

export = KaifGrant;
