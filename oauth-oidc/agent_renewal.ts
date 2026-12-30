// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_renewal.ts
//
// ---------------------------------------------------------------------------
// A CREDENTIAL AN AGENT RENEWS IS DECIDED AGAIN (#3028).
//
// A refresh token and a GNAP rotation mint a new access token from what an
// earlier request was granted, with no subject token, no actor and no act
// chain to project. So the relationship that request stood on is what is read
// again, by its id: it must still be live and name the same agent, the agent
// and every agent above it must be active or restricted, no restriction hold
// may be in place, and the client renewing must not have become another
// agent's. The execution session the token was issued under must not have
// been ended.
//
// `common/agent_issuance.ts` reads the stores and asks the two policies; this
// says what a renewal and a presented token carry. It never widens: the
// caller renews at most what the credential already carries.
//
// `use()` ASKS THE SAME OF A TOKEN SOMEBODY PRESENTS: introspection, UserInfo,
// this service's own APIs, the WS-Trust Validate operation, GNAP and an
// exchange of the token itself. A token outlives what it was issued on by up
// to its own lifetime, so every use asks again. A restriction hold stops a
// token while it is in force, and the token answers again once it is lifted.
// A person who loses the role behind a scope takes it from their agents'
// tokens at once. It leaves out what is about renewing: the client and the
// approval that was spent.
//
// A TOKEN AN AGENT WAS ISSUED FOR ITSELF names the agent (`sts_agent`) and no
// delegation, and is asked about as that.
//
// A TOKEN THAT NAMES NO AGENT AND WAS ISSUED TO A CLIENT THAT IS NOW ONE'S is
// from before the client was: every token an agent's client is issued since
// says so. Its tokens were revoked when it was bound
// (`authorization_revocation.ts`), and this refuses the one another process
// was minting in that moment, on every process, whenever it is presented.
//
// `personRefusal()` IS THE FIRST QUESTION OF A PERSON'S OWN GRANT to an
// agent's client (rcbj, 2026-12-23): is there a live delegation from them to
// it. It is asked as soon as the person is known, before consent is drawn,
// and again where the token is issued.
//
// A session nobody holds is one that ended and was swept, or was never
// opened here. Both refuse.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');

type Json = any;

const { log } = helpers;

const UNDELEGATED = 'This client is an agent\'s own. It may act for a ' +
  'person only on a delegation from that person.';

const OUTSIDE = 'The delegation this token was issued on no longer covers ' +
  'its renewal.';

/** What is left of a presented token; no code when it is good. */
interface Use {
  code: string;
  scope: string;
  scopes: string[];
  targets: string[];
  operations: string[];
}

/**
 * Decides whether an agent's credential may be renewed, and what is left of
 * one it presents.
 */
class AgentRenewal {
  /**
   * The refusal of one renewal, or null when it may proceed. A store that
   * cannot be read refuses.
   *
   * @param bound - what the credential was issued on: `relationshipId`,
   *   and where they were kept `agentId` and `sessionId`; `renews`, the
   *   scopes, the `actions` among them, the operations, and the audiences
   *   or resources the renewal would carry; and
   *   `spends`, true where the caller settles an approval next
   * @param clientIds - the names of the client renewing, its own first
   * @returns `{ code, sentence }`, or null
   */
  static refusal(bound: Json, clientIds: string[]):
      { code: string, sentence: string } | null {
    log.debug("Entering AgentRenewal.refusal().");
    let refused: Json = null;
    try {
      const it = bound || {};
      const renews = it.renews || {};
      const targets = [].concat(renews.targets || []).map(String)
        .filter(Boolean);
      const scopes = AgentRenewal.identifiers([].concat(renews.scopes || [])
        .map(String).filter(Boolean), targets);
      refused = it.relationshipId ? require('../common/agent_issuance')
        .mayRenew({ agentId: String(it.agentId || ''),
          relationshipId: String(it.relationshipId),
          sessionId: String(it.sessionId || ''), clientIds: clientIds,
          credentials: true, settles: it.spends === true,
          door: String(it.door || 'oauth'),
          grant: String(it.grant || 'refresh_token') },
        scopes.map((one): Json => (renews.actions || []).indexOf(one) >= 0
          ? { scope: one, acts: require('../common/agent_issuance')
            .actNamed(one) } : { scope: one }).concat(
          targets.map((one): Json => ({ target: one })),
          [].concat(renews.operations || []).map(String).filter(Boolean)
            .map((one): Json => ({ operation: one }))))
        : AgentRenewal.outside();
    } catch (e) {
      log.debug("Caught in AgentRenewal.refusal(): " +
        ((e && (e as Error).message) || e));
      refused = AgentRenewal.outside();
    }
    const out = !refused ? null : {
      code: String(errorCodes.codeOf(refused) || 'STS-AGENT-0352'),
      sentence: String((refused.errors && refused.errors[0]) || OUTSIDE)
    };
    log.debug("Leaving AgentRenewal.refusal(). " + (out ? out.code : 'None.'));
    return out;
  }

  /**
   * Why an agent's token is no longer good, or null while it is. A token
   * that names no agent, no delegation and no execution session is not an
   * agent's: null is its answer, unless its client is one's (`former()`).
   *
   * @param claims - as `use()`'s
   * @returns the code to record, or null
   */
  static ended(claims: Json): string | null {
    log.debug("Entering AgentRenewal.ended().");
    const out = AgentRenewal.use(claims).code || null;
    log.debug("Leaving AgentRenewal.ended(). " + !!out);
    return out;
  }

  /**
   * The scopes an agent's token still has: those the policies keep now. Any
   * other token has what it was issued with.
   *
   * @param claims - the verified token's claims
   * @returns the scope claim as it stands now
   */
  static scopeNow(claims: Json): string {
    log.debug("Entering AgentRenewal.scopeNow().");
    const out = AgentRenewal.use(claims).scope;
    log.debug("Leaving AgentRenewal.scopeNow().");
    return out;
  }

  /**
   * What an agent's token is good for now. The policies are asked about each
   * scope and each address it carries, at every use. It has ended when they
   * keep none of its scopes, or not every audience it is for: the token names
   * them all wherever it is presented, so it cannot be good for some. The
   * rights of a GNAP token that say where they are good are narrowed one by
   * one instead, and a refresh token (`renews`) may still be renewed for the audiences that are left.
   *
   * @param claims - the verified token's claims, or a GNAP token's record:
   *   `relationshipId`, `sessionId`, `sts_agent`, `scope`, `aud`, `access`;
   *   and `renews`, true for what a refresh token was issued on
   * @returns the code of the refusal or '', and what is left
   */
  static use(claims: Json): Use {
    log.debug("Entering AgentRenewal.use().");
    const body = claims || {};
    const relationshipId = String(body.relationshipId || '');
    const agentId = String(body.sts_agent || '');
    const carried = String(body.scope || '');
    if (!relationshipId && !body.sessionId && !agentId) {
      const code = AgentRenewal.former(body) ? 'STS-AGENT-0395' : '';
      log.debug("Leaving AgentRenewal.use(). Not an agent's. " + code);
      return { code: code, scope: code ? '' : carried, scopes: [],
               targets: [], operations: [] };
    }
    const rights = AgentRenewal.rights(body.access);
    const scopes = carried.split(/\s+/).filter(Boolean)
      .concat(rights.scopes);
    const verdicts = require('../common/agent_issuance');
    let out: Use = { code: 'STS-AGENT-0395', scope: '', scopes: [],
                     targets: [], operations: [] };
    const kaif = body.kaif ? AgentRenewal.kaifEnded(body) : '';
    if (kaif) {
      out.code = kaif;
      log.debug("Leaving AgentRenewal.use(). A KAIF token that ended.");
      return out;
    }
    try {
      const audiences = [].concat(body.aud || []).map(String);
      // A KAIF scope may be inside a pattern the delegation lists. The links
      // are asked about that one, and the policies about the scope.
      const names = AgentRenewal.identifiers(scopes, audiences);
      const under: Record<string, string> = body.kaif
        ? AgentRenewal.kaifWithin(relationshipId, scopes.concat(names),
                                  audiences) : {};
      // A GNAP token's `aud` is its resource servers' names, and what a
      // delegation lists is where its rights are.
      const targets = rights.targets.length ? rights.targets : audiences;
      // One whose rights name no place is for its `aud`, as any other token
      // is, and needs all of it.
      const whole = !rights.targets.length && body.renews !== true;
      const got = verdicts.mayUse({ agentId: agentId,
        relationshipId: relationshipId,
        sessionId: String(body.sessionId || ''), door: 'use',
        grant: relationshipId ? '' : 'client_credentials' },
      [...new Set(scopes.concat(names))].map((one) => under[one] !== undefined
        ? { scope: one, under: under[one] } : { scope: one })
        .concat(targets.map((one) => ({ target: one })) as Json[],
          [].concat(body.operations || []).map((one) =>
            ({ operation: String(one) })) as Json[]));
      const left = function (kind: string): string[] {
        return got.kept.filter((one: Json) => one[kind] !== undefined)
          .map((one: Json) => one[kind]);
      };
      const lost = got.dropped.filter((one: Json) =>
        ['scope', 'target', 'operation'].some((kind) =>
          one.question[kind] !== undefined && (!left(kind).length ||
            (kind === 'target' && whole))))[0];
      const kept = left('scope');
      if (!got.ok || lost) {
        out.code = String((lost || got.refused).code);
      } else {
        const still = scopes.filter((one, i) =>
          kept.indexOf(one) >= 0 || kept.indexOf(names[i]) >= 0);
        out = { code: '', scope: still.join(' '), scopes: still,
                targets: left('target'), operations: left('operation') };
      }
    } catch (e) {
      log.debug("Caught in AgentRenewal.use(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentRenewal.use(). " + (out.code || 'Good.'));
    return out;
  }

  /**
   * `kaif_exchange.ts`'s own reasons a KAIF token is over (#3625). One that
   * cannot be read ends it.
   *
   * @param claims - claims whose `kaif` says what the token came from
   * @returns the code to record, or ''
   */
  static kaifEnded(claims: Json): string {
    log.debug("Entering AgentRenewal.kaifEnded().");
    let code = 'STS-KAIF-0027';
    try {
      const KaifExchange = require('./kaif_exchange');
      code = new KaifExchange().ended(claims);
    } catch (e) {
      log.debug("Caught in AgentRenewal.kaifEnded(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentRenewal.kaifEnded(). " + code);
    return code;
  }

  /**
   * The scope of the delegation that each of a KAIF token's is inside, or ''
   * for one that none covers, which no link allows.
   *
   * @param relationshipId - the delegation the token was issued on
   * @param scopes - the token's scopes
   * @param audiences - the APIs it is for
   * @returns the delegation's scope, by each scope
   */
  static kaifWithin(relationshipId: string, scopes: string[],
      audiences: string[]): Record<string, string> {
    log.debug("Entering AgentRenewal.kaifWithin().");
    const read = require('../common/agent_delegations').read(relationshipId);
    const held: string[] = read && read.ok === true
      ? (read.relationship.scopes || []).map(String) : [];
    const out = require('./kaif_exchange').within(held, scopes, audiences);
    scopes.forEach(function (one) {
      out[one] = out[one] || '';
    });
    log.debug("Leaving AgentRenewal.kaifWithin().");
    return out;
  }

  /**
   * Whether a token that names no agent was issued to an OAuth client that
   * has become one's. A register that cannot say is a yes.
   *
   * @param claims - the token's claims
   * @returns true when it is no longer good
   */
  static former(claims: Json): boolean {
    log.debug("Entering AgentRenewal.former().");
    const client = String((claims && claims.client_id) || '');
    let yes = !!client;
    try {
      yes = yes && require('../common/agents').recordsClient(client);
    } catch (e) {
      log.debug("Caught in AgentRenewal.former(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentRenewal.former(). " + yes);
    return yes;
  }

  /**
   * What GNAP access rights carry, as a delegation lists it. An action is a
   * scope, a right that is a reference string is one too, and a location is
   * an address. An action that the API at its location defines as a
   * permission is that permission's identifier (`spelled()`); a right that
   * names no location is for those of the others. The transaction a person
   * approved is neither.
   *
   * @param access - the rights
   * @returns the scopes, the actions among them, and the addresses, each once
   */
  static rights(access: unknown): { scopes: string[], targets: string[],
                                    actions: string[] } {
    log.debug("Entering AgentRenewal.rights().");
    const type = require('../common/applications').AGENT_DETAILS_TYPE;
    const list: Json[] = (Array.isArray(access) ? access : [])
      .filter((right) => !right || right.type !== type);
    const words = function (value: unknown): string[] {
      return [].concat(value || []).map(String).filter(Boolean);
    };
    const targets = [...new Set(list.flatMap((right) =>
      words(right && right.locations)))];
    const spelled = function (read: (right: Json) => unknown): string[] {
      return [...new Set(list.flatMap(function (right) {
        const named = words(right && right.locations);
        return words(read(right)).flatMap((one) =>
          AgentRenewal.spelled(one, named.length ? named : targets));
      }))];
    };
    const out = {
      scopes: spelled((right) => typeof right === 'string' ? right
        : right && right.actions),
      actions: spelled((right) => typeof right === 'string' ? []
        : right && right.actions),
      targets: targets
    };
    log.debug("Leaving AgentRenewal.rights().");
    return out;
  }

  /**
   * One GNAP action as a delegation spells it, for each place it is at: the
   * identifier of the permission the API there defines, and the action
   * itself where none does. All of them are needed, or an action delegated
   * for one API would be good at another.
   *
   * @param action - the action
   * @param locations - where the right is
   * @returns the scopes, each once
   */
  static spelled(action: string, locations: string[]): string[] {
    log.debug("Entering AgentRenewal.spelled().");
    const out = locations.length ? [...new Set(locations.map((one) =>
      AgentRenewal.identifiers([action], [one])[0]))] : [action];
    log.debug("Leaving AgentRenewal.spelled().");
    return out;
  }

  /**
   * The other way round: a delegation's scopes as the actions of one right.
   * A permission is its bare name at the API that defines it, and is none
   * of another API's.
   *
   * @param scopes - the scopes, as the delegation has them
   * @param locations - where the right is
   * @returns the actions, each once
   */
  static actions(scopes: string[], locations: string[]): string[] {
    log.debug("Entering AgentRenewal.actions().");
    const applications = require('../common/applications');
    const out = scopes.map(function (one): string {
      const held = applications.forPermission(one);
      return !held ? one : (locations.indexOf(String(held.baseUri)) >= 0
        ? String(held.name) : '');
    }).filter(Boolean);
    log.debug("Leaving AgentRenewal.actions().");
    return [...new Set(out)];
  }

  /**
   * Scopes as a delegation spells them. A permission is on a token for its
   * one API by its bare name, and on the delegation by its identifier.
   *
   * @param scopes - a token's scopes
   * @param audiences - what the token is for
   * @returns each scope, or the identifier of the permission it is
   */
  static identifiers(scopes: string[], audiences: string[]):
      string[] {
    log.debug("Entering AgentRenewal.identifiers().");
    const applications = require('../common/applications');
    const out = scopes.map(function (one): string {
      const found = audiences.map(function (audience): string {
        const id = String(applications.permissionIdOf(audience, one));
        const held = applications.forPermission(id);
        return held && String(held.name) === one &&
          String(held.baseUri) === audience ? id : '';
      }).filter(Boolean)[0];
      return found || one;
    });
    log.debug("Leaving AgentRenewal.identifiers().");
    return out;
  }

  /**
   * Why a person may not sign in to, or approve, this client, or null. An
   * ordinary client is never refused. An agent's needs a live delegation
   * from this person to that agent, and a register that cannot be read
   * refuses.
   *
   * @param clientId - the client the request names
   * @param username - the person
   * @returns `{ code, sentence }`, or null
   */
  static personRefusal(clientId: string, username: string):
      { code: string, sentence: string } | null {
    log.debug("Entering AgentRenewal.personRefusal().");
    let allowed = false;
    try {
      const owner = require('../common/agents').agentForOauthClient(clientId);
      allowed = !!owner && owner.ok === true && !owner.agentId;
      if (!allowed && owner && owner.agentId && username) {
        const person = require('../common/token_party').dnOf(
          { kind: 'person', name: username });
        const hop = person ? require('../common/agent_delegations')
          .live(person, String(owner.agentId)) : null;
        allowed = !!hop && hop.ok === true;
      }
    } catch (e) {
      log.debug("Caught in AgentRenewal.personRefusal(): " +
        ((e && (e as Error).message) || e));
      allowed = false;
    }
    log.debug("Leaving AgentRenewal.personRefusal(). " + allowed);
    return allowed ? null : { code: 'STS-AGENT-0398', sentence: UNDELEGATED };
  }

  /**
   * A renewal the delegation does not cover, as the stores mark a refusal.
   *
   * @returns the refusal
   */
  private static outside(): Json {
    log.debug("Entering AgentRenewal.outside().");
    const out = errorCodes.mark({ ok: false, errors: [OUTSIDE] },
      'STS-AGENT-0352');
    log.debug("Leaving AgentRenewal.outside().");
    return out;
  }

  /**
   * Who a relationship's chain begins with: the delegator of its first
   * link, whom every agent below acts for. It is read from the register,
   * link by link, and the whole chain has to be live.
   *
   * @param relationshipId - the relationship an agent acts on
   * @returns the delegator as the register names it, or '' when a link
   *   cannot be read or is not live
   */
  static root(relationshipId: string): string {
    log.debug("Entering AgentRenewal.root().");
    const delegations = require('../common/agent_delegations');
    const live = relationshipId ? delegations.liveById(relationshipId)
      : null;
    let row = live && live.ok === true ? live.relationship : null;
    // The register refuses a cycle; `seen` is what bounds a damaged one.
    const seen: string[] = [];
    while (row && row.parent) {
      seen.push(String(row.id));
      const above = seen.indexOf(String(row.parent)) < 0
        ? delegations.read(row.parent) : null;
      row = above && above.ok === true ? above.relationship : null;
    }
    const out = String((row && row.delegator) || '');
    log.debug("Leaving AgentRenewal.root(). " + !!out);
    return out;
  }
}

export = AgentRenewal;
