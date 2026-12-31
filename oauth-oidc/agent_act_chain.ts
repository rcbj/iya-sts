// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_act_chain.ts
//
// ---------------------------------------------------------------------------
// THE GRANDCHILD `act` CHAIN (#3028, section 7).
//
// RFC 8693 section 4.1 nests the prior actor inside `act`. The current
// actor is the outside entry. `OAuth2Server.actChainEntry(sub, issuer)`
// writes one `{ sub, iss }` entry. `OAuth2Server.tokenGrant(req, res)`
// puts that new actor outside a copied prior chain. That path is the
// non-agent exchange of two OAuth actor tokens. It stays as it is.
// This module is the other source of the same shape: the stored
// delegation chain.
//
// The issued subject is the grandchild, the delegate at the end of the
// chain (human H, then parent agent P, then child agent C). `build`
// reads live rows whose delegate is that subject and walks one hop
// toward the delegator. The first live delegator is the outside `sub`.
// That party's own live delegator is the nested `act`. Each further
// live hop adds one nested entry. A hop that is not stored is not
// added.
//
// A caller who passes `read` or `relationships` is read once, and
// every hop scans that array. A caller who passes neither is not
// answered by listing the store. Each hop asks `delegatorsOf` for
// that party only. A throw on a hop stops the walk. Actors already
// found stay. The first hop throwing is `act` null. Neither is a
// refusal. Token issuance calls `issuedAct`. A `urn:uuid:` is an
// agent only when the register holds that id, the same test the
// exchange already uses. A person's urn is not walked. A null walk
// leaves the exchange's own act in place.
//
// THE HOP IS ONE DIRECTION. A row matches only when its delegate is
// the party being explained. The reverse row, the child named as the
// delegator of the parent, is a different relationship and is not a
// parent.
//
// A row is skipped when it is not live: a status other than active, a
// missing or unreadable expiresAt, an expiry that is not still ahead,
// or a notBefore that has not arrived. A delegator already on the
// chain, including the subject, is a cycle and is skipped. Skipping
// does not splice across the gap. The next entry has to be a stored
// live delegator of the party just recorded.
//
// `iss` is the caller's argument, the same issuer `tokenGrant` passes
// to `actChainEntry` (`issuerOf(base)`). It is not read from
// `request`, `body`, `credential`, or a row. A client id is never an
// actor. A delegator of `urn:sts:client:` or equal to `clientId` is
// dropped, and the walk does not continue through that client to
// whoever delegated to the client.
//
// NO LIVE PARENT IS NOT A REFUSAL. The result is
// `{ ok: true, act: null }`. This module does not issue a token and
// does not refuse one. The chain is not authority.
// `AgentProjection.actChainIsAuthority` stays the refusal the
// projection makes when a presented chain is offered as the grant.
// `presentedAct` is not read.
//
// Nothing here is named decide, accept, or grant. No route is
// registered.
//
// Token issuance calls `issuedAct` from the non-Kerberos RFC 8693
// `issue()`, from a platform's assertion after the projection has
// accepted an agent, and from the WS-Trust JWT draft. The require
// is at the call, not at the top of the caller. The walk runs only
// when `delegationPolicy.agentParty` says the subject is an agent.
// A client id, `urn:sts:client:`, a bare username, a person's
// `urn:uuid:`, and a DN of any other kind are not agents: the
// exchange's act is returned and `build` is not called. A DN under
// `ou=agents` is an agent without a register lookup. An agent calls
// `build` with `presentedAct` set to that act. `build` does not
// read it. A null `act`, or a throw, leaves the exchange's own act
// in place. A stored chain is that object alone. `ok` and
// `authority` are not copied onto it. Kerberos is not this call.
// GNAP's `act` names each deriving client, an agent's own as the agent,
// and is not this claim. A SAML assertion about an agent names that
// chain, least to most recent. One about a person still names the RST
// delegates.
//
//   const agentActChain = require('./agent_act_chain');
//   tokenAct = agentActChain.issuedAct(act, issuedSub,
//     actIssuer, String(client.client_id || ''));
//
// THE EXCHANGE NAMES THE RELATIONSHIP IT WAS ISSUED ON, AND THEN THE CHAIN
// IS THAT ONE'S. `onRelationship()` reads the row by id and each parent
// above it, so an agent with two delegators is not explained by whichever
// was found first. The outside entry is the row's delegate, the agent that
// presented itself, and each row above adds its own. That holds for an
// impersonation too, which on its own names no actor: an agent acting for a
// person is said on the token whatever the exchange's semantics. The chain a
// caller presented is never copied.
//
// A GATEWAY THAT STOOD IN FOR AN AGENT (rcbj, 2026-12-29) is an application
// and holds no relationship, so the lineage alone would drop it one hop
// after its own exchange. The token register records it on the token it was
// issued (`standIns`, `{ sub, relationshipId }`), `standInsFor()` carries the
// ones on a lineage onto each token issued from it, and `onRelationship()`
// puts each just outside the agent of the relationship it stood in on. That
// is this realm's record of what it issued, not a presented chain.
//
// `act` NAMES PARTIES, AND A PARTY IS NOT A DELEGATION: two people may
// delegate to one agent, and a delegation that was revoked and made again is
// another one between the same two. `ancestors()` names the delegations
// themselves, and the token carries them as `relationshipAncestors`, so that
// whoever holds two tokens can tell that one was issued below the other.
//
// `issuedSub` is the issued subject. `actIssuer` is
// `self.issuerOf(base)`, not an `iss` on the request.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import agentDelegations = require('../common/agent_delegations');

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const URN_PREFIX = 'urn:uuid:';
const CLIENT_PREFIX = 'urn:sts:client:';

const KINDS: Record<string, string> = {
  'ou=users': 'person',
  'ou=groups': 'group',
  'ou=applications': 'application',
  'ou=agents': 'agent'
};

interface Act {
  sub: string;
  iss?: string;
  act?: Act;
}

interface Built {
  ok: true;
  act: Act | null;
}

interface Row {
  id?: unknown;
  delegator?: unknown;
  delegate?: unknown;
  status?: unknown;
  expiresAt?: unknown;
  notBefore?: unknown;
  unattended?: unknown;
}

const log = bunyan.createLogger({
  name: 'sts-agent-act-chain',
  level: process.env.LOG_LEVEL || 'info'
});

/**
 * The nested `act` of a grandchild agent token (#3028).
 *
 * The exported instance holds no rows. A caller passes `iss` and may
 * pass a reader. With no reader, each hop asks the delegate index.
 * Neither the reader nor the index is authority.
 */
class AgentActChain {
  /**
   * How many stored hops are recorded. A longer walk would be a cycle
   * the seen-set missed, not a deeper delegation.
   */
  static readonly DEPTH_MAX = 64;

  /**
   * The `act` chain for the issued subject, or null when that subject
   * has no live delegator.
   *
   * `subject` is the grandchild. `iss` is the caller's issuer and is
   * copied onto every entry. `clientId` is dropped wherever it would
   * have been an actor. `presentedAct` is not read. `read` is an
   * optional reader: a function, an object with `list`, or the rows.
   * `relationships` is that list. When either is passed, it is read
   * once and each hop scans it. When neither is passed, each hop asks
   * the delegate index and the store is not listed. The result is
   * never a refusal.
   *
   * @param input - subject, iss, clientId, and an optional reader
   * @returns `{ ok: true, act }`
   */
  build(input: unknown): Built {
    log.debug("Entering AgentActChain.build().");
    const body = this.record(input);
    let act: Act | null = null;
    if (body) {
      const subject = this.text(body.subject);
      const iss = this.text(body.iss);
      const clientId = this.text(body.clientId);
      let rows: Row[] | null = null;
      if (this.handed(body)) {
        rows = this.rowsOf(body, subject);
      }
      act = this.chain(subject, iss, clientId, rows, Date.now());
    }
    const out: Built = { ok: true, act: act };
    log.debug("Leaving AgentActChain.build().");
    return out;
  }

  /**
   * The act token issuance writes for this subject.
   *
   * `delegationPolicy.agentParty` classifies `subject`. A client id,
   * a client urn, a bare username, a person's `urn:uuid:`, and a DN
   * whose kind is not `agent` keep `existing`, and `build` is not
   * called. An agent asks `build`, passing `presentedAct` as
   * `existing`. That field is not read. A non-null `act` object is
   * returned alone. A null `act`, and a throw, keep `existing`.
   * Neither is a refusal.
   *
   * @param existing - the exchange's own act
   * @param subject - the issued subject
   * @param iss - the caller's issuer
   * @param clientId - the exchanging client
   * @returns the act to put on the token
   */
  issuedAct(existing: unknown, subject: unknown, iss: unknown,
      clientId: unknown): unknown {
    log.debug("Entering AgentActChain.issuedAct().");
    let out = existing;
    if (this.subjectIsAgent(subject)) {
      try {
        const built = this.build({
          subject: subject,
          iss: iss,
          clientId: clientId,
          presentedAct: existing
        });
        if (built && built.act && typeof built.act === 'object') {
          out = built.act;
        }
      } catch (e) {
        // A failed walk is not a refusal. The exchange keeps its act.
        const err = e as { message?: string };
        log.debug("Caught in AgentActChain.issuedAct(): " +
          ((err && err.message) || e));
      }
    }
    log.debug("Leaving AgentActChain.issuedAct().");
    return out;
  }

  /**
   * The act of a token issued on one stored relationship.
   *
   * The delegates from that row up, until the subject. Where the subject is
   * itself an agent, who delegated to it follows, as in `build`, except a
   * person who let it run with nobody present: they do not act. A
   * relationship that cannot be read is `issuedAct`'s answer.
   *
   * A GATEWAY THAT STOOD IN on one of those relationships (rcbj,
   * 2026-12-29) is in the chain where it acted: just outside the agent it
   * stood in for, as the `act` of the token it was issued named it. It is
   * an application, never an agent, and holds none of the relationships.
   * `standIns` is what this realm's own register recorded when it issued
   * the stand-in's token (`standInsFor()`), never a chain a caller
   * presented; one on a relationship outside this lineage is not read.
   *
   * @param existing - the exchange's own act
   * @param subject - the issued subject
   * @param iss - the caller's issuer
   * @param clientId - the exchanging client
   * @param relationshipId - the relationship the token is issued on
   * @param standIns - `{ sub, relationshipId }` of each gateway that stood
   *   in, as the register recorded them, the earliest first
   * @returns the act to put on the token
   */
  onRelationship(existing: unknown, subject: string, iss: string,
      clientId: string, relationshipId: string,
      standIns: unknown = []): unknown {
    log.debug("Entering AgentActChain.onRelationship().");
    const actors: string[] = [];
    const stood = this.standIns(standIns);
    let above = false;
    let nobody = false;
    try {
      this.lineage(relationshipId).forEach((row) => {
        const delegate = this.text(row.delegate);
        const id = this.text(row.id);
        // The latest to stand in on this one is the outermost.
        stood.filter((one) => one.relationshipId === id).reverse()
          .forEach((one) => {
            actors.push(one.sub);
          });
        above = above || this.same(delegate, subject);
        const actor = above ? this.text(row.delegator) : delegate;
        if (above && row.unattended === true &&
            this.party(actor).indexOf('agent:') !== 0) {
          nobody = true;
        } else if (actor && !this.clientActor(actor, clientId)) {
          actors.push(this.shown(actor));
        }
      });
    } catch (e) {
      log.debug("Caught in AgentActChain.onRelationship(): " +
        ((e && (e as Error).message) || e));
      actors.length = 0;
    }
    const out = actors.length ? this.nest(actors, iss) : (nobody ? existing :
      this.issuedAct(existing, subject, iss, clientId));
    log.debug("Leaving AgentActChain.onRelationship(). " + actors.length);
    return out;
  }

  /**
   * The gateways a token issued on a relationship carries on, for this
   * realm's register to record beside it (rcbj, 2026-12-29): those the
   * register recorded on the token it was issued from whose relationship is
   * in this one's lineage, and `own`, the gateway this issuance stood in
   * for, on this relationship. A list that cannot be read is none.
   *
   * @param relationshipId - the relationship the new token is issued on
   * @param presented - the subject token's recorded stand-ins
   * @param own - the gateway's `act` subject where it stands in now, or ''
   * @returns `{ sub, relationshipId }` entries, the earliest first
   */
  standInsFor(relationshipId: unknown, presented: unknown,
      own: unknown = ''): { sub: string, relationshipId: string }[] {
    log.debug("Entering AgentActChain.standInsFor().");
    const id = this.text(relationshipId);
    let out: { sub: string, relationshipId: string }[] = [];
    if (id) {
      try {
        const ids = this.lineage(id).map((row) => this.text(row.id));
        out = this.standIns(presented).filter((one) =>
          ids.indexOf(one.relationshipId) >= 0);
        const sub = this.text(own);
        if (sub && ids.length) {
          out.push({ sub: sub, relationshipId: id });
        }
      } catch (e) {
        log.debug("Caught in AgentActChain.standInsFor(): " +
          ((e && (e as Error).message) || e));
        out = [];
      }
    }
    log.debug("Leaving AgentActChain.standInsFor(). " + out.length);
    return out.slice(0, AgentActChain.DEPTH_MAX);
  }

  // The recorded stand-ins that are well formed, at most DEPTH_MAX.
  private standIns(value: unknown): { sub: string,
      relationshipId: string }[] {
    log.debug("Entering AgentActChain.standIns().");
    const out: { sub: string, relationshipId: string }[] = [];
    (Array.isArray(value) ? value : []).forEach((one) => {
      const held = (one && typeof one === 'object' ? one : {}) as
        { sub?: unknown, relationshipId?: unknown };
      const sub = this.text(held.sub);
      const id = this.text(held.relationshipId);
      if (sub && id && out.length < AgentActChain.DEPTH_MAX) {
        out.push({ sub: sub, relationshipId: id });
      }
    });
    log.debug("Leaving AgentActChain.standIns(). " + out.length);
    return out;
  }

  /**
   * The delegations above one, the nearest first. None for one made by its
   * first delegator, and none where the chain cannot be read whole: a part of
   * it is never answered.
   *
   * @param relationshipId - the relationship the token is issued on
   * @returns their ids
   */
  ancestors(relationshipId: unknown): string[] {
    log.debug("Entering AgentActChain.ancestors().");
    let out: string[] = [];
    try {
      out = this.lineage(this.text(relationshipId)).slice(1)
        .map((row) => this.text(row.id));
    } catch (e) {
      log.debug("Caught in AgentActChain.ancestors(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentActChain.ancestors(). " + out.length);
    return out;
  }

  /**
   * Whether an issued subject is one `priorParties()` is for: not empty, not
   * a client in its subject form, and not an agent (`subjectIsAgent()`). An
   * agent's own token names who delegated to it, and holds no sign-in.
   *
   * @param subject - the issued subject
   * @returns whether it is a person's token
   */
  forPerson(subject: unknown): boolean {
    log.debug("Entering AgentActChain.forPerson().");
    const text = this.text(subject);
    const yes = !!text &&
      text.toLowerCase().indexOf(CLIENT_PREFIX) !== 0 &&
      !this.subjectIsAgent(text);
    log.debug("Leaving AgentActChain.forPerson(). " + yes);
    return yes;
  }

  /**
   * The entry naming the client a person signed in to, off a token of theirs
   * that carries no chain yet (#443): its `client_id`, else its `azp`, in a
   * client's one subject form as an actor (#471, `urn:sts:client:<id>` in
   * RFC 9700 mode, the bare id otherwise), written by `iss`. Null where the
   * token is not one this realm signed and verified, already carries `act`,
   * or names no client: an assertion's `client_id` is another server's word,
   * and an unverified one is the caller's.
   *
   * `OAuth2Server.originalClientAct()` asks this for the first exchange of a
   * person's token, and `priorParties()` for the first agent token.
   *
   * @param subject - the claims of the token issued from
   * @param own - whether this realm signed and verified it, and it is not an
   *   assertion or a ticket
   * @param namespaced - whether RFC 9700 mode is on
   * @param iss - this authorization server's issuer
   * @returns `{ sub, iss }`, or null
   */
  signInClient(subject: unknown, own: boolean, namespaced: boolean,
      iss: string): Act | null {
    log.debug("Entering AgentActChain.signInClient().");
    const claims = this.record(subject);
    if (!own || !claims ||
        (claims.act !== undefined && claims.act !== null)) {
      log.debug("Leaving AgentActChain.signInClient(). Not this realm's, " +
                "or the chain is already there.");
      return null;
    }
    const clientId = this.text(claims.client_id) || this.text(claims.azp);
    if (!clientId) {
      log.debug("Leaving AgentActChain.signInClient(). No client.");
      return null;
    }
    const sub = namespaced ? CLIENT_PREFIX + clientId : clientId;
    log.debug("Leaving AgentActChain.signInClient(). " + clientId);
    return this.entry(sub, this.text(iss), null);
  }

  // ---------------------------------------------------------------------------
  // THE PARTIES BEFORE THE FIRST AGENT (rcbj, 2026-12-30).
  //
  // "That is a critical audit, troubleshooting, and application runtime
  // decision making concept that MUST be preserved (applications, agents, a
  // mix of the two)." The concept is #443's and #471's: a token issued for a
  // person through one or more parties names the current actor outermost
  // and, beneath it, every party the request passed through, back to and
  // including the client the person signed in to, each with `iss`.
  //
  // An agent's token is not the exchange's chain carried down: it is the
  // chain of the delegation it was issued on, read off the register
  // (`onRelationship()`), and that has no place for a client. So where a
  // person signed in to web application W and delegated to agent A, which has
  // a client of its own, A's token named A alone, and W was in `client_id`
  // and `sts_origin_clients` only; the gateway's and every later token
  // likewise. `priorParties()` is what the subject token says came BEFORE
  // the first agent, and `withPriorParties()` nests it beneath the agent
  // chain, every agent path's one rule:
  //
  //   * off a token with no `act`, the client it was issued to
  //     (`signInClient()`);
  //   * off a token whose chain names an agent, what lies beneath the
  //     innermost agent in it: the client this rule put there the first time,
  //     or the applications that acted before any agent did;
  //   * off a token whose chain names no agent, the whole chain;
  //   * and nothing off a token this realm did not sign and verify (#443's
  //     limit), or one issued before this rule, which had none.
  //
  // NOTHING IS ADDED TWICE: where the first of those parties is the innermost
  // actor already, or is a client of that agent (one client, the person
  // signed in to the agent itself), it is left out. And it is history, as
  // every nested entry is: `may_act`, the delegation policy and the register
  // read the outermost actor, which this never touches.
  // ---------------------------------------------------------------------------
  /**
   * What the token a new one is issued from says came before any agent, to
   * nest beneath the agent chain (`withPriorParties()`), or null.
   *
   * @param subject - the claims of the token issued from
   * @param own - whether this realm signed and verified it, and it is not an
   *   assertion or a ticket
   * @param namespaced - whether RFC 9700 mode is on
   * @param iss - this authorization server's issuer, given to a copied entry
   *   that carries none
   * @returns the chain of those parties, or null
   */
  priorParties(subject: unknown, own: boolean, namespaced: boolean,
      iss: string): Act | null {
    log.debug("Entering AgentActChain.priorParties().");
    const claims = this.record(subject);
    if (!own || !claims) {
      log.debug("Leaving AgentActChain.priorParties(). Not this realm's.");
      return null;
    }
    const held = this.record(claims.act);
    if (!held) {
      const first = this.signInClient(claims, own, namespaced, iss);
      log.debug("Leaving AgentActChain.priorParties(). The sign-in client.");
      return first;
    }
    // The entries, outermost first, as far as the bound.
    const entries: Record<string, unknown>[] = [];
    let at: Record<string, unknown> | null = held;
    while (at && entries.length < AgentActChain.DEPTH_MAX) {
      entries.push(at);
      at = this.record(at.act);
    }
    let innermostAgent = -1;
    entries.forEach((one, index) => {
      if (this.subjectIsAgent(this.text(one.sub))) {
        innermostAgent = index;
      }
    });
    const below = entries.slice(innermostAgent + 1);
    const out = below.length ? this.copied(below, this.text(iss)) : null;
    log.debug("Leaving AgentActChain.priorParties(). " + below.length);
    return out;
  }

  /**
   * An agent chain with `prior` nested beneath its innermost entry: a new
   * object, the chain given left as it was. The chain unchanged where there
   * is nothing to nest, where it is not a chain, or where the result would
   * pass the bound; and without the first of `prior` where that party is the
   * innermost actor or one of that agent's clients.
   *
   * @param chain - the `act` an agent path wrote
   * @param prior - `priorParties()`'s answer
   * @returns the `act` to put on the token
   */
  withPriorParties(chain: unknown, prior: Act | null): unknown {
    log.debug("Entering AgentActChain.withPriorParties().");
    const top = this.record(chain);
    if (!top || !prior) {
      log.debug("Leaving AgentActChain.withPriorParties(). Nothing to do.");
      return chain;
    }
    const entries: Record<string, unknown>[] = [];
    let at: Record<string, unknown> | null = top;
    while (at && entries.length <= AgentActChain.DEPTH_MAX) {
      entries.push(at);
      at = this.record(at.act);
    }
    let rest: Act | null = prior;
    const innermost = this.text(entries[entries.length - 1].sub);
    if (this.sameParty(this.text(prior.sub), innermost)) {
      rest = prior.act || null;
    }
    let depth = 0;
    for (let one: Act | null = rest; one; one = one.act || null) {
      depth += 1;
    }
    if (!rest || entries.length + depth > AgentActChain.DEPTH_MAX) {
      log.debug("Leaving AgentActChain.withPriorParties(). Kept.");
      return chain;
    }
    let node: Act = rest;
    for (let i = entries.length - 1; i >= 0; i--) {
      const copy = Object.assign({}, entries[i]) as unknown as Act;
      copy.act = node;
      node = copy;
    }
    log.debug("Leaving AgentActChain.withPriorParties(). " + depth +
              " nested.");
    return node;
  }

  /**
   * Whether a party before the first agent is that agent: the same subject,
   * or a client the agent holds (`Agents.agentForOauthClient()`). A register
   * that cannot say is not the same party, so the entry is kept.
   *
   * @param party - the prior party's subject
   * @param actor - the innermost actor's subject
   * @returns whether they are one party
   */
  private sameParty(party: string, actor: string): boolean {
    log.debug("Entering AgentActChain.sameParty().");
    const a = party.toLowerCase();
    const b = actor.toLowerCase();
    let yes = !!a && a === b;
    if (!yes && a && b.indexOf(URN_PREFIX) === 0) {
      const clientId = a.indexOf(CLIENT_PREFIX) === 0
        ? party.slice(CLIENT_PREFIX.length) : party;
      try {
        const owner = require('../common/agents')
          .agentForOauthClient(clientId);
        yes = !!(owner && owner.ok === true && owner.agentId &&
          String(owner.agentId).toLowerCase() === b);
      } catch (e) {
        log.debug("Caught in AgentActChain.sameParty(): " +
          ((e && (e as Error).message) || e));
        yes = false;
      }
    }
    log.debug("Leaving AgentActChain.sameParty(). " + yes);
    return yes;
  }

  /**
   * Entries copied off a verified chain of this realm's, nested in their
   * order, each without an `iss` given this one (#471's copy rule). Their
   * own nested `act` is not followed: the list is the chain.
   *
   * @param entries - the entries, outermost first
   * @param iss - this issuer
   * @returns the outermost copy
   */
  private copied(entries: Record<string, unknown>[], iss: string): Act {
    log.debug("Entering AgentActChain.copied().");
    let node: Act | null = null;
    for (let i = entries.length - 1; i >= 0; i--) {
      const copy = Object.assign({}, entries[i]) as unknown as Act;
      delete copy.act;
      if (typeof copy.iss !== 'string' || !copy.iss) {
        if (iss) {
          copy.iss = iss;
        }
      }
      if (node) {
        copy.act = node;
      }
      node = copy;
    }
    log.debug("Leaving AgentActChain.copied().");
    return node as Act;
  }

  /**
   * A stored row and every row above it, by id. Nothing is listed. The
   * register refuses a cycle; the bound is what stops a damaged one.
   *
   * @param id - the relationship
   * @returns the rows, or none when one of them cannot be read
   */
  private lineage(id: string): Row[] {
    log.debug("Entering AgentActChain.lineage().");
    let rows: Row[] = [];
    let next = id;
    while (next && rows.length <= AgentActChain.DEPTH_MAX) {
      const got = agentDelegations.read(next);
      if (!got || got.ok !== true) {
        rows = [];
        break;
      }
      rows.push(got.relationship);
      next = this.text(got.relationship.parent);
    }
    const out = rows.length > AgentActChain.DEPTH_MAX ? [] : rows;
    log.debug("Leaving AgentActChain.lineage(). " + out.length);
    return out;
  }

  /**
   * An agent as its urn, whichever way the row spells it.
   *
   * @param value - a stored party
   * @returns the text for the entry
   */
  private shown(value: string): string {
    log.debug("Entering AgentActChain.shown().");
    const identity = this.party(value);
    const agent = 'agent:';
    const out = identity.indexOf(agent) === 0 &&
      UUID.test(identity.slice(agent.length)) ?
      URN_PREFIX + identity.slice(agent.length) : value;
    log.debug("Leaving AgentActChain.shown().");
    return out;
  }

  /**
   * Whether token issuance may walk this subject.
   *
   * The same test the exchange uses. A `urn:uuid:` is an agent only
   * when the register holds that id, so a person's urn is not walked.
   * A DN whose immediate parent is `ou=agents` is an agent without
   * that lookup. The policy being unreadable is not a reason to walk
   * a urn. That DN still is.
   *
   * @param subject - the issued subject
   * @returns true when the walk may run
   */
  private subjectIsAgent(subject: unknown): boolean {
    log.debug("Entering AgentActChain.subjectIsAgent().");
    const text = typeof subject === 'string' ? subject.trim() : '';
    let yes = false;
    if (text) {
      try {
        const policy = require('../common/delegation_policy');
        yes = policy.agentParty(text) === true;
      } catch (e) {
        // The register could not be asked. A person's urn keeps the
        // exchange act. A DN under ou=agents still walks.
        const err = e as { message?: string };
        log.debug("Caught in AgentActChain.subjectIsAgent(): " +
          ((err && err.message) || e));
        yes = this.agentDn(text);
      }
    }
    log.debug("Leaving AgentActChain.subjectIsAgent(). " + yes);
    return yes;
  }

  /**
   * Whether the text is a DN directly under `ou=agents`.
   *
   * A `urn:uuid:` is not one. This is the fallback when the policy
   * cannot be asked, and it does not look the id up.
   *
   * @param text - the issued subject
   * @returns true for that DN
   */
  private agentDn(text: string): boolean {
    log.debug("Entering AgentActChain.agentDn().");
    const party = agentDelegations.AgentDelegations.party(text);
    const yes = !!(party && party.kind === 'agent' &&
      text.toLowerCase().indexOf('urn:uuid:') !== 0);
    log.debug("Leaving AgentActChain.agentDn(). " + yes);
    return yes;
  }

  /**
   * The caller's object, or null when the input is not one.
   *
   * An array is not a call. `presentedAct` is left unread on purpose:
   * a presented chain is not the stored delegation.
   *
   * @param input - the argument
   * @returns the object, or null
   */
  private record(input: unknown): Record<string, unknown> | null {
    log.debug("Entering AgentActChain.record().");
    let out: Record<string, unknown> | null = null;
    if (input && typeof input === 'object' && !Array.isArray(input)) {
      out = input as Record<string, unknown>;
    }
    log.debug("Leaving AgentActChain.record().");
    return out;
  }

  /**
   * A string the caller passed, trimmed, or ''.
   *
   * A number, an object, and a missing field are not strings. That is
   * what keeps an `iss` on a nested request, body, or credential from
   * being the argument.
   *
   * @param value - the field
   * @returns the text, or ''
   */
  private text(value: unknown): string {
    log.debug("Entering AgentActChain.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentActChain.text().");
    return out;
  }

  /**
   * Whether the caller passed a reader. The store is not that reader.
   *
   * `read` and `relationships` are the two names `rowsOf` understands.
   * Absent both, the walk asks the delegate index one hop at a time.
   *
   * @param body - the call
   * @returns true when the caller passed a reader
   */
  private handed(body: Record<string, unknown>): boolean {
    log.debug("Entering AgentActChain.handed().");
    const yes = Object.prototype.hasOwnProperty.call(body, 'read') ||
      Object.prototype.hasOwnProperty.call(body, 'relationships');
    log.debug("Leaving AgentActChain.handed(). " + yes);
    return yes;
  }

  /**
   * The rows the caller handed in.
   *
   * The caller has passed `read` or `relationships`. The store is not
   * listed here. A reader that throws is no live parent. It is not a
   * refusal: this module does not decide issuance.
   *
   * @param body - the call
   * @param subject - the issued subject, passed to a function reader
   * @returns the rows, possibly empty
   */
  private rowsOf(body: Record<string, unknown>, subject: string): Row[] {
    log.debug("Entering AgentActChain.rowsOf().");
    const hasRead = Object.prototype.hasOwnProperty.call(body, 'read');
    const hasRows = Object.prototype.hasOwnProperty.call(body,
      'relationships');
    let source: unknown = undefined;
    if (hasRead) {
      source = body.read;
    } else if (hasRows) {
      source = body.relationships;
    }
    let got: unknown = null;
    let failed = false;
    if (typeof source === 'function') {
      try {
        const reader = source as (who: string) => unknown;
        got = reader(subject);
      } catch (e) {
        // No list, no parent. Issuance is not this module's decision.
        const err = e as { message?: string };
        log.debug("Caught in AgentActChain.rowsOf(): " +
          ((err && err.message) || e));
        failed = true;
      }
    } else if (Array.isArray(source)) {
      got = source;
    } else if (source && typeof source === 'object' &&
        typeof (source as { list?: unknown }).list === 'function') {
      try {
        const reader = source as { list: (who?: string) => unknown };
        got = reader.list(subject);
      } catch (e) {
        // A store that cannot list is the same as an empty list.
        const err = e as { message?: string };
        log.debug("Caught in AgentActChain.rowsOf(): " +
          ((err && err.message) || e));
        failed = true;
      }
    } else if (source !== undefined && source !== null) {
      got = source;
    }
    const rows = failed ? [] : this.rowsFrom(got);
    log.debug("Leaving AgentActChain.rowsOf().");
    return rows;
  }

  /**
   * The relationship objects inside a reader answer.
   *
   * A list, a `{ relationships }` page, a `{ relationship }` hop, and
   * one row are the shapes the delegation module returns. Anything
   * else contributes no row.
   *
   * @param got - the reader answer
   * @returns the rows
   */
  private rowsFrom(got: unknown): Row[] {
    log.debug("Entering AgentActChain.rowsFrom().");
    const list = this.asList(got);
    const out: Row[] = [];
    for (let i = 0; i < list.length; i++) {
      const row = this.asRow(list[i]);
      if (row) {
        out.push(row);
      }
    }
    log.debug("Leaving AgentActChain.rowsFrom().");
    return out;
  }

  /**
   * The array a reader answer holds, or a one-element array for one
   * row.
   *
   * @param got - the reader answer
   * @returns the candidates
   */
  private asList(got: unknown): unknown[] {
    log.debug("Entering AgentActChain.asList().");
    let list: unknown[] = [];
    if (Array.isArray(got)) {
      list = got;
    } else if (got && typeof got === 'object') {
      const body = got as Record<string, unknown>;
      if (Array.isArray(body.relationships)) {
        list = body.relationships;
      } else if (body.relationship &&
          typeof body.relationship === 'object') {
        list = [body.relationship];
      } else {
        list = [got];
      }
    }
    log.debug("Leaving AgentActChain.asList().");
    return list;
  }

  /**
   * One row, unwrapping a `{ relationship }` success.
   *
   * Both parties have to be strings. A history item and a refusal
   * are not rows.
   *
   * @param value - one candidate
   * @returns the row, or null
   */
  private asRow(value: unknown): Row | null {
    log.debug("Entering AgentActChain.asRow().");
    let row: Row | null = null;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      const body = value as Record<string, unknown>;
      const nested = body.relationship;
      let source = body;
      if (nested && typeof nested === 'object' &&
          !Array.isArray(nested)) {
        source = nested as Record<string, unknown>;
      }
      if (typeof source.delegator === 'string' &&
          typeof source.delegate === 'string') {
        row = source as Row;
      }
    }
    log.debug("Leaving AgentActChain.asRow().");
    return row;
  }

  /**
   * The nested `act`, outside actor first, or null when there is no
   * live delegator.
   *
   * The subject is not an entry. Each step asks for a delegator of
   * the party just recorded, so a reversed row does not point the
   * walk at the child. A caller-supplied array is that array on
   * every hop. Null asks the delegate index for the cursor only.
   * A throw there is an empty hop: the walk stops, and actors
   * already recorded stay.
   *
   * @param subject - the issued subject
   * @param iss - the caller's issuer, or ''
   * @param clientId - the client id to drop, or ''
   * @param rows - the caller's relationships, or null for the index
   * @param now - milliseconds
   * @returns the chain, or null
   */
  private chain(subject: string, iss: string, clientId: string,
      rows: Row[] | null, now: number): Act | null {
    log.debug("Entering AgentActChain.chain().");
    let act: Act | null = null;
    if (subject) {
      const actors: string[] = [];
      const seen = new Set<string>();
      seen.add(this.keyOf(subject));
      let cursor = subject;
      let depth = 0;
      while (depth < AgentActChain.DEPTH_MAX) {
        const hop = this.hopRows(cursor, rows);
        if (hop === null) {
          break;
        }
        const parent = this.parentOf(cursor, hop, seen, clientId, now);
        if (!parent) {
          break;
        }
        actors.push(parent);
        seen.add(this.keyOf(parent));
        cursor = parent;
        depth += 1;
      }
      if (actors.length) {
        act = this.nest(actors, iss);
      }
    }
    log.debug("Leaving AgentActChain.chain().");
    return act;
  }

  /**
   * The rows for one hop.
   *
   * A caller-supplied list is that list. Otherwise the delegation
   * index is asked for this delegate only, and the store is not
   * listed. A throw is no hop: null stops the walk. It is not a
   * refusal.
   *
   * @param cursor - the party whose delegators are wanted
   * @param rows - the caller's rows, or null to ask the index
   * @returns the rows, or null when the index threw
   */
  private hopRows(cursor: string, rows: Row[] | null): Row[] | null {
    log.debug("Entering AgentActChain.hopRows().");
    let hop: Row[] | null = rows;
    if (rows === null) {
      try {
        const got = agentDelegations.delegatorsOf(cursor);
        hop = this.rowsFrom(got);
      } catch (e) {
        // A failed hop is not a refusal. Actors already found stay.
        const err = e as { message?: string };
        log.debug("Caught in AgentActChain.hopRows(): " +
          ((err && err.message) || e));
        hop = null;
      }
    }
    log.debug("Leaving AgentActChain.hopRows().");
    return hop;
  }

  /**
   * The first live delegator of `cursor` that is not a client and
   * not already on the chain.
   *
   * Rows whose delegate is somebody else are not this hop. A client
   * delegator is dropped rather than followed.
   *
   * @param cursor - the party whose delegator is wanted
   * @param rows - the relationships
   * @param seen - identities already recorded, including the subject
   * @param clientId - the client id to drop
   * @param now - milliseconds
   * @returns the delegator's stored text, or ''
   */
  private parentOf(cursor: string, rows: Row[], seen: Set<string>,
      clientId: string, now: number): string {
    log.debug("Entering AgentActChain.parentOf().");
    let found = '';
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      if (!this.live(row, now)) {
        continue;
      }
      const delegate = this.text(row.delegate);
      const delegator = this.text(row.delegator);
      if (!delegate || !delegator || !this.same(delegate, cursor)) {
        continue;
      }
      if (this.clientActor(delegator, clientId) ||
          this.same(delegator, cursor)) {
        continue;
      }
      const key = this.keyOf(delegator);
      if (!key || seen.has(key)) {
        continue;
      }
      found = delegator;
      break;
    }
    log.debug("Leaving AgentActChain.parentOf().");
    return found;
  }

  /**
   * Whether the row may be walked.
   *
   * Active, an expiry still ahead, and a notBefore that has arrived.
   * A missing expiry is not live. The row is skipped, not refused.
   *
   * @param row - one relationship
   * @param now - milliseconds
   * @returns true when the hop can be recorded
   */
  private live(row: Row, now: number): boolean {
    log.debug("Entering AgentActChain.live().");
    const status = this.text(row.status);
    const expiry = this.text(row.expiresAt);
    let yes = false;
    if (status === 'active' && this.ahead(expiry, now) &&
        this.started(row, now)) {
      yes = true;
    }
    log.debug("Leaving AgentActChain.live(). " + yes);
    return yes;
  }

  /**
   * Whether `instant` is an ISO time strictly after `now`.
   *
   * Equal to now is not ahead, the same line the delegation store
   * uses for past. Unreadable text is not ahead.
   *
   * @param instant - the stored expiry
   * @param now - milliseconds
   * @returns true when the instant is still ahead
   */
  private ahead(instant: string, now: number): boolean {
    log.debug("Entering AgentActChain.ahead().");
    let yes = false;
    if (ISO.test(instant || '')) {
      const at = Date.parse(instant);
      yes = Number.isFinite(at) && at > now;
    }
    log.debug("Leaving AgentActChain.ahead(). " + yes);
    return yes;
  }

  /**
   * Whether notBefore has arrived. An empty bound has.
   *
   * Unreadable text has not: the row is skipped. A bound still ahead
   * has not.
   *
   * @param row - the relationship
   * @param now - milliseconds
   * @returns true when the row is not waiting
   */
  private started(row: Row, now: number): boolean {
    log.debug("Entering AgentActChain.started().");
    const bound = this.text(row.notBefore);
    let yes = true;
    if (bound) {
      yes = false;
      if (ISO.test(bound)) {
        const at = Date.parse(bound);
        yes = Number.isFinite(at) && at <= now;
      }
    }
    log.debug("Leaving AgentActChain.started(). " + yes);
    return yes;
  }

  /**
   * Whether this delegator is a client id and therefore not an actor.
   *
   * The urn prefix is compared in lower case. Equality with `clientId`
   * is exact after trim. An empty delegator is not an actor either.
   *
   * @param value - the delegator's stored text
   * @param clientId - the caller's client id
   * @returns true when the text must be dropped
   */
  private clientActor(value: string, clientId: string): boolean {
    log.debug("Entering AgentActChain.clientActor().");
    const text = value.trim();
    const lower = text.toLowerCase();
    let yes = false;
    if (!text) {
      yes = true;
    } else if (lower.indexOf(CLIENT_PREFIX) === 0) {
      yes = true;
    } else if (clientId && text === clientId) {
      yes = true;
    }
    log.debug("Leaving AgentActChain.clientActor(). " + yes);
    return yes;
  }

  /**
   * Whether two party texts are the same party.
   *
   * Two agents match across `urn:uuid` and `cn=<uuid>,ou=agents`. A
   * value that is not a party matches only its own trimmed text, so
   * a client id does not collide with an agent.
   *
   * @param left - one text
   * @param right - the other
   * @returns true when they are one party
   */
  private same(left: string, right: string): boolean {
    log.debug("Entering AgentActChain.same().");
    const a = this.party(left);
    const b = this.party(right);
    let yes = false;
    if (a && b) {
      yes = a === b;
    } else if (left.trim() && left.trim() === right.trim()) {
      yes = true;
    }
    log.debug("Leaving AgentActChain.same().");
    return yes;
  }

  /**
   * The identity used to detect a cycle, or the trimmed text when
   * the value is not a directory party.
   *
   * @param value - a subject or a delegator
   * @returns the key
   */
  private keyOf(value: string): string {
    log.debug("Entering AgentActChain.keyOf().");
    const identity = this.party(value);
    const key = identity || value.trim();
    log.debug("Leaving AgentActChain.keyOf().");
    return key;
  }

  /**
   * The delegation store's identity for a party, or ''.
   *
   * A client id, a bare name, and a DN under any other OU are ''.
   * The second RDN decides the kind, and an agent CN that is a UUID
   * is the same agent as `urn:uuid`.
   *
   * @param value - the stored text
   * @returns `kind:identity`, or ''
   */
  private party(value: unknown): string {
    log.debug("Entering AgentActChain.party().");
    const text = this.text(value);
    let identity = '';
    if (text) {
      const lower = text.toLowerCase();
      if (lower.indexOf(URN_PREFIX) === 0) {
        const id = lower.slice(URN_PREFIX.length);
        if (UUID.test(id)) {
          identity = 'agent:' + id;
        }
      } else if (text.indexOf('=') >= 0 && text.indexOf(',') >= 0) {
        identity = this.dnIdentity(text);
      }
    }
    log.debug("Leaving AgentActChain.party().");
    return identity;
  }

  /**
   * The identity of a DN, or '' when the second RDN is not a party.
   *
   * @param dn - the distinguished name
   * @returns the identity, or ''
   */
  private dnIdentity(dn: string): string {
    log.debug("Entering AgentActChain.dnIdentity().");
    const parts = this.rdns(dn);
    let identity = '';
    if (parts.length >= 2) {
      const kind = KINDS[this.rdnKey(parts[1])];
      if (kind) {
        const normalized: string[] = [];
        for (let i = 0; i < parts.length; i++) {
          normalized.push(this.rdnKey(parts[i]));
        }
        identity = kind + ':' + normalized.join(',');
        if (kind === 'agent') {
          const first = this.rdnKey(parts[0]);
          const eq = first.indexOf('=');
          const cn = eq < 0 ? '' : first.slice(eq + 1);
          if (UUID.test(cn)) {
            identity = 'agent:' + cn.toLowerCase();
          }
        }
      }
    }
    log.debug("Leaving AgentActChain.dnIdentity().");
    return identity;
  }

  /**
   * Splits a DN on unescaped commas.
   *
   * @param dn - the distinguished name
   * @returns the RDNs
   */
  private rdns(dn: string): string[] {
    log.debug("Entering AgentActChain.rdns().");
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
    log.debug("Leaving AgentActChain.rdns().");
    return parts;
  }

  /**
   * The type=value form of one RDN, lower case, or ''.
   *
   * @param rdn - one RDN
   * @returns the normalised RDN
   */
  private rdnKey(rdn: string): string {
    log.debug("Entering AgentActChain.rdnKey().");
    const eq = rdn.indexOf('=');
    let key = '';
    if (eq >= 0) {
      const type = rdn.slice(0, eq).trim().toLowerCase();
      const value = rdn.slice(eq + 1).trim().toLowerCase();
      key = type + '=' + value;
    }
    log.debug("Leaving AgentActChain.rdnKey().");
    return key;
  }

  /**
   * Nests `actors` with the first actor outside.
   *
   * The last actor is the innermost prior actor. `iss` is set only
   * when the caller passed one.
   *
   * @param actors - delegators, immediate parent first
   * @param iss - the caller's issuer, or ''
   * @returns the outside entry
   */
  private nest(actors: string[], iss: string): Act {
    log.debug("Entering AgentActChain.nest().");
    const last = actors.length - 1;
    let node = this.entry(actors[last], iss, null);
    for (let i = last - 1; i >= 0; i--) {
      node = this.entry(actors[i], iss, node);
    }
    log.debug("Leaving AgentActChain.nest().");
    return node;
  }

  /**
   * One `{ sub, iss, act? }` entry, the shape `actChainEntry` writes.
   *
   * @param sub - the actor's stored text
   * @param iss - the caller's issuer, or '' to omit it
   * @param inner - the prior actor, or null
   * @returns the entry
   */
  private entry(sub: string, iss: string, inner: Act | null): Act {
    log.debug("Entering AgentActChain.entry().");
    const node: Act = { sub: sub };
    if (iss) {
      node.iss = iss;
    }
    if (inner) {
      node.act = inner;
    }
    log.debug("Leaving AgentActChain.entry().");
    return node;
  }
}

const agentActChain = new AgentActChain();

export = agentActChain;
