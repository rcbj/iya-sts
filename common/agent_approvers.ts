// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approvers.ts
//
// ---------------------------------------------------------------------------
// WHO IS ASKED TO APPROVE AN AGENT'S TRANSACTION (#3028, section 12).
//
// rcbj's rule of 2026-12-23, and every fact is read from the register and
// the directory, never from the request:
//
//   1. The person who made the delegation. When its delegator is a group,
//      an application or an agent, the person the chain begins with, and
//      otherwise the sponsor, when that is a person.
//   2. When that person is not available, every member with an address of
//      the backup approver group of the delegation the chain begins with.
//      Whoever made that delegation named it, and one that was passed on
//      names none. No other group is asked: a sponsor is one person (section
//      23), and an operator, or a delegator that is a group, has no right to
//      approve by being one.
//   3. Neither: nobody is asked, and the transaction is refused.
//
// AN AGENT IS NEVER ONE. Only an entry under `ou=users` is a person here.
//
// THE NUMBER ASKED IS BOUNDED (`ASK_CAP`), and so is what is read to find
// them (`READ_CAP`). Who was asked is written on the request, so a member
// past the bound was not asked and cannot answer.
//
// A library (rule 3). It registers no route and keeps nothing.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');

type Json = any;

const { log } = helpers;

/** Whom one relationship's transactions are put to. */
interface Approvers {
  /** The first approver's username, or ''. */
  person: string;
  /** The DN of the group that is asked after them, or ''. */
  group: string;
}

/**
 * Finds the people an agent's transaction is put to (#3028).
 */
class AgentApprovers {
  /** The most members of a group that are asked. */
  static readonly ASK_CAP = 100;

  /** The most members of a group that are read to find them. */
  static readonly READ_CAP = 1000;

  /** The most links of a chain that are read. The register's own bound. */
  static readonly CHAIN_MAX = 64;

  /**
   * The first approver and the group behind them.
   *
   * @param relationshipId - the relationship the agent acts on
   * @returns the two names, each '' when there is none; it throws where the
   *   directory cannot be read
   */
  static of(relationshipId: string): Approvers {
    log.debug("Entering AgentApprovers.of().");
    const chain = AgentApprovers.chain(relationshipId);
    const out: Approvers = { person: '', group: '' };
    if (chain.length) {
      const own = chain[0];
      const first = chain[chain.length - 1];
      const inOrder = [own.delegator, first.delegator, own.sponsor,
                       first.sponsor];
      inOrder.forEach(function (name: Json): void {
        out.person = out.person || AgentApprovers.personOf(name);
      });
      out.group = AgentApprovers.groupOf(first.backupApproverGroup);
    }
    log.debug("Leaving AgentApprovers.of(). " + !!out.person + " " +
              !!out.group);
    return out;
  }

  /**
   * The agents of a chain, in the order they came to act: the first acts for
   * whoever delegated, and each one after it was given the work by the one
   * before. The last is the delegate of the relationship itself. It is read
   * from the register, whether the chain has ended or not, so it says who
   * asked and never that they may.
   *
   * @param relationshipId - the relationship the last agent acts on
   * @returns their URNs, or [] when the chain cannot be read
   */
  static agents(relationshipId: string): string[] {
    log.debug("Entering AgentApprovers.agents().");
    const delegations = require('./agent_delegations');
    const out = AgentApprovers.chain(relationshipId, true).reverse().map(
      function (row: Json): string {
        const named = delegations.AgentDelegations.party(row.delegate);
        return named ? named.text : String(row.delegate);
      });
    log.debug("Leaving AgentApprovers.agents(). " + out.length);
    return out;
  }

  /**
   * The name an agent is registered under.
   *
   * @param agentId - the agent
   * @returns the name, or '' when it has none or cannot be read
   */
  static nameOf(agentId: string): string {
    log.debug("Entering AgentApprovers.nameOf().");
    let out = '';
    try {
      const found = require('./agents').list({
        agent: String(agentId).replace(/^urn:uuid:/i, '') });
      out = String((found && found.agent && found.agent.displayName) || '');
    } catch (e) {
      // Whoever draws it has the id.
      log.debug("Caught in AgentApprovers.nameOf(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentApprovers.nameOf().");
    return out;
  }

  /**
   * The person a live chain begins with: the delegator of its first link,
   * when that is a person (#3585). A sponsor is not the principal. They are
   * named by their subject, read off the entry the register names and never
   * looked up by what they are called.
   *
   * @param relationshipId - the relationship the last agent acts on
   * @returns their subject, or '' when the chain is not live or begins
   *   with no person; it throws where the directory cannot be read
   */
  static principalOf(relationshipId: string): string {
    log.debug("Entering AgentApprovers.principalOf().");
    const chain = AgentApprovers.chain(relationshipId);
    const first = chain.length ? chain[chain.length - 1] : null;
    const named = first ? require('./agent_delegations').AgentDelegations
      .party(first.delegator) : null;
    const out = named && named.kind === 'person'
      ? AgentApprovers.subjectOf(named.text) : '';
    log.debug("Leaving AgentApprovers.principalOf(). " + !!out);
    return out;
  }

  /**
   * A person by what does not change with their name: the subject of the
   * entry a name is of now.
   *
   * @param person - a username, a DN or a subject
   * @returns the subject (`urn:uuid:...`), or '' when it names nobody; it
   *   throws where the directory cannot be read
   */
  static subjectOf(person: string): string {
    log.debug("Entering AgentApprovers.subjectOf().");
    const found = person ? require('./agents').person(person) : null;
    const out = found && found.kind === 'person'
      ? String(found.subject || '').toLowerCase() : '';
    log.debug("Leaving AgentApprovers.subjectOf(). " + !!out);
    return out;
  }

  /**
   * The links from this relationship up to the one the chain begins with.
   *
   * @param relationshipId - the relationship the agent acts on
   * @param ended - whether one that has ended is read as well
   * @returns the relationships, or [] when any link cannot be read
   */
  private static chain(relationshipId: string, ended?: boolean): Json[] {
    log.debug("Entering AgentApprovers.chain().");
    const delegations = require('./agent_delegations');
    const live = ended ? delegations.read(relationshipId)
      : delegations.liveById(relationshipId);
    const out: Json[] = [];
    let row = live && live.ok === true ? live.relationship : null;
    while (row && out.length < AgentApprovers.CHAIN_MAX) {
      out.push(row);
      if (!row.parent) {
        log.debug("Leaving AgentApprovers.chain(). " + out.length);
        return out;
      }
      const above = delegations.read(row.parent);
      row = above && above.ok === true ? above.relationship : null;
    }
    log.debug("Leaving AgentApprovers.chain(). It has no beginning.");
    return [];
  }

  // The username of a person the register names, or ''. The directory's own
  // entry has to be the one named. It throws where that cannot be read.
  private static personOf(name: Json): string {
    log.debug("Entering AgentApprovers.personOf().");
    const party = require('./agent_delegations').AgentDelegations.party;
    const named = party(name);
    let out = '';
    if (named && named.kind === 'person') {
      const facts = require('./credentials').delegationFactsFor(named.text);
      if (!facts) {
        // Nobody can say that there is no such person.
        log.debug("Leaving AgentApprovers.personOf(). Unreadable.");
        throw new Error('the directory could not be read');
      }
      const found = facts.found && facts.person === true
        ? party(facts.dn) : null;
      out = found && found.identity === named.identity
        ? String(facts.username || '') : '';
    }
    log.debug("Leaving AgentApprovers.personOf(). " + !!out);
    return out;
  }

  // The DN of a group the register names, or ''.
  private static groupOf(name: Json): string {
    log.debug("Entering AgentApprovers.groupOf().");
    const named = require('./agent_delegations').AgentDelegations
      .party(name);
    const entry = named && named.kind === 'group'
      ? require('../ldap/ldap_server').readGroupEntry(named.text) : null;
    log.debug("Leaving AgentApprovers.groupOf(). " + !!entry);
    return entry ? String(entry.dn) : '';
  }

  /**
   * Whether a person can answer now: they have an entry and their account
   * is enabled.
   *
   * @param username - the person
   * @returns true when they can; it throws where that cannot be read, so
   *   that nobody is asked in their place
   */
  static available(username: string): boolean {
    log.debug("Entering AgentApprovers.available().");
    const facts = username
      ? require('./credentials').delegationFactsFor(username)
      : { found: false };
    const there = !!facts && facts.found === true && facts.person === true;
    const state = there
      ? require('./account_state').disabledState(username) : '';
    if (!facts || state === 'unknown') {
      log.debug("Leaving AgentApprovers.available(). Unreadable.");
      throw new Error('whether a person can answer could not be read');
    }
    const yes = there && state === 'enabled';
    log.debug("Leaving AgentApprovers.available(). " + yes);
    return yes;
  }

  /**
   * Whether a person is a member of a group now.
   *
   * @param username - the person
   * @param group - the group's DN
   * @returns true when the directory says so
   */
  static memberOf(username: string, group: string): boolean {
    log.debug("Entering AgentApprovers.memberOf().");
    const ownership = require('./ownership');
    const yes = !!group && ownership.identityOf(username).keys
      .indexOf(ownership.dnKey(group)) >= 0;
    log.debug("Leaving AgentApprovers.memberOf(). " + yes);
    return yes;
  }

  /**
   * The members of a group who are asked: available, and with an address.
   *
   * @param group - the group's DN
   * @returns a promise of the usernames, at most `ASK_CAP`
   */
  static async members(group: string): Promise<string[]> {
    log.debug("Entering AgentApprovers.members().");
    const ldap = require('../ldap/ldap_server');
    const mail = require('./mail');
    const out: string[] = [];
    let after = '';
    let done = !group;
    for (let read = 0; !done && read < AgentApprovers.READ_CAP &&
         out.length < AgentApprovers.ASK_CAP;
         read += AgentApprovers.ASK_CAP) {
      const page = await ldap.groupMembersAfterAsync(group, after,
        AgentApprovers.ASK_CAP);
      page.rows.forEach(function (row: Json): void {
        const who = mail.recipient(row.id);
        if (out.length < AgentApprovers.ASK_CAP && who && who.address &&
            AgentApprovers.available(row.id)) {
          out.push(String(row.id));
        }
      });
      after = page.next;
      done = page.done === true;
    }
    log.debug("Leaving AgentApprovers.members(). " + out.length);
    return out;
  }
}

export = AgentApprovers;
