// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: standing_policy.ts
//
// ---------------------------------------------------------------------------
// WHICH ENTRY OF ou=policies DECIDES STANDING APPROVALS (#3028).
//
// The security administrator alone lets a person approve an action that
// repeats, so the entries that decide it are theirs. Every other XACML
// policy is Admin Write's (`common/security_operations.ts`).
//
// AN ENTRY IS ONE BY ITS NAME OR BY WHAT IT SAYS. `agent-approval` covers
// every agent that names no other. Any other entry can permit a repetition
// only through the advice that carries the limits, because
// `common/agent_standing.ts` uses no Permit without it and refuses an entry
// that `decides()` is false of. So an entry an agent names is known by its
// contents, and no agent has to be looked up.
//
// Asked before and after an act, by the management API's gate, by the
// policy store and by the directory's socket.
//
// A STATIC UTILITY CLASS (#50). The templates are required when first asked,
// because the store that asks loads before them.
// ---------------------------------------------------------------------------
import helpers = require('../common/helpers');

const { log } = helpers;

// The entry of a realm for every agent that names no other.
const ENTRY = 'agent-approval';

// In a document that does not parse, the text that both advice ids share.
const MARK = 'agent-repeat-';

type Json = any;

/**
 * Which policies decide standing approvals.
 */
class StandingPolicy {
  static readonly ENTRY = ENTRY;
  static readonly WHY = 'it changes a policy that decides standing approvals';

  // Whether advice with one of some ids is anywhere in a parsed policy.
  private static advises(policy: Json, ids: string[]): boolean {
    log.debug("Entering StandingPolicy.advises().");
    const seen = new Set();
    const left: Json[] = [policy];
    let found = false;
    while (left.length && !found) {
      const node = left.pop();
      if (!node || typeof node !== 'object' || seen.has(node)) {
        continue;
      }
      seen.add(node);
      found = Array.isArray(node.advice) && node.advice.some(
        (one: Json) => !!one && ids.indexOf(String(one.id)) >= 0);
      left.push(...(Array.isArray(node) ? node : Object.values(node)));
    }
    log.debug("Leaving StandingPolicy.advises(). " + found);
    return found;
  }

  /**
   * Whether a parsed policy can decide standing approvals: one Policy, which
   * takes in no other entry, and which says the limits.
   *
   * @param policy - the parsed policy, or null
   * @returns whether it can
   */
  static decides(policy: Json): boolean {
    log.debug("Entering StandingPolicy.decides().");
    const { AGENT_REPEAT_ADVICE } = require('./xacml_templates');
    const yes = !!policy && policy.kind === 'Policy' &&
      StandingPolicy.advises(policy, [AGENT_REPEAT_ADVICE.LIMITS]);
    log.debug("Leaving StandingPolicy.decides(). " + yes);
    return yes;
  }

  /**
   * Whether an entry is the security administrator's to write.
   *
   * @param names - the names it has, or would have
   * @param documents - the documents it holds, or would hold
   * @returns whether it is
   */
  static guards(names: unknown[], documents: unknown[]): boolean {
    log.debug("Entering StandingPolicy.guards().");
    const { AGENT_REPEAT_ADVICE } = require('./xacml_templates');
    const yes = names.some(function (name) {
      return String(name).trim().toLowerCase() === ENTRY;
    }) || documents.some(function (document) {
      const text = String(document || '');
      try {
        return !!text && StandingPolicy.advises(
          require('./xacml_store').parseDocument(text),
          [AGENT_REPEAT_ADVICE.LIMITS, AGENT_REPEAT_ADVICE.ENDS]);
      } catch (e) {
        log.debug("Caught in StandingPolicy.guards(): " +
          ((e && (e as Error).message) || e));
        // It decides nothing while it does not parse.
        return text.indexOf(MARK) >= 0;
      }
    });
    log.debug("Leaving StandingPolicy.guards(). " + yes);
    return yes;
  }
}

/**
 * Which policies decide standing approvals (#3028).
 */
export = StandingPolicy;
