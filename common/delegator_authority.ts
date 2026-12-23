// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: delegator_authority.ts
//
// ---------------------------------------------------------------------------
// WHAT A DELEGATOR HOLDS NOW (#3028, section 6).
//
// A delegation passes on authority its delegator has, and this is where that
// is read: when the relationship is written and again at every use, so a role
// taken off a person stops what they delegated. `heldScopes` in a request
// used to be the only answer, which let the caller say what it held.
//
// WHERE EACH KIND'S AUTHORITY IS RECORDED:
//
//   * A PERSON: the realm's roles, for a permission that needs one
//     (`role_permissions.ts`, the token endpoint's own question). A
//     permission an application defines without a role gate, and an OpenID
//     Connect scope, are anybody's to consent to, so an enabled person holds
//     them. One of this service's own protected scopes that no role
//     authorizes is a client's declaration and never a person's. A scope
//     nobody defines is held only where the mode grants undeclared scopes.
//   * AN APPLICATION: what its client may be issued (`scope_policy.ts`),
//     less what its roles do not authorize.
//   * A GROUP: nothing. A group grants nothing by being a group, and no
//     record says what one holds, so a scope from a group is refused.
//   * AN AGENT is not asked about here. It holds what was delegated to it,
//     which `agent_delegations.ts` reads off the chain.
//
// AN OPERATION is a constraint and has no record of its own, unless it is
// spelled as a permission that a role or a declaration guards. Then it is
// asked as a scope is.
//
// IT FAILS CLOSED. A delegator that is not in this realm's directory, is
// disabled, or cannot be read stands for nothing. Nothing is cached and
// nothing is audited: the caller refuses, and its refusal is the record.
//
// A LIBRARY (rule 3). It registers nothing and requires what it asks when
// it is asked, because those modules reach the directory.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import AgentDelegationIndex = require('./agent_delegation_index');

type Json = any;

interface Party {
  kind: string;
  text: string;
  identity: string;
}

interface Holding {
  // Whether the delegator exists, is enabled, and could be read.
  stands: boolean;
  scopes: string[];
  operations: string[];
}

interface AuthorityDeps {
  log: typeof helpers.log;
  load(name: string): Json;
}

/**
 * Reads what a delegator holds from this service's own records (#3028).
 */
class DelegatorAuthority {
  /**
   * @param deps - the logger, and a loader of the modules that answer
   */
  constructor(private readonly deps: AuthorityDeps) {
    deps.log.debug("Entering DelegatorAuthority.constructor().");
    deps.log.debug("Leaving DelegatorAuthority.constructor().");
  }

  /**
   * @returns the real modules, required when first asked
   */
  static defaultDeps(): AuthorityDeps {
    helpers.log.debug("Entering DelegatorAuthority.defaultDeps().");
    const modules: Record<string, () => Json> = {
      credentials: () => require('./credentials'),
      account_state: () => require('./account_state'),
      applications: () => require('./applications'),
      role_permissions: () => require('./role_permissions'),
      scope_policy: () => require('./scope_policy'),
      mode: () => require('./mode')
    };
    helpers.log.debug("Leaving DelegatorAuthority.defaultDeps().");
    return {
      log: helpers.log,
      load: (name: string): Json => modules[name]()
    };
  }

  /**
   * Which of these the delegator holds now, in the ambient realm.
   *
   * @param party - the delegator: a person, a group or an application
   * @param scopes - the scopes to pass on
   * @param operations - the operations to pass on
   * @returns whether the delegator stands, and what of each list it holds
   */
  holding(party: Party, scopes: string[], operations: string[]): Holding {
    const { log } = this.deps;
    log.debug("Entering DelegatorAuthority.holding(). " + party.kind);
    const none: Holding = { stands: false, scopes: [], operations: [] };
    try {
      const facts = this.factsOf(party);
      if (!facts) {
        log.debug("Leaving DelegatorAuthority.holding(). Nobody.");
        return none;
      }
      const holds = this.judgeOf(party, facts);
      const guarded = operations.filter((one) => this.isGuarded(one));
      const out = {
        stands: true,
        scopes: holds(scopes),
        operations: operations.filter(function (one) {
          return guarded.indexOf(one) < 0 || holds([one]).length === 1;
        })
      };
      log.debug("Leaving DelegatorAuthority.holding(). " +
        out.scopes.length + " scope(s).");
      return out;
    } catch (e) {
      // What it holds could not be read, so it holds nothing.
      log.debug("Caught in DelegatorAuthority.holding(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving DelegatorAuthority.holding(). Unreadable.");
      return none;
    }
  }

  // The delegator's own entry, or null for one that is missing, disabled,
  // unreadable, or only found under another name than the one written.
  private factsOf(party: Party): Json | null {
    const { log, load } = this.deps;
    log.debug("Entering DelegatorAuthority.factsOf().");
    const facts = load('credentials').delegationFactsFor(party.text);
    const found = facts && facts.found ?
      AgentDelegationIndex.party(facts.dn) : null;
    let ok = !!found && found.identity === party.identity;
    if (ok && party.kind === 'person') {
      ok = facts.person === true && !!facts.username &&
        load('account_state').disabledState(facts.username) === 'enabled';
    }
    log.debug("Leaving DelegatorAuthority.factsOf(). " + ok);
    return ok ? facts : null;
  }

  // The question for this kind of delegator, as a filter over scopes.
  private judgeOf(party: Party, facts: Json):
      (scopes: string[]) => string[] {
    const { log } = this.deps;
    log.debug("Entering DelegatorAuthority.judgeOf().");
    let judge = function (_scopes: string[]): string[] {
      return [];
    };
    if (party.kind === 'person') {
      judge = (scopes) => this.heldByPerson(String(facts.username), scopes);
    } else if (party.kind === 'application') {
      judge = (scopes) => this.heldByApplication(
        String(this.deps.load('credentials').delegationStore(
          'delegationApplicationAt', [facts.dn]) || ''), scopes);
    }
    log.debug("Leaving DelegatorAuthority.judgeOf().");
    return judge;
  }

  // The scopes a role authorizes now. No audit row: nothing was issued.
  private authorized(scopes: string[], kind: string,
      name: string): string[] {
    const { log, load } = this.deps;
    log.debug("Entering DelegatorAuthority.authorized().");
    const narrowed = load('role_permissions').narrowScope(scopes.join(' '),
      { kind: kind, name: name, authenticated: true },
      { clientId: kind === 'application' ? name : '', record: false });
    const kept = String(narrowed.scope || '').split(/\s+/);
    log.debug("Leaving DelegatorAuthority.authorized().");
    return scopes.filter(function (one) {
      return kept.indexOf(one) >= 0;
    });
  }

  // A permission a role gates or a client has to declare.
  private isGuarded(value: string): boolean {
    const { log, load } = this.deps;
    log.debug("Entering DelegatorAuthority.isGuarded().");
    // Asked of the registry itself first: `isGated()` reads a registry that
    // cannot be read as "not gated", and a throw here is a refusal.
    load('applications').roleGatingFor(value);
    const yes = load('role_permissions').isGated(value) ||
      load('scope_policy').isProtected(value);
    log.debug("Leaving DelegatorAuthority.isGuarded(). " + yes);
    return yes;
  }

  private heldByPerson(username: string, scopes: string[]): string[] {
    const { log, load } = this.deps;
    log.debug("Entering DelegatorAuthority.heldByPerson().");
    const roles = load('role_permissions');
    const policy = load('scope_policy');
    const undeclared = load('mode').grantsUndeclaredScopes() === true;
    const open = scopes.filter((one) => {
      if (this.isGuarded(one)) {
        return roles.isGated(one);
      }
      return policy.OIDC_SCOPES.indexOf(one) >= 0 || undeclared ||
        !!load('applications').forPermission(one);
    });
    const out = open.length ? this.authorized(open, 'user', username) : [];
    log.debug("Leaving DelegatorAuthority.heldByPerson(). " + out.length);
    return out;
  }

  private heldByApplication(identifier: string, scopes: string[]): string[] {
    const { log, load } = this.deps;
    log.debug("Entering DelegatorAuthority.heldByApplication().");
    const record = identifier ? load('applications').get(identifier) : null;
    if (!record || !scopes.length) {
      log.debug("Leaving DelegatorAuthority.heldByApplication(). None.");
      return [];
    }
    const fields = record.fields || {};
    const clientId = String([].concat(fields.oauthClientId || [])[0] ||
      identifier);
    // Read for its throw, as above.
    scopes.forEach((one) => this.isGuarded(one));
    const kept = load('scope_policy').judge(scopes.join(' '), clientId).kept;
    const issuable = scopes.filter(function (one) {
      return kept.indexOf(one) >= 0;
    });
    const out = issuable.length ?
      this.authorized(issuable, 'application', clientId) : [];
    log.debug("Leaving DelegatorAuthority.heldByApplication(). " +
      out.length);
    return out;
  }
}

const authority = new DelegatorAuthority(DelegatorAuthority.defaultDeps());

export = {
  DelegatorAuthority: DelegatorAuthority,
  holding: authority.holding.bind(authority) as
    DelegatorAuthority['holding']
};
