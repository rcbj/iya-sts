// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_delegations.ts — WHAT A PERSON HAS LET AN AGENT DO FOR
// THEM (#3028, section 6).
//
// A person grants, reads, suspends, resumes and revokes their own delegations
// to agents: `/portal/agent-delegations` and
// `/portal/agent-delegations/delegation?id=`, drawn in the browser by
// `web_agent_delegations.ts` from the four operations here.
//
// THE DELEGATOR IS THE TOKEN'S SUBJECT, AND NOTHING IN A BODY NAMES ONE. The
// operation's schema has no field for a delegator, a sponsor or a parent, and
// the request wrapper refuses a field it does not know. The person is the
// delegator and the sponsor. A delegation that is somebody else's is answered
// exactly as one that does not exist.
//
// THE RULES ARE THE REGISTER'S, the same ones the administrator's route
// (`mgmt-api/agent_delegations_api.ts`) goes through: `agents.delegate()` for
// a grant, and `common/agent_delegations.ts` for what the person holds, the
// expiry, the direction and the depth. WHOSE a delegation is, and who may
// resume one, is the access-control policy's (`portal_agent_door.ts`).
//
// WHAT THE FORM OFFERS IS WHAT AN ADMINISTRATOR SET UP (#3028). A person
// picks an agent by its name, and `offerFor()` says what may be passed to it,
// in words: the permissions of the applications its client may ask tokens
// for, as those applications describe them, and the realm's operations, each
// with whether the policy has the person approve it every time. It decides
// nothing. A grant that names no audience has the audiences that offer leads
// to (`audiencesFor()`): nobody at the form knows an address.
//
// A PERSON RESUMES ONLY WHAT THEY SUSPENDED. A delegation an administrator
// suspended, or that was suspended because its agent or its sponsor was, says
// so in its history (`suspendedThrough()`), and an administrator resumes it.
// One suspended before the history said which door is not the person's either.
//
// WHAT IS ASKED EACH TIME is the policy's answer and no rule of this page's.
// A delegation that asks for no approval does not end the asking: the realm's
// policy may want one for an operation, and so may another link of a chain.
// The page of one delegation names the operations that policy asks about.
//
// The history a person reads says whether each change was theirs. It does not
// name the administrator who made one that was not.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import HttpStatus = require('../common/http_status');
import PortalAgentDoor = require('./portal_agent_door');
import PortalProperties = require('./properties');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const PER_PAGE = PortalProperties.PER_PAGE;
const DAY_MS = 24 * 60 * 60 * 1000;

const UNREADABLE_CODE = 'STS-AGENT-0330';
const UNREAD_GROUP_CODE = 'STS-AGENT-0746';
const STORE_CODE = 'STS-AGENT-0181';
const DEPTH_SETTING = 'agents.personDelegationDepth';

const NEEDS = 'Choose at least one thing that the agent may do. A scope ' +
  'that no application of this realm defines needs an audience as well.';
const NOT_AGENT = 'Name the agent by the id its owner gave you.';
const TOO_MANY = 'You have as many agent delegations as you may have at ' +
  'once. Revoke one first.';
const STORE = 'The delegation could not be stored.';

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

// Live ones first, then what can come back, then what is over.
const ORDER: Record<string, number> = {
  active: 0, suspended: 1, expired: 2, revoked: 3
};

interface DelegationDeps {
  log: { debug(message: string): void; error(message: string): void };
  delegations: () => Json;
  agents: () => Json;
  authority: () => Json;
  applications: () => Json;
  operations: () => Json;
  directory: () => Json;
  setting: (key: string) => Json;
  question: () => Json;
  verdicts: () => Json;
  errorCodes: { codeOf(target: object): string; tag(code: string): string };
}

interface Me {
  dn: string;
  identity: string;
  username: string;
}

/**
 * The signed-in person's delegations to agents (#3028).
 */
class PortalAgentDelegations {
  /**
   * Builds the module over the registers it asks.
   *
   * @param deps - the registers, the directory, the codes and the logger
   */
  constructor(private readonly deps: DelegationDeps) {
    deps.log.debug("Entering PortalAgentDelegations.constructor().");
    deps.log.debug("Leaving PortalAgentDelegations.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes. Each register is
   * required when it is first asked.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): DelegationDeps {
    helpers.log.debug("Entering PortalAgentDelegations.defaultDeps().");
    helpers.log.debug("Leaving PortalAgentDelegations.defaultDeps().");
    return {
      log: helpers.log,
      delegations: (): Json => require('../common/agent_delegations'),
      agents: (): Json => require('../common/agents'),
      authority: (): Json => require('../common/delegator_authority'),
      applications: (): Json => require('../common/applications'),
      operations: (): Json => require('../common/agent_operations'),
      directory: (): Json => require('../ldap/ldap_server'),
      setting: (key: string): Json => require('../common/config').value(key),
      question: (): Json => require('../common/agent_question'),
      verdicts: (): Json => require('../xacml/agent_verdicts'),
      errorCodes: require('../common/error_codes')
    };
  }

  /**
   * The signed-in person as the register names a delegator, or null. The
   * directory answers the DN: an entry that is not an enabled person's, or
   * that cannot be read, is nobody.
   *
   * @param caller - the gate's caller
   * @returns the person, or null
   */
  private me(caller: AccountCaller | null): Me | null {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.me().");
    const username = String((caller && caller.username) || '');
    let out: Me | null = null;
    try {
      const found = username ?
        this.deps.directory().groupsOfUser(username) : null;
      const dn = String((found && found.dn) || '');
      const party = this.deps.delegations().AgentDelegations.party(dn);
      // The directory names a DN for anybody, so the entry is asked whether
      // it stands.
      if (party && party.kind === 'person' &&
          this.deps.authority().holding(party, [], []).stands === true) {
        out = { dn: dn, identity: party.identity, username: username };
      }
    } catch (e) {
      // Nobody, so every operation below refuses.
      log.debug("Caught in PortalAgentDelegations.me(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving PortalAgentDelegations.me(). " + !!out);
    return out;
  }

  /**
   * A list field without its blanks and repeats.
   *
   * @param value - the body's list, or nothing
   * @returns the words, in order, once each
   */
  private words(value: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.words().");
    const out: string[] = [];
    (Array.isArray(value) ? value : []).forEach(function (one: unknown) {
      const word = String(one).trim();
      if (word && out.indexOf(word) < 0) {
        out.push(word);
      }
    });
    log.debug("Leaving PortalAgentDelegations.words(). " + out.length);
    return out;
  }

  /**
   * The agent a text names: its id, with or without `urn:uuid:`.
   *
   * @param value - what was typed
   * @returns the urn, or ''
   */
  private agentUrn(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.agentUrn().");
    const id = String(value || '').trim().toLowerCase()
      .replace(/^urn:uuid:/, '');
    const out = UUID.test(id) ? 'urn:uuid:' + id : '';
    log.debug("Leaving PortalAgentDelegations.agentUrn(). " + !!out);
    return out;
  }

  /**
   * The name an agent is registered under, or ''.
   *
   * @param party - the agent, as the row stores it
   * @returns the name
   */
  private nameOf(party: string): string {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.nameOf().");
    let out = '';
    try {
      const read = this.deps.delegations().AgentDelegations.party(party);
      const id = read && read.kind === 'agent' ?
        String(read.identity).slice('agent:'.length) : '';
      const found = id ? this.deps.agents().list({ agent: id }) : null;
      out = String((found && found.agent && (found.agent.displayName ||
        found.agent.purpose)) || '');
    } catch (e) {
      // The row is drawn by the agent's id.
      log.debug("Caught in PortalAgentDelegations.nameOf(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving PortalAgentDelegations.nameOf().");
    return out;
  }

  /**
   * A row's status as it stands now: a stored one that is past its expiry
   * is expired.
   *
   * @param row - the relationship
   * @returns active, suspended, expired or revoked
   */
  private statusOf(row: Json): string {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.statusOf().");
    const past = this.deps.delegations().AgentDelegations.past(
      String(row.expiresAt || ''), Date.now());
    log.debug("Leaving PortalAgentDelegations.statusOf().");
    return row.status !== 'revoked' && past ? 'expired' : row.status;
  }

  /**
   * How many agents in a row a grant would allow, and the most the realm
   * lets a person allow. Left out, it is the agent alone, and one more when
   * the person names agents it may be passed to.
   *
   * @param body - the checked body
   * @returns `{ asked, limit }`
   */
  private depthOf(body: Json): { asked: number, limit: number } {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.depthOf().");
    const asked = body.depth === undefined ?
      (this.words(body.delegates).length ? 2 : 1) : Number(body.depth);
    const limit = Number(this.deps.setting(DEPTH_SETTING));
    log.debug("Leaving PortalAgentDelegations.depthOf(). " + asked);
    return { asked: asked, limit: limit };
  }

  /**
   * What a delegation's scopes and audiences are to a person: what the
   * applications of the realm say of them, or the value where none does.
   *
   * @param row - the relationship
   * @returns `{ allows, places }`, each value once
   */
  private inWords(row: Json): { allows: string[], places: string[] } {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.inWords().");
    const applications = this.deps.applications();
    const once = (list: string[]): string[] =>
      list.filter((one, at) => list.indexOf(one) === at);
    const out = {
      allows: once((row.scopes || []).map(function (scope: string): string {
        const known = applications.forPermission(scope);
        return known ? String(known.description || known.name) : scope;
      })),
      places: once((row.audiences || []).map(function (one: string) {
        const known = applications.forAudience(one);
        return known ? String(known.name || known.identifier) : one;
      }))
    };
    log.debug("Leaving PortalAgentDelegations.inWords().");
    return out;
  }

  /**
   * One row as the page draws it.
   *
   * @param row - the relationship
   * @returns the fields
   */
  private shown(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.shown().");
    const status = this.statusOf(row);
    const said = this.inWords(row);
    const out = {
      id: row.id,
      allows: said.allows,
      places: said.places,
      agent: row.delegate,
      agentName: this.nameOf(row.delegate),
      status: status,
      scopes: row.scopes,
      audiences: row.audiences,
      resources: row.resources,
      operations: row.operations,
      delegates: row.delegates,
      delegateNames: (row.delegates || []).map((one: string): string =>
        this.nameOf(one) || one),
      depth: row.depth,
      approval: row.approval,
      backupApproverGroup: row.backupApproverGroup || '',
      operationClasses: row.operationClasses || [],
      unattended: row.unattended === true,
      expiresAt: row.expiresAt,
      notBefore: row.notBefore || '',
      mayResume: status === 'suspended' &&
        this.deps.delegations().suspendedThrough(row) === 'portal',
      history: (row.history || []).map(function (one: Json): Json {
        return { at: one.at, act: one.act, from: one.from, to: one.to,
                 yours: one.through === 'portal' };
      })
    };
    log.debug("Leaving PortalAgentDelegations.shown().");
    return out;
  }

  /**
   * The agents a person can pick by name: the active ones they own, stand in
   * for or operate, and those they delegated to.
   *
   * @param me - the person
   * @param rows - their delegations
   * @returns `{ id, name, purpose }` of each, by name
   */
  private pickable(me: Me, rows: Json[]): Json[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.pickable().");
    const register = this.deps.agents();
    const found = new Map<string, Json>();
    register.stewardedBy([PortalAgentDelegations.keyOf(me.dn)])
      .forEach(function (held: Json) {
        found.set(held.identifier, held);
      });
    rows.map((row) => String(row.delegate).replace(/^urn:uuid:/, ''))
      .filter((id, at, all) => UUID.test(id) && all.indexOf(id) === at &&
        !found.has(id)).slice(0, PortalProperties.DELEGATIONS_MAX)
      .forEach(function (id) {
        const held = register.one(id);
        if (held) {
          found.set(id, held);
        }
      });
    const out = Array.from(found.values()).filter((held) =>
      held.lifecycle === 'active').map(PortalAgentDelegations.named)
      .sort((a, b) => a.name.localeCompare(b.name));
    log.debug("Leaving PortalAgentDelegations.pickable(). " + out.length);
    return out;
  }

  // An agent as a person is shown it.
  private static named(held: Json): Json {
    helpers.log.debug("Entering PortalAgentDelegations.named().");
    helpers.log.debug("Leaving PortalAgentDelegations.named().");
    return { id: 'urn:uuid:' + held.identifier,
             name: String(held.displayName || held.purpose ||
               held.identifier),
             purpose: String(held.purpose || '') };
  }

  // A DN as the register compares it.
  private static keyOf(dn: string): string {
    helpers.log.debug("Entering PortalAgentDelegations.keyOf().");
    helpers.log.debug("Leaving PortalAgentDelegations.keyOf().");
    return require('../common/agent_governance').keyOf(dn);
  }

  /**
   * Whether an agent's own application names an application as its gateway
   * (`oauthAgentGateway`), by one of the names the token endpoint matches
   * it by: a client_id, its `urn:sts:client:` form, or the identifier.
   *
   * @param fields - the agent's application's attributes
   * @param entry - the application named in `appAllowedToDelegateTo`
   * @returns whether it is the agent's gateway
   */
  private static isGatewayOf(fields: Json, entry: Json): boolean {
    helpers.log.debug("Entering PortalAgentDelegations.isGatewayOf().");
    const list = (value: unknown): string[] =>
      ([] as unknown[]).concat(value || []).map((one) => String(one).trim())
        .filter(Boolean);
    const clients = list((entry.fields || {}).oauthClientId);
    const names = clients.concat(clients.map((one) => 'urn:sts:client:' +
      one), list(entry.identifier));
    const out = list(fields.oauthAgentGateway).some((one) =>
      names.indexOf(one) >= 0);
    helpers.log.debug("Leaving PortalAgentDelegations.isGatewayOf(). " +
      out);
    return out;
  }

  /**
   * The applications an agent's client may act towards, the agents among
   * them, and what that client may ask for.
   *
   * An application whose client another agent holds is that agent, acting
   * for this one in turn, and is no place a token is used. THE ONE
   * EXCEPTION IS THE AGENT'S GATEWAY (#3028, rcbj 2026-12-30): a gateway is
   * always an application, and may also be registered as an agent. Where
   * this agent's application names it in `oauthAgentGateway`, it is both:
   * the agent it works through, and the place its token for the gateway is
   * for, with the gateway's permissions. Any other application whose client
   * an agent holds is still only an agent.
   *
   * @param agent - the agent's urn
   * @returns the applications; the agents whose client one of the others is,
   *   which act for this one in turn; and the scopes, none of them when the
   *   client lists none, which limits nothing
   */
  private reachOf(agent: string): { targets: Json[], agents: Json[],
                                    scopes: string[] } {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.reachOf().");
    const applications = this.deps.applications();
    const name = String(this.deps.agents().clientOf(agent) || '');
    const client = name ? applications.forClientId(name) ||
      applications.get(name) : null;
    const fields = (client && client.fields) || {};
    const list = (value: unknown): string[] =>
      ([] as unknown[]).concat(value || []).map(String).filter(Boolean);
    const targets: Json[] = [];
    const between: Json[] = [];
    const register = this.deps.agents();
    list(fields.appAllowedToDelegateTo).forEach(function (one) {
      const entry = applications.get(one) || applications.forClientId(one) ||
        applications.forAudience(one);
      if (entry && !targets.some((had) =>
        had.identifier === entry.identifier)) {
        const other = register.one(register.holderOfClient(String(
          [].concat((entry.fields || {}).oauthClientId || [])[0] ||
          entry.identifier)));
        if (!other) {
          targets.push(entry);
        } else if (other.lifecycle === 'active' &&
                   'urn:uuid:' + other.identifier !== agent) {
          between.push(PortalAgentDelegations.named(other));
          if (PortalAgentDelegations.isGatewayOf(fields, entry)) {
            targets.push(entry);
          }
        }
      }
    });
    log.debug("Leaving PortalAgentDelegations.reachOf(). " + targets.length);
    return { targets: targets, agents: between,
             scopes: list(fields.oauthDelegatedPermission)
               .concat(list(fields.oauthAllowedScope)) };
  }

  /**
   * What the person can let one agent do, from what is configured.
   *
   * One permission that several applications define under one name is one
   * choice: a request passes through each of them.
   *
   * @param me - the person
   * @param agent - the agent's urn
   * @param backup - the group they last named to be asked in their place
   * @returns the offer, or null when no active agent has that id
   */
  private offerFor(me: Me, agent: string, backup: string): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.offerFor().");
    const held = agent ? this.deps.agents()
      .one(agent.replace(/^urn:uuid:/, '')) : null;
    if (!held || held.lifecycle !== 'active') {
      log.debug("Leaving PortalAgentDelegations.offerFor(). No agent.");
      return null;
    }
    const applications = this.deps.applications();
    const reach = this.reachOf(agent);
    const asks = (id: string): boolean => !reach.scopes.length ||
      reach.scopes.indexOf(id) >= 0;
    const permissions = new Map<string, Json>();
    const through: string[] = [];
    reach.targets.forEach(function (entry: Json) {
      const name = String(entry.name || entry.identifier);
      const defined: Json[] = applications.permissionsOf(entry);
      if (!defined.length) {
        through.push(name);
      }
      defined.filter((one) => !!one.id && asks(one.id))
        .forEach(function (one) {
          const row = permissions.get(one.name) || { name: one.name,
            description: '', scopes: [], at: [], descriptions: [] };
          row.description = row.description || String(one.description || '');
          row.scopes.push(one.id);
          row.at.push(name);
          if (!row.descriptions.length) {
            row.descriptions = applications.scopeDescriptions('', one.id,
              applications.forPermission(one.id));
          }
          permissions.set(one.name, row);
        });
    });
    const rows = Array.from(permissions.values());
    const party = this.deps.delegations().AgentDelegations.party(me.dn);
    const may: string[] = this.deps.authority().holding(party,
      [].concat(...rows.map((row) => row.scopes)), []).scopes;
    rows.forEach(function (row) {
      row.held = row.scopes.every((one: string) => may.indexOf(one) >= 0);
    });
    const out = {
      agent: agent,
      name: String(held.displayName || held.purpose || held.identifier),
      purpose: String(held.purpose || ''),
      sponsored: PortalAgentDelegations.keyOf(held.sponsor) ===
        PortalAgentDelegations.keyOf(me.dn),
      permissions: rows,
      through: through,
      agents: reach.agents,
      operations: this.offeredOperations(me, agent, rows,
        reach.targets),
      groups: this.groupsOf(me),
      backupGroup: backup
    };
    log.debug("Leaving PortalAgentDelegations.offerFor(). " + rows.length);
    return out;
  }

  /**
   * The realm's operations as the form offers them. What the realm forbids
   * every agent is not among them.
   *
   * @param me - the person
   * @param agent - the agent's urn
   * @param permissions - the permissions offered
   * @param targets - the applications they are at
   * @returns `{ name, class, asks }` of each. `asks` is null where what the
   *   policy says could not be learned
   */
  private offeredOperations(me: Me, agent: string, permissions: Json[],
                            targets: Json[]): Json[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.offeredOperations().");
    const lists = this.deps.operations();
    const realm = lists.ofRealm();
    const never = realm.forbidden.operations.map((one: string) =>
      one.toLowerCase());
    // THE CLASSES OF THIS AGENT'S HOSTS OVER THE REALM'S (#3584), through
    // the one resolver: an operation one of them classes is offered too,
    // with the strictest class any of them gives it. UNREAD, NONE IS
    // OFFERED (#3589): the realm's table would show an operation a host
    // classes as more as less than it is, so the form offers nothing it
    // cannot class, and the decision refuses what it cannot read anyway.
    const classes: Json[] | null = this.deps.question().classesFor(
      { agentId: agent });
    if (!classes) {
      log.debug("Leaving PortalAgentDelegations.offeredOperations(). " +
        "Unread.");
      return [];
    }
    const rank = lists.CLASSES as string[];
    const strictest = new Map<string, Json>();
    classes.filter((one: Json) => lists.isBase(one.from) &&
      rank.indexOf(one.of) >= 0 &&
      never.indexOf(one.operation.toLowerCase()) < 0).forEach((one: Json) => {
      const key = one.operation.toLowerCase();
      const held = strictest.get(key);
      if (!held || rank.indexOf(one.of) > rank.indexOf(held.class)) {
        strictest.set(key, { name: held ? held.name : one.operation,
                             class: one.of, asks: null });
      }
    });
    const rows: Json[] = Array.from(strictest.values());
    const audiences = PortalAgentDelegations.audiencesOf(targets);
    if (rows.length && audiences.length) {
      const names = rows.map((one) => one.name);
      try {
        const about = this.deps.question().gather({ agentId: agent,
          door: 'portal', rows: [{ id: 'proposed', status: 'active',
            delegator: me.dn, delegate: agent, sponsor: me.dn,
            scopes: [].concat(...permissions.map((one) => one.scopes)),
            audiences: audiences, resources: audiences, operations: names,
            delegates: [], depth: 1, approval: 'none', operationClasses: [],
            expiresAt: new Date(Date.now() + DAY_MS).toISOString() }] });
        if (about.ok === true) {
          const each = this.deps.verdicts().approvedEachTime(about,
            names.map((one) => ({ operation: one, resource: audiences[0] })))
            .map((one: Json) => String(one.operation));
          rows.forEach(function (row) {
            row.asks = each.indexOf(row.name) >= 0;
          });
        }
      } catch (e) {
        // The form then says that the person may be asked.
        log.debug("Caught in PortalAgentDelegations.offeredOperations(): " +
          ((e && (e as Error).message) || e));
      }
    }
    log.debug("Leaving PortalAgentDelegations.offeredOperations(). " +
      rows.length);
    return rows;
  }

  // The groups a person is in, who could be asked in their place.
  private groupsOf(me: Me): { cn: string, dn: string }[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.groupsOf().");
    const found = this.deps.directory().groupsOfUser(me.username);
    const out = ((found && found.groups) || []).map(function (one: Json) {
      return { cn: String(one.cn || one.dn), dn: String(one.dn) };
    }).filter((one: Json) => this.deps.delegations().AgentDelegations
      .mayBackUp(one.dn)).slice(0, PER_PAGE);
    log.debug("Leaving PortalAgentDelegations.groupsOf(). " + out.length);
    return out;
  }

  // The group the newest delegation that names one has: what the form starts
  // with, so that it is chosen once. It is a choice the person made before,
  // and never one that is made for them.
  private lastGroup(rows: Json[]): string {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.lastGroup().");
    const named = rows.filter((row) => !!row.backupApproverGroup &&
      this.deps.delegations().AgentDelegations
        .mayBackUp(row.backupApproverGroup))
      .sort((a, b) => String((b.history[0] || {}).at || '')
        .localeCompare(String((a.history[0] || {}).at || '')));
    log.debug("Leaving PortalAgentDelegations.lastGroup().");
    return named.length ? String(named[0].backupApproverGroup) : '';
  }

  // The first address each application answers to in a token.
  private static audiencesOf(entries: Json[]): string[] {
    helpers.log.debug("Entering PortalAgentDelegations.audiencesOf().");
    const out = entries.map((entry) => String([].concat(
      (entry.fields || {}).oauthAudience || [])[0] || ''))
      .filter((one, at, all) => !!one && all.indexOf(one) === at);
    helpers.log.debug("Leaving PortalAgentDelegations.audiencesOf().");
    return out;
  }

  /**
   * Where a grant that names no audience may be used: at the applications
   * that define its scopes, and at those the agent's client passes through,
   * which define none.
   *
   * @param agent - the agent's urn
   * @param scopes - the scopes granted
   * @returns the audiences
   */
  private audiencesFor(agent: string, scopes: string[]): string[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.audiencesFor().");
    const applications = this.deps.applications();
    const entries = scopes.map((one) => applications.forPermission(one))
      .filter(Boolean).map((one: Json) => one.application);
    const out = entries.length ? PortalAgentDelegations.audiencesOf(
      entries.concat(this.reachOf(agent).targets.filter((entry: Json) =>
        !applications.permissionsOf(entry).length))) : [];
    log.debug("Leaving PortalAgentDelegations.audiencesFor(). " +
      out.length);
    return out;
  }

  /**
   * One page of the person's delegations, and what the form offers.
   *
   * @param me - the person
   * @param query - `page`, and `agent`, the one picked
   * @returns `{ ok: true, view }`, or the register's refusal
   */
  private listFor(me: Me, query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.listFor().");
    const read = this.deps.delegations().delegatesOf(me.dn);
    if (!read || read.ok !== true) {
      log.debug("Leaving PortalAgentDelegations.listFor(). Unreadable.");
      return read;
    }
    const rows = (read.relationships as Json[]).map((row) =>
      ({ row: row, rank: ORDER[this.statusOf(row)] || 0,
         at: String((row.history[0] || {}).at || '') }));
    rows.sort(function (a, b) {
      return a.rank - b.rank || b.at.localeCompare(a.at);
    });
    const pages = Math.max(1, Math.ceil(rows.length / PER_PAGE));
    const asked = Math.floor(Number(query && query.page));
    const at = Math.min(pages, asked >= 1 ? asked : 1);
    const view = {
      kind: 'delegations',
      rows: rows.slice((at - 1) * PER_PAGE, at * PER_PAGE)
        .map((one) => this.shown(one.row)),
      depthLimit: Number(this.deps.setting(DEPTH_SETTING)),
      agents: this.pickable(me, read.relationships),
      offer: this.offerFor(me, this.agentUrn(query && query.agent),
        this.lastGroup(read.relationships)),
      paging: { page: at, pages: pages, per: PER_PAGE, total: rows.length }
    };
    log.debug("Leaving PortalAgentDelegations.listFor(). " + rows.length);
    return { ok: true, view: view };
  }

  /**
   * The person's own delegation, or null for one that is missing or
   * somebody else's.
   *
   * @param me - the person
   * @param id - the relationship id
   * @returns the relationship, or null
   */
  private mine(me: Me, id: string): Json | null {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.mine().");
    const engine = this.deps.delegations();
    const read = id ? engine.read(id) : null;
    const row = read && read.ok === true ? read.relationship : null;
    const from = row ? engine.AgentDelegations.party(row.delegator) : null;
    const yes = !!from && from.identity === me.identity;
    log.debug("Leaving PortalAgentDelegations.mine(). " + yes);
    return yes ? row : null;
  }

  /**
   * The operations of a live delegation the realm's policy has a person
   * approve each time, whatever the delegation says. Empty is no promise: a
   * delegation may list no operations, and what the policy says may not be
   * known now.
   *
   * @param row - the person's relationship
   * @returns the operations, of the first page of them
   */
  private approvedEachTime(row: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.approvedEachTime().");
    const resource = String([].concat(row.resources || [],
                                      row.audiences || [])[0] || '');
    const operations: string[] = (row.operations || []).slice(0, PER_PAGE);
    let out: string[] = [];
    if (this.statusOf(row) === 'active' && resource && operations.length) {
      try {
        out = this.deps.verdicts().approvedEachTime(
          this.deps.question().gather({ agentId: row.delegate,
            relationshipId: row.id, door: 'portal' }),
          operations.map((one) => ({ operation: one, resource: resource })))
          .map((one: Json) => String(one.operation));
      } catch (e) {
        // The page then says only what may ask.
        log.debug("Caught in PortalAgentDelegations.approvedEachTime(): " +
          ((e && (e as Error).message) || e));
      }
    }
    log.debug("Leaving PortalAgentDelegations.approvedEachTime(). " +
      out.length);
    return out;
  }

  /**
   * One delegation and what its agent passed on, at most a page of it.
   *
   * @param row - the person's relationship
   * @returns the view
   */
  private oneFor(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.oneFor().");
    const engine = this.deps.delegations();
    const onward: Json[] = [];
    const queue: string[] = [row.id];
    const seen = new Set<string>(queue);
    while (queue.length && onward.length <= PER_PAGE) {
      const under = engine.childrenOf(queue.shift());
      ((under && under.relationships) || []).forEach(function (one: Json) {
        if (!seen.has(one.id)) {
          seen.add(one.id);
          queue.push(one.id);
          onward.push(one);
        }
      });
    }
    const view = {
      kind: 'delegation',
      delegation: this.shown(row),
      approvedEachTime: this.approvedEachTime(row),
      onward: onward.slice(0, PER_PAGE).map((one) =>
        Object.assign(this.shown(one), {
          by: one.delegator, byName: this.nameOf(one.delegator),
          mayResume: false })),
      onwardMore: onward.length > PER_PAGE
    };
    log.debug("Leaving PortalAgentDelegations.oneFor().");
    return view;
  }

  /**
   * The answer to a register's refusal: its own code and sentence.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param result - the refusal
   * @returns the answer
   */
  private refused(ctx: AccountContext, res: Json, result: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.refused().");
    const code = this.deps.errorCodes.codeOf(result || {}) || STORE_CODE;
    const status = [STORE_CODE, UNREADABLE_CODE, UNREAD_GROUP_CODE]
      .indexOf(code) >= 0 ?
      HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST;
    log.debug("Leaving PortalAgentDelegations.refused().");
    // error-code: none — the register's own code, read off the refusal
    return ctx.refuse(res, status, code,
      (result && result.errors) || [STORE]);
  }

  /**
   * Grants one delegation from the signed-in person.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param me - the person
   * @param body - the checked body
   * @returns the answer
   */
  private grant(ctx: AccountContext, res: Json, me: Me,
                body: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.grant().");
    const agent = this.agentUrn(body.agent);
    const onward = this.words(body.delegates)
      .map((one) => this.agentUrn(one));
    if (!agent || onward.indexOf('') >= 0) {
      log.debug("Leaving PortalAgentDelegations.grant(). Not an agent.");
      return ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-AGENT-0414',
        NOT_AGENT);
    }
    const scopes = this.words(body.scopes);
    const named = this.words(body.audiences);
    const audiences = named.length ? named
      : this.audiencesFor(agent, scopes);
    if (!scopes.length || !audiences.length) {
      log.debug("Leaving PortalAgentDelegations.grant(). Names nothing.");
      return ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-AGENT-0412',
        NEEDS);
    }
    const held = this.deps.delegations().delegatesOf(me.dn);
    if (!held || held.ok !== true) {
      log.debug("Leaving PortalAgentDelegations.grant(). Unreadable.");
      return this.refused(ctx, res, held);
    }
    const live = held.relationships.filter((row: Json) =>
      ORDER[this.statusOf(row)] <= ORDER.suspended);
    if (live.length >= PortalProperties.DELEGATIONS_MAX) {
      log.debug("Leaving PortalAgentDelegations.grant(). Too many.");
      return ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-AGENT-0415',
        TOO_MANY);
    }
    const resources = this.words(body.resources);
    const result = this.deps.agents().delegate({
      delegator: me.dn,
      delegate: agent,
      sponsor: me.dn,
      scopes: scopes,
      audiences: audiences,
      // An RFC 8707 `resource` is compared with this list. Left empty, the
      // audiences are the resources.
      resources: resources.length ? resources : audiences,
      operations: this.words(body.operations),
      delegates: onward,
      depth: this.depthOf(body).asked,
      approval: body.approval || 'none',
      backupApproverGroup: String(body.backupApproverGroup || '').trim(),
      operationClasses: this.words(body.operationClasses),
      unattended: body.unattended === true,
      expiresAt: new Date(Date.now() + body.expiresInDays * DAY_MS)
        .toISOString()
    }, { actor: me.username, through: 'portal' });
    if (!result || result.ok !== true) {
      log.debug("Leaving PortalAgentDelegations.grant(). Refused.");
      return this.refused(ctx, res, result);
    }
    log.debug("Leaving PortalAgentDelegations.grant().");
    // To the list, and away from the agent the form was for.
    return ctx.json(res, 200, {
      ok: true as const,
      id: String(result.relationship.id),
      message: ctx.translatorFor(me.username)
        .text('portalAgents.delegation.granted'),
      go: ctx.PORTAL + '/agent-delegations'
    });
  }

  /**
   * Whether the relationship's sponsor still stands. A sponsor who left
   * while the person had it suspended made no change to the row.
   *
   * @param row - the relationship
   * @returns whether the sponsor is an enabled entry of this realm
   */
  private sponsored(row: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.sponsored().");
    const party = this.deps.delegations().AgentDelegations
      .party(row.sponsor);
    const yes = !!party &&
      this.deps.authority().holding(party, [], []).stands === true;
    log.debug("Leaving PortalAgentDelegations.sponsored(). " + yes);
    return yes;
  }

  /**
   * Suspends, resumes or revokes one of the person's delegations.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param me - the person
   * @param row - their delegation
   * @param body - `{ id, action }`
   * @returns the answer
   */
  private act(ctx: AccountContext, res: Json, me: Me, row: Json,
              body: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.act().");
    const engine = this.deps.delegations();
    const by = { actor: me.username, through: 'portal' };
    const said = ctx.translatorFor(me.username);
    let result: Json = null;
    let message = '';
    if (body.action === 'suspend') {
      result = engine.suspend(row.id, by);
      message = said.text('portalAgents.delegation.suspended');
    } else if (body.action === 'revoke') {
      result = engine.revoke(row.id, by);
      message = said.text('portalAgents.delegation.revoked');
    } else {
      result = this.deps.agents().resumeDelegation(row.id, by);
      message = said.text('portalAgents.delegation.resumed');
    }
    if (!result || result.ok !== true) {
      log.debug("Leaving PortalAgentDelegations.act(). Refused.");
      return this.refused(ctx, res, result);
    }
    log.debug("Leaving PortalAgentDelegations.act().");
    return ctx.json(res, 200, { ok: true, message: message,
      view: this.oneFor(result.relationship) });
  }

  /**
   * What the policy is told of one delegation: that it is the person's, and
   * what a resume depends on.
   *
   * @param row - the person's relationship, or null
   * @param act - the act
   * @returns `{ id, relations, state }`
   */
  private facts(row: Json | null, act: string): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentDelegations.facts().");
    const state: string[] = row ? [String(row.status)] : [];
    if (row && act === 'resume') {
      if (this.deps.delegations().suspendedThrough(row) === 'portal') {
        state.push('suspended-in-portal');
      }
      if (this.sponsored(row)) {
        state.push('sponsor-stands');
      }
    }
    log.debug("Leaving PortalAgentDelegations.facts(). " + state.join(' '));
    return { id: row ? row.id : '', relations: row ? ['delegator'] : [],
      state: state };
  }

  /**
   * Runs one operation as the signed-in person, when the policy permits it.
   * A register that throws is a refusal.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the gate's caller
   * @param act - `list`, `grant`, `read`, `suspend`, `resume` or `revoke`
   * @param id - the delegation, or '' for an act on none
   * @param run - the operation, on the person's own delegation when one is
   *   named
   * @param more - further facts for the policy
   * @returns the answer
   */
  private asPerson(ctx: AccountContext, res: Json,
                   caller: AccountCaller | null, act: string, id: unknown,
                   run: (me: Me, row: Json) => unknown,
                   more?: Json): unknown {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PortalAgentDelegations.asPerson(). " + act);
    try {
      const who = PortalAgentDoor.who(caller);
      const me = this.me(caller);
      const row = me ? this.mine(me, String(id || '').trim()) : null;
      if (!me && who.kind === 'person') {
        // An entry that is not an enabled person's delegates nothing.
        who.kind = 'nobody';
      }
      const yes = PortalAgentDoor.admit(ctx, res, Object.assign({
        kind: 'agent-delegation', act: act, caller: who
      }, this.facts(row, act), more));
      const out = yes ? run(me as Me, row) : undefined;
      log.debug("Leaving PortalAgentDelegations.asPerson().");
      return out;
    } catch (e) {
      log.error(errorCodes.tag('STS-AGENT-0181') +
        'delegations: a portal operation threw: ' +
        ((e && (e as Error).message) || e));
      log.debug("Leaving PortalAgentDelegations.asPerson(). Threw.");
      return ctx.refuse(res, HttpStatus.SERVICE_UNAVAILABLE,
        'STS-AGENT-0181', STORE);
    }
  }

  /**
   * The operations, for `account-api/account_api.ts`.
   *
   * @param ctx - the account API's helpers
   * @returns the operations
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering PortalAgentDelegations.accountOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + '/agent-delegations',
        operationId: 'getOwnAgentDelegations', tag: 'Agent delegations',
        access: 'person', mirrors: 'GET ' + ctx.PORTAL + '/agent-delegations',
        query: ModelZod.query('account', 'getOwnAgentDelegations'),
        handler: function (_req, res, caller, input): unknown {
          return self.asPerson(ctx, res, caller, 'list', '',
            function (me): unknown {
            const listed = self.listFor(me, input.query);
            return listed && listed.ok === true ?
              ctx.json(res, 200, listed.view) :
              self.refused(ctx, res, listed);
          });
        } },
      { method: 'POST', path: ctx.BASE + '/agent-delegations',
        operationId: 'grantOwnAgentDelegation', tag: 'Agent delegations',
        access: 'person', recentAuth: true, recentAuthRefused: true,
        mirrors: 'POST ' + ctx.PORTAL + '/agent-delegations',
        body: ModelZod.body('account', 'grantOwnAgentDelegation'),
        handler: function (_req, res, caller, input): unknown {
          return self.asPerson(ctx, res, caller, 'grant', '',
            function (me): unknown {
            return self.grant(ctx, res, me, input.body);
          }, { depth: self.depthOf(input.body) });
        } },
      { method: 'GET', path: ctx.BASE + '/agent-delegations/groups',
        operationId: 'findAgentApproverGroups', tag: 'Agent delegations',
        access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-delegations/groups',
        query: ModelZod.query('account', 'findAgentApproverGroups'),
        handler: function (req, res, caller, input): unknown {
          return self.asPerson(ctx, res, caller, 'list', '',
            function (): unknown {
            return require('./portal_delegate').lookUp(ctx, req, res, caller,
              input.query, { action: 'agent.groups.search',
                find: (typed: string): Json => Object.assign({ ok: true },
                  require('../ldap/ldap_server').groupCandidates(typed,
                    self.deps.delegations().AgentDelegations.mayBackUp)),
                bucket: 'portal-agent-groups', looking: 'a group',
                page: 'the portal\'s agent pages',
                failed: 'portalAgents.groups.failed' });
          });
        } },
      { method: 'GET', path: ctx.BASE + '/agent-delegations/delegation',
        operationId: 'getOwnAgentDelegation', tag: 'Agent delegations',
        access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-delegations/delegation',
        query: ModelZod.query('account', 'getOwnAgentDelegation'),
        handler: function (_req, res, caller, input): unknown {
          const id = String((input && input.query &&
            input.query.id) || '').trim();
          if (!id) {
            // The page before a delegation is named, as the list is asked.
            return self.asPerson(ctx, res, caller, 'list', '',
              function (): unknown {
              return ctx.json(res, HttpStatus.OK, { kind: 'delegation',
                delegation: null, approvedEachTime: [], onward: [],
                onwardMore: false });
            });
          }
          return self.asPerson(ctx, res, caller, 'read', id,
            function (_me, row): unknown {
            return ctx.json(res, HttpStatus.OK, self.oneFor(row));
          });
        } },
      { method: 'POST', path: ctx.BASE + '/agent-delegations/delegation',
        operationId: 'actOnOwnAgentDelegation', tag: 'Agent delegations',
        access: 'person',
        mirrors: 'POST ' + ctx.PORTAL + '/agent-delegations/delegation',
        body: ModelZod.body('account', 'actOnOwnAgentDelegation'),
        recentAuthRefused: true,
        // A resume lets the agent act again; a suspension or a revocation is
        // never waited for.
        recentAuthFor: function (body): boolean {
          return String((body || {}).action || '') === 'resume';
        },
        handler: function (_req, res, caller, input): unknown {
          return self.asPerson(ctx, res, caller, String(input.body.action),
            input.body.id, function (me, row): unknown {
            return self.act(ctx, res, me, row, input.body);
          });
        } }
    ];
    log.debug("Leaving PortalAgentDelegations.accountOperations().");
    return rows;
  }
}

const slot = new InstanceSlot<PortalAgentDelegations>(
  'portal/portal_agent_delegations',
  () => new PortalAgentDelegations(PortalAgentDelegations.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The signed-in person's delegations to agents (#3028).
 * @namespace
 */
export = {
  PortalAgentDelegations: PortalAgentDelegations,
  installInstance: (instance: PortalAgentDelegations): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
