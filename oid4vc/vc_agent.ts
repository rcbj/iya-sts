// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: vc_agent.ts
//
// ===========================================================================
// THE AGENT CREDENTIAL AND THE DELEGATION CREDENTIAL (#3028, section 20).
//
// Two credential configurations, `AgentCredential` and `DelegationCredential`,
// both `dc+sd-jwt` with a `vct` of their own: a statement by this realm that an
// agent, or a delegation to one, is in its register. `vc_issuer.ts` builds,
// signs and gives them a status like every other credential; this file decides
// WHO is issued one, WHAT it says, and what one that is presented is worth.
//
// THE EMBEDDED PDP DECIDES (rcbj, 2026-12-23), twice. Who may have one is the
// access-control policy's (`common/agent_administration.ts`): with the
// built-in one the agent, its owner or an administrator, and no operator.
// Whether the agent and its delegation are good NOW is the agent policies'
// (`common/agent_issuance.ts`), the ones every token of an agent is asked of:
// `issue` here, and `use` each time one is presented. This file gathers who
// asks and what the register holds.
//
// For a delegation, the agent is its delegate. The caller is read from the
// access token this realm signed and has not revoked, in every mode. The
// request says WHICH agent (`agent_id`) or delegation (`delegation_id`),
// members this service defines (OpenID4VCI 1.0 section 8.2 allows more), and
// never who asks.
// The agent asks with its OWN token. One it holds for a person is neither the
// person asking nor the agent, and is issued nothing.
//
// WHAT IT GRANTS: NOTHING. It is no token, it is kept off the register of
// credentials that may sign somebody in (`vc_issued.ts`), and whoever is
// shown it is told what was so when it was signed. Presented to this realm,
// the policies are asked again, about its own register; to anybody else its
// status does the same, because the status list reads the register too
// (`standing()`, asked by `VcStatus.statusOf()`). It ends no later than the
// agent or the delegation does.
//
// NO ADOPTED DRAFT SAYS WHAT AN AGENT'S CREDENTIAL HOLDS (looked for
// 2026-12-23), so the type and the claims are this service's own and no
// conformance is claimed beyond that of its other `dc+sd-jwt` credentials.
// Two were read and not used. `draft-ietf-oauth-delegate-sd-jwt-00` is
// adopted, and is about something else: a HOLDER passes a credential on by
// signing a further SD-JWT with its own key, and the chain is the authority,
// where here the register is. `draft-diaconu-agents-authz-info-sharing-01`
// has a profile of an agent's authorization, and is an individual draft.
//
// OFF BY DEFAULT (`oid4vci.agentCredentials`, per realm): neither
// configuration is offered.
// ===========================================================================

import helpers = require('../common/helpers');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import stats = require('../common/admin_stats');
import vcConfigs = require('./vc_configs');

type Json = any;

const AGENT_VCT = 'urn:iya:sts:sd-jwt-vc:agent';
const DELEGATION_VCT = 'urn:iya:sts:sd-jwt-vc:delegation';
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

// One sentence for a caller who may not have it and for a name this realm
// does not hold, so that asking does not tell which.
const NOT_ISSUED = 'This credential is issued to an agent, to its owner or ' +
  'to an administrator, for an agent or a delegation this realm holds.';
const NOT_LIVE = 'The agent or the delegation is not active.';

// What the agent policies are told is asked for, and at which door.
const GRANT = 'agent-credential';
const DOOR = 'oid4vc';
const UNREADABLE = 'The agent register could not be read.';

interface VcAgentDeps {
  log: typeof helpers.log;
  config: { value(key: string): Json };
  errorCodes: typeof errorCodes;
  isRevoked: (jti: string) => Json;
  realmId: () => string;
  accountDisabled: (username: string) => boolean;
  agents: () => Json;
  delegations: () => Json;
  directory: () => Json;
  administration: () => Json;
  issuance: () => Json;
  roles: () => Json;
  adminRbac: () => Json;
}

/**
 * Who asks for one of the two credentials: what an access token this realm
 * verified names. Kept on a deferred issuance, so it holds names and no token.
 */
interface Caller {
  // `delegated`: an agent's client, with a token it holds for somebody.
  kind: 'agent' | 'person' | 'application' | 'delegated';
  // The agent's id, the username, or the client id.
  name: string;
}

/**
 * The agent and delegation credentials: who is issued one, what it says, and
 * what the register says of one that exists.
 */
class VcAgent {
  /** The `vct` of an agent's credential. */
  static readonly AGENT_VCT = AGENT_VCT;

  /** The `vct` of a delegation's credential. */
  static readonly DELEGATION_VCT = DELEGATION_VCT;

  /**
   * @param deps - the modules this one reads, the register's lazily
   */
  constructor(private readonly deps: VcAgentDeps) {
    deps.log.debug("Entering VcAgent.constructor().");
    deps.log.debug("Leaving VcAgent.constructor().");
  }

  /**
   * The dependencies from the real modules. The register, the directory and
   * the rosters are asked for at the call: at load they would close a cycle.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): VcAgentDeps {
    helpers.log.debug("Entering VcAgent.defaultDeps().");
    helpers.log.debug("Leaving VcAgent.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      errorCodes: errorCodes,
      isRevoked: function (jti: string): Json {
        return stats.isRevoked(jti);
      },
      realmId: function (): string {
        return realms.currentId();
      },
      accountDisabled: function (username: string): boolean {
        return require('../common/account_state').isDisabled(username);
      },
      agents: function (): Json {
        return require('../common/agents');
      },
      delegations: function (): Json {
        return require('../common/agent_delegations');
      },
      directory: function (): Json {
        return require('../ldap/ldap_server');
      },
      administration: function (): Json {
        return require('../common/agent_administration');
      },
      issuance: function (): Json {
        return require('../common/agent_issuance');
      },
      roles: function (): Json {
        return require('../common/roles');
      },
      adminRbac: function (): Json {
        return require('../admin-ui/admin_rbac');
      }
    };
  }

  /**
   * Which of the two a `vct` is.
   *
   * @param vct - a credential's type
   * @returns `agent`, `delegation`, or '' for any other
   */
  static kindOfVct(vct: unknown): string {
    helpers.log.debug("Entering VcAgent.kindOfVct().");
    const kind = vct === AGENT_VCT ? 'agent'
      : (vct === DELEGATION_VCT ? 'delegation' : '');
    helpers.log.debug("Leaving VcAgent.kindOfVct(). " + kind);
    return kind;
  }

  /**
   * The `vct` of one of the two kinds.
   *
   * @param kind - `agent` or `delegation`
   * @returns the type
   */
  static vctOf(kind: string): string {
    helpers.log.debug("Entering VcAgent.vctOf(). " + kind);
    helpers.log.debug("Leaving VcAgent.vctOf().");
    return kind === 'agent' ? AGENT_VCT : DELEGATION_VCT;
  }

  /**
   * The claims the issuer metadata names for one of the two, in the shape of
   * OpenID4VCI 1.0's claims description objects.
   *
   * @param kind - `agent` or `delegation`
   * @returns the descriptions
   */
  static metadataClaims(kind: string): Json[] {
    helpers.log.debug("Entering VcAgent.metadataClaims(). " + kind);
    const names = kind === 'agent' ?
      { agent_name: 'Agent name', agent_purpose: 'Purpose',
        agent_owner: 'Owner', agent_sponsor: 'Sponsor' } :
      { delegation_id: 'Delegation', delegator: 'Delegator',
        delegated_scopes: 'Scopes delegated',
        delegated_audiences: 'Audiences delegated' };
    const out = Object.keys(names).map(function (name: string): Json {
      return { path: [name],
               display: [{ name: (names as Json)[name], locale: 'en-US' }] };
    });
    helpers.log.debug("Leaving VcAgent.metadataClaims().");
    return out;
  }

  // The bare id of a `urn:uuid:` or of a UUID, or ''.
  private static uuidOf(value: unknown): string {
    helpers.log.debug("Entering VcAgent.uuidOf().");
    const id = typeof value === 'string' ? value.trim().toLowerCase()
      .replace(/^urn:uuid:/, '') : '';
    helpers.log.debug("Leaving VcAgent.uuidOf().");
    return UUID.test(id) ? id : '';
  }

  // A refusal the credential endpoints answer as credential_request_denied
  // (OpenID4VCI 1.0 section 8.3.1.2), with its code on it.
  private refusal(code: string, sentence: string, why: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering VcAgent.refusal(). " + code);
    const error: Json = new Error(sentence);
    error.code = code;
    error.credentialRequestDenied = true;
    log.info(codes.tag(code) + 'oid4vci: an agent credential was refused: ' +
             why);
    log.debug("Leaving VcAgent.refusal().");
    // error-code: none — the caller's code
    return codes.mark(error, code);
  }

  // -------------------------------------------------------------------------
  // WHO ASKS.
  // -------------------------------------------------------------------------
  /**
   * Who an access token names, or null for nobody: a token this realm did not
   * verify, one it revoked, or one whose parties are two agents.
   *
   * @param presented - what the credential endpoint accepted
   * @returns the caller, or null
   */
  callerOf(presented: Json): Caller | null {
    const { log } = this.deps;
    log.debug("Entering VcAgent.callerOf().");
    const claims = presented && presented.verified === true &&
      presented.claims;
    const sub = claims ? String(claims.sub || '') : '';
    if (!sub || (claims.jti && this.deps.isRevoked(claims.jti))) {
      log.debug("Leaving VcAgent.callerOf(). No verified token.");
      return null;
    }
    let caller: Caller | null = null;
    try {
      const client = String(claims.client_id || claims.azp || '');
      const ownToken = !!client &&
        (sub === client || sub === 'urn:sts:client:' + client);
      const agents = this.deps.agents();
      if (agents.actorIsAgent({ name: '', kind: 'person', sub: sub,
        clientId: client, realm: require('../common/realms').currentId(),
        parties: agents.Agents.partiesOf(claims) })) {
        caller = this.agentOf(claims, ownToken ? '' : sub, client);
      } else if (ownToken) {
        caller = { kind: 'application', name: client };
      } else {
        caller = this.personOf(sub);
      }
    } catch (e) {
      // A register or a directory that cannot be read names nobody.
      log.debug("Caught in VcAgent.callerOf(): " + ((e && e.message) || e));
      caller = null;
    }
    log.debug("Leaving VcAgent.callerOf(). " + (caller && caller.kind));
    return caller;
  }

  // The ONE agent a token's parties are. Its client's credential must be
  // usable now. Two different agents in one token are nobody, and an agent
  // that is only a party of the token is `delegated`.
  private agentOf(claims: Json, sub: string, client: string): Caller | null {
    const { log } = this.deps;
    log.debug("Entering VcAgent.agentOf().");
    const agents = this.deps.agents();
    const ids: string[] = [];
    const add = function (id: string): void {
      if (id && ids.indexOf(id) < 0) {
        ids.push(id);
      }
    };
    add(VcAgent.uuidOf(claims.sts_agent));
    const subject = VcAgent.uuidOf(sub);
    if (subject && this.agentView(subject)) {
      add(subject);
    }
    const held = client ? agents.agentForOauthClient(client)
      : { ok: true, agentId: '' };
    add(VcAgent.uuidOf(held.agentId));
    const usable = held.ok === true && ids.length === 1 &&
      (!client || !agents.oauthClientBlock(client));
    const own = (!sub || subject === ids[0]) && !claims.act &&
      !claims.relationshipId;
    log.debug("Leaving VcAgent.agentOf(). " + usable + ' ' + own);
    return !usable ? null : (own ? { kind: 'agent', name: ids[0] }
      : { kind: 'delegated', name: client || ids[0] });
  }

  // The person a subject is, by entryUUID and never by name.
  private personOf(sub: string): Caller | null {
    const { log } = this.deps;
    log.debug("Entering VcAgent.personOf().");
    const ldap = this.deps.directory();
    const entry = VcAgent.uuidOf(sub) ? ldap.entryByUuid(sub) : null;
    const name = entry && ldap.readPerson(entry.dn)
      ? String(ldap.personNameOf(entry) || '') : '';
    log.debug("Leaving VcAgent.personOf(). " + !!name);
    return name ? { kind: 'person', name: name } : null;
  }

  // Whether the caller administers this realm NOW.
  private administers(caller: Caller): boolean {
    const { log } = this.deps;
    log.debug("Entering VcAgent.administers(). " + caller.kind);
    let yes = false;
    if (caller.kind === 'application') {
      yes = this.deps.roles().rolesOf({ kind: 'application',
        name: caller.name, authenticated: true })
        .indexOf('ADMIN_WRITE') >= 0;
    } else if (caller.kind === 'person') {
      const held = this.deps.adminRbac().rolesOf(caller.name,
        this.deps.realmId());
      yes = !!held && held.write === true && held.open !== true;
    }
    log.debug("Leaving VcAgent.administers(). " + yes);
    return yes;
  }

  /**
   * Asks the access-control policy whether this caller may have a credential
   * about this agent.
   *
   * @param caller - who the access token named
   * @param view - the agent
   * @returns the refusal, with its code, or null
   */
  private barred(caller: Caller, view: Json): Json {
    const { log } = this.deps;
    log.debug("Entering VcAgent.barred(). " + caller.kind);
    const administration = this.deps.administration();
    const id = String(view.id).toLowerCase();
    // The issuer's own scope stands for `owner:read`.
    const standing = (this.administers(caller) ? ['administrator'] : [])
      .concat(caller.kind === 'person' ? ['owner-read'] : []);
    const asker = administration.describe({ name: caller.name,
      kind: caller.kind === 'application' ? 'application' : 'person',
      sub: caller.kind === 'agent' ? 'urn:uuid:' + caller.name : '',
      clientId: caller.kind === 'application' ? caller.name : '',
      realm: require('../common/realms').currentId(),
      delegated: caller.kind === 'delegated',
      standing: standing.length ? standing : ['none'], door: 'oid4vci' });
    const held = administration.objectFacts(asker, 'agent', id);
    const self = caller.kind === 'agent' && caller.name === id;
    const refused = administration.decide({ kind: 'agent-credential', id: id,
      act: 'issue', caller: asker, state: held.state,
      relations: held.relations.concat(self ? ['self'] : []),
      codes: { 'agent': ['STS-AGENT-0675', NOT_ISSUED],
               'needs-write': ['STS-AGENT-0675', NOT_ISSUED] } });
    log.debug("Leaving VcAgent.barred(). " + !!refused);
    return refused;
  }

  // What the agent policies are asked about: the agent, on a delegation or
  // for itself.
  private static asking(agentId: string, delegationId: string): Json {
    helpers.log.debug("Entering VcAgent.asking().");
    helpers.log.debug("Leaving VcAgent.asking().");
    return Object.assign({ agentId: 'urn:uuid:' + agentId, door: DOOR,
      grant: GRANT }, delegationId ? { relationshipId: delegationId } : {});
  }

  // -------------------------------------------------------------------------
  // THE REGISTER.
  // -------------------------------------------------------------------------

  // One agent by its whole id, or null. Throws where it cannot be read.
  private agentView(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering VcAgent.agentView().");
    const found = UUID.test(id) ? this.deps.agents().list({ agent: id })
      : null;
    const view = found && found.kind === 'one' &&
      String(found.agent.id).toLowerCase() === id ? found.agent : null;
    log.debug("Leaving VcAgent.agentView(). " + !!view);
    return view;
  }

  // One delegation and the agent it is to: `{ relationship, agent }`, or
  // null where there is none or its delegate is no agent.
  private delegationView(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering VcAgent.delegationView().");
    const delegations = this.deps.delegations();
    const read = UUID.test(id) ? delegations.read(id) : null;
    const relationship = read && read.ok === true ? read.relationship : null;
    const party = relationship
      ? delegations.AgentDelegations.party(relationship.delegate) : null;
    const agent = party && party.kind === 'agent' ? this.agentView(
      String(party.identity).replace(/^agent:/, '').toLowerCase()) : null;
    log.debug("Leaving VcAgent.delegationView(). " + !!agent);
    return agent ? { relationship: relationship, agent: agent } : null;
  }

  /**
   * What the register says NOW of the agent or the delegation a credential is
   * about: `live`, `held` (not usable now, and may be again) or `ended`.
   * Anything the register cannot say is `held`.
   *
   * @param about - `agent:<id>` or `delegation:<id>`
   * @returns the standing
   */
  standing(about: string): string {
    const { log } = this.deps;
    log.debug("Entering VcAgent.standing().");
    let out = 'held';
    try {
      const cut = String(about).indexOf(':');
      const kind = String(about).slice(0, cut);
      const id = String(about).slice(cut + 1);
      const held = kind === 'delegation' ? this.delegationView(id) : null;
      const agent = kind === 'agent' ? this.agentView(id)
        : held && held.agent;
      const lifecycle = agent ? String(agent.effectiveLifecycle) : '';
      if (!agent || ['revoked', 'terminated', 'expired']
        .indexOf(lifecycle) >= 0 ||
          (held && held.relationship.status === 'revoked')) {
        out = 'ended';
      } else if (['active', 'restricted'].indexOf(lifecycle) >= 0 &&
          (!held || this.deps.delegations().liveById(id).ok === true)) {
        out = 'live';
      }
    } catch (e) {
      log.debug("Caught in VcAgent.standing(): " + ((e && e.message) || e));
      out = 'held';
    }
    log.debug("Leaving VcAgent.standing(). " + out);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE DECISION AND THE CLAIMS.
  // -------------------------------------------------------------------------
  /**
   * What a Credential Request names, for `issue()`: who asks, and which agent
   * or delegation. Holds no token, so a deferred issuance keeps it.
   *
   * @param presented - what the credential endpoint accepted
   * @param body - the Credential Request
   * @returns `{ caller, agentId, delegationId }`
   */
  requestOf(presented: Json, body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering VcAgent.requestOf().");
    log.debug("Leaving VcAgent.requestOf().");
    return { caller: this.callerOf(presented),
             agentId: VcAgent.uuidOf(body && body.agent_id),
             delegationId: VcAgent.uuidOf(body && body.delegation_id) };
  }

  /**
   * Decides one issuance, and says what the credential carries. Asked when
   * the credential is built, so a deferred one is decided again.
   *
   * @param kind - `agent` or `delegation`
   * @param request - what `requestOf()` answered
   * @returns `{ vct, claims, visible, about, notAfterMs }`
   * @throws a refusal carrying its code
   */
  issue(kind: string, request: Json): Json {
    const { log } = this.deps;
    log.debug("Entering VcAgent.issue(). " + kind);
    if (this.deps.config.value('oid4vci.agentCredentials') !== true) {
      log.debug("Leaving VcAgent.issue(). Off.");
      throw this.refusal('STS-AGENT-0675', NOT_ISSUED,
        'oid4vci.agentCredentials is off in this realm.');
    }
    const caller: Caller | null = (request && request.caller) || null;
    if (!caller) {
      log.debug("Leaving VcAgent.issue(). Nobody.");
      throw this.refusal('STS-AGENT-0675', NOT_ISSUED, 'the access token ' +
        'names nobody this realm verified.');
    }
    let held: Json = null;
    let agent: Json = null;
    let barred: Json = null;
    try {
      if (kind === 'delegation') {
        held = this.delegationView(String(request.delegationId || ''));
        agent = held && held.agent;
      } else {
        // An agent that names none asks for its own.
        agent = this.agentView(String(request.agentId ||
          (caller.kind === 'agent' ? caller.name : '')));
      }
      // An account that is switched off has no valid token.
      barred = !agent ? null : (caller.kind === 'person' &&
        this.deps.accountDisabled(caller.name)
        ? this.deps.errorCodes.mark({}, 'STS-AGENT-0675')
        : this.barred(caller, agent));
    } catch (e) {
      log.debug("Caught in VcAgent.issue(): " + ((e && e.message) || e));
      log.debug("Leaving VcAgent.issue(). Unreadable.");
      throw this.refusal('STS-AGENT-0678', UNREADABLE,
        'the register could not be read: ' + ((e && e.message) || e));
    }
    if (!agent || barred) {
      const code = agent ? String(this.deps.errorCodes.codeOf(barred) ||
        'STS-AGENT-0675') : 'STS-AGENT-0676';
      log.debug("Leaving VcAgent.issue(). Refused.");
      // error-code: none — the policy's, or one of the two above
      throw this.refusal(code, NOT_ISSUED, agent ? 'the access-control ' +
        'policy does not let the ' + caller.kind + ' have it.' :
        'the request names no ' + kind + ' this realm holds.');
    }
    const id = String(agent.id).toLowerCase();
    const about = kind + ':' + (held ? String(held.relationship.id)
      .toLowerCase() : id);
    const stopped = this.deps.issuance().mayIssue(VcAgent.asking(id,
      held ? String(held.relationship.id) : ''));
    if (stopped) {
      log.debug("Leaving VcAgent.issue(). Not now.");
      // error-code: none — the agent policies' own
      throw this.refusal(String(this.deps.errorCodes.codeOf(stopped) ||
        'STS-AGENT-0678'), NOT_LIVE, 'the agent policies refuse ' + about +
        ' now.');
    }
    const ends = [agent.expiresAt, held && held.relationship.expiresAt]
      .map(function (one: Json): number {
        return one ? Date.parse(String(one)) : NaN;
      }).filter(Number.isFinite);
    log.debug("Leaving VcAgent.issue().");
    return {
      vct: VcAgent.vctOf(kind),
      about: about,
      claims: held ? this.delegationClaims(held) : this.agentClaims(agent),
      // Which record it is about, which a verifier needs to ask anybody.
      visible: ['delegation_id'],
      notAfterMs: ends.length ? Math.min.apply(null, ends) : 0
    };
  }

  // A party as a credential names it: `urn:uuid:` of its entry, or nothing.
  // A DN shows a stranger where in the directory somebody is.
  private subjectOf(party: unknown): string | undefined {
    const { log } = this.deps;
    log.debug("Entering VcAgent.subjectOf().");
    const text = String(party || '');
    const id = VcAgent.uuidOf(text) || (text.indexOf('=') > 0
      ? VcAgent.uuidOf(this.deps.directory().resourceIdOfDn(text)) : '');
    log.debug("Leaving VcAgent.subjectOf(). " + !!id);
    return id ? 'urn:uuid:' + id : undefined;
  }

  // Drops the members with nothing in them.
  private static filled(claims: Json): Json {
    helpers.log.debug("Entering VcAgent.filled().");
    const out: Json = {};
    Object.keys(claims).forEach(function (name: string): void {
      const value = claims[name];
      if (value && !(Array.isArray(value) && !value.length)) {
        out[name] = value;
      }
    });
    helpers.log.debug("Leaving VcAgent.filled().");
    return out;
  }

  private agentClaims(agent: Json): Json {
    const { log } = this.deps;
    log.debug("Entering VcAgent.agentClaims().");
    log.debug("Leaving VcAgent.agentClaims().");
    return VcAgent.filled({
      sub: 'urn:uuid:' + String(agent.id).toLowerCase(),
      agent_name: agent.displayName,
      agent_purpose: agent.purpose,
      agent_owner: this.subjectOf(agent.owner),
      agent_sponsor: this.subjectOf(agent.sponsor)
    });
  }

  private delegationClaims(held: Json): Json {
    const { log } = this.deps;
    log.debug("Entering VcAgent.delegationClaims().");
    const rel = held.relationship;
    log.debug("Leaving VcAgent.delegationClaims().");
    return VcAgent.filled({
      sub: 'urn:uuid:' + String(held.agent.id).toLowerCase(),
      delegation_id: 'urn:uuid:' + String(rel.id).toLowerCase(),
      delegator: this.subjectOf(rel.delegator),
      delegated_scopes: rel.scopes,
      delegated_audiences: rel.audiences
    });
  }

  // -------------------------------------------------------------------------
  // ONE THAT IS PRESENTED.
  // -------------------------------------------------------------------------
  /**
   * What the register says of a presented credential of one of the two types,
   * whose issuer signature the caller has verified. Nothing in it but which
   * record it names is believed, and a yes grants nothing.
   *
   * @param payload - the issuer-signed claims
   * @returns `{ ok, sentence }`, or null for a credential of another type
   */
  presented(payload: Json): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering VcAgent.presented().");
    const kind = VcAgent.kindOfVct(payload && payload.vct);
    if (!kind) {
      log.debug("Leaving VcAgent.presented(). Another type.");
      return null;
    }
    const sub = VcAgent.uuidOf(payload.sub);
    const id = kind === 'delegation' ? VcAgent.uuidOf(payload.delegation_id)
      : '';
    let code = 'STS-AGENT-0679';
    let live = false;
    if (sub && (id || kind === 'agent')) {
      // The policy compares the delegate with the subject.
      const used = this.deps.issuance().mayUse(VcAgent.asking(sub, id), []);
      live = used.ok === true;
      code = String((used.refused && used.refused.code) || code);
    }
    if (!live) {
      // error-code: none — the policy's, or 0679 for one naming no record
      log.info(codes.tag(code) + 'oid4vp: a presented ' + kind +
               ' credential was refused: its agent may not use it now.');
    }
    log.debug("Leaving VcAgent.presented(). " + live);
    return { ok: live, sentence: live
      ? 'this realm\'s register holds the ' + kind + ' as live. It grants ' +
        'nothing.'
      : 'this realm\'s register holds no ' + kind + ' of that name that is ' +
        'usable now.' };
  }

  /**
   * Which of the two a configuration issues.
   *
   * @param configId - the configuration's id
   * @returns `agent`, `delegation`, or ''
   */
  kindOf(configId: string): string {
    const { log } = this.deps;
    log.debug("Entering VcAgent.kindOf().");
    const kind = vcConfigs.vciAgentKindOf(configId);
    log.debug("Leaving VcAgent.kindOf(). " + kind);
    return kind;
  }
}

export = VcAgent;
