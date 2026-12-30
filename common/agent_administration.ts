// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_administration.ts
//
// ---------------------------------------------------------------------------
// MAY THIS CALLER DO THIS TO THIS AGENT (#3028).
//
// The one gatherer and the one place that asks. Every operation on an agent,
// a host, a hold, a delegation, a session, a workload-evidence link and an
// approval, at `/admin-api` and at `/account-api`, comes here with who is
// calling and what they are to the object. The embedded PDP decides, by the
// rules of `xacml/agent_admin_rules.ts` in the access-control policy.
//
// NOTHING HERE PERMITS OR REFUSES ON AUTHORITY. A fact is gathered, or it is
// said to be unreadable; the policy says what either is worth.
//
// ONLY A PERMIT PERMITS. The access gate answers "allowed" when the policy is
// switched off, and in development when it cannot be read. Here both are
// refusals, in every mode, with one exception so that nobody is locked out:
// an administrator may still place a hold, suspend and revoke. Reading is the
// management API's own gate's, which stays as it was.
//
// `self` IS A RELATION A DOOR ADDS: the caller is the agent the question is
// about, by its own credential and not as a party of somebody's token. The
// credential issuer sends it (`oid4vc/vc_agent.ts`).
//
// NO ERROR CODE IS IN THE POLICY. The rule that denied gives a word, and
// `REFUSALS` below turns it into the code and the sentence.
//
// No route, and no state.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import realms = require('./realms');
import accessGate = require('./access_gate');
import CallerIdentity = require('./caller_identity');

type Json = any;

const { log } = helpers;

/** Who asks, as the policy is told it. */
interface Caller {
  // Why they may ask at all. See `agent_admin_rules.ts`.
  standing: string[];
  // person, person-elsewhere, application, agent, delegated, nobody or
  // unreadable.
  kind: string;
  // Of an unreadable one: the realm of their token is not known, so asking
  // again changes nothing. Without it a register did not answer.
  unknown?: boolean;
  // The name they have in `realm`, for an audit row and a sentence. Whoever
  // needs them as a person of this realm asks `CallerIdentity`.
  name: string;
  // The realm that verified them, and the subject it knows them by.
  realm: string;
  sub: string;
  // The person's own DN in this realm, or ''.
  dn: string;
  // The compared form of that DN and of every group they are in. An
  // application has its own entry's here, which makes it an owner to the
  // rules that ask who one is, and gives it no owner's standing.
  keys: string[];
  door: string;
  // The same caller, described from the registers as they are now, for an act
  // that waited after it was asked about.
  again?: () => Caller;
  // What the caller's acts are part of, where that is one: `review`.
  within?: string;
  // Whether they are in the realm's group of Agent Supervisors (#3271), read
  // for this request. Never a standing: what they supervise is a relation to
  // each object (#3523, `supervision()`).
  realmSupervisor?: boolean;
}

/** What is asked. */
interface Question {
  kind: string;
  id: string;
  act: string;
  // What of the act is judged, where one act is asked about more than once:
  // `set-owners`, `bind-credential`, `address`, `answer-link`,
  // `answer-for-platform`.
  aspect?: string | string[];
  caller: Caller;
  relations?: string[];
  attributes?: string[];
  state?: string[];
  door?: string;
  ownersAfter?: string[];
  addressee?: string[];
  approval?: string;
  signIn?: { age: number | null; limit: number; classes: string[] };
  depth?: { asked: number; limit: number };
  // The code and the sentence of a refusal, by its reason, where this act
  // has its own.
  codes?: Record<string, [string, string]>;
  // Nothing is being done: somebody is only told whether it would be allowed.
  // The policy point then audits, counts and signals nothing.
  preview?: boolean;
}

interface Refusal {
  ok: false;
  errors: string[];
}

interface AgentAdministrationDeps {
  log: typeof log;
  errorCodes: typeof errorCodes;
  realms: typeof realms;
  check: (question: Json) => Json;
  ownership: () => Json;
  agents: () => Json;
  agentHosts: () => Json;
  accounts: () => Json;
  applications: () => Json;
  stewards: () => Json;
  cells: () => Json;
  supervises: (name: string, groups: string[]) => boolean;
  // Who supervises what (`agent_supervisors.ts`).
  supervisors: () => Json;
  effectiveRoles: (claims: Json, scopes: string[], realm: string) => Json;
  verifyOwnJws: (token: string) => Json;
}

const NO_POLICY: [string, string] = ['STS-AGENT-0518',
  'No access-control policy decided this, so it was refused.'];
const UNREADABLE: [string, string] = ['STS-AGENT-0519',
  'Who is asking could not be read from the directory.'];
const UNDECIDED: [string, string] = ['STS-AGENT-0875',
  'Who is asking cannot be established in this realm.'];
const NOT_AGENT: [string, string] = ['STS-AGENT-0521',
  'An agent does not do this, and nor does somebody acting for another ' +
  'person.'];
const REGISTER: [string, string] = ['STS-AGENT-0004',
  'An agent does not administer the register.'];
const NEEDS_WRITE: [string, string] = ['STS-AGENT-0071',
  'This operation needs admin:write.'];
const NEEDS_SECURITY: [string, string] = ['STS-AGENT-0514',
  'This operation needs admin:security.'];
const NO_OPERATOR: [string, string] = ['STS-AGENT-0064',
  'An operator cannot change the owner, the deputy, the sponsor, the ' +
  'operators, or what the agent may never do, needs an approval for or ' +
  'is stopped for.'];
const NOT_ADDRESSEE: [string, string] = ['STS-AGENT-0270',
  'Only the person the link was sent to can submit it.'];
const NOT_YOURS: [string, string] = ['STS-AGENT-0499',
  'No such request waits for you.'];
const NOT_NAMED: [string, string] = ['STS-AGENT-0732',
  'The realm does not name you as the person who answers for its agents.'];

/**
 * What each reason is recorded and answered as: by the object's kind, then
 * by the reason; `*` is any kind.
 */
const ANSWERS_FOR: [string, string] = ['STS-AGENT-0680',
  'An agent does not change who answers for it.'];

const REFUSALS: Record<string, Record<string, [string, string]>> = {
  '*': {
    'unreadable-caller': UNREADABLE,
    'agent': NOT_AGENT,
    'registrant': ['STS-AGENT-0890', 'An agent does not register itself ' +
      'here in that way.'],
    'own-supervision': ['STS-AGENT-0880', 'This is yours: you own, operate ' +
      'or answer for it. Somebody else has to do this.'],
    'needs-write': NEEDS_WRITE,
    'security': NEEDS_SECURITY,
    'nobody': ['STS-AGENT-0410',
      'Only a person of this realm delegates here.'],
    'portal-limit': ['STS-AGENT-0520',
      'Creating, deleting, and renaming a host are not done from the ' +
      'portal.'],
    'security-setting': ['STS-AGENT-0202',
      'Only a security administrator can set standing approval.']
  },
  'agent': {
    'agent': REGISTER,
    'operator-owner': NO_OPERATOR,
    'operator-operators': NO_OPERATOR,
    'operator-limits': NO_OPERATOR,
    'owner-only': ['STS-AGENT-0712',
      'An operator does not run a shutdown drill.'],
    'review-interval': ['STS-AGENT-0712',
      'An administrator says how often an agent is reviewed.'],
    'own-review': ['STS-AGENT-0720', 'Somebody else reviews an agent: not ' +
      'its owner, its deputy or an operator.'],
    'quarantine': ['STS-AGENT-0700', 'The agent is in quarantine. Only an ' +
      'administrator can change it or lift the quarantine.'],
    'internal-client': ['STS-AGENT-0371',
      'This service\'s own application is not an agent\'s client.'],
    'binding': ['STS-AGENT-0370',
      'Only an administrator may bind that credential, except an OAuth ' +
      'client whose application you own.']
  },
  // `common/agent_stewards.ts` asks about these three.
  'directory-person': { 'answers-for-caller': ANSWERS_FOR },
  'directory-group': { 'answers-for-caller': ANSWERS_FOR },
  'directory-application': {
    'answers-for-caller': ANSWERS_FOR,
    'client-of-caller': ['STS-AGENT-0681',
      'An agent does not change its own OAuth client.'],
    'client-of-parent': ['STS-AGENT-0682',
      'An agent does not change the OAuth client of an agent above it.']
  },
  'agent-host': {
    'agent': REGISTER,
    'nobody': ['STS-AGENT-0248', 'No such host.'],
    'not-theirs': ['STS-AGENT-0248', 'No such host.'],
    'not-configurer': ['STS-AGENT-0254', 'You cannot configure this host.'],
    'operator-owner': ['STS-AGENT-0250',
      'An operator cannot change the owners.'],
    'operator-operators': ['STS-AGENT-0251',
      'An operator cannot change the operators.'],
    'operator-roles': ['STS-AGENT-0581',
      'An operator cannot change the roles.'],
    'only-caller': ['STS-AGENT-0252',
      'The owners cannot be only the caller.'],
    'last-owner': ['STS-AGENT-0253', 'The last owner cannot be removed.'],
    'own-host-supervisor': ['STS-AGENT-0927', 'An owner or an operator of ' +
      'a host is not one of its Agent Supervisors.'],
    'portal-supervisors': ['STS-AGENT-0928', 'An administrator changes the ' +
      'Agent Supervisors of a host.'],
    // A host's own operation classes (#3584), which an operator does not
    // change and a Security Administrator does.
    'operator-limits': ['STS-AGENT-1012', 'An operator cannot change the ' +
      'operation classes of a host.']
  },
  'agent-hold': {
    'agent': ['STS-AGENT-0470', 'An agent does not place or lift a hold.'],
    'own-hold': ['STS-AGENT-0471',
      'Somebody else has to lift a hold on you.']
  },
  'agent-risk': {
    'agent': ['STS-AGENT-0540', 'An agent does not assess an agent.']
  },
  'agent-delegation': {
    'not-theirs': ['STS-AGENT-0411', 'No such delegation.'],
    'resume': ['STS-AGENT-0413', 'You did not suspend this delegation, so ' +
      'an administrator resumes it.'],
    'depth': ['STS-AGENT-0770', 'This realm does not let a person allow ' +
      'that many agents in a row. An administrator can.']
  },
  'agent-platform': {
    'security': ['STS-AGENT-0611', 'Only a Security Administrator may ' +
      'change which platforms this realm believes.'],
    'platform-sponsor': ['STS-AGENT-0610', 'A person of this realm who can ' +
      'still sign in must answer for a platform: name one as its sponsor.']
  },
  'agent-evidence': {
    'addressee': ['STS-AGENT-0263', 'The link goes to the owner, an ' +
      'operator, or an administrator.'],
    'nobody': NOT_ADDRESSEE,
    'not-addressee': NOT_ADDRESSEE
  },
  'agent-approval': {
    'agent': ['STS-AGENT-0504', 'An agent does not approve a transaction.'],
    'nobody': NOT_YOURS,
    'not-theirs': NOT_YOURS,
    'needs-write': NOT_YOURS,
    'sign-in': ['STS-AGENT-0503',
      'This approval needs a stronger or a more recent sign-in.']
  },
  'agent-accountability': {
    'nobody': NOT_NAMED,
    'not-accountable': NOT_NAMED,
    'needs-write': NOT_NAMED,
    'sign-in': ['STS-AGENT-0728', 'Signing the record needs a recent ' +
      'sign-in with a passkey or a security key. Sign in again, then sign ' +
      'it.']
  },
  'agent-standing': {
    'nobody': ['STS-AGENT-0206', 'No such standing approval.'],
    'not-theirs': ['STS-AGENT-0206', 'No such standing approval.']
  }
};

// The host's refusal of a creation and of a deletion are two codes for one
// rule.
const HOST_ACTS: Record<string, [string, string]> = {
  'create': ['STS-AGENT-0246', 'Only an administrator can create a host.'],
  'delete': ['STS-AGENT-0247', 'Only an administrator can delete a host.']
};

// WHAT AN ADMINISTRATOR MAY STILL DO WHILE NO POLICY DECIDES. Each takes
// something away from an agent and gives nothing.
const RECOVERY: Record<string, string[]> = {
  'agent': ['suspend', 'revoke', 'suspendCredential', 'revokeCredential'],
  'agent-delegation': ['suspend', 'revoke'],
  'agent-hold': ['place'],
  'agent-risk': ['compromise'],
  'agent-standing': ['revoke']
};

/**
 * Asks the access-control policy about the administration of AI agents.
 */
class AgentAdministration {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, the error codes, the access gate and lazy
   *   reads of the registers
   */
  constructor(private readonly deps: AgentAdministrationDeps) {
    deps.log.debug("Entering AgentAdministration.constructor().");
    deps.log.debug("Leaving AgentAdministration.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentAdministrationDeps {
    log.debug("Entering AgentAdministration.defaultDeps().");
    log.debug("Leaving AgentAdministration.defaultDeps().");
    return {
      log: log,
      errorCodes: errorCodes,
      realms: realms,
      check: function check(question: Json): Json {
        log.debug("Entering check().");
        // The decider installs itself when it is loaded.
        require('../xacml/xacml_access_pep');
        log.debug("Leaving check().");
        return accessGate.check(question);
      },
      ownership: function ownership(): Json {
        log.debug("Entering ownership().");
        log.debug("Leaving ownership().");
        return require('./ownership');
      },
      agents: function agents(): Json {
        log.debug("Entering agents().");
        log.debug("Leaving agents().");
        return require('./agents');
      },
      agentHosts: function agentHosts(): Json {
        log.debug("Entering agentHosts().");
        log.debug("Leaving agentHosts().");
        return require('./agent_hosts');
      },
      accounts: function accounts(): Json {
        log.debug("Entering accounts().");
        log.debug("Leaving accounts().");
        return require('./account_state');
      },
      applications: function applications(): Json {
        log.debug("Entering applications().");
        log.debug("Leaving applications().");
        return require('./applications');
      },
      stewards: function stewards(): Json {
        log.debug("Entering stewards().");
        log.debug("Leaving stewards().");
        return require('./agent_stewards');
      },
      cells: function cells(): Json {
        log.debug("Entering cells().");
        log.debug("Leaving cells().");
        return require('./cells');
      },
      supervises: function supervises(name: string,
          groups: string[]): boolean {
        log.debug("Entering supervises().");
        log.debug("Leaving supervises().");
        return require('./agent_supervisors').holds(name, groups);
      },
      supervisors: function supervisors(): Json {
        log.debug("Entering supervisors().");
        log.debug("Leaving supervisors().");
        return require('./agent_supervisors');
      },
      effectiveRoles: function effectiveRoles(claims: Json,
          scopes: string[], realm: string): Json {
        log.debug("Entering effectiveRoles().");
        log.debug("Leaving effectiveRoles().");
        return require('./role_permissions')
          .effectiveRoles(claims, scopes, realm);
      },
      verifyOwnJws: helpers.verifyOwnJws
    };
  }

  // -------------------------------------------------------------------------
  // WHO ASKS.
  // -------------------------------------------------------------------------
  /**
   * Every other party a token names: the agent a delegated token carries
   * and each `act.sub`, with its issuer where that is not the token's own.
   *
   * @param claims - the verified claims, or null
   * @returns the names
   */
  static partiesOf(claims: Json): Json[] {
    log.debug("Entering AgentAdministration.partiesOf().");
    const out: Json[] = require('./agents').Agents.partiesOf(claims);
    log.debug("Leaving AgentAdministration.partiesOf(). " + out.length);
    return out;
  }

  /**
   * Whether a token was issued on an agent's delegation. A client that is
   * no agent and acts for a person (`act`, RFC 8693) is not one: the
   * management API takes its token as the person's, as it always has.
   *
   * @param claims - the verified claims
   * @returns true when it names an agent or a delegation
   */
  static delegated(claims: Json): boolean {
    log.debug("Entering AgentAdministration.delegated().");
    const yes = !!(claims && (claims.sts_agent || claims.relationshipId));
    log.debug("Leaving AgentAdministration.delegated(). " + yes);
    return yes;
  }

  /**
   * Describes a caller: what they are, and who they are in this realm.
   *
   * @param who - `{ name, kind, sub, clientId, realm, parties, delegated,
   *   standing, door }`; one with no `realm` is of none, and is refused
   * @returns the caller, `unreadable` where a register did not answer
   */
  describe(who: Json): Caller {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.describe().");
    const name = String(who.name || '').trim().slice(0, 256);
    const out: Caller = { standing: [].concat(who.standing || []),
      kind: 'nobody', name: name,
      realm: String(who.realm || ''),
      sub: String(who.sub || ''), dn: '', keys: [],
      door: String(who.door || 'admin-api'),
      again: () => this.describe(who) };
    try {
      const actor = { name: name, sub: out.sub, realm: out.realm,
        clientId: String(who.clientId || ''), parties: who.parties || [] };
      const isAgent = (): boolean => this.deps.agents().actorIsAgent(actor);
      // An agent of the caller's own realm is one in every realm. An
      // application that carries no realm is not a token from a realm
      // that is gone: the registration door's caller is one, and
      // looking that realm up refuses every registration (#3309).
      const askThere = !CallerIdentity.isHere(out) &&
        (out.realm || who.kind !== 'application');
      if (isAgent() || (askThere &&
                        CallerIdentity.inOwnRealm(out, isAgent))) {
        out.kind = 'agent';
      } else if (who.delegated === true) {
        out.kind = 'delegated';
      } else if (who.kind === 'application') {
        out.kind = 'application';
        out.keys = CallerIdentity.isHere(out) ? this.applicationKeys(
          String(who.clientId || '').trim() || name) : [];
      } else if (name && !CallerIdentity.isHere(out)) {
        // `ada` of another realm is not this realm's `ada`.
        out.kind = 'person-elsewhere';
      } else if (name) {
        const found = this.deps.ownership().identityOf(name);
        if (found.unreadable) {
          out.kind = 'unreadable';
        } else if (found.dn) {
          out.kind = 'person';
          out.dn = found.dn;
          out.keys = found.keys;
          // The role is used in the portal and nowhere else (#3271). It is
          // no standing: whether they supervise an object is a relation to
          // it, which a host's own supervisors replace (#3523).
          if (out.door === 'portal' && this.deps.supervises(name,
            (found.groups || []).map((one: Json) => String(one.cn)))) {
            out.realmSupervisor = true;
          }
        }
      }
    } catch (e) {
      log.debug("Caught in AgentAdministration.describe(): " +
        ((e && (e as Error).message) || e));
      out.kind = 'unreadable';
      out.unknown = this.deps.errorCodes.codeOf(e) === 'STS-CORE-0195';
    }
    log.debug("Leaving AgentAdministration.describe(). " + out.kind);
    return out;
  }

  /**
   * The entries an application of this realm has, as an owner is compared.
   *
   * @param client - its client id, or its identifier
   * @returns the compared DNs; it throws where they cannot be read
   */
  private applicationKeys(client: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.applicationKeys().");
    const register = this.deps.applications();
    const held: Json[] = client ? register.everyForClientId(client) : [];
    const found = held.length || !client ? held
      : [register.get(client)].filter(Boolean);
    const { dnKey } = this.deps.ownership();
    const out = found.map((one: Json) => String(one.dn || ''))
      .filter(Boolean).map((dn: string) => String(dnKey(dn)));
    log.debug("Leaving AgentAdministration.applicationKeys(). " +
      out.length);
    return out;
  }

  /**
   * The standing a management API caller's roles give: the roles its
   * subject holds now that its token's scopes carry, and never a scope
   * alone.
   *
   * @param roles - those roles
   * @param application - whether the subject is an application
   * @returns the words the policy is sent
   */
  static standingOf(roles: string[], application: boolean): string[] {
    log.debug("Entering AgentAdministration.standingOf().");
    const holds = (role: string): boolean =>
      (roles || []).indexOf(role) >= 0;
    const out: string[] = [];
    if (holds('ADMIN_WRITE')) {
      out.push('administrator');
    }
    if (holds('SECURITY_ADMIN')) {
      out.push('security-administrator');
    }
    if (holds('OWNER_WRITE') && !application) {
      out.push('owner');
    }
    if (holds('OWNER_READ') && !application) {
      out.push('owner-read');
    }
    log.debug("Leaving AgentAdministration.standingOf(). " + out.length);
    return out.length ? out : ['none'];
  }

  /**
   * The caller of a management API operation.
   *
   * The gate's caller is used where the gate verified the token. Where it
   * asked for none, a token that is presented is still judged; none at all
   * is development's open management API.
   *
   * @param req - the request
   * @param res - the response, which holds the gate's caller
   * @returns the caller, with the token's subject and parties beside it
   */
  fromManagement(req: Json, res: Json): Caller {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.fromManagement().");
    const locals = (res && res.locals) || {};
    const gate = locals.apiCaller;
    if (gate && Array.isArray(gate.scopes)) {
      const claims = locals.apiTokenClaims || null;
      const application = gate.kind === 'application';
      const as = (roles: string[]): Caller => this.describe({
        name: gate.name || gate.clientId, kind: gate.kind,
        sub: (claims && claims.sub) || gate.sub, clientId: gate.clientId,
        realm: gate.realm, parties: AgentAdministration.partiesOf(claims),
        delegated: AgentAdministration.delegated(claims),
        standing: AgentAdministration.standingOf(roles, application) });
      const out = as(gate.roles || []);
      // What the subject still holds of what the token carries. Roles that
      // cannot be read are none.
      out.again = (): Caller => as(this.rolesNow(claims, gate.scopes,
        String(gate.realm || this.deps.realms.currentId())));
      log.debug("Leaving AgentAdministration.fromManagement(). The gate's.");
      return out;
    }
    const headers = (req && req.headers) || {};
    const said = /^(Bearer|DPoP)\s+(\S+)\s*$/i.exec(String(
      headers.authorization || headers.Authorization || ''));
    if (!said) {
      // Nobody was asked who they are: whoever it is, they ask here.
      const open = this.describe({ standing: ['open'],
        realm: this.deps.realms.currentId(),
        name: (gate && gate.name) || '', kind: (gate && gate.kind) || '' });
      log.debug("Leaving AgentAdministration.fromManagement(). Open.");
      return open;
    }
    const known = this.verified(said[2]);
    if (!known) {
      const none = this.describe({ standing: ['none'],
        realm: this.deps.realms.currentId() });
      log.debug("Leaving AgentAdministration.fromManagement(). Unverified.");
      return none;
    }
    const { claims, realm } = known;
    const scopes = String(claims.scope || '').split(/\s+/).filter(Boolean);
    const roles = this.rolesNow(claims, scopes, realm);
    const client = String(claims.client_id || '').trim();
    const sub = String(claims.sub || '').trim();
    const application = !claims.username ||
      sub.indexOf('urn:sts:client:') === 0 || sub === client;
    const out = this.describe({ name: claims.username || client,
      kind: application ? 'application' : 'person', sub: sub,
      clientId: client, realm: realm,
      parties: AgentAdministration.partiesOf(claims),
      delegated: AgentAdministration.delegated(claims),
      standing: AgentAdministration.standingOf(roles, application) });
    out.again = () => this.fromManagement(req, res);
    log.debug("Leaving AgentAdministration.fromManagement(). The token's.");
    return out;
  }

  // The roles a token's subject holds now that its scopes carry; none where
  // they cannot be read.
  private rolesNow(claims: Json, scopes: string[], realm: string):
      string[] {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.rolesNow().");
    let roles: string[] = [];
    try {
      const held = this.deps.effectiveRoles(claims, scopes, realm);
      roles = (held && held.roles) || [];
    } catch (e) {
      log.debug("Caught in AgentAdministration.rolesNow(): " +
        ((e && (e as Error).message) || e));
      roles = [];
    }
    log.debug("Leaving AgentAdministration.rolesNow(). " + roles.length);
    return roles;
  }

  /**
   * The claims of a token this service signed and the realm whose key did:
   * this one, or the default realm, whose token reaches every realm.
   *
   * @param token - the compact token
   * @returns the claims and the realm, or null
   */
  private verified(token: string): { claims: Json, realm: string } | null {
    const { log, realms: table, verifyOwnJws } = this.deps;
    log.debug("Entering AgentAdministration.verified().");
    const asked = [String(table.currentId()), String(table.DEFAULT_ID)];
    for (let i = 0; i < asked.length; i += 1) {
      try {
        const claims = i === 0 ? verifyOwnJws(token) :
          table.run(table.get(asked[i]), function (): Json {
            return verifyOwnJws(token);
          });
        if (claims) {
          log.debug("Leaving AgentAdministration.verified(). " + asked[i]);
          return { claims: claims, realm: asked[i] };
        }
      } catch (e) {
        // Not this realm's key.
        log.debug("Caught in AgentAdministration.verified(): " +
          ((e && (e as Error).message) || e));
      }
    }
    log.debug("Leaving AgentAdministration.verified(). None.");
    return null;
  }

  /**
   * The caller of a portal operation: the person `/account-api`
   * authenticated.
   *
   * @param caller - that door's caller: `username`, `clientId`, `claims`
   *   and `delegated`
   * @returns the caller
   */
  fromPortal(caller: Json): Caller {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.fromPortal().");
    const row = caller || {};
    const out = this.describe({ name: row.username, kind: 'person',
      sub: row.sub || (row.claims && row.claims.sub),
      clientId: row.clientId,
      // `/account-api` takes only a token of the realm it answers in.
      realm: this.deps.realms.currentId(),
      parties: AgentAdministration.partiesOf(row.claims),
      // In the portal nobody acts for the person, agent or not.
      delegated: row.delegated === true || !!(row.claims && row.claims.act) ||
        AgentAdministration.delegated(row.claims),
      standing: ['person'], door: 'portal' });
    log.debug("Leaving AgentAdministration.fromPortal().");
    return out;
  }

  // -------------------------------------------------------------------------
  // WHAT THEY ARE TO THE OBJECT.
  // -------------------------------------------------------------------------
  /**
   * The relations that hold between a caller and an object. A group counts
   * for each of its members. A relation that is one person's alone is given
   * as that person's DN, and a group named there is nobody.
   *
   * @param caller - who asks
   * @param lists - relation to the DNs the object names for it
   * @returns the relations that hold
   */
  relations(caller: Caller, lists: Record<string, unknown>): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.relations().");
    const key = (dn: unknown): string => this.deps.ownership().dnKey(dn);
    const out = Object.keys(lists).filter(function (name): boolean {
      return [].concat((lists[name] as Json) || []).some(
        function (dn: Json): boolean {
          return !!dn && caller.keys.indexOf(key(dn)) >= 0;
        });
    });
    log.debug("Leaving AgentAdministration.relations(). " + out.join(' '));
    return out;
  }

  /**
   * What a caller is to a stored agent or agent host, and what is true of
   * it now.
   *
   * The deputy is always named and the owner's state sent with it, so that
   * WHEN a deputy counts is the policy's and not this function's. The state
   * is read only for an object that has a deputy.
   *
   * @param caller - who asks
   * @param kind - `agent`, `agent-host` or `agent-hold` (its host)
   * @param id - the agent's id or the host's
   * @param act - the act. A `review` counts the groups above the caller's
   *   groups too, because it is refused to who owns the agent; every other
   *   act is given to who does, and counts the groups they are in themselves
   * @returns the relations and the states; both empty for no such object
   */
  objectFacts(caller: Caller, kind: string, id: string, act: string = ''):
      { relations: string[], state: string[] } {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.objectFacts(). " + kind);
    const register = kind === 'agent' ? this.deps.agents()
      : this.deps.agentHosts();
    const held = register.stewards(id);
    if (!held) {
      log.debug("Leaving AgentAdministration.objectFacts(). None.");
      return { relations: [], state: [] };
    }
    const deputy = [].concat(held.deputy || []).filter(Boolean);
    const counted = act !== 'review' ? caller
      : Object.assign({}, caller, { keys: this.nestedKeys(caller) });
    const out = {
      relations: this.relations(counted, { owner: held.owner,
        operator: held.operator, deputy: deputy,
        sponsor: held.sponsor }).concat(kind === 'agent-host' ? []
        : this.supervision(caller, kind, id)),
      state: [].concat(held.state || []).filter(Boolean)
        .concat(deputy.length ? this.ownerState(held.owner) : [])
    };
    log.debug("Leaving AgentAdministration.objectFacts().");
    return out;
  }

  /**
   * Whether the caller supervises an object (#3523): `['supervisor']` or
   * none. An agent is supervised through any host it runs on, each host by
   * its own supervisors where it names any and otherwise by the realm's, and
   * an agent on no host by the realm's (`agent_supervisors.ts`). A hold is
   * asked about by its host. An empty id is the supervision pages
   * themselves, which are anybody's who supervises something. Only a person
   * in the portal is asked about, where the role is used; what reading the
   * hosts costs is the agent's own hosts, and never a walk. Where they
   * cannot be read nobody supervises it.
   *
   * @param caller - who asks
   * @param kind - `agent` or `agent-hold`
   * @param id - the agent's id, the hold's host, or ''
   * @returns the relation, or none
   */
  supervision(caller: Caller, kind: string, id: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.supervision(). " + kind);
    let yes = false;
    if (caller.door === 'portal' && caller.kind === 'person') {
      try {
        const supervisors = this.deps.supervisors();
        if (!id) {
          yes = supervisors.supervisesAny(caller);
        } else if (kind === 'agent-hold') {
          yes = supervisors.supervisesHost(caller, id);
        } else if (kind === 'agent') {
          yes = supervisors.supervisesAgent(caller, id);
        }
      } catch (e) {
        log.debug("Caught in AgentAdministration.supervision(): " +
          ((e && (e as Error).message) || e));
        yes = false;
      }
    }
    log.debug("Leaving AgentAdministration.supervision(). " + yes);
    return yes ? ['supervisor'] : [];
  }

  // The caller's keys and those of every group above them, at any depth. It
  // throws where the directory cannot be read.
  private nestedKeys(caller: Caller): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.nestedKeys().");
    const stewards = this.deps.stewards();
    const out = new Set<string>();
    caller.keys.forEach(function (key): void {
      if (!out.has(key)) {
        stewards.above(key).forEach(function (_dn: string, one: string) {
          out.add(one);
        });
      }
    });
    log.debug("Leaving AgentAdministration.nestedKeys(). " + out.size);
    return Array.from(out);
  }

  /**
   * Whether a principal can still act: a person is asked for their account,
   * and a group or an application is there or is not. In a service of
   * several cells one who is not here may be homed in another, so nobody
   * there is said to be gone.
   *
   * @param dn - its DN
   * @returns `active`, `disabled`, `gone`, or `unknown` when the directory
   *   could not say
   */
  private principalState(dn: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.principalState().");
    const found = this.deps.agents().principal(String(dn));
    let state = found.dn ? 'active' : 'gone';
    if (!found.dn && this.deps.cells().isMulti()) {
      state = 'unknown';
    }
    if (found.kind === 'person') {
      const said = this.deps.accounts()
        .disabledState(found.subject || found.dn);
      state = said === 'enabled' ? 'active' : said;
    }
    log.debug("Leaving AgentAdministration.principalState(). " + state);
    return state;
  }

  /**
   * What the owner of an object is now, for the rule about its deputy.
   *
   * @param owners - the DNs of its owners
   * @returns `owner-disabled` or `owner-gone` when no owner is left to act,
   *   and nothing when one is; a directory that cannot be read says nothing
   */
  ownerState(owners: string[]): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.ownerState().");
    let words: string[] = [];
    try {
      const self = this;
      const each = (owners || []).filter(Boolean).map(function (dn) {
        return self.principalState(dn);
      });
      if (each.length && each.every((one) => one === 'gone')) {
        words = ['owner-gone'];
      } else if (each.length && each.every((one) =>
        one === 'gone' || one === 'disabled')) {
        words = ['owner-disabled'];
      }
    } catch (e) {
      log.debug("Caught in AgentAdministration.ownerState(): " +
        ((e && (e as Error).message) || e));
      words = [];
    }
    log.debug("Leaving AgentAdministration.ownerState(). " + words.join(' '));
    return words;
  }

  // -------------------------------------------------------------------------
  // THE QUESTION.
  // -------------------------------------------------------------------------
  /**
   * Asks the policy.
   *
   * @param question - the object, the act, the caller and the facts
   * @returns null when the policy permits, and otherwise the refusal, with
   *   its error code marked on it
   */
  decide(question: Question): Refusal | null {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.decide(). " + question.kind +
      ' ' + question.act);
    const caller = question.caller;
    const key = (dn: unknown): string => this.deps.ownership().dnKey(dn);
    let answer: Json = null;
    try {
      answer = this.deps.check({
        resource: accessGate.RESOURCE.AGENT_ADMINISTRATION,
        action: accessGate.ACTION.ADMINISTER_AGENT,
        preview: question.preview === true,
        subject: { name: caller.kind === 'unreadable' ? ''
                     : CallerIdentity.principal(caller),
                   label: caller.name,
                   authenticated: caller.standing.indexOf('open') < 0 },
        agentObject: {
          kind: question.kind, id: String(question.id || ''),
          acts: [question.act].concat(question.aspect || [],
            caller.within || []),
          attributes: question.attributes || [],
          standing: caller.standing, caller: [caller.kind],
          identity: caller.dn ? [key(caller.dn)] : [],
          relations: question.relations || [], state: question.state || [],
          door: question.door || caller.door,
          ownersAfter: question.ownersAfter && question.ownersAfter.map(key),
          addressee: question.addressee, approval: question.approval,
          signIn: question.signIn, depth: question.depth
        }
      });
    } catch (e) {
      log.debug("Caught in AgentAdministration.decide(): " +
        ((e && (e as Error).message) || e));
      answer = null;
    }
    if (answer && answer.allowed === true && answer.decision === 'Permit') {
      log.debug("Leaving AgentAdministration.decide(). Permit.");
      return null;
    }
    const decided = !!answer && answer.decision === 'Deny';
    if (!decided && this.recovers(question)) {
      if (!question.preview) {
        log.warn(this.deps.errorCodes.tag(NO_POLICY[0]) + 'agents: no ' +
          'policy decided, and an administrator was let ' + question.act +
          ' one ' + question.kind);
      }
      log.debug("Leaving AgentAdministration.decide(). Recovery.");
      return null;
    }
    const reason = decided ? String(answer.reason || '') : '';
    const [code, sentence] = decided ? this.refusalOf(question, reason) :
      NO_POLICY;
    const out: Refusal = { ok: false, errors: [sentence] };
    this.deps.errorCodes.mark(out, code);
    log.debug("Leaving AgentAdministration.decide(). " + code + ' ' +
      reason);
    return out;
  }

  /**
   * Whether an act stays open to an administrator while no policy decides.
   *
   * @param question - what was asked
   * @returns true for an administrator who is no agent, on an act that only
   *   takes something away from one
   */
  private recovers(question: Question): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.recovers().");
    const caller = question.caller;
    const yes = caller.standing.indexOf('administrator') >= 0 &&
      ['person', 'person-elsewhere', 'application']
        .indexOf(caller.kind) >= 0 &&
      (RECOVERY[question.kind] || []).indexOf(question.act) >= 0;
    log.debug("Leaving AgentAdministration.recovers(). " + yes);
    return yes;
  }

  /**
   * The code and the sentence of a reason.
   *
   * @param question - what was asked
   * @param reason - the word the policy gave, or ''
   * @returns the pair; a reason nobody named is the missing administrator's
   */
  private refusalOf(question: Question, reason: string): [string, string] {
    const { log } = this.deps;
    log.debug("Entering AgentAdministration.refusalOf(). " + reason);
    const { kind, unknown } = question.caller;
    const named = (question.codes || {})[reason] ||
      // A register that did not answer may answer the next time. A caller
      // who was read and still cannot be decided is refused.
      (reason === 'unreadable-caller' && (kind !== 'unreadable' || unknown) &&
        UNDECIDED) ||
      (question.kind === 'agent-host' && reason === 'administrator-only' &&
        HOST_ACTS[question.act]) ||
      (REFUSALS[question.kind] || {})[reason] || REFUSALS['*'][reason] ||
      (reason ? NEEDS_WRITE : NO_POLICY);
    log.debug("Leaving AgentAdministration.refusalOf(). " + named[0]);
    return named;
  }
}

const instance = new AgentAdministration(AgentAdministration.defaultDeps());

export = {
  AgentAdministration: AgentAdministration,
  describe: instance.describe.bind(instance),
  fromManagement: instance.fromManagement.bind(instance),
  fromPortal: instance.fromPortal.bind(instance),
  relations: instance.relations.bind(instance),
  objectFacts: instance.objectFacts.bind(instance),
  supervision: instance.supervision.bind(instance),
  ownerState: instance.ownerState.bind(instance),
  decide: instance.decide.bind(instance)
};
