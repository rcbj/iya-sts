// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agents.ts
//
// ---------------------------------------------------------------------------
// THE AGENT REGISTER (#3028).
//
// An agent is an identity of its own. It is not a person, an OAuth
// client, a service account, a workload or a device, and this module
// does not run one. It records the entry, who owns it, who sponsors it,
// the lifecycle an administrator set, and credentials held as
// references. An OAuth client id, a certificate fingerprint, a
// SPIFFE ID and a public key's thumbprint (#3597) are those references.
// client_id is never the agent's id.
// One live SPIFFE ID is bound to at most one agent. Rotating a
// reference keeps the agent's id. An attestation is stored as a digest
// and a replay of that digest is refused. Nothing here confers
// authority, and a token is not issued. A client id is never the
// agent's id. It is read only to see whether that client id is a
// stored OAuth credential of some agent.
//
// A STORED ACT IS TOLD to ssf/agent_signals: the lifecycle, a new owner
// or sponsor, and each change of a credential. A throw there is logged and
// undoes nothing. The register is what refuses the agent, never the event.
//
// A COMPROMISED RUNTIME IS ONE CALL, compromised(), for whoever learns of
// it here: it suspends the agent through the ordinary lifecycle act.
//
// THE ENTRY lives under ou=agents, one per agent, cn a UUID this module
// assigns. A client id is never that id. The container is resident, the
// way ou=oidfed is: the directory copies the entries, and nothing here
// is windowed or swept. expiresAt is stored and read. What a reader
// sees as expired is worked out from the stored lifecycle and that
// instant. No timer moves an entry.
//
// THE OWNER AND THE SPONSOR ARE A PERSON, A GROUP, OR AN APPLICATION
// in this realm. An agent does not own or sponsor an agent, including
// itself, and the agents container does not either. The same principal
// may be both. The owner and the operators reach their agent with
// `owner:write` (#607's owner rule, `common/ownership.ts`), and an
// operator changes none of the owner, the sponsor and the operators.
// The actor is the subject of the token the gate
// verified, never a field of the body. An agent does not administer
// the register. The caller is an agent when a distinguished name is
// under ou=agents, when the name or the subject is urn:uuid: of an
// agent's id, when the name is that id, or when the token's client id
// or SPIFFE ID is a credential stored on an agent. A bare username is
// not an agent. An application whose client id is stored on no agent
// is not one. A client id is never looked up as an agent id.
//
// DISABLING THE OWNER leaves the entry as it is. A registration that
// names that owner is refused, and so is a later change that keeps
// the same owner and the same sponsor. The owner can still be
// replaced with an active person, a group, or an application, and
// the sponsor can still be changed. Suspending, revoking or
// terminating the agent still proceeds.
// Enabling the owner allows the other acts again. Recording an
// attestation is evidence, and resolving a credential is a read.
//
// A CAPABILITY IS A DESCRIPTION. The list is stored on the agent and
// returned on the view. It is not a permission, and storing or
// changing it issues nothing. A value is not resolved as a client id
// or a SPIFFE ID. An operator is a person recorded on the agent. The
// list confers no authority.
//
// A READ GOES THROUGH THE DOMAIN CONCEPT. The attributes are written
// here as the names the model declares and are never read back by
// those names: DomainMap.fromEntry('Agent') is the read, and the
// entry's createTimestamp is DirectoryEntry's field.
// ---------------------------------------------------------------------------

import stsCrypto = require('./crypto');
import helpers = require('./helpers');
import spiffeId = require('../spiffe/spiffe_id');
import CallerIdentity = require('./caller_identity');
import errorCodes = require('./error_codes');
import DomainMap = require('./domain_map');
import CommonProperties = require('./properties');
import AgentDelegationIndex = require('./agent_delegation_index');
import InstanceSlot = require('./instance_slot');
import ModelTables = require('./model_tables');
import governance = require('./agent_governance');
import agentParty = require('./agent_party');

type Json = any;

interface AgentDeps {
  log: typeof helpers.log;
  credentials: typeof import('./credentials');
  errorCodes: typeof errorCodes;
  map: typeof DomainMap;
  properties: typeof CommonProperties;
}

interface Principal {
  kind: string;
  dn: string;
  /** A person's `urn:uuid:` and username, off their entry. */
  subject?: string;
  username?: string;
}

interface Held {
  identifier: string;
  dn: string;
  owner: string;
  sponsor: string;
  lifecycle: string;
  lifecycleChange: string;
  displayName: string;
  purpose: string;
  createdBy: string;
  expiresAt: string;
  description: string;
  createdAt: string;
  records: string;
  capabilities: string[];
  operators: string[];
  // The agent hosts it names (#3695), by id: where it runs, and, while it
  // has no OAuth client of its own, whose application it acts through.
  hosts: string[];
  approvalPolicy: string;
  // What this agent counts as while nobody has assessed its risk, in place
  // of the realm's `agents.unassessedRisk`, or ''.
  unassessedRisk: string;
  // 'TRUE' while it is marked as compromised, or ''.
  compromised: string;
  // `agent_schemas.ts`'s versions (#3267), one JSON value each.
  requestSchemas: string[];
  responseSchemas: string[];
  // `agent_governance.ts`'s members, kept together.
  governance: ReturnType<typeof governance.none>;
  // What each DN of the row was stored as (`agent_party.ts`), for the write.
  bound?: Record<string, string>;
}

interface TextOk {
  ok: true;
  value: string;
}

interface TextNo {
  ok: false;
}

interface CapOk {
  ok: true;
  value: string[];
  absent: boolean;
}

interface CapNo {
  ok: false;
}

interface PersonOk {
  ok: true;
  dn: string;
}

interface PersonNo {
  ok: false;
  result: Json;
}

interface Actor {
  name: string;
  kind: string;
  sub: string;
  // The token's client_id. Read only to match a stored OAuth
  // credential. It is never the agent's id and never createdBy.
  clientId: string;
  // A realm administrator, including one who is also an operator.
  // The management API sets it from admin:write. A string actor has
  // none, so the operator gate does not treat that actor as one.
  administrator?: boolean;
  // An owner's or an operator's own token, not an administrator's.
  steward?: boolean;
  // Every other party the caller's token names: each `act.sub`, and the
  // agent a delegated token carries. An agent among them is an agent
  // calling, whoever the token's subject is. A pair is a party another
  // issuer named.
  parties?: (string | Pair)[];
  // The realm that verified the credential. A caller of none ('') has no name
  // anywhere (`common/caller_identity.ts`).
  realm: string;
}

// Who asks for an act, as `agent_administration.ts` describes them.
interface Caller {
  name: string;
  standing: string[];
  [fact: string]: unknown;
}

interface CredEvent {
  at: string;
  actor: string;
  act: string;
  from: string;
  to: string;
}

interface Cred {
  id: string;
  kind: string;
  ref: string;
  status: string;
  rotatedFrom: string;
  history: CredEvent[];
  // An outside platform's workload only: who named it, and the name.
  issuer?: string;
  subject?: string;
  // The value that tells the issuer's tenants apart, where it has several,
  // and the platform registration that made the record, where one did.
  tenant?: string;
  platform?: string;
  // Never stored: set only on what `inheritedOf()` makes, the host whose
  // application stands in as this agent's own (#3695).
  host?: string;
}

// A name and who gave it: what an outside issuer calls a workload.
interface Pair {
  issuer: string;
  subject: string;
  tenant?: string;
}

interface Attestation {
  id: string;
  credentialId: string;
  digest: string;
  presentedAt: string;
  expiresAt: string;
}

interface Bundle {
  credentials: Cred[];
  attestations: Attestation[];
}

interface RefOk {
  ok: true;
  ref: string;
  pair?: Pair;
}

interface RefNo {
  ok: false;
  sentence: string;
}

interface CascadeOk {
  ok: true;
  records: string;
}

interface CascadeNo {
  ok: false;
  result: Json;
}

// What an agent nobody assessed may count as (`agents.unassessedRisk`).
const UNASSESSED = Object.freeze(['LOW', 'MEDIUM', 'HIGH', 'refuse']);
const NOT_STOPPED = 'The agent is restricted, not suspended, so there is ' +
  'nothing to resume. To lift the restriction, use unrestrict.';

const CREDENTIAL_ACTS = ['issueCredential', 'rotateCredential',
  'activateCredential', 'suspendCredential', 'revokeCredential',
  'attestWorkload', 'resolveCredential'];

// The claim on a reference while one act binds it to an agent.
const BINDING_SCOPE = 'agent-credential';

const ACTIONS = ['create', 'update', 'activate', 'suspend', 'resume',
  'restrict', 'unrestrict', 'expire', 'revoke', 'terminate', 'quarantine',
  'releaseQuarantine', 'askSponsor', 'review', 'runDrill',
  'setApprovalPolicy', 'setUnassessedRisk', 'registerSchema']
  .concat(CREDENTIAL_ACTS);

// `public-key` (#3597) is an agent's own signing key, recorded by its RFC
// 9278 thumbprint URI and never kept: the key travels with each proof.
const KINDS = ['oauth-client', 'certificate', 'spiffe', 'workload',
  'public-key'];
// A credential whose subject means something only under its issuer.
const OUTSIDE = 'workload';

const CERT_REF = /^certificate-sha256:[0-9a-f]{64}$/;

const KEY_REF =
  /^urn:ietf:params:oauth:jwk-thumbprint:sha-256:[A-Za-z0-9_-]{43}$/;

const STATES = ['pending', 'active', 'suspended', 'restricted',
  'quarantined', 'expired', 'revoked', 'terminated'];

const UPDATABLE = ['pending', 'active', 'suspended', 'restricted'];

// Stored lifecycle, then the act, then the lifecycle the act stores.
// AN END IS NEVER MADE WEAKER. The three ends are in an order: expired,
// revoked, terminated. An ended agent may go forward in it, or have the act
// that ended it repeated, which finishes one whose delegations or sessions
// could not all be stored (STS-AGENT-0373). A step back is refused, so that a
// terminated agent is never recorded as merely expired, and nothing leads
// back to active: resume and activate are not in those rows. Two acts at two
// nodes at once keep the same order (`persistence/directory_merge.js`).
// LIFTING A RESTRICTION IS `unrestrict`, AN ACT OF ITS OWN: were it a
// resume, a resume sent twice (a double click, a retry after a lost
// answer) would give a suspended, restricted agent all its rights back.
// What is not in a row is refused. Effective expiry is a second check,
// applied at the read, on resume and on unrestrict, and it does not add a
// row.
const NEXT: Record<string, Record<string, string>> = {
  pending: { activate: 'active', expire: 'expired', revoke: 'revoked',
    terminate: 'terminated' },
  active: { suspend: 'suspended', restrict: 'restricted',
    quarantine: 'quarantined', revoke: 'revoked', expire: 'expired',
    terminate: 'terminated' },
  // Suspending again is how an act whose delegations could not all be
  // stored suspended (STS-AGENT-0373) is finished.
  // Resume goes back to restricted where the agent was (`before()`).
  suspended: { suspend: 'suspended', resume: 'active',
    quarantine: 'quarantined', revoke: 'revoked', expire: 'expired',
    terminate: 'terminated' },
  restricted: { suspend: 'suspended', unrestrict: 'active',
    quarantine: 'quarantined', revoke: 'revoked', expire: 'expired',
    terminate: 'terminated' },
  // Every act but the first is a way out, and an administrator's by the
  // access-control policy (`xacml/agent_admin_rules.ts`). It is left to
  // suspended, so that somebody still decides to resume the agent.
  quarantined: { quarantine: 'quarantined', releaseQuarantine: 'suspended',
    revoke: 'revoked', expire: 'expired', terminate: 'terminated' },
  revoked: { revoke: 'revoked', terminate: 'terminated' },
  terminated: { terminate: 'terminated' },
  expired: { expire: 'expired', revoke: 'revoked',
    terminate: 'terminated' }
};

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
// The lifecycle passes the entry's cn. party() does not read that
// bare uuid, so the index is asked with the urn of the same agent.
const AGENT_CN = new RegExp('^[0-9a-f]{8}-[0-9a-f]{4}-' +
  '[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', 'i');
const CONTROL = /[\u0000-\u001F\u007F]/;

const MISSING_PERSON: Record<string, string> = {
  owner: 'Name an owner. The owner is a person.',
  sponsor: 'Name a sponsor. The sponsor is one person.'
};

const NOT_PERSON: Record<string, string> = {
  owner: 'The owner is not a person, a group, or an application in ' +
    'this realm.',
  sponsor: 'The sponsor is one enabled person in this realm.'
};

const PERSON_CODE: Record<string, string> = {
  owner: 'STS-AGENT-0001',
  sponsor: 'STS-AGENT-0002'
};

const SELF_ADMIN =
  'An agent cannot own or sponsor an agent, including itself.';

// What an update may change: who answers for the agent, and the rest.
const PEOPLE = ['owner', 'sponsor', 'operators', 'deputy'];
const CHANGEABLE = PEOPLE.concat(['displayName', 'purpose', 'description',
  'expiresAt', 'capabilities', 'validFrom', 'autonomyLevel',
  'forbiddenOperations', 'forbiddenResources', 'operationClasses',
  'review', 'pauseConditions', 'pauseRules', 'hosts']);

const NOT_OWNER = 'The agent\'s owner is not an active person.';

const NO_SUCH_HOST = 'No agent host of that id is in this realm.';

const NOT_SPONSORED = 'The sponsor is not an enabled person in this realm.';

const QUARANTINED = 'The agent is in quarantine. Only an administrator can ' +
  'change it, and only an administrator or an Agent Supervisor can lift the ' +
  'quarantine.';

const USABLE = 'The credential is usable as evidence. It confers no ' +
  'authority.';

const NOT_USABLE = 'The credential is not usable. It confers no ' +
  'authority.';

const NOT_ACTIVE = 'That credential cannot be activated while the ' +
  'agent is not active.';

const CRED_ACT = 'That credential act is not allowed from the ' +
  'credential\'s current state.';

const AGENT_NOT_ACTIVE = 'That agent is not active.';

const CLIENT_BLOCKED =
  'That OAuth client credential is suspended or revoked.';

const CLIENT_INACTIVE =
  'That OAuth client credential has not been activated.';

const UNREADABLE_CODE = 'STS-AGENT-0350';

// The index's kind for an attestation digest, which is no credential kind.
const DIGEST_SLOT = 'attestation-digest';

// The index's kind for the owner and the operators, which is how a person
// is told they own an agent without the register being read.
const STEWARD_SLOT = 'steward';

// The index's kind for the platform registration that made an agent, which
// is how a registration's agents are counted.
const PLATFORM_SLOT = 'platform';

// What an agent runs through: its OAuth client, or its outside platform.
const RUNS_SLOT = 'runs';

// What waits, by what it runs through (#3523): one key for each word it is
// waiting under and each client or platform, so the agents of the hosts one
// Agent Supervisor supervises are a page of an index and never a walk.
const WAITING_RUNS_SLOT = 'waiting-runs';

// The states of a credential an agent runs with, or would again.
const STANDING = ['active', 'suspended'];

// The index's word for an outside workload's own subject, whichever issuer
// and tenant it is under.
const SUBJECT_SLOT = 'workload-subject';

// What an agent is filed under for each agent host it names (#3695): the
// agents on a host, and how many, are read off the index and never by a
// walk.
const HOST_SLOT = 'host';

const NOT_CASCADED = 'its delegations or its sessions could not all be ' +
  'ended. Do the same act again to finish it.';

const NOT_RESUMED = 'The agent is still suspended: its delegations could ' +
  'not all be stored suspended first.';

const STALE_USE = 'The agent has no current attestation.';

const NO_WORKLOAD_TO_ATTEST = 'The agent has no SPIFFE credential to ' +
  'attest.';

const REGISTER_UNREADABLE = 'The agent register could not be read.';

const DIGEST = /^[0-9a-f]{64}$/;

// A distinguished name as it is compared: case and the spaces around a comma
// do not matter. `common/ownership.ts`'s rule, which loads after this one.
const dnKey = function (dn: string): string {
  helpers.log.debug("Entering dnKey().");
  helpers.log.debug("Leaving dnKey().");
  return String(dn || '').toLowerCase().replace(/\s*,\s*/g, ',').trim();
};

/**
 * The agent register: one directory entry under `ou=agents` per agent.
 */
class Agents {
  /** The lifecycles an entry may store. */
  static readonly STATES: readonly string[] = STATES;
  /** Each stored lifecycle, its acts, and the lifecycle each one stores. */
  static readonly NEXT: Readonly<Record<string, Record<string, string>>> =
    NEXT;

  /**
   * Builds the register from its dependencies.
   *
   * @param deps - the logger, the directory hooks, the error codes and
   *   the domain map
   */
  constructor(private readonly deps: AgentDeps) {
    deps.log.debug("Entering Agents.constructor().");
    deps.log.debug("Leaving Agents.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentDeps {
    helpers.log.debug("Entering Agents.defaultDeps().");
    helpers.log.debug("Leaving Agents.defaultDeps().");
    return {
      log: helpers.log,
      credentials: require('./credentials'),
      errorCodes: errorCodes,
      map: DomainMap,
      properties: CommonProperties
    };
  }

  /**
   * Whether an instant is already past.
   *
   * A value that is not an ISO-8601 instant in UTC is no expiry: a
   * stored value this module did not write does not expire the agent.
   *
   * @param expiresAt - the stored instant, or empty
   * @param now - the clock, in milliseconds
   * @returns true when the instant is earlier than now
   */
  static past(expiresAt: string, now: number): boolean {
    helpers.log.debug("Entering Agents.past().");
    if (!ISO.test(expiresAt)) {
      helpers.log.debug("Leaving Agents.past(). No expiry.");
      return false;
    }
    const at = Date.parse(expiresAt);
    const out = isFinite(at) && at < now;
    helpers.log.debug("Leaving Agents.past(). " + out);
    return out;
  }

  /**
   * Whether the body carries the field, including an empty one.
   *
   * An omitted field is left as it is. An empty one is a decision:
   * a text field clears, and an owner does not.
   *
   * @param form - the body
   * @param name - the field
   * @returns true when the field was sent
   */
  static present(form: Json, name: string): boolean {
    helpers.log.debug("Entering Agents.present().");
    const out = !!form &&
      Object.prototype.hasOwnProperty.call(form, name);
    helpers.log.debug("Leaving Agents.present(). " + out);
    return out;
  }

  /**
   * The id a non-create act names, or empty when it names none.
   *
   * A create assigns the id. A body that sends one on create is
   * ignored, and this is not that path. Longer than 128 characters
   * is treated as no id: this module never assigns one that long.
   *
   * @param form - the body
   * @returns the id, or empty
   */
  static identity(form: Json): string {
    helpers.log.debug("Entering Agents.identity().");
    const raw = Agents.present(form, 'id') ? form.id : '';
    const text = String(raw == null ? '' : raw).trim();
    if (!text || text.length > 128) {
      helpers.log.debug("Leaving Agents.identity(). None.");
      return '';
    }
    helpers.log.debug("Leaving Agents.identity().");
    return text;
  }

  /**
   * One stored history event. `kind` is set on a reassignment. A
   * lifecycle event has none. The public view does not read this.
   *
   * @param raw - the event, or empty
   * @returns a copy with the fields this module stores
   */
  static copyEvent(raw: Json): Json {
    helpers.log.debug("Entering Agents.copyEvent().");
    const event: Json = {
      at: String((raw && raw.at) || ''),
      actor: String((raw && raw.actor) || ''),
      from: String((raw && raw.from) || ''),
      to: String((raw && raw.to) || '')
    };
    if (raw && raw.reason) {
      event.reason = String(raw.reason);
    }
    if (raw && raw.kind) {
      event.kind = String(raw.kind);
    }
    helpers.log.debug("Leaving Agents.copyEvent().");
    return event;
  }

  /**
   * The history already stored, or one event synthesized from an
   * older record that has none. An existing array is copied as it
   * is: the top-level fields are the latest lifecycle act and are
   * already the last event, so they are not added again.
   *
   * @param previous - the stored JSON, or empty
   * @returns the events, oldest first
   */
  static historyOf(previous: string | undefined): Json[] {
    helpers.log.debug("Entering Agents.historyOf().");
    if (!previous) {
      helpers.log.debug("Leaving Agents.historyOf(). None.");
      return [];
    }
    let parsed: Json = null;
    try {
      parsed = JSON.parse(previous);
    } catch (e) {
      // A value this module did not write starts a new history.
      helpers.log.debug("Caught in Agents.historyOf(): " +
        ((e && (e as Error).message) || e));
      helpers.log.debug("Leaving Agents.historyOf(). Not JSON.");
      return [];
    }
    if (!parsed || typeof parsed !== 'object' ||
        Array.isArray(parsed)) {
      helpers.log.debug("Leaving Agents.historyOf(). Not a change.");
      return [];
    }
    if (Array.isArray(parsed.history)) {
      const copied: Json[] = [];
      parsed.history.forEach(function (item: Json): void {
        if (item && typeof item === 'object' &&
            !Array.isArray(item)) {
          copied.push(Agents.copyEvent(item));
        }
      });
      helpers.log.debug("Leaving Agents.historyOf(). " +
        copied.length);
      return copied;
    }
    helpers.log.debug("Leaving Agents.historyOf(). Synthesized.");
    return [Agents.copyEvent(parsed)];
  }

  /**
   * The history the entry keeps. The oldest events past the cap are
   * dropped. The newest stay, including the one just appended.
   *
   * @param events - oldest first
   * @returns at most the cap
   */
  static capped(events: Json[]): Json[] {
    helpers.log.debug("Entering Agents.capped().");
    const max = CommonProperties.AGENT_HISTORY_MAX;
    const out = events.length > max ?
      events.slice(events.length - max) : events.slice();
    helpers.log.debug("Leaving Agents.capped(). " + out.length);
    return out;
  }

  /**
   * The lifecycle change, as the one JSON value the entry stores.
   *
   * The top-level fields are this act. `history` appends it to the
   * events already stored. `reason` is left out when the act had
   * none, so a reader of the top-level change sees null rather than
   * an empty string. The view strips `history`.
   *
   * @param actor - the token's subject
   * @param from - the stored lifecycle before the act
   * @param to - the lifecycle the act stores
   * @param reason - the reason, or empty
   * @param previous - the JSON already stored, or empty on create
   * @returns the JSON text
   */
  static changeJson(actor: string, from: string, to: string,
      reason: string, previous?: string): string {
    helpers.log.debug("Entering Agents.changeJson().");
    const change: Json = {
      at: new Date().toISOString(),
      actor: actor,
      from: from,
      to: to
    };
    if (reason) {
      change.reason = reason;
    }
    const history = Agents.historyOf(previous);
    history.push(Agents.copyEvent(change));
    change.history = Agents.capped(history);
    const out = JSON.stringify(change);
    helpers.log.debug("Leaving Agents.changeJson().");
    return out;
  }

  /**
   * Appends one event without replacing the latest lifecycle act.
   * A reassignment records the previous and the next distinguished
   * name here. The top-level `from` and `to` stay the lifecycle.
   *
   * @param raw - the JSON already stored
   * @param event - the event to append
   * @returns the JSON text
   */
  static appendHistory(raw: string, event: Json): string {
    helpers.log.debug("Entering Agents.appendHistory().");
    let parsed: Json = {};
    if (raw) {
      try {
        const read = JSON.parse(raw);
        if (read && typeof read === 'object' &&
            !Array.isArray(read)) {
          parsed = read;
        }
      } catch (e) {
        // The reassignment is still recorded. The previous text
        // was not a change this module can keep.
        helpers.log.debug("Caught in Agents.appendHistory(): " +
          ((e && (e as Error).message) || e));
        parsed = {};
      }
    }
    const history = Agents.historyOf(raw);
    history.push(Agents.copyEvent(event));
    parsed.history = Agents.capped(history);
    const out = JSON.stringify(parsed);
    helpers.log.debug("Leaving Agents.appendHistory().");
    return out;
  }

  /**
   * The lifecycle change as the view sends it.
   *
   * A value that is not that JSON is shown as none. The entry stays;
   * one bad value does not fail the list.
   *
   * @param raw - the stored JSON, or empty
   * @returns the change, or null
   */
  static changeView(raw: string): Json {
    helpers.log.debug("Entering Agents.changeView().");
    if (!raw) {
      helpers.log.debug("Leaving Agents.changeView(). None.");
      return null;
    }
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' ||
          Array.isArray(parsed)) {
        helpers.log.debug("Leaving Agents.changeView(). Not a change.");
        return null;
      }
      const out = {
        at: String(parsed.at || ''),
        actor: String(parsed.actor || ''),
        from: String(parsed.from || ''),
        to: String(parsed.to || ''),
        reason: parsed.reason ? String(parsed.reason) : null
      };
      helpers.log.debug("Leaving Agents.changeView().");
      return out;
    } catch (e) {
      // Shown as none, above: the list is still the list.
      helpers.log.debug("Caught in Agents.changeView(): " +
        ((e && (e as Error).message) || e));
      helpers.log.debug("Leaving Agents.changeView(). Not JSON.");
      return null;
    }
  }

  /**
   * The attributes a write replaces the entry with, built from the
   * concept. An empty text is omitted, which is how a cleared field
   * leaves the entry.
   *
   * @param held - the agent as this module holds it
   * @returns the attributes
   */
  static attributesOf(held: Held): Record<string, string[]> {
    helpers.log.debug("Entering Agents.attributesOf().");
    const attributes: Record<string, string[]> = {
      objectClass: ['top', 'stsAgent'],
      cn: [held.identifier],
      owner: [held.owner],
      stsAgentSponsor: [held.sponsor],
      stsAgentLifecycle: [held.lifecycle],
      stsAgentLifecycleChange: [held.lifecycleChange],
      stsAgentCreatedBy: [held.createdBy],
      // Whatever this register writes has been counted (`write()`).
      stsAgentCounted: ['TRUE']
    };
    if (held.displayName) {
      attributes.stsAgentDisplayName = [held.displayName];
    }
    if (held.purpose) {
      attributes.stsAgentPurpose = [held.purpose];
    }
    if (held.expiresAt) {
      attributes.stsAgentExpiresAt = [held.expiresAt];
    }
    if (held.description) {
      attributes.description = [held.description];
    }
    if (held.records) {
      attributes.stsAgentCredential = [held.records];
    }
    if (held.capabilities.length > 0) {
      attributes.stsAgentCapability = held.capabilities.slice();
    }
    if (held.operators.length > 0) {
      attributes.stsAgentOperator = held.operators.slice();
    }
    if (held.hosts.length > 0) {
      attributes.stsAgentHost = held.hosts.slice();
    }
    if (held.approvalPolicy) {
      attributes.stsAgentApprovalPolicy = [held.approvalPolicy];
    }
    if (held.unassessedRisk) {
      attributes.stsAgentUnassessedRisk = [held.unassessedRisk];
    }
    if (held.compromised) {
      attributes.stsAgentCompromised = [held.compromised];
    }
    if (held.requestSchemas.length > 0) {
      attributes.stsAgentRequestSchema = held.requestSchemas.slice();
    }
    if (held.responseSchemas.length > 0) {
      attributes.stsAgentResponseSchema = held.responseSchemas.slice();
    }
    Object.assign(attributes, governance.attributesOf(held.governance));
    helpers.log.debug("Leaving Agents.attributesOf().");
    return attributes;
  }

  /**
   * The sentence a lifecycle act's answer carries.
   *
   * @param id - the agent
   * @param lifecycle - the lifecycle just stored
   * @returns the sentence
   */
  static done(id: string, lifecycle: string): string {
    helpers.log.debug("Entering Agents.done().");
    const out = 'The agent ' + id + ' is ' + lifecycle + '.';
    helpers.log.debug("Leaving Agents.done().");
    return out;
  }

  /**
   * The lifecycle a reader sees.
   *
   * Pending, active and restricted are expired once `expiresAt` is
   * past. Suspended stays suspended, so a sponsor can resume it, and
   * quarantined stays quarantined. Revoked, terminated and a stored
   * expired stay what they are. Before `validFrom`, active and restricted
   * are pending. Nothing is stored by either.
   *
   * @param held - the agent, or the members of it that say this
   * @param now - the clock, in milliseconds
   * @returns the lifecycle a reader sees
   */
  effective(held: Pick<Held, 'lifecycle' | 'expiresAt' | 'governance'>,
      now: number): string {
    const { log } = this.deps;
    log.debug("Entering Agents.effective().");
    let out = this.unexpired(held, now);
    if ((out === 'active' || out === 'restricted') &&
        governance.early(held.governance.validFrom, now)) {
      out = 'pending';
    }
    log.debug("Leaving Agents.effective(). " + out);
    return out;
  }

  /**
   * The stored lifecycle, or `expired` once the expiry is past. It is what
   * a credential's own state follows: one recorded before the agent starts
   * is there when it does, and is not usable until then.
   *
   * @param held - the agent, or the members of it that say this
   * @param now - the clock, in milliseconds
   * @returns the lifecycle
   */
  unexpired(held: Pick<Held, 'lifecycle' | 'expiresAt'>, now: number):
      string {
    const { log } = this.deps;
    log.debug("Entering Agents.unexpired().");
    const over = ['pending', 'active', 'restricted']
      .indexOf(held.lifecycle) >= 0 && Agents.past(held.expiresAt, now);
    log.debug("Leaving Agents.unexpired(). " + over);
    return over ? 'expired' : held.lifecycle;
  }

  /**
   * Whether an agent was restricted before it was stopped, so that resuming
   * it does not give it back more than it had. A history that no longer
   * says is read as restricted. Every move is read, because where two
   * processes stopped it and restricted it at once the record holds both,
   * in either order (`directory_merge.js`).
   *
   * @param raw - the stored change and its history
   * @returns whether it was
   */
  static wasRestricted(raw: string): boolean {
    helpers.log.debug("Entering Agents.wasRestricted().");
    const stops = ['suspended', 'quarantined'];
    const moves = Agents.historyOf(raw).filter((one) => !one.kind);
    const first = moves.length ? moves[0].from : '';
    let yes = first === 'restricted' || stops.indexOf(first) >= 0;
    moves.forEach(function (one) {
      if (one.to === 'restricted' || one.to === 'active') {
        yes = one.to === 'restricted';
      }
    });
    helpers.log.debug("Leaving Agents.wasRestricted(). " + yes);
    return yes;
  }

  /**
   * One list's page, clamped the way the console's lists are.
   *
   * A page past the end is the last page. An empty list is page 1 of 1.
   *
   * @param query - `page` and `per`
   * @param total - how many rows the list has, after the filter
   * @returns the paging, including the offset
   */
  pageOf(query: Json, total: number): Json {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.pageOf().");
    const ceiling = properties.AGENT_PAGE_MAX;
    const fallback = properties.AGENT_PAGE_DEFAULT;
    const askedPer = parseInt(String((query && query.per) || ''), 10);
    const perPage = (isFinite(askedPer) && askedPer > 0) ?
      Math.min(askedPer, ceiling) : Math.min(fallback, ceiling);
    const pages = Math.max(1, Math.ceil(total / perPage));
    const asked = parseInt(String((query && query.page) || ''), 10);
    const page = Math.min(Math.max(isFinite(asked) ? asked : 1, 1),
      pages);
    const offset = (page - 1) * perPage;
    const out = {
      page: page,
      pages: pages,
      perPage: perPage,
      offset: offset,
      firstRow: total ? offset + 1 : 0,
      lastRow: Math.min(offset + perPage, total),
      total: total,
      param: 'page',
      noun: 'agents'
    };
    log.debug("Leaving Agents.pageOf(). page=" + page);
    return out;
  }

  /**
   * A refusal. The code is marked on the result and written to the log.
   * It is never put in the result's JSON.
   *
   * @param code - the error code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors }`
   */
  refuse(code: string, sentence: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering Agents.refuse(). " + code);
    const out = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    const line = codes.tag(code) + 'agents: ' + sentence;
    if (code === 'STS-AGENT-0006') {
      log.error(line);
    } else {
      log.warn(line);
    }
    log.debug("Leaving Agents.refuse().");
    return out;
  }

  /**
   * Whether the owner may still be named on a registration.
   *
   * A missing owner and a disabled person are not. A group and an
   * application are: they have no account to disable. The directory
   * is read again. An existing relationship is not this question,
   * and a use does not ask it. A directory that cannot be read
   * answers no.
   *
   * @param dn - the stored owner
   * @returns true when that principal may be named
   */
  ownerActive(dn: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.ownerActive().");
    const found = this.principal(String(dn || ''));
    if (found.kind === 'group' || found.kind === 'application') {
      const active = !!found.dn;
      log.debug("Leaving Agents.ownerActive(). " + active);
      return active;
    }
    if (found.kind !== 'person' || !found.dn) {
      log.debug("Leaving Agents.ownerActive(). Nobody.");
      return false;
    }
    let enabled = false;
    try {
      enabled = require('./account_state')
        .disabledState(found.subject || found.dn) === 'enabled';
    } catch (e) {
      // A directory that cannot be asked does not leave the
      // registration open.
      log.debug("Caught in Agents.ownerActive(): " +
        ((e && (e as Error).message) || e));
      enabled = false;
    }
    log.debug("Leaving Agents.ownerActive(). " + enabled);
    return enabled;
  }

  /**
   * Whether somebody who answers for the agent stands: its owner, or the
   * deputy named for when the owner does not. It is no question about the
   * caller.
   *
   * @param held - the agent
   * @returns whether one does
   */
  private answered(held: Held): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.answered().");
    const yes = this.ownerActive(held.owner) ||
      (!!held.governance.deputy && governance.stands(held.governance.deputy));
    log.debug("Leaving Agents.answered(). " + yes);
    return yes;
  }

  /**
   * Asks a person to become the sponsor (`agent_handover.ts`). Whoever may
   * change the sponsor may ask; nothing changes until the person accepts.
   *
   * @param held - the agent
   * @param form - the body: `sponsor`
   * @param actor - the token's subject
   * @returns the result
   */
  private askSponsor(held: Held, form: Json, actor: Caller): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.askSponsor().");
    let refused: Json = null;
    if (held.lifecycle === 'quarantined') {
      refused = this.refuse('STS-AGENT-0700', QUARANTINED);
    } else if (UPDATABLE.indexOf(held.lifecycle) < 0) {
      refused = this.refuse('STS-AGENT-0008',
        'The agent is in a terminal state, so it cannot be changed ' +
        'that way.');
    } else {
      refused = require('./agent_handover').ask(held, form.sponsor,
        actor.name);
    }
    log.debug("Leaving Agents.askSponsor(). " + !refused);
    return refused || { ok: true,
      message: 'The person was asked to sponsor the agent ' +
        held.identifier + '.',
      agent: this.viewOf(this.one(held.identifier) || held) };
  }

  /**
   * No such agent, for a one-id read. An empty list is not this.
   *
   * @returns the missing result, marked
   */
  missing(): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering Agents.missing().");
    const out = {
      kind: 'missing',
      found: false,
      agent: null,
      errors: ['No such agent.']
    };
    codes.mark(out, 'STS-AGENT-0005');
    log.warn(codes.tag('STS-AGENT-0005') + 'agents: No such agent.');
    log.debug("Leaving Agents.missing().");
    return out;
  }

  /**
   * A text field. Control characters and a value over the maximum are
   * rejected before a whitespace-only value is treated as empty.
   * The length is the raw value's.
   *
   * @param raw - the sent value
   * @param max - the maximum length
   * @returns the trimmed text, or a rejection
   */
  readText(raw: unknown, max: number): TextOk | TextNo {
    const { log } = this.deps;
    log.debug("Entering Agents.readText().");
    if (raw === undefined || raw === null) {
      log.debug("Leaving Agents.readText(). Clear.");
      return { ok: true, value: '' };
    }
    const text = String(raw);
    if (text.length > max || CONTROL.test(text)) {
      log.debug("Leaving Agents.readText(). Rejected.");
      return { ok: false };
    }
    log.debug("Leaving Agents.readText().");
    return { ok: true, value: text.trim() };
  }

  /**
   * A text field of a body: absent is empty, which on a create stores
   * nothing.
   *
   * @param form - the body
   * @param name - the field
   * @param max - the maximum length
   * @returns the text, or a rejection
   */
  takeText(form: Json, name: string, max: number): TextOk | TextNo {
    const { log } = this.deps;
    log.debug("Entering Agents.takeText(). " + name);
    if (!Agents.present(form, name)) {
      log.debug("Leaving Agents.takeText(). Absent.");
      return { ok: true, value: '' };
    }
    const read = this.readText(form[name], max);
    log.debug("Leaving Agents.takeText(). " + read.ok);
    return read;
  }

  /**
   * A text field of an update: absent keeps the stored value, and an
   * accepted empty value clears it.
   *
   * @param form - the body
   * @param name - the field
   * @param max - the maximum length
   * @param current - the stored value
   * @returns the text to store, or a rejection
   */
  keepText(form: Json, name: string, max: number,
      current: string): TextOk | TextNo {
    const { log } = this.deps;
    log.debug("Entering Agents.keepText(). " + name);
    if (!Agents.present(form, name)) {
      log.debug("Leaving Agents.keepText(). Kept.");
      return { ok: true, value: current };
    }
    const read = this.readText(form[name], max);
    log.debug("Leaving Agents.keepText(). " + read.ok);
    return read;
  }

  /**
   * A capability list. Absent stores none. An empty list stores none.
   * Each item is trimmed. Duplicates after that trim collapse, and
   * the first occurrence keeps its place. A value is not looked up.
   * The whole list is rejected when it is not an array, when it is
   * longer than the maximum, or when any item is empty, too long, or
   * carries a control character.
   *
   * @param form - the body
   * @returns the list, or a rejection
   */
  takeCapabilities(form: Json): CapOk | CapNo {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.takeCapabilities().");
    if (!Agents.present(form, 'capabilities')) {
      log.debug("Leaving Agents.takeCapabilities(). Absent.");
      return { ok: true, value: [], absent: true };
    }
    const raw = form.capabilities;
    const max = properties.AGENT_CAPABILITY_MAX;
    const itemMax = properties.AGENT_CAPABILITY_ITEM_MAX;
    if (!Array.isArray(raw) || raw.length > max) {
      log.debug("Leaving Agents.takeCapabilities(). Rejected.");
      return { ok: false };
    }
    const seen: Record<string, boolean> = {};
    const value: string[] = [];
    for (let i = 0; i < raw.length; i++) {
      const item = raw[i];
      if (typeof item !== 'string' || item.length > itemMax ||
          CONTROL.test(item)) {
        log.debug("Leaving Agents.takeCapabilities(). Rejected.");
        return { ok: false };
      }
      const text = item.trim();
      if (!text) {
        log.debug("Leaving Agents.takeCapabilities(). Rejected.");
        return { ok: false };
      }
      if (!seen[text]) {
        seen[text] = true;
        value.push(text);
      }
    }
    log.debug("Leaving Agents.takeCapabilities(). " + value.length);
    return { ok: true, value: value, absent: false };
  }

  /**
   * A capability list on an update. Absent keeps the stored list.
   * An accepted empty list clears it.
   *
   * @param form - the body
   * @param current - the stored list
   * @returns the list to store, or a rejection
   */
  keepCapabilities(form: Json, current: string[]): CapOk | CapNo {
    const { log } = this.deps;
    log.debug("Entering Agents.keepCapabilities().");
    const read = this.takeCapabilities(form);
    if (!read.ok) {
      log.debug("Leaving Agents.keepCapabilities(). Rejected.");
      return read;
    }
    if (read.absent) {
      log.debug("Leaving Agents.keepCapabilities(). Kept.");
      return { ok: true, value: current.slice(), absent: true };
    }
    log.debug("Leaving Agents.keepCapabilities(). " +
      read.value.length);
    return read;
  }

  /**
   * An operator list. Absent stores none. An empty list stores none.
   * Each item is a person or a group in this realm: a team is named here,
   * because the sponsor is one person. An agent is not an operator.
   * Duplicates after resolution collapse.
   *
   * @param form - the body
   * @param current - the stored list, whose members may be sent back as
   *   they are, also one who is not in the directory any more
   * @returns the distinguished names, or a rejection
   */
  takeOperators(form: Json, current: string[] = []): CapOk | CapNo {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.takeOperators().");
    if (!Agents.present(form, 'operators')) {
      log.debug("Leaving Agents.takeOperators(). Absent.");
      return { ok: true, value: [], absent: true };
    }
    const raw = form.operators;
    if (!Array.isArray(raw) ||
        raw.length > properties.AGENT_OPERATOR_MAX) {
      log.debug("Leaving Agents.takeOperators(). Rejected.");
      return { ok: false };
    }
    const value: string[] = [];
    for (let i = 0; i < raw.length; i++) {
      const item = raw[i];
      if (typeof item !== 'string' || !item.trim() ||
          CONTROL.test(item)) {
        log.debug("Leaving Agents.takeOperators(). Rejected.");
        return { ok: false };
      }
      const found = current.indexOf(item.trim()) >= 0
        ? { kind: 'person', dn: item.trim() } : this.principal(item.trim());
      if ((found.kind !== 'person' && found.kind !== 'group') ||
          !found.dn) {
        log.debug("Leaving Agents.takeOperators(). Not a person.");
        return { ok: false };
      }
      if (value.indexOf(found.dn) < 0) {
        value.push(found.dn);
      }
    }
    log.debug("Leaving Agents.takeOperators(). " + value.length);
    return { ok: true, value: value, absent: false };
  }

  /**
   * An operator list on an update. Absent keeps the stored list.
   *
   * @param form - the body
   * @param current - the stored list
   * @returns the list to store, or a rejection
   */
  keepOperators(form: Json, current: string[]): CapOk | CapNo {
    const { log } = this.deps;
    log.debug("Entering Agents.keepOperators().");
    const read = this.takeOperators(form, current);
    if (!read.ok) {
      log.debug("Leaving Agents.keepOperators(). Rejected.");
      return read;
    }
    if (read.absent) {
      log.debug("Leaving Agents.keepOperators(). Kept.");
      return { ok: true, value: current.slice(), absent: true };
    }
    log.debug("Leaving Agents.keepOperators().");
    return read;
  }

  /**
   * The agent hosts a body names (#3695), by id. Absent keeps the stored
   * list, and an empty list clears it.
   *
   * EACH HOST NEWLY NAMED HAS TO BE IN THIS REALM'S REGISTER NOW, and is
   * looked up in the ambient realm only (`agent_hosts.ts`, `get()`): a host
   * of another realm is not there, and is refused as one that does not exist
   * (STS-AGENT-1060). One the agent already names is kept even after its
   * host is deleted, because the register says nothing about a host that is
   * gone and a deleted host runs nothing (`agent_proof.ts`, `liveHost()`).
   *
   * @param form - the body
   * @param current - the stored list
   * @returns the list to store and the hosts it adds, or the refusal
   */
  takeHosts(form: Json, current: string[]): { ok: true, value: string[],
      added: Json[] } | { ok: false, result: Json } {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.takeHosts().");
    if (!Agents.present(form, 'host')) {
      log.debug("Leaving Agents.takeHosts(). Absent.");
      return { ok: true, value: current.slice(), added: [] };
    }
    const raw = typeof form.host === 'string' ? [form.host] : form.host;
    if (!Array.isArray(raw) || raw.length > properties.AGENT_HOST_MAX ||
        raw.some((one: unknown) => typeof one !== 'string' ||
          !one.trim() || one.length > 128 || CONTROL.test(one))) {
      log.debug("Leaving Agents.takeHosts(). Rejected.");
      return { ok: false, result: this.refuse('STS-AGENT-0007',
        'The hosts were rejected.') };
    }
    const value: string[] = [];
    const added: Json[] = [];
    for (const one of raw as string[]) {
      const id = one.trim();
      if (value.indexOf(id) >= 0) {
        continue;
      }
      if (current.indexOf(id) < 0) {
        const got = require('./agent_hosts').get(id, false);
        if (!got || got.ok !== true || !got.host) {
          log.debug("Leaving Agents.takeHosts(). No such host.");
          return { ok: false, result: this.refuse('STS-AGENT-1060',
            NO_SUCH_HOST) };
        }
        added.push(got.host);
      }
      value.push(id);
    }
    log.debug("Leaving Agents.takeHosts(). " + value.length);
    return { ok: true, value: value, added: added };
  }

  /**
   * Whether this caller may name these hosts for this agent (#3695). NAMING
   * A HOST IS JUDGED AS BINDING ITS APPLICATION: an agent with no OAuth
   * client of its own acts through the application of the host it names, so
   * whoever names the host binds that application to the agent, and the
   * access-control policy's rule for binding a client (`bind-credential`,
   * `xacml/agent_admin_rules.ts`) decides, with the application's own state.
   * An agent's owner or operator names only a host whose application they
   * own and that is open to its owners; an administrator names any but one
   * of this service's own. A host's owners and operators are not asked: what
   * the agent may do is not theirs to change.
   *
   * @param held - the agent, or one being made
   * @param act - `create` or `update`
   * @param added - the hosts newly named, as the register's views
   * @param caller - who asks
   * @returns the refusal, or null
   */
  private hostsRefusal(held: Held, act: string, added: Json[],
      caller: Caller): Json | null {
    const { log } = this.deps;
    log.debug("Entering Agents.hostsRefusal().");
    for (const host of added) {
      const application = String(host.application || host.clientId || '');
      const refused = this.bindingRefusal(held, act, 'oauth-client',
        application, caller);
      if (refused) {
        log.debug("Leaving Agents.hostsRefusal(). Refused.");
        return refused;
      }
    }
    log.debug("Leaving Agents.hostsRefusal().");
    return null;
  }

  /**
   * An expiry. Empty clears it. Anything else must be an ISO-8601
   * instant in UTC.
   *
   * @param raw - the sent value
   * @returns the instant, or a rejection
   */
  static readExpiry(raw: unknown): TextOk | TextNo {
    helpers.log.debug("Entering Agents.readExpiry().");
    if (raw === undefined || raw === null) {
      helpers.log.debug("Leaving Agents.readExpiry(). Clear.");
      return { ok: true, value: '' };
    }
    const text = String(raw);
    if (CONTROL.test(text) || text.length > 64) {
      helpers.log.debug("Leaving Agents.readExpiry(). Rejected.");
      return { ok: false };
    }
    const trimmed = text.trim();
    if (!trimmed) {
      helpers.log.debug("Leaving Agents.readExpiry(). Clear.");
      return { ok: true, value: '' };
    }
    const at = Date.parse(trimmed);
    if (!ISO.test(trimmed) || !isFinite(at)) {
      helpers.log.debug("Leaving Agents.readExpiry(). Not an instant.");
      return { ok: false };
    }
    helpers.log.debug("Leaving Agents.readExpiry().");
    return { ok: true, value: trimmed };
  }

  /**
   * An expiry on an update: absent keeps the stored instant.
   *
   * @param form - the body
   * @param current - the stored instant
   * @returns the instant to store, or a rejection
   */
  keepExpiry(form: Json, current: string): TextOk | TextNo {
    const { log } = this.deps;
    log.debug("Entering Agents.keepExpiry().");
    if (!Agents.present(form, 'expiresAt')) {
      log.debug("Leaving Agents.keepExpiry(). Kept.");
      return { ok: true, value: current };
    }
    const read = Agents.readExpiry(form.expiresAt);
    log.debug("Leaving Agents.keepExpiry(). " + read.ok);
    return read;
  }

  /**
   * Whether a person lookup is the refusal to return.
   *
   * A type predicate, so `result` is visible where `ok` is false.
   * `strict` is off, and `!person.ok` does not narrow this union.
   *
   * @param person - the lookup
   * @returns true when the caller should return `person.result`
   */
  static isRefusal(person: PersonOk | PersonNo): person is PersonNo {
    helpers.log.debug("Entering Agents.isRefusal().");
    const out = person.ok === false;
    helpers.log.debug("Leaving Agents.isRefusal(). " + out);
    return out;
  }

  /**
   * The principal a value names, or the refusal.
   *
   * An agent distinguished name is refused before a person, group,
   * or application lookup. A bare name is a person, then a group,
   * then an application. Empty is a missing principal, not a clear:
   * an update cannot drop its owner.
   *
   * @param form - the body
   * @param which - `owner` or `sponsor`
   * @param required - true on a create, where an omitted field is missing
   * @param current - the stored DN, kept when an update omits the field
   * @returns the DN, or the refusal
   */
  namedPerson(form: Json, which: string, required: boolean,
      current: string): PersonOk | PersonNo {
    const { log } = this.deps;
    log.debug("Entering Agents.namedPerson(). " + which);
    const code = PERSON_CODE[which];
    if (!Agents.present(form, which)) {
      if (!required) {
        log.debug("Leaving Agents.namedPerson(). Kept.");
        return { ok: true, dn: current };
      }
      const refused = this.refuse(code, MISSING_PERSON[which]);
      log.debug("Leaving Agents.namedPerson(). Missing.");
      return { ok: false, result: refused };
    }
    const raw = form[which];
    const text = raw === undefined || raw === null ? '' : String(raw);
    if (!text.trim()) {
      const refused = this.refuse(code, MISSING_PERSON[which]);
      log.debug("Leaving Agents.namedPerson(). Empty.");
      return { ok: false, result: refused };
    }
    if (text.length > 1024 || CONTROL.test(text)) {
      const refused = this.refuse(code, NOT_PERSON[which]);
      log.debug("Leaving Agents.namedPerson(). Rejected.");
      return { ok: false, result: refused };
    }
    // The one who is stored may be sent back, also one who is not in the
    // directory any more: an update that does not change them is not the act
    // that names one.
    if (!required && current && text.trim() === current) {
      log.debug("Leaving Agents.namedPerson(). The one who is stored.");
      return { ok: true, dn: current };
    }
    const found = this.principal(text.trim());
    if (which === 'sponsor' && found.kind !== 'agent' &&
        found.dn !== current && !governance.stands(found.dn)) {
      const refused = this.refuse(code, NOT_PERSON[which]);
      log.debug("Leaving Agents.namedPerson(). No enabled person.");
      return { ok: false, result: refused };
    }
    if (found.kind === 'agent') {
      const refused = this.refuse('STS-AGENT-0004', SELF_ADMIN);
      log.debug("Leaving Agents.namedPerson(). An agent.");
      return { ok: false, result: refused };
    }
    if ((found.kind !== 'person' && found.kind !== 'group' &&
        found.kind !== 'application') || !found.dn) {
      const refused = this.refuse(code, NOT_PERSON[which]);
      log.debug("Leaving Agents.namedPerson(). Not a principal.");
      return { ok: false, result: refused };
    }
    log.debug("Leaving Agents.namedPerson(). " + found.kind);
    return { ok: true, dn: found.dn };
  }

  /**
   * Who a value names: an agent, a person, a group, or an application.
   *
   * An agent distinguished name is decided first, by the directory's
   * own person rule, before a group or an application is asked.
   *
   * @param value - a name or a distinguished name
   * @returns the kind and the distinguished name
   */
  principal(value: string): Principal {
    const { log } = this.deps;
    log.debug("Entering Agents.principal().");
    const found = this.person(value);
    if (found.kind === 'agent' || found.kind === 'person') {
      log.debug("Leaving Agents.principal(). " + found.kind);
      return found;
    }
    const group = this.groupDn(value);
    if (group) {
      log.debug("Leaving Agents.principal(). A group.");
      return { kind: 'group', dn: group };
    }
    const application = this.applicationDn(value);
    if (application) {
      log.debug("Leaving Agents.principal(). An application.");
      return { kind: 'application', dn: application };
    }
    log.debug("Leaving Agents.principal(). None.");
    return { kind: 'none', dn: '' };
  }

  /**
   * The group a value names, or empty.
   *
   * A distinguished name is read as a group. A bare name is the
   * group's display name. The agents container is not asked here:
   * an agent distinguished name was already refused.
   *
   * @param value - a display name or a distinguished name
   * @returns the group's distinguished name, or empty; it throws where the
   *   directory cannot be read
   */
  groupDn(value: string): string {
    const { log } = this.deps;
    log.debug("Entering Agents.groupDn().");
    const text = String(value || '').trim();
    let dn = '';
    if (!text) {
      log.debug("Leaving Agents.groupDn(). Empty.");
      return '';
    }
    try {
      // The directory, not a new hook: groupDnFor and readGroupEntry
      // are already how a group is resolved. Loaded here so this
      // module's require does not run the directory's load.
      const ldap = require('../ldap/ldap_server');
      const named = text.indexOf('=') >= 0 && text.indexOf(',') >= 0;
      const entry = named ?
        ldap.readGroupEntry(text) :
        ldap.readGroupEntry(ldap.groupDnFor(text));
      dn = entry && entry.dn ? String(entry.dn) : '';
    } catch (e) {
      // Nobody can say that it is no group.
      log.debug("Caught in Agents.groupDn(): " +
        ((e && (e as Error).message) || e));
      throw e;
    }
    log.debug("Leaving Agents.groupDn(). " + (dn ? 'Found.' : 'None.'));
    return dn;
  }

  /**
   * The application a value names, or empty.
   *
   * A distinguished name is an application when the directory's
   * owner rule says so. A bare name is a client id or the
   * application's identifier.
   *
   * @param value - a client id, an identifier, or a distinguished name
   * @returns the application's distinguished name, or empty
   */
  applicationDn(value: string): string {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.applicationDn().");
    const text = String(value || '').trim();
    if (!text) {
      log.debug("Leaving Agents.applicationDn(). Empty.");
      return '';
    }
    if (text.indexOf('=') >= 0 && text.indexOf(',') >= 0) {
      const owned = credentials.agentStore('ownerOf', [text]);
      const dn = owned && owned.kind === 'application' ?
        String(owned.dn || '') : '';
      log.debug("Leaving Agents.applicationDn(). " +
        (dn ? 'A distinguished name.' : 'Not an application.'));
      return dn;
    }
    const found = credentials.agentStore('applicationDnOf', [text]);
    const dn = found ? String(found) : '';
    log.debug("Leaving Agents.applicationDn(). " +
      (dn ? 'Found.' : 'None.'));
    return dn;
  }

  /**
   * Who a value names, through the directory's own person rule.
   *
   * @param value - a username or a distinguished name
   * @returns `person`, `agent` or `none`, and the person's DN, subject and
   *   username, read from the one entry
   */
  person(value: string): Principal {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.person().");
    const found = credentials.agentStore('resolveAgentPerson', [value]) ||
      { kind: 'none', dn: '' };
    const kind = String(found.kind || 'none');
    const dn = kind === 'person' ? String(found.dn || '') : '';
    const out: Principal = {
      kind: kind === 'person' || kind === 'agent' ? kind : 'none',
      dn: dn
    };
    if (dn) {
      out.subject = String(found.subject || '');
      out.username = String(found.username || '');
    }
    log.debug("Leaving Agents.person(). " + out.kind);
    return out;
  }

  /**
   * Every agent, read through the concept. The container is not one.
   *
   * WHOM EACH NAMES IS AS IT IS STORED (`agent_party.ts`) and not where they
   * are now, which is a read of the directory for each: the caller asks it
   * of the agents it shows, by `one()`.
   *
   * @returns the agents
   */
  entries(): Held[] {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.entries().");
    const rows = credentials.agentStore('listAgentEntries', []) || [];
    const out: Held[] = [];
    const self = this;
    rows.forEach(function (row: Json): void {
      const held = self.heldOf(row || {});
      if (held) {
        out.push(held);
      }
    });
    log.debug("Leaving Agents.entries(). " + out.length);
    return out;
  }

  /**
   * Every agent's id, in order, for a walk that reads one at a time.
   *
   * @returns the ids
   * @throws when there is no directory to ask
   */
  ids(): string[] {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.ids().");
    const out = credentials.agentStore('agentEntryIds', []);
    if (!Array.isArray(out)) {
      const problem = new Error(REGISTER_UNREADABLE);
      this.deps.errorCodes.mark(problem, UNREADABLE_CODE);
      log.debug("Leaving Agents.ids(). Not known.");
      throw problem;
    }
    log.debug("Leaving Agents.ids(). " + out.length);
    return out;
  }

  /**
   * Every agent as `viewOf()` shows it, for a caller that pages the whole
   * register itself (`scim/scim_agents.ts`).
   *
   * @returns the views
   */
  views(): Json[] {
    const { log } = this.deps;
    log.debug("Entering Agents.views().");
    log.debug("Leaving Agents.views().");
    const seen = new Map<string, string>();
    const now = function (stored: string): string {
      const dn = seen.get(stored) || agentParty.now(stored);
      seen.set(stored, dn);
      return dn;
    };
    return this.entries().map((held: Held): Json => {
      const view = this.viewOf(held);
      return Object.assign(view, { owner: held.owner ? now(held.owner) : null,
        sponsor: held.sponsor ? now(held.sponsor) : null,
        operators: held.operators.map(now) },
      view.deputy ? { deputy: now(view.deputy) } : {});
    });
  }

  /**
   * What one entry records, for the directory's index: a slot for each
   * credential reference and attestation digest, or `slots` null and the
   * raw text where the records cannot be parsed. It reads the entry given
   * and nothing else, because the index keeps the answer. `until` is when
   * the agent stops being present: 0 for one that has ended, and Infinity
   * for one that does not expire.
   *
   * @param row - `{ dn, attributes }` from the directory
   * @returns `{ slots, until }` or `{ slots: null, raw, until }`
   */
  recordedSlots(row: Json):
      { slots: string[] | null, raw?: string, until?: number } {
    const { log } = this.deps;
    log.debug("Entering Agents.recordedSlots().");
    const held = this.heldOf(row || {});
    if (!held) {
      log.debug("Leaving Agents.recordedSlots(). Not an agent.");
      return { slots: [] };
    }
    const until = ['expired', 'revoked', 'terminated']
      .indexOf(held.lifecycle) >= 0 ? 0
      : (Date.parse(held.expiresAt) || Infinity);
    const bundle = Agents.bundle(held.records);
    if (!bundle) {
      log.debug("Leaving Agents.recordedSlots(). Unreadable.");
      return { slots: null, raw: held.records, until: until };
    }
    const runs = bundle.credentials.filter(function (cred: Cred): boolean {
      return STANDING.indexOf(cred.status) >= 0 &&
        (cred.kind === 'oauth-client' || cred.kind === OUTSIDE);
    }).map(function (cred: Cred): string {
      return cred.kind === OUTSIDE
        ? Agents.platformRef(cred.issuer, cred.tenant)
        : Agents.clientRef(cred.ref);
    }).concat(held.hosts.map(function (id: string): string {
      // It runs on each host it names (#3695), whose page lists it.
      return Agents.hostRef(id);
    }));
    const filed = governance.filedUnder(held);
    const waits = filed.filter((one) => one[0] === 'waiting');
    const slots = bundle.credentials.map(function (cred: Cred): string {
      return Agents.slotOf(cred.kind, cred.ref);
    }).concat(bundle.attestations.map(function (att: Attestation): string {
      return Agents.slotOf(DIGEST_SLOT, att.digest);
    })).concat(bundle.credentials.filter(function (cred: Cred): boolean {
      return !!cred.platform;
    }).map(function (cred: Cred): string {
      return Agents.slotOf(PLATFORM_SLOT, String(cred.platform));
    })).concat(bundle.credentials.filter(function (cred: Cred): boolean {
      return cred.kind === OUTSIDE;
    }).map(function (cred: Cred): string {
      return Agents.slotOf(SUBJECT_SLOT, String(cred.subject));
    })).concat(runs.map(function (ref: string): string {
      return Agents.slotOf(RUNS_SLOT, ref);
    })).concat(held.hosts.map(function (id: string): string {
      return Agents.slotOf(HOST_SLOT, id);
    })).concat(this.stewardsOf(held).map(function (dn: string): string {
      return Agents.slotOf(STEWARD_SLOT, dnKey(dn));
    })).concat(filed.map(function (one): string {
      return Agents.slotOf(one[0], one[1]);
    })).concat(...waits.map((one) => runs.map((ref) =>
      Agents.waitingRunsSlot(one[1], ref))));
    log.debug("Leaving Agents.recordedSlots(). " + slots.length);
    return { slots: slots, until: until };
  }

  /**
   * How many agents of this realm have not ended: neither revoked, nor
   * terminated, nor past their expiry. The directory's index says it.
   *
   * @returns the count
   */
  presentCount(): number {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.presentCount().");
    const n = Number(credentials.agentStore('presentAgentCount',
      [(row: Json) => this.recordedSlots(row), Date.now()])) || 0;
    log.debug("Leaving Agents.presentCount(). " + n);
    return n;
  }

  /**
   * The agent a name is, for the statistics: an id, a `urn:uuid:` or a
   * distinguished name under `ou=agents` that the register holds. A person,
   * a client id and any other workload are none.
   *
   * @param name - what a party was called
   * @returns the id and whether the entry says it was counted, or null
   */
  counted(name: unknown): { id: string, counted: boolean } | null {
    const { log, credentials, map } = this.deps;
    log.debug("Entering Agents.counted().");
    const text = String(name || '').trim();
    const dn = /^cn=([^,]+),\s*ou=agents(,|$)/i.exec(text);
    const id = (dn ? dn[1] : text.replace(/^urn:uuid:/i, '')).toLowerCase();
    const row = /^[0-9a-z-]{1,128}$/.test(id)
      ? credentials.agentStore('readAgentEntry', [id]) : null;
    if (!row || !row.attributes) {
      log.debug("Leaving Agents.counted(). No agent.");
      return null;
    }
    log.debug("Leaving Agents.counted(). An agent.");
    return { id: id,
             counted: !!map.fieldOf('Agent', 'counted', row.attributes) };
  }

  /**
   * Writes on an entry that it has been counted, for one an LDAP client
   * added.
   *
   * @param id - the agent's id
   */
  markCounted(id: string): void {
    const { log } = this.deps;
    log.debug("Entering Agents.markCounted().");
    const held = this.one(id);
    if (held) {
      this.write(held);
    }
    log.debug("Leaving Agents.markCounted(). " + !!held);
  }

  /**
   * The one agent an OAuth client is a credential of, whatever the
   * credential's state, for counting what that client was answered.
   *
   * @param clientId - the client a request named
   * @returns the agent's id, or ''
   */
  holderOfClient(clientId: string): string {
    const { log } = this.deps;
    log.debug("Entering Agents.holderOfClient().");
    const known = this.clientHolders(String(clientId || '').trim());
    const holders = known.holders.concat(known.inherited);
    log.debug("Leaving Agents.holderOfClient(). " + holders.length);
    return holders.length === 1 ? holders[0].identifier : '';
  }

  /**
   * The one agent an OAuth client is a credential of, found as every door
   * finds it (`clientHolders()`: as named, or under another name of the
   * client's application entry), and whether that agent still holds it
   * under a credential that is not revoked. Throws as `clientHolders()` does,
   * and when the agent's credentials cannot be read.
   *
   * @param clientId - the client a request named
   * @returns the agent's id, or '' where no one agent records it, and
   *   whether a credential of it is not revoked
   */
  clientStanding(clientId: string): { agentId: string, kept: boolean } {
    const { log } = this.deps;
    log.debug("Entering Agents.clientStanding().");
    const known = this.clientHolders(String(clientId || '').trim());
    // One agent may be found under several names, as agentForOauthClient()
    // counts it.
    const ids: string[] = [];
    known.holders.forEach(function (one: Held): void {
      if (one.identifier && ids.indexOf(one.identifier) < 0) {
        ids.push(one.identifier);
      }
    });
    if (ids.length !== 1) {
      log.debug("Leaving Agents.clientStanding(). " + ids.length +
        ' agents.');
      return { agentId: '', kept: false };
    }
    const records = known.holders.filter(function (one: Held): boolean {
      return one.identifier === ids[0];
    });
    const held = records[0];
    const bundle = Agents.bundle(held.records);
    if (!bundle) {
      log.debug("Leaving Agents.clientStanding(). Unreadable.");
      throw new Error('the credentials of an agent could not be read');
    }
    const kept = bundle.credentials.some(function (cred: Cred): boolean {
      return cred.kind === 'oauth-client' &&
        known.refs.indexOf(cred.ref) >= 0 && cred.status !== 'revoked';
    });
    log.debug("Leaving Agents.clientStanding(). " + kept);
    return { agentId: held.identifier, kept: kept };
  }

  /**
   * The OAuth client an agent of this realm has, for a protocol that names a
   * party by its application. One in use comes before one that is not.
   *
   * @param name - the agent's id, or `urn:uuid:` and the id
   * @returns the client id, or '' where there is no such agent or it has none
   */
  clientOf(name: string): string {
    const { log } = this.deps;
    log.debug("Entering Agents.clientOf().");
    const id = String(name || '').replace(/^urn:uuid:/i, '').toLowerCase();
    const held = this.one(id);
    const bundle = held ? Agents.bundle(held.records) : null;
    const refs = (bundle ? bundle.credentials : []).filter(
      (cred: Cred) => cred.kind === 'oauth-client' &&
        cred.status !== 'revoked');
    const used = refs.filter((cred: Cred) => cred.status === 'active');
    // One that has none of its own has its host's (#3695).
    const inherited = !refs.length && held ? this.inheritedOf(held) : [];
    log.debug("Leaving Agents.clientOf(). " + refs.length);
    return refs.length ? (used[0] || refs[0]).ref
      : (inherited.length ? inherited[0].ref : '');
  }

  /**
   * Who may administer this agent besides an administrator: its owner and
   * its operators. The deputy is among them at all times: this says who has
   * anything to do with the agent, and the access-control policy says when a
   * deputy may do something.
   *
   * @param held - the agent
   * @returns their distinguished names
   */
  private stewardsOf(held: Held): string[] {
    const { log } = this.deps;
    log.debug("Entering Agents.stewardsOf().");
    log.debug("Leaving Agents.stewardsOf().");
    return [held.owner, held.governance.deputy].concat(held.operators)
      .filter(Boolean);
  }

  /**
   * An agent's ownership, for `common/ownership.ts`: the owners it answers
   * are the owner and the operators, and what an operator may not do is
   * the access-control policy's rule (`xacml/agent_admin_rules.ts`).
   *
   * @param id - the agent's id
   * @returns `{ id, dn, owners }`, or null when there is no such agent
   */
  ownership(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.ownership().");
    const held = this.one(String(id || ''));
    log.debug("Leaving Agents.ownership(). " + !!held);
    return held ? { id: held.identifier, dn: held.dn,
      owners: this.stewardsOf(held) } : null;
  }

  /**
   * Who an agent names, each on its own, for the access-control policy.
   *
   * @param id - the agent's id
   * @returns the owner, the operators and the lifecycle, or null when there
   *   is no such agent
   */
  stewards(id: string): { id: string, owner: string[], operator: string[],
      deputy: string[], sponsor: string[], state: string[] } | null {
    const { log } = this.deps;
    log.debug("Entering Agents.stewards().");
    const held = this.one(String(id || ''));
    log.debug("Leaving Agents.stewards(). " + !!held);
    return held ? { id: held.identifier, owner: [held.owner].filter(Boolean),
      operator: held.operators.slice(),
      deputy: [held.governance.deputy].filter(Boolean),
      sponsor: [held.sponsor].filter(Boolean),
      state: [held.lifecycle] } : null;
  }

  /**
   * The agents a person is the deputy of, from the directory's index.
   *
   * @param dn - the person
   * @returns the agents, by name
   */
  deputisedBy(dn: string): Held[] {
    const { log } = this.deps;
    log.debug("Entering Agents.deputisedBy().");
    const key = dnKey(dn);
    const out = (dn ? this.holders(STEWARD_SLOT, key) : [])
      .filter((held) => !!held.governance.deputy &&
        dnKey(held.governance.deputy) === key)
      .sort((a, b) => (a.displayName || a.identifier)
        .localeCompare(b.displayName || b.identifier));
    log.debug("Leaving Agents.deputisedBy(). " + out.length);
    return out;
  }

  /**
   * The agents a person or their groups own, operate or stand in for, from
   * the directory's index. Whether that lets them do anything is the
   * policy's to say.
   *
   * @param keys - the compared form of the person's DN and of each group's
   * @returns the agents, each once, by id
   */
  stewardedBy(keys: string[]): Held[] {
    const { log } = this.deps;
    log.debug("Entering Agents.stewardedBy().");
    const found = new Map<string, Held>();
    keys.forEach((key) => {
      this.holders(STEWARD_SLOT, key).forEach((held) =>
        found.set(held.identifier, held));
    });
    log.debug("Leaving Agents.stewardedBy(). " + found.size);
    return Array.from(found.values()).sort((a, b) =>
      a.identifier < b.identifier ? -1 : 1);
  }

  /**
   * Whether any of these distinguished names owns or operates an agent,
   * from the directory's index.
   *
   * @param dns - a person's distinguished name and their groups'
   * @returns whether one does
   */
  ownsAny(dns: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.ownsAny().");
    const yes = dns.some((dn) =>
      this.holders(STEWARD_SLOT, dnKey(dn)).length > 0);
    log.debug("Leaving Agents.ownsAny(). " + yes);
    return yes;
  }

  /**
   * One reference as the directory's index files it.
   *
   * @param kind - the credential kind, or the attestation digest's
   * @param ref - the reference
   * @returns the slot
   */
  static slotOf(kind: string, ref: string): string {
    helpers.log.debug("Entering Agents.slotOf().");
    helpers.log.debug("Leaving Agents.slotOf().");
    return kind + '\u0000' + ref;
  }

  /**
   * An outside platform's workload as ONE reference (#3028).
   *
   * `sub` is unique only under the issuer that minted it
   * (draft-carleton-workload-authz-grant-02 section 4), so the two are one
   * name. It is a JSON array and not the two joined: no separator can be
   * kept out of both, and quoting leaves one reading. Nothing is trimmed or
   * folded, because both are compared as exact strings.
   *
   * THE MIDDLE MEMBER IS THE TENANT'S. Where one issuer serves several
   * tenants the namespace is the REGISTRATION, the issuer and the value of
   * the claim that tells its tenants apart (section 6.3), and that value goes
   * there. A reference stored without one is the issuer whole.
   *
   * @param issuer - the issuer identifier
   * @param subject - the subject under it
   * @param tenant - the tenant's value, where the issuer has several
   * @returns the reference
   */
  static pairRef(issuer: string, subject: string, tenant?: string): string {
    helpers.log.debug("Entering Agents.pairRef().");
    helpers.log.debug("Leaving Agents.pairRef().");
    return JSON.stringify([issuer, tenant || '', subject]);
  }

  /**
   * The agents recording this reference, whatever the credential's status,
   * from the directory's index: the register is not read.
   *
   * IT THROWS WHERE THE ANSWER IS NOT KNOWN, marked STS-AGENT-0350: no
   * directory to ask, or an agent whose records cannot be parsed and that
   * names this reference. "No agent holds it" is what lets a client be an
   * ordinary one, so it is never guessed.
   *
   * @param kind - the credential kind, or the attestation digest's
   * @param ref - the canonical reference
   * @returns the agents
   */
  holders(kind: string, ref: string): Held[] {
    const { log, credentials, errorCodes: codes } = this.deps;
    log.debug("Entering Agents.holders().");
    const self = this;
    const quoted = JSON.stringify(ref);
    const answer = credentials.agentStore('agentEntriesBySlot', [
      Agents.slotOf(kind, ref), quoted.slice(1, -1),
      function (row: Json): Json {
        return self.recordedSlots(row);
      }]);
    if (!answer || answer.unreadable) {
      const problem = new Error(REGISTER_UNREADABLE);
      codes.mark(problem, UNREADABLE_CODE);
      log.debug("Leaving Agents.holders(). Not known.");
      throw problem;
    }
    const out: Held[] = [];
    answer.rows.forEach(function (row: Json): void {
      const held = self.heldOf(row);
      if (held) {
        out.push(held);
      }
    });
    log.debug("Leaving Agents.holders(). " + out.length);
    return out;
  }

  /**
   * Some of the agents filed under a word, for a job that does something to
   * each. The rest of the register is not read. An entry nobody can parse is
   * left out: every door refuses it, and it does not keep the job from the
   * others.
   *
   * @param kind - `review` or `pause` (`agent_governance.ts`,
   *   `filedUnder()`)
   * @param ref - the day, or the word
   * @param limit - the most to read; 0 is all of them
   * @returns the agents
   */
  filed(kind: string, ref: string, limit: number): Held[] {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.filed(). " + kind + ' ' + ref);
    const answer = credentials.agentStore('agentEntriesBySlot', [
      Agents.slotOf(kind, ref), '\u0000',
      (row: Json): Json => this.recordedSlots(row), limit]);
    if (!answer) {
      const problem = new Error(REGISTER_UNREADABLE);
      this.deps.errorCodes.mark(problem, UNREADABLE_CODE);
      log.debug("Leaving Agents.filed(). Not known.");
      throw problem;
    }
    const out: Held[] = [];
    answer.rows.forEach((row: Json): void => {
      const held = this.heldOf(row);
      if (held) {
        out.push(held);
      }
    });
    log.debug("Leaving Agents.filed(). " + out.length);
    return out;
  }

  /**
   * A page of the agents that wait for somebody (#3271), from the
   * directory's index: only the page's entries are read.
   *
   * @param word - a word of `AgentGovernance.WAITING`
   * @param offset - the first one
   * @param limit - the most to read, at least 1
   * @returns the agents, and how many there are
   */
  waiting(word: string, offset: number, limit: number):
      { rows: Held[], total: number } {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.waiting(). " + word);
    const answer = credentials.agentStore('agentEntriesBySlot', [
      Agents.slotOf('waiting', word), '\u0000',
      (row: Json): Json => this.recordedSlots(row), limit, offset]);
    if (!answer) {
      const problem = new Error(REGISTER_UNREADABLE);
      this.deps.errorCodes.mark(problem, UNREADABLE_CODE);
      log.debug("Leaving Agents.waiting(). Not known.");
      throw problem;
    }
    const rows = answer.rows.map((row: Json) => this.heldOf(row))
      .filter((held: Held | null) => !!held) as Held[];
    log.debug("Leaving Agents.waiting(). " + answer.total);
    return { rows: rows, total: Number(answer.total) || 0 };
  }

  /**
   * The index's key for what waits under a word and runs through a client
   * or a platform (#3523).
   *
   * @param word - a word of `AgentGovernance.WAITING`
   * @param ref - `clientRef()` or `platformRef()`
   * @returns the slot
   */
  static waitingRunsSlot(word: string, ref: string): string {
    // Asked of every entry the index files: no Entering/Leaving pair, which
    // would drown the log.
    return Agents.slotOf(WAITING_RUNS_SLOT, JSON.stringify([word, ref]));
  }

  /**
   * A page of the agents that wait under a word and run through one of
   * these clients or platforms (#3523), from the directory's index: only
   * the page's entries are read, one slot after another. An agent that runs
   * through two of them is counted under each, and shown once on a page.
   *
   * @param word - a word of `AgentGovernance.WAITING`
   * @param refs - `clientRef()` and `platformRef()` of each
   * @param offset - the first one
   * @param limit - the most to read, at least 1
   * @returns the agents, and how many there are
   */
  waitingOn(word: string, refs: string[], offset: number, limit: number):
      { rows: Held[], total: number } {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.waitingOn(). " + word + ' ' + refs.length);
    const rows: Held[] = [];
    const seen = new Set<string>();
    let skip = offset;
    let total = 0;
    refs.forEach((ref) => {
      const room = limit - rows.length;
      const answer = credentials.agentStore('agentEntriesBySlot', [
        Agents.waitingRunsSlot(word, ref), '\u0000',
        (row: Json): Json => this.recordedSlots(row), Math.max(1, room),
        skip]);
      if (!answer) {
        const problem = new Error(REGISTER_UNREADABLE);
        this.deps.errorCodes.mark(problem, UNREADABLE_CODE);
        log.debug("Leaving Agents.waitingOn(). Not known.");
        throw problem;
      }
      answer.rows.slice(0, Math.max(0, room)).forEach((row: Json): void => {
        const held = this.heldOf(row);
        if (held && !seen.has(held.identifier)) {
          seen.add(held.identifier);
          rows.push(held);
        }
      });
      const here = Number(answer.total) || 0;
      skip = Math.max(0, skip - here);
      total += here;
    });
    log.debug("Leaving Agents.waitingOn(). " + total);
    return { rows: rows, total: total };
  }

  /**
   * What an agent that runs through an OAuth client is filed under.
   *
   * @param clientId - the client
   * @returns the word, for `running()`
   */
  static clientRef(clientId: unknown): string {
    // Asked of every entry the index files: no Entering/Leaving pair, which
    // would drown the log.
    return JSON.stringify(['client', String(clientId)]);
  }

  /**
   * What an agent that names an agent host is filed under (#3695).
   *
   * @param hostId - the host
   * @returns the word, for `running()`
   */
  static hostRef(hostId: unknown): string {
    // Asked of every entry the index files: no Entering/Leaving pair, which
    // would drown the log.
    return JSON.stringify(['host', String(hostId)]);
  }

  /**
   * What an agent of an outside platform is filed under.
   *
   * @param issuer - the platform's issuer
   * @param tenant - its tenant, or nothing
   * @returns the word, for `running()`
   */
  static platformRef(issuer: unknown, tenant: unknown): string {
    // Asked of every entry the index files: no Entering/Leaving pair, which
    // would drown the log.
    return JSON.stringify(['platform', String(issuer || ''),
      String(tenant || '')]);
  }

  /**
   * A page of the agents that run through one of these clients or platforms:
   * those with a credential of it that is active, or suspended and so may be
   * again. From the directory's index: only the page's entries are read. An
   * agent that runs through two of them is counted for each.
   *
   * @param refs - words of `clientRef()` and `platformRef()`
   * @param offset - the first one
   * @param limit - the most to read, at least 1
   * @returns the agents, and how many there are
   */
  running(refs: string[], offset: number, limit: number):
      { rows: Json[], total: number } {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.running(). " + refs.length);
    const rows: Json[] = [];
    let skip = offset;
    let total = 0;
    refs.forEach((ref) => {
      const room = limit - rows.length;
      const answer = credentials.agentStore('agentEntriesBySlot', [
        Agents.slotOf(RUNS_SLOT, ref), '\u0000',
        (row: Json): Json => this.recordedSlots(row), Math.max(1, room),
        skip]);
      if (!answer) {
        const problem = new Error(REGISTER_UNREADABLE);
        this.deps.errorCodes.mark(problem, UNREADABLE_CODE);
        log.debug("Leaving Agents.running(). Not known.");
        throw problem;
      }
      answer.rows.slice(0, Math.max(0, room)).forEach((row: Json): void => {
        const held = this.heldOf(row);
        if (held) {
          rows.push({ id: held.identifier, displayName: held.displayName,
            lifecycle: this.effective(held, Date.now()) });
        }
      });
      const here = Number(answer.total) || 0;
      skip = Math.max(0, skip - here);
      total += here;
    });
    log.debug("Leaving Agents.running(). " + total);
    return { rows: rows, total: total };
  }

  /**
   * How many agents a platform registration made that are not at the end of
   * their lifecycle. Throws as `holders()` does.
   *
   * @param platformId - the registration
   * @returns how many
   */
  madeBy(platformId: string): number {
    const { log } = this.deps;
    log.debug("Entering Agents.madeBy().");
    const out = this.holders(PLATFORM_SLOT, platformId).filter(
      function (held: Held): boolean {
        return held.lifecycle === 'quarantined' ||
          UPDATABLE.indexOf(held.lifecycle) >= 0;
      }).length;
    log.debug("Leaving Agents.madeBy(). " + out);
    return out;
  }

  /**
   * The agent an outside platform's workload is, from the pair it is known
   * by. A workload that was ever recorded is KNOWN, whatever became of the
   * credential or its agent: a retired workload does not come back as a new
   * one. Throws as `holders()` does.
   *
   * @param issuer - the issuer
   * @param subject - the subject under it
   * @param tenant - the tenant's value, or ''
   * @returns whether it is known; the one agent that records it, or '' for
   *   none or several; and whether the credential is active
   */
  workloadOf(issuer: string, subject: string, tenant: string):
      { known: boolean, agentId: string, active: boolean } {
    const { log } = this.deps;
    log.debug("Entering Agents.workloadOf().");
    const ref = Agents.pairRef(issuer, subject, tenant);
    const all = this.holders(OUTSIDE, ref);
    const live = all.filter(function (held: Held): boolean {
      const bundle = Agents.bundle(held.records);
      return !!bundle && bundle.credentials.some(function (cred: Cred) {
        return cred.kind === OUTSIDE && cred.ref === ref &&
          cred.status === 'active';
      });
    });
    const one = live.length === 1 ? live[0]
      : (!live.length && all.length === 1 ? all[0] : null);
    log.debug("Leaving Agents.workloadOf(). " + all.length);
    return { known: all.length > 0,
             agentId: one ? 'urn:uuid:' + one.identifier : '',
             active: live.length === 1 };
  }

  /**
   * One agent by the id this module assigned.
   *
   * The directory reads that entry. The list is not copied.
   *
   * @param id - the id
   * @returns the agent, or null
   */
  one(id: string): Held | null {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.one().");
    if (!id) {
      log.debug("Leaving Agents.one(). None.");
      return null;
    }
    const row = credentials.agentStore('readAgentEntry', [id]);
    const held = row && row.attributes ? this.heldOf(row) : null;
    if (!held || held.identifier !== id) {
      log.debug("Leaving Agents.one(). None.");
      return null;
    }
    log.debug("Leaving Agents.one(). Found.");
    return held;
  }

  /**
   * Whether this realm has an agent of this id, whatever its state.
   *
   * @param id - the agent's id
   * @returns whether it is registered; it throws when it cannot be read
   */
  registered(id: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.registered().");
    const yes = !!this.one(id);
    log.debug("Leaving Agents.registered(). " + yes);
    return yes;
  }

  /**
   * One directory row as the concept. An entry with no id is skipped.
   *
   * @param row - `{ dn, attributes }` from the directory
   * @returns the agent, or null
   */
  heldOf(row: { dn?: string, attributes?: Record<string, unknown>,
      bound?: Record<string, string> }): Held | null {
    const { log, map } = this.deps;
    log.debug("Entering Agents.heldOf().");
    const attributes = row.attributes || {};
    const concept = map.fromEntry('Agent', attributes,
      { derived: { realm: '' } });
    if (!concept.identifier) {
      log.debug("Leaving Agents.heldOf(). No identifier.");
      return null;
    }
    const created = map.fieldOf('DirectoryEntry', 'createTimestamp',
      attributes);
    const held: Held = {
      identifier: String(concept.identifier),
      dn: String(row.dn || ''),
      owner: String(concept.owner || ''),
      sponsor: String(concept.sponsor || ''),
      lifecycle: String(concept.lifecycle || ''),
      lifecycleChange: String(concept.lifecycleChange || ''),
      displayName: String(concept.displayName || ''),
      purpose: String(concept.purpose || ''),
      createdBy: String(concept.createdBy || ''),
      expiresAt: String(concept.expiresAt || ''),
      description: String(concept.description || ''),
      createdAt: created ? String(created) : '',
      records: String(concept.records || ''),
      capabilities: Array.isArray(concept.capabilities) ?
        concept.capabilities.slice() : [],
      operators: Array.isArray(concept.operators) ?
        concept.operators.slice() : [],
      hosts: Array.isArray(concept.hosts) ?
        concept.hosts.map(String).filter(Boolean) : [],
      approvalPolicy: String(concept.approvalPolicy || ''),
      unassessedRisk: String(concept.unassessedRisk || ''),
      compromised: String(concept.compromised || ''),
      requestSchemas: Array.isArray(concept.requestSchemas) ?
        concept.requestSchemas.slice() : [],
      responseSchemas: Array.isArray(concept.responseSchemas) ?
        concept.responseSchemas.slice() : [],
      governance: governance.fromConcept(concept)
    };
    if (row.bound) {
      held.bound = row.bound;
    }
    log.debug("Leaving Agents.heldOf(). " + held.identifier);
    return held;
  }

  /**
   * The agent as an answer sends it. An absent text is null.
   *
   * @param held - the agent
   * @returns the view
   */
  viewOf(held: Held): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.viewOf().");
    const now = Date.now();
    const effective = this.effective(held, now);
    const out = Object.assign({
      id: held.identifier,
      dn: held.dn || null,
      displayName: held.displayName || null,
      purpose: held.purpose || null,
      owner: held.owner || null,
      sponsor: held.sponsor || null,
      lifecycle: held.lifecycle || null,
      effectiveLifecycle: effective || null,
      expiresAt: held.expiresAt || null,
      createdBy: held.createdBy || null,
      createdAt: held.createdAt || null,
      description: held.description || null,
      lifecycleChange: Agents.changeView(held.lifecycleChange),
      credentials: this.credentialViews(held),
      attestations: this.attestationViews(held),
      capabilities: held.capabilities.slice(),
      operators: held.operators.slice(),
      host: held.hosts.slice(),
      approvalPolicy: held.approvalPolicy || null,
      unassessedRisk: held.unassessedRisk || null
    }, governance.viewOf(held.governance));
    log.debug("Leaving Agents.viewOf().");
    return out;
  }

  /**
   * Adds versions of its schemas to an agent (#3267). `agent_schemas.ts`
   * calls it, and nothing else adds one.
   *
   * @param id - the agent's id
   * @param all - every value of the two attributes, the stored ones first
   * @returns true when the directory stored them
   */
  addSchemas(id: string,
      all: { requestSchemas: string[], responseSchemas: string[] }): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.addSchemas().");
    const held = this.one(id);
    const ok = !!held && require('./protected_fields').appending(
      (): boolean => this.write(Object.assign({}, held, all)));
    log.debug("Leaving Agents.addSchemas(). " + ok);
    return ok;
  }

  /**
   * Replaces the entry with the concept's attributes.
   *
   * @param held - the agent
   * @returns true when the directory stored it
   */
  write(held: Held): boolean {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.write(). " + held.identifier);
    const before = this.counted(held.identifier);
    // An act that waited holds the entry as it was. A schema version stored
    // meanwhile is kept: nobody removes one (#3267).
    const now = before ? this.one(held.identifier) : null;
    const kept = now ? Object.assign({}, held, {
      requestSchemas: Array.from(new Set(
        now.requestSchemas.concat(held.requestSchemas))),
      responseSchemas: Array.from(new Set(
        now.responseSchemas.concat(held.responseSchemas))) }) : held;
    const ok = !!credentials.agentStore('writeAgentEntry',
      [held.identifier, Agents.attributesOf(kept), held.bound]);
    if (ok && before && !before.counted) {
      // An entry an LDAP client added, changed here for the first time.
      require('./agent_metrics').met(held.identifier);
    }
    log.debug("Leaving Agents.write(). " + ok);
    return ok;
  }

  /**
   * The list, or one agent when `agent` names an id.
   *
   * `total` counts every agent. `matched` counts the filter. The page
   * is that matched set. A lifecycle filter is matched on the lifecycle
   * a reader sees, so `expired` includes an active agent whose expiry
   * is past and `active` does not. An unknown lifecycle matches nothing.
   *
   * @param query - `q`, `lifecycle`, `owner`, `page`, `per`, `agent`
   * @returns `{ kind: 'list' | 'one' | 'missing', ... }`
   */
  list(query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.list().");
    const asked = String((query && query.agent) || '').trim();
    if (asked) {
      const held = asked.length > 128 ? null : this.one(asked);
      if (!held) {
        const missing = this.missing();
        log.debug("Leaving Agents.list(). Missing.");
        return missing;
      }
      const one = { kind: 'one', found: true, agent: this.viewOf(held) };
      log.debug("Leaving Agents.list(). One.");
      return one;
    }
    const all = this.entries();
    const q = String((query && query.q) || '').trim().toLowerCase();
    const life = String((query && query.lifecycle) || '').trim();
    const ownerAsked = String((query && query.owner) || '').trim();
    const now = Date.now();
    const who = ownerAsked ? this.principal(ownerAsked) :
      { kind: 'none', dn: '' };
    const ownerDn = (who.kind === 'person' || who.kind === 'group' ||
      who.kind === 'application') ? who.dn.toLowerCase() : '';
    const ownerKeys = ownerDn ? agentParty.keys(ownerDn) : [];
    // Part of a name is looked for in the name they had when they were named.
    const ownerText = ownerAsked && !ownerDn ? ownerAsked.toLowerCase() :
      '';
    const known = !life || STATES.indexOf(life) >= 0;
    const self = this;
    const matched = !known ? [] : all.filter(function (held: Held): boolean {
      const seen = self.effective(held, now);
      if (life && seen !== life) {
        return false;
      }
      if (ownerDn && held.owner.toLowerCase() !== ownerDn &&
          ownerKeys.indexOf(agentParty.AgentParty.keyOf(held.owner)) < 0) {
        return false;
      }
      if (ownerText &&
          held.owner.toLowerCase().indexOf(ownerText) < 0) {
        return false;
      }
      if (!q) {
        return true;
      }
      const hay = (held.identifier + '\n' + held.displayName + '\n' +
        held.purpose + '\n' + held.description).toLowerCase();
      return hay.indexOf(q) >= 0;
    });
    const ordered = matched.slice().sort(function (a: Held, b: Held): number {
      if (a.identifier < b.identifier) {
        return -1;
      }
      if (a.identifier > b.identifier) {
        return 1;
      }
      return 0;
    });
    const paging = this.pageOf(query, ordered.length);
    const page = ordered.slice(paging.offset,
      paging.offset + paging.perPage).map(function (held: Held): Json {
      return self.viewOf(self.one(held.identifier) || held);
    });
    const out = {
      kind: 'list',
      total: all.length,
      matched: ordered.length,
      filter: {
        q: String((query && query.q) || ''),
        lifecycle: String((query && query.lifecycle) || ''),
        owner: String((query && query.owner) || '')
      },
      agents: page,
      page: paging.page,
      pages: paging.pages,
      perPage: paging.perPage,
      agentsPaging: {
        page: paging.page,
        pages: paging.pages,
        perPage: paging.perPage,
        firstRow: paging.firstRow,
        lastRow: paging.lastRow,
        total: ordered.length,
        param: 'page',
        noun: 'agents'
      }
    };
    log.debug("Leaving Agents.list(). " + out.matched);
    return out;
  }

  /**
   * Everybody else a verified token speaks for: the agent it was issued to
   * act as, and every actor in its `act` chain.
   *
   * An actor whose `iss` is not the token's own issuer is that issuer's
   * name, so it is answered as the pair and never as a bare subject.
   * `/admin-api` and SCIM both build the actor `actorIsAgent()` judges from
   * this, so the two doors cannot come to differ.
   *
   * @param claims - the claims of a token this service verified, or null
   * @returns the names and the pairs
   */
  static partiesOf(claims: Json): (string | Pair)[] {
    helpers.log.debug("Entering Agents.partiesOf().");
    const out: (string | Pair)[] = [];
    if (claims && typeof claims.sts_agent === 'string') {
      out.push(claims.sts_agent);
    }
    let act = claims && claims.act;
    while (act && typeof act === 'object') {
      const sub = String(act.sub || '');
      if (act.iss && act.iss !== claims.iss) {
        out.push({ issuer: String(act.iss), subject: sub });
      } else {
        // Outside RFC 9700 mode the chain spells a client by its bare id,
        // which alone is nobody: it is asked as the client as well.
        out.push(sub);
        if (sub && !/^urn:sts:client:/i.test(sub)) {
          out.push('urn:sts:client:' + sub);
        }
      }
      act = act.act;
    }
    helpers.log.debug("Leaving Agents.partiesOf(). " + out.length);
    return out;
  }

  // Whether a name is a SPIFFE ID in the trust domain of exactly one realm,
  // which is the caller's own or the ambient one: a third realm's workload is
  // not what the caller's realm verified.
  private static oneRealms(party: string, realm: string): boolean {
    helpers.log.debug("Entering Agents.oneRealms().");
    const parsed = /^spiffe:/i.test(party) ? spiffeId.parse(party) : null;
    const realms = require('./realms');
    let holders: string[] = [];
    if (parsed && parsed.ok) {
      const authority = require('../spiffe/spiffe_ca');
      holders = realms.list().map((row: Json): string => String(row.id))
        .filter((id: string): boolean =>
          authority.trustDomain(id) === parsed.trustDomain);
    }
    helpers.log.debug("Leaving Agents.oneRealms(). " + holders.length);
    return holders.length === 1 &&
      (holders[0] === realm || holders[0] === realms.currentId());
  }

  /**
   * A caller by the names that mean them in the ambient realm. The username,
   * the client ids and the distinguished names of another realm's caller are
   * that realm's (`common/caller_identity.ts`). What is left of them here is
   * `urn:uuid:`, the pair of an issuer and a subject, and a SPIFFE ID whose
   * trust domain is their realm's or this one's, and no other's. Realms may
   * share a trust domain on purpose (`spiffe.trustDomain`), and an ID in a
   * shared one names a workload in each of them, so another realm's caller is
   * nobody by it. A caller that carries no realm is of none, and is left the
   * same.
   *
   * @param actor - the caller, with the `realm` that verified its credential
   * @returns the caller itself when it is of the ambient realm
   */
  static actorHere(actor: Actor): Actor {
    helpers.log.debug("Entering Agents.actorHere().");
    if (CallerIdentity.isHere(actor)) {
      helpers.log.debug("Leaving Agents.actorHere(). Of this realm.");
      return actor;
    }
    const anywhere = (party: string | Pair): boolean =>
      typeof party === 'object' || /^urn:uuid:/i.test(party) ||
      Agents.oneRealms(party, String(actor.realm || ''));
    const sub = String(actor.sub || '');
    helpers.log.debug("Leaving Agents.actorHere(). Of another realm.");
    return Object.assign({}, actor, { name: '', clientId: '',
      sub: anywhere(sub) ? sub : '',
      parties: (actor.parties || []).filter(anywhere) });
  }

  /**
   * Whether this actor is an agent and therefore does not administer
   * the register.
   *
   * EVERY PARTY THE TOKEN NAMES IS ASKED, not its subject alone: an agent
   * acting for the person who owns it presents a token whose subject is
   * that person, and is an agent still. A client id is matched only as a
   * stored OAuth credential and is never read as an agent id. An empty
   * name is nobody. It is asked of the ambient realm's agents.
   *
   * @param given - the token's subject, client and other parties
   * @returns true when the act is refused
   */
  actorIsAgent(given: Actor): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.actorIsAgent().");
    const actor = Agents.actorHere(given);
    const named: (string | Pair)[] = [actor.name, actor.sub];
    const yes = named.concat(actor.parties || [])
      .some((party) => this.partyIsAgent(party)) ||
      (!!actor.clientId &&
        this.idsHolding('oauth-client', actor.clientId).length > 0);
    log.debug("Leaving Agents.actorIsAgent(). " + yes);
    return yes;
  }

  /**
   * Whether one name a token carries is an agent: a distinguished name
   * under ou=agents, `urn:uuid:` of an agent's id, the id itself, a stored
   * SPIFFE ID, or `urn:sts:client:` of a stored OAuth client. A bare
   * username is not one. A name another issuer gave is an agent when the
   * pair of issuer and subject is stored.
   *
   * @param party - the name
   * @returns whether it is an agent
   */
  private partyIsAgent(party: string | Pair): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.partyIsAgent().");
    const yes = this.agentsOfParty(party).length > 0;
    log.debug("Leaving Agents.partyIsAgent(). " + yes);
    return yes;
  }

  /**
   * The ids of the agents a caller is, one for each party its credential
   * names: `actorIsAgent()`'s question, answered with which. An id read
   * out of a distinguished name may be no stored agent's.
   *
   * @param given - the token's subject, client and other parties
   * @returns the ids, each once
   */
  agentsOf(given: Actor): string[] {
    const { log } = this.deps;
    log.debug("Entering Agents.agentsOf().");
    const actor = Agents.actorHere(given);
    const named: (string | Pair)[] = [actor.name, actor.sub];
    const ids = named.concat(actor.parties || [])
      .reduce((all: string[], party) =>
        all.concat(this.agentsOfParty(party)), [])
      .concat(this.idsHolding('oauth-client', String(actor.clientId || '')));
    const out = Array.from(new Set(ids));
    log.debug("Leaving Agents.agentsOf(). " + out.length);
    return out;
  }

  // The ids of the agents that stored a credential, revoked included; for
  // an OAuth client, also the agents its application stands in for (#3695),
  // which are agents calling as much as the ones that stored it.
  private idsHolding(kind: string, ref: string): string[] {
    const { log } = this.deps;
    log.debug("Entering Agents.idsHolding().");
    const stored = kind && ref ? this.holders(kind, ref) : [];
    const out = stored.concat(kind === 'oauth-client' && ref
      ? this.inheritorsOf(ref, stored) : []).map((held) => held.identifier);
    log.debug("Leaving Agents.idsHolding(). " + out.length);
    return out;
  }

  // The ids of the agents one name is.
  private agentsOfParty(party: string | Pair): string[] {
    const { log } = this.deps;
    log.debug("Entering Agents.agentsOfParty().");
    if (typeof party === 'object') {
      // Another issuer's name is asked with its issuer and never alone.
      const outside = this.outsidersHolding(party);
      log.debug("Leaving Agents.agentsOfParty(). A pair: " + outside.length);
      return outside;
    }
    const text = String(party || '').trim();
    const after = function (prefix: string): string {
      return text.toLowerCase().indexOf(prefix) === 0 ?
        text.slice(prefix.length) : '';
    };
    const client = after('urn:sts:client:');
    const uuid = after('urn:uuid:').toLowerCase();
    const parsed = after('spiffe://') ? spiffeId.parse(text) : null;
    if (!text) {
      log.debug("Leaving Agents.agentsOfParty(). Nobody.");
      return [];
    }
    const own = this.one(uuid || text);
    const out = (own ? [own.identifier] :
      (this.person(text).kind === 'agent' ? [Agents.agentIdOf(text)] : []))
      .concat(this.idsHolding('oauth-client', client),
        parsed && parsed.ok === true ?
          this.idsHolding('spiffe', String(parsed.id)) : []);
    log.debug("Leaving Agents.agentsOfParty(). " + out.length);
    return out;
  }

  /**
   * The agents known by the name another issuer gave. An issuer
   * may have several tenants, and the same subject in two of them is two
   * workloads. A name that says its tenant is that one. A name that does not
   * may be any of them, so every agent that fits is one.
   *
   * @param party - the issuer, the subject and perhaps the tenant
   * @returns the ids of the agents that hold it
   */
  private outsidersHolding(party: Pair): string[] {
    const { log } = this.deps;
    log.debug("Entering Agents.outsidersHolding().");
    const out = party.tenant
      ? this.idsHolding(OUTSIDE,
        Agents.pairRef(party.issuer, party.subject, party.tenant))
      : this.holders(SUBJECT_SLOT, party.subject).filter(
        function (held: Held): boolean {
          const bundle = Agents.bundle(held.records);
          return !!bundle && bundle.credentials.some((cred: Cred) =>
            cred.kind === OUTSIDE && cred.issuer === party.issuer &&
            cred.subject === party.subject);
        }).map((held) => held.identifier);
    log.debug("Leaving Agents.outsidersHolding(). " + out.length);
    return out;
  }

  /**
   * Whether some agent stored this credential, revoked included.
   *
   * The directory's index answers. A caller with no client id and no
   * SPIFFE ID does not ask it.
   *
   * @param kind - the credential kind
   * @param ref - the canonical reference
   * @returns whether an agent holds it
   */
  credentialHeld(kind: string, ref: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.credentialHeld().");
    if (!kind || !ref) {
      log.debug("Leaving Agents.credentialHeld(). None.");
      return false;
    }
    const yes = this.holders(kind, ref).length > 0;
    log.debug("Leaving Agents.credentialHeld(). " + yes);
    return yes;
  }

  /**
   * One act. The actor is the token's subject: a string, or
   * `{ name, kind, sub, clientId, administrator }`. A string is a
   * person of that name and is not an administrator. A field named
   * `actor` on the body is ignored, and so is an id on a create.
   * `clientId` is read only to match a stored OAuth credential. It
   * is not the agent's id.
   *
   * @param action - the act
   * @param body - the body
   * @param actorIn - the token's subject
   * @returns the result, or a promise of it for an attestation and, where
   *   processes share a store, for a credential bound to the agent
   */
  act(action: string, body: Json, actorIn: unknown): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering Agents.act(). " + action);
    let out: Json;
    try {
      out = this.perform(action, body, actorIn);
    } catch (e) {
      // Who holds a credential is not known, so neither the actor nor the
      // reference could be judged. Anything else is a fault and goes on.
      log.debug("Caught in Agents.act(): " +
        ((e && (e as Error).message) || e));
      if (codes.codeOf(e) !== UNREADABLE_CODE) {
        log.debug("Leaving Agents.act(). Fault.");
        throw e;
      }
      out = this.refuse(UNREADABLE_CODE, REGISTER_UNREADABLE);
    }
    log.debug("Leaving Agents.act().");
    return out;
  }

  /**
   * Who asks, as the access-control policy is asked about them. A door
   * passes the caller it built; anything else is a caller inside this
   * service, whose standing is what it states.
   *
   * A caller no door described is this service's own act, made in the realm
   * it runs in, and is of that realm.
   *
   * @param actorIn - a caller, `{ name, kind, sub, clientId, administrator,
   *   steward, platform }`, or a name. `platform` is the registration that
   *   is making the agent, and no door sends it
   * @returns the caller
   */
  private callerOf(actorIn: unknown): Caller {
    const { log } = this.deps;
    log.debug("Entering Agents.callerOf().");
    const row: Json = actorIn && typeof actorIn === 'object' &&
      !Array.isArray(actorIn) ? actorIn : { name: actorIn };
    if (Array.isArray(row.standing)) {
      log.debug("Leaving Agents.callerOf(). A door's.");
      return row;
    }
    const caller = require('./agent_administration').describe({
      name: row.name == null ? '' : String(row.name),
      kind: String(row.kind || 'person'),
      sub: row.sub, clientId: row.clientId, parties: row.parties,
      realm: row.realm || require('./realms').currentId(),
      standing: row.administrator === true ? ['administrator'] :
        [row.steward === true ? 'owner' : 'internal'] });
    if (row.platform) {
      caller.platform = String(row.platform);
    }
    log.debug("Leaving Agents.callerOf().");
    return caller;
  }

  /**
   * Asks the access-control policy whether this caller may do this to this
   * agent.
   *
   * @param caller - who asks
   * @param id - the agent, or empty when it is being created
   * @param act - the act
   * @param more - the attributes a change writes, the aspect, and states
   * @returns the refusal, or null
   */
  private barred(caller: Caller, id: string, act: string,
      more: Json = {}): Json | null {
    const { log } = this.deps;
    log.debug("Entering Agents.barred(). " + act);
    const administration = require('./agent_administration');
    const held = administration.objectFacts(caller, 'agent', id, act);
    const refused = administration.decide(Object.assign({ kind: 'agent',
      id: id, act: act, caller: caller, relations: held.relations }, more,
    { state: held.state.concat(more.state || []) }));
    log.debug("Leaving Agents.barred(). " + !!refused);
    return refused;
  }

  /**
   * The act `act()` was asked for.
   *
   * @param action - the act
   * @param body - the body
   * @param actorIn - the token's subject
   * @returns the result
   */
  private perform(action: string, body: Json, actorIn: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.perform(). " + action);
    const actor = this.callerOf(actorIn);
    const asked = String(action || '');
    const form = body && typeof body === 'object' ? body : {};
    // Who may is decided before anything of the body is judged.
    const barred = this.barred(actor, Agents.identity(form), asked);
    if (barred) {
      log.debug("Leaving Agents.perform(). Not permitted.");
      return barred;
    }
    if (ACTIONS.indexOf(asked) < 0) {
      const refused = this.refuse('STS-AGENT-0003',
        'That lifecycle act is not allowed from the agent\'s ' +
        'current state.');
      log.debug("Leaving Agents.perform(). Unknown.");
      return refused;
    }
    if (asked === 'create') {
      const made = this.create(form, actor);
      log.debug("Leaving Agents.perform(). Create.");
      return made;
    }
    if (CREDENTIAL_ACTS.indexOf(asked) >= 0) {
      const recorded = this.credentialAct(asked, form, actor);
      log.debug("Leaving Agents.perform(). Credential.");
      return recorded;
    }
    const id = Agents.identity(form);
    if (!id) {
      const refused = this.refuse('STS-AGENT-0005', 'No such agent.');
      log.debug("Leaving Agents.perform(). No id.");
      return refused;
    }
    const held = this.one(id);
    if (!held) {
      const refused = this.refuse('STS-AGENT-0005', 'No such agent.');
      log.debug("Leaving Agents.perform(). Missing.");
      return refused;
    }
    if (asked === 'askSponsor') {
      const offered = this.askSponsor(held, form, actor);
      log.debug("Leaving Agents.perform().");
      return offered;
    }
    if (asked === 'review') {
      // A promise: it is claimed across the cluster.
      const reviewed = require('./agent_reviews').review(held, form, actor);
      log.debug("Leaving Agents.perform(). Review.");
      return reviewed;
    }
    if (asked === 'runDrill') {
      const drilled = require('./agent_drills').run(held, form, actor);
      log.debug("Leaving Agents.perform(). Drill.");
      return drilled;
    }
    if (asked === 'update') {
      const changed = this.update(held, form, actor);
      log.debug("Leaving Agents.perform(). Update.");
      return changed;
    }
    if (asked === 'setApprovalPolicy') {
      const named = this.namePolicy(held, form, actor);
      log.debug("Leaving Agents.perform(). Approval policy.");
      return named;
    }
    if (asked === 'setUnassessedRisk') {
      const said = this.sayUnassessedRisk(held, form, actor);
      log.debug("Leaving Agents.perform(). Risk of one nobody assessed.");
      return said;
    }
    if (asked === 'registerSchema') {
      // A promise: it is claimed across the cluster.
      const added = this.registerSchema(held, form, actor);
      log.debug("Leaving Agents.perform(). A schema.");
      return added;
    }
    const moved = this.move(held, asked, form, actor);
    log.debug("Leaving Agents.perform().");
    return moved;
  }

  /**
   * Registers the next version of a schema of one operation (#3267). The
   * policy has admitted a Security Administrator and nobody else.
   *
   * @param held - the agent
   * @param form - the body
   * @param actor - the token's subject
   * @returns a promise of the result
   */
  private async registerSchema(held: Held, form: Json, actor: Caller):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Agents.registerSchema().");
    if (UPDATABLE.indexOf(held.lifecycle) < 0) {
      const refused = this.refuse('STS-AGENT-0008',
        'The agent is in a terminal state, so it cannot be changed ' +
        'that way.');
      log.debug("Leaving Agents.registerSchema(). Ended.");
      return refused;
    }
    const done = await require('./agent_schemas').register(held.identifier,
      form, actor.name);
    log.debug("Leaving Agents.registerSchema(). " + done.ok);
    return done.ok !== true ? done : { ok: true,
      message: 'Version ' + done.version + ' was registered, with the ' +
        'digest ' + done.digest + '.',
      agent: this.viewOf(this.one(held.identifier) || held) };
  }

  /**
   * Names the policy that says whether a person may let this agent repeat
   * what they approved. The door admits a security administrator; the
   * agent's owner and its operators are not one by that.
   *
   * @param held - the agent
   * @param form - the body: `policy`, an enabled entry of `ou=policies` that
   *   decides standing approvals, or
   *   empty or `default` for the entry named `agent-approval`
   * @param actor - the token's subject
   * @returns the result
   */
  private namePolicy(held: Held, form: Json, actor: Caller): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.namePolicy().");
    let refused: Json = null;
    const asked = String(form.policy == null ? '' : form.policy)
      .trim();
    const name = asked === 'default' ? '' : asked;
    if (held.lifecycle === 'quarantined') {
      refused = this.refuse('STS-AGENT-0700', QUARANTINED);
    } else if (UPDATABLE.indexOf(held.lifecycle) < 0) {
      refused = this.refuse('STS-AGENT-0008',
        'The agent is in a terminal state, so it cannot be changed ' +
        'that way.');
    } else if (name && !require('../xacml/standing_policy').decides(
      require('../xacml/agent_tool_policy').load(name).policy)) {
      refused = this.refuse('STS-AGENT-0513',
        'This realm holds no approval policy of that name.');
    } else if (!this.write(Object.assign({}, held,
      { approvalPolicy: name }))) {
      refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
    }
    if (refused) {
      log.debug("Leaving Agents.namePolicy(). Refused.");
      return refused;
    }
    if (name !== held.approvalPolicy) {
      this.recorded('agent.update', held.identifier, actor.name,
        'changed approvalPolicy', { changed: ['approvalPolicy'],
          previous: held.approvalPolicy || 'default',
          next: name || 'default' });
    }
    log.debug("Leaving Agents.namePolicy().");
    return {
      ok: true,
      message: 'The agent ' + held.identifier + ' has the approval policy ' +
        (name || 'default') + '.',
      agent: this.viewOf(this.one(held.identifier) || held)
    };
  }

  /**
   * Says what this agent counts as while nobody has assessed its risk. The
   * policy has admitted a security administrator and nobody else, as for
   * `namePolicy()`.
   *
   * @param held - the agent
   * @param form - the body: `risk`, empty or `default` for the realm's
   * @param actor - the token's subject
   * @returns the result
   */
  private sayUnassessedRisk(held: Held, form: Json, actor: Caller): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.sayUnassessedRisk().");
    const asked = String(form.risk == null ? '' : form.risk).trim();
    const risk = asked === 'default' ? '' : asked;
    let refused: Json = null;
    if (UPDATABLE.indexOf(held.lifecycle) < 0) {
      refused = this.refuse('STS-AGENT-0008',
        'The agent is in a terminal state, so it cannot be changed ' +
        'that way.');
    } else if (risk && UNASSESSED.indexOf(risk) < 0) {
      refused = this.refuse('STS-AGENT-0538',
        'That is not LOW, MEDIUM, HIGH, refuse or default.');
    } else if (!this.write(Object.assign({}, held,
      { unassessedRisk: risk }))) {
      refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
    }
    if (refused) {
      log.debug("Leaving Agents.sayUnassessedRisk(). Refused.");
      return refused;
    }
    if (risk !== held.unassessedRisk) {
      this.recorded('agent.update', held.identifier, actor.name,
        'changed unassessedRisk', { changed: ['unassessedRisk'],
          previous: held.unassessedRisk || 'default',
          next: risk || 'default' });
      require('../risk/agent_facts').restated(held.identifier,
                                              held.unassessedRisk);
    }
    log.debug("Leaving Agents.sayUnassessedRisk().");
    return { ok: true,
      message: 'The agent ' + held.identifier + ' counts as ' +
        (risk || 'the realm says') + ' while nobody has assessed it.',
      agent: this.viewOf(this.one(held.identifier) || held) };
  }

  /**
   * Whether any agent of this realm has an OAuth client, so that one could
   * ask for a token. For what is only advertised: a register that cannot be
   * asked is a no. What decides asks `recordsClient()`, which throws.
   *
   * @returns whether one has
   */
  anyClient(): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.anyClient().");
    let yes = false;
    try {
      // An agent with none of its own that names a host has its host's.
      yes = this.clientRecorded() || this.hostNamed();
    } catch (e) {
      log.debug("Caught in Agents.anyClient(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving Agents.anyClient(). " + yes);
    return yes;
  }

  // The same, read from the index `holders()` reads, at no scan. A register
  // that cannot be asked throws.
  private clientRecorded(): boolean {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.clientRecorded().");
    const yes = credentials.agentStore('anyAgentReference',
      ['oauth-client', (row: Json): Json => {
        return this.recordedSlots(row);
      }]) === true;
    log.debug("Leaving Agents.clientRecorded(). " + yes);
    return yes;
  }

  /**
   * Whether this realm has an agent, readable or not, from the same index.
   * A register that cannot be asked throws.
   *
   * @returns whether it has one
   */
  anyAgent(): boolean {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.anyAgent().");
    const yes = credentials.agentStore('anyAgentEntry', [(row: Json): Json => {
      return this.recordedSlots(row);
    }]) === true;
    log.debug("Leaving Agents.anyAgent(). " + yes);
    return yes;
  }

  /**
   * The approval policy an agent names.
   *
   * @param id - the agent, by its id or as an approval names it,
   *   `urn:uuid:` and the id
   * @returns the name, or '' for the realm's default
   * @throws where there is no such agent, or it cannot be read
   */
  approvalPolicyOf(id: string): string {
    const { log } = this.deps;
    log.debug("Entering Agents.approvalPolicyOf().");
    const held = this.one(String(id).replace(/^urn:uuid:/i, ''));
    if (!held) {
      log.debug("Leaving Agents.approvalPolicyOf(). No agent.");
      throw new Error('agents: no such agent.');
    }
    log.debug("Leaving Agents.approvalPolicyOf().");
    return held.approvalPolicy;
  }

  /**
   * Registers an agent. It starts pending. The body does not choose
   * the lifecycle or the id. An agent does not administer the
   * register, and a disabled owner is not accepted.
   *
   * @param form - the body
   * @param actor - the token's subject
   * @returns the result
   */
  create(form: Json, actor: Caller): Json {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.create().");
    const display = this.takeText(form, 'displayName',
      properties.AGENT_DISPLAY_NAME_MAX);
    if (!display.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The display name was rejected.');
      log.debug("Leaving Agents.create(). Display name.");
      return refused;
    }
    const purpose = this.takeText(form, 'purpose',
      properties.AGENT_TEXT_MAX);
    if (!purpose.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The purpose was rejected.');
      log.debug("Leaving Agents.create(). Purpose.");
      return refused;
    }
    const description = this.takeText(form, 'description',
      properties.AGENT_TEXT_MAX);
    if (!description.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The description was rejected.');
      log.debug("Leaving Agents.create(). Description.");
      return refused;
    }
    const expiry = Agents.present(form, 'expiresAt') ?
      Agents.readExpiry(form.expiresAt) : { ok: true as const, value: '' };
    if (!expiry.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The expiry must be an ISO-8601 instant in UTC, such as ' +
        '2026-12-19T00:00:00Z.');
      log.debug("Leaving Agents.create(). Expiry.");
      return refused;
    }
    const caps = this.takeCapabilities(form);
    if (!caps.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The capabilities were rejected.');
      log.debug("Leaving Agents.create(). Capabilities.");
      return refused;
    }
    const operators = this.takeOperators(form);
    if (!operators.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The operators were rejected.');
      log.debug("Leaving Agents.create(). Operators.");
      return refused;
    }
    const hosts = this.takeHosts(form, []);
    if (hosts.ok !== true) {
      log.debug("Leaving Agents.create(). Hosts.");
      return hosts.result;
    }
    const owner = this.namedPerson(form, 'owner', true, '');
    if (Agents.isRefusal(owner)) {
      log.debug("Leaving Agents.create(). Owner.");
      return owner.result;
    }
    const sponsor = this.namedPerson(form, 'sponsor', true, '');
    if (Agents.isRefusal(sponsor)) {
      log.debug("Leaving Agents.create(). Sponsor.");
      return sponsor.result;
    }
    const governed = governance.take(form, governance.none(), owner.dn,
      expiry.value);
    if (!governed.ok) {
      const refused = this.refuse(governed.person ? 'STS-AGENT-0701' :
        'STS-AGENT-0007', governed.sentence);
      log.debug("Leaving Agents.create(). Governance.");
      return refused;
    }
    if (!this.ownerActive(owner.dn)) {
      const refused = this.refuse('STS-AGENT-0063', NOT_OWNER);
      log.debug("Leaving Agents.create(). Owner inactive.");
      return refused;
    }
    governed.value.review = governance.dated(
      governance.reviewOf(governed.value), Date.now());
    const id = stsCrypto.randomUuid();
    // Version 1 of its schemas, in the write that makes it (#3267).
    const { AgentSchemas } = require('./agent_schemas');
    const schemas = AgentSchemas.values(
      AgentSchemas.first('required', Date.now()));
    const held: Held = {
      identifier: id,
      dn: '',
      owner: owner.dn,
      sponsor: sponsor.dn,
      lifecycle: 'pending',
      lifecycleChange: Agents.changeJson(actor.name, '', 'pending',
        ''),
      displayName: display.value,
      purpose: purpose.value,
      createdBy: actor.name,
      expiresAt: expiry.value,
      description: description.value,
      createdAt: '',
      records: '',
      capabilities: caps.value.slice(),
      operators: operators.value.slice(),
      hosts: hosts.value.slice(),
      approvalPolicy: '',
      unassessedRisk: '',
      compromised: '',
      requestSchemas: schemas.request,
      responseSchemas: schemas.response,
      governance: governed.value
    };
    if (Agents.present(form, 'approvalPolicy') ||
        Agents.present(form, 'unassessedRisk')) {
      const refused = this.refuse('STS-AGENT-0007',
        'That policy name was rejected.');
      log.debug("Leaving Agents.create(). Policy.");
      return refused;
    }
    const hostBar = this.hostsRefusal(held, 'create', hosts.added, actor);
    if (hostBar) {
      log.debug("Leaving Agents.create(). Not this caller's host.");
      return hostBar;
    }
    // Before the entry, so that no agent is ever there without the policy
    // its actions are decided by.
    require('../xacml/agent_tool_policy').seed();
    const first = !this.anyAgent();
    if (!this.write(held)) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.create(). Not stored.");
      return refused;
    }
    this.recordLifecycle(id, '', 'pending', '', actor.name);
    if (held.hosts.length) {
      this.recorded('agent.update', id, actor.name, 'hosts named',
        { changed: ['host'], previous: [], next: held.hosts });
    }
    this.noted(id, form, 'registered');
    if (first) {
      this.tellPeps();
    }
    const stored = this.one(id) || held;
    const out = {
      ok: true,
      message: 'The agent ' + id + ' was registered and is pending.',
      agent: this.viewOf(stored)
    };
    log.debug("Leaving Agents.create(). " + id);
    return out;
  }

  /**
   * A registration, a destruction or a departure from the live set, told
   * to the statistics (`agent_metrics.ts`). The directory write has
   * already succeeded. An agent may be ended again, and is counted at the
   * first: its own history says which this is.
   *
   * @param id - the agent
   * @param _form - the body
   * @param what - `registered`, `destroyed` or `left`
   */
  noted(id: string, _form: Json, what: string): void {
    const { log } = this.deps;
    log.debug("Entering Agents.noted(). " + what);
    const metrics = require('./agent_metrics');
    if (what === 'registered') {
      metrics.registered(id);
      log.debug("Leaving Agents.noted(). Registered.");
      return;
    }
    const held = this.one(id);
    const ends = Agents.historyOf(held ? held.lifecycleChange : '')
      .map(function (one: Json): string {
        return String(one.to || '');
      });
    const destroyed = ends.filter(function (to: string): boolean {
      return to === 'revoked' || to === 'terminated';
    }).length;
    const ended = destroyed + ends.filter(function (to: string): boolean {
      return to === 'expired';
    }).length;
    metrics.gone(id, what === 'destroyed' && destroyed === 1, ended === 1);
    log.debug("Leaving Agents.noted().");
  }

  /**
   * Changes the texts, the expiry, the owner or the sponsor. The
   * lifecycle and who created the agent stay. Refused once the stored
   * lifecycle is revoked, terminated or expired. An inactive owner
   * can be replaced, and the sponsor can be changed. A change that
   * keeps both is refused.
   *
   * @param held - the agent
   * @param form - the body
   * @param actor - the token's subject
   * @returns the result
   */
  update(held: Held, form: Json, actor: Caller): Json {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.update().");
    if (held.lifecycle === 'quarantined') {
      const refused = this.refuse('STS-AGENT-0700', QUARANTINED);
      log.debug("Leaving Agents.update(). Quarantined.");
      return refused;
    }
    if (UPDATABLE.indexOf(held.lifecycle) < 0) {
      const refused = this.refuse('STS-AGENT-0008',
        'The agent is in a terminal state, so it cannot be changed ' +
        'that way.');
      log.debug("Leaving Agents.update(). Terminal.");
      return refused;
    }
    const display = this.keepText(form, 'displayName',
      properties.AGENT_DISPLAY_NAME_MAX, held.displayName);
    if (!display.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The display name was rejected.');
      log.debug("Leaving Agents.update(). Display name.");
      return refused;
    }
    const purpose = this.keepText(form, 'purpose',
      properties.AGENT_TEXT_MAX, held.purpose);
    if (!purpose.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The purpose was rejected.');
      log.debug("Leaving Agents.update(). Purpose.");
      return refused;
    }
    const description = this.keepText(form, 'description',
      properties.AGENT_TEXT_MAX, held.description);
    if (!description.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The description was rejected.');
      log.debug("Leaving Agents.update(). Description.");
      return refused;
    }
    const caps = this.keepCapabilities(form, held.capabilities);
    if (!caps.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The capabilities were rejected.');
      log.debug("Leaving Agents.update(). Capabilities.");
      return refused;
    }
    const operators = this.keepOperators(form, held.operators);
    if (!operators.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The operators were rejected.');
      log.debug("Leaving Agents.update(). Operators.");
      return refused;
    }
    const expiry = this.keepExpiry(form, held.expiresAt);
    if (!expiry.ok) {
      const refused = this.refuse('STS-AGENT-0007',
        'The expiry must be an ISO-8601 instant in UTC, such as ' +
        '2026-12-19T00:00:00Z.');
      log.debug("Leaving Agents.update(). Expiry.");
      return refused;
    }
    const hosts = this.takeHosts(form, held.hosts);
    if (hosts.ok !== true) {
      log.debug("Leaving Agents.update(). Hosts.");
      return hosts.result;
    }
    const owner = this.namedPerson(form, 'owner', false, held.owner);
    if (Agents.isRefusal(owner)) {
      log.debug("Leaving Agents.update(). Owner.");
      return owner.result;
    }
    if (owner.dn !== held.owner && !this.ownerActive(owner.dn)) {
      const refused = this.refuse('STS-AGENT-0063', NOT_OWNER);
      log.debug("Leaving Agents.update(). New owner.");
      return refused;
    }
    const sponsor = this.namedPerson(form, 'sponsor', false,
      held.sponsor);
    if (Agents.isRefusal(sponsor)) {
      log.debug("Leaving Agents.update(). Sponsor.");
      return sponsor.result;
    }
    const governed = governance.take(form, held.governance, owner.dn,
      expiry.value);
    if (!governed.ok) {
      const refused = this.refuse(governed.person ? 'STS-AGENT-0701' :
        'STS-AGENT-0007', governed.sentence);
      log.debug("Leaving Agents.update(). Governance.");
      return refused;
    }
    if (owner.dn === held.owner && sponsor.dn === held.sponsor &&
        !this.answered(held)) {
      const refused = this.refuse('STS-AGENT-0063', NOT_OWNER);
      log.debug("Leaving Agents.update(). Owner inactive.");
      return refused;
    }
    if (Agents.present(form, 'approvalPolicy') ||
        Agents.present(form, 'unassessedRisk')) {
      const refused = this.refuse('STS-AGENT-0007',
        'That policy name was rejected.');
      log.debug("Leaving Agents.update(). Policy.");
      return refused;
    }
    const next: Held = {
      identifier: held.identifier,
      dn: held.dn,
      owner: owner.dn,
      sponsor: sponsor.dn,
      lifecycle: held.lifecycle,
      lifecycleChange: held.lifecycleChange,
      displayName: display.value,
      purpose: purpose.value,
      createdBy: held.createdBy,
      expiresAt: expiry.value,
      description: description.value,
      createdAt: held.createdAt,
      records: held.records,
      capabilities: caps.value.slice(),
      operators: operators.value.slice(),
      hosts: hosts.value.slice(),
      approvalPolicy: held.approvalPolicy,
      unassessedRisk: held.unassessedRisk,
      compromised: held.compromised,
      requestSchemas: held.requestSchemas.slice(),
      responseSchemas: held.responseSchemas.slice(),
      governance: governed.value
    };
    const changed = CHANGEABLE.filter(function (field): boolean {
      const read = (one: Held): string =>
        String(Object.assign({}, one.governance, one as Json)[field]);
      return read(next) !== read(held);
    });
    // What an operator may not change is the policy's to say.
    const kept = changed.length ? this.barred(actor, held.identifier,
      'update', { attributes: changed }) : null;
    if (kept) {
      log.debug("Leaving Agents.update(). Not theirs to change.");
      return kept;
    }
    const hostBar = this.hostsRefusal(held, 'update', hosts.added, actor);
    if (hostBar) {
      log.debug("Leaving Agents.update(). Not this caller's host.");
      return hostBar;
    }
    if (owner.dn !== held.owner) {
      next.lifecycleChange = Agents.appendHistory(
        held.lifecycleChange, {
          kind: 'reassign',
          at: new Date().toISOString(),
          actor: actor.name,
          from: held.owner,
          to: owner.dn
        });
    }
    if (sponsor.dn !== held.sponsor) {
      next.governance = governance.withdrawn(next.governance);
      next.lifecycleChange = Agents.appendHistory(
        next.lifecycleChange, {
          kind: 'reassign-sponsor',
          at: new Date().toISOString(),
          actor: actor.name,
          from: held.sponsor,
          to: sponsor.dn
        });
    }
    if (!this.write(next)) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.update(). Not stored.");
      return refused;
    }
    const stored = this.one(held.identifier) || next;
    if (owner.dn !== held.owner) {
      this.recordReassign('owner', held.identifier, held.owner, owner.dn,
        actor.name);
      this.told('agent-owner', held.identifier);
    }
    if (sponsor.dn !== held.sponsor) {
      this.recordReassign('sponsor', held.identifier, held.sponsor,
        sponsor.dn, actor.name);
      this.told('agent-sponsor', held.identifier);
    }
    if (next.operators.join('\n') !== held.operators.join('\n')) {
      this.recorded('agent.operators', held.identifier, actor.name,
        'operators changed',
        { previous: held.operators, next: next.operators });
    }
    if (next.hosts.join('\n') !== held.hosts.join('\n')) {
      // The hosts are what the agent acts through, so the row says both
      // lists, as an operators' change does.
      this.recorded('agent.update', held.identifier, actor.name,
        'hosts changed', { changed: ['host'], previous: held.hosts,
          next: next.hosts });
    }
    if (next.governance.deputy !== held.governance.deputy) {
      this.recordReassign('deputy', held.identifier, held.governance.deputy,
        next.governance.deputy, actor.name);
    }
    const texts = changed.filter(function (field): boolean {
      return PEOPLE.indexOf(field) < 0 && field !== 'hosts';
    });
    if (texts.length) {
      this.recorded('agent.update', held.identifier, actor.name,
        'changed ' + texts.join(', '), { changed: texts });
    }
    const out = {
      ok: true,
      message: 'The agent ' + held.identifier + ' was updated.',
      agent: this.viewOf(stored)
    };
    log.debug("Leaving Agents.update().");
    return out;
  }

  /**
   * One lifecycle act other than create and update.
   *
   * An ended agent goes only forward, from expired to revoked to
   * terminated, or has the act that ended it repeated (`NEXT`). None
   * returns to active. Resume or unrestrict of a revoked, terminated
   * or stored-expired agent is a terminal refusal, and so is either of
   * an agent a reader already sees as expired. Any other act the
   * stored lifecycle does not allow is an unknown transition.
   * Suspend, revoke and terminate still proceed when the owner is
   * not an active person. Expire and restrict do not.
   *
   * @param held - the agent
   * @param action - the act
   * @param form - the body
   * @param actor - the token's subject
   * @returns the result
   */
  move(held: Held, action: string, form: Json, actor: Caller): Json {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.move(). " + action);
    const stored = held.lifecycle;
    const terminal = stored === 'revoked' || stored === 'terminated' ||
      stored === 'expired';
    const row = NEXT[stored] || {};
    const target = action === 'resume' && row[action] &&
      (stored === 'suspended') && Agents.wasRestricted(held.lifecycleChange) ?
      'restricted' : row[action] || '';
    const now = Date.now();
    const gives = action === 'resume' || action === 'unrestrict';
    if (gives && (terminal ||
        this.effective(held, now) === 'expired')) {
      const refused = this.refuse('STS-AGENT-0008',
        'The agent is in a terminal state, so it cannot be changed ' +
        'that way.');
      log.debug("Leaving Agents.move(). Terminal.");
      return refused;
    }
    if (!target) {
      const refused = this.refuse('STS-AGENT-0003',
        action === 'resume' && stored === 'restricted' ? NOT_STOPPED :
          'That lifecycle act is not allowed from the agent\'s ' +
          'current state.');
      log.debug("Leaving Agents.move(). Not allowed.");
      return refused;
    }
    if (['revoke', 'terminate', 'suspend', 'quarantine',
         'releaseQuarantine']
      .indexOf(action) < 0 && !this.answered(held)) {
      const refused = this.refuse('STS-AGENT-0063', NOT_OWNER);
      log.debug("Leaving Agents.move(). Owner.");
      return refused;
    }
    if ((action === 'activate' || gives) &&
        !governance.stands(held.sponsor)) {
      const refused = this.refuse('STS-AGENT-0702', NOT_SPONSORED);
      log.debug("Leaving Agents.move(). No sponsor.");
      return refused;
    }
    let reason = '';
    if (Agents.present(form, 'reason')) {
      const read = this.readText(form.reason, properties.AGENT_TEXT_MAX);
      if (!read.ok) {
        const refused = this.refuse('STS-AGENT-0007',
          'The reason was rejected.');
        log.debug("Leaving Agents.move(). Reason.");
        return refused;
      }
      reason = read.value;
    }
    // A RESUME FINISHES THE SUSPENSION FIRST. A delegation is active again
    // when somebody resumes it and never because its agent was, and a
    // suspension that could not reach the register left rows active.
    if (action === 'resume' && stored === 'suspended' &&
        !this.suspendDelegations(held.identifier, actor.name)) {
      const refused = this.refuse('STS-AGENT-0373', NOT_RESUMED);
      log.debug("Leaving Agents.move(). The suspension is unfinished.");
      return refused;
    }
    const cascaded = this.cascade(held, action, actor.name);
    if (Agents.isCascadeNo(cascaded)) {
      log.debug("Leaving Agents.move(). Credentials.");
      return cascaded.result;
    }
    const next: Held = {
      identifier: held.identifier,
      dn: held.dn,
      owner: held.owner,
      sponsor: held.sponsor,
      lifecycle: target,
      lifecycleChange: Agents.changeJson(actor.name, stored, target,
        reason, held.lifecycleChange),
      displayName: held.displayName,
      purpose: held.purpose,
      createdBy: held.createdBy,
      expiresAt: held.expiresAt,
      description: held.description,
      createdAt: held.createdAt,
      records: cascaded.records,
      capabilities: held.capabilities.slice(),
      operators: held.operators.slice(),
      hosts: held.hosts.slice(),
      approvalPolicy: held.approvalPolicy,
      unassessedRisk: held.unassessedRisk,
      compromised: held.compromised,
      requestSchemas: held.requestSchemas.slice(),
      responseSchemas: held.responseSchemas.slice(),
      governance: held.governance
    };
    if (!this.write(next)) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.move(). Not stored.");
      return refused;
    }
    this.recordLifecycle(next.identifier, stored, target, reason, actor.name);
    // An expired agent's rows are stored suspended: a delegation has no
    // expired state of its own to store, and nothing resumes this agent.
    let complete = true;
    if (action === 'suspend' || action === 'expire' ||
        action === 'quarantine') {
      complete = this.suspendDelegations(next.identifier, actor.name);
    }
    if (action === 'revoke' || action === 'terminate') {
      complete = this.revokeDelegations(next.identifier, actor.name);
    }
    if (target === 'revoked' || target === 'terminated') {
      this.noted(next.identifier, form, 'destroyed');
    } else if (target === 'expired') {
      this.noted(next.identifier, form, 'left');
    }
    if (target === 'suspended' || target === 'restricted' ||
        target === 'quarantined' ||
        target === 'expired' || target === 'revoked' ||
        target === 'terminated') {
      complete = this.endSessions(next.dn || next.identifier, target) &&
        complete;
    }
    if (target !== stored) {
      this.told('agent-status', next.identifier,
        { current: target, previous: stored });
    }
    if (target === 'quarantined' || stored === 'quarantined' ||
        !actor.name) {
      governance.tell(next, target, reason, actor.name);
    }
    if (!complete) {
      // The agent IS stored and is issued nothing. The answer is not a
      // success, because a delegation may still be stored live.
      const refused = this.refuse('STS-AGENT-0373', 'The agent is ' +
        target + ', but ' + NOT_CASCADED);
      log.debug("Leaving Agents.move(). Incomplete.");
      return refused;
    }
    const shown = this.one(held.identifier) || next;
    const out = {
      ok: true,
      message: Agents.done(held.identifier, target),
      agent: this.viewOf(shown)
    };
    log.debug("Leaving Agents.move(). " + target);
    return out;
  }

  /**
   * A refusal of a reference, as opposed to a reference that parsed.
   *
   * @param named - the reference check
   * @returns whether it was refused
   */
  static isRefused(named: RefOk | RefNo): named is RefNo {
    helpers.log.debug("Entering Agents.isRefused().");
    const out = named.ok !== true;
    helpers.log.debug("Leaving Agents.isRefused(). " + out);
    return out;
  }

  /**
   * A cascade that refused, as opposed to one that produced records.
   *
   * @param value - the cascade
   * @returns whether it refused
   */
  static isCascadeNo(value: CascadeOk | CascadeNo): value is CascadeNo {
    helpers.log.debug("Entering Agents.isCascadeNo().");
    const out = value.ok !== true;
    helpers.log.debug("Leaving Agents.isCascadeNo(). " + out);
    return out;
  }

  /**
   * One history event. The clock is the time it is built.
   *
   * @param actor - the token's subject
   * @param act - the act
   * @param from - the status before
   * @param to - the status after
   * @returns the event
   */
  static event(actor: string, act: string, from: string,
      to: string): CredEvent {
    helpers.log.debug("Entering Agents.event().");
    const out = {
      at: new Date().toISOString(),
      actor: actor,
      act: act,
      from: from,
      to: to
    };
    helpers.log.debug("Leaving Agents.event().");
    return out;
  }

  /**
   * The history, with the new event, capped at the most recent.
   *
   * @param history - the events already stored
   * @param event - the event to add
   * @param max - how many to keep
   * @returns the history to store
   */
  static remember(history: CredEvent[], event: CredEvent,
      max: number): CredEvent[] {
    helpers.log.debug("Entering Agents.remember().");
    const next = history.concat([event]);
    const out = next.length <= max ? next :
      next.slice(next.length - max);
    helpers.log.debug("Leaving Agents.remember(). " + out.length);
    return out;
  }

  /**
   * Whether a reader may treat the credential as current evidence.
   * Active and restricted agents only, and only an active credential.
   * Authority is a separate question, and the answer is no.
   *
   * @param status - the credential's stored status
   * @param effective - the lifecycle a reader sees
   * @returns whether it is usable evidence
   */
  static usable(status: string, effective: string): boolean {
    helpers.log.debug("Entering Agents.usable().");
    const out = status === 'active' &&
      (effective === 'active' || effective === 'restricted');
    helpers.log.debug("Leaving Agents.usable(). " + out);
    return out;
  }

  /**
   * One history event from JSON, or null when it is not one.
   *
   * @param row - the parsed value
   * @returns the event, or null
   */
  static credEvent(row: Json): CredEvent | null {
    helpers.log.debug("Entering Agents.credEvent().");
    if (!row || typeof row !== 'object' ||
        typeof row.at !== 'string' || typeof row.actor !== 'string' ||
        typeof row.act !== 'string' || typeof row.from !== 'string' ||
        typeof row.to !== 'string') {
      helpers.log.debug("Leaving Agents.credEvent(). Not one.");
      return null;
    }
    const out = {
      at: row.at, actor: row.actor, act: row.act,
      from: row.from, to: row.to
    };
    helpers.log.debug("Leaving Agents.credEvent().");
    return out;
  }

  /**
   * One credential from JSON, or null when it is not one.
   *
   * @param row - the parsed value
   * @returns the credential, or null
   */
  static cred(row: Json): Cred | null {
    helpers.log.debug("Entering Agents.cred().");
    if (!row || typeof row !== 'object' ||
        typeof row.id !== 'string' || typeof row.kind !== 'string' ||
        typeof row.ref !== 'string' || typeof row.status !== 'string' ||
        typeof row.rotatedFrom !== 'string' ||
        !Array.isArray(row.history)) {
      helpers.log.debug("Leaving Agents.cred(). Not one.");
      return null;
    }
    const history: CredEvent[] = [];
    // The reference is derived from the pair, so a record where the two
    // disagree names nobody and is not read.
    let bad = row.kind === OUTSIDE && (typeof row.issuer !== 'string' ||
      typeof row.subject !== 'string' ||
      ['undefined', 'string'].indexOf(typeof row.tenant) < 0 ||
      ['undefined', 'string'].indexOf(typeof row.platform) < 0 ||
      row.ref !== Agents.pairRef(row.issuer, row.subject, row.tenant));
    row.history.forEach(function (item: Json): void {
      const event = Agents.credEvent(item);
      if (!event) {
        bad = true;
      } else {
        history.push(event);
      }
    });
    if (bad) {
      helpers.log.debug("Leaving Agents.cred(). Bad history.");
      return null;
    }
    const out: Cred = {
      id: row.id, kind: row.kind, ref: row.ref, status: row.status,
      rotatedFrom: row.rotatedFrom, history: history
    };
    if (row.kind === OUTSIDE) {
      out.issuer = row.issuer;
      out.subject = row.subject;
      out.tenant = row.tenant;
      out.platform = row.platform;
    }
    helpers.log.debug("Leaving Agents.cred().");
    return out;
  }

  /**
   * One attestation from JSON, or null when it is not one.
   *
   * @param row - the parsed value
   * @returns the attestation, or null
   */
  static attestation(row: Json): Attestation | null {
    helpers.log.debug("Entering Agents.attestation().");
    if (!row || typeof row !== 'object' ||
        typeof row.id !== 'string' ||
        typeof row.credentialId !== 'string' ||
        typeof row.digest !== 'string' ||
        typeof row.presentedAt !== 'string' ||
        typeof row.expiresAt !== 'string') {
      helpers.log.debug("Leaving Agents.attestation(). Not one.");
      return null;
    }
    const out = {
      id: row.id, credentialId: row.credentialId, digest: row.digest,
      presentedAt: row.presentedAt, expiresAt: row.expiresAt
    };
    helpers.log.debug("Leaving Agents.attestation().");
    return out;
  }

  /**
   * The records JSON, or null when it is not this module's document.
   * An empty attribute is an empty document, not a corrupt one.
   *
   * @param raw - the attribute
   * @returns the records, or null
   */
  static bundle(raw: string): Bundle | null {
    helpers.log.debug("Entering Agents.bundle().");
    if (!raw) {
      const empty = { credentials: [], attestations: [] };
      helpers.log.debug("Leaving Agents.bundle(). Empty.");
      return empty;
    }
    let parsed: Json = null;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      helpers.log.debug("Caught in Agents.bundle(): " +
        ((e && (e as Error).message) || e));
      helpers.log.debug("Leaving Agents.bundle(). Not JSON.");
      return null;
    }
    if (!parsed || typeof parsed !== 'object' ||
        Array.isArray(parsed) ||
        !Array.isArray(parsed.credentials) ||
        !Array.isArray(parsed.attestations)) {
      helpers.log.debug("Leaving Agents.bundle(). Not records.");
      return null;
    }
    const credentials: Cred[] = [];
    const attestations: Attestation[] = [];
    let bad = false;
    parsed.credentials.forEach(function (row: Json): void {
      const cred = Agents.cred(row);
      if (!cred) {
        bad = true;
      } else {
        credentials.push(cred);
      }
    });
    parsed.attestations.forEach(function (row: Json): void {
      const att = Agents.attestation(row);
      if (!att) {
        bad = true;
      } else {
        attestations.push(att);
      }
    });
    if (bad) {
      helpers.log.debug("Leaving Agents.bundle(). A bad record.");
      return null;
    }
    helpers.log.debug("Leaving Agents.bundle(). " +
      credentials.length + ".");
    return { credentials: credentials, attestations: attestations };
  }

  /**
   * The records as the attribute stores them. An agent with none
   * stores no attribute.
   *
   * @param bundle - the records
   * @returns the JSON, or empty
   */
  static pack(bundle: Bundle): string {
    helpers.log.debug("Entering Agents.pack().");
    if (!bundle.credentials.length && !bundle.attestations.length) {
      helpers.log.debug("Leaving Agents.pack(). None.");
      return '';
    }
    const out = JSON.stringify({
      credentials: bundle.credentials.map(function (cred: Cred): Json {
        return {
          id: cred.id,
          kind: cred.kind,
          ref: cred.ref,
          // Absent, and so not written, for every other kind.
          issuer: cred.issuer,
          subject: cred.subject,
          tenant: cred.tenant,
          platform: cred.platform,
          status: cred.status,
          rotatedFrom: cred.rotatedFrom,
          history: cred.history.map(function (event: CredEvent): Json {
            return {
              at: event.at, actor: event.actor, act: event.act,
              from: event.from, to: event.to
            };
          })
        };
      }),
      attestations: bundle.attestations.map(function (
          att: Attestation): Json {
        return {
          id: att.id,
          credentialId: att.credentialId,
          digest: att.digest,
          presentedAt: att.presentedAt,
          expiresAt: att.expiresAt
        };
      })
    });
    helpers.log.debug("Leaving Agents.pack().");
    return out;
  }

  /**
   * The credential with that id, or null.
   *
   * @param bundle - the records
   * @param id - the credential id
   * @returns the credential, or null
   */
  static findCredential(bundle: Bundle, id: string): Cred | null {
    helpers.log.debug("Entering Agents.findCredential().");
    let found: Cred | null = null;
    bundle.credentials.forEach(function (cred: Cred): void {
      if (!found && cred.id === id) {
        found = cred;
      }
    });
    helpers.log.debug("Leaving Agents.findCredential(). " +
      (found ? 'Found.' : 'None.'));
    return found;
  }

  /**
   * Moves a credential's status and records the act.
   *
   * @param cred - the credential
   * @param to - the status to store
   * @param act - the act's name
   * @param actor - the token's subject
   * @param max - how many events to keep
   */
  static shift(cred: Cred, to: string, act: string, actor: string,
      max: number): void {
    helpers.log.debug("Entering Agents.shift().");
    const from = cred.status;
    if (from !== to) {
      cred.status = to;
      cred.history = Agents.remember(cred.history,
        Agents.event(actor, act, from, to), max);
    }
    helpers.log.debug("Leaving Agents.shift().");
  }

  /**
   * The credentials as an answer sends them.
   *
   * @param held - the agent
   * @returns the credentials, or none when the document is corrupt
   */
  credentialViews(held: Held): Json[] {
    const { log } = this.deps;
    log.debug("Entering Agents.credentialViews().");
    const bundle = Agents.bundle(held.records);
    if (!bundle) {
      log.debug("Leaving Agents.credentialViews(). Unreadable.");
      return [];
    }
    const now = Date.now();
    const effective = this.effective(held, now);
    const out = bundle.credentials.map(function (cred: Cred): Json {
      return {
        id: cred.id,
        kind: cred.kind,
        ref: cred.ref,
        issuer: cred.issuer === undefined ? null : cred.issuer,
        subject: cred.subject === undefined ? null : cred.subject,
        tenant: cred.tenant || null,
        status: cred.status,
        rotatedFrom: cred.rotatedFrom || null,
        usable: Agents.usable(cred.status, effective),
        authority: false,
        history: cred.history.map(function (event: CredEvent): Json {
          return {
            at: event.at, actor: event.actor, act: event.act,
            from: event.from, to: event.to
          };
        })
      };
    }).sort(function (a: Json, b: Json): number {
      if (a.id < b.id) {
        return -1;
      }
      if (a.id > b.id) {
        return 1;
      }
      return 0;
    });
    log.debug("Leaving Agents.credentialViews(). " + out.length);
    return out;
  }

  /**
   * The attestations as an answer sends them. The digest is the
   * record. The bytes that were hashed are not.
   *
   * @param held - the agent
   * @returns the attestations, or none when the document is corrupt
   */
  attestationViews(held: Held): Json[] {
    const { log } = this.deps;
    log.debug("Entering Agents.attestationViews().");
    const bundle = Agents.bundle(held.records);
    if (!bundle) {
      log.debug("Leaving Agents.attestationViews(). Unreadable.");
      return [];
    }
    const now = Date.now();
    const out = bundle.attestations.map(function (att: Attestation): Json {
      return {
        id: att.id,
        credentialId: att.credentialId,
        digest: att.digest,
        presentedAt: att.presentedAt,
        expiresAt: att.expiresAt,
        fresh: !Agents.past(att.expiresAt, now)
      };
    });
    log.debug("Leaving Agents.attestationViews(). " + out.length);
    return out;
  }

  /**
   * The agent a live reference is bound to, ignoring one credential
   * that is about to be revoked by a rotation.
   *
   * @param kind - the credential kind
   * @param ref - the canonical reference
   * @param except - a credential id to ignore, or empty
   * @returns the agent id, or empty
   */
  bound(kind: string, ref: string, except: string): string {
    const { log } = this.deps;
    log.debug("Entering Agents.bound().");
    let owner = '';
    this.holders(kind, ref).forEach(function (held: Held): void {
      if (owner) {
        return;
      }
      const bundle = Agents.bundle(held.records);
      if (!bundle) {
        return;
      }
      bundle.credentials.forEach(function (cred: Cred): void {
        if (owner || cred.status === 'revoked' || cred.id === except) {
          return;
        }
        if (cred.kind === kind && cred.ref === ref) {
          owner = held.identifier;
        }
      });
    });
    log.debug("Leaving Agents.bound(). " + (owner ? 'Bound.' : 'Free.'));
    return owner;
  }

  /**
   * Whether any agent already stored this attestation digest.
   *
   * @param digest - the hex digest
   * @returns whether it was seen
   */
  seen(digest: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.seen().");
    const found = this.holders(DIGEST_SLOT, digest).length > 0;
    log.debug("Leaving Agents.seen(). " + found);
    return found;
  }

  /**
   * The reference, canonical for a SPIFFE ID. An OAuth client is
   * checked against the application register only when recording one.
   *
   * An outside platform's workload is named by an issuer and a subject and
   * by no reference; every other kind by a reference alone.
   *
   * @param kind - the kind
   * @param form - the body: `ref`, or `issuer` and `subject`
   * @param checkClient - whether an OAuth client must exist
   * @returns the reference, or the sentence that refuses it
   */
  reference(kind: string, form: Json,
      checkClient: boolean): RefOk | RefNo {
    const { log, properties, credentials } = this.deps;
    log.debug("Entering Agents.reference().");
    if (KINDS.indexOf(kind) < 0) {
      log.debug("Leaving Agents.reference(). Kind.");
      return { ok: false, sentence: 'The credential kind was rejected.' };
    }
    const sent = form || {};
    const raw = sent.ref;
    const given = function (value: unknown): boolean {
      return value !== undefined && value !== null && value !== '';
    };
    if (kind === OUTSIDE) {
      const bad = given(raw) || [sent.issuer, sent.subject].some(
        function (value: unknown): boolean {
          return typeof value !== 'string' || !value.trim() ||
            value.length > properties.AGENT_TEXT_MAX || CONTROL.test(value);
        }) || (given(sent.tenant) && (typeof sent.tenant !== 'string' ||
          sent.tenant.length > properties.AGENT_TEXT_MAX ||
          CONTROL.test(sent.tenant)));
      log.debug("Leaving Agents.reference(). A pair: " + !bad);
      return bad ? { ok: false, sentence: 'Name the workload by its ' +
        'issuer and its subject.' } :
        { ok: true,
          ref: Agents.pairRef(sent.issuer, sent.subject, sent.tenant),
          pair: { issuer: sent.issuer, subject: sent.subject,
                  tenant: sent.tenant || undefined } };
    }
    if (given(sent.issuer) || given(sent.subject) || given(sent.tenant)) {
      log.debug("Leaving Agents.reference(). A pair for another kind.");
      return { ok: false, sentence: 'Only a workload credential has an ' +
        'issuer and a subject.' };
    }
    const text = String(raw == null ? '' : raw);
    if (kind === 'public-key') {
      const key = this.keyReference(text);
      log.debug("Leaving Agents.reference(). A public key: " + key.ok);
      return key;
    }
    if (text.length > properties.AGENT_TEXT_MAX || CONTROL.test(text)) {
      log.debug("Leaving Agents.reference(). Rejected.");
      return { ok: false, sentence: kind === 'certificate' ?
        'The certificate reference was rejected.' :
        (kind === 'spiffe' ? 'That is not a SPIFFE ID.' :
          'Name the credential.') };
    }
    const ref = text.trim();
    if (!ref) {
      log.debug("Leaving Agents.reference(). Empty.");
      return { ok: false, sentence: 'Name the credential.' };
    }
    if (kind === 'oauth-client') {
      if (checkClient &&
          !credentials.agentStore('applicationDnOf', [ref])) {
        log.debug("Leaving Agents.reference(). No application.");
        return { ok: false, sentence: 'That client is not an ' +
          'application in this realm.' };
      }
      log.debug("Leaving Agents.reference(). A client.");
      return { ok: true, ref: ref };
    }
    if (kind === 'certificate') {
      if (!CERT_REF.test(ref)) {
        log.debug("Leaving Agents.reference(). Not a fingerprint.");
        return { ok: false,
          sentence: 'The certificate reference was rejected.' };
      }
      log.debug("Leaving Agents.reference(). A certificate.");
      return { ok: true, ref: ref };
    }
    const parsed = spiffeId.parse(ref);
    if (!parsed.ok) {
      log.debug("Leaving Agents.reference(). Not a SPIFFE ID.");
      return { ok: false, sentence: 'That is not a SPIFFE ID.' };
    }
    if (!parsed.path) {
      log.debug("Leaving Agents.reference(). A trust domain.");
      return { ok: false, sentence: 'That SPIFFE ID does not name a ' +
        'workload.' };
    }
    if (spiffeId.isReservedPath(parsed.id)) {
      log.debug("Leaving Agents.reference(). Reserved.");
      return { ok: false, sentence: 'That SPIFFE ID is reserved.' };
    }
    log.debug("Leaving Agents.reference(). A SPIFFE ID.");
    return { ok: true, ref: String(parsed.id) };
  }

  /**
   * An agent's public key as the reference it is recorded by (#3597): its
   * RFC 9278 thumbprint URI, given as that URI or computed from a public JWK
   * or an SPKI PEM, which is not kept. A private or a symmetric key is
   * refused rather than stripped.
   *
   * @param text - the `ref` sent
   * @returns the reference, or the sentence that refuses it
   */
  private keyReference(text: string): RefOk | RefNo {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.keyReference().");
    const given = text.trim();
    if (!given) {
      log.debug("Leaving Agents.keyReference(). Empty.");
      return { ok: false, sentence: 'Name the credential.' };
    }
    if (given.length > properties.AGENT_TEXT_MAX) {
      log.debug("Leaving Agents.keyReference(). Long.");
      return { ok: false, sentence: 'The public key is longer than ' +
        properties.AGENT_TEXT_MAX + ' characters: record it by its RFC ' +
        '9278 thumbprint URI.' };
    }
    if (KEY_REF.test(given)) {
      log.debug("Leaving Agents.keyReference(). A thumbprint URI.");
      return { ok: true, ref: given };
    }
    const made = stsCrypto.publicKeyThumbprintUri(given);
    if (made.ok !== true) {
      log.debug("Leaving Agents.keyReference(). Rejected.");
      return { ok: false, sentence: 'The public key was rejected: ' +
        made.why + '.' };
    }
    log.debug("Leaving Agents.keyReference(). Computed.");
    return { ok: true, ref: String(made.uri) };
  }

  /**
   * Whether a credential may be recorded on this agent. A terminal
   * stored lifecycle, and an agent a reader already sees as expired,
   * may not take one.
   *
   * @param held - the agent
   * @returns whether a credential act may change it
   */
  openForCredential(held: Held): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.openForCredential().");
    const now = Date.now();
    const out = UPDATABLE.indexOf(held.lifecycle) >= 0 &&
      this.effective(held, now) !== 'expired';
    log.debug("Leaving Agents.openForCredential(). " + out);
    return out;
  }

  /**
   * Stores the records on the agent and answers with the view.
   *
   * @param held - the agent
   * @param bundle - the records to store
   * @param message - the sentence
   * @returns the result
   */
  commit(held: Held, bundle: Bundle, message: string): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.commit().");
    held.records = Agents.pack(bundle);
    if (!this.write(held)) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.commit(). Not stored.");
      return refused;
    }
    const stored = this.one(held.identifier) || held;
    const out = {
      ok: true,
      message: message,
      agent: this.viewOf(stored)
    };
    log.debug("Leaving Agents.commit().");
    return out;
  }

  /**
   * The initial status of a credential recorded now. An active or
   * restricted agent gets an active credential. Any other agent that
   * may still be changed gets an inactive one, which stays inactive
   * until an explicit activation after the agent itself is active.
   *
   * @param held - the agent
   * @returns the status
   */
  born(held: Held): string {
    const { log } = this.deps;
    log.debug("Entering Agents.born().");
    const effective = this.unexpired(held, Date.now());
    const out = (effective === 'active' || effective === 'restricted') ?
      'active' : 'inactive';
    log.debug("Leaving Agents.born(). " + out);
    return out;
  }

  /**
   * Whether this actor may not bind this reference to an agent.
   *
   * A BINDING IS A CLAIM ON SOMEBODY'S CREDENTIAL: the client or the
   * workload it names stops being ordinary and answers for the agent from
   * then on, and stops working when the agent is suspended. So this
   * service's own applications are never bound, and an owner or an operator
   * who is no administrator binds only a client whose application they own
   * and that is open to its owners.
   *
   * @param held - the agent
   * @param act - the act that binds it
   * @param kind - the credential kind
   * @param ref - the canonical reference
   * @param caller - who asks
   * @returns the refusal, or null
   */
  private bindingRefusal(held: Held, act: string, kind: string,
      ref: string, caller: Caller): Json | null {
    const { log } = this.deps;
    log.debug("Entering Agents.bindingRefusal().");
    const state: string[] = [];
    if (kind === 'oauth-client') {
      const applications = require('./applications');
      const ownership = require('./ownership');
      const entry = applications.forClientId(ref) || applications.get(ref);
      const identifier = entry ? String(entry.identifier || '') : ref;
      if (applications.isInternalIdentifier(identifier)) {
        state.push('client-internal');
      }
      const owner = CallerIdentity.nameHere(caller);
      if (identifier && owner &&
          ownership.owns(owner, 'application', identifier)) {
        state.push('client-owned');
      }
      if (identifier &&
          ownership.protectionOf('application', identifier).length) {
        state.push('client-protected');
      }
    }
    const out = this.barred(caller, held.identifier, act,
      { aspect: 'bind-credential', state: state });
    log.debug("Leaving Agents.bindingRefusal(). " + !!out);
    return out;
  }

  /**
   * Whether another process may be writing this register's store, so that
   * looking for a reference here and recording it are not one step.
   *
   * @returns whether one may
   */
  private shared(): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.shared().");
    const store = require('../persistence/persistence').clusterStore();
    log.debug("Leaving Agents.shared(). " + !!store);
    return !!store;
  }

  /**
   * Binds a reference while no other process can bind it. ONE REFERENCE
   * NAMES ONE AGENT, and two processes that both looked and found it free
   * would each record it. So the reference is claimed, this process hears
   * what the others stored, the whole act is judged again on that, and the
   * claim is given back once the act is stored: a reference that is revoked
   * may be bound again at once.
   *
   * @param action - `issueCredential` or `rotateCredential`
   * @param kind - the credential kind
   * @param ref - the canonical reference
   * @param form - the body
   * @param who - the token's subject
   * @returns a promise of the result
   */
  private async bindAlone(action: string, kind: string, ref: string,
      form: Json, who: Caller): Promise<Json> {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering Agents.bindAlone(). " + action);
    let out: Json;
    try {
      out = await require('./registration_lock').withLock(
        Agents.slotOf(kind, ref), (lock: Json): Json => lock.caughtUp
          ? this.credentialAct(action, form, who, true)
          : { locked: 'store' }, BINDING_SCOPE);
    } catch (e) {
      // act()'s own rule: who holds a credential is not known.
      log.debug("Caught in Agents.bindAlone(): " +
        ((e && (e as Error).message) || e));
      if (codes.codeOf(e) !== UNREADABLE_CODE) {
        log.debug("Leaving Agents.bindAlone(). Fault.");
        throw e;
      }
      out = this.refuse(UNREADABLE_CODE, REGISTER_UNREADABLE);
    }
    if (out && out.locked) {
      out = out.locked === 'busy'
        ? this.refuse('STS-AGENT-0850', 'That credential is being bound to ' +
          'an agent by another request. Try again.')
        : this.refuse('STS-AGENT-0851', 'Whether that credential is bound ' +
          'to an agent could not be decided. Try again.');
    }
    log.debug("Leaving Agents.bindAlone().");
    return out;
  }

  /**
   * Records a credential reference. The body's id is the agent. The
   * credential id is assigned here.
   *
   * @param held - the agent
   * @param form - the body
   * @param who - the token's subject
   * @param alone - whether nobody else can be binding the reference
   * @returns the result, or `bindAlone()`'s promise of it
   */
  issue(held: Held, form: Json, who: Caller, alone: boolean): Json {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.issue().");
    const actor = who.name;
    const bundle = Agents.bundle(held.records);
    if (!bundle) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.issue(). Unreadable.");
      return refused;
    }
    const kind = String((form && form.kind) || '').trim();
    const named = this.reference(kind, form, true);
    if (Agents.isRefused(named)) {
      const refused = this.refuse('STS-AGENT-0009', named.sentence);
      log.debug("Leaving Agents.issue(). Reference.");
      return refused;
    }
    const kept = this.bindingRefusal(held, 'issueCredential', kind,
      named.ref, who);
    if (kept) {
      log.debug("Leaving Agents.issue(). Not this actor's to bind.");
      return kept;
    }
    // Before looking: one released at another node may not be known here.
    if (!alone) {
      log.debug("Leaving Agents.issue(). Under the reference's claim.");
      return this.bindAlone('issueCredential', kind, named.ref, form, who);
    }
    if (this.bound(kind, named.ref, '')) {
      const refused = this.refuse('STS-AGENT-0010',
        'That credential is already bound to an agent.');
      log.debug("Leaving Agents.issue(). Bound.");
      return refused;
    }
    if (bundle.credentials.length >= properties.AGENT_CREDENTIAL_MAX) {
      const refused = this.refuse('STS-AGENT-0011',
        'The agent already holds as many of those records as it can.');
      log.debug("Leaving Agents.issue(). Full.");
      return refused;
    }
    const status = this.born(held);
    const id = stsCrypto.randomUuid();
    bundle.credentials.push({
      id: id,
      kind: kind,
      ref: named.ref,
      issuer: named.pair && named.pair.issuer,
      subject: named.pair && named.pair.subject,
      tenant: named.pair && named.pair.tenant,
      // Said by the registration that is making the agent, never by a body
      // an administrator or an owner sent.
      platform: who.platform ? String(who.platform) : undefined,
      status: status,
      rotatedFrom: '',
      history: [Agents.event(actor, 'issue', '', status)]
    });
    const done = this.commit(held, bundle,
      'The credential ' + id + ' was recorded.');
    if (done && done.ok === true) {
      this.recorded('agent.credential', held.identifier, actor,
        'credential issued', { act: 'issue', credential: id, kind: kind,
          ref: named.ref, to: status });
      this.told('credential-issued', held.identifier, { kind: kind });
    }
    log.debug("Leaving Agents.issue(). " + id);
    return done;
  }

  /**
   * Revokes one credential and records another of the same kind.
   * The agent's id does not change. The old reference stays on the
   * revoked record.
   *
   * @param held - the agent
   * @param form - the body
   * @param who - the token's subject
   * @param alone - whether nobody else can be binding the reference
   * @returns the result, or `bindAlone()`'s promise of it
   */
  rotate(held: Held, form: Json, who: Caller, alone: boolean): Json {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.rotate().");
    const actor = who.name;
    const bundle = Agents.bundle(held.records);
    if (!bundle) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.rotate(). Unreadable.");
      return refused;
    }
    const current = Agents.findCredential(bundle,
      String((form && form.credential) || '').trim());
    if (!current) {
      const refused = this.refuse('STS-AGENT-0013', 'No such credential.');
      log.debug("Leaving Agents.rotate(). None.");
      return refused;
    }
    if (current.status === 'revoked') {
      const refused = this.refuse('STS-AGENT-0015', CRED_ACT);
      log.debug("Leaving Agents.rotate(). Revoked.");
      return refused;
    }
    const named = this.reference(current.kind, form, true);
    if (Agents.isRefused(named)) {
      const refused = this.refuse('STS-AGENT-0009', named.sentence);
      log.debug("Leaving Agents.rotate(). Reference.");
      return refused;
    }
    const kept = this.bindingRefusal(held, 'rotateCredential',
      current.kind, named.ref, who);
    if (kept) {
      log.debug("Leaving Agents.rotate(). Not this actor's to bind.");
      return kept;
    }
    if (!alone) {
      log.debug("Leaving Agents.rotate(). Under the reference's claim.");
      return this.bindAlone('rotateCredential', current.kind, named.ref,
                            form, who);
    }
    if (this.bound(current.kind, named.ref, current.id)) {
      const refused = this.refuse('STS-AGENT-0010',
        'That credential is already bound to an agent.');
      log.debug("Leaving Agents.rotate(). Bound.");
      return refused;
    }
    if (bundle.credentials.length >= properties.AGENT_CREDENTIAL_MAX) {
      const refused = this.refuse('STS-AGENT-0011',
        'The agent already holds as many of those records as it can.');
      log.debug("Leaving Agents.rotate(). Full.");
      return refused;
    }
    const status = this.born(held);
    const id = stsCrypto.randomUuid();
    Agents.shift(current, 'revoked', 'rotate', actor,
      properties.AGENT_HISTORY_MAX);
    bundle.credentials.push({
      id: id,
      kind: current.kind,
      ref: named.ref,
      issuer: named.pair && named.pair.issuer,
      subject: named.pair && named.pair.subject,
      tenant: named.pair && named.pair.tenant,
      platform: current.platform,
      status: status,
      rotatedFrom: current.id,
      history: [Agents.event(actor, 'rotate', '', status)]
    });
    const done = this.commit(held, bundle,
      'The credential ' + id + ' replaced ' + current.id + '.');
    if (done && done.ok === true) {
      this.recorded('agent.credential', held.identifier, actor,
        'credential rotated', { act: 'rotate', credential: id,
          kind: current.kind, ref: named.ref, replaced: current.id,
          to: status });
      this.told('credential-rotated', held.identifier,
        { kind: current.kind });
    }
    log.debug("Leaving Agents.rotate(). " + id);
    return done;
  }

  /**
   * Activates, suspends or revokes one credential. Activation also
   * requires the agent a reader sees to be active or restricted.
   *
   * @param held - the agent
   * @param action - the act
   * @param form - the body
   * @param actor - the token's subject
   * @returns the result
   */
  moveCredential(held: Held, action: string, form: Json,
      actor: string): Json {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.moveCredential(). " + action);
    const bundle = Agents.bundle(held.records);
    if (!bundle) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.moveCredential(). Unreadable.");
      return refused;
    }
    const current = Agents.findCredential(bundle,
      String((form && form.credential) || '').trim());
    if (!current) {
      const refused = this.refuse('STS-AGENT-0013', 'No such credential.');
      log.debug("Leaving Agents.moveCredential(). None.");
      return refused;
    }
    const from = current.status;
    let to = '';
    let act = '';
    if (action === 'activateCredential') {
      const effective = this.unexpired(held, Date.now());
      if (effective !== 'active' && effective !== 'restricted') {
        const refused = this.refuse('STS-AGENT-0015', NOT_ACTIVE);
        log.debug("Leaving Agents.moveCredential(). Agent.");
        return refused;
      }
      if (from === 'inactive' || from === 'suspended') {
        to = 'active';
        act = 'activate';
      }
    } else if (action === 'suspendCredential') {
      if (from === 'active') {
        to = 'suspended';
        act = 'suspend';
      }
    } else if (action === 'revokeCredential' &&
        (from === 'inactive' || from === 'active' ||
          from === 'suspended')) {
      to = 'revoked';
      act = 'revoke';
    }
    if (!to) {
      const refused = this.refuse('STS-AGENT-0015', CRED_ACT);
      log.debug("Leaving Agents.moveCredential(). Not allowed.");
      return refused;
    }
    Agents.shift(current, to, act, actor, properties.AGENT_HISTORY_MAX);
    const done = this.commit(held, bundle,
      'The credential ' + current.id + ' is ' + to + '.');
    if (done && done.ok === true) {
      this.recorded('agent.credential', held.identifier, actor,
        'credential ' + to, { act: act, credential: current.id,
          kind: current.kind, ref: current.ref, from: from, to: to });
      this.told(to === 'active' ? 'credential-activated' :
        'credential-' + to, held.identifier, { kind: current.kind });
    }
    log.debug("Leaving Agents.moveCredential(). " + to);
    return done;
  }

  /**
   * Stores an attestation of a SPIFFE credential as its digest.
   * The same digest, on any agent, is refused. The bytes are not
   * stored.
   *
   * @param held - the agent
   * @param form - the body
   * @param actor - the token's subject
   * @returns the result
   */
  attest(held: Held, form: Json, actor: string): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.attest(). actor=" + actor);
    const read = this.readAttestation(held, form);
    if (read.ok !== true) {
      log.debug("Leaving Agents.attest(). Refused.");
      return read;
    }
    const done = this.storeDigest(held, read.credential, read.digest,
      read.expiresAt, actor);
    log.debug("Leaving Agents.attest().");
    return done;
  }

  /**
   * What an attestation names, hashed, with nothing stored.
   *
   * @param held - the agent
   * @param form - `credential`, `attestation` and `expiresAt`
   * @returns the credential, the digest and the expiry, or the refusal
   */
  private readAttestation(held: Held, form: Json): Json {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.readAttestation().");
    const bundle = Agents.bundle(held.records);
    if (!bundle) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.readAttestation(). Unreadable.");
      return refused;
    }
    const current = Agents.findCredential(bundle,
      String((form && form.credential) || '').trim());
    if (!current) {
      const refused = this.refuse('STS-AGENT-0013', 'No such credential.');
      log.debug("Leaving Agents.readAttestation(). None.");
      return refused;
    }
    if (current.kind !== 'spiffe') {
      const refused = this.refuse('STS-AGENT-0009',
        'That credential is not a SPIFFE binding.');
      log.debug("Leaving Agents.readAttestation(). Kind.");
      return refused;
    }
    if (current.status === 'revoked') {
      const refused = this.refuse('STS-AGENT-0015', CRED_ACT);
      log.debug("Leaving Agents.readAttestation(). Revoked.");
      return refused;
    }
    const text = this.readText(form && form.attestation,
      properties.AGENT_ATTESTATION_TEXT_MAX);
    if (!text.ok || !text.value) {
      const refused = this.refuse('STS-AGENT-0009',
        'The attestation was rejected.');
      log.debug("Leaving Agents.readAttestation(). Text.");
      return refused;
    }
    const expiry = Agents.readExpiry(form && form.expiresAt);
    if (!expiry.ok || !expiry.value ||
        Agents.past(expiry.value, Date.now())) {
      const refused = this.refuse('STS-AGENT-0014',
        'The attestation expiry must be an ISO-8601 instant in UTC, ' +
        'in the future.');
      log.debug("Leaving Agents.readAttestation(). Expiry.");
      return refused;
    }
    const digest = stsCrypto.sha256Hex(text.value);
    log.debug("Leaving Agents.readAttestation().");
    return { ok: true, credential: current.id, digest: digest,
             expiresAt: expiry.value };
  }

  /**
   * What a workload-evidence link may be offered or used for: an agent whose
   * credentials can still change, and its SPIFFE credentials that are not
   * revoked. An agent with none has nothing to attest.
   *
   * @param id - the agent's id
   * @returns `{ ok, agent, name, credentials }`, or the refusal
   */
  evidenceSubject(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.evidenceSubject().");
    const asked = String(id || '').trim();
    const held = asked && asked.length <= 128 ? this.one(asked) : null;
    if (!held) {
      const refused = this.refuse('STS-AGENT-0005', 'No such agent.');
      log.debug("Leaving Agents.evidenceSubject(). Missing.");
      return refused;
    }
    const bundle = Agents.bundle(held.records);
    if (!bundle || !this.openForCredential(held)) {
      const refused = this.refuse(bundle ? 'STS-AGENT-0008' :
        'STS-AGENT-0006', bundle ? 'The agent is in a terminal state, so ' +
        'it cannot be changed that way.' : 'The agent could not be stored.');
      log.debug("Leaving Agents.evidenceSubject(). Closed.");
      return refused;
    }
    const credentials = bundle.credentials.filter(
      function (cred: Cred): boolean {
        return cred.kind === 'spiffe' && cred.status !== 'revoked';
      }).map(function (cred: Cred): Json {
      return { id: cred.id, ref: cred.ref };
    });
    if (!credentials.length) {
      const refused = this.refuse('STS-AGENT-0531', NO_WORKLOAD_TO_ATTEST);
      log.debug("Leaving Agents.evidenceSubject(). No SPIFFE ID.");
      return refused;
    }
    log.debug("Leaving Agents.evidenceSubject(). " + credentials.length);
    return { ok: true, agent: held.identifier,
             name: held.displayName || held.purpose || '',
             credentials: credentials };
  }

  /**
   * Whether `attestWorkload` would refuse this now, storing nothing and
   * claiming nothing: a link that works once asks before it is spent. The
   * act decides again.
   *
   * @param form - `id`, `credential`, `attestation` and `expiresAt`
   * @returns the refusal, or null
   */
  evidenceRefusal(form: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering Agents.evidenceRefusal().");
    const subject = this.evidenceSubject(form && form.id);
    const held = subject.ok === true ? this.one(subject.agent) : null;
    const read = held ? this.readAttestation(held, form) : subject;
    const out = !held || read.ok !== true ? read :
      this.digestRefusal(held, read.credential, read.digest,
        read.expiresAt);
    log.debug("Leaving Agents.evidenceRefusal(). " + !!out);
    return out;
  }

  /**
   * Why a digest cannot be recorded now, or null. Nothing is stored.
   *
   * @param held - the agent
   * @param credentialId - the SPIFFE credential
   * @param digest - the SHA-256 hex digest
   * @param expiresAt - when it stops counting
   * @returns the refusal, or null
   */
  private digestRefusal(held: Held, credentialId: string, digest: string,
      expiresAt: string): Json | null {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.digestRefusal().");
    const bundle = Agents.bundle(held.records);
    if (!bundle) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.digestRefusal(). Unreadable.");
      return refused;
    }
    const expiry = String(expiresAt || '').trim();
    const at = Date.parse(expiry);
    if (!expiry || !ISO.test(expiry) || !isFinite(at) ||
        Agents.past(expiry, Date.now())) {
      const refused = this.refuse('STS-AGENT-0014',
        'The attestation expiry must be an ISO-8601 instant in UTC, ' +
        'in the future.');
      log.debug("Leaving Agents.digestRefusal(). Expiry.");
      return refused;
    }
    const hashed = String(digest || '').trim();
    if (!DIGEST.test(hashed)) {
      const refused = this.refuse('STS-AGENT-0009',
        'The attestation was rejected.');
      log.debug("Leaving Agents.digestRefusal(). Digest.");
      return refused;
    }
    const current = Agents.findCredential(bundle, credentialId);
    if (!current || current.kind !== 'spiffe') {
      const refused = this.refuse('STS-AGENT-0009',
        'That credential is not a SPIFFE binding.');
      log.debug("Leaving Agents.digestRefusal(). Credential.");
      return refused;
    }
    if (current.status === 'revoked') {
      const refused = this.refuse('STS-AGENT-0015', CRED_ACT);
      log.debug("Leaving Agents.digestRefusal(). Revoked.");
      return refused;
    }
    if (this.seen(hashed)) {
      const refused = this.refuse('STS-AGENT-0012',
        'That attestation was already presented.');
      log.debug("Leaving Agents.digestRefusal(). Replay.");
      return refused;
    }
    if (bundle.attestations.length >=
        properties.AGENT_ATTESTATION_MAX) {
      const refused = this.refuse('STS-AGENT-0011',
        'The agent already holds as many of those records as it can.');
      log.debug("Leaving Agents.digestRefusal(). Full.");
      return refused;
    }
    log.debug("Leaving Agents.digestRefusal(). None.");
    return null;
  }

  /**
   * Records a digest that was already hashed. The digest confers no
   * authority. It is spent through the claim store before it is written,
   * so a second worker that already claimed it is refused.
   *
   * @param held - the agent
   * @param credentialId - the SPIFFE credential
   * @param digest - the SHA-256 hex digest
   * @param expiresAt - when it stops counting
   * @param actor - who presented it
   * @returns the result, or a promise of it once the claim is asked
   */
  storeDigest(held: Held, credentialId: string, digest: string,
      expiresAt: string, actor: string): Json {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.storeDigest().");
    const stopped = this.digestRefusal(held, credentialId, digest,
      expiresAt);
    if (stopped) {
      log.debug("Leaving Agents.storeDigest(). Refused.");
      return stopped;
    }
    const expiry = String(expiresAt).trim();
    const at = Date.parse(expiry);
    const hashed = String(digest).trim();
    let claims: Json = null;
    let realm = '';
    try {
      claims = require('../cluster/cluster_claims');
      realm = String(require('./realms').currentId() || '');
    } catch (e) {
      // No claim store means the digest cannot be spent once.
      // Storing it would let the next worker accept the replay.
      log.debug("Caught in Agents.storeDigest(): " +
        ((e && (e as Error).message) || e));
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.storeDigest(). No claims.");
      return refused;
    }
    const self = this;
    const ttlMs = at - Date.now();
    return claims.claim({
      scope: 'agent-attestation',
      value: hashed,
      ttlMs: ttlMs,
      realm: realm
    }).then(function (answer: Json): Json {
      if (!answer || answer.ok !== true) {
        if (answer && answer.reason === 'used') {
          const refused = self.refuse('STS-AGENT-0012',
            'That attestation was already presented.');
          log.debug("Leaving Agents.storeDigest(). Used.");
          return refused;
        }
        const refused = self.refuse('STS-AGENT-0006',
          'The agent could not be stored.');
        log.debug("Leaving Agents.storeDigest(). Claim.");
        return refused;
      }
      // Read again: the claim was an await, and another act may have
      // revoked the credential, or ended the agent, meanwhile.
      const fresh = self.one(held.identifier);
      const again = fresh && Agents.bundle(fresh.records);
      if (!fresh || !again) {
        const refused = self.refuse('STS-AGENT-0006',
          'The agent could not be stored.');
        log.debug("Leaving Agents.storeDigest(). Unreadable after.");
        return refused;
      }
      const bound = Agents.findCredential(again, credentialId);
      if (!bound || bound.status === 'revoked') {
        const refused = self.refuse('STS-AGENT-0015', CRED_ACT);
        log.debug("Leaving Agents.storeDigest(). Revoked meanwhile.");
        return refused;
      }
      if (self.seen(hashed)) {
        const refused = self.refuse('STS-AGENT-0012',
          'That attestation was already presented.');
        log.debug("Leaving Agents.storeDigest(). Seen after.");
        return refused;
      }
      if (again.attestations.length >=
          properties.AGENT_ATTESTATION_MAX) {
        const refused = self.refuse('STS-AGENT-0011',
          'The agent already holds as many of those records as it ' +
          'can.');
        log.debug("Leaving Agents.storeDigest(). Full after.");
        return refused;
      }
      const id = stsCrypto.randomUuid();
      again.attestations.push({
        id: id,
        credentialId: credentialId,
        digest: hashed,
        presentedAt: new Date().toISOString(),
        expiresAt: expiry
      });
      const done = self.commit(fresh, again,
        'The attestation ' + id + ' was recorded.');
      if (!done || done.ok !== true) {
        const refused = self.refuse('STS-AGENT-0006',
          'The agent could not be stored.');
        log.debug("Leaving Agents.storeDigest(). Not stored.");
        return refused;
      }
      self.recorded('agent.attestation', held.identifier, actor,
        'attestation recorded', { attestation: id, credential: credentialId,
          digest: hashed, expiresAt: expiry });
      log.debug("Leaving Agents.storeDigest(). " + id);
      return done;
    }).catch(function (e: Json): Json {
      // The claim store said it never rejects. A throw is still a
      // store failure, and the digest is not written.
      log.debug("Caught in Agents.storeDigest(): " +
        ((e && e.message) || e));
      const refused = self.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.storeDigest(). Threw.");
      return refused;
    });
  }

  /**
   * Whether resolving a SPIFFE credential requires a current
   * attestWorkload digest. Only a value read as true turns that on.
   * A settings table with no such row is a refusal: a missing key
   * read as false would turn the option off by accident. A throw
   * from the read is not caught here, so it is not false either.
   *
   * @returns true when the option is on, false when it was read as
   *   off, or a refusal when the row is not in the table
   */
  attestationRequired(): boolean | Json {
    const { log } = this.deps;
    log.debug("Entering Agents.attestationRequired().");
    const config = require('./config');
    const rows = config && config.SETTINGS;
    let declared = false;
    if (Array.isArray(rows)) {
      rows.forEach(function (row: Json): void {
        if (row && row.key === 'agents.requireAttestation') {
          declared = true;
        }
      });
    }
    if (!declared || typeof config.value !== 'function') {
      const refused = this.refuse('STS-CORE-0004',
        'The require-attestation option could not be read.');
      log.debug("Leaving Agents.attestationRequired(). No row.");
      return refused;
    }
    const read = config.value('agents.requireAttestation');
    if (typeof read !== 'boolean') {
      const refused = this.refuse('STS-CORE-0006',
        'The require-attestation option could not be read.');
      log.debug("Leaving Agents.attestationRequired(). Not a boolean.");
      return refused;
    }
    log.debug("Leaving Agents.attestationRequired(). " + read);
    return read;
  }

  /**
   * Says which agent a live reference names, and that it confers no
   * authority. A reference bound to a different agent than the one
   * named in the body is refused.
   *
   * A SPIFFE credential is asked whether a current attestWorkload
   * digest is required. The question is not asked of any other kind,
   * so those answers stay as they are when the option is unread.
   * Read as false, this credential is answered as it is today. Read
   * as true, no current digest is a refusal. A throw is rethrown:
   * it is not an answer that the credential is usable.
   *
   * @param form - the body
   * @returns the result
   */
  resolve(form: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.resolve().");
    const kind = String((form && form.kind) || '').trim();
    const named = this.reference(kind, form, false);
    if (Agents.isRefused(named)) {
      const refused = this.refuse('STS-AGENT-0009', named.sentence);
      log.debug("Leaving Agents.resolve(). Reference.");
      return refused;
    }
    const rawId = String((form && form.id) || '').trim();
    if (rawId.length > 128) {
      const refused = this.refuse('STS-AGENT-0005', 'No such agent.');
      log.debug("Leaving Agents.resolve(). A long id.");
      return refused;
    }
    const owner = this.bound(kind, named.ref, '');
    if (!owner) {
      const refused = this.refuse('STS-AGENT-0013', 'No such credential.');
      log.debug("Leaving Agents.resolve(). Unbound.");
      return refused;
    }
    if (rawId && rawId !== owner) {
      const refused = this.refuse('STS-AGENT-0010',
        'That credential is bound to a different agent.');
      log.debug("Leaving Agents.resolve(). Another agent.");
      return refused;
    }
    const held = this.one(owner);
    if (!held) {
      const refused = this.refuse('STS-AGENT-0005', 'No such agent.');
      log.debug("Leaving Agents.resolve(). Missing.");
      return refused;
    }
    const bundle = Agents.bundle(held.records);
    let status = '';
    let credentialId = '';
    if (bundle) {
      bundle.credentials.forEach(function (cred: Cred): void {
        if (!status && cred.kind === kind && cred.ref === named.ref &&
            cred.status !== 'revoked') {
          status = cred.status;
          credentialId = cred.id;
        }
      });
    }
    if (kind === 'spiffe') {
      let required: boolean | Json = false;
      try {
        required = this.attestationRequired();
      } catch (e) {
        // A failed read is not the option being off. Rethrowing
        // leaves no usable answer.
        log.debug("Caught in Agents.resolve(): " +
          ((e && (e as Error).message) || e));
        log.debug("Leaving Agents.resolve(). Option unread.");
        throw e;
      }
      if (required && typeof required === 'object') {
        log.debug("Leaving Agents.resolve(). Option.");
        return required;
      }
      if (required === true && status &&
          !Agents.currentDigest(bundle, credentialId, Date.now())) {
        const refused = this.refuse('STS-AGENT-0015',
          'The credential has no current attestation.');
        log.debug("Leaving Agents.resolve(). No digest.");
        return refused;
      }
    }
    const effective = this.effective(held, Date.now());
    const usable = Agents.usable(status, effective);
    const out = {
      ok: true,
      message: usable ? USABLE : NOT_USABLE,
      agent: this.viewOf(held)
    };
    log.debug("Leaving Agents.resolve(). " + usable);
    return out;
  }

  /**
   * One credential act. The actor is the token's subject. An agent
   * does not administer the register. The owner's rule is unchanged:
   * an attestation and a resolve do not require an active owner.
   *
   * @param action - the act
   * @param form - the body
   * @param actor - the token's subject
   * @param alone - whether nobody else can be binding the reference
   * @returns the result, or a promise of it
   */
  credentialAct(action: string, form: Json, actor: Caller,
      alone: boolean = !this.shared()): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.credentialAct(). " + action);
    if (action === 'resolveCredential') {
      const answered = this.resolve(form);
      log.debug("Leaving Agents.credentialAct(). Resolve.");
      return answered;
    }
    const found = this.credentialHolder(action, form);
    if (!found.held) {
      log.debug("Leaving Agents.credentialAct(). Not an agent that may.");
      return found.refused;
    }
    const held = found.held;
    let done: Json;
    if (action === 'issueCredential') {
      done = this.issue(held, form, actor, alone);
    } else if (action === 'rotateCredential') {
      done = this.rotate(held, form, actor, alone);
    } else if (action === 'attestWorkload') {
      done = this.attest(held, form, actor.name);
    } else {
      done = this.moveCredential(held, action, form, actor.name);
    }
    log.debug("Leaving Agents.credentialAct().");
    return done;
  }

  /**
   * The agent a credential act is about, or why it may not take one now.
   *
   * @param action - the act
   * @param form - the body
   * @returns `{ held }`, or `{ refused }`
   */
  private credentialHolder(action: string, form: Json):
      { held?: Held; refused?: Json } {
    const { log } = this.deps;
    log.debug("Entering Agents.credentialHolder(). " + action);
    const id = Agents.identity(form);
    if (!id) {
      const refused = this.refuse('STS-AGENT-0005', 'No such agent.');
      log.debug("Leaving Agents.credentialHolder(). No id.");
      return { refused: refused };
    }
    const held = this.one(id);
    if (!held) {
      const refused = this.refuse('STS-AGENT-0005', 'No such agent.');
      log.debug("Leaving Agents.credentialHolder(). Missing.");
      return { refused: refused };
    }
    if (held.lifecycle === 'quarantined') {
      const refused = this.refuse('STS-AGENT-0700', QUARANTINED);
      log.debug("Leaving Agents.credentialHolder(). Quarantined.");
      return { refused: refused };
    }
    if (!this.openForCredential(held)) {
      const refused = this.refuse('STS-AGENT-0008',
        'The agent is in a terminal state, so it cannot be changed ' +
        'that way.');
      log.debug("Leaving Agents.credentialHolder(). Terminal.");
      return { refused: refused };
    }
    if (action !== 'attestWorkload' && !this.answered(held)) {
      const refused = this.refuse('STS-AGENT-0063', NOT_OWNER);
      log.debug("Leaving Agents.credentialHolder(). Owner.");
      return { refused: refused };
    }
    log.debug("Leaving Agents.credentialHolder().");
    return { held: held };
  }

  /**
   * How many live access and refresh tokens recording an OAuth client for an
   * agent would revoke, and for how many people: what the console says
   * before it records one. Nothing is changed.
   *
   * It is asked as the act is: the same caller, the same act and the same
   * questions to the access-control policy. Where the act would refuse the
   * client, whether it is no application, is somebody else's, or is bound
   * already, the one answer is that it cannot be recorded, so this says
   * nothing about a client the caller may not have.
   *
   * The numbers are what is held now. A token issued before the act is
   * revoked by it as well.
   *
   * @param form - `id`, `ref`, and `credential` when that one is rotated
   * @param actorIn - who asks
   * @returns a promise of `{ ok, tokens, people, more }`, or a refusal
   */
  async clientTokensAtStake(form: Json, actorIn: unknown): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Agents.clientTokensAtStake().");
    const caller = this.callerOf(actorIn);
    const credential = String(form.credential || '').trim();
    const action = credential ? 'rotateCredential' : 'issueCredential';
    const barred = this.barred(caller, Agents.identity(form), action);
    if (barred) {
      log.debug("Leaving Agents.clientTokensAtStake(). Not permitted.");
      return barred;
    }
    const found = this.credentialHolder(action, form);
    if (!found.held) {
      log.debug("Leaving Agents.clientTokensAtStake(). No agent.");
      return found.refused;
    }
    const bundle = Agents.bundle(found.held.records);
    if (!bundle) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be read.');
      log.debug("Leaving Agents.clientTokensAtStake(). Unreadable.");
      return refused;
    }
    const current = credential ? Agents.findCredential(bundle, credential) :
      null;
    if (credential && (!current || current.status === 'revoked')) {
      const refused = this.refuse('STS-AGENT-0013', 'No such credential.');
      log.debug("Leaving Agents.clientTokensAtStake(). No credential.");
      return refused;
    }
    if (current && current.kind !== 'oauth-client') {
      log.debug("Leaving Agents.clientTokensAtStake(). Not a client.");
      return { ok: true, tokens: 0, people: 0, more: false };
    }
    const named = this.reference('oauth-client', form, true);
    if (Agents.isRefused(named) ||
        this.bindingRefusal(found.held, action, 'oauth-client', named.ref,
                            caller) ||
        this.bound('oauth-client', named.ref, credential)) {
      const refused = this.refuse('STS-AGENT-0830',
        'That client cannot be recorded for this agent.');
      log.debug("Leaving Agents.clientTokensAtStake(). Not this client.");
      return refused;
    }
    const names = this.clientNamesAdded(Agents.clientRefs(bundle),
                                        [named.ref]);
    const held = names.length ? await require(
      '../oauth-oidc/authorization_revocation').clientHolds(names) :
      { tokens: 0, people: 0, more: false };
    log.debug("Leaving Agents.clientTokensAtStake(). " + held.tokens);
    return { ok: true, tokens: held.tokens, people: held.people,
             more: held.more };
  }

  /**
   * The agent id a session was opened with. A distinguished name
   * contributes its cn. A value with no equals sign is already the
   * id. Anything else ends nothing: it is not every session.
   *
   * @param agentDn - the distinguished name, or the id
   * @returns the id, or empty
   */
  static agentIdOf(agentDn: string): string {
    helpers.log.debug("Entering Agents.agentIdOf().");
    const text = String(agentDn || '').trim();
    if (!text) {
      helpers.log.debug("Leaving Agents.agentIdOf(). Empty.");
      return '';
    }
    if (text.indexOf('=') < 0) {
      helpers.log.debug("Leaving Agents.agentIdOf(). Bare.");
      return text;
    }
    const match = /^cn=([^,]+)/i.exec(text);
    const id = match ? match[1] : '';
    helpers.log.debug("Leaving Agents.agentIdOf(). " +
      (id ? 'cn' : 'none'));
    return id;
  }

  /**
   * Whether that party text is this agent. A client id is not.
   *
   * @param value - a delegator, a delegate or a sponsor
   * @param id - the agent's id
   * @returns true when the party is that agent
   */
  static namesAgent(value: unknown, id: string): boolean {
    helpers.log.debug("Entering Agents.namesAgent().");
    let party: Json = null;
    try {
      const delegations = require('./agent_delegations');
      party = delegations.AgentDelegations.party(value);
    } catch (e) {
      helpers.log.debug("Caught in Agents.namesAgent(): " +
        ((e && (e as Error).message) || e));
      helpers.log.debug("Leaving Agents.namesAgent(). Unavailable.");
      return false;
    }
    const want = 'agent:' + String(id || '').toLowerCase();
    const yes = !!(party && party.identity === want);
    helpers.log.debug("Leaving Agents.namesAgent(). " + yes);
    return yes;
  }

  /**
   * Whether two sponsor texts are the same principal. The stored
   * sponsor is the caller's original text, so the match is the
   * party's identity, not the raw distinguished name.
   *
   * @param stored - the relationship's sponsor
   * @param dn - the person who was disabled or deleted
   * @returns true when they are the same principal
   */
  static sameSponsor(stored: unknown, dn: string): boolean {
    helpers.log.debug("Entering Agents.sameSponsor().");
    let left: Json = null;
    let right: Json = null;
    try {
      const delegations = require('./agent_delegations');
      left = delegations.AgentDelegations.party(stored);
      right = delegations.AgentDelegations.party(dn);
    } catch (e) {
      helpers.log.debug("Caught in Agents.sameSponsor(): " +
        ((e && (e as Error).message) || e));
      helpers.log.debug("Leaving Agents.sameSponsor(). Unavailable.");
      return false;
    }
    const yes = !!(left && right && left.identity &&
      left.identity === right.identity);
    helpers.log.debug("Leaving Agents.sameSponsor(). " + yes);
    return yes;
  }

  /**
   * Whether this credential holds an attestWorkload digest that has
   * not expired. A digest stored against another credential does not
   * count. An unreadable bundle has none.
   *
   * @param bundle - the agent's records, or null
   * @param credentialId - the SPIFFE credential
   * @param now - the clock, in milliseconds
   * @returns true when one digest is still current
   */
  static currentDigest(bundle: Bundle | null, credentialId: string,
      now: number): boolean {
    helpers.log.debug("Entering Agents.currentDigest().");
    if (!bundle || !credentialId) {
      helpers.log.debug("Leaving Agents.currentDigest(). None.");
      return false;
    }
    let fresh = false;
    bundle.attestations.forEach(function (att: Attestation): void {
      if (fresh) {
        return;
      }
      if (att.credentialId === credentialId &&
          !Agents.past(att.expiresAt, now)) {
        fresh = true;
      }
    });
    helpers.log.debug("Leaving Agents.currentDigest(). " + fresh);
    return fresh;
  }

  /**
   * One audit row for an act already stored. Losing it does not undo the
   * act.
   *
   * @param action - the audit action
   * @param target - the agent, or the delegation
   * @param actor - who acted
   * @param summary - what changed
   * @param detail - the values
   * @param code - the failure's code, when it is one
   */
  private recorded(action: string, target: string, actor: string,
      summary: string, detail: Json, code: string = ''): void {
    const { log } = this.deps;
    log.debug("Entering Agents.recorded(). " + action);
    try {
      const by = require('./protected_fields').principal();
      require('./audit').audit({
        protocol: by && by.door === 'scim' ? 'SCIM' : 'Management API',
        channel: 'https',
        outcome: code ? 'error' : 'success',
        // error-code: none — the caller's, empty for an act that succeeded
        errorCode: code || undefined,
        action: action,
        actor: actor,
        summary: summary,
        target: target,
        detail: detail
      });
    } catch (e) {
      log.debug("Caught in Agents.recorded(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving Agents.recorded().");
  }

  /**
   * One lifecycle transition, including registration.
   *
   * @param id - the agent
   * @param from - the lifecycle before, or empty on create
   * @param to - the lifecycle stored
   * @param reason - the reason, or empty
   * @param actor - who acted
   */
  recordLifecycle(id: string, from: string, to: string,
      reason: string, actor: string): void {
    const { log } = this.deps;
    log.debug("Entering Agents.recordLifecycle().");
    const detail: Json = { from: from, to: to };
    if (reason) {
      detail.reason = reason;
    }
    this.recorded('agent.lifecycle', id, actor,
      (from || 'none') + ' to ' + to, detail);
    log.debug("Leaving Agents.recordLifecycle().");
  }

  /**
   * The owner or the sponsor was replaced. `previous` and `next` are
   * distinguished names. The lifecycle row is a different act.
   *
   * @param which - `owner` or `sponsor`
   * @param id - the agent
   * @param previous - who it was
   * @param next - who it is
   * @param actor - who acted
   */
  recordReassign(which: string, id: string, previous: string,
      next: string, actor: string): void {
    const { log } = this.deps;
    log.debug("Entering Agents.recordReassign().");
    this.recorded('agent.reassign', id, actor, which + ' reassigned',
      { which: which, previous: previous, next: next });
    log.debug("Leaving Agents.recordReassign().");
  }

  /**
   * Stores one delegation suspended or revoked because of what happened to
   * its agent or its sponsor, with an audit row that says why. The engine
   * signals it. A row that could not be stored is an error row and an answer of false:
   * it is still what it was, and the others are still tried.
   *
   * @param store - the write
   * @param id - the delegation
   * @param to - `suspended` or `revoked`
   * @param because - the agent or the sponsor
   * @param actor - who acted
   * @returns whether it is stored
   */
  private cascaded(store: () => Json, id: string, to: string,
      because: string, actor: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.cascaded(). " + to);
    let ok = false;
    try {
      const done = store();
      ok = !!done && done.ok === true;
    } catch (e) {
      log.debug("Caught in Agents.cascaded(): " +
        ((e && (e as Error).message) || e));
    }
    if (ok) {
      this.recorded('agent.delegation.cascaded', id, actor,
        'delegation ' + to, { to: to, because: because });
    } else {
      this.cascadeFailed(id, to, because, actor);
    }
    log.debug("Leaving Agents.cascaded(). " + ok);
    return ok;
  }

  /**
   * A delegation, or the register of them, that a cascade could not store.
   *
   * @param id - the delegation, or empty when none could be read
   * @param to - `suspended` or `revoked`
   * @param because - the agent or the sponsor
   * @param actor - who acted
   */
  private cascadeFailed(id: string, to: string, because: string,
      actor: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering Agents.cascadeFailed().");
    log.error(codes.tag('STS-AGENT-0373') + 'agents: ' +
      (id ? 'the delegation ' + id : 'the delegations') + ' of ' + because +
      ' could not be stored ' + to + '.');
    this.recorded('agent.delegation.cascaded', id || because, actor,
      'not stored ' + to, { to: to, because: because }, 'STS-AGENT-0373');
    log.debug("Leaving Agents.cascadeFailed().");
  }

  /**
   * The relationships of a register answer. One that could not be read is
   * thrown, never read as no rows.
   *
   * @param listed - `delegatorsOf()`, `delegatesOf()` or `sponsoredBy()`
   * @returns the relationships
   */
  private static relationshipsOf(listed: Json): Json[] {
    helpers.log.debug("Entering Agents.relationshipsOf().");
    if (!listed || listed.ok !== true ||
        !Array.isArray(listed.relationships)) {
      helpers.log.debug("Leaving Agents.relationshipsOf(). Unreadable.");
      throw new Error('The delegation register could not be read.');
    }
    helpers.log.debug("Leaving Agents.relationshipsOf().");
    return listed.relationships;
  }

  /**
   * Rows that name this agent as delegator or as delegate, once
   * each. A register that cannot be read throws. The lifecycle
   * passes the entry's cn. party() does not read a bare uuid, so
   * the indexes are asked with that urn. namesAgent still sees the
   * cn. delegatorsOf's selection is not changed.
   *
   * @param delegations - the delegation module
   * @param agentId - the agent's id
   * @returns the rows
   */
  private static rowsForAgent(delegations: Json, agentId: string): Json[] {
    helpers.log.debug("Entering Agents.rowsForAgent().");
    let asked = String(agentId || '');
    if (AGENT_CN.test(asked)) {
      asked = 'urn:uuid:' + asked.toLowerCase();
    }
    const found = [
      Agents.relationshipsOf(delegations.delegatorsOf(asked)),
      Agents.relationshipsOf(delegations.delegatesOf(asked))
    ];
    const rows: Json[] = [];
    const seen = new Set<string>();
    for (let a = 0; a < found.length; a++) {
      const rels = found[a];
      for (let i = 0; i < rels.length; i++) {
        const row = rels[i];
        if (!row || !row.id) {
          continue;
        }
        const id = String(row.id);
        if (seen.has(id)) {
          continue;
        }
        seen.add(id);
        rows.push(row);
      }
    }
    helpers.log.debug("Leaving Agents.rowsForAgent().");
    return rows;
  }

  /**
   * Stores suspended on each live delegation that names this agent,
   * as delegator or delegate. The two indexes are read. The register
   * is not. A past row is left: suspend would refuse it. Resume of
   * the agent does not call resume here. The engine signals each row.
   *
   * @param agentId - the agent
   * @param actor - who acted
   * @returns whether every one of them is stored
   */
  suspendDelegations(agentId: string, actor: string): boolean {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Agents.suspendDelegations().");
    let complete = true;
    try {
      const delegations = require('./agent_delegations');
      const rows = Agents.rowsForAgent(delegations, agentId);
      const now = Date.now();
      rows.forEach(function (row: Json): void {
        if (!row || !row.id || row.status !== 'active') {
          return;
        }
        if (Agents.past(String(row.expiresAt || ''), now)) {
          return;
        }
        const named = Agents.namesAgent(row.delegator, agentId) ||
          Agents.namesAgent(row.delegate, agentId);
        if (!named) {
          return;
        }
        complete = self.cascaded(function (): Json {
          return delegations.suspend(row.id, { actor: actor,
            through: 'lifecycle' });
        }, String(row.id), 'suspended', agentId, actor) && complete;
      });
    } catch (e) {
      // The agent is already suspended. A delegation store that
      // cannot be read does not put the agent back.
      log.debug("Caught in Agents.suspendDelegations(): " +
        ((e && (e as Error).message) || e));
      this.cascadeFailed('', 'suspended', agentId, actor);
      complete = false;
    }
    log.debug("Leaving Agents.suspendDelegations(). " + complete);
    return complete;
  }

  /**
   * Stores revoked on each delegation that names this agent and is
   * not already revoked, including a suspended row and a past row.
   * The two indexes are read. The register is not. Revoke cascades
   * to the children of that row, and the engine signals each one.
   *
   * @param agentId - the agent
   * @param actor - who acted
   * @returns whether every one of them is stored
   */
  revokeDelegations(agentId: string, actor: string): boolean {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Agents.revokeDelegations().");
    let complete = true;
    try {
      const delegations = require('./agent_delegations');
      const rows = Agents.rowsForAgent(delegations, agentId);
      rows.forEach(function (row: Json): void {
        if (!row || !row.id || row.status === 'revoked') {
          return;
        }
        const named = Agents.namesAgent(row.delegator, agentId) ||
          Agents.namesAgent(row.delegate, agentId);
        if (!named) {
          return;
        }
        complete = self.cascaded(function (): Json {
          return delegations.revoke(row.id, { actor: actor,
            through: 'lifecycle' });
        }, String(row.id), 'revoked', agentId, actor) && complete;
      });
    } catch (e) {
      log.debug("Caught in Agents.revokeDelegations(): " +
        ((e && (e as Error).message) || e));
      this.cascadeFailed('', 'revoked', agentId, actor);
      complete = false;
    }
    log.debug("Leaving Agents.revokeDelegations(). " + complete);
    return complete;
  }

  /**
   * The lifecycle write has already succeeded. Ends this agent's
   * live sessions and no other agent's. The read is that agent's
   * index: scanning every session would read every other agent's
   * too. A distinguished name that is not this entry ends nothing.
   *
   * @param agentDn - the agent's distinguished name, or its id
   * @param reason - the lifecycle just stored
   * @returns whether the sessions could be reached
   */
  endSessions(agentDn: string, reason: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.endSessions(). " + reason);
    const agentId = Agents.agentIdOf(agentDn);
    if (!agentId) {
      log.debug("Leaving Agents.endSessions(). No agent.");
      return true;
    }
    let complete = true;
    try {
      const sessions = require('./agent_sessions');
      const listed = sessions.forAgent(agentId) || {};
      const rows = listed.sessions || [];
      rows.forEach(function (row: Json): void {
        if (!row || row.agentId !== agentId || row.live !== true ||
            !row.id) {
          return;
        }
        sessions.terminate(row.id);
      });
    } catch (e) {
      // The lifecycle is already stored. A session that cannot be
      // ended stays listed; the next act tries again.
      log.debug("Caught in Agents.endSessions(): " +
        ((e && (e as Error).message) || e));
      complete = false;
    }
    log.debug("Leaving Agents.endSessions(). " + complete);
    return complete;
  }

  /**
   * The lifecycle a reader sees for the agent this party names, now.
   *
   * @param party - a delegator, a delegate, or an agent id as a urn or DN
   * @returns the effective lifecycle, `missing` when the text names an
   *   agent the register does not hold, or '' when it names no agent
   */
  lifecycleOf(party: unknown): string {
    const { log } = this.deps;
    log.debug("Entering Agents.lifecycleOf().");
    const delegations = require('./agent_delegations');
    const named = delegations.AgentDelegations.party(party);
    let out = '';
    if (named && named.kind === 'agent') {
      const identity = String(named.identity || '');
      const id = identity.indexOf('agent:') === 0 ?
        identity.slice('agent:'.length) : '';
      const held = id ? this.one(id) : null;
      out = held ? this.effective(held, Date.now()) : 'missing';
    }
    log.debug("Leaving Agents.lifecycleOf(). " + (out || 'No agent.'));
    return out;
  }

  /**
   * Whether an agent party may not hold a delegation. A pending agent may
   * be given one before it is activated; it is issued nothing until then. An
   * agent that delegates has to be active, which the policy says
   * (`agent_boundary.ts`) whoever asks for the grant.
   *
   * @param form - what names `delegator` and `delegate`
   * @returns the refusal, or null
   */
  partiesRefusal(form: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering Agents.partiesRefusal().");
    const self = this;
    const stopped = [form.delegator, form.delegate].some(
      function (party: unknown): boolean {
        const now = self.lifecycleOf(party);
        return !!now && ['pending', 'active', 'restricted'].indexOf(now) < 0;
      });
    const out = stopped ? this.refuse('STS-AGENT-0302', AGENT_NOT_ACTIVE) : null;
    log.debug("Leaving Agents.partiesRefusal(). " +
              stopped);
    return out;
  }

  /**
   * Whether anything may be issued for this agent on this relationship.
   *
   * ASKED AT EVERY ISSUANCE, because time expires an agent with no act to
   * cascade from: its relationships stay stored as active. The agent and
   * every agent above it on the chain must be active or restricted now. A
   * restricted agent still acts; it cannot delegate further. A chain that
   * cannot be read to its root is refused.
   *
   * @param agentId - the agent, as a urn or a DN
   * @param relationship - the relationship the issuance rests on
   * @returns the refusal, or null
   */
  issuanceRefusal(agentId: unknown, relationship: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering Agents.issuanceRefusal().");
    const verdicts = require('../xacml/agent_verdicts');
    const verdict = verdicts.ask({ action: verdicts.ACTION.RUN,
      about: require('./agent_question').gather({
        agentId: String(agentId || ''),
        relationshipId: String((relationship && relationship.id) || ''),
        only: 'agent' }) });
    const code = verdict.refused ? verdict.refused.code : '';
    const out = verdict.ok ? null : this.refuse(code,
      code === 'STS-AGENT-0372' ? STALE_USE : AGENT_NOT_ACTIVE);
    log.debug("Leaving Agents.issuanceRefusal(). " + !out);
    return out;
  }

  /**
   * An agent's credentials and what its workload evidence is worth now.
   *
   * @param held - the agent's record
   * @returns the credentials; `none` where no digest is stored, `fresh` where
   *   one of a credential nobody revoked is current, and `stale` otherwise;
   *   and whether the realm requires one. Null when either cannot be read
   */
  evidenceOf(held: Held): { credentials: Cred[], state: string,
      required: boolean } | null {
    const { log } = this.deps;
    log.debug("Entering Agents.evidenceOf().");
    const bundle = Agents.bundle(held.records);
    let required: boolean | Json = null;
    try {
      required = this.attestationRequired();
    } catch (e) {
      // Null below: what cannot be read is not the option being off.
      log.debug("Caught in Agents.evidenceOf(): " +
        ((e && (e as Error).message) || e));
    }
    if (!bundle || typeof required !== 'boolean') {
      log.debug("Leaving Agents.evidenceOf(). Unreadable.");
      return null;
    }
    const now = Date.now();
    const fresh = bundle.credentials.some(function (cred: Cred): boolean {
      return cred.status !== 'revoked' &&
        Agents.currentDigest(bundle, cred.id, now);
    });
    // An agent with no client of its own acts through its hosts'
    // applications (#3695), as an active client of them would.
    const out = { credentials: bundle.credentials.concat(
      this.inheritedOf(held)), required: required,
      state: !bundle.attestations.length ? 'none'
        : (fresh ? 'fresh' : 'stale') };
    log.debug("Leaving Agents.evidenceOf(). " + out.state);
    return out;
  }

  /**
   * Grants a delegation unless either party is an agent that may not hold
   * one. What an agent that delegates has to be is the policy's, inside
   * grant. A party that is not
   * an agent is forwarded. Grant's own refusal is returned as grant
   * returned it.
   *
   * @param body - the grant
   * @param by - `{ actor, through }`, who grants it and by which door
   * @returns the relationship, or a refusal
   */
  delegate(body: Json, by?: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.delegate().");
    let delegations: Json = null;
    try {
      delegations = require('./agent_delegations');
    } catch (e) {
      log.debug("Caught in Agents.delegate(): " +
        ((e && (e as Error).message) || e));
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.delegate(). Unavailable.");
      return refused;
    }
    const form = body && typeof body === 'object' ? body : {};
    const stopped = this.partiesRefusal(form);
    if (stopped) {
      log.debug("Leaving Agents.delegate(). Not active.");
      return stopped;
    }
    if (typeof form.sponsor === 'string' && form.sponsor.trim() &&
        !governance.stands(form.sponsor)) {
      const refused = this.refuse('STS-AGENT-0702', NOT_SPONSORED);
      log.debug("Leaving Agents.delegate(). No sponsor.");
      return refused;
    }
    const granted = delegations.grant(form, by);
    log.debug("Leaving Agents.delegate().");
    return granted;
  }

  // Every name the application of this OAuth client answers to.
  private namesOfClient(clientId: string): string[] {
    const { log, map } = this.deps;
    log.debug("Entering Agents.namesOfClient().");
    const applications = require('./applications');
    const entry: Json = applications.forClientId(clientId) ||
      applications.get(clientId);
    const names: string[] = entry ? [String(entry.identifier || '')]
      .concat(map.fieldOf('OAuthClient', 'clientIds',
        entry.fields || {}) || []) : [];
    log.debug("Leaving Agents.namesOfClient(). " + names.length);
    return names;
  }

  /**
   * Resumes a delegation unless a party is an agent that may not hold one,
   * or its sponsor is not an enabled person. Both doors resume one here.
   *
   * @param id - the relationship id
   * @param by - `{ actor, through }`, who resumes it and by which door
   * @returns the relationship, or a refusal
   */
  resumeDelegation(id: string, by?: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.resumeDelegation().");
    const delegations = require('./agent_delegations');
    const read = delegations.read(id);
    const row = read && read.ok === true ? read.relationship : null;
    let refused = row ? this.partiesRefusal(row) : null;
    if (row && !refused && !governance.stands(row.sponsor)) {
      refused = this.refuse('STS-AGENT-0702', NOT_SPONSORED);
    }
    const out = refused || delegations.resume(id, by);
    log.debug("Leaving Agents.resumeDelegation().");
    return out;
  }

  /**
   * The agents recording this OAuth client, and the reference they record;
   * and the agents its application stands in for (#3695).
   *
   * ONE APPLICATION ENTRY MAY ANSWER TO SEVERAL NAMES, its identifier and
   * each of its client ids, and it authenticates as any of them. A name an
   * agent records is that agent's; a name no agent records is looked up
   * under the entry's other names, so a second client id is not a way round
   * the first one's suspension or its agent. Throws as `holders()` does.
   *
   * `inherited` IS THE AGENTS THAT HAVE NO CLIENT OF THEIR OWN AND NAME A
   * HOST WHOSE APPLICATION REGISTERS THIS CLIENT (`inheritedOf()`): its
   * application is theirs. They are found by the application's hosts
   * (`AgentHosts.applicationHostsOf()`, the application index only, never an
   * agent's own client) and the agents filed under each (`host:<id>`), so
   * nothing is walked. An agent among them that is also in `holders` is
   * left out of `inherited`.
   *
   * @param clientId - the client the request named
   * @returns the agents and the references that found them, and the agents
   *   the client's application stands in for
   */
  private clientHolders(clientId: string):
      { refs: string[], holders: Held[], inherited: Held[] } {
    const { log } = this.deps;
    log.debug("Entering Agents.clientHolders().");
    const own = this.holders('oauth-client', clientId);
    if (own.length) {
      const out = { refs: [clientId], holders: own,
        inherited: this.inheritorsOf(clientId, own) };
      log.debug("Leaving Agents.clientHolders(). As named.");
      return out;
    }
    const names = this.namesOfClient(clientId);
    const refs: string[] = [];
    const found: Held[] = [];
    names.forEach((name: string): void => {
      if (!name || name === clientId || refs.indexOf(name) >= 0) {
        return;
      }
      const held = this.holders('oauth-client', name);
      if (held.length) {
        refs.push(name);
        found.push(...held);
      }
    });
    const inherited = this.inheritorsOf(clientId, found);
    log.debug("Leaving Agents.clientHolders(). " + found.length + ' ' +
      inherited.length);
    return { refs: refs, holders: found, inherited: inherited };
  }

  /**
   * Whether any agent of this realm names an agent host, from the index:
   * a count, never a scan. A register that cannot be asked throws.
   *
   * @returns whether one does
   */
  private hostNamed(): boolean {
    const { log, credentials } = this.deps;
    log.debug("Entering Agents.hostNamed().");
    const yes = credentials.agentStore('anyAgentReference',
      [HOST_SLOT, (row: Json): Json => this.recordedSlots(row)]) === true;
    log.debug("Leaving Agents.hostNamed(). " + yes);
    return yes;
  }

  /**
   * The agents a client's application stands in for (#3695): those that
   * name a host whose application registers this client and have no client
   * of their own. Throws as `holders()` does, and where an agent filed under
   * such a host cannot be parsed: it may be one of them, and nobody can say.
   *
   * @param clientId - the client
   * @param except - agents already found by their own credential
   * @returns the agents
   */
  private inheritorsOf(clientId: string, except: Held[]): Held[] {
    const { log } = this.deps;
    log.debug("Entering Agents.inheritorsOf().");
    const out: Held[] = [];
    if (!clientId || !this.hostNamed()) {
      log.debug("Leaving Agents.inheritorsOf(). None named.");
      return out;
    }
    const seen = except.map((held) => held.identifier);
    const hosts = require('./agent_hosts');
    for (const hostId of hosts.applicationHostsOf(clientId) as string[]) {
      for (const held of this.holders(HOST_SLOT, hostId)) {
        if (!Agents.bundle(held.records)) {
          throw new Error('the credentials of an agent could not be read');
        }
        if (seen.indexOf(held.identifier) < 0 &&
            this.inheritedOf(held).some((one) => one.host === hostId)) {
          seen.push(held.identifier);
          out.push(held);
        }
      }
    }
    log.debug("Leaving Agents.inheritorsOf(). " + out.length);
    return out;
  }

  /**
   * Whether an agent acts through its hosts' application (#3695): it names
   * a host, and it has no OAuth client and no outside platform's workload of
   * its own, IN ANY STATE. A revoked or suspended client of its own is still
   * its own, so taking one away never hands the agent its host's
   * application instead, which could do more.
   *
   * @param held - the agent
   * @param bundle - its credentials, or null where they cannot be read
   * @returns whether it inherits
   */
  static inherits(held: Pick<Held, 'hosts'>, bundle: Bundle | null): boolean {
    // Asked on every token path an inheriting agent takes: no Entering/
    // Leaving pair, which would drown the log.
    return !!bundle && held.hosts.length > 0 && !bundle.credentials.some(
      (cred: Cred) => cred.kind === 'oauth-client' || cred.kind === OUTSIDE);
  }

  /**
   * The OAuth clients an agent that inherits acts through (#3695): one for
   * each host it names that is there now and whose application registers a
   * client id, as an active credential would be, never stored. Its id is
   * `host:` and the host's id, which no credential act finds, so nothing
   * suspends or revokes it but the agent's own lifecycle, its hosts, and
   * the host's application. None for an agent that does not inherit.
   *
   * @param held - the agent
   * @returns the clients, each with the `host` it is of
   */
  inheritedOf(held: Held): Cred[] {
    const { log } = this.deps;
    log.debug("Entering Agents.inheritedOf().");
    const out: Cred[] = [];
    if (!Agents.inherits(held, Agents.bundle(held.records))) {
      log.debug("Leaving Agents.inheritedOf(). It does not.");
      return out;
    }
    const hosts = require('./agent_hosts');
    held.hosts.forEach((hostId: string): void => {
      const got = hosts.get(hostId, false);
      const ids: string[] = got && got.ok === true && got.host
        ? hosts.clientIdsOf(got.host) : [];
      if (ids.length) {
        out.push({ id: 'host:' + hostId, kind: 'oauth-client', ref: ids[0],
          status: 'active', rotatedFrom: '', history: [], host: hostId });
      }
    });
    log.debug("Leaving Agents.inheritedOf(). " + out.length);
    return out;
  }

  /**
   * Every agent this OAuth client is: those that record it, and those its
   * application stands in for (#3695). For a picture of who acts through
   * an application; nothing is decided by it. Throws as `holders()` does.
   *
   * @param clientId - the client
   * @returns the agents
   */
  holdersOfClient(clientId: string): Held[] {
    const { log } = this.deps;
    log.debug("Entering Agents.holdersOfClient().");
    const known = this.clientHolders(String(clientId || '').trim());
    const out = known.holders.concat(known.inherited);
    log.debug("Leaving Agents.holdersOfClient(). " + out.length);
    return out;
  }

  /**
   * The hosts named by the agents whose OWN OAuth client this is (#3695):
   * those holding a credential of it short of revoked. An agent that names
   * none adds nothing, so an agent stored before hosts were named is placed
   * only by its client, as it was. From the index. Throws as `holders()`
   * does.
   *
   * @param clientId - the client
   * @returns the host ids, each once
   */
  ownClientHosts(clientId: string): string[] {
    const { log } = this.deps;
    log.debug("Entering Agents.ownClientHosts().");
    const out: string[] = [];
    const ref = String(clientId || '').trim();
    if (!ref || !this.hostNamed()) {
      log.debug("Leaving Agents.ownClientHosts(). None named.");
      return out;
    }
    this.holders('oauth-client', ref).forEach((held: Held): void => {
      const bundle = Agents.bundle(held.records);
      const live = !!bundle && bundle.credentials.some((cred: Cred) =>
        cred.kind === 'oauth-client' && cred.ref === ref &&
        cred.status !== 'revoked');
      (live ? held.hosts : []).forEach((id: string): void => {
        if (out.indexOf(id) < 0) {
          out.push(id);
        }
      });
    });
    log.debug("Leaving Agents.ownClientHosts(). " + out.length);
    return out;
  }

  /**
   * The agents filed under an agent host (#3695), whatever their state:
   * those that name it. From the index; nothing is walked. Throws as
   * `holders()` does.
   *
   * @param hostId - the host
   * @returns the agents
   */
  namingHost(hostId: string): Held[] {
    const { log } = this.deps;
    log.debug("Entering Agents.namingHost().");
    const out = hostId ? this.holders(HOST_SLOT, String(hostId)) : [];
    log.debug("Leaving Agents.namingHost(). " + out.length);
    return out;
  }

  /**
   * Whether this caller may point an agent host at another application
   * while agents inherit the host's (#3695). For each of them it is the
   * same question as binding that application to the agent: the host's
   * owners and operators may not change what an agent may do by moving
   * its host. Throws as `holders()` does.
   *
   * @param hostId - the host being re-pointed
   * @param application - the application it would name
   * @param caller - who asks, as the host's register describes them
   * @returns the first refusal, or null
   */
  inheritanceRefusal(hostId: string, application: string,
      caller: unknown): Json | null {
    const { log } = this.deps;
    log.debug("Entering Agents.inheritanceRefusal().");
    if (!this.hostNamed()) {
      log.debug("Leaving Agents.inheritanceRefusal(). Nobody names one.");
      return null;
    }
    const who = this.callerOf(caller);
    for (const held of this.inheritingFrom(hostId)) {
      const refused = this.bindingRefusal(held, 'update', 'oauth-client',
        application, who);
      if (refused) {
        log.debug("Leaving Agents.inheritanceRefusal(). Refused.");
        return refused;
      }
    }
    log.debug("Leaving Agents.inheritanceRefusal().");
    return null;
  }

  /**
   * An agent host now names another application, and the agents that
   * inherit it now hold that application's clients (#3695). A client no
   * other agent held stops being an ordinary one, as one bound is: what it
   * was issued is revoked. Called after the host is written.
   *
   * @param hostId - the host
   * @param before - the client ids it registered
   * @param after - the client ids it registers now
   * @returns whether the revocation was recorded, true when none was owed
   */
  inheritedMoved(hostId: string, before: string[],
      after: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.inheritedMoved().");
    const heirs = this.hostNamed() ? this.inheritingFrom(hostId) : [];
    if (!heirs.length) {
      log.debug("Leaving Agents.inheritedMoved(). Nobody inherits.");
      return true;
    }
    const ids = heirs.map((held) => held.identifier);
    const names = this.clientNamesAdded(before, after).filter((name) =>
      !this.holdersOfClient(name).some((held) =>
        ids.indexOf(held.identifier) < 0));
    const ok = !names.length || require(
      '../oauth-oidc/authorization_revocation').clientBound(names,
      ids[0]) === true;
    log.debug("Leaving Agents.inheritedMoved(). " + names.length + ' ' + ok);
    return ok;
  }

  // The agents that name this host and hold no client of their own.
  private inheritingFrom(hostId: string): Held[] {
    const { log } = this.deps;
    log.debug("Entering Agents.inheritingFrom().");
    const out = this.namingHost(hostId).filter((held) => {
      const bundle = Agents.bundle(held.records);
      if (!bundle) {
        throw new Error('the credentials of an agent could not be read');
      }
      return Agents.inherits(held, bundle);
    });
    log.debug("Leaving Agents.inheritingFrom(). " + out.length);
    return out;
  }

  /**
   * Whether any agent records this OAuth client, whatever became of the
   * credential. A realm where no agent has a client answers from a count.
   * Throws as `holders()` does.
   *
   * @param clientId - the client a token was issued to
   * @returns true when one does
   */
  recordsClient(clientId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.recordsClient().");
    const known = clientId && (this.clientRecorded() || this.hostNamed())
      ? this.clientHolders(clientId) : null;
    const yes = !!known &&
      known.holders.length + known.inherited.length > 0;
    log.debug("Leaving Agents.recordsClient(). " + yes);
    return yes;
  }

  /**
   * The OAuth clients a bundle records, whatever became of each credential.
   *
   * @param bundle - the credential document, or null
   * @returns the references
   */
  private static clientRefs(bundle: Bundle | null): string[] {
    helpers.log.debug("Entering Agents.clientRefs().");
    helpers.log.debug("Leaving Agents.clientRefs().");
    return (bundle ? bundle.credentials : []).filter((cred: Cred) =>
      cred.kind === 'oauth-client').map((cred: Cred) => cred.ref);
  }

  /**
   * Every name of the clients recorded now that were not recorded before:
   * the ones whose tokens a binding takes.
   *
   * @param had - the references the entry had
   * @param now - the references it is to have
   * @returns the names
   */
  private clientNamesAdded(had: string[], now: string[]): string[] {
    const { log } = this.deps;
    log.debug("Entering Agents.clientNamesAdded().");
    const names: string[] = [];
    now.filter((ref) => had.indexOf(ref) < 0).forEach((ref) => {
      this.namesOfClient(ref).concat(ref).forEach((name) => {
        if (name && names.indexOf(name) < 0) {
          names.push(name);
        }
      });
    });
    log.debug("Leaving Agents.clientNamesAdded(). " + names.length);
    return names;
  }

  /**
   * An agent's entry is about to be stored, by this register or by an LDAP
   * client. A client it records and did not record before stops being an
   * ordinary one, so the tokens it holds are revoked first
   * (`authorization_revocation.ts`), under every name its application has.
   *
   * @param id - the agent
   * @param before - the entry's attributes as they are, or null
   * @param after - the attributes about to be stored
   * @returns false when they could not be, and the entry may not be stored
   */
  clientsBound(id: string, before: Record<string, unknown> | null,
      after: Record<string, unknown>): boolean {
    const { log, map } = this.deps;
    log.debug("Entering Agents.clientsBound().");
    const bundleOf = (attributes: Record<string, unknown> | null):
        Bundle | null => attributes ? Agents.bundle(String(
        map.fieldOf('Agent', 'records', attributes) || '')) : null;
    const refs = (attributes: Record<string, unknown> | null): string[] =>
      Agents.clientRefs(bundleOf(attributes));
    const names = this.clientNamesAdded(refs(before), refs(after));
    // A host named by an agent with no client of its own makes its
    // application the agent's (#3695). Where no other agent has it yet, it
    // stops being an ordinary client, as a bound one does; where one has,
    // the tokens it holds are that agent's already, and are left alone.
    const hostsOf = (attributes: Record<string, unknown> | null):
        string[] => {
      const listed = attributes ? map.fieldOf('Agent', 'hosts',
        attributes) : null;
      const hosts = (Array.isArray(listed) ? listed : []).map(String);
      return Agents.inherits({ hosts: hosts }, bundleOf(attributes))
        ? hosts : [];
    };
    const had = hostsOf(before);
    const taken = hostsOf(after).filter((one) => had.indexOf(one) < 0);
    const agentHosts = taken.length ? require('./agent_hosts') : null;
    taken.forEach((hostId: string): void => {
      const got = agentHosts.get(hostId, false);
      const ids: string[] = got && got.ok === true && got.host
        ? agentHosts.clientIdsOf(got.host) : [];
      this.clientNamesAdded([], ids).forEach((name: string): void => {
        const others = this.holdersOfClient(name).filter((held) =>
          held.identifier !== id);
        if (!others.length && names.indexOf(name) < 0) {
          names.push(name);
        }
      });
    });
    const ok = !names.length || require(
      '../oauth-oidc/authorization_revocation').clientBound(names, id) === true;
    log.debug("Leaving Agents.clientsBound(). " + names.length + ' ' + ok);
    return ok;
  }

  /**
   * Whether this client id is an agent's OAuth credential that may not
   * authenticate now. Every door a client authenticates at asks it, and it
   * does not throw.
   *
   * No agent recording it means an ordinary client, and the answer is null.
   * It is also null while one ACTIVE credential of this client belongs to an
   * agent whose lifecycle a reader sees as active or restricted. That is
   * asked now and not read off the credential, because time expires an agent
   * with no act to cascade from. Everything else is a refusal: a credential
   * suspended or revoked (STS-AGENT-0161) or never activated
   * (STS-AGENT-0351), an agent that is not active (STS-AGENT-0302), and a
   * register that cannot say (STS-AGENT-0350).
   *
   * @param clientId - the client the request named
   * @returns a refusal, or null when the client may continue
   */
  oauthClientBlock(clientId: string): Json | null {
    const { log } = this.deps;
    log.debug("Entering Agents.oauthClientBlock().");
    const ref = String(clientId || '').trim();
    if (!ref) {
      log.debug("Leaving Agents.oauthClientBlock(). No client.");
      return null;
    }
    const self = this;
    const now = Date.now();
    let known: { refs: string[], holders: Held[], inherited: Held[] };
    try {
      known = this.clientHolders(ref);
    } catch (e) {
      log.debug("Caught in Agents.oauthClientBlock(): " +
        ((e && (e as Error).message) || e));
      const unread = this.refuse(UNREADABLE_CODE, REGISTER_UNREADABLE);
      log.debug("Leaving Agents.oauthClientBlock(). Not known.");
      return unread;
    }
    let open = false;
    let active = false;
    let inactive = false;
    known.holders.forEach(function (held: Held): void {
      const bundle = Agents.bundle(held.records);
      const effective = self.effective(held, now);
      (bundle ? bundle.credentials : []).forEach(function (
          cred: Cred): void {
        if (cred.kind !== 'oauth-client' ||
            known.refs.indexOf(cred.ref) < 0) {
          return;
        }
        active = active || cred.status === 'active';
        inactive = inactive || cred.status === 'inactive';
        open = open || Agents.usable(cred.status, effective);
      });
    });
    // An agent the client's application stands in for has no credential of
    // it: the client is as usable as the agent is (#3695).
    known.inherited.forEach(function (held: Held): void {
      active = true;
      open = open || Agents.usable('active', self.effective(held, now));
    });
    if ((!known.holders.length && !known.inherited.length) || open) {
      log.debug("Leaving Agents.oauthClientBlock(). Open.");
      return null;
    }
    const refused = active ?
      this.refuse('STS-AGENT-0302', AGENT_NOT_ACTIVE) :
      (inactive ? this.refuse('STS-AGENT-0351', CLIENT_INACTIVE) :
        this.refuse('STS-AGENT-0161', CLIENT_BLOCKED));
    log.debug("Leaving Agents.oauthClientBlock(). Blocked.");
    return refused;
  }

  /**
   * What the ambient request proved about a client it authenticated as
   * (`agent_proof.ts`'s `onRequest()`), or null. Required when asked: that
   * module reads this one, lazily too, and neither loads the other.
   *
   * @param clientId - the client
   * @returns the request's answer, or null
   */
  private provedOnRequest(clientId: string): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.provedOnRequest().");
    let out: Json = null;
    try {
      out = require('./agent_proof').onRequest(clientId);
    } catch (e) {
      // The proof could not be read: not "no proof", which would let the
      // count stand for an agent the request may have named otherwise.
      log.debug("Caught in Agents.provedOnRequest(): " +
        ((e && (e as Error).message) || e));
      out = { ok: false, code: 'STS-AGENT-1044' };
    }
    log.debug("Leaving Agents.provedOnRequest().");
    return out;
  }

  /**
   * The one agent that stores this OAuth client, or none.
   *
   * An empty id, and a client urn, are not looked up: the urn is
   * not stripped and the rest is not an agent. A credential counts
   * only when it is an oauth-client of this exact id and its status
   * is active or inactive. Suspended and revoked do not. Two
   * credentials on one agent are that one agent, including a revoked
   * row beside an active one. Two agents are a refusal. This grants
   * nothing, resolves no username and issues no token. A client id
   * is not an agent id. It throws where the register cannot say
   * (`holders()`), which every caller refuses on.
   *
   * @param clientId - the client the caller already authenticated
   * @returns `{ ok: true, agentId }` or `{ ok: false }`
   */
  agentForOauthClient(clientId: string): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.agentForOauthClient().");
    const ref = String(clientId || '').trim();
    const clientUrn = ref.toLowerCase().indexOf('urn:sts:client:') === 0;
    if (!ref || clientUrn) {
      const none = { ok: true, agentId: '' };
      log.debug("Leaving Agents.agentForOauthClient(). Not a client.");
      return none;
    }
    const ids: string[] = [];
    const known = this.clientHolders(ref);
    known.holders.forEach(function (held: Held): void {
      const bundle = Agents.bundle(held.records);
      if (!bundle) {
        // It may hold this client, and nobody can say.
        throw new Error('the credentials of an agent could not be read');
      }
      let counts = false;
      bundle.credentials.forEach(function (cred: Cred): void {
        if (cred.kind !== 'oauth-client' ||
            known.refs.indexOf(cred.ref) < 0) {
          return;
        }
        if (cred.status === 'active' || cred.status === 'inactive') {
          counts = true;
        }
      });
      if (!counts || !held.identifier) {
        return;
      }
      if (ids.indexOf(held.identifier) < 0) {
        ids.push(held.identifier);
      }
    });
    // Every agent the client's application stands in for counts as one
    // more (#3695): with one, the client is that agent; with two, neither.
    known.inherited.forEach(function (held: Held): void {
      if (held.identifier && ids.indexOf(held.identifier) < 0) {
        ids.push(held.identifier);
      }
    });
    // WHICH OF THEM THIS REQUEST PROVED (#3597): where the door that
    // authenticated this client told `agent_proof.ts` so, the agent the
    // request's own credential names is the client's agent, one of these
    // or a refusal; with no proof the count below answers as it always did.
    const proved = this.provedOnRequest(ref);
    if (proved) {
      const id = proved.ok === true && proved.agent
        ? String(proved.agent.agent || '').replace(/^urn:uuid:/i, '') : '';
      const match = id ? ids.filter((one) =>
        one.toLowerCase() === id.toLowerCase())[0] : '';
      let answer: Json;
      if (match) {
        answer = { ok: true, agentId: 'urn:uuid:' + match,
          via: String(proved.agent.via) };
      } else {
        answer = { ok: false,
          code: String(proved.code || 'STS-AGENT-1038') };
        // The copy drops the mark the proof recorded. A door that tells a
        // fault from a decision reads that mark, not the code member.
        this.deps.errorCodes.mark(answer, String(answer.code));
      }
      log.debug("Leaving Agents.agentForOauthClient(). Proved.");
      return answer;
    }
    if (ids.length === 0) {
      const none = { ok: true, agentId: '' };
      log.debug("Leaving Agents.agentForOauthClient(). None.");
      return none;
    }
    if (ids.length > 1) {
      const several = { ok: false };
      log.debug("Leaving Agents.agentForOauthClient(). Several.");
      return several;
    }
    const out = { ok: true, agentId: 'urn:uuid:' + ids[0] };
    log.debug("Leaving Agents.agentForOauthClient().");
    return out;
  }

  // A remote PEP sends every agent's question here once it knows that the
  // realm has one. Told of the first, it knows before its next poll, which
  // is what it learns by where this fails.
  private tellPeps(): void {
    const { log } = this.deps;
    log.debug("Entering Agents.tellPeps().");
    try {
      require('../xacml/xacml').nudgeRegisteredPeps(
        'the realm has its first agent');
    } catch (e) {
      log.debug("Caught in Agents.tellPeps(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving Agents.tellPeps().");
  }

  // The issuer and subject of an outside reference that states no tenant, or
  // null for one that does and for a text that is no such reference.
  private static untenanted(ref: string): Pair | null {
    const { log } = helpers;
    log.debug("Entering Agents.untenanted().");
    let row: unknown = null;
    try {
      row = JSON.parse(ref);
    } catch (e) {
      log.debug("Caught in Agents.untenanted(): " +
        ((e && (e as Error).message) || e));
    }
    const pair = Array.isArray(row) && row.length === 3 && row[1] === '' &&
      typeof row[0] === 'string' && typeof row[2] === 'string'
      ? { issuer: row[0], subject: row[2] } : null;
    log.debug("Leaving Agents.untenanted(). " + !!pair);
    return pair;
  }

  /**
   * The agent a presented credential names: a certificate's fingerprint, a
   * SPIFFE ID, or an outside platform's issuer and subject as one text.
   *
   * A REVOKED ONE IS STILL AN AGENT'S. "No agent" is what lets the question
   * be decided as anybody's, so a credential that was taken away answers
   * `ok: false`, as one that two agents hold does. An outside name that says
   * no tenant may be of any of its issuer's (`outsidersHolding()`), so two that
   * fit answer the same. It throws where the register cannot say
   * (`holders()`).
   *
   * @param kind - `certificate`, `spiffe`, `workload` or `public-key`
   * @param ref - the reference
   * @returns `{ ok, agentId }`, `agentId` empty when no agent holds it
   */
  agentForReference(kind: string, ref: string): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.agentForReference(). " + kind);
    const parsed = kind === 'spiffe' ? spiffeId.parse(ref) : null;
    const name = parsed && parsed.ok === true ? String(parsed.id) : ref;
    const pair = kind === OUTSIDE ? Agents.untenanted(ref) : null;
    const of = function (held: Held): Cred[] {
      const bundle = Agents.bundle(held.records);
      return !bundle ? [] : bundle.credentials.filter((cred: Cred) =>
        cred.kind === kind && (pair ? cred.issuer === pair.issuer &&
          cred.subject === pair.subject : cred.ref === name));
    };
    const holders = pair
      ? this.holders(SUBJECT_SLOT, pair.subject).filter((held) =>
        of(held).length > 0)
      : this.holders(kind, name);
    const live = holders.filter((held) => of(held).some((cred: Cred) =>
      cred.status !== 'revoked'));
    const out = !holders.length ? { ok: true, agentId: '' }
      : live.length === 1 ? { ok: true,
                              agentId: 'urn:uuid:' + live[0].identifier }
        : { ok: false };
    log.debug("Leaving Agents.agentForReference(). " + holders.length);
    return out;
  }

  /**
   * Whether a verified SPIFFE ID is this agent's workload: one ACTIVE
   * credential of the agent, and of no other. It does not select the
   * agent, and it is not authority. It throws where the register cannot
   * say (`holders()`).
   *
   * @param agentId - the agent the client authenticated as, as a urn
   * @param ref - the SPIFFE ID the SVID was verified to name
   * @returns `{ ok: true, credential }`, or a refusal
   */
  workload(agentId: string, ref: string): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.workload().");
    const answer = this.resolve({ kind: 'spiffe', ref: ref,
      id: String(agentId || '').replace(/^urn:uuid:/i, '') || 'none' });
    if (answer.ok !== true) {
      log.debug("Leaving Agents.workload(). Not bound.");
      return answer;
    }
    const credential = answer.agent.credentials.filter(
      function (one: Json): boolean {
        return one.kind === 'spiffe' && one.ref === ref &&
          one.usable === true;
      })[0];
    const out = credential ? { ok: true, credential: credential.id } :
      this.refuse('STS-AGENT-0015', NOT_USABLE);
    log.debug("Leaving Agents.workload(). " + !!credential);
    return out;
  }

  /**
   * A person entry was written. Disabling or deleting a sponsor
   * suspends every live delegation that names them as sponsor.
   * Re-enabling suspends nothing and resumes nothing. A uid change
   * that does not lock or delete the entry does nothing.
   *
   * @param change - the watcher payload
   */
  sponsorChanged(change: Json): void {
    const { log } = this.deps;
    log.debug("Entering Agents.sponsorChanged().");
    const dn = String((change && change.dn) || '');
    if (!dn) {
      log.debug("Leaving Agents.sponsorChanged(). No dn.");
      return;
    }
    if (change && change.rehomed) {
      // They are a person of this realm still, in another cell.
      log.debug("Leaving Agents.sponsorChanged(). Re-homed.");
      return;
    }
    if (change && change.deleted) {
      // Nobody has the DN now, so they are asked for by who they were.
      const uuid = String(change.subject || '').replace(/^urn:uuid:/i, '');
      this.sponsorWent(uuid ? agentParty.AgentParty.refOf(dn, uuid) : dn,
        String(change.actor || ''),
        this.managersIn(change.before));
      log.debug("Leaving Agents.sponsorChanged(). Deleted.");
      return;
    }
    let before: string[] = [];
    let after: string[] = [];
    try {
      const observer = require('./entry_observer');
      before = observer.valuesIn(
        (change && change.before) || {}, 'pwdAccountLockedTime');
      after = observer.valuesIn(
        (change && change.after) || {}, 'pwdAccountLockedTime');
    } catch (e) {
      log.debug("Caught in Agents.sponsorChanged(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving Agents.sponsorChanged(). Unreadable.");
      return;
    }
    if (before.length === 0 && after.length > 0) {
      this.sponsorWent(dn, String(change.actor || ''),
        this.managersIn(change.after));
      log.debug("Leaving Agents.sponsorChanged(). Locked.");
      return;
    }
    log.debug("Leaving Agents.sponsorChanged(). Not a departure.");
  }

  // The `manager` values of a person's entry, as a write left or found it.
  private managersIn(attributes: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering Agents.managersIn().");
    let out: string[] = [];
    try {
      out = require('./entry_observer').valuesIn(attributes || {}, 'manager');
    } catch (e) {
      // Nobody to ask, so the administrators are told.
      log.debug("Caught in Agents.managersIn(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving Agents.managersIn(). " + out.length);
    return out;
  }

  /**
   * Suspends each live delegation whose sponsor is this principal.
   * The sponsor index is read. The register is not. A delegation
   * that only names them as delegator is not one. Nothing is resumed.
   *
   * A person who was disabled or deleted, and a group or an application
   * that was deleted: `ldap_server.js` says when. Then the agents they
   * sponsor are suspended and somebody is asked to take over
   * (`agent_handover.ts`).
   *
   * @param dn - the sponsor's distinguished name; of one that was deleted,
   *   the reference to it (`agent_party.ts`)
   * @param by - who disabled or deleted them, when the caller knows
   * @param managers - the `manager` values of their entry
   */
  sponsorWent(dn: string, by?: string, managers: string[] = []): void {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Agents.sponsorWent().");
    const actor = String(by || require('./audit').currentActor() || '');
    try {
      const delegations = require('./agent_delegations');
      const rows = Agents.relationshipsOf(delegations.sponsoredBy(dn));
      const now = Date.now();
      rows.forEach(function (row: Json): void {
        if (!row || !row.id || row.status !== 'active') {
          return;
        }
        if (Agents.past(String(row.expiresAt || ''), now)) {
          return;
        }
        if (!Agents.sameSponsor(row.sponsor, dn)) {
          return;
        }
        self.cascaded(function (): Json {
          return delegations.suspend(row.id, { actor: actor,
            through: 'lifecycle' });
        }, String(row.id), 'suspended', dn, actor);
      });
    } catch (e) {
      log.debug("Caught in Agents.sponsorWent(): " +
        ((e && (e as Error).message) || e));
      this.cascadeFailed('', 'suspended', dn, actor);
    }
    require('./agent_handover').left(dn, managers, actor);
    log.debug("Leaving Agents.sponsorWent().");
  }

  /**
   * Registers the person-entry watcher. A second call under the
   * same id replaces the first. The callback requires this module
   * when a write happens, not while it is still loading.
   */
  static watchSponsor(): void {
    helpers.log.debug("Entering Agents.watchSponsor().");
    try {
      const observer = require('./entry_observer');
      observer.watch('common/agents',
        ['pwdAccountLockedTime', 'uid'], {
          changed: function (change: Json): void {
            require('./agents').sponsorChanged(change);
          }
        });
    } catch (e) {
      // The register still answers. A sponsor's departure is not
      // seen until the watcher can be registered.
      helpers.log.debug("Caught in Agents.watchSponsor(): " +
        ((e && (e as Error).message) || e));
    }
    helpers.log.debug("Leaving Agents.watchSponsor().");
  }

  /**
   * Tells the realm's Shared Signals streams what was stored. A throw
   * undoes nothing.
   *
   * @param type - the event, one of `ssf/agent_signals`'s types
   * @param identifier - the agent
   * @param more - what else that event says
   */
  private told(type: string, identifier: string, more?: Json): void {
    const { log } = this.deps;
    log.debug("Entering Agents.told(). " + type);
    try {
      require('../ssf/agent_signals').emit(Object.assign({ type: type,
        subject: identifier }, more || {}));
    } catch (e) {
      log.debug("Caught in Agents.told(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving Agents.told().");
  }

  /**
   * Stops an agent as this service's own act: a runtime-compromise event
   * named it, its sponsor left, or a rule of its own was met.
   *
   * An agent that is pending, or stopped at least as firmly already, is
   * left as it is. The actor is nobody: an empty name is no agent and
   * carries no administrator's rights. Stopping grants nothing and issues
   * no token. For a compromise the event is queued already, and this emits
   * no second one.
   *
   * @param subject - the agent's id
   * @param action - `suspend` or `quarantine`
   * @param reason - why, for the history and the notice
   * @returns the lifecycle act's answer, or null where nothing was done
   */
  stop(subject: string, action: string, reason: string): Json | null {
    const { log } = this.deps;
    log.debug("Entering Agents.stop(). " + action);
    const id = String(subject || '').trim();
    const held = id ? this.one(id) : null;
    const from = action === 'quarantine' ?
      ['active', 'restricted', 'suspended'] : ['active', 'restricted'];
    if (!held || from.indexOf(held.lifecycle) < 0 ||
        this.unexpired(held, Date.now()) === 'expired') {
      log.debug("Leaving Agents.stop(). Left as it is.");
      return null;
    }
    // This service's own act. Nobody asked.
    const actor: Caller = { name: '', standing: ['internal'] };
    const out = this.move(held, action, { reason: reason }, actor);
    log.debug("Leaving Agents.stop().");
    return out;
  }

  /**
   * Marks an agent whose runtime is reported compromised, suspends it through
   * the ordinary lifecycle act, and tells the realm's streams why. The mark
   * (`risk/agent_facts.ts`) is what the policy reads as `compromised`. It is
   * made for a stopped agent as well, and one that could not be made is
   * answered as a failure after the agent has been suspended.
   *
   * WHO MAY SAY SO IS THE CALLER'S QUESTION: a verified event from a trusted
   * transmitter, or this service's own finding. An agent that is already
   * stopped is left as it is. The streams are still told the first time,
   * because a receiver that knows of a suspension does not know why. A
   * report of an agent that is stopped and marked already sends nothing, so
   * two services that tell each other do not go on doing so.
   *
   * @param subject - the agent, as its id, its `urn:uuid:` or its DN
   * @param by - `actor`, the name the audit row gives; `source` and
   *   `reason` of the mark, where they are not that name and the usual one
   * @returns `{ ok: true, suspended }`, or a refusal when there is no such
   *   agent or the mark or the suspension could not be stored
   */
  compromised(subject: string, by: { actor: string; source?: string;
    reason?: string }): Json {
    const { log } = this.deps;
    log.debug("Entering Agents.compromised().");
    const text = String(subject || '').trim();
    const party = AgentDelegationIndex.party(text) ||
      AgentDelegationIndex.party('urn:uuid:' + text);
    const held = party && party.identity.indexOf('agent:') === 0 ?
      this.one(party.identity.slice('agent:'.length)) : null;
    if (!held) {
      const refused = this.refuse('STS-AGENT-0561', 'No such agent.');
      log.debug("Leaving Agents.compromised(). No agent.");
      return refused;
    }
    const mark = this.markCompromised(held.identifier, by);
    const marked = mark.ok;
    // Read again: the mark is on the entry the suspension rewrites.
    const noted = this.one(held.identifier) || held;
    const seen = this.effective(noted, Date.now());
    if (['suspended', 'quarantined', 'revoked', 'terminated', 'expired']
      .indexOf(seen) >= 0) {
      if (mark.fresh) {
        this.told('runtime-compromise', held.identifier);
      }
      log.debug("Leaving Agents.compromised(). Stopped already.");
      return marked ? { ok: true, suspended: false } : this.refuse(
        'STS-AGENT-0565', 'The compromise could not be recorded.');
    }
    const moved = this.move(noted, 'suspend', { reason: 'runtime-compromise' },
      // This service's own act, on a report it accepted. Nobody asked.
      { name: String(by.actor || ''), standing: ['internal'] });
    // `move()` also refuses when the agent IS stored suspended and a
    // delegation of it may not be, so the register is asked.
    const now = this.one(held.identifier);
    const suspended = !!now && now.lifecycle === 'suspended';
    if (suspended) {
      this.told('runtime-compromise', held.identifier);
    }
    log.debug("Leaving Agents.compromised(). " + suspended);
    if (suspended && !marked) {
      return this.refuse('STS-AGENT-0565', 'The agent is suspended, and ' +
        'the compromise could not be recorded.');
    }
    return suspended ? { ok: true, suspended: true } : moved;
  }

  /**
   * Writes the compromise mark on an agent's entry, for a start that finds no
   * mark in the shared records (`risk/agent_facts.ts` keeps those, and is the
   * caller). It is no act of its own: the caller audits.
   *
   * @param identifier - the agent
   * @param marked - whether it is marked
   * @returns false when the entry could not be stored; an agent that is not
   *   in the register has none to store
   */
  noteCompromised(identifier: string, marked: boolean): boolean {
    const { log } = this.deps;
    log.debug("Entering Agents.noteCompromised(). " + marked);
    const held = this.one(identifier);
    const value = marked ? 'TRUE' : '';
    const ok = !held || held.compromised === value ||
      this.write(Object.assign({}, held, { compromised: value }));
    log.debug("Leaving Agents.noteCompromised(). " + ok);
    return ok;
  }

  // The compromise mark of an agent, in this realm. Resuming the agent does
  // not clear it. `fresh` is that it was not marked before.
  private markCompromised(identifier: string, by: Json):
    { ok: boolean, fresh: boolean } {
    const { log } = this.deps;
    log.debug("Entering Agents.markCompromised().");
    let answer: Json = null;
    try {
      answer = require('../risk/agent_facts').compromise({
        subject: identifier,
        source: String(by.source || by.actor || ''),
        by: String(by.actor || ''),
        reason: String(by.reason || 'runtime-compromise'),
        realm: String(require('./realms').currentId() || '') });
    } catch (e) {
      log.debug("Caught in Agents.markCompromised(): " +
        ((e && (e as Error).message) || e));
    }
    const marked = !!answer && answer.ok === true;
    log.debug("Leaving Agents.markCompromised(). " + marked);
    return { ok: marked, fresh: marked && answer.marked === true };
  }

  /**
   * The OAuth clients an agent authenticates as, for the streams they own.
   * One revoked a moment ago is still named, so its client hears of it.
   *
   * @param identifier - the agent
   * @param since - how far back a revoked one counts, in milliseconds
   * @param options - `unread: 'throw'`, to be told that the agent's records
   *   cannot be read, which otherwise reads as no client
   * @returns the client ids
   */
  clientsOf(identifier: string, since: number,
            options?: { unread?: string }): string[] {
    const { log } = this.deps;
    log.debug("Entering Agents.clientsOf().");
    const held = this.one(identifier);
    const bundle = held ? Agents.bundle(held.records) : null;
    if (held && !bundle && options && options.unread === 'throw') {
      log.debug("Leaving Agents.clientsOf(). Not read; the caller is told.");
      // error-code: none — the caller records it, with its own code
      throw new Error(REGISTER_UNREADABLE);
    }
    const out = (bundle ? bundle.credentials : []).filter(function (cred) {
      const last = cred.history[cred.history.length - 1];
      return cred.kind === 'oauth-client' && (cred.status !== 'revoked' ||
        (!!last && Date.parse(last.at) > since));
    }).map(function (cred) {
      return cred.ref;
    });
    log.debug("Leaving Agents.clientsOf(). " + out.length);
    return out;
  }

  /**
   * The credential records after a lifecycle act. Suspend makes an
   * active credential suspended. Expire makes every credential that
   * is not already revoked suspended. Revoke and terminate revoke
   * them. Resume and restrict change none of them: a credential
   * suspended with the agent stays suspended until it is activated.
   *
   * @param held - the agent
   * @param action - the lifecycle act
   * @param actor - the token's subject
   * @returns the records to store, or a refusal
   */
  cascade(held: Held, action: string, actor: string):
      CascadeOk | CascadeNo {
    const { log, properties } = this.deps;
    log.debug("Entering Agents.cascade(). " + action);
    const bundle = Agents.bundle(held.records);
    if (!bundle) {
      const refused = this.refuse('STS-AGENT-0006',
        'The agent could not be stored.');
      log.debug("Leaving Agents.cascade(). Unreadable.");
      return { ok: false, result: refused };
    }
    const max = properties.AGENT_HISTORY_MAX;
    if (action === 'suspend' || action === 'quarantine') {
      bundle.credentials.forEach(function (cred: Cred): void {
        if (cred.status === 'active') {
          Agents.shift(cred, 'suspended', 'suspend', actor, max);
        }
      });
    } else if (action === 'expire') {
      bundle.credentials.forEach(function (cred: Cred): void {
        if (cred.status !== 'revoked') {
          Agents.shift(cred, 'suspended', 'expire', actor, max);
        }
      });
    } else if (action === 'revoke' || action === 'terminate') {
      bundle.credentials.forEach(function (cred: Cred): void {
        if (cred.status !== 'revoked') {
          Agents.shift(cred, 'revoked', 'revoke', actor, max);
        }
      });
    }
    const out = { ok: true as const, records: Agents.pack(bundle) };
    log.debug("Leaving Agents.cascade().");
    return out;
  }

  /**
   * The object classes and attributes of an agent entry. The directory
   * reading page reads this table.
   */
  // The table is written in models/directory/agent.tsp (#3028).
  static readonly SCHEMA = ModelTables.schema('agent');
}

const slot = new InstanceSlot<Agents>(
  'common/agents',
  () => new Agents(Agents.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

// Registered while this module is still loading. The callback
// requires it when a person entry is written, after the export.
Agents.watchSponsor();

/**
 * The agent register (#3028). It registers no route.
 *
 * The functions forward to the instance the composition root installs.
 * @namespace
 */
export = {
  Agents: Agents,
  ACTIONS: ACTIONS,
  /**
   * Installs the instance the facades forward to, and runs its wiring.
   *
   * Installing twice, or after a default was built, is refused.
   * @param instance - the instance the composition root built
   */
  installInstance: (instance: Agents): void => slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  list: slot.forward('list'),
  views: slot.forward('views'),
  one: slot.forward('one'),
  registered: slot.forward('registered'),
  act: slot.forward('act'),
  addSchemas: slot.forward('addSchemas'),
  clientTokensAtStake: slot.forward('clientTokensAtStake'),
  agentsOf: slot.forward('agentsOf'),
  waiting: slot.forward('waiting'),
  waitingOn: slot.forward('waitingOn'),
  running: slot.forward('running'),
  clientRef: Agents.clientRef,
  hostRef: Agents.hostRef,
  platformRef: Agents.platformRef,
  approvalPolicyOf: slot.forward('approvalPolicyOf'),
  anyClient: slot.forward('anyClient'),
  person: slot.forward('person'),
  pageOf: slot.forward('pageOf'),
  applicationDn: slot.forward('applicationDn'),
  actorIsAgent: slot.forward('actorIsAgent'),
  principal: slot.forward('principal'),
  evidenceSubject: slot.forward('evidenceSubject'),
  evidenceRefusal: slot.forward('evidenceRefusal'),
  delegate: slot.forward('delegate'),
  lifecycleOf: slot.forward('lifecycleOf'),
  partiesRefusal: slot.forward('partiesRefusal'),
  issuanceRefusal: slot.forward('issuanceRefusal'),
  evidenceOf: slot.forward('evidenceOf'),
  attestationRequired: slot.forward('attestationRequired'),
  ownership: slot.forward('ownership'),
  stewards: slot.forward('stewards'),
  anyAgent: slot.forward('anyAgent'),
  ownsAny: slot.forward('ownsAny'),
  workload: slot.forward('workload'),
  resolve: slot.forward('resolve'),
  workloadOf: slot.forward('workloadOf'),
  madeBy: slot.forward('madeBy'),
  counted: slot.forward('counted'),
  markCounted: slot.forward('markCounted'),
  presentCount: slot.forward('presentCount'),
  clientOf: slot.forward('clientOf'),
  holderOfClient: slot.forward('holderOfClient'),
  clientStanding: slot.forward('clientStanding'),
  holdersOfClient: slot.forward('holdersOfClient'),
  ownClientHosts: slot.forward('ownClientHosts'),
  namingHost: slot.forward('namingHost'),
  inheritanceRefusal: slot.forward('inheritanceRefusal'),
  inheritedMoved: slot.forward('inheritedMoved'),
  inheritedOf: slot.forward('inheritedOf'),
  recordsClient: slot.forward('recordsClient'),
  clientsBound: slot.forward('clientsBound'),
  oauthClientBlock: slot.forward('oauthClientBlock'),
  agentForOauthClient: slot.forward('agentForOauthClient'),
  agentForReference: slot.forward('agentForReference'),
  sponsorChanged: slot.forward('sponsorChanged'),
  sponsorWent: slot.forward('sponsorWent'),
  resumeDelegation: slot.forward('resumeDelegation'),
  holders: slot.forward('holders'),
  filed: slot.forward('filed'),
  deputisedBy: slot.forward('deputisedBy'),
  ids: slot.forward('ids'),
  stewardedBy: slot.forward('stewardedBy'),
  write: slot.forward('write'),
  viewOf: slot.forward('viewOf'),
  credentialViews: slot.forward('credentialViews'),
  stop: slot.forward('stop'),
  recordReassign: slot.forward('recordReassign'),
  reassigned: (raw: string, kind: string, actor: string, from: string,
      to: string): string => Agents.appendHistory(raw, { kind: kind,
    at: new Date().toISOString(), actor: actor, from: from, to: to }),
  compromised: slot.forward('compromised'),
  noteCompromised: slot.forward('noteCompromised'),
  clientsOf: slot.forward('clientsOf'),
  SCHEMA: Agents.SCHEMA
};
