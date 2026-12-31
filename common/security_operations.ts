// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: security_operations.ts
//
// ---------------------------------------------------------------------------
// WHICH CHANGES ARE THE SECURITY ADMINISTRATOR'S (#645, 2026-11-02).
//
// rcbj: "only a security administrator can modify policy object". The role is
// the third console role (`admin-ui/admin_rbac.ts`, SECURITY_ADMIN in
// `common/roles.js`, the permission `admin:security`), and this file is the
// ONE answer to which requests need it, so the management API's gate, the
// directory socket and SCIM cannot come to disagree about it. rcbj's
// decisions on #645 fix the set, and each kind below names its reason:
//
//   * `policy` — a save, a reset or an act of a Directory → Policies kind,
//     read off `admin-core/policy_kinds.ts`, so a kind registered there
//     tomorrow is covered with no edit here.
//   * `reference` — writing the attribute by which an application, a group
//     or a person NAMES a policy of a kind (rule 3cx): each kind's
//     `REFERENCES`, and every reference `PolicySelection.declareReference()`
//     holds. NAMING a policy decides who it governs, which is the policy
//     decision itself made one step along.
//   * `role` — granting or revoking the Security Administrator's role
//     itself, by any door: the roster, the role's register entry, its group,
//     and `admin.securityGroup` (pointing the setting at another group is a
//     grant). Without it, Admin Write could make itself a Security
//     Administrator in one request and the separation would be cosmetic.
//   * `attestation` — `agents.requireAttestation` (#3028): whether an
//     agent's use needs current workload evidence. Turning it off lets an
//     agent whose workload nobody has checked go on.
//   * `platform` — any write of an agent platform registration (#3028): it
//     says whose signature this realm believes about agents.
//   * `holder` — acting on the account of a person who HOLDS the role: a
//     password reset, a disable, a deletion, a cleared factor, a certificate
//     issued in their name. Without it, Admin Write could reset a Security
//     Administrator's password and sign in as them. AN APPLICATION THAT
//     HOLDS THE ROLE is one too (#3283), for what it authenticates with: its
//     secrets, its keys, its certificates, and the attributes that say which
//     of them is taken (`APPLICATION_CREDENTIALS`); and for making or
//     deleting the entry the role names, which sets them all. The rest of its
//     entry stays Admin Write's.
//
//   * `standing` — an entry of `ou=policies` that decides standing
//     approvals (#3028): made, changed, enabled, disabled, renamed or
//     deleted. `xacml/standing_policy.ts` says which entries those are, and
//     it is asked about the entry before the act and after it.
//
// ALL OTHER XACML, ALFA, fine-grained authorization, AuthZEN, delegation
// policy and the `xacml.*` switches are NOT here, by rcbj's decision: they
// stay Admin Write's.
//
// **A REFERENCE IS A CHANGE ONLY WHEN IT CHANGES.** The console's field grids
// post every field they draw, the policy reference among them, on every Save
// — so "the body names `stsAttributePolicy`" would refuse Admin Write every
// edit of a person. What counts is the value the write would leave differing
// from the value the object holds now; `''` and `default` are the same value
// (no named policy). That needs the object's current values, which the CALLER
// reads (`SecurityHooks`): this file reads nothing of the directory itself,
// so it requires no module a socket owner would drag forward and is a leaf.
//
// It decides nothing about WHO may: it answers which kind of change a request
// is, and the caller asks the roster. A GET is never one.
//
// A STATIC UTILITY CLASS (#50) over `helpers` and `policy_selection`, with
// `admin-core/policy_kinds.ts` required LAZILY at the first question: that
// module requires the seven policy modules, which are leaves, but loading
// them into whatever first requires this file would run their load-time
// declarations in the wrong place.
// ---------------------------------------------------------------------------
import helpers = require('./helpers');
import PolicySelection = require('./policy_selection');

const { log } = helpers;

// What the console's grids prefix a field with — `admin-core/admin_actions.ts`
// `FIELD_PREFIX` / `USER_FIELD_PREFIX`, both `field.` — and the box suffix a
// multi-valued attribute's boxes carry (`field.<attribute>.<n>`).
const FIELD_PREFIX = 'field.';

// The value a reference holds when it names no policy of its own.
const NO_POLICY = 'default';

// The setting that names the Security Administrator's group.
const SECURITY_GROUP_SETTING = 'admin.securityGroup';

// The setting that makes an agent's use need a current attestation (#3028).
const ATTESTATION_SETTING = 'agents.requireAttestation';

// The setting that says what an agent nobody assessed counts as (#3028).
const UNASSESSED_SETTING = 'agents.unassessedRisk';

// The settings that say what no agent does, and what one does alone (#3028).
const OPERATION_SETTINGS = ['agents.operationClasses',
  'agents.neverOperations', 'agents.neverResources'];

// The setting that names who signs for the realm's agents (#3028).
const ACCOUNTABLE_SETTING = 'agents.accountablePerson';

// The setting that lets agents register themselves (#3309).
const REGISTRATION_SETTING = 'agents.registrationSponsor';

// The console pages a security change can be a write of — every `case` of
// `classify()`. A caller may skip reading a body for any other page.
// The gate knows an act only by an `:action` route, so an operation that is one
// of these is declared with `ApiRows.actions()` and never by a path of its own.
const PATHS = Object.freeze(['/admin/policies', '/admin/config',
  '/admin/realms',
  '/admin/rbac', '/admin/roles', '/admin/groups', '/admin/applications',
  '/admin/users', '/admin/mfa', '/admin/pki', '/admin/hardware-tokens',
  '/admin/agents', '/admin/agent-platforms', '/admin/agent-risk',
  '/admin/xacml']);

// WHAT AN APPLICATION AUTHENTICATES WITH (#3283): the attributes, lower-cased,
// an entry's or the first part of several, with the two names it does it
// under, by either of which a role lists it, and the actions of
// `/admin/applications` that make, show, change or take away one of them.
// `tests/console_role_question.js` holds the first to the directory's list
// of secrets.
const APPLICATION_CREDENTIALS = Object.freeze(['oauthclientsecret',
  'oauthtokenendpointauth', 'oauthjwks', 'oauthassertion',
  'oauthsamlassertion', 'oauthtlsclient', 'appregistrationaccesstoken',
  'appregistrationjson',
  'krb5servicekey', 'appenrolled', 'appacmeeabkey', 'appscepchallenge',
  'gnapmacaroonkey', 'gnapkey', 'gnapsymmetrickey', 'gnapmtlstrust',
  'spiffeworkloadid', 'ldapbinddn',
  'didpublickeyjwk', 'didprivatekeys', 'oauthclientid', 'appidentifier']);
const CREDENTIAL_ACTIONS = Object.freeze(['regenerate-secret',
  'rotate-secret', 'add-secret', 'remove-secret', 'reveal-secret',
  'issue-tls-client-certificate', 'revoke-tls-client-certificate',
  'issue-signing-certificate', 'revoke-signing-certificate',
  'add-certificate', 'remove-certificate', 'generate-did-key', 'create',
  'import-ldif', 'forget', 'revoke-registration']);

// THE NAMES AN APPLICATION ANSWERS TO (#3586), lower-cased: a credential
// finds its agent's host through any of them (`agent_hosts.ts`,
// `hostsOfClient()`).
const APPLICATION_NAMES = Object.freeze(['appidentifier', 'gnapinstanceid',
                                         'oauthclientid']);

// The role's names at the doors that spell it: the roster's id and the
// register's entry.
const ROSTER_ROLE = 'security';
const REGISTER_ROLE = 'SECURITY_ADMIN';

/**
 * A write as the console page it mirrors: `path` is the `/admin/...` path
 * (realm prefix stripped), `action` the action it names, `body` the parsed
 * body.
 */
interface SecurityOperation {
  method: string;
  path: string;
  action: string;
  body: Record<string, any> | null;
}

/**
 * What the caller reads for this file, in the realm the request is about.
 */
interface SecurityHooks {
  // The cn of the Security Administrator's group (`admin.securityGroup`).
  securityGroup(): string;
  // Whether a group, named by its cn or its DN as the group writers take
  // either, is that group.
  isSecurityGroup(group: string): boolean;
  // Whether a person holds the role by membership (never through the open
  // window).
  holdsSecurity(username: string): boolean;
  // Whether an application is a member of the role.
  applicationHoldsSecurity(identifier: string): boolean;
  // The values an object holds now for one attribute; [] when it has none or
  // there is no such object.
  applicationValues(identifier: string, attribute: string): string[];
  personValues(username: string, attribute: string): string[];
  groupValues(group: string, attribute: string): string[];
  // An application write's covered attributes, read the way its handler
  // reads them (`admin_actions.fieldsCoveredBy()`); optional.
  fieldsCoveredBy?(body: Record<string, any>): string[];
  // Whether an XACML act would change a policy that decides standing
  // approvals.
  changesStanding(body: Record<string, any>): boolean;
  // Whether a `reset-all` here would clear this setting; absent is yes.
  resetAllClears?(setting: string): boolean;
  // The hosts an application is bound to that name rules of their own for
  // its agents (#3586, `agent_hosts.ts`, `ownRuleHostsOf()`); optional.
  // `clientIds`, when given, are client ids beyond those the application
  // holds now: a create's or an import's.
  ownRuleHostsOf?(identifier: string, clientIds?: string[]): string[];
}

/**
 * The kind of security change a request is, and the words for a refusal.
 */
interface SecurityChange {
  kind: 'policy' | 'reference' | 'role' | 'holder' |
    'attestation' | 'agent-operations' | 'standing' | 'platform' |
    'risk' | 'schema';
  detail: string;
}

/**
 * Which writes only a Security Administrator may make (#645).
 */
class SecurityOperations {
  static readonly SECURITY_GROUP_SETTING = SECURITY_GROUP_SETTING;
  /**
   * The act by which an agent names its approval policy.
   */
  static readonly AGENT_POLICY_ACT = 'setApprovalPolicy';
  /**
   * The act that says what one agent nobody assessed counts as.
   */
  static readonly AGENT_RISK_ACT = 'setUnassessedRisk';
  /**
   * The act that registers a version of one of an agent's schemas (#3267).
   */
  static readonly AGENT_SCHEMA_ACT = 'registerSchema';

  /**
   * The one that takes a compromise mark off an agent.
   */
  static readonly AGENT_CLEAR_ACT = 'clearCompromise';
  static readonly ATTESTATION_SETTING = ATTESTATION_SETTING;
  static readonly UNASSESSED_SETTING = UNASSESSED_SETTING;
  /**
   * The settings of agents that only a Security Administrator changes.
   */
  static readonly AGENT_SETTINGS = Object.freeze([ATTESTATION_SETTING,
                                                  UNASSESSED_SETTING]);
  /**
   * The attributes of an agent's entry that only a Security Administrator
   * changes, lower-cased: its approval policy, what it counts as while
   * nobody has assessed its risk, and that it is compromised.
   */
  static readonly AGENT_ATTRIBUTES = Object.freeze(
    ['stsagentapprovalpolicy', 'stsagentunassessedrisk',
     'stsagentcompromised']);
  static readonly PATHS = PATHS;
  static readonly ROSTER_ROLE = ROSTER_ROLE;
  static readonly REGISTER_ROLE = REGISTER_ROLE;

  /**
   * Which of the attributes a write names are `AGENT_ATTRIBUTES`.
   *
   * @param types - the attribute types, any case, with or without options
   * @returns those that are, lower-cased, each once
   */
  static agentAttributesIn(types: string[]): string[] {
    log.debug("Entering SecurityOperations.agentAttributesIn().");
    const out = (types || []).map(function (type) {
      return String(type || '').split(';')[0].trim().toLowerCase();
    }).filter(function (type, n, all) {
      return SecurityOperations.AGENT_ATTRIBUTES.indexOf(type) >= 0 &&
        all.indexOf(type) === n;
    });
    log.debug("Leaving SecurityOperations.agentAttributesIn(). " +
              out.length + ".");
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE REFERENCE ATTRIBUTES, per holder. Read each time: a kind's module
  // declares its references when it loads, and a test may declare one.
  // ---------------------------------------------------------------------------
  /**
   * Lists the attributes by which a holder names a policy of some kind.
   *
   * @param holder - `application`, `group`, `person` or `agent`
   * @returns the attribute names, lower-cased
   */
  static referenceAttributes(holder: string): string[] {
    log.debug("Entering SecurityOperations.referenceAttributes(). " + holder);
    const out: string[] = [];
    const note = function (name: unknown): void {
      log.debug("Entering note().");
      const clean = String(name || '').trim().toLowerCase();
      if (clean && out.indexOf(clean) < 0) {
        out.push(clean);
      }
      log.debug("Leaving note().");
    };
    SecurityOperations.policyKinds().list().forEach(function (kind: any) {
      const refs = (kind.module && kind.module.REFERENCES) || {};
      note(refs[holder]);
    });
    if (holder === 'group' || holder === 'person') {
      PolicySelection.referencesOn(holder).forEach(function (row: any) {
        note(row.attribute);
      });
    }
    log.debug("Leaving SecurityOperations.referenceAttributes(). " +
              out.length + ".");
    return out;
  }

  /**
   * Lists the RDNs of the Directory → Policies containers
   * (`ou=passwordpolicies`, …), lower-cased: an entry under one is a policy,
   * which the directory socket asks for (#645).
   *
   * @returns the containers' RDNs
   */
  static policyContainers(): string[] {
    log.debug("Entering SecurityOperations.policyContainers().");
    const out = SecurityOperations.policyKinds().list()
      .map(function (kind: any) {
        return String(kind.container || '').replace(/\s+/g, '').toLowerCase();
      })
      .filter(function (one: string, n: number, all: string[]) {
        return !!one && all.indexOf(one) === n;
      });
    log.debug("Leaving SecurityOperations.policyContainers(). " +
              out.length + ".");
    return out;
  }

  // LAZILY, for the header's reason.
  private static policyKinds(): any {
    log.debug("Entering SecurityOperations.policyKinds().");
    log.debug("Leaving SecurityOperations.policyKinds().");
    return require('../admin-core/policy_kinds');
  }

  /**
   * Answers whether an action is a Directory → Policies kind's save, reset
   * or act.
   *
   * @param action - the action's name
   * @returns the kind's label, or '' when it is not one
   */
  static policyAction(action: string): string {
    log.debug("Entering SecurityOperations.policyAction(). " + action);
    const found = SecurityOperations.policyKinds()
      .forAction(String(action || ''));
    log.debug("Leaving SecurityOperations.policyAction(). " +
              (found ? found.kind.id : 'none'));
    return found ? String(found.kind.label || found.kind.id) : '';
  }

  // The values a reference holds, as a comparable set: trimmed, lower-cased,
  // with '' and `default` (no named policy) dropped, sorted.
  private static normal(values: unknown): string[] {
    log.debug("Entering SecurityOperations.normal().");
    const out = [].concat(values === undefined || values === null ? []
                                                                  : values)
      .map(function (one) {
        return String(one).trim().toLowerCase();
      })
      .filter(function (one, n, all) {
        return one !== '' && one !== NO_POLICY && all.indexOf(one) === n;
      })
      .sort();
    log.debug("Leaving SecurityOperations.normal().");
    return out;
  }

  private static differ(before: unknown, after: unknown): boolean {
    log.debug("Entering SecurityOperations.differ().");
    const a = SecurityOperations.normal(before);
    const b = SecurityOperations.normal(after);
    log.debug("Leaving SecurityOperations.differ().");
    return a.join('\n') !== b.join('\n');
  }

  // ---------------------------------------------------------------------------
  // WHAT A BODY WOULD WRITE TO ONE ATTRIBUTE, read every way this console's
  // writers read a body: a JSON `attributes` or `fields` object, a grid's
  // `field.<attribute>` (and its boxes, `field.<attribute>.<n>`), and the
  // attribute's own name as a key. Undefined when the body says nothing
  // about it — which is NOT the same as an empty value, which clears it.
  // ---------------------------------------------------------------------------
  /**
   * Returns what a body would write to one attribute, or undefined when it
   * names none.
   *
   * @param body - the parsed body
   * @param attribute - the attribute, any case
   * @returns the values, or undefined
   */
  static bodyValues(body: Record<string, any> | null,
                    attribute: string): string[] | undefined {
    log.debug("Entering SecurityOperations.bodyValues(). " + attribute);
    const wanted = String(attribute || '').toLowerCase();
    let found: string[] | undefined;
    const take = function (value: unknown): void {
      log.debug("Entering take().");
      found = (found || []).concat(
        [].concat(value === undefined || value === null ? '' : value)
          .map(String));
      log.debug("Leaving take().");
    };
    const scan = function (object: unknown, prefix: string): void {
      log.debug("Entering scan().");
      if (!object || typeof object !== 'object') {
        log.debug("Leaving scan(). Nothing.");
        return;
      }
      Object.keys(object).forEach(function (key) {
        const lower = key.toLowerCase();
        if (prefix && lower.indexOf(prefix) !== 0) {
          return;
        }
        const name = lower.slice(prefix.length);
        if (name === wanted || name.replace(/\.\d+$/, '') === wanted) {
          take(object[key]);
        }
      });
      log.debug("Leaving scan().");
    };
    if (body) {
      scan(body.attributes, '');
      scan(body.fields, '');
      scan(body, FIELD_PREFIX);
      scan(body, '');
    }
    log.debug("Leaving SecurityOperations.bodyValues(). " +
              (found === undefined ? 'absent' : found.length + ' value(s)'));
    return found;
  }

  // The reference attributes on `holder` whose value this body would change,
  // against what `current(attribute)` says the object holds now.
  private static changedReferences(holder: string,
                                   body: Record<string, any> | null,
                                   current: (attribute: string) => string[],
                                   creating: boolean): string[] {
    log.debug("Entering SecurityOperations.changedReferences(). " + holder);
    const out = SecurityOperations.referenceAttributes(holder)
      .filter(function (attribute) {
        const given = SecurityOperations.bodyValues(body, attribute);
        if (given === undefined) {
          return false;
        }
        return SecurityOperations.differ(creating ? [] : current(attribute),
                                         given);
      });
    log.debug("Leaving SecurityOperations.changedReferences(). " +
              out.length + ".");
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE DECISION.
  // ---------------------------------------------------------------------------
  /**
   * Answers whether a write is a Security Administrator's, and which kind.
   *
   * @param op - the write, as the console page it mirrors
   * @param hooks - what the caller reads for this file, in the request's realm
   * @returns the change, or null when Admin Write may make it
   */
  static classify(op: SecurityOperation,
                  hooks: SecurityHooks): SecurityChange | null {
    log.debug("Entering SecurityOperations.classify(). " +
              (op && op.method) + " " + (op && op.path) + " " +
              (op && op.action));
    const method = String((op && op.method) || '').toUpperCase();
    if (!op || method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
      log.debug("Leaving SecurityOperations.classify(). A read.");
      return null;
    }
    const path = String(op.path || '').replace(/\/+$/, '');
    const action = String(op.action || (op.body && op.body.action) || '')
      .trim();
    const body = op.body || {};
    let answer: SecurityChange | null = null;
    switch (path) {
      case '/admin/policies':
        answer = SecurityOperations.policyChange(action);
        break;
      // A REALM'S OWN SETTINGS are written by `/admin/realms` too: `set` and
      // `unset` name a `key`, and `create` carries `overrides`.
      case '/admin/config':
      case '/admin/realms':
        answer = SecurityOperations.settingChange(action, body, hooks);
        break;
      case '/admin/rbac':
        answer = SecurityOperations.rosterChange(action, body);
        break;
      case '/admin/roles':
        answer = SecurityOperations.registerChange(body);
        break;
      // The one act by which an agent names a policy (#3028). `update` does
      // not take the name.
      case '/admin/agents':
        answer = action === SecurityOperations.AGENT_POLICY_ACT
          ? { kind: 'reference', detail: 'it names an agent\'s approval ' +
              'policy' }
          : (action === SecurityOperations.AGENT_RISK_ACT
            ? { kind: 'risk', detail: 'it says what an agent nobody ' +
                'assessed counts as' }
            : (action === SecurityOperations.AGENT_SCHEMA_ACT
              ? { kind: 'schema', detail: 'it says what an agent\'s ' +
                  'requests must hold' } : null));
        break;
      // A compromise mark refuses the agent whatever a policy says, so
      // taking it off is not Admin Write's (#3028). Putting one on is.
      case '/admin/agent-risk':
        answer = action === SecurityOperations.AGENT_CLEAR_ACT
          ? { kind: 'risk', detail: 'it lets a compromised agent be used ' +
              'again' } : null;
        break;
      case '/admin/xacml':
        answer = hooks.changesStanding(Object.assign({}, body,
          { action: action })) ? { kind: 'standing',
            detail: require('../xacml/standing_policy').WHY } : null;
        break;
      case '/admin/groups':
        answer = SecurityOperations.groupChange(action, body, hooks);
        break;
      case '/admin/applications':
        answer = SecurityOperations.applicationChange(action, body, hooks);
        break;
      case '/admin/users':
        answer = SecurityOperations.personChange(action, body, hooks);
        break;
      case '/admin/mfa':
        answer = SecurityOperations.holderChange(
          String(body.user || body.username || ''), hooks);
        break;
      // A HARDWARE TOKEN REPORTED LOST (#1955) clears its holder's
      // factors, so it is a holder change as `/admin/mfa`'s are. The holder
      // is the register's, never the body's.
      // A PIV certificate enrolled for, or an escrowed key recovered of, a
      // person (#1955 P2) is a holder change too, as `/admin/pki`'s person
      // target is: the person the body names.
      // EVERY HOLDER OF THE TOKEN, not only the one the record names (the
      // #1955 review): a token can carry credentials of more than one
      // person, and the act retires each one's, so it is a Security
      // Administrator's act when any of them holds the role.
      case '/admin/hardware-tokens':
        answer = SecurityOperations.firstHolderChange(body.key
          ? SecurityOperations.tokenHolders(String(body.key || ''))
          : [String(body.username || '')], hooks);
        break;
      case '/admin/pki':
        answer = String(body.target || '').trim() === 'person'
          ? SecurityOperations.holderChange(String(body.identifier || ''),
                                            hooks)
          : (String(body.target || '').trim() === 'application'
            ? SecurityOperations.applicationHolderChange(
              String(body.identifier || ''), hooks) : null);
        break;
      // EVERY WRITE OF A PLATFORM REGISTRATION (#3028): it decides whose
      // signature makes an agent of this realm.
      case '/admin/agent-platforms':
        answer = { kind: 'platform',
          detail: 'it decides which platform\'s agents this realm believes' };
        break;
      default:
        answer = null;
    }
    log.debug("Leaving SecurityOperations.classify(). " +
              (answer ? answer.kind : 'not one'));
    return answer;
  }

  private static policyChange(action: string): SecurityChange | null {
    log.debug("Entering SecurityOperations.policyChange().");
    const label = SecurityOperations.policyAction(action);
    log.debug("Leaving SecurityOperations.policyChange().");
    return label ? { kind: 'policy',
                     detail: '"' + action + '" changes the ' + label } : null;
  }

  /**
   * Every name a write of settings may be naming a setting by (#3175): each
   * member (`set-many`), `key` (`set`, `reset`), and `reset`, which
   * `configAction()` reads whatever the action says. THE ONE READING, for
   * every check of which setting a request changes: this file's,
   * `admin_scope.ts`'s and `dual_control.ts`'s.
   *
   * @param body - the parsed body
   * @returns the names; some are not settings
   */
  static settingsNamedIn(body: Record<string, any> | null): string[] {
    log.debug("Entering SecurityOperations.settingsNamedIn().");
    const given = body || {};
    const names = Object.keys(given)
      .concat([given.key, given.reset].map(function (one: unknown): string {
        return String(one || '').trim();
      }));
    log.debug("Leaving SecurityOperations.settingsNamedIn().");
    return names.filter(Boolean);
  }

  // The two settings, by any name a write gives them (`settingsNamedIn()`), in
  // the `overrides` of a realm's `create`, or by a `reset-all` that would
  // clear one.
  private static settingChange(action: string, body: Record<string, any>,
                               hooks: SecurityHooks): SecurityChange | null {
    log.debug("Entering SecurityOperations.settingChange().");
    const overrides = body.overrides && typeof body.overrides === 'object'
      ? body.overrides : {};
    const named = SecurityOperations.settingsNamedIn(body)
      .concat(Object.keys(overrides));
    const names = function (setting: string): boolean {
      return named.indexOf(setting) >= 0 ||
        (action === 'reset-all' &&
         (typeof hooks.resetAllClears !== 'function' ||
          hooks.resetAllClears(setting) !== false));
    };
    let answer: SecurityChange | null = null;
    if (names(SECURITY_GROUP_SETTING)) {
      answer = { kind: 'role', detail: SECURITY_GROUP_SETTING + ' names ' +
                 'the Security Administrator\'s group, so changing it ' +
                 'grants the role' };
    } else if (names(ATTESTATION_SETTING)) {
      answer = { kind: 'attestation', detail: ATTESTATION_SETTING +
                 ' decides whether an agent needs current workload ' +
                 'evidence' };
    } else if (names(UNASSESSED_SETTING)) {
      answer = { kind: 'risk', detail: UNASSESSED_SETTING + ' says what an ' +
                 'agent nobody assessed counts as' };
    } else if (OPERATION_SETTINGS.some(names)) {
      answer = { kind: 'agent-operations', detail:
                 OPERATION_SETTINGS.filter(names)[0] + ' decides what an ' +
                 'agent may do, and what it may do with nobody asked' };
    } else if (names(ACCOUNTABLE_SETTING)) {
      answer = { kind: 'agent-operations', detail: ACCOUNTABLE_SETTING +
                 ' names who signs for the realm\'s agents' };
    } else if (names(REGISTRATION_SETTING)) {
      answer = { kind: 'agent-operations', detail: REGISTRATION_SETTING +
                 ' lets agents register themselves, and names who answers ' +
                 'for them' };
    }
    log.debug("Leaving SecurityOperations.settingChange(). " +
              (answer ? answer.kind : 'neither'));
    return answer;
  }

  private static rosterChange(action: string, body: Record<string, any>):
      SecurityChange | null {
    log.debug("Entering SecurityOperations.rosterChange().");
    const role = String(body.role || '').trim().toLowerCase();
    const hit = (action === 'grant' || action === 'revoke') &&
                role === ROSTER_ROLE;
    log.debug("Leaving SecurityOperations.rosterChange(). " + hit);
    return hit ? { kind: 'role', detail: 'a ' + action + ' of the Security ' +
                   'Administrator\'s role' } : null;
  }

  private static registerChange(body: Record<string, any>):
      SecurityChange | null {
    log.debug("Entering SecurityOperations.registerChange().");
    const role = String(body.role || body.name || '').trim().toUpperCase();
    log.debug("Leaving SecurityOperations.registerChange().");
    return role === REGISTER_ROLE
      ? { kind: 'role', detail: 'a change to ' + REGISTER_ROLE + ', the ' +
          'Security Administrator\'s role' } : null;
  }

  /**
   * Answers whether two group names are the same one, as the roster compares
   * them: trimmed, in any case.
   *
   * @param a - one name
   * @param b - the other
   * @returns true when they are
   */
  static sameName(a: unknown, b: unknown): boolean {
    log.debug("Entering SecurityOperations.sameName().");
    const one = String(a === undefined || a === null ? '' : a).trim();
    const other = String(b === undefined || b === null ? '' : b).trim();
    log.debug("Leaving SecurityOperations.sameName().");
    return !!one && one.toLowerCase() === other.toLowerCase();
  }

  /**
   * Returns the values a DN's first RDN gives one attribute, unescaped
   * (RFC 4514 section 2.4).
   *
   * @param dn - a DN, or an RDN alone
   * @param attribute - the attribute, any case
   * @returns the values; [] when the RDN does not name it
   */
  static rdnNames(dn: unknown, attribute: string): string[] {
    log.debug("Entering SecurityOperations.rdnNames().");
    const rdn = (/^(?:\\[^]|[^\\,])*/.exec(String(dn || '')) || [''])[0];
    const out: string[] = [];
    (rdn.match(/(?:\\[^]|[^\\+])+/g) || []).forEach(function (part) {
      const at = part.indexOf('=');
      if (at < 0 || part.slice(0, at).trim().toLowerCase() !==
          attribute.toLowerCase()) {
        return;
      }
      out.push(part.slice(at + 1)
        .replace(/(?:\\[0-9a-fA-F]{2})+/g, function (run) {
          return Buffer.from(run.replace(/\\/g, ''), 'hex').toString('utf8');
        }).replace(/\\([^])/g, '$1'));
    });
    log.debug("Leaving SecurityOperations.rdnNames(). " + out.length);
    return out;
  }

  private static groupChange(action: string, body: Record<string, any>,
                             hooks: SecurityHooks): SecurityChange | null {
    log.debug("Entering SecurityOperations.groupChange(). " + action);
    const group = String(body.group || body.displayName || body.cn || '')
      .trim();
    const securityGroup = String(hooks.securityGroup() || '').trim();
    if (group && securityGroup &&
        (SecurityOperations.sameName(group, securityGroup) ||
         hooks.isSecurityGroup(group) === true)) {
      log.debug("Leaving SecurityOperations.groupChange(). The role's group.");
      return { kind: 'role', detail: group + ' is the Security ' +
               'Administrator\'s group, so "' + action + '" changes who ' +
               'holds the role' };
    }
    if (action === 'set-policy') {
      const attribute = String(body.attribute || '').trim();
      const refs = SecurityOperations.referenceAttributes('group');
      if (refs.indexOf(attribute.toLowerCase()) >= 0 &&
          SecurityOperations.differ(hooks.groupValues(group, attribute),
                                    [String(body.policy || '')])) {
        log.debug("Leaving SecurityOperations.groupChange(). set-policy.");
        return { kind: 'reference', detail: 'it changes the policy the ' +
                 'group ' + group + ' names in ' + attribute };
      }
      log.debug("Leaving SecurityOperations.groupChange(). set-policy " +
                "changes nothing a Security Administrator decides.");
      return null;
    }
    const changed = SecurityOperations.changedReferences('group', body,
      function (attribute) {
        return hooks.groupValues(group, attribute);
      }, action === 'create');
    log.debug("Leaving SecurityOperations.groupChange(). " + changed.length);
    return changed.length
      ? { kind: 'reference', detail: 'it changes the policy the group ' +
          (group || '(new)') + ' names in ' + changed.join(', ') } : null;
  }

  private static applicationChange(action: string, body: Record<string, any>,
                                   hooks: SecurityHooks):
      SecurityChange | null {
    log.debug("Entering SecurityOperations.applicationChange(). " + action);
    const identifier = String(body.application || body.identifier || '')
      .trim();
    const refs = SecurityOperations.referenceAttributes('application');
    const current = function (attribute: string): string[] {
      log.debug("Entering current().");
      log.debug("Leaving current().");
      return identifier ? hooks.applicationValues(identifier, attribute) : [];
    };
    let changed: string[] = [];
    let names = [identifier];
    if (action === 'set' || action === 'add' || action === 'remove') {
      const attribute = String(body.attribute || '').trim();
      if (refs.indexOf(attribute.toLowerCase()) >= 0) {
        const before = current(attribute);
        const value = String(body.value === undefined ? '' : body.value);
        const after = action === 'set' ? [value]
          : (action === 'add' ? before.concat([value])
            : before.filter(function (one) {
              return String(one).trim().toLowerCase() !==
                     value.trim().toLowerCase();
            }));
        if (SecurityOperations.differ(before, after)) {
          changed = [attribute];
        }
      }
      if (/^(oauthclientid|appidentifier)$/i.test(attribute)) {
        names.push(String(body.value === undefined ? '' : body.value));
      }
    } else if (action === 'import-ldif') {
      // AN LDIF FILE NAMING A POLICY creates an application that names it.
      const file = body.file && typeof body.file === 'object'
        ? String(body.file.text || '')
        : String(body.file || body.ldif || '');
      changed = refs.filter(function (attribute) {
        return SecurityOperations.ldifNames(file, attribute);
      });
      names = SecurityOperations.ldifApplications(file);
    } else {
      changed = SecurityOperations.changedReferences('application', body,
        current, action === 'create');
      names = names.concat(
        SecurityOperations.bodyValues(body, 'oauthClientId') || []);
      const covered = typeof hooks.fieldsCoveredBy === 'function'
        ? hooks.fieldsCoveredBy(body).map(function (one) {
          return String(one).toLowerCase();
        }) : [];
      covered.forEach(function (attribute) {
        if (refs.indexOf(attribute) >= 0 && changed.indexOf(attribute) < 0 &&
            SecurityOperations.differ(current(attribute),
              SecurityOperations.bodyValues(body, attribute) || [])) {
          changed.push(attribute);
        }
      });
    }
    // A RE-POINT (#3586): the names the application answers to are which
    // agents are on its host, so a change of them on a host that names rules
    // of its own moves agents under, or out from under, those rules.
    const hostsOf = hooks.ownRuleHostsOf;
    // AN APPLICATION MADE OR FORGOTTEN (#3586) that a host with rules of its
    // own names, by its identifier or a client id the host was stored under:
    // a host keeps naming an application after it is forgotten, so a forget
    // and a create of the same identifier would be a re-point by two acts
    // that each needed nobody. Both are the re-point's, wherever a policy
    // reference is also changed.
    const arriving = typeof hostsOf === 'function'
      ? SecurityOperations.applicationArrivals(action, body, current) : [];
    const arrived = arriving.reduce(function (all: string[], one) {
      return all.concat((hostsOf as any)(one.identifier, one.clientIds)
        .filter(function (host: string) {
          return all.indexOf(host) < 0;
        }));
    }, []);
    if (arrived.length) {
      log.debug("Leaving SecurityOperations.applicationChange(). An " +
                "application a host with rules of its own names.");
      return { kind: 'agent-operations', detail: 'it ' +
        (action === 'forget' ? 'removes' : 'makes') + ' the application ' +
        arriving.map(function (one) {
          return one.identifier;
        }).join(', ') + ', which moves agents onto or off the agent host ' +
        arrived.join(', ') + ', and that host names Agent Supervisors of ' +
        'its own' };
    }
    const moved = changed.length || !identifier ||
      typeof hostsOf !== 'function' ? []
      : SecurityOperations.applicationNamesChanged(action, body, current);
    const bound = moved.length && typeof hostsOf === 'function'
      ? hostsOf(identifier) : [];
    log.debug("Leaving SecurityOperations.applicationChange(). " +
              changed.length);
    if (bound.length) {
      return { kind: 'agent-operations', detail: 'it changes ' +
        moved.join(', ') + ' of ' + identifier + ', which moves agents ' +
        'onto or off the agent host ' + bound.join(', ') + ', and that ' +
        'host names Agent Supervisors or operation classes of its own' };
    }
    return changed.length
      ? { kind: 'reference', detail: 'it changes the policy the application ' +
          (identifier || '(new)') + ' names in ' + changed.join(', ') }
      : (SecurityOperations.changesCredential(action, body, current)
        ? names.reduce(function (found: SecurityChange | null, name) {
          return found ||
            SecurityOperations.applicationHolderChange(name, hooks);
        }, null)
        : null);
  }

  /**
   * The applications a create, an LDIF import or a forget makes or removes,
   * with the client ids each brings or takes (#3586): what a host with rules
   * of its own may already name.
   *
   * @param action - the `/admin/applications` action
   * @param body - the parsed body
   * @param current - the values the application holds now, by attribute
   * @returns `{ identifier, clientIds }` per application, none for another
   *   action
   */
  static applicationArrivals(action: string, body: Record<string, any>,
                             current: (attribute: string) => string[]):
      Array<{ identifier: string; clientIds: string[] }> {
    log.debug("Entering SecurityOperations.applicationArrivals(). " + action);
    const given = body || {};
    const listed = function (values: unknown): string[] {
      log.debug("Entering listed().");
      log.debug("Leaving listed().");
      return [].concat(values === undefined || values === null ? [] : values)
        .reduce(function (all: string[], one: unknown): string[] {
          return all.concat(String(one).split(/\r?\n/));
        }, []).map(function (one) {
          return one.trim();
        }).filter(function (one, n, all) {
          return one !== '' && all.indexOf(one) === n;
        });
    };
    let out: Array<{ identifier: string; clientIds: string[] }> = [];
    if (action === 'create' || action === 'forget') {
      const identifier = String(given.application || given.identifier || '')
        .trim();
      out = identifier ? [{ identifier: identifier, clientIds:
        listed(action === 'create'
          ? SecurityOperations.bodyValues(given, 'oauthClientId')
          : current('oauthclientid')) }] : [];
    } else if (action === 'import-ldif') {
      const file = given.file && typeof given.file === 'object'
        ? String(given.file.text || '')
        : String(given.file || given.ldif || '');
      require('../persistence/persistence_ldif').fromLdif(file, log)
        .forEach(function (entry: any) {
          const of = function (wanted: string): string[] {
            log.debug("Entering of().");
            log.debug("Leaving of().");
            return listed(Object.keys(entry.attributes).filter(
              function (name) {
                return name.split(';')[0].toLowerCase() === wanted;
              }).reduce(function (all: unknown[], name) {
              return all.concat(entry.attributes[name]);
            }, []));
          };
          const identifier = of('appidentifier')[0] || '';
          if (identifier) {
            out.push({ identifier: identifier,
                       clientIds: of('oauthclientid') });
          }
        });
    }
    log.debug("Leaving SecurityOperations.applicationArrivals(). " +
              out.length);
    return out;
  }

  /**
   * Which of the names an application answers to a write changes (#3586):
   * `appIdentifier`, `gnapInstanceId` and `oauthClientId`, compared exactly,
   * since a client id is. A `set`, `add` or `remove` of one, or an
   * `update-fields` that covers one with other values; a create and an
   * import make an application no host names yet.
   *
   * @param action - the `/admin/applications` action
   * @param body - the parsed body
   * @param current - the values the application holds now, by attribute
   * @returns the attributes it changes, lower-cased
   */
  static applicationNamesChanged(action: string, body: Record<string, any>,
                                 current: (attribute: string) => string[]):
      string[] {
    log.debug("Entering SecurityOperations.applicationNamesChanged(). " +
              action);
    const exact = function (values: unknown): string {
      log.debug("Entering exact().");
      log.debug("Leaving exact().");
      return [].concat(values === undefined || values === null ? [] : values)
        .reduce(function (all: string[], one: unknown): string[] {
          return all.concat(String(one).split(/\r?\n/));
        }, []).map(function (one) {
          return one.trim();
        }).filter(function (one, n, all) {
          return one !== '' && all.indexOf(one) === n;
        }).sort().join('\n');
    };
    const given = body || {};
    const covered: string[] = [];
    [].concat(given.present === undefined ? [] : given.present)
      .forEach(function (one: unknown) {
        String(one).split(/[\s,]+/).forEach(function (name) {
          covered.push(name.trim().replace(/\.\d+$/, '').toLowerCase());
        });
      });
    const out = APPLICATION_NAMES.filter(function (attribute) {
      const before = current(attribute);
      if (action === 'set' || action === 'add' || action === 'remove') {
        if (String(given.attribute || '').trim().toLowerCase() !==
            attribute) {
          return false;
        }
        const value = String(given.value === undefined ? '' : given.value)
          .trim();
        const after = action === 'set' ? [value]
          : (action === 'add' ? before.concat([value])
            : before.filter(function (one) {
              return String(one).trim() !== value;
            }));
        return exact(before) !== exact(after);
      }
      if (action !== 'update-fields') {
        return false;
      }
      const after = SecurityOperations.bodyValues(given, attribute);
      if (after === undefined && covered.indexOf(attribute) < 0) {
        return false;
      }
      return exact(before) !== exact(after || []);
    });
    log.debug("Leaving SecurityOperations.applicationNamesChanged(). " +
              out.length);
    return out;
  }

  /**
   * Tells whether an attribute of an application is one it authenticates
   * with, or one that says which of them is taken.
   *
   * @param attribute - the attribute, any case
   * @returns true when it is
   */
  static isApplicationCredential(attribute: unknown): boolean {
    log.debug("Entering SecurityOperations.isApplicationCredential().");
    const wanted = String(attribute || '').trim().toLowerCase();
    log.debug("Leaving SecurityOperations.isApplicationCredential().");
    return APPLICATION_CREDENTIALS.some(function (one) {
      return wanted.indexOf(one) === 0;
    });
  }

  // Whether a write of an application is one of a credential of it. A grid
  // Save names every field it drew, so an attribute counts only where its
  // values would differ; an action that names one attribute is explicit.
  private static changesCredential(action: string, body: Record<string, any>,
                                   current: (attribute: string) => string[]):
      boolean {
    log.debug("Entering SecurityOperations.changesCredential(). " + action);
    let out = CREDENTIAL_ACTIONS.indexOf(action) >= 0;
    if (action === 'set' || action === 'add' || action === 'remove') {
      out = SecurityOperations.isApplicationCredential(body.attribute);
    } else if (action === 'update-fields') {
      const named: string[] = [];
      const note = function (name: unknown): void {
        log.debug("Entering note().");
        const clean = String(name || '').trim().replace(/\.\d+$/, '');
        if (named.indexOf(clean) < 0 &&
            SecurityOperations.isApplicationCredential(clean)) {
          named.push(clean);
        }
        log.debug("Leaving note().");
      };
      [].concat(body.present === undefined ? [] : body.present)
        .forEach(function (one: unknown) {
          String(one).split(/[\s,]+/).forEach(note);
        });
      Object.keys(body.fields && typeof body.fields === 'object'
        ? body.fields : {}).forEach(note);
      Object.keys(body).forEach(function (key) {
        note(key.toLowerCase().indexOf(FIELD_PREFIX) === 0
          ? key.slice(FIELD_PREFIX.length) : key);
      });
      out = named.some(function (attribute) {
        return SecurityOperations.differ(current(attribute),
          SecurityOperations.bodyValues(body, attribute) || []);
      });
    }
    log.debug("Leaving SecurityOperations.changesCredential(). " + out);
    return out;
  }

  private static applicationHolderChange(identifier: string,
                                         hooks: SecurityHooks):
      SecurityChange | null {
    log.debug("Entering SecurityOperations.applicationHolderChange().");
    const name = String(identifier || '').trim();
    const holds = !!name && hooks.applicationHoldsSecurity(name) === true;
    log.debug("Leaving SecurityOperations.applicationHolderChange(). " +
              holds);
    return holds ? { kind: 'holder', detail: 'the application ' + name +
                     ' holds the Security Administrator\'s role, so what it ' +
                     'authenticates with is a Security Administrator\'s to ' +
                     'change' } : null;
  }

  // Whether an LDIF file gives an entry a policy in one attribute, read by
  // the parser the import itself uses, so that a folded line, a base64 value
  // and an attribute option are read here as they are there.
  private static ldifNames(file: string, attribute: string): boolean {
    log.debug("Entering SecurityOperations.ldifNames(). " + attribute);
    const entries: any[] = require('../persistence/persistence_ldif')
      .fromLdif(file, log);
    const answer = entries.some(function (entry) {
      return Object.keys(entry.attributes).some(function (name) {
        return name.split(';')[0] === attribute &&
          SecurityOperations.normal(entry.attributes[name]).length > 0;
      });
    });
    log.debug("Leaving SecurityOperations.ldifNames(). " + answer);
    return answer;
  }

  // The applications an LDIF file would make, by the names a role may list
  // one by, read by the same parser.
  private static ldifApplications(file: string): string[] {
    log.debug("Entering SecurityOperations.ldifApplications().");
    const names: string[] = [];
    require('../persistence/persistence_ldif').fromLdif(file, log)
      .forEach(function (entry: any) {
        Object.keys(entry.attributes).forEach(function (name) {
          if (['appidentifier', 'oauthclientid', 'cn'].indexOf(
              name.split(';')[0].toLowerCase()) >= 0) {
            [].concat(entry.attributes[name]).forEach(function (one) {
              names.push(String(one));
            });
          }
        });
      });
    log.debug("Leaving SecurityOperations.ldifApplications(). " +
              names.length);
    return names;
  }

  private static personChange(action: string, body: Record<string, any>,
                              hooks: SecurityHooks): SecurityChange | null {
    log.debug("Entering SecurityOperations.personChange(). " + action);
    const who = String(body.user || body.username || '').trim();
    if (action === 'import-ldif') {
      // AN LDIF FILE NAMING A POLICY creates a person who names it
      // (2026-11-14), the application import's reading: a new person holds
      // no role, so only the references are asked.
      const file = body.file && typeof body.file === 'object'
        ? String(body.file.text || '')
        : String(body.file || body.ldif || '');
      const named = SecurityOperations.referenceAttributes('person')
        .filter(function (attribute) {
          return SecurityOperations.ldifNames(file, attribute);
        });
      log.debug("Leaving SecurityOperations.personChange(). import-ldif " +
                named.length);
      return named.length
        ? { kind: 'reference', detail: 'it creates a person who names a ' +
            'policy in ' + named.join(', ') } : null;
    }
    const creating = action === 'create';
    if (!creating) {
      const holder = SecurityOperations.holderChange(who, hooks);
      if (holder) {
        log.debug("Leaving SecurityOperations.personChange(). A holder.");
        return holder;
      }
    }
    const changed = SecurityOperations.changedReferences('person', body,
      function (attribute) {
        return who ? hooks.personValues(who, attribute) : [];
      }, creating);
    log.debug("Leaving SecurityOperations.personChange(). " + changed.length);
    return changed.length
      ? { kind: 'reference', detail: 'it changes the policy ' +
          (who || 'the new person') + ' names in ' + changed.join(', ') }
      : null;
  }

  // Who holds a hardware token, by name, from the register, reached at the
  // moment of use (it is a library that requires nothing of this file): the
  // record's holder and the holder of every credential on it, each once.
  private static tokenHolders(key: string): string[] {
    log.debug("Entering SecurityOperations.tokenHolders().");
    const names: string[] = [];
    try {
      const token = require('./hardware_tokens').byKey(key);
      [String((token && token.holder) || '')].concat(
        ((token && token.credentials) || []).map(function (c: any) {
          return String((c && c.holder) || '');
        })).forEach(function (one: string) {
        if (one && names.indexOf(one) < 0) {
          names.push(one);
        }
      });
    } catch (e) {
      log.debug("Caught in SecurityOperations.tokenHolders(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving SecurityOperations.tokenHolders(). " + names.length);
    return names;
  }

  // The first of several people whose account is a Security
  // Administrator's to act on, as `holderChange()` answers it.
  private static firstHolderChange(names: string[], hooks: SecurityHooks):
      SecurityChange | null {
    log.debug("Entering SecurityOperations.firstHolderChange().");
    for (const who of names) {
      const one = SecurityOperations.holderChange(who, hooks);
      if (one) {
        log.debug("Leaving SecurityOperations.firstHolderChange(). " + who);
        return one;
      }
    }
    log.debug("Leaving SecurityOperations.firstHolderChange(). None.");
    return null;
  }

  private static holderChange(who: string, hooks: SecurityHooks):
      SecurityChange | null {
    log.debug("Entering SecurityOperations.holderChange().");
    const name = String(who || '').trim();
    const holds = !!name && hooks.holdsSecurity(name) === true;
    log.debug("Leaving SecurityOperations.holderChange(). " + holds);
    return holds ? { kind: 'holder', detail: name + ' holds the Security ' +
                     'Administrator\'s role, so their account is a Security ' +
                     'Administrator\'s to act on' } : null;
  }
}

export = SecurityOperations;
