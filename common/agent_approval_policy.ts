// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: agent_approval_policy.ts
//
// ---------------------------------------------------------------------------
// WHETHER AN AGENT MAY BE LET REPEAT WHAT A PERSON APPROVED (#3028, section
// 13): the eighth kind on Directory > Policies, on `post_login_policy.ts`'s
// pattern. `agent_standing.ts` reads it at every run.
//
// OFF UNTIL SOMEBODY TURNS IT ON. `cn=default,ou=agentApprovalPolicies`
// covers every agent of the realm that names no other; a realm with none
// follows the default realm's, and the built-in values allow nothing.
//
// AN AGENT NAMES ITS POLICY in `stsAgentApprovalPolicy`, one name, so there
// is nothing to rank and a named policy has no precedence. Naming it is a
// security administrator's act, as writing the policy is
// (`security_operations.ts`).
//
// THIS KIND FAILS CLOSED, unlike the locale policy. An agent that names a
// policy the realm does not hold, and a stored value nobody can read, allow
// no standing approval: the person is asked every time. So a named policy
// may be deleted while an agent names it.
//
// A LIBRARY (rule 3) AND A LEAF: `helpers`, `realms`, `error_codes`,
// `policy_selection`, the instance slot, and the directory through a slot
// `ldap/ldap_server.js` fills. The agent register is asked lazily.
// ---------------------------------------------------------------------------

import ModelTables = require('./model_tables');
import helpers = require('./helpers');
import realms = require('./realms');
import errorCodes = require('./error_codes');
import InstanceSlot = require('./instance_slot');
import DomainMap = require('./domain_map');
import PolicySelection = require('./policy_selection');
import serverProse = require('./server_prose');

const { log } = helpers;

type Value = boolean | number | string;

interface PolicyField {
  key: string;
  attribute: string;
  type: 'bool' | 'int' | 'enum';
  dflt: Value;
  min?: number;
  max?: number;
  values?: string[];
  label: string;
  what: string;
}

interface DirectoryHooks {
  allAgentApprovalPolicies(): { name?: string; dn: string;
    attributes?: Record<string, unknown> }[];
  writeAgentApprovalPolicy(name: string,
                           attributes: Record<string, unknown>): unknown;
  deleteAgentApprovalPolicy(name: string): unknown;
}

interface Profile {
  name: string;
  stored: boolean;
  inherited: boolean;
  from: 'realm' | 'default-realm' | 'built-in';
  dn: string;
  description: string;
  sources: Record<string, string>;
  problems: string[];
  enforced: boolean;
  [field: string]: any;
}

interface PolicyResult {
  ok: boolean;
  errors?: string[];
  removed?: boolean;
  profile?: Profile;
}

interface AgentApprovalPolicyDeps {
  log: typeof helpers.log;
  realms: Pick<typeof realms, 'isDefault' | 'run' | 'DEFAULT_REALM'>;
  errorCodes: Pick<typeof errorCodes, 'mark' | 'tag'>;
  /** The policy an agent names, or ''. Throws where it cannot be read. */
  namedBy(agentId: string): string;
}

const DEFAULT_PROFILE = 'default';

const NOUN = 'agent approval policy';

/**
 * The sentences `describe()` makes, as templates (#543).
 */
const SENTENCES: Readonly<Record<string, string>> = Object.freeze({
  off: 'a person approves every transaction of an agent, one at a time',
  on: 'a person may let an agent repeat what they approved, for at most ' +
    '{{days}} days and {{runs}} runs',
  personChooses: 'the person chooses the schedule, within those limits',
  personDoesNot: 'the person does not choose the schedule',
  administratorChooses: 'an administrator may shorten the schedule',
  administratorDoesNot: 'an administrator may revoke a standing approval ' +
    'and not change its schedule',
  endOnNewError: 'a standing approval ends on a new kind of error',
  keepOnNewError: 'a standing approval goes on after an error',
  endAtRisk: 'a standing approval ends at {{level}} risk'
});

/**
 * The fields: written in models/directory/policy_agent_approval.tsp.
 */
const FIELDS: PolicyField[] = ModelTables.fields('policy.agentApproval');

/**
 * The built-in value of every field.
 */
const DEFAULTS: Readonly<Record<string, Value>> =
  Object.freeze(FIELDS.reduce(function (out, field) {
    out[field.key] = field.dflt;
    return out;
  }, {} as Record<string, Value>));

/**
 * The directory schema of `ou=agentApprovalPolicies`.
 */
const SCHEMA = ModelTables.schema('policy.agentApproval');

/**
 * The attribute by which an agent names its policy.
 */
const REFERENCES = Object.freeze({ agent: 'stsAgentApprovalPolicy' });

/**
 * Whether a person may let an agent repeat what they approved, and how
 * often (#3028).
 */
class AgentApprovalPolicy {
  /** The name of the profile every realm has. */
  static readonly DEFAULT_PROFILE = DEFAULT_PROFILE;
  /** The built-in value of every field. */
  static readonly DEFAULTS = DEFAULTS;
  /** The policy's fields. */
  static readonly FIELDS = FIELDS;
  /** What a named profile carries besides its fields: nothing. */
  static readonly SELECTORS: Record<string, unknown>[] = [];
  /** The attribute an agent names a profile in. */
  static readonly REFERENCES = REFERENCES;
  /** The directory schema. */
  static readonly SCHEMA = SCHEMA;
  /** The sentences `describe()` makes, as templates. */
  static readonly SENTENCES = SENTENCES;

  private directory: DirectoryHooks | null = null;

  /**
   * Builds the policy with no directory installed.
   *
   * @param deps - the logger, the realms, the error codes and what an agent
   *   names
   */
  constructor(private readonly deps: AgentApprovalPolicyDeps) {
    deps.log.debug("Entering AgentApprovalPolicy.constructor().");
    deps.log.debug("Leaving AgentApprovalPolicy.constructor().");
  }

  /**
   * The dependencies built from this module's own requires.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentApprovalPolicyDeps {
    log.debug("Entering AgentApprovalPolicy.defaultDeps().");
    log.debug("Leaving AgentApprovalPolicy.defaultDeps().");
    return {
      log: log, realms: realms, errorCodes: errorCodes,
      namedBy: function (agentId: string): string {
        return require('./agents').approvalPolicyOf(agentId);
      }
    };
  }

  /**
   * Installs the directory hooks; filled by the directory.
   *
   * @param hooks - all three, or null to remove them
   */
  setDirectory(hooks: DirectoryHooks | null | undefined): void {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.setDirectory().");
    this.directory = hooks || null;
    log.debug("Leaving AgentApprovalPolicy.setDirectory().");
  }

  /**
   * The installed directory hooks, so a test can put them back.
   *
   * @returns the hooks, or null
   */
  directoryInstalled(): DirectoryHooks | null {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.directoryInstalled().");
    log.debug("Leaving AgentApprovalPolicy.directoryInstalled().");
    return this.directory;
  }

  // A stored or a sent value, or what is wrong with it. Never guesses.
  private parse(field: PolicyField, raw: unknown):
      { value?: Value; problem?: string } {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.parse().");
    const text = String(raw === undefined || raw === null ? '' : raw).trim();
    let out: { value?: Value; problem?: string };
    if (field.type === 'bool') {
      const yes = ['true', 'on', '1'].indexOf(text.toLowerCase()) >= 0;
      out = yes || ['false', 'off', '0'].indexOf(text.toLowerCase()) >= 0
        ? { value: yes }
        : { problem: field.label + ' is yes or no.' };
    } else if (field.type === 'int') {
      const value = /^[0-9]{1,6}$/.test(text) ? parseInt(text, 10) : -1;
      out = value >= field.min && value <= field.max ? { value: value }
        : { problem: field.label + ' must be a whole number from ' +
            field.min + ' to ' + field.max + '.' };
    } else {
      out = field.values.indexOf(text) >= 0 ? { value: text }
        : { problem: field.label + ' must be one of ' +
            field.values.join(', ') + '.' };
    }
    log.debug("Leaving AgentApprovalPolicy.parse().");
    return out;
  }

  private entryIn(name: string): any {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.entryIn().");
    const found = this.directory
      ? this.directory.allAgentApprovalPolicies().filter(function (one) {
        return String(one.name || '').toLowerCase() === name;
      })[0] : null;
    log.debug("Leaving AgentApprovalPolicy.entryIn(). " + !!found);
    return found || null;
  }

  /**
   * Reads a profile: this realm's entry, else (for `default`) the default
   * realm's, else the built-in values.
   *
   * A named profile that is not stored reads as `default`, as every kind's
   * does; `forAgent()` is what decides, and does not.
   *
   * @param name - the profile name; `default` when omitted
   * @returns the values, where each came from, and any problems
   */
  read(name?: string): Profile {
    const { log, realms: scope } = this.deps;
    log.debug("Entering AgentApprovalPolicy.read().");
    let which = String(name || DEFAULT_PROFILE).trim().toLowerCase();
    let entry = this.entryIn(which);
    if (!entry && which !== DEFAULT_PROFILE) {
      which = DEFAULT_PROFILE;
      entry = this.entryIn(which);
    }
    let from: Profile['from'] = entry ? 'realm' : 'built-in';
    if (!entry && !scope.isDefault()) {
      entry = scope.run(scope.DEFAULT_REALM, () => {
        return this.entryIn(DEFAULT_PROFILE);
      });
      from = entry ? 'default-realm' : 'built-in';
    }
    const at: Record<string, unknown> = (entry && entry.attributes) || {};
    const values: Record<string, Value> = Object.assign({}, DEFAULTS);
    const sources: Record<string, string> = {};
    const problems: string[] = [];
    FIELDS.forEach((field) => {
      sources[field.key] = 'built-in';
      const held = at[field.attribute] !== undefined ? at[field.attribute]
        : at[field.attribute.toLowerCase()];
      const raw = Array.isArray(held) ? held[0] : held;
      if (raw === undefined || raw === null || raw === '') {
        return;
      }
      const parsed = this.parse(field, raw);
      if (parsed.problem) {
        problems.push(field.attribute + ' on ' + entry.dn + ' is ' +
          'unreadable (' + parsed.problem + '), so no standing approval is ' +
          'allowed under this policy.');
        return;
      }
      values[field.key] = parsed.value;
      sources[field.key] = from === 'realm' ? 'directory' : 'default realm';
    });
    if (problems.length) {
      values.standing = false;
    }
    log.debug("Leaving AgentApprovalPolicy.read(). From " + from + ".");
    return Object.assign({
      name: which,
      stored: from === 'realm',
      inherited: from === 'default-realm',
      from: from,
      dn: entry ? entry.dn : '',
      description: entry ? String((DomainMap.fieldOf('AgentApprovalPolicy',
        'description', at) || [])[0] || '') : '',
      sources: sources,
      problems: problems,
      enforced: true
    }, values) as Profile;
  }

  /**
   * Lists the profiles: `default` first, then this realm's named ones by
   * name.
   *
   * @returns the profiles
   */
  list(): Profile[] {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.list().");
    const rows = [DEFAULT_PROFILE].concat(this.names()).map((one) => {
      return this.read(one);
    });
    log.debug("Leaving AgentApprovalPolicy.list(). " + rows.length);
    return rows;
  }

  // This realm's named profiles.
  private names(): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.names().");
    const out = (this.directory
      ? this.directory.allAgentApprovalPolicies() : []).map(function (one) {
      return String(one.name || '').toLowerCase();
    }).filter(function (one) {
      return !!one && one !== DEFAULT_PROFILE;
    }).sort();
    log.debug("Leaving AgentApprovalPolicy.names(). " + out.length);
    return out;
  }

  /**
   * Whether an agent may name this policy: `default`, or one the realm
   * holds.
   *
   * @param name - the name
   * @returns whether it is there
   */
  holds(name: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.holds().");
    const which = String(name || '').trim().toLowerCase();
    const yes = which === DEFAULT_PROFILE || !!(which && this.entryIn(which));
    log.debug("Leaving AgentApprovalPolicy.holds(). " + yes);
    return yes;
  }

  /**
   * The policy that decides about an agent, now.
   *
   * @param agentId - the agent
   * @returns the profile, or null where the agent names one that the realm
   *   does not hold, which allows nothing
   */
  forAgent(agentId: string): Profile | null {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentApprovalPolicy.forAgent().");
    const named = String(this.deps.namedBy(agentId) || DEFAULT_PROFILE)
      .trim().toLowerCase();
    if (!this.holds(named)) {
      log.debug(codes.tag('STS-AGENT-0513') + 'the agent ' + agentId +
        ' names an approval policy this realm does not hold.');
      log.debug("Leaving AgentApprovalPolicy.forAgent(). Missing.");
      return null;
    }
    const out = this.read(named);
    log.debug("Leaving AgentApprovalPolicy.forAgent(). " + out.name);
    return out;
  }

  /**
   * Describes a profile in sentences.
   *
   * @param profile - a profile already read; `default` when omitted
   * @returns the sentences
   */
  describe(profile?: Profile | null): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.describe().");
    const rules = profile || this.read(DEFAULT_PROFILE);
    const fill = serverProse.fill;
    log.debug("Leaving AgentApprovalPolicy.describe().");
    return rules.standing !== true ? [SENTENCES.off] : [
      fill(SENTENCES.on, { days: String(rules.maxDays),
                           runs: String(rules.maxRuns) }),
      rules.personChooses ? SENTENCES.personChooses
        : SENTENCES.personDoesNot,
      rules.administratorChooses ? SENTENCES.administratorChooses
        : SENTENCES.administratorDoesNot,
      rules.endOnNewError ? SENTENCES.endOnNewError
        : SENTENCES.keepOnNewError,
      fill(SENTENCES.endAtRisk, { level: String(rules.endAtRisk) })
    ];
  }

  // A refusal, marked with its code.
  private refuse(code: string, errors: string[]): PolicyResult {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentApprovalPolicy.refuse(). " + code);
    log.debug("Leaving AgentApprovalPolicy.refuse().");
    return codes.mark({ ok: false, errors: errors }, code);
  }

  /**
   * Validates a whole profile as sent. Every field is required, except an
   * unticked checkbox on the console's form.
   *
   * @param given - the submitted fields
   * @returns the parsed values and the problems found
   */
  validate(given?: Record<string, any> | null):
      { values: Record<string, Value>; problems: string[] } {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.validate().");
    const body = given || {};
    const values: Record<string, Value> = {};
    const problems: string[] = [];
    FIELDS.forEach((field) => {
      let raw = body[field.key];
      if (raw === undefined && field.type === 'bool' &&
          body.form === 'console') {
        raw = 'false';
      }
      if (raw === undefined) {
        problems.push('`' + field.key + '` (' + field.label + ') is ' +
          'required. A save replaces the whole profile, so every field is ' +
          'sent.');
        return;
      }
      const parsed = this.parse(field, raw);
      if (parsed.problem) {
        problems.push(parsed.problem);
        return;
      }
      values[field.key] = parsed.value;
    });
    log.debug("Leaving AgentApprovalPolicy.validate(). " + problems.length);
    return { values: values, problems: problems };
  }

  /**
   * Saves a profile of this realm, replacing it whole.
   *
   * @param name - `default`, or a named profile
   * @param given - every field
   * @returns `ok` and the profile now in force, or `ok: false` with `errors`
   */
  save(name: unknown, given?: Record<string, any> | null): PolicyResult {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.save().");
    const wrong = PolicySelection.nameProblem(
      String(name || DEFAULT_PROFILE), NOUN + ' profile', true);
    if (wrong) {
      log.debug("Leaving AgentApprovalPolicy.save(). The name.");
      return this.refuse('STS-AGENT-0509', [wrong]);
    }
    const which = String(name || DEFAULT_PROFILE).trim().toLowerCase();
    const checked = this.validate(given);
    if (checked.problems.length) {
      log.debug("Leaving AgentApprovalPolicy.save(). The values.");
      return this.refuse('STS-AGENT-0510', checked.problems);
    }
    if (!this.directory) {
      log.debug("Leaving AgentApprovalPolicy.save(). No directory.");
      return this.refuse('STS-AGENT-0511', ['There is no embedded ' +
        'directory in this process, so there is nowhere to keep an ' +
        NOUN + '.']);
    }
    const attributes: Record<string, unknown> = {
      objectClass: ['top', 'stsAgentApprovalPolicy']
    };
    const description = String((given && given.description) || '')
      .slice(0, 1024);
    if (description) {
      attributes.description = description;
    }
    FIELDS.forEach(function (field) {
      const value = checked.values[field.key];
      attributes[field.attribute] = field.type === 'bool'
        ? (value ? 'TRUE' : 'FALSE') : String(value);
    });
    const written = this.directory.writeAgentApprovalPolicy(which,
      attributes) as boolean | { ok?: boolean; reason?: string;
                                 errors?: string[] };
    if (written && typeof written === 'object' && written.ok === false) {
      log.debug("Leaving AgentApprovalPolicy.save(). The description.");
      return this.refuse(written.reason === 'nul' ? 'STS-LDAP-0008'
        : 'STS-LDAP-0211', written.errors || []);
    }
    if (!written) {
      log.debug("Leaving AgentApprovalPolicy.save(). Not stored.");
      return this.refuse('STS-AGENT-0512', ['The directory would not ' +
        'store the profile: it is at its maximum number of entries.']);
    }
    log.debug("Leaving AgentApprovalPolicy.save(). Stored.");
    return { ok: true, profile: this.read(which) };
  }

  /**
   * Deletes a profile of this realm. `default` goes back to inheriting. The
   * agents that name a deleted one may have no standing approval until they
   * name another.
   *
   * @param name - the profile name
   * @returns `ok`, whether an entry was removed, and the profile now in force
   */
  reset(name: unknown): PolicyResult {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.reset().");
    const wrong = PolicySelection.nameProblem(
      String(name || DEFAULT_PROFILE), NOUN + ' profile', true);
    if (wrong) {
      log.debug("Leaving AgentApprovalPolicy.reset(). The name.");
      return this.refuse('STS-AGENT-0509', [wrong]);
    }
    const which = String(name || DEFAULT_PROFILE).trim().toLowerCase();
    const removed = !!this.directory &&
      !!this.directory.deleteAgentApprovalPolicy(which);
    log.debug("Leaving AgentApprovalPolicy.reset(). " + removed);
    return { ok: true, removed: removed, profile: this.read(which) };
  }

  /**
   * Says whether the policy is enforced; it is, in both modes.
   *
   * @returns true
   */
  enforced(): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovalPolicy.enforced().");
    log.debug("Leaving AgentApprovalPolicy.enforced().");
    return true;
  }
}

const slot = new InstanceSlot<AgentApprovalPolicy>(
  'common/agent_approval_policy',
  () => new AgentApprovalPolicy(AgentApprovalPolicy.defaultDeps()),
  null,
  log);

slot.buildNowUnlessDeferred();

/**
 * The agent approval policy (#3028), the eighth kind on Directory >
 * Policies. The exports forward to the instance the composition root
 * installs.
 *
 * @namespace
 */
export = {
  AgentApprovalPolicy: AgentApprovalPolicy,
  installInstance: (instance: AgentApprovalPolicy): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  DEFAULT_PROFILE: AgentApprovalPolicy.DEFAULT_PROFILE,
  DEFAULTS: AgentApprovalPolicy.DEFAULTS,
  FIELDS: AgentApprovalPolicy.FIELDS,
  SELECTORS: AgentApprovalPolicy.SELECTORS,
  REFERENCES: AgentApprovalPolicy.REFERENCES,
  SCHEMA: AgentApprovalPolicy.SCHEMA,
  SENTENCES: AgentApprovalPolicy.SENTENCES,
  setDirectory: slot.forward('setDirectory'),
  directoryInstalled: slot.forward('directoryInstalled'),
  read: slot.forward('read'),
  list: slot.forward('list'),
  holds: slot.forward('holds'),
  forAgent: slot.forward('forAgent'),
  validate: slot.forward('validate'),
  save: slot.forward('save'),
  reset: slot.forward('reset'),
  describe: slot.forward('describe'),
  enforced: slot.forward('enforced')
};
