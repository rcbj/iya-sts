// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_xacml_fields.ts
//
// ---------------------------------------------------------------------------
// WHAT THE FIELDS OF PROTOCOLS → XACML NAME (#3028): rows of the one table of
// searched fields (`web_agent_people.ts`), which draws them. Each says what a
// field is posted as, what is searched for, and what is put in the box.
//
// WHAT IS PUT IN THE BOX IS WHAT THE OPERATION, OR THE POLICY, COMPARES, which
// is not always a distinguished name: a decision is asked about a username, a
// client id or an agent's id, and a policy that names a group names its DN
// without capitals (`DelegationPolicy.normalizeDn()`). A choice that would
// never match is worse than none, so an attribute whose value no list has is
// not searched for. A person who is compared by their subject is asked for
// once more when they are chosen (`subjectPath()`): no list has it.
//
// A policy may name what is not in this realm, so every field here can be
// typed in.
//
// AND THE FIELDS OF OTHER PAGES THAT NAME SOMETHING, a setting or one of a
// form (`LIVE`): the same searches, run where the field stands and with no
// page drawn again (`AgentPeople.live()`).
//
// A static utility class, on `web_kit.ts`'s terms: no state, no log.
// ---------------------------------------------------------------------------

type Json = any;

interface Lookup {
  path: string;
  // The name, '' for one that has no other, null where nothing has the value,
  // undefined where that cannot be told.
  read(answer: Json): string | null | undefined;
}

// How many of a list are asked for to find the one with a name.
const NAMING_PER = 100;

const PARTIES = ['people', 'applications', 'agents'];

// The value of a policy's test, by what the attribute it is tested against
// holds.
const VALUES: Record<string, Json> = {
  subject: { kinds: PARTIES, by: 'handle' },
  person: { kinds: ['people'] },
  owner: { kinds: ['people', 'groups'], by: 'normal' },
  // Whoever answers for an agent or a delegation, by the entry, and an agent
  // by its id.
  party: { kinds: ['people', 'groups', 'applications', 'agents'],
           by: 'entry' },
  // A person by the subject their tokens have, an application by its name.
  subjectid: { kinds: ['people', 'applications'], by: 'subject' },
  group: { kind: 'groups', named: true },
  groupkey: { kind: 'groupkeys', named: true },
  role: { kind: 'roles' },
  application: { kind: 'applications' },
  host: { kind: 'hosts' },
  delegation: { kind: 'delegations' },
  device: { kind: 'devices' }
};

const SUBJECT = 'urn:oasis:names:tc:xacml:1.0:subject:';
const RESOURCE = 'urn:oasis:names:tc:xacml:1.0:resource:';
const OWN = 'urn:sts:xacml:';

// What each attribute a policy may test holds. The vocabulary is
// `xacml_templates.ts`'s and `xacml_request.js`'s; the short names are the
// directory's own.
const ATTRIBUTES: Record<string, string> = {
  [SUBJECT + 'subject-id']: 'subject',
  [RESOURCE + 'resource-id']: 'application',
  [OWN + 'role']: 'role',
  [OWN + 'role-from-token']: 'role',
  [OWN + 'required-role']: 'role',
  [OWN + 'required-all-role']: 'role',
  [OWN + 'authorizing-role']: 'role',
  [OWN + 'owner-required-role']: 'role',
  [OWN + 'exchange:source-required-role']: 'role',
  [OWN + 'exchange:target-required-role']: 'role',
  [OWN + 'exchange:subject-group']: 'groupkey',
  [OWN + 'exchange:actor-subject-group']: 'groupkey',
  [OWN + 'exchange:protected-group']: 'groupkey',
  [OWN + 'uma:requesting-party-group']: 'groupkey',
  [OWN + 'report-shared-group']: 'groupkey',
  [OWN + 'object-owner']: 'owner',
  [OWN + 'owner-identity']: 'owner',
  [OWN + 'client-id']: 'application',
  [OWN + 'exchange:source']: 'application',
  [OWN + 'fga:application']: 'application',
  [OWN + 'authzen:application']: 'application',
  [OWN + 'authzen:request-application']: 'application',
  [OWN + 'role-eligibility:application']: 'application',
  [OWN + 'role-eligibility:role-application']: 'application',
  [OWN + 'uma:owner']: 'subjectid',
  [OWN + 'agent:owner']: 'party',
  [OWN + 'agent:sponsor']: 'person',
  [OWN + 'agent:delegator']: 'party',
  [OWN + 'agent:principal']: 'party',
  [OWN + 'agent:audience']: 'application',
  [OWN + 'agent:host']: 'host',
  [OWN + 'agent:delegation']: 'delegation',
  [OWN + 'device-id']: 'device',
  memberof: 'group',
  manager: 'person',
  secretary: 'person'
};

// The parameters of the policy templates, by their names: a list is one box
// of values with a comma between them.
const PARAMETERS: Record<string, string> = {
  adminRoles: 'roles', readerRoles: 'roles',
  neverLockOut: 'applications', requirePhishingResistant: 'applications',
  requireHardwareProtected: 'applications', deviceExempt: 'applications',
  clients: 'applications', application: 'application', resource: 'application',
  owner: 'owner', deniedOperations: 'operations'
};

// The settings that name something, by their keys.
const SETTINGS: Record<string, string> = {
  'delegation.protectedGroups': 'sProtected',
  'delegation.actorRole': 'sActorRole',
  'xacml.accessPolicy': 'sAccess', 'xacml.issuancePolicy': 'sIssuance',
  'xacml.riskResponsePolicy': 'sRisk', 'xacml.signalResponsePolicy': 'sSignal',
  // The settings that name ONE directory group, by its name (#3524). The
  // console's three are the process's, and a realm's own groups are what
  // the search lists: a name typed is still taken.
  'roles.agentSupervisorGroup': 'sSupervisors',
  'roles.remotePepGroup': 'sRemotePeps',
  'roles.xacmlUserGroup': 'sXacmlUsers',
  'roles.authzenPepGroup': 'sAuthzenPeps',
  'roles.pivKeyRecoveryGroup': 'sPivRecovery',
  'admin.readGroup': 'sAdminRead', 'admin.writeGroup': 'sAdminWrite',
  'admin.securityGroup': 'sSecurityAdmin',
  // And the ones that name several.
  'selfService.defaultGroups': 'sDefaultGroups',
  'pki.sshGroupPrincipals': 'sSshPrincipals',
  // A list of roles, by their names.
  'selfService.defaultRoles': 'sDefaultRoles',
  // A person, by their username: the realm's own, named beside the box.
  'agents.accountablePerson': 'sAccountable',
  'agents.registrationSponsor': 'sSponsor',
  'oid4vci.offerUsername': 'sOfferUser'
};

// The settings of SETTINGS whose value is a list of group names, the ones
// whose value is a list of role names, and the ones that name a person.
// `tests/console_setting_searches.js` holds that every setting naming a
// group, a role, an application or a person is in SETTINGS or says why not.
const GROUP_LISTS = ['delegation.protectedGroups',
                     'selfService.defaultGroups', 'pki.sshGroupPrincipals'];
const ROLE_LISTS = ['selfService.defaultRoles'];
const PEOPLE = ['agents.accountablePerson', 'agents.registrationSponsor',
                'oid4vci.offerUsername'];

// The fields that are searched where they stand.
const LIVE: Record<string, Json> = {
  // Whose values the claims pages show.
  lUser: { name: 'user', kind: 'usernames', named: true },
  // Whom a RISC event is about, and the subject of an event sent on a stream.
  lAccount: { name: 'account_id', kind: 'usernames', named: true },
  lSubject: { name: 'subject', kinds: ['people'], by: 'event', named: true }
};
Object.keys(SETTINGS).forEach((key) => {
  LIVE[SETTINGS[key]] = GROUP_LISTS.indexOf(key) >= 0
    ? { name: key, kind: 'groupnames', list: true, max: 8192 }
    : ROLE_LISTS.indexOf(key) >= 0
    ? { name: key, kind: 'roles', list: true, max: 8192 }
    : PEOPLE.indexOf(key) >= 0
    ? { name: key, kind: 'usernames', named: true, max: 256 }
    : /Group$/.test(key) ? { name: key, kind: 'groupnames', max: 256 }
    : { name: key, kind: key === 'delegation.actorRole' ? 'roles'
      : 'policies' };
});

// THE LISTS OF PAIRS WHOSE KEY NAMES SOMETHING (#3524): each line's key box
// is searched for where it stands. A list of pairs opts in with a row here,
// naming what its key is. The token of line n is `<token>.entry.<n>.key`,
// and the box it fills is the setting's own `<key>.entry.<n>.key`
// (`web_setting_entries.ts`), so everything a line draws carries
// `.entry.<n>.` and is renamed with it when Add copies the blank line.
const ENTRY_KEYS: Record<string, Json> = {
  'oauth2.clientSecretAutoRotate': { token: 'eRotate', kind: 'applications' }
};
Object.keys(ENTRY_KEYS).forEach((key) => {
  LIVE[ENTRY_KEYS[key].token] = { name: '', entries: key,
                                  kind: ENTRY_KEYS[key].kind, max: 256 };
});

const FIELDS: Record<string, Json> = {
  // Whose AuthZEN scope or callbacks are set: a name or a DN.
  xCaller: { name: 'caller', kinds: ['people', 'applications'], named: true },
  xScope: { name: 'applications', kind: 'applications', many: true,
            max: 256 },
  // A remote PEP's own entry, and the application it is embedded in.
  xPepName: { name: 'name', kind: 'usernames', named: true },
  xMember: { name: 'pep', kind: 'usernames', named: true, max: 128 },
  xBound: { name: 'application', kind: 'applications' },
  // The decision tester's.
  xSubject: { name: 'subject', kinds: PARTIES, by: 'handle', named: true },
  xResource: { name: 'resource', kind: 'applications' },
  // A template's parameter, `<field>.<template>.<parameter>`.
  xOne: { name: '', kind: 'applications' },
  xOwner: Object.assign({ name: '', named: true }, VALUES.subjectid),
  xRoles: { name: '', kind: 'roles', list: true, max: 8192 },
  xApplications: { name: '', kind: 'applications', list: true, max: 8192 },
  xOperations: { name: '', kind: 'operations', list: true, max: 8192 }
};
Object.keys(VALUES).forEach(function (what) {
  const common = Object.assign({}, VALUES[what],
                               VALUES[what].kinds ? { named: true } : {});
  // `<field>.<path>`: the literal of a Match, and one in an expression.
  FIELDS['xMatch-' + what] = Object.assign({ name: 'value' }, common);
  FIELDS['xValue-' + what] = Object.assign({ name: 'lexical' }, common);
});
Object.assign(FIELDS, LIVE);
Object.keys(FIELDS).forEach((token) => {
  FIELDS[token].typed = true;
});

// The acts of the forms these fields are in: a refused one is drawn again as
// it was sent. One of each kind of form is on a page but for a template's and
// a node's, which the member here tells apart.
const ACTS: Record<string, string> = { 'set-scope': '', 'set-callbacks': '',
  'issue-pep-credential': '', 'set-pep-application': '',
  'add-pep-cluster-member': '', 'create-from-template': 'template',
  'edit-match': 'path', 'edit-value': 'path' };
// The member an editing form is told by: another of the same act has not
// what the draft is of.
const HAS: Record<string, string> = { 'edit-match': 'value',
                                      'edit-value': 'lexical' };

// Where a person, a group, an application and an agent are listed.
const LISTS: Record<string, Json> = {
  people: { path: 'users', id: 'key',
            name: (row: Json) => row.name || row.key },
  groups: { path: 'groups', id: 'cn', name: (row: Json) => row.cn },
  applications: { path: 'applications', id: 'identifier',
                  name: (row: Json) => row.name || row.identifier },
  agents: { path: 'agents', id: 'id', name: (row: Json) => row.displayName }
};

// What names the kinds of one list, where the kind is not the list's.
const LISTED: Record<string, string> = { groups: 'groups',
  groupkeys: 'groups', usernames: 'people' };

// What the role-based template compares a role with: the roles somebody holds
// in the realm, which the decision point answers (`xacml_pip.ts`), or an
// attribute the form names, whose values no list here has.
const ROLES_FROM = 'xroles';
const REALM_ROLES = 'realm';
const NO_VALUES = ',';

/**
 * The searched fields of Protocols → XACML.
 */
class XacmlFields {
  /** The rows, by the name a search is told apart by. */
  static readonly FIELDS = FIELDS;

  /**
   * Whether a page's forms can have one of these fields.
   *
   * @param page - the console path a form posts to
   * @returns true for the XACML pages
   */
  static isPage(page: string): boolean {
    return page === '/admin/xacml' || page.indexOf('/admin/xacml/') === 0;
  }

  /**
   * Whether a search is one of these fields'.
   *
   * @param token - the search's attribute
   * @returns true for one of them
   */
  static accepts(token: string): boolean {
    return Object.prototype.hasOwnProperty.call(FIELDS,
                                                String(token).split('.')[0]);
  }

  /**
   * Whether a search is one of a field that is searched where it stands.
   *
   * @param token - the search's attribute
   * @returns true for one of them
   */
  static isLive(token: string): boolean {
    return Object.prototype.hasOwnProperty.call(LIVE,
                                                String(token).split('.')[0]);
  }

  /**
   * The field of a value in a policy.
   *
   * @param place - `xMatch` or `xValue`
   * @param attributeId - the attribute the value is compared with
   * @param path - the node's path
   * @returns the search's attribute, or '' where the attribute does not hold
   *   something a list has
   */
  static ofAttribute(place: string, attributeId: unknown,
                     path: string): string {
    const id = String(attributeId || '')
      .replace(/^urn:sts:xacml:attribute:/, '');
    const key = id.indexOf(':') < 0 ? id.toLowerCase() : id;
    return Object.prototype.hasOwnProperty.call(ATTRIBUTES, key)
      ? place + '-' + ATTRIBUTES[key] + '.' + path : '';
  }

  /**
   * The field of a value inside an expression: what it is compared with is
   * the attribute named nearest to it, among the arguments of the function it
   * is in or, for a list of values, of the one around that.
   *
   * @param tree - the policy's rows (`GET /admin-api/xacml/editor`)
   * @param path - the value's path
   * @returns `token`, the search's attribute, and `attributeId`; both '' for
   *   a value that is compared with no one attribute, or with none of these
   */
  static ofExpression(tree: Json[], path: string): Json {
    const none = { token: '', attributeId: '' };
    let around = String(path);
    for (let up = 0; up < 2; up += 1) {
      const cut = around.lastIndexOf('.args.');
      if (cut < 0) {
        return none;
      }
      around = around.slice(0, cut);
      const near = (tree || []).filter((row: Json) =>
        String(row.path).indexOf(around + '.args.') === 0 && row.edit &&
        row.edit.node && row.edit.node.kind === 'designator');
      if (near.length) {
        const id = near[0].edit.node.attributeId;
        return near.length === 1 ? { attributeId: id,
          token: XacmlFields.ofAttribute('xValue', id, path) } : none;
      }
    }
    return none;
  }

  /**
   * The field of a template's parameter.
   *
   * @param template - the template's id
   * @param parameter - the parameter's name
   * @returns the search's attribute, or '' for one that names nothing here
   */
  static ofParameter(template: string, parameter: string): string {
    const what = Object.prototype.hasOwnProperty.call(PARAMETERS, parameter)
      ? PARAMETERS[parameter] : '';
    const token = { roles: 'xRoles', applications: 'xApplications',
                    operations: 'xOperations', application: 'xOne',
                    owner: 'xOwner' }[what];
    return token ? token + '.' + template + '.' + parameter : '';
  }

  /**
   * The name a template's parameter is posted under.
   *
   * @param token - the search's attribute
   * @returns the name
   */
  static parameterOf(token: string): string {
    return 'p_' + String(token).split('.').pop();
  }

  /**
   * Under what a page keeps the draft of the form a field is in: several
   * forms post one act, and each is of one template or one node.
   *
   * @param action - the form's act, '' for a filter
   * @param token - the search's attribute
   * @returns the key in `state.drafts`
   */
  static draftKey(action: string, token: string): string {
    const rest = String(token).split('.').slice(1);
    // The decision tester's `action` is what is asked about, and no act.
    if (token === 'xSubject' || token === 'xResource') {
      return '';
    }
    const by = ACTS[action];
    if (!by) {
      return action;
    }
    // Built in two steps: `action` followed by `:` is how an audit site
    // is read, and this key is not one.
    const tail = by === 'template' ? rest[0] : rest.join('.');
    return action + '.' + tail;
  }

  /**
   * The key of the draft of a form that was refused.
   *
   * @param action - the form's act
   * @param fields - the form's fields
   * @returns the key, or '' for a form that has none of these fields
   */
  static refusedKey(action: string, fields: Json): string {
    const own = (of: Json, name: string): boolean =>
      Object.prototype.hasOwnProperty.call(of || {}, name);
    if (!own(ACTS, action) || (HAS[action] && !own(fields, HAS[action]))) {
      return '';
    }
    const by = ACTS[action];
    if (!by) {
      return action;
    }
    const first = String(([] as unknown[]).concat((fields || {})[by])[0] ||
      '');
    return action + '.' + first;
  }

  /**
   * A search's rows for a field that is given something else than the entry's
   * name: what a decision, or a policy, compares.
   *
   * @param token - the search's attribute
   * @param which - what was searched for, of the field's kinds
   * @param answer - the list operation's JSON, or null when it failed
   * @returns the rows, or null for a field that takes them as they are
   */
  static rows(token: string, which: string, answer: Json): Json[] | null {
    const by = XacmlFields.accepts(token)
      ? FIELDS[String(token).split('.')[0]].by : '';
    if (!by || !answer) {
      return null;
    }
    const list = LISTS[which];
    const kind: Record<string, string> = { people: 'person',
      groups: 'group', applications: 'application', agents: 'agent' };
    return (answer[list.path] || []).map((row: Json) => ({ kind: kind[which],
      // Somebody with no entry has no subject to be compared by.
      value: by === 'normal' ? XacmlFields.normal(row.dn)
        : by === 'entry' && which !== 'agents' ? String(row.dn || '')
          : which === 'people' && by !== 'handle' && !row.dn ? ''
            : String(row[list.id] || ''),
      label: String(list.name(row) || '') }));
  }

  /**
   * What is asked for the name beside a field of these.
   *
   * @param token - the search's attribute
   * @param value - what the box holds
   * @returns the questions, or null for a field that is named by its kind's
   *   own id, or not here
   */
  static namesOf(token: string, value: string): Lookup[] | null {
    const field = XacmlFields.accepts(token)
      ? FIELDS[String(token).split('.')[0]] : null;
    if (!field || !field.named) {
      return null;
    }
    const subject = field.by === 'event' ? XacmlFields.subjectOf(value)
      : value;
    return (field.by === 'event' || field.by === 'subject') &&
      /^urn:uuid:/i.test(subject)
      ? [{ path: XacmlFields.personPath(subject),
           read: (answer: Json): string | null | undefined =>
             !answer ? undefined : !answer.known ? null
               : XacmlFields.personName(answer) }]
      : XacmlFields.lookups(subject, field.kinds || [LISTED[field.kind]]);
  }

  /**
   * The setting's field, for one that names something.
   *
   * @param key - the setting
   * @returns the search's attribute, or ''
   */
  static ofSetting(key: string): string {
    return Object.prototype.hasOwnProperty.call(SETTINGS, key)
      ? SETTINGS[key] : '';
  }

  /**
   * The search of a line's key, for a list of pairs whose key names
   * something.
   *
   * @param key - the setting
   * @param n - the line's number, from 1
   * @returns the search's attribute, or '' for a setting that has none
   */
  static ofEntryKey(key: string, n: number): string {
    return Object.prototype.hasOwnProperty.call(ENTRY_KEYS, key)
      ? ENTRY_KEYS[key].token + '.entry.' + String(n) + '.key' : '';
  }

  /**
   * The name of the box a line's key search fills.
   *
   * @param token - the search's attribute
   * @returns `<key>.entry.<n>.key`, or '' for a token of no list of pairs
   */
  static entryNameOf(token: string): string {
    const at = String(token).indexOf('.');
    const field = XacmlFields.isLive(token)
      ? LIVE[String(token).split('.')[0]] : null;
    return field && field.entries && at > 0
      ? field.entries + String(token).slice(at) : '';
  }

  // One person: the answer has their subject, which no list has.
  private static personPath(who: string): string {
    return '/admin-api/users?' + new URLSearchParams({ user: who }).toString();
  }

  private static personName(answer: Json): string {
    // Asked for by their subject, `user` says the subject again.
    const entry = (answer.ldap || {}).entry || {};
    return String(((entry.attributes || {}).uid || [])[0] || '');
  }

  /**
   * Whom an event's subject names.
   *
   * @param text - the subject identifier, as JSON
   * @returns the `sub`, or '' for a text that is no such thing
   */
  static subjectOf(text: string): string {
    let read: Json = null;
    try {
      read = JSON.parse(text);
    } catch {
      // Typed, and not finished yet: it names nobody.
      read = null;
    }
    return read && typeof read.sub === 'string' ? read.sub : '';
  }

  /**
   * What has to be asked before a choice can be put in its field.
   *
   * @param asked - `WebAnswers.fieldSearchOf()`'s answer
   * @returns the path of the one person, or '' where what was chosen is it
   */
  static subjectPath(asked: Json): string {
    const token = String(asked.attribute || '');
    const by = XacmlFields.accepts(token)
      ? FIELDS[token.split('.')[0]].by : '';
    return asked.add && asked.which === 'people' &&
      (by === 'subject' || by === 'event')
      ? XacmlFields.personPath(asked.add) : '';
  }

  /**
   * What a chosen person is in a field that takes a subject.
   *
   * @param token - the search's attribute
   * @param answer - the person's own answer, or null when it failed
   * @param issuer - who issues the subject, for an event's
   * @returns the value, or '' where the answer has no subject
   */
  static subjectValue(token: string, answer: Json, issuer: string): string {
    const sub = String((answer && answer.subject) || '');
    return !sub || FIELDS[String(token).split('.')[0]].by !== 'event' ? sub
      : JSON.stringify({ format: 'iss_sub', iss: issuer, sub: sub });
  }

  /**
   * The first name there is.
   *
   * @param lookups - `namesOf()`'s
   * @param ask - asks one path, and gives its JSON or null when it failed
   * @returns the name, '' for one that has no other; null where nothing has
   *   the value; undefined where that cannot be told
   */
  static async firstName(lookups: Lookup[],
                         ask: (path: string) => Promise<Json>):
    Promise<string | null | undefined> {
    let told: null | undefined = null;
    for (const one of lookups) {
      const name = one.read(await ask(one.path));
      if (typeof name === 'string') {
        return name;
      }
      told = name === undefined ? undefined : told;
    }
    return told;
  }

  /**
   * A distinguished name as a policy compares it.
   *
   * @param dn - the name
   * @returns it without capitals and without the space around a comma
   */
  static normal(dn: unknown): string {
    return String(dn || '').trim().split(',')
      .map((part) => part.trim().toLowerCase()).join(',');
  }

  /**
   * What is asked for the name of a person, a group, an application or an
   * agent that a box names, one after the other until one has it.
   *
   * @param value - what the box holds, by its entry or by its own name
   * @param kinds - what the field takes
   * @returns the questions
   */
  static lookups(value: string, kinds: string[]): Lookup[] {
    const dn = XacmlFields.normal(value);
    const byEntry = /^[a-z][a-z0-9-]*=[^,]*,/.test(dn);
    const place = !byEntry ? '' : /,ou=groups,/.test(dn) ? 'groups'
      : /,ou=applications,/.test(dn) ? 'applications' : 'people';
    // An entry is asked for by the value its name begins with.
    const asked = byEntry ? value.slice(value.indexOf('=') + 1)
      .split(/(?<!\\),/)[0].replace(/\\(.)/g, '$1').trim() : value;
    return kinds.filter((kind) => byEntry ? kind === place
      : kind === 'agents' ? /^urn:uuid:/i.test(value)
        : !/^urn:uuid:/i.test(value)).map((kind) => {
      const list = LISTS[kind];
      return { path: '/admin-api/' + list.path + '?' + new URLSearchParams({
        q: asked, per: String(NAMING_PER) }).toString(),
      read: (answer: Json): string | null | undefined => {
        if (!answer || !Array.isArray(answer[list.path])) {
          return undefined;
        }
        const row = answer[list.path].find((one: Json) => byEntry
          ? XacmlFields.normal(one.dn) === dn
          : String(one[list.id]).toLowerCase() === value.toLowerCase());
        const name = row ? String(list.name(row) || '') : '';
        return row ? (name === value ? '' : name)
          : Number(answer.pages) > 1 ? undefined : null;
      } };
    });
  }

  /**
   * A list of values in one box, as its parts.
   *
   * @param text - what the box holds
   * @returns the values
   */
  static listed(text: unknown): string[] {
    return String(text || '').split(/[,\n]/).map((one) => one.trim())
      .filter(Boolean);
  }

  /**
   * What the role-based template's form holds, as its operation takes it. A
   * list somebody left empty is sent as a list of nothing: an empty answer is
   * the template's own default, which names roles nobody chose.
   *
   * @param fields - the form's fields, changed in place
   * @returns nothing
   */
  static foldRoles(fields: Json): void {
    const from = fields[ROLES_FROM];
    if (from === undefined) {
      return;
    }
    delete fields[ROLES_FROM];
    if (from === REALM_ROLES) {
      fields.p_roleAttribute = OWN + 'role';
    }
    ['p_adminRoles', 'p_readerRoles'].forEach((name) => {
      if (fields[name] !== undefined && !XacmlFields.listed(fields[name])
        .length) {
        fields[name] = NO_VALUES;
      }
    });
  }

  /**
   * Whether the role-based template's form compares with the realm's roles:
   * a new one does.
   *
   * @param draft - the form as it was sent, or null
   * @returns true where it does
   */
  static realmRoles(draft: Json): boolean {
    return !draft || draft.p_roleAttribute === undefined ||
      draft.p_roleAttribute === OWN + 'role';
  }
}

export = XacmlFields;
