// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_policy.ts
//
// ===========================================================================
// WHAT A REALM'S SELF-SERVICE SWITCHES ALLOW (#1395).
//
// A pure function of the fifteen booleans and the operation. It does no I/O
// of its own: the cartesian test calls decide() and admit() with the switches
// it built, and a handler reads the realm's stored values through switches()
// and hands those in. Turning the master on does not turn a child on. An
// operation the table does not name is denied.
//
// THE WRITE RULE IS THE OTHER HALF, and it is registered when this module
// loads. A SETTINGS row has no check the writer calls. checkStoredOverride
// does not run write rules, so a value already in the store survives a
// restart; privilegeProblem refuses that value again at registration and
// creates nobody. This module does not require ldap/ldap_server.js. That
// file registers its routes on require, and a load-time require from the
// sign-in step would drag them forward. Facts about a role come from
// require.cache when the roles module is already loaded, and a name this
// module cannot classify is refused.
// ===========================================================================

import helpers = require('./helpers');
import config = require('./config');

const { log } = helpers;

// Roles a public create must never grant, by the name common/roles.js stores.
const REFUSED_ROLE_NAMES: { [name: string]: boolean } = {
  ADMIN_READ: true,
  ADMIN_WRITE: true,
  SECURITY_ADMIN: true,
  ADMIN_CONSOLE: true,
  REPORT_ADMIN: true,
  SSF_MANAGE: true,
  REMOTE_PEPS: true,
  XACML_USER: true,
  AUTHZEN_PEPS: true,
  PIV_KEY_RECOVERY: true,
  AGENT_SUPERVISOR: true,
  OWNER_READ: true,
  OWNER_WRITE: true
};

// Computed membership. Not a grant a create can write.
const NOT_ASSIGNABLE: { [name: string]: boolean } = {
  EVERYBODY: true,
  ALL_AUTHENTICATED_USERS: true,
  ALL_UNAUTHENTICATED_USERS: true,
  ALL_APPLICATIONS: true,
  ALL_AUTHENTICATED_APPLICATIONS: true,
  ALL_UNAUTHENTICATED_APPLICATIONS: true
};

// Named only when an administrator configured them. Never implied.
const ALLOWED_ROLE_NAMES: { [name: string]: boolean } = {
  REPORT_USE: true,
  SSF_READ: true,
  DEVICE_COMPLIANCE: true
};

const REFUSED_PERMISSIONS: { [name: string]: boolean } = {
  'admin:read': true,
  'admin:write': true,
  'admin:security': true,
  'admin:console': true,
  'report:admin': true,
  'ssf.manage': true,
  'owner:read': true,
  'owner:write': true,
  'xacml:pep': true,
  'xacml:pep-audit': true
};

// Seed names, so renaming the live setting does not leave the old name open.
const SEED_GROUPS = [
  'admin-read', 'admin-write', 'security-admin',
  'report-admins', 'ssf-manage',
  'remote-peps', 'xacml-users', 'authzen-peps', 'piv-key-recovery'
];

const GROUP_SETTING_KEYS = [
  'admin.readGroup', 'admin.writeGroup', 'admin.securityGroup',
  'roles.remotePepGroup', 'roles.xacmlUserGroup',
  'roles.authzenPepGroup', 'roles.pivKeyRecoveryGroup',
  'roles.agentSupervisorGroup'
];

// Body field names and attributes a registration body cannot carry.
const HARD_ATTRIBUTES: { [name: string]: boolean } = {
  roles: true,
  groups: true,
  admin: true,
  roster: true,
  memberof: true,
  userpassword: true,
  objectclass: true,
  entryuuid: true,
  federationlink: true,
  pwdaccountlockedtime: true
};

// THE ATTRIBUTES A PERSON ASSERTS ABOUT THEMSELVES (#1395's review), lower
// case to the catalogue's spelling. A registration body may set these, and
// requiredAttributes may name them. Everything else in the catalogue is a
// claim source somebody else vouches for: employeeType, employeeNumber,
// title, departmentNumber, o, ou, employeeStatus, uid. A relying party
// authorizes on those, so a person setting their own is a privilege.
const SELF_ASSERTED: { [lower: string]: string } = {
  givenname: 'givenName',
  sn: 'sn',
  cn: 'cn',
  displayname: 'displayName',
  middlename: 'middleName',
  mail: 'mail',
  telephonenumber: 'telephoneNumber',
  mobile: 'mobile',
  preferredlanguage: 'preferredLanguage',
  timezone: 'timeZone',
  street: 'street',
  l: 'l',
  st: 'st',
  postalcode: 'postalCode',
  c: 'c',
  postaladdress: 'postalAddress'
};

// Self-asserted at registration, and never changed by a profile write.
const NOT_SELF_EDITED: { [lower: string]: boolean } = {
  mail: true
};

// Names nobody may register, compared by usernameSkeleton(): the console's
// and the KDC's principals, the mailboxes RFC 2142 reserves, and the
// accounts a service ships with. A person registering one of these is
// either a mistake or an impersonation, and neither is worth allowing.
// The statuses of a registration nobody has activated: what the quota
// counts. persistence/directory_codec.js's UNACTIVATED_STATUSES is the same
// list (the codec cannot require this module); tests/registration_fold_
// windowed.js holds them equal.
const UNACTIVATED_STATUSES = ['pending', 'pending-verification',
                              'pending-approval', 'inactive'];

const RESERVED_USERNAMES = [
  'admin', 'administrator', 'root', 'superuser', 'sysadmin', 'system',
  'krbtgt', 'kadmin', 'changepw', 'host', 'ldap', 'kerberos',
  'sts', 'sts-admin', 'security', 'support', 'help', 'info',
  'postmaster', 'hostmaster', 'webmaster', 'abuse', 'noc', 'mailer-daemon',
  'noreply', 'no-reply', 'nobody', 'anonymous', 'guest', 'operator',
  'owner', 'service', 'daemon', 'everybody', 'everyone', 'staff', 'test'
];

// A skeleton that begins with one of these is reserved too: admin2,
// administrators, krbtgt-acme.
const RESERVED_PREFIXES = ['admin', 'krbtgt', 'kadmin', 'sysadmin',
  'superuser'];

// ASCII characters read as the letter they pass for.
const LOOKALIKE: { [c: string]: string } = {
  '0': 'o', '1': 'l', 'i': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't',
  '8': 'b', '9': 'g', '$': 's'
};

const REGISTRATION_OPERATIONS: { [name: string]: boolean } = {
  registerNative: true,
  registerSocialStart: true,
  registerSocialFinish: true
};

interface Switches {
  enabled: boolean;
  nativeRegistration: boolean;
  socialRegistration: boolean;
  identityLinking: boolean;
  profileManagement: boolean;
  authenticationManagement: boolean;
  emailVerificationRequired: boolean;
  administratorApprovalRequired: boolean;
  termsAcceptanceRequired: boolean;
  privacyConsentRequired: boolean;
  marketingConsent: boolean;
  botProtection: boolean;
  accountDeletion: boolean;
  sessionManagement: boolean;
  risk: boolean;
}

interface Decision {
  allowed: boolean;
  bot: 'required' | 'off';
  risk: 'required' | 'off';
  mustAccept: { terms: boolean; privacy: boolean };
  offersMarketing: boolean;
  initialStatus: string;
}

interface AdmitExtras {
  botPassed: boolean;
  verifierConfigured: boolean;
  riskPassed: boolean;
  riskEngineOn: boolean;
}

interface RoleFact {
  name: string;
  permissions: string[];
  groups: string[];
  assignable: boolean;
  known: boolean;
}

interface DirectoryFacts {
  liveGroups: string[];
  seedGroups: string[];
  roles: RoleFact[];
  creatable: string[] | null;
}

/**
 * What self-service allows, and which defaults a public create may store.
 *
 * Static on purpose: the cartesian test calls it with no directory and no
 * realm. The write rule registered at the bottom is the one side effect.
 */
class RegistrationPolicy {
  /**
   * Whether the operation is allowed. allowed is the switch product only.
   *
   * @param switches - the fifteen booleans
   * @param operation - the operation id, or existing:<id>
   * @returns whether the product allows it
   */
  static allowed(switches: Switches, operation: string): boolean {
    log.debug('Entering RegistrationPolicy.allowed().');
    const on = switches.enabled === true;
    let allowed = false;
    if (operation === 'discover' || operation.indexOf('existing:') === 0) {
      allowed = true;
    } else if (operation === 'registerNative') {
      allowed = on && switches.nativeRegistration === true;
    } else if (operation === 'registerSocialStart' ||
               operation === 'registerSocialFinish') {
      allowed = on && switches.socialRegistration === true;
    } else if (operation === 'completeEmailVerification' ||
               operation === 'withdrawMarketing' ||
               operation === 'export') {
      allowed = on;
    } else if (operation === 'acceptMarketing') {
      // The opt-in after registration (#1395, rcbj 2026-12-19): offered
      // only while the realm offers marketing consent at all; withdrawing
      // stays open after it is turned off.
      allowed = on && switches.marketingConsent === true;
    } else if (operation === 'linkStart' || operation === 'linkFinish' ||
               operation === 'unlink') {
      allowed = on && switches.identityLinking === true;
    } else if (operation === 'updateRegistrationProfile') {
      allowed = on && switches.profileManagement === true;
    } else if (operation === 'listMechanisms' ||
               operation === 'removeMechanism') {
      allowed = on && switches.authenticationManagement === true;
    } else if (operation === 'removeFederationMechanism') {
      allowed = on && switches.authenticationManagement === true &&
        switches.identityLinking === true;
    } else if (operation === 'requestDeletion') {
      allowed = on && switches.accountDeletion === true;
    } else if (operation === 'listSessions' ||
               operation === 'endSession') {
      allowed = on && switches.sessionManagement === true;
    }
    log.debug('Leaving RegistrationPolicy.allowed().');
    return allowed;
  }

  /**
   * The status a new person is stored with. Required gates win over active.
   *
   * @param switches - the fifteen booleans
   * @param mailVerified - whether the address is already proved
   * @param defaultAccountStatus - inactive or active
   * @returns the status value
   */
  static initialStatus(switches: Switches, mailVerified: boolean,
                       defaultAccountStatus: string): string {
    log.debug('Entering RegistrationPolicy.initialStatus().');
    const emailGate = switches.emailVerificationRequired === true &&
      mailVerified !== true;
    const approval = switches.administratorApprovalRequired === true;
    let status = defaultAccountStatus === 'active' ? 'active' : 'inactive';
    if (emailGate && approval) {
      status = 'pending';
    } else if (emailGate) {
      status = 'pending-verification';
    } else if (approval) {
      status = 'pending-approval';
    }
    log.debug('Leaving RegistrationPolicy.initialStatus().');
    return status;
  }

  /**
   * The decision for one operation. It takes no verifier and no risk result.
   *
   * @param switches - the fifteen booleans
   * @param operation - the operation id
   * @param defaultAccountStatus - inactive or active
   * @returns the decision; initialStatus is computed even when denied
   */
  static decide(switches: Switches, operation: string,
                defaultAccountStatus: string): Decision {
    log.debug('Entering RegistrationPolicy.decide().');
    const given = switches || ({} as Switches);
    const allowed = RegistrationPolicy.allowed(given, operation);
    const registration = REGISTRATION_OPERATIONS[operation] === true;
    const bot = registration && allowed && given.botProtection === true ?
      'required' : 'off';
    const risk = registration && allowed && given.risk === true ?
      'required' : 'off';
    const decision: Decision = {
      allowed: allowed,
      bot: bot,
      risk: risk,
      mustAccept: {
        terms: registration && given.termsAcceptanceRequired === true,
        privacy: registration && given.privacyConsentRequired === true
      },
      offersMarketing: given.marketingConsent === true,
      initialStatus: RegistrationPolicy.initialStatus(
        given, false, defaultAccountStatus)
    };
    log.debug('Leaving RegistrationPolicy.decide().');
    return decision;
  }

  /**
   * The decision plus whether this attempt is admitted.
   *
   * A required bot admits only when a verifier is configured and it passed.
   * A required risk admits only when the engine ran and passed. The shipped
   * verifier is empty, so verifierConfigured is false until a later phase
   * fills the hook.
   *
   * @param switches - the fifteen booleans
   * @param operation - the operation id
   * @param defaultAccountStatus - inactive or active
   * @param extras - the bot and risk facts the handler already has
   * @returns the decision and admitted
   */
  static admit(switches: Switches, operation: string,
               defaultAccountStatus: string,
               extras: AdmitExtras): Decision & { admitted: boolean } {
    log.debug('Entering RegistrationPolicy.admit().');
    const decision = RegistrationPolicy.decide(
      switches, operation, defaultAccountStatus);
    const given = extras || ({} as AdmitExtras);
    let admitted = decision.allowed;
    if (decision.bot === 'required' &&
        (given.verifierConfigured !== true || given.botPassed !== true)) {
      admitted = false;
    }
    if (decision.risk === 'required' &&
        (given.riskEngineOn !== true || given.riskPassed !== true)) {
      admitted = false;
    }
    log.debug('Leaving RegistrationPolicy.admit().');
    return {
      allowed: decision.allowed,
      bot: decision.bot,
      risk: decision.risk,
      mustAccept: decision.mustAccept,
      offersMarketing: decision.offersMarketing,
      initialStatus: decision.initialStatus,
      admitted: admitted
    };
  }

  /**
   * Whether a stored registration status blocks authentication.
   *
   * Absent and active do not. Every other value does, including one this
   * service does not know, so a typo cannot become a sign-in.
   *
   * @param value - the attribute's first value, or absent
   * @returns true when authentication is blocked
   */
  static statusBlocks(value: string | undefined | null): boolean {
    log.debug('Entering RegistrationPolicy.statusBlocks().');
    if (value === undefined || value === null || value === '' ||
        value === 'active') {
      log.debug('Leaving RegistrationPolicy.statusBlocks(). Open.');
      return false;
    }
    log.debug('Leaving RegistrationPolicy.statusBlocks(). Blocked.');
    return true;
  }

  /** The statuses the quota counts; see UNACTIVATED_STATUSES above. */
  static readonly UNACTIVATED_STATUSES = UNACTIVATED_STATUSES;

  /**
   * Whether a status is a registration nobody has activated: the statuses
   * the quota counts (`selfService.maxPendingRegistrations`). The same four
   * the directory codec keys `registrationpending` for.
   *
   * @param status - a registration status
   * @returns whether it counts
   */
  static unactivated(status: string): boolean {
    log.debug('Entering RegistrationPolicy.unactivated().');
    const counted = UNACTIVATED_STATUSES.indexOf(String(status || '')) >= 0;
    log.debug('Leaving RegistrationPolicy.unactivated(). ' + counted);
    return counted;
  }

  /**
   * Fields the bot hook publishes. The hook is empty, so this is {}.
   *
   * @returns an empty object
   */
  static publicFields(): { [key: string]: string } {
    log.debug('Entering RegistrationPolicy.publicFields().');
    log.debug('Leaving RegistrationPolicy.publicFields().');
    return {};
  }

  /**
   * Whether a bot verifier is configured. The shipped hook is empty.
   *
   * @returns false
   */
  static verifierConfigured(): boolean {
    log.debug('Entering RegistrationPolicy.verifierConfigured().');
    log.debug('Leaving RegistrationPolicy.verifierConfigured().');
    return false;
  }

  /**
   * One boolean setting, read as itself. A missing value is the default.
   *
   * @param key - the setting key
   * @returns true only when the stored value is true
   */
  static flag(key: string): boolean {
    log.debug('Entering RegistrationPolicy.flag().');
    const on = config.value(key) === true;
    log.debug('Leaving RegistrationPolicy.flag().');
    return on;
  }

  /**
   * The fifteen switches of the ambient realm.
   *
   * @returns the switches decide() takes
   */
  static switches(): Switches {
    log.debug('Entering RegistrationPolicy.switches().');
    const switches = {
      enabled: RegistrationPolicy.flag('selfService.enabled'),
      nativeRegistration: RegistrationPolicy.flag(
        'selfService.nativeRegistration'),
      socialRegistration: RegistrationPolicy.flag(
        'selfService.socialRegistration'),
      identityLinking: RegistrationPolicy.flag(
        'selfService.identityLinking'),
      profileManagement: RegistrationPolicy.flag(
        'selfService.profileManagement'),
      authenticationManagement: RegistrationPolicy.flag(
        'selfService.authenticationManagement'),
      emailVerificationRequired: RegistrationPolicy.flag(
        'selfService.emailVerificationRequired'),
      administratorApprovalRequired: RegistrationPolicy.flag(
        'selfService.administratorApprovalRequired'),
      termsAcceptanceRequired: RegistrationPolicy.flag(
        'selfService.termsAcceptanceRequired'),
      privacyConsentRequired: RegistrationPolicy.flag(
        'selfService.privacyConsentRequired'),
      marketingConsent: RegistrationPolicy.flag(
        'selfService.marketingConsent'),
      botProtection: RegistrationPolicy.flag('selfService.botProtection'),
      accountDeletion: RegistrationPolicy.flag(
        'selfService.accountDeletion'),
      sessionManagement: RegistrationPolicy.flag(
        'selfService.sessionManagement'),
      risk: RegistrationPolicy.flag('selfService.risk')
    };
    log.debug('Leaving RegistrationPolicy.switches().');
    return switches;
  }

  /**
   * The configured default status. Anything other than active is inactive.
   *
   * @returns inactive or active
   */
  static accountStatus(): string {
    log.debug('Entering RegistrationPolicy.accountStatus().');
    const value = config.value('selfService.defaultAccountStatus');
    const status = value === 'active' ? 'active' : 'inactive';
    log.debug('Leaving RegistrationPolicy.accountStatus().');
    return status;
  }

  /**
   * An integer setting. 0 is kept. A value that is not a number reads as 0.
   *
   * @param key - the setting key
   * @returns the number
   */
  static integer(key: string): number {
    log.debug('Entering RegistrationPolicy.integer().');
    const value = config.value(key);
    const n = typeof value === 'number' ? value : Number(value);
    const kept = Number.isFinite(n) ? n : 0;
    log.debug('Leaving RegistrationPolicy.integer().');
    return kept;
  }

  /**
   * A csv setting as a list of strings.
   *
   * @param key - the setting key
   * @returns the list, or empty when the value is not a list
   */
  static list(key: string): string[] {
    log.debug('Entering RegistrationPolicy.list().');
    const value = config.value(key);
    const out = Array.isArray(value) ? value.map(function (one) {
      return String(one);
    }) : [];
    log.debug('Leaving RegistrationPolicy.list().');
    return out;
  }

  /**
   * A string setting. Null reads as empty.
   *
   * @param key - the setting key
   * @returns the text
   */
  static text(key: string): string {
    log.debug('Entering RegistrationPolicy.text().');
    const value = config.value(key);
    const text = value == null ? '' : String(value);
    log.debug('Leaving RegistrationPolicy.text().');
    return text;
  }

  /**
   * The roles module if this process has already loaded it, else null.
   *
   * Never a require: roles.js pulls the generated domain classes, and this
   * function is also called from a setting write before that tree is up.
   *
   * @returns the roles exports, or null
   */
  static cachedRoles(): any {
    log.debug('Entering RegistrationPolicy.cachedRoles().');
    let id = '';
    try {
      id = require.resolve('./roles');
    } catch (e) {
      log.debug('Caught in RegistrationPolicy.cachedRoles(): ' +
        ((e && e.message) || e));
      log.debug('Leaving RegistrationPolicy.cachedRoles(). Unresolvable.');
      return null;
    }
    const cached = require.cache[id];
    log.debug('Leaving RegistrationPolicy.cachedRoles(). ' +
      (cached ? 'Loaded.' : 'Not loaded.'));
    return cached && cached.exports ? cached.exports : null;
  }

  /**
   * Person attributes self-registration may require, lower case.
   *
   * Null when the catalogue cannot be loaded. The list is SELF_ASSERTED
   * (below) intersected with the catalogue, never the whole catalogue:
   * employeeType, employeeNumber, title, departmentNumber, o, ou and the
   * rest are claim sources a relying party authorizes on, and uid names
   * the entry (#1395's review).
   *
   * @returns the names, or null
   */
  static creatableNames(): string[] | null {
    log.debug('Entering RegistrationPolicy.creatableNames().');
    let fields: any[] = [];
    try {
      const claims = require('../oid4vc/vc_claims');
      fields = claims && claims.PERSON_FIELDS ? claims.PERSON_FIELDS : [];
    } catch (e) {
      // Fail closed. A required-attribute write does not land, and a body
      // field this function cannot classify is refused by the handler.
      log.debug('Caught in RegistrationPolicy.creatableNames(): ' +
        ((e && e.message) || e));
      log.debug('Leaving RegistrationPolicy.creatableNames(). No catalogue.');
      return null;
    }
    const out: string[] = [];
    fields.forEach(function (row) {
      const name = String(row && row.ldap || '').trim().toLowerCase();
      if (!name || HARD_ATTRIBUTES[name] || name.indexOf('sts') === 0 ||
          !SELF_ASSERTED[name] || out.indexOf(name) >= 0) {
        return;
      }
      out.push(name);
    });
    log.debug('Leaving RegistrationPolicy.creatableNames().');
    return out;
  }

  /**
   * The attributes a signed-in person may change on their own profile:
   * creatableNames() without mail. An address changes through the
   * portal's verified address change, never by a profile write.
   *
   * @returns the names, lower case, or null when the catalogue is missing
   */
  static selfEditableNames(): string[] | null {
    log.debug('Entering RegistrationPolicy.selfEditableNames().');
    const creatable = RegistrationPolicy.creatableNames();
    if (!creatable) {
      log.debug('Leaving RegistrationPolicy.selfEditableNames(). None.');
      return null;
    }
    const out = creatable.filter(function (name) {
      return NOT_SELF_EDITED[name] !== true;
    });
    log.debug('Leaving RegistrationPolicy.selfEditableNames().');
    return out;
  }

  /**
   * The spelling the directory's catalogue gives a self-asserted
   * attribute, so a body's MAIL, Mail and mail are one key.
   *
   * @param name - any spelling
   * @returns the canonical spelling, or empty when it is not one
   */
  static canonicalName(name: string): string {
    log.debug('Entering RegistrationPolicy.canonicalName().');
    const lower = String(name == null ? '' : name).trim().toLowerCase();
    const found = SELF_ASSERTED[lower] || '';
    log.debug('Leaving RegistrationPolicy.canonicalName().');
    return found;
  }

  /**
   * The folded form a username is compared in against the PEOPLE already in
   * the realm, and claimed in across nodes: lower case and the separators
   * `.`, `-` and `_` gone, nothing else (rcbj's decision on #1395's third
   * round). `Al.ice` is `alice`; `bill` and `bili`, `arnold` and `amold`
   * are different names. The aggressive folding is for the reserved list
   * only (usernameSkeleton()).
   *
   * @param name - the username
   * @returns the folded name
   */
  static usernameFold(name: string): string {
    log.debug('Entering RegistrationPolicy.usernameFold().');
    const folded = String(name == null ? '' : name).trim().toLowerCase()
      .replace(/[._-]/g, '');
    log.debug('Leaving RegistrationPolicy.usernameFold().');
    return folded;
  }

  /**
   * The folded form of a username a reserved name is compared in: lower
   * case, the separators gone, and the ASCII digits that pass for letters
   * read as those letters, so adm1n, ADMIN and a.d.m.i.n fold together.
   *
   * @param name - the username
   * @returns the skeleton
   */
  static usernameSkeleton(name: string): string {
    log.debug('Entering RegistrationPolicy.usernameSkeleton().');
    const lower = String(name == null ? '' : name).toLowerCase()
      .replace(/[._-]/g, '');
    let out = '';
    for (let i = 0; i < lower.length; i++) {
      const c = lower.charAt(i);
      out += LOOKALIKE[c] || c;
    }
    out = out.replace(/rn/g, 'm').replace(/vv/g, 'w');
    log.debug('Leaving RegistrationPolicy.usernameSkeleton().');
    return out;
  }

  /**
   * Why a self-registered username is refused, or empty. Shape first:
   * ASCII letters, digits, dot, hyphen and underscore, a letter or digit
   * first, 2 to 64 characters, so a Cyrillic a, a zero-width space or an
   * address cannot pass for somebody else's name. Then a reserved name
   * (an administrator's, the KDC's, a mailbox's) or a lookalike of one,
   * and the realm's bootstrap administrator.
   *
   * @param name - the submitted username
   * @returns 'shape', 'reserved', or empty
   */
  static usernameProblem(name: string): string {
    log.debug('Entering RegistrationPolicy.usernameProblem().');
    const text = String(name == null ? '' : name);
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/.test(text)) {
      log.debug('Leaving RegistrationPolicy.usernameProblem(). Shape.');
      return 'shape';
    }
    const skeleton = RegistrationPolicy.usernameSkeleton(text);
    // DIGITS AT EITHER EDGE ARE NOT A DIFFERENT NAME (#1395's review, D7):
    // `0admin`, `root2`, `guest1` and `sts-admin2` are read as `admin`,
    // `root`, `guest` and `sts-admin`. The digits are dropped before the
    // lookalike folding, which would otherwise read a trailing 1 as an l.
    const core = RegistrationPolicy.usernameSkeleton(text.toLowerCase()
      .replace(/[._-]/g, '').replace(/^[0-9]+/, '').replace(/[0-9]+$/, ''));
    const forms = core && core !== skeleton ? [skeleton, core] : [skeleton];
    const bootstrap = RegistrationPolicy.usernameSkeleton(
      RegistrationPolicy.text('admin.bootstrapUsername'));
    const reserved = forms.some(function (form) {
      return RESERVED_USERNAMES.some(function (one) {
        return form === RegistrationPolicy.usernameSkeleton(one);
      }) || RESERVED_PREFIXES.some(function (one) {
        return form.indexOf(RegistrationPolicy.usernameSkeleton(one)) === 0;
      }) || (bootstrap !== '' && form === bootstrap);
    });
    log.debug('Leaving RegistrationPolicy.usernameProblem(). ' +
      (reserved ? 'Reserved.' : 'None.'));
    return reserved ? 'reserved' : '';
  }

  /**
   * The live group settings plus nothing else.
   *
   * @returns the current names, including empty ones dropped
   */
  static liveGroupNames(): string[] {
    log.debug('Entering RegistrationPolicy.liveGroupNames().');
    const out: string[] = [];
    GROUP_SETTING_KEYS.forEach(function (key) {
      const value = config.value(key);
      const text = value == null ? '' : String(value).trim();
      if (text) {
        out.push(text);
      }
    });
    log.debug('Leaving RegistrationPolicy.liveGroupNames().');
    return out;
  }

  /**
   * Groups of roles this process can already see are administrative.
   *
   * @returns group names; empty when the roles module is not loaded
   */
  static refusedRoleGroups(): string[] {
    log.debug('Entering RegistrationPolicy.refusedRoleGroups().');
    const roles = RegistrationPolicy.cachedRoles();
    const out: string[] = [];
    if (!roles) {
      log.debug('Leaving RegistrationPolicy.refusedRoleGroups(). None.');
      return out;
    }
    const native = roles.NATIVE_ROLES || [];
    native.forEach(function (row: any) {
      if (!row) {
        return;
      }
      const refused = REFUSED_ROLE_NAMES[row.name] === true ||
        NOT_ASSIGNABLE[row.name] === true ||
        (row.permission && REFUSED_PERMISSIONS[row.permission] === true);
      if (!refused) {
        return;
      }
      (row.seedGroups || []).forEach(function (group: string) {
        out.push(String(group));
      });
    });
    let configured: any[] = [];
    try {
      configured = typeof roles.all === 'function' ? roles.all() : [];
    } catch (e) {
      // The directory could not be asked. The seed names still apply, and
      // an unknown role is refused on its own.
      log.debug('Caught in RegistrationPolicy.refusedRoleGroups(): ' +
        ((e && e.message) || e));
      configured = [];
    }
    configured.forEach(function (row) {
      const permissions = row && row.permissions || [];
      let refused = REFUSED_ROLE_NAMES[row.name] === true ||
        NOT_ASSIGNABLE[row.name] === true;
      for (let i = 0; i < permissions.length; i++) {
        if (REFUSED_PERMISSIONS[permissions[i]] === true) {
          refused = true;
        }
      }
      if (!refused) {
        return;
      }
      (row.groups || []).forEach(function (group: string) {
        out.push(String(group));
      });
    });
    log.debug('Leaving RegistrationPolicy.refusedRoleGroups().');
    return out;
  }

  /**
   * One role as far as this process can classify it.
   *
   * known false means the permission could not be read. The caller refuses
   * that name rather than storing it.
   *
   * @param name - the role name, as stored
   * @returns the fact
   */
  static factForRole(name: string): RoleFact {
    log.debug('Entering RegistrationPolicy.factForRole().');
    const trimmed = String(name == null ? '' : name).trim();
    const unknown: RoleFact = {
      name: trimmed, permissions: [], groups: [],
      assignable: false, known: false
    };
    if (!trimmed) {
      log.debug('Leaving RegistrationPolicy.factForRole(). Empty.');
      return unknown;
    }
    if (NOT_ASSIGNABLE[trimmed] === true ||
        REFUSED_ROLE_NAMES[trimmed] === true) {
      log.debug('Leaving RegistrationPolicy.factForRole(). Refused.');
      return {
        name: trimmed, permissions: [], groups: [],
        assignable: false, known: true
      };
    }
    const roles = RegistrationPolicy.cachedRoles();
    const nativeRows = roles && roles.NATIVE_ROLES || [];
    const native = nativeRows.filter(function (row: any) {
      return row && row.name === trimmed;
    })[0];
    if (native) {
      const permissions = native.permissions ?
        native.permissions.slice() :
        (native.permission ? [String(native.permission)] : []);
      log.debug('Leaving RegistrationPolicy.factForRole(). Native.');
      return {
        name: trimmed,
        permissions: permissions,
        groups: (native.seedGroups || []).map(String),
        assignable: true,
        known: true
      };
    }
    if (roles && typeof roles.read === 'function') {
      let configured: any = null;
      try {
        configured = roles.read(trimmed);
      } catch (e) {
        log.debug('Caught in RegistrationPolicy.factForRole(): ' +
          ((e && e.message) || e));
        configured = null;
      }
      if (configured) {
        log.debug('Leaving RegistrationPolicy.factForRole(). Configured.');
        return {
          name: trimmed,
          permissions: (configured.permissions || []).map(String),
          groups: (configured.groups || []).map(String),
          assignable: true,
          known: true
        };
      }
    }
    if (ALLOWED_ROLE_NAMES[trimmed] === true) {
      log.debug('Leaving RegistrationPolicy.factForRole(). Allowed.');
      return {
        name: trimmed, permissions: [], groups: [],
        assignable: true, known: true
      };
    }
    log.debug('Leaving RegistrationPolicy.factForRole(). Unknown.');
    return unknown;
  }

  /**
   * Facts for a setting write: live groups, seed groups, and each role.
   *
   * @param roleNames - the roles being judged
   * @returns the facts refusedDefaults reads
   */
  static factsFor(roleNames: string[]): DirectoryFacts {
    log.debug('Entering RegistrationPolicy.factsFor().');
    const roles = (roleNames || []).map(function (name) {
      return RegistrationPolicy.factForRole(String(name));
    });
    const seeds = SEED_GROUPS.slice();
    RegistrationPolicy.refusedRoleGroups().forEach(function (group) {
      seeds.push(group);
    });
    const facts: DirectoryFacts = {
      liveGroups: RegistrationPolicy.liveGroupNames(),
      seedGroups: seeds,
      roles: roles,
      creatable: null
    };
    log.debug('Leaving RegistrationPolicy.factsFor().');
    return facts;
  }

  /**
   * The fact the caller supplied for a role, or null.
   *
   * @param name - the role name
   * @param facts - the caller's facts
   * @returns the fact, or null
   */
  static factNamed(name: string, facts: DirectoryFacts): RoleFact | null {
    log.debug('Entering RegistrationPolicy.factNamed().');
    const found = (facts && facts.roles || []).filter(function (one) {
      return one && one.name === name;
    })[0] || null;
    log.debug('Leaving RegistrationPolicy.factNamed().');
    return found;
  }

  /**
   * Why a role may not be a default, or empty when it may.
   *
   * An unknown role is refused. A permission this process cannot see is
   * not treated as safe.
   *
   * @param name - the role name
   * @param facts - the caller's facts
   * @returns the name, or empty
   */
  static roleProblem(name: string, facts: DirectoryFacts): string {
    log.debug('Entering RegistrationPolicy.roleProblem().');
    const trimmed = String(name == null ? '' : name).trim();
    if (!trimmed) {
      log.debug('Leaving RegistrationPolicy.roleProblem(). Empty.');
      return '';
    }
    if (NOT_ASSIGNABLE[trimmed] === true ||
        REFUSED_ROLE_NAMES[trimmed] === true) {
      log.debug('Leaving RegistrationPolicy.roleProblem(). By name.');
      return trimmed;
    }
    const fact = RegistrationPolicy.factNamed(trimmed, facts);
    if (fact && fact.known === true) {
      if (fact.assignable !== true) {
        log.debug('Leaving RegistrationPolicy.roleProblem(). Not assignable.');
        return trimmed;
      }
      const permissions = fact.permissions || [];
      for (let i = 0; i < permissions.length; i++) {
        if (REFUSED_PERMISSIONS[permissions[i]] === true) {
          log.debug('Leaving RegistrationPolicy.roleProblem(). Permission.');
          return trimmed;
        }
      }
      log.debug('Leaving RegistrationPolicy.roleProblem(). Allowed.');
      return '';
    }
    if (ALLOWED_ROLE_NAMES[trimmed] === true) {
      log.debug('Leaving RegistrationPolicy.roleProblem(). Known allowed.');
      return '';
    }
    log.debug('Leaving RegistrationPolicy.roleProblem(). Unknown.');
    return trimmed;
  }

  /**
   * Why a group may not be a default, or empty when it may.
   *
   * Compared without case. A group that is not on the refused lists is
   * allowed: a group grants nothing by being a group.
   *
   * @param name - the group name
   * @param facts - the caller's facts
   * @returns the name, or empty
   */
  static groupProblem(name: string, facts: DirectoryFacts): string {
    log.debug('Entering RegistrationPolicy.groupProblem().');
    const trimmed = String(name == null ? '' : name).trim();
    if (!trimmed) {
      log.debug('Leaving RegistrationPolicy.groupProblem(). Empty.');
      return '';
    }
    const lower = trimmed.toLowerCase();
    const lists = (facts && facts.liveGroups || []).concat(
      facts && facts.seedGroups || []);
    for (let i = 0; i < lists.length; i++) {
      if (String(lists[i] || '').trim().toLowerCase() === lower) {
        log.debug('Leaving RegistrationPolicy.groupProblem(). Listed.');
        return trimmed;
      }
    }
    const roles = facts && facts.roles || [];
    for (let r = 0; r < roles.length; r++) {
      if (!RegistrationPolicy.roleProblem(roles[r].name, facts)) {
        continue;
      }
      const groups = roles[r].groups || [];
      for (let g = 0; g < groups.length; g++) {
        if (String(groups[g] || '').trim().toLowerCase() === lower) {
          log.debug('Leaving RegistrationPolicy.groupProblem(). A role.');
          return trimmed;
        }
      }
    }
    log.debug('Leaving RegistrationPolicy.groupProblem(). Allowed.');
    return '';
  }

  /**
   * Why a body attribute cannot be set, or empty when it can.
   *
   * A missing catalogue fails closed: an unclassified name is refused.
   *
   * @param name - the attribute or body field
   * @param facts - creatable is the allowlist, or null
   * @returns the name, or empty
   */
  static attributeProblem(name: string, facts: DirectoryFacts): string {
    log.debug('Entering RegistrationPolicy.attributeProblem().');
    const trimmed = String(name == null ? '' : name).trim();
    if (!trimmed) {
      log.debug('Leaving RegistrationPolicy.attributeProblem(). Empty.');
      return '';
    }
    const lower = trimmed.toLowerCase();
    if (HARD_ATTRIBUTES[lower] === true || lower.indexOf('sts') === 0) {
      log.debug('Leaving RegistrationPolicy.attributeProblem(). Forbidden.');
      return trimmed;
    }
    const creatable = facts ? facts.creatable : null;
    if (!Array.isArray(creatable)) {
      log.debug('Leaving RegistrationPolicy.attributeProblem(). No list.');
      return trimmed;
    }
    const allowed = creatable.some(function (one) {
      return String(one || '').trim().toLowerCase() === lower;
    });
    if (!allowed) {
      log.debug('Leaving RegistrationPolicy.attributeProblem(). Not listed.');
      return trimmed;
    }
    log.debug('Leaving RegistrationPolicy.attributeProblem(). Allowed.');
    return '';
  }

  /**
   * A body field or a stored default that would make an administrator.
   *
   * Attributes are STS-SREG-0010. Roles and groups are STS-SREG-0011, which
   * is what stops a value the write rule never saw.
   *
   * @param input - roles, groups, attributes, and the facts the caller gathered
   * @returns ok, or the code and the name
   */
  static privilegeProblem(input: {
    roles: string[];
    groups: string[];
    attributes: string[];
    facts: DirectoryFacts;
  }): { ok: true } | { ok: false; code: string; which: string } {
    log.debug('Entering RegistrationPolicy.privilegeProblem().');
    const given = input || ({} as any);
    const facts = given.facts || {
      liveGroups: [], seedGroups: [], roles: [], creatable: null
    };
    const attributes = given.attributes || [];
    for (let i = 0; i < attributes.length; i++) {
      const which = RegistrationPolicy.attributeProblem(attributes[i], facts);
      if (which) {
        log.debug('Leaving RegistrationPolicy.privilegeProblem(). Attribute.');
        return { ok: false, code: 'STS-SREG-0010', which: which };
      }
    }
    const roles = given.roles || [];
    for (let r = 0; r < roles.length; r++) {
      const which = RegistrationPolicy.roleProblem(roles[r], facts);
      if (which) {
        log.debug('Leaving RegistrationPolicy.privilegeProblem(). Role.');
        return { ok: false, code: 'STS-SREG-0011', which: which };
      }
    }
    const groups = given.groups || [];
    for (let g = 0; g < groups.length; g++) {
      const which = RegistrationPolicy.groupProblem(groups[g], facts);
      if (which) {
        log.debug('Leaving RegistrationPolicy.privilegeProblem(). Group.');
        return { ok: false, code: 'STS-SREG-0011', which: which };
      }
    }
    log.debug('Leaving RegistrationPolicy.privilegeProblem(). None.');
    return { ok: true };
  }

  /**
   * A defaultRoles or defaultGroups value the setting write must refuse.
   *
   * @param value - the names and the facts gathered at save time
   * @returns ok, or STS-SREG-0012 and a sentence an administrator reads
   */
  static refusedDefaults(value: {
    roles: string[];
    groups: string[];
    facts: DirectoryFacts;
  }): { ok: true } | { ok: false; problem: string; code: 'STS-SREG-0012' } {
    log.debug('Entering RegistrationPolicy.refusedDefaults().');
    const given = value || ({} as any);
    const facts = given.facts || {
      liveGroups: [], seedGroups: [], roles: [], creatable: null
    };
    const roles = given.roles || [];
    for (let r = 0; r < roles.length; r++) {
      const which = RegistrationPolicy.roleProblem(roles[r], facts);
      if (which) {
        log.debug('Leaving RegistrationPolicy.refusedDefaults(). Role.');
        return {
          ok: false,
          problem: 'Self-registration cannot grant the role "' + which + '".',
          code: 'STS-SREG-0012'
        };
      }
    }
    const groups = given.groups || [];
    for (let g = 0; g < groups.length; g++) {
      const which = RegistrationPolicy.groupProblem(groups[g], facts);
      if (which) {
        log.debug('Leaving RegistrationPolicy.refusedDefaults(). Group.');
        return {
          ok: false,
          problem: 'Self-registration cannot put a person in the group "' +
            which + '".',
          code: 'STS-SREG-0012'
        };
      }
    }
    log.debug('Leaving RegistrationPolicy.refusedDefaults(). Accepted.');
    return { ok: true };
  }

  /**
   * WHY NATIVE SELF-REGISTRATION CANNOT RUN IN THIS REALM NOW, or null
   * (#1395, email-first; rcbj's decision on PR #2754's sixth round: a
   * realm with no mail provider has no business doing native
   * registration). Its first step mails a link, so it needs a transport
   * and a base to build the link on: `MailUses.verificationBlocked()`'s
   * two reasons, word for word. Social registration does not ask this.
   *
   * mail_uses is required here, when asked, and never at load: this
   * module is a leaf the settings table loads.
   *
   * @returns `{ problem, code }` with the mail module's code, or null
   */
  static nativeMailBlocked(): { problem: string; code: string } | null {
    log.debug('Entering RegistrationPolicy.nativeMailBlocked().');
    let blocked: any = null;
    try {
      blocked = require('./mail_uses').verificationBlocked();
    } catch (e) {
      // A mail module that cannot be asked cannot send the link either.
      log.debug('Caught in RegistrationPolicy.nativeMailBlocked(): ' +
        ((e && e.message) || e));
      blocked = { errors: ['the mail module could not be asked'] };
    }
    if (!blocked) {
      log.debug('Leaving RegistrationPolicy.nativeMailBlocked(). Ready.');
      return null;
    }
    const why = blocked.errors && blocked.errors[0] ?
      String(blocked.errors[0]) : 'no mail transport is configured';
    log.debug('Leaving RegistrationPolicy.nativeMailBlocked(). Blocked.');
    let code = '';
    try {
      code = String(require('./error_codes').codeOf(blocked) || '');
    } catch (e) {
      log.debug('Caught in RegistrationPolicy.nativeMailBlocked(): ' +
        ((e && e.message) || e));
    }
    return { problem: why, code: code || 'STS-MAIL-0001' };
  }

  /**
   * The write rule that keeps native registration off where it cannot
   * mail. A write that would leave the master and the native switch both
   * on is refused while `nativeMailBlocked()` answers; a write turning
   * either off, or one that leaves the other off, is not asked.
   *
   * @param key - selfService.enabled or selfService.nativeRegistration
   * @param parsed - the value being written
   * @param beside - the other switch as this write leaves it
   * @returns `{ problem, code: 'STS-SREG-0033' }`, or null
   */
  static nativeMailRule(key: string, parsed: unknown,
                        beside?: (other: string) => unknown):
      { problem: string; code: string } | null {
    log.debug('Entering RegistrationPolicy.nativeMailRule().');
    if (parsed !== true) {
      log.debug('Leaving RegistrationPolicy.nativeMailRule(). Not on.');
      return null;
    }
    const other = key === 'selfService.enabled' ?
      'selfService.nativeRegistration' : 'selfService.enabled';
    const otherOn = typeof beside === 'function' ? beside(other) === true :
      config.value(other) === true;
    if (!otherOn) {
      log.debug('Leaving RegistrationPolicy.nativeMailRule(). Other off.');
      return null;
    }
    const blocked = RegistrationPolicy.nativeMailInBatch(beside) ||
      RegistrationPolicy.nativeMailBlocked();
    if (!blocked) {
      log.debug('Leaving RegistrationPolicy.nativeMailRule(). Mail ready.');
      return null;
    }
    log.debug('Leaving RegistrationPolicy.nativeMailRule(). Refused.');
    return {
      problem: 'Native self-registration needs a mail provider in this ' +
        'realm, because its first step mails a link: ' + blocked.problem +
        ' Configure mail first, or leave native registration off. Social ' +
        'registration does not need mail.',
      code: 'STS-SREG-0033'
    };
  }

  /**
   * What the write batch itself says about mail (#1395, round seven): a
   * batch turning the transport off blocks native registration whatever
   * the realm holds now. Any other batch is judged by the realm as it
   * stands, and the request-time check (STS-SREG-0034) is the backstop.
   *
   * @param beside - the batch's reader, as a write rule is handed it
   * @returns the problem, or null
   */
  static nativeMailInBatch(beside?: (other: string) => unknown):
      { problem: string; code: string } | null {
    log.debug('Entering RegistrationPolicy.nativeMailInBatch().');
    const batch: any = typeof config.currentWriteBatch === 'function' ?
      config.currentWriteBatch() : null;
    if (!batch || typeof beside !== 'function') {
      log.debug('Leaving RegistrationPolicy.nativeMailInBatch(). None.');
      return null;
    }
    const has = function (key: string): boolean {
      return Object.prototype.hasOwnProperty.call(batch, key);
    };
    if (has('mail.transport') &&
        String(beside('mail.transport')) === 'off') {
      log.debug('Leaving RegistrationPolicy.nativeMailInBatch(). Off.');
      return { problem: 'No verification link was sent: no mail ' +
        'transport is configured.', code: 'STS-MAIL-0001' };
    }
    log.debug('Leaving RegistrationPolicy.nativeMailInBatch().');
    return null;
  }

  /**
   * The setting write rule for the four guarded keys. Every other key is
   * null. The type check has already accepted the value.
   *
   * @param key - the setting key
   * @param parsed - the parsed value
   * @returns a problem and a code, or null
   */
  static writeRule(key: string, parsed: unknown, inRealm?: boolean,
                   beside?: (other: string) => unknown):
      { problem: string; code: string } | null {
    log.debug('Entering RegistrationPolicy.writeRule().');
    void inRealm;
    if (key === 'selfService.nativeRegistration' ||
        key === 'selfService.enabled') {
      const answer = RegistrationPolicy.nativeMailRule(key, parsed, beside);
      log.debug('Leaving RegistrationPolicy.writeRule(). Native and mail.');
      return answer;
    }
    if (key === 'selfService.defaultAccountStatus') {
      if (parsed !== 'inactive' && parsed !== 'active') {
        log.debug('Leaving RegistrationPolicy.writeRule(). Status.');
        return {
          problem: 'The default account status is inactive or active.',
          code: 'STS-SREG-0025'
        };
      }
      log.debug('Leaving RegistrationPolicy.writeRule(). Status accepted.');
      return null;
    }
    if (key === 'selfService.requiredAttributes') {
      const names = Array.isArray(parsed) ? parsed : [];
      if (!names.length) {
        log.debug('Leaving RegistrationPolicy.writeRule(). No attributes.');
        return null;
      }
      const allowed = RegistrationPolicy.creatableNames();
      if (!allowed) {
        log.debug('Leaving RegistrationPolicy.writeRule(). No catalogue.');
        return {
          problem: 'The attribute catalogue cannot be read, so a required ' +
            'attribute cannot be stored.',
          code: 'STS-SREG-0024'
        };
      }
      for (let i = 0; i < names.length; i++) {
        const name = String(names[i] == null ? '' : names[i])
          .trim().toLowerCase();
        if (!name || allowed.indexOf(name) < 0) {
          log.debug('Leaving RegistrationPolicy.writeRule(). Attribute.');
          return {
            problem: '"' + String(names[i]) + '" is not an attribute ' +
              'self-registration can require.',
            code: 'STS-SREG-0024'
          };
        }
      }
      log.debug('Leaving RegistrationPolicy.writeRule(). Attributes accepted.');
      return null;
    }
    if (key === 'selfService.defaultRoles' ||
        key === 'selfService.defaultGroups') {
      const names = Array.isArray(parsed) ? parsed.map(function (one) {
        return String(one);
      }) : [];
      if (!names.length) {
        log.debug('Leaving RegistrationPolicy.writeRule(). No defaults.');
        return null;
      }
      const roles = key === 'selfService.defaultRoles' ? names : [];
      const groups = key === 'selfService.defaultGroups' ? names : [];
      const answer = RegistrationPolicy.refusedDefaults({
        roles: roles,
        groups: groups,
        facts: RegistrationPolicy.factsFor(roles)
      });
      if (answer.ok === false) {
        log.debug('Leaving RegistrationPolicy.writeRule(). Refused.');
        return { problem: answer.problem, code: answer.code };
      }
      log.debug('Leaving RegistrationPolicy.writeRule(). Defaults accepted.');
      return null;
    }
    log.debug('Leaving RegistrationPolicy.writeRule(). Not guarded.');
    return null;
  }
}

// Once, when the module loads. Node caches the module, so a second require
// does not add a second rule.
config.addWriteRule(function (key: string, parsed: unknown,
                              inRealm?: boolean,
                              beside?: (other: string) => unknown) {
  return RegistrationPolicy.writeRule(key, parsed, inRealm, beside);
});

export = RegistrationPolicy;
