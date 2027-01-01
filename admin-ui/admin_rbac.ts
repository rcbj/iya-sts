// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: admin_rbac.ts
//
// ---------------------------------------------------------------------------
// WHO MAY USE THE ADMIN CONSOLE, AND WHAT THEY MAY DO ON IT.
//
// Three roles — **Admin Read**, **Admin Write** and, below, **Security
// Administrator** — and one rule about the first two: WRITE IMPLIES READ. A
// role that could post a form to a page it was not
// allowed to look at would be a trap rather than a permission, and somebody
// would eventually be granted it on purpose.
//
// **AND A THIRD SINCE #645 (2026-11-02): SECURITY ADMINISTRATOR.** It implies
// Admin Read and NOT Admin Write, and it is what changes security: a
// Directory → Policies policy, a policy named on an application, group or
// person, a grant of this role, and the account of a person who holds it
// (`common/security_operations.ts` says which requests, and the management
// API's gate asks `admin:security` for them instead of `admin:write`). It is
// a role of its own so that managing security can be a separate duty from
// administering the service. The default realm's bootstrap administrator
// holds it; a realm's own bootstrap administrator does NOT (rcbj's decision
// on #645) — a Security Administrator grants it in a realm explicitly.
//
// ---------------------------------------------------------------------------
// THE ROLES ARE THREE ORDINARY GROUPS IN THE EMBEDDED DIRECTORY.
//
// `cn=admin-read,ou=groups`, `cn=admin-write,ou=groups` and
// `cn=security-admin,ou=groups` by default, each renameable (`admin.readGroup`,
// `admin.writeGroup`, `admin.securityGroup`). They are not a store of
// this console's own, and that was the first decision made here.
//
// The reason is the one-store rule this service follows everywhere it has been
// tempted otherwise: the revoked-jti set is shared between `/oauth2/revoke` and
// the console, the session store is owned by `authn.js` and read by three
// modules, and SCIM writes into the SAME directory `/admin/users` reads. A
// membership store of this module's own would be a SECOND answer to "is alice
// an admin" — one that an `ldapmodify`, a SCIM PATCH and `/admin/groups` could
// not see, and that would drift from them silently, because nothing anywhere
// compares two stores that were never meant to disagree.
//
// So there are FOUR DOORS onto one membership and they all end up in the same
// entry: this module's own screen at `/admin/rbac`, `POST /admin-api/rbac/…`,
// an `ldapmodify` on 389 or 636, and a SCIM PATCH of the Group resource. That
// is the point rather than a side effect — a mock exists to be driven, and a
// role you can only grant through a web form is one no test can grant.
//
// ---------------------------------------------------------------------------
// AND IT MAKES ONE SENTENCE IN THIS REPOSITORY NO LONGER UNIVERSALLY TRUE.
//
// "A group here grants nothing" is written in README.md, in three CLAUDE.md
// files, in `sts_metadata.js`, on `/admin/groups` itself and in
// `group_claims.js`. It is STILL true of every other group and it is still true
// of these three everywhere except this console: no token's scopes change, no
// assertion gains an attribute, no protocol endpoint reads them, and a member
// of `admin-write` has exactly the same access to `/oauth2/token` as anybody
// else. What changed is that ONE surface — `/admin` — now reads three named
// groups. Every place that sentence appears has been qualified rather than
// deleted, because deleting it would leave a reader believing that adding
// somebody to `cn=developers` changed what their token could do.
//
// ---------------------------------------------------------------------------
// THE OPEN WINDOW, which is the only interesting decision in the file.
//
// The console gate is unconditional — `mode.gatesConsole()`, where this used
// to read `admin.authRequired` — so a new service whose roster opened nothing
// would have a console that NO browser could ever reach, and no amount of
// signing in would help.
//
// So a window is open while nobody has taken charge, and anybody who signs in
// holds the roles its bootstrap administrator holds, with a banner on every
// page that says so. SINCE
// 2026-09-13 what closes it is the BOOTSTRAP ADMINISTRATOR's first console
// sign-in (see `seedBootstrapAdministrator()` below, and
// `admin-ui/CLAUDE.md` 8a) rather than the first grant, which locked out an
// operator who granted themselves Admin Read alone. Where no bootstrap account
// was seeded (an in-process test that never runs `server.js`) the older rule
// still applies: open while no role group has a member.
// `admin.openWhenEmpty` turns the window off for somebody who wants the locked
// case; the way back in from it is `POST /admin-api/rbac/grant`, with an
// access token carrying `admin:write`.
//
// **AND IT IS A DEVELOPMENT WINDOW ONLY, SINCE 2026-09-22 (#103).** In product
// mode the window never opens (`mode.opensConsoleToAnyone()`): it gave those
// roles to anybody who could sign in BY ANY METHOD — a federation partner
// asserting a name, a certificate a trusted CA issued, a wallet, a Kerberos
// ticket — for as long as the operator took to arrive. What is left in product
// is the roster, which during the window is the bootstrap account alone, and
// one more rule: until that account has claimed the console, its roles are
// honoured only from a PASSWORD sign-in verified in its own realm
// (`passwordSignIn()`), and only such a sign-in claims it. Every other name
// that `admin` could be signed in as — a partner may assert any existing
// person — would otherwise inherit the roles by membership and close the
// window by arriving. A realm with no bootstrap account and an empty roster is
// closed, logged at startup (`reportClosedConsole()`), and reached again
// through `POST /admin-api/rbac/grant`. There is no setting that reopens it.
//
// It is deliberately "no members" rather than "the groups do not exist": a
// group that exists with nobody in it is the state a revoke of the last grant
// leaves behind, and treating that as closed would mean the console silently
// locking itself the moment somebody tidied up. Both spellings of empty mean
// the same thing here, which is the answer that has no surprising edge.
//
// ---------------------------------------------------------------------------
// This module is a LIBRARY (rule 3). It registers no route, so its position in
// `server.js`'s require order does not matter, and it cannot join a cycle: it
// requires `config.js`, `helpers.js`, `mode.js`, `audit.js`, `error_codes.js`
// and `realms.js`, none of which requires it.
//
// It reaches the directory through a SLOT that `ldap_server.js` fills at its
// own require time, for the reason `admin.js`'s directory slots exist
// (rule 3e):
// requiring `ldap_server.js` from here would pull every `/ldap` route into the
// express router ahead of every `/admin` route, and `GET /admin/sts-metadata`
// is built by walking that router. The slot is on THIS module rather than
// another on `admin.js` because what fills it is one coherent thing — the group
// functions — and because both callers of it (`admin.js` and `admin_api.js`)
// want the decisions here rather than the raw directory.
//
// The slot takes ONE OBJECT where `admin.js`'s original directory slots
// deliberately took separate functions, and the concern stated there — "a
// module that filled a combined slot with only the readers would silently
// disable creation" — is answered rather than ignored: `setDirectory()`
// CHECKS every member it needs and refuses a partial object loudly. A
// half-filled slot is a startup warning here, not a control that quietly does
// nothing.
// ---------------------------------------------------------------------------


// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `AdminRbac` takes the logger, `config`, `mode`, `audit`, the error
// codes and `realms` through its constructor, and every function below is one
// of its methods. The two module-level lets — `installed` and `directory`, the
// slot — stay where they were, with the same writers: `setDirectory()`, now a
// method, and `inRosterRealm()`'s binding for one call.
//
// R2 (#50): the composition root (`common/protocol_stack.ts`) builds the
// instance and installs it; this module builds none of its own. It still
// exports every name it did, the realm-taking wrappers included, as FACADES
// that forward to that instance, for `admin-ui/admin.ts`,
// `mgmt-api/admin_api.ts`, `ldap/ldap_server.js`, `server.js`, the
// `admin-core/` layer and the tests. The wrapper table is built by the
// instance, so it is made in `wire()`; a process without the root builds a
// default instance at load, as loading this module always did.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
// The mode. A LEAF (rule 3): registers nothing, requires only `config`.
import mode = require('../common/mode');
import audit = require('../common/audit');
// THE ERROR CODES (common/error_codes.js, a leaf). A refusal here is a RESULT
// that `/admin/rbac` redirects with and `/admin-api/rbac` sends as JSON, so its
// code rides on the object under the non-enumerable Symbol `mark()` uses —
// invisible to JSON.stringify, read back with `errorCodes.codeOf(result)`.
import errorCodes = require('../common/error_codes');
// THE REALMS, for their ids and the default realm's. A leaf here: this module
// asks the registry whether a realm exists and never enters one itself — the
// directory slot's `forRealm()` does that.
import realms = require('../common/realms');
import SecurityOperations = require('../common/security_operations');
import InstanceSlot = require('../common/instance_slot');

// ---------------------------------------------------------------------------
// A ROSTER PER REALM (2026-09-14, ticket #32), AND THE DEFAULT REALM'S IS STILL
// THE SERVICE'S.
//
// Until that day there was ONE roster — the default realm's groups — and
// the prose said a per-realm one would let anybody who can create a realm
// administer the service. rcbj asked for per-realm administrators with the
// default realm's roster kept as the SUPER administrator over every realm, and
// the argument is answered rather than dropped: a realm's roster grants
// AUTHORITY IN THAT REALM ONLY, which `admin-core/admin_views.ts`'s
// `gateStateFor()` and `admin-ui/admin_scope.ts` enforce, and creating a realm
// is itself a service action.
//
// So every public function here takes an OPTIONAL realm id. Absent, it answers
// about whatever realm is bound — the default realm, at the top level — which
// is what keeps every caller written before this unchanged, and what lets a
// function here call another without re-binding. Present, it binds that realm
// for the call through the slot's `forRealm()`.
// ---------------------------------------------------------------------------

// The three roles. An array rather than two constants because everything below
// walks it — the screen, the API, the JSON view, the decision — and the third
// role (#645) cost one row rather than six edits.
//
// `implies` is what makes WRITE IMPLY READ a property of the table rather than
// an `if` somewhere: `rolesOf()` expands it, so a page asking "may this person
// read" gets the same answer wherever it asks from.
/**
 * The three console roles, Admin Read, Admin Write and Security
 * Administrator, each with its setting, label and the roles it implies (write
 * and security each imply read).
 */
const ROLES = [
  { id: 'read', label: 'Admin Read', setting: 'admin.readGroup',
    implies: [],
    what: 'Look at every page of this console, and at every ?format=json ' +
          'view of one. It changes nothing: a reader can see which tokens ' +
          'are revoked and cannot revoke one.' },
  { id: 'write', label: 'Admin Write', setting: 'admin.writeGroup',
    implies: ['read'],
    what: 'Post every form on this console — revoke a token, add a custom ' +
          'claim, change a setting, create a person, grant a role — except ' +
          'the ones that change security, which are the Security ' +
          'Administrator\'s. IT INCLUDES READ, so a member of this role ' +
          'alone can use the rest of the console.' },
  // #645. Implies read and NOT write: see the header.
  { id: 'security', label: 'Security Administrator',
    setting: 'admin.securityGroup',
    implies: ['read'],
    what: 'Change security: save or reset a policy on Directory → ' +
          'Policies, name a policy on an application, group or person, ' +
          'grant or revoke this role, and act on the account of a person ' +
          'who holds it. Admin Write cannot do any of these. IT INCLUDES ' +
          'READ AND NOT WRITE, so it can be held by somebody who is not ' +
          'otherwise an administrator.' }
];

/**
 * The ids of the console roles, in the order of `ROLES`.
 */
const ROLE_IDS = ROLES.map(function (role) {
  return role.id;
});

// THE ROLES NAMESPACE'S PART OF THIS MODULE (#543 phase 2b): the console roles'
// labels and sentences, which `/admin-api/rbac` carries as
// `roleChoices`.
/** The routes whose answers carry this module's roles prose. */
const PROSE_ROUTES = ['/admin-api/rbac'];

/**
 * Extracts this module's part of the roles namespace (#543): the console
 * roles' `label` and `what`.
 *
 * @returns key → English
 */
function prose(): Record<string, string> {
  helpers.log.debug("Entering prose().");
  // LAZILY: `common/credentials.ts` and its neighbours require this module
  // early, and `server_prose` is needed only to extract.
  const harvest = require('../common/server_prose').harvest;
  const out = harvest('roles.console', ROLES, ['label', 'what']);
  helpers.log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

// ---------------------------------------------------------------------------
// The slot. See the header.
// ---------------------------------------------------------------------------

// `installed` is what the filler offered, bound to the DEFAULT realm;
// `directory` is the view in use for the call in progress, which is the same
// object except while `inRosterRealm()` has bound another realm.
let installed = null;
let directory = null;

// What the filler has to provide. Named here rather than checked inline so the
// warning can say which member was missing — "the admin roles cannot be read"
// with no further detail is the kind of message that costs an hour.
const DIRECTORY_MEMBERS = ['groupsOfUser', 'readGroupEntry', 'writeGroupEntry',
                           'groupDnFor', 'normalizeDn', 'existingUserEntry',
                           'usernameOfEntry', 'nameUsableInDn', 'allPersons',
                           'usersDn', 'groupsDn'];

// The operational attributes `writableAttributes()` leaves out of a group it
// writes back; the reason is above that method.
const NOT_WRITTEN_BACK = ['entrydn', 'createtimestamp', 'modifytimestamp'];

const NO_DIRECTORY =
  'No LDAP directory is loaded in this process, so there is nowhere to hold ' +
  'the roles. That is a build of this service without ldap_server.js and not ' +
  'a failure — but it means nobody can be granted anything, so the console ' +
  'gate leaves this console reachable only while admin.openWhenEmpty is on.';

// What an `AdminRbac` needs from the rest of the service.
interface AdminRbacDeps {
  log: typeof helpers.log;
  config: typeof config;
  mode: typeof mode;
  audit: typeof audit;
  errorCodes: typeof errorCodes;
  realms: typeof realms;
}

/**
 * Who may use the admin console and what they may do on it: the three roles as
 * ordinary groups in the embedded directory, the bootstrap administrator, and
 * the grant and revoke acts.
 */
class AdminRbac {
  /**
   * The role table; see the module's `ROLES`.
   */
  static readonly ROLES = ROLES;
  /**
   * The role ids; see the module's `ROLE_IDS`.
   */
  static readonly ROLE_IDS = ROLE_IDS;

  /**
   * Builds an instance over the modules it depends on.
   *
   * @param deps - the logger, settings, mode, audit, error-code and realm
   * modules
   */
  constructor(private readonly deps: AdminRbacDeps) {
    deps.log.debug("Entering AdminRbac.constructor().");
    deps.log.debug("Leaving AdminRbac.constructor().");
  }

  // What the composition root passes: the real modules, as the load-time
  // instance was built from before R2 (#50).
  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): AdminRbacDeps {
    helpers.log.debug("Entering AdminRbac.defaultDeps().");
    helpers.log.debug("Leaving AdminRbac.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      mode: mode,
      audit: audit,
      errorCodes: errorCodes,
      realms: realms
    };
  }

  // The work loading this module did with its instance (#50, R2): the
  // realm-taking wrapper table the exports forward to.
  /**
   * Builds the realm-taking wrapper table the exports forward to, for the
   * installed instance.
   *
   * @param instance - the instance being installed
   */
  static wire(instance: AdminRbac): void {
    helpers.log.debug("Entering AdminRbac.wire().");
    wrap = instance.wrappers();
    helpers.log.debug("Leaving AdminRbac.wire().");
  }

  private refused(code, result) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AdminRbac.refused().");
    log.debug("Leaving AdminRbac.refused().");
    return errorCodes.mark(result, code);
  }

  /**
   * Finds a role by its id, case-insensitively.
   *
   * @param id - the role id (`read` or `write`)
   * @returns the role's row from `ROLES`, or null when there is no such role
   */
  roleFor(id) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.roleFor().");
    const wanted = String(id == null ? '' : id).trim().toLowerCase();
    log.debug("Leaving AdminRbac.roleFor().");
    return ROLES.filter(function (role) { return role.id === wanted; })[0] ||
           null;
  }

  // The cn of the group behind a role, read WHERE IT IS USED rather than
  // captured at require time, because both settings are `runtime: true` —
  // somebody who renames the write group on /admin/config expects the next
  // request to use the new name.
  private groupCnFor(role) {
    const { log, config } = this.deps;
    log.debug("Entering AdminRbac.groupCnFor().");
    log.debug("Leaving AdminRbac.groupCnFor().");
    return String(config.value(role.setting) || '').trim();
  }

  // A DN as an audit row may hold it.
  private shown(dn: any): string {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.shown().");
    const mask = directory && directory.withoutCredentialValues;
    log.debug("Leaving AdminRbac.shown().");
    return typeof mask === 'function' ? mask(String(dn)) : String(dn);
  }

  /**
   * Installs the directory functions the roles are read and written through
   * (filled by `ldap/ldap_server.js`).
   *
   * An object missing any required member is refused whole and logged under
   * `STS-ADMIN-0587`, rather than half-installed.
   * @param fns - the directory's functions and DNs
   * @returns true when installed, false when refused
   */
  setDirectory(fns) {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.setDirectory().");
    const given = fns || {};
    const missing = DIRECTORY_MEMBERS.filter(function (name) {
      return given[name] === undefined || given[name] === null;
    });
    if (missing.length) {
      // Refused rather than half-installed, which is the whole argument for a
      // single slot being safe here: the failure is one loud line at startup
      // instead of a grant button that answers 200 and writes nothing.
      log.error(errorCodes.tag('STS-ADMIN-0587') +
                'admin_rbac: the directory slot was offered an object ' +
                'missing ' + missing.join(', ') + '. It is NOT installed — ' +
                'the console ' +
                'roles will read as "no directory is loaded", which is the ' +
                'same answer a build without ldap_server.js gives.');
      log.debug("Leaving AdminRbac.setDirectory(). Refused: " +
                missing.length + " member(s) missing.");
      return false;
    }
    installed = given;
    directory = given;
    log.debug("Leaving AdminRbac.setDirectory(). Installed.");
    log.info('admin_rbac: the admin console roles are the directory groups ' +
             ROLES.map(function (role) {
               return self.groupCnFor(role);
             }).join(', ') +
             ' under ' + given.groupsDn + '. An ldapmodify, a SCIM PATCH, ' +
             '/admin/rbac and ' +
             'POST /admin-api/rbac are four doors onto the same membership.');
    log.debug("Leaving AdminRbac.setDirectory().");
    return true;
  }

  /**
   * Answers whether a directory has been installed, and so whether the roles
   * can be read at all.
   *
   * @returns true when a directory is installed
   */
  available() {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.available().");
    log.debug("Leaving AdminRbac.available().");
    return !!directory;
  }

  // The realm this module answers about when a caller names one. `''`, null and
  // undefined mean "whatever is bound", so an inner call inherits its caller's
  // realm; the default realm's own id binds the installed view.
  private realmIdOf(realmId) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.realmIdOf().");
    const id = realmId === undefined || realmId === null ? '' : String(realmId);
    log.debug("Leaving AdminRbac.realmIdOf().");
    return id.trim();
  }

  // The directory view for a named realm: the installed one for the default
  // realm, `forRealm()`'s for any other, and NULL for a realm that does not
  // exist or a filler that offers no per-realm view — which every function here
  // already answers as "no directory is loaded", so an unknown realm grants
  // nothing.
  private viewFor(realmId) {
    const { log, realms } = this.deps;
    log.debug("Entering AdminRbac.viewFor(). realm=" + realmId);
    if (!installed) {
      log.debug("Leaving AdminRbac.viewFor(). Nothing installed.");
      return null;
    }
    if (realmId === realms.DEFAULT_ID) {
      log.debug("Leaving AdminRbac.viewFor(). The default realm.");
      return installed;
    }
    if (typeof installed.forRealm !== 'function' || !realms.get(realmId)) {
      log.debug("Leaving AdminRbac.viewFor(). No view for that realm.");
      return null;
    }
    const view = installed.forRealm(realmId);
    log.debug("Leaving AdminRbac.viewFor(). " + (view ? "Bound." : "Refused."));
    return view || null;
  }

  // Run `fn` with the named realm's roster bound, or with whatever is bound
  // when no realm is named. Synchronous throughout, like every function it
  // wraps, so the binding cannot leak into another request.
  private inRosterRealm(realmId, fn) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.inRosterRealm().");
    const id = self.realmIdOf(realmId);
    if (!id) {
      log.debug("Leaving AdminRbac.inRosterRealm(). Inherited.");
      return fn();
    }
    const previous = directory;
    directory = self.viewFor(id);
    try {
      log.debug("Leaving AdminRbac.inRosterRealm(). Bound " + id + ".");
      return fn();
    } finally {
      directory = previous;
    }
  }

  // The realm a view answers about, for the words a result carries.
  private boundRealmId() {
    const { log, realms } = this.deps;
    log.debug("Entering AdminRbac.boundRealmId().");
    log.debug("Leaving AdminRbac.boundRealmId().");
    return directory && directory.realmId ? String(directory.realmId)
                                          : realms.DEFAULT_ID;
  }

  // ---------------------------------------------------------------------------
  // Reading the roster.
  // ---------------------------------------------------------------------------

  private dnForRole(role) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.dnForRole().");
    log.debug("Leaving AdminRbac.dnForRole().");
    return directory.groupDnFor(self.groupCnFor(role));
  }

  // One role's group as it stands: whether the entry is there at all, and who
  // is in it with each membership value resolved to an entry or reported as
  // dangling.
  //
  // A group that does not exist and a group with no members are DIFFERENT
  // states here and the same decision — see the header — so both are reported
  // and both count as empty. The distinction is kept because the screen says
  // which, and "the group is not there" sends a reader somewhere different from
  // "the group is there and you took the last person out of it".
  /**
   * Reads one role's group as it stands: whether the entry exists, and each
   * member resolved to an entry or reported as dangling.
   *
   * @param roleId - the role id
   * @returns the role's roster row, or null when there is no such role
   */
  rosterFor(roleId) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.rosterFor(). role=" + roleId);
    const role = self.roleFor(roleId);
    if (!role) {
      log.debug("Leaving AdminRbac.rosterFor(). No such role.");
      return null;
    }
    const cn = self.groupCnFor(role);
    // Every member of this shape is present on EVERY branch, including the two
    // that return early. A role whose group does not exist used to come back
    // without a count at all, so a caller walking the roles hit an
    // undefined on one of them — the sort of asymmetry that is invisible until
    // something iterates.
    const out: any = { role: role.id, label: role.label, what: role.what,
                       implies: role.implies.slice(0), cn: cn, dn: '',
                       exists: false, members: [], memberCount: 0,
                       presentCount: 0, danglingCount: 0 };
    if (!directory) {
      log.debug("Leaving AdminRbac.rosterFor(). No directory is loaded.");
      return out;
    }
    out.dn = self.dnForRole(role);
    const entry = directory.readGroupEntry(out.dn);
    if (!entry) {
      log.debug("Leaving AdminRbac.rosterFor(). " + out.dn +
                " does not exist.");
      return out;
    }
    out.exists = true;
    out.origin = entry.origin;
    out.modifiedAt = entry.modifiedAt;
    out.members = entry.members.map(function (member) {
      return {
        // `value` is what the attribute literally holds and `dn` is what it
        // RESOLVED to, which are different for memberUid — and a screen showing
        // only one of them cannot explain why removing `alice` also removed
        // `uid=alice,ou=users`.
        value: member.value,
        attribute: member.attribute,
        holds: member.holds,
        dn: member.dn,
        present: member.present,
        kind: member.kind,
        // The name this console knows them by, which is what links a row here
        // to /admin/users. Empty for a dangling member, and the screen says so
        // rather than drawing a link to a page about nobody.
        userKey: member.userKey,
        username: self.usernameOfMember(member)
      };
    });
    out.memberCount = out.members.length;
    out.presentCount = out.members.filter(function (
        m) { return m.present; }).length;
    out.danglingCount = out.memberCount - out.presentCount;
    log.debug("Leaving AdminRbac.rosterFor(). " + out.memberCount +
              " member value(s).");
    return out;
  }

  // ---------------------------------------------------------------------------
  // A PERSON'S OWN `memberOf` GRANTS NOTHING (#1622, rcbj's decision of
  // 2026-12-19). Until then an entry's own `memberOf` naming a role's group
  // held the role, and the roster merged those people in as "claimed" so it
  // never under-reported who had access. The group's member list is now the
  // only authority — `groupsOfUser()` answers nothing else, and `memberOf` is
  // the back-link the directory derives from it — so the roster IS the group
  // entry's members and nothing more.
  // ---------------------------------------------------------------------------

  // What to CALL a membership value on the screen and in a revoke button.
  //
  // It is the local name wherever there is one, because that is what somebody
  // typed into the grant form and what they will type to take it away again. A
  // member value that resolves to an entry gives its own username; a DANGLING
  // one has no entry to ask, so the RDN value is read off the DN — which is
  // exactly the name a grant to somebody who has never authenticated wrote.
  private usernameOfMember(member) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.usernameOfMember().");
    if (member.holds === 'uid') {
      log.debug("Leaving AdminRbac.usernameOfMember().");
      return member.value;
    }
    const rdn = String(member.dn || '').split(',')[0] || '';
    const eq = rdn.indexOf('=');
    const value = eq > 0 ? rdn.slice(eq + 1) : '';
    // RFC 4514 escaping, undone: `cn=Smith\, John` is one RDN whose value has a
    // comma in it, and a name shown with the backslash still in is a name that
    // will not match when it is typed back.
    log.debug("Leaving AdminRbac.usernameOfMember().");
    return value.replace(/\\([,+"\\<>;=#]|20|22|23|2B|2C|3B|3C|3D|3E|5C)/g,
                         function (whole, what) {
                           if (what.length === 1) {
                             return what;
                           }
                           return String.fromCharCode(parseInt(what, 16));
                         });
  }

  /**
   * Reads the roster of every console role, in the order of `ROLE_IDS`.
   *
   * @returns one `rosterFor()` row per role
   */
  roster() {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.roster().");
    const self = this;
    const out = ROLE_IDS.map(function (id) {
      return self.rosterFor(id);
    });
    log.debug("Leaving AdminRbac.roster(). " + out.length + " role(s).");
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE BOOTSTRAP ADMINISTRATOR (2026-09-13).
  //
  // A new instance has ONE account that administers it:
  // `admin.bootstrapUsername` (default `admin`) in the DEFAULT realm, a member
  // of Admin Read and Admin Write, and here of Security Administrator, whose
  // password must be changed at its first sign-in
  // (`pwdReset`, enforced by `authn/authn.ts`). Development accepts any
  // password for it, as for anybody; product mode's first password is the
  // generated one `credentials.bootstrap()` prints once.
  //
  // **UNTIL THAT ACCOUNT FIRST SIGNS IN TO THE CONSOLE, EVERY SIGNED-IN PERSON
  // MAY USE THE CONSOLE** — the window the empty roster used to open, kept open
  // by something that cannot happen by accident. It replaced "open while nobody
  // holds a role" because that rule closed on the FIRST GRANT: an operator who
  // granted themselves only Admin Read locked themselves out of every write,
  // with nobody left who could undo it from the console. Seeding the roles onto
  // one named account and closing on THAT account's arrival means the
  // first thing to close the door is the administrator walking through it.
  //
  // Three facts, all on the account's own entry (`ldap_server.js`'s
  // readPersonFlags()), so they persist and replicate with it:
  // `stsBootstrapAdministrator` says it was seeded, `stsConsoleClaimedAt` says
  // the window is closed, and `pwdReset` is the password rule.
  // ---------------------------------------------------------------------------
  //
  // **ASKED IN THE ROSTER'S REALM, NOT THE CALLER'S (2026-11-14, found by
  // #444's D12).** The name depends on the mode (`mode.generatesBootstrapName()`,
  // product's `admin-<hmac>`), and the mode is a realm's setting. `bound()`
  // binds the directory view and not the ambient realm, so a realm created
  // with `global.mode=product` in a development process was SEEDED from the
  // create's ambient realm — `admin` — while its roster, read later from a
  // request in that realm, expected `admin-<hmac>`: nobody could ever claim
  // that console. The name is now asked in the realm the view answers about,
  // the same realm whichever caller asks.
  private bootstrapName() {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.bootstrapName().");
    const names = require('../common/bootstrap_name');
    const realm = realms.get(self.boundRealmId());
    const name = realm
      ? realms.run(realm, function () {
          return names.current();
        })
      : names.current();
    log.debug("Leaving AdminRbac.bootstrapName().");
    return name;
  }

  /**
   * Reads the bootstrap administrator's state from its own directory entry.
   *
   * @returns the configured username, whether it was seeded, when it claimed
   * the console (empty while the window is open) and its DN
   */
  bootstrapState() {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.bootstrapState().");
    const name = self.bootstrapName();
    const out = { username: name, seeded: false, claimedAt: '', dn: '' };
    if (!directory || !name ||
        typeof directory.readPersonFlags !== 'function') {
      log.debug("Leaving AdminRbac.bootstrapState(). Nothing to read.");
      return out;
    }
    let flags = null;
    // READ THROUGH THE GATE'S REMEMBERED USERNAMES WHERE THE DIRECTORY OFFERS
    // THEM (#880's review). The roster and `GET /admin-api/me` read this on
    // every console request, and the `/admin-api` gate warmed the bootstrap
    // name off the event loop for exactly this read. It is safe to read a
    // remembered "nobody" here, which no create is: this answers flags, and
    // an absent entry means nothing to report and nothing written.
    // `ensureBootstrap()`, which may CREATE the entry, reads the directory
    // directly and never through this.
    const view = directory;
    const read = function () {
      log.debug("Entering AdminRbac.bootstrapState()'s read().");
      log.debug("Leaving AdminRbac.bootstrapState()'s read().");
      return view.readPersonFlags(name);
    };
    try {
      flags = typeof view.withRememberedUserNames === 'function'
        ? view.withRememberedUserNames(read) : read();
    } catch (e) {
      log.debug("Caught in AdminRbac.bootstrapState(): " +
                ((e && e.message) || e));
      flags = null;
    }
    if (flags) {
      out.seeded = !!flags.bootstrapAdministrator;
      out.claimedAt = String(flags.consoleClaimedAt || '');
      out.dn = flags.dn;
    }
    log.debug("Leaving AdminRbac.bootstrapState(). seeded=" + out.seeded +
              ", claimed=" + !!out.claimedAt);
    return out;
  }

  private nowGeneralized() {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.nowGeneralized().");
    log.debug("Leaving AdminRbac.nowGeneralized().");
    return new Date().toISOString().replace(/[-:T]/g, '').replace(/\.\d+Z$/,
                                                                   'Z');
  }

  // ---------------------------------------------------------------------------
  // MAKE IT, ONCE, AT STARTUP. `server.js` calls this after the persistence
  // store has been restored and before `credentials.bootstrap()` gives the
  // account its generated password in product mode.
  //
  // **IT NEVER UNDOES AN OPERATOR.** An account whose window has closed is left
  // exactly as it is, including if somebody took its roles away. And a roster
  // that already names somebody ELSE when the account is first marked is a
  // service that was already administered before this existed: the account is
  // made and given its roles, as asked, and the window is recorded as closed
  // at once rather than re-opening the console to everybody on an upgrade.
  //
  // `pwdReset` is set only on an account this call CREATED — an existing entry
  // was somebody's before, and forcing a change on it is not this step's call.
  // ---------------------------------------------------------------------------
  /**
   * Creates the bootstrap administrator once, at startup, and grants it Admin
   * Read and Admin Write, and in the default realm Security Administrator.
   *
   * It never undoes an operator: an account whose window has closed is left as
   * it is, and a roster that already names somebody else closes the window at
   * once. `pwdReset` is set only on an account this call created.
   * @returns whether it ran, and why not or what it did
   */
  seedBootstrapAdministrator() {
    const { log, audit, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.seedBootstrapAdministrator().");
    const name = self.bootstrapName();
    if (!directory || !name ||
        typeof directory.readPersonFlags !== 'function' ||
        typeof directory.writePersonFlag !== 'function' ||
        typeof directory.createPerson !== 'function') {
      log.debug("Leaving AdminRbac.seedBootstrapAdministrator(). No " +
                "directory to seed.");
      return { ran: false, reason: 'no-directory',
               why: 'no directory offers the bootstrap functions' };
    }
    let flags = directory.readPersonFlags(name);
    if (flags && flags.bootstrapAdministrator && flags.consoleClaimedAt) {
      // #645: an existing deployment gets its Security Administrator here,
      // whose window closed long ago.
      const security = self.seedSecurityAdministrator(name);
      log.debug("Leaving AdminRbac.seedBootstrapAdministrator(). Already " +
                "claimed.");
      return { ran: false, reason: 'already-signed-in',
               why: 'the bootstrap administrator has already signed in ' +
                    'to the console', username: name,
               securitySeeded: security };
    }
    const administeredBy = self.roster().reduce(function (names, row) {
      row.members.forEach(function (member) {
        const who = String(member.username || '');
        if (who && who.toLowerCase() !== name.toLowerCase() &&
            names.indexOf(who) < 0) {
          names.push(who);
        }
      });
      return names;
    }, []);
    let created = false;
    if (!flags) {
      const made = directory.createPerson(name);
      if (!made || made.ok === false) {
        log.error(errorCodes.tag('STS-ADMIN-0706') + 'admin_rbac: the ' +
                  'bootstrap administrator "' + name + '" could not be ' +
                  'created in the "' + self.boundRealmId() + '" realm: ' +
                  ((made && (made.errors || []).join(' ')) || 'no reason'));
        log.debug("Leaving AdminRbac.seedBootstrapAdministrator(). Not " +
                  "created.");
        return { ran: false, reason: 'not-created',
                 why: 'the account could not be created', username: name };
      }
      created = true;
      flags = directory.readPersonFlags(name);
    }
    if (!flags.bootstrapAdministrator) {
      directory.writePersonFlag(name, 'stsBootstrapAdministrator', true);
    }
    if (created) {
      directory.writePersonFlag(name, 'pwdReset', true);
    }
    // Admin Read and Admin Write in every realm; the Security
    // Administrator's role only in the default realm, and only where its
    // group does not exist yet (`seedSecurityAdministrator()`).
    const granted = ['read', 'write'].map(function (id) {
      return self.grant(name, id, { via: 'bootstrap', actor: 'bootstrap' });
    });
    const failed = granted.filter(function (one) { return !one.ok; });
    if (failed.length) {
      log.error(errorCodes.tag('STS-ADMIN-0706') + 'admin_rbac: the ' +
                'bootstrap administrator "' + name + '" could not be given ' +
                'Admin Read and Admin Write: ' + failed.map(function (one) {
                  return (one.errors || []).join(' ');
                }).join(' '));
    }
    const security = self.seedSecurityAdministrator(name);
    const closedAtOnce = administeredBy.length > 0;
    if (closedAtOnce) {
      directory.writePersonFlag(name, 'stsConsoleClaimedAt',
                                self.nowGeneralized());
    }
    // WHAT HAPPENED, NOT WHAT WAS MEANT (ASVS 5.0.0 2.3.3): a role grant
    // that failed makes the row an error naming the roles missing, so the
    // audit log never says an administrator holds what they do not.
    audit.record({
      action: 'admin.console.bootstrap',
      outcome: failed.length ? 'error' : 'success',
      errorCode: failed.length ? 'STS-ADMIN-0706' : '',
      // Logged once already, just above.
      summarised: true,
      actor: 'bootstrap',
      target: flags.dn, channel: 'internal',
      summary: 'The bootstrap administrator "' + name + '" was ' +
               (created ? 'created and ' : '') +
               (failed.length
                 ? 'given ' + (2 - failed.length) + ' of Admin Read and ' +
                                                    'Admin Write'
                 : 'given Admin Read and Admin Write') +
               (closedAtOnce
                 ? '; the console was already administered, so it ' +
                   'is not opened to everybody' : ''),
      detail: { event: 'seeded', username: name, created: created,
                realm: self.boundRealmId(),
                passwordResetRequired: created,
                administeredBy: administeredBy.slice(0, 20),
                windowClosed: closedAtOnce }
    });
    log.info('admin_rbac: "' + name + '" in the "' + self.boundRealmId() +
             '" realm holds Admin Read ' +
             'and Admin Write' +
             (created ? ', and must change its password at ' +
                        'its first sign-in' : '') + '. ' + (closedAtOnce
               ? 'The roster already named ' + administeredBy.join(', ') +
                 ', so the console stays enforced.'
               : 'Until it first signs in to /admin, every signed-in ' +
                 'person may use the console.'));
    log.debug("Leaving AdminRbac.seedBootstrapAdministrator().");
    return { ran: true, username: name, created: created,
             realm: self.boundRealmId(), windowClosed: closedAtOnce,
             securitySeeded: security };
  }

  // ---------------------------------------------------------------------------
  // THE SECURITY ADMINISTRATOR'S FIRST MEMBER (#645, 2026-11-02).
  //
  // rcbj's decisions: the global administrator — the DEFAULT realm's bootstrap
  // account — holds the role by default, a trust realm's bootstrap account
  // does not, and an existing deployment gets the bootstrap account and
  // nobody else (no migration of the Admin Write roster). So this grants the
  // role to the bootstrap account in the default realm, and ONLY WHILE THE
  // GROUP DOES NOT EXIST: a group that exists, members or none, is somebody's
  // decision — a revoke of the last member leaves it empty, and re-seeding it
  // on the next start would undo that operator. It runs whether or not the
  // console has been claimed, which is what reaches a deployment that was
  // administered before the role existed.
  // ---------------------------------------------------------------------------
  private seedSecurityAdministrator(name) {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.seedSecurityAdministrator().");
    if (!self.isServiceRealm(self.boundRealmId())) {
      log.debug("Leaving AdminRbac.seedSecurityAdministrator(). Not the " +
                "default realm.");
      return false;
    }
    const role = self.roleFor('security');
    if (!self.groupCnFor(role) ||
        directory.readGroupEntry(self.dnForRole(role))) {
      log.debug("Leaving AdminRbac.seedSecurityAdministrator(). The group " +
                "exists, or is named nothing.");
      return false;
    }
    const granted = self.grant(name, 'security', { via: 'bootstrap',
                                                   actor: 'bootstrap' });
    if (!granted.ok) {
      log.error(errorCodes.tag('STS-ADMIN-0706') + 'admin_rbac: the ' +
                'bootstrap administrator "' + name + '" could not be made ' +
                'the Security Administrator: ' +
                (granted.errors || []).join(' '));
      log.debug("Leaving AdminRbac.seedSecurityAdministrator(). Refused.");
      return false;
    }
    log.info('admin_rbac: "' + name + '" is the Security Administrator: the ' +
             'group ' + self.groupCnFor(role) + ' did not exist, so it was ' +
             'created with the bootstrap administrator in it. Only its ' +
             'members may change a policy or grant the role.');
    log.debug("Leaving AdminRbac.seedSecurityAdministrator(). Granted.");
    return true;
  }

  // The roles the open window hands everybody in the bound realm (#645): all
  // three in the default realm, where the bootstrap account holds all three,
  // and Admin Read and Admin Write in a trust realm, whose bootstrap account
  // is not its Security Administrator. The window gives what the account it
  // waits for would have, and no more.
  private windowRoleIds() {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.windowRoleIds().");
    log.debug("Leaving AdminRbac.windowRoleIds().");
    return self.isServiceRealm(self.boundRealmId()) ? ROLE_IDS.slice(0)
                                                    : ['read', 'write'];
  }

  // ---------------------------------------------------------------------------
  // WHETHER THE WINDOW OPENS AT ALL IN THE REALM WHOSE ROSTER IS BOUND
  // (2026-09-22, #103) — `mode.opensConsoleToAnyone()`, asked IN THAT REALM:
  // the mode is per realm, and the window belongs to the roster's realm rather
  // than to whichever realm a request happens to be reading.
  // ---------------------------------------------------------------------------
  private windowOpensHere() {
    const { log, mode, realms } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.windowOpensHere().");
    const realm = realms.get(self.boundRealmId()) || realms.DEFAULT_REALM;
    const opens = !!realms.run(realm, function () {
      return mode.opensConsoleToAnyone();
    });
    log.debug("Leaving AdminRbac.windowOpensHere(). " + opens);
    return opens;
  }

  // ---------------------------------------------------------------------------
  // WAS THIS CONSOLE SESSION MADE FROM A PASSWORD THIS SERVICE VERIFIED?
  // (2026-09-22, #103.) Two facts, both on the relying-party session
  // `common/oidc_rp.ts` made from a verified ID Token:
  //
  //   * `amr` carries `pwd` (RFC 8176) and not `federated` — the ID Token says
  //     a password was how the person authenticated;
  //   * `signInAuthority` is `local` — the sign-on session behind it was
  //     vouched for by THIS service rather than by a federation partner or a
  //     Kerberos realm. SPNEGO puts `pwd` in the amr for a pre-authenticated
  //     ticket, and a partner's own amr rides behind `federated`, so `amr`
  //     alone would let either through.
  //
  // A certificate (`swk`), a wallet (`pop`) and a passwordless security key
  // (`hwk`) carry no `pwd` and are refused on the first fact.
  // ---------------------------------------------------------------------------
  /**
   * Answers whether a console session was made from a password this service
   * verified: `amr` carries `pwd` and not `federated`, and the sign-in
   * authority is `local`.
   *
   * @param session - the console's relying-party session
   * @returns true for a local password sign-in
   */
  passwordSignIn(session) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.passwordSignIn().");
    const amr = session && Array.isArray(session.amr)
      ? session.amr.map(String) : [];
    const local = !!session &&
                  String(session.signInAuthority || '') === 'local';
    const answer = local && amr.indexOf('pwd') >= 0 &&
                   amr.indexOf('federated') < 0;
    log.debug("Leaving AdminRbac.passwordSignIn(). " + answer);
    return answer;
  }

  // ---------------------------------------------------------------------------
  // THE WINDOW CLOSES WHEN THE BOOTSTRAP ADMINISTRATOR ARRIVES. Called by the
  // console gate for every signed-in request, so the common answer — not that
  // account, or already closed — is one flag read and no write.
  //
  // **A SIGN-IN CLOSES THE WINDOW OF THE REALM IT CAME FROM, AND NO OTHER.**
  // The console's code flow runs in the realm it was reached in, so a trust
  // realm's
  // own `admin` signing in closes THAT realm's window (2026-09-14, #32) and
  // must never close the default realm's, which belongs to the service's
  // account. Until #32 a sign-in through another realm closed nothing at all,
  // because there was no realm window to close. The password has already been
  // changed by then: `authn.js` asks for it before any session exists.
  // ---------------------------------------------------------------------------
  /**
   * Closes the bootstrap window of the realm a sign-in came from when the
   * signed-in person is that realm's bootstrap administrator.
   *
   * Called by the console gate on every signed-in request; the common case is
   * one flag read and no write. It never closes another realm's window.
   * @param username - the signed-in person
   * @param session - the console's relying-party session
   * @param defaultRealmId - the id of the default realm
   * @returns true when this call closed the window
   */
  noteConsoleSignIn(username, session, defaultRealmId) {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.noteConsoleSignIn().");
    const name = String(username || '').trim();
    const fromRealm = String((session && session.derivedFromRealm) ||
                             defaultRealmId || realms.DEFAULT_ID);
    // THE NAME IS THE SIGN-IN REALM'S (2026-11-14, #444's D12): asked with
    // that realm's roster bound, so a product realm in a development process
    // compares with its generated name and not the default realm's `admin`.
    const wanted = name ? String(self.inRosterRealm(fromRealm, function () {
      return self.bootstrapName();
    }) || '') : '';
    if (!name || !wanted || name.toLowerCase() !== wanted.toLowerCase()) {
      log.debug("Leaving AdminRbac.noteConsoleSignIn(). Not the bootstrap " +
                "administrator.");
      return false;
    }
    const closed = self.inRosterRealm(fromRealm, function () {
      // PRODUCT: ONLY A PASSWORD CLAIMS IT (#103). The account's name can be
      // signed in by other doors — a partner asserting `admin`, a certificate
      // whose CN is `admin` — and none of them proves the arrival is the
      // operator who read the generated password. The gate refuses such a
      // session its roles (STS-ADMIN-0796); here it simply claims nothing.
      if (!self.windowOpensHere() && !self.passwordSignIn(session)) {
        log.debug("A sign-in as the bootstrap administrator that is not a " +
                  "password verified here claims nothing in product mode.");
        return false;
      }
      return self.closeBootstrapWindow(name, wanted);
    });
    log.debug("Leaving AdminRbac.noteConsoleSignIn(). " +
              (closed ? "Closed " : "Open ") + "in " + fromRealm + ".");
    return closed;
  }

  private closeBootstrapWindow(name, wanted) {
    const { log, audit } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.closeBootstrapWindow().");
    const state = self.bootstrapState();
    if (!state.seeded || state.claimedAt) {
      log.debug("Leaving AdminRbac.closeBootstrapWindow(). Nothing to close.");
      return false;
    }
    const at = self.nowGeneralized();
    directory.writePersonFlag(wanted, 'stsConsoleClaimedAt', at);
    audit.record({
      action: 'admin.console.bootstrap', outcome: 'success', actor: name,
      target: state.dn, channel: 'internal',
      summary: 'The bootstrap administrator "' + name + '" signed in to the ' +
               'console; it is enforced from now on',
      detail: { event: 'claimed', username: name, at: at }
    });
    log.info('admin_rbac: the bootstrap administrator "' + name + '" of the "' +
             self.boundRealmId() + '" realm signed in to the console. That ' +
             'realm\'s roster is enforced from now on: only members of its ' +
             'role groups may use it.');
    log.debug("Leaving AdminRbac.closeBootstrapWindow(). Closed.");
    return true;
  }

  // Is the whole roster empty — which is what opens the console to anybody who
  // signs in, while `admin.openWhenEmpty` says so, where no bootstrap
  // administrator was seeded, in development mode (see `rolesOf()`).
  //
  // Note what it counts: MEMBERSHIP VALUES, not resolvable members. A grant to
  // somebody who has never authenticated is a value naming an entry that is not
  // there yet, and it is still a grant — treating it as empty would mean
  // granting a role to a future colleague quietly leaving the door open.
  //
  // THE GROUPS' OWN MEMBER LISTS ARE ASKED FIRST (2026-09-26). The full roster
  // walked every entry in the realm for one naming the group in its own
  // `memberOf` until #1622, and `credentials.mfaRequirementFor()`
  // asks this once PER PERSON — so `/admin-api/users` over 5,750 people spent
  // four seconds of a stopped event loop on a question the group entry had
  // already answered. A listed member settles it; the walk is only needed when
  // no role group lists anybody, and then the answer is the same as before.
  /**
   * Answers whether no console role group lists anybody in the bound realm.
   *
   * @returns true when every role's roster is empty
   */
  rosterEmpty() {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.rosterEmpty().");
    if (directory) {
      const listed = ROLES.some(function (role) {
        const entry = directory.readGroupEntry(self.dnForRole(role));
        return !!(entry && entry.members && entry.members.length);
      });
      if (listed) {
        log.debug("Leaving AdminRbac.rosterEmpty(). A role group lists a " +
                  "member.");
        return false;
      }
    }
    log.debug("Leaving AdminRbac.rosterEmpty().");
    return self.roster().reduce(function (n, row) {
      return n + row.memberCount;
    }, 0) === 0;
  }

  // ---------------------------------------------------------------------------
  // The decision. Everything that guards a request comes through here.
  // ---------------------------------------------------------------------------

  // Every role a person holds, with `write` expanded to `read` by the table's
  // own `implies`.
  //
  // Membership is asked of `groupsOfUser()` rather than read off the group
  // entry, and that is not the same question asked backwards. That function
  // does the three-shaped lookup every other reader here uses — a local name, a
  // certificate's subject DN, a `did:` — and it answers the groups that LIST
  // the person. Their own `memberOf` grants nothing since #1622 (rcbj's
  // decision of 2026-12-19): it is the directory's back-link, and no client
  // writes it.
  /**
   * Answers every role a person holds, with Admin Write expanded to Admin Read.
   *
   * Membership is the groups that list the person; their own `memberOf`
   * grants nothing.
   * @param username - a local name, a certificate subject DN or a `did:`
   * @returns the roles held, `read`, `write` and `security` flags, the groups,
   * and whether
   * the console is open to them because the roster is unclaimed
   */
  rolesOf(username) {
    const { log, config } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.rolesOf(). username=" + username);
    const name = String(username == null ? '' : username).trim();
    const held : Record<string, any> = {};
    const out: any = { username: name, roles: [], read: false, write: false,
                  security: false,
                  groups: [], open: false, openable: false,
                  available: !!directory, empty: false };
    if (!directory || !name) {
      log.debug("Leaving AdminRbac.rolesOf(). " +
                (directory ? "No name." : "No directory."));
      return out;
    }

    const wanted : Record<string, any> = {};
    ROLES.forEach(function (role) {
      const cn = self.groupCnFor(role);
      if (cn) {
        wanted[cn.toLowerCase()] = role;
        wanted[directory.normalizeDn(self.dnForRole(role))] = role;
      }
    });

    const membership = directory.groupsOfUser(name);
    membership.groups.forEach(function (group) {
      const byCn = wanted[String(group.cn || '').trim().toLowerCase()];
      const byDn = wanted[directory.normalizeDn(group.dn)];
      const role = byCn || byDn;
      if (!role) {
        return;
      }
      out.groups.push({ role: role.id, cn: group.cn, dn: group.dn,
                        via: group.via });
      held[role.id] = true;
      role.implies.forEach(function (implied) { held[implied] = true; });
    });

    out.empty = self.rosterEmpty();
    // THE OPEN-CONSOLE RULE, and it is applied here rather than at the guard so
    // that the console's own banner, the management API's answer and the
    // refusal itself cannot come to disagree about whether the door is open.
    //
    // **SINCE 2026-09-13 IT IS ABOUT THE BOOTSTRAP ADMINISTRATOR, NOT THE EMPTY
    // ROSTER, wherever one was seeded.** `seedBootstrapAdministrator()` puts
    // `admin.bootstrapUsername` in its role groups at startup, so the roster is
    // never empty on a service started through server.js — and the console
    // stays open to every signed-in person until THAT account first signs in to
    // it (`noteConsoleSignIn()`), after which the roster is enforced for good.
    // A directory with no seeded account (an in-process test, a process that
    // never ran the startup step) keeps the old rule: open while the roster is
    // empty.
    const bootstrap = self.bootstrapState();
    out.bootstrap = { username: bootstrap.username, seeded: bootstrap.seeded,
                      claimedAt: bootstrap.claimedAt };
    const unclaimed = bootstrap.seeded ? !bootstrap.claimedAt : out.empty;
    // **DEVELOPMENT ONLY SINCE 2026-09-22 (#103)** — see the header. In
    // product `openable` still says the window is unclaimed, for the banner,
    // and `open` is never true.
    const opens = self.windowOpensHere();
    out.windowOpens = opens;
    if (unclaimed && !Object.keys(held).length) {
      out.openable = true;
      if (opens && config.value('admin.openWhenEmpty')) {
        out.open = true;
        self.windowRoleIds().forEach(function (id) { held[id] = true; });
      }
    }
    // THE BOOTSTRAP ACCOUNT BEFORE ITS CLAIM, IN PRODUCT (#103). It holds its
    // roles by membership, and what a caller must add is HOW it signed in:
    // the console honours them from a password session only (`gateStateFor()`
    // with `passwordSignIn()`), and a door that has no session to ask — the
    // debugger, a portal session's certificate-enrollment authority — does
    // not honour them until the claim. A door that verified the password
    // itself (an LDAP bind, EST's Basic) is the password sign-in and ignores
    // this flag.
    out.claimPending = !opens && bootstrap.seeded && !bootstrap.claimedAt &&
      !!bootstrap.username &&
      name.toLowerCase() === String(bootstrap.username).toLowerCase() &&
      Object.keys(held).length > 0;
    // The window is unclaimed and product never opens it: a person holding no
    // role is refused where development would have let them in. The gate
    // records it once per session (STS-ADMIN-0797).
    out.withheld = !opens && unclaimed && !Object.keys(held).length;

    out.roles = ROLE_IDS.filter(function (id) { return !!held[id]; });
    out.read = !!held.read;
    out.write = !!held.write;
    out.security = !!held.security;
    // Asked on every console and API request (#627): the join is built only
    // when the line will be written.
    if (log.debug()) {
      log.debug("Leaving AdminRbac.rolesOf(). " + name + " holds " +
                (out.roles.join(', ') || 'no role') +
                (out.open ? " (empty roster)." : "."));
    }
    return out;
  }

  // ---------------------------------------------------------------------------
  // WHAT `common/security_operations.ts` ASKS, IN THE BOUND REALM (#645).
  //
  // Whether somebody holds the Security Administrator's role BY MEMBERSHIP —
  // never through the open window, for `ldap_server.js`'s reason: a window
  // that hands everybody every role would make every account a holder's —
  // and one attribute of a person or a group, read through the same slot the
  // roster is read through. They are here because this module already holds
  // the directory's view for a realm (`forRealm()`); a second slot for the
  // same functions would be one by analogy.
  // ---------------------------------------------------------------------------
  /**
   * Answers whether a person holds the Security Administrator's role by
   * membership, in the bound realm.
   *
   * @param username - the person
   * @returns true when they hold it, not counting the open window
   */
  holdsSecurity(username) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.holdsSecurity().");
    const held = self.rolesOf(username);
    const answer = held.security === true && held.open !== true;
    log.debug("Leaving AdminRbac.holdsSecurity(). " + answer);
    return answer;
  }

  // ---------------------------------------------------------------------------
  // WHAT SCIM KEEPS OUT, BOTH WAYS ROUND (#2733, rcbj 2026-12-14).
  //
  // The outbound SCIM client never pushes an administrator or a console role
  // group, and `/scim/v2` refuses a write of either, by default. Both ask the
  // same two questions of the bound realm, and they are here for
  // `holdsSecurity()`'s reason: this module already holds the directory's
  // view of each realm and the role groups' names.
  //
  // `administers()` counts MEMBERSHIP and the seeded bootstrap account,
  // never the open window: a window that hands every signed-in person every
  // role would make everybody an administrator, and nobody would be pushed.
  // It reads the group index once per call (`groupsOfUser()`), with no
  // roster read, so the client may ask it of every member of a group.
  // ---------------------------------------------------------------------------
  /**
   * Answers which console roles a person holds by membership in the bound
   * realm, and whether they are its seeded bootstrap administrator.
   *
   * Throws when the directory cannot be read, so that a caller treats not
   * knowing as holding (#645's rule).
   * @param username - a local name, a certificate subject DN or an entry DN
   * @returns the role ids held (`read`, `write`, `security`), and
   *   `bootstrap` last when the person is the realm's seeded bootstrap
   *   administrator; empty when neither
   */
  administers(username) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.administers().");
    const name = String(username == null ? '' : username).trim();
    const out: string[] = [];
    if (!name) {
      log.debug("Leaving AdminRbac.administers(). No name.");
      return out;
    }
    if (!directory) {
      log.debug("Leaving AdminRbac.administers(). No directory.");
      throw new Error('the directory is not available');
    }
    const membership = directory.groupsOfUser(name);
    (membership.groups || []).forEach(function (group) {
      const role = self.roleOfGroup(String(group.dn || '')) ||
                   self.roleOfGroup(String(group.cn || ''));
      if (role && out.indexOf(role) < 0) {
        out.push(role);
      }
    });
    const boot = String(self.bootstrapName() || '').trim().toLowerCase();
    const plain = name.toLowerCase();
    const located = String(membership.dn || '');
    // The flags are read only for the bootstrap name or a DN, so a group's
    // every member costs no second read.
    if (boot && (plain === boot || name.indexOf('=') >= 0)) {
      const state = self.bootstrapState();
      if (state.seeded && (plain === boot ||
          (located && state.dn && directory.normalizeDn(located) ===
                                  directory.normalizeDn(state.dn)))) {
        out.push('bootstrap');
      }
    }
    log.debug("Leaving AdminRbac.administers(). " +
              (out.join(', ') || 'nothing'));
    return out;
  }

  /**
   * Answers which console role a group is the group of, in the bound realm:
   * its cn is `admin.readGroup`, `admin.writeGroup` or
   * `admin.securityGroup`, or its DN is that group's.
   *
   * @param name - the group's cn or DN
   * @returns `read`, `write` or `security`; '' when it is none of them
   */
  roleOfGroup(name) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.roleOfGroup().");
    const text = String(name == null ? '' : name).trim();
    let answer = '';
    if (text) {
      const asDn = text.indexOf('=') >= 0 && !!directory;
      ROLES.forEach(function (role) {
        const cn = self.groupCnFor(role);
        if (answer || !cn) {
          return;
        }
        if (asDn) {
          if (directory.normalizeDn(text) ===
              directory.normalizeDn(self.dnForRole(role))) {
            answer = role.id;
          }
        } else if (text.toLowerCase() === cn.toLowerCase()) {
          answer = role.id;
        }
      });
    }
    log.debug("Leaving AdminRbac.roleOfGroup(). " + (answer || 'none'));
    return answer;
  }

  // One attribute's values off a stored entry, its name in any case.
  private valuesOn(entry, attribute) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.valuesOn().");
    const attributes = (entry && entry.attributes) || {};
    const wanted = String(attribute || '').toLowerCase();
    const key = Object.keys(attributes).filter(function (name) {
      return name.toLowerCase() === wanted;
    })[0];
    log.debug("Leaving AdminRbac.valuesOn().");
    return key ? [].concat(attributes[key]).map(String) : [];
  }

  /**
   * Reads one attribute of a person's entry in the bound realm.
   *
   * @param username - the person
   * @param attribute - the attribute, any case
   * @returns its values; [] for no such person or attribute
   */
  personValues(username, attribute) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.personValues().");
    const entry = directory && username
      ? directory.existingUserEntry(String(username)) : null;
    log.debug("Leaving AdminRbac.personValues().");
    return self.valuesOn(entry, attribute);
  }

  /**
   * Reads one attribute of a group's entry in the bound realm.
   *
   * @param group - the group's cn or DN
   * @param attribute - the attribute, any case
   * @returns its values; [] for no such group or attribute
   */
  groupValues(group, attribute) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.groupValues().");
    const entry = self.groupEntryNamed(group);
    log.debug("Leaving AdminRbac.groupValues().");
    return self.valuesOn(entry, attribute);
  }

  // A group's entry by its cn or its DN, resolved as the directory's group
  // writers resolve one, so a check and the write it is about read the same
  // entry.
  private groupEntryNamed(group) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.groupEntryNamed().");
    const name = String(group === undefined || group === null ? '' : group)
      .trim();
    const entry = directory && name
      ? directory.readGroupEntry(/^[A-Za-z][A-Za-z0-9-]*=/.test(name)
        ? name : directory.groupDnFor(name)) : null;
    log.debug("Leaving AdminRbac.groupEntryNamed().");
    return entry;
  }

  /**
   * Lists every name a group of the bound realm answers to: the one given,
   * its DN, and each cn it holds or is named by.
   *
   * @param group - the group's cn or DN
   * @returns the names, as they are written
   */
  namesOfGroup(group): string[] {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.namesOfGroup().");
    const entry = this.groupEntryNamed(group);
    const out = [String(group === undefined || group === null ? '' : group),
                 String((entry && entry.dn) || '')]
      .concat(this.valuesOn(entry, 'cn'))
      .concat(SecurityOperations.rdnNames(entry && entry.dn, 'cn'))
      .concat(SecurityOperations.rdnNames(group, 'cn'));
    log.debug("Leaving AdminRbac.namesOfGroup().");
    return out;
  }

  /**
   * Lists the console roles a group, named by its cn or its DN, is the group
   * of in the bound realm, as `rolesOf()` reads one: by its DN or its cn.
   *
   * @param group - the group's cn or DN
   * @returns of `read`, `write` and `security`, each once
   */
  rolesOfGroupNamed(group) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.rolesOfGroupNamed().");
    const out = [];
    self.namesOfGroup(group).forEach(function (name) {
      const role = self.roleOfGroup(name);
      if (role && out.indexOf(role) < 0) {
        out.push(role);
      }
    });
    log.debug("Leaving AdminRbac.rolesOfGroupNamed(). " + out.join(', '));
    return out;
  }

  /**
   * Returns the members of a group, named by its cn or its DN, in the bound
   * realm: each value as the group holds it, lower case and in order.
   *
   * @param group - the group's cn or DN
   * @returns the members; empty where there is no such group
   */
  membersOfGroupNamed(group) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.membersOfGroupNamed().");
    const entry = this.groupEntryNamed(group);
    const out = ((entry && entry.members) || []).map(function (one) {
      return String(one.value || one.dn || '').trim().toLowerCase();
    }).sort();
    log.debug("Leaving AdminRbac.membersOfGroupNamed(). " + out.length);
    return out;
  }

  /**
   * Answers whether a group, named by its cn or its DN, confers the Security
   * Administrator's role in the bound realm.
   *
   * @param group - the group's cn or DN
   * @returns true when it does
   */
  isSecurityGroup(group) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.isSecurityGroup().");
    const answer = this.rolesOfGroupNamed(group).indexOf('security') >= 0;
    log.debug("Leaving AdminRbac.isSecurityGroup(). " + answer);
    return answer;
  }

  // ---------------------------------------------------------------------------
  // Granting and revoking.
  //
  // Both go through the SAME two functions the directory offers everything else
  // — `readGroupEntry()` and `writeGroupEntry()` — so a grant made here and a
  // grant made with an `ldapmodify` leave the identical entry. Nothing about
  // what a group IS is decided in this file; see the note at the end of
  // admin.js's slots about the console not being a second definition of
  // anything.
  // ---------------------------------------------------------------------------

  // The attributes of an existing group, ready to be written back: everything
  // it holds MINUS the operational ones.
  //
  // `entryDN` is the one that matters and it is the reason this is a function.
  // `readGroupEntry()` SYNTHESISES it — the DN is where the entry is, so
  // holding a copy would be a second definition of the same fact — and writing
  // the read object straight back would turn that synthesised value into a
  // stored attribute, which is the one thing every door onto this directory is
  // told never to do.
  private writableAttributes(entry) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.writableAttributes().");
    const out = {};
    Object.keys(entry.attributes).forEach(function (name) {
      if (NOT_WRITTEN_BACK.indexOf(name.toLowerCase()) >= 0) {
        return;
      }
      out[name] = entry.attributes[name].slice(0);
    });
    log.debug("Leaving AdminRbac.writableAttributes().");
    return out;
  }

  // WHERE THE MEMBERSHIP VALUE POINTS.
  //
  // The person's OWN entry when they have one, whatever it is named — somebody
  // whose entry was created by a client certificate is at `cn=<name>,ou=users`
  // and not at `uid=<name>,ou=users`, and a grant that wrote the uid form would
  // dangle beside the entry it was meant to name. When there is no entry the
  // uid form is answered with `present: false`, which grant() REFUSES
  // (STS-ADMIN-0920, 2026-11-11) and revoke() only compares against: a role
  // is granted to somebody who exists, never to where they would go.
  private memberValueFor(username) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.memberValueFor(). username=" + username);
    const existing = directory.existingUserEntry(username);
    if (existing) {
      log.debug("Leaving AdminRbac.memberValueFor(). Their entry is at " +
                existing.dn + ".");
      return { dn: existing.dn, present: true };
    }
    const dn = 'uid=' + username + ',' + directory.usersDn;
    log.debug("Leaving AdminRbac.memberValueFor(). Nothing there yet; " +
              dn + " is where they would go.");
    return { dn: dn, present: false };
  }

  // Is this person already in this group — asked across all three membership
  // attributes, because the answer has to be the same one `rolesOf()` gives or
  // a grant would appear to work and change nothing.
  private memberIndex(entry, username, memberDn) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.memberIndex().");
    const normalized = directory.normalizeDn(memberDn);
    const wantedName = String(username).trim().toLowerCase();
    const hits = [];
    entry.members.forEach(function (member, index) {
      if (member.holds === 'uid') {
        if (String(member.value).trim().toLowerCase() === wantedName) {
          hits.push(index);
        }
        return;
      }
      if (directory.normalizeDn(member.value) === normalized) {
        hits.push(index);
        return;
      }
      // A value that resolved to the person's entry by some other spelling —
      // the dangling/present distinction again. Compared on the RESOLVED dn so
      // that `uid=alice,ou=users` and the same DN with different spacing are
      // one membership rather than two.
      if (member.present && directory.normalizeDn(member.dn) === normalized) {
        hits.push(index);
      }
    });
    log.debug("Leaving AdminRbac.memberIndex().");
    return hits;
  }

  private nameProblem(username) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.nameProblem().");
    if (!username) {
      log.debug("Leaving AdminRbac.nameProblem().");
      return 'No name was given. Choose somebody from the list, or type the ' +
             'name of a person in this realm\'s directory.';
    }
    if (!directory.nameUsableInDn(username)) {
      log.debug("Leaving AdminRbac.nameProblem().");
      return '"' + username + '" carries a character RFC 4514 reserves in a ' +
             'DN, so it cannot name an entry ' +
             'under ' + directory.usersDn + '. That ' +
             'is the same refusal creating a person gets, and for the same ' +
             'reason: names of that shape get into this directory by being ' +
             'PRESENTED — a certificate subject, a did: — rather than by ' +
             'being typed.';
    }
    log.debug("Leaving AdminRbac.nameProblem().");
    return '';
  }

  // THE PERSON MUST EXIST (rcbj, 2026-11-11). A grant to a name with no entry
  // used to write the uid DN where they would go, a membership that dangled
  // until somebody of that name arrived. Two rules ended it: the directory
  // refuses a group member that names no stored entry (#1624,
  // `writeGroupEntry()`'s `danglingMember`, STS-LDAP-0212), and a person
  // created later under an old name inherits no role or group (#1613) — and a
  // dangling grant was exactly an inheritance waiting for its heir. So the
  // grant asks first and refuses in a sentence naming the person, rather
  // than falling through to the directory's refusal of a DN. Every door that
  // grants a console role comes through here: `/admin/rbac`,
  // `POST /admin-api/rbac/grant` and the bootstrap seeding, which creates its
  // account before it grants.
  private absentPersonProblem(name) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.absentPersonProblem().");
    if (directory.existingUserEntry(name)) {
      log.debug("Leaving AdminRbac.absentPersonProblem(). They exist.");
      return '';
    }
    log.debug("Leaving AdminRbac.absentPersonProblem(). Nobody is there.");
    return 'Nobody called "' + name + '" is in this realm\'s directory (' +
           directory.usersDn + '), so there is nobody to grant a console ' +
           'role to. Create the person first — Directory, People, or ' +
           'POST /admin-api/users/create — and grant the role then. A role ' +
           'is granted only to somebody who exists, so that a person ' +
           'created later under the same name inherits nothing.';
  }

  /**
   * Grants a console role by adding the person to the role's group, creating
   * the group if it does not exist.
   *
   * The act is audited. A refusal (no directory, no such role, a name unusable
   * in a DN, a person with no entry, a failed write) carries its error
   * code.
   * @param username - the person to grant the role to
   * @param roleId - the role id
   * @param context - `via`, `actor` and, through the exported wrapper, `realm`
   * @returns `ok`, whether anything `changed`, and a message or `errors`
   */
  grant(username, roleId, context) {
    const { log, audit } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.grant(). username=" + username +
              ", role=" + roleId);
    const name = String(username == null ? '' : username).trim();
    const role = self.roleFor(roleId);
    const via = (context || {}).via || 'console';
    const actor = (context || {}).actor || '';

    if (!directory) {
      log.debug("Leaving AdminRbac.grant(). No directory is loaded.");
      return self.refused('STS-ADMIN-0501',
                          { ok: false, errors: [NO_DIRECTORY] });
    }
    if (!role) {
      log.debug("Leaving AdminRbac.grant(). No such role.");
      return self.refused('STS-ADMIN-0582',
                     { ok: false, errors: ['Unknown role "' + roleId + '". ' +
          'There are ' + ROLE_IDS.length + ': ' +
                                   ROLE_IDS.join(', ') + '.'] });
    }
    const problem = self.nameProblem(name);
    if (problem) {
      log.debug("Leaving AdminRbac.grant(). " + problem);
      return self.refused('STS-ADMIN-0583', { ok: false, errors: [problem] });
    }
    const absent = self.absentPersonProblem(name);
    if (absent) {
      log.debug("Leaving AdminRbac.grant(). " + name + " has no entry.");
      return self.refused('STS-ADMIN-0920',
                          { ok: false, reason: 'noSuchPerson',
                            username: name, errors: [absent] });
    }

    const dn = self.dnForRole(role);
    const cn = self.groupCnFor(role);
    const existing = directory.readGroupEntry(dn);
    const target = self.memberValueFor(name);
    const wasEmpty = self.rosterEmpty();

    if (existing && self.memberIndex(existing, name, target.dn).length) {
      // Not an error. Granting a role somebody already holds is the state the
      // caller wanted, and a 400 here would make a script that grants on every
      // run fail on its second one.
      log.debug("Leaving AdminRbac.grant(). Already a member.");
      return { ok: true, changed: false, role: role.id, username: name, dn: dn,
               member: target.dn,
               message: name + ' already holds ' + role.label + ' — ' + dn +
                        ' lists them. Nothing was changed.' };
    }

    let attributes;
    if (existing) {
      attributes = self.writableAttributes(existing);
      attributes.member = (attributes.member || []).concat([target.dn]);
    } else {
      // The group is created on the first grant rather than seeded at startup,
      // which is what makes "no members" and "no group" the same state: a
      // service nobody has granted anything on has neither, and the screen says
      // so once.
      attributes = {
        objectClass: ['top', 'groupOfNames'],
        cn: [cn],
        description: ['The ' + role.label + ' role for this service\'s ' +
                      'admin console. It grants nothing anywhere else: no ' +
                      'token, assertion, ticket or credential this service ' +
                      'issues is changed by being in it.'],
        member: [target.dn]
      };
    }

    const written = directory.writeGroupEntry(dn, attributes, 'console');
    if (!written.ok) {
      log.debug("Leaving AdminRbac.grant(). The directory refused: " +
                written.reason);
      return self.refused('STS-ADMIN-0585',
                     { ok: false, errors: [self.refusalText(written, dn)],
                       reason: written.reason });
    }

    audit.record({
      action: 'admin.role.change', outcome: 'success', actor: actor,
      target: dn, channel: via === 'api' ? 'http' : 'internal',
      summary: name + ' was granted ' + role.label,
      detail: { role: role.id, username: name, member: self.shown(target.dn),
                created: written.created, via: via,
                resolves: target.present,
                rosterWasEmpty: wasEmpty }
    });

    log.debug("Leaving AdminRbac.grant(). " + name + " now holds " +
              role.id + ".");
    return { ok: true, changed: true, role: role.id, username: name, dn: dn,
             member: target.dn, created: !!written.created,
             resolves: target.present,
             entry: written.entry,
             message: name + ' now holds ' + role.label + ', as ' + target.dn +
                      ' in ' + dn + '.' +
                      (written.created ? ' The group did not exist and was ' +
                                         'created.' : '') +
                      (wasEmpty ? ' This was the FIRST grant, so the ' +
                                  'roster is now enforced: whoever is not in ' +
                                  'one of the console\'s role groups can no ' +
                                  'longer use this ' +
                                  'console.' : '') };
  }

  /**
   * Revokes a console role by removing the person's membership values from the
   * role's group.
   *
   * The act is audited. A refusal carries its error code.
   * @param username - the person to take the role from
   * @param roleId - the role id
   * @param context - `via`, `actor` and, through the exported wrapper, `realm`
   * @returns `ok`, whether anything `changed`, and a message or `errors`
   */
  revoke(username, roleId, context) {
    const { log, config, audit } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.revoke(). username=" + username +
              ", role=" + roleId);
    const name = String(username == null ? '' : username).trim();
    const role = self.roleFor(roleId);
    const via = (context || {}).via || 'console';
    const actor = (context || {}).actor || '';

    if (!directory) {
      log.debug("Leaving AdminRbac.revoke(). No directory is loaded.");
      return self.refused('STS-ADMIN-0501',
                          { ok: false, errors: [NO_DIRECTORY] });
    }
    if (!role) {
      log.debug("Leaving AdminRbac.revoke(). No such role.");
      return self.refused('STS-ADMIN-0582',
                     { ok: false, errors: ['Unknown role "' + roleId + '". ' +
          'There are ' + ROLE_IDS.length + ': ' +
                                   ROLE_IDS.join(', ') + '.'] });
    }
    if (!name) {
      log.debug("Leaving AdminRbac.revoke(). No name.");
      return self.refused('STS-ADMIN-0584',
                     { ok: false, errors: ['No name was given.'] });
    }

    const dn = self.dnForRole(role);
    const existing = directory.readGroupEntry(dn);
    if (!existing) {
      log.debug("Leaving AdminRbac.revoke(). The group does not exist.");
      return { ok: true, changed: false, role: role.id, username: name, dn: dn,
               message: 'There is no ' + dn + ', so nobody holds ' +
                        role.label + ' and there was nothing to take away.' };
    }

    const target = self.memberValueFor(name);
    const hits = self.memberIndex(existing, name, target.dn);
    if (!hits.length) {
      log.debug("Leaving AdminRbac.revoke(). Not a member.");
      return { ok: true, changed: false, role: role.id, username: name, dn: dn,
               message: name + ' does not hold ' + role.label +
                        '. Nothing was changed.' };
    }

    // THE LAST SECURITY ADMINISTRATOR IS NEVER REMOVED (rcbj, 2026-12-19):
    // a Security Administrator may remove another, and nobody may remove
    // the realm's last one — a realm with none has nobody who can grant the
    // role again, Admin Write being unable to (#645). Asked here, between
    // the read above and the write below, with nothing that yields between
    // them, so two removals in this process cannot both pass it; across
    // nodes `revokeOnce()` claims the roster's state first.
    if (role.id === 'security' &&
        !self.holdersAfter(existing, hits).length) {
      log.debug("Leaving AdminRbac.revoke(). The last Security " +
                "Administrator.");
      return self.refused('STS-ADMIN-1135',
                     { ok: false, errors: [name + ' is the ' +
          'last person holding ' + role.label + ' here, and the last one ' +
          'is never removed: nobody else could grant the role again. ' +
          'Grant it to somebody else first.'] });
    }

    // Removed from EVERY membership attribute that named them rather than from
    // the first one found. A person listed as both `member` and `memberUid` —
    // two clients, two conventions, one directory — would otherwise still hold
    // the role after a revoke that reported success, which is the worst shape a
    // permissions bug takes.
    const removed =
        hits.map(function (index) { return existing.members[index]; });
    const attributes = self.writableAttributes(existing);
    removed.forEach(function (member) {
      const key = Object.keys(attributes).filter(function (name2) {
        return name2.toLowerCase() === member.attribute.toLowerCase();
      })[0];
      if (!key) {
        return;
      }
      attributes[key] = attributes[key].filter(function (value) {
        return String(value) !== String(member.value);
      });
      if (!attributes[key].length) {
        delete attributes[key];
      }
    });

    const written = directory.writeGroupEntry(dn, attributes, 'console');
    // THE ROSTER'S OWN REFUSALS (#3072), answered with their code, and the
    // claim's key for `revokeOnce()`.
    if (!written.ok && (written.reason === 'security-roster-claim' ||
                        written.reason === 'last-security-administrator')) {
      log.debug("Leaving AdminRbac.revoke(). The roster refused: " +
                written.reason);
      // `reason` and `claimKey` are for `revokeOnce()`, which answers
      // neither (`SecurityRoster.writeWithClaim()`); 1135 carries neither.
      const answer: any = { ok: false, errors: written.errors };
      if (written.claimKey) {
        answer.reason = written.reason;
        answer.claimKey = written.claimKey;
      }
      return self.refused(written.reason === 'security-roster-claim'
        ? 'STS-ADMIN-1136' : 'STS-ADMIN-1135', answer);
    }
    if (!written.ok) {
      log.debug("Leaving AdminRbac.revoke(). The directory refused: " +
                written.reason);
      return self.refused('STS-ADMIN-0585',
                     { ok: false, errors: [self.refusalText(written, dn)],
                       reason: written.reason });
    }

    const nowEmpty = self.rosterEmpty();
    audit.record({
      action: 'admin.role.change', outcome: 'success', actor: actor,
      target: dn, channel: via === 'api' ? 'http' : 'internal',
      summary: name + ' was stripped of ' + role.label,
      detail: { role: role.id, username: name, via: via,
                values: removed.map(function (m) {
                  return m.attribute + ': ' + self.shown(m.value);
                }).join(', '),
                rosterNowEmpty: nowEmpty }
    });

    // A seeded bootstrap administrator who has signed in has CLOSED the open
    // window for good, so an empty roster no longer opens the console.
    const boot = nowEmpty ? self.bootstrapState() : null;
    const reopens = nowEmpty && config.value('admin.openWhenEmpty') &&
                    !(boot.seeded && boot.claimedAt) &&
                    self.windowOpensHere();
    log.debug("Leaving AdminRbac.revoke(). " + name + " no longer holds " +
              role.id + ".");
    return { ok: true, changed: true, role: role.id, username: name, dn: dn,
             removed: removed.length,
             message: name + ' no longer holds ' + role.label + ' — ' +
                      removed.length + ' membership value(s) removed from ' +
                      dn + '.' +
                      (nowEmpty
                        ? ' THAT WAS THE LAST GRANT ON THIS SERVICE. The ' +
                          'roster is empty again, so ' +
                          (reopens
                            ? 'this console is open to anybody who signs in ' +
                              'until somebody is granted a role.'
                            : 'nobody can use this console at all. POST ' +
                              '/admin-api/rbac/grant is the way back in.')
                        : '') };
  }

  // The present people a security roster group would still name once the
  // member values at `removing` are gone, by DN, lower-cased and sorted. A
  // dangling value holds nothing, so it counts for nobody.
  private holdersAfter(existing, removing: number[]): string[] {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.holdersAfter().");
    const gone = removing.map(function (index) {
      return String((existing.members[index] || {}).dn || '').toLowerCase();
    });
    const out: string[] = [];
    (existing.members || []).forEach(function (member, index) {
      const dn = String(member.dn || '').toLowerCase();
      if (!member.present || !dn || removing.indexOf(index) >= 0 ||
          gone.indexOf(dn) >= 0 || out.indexOf(dn) >= 0) {
        return;
      }
      out.push(dn);
    });
    out.sort();
    log.debug("Leaving AdminRbac.holdersAfter(). " + out.length);
    return out;
  }

  /**
   * Revokes a console role as `revoke()` does, through the Security
   * Administrator roster's claim across nodes when the directory asks for
   * it (`common/security_roster.ts`, rcbj 2026-12-19): of two removals of
   * the last two from one roster exactly one is made, the other refused
   * `STS-ADMIN-1136`.
   *
   * @param username - the person to take the role from
   * @param roleId - the role id
   * @param context - as for `revoke()`
   * @returns a promise of what `revoke()` answers
   */
  revokeOnce(username, roleId, context): Promise<any> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.revokeOnce(). role=" + roleId);
    const SecurityRoster = require('../common/security_roster');
    log.debug("Leaving AdminRbac.revokeOnce().");
    return SecurityRoster.writeWithClaim(function () {
      // The roster's realm is bound for a synchronous call only
      // (`inRosterRealm()`), and the second write runs after an await.
      return self.inRosterRealm((context || {}).realm, function () {
        return self.revoke(username, roleId, context);
      });
    }, function (sentence) {
      return self.refused('STS-ADMIN-1136', { ok: false,
                                              errors: [sentence] });
    });
  }

  private refusalText(written, dn) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.refusalText().");
    if (written.reason === 'notAGroup') {
      log.debug("Leaving AdminRbac.refusalText().");
      return 'There is already an entry at ' + dn + ' and it is not a group. ' +
             'Something wrote it — an ldapadd, a SCIM POST — and this ' +
             'console will not overwrite an entry it did not make. Delete ' +
             'it, or point the role at another cn on /admin/rbac.';
    }
    if (written.reason === 'noParent') {
      log.debug("Leaving AdminRbac.refusalText().");
      return 'There is no ' + written.parent + ' to put ' + dn +
             ' under. The groups container is created at startup, so ' +
             'something deleted it.';
    }
    if (written.reason === 'full') {
      log.debug("Leaving AdminRbac.refusalText().");
      return 'The directory holds its maximum number of entries ' +
             '(ldap.maxEntries), so the role group could not be created.';
    }
    log.debug("Leaving AdminRbac.refusalText().");
    return 'The directory refused to write ' + dn + ' (' + written.reason +
           ').';
  }

  // ---------------------------------------------------------------------------
  // WHO CAN BE CHOSEN, for the screen's person search (a `<select>` until
  // 2026-09-13; `admin-ui/CLAUDE.md` says why it is a search pane now).
  //
  // THE DIRECTORY'S PEOPLE, each marked where the console has also seen them
  // sign in. Until 2026-12-24 a name that had only been SEEN was offered as
  // well. A role is granted only to a person who exists (STS-ADMIN-0920), so
  // that offered a control whose one answer is a refusal: a client that got a
  // token by its own credentials is such a name, and stays one after it is
  // deleted. The two larger ways of building this list (a register on demand,
  // a windowed directory) already offered the directory's people alone.
  // ---------------------------------------------------------------------------
  /**
   * Lists the people who can be chosen on the role screen's search: the
   * directory's, since a role is granted to nobody else.
   * @param seen - the names the console's user list holds
   * @returns one row per name, sorted, marking which source holds it
   */
  candidates(seen) {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.candidates().");
    const out = new Map();
    const add = function (name, source) {
      log.debug("Entering add().");
      const value = String(name == null ? '' : name).trim();
      if (!value) {
        log.debug("Leaving add().");
        return;
      }
      const key = value.toLowerCase();
      if (!out.has(key)) {
        out.set(key, { username: value, inDirectory: false, seen: false });
      }
      out.get(key)[source] = true;
      log.debug("Leaving add().");
    };

    if (directory) {
      // A WINDOW ASKS THE STORE A PAGE (#359). This list is every person,
      // and on a window that is a synchronous walk of ou=users. The page
      // asks the store itself; a call that still arrives here answers
      // nothing rather than walking.
      let windowed = false;
      try {
        const ldap = require('../ldap/ldap_server');
        windowed = typeof ldap.directoryIsWindowed === 'function' &&
          ldap.directoryIsWindowed();
      } catch (e) {
        log.debug("Caught in AdminRbac.candidates(): " +
                  ((e && e.message) || e));
        windowed = false;
      }
      if (windowed) {
        log.debug("Leaving AdminRbac.candidates(). Windowed: the page " +
                  "asks the store.");
        return [];
      }
      // DNs, not entries (#352): the RDN is all this reads, and copying
      // every person's entry whole to read it was the page's cost.
      const dns = typeof directory.personDns === 'function'
        ? directory.personDns()
        : directory.allPersons().map(function (person) {
          return person.dn;
        });
      dns.forEach(function (dn) {
        // The RDN value, which is what `existingUserEntry()` matches a typed
        // name against — so what the search offers is what a grant will find.
        const rdn = String(dn).split(',')[0];
        const eq = rdn.indexOf('=');
        add(eq > 0 ? rdn.slice(eq + 1) : '', 'inDirectory');
      });
    }
    (seen || []).forEach(function (key) {
      if (!directory ||
          out.has(String(key == null ? '' : key).trim().toLowerCase())) {
        add(key, 'seen');
      }
    });

    const rows = Array.from(out.values()).filter(function (row) {
      // A name that cannot be spelt in a DN cannot be granted a role, so
      // offering it in the search would be offering a control that answers with
      // a refusal. They are still listed on /admin/users; this is a grant form.
      return !directory || directory.nameUsableInDn(row.username);
    });
    rows.sort(function (a, b) {
      return a.username.toLowerCase() < b.username.toLowerCase() ? -1 : 1;
    });
    log.debug("Leaving AdminRbac.candidates(). " + rows.length +
              " candidate(s).");
    return rows;
  }

  // ---------------------------------------------------------------------------
  // A CONSOLE NOBODY CAN REACH, SAID ONCE AT STARTUP (2026-09-22, #103).
  //
  // In product the window never opens, so a realm whose bootstrap
  // administrator was not seeded — seeding failed (`STS-ADMIN-0706`), or
  // `admin.bootstrapUsername` is empty — and whose roster names nobody has a
  // console that no browser can enter. That is the right answer rather than a
  // fault to paper over (the alternative is the window this change removed),
  // and it is recovered through `POST /admin-api/rbac/grant` with an
  // `admin:write` access token. But an operator must not discover it by being
  // refused, so `server.js` asks here after the bootstrap and a realm's create
  // asks after its seed, and this logs it at error level under its code.
  // Answers whether it did.
  // ---------------------------------------------------------------------------
  /**
   * Logs, at error level under its code, a console nobody can reach in product
   * mode: no bootstrap administrator was seeded and the roster names nobody.
   *
   * @returns true when it reported a closed console
   */
  reportClosedConsole() {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.reportClosedConsole().");
    if (!directory || self.windowOpensHere()) {
      log.debug("Leaving AdminRbac.reportClosedConsole(). " +
                (directory ? "The window opens here." : "No directory."));
      return false;
    }
    const state = self.bootstrapState();
    if (state.seeded || !self.rosterEmpty()) {
      log.debug("Leaving AdminRbac.reportClosedConsole(). Somebody may " +
                "enter.");
      return false;
    }
    log.error(errorCodes.tag('STS-ADMIN-0798') + 'admin_rbac: the console of ' +
              'the "' + self.boundRealmId() + '" realm is CLOSED TO ' +
              'EVERYBODY. It has no bootstrap administrator' +
              (state.username ? ' ("' + state.username + '" was not seeded)'
                              : ' (admin.bootstrapUsername is empty)') +
              ' and nobody holds a console role, and product mode never ' +
              'opens the console to whoever signs in. Grant somebody a role ' +
              'with POST /admin-api/rbac/grant and an access token carrying ' +
              'admin:write.');
    log.debug("Leaving AdminRbac.reportClosedConsole(). Reported.");
    return true;
  }

  // ---------------------------------------------------------------------------
  // The whole feature as one object, for the screen, for ?format=json and for
  // GET /admin-api/rbac. One builder so that the three cannot disagree — the
  // same rule /admin/scim follows about describing SCIM in the module that
  // implements it.
  // ---------------------------------------------------------------------------
  /**
   * Describes the whole feature as one object, for `/admin/rbac`, its JSON view
   * and `GET /admin-api/rbac`.
   *
   * @returns whether the roles are enforced, the roster, the grant count, the
   * bootstrap state and whether the console is open to anyone
   */
  describe() {
    const { log, config, mode, realms } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.describe().");
    const rows = self.roster();
    const out: any = {
      enforced: mode.gatesConsole(),
      openWhenEmpty: !!config.value('admin.openWhenEmpty'),
      available: !!directory,
      groupsDn: directory ? directory.groupsDn : '',
      usersDn: directory ? directory.usersDn : '',
      // WHOSE ROSTER THIS IS (2026-09-14, #32). The default realm's is the
      // SERVICE roster — its members administer every realm and the whole
      // service; any other realm's grants authority in that realm alone.
      realm: self.boundRealmId(),
      authority: self.boundRealmId() === realms.DEFAULT_ID ? 'service'
                                                           : 'realm',
      roles: rows,
      grantCount: rows.reduce(function (n, row) { return n + row.memberCount; },
                              0)
    };
    out.empty = out.grantCount === 0;
    // THE BOOTSTRAP ADMINISTRATOR (2026-09-13) — see bootstrapState(). Where
    // one was seeded, the console is open until it signs in; otherwise, while
    // the roster is empty, as before.
    const bootstrap = self.bootstrapState();
    out.bootstrap = { username: bootstrap.username, seeded: bootstrap.seeded,
                      claimedAt: bootstrap.claimedAt };
    const unclaimed = bootstrap.seeded ? !bootstrap.claimedAt : out.empty;
    // Said as one flag rather than left to the caller to compute from three,
    // because it is the sentence every surface has to render and three of them
    // computing it separately is three chances to say the door is shut while it
    // is open.
    // **AND ONLY WHERE THE MODE OPENS IT (#103)**: never in product, so this
    // is false there whatever `admin.openWhenEmpty` says.
    out.windowOpens = self.windowOpensHere();
    out.openToAnyone = out.enforced && unclaimed && out.openWhenEmpty &&
                       out.windowOpens;
    out.closedToEveryone = out.enforced && out.empty && !out.openToAnyone;
    // Product, before the bootstrap administrator's claim: its roles are
    // honoured from a password sign-in through this realm only, and only such
    // a sign-in claims the console.
    out.bootstrapPasswordRequired = out.enforced && !out.windowOpens &&
                                    bootstrap.seeded && !bootstrap.claimedAt;
    log.debug("Leaving AdminRbac.describe(). " + out.grantCount + " grant(s).");
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE PUBLIC FUNCTIONS, EACH TAKING THE REALM (2026-09-14, #32).
  //
  // `bound(fn, at)` answers a function that binds the realm found at argument
  // `at` for the call and then runs `fn` with the same arguments. The functions
  // above never re-bind — they read `directory` — so one of them calling
  // another stays in the realm its caller named.
  //
  // `grant()` and `revoke()` take it as `context.realm`, where their other
  // options already are.
  //
  // The signature says what the wrapper accepts (#50): the wrapped function's
  // arguments and then any number more, the realm among them, returning what
  // the wrapped function returns. It was JSDoc while this file was JavaScript.
  //
  // A method runs with `this`, so each wrapper applies the method to the
  // instance that built it.
  // ---------------------------------------------------------------------------
  private bound<F extends (...args: any[]) => any>(
      fn: F, at: number): (...args: any[]) => ReturnType<F> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.bound(). " + fn.name);
    log.debug("Leaving AdminRbac.bound().");
    return function () {
      const args = arguments;
      return self.inRosterRealm(args[at], function () {
        return fn.apply(self, args);
      });
    };
  }

  private inContextRealm<F extends (username: any, roleId: any,
                                    context?: any) => any>(
      fn: F): (username: any, roleId: any, context?: any) => ReturnType<F> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.inContextRealm(). " + fn.name);
    log.debug("Leaving AdminRbac.inContextRealm().");
    return function (username, roleId, context) {
      return self.inRosterRealm((context || {}).realm, function () {
        return fn.call(self, username, roleId, context);
      });
    };
  }

  // Whether a realm id names the SERVICE roster's realm — the default one,
  // which an empty or absent id also means here.
  /**
   * Answers whether a realm id names the service roster's realm, the default
   * one; an empty or absent id means it too.
   *
   * @param realmId - a realm id
   * @returns true for the default realm
   */
  isServiceRealm(realmId) {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering AdminRbac.isServiceRealm().");
    const id = self.realmIdOf(realmId);
    log.debug("Leaving AdminRbac.isServiceRealm().");
    return !id || id === realms.DEFAULT_ID;
  }

  // The public functions, each wrapped to take its realm — the table
  // `module.exports` was while this file was JavaScript.
  /**
   * Builds the public functions, each wrapped to bind the realm it is given.
   *
   * @returns the wrapper table the module's exports forward to
   */
  wrappers() {
    const { log } = this.deps;
    log.debug("Entering AdminRbac.wrappers().");
    const out = {
      available: this.bound(this.available, 0),
      roster: this.bound(this.roster, 0),
      rosterFor: this.bound(this.rosterFor, 1),
      rosterEmpty: this.bound(this.rosterEmpty, 0),
      seedBootstrapAdministrator: this.bound(this.seedBootstrapAdministrator,
                                             0),
      bootstrapState: this.bound(this.bootstrapState, 0),
      reportClosedConsole: this.bound(this.reportClosedConsole, 0),
      rolesOf: this.bound(this.rolesOf, 1),
      holdsSecurity: this.bound(this.holdsSecurity, 1),
      // #2733: what SCIM keeps out, each taking the realm.
      administers: this.bound(this.administers, 1),
      personValues: this.bound(this.personValues, 2),
      groupValues: this.bound(this.groupValues, 2),
      isSecurityGroup: this.bound(this.isSecurityGroup, 1),
      rolesOfGroupNamed: this.bound(this.rolesOfGroupNamed, 1),
      namesOfGroup: this.bound(this.namesOfGroup, 1),
      membersOfGroupNamed: this.bound(this.membersOfGroupNamed, 1),
      grant: this.inContextRealm(this.grant),
      revoke: this.inContextRealm(this.revoke),
      revokeOnce: this.inContextRealm(this.revokeOnce),
      candidates: this.bound(this.candidates, 1),
      describe: this.bound(this.describe, 0)
    };
    log.debug("Leaving AdminRbac.wrappers().");
    return out;
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`, which runs `AdminRbac.wire()`. The exports below are
// FACADES that forward to that instance, for the JavaScript that still calls
// this module through `require()`; the public functions still take the realm
// where they always did, through the wrapper table `wire()` builds. A process
// that never runs the root gets a default instance (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
type AdminRbacWrappers = ReturnType<AdminRbac['wrappers']>;

// Filled by `AdminRbac.wire()`, once, for whichever instance is installed.
let wrap: AdminRbacWrappers | null = null;

const slot = new InstanceSlot<AdminRbac>(
  'admin-ui/admin_rbac',
  () => new AdminRbac(AdminRbac.defaultDeps()),
  AdminRbac.wire,
  helpers.log);

// One wrapper, resolved at call time: `slot.get()` installs a default (and so
// fills `wrap`) when nothing has been installed yet.
function wrapped<K extends keyof AdminRbacWrappers>(
  name: K): AdminRbacWrappers[K] {
  helpers.log.debug("Entering wrapped(). " + String(name));
  // Runs on every call of the export, so no Entering/Leaving pair — the
  // hot-path exception the code style allows, stated here as it requires.
  const facade = function (...args: unknown[]): unknown {
    slot.get();
    const target = wrap[name] as unknown as (...inner: unknown[]) => unknown;
    return target.apply(null, args);
  };
  helpers.log.debug("Leaving wrapped().");
  return facade as unknown as AdminRbacWrappers[K];
}

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Who may use the admin console, and what they may do on it.
 *
 * Three roles, Admin Read, Admin Write and Security Administrator (write and
 * security each imply read), held as ordinary groups in the embedded
 * directory. The functions forward to the instance the
 * composition root installs, and each takes the realm it answers about.
 * @namespace
 */
export = {
  AdminRbac: AdminRbac,
  ROLES: AdminRbac.ROLES,
  ROLE_IDS: AdminRbac.ROLE_IDS,
  // #543: the roles namespace's routes and English, this module's part.
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: AdminRbac): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  roleFor: slot.forward('roleFor'),
  setDirectory: slot.forward('setDirectory'),
  available: wrapped('available'),
  roster: wrapped('roster'),
  rosterFor: wrapped('rosterFor'),
  rosterEmpty: wrapped('rosterEmpty'),
  // THE BOOTSTRAP ADMINISTRATOR (2026-09-13), one per realm since 2026-09-14.
  seedBootstrapAdministrator: wrapped('seedBootstrapAdministrator'),
  noteConsoleSignIn: slot.forward('noteConsoleSignIn'),
  bootstrapState: wrapped('bootstrapState'),
  // #103: how a console session was made, and a closed console reported.
  passwordSignIn: slot.forward('passwordSignIn'),
  reportClosedConsole: wrapped('reportClosedConsole'),
  rolesOf: wrapped('rolesOf'),
  // #645: what `common/security_operations.ts` asks, each taking the realm.
  holdsSecurity: wrapped('holdsSecurity'),
  // #2733: an administrator, kept out of SCIM.
  administers: wrapped('administers'),
  personValues: wrapped('personValues'),
  groupValues: wrapped('groupValues'),
  isSecurityGroup: wrapped('isSecurityGroup'),
  rolesOfGroupNamed: wrapped('rolesOfGroupNamed'),
  namesOfGroup: wrapped('namesOfGroup'),
  // #3279: what a held change of a role's group is judged by.
  membersOfGroupNamed: wrapped('membersOfGroupNamed'),
  grant: wrapped('grant'),
  revoke: wrapped('revoke'),
  // rcbj, 2026-12-19: the security role's revoke, claimed across nodes.
  revokeOnce: wrapped('revokeOnce'),
  candidates: wrapped('candidates'),
  describe: wrapped('describe'),
  isServiceRealm: slot.forward('isServiceRealm')
};
