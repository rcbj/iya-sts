// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: role_permissions.ts
//
// ===========================================================================
// A SCOPE IS A REQUEST; A ROLE IS WHAT AUTHORIZES IT (#303, part B of #88,
// 2026-09-27).
//
// #88's rule, in one sentence: an OAuth scope never grants authorization by
// itself. It names what a client is ASKING for. Whether it is issued is the
// SUBJECT's authorization — a person's, or an application's own on
// `client_credentials` — and a role is where that authorization is written
// down: `rolePermission` on a role entry names the permissions a holder may
// be issued (`common/roles.js`).
//
// **WHICH PERMISSIONS THIS APPLIES TO IS THE RESOURCE'S CHOICE (#88 decision
// 1).** Two kinds:
//
//   * NATIVE permissions of this service, named in its own convention rather
//     than as base + name (rcbj's decision 1 on #303): `admin:read`,
//     `admin:write` and `admin:security`, authorized by the console roles
//     ADMIN_READ, ADMIN_WRITE and SECURITY_ADMIN, `ssf.read` and `ssf.manage`,
//     authorized by the
//     ordinary native roles SSF_READ and SSF_MANAGE, and since #1030
//     `report:use` and `report:admin`, authorized by REPORT_USE and
//     REPORT_ADMIN. Always gated — the management API, the transmitter and
//     the report API are this service's own resources and they opted in by
//     being written this way. SSF_READ and SSF_MANAGE are not the console
//     roster: a person is issued one only while they belong to the role's
//     group and the application is a member, and an application's own
//     token only while the application is a member. SSF_MANAGE does not
//     authorize `ssf.read`. The report roles are held through their groups
//     or as a member, with no condition on the application (`roles.js`),
//     and since #1038 by a person on the console roster (`heldRoles()`).
//   * APPLICATION permissions — a resource's `oauthPermissionBaseUri` +
//     `oauthPermission` name — gated only where that resource lists the name
//     in `oauthRoleGatedPermission`. Every other scope, `openid` and a
//     permission nobody gated among them, is issued under the rules it
//     always had.
//
// **NARROWED, NOT REFUSED — until nothing is left (#88 decision 2).** RFC
// 6749 section 3.3 lets an authorization server issue less than was asked
// for, and the token response's `scope` says what was. A gated permission
// the subject's roles do not authorize is taken off and audited
// (STS-ADMIN-0821); a request that asked for nothing else is refused
// `invalid_scope` (STS-ADMIN-0822) by its caller, in its own protocol shape.
//
// **WHICH ROLES A SUBJECT HOLDS is `roles.rolesOf()`'s answer — with one
// exception, the console roles for a PERSON (rcbj's decision 2 on #303).**
// ADMIN_READ and ADMIN_WRITE are held by people through the console roster,
// `admin-ui/admin_rbac.ts`, which is the same answer the console's own gate
// gets: development's open console grants both (the API is the console's
// machine door, rule 7), and the bootstrap administrator before its claim in
// product holds neither — its roles open the console alone, from a password
// session, and at issuance a subject is a name (#103). An APPLICATION holds
// them as it holds any role, by being a member (decision 3): declaring the
// scope is no longer enough.
//
// **AND IT IS ASKED AGAIN WHERE A TOKEN IS USED (decision 4).**
// `mgmt-api/admin_api.ts`'s gate passes the access-control policy the roles
// the token's subject holds NOW, less any role whose permissions the token
// does not carry — held ∩ carried — so a role revoked after the token was
// minted stops working at once rather than when the token expires, and a
// token carrying only `admin:read` does not become Admin Write because its
// subject holds that too (`effectiveRoles()`). The XACML document is
// unchanged: it still asks for ADMIN_READ or ADMIN_WRITE.
//
// **AND THE PIP ASKS IT FOR A SUBJECT NO TOKEN CAME WITH.** A SAML assertion,
// a Kerberos ticket or a client_id carries no scopes; a policy deciding on
// roles for one gets them from `xacml/xacml_pip.ts`, which answers the role
// designator with `configuredRolesOf()` — so the remote PEP decides on the
// same roles issuance does.
//
// ---------------------------------------------------------------------------
// A LIBRARY (rule 3). It registers nothing, and everything it requires is a
// library: `roles.js` (a leaf), `applications.js`, `realms.js`, `audit.js`,
// and `admin-ui/admin_rbac.ts`, which `common/cert_enrollment.ts` and
// `debugger/debugger_access.ts` require the same way. So `oauth2.ts` at 9,
// `mgmt-api/admin_api.ts` at 19 and `xacml/xacml_pip.ts` at 23c require it
// without moving a route or closing a cycle.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50) — `debugger/debugger_access.ts`'s shape: the
// modules it uses arrive through its constructor, the composition root
// builds the instance, and the exports below are facades forwarding to it.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
const { log } = helpers;
import realms = require('./realms');
import roles = require('./roles');
import applications = require('./applications');
import audit = require('./audit');
import adminRbac = require('../admin-ui/admin_rbac');
// THE ISSUANCE GATE (#304): the per-scope question goes to the issuance
// policy through it. A leaf library, as this file's other imports are.
import gate = require('./issuance_gate');
// The fact shapes and the attribute ids of the per-scope question (#305) — a
// library of the engine's, requiring no route and no slot.
import scopeVerdicts = require('../xacml/xacml_scope_verdicts');

/**
 * The error code audited when a gated permission is taken off a grant.
 */
const NARROWED_CODE = 'STS-ADMIN-0821';
/**
 * The error code of a grant refused `invalid_scope` because narrowing left
 * nothing.
 */
const EMPTIED_CODE = 'STS-ADMIN-0822';
/**
 * The error code of a token whose gated permission no held role authorizes
 * any longer, at the management API.
 */
const WITHDRAWN_CODE = 'STS-API-0125';

// ---------------------------------------------------------------------------
// THE READ PERMISSIONS (#2168, ASVS 5.0.0 10.2.3): a scope that reads what
// broader ones read and write, authorized by any role that authorizes one of
// them. The reports application signs in with `report:read` and asks a
// second authorization for `report:use` or `report:admin` the first time it
// writes; `/report-api` takes `report:read` on a read and never on a write.
// ---------------------------------------------------------------------------
const READ_PERMISSIONS: Record<string, string[]> = Object.freeze({
  'report:read': ['report:use', 'report:admin']
}) as Record<string, string[]>;

interface RolePermissionsDeps {
  log: typeof log;
  realms: typeof realms;
  roles: typeof roles;
  applications: typeof applications;
  audit: typeof audit;
  adminRbac: typeof adminRbac;
  // Whether a person owns anything (#607), asked lazily: the owner roles
  // are computed from it.
  ownsAnything: (username: string) => boolean;
}

// The admin console's own client, whose issuance is a sign-in to the console
// (`noteConsoleSignIn()`, #446). `common/applications.js` seeds it in every
// realm under this identifier.
const CONSOLE_CLIENT_ID = 'sts-admin-console';

// Who a decision is about: `roles.rolesOf()`'s context, less the scopes.
interface Subject {
  kind?: string;
  name?: string;
  authenticated?: boolean;
  // #1072: the sign-on session whose chosen dynamic roles are held, and
  // the applications whose choice applies (`roles.js`).
  sessionId?: string;
  selectionApplications?: string[];
}

// What `heldRoles()` answers.
interface Held {
  // Every role the subject holds: the built-in ones that apply and the
  // configured ones.
  all: string[];
  // The configured ones alone — what can authorize a permission.
  configured: string[];
  // Why a console role a person might expect is not held; '' otherwise.
  why: string;
}

// What `narrowScope()` answers.
interface Narrowed {
  // The scope to grant.
  scope: string;
  // The gated permissions taken off, in the order they were asked for.
  removed: string[];
  // True when something was taken off and nothing at all is left.
  emptied: boolean;
  // Why, for an error_description; '' when nothing was taken off.
  why: string;
}

/**
 * Decides which gated permissions a subject's roles authorize: at issuance,
 * where a scope is narrowed, and again where a token is used.
 *
 * A scope is a request; a role is what authorizes it (#88, #303). Native
 * permissions (`admin:read`, `admin:write`, `ssf.read`, `ssf.manage`) are
 * always gated; an application permission only where its resource lists it
 * in `oauthRoleGatedPermission`.
 */
class RolePermissions {
  /**
   * The report roles a console roster entry carries (#1038): each pair is a
   * roster key (`read`, `write`) and a role it brings.
   */
  static readonly REPORT_ROLES_OF_ROSTER = Object.freeze([
    { consoleRole: 'write', role: 'REPORT_ADMIN' },
    { consoleRole: 'write', role: 'REPORT_USE' },
    { consoleRole: 'read', role: 'REPORT_USE' }
  ]);

  /**
   * Builds the instance over its dependencies.
   *
   * @param deps - the logger, `realms`, `roles`, `applications`, `audit` and
   *   the console roster (`admin_rbac`)
   */
  constructor(private readonly deps: RolePermissionsDeps) {
    deps.log.debug("Entering RolePermissions.constructor().");
    deps.log.debug("Leaving RolePermissions.constructor().");
  }

  // What the composition root passes, from the real modules.
  /**
   * Returns the dependencies the composition root builds the instance with.
   *
   * @returns the real modules
   */
  static defaultDeps(): RolePermissionsDeps {
    helpers.log.debug("Entering RolePermissions.defaultDeps().");
    helpers.log.debug("Leaving RolePermissions.defaultDeps().");
    return { log: log, realms: realms, roles: roles,
             applications: applications, audit: audit, adminRbac: adminRbac,
             ownsAnything: function ownsAnything(username: string): boolean {
               log.debug("Entering ownsAnything().");
               log.debug("Leaving ownsAnything().");
               return require('./ownership').ownsAnything(username);
             } };
  }

  // The values of a space-delimited scope.
  /**
   * Splits a space-delimited scope into its values.
   *
   * @param scope - the scope string (anything else is stringified)
   * @returns the non-empty values
   */
  static split(scope: unknown): string[] {
    helpers.log.debug("Entering RolePermissions.split().");
    helpers.log.debug("Leaving RolePermissions.split().");
    return String(scope == null ? '' : scope).split(/\s+/).filter(Boolean);
  }

  // Run `fn` in the named realm, or in the ambient one when none is named or
  // the name is not a realm.
  private inRealm<T>(realmId: string | undefined, fn: () => T): T {
    const { log, realms } = this.deps;
    log.debug("Entering RolePermissions.inRealm().");
    const realm = realmId ? realms.get(realmId) : null;
    log.debug("Leaving RolePermissions.inRealm().");
    return realm ? realms.run(realm, fn) : fn();
  }

  // ---------------------------------------------------------------------------
  // isGated(value) — whether a requested scope value is a permission that
  // needs a role: a native one (a console role's permission, or ssf.read
  // or ssf.manage), or an application permission its resource listed in
  // `oauthRoleGatedPermission`. Asked in the ambient realm, whose registry
  // defines the permission. ssf.read and ssf.manage are not the console
  // roster; narrowScope() keeps a role that authorizes them only while the
  // application is a member and, for a person, only while they belong to
  // the role's group.
  // ---------------------------------------------------------------------------
  /**
   * Tells whether a scope value is a permission that needs a role, in the
   * ambient realm; a registry that cannot be read gates nothing new.
   *
   * @param value - one scope value
   * @returns true for a native permission or a gated application permission
   */
  isGated(value: string): boolean {
    const { log, roles, applications } = this.deps;
    log.debug("Entering RolePermissions.isGated().");
    // THE NATIVE PERMISSIONS (#303, #309): admin:read, admin:write,
    // device:compliance, ssf.read and ssf.manage, each authorized by its
    // native role — and since #607 owner:read and owner:write, each by its
    // computed owner role.
    const permissionOf = function (row: { permission: string }): string {
      log.debug("Entering permissionOf().");
      log.debug("Leaving permissionOf().");
      return row.permission;
    };
    // And since #1827 `xacml:pep-audit`, by REMOTE_PEPS: every built-in role
    // that authorizes a permission, not only the owner pair.
    // And since #2168 a read permission, gated as what it reads for is.
    const native = roles.NATIVE_ROLES.map(permissionOf)
      .concat(roles.AUTHORIZING_BUILT_INS.map(permissionOf))
      .concat(Object.keys(READ_PERMISSIONS))
      .indexOf(value) >= 0;
    if (native) {
      log.debug("Leaving RolePermissions.isGated(). Native.");
      return true;
    }
    let found = null;
    try {
      found = applications.roleGatingFor(value);
    } catch (e) {
      // A registry that cannot be read gates nothing new: the permission is
      // then issued under the rules it always had, which is what an ungated
      // one is. Recorded, because a gate silently open is worth seeing.
      log.debug("Caught in RolePermissions.isGated(): " +
                ((e && e.message) || e));
      found = null;
    }
    const gated = !!(found && found.gated);
    log.debug("Leaving RolePermissions.isGated(). " + gated);
    return gated;
  }

  // Whether any value of a scope is gated — the cheap test every grant takes
  // before anything is looked up.
  /**
   * Tells whether any value of a scope is gated: the cheap test every grant
   * takes before anything is looked up.
   *
   * @param scope - a space-delimited scope
   * @returns true when at least one value is gated
   */
  asksForGated(scope: unknown): boolean {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering RolePermissions.asksForGated().");
    const asked = RolePermissions.split(scope).some(function (one) {
      return self.isGated(one);
    });
    log.debug("Leaving RolePermissions.asksForGated(). " + asked);
    return asked;
  }

  // ---------------------------------------------------------------------------
  // AN APPLICATION'S PERMISSION COMES FROM A ROLE (#551, 2026-10-10).
  //
  // A permission a resource application exposes (`oauthPermissionBaseUri`
  // plus a name) is DELEGATED to a client by `oauthDelegatedPermission`, and
  // a delegated permission is exercised on a signed-in person's behalf. With
  // no person — a client_credentials token, whose subject is the client —
  // the client needs the permission for ITSELF, and that is a role it holds
  // whose `rolePermission` authorizes it (#303, #310), whether or not the
  // resource gates the permission with `oauthRoleGatedPermission`. So for an
  // APPLICATION subject every application permission is asked about here,
  // with the fact `scope-application-permission`, and the issuance policy's
  // `application-permission-not-authorized` drops one no held role
  // authorizes (STS-OAUTH-0957). A person's permissions are unchanged.
  // ---------------------------------------------------------------------------
  /**
   * Tells whether a scope value is an application permission (a resource's
   * base URI plus a name) that the role check takes for an application
   * subject (#551): defined by an application, and not already gated.
   *
   * @param value - one scope value
   * @returns true for an ungated application permission
   */
  isApplicationPermission(value: string): boolean {
    const { log, applications } = this.deps;
    log.debug("Entering RolePermissions.isApplicationPermission().");
    let found = null;
    try {
      found = applications.forPermission(value);
    } catch (e) {
      // A registry that cannot be read names no permission: the value is
      // then an ordinary scope, decided by the rules every scope has.
      log.debug("Caught in RolePermissions.isApplicationPermission(): " +
                ((e && e.message) || e));
      found = null;
    }
    const answer = !!found && !this.isGated(value);
    log.debug("Leaving RolePermissions.isApplicationPermission(). " + answer);
    return answer;
  }

  /**
   * Tells whether a scope asks for anything the role check decides for this
   * subject: a gated permission for anybody, and for an application subject
   * any application permission as well (#551).
   *
   * @param scope - a space-delimited scope
   * @param subject - `{ kind, name, authenticated }`
   * @returns true when narrowScope() has something to decide
   */
  asksFor(scope: unknown, subject: Subject): boolean {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering RolePermissions.asksFor().");
    if (self.asksForGated(scope)) {
      log.debug("Leaving RolePermissions.asksFor(). A gated permission.");
      return true;
    }
    const asked = !!subject && subject.kind === 'application' &&
      RolePermissions.split(scope).some(function (one) {
        return self.isApplicationPermission(one);
      });
    log.debug("Leaving RolePermissions.asksFor(). " + asked);
    return asked;
  }

  // ---------------------------------------------------------------------------
  // heldRoles(subject, realmId) — the roles the subject holds NOW, in the
  // named realm (the ambient one by default). See the header for the console
  // roles and a person.
  // ---------------------------------------------------------------------------
  /**
   * Returns the roles a subject holds now, in the named realm or the ambient
   * one.
   *
   * For a person the console roles come from the console roster rather than
   * the groups, and a roster that cannot be read grants none; an
   * unauthenticated or unnamed subject holds no configured role.
   * @param subject - `{ kind, name, authenticated }`
   * @param realmId - optional realm id; the ambient realm when absent or
   *   unknown
   * @returns `{ all, configured, why }`: every role held, the configured ones,
   *   and why a console role is not held ('' otherwise)
   */
  heldRoles(subject: Subject, realmId?: string): Held {
    const { log, roles, adminRbac, realms } = this.deps;
    log.debug("Entering RolePermissions.heldRoles().");
    const who = subject || {};
    const name = String(who.name || '').trim();
    const kind = who.kind === 'application' ? 'application' : 'user';
    const self = this;
    return this.inRealm(realmId, function () {
      // `ids` (#310): an application's role by its full
      // `<role>@<application>`, the name its rolePermission is keyed by and
      // the PIP answers.
      const everything = roles.rolesOf({ kind: kind, name: name,
                                         authenticated: who.authenticated !==
                                                        false,
                                         ids: true,
                                         // #1072: the session's choice.
                                         sessionId: who.sessionId || '',
                                         selectionApplications:
                                           who.selectionApplications ||
                                           undefined });
      const builtIn = everything.filter(function (one) {
        return roles.isBuiltIn(one);
      });
      if (!name || (kind === 'user' && who.authenticated === false)) {
        log.debug("Leaving RolePermissions.heldRoles(). Nobody, or not " +
                  "authenticated: no configured role.");
        return { all: builtIn, configured: [],
                 why: name ? name + ' did not authenticate'
                           : 'nobody is named as the subject' };
      }
      let configured = everything.filter(function (one) {
        return !roles.isBuiltIn(one);
      });
      let why = '';
      if (kind === 'user') {
        // THE CONSOLE ROLES FROM THE ROSTER, replacing whatever the groups
        // alone answered — see the header.
        configured = configured.filter(function (one) {
          return !roles.isConsoleRole(one);
        });
        let roster = null;
        try {
          roster = adminRbac.rolesOf(name, realms.currentId());
        } catch (e) {
          // A roster that cannot be read grants no console role: this is the
          // door to the management API, and it does not open because the
          // directory failed.
          log.debug("Caught in RolePermissions.heldRoles(): " +
                    ((e && e.message) || e));
          roster = null;
        }
        if (roster && roster.claimPending === true) {
          why = name + ' is the bootstrap administrator and has not yet ' +
                'claimed the admin console by signing in to it with its ' +
                'password; until it has, its roles open the console alone';
        } else if (roster) {
          roles.CONSOLE_ROLES.forEach(function (row) {
            if (roster[row.consoleRole] === true) {
              configured.push(row.name);
            }
          });
          // THE REPORT ROLES COME WITH THE ROSTER (#1038, rcbj 2026-10-27:
          // "The admin user for the default domain should have /report
          // access in all realms. The realm admins should have report
          // access in their realms."). This reverses #1030's "a console
          // administrator is NOT a report administrator by holding the
          // console roster": Admin Write holds REPORT_ADMIN and
          // REPORT_USE, Admin Read holds REPORT_USE, in the realm whose
          // roster says so — the groups still grant them to anybody else.
          // A service administrator's reach into OTHER realms is the
          // report API's (`report/report_api.ts`), as `/admin-api`'s is.
          RolePermissions.REPORT_ROLES_OF_ROSTER.forEach(function (pair) {
            if (roster[pair.consoleRole] === true &&
                configured.indexOf(pair.role) < 0) {
              configured.push(pair.role);
            }
          });
          if (!roster.read) {
            why = name + ' holds no role on the ' +
                  'console roster of the realm "' + realms.currentId() + '"';
          } else if (!roster.write) {
            why = name + ' holds Admin Read but not Admin Write on the ' +
                  'console roster of the realm "' + realms.currentId() + '"';
          }
        } else {
          why = 'the console roster of the realm "' + realms.currentId() +
                '" could not be read';
        }
        // THE OWNER ROLES (#607): computed — rcbj's decision 2 — from
        // whether anything in this realm names the person or a group of
        // theirs as an owner, NOW. They are built-in roles that authorize a
        // permission, so they go with the configured ones: what can
        // authorize is what this list is.
        let owns = false;
        try {
          owns = self.deps.ownsAnything(name);
        } catch (e) {
          // Not knowing whether somebody owns anything owns them nothing.
          log.debug("Caught in RolePermissions.heldRoles(): " +
                    ((e && e.message) || e));
          owns = false;
        }
        if (owns) {
          roles.OWNER_ROLES.forEach(function (row) {
            if (configured.indexOf(row.name) < 0) {
              configured.push(row.name);
            }
          });
        }
      }
      // A BUILT-IN ROLE THAT AUTHORIZES A PERMISSION AND IS HELD BY WHAT
      // THE SUBJECT IS (#1827): REMOTE_PEPS, by being in the group
      // `roles.remotePepGroup` names, which `rolesOf()` has just read from
      // the directory. It goes with the configured ones for the owner
      // roles' reason above — what can authorize is what this list is —
      // and the owner roles are not among them here, because `rolesOf()`
      // is not told what anybody owns.
      roles.AUTHORIZING_BUILT_INS.forEach(function (row) {
        if (builtIn.indexOf(row.name) >= 0 &&
            configured.indexOf(row.name) < 0) {
          configured.push(row.name);
        }
      });
      log.debug("Leaving RolePermissions.heldRoles(). " +
                (configured.join(', ') || 'no configured role'));
      // Once each: REMOTE_PEPS is in both lists now (#1827).
      return { all: builtIn.concat(configured.filter(function (one) {
                 return builtIn.indexOf(one) < 0;
               })), configured: configured,
               why: why };
    });
  }

  // ---------------------------------------------------------------------------
  // THE BOOTSTRAP ADMINISTRATOR'S CLAIM, AT ISSUANCE (#446, 2026-10-05).
  //
  // The bootstrap administrator holds its console roles only once it has
  // CLAIMED the console (#103): signed in to it, and in product with a
  // password this service verified. The server-rendered console made that
  // claim itself, from its own callback, on the first request of its session
  // (`admin-ui/admin_rbac.ts`'s `noteConsoleSignIn()`). A console that is a
  // static client of `/admin-api` has no callback on the server, and until
  // the claim is made `heldRoles()` above gives that account no console role
  // — so the authorization endpoint would narrow `admin:read` and
  // `admin:write` off the very token the console needs, and nobody could
  // ever make the claim.
  //
  // So the claim is made HERE, by the authorization endpoint, when the
  // CONSOLE'S OWN CLIENT asks for a gated permission for somebody: that is
  // the moment a sign-in to the console happens, as the callback was. It is
  // the same function and so the same rule — in product only a `pwd` sign-in
  // this service itself vouched for claims anything, and any other sign-in
  // as that account claims nothing and is then narrowed as before.
  //
  // ONLY THE CONSOLE'S CLIENT. Another application asking for `admin:read`
  // on the bootstrap administrator's session is not a sign-in to the
  // console, and must not close the window or be handed the roles.
  // ---------------------------------------------------------------------------
  /**
   * Makes the bootstrap administrator's claim of the console when the
   * console's own client is being issued a gated permission for them.
   *
   * @param subject - `{ kind, name, authenticated }`
   * @param signIn - `{ clientId, amr, signInAuthority }`: the client asking,
   *   how the person authenticated and who vouched for it
   * @returns true when this call closed the bootstrap window
   */
  noteConsoleSignIn(subject: Subject, signIn: any): boolean {
    const { log, adminRbac, realms } = this.deps;
    log.debug("Entering RolePermissions.noteConsoleSignIn().");
    const who = subject || {};
    const how = signIn || {};
    if (String(how.clientId || '') !== CONSOLE_CLIENT_ID ||
        who.kind === 'application' || who.authenticated === false ||
        !String(who.name || '').trim()) {
      log.debug("Leaving RolePermissions.noteConsoleSignIn(). Not a " +
                "sign-in to the console.");
      return false;
    }
    let closed = false;
    try {
      closed = adminRbac.noteConsoleSignIn(String(who.name), {
        derivedFromRealm: realms.currentId(),
        amr: Array.isArray(how.amr) ? how.amr.slice(0) : [],
        signInAuthority: String(how.signInAuthority || '')
      }, realms.DEFAULT_ID) === true;
    } catch (e) {
      // A roster that cannot be written claims nothing: the narrowing that
      // follows then gives the account no console role, which is the safe
      // direction.
      log.debug("Caught in RolePermissions.noteConsoleSignIn(): " +
                ((e && e.message) || e));
      closed = false;
    }
    log.debug("Leaving RolePermissions.noteConsoleSignIn(). " +
              (closed ? 'Claimed.' : 'Nothing claimed.'));
    return closed;
  }

  // ---------------------------------------------------------------------------
  // conferredOn(subject, clientId) — THE ROLES A CLIENT CONFERS (#454).
  //
  // The third way of holding a role. A person holds a role as a member or
  // through the console roster, an application as a member for its own
  // `client_credentials` token, and — this — a PERSON holds every role the
  // client they signed in through names them in `roleConferredBy`, on that
  // client's token and no other. It is read in the ambient realm, which is
  // the realm that issues the token or, at a resource server, the one that
  // issued it (`effectiveRoles()` runs this inside `inRealm()`).
  //
  // **NOT FOR AN APPLICATION'S OWN TOKEN**: a client conferring a role on
  // itself would be a membership nobody wrote down. And not for a subject
  // that did not authenticate or has no name, who holds no configured role.
  // ---------------------------------------------------------------------------
  /**
   * Returns the roles a client confers on the person a token is for.
   *
   * @param subject - `{ kind, name, authenticated }`
   * @param clientId - the client the person signed in through
   * @returns the role names; empty for an application or an anonymous subject
   */
  conferredOn(subject: Subject, clientId: unknown): string[] {
    const { log, roles } = this.deps;
    log.debug("Entering RolePermissions.conferredOn().");
    const who = subject || {};
    const client = String(clientId == null ? '' : clientId);
    if (!client || who.kind === 'application' || who.authenticated === false ||
        !String(who.name || '').trim()) {
      log.debug("Leaving RolePermissions.conferredOn(). Nothing conferred.");
      return [];
    }
    const out = roles.conferredBy(client);
    log.debug("Leaving RolePermissions.conferredOn(). " + out.length +
              " role(s).");
    return out;
  }

  // The configured roles of a subject, for the PIP's role designator. The
  // built-in ones are left out: they are facts about the REQUEST (who
  // authenticated, over what) that a PIP naming a subject cannot know, and
  // the PEP asserts them where it can.
  /**
   * Returns only the configured roles a subject holds, for the XACML PIP's
   * role designator; the built-in roles are facts about a request it cannot
   * know.
   *
   * @param subject - `{ kind, name, authenticated }`
   * @param realmId - optional realm id
   * @returns the configured role names
   */
  configuredRolesOf(subject: Subject, realmId?: string): string[] {
    const { log } = this.deps;
    log.debug("Entering RolePermissions.configuredRolesOf().");
    const held = this.heldRoles(subject, realmId).configured;
    log.debug("Leaving RolePermissions.configuredRolesOf(). " + held.length);
    return held;
  }

  // What each configured role authorizes, by name, in the ambient realm: the
  // register's `rolePermission` (a console role's is fixed there).
  private permissionsByRole(): Record<string, string[]> {
    const { log, roles } = this.deps;
    log.debug("Entering RolePermissions.permissionsByRole().");
    const out: Record<string, string[]> = {};
    roles.all().forEach(function (row) {
      out[row.name] = row.permissions.slice(0);
    });
    // A native role authorizes its permission even in a realm whose entry
    // was deleted by hand: for a person a console role is held through the
    // roster, and the roster's answer must not depend on the entry being
    // there.
    roles.NATIVE_ROLES.forEach(function (row) {
      out[row.name] = [row.permission];
    });
    // A READ PERMISSION (#2168) is authorized by whatever authorizes one of
    // the permissions it reads for — `report:read` by REPORT_USE and by
    // REPORT_ADMIN, or by a configured role that authorizes either — so
    // no role entry changes, and the role a reader holds is the role their
    // reads are decided on.
    Object.keys(out).forEach(function (role) {
      Object.keys(READ_PERMISSIONS).forEach(function (reader) {
        const covers = READ_PERMISSIONS[reader].some(function (one) {
          return out[role].indexOf(one) >= 0;
        });
        if (covers && out[role].indexOf(reader) < 0) {
          out[role].push(reader);
        }
      });
    });
    // And the built-in roles that authorize one (#607's two owner roles,
    // #1827's REMOTE_PEPS), each authorizing its own. REMOTE_PEPS has two
    // rows since the PEP's token credential (`xacml:pep-audit`,
    // `xacml:pep`), so a row ADDS to what an earlier row of the same role
    // put here rather than replacing it.
    const seen: string[] = [];
    roles.AUTHORIZING_BUILT_INS.forEach(function (row) {
      if (seen.indexOf(row.name) < 0) {
        seen.push(row.name);
        out[row.name] = [];
      }
      if (out[row.name].indexOf(row.permission) < 0) {
        out[row.name].push(row.permission);
      }
    });
    log.debug("Leaving RolePermissions.permissionsByRole().");
    return out;
  }

  // Whether a role that authorizes an SSF permission may stand for it on
  // this grant. Every other role stands. SSF_READ and SSF_MANAGE stand only
  // for their own permission, and only while the client is a member of the
  // role. A person must also belong to one of the role's groups. A direct
  // user member and a conferring client do not stand in for the group.
  // An application's own token needs no group.
  private ssfRoleStands(role: string, value: string, who: Subject,
                        clientId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering RolePermissions.ssfRoleStands().");
    const stands = this.ssfRoleCheck(role, value, who, clientId).stands;
    log.debug("Leaving RolePermissions.ssfRoleStands(). " + stands);
    return stands;
  }

  // ssfRoleStands()'s answer with the reason a role does not stand, for the
  // STS-ADMIN-0821 row: which of the two halves is missing.
  private ssfRoleCheck(role: string, value: string, who: Subject,
                       clientId: string): { stands: boolean; why: string } {
    const { log, roles } = this.deps;
    log.debug("Entering RolePermissions.ssfRoleCheck().");
    const native = roles.NATIVE_ROLES.filter(function (row) {
      return row.name === role;
    })[0];
    if (!native || (native.name !== 'SSF_READ' &&
                    native.name !== 'SSF_MANAGE')) {
      log.debug("Leaving RolePermissions.ssfRoleCheck(). Not an SSF role.");
      return { stands: true, why: '' };
    }
    if (native.permission !== value) {
      log.debug("Leaving RolePermissions.ssfRoleCheck(). Another " +
                "permission.");
      return { stands: false,
               why: role + ' does not authorize ' + value };
    }
    const client = String(clientId || '');
    if (!client) {
      log.debug("Leaving RolePermissions.ssfRoleCheck(). No client.");
      return { stands: false,
               why: 'no client is named, and ' + role + ' needs the ' +
                    'client to be a member' };
    }
    let row = null;
    try {
      row = roles.read(role);
    } catch (e) {
      log.debug("Caught in RolePermissions.ssfRoleCheck(): " +
                ((e && (e as Error).message) || e));
      row = null;
    }
    if (!row) {
      log.debug("Leaving RolePermissions.ssfRoleCheck(). No role.");
      return { stands: false,
               why: 'the role ' + role + ' could not be read' };
    }
    const mapped = (row.applications || []).some(function (one: string) {
      return String(one).toLowerCase() === client.toLowerCase();
    });
    if (!mapped) {
      log.debug("Leaving RolePermissions.ssfRoleCheck(). The application " +
                "is not a member.");
      return { stands: false,
               why: 'the application "' + client + '" is not a member of ' +
                    'the role ' + role };
    }
    if (who.kind === 'application') {
      log.debug("Leaving RolePermissions.ssfRoleCheck(). The " +
                "application's own token.");
      return { stands: true, why: '' };
    }
    let groups: string[] = [];
    try {
      groups = typeof roles.groupsOf === 'function'
        ? roles.groupsOf(String(who.name || '')) || [] : [];
    } catch (e) {
      log.debug("Caught in RolePermissions.ssfRoleCheck(): " +
                ((e && (e as Error).message) || e));
      groups = [];
    }
    const lower = groups.map(function (one) {
      return String(one).toLowerCase();
    });
    const roleGroups: string[] = (row.groups || []).map(String);
    const inGroup = roleGroups.some(function (group: string) {
      return lower.indexOf(group.toLowerCase()) >= 0;
    });
    log.debug("Leaving RolePermissions.ssfRoleCheck(). " + inGroup);
    return { stands: inGroup,
             why: inGroup ? '' : String(who.name || 'the person') +
               ' is in none of the groups of the role ' + role + ' (' +
               (roleGroups.join(', ') || 'it lists none') + ')' };
  }

  // Why one gated permission was taken off, for the STS-ADMIN-0821 row.
  // `held.why` is about the console roster, so it explains admin:read and
  // admin:write only, unless nobody authenticated, which explains every
  // value. An SSF permission names the half of its role that is missing.
  private whyRemoved(value: string, held: Held, who: Subject,
                     clientId: string): string {
    const { log, roles } = this.deps;
    log.debug("Entering RolePermissions.whyRemoved().");
    const name = String(who.name || '').trim();
    const nobody = !name ||
      (who.kind !== 'application' && who.authenticated === false);
    if (held.why && nobody) {
      log.debug("Leaving RolePermissions.whyRemoved(). Nobody " +
                "authenticated.");
      return held.why;
    }
    const onRoster = roles.CONSOLE_ROLES.some(function (row: any) {
      return row.permission === value;
    });
    if (onRoster && held.why) {
      log.debug("Leaving RolePermissions.whyRemoved(). The roster.");
      return held.why;
    }
    const ssf = roles.NATIVE_ROLES.filter(function (row: any) {
      return row.permission === value &&
             (row.name === 'SSF_READ' || row.name === 'SSF_MANAGE');
    })[0];
    if (ssf) {
      const check = this.ssfRoleCheck(ssf.name, value, who, clientId);
      if (!check.stands) {
        log.debug("Leaving RolePermissions.whyRemoved(). An SSF role.");
        return check.why;
      }
    }
    log.debug("Leaving RolePermissions.whyRemoved(). No role.");
    return (name || 'an unnamed subject') + ' holds no role authorizing ' +
      value + (held.configured.length
        ? ' (holds ' + held.configured.join(', ') + ')' : '');
  }

  // ---------------------------------------------------------------------------
  // narrowScope(scope, subject, context)
  //
  // The scope to GRANT, with every gated permission the subject's roles do
  // not authorize taken off and recorded (one audit row, STS-ADMIN-0821).
  // `context` is `{ clientId, grant }`, for the row. A scope naming nothing
  // gated comes back unchanged.
  // ---------------------------------------------------------------------------
  /**
   * Returns the scope to grant, with every gated permission the subject's roles
   * do not authorize taken off.
   *
   * What is taken off is recorded in one audit row (STS-ADMIN-0821); the
   * caller refuses `invalid_scope` when `emptied` is true. A scope naming
   * nothing gated comes back unchanged.
   * @param scope - the requested scope
   * @param subject - `{ kind, name, authenticated }`
   * @param context - optional `{ clientId, grant, stage, record }`; `record:
   *   false` asks without writing the audit row (#1181)
   * @returns `{ scope, removed, emptied, why }`
   */
  narrowScope(scope: unknown, subject: Subject, context?: any): Narrowed {
    const { log, audit } = this.deps;
    const self = this;
    log.debug("Entering RolePermissions.narrowScope().");
    const asked = String(scope == null ? '' : scope);
    const unchanged: Narrowed = { scope: asked, removed: [], emptied: false,
                                  why: '' };
    const values = RolePermissions.split(asked);
    const gated = values.filter(function (one) {
      return self.isGated(one);
    });
    const who = subject || {};
    // #551: for an application subject, every application permission.
    const applicationPermissions = who.kind === 'application'
      ? values.filter(function (one) {
        return gated.indexOf(one) < 0 && self.isApplicationPermission(one);
      }) : [];
    // What a missing verdict drops: checkScopes()'s fail-closed reading.
    const decidedHere = gated.concat(applicationPermissions);
    if (!decidedHere.length) {
      log.debug("Leaving RolePermissions.narrowScope(). Nothing gated.");
      return unchanged;
    }
    const ctx = context || {};
    // THE SESSION'S CHOSEN DYNAMIC ROLES (#1072), for the client the token
    // is issued to and nothing else — the application its sign-in was for,
    // as `admin_stats.js`'s resolvedRoleClaims() reads it: never the
    // resource the token is for. `context.sessionId`, where the issuance
    // has a session; the client_id itself where no entry registers it.
    let clientApp = '';
    if (ctx.sessionId && ctx.clientId) {
      try {
        const found = this.deps.applications.clientOf(String(ctx.clientId)) ||
          this.deps.applications.forClientId(String(ctx.clientId));
        clientApp = found && found.identifier ? String(found.identifier)
                                              : String(ctx.clientId);
      } catch (e) {
        log.debug("Caught in RolePermissions.narrowScope(): " +
                  ((e && e.message) || e));
        clientApp = String(ctx.clientId);
      }
    }
    const held = this.heldRoles(ctx.sessionId
      ? Object.assign({}, who, { sessionId: String(ctx.sessionId),
                                 selectionApplications: clientApp
                                   ? [clientApp] : [] })
      : who);
    // AND WHAT THE CLIENT CONFERS ON THEM (#454): a person signing in
    // through a client holds the roles that client confers, on this token,
    // beside their own — the console's client conferring ADMIN_CONSOLE is
    // what lets every person who signs in to the console be issued
    // `admin:console`. Never for a client's own token.
    const conferred = this.conferredOn(who, ctx.clientId);
    conferred.forEach(function (role) {
      if (held.configured.indexOf(role) < 0) {
        held.configured.push(role);
        held.all.push(role);
      }
    });
    const authorizes = this.permissionsByRole();
    // THE FACTS, AND THE POLICY DECIDES (#304, part C of #88). Every value
    // of the scope goes to the issuance policy with whether its resource
    // gates it and which configured roles authorize it; the subject's held
    // roles go with them. The policy answers keep, drop or refuse for each
    // — `issuance_gate.checkScopes()`, then `xacml_role_pep.ts`, which falls
    // back to the built-in policy where the configured one gives no verdict.
    const facts = values.map(function (value) {
      const isGated = gated.indexOf(value) >= 0;
      const attributes = [
        scopeVerdicts.resourceFact(scopeVerdicts.ATTRIBUTE.SCOPE_GATED,
                                   isGated),
        scopeVerdicts.resourceStrings(
          scopeVerdicts.ATTRIBUTE.AUTHORIZING_ROLE,
          Object.keys(authorizes).filter(function (role) {
            return authorizes[role].indexOf(value) >= 0 &&
                   self.ssfRoleStands(role, value, who,
                                      String(ctx.clientId || ''));
          }))];
      if (applicationPermissions.indexOf(value) >= 0) {
        attributes.push(scopeVerdicts.resourceFact(
          scopeVerdicts.ATTRIBUTE.SCOPE_APPLICATION_PERMISSION, true));
      }
      return {
        scope: value,
        gated: isGated,
        attributes: attributes
      };
    });
    const answer = gate.checkScopes({
      subject: { kind: who.kind === 'application' ? 'application' : 'user',
                 name: String(who.name || ''),
                 authenticated: who.authenticated !== false },
      application: String(ctx.clientId || ''),
      client: String(ctx.clientId || ''),
      grantType: String(ctx.grant || ''),
      protocol: 'OAuth 2.0',
      held: held.configured,
      requested: values,
      stage: String(ctx.stage || ''),
      facts: facts
    });
    const verdictOf: Record<string, any> = {};
    (answer.verdicts || []).forEach(function (one) {
      verdictOf[one.scope] = one;
    });
    // A value the answer did not mention is a gated one dropped and an
    // ungated one kept — checkScopes()'s own fail-closed reading.
    const decided = function (value: string): any {
      if (verdictOf[value]) {
        return verdictOf[value];
      }
      if (gated.indexOf(value) >= 0) {
        return { verdict: 'drop', code: 'STS-ADMIN-0821' };
      }
      return applicationPermissions.indexOf(value) >= 0
        ? { verdict: 'drop', code: 'STS-OAUTH-0957' }
        : { verdict: 'keep', code: '' };
    };
    const refused = values.filter(function (one) {
      return decided(one).verdict === 'refuse';
    });
    const removed = values.filter(function (one) {
      return decided(one).verdict !== 'keep';
    });
    if (!removed.length) {
      log.debug("Leaving RolePermissions.narrowScope(). All kept.");
      return unchanged;
    }
    const kept = values.filter(function (one) {
      return removed.indexOf(one) < 0;
    });
    const name = String(who.name || '');
    const reason = removed.map(function (value) {
      return self.whyRemoved(value, held, who, String(ctx.clientId || ''));
    }).filter(function (one, at, all) {
      return all.indexOf(one) === at;
    }).join('; ');
    // ONE line in the log, and it is the audit row's: `audit.js` writes a row
    // carrying an errorCode to the log itself.
    // STS-ADMIN-0821 unless the policy named another code for the first
    // scope it took off.
    // `record: false` (#1181): the same question asked for a decision this
    // service does not issue on — AuthZEN's token-exchange binding answering
    // another authorization server — writes no row here, since nothing was
    // taken off a token; the binding's own audit row says what it decided.
    if (ctx.record === false) {
      log.debug("Leaving RolePermissions.narrowScope(). " + removed.length +
                " would be taken off; not recorded.");
      return { scope: kept.join(' '), removed: removed,
               emptied: kept.length === 0 || refused.length > 0,
               why: 'the permission(s) ' + removed.join(', ') + ' cannot ' +
                    'be issued: ' + reason };
    }
    audit.failure(decided(removed[0]).code || 'STS-ADMIN-0821', {
      actor: name,
      protocol: 'OAuth 2.0 / OIDC',
      channel: 'http',
      target: removed.join(' '),
      outcome: 'refused',
      summary: 'the permission(s) ' + removed.join(', ') + ' were not ' +
               'issued to ' + (who.kind === 'application' ? 'the ' +
               'application ' : '') + (name || 'an unnamed subject') + ': ' +
               reason,
      detail: { client_id: String(ctx.clientId || ''),
                grant: String(ctx.grant || ''),
                subject_kind: who.kind === 'application' ? 'application'
                                                         : 'user',
                removed: removed.join(' '), why: reason }
    });
    log.debug("Leaving RolePermissions.narrowScope(). " + removed.length +
              " taken off.");
    // A REFUSE verdict refuses the whole request (#304): the caller answers
    // it as it answers a request left with nothing, `invalid_scope`.
    return { scope: kept.join(' '), removed: removed,
             emptied: kept.length === 0 || refused.length > 0,
             why: 'the permission(s) ' + removed.join(', ') + ' cannot be ' +
                  'issued: ' + reason };
  }

  // Whether an access token's claims are a CLIENT's own (client_credentials):
  // the two spellings of its subject that `oauth2.ts` mints — the bare
  // client_id, and `urn:sts:client:<id>` in RFC 9700 mode.
  /**
   * Tells whether an access token's claims are a client's own
   * (client_credentials): `sub` is the client_id or `urn:sts:client:<id>`.
   *
   * @param claims - the token's verified claims
   * @returns true for a client's own token
   */
  isClientToken(claims: any): boolean {
    const { log } = this.deps;
    log.debug("Entering RolePermissions.isClientToken().");
    const c = claims || {};
    const clientId = String(c.client_id || '');
    const sub = String(c.sub || '');
    const answer = !!clientId &&
                   (sub === clientId || sub === 'urn:sts:client:' + clientId);
    log.debug("Leaving RolePermissions.isClientToken(). " + answer);
    return answer;
  }

  // ---------------------------------------------------------------------------
  // effectiveRoles(claims, carried, tokenRealm)
  //
  // `{ roles, withdrawn, why, subject }` for a resource server holding a
  // verified access token — `/admin-api`'s gate. `roles` is what the policy
  // decides on: the built-in roles the subject holds (DEVICE_COMPLIANCE read
  // off `carried`), and each configured role it holds NOW in the realm that
  // issued the token that either authorizes no permission (a role that is
  // only an identity) or authorizes one the token carries. `withdrawn` is
  // every gated permission the token carries that no held role authorizes
  // any longer.
  // ---------------------------------------------------------------------------
  /**
   * Returns the roles a policy should decide on for a verified access token:
   * the roles its subject holds now in the issuing realm, less any role whose
   * permissions the token does not carry (held ∩ carried).
   *
   * A role revoked after the token was minted stops working at once.
   * @param claims - the token's verified claims
   * @param carried - the scope values the token carries
   * @param tokenRealm - the id of the realm that issued the token
   * @returns `{ roles, withdrawn, why, subject }`: `withdrawn` is every gated
   *   permission carried that no held role authorizes any longer
   */
  effectiveRoles(claims: any, carried: string[], tokenRealm: string):
      { roles: string[]; withdrawn: string[]; why: string;
        subject: Subject } {
    const { log, roles } = this.deps;
    const self = this;
    log.debug("Entering RolePermissions.effectiveRoles().");
    const c = claims || {};
    const scopes = (carried || []).slice(0);
    const client = this.isClientToken(c);
    return this.inRealm(tokenRealm, function () {
      // THE SUBJECT IS RESOLVED IN THE REALM THAT ISSUED THE TOKEN (2026-11-10).
      // A `urn:uuid:` names an entry of that realm's directory, and the
      // resolver answers in the ambient one. Resolved outside, a service
      // administrator's default-realm token at `/realm/<id>/admin-api` named
      // an entry the realm does not hold, so in product (#1536's gone-subject
      // rule) the subject was nobody and every call was 403 STS-API-0125 —
      // a realm's console never drew for the service roster.
      const subject: Subject = client
        ? { kind: 'application', name: String(c.client_id || ''),
            authenticated: true }
        : { kind: 'user', authenticated: true,
            // `sub` first: it cannot be reassigned and a username can (#1536).
            name: require('./helpers').subjectIsGone(c.sub) &&
                  require('./mode').refusesTokenForGoneSubject()
              ? '' : String(require('./helpers').nameForSubject(c.sub) ||
                            c.username || c.preferred_username || c.sub ||
                            '') };
      const held = self.heldRoles(subject);
      // THE CLIENT'S CONFERRED ROLES, MIXED WITH THE PERSON'S OWN (#454),
      // read NOW in the realm that issued the token, as the person's are: a
      // client taken off `roleConferredBy` stops conferring on the tokens it
      // already holds at once.
      self.conferredOn(subject, client ? '' : c.client_id)
        .forEach(function (role) {
          if (held.configured.indexOf(role) < 0) {
            held.configured.push(role);
          }
        });
      // A BUILT-IN ROLE THAT AUTHORIZES A PERMISSION (#1827: REMOTE_PEPS)
      // is not taken from here: it is in `held.configured` when it is held,
      // and comes through `effective` below only where the token carries its
      // permission — held ∩ carried, as for a configured role. Taken from
      // here it would stand whatever the token carried, so an `admin:write`
      // token whose subject is in the remote PEPs' group would be a PEP's.
      const authorizing = roles.AUTHORIZING_BUILT_INS.map(function (row) {
        return row.name;
      });
      const builtIn = roles.rolesOf({ kind: subject.kind, name: subject.name,
                                      authenticated: true, scopes: scopes })
        .filter(function (one) {
          return roles.isBuiltIn(one) && authorizing.indexOf(one) < 0;
        });
      const authorizes = self.permissionsByRole();
      const effective = held.configured.filter(function (role) {
        const permissions = authorizes[role] || [];
        return !permissions.length || permissions.some(function (one) {
          return scopes.indexOf(one) >= 0;
        });
      });
      const withdrawn = scopes.filter(function (one) {
        return self.isGated(one) && !held.configured.some(function (role) {
          return (authorizes[role] || []).indexOf(one) >= 0;
        });
      });
      log.debug("Leaving RolePermissions.effectiveRoles(). " +
                effective.length + " configured, " + withdrawn.length +
                " withdrawn.");
      // `held.why` is about the console roster, so it explains a withdrawn
      // admin:read or admin:write and nothing else — `whyRemoved()`'s rule.
      // Since #1038 the roster is closed in more of the cases a report scope
      // is asked in, and its sentence named the wrong reason for one.
      const rosterScope = withdrawn.some(function (one) {
        return roles.CONSOLE_ROLES.some(function (row: any) {
          return row.permission === one;
        });
      });
      const why = held.why && (rosterScope ||
        !String(subject.name || '').trim())
        ? held.why
        : subject.name + ' holds no role authorizing ' + withdrawn.join(', ');
      // Once each: REMOTE_PEPS is built in AND authorizes (#1827).
      return { roles: builtIn.concat(effective.filter(function (one) {
                 return builtIn.indexOf(one) < 0;
               })), withdrawn: withdrawn,
               why: why, subject: subject };
    });
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2) — see
// `common/instance_slot.ts`. The exports below are FACADES for the
// JavaScript that calls this module through `require()`.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<RolePermissions>(
  'common/role_permissions',
  () => new RolePermissions(RolePermissions.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading a module always did.
slot.buildNowUnlessDeferred();

/**
 * Role-gated permissions: a scope is a request, and a role is what authorizes
 * it.
 *
 * A library (rule 3). The method names below forward to the instance the
 * composition root installs.
 * @namespace
 */
export = {
  RolePermissions: RolePermissions,
  /**
   * Installs the instance the composition root built.
   */
  installInstance: (instance: RolePermissions): void => slot.install(instance),
  /**
   * Names where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  NARROWED_CODE: NARROWED_CODE,
  EMPTIED_CODE: EMPTIED_CODE,
  WITHDRAWN_CODE: WITHDRAWN_CODE,
  split: RolePermissions.split,
  isGated: slot.forward('isGated'),
  asksForGated: slot.forward('asksForGated'),
  asksFor: slot.forward('asksFor'),
  isApplicationPermission: slot.forward('isApplicationPermission'),
  heldRoles: slot.forward('heldRoles'),
  configuredRolesOf: slot.forward('configuredRolesOf'),
  narrowScope: slot.forward('narrowScope'),
  noteConsoleSignIn: slot.forward('noteConsoleSignIn'),
  CONSOLE_CLIENT_ID: CONSOLE_CLIENT_ID,
  isClientToken: slot.forward('isClientToken'),
  effectiveRoles: slot.forward('effectiveRoles')
};
