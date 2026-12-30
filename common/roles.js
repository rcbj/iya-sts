// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: roles.js
//
// ---------------------------------------------------------------------------
// ROLES: THE ONE THING IN THIS SERVICE A USER, A GROUP AND AN APPLICATION ARE
// ALL FIRST-CLASS MEMBERS OF.
//
// A role is a NAME somebody may hold. Three kinds of directory object can be
// mapped into one — a person, a group (so every member of it holds the role),
// and an application (so a client authenticating as itself holds it) — and
// that third one is the part that is unusual and is the point: a
// `client_credentials` grant has no person in it at all, and until an
// application could hold a role there was nothing to decide about one.
//
// WHAT A ROLE IS FOR, in two sentences that are deliberately separate:
//
//   * It is CARRIED. Every access token, ID Token, SAML 2.0 assertion and
//     SAML 1.1 assertion this service issues can name the roles its subject
//     holds, in a claim of its own (`roles.claim`). A relying party reads it.
//   * It is ENFORCED. An application entry names the roles it REQUIRES, and
//     nothing is issued for that application to somebody who holds none of
//     them — a decision made by the XACML PDP through the embedded PEP in
//     `xacml/xacml_role_pep.ts`, never by an `if` in an issuance site.
//
// THOSE ARE TWO DIFFERENT RELATIONS AND THIS FILE KEEPS THEM APART, because
// collapsing them is the mistake that makes the whole feature unreadable:
//
//   MEMBERSHIP   role -> users, groups, applications that HOLD it.
//                Stored on the ROLE entry, edited at /admin/roles.
//   REQUIREMENT  application -> roles it DEMANDS before anything is issued.
//                Stored on the APPLICATION entry (`appRequiredRole`), edited
//                on the application's own page.
//
// An application appears in both and means opposite things in each: in the
// first it HOLDS the role, in the second it DEMANDS it. `app_permissions.js`
// draws the same line between what MAY happen and what DID; this one is
// between what somebody IS and what somebody ASKS OF OTHERS.
//
// ---------------------------------------------------------------------------
// SIX ROLES ARE BUILT IN, COMPUTED, AND IN NO CONTAINER — TEN BY NOW.
//
// They cannot be created, edited or deleted, they have no members to list, and
// every one of them is answered from the CONTEXT of the request being decided
// rather than from a store. The six this file was written with:
//
//   EVERYBODY                        anybody at all, authenticated or not.
//   ALL_AUTHENTICATED_USERS          a person with a live session here.
//   ALL_UNAUTHENTICATED_USERS        a person without one.
//   ALL_APPLICATIONS                 any client, however it turned up.
//   ALL_AUTHENTICATED_APPLICATIONS   a client that proved who it is — a
//                                    secret, a private_key_jwt assertion or a
//                                    verified client certificate.
//   ALL_UNAUTHENTICATED_APPLICATIONS a public client that proved nothing.
//
// **EVERYBODY IS WHAT MAKES THIS FEATURE OFF BY DEFAULT WITHOUT BEING ABSENT.**
// An application that names no required role is treated as requiring
// EVERYBODY, everybody holds EVERYBODY, so the decision is Permit and the
// service behaves exactly as it did before any of this existed. That is a
// better default than "no roles configured means do not ask", because the
// machinery is then always running and always visible: the console shows the
// decision, the audit log records it, and turning enforcement on for an
// application is narrowing a list rather than switching on a subsystem that
// has never run.
//
// The others — REMOTE_PEPS and XACML_USER (held through a named group) — are
// argued at their rows in `BUILT_IN` below. ADMIN_READ and ADMIN_WRITE were
// built-ins read off the scopes until #303 (2026-09-27), and DEVICE_COMPLIANCE
// until #309 (2026-09-28): all three are CONFIGURED roles now, authorizing
// their native permission — see THE NATIVE ROLES, below the table. SSF_READ
// and SSF_MANAGE are configured the same way, each authorizing its Shared
// Signals scope. No role is read off a scope any more.
//
// ---------------------------------------------------------------------------
// A ROLE AUTHORIZES PERMISSIONS (#303, part B of #88, 2026-09-27).
//
// A third relation, stored on the ROLE entry beside its members because
// rcbj decided it lives there: `rolePermission` names the permissions a
// holder of the role may be ISSUED. A permission is named the way a client
// asks for it — a generic application permission by its full scope value
// (`https://api.example/write`, base + name), and a NATIVE one of this
// service by its own name (`admin:read`, `admin:write`), which rcbj chose to
// keep rather than re-spell. #88's rule is that a scope never grants
// authorization by itself: it is a REQUEST, and the role is what authorizes
// it. Which permissions need a role at all is the resource application's
// choice (`oauthRoleGatedPermission`, #88 decision 1) — a permission nobody
// gated is issued under the rules it always had — and the question is asked
// in `common/role_permissions.ts`, not here: this file stays the leaf.
//
// The pairs are deliberately NOT complementary by accident — they are
// complementary on purpose, and both halves exist because "everyone who did
// not sign in" is a thing policy authors reach for and cannot express as a
// negation in a XACML target.
//
// ---------------------------------------------------------------------------
// IT IS A LIBRARY (rule 3), A LEAF, AND THAT IS LOAD-BEARING.
//
// It registers no route, so its place in the route order is not a place. It
// requires `helpers.js` and `config.js` and NOTHING ELSE in this repository —
// which is what lets `admin_stats.js` require it in the ORDINARY DIRECTION for
// the roles claim, rather than offering it a fifth inverted hook. CLAUDE.md
// rule 3e is explicit that a slot is what you reach for when a require would
// close a cycle or move a route, and that a fifth must not be added by
// analogy with the fourth: here a plain require works, so a plain require is
// what is used. **Do not make this file require `admin_stats.js`.** The moment
// it does, that argument is gone and a slot is the only way back.
//
// The DIRECTORY arrives through a slot pointing the other way, exactly as
// `group_claims.js`, `applications.js` and `xacml_store.js` do it: only
// `ldap/ldap_server.js` can answer what is in `ou=roles`, and it is required
// at 21 in `common/protocol_stack.ts`, so a require reaching it from here
// would drag every `/ldap` route to the front of the router.
// ---------------------------------------------------------------------------

const ModelTables = require('./model_tables');
const DomainClasses = require('./domain_classes');
const helpers = require('./helpers');
const { log } = helpers;
const config = require('./config');
// The error-code registry. A LEAF that requires nothing here, so this file
// stays one (the header argues why that matters). A refusal's code is marked on
// the RESULT OBJECT as a non-enumerable property — the caller that answers the
// request reads it back with `errorCodes.codeOf()`, and no serialisation of the
// result can carry it to a client.
const errorCodes = require('./error_codes');
// THE PROTECTED FIELDS (#2971): a role's membership is one, and a delete's or
// a rename's consequence for it is the directory's own write.
const ProtectedFields = require('./protected_fields');

// ---------------------------------------------------------------------------
// THE SCHEMA. Published on `/admin/ldap/roles` the way every other container's
// is, because this directory is schemaless and a container of entries carrying
// invented attributes has to say what they mean somewhere.
// ---------------------------------------------------------------------------
/**
 * The `ou=roles` schema published on `/admin/ldap/roles`: the `stsRole`
 * object class and what each of its attributes means.
 */
// The table is written in models/directory/role.tsp (#1390).
const SCHEMA = ModelTables.schema('role');

// ---------------------------------------------------------------------------
// THE BUILT-IN ROLES. SIX WHEN THIS TABLE WAS WRITTEN, SEVEN SINCE 2026-09-06,
// EIGHT SINCE THE XACML SURFACE WAS CLOSED, AND TEN SINCE THE MANAGEMENT
// API'S TWO (2026-09-09).
//
// A table rather than six constants, because three things have to agree about
// them — the console's menus, the resolver below, and the refusal that stops
// somebody creating a role with one of these names — and three copies of a
// list is three chances for one to be missed.
//
// **THE COUNT IS NOT WRITTEN DOWN ANYWHERE THAT MATTERS, AND THAT IS
// DELIBERATE.** `BUILT_IN_NAMES`, `builtInCatalogue()` and `isBuiltIn()` are
// all derived from this array, so adding a row is the whole of adding a role.
// The numbers in the prose around it are the part that goes stale — this
// heading said "six" for the whole of the day REMOTE_PEPS existed.
// ---------------------------------------------------------------------------
/**
 * The built-in roles, computed from the context of a decision rather than
 * stored: each row's `name`, `what` and `holds(context)`.
 *
 * `BUILT_IN_NAMES`, `builtInCatalogue()` and `isBuiltIn()` are derived from
 * this array, so adding a row is the whole of adding a built-in role.
 */
const BUILT_IN = [
  { name: 'EVERYBODY',
    what: 'Anybody at all, authenticated or not, person or application. ' +
          'THIS IS THE DEFAULT REQUIREMENT: an application that names no ' +
          'required role requires this one, everybody holds it, and nothing ' +
          'is refused — which is exactly how this service behaved before ' +
          'roles existed.',
    holds: function () {
      log.debug("Entering holds().");
      log.debug("Leaving holds().");
      return true;
    } },
  { name: 'ALL_AUTHENTICATED_USERS',
    what: 'A person with a live authenticated session in the security ' +
          'context this decision is being made in.',
    holds: function (who) {
      log.debug("Entering holds().");
      log.debug("Leaving holds().");
      return who.kind === 'user' && who.authenticated;
    } },
  { name: 'ALL_UNAUTHENTICATED_USERS',
    what: 'A person who has NOT authenticated. It is not the negation of the ' +
          'role above as far as a policy is concerned — it is a name a ' +
          'target can match, and XACML targets cannot say "not".',
    holds: function (who) {
      log.debug("Entering holds().");
      log.debug("Leaving holds().");
      return who.kind === 'user' && !who.authenticated;
    } },
  { name: 'ALL_APPLICATIONS',
    what: 'Any client, however it turned up.',
    holds: function (who) {
      log.debug("Entering holds().");
      log.debug("Leaving holds().");
      return who.kind === 'application';
    } },
  { name: 'ALL_AUTHENTICATED_APPLICATIONS',
    what: 'A client that PROVED who it is — a secret, a private_key_jwt ' +
          'assertion, or a verified client certificate. A public client that ' +
          'merely sent a client_id is not this.',
    holds: function (who) {
      log.debug("Entering holds().");
      log.debug("Leaving holds().");
      return who.kind === 'application' && who.authenticated;
    } },
  { name: 'ALL_UNAUTHENTICATED_APPLICATIONS',
    what: 'A public client that proved nothing.',
    holds: function (who) {
      log.debug("Entering holds().");
      log.debug("Leaving holds().");
      return who.kind === 'application' && !who.authenticated;
    } },
  // -------------------------------------------------------------------------
  // THE SEVENTH, AND THE FIRST ONE COMPUTED FROM A GROUP (2026-09-06).
  //
  // The six above are computed from what the party IS — a person or a client,
  // authenticated or not — and none of them reads the directory. This one is
  // held by whoever is in one named GROUP, which makes it a hybrid and the
  // hybrid is deliberate:
  //
  //   * it is BUILT IN rather than a row in `ou=roles`, because the surface it
  //     guards (`/xacml/pep/*`) has to be guarded in a realm nobody has
  //     configured. A configured role is absent until somebody makes it, and a
  //     gate that is absent is a gate that is open.
  //   * it is held through a GROUP rather than by name, because the party
  //     holding it is a certificate DN that does not exist until a launcher
  //     mints one — there is no name to write into a role definition in
  //     advance, and there IS a group to put whatever turns up into.
  //
  // **THE GROUP IS THE GRANT AND THE CERTIFICATE IS ONLY THE IDENTITY.** A
  // remote PEP presenting a certificate this service verified is somebody it
  // can NAME; it is not thereby somebody it lets in. Membership of this group
  // is the deliberate act, and a verified certificate whose DN is not in it is
  // refused — which is the whole point of resolving the DN rather than
  // stopping at the handshake.
  // -------------------------------------------------------------------------
  // **AND IT AUTHORIZES ONE PERMISSION SINCE #1827 (rcbj, 2026-11-16)**:
  // `xacml:pep-audit`, the scope `POST /admin-api/pep-audit` takes, by
  // which a remote PEP pushes the records of the decisions it made to this
  // service's audit log. rcbj: "Every log event pushed to iya-sts must be
  // through an authenticated request on the mgmt API. Tie access to the
  // built in group of remote PEPs." So the role that already says which
  // enforcement points may pull the policy is the one that says which may
  // write their decisions here, asked at issuance and again on every call
  // (held ∩ carried, `role_permissions.ts`), exactly as the owner roles
  // authorize theirs. A PEP taken out of the group is refused at its next
  // push, whatever token it still holds.
  //
  // **AND A SECOND SINCE THE PEP'S TOKEN CREDENTIAL (#1827's follow-up,
  // rcbj-approved, 2026-11-16)**: `xacml:pep`, the scope a remote PEP's
  // DPoP-bound access token for `/xacml/pep/*` and `POST /xacml/pip`
  // carries in place of its client certificate. So the row names a LIST,
  // and `AUTHORIZING_BUILT_INS` below carries one `{ name, permission }`
  // per pair: a reader asking "which built-in role authorizes this
  // permission" reads the same rows it did.
  { name: 'REMOTE_PEPS', permissions: ['xacml:pep-audit', 'xacml:pep'],
    // The group it is held through (#2733: kept out of SCIM).
    groupOf: remotePepGroupName,
    groupSetting: 'roles.remotePepGroup',
    what: 'A remote XACML Policy Enforcement Point: whoever is a member of ' +
          'the group named by `roles.remotePepGroup` (default ' +
          '"remote-peps"). It is what `/xacml/pep/register`, ' +
          '`/xacml/pep/policies` and `/xacml/pep/heartbeat` require, and the ' +
          'party that holds it is normally a client-certificate DN rather ' +
          'than a person — the certificate says WHO, and this group says ' +
          'whether they may. It authorizes the xacml:pep-audit permission: ' +
          'pushing the records of the decisions the PEP made to this ' +
          'service\'s audit log, through POST /admin-api/pep-audit, ' +
          'and nothing else on /admin-api; and the xacml:pep permission: ' +
          'reaching /xacml/pep/* and POST /xacml/pip on a DPoP-bound ' +
          'access token instead of a client certificate.',
    holds: function (who) {
      log.debug("Entering holds().");
      const wanted = remotePepGroupName().toLowerCase();
      if (!wanted) {
        log.debug("Leaving holds().");
        return false;
      }
      log.debug("Leaving holds().");
      return (who.groups || []).some(function (one) {
        return String(one).toLowerCase() === wanted;
      });
    } },
  // -------------------------------------------------------------------------
  // THE EIGHTH, AND THE SECOND COMPUTED FROM A GROUP.
  //
  // **THE ARGUMENT IS MADE AGAIN RATHER THAN CITED, and it comes out in the
  // same place for a different reason.** REMOTE_PEPS is group-derived because
  // the party holding it is a certificate DN that does not exist until a
  // launcher mints one — there is no name to write into a role definition in
  // advance. That reason does NOT apply here: the parties reaching
  // `/xacml/pdp` and `/xacml/policies` are ordinary
  // callers and some of them are people who already have directory entries.
  //
  // What decides it is the other half of REMOTE_PEPS's argument, and that one
  // does apply, harder: **A CONFIGURED ROLE IS ABSENT UNTIL SOMEBODY MAKES
  // IT.** `ou=roles` is per realm, so a role seeded once in the default realm
  // leaves every realm created afterwards with a XACML surface that either
  // refuses everybody (if the requirement still travels) or admits everybody
  // (if it does not) — and both of those are answers nobody chose. A built-in
  // role is computed, so it exists in a realm nobody has configured, which is
  // the only realm most of them ever are.
  //
  // **SO A GROUP IS THE GRANT AND IT REACHES BOTH THINGS THAT WERE ASKED
  // FOR.** A GROUP is admitted by naming it in `roles.xacmlUserGroup`; a
  // PERSON is admitted by being put in that group, which is one line on
  // `/admin/ldap/directory` and one `ldapmodify` on the raw socket. Neither
  // costs a per-realm entry that can be deleted, and membership is resolved at
  // DECISION TIME, so adding somebody changes the very next request rather
  // than the next restart.
  //
  // **IT IS NOT THE SAME ROLE AS REMOTE_PEPS AND MUST NOT BECOME ONE.** A
  // remote enforcement point pulls the documents this service enforces its own
  // access with; a XACML caller asks a question and reads the repository's
  // policies. One group granting both would mean admitting somebody to the
  // second silently admits them to the first, which is exactly the collapse
  // the two-register split in this file exists to prevent.
  // -------------------------------------------------------------------------
  { name: 'XACML_USER',
    // The group it is held through (#2733: kept out of SCIM).
    groupOf: xacmlUserGroupName,
    groupSetting: 'roles.xacmlUserGroup',
    what: 'A caller of the XACML surface proper: whoever is a member of the ' +
          'group named by `roles.xacmlUserGroup` (default "xacml-users"). ' +
          'It is what `GET /xacml`, `POST /xacml/pdp` and ' +
          '`GET /xacml/policies` require, and the party that holds it ' +
          'is normally a client-certificate DN — the certificate says WHO, ' +
          'and this group says whether they may. It is deliberately NOT ' +
          'REMOTE_PEPS: that role reaches the three /xacml/pep endpoints, ' +
          'which hand out the documents this service enforces its own access ' +
          'with, and one group granting both would make admitting a caller ' +
          'to the XACML surface proper silently admit it to those.',
    holds: function (who) {
      log.debug("Entering holds().");
      const wanted = xacmlUserGroupName().toLowerCase();
      if (!wanted) {
        log.debug("Leaving holds().");
        return false;
      }
      log.debug("Leaving holds().");
      return (who.groups || []).some(function (one) {
        return String(one).toLowerCase() === wanted;
      });
    } },
  // -------------------------------------------------------------------------
  // AN AUTHZEN CALLER (#563, 2026-10-29), AND THE THIRD COMPUTED FROM A GROUP.
  //
  // XACML_USER's argument, made again for a third surface: a configured role
  // is absent in every realm nobody configured, and a built-in one exists in
  // all of them. **IT IS NOT XACML_USER AND NOT REMOTE_PEPS** (rcbj on #563,
  // decision 2). `/access/v1` answers decisions and nothing else, where
  // XACML_USER also reads the repository and REMOTE_PEPS pulls the documents
  // this service enforces its own access with and a named person's
  // attributes; one group granting this and either of those would admit an
  // AuthZEN PEP to things a decision-only caller has no business reading.
  //
  // **A CALLER OF EITHER KIND.** A certificate's caller is a directory entry,
  // whose groups `groupsFor()` reads; a caller with its own access token is
  // an APPLICATION, whose groups the directory does not read for a role, so
  // `authzen/authzen_caller.ts` passes them in the context (`groups`) — the
  // groups whose `member` names the application's own entry.
  // -------------------------------------------------------------------------
  { name: 'AUTHZEN_PEPS',
    // The group it is held through (#2733: kept out of SCIM).
    groupOf: authzenPepGroupName,
    groupSetting: 'roles.authzenPepGroup',
    what: 'An AuthZEN Policy Enforcement Point: whoever is a member of the ' +
          'group named by `roles.authzenPepGroup` (default ' +
          '"authzen-peps") — a person, a service account, or an ' +
          'application calling with its own access token. It is what the ' +
          'AuthZEN Authorization API under `/access/v1` requires, and ' +
          'nothing else: it reads no policy and no person\'s attributes, ' +
          'which is why it is neither XACML_USER nor REMOTE_PEPS.',
    holds: function (who) {
      log.debug("Entering holds().");
      const wanted = authzenPepGroupName().toLowerCase();
      if (!wanted) {
        log.debug("Leaving holds().");
        return false;
      }
      log.debug("Leaving holds().");
      return (who.groups || []).some(function (one) {
        return String(one).toLowerCase() === wanted;
      });
    } },
  // -------------------------------------------------------------------------
  // WHO MAY RECOVER ANOTHER PERSON'S ESCROWED PIV KEY (#1955 P2, D7), AND THE
  // FOURTH COMPUTED FROM A GROUP.
  //
  // XACML_USER's argument, made again: a configured role is absent in every
  // realm nobody configured, and a built-in one exists in all of them. **IT
  // IS NOT ADMIN_WRITE.** An escrowed piv-key-management key decrypts the
  // holder's mail, so recovering it is reading their mail, and the console's
  // write role must not carry that by default: the access-control policy
  // asks for this role (`common/piv_enrolment.ts`, resource
  // `piv-key-escrow`), held by membership of the group
  // `roles.pivKeyRecoveryGroup` names, which nobody is seeded into. It
  // authorizes no permission: the act is on `/admin-api` under Admin Write,
  // and this is the second question the policy asks of it.
  // -------------------------------------------------------------------------
  { name: 'PIV_KEY_RECOVERY',
    // The group it is held through (#2733: kept out of SCIM).
    groupOf: pivKeyRecoveryGroupName,
    groupSetting: 'roles.pivKeyRecoveryGroup',
    what: 'A recoverer of escrowed PIV key-management keys: whoever is a ' +
          'member of the group named by `roles.pivKeyRecoveryGroup` ' +
          '(default "piv-key-recovery"). It is what recovering another ' +
          'person\'s escrowed piv-key-management key through ' +
          '/admin-api/hardware-tokens/recover-key or the console requires ' +
          'beside Admin Write, and nothing else: that key decrypts the ' +
          'holder\'s mail. The holder recovers their own on the portal ' +
          'without it.',
    holds: function (who) {
      log.debug("Entering holds().");
      const wanted = pivKeyRecoveryGroupName().toLowerCase();
      if (!wanted) {
        log.debug("Leaving holds().");
        return false;
      }
      log.debug("Leaving holds().");
      return (who.groups || []).some(function (one) {
        return String(one).toLowerCase() === wanted;
      });
    } },
  // -------------------------------------------------------------------------
  // WHO SUPERVISES THE REALM'S AI AGENTS (#3271, 2026-12-24), AND THE FIFTH
  // COMPUTED FROM A GROUP.
  //
  // PIV_KEY_RECOVERY's shape, for somebody with a business role and no
  // console: it authorizes no permission, so no scope and no token carries
  // it, and what a holder may do in the user portal is the access-control
  // policy's (`xacml/agent_admin_rules.ts`, the standing `supervisor`).
  // **ITS GROUP HAS NO DEFAULT NAME**, unlike the four above: an upgrade that
  // brought one would give the role to the members of a group a realm
  // already had under that name.
  // -------------------------------------------------------------------------
  { name: 'AGENT_SUPERVISOR',
    // The group it is held through (#2733: kept out of SCIM), and the
    // setting that names it (#3274).
    groupOf: agentSupervisorGroupName,
    groupSetting: 'roles.agentSupervisorGroup',
    what: 'An Agent Supervisor: a person in the group named by ' +
          '`roles.agentSupervisorGroup`, which is empty until an ' +
          'administrator names one. An agent host may name supervisors ' +
          'of its own, who take the place of the realm\'s for the agents ' +
          'on it. In the user portal they place and ' +
          'lift holds, suspend and resume an agent or a delegation, ' +
          'quarantine and release an agent, and do the periodic review, ' +
          'as the access-control policy allows. It gives no access to the ' +
          'admin console and authorizes no permission.',
    holds: function (who) {
      log.debug("Entering holds().");
      const wanted = agentSupervisorGroupName().toLowerCase();
      if (!wanted || who.kind !== 'user') {
        log.debug("Leaving holds().");
        return false;
      }
      log.debug("Leaving holds().");
      return (who.groups || []).some(function (one) {
        return String(one).toLowerCase() === wanted;
      });
    } },
  // -------------------------------------------------------------------------
  // THE NINTH AND TENTH: AN OWNER'S TWO ROLES (#607, 2026-10-13).
  //
  // rcbj: "A user that is an owner of these types of objects would be granted
  // the owner:read and owner:write roles." An owner is somebody a role, a
  // group, a service account or an application names in its owner values —
  // themselves, or a group they are in — and since #607 an owner may
  // administer what they own through `/admin-api`, with `owner:read` and
  // `owner:write`, within what the access-control policy's owner rule
  // allows.
  //
  // **COMPUTED, rcbj's decision 2 on #607**, from the four owner attributes
  // at the moment a decision is made, rather than configured roles whose
  // membership is written when an owner is added: two stores answering one
  // question would come to disagree, and an owner taken off the last thing
  // they owned must stop holding the role on the very next request.
  //
  // **AND THE FIRST BUILT-IN ROLES THAT AUTHORIZE A PERMISSION** — each its
  // own, `permission` on the row, which `common/role_permissions.ts` reads
  // beside the native roles'. `holds()` reads `owns` off the context, which
  // this file — a leaf — cannot work out: only `common/ownership.ts` can,
  // and `role_permissions.ts` asks it. A context that does not say is
  // somebody who owns nothing, which is the safe reading: the roles claim,
  // the issuance PEP and the access PEP's own `rolesOf()` never carry them,
  // and a token reaches them only through held ∩ carried.
  //
  // Owning a role is NOT holding it. An owner of `staff` holds OWNER_WRITE,
  // not `staff`; adding themselves as a member is an act the owner rule
  // decides, and a role that authorizes a protected permission is closed to
  // it (`common/ownership.ts`, `object-protected`).
  // -------------------------------------------------------------------------
  { name: 'OWNER_READ', permission: 'owner:read',
    what: 'An OWNER (#607): whoever a role, a group, a service account or ' +
          'an application in this realm names as an owner, directly or ' +
          'through a group they are in. Authorizes the owner:read ' +
          'permission: reading, through /admin-api, the objects they own ' +
          'and nothing else. Computed when a decision is made.',
    holds: function (who) {
      log.debug("Entering holds().");
      log.debug("Leaving holds().");
      return who.kind === 'user' && who.authenticated && who.owns === true;
    } },
  { name: 'OWNER_WRITE', permission: 'owner:write',
    what: 'An OWNER (#607), as OWNER_READ. Authorizes the owner:write ' +
          'permission: changing, through /admin-api, the objects they own, ' +
          'within the actions the access-control policy\'s owner rule ' +
          'allows each kind — never creating, deleting or renaming one, and ' +
          'never an object protected from its owners.',
    holds: function (who) {
      log.debug("Entering holds().");
      log.debug("Leaving holds().");
      return who.kind === 'user' && who.authenticated && who.owns === true;
    } }
];

// THE BUILT-IN ROLES THAT AUTHORIZE A PERMISSION: the two owner roles (#607)
// and, since #1827, REMOTE_PEPS. Derived from the table, as `BUILT_IN_NAMES`
// is. Every reader that asks "which permissions does a built-in role
// authorize" reads this list; `OWNER_ROLES` below is the two owner roles
// alone, for the readers that ask about OWNING something — a person holds
// those by owning, and REMOTE_PEPS by being in a group, so one list for both
// questions would hand the PEP permission to every owner.
// A row naming several (`permissions`, REMOTE_PEPS since the PEP's token
// credential) is one entry per permission, so a role may appear twice.
/**
 * The built-in roles that authorize a permission of this service:
 * `{ name, permission }` per permission a row names (#607, #1827).
 */
const AUTHORIZING_BUILT_INS = [];
BUILT_IN.forEach(function (one) {
  const named = one.permissions || (one.permission ? [one.permission] : []);
  named.forEach(function (permission) {
    AUTHORIZING_BUILT_INS.push({ name: one.name, permission: permission });
  });
});

// THE OWNER ROLES (#607), held by owning something: the two rows of the list
// above whose names say so.
/**
 * The two owner roles (#607): `{ name, permission }`.
 */
const OWNER_ROLES = AUTHORIZING_BUILT_INS.filter(function (one) {
  return /^OWNER_/.test(one.name);
});

// The group that grants REMOTE_PEPS. A setting rather than a constant because
// a deployment that already has a group for its enforcement points should be
// able to name it rather than make a second one — and because naming it '' is
// how somebody turns the role off entirely, which `holds()` above reads as
// "nobody".
function remotePepGroupName() {
  log.debug("Entering remotePepGroupName().");
  log.debug("Leaving remotePepGroupName().");
  return String(config.value('roles.remotePepGroup') || '').trim();
}

// The group that grants XACML_USER, on the same terms and with one extra
// consequence worth stating where somebody will read it before typing: naming
// it '' closes the four XACML endpoints to EVERY caller, including one holding
// a certificate this service verified. That is a supported configuration — it
// is how a deployment turns the surface off without turning `xacml.enabled`
// off and losing the embedded PEPs with it — and it is not a mistake this
// function should second-guess.
function xacmlUserGroupName() {
  log.debug("Entering xacmlUserGroupName().");
  log.debug("Leaving xacmlUserGroupName().");
  return String(config.value('roles.xacmlUserGroup') || '').trim();
}

// The group that grants PIV_KEY_RECOVERY (#1955 P2), on the same terms: ''
// lets nobody recover another person's escrowed key.
function pivKeyRecoveryGroupName() {
  log.debug("Entering pivKeyRecoveryGroupName().");
  log.debug("Leaving pivKeyRecoveryGroupName().");
  return String(config.value('roles.pivKeyRecoveryGroup') || '').trim();
}

// The group that makes Agent Supervisors (#3271), on the same terms: '' is
// nobody, and is the default.
function agentSupervisorGroupName() {
  log.debug("Entering agentSupervisorGroupName().");
  log.debug("Leaving agentSupervisorGroupName().");
  return String(config.value('roles.agentSupervisorGroup') || '').trim();
}

// The group that grants AUTHZEN_PEPS (#563), on the same terms: '' closes
// /access/v1 to every caller.
function authzenPepGroupName() {
  log.debug("Entering authzenPepGroupName().");
  log.debug("Leaving authzenPepGroupName().");
  return String(config.value('roles.authzenPepGroup') || '').trim();
}

/**
 * The names of the built-in roles, in table order.
 */
// THE SEPARATOR IN AN APPLICATION ROLE'S NAME (#310): `reader@payroll`.
const APPLICATION_SEPARATOR = '@';

// THE KINDS OF MEMBER A ROLE MAY RESTRICT ITSELF TO (#93),
// `roleAllowedMemberType`'s values: `user` is a person, held directly or
// through a group of people; `application` an application as itself.
/**
 * The member types a role may be restricted to (`roleAllowedMemberType`).
 */
const MEMBER_TYPES = ['user', 'application'];

const BUILT_IN_NAMES = BUILT_IN.map(function (one) {
  return one.name;
});

// The default requirement, and the one name in this file that other modules
// hard-code. Exported so that `applications.js`, the console and the XACML PEP
// all mean the same string by "the permissive default".
/**
 * The requirement of an application that names none: EVERYBODY, which
 * everybody holds, so nothing is refused.
 */
const DEFAULT_REQUIRED_ROLE = 'EVERYBODY';

/**
 * Tells whether a role name is one of the built-in, computed roles.
 *
 * @param name - a role name
 * @returns true for a built-in role
 */
function isBuiltIn(name) {
  log.debug("Entering isBuiltIn().");
  log.debug("Leaving isBuiltIn().");
  return BUILT_IN_NAMES.indexOf(String(name)) >= 0;
}

// ---------------------------------------------------------------------------
// THE CONSOLE ROLES (#303, part B of #88, 2026-09-27). SECURITY_ADMIN is the
// third (#645), over `admin.securityGroup`, and the rest of this is true of it.
//
// ADMIN_READ and ADMIN_WRITE were BUILT-IN until today and were read off an
// access token's scopes: a token carrying `admin:write` WAS Admin Write. That
// is the pattern #88 exists to remove — a scope granting authorization by
// itself — so they are CONFIGURED roles now, one entry each under
// `ou=roles` in every realm, seeded at startup and when a realm is built,
// and what they AUTHORIZE is the native permission of the same name
// (`rolePermission`). The scope is what a client ASKS for; the role is what
// lets it be issued.
//
// **THEY ARE CONFIGURED ROLES OVER THE CONSOLE'S GROUPS, AND THE CONSOLE
// ROSTER DECIDES WHICH PEOPLE HOLD THEM (rcbj's decision 4 on #88).** Their
// groups are not stored: they are `admin.readGroup` and `admin.writeGroup`,
// read when the entry is read — ADMIN_READ over both, because Admin Write
// implies Admin Read on the roster — so a renamed group cannot leave a stale
// copy here. Membership for a PERSON is answered by the roster
// (`admin-ui/admin_rbac.ts`) in `common/role_permissions.ts`, which is what
// carries development's open console and the bootstrap administrator's claim
// to the API door; this file is a leaf and resolves the groups alone, which
// is the same answer everywhere but those two windows. So `/admin/rbac` is
// the one door for people, and a person or group written onto these entries
// here is refused: two places granting one role would be two answers.
//
// **AN APPLICATION IS AN ORDINARY MEMBER**, and that is what changed for
// machines (decision 3 on #303): a client on `client_credentials` is issued
// `admin:*` only while it holds the role, so declaring the scope in
// `oauthAllowedScope` is no longer enough. `sts-api-client` — the
// machine door every launcher uses — is seeded as a member of both. It was
// `sts-management-api` until #1139 made that identifier the management API's
// resource object.
//
// They cannot be deleted, and their permission cannot be changed: a realm
// without them could never be administered by a machine, and ADMIN_READ
// authorizing `admin:write` would be the scope-as-authorization mistake
// written into the register instead.
// ---------------------------------------------------------------------------
// **AND A THIRD, SECURITY_ADMIN (#645, 2026-11-02)**, over the console's
// Security Administrator group (`admin.securityGroup`). It authorizes
// `admin:security`, which the management API asks — INSTEAD of
// `admin:write` — for a change to a Directory → Policies policy, for naming
// one on an application, group or person, for granting the role itself and
// for acting on the account of a person who holds it
// (`common/security_operations.ts`). It implies Admin Read on the roster, so
// its group is one of ADMIN_READ's, and NOT Admin Write: the role exists so
// that managing security can be somebody's whole job. `sts-api-client` is
// seeded in it, as in the other two (rcbj's decision on #645), so a machine
// that writes policy keeps working until an operator takes it out.
/**
 * The three console roles, ADMIN_READ, ADMIN_WRITE and SECURITY_ADMIN:
 * configured roles seeded in every realm, each authorizing the native
 * permission of its own.
 *
 * Their groups are read from the `admin.readGroup` / `admin.writeGroup` /
 * `admin.securityGroup` settings, never stored; people hold them through the
 * console roster.
 */
const CONSOLE_ROLES = [
  { name: 'ADMIN_READ', consoleRole: 'read', permission: 'admin:read',
    groupSettings: ['admin.readGroup', 'admin.writeGroup',
                    'admin.securityGroup'],
    seedApplications: ['sts-api-client'],
    what: 'Admin Read: every READ on /admin-api. Held by the console\'s ' +
          'Admin Read, Admin Write and Security Administrator groups (both ' +
          'of the others imply Admin Read) and by the applications listed ' +
          'here. Authorizes the admin:read permission.' },
  { name: 'ADMIN_WRITE', consoleRole: 'write', permission: 'admin:write',
    groupSettings: ['admin.writeGroup'],
    seedApplications: ['sts-api-client'],
    what: 'Admin Write: every /admin-api operation that CHANGES anything. ' +
          'Held by the console\'s Admin Write group and by the applications ' +
          'listed here. Authorizes the admin:write permission. It does not ' +
          'imply Admin Read on a token: a token may carry either scope, and ' +
          'the policy asks for the one the operation needs.' },
  { name: 'SECURITY_ADMIN', consoleRole: 'security',
    permission: 'admin:security',
    groupSettings: ['admin.securityGroup'],
    seedApplications: ['sts-api-client'],
    what: 'Security Administrator: the /admin-api operations that change ' +
          'security — a policy on Directory → Policies, a policy named on ' +
          'an application, group or person, a grant of this role, and the ' +
          'account of a person who holds it. Admin Write does not reach ' +
          'them. Held by the console\'s Security Administrator group and ' +
          'by the applications listed here. Authorizes the admin:security ' +
          'permission.' }
];

// The application the seed puts in all three. The bootstrap client,
// `common/applications.js`'s `sts-api-client` (#1139).
/**
 * The application seeded as a member of the console roles: the bootstrap
 * client this service's own APIs are called as.
 */
const CONSOLE_ROLE_APPLICATION = 'sts-api-client';

// ---------------------------------------------------------------------------
// THE NATIVE ROLES (#309, a follow-up to #88, 2026-09-28): every role that
// authorizes one of this service's NATIVE permissions — the three console roles
// above, ADMIN_CONSOLE (#454), DEVICE_COMPLIANCE, and the two Shared Signals
// roles SSF_READ and SSF_MANAGE. Each is seeded in every realm, cannot be
// deleted, and authorizes exactly its permission.
//
// **DEVICE_COMPLIANCE WAS THE LAST ROLE READ OFF A SCOPE.** It was built in:
// a token carrying `device:compliance` WAS the MDM feed (#164 phase 3), the
// scope-as-authorization #88 removed for the admin scopes. It is configured
// now, and `device:compliance` is issued to a client on `client_credentials`
// only while that client HOLDS the role. It is an ordinary role otherwise —
// any member kind, edited on /admin/roles — and it is seeded EMPTY (rcbj's
// decision on #309): no client is the MDM feed until an operator adds it,
// and the management API's own client is not, which is the separation #164
// decision 2 made on purpose.
//
// **SSF_READ AND SSF_MANAGE ARE ORDINARY NATIVE ROLES, NOT CONSOLE ROLES.**
// The console roles are a roster: their groups come from settings and are
// not stored, people hold them through /admin/rbac, and write-implies-read
// is a property of that roster. These two are not. Each stores its group
// (`ssf-read`, `ssf-manage`) on `roleMemberGroup`, the group is created when
// it is missing and never overwritten, and the permission is the scope of
// the same name. Issuance then asks for both halves (`role_permissions.ts`):
// a person is issued the scope only while they are in the role's group AND
// the application they are signing in to is a member of the role. An
// application's own token is issued it only while that application is a
// member. SSF_MANAGE does not authorize `ssf.read`. A direct user member,
// and a client that confers the role, do not stand in for the group.
// ---------------------------------------------------------------------------
const NATIVE_ROLES = CONSOLE_ROLES.concat([
  // THE ADMIN CONSOLE'S OWN ROLE (#454). What the console needs to draw
  // itself — its frame, its drawings, its form helpers — is a set of
  // operations under `/admin-api/console`, apart from the management
  // operations an external client relies on, and this role is what reaches
  // them. Nobody is a member: it is CONFERRED by the console's client
  // (`roleConferredBy`), so every person who signs in to the console holds it
  // on that token, beside whatever ADMIN_READ or ADMIN_WRITE they hold
  // themselves. A console page that shows realm data asks for both
  // (`mgmt-api/admin_api.ts`, the gate).
  { name: 'ADMIN_CONSOLE', consoleRole: '', permission: 'admin:console',
    groupSettings: [], seedApplications: [],
    seedConferredBy: ['sts-admin-console'],
    what: 'The admin console: the operations under /admin-api/console that ' +
          'exist only to draw the console — its frame, its drawings and its ' +
          'form helpers. Authorizes the admin:console permission. Conferred ' +
          'by the console\'s own client, sts-admin-console, on every person ' +
          'who signs in to the console, and held by nobody as a member. It ' +
          'grants nothing else: a page that shows realm data also asks for ' +
          'ADMIN_READ.' },
  { name: 'DEVICE_COMPLIANCE', consoleRole: '', permission: 'device:compliance',
    groupSettings: [], seedApplications: [],
    what: 'The device compliance feed: an MDM or posture feed reporting a ' +
          'device\'s compliance through POST /admin-api/device-compliance, ' +
          'and nothing else on /admin-api. Authorizes the device:compliance ' +
          'permission. Seeded with no member: add the feed\'s application.' },
  { name: 'SSF_READ', consoleRole: '', permission: 'ssf.read',
    groupSettings: [], seedApplications: [], seedGroups: ['ssf-read'],
    what: 'Shared Signals read. Authorizes the ssf.read permission. A ' +
          'person is issued it only while they belong to this role\'s ' +
          'group, seeded as ssf-read, and the application they are signing ' +
          'in to is a member of this role. An application is issued it on ' +
          'its own token only while it is a member. SSF_MANAGE does not ' +
          'authorize it.' },
  { name: 'SSF_MANAGE', consoleRole: '', permission: 'ssf.manage',
    groupSettings: [], seedApplications: [], seedGroups: ['ssf-manage'],
    what: 'Shared Signals write. Authorizes the ssf.manage permission. A ' +
          'person is issued it only while they belong to this role\'s ' +
          'group, seeded as ssf-manage, and the application they are ' +
          'signing in to is a member of this role. An application is issued ' +
          'it on its own token only while it is a member. It does not ' +
          'authorize ssf.read.' },
  // THE TWO REPORT ROLES (#1030, 2026-10-27). Who may be issued `report:use`
  // and `report:admin` was a group check written into `report/rights.ts`
  // (`report.usersGroup`, plus the console administrators) rather than a
  // role, which is the arrangement every other native permission left
  // behind with #303. They are ordinary native roles now, in the SSF roles'
  // shape with one difference: a person holds one through its group (or as
  // a direct member) and an APPLICATION holds one by being a member, and
  // nothing asks whether the application a person signs in to is a member
  // — the two scopes are declared on `sts-report` (#110), as the admin
  // scopes are on the console, and that declaration is the client's half.
  // A console administrator IS one since #1038 (rcbj, 2026-10-27, reversing
  // #1030's "the report groups are the basis"): `role_permissions.ts`'s
  // `heldRoles()` gives Admin Write REPORT_ADMIN and REPORT_USE and Admin
  // Read REPORT_USE, in the realm whose roster says so; the default realm's
  // roster reaches every realm's reports through `report/report_api.ts`.
  // What a holder may reach is the access-control policy's report rules
  // (`xacml/xacml_templates.ts`), never these rows.
  // `sts-api-client` (#1139) is seeded a member: the bootstrap client calls
  // the reports API as well as the management API.
  { name: 'REPORT_USE', consoleRole: '', permission: 'report:use',
    groupSettings: [], seedApplications: ['sts-api-client'],
    seedGroups: ['report-users'],
    what: 'Reports, as a user. Authorizes the report:use permission: the ' +
          'reports application and /report-api for the definitions and ' +
          'jobs the holder owns or is shared, as the access-control ' +
          'policy decides. A person holds it through this role\'s group, ' +
          'seeded as report-users, as a direct member, or on the console ' +
          'roster (Admin Read, Admin Write or Security Administrator); an ' +
          'application ' +
          'holds it as a member and is issued it on its own token, ' +
          'reaching only the definitions and jobs it defined. The ' +
          'bootstrap client, sts-api-client, is seeded a member.' },
  { name: 'REPORT_ADMIN', consoleRole: '', permission: 'report:admin',
    groupSettings: [], seedApplications: [], seedGroups: ['report-admins'],
    what: 'Reports, as an administrator. Authorizes the report:admin ' +
          'permission: every definition and every job in the realm, as the ' +
          'access-control policy decides. A person holds it through this ' +
          'role\'s group, seeded as report-admins, as a direct member, or ' +
          'as Admin Write on the console roster; ' +
          'an application holding it still reaches only what it defined. ' +
          'It does not authorize report:use: a token asks for the scopes ' +
          'it needs.' }
]);

function nativeRoleFor(name) {
  log.debug("Entering nativeRoleFor().");
  const wanted = String(name == null ? '' : name);
  log.debug("Leaving nativeRoleFor().");
  return NATIVE_ROLES.filter(function (one) {
    return one.name === wanted;
  })[0] || null;
}

function isNativeRole(name) {
  log.debug("Entering isNativeRole().");
  log.debug("Leaving isNativeRole().");
  return !!nativeRoleFor(name);
}

/**
 * Returns the `CONSOLE_ROLES` row of a role name.
 *
 * @param name - a role name
 * @returns the row, or null when the name is not a console role
 */
function consoleRoleFor(name) {
  log.debug("Entering consoleRoleFor().");
  const wanted = String(name == null ? '' : name);
  log.debug("Leaving consoleRoleFor().");
  return CONSOLE_ROLES.filter(function (one) {
    return one.name === wanted;
  })[0] || null;
}

/**
 * Tells whether a role name is one of the three console roles.
 *
 * @param name - a role name
 * @returns true for ADMIN_READ, ADMIN_WRITE or SECURITY_ADMIN
 */
function isConsoleRole(name) {
  log.debug("Entering isConsoleRole().");
  log.debug("Leaving isConsoleRole().");
  return !!consoleRoleFor(name);
}

/**
 * The configuration keys naming a group that grants a console role to its
 * members: the console roster's groups.
 */
const CONSOLE_GROUP_SETTINGS = Object.freeze(CONSOLE_ROLES.reduce(
  function (out, row) {
    return out.concat(row.groupSettings);
  }, []).filter(function (key, at, all) {
  return all.indexOf(key) === at;
}));

// THE SETTINGS THAT NAME A ROLE'S GROUP, ALL OF THEM (#3274): each built-in
// role's that is held through a group, and the console roles'. Whatever keeps
// such a group closed reads this (`common/ownership.ts`, and the federated
// groups through it), so a role added to the tables above is in it.
// `common/registration_policy.ts` cannot require this file and has a copy;
// `tests/role_group_settings.js` holds the two to each other.
/**
 * The configuration keys naming a group that grants a built-in or a console
 * role to its members.
 */
const GROUP_SETTINGS = Object.freeze(CONSOLE_GROUP_SETTINGS.concat(
  BUILT_IN.filter(function (row) {
    return !!row.groupSetting;
  }).map(function (row) {
    return String(row.groupSetting);
  })).filter(function (key, at, all) {
  return all.indexOf(key) === at;
}));

// The group names a console role is held through, from the settings.
function consoleRoleGroups(row) {
  log.debug("Entering consoleRoleGroups().");
  const out = [];
  row.groupSettings.forEach(function (key) {
    const group = String(config.value(key) || '').trim();
    if (group && out.indexOf(group) < 0) {
      out.push(group);
    }
  });
  log.debug("Leaving consoleRoleGroups().");
  return out;
}

// ---------------------------------------------------------------------------
// DOES THIS PARTY HOLD A CONSOLE ROLE (#3283): THE ONE QUESTION, asked by
// whoever keeps a rule for administrators (`common/delegation_policy.ts`,
// `common/credentials.ts`, `common/browser_devices.ts`,
// `common/admin_device_requirement.ts`, and the management API and the
// directory socket about an application that holds SECURITY_ADMIN). In the
// ambient realm, by MEMBERSHIP: a person through the groups the settings
// name, an application through the role's own list. Never through the open
// console, which gives everybody every role while nobody has claimed it.
//
// **WHAT CANNOT BE READ IS A YES**: each of those callers adds a rule for a
// holder, so not knowing adds it too. The one caller that needs the other
// answer asks with `unread: 'throw'` and says why. A console role is seeded
// in every realm and cannot be removed, so an entry that is not there was
// not read either. A process with no directory has no register at all, and
// nobody in it holds anything.
//
// COST: for an application, a read by name of each console role's entry and
// a walk of the applications it lists: no other role, and no person or group
// (a console role lists none). It has no index: the list is of the few
// programs that administer the realm, and what bounds it is the size of one
// directory entry. For a person, the group index `groupsOfUser()` reads, or
// `groups` where the caller has them.
// ---------------------------------------------------------------------------
function consoleRoleEntry(name) {
  log.debug("Entering consoleRoleEntry(). " + name);
  // A directory slot filled by a test may have the listing alone.
  const entry = typeof directory.roleEntry === 'function'
    ? directory.roleEntry(name)
    : directory.allRoles().filter(function (one) {
      return one.name === name;
    })[0];
  if (!entry) {
    log.debug("Leaving consoleRoleEntry(). Not there.");
    throw new Error('the entry of ' + name + ' is not there');
  }
  log.debug("Leaving consoleRoleEntry().");
  return entry;
}

/**
 * Tells whether a person or an application holds a console role by
 * membership, in the ambient realm. What cannot be read is a yes.
 *
 * @param kind - `application`, or anything else for a person
 * @param name - the person's name; for an application its identifier and
 *   its client_ids, as a list, since a role may name it by either
 * @param options - `role`, one console role to ask about instead of any;
 *   `groups`, the person's groups where the caller has read them, by cn;
 *   `unread: 'throw'`, to be told that it cannot be read
 * @returns true when they hold one
 */
function holdsConsoleRole(kind, name, options) {
  log.debug("Entering holdsConsoleRole(). kind=" + kind);
  const asked = options || {};
  const names = trimmedValues([].concat(name == null ? [] : name));
  const who = names[0] || '';
  if (!who || !directory) {
    log.debug("Leaving holdsConsoleRole(). Nobody, or no directory.");
    return false;
  }
  const rows = CONSOLE_ROLES.filter(function (row) {
    return !asked.role || row.name === asked.role;
  });
  let held = false;
  try {
    if (kind === 'application') {
      held = rows.some(function (row) {
        const listed = trimmedValues(DomainClasses.Role.fromEntry(
          consoleRoleEntry(row.name).attributes || {}).memberApplications);
        return names.some(function (one) {
          return contains(listed, one);
        });
      });
    } else {
      const groups = asked.groups || directory.groupsOfUser(who) || [];
      held = rows.some(function (row) {
        return consoleRoleGroups(row).some(function (group) {
          return contains(groups, group);
        });
      });
    }
  } catch (e) {
    if (asked.unread === 'throw') {
      log.debug("Leaving holdsConsoleRole(). Not read; the caller is told.");
      throw e;
    }
    // Once a minute, whatever else is read meanwhile, not once per question.
    const more = require('./log_interval').due('STS-XACML-0361');
    if (more !== null) {
      log.error(errorCodes.tag('STS-XACML-0361') + 'roles: whether "' + who +
                '" holds a console role could not be read, and until it can ' +
                'be, whoever is asked about is taken to hold one: ' +
                ((e && e.message) || e) + more);
    }
    held = true;
  }
  log.debug("Leaving holdsConsoleRole(). " + held);
  return held;
}

// A CLIENT NAMED ON A CONSOLE ROLE CONFERS NOTHING (#3283). `write()` refuses
// one (STS-XACML-0089), and a value the entry holds all the same is left out
// when it is read, as a person or a group on it is. Said once for each entry,
// so that an administrator hears of it.
const conferrersSaid = new Set();

function noteConsoleConferrers(dn, name, clients) {
  log.debug("Entering noteConsoleConferrers().");
  if (clients.length && !conferrersSaid.has(dn)) {
    conferrersSaid.add(dn);
    log.warn(errorCodes.tag('STS-XACML-0362') + 'roles: the entry ' + dn +
             ' names a client that confers ' + name + ' (roleConferredBy: ' +
             clients.join(', ') + '). It confers nothing: a console role is ' +
             'held by membership alone. Take the value off the entry.');
  }
  log.debug("Leaving noteConsoleConferrers().");
}

/**
 * Lists the built-in roles for a menu or a policy author.
 *
 * @returns `{ name, what, builtIn: true }` per built-in role
 */
function builtInCatalogue() {
  log.debug("Entering builtInCatalogue().");
  log.debug("Leaving builtInCatalogue().");
  return BUILT_IN.map(function (one) {
    return { name: one.name, what: one.what, builtIn: true };
  });
}

// ---------------------------------------------------------------------------
// THE DIRECTORY SLOT.
// ---------------------------------------------------------------------------
let directory = null;
let warnedAboutNoDirectory = false;

/**
 * Fills the directory slot through which the register reads and writes
 * `ou=roles`; `ldap/ldap_server.js` fills it.
 *
 * @param hooks - the directory's role hooks (`allRoles`, `roleEntry`,
 *   `writeRole`, `deleteRole`, `groupsOfUser`, `ensureGroup`, and since #604
 *   `resolveOwner`), or null
 */
function setDirectory(hooks) {
  log.debug('Entering setDirectory().');
  directory = hooks || null;
  log.debug('Leaving setDirectory(). The role register ' +
            (directory ? 'has its container.' : 'has none.'));
}

// WHAT IS CURRENTLY INSTALLED, so that a test which stubs the slot can put
// back what was there rather than `null` — `xacml_store.js` argues why that
// distinction is not pedantry, and it is the same one process, one reference
// situation here.
/**
 * Returns what the directory slot currently holds, so a test that stubs it
 * can put back what was there.
 *
 * @returns the installed hooks, or null
 */
function directoryInstalled() {
  log.debug("Entering directoryInstalled().");
  log.debug("Leaving directoryInstalled().");
  return directory;
}

function haveDirectory() {
  log.debug("Entering haveDirectory().");
  if (directory && typeof directory.allRoles === 'function') {
    log.debug("Leaving haveDirectory().");
    return true;
  }
  if (!warnedAboutNoDirectory) {
    warnedAboutNoDirectory = true;
    log.warn('roles: the embedded directory was never loaded, so there is no ' +
             'ou=roles to hold a role. The six BUILT-IN roles still answer — ' +
             'they are computed rather than stored — so an application ' +
             'requiring EVERYBODY still admits everybody, which is the ' +
             'default. Only configured roles are missing. There is no ' +
             'fallback store, deliberately: a role register that quietly ' +
             'lived in memory would decide things nobody could find.');
  }
  log.debug("Leaving haveDirectory().");
  return false;
}

// ---------------------------------------------------------------------------
// READING THE REGISTER.
// ---------------------------------------------------------------------------
// A role's list as this module has always answered it: each value trimmed and
// the empty ones gone, which a concept's list does not do for it (#1390).
// ---------------------------------------------------------------------------
// DYNAMIC SELECTABLE ROLES (#1072, rcbj's decisions of 2026-11-20).
//
// A role is held one of two ways. `static` is what every role written before
// #1072 is and stays: the users, groups and applications listed hold it.
// `dynamic-selectable` is a role NOBODY holds: a person its own XACML
// eligibility policy permits is OFFERED it at sign-in, and holds it for that
// sign-in's application only if they choose it. The role is still a role —
// its permissions, its application and its display name are the ones every
// other role has — so nothing about what a role DOES is duplicated.
//
// **A DYNAMIC ROLE HAS NO MEMBERS (rcbj's decision 1)**, so a person never
// both holds a role outright and is offered it. The mode cannot change while
// the role has a member, and a member cannot be written onto a dynamic role.
// No conferring client either: a role a client confers is held by everybody
// signing in through it, which is the opposite of being chosen. The console
// and native roles keep their fixed holders and cannot be dynamic.
//
// Only the definition lives here. The eligibility decision is the PDP's
// (`xacml/role_eligibility.ts`), and what a sign-in chose is on the session
// (`authn/role_selection.ts`); this file stays a leaf.
// ---------------------------------------------------------------------------
const MEMBERSHIP_MODES = ['static', 'dynamic-selectable'];
const SELECTION_KINDS = ['optional', 'required'];

// The stored mode, with absent and anything unknown read as `static`: a
// value this service did not write is not a reason to offer a role.
// Hot path: read for every role on every listing, so no Entering/Leaving
// pair would drown the log.
function membershipModeOf(value) {
  const text = String(Array.isArray(value) ? value[0] || '' : value || '')
    .trim().toLowerCase();
  return text === 'dynamic-selectable' ? 'dynamic-selectable' : 'static';
}

/**
 * Whether a role row (as `all()` draws it) is a dynamic selectable role.
 *
 * @param row - the role row
 * @returns true for `dynamic-selectable`
 */
function isDynamic(row) {
  log.debug("Entering isDynamic().");
  const yes = !!row && row.membershipMode === 'dynamic-selectable';
  log.debug("Leaving isDynamic(). " + yes);
  return yes;
}

/**
 * Every dynamic selectable role of the ambient realm, sorted by name.
 *
 * @returns the rows as `all()` draws them
 */
function dynamicRoles() {
  log.debug("Entering dynamicRoles().");
  const out = all().filter(isDynamic);
  log.debug("Leaving dynamicRoles(). " + out.length + " role(s).");
  return out;
}

// ---------------------------------------------------------------------------
// THE SELECTION READER (#1072, rule 3e): which dynamic roles a SESSION chose,
// and still holds. A slot rather than a require, BOTH WAYS ROUND: this file
// is a leaf (`common/CLAUDE.md` 3u) and `authn/role_selection.ts`, which
// answers, requires it — so a require from here would close a cycle; and
// the answer needs the session and the eligibility decision, neither of
// which a leaf may reach. Filled by `role_selection.ts`'s wire step at 23c.
//
// **EMPTY IS NOBODY'S CHOICE**: with no reader installed, or one that
// throws, no dynamic role is held anywhere — the fail-closed reading the
// ticket's 11.4 asks for. A dynamic role is never held any other way.
// ---------------------------------------------------------------------------
let selectionReader = null;

/**
 * Installs the reader of a session's chosen dynamic roles (#1072).
 *
 * @param reader - `{ selectedFor(context) }`, answering the role names (an
 *   application's as `<role>@<application>`) the context's session chose
 *   for the context's applications and is still eligible for; or null
 */
function setSelectionReader(reader) {
  log.debug("Entering setSelectionReader().");
  selectionReader = reader && typeof reader.selectedFor === 'function'
    ? reader : null;
  log.debug("Leaving setSelectionReader(). " +
            (selectionReader ? 'Installed.' : 'Empty.'));
}

/**
 * Returns what the selection slot holds, so a test that stubs it can put
 * back what was there.
 *
 * @returns the installed reader, or null
 */
function selectionReaderInstalled() {
  log.debug("Entering selectionReaderInstalled().");
  log.debug("Leaving selectionReaderInstalled().");
  return selectionReader;
}

// The dynamic roles a context's session chose for its applications: full
// names, each a dynamic role of this realm. Nothing without a session, a
// person and a reader; a throw is nothing, logged.
function selectedRolesOf(context) {
  log.debug("Entering selectedRolesOf().");
  if (!selectionReader || context.kind !== 'user' || !context.name ||
      !context.sessionId || context.crossRealm) {
    log.debug("Leaving selectedRolesOf(). None asked.");
    return [];
  }
  let named = [];
  try {
    named = selectionReader.selectedFor({
      username: context.name, sessionId: context.sessionId,
      applications: (context.selectionApplications ||
                     context.applications).slice() }) || [];
  } catch (error) {
    log.debug("Caught in selectedRolesOf(): " +
              ((error && error.message) || error));
    log.error(errorCodes.tag('STS-XACML-0324') + 'roles: the selection ' +
              'reader threw for "' + context.name + '"; no dynamic role is ' +
              'held: ' + ((error && error.message) || error));
    named = [];
  }
  log.debug("Leaving selectedRolesOf(). " + named.length + " role(s).");
  return named.map(String);
}

function trimmedValues(values) {
  log.debug("Entering trimmedValues().");
  const out = (values || []).map(function (one) {
    return String(one).trim();
  }).filter(function (one) {
    return one.length > 0;
  });
  log.debug("Leaving trimmedValues().");
  return out;
}

/**
 * Lists the configured roles in the ambient realm's `ou=roles`, sorted by
 * name.
 *
 * A console role's groups and permission come from the settings and the
 * table, not the entry.
 * @returns one row per role: `name`, `dn`, `id` (its entryUUID),
 *   `displayName`, `memberTypes`, `description`, `users`, `groups`,
 *   `applications`, `permissions`, `console` and `builtIn: false`; empty
 *   with no directory
 */
function all() {
  log.debug('Entering all().');
  if (!haveDirectory()) {
    log.debug('Leaving all(). No directory.');
    return [];
  }
  const rows = directory.allRoles().map(function (entry) {
    const at = entry.attributes || {};
    // What the role says comes from its concept (#1390), and its entryUUID
    // from DirectoryEntry's, which any entry carries (#1579).
    const role = DomainClasses.Role.fromEntry(at);
    const consoleRow = consoleRoleFor(entry.name);
    const nativeRow = nativeRoleFor(entry.name);
    // THE APPLICATION A ROLE BELONGS TO (#310), and its name inside it: the
    // part of `<role>@<application>` before the separator, which is what a
    // token for that application carries and its requirement names.
    const application = role.roleApplication || '';
    if (consoleRow) {
      noteConsoleConferrers(entry.dn, entry.name,
                            trimmedValues(role.roleConferredBy));
    }
    return {
      name: entry.name,
      application: application,
      localName: application && String(entry.name).endsWith(
        APPLICATION_SEPARATOR + application)
        ? String(entry.name).slice(0, String(entry.name).length -
                                      application.length - 1)
        : entry.name,
      dn: entry.dn,
      // ITS STABLE ID (#93): the entry's entryUUID, which the directory keeps
      // across every rewrite of the entry and a delete and re-create does
      // not, so a caller holding it can tell the role from a namesake.
      id: String(DomainClasses.DirectoryEntry.fromEntry(at).entryUuid || '')
        .toLowerCase(),
      displayName: role.displayName || '',
      // WHO MAY HOLD IT (#93); empty is both kinds.
      memberTypes: trimmedValues(role.roleAllowedMemberType),
      description: role.description || '',
      // A console role's people and groups are the roster's, never stored:
      // see THE CONSOLE ROLES.
      users: consoleRow ? [] : trimmedValues(role.memberUsers),
      groups: consoleRow ? consoleRoleGroups(consoleRow)
                         : trimmedValues(role.memberGroups),
      applications: trimmedValues(role.memberApplications),
      // THE CLIENTS THAT CONFER IT (#454) on every person signing in
      // through them. None confers a console role (#3283).
      conferredBy: consoleRow ? [] : trimmedValues(role.roleConferredBy),
      permissions: nativeRow ? [nativeRow.permission]
                             : trimmedValues(role.permissions),
      // WHO ANSWERS FOR IT (#604): the `owner` DNs as stored.
      owners: trimmedValues(role.owner),
      // CLOSED TO ITS OWNERS (#607, rcbj's decision 4): an administrator's
      // mark, which the access-control policy's owner rule reads.
      ownerProtected: role.stsOwnerProtected === true,
      console: !!consoleRow,
      // Seeded in every realm, undeletable, its permission fixed (#309).
      native: !!nativeRow,
      // HOW IT IS HELD (#1072): `static`, membership as it always was, or
      // `dynamic-selectable`, offered at sign-in to whoever its own
      // eligibility policy permits. See DYNAMIC SELECTABLE ROLES.
      membershipMode: membershipModeOf(role.roleMembershipMode),
      eligibilityPolicy: String(role.roleEligibilityPolicy || ''),
      selection: String(role.roleSelection || '') === 'required'
        ? 'required' : 'optional',
      exclusiveGroup: String(role.roleSelectionExclusive || ''),
      builtIn: false
    };
  });
  rows.sort(function (a, b) {
    return a.name.localeCompare(b.name);
  });
  log.debug('Leaving all(). ' + rows.length + ' role(s).');
  return rows;
}

/**
 * Returns one configured role by name.
 *
 * @param name - the role name
 * @returns the row as `all()` draws it, or null
 */
function read(name) {
  log.debug('Entering read(). name=' + name);
  const wanted = String(name || '');
  const found = all().filter(function (row) {
    return row.name === wanted;
  })[0] || null;
  log.debug('Leaving read(). ' + (found ? 'Found.' : 'Not here.'));
  return found;
}

// Every role a policy or a console menu may name: the configured ones and the
// built-in ones, in one list, marked. One list because a policy author
// choosing a required role does not care which kind it is — and the mark is
// there because everything else about them differs.
/**
 * Lists every role a policy or console menu may name: the built-in ones and
 * the configured ones, each marked `builtIn`.
 *
 * @returns `{ name, what, builtIn }` per role, with `members` (a count) on a
 *   configured one
 */
function catalogue() {
  log.debug('Entering catalogue().');
  const out = builtInCatalogue().concat(all().map(function (row) {
    return { name: row.name, what: row.description, builtIn: false,
             members: row.users.length + row.groups.length +
                      row.applications.length };
  }));
  log.debug('Leaving catalogue(). ' + out.length + ' role(s).');
  return out;
}

// ---------------------------------------------------------------------------
// WRITING.
// ---------------------------------------------------------------------------
/**
 * Checks a proposed role name: present, not a built-in name, and up to 64
 * characters that can be an LDAP RDN and a claim value.
 *
 * @param name - the proposed name
 * @returns a sentence saying what is wrong, or null when the name is good
 */
function checkName(name) {
  log.debug("Entering checkName().");
  const text = String(name || '').trim();
  if (!text) {
    log.debug("Leaving checkName().");
    return 'A role needs a name.';
  }
  if (isBuiltIn(text)) {
    log.debug("Leaving checkName().");
    return 'There is already a built-in role called "' + text + '", and the ' +
           'built-in ones are COMPUTED rather than stored — a stored role of ' +
           'the same name could never be reached, because the resolver ' +
           'answers the built-in one first. The six are: ' +
           BUILT_IN_NAMES.join(', ') + '.';
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9 ._:@-]{0,63}$/.test(text)) {
    log.debug("Leaving checkName().");
    return 'A role name is up to 64 characters of letters, digits, and ' +
           '. _ : @ - or a space, starting with a letter or a digit. "' +
           text + '" is not, and the name becomes an LDAP RDN and a value in ' +
           'a token claim.';
  }
  log.debug("Leaving checkName().");
  return null;
}

/**
 * Creates or replaces a configured role in the ambient realm's `ou=roles`.
 *
 * A person or a foreign group on a console role is refused: its people are
 * the console roster's. A console role's permission is fixed.
 * @param name - the role name
 * @param record - `{ description, displayName, memberTypes, users, groups,
 *   applications, permissions, application }`
 * @returns `{ ok: true, name }`, or `{ ok: false, why }` carrying an error
 *   code
 */
function write(name, record) {
  log.debug('Entering write(). name=' + name);
  const limited = require('./protected_fields').limitRefusal({
    write: 'entry', role: { name: String(name), after: record || {} } });
  if (limited) {
    log.debug('Leaving write(). It limits agents.');
    return errorCodes.mark({ ok: false, why: limited.errors.join(' ') },
                           errorCodes.codeOf(limited));
  }
  const problem = checkName(name);
  if (problem) {
    log.debug('Leaving write(). ' + problem);
    return errorCodes.mark({ ok: false, why: problem }, 'STS-XACML-0055');
  }
  if (!haveDirectory()) {
    log.debug('Leaving write(). No directory.');
    return errorCodes.mark({ ok: false,
             why: 'There is no embedded directory in this process, so there ' +
                  'is nowhere to keep a role. ou=roles IS the register.' },
             'STS-XACML-0026');
  }
  const given = record || {};
  // AN APPLICATION'S ROLE (#310): named `<role>@<application>`, the local
  // part a role name of its own. The application is not looked up here —
  // this file is a leaf and knows no registry — so the caller that creates
  // one says it exists (`admin_actions.ts`).
  const application = String(given.application || '').trim();
  if (application) {
    const local = String(name).slice(0, Math.max(0, String(name).length -
                                                    application.length - 1));
    if (String(name) !== local + APPLICATION_SEPARATOR + application ||
        !local || local.indexOf(APPLICATION_SEPARATOR) >= 0 ||
        checkName(local)) {
      log.debug('Leaving write(). Not a well-formed application role name.');
      return errorCodes.mark({ ok: false,
               why: 'An application\'s role is named <role>' +
                    APPLICATION_SEPARATOR + '<application>, the role part a ' +
                    'role name with no "' + APPLICATION_SEPARATOR + '" in it; "' +
                    name + '" for "' + application + '" is not.' },
               'STS-XACML-0080');
    }
    if (nativeRoleFor(local) || isBuiltIn(local)) {
      log.debug('Leaving write(). A reserved role name for an application.');
      return errorCodes.mark({ ok: false,
               why: '"' + local + '" is a role of this service itself and ' +
                    'cannot be an application\'s role too: a token would ' +
                    'carry one name meaning two things.' }, 'STS-XACML-0080');
    }
  }
  const consoleRow = consoleRoleFor(name);
  if (consoleRow && ((given.users || []).length ||
                     (given.groups || []).some(function (group) {
                       return consoleRoleGroups(consoleRow)
                         .indexOf(String(group)) < 0;
                     }))) {
    log.debug('Leaving write(). A person or group on a console role.');
    return errorCodes.mark({ ok: false,
             why: '"' + name + '" is one of the console roles, and the ' +
                  'people who hold it are the console roster\'s: add them to ' +
                  'its group on /admin/rbac (or ' +
                  'POST /admin-api/rbac/grant). The groups are the settings ' +
                  CONSOLE_GROUP_SETTINGS.join(', ') + ', and two places ' +
                  'granting one role would be two answers. An application ' +
                  'is added here.' }, 'STS-XACML-0075');
  }
  // WHO MAY HOLD IT (#93): `user`, `application`, both, or — none named —
  // both. Checked against the members being written, so a restriction and a
  // member it excludes cannot both be stored, in either order.
  const memberTypes = [];
  const unknownType = (Array.isArray(given.memberTypes) ? given.memberTypes
    : String(given.memberTypes || '').split(/[\s,]+/))
    .map(function (one) {
      return String(one).trim().toLowerCase();
    }).filter(Boolean).filter(function (one) {
      if (MEMBER_TYPES.indexOf(one) < 0) {
        return true;
      }
      if (memberTypes.indexOf(one) < 0) {
        memberTypes.push(one);
      }
      return false;
    });
  if (unknownType.length) {
    log.debug('Leaving write(). An unknown member type.');
    return errorCodes.mark({ ok: false,
             why: 'A role\'s member types are ' + MEMBER_TYPES.join(' and ') +
                  '; "' + unknownType.join('", "') + '" is not one.' },
             'STS-XACML-0081');
  }
  if (consoleRow && memberTypes.length) {
    log.debug('Leaving write(). A console role cannot be restricted.');
    return errorCodes.mark({ ok: false,
             why: '"' + name + '" is a console role: the ' +
                  'console roster grants it to people and the seed to the ' +
                  'management API\'s application, so it holds both kinds and ' +
                  'cannot be restricted to one.' }, 'STS-XACML-0083');
  }
  const excluded = memberTypes.length ? [
    memberTypes.indexOf('user') < 0 &&
      ((given.users || []).length || (given.groups || []).length)
      ? 'people or groups' : '',
    memberTypes.indexOf('application') < 0 &&
      (given.applications || []).length ? 'applications' : ''
  ].filter(Boolean) : [];
  if (excluded.length) {
    log.debug('Leaving write(). A member of a kind the role excludes.');
    return errorCodes.mark({ ok: false,
             why: '"' + name + '" may be held by ' +
                  (memberTypes.indexOf('user') >= 0 ? 'people' :
                                                      'applications') +
                  ' only, and ' + excluded.join(' and ') + ' cannot be ' +
                  'its members.' }, 'STS-XACML-0082');
  }
  // THE CLIENTS THAT CONFER IT (#454). `undefined` keeps what the entry
  // holds, because every caller of this function writes the WHOLE record and
  // all but one of them were written before the attribute existed — a
  // describe-role or an add-member that dropped it would silently stop the
  // console's client conferring ADMIN_CONSOLE. Two kinds of role may not be
  // conferred: one only applications may hold (it is conferred on PEOPLE),
  // and the console roles, whose people are the roster's — the reason a
  // person cannot be written onto them is the reason a client cannot hand
  // them out either.
  const before = read(name) || {};
  // THE OWNERS (#604), kept when the caller does not name them, for
  // `conferredBy`'s reason below: every caller writes the whole record and
  // all but the owner doors were written before the attribute existed.
  const owners = (given.owners === undefined ? (before.owners || [])
    : given.owners).map(function (one) {
      return String(one).trim();
    }).filter(function (one, at, list) {
      return one && list.indexOf(one) === at;
    });
  // THE MARK THAT CLOSES IT TO ITS OWNERS (#607), kept the same way: only
  // `setOwnerProtected()` names it.
  const ownerProtected = given.ownerProtected === undefined
    ? before.ownerProtected === true : given.ownerProtected === true;
  const conferredBy = (given.conferredBy === undefined
    ? (before.conferredBy || [])
    : given.conferredBy).map(function (one) {
      return String(one).trim();
    }).filter(function (one, at, list) {
      return one && list.indexOf(one) === at;
    });
  if (conferredBy.length && consoleRow) {
    log.debug('Leaving write(). A console role conferred by a client.');
    return errorCodes.mark({ ok: false,
             why: '"' + name + '" is a console role, and the ' +
                  'people who hold it are the console roster\'s: a client ' +
                  'cannot confer it on everybody signing in through it. ' +
                  'Grant it on /admin/rbac.' }, 'STS-XACML-0089');
  }
  // HOW IT IS HELD (#1072), kept when the caller does not name it, for
  // `conferredBy`'s reason: every caller writes the whole record.
  const modeGiven = given.membershipMode === undefined
    ? (before.membershipMode || 'static')
    : String(given.membershipMode || 'static').trim().toLowerCase();
  if (MEMBERSHIP_MODES.indexOf(modeGiven) < 0) {
    log.debug('Leaving write(). An unknown membership mode.');
    return errorCodes.mark({ ok: false,
             why: 'A role\'s membership mode is ' +
                  MEMBERSHIP_MODES.join(' or ') + '; "' + modeGiven +
                  '" is not one.' }, 'STS-XACML-0303');
  }
  const dynamic = modeGiven === 'dynamic-selectable';
  if (dynamic && (consoleRow || nativeRoleFor(name))) {
    log.debug('Leaving write(). A console or native role made dynamic.');
    return errorCodes.mark({ ok: false,
             why: '"' + name + '" is one of this service\'s own roles, ' +
                  'whose holders are fixed (the console roster, or the ' +
                  'seed); it cannot be offered at sign-in instead.' },
             'STS-XACML-0305');
  }
  if (dynamic && ((given.users || []).length ||
                  (given.groups || []).length ||
                  (given.applications || []).length || conferredBy.length)) {
    log.debug('Leaving write(). A dynamic role with members.');
    return errorCodes.mark({ ok: false,
             why: '"' + name + '" is a dynamic selectable role, which ' +
                  'nobody holds: it is offered at sign-in to whoever its ' +
                  'eligibility policy permits, so it can have no member ' +
                  'and no conferring client. Make it static to give it ' +
                  'members, or take them off before making it dynamic.' },
             'STS-XACML-0304');
  }
  if (dynamic && memberTypes.length && memberTypes.indexOf('user') < 0) {
    log.debug('Leaving write(). A dynamic role only applications may hold.');
    return errorCodes.mark({ ok: false,
             why: '"' + name + '" may be held by applications only, and a ' +
                  'dynamic role is chosen by a PERSON at sign-in.' },
             'STS-XACML-0308');
  }
  const selectionGiven = given.selection === undefined
    ? (before.selection || 'optional')
    : String(given.selection || 'optional').trim().toLowerCase();
  if (SELECTION_KINDS.indexOf(selectionGiven) < 0) {
    log.debug('Leaving write(). An unknown selection kind.');
    return errorCodes.mark({ ok: false,
             why: 'A dynamic role\'s selection is ' +
                  SELECTION_KINDS.join(' or ') + '; "' + selectionGiven +
                  '" is not one.' }, 'STS-XACML-0306');
  }
  const exclusiveGiven = String(given.exclusiveGroup === undefined
    ? (before.exclusiveGroup || '') : (given.exclusiveGroup || '')).trim();
  if (exclusiveGiven &&
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(exclusiveGiven)) {
    log.debug('Leaving write(). A malformed exclusive group.');
    return errorCodes.mark({ ok: false,
             why: 'An exclusive group is a name of up to 64 letters, ' +
                  'digits and . _ : -, starting with a letter or a digit; "' +
                  exclusiveGiven + '" is not.' }, 'STS-XACML-0307');
  }
  // THE OWNED ELIGIBILITY POLICY (#1072): written by its lifecycle
  // (`xacml/role_eligibility.ts`), kept by every other write.
  const eligibilityPolicy = String(given.eligibilityPolicy === undefined
    ? (before.eligibilityPolicy || '') : (given.eligibilityPolicy || ''))
    .trim();
  if (conferredBy.length && memberTypes.length &&
      memberTypes.indexOf('user') < 0) {
    log.debug('Leaving write(). Conferred on people, held by applications.');
    return errorCodes.mark({ ok: false,
             why: '"' + name + '" may be held by applications only, and a ' +
                  'role a client confers is held by the PEOPLE who sign in ' +
                  'through it. Let people hold it, or take ' +
                  conferredBy.join(', ') + ' off it.' }, 'STS-XACML-0088');
  }
  // THE CLASS THE SCHEMA ABOVE DECLARES, written on the entry (2026-09-23).
  // Until then a role was the one registry entry carrying no objectClass at
  // all — `cn` and the role attributes only — so `(objectClass=stsRole)`
  // matched nothing and a client listing classes saw an entry with none.
  // Taken from SCHEMA, as `applications.js`'s attributesFor() does, so the
  // published schema and the stored entry cannot name different classes.
  // An entry written before this gains it on its next save; it is not
  // rewritten at load (no migrations).
  const attributes = {
    objectClass: ['top'].concat(SCHEMA.objectClasses.map(function (one) {
      return one.name;
    })),
    roleName: String(name),
    description: String(given.description || ''),
    roleMemberUser: (given.users || []).map(String),
    roleMemberGroup: (given.groups || []).map(String),
    roleMemberApplication: (given.applications || []).map(String),
    roleConferredBy: conferredBy,
    roleApplication: application ? [application] : [],
    roleAllowedMemberType: memberTypes,
    owner: owners,
    stsOwnerProtected: ownerProtected ? ['TRUE'] : [],
    displayName: String(given.displayName || '').trim()
      ? [String(given.displayName).trim()] : [],
    // A native role's permission is fixed (see THE NATIVE ROLES) and
    // written as such, so an ldapsearch shows what the role authorizes.
    rolePermission: nativeRoleFor(name) ? [nativeRoleFor(name).permission]
                                        : (given.permissions || []).map(String),
    // #1072. A static role writes none of them but the policy it may still
    // own, so switching back to static keeps what was configured.
    roleMembershipMode: dynamic ? ['dynamic-selectable'] : [],
    roleEligibilityPolicy: eligibilityPolicy ? [eligibilityPolicy] : [],
    roleSelection: dynamic && selectionGiven === 'required'
      ? ['required'] : [],
    roleSelectionExclusive: dynamic && exclusiveGiven ? [exclusiveGiven] : []
  };
  if (consoleRow) {
    attributes.roleMemberUser = [];
    attributes.roleMemberGroup = [];
  }
  const written = directory.writeRole(String(name), attributes);
  // `{ ok: false }` is truthy. putEntry() answers it for a description
  // that carries an operator code and writes nothing (#1416). The role
  // answer's field is `why`, and it must not be the raw refusal: that
  // object has no `why`, so the door would report a blank sentence. A
  // change to the role's protected fields (its members, #2971) by a
  // principal that may not make it keeps the directory's code and reason,
  // so `/admin-api` answers it as the protected field's 403.
  if (written && written.ok === false) {
    log.debug('Leaving write(). The directory refused: ' + written.reason);
    const refusedFor = written.reason === 'protected-field'
      ? { ok: false, reason: 'protected-field',
          why: (written.errors && written.errors[0]) || '' }
      : { ok: false,
          why: (written.errors && written.errors[0]) ||
               'A description cannot carry an operator error code.' };
    return errorCodes.mark(refusedFor,
             written.reason === 'protected-field' ? 'STS-LDAP-0308'
               : (written.reason === 'nul' ? 'STS-LDAP-0008'
                                           : 'STS-LDAP-0211'));
  }
  if (!written) {
    log.debug('Leaving write(). The directory refused.');
    return errorCodes.mark({ ok: false,
             why: 'The directory would not store the role — it is at its ' +
                  'maximum number of entries.' }, 'STS-XACML-0027');
  }
  log.debug('Leaving write(). Stored.');
  return { ok: true, name: String(name) };
}

/**
 * Deletes a configured role; a built-in or console role is refused.
 *
 * @param name - the role name
 * @returns `{ ok: true }`, or `{ ok: false, why }` carrying an error code
 */
function remove(name) {
  log.debug('Entering remove(). name=' + name);
  const limited = require('./protected_fields').limitRefusal({
    write: 'entry', role: { name: String(name), after: null } });
  if (limited) {
    log.debug('Leaving remove(). It limits agents.');
    return errorCodes.mark({ ok: false, why: limited.errors.join(' ') },
                           errorCodes.codeOf(limited));
  }
  if (isBuiltIn(name)) {
    log.debug('Leaving remove(). Built in.');
    return errorCodes.mark({ ok: false,
             why: '"' + name + '" is a built-in role. It is computed rather ' +
                  'than stored, so there is nothing to delete — and an ' +
                  'application requiring it would be requiring something ' +
                  'that no longer existed.' }, 'STS-XACML-0056');
  }
  if (isNativeRole(name)) {
    log.debug('Leaving remove(). A native role.');
    return errorCodes.mark({ ok: false,
             why: '"' + name + '" authorizes a permission of this service ' +
                  'itself (' + nativeRoleFor(name).permission + ') and is ' +
                  'kept in every realm: without it nobody could ever be ' +
                  'issued that permission there. Take a member out with ' +
                  'remove-member instead.' }, 'STS-XACML-0076');
  }
  if (!haveDirectory() || !directory.deleteRole(String(name))) {
    log.debug('Leaving remove(). Not here.');
    return errorCodes.mark({ ok: false,
             why: 'There is no role called "' + name + '".' },
                           'STS-XACML-0057');
  }
  log.debug('Leaving remove(). Gone.');
  return { ok: true };
}

// ---------------------------------------------------------------------------
// A ROLE'S OWNERS (#604, rcbj: "add the concept of an owner to roles ... use
// the same owners pattern"). The group owners' rules (#603), on a role entry:
// each owner names a PERSON or a GROUP of this realm, resolved by the
// directory's own `resolveOwner` (the service account's resolver, #600); an
// owner must name somebody when it is added; at most MAX_OWNERS. An owner
// deleted since is kept and reported (`kind: ''`). AN OWNER GRANTS NOTHING.
// The write goes through write(), so every rule of the role stays its own.
// ---------------------------------------------------------------------------
/** The most owners a role may name; for more, name a group. */
const MAX_OWNERS = 25;

/**
 * Describes a role's owners, each resolved to a person or a group of this
 * realm, or `kind: ''` where it names nobody now.
 *
 * @param row - the role as `all()` draws it
 * @returns `[{ dn, kind, name, present }]`, in the order the entry holds them
 */
function ownersOf(row) {
  log.debug('Entering ownersOf().');
  const resolve = directory && typeof directory.resolveOwner === 'function'
    ? directory.resolveOwner : null;
  const out = ((row && row.owners) || []).map(function (dn) {
    const found = resolve ? resolve(dn) : { kind: '', dn: '', name: '' };
    return { dn: found.kind ? found.dn : dn, kind: found.kind || '',
             name: found.name || '', present: !!found.kind };
  });
  log.debug('Leaving ownersOf(). ' + out.length);
  return out;
}

/**
 * Returns a configured role's directory entry, as the directory draws an
 * entry (`dn`, `attributes`, `createdAt`, `modifiedAt`).
 *
 * @param name - the role name
 * @returns the entry, or null
 */
function entryOf(name) {
  log.debug('Entering entryOf(). name=' + name);
  if (!haveDirectory()) {
    log.debug('Leaving entryOf(). No directory.');
    return null;
  }
  const found = directory.allRoles().filter(function (one) {
    return one.name === String(name || '');
  })[0] || null;
  log.debug('Leaving entryOf(). ' + (found ? 'Found.' : 'Not here.'));
  return found;
}

// The whole record a role is written back with, its owners replaced.
function recordWithOwners(row, owners) {
  log.debug('Entering recordWithOwners().');
  log.debug('Leaving recordWithOwners().');
  return { description: row.description, users: row.users,
           groups: row.groups, applications: row.applications,
           permissions: row.permissions, application: row.application,
           displayName: row.displayName, memberTypes: row.memberTypes,
           owners: owners };
}

/**
 * Adds one owner to a configured role, writing at once (#604). An owner
 * already listed answers ok with `changed: false`.
 *
 * @param name - the role name
 * @param owner - a person (username, DN or `urn:uuid:` subject) or a group
 *   (cn or DN) of this realm
 * @returns `{ ok: true, changed, role, owner, owners, message }`, or
 *   `{ ok: false, why }` carrying an error code
 */
function addOwner(name, owner) {
  log.debug('Entering addOwner(). name=' + name);
  const row = read(name);
  if (!row) {
    log.debug('Leaving addOwner(). No such role.');
    return errorCodes.mark({ ok: false,
             why: 'There is no role called "' + name + '".' },
             'STS-XACML-0057');
  }
  const wanted = String(owner == null ? '' : owner).trim();
  if (!wanted) {
    log.debug('Leaving addOwner(). No owner.');
    return errorCodes.mark({ ok: false, why: 'Who? Send `owner` with a ' +
             'person (a username or DN) or a group (its cn or DN) of this ' +
             'realm.' }, 'STS-XACML-0173');
  }
  const resolve = directory && typeof directory.resolveOwner === 'function'
    ? directory.resolveOwner : null;
  const resolved = resolve ? resolve(wanted) : { kind: '' };
  if (!resolved.kind) {
    log.debug('Leaving addOwner(). Names nobody.');
    return errorCodes.mark({ ok: false, why: '"' + wanted.slice(0, 128) +
             '" names no person and no group in this realm. An owner ' +
             'answers for the role, so it must name somebody.' },
             'STS-XACML-0174');
  }
  const lower = function (dn) {
    return String(dn || '').toLowerCase().replace(/\s*,\s*/g, ',');
  };
  const before = ownersOf(row);
  const owners = before.map(function (one) {
    return one.dn;
  });
  if (owners.some(function (dn) {
    return lower(dn) === lower(resolved.dn);
  })) {
    log.debug('Leaving addOwner(). Already an owner.');
    return { ok: true, changed: false, role: row.name, owner: resolved.dn,
             owners: before, message: (resolved.name || resolved.dn) +
             ' was already an owner of the role "' + row.name + '".' };
  }
  if (owners.length >= MAX_OWNERS) {
    log.debug('Leaving addOwner(). Too many.');
    return errorCodes.mark({ ok: false, why: 'The role "' + row.name +
             '" already names ' + owners.length + ' owners, the most a ' +
             'role may name (' + MAX_OWNERS + '). Name a group of them ' +
             'instead.' }, 'STS-XACML-0175');
  }
  owners.push(resolved.dn);
  const written = write(row.name, recordWithOwners(row, owners));
  if (!written.ok) {
    log.debug('Leaving addOwner(). The write was refused.');
    return written;
  }
  log.debug('Leaving addOwner(). Added.');
  return { ok: true, changed: true, role: row.name, owner: resolved.dn,
           owners: ownersOf(read(row.name) || row),
           message: (resolved.name || resolved.dn) + ' is now an owner of ' +
                    'the role "' + row.name + '".' };
}

/**
 * Takes one owner off a configured role, writing at once (#604). Refused for
 * a value the role does not list; the last owner may go.
 *
 * @param name - the role name
 * @param owner - the owner's DN, as the role lists it
 * @returns `{ ok: true, changed: true, role, owner, owners, message }`, or
 *   `{ ok: false, why }` carrying an error code
 */
function removeOwner(name, owner) {
  log.debug('Entering removeOwner(). name=' + name);
  const row = read(name);
  if (!row) {
    log.debug('Leaving removeOwner(). No such role.');
    return errorCodes.mark({ ok: false,
             why: 'There is no role called "' + name + '".' },
             'STS-XACML-0057');
  }
  const wanted = String(owner == null ? '' : owner).trim();
  const lower = function (dn) {
    return String(dn || '').toLowerCase().replace(/\s*,\s*/g, ',');
  };
  const kept = (row.owners || []).filter(function (dn) {
    return lower(dn) !== lower(wanted);
  });
  if (!wanted || kept.length === (row.owners || []).length) {
    log.debug('Leaving removeOwner(). Not an owner.');
    return errorCodes.mark({ ok: false, why: '"' + wanted.slice(0, 128) +
             '" is not one of the owners of the role "' + row.name + '".' },
             'STS-XACML-0176');
  }
  const written = write(row.name, recordWithOwners(row, kept));
  if (!written.ok) {
    log.debug('Leaving removeOwner(). The write was refused.');
    return written;
  }
  log.debug('Leaving removeOwner(). Removed.');
  return { ok: true, changed: true, role: row.name, owner: wanted,
           owners: ownersOf(read(row.name) || row),
           message: wanted + ' is no longer an owner of the role "' +
                    row.name + '".' };
}

/**
 * Marks a configured role closed to its owners, or opens it again (#607,
 * rcbj's decision 4), writing at once and keeping everything else.
 *
 * @param name - the role name
 * @param flag - true closes it to its owners
 * @returns `{ ok: true, changed, role, ownerProtected }`, or
 *   `{ ok: false, why }` carrying an error code
 */
function setOwnerProtected(name, flag) {
  log.debug('Entering setOwnerProtected(). name=' + name);
  const row = read(name);
  if (!row) {
    log.debug('Leaving setOwnerProtected(). No such role.');
    return errorCodes.mark({ ok: false,
             why: 'There is no role called "' + name + '".' },
             'STS-XACML-0057');
  }
  const wanted = flag === true;
  if (row.ownerProtected === wanted) {
    log.debug('Leaving setOwnerProtected(). Unchanged.');
    return { ok: true, changed: false, role: row.name,
             ownerProtected: wanted };
  }
  const written = write(row.name, Object.assign(
    recordWithOwners(row, row.owners || []),
    { conferredBy: row.conferredBy, ownerProtected: wanted }));
  if (!written.ok) {
    log.debug('Leaving setOwnerProtected(). The write was refused.');
    return written;
  }
  log.debug('Leaving setOwnerProtected(). Written.');
  return { ok: true, changed: true, role: row.name, ownerProtected: wanted };
}

// ---------------------------------------------------------------------------
// SEEDING THE NATIVE ROLES (the console roles, DEVICE_COMPLIANCE since
// #309, and SSF_READ and SSF_MANAGE), in the AMBIENT realm —
// `ldap_server.js` calls it where it seeds this process's own applications,
// for the default realm at startup and inside each realm's builder, and
// again after a persistence restore replaces the tree. An entry already
// there is left exactly as it is, as `applications.js` leaves its seeded
// clients: an operator who took the management API's client out of a role,
// or who renamed a Shared Signals role's group, meant it.
//
// A role's seed groups are a different matter. They are created only when
// the DN is absent, and an existing group is never rewritten: `putEntry`
// would replace the members, and a restore that then re-seeds would wipe
// the person an operator had added. The group is ensured even when the role
// entry is already there, so an upgrade that finds the role and not the
// group still gains the group, empty.
// Returns how many roles were created.
// ---------------------------------------------------------------------------
/**
 * Creates one native role's seed groups in the ambient realm when their DNs
 * are absent. An existing group, members included, is left as it is.
 *
 * A directory slot with no `ensureGroup` — a test stub — skips the groups.
 * The role is still seeded; the group can be created later.
 * @param row - a `NATIVE_ROLES` row
 */
function ensureSeedGroups(row) {
  log.debug('Entering ensureSeedGroups().');
  if (!directory || typeof directory.ensureGroup !== 'function') {
    log.debug('Leaving ensureSeedGroups(). The directory has no ensureGroup.');
    return;
  }
  (row.seedGroups || []).forEach(function (name) {
    const made = directory.ensureGroup(name, {
      note: 'Members of this group hold the native role ' + row.name +
            ' when that role lists the group. Seeded empty; adding a ' +
            'member is how a person is granted ' + row.permission + '.',
      origin: 'seed',
      actor: 'seed',
      channel: 'internal'
    });
    if (!made || made.ok !== true) {
      const why = made && made.errors ? made.errors.join(' ') : '';
      log.warn(errorCodes.tag('STS-XACML-0077') + 'roles: the group "' +
               name + '" for the native role "' + row.name +
               '" was not seeded' + (why ? ': ' + why : '') + '.');
    }
  });
  log.debug('Leaving ensureSeedGroups().');
}

/**
 * Creates the native roles in the ambient realm when they are missing.
 *
 * The console roles and REPORT_USE are seeded with the bootstrap client,
 * `sts-api-client`, as a member (#1139). SSF_READ and SSF_MANAGE are seeded
 * with their groups and with no application. An existing role entry is left
 * as it is.
 * @returns how many were created
 */
function seedNativeRoles() {
  log.debug('Entering seedNativeRoles().');
  if (!haveDirectory()) {
    log.debug('Leaving seedNativeRoles(). No directory.');
    return 0;
  }
  let made = 0;
  NATIVE_ROLES.forEach(function (row) {
    ensureSeedGroups(row);
    if (read(row.name)) {
      return;
    }
    const written = write(row.name, {
      description: row.what,
      applications: (row.seedApplications || []).slice(0),
      conferredBy: (row.seedConferredBy || []).slice(0),
      groups: (row.seedGroups || []).slice(0) });
    if (written.ok) {
      made += 1;
    } else {
      log.warn(errorCodes.tag('STS-XACML-0077') + 'roles: the native role "' +
               row.name + '" was not seeded: ' + written.why + ' Machine ' +
               'clients cannot be issued ' + row.permission + ' in this ' +
               'realm until it exists.');
    }
  });
  log.debug('Leaving seedNativeRoles(). ' + made + ' created.');
  return made;
}

// The configured roles whose `rolePermission` names this permission, exactly
// (a permission identifier is compared as the string a client sends).
/**
 * Lists the configured roles whose `rolePermission` names a permission,
 * compared exactly.
 *
 * @param permission - a permission as a client asks for it
 * @returns the role names
 */
function rolesAuthorizing(permission) {
  log.debug('Entering rolesAuthorizing().');
  const wanted = String(permission == null ? '' : permission);
  const out = all().filter(function (row) {
    return row.permissions.indexOf(wanted) >= 0;
  }).map(function (row) {
    return row.name;
  });
  log.debug('Leaving rolesAuthorizing(). ' + out.length + ' role(s).');
  return out;
}

// The configured roles a client confers on the people who sign in through it
// (#454), in the ambient realm. A client_id is compared exactly, as it is
// everywhere it is a key.
/**
 * Lists the configured roles a client confers on every person who signs in
 * through it (`roleConferredBy`), in the ambient realm.
 *
 * @param clientId - the client_id the token was issued to
 * @returns the role names
 */
function conferredBy(clientId) {
  log.debug('Entering conferredBy().');
  const wanted = String(clientId == null ? '' : clientId);
  if (!wanted) {
    log.debug('Leaving conferredBy(). No client.');
    return [];
  }
  // A DYNAMIC role is held by whoever is eligible and selected it, so a client
  // confers none, whatever `roleConferredBy` its entry was given.
  const out = all().filter(function (row) {
    return !isDynamic(row) && (row.conferredBy || []).indexOf(wanted) >= 0;
  }).map(function (row) {
    return row.name;
  });
  log.debug('Leaving conferredBy(). ' + out.length + ' role(s).');
  return out;
}

// ---------------------------------------------------------------------------
// THE RESOLVER: WHICH ROLES DOES THIS PARTY HOLD.
//
// `who` is the SECURITY CONTEXT of one decision:
//
//   { kind: 'user' | 'application',
//     name: the username or the application's client id / handle,
//     authenticated: whether this party proved anything,
//     groups: the group names a person is in (a user only),
//     scopes: an access token's scopes, where there is one — no role is read
//             off them since #309; kept for a caller's context,
//     crossRealm: true for a principal that ARRIVED THROUGH A KERBEROS TRUST
//             (#430) — a cross-realm ticket or a referral — named
//             `name@REALM`,
//     sids:   with `crossRealm`, the SIDs its PAC still carries after SID
//             filtering }
//
// **A PRINCIPAL THAT ARRIVED THROUGH A TRUST HOLDS ONLY WHAT IS GRANTED TO IT
// BY NAME** (rcbj, 2026-10-19, #430). The built-in roles — EVERYBODY and
// ALL_AUTHENTICATED_USERS above all — mean "authenticated in THIS realm", and
// a person whose authentication another realm vouched for is not that: they
// hold no built-in role, have no directory entry and so no groups here, and
// hold a configured role only where its `roleMemberUser` names them whole
// (`alice@PARTNER.TEST`) or its `roleMemberGroup` names one of their
// FILTERED SIDs. So an application that requires only EVERYBODY — the
// default — admits nobody from another realm until somebody narrows it and
// grants a role: what Active Directory calls selective authentication, made
// the only kind.
//
// THE GROUPS ARE PASSED IN RATHER THAN LOOKED UP HERE where the caller already
// has them, and looked up through the directory slot where it does not. Both,
// because the two callers are genuinely different: the issuance gate is
// deciding about a session it already read the groups for, and the roles claim
// is being built inside a token mint that has only a name.
//
// IT NEVER THROWS. A register this service consults must not be able to fail
// the issuance it was consulted during — the same rule every directory read
// here follows — so a broken lookup answers "the built-in roles only", which
// still contains EVERYBODY and therefore still admits everybody an unedited
// application admits.
// ---------------------------------------------------------------------------
/**
 * Returns every role a party holds in one decision: the built-in roles that
 * apply and the configured ones.
 *
 * It never throws; a register that fails answers the built-in roles only.
 * @param who - the security context `{ kind, name, authenticated, groups,
 *   scopes }`; groups are looked up through the directory when not given
 * @returns the role names
 */
function rolesOf(who) {
  log.debug('Entering rolesOf(). kind=' + (who || {}).kind);
  const context = normalizeContext(who);
  // THE GROUPS ARE RESOLVED BEFORE THE BUILT-INS ARE ASKED, AND THAT IS NEW.
  // Five of the built-in roles are computed from `kind` and `authenticated`
  // alone and never needed this; REMOTE_PEPS and XACML_USER are held through a
  // group, so `holds()` has to be able to see one. It is resolved ONCE and put
  // on the context, which is also what `configuredRolesOf()` below then reads —
  // so this is the same directory walk that was already happening, moved
  // earlier and shared, rather than a second one.
  context.groups = groupsFor(context);
  // ACROSS A TRUST (#430): no built-in role at all — see the header.
  const held = context.crossRealm ? [] : BUILT_IN.filter(function (one) {
    return one.holds(context);
  }).map(function (one) {
    return one.name;
  });
  let configured = [];
  try {
    configured = configuredRolesOf(context);
  } catch (error) {
    // Swallowed and logged: see the header. A token issued without a role it
    // should have carried is a defect; an issuance that FAILED because the
    // role register threw would be a worse one, and this service's whole job
    // is to keep answering.
    log.error(errorCodes.tag('STS-XACML-0053') +
              'roles: the register threw while resolving roles for "' +
              context.name + '" and was ignored; only the built-in roles ' +
              'were used. ' + error.message);
  }
  const out = held.concat(configured.filter(function (one) {
    return held.indexOf(one) < 0;
  }));
  log.debug('Leaving rolesOf(). ' + out.length + ' role(s): ' +
            out.join(', '));
  return out;
}

function normalizeContext(who) {
  log.debug("Entering normalizeContext().");
  const given = who || {};
  const kind = given.kind === 'application' ? 'application' : 'user';
  const name = String(given.name || '');
  log.debug("Leaving normalizeContext().");
  return {
    kind: kind,
    name: name,
    // THE NAMES A DIRECT MEMBERSHIP IS MATCHED UNDER (2026-11-14). A role
    // names its people by username (`roleMemberUser`), and a person also
    // arrives here as their subject, `urn:uuid:<entryUUID>` — the `sub` a
    // remote PEP asks `POST /xacml/pip` about. The group half already found
    // them (`groupsOfUser()` looks a subject up), the direct half compared
    // the username list against the subject and missed, so the same person
    // was Permit by name and Deny by subject. See `memberNamesOf()`.
    memberNames: memberNamesOf(kind, name, given.crossRealm === true),
    authenticated: given.authenticated === true,
    groups: Array.isArray(given.groups) ? given.groups.map(String) : null,
    // THE APPLICATION(S) THIS DECISION OR TOKEN IS FOR (#310): a role
    // belonging to one of them is held under its name inside it; any other
    // application's role is not held here at all.
    applications: (Array.isArray(given.applications) ? given.applications
      : (given.application ? [given.application] : []))
      .map(String).filter(Boolean),
    // `ids`: answer every configured role held, an application's by its full
    // `<role>@<application>` — what a permission is authorized by and the
    // PIP answers — rather than by the context's applications.
    ids: given.ids === true,
    // THE SCOPES OF THE ACCESS TOKEN THIS DECISION IS BEING MADE FOR, when
    // there is one. No role is computed from them since #309 — the last,
    // DEVICE_COMPLIANCE, is configured now — so a caller that
    // presented no token is exactly what it was.
    scopes: Array.isArray(given.scopes)
      ? given.scopes.map(String)
      : String(given.scopes || '').split(/\s+/).filter(Boolean),
    // WHETHER THE PERSON OWNS ANYTHING (#607), for OWNER_READ and
    // OWNER_WRITE: only `common/ownership.ts` can answer it, so a caller
    // that has asked says so here, and one that has not owns nothing.
    owns: given.owns === true,
    // ARRIVED THROUGH A KERBEROS TRUST (#430), and the SIDs its PAC carried
    // after SID filtering: explicit grants only (see THE RESOLVER).
    crossRealm: given.crossRealm === true,
    sids: Array.isArray(given.sids) ? given.sids.map(String).filter(Boolean)
                                    : [],
    // THE SIGN-ON SESSION THIS DECISION OR TOKEN RESTS ON (#1072): the one
    // whose chosen dynamic roles it may carry. Absent, none.
    sessionId: String(given.sessionId || ''),
    // THE APPLICATIONS WHOSE CHOICE APPLIES (#1072): the ones the token is
    // for and the client it is issued to — a person chooses roles signing
    // in to a CLIENT, and its access token is often for another resource.
    // `applications` above still decides where an application's own role
    // is carried (#310). Absent, `applications`.
    selectionApplications: Array.isArray(given.selectionApplications)
      ? given.selectionApplications.map(String).filter(Boolean) : null
  };
}

/**
 * Returns the group common names a person is in, in the ambient realm.
 *
 * The directory slot already flattens `groupsOfUser()` to those names. No
 * directory, or a person with none, is an empty list.
 * @param username - the person's name
 * @returns the group names
 */
function groupsOf(username) {
  log.debug('Entering groupsOf().');
  if (!directory || typeof directory.groupsOfUser !== 'function') {
    log.debug('Leaving groupsOf(). No directory.');
    return [];
  }
  const found = directory.groupsOfUser(String(username || '')) || [];
  log.debug('Leaving groupsOf(). ' + found.length + ' group(s).');
  return found;
}

function groupsFor(context) {
  log.debug("Entering groupsFor().");
  if (context.crossRealm) {
    // No entry here, so no group here (#430): its SIDs are what it carries.
    log.debug("Leaving groupsFor(). Across a trust.");
    return [];
  }
  if (context.groups) {
    log.debug("Leaving groupsFor().");
    return context.groups;
  }
  if (context.kind !== 'user' || !context.name ||
      !directory || typeof directory.groupsOfUser !== 'function') {
    log.debug("Leaving groupsFor().");
    return [];
  }
  log.debug("Leaving groupsFor().");
  return directory.groupsOfUser(context.name) || [];
}

function configuredRolesOf(context) {
  log.debug("Entering configuredRolesOf().");
  if (!context.name) {
    log.debug("Leaving configuredRolesOf().");
    // AN ANONYMOUS PARTY HOLDS NO CONFIGURED ROLE and every built-in one that
    // applies. Not an error: `ALL_UNAUTHENTICATED_USERS` is a real answer, and
    // it is the whole reason that role exists.
    return [];
  }
  // Across a trust (#430) the "groups" a role's roleMemberGroup can name are
  // the principal's filtered SIDs, and nothing else.
  const groups = context.kind !== 'user' ? []
    : (context.crossRealm ? context.sids : groupsFor(context));
  const lowerGroups = groups.map(function (one) {
    return String(one).toLowerCase();
  });
  // THE DYNAMIC ROLES THE SESSION CHOSE (#1072), by full name; each is a
  // dynamic role, so the membership tests below never match it.
  const chosen = selectedRolesOf(context).map(function (one) {
    return one.toLowerCase();
  });
  log.debug("Leaving configuredRolesOf().");
  return all().filter(function (role) {
    if (chosen.length && isDynamic(role) &&
        chosen.indexOf(String(role.name).toLowerCase()) >= 0) {
      return true;
    }
    if (isDynamic(role)) {
      // A dynamic role is held only by being chosen, whatever its entry
      // says (an ldapmodify can put a member on one).
      return false;
    }
    if (context.kind === 'application') {
      return contains(role.applications, context.name);
    }
    const names = context.memberNames || [context.name];
    if (names.some(function (one) {
      return contains(role.users, one);
    })) {
      return true;
    }
    return role.groups.some(function (group) {
      return lowerGroups.indexOf(String(group).toLowerCase()) >= 0;
    });
  }).filter(function (role) {
    return context.ids || !role.application ||
           context.applications.indexOf(role.application) >= 0;
  }).map(function (role) {
    return context.ids || !role.application ? role.name : role.localName;
  });
}

// The names a person's DIRECT membership of a role is matched under: the name
// as given, and where that is a subject this service issued, `urn:uuid:` and
// an entryUUID, the username its entry is filed under as well. The lookup is
// `helpers.nameForSubject()`, the subject resolver `ldap/ldap_server.js`
// fills, which reads one entry by its entryUUID — indexed, never a scan. A
// subject that names nobody, a process with no directory, and a resolver
// that fails all leave the name as given, which is what was matched before.
// Only a person: an application is named by its client_id, and a principal
// that arrived through a Kerberos trust (#430) has no entry here to name.
function memberNamesOf(kind, name, crossRealm) {
  log.debug("Entering memberNamesOf().");
  const out = [name];
  if (kind !== 'user' || crossRealm || !/^urn:uuid:/i.test(name.trim())) {
    log.debug("Leaving memberNamesOf(). Not a subject.");
    return out;
  }
  const filed = helpers.nameForSubject(name);
  if (filed && filed.toLowerCase() !== name.toLowerCase()) {
    out.push(filed);
  }
  log.debug("Leaving memberNamesOf(). " + out.length + " name(s).");
  return out;
}

// Case-insensitively, because a username here arrives from a login form, a
// SAML subject, a Kerberos principal and a client_id, and this service has
// always treated those as one identity in whichever case they were typed.
function contains(list, wanted) {
  log.debug("Entering contains().");
  const key = String(wanted).toLowerCase();
  log.debug("Leaving contains().");
  return list.some(function (one) {
    return String(one).toLowerCase() === key;
  });
}

// ---------------------------------------------------------------------------
// THE CLAIM.
//
// `admin_stats.js` calls this while building a token or an assertion, through
// a PLAIN REQUIRE in the ordinary direction — see the header for why that is
// worth protecting.
//
// **THE CLAIM IS OMITTED ENTIRELY FOR SOMEBODY WITH NO CONFIGURED ROLE**, and
// the BUILT-IN ones are not in it at all. That second half is the one worth
// arguing: EVERYBODY and ALL_AUTHENTICATED_USERS are true of almost every
// token this service issues, so putting them in the claim would add two
// meaningless members to every token every existing client parses, and would
// tell a relying party nothing it did not already know from holding the token.
// They exist to be REQUIRED, not to be carried.
// ---------------------------------------------------------------------------
/**
 * Builds the roles claim for a token or assertion: the configured roles the
 * party holds, under `roles.claimName`.
 *
 * Built-in roles are never carried, and a party with no configured role gets
 * no claim at all.
 * @param who - the security context, as for `rolesOf()`
 * @returns `{ <claimName>: [roles] }`, or null when the claim is off, empty
 *   or the register failed
 */
function claimFor(who) {
  log.debug('Entering claimFor().');
  if (config.value('roles.claim') === false) {
    log.debug('Leaving claimFor(). The claim is off.');
    return null;
  }
  const context = normalizeContext(who);
  let names = [];
  try {
    names = configuredRolesOf(context);
  } catch (error) {
    log.error(errorCodes.tag('STS-XACML-0054') +
              'roles: the register threw while building the roles claim and ' +
              'was ignored; the token is issued without it. ' + error.message);
    log.debug("Leaving claimFor().");
    return null;
  }
  if (!names.length) {
    log.debug('Leaving claimFor(). No configured role, so no claim.');
    return null;
  }
  const name = String(config.value('roles.claimName') || 'roles');
  const out = {};
  out[name] = names.sort();
  log.debug('Leaving claimFor(). ' + names.length + ' role(s).');
  return out;
}

// ---------------------------------------------------------------------------
// READING THE ROLES OUT OF A TOKEN SOMEBODY PRESENTED.
//
// The other direction, and the one the standard policy template is written
// around: a request may arrive carrying a token, and that token may carry the
// claim this service put in it. Reading it back is what makes a policy about
// roles enforceable at a door where the SUBJECT is a token rather than a
// session.
//
// **WHAT COMES OUT IS NOT TRUSTED MORE THAN THE TOKEN IT CAME FROM**, and this
// service does not verify access tokens it did not issue. So the roles found
// here are UNIONED with the ones the register answers rather than replacing
// them, and the register is what an enforcement decision can rest on. A claim
// naming `admin` in a token this service never minted adds a role to the
// request and the policy may match it — which is the mock's usual bargain, and
// it is written down here rather than discovered.
// ---------------------------------------------------------------------------
/**
 * Reads the roles out of a presented token's claims: an array, a single
 * string, or a space- or comma-separated string.
 *
 * What it returns is trusted no more than the token it came from.
 * @param claims - the token's claims
 * @returns the role names found, or an empty list
 */
function rolesInClaims(claims) {
  log.debug('Entering rolesInClaims().');
  if (!claims || typeof claims !== 'object') {
    log.debug('Leaving rolesInClaims(). Nothing to read.');
    return [];
  }
  const name = String(config.value('roles.claimName') || 'roles');
  const raw = claims[name];
  if (raw === undefined || raw === null) {
    log.debug('Leaving rolesInClaims(). The claim is not there.');
    return [];
  }
  // THREE SHAPES ARE ACCEPTED because three are what real identity providers
  // send: an array, a single string, and a space- or comma-separated string
  // (a `scope`-shaped claim, and what several products emit).
  // Reading only the first would silently find nothing in the other two, and
  // finding nothing looks exactly like holding no roles.
  const values = Array.isArray(raw) ? raw
    : (typeof raw === 'string' ? raw.split(/[\s,]+/) : [raw]);
  const out = values.map(function (one) {
    return String(one).trim();
  }).filter(function (one) {
    return one.length > 0;
  });
  log.debug('Leaving rolesInClaims(). ' + out.length + ' role(s).');
  return out;
}

// ---------------------------------------------------------------------------
// THE ROLES NAMESPACE'S PROSE (#543 phase 2b): what the built-in roles, the
// native roles and the `ou=roles` schema say about themselves, translated
// wherever an answer to one of these routes carries the sentence EXACTLY.
//
// A NATIVE ROLE'S `what` REACHES AN ANSWER AS A STORED DESCRIPTION:
// `seedNativeRoles()` writes it onto the entry, and `/admin-api/roles` reads
// the entry back. So the seeded English is translated, and a description an
// operator has since rewritten is not — it is no longer the row's English,
// and a configured role's own words are the operator's. The schema is
// `/admin-api/ldap/roles`' (`ldap_server.js`'s `ldapRolesView()`).
// ---------------------------------------------------------------------------
/** The routes whose answers carry this module's prose. */
const PROSE_ROUTES = ['/admin-api/roles', '/admin-api/ldap/roles'];

/**
 * Extracts this module's part of the roles namespace (#543): the schema's,
 * the built-in roles' and the native roles' `what`.
 *
 * @returns key → English
 */
function prose() {
  log.debug("Entering prose().");
  // LAZILY: this module is a leaf that `applications.js` and `admin_stats.js`
  // require early, and `server_prose` is needed only to extract.
  const harvest = require('./server_prose').harvest;
  const out = Object.assign({},
    harvest('roles.schema', SCHEMA, ['what']),
    harvest('roles.builtIn', BUILT_IN, ['what']),
    harvest('roles.native', NATIVE_ROLES, ['what']));
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

/**
 * The role register: who holds a role, the built-in computed roles, the
 * native roles, and the roles claim.
 *
 * A library and a leaf (rule 3): it requires only `helpers`, `config` and
 * `error_codes`, and reaches the directory through a slot.
 * @namespace
 */
// ---------------------------------------------------------------------------
// A MEMBER THAT NO LONGER EXISTS HOLDS NOTHING (2026-11-10).
//
// A role names its members — people by username, groups by name,
// applications by identifier — and nothing took a name out when the thing it
// named was deleted. So an application forgotten while it held ADMIN_READ (or
// ADMIN_WRITE) left its identifier on the role, and the next application made
// under that identifier held the role from its first request: a deleted
// client's authority passed to a stranger by name. The same was true of a
// person deleted through SCIM and made again with the same username, and of a
// group. This is called where each is deleted (`applications.js`
// deleteApplication(), `ldap/ldap_server.js` removePersonEntry() and
// deleteGroupEntry()), after the delete, in the realm that deleted it.
//
// It is the role REGISTER only, which is this service's authorization record.
// The groups that list a deleted person are the directory's half, done there
// (`ldap/ldap_server.js`'s forgetGroupMemberships(), #1612).
//
// Each role is written back whole, as `remove-member` writes it, because
// write() REPLACES an entry. A console role's people are the roster's, so its
// `users` never names anybody to take out.
// ---------------------------------------------------------------------------
// A CONSEQUENCE OF A DELETE OR A RENAME (#2971), so the directory's own
// write: run with no principal (`ProtectedFields.asDirectory()`).
function forgetMember(field, name) {
  log.debug('Entering forgetMember().');
  const answer = ProtectedFields.asDirectory(function () {
    return forgetMemberNow(field, name);
  });
  log.debug('Leaving forgetMember().');
  return answer;
}

/**
 * Takes a deleted member's name out of every configured role in the ambient
 * realm.
 *
 * @param field - `users`, `groups` or `applications`
 * @param name - the deleted member's username, group name or identifier
 * @returns the names of the roles it was taken out of
 */
function forgetMemberNow(field, name) {
  log.debug('Entering forgetMemberNow(). field=' + field);
  const wanted = String(name || '').toLowerCase();
  if (!wanted || MEMBER_FIELDS.indexOf(field) < 0) {
    log.debug('Leaving forgetMemberNow(). Nothing to forget.');
    return [];
  }
  const changed = [];
  all().forEach(function (row) {
    // A console role's people and groups are the roster's settings, not its
    // entry, and write() refuses either on it; only its applications are its
    // own to take out.
    if (row.console && field !== 'applications') {
      return;
    }
    const list = (row[field] || []).filter(function (one) {
      return String(one).toLowerCase() !== wanted;
    });
    if (list.length === (row[field] || []).length) {
      return;
    }
    const record = {
      description: row.description, users: row.users, groups: row.groups,
      applications: row.applications, permissions: row.permissions,
      application: row.application, displayName: row.displayName,
      memberTypes: row.memberTypes
    };
    record[field] = list;
    const result = write(row.name, record);
    if (result.ok) {
      changed.push(row.name);
    } else {
      // The member stays on the role; nothing else is undone. The log line
      // names both, so an administrator can take it out by hand.
      log.error(errorCodes.tag('STS-ADMIN-0919') + 'roles: could not take ' +
                field + ' "' + name + '" out of the role "' + row.name +
                '" after it was deleted: ' + result.why);
    }
  });
  if (changed.length) {
    log.info('roles: the deleted ' + field.replace(/s$/, '') + ' "' + name +
             '" was taken out of ' + changed.join(', ') + '.');
  }
  log.debug('Leaving forgetMemberNow(). ' + changed.length + ' role(s).');
  return changed;
}

// ---------------------------------------------------------------------------
// A MEMBER RENAMED KEEPS ITS ROLES (2026-11-10). forgetMember()'s pair: an
// LDAP modifyDN that changes a person's username or a group's name moves the
// name on every role that listed it, so the renamed member holds what it held
// and nothing is left naming the old name for whatever is made under it next.
// ---------------------------------------------------------------------------
// A CONSEQUENCE OF A DELETE OR A RENAME (#2971), so the directory's own
// write: run with no principal (`ProtectedFields.asDirectory()`).
function renameMember(field, from, to) {
  log.debug('Entering renameMember().');
  const answer = ProtectedFields.asDirectory(function () {
    return renameMemberNow(field, from, to);
  });
  log.debug('Leaving renameMember().');
  return answer;
}

/**
 * Renames a member in every configured role in the ambient realm.
 *
 * @param field - `users`, `groups` or `applications`
 * @param from - the name it had
 * @param to - the name it has now
 * @returns the names of the roles changed
 */
function renameMemberNow(field, from, to) {
  log.debug('Entering renameMemberNow(). field=' + field);
  const was = String(from || '').toLowerCase();
  const now = String(to || '');
  if (!was || !now || was === now.toLowerCase() ||
      MEMBER_FIELDS.indexOf(field) < 0) {
    log.debug('Leaving renameMemberNow(). Nothing to rename.');
    return [];
  }
  const changed = [];
  all().forEach(function (row) {
    if (row.console && field !== 'applications') {
      return;
    }
    const held = row[field] || [];
    if (!held.some(function (one) {
      return String(one).toLowerCase() === was;
    })) {
      return;
    }
    const list = held.map(function (one) {
      return String(one).toLowerCase() === was ? now : one;
    }).filter(function (one, at, every) {
      return every.map(function (x) {
        return String(x).toLowerCase();
      }).indexOf(String(one).toLowerCase()) === at;
    });
    const record = {
      description: row.description, users: row.users, groups: row.groups,
      applications: row.applications, permissions: row.permissions,
      application: row.application, displayName: row.displayName,
      memberTypes: row.memberTypes
    };
    record[field] = list;
    const result = write(row.name, record);
    if (result.ok) {
      changed.push(row.name);
    } else {
      log.error(errorCodes.tag('STS-ADMIN-0919') + 'roles: could not rename ' +
                field + ' "' + from + '" to "' + to + '" on the role "' +
                row.name + '": ' + result.why);
    }
  });
  log.debug('Leaving renameMemberNow(). ' + changed.length + ' role(s).');
  return changed;
}

// ---------------------------------------------------------------------------
// A DELETED CLIENT CONFERS NOTHING (2026-11-13, #1612's review).
//
// forgetMember('applications', …) takes a deleted application's identifier
// out of `applications`, and wrote the role back without naming
// `conferredBy` — which write() reads as "keep what the entry holds" (the
// four callers that predate #454 rely on that). So the identifier stayed in
// `roleConferredBy`, and whatever was next registered under it — in
// development an unknown client_id registers itself — conferred the role on
// everybody who signed in through it. This takes it out of every role that
// names it, as the role page's remove-conferring-client writes it.
//
// Compared without case, as forgetMember() compares an application: two
// clients one letter-case apart cannot both be registered (the entry's DN is
// built from the identifier, and a DN ignores case), so nothing live is lost.
// ---------------------------------------------------------------------------
/**
 * Takes a deleted application's identifier off every configured role in the
 * ambient realm that it conferred.
 *
 * @param identifier - the deleted application's identifier
 * @returns the names of the roles it no longer confers
 */
function forgetConferrer(identifier) {
  log.debug('Entering forgetConferrer().');
  const wanted = String(identifier || '').toLowerCase();
  if (!wanted) {
    log.debug('Leaving forgetConferrer(). Nothing to forget.');
    return [];
  }
  const changed = [];
  all().forEach(function (row) {
    const held = row.conferredBy || [];
    const kept = held.filter(function (one) {
      return String(one).toLowerCase() !== wanted;
    });
    if (kept.length === held.length) {
      return;
    }
    const record = recordWithOwners(row, row.owners || []);
    record.conferredBy = kept;
    // A consequence of the delete, so the directory's own write.
    const result = ProtectedFields.asDirectory(function () {
      return write(row.name, record);
    });
    if (result.ok) {
      changed.push(row.name);
    } else {
      // The client still confers the role; the line names both, so an
      // administrator can take it off by hand (remove-conferring-client).
      log.error(errorCodes.tag('STS-ADMIN-0921') + 'roles: the deleted ' +
                'application "' + identifier + '" could not be taken off ' +
                'the clients conferring the role "' + row.name + '": ' +
                result.why);
    }
  });
  if (changed.length) {
    log.info('roles: the deleted application "' + identifier + '" no ' +
             'longer confers ' + changed.join(', ') + '.');
  }
  log.debug('Leaving forgetConferrer(). ' + changed.length + ' role(s).');
  return changed;
}

// ---------------------------------------------------------------------------
// A DELETED APPLICATION'S OWN ROLES GO WITH IT (rcbj's decision of
// 2026-11-13 on #1612).
//
// A role made for one application (#310) is `<role>@<application>` with
// `roleApplication` naming it. forgetMember() and forgetConferrer() take the
// identifier off every role that LISTS it, and left the roles it OWNS: an
// application registered later under the same identifier — made again by an
// administrator or, in development, by whoever presents the client_id —
// found `reader@<id>` already there, members and permissions included. rcbj's
// rule of 2026-11-10 is that a recreated application inherits nothing, so
// each role it owns is deleted, through remove(), the call the console's
// delete-role makes: the directory's deleteRole() tells the members' token
// holders through noteRoleChange(). The caller writes the `roles.delete`
// audit row the console writes.
//
// Compared without case, as forgetConferrer() compares an application. The
// roles are read off the kept `ou=roles` listing (all()), never a walk of the
// directory. A role remove() refuses (a native or built-in name, which no
// application's role can be) is logged and kept.
// ---------------------------------------------------------------------------
// A CONSEQUENCE OF A DELETE OR A RENAME (#2971), so the directory's own
// write: run with no principal (`ProtectedFields.asDirectory()`).
function forgetApplicationRoles(identifier) {
  log.debug('Entering forgetApplicationRoles().');
  const answer = ProtectedFields.asDirectory(function () {
    return forgetApplicationRolesNow(identifier);
  });
  log.debug('Leaving forgetApplicationRoles().');
  return answer;
}

/**
 * Deletes every configured role in the ambient realm that a deleted
 * application owns (its `roleApplication` names the application).
 *
 * @param identifier - the deleted application's identifier
 * @returns the names of the roles deleted
 */
function forgetApplicationRolesNow(identifier) {
  log.debug('Entering forgetApplicationRolesNow().');
  const wanted = String(identifier || '').toLowerCase();
  if (!wanted) {
    log.debug('Leaving forgetApplicationRolesNow(). Nothing to forget.');
    return [];
  }
  const owned = all().filter(function (row) {
    return String(row.application || '').toLowerCase() === wanted;
  });
  const deleted = [];
  owned.forEach(function (row) {
    const result = remove(row.name);
    if (result.ok) {
      deleted.push(row.name);
    } else {
      // The role stays, owned by an application that is gone; the line names
      // both, so an administrator can delete it by hand (delete-role).
      log.error(errorCodes.tag('STS-ADMIN-0924') + 'roles: the role "' +
                row.name + '" of the deleted application "' + identifier +
                '" could not be deleted: ' + result.why);
    }
  });
  if (deleted.length) {
    log.info('roles: the deleted application "' + identifier + '" took ' +
             'its roles with it: ' + deleted.join(', ') + '.');
  }
  log.debug('Leaving forgetApplicationRolesNow(). ' + deleted.length +
            ' role(s).');
  return deleted;
}

// ---------------------------------------------------------------------------
// A DELETED OWNER OWNS NOTHING; A RENAMED ONE STILL OWNS IT (2026-11-13,
// #1612's review). A role's `owner` values are DNs of people and groups
// (#604), and under #607 an owner is issued owner:write. A person deleted and
// made again at the same DN — the same username — was an owner again, so
// every delete of a person or a group takes its DN off every role's owners,
// and a rename moves it, as forgetMember() and renameMember() do for members.
// The DNs are compared as removeOwner() compares them.
// ---------------------------------------------------------------------------
function ownerKey(dn) {
  log.debug('Entering ownerKey().');
  log.debug('Leaving ownerKey().');
  return String(dn || '').trim().toLowerCase().replace(/\s*,\s*/g, ',');
}

/**
 * Replaces, or takes off, an owner DN on every configured role in the ambient
 * realm that names it.
 *
 * @param from - the DN the owner had (deleted, or renamed from)
 * @param to - the DN it has now, or '' when it was deleted
 * @returns the names of the roles changed
 */
function replaceOwner(from, to) {
  log.debug('Entering replaceOwner().');
  const was = ownerKey(from);
  const now = String(to || '').trim();
  if (!was || was === ownerKey(now)) {
    log.debug('Leaving replaceOwner(). Nothing to change.');
    return [];
  }
  const changed = [];
  all().forEach(function (row) {
    const held = row.owners || [];
    if (!held.some(function (one) {
      return ownerKey(one) === was;
    })) {
      return;
    }
    const owners = [];
    held.forEach(function (one) {
      const value = ownerKey(one) === was ? now : String(one);
      if (value && !owners.some(function (kept) {
        return ownerKey(kept) === ownerKey(value);
      })) {
        owners.push(value);
      }
    });
    // A consequence of a delete or a rename, so the directory's own write.
    const result = ProtectedFields.asDirectory(function () {
      return write(row.name, recordWithOwners(row, owners));
    });
    if (result.ok) {
      changed.push(row.name);
    } else {
      log.error(errorCodes.tag('STS-ADMIN-0922') + 'roles: could not ' +
                (now ? 'move the owner ' + from + ' to ' + now + ' on'
                     : 'take the deleted owner ' + from + ' off') +
                ' the role "' + row.name + '": ' + result.why);
    }
  });
  log.debug('Leaving replaceOwner(). ' + changed.length + ' role(s).');
  return changed;
}

/**
 * Takes a deleted person's or group's DN off every configured role's owners
 * in the ambient realm.
 *
 * @param dn - the deleted entry's DN
 * @returns the names of the roles it was taken off
 */
function forgetOwner(dn) {
  log.debug('Entering forgetOwner().');
  const changed = replaceOwner(dn, '');
  log.debug('Leaving forgetOwner(). ' + changed.length + ' role(s).');
  return changed;
}

/**
 * Moves a renamed person's or group's DN on every configured role's owners
 * in the ambient realm.
 *
 * @param from - the DN it had
 * @param to - the DN it has now
 * @returns the names of the roles changed
 */
function renameOwner(from, to) {
  log.debug('Entering renameOwner().');
  const changed = String(to || '').trim() ? replaceOwner(from, to) : [];
  log.debug('Leaving renameOwner(). ' + changed.length + ' role(s).');
  return changed;
}

// ---------------------------------------------------------------------------
// THE GROUPS THAT CONFER A BUILT-IN OR NATIVE ROLE (#2733, 2026-12-14).
//
// SCIM replicates neither way any group whose membership IS a grant of one
// of this service's own roles: the console's three (from the console
// roster's settings), the group each group-held built-in is held through
// (`groupOf` on its row: REMOTE_PEPS, XACML_USER, AUTHZEN_PEPS,
// PIV_KEY_RECOVERY, AGENT_SUPERVISOR, from their settings), and the groups
// each other native role lists (SSF_READ, SSF_MANAGE, REPORT_USE, REPORT_ADMIN — as stored
// on the role's entry, and its seeded names while the entry cannot be read).
// ONE SOURCE, these tables: a role added to them is kept out with no second
// list to remember. An operator's own roles (an application's `role@app`)
// are not here: provisioning those groups is what SCIM is for.
// ---------------------------------------------------------------------------
/**
 * Answers which built-in or native role a group confers, in the ambient
 * realm, by its cn (a DN is read as its first RDN's value).
 *
 * @param name - the group's cn or DN
 * @returns the role's name, or '' when the group confers none of them
 */
function roleGroupOf(name) {
  log.debug('Entering roleGroupOf().');
  let text = String(name == null ? '' : name).trim();
  if (text.indexOf('=') >= 0) {
    const rdn = text.split(',')[0] || '';
    text = rdn.slice(rdn.indexOf('=') + 1).trim();
  }
  const wanted = text.toLowerCase();
  if (!wanted) {
    log.debug('Leaving roleGroupOf(). No name.');
    return '';
  }
  const named = function (group) {
    return String(group || '').trim().toLowerCase() === wanted;
  };
  let answer = '';
  BUILT_IN.forEach(function (row) {
    if (!answer && typeof row.groupOf === 'function' && named(row.groupOf())) {
      answer = row.name;
    }
  });
  // ADMIN_READ is conferred by the write and security groups too (they
  // imply it), so the group's own role is the matching row with the
  // FEWEST groups: admin-write is ADMIN_WRITE, not ADMIN_READ.
  let narrowest = answer ? -1 : Infinity;
  CONSOLE_ROLES.forEach(function (row) {
    const groups = consoleRoleGroups(row);
    if (groups.some(named) && groups.length < narrowest) {
      narrowest = groups.length;
      answer = row.name;
    }
  });
  if (!answer) {
    // The stored groups of the native roles, read once for the lot.
    const stored = {};
    all().forEach(function (role) {
      if (isNativeRole(role.name)) {
        stored[role.name] = role.groups || [];
      }
    });
    NATIVE_ROLES.forEach(function (row) {
      if (!answer && !consoleRoleFor(row.name) &&
          (stored[row.name] || []).concat(row.seedGroups || [])
            .some(named)) {
        answer = row.name;
      }
    });
  }
  log.debug('Leaving roleGroupOf(). ' + (answer || 'none'));
  return answer;
}

// The three member lists a role row carries.
const MEMBER_FIELDS = ['users', 'groups', 'applications'];

module.exports = {
  SCHEMA: SCHEMA,
  MEMBERSHIP_MODES: MEMBERSHIP_MODES,
  SELECTION_KINDS: SELECTION_KINDS,
  isDynamic: isDynamic,
  dynamicRoles: dynamicRoles,
  setSelectionReader: setSelectionReader,
  selectionReaderInstalled: selectionReaderInstalled,
  BUILT_IN: BUILT_IN,
  BUILT_IN_NAMES: BUILT_IN_NAMES,
  DEFAULT_REQUIRED_ROLE: DEFAULT_REQUIRED_ROLE,
  isBuiltIn: isBuiltIn,
  builtInCatalogue: builtInCatalogue,
  CONSOLE_ROLES: CONSOLE_ROLES,
  GROUP_SETTINGS: GROUP_SETTINGS,
  CONSOLE_GROUP_SETTINGS: CONSOLE_GROUP_SETTINGS,
  CONSOLE_ROLE_APPLICATION: CONSOLE_ROLE_APPLICATION,
  APPLICATION_SEPARATOR: APPLICATION_SEPARATOR,
  MEMBER_TYPES: MEMBER_TYPES,
  consoleRoleFor: consoleRoleFor,
  isConsoleRole: isConsoleRole,
  holdsConsoleRole: holdsConsoleRole,
  NATIVE_ROLES: NATIVE_ROLES,
  // The two owner roles (#607): built in, each authorizing its permission.
  OWNER_ROLES: OWNER_ROLES,
  AUTHORIZING_BUILT_INS: AUTHORIZING_BUILT_INS,
  setOwnerProtected: setOwnerProtected,
  nativeRoleFor: nativeRoleFor,
  isNativeRole: isNativeRole,
  seedNativeRoles: seedNativeRoles,
  groupsOf: groupsOf,
  conferredBy: conferredBy,
  rolesAuthorizing: rolesAuthorizing,
  setDirectory: setDirectory,
  directoryInstalled: directoryInstalled,
  all: all,
  read: read,
  catalogue: catalogue,
  checkName: checkName,
  write: write,
  remove: remove,
  // A role's owners (#604).
  MAX_OWNERS: MAX_OWNERS,
  ownersOf: ownersOf,
  entryOf: entryOf,
  addOwner: addOwner,
  removeOwner: removeOwner,
  // A deleted member taken out of every role (2026-11-10).
  forgetMember: forgetMember,
  // A renamed member keeps its roles (2026-11-10).
  renameMember: renameMember,
  // A deleted client confers nothing; a deleted owner owns nothing, and a
  // renamed one still does (2026-11-13).
  forgetConferrer: forgetConferrer,
  // A deleted application's own roles are deleted (2026-11-13).
  forgetApplicationRoles: forgetApplicationRoles,
  forgetOwner: forgetOwner,
  renameOwner: renameOwner,
  rolesOf: rolesOf,
  // #2733: a group that confers a built-in or native role.
  roleGroupOf: roleGroupOf,
  claimFor: claimFor,
  rolesInClaims: rolesInClaims,
  // #543: the roles namespace's routes and English.
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose
};
