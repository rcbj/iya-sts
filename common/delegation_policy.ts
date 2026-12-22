// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: delegation_policy.ts
//
// ===========================================================================
// WHO MAY ACT FOR WHOM AT WS-TRUST `OnBehalfOf` / `ActAs` AND THE RFC 8693
// TOKEN EXCHANGE (#108, 2026-09-23) — rule 3az.
//
// Until this file the two delegating families other than Kerberos decided
// nothing about the act. WS-Trust puts no authorization on either element
// (1.3 section 9.2, 1.4 section 9.3) and RFC 8693 section 5 leaves the policy
// to the authorization server, so a requester that could authenticate got a
// token about anybody for any AppliesTo, and any client could exchange any
// verified token for one about its subject addressed anywhere. The act was
// RECORDED (`common/delegation.js`, rule 3l) with "authorized by nothing" in
// the column where a Kerberos row names an attribute.
//
// **SINCE #186 THIS FILE DECIDES NOTHING.** It gathers the FACTS — who the
// subject, the actor, S (the application the subject token was issued for)
// and R (the one the new token is asked for) are, what each entry says, which
// roles each holds and requires — and puts two questions to the issuance
// policy through `issuance_gate.checkExchange()`: which semantics
// (`choose-exchange-semantics`, by the policy's precedence) and whether the
// act is allowed (`exchange-token`). The rules are the policy's
// (`xacml/xacml_templates.ts`, EXCHANGE_ATTRIBUTE); an operator changes them
// in the realm's own issuance policy. The same facts and the same questions
// serve RFC 8693 token exchange, WS-Trust OnBehalfOf / ActAs and Kerberos S4U,
// so the three protocols share one set of settings:
//
//   appAllowedToDelegateTo     on an application: the applications it may
//                              delegate to (msDS-AllowedToDelegateTo).
//   appAllowedToActOnBehalfOf  on the TARGET: the actors it accepts
//                              (msDS-AllowedToActOnBehalfOfOtherIdentity).
//   appDelegationSubjectGroup  on the actor: the people it may act for, as
//                              group DNs; empty is anybody unprotected.
//   appDelegationSemantics,    on an application, and the person's
//   stsDelegationSemantics     counterpart: the semantics it allows. It
//                              replaced appTrustedToImpersonate.
//   appDefaultDelegationSemantics, stsDefaultDelegationSemantics
//                              the default when the request says none.
//   appNotDelegated,           NOT_DELEGATED: never acted for.
//   stsNotDelegated
//   delegation.protectedGroups the groups never acted for (Protected Users),
//                              besides the console roster.
//   delegation.actorRole       the role a PERSON needs to be the actor.
//   delegation.defaultSemantics the last word in the precedence.
//
// **ENFORCED IN PRODUCT; RECORDED IN DEVELOPMENT**, and that is the policy's
// to say too: a refusal's obligation carries `enforced`, computed from the
// mode (a may_act mismatch is enforced in every mode). A caller in
// development issues anyway and writes the refusal on the act's row as
// "would have been refused: …".
//
// **AN AGENT PARTY IS A FURTHER CONSTRAINT (#3028).** When the subject or
// the actor is an agent, `decide()` requires `live()` in that one
// direction and, when the policy allowed the act, replaces the allowed
// scope with `intersect()`. The reverse direction is a different
// relationship. An `act` chain is not read. A client id, a bare UUID,
// `ou=secret-agents`, `ou=agentsmith`, and a person under `ou=users` are
// not agents. A `urn:uuid:` is an agent only when the register holds
// that id. A DN whose immediate parent RDN is exactly `ou=agents` is an
// agent. When neither party is an agent, the object the policy built is
// returned unchanged. The agent constraint is enforced in every mode.
//
// A LIBRARY (rule 3): no route, no store of its own — `ou=applications` and
// the person's entry are the store, read through `applications.js` and
// `credentials.ts`'s directory slot. It adds NO slot (rule 3e): everything it
// requires is a library the token endpoint and WS-Trust already require.
// ===========================================================================

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import config = require('./config');
import mode = require('./mode');
import applications = require('./applications');
import credentials = require('./credentials');
import gate = require('./issuance_gate');
import roles = require('./roles');
import Classes = require('./domain_classes');

type Json = any;

// The two acts, as `delegation.js` names them, and `self` — nobody acted for.
type DelegationMode = 'impersonation' | 'delegation';
type Semantics = '' | 'self' | DelegationMode;

// Which lookup turns a target string into an application.
type TargetKind = 'audience' | 'appliesTo';

interface DelegationPolicyDeps {
  log: typeof helpers.log;
  config: { value(key: string): any };
  mode: { authorizesDelegation(): boolean; current(): string;
          issuesToUnregisteredApplications(): boolean };
  applications: Json;
  credentials: Json;
  gate: Json;
  roles: { rolesOf(who: Json): string[] };
}

// What a door asks (#186).
interface DecideQuestion {
  protocol: string;
  // The semantics the REQUEST asked for: the token exchange's extension
  // parameter, the WS-Trust element, the Kerberos mechanism; '' for none.
  requested?: '' | DelegationMode;
  // The ACTOR: the actor_token's subject, else the authenticated client — a
  // client_id or application identifier, or a person's name or subject.
  actor: string;
  // Who the token will be about: a username, a `urn:uuid:` subject, or an
  // application's identifier or client_id.
  subject: string;
  // The application the subject token was issued for, as candidates in
  // order (its `aud` values, then its `client_id` / `azp`); the first that
  // resolves to an application is S.
  source?: string[];
  // The raw targets — audiences and resources, or the AppliesTo.
  targets: string[];
  targetKind: TargetKind;
  // The verified subject token carried may_act, and whether it names the
  // actor (`mayActNames()`).
  mayActPresent?: boolean;
  mayActNamesActor?: boolean;
  // Kerberos only (#490): which [MS-SFU] mechanism asked — 'S4U2Self', or
  // 'S4U2Proxy' with `rbcd` saying whether resource-based delegation
  // permitted it — so the row is written in Kerberos's words. 'forwarded'
  // (#430) is a TGT delegated across a trust.
  mechanism?: '' | 'S4U2Self' | 'S4U2Proxy' | 'forwarded';
  rbcd?: boolean;
  // Kerberos ACROSS A TRUST only (#430): the trust the question arrived
  // across, as its record says, this KDC's Kerberos realm, each party's
  // Kerberos realm, and whether the source (the front end) is a party of
  // another realm, named whole with no entry here.
  trust?: Json;
  localRealm?: string;
  subjectRealm?: string;
  actorRealm?: string;
  targetRealm?: string;
  foreignSource?: boolean;
  // The SIDs a subject of another realm still carries after SID filtering
  // (#430): the only grants, beside its name, that roles.js reads for it.
  subjectSids?: string[];
  // AuthZEN's token-exchange binding only (#1181): what the question was
  // asked with — the trusted caller and application, the tuples' types and
  // token types, and the catalogue's rows — handed to the request as
  // `xacml_request.js`'s `exchange()` `authzen` facts, so a realm's policy
  // can tell an exchange decided for another authorization server from one
  // this service performs. NO OTHER DOOR SENDS IT, and nothing here reads
  // it: the facts gathered and the questions asked are the same either way.
  authzen?: Json;
  // #3028. Present only when the door asks for that dimension. Omitted
  // scopes mean the relationship's own scopes. `targets` is not an
  // audience list. Ignored when neither party is an agent.
  scopes?: string[];
  heldScopes?: string[];
  audiences?: string[];
  resources?: string[];
  operations?: string[];
}

// What `decide()` answers. `refusal` says which rule refused, so each door can
// speak its own protocol's error.
interface Decision {
  allowed: boolean;
  enforced: boolean;
  refusal: string;
  why: string;
  authorizedBy: string;
  attribute: string;
  // The semantics to issue with: `self`, `delegation` or `impersonation` —
  // the policy's answer where it allowed, the chosen semantics where not.
  semantics: Semantics;
  // The application the token is for (R, or S for a self exchange that
  // named none), and the raw string asked for.
  audience: string;
  intermediary: string;
  decidedBy: string;
  targets: Array<{ asked: string; application: string }>;
  // #3028. Set only on the copy returned when an agent party was
  // allowed. Absent on the policy's own object, including every
  // decision whose parties are not agents.
  scopes?: string[];
  audiences?: string[];
  resources?: string[];
  operations?: string[];
  delegation?: string;
  approval?: string;
}

/**
 * Who may act for whom at WS-Trust `OnBehalfOf` / `ActAs` and the RFC 8693
 * token exchange (rule 3az).
 *
 * Kerberos's constrained-delegation model on application entries, the
 * person's flags, `may_act` — facts the issuance policy decides on. Enforced in
 * product mode; recorded in development. An agent party also requires one
 * live delegation in the asked direction (#3028).
 */
class DelegationPolicy {
  /** The four application-entry attributes the policy reads, by role. */
  static readonly ATTRIBUTES = Object.freeze({
    DELEGATE_TO: 'appAllowedToDelegateTo',
    ACT_ON_BEHALF_OF: 'appAllowedToActOnBehalfOf',
    SUBJECT_GROUP: 'appDelegationSubjectGroup',
    SEMANTICS: 'appDelegationSemantics',
    DEFAULT_SEMANTICS: 'appDefaultDelegationSemantics',
    NOT_DELEGATED: 'appNotDelegated',
    // #186: the party an application names as its delegate, as a person's
    // stsMayAct — a DN.
    MAY_ACT: 'appMayAct'
  });

  /**
   * Builds a policy over the given dependencies.
   *
   * @param deps - the logger, settings, mode, application register,
   *   credentials and issuance gate
   */
  constructor(private readonly deps: DelegationPolicyDeps) {
    deps.log.debug("Entering DelegationPolicy.constructor().");
    deps.log.debug("Leaving DelegationPolicy.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): DelegationPolicyDeps {
    helpers.log.debug("Entering DelegationPolicy.defaultDeps().");
    helpers.log.debug("Leaving DelegationPolicy.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      mode: mode,
      applications: applications,
      credentials: credentials,
      gate: gate,
      roles: roles
    };
  }

  // A concept's value as trimmed non-empty strings.
  /**
   * Returns a concept's value as trimmed non-empty strings: what this policy
   * has always read an application's delegation settings as.
   *
   * @param raw - a field of a concept
   * @returns the values, empty when there are none
   */
  static valuesOf(raw: unknown): string[] {
    helpers.log.debug("Entering DelegationPolicy.valuesOf().");
    const out = (Array.isArray(raw) ? raw : (raw === undefined ||
      raw === null || raw === '' ? [] : [raw]))
      .map(function (one) { return String(one).trim(); })
      .filter(function (one) { return !!one; });
    helpers.log.debug("Leaving DelegationPolicy.valuesOf().");
    return out;
  }

  // WHAT AN APPLICATION SAYS ABOUT DELEGATION IS ITS CONCEPTS' (#1579): who
  // it may act for and to, the Application's; its realms across a trust,
  // the KerberosService's. ATTRIBUTES above stays for the answers that
  // name the attribute a pair was set by.
  private static delegationOf(row: Json): { app: IyaDomain.Application;
      kdc: IyaDomain.KerberosService } {
    helpers.log.debug("Entering DelegationPolicy.delegationOf().");
    const fields = (row && row.fields) || {};
    const out = { app: Classes.Application.fromEntry(fields),
                  kdc: Classes.KerberosService.fromEntry(fields) };
    helpers.log.debug("Leaving DelegationPolicy.delegationOf().");
    return out;
  }

  // A DN compared the way `ldap_server.js`'s `normalizeDn()` compares one.
  /**
   * Normalises a DN the way `ldap_server.js`'s `normalizeDn()` compares one:
   * each RDN trimmed and lower-cased.
   *
   * @param value - the DN
   * @returns the normalised DN
   */
  static normalizeDn(value: unknown): string {
    helpers.log.debug("Entering DelegationPolicy.normalizeDn().");
    helpers.log.debug("Leaving DelegationPolicy.normalizeDn().");
    return String(value == null ? '' : value).trim().split(',')
      .map(function (part) { return part.trim().toLowerCase(); }).join(',');
  }

  // The application an identifier, client_id or name belongs to, or null.
  //
  // A CLIENT'S SUBJECT IS ITS APPLICATION TOO (#471): `urn:sts:client:<id>`,
  // the form a client is named by as an actor in RFC 9700 mode, resolves to
  // the application whose client_id is `<id>` — so a party handed over in
  // either of a client's two spellings has the same facts, and the policy's
  // actor fact is the application's identifier in both modes. The token
  // exchange hands the bare client_id today; this keeps any other caller (or
  // a realm policy's party) from finding nobody behind the namespaced one.
  /**
   * Finds the application an identifier, client_id or client subject
   * (`urn:sts:client:<id>`) belongs to.
   *
   * @param name - an application identifier, client_id or client subject
   * @returns the application view, or null
   */
  applicationFor(name: string): Json {
    const { log, applications } = this.deps;
    log.debug("Entering DelegationPolicy.applicationFor(). name=" + name);
    const wanted = String(name || '').trim();
    if (!wanted) {
      log.debug("Leaving DelegationPolicy.applicationFor(). Nothing asked.");
      return null;
    }
    // The name as written first, so an entry whose identifier happens to
    // begin with the prefix is still found by it.
    const clientId = /^urn:sts:client:./.test(wanted)
      ? wanted.slice('urn:sts:client:'.length) : '';
    const found = applications.get(wanted) ||
      applications.forClientId(wanted) ||
      (clientId ? applications.forClientId(clientId) : null) ||
      this.kerberosApplicationOf(wanted);
    log.debug("Leaving DelegationPolicy.applicationFor(). " +
              (found ? found.identifier : 'None.'));
    return found;
  }

  // A KERBEROS SERVICE PRINCIPAL IS THE APPLICATION THAT LISTS IT (#2668):
  // `HTTP/back.example.com@EXAMPLE.COM` on an `appAllowedToDelegateTo`, or
  // a KDC's party, names the application whose `krb5ServicePrincipalName`
  // holds it, by the registry's one resolution. Only an application that
  // LISTS it: an entry named after the principal is `get()`'s already.
  /**
   * Finds the application a Kerberos service principal name is listed by.
   *
   * @param name - a name that may be `service/host@REALM`
   * @returns the application view, or null
   */
  kerberosApplicationOf(name: string): Json {
    const { log, applications } = this.deps;
    log.debug("Entering DelegationPolicy.kerberosApplicationOf().");
    let found: Json = null;
    if (typeof applications.kerberosServiceOf === 'function' &&
        /\//.test(name)) {
      try {
        const resolved = applications.kerberosServiceOf(name);
        found = resolved && resolved.via === 'listed'
          ? resolved.application : null;
      } catch (e) {
        log.debug("Caught in DelegationPolicy.kerberosApplicationOf(): " +
                  ((e && e.message) || e));
        // A registry that cannot answer names no application, as the
        // lookups beside this one do.
        found = null;
      }
    }
    log.debug("Leaving DelegationPolicy.kerberosApplicationOf(). " +
              (found ? found.identifier : 'None.'));
    return found;
  }

  // A target string resolved to the application that registered it — the
  // lookup `oauth2.ts` and `wstrust.ts` already make to file the act.
  /**
   * Resolves a target string to the application that registered it.
   *
   * @param asked - an audience, resource or AppliesTo
   * @param kind - `audience` or `appliesTo`, which lookup to try first
   * @returns the application's identifier, or empty when none registered it
   */
  resolveTarget(asked: string, kind: TargetKind): string {
    const { log, applications } = this.deps;
    log.debug("Entering DelegationPolicy.resolveTarget().");
    const wanted = String(asked || '').trim();
    let found = null;
    if (wanted) {
      found = kind === 'appliesTo'
        ? applications.forAppliesTo(wanted)
        : (applications.forAudience(wanted) ||
           applications.forClientId(wanted));
      found = found || applications.get(wanted) ||
        this.kerberosApplicationOf(wanted);
    }
    // IN PRODUCT A TARGET NOBODY REGISTERED IS NO TARGET (#496). An entry a
    // development sighting filed (no `appRegisteredBy`) resolved here, so a
    // token exchange to an audience development had merely seen was decided
    // as a registered target with no relationships. rcbj: in product an
    // unregistered application gets nothing, so it resolves to nothing and
    // is the policy's `unregistered-target` (RFC 8693's `invalid_target`).
    // Development keeps the sighting, and its "would have refused" notes.
    if (found && !this.deps.mode.issuesToUnregisteredApplications() &&
        !String(found.registeredBy || '')) {
      log.debug("DelegationPolicy.resolveTarget(): " + found.identifier +
                " is not registered; product resolves it to nothing.");
      found = null;
    }
    log.debug("Leaving DelegationPolicy.resolveTarget(). " +
              (found ? found.identifier : 'Unregistered.'));
    return found ? String(found.identifier) : '';
  }

  // The console roster's two groups, as the settings name them.
  /**
   * Returns the console roster's two groups as `admin.readGroup` and
   * `admin.writeGroup` name them.
   *
   * @returns the group names that are set
   */
  rosterGroups(): string[] {
    const { log, config } = this.deps;
    log.debug("Entering DelegationPolicy.rosterGroups().");
    const out = ['admin.readGroup', 'admin.writeGroup'].map(function (key) {
      let value = '';
      try {
        value = String(config.value(key) || '').trim();
      } catch (e) {
        log.debug("Caught in DelegationPolicy.rosterGroups(): " +
                  ((e && e.message) || e));
        value = '';
      }
      return value;
    }).filter(function (one) { return !!one; });
    log.debug("Leaving DelegationPolicy.rosterGroups().");
    return out;
  }

  // The protected groups as written — `delegation.protectedGroups` and the
  // console roster — for the policy table.
  /**
   * Returns the protected groups as configured, for display.
   *
   * @returns the configured names and DNs, then the roster's groups
   */
  protectedGroupNames(): string[] {
    const { log, config } = this.deps;
    log.debug("Entering DelegationPolicy.protectedGroupNames().");
    let configured: any = [];
    try {
      configured = config.value('delegation.protectedGroups') || [];
    } catch (e) {
      log.debug("Caught in DelegationPolicy.protectedGroupNames(): " +
                ((e && e.message) || e));
      configured = [];
    }
    const out = (Array.isArray(configured) ? configured
      : String(configured).split(','))
      .map(function (one: any) { return String(one).trim(); })
      .filter(function (one: string) { return !!one; })
      .concat(this.rosterGroups());
    log.debug("Leaving DelegationPolicy.protectedGroupNames().");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE GROUPS NOBODY ACTS FOR (#186): `delegation.protectedGroups` and the
  // console roster, each as written lower-cased and as a normalised DN, so a
  // subject's group matches by cn or by DN.
  // -------------------------------------------------------------------------
  /**
   * Returns the groups whose members are never acted for, in every spelling
   * the policy compares.
   *
   * @returns the lower-cased names and normalised DNs
   */
  protectedGroupKeys(): string[] {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.protectedGroupKeys().");
    const out = DelegationPolicy.groupKeys(this.protectedGroupNames()
      .map(function (one) {
        return /=/.test(one) ? { dn: one, cn: '' } : { dn: '', cn: one };
      }));
    log.debug("Leaving DelegationPolicy.protectedGroupKeys(). " + out.length);
    return out;
  }

  // IS THIS PARTY NEVER ACTED FOR? (#186) — its own flag (stsNotDelegated,
  // appNotDelegated), or a protected group: delegation.protectedGroups and
  // the console roster. The same facts the policy's `exchange-protected-
  // subject` rule reads, asked on their own by Kerberos, where a protected
  // account is not refused a ticket but is never given a FORWARDABLE one —
  // Active Directory's NOT_DELEGATED and Protected Users.
  /**
   * Says whether a party is protected from being acted for: its own flag,
   * or membership of a protected group or the console roster.
   *
   * @param name - an application identifier or client_id, or a person's
   *   name or `urn:uuid:` subject
   * @returns true when nobody may act for it
   */
  subjectProtected(name: string): boolean {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.subjectProtected().");
    const facts = this.partyFacts(name);
    const protectedKeys = this.protectedGroupKeys();
    const out = !!facts.notDelegated ||
      (facts.groups || []).some(function (one: string) {
        return protectedKeys.indexOf(one) >= 0;
      });
    log.debug("Leaving DelegationPolicy.subjectProtected(). " + out);
    return out;
  }

  // Groups `{ dn, cn }` as the keys the policy compares: each cn lower-cased
  // and each DN normalised, both sent.
  /**
   * Turns groups into the keys the exchange policy compares.
   *
   * @param groups - `{ dn, cn }` pairs
   * @returns the lower-cased cns and normalised DNs
   */
  static groupKeys(groups: Json[]): string[] {
    const out: string[] = [];
    (groups || []).forEach(function (group: Json) {
      const cn = String((group && group.cn) || '').trim().toLowerCase();
      const dn = DelegationPolicy.normalizeDn((group && group.dn) || '');
      if (cn && out.indexOf(cn) < 0) {
        out.push(cn);
      }
      if (dn && out.indexOf(dn) < 0) {
        out.push(dn);
      }
      const leading = /^cn=([^,]+)/.exec(dn);
      if (leading && out.indexOf(leading[1]) < 0) {
        out.push(leading[1]);
      }
    });
    return out;
  }

  // Each value resolved to the application that registered it, the raw
  // value kept beside it, so the policy matches either.
  /**
   * Resolves each value of a relationship attribute to an application
   * identifier, keeping the raw value too.
   *
   * @param values - identifiers, client_ids, audiences or AppliesTo values
   * @returns the identifiers and the raw values, without repeats
   */
  resolvedList(values: string[]): string[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering DelegationPolicy.resolvedList().");
    const out: string[] = [];
    (values || []).forEach(function (one) {
      const resolved = self.resolveTarget(one, 'audience') ||
        self.resolveTarget(one, 'appliesTo');
      [resolved, one].forEach(function (value) {
        if (value && out.indexOf(value) < 0) {
          out.push(value);
        }
      });
    });
    log.debug("Leaving DelegationPolicy.resolvedList(). " + out.length);
    return out;
  }

  // ONE PARTY — a subject or an actor — as the exchange question states it:
  // an application by its identifier and entry, a person by their name and
  // entry, or nobody this realm knows.
  /**
   * Describes one party of an act as the exchange policy reads it.
   *
   * @param name - an application identifier or client_id, or a person's
   *   name or `urn:uuid:` subject
   * @returns `{ id, kind, registered, roles, notDelegated, groups,
   *   semantics, defaultSemantics, delegatesTo, subjectGroups, mayAct }`
   */
  partyFacts(name: string): Json {
    const { log, credentials, roles } = this.deps;
    log.debug("Entering DelegationPolicy.partyFacts().");
    const wanted = String(name || '').trim();
    const rolesFor = function (kind: string, who: string): string[] {
      try {
        return roles.rolesOf({ kind: kind, name: who, authenticated: true }) ||
               [];
      } catch (e) {
        log.debug("Caught in DelegationPolicy.partyFacts(): " +
                  ((e && e.message) || e));
        return [];
      }
    };
    const application = this.applicationFor(wanted);
    if (application) {
      const id = String(application.identifier);
      const held = DelegationPolicy.delegationOf(application);
      log.debug("Leaving DelegationPolicy.partyFacts(). An application.");
      return {
        id: id, kind: 'application', registered: true,
        roles: rolesFor('application', id),
        notDelegated: DelegationPolicy.valuesOf(held.app.notDelegated)
          .some(function (one) { return one.toUpperCase() === 'TRUE'; }),
        groups: [],
        semantics: DelegationPolicy.valuesOf(held.app.delegationSemantics)
          .map(function (one) { return one.toLowerCase(); }),
        defaultSemantics: (DelegationPolicy.valuesOf(
          held.app.defaultDelegationSemantics)[0] || '').toLowerCase(),
        delegatesTo: this.resolvedList(DelegationPolicy.valuesOf(
          held.app.allowedToDelegateTo)),
        subjectGroups: DelegationPolicy.valuesOf(
          held.app.delegationSubjectGroup)
          .map(function (one) { return DelegationPolicy.normalizeDn(one); }),
        accepts: this.resolvedList(DelegationPolicy.valuesOf(
          held.app.allowedToActOnBehalfOf)),
        mayAct: '',
        // #430: the realms whose users this service may obtain S4U2Self
        // tickets for, and what it says of a TGT delegated to it across a
        // trust.
        selfRealms: DelegationPolicy.valuesOf(held.kdc.s4uSelfRealm),
        foreignTgtDelegation: (DelegationPolicy.valuesOf(
          held.kdc.foreignTgtDelegation)[0] || '').toLowerCase()
      };
    }
    const facts = wanted ? (credentials.delegationFactsFor(wanted) || {}) : {};
    if (facts.found && facts.person) {
      const username = String(facts.username || wanted);
      log.debug("Leaving DelegationPolicy.partyFacts(). A person.");
      return {
        id: username, kind: 'user', registered: true,
        roles: rolesFor('user', username),
        notDelegated: !!facts.notDelegated,
        groups: DelegationPolicy.groupKeys(facts.groups || []),
        semantics: (facts.semantics || []).map(function (one: string) {
          return String(one).toLowerCase();
        }),
        defaultSemantics: String(facts.defaultSemantics || '').toLowerCase(),
        delegatesTo: [], subjectGroups: [], accepts: [],
        mayAct: String(facts.mayAct || '')
      };
    }
    log.debug("Leaving DelegationPolicy.partyFacts(). Nobody known.");
    return { id: wanted, kind: /^urn:uuid:/i.test(wanted) ? 'user'
                                                         : 'application',
             registered: false, roles: [], notDelegated: false, groups: [],
             semantics: [], defaultSemantics: '', delegatesTo: [],
             subjectGroups: [], accepts: [], mayAct: '' };
  }

  // -------------------------------------------------------------------------
  // THE DECISION (#186). The facts, then the two questions through the
  // issuance gate; the policy's answer, translated for the doors. Mode-free
  // here: `enforced` is the policy's.
  // -------------------------------------------------------------------------
  /**
   * Gathers the facts of an act and asks the issuance policy which semantics
   * it has and whether it is allowed.
   *
   * @param question - the protocol, the requested semantics, the actor, the
   *   subject, S's candidates, the targets and their kind, and may_act
   * @returns the decision: whether it is allowed, whether a refusal is
   *   enforced, which rule refused, the semantics and the audience
   */
  decide(question: DecideQuestion): Decision {
    const { log, applications, gate, config, mode } = this.deps;
    const self = this;
    log.debug("Entering DelegationPolicy.decide(). " + question.protocol +
              " by " + question.actor + " for " + question.subject);
    const subject = this.partyFacts(question.subject);
    const actor = this.partyFacts(question.actor);
    // S: the first candidate that resolves to an application — AND IS NOT AN
    // API RESOURCE OBJECT (#1139). A token's audience comes first among the
    // candidates, and since #1139 this service's own APIs are application
    // objects holding theirs: a subject token for the default resource
    // resolved to `sts-resource` wherever the seeded name is the one the
    // request came in on (the single-node suite, which pins it), and the
    // exchange was refused for want of a relationship nothing can hold. A
    // resource object is never a client (STS-OAUTH-0985), so it is never
    // the actor and never the application a token was issued FOR; the
    // candidate is passed over and the token's client_id decides, as it did
    // before those objects existed.
    let sourceId = '';
    const resourceOnly = function (id: string): boolean {
      try {
        return !!id && self.deps.applications.isResourceServer(id);
      } catch (e) {
        log.debug("Caught in DelegationPolicy.decide(): " +
                  ((e && e.message) || e));
        // No registry (a library tested on its own): nothing is one.
        return false;
      }
    };
    (question.source || []).some(function (one) {
      sourceId = self.resolveTarget(String(one || ''), question.targetKind) ||
        (self.applicationFor(String(one || '')) || { identifier: '' })
          .identifier || '';
      if (resourceOnly(sourceId)) {
        sourceId = '';
      }
      return !!sourceId;
    });
    // A FRONT END OF ANOTHER KERBEROS REALM (#430) has no entry here; it is
    // S by its name, `SPN@REALM`, which is how a target accepts it.
    if (!sourceId && question.foreignSource && (question.source || []).length) {
      sourceId = String(question.source[0] || '');
    }
    const source = sourceId ? this.partyFacts(sourceId) : null;
    // A FRONT END OF ANOTHER REALM with no entry here requires nothing HERE
    // (#430): what its own entry requires is its realm's to ask, and was
    // asked there before the evidence was issued or referred. Read as the
    // default EVERYBODY it would refuse every subject of another realm,
    // who holds no built-in role (`common/roles.js`).
    const foreignSourceUnregistered = !!question.foreignSource && !!source &&
      !source.registered;
    const asked = (question.targets || []).map(function (one) {
      return String(one || '').trim();
    }).filter(function (one) { return !!one; });
    const targetId = asked.length
      ? this.resolveTarget(asked[0], question.targetKind) : '';
    const target = targetId ? this.partyFacts(targetId) : null;
    const setting = function (key: string): string {
      try {
        return String(config.value(key) || '');
      } catch (e) {
        log.debug("Caught in DelegationPolicy.decide(): " +
                  ((e && e.message) || e));
        return '';
      }
    };
    const facts = {
      subject: subject, actor: actor,
      source: { id: sourceId,
                requiredRoles: sourceId && !foreignSourceUnregistered
                  ? applications.requiredRolesOf(sourceId) : [],
                delegatesTo: source ? source.delegatesTo : [] },
      target: { id: targetId || (asked[0] || ''), count: asked.length,
                registered: !!targetId,
                requiredRoles: targetId
                  ? applications.requiredRolesOf(targetId) : [],
                accepts: target ? target.accepts : [] },
      requestedSemantics: String(question.requested || ''),
      mayActPresent: !!question.mayActPresent,
      mayActNamesActor: !!question.mayActNamesActor,
      protectedGroups: this.protectedGroupKeys()
    } as Json;
    // #1181: carried, never read here (DecideQuestion's `authzen`).
    if (question.authzen) {
      facts.authzen = question.authzen;
    }
    // ACROSS A KERBEROS TRUST (#430 Phase 3): the facts the cross-realm
    // rules read, added only for such a question.
    const settingsAsked: Json = {
      defaultSemantics: setting('delegation.defaultSemantics'),
      actorRole: setting('delegation.actorRole') };
    if (question.trust) {
      facts.trust = question.trust;
      // A USER OF ANOTHER REALM has no entry here, and so no roles from one
      // — and, since rcbj's decision of 2026-10-19, NOT the roles every
      // person authenticated here holds either: EVERYBODY and
      // ALL_AUTHENTICATED_USERS mean "authenticated in THIS realm". They
      // hold only a role granted to them by name (`alice@PARTNER.TEST`) or
      // to one of their FILTERED SIDs (`roles.js`, THE RESOLVER), so an
      // application requiring only EVERYBODY refuses them (`authority`)
      // until it is narrowed to a role somebody granted.
      if (!subject.registered) {
        let foreignRoles: string[] = [];
        try {
          foreignRoles = this.deps.roles.rolesOf({ kind: 'user',
            name: subject.id, authenticated: true, crossRealm: true,
            sids: question.subjectSids || [] }) || [];
        } catch (e) {
          log.debug("Caught in DelegationPolicy.decide(): " +
                    ((e && e.message) || e));
          foreignRoles = [];
        }
        facts.subject = Object.assign({}, facts.subject,
                                      { roles: foreignRoles });
      }
      facts.localRealm = String(question.localRealm || '');
      facts.mechanism = question.mechanism === 'S4U2Proxy'
        ? (question.rbcd ? 'S4U2Proxy-rbcd' : 'S4U2Proxy-classic')
        : String(question.mechanism || '');
      facts.subject = Object.assign({}, facts.subject,
                                    { realm: question.subjectRealm || '' });
      facts.actor = Object.assign({}, actor,
                                  { realm: question.actorRealm || '' });
      facts.target = Object.assign({}, facts.target, {
        realm: question.targetRealm || '',
        foreignTgtDelegation: target ? target.foreignTgtDelegation : '' });
      settingsAsked.crossRealmClassicDelegation =
        setting('krb5.crossRealmClassicDelegation') === 'true';
    }
    const answer = gate.checkExchange({
      facts: facts, mode: mode.current(), protocol: question.protocol,
      settings: settingsAsked
    }) || {};
    const allowed = answer.verdict === 'allow';
    const semantics = (allowed ? answer.semantics : answer.chosen) || '';
    const decision: Decision = {
      allowed: allowed,
      enforced: allowed ? false : answer.enforced !== false,
      refusal: allowed ? '' : String(answer.refusal || 'policy'),
      why: '', authorizedBy: '', attribute: '',
      semantics: (['self', 'delegation', 'impersonation']
        .indexOf(semantics) >= 0 ? semantics : '') as Semantics,
      audience: allowed ? String(answer.audience || '') : targetId,
      intermediary: actor.id,
      decidedBy: String(answer.decidedBy || ''),
      targets: asked.map(function (one, i) {
        return { asked: one, application: i === 0 ? targetId
          : self.resolveTarget(one, question.targetKind) };
      })
    };
    if (allowed) {
      decision.authorizedBy = this.allowedBecause(decision, facts, question);
    } else {
      decision.why = this.refusedBecause(decision, facts, question);
      decision.attribute = DelegationPolicy.REFUSAL_ATTRIBUTE[
        decision.refusal] || '';
      log.info('delegation_policy: ' + (decision.enforced ? 'REFUSED'
        : 'would have refused (development records it)') + ' ' +
        question.protocol + ' ' + (decision.semantics || 'act') + ' by "' +
        actor.id + '" for "' + subject.id + '": ' + decision.why);
    }
    // An agent party is a further constraint. Neither party an agent
    // returns this same object, with no scope fields added.
    const outcome = this.constrainAgents(question, decision);
    log.debug("Leaving DelegationPolicy.decide(). " +
              (outcome.allowed ? 'Allowed, ' + outcome.semantics + '.'
                       : 'Refused: ' + outcome.refusal));
    return outcome;
  }

  /**
   * Whether the text is an agent. A client id, a username and a bare
   * UUID are not. A DN is an agent only when its immediate parent RDN
   * is exactly `ou=agents`. A `urn:uuid:` is an agent only when the
   * register holds that id. A missing register, or a throw, fails
   * closed for a urn: the urn is treated as an agent so `live()` is
   * required. A register answer of null is not an agent, which is how
   * a person's `urn:uuid:` stays a person.
   *
   * @param text - the subject or the actor, as the door named it
   * @returns true when that party is an agent
   */
  agentParty(text: string): boolean {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.agentParty().");
    const raw = String(text || '').trim();
    if (!raw) {
      log.debug("Leaving DelegationPolicy.agentParty(). Empty.");
      return false;
    }
    const lower = raw.toLowerCase();
    if (lower.indexOf('urn:uuid:') !== 0 && raw.indexOf('=') < 0) {
      log.debug("Leaving DelegationPolicy.agentParty(). Not a name.");
      return false;
    }
    const delegations = require('./agent_delegations');
    let party: Json = null;
    try {
      party = delegations.AgentDelegations.party(raw);
    } catch (e) {
      // The classifier threw. A urn and a DN directly under ou=agents
      // still have to be checked, rather than skipped as non-agents.
      log.debug("Caught in DelegationPolicy.agentParty(): " +
                ((e && e.message) || e));
      if (lower.indexOf('urn:uuid:') === 0) {
        log.debug("Leaving DelegationPolicy.agentParty(). Closed.");
        return true;
      }
      const parent = this.agentsParent(raw);
      log.debug("Leaving DelegationPolicy.agentParty(). " + parent);
      return parent;
    }
    if (!party || party.kind !== 'agent') {
      log.debug("Leaving DelegationPolicy.agentParty(). Not an agent.");
      return false;
    }
    if (lower.indexOf('urn:uuid:') !== 0) {
      log.debug("Leaving DelegationPolicy.agentParty(). A DN.");
      return true;
    }
    const id = lower.slice('urn:uuid:'.length);
    const registered = this.agentRegistered(id);
    log.debug("Leaving DelegationPolicy.agentParty(). " + registered);
    return registered;
  }

  /**
   * Whether the register holds this agent id. No `agentStore` function,
   * or a throw, fails closed. A null entry is not an agent.
   *
   * @param id - the UUID from a `urn:uuid:`
   * @returns true when the id is an agent, or when the lookup cannot
   *   be trusted
   */
  agentRegistered(id: string): boolean {
    const { log, credentials } = this.deps;
    log.debug("Entering DelegationPolicy.agentRegistered().");
    const store = credentials && credentials.agentStore;
    if (typeof store !== 'function') {
      log.debug("Leaving DelegationPolicy.agentRegistered(). Closed.");
      return true;
    }
    try {
      const entry = store.call(credentials, 'readAgentEntry', [id]);
      const yes = !!(entry && entry.dn);
      log.debug("Leaving DelegationPolicy.agentRegistered(). " + yes);
      return yes;
    } catch (e) {
      // The register could not be read. Treat the urn as an agent so
      // the act is not allowed for want of a lookup.
      log.debug("Caught in DelegationPolicy.agentRegistered(): " +
                ((e && e.message) || e));
      log.debug("Leaving DelegationPolicy.agentRegistered(). Closed.");
      return true;
    }
  }

  /**
   * Whether the second RDN is exactly `ou=agents`. Used only when the
   * party classifier throws. `ou=agentsmith` and `ou=secret-agents`
   * are not that RDN, and nor is a later `ou=agents`.
   *
   * @param text - a distinguished name
   * @returns true when the immediate parent RDN is `ou=agents`
   */
  agentsParent(text: string): boolean {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.agentsParent().");
    const parts = String(text || '').split(',');
    if (parts.length < 2) {
      log.debug("Leaving DelegationPolicy.agentsParent(). Short.");
      return false;
    }
    const rdn = parts[1].trim().toLowerCase();
    const eq = rdn.indexOf('=');
    const key = eq < 0 ? '' :
      (rdn.slice(0, eq).trim() + '=' + rdn.slice(eq + 1).trim());
    const yes = key === 'ou=agents';
    log.debug("Leaving DelegationPolicy.agentsParent(). " + yes);
    return yes;
  }

  /**
   * The name `live()` compares. An agent is passed as given, so a
   * `urn:uuid:` and the DN of that same UUID share an identity. A
   * party the classifier already accepts is passed as given. Anything
   * else is the directory DN from `delegationFactsFor`, never `sub`:
   * a person's `urn:uuid:` is an agent to the classifier and would
   * select a different pair. The direction is not swapped here.
   *
   * @param text - the subject or the actor
   * @param agent - whether `agentParty` said this text is an agent
   * @returns the name to hand to `live()`
   */
  canonicalParty(text: string, agent: boolean): string {
    const { log, credentials } = this.deps;
    log.debug("Entering DelegationPolicy.canonicalParty().");
    const raw = String(text || '').trim();
    if (agent) {
      log.debug("Leaving DelegationPolicy.canonicalParty(). Agent.");
      return raw;
    }
    const delegations = require('./agent_delegations');
    let party: Json = null;
    try {
      party = delegations.AgentDelegations.party(raw);
    } catch (e) {
      log.debug("Caught in DelegationPolicy.canonicalParty(): " +
                ((e && e.message) || e));
      party = null;
    }
    if (party && party.kind !== 'agent') {
      log.debug("Leaving DelegationPolicy.canonicalParty(). Named.");
      return raw;
    }
    let dn = '';
    try {
      const facts = credentials.delegationFactsFor(raw) || {};
      if (typeof facts.dn === 'string') {
        dn = facts.dn.trim();
      }
    } catch (e) {
      // No directory name. live() is asked with the text as given,
      // which fails closed when that text is not a party.
      log.debug("Caught in DelegationPolicy.canonicalParty(): " +
                ((e && e.message) || e));
      dn = '';
    }
    const out = dn || raw;
    log.debug("Leaving DelegationPolicy.canonicalParty().");
    return out;
  }

  /**
   * What `intersect()` is asked. Scopes are the question's when it
   * names them, otherwise the relationship's own list, so an omitted
   * scope is not a widening and is not taken from `targets`. The other
   * dimensions are passed only when the question carries them.
   *
   * @param question - the door's question
   * @param relationship - the live relationship
   * @returns the overlap request
   */
  overlapAsk(question: DecideQuestion, relationship: Json): Json {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.overlapAsk().");
    const asked: Json = {};
    if (Object.prototype.hasOwnProperty.call(question, 'scopes')) {
      asked.scopes = question.scopes;
    } else {
      asked.scopes = Array.isArray(relationship.scopes) ?
        relationship.scopes.slice() : [];
    }
    if (Object.prototype.hasOwnProperty.call(question, 'heldScopes')) {
      asked.heldScopes = question.heldScopes;
    }
    if (Object.prototype.hasOwnProperty.call(question, 'audiences')) {
      asked.audiences = question.audiences;
    }
    if (Object.prototype.hasOwnProperty.call(question, 'resources')) {
      asked.resources = question.resources;
    }
    if (Object.prototype.hasOwnProperty.call(question, 'operations')) {
      asked.operations = question.operations;
    }
    log.debug("Leaving DelegationPolicy.overlapAsk().");
    return asked;
  }

  /**
   * An enforced refusal for an agent party. The sentence and the code
   * are the engine's. The code is marked and is not a field of the
   * object. There is no scope to issue.
   *
   * @param question - the door's question, for the log line
   * @param result - the engine's refusal, or null when the hop had
   *   no id or no approval
   * @returns the decision
   */
  agentRefusal(question: DecideQuestion, result: Json): Decision {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.agentRefusal().");
    const codes = require('./error_codes');
    const errors = result && result.errors;
    const why = (errors && errors[0]) || 'That delegation is not live.';
    const code = (result && codes.codeOf(result)) || 'STS-AGENT-0072';
    const decision: Decision = {
      allowed: false,
      enforced: true,
      refusal: 'policy',
      why: why,
      authorizedBy: '',
      attribute: '',
      semantics: '',
      audience: '',
      intermediary: '',
      decidedBy: '',
      targets: []
    };
    codes.mark(decision, code);
    log.info('delegation_policy: REFUSED agent ' + question.protocol +
      ' by "' + question.actor + '" for "' + question.subject +
      '": ' + why);
    log.debug("Leaving DelegationPolicy.agentRefusal().");
    return decision;
  }

  /**
   * Requires one live hop from the subject to the actor when either
   * is an agent, then replaces an allowed scope with the overlap.
   * The reverse hop is not tried. `question.act` is not read. When
   * neither party is an agent, `decision` is returned as it was.
   * When the policy already refused and the hop and the overlap both
   * succeed, `decision` is returned as it was: a live relationship
   * does not overturn the policy. A failed hop or an empty overlap
   * is enforced in every mode.
   *
   * @param question - the door's question
   * @param decision - the policy's decision
   * @returns that decision, or a constrained copy, or a refusal
   */
  constrainAgents(question: DecideQuestion, decision: Decision): Decision {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.constrainAgents().");
    const subjectAgent = this.agentParty(question.subject);
    const actorAgent = this.agentParty(question.actor);
    if (!subjectAgent && !actorAgent) {
      log.debug("Leaving DelegationPolicy.constrainAgents(). Neither.");
      return decision;
    }
    const delegations = require('./agent_delegations');
    const subject = this.canonicalParty(question.subject, subjectAgent);
    const actor = this.canonicalParty(question.actor, actorAgent);
    let hop: Json = null;
    try {
      hop = delegations.live(subject, actor);
    } catch (e) {
      // live() threw. The act is refused. The other direction is not
      // a second try.
      log.debug("Caught in DelegationPolicy.constrainAgents(): " +
                ((e && e.message) || e));
      hop = null;
    }
    if (!hop || hop.ok !== true) {
      const refused = this.agentRefusal(question, hop);
      log.debug("Leaving DelegationPolicy.constrainAgents(). Not live.");
      return refused;
    }
    const relationship = hop.relationship || {};
    const id = typeof relationship.id === 'string' ?
      relationship.id.trim() : '';
    const approval = relationship.approval;
    if (!id || typeof approval !== 'string' || !approval) {
      const refused = this.agentRefusal(question, null);
      log.debug("Leaving DelegationPolicy.constrainAgents(). No row.");
      return refused;
    }
    let hit: Json = null;
    try {
      hit = delegations.intersect(relationship,
        this.overlapAsk(question, relationship));
    } catch (e) {
      log.debug("Caught in DelegationPolicy.constrainAgents(): " +
                ((e && e.message) || e));
      hit = null;
    }
    if (!hit || hit.ok !== true || !Array.isArray(hit.scopes) ||
        hit.scopes.length === 0) {
      const refused = this.agentRefusal(question, hit);
      log.debug("Leaving DelegationPolicy.constrainAgents(). Empty.");
      return refused;
    }
    if (decision.allowed !== true) {
      log.debug("Leaving DelegationPolicy.constrainAgents(). Policy.");
      return decision;
    }
    const next: Decision = {
      allowed: decision.allowed,
      enforced: decision.enforced,
      refusal: decision.refusal,
      why: decision.why,
      authorizedBy: decision.authorizedBy,
      attribute: decision.attribute,
      semantics: decision.semantics,
      audience: decision.audience,
      intermediary: decision.intermediary,
      decidedBy: decision.decidedBy,
      targets: decision.targets,
      scopes: hit.scopes.slice(),
      delegation: id,
      approval: approval
    };
    if (Array.isArray(hit.audiences)) {
      next.audiences = hit.audiences.slice();
    }
    if (Array.isArray(hit.resources)) {
      next.resources = hit.resources.slice();
    }
    if (Array.isArray(hit.operations)) {
      next.operations = hit.operations.slice();
    }
    log.debug("Leaving DelegationPolicy.constrainAgents(). Allowed.");
    return next;
  }

  // The attribute each refusal is about, for the act's row.
  static readonly REFUSAL_ATTRIBUTE: Record<string, string> = {
    'subject': 'stsNotDelegated',
    // #430's, across a Kerberos trust.
    'self-realm': 'krb5S4uSelfRealm',
    'tgt-delegation': 'krb5ForeignTgtDelegation',
    'semantics': 'appDelegationSemantics',
    'target': 'appAllowedToDelegateTo',
    'no-target': 'appAllowedToDelegateTo',
    'intermediary': 'appAllowedToDelegateTo'
  };

  // The sentence a refusal is spoken in. The rule is the policy's; the
  // sentence names the facts it read, so the act's row and the client's
  // error say which.
  /**
   * Says, in a sentence, why the policy refused an act.
   *
   * @param decision - the decision so far
   * @param facts - the facts the policy was asked on
   * @param question - the door's question
   * @returns the sentence
   */
  refusedBecause(decision: Decision, facts: Json, question: DecideQuestion):
      string {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.refusedBecause(). " +
              decision.refusal);
    const actor = '"' + facts.actor.id + '"';
    const subject = '"' + facts.subject.id + '"';
    // A target with no name is called that, rather than quoted as "".
    const target = facts.target.id ? '"' + facts.target.id + '"'
      : 'the unnamed target';
    const what = decision.semantics || 'act';
    const noTarget = question.protocol === 'WS-Trust' ? 'no AppliesTo'
      : question.protocol === 'Kerberos' ? 'no service'
        : 'neither audience nor resource';
    const sentences: Record<string, string> = {
      // In WS-Trust's words (#481, #747): the token is the JWT inside the
      // element, not a subject token.
      'may-act': (question.protocol === 'WS-Trust'
        ? 'The JWT inside ' + (question.requested === 'impersonation'
          ? '<wst:OnBehalfOf>' : '<wst14:ActAs>') + ' carries a may_act'
        : 'The subject token\'s may_act') + ' (RFC 8693 section 4.4) names ' +
        'somebody other than ' + actor + '.',
      'targets': 'The request names ' + facts.target.count + ' targets; a ' +
        'token is issued for exactly one.',
      'unregistered-target': 'No application in this realm registers ' +
        target + ', so there is nothing to read its roles or relationships ' +
        'from.',
      'no-target': 'The request names no target (' + noTarget + '), and ' +
        (question.protocol === 'Kerberos'
          ? 'a Kerberos request always names the SPN it wants a ticket for.'
          : 'only a self ' + (question.protocol === 'WS-Trust'
            ? 'request defaults to the presented token\'s own audience.'
            : 'exchange defaults to the subject token\'s own audience.')),
      'subject': subject + ' is protected — its entry says it is never ' +
        'delegated, it is in a protected group (delegation.protectedGroups, ' +
        'the console roster), or it is outside the groups ' + actor +
        ' may act for (appDelegationSubjectGroup) — so ' + actor +
        ' may not act for it.',
      'intermediary': actor + ' may not act for anybody here: it has no ' +
        'entry in this realm, or it is a person without the role ' +
        'delegation.actorRole names.',
      'semantics': (decision.semantics
        ? 'The semantics chosen, ' + decision.semantics + ', are not ' +
          'allowed by ' + actor + ' or ' + subject + ' (their delegation ' +
          'semantics; an actor allows delegation only unless its entry ' +
          'says otherwise).'
        : 'No semantics could be chosen for this act.'),
      'authority': subject + ' holds none of the roles the application ' +
        'this ' + what + ' stands on requires.',
      'target': (decision.semantics === 'impersonation'
        ? 'Nothing allows ' + actor + ' to reach ' + target + ' as ' +
          subject + ': R is not the actor itself, nor on its ' +
          'appAllowedToDelegateTo, nor does R accept it ' +
          '(appAllowedToActOnBehalfOf).'
        : question.protocol === 'Kerberos'
          ? 'Nothing allows this S4U2Proxy to ' + target + ': the service ' +
            'the evidence ticket was issued to must delegate to the ' +
            'requested SPN (appAllowedToDelegateTo on it, classic ' +
            'constrained delegation), or the target must accept it ' +
            '(appAllowedToActOnBehalfOf, resource-based).'
          : 'Nothing allows this delegation to ' + target + ': the actor ' +
            'must be the application ' + (question.protocol === 'WS-Trust'
              ? 'the token inside <wst14:ActAs> was issued for'
              : 'the subject token was issued for') + ' or ' +
            'the target, and that application must delegate to the ' +
            'target (appAllowedToDelegateTo on it, or ' +
            'appAllowedToActOnBehalfOf on the target).'),
      // #430: across a Kerberos trust.
      'trust-disabled': 'The trust with ' + String((facts.trust || {})
        .partner || 'the other realm') + ' is disabled.',
      'trust-direction': 'This realm holds no trust ACCEPTING tickets from ' +
        String((facts.trust || {}).partner || 'the other realm') + ' (an ' +
        'incoming key), so it does not act for that realm\'s users.',
      'self-realm': actor + ' does not list ' + String(facts.subject.realm ||
        'the user\'s realm') + ' in krb5S4uSelfRealm, the realms whose ' +
        'users it may obtain S4U2Self tickets for (empty: its own realm ' +
        'only).',
      'classic-across-realms': 'Classic constrained delegation does not ' +
        'cross a trust here unless the realm allows it ' +
        '(krb5.crossRealmClassicDelegation); resource-based delegation ' +
        '(appAllowedToActOnBehalfOf on the target, naming SPN@REALM) does.',
      'tgt-delegation': 'A TGT is not delegated across the trust with ' +
        String((facts.trust || {}).partner || 'the other realm') + ': ' +
        '[MS-KILE] 3.3.5.7.5 needs the trust to be within the forest or to ' +
        'enable TGT delegation, and neither to forbid it nor be ' +
        'quarantined, and ' + target + ' must not refuse it ' +
        '(krb5ForeignTgtDelegation).',
      'policy': 'The issuance policy refused this ' + what + '.'
    };
    const out = sentences[decision.refusal] || sentences.policy;
    log.debug("Leaving DelegationPolicy.refusedBecause().");
    return out;
  }

  // What allowed an act, for the act's row.
  /**
   * Says, in a sentence, what the policy allowed and why.
   *
   * @param decision - the decision so far
   * @param facts - the facts the policy was asked on
   * @param question - the door's question
   * @returns the sentence
   */
  allowedBecause(decision: Decision, facts: Json,
                 question: DecideQuestion): string {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.allowedBecause().");
    let out: string;
    if (decision.semantics === 'self') {
      out = 'nothing was needed: "' + facts.actor.id + '" acts for nobody ' +
            'but itself.';
    } else {
      // EACH PROTOCOL IN ITS OWN VOCABULARY (#481). RFC 8693's words —
      // "the subject token was issued for" — were written on every row,
      // and a WS-Trust row has no subject token: it has the token inside
      // <wst:OnBehalfOf> or <wst14:ActAs> (the element is the semantics
      // asked for) and an AppliesTo the target was resolved from. Every
      // other protocol keeps the sentence it had.
      //
      // KERBEROS TOO (#490): a Kerberos row has no token at all. S4U2Self
      // is a ticket the service asked for TO ITSELF, naming a user in
      // PA-FOR-USER ([MS-SFU] protocol transition); S4U2Proxy presents an
      // EVIDENCE TICKET — a ticket for the user, issued to the service
      // asking — and names the target by its SPN, permitted by classic or
      // resource-based constrained delegation.
      const wsTrust = question.protocol === 'WS-Trust';
      const kerberos = question.protocol === 'Kerberos';
      const element = question.requested === 'impersonation'
        ? '<wst:OnBehalfOf>' : '<wst14:ActAs>';
      const mechanism = question.mechanism === 'S4U2Self'
        ? 'S4U2Self, protocol transition: the service named the user in ' +
          'PA-FOR-USER and holds no credential of theirs'
        : 'S4U2Proxy, ' + (question.rbcd ? 'resource-based'
                                         : 'classic') +
          ' constrained delegation';
      const source = kerberos
        ? ' (' + mechanism + (facts.source.id
          ? '; the evidence ticket was issued to "' + facts.source.id + '"'
          : '') + ')'
        : !facts.source.id ? ''
          : wsTrust
            ? ' (the token inside ' + element + ' was issued for "' +
              facts.source.id + '")'
            : ' (the subject token was issued for "' + facts.source.id +
              '")';
      out = 'the issuance policy allowed ' + decision.semantics + ' by "' +
            facts.actor.id + '" for "' + facts.subject.id + '" to "' +
            decision.audience + '"' +
            (wsTrust ? ', the application the AppliesTo names' : '') +
            (kerberos ? (question.mechanism === 'S4U2Self'
              ? ', the service the ticket is for'
              : ', the service the requested SPN names') : '') +
            source +
            (question.mayActNamesActor
              ? '; the subject named this actor in may_act' : '') + '.';
    }
    log.debug("Leaving DelegationPolicy.allowedBecause().");
    return out;
  }

  // The sentence the act's row carries in `authorizedBy` for either answer —
  // so the page says what allowed an act, what refused it, and in
  // development what WOULD have refused it.
  /**
   * Returns the sentence the act's delegation row carries in `authorizedBy`.
   *
   * @param decision - what `decide()` answered
   * @returns what allowed the act, what refused it, or in development what
   *   would have refused it
   */
  rowText(decision: Decision): string {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.rowText().");
    let out: string;
    if (decision.allowed) {
      out = decision.authorizedBy;
    } else if (decision.enforced) {
      out = 'refused by the delegation policy: ' + decision.why;
    } else {
      out = 'nothing, in development mode — and it WOULD HAVE BEEN REFUSED ' +
            'in product: ' + decision.why;
    }
    log.debug("Leaving DelegationPolicy.rowText().");
    return out;
  }

  // -------------------------------------------------------------------------
  // `may_act` FOR AN ACCESS TOKEN ABOUT THIS PERSON (RFC 8693 section 4.4),
  // from their own `stsMayAct` and nothing else — the person's explicit
  // choice, never derived from an application's permissions. Answers the
  // claim's value or null. A delegate that is a person is named by their
  // `urn:uuid:` subject; an application by its client_id (its identifier
  // where it has none), which is what the token endpoint compares against a
  // client exchanging with no actor_token.
  // -------------------------------------------------------------------------
  /**
   * Returns the RFC 8693 `may_act` claim for an access token about a person,
   * from their own `stsMayAct` and nothing else.
   *
   * @param username - the person's username
   * @returns `{ sub }` naming the delegate (a person's `urn:uuid:` subject or
   *   an application's client_id), or null
   */
  mayActClaimFor(username: string): Json {
    const { log, credentials, gate, mode, config } = this.deps;
    log.debug("Entering DelegationPolicy.mayActClaimFor().");
    const name = String(username || '').trim();
    if (!name) {
      log.debug("Leaving DelegationPolicy.mayActClaimFor(). Nobody.");
      return null;
    }
    // WHOM THE SUBJECT NAMED: a person's stsMayAct, or an application's
    // appMayAct (#186) — each a DN, resolved to what the claim says.
    let subjectId = name;
    let kind = 'user';
    let declared: Json = null;
    const application = this.applicationFor(name);
    if (application) {
      subjectId = String(application.identifier);
      kind = 'application';
      const dn = DelegationPolicy.valuesOf(
        DelegationPolicy.delegationOf(application).app.mayAct)[0] || '';
      declared = dn ? this.claimForDn(dn) : null;
    } else {
      const facts = credentials.delegationFactsFor(name);
      if (facts && facts.person && facts.mayAct) {
        subjectId = String(facts.username || name);
        declared = this.claimForDelegate(facts.delegate);
      }
    }
    if (!declared) {
      // Nobody named, nothing to ask: the built-in rule assigns nothing, and
      // asking the policy for every token would cost every issuance an
      // evaluation to learn that.
      log.debug("Leaving DelegationPolicy.mayActClaimFor(). None named.");
      return null;
    }
    // THE ISSUANCE POLICY SAYS WHAT THE CLAIM NAMES (#186): its built-in
    // answer is the subject's choice; a realm's policy may name another
    // party, or none.
    const answer = gate.checkExchange({
      action: 'assign-may-act',
      facts: { subject: { id: subjectId, kind: kind,
                          delegates: [declared.sub] } },
      mode: mode.current(), protocol: '',
      settings: { defaultSemantics: String(
        config.value('delegation.defaultSemantics') || ''),
                  actorRole: String(config.value('delegation.actorRole') ||
                                    '') }
    }) || {};
    const parties = Array.isArray(answer.mayAct) ? answer.mayAct : [];
    log.debug("Leaving DelegationPolicy.mayActClaimFor(). " +
              (parties[0] ? parties[0] : 'None assigned.'));
    return parties[0] ? { sub: String(parties[0]) } : null;
  }

  // The claim a delegate resolved by the credential store names: a person by
  // their `urn:uuid:` subject, an application by its client_id.
  private claimForDelegate(delegate: Json): Json {
    const { log } = this.deps;
    log.debug("Entering DelegationPolicy.claimForDelegate().");
    if (delegate && delegate.kind === 'person' && delegate.sub) {
      log.debug("Leaving DelegationPolicy.claimForDelegate(). A person.");
      return { sub: delegate.sub };
    }
    if (delegate && delegate.kind === 'application') {
      const out = this.claimForDn(delegate.dn);
      log.debug("Leaving DelegationPolicy.claimForDelegate(). An " +
                "application.");
      return out;
    }
    log.debug("Leaving DelegationPolicy.claimForDelegate(). Nothing here.");
    return null;
  }

  // The claim a DN names: an application by its client_id (or identifier),
  // a person by their `urn:uuid:` subject; null when it names nobody here.
  private claimForDn(dn: string): Json {
    const { log, credentials } = this.deps;
    log.debug("Entering DelegationPolicy.claimForDn().");
    const row = this.applicationByDn(dn);
    if (row) {
      const clientIds = DelegationPolicy.valuesOf(Classes.OAuthClient
        .fromEntry(row.fields || {}).clientIds);
      log.debug("Leaving DelegationPolicy.claimForDn(). An application.");
      return { sub: clientIds[0] || String(row.identifier) };
    }
    const facts = credentials.delegationFactsFor(dn);
    if (facts && facts.found && facts.person) {
      const out = this.claimForDelegate({ kind: 'person', sub: facts.sub });
      log.debug("Leaving DelegationPolicy.claimForDn(). A person.");
      return out;
    }
    log.debug("Leaving DelegationPolicy.claimForDn(). Nobody.");
    return null;
  }

  private applicationByDn(dn: string): Json {
    const { log, applications } = this.deps;
    log.debug("Entering DelegationPolicy.applicationByDn().");
    const wanted = DelegationPolicy.normalizeDn(dn);
    const found = (applications.list() || []).filter(function (row: Json) {
      return DelegationPolicy.normalizeDn(row.dn) === wanted;
    })[0] || null;
    log.debug("Leaving DelegationPolicy.applicationByDn().");
    return found;
  }

  // Does a `may_act` claim name this actor? `actor` carries `sub` (and `iss`
  // where the actor_token had one); section 4.4 lets the pair be needed to
  // identify a party, so an `iss` in the claim must match too.
  /**
   * Says whether a `may_act` claim names this actor; an `iss` in the claim
   * must match too.
   *
   * @param mayAct - the verified subject token's `may_act` claim
   * @param actor - `sub`, and `iss` and `aliases` where known
   * @returns true when the claim names the actor
   */
  static mayActNames(mayAct: Json, actor: { sub: string; iss?: string;
                                            aliases?: string[] }): boolean {
    helpers.log.debug("Entering DelegationPolicy.mayActNames().");
    if (!mayAct || typeof mayAct !== 'object') {
      helpers.log.debug("Leaving DelegationPolicy.mayActNames(). No claim.");
      return false;
    }
    const names = [String(actor.sub || '')].concat(actor.aliases || [])
      .filter(function (one) { return !!one; });
    const subOk = names.indexOf(String(mayAct.sub || '')) >= 0;
    const issOk = !mayAct.iss || String(mayAct.iss) === String(actor.iss || '');
    helpers.log.debug("Leaving DelegationPolicy.mayActNames().");
    return subOk && issOk;
  }

  // -------------------------------------------------------------------------
  // THE POLICY AS A REGISTER, for /admin/delegation and
  // GET /admin-api/delegation/policy: `pairs` in `krb5_principals.js`'s
  // `delegationPolicy()` shape (one per intermediary, target and attribute),
  // `intermediaries` carrying a flag or a subject group, and `people` carrying
  // stsNotDelegated or stsMayAct. Whole lists; the view model pages them.
  // -------------------------------------------------------------------------
  /**
   * Returns the policy as a register, for `/admin/delegation` and
   * `GET /admin-api/delegation/policy`.
   *
   * @returns `{ pairs, intermediaries, people, protectedGroups, enforced,
   *   attributes }`, whole lists
   */
  list(): Json {
    const { log, applications, credentials } = this.deps;
    const self = this;
    log.debug("Entering DelegationPolicy.list().");
    const A = DelegationPolicy.ATTRIBUTES;
    const pairs: Json[] = [];
    const intermediaries: Json[] = [];
    const rows = applications.list() || [];
    const known = function (identifier: string): boolean {
      log.debug("Entering known().");
      log.debug("Leaving known().");
      return !!self.applicationFor(identifier);
    };
    rows.forEach(function (row: Json) {
      const held = DelegationPolicy.delegationOf(row).app;
      const semantics = DelegationPolicy.valuesOf(held.delegationSemantics)
        .map(function (one) { return one.toLowerCase(); });
      const trusted = semantics.indexOf('impersonation') >= 0;
      const defaultSemantics = (DelegationPolicy.valuesOf(
        held.defaultDelegationSemantics)[0] || '').toLowerCase();
      const notDelegated = DelegationPolicy.valuesOf(held.notDelegated)
        .some(function (one) { return one.toUpperCase() === 'TRUE'; });
      const groups = DelegationPolicy.valuesOf(held.delegationSubjectGroup);
      DelegationPolicy.valuesOf(held.allowedToDelegateTo)
        .forEach(function (target) {
          const resolved = self.resolveTarget(target, 'audience') ||
            self.resolveTarget(target, 'appliesTo');
          pairs.push({ mechanism: 'constrained', intermediary: row.identifier,
            target: target, targetApplication: resolved,
            attribute: A.DELEGATE_TO, setOn: row.identifier,
            setOnRole: 'intermediary', impersonates: trusted,
            subjectGroups: groups, targetKnown: !!resolved,
            warning: resolved ? '' : 'No application here has registered "' +
              target + '"; it is matched exactly as written.' });
        });
      DelegationPolicy.valuesOf(held.allowedToActOnBehalfOf)
        .forEach(function (who) {
          const found = self.applicationFor(who);
          const theirs = found ? DelegationPolicy.delegationOf(found).app :
            null;
          pairs.push({ mechanism: 'resource-based', intermediary: who,
            target: row.identifier, targetApplication: row.identifier,
            attribute: A.ACT_ON_BEHALF_OF, setOn: row.identifier,
            setOnRole: 'target',
            impersonates: theirs ? DelegationPolicy.valuesOf(
              theirs.delegationSemantics).some(function (one) {
              return one.toLowerCase() === 'impersonation';
            }) : false,
            subjectGroups: theirs ? DelegationPolicy.valuesOf(
              theirs.delegationSubjectGroup) : [],
            targetKnown: true,
            warning: known(who) ? '' : 'No application here is called "' +
              who + '", so nothing can act under that name.' });
        });
      if (semantics.length || defaultSemantics || notDelegated ||
          groups.length) {
        intermediaries.push({ application: row.identifier,
                              impersonates: trusted, semantics: semantics,
                              defaultSemantics: defaultSemantics,
                              notDelegated: notDelegated,
                              subjectGroups: groups });
      }
    });
    pairs.sort(function (a, b) {
      return String(a.target).localeCompare(String(b.target)) ||
             String(a.intermediary).localeCompare(String(b.intermediary));
    });
    intermediaries.sort(function (a, b) {
      return String(a.application).localeCompare(String(b.application));
    });
    const people = (credentials.delegationFlaggedPersons() || [])
      .slice(0).sort(function (a: Json, b: Json) {
        return String(a.username).localeCompare(String(b.username));
      });
    log.debug("Leaving DelegationPolicy.list(). " + pairs.length +
              " pair(s).");
    return { pairs: pairs, intermediaries: intermediaries, people: people,
             protectedGroups: this.protectedGroupNames(),
             enforced: this.deps.mode.authorizesDelegation(),
             attributes: A };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2) — see
// `common/instance_slot.ts`.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<DelegationPolicy>(
  'common/delegation_policy',
  () => new DelegationPolicy(DelegationPolicy.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Who may act for whom at WS-Trust and the RFC 8693 token exchange.
 *
 * A library with no route and no store of its own; the functions forward
 * to the instance the composition root installs.
 * @namespace
 */
export = {
  DelegationPolicy: DelegationPolicy,
  /**
   * Installs the instance the facades forward to, and runs its wiring.
   *
   * Installing twice, or after a default was built, is refused.
   * @param instance - the instance the composition root built
   */
  installInstance: (instance: DelegationPolicy): void => slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  ATTRIBUTES: DelegationPolicy.ATTRIBUTES,
  mayActNames: DelegationPolicy.mayActNames,
  decide: slot.forward('decide'),
  agentParty: slot.forward('agentParty'),
  // The names the token exchange already asks. Client id is not resolved here.
  agentsParent: slot.forward('agentsParent'),
  canonicalParty: slot.forward('canonicalParty'),
  rowText: slot.forward('rowText'),
  mayActClaimFor: slot.forward('mayActClaimFor'),
  list: slot.forward('list'),
  resolveTarget: slot.forward('resolveTarget'),
  applicationFor: slot.forward('applicationFor'),
  partyFacts: slot.forward('partyFacts'),
  subjectProtected: slot.forward('subjectProtected')
};
