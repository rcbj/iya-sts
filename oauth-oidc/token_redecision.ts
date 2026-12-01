// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: token_redecision.ts
//
// ---------------------------------------------------------------------------
// A POLICY OR AN ATTRIBUTE THAT NARROWS WHAT IS GRANTED RE-DECIDES THE LIVE
// TOKENS IT GOVERNS (ASVS 5.0.0 8.3.2, #2321; rcbj asked for it,
// 2026-11-30).
//
// `authorization_revocation.ts` (#2372) revokes the tokens that carry a
// role, a group or a permission taken away. What it could not see is a
// change to a POLICY — the realm's issuance policy, a dynamic role's
// eligibility policy, an application's fine-grained (FGA) policy — or to a
// person's ATTRIBUTE that such a policy reads: the token carries nothing
// that names the change, so nothing could be matched, and the token kept the
// old authorization until it expired. This file decides each such token
// AGAIN, against the policy as it stands, and revokes the ones now refused.
// A token cannot be narrowed, so a token any part of which is now refused is
// revoked; the client asks again and is granted what the policy allows.
//
// **WHAT IS DECIDED AGAIN (`refusal()`), ON WHAT THE TOKEN RECORD HOLDS** —
// the register's row (`admin_stats.recordJwt()`): the subject, the client,
// the scope, the grant, the roles and groups it carries, its RFC 9396
// details, its `acr`/`amr`, the session it rests on.
//
//   * THE ISSUANCE POLICY: `issuance_gate.check()` for the kind (an access
//     token `issue-access-token`; a refresh token `issue-refresh-token` AND
//     `issue-access-token`, both of which its next refresh asks), the token's
//     client as the application, the person (or, for `client_credentials`,
//     the client) as the subject, its scope and grant, and the session it
//     was issued on where that is still held — the refresh's own question.
//     Asked as a PREVIEW, so nothing is audited or counted per token, with
//     the claims the refresh grant presents (the refresh token's subject,
//     client and scope; a token exchange's roles), and with three questions
//     LEFT OUT because the record cannot answer them the way the issuance
//     did (the merger's review of #2387, the owner's decision):
//       - THE DEVICE: the register does not keep the device a token request
//         proved, so the device question is DEFERRED;
//       - RISK: asked with `risk: null`. The live standing a person has in
//         this process (one failed sign-in elsewhere) is not what the
//         issuance decided on, differs between nodes, and would revoke a
//         token nothing about which changed;
//       - THE DEVICE-BOUND SESSION: the session is handed over without its
//         `dbsc` binding. A binding left `pending` becomes `timedout` by the
//         clock alone; that is not a narrowing, and the issuance that minted
//         the token already decided on it.
//     All three are the next refresh's to decide. Revoked only on a DECISION
//     to refuse: an Indeterminate (a policy fault, `STS-XACML-0183`), a hold
//     (`deferred`) and a realm being removed are not decisions about this
//     token.
//   * THE FINE-GRAINED POLICY of each application declaring a type among
//     the token's details: `authorization_details.fineGrainedRefusal()` at
//     the stage `refresh` — the stage the next refresh would decide it at —
//     as a DRY RUN (no `fga.decision` row per token); revoked on `deny`, never
//     on a `failure`. A record whose details were too large to keep (over
//     2 KiB, `detailsUnknown`) keeps their TYPES, and is revoked when one of
//     them belongs to an application that ENFORCES fine-grained
//     authorization: the details cannot be decided again, so the token is
//     treated as refused — the safe direction, since the client asks again
//     and is decided whole, where keeping it would let a narrowed policy go
//     unenforced until the token expired.
//   * THE ELIGIBILITY POLICY of each dynamic role the token carries:
//     `role_eligibility.decide()` at the stage `issue`, with the token's own
//     `acr` and `amr`; revoked ONLY on an affirmative Deny from the role's
//     policy (`STS-XACML-0319` with the decision `Deny`). Everything else is
//     "cannot decide" and revokes nothing: a NotApplicable, a policy not in
//     `ou=policies` (`0314` — deleted and about to be re-added, or a
//     directory copy that lags or is cold), a policy that is not the role's
//     own (`0315`), none at all (`0313`), disabled (`0316`), a fault
//     (`0317`, `0318`). Otherwise one replication lag would revoke every
//     token carrying the role.
//
// A re-decision is MEMOISED per slice (`memo`), keyed by everything the
// question reads, so a person holding a thousand tokens of one client costs
// one decision per distinct question, not one per token.
//
// **WHAT TRIGGERS IT, AT A CHOKE POINT EVERY DOOR PASSES:**
//
//   * `ldap/ldap_server.js`'s `notePolicyWrite()` — every write under
//     `ou=policies` that changes what a policy decides (the document, its
//     enabled flag, its root flag, whom it belongs to), whatever the door:
//     the console, `/admin-api`, the XACML store, an `ldapmodify`. The
//     revision stamps (#2352) change none of those and trigger nothing.
//     `policyChanged()` finds the governed tokens:
//       - an application's FGA policy (`xacmlApplication`): the tokens filed
//         under `ad:<type>` for each type the application declares;
//       - a role's eligibility policy (`xacmlRole`): the tokens filed under
//         `r:<role>`;
//       - a remote PEP route's policy and the access-control policy decide
//         no issuance and start nothing;
//       - anything else — the root, the issuance policy and every document it
//         references, which is where the delegation rules live — governs the
//         whole realm: the register is re-decided a PAGE at a time by the
//         durable job, never in the write. THE COST: one read of every live
//         token record in the realm, a store page (500 rows) per slice, and
//         one policy evaluation per distinct question (the memo) — once per
//         such write. A policy write that only widens re-decides the same
//         tokens and revokes none.
//   * `noteAccountChange()` — every write of a person's entry. A change to an
//     attribute some policy in the realm reads (`attributesRead()`: the
//     access-subject designators of every document under `ou=policies`,
//     `urn:sts:xacml:attribute:<name>` or a bare name, as the PIP resolves
//     them) re-decides that person's live tokens through the person's index
//     rows, in the write — one person. An attribute no policy reads changes
//     nothing and costs one set lookup.
//
// The policy writes are handed to the job WHOLE (`deferAll`): a policy
// save answers at once, and the job, every 5 s, revokes.
//
// **NO PER-REQUEST RE-DECISION (the owner's decision on #2387).** No door
// decides a presented token again: introspection, UserInfo and the gates of
// `/admin-api`, `/account-api` and `/report-api` read the revocation set as
// they always did. **A NARROWED TOKEN STOPS WORKING WHEN THE JOB REACHES IT
// OR AT ITS NEXT REFRESH, WHICHEVER COMES FIRST**: the refresh grant
// decides the issuance policy and the FGA policy again (`checkIssuance()`,
// `fineGrainedRefusal()` at `refresh`) and mints its roles from the
// selection still eligible; it is unchanged. A realm-wide scan reaches the
// whole register over as many runs as it takes (`SCAN_PAGES_PER_RUN` pages
// a run), so on a large register the refresh is often first.
//
// **WHAT IS NOT REACHED, SAID:**
//   * A DEVICE RULE: the register keeps no device fact, so a token is
//     decided with the device question deferred; the refresh decides it.
//   * THE `exchange-token` ACT: an exchanged token is re-decided on the
//     issuance question like any token, but the act itself (who may act for
//     whom) is not asked again — the register keeps the actor (`act`), not
//     the subject token's audience the act was decided on.
//   * A record written before this change keeps no details, `acr` or `amr`
//     and is filed under no `r:`/`ad:` row: an FGA or eligibility policy
//     write does not find it (a realm-wide write still decides its issuance
//     question).
//   * GNAP's tokens, a token minted in another cell, and a JWT a third party
//     validates by its signature alone: `authorization_revocation.ts`'s
//     header, for the same reasons.
//
// **IT NEVER FAILS THE WRITE.** A re-decision that throws is
// logged (`STS-OAUTH-1028`) and the token stands; a page of the register the
// job cannot read is `STS-OAUTH-1029`, and the change waits for the next run.
//
// **OFF IN DEVELOPMENT BY DEFAULT**: `oauth2.revokeOnAuthorizationChange`,
// the same setting (`authorization_revocation.ts`'s `enabled()`).
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import config = require('../common/config');
import realms = require('../common/realms');
import stats = require('../common/admin_stats');
import gate = require('../common/issuance_gate');

type Json = any;

// The access-subject category, whose designators the PIP resolves against
// the person's entry.
const ACCESS_SUBJECT =
  'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject';

// The PIP's prefix for a directory attribute (`xacml/xacml_pip.ts`).
const ATTRIBUTE_PREFIX = 'urn:sts:xacml:attribute:';

// The token kinds decided again: the two halves of an OAuth grant.
const DECIDED_KINDS = ['access_token', 'refresh_token'];

// The one eligibility answer that revokes: the role's own policy decided
// Deny about this person. Every other code is "cannot decide" (the header).
const INELIGIBLE = 'STS-XACML-0319';

// What one policy write names, from `ldap/ldap_server.js`.
interface PolicyNotice {
  realm?: unknown;
  dn: string;
  name?: string;
  application?: string;
  role?: string;
  pepRoute?: string;
  at?: number;
  actor?: string;
}

// What one person's write names, from `ldap/ldap_server.js`.
interface AttributeNotice {
  realm?: unknown;
  username: string;
  before: Record<string, unknown>;
  after: Record<string, unknown>;
  at?: number;
  actor?: string;
}

interface TokenRedecisionDeps {
  log: {
    debug(message: string): void;
    info(message: string): void;
    error(message: string): void;
  };
  errorCodes: { tag(code: string): string };
  config: { value(key: string): unknown };
  realms: {
    currentId(): string;
    run(realm: unknown, fn: () => unknown): unknown;
    keyed(fn: () => Json): () => Json;
  };
  stats: {
    revoke(jti: string, via: string, how: Json, exp?: number): boolean;
    governedKey(kind: string, value: string): string;
  };
  gate: {
    ISSUANCE: Record<string, string>;
    check(request: Json): Json;
  };
  // Lazily: each is loaded long after this module is built, or not at all
  // in a process without the family.
  revocation(): Json;
  authn(): Json;
  details(): Json;
  // Whether an application enforces fine-grained authorization.
  fgaEnforced(identifier: string): boolean;
  eligibility(): Json;
  policies(): Json;
}

/**
 * Decides live tokens again when a policy or a person's attribute changes,
 * and revokes the ones now refused (ASVS 5.0.0 8.3.2).
 */
class TokenRedecision {
  private readonly deps: TokenRedecisionDeps;

  // Per realm: the attributes the realm's policies read, and the policy
  // generation they were read at.
  private readonly attributeMemo: () => Json;

  constructor(deps: TokenRedecisionDeps) {
    deps.log.debug("Entering TokenRedecision.constructor().");
    this.deps = deps;
    this.attributeMemo = deps.realms.keyed(function (): Json {
      return { generation: null, names: [] as string[] };
    });
    deps.log.debug("Leaving TokenRedecision.constructor().");
  }

  // The memo key of one token's question: everything `refusal()` reads.
  // Per token decided (a hot path): no Entering/Leaving pair.
  private questionKey(record: Json): string {
    return JSON.stringify([
      String(record.kind || ''), String(record.client_id || ''),
      String(record.username || ''), String(record.sub || ''),
      String(record.scope || ''), String(record.grant || ''),
      String(record.sessionId || ''), record.sessionAuthenticated !== false,
      record.roles || [], record.authorizationDetails || null,
      String(record.acr || ''), record.amr || []]);
  }

  /**
   * Decides a token record again against the policies as they stand.
   *
   * @param record - the token register's row
   * @param memo - answers already decided in this slice, by question
   * @returns '' when the token is still granted, or what refuses it now:
   *   `issuance`, `fga` or `eligibility`
   */
  refusal(record: Json, memo?: Map<string, string>): string {
    const { log } = this.deps;
    log.debug("Entering TokenRedecision.refusal().");
    if (!record || DECIDED_KINDS.indexOf(String(record.kind)) < 0 ||
        !record.client_id) {
      log.debug("Leaving TokenRedecision.refusal(). Not decided here.");
      return '';
    }
    const key = memo ? this.questionKey(record) : '';
    if (memo && memo.has(key)) {
      const held = String(memo.get(key));
      log.debug("Leaving TokenRedecision.refusal(). Memoised: " +
                (held || 'granted'));
      return held;
    }
    const why = this.issuanceRefusal(record) || this.fgaRefusal(record) ||
      this.eligibilityRefusal(record);
    if (memo) {
      memo.set(key, why);
    }
    log.debug("Leaving TokenRedecision.refusal(). " + (why || 'Granted.'));
    return why;
  }

  // The issuance policy's question, as the refresh asks it.
  private issuanceRefusal(record: Json): string {
    const { log, gate: issuance } = this.deps;
    log.debug("Entering TokenRedecision.issuanceRefusal().");
    const clientId = String(record.client_id);
    const application = record.grant === 'client_credentials';
    const subject = application
      ? { kind: 'application', name: clientId, authenticated: true }
      : { kind: 'user', name: String(record.username || ''),
          authenticated: record.sessionAuthenticated !== false };
    if (!subject.name) {
      log.debug("Leaving TokenRedecision.issuanceRefusal(). No subject.");
      return '';
    }
    let session: Json = null;
    if (record.sessionId) {
      try {
        session = this.deps.authn().sessionById(String(record.sessionId));
      } catch (e: any) {
        log.debug("Caught in TokenRedecision.issuanceRefusal(): " +
                  ((e && e.message) || e));
        // No sign-in service here: decided without the session, as a
        // refresh with no session is.
        session = null;
      }
    }
    const kinds = record.kind === 'refresh_token'
      ? [issuance.ISSUANCE.REFRESH_TOKEN, issuance.ISSUANCE.ACCESS_TOKEN]
      : [issuance.ISSUANCE.ACCESS_TOKEN];
    // THE CLAIMS THE REFRESH GRANT PRESENTS: the refresh token's, which
    // carry the subject, the client and the scope and no roles. A token
    // exchange decided its token on the subject token's claims; the token's
    // own roles stand in for them.
    const rolesClaim = String(this.deps.config.value('roles.claimName') ||
                              'roles');
    const claims: Json = {
      sub: String(record.sub || ''), client_id: clientId,
      scope: String(record.scope || '') };
    if (record.username) {
      claims.username = String(record.username);
    }
    if (record.grant === 'token exchange') {
      claims[rolesClaim] = record.roles || [];
    }
    // The session WITHOUT its device-bound binding (the header): a binding
    // that went from pending to timed out is the clock, not a narrowing.
    const asked: Json = session ? Object.assign({}, session) : null;
    if (asked) {
      delete asked.dbsc;
    }
    for (let i = 0; i < kinds.length; i++) {
      const answer = issuance.check(Object.assign({
        application: clientId,
        kind: kinds[i],
        subject: subject,
        scopes: String(record.scope || '').split(/\s+/).filter(Boolean),
        client: clientId,
        grantType: String(record.grant || ''),
        claims: claims,
        // Risk is left out (the header): the person's live standing here is
        // not what the issuance decided on.
        risk: null,
        preview: true,
        deviceDeferred: true
      }, asked ? { session: asked } : {})) || {};
      if (answer.allowed === false && !answer.deferred &&
          !answer.retiring && answer.decision !== 'Indeterminate') {
        log.debug("Leaving TokenRedecision.issuanceRefusal(). Refused: " +
                  kinds[i]);
        return 'issuance';
      }
    }
    log.debug("Leaving TokenRedecision.issuanceRefusal(). Granted.");
    return '';
  }

  // Each detail of an application that enforces fine-grained authorization,
  // decided again at the stage its next refresh would decide it.
  private fgaRefusal(record: Json): string {
    const { log } = this.deps;
    log.debug("Entering TokenRedecision.fgaRefusal().");
    const details = record.authorizationDetails;
    if (record.detailsUnknown === true) {
      const why = this.unknownDetailsRefusal(record);
      log.debug("Leaving TokenRedecision.fgaRefusal(). Details unknown: " +
                (why || 'no enforcing type.'));
      return why;
    }
    if (!Array.isArray(details) || !details.length) {
      log.debug("Leaving TokenRedecision.fgaRefusal(). No details.");
      return '';
    }
    const application = record.grant === 'client_credentials';
    const refused = this.deps.details().fineGrainedRefusal(details, {
      stage: 'refresh', clientId: String(record.client_id),
      subject: application
        ? { id: String(record.client_id), kind: 'application' }
        : { id: String(record.username || record.sub || ''), kind: 'user' },
      grantType: String(record.grant || ''),
      dryRun: true });
    const why = refused && refused.outcome === 'deny' ? 'fga' : '';
    log.debug("Leaving TokenRedecision.fgaRefusal(). " + (why || 'None.'));
    return why;
  }

  // A record whose details were too large to keep: refused when a type it
  // carries belongs to an application that enforces fine-grained
  // authorization, because those details cannot be decided again (the
  // header: the safe direction).
  private unknownDetailsRefusal(record: Json): string {
    const { log } = this.deps;
    log.debug("Entering TokenRedecision.unknownDetailsRefusal().");
    const types = Array.isArray(record.detailTypes) ? record.detailTypes : [];
    const declared = this.deps.details().declaredTypes() || {};
    const self = this;
    const enforcing = types.some(function (type: string) {
      const own = Object.prototype.hasOwnProperty.call(declared, type)
        ? declared[type] : null;
      return !!own && !!own.identifier &&
        self.deps.fgaEnforced(String(own.identifier));
    });
    log.debug("Leaving TokenRedecision.unknownDetailsRefusal(). " +
              enforcing);
    return enforcing ? 'fga' : '';
  }

  // Each dynamic role the token carries, decided again for its person.
  private eligibilityRefusal(record: Json): string {
    const { log } = this.deps;
    log.debug("Entering TokenRedecision.eligibilityRefusal().");
    const roles = Array.isArray(record.roles) ? record.roles : [];
    const username = String(record.username || '');
    if (!roles.length || !username || record.grant === 'client_credentials') {
      log.debug("Leaving TokenRedecision.eligibilityRefusal(). Nothing.");
      return '';
    }
    const eligibility = this.deps.eligibility();
    if (!eligibility) {
      log.debug("Leaving TokenRedecision.eligibilityRefusal(). No module.");
      return '';
    }
    for (let i = 0; i < roles.length; i++) {
      const spelt = String(roles[i]);
      const names = [spelt];
      if (spelt.indexOf('@') > 0) {
        names.push(spelt.split('@')[0]);
      }
      for (let j = 0; j < names.length; j++) {
        const resolved = eligibility.resolve(names[j]) || {};
        if (!resolved.ok && (resolved.failure === 'unknown-role' ||
                             resolved.failure === 'static-role')) {
          continue;
        }
        const answer = eligibility.decide({
          role: names[j], username: username,
          application: String(record.client_id),
          clientId: String(record.client_id), stage: 'issue',
          protocol: 'OAuth 2.0', acr: String(record.acr || ''),
          amr: Array.isArray(record.amr) ? record.amr : [] }) || {};
        if (!answer.eligible && String(answer.code || '') === INELIGIBLE &&
            String(answer.decision || '') === 'Deny') {
          log.debug("Leaving TokenRedecision.eligibilityRefusal(). " +
                    names[j] + ": " + answer.code);
          return 'eligibility';
        }
        break;
      }
    }
    log.debug("Leaving TokenRedecision.eligibilityRefusal(). Eligible.");
    return '';
  }

  /**
   * A write under `ou=policies` that changed what a policy decides: the
   * tokens it governs are decided again by the durable job.
   *
   * @param notice - the entry, and the application or role it belongs to
   * @returns what was started: `index`, `realm`, or '' for nothing
   */
  policyChanged(notice: PolicyNotice): string {
    const { log, realms: realmTable } = this.deps;
    log.debug("Entering TokenRedecision.policyChanged(). " + notice.dn);
    const self = this;
    const realm = notice.realm || realmTable.currentId();
    const started = realmTable.run(realm, function (): string {
      const revocation = self.deps.revocation();
      if (!revocation.enabled()) {
        return '';
      }
      // TWO KINDS OF POLICY DECIDE NO ISSUANCE: a remote PEP route's
      // generated policy (`xacmlPepRoute`), which only that PEP evaluates,
      // and the realm's access-control policy (`xacml.accessPolicy`), which
      // every gated surface asks on every request already. Neither is the
      // issuance policy's to reference, and a scan of the realm's tokens
      // for each route saved would be the whole register read for nothing.
      const target = String(notice.name || notice.dn);
      if (notice.pepRoute ||
          target === String(self.deps.config.value('xacml.accessPolicy') ||
                            'access-control')) {
        return '';
      }
      const at = Number(notice.at) || Date.now();
      const base = { change: 'policy-changed', target: target,
                     actor: String(notice.actor || ''), at: at,
                     realm: realm };
      const keys = self.governedKeys(notice);
      if (keys) {
        if (!keys.length) {
          return '';
        }
        revocation.redecisionStarted(Object.assign({}, base, {
          why: 'the policy "' + target + '" changed',
          deferAll: true,
          units: [{ redecide: true, index: keys, carried: {} }] }));
        return 'index';
      }
      revocation.scanStarted(Object.assign({}, base, {
        why: 'the realm policy "' + target + '" changed' }));
      return 'realm';
    }) as string;
    log.debug("Leaving TokenRedecision.policyChanged(). " +
              (started || 'Nothing.'));
    return started;
  }

  // The index keys of the tokens a policy governs, or null for a policy
  // that governs the whole realm.
  private governedKeys(notice: PolicyNotice): string[] | null {
    const { log, stats: register } = this.deps;
    log.debug("Entering TokenRedecision.governedKeys().");
    if (notice.role) {
      log.debug("Leaving TokenRedecision.governedKeys(). A role's.");
      return [register.governedKey('role', String(notice.role))];
    }
    if (notice.application) {
      const identifier = String(notice.application);
      const declared = this.deps.details().declaredTypes() || {};
      const keys = Object.keys(declared).filter(function (type: string) {
        return declared[type] &&
          String(declared[type].identifier) === identifier;
      }).map(function (type: string) {
        return register.governedKey('type', type);
      });
      log.debug("Leaving TokenRedecision.governedKeys(). " + keys.length +
                " type(s) of " + identifier + ".");
      return keys;
    }
    log.debug("Leaving TokenRedecision.governedKeys(). The realm's.");
    return null;
  }

  /**
   * The person attributes the ambient realm's policies read: the
   * access-subject designators of every document under `ou=policies`,
   * lower-cased, read again only when a policy is written.
   *
   * @returns the attribute names
   */
  attributesRead(): string[] {
    const { log } = this.deps;
    log.debug("Entering TokenRedecision.attributesRead().");
    const store = this.deps.policies();
    const directory = store && store.directoryInstalled();
    const generation = directory &&
      typeof directory.policyGeneration === 'function'
      ? String(directory.policyGeneration()) : '';
    const held = this.attributeMemo();
    if (generation && held.generation === generation) {
      log.debug("Leaving TokenRedecision.attributesRead(). Held: " +
                held.names.length);
      return held.names;
    }
    const names: string[] = [];
    (store ? store.all() : []).forEach(function (row: Json) {
      TokenRedecision.designatorsOf(String((row && row.document) || ''))
        .forEach(function (name) {
          if (names.indexOf(name) < 0) {
            names.push(name);
          }
        });
    });
    held.generation = generation || null;
    held.names = names;
    log.debug("Leaving TokenRedecision.attributesRead(). " + names.length);
    return names;
  }

  /**
   * The directory attributes a policy document's access-subject designators
   * name, as the PIP resolves them, lower-cased.
   *
   * @param document - the XACML XML
   * @returns the attribute names
   */
  static designatorsOf(document: string): string[] {
    helpers.log.debug("Entering TokenRedecision.designatorsOf().");
    const out: string[] = [];
    const tag = /<(?:[\w.-]+:)?AttributeDesignator\b([^>]*)>/g;
    let found = tag.exec(document);
    while (found) {
      const attributes = found[1];
      const id = /\bAttributeId\s*=\s*"([^"]*)"/.exec(attributes);
      const category = /\bCategory\s*=\s*"([^"]*)"/.exec(attributes);
      if (id && category && category[1] === ACCESS_SUBJECT) {
        let name = '';
        if (id[1].indexOf(ATTRIBUTE_PREFIX) === 0) {
          name = id[1].slice(ATTRIBUTE_PREFIX.length);
        } else if (/^[A-Za-z][A-Za-z0-9;-]*$/.test(id[1])) {
          name = id[1];
        }
        name = name.toLowerCase();
        if (name && out.indexOf(name) < 0) {
          out.push(name);
        }
      }
      found = tag.exec(document);
    }
    helpers.log.debug("Leaving TokenRedecision.designatorsOf(). " +
                      out.length);
    return out;
  }

  // The attribute names whose values differ between two snapshots of an
  // entry, lower-cased.
  private changedNames(before: Record<string, unknown>,
                       after: Record<string, unknown>): string[] {
    const { log } = this.deps;
    log.debug("Entering TokenRedecision.changedNames().");
    const out: string[] = [];
    const lower = function (snapshot: Record<string, unknown>):
        Record<string, string> {
      const map: Record<string, string> = {};
      Object.keys(snapshot || {}).forEach(function (name) {
        const value = (snapshot as Json)[name];
        map[name.toLowerCase()] = JSON.stringify(
          (Array.isArray(value) ? value : [value]).map(String).sort());
      });
      return map;
    };
    const a = lower(before);
    const b = lower(after);
    Object.keys(a).concat(Object.keys(b)).forEach(function (name) {
      if (a[name] !== b[name] && out.indexOf(name) < 0) {
        out.push(name);
      }
    });
    log.debug("Leaving TokenRedecision.changedNames(). " + out.length);
    return out;
  }

  /**
   * A person's entry written: when an attribute a policy reads changed, the
   * person's live tokens are decided again, in the write.
   *
   * @param notice - the person, the entry before and after
   * @returns how many tokens were revoked, or -1 when nothing was asked
   */
  personAttributesChanged(notice: AttributeNotice): number {
    const { log, realms: realmTable } = this.deps;
    log.debug("Entering TokenRedecision.personAttributesChanged(). " +
              notice.username);
    const self = this;
    const realm = notice.realm || realmTable.currentId();
    const count = realmTable.run(realm, function (): number {
      const revocation = self.deps.revocation();
      if (!notice.username || !revocation.enabled()) {
        return -1;
      }
      const read = self.attributesRead();
      if (!read.length) {
        return -1;
      }
      const changed = self.changedNames(notice.before, notice.after)
        .filter(function (name) {
          return read.indexOf(name) >= 0;
        });
      if (!changed.length) {
        return -1;
      }
      return revocation.redecisionStarted({
        change: 'attribute-changed', target: String(notice.username),
        why: 'the attribute(s) ' + changed.join(', ') + ' of "' +
             notice.username + '" changed',
        actor: String(notice.actor || ''),
        at: Number(notice.at) || Date.now(), realm: realm,
        units: [{ person: String(notice.username), redecide: true,
                  carried: {} }] });
    }) as number;
    log.debug("Leaving TokenRedecision.personAttributesChanged(). " + count);
    return count;
  }

  // What the composition root passes (#50, R2): the real modules.
  /**
   * Returns the real modules.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): TokenRedecisionDeps {
    helpers.log.debug("Entering TokenRedecision.defaultDeps().");
    helpers.log.debug("Leaving TokenRedecision.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      config: config,
      realms: realms as Json,
      stats: stats,
      gate: gate,
      revocation: function (): Json {
        return require('./authorization_revocation');
      },
      authn: function (): Json {
        return require('../authn/authn');
      },
      details: function (): Json {
        return require('./authorization_details');
      },
      fgaEnforced: function (identifier: string): boolean {
        return !!require('../common/applications').fgaStateOf(identifier)
          .enforced;
      },
      eligibility: function (): Json {
        try {
          return require('../xacml/role_eligibility');
        } catch (e: any) {
          helpers.log.debug("Caught in TokenRedecision eligibility(): " +
                            ((e && e.message) || e));
          // No XACML family in this process: no dynamic role to decide.
          return null;
        }
      },
      policies: function (): Json {
        try {
          return require('../xacml/xacml_store');
        } catch (e: any) {
          helpers.log.debug("Caught in TokenRedecision policies(): " +
                            ((e && e.message) || e));
          // No XACML family in this process: no policy reads anything.
          return null;
        }
      }
    };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2) at 23b-vi-c.
// Standalone, the default is built when the module loads.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<TokenRedecision>(
  'oauth-oidc/token_redecision',
  () => new TokenRedecision(TokenRedecision.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Live tokens decided again when a policy or an attribute narrows what is
 * granted. A library: no route, no job of its own (it hands its work to
 * `oauth2.authorization-revocation`).
 *
 * @namespace
 */
export = {
  TokenRedecision: TokenRedecision,
  DECIDED_KINDS: DECIDED_KINDS,
  /**
   * Installs the instance the composition root built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: TokenRedecision): void =>
    slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  designatorsOf: TokenRedecision.designatorsOf,
  refusal: slot.forward('refusal'),
  policyChanged: slot.forward('policyChanged'),
  personAttributesChanged: slot.forward('personAttributesChanged'),
  attributesRead: slot.forward('attributesRead')
};
