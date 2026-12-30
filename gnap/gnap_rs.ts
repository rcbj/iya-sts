// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_rs.ts
//
// ---------------------------------------------------------------------------
// THE RESOURCE SERVER'S SIDE OF GNAP: WHAT RFC 9767 LETS AN RS ASK THE AS, AND
// HOW A PRESENTED TOKEN IS JUDGED.
//
// Two callers, one module, route-free:
//
//   * `POST /gnap/introspect` and `POST /gnap/resource` (RFC 9767 sections 3.3
//     and 3.4), whose logic is `introspect()` and `register()`.
//   * the SHARED SIGNALS endpoints, which accept a GNAP access token as their
//     third authorization scheme since 2026-09-12, so that a GNAP web
//     application can own a stream (gnap_signals.ts). They take
//     `presentation()` only, the synchronous half — see below.
//
// **A TOKEN IS JUDGED BY ITS RECORD AND BY ITS FORMAT, AND BOTH MUST AGREE.**
// This AS holds every token it issued (gnap_store.ts), which is what makes
// introspection possible for all five formats — including the three whose
// value a verifier could read alone. `authenticate()` does BOTH: it looks
// the value up (revocation, which no self-contained format can carry) AND
// verifies it in its own format (signature, expiry, audience, binding, rights),
// because an RS that only did the first would be an introspection client
// pretending to be a verifier, and one that only did the second would accept a
// revoked token until it expired — RFC 9767 section 6.3's trade-off, shown
// rather than chosen. Its caller was the DEMONSTRATION RS at
// `/gnap/rs/resource`, which #593 (2026-10-12) deleted — the test peer
// plays a GNAP resource server, over introspection — so no route calls it
// now; it stays as the library half of a resource server here.
//
// **AN AS-SPECIFIC TOKEN IS NEVER ACTIVE HERE** (RFC 9767 section 2.1.14): a
// continuation or management access token is not in the token store at all —
// it is an index onto a grant — so it introspects as inactive and is refused
// by `authenticate()` by construction rather than by a check someone could
// forget.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `GnapRs` takes every module it reads through its constructor, as
// `GnapRsDeps`, and the module still exports `introspect`, `register`,
// `authenticate`, `presentation` and `liveProblem` as FACADES forwarding to
// the instance the composition root builds (#50, R2), for `gnap.ts`,
// `ssf/ssf_auth.ts` and `ssf/ssf_cluster.ts`, which require it by those names.
// `tests/cluster_signout_signals.js` replaces the whole module in
// `require.cache`, which is unaffected. A process that loads this module
// without the root builds a default instance when the module loads.
// ---------------------------------------------------------------------------

import config = require('../common/config');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import applications = require('../common/applications');
import keystore = require('../common/keystore');
import store = require('./gnap_store');
import keys = require('./gnap_keys');
import proof = require('./gnap_proof');
import request = require('./gnap_request');
import tokens = require('./gnap_tokens');
import monitor = require('./gnap_monitor');
import grants = require('./gnap_grants');
import accessRights = require('./gnap_access');
import revocation = require('./gnap_revocation');
// The access-type catalogue's introspection view (#432 phase 4). A library.
import gnapRights = require('./gnap_rights');
// Who owns an identifier (#432 phase 5): a registration's owners are checked
// against the directory.
import ownership = require('./gnap_ownership');
import HttpStatus = require('../common/http_status');
import cellPeople = require('../common/cell_people');

interface GnapRsDeps {
  config: typeof config;
  log: typeof helpers.log;
  nowSec(): number;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  applications: typeof applications;
  keystore: typeof keystore;
  store: typeof store;
  keys: typeof keys;
  proof: typeof proof;
  request: typeof request;
  tokens: typeof tokens;
  monitor: typeof monitor;
  grants: typeof grants;
  accessRights: typeof accessRights;
  revocation: typeof revocation;
  rights: typeof gnapRights;
  ownership: typeof ownership;
}

// What `authenticate()` is told about the resource being asked for.
interface AuthenticateOptions {
  audience?: string | null;
  requiredAccess?: unknown;
  base?: string;
}

/**
 * The resource server's side of GNAP: what RFC 9767 lets a resource server ask
 * the AS, and how a presented token is judged — by the AS's record of it and by
 * its own format, both of which must agree.
 */
class GnapRs {
  /**
   * Builds the resource server side from the modules it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: GnapRsDeps) {
    deps.log.debug("Entering GnapRs.constructor().");
    deps.log.debug("Leaving GnapRs.constructor().");
  }

  private refusal(code: string, why: string, gnapError?: string,
                  status?: number): any {
    const { log, errorCodes } = this.deps;
    log.debug("Entering GnapRs.refusal().");
    const out = { ok: false, errorCode: code, why: why,
                  gnapError: gnapError || 'invalid_request',
                  status: status || HttpStatus.BAD_REQUEST };
    log.debug("Leaving GnapRs.refusal().");
    return errorCodes.mark(out, code);
  }

  // Whether a token record is live — the checks introspection and the RS
  // share.
  /**
   * Says why a token record is not live, or '' when it is — the checks
   * introspection and the resource server share.
   *
   * @param record - the token's record in the store
   * @returns a sentence, or ''
   */
  liveProblem(record: any): string {
    const { log, tokens, nowSec, store } = this.deps;
    log.debug("Entering GnapRs.liveProblem().");
    if (!record) {
      log.debug("Leaving GnapRs.liveProblem().");
      return 'unknown';
    }
    if (record.revoked || tokens.isRevokedJti(record.jti)) {
      log.debug("Leaving GnapRs.liveProblem().");
      return 'revoked';
    }
    if (record.exp && record.exp < nowSec()) {
      log.debug("Leaving GnapRs.liveProblem().");
      return 'expired';
    }
    const grant = store.getGrant(record.grantId);
    // A grant finalized as `issued` (#432 phase 7) ended because its tokens
    // were released and nothing more could be asked of it — its tokens are
    // what it was FOR, and stay live. Every other reason ends them.
    if (grant && grant.state === store.STATE.FINALIZED &&
        !(grant.finalization && grant.finalization.reason === 'issued')) {
      log.debug("Leaving GnapRs.liveProblem().");
      return 'grant finalized';
    }
    log.debug("Leaving GnapRs.liveProblem().");
    return '';
  }

  private rsNamesOf(app: any, extra?: string[]): string[] {
    const { log, grants } = this.deps;
    log.debug("Entering GnapRs.rsNamesOf().");
    log.debug("Leaving GnapRs.rsNamesOf().");
    return [app.identifier].concat(grants.fieldValues(app,
                                                      'resourceServerUri'),
                                   extra || []);
  }

  // -------------------------------------------------------------------------
  // RFC 9767 SECTION 3.3.
  // -------------------------------------------------------------------------
  /**
   * Answers a resource server's token introspection request (RFC 9767 section
   * 3.3), after authenticating the resource server by its key proof.
   *
   * @param req - the request to `POST /gnap/introspect`
   * @returns `{ ok: true, status, body }`, `active: false` for a token that is
   *   not live, or a refusal
   */
  async introspect(req: any): Promise<any> {
    const { log, config, proof, request, grants, monitor, store,
            accessRights, audit } = this.deps;
    log.debug("Entering GnapRs.introspect().");
    if (config.value('gnap.introspection') === false) {
      log.debug("Leaving GnapRs.introspect(). Off.");
      return this.refusal('STS-GNAP-0520', 'introspection is not offered by ' +
                                           'this authorization server.',
                          'invalid_request', HttpStatus.NOT_FOUND);
    }
    const body: any = proof.readBody(req);
    if (!body.ok) {
      log.debug("Leaving GnapRs.introspect(). Body refused.");
      return body;
    }
    const parsed: any = request.parseIntrospection(body.json);
    if (!parsed.ok) {
      log.debug("Leaving GnapRs.introspect(). Request refused.");
      return parsed;
    }
    const caller: any = await grants.identifyCaller(
        req, body, parsed.request.resourceServer, grants.KIND_RS);
    if (!caller.ok) {
      log.debug("Leaving GnapRs.introspect(). Resource server refused.");
      return Object.assign(caller,
                           { gnapError: 'invalid_resource_server',
                             status: HttpStatus.BAD_REQUEST });
    }
    const rs = caller.app;
    monitor.record(rs.identifier, 'rs.introspection', {});
    let record: any = store.tokenByValue(parsed.request.accessToken);
    const problem = this.liveProblem(record);
    if (!problem) {
      // The people behind an agent may be homed in other cells (#3259).
      await cellPeople.prepare({ claims: [record] });
    }
    let inactiveWhy = problem;
    // THE RESOURCE OWNER DISABLED, OR THE CLIENT'S ENTRY GONE OR NO LONGER
    // NAMING ITS KEY (#432): inactive at the next check, whichever door made
    // the change and on a node it has not reached yet. ended.code is the
    // operator's when this check named one. The audit row below records it,
    // or STS-GNAP-0547 when it did not. The HTTP answer stays section 3.3's
    // { active: false } and does not carry the code.
    const ended = inactiveWhy ? null
      : this.deps.revocation.tokenProblem(record);
    if (ended && ended.unread) {
      log.debug("Leaving GnapRs.introspect(). The owner is unread.");
      return this.refusal('STS-GNAP-0914', ended.why, 'request_denied',
                          HttpStatus.SERVICE_UNAVAILABLE);
    }
    if (ended) {
      inactiveWhy = ended.why;
    }
    // AN AGENT'S TOKEN HAS THE RIGHTS ITS DELEGATION STILL PASSES ON (#3028):
    // the person may have lost one since. The stored record is unchanged.
    if (!inactiveWhy && (record.relationshipId || record.sts_agent)) {
      const left = grants.accessWithin(record.access, Object.assign(
        { all: !record.relationshipId },
        require('../oauth-oidc/agent_renewal').use(record)));
      if (left.length) {
        record = Object.assign({}, record, { access: left });
      } else {
        inactiveWhy = 'the person no longer holds what it gives';
      }
    }
    if (!inactiveWhy) {
      const names = this.rsNamesOf(rs);
      if (record.aud && record.aud.length &&
          !record.aud.some(function (aud) {
            return names.indexOf(aud) >= 0 ||
                   /\/gnap\/rs\/resource$/.test(aud) &&
                   rs.identifier === aud;
          })) {
        inactiveWhy = 'not for this resource server';
      } else if (parsed.request.proof) {
        const bearer = (record.flags || []).indexOf('bearer') >= 0;
        const method = record.proof ? record.proof.method : null;
        if (bearer || method !== parsed.request.proof) {
          inactiveWhy = 'not bound using the proof method indicated';
        }
      }
      if (!inactiveWhy && parsed.request.access &&
          !accessRights.accessCovers(record.access, parsed.request.access)) {
        inactiveWhy = 'not appropriate for the access indicated';
      }
    }
    // RFC 9767 section 3.3 answers an inactive token with { active: false }
    // and no other fields. The operator code is on this row. audit() logs
    // it once from the row, so this function does not log it again. A token
    // ended by its owner, client or agent delegation keeps that code;
    // every other inactive answer is STS-GNAP-0547.
    const inactiveCode = !inactiveWhy ? ''
      : (ended && ended.code ? ended.code : 'STS-GNAP-0547');
    const event: any = { action: 'gnap.rs.introspect', category: 'protocol',
      protocol: 'GNAP',
      channel: 'http',
      outcome: inactiveCode ? 'refused' : 'success',
      actor: rs.identifier,
      target: rs.identifier,
      summary: inactiveCode
        ? 'A resource server introspected a GNAP access token as ' +
          'inactive: ' + inactiveWhy
        : 'A resource server introspected a GNAP access token',
      detail: { active: !inactiveWhy, why: inactiveWhy || '' } };
    if (inactiveCode) {
      event.errorCode = inactiveCode;
    }
    audit.audit(event);
    if (inactiveWhy) {
      // The stored situation and sessionId stay on the record. They are
      // not copied here: this answer is exactly { active: false }.
      log.debug("Leaving GnapRs.introspect(). Inactive.");
      return { ok: true, status: HttpStatus.OK, body: { active: false } };
    }
    monitor.record(rs.identifier, 'rs.introspection_active', {});
    // FILTERED PER RESOURCE SERVER (#432 phase 4; RFC 9767 section 3.3 lets
    // the AS limit what it returns): a right of a type ANOTHER resource
    // server owns is withheld, and the person's claims this one's types
    // declare in `introspectionClaims` are added below — never in place of a
    // member the response already carries (the catalogue refuses those
    // names, and `status` among them).
    const view = this.deps.rights.introspection(record, rs);
    const answer: any = { active: true, access: view.rights,
                          iss: record.iss };
    if (record.key && (record.flags || []).indexOf('bearer') < 0) {
      answer.key = record.key;
    }
    // `act` (#432): a DERIVED token's actor chain, RFC 8693 section 4.1's
    // shape — what RFC 7662 section 2.2 lets an introspection response carry
    // of the token, and what a resource server that cannot read the format
    // needs to know who acted.
    ['flags', 'exp', 'iat', 'nbf', 'sub', 'label', 'act'].forEach(function (
        name) {
      if (record[name] !== undefined && record[name] !== null &&
          !(Array.isArray(record[name]) && !record[name].length)) {
        answer[name] = record[name];
      }
    });
    if (record.aud && record.aud.length) {
      answer.aud = record.aud.length === 1 ? record.aud[0] : record.aud;
    }
    answer.instance_id = record.instanceId;
    // THE GRANT THE TOKEN SPENDS AGAINST (#432 phase 5): a right's `limits`
    // (returned above, in `access`, as the token states them) are totals the
    // RESOURCE SERVER keeps per grant (rcbj's decision 2), so it is told
    // which grant — the same across a rotation, and for a DERIVED token the
    // grant of the token it was derived from, so a derivation is not a
    // second budget. RFC 7662 section 2.2 lets the response carry it; the
    // registry names no member, and `grant_id` is RFC 9635's own word.
    if (record.grant || record.grantId) {
      answer.grant_id = record.grant || record.grantId;
    }
    // The stored situation and session id (#3028), from the token
    // record only. A non-empty string is copied, including
    // whitespace, and it is not trimmed. An object, '', null, a
    // number and a missing field are omitted, and '' is not written.
    // subject does not replace sub. sessionId is not sid. sts_agent
    // is not a member of this answer. Those values are not read from
    // the request, the proof or a session store, and nothing is
    // invented.
    this.copyAgentClaims(record, answer);
    if (answer.relationshipId) {
      const above = require('../oauth-oidc/agent_act_chain')
        .ancestors(answer.relationshipId);
      if (above.length) {
        answer.relationshipAncestors = above;
      }
    }
    // RFC 9767 section 2.2: "The AS can return the token's format in an
    // introspection response". The registry names no member for it; `format`
    // is the obvious spelling and is what this AS uses.
    answer.format = record.format;
    Object.keys(view.claims || {}).forEach(function (name: string): void {
      if (answer[name] === undefined) {
        answer[name] = view.claims[name];
      }
    });
    log.debug("Leaving GnapRs.introspect(). Active.");
    return { ok: true, status: HttpStatus.OK, body: answer };
  }

  /**
   * Copies `situation`, `subject`, `actor`, `relationshipId` and
   * `sessionId` from a stored token record onto an active
   * introspection answer.
   *
   * Only a non-empty string is copied. A whitespace-only string
   * counts and is not trimmed. An object, '', null, a number and a
   * missing field are left off, and '' is not written. The record
   * is the only source. `subject` is not `sub`. `sessionId` is not
   * `sid`, and `sts_agent` is not copied. Nothing is read from the
   * request, the proof or a session store, and nothing is invented.
   *
   * @param record - the stored token record
   * @param answer - the active introspection answer
   */
  private copyAgentClaims(record: any, answer: any): void {
    const { log } = this.deps;
    log.debug("Entering GnapRs.copyAgentClaims().");
    if (record && typeof record === 'object' && answer) {
      const names = ['situation', 'subject', 'actor',
        'relationshipId', 'sessionId'];
      for (let i = 0; i < names.length; i++) {
        const name = names[i];
        const value = record[name];
        if (typeof value === 'string' && value) {
          answer[name] = value;
        }
      }
    }
    log.debug("Leaving GnapRs.copyAgentClaims().");
  }

  // -------------------------------------------------------------------------
  // RFC 9767 SECTION 3.4.
  // -------------------------------------------------------------------------
  /**
   * Registers a resource set for a resource server (RFC 9767 section 3.4),
   * after authenticating it by its key proof.
   *
   * @param req - the request to `POST /gnap/resource`
   * @returns `{ ok: true, status, body }` carrying the reference, or a refusal
   */
  async register(req: any): Promise<any> {
    const { log, config, proof, request, grants, tokens, store, monitor,
            audit } = this.deps;
    log.debug("Entering GnapRs.register().");
    if (config.value('gnap.resourceRegistration') === false) {
      log.debug("Leaving GnapRs.register(). Off.");
      return this.refusal('STS-GNAP-0530', 'resource registration is not ' +
                          'offered by this authorization server.',
                          'invalid_request', HttpStatus.NOT_FOUND);
    }
    const body: any = proof.readBody(req);
    if (!body.ok) {
      log.debug("Leaving GnapRs.register(). Body refused.");
      return body;
    }
    const parsed: any = request.parseRegistration(body.json);
    if (!parsed.ok) {
      log.debug("Leaving GnapRs.register(). Request refused.");
      return parsed;
    }
    const asked = parsed.request;
    const caller: any = await grants.identifyCaller(req, body,
                                                    asked.resourceServer,
                                                    grants.KIND_RS);
    if (!caller.ok) {
      log.debug("Leaving GnapRs.register(). Resource server refused.");
      return Object.assign(caller,
                           { gnapError: 'invalid_resource_server',
                             status: HttpStatus.BAD_REQUEST });
    }
    const rs = caller.app;
    const enabled = grants.capabilityList(req, null,
                                          'token_formats_supported') ||
                    tokens.FORMATS;
    let formats = null;
    if (asked.tokenFormats) {
      formats = asked.tokenFormats.filter(function (format) {
        return enabled.indexOf(format) >= 0;
      });
      if (!formats.length) {
        log.debug("Leaving GnapRs.register(). No shared token format.");
        return this.refusal('STS-GNAP-0531', 'this authorization server ' +
                            'supports none of the requested token formats ' +
                            '(it ' +
                            'issues ' + enabled.join(', ') + '; ' +
                            'RFC 9767 section 3.4).',
                            'invalid_request');
      }
    }
    if (asked.introspectionRequired &&
        config.value('gnap.introspection') === false) {
      log.debug("Leaving GnapRs.register(). Introspection required and off.");
      return this.refusal('STS-GNAP-0532', 'the resource server requires ' +
                          'introspection and this authorization server does ' +
                          'not offer it (RFC 9767 section 3.4).',
                          'invalid_request');
    }
    const allowed = grants.fieldValues(rs, 'allowedAccess');
    const denied = asked.access.filter(function (right) {
      const name = typeof right === 'string' ? right : right.type;
      return allowed.length && allowed.indexOf(name) < 0;
    });
    if (denied.length) {
      log.debug("Leaving GnapRs.register(). Access not permitted for this " +
                "RS.");
      return this.refusal('STS-GNAP-0533', 'this resource server may not ' +
                          'register access to "' +
                          (typeof denied[0] === 'string' ? denied[0] :
                           denied[0].type) + '".',
                          'invalid_access');
    }
    // THE OWNERS (#432 phase 5): each must be a person or a group in this
    // realm's directory, or no person could ever be found to match it and
    // every right naming the identifier would be refused for a typo.
    const owners = asked.resourceOwners || null;
    const ownerIds = owners ? Object.keys(owners) : [];
    for (let i = 0; i < ownerIds.length; i++) {
      if (!this.deps.ownership.ownerKind(owners[ownerIds[i]])) {
        log.debug("Leaving GnapRs.register(). An owner names nobody.");
        return this.refusal('STS-GNAP-0865', 'the owner of "' +
                            ownerIds[i].slice(0, 80) + '" is not the DN of a ' +
                            'person or a group in this realm\'s directory ' +
                            '(resource_owners).', 'invalid_request');
      }
    }
    const canonical = grants.canonicalJson({ access: asked.access,
                                             formats: formats,
                                             owners: owners });
    let row: any = store.resourceByCanonical(canonical, rs.identifier);
    if (!row) {
      row = store.putResource(store.mint(12), {
        canonical: canonical, rsIdentity: rs.identifier,
        rsIdentifier: rs.identifier,
        access: asked.access, tokenFormats: formats,
        introspectionRequired: asked.introspectionRequired,
        resourceOwners: owners
      });
      monitor.record(rs.identifier, 'rs.registration', {});
    }
    this.ensureMacaroonKey(rs);
    const response: any = { resource_reference: row.reference };
    if (config.value('gnap.introspection') !== false) {
      response.introspection_endpoint = grants.realmBase(req) +
                                        '/gnap/introspect';
    }
    if (!caller.instanceId && config.value('gnap.instanceIds') !== false &&
        caller.descriptor.format !== 'reference') {
      // The same key at the same resource server gets the same identifier
      // back, derived, as a client does (#1221).
      const instanceId = store.instanceIdFor(rs.identifier,
                                             caller.descriptor.identity);
      store.putInstance(instanceId,
                        { identifier: rs.identifier,
                          key: caller.descriptor.value });
      response.instance_id = instanceId;
    }
    audit.audit({ action: 'gnap.rs.register', category: 'protocol',
      protocol: 'GNAP', channel: 'http',
      outcome: 'success', actor: rs.identifier, target: rs.identifier,
      summary: 'A resource server registered a GNAP resource set',
      detail: { reference: row.reference, rights: asked.access.length,
                formats: (formats || []).join(','),
                owners: ownerIds.length } });
    log.debug("Leaving GnapRs.register(). reference=" + row.reference);
    return { ok: true, status: HttpStatus.OK, body: response };
  }

  // -------------------------------------------------------------------------
  // THE MACAROON ROOT KEY AN RS VERIFIES WITH, ON ITS OWN ENTRY.
  //
  // A macaroon is verified with its root key, and each RS gets its own
  // (gnap_tokens.ts's header). The key is DERIVED, so it never has to be
  // stored to be correct — but an RS has to be able to READ it, and the place
  // an RS operator reads a credential for their application is that
  // application's entry (the console's drill-down, `/admin-api/applications`).
  // So it is written there, as `gnapMacaroonKey`: a credential attribute,
  // sealed with the process key-encryption key when keys persist (the user's
  // choice, 2026-09-12) and withheld from LDAP readers in product mode.
  //
  // REWRITTEN WHEN THE DERIVATION CHANGES (#2212). The key is derived from
  // the realm's refresh-token secret, which `signing.rotate` replaces, and
  // until #2212 it was written ONCE, so after the first rotation the entry
  // held a key no new macaroon was minted under. So it is compared with the
  // current derivation, here at registration and at every macaroon minted
  // for this resource server (`gnap_tokens.ts`, `ensureMacaroonKeyOf()`),
  // and rewritten when it differs. RFC 9767 defines no distribution for a
  // macaroon root key — it is shared out of band — so the entry stays where
  // an RS reads it, and it is current before the first macaroon under the
  // new key exists. The macaroons issued before the rotation go on
  // verifying here under the retired secret for its grace, and at an RS
  // under the key it already held.
  // -------------------------------------------------------------------------
  /**
   * Makes the macaroon root key on a resource server's entry the current
   * derivation (#2212), writing it when absent or stale.
   *
   * @param identifier - the resource server application's identifier
   */
  ensureMacaroonKeyOf(identifier: string): void {
    const { log, applications } = this.deps;
    log.debug("Entering GnapRs.ensureMacaroonKeyOf().");
    const rs = applications.get(identifier);
    if (!rs) {
      log.debug("Leaving GnapRs.ensureMacaroonKeyOf(). No such entry.");
      return;
    }
    this.ensureMacaroonKey(rs);
    log.debug("Leaving GnapRs.ensureMacaroonKeyOf().");
  }

  private ensureMacaroonKey(rs: any): void {
    const { log, grants, tokens, applications, errorCodes,
            keystore } = this.deps;
    log.debug("Entering GnapRs.ensureMacaroonKey().");
    const value = tokens.macaroonKeyFor(rs.identifier).toString('base64url');
    const held = grants.field(rs, 'macaroonKey');
    if (held === value) {
      log.debug("Leaving GnapRs.ensureMacaroonKey(). Current.");
      return;
    }
    // THROUGH seen() AND NOT updateApplication(), which refuses it: the key is
    // DERIVED — what this service did, not what an operator may set — and
    // `updateApplication()` is the door that keeps derived attributes out of
    // an operator's hands. A sighting is the door this service writes what it
    // did through, and the registry's own save seals the value
    // (SEALED_FIELDS).
    try {
      applications.seen({ identifier: rs.identifier, kind: grants.KIND_RS,
                          protocol: grants.PROTOCOL,
                          counts: false,
                          fields: { gnapMacaroonKey: value } });
    } catch (e) {
      log.debug("Caught in GnapRs.ensureMacaroonKey(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-GNAP-0655') + 'gnap: the macaroon root ' +
               'key could not be written onto "' + rs.identifier + '": ' +
               e.message);
    }
    if (grants.field(applications.get(rs.identifier),
                     'macaroonKey') !== value) {
      log.warn(errorCodes.tag('STS-GNAP-0655') + 'gnap: the macaroon root ' +
               'key was not recorded on "' +
               rs.identifier + '"; a resource server verifying macaroons ' +
                               'itself will not find it.');
    }
    if (held) {
      log.info('gnap: the macaroon root key on "' + rs.identifier + '" was ' +
               'replaced by the current derivation, after a rotation of ' +
               'the realm secret.');
    }
    log.debug("Leaving GnapRs.ensureMacaroonKey(). sealed=" +
              keystore.persists());
  }

  // -------------------------------------------------------------------------
  // A PRESENTED TOKEN (RFC 9635 section 7.2), judged as an RS judges it.
  //
  // TWO HALVES, AND THE SPLIT IS FOR A CALLER RATHER THAN FOR TIDINESS.
  // `presentation()` is everything this authorization server can decide out of
  // its OWN RECORD of the token — that it issued it, that it is live, that it
  // was presented under the right scheme, and that the request carries a
  // proof by the key it is bound to — and it is SYNCHRONOUS. `authenticate()`
  // adds the format's own verification, which is what a resource server that
  // is not this process would be doing, and is async because a zcap signature
  // check is.
  //
  // `ssf/ssf_auth.ts` takes the first half only. Its gate is synchronous
  // across twelve endpoints, and for a token this process minted and still
  // holds the record of, the record IS the answer: the format check re-derives
  // facts the store already holds.
  // -------------------------------------------------------------------------
  /**
   * Judges a presented GNAP token against this AS's own record of it — issued
   * here, live, presented under the right scheme, with a proof by the key it is
   * bound to. Synchronous.
   *
   * `ssf/ssf_auth.ts` takes this half only; `authenticate()` adds the format's
   * own verification.
   *
   * @param req - the request presenting the token
   * @returns `{ ok: true, record, value, ... }`, or a refusal
   */
  presentation(req: any): any {
    const { log, store, keys, grants, proof, monitor,
            errorCodes } = this.deps;
    log.debug("Entering GnapRs.presentation().");
    const header = String(req.headers.authorization || '');
    const gnapMatch = header.match(/^GNAP\s+(\S+)\s*$/);
    const bearerMatch = header.match(/^Bearer\s+(\S+)\s*$/i);
    if (!gnapMatch && !bearerMatch) {
      log.debug("Leaving GnapRs.presentation(). No token.");
      return this.refusal('STS-GNAP-0540', 'no GNAP access token was ' +
                          'presented.',
                          'invalid_token', HttpStatus.UNAUTHORIZED);
    }
    const value = (gnapMatch || bearerMatch)[1];
    const record: any = store.tokenByValue(value);
    const problem = this.liveProblem(record);
    if (problem) {
      log.debug("Leaving GnapRs.presentation(). " + problem);
      return this.refusal('STS-GNAP-0541',
                          'the access token is ' + (problem === 'unknown'
        ? 'not one this authorization server issued' : problem) + '.',
                          'invalid_token', HttpStatus.UNAUTHORIZED);
    }
    // #432: the check at use, synchronous like the rest of this half
    // (`ssf/ssf_auth.ts` calls it that way).
    const ended = this.deps.revocation.tokenProblem(record);
    if (ended && ended.unread) {
      log.debug("Leaving GnapRs.presentation(). The owner is unread.");
      return this.refusal('STS-GNAP-0914', ended.why, 'request_denied',
                          HttpStatus.SERVICE_UNAVAILABLE);
    }
    if (ended) {
      log.debug("Leaving GnapRs.presentation(). " + ended.why);
      return this.refusal(ended.code === 'STS-GNAP-0730' ? 'STS-GNAP-0734'
                                                         : 'STS-GNAP-0735',
                          'the access token is no longer active: ' +
                          ended.why + '.', 'invalid_token',
                            HttpStatus.UNAUTHORIZED);
    }
    const bearer = (record.flags || []).indexOf('bearer') >= 0;
    // Section 7.2: a bearer token "MUST be sent using the Authorization
    // request header field method defined in [RFC6750]", and a bound token
    // with the GNAP scheme and a proof. Either the other way round is a
    // presentation error.
    if (bearer && !bearerMatch) {
      log.debug("Leaving GnapRs.presentation(). Bearer token under the GNAP " +
                "scheme.");
      return this.refusal('STS-GNAP-0542', 'a bearer GNAP token is presented ' +
                          'with the Bearer scheme (RFC 9635 section ' +
                          '7.2).', 'invalid_request', HttpStatus.UNAUTHORIZED);
    }
    if (!bearer && !gnapMatch) {
      log.debug("Leaving GnapRs.presentation(). Bound token under the " +
                "Bearer scheme.");
      return this.refusal('STS-GNAP-0543', 'this access token is bound to a ' +
                          'key and is presented with the GNAP scheme and ' +
                          'proof of that key ' +
                          '(RFC 9635 section 7.2).', 'invalid_request',
                            HttpStatus.UNAUTHORIZED);
    }
    let presentedKey = null;
    let method = 'bearer';
    let replayKeys = [];
    if (!bearer) {
      const descriptor: any = keys.describe(record.key,
                                            { resolveReference:
                                                grants.resolveKeyReference });
      const body: any = proof.readBody(req);
      if (!descriptor.ok || !body.ok) {
        log.debug("Leaving GnapRs.presentation(). Key or body unusable.");
        return this.refusal('STS-GNAP-0544', 'the token\'s key or the ' +
                            'request content cannot be read.',
                            'invalid_request', HttpStatus.UNAUTHORIZED);
      }
      // THE CLIENT'S OWN MUTUAL TLS MODEL (#107), as at the grant endpoint and
      // at token management: an application held to `pki` in a realm that
      // pins is held to it where its token is used too.
      const mtlsTrust = descriptor.proof.method === 'mtls'
        ? grants.mtlsTrustOfIdentifier(record.instanceId) : null;
      const verified: any = proof.verifyRequest(req, body, descriptor,
                                                { accessToken: value,
                                                  mtlsTrust: mtlsTrust });
      if (!verified.ok) {
        monitor.record(record.instanceId, 'proof.failed',
                       { gnapError: 'invalid_token' });
        log.debug("Leaving GnapRs.presentation(). Proof refused: " +
                  verified.why);
        return this.refusal(errorCodes.codeOf(verified) || 'STS-GNAP-0545',
                            'the ' +
                            'key proof does not verify: ' +
                            verified.why, 'invalid_token',
                              HttpStatus.UNAUTHORIZED);
      }
      presentedKey = keys.confirmationOf(descriptor);
      method = descriptor.proof.method;
      replayKeys = verified.replayKeys || [];
    }
    log.debug("Leaving GnapRs.presentation(). " + record.format + " via " +
              method);
    // `replayKeys` are what the replay cache remembered for this proof, for an
    // asynchronous caller to spend across the cluster (#46) — see
    // authenticate().
    return { ok: true, record: record, value: value,
             presentedKey: presentedKey,
             method: method, replayKeys: replayKeys };
  }

  // `options`: `{ audience, requiredAccess, base }`. Answers `{ ok, record,
  // model, method }` or a refusal carrying the WWW-Authenticate reason.
  /**
   * Judges a presented GNAP token completely: `presentation()`, then the token
   * verified in its own format against the audience and the access the request
   * needs.
   *
   * @param req - the request presenting the token
   * @param options - `{ audience, requiredAccess, base }`
   * @returns `{ ok, record, model, method }`, or a refusal carrying the
   *   WWW-Authenticate reason
   */
  async authenticate(req: any, options?: AuthenticateOptions): Promise<any> {
    const { log, proof, monitor, errorCodes, tokens, nowSec } = this.deps;
    log.debug("Entering GnapRs.authenticate().");
    const opts = options || {};
    const presented = this.presentation(req);
    if (!presented.ok) {
      log.debug("Leaving GnapRs.authenticate(). The presentation was " +
                "refused.");
      return presented;
    }
    // THE PROOF, SPENT ACROSS THE CLUSTER (2026-09-14, #46). `presentation()`
    // stays synchronous because ssf/ssf_auth.ts calls it synchronously, so the
    // cluster half of its replay check is made here, at the first asynchronous
    // caller, before the token is honoured — gnap_proof.ts's spendProof()
    // argues it.
    const once: any = await proof.spendProof(presented);
    if (!once.ok) {
      monitor.record(presented.record.instanceId, 'proof.failed',
                     { gnapError: 'invalid_token' });
      log.debug("Leaving GnapRs.authenticate(). The proof was refused at " +
                "its spend.");
      return this.refusal(errorCodes.codeOf(once) || 'STS-GNAP-0716',
                          'the key ' +
                          'proof does not verify: ' + once.why,
                          'invalid_token', HttpStatus.UNAUTHORIZED);
    }
    const record = presented.record;
    const value = presented.value;
    const presentedKey = presented.presentedKey;
    const method = presented.method;
    // The format's own verification, in the format's own terms.
    const checked: any = await tokens.verify(record.format, value, {
      now: nowSec(), audience: opts.audience || null,
      presentedKey: presentedKey,
      requiredAccess: opts.requiredAccess || null, base: opts.base,
      rsIdentity: record.rsIdentifiers && record.rsIdentifiers.length === 1 ?
                  record.rsIdentifiers[0] : ''
    });
    if (!checked.ok) {
      log.debug("Leaving GnapRs.authenticate(). Format verification " +
                "refused: " + checked.why);
      // ONLY A RIGHTS SHORTFALL IS 403 insufficient_scope; every other format
      // refusal is the token itself and 401 invalid_token. Decided on the CODE
      // gnap_access.checkAccess() raises, not on the sentence — nearly every
      // refusal sentence begins "the access token …".
      const shortfall = errorCodes.codeOf(checked) === 'STS-GNAP-0308';
      log.debug("Leaving GnapRs.authenticate().");
      return this.refusal(errorCodes.codeOf(checked) || 'STS-GNAP-0546',
                          checked.why,
                          shortfall ? 'insufficient_scope' : 'invalid_token',
                          shortfall ? HttpStatus.FORBIDDEN :
                            HttpStatus.UNAUTHORIZED);
    }
    log.debug("Leaving GnapRs.authenticate(). " + record.format + " via " +
              method);
    return { ok: true, record: record, model: checked.model, method: method,
             format: record.format };
  }

  // What the composition root passes (#50, R2): the real modules, as the
  // module built its own instance from before.
  /**
   * Returns the real modules the instance was built from before the composition
   * root (#50, R2) passed them.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): GnapRsDeps {
    helpers.log.debug("Entering GnapRs.defaultDeps().");
    helpers.log.debug("Leaving GnapRs.defaultDeps().");
    return {
      config: config,
      log: helpers.log,
      nowSec: helpers.nowSec,
      errorCodes: errorCodes,
      audit: audit,
      applications: applications,
      keystore: keystore,
      store: store,
      keys: keys,
      proof: proof,
      request: request,
      tokens: tokens,
      monitor: monitor,
      grants: grants,
      accessRights: accessRights,
      revocation: revocation,
      rights: gnapRights,
      ownership: ownership
    };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` (see `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<GnapRs>(
  'gnap/gnap_rs',
  () => new GnapRs(GnapRs.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The resource server's side of GNAP (RFC 9767): introspection, resource
 * registration, and judging a presented token.
 *
 * Route-free; its callers are `gnap.ts` and the Shared Signals endpoints.
 *
 * @namespace
 */
export = {
  GnapRs: GnapRs,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: GnapRs): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  introspect: slot.forward('introspect'),
  register: slot.forward('register'),
  authenticate: slot.forward('authenticate'),
  presentation: slot.forward('presentation'),
  liveProblem: slot.forward('liveProblem'),
  ensureMacaroonKeyOf: slot.forward('ensureMacaroonKeyOf')
};
