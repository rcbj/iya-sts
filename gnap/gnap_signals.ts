// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_signals.ts
//
// ---------------------------------------------------------------------------
// GNAP AND THE SHARED SIGNALS FRAMEWORK: CAEP FOR GRANTS, AND A STREAM THAT
// HEARS ONLY ABOUT ITS OWN USERS.
//
// The user asked (2026-09-12) for three things and explicitly not a fourth:
//
//   1. **GNAP sessions emit CAEP.** A resource owner signs in through the one
//      authentication service, so `session-established` and `session-revoked`
//      already follow; `gnap_interact.ts` makes the `notePresented()` call when
//      an interaction honours an existing session. Nothing in this file.
//   2. **GNAP web applications are receivers whose streams are SCOPED.** A
//      stream owned by a GNAP client application carries events only about
//      people who approved a grant to that application. `ssf/ssf_streams.ts`
//      offers one hook, `setSubjectScope()`, consulted by
//      `streamCoversSubject()` — the single function every CAEP, RISC and
//      by-hand delivery already asks — and this file fills it.
//   3. **Grant and token revocation emit CAEP.** This REVERSES a documented
//      rule — docs/v1.3.x/caep-events.md said revoking a token emits nothing —
//      for GNAP only, and the reason it is not a contradiction is the shape of
//      a GNAP grant: it is a DELEGATED SESSION between a client instance and a
//      resource owner (RFC 9767 section 2.1.13 calls it the grant's current
//      state), with a lifetime, a continuation and a revocation of its own. So
//      a grant revoked is a `session-revoked` whose session is the GRANT, a
//      token revoked is a `session-revoked` whose session is that token, and a
//      grant modified onto different rights is a `token-claims-change` carrying
//      the new `access`.
//   4. ~~NOT: signals revoking grants.~~ REVERSED 2026-10-03 (#432, rcbj's
//      decision 1): a federation partner's verified CAEP or RISC event about
//      a person may end their grants, as the `signal-response` policy's
//      `signal-revoke-grants` permits and `ssf.signalsRevokeGrants` allows.
//      Not here — this file still listens to nothing: the receiver is
//      `ssf/ssf_transmitters.ts`, and what ends a grant is
//      `gnap_revocation.ts` (`gnap/CLAUDE.md`, *Shared Signals*).
//   5. **A REGISTERED RESOURCE SERVER OWNS A STREAM TOO (#432, 2026-10-03)**,
//      through the same `gnap` scheme, and hears `session-revoked` for
//      `gnap-token:<jti>` and `gnap-grant:<id>` — but only about tokens
//      AUDIENCED TO IT (RFC 9767 section 6.3's resource server that checks a
//      token on its own, given a push instead of a poll of introspection).
//      See `rsCovers()`. Because such a server must hear about a token that
//      has no resource owner as well — a client acting for itself — an event
//      about a GNAP session with nobody behind it is now SENT, its complex
//      subject carrying the session alone; a person's stream (#336) and a web
//      application's (above) name a user, so neither takes it.
//
// **THE SUBJECT IS A COMPLEX ONE, `user` + `session`**, with the session id
// prefixed `gnap-grant:` or `gnap-token:` — the same shape `caep.subjectFor()`
// builds for a sign-on session, so a receiver that already matches
// `session-revoked` by user needs nothing new, and the prefix means a GNAP
// grant id can never be mistaken for a sign-on session id of the same bytes.
//
// **SSF IS REQUIRED LAZILY**, inside the functions that deliver. `ssf/ssf.ts`
// registers every `/ssf` route (rule 1), and this file is required by the
// grant engine, which an in-process test loads with no router at all. Here, at
// call time in a running service, the require is a cache hit.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `GnapSignals` takes the logger, the two subject readers, the
// error-code table, the settings, the approver store and a LOADER for each
// module it requires lazily (so each require stays lazy) through its
// constructor. The approver store is still declared at module scope, as
// `realms.map()`, because a store becomes per realm at its declaration. The
// module still exports its old names as FACADES forwarding to the instance the
// composition root builds (#50, R2), for the unconverted modules that require
// it. A process that loads this module without the root builds a default
// instance when the module loads.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import config = require('../common/config');
import mode = require('../common/mode');

// The parts of a `realms.map()` store this module uses.
interface ApproverStore {
  has(key: string): boolean;
  get(key: string): string[] | undefined;
  set(key: string, list: string[]): unknown;
  forEach(fn: (list: string[], key: string) => void): void;
}

interface GnapSignalsDeps {
  log: {
    debug(message: string): void;
    error(message: string): void;
  };
  userFor(username: string): { sub: string };
  nameForSubject(sub: string): string | null | undefined;
  // The address development invents for a person, whose entry has none.
  inventedMailOf(username: string): string;
  errorCodes: { tag(code: string): string };
  config: { value(key: string): unknown };
  approvers: ApproverStore;
  // Lazy requires, each a loader called at the moment it is needed.
  loadConsent(): any;
  loadSsfHttp(): any;
  loadSsf(): any;
  loadApplications(): any;
  loadSsfStreams(): any;
  // The token and grant records an RS stream's scope reads (#432).
  loadStore(): any;
  // The subject library, for the application a subject names (#2028).
  loadSsfSubjects(): any;
  // Whose an address is: the realm's directory, and the RISC register for an
  // address that was theirs.
  loadDirectory(): any;
  loadRisc(): any;
}

// WHO APPROVED WHICH APPLICATION, for the scope. The durable record is the
// consent register (gnap_grants.ts's header); this is its index for the one
// case the register cannot answer — `gnap.rememberApprovals` off, where no
// consent is written and a person who approved a grant must still be a person
// the application's stream may hear about. Persisted like every GNAP store.
const approvers = realms.map({ persist: 'gnap.approvers' });

/**
 * GNAP and the Shared Signals Framework: CAEP for grant and token revocation
 * and modification, and a stream owned by a GNAP web application that hears
 * only about the people who approved it.
 */
class GnapSignals {
  /**
   * Builds the signals from the modules they read.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: GnapSignalsDeps) {
    deps.log.debug("Entering GnapSignals.constructor().");
    deps.log.debug("Leaving GnapSignals.constructor().");
  }

  /**
   * Records that a person approved a grant to an application, for the stream
   * scope. A failure is logged, never thrown.
   *
   * @param identifier - the application's identifier
   * @param username - the person who approved
   */
  noteApprover(identifier: unknown, username: unknown): void {
    const { log, errorCodes, approvers } = this.deps;
    log.debug("Entering GnapSignals.noteApprover().");
    try {
      const key = String(identifier);
      const list = approvers.has(key) ? approvers.get(key).slice() : [];
      const name = String(username || '').toLowerCase();
      if (name && list.indexOf(name) < 0) {
        list.push(name);
        approvers.set(key, list.slice(-5000));
      }
    } catch (e) {
      log.debug("Caught in GnapSignals.noteApprover(): " +
                ((e && e.message) || e));
      // Bookkeeping on the path of an approval; never allowed to fail one.
      log.error(errorCodes.tag('STS-GNAP-0700') + 'gnap: an approver could ' +
                'not be recorded: ' + e.message);
    }
    log.debug("Leaving GnapSignals.noteApprover().");
  }

  // A DELETED PERSON APPROVED NOTHING (2026-11-16, rcbj's rule on #1612).
  // The lists hold NAMES, so a person made again under one counted as having
  // approved every application the deleted one had, and that application's
  // stream heard about them. The directory's one person delete
  // (`removePersonEntry()`) calls this. One list per APPLICATION that ever
  // had an approver — configuration, not people — each capped at 5,000 by
  // noteApprover(), so the cost does not grow with the directory. A
  // re-homing keeps them.
  /**
   * Takes a deleted person off every application's approvers.
   *
   * @param username - the deleted person's name
   * @returns how many lists named them
   */
  forgetApprover(username: unknown): number {
    const { log, approvers } = this.deps;
    log.debug("Entering GnapSignals.forgetApprover().");
    const name = String(username || '').toLowerCase();
    const named: string[] = [];
    if (name) {
      approvers.forEach(function (list: string[], key: string): void {
        if (Array.isArray(list) && list.indexOf(name) >= 0) {
          named.push(key);
        }
      });
    }
    named.forEach(function (key: string): void {
      approvers.set(key, (approvers.get(key) || []).filter(
        function (one: string): boolean {
          return one !== name;
        }));
    });
    log.debug("Leaving GnapSignals.forgetApprover(). " + named.length);
    return named.length;
  }

  /**
   * Says whether a person approved a grant to an application: from the
   * approvers noted in this process, or from a `gnap:` row in the consent
   * register.
   *
   * @param identifier - the application's identifier
   * @param username - the person
   * @returns true when they did
   */
  approvedBy(identifier: unknown, username: unknown): boolean {
    const { log, approvers, loadConsent } = this.deps;
    log.debug("Entering GnapSignals.approvedBy().");
    const name = String(username || '').toLowerCase();
    if (!name) {
      log.debug("Leaving GnapSignals.approvedBy().");
      return false;
    }
    const list = approvers.get(String(identifier)) || [];
    if (list.indexOf(name) >= 0) {
      log.debug("Leaving GnapSignals.approvedBy().");
      return true;
    }
    try {
      log.debug("Leaving GnapSignals.approvedBy().");
      return loadConsent().consentsOf(name).some(function (row) {
        return row.client === String(identifier) &&
               String(row.scope).indexOf('gnap:') === 0;
      });
    } catch (e) {
      log.debug("Caught in GnapSignals.approvedBy(): " +
                ((e && e.message) || e));
      // No consent register reachable; the index above is the whole answer.
      log.debug("approvedBy(): the consent register could not be read: " +
                e.message);
      log.debug("Leaving GnapSignals.approvedBy().");
      return false;
    }
  }

  private subjectFor(req: unknown, username: string, sessionId: string) {
    const { log, userFor, loadSsfHttp } = this.deps;
    log.debug("Entering GnapSignals.subjectFor().");
    if (!username) {
      // A GNAP session nobody approved (a client instance acting for itself,
      // #432): the session alone, which is all there is to name.
      log.debug("Leaving GnapSignals.subjectFor(). The session alone.");
      return { format: 'complex',
               session: { format: 'opaque', id: sessionId } };
    }
    const transport = loadSsfHttp();
    log.debug("Leaving GnapSignals.subjectFor().");
    // SSF 1.0 final's complex subject, `"format": "complex"` included.
    return {
      format: 'complex',
      user: { format: 'iss_sub',
              iss: transport.transmitterIssuer(req),
              sub: userFor(username).sub },
      session: { format: 'opaque', id: sessionId }
    };
  }

  // Deliver one CAEP event to every stream that takes it. Never rejects.
  private emit(req: unknown, type: string, username: string,
               sessionId: string, values: object,
               reason: string, entity?: string): Promise<any> {
    const { log, errorCodes, config, loadSsf } = this.deps;
    log.debug("Entering GnapSignals.emit(). type=" + type);
    if (config.value('gnap.caepEvents') === false) {
      log.debug("Leaving GnapSignals.emit(). GNAP CAEP events are off.");
      return Promise.resolve({ sent: 0 });
    }
    // An event with no resource owner went nowhere until #432; a registered
    // resource server's stream needs it (see the header, item 5). A
    // token-claims-change still needs a person: it is about what THEY
    // granted, and a resource server learns new access from the token.
    if (!username && type !== 'session-revoked') {
      log.debug("Leaving GnapSignals.emit(). No resource owner.");
      return Promise.resolve({ sent: 0 });
    }
    let ssf;
    try {
      ssf = loadSsf();
    } catch (e) {
      log.debug("Caught in GnapSignals.emit(): " + ((e && e.message) || e));
      // No SSF family in this process (an in-process test): nothing to
      // deliver to.
      log.debug("Leaving GnapSignals.emit(). SSF is not loaded: " +
                e.message);
      return Promise.resolve({ sent: 0 });
    }
    if (typeof ssf.emitProtocolEvent !== 'function') {
      log.debug("Leaving GnapSignals.emit(). This SSF build has no protocol " +
                "emission.");
      return Promise.resolve({ sent: 0 });
    }
    log.debug("Leaving GnapSignals.emit(). Delivering.");
    return Promise.resolve(ssf.emitProtocolEvent({
      req: req, protocol: 'GNAP', type: type,
      subject: this.subjectFor(req, username, sessionId),
      // CAEP section 2's initiating entity: what the caller states (#432 —
      // an administrator, a sign-out, a policy), `system` where it says
      // nothing, which is every end the protocol itself makes.
      values: values || {}, initiatingEntity: entity || 'system',
      reasonAdmin: reason, reasonUser: reason
    })).catch(function (e) {
      log.debug("Caught in GnapSignals.emit(): " + ((e && e.message) || e));
      log.error(errorCodes.tag('STS-GNAP-0701') + 'gnap: a CAEP ' + type +
                ' ' + 'could not be delivered: ' +
                e.message);
      return { sent: 0, why: e.message };
    });
  }

  /**
   * Emits CAEP `session-revoked` for a revoked grant, about its resource owner.
   *
   * @param req - the request that revoked it
   * @param grant - the grant
   * @param reason - why it was revoked
   * @param entity - CAEP's initiating entity; `system` when not given
   * @returns the delivery's promise
   */
  grantRevoked(req: unknown, grant: any, reason?: string,
               entity?: string): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering GnapSignals.grantRevoked().");
    log.debug("Leaving GnapSignals.grantRevoked().");
    return this.emit(req, 'session-revoked', grant.ro && grant.ro.username,
                     'gnap-grant:' + grant.id, {},
                     reason || 'A GNAP grant was revoked.', entity);
  }

  /**
   * Emits CAEP `session-revoked` for an access token its client instance
   * revoked.
   *
   * @param req - the request that revoked it
   * @param record - the token's record
   * @param grant - the grant it was issued under, for its resource owner
   * @returns the delivery's promise
   */
  tokenRevoked(req: unknown, record: any, grant?: any): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering GnapSignals.tokenRevoked().");
    const username = record.username ||
      (grant && grant.ro && grant.ro.username);
    log.debug("Leaving GnapSignals.tokenRevoked().");
    return this.emit(req, 'session-revoked', username,
                     'gnap-token:' + record.jti, {},
                     'A GNAP access token was revoked by its client ' +
                     'instance.');
  }

  /**
   * Emits CAEP `token-claims-change` for a grant modified onto different
   * access.
   *
   * @param req - the request that modified it
   * @param grant - the grant
   * @param access - the grant's new access
   * @returns the delivery's promise
   */
  grantModified(req: unknown, grant: any, access: unknown): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering GnapSignals.grantModified().");
    log.debug("Leaving GnapSignals.grantModified().");
    return this.emit(req, 'token-claims-change',
                     grant.ro && grant.ro.username,
                     'gnap-grant:' + grant.id,
                     { claims: { access: access } }, 'A GNAP grant was ' +
                                                     'modified onto ' +
                                                     'different access.');
  }

  // -------------------------------------------------------------------------
  // THE SCOPE. `(record, subject) -> true | false | undefined`: undefined
  // means "not a GNAP-owned stream; this file has no opinion", which is every
  // stream that existed before this feature.
  // -------------------------------------------------------------------------
  /**
   * Returns the username a Shared Signals subject names, or null.
   *
   * @param subjectValue - the subject identifier
   * @returns the username, or null
   */
  usernameOf(subjectValue: any): string | null {
    const { log, nameForSubject } = this.deps;
    log.debug("Entering GnapSignals.usernameOf().");
    if (!subjectValue || typeof subjectValue !== 'object') {
      log.debug("Leaving GnapSignals.usernameOf().");
      return null;
    }
    const one = subjectValue.format === 'complex' ? subjectValue.user
                                                  : subjectValue;
    if (!one) {
      log.debug("Leaving GnapSignals.usernameOf().");
      return null;
    }
    const sub = String(one.sub || one.uri || '');
    // Either subject form this service issued — see
    // `helpers.nameForSubject()`.
    const named = nameForSubject(sub);
    if (named) {
      log.debug("Leaving GnapSignals.usernameOf().");
      return named;
    }
    if (one.email) {
      log.debug("Leaving GnapSignals.usernameOf().");
      return this.holderOf(String(one.email));
    }
    if (one.format === 'account' && one.uri) {
      const match = String(one.uri).match(/^acct:([^@]+@.+)$/i);
      log.debug("Leaving GnapSignals.usernameOf().");
      return match ? this.holderOf(match[1]) : null;
    }
    log.debug("Leaving GnapSignals.usernameOf().");
    return null;
  }

  // WHOSE AN ADDRESS IS, the whole of it (2026-12-22). Until then the part
  // before the `@` was taken for a username, so an event about
  // bob@elsewhere.example went to the streams of every application this
  // realm's own `bob` had approved. The directory answers first, for the
  // person whose address it is now; then development's invented address, which
  // no entry holds; then the RISC register, which remembers an address that
  // was theirs. An address none of them knows names nobody here.
  private holderOf(address: string): string | null {
    const { log, inventedMailOf, loadDirectory, loadRisc } = this.deps;
    log.debug("Entering GnapSignals.holderOf().");
    const named = helpers.subjectForName(address);
    if (named) {
      // Somebody here is called that (#3215).
      log.debug("Leaving GnapSignals.holderOf(). By the whole name.");
      return helpers.nameForSubject(named) || address;
    }
    try {
      const directory = loadDirectory();
      const held = typeof directory.personByMail === 'function'
        ? String(directory.personByMail(address) || '') : '';
      if (held) {
        log.debug("Leaving GnapSignals.holderOf(). By the directory.");
        return held;
      }
    } catch (e) {
      log.debug("Caught in GnapSignals.holderOf(): " +
                ((e && e.message) || e));
      // No directory here: the two below still answer.
    }
    const local = address.slice(0, address.lastIndexOf('@'));
    if (local && mode.inventsClaimValues() &&
        String(inventedMailOf(local) || '').toLowerCase() ===
          address.trim().toLowerCase()) {
      log.debug("Leaving GnapSignals.holderOf(). The invented address.");
      return local;
    }
    try {
      const id = String(loadRisc().accountIdOf({ format: 'email',
                                                 email: address }) || '');
      log.debug("Leaving GnapSignals.holderOf(). " +
                (id ? 'By the RISC register.' : 'Nobody.'));
      return id || null;
    } catch (e) {
      log.debug("Caught in GnapSignals.holderOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving GnapSignals.holderOf(). No register.");
      return null;
    }
  }

  /**
   * Whether a subject names exactly this application (its `application`
   * member, format `opaque`) and no person.
   *
   * @param subjectValue - the subject identifier
   * @param identifier - the stream owner's application identifier
   * @returns true only for a subject about that application alone
   */
  namesOnlyItself(subjectValue: any, identifier: string): boolean {
    const { log, loadSsfSubjects } = this.deps;
    log.debug("Entering GnapSignals.namesOnlyItself().");
    if (!identifier || !subjectValue || typeof subjectValue !== 'object' ||
        subjectValue.user) {
      log.debug("Leaving GnapSignals.namesOnlyItself(). No.");
      return false;
    }
    let named = '';
    try {
      named = String(loadSsfSubjects().applicationIdOf(subjectValue) || '');
    } catch (e) {
      log.debug("Caught in GnapSignals.namesOnlyItself(): " +
                ((e && e.message) || e));
      // No subject library: not proven to be about the application.
      named = '';
    }
    log.debug("Leaving GnapSignals.namesOnlyItself(). " +
              String(named === identifier));
    return named === identifier;
  }

  /**
   * The subject scope filled into `ssf/ssf_streams.ts`: whether a stream owned
   * by a GNAP web application covers a subject.
   *
   * @param record - the stream's record
   * @param subjectValue - the subject identifier
   * @returns true or false for a GNAP-owned stream, undefined for any other (no
   *   opinion)
   */
  scope(record: any, subjectValue: any): boolean | undefined {
    const { log, config, loadApplications } = this.deps;
    log.debug("Entering GnapSignals.scope().");
    if (config.value('gnap.scopedSignals') === false || !record ||
        !record.createdBy || !subjectValue) {
      log.debug("Leaving GnapSignals.scope().");
      return undefined;
    }
    let app = null;
    try {
      app = loadApplications().get(String(record.createdBy));
    } catch (e) {
      log.debug("Caught in GnapSignals.scope(): " + ((e && e.message) || e));
      log.debug("Leaving GnapSignals.scope().");
      // No registry: no opinion.
      return undefined;
    }
    const kinds = (app && app.kinds) || [];
    const isClient = kinds.indexOf('gnap-client') >= 0;
    const isRs = kinds.indexOf('gnap-resource-server') >= 0;
    if (!app || (!isClient && !isRs)) {
      log.debug("Leaving GnapSignals.scope().");
      return undefined;
    }
    const fields = app.fields || {};
    if (String(fields.gnapScopedSignals || '').toUpperCase() === 'FALSE') {
      log.debug("Leaving GnapSignals.scope().");
      return undefined;
    }
    // AN EVENT ABOUT THE STREAM'S OWN APPLICATION, AND NOBODY ELSE (#2028):
    // `pep-policies-changed` names the application its embedded PEP is
    // bound to, with no `user` member, and is sent only to the streams that
    // application owns. Both rules below are about PEOPLE (who approved,
    // whose tokens), so neither can say yes to it, and the event was refused
    // on every GNAP-owned stream: a local PEP embedded in a GNAP client
    // never heard of a policy change. A subject naming this very entry and
    // no person widens nothing — it tells the application about itself.
    if (this.namesOnlyItself(subjectValue, String(app.identifier || ''))) {
      log.debug("Leaving GnapSignals.scope(). About the application itself.");
      return true;
    }
    // A WEB APPLICATION is the population the user named: a client that
    // finishes an interaction in a browser or by push has a finish URI on its
    // entry.
    const isWebApp = isClient && !!fields.gnapFinishUri &&
      !(Array.isArray(fields.gnapFinishUri) && !fields.gnapFinishUri.length);
    // AN ENTRY THAT IS BOTH takes what EITHER rule covers: what its users
    // approved, and the tokens audienced to it. Each rule only ever takes
    // events away from an unscoped stream, so their union is still narrower
    // than no scope, and neither widens the other's population.
    const verdicts: boolean[] = [];
    if (isWebApp) {
      const username = this.usernameOf(subjectValue);
      verdicts.push(username ? this.approvedBy(app.identifier, username)
                             : false);
    }
    if (isRs) {
      verdicts.push(this.rsCovers(app, subjectValue));
    }
    log.debug("Leaving GnapSignals.scope(). " + verdicts.join(','));
    return verdicts.length ? verdicts.some(Boolean) : undefined;
  }

  // ---------------------------------------------------------------------------
  // A RESOURCE SERVER'S STREAM (#432): an event whose session is a GNAP token
  // AUDIENCED TO THIS RESOURCE SERVER, or a GNAP grant one of whose tokens
  // was — and nothing else. Audienced means what `gnap_grants.ts` recorded
  // when it minted the token: the resource server's identifier among the
  // token's `rsIdentifiers` (the servers its access resolved to), or its
  // identifier or one of its `gnapResourceServerUri`s in the token's `aud`.
  // A person's other sessions, RISC about accounts, and every GNAP token for
  // another server are refused: a resource server is told about the tokens
  // it may be shown, which is what RFC 9767 section 6.3's self-checking
  // server needs and no more (SSF 1.0 section 10.1: "only authorized
  // parties").
  // ---------------------------------------------------------------------------
  /**
   * Says whether an event's subject is a GNAP token or grant audienced to a
   * resource server.
   *
   * @param app - the resource server's application entry
   * @param subjectValue - the event's subject
   * @returns true when the session is a token or grant audienced to it
   */
  rsCovers(app: any, subjectValue: any): boolean {
    const { log, loadStore } = this.deps;
    log.debug("Entering GnapSignals.rsCovers().");
    const session = subjectValue && subjectValue.format === 'complex'
      ? subjectValue.session : null;
    const id = String((session && session.id) || '');
    const match = /^gnap-(token|grant):(.+)$/.exec(id);
    if (!match) {
      log.debug("Leaving GnapSignals.rsCovers(). Not a GNAP session.");
      return false;
    }
    let store = null;
    try {
      store = loadStore();
    } catch (e) {
      log.debug("Caught in GnapSignals.rsCovers(): " +
                ((e && e.message) || e));
      // No GNAP store here: nothing can be shown to be audienced to it.
      log.debug("Leaving GnapSignals.rsCovers(). No store.");
      return false;
    }
    const names = [String(app.identifier)].concat(
      [].concat((app.fields || {}).gnapResourceServerUri || [])
        .map(function (one: unknown): string {
          return String(one);
        }));
    const audiencedTo = function (record: any): boolean {
      if (!record) {
        return false;
      }
      const servers = [].concat(record.rsIdentifiers || []);
      const aud = [].concat(record.aud || []);
      return servers.indexOf(String(app.identifier)) >= 0 ||
        aud.some(function (one: unknown): boolean {
          return names.indexOf(String(one)) >= 0;
        });
    };
    let covered = false;
    if (match[1] === 'token') {
      covered = audiencedTo(store.tokenByJti(match[2]));
    } else {
      const grant = store.getGrant(match[2]);
      covered = !!grant && [].concat(grant.tokens || [])
        .some(function (jti: unknown): boolean {
          return audiencedTo(store.tokenByJti(String(jti)));
        });
    }
    log.debug("Leaving GnapSignals.rsCovers(). " + covered);
    return covered;
  }

  /**
   * Installs `scope()` as the `gnap` subject scope on the Shared Signals
   * streams.
   *
   * @returns true when installed, false when SSF is not loadable here
   */
  install(): boolean {
    const { log, loadSsfStreams } = this.deps;
    log.debug("Entering GnapSignals.install().");
    try {
      const streams = loadSsfStreams();
      if (typeof streams.setSubjectScope === 'function') {
        // Bound, because ssf_streams calls the scope as a plain function.
        streams.setSubjectScope('gnap', this.scope.bind(this));
        log.debug("Leaving GnapSignals.install().");
        return true;
      }
    } catch (e) {
      log.debug("Caught in GnapSignals.install(): " +
                ((e && e.message) || e));
      // SSF absent in this process; the scope is simply not installed.
      log.debug("install(): ssf_streams is not loadable: " + e.message);
    }
    log.debug("Leaving GnapSignals.install().");
    return false;
  }

  // What the composition root passes (#50, R2): the real modules, as the
  // module built its own instance from before. The loaders keep every require
  // as lazy as it was.
  /**
   * Returns the real modules and lazy loaders the instance was built from
   * before the composition root (#50, R2) passed them.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): GnapSignalsDeps {
    helpers.log.debug("Entering GnapSignals.defaultDeps().");
    helpers.log.debug("Leaving GnapSignals.defaultDeps().");
    return {
      log: helpers.log,
      userFor: helpers.userFor,
      nameForSubject: helpers.nameForSubject,
      inventedMailOf: realms.inventedMailOf,
      errorCodes: errorCodes,
      config: config,
      approvers: approvers,
      loadConsent: function () {
        return require('../common/consent');
      },
      loadSsfHttp: function () {
        return require('../ssf/ssf_http');
      },
      loadSsf: function () {
        return require('../ssf/ssf');
      },
      loadApplications: function () {
        return require('../common/applications');
      },
      loadSsfStreams: function () {
        return require('../ssf/ssf_streams');
      },
      loadStore: function () {
        return require('./gnap_store');
      },
      loadSsfSubjects: function () {
        return require('../ssf/ssf_subjects');
      },
      loadDirectory: function () {
        return require('../ldap/ldap_server');
      },
      loadRisc: function () {
        return require('../ssf/risc');
      }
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
const slot = new InstanceSlot<GnapSignals>(
  'gnap/gnap_signals',
  () => new GnapSignals(GnapSignals.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * GNAP and the Shared Signals Framework: CAEP for grants and tokens, and
 * streams scoped to the people who approved an application.
 *
 * @namespace
 */
export = {
  GnapSignals: GnapSignals,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: GnapSignals): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  noteApprover: slot.forward('noteApprover'),
  approvedBy: slot.forward('approvedBy'),
  forgetApprover: slot.forward('forgetApprover'),
  grantRevoked: slot.forward('grantRevoked'),
  tokenRevoked: slot.forward('tokenRevoked'),
  grantModified: slot.forward('grantModified'),
  scope: slot.forward('scope'),
  rsCovers: slot.forward('rsCovers'),
  usernameOf: slot.forward('usernameOf'),
  install: slot.forward('install')
};
