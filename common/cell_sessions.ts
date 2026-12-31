// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cell_sessions.ts
//
// ---------------------------------------------------------------------------
// A SESSION HELD AWAY FROM ITS PERSON'S HOME (#98 D4, D6, D9, 2026-09-28).
//
// A traveller authenticates at home (D9's restart), and every request of
// theirs is then relayed there — slower, and lawful under the strict default.
// Where the transfer policy PERMITS the session to be held in the cell the
// traveller is actually reaching (`cell_transfer.ts`'s `holdDecision()`,
// asked of the issuance policy), this module moves it there:
//
//   * **EXPORT, at home.** A request relayed FROM another cell, carrying a
//     session of a person homed here, is the moment: the session and a
//     PROJECTION of the person are COPIED to that cell (`adopt-session`), the
//     browser's pin is moved there on this very response, and home records
//     the export so it can reach that cell again. Home keeps its own copy —
//     the portal, which manages the person's entry, is always served at home
//     and is relayed there with the same cookie.
//   * **THE PROJECTION** is the person's entry with every credential taken
//     out (passwords, second-factor secrets, private keys, one-time tokens —
//     `credentialFree()`), and `memberOf` set to the groups home says they
//     are in. It is held in a minted store sealed under the visiting cell's
//     own key (`cells.projections`, cell tier), for as long as the session
//     may live, and put into every process's in-memory directory WITHOUT
//     becoming a directory row there (`persistence.materializeEntry()`), so
//     every protocol module reads the person as it always has. It never
//     answers "is this person homed here" (`isProjected()`), so a sign-in
//     or step-up for them still restarts at home.
//   * **A WRITE TO IT GOES HOME.** A consent recorded, a profile value a flow
//     sets: the tiered driver never writes a projected entry and hands the
//     change here, which sends the changed attributes home
//     (`projection-write`). A credential attribute in such a change is
//     refused at home.
//   * **HOME IS AUTHORITATIVE (D6).** A change to the person at home — a
//     disable, a password change, a sign-out everywhere — is pushed to every
//     cell that holds an export (`revoke-subject`, or `refresh-projection`
//     for a change that ends nothing), and the visiting cell ALSO asks home
//     (`subject-state`) before a refresh, a token exchange or whenever the
//     last answer is older than `cells.subjectCheckS`. Home unreachable is
//     fail-closed unless `cells.homeUnreachable` says otherwise.
//
// **WHAT A SESSION CARRIES ACROSS IS MINIMISED**: its identity, its
// authentication events' method, level, time and door, and none of their
// context — no address, no user agent, no fingerprint, no credential id. The
// context stays in the risk history at home, where it was recorded.
//
// A LIBRARY with no route. It registers its operations on the inter-cell
// channel, its hooks on the tiered driver, and a middleware `app.js`
// installs. Everything beyond the leaves is required lazily.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import config = require('./config');
import realms = require('./realms');
import cells = require('./cells');
import errorCodes = require('./error_codes');
import DomainMap = require('./domain_map');
import HttpStatus = require('./http_status');
import DirectorySecrets = require('../ldap/directory_secrets');

const log = bunyan.createLogger({ name: 'sts-cell-sessions' });

// A projection's origin marker, which the tiered driver reads.
const PROJECTION_ORIGIN = 'projection';
// Attribute names that are credentials, or one-time material, and never
// leave home. A pattern AND a list: the pattern catches a credential added
// later under a name nobody thought to list, which is the direction to fail.
const CREDENTIAL_PATTERN =
  /password|privatekey|secret|token|credential|backupcodes|eabkey|challenge|krb5key|otp|webauthn|pwdhistory/i;
const CREDENTIAL_ATTRIBUTES = ['userpassword', 'stswebauthncredential',
  'ststotpcredential', 'stsbackupcodes', 'stsactivationtoken',
  'stsactivationexpires', 'stspasswordresettoken', 'stspasswordresetexpires',
  'stsmailverifytoken', 'stsmailverifyexpires', 'stsassertionprivatekey',
  'stssamlassertionprivatekey', 'stsenrolledprivatekey', 'stsacmeeabkey',
  'stsscepchallenge', 'stsapppassword', 'stshotpcredential',
  'stsyubiotpcredential'];

// realm id -> uuid -> the projection held here.
const projections = realms.map({
  persist: 'cells.projections',
  reconcile: {
    // A projection another process of this cell stored: put it into this
    // process's directory too. A reconciler that throws applies nothing.
    restore: function (key: string, value: any, held: any, realmId: string) {
      log.debug("Entering the projection restore reconciler.");
      CellSessions.place(realmId, held, value);
      log.debug("Leaving the projection restore reconciler.");
      return value;
    },
    remove: function (key: string, held: any, realmId: string) {
      log.debug("Entering the projection remove reconciler.");
      if (held) {
        CellSessions.dematerialize(realmId, held);
      }
      log.debug("Leaving the projection remove reconciler.");
      return true;
    }
  }
});

// realm id -> uuid -> { cells: { <cell>: { at } }, pwdChangedTime } at home.
const exports_ = realms.map({ persist: 'cells.exports' });

// `${realm}|${uuid}` -> { at, state }: home's last answer, in this process.
const confirmed = new Map<string, { at: number; state: string }>();

// WHAT A `CellSessions` IS BUILT WITH (#50, #2503). Each is a function, so
// the default reaches its module lazily, at the call: `cell_channel.ts`
// and `ldap/ldap_server.js` are built long after this module, and requiring
// the directory here would drag its routes forward.
interface CellSessionsDeps {
  // The inter-cell channel: `call(cell, op, body)` and
  // `registerOp(name, handler)`.
  channel: () => any;
  // The directory a person homed here is read and written through:
  // `entryByUuid()`, `writePerson()`, `guardDirectoryWrite()`, and the rest
  // this module asks of `ldap/ldap_server.js`.
  directory: () => any;
}

/**
 * Sessions held away from their person's home: export, the projection,
 * writes sent home, and home's authority over both.
 */
class CellSessions {
  private deps: CellSessionsDeps;

  /**
   * Builds the module's state. Registers nothing until `install()`.
   *
   * @param deps - the channel and the directory; `defaultDeps()` where
   *   omitted
   */
  constructor(deps?: Partial<CellSessionsDeps>) {
    log.debug("Entering CellSessions.constructor().");
    this.deps = Object.assign(CellSessions.defaultDeps(), deps || {});
    log.debug("Leaving CellSessions.constructor().");
  }

  /**
   * The production dependencies: the inter-cell channel and the embedded
   * directory, each required at the call.
   *
   * @returns the dependency object
   */
  static defaultDeps(): CellSessionsDeps {
    log.debug("Entering CellSessions.defaultDeps().");
    log.debug("Leaving CellSessions.defaultDeps().");
    return {
      channel: function (): any {
        return require('./cell_channel');
      },
      directory: function (): any {
        return require('../ldap/ldap_server');
      }
    };
  }

  // -------------------------------------------------------------------------
  // THE PROJECTION.
  // -------------------------------------------------------------------------
  /**
   * An entry's attributes with every credential removed.
   *
   * @param attrs - the attributes
   * @returns a copy without credential attributes
   */
  static credentialFree(attrs: Record<string, any>): Record<string, any> {
    log.debug("Entering CellSessions.credentialFree().");
    const out: Record<string, any> = {};
    Object.keys(attrs || {}).forEach(function (name) {
      const lower = DirectorySecrets.typeOf(name);
      if (CREDENTIAL_ATTRIBUTES.indexOf(lower) >= 0 ||
          CREDENTIAL_PATTERN.test(lower)) {
        return;
      }
      out[name] = attrs[name];
    });
    log.debug("Leaving CellSessions.credentialFree().");
    return out;
  }

  private static uuidOf(attrs: Record<string, any>): string {
    log.debug("Entering CellSessions.uuidOf().");
    // Any entry's UUID is DirectoryEntry's (#1579).
    const v = DomainMap.fieldOf('DirectoryEntry', 'entryUuid', attrs || {});
    log.debug("Leaving CellSessions.uuidOf().");
    return String(v || '').toLowerCase();
  }

  private static keyOf(dn: string): string {
    log.debug("Entering CellSessions.keyOf().");
    log.debug("Leaving CellSessions.keyOf().");
    return String(dn || '').trim().split(',').map(function (p) {
      return p.trim().toLowerCase();
    }).join(',');
  }

  /**
   * Puts a projection into this process's directory.
   *
   * @param realmId - the realm
   * @param projection - `{ dn, attributes, home }`
   */
  static materialize(realmId: string, projection: any): void {
    log.debug("Entering CellSessions.materialize().");
    if (!projection || !projection.dn) {
      log.debug("Leaving CellSessions.materialize(). Nothing.");
      return;
    }
    const persistence = require('../persistence/persistence');
    persistence.materializeEntry(realmId, CellSessions.keyOf(projection.dn), {
      dn: projection.dn,
      attributes: projection.attributes || {},
      origin: PROJECTION_ORIGIN + ':' + String(projection.home || '')
    });
    log.debug("Leaving CellSessions.materialize().");
  }

  /**
   * Puts a projection into this process's directory in place of the one held
   * for the same person. One renamed at home has another DN, and the entry
   * under the old one would go on answering for them after the projection
   * that says whose it is had gone.
   *
   * @param realmId - the realm
   * @param was - the projection held until now, or nothing
   * @param projection - `{ dn, attributes, home }`
   */
  static place(realmId: string, was: any, projection: any): void {
    log.debug("Entering CellSessions.place().");
    if (was && was.dn && projection && projection.dn &&
        CellSessions.keyOf(was.dn) !== CellSessions.keyOf(projection.dn)) {
      CellSessions.dematerialize(realmId, was);
    }
    CellSessions.materialize(realmId, projection);
    log.debug("Leaving CellSessions.place().");
  }

  // A person held under their identifier, with no name and no place that
  // could be somebody else's.
  private static unnamed(projection: any): any {
    log.debug("Entering CellSessions.unnamed().");
    const uuid = String(projection.uuid).toLowerCase();
    log.debug("Leaving CellSessions.unnamed().");
    return Object.assign({}, projection, {
      name: uuid,
      dn: String(projection.dn).replace(/^(?:\\.|[^,\\])+/, 'uid=' + uuid),
      attributes: Object.assign({}, projection.attributes, { uid: [uuid] })
    });
  }

  // Holds a projection in the ambient realm. SOMEBODY ELSE HELD AT ITS PLACE
  // was renamed at home too, and that news is still on its way: they are
  // held under their identifier until it is here, so that a sign-out finds
  // what they hold. Where the place is that of somebody homed here, it is
  // the one arriving who is held so.
  private static hold(realmId: string, projection: any): void {
    log.debug("Entering CellSessions.hold().");
    const mine = String(projection.uuid).toLowerCase();
    const there = require('../persistence/persistence').entryAt(
      realmId || realms.DEFAULT_ID, CellSessions.keyOf(projection.dn));
    const theirs = there ? CellSessions.uuidOf(there.attributes || {}) : '';
    let next = projection;
    if (there && theirs !== mine) {
      const other = theirs ? projections.get(theirs) : null;
      if (other) {
        const aside = CellSessions.unnamed(other);
        projections.set(theirs, aside);
        CellSessions.place(realmId, other, aside);
      } else if (String(there.origin || '')
                   .indexOf(PROJECTION_ORIGIN) !== 0) {
        next = CellSessions.unnamed(projection);
      }
    }
    const was = projections.get(String(projection.uuid));
    projections.set(String(projection.uuid), next);
    CellSessions.place(realmId, was, next);
    log.debug("Leaving CellSessions.hold().");
  }

  /**
   * Takes a projection out of this process's directory. The place may be
   * somebody else's by now, renamed to the name this person had or homed
   * here, and then nothing is taken out.
   *
   * @param realmId - the realm
   * @param projection - `{ dn, uuid }`
   */
  static dematerialize(realmId: string, projection: any): void {
    log.debug("Entering CellSessions.dematerialize().");
    if (!projection || !projection.dn) {
      log.debug("Leaving CellSessions.dematerialize(). Nothing.");
      return;
    }
    require('../persistence/persistence').dematerializeEntry(
      realmId, CellSessions.keyOf(projection.dn), function (entry: any) {
        return !!entry && String(entry.origin || '')
          .indexOf(PROJECTION_ORIGIN) === 0 && (!projection.uuid ||
          CellSessions.uuidOf(entry.attributes || {}) ===
            String(projection.uuid).toLowerCase());
      });
    log.debug("Leaving CellSessions.dematerialize().");
  }

  /**
   * Tells whether a person is held here only as a projection — and so is NOT
   * homed here, whatever the directory says.
   *
   * @param realmId - the realm
   * @param kind - 'name' or 'uuid'
   * @param value - the login name or the entryUUID
   * @returns true for a projected person
   */
  isProjected(realmId: string, kind: string, value: string): boolean {
    log.debug("Entering CellSessions.isProjected().");
    if (!cells.isMulti()) {
      log.debug("Leaving CellSessions.isProjected(). Single-cell.");
      return false;
    }
    const wanted = String(value || '').trim().toLowerCase();
    let found = false;
    projections.realmMap(realmId || realms.DEFAULT_ID).forEach(
      function (p: any, uuid: string) {
        if (found) {
          return;
        }
        found = kind === 'uuid' ? uuid === wanted.replace(/^urn:uuid:/, '')
                                : String(p.name || '') === wanted;
      });
    log.debug("Leaving CellSessions.isProjected(). " + found);
    return found;
  }

  /**
   * Builds the projection of a person homed here.
   *
   * @param username - their login name
   * @returns `{ dn, name, uuid, attributes, home }`, or null when they are
   *   not homed here
   */
  projectionOf(username: string): any {
    log.debug("Entering CellSessions.projectionOf().");
    const ldap = this.deps.directory();
    const entry = ldap.existingUserEntry(username);
    if (!entry || String(entry.origin || '').indexOf(PROJECTION_ORIGIN) === 0) {
      log.debug("Leaving CellSessions.projectionOf(). Not homed here.");
      return null;
    }
    const attrs = CellSessions.credentialFree(entry.attributes || {});
    const groups = ldap.groupsOfUser(username);
    const memberOf = ((groups && groups.groups) || []).map(function (g: any) {
      return String(g.dn);
    });
    if (memberOf.length) {
      attrs.memberof = memberOf;
    }
    log.debug("Leaving CellSessions.projectionOf().");
    return {
      dn: String(entry.dn), name: String(username).toLowerCase(),
      uuid: CellSessions.uuidOf(entry.attributes || {}),
      attributes: attrs, home: cells.id()
    };
  }

  /**
   * What a `refresh-projection` says when it is sent: the person as they are
   * then. One tried again an hour later does not tell the other cell how
   * they were.
   *
   * @param body - the body as it was queued
   * @returns the body to send
   */
  refreshNow(body: any): any {
    log.debug("Entering CellSessions.refreshNow().");
    const self = this;
    let projection: any = null;
    const queued = (body && body.projection) || {};
    const realm = realms.get(String((body && body.realm) || '') ||
                             realms.DEFAULT_ID);
    if (realm && queued.uuid) {
      try {
        realms.run(realm, function () {
          const name = String(require('./helpers')
            .nameForSubject('urn:uuid:' + queued.uuid) || '');
          projection = name ? self.projectionOf(name) : null;
        });
      } catch (e) {
        // What was queued is sent: news of a change is worth more than none.
        log.debug("Caught in CellSessions.refreshNow(): " +
                  ((e && e.message) || e));
      }
    }
    log.debug("Leaving CellSessions.refreshNow(). " + !!projection);
    return projection ? Object.assign({}, body, { projection: projection })
      : body;
  }

  // -------------------------------------------------------------------------
  // EXPORT, AT HOME: the middleware `app.js` installs below the barrier, in
  // the process that serves the request.
  // -------------------------------------------------------------------------
  /**
   * The middleware that exports a session to the cell a relayed request
   * came from, when the transfer policy permits holding it there.
   *
   * @returns an express middleware
   */
  middleware(): (req: any, res: any, next: () => void) => void {
    log.debug("Entering CellSessions.middleware().");
    const self = this;
    log.debug("Leaving CellSessions.middleware().");
    return function cellSessionExport(req: any, res: any, next: () => void) {
      // A HOT PATH: the pair is logged only where something is decided.
      if (!cells.isMulti()) {
        next();
        return;
      }
      // A SESSION HELD HERE FOR A PERSON HOMED ELSEWHERE is confirmed with
      // home whenever the last answer is older than cells.subjectCheckS
      // (D6); one home refuses is ended here, and the request goes on as a
      // request with no session — which, for a sign-in, restarts at home.
      // One home did not answer about is kept and not honoured on this
      // request (`awaitsHome()`).
      // A REQUEST ANOTHER CELL RELAYED HERE IS NO DIFFERENT: the browser is
      // pinned to the cell that holds the session, not to the person's home.
      if (!req.stsHomeAsked && (projections.size ||
          (req.headers && req.headers.cookie))) {
        req.stsHomeAsked = true;
        self.recheckProjected(req).then(function () {
          cellSessionExport(req, res, next);
        }, function (err: any) {
          log.warn(errorCodes.tag('STS-CELL-0056') + 'cells: the sessions ' +
                   'of a request could not be confirmed with home (' +
                   ((err && err.message) || err) + '); those of a person ' +
                   'homed elsewhere are not honoured on it.');
          req.stsAwaitsHome = 'all';
          cellSessionExport(req, res, next);
        });
        return;
      }
      if (!req.stsCellRelay || !req.stsCellRelay.from) {
        next();
        return;
      }
      log.debug("Entering cellSessionExport().");
      self.maybeExport(req, res).then(function () {
        log.debug("Leaving cellSessionExport().");
        next();
      }, function (err: any) {
        log.warn(errorCodes.tag('STS-CELL-0052') + 'cells: a session could ' +
                 'not be exported to cell "' + req.stsCellRelay.from + '" (' +
                 ((err && err.message) || err) + '); it stays here and the ' +
                 'browser stays pinned here.');
        log.debug("Leaving cellSessionExport(). Not exported.");
        next();
      });
    };
  }

  // The periodic confirmation of the projected sessions a request presents:
  // every account the browser is signed in to, because which of them it acts
  // as may be chosen later, by a hint the protocol reads. One home does not
  // confirm is not honoured on this request; one it refuses was ended.
  private async recheckProjected(req: any): Promise<void> {
    log.debug("Entering CellSessions.recheckProjected().");
    const authn = require('../authn/authn');
    const held = new Map<string, any>();
    [authn.sessionOf(req)].concat(authn.accountSessionsOf(req)).forEach(
      function (session: any) {
        if (session && session.id) {
          held.set(String(session.id), session);
        }
      });
    const waiting = new Set<string>();
    const subjects = Array.from(held.values()).map(function (session: any) {
      return String((session.user && session.user.sub) || '');
    }).filter(function (sub) {
      return /^urn:uuid:/i.test(sub);
    });
    if (subjects.length) {
      // Read off the event loop, for `projectedPersonOf()`.
      await this.deps.directory().warmSubjectsAsync(subjects);
    }
    await Promise.all(Array.from(held.values()).map(async (session: any) => {
      const person = this.projectedPersonOf(session);
      if (person && !(await this.confirmSubject(realms.currentId(), person,
                                                false)).ok) {
        waiting.add(String(session.id));
      }
    }));
    if (waiting.size) {
      req.stsAwaitsHome = waiting;
    }
    log.debug("Leaving CellSessions.recheckProjected(). " + waiting.size);
  }

  // Whom a session is of, as home is asked about them, or '' for somebody
  // homed here. By the subject: the name in the session is the one they
  // signed in with.
  private projectedPersonOf(session: any): string {
    log.debug("Entering CellSessions.projectedPersonOf().");
    const user = (session && session.user) || {};
    const known = /^urn:uuid:/i.test(String(user.sub || ''));
    const person = String((known ? user.sub : user.username) || '');
    const held = !!person && (this.isProjected(realms.currentId(),
      known ? 'uuid' : 'name', person) || (known && this.isCopied(person)));
    log.debug("Leaving CellSessions.projectedPersonOf(). " + held);
    return held ? person : '';
  }

  // An entry copied from another cell, whether or not it is still recorded
  // as one held here: `confirmSubject()` refuses it where it is not.
  private isCopied(sub: string): boolean {
    log.debug("Entering CellSessions.isCopied().");
    let copied = false;
    try {
      const entry = this.deps.directory().entryByUuid(sub);
      copied = !!entry &&
        String(entry.origin || '').indexOf(PROJECTION_ORIGIN) === 0;
    } catch (e) {
      log.debug("Caught in CellSessions.isCopied(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving CellSessions.isCopied(). " + copied);
    return copied;
  }

  /**
   * Where a person held here for another cell is homed, as their session
   * came with it: for when the routing index cannot be read.
   *
   * @param realmId - the realm
   * @param kind - 'name' or 'uuid'
   * @param value - the login name or the entryUUID
   * @returns the cell id, or '' for somebody not held here
   */
  homeHeldFor(realmId: string, kind: string, value: string): string {
    log.debug("Entering CellSessions.homeHeldFor().");
    const wanted = String(value || '').trim().toLowerCase()
      .replace(/^urn:uuid:/, '');
    let home = '';
    projections.realmMap(realmId || realms.DEFAULT_ID).forEach(
      function (p: any, uuid: string) {
        if (!home && (kind === 'uuid' ? uuid : String(p.name || '')) ===
              wanted) {
          home = String(p.home || '');
        }
      });
    log.debug("Leaving CellSessions.homeHeldFor(). " + !!home);
    return home;
  }

  /**
   * Whether a request may not act as a session, because the home of its
   * person did not confirm them (D6). The session is kept: home is asked
   * again on the next request.
   *
   * @param req - the request
   * @param session - the session it presents
   * @returns true when it may not
   */
  awaitsHome(req: any, session: any): boolean {
    log.debug("Entering CellSessions.awaitsHome().");
    const waiting = req && req.stsAwaitsHome;
    const out = waiting === 'all' ? !!this.projectedPersonOf(session)
      : !!waiting && !!session && waiting.has(String(session.id));
    log.debug("Leaving CellSessions.awaitsHome(). " + out);
    return out;
  }

  private async maybeExport(req: any, res: any): Promise<void> {
    log.debug("Entering CellSessions.maybeExport().");
    const to = String(req.stsCellRelay.from);
    // THE PORTAL STAYS AT HOME: it manages the person's own entry, which only
    // home holds, and a portal request another cell relays here is served
    // from home's copy of the session rather than being a reason to move it.
    if (/^\/portal(\/|$)/.test(String(req.path || ''))) {
      log.debug("Leaving CellSessions.maybeExport(). The portal.");
      return;
    }
    const authn = require('../authn/authn');
    const session = authn.sessionOf(req);
    const username = session && session.authenticated !== false &&
      session.user ? String(session.user.username || '') : '';
    if (!username) {
      log.debug("Leaving CellSessions.maybeExport(). No session.");
      return;
    }
    const projection = this.projectionOf(username);
    if (!projection || !projection.uuid) {
      log.debug("Leaving CellSessions.maybeExport(). Not homed here.");
      return;
    }
    const realmId = realms.currentId();
    const already = exports_.realmMap(realmId).get(projection.uuid);
    if (already && already.cells && already.cells[to] &&
        already.cells[to].sid === String(session.id)) {
      // Adopted there already; the pin still moves only when a flow ends
      // (flipWhenFlowEnds()).
      CellSessions.flipWhenFlowEnds(req, res, realmId, to);
      log.debug("Leaving CellSessions.maybeExport(). Already there.");
      return;
    }
    let decision: { allowed: boolean; why: string } = {
      allowed: false, why: 'no transfer decision is available' };
    try {
      decision = require('./cell_transfer').holdDecision({
        realm: realmId, subject: 'urn:uuid:' + projection.uuid,
        homeCell: cells.id(), servingCell: to });
    } catch (e) {
      log.debug("Caught in CellSessions.maybeExport(): " +
                ((e && e.message) || e));
    }
    if (!decision.allowed) {
      log.debug("Leaving CellSessions.maybeExport(). Not permitted: " +
                decision.why);
      return;
    }
    const lifetime = Math.max(60000,
                              Number(config.value('authn.sessionLifetimeS')) *
                              1000 || 28800000);
    const carried = Object.assign({}, session, {
      // Minimised — see the header.
      events: (session.events || []).map(function (e: any) {
        return { at: e.at, amr: e.amr, acr: e.acr, via: e.via };
      }),
      exportedFrom: cells.id()
    });
    await this.deps.channel().call(to, 'adopt-session', {
      realm: realmId, session: carried,
      projection: Object.assign({}, projection,
                                { expiresAt: Date.now() + lifetime })
    });
    const held = exports_.realmMap(realmId).get(projection.uuid) ||
      { cells: {}, pwdChangedTime: '' };
    held.cells[to] = { at: Date.now(), sid: String(session.id) };
    held.name = projection.name;
    held.pwdChangedTime = CellSessions.pwdChangedTimeOf(username);
    exports_.realmMap(realmId).set(projection.uuid, held);
    // A COPY, NOT A MOVE: home keeps its session, which is what serves a
    // portal request the other cell relays here, and what a revocation made
    // here ends along with the export. The browser is pinned to the other
    // cell once the flow in progress ends, so this copy then answers only
    // what that cell sends home.
    CellSessions.flipWhenFlowEnds(req, res, realmId, to);
    log.info('cells: a session of a person homed here was exported to cell "' +
             to + '", which the transfer policy permits (' + decision.why +
             '); the browser is pinned there when its flow ends.');
    log.debug("Leaving CellSessions.maybeExport(). Exported.");
  }

  // THE PIN MOVES WHEN A FLOW ENDS, NOT WHEN THE SESSION IS COPIED. The
  // export happens on the first request relayed home that carries the
  // session — mid-flow, typically the authorization request resumed after
  // the sign-in — and the answer to that request may hand the browser a
  // step only home holds: a consent screen, a second factor. Pinned to the
  // other cell on that answer, the browser took the step there and was told
  // nothing was waiting (STS-OAUTH consent, the `cells` mode's first run,
  // 2026-09-28, tests/protocol/sts_cells_transfer.js). So the pin moves on
  // an answer that takes the browser OUT of this service — a redirect to
  // another origin, which is a flow handing its result to the client — and
  // every answer before it keeps the browser here. A flow that ends in a
  // page instead (a form_post response) moves it at the next such answer.
  private static flipWhenFlowEnds(req: any, res: any, realmId: string,
                                  to: string): void {
    log.debug("Entering CellSessions.flipWhenFlowEnds().");
    const own = String(config.value('global.publicBaseUrl') || '');
    let ownOrigin = '';
    try {
      ownOrigin = own ? new URL(own).origin : '';
    } catch (e) {
      log.debug("Caught in CellSessions.flipWhenFlowEnds(): " +
                ((e && e.message) || e));
      ownOrigin = '';
    }
    require('./cell_placement').setAffinityOnAnswer(req, res, realmId, to,
      function (status: number, location: string): boolean {
        if (status < HttpStatus.MULTIPLE_CHOICES ||
            status >= HttpStatus.BAD_REQUEST || !/^https?:\/\//i.test(location)) {
          return false;
        }
        let there = '';
        try {
          there = new URL(location).origin;
        } catch (e) {
          log.debug("Caught in a callback in " +
                    "CellSessions.flipWhenFlowEnds(): " +
                    ((e && e.message) || e));
          there = '';
        }
        return !!there && there !== ownOrigin;
      });
    log.debug("Leaving CellSessions.flipWhenFlowEnds().");
  }

  private static pwdChangedTimeOf(username: string): string {
    log.debug("Entering CellSessions.pwdChangedTimeOf().");
    const entry = require('../ldap/ldap_server').existingUserEntry(username);
    // When the password last changed is the Credential's (#1579).
    const v = entry && entry.attributes ? DomainMap.fieldOf('Credential',
      'passwordChanged', entry.attributes) : '';
    log.debug("Leaving CellSessions.pwdChangedTimeOf().");
    return String(v || '');
  }

  // -------------------------------------------------------------------------
  // THE OPERATIONS, registered on the inter-cell channel by install().
  // -------------------------------------------------------------------------
  private opAdoptSession(body: any, ctx: { peer: string }): any {
    log.debug("Entering CellSessions.opAdoptSession().");
    const realm = realms.get(String(body.realm || '')) ||
      (String(body.realm || '') ? null : realms.get(realms.DEFAULT_ID));
    const p = body.projection;
    const s = body.session;
    if (!realm || !p || !p.uuid || !p.dn || !s || !s.id) {
      log.debug("Leaving CellSessions.opAdoptSession(). Malformed.");
      throw new Error('a malformed session export');
    }
    if (String(p.home || '') !== ctx.peer) {
      log.debug("Leaving CellSessions.opAdoptSession(). Not its home.");
      throw new Error('a projection may only be sent by its home cell');
    }
    realms.run(realm, function () {
      const projected = Object.assign({}, p, {
        attributes: CellSessions.credentialFree(p.attributes || {}) });
      CellSessions.hold(realm.id || '', projected);
      require('../authn/authn').sessions.set(String(s.id), s);
    });
    confirmed.set(String(body.realm || '') + '|' + p.uuid,
                  { at: Date.now(), state: 'active' });
    log.info('cells: a session of a person homed in cell "' + ctx.peer +
             '" is held here now, with a credential-free projection.');
    log.debug("Leaving CellSessions.opAdoptSession().");
    return { adopted: true };
  }

  // It answers when what it ended is stored, and fails where something could
  // not be ended: home's delivery is then tried again (`cell_deliveries.ts`),
  // and the projection is kept so that the next try finds the person.
  private async opRevokeSubject(body: any,
                                ctx: { peer: string }): Promise<any> {
    log.debug("Entering CellSessions.opRevokeSubject().");
    const realm = realms.get(String(body.realm || '')) ||
      (String(body.realm || '') ? null : realms.get(realms.DEFAULT_ID));
    const uuid = String(body.uuid || '').toLowerCase();
    if (!realm || !uuid) {
      log.debug("Leaving CellSessions.opRevokeSubject(). Malformed.");
      throw new Error('a malformed revocation');
    }
    let out = { ended: 0, all: true };
    confirmed.delete(String(body.realm || '') + '|' + uuid);
    await require('../persistence/write_scope').durably('revoke-subject',
      async function () {
        realms.run(realm, function () {
          const held = projections.get(uuid);
          if (!held || String(held.home || '') !== ctx.peer) {
            return;
          }
          out = CellSessions.endHere(held, String(body.reason ||
                                                  'revoked at home'));
          if (out.all) {
            projections.delete(uuid);
            CellSessions.dematerialize(realm.id || '', held);
          }
        });
      });
    if (!out.all) {
      log.debug("Leaving CellSessions.opRevokeSubject(). Not everything.");
      throw new Error('not everything held here could be ended');
    }
    log.debug("Leaving CellSessions.opRevokeSubject(). " + out.ended);
    return { ended: out.ended };
  }

  // Everything this cell holds for a person, ended the one way this
  // service ends everything for an identity (`logout/logout.ts`).
  // Answers whether everything was ended. What can be ended and was not is a
  // failure; what no sign-out can end is not.
  // The person is found by their entryUUID, under whatever name it has here.
  // One whose entry is not in this process is put there for the act, under
  // their identifier, because what they hold is found through the name the
  // directory gives them.
  private static endHere(held: any, why: string): { ended: number;
                                                    all: boolean } {
    log.debug("Entering CellSessions.endHere().");
    let ended = 0;
    let all = false;
    const failures: string[] = [];
    let lent: any = null;
    try {
      // A global sign-out of the identity, initiated by POLICY in CAEP's
      // words (#239): home said so. `why` is logged, not sent anywhere.
      const subject = 'urn:uuid:' + String(held.uuid || '');
      if (!require('../ldap/ldap_server').entryByUuid(subject)) {
        lent = CellSessions.unnamed(held);
        CellSessions.materialize(realms.currentId(), lent);
      }
      const name = require('./helpers').nameForSubject(subject);
      if (!name) {
        // error-code: none — logged below as STS-CELL-0053
        throw new Error('the person could not be looked up');
      }
      const result = require('../logout/logout').terminate(name, null,
        { by: 'cells', initiatingEntity: 'policy', failures: failures });
      ended = ((result && result.terminated) || []).length;
      all = failures.length === 0;
      if (!all) {
        log.warn(errorCodes.tag('STS-CELL-0053') + 'cells: ' +
                 failures.length + ' thing(s) this cell held for a person ' +
                 'homed elsewhere could not be ended.');
      }
      log.info('cells: ended ' + ended + ' thing(s) held here for a person ' +
               'homed elsewhere: ' + why + '.');
    } catch (e) {
      log.warn(errorCodes.tag('STS-CELL-0053') + 'cells: what this cell ' +
               'held for a person homed elsewhere could not be ended: ' +
               ((e && e.message) || e));
    }
    if (lent) {
      CellSessions.dematerialize(realms.currentId(), lent);
    }
    log.debug("Leaving CellSessions.endHere(). " + all);
    return { ended: ended, all: all };
  }

  private opRefreshProjection(body: any, ctx: { peer: string }): any {
    log.debug("Entering CellSessions.opRefreshProjection().");
    const realm = realms.get(String(body.realm || '')) ||
      (String(body.realm || '') ? null : realms.get(realms.DEFAULT_ID));
    const p = body.projection;
    if (!realm || !p || !p.uuid) {
      log.debug("Leaving CellSessions.opRefreshProjection(). Malformed.");
      throw new Error('a malformed projection');
    }
    let refreshed = false;
    realms.run(realm, function () {
      const held = projections.get(String(p.uuid));
      if (!held || String(held.home || '') !== ctx.peer) {
        return;
      }
      // With the name and the place home gives them now: a rename there is
      // one here.
      const next = Object.assign({}, held, {
        dn: String(p.dn || held.dn), name: String(p.name || held.name || ''),
        attributes: CellSessions.credentialFree(p.attributes || {}) });
      CellSessions.hold(realm.id || '', next);
      refreshed = true;
    });
    log.debug("Leaving CellSessions.opRefreshProjection().");
    return { refreshed: refreshed };
  }

  private opSubjectState(body: any): any {
    log.debug("Entering CellSessions.opSubjectState().");
    const realm = realms.get(String(body.realm || '')) ||
      (String(body.realm || '') ? null : realms.get(realms.DEFAULT_ID));
    if (!realm) {
      log.debug("Leaving CellSessions.opSubjectState(). No realm.");
      return { state: 'missing' };
    }
    let state = 'missing';
    const directory = this.deps.directory;
    realms.run(realm, function () {
      const entry = directory()
        .entryByUuid(String(body.uuid || ''));
      if (!entry || String(entry.origin || '')
            .indexOf(PROJECTION_ORIGIN) === 0) {
        return;
      }
      // A lock is the Credential's lockedSince, held or not (#1579).
      const locked = entry.attributes && DomainMap.fieldOf('Credential',
        'lockedSince', entry.attributes) !== undefined;
      state = locked ? 'disabled' : 'active';
    });
    log.debug("Leaving CellSessions.opSubjectState(). " + state);
    return { state: state };
  }

  // A change made in another cell to a person homed here. Only attributes
  // that are not credentials, and never the entry's name or its entryUUID.
  private opProjectionWrite(body: any, ctx: { peer: string }): any {
    log.debug("Entering CellSessions.opProjectionWrite().");
    const realm = realms.get(String(body.realm || '')) ||
      (String(body.realm || '') ? null : realms.get(realms.DEFAULT_ID));
    const set = body.set || {};
    if (!realm || !body.uuid || typeof set !== 'object') {
      log.debug("Leaving CellSessions.opProjectionWrite(). Malformed.");
      throw new Error('a malformed projection write');
    }
    const refused = CellSessions.notWritableFromAfar(set);
    if (refused.length) {
      log.warn(errorCodes.tag('STS-CELL-0054') + 'cells: cell "' + ctx.peer +
               '" sent a change to ' + refused.join(', ') + ' of a person ' +
               'homed here, which no other cell may write; refused.');
      log.debug("Leaving CellSessions.opProjectionWrite(). Refused.");
      throw new Error('attributes no other cell may write: ' +
                      refused.join(', '));
    }
    let written = false;
    const directory = this.deps.directory;
    realms.run(realm, function () {
      const ldap = directory();
      const entry = ldap.entryByUuid(String(body.uuid));
      if (!entry || String(entry.origin || '')
            .indexOf(PROJECTION_ORIGIN) === 0) {
        return;
      }
      const attrs = Object.assign({}, entry.attributes || {});
      Object.keys(set).forEach(function (name) {
        const lower = name.toLowerCase();
        if (set[name] === null) {
          delete attrs[lower];
        } else {
          attrs[lower] = [].concat(set[name]).map(String);
        }
      });
      const answer = ldap.writePerson(entry.dn, attrs, {});
      written = !!(answer && answer.ok);
    });
    log.debug("Leaving CellSessions.opProjectionWrite(). " + written);
    return { written: written };
  }

  // The attributes of `set` no other cell may write: credentials, the
  // entry's identity and its groups.
  private static notWritableFromAfar(set: Record<string, any>): string[] {
    log.debug("Entering CellSessions.notWritableFromAfar().");
    log.debug("Leaving CellSessions.notWritableFromAfar().");
    return Object.keys(set).filter(function (name) {
      const lower = DirectorySecrets.typeOf(name);
      return CREDENTIAL_ATTRIBUTES.indexOf(lower) >= 0 ||
        CREDENTIAL_PATTERN.test(lower) || lower === 'entryuuid' ||
        lower === 'uid' || lower === 'memberof' ||
        lower === 'stsmemberofrole' || lower === 'objectclass';
    });
  }

  // -------------------------------------------------------------------------
  // A GUARDED WRITE TO A PROJECTED PERSON IS DECIDED AT HOME (#2503, rcbj
  // 2026-12-08).
  //
  // A door that compared before it wrote (`persistence/CLAUDE.md`, *A
  // guarded directory write*) and wrote a person projected here cannot be
  // decided here: the entry is never written in this cell, and its home is
  // where the row and the lock are. So the change goes home as its own
  // operation, `projection-write-guarded`, carrying the clauses (what was
  // compared and written) and the values the compare READ — the projected
  // values. Home compares those with the entry it holds, writes what held,
  // asks its own store to decide the write against its locked row (the same
  // guard, at home), and answers `{ held, conflicts, current }`. The
  // visiting cell waits for that answer before telling the door.
  //
  // **A NEW OPERATION, NOT A NEW FIELD ON `projection-write`.** A home on
  // an older version would ignore a field it does not know and write the
  // change unguarded, the silent drop this must never be. An operation it
  // does not know is answered 404 (`STS-CELL-0035` there), which the
  // visiting cell reads as a refusal, as it reads home unreachable: the
  // guard does not hold, `STS-CELL-0214`, and the guarded attributes go
  // back to what was projected. It never falls back to the unguarded write.
  // -------------------------------------------------------------------------
  private opProjectionWriteGuarded(body: any,
                                   ctx: { peer: string }): Promise<any> {
    log.debug("Entering CellSessions.opProjectionWriteGuarded().");
    const realm = realms.get(String(body.realm || '')) ||
      (String(body.realm || '') ? null : realms.get(realms.DEFAULT_ID));
    const set = body.set || {};
    const clauses = CellSessions.clausesOf(body.guard);
    const read = body.read || {};
    if (!realm || !body.uuid || typeof set !== 'object' || !clauses.length ||
        typeof read !== 'object') {
      log.debug("Leaving CellSessions.opProjectionWriteGuarded(). " +
                "Malformed.");
      return Promise.reject(new Error('a malformed guarded projection ' +
                                      'write'));
    }
    const refused = CellSessions.notWritableFromAfar(set);
    if (refused.length) {
      log.warn(errorCodes.tag('STS-CELL-0054') + 'cells: cell "' + ctx.peer +
               '" sent a change to ' + refused.join(', ') + ' of a person ' +
               'homed here, which no other cell may write; refused.');
      log.debug("Leaving CellSessions.opProjectionWriteGuarded(). Refused.");
      return Promise.reject(new Error('attributes no other cell may write: ' +
                                      refused.join(', ')));
    }
    const same = function (a: any, b: any): boolean {
      return JSON.stringify(a === undefined ? null : a) ===
        JSON.stringify(b === undefined ? null : b);
    };
    let decided: Promise<any> = Promise.resolve({
      held: false, written: false, conflicts: CellSessions.namesOf(clauses),
      yielded: [], current: {}, error: 'no such person homed here'
    });
    const directory = this.deps.directory;
    realms.run(realm, function () {
      const ldap = directory();
      const entry = ldap.entryByUuid(String(body.uuid));
      if (!entry || String(entry.origin || '')
            .indexOf(PROJECTION_ORIGIN) === 0) {
        return;
      }
      const held = entry.attributes || {};
      // THE COMPARE, AT HOME, IN ONE TURN WITH THE WRITE: a clause whose
      // compared value here is no longer what the visiting cell read fails
      // now, and what it would have written is not written. The rest are
      // written, and then decided by this cell's own store (below), which
      // is how two workers or nodes of this cell are told apart.
      const failedNow = clauses.filter(function (one) {
        return one.compared.some(function (name) {
          return !same(held[name], read[name]);
        });
      });
      const holding = clauses.filter(function (one) {
        return failedNow.indexOf(one) < 0;
      });
      const yieldedNow = CellSessions.yieldsOf(failedNow);
      const attrs = Object.assign({}, held);
      let changed = false;
      Object.keys(set).forEach(function (name) {
        const lower = name.toLowerCase();
        if (yieldedNow.indexOf(lower) >= 0) {
          return;
        }
        changed = true;
        if (set[name] === null) {
          delete attrs[lower];
        } else {
          attrs[lower] = [].concat(set[name]).map(String);
        }
      });
      const answer = changed ? ldap.writePerson(entry.dn, attrs, {}) : null;
      const written = !!(answer && answer.ok);
      let stored: Promise<any> = Promise.resolve({ held: true });
      if (holding.length && (!changed || !written)) {
        // Nothing of a holding clause could be written here: it did not
        // hold either.
        stored = Promise.resolve({ held: !changed });
      } else if (holding.length) {
        stored = ldap.guardDirectoryWrite(
          entry.dn, CellSessions.flat(holding, 'compared'),
          CellSessions.flat(holding, 'written'));
      }
      const dn = entry.dn;
      decided = stored.then(function (verdict: any) {
        const lost = failedNow.concat(verdict && verdict.held ? []
                                                              : holding);
        const yielded = CellSessions.yieldsOf(lost);
        // What home holds now of every name put back, read after its own
        // store answered, so the visiting cell shows home's values.
        const current: Record<string, any> = {};
        realms.run(realm, function () {
          const now = ldap.entryByUuid(String(body.uuid));
          const nowAttrs = (now && now.attributes) || {};
          yielded.forEach(function (name) {
            current[name] = nowAttrs[name] === undefined ? null
                                                         : nowAttrs[name];
          });
        });
        if (lost.length) {
          log.info(errorCodes.tag('STS-CELL-0215') + 'cells: a guarded ' +
                   'write from cell "' + ctx.peer + '" to ' +
                   String(dn).slice(0, 80) + ' did not hold here: ' +
                   CellSessions.namesOf(lost).join(', ') + ' changed ' +
                   'after that cell read them. The values here stand.');
        }
        return { held: lost.length === 0, written: written,
                 conflicts: CellSessions.namesOf(lost), yielded: yielded,
                 current: current };
      });
    });
    log.debug("Leaving CellSessions.opProjectionWriteGuarded().");
    return decided;
  }

  // The guard's clauses as the wire carries them, names in lower case.
  private static clausesOf(guard: any): Array<{ compared: string[];
                                                written: string[];
                                                yields?: string[] }> {
    log.debug("Entering CellSessions.clausesOf().");
    const lower = function (list: any): string[] {
      return [].concat(list || []).map(function (one: any) {
        return String(one).toLowerCase();
      });
    };
    const out = [].concat(guard || []).filter(function (one: any) {
      return one && one.compared && [].concat(one.compared).length;
    }).map(function (one: any) {
      const clause: { compared: string[]; written: string[];
                      yields?: string[] } = {
        compared: lower(one.compared), written: lower(one.written)
      };
      if (Array.isArray(one.yields)) {
        clause.yields = lower(one.yields);
      }
      return clause;
    });
    log.debug("Leaving CellSessions.clausesOf().");
    return out;
  }

  // Every name the clauses' `key` lists hold, once each.
  private static flat(clauses: any[], key: string): string[] {
    log.debug("Entering CellSessions.flat().");
    const out: string[] = [];
    clauses.forEach(function (one: any) {
      [].concat(one[key] || []).forEach(function (name: string) {
        if (out.indexOf(name) < 0) {
          out.push(name);
        }
      });
    });
    log.debug("Leaving CellSessions.flat().");
    return out;
  }

  // Every name the clauses cover, compared or written.
  private static namesOf(clauses: any[]): string[] {
    log.debug("Entering CellSessions.namesOf().");
    const out = CellSessions.flat(clauses, 'compared');
    CellSessions.flat(clauses, 'written').forEach(function (name) {
      if (out.indexOf(name) < 0) {
        out.push(name);
      }
    });
    log.debug("Leaving CellSessions.namesOf().");
    return out;
  }

  // What failed clauses put back: each one's `yields` where it says (a
  // later unguarded write of the same flush keeps its value,
  // `persistence/directory_merge.js`), else everything it names.
  private static yieldsOf(clauses: any[]): string[] {
    log.debug("Entering CellSessions.yieldsOf().");
    const out: string[] = [];
    clauses.forEach(function (one: any) {
      const names = Array.isArray(one.yields) ? one.yields
        : one.compared.concat(one.written || []);
      names.forEach(function (name: string) {
        if (out.indexOf(name) < 0) {
          out.push(name);
        }
      });
    });
    log.debug("Leaving CellSessions.yieldsOf().");
    return out;
  }

  // At the visiting cell: a guarded write to a projected person, sent home
  // and decided there (above). Answers `{ held, conflicts, yielded,
  // current }`, or `{ held: false, error }` when home could not decide it —
  // unreachable, or a home that does not know the operation, answered 404
  // — and never rejects. The tiered driver logs the refusal.
  private projectionGuardedWrite(realmId: string, key: string, entry: any,
                                 base: any, guard: any): Promise<any> {
    log.debug("Entering CellSessions.projectionGuardedWrite().");
    const home = String((entry && entry.origin) || '').split(':')[1] || '';
    const before = base ? (typeof base === 'string' ? JSON.parse(base) : base)
                        : null;
    const now = (entry && entry.attributes) || {};
    const was = (before && before.attributes) || {};
    const clauses = CellSessions.clausesOf(guard);
    const set: Record<string, any> = {};
    Object.keys(now).forEach(function (name) {
      if (JSON.stringify(now[name]) !== JSON.stringify(was[name])) {
        set[name] = now[name];
      }
    });
    Object.keys(was).forEach(function (name) {
      if (!(name in now)) {
        set[name] = null;
      }
    });
    delete set.memberof;
    // The role back-link is the home directory's too (#1622): a write, not
    // a read, and so by its stored name (`tests/model_entry_reads.js`).
    delete set.stsmemberofrole;
    // The values the compare read: what was projected, which is what the
    // door saw (a projection is never written here).
    const read: Record<string, any> = {};
    CellSessions.flat(clauses, 'compared').forEach(function (name) {
      read[name] = was[name] === undefined ? null : was[name];
    });
    const uuid = CellSessions.uuidOf(now) || CellSessions.uuidOf(was);
    const channel = this.deps.channel;
    if (!home || !uuid || !clauses.length) {
      log.debug("Leaving CellSessions.projectionGuardedWrite(). No home.");
      return Promise.resolve({ held: false,
                               error: 'no home cell or entryUUID' });
    }
    log.debug("Leaving CellSessions.projectionGuardedWrite(). Sent home.");
    return Promise.resolve().then(function () {
      return channel().call(home, 'projection-write-guarded',
        { realm: realmId, uuid: uuid, set: set, guard: clauses,
          read: read });
    }).then(function (answer: any) {
      if (!answer || typeof answer.held !== 'boolean' ||
          !Array.isArray(answer.yielded)) {
        return { held: false, error: 'cell "' + home + '" answered ' +
                 'without a decision' };
      }
      return { held: answer.held,
               conflicts: [].concat(answer.conflicts || []),
               yielded: answer.yielded, current: answer.current || {} };
    }, function (err: any) {
      log.debug("Caught in CellSessions.projectionGuardedWrite(): " +
                ((err && err.message) || err));
      return { held: false, error: 'cell "' + home + '": ' +
               String((err && err.message) || err) };
    });
  }

  // -------------------------------------------------------------------------
  // THE TIERED DRIVER'S HOOKS.
  // -------------------------------------------------------------------------
  // At the visiting cell: a flush found a projected entry changed. The
  // attributes that differ from what was projected are sent home.
  private projectionWrite(realmId: string, key: string, entry: any,
                          base: any): void {
    log.debug("Entering CellSessions.projectionWrite().");
    const home = String((entry && entry.origin) || '').split(':')[1] || '';
    const before = base ? (typeof base === 'string' ? JSON.parse(base) : base)
                        : null;
    const now = (entry && entry.attributes) || {};
    const was = (before && before.attributes) || {};
    const set: Record<string, any> = {};
    Object.keys(now).forEach(function (name) {
      if (JSON.stringify(now[name]) !== JSON.stringify(was[name])) {
        set[name] = now[name];
      }
    });
    Object.keys(was).forEach(function (name) {
      if (!(name in now)) {
        set[name] = null;
      }
    });
    delete set.memberof;
    // The role back-link is the home directory's too (#1622): a write, not
    // a read, and so by its stored name (`tests/model_entry_reads.js`).
    delete set.stsmemberofrole;
    const uuid = CellSessions.uuidOf(now) || CellSessions.uuidOf(was);
    if (!home || !uuid || !Object.keys(set).length) {
      log.debug("Leaving CellSessions.projectionWrite(). Nothing to send.");
      return;
    }
    this.deps.channel().call(home, 'projection-write',
                             { realm: realmId, uuid: uuid, set: set })
      .catch(function (err: any) {
        log.warn(errorCodes.tag('STS-CELL-0050') + 'cells: a change to a ' +
                 'person homed in cell "' + home + '" could not be sent ' +
                 'there (' + ((err && err.message) || err) + '); it is held ' +
                 'here only until the session ends.');
      });
    log.debug("Leaving CellSessions.projectionWrite().");
  }

  // At home: a person homed here was written. The cells holding a projection
  // of them are told — revoked if they were disabled or their password
  // changed, refreshed otherwise.
  private personWritten(realmId: string, key: string, entry: any): void {
    log.debug("Entering CellSessions.personWritten().");
    const attrs = (entry && entry.attributes) || {};
    const uuid = CellSessions.uuidOf(attrs);
    const held = uuid ? exports_.realmMap(realmId).get(uuid) : null;
    if (!held || !held.cells || !Object.keys(held.cells).length) {
      log.debug("Leaving CellSessions.personWritten(). No export.");
      return;
    }
    const lockedKey = Object.keys(attrs).filter(function (n) {
      return n.toLowerCase() === 'pwdaccountlockedtime';
    })[0];
    const changedKey = Object.keys(attrs).filter(function (n) {
      return n.toLowerCase() === 'pwdchangedtime';
    })[0];
    const locked = lockedKey && [].concat(attrs[lockedKey]).length > 0;
    const changed = changedKey ? String([].concat(attrs[changedKey])[0] || '')
                               : '';
    if (locked || (changed && changed !== String(held.pwdChangedTime || ''))) {
      this.revokeExports(realmId, uuid, locked ? 'the account was disabled'
                                               : 'the password was changed');
      log.debug("Leaving CellSessions.personWritten(). Revoked.");
      return;
    }
    // Under the name they have now, in their own realm: a rename is one of
    // the changes told, and this is called from the store's flush.
    const self = this;
    let projection: any = null;
    realms.run(realms.get(realmId) || realms.get(realms.DEFAULT_ID),
      function () {
        projection = self.projectionOf(String(require('./helpers')
          .nameForSubject('urn:uuid:' + uuid) || held.name || ''));
      });
    if (!projection) {
      log.debug("Leaving CellSessions.personWritten(). Not found.");
      return;
    }
    Object.keys(held.cells).forEach(function (cellId) {
      try {
        require('./cell_deliveries').deliver(cellId, 'refresh-projection',
                                             { realm: realmId,
                                               projection: projection });
      } catch (err) {
        log.warn(errorCodes.tag('STS-CELL-0051') + 'cells: a changed ' +
                 'projection for cell "' + cellId + '" could not be queued (' +
                 ((err && err.message) || err) + '); it asks home on its ' +
                 'next check.');
      }
    });
    log.debug("Leaving CellSessions.personWritten(). Refreshed.");
  }

  /**
   * Pushes a revocation of everything held for a person homed here to every
   * cell holding an export of them, and forgets the exports.
   *
   * @param realmId - the realm
   * @param uuid - the person's entryUUID
   * @param why - the reason, for the other cells' audit
   */
  revokeExports(realmId: string, uuid: string, why: string): void {
    log.debug("Entering CellSessions.revokeExports().");
    const held = exports_.realmMap(realmId).get(String(uuid));
    if (!held || !held.cells) {
      log.debug("Leaving CellSessions.revokeExports(). None.");
      return;
    }
    // DURABLY (`cell_deliveries.ts`): a cell that is down now is told when
    // it is back, and until then its own check against home
    // (`cells.subjectCheckS`) is the bound.
    Object.keys(held.cells).forEach(function (cellId) {
      try {
        require('./cell_deliveries').deliver(cellId, 'revoke-subject',
                                             { realm: realmId, uuid: uuid,
                                               reason: why });
      } catch (err) {
        log.warn(errorCodes.tag('STS-CELL-0055') + 'cells: a revocation for ' +
                 'cell "' + cellId + '" could not be queued (' +
                 ((err && err.message) || err) + '); it finds out at its ' +
                 'next check against home (cells.subjectCheckS).');
      }
    });
    exports_.realmMap(realmId).delete(String(uuid));
    log.debug("Leaving CellSessions.revokeExports().");
  }

  /**
   * Everything for a person was ended here — a sign-out everywhere — and so
   * it must be ended in every cell holding an export of them.
   *
   * @param realmId - the realm
   * @param username - the person
   */
  subjectTerminated(realmId: string, username: string): void {
    log.debug("Entering CellSessions.subjectTerminated().");
    if (!cells.isMulti()) {
      log.debug("Leaving CellSessions.subjectTerminated(). Single-cell.");
      return;
    }
    const projection = this.projectionOf(username);
    if (projection && projection.uuid) {
      this.revokeExports(realmId, projection.uuid, 'signed out everywhere');
    }
    log.debug("Leaving CellSessions.subjectTerminated().");
  }

  // -------------------------------------------------------------------------
  // HOME'S AUTHORITY, ASKED AT THE VISITING CELL (D6).
  // -------------------------------------------------------------------------
  /**
   * Asks home whether a projected person may still be issued anything.
   * A person homed here, or single-cell mode, is always confirmed.
   *
   * A `urn:uuid:` subject finds them whatever they are called; a login name
   * finds only who is held under it, and a person renamed at home may still
   * be held under the old one.
   *
   * @param realmId - the realm
   * @param person - the person's subject, or login name
   * @param force - ask even inside `cells.subjectCheckS`
   * @returns a promise of `{ ok, why }`, with `unanswered` where home did
   *   not say
   */
  async confirmSubject(realmId: string, person: string,
                       force?: boolean): Promise<{ ok: boolean; why: string;
                                                   unanswered?: boolean }> {
    log.debug("Entering CellSessions.confirmSubject().");
    const wanted = String(person || '').trim().toLowerCase();
    const uuid = /^urn:uuid:/.test(wanted)
      ? wanted.replace(/^urn:uuid:/, '') : '';
    if (!cells.isMulti() ||
        !this.isProjected(realmId, uuid ? 'uuid' : 'name', wanted)) {
      // NOT HELD IS NOT HOMED HERE. An entry copied from another cell whose
      // projection is gone, or is under another name, says whose it is.
      let copied = '';
      try {
        copied = cells.isMulti()
          ? await this.copiedUuid(realmId, wanted, uuid) : '';
      } catch (e) {
        log.warn(errorCodes.tag('STS-CELL-0056') + 'cells: whether a person ' +
                 'is homed here could not be read (' +
                 ((e && e.message) || e) + '); refused, fail-closed.');
        log.debug("Leaving CellSessions.confirmSubject(). Not read.");
        return { ok: false, unanswered: true,
                 why: 'the person could not be looked up' };
      }
      if (copied && !uuid && this.isProjected(realmId, 'uuid', copied)) {
        log.debug("Leaving CellSessions.confirmSubject(). By the entry.");
        return this.confirmSubject(realmId, 'urn:uuid:' + copied, force);
      }
      log.debug("Leaving CellSessions.confirmSubject(). Not projected.");
      return copied
        ? { ok: false, why: 'the person is no longer held here' }
        : { ok: true, why: '' };
    }
    let held: any = null;
    projections.realmMap(realmId || realms.DEFAULT_ID).forEach(
      function (p: any, key: string) {
        if (!held && (uuid ? key === uuid
          : String(p.name || '') === wanted)) {
          held = p;
        }
      });
    if (!held) {
      log.debug("Leaving CellSessions.confirmSubject(). Gone.");
      return { ok: false, why: 'the person is no longer held here' };
    }
    const cacheKey = String(realmId || '') + '|' + held.uuid;
    const last = confirmed.get(cacheKey);
    const maxAgeMs = Math.max(0, Number(config.value('cells.subjectCheckS')) ||
                              0) * 1000;
    if (!force && last && last.state === 'active' &&
        Date.now() - last.at < maxAgeMs) {
      log.debug("Leaving CellSessions.confirmSubject(). Recently confirmed.");
      return { ok: true, why: '' };
    }
    try {
      const answer = await this.deps.channel().call(
        String(held.home), 'subject-state',
        { realm: realmId, uuid: held.uuid });
      const state = String((answer && answer.state) || 'missing');
      confirmed.set(cacheKey, { at: Date.now(), state: state });
      if (state !== 'active') {
        realms.run(realms.get(realmId) || realms.get(realms.DEFAULT_ID),
          function () {
            // As they are held now: home's news may have come meanwhile.
            const now = projections.get(String(held.uuid)) || held;
            // Kept while something is not ended, so that home is asked, and
            // the person refused, again.
            if (CellSessions.endHere(now, 'home says ' + state).all) {
              projections.delete(String(now.uuid));
              CellSessions.dematerialize(realmId, now);
            }
          });
        log.debug("Leaving CellSessions.confirmSubject(). " + state);
        // What home said is for the log: the answer goes to whoever asks.
        log.info('cells: the home cell of a person held here says the ' +
                 'account is ' + state + '; refused.');
        return { ok: false, why: 'the person\'s home cell did not confirm ' +
                                 'the account' };
      }
      log.debug("Leaving CellSessions.confirmSubject(). Confirmed.");
      return { ok: true, why: '' };
    } catch (err) {
      const open = String(config.value('cells.homeUnreachable')) ===
        'fail-open';
      const graceMs = Math.max(0,
                               Number(config.value('cells.failOpenGraceS')) ||
                               0) * 1000;
      if (open && last && last.state === 'active' &&
          Date.now() - last.at < graceMs) {
        log.warn(errorCodes.tag('STS-CELL-0056') + 'cells: the home cell of ' +
                 'a projected person could not be reached (' +
                 ((err && err.message) || err) + ') and ' +
                 'cells.homeUnreachable is fail-open: the last confirmation ' +
                 'is used.');
        log.debug("Leaving CellSessions.confirmSubject(). Fail-open.");
        return { ok: true, why: '' };
      }
      log.warn(errorCodes.tag('STS-CELL-0056') + 'cells: the home cell of a ' +
               'projected person could not be reached (' +
               ((err && err.message) || err) + '); refused, fail-closed.');
      log.debug("Leaving CellSessions.confirmSubject(). Fail-closed.");
      return { ok: false, unanswered: true,
               why: 'the person\'s home region cannot be reached ' +
                    'to confirm the account' };
    }
  }

  // The entryUUID of the entry a person is found by here, where that entry
  // is another cell's copy; '' for anybody else.
  // The store is asked first, off the event loop, where the directory holds
  // a part of it only.
  private async copiedUuid(realmId: string, name: string,
                           uuid: string): Promise<string> {
    log.debug("Entering CellSessions.copiedUuid().");
    const directory = this.deps.directory();
    if (uuid) {
      await directory.warmSubjectsAsync(['urn:uuid:' + uuid]);
    } else {
      await require('./helpers').warmPeopleAsync([name]);
    }
    let out = '';
    realms.run(realms.get(realmId) || realms.get(realms.DEFAULT_ID),
      function () {
        const entry = uuid ? directory.entryByUuid(uuid)
          : directory.existingUserEntry(name);
        if (entry && String(entry.origin || '')
              .indexOf(PROJECTION_ORIGIN) === 0) {
          out = CellSessions.uuidOf(entry.attributes || {});
        }
      });
    log.debug("Leaving CellSessions.copiedUuid(). " + !!out);
    return out;
  }

  /**
   * What `/admin/cells` shows: the projections held here and the exports
   * made from here, counted per realm.
   *
   * @returns `{ projections, exports }`
   */
  status(): { projections: number; exports: number } {
    log.debug("Entering CellSessions.status().");
    let p = 0;
    let x = 0;
    const ids = [realms.DEFAULT_ID].concat(realms.list().map(function (r: any) {
      return String(r.id);
    }));
    ids.forEach(function (id: string) {
      p += projections.realmMap(id).size;
      x += exports_.realmMap(id).size;
    });
    log.debug("Leaving CellSessions.status().");
    return { projections: p, exports: x };
  }

  /**
   * Registers the operations and the driver's hooks. Called once, when the
   * composition root builds the stack; a no-op in single-cell mode.
   */
  install(): void {
    log.debug("Entering CellSessions.install().");
    const self = this;
    const channel = this.deps.channel();
    channel.registerOp('adopt-session', function (b: any, c: any) {
      return self.opAdoptSession(b, c);
    });
    channel.registerOp('revoke-subject', function (b: any, c: any) {
      return self.opRevokeSubject(b, c);
    }, { reads: true });
    channel.registerOp('refresh-projection', function (b: any, c: any) {
      return self.opRefreshProjection(b, c);
    }, { reads: true });
    channel.registerOp('subject-state', function (b: any) {
      return self.opSubjectState(b);
    }, { reads: true });
    channel.registerOp('projection-write', function (b: any, c: any) {
      return self.opProjectionWrite(b, c);
    }, { reads: true });
    channel.registerOp('projection-write-guarded', function (b: any,
                                                             c: any) {
      return self.opProjectionWriteGuarded(b, c);
    });
    log.debug("Leaving CellSessions.install().");
  }

  /**
   * The tiered driver's hook: a projected entry changed here (`persistence.js`
   * installs a forwarder to this when it opens a tiered store).
   *
   * @param realmId - the realm
   * @param key - the normalised DN
   * @param entry - the entry as it is now
   * @param base - what was last projected, a JSON string or object
   */
  onProjectionWrite(realmId: string, key: string, entry: any,
                    base: any): void {
    log.debug("Entering CellSessions.onProjectionWrite().");
    this.projectionWrite(realmId, key, entry, base);
    log.debug("Leaving CellSessions.onProjectionWrite().");
  }

  /**
   * The tiered driver's hook: a GUARDED write to a projected entry, sent
   * home to be decided there (#2503).
   *
   * @param realmId - the realm
   * @param key - the normalised DN
   * @param entry - the entry as it is now
   * @param base - what was last projected, a JSON string or object
   * @param guard - the clauses, `{ compared, written }` each
   * @returns a promise of `{ held, conflicts, yielded, current }` or
   *   `{ held: false, error }`; never rejects
   */
  onProjectionGuardedWrite(realmId: string, key: string, entry: any,
                           base: any, guard: any): Promise<any> {
    log.debug("Entering CellSessions.onProjectionGuardedWrite().");
    log.debug("Leaving CellSessions.onProjectionGuardedWrite().");
    return this.projectionGuardedWrite(realmId, key, entry, base, guard);
  }

  /**
   * The tiered driver's hook: a person homed here was written.
   *
   * @param realmId - the realm
   * @param key - the normalised DN
   * @param entry - the entry as written
   */
  onPersonWritten(realmId: string, key: string, entry: any): void {
    log.debug("Entering CellSessions.onPersonWritten().");
    this.personWritten(realmId, key, entry);
    log.debug("Leaving CellSessions.onPersonWritten().");
  }
}

const sessions = new CellSessions();

/**
 * Sessions held away from their person's home (#98 D4, D6, D9). A library:
 * no route.
 * @namespace
 */
export = {
  CellSessions: CellSessions,
  PROJECTION_ORIGIN: PROJECTION_ORIGIN,
  credentialFree: CellSessions.credentialFree,
  install: (): void => sessions.install(),
  onProjectionWrite: (r: string, k: string, e: any, b: any): void =>
    sessions.onProjectionWrite(r, k, e, b),
  onProjectionGuardedWrite: (r: string, k: string, e: any, b: any,
                             g: any): Promise<any> =>
    sessions.onProjectionGuardedWrite(r, k, e, b, g),
  onPersonWritten: (r: string, k: string, e: any): void =>
    sessions.onPersonWritten(r, k, e),
  middleware: () => sessions.middleware(),
  isProjected: (realmId: string, kind: string, value: string): boolean =>
    sessions.isProjected(realmId, kind, value),
  awaitsHome: (req: any, session: any): boolean =>
    sessions.awaitsHome(req, session),
  projectionOf: (username: string) => sessions.projectionOf(username),
  refreshNow: (body: any): any => sessions.refreshNow(body),
  homeHeldFor: (realmId: string, kind: string, value: string): string =>
    sessions.homeHeldFor(realmId, kind, value),
  confirmSubject: (realmId: string, person: string, force?: boolean) =>
    sessions.confirmSubject(realmId, person, force),
  revokeExports: (realmId: string, uuid: string, why: string): void =>
    sessions.revokeExports(realmId, uuid, why),
  subjectTerminated: (realmId: string, username: string): void =>
    sessions.subjectTerminated(realmId, username),
  status: () => sessions.status()
};
