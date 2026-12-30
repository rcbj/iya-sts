// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_cells.ts
//
// ---------------------------------------------------------------------------
// WHICH CELL SERVES A GNAP REQUEST (#98 D9, D10, 2026-09-28).
//
// In a service deployed as cells (`common/cells.ts`) every GNAP store is the
// CELL's (`persistence/tiers.js`): a grant, its continuation, its interaction
// handles, its user codes, the access tokens it issued and the client
// instances registered on the way are held by the cell that minted them. A
// client, a resource server or a browser reaches whichever cell DNS chose, so
// every GNAP door first asks where its request belongs — and a request that
// belongs elsewhere is relayed WHOLE (`common/cell_channel.ts`), before any
// key proof is verified, any signature nonce or interaction handle is spent,
// or anything is counted: the owning cell spends them, once.
//
// HOW EACH REQUEST FINDS ITS CELL, door by door:
//
//   POST /gnap (the grant request, section 2), in this order:
//     1. a `client` that is an instance identifier (section 2.3.1) this cell
//        does not hold → the cell whose tag it carries: the instance's key
//        is held there;
//     2. an `existing_access_token` (RFC 9767 section 4, a resource server
//        deriving a token) → the cell that holds that token;
//     3. a `user` naming a reference or an opaque subject identifier this
//        cell does not hold → the cell that does (the other cells are asked);
//     4. a `user` naming a PERSON → that person's HOME cell, because the
//        grant, its consent and the tokens about them are the person's and
//        belong where they are homed (D1, D4). The person is the first
//        subject identifier, read AS WRITTEN, or else the FIRST assertion,
//        read only if it VERIFIES (2026-12-01). **ROUTING IS NOT AN
//        AUTHORIZATION**: a sub_id is a hint by definition (RFC 9635
//        section 2.4), so a client can still send its request to any
//        person's home cell by naming them there, and that cell
//        authenticates and decides everything as it would anywhere. What
//        the hint no longer does is take a name from an assertion nobody
//        signed: an assertion is read through `gnap_subject.ts`'s
//        `verifiedAssertion()`, the one reader the grant's own resolution
//        uses — every cell of a realm holds the realm's signing keys
//        (`sts_keys`, global tier), so this cell can verify it — and one
//        that does not verify, or whose signed root is not the
//        <Assertion>, names nobody. Only the first assertion is tried: each
//        SAML verification tries every XML signing certificate of the realm
//        on the event loop before anybody is authenticated. The signature
//        read is kept on the request (`req.stsGnapAssertionReads`) for the
//        grant's resolution, so no assertion is verified twice in one
//        request. The presenter-is-audience check is NOT asked for routing;
//        the serving cell asks it when it resolves the `user`.
//     Otherwise the grant is served where it arrives, and the resource owner
//     it is for is found later, at the interaction (below). When two rules
//     name different cells the FIRST wins: an instance's key exists in one
//     cell only, and a grant cannot be verified anywhere else.
//   /gnap/continue/{grant} (section 5): the grant's cell, by the tag on its
//     id — or, for a grant that MOVED (below), the cell it moved to.
//   /gnap/interact/{id}, /gnap/app/{id}, /gnap/approve/{id} (section 4): the
//     edge sends a pinned browser to its pinned cell and any other to the
//     handle's cell. A browser pinned to a cell that does not hold the grant
//     — the person signed in at home (D9) — PULLS the grant there (below).
//     `/gnap-api/approve/{id}`, the approval page's view and answer since
//     #578, is placed the same way.
//   /gnap-api/code (sections 4.1.2 and 4.1.3; `/gnap/code`'s form until
//     #578, now the page's act): a user code is typed by a person
//     from a list of 31 characters and carries no tag; a code this cell does
//     not hold is asked of the other cells, and the request relayed to the
//     one that holds it.
//   /gnap/token/{handle} (section 6): the edge, by the handle's tag.
//   /gnap/introspect (RFC 9767 section 3.3): the cell that
//     holds the access token. A `jwt-signed` token's `jti` carries the tag
//     and is read without verifying; the other four formats hide it (an
//     encrypted JWT, a macaroon, a biscuit, a ZCAP), so a token this cell
//     does not hold is asked of the other cells by the digest of its value —
//     never the value itself.
//   /gnap/resource (RFC 9767 section 3.4): a `resource_server` that is an
//     instance identifier this cell does not hold → its cell. The resource
//     set itself is the global tier's.
//
// **A GRANT MOVES ONCE, BEFORE IT HAS ISSUED ANYTHING.** A grant is made in
// the cell the client reached, before anybody knows who will approve it. When
// the resource owner turns out to be homed elsewhere, the sign-in screen pins
// their browser there and sends it back to `/gnap/approve/…` (`authn.ts`'s
// restart, D9) — and the pinned cell holds nothing of the grant. It PULLS it
// (`gnap-surrender-grant`): the minting cell hands over the grant and the
// rows that find it, forgets them, and tells every other cell where it went
// (`gnap-grant-moved`), so that the client's next continuation — which still
// names the grant by its old id, and may reach any cell — is relayed to the
// grant's new cell in one hop from wherever it lands. A grant that has issued
// a token is not moved: its tokens, management handles and the consent they
// rest on stay where they were minted, and a browser pinned elsewhere is told
// the request is not waiting there.
//
// **SINGLE-CELL MODE DOES NOTHING HERE**: every method answers "serve it
// here" before it reads anything, and no operation is ever called.
//
// A LIBRARY: no route. It registers its three inter-cell operations when it
// is loaded, as `oauth-oidc/par.ts` does; the channel is required where it
// is used, as `common/cell_placement.ts` requires it.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import realms = require('../common/realms');
import cells = require('../common/cells');
import cellLocator = require('../common/cell_locator');
import cellPlacement = require('../common/cell_placement');
import errorCodes = require('../common/error_codes');
import store = require('./gnap_store');
import proof = require('./gnap_proof');
// The ONE verify-then-read of an inbound assertion (2026-12-01). It requires
// nothing that reaches this module and registers no route, and `gnap.ts`
// has loaded it (through `gnap_grants.ts`) before this module, so the
// require closes no cycle and moves nothing.
import gnapSubject = require('./gnap_subject');
import HttpStatus = require('../common/http_status');
import remoteIntents = require('../persistence/remote_intents');

const log = helpers.log;

// A moved grant's forwarding row lives this long past the grant's own expiry,
// so a client polling a grant that has just expired is told so by the cell
// that holds it rather than by one that has forgotten it moved.
import GnapProperties = require('./properties');
const MOVED_GRACE_S = GnapProperties.MOVED_GRACE_S;
// The most forwarding rows a realm keeps; a move is one per traveller's
// grant, and a row past its time is never answered.
const MOVED_CAP = GnapProperties.MOVED_CAP;
// The kind of remote act a pull is (#1590 Q5), and the label its sealed
// bundle is held under.
const GNAP_PULL_INTENT = 'cells.gnap-pull';
const BUNDLE_SEAL_LABEL = 'gnap-grant-handover';
const SEALED_PREFIX = 'sealed:';

// Where a grant went, per realm: the grant id and each of its interaction
// handles → `{ cell, until }`. Persisted, so every node of this cell knows
// it; cell-tier (`persistence/tiers.js`).
const movedGrants = realms.map({ persist: 'gnap.movedGrants', retain: 'age' });

// What the other cells are asked to locate.
type LocateKind = 'token' | 'user-code' | 'user-ref';

/**
 * Where a GNAP request is served in a service deployed as cells, and the
 * three inter-cell operations that answer it.
 */
class GnapCells {
  /**
   * Builds the placement. It holds nothing; the forwarding rows are a store.
   */
  constructor() {
    log.debug("Entering GnapCells.constructor().");
    log.debug("Leaving GnapCells.constructor().");
  }

  // True when nothing is to be placed: single-cell mode, or a request another
  // cell relayed here (one hop — `cell_channel.ts`).
  static stays(req: any): boolean {
    log.debug("Entering GnapCells.stays().");
    log.debug("Leaving GnapCells.stays().");
    return !cells.isMulti() || !!(req && req.stsCellRelay);
  }

  // Relays a request to a cell found by a store rather than by a tag, with
  // the body exactly as it arrived (`cell_placement.ts`'s serialisedBody()
  // prefers the bytes the proof covers).
  private relayTo(req: any, res: any, cellId: string, reason: string): true {
    log.debug("Entering GnapCells.relayTo(). " + cellId);
    require('../common/cell_channel').relay(req, res, cellId, {
      reason: reason, body: cellPlacement.serialisedBody(req) });
    log.debug("Leaving GnapCells.relayTo().");
    return true;
  }

  // -------------------------------------------------------------------------
  // THE FORWARDING ROWS.
  // -------------------------------------------------------------------------
  // The cell a grant or interaction handle moved to, or '' when it did not
  // (or the row has run out).
  private movedTo(key: string): string {
    log.debug("Entering GnapCells.movedTo().");
    const row = key ? movedGrants.get(key) : null;
    if (!row) {
      log.debug("Leaving GnapCells.movedTo(). Not moved.");
      return '';
    }
    if (Number(row.until) <= helpers.nowSec()) {
      movedGrants.delete(key);
      log.debug("Leaving GnapCells.movedTo(). Run out.");
      return '';
    }
    log.debug("Leaving GnapCells.movedTo(). " + row.cell);
    return String(row.cell || '');
  }

  // Writes the forwarding rows of one move, in the current realm. A bound at
  // the insert, not a sweep: rows past their time go first, then the oldest.
  private recordMove(keys: string[], cellId: string, until: number): void {
    log.debug("Entering GnapCells.recordMove(). " + keys.length + " key(s)");
    const now = helpers.nowSec();
    let held = 0;
    const live: Array<{ key: string; until: number }> = [];
    movedGrants.forEach(function (row: any, key: string) {
      held += 1;
      if (!row || Number(row.until) <= now) {
        movedGrants.delete(key);
      } else {
        live.push({ key: key, until: Number(row.until) });
      }
    });
    if (held + keys.length > MOVED_CAP) {
      live.sort(function (a, b) {
        return a.until - b.until;
      }).slice(0, Math.max(0, live.length + keys.length - MOVED_CAP))
        .forEach(function (one) {
          movedGrants.delete(one.key);
        });
    }
    keys.forEach(function (key) {
      movedGrants.set(key, { cell: cellId, until: until });
    });
    log.debug("Leaving GnapCells.recordMove().");
  }

  // -------------------------------------------------------------------------
  // ASKING THE OTHER CELLS what carries no tag. Every peer is asked at once;
  // the first in the cell map's order that holds it answers. A peer that
  // cannot be reached is logged and counted as not holding it, so the
  // request is served here and refused as unknown — the same answer a
  // stranger's value gets.
  // -------------------------------------------------------------------------
  private askPeers(kind: LocateKind, value: string): Promise<string> {
    log.debug("Entering GnapCells.askPeers(). kind=" + kind);
    const channel = require('../common/cell_channel');
    const realm = realms.currentId();
    const peers = cells.peers();
    log.debug("Leaving GnapCells.askPeers(). " + peers.length + " peer(s)");
    return Promise.all(peers.map(function (peer: any) {
      return channel.call(peer.id, 'gnap-locate', { realm: realm, kind: kind,
                                                    value: value })
        .then(function (answer: any) {
          return answer && answer.held ? String(peer.id) : '';
        }, function (err: any) {
          log.warn(errorCodes.tag('STS-CELL-0163') + 'gnap: cell "' +
                   peer.id + '" could not be asked whether it holds a ' +
                   kind + ' (' + ((err && err.message) || err) + '); the ' +
                   'request is served here as if nobody did.');
          return '';
        });
    })).then(function (found: string[]) {
      return found.filter(function (one) {
        return one;
      })[0] || '';
    });
  }

  // -------------------------------------------------------------------------
  // THE DOORS. Each answers a promise of true when it relayed the request,
  // and the route must then stop.
  // -------------------------------------------------------------------------
  /**
   * Places a grant request (`POST /gnap`, `POST /{as}/gnap`). See the header
   * for the order of the rules.
   *
   * @param req - the request, its body read
   * @param res - the response
   * @returns a promise of true when the request was relayed
   */
  async placeGrantRequest(req: any, res: any): Promise<boolean> {
    log.debug("Entering GnapCells.placeGrantRequest().");
    if (GnapCells.stays(req)) {
      log.debug("Leaving GnapCells.placeGrantRequest(). Here.");
      return false;
    }
    const body: any = proof.readBody(req);
    const json = body && body.ok ? body.json : null;
    if (!json || typeof json !== 'object') {
      // Refused here, as it would be anywhere.
      log.debug("Leaving GnapCells.placeGrantRequest(). No document.");
      return false;
    }
    // 1. A client instance's key is held where the instance was registered.
    if (typeof json.client === 'string' && !store.instanceById(json.client) &&
        cellPlacement.relayIfElsewhere(req, res, json.client,
                                       'gnap:instance')) {
      log.debug("Leaving GnapCells.placeGrantRequest(). An instance.");
      return true;
    }
    // 2. RFC 9767 section 4: the token being derived from.
    if (typeof json.existing_access_token === 'string' &&
        await this.placeToken(req, res, json.existing_access_token,
                              'gnap:derive')) {
      log.debug("Leaving GnapCells.placeGrantRequest(). A derivation.");
      return true;
    }
    const user = json.user;
    if (!user) {
      log.debug("Leaving GnapCells.placeGrantRequest(). Here.");
      return false;
    }
    // 3. A reference this service handed out (section 2.4.1), or an opaque
    // subject identifier (the same record, `gnap_subject.ts`).
    const refs = GnapCells.userReferences(user).filter(function (ref) {
      return !store.userByRef(ref);
    });
    for (let i = 0; i < refs.length; i++) {
      const holder = await this.askPeers('user-ref', store.digest(refs[i]));
      if (holder) {
        log.debug("Leaving GnapCells.placeGrantRequest(). A user reference.");
        return this.relayTo(req, res, holder, 'gnap:user-reference');
      }
    }
    // 4. A person, at home. The request's own memo of verified signatures,
    // which `createGrant()` hands to the resolution on whichever cell
    // serves it here (a relayed request is a new request there).
    if (!(req.stsGnapAssertionReads instanceof Map)) {
      req.stsGnapAssertionReads = new Map();
    }
    const hint = GnapCells.subjectHint(user, req.stsGnapAssertionReads);
    const relayed = hint
      ? await cellPlacement.relayToHome(req, res, realms.currentId(),
                                        hint.kind, hint.value, 'gnap:user')
      : false;
    log.debug("Leaving GnapCells.placeGrantRequest(). " +
              (relayed ? 'At home.' : 'Here.'));
    return relayed;
  }

  /**
   * Places a continuation request (`/gnap/continue/{grant}`).
   *
   * @param req - the request
   * @param res - the response
   * @param grantId - the grant named by the URI
   * @returns a promise of true when the request was answered (relayed, or
   *   refused because it cannot be relayed again)
   */
  async placeContinuation(req: any, res: any,
                          grantId: string): Promise<boolean> {
    log.debug("Entering GnapCells.placeContinuation().");
    if (!cells.isMulti() || store.getGrant(grantId)) {
      log.debug("Leaving GnapCells.placeContinuation(). Here.");
      return false;
    }
    const moved = this.movedTo(grantId);
    if (moved && moved !== cells.id() && cells.get(moved)) {
      if (req.stsCellRelay) {
        // A THIRD CELL relayed it here by the id's tag before it heard of
        // the move. One hop is all a relay gets, so the client is asked to
        // try again: by then every cell has been told (`gnap-grant-moved`).
        errorCodes.mark(res, 'STS-CELL-0160');
        res.status(HttpStatus.SERVICE_UNAVAILABLE).set('retry-after', '5')
          .set('Cache-Control',
                                                     'no-store')
           .type('application/json')
           .send(JSON.stringify({ error: { code: 'too_fast',
             description: 'This grant request has just moved to another ' +
             'region of this service; try again shortly.' } }));
        log.debug("Leaving GnapCells.placeContinuation(). Moved; relayed " +
                  "once already.");
        return true;
      }
      log.debug("Leaving GnapCells.placeContinuation(). Moved.");
      return this.relayTo(req, res, moved, 'gnap:continue-moved');
    }
    if (req.stsCellRelay) {
      log.debug("Leaving GnapCells.placeContinuation(). Relayed here.");
      return false;
    }
    const relayed = cellPlacement.relayIfElsewhere(req, res, grantId,
                                                   'gnap:continue');
    log.debug("Leaving GnapCells.placeContinuation(). " +
              (relayed ? 'Relayed.' : 'Here.'));
    return relayed;
  }

  /**
   * Places a browser at an interaction handle (`/gnap/interact/{id}`,
   * `/gnap/app/{id}`, `/gnap/approve/{id}`): a grant this cell does not hold
   * is pulled here from the cell that minted it, or the request relayed to
   * the cell it moved to.
   *
   * @param req - the request
   * @param res - the response
   * @param key - the interaction key: `approve:`, `redirect:` or `app:`
   *   followed by the handle
   * @returns a promise of true when the request was relayed
   */
  async placeInteraction(req: any, res: any, key: string): Promise<boolean> {
    log.debug("Entering GnapCells.placeInteraction(). " +
              key.split(':')[0]);
    if (!cells.isMulti() || store.grantByInteraction(key)) {
      log.debug("Leaving GnapCells.placeInteraction(). Here.");
      return false;
    }
    // Recorded under the rows' own keys, the handle's digest (#614).
    const moved = this.movedTo(store.handleKey(key));
    if (moved && moved !== cells.id() && cells.get(moved)) {
      if (req.stsCellRelay) {
        // Pinned to a cell that is not where the grant went: this cell
        // cannot send it on, and answers as for a handle it does not hold.
        log.debug("Leaving GnapCells.placeInteraction(). Moved; relayed " +
                  "once already.");
        return false;
      }
      log.debug("Leaving GnapCells.placeInteraction(). Moved.");
      return this.relayTo(req, res, moved, 'gnap:interaction-moved');
    }
    const handle = key.slice(key.indexOf(':') + 1);
    const minted = cellLocator.elsewhere(handle);
    if (!minted || !cells.get(minted)) {
      log.debug("Leaving GnapCells.placeInteraction(). Nobody holds it.");
      return false;
    }
    // THE BROWSER IS PINNED HERE (or a pinned browser was relayed here): the
    // person signs in, and is homed, where they are pinned. The grant comes
    // to them.
    await this.pull(minted, key);
    log.debug("Leaving GnapCells.placeInteraction(). Pulled.");
    return false;
  }

  // Asks the minting cell for a grant waiting at an interaction handle, and
  // adopts what it hands over. Nothing is thrown: a grant not handed over is
  // answered as a handle this cell does not hold.
  //
  // BETWEEN TWO UNITS (#1590; rcbj, 2026-12-17, Q5: "Undo the write in
  // another cell"). The minting cell forgets the grant when it answers, and
  // no rollback here takes that back, so the pull is a remote act
  // (`persistence/remote_intents.js`, kind `GNAP_PULL_INTENT`): the request's
  // unit is committed before the call, the grant is adopted in a unit of its
  // own after it, and an adoption that does not commit — or a process that
  // stops before it does — HANDS THE GRANT BACK to the minting cell
  // (`gnap-return-grant`). Without that, the grant was held by no cell.
  private async pull(cellId: string, key: string): Promise<void> {
    log.debug("Entering GnapCells.pull(). from " + cellId);
    const realm = realms.currentId();
    const channel = require('../common/cell_channel');
    let done: any;
    try {
      done = await remoteIntents.perform({
        kind: GNAP_PULL_INTENT, target: store.handleKey(key),
        data: { cell: cellId },
        call: async function () {
          const answer = await channel.call(cellId, 'gnap-surrender-grant',
            { realm: realm, key: key, to: cells.id() });
          if (!answer || !answer.bundle) {
            // error-code: none — pull() logs it under STS-CELL-0161.
            return { outcome: 'refused',
                     why: String((answer && answer.why) || 'no answer') };
          }
          // The bundle is what undoes it: kept, sealed, until the grant is
          // adopted, so it can be handed back.
          return { outcome: 'done', bundle: answer.bundle,
                   data: { grantId: String((answer.bundle.grant &&
                                            answer.bundle.grant.id) || '') },
                   secret: JSON.stringify(answer.bundle) };
        },
        settle: function (answer: any) {
          if (answer.outcome !== 'done') {
            return answer;
          }
          store.importGrant(answer.bundle);
          return answer;
        }
      });
    } catch (err) {
      log.error(errorCodes.tag('STS-CELL-0162') + 'gnap: the grant ' +
                'waiting at an interaction handle could not be taken over ' +
                'from cell "' + cellId + '": ' +
                ((err && err.message) || err) + '. It is handed back there ' +
                'when it came, and the browser pinned here is told nothing ' +
                'is waiting.');
      log.debug("Leaving GnapCells.pull(). Not adopted.");
      return;
    }
    const answer = done.ok ? done.value : null;
    if (!answer || answer.outcome !== 'done') {
      log.warn(errorCodes.tag('STS-CELL-0161') + 'gnap: cell "' +
               cellId + '" did not hand over the grant waiting at an ' +
               'interaction handle (' + String((answer && answer.why) ||
                                               done.why || 'no answer') +
               '); the browser pinned here is told nothing is waiting.');
      log.debug("Leaving GnapCells.pull(). Not handed over.");
      return;
    }
    log.info('gnap: a grant waiting for its resource owner was handed ' +
             'over from cell "' + cellId + '", where the browser signing ' +
             'in is pinned here (#98 D9).');
    log.debug("Leaving GnapCells.pull().");
  }

  /**
   * Seals a handed-over bundle for its intent row, where the process holds
   * a durable key-encryption key.
   *
   * @param text - the bundle, as JSON
   * @returns `{ ok, value }`
   */
  static sealBundle(text: string): { ok: boolean; value: string } {
    log.debug("Entering GnapCells.sealBundle().");
    const keystore = require('../common/keystore');
    if (!keystore.persists() || !keystore.sealed() ||
        keystore.hasEphemeralKek()) {
      log.debug("Leaving GnapCells.sealBundle(). No durable key.");
      return { ok: true, value: String(text) };
    }
    const closed = keystore.seal(String(text), BUNDLE_SEAL_LABEL);
    log.debug("Leaving GnapCells.sealBundle(). " + (closed ? 'Sealed.' :
                                                            'Not sealed.'));
    return closed ? { ok: true, value: SEALED_PREFIX + closed }
                  : { ok: false, value: '' };
  }

  /**
   * Opens a bundle `sealBundle()` sealed.
   *
   * @param text - what the row holds
   * @returns the bundle as JSON, or empty when it will not open
   */
  static openBundle(text: string): string {
    log.debug("Entering GnapCells.openBundle().");
    const held = String(text || '');
    if (held.indexOf(SEALED_PREFIX) !== 0) {
      log.debug("Leaving GnapCells.openBundle(). In clear.");
      return held;
    }
    const opened = require('../common/keystore').open(
      held.slice(SEALED_PREFIX.length), BUNDLE_SEAL_LABEL);
    log.debug("Leaving GnapCells.openBundle(). " + (opened ? 'Opened.' :
                                                            'Will not open.'));
    return opened ? String(opened) : '';
  }

  /**
   * The undoing of a pull that was not recorded here (`GNAP_PULL_INTENT`):
   * nothing when the grant was adopted after all, the grant handed back to
   * the cell that minted it when it was not.
   *
   * @param row - the intent: `data.cell`, `data.grantId`
   * @param secret - the bundle the minting cell handed over, opened
   * @returns `{ done }`, `{ retry }` or `{ abandon }`
   */
  static async recoverPull(row: any, secret: string): Promise<any> {
    log.debug("Entering GnapCells.recoverPull().");
    const cellId = String((row.data && row.data.cell) || '');
    const grantId = String((row.data && row.data.grantId) || '');
    // A row left means the adoption did not commit (the settle's unit
    // deletes it, `remote_intents.js` step 4). These two are the defence
    // where it may have anyway — a commit in doubt, or no units: a grant
    // held here, or one this cell has since handed on, is never handed back
    // as the stale copy the row holds.
    if (grantId && store.getGrant(grantId)) {
      log.debug("Leaving GnapCells.recoverPull(). It stands here.");
      return { done: 'the grant was adopted here after all' };
    }
    if (grantId && movedGrants.get(grantId)) {
      log.debug("Leaving GnapCells.recoverPull(). Moved on from here.");
      return { done: 'the grant was adopted here and has moved on' };
    }
    let bundle: any = null;
    try {
      bundle = secret ? JSON.parse(secret) : null;
    } catch (e) {
      log.debug("Caught in GnapCells.recoverPull(): " +
                ((e && e.message) || e));
      bundle = null;
    }
    if (!bundle || !bundle.grant) {
      log.debug("Leaving GnapCells.recoverPull(). Nothing to hand back.");
      return { abandon: 'whether cell "' + cellId + '" handed the grant ' +
               'over is not known, and nothing came here to hand back; ' +
               'the client starts a new grant' };
    }
    let answer: any;
    try {
      answer = await require('../common/cell_channel').call(cellId,
        'gnap-return-grant', { realm: realms.currentId(), bundle: bundle });
    } catch (e) {
      log.debug("Caught in GnapCells.recoverPull(): " +
                ((e && e.message) || e));
      log.debug("Leaving GnapCells.recoverPull(). Again later.");
      return { retry: 'cell "' + cellId + '" could not be asked to take ' +
               'the grant back: ' + ((e && e.message) || e) };
    }
    if (!answer || !answer.returned) {
      log.debug("Leaving GnapCells.recoverPull(). Refused.");
      return { abandon: 'cell "' + cellId + '" would not take the grant ' +
               'back: ' + String((answer && answer.why) || 'no answer') };
    }
    log.warn(errorCodes.tag('STS-CELL-0216') + 'gnap: a grant taken over ' +
             'from cell "' + cellId + '" was not recorded here, and was ' +
             'handed back there.');
    log.debug("Leaving GnapCells.recoverPull(). Handed back.");
    return { done: 'handed back to cell "' + cellId + '"' };
  }

  /**
   * Places a user code entered on `/gnap/code`, which the page sends to
   * `POST /gnap-api/code` (#578). Called after the attempt is
   * counted: a code carries no tag, so the other cells are asked, and the
   * count here is what keeps a guesser from making every cell answer.
   *
   * @param req - the request, its form read
   * @param res - the response
   * @param code - the normalised code
   * @returns a promise of true when the request was relayed
   */
  async placeUserCode(req: any, res: any, code: string): Promise<boolean> {
    log.debug("Entering GnapCells.placeUserCode().");
    if (GnapCells.stays(req) || !code || store.grantByUserCode(code)) {
      log.debug("Leaving GnapCells.placeUserCode(). Here.");
      return false;
    }
    const holder = await this.askPeers('user-code', code);
    log.debug("Leaving GnapCells.placeUserCode(). " + (holder || 'here'));
    return holder ? this.relayTo(req, res, holder, 'gnap:user-code') : false;
  }

  /**
   * Places a request that presents an access token: at introspection (in the
   * body) and as a token to derive from.
   *
   * @param req - the request
   * @param res - the response
   * @param value - the token's value
   * @param reason - what it is, for the log
   * @returns a promise of true when the request was relayed
   */
  async placeToken(req: any, res: any, value: string,
                   reason: string): Promise<boolean> {
    log.debug("Entering GnapCells.placeToken().");
    if (GnapCells.stays(req) || !value || store.tokenByValue(value)) {
      log.debug("Leaving GnapCells.placeToken(). Here.");
      return false;
    }
    const jti = GnapCells.jwsJti(value);
    if (jti && cellPlacement.relayIfElsewhere(req, res, jti, reason)) {
      log.debug("Leaving GnapCells.placeToken(). By its jti.");
      return true;
    }
    const holder = await this.askPeers('token', store.digest(value));
    log.debug("Leaving GnapCells.placeToken(). " + (holder || 'here'));
    return holder ? this.relayTo(req, res, holder, reason) : false;
  }

  /**
   * Places an introspection request (RFC 9767 section 3.3): the cell holding
   * the token, and failing that the one holding the resource server's
   * instance. The token wins: it is what the answer is about.
   *
   * @param req - the request, its body read
   * @param res - the response
   * @returns a promise of true when the request was relayed
   */
  async placeIntrospection(req: any, res: any): Promise<boolean> {
    log.debug("Entering GnapCells.placeIntrospection().");
    if (GnapCells.stays(req)) {
      log.debug("Leaving GnapCells.placeIntrospection(). Here.");
      return false;
    }
    const body: any = proof.readBody(req);
    const token = body && body.ok && body.json ? body.json.access_token
                                               : null;
    if (typeof token === 'string' &&
        await this.placeToken(req, res, token, 'gnap:introspect')) {
      log.debug("Leaving GnapCells.placeIntrospection(). By the token.");
      return true;
    }
    const relayed = this.placeResourceServer(req, res);
    log.debug("Leaving GnapCells.placeIntrospection().");
    return relayed;
  }

  /**
   * Places a resource server's request (registration, introspection) by the
   * instance identifier it presents itself with, when it presents one.
   *
   * @param req - the request, its body read
   * @param res - the response
   * @returns true when the request was relayed
   */
  placeResourceServer(req: any, res: any): boolean {
    log.debug("Entering GnapCells.placeResourceServer().");
    if (GnapCells.stays(req)) {
      log.debug("Leaving GnapCells.placeResourceServer(). Here.");
      return false;
    }
    const body: any = proof.readBody(req);
    const member = body && body.ok && body.json ? body.json.resource_server
                                                : null;
    const relayed = typeof member === 'string' &&
      !store.instanceById(member) &&
      cellPlacement.relayIfElsewhere(req, res, member, 'gnap:rs-instance');
    log.debug("Leaving GnapCells.placeResourceServer(). " +
              (relayed ? 'Relayed.' : 'Here.'));
    return relayed;
  }

  // -------------------------------------------------------------------------
  // READING A REQUEST WITHOUT VERIFYING IT. What is read decides only WHERE
  // the request is verified; the cell it names verifies it.
  // -------------------------------------------------------------------------
  // A `jwt-signed` token's `jti`, or '' for any other format.
  static jwsJti(value: string): string {
    log.debug("Entering GnapCells.jwsJti().");
    const parts = String(value || '').split('.');
    if (parts.length !== 3) {
      log.debug("Leaving GnapCells.jwsJti(). Not a JWS.");
      return '';
    }
    try {
      const claims = JSON.parse(Buffer.from(parts[1], 'base64url')
        .toString('utf8'));
      log.debug("Leaving GnapCells.jwsJti().");
      return String((claims && claims.jti) || '');
    } catch (e) {
      log.debug("Caught in GnapCells.jwsJti(): " + ((e && e.message) || e));
      log.debug("Leaving GnapCells.jwsJti(). Unreadable.");
      return '';
    }
  }

  // The references a `user` member names: itself when it is a string
  // (section 2.4.1), and every opaque subject identifier in it.
  static userReferences(user: any): string[] {
    log.debug("Entering GnapCells.userReferences().");
    if (typeof user === 'string') {
      log.debug("Leaving GnapCells.userReferences(). A reference.");
      return [user];
    }
    const out: string[] = [];
    const walk = function (subId: any): void {
      if (!subId || typeof subId !== 'object') {
        return;
      }
      if (subId.format === 'opaque' && typeof subId.id === 'string') {
        out.push(subId.id);
      }
      if (subId.format === 'aliases' && Array.isArray(subId.identifiers)) {
        subId.identifiers.forEach(walk);
      }
    };
    (Array.isArray(user && user.sub_ids) ? user.sub_ids : []).forEach(walk);
    log.debug("Leaving GnapCells.userReferences(). " + out.length);
    return out;
  }

  // The routing index's key for a subject string: an entryUUID for
  // `urn:uuid:…`, a login name for the legacy `urn:sts:user:…`.
  static hintOfSubject(subject: string): { kind: string;
                                            value: string } | null {
    log.debug("Entering GnapCells.hintOfSubject().");
    const text = String(subject || '');
    const uuid = /^urn:uuid:([0-9a-fA-F-]{36})$/.exec(text);
    if (uuid) {
      log.debug("Leaving GnapCells.hintOfSubject(). An entryUUID.");
      return { kind: 'uuid', value: uuid[1].toLowerCase() };
    }
    const legacy = /^urn:sts:user:(.+)$/.exec(text);
    log.debug("Leaving GnapCells.hintOfSubject().");
    return legacy ? { kind: 'name', value: legacy[1] } : null;
  }

  // The person a `user` member names, as `gnap_subject.ts`'s resolveUser()
  // would find them — the first subject identifier, else the FIRST
  // assertion if it verifies. Null when it names nobody this service could
  // route. A subject identifier is a hint by definition (RFC 9635 section
  // 2.4) and is read as written; an assertion is read only once verified,
  // and only the first is tried (the cost, in the header). `memo` is the
  // request's (`verifiedAssertion()`'s `ctx.memo`).
  static subjectHint(user: any,
                     memo?: Map<string, any>): { kind: string;
                                                 value: string } | null {
    log.debug("Entering GnapCells.subjectHint().");
    if (!user || typeof user !== 'object') {
      log.debug("Leaving GnapCells.subjectHint(). No member.");
      return null;
    }
    const ofSubId = function (subId: any): { kind: string;
                                              value: string } | null {
      if (!subId || typeof subId !== 'object') {
        return null;
      }
      if (subId.format === 'iss_sub') {
        return GnapCells.hintOfSubject(subId.sub);
      }
      if (subId.format === 'uri') {
        return GnapCells.hintOfSubject(subId.uri);
      }
      if (subId.format === 'account') {
        const named = gnapSubject.GnapSubject.nameInAddress(
          String(subId.uri || '').replace(/^acct:/, ''));
        return named ? { kind: 'name', value: named } : null;
      }
      if (subId.format === 'email') {
        const named = gnapSubject.GnapSubject.nameInAddress(subId.email);
        return named ? { kind: 'name', value: named } : null;
      }
      if (subId.format === 'aliases' && Array.isArray(subId.identifiers)) {
        for (let i = 0; i < subId.identifiers.length; i++) {
          const inner = ofSubId(subId.identifiers[i]);
          if (inner) {
            return inner;
          }
        }
      }
      return null;
    };
    const subIds = Array.isArray(user.sub_ids) ? user.sub_ids : [];
    for (let i = 0; i < subIds.length; i++) {
      const found = ofSubId(subIds[i]);
      if (found) {
        log.debug("Leaving GnapCells.subjectHint(). A subject identifier.");
        return found;
      }
    }
    const assertions = Array.isArray(user.assertions) ? user.assertions : [];
    const found = assertions.length
      ? GnapCells.hintOfAssertion(assertions[0], memo) : null;
    if (found) {
      log.debug("Leaving GnapCells.subjectHint(). An assertion.");
      return found;
    }
    log.debug("Leaving GnapCells.subjectHint(). Nobody.");
    return null;
  }

  // An ID Token's `preferred_username` or `sub`, or a SAML assertion's
  // NameID — read through `gnap_subject.ts`'s `verifiedAssertion()`, the one
  // reader the grant's own resolution uses, so the hint is what the
  // signature covers or nothing at all. It used to read both WITHOUT
  // verifying — the ID Token's payload as JSON, the NameID by a regular
  // expression over the raw document — so an assertion nobody signed could
  // pick the cell. Audience is not asked here; the owning cell asks it.
  static hintOfAssertion(assertion: any,
                         memo?: Map<string, any>): { kind: string;
                                                     value: string } | null {
    log.debug("Entering GnapCells.hintOfAssertion().");
    let read: any;
    try {
      read = gnapSubject.verifiedAssertion(assertion, { memo: memo });
    } catch (e) {
      log.debug("Caught in GnapCells.hintOfAssertion(): " +
                ((e && e.message) || e));
      log.debug("Leaving GnapCells.hintOfAssertion(). Unreadable.");
      return null;
    }
    if (!read || !read.ok) {
      log.debug("Leaving GnapCells.hintOfAssertion(). Does not verify.");
      return null;
    }
    // The subject first: the name may have been given to somebody else.
    if (/^urn:uuid:/i.test(String(read.sub || ''))) {
      log.debug("Leaving GnapCells.hintOfAssertion(). A subject.");
      return GnapCells.hintOfSubject(String(read.sub));
    }
    if (read.name) {
      log.debug("Leaving GnapCells.hintOfAssertion(). A name.");
      return { kind: 'name', value: String(read.name) };
    }
    log.debug("Leaving GnapCells.hintOfAssertion(). A subject.");
    return read.sub ? GnapCells.hintOfSubject(String(read.sub)) : null;
  }

  // -------------------------------------------------------------------------
  // THE INTER-CELL OPERATIONS, answered for another cell. Each runs in the
  // realm the caller names, and throws for a realm this service does not
  // have (the channel answers the caller 500, STS-CELL-0036).
  // -------------------------------------------------------------------------
  private static inRealm<T>(realmId: unknown, fn: () => T): T {
    log.debug("Entering GnapCells.inRealm().");
    const id = String(realmId || '');
    const realm = realms.get(id) || (id ? null : realms.get(realms.DEFAULT_ID));
    if (!realm) {
      log.debug("Leaving GnapCells.inRealm(). No such realm.");
      throw new Error(errorCodes.tag('STS-CELL-0165') + 'gnap: no realm "' +
                      id + '" here.');
    }
    let out: T;
    realms.run(realm, function () {
      out = fn();
    });
    log.debug("Leaving GnapCells.inRealm().");
    return out;
  }

  /**
   * `gnap-locate`: whether this cell holds an access token (by the digest of
   * its value), a live user code, or a user reference (by its digest).
   *
   * @param body - `{ realm, kind, value }`
   * @returns `{ held }`
   */
  locate(body: any): { held: boolean } {
    log.debug("Entering GnapCells.locate().");
    const kind = String((body && body.kind) || '');
    const value = String((body && body.value) || '');
    const held = GnapCells.inRealm(body && body.realm, function () {
      if (!value) {
        return false;
      }
      if (kind === 'token') {
        return store.holdsTokenDigest(value);
      }
      if (kind === 'user-code') {
        return !!store.grantByUserCode(value);
      }
      if (kind === 'user-ref') {
        return store.holdsUserRefDigest(value);
      }
      throw new Error(errorCodes.tag('STS-CELL-0165') + 'gnap: nothing ' +
                      'called "' + kind + '" is located between cells.');
    });
    log.debug("Leaving GnapCells.locate(). " + held);
    return { held: held };
  }

  /**
   * `gnap-surrender-grant`: hands a grant waiting at an interaction handle to
   * the cell the resource owner's browser is pinned to, and forgets it here.
   *
   * @param body - `{ realm, key, to }`
   * @returns a promise of `{ bundle }`, or `{ why }` when it is not handed
   *   over
   */
  surrender(body: any): Promise<any> {
    log.debug("Entering GnapCells.surrender().");
    const self = this;
    const to = String((body && body.to) || '');
    const key = String((body && body.key) || '');
    if (!to || to === cells.id() || !cells.get(to) ||
        !/^(approve|redirect|app):/.test(key)) {
      log.debug("Leaving GnapCells.surrender(). Malformed.");
      return Promise.reject(new Error(errorCodes.tag('STS-CELL-0165') +
        'gnap: a grant can be handed only to another cell of this service, ' +
        'by an interaction handle.'));
    }
    const out: any = GnapCells.inRealm(body.realm, function () {
      const grant = store.grantByInteraction(key);
      if (!grant) {
        return { why: 'no grant waits at that handle here' };
      }
      if ((grant.tokens && grant.tokens.length) || !grant.interaction ||
          grant.state !== store.STATE.PENDING) {
        return { why: 'the grant is not waiting for its resource owner, or ' +
                      'has issued tokens, which stay where they were minted' };
      }
      const bundle = store.exportGrant(grant);
      store.forgetGrant(bundle);
      const keys = [grant.id].concat(Object.keys(bundle.interactions));
      const until = Math.max(Number(grant.expiresAt) || 0,
                             helpers.nowSec()) + MOVED_GRACE_S;
      self.recordMove(keys, to, until);
      return { bundle: bundle, keys: keys, until: until };
    });
    if (!out.bundle) {
      log.debug("Leaving GnapCells.surrender(). Not handed over.");
      return Promise.resolve({ why: out.why });
    }
    log.info('gnap: a grant waiting for its resource owner was handed to ' +
             'cell "' + to + '", where the browser signing in is pinned ' +
             '(#98 D9); its continuation is forwarded there.');
    // EVERY OTHER CELL IS TOLD, so a continuation reaching any of them is
    // sent to the new cell in one hop. Not awaited by the pinned cell's
    // answer: a cell that has not heard relays by the id's tag to this
    // cell, which forwards.
    const channel = require('../common/cell_channel');
    const realm = String(body.realm || '');
    cells.peers().filter(function (peer: any) {
      return peer.id !== to;
    }).forEach(function (peer: any) {
      channel.call(peer.id, 'gnap-grant-moved', { realm: realm,
                                                  keys: out.keys, to: to,
                                                  until: out.until })
        .then(null, function (err: any) {
          log.warn(errorCodes.tag('STS-CELL-0164') + 'gnap: cell "' +
                   peer.id + '" could not be told a grant moved to cell "' +
                   to + '" (' + ((err && err.message) || err) + '); a ' +
                   'continuation it receives goes to this cell by the ' +
                   'grant\'s tag and is forwarded from here.');
        });
    });
    log.debug("Leaving GnapCells.surrender(). Handed over.");
    return Promise.resolve({ bundle: out.bundle });
  }

  /**
   * `gnap-grant-moved`: records where a grant another cell handed over went.
   *
   * @param body - `{ realm, keys, to, until }`
   * @returns `{ recorded }`
   */
  moved(body: any): { recorded: boolean } {
    log.debug("Entering GnapCells.moved().");
    const self = this;
    const to = String((body && body.to) || '');
    const keys = Array.isArray(body && body.keys)
      ? body.keys.map(String).slice(0, 16) : [];
    const until = Number(body && body.until) || 0;
    if (!to || !cells.get(to) || !keys.length || until <= helpers.nowSec()) {
      log.debug("Leaving GnapCells.moved(). Nothing to record.");
      return { recorded: false };
    }
    if (to === cells.id()) {
      // This cell holds it now; nothing to forward.
      log.debug("Leaving GnapCells.moved(). It is here.");
      return { recorded: false };
    }
    GnapCells.inRealm(body.realm, function () {
      self.recordMove(keys, to, until);
    });
    log.debug("Leaving GnapCells.moved().");
    return { recorded: true };
  }

  /**
   * `gnap-return-grant`: takes back a grant this cell handed to another one,
   * which could not record it (#1590 Q5). Only from the cell it was handed
   * to, and only while this cell's forwarding rows still say so; the other
   * cells are told it is here again.
   *
   * @param body - `{ realm, bundle }`
   * @param peer - the calling cell
   * @returns `{ returned: true }`, or `{ why }` when it is not taken back
   */
  returnGrant(body: any, peer: string): any {
    log.debug("Entering GnapCells.returnGrant(). from " + peer);
    const bundle = body && body.bundle;
    const grant = bundle && bundle.grant;
    if (!peer || !cells.get(peer) || !grant || !grant.id ||
        !bundle.interactions || typeof bundle.interactions !== 'object') {
      log.debug("Leaving GnapCells.returnGrant(). Malformed.");
      return Promise.reject(new Error(errorCodes.tag('STS-CELL-0165') +
        'gnap: a grant can be handed back only by another cell of this ' +
        'service, whole.'));
    }
    const keys = [String(grant.id)].concat(Object.keys(bundle.interactions));
    const out: any = GnapCells.inRealm(body.realm, function () {
      if (store.getGrant(String(grant.id))) {
        return { returned: true, again: true };
      }
      const handed = keys.every(function (key: string) {
        const row = movedGrants.get(key);
        return row && String(row.cell) === peer;
      });
      if (!handed) {
        return { why: 'this cell did not hand that grant to cell "' + peer +
                      '"' };
      }
      store.importGrant(bundle);
      keys.forEach(function (key: string) {
        movedGrants.delete(key);
      });
      return { returned: true };
    });
    if (out.why) {
      log.warn(errorCodes.tag('STS-CELL-0217') + 'gnap: cell "' + peer +
               '" handed back a grant this cell did not hand to it; it is ' +
               'not taken.');
      log.debug("Leaving GnapCells.returnGrant(). Refused.");
      return Promise.resolve({ why: out.why });
    }
    if (!out.again) {
      log.info('gnap: a grant handed to cell "' + peer + '" came back, ' +
               'which could not record it (#1590); it is served here again.');
      const channel = require('../common/cell_channel');
      const until = Math.max(Number(grant.expiresAt) || 0,
                             helpers.nowSec()) + MOVED_GRACE_S;
      cells.peers().filter(function (one: any) {
        return one.id !== peer;
      }).forEach(function (one: any) {
        channel.call(one.id, 'gnap-grant-moved', {
          realm: String(body.realm || ''), keys: keys, to: cells.id(),
          until: until })
          .then(null, function (err: any) {
            log.warn(errorCodes.tag('STS-CELL-0164') + 'gnap: cell "' +
                     one.id + '" could not be told a grant came back here ' +
                     '(' + ((err && err.message) || err) + '); a ' +
                     'continuation it receives goes to cell "' + peer +
                     '", which forwards it by the grant\'s tag.');
          });
      });
    }
    log.debug("Leaving GnapCells.returnGrant().");
    return Promise.resolve({ returned: true });
  }
}

const gnapCells = new GnapCells();

// The three questions another cell asks this one (#98 fan-out). Registered
// when this module is loaded, as `oauth-oidc/par.ts` registers its own; the
// channel is a library and registering binds nothing.
const channelForOps = require('../common/cell_channel');
channelForOps.registerOp('gnap-locate', function (body: any) {
  return gnapCells.locate(body);
}, { reads: true });
channelForOps.registerOp('gnap-surrender-grant', function (body: any) {
  return gnapCells.surrender(body);
}, { reads: true });
channelForOps.registerOp('gnap-grant-moved', function (body: any) {
  return gnapCells.moved(body);
});
channelForOps.registerOp('gnap-return-grant',
  function (body: any, ctx: any) {
    return gnapCells.returnGrant(body, String((ctx && ctx.peer) || ''));
  }, { reads: true });

// The pull as a remote act (#1590 Q5): see pull(). The bundle is sealed in
// the intent row under the process's durable key-encryption key where it
// has one, as federation seals a partner's token; in clear where it has
// none, as the grant itself is held.
remoteIntents.define(GNAP_PULL_INTENT, {
  title: 'A GNAP grant taken over from the cell that minted it',
  recover: function (row: any, secret: string) {
    return GnapCells.recoverPull(row, secret);
  },
  seal: function (text: string) {
    return GnapCells.sealBundle(text);
  },
  open: function (text: string) {
    return GnapCells.openBundle(text);
  }
});

/**
 * Where a GNAP request is served in a service deployed as cells (#98): the
 * placement of each door, and the operations the other cells ask.
 * @namespace
 */
export = {
  GnapCells: GnapCells,
  stays: GnapCells.stays,
  placeGrantRequest: (req: any, res: any): Promise<boolean> =>
    gnapCells.placeGrantRequest(req, res),
  placeContinuation: (req: any, res: any, grantId: string): Promise<boolean> =>
    gnapCells.placeContinuation(req, res, grantId),
  placeInteraction: (req: any, res: any, key: string): Promise<boolean> =>
    gnapCells.placeInteraction(req, res, key),
  placeUserCode: (req: any, res: any, code: string): Promise<boolean> =>
    gnapCells.placeUserCode(req, res, code),
  placeToken: (req: any, res: any, value: string,
               reason: string): Promise<boolean> =>
    gnapCells.placeToken(req, res, value, reason),
  placeIntrospection: (req: any, res: any): Promise<boolean> =>
    gnapCells.placeIntrospection(req, res),
  placeResourceServer: (req: any, res: any): boolean =>
    gnapCells.placeResourceServer(req, res),
  locate: (body: any) => gnapCells.locate(body),
  surrender: (body: any): Promise<any> => gnapCells.surrender(body),
  moved: (body: any) => gnapCells.moved(body),
  returnGrant: (body: any, peer: string): Promise<any> =>
    gnapCells.returnGrant(body, peer),
  GNAP_PULL_INTENT: GNAP_PULL_INTENT,
  subjectHint: GnapCells.subjectHint,
  userReferences: GnapCells.userReferences,
  jwsJti: GnapCells.jwsJti
};
