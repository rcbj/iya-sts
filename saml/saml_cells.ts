// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: saml_cells.ts
//
// ---------------------------------------------------------------------------
// WHERE A SAML BACK-CHANNEL REQUEST IS ANSWERED, IN A SERVICE DEPLOYED AS
// CELLS (#98 D10, 2026-09-28).
//
// Both SOAP endpoints of both profiles — `/saml2/ars`, `/saml2/aa` and
// `/saml11/responder` — are called by a service provider's SERVER, which
// resolves the public name to the cell nearest IT. What they ask about lives
// in one cell: an artifact where it was minted, a session where it is held.
// This library is how each handler finds that cell before it authenticates,
// counts or spends anything, and `common/cell_placement.ts`'s
// `relayToCell()` sends the whole request there.
//
// **AN ARTIFACT CARRIES ITS CELL INSIDE ITS HANDLE.** The two artifact
// layouts are fixed — a service provider decodes them by length and reads
// SourceID to find the issuer — so no tag can be appended to one. The last
// four bytes of the 20-byte MessageHandle (2.0) or AssertionHandle (1.1) are
// the minting cell's short keyed tag instead (`cell_locator.ts`'s
// `stampBytes()`, which argues the length and what a shorter tag is weaker
// at); sixteen random bytes remain, the floor saml-bindings-2.0-os section
// 3.6.4 sets. `stampHandle()` and `artifactCell()` are the two halves.
//
// **A QUERY IS ANSWERED WHERE THE SESSION THAT GAVE THE NameID IS HELD.**
// Neither attribute authority answers about a PERSON: each answers about the
// subject of a live session that gave the asking party exactly that NameID
// (`saml2ServiceProviders[sp].nameId`, `saml11RelyingParties[rp].nameId`).
// That is what makes a transient or persistent NameID answerable at all, and
// it is also why the person's home cell is the wrong question: a transient
// NameID maps to nobody outside the session that minted it, a persistent one
// is a keyed derivation no index is kept for, and a session may be held away
// from home where the transfer policy lets it (D4). So the handler looks here
// first, and only when no session here matches asks every peer
// (`saml-session-holder`) and relays to the first that holds one. A NameID no
// cell holds a session for is refused where it arrived, as it always was.
//
// A LIBRARY: no route. It registers its one inter-cell operation at load,
// which binds and dials nothing (`common/cell_channel.ts` keeps a map).
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import cells = require('../common/cells');
import cellLocator = require('../common/cell_locator');

const log = helpers.log;

// The inter-cell operation a query's handler asks every peer.
const HOLDER_OP = 'saml-session-holder';
// The length of an artifact's handle, in both profiles.
import SamlProperties = require('./properties');
import SamlModel = require('./saml_model');
const HANDLE_BYTES = SamlProperties.HANDLE_BYTES;

/**
 * A question put to a cell: does it hold a live session that gave `party`
 * the NameID `nameId`, in `profile`?
 */
interface HolderQuestion {
  realm: string;
  profile: string;
  party: string;
  nameId: string;
  // The Format the query names, '' for any (#2767). A peer of an earlier
  // build neither sends nor reads it, and is asked by the value alone.
  nameIdFormat?: string;
}

// The Format that names no format (saml-core-2.0-os section 8.3.1).
const UNSPECIFIED = SamlModel.term('saml2.nameIdFormat', 'unspecified');

/**
 * Where a SAML back-channel request is answered in a service deployed as
 * cells: the artifact handle's tag, and the cell holding a query's session.
 */
class SamlCells {
  /**
   * Stamps this cell's tag into a freshly drawn artifact handle. In
   * single-cell mode the handle is returned as it is.
   *
   * @param handle - twenty random bytes
   * @returns the handle to put in the artifact
   */
  static stampHandle(handle: Buffer): Buffer {
    log.debug("Entering SamlCells.stampHandle().");
    log.debug("Leaving SamlCells.stampHandle().");
    return cellLocator.stampBytes(handle, cellLocator.SAML_HANDLE_TAG_BYTES);
  }

  /**
   * The OTHER cell that minted an artifact, read from its handle.
   *
   * @param artifact - the artifact as it travels (base64)
   * @param length - the artifact's length in bytes: 44 for SAML 2.0, 42 for
   *   SAML 1.1
   * @returns the cell id, or '' when it is this cell's, unreadable, or the
   *   service is single-cell
   */
  static artifactCell(artifact: string, length: number): string {
    log.debug("Entering SamlCells.artifactCell().");
    if (!cells.isMulti()) {
      log.debug("Leaving SamlCells.artifactCell(). Single-cell.");
      return '';
    }
    const bytes = Buffer.from(String(artifact || '').trim(), 'base64');
    if (bytes.length !== length) {
      log.debug("Leaving SamlCells.artifactCell(). Not an artifact.");
      return '';
    }
    const at = cellLocator.elsewhereBytes(bytes.subarray(length -
                                                         HANDLE_BYTES),
                                          cellLocator.SAML_HANDLE_TAG_BYTES);
    log.debug("Leaving SamlCells.artifactCell(). " + (at || 'here'));
    return at;
  }

  // The live sessions HERE that gave `party` the NameID `nameId`, under the
  // Format asked for where the query names one and the session recorded one
  // (#2767): the attribute authority compares both (#2744), so a cell that
  // holds the value under another Format must not keep the query from the
  // cell that can answer it.
  private static holds(question: HolderQuestion): boolean | null {
    log.debug("Entering SamlCells.holds().");
    if (!question.nameId) {
      log.debug("Leaving SamlCells.holds(). Nobody.");
      return false;
    }
    const authn = require('../authn/authn');
    const field = question.profile === 'saml11' ? 'saml11RelyingParties'
                                                : 'saml2ServiceProviders';
    const asked = String(question.nameIdFormat || '');
    const found = authn.sessionsMatching(function (s: any) {
      const there = (s && s[field] || {})[question.party];
      return !!there && there.nameId === question.nameId &&
             (!asked || asked === UNSPECIFIED || !there.nameIdFormat ||
              there.nameIdFormat === asked) &&
             !authn.sessionEnded(s);
    });
    // Null is unread. False would tell the asker this cell does not
    // hold the NameID, and the query would be refused here.
    if (found == null) {
      log.debug("Leaving SamlCells.holds(). Unread.");
      return null;
    }
    log.debug("Leaving SamlCells.holds(). " + found.length);
    return found.length > 0;
  }

  /**
   * Whom a query is answered about: the person of the session that gave the
   * NameID, once their home cell confirms them (#98 D6), by the name they
   * have now. A query carries no cookie, so nothing asked before this.
   *
   * @param user - the session's user, or `{ username }` where a query names
   *   somebody by it
   * @returns `username`; or `why` nothing is answered, with `unread` where
   *   that is for now
   */
  static async subjectNow(user: any): Promise<{ username: string,
                                                why?: string,
                                                unread?: boolean }> {
    log.debug("Entering SamlCells.subjectNow().");
    const said = String((user && user.username) || '');
    const sub = String((user && user.sub) || '');
    const known = /^urn:uuid:/i.test(sub) && helpers.hasSubjectResolver();
    const home = await require('../common/cell_sessions').confirmSubject(
      realms.currentId(), known ? sub : said, true);
    if (!home.ok) {
      log.debug("Leaving SamlCells.subjectNow(). Home.");
      return { username: '', unread: !!home.unanswered,
               why: String(home.why || 'their home cell refused them') };
    }
    let now = said;
    try {
      now = known ? String(helpers.nameForSubjectOrThrow(sub) || '') : said;
    } catch (e) {
      log.debug("Caught in SamlCells.subjectNow(): " +
                ((e && (e as Error).message) || e));
      log.debug("Leaving SamlCells.subjectNow(). Unread.");
      return { username: '', unread: true,
               why: 'the person could not be looked up' };
    }
    log.debug("Leaving SamlCells.subjectNow(). " + !!now);
    return now ? { username: now }
      : { username: '', why: 'the person is no longer held here' };
  }

  /**
   * Answers another cell's `saml-session-holder` question.
   *
   * @param body - `{ realm, profile, party, nameId }`
   * @returns `{ holds }`
   * @throws an Error for an unknown realm
   */
  static answer(body: any): { holds: boolean } {
    log.debug("Entering SamlCells.answer().");
    const realmId = String((body && body.realm) || '');
    const realm = realmId ? realms.get(realmId)
                          : realms.get(realms.DEFAULT_ID);
    if (!realm) {
      log.debug("Leaving SamlCells.answer(). No realm.");
      throw new Error('no such realm');
    }
    const question: HolderQuestion = {
      realm: realmId, profile: String(body.profile || ''),
      party: String(body.party || ''), nameId: String(body.nameId || ''),
      nameIdFormat: String(body.nameIdFormat || '')
    };
    let holds: boolean | null = false;
    realms.run(realm, function () {
      holds = SamlCells.holds(question);
    });
    // A throw is a peer the asker could not reach. { holds: false } would
    // say this cell looked and does not hold the NameID.
    if (holds == null) {
      log.debug("Leaving SamlCells.answer(). Unread.");
      throw new Error('the sessions could not be read');
    }
    log.debug("Leaving SamlCells.answer(). " + holds);
    return { holds: holds };
  }

  /**
   * Finds the OTHER cell holding the live session a query names, when no
   * session here does.
   *
   * @param req - the request (a relayed one is never placed again)
   * @param profile - 'saml2' or 'saml11'
   * @param party - the asking service provider or relying party
   * @param nameId - the NameID the query names
   * @param nameIdFormat - the Format it names, '' or absent for any
   * @returns a promise of the cell id, or '' to answer here
   */
  static sessionHolder(req: any, profile: string, party: string,
                       nameId: string,
                       nameIdFormat?: string): Promise<string> {
    log.debug("Entering SamlCells.sessionHolder().");
    const question: HolderQuestion = {
      realm: realms.currentId(), profile: profile, party: String(party || ''),
      nameId: String(nameId || ''), nameIdFormat: String(nameIdFormat || '')
    };
    // Single-cell, a relay, or a query that names nobody is answered
    // here without a read. Null from holds() is falsy, so it has to be
    // told apart before the boolean: otherwise an unread page searches
    // peers and then says this cell does not hold the NameID.
    if (!cells.isMulti() || (req && req.stsCellRelay) || !question.nameId ||
        !question.party) {
      log.debug("Leaving SamlCells.sessionHolder(). Here.");
      return Promise.resolve('');
    }
    const here = SamlCells.holds(question);
    if (here == null) {
      log.debug("Leaving SamlCells.sessionHolder(). Unread.");
      return Promise.reject(new Error('the sessions could not be read'));
    }
    if (here) {
      log.debug("Leaving SamlCells.sessionHolder(). Here.");
      return Promise.resolve('');
    }
    const channel = require('../common/cell_channel');
    const asks = cells.peers().map(function (peer) {
      return channel.call(peer.id, HOLDER_OP, question)
        .then(function (answer: any) {
          return answer && answer.holds ? peer.id : '';
        }, function (err: any) {
          log.warn(errorCodes.tag('STS-CELL-0121') + 'saml: cell "' +
                   peer.id + '" could not be asked whether it holds the ' +
                   'session a ' + profile + ' query names (' +
                   ((err && err.message) || err) + '); the query is ' +
                   'answered without it.');
          return '';
        });
    });
    log.debug("Leaving SamlCells.sessionHolder(). Asking " + asks.length +
              " peer(s).");
    return Promise.all(asks).then(function (found: string[]) {
      return found.filter(Boolean)[0] || '';
    });
  }
}

require('../common/cell_channel').registerOp(HOLDER_OP, function (body: any) {
  return SamlCells.answer(body);
}, { reads: true });

/**
 * Where a SAML back-channel request is answered in a service deployed as
 * cells (#98 D10). A library: no route.
 * @namespace
 */
export = {
  SamlCells: SamlCells,
  HOLDER_OP: HOLDER_OP,
  stampHandle: SamlCells.stampHandle,
  artifactCell: SamlCells.artifactCell,
  sessionHolder: SamlCells.sessionHolder,
  subjectNow: SamlCells.subjectNow,
  answer: SamlCells.answer
};
