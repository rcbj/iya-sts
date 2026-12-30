// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: client_id_service.ts
//
// ===========================================================================
// CLIENT ID METADATA DOCUMENTS THIS REALM PUBLISHES FOR DEVELOPERS
// (draft-ietf-oauth-client-id-metadata-document-03, section 10.13 and
// Appendix A, a "CIMD Service", #3516).
//
// A developer whose client runs on their own machine has no public https
// address to put a document at. An administrator publishes one here, and the
// developer is given its URL as a client_id. `GET
// /oauth2/client-documents/{id}` serves it, to this realm's authorization
// server and to any other.
//
//   * **AN ADMINISTRATOR PUBLISHES, NOBODY ELSE.** The draft says such a
//     service is static client registration by another name, so it is behind
//     the same gate as the application register. There is no open form.
//   * **IT ENDS.** Every document has an expiry
//     (`oauth2.clientIdMetadataServiceDays`), checked at each read.
//   * **IT IS SHOWN AS WHAT IT IS.** The sign-in and consent pages say a
//     client from here is under development (`ClientIdMetadata.displayOf()`),
//     whatever `oauth2.clientIdMetadataReviewed` lists.
//   * **THIS REALM READS THE ROW AND NEVER DIALS ITSELF** for one.
//
// A LEAF: `helpers`, `config`, `realms`, `crypto` and the constants, because
// `client_id_url.ts` asks it whether a URL is one of its own.
// ===========================================================================

import helpers = require('../common/helpers');
import config = require('../common/config');
import realms = require('../common/realms');
import stsCrypto = require('../common/crypto');
import OauthOidcProperties = require('./properties');

const { log } = helpers;

type Json = any;

const PATH = '/oauth2/client-documents/';

// id -> { v, id, url, document, createdAt, createdBy, expiresAt }. An id is
// used once, so a removed one is ended for good.
const published = realms.map({ persist: 'oauth2.clientIdService',
                               tombstone: true });

/**
 * The documents a realm publishes for clients under development.
 */
class ClientIdService {
  /** The path a document is served under, ending in a slash. */
  static readonly PATH = PATH;

  /**
   * Whether the ambient realm publishes documents.
   *
   * @returns true when the service is on
   */
  static enabled(): boolean {
    log.debug("Entering ClientIdService.enabled().");
    const on = config.value('oauth2.clientIdMetadataService') === true;
    log.debug("Leaving ClientIdService.enabled(). " + on);
    return on;
  }

  /**
   * The live document published under an id.
   *
   * @param id - the id
   * @returns its row, or null when there is none, it ended, or the service
   *   is off
   */
  static get(id: string): Json {
    log.debug("Entering ClientIdService.get().");
    const row = ClientIdService.enabled() ? published.get(String(id)) : null;
    const live = !!row && Number(row.expiresAt) > Date.now();
    log.debug("Leaving ClientIdService.get(). " + live);
    return live ? row : null;
  }

  /**
   * The live document published at a URL, compared as written.
   *
   * @param url - the client_id
   * @returns its row, or null
   */
  static at(url: string): Json {
    log.debug("Entering ClientIdService.at().");
    const text = String(url || '');
    const from = text.lastIndexOf(PATH);
    const row = from < 0 ? null
      : ClientIdService.get(text.slice(from + PATH.length));
    log.debug("Leaving ClientIdService.at().");
    return row && row.url === text ? row : null;
  }

  /**
   * Publishes a document, giving it a client_id at this realm.
   *
   * @param base - the realm's base URL
   * @param document - the document, already checked, without a client_id
   * @param actor - who published it
   * @returns the row, or null when the realm publishes as many as it may
   */
  static publish(base: string, document: Json, actor: string): Json {
    log.debug("Entering ClientIdService.publish().");
    const now = Date.now();
    if (published.size >= OauthOidcProperties.CLIENT_DOCUMENTS_PUBLISHED) {
      log.debug("Leaving ClientIdService.publish(). Full.");
      return null;
    }
    const id = stsCrypto.randomBytes(16).toString('base64url');
    const url = base + PATH + id;
    const days = Number(config.value('oauth2.clientIdMetadataServiceDays'));
    const row = { v: 1, id: id, url: url,
                  document: Object.assign({}, document, { client_id: url }),
                  createdAt: now, createdBy: String(actor || ''),
                  expiresAt: now + days * OauthOidcProperties.DAY_MS };
    published.set(id, row);
    log.debug("Leaving ClientIdService.publish(). " + id);
    return row;
  }

  /**
   * Takes a published document away.
   *
   * @param url - its client_id
   * @returns true when one was there
   */
  static remove(url: string): boolean {
    log.debug("Entering ClientIdService.remove().");
    const text = String(url || '');
    const id = text.slice(text.lastIndexOf('/') + 1);
    const row = published.get(id);
    const gone = !!row && row.url === text && published.delete(id);
    log.debug("Leaving ClientIdService.remove(). " + gone);
    return gone;
  }

  /**
   * Every document the ambient realm holds, for the console.
   *
   * @returns the rows, the newest first
   */
  static list(): Json[] {
    log.debug("Entering ClientIdService.list().");
    const rows: Json[] = [];
    published.forEach(function (row: Json): void {
      rows.push(row);
    });
    rows.sort(function (a: Json, b: Json): number {
      return Number(b.createdAt) - Number(a.createdAt);
    });
    log.debug("Leaving ClientIdService.list(). " + rows.length);
    return rows;
  }

  /**
   * Removes the documents that ended, for the clean-up job.
   *
   * @returns how many were removed
   */
  static removeEnded(): number {
    log.debug("Entering ClientIdService.removeEnded().");
    const now = Date.now();
    const ended = ClientIdService.list().filter(function (row: Json) {
      return !(Number(row.expiresAt) > now);
    });
    ended.forEach(function (row: Json): void {
      published.delete(row.id);
    });
    log.debug("Leaving ClientIdService.removeEnded(). " + ended.length);
    return ended.length;
  }
}

export = ClientIdService;
