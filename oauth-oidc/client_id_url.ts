// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: client_id_url.ts
//
// ===========================================================================
// A client_id THAT IS THE URL OF A DOCUMENT, AND WHICH OF THEM A REALM
// ACCEPTS (draft-ietf-oauth-client-id-metadata-document-03, #3516).
//
// The rules of the identifier (section 3), the administrator's list
// (`oauth2.clientIdMetadataAllowed`) and the two questions the application
// register asks of a client it holds: is the feature on in this realm, and
// is this client's URL still on the list. The fetch, the checks of the
// document and the cache are `client_id_metadata.ts`'s.
//
// **A URL IS COMPARED AS IT IS WRITTEN AND NEVER NORMALIZED** (section 3,
// RFC 3986 section 6.2.1). So one that a URL parser would rewrite (an upper
// case host, a default port written out, a dot segment, an unescaped
// character) is REFUSED rather than rewritten: two spellings of one address
// would otherwise be two clients, or one client under a name nobody listed.
//
// **A REALM MAY ACCEPT ANY PUBLISHER** (`oauth2.clientIdMetadataAnyPublisher`,
// off, #3716), which is what lets a Model Context Protocol client nobody here
// has heard of start. A client accepted by that setting alone is UNLISTED
// (`unlisted()`), and everything that treats it more strictly asks that one
// question: it is asked about every time whatever the consent settings say,
// may use the authorization code flow and nothing else, is counted against a
// share of the realm's limit, and no document is fetched from an internal
// address while the setting is on.
//
// A LEAF: `helpers`, `config`, the constants and `client_id_service.ts`.
// `common/applications.js` requires it on `app.js`'s chain, so it may not
// reach further.
// ===========================================================================

import helpers = require('../common/helpers');
import config = require('../common/config');
import ClientIdService = require('./client_id_service');
import OauthOidcProperties = require('./properties');

const { log } = helpers;

const ALLOWED = 'oauth2.clientIdMetadataAllowed';
const REVIEWED = 'oauth2.clientIdMetadataReviewed';
const ANY_PUBLISHER = 'oauth2.clientIdMetadataAnyPublisher';
// A host name or an IP literal. The URL parser takes other characters, `*`
// among them, and none of them is a host anybody publishes a document at.
const HOST = /^([a-z0-9_-]+(\.[a-z0-9_-]+)*|\[[0-9a-f:.]+\])$/;
// Every host under a domain of at least two labels, on the default port. It
// is an entry of the REVIEWED list only: what is ACCEPTED is named exactly.
const WILDCARD = /^https:\/\/\*\.([a-z0-9-]+(?:\.[a-z0-9-]+)+)$/;

/**
 * The rules of a client identifier that is a URL, and the realm's list of
 * the ones it accepts.
 */
class ClientIdUrl {
  /** What `appRegisteredBy` says of a client registered from a document. */
  static readonly REGISTERED_BY = 'client-id-metadata-document';

  /**
   * Says whether a client_id has the form this draft gives a document's URL,
   * whether or not it is a valid one.
   *
   * @param id - the client_id
   * @returns true when it starts with the https scheme
   */
  static looksLike(id: unknown): boolean {
    log.debug("Entering ClientIdUrl.looksLike().");
    const out = typeof id === 'string' && /^https:\/\//i.test(id);
    log.debug("Leaving ClientIdUrl.looksLike(). " + out);
    return out;
  }

  /**
   * Checks a client_id against section 3's rules for a Client Identifier
   * URL.
   *
   * @param id - the client_id
   * @returns '' when it is one, or why it is not
   */
  static problem(id: unknown): string {
    log.debug("Entering ClientIdUrl.problem().");
    const text = typeof id === 'string' ? id : '';
    let why = '';
    let url: URL | null = null;
    try {
      url = new URL(text);
    } catch (e) {
      log.debug("Caught in ClientIdUrl.problem(): " +
                ((e && e.message) || e));
      url = null;
    }
    if (text.length > OauthOidcProperties.CLIENT_ID_URL_MAX) {
      why = 'it is longer than ' + OauthOidcProperties.CLIENT_ID_URL_MAX +
        ' characters';
    } else if (!url || url.protocol !== 'https:') {
      why = 'it is not an https URL';
    } else if (!HOST.test(url.hostname)) {
      why = 'its host is not a host name';
    } else if (text.indexOf('#') >= 0) {
      why = 'it has a fragment';
    } else if (url.username || url.password ||
               /^https:\/\/[^/?#]*@/i.test(text)) {
      why = 'it has a user name or password';
    } else if (url.pathname === '/' || url.pathname === '') {
      why = 'it has no path';
    } else if (/\/(\.|%2e){1,2}(\/|\?|$)/i.test(text)) {
      why = 'it has a dot segment in its path';
    } else if (url.href !== text) {
      why = 'it is not written in its normal form';
    }
    log.debug("Leaving ClientIdUrl.problem(). " + (why || 'fine'));
    return why;
  }

  /**
   * Checks one entry of the list: an exact client_id URL, or an origin.
   *
   * @param entry - the entry
   * @returns '' when it may be on the list, or why it may not
   */
  static entryProblem(entry: string): string {
    log.debug("Entering ClientIdUrl.entryProblem().");
    let origin = '';
    try {
      const url = new URL(entry);
      origin = url.protocol === 'https:' && HOST.test(url.hostname)
        ? url.origin : '';
    } catch (e) {
      log.debug("Caught in ClientIdUrl.entryProblem(): " +
                ((e && e.message) || e));
      origin = '';
    }
    const why = origin && origin === entry ? ''
      : ClientIdUrl.problem(entry);
    log.debug("Leaving ClientIdUrl.entryProblem(). " + (why || 'fine'));
    return why;
  }

  /**
   * The rule `config.addWriteRule()` asks of every write of either list.
   *
   * @param key - the setting written
   * @param parsed - its value, parsed
   * @returns `{ problem, code }` for a refusal, or null
   */
  static writeRule(key: string, parsed: unknown):
      { problem: string; code: string } | null {
    log.debug("Entering ClientIdUrl.writeRule(). " + key);
    if (key !== ALLOWED && key !== REVIEWED) {
      log.debug("Leaving ClientIdUrl.writeRule(). Not ours.");
      return null;
    }
    const bad = ([] as unknown[]).concat(parsed || []).map(String)
      .filter(function (entry: string): boolean {
        return ClientIdUrl.entryProblem(entry) !== '' &&
          !(key === REVIEWED && WILDCARD.test(entry));
      })[0];
    log.debug("Leaving ClientIdUrl.writeRule(). " +
              (bad ? 'Refused.' : 'Taken.'));
    return bad ? {
      problem: key + ' is refused: "' + bad.slice(0, 80) + '" is ' +
        'neither an https origin (https://apps.example.com) nor an exact ' +
        'client_id URL: ' + ClientIdUrl.entryProblem(bad) + '.',
      code: 'STS-OAUTH-1118' } : null;
  }

  /**
   * Whether the ambient realm accepts Client ID Metadata Documents at all.
   *
   * @returns true when the realm has turned them on
   */
  static enabled(): boolean {
    log.debug("Entering ClientIdUrl.enabled().");
    const on = config.value('oauth2.clientIdMetadataDocuments') === true;
    log.debug("Leaving ClientIdUrl.enabled(). " + on);
    return on;
  }

  /**
   * Whether the ambient realm accepts one client_id: documents are on, the
   * URL is a valid one, and either the administrator's list names it or its
   * origin, or the realm accepts any publisher. An empty list accepts none.
   *
   * @param id - the client_id
   * @returns true when it is accepted
   */
  static accepts(id: string): boolean {
    log.debug("Entering ClientIdUrl.accepts().");
    const out = ClientIdUrl.named(id) || ClientIdUrl.unlisted(id);
    log.debug("Leaving ClientIdUrl.accepts(). " + out);
    return out;
  }

  /**
   * Whether the ambient realm accepts documents from publishers nobody
   * listed.
   *
   * @returns true when documents are on and so is the setting
   */
  static anyPublisher(): boolean {
    log.debug("Entering ClientIdUrl.anyPublisher().");
    const on = ClientIdUrl.enabled() && config.value(ANY_PUBLISHER) === true;
    log.debug("Leaving ClientIdUrl.anyPublisher(). " + on);
    return on;
  }

  /**
   * Whether a client_id is accepted ONLY because the realm accepts any
   * publisher: no administrator named it, its origin, or published it.
   *
   * @param id - the client_id
   * @returns true for such a client
   */
  static unlisted(id: string): boolean {
    log.debug("Entering ClientIdUrl.unlisted().");
    // A query is refused as it is for a listed origin, below.
    const out = ClientIdUrl.anyPublisher() &&
      ClientIdUrl.problem(id) === '' && id.indexOf('?') < 0 &&
      !ClientIdUrl.named(id);
    log.debug("Leaving ClientIdUrl.unlisted(). " + out);
    return out;
  }

  /**
   * Whether an administrator named one client_id: documents are on, the URL
   * is a valid one, and `oauth2.clientIdMetadataAllowed` names it or its
   * origin, or this realm publishes its document.
   *
   * @param id - the client_id
   * @returns true when it is named
   */
  static named(id: string): boolean {
    log.debug("Entering ClientIdUrl.named().");
    if (!ClientIdUrl.enabled() || ClientIdUrl.problem(id) !== '') {
      log.debug("Leaving ClientIdUrl.named(). Off, or not such a URL.");
      return false;
    }
    const origin = new URL(id).origin;
    const list = ClientIdUrl.listOf(ALLOWED);
    // A QUERY IS THE CALLER'S TO WRITE (sections 3 and 4.5: it SHOULD NOT be
    // there, and what it says must not shape the document), so an origin
    // does not accept a URL that has one. An exact entry does.
    // And a document this realm publishes for a developer needs no entry:
    // an administrator made it.
    const out = list.indexOf(id) >= 0 || !!ClientIdService.at(id) ||
      (id.indexOf('?') < 0 && list.indexOf(origin) >= 0);
    log.debug("Leaving ClientIdUrl.named(). " + out);
    return out;
  }

  // One of this file's lists in the ambient realm, as strings.
  private static listOf(key: string): string[] {
    log.debug("Entering ClientIdUrl.listOf(). " + key);
    log.debug("Leaving ClientIdUrl.listOf().");
    return ([] as unknown[]).concat(config.value(key) || []).map(String);
  }

  /**
   * Whether an administrator has reviewed a client's publisher (sections
   * 10.8 and 10.10): `oauth2.clientIdMetadataReviewed` names its URL, its
   * origin, or the domain it is under. It decides only how the client is
   * shown, and accepts nothing.
   *
   * @param id - the client_id
   * @returns true when it is reviewed
   */
  static reviewed(id: string): boolean {
    log.debug("Entering ClientIdUrl.reviewed().");
    if (ClientIdUrl.problem(id) !== '') {
      log.debug("Leaving ClientIdUrl.reviewed(). Not such a URL.");
      return false;
    }
    const url = new URL(id);
    const out = ClientIdUrl.listOf(REVIEWED).some(function (entry: string) {
      const under = WILDCARD.exec(entry);
      return under
        ? url.port === '' && url.hostname.endsWith('.' + under[1])
        : entry === id || entry === url.origin;
    });
    log.debug("Leaving ClientIdUrl.reviewed(). " + out);
    return out;
  }

  /**
   * Whether an application entry is a client registered from a document that
   * this realm no longer accepts, asked at every read of the client: turning
   * the feature off, or taking a URL off the list, takes effect at once.
   *
   * @param fields - the entry's fields
   * @param identifier - the client_id
   * @returns true when the client is to be answered as unknown
   */
  static withdrawn(fields: any, identifier: string): boolean {
    log.debug("Entering ClientIdUrl.withdrawn().");
    const out = ClientIdUrl.isDocumentClient(fields) &&
      !ClientIdUrl.accepts(String(identifier));
    log.debug("Leaving ClientIdUrl.withdrawn(). " + out);
    return out;
  }

  /**
   * Whether a change of some settings may change what `accepts()` answers.
   *
   * @param keys - the settings that changed
   * @returns true when one of them is asked there
   */
  static decidedBy(keys: unknown): boolean {
    log.debug("Entering ClientIdUrl.decidedBy().");
    const all = ([] as unknown[]).concat(keys || []);
    log.debug("Leaving ClientIdUrl.decidedBy().");
    return all.indexOf(ALLOWED) >= 0 || all.indexOf(ANY_PUBLISHER) >= 0 ||
      all.indexOf('oauth2.clientIdMetadataDocuments') >= 0;
  }

  /**
   * Whether an address a document names may only be a public one, asked at
   * every connection to it. The one reader of
   * `oauth2.clientIdMetadataInternalAddresses`, which counts for nothing
   * while anybody at all may publish a document: a stranger would otherwise
   * choose what this service connects to on its own network.
   *
   * @returns true unless the realm admits internal addresses
   */
  static publicOnly(): boolean {
    log.debug("Entering ClientIdUrl.publicOnly().");
    log.debug("Leaving ClientIdUrl.publicOnly().");
    return config.value('oauth2.clientIdMetadataInternalAddresses') !== true ||
      ClientIdUrl.anyPublisher();
  }

  /**
   * Whether an application entry was registered from a document.
   *
   * @param fields - the entry's fields
   * @returns true when it was
   */
  static isDocumentClient(fields: any): boolean {
    log.debug("Entering ClientIdUrl.isDocumentClient().");
    const by = ([] as unknown[]).concat((fields || {}).appRegisteredBy ||
                                        [])[0];
    log.debug("Leaving ClientIdUrl.isDocumentClient().");
    return String(by || '') === ClientIdUrl.REGISTERED_BY;
  }
}

config.addWriteRule(ClientIdUrl.writeRule);

export = ClientIdUrl;
