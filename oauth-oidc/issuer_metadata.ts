// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: issuer_metadata.ts
//
// ---------------------------------------------------------------------------
// WHAT A REGISTERED ISSUER PUBLISHES ABOUT ITSELF (#3517).
//
// An issuer identifier is enough to find its keys: RFC 8414 says where its
// metadata is, and OpenID Connect Discovery says where an OpenID Provider's
// is. RFC 8414's address is asked first, and the other one only where the
// first has no document at all.
//
// THE ISSUER IN THE DOCUMENT IS THE ONE THAT WAS ASKED, character for
// character (RFC 8414 section 3.3). A document that names another issuer is
// refused, and the second address is not tried after it: a host that answers
// for somebody else is not one to ask again more politely.
//
// THE ISSUER IS AN ADMINISTRATOR'S. A caller of this module passes the
// identifier off a registration, never one an assertion or a request states,
// and it is dialled under `federation_http.ts`'s policy: the kill switch,
// https, no redirect, the body cap, and no internal address in product mode.
// `jwks_uri` is that issuer's own word, so it has to be https here, and the
// same policy holds when `client_jwks.js` fetches it.
//
// ONE FETCH AT A TIME PER ISSUER, AND A FAILURE IS REMEMBERED for as long as
// a key set is not fetched again (`oauth2.clientJwksRefetchS`), because
// anybody may present an assertion that names a registered issuer, and none
// of them may turn this service into requests at it.
//
// A copy of something re-fetchable: per realm, not persisted, bounded at the
// insert, described on /admin/caches and ejected by `caches.eject-expired`.
//
// `document()` answers the WHOLE document, for whoever needs another member
// of it than `jwks_uri`.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import realms = require('../common/realms');
import cacheRegistry = require('../common/cache_registry');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import OauthOidcProperties = require('./properties');

type Json = any;

interface Answer {
  ok: boolean;
  metadata: Json;
  why: string;
}

const { log } = helpers;

const MAX = OauthOidcProperties.MAX_CACHED_ISSUER_METADATA;

// realm -> issuer -> { metadata, why, until }
const documents: Json = realms.map();

// realm and issuer -> the fetch that is under way.
const pending = new Map<string, Promise<Answer>>();

const documentCount = cacheRegistry.register({
  name: 'oauth2.issuer-metadata',
  title: 'Fetched issuer metadata',
  description: 'The metadata document a registered agent platform ' +
    'publishes at its issuer (RFC 8414 or OpenID Connect Discovery), so ' +
    'its keys are found without a fetch per assertion (#3517).',
  owner: 'oauth-oidc/issuer_metadata.ts',
  scope: 'realm',
  settings: ['oauth2.clientJwksCacheS', 'oauth2.clientJwksRefetchS'],
  maxEntries: function (): number {
    return MAX;
  },
  bound: 'Enforced: ' + MAX + ' documents per realm, the oldest dropped ' +
    'and fetched again when next needed.',
  lifetime: function (): string {
    return 'oauth2.clientJwksCacheS (' +
      Number(config.value('oauth2.clientJwksCacheS')) + ' s) after the ' +
      'fetch, per realm; a failed fetch for oauth2.clientJwksRefetchS.';
  },
  eject: cacheRegistry.realmMapEjector(realms, documents,
    function (held: Json, _key: string, now: number): boolean {
      return !(held && Number(held.until) > now);
    }),
  entries: function (): Json[] {
    return cacheRegistry.realmRows(realms.list().map(function (r: Json) {
      return r.id;
    }), function (id: string) {
      return documents.realmMap(id);
    }, function (held: Json, key: string) {
      return { key: cacheRegistry.clipKey(key), validUntil: held.until };
    });
  }
} as Json);

/**
 * The metadata documents of registered issuers.
 */
class IssuerMetadata {
  /**
   * Where an issuer's metadata may be, in the order they are asked.
   *
   * @param issuer - the issuer identifier
   * @returns the addresses, or none for what is not an https URL with
   *   neither a query nor a fragment
   */
  static addresses(issuer: string): string[] {
    log.debug("Entering IssuerMetadata.addresses().");
    let url: URL | null = null;
    try {
      url = new URL(String(issuer || ''));
    } catch (e) {
      log.debug("Caught in IssuerMetadata.addresses(): " +
        ((e && (e as Error).message) || e));
      url = null;
    }
    if (!url || url.protocol !== 'https:' || url.search || url.hash ||
        url.username || url.password) {
      log.debug("Leaving IssuerMetadata.addresses(). Not an issuer.");
      return [];
    }
    const path = url.pathname.replace(/\/+$/, '');
    log.debug("Leaving IssuerMetadata.addresses().");
    return [url.origin + '/.well-known/oauth-authorization-server' + path,
            url.origin + path + '/.well-known/openid-configuration'];
  }

  /**
   * What is wrong with a document that answered for an issuer, or ''.
   *
   * @param issuer - the issuer that was asked
   * @param metadata - the parsed document
   * @returns the sentence, for the log
   */
  static problem(issuer: string, metadata: Json): string {
    log.debug("Entering IssuerMetadata.problem().");
    let why = '';
    if (metadata.issuer !== issuer) {
      why = 'its metadata names another issuer';
    } else if (typeof metadata.jwks_uri !== 'string' ||
               !/^https:\/\//i.test(metadata.jwks_uri)) {
      why = 'its metadata has no https jwks_uri';
    }
    log.debug("Leaving IssuerMetadata.problem(). " + why);
    return why;
  }

  // One fetch of both addresses. It never rejects.
  private static async fetched(issuer: string): Promise<Answer> {
    log.debug("Entering IssuerMetadata.fetched().");
    let why = 'the issuer is not an https URL';
    let out: Answer | null = null;
    for (const address of IssuerMetadata.addresses(issuer)) {
      const answer = await require('../federation/federation_http')
        .fetchPublished(address, { accept: 'application/json' });
      let metadata: Json = null;
      if (answer.ok && answer.status === HttpStatus.OK) {
        try {
          metadata = JSON.parse(answer.body.toString('utf8'));
        } catch (e) {
          log.debug("Caught in IssuerMetadata.fetched(): " +
            ((e && (e as Error).message) || e));
          metadata = null;
        }
      }
      if (metadata && typeof metadata === 'object' &&
          !Array.isArray(metadata)) {
        why = IssuerMetadata.problem(issuer, metadata);
        out = { ok: !why, metadata: why ? null : metadata, why: why };
        break;
      }
      why = answer.why || (answer.status === HttpStatus.OK
        ? 'it answered no JSON object' : 'it answered ' + answer.status);
    }
    log.debug("Leaving IssuerMetadata.fetched(). " + why);
    return out || { ok: false, metadata: null, why: why };
  }

  /**
   * An issuer's metadata document, from the cache or fetched.
   *
   * @param issuer - the issuer identifier, off a registration
   * @returns a promise of `{ ok, metadata, why }`. It never rejects
   */
  static document(issuer: string): Promise<Answer> {
    log.debug("Entering IssuerMetadata.document(). " + issuer);
    const held = documents.get(issuer);
    if (held && Number(held.until) > Date.now()) {
      log.debug("Leaving IssuerMetadata.document(). Held.");
      return Promise.resolve({ ok: !!held.metadata,
                               metadata: held.metadata, why: held.why });
    }
    const key = String(realms.currentId()) + ' ' + issuer;
    const under = pending.get(key);
    if (under) {
      log.debug("Leaving IssuerMetadata.document(). Under way.");
      return under;
    }
    const asked = IssuerMetadata.fetched(issuer).catch(function (e: Json) {
      log.debug("Caught in IssuerMetadata.document(): " +
        ((e && e.message) || e));
      return { ok: false, metadata: null, why: 'it could not be fetched' };
    }).then(function (answer: Answer): Answer {
      pending.delete(key);
      if (!answer.ok) {
        log.warn(errorCodes.tag('STS-AGENT-0981') + 'the metadata of the ' +
          'registered issuer ' + issuer + ' could not be used: ' +
          answer.why);
      }
      if (documents.size >= MAX && !documents.has(issuer)) {
        documents.delete(documents.keys().next().value);
      }
      const seconds = Number(config.value(answer.ok
        ? 'oauth2.clientJwksCacheS' : 'oauth2.clientJwksRefetchS'));
      documents.set(issuer, { metadata: answer.metadata, why: answer.why,
        until: Date.now() + Math.max(seconds * 1000, 1000) });
      documentCount.miss();
      return answer;
    });
    pending.set(key, asked);
    log.debug("Leaving IssuerMetadata.document(). Fetching.");
    return asked;
  }

  /**
   * Forgets what an issuer published, so the next question fetches it.
   *
   * @param issuer - the issuer identifier
   * @returns whether anything was held
   */
  static forget(issuer: string): boolean {
    log.debug("Entering IssuerMetadata.forget().");
    const held = documents.delete(String(issuer || ''));
    log.debug("Leaving IssuerMetadata.forget(). " + held);
    return held;
  }
}

export = IssuerMetadata;
