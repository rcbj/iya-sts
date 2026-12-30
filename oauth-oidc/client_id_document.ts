// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: client_id_document.ts
//
// ===========================================================================
// WHAT A CLIENT ID METADATA DOCUMENT MAY SAY
// (draft-ietf-oauth-client-id-metadata-document-03, sections 4 to 6, #3516).
//
// Pure checks of one document that has arrived: it names itself, it carries
// no secret and no private key, it publishes its keys one way, and it
// declares a client authentication method and grant types this server has.
// What RFC 7591 and OpenID Connect Registration ask of any registration is
// asked by `oauth2.ts` afterwards, with the code every registration uses.
//
// **THE DEFAULT METHOD IS `none`, NOT client_secret_basic** (section 5): a
// document can hold no secret, so RFC 7591's default could never be met.
// ===========================================================================

import helpers = require('../common/helpers');
import stsCrypto = require('../common/crypto');
import clientAuth = require('./client_auth');

const { log } = helpers;

type Json = any;

// The private members of every JWK type this service reads (RFC 7518
// section 6, RFC 8037, and the AKP type's `priv`), and a symmetric key's `k`.
const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'];
// What names a secret-based method a document may not use, whatever it is
// called: this server's own three and the RFC 7591 registry's.
const SECRET_METHOD = /^client_secret_/;
// The methods a document's own keys or a certificate prove.
// `saml2_bearer` is not among them: what verifies it is a certificate an
// administrator registers, and no document member carries one.
const KEY_METHODS = clientAuth.METHODS.filter(function (one: string) {
  return one !== 'none' && one !== 'saml2_bearer' && !SECRET_METHOD.test(one);
});

interface Problem {
  code: string;
  why: string;
}

/**
 * The checks of a Client ID Metadata Document's own rules.
 */
class ClientIdDocument {
  /** The authentication methods a document may ask to be held to. */
  static readonly KEY_METHODS = KEY_METHODS;

  /**
   * Parses a fetched document.
   *
   * @param contentType - the response's Content-Type
   * @param body - the response body
   * @returns the document, or null when it is not one JSON object served as
   *   `application/json` or `application/<something>+json`
   */
  static parse(contentType: string, body: Buffer): Json {
    log.debug("Entering ClientIdDocument.parse().");
    const type = String(contentType || '').split(';')[0].trim();
    if (!/^application\/([a-z0-9!#$&^_.-]+\+)?json$/i.test(type)) {
      log.debug("Leaving ClientIdDocument.parse(). Content-Type.");
      return null;
    }
    let out: Json = null;
    try {
      out = JSON.parse(body.toString('utf8'));
    } catch (e) {
      // Not JSON: the caller refuses it with the reason.
      log.debug("Caught in ClientIdDocument.parse(): " +
                ((e && e.message) || e));
      out = null;
    }
    log.debug("Leaving ClientIdDocument.parse().");
    return out && typeof out === 'object' && !Array.isArray(out) ? out : null;
  }

  /**
   * Checks that a document carries no secret and no private key (section
   * 4.1), in its own members and in an unverified software statement's.
   *
   * @param document - the document
   * @returns the problem, or null
   */
  static secretProblem(document: Json): Problem | null {
    log.debug("Entering ClientIdDocument.secretProblem().");
    const refused = function (why: string): Problem {
      return { code: 'STS-OAUTH-1108', why: why };
    };
    const claims: Json[] = [document];
    if (typeof document.software_statement === 'string') {
      try {
        const payload = JSON.parse(Buffer.from(
          document.software_statement.split('.')[1] || '',
          'base64url').toString('utf8'));
        if (payload && typeof payload === 'object') {
          claims.push(payload);
        }
      } catch (e) {
        // Unreadable: verifying the statement refuses it.
        log.debug("Caught in ClientIdDocument.secretProblem(): " +
                  ((e && e.message) || e));
      }
    }
    let found: Problem | null = null;
    claims.forEach(function (one: Json): void {
      if (found) {
        return;
      }
      if (one.client_secret !== undefined ||
          one.client_secret_expires_at !== undefined) {
        found = refused('it holds a client_secret or a ' +
                        'client_secret_expires_at');
        return;
      }
      if (ClientIdDocument.methodsNamed(one).some(function (method: string) {
        return SECRET_METHOD.test(method);
      })) {
        found = refused('it names a client authentication method that uses ' +
                        'a shared secret');
        return;
      }
      const keys = one.jwks && Array.isArray(one.jwks.keys) ? one.jwks.keys
                                                            : [];
      if (keys.some(function (key: Json): boolean {
        return !!key && typeof key === 'object' &&
          (key.kty === 'oct' || PRIVATE_MEMBERS.some(function (name: string) {
            return key[name] !== undefined;
          }));
      })) {
        found = refused('its jwks holds a private or a symmetric key');
        return;
      }
      if (one.jwks !== undefined && one.jwks_uri !== undefined) {
        found = { code: 'STS-OAUTH-1109',
                  why: 'it holds both jwks and jwks_uri' };
      }
    });
    log.debug("Leaving ClientIdDocument.secretProblem().");
    return found;
  }

  // Every method a document names, in either member. Pure; asked in a loop.
  private static methodsNamed(document: Json): string[] {
    const many = document.token_endpoint_auth_methods_supported;
    const one = document.token_endpoint_auth_method;
    return (Array.isArray(many) ? many.map(String) : [])
      .concat(one === undefined ? [] : [String(one)]);
  }

  /**
   * Chooses the client authentication methods a client is held to (section
   * 5): the ones the document lists that this server supports, `none` only
   * where the document offers no key method this server has.
   *
   * @param document - the document
   * @param supported - what this server's metadata advertises
   * @returns `{ methods }`, or `{ problem }`
   */
  static methodsOf(document: Json, supported: string[]):
      { methods: string[]; problem: Problem | null } {
    log.debug("Entering ClientIdDocument.methodsOf().");
    const many = document.token_endpoint_auth_methods_supported;
    const one = document.token_endpoint_auth_method;
    const refused = function (code: string, why: string):
        { methods: string[]; problem: Problem } {
      return { methods: [], problem: { code: code, why: why } };
    };
    if ((many !== undefined && (!Array.isArray(many) || !many.length)) ||
        (one !== undefined && typeof one !== 'string')) {
      log.debug("Leaving ClientIdDocument.methodsOf(). Malformed.");
      return refused('STS-OAUTH-1110', 'its client authentication members ' +
                     'are not a list of methods and one method');
    }
    if (many !== undefined && one !== undefined && many.indexOf(one) < 0) {
      log.debug("Leaving ClientIdDocument.methodsOf(). They disagree.");
      return refused('STS-OAUTH-1110', 'its token_endpoint_auth_method is ' +
                     'not in its token_endpoint_auth_methods_supported');
    }
    const named: string[] = many !== undefined ? many.map(String)
      : (one !== undefined ? [one] : ['none']);
    const usable = named.filter(function (method: string, i: number) {
      return named.indexOf(method) === i && supported.indexOf(method) >= 0;
    });
    const keyed = usable.filter(function (method: string): boolean {
      return KEY_METHODS.indexOf(method) >= 0;
    });
    const methods = keyed.length ? keyed
      : usable.filter(function (method: string): boolean {
        return method === 'none';
      });
    if (!methods.length) {
      log.debug("Leaving ClientIdDocument.methodsOf(). None in common.");
      return refused('STS-OAUTH-1110', 'this server supports none of the ' +
                     'client authentication methods it names');
    }
    const needsKeys = methods.some(function (method: string): boolean {
      return method === 'private_key_jwt' ||
             method === 'self_signed_tls_client_auth';
    });
    const inline = !!document.jwks && Array.isArray(document.jwks.keys) &&
      document.jwks.keys.length > 0;
    if (needsKeys && !inline && typeof document.jwks_uri !== 'string') {
      log.debug("Leaving ClientIdDocument.methodsOf(). No keys.");
      return refused('STS-OAUTH-1109', 'it authenticates with a key and ' +
                     'publishes none in jwks or jwks_uri');
    }
    log.debug("Leaving ClientIdDocument.methodsOf(). " + methods.join(', '));
    return { methods: methods, problem: null };
  }

  /**
   * What proves the client is itself, as values that can be compared with
   * the last document's: each key's RFC 7638 thumbprint, and the subject of
   * a client certificate.
   *
   * @param metadata - the registration
   * @param methods - the methods the client is held to
   * @param jwks - its key set, from the document or its jwks_uri
   * @returns the credentials; empty for a client that proves nothing
   */
  static credentialsOf(metadata: Json, methods: string[],
                       jwks: Json): string[] {
    log.debug("Entering ClientIdDocument.credentialsOf().");
    const out: string[] = [];
    if (methods.indexOf('private_key_jwt') >= 0 ||
        methods.indexOf('self_signed_tls_client_auth') >= 0) {
      ((jwks && jwks.keys) || []).forEach(function (key: Json): void {
        try {
          out.push('jwk:' + stsCrypto.jwkThumbprint(key));
        } catch (e) {
          // A key of a type this service does not read verifies nothing.
          log.debug("Caught in ClientIdDocument.credentialsOf(): " +
                    ((e && e.message) || e));
        }
      });
    }
    if (methods.indexOf('tls_client_auth') >= 0) {
      Object.keys(metadata).forEach(function (name: string): void {
        if (/^tls_client_auth_/.test(name)) {
          out.push(name + ':' + String(metadata[name]));
        }
      });
    }
    log.debug("Leaving ClientIdDocument.credentialsOf(). " + out.length);
    return out.sort();
  }

  /**
   * How long a response may be used (section 6.2, RFC 9111): its
   * `Cache-Control` max-age less its Age, held between the realm's least
   * and greatest, and the least where it says nothing or `no-store`.
   *
   * @param headers - the response headers
   * @param least - the realm's least, in seconds
   * @param greatest - the realm's greatest, in seconds, which wins
   * @returns the seconds
   */
  static lifetimeS(headers: Json, least: number, greatest: number): number {
    log.debug("Entering ClientIdDocument.lifetimeS().");
    const control = String((headers || {})['cache-control'] || '');
    const said = /(?:^|[\s,])max-age\s*=\s*"?(\d{1,10})/i.exec(control);
    const none = /(?:^|[\s,])no-(store|cache)(?:$|[\s,=])/i.test(control);
    const age = Number((headers || {}).age) || 0;
    const wanted = said && !none ? Number(said[1]) - Math.max(0, age) : 0;
    log.debug("Leaving ClientIdDocument.lifetimeS().");
    return Math.min(Math.max(wanted, least), greatest);
  }
}

export = ClientIdDocument;
