// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: own_resource_metadata.ts
//
// ===========================================================================
// THIS SERVICE'S OWN APIS AS PROTECTED RESOURCES (RFC 9728, #3716).
//
// Until #3716 a protected resource metadata document was published only for a
// resource an administrator configured on a Resource Authorization Server, so
// this service's own APIs were the ones a client could not discover: a 401
// from `/admin-api` said nothing about where a token comes from. Each of them
// publishes the document now, and its Bearer and DPoP challenges carry
// `resource_metadata` (section 5.1), which is what a Model Context Protocol
// client follows.
//
// ONE TABLE, AND WHAT IS IN IT IS WHAT TAKES A TOKEN AUDIENCED TO ITS OWN
// URL. UserInfo, SCIM and Shared Signals are not: they take the realm's
// default resource (`<base>/resource`), so a document at their URL would name
// a `resource` that is not the URL the client used, and section 3.3 has the
// client refuse exactly that.
//
// **WHILE THE API IS A RESOURCE, AND NO LONGER.** The application object that
// represents the API decides whether a token may be addressed to it (#1140,
// `common/registered_targets.ts`), so with the object gone there is no
// document and no pointer to one. The AuthZEN API publishes one only while a
// token is one of its doors, and the UMA protection API only while UMA is on.
//
// THE POINTER IS ADDED AS THE RESPONSE LEAVES (`common/app.js`,
// `writeHead`), not at the forty places that write a challenge: one missed
// would be a dead end nothing reports.
//
// The scopes are the ones the API's object defines
// (`applications.API_PERMISSIONS`), so the two cannot disagree. An
// administrator's own configured resource of the same identifier wins, in
// `oauth2.ts`.
//
// A STATIC UTILITY CLASS, no route and no state. What reaches further than
// the settings is required when it is asked.
// ===========================================================================

import helpers = require('../common/helpers');
import config = require('../common/config');
import realms = require('../common/realms');

const { log } = helpers;

type Json = any;
type Req = any;
type Res = any;

const WELL_KNOWN = '/.well-known/oauth-protected-resource';

interface OwnApi {
  // The application object that represents it.
  object: string;
  name: string;
  // Paths besides its own that take the same token.
  also?: string[];
  // It takes a DPoP-bound token and nothing else.
  dpopOnly?: boolean;
  // Whether it takes a token at all just now.
  takesTokens?: () => boolean;
}

const APIS: Record<string, OwnApi> = {
  '/admin-api': { object: 'sts-management-api', name: 'Management API' },
  '/account-api': { object: 'sts-account-api', name: 'Account API' },
  '/report-api': { object: 'sts-report-api', name: 'Reporting API' },
  '/access/v1': { object: 'sts-authzen-api', name: 'AuthZEN API',
    takesTokens: function (): boolean {
      return ['', 'mtls'].indexOf(String(
        config.value('authzen.callerAuthentication') || '')) < 0;
    } },
  '/xacml/pep': { object: 'sts-xacml-pep-api', name: 'Remote PEP API',
    also: ['/xacml/pip'], dpopOnly: true },
  '/uma': { object: 'sts-uma-protection-api', name: 'UMA protection API',
    takesTokens: function (): boolean {
      return config.value('uma.enabled') === true;
    } }
};

/**
 * The RFC 9728 documents of this service's own APIs, and the challenges that
 * point at them.
 */
class OwnResourceMetadata {
  /**
   * The path of the API a request's path is under, its realm prefix already
   * taken off.
   *
   * A HOT PATH, asked of every 401 and 403: no Entering/Leaving pair.
   *
   * @param path - the path
   * @returns the API's path, or ''
   */
  static apiOf(path: unknown): string {
    const asked = String(path || '').split('?')[0];
    return Object.keys(APIS).filter(function (one: string): boolean {
      return [one].concat(APIS[one].also || []).some(function (at: string) {
        return asked === at || asked.indexOf(at + '/') === 0;
      });
    })[0] || '';
  }

  // Whether the ambient realm has the API as a resource now.
  private static published(path: string): boolean {
    log.debug("Entering OwnResourceMetadata.published(). " + path);
    const api = Object.prototype.hasOwnProperty.call(APIS, path)
      ? APIS[path] : null;
    const out = !!api && (!api.takesTokens || api.takesTokens()) &&
      !!require('../common/applications').get(api.object);
    log.debug("Leaving OwnResourceMetadata.published(). " + out);
    return out;
  }

  /**
   * The metadata document of one of this service's own APIs in the ambient
   * realm.
   *
   * @param base - the base URL the API is asked for under, realm included
   * @param path - the resource's path beneath it, with its leading slash
   * @param issuer - the issuer of the realm's default authorization server
   * @returns the document, or null where the path is no such API's
   */
  static documentFor(base: string, path: string, issuer: string): Json {
    log.debug("Entering OwnResourceMetadata.documentFor(). " + path);
    if (!OwnResourceMetadata.published(path)) {
      log.debug("Leaving OwnResourceMetadata.documentFor(). None.");
      return null;
    }
    const api = APIS[path];
    const defined = require('../common/applications')
      .API_PERMISSIONS[api.object];
    const doc: Json = {
      resource: base + path,
      authorization_servers: [issuer],
      scopes_supported: defined.permissions.map(function (one: Json): string {
        return String(one[0]);
      }),
      bearer_methods_supported: ['header'],
      resource_name: api.name
    };
    if (api.dpopOnly) {
      doc.dpop_bound_access_tokens_required = true;
    }
    log.debug("Leaving OwnResourceMetadata.documentFor().");
    return doc;
  }

  /**
   * Points the Bearer and DPoP challenges of a refusal by one of this
   * service's own APIs at that API's document (RFC 9728 section 5.1). It
   * changes no other response, and no challenge that names one already.
   *
   * A HOT PATH, asked as every response leaves: no Entering/Leaving pair.
   *
   * @param req - the request, its realm prefix already taken off
   * @param res - the response, its headers not yet sent
   */
  static point(req: Req, res: Res): void {
    const sent = res.getHeader('WWW-Authenticate');
    // `baseUrl` is '' but in a handler that is mounted, as `/admin-api` is.
    const path = sent
      ? OwnResourceMetadata.apiOf((req.baseUrl || '') + req.path) : '';
    if (!path) {
      return;
    }
    const at = realms.run(req.realm || realms.current(), function (): string {
      if (!OwnResourceMetadata.published(path)) {
        return '';
      }
      const url = new URL(helpers.baseUrlOf(req) + path);
      return url.origin + WELL_KNOWN + url.pathname;
    });
    if (!at) {
      return;
    }
    const pointed = ([] as string[]).concat(sent).map(function (one: string) {
      const text = String(one);
      return /^(Bearer|DPoP)\b/i.test(text) &&
        text.indexOf('resource_metadata=') < 0
        ? text + (/^\S+$/.test(text) ? ' ' : ', ') + 'resource_metadata="' +
          at + '"' : text;
    });
    res.setHeader('WWW-Authenticate',
                  Array.isArray(sent) ? pointed : pointed[0]);
  }
}

export = OwnResourceMetadata;
