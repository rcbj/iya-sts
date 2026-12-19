// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// File: common/protocol_repeats.ts
// ---------------------------------------------------------------------------
// THE PARAMETERS OF A BROWSER-BORNE PROTOCOL MESSAGE, AND A REPEATED ONE
// (ASVS 5.0.0 15.3.7, #3041).
//
// SAML 2.0's HTTP-Redirect and HTTP-POST bindings, SAML 1.1's browser
// profiles, WS-Federation's passive requestor profile, and the federation
// service provider's and sign-out doors read ONE value of each parameter, from
// the query string or a form body. None of these bindings defines a repeated
// parameter, and which of two values counts was an accident of the parsing:
// express's query parser gives an array, `helpers.parseBody()` keeps the LAST
// value of a form field, and every door's `paramsOf()` let the body win over
// the query. Two parts of one request could be made to disagree — a
// `SAMLRequest` the signature was checked over and another one read, a
// `RelayState` in the query and another in the body.
//
// **Product refuses a parameter given more than once**: repeated in the query,
// repeated in the body, or present in both (`mode.js`'s
// `refusesRepeatedProtocolParameters()`). Development keeps the merge, body
// winning, because that is what a client under test has always been answered.
//
// **The count is read off the RAW query string and the RAW body**, never off
// the parsed objects: a parsed form body has already lost its repeats, which
// is how the middleware this replaced missed every repeat inside a POST. A
// multipart body counts its parts' names; a JSON body is no binding of these
// families and counts nothing.
//
// **Each door refuses in its own protocol's shape** — the SAML, WS-Federation
// or federation error page, or the back-channel logout's JSON — so this file
// only FINDS a repeat. It was a middleware ahead of the request pool until
// #3041, answering text/plain for all three paths and none of `/federation`.
//
// A leaf: it requires `helpers.js` and `mode.js` only, registers nothing, and
// holds no state — every call reads the one request it is handed.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import mode = require('./mode');

// The longest parameter name a refusal repeats back, on a page or a log line.
const NAME_LIMIT = 64;

class ProtocolRepeats {
  /**
   * The merge every door read before #3041, and development still reads: the
   * query's values, then the body's over them.
   *
   * @param query - the parsed query
   * @param body - the parsed body, or null for a GET
   * @returns one object of both
   */
  static merged(query: any, body: any): Record<string, any> {
    helpers.log.debug("Entering ProtocolRepeats.merged().");
    const out: Record<string, any> = {};
    const q = query || {};
    Object.keys(q).forEach(function (name) {
      out[name] = q[name];
    });
    const b = body || {};
    Object.keys(b).forEach(function (name) {
      out[name] = b[name];
    });
    helpers.log.debug("Leaving ProtocolRepeats.merged(). " +
                      Object.keys(out).length + " parameter(s).");
    return out;
  }

  /**
   * The names in a form-encoded string, a repeat as often as it occurs.
   *
   * @param raw - `a=1&b=2`, without a leading `?`
   * @returns the names in order
   */
  static namesIn(raw: string): string[] {
    helpers.log.debug("Entering ProtocolRepeats.namesIn().");
    const names: string[] = [];
    new URLSearchParams(String(raw || '')).forEach(function (_value, name) {
      names.push(name);
    });
    helpers.log.debug("Leaving ProtocolRepeats.namesIn(). " + names.length);
    return names;
  }

  /**
   * Names the first parameter given more than once across the two lists.
   *
   * @param queryNames - the query string's names, repeats included
   * @param bodyNames - the body's names, repeats included
   * @returns its name, or ''
   */
  static repeatedIn(queryNames: string[], bodyNames: string[]): string {
    helpers.log.debug("Entering ProtocolRepeats.repeatedIn().");
    const seen = new Set<string>();
    const all = (queryNames || []).concat(bodyNames || []);
    for (const name of all) {
      if (seen.has(name)) {
        helpers.log.debug("Leaving ProtocolRepeats.repeatedIn(). A repeat.");
        return name;
      }
      seen.add(name);
    }
    helpers.log.debug("Leaving ProtocolRepeats.repeatedIn(). None.");
    return '';
  }

  /**
   * The query string as it arrived, without the `?`.
   *
   * @param req - the request
   * @returns the raw query, or ''
   */
  static rawQueryOf(req: any): string {
    helpers.log.debug("Entering ProtocolRepeats.rawQueryOf().");
    const url = String((req && (req.originalUrl || req.url)) || '');
    const at = url.indexOf('?');
    helpers.log.debug("Leaving ProtocolRepeats.rawQueryOf().");
    return at < 0 ? '' : url.slice(at + 1);
  }

  /**
   * The names in a POST's body, a repeat as often as it occurs: a form's
   * fields, or a multipart body's parts. Anything else names nothing.
   *
   * @param req - the request
   * @returns the names in order
   */
  static bodyNamesOf(req: any): string[] {
    helpers.log.debug("Entering ProtocolRepeats.bodyNamesOf().");
    if (!req || String(req.method || '').toUpperCase() !== 'POST') {
      helpers.log.debug("Leaving ProtocolRepeats.bodyNamesOf(). Not a POST.");
      return [];
    }
    const type = String((req.headers && req.headers['content-type']) || '');
    if (/json/i.test(type)) {
      helpers.log.debug("Leaving ProtocolRepeats.bodyNamesOf(). JSON.");
      return [];
    }
    if (/^multipart\/form-data/i.test(type)) {
      const parts = helpers.multipartParts(req).map(function (part: any) {
        return String(part.name);
      });
      helpers.log.debug("Leaving ProtocolRepeats.bodyNamesOf(). " +
                        parts.length + " part(s).");
      return parts;
    }
    const raw = typeof req.body === 'string' ? req.body
      : (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '');
    const names = ProtocolRepeats.namesIn(raw);
    helpers.log.debug("Leaving ProtocolRepeats.bodyNamesOf(). " +
                      names.length + " field(s).");
    return names;
  }

  /**
   * Names a parameter this request gives more than once, in either mode.
   *
   * @param req - the request
   * @returns its name, at most 64 characters, or ''
   */
  static repeatedOf(req: any): string {
    helpers.log.debug("Entering ProtocolRepeats.repeatedOf().");
    const name = ProtocolRepeats.repeatedIn(
      ProtocolRepeats.namesIn(ProtocolRepeats.rawQueryOf(req)),
      ProtocolRepeats.bodyNamesOf(req));
    helpers.log.debug("Leaving ProtocolRepeats.repeatedOf().");
    return name.slice(0, NAME_LIMIT);
  }

  /**
   * The repeat a door must refuse: '' in development, where the merge
   * stands, and the repeated name in product.
   *
   * @param req - the request
   * @returns the name to refuse, or ''
   */
  static refusedOf(req: any): string {
    helpers.log.debug("Entering ProtocolRepeats.refusedOf().");
    if (!mode.refusesRepeatedProtocolParameters()) {
      helpers.log.debug("Leaving ProtocolRepeats.refusedOf(). Not asked.");
      return '';
    }
    const name = ProtocolRepeats.repeatedOf(req);
    helpers.log.debug("Leaving ProtocolRepeats.refusedOf(). " +
                      (name ? 'A repeat.' : 'None.'));
    return name;
  }
}

export = ProtocolRepeats;
