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
// `refusesRepeatedTokenParameters()`, the predicate the token endpoint's own
// repeat rule answers to: on 1.1.x one product rule covers both). Development
// keeps the merge, body winning, because that is what a client under test has
// always been answered.
//
// **The count is read off the RAW query string and the RAW body**, never off
// the parsed objects: a parsed form body has already lost its repeats, which
// is how the middleware this replaced missed every repeat inside a POST. A
// multipart body counts its parts' names; a JSON body is no binding of these
// families and counts nothing.
//
// **Each door refuses in its own protocol's shape** — the SAML, WS-Federation
// or federation error page, or the back-channel logout's JSON. It was a
// middleware ahead of the request pool until #3041, answering text/plain for
// all three paths and none of `/federation`.
//
// **AND EVERY OTHER PATH UNDER `/saml2`, `/saml11` AND `/wsfed` IS STILL
// REFUSED, BY ONE CHECK (#3077, rcbj's decision of 2026-12-19: keep every
// path the older check protected).** #3041 moved the refusal into the doors
// and left the paths with no door unchecked: the metadata documents, the
// SOAP back channels (`/saml2/ars`, `/saml2/aa`, `/saml11/responder`), the
// scripts and the description pages. `middleware()` is that one check,
// installed by `app.js` below the body parsers and the call log — so it runs
// in the process that ANSWERS the request, a worker or the front, with the
// body read, and its refusal is on the call log — and above every route.
//
// **A door's own shape wins because the check STEPS ASIDE for a door**: each
// door declares its route here (`door()`) on the line that registers it, and
// a request a door's route will match is left to that door, so nothing is
// refused twice or in two shapes. A declaration that is missing costs the
// door its shape (the request is refused here, text/plain), never the
// refusal. The match mirrors express's: case-insensitive, an optional
// trailing slash, `:name` one non-empty segment.
//
// **The body counts here only when it is a form** (urlencoded or multipart):
// the paths left to this check read SOAP or nothing, and an XML envelope read
// as a form names whatever stands before an `=` after an `&amp;`, which is
// no parameter of anything. A door counts any body it parses as a form.
//
// Requires `helpers.js`, `mode.js` and `error_codes.js`, registers
// nothing. Its one piece of state is the list of doors, written
// while the routes are registered — before the process listens, in every
// process that registers them, the front and each worker alike — and only
// read once requests arrive; node runs both on the one thread, so it needs
// no lock. Every other call reads only the request it is handed.
// ---------------------------------------------------------------------------

import errorCodes = require('./error_codes');
import helpers = require('./helpers');
import mode = require('./mode');

// The longest parameter name a refusal repeats back, on a page or a log line.
const NAME_LIMIT = 64;

// The three families whose every path is checked. Case-insensitive, as
// express routes.
const PATHS = /^\/(?:saml2|saml11|wsfed)(?:\/|$)/i;

// The doors that refuse a repeat in their own shape: a method and the route's
// path as a pattern, written by `door()` at route registration.
const DOORS: Array<{ method: string, pattern: RegExp }> = [];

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
    if (!mode.refusesRepeatedTokenParameters()) {
      helpers.log.debug("Leaving ProtocolRepeats.refusedOf(). Not asked.");
      return '';
    }
    const name = ProtocolRepeats.repeatedOf(req);
    helpers.log.debug("Leaving ProtocolRepeats.refusedOf(). " +
                      (name ? 'A repeat.' : 'None.'));
    return name;
  }

  /**
   * Declares a door that refuses a repeat in its own shape, so the
   * prefix-wide check leaves its requests to it. Called on the line that
   * registers the route, with the same path.
   *
   * @param method - `GET` or `POST` (a GET door is a HEAD door too)
   * @param route - the express path, `:name` for one segment
   * @returns the route, unchanged
   */
  static door(method: string, route: string): string {
    helpers.log.debug("Entering ProtocolRepeats.door(). " + method + " " +
                      route);
    const pattern = new RegExp('^' + String(route).split('/')
      .map(function (segment) {
        return segment.charAt(0) === ':' ? '[^/]+'
          : segment.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      }).join('/') + '/?$', 'i');
    DOORS.push({ method: String(method).toUpperCase(), pattern: pattern });
    helpers.log.debug("Leaving ProtocolRepeats.door(). " + DOORS.length +
                      " door(s).");
    return route;
  }

  /**
   * Whether a door declared with `door()` will answer this request.
   *
   * @param req - the request
   * @returns true when a door judges its repeats
   */
  static judgedByDoor(req: any): boolean {
    helpers.log.debug("Entering ProtocolRepeats.judgedByDoor().");
    const method = String((req && req.method) || '').toUpperCase();
    const asked = method === 'HEAD' ? 'GET' : method;
    const at = String((req && req.path) || '');
    const found = DOORS.some(function (one) {
      return one.method === asked && one.pattern.test(at);
    });
    helpers.log.debug("Leaving ProtocolRepeats.judgedByDoor(). " + found);
    return found;
  }

  /**
   * The names in a POST's body when it is a form, urlencoded or multipart;
   * nothing for any other body (see the header).
   *
   * @param req - the request
   * @returns the names in order
   */
  static formNamesOf(req: any): string[] {
    helpers.log.debug("Entering ProtocolRepeats.formNamesOf().");
    const type = String((req && req.headers &&
                         req.headers['content-type']) || '');
    if (!/^\s*(?:application\/x-www-form-urlencoded|multipart\/form-data)/i
        .test(type)) {
      helpers.log.debug("Leaving ProtocolRepeats.formNamesOf(). Not a form.");
      return [];
    }
    const names = ProtocolRepeats.bodyNamesOf(req);
    helpers.log.debug("Leaving ProtocolRepeats.formNamesOf(). " +
                      names.length + " field(s).");
    return names;
  }

  // A HOT PATH: every request passes it, so no Entering/Leaving pair, which
  // would drown the log. It stops at the path test for everything but the
  // three families, and at the mode for those in development.
  static middleware() {
    return function protocolRepeats(req: any, res: any,
                                    next: () => void): void {
      if (!PATHS.test(String(req.path || '')) ||
          !mode.refusesRepeatedTokenParameters() ||
          ProtocolRepeats.judgedByDoor(req)) {
        next();
        return;
      }
      const name = ProtocolRepeats.repeatedIn(
        ProtocolRepeats.namesIn(ProtocolRepeats.rawQueryOf(req)),
        ProtocolRepeats.formNamesOf(req)).slice(0, NAME_LIMIT);
      if (!name) {
        next();
        return;
      }
      // Recorded as the doors record it: the code on the response, which
      // the call log writes on the request's row.
      errorCodes.mark(res, 'STS-CORE-0173');
      res.status(400).type('text/plain')
        .send('A parameter may be given only once.\n');
    };
  }
}

export = ProtocolRepeats;
