// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: issuer_authorization_policy.ts
//
// ---------------------------------------------------------------------------
// WHAT THE OWNER OF A DOMAIN PUBLISHES ABOUT WHO MAY SPEAK FOR ITS PEOPLE
// (#3513, draft-mcguinness-oauth-domain-authorized-issuer-01, sections 4, 5
// and 7). Reading only: `domain_authorized_issuer.ts` fetches it.
//
// THE WHOLE OF IT IS GOOD OR NONE OF IT IS. One malformed entry, one
// directive outside the grammar, one member named twice, and there is no
// policy: a list whose restriction could not be read would let in whoever
// the restriction was for.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import StrictJson = require('../common/strict_json');
import OauthOidcProperties = require('./properties');

type Json = any;

interface Records {
  // 'none': nothing recognized. 'key': a record that wants a pinned key,
  // which no extension here implements. 'malformed': unusable.
  kind: 'none' | 'key' | 'malformed' | 'good';
  uri: string;
  issuers: string[];
}

const { log } = helpers;

const VERSION = 'v=oauth-issuer-policy1';
const RECOGNIZED = /^[ \t]*v=oauth-issuer-policy1(?=$|[ \t;])/;
const DIRECTIVE = /^([A-Za-z0-9_-]+)=([\x21-\x3a\x3c-\x7e]*)$/;
const DATE_TIME = /^(\d{4}-\d\d-\d\d)[Tt](\d\d:\d\d:)(\d\d)(\.\d+)?([Zz]|[+-]\d\d:\d\d)$/;
const MEMBERS = ['subject_authority', 'authorized_issuers', 'last_updated',
                 'crit'];

/** Reads and applies Issuer Authorization Policies. */
class IssuerAuthorizationPolicy {
  /**
   * Whether a value is an issuer identifier (RFC 8414 section 2).
   *
   * @param value - the value
   * @returns whether it is
   */
  static isIssuer(value: unknown): boolean {
    log.debug("Entering IssuerAuthorizationPolicy.isIssuer().");
    const good = typeof value === 'string' && /^https:\/\//.test(value) &&
      !/[?#\s]/.test(value) && value.length <=
        OauthOidcProperties.RESOURCE_TEXT_MAX && URL.canParse(value);
    log.debug("Leaving IssuerAuthorizationPolicy.isIssuer(). " + good);
    return good;
  }

  /**
   * The moment a date-time names, in milliseconds, or NaN.
   *
   * @param value - the value
   * @returns the moment
   */
  static moment(value: unknown): number {
    log.debug("Entering IssuerAuthorizationPolicy.moment().");
    const parts = typeof value === 'string' ? DATE_TIME.exec(value) : null;
    // RFC 3339 has the leap second, and a Date has not.
    const at = parts ? Date.parse(parts[1] + 'T' + parts[2] +
      (parts[3] === '60' ? '59' : parts[3]) + (parts[4] || '') +
      parts[5].toUpperCase()) : NaN;
    // The calendar is checked too: Date.parse() takes 30 February.
    const day = parts ? new Date(parts[1] + 'T00:00:00Z') : null;
    const real = !!day && !isNaN(day.getTime()) &&
      day.toISOString().slice(0, 10) === (parts as Json)[1];
    log.debug("Leaving IssuerAuthorizationPolicy.moment().");
    return real ? at : NaN;
  }

  /**
   * What the TXT records of an authority say (section 6, step 2).
   *
   * @param texts - the records, each with its strings joined
   * @param authority - the Subject Authority, in lower-case A-labels
   * @returns the records' meaning
   */
  static records(texts: string[], authority: string): Records {
    log.debug("Entering IssuerAuthorizationPolicy.records().");
    const answer = function (kind: Records['kind'], uri?: string,
        issuers?: string[]): Records {
      log.debug("Leaving IssuerAuthorizationPolicy.records(). " + kind);
      return { kind: kind, uri: uri || '', issuers: issuers || [] };
    };
    const rows = texts.filter(function (text): boolean {
      return RECOGNIZED.test(text);
    }).map(function (text): Json {
      const pieces = text.split(';').map(function (one): string {
        return one.replace(/^[ \t]+|[ \t]+$/g, '');
      });
      const named = pieces.slice(1).map(function (one): [string, string] {
        const at = one.indexOf('=');
        return [one.slice(0, at < 0 ? one.length : at)
          .replace(/[ \t]+$/, '').toLowerCase(), one.slice(at + 1)];
      });
      return { pieces: pieces, named: named,
        authorities: named.filter(function (one): boolean {
          return one[0] === 'authority';
        }).map(function (one): string {
          return one[1].toLowerCase();
        }) };
    });
    if (!rows.length) {
      return answer('none');
    }
    // Before anything else is looked at.
    if (rows.some(function (row): boolean {
      return row.authorities.indexOf(authority) >= 0 &&
        row.named.some(function (one: [string, string]): boolean {
          return one[0] === 'key';
        });
    })) {
      return answer('key');
    }
    const mine = rows.filter(function (row): boolean {
      return row.authorities[0] === authority;
    });
    if (!mine.length || rows.some(function (row): boolean {
      return row.authorities.length !== 1;
    })) {
      return answer('malformed');
    }
    const uris = new Set<string>();
    const issuers = new Set<string>();
    const good = mine.every(function (row): boolean {
      // One empty piece may end a record, after its last semicolon.
      const rest = row.pieces.slice(1);
      if (rest[rest.length - 1] === '') {
        rest.pop();
      }
      let some = false;
      return row.pieces[0] === VERSION && rest.every(function (one: string):
          boolean {
        const parts = DIRECTIVE.exec(one);
        const name = parts ? parts[1].toLowerCase() : 'v';
        const value = parts ? parts[2] : '';
        if (name === 'uri') {
          some = true;
          uris.add(value);
          return IssuerAuthorizationPolicy.isAddress(value);
        }
        if (name === 'issuer') {
          some = true;
          issuers.add(value);
          return IssuerAuthorizationPolicy.isIssuer(value);
        }
        return name !== 'v';
      }) && some;
    });
    return good && uris.size <= 1
      ? answer('good', Array.from(uris)[0], Array.from(issuers))
      : answer('malformed');
  }

  private static isAddress(value: string): boolean {
    log.debug("Entering IssuerAuthorizationPolicy.isAddress().");
    const url = /^https:\/\//i.test(value) && URL.canParse(value)
      ? new URL(value) : null;
    log.debug("Leaving IssuerAuthorizationPolicy.isAddress(). " + !!url);
    return !!url && !url.username && !url.password &&
      value.indexOf('#') < 0;
  }

  /**
   * The document a policy host served, or null for one that is malformed
   * or about another authority.
   *
   * @param text - the document
   * @param authority - the Subject Authority, in lower-case A-labels
   * @returns the policy
   */
  static document(text: string, authority: string): Json | null {
    log.debug("Entering IssuerAuthorizationPolicy.document().");
    const said = StrictJson.parse(text, OauthOidcProperties.POLICY_DEPTH);
    const good = !!said && typeof said === 'object' &&
      !Array.isArray(said) && typeof said.subject_authority === 'string' &&
      said.subject_authority.toLowerCase() === authority &&
      Array.isArray(said.authorized_issuers) &&
      said.authorized_issuers.length <=
        OauthOidcProperties.POLICY_ISSUERS_MAX &&
      said.authorized_issuers.every(IssuerAuthorizationPolicy.entry) &&
      (said.last_updated === undefined ||
        !isNaN(IssuerAuthorizationPolicy.moment(said.last_updated))) &&
      IssuerAuthorizationPolicy.critical(said.crit, MEMBERS);
    log.debug("Leaving IssuerAuthorizationPolicy.document(). " + good);
    return good ? said : null;
  }

  /**
   * Whether `crit` names only members its reader knows (section 4.3 of the
   * trust framework).
   *
   * @param crit - its value, undefined where there is none
   * @param known - the members the reader knows
   * @returns whether the document may be used
   */
  static critical(crit: unknown, known: string[]): boolean {
    log.debug("Entering IssuerAuthorizationPolicy.critical().");
    log.debug("Leaving IssuerAuthorizationPolicy.critical().");
    return crit === undefined || (Array.isArray(crit) && crit.length > 0 &&
      crit.every(function (one): boolean {
        return typeof one === 'string' && one !== 'crit' &&
          known.indexOf(one) >= 0;
      }));
  }

  private static entry(one: Json): boolean {
    log.debug("Entering IssuerAuthorizationPolicy.entry().");
    const text = function (value: unknown): boolean {
      return typeof value === 'string' && value !== '';
    };
    const from = one ? IssuerAuthorizationPolicy.moment(one.valid_from) : 0;
    const until = one ? IssuerAuthorizationPolicy.moment(one.valid_until) : 0;
    const good = !!one && typeof one === 'object' && !Array.isArray(one) &&
      IssuerAuthorizationPolicy.isIssuer(one.issuer) &&
      (one.tenant === undefined || text(one.tenant)) &&
      (one.subject_identifier_formats === undefined ||
        (Array.isArray(one.subject_identifier_formats) &&
          one.subject_identifier_formats.length > 0 &&
          one.subject_identifier_formats.every(text))) &&
      (one.valid_from === undefined || !isNaN(from)) &&
      (one.valid_until === undefined || !isNaN(until)) &&
      !(from >= until);
    log.debug("Leaving IssuerAuthorizationPolicy.entry(). " + good);
    return good;
  }

  /**
   * Whether a policy lets an issuer speak for its people (section 7, step
   * 4): one entry has to pass every check.
   *
   * @param policy - the policy
   * @param said - the assertion's `iss`, its `tenant` where it has one, and
   *   the format of its Subject Identifier
   * @returns whether it does
   */
  static allows(policy: Json, said: { iss: string, tenant?: unknown,
      format: string }): boolean {
    log.debug("Entering IssuerAuthorizationPolicy.allows().");
    const now = Date.now();
    const out = policy.authorized_issuers.some(function (one: Json): boolean {
      const formats = one.subject_identifier_formats || ['email'];
      return one.issuer === said.iss && one.tenant === said.tenant &&
        formats.indexOf(said.format) >= 0 &&
        (one.valid_from === undefined || now +
          OauthOidcProperties.POLICY_SKEW_MS >=
            IssuerAuthorizationPolicy.moment(one.valid_from)) &&
        (one.valid_until === undefined ||
          now < IssuerAuthorizationPolicy.moment(one.valid_until));
    });
    log.debug("Leaving IssuerAuthorizationPolicy.allows(). " + out);
    return out;
  }
}

export = IssuerAuthorizationPolicy;
