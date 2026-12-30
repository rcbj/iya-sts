// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: trusted_issuers.ts
//
// ---------------------------------------------------------------------------
// THE ISSUERS A RESOURCE AUTHORIZATION SERVER REDEEMS IDENTITY ASSERTIONS
// FROM, AND WHO AN ASSERTION OF EACH IS ABOUT (#3513).
//
// One row of `resource_authorization.issuers` is one issuer and the
// federation relationship that identifies its people. What else a row says
// is off until an administrator writes it, because each is one more thing
// that issuer's word is taken for:
//
//   actors           'chained' takes an actor that was itself delegated to
//                    (`agent_platform_grant.ts`'s `actor()`)
//   clients          'any' redeems for a client that is no agent's, the plain
//                    case of the ID-JAG draft. 'agents' is the default
//   saml             { issuer, federation }: the entity ID and relationship
//                    of the same identity provider's SAML side, by which a
//                    `sub_id` of format saml-nameid is found (section 3.2)
//   audienceSubject  'sub', 'username' or 'mail': what `aud_sub`, this
//                    server's own identifier of the person as the issuer
//                    states it, is compared with (section 5.2)
//   email            true finds a person by the assertion's address, and only
//                    where `assertion_issuer_trust.ts` says it is the
//                    issuer's to state
//   domains          the registrable domains this issuer is believed about,
//                    where no trust method asks their owner
//   provision        true creates a person nobody here is, where the
//                    federation relationship itself creates people
//
// `sub` DECIDES WHERE IT IS LINKED. The other two are read only where it is
// linked to nobody, and where both are read they have to agree. More than one
// person is nobody. A mail address is not an identifier an issuer can be
// trusted with by default, so without a trust policy `email` finds nobody.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import OauthOidcProperties = require('./properties');
import ContinuationPolicy = require('./continuation_policy');

type Json = any;

interface Person {
  username: string;
  dn: string;
}

const { log } = helpers;

const TRANSIENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';

// The members with a closed list of values, the default first.
const CHOICES: Record<string, unknown[]> = {
  actors: ['direct', 'chained'],
  clients: ['agents', 'any'],
  audienceSubject: [null, 'sub', 'username', 'mail'],
  provision: [false, true],
  email: [false, true]
};
const DOMAIN = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const MEMBERS = ['issuer', 'federation', 'saml', 'continuation', 'domains']
  .concat(Object.keys(CHOICES));

/**
 * Validates, stores and reads the trusted issuers of a Resource
 * Authorization Server, and resolves the person an assertion names.
 */
class TrustedIssuers {
  /** What a row may have, for the sentence of a refusal. */
  static readonly SHAPE = '{ issuer, federation }, and optionally actors ' +
    '(direct or chained), clients (agents or any), saml ({ issuer, ' +
    'federation }), audienceSubject (sub, username or mail), provision ' +
    'and email (true or false), domains (registrable domains) and ' +
    'continuation ({ identities, lifetime })';

  /**
   * One row as it is stored, or null where it cannot be.
   *
   * @param row - the row an administrator wrote
   * @param text - the reader of a bounded text, null for anything else
   * @returns the row without its defaults, or null
   */
  static stored(row: unknown, text: (value: unknown) => string | null):
      Json | null {
    log.debug("Entering TrustedIssuers.stored().");
    const pair = function (value: Json): Json | null {
      log.debug("Entering pair().");
      const issuer = value && typeof value === 'object' &&
        !Array.isArray(value) ? text(value.issuer) : null;
      const federation = issuer ? text(value.federation) : null;
      log.debug("Leaving pair().");
      return issuer && federation
        ? { issuer: issuer, federation: federation } : null;
    };
    const one = row as Json;
    const out = pair(one);
    const known = !!out && Object.keys(one).every(function (key): boolean {
      return MEMBERS.indexOf(key) >= 0;
    });
    const chosen = Object.keys(CHOICES).filter(function (key): boolean {
      return known && one[key] !== undefined;
    });
    const saml = known && one.saml ? pair(one.saml) : null;
    if (!out || !known || (one.saml && (!saml ||
        Object.keys(one.saml).length !== 2)) ||
        (one.continuation !== undefined &&
          !ContinuationPolicy.serverAccepts(one.continuation)) ||
        (one.domains !== undefined && !(Array.isArray(one.domains) &&
          one.domains.length > 0 && one.domains.length <=
            OauthOidcProperties.RESOURCE_VALUES_MAX &&
          one.domains.every(function (name: unknown): boolean {
            return typeof name === 'string' && DOMAIN.test(name);
          }))) ||
        !chosen.every(function (key): boolean {
          return CHOICES[key].indexOf(one[key]) >= 0;
        })) {
      log.debug("Leaving TrustedIssuers.stored(). No.");
      return null;
    }
    chosen.forEach(function (key): void {
      if (one[key] !== CHOICES[key][0]) {
        out[key] = one[key];
      }
    });
    if (saml) {
      out.saml = saml;
    }
    if (one.domains) {
      out.domains = one.domains.slice();
    }
    if (one.continuation) {
      out.continuation = JSON.parse(JSON.stringify(one.continuation));
    }
    log.debug("Leaving TrustedIssuers.stored().");
    return out;
  }

  /**
   * The row of one issuer, or the one for issuers nobody listed where the
   * server's trust policy has it. `assertion_issuer_trust.ts` has judged the
   * issuer by then.
   *
   * @param resourceAs - the server's configuration, or null
   * @param issuer - the issuer
   * @returns the row, or null
   */
  static row(resourceAs: Json, issuer: string): Json | null {
    log.debug("Entering TrustedIssuers.row().");
    const found = ((resourceAs && resourceAs.issuers) || [])
      .filter(function (one: Json): boolean {
        return !!one && one.issuer === issuer && !!one.federation;
      })[0];
    const any = !found && resourceAs && resourceAs.trustPolicy &&
      resourceAs.trustPolicy.unlisted;
    log.debug("Leaving TrustedIssuers.row(). " + !!(found || any));
    return found || (any ? Object.assign({ issuer: issuer }, any) : null);
  }

  // The one person with that link, null for nobody, and undefined for more
  // than one.
  private static linked(federationId: string, issuer: string,
      subject: string): Person | null | undefined {
    log.debug("Entering TrustedIssuers.linked().");
    const people = (require('../federation/federation').peopleLinkedBy(
      require('../federation/federation_links').linkValue(
        federationId, issuer, subject)) || []) as Person[];
    log.debug("Leaving TrustedIssuers.linked(). " + people.length);
    return TrustedIssuers.only(people);
  }

  private static only(people: Person[]): Person | null | undefined {
    log.debug("Entering TrustedIssuers.only().");
    const one = people.length === 1 && people[0] && people[0].username &&
      people[0].dn ? people[0] : undefined;
    log.debug("Leaving TrustedIssuers.only().");
    return people.length ? one : null;
  }

  // The person `aud_sub` names, by the one attribute the row chose.
  private static ownSubject(kind: string, value: string):
      Person | null | undefined {
    log.debug("Entering TrustedIssuers.ownSubject().");
    const federation = require('../federation/federation');
    let people: Person[] = [];
    if (kind === 'mail') {
      people = federation.peopleByMail(value) || [];
    } else {
      const name = kind === 'sub' ? String(helpers.nameForSubject(value) || '')
        : value;
      const found = name ? federation.federatedPerson(name) : null;
      // A name finds an entry by more than its username, and only that is
      // what the row said to compare.
      const exact = !!found && (kind === 'sub'
        ? helpers.subjectForName(String(found.username)) === value
        : String(found.username).toLowerCase() === value.toLowerCase());
      people = exact ? [found] : [];
    }
    log.debug("Leaving TrustedIssuers.ownSubject(). " + people.length);
    return TrustedIssuers.only(people);
  }

  /**
   * The one person an assertion is about here.
   *
   * @param row - the issuer's row, or null where the registration of the
   *   platform is all there is
   * @param federationId - the relationship that identifies its people
   * @param claims - the verified claims
   * @param address - the mail address the issuer was found to be believed
   *   about, or ''
   * @returns the person, or null for nobody, and for more than one
   */
  static person(row: Json, federationId: string, claims: Json,
      address: string): Person | null {
    log.debug("Entering TrustedIssuers.person().");
    const bySub = TrustedIssuers.linked(federationId, claims.iss, claims.sub);
    if (bySub !== null || !row) {
      log.debug("Leaving TrustedIssuers.person(). " + !!bySub);
      return bySub || null;
    }
    const found: Array<Person | null | undefined> = [];
    const id = claims.sub_id;
    if (row.saml && id && typeof id === 'object' &&
        id.format === 'saml-nameid' && id.issuer === row.saml.issuer &&
        typeof id.nameid === 'string' && id.nameid &&
        id.nameid_format !== TRANSIENT) {
      // A name with a qualifier is linked under it, as a sign-in links it.
      const under = typeof id.name_qualifier === 'string' &&
        id.name_qualifier ? id.name_qualifier : row.saml.issuer;
      found.push(TrustedIssuers.linked(row.saml.federation, under,
        id.nameid));
    }
    if (row.audienceSubject && typeof claims.aud_sub === 'string' &&
        claims.aud_sub) {
      found.push(TrustedIssuers.ownSubject(row.audienceSubject,
        claims.aud_sub));
    }
    if (row.email && address) {
      found.push(TrustedIssuers.only((require('../federation/federation')
        .peopleByMail(address) || []) as Person[]));
    }
    const some = found.filter(function (one): boolean {
      return one !== null;
    });
    const agree = some.length > 0 && some.every(function (one): boolean {
      return !!one && one.dn === (some[0] as Person).dn;
    });
    if (agree || some.length || !row.provision) {
      log.debug("Leaving TrustedIssuers.person(). " + agree);
      return agree ? some[0] as Person : null;
    }
    const made = require('../federation/federation_sp').provisionAsserted(
      federationId, claims) ? TrustedIssuers.linked(federationId,
        claims.iss, claims.sub) : null;
    log.debug("Leaving TrustedIssuers.person(). Made: " + !!made);
    return made || null;
  }
}

export = TrustedIssuers;
