// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: identity_assertion_targets.ts
//
// ---------------------------------------------------------------------------
// WHAT AN IDENTITY PROVIDER RECORDS ABOUT EACH AUTHORIZATION SERVER IT ISSUES
// IDENTITY ASSERTIONS FOR (#3513,
// draft-ietf-oauth-identity-assertion-authz-grant-06).
//
// An ID-JAG is read by one Resource Authorization Server, and the draft has
// the identity provider choose its identifiers FOR THAT SERVER, never for the
// client that asks: its client_id there (section 5.1), the `sub` that server
// is told at sign-in (section 5.2), its SAML name (section 3.2) and the
// tenants (section 6). None of it can be worked out from the request. An
// administrator writes it down once per server, on the ISSUING authorization
// server's profile, under the reserved name `identity_assertion_targets`:
//
//   issuer               the server's issuer identifier: the `audience`
//   relyingParty         the client id that server signs people in with here.
//                        Its subject type decides `sub`
//   clients              [{ client, clientId }]: a client here, and the id
//                        it has there. One left out has the same id
//   tenant               this issuer's tenant, where it has several
//   audienceTenant       that server's tenant, `aud_tenant`
//   audienceSubject      the attribute holding the person's id there
//   email                whether to state the mail address
//   samlServiceProvider  the entity ID that server signs people in with by
//                        SAML, whose NameID is stated in `sub_id`
//   binding              `dpop` or `mtls`, where a request proves both
//   maxAge, acrValues    the sign-in the assertion has to rest on
//   aliases              other names a client may put in `audience`, such as
//                        a URN (section 4.3). `aud` is the issuer whichever
//                        was used
//   resources            what the assertion is for where the request names no
//                        resource, and `requireResource` refuses instead
//   scopes               what is asked for where the request names no scope
//   actorDepth           the most actors that server is shown of a chain
//   continuation         what may follow an assertion for that server
//                        (`continuation_policy.ts`)
//   claims               attributes released beside the identifiers, for a
//                        server that finds people by one (section 3.2.2)
//
// It is configuration and not a discovery member, for the reason
// `resource_authorization` is not one: the document would tell everybody
// whom this service issues for.
//
// THE ONE `sub`. Section 5.2 asks for the same value in every assertion about
// a person for one server, whichever client asks. With no `relyingParty`
// recorded that value is the person's public `sub`, which a client registered
// as pairwise or ephemeral may not be shown, so that client is refused and
// not given its own `sub` (STS-AGENT-0943).
//
// A library: it registers no route and decides nothing about a request.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import OauthOidcProperties = require('./properties');
import ContinuationPolicy = require('./continuation_policy');

type Json = any;

/** One authorization server, as it is stored. */
interface Target {
  issuer: string;
  relyingParty?: string;
  clients?: Array<{ client: string, clientId: string }>;
  tenant?: string;
  audienceTenant?: string;
  audienceSubject?: string;
  email?: boolean;
  samlServiceProvider?: string;
  binding?: string;
  maxAge?: number;
  acrValues?: string[];
  aliases?: string[];
  resources?: string[];
  requireResource?: boolean;
  claims?: string[];
  scopes?: string[];
  actorDepth?: number;
  continuation?: Json;
}

const { log } = helpers;

const TEXTS = ['issuer', 'relyingParty', 'tenant', 'audienceTenant',
  'audienceSubject', 'samlServiceProvider'];
const LISTS = ['acrValues', 'aliases', 'resources', 'claims', 'scopes'];
const FLAGS = ['email', 'requireResource'];
const MEMBERS = TEXTS.concat(LISTS, FLAGS, ['clients', 'binding', 'maxAge',
  'actorDepth', 'continuation']);

// What an assertion says itself. A released attribute never replaces one.
const RESERVED = ['iss', 'sub', 'aud', 'client_id', 'iat', 'nbf', 'exp',
  'jti', 'cnf', 'act', 'may_act', 'scope', 'resource', 'sub_profile',
  'authorization_details', 'auth_time', 'acr', 'amr', 'tenant', 'aud_tenant',
  'aud_sub', 'sub_id', 'identity_continuation_handle'];

/**
 * The records of an issuing authorization server, and the claims they give.
 */
class IdentityAssertionTargets {
  /** The reserved name an administrator sets them under. */
  static readonly MEMBER = 'identity_assertion_targets';

  // A non-empty string within the bound.
  private static text(value: unknown): boolean {
    log.debug("Entering IdentityAssertionTargets.text().");
    const ok = typeof value === 'string' && value.trim() === value &&
      value.length > 0 && value.length <= OauthOidcProperties.RESOURCE_TEXT_MAX;
    log.debug("Leaving IdentityAssertionTargets.text(). " + ok);
    return ok;
  }

  // Why one record cannot be stored, or ''.
  private static entryProblem(one: Json): string {
    log.debug("Entering IdentityAssertionTargets.entryProblem().");
    let problem = '';
    if (!one || typeof one !== 'object' || Array.isArray(one)) {
      problem = 'Each entry is an object that names an issuer.';
    } else {
      const issuer = require('../common/applications')
        .identityAssertionAudienceProblem(one.issuer);
      const unknown = Object.keys(one).filter(function (key: string) {
        return MEMBERS.indexOf(key) < 0;
      });
      const bad = TEXTS.filter(function (key: string): boolean {
        return one[key] !== undefined &&
          !IdentityAssertionTargets.text(one[key]);
      });
      const clients = one.clients === undefined ? [] : one.clients;
      const lists = LISTS.filter(function (key: string): boolean {
        const list = one[key];
        return list !== undefined && !(Array.isArray(list) &&
          list.length <= OauthOidcProperties.RESOURCE_VALUES_MAX &&
          list.every(function (each: unknown): boolean {
            return IdentityAssertionTargets.text(each) &&
              !/\s/.test(String(each));
          }));
      });
      const flags = FLAGS.filter(function (key: string): boolean {
        return one[key] !== undefined && typeof one[key] !== 'boolean';
      });
      if (unknown.length) {
        problem = 'An entry has no member "' + unknown[0] + '". It has ' +
          MEMBERS.join(', ') + '.';
      } else if (issuer) {
        problem = 'An entry\'s issuer is the issuer identifier of one ' +
          'authorization server, in its canonical spelling.';
      } else if (bad.length) {
        problem = bad[0] + ' has to be text.';
      } else if (!Array.isArray(clients) ||
          clients.length > OauthOidcProperties.TARGET_CLIENTS_MAX ||
          !clients.every(function (row: Json): boolean {
            return !!row && typeof row === 'object' &&
              IdentityAssertionTargets.text(row.client) &&
              IdentityAssertionTargets.text(row.clientId) &&
              Object.keys(row).length === 2;
          }) || new Set(clients.map((row: Json) => row.client)).size !==
            clients.length) {
        problem = 'clients is a list of { client, clientId }, at most ' +
          OauthOidcProperties.TARGET_CLIENTS_MAX + ', naming each client ' +
          'once.';
      } else if (flags.length) {
        problem = flags[0] + ' is true or false.';
      } else if (lists.length) {
        problem = lists[0] + ' is a list of values with no space in them, ' +
          'at most ' + OauthOidcProperties.RESOURCE_VALUES_MAX + '.';
      } else if (one.binding !== undefined &&
          ['dpop', 'mtls'].indexOf(one.binding) < 0) {
        problem = 'binding is dpop or mtls.';
      } else if (one.maxAge !== undefined && !(Number.isInteger(one.maxAge) &&
          one.maxAge >= 0)) {
        problem = 'maxAge is a whole number of seconds.';
      } else if (one.actorDepth !== undefined &&
          !(Number.isInteger(one.actorDepth) && one.actorDepth >= 1)) {
        problem = 'actorDepth is a whole number, 1 or more.';
      } else if (one.continuation !== undefined &&
          ContinuationPolicy.issuerProblem(one.continuation)) {
        problem = ContinuationPolicy.issuerProblem(one.continuation);
      } else if (![].concat(one.audienceSubject || [], one.claims || [])
        .every(IdentityAssertionTargets.released)) {
        problem = 'audienceSubject and claims name attributes this realm ' +
          'releases as claims.';
      }
    }
    log.debug("Leaving IdentityAssertionTargets.entryProblem(). " + problem);
    return problem;
  }

  // Whether the realm has a claim for that attribute. A password or a key
  // has none, so an administrator cannot put one in an assertion.
  private static released(attribute: string): boolean {
    log.debug("Entering IdentityAssertionTargets.released().");
    const rows = require('../common/claim_attributes').rowsInRealm();
    const ok = rows.some(function (row: Json): boolean {
      return String(row.ldap).toLowerCase() === attribute.toLowerCase();
    });
    log.debug("Leaving IdentityAssertionTargets.released(). " + ok);
    return ok;
  }

  /**
   * Why a value cannot be stored under `MEMBER`.
   *
   * @param value - the value; null or false clears the records
   * @returns the sentence, or null when it can be stored
   */
  static problem(value: unknown): string | null {
    log.debug("Entering IdentityAssertionTargets.problem().");
    let why = '';
    if (value !== null && value !== false) {
      if (!Array.isArray(value) ||
          value.length > OauthOidcProperties.TARGETS_MAX) {
        why = 'It is a list of at most ' + OauthOidcProperties.TARGETS_MAX +
          ' authorization servers, or null to clear it.';
      } else {
        why = value.map(IdentityAssertionTargets.entryProblem)
          .filter(Boolean)[0] || '';
        const names = why ? [] : [].concat(...value.map((one: Json) =>
          [one.issuer].concat(one.aliases || [])));
        if (new Set(names).size !== names.length) {
          why = 'Two entries name one issuer or alias.';
        }
      }
    }
    log.debug("Leaving IdentityAssertionTargets.problem(). " + why);
    return why ? IdentityAssertionTargets.MEMBER + ' was not stored. ' + why +
      ' Nothing was changed.' : null;
  }

  /**
   * The copy that is stored.
   *
   * @param value - a value `problem()` accepted
   * @returns the records, or null for none
   */
  static stored(value: unknown): Target[] | null {
    log.debug("Entering IdentityAssertionTargets.stored().");
    const out = Array.isArray(value) && value.length
      ? JSON.parse(JSON.stringify(value)) : null;
    log.debug("Leaving IdentityAssertionTargets.stored().");
    return out;
  }

  /**
   * The record of one authorization server.
   *
   * @param profileId - the issuing server's profile
   * @param issuer - the server an assertion is for
   * @returns the record, or one that says nothing but the issuer
   */
  static of(profileId: unknown, issuer: string): Target {
    log.debug("Entering IdentityAssertionTargets.of().");
    const servers = require('./authorization_servers');
    const found = servers.assertionTargets(profileId)
      .filter(function (one: Target): boolean {
        return one.issuer === issuer;
      })[0];
    log.debug("Leaving IdentityAssertionTargets.of(). " + !!found);
    return found || { issuer: issuer };
  }

  /**
   * The issuer identifier an `audience` value stands for.
   *
   * @param profileId - the issuing server's profile
   * @param audience - the value a request named
   * @returns the issuer of the server that has it as an alias, or the value
   */
  static issuerNamed(profileId: unknown, audience: string): string {
    log.debug("Entering IdentityAssertionTargets.issuerNamed().");
    const servers = require('./authorization_servers');
    const found = servers.assertionTargets(profileId)
      .filter(function (one: Target): boolean {
        return (one.aliases || []).indexOf(audience) >= 0;
      })[0];
    log.debug("Leaving IdentityAssertionTargets.issuerNamed(). " + !!found);
    return found ? found.issuer : audience;
  }

  /**
   * The client id a client has at that server (section 5.1).
   *
   * @param target - the record
   * @param clientId - the client here
   * @returns its id there
   */
  static clientIdAt(target: Target, clientId: string): string {
    log.debug("Entering IdentityAssertionTargets.clientIdAt().");
    const row = (target.clients || []).filter(function (one): boolean {
      return one.client === clientId;
    })[0];
    log.debug("Leaving IdentityAssertionTargets.clientIdAt(). " + !!row);
    return row ? row.clientId : clientId;
  }

  // The `sub` for that server, or '' where there is none that may be stated.
  private static subjectAt(target: Target, clientId: string,
      localSub: string): string {
    log.debug("Entering IdentityAssertionTargets.subjectAt().");
    const applications = require('../common/applications');
    const typeOf = function (id: string): string {
      log.debug("Entering typeOf().");
      const config = applications.clientConfigOf(id) || {};
      log.debug("Leaving typeOf().");
      return String(config.subject_type || 'public');
    };
    const party = String(target.relyingParty || '');
    let out = '';
    if (party) {
      // An ephemeral `sub` is another one at every sign-in, so that server
      // could never find the person by it.
      // And a party whose stored subject type is not known has none to state.
      const pairwise = require('./pairwise_subjects');
      out = typeOf(party) === 'ephemeral' || pairwise.issuanceRefusal(party)
        ? '' : String(pairwise.subjectFor(party, localSub));
    } else {
      out = typeOf(clientId) === 'public' ? localSub : '';
    }
    log.debug("Leaving IdentityAssertionTargets.subjectAt(). " + !!out);
    return out;
  }

  // The value of one released attribute of the person, or ''.
  private static attributeOf(username: string, attribute: string): string {
    log.debug("Entering IdentityAssertionTargets.attributeOf().");
    const claims = username ? require('../common/claim_attributes')
      .claimsForAttributes([attribute], username).claims : {};
    const first = Object.keys(claims || {}).map(function (name: string) {
      return [].concat(claims[name])[0];
    })[0] as unknown;
    log.debug("Leaving IdentityAssertionTargets.attributeOf().");
    return typeof first === 'string' || typeof first === 'number'
      ? String(first) : '';
  }

  /**
   * The identifiers an assertion for that server carries.
   *
   * @param target - the record
   * @param who - `clientId`, the client that asks; `localSub`, the person's
   *   public `sub`; and `username`
   * @returns the claims, or null where no `sub` may be stated or the SAML
   *   name is one that does not last
   */
  static claims(target: Target, who: { clientId: string, localSub: string,
      username: string }): Json | null {
    log.debug("Entering IdentityAssertionTargets.claims().");
    const sub = IdentityAssertionTargets.subjectAt(target, who.clientId,
      who.localSub);
    const saml = target.samlServiceProvider;
    const name = saml ? require('../saml/saml2_sso').subjectNameAt(saml,
      who.username) : null;
    if (!sub || (saml && !name)) {
      log.debug("Leaving IdentityAssertionTargets.claims(). None.");
      return null;
    }
    const released = target.claims && who.username
      ? require('../common/claim_attributes').claimsForAttributes(
        target.claims, who.username).claims : {};
    const out: Json = {};
    Object.keys(released || {}).forEach(function (key: string): void {
      if (RESERVED.indexOf(key) < 0) {
        out[key] = released[key];
      }
    });
    out.sub = sub;
    out.client_id = IdentityAssertionTargets.clientIdAt(target, who.clientId);
    const more: Json = {
      sub_id: name || undefined,
      tenant: target.tenant,
      aud_tenant: target.audienceTenant,
      aud_sub: target.audienceSubject
        ? IdentityAssertionTargets.attributeOf(who.username,
          target.audienceSubject) : '',
      email: target.email === true
        ? IdentityAssertionTargets.attributeOf(who.username, 'mail') : ''
    };
    Object.keys(more).forEach(function (key: string): void {
      if (more[key]) {
        out[key] = more[key];
      }
    });
    log.debug("Leaving IdentityAssertionTargets.claims().");
    return out;
  }
}

export = IdentityAssertionTargets;
