// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: assertion_issuer_trust.ts
//
// ---------------------------------------------------------------------------
// WHICH ISSUERS THIS AUTHORIZATION SERVER BELIEVES, AS A POLICY (#3513,
// draft-mcguinness-oauth-id-assertion-framework-01).
//
// The list of trusted issuers stays the default, and says everything while a
// server has no `trustPolicy`. With one, every ID-JAG presented there has to
// satisfy EVERY category of method the policy lists, a listed issuer's too:
//
//   issuer_authentication            openid_federation, any one of them
//   subject_namespace_authorization  domain_authorized_issuer, at most one
//
// AND AN ISSUER NOBODY LISTED may be accepted under the policy's `unlisted`
// row, which is a trusted issuer's row without the issuer. That needs
// openid_federation, because nothing else here vouches for the keys of an
// issuer no administrator wrote down, and dialling an address an assertion
// states is not a way to find them.
//
// THE EMAIL ADDRESS IS NOBODY'S until its domain's owner has authorized the
// issuer, or the issuer's own row says which domains it is believed about.
// Until then it is taken out of the claims, so nothing after this links,
// creates or describes anybody by it.
//
// A REFUSAL IS ONE SENTENCE. The code on the audit row says which check it
// was; the client is not told (section 5.2).
// ---------------------------------------------------------------------------

import nodeUrl = require('url');
import helpers = require('../common/helpers');
import config = require('../common/config');
import PublicSuffix = require('../common/public_suffix');
import DomainAuthorizedIssuer = require('./domain_authorized_issuer');
import FederatedIssuer = require('./federated_issuer');
import OauthOidcProperties = require('./properties');

type Json = any;

const { log } = helpers;

const PROFILE = 'urn:ietf:params:oauth:grant-profile:id-jag';
const FORMATS = ['email'];
const MEMBERS = ['methods', 'formats', 'unlisted'];

/** Stores, publishes and applies a Grant Issuer Trust Policy. */
class AssertionIssuerTrust {
  /** What a policy may have, for the sentence of a refusal. */
  static readonly SHAPE = '{ methods: [{ method: openid_federation, ' +
    'trust_anchors, trust_marks }, { method: domain_authorized_issuer, ' +
    'lookup }] }, and optionally formats ([email]) and unlisted (a trusted ' +
    'issuer without its issuer, which needs openid_federation)';

  /**
   * One policy as it is stored, or null where it cannot be.
   *
   * @param value - what an administrator wrote
   * @param row - reads the `unlisted` row as a trusted issuer's
   * @returns the policy, or null
   */
  static stored(value: Json, row: (one: Json) => Json | null): Json | null {
    log.debug("Entering AssertionIssuerTrust.stored().");
    const good = !!value && typeof value === 'object' &&
      !Array.isArray(value) && Object.keys(value).every(function (key) {
        return MEMBERS.indexOf(key) >= 0;
      }) && Array.isArray(value.methods) && value.methods.length > 0 &&
      value.methods.length <= OauthOidcProperties.RESOURCE_VALUES_MAX &&
      value.methods.every(function (one: Json): boolean {
        return !!one && typeof one === 'object' &&
          (one.method === FederatedIssuer.METHOD
            ? FederatedIssuer.acceptable(one)
            : one.method === DomainAuthorizedIssuer.METHOD &&
              DomainAuthorizedIssuer.acceptable(one));
      }) && AssertionIssuerTrust.of(value, DomainAuthorizedIssuer.METHOD)
      .length <= 1 && (value.formats === undefined ||
        (Array.isArray(value.formats) && value.formats.length > 0 &&
          value.formats.every(function (one: unknown): boolean {
            return FORMATS.indexOf(String(one)) >= 0;
          })));
    let unlisted: Json = null;
    if (good && value.unlisted) {
      // Any issuer will do to read the rest of the row by.
      unlisted = !value.unlisted.issuer &&
        AssertionIssuerTrust.of(value, FederatedIssuer.METHOD).length
        ? row(Object.assign({ issuer: 'https://unlisted.invalid' },
                            value.unlisted)) : null;
    }
    if (!good || (value.unlisted && !unlisted)) {
      log.debug("Leaving AssertionIssuerTrust.stored(). No.");
      return null;
    }
    const out: Json = { methods: JSON.parse(JSON.stringify(value.methods)) };
    if (value.formats) {
      out.formats = value.formats.slice();
    }
    if (unlisted) {
      delete unlisted.issuer;
      out.unlisted = unlisted;
    }
    log.debug("Leaving AssertionIssuerTrust.stored().");
    return out;
  }

  private static of(policy: Json, method: string): Json[] {
    log.debug("Entering AssertionIssuerTrust.of().");
    log.debug("Leaving AssertionIssuerTrust.of().");
    return policy.methods.filter(function (one: Json): boolean {
      return !!one && one.method === method;
    });
  }

  /**
   * Whether trust policies are evaluated here.
   *
   * @returns whether they are
   */
  static enabled(): boolean {
    log.debug("Entering AssertionIssuerTrust.enabled().");
    const on = config.value('oauth2.identityAssertionTrustPolicy') === '01';
    log.debug("Leaving AssertionIssuerTrust.enabled(). " + on);
    return on;
  }

  /**
   * The policy a server publishes (section 4.2), or null for none. The
   * issuers it lists are not in it: section 8 keeps those to itself.
   *
   * @param resourceAs - the server's configuration
   * @param issuer - its issuer identifier
   * @returns the document
   */
  static document(resourceAs: Json, issuer: string): Json | null {
    log.debug("Entering AssertionIssuerTrust.document().");
    const policy = resourceAs && resourceAs.trustPolicy;
    if (!policy || !AssertionIssuerTrust.enabled()) {
      log.debug("Leaving AssertionIssuerTrust.document(). None.");
      return null;
    }
    log.debug("Leaving AssertionIssuerTrust.document().");
    return { resource_authorization_server: issuer,
      authorization_grant_profiles_supported: [PROFILE],
      subject_identifier_formats_supported: policy.formats,
      issuer_trust_methods: policy.methods };
  }

  /**
   * The metadata member that says where the policy is (section 4.1).
   *
   * @param resourceAs - the server's configuration, or null
   * @param at - the server's base address
   * @returns the member, or none
   */
  static metadata(resourceAs: Json, at: string): Json {
    log.debug("Entering AssertionIssuerTrust.metadata().");
    const said = AssertionIssuerTrust.document(resourceAs, at);
    log.debug("Leaving AssertionIssuerTrust.metadata(). " + !!said);
    // The address is an https one or there is none.
    return said && /^https:/.test(at)
      ? { grant_issuer_trust_policy_uri: at + '/oauth2/trust-policy' } : {};
  }

  /**
   * The Subject Authority of the `email` claim (section 4.5.1).
   *
   * @param claims - the claims
   * @returns a promise of `{ authority, address }`, the address with its
   *   whole domain in A-labels, or of a `why` of 'invalid' or 'unknown'
   */
  static async authorityOf(claims: Json): Promise<Json> {
    log.debug("Entering AssertionIssuerTrust.authorityOf().");
    const parts = typeof claims.email === 'string' &&
      claims.email_verified === true ? claims.email.split('@') : [];
    const domain = parts.length === 2 && parts[0] &&
      parts[0].indexOf('"') < 0
      ? AssertionIssuerTrust.ascii(parts[1].replace(/\.$/, '')) : '';
    if (!domain) {
      log.debug("Leaving AssertionIssuerTrust.authorityOf(). Invalid.");
      return { why: 'invalid' };
    }
    const authority = await PublicSuffix.registrable(domain);
    log.debug("Leaving AssertionIssuerTrust.authorityOf(). " + !!authority);
    return authority ? { authority: authority,
                         address: parts[0] + '@' + domain }
      : { why: authority === null ? 'unknown' : 'invalid' };
  }

  // ToASCII with every check on (UTS 46): the mapping is node's, and what it
  // lets through that the checks do not is refused here.
  private static ascii(domain: string): string {
    log.debug("Entering AssertionIssuerTrust.ascii().");
    // eslint-disable-next-line no-control-regex
    const odd = /[\x00-\x2c\x2f\x3a-\x40\x5b-\x60\x7b-\x7f]/;
    const out = odd.test(domain) ? '' : nodeUrl.domainToASCII(domain);
    const shown = out ? nodeUrl.domainToUnicode(out).split('.') : [];
    const good = !!out && out.length <= 253 &&
      out.split('.').every(function (one, at): boolean {
        const u = shown[at] || '';
        return one.length <= 63 && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/
          .test(one) && !/^-|-$|^..--/u.test(u);
      });
    log.debug("Leaving AssertionIssuerTrust.ascii(). " + good);
    return good ? out : '';
  }

  /**
   * Judges an assertion whose signature the issuer's registered keys have
   * verified, or which claims an issuer nobody listed (section 5.2).
   *
   * @param input - `resourceAs`, the `request`, the `assertion`, its
   *   `claims`, and `verified`, whether a registered key signed it
   * @returns a promise of the claims that may be used from here on, or of
   *   the `code` of the check that failed
   */
  static async judge(input: Json): Promise<{ claims?: Json, code?: string }> {
    log.debug("Entering AssertionIssuerTrust.judge().");
    const no = function (code: string): Json {
      log.debug("Leaving AssertionIssuerTrust.judge(). " + code);
      return { code: code };
    };
    const policy = input.resourceAs && input.resourceAs.trustPolicy;
    const claims = input.claims;
    if (!policy) {
      log.debug("Leaving AssertionIssuerTrust.judge(). No policy.");
      return input.verified ? { claims: claims } : { code: 'STS-AGENT-0600' };
    }
    if (!AssertionIssuerTrust.enabled()) {
      // One that is stored and not evaluated would be one that is met.
      return no('STS-AGENT-0967');
    }
    const row = (input.resourceAs.issuers || []).filter(function (one: Json) {
      return one.issuer === claims.iss;
    })[0];
    if (!row && !policy.unlisted) {
      return no('STS-AGENT-0903');
    }
    // An issuer nobody listed has no tenant anybody here trusts it for
    // (ID-JAG section 4.4.1).
    if (!row && claims.tenant !== undefined) {
      return no('STS-AGENT-0993');
    }
    if (claims.email !== undefined && policy.formats &&
        policy.formats.indexOf('email') < 0) {
      return no('STS-AGENT-0968');
    }
    const budget = { left: OauthOidcProperties.TRUST_FETCHES_MAX };
    const said = { iss: claims.iss, assertion: input.assertion,
                   request: input.request };
    const members = AssertionIssuerTrust.of(policy, FederatedIssuer.METHOD);
    // Who signed it, before anybody is asked about a domain it names.
    let member = members.length ? 'no' : 'yes';
    for (const one of members) {
      if (member !== 'yes') {
        const is = await FederatedIssuer.authenticates(one, said, budget);
        member = is === 'no' && member === 'unknown' ? member : is;
      }
    }
    if (member !== 'yes') {
      return no(member === 'no' ? 'STS-AGENT-0991' : 'STS-AGENT-0992');
    }
    const owner = AssertionIssuerTrust.of(policy,
                                          DomainAuthorizedIssuer.METHOD)[0];
    const out = Object.assign({}, claims);
    delete out.email;
    delete out.email_verified;
    const local = (row && row.domains) || [];
    if (owner || (local.length && claims.email !== undefined)) {
      const found = await AssertionIssuerTrust.authorityOf(claims);
      let may = !owner && local.indexOf(found.authority) >= 0;
      if (owner) {
        if (!found.authority) {
          return no(found.why === 'unknown' ? 'STS-AGENT-0990'
            : 'STS-AGENT-0968');
        }
        const answer = await DomainAuthorizedIssuer.authorizes(owner,
          found.authority, { iss: claims.iss, tenant: claims.tenant,
                             format: 'email' }, budget);
        if (answer !== 'yes') {
          return no(answer === 'no' ? 'STS-AGENT-0969' : 'STS-AGENT-0990');
        }
        may = true;
      }
      if (may) {
        out.email = found.address;
        out.email_verified = true;
      }
    }
    log.debug("Leaving AssertionIssuerTrust.judge(). Trusted.");
    return { claims: out };
  }
}

export = AssertionIssuerTrust;
