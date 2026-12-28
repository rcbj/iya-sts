// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: federated_issuer.ts
//
// ---------------------------------------------------------------------------
// THE TRUST METHOD openid_federation (#3513, "OpenID Federation Trust Method
// for JWT Authorization Grants", the draft beside the trust framework's).
//
// It says WHO SIGNED: the issuer is a leaf of a federation this realm knows
// the anchor of, it carries the Trust Marks the policy wants, and the
// signature verifies under a key of the metadata that federation applied its
// policy to. It never says the issuer may speak for a domain's people.
//
// THE CHAIN IS `oidfed/`'s, resolved, cached and bounded there, and its Trust
// Marks are the ones that module has verified against the same anchor. What
// is added here is what the method asks beyond that: whose mark it has to
// be, and that a mark with no expiry is still active.
//
// NO OTHER KEY SET IS TRIED. Where the metadata names a source, that source
// is the answer, and one that cannot be read is an answer nobody has.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import HttpStatus = require('../common/http_status');
import DomainAuthorizedIssuer = require('./domain_authorized_issuer');
import OauthOidcProperties = require('./properties');

type Json = any;
type Verdict = 'yes' | 'no' | 'unknown';

const { log } = helpers;

const ROLES = ['openid_provider', 'oauth_authorization_server'];

/** Authenticates an issuer through its federation. */
class FederatedIssuer {
  static readonly METHOD = 'openid_federation';

  /**
   * Whether a method object may be listed.
   *
   * @param one - the object
   * @returns whether its members are ones the method defines
   */
  static acceptable(one: Json): boolean {
    log.debug("Entering FederatedIssuer.acceptable().");
    const url = function (value: unknown): boolean {
      return typeof value === 'string' && /^https?:\/\/\S+$/.test(value) &&
        value.length <= OauthOidcProperties.RESOURCE_TEXT_MAX;
    };
    const list = function (value: unknown,
        good: (one: Json) => boolean): boolean {
      return Array.isArray(value) && value.length > 0 && value.length <=
        OauthOidcProperties.RESOURCE_VALUES_MAX && value.every(good);
    };
    const out = Object.keys(one).every(function (key): boolean {
      return ['method', 'trust_anchors', 'trust_marks'].indexOf(key) >= 0;
    }) && list(one.trust_anchors, url) && (one.trust_marks === undefined ||
      list(one.trust_marks, function (mark: Json): boolean {
        return !!mark && typeof mark === 'object' &&
          Object.keys(mark).every(function (key): boolean {
            return key === 'trust_mark_type' || key === 'issuer';
          }) && url(mark.trust_mark_type) &&
          (mark.issuer === undefined || url(mark.issuer));
      }));
    log.debug("Leaving FederatedIssuer.acceptable(). " + out);
    return out;
  }

  /**
   * Whether an assertion's issuer is an authentic member of a federation the
   * method lists, and signed it.
   *
   * @param method - the method object
   * @param said - `iss`, the assertion, and the `request` it came in
   * @param budget - what this request may still fetch
   * @returns a promise of 'yes', 'no', or 'unknown' where nobody can say
   */
  static async authenticates(method: Json, said: Json, budget: Json):
      Promise<Verdict> {
    log.debug("Entering FederatedIssuer.authenticates().");
    const oidfed = require('../oidfed/oidfed');
    let out: Verdict = 'unknown';
    try {
      // The issuer chose what is fetched, so all of them together have a
      // limit. A chain that is held costs nothing of it.
      if (budget.left > 0 && DomainAuthorizedIssuer.within('chains',
        OauthOidcProperties.CHAIN_LOOKUPS_A_MINUTE)) {
        budget.left -= 1;
        const got = await oidfed.resolve(said.request, said.iss,
                                         method.trust_anchors, true);
        out = got.ok ? await FederatedIssuer.judged(method, said, got, budget)
          : 'unknown';
      }
    } catch (e) {
      log.debug("Caught in FederatedIssuer.authenticates(): " +
        ((e && (e as Error).message) || e));
      out = 'unknown';
    }
    log.debug("Leaving FederatedIssuer.authenticates(). " + out);
    return out;
  }

  private static async judged(method: Json, said: Json, got: Json,
      budget: Json): Promise<Verdict> {
    log.debug("Entering FederatedIssuer.judged().");
    const metadata = got.resolved.metadata || {};
    const roles = ROLES.filter(function (one): boolean {
      return !!metadata[one] && typeof metadata[one] === 'object';
    });
    if (!roles.length) {
      log.debug("Leaving FederatedIssuer.judged(). No role.");
      return 'no';
    }
    for (const wanted of method.trust_marks || []) {
      const marked = await FederatedIssuer.marked(wanted, said, got, budget);
      if (marked !== 'yes') {
        log.debug("Leaving FederatedIssuer.judged(). A mark: " + marked);
        return marked;
      }
    }
    const sources = roles.map(function (one): Json {
      return metadata[one];
    }).filter(function (one): boolean {
      return one.jwks || one.signed_jwks_uri || one.jwks_uri;
    });
    let out: Verdict = sources.length ? 'no' : 'unknown';
    for (const source of sources) {
      const keys = await FederatedIssuer.keys(source, said, got, budget);
      if (!keys) {
        out = 'unknown';
      } else if (await FederatedIssuer.signed(said.assertion, keys)) {
        log.debug("Leaving FederatedIssuer.judged(). Signed.");
        return 'yes';
      }
    }
    log.debug("Leaving FederatedIssuer.judged(). " + out);
    return out;
  }

  // The key set of one source, or null.
  private static async keys(source: Json, said: Json, got: Json,
      budget: Json): Promise<Json | null> {
    log.debug("Entering FederatedIssuer.keys().");
    const read = await require('../oidfed/oidfed_registration')
      .rpKeys(source, got.resolved, said.iss);
    let out = read.ok && read.jwks ? read.jwks : null;
    if (read.ok && read.jwksUri && budget.left > 0) {
      budget.left -= 1;
      const header = helpers.jsonFromB64u(String(said.assertion)
        .split('.')[0]) || {};
      const fetched = await require('./client_jwks').ensure(read.jwksUri,
        typeof header.kid === 'string' ? header.kid : '');
      out = fetched && fetched.ok ? fetched.jwks : null;
    }
    log.debug("Leaving FederatedIssuer.keys(). " + !!out);
    return out;
  }

  private static async signed(assertion: string, jwks: Json):
      Promise<boolean> {
    log.debug("Entering FederatedIssuer.signed().");
    let out = false;
    try {
      out = !!await require('./agent_platform_grant').signedBy(assertion,
                                                               jwks);
    } catch (e) {
      // Its times are another check's to refuse, by the same claims.
      log.debug("Caught in FederatedIssuer.signed(): " +
        ((e && (e as Error).message) || e));
      out = false;
    }
    log.debug("Leaving FederatedIssuer.signed(). " + out);
    return out;
  }

  // Whether the leaf carries one Trust Mark the policy wants.
  private static async marked(wanted: Json, said: Json, got: Json,
      budget: Json): Promise<Verdict> {
    log.debug("Entering FederatedIssuer.marked().");
    const chain = got.resolved.chain || [];
    const last = chain[chain.length - 1] || {};
    let issuers: Json = [wanted.issuer];
    if (!wanted.issuer) {
      let anchor = last.iss === last.sub ? last : null;
      if (!anchor) {
        const tc = require('../oidfed/oidfed').chainResolver(said.request,
                                                              true);
        budget.left -= 1;
        const read = await tc.configurationOf(got.anchor.entityId,
          tc.constructor.newWalk());
        anchor = read.ok ? read.claims : null;
      }
      if (!anchor) {
        log.debug("Leaving FederatedIssuer.marked(). No anchor.");
        return 'unknown';
      }
      issuers = (anchor.trust_mark_issuers || {})[wanted.trust_mark_type];
    }
    let out: Verdict = 'no';
    const marks = Array.isArray(issuers) ? got.marks : [];
    for (const one of marks) {
      const claims = helpers.jsonFromB64u(String(one.trust_mark)
        .split('.')[1]) || {};
      if (one.trust_mark_type === wanted.trust_mark_type &&
          claims.trust_mark_type === wanted.trust_mark_type &&
          issuers.indexOf(claims.iss) >= 0) {
        const state = typeof claims.exp === 'number'
          ? (claims.exp > Date.now() / 1000 ? 'yes' : 'no')
          : await FederatedIssuer.active(one.trust_mark, claims, said, got,
                                         budget);
        if (state === 'yes') {
          log.debug("Leaving FederatedIssuer.marked(). Yes.");
          return 'yes';
        }
        out = state === 'unknown' ? 'unknown' : out;
      }
    }
    log.debug("Leaving FederatedIssuer.marked(). " + out);
    return out;
  }

  // A mark that does not expire is asked about at its issuer, where that
  // publishes a place to ask (OpenID Federation 1.1 section 8.4).
  private static async active(mark: string, claims: Json, said: Json,
      got: Json, budget: Json): Promise<Verdict> {
    log.debug("Entering FederatedIssuer.active().");
    const oidfed = require('../oidfed/oidfed');
    const Statement = require('../oidfed/entity_statement');
    if (claims.iss === oidfed.entityId(said.request)) {
      // This realm issued it, and `verifiedMarks()` read the register.
      log.debug("Leaving FederatedIssuer.active(). Its own.");
      return 'yes';
    }
    if (budget.left < 2) {
      log.debug("Leaving FederatedIssuer.active(). The limit.");
      return 'unknown';
    }
    budget.left -= 2;
    const issuer = await oidfed.resolve(said.request, claims.iss,
                                        [got.anchor.entityId], true);
    if (!issuer.ok) {
      log.debug("Leaving FederatedIssuer.active(). No issuer.");
      return 'unknown';
    }
    const at = ((issuer.resolved.metadata || {}).federation_entity || {})
      .federation_trust_mark_status_endpoint;
    if (!at) {
      log.debug("Leaving FederatedIssuer.active(). Not published.");
      return 'yes';
    }
    const answer: Json = await require('../federation/federation_http')
      .fetchPublished(String(at), { method: 'POST',
        // A question, asked while the token request is open (#1590).
        exchange: 'a trust mark\'s status, asked of its issuer',
        accept: 'application/' + Statement.TYP.TRUST_MARK_STATUS,
        contentType: 'application/x-www-form-urlencoded',
        body: 'trust_mark=' + encodeURIComponent(mark),
        timeoutMs: Number(config.value('oidfed.fetchTimeoutMs')),
        maxBytes: Number(config.value('oidfed.fetchMaxBytes')) });
    const chain = issuer.resolved.chain || [];
    const read = answer.ok && answer.status === HttpStatus.OK
      ? Statement.verify(String(answer.body || '').trim(),
        (chain[1] || chain[0] || {}).jwks, Statement.TYP.TRUST_MARK_STATUS)
      : { ok: false };
    const good = read.ok && read.claims.iss === claims.iss &&
      read.claims.trust_mark === mark;
    log.debug("Leaving FederatedIssuer.active(). " + good);
    return !good ? 'unknown'
      : (read.claims.status === 'active' ? 'yes' : 'no');
  }
}

export = FederatedIssuer;
