// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: domain_authorized_issuer.ts
//
// ---------------------------------------------------------------------------
// THE TRUST METHOD domain_authorized_issuer (#3513,
// draft-mcguinness-oauth-domain-authorized-issuer-01): the lookup, its three
// states, and how long an answer is held (sections 6 and 8).
//
// EVERY OUTCOME HAS ONE STATE. Affirmative is a policy, which may still not
// name the issuer. Negative is the authority having none. Everything else is
// Indeterminate, and only some of those may be bridged by a policy held from
// before, for an hour and never past a day after it was fetched.
//
// WHAT A LIMIT OF THIS SERVICE CAUSED IS NEVER HELD (section 8.4): anybody
// who can present an assertion could reach the limit, and then the next
// person's domain would have no policy.
//
// The cache is of something that can be fetched again: per realm, in this
// process, bounded at the insert and described on /admin/caches.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import realms = require('../common/realms');
import cacheRegistry = require('../common/cache_registry');
import DnsOverHttps = require('../common/dns_over_https');
import HttpStatus = require('../common/http_status');
import Policy = require('./issuer_authorization_policy');
import OauthOidcProperties = require('./properties');

type Json = any;

interface Held {
  state: 'affirmative' | 'negative' | 'indeterminate';
  policy: Json;
  // The address the policy was fetched from, or '' for inline records.
  uri: string;
  headers: Json;
  fetchedAt: number;
  freshUntil: number;
  // Whether it may be used after that when a lookup fails.
  stale: boolean;
}

/** What one token request may fetch, counted down. */
interface Budget {
  left: number;
}

const { log } = helpers;

const LABEL = '_oauth-issuer-policy.';
const NEVER = 0;

const policies: Json = realms.map();
const lookups = new Map<string, Promise<Held>>();
const rates = new Map<string, { until: number, count: number }>();

const counts: Json = cacheRegistry.register({
  name: 'oauth2.issuer-authorization-policies',
  title: 'Issuer Authorization Policies of domains',
  description: 'What the owner of an email domain published about which ' +
    'identity providers may speak for its people, and that a domain ' +
    'published nothing.',
  owner: 'oauth-oidc/domain_authorized_issuer.ts',
  scope: 'realm',
  settings: ['oauth2.identityAssertionTrustPolicy'],
  maxEntries: function (): number {
    return OauthOidcProperties.POLICIES_HELD;
  },
  bound: 'Enforced: ' + OauthOidcProperties.POLICIES_HELD + ' domains per ' +
    'realm, the oldest dropped and looked up again when next needed.',
  lifetime: function (): string {
    return 'what DNS and the policy\'s host allow, at most a day; an hour ' +
      'longer when neither can be asked.';
  },
  eject: cacheRegistry.realmMapEjector(realms, policies,
    function (held: Held, _key: string, now: number): boolean {
      return !(DomainAuthorizedIssuer.usableUntil(held) > now);
    }),
  entries: function (): Json[] {
    return cacheRegistry.realmRows(realms.list().map(function (r: Json) {
      return r.id;
    }), function (id: string): Json {
      return policies.realmMap(id);
    }, function (held: Held, key: string): Json {
      return { key: cacheRegistry.clipKey(key), validUntil: held.freshUntil };
    });
  }
});

/** Looks up and applies the policy of a Subject Authority. */
class DomainAuthorizedIssuer {
  static readonly METHOD = 'domain_authorized_issuer';

  /**
   * Whether a method object may be listed.
   *
   * @param one - the object
   * @returns whether its members are ones the method defines
   */
  static acceptable(one: Json): boolean {
    log.debug("Entering DomainAuthorizedIssuer.acceptable().");
    log.debug("Leaving DomainAuthorizedIssuer.acceptable().");
    return Object.keys(one).every(function (key): boolean {
      return key === 'method' || (key === 'lookup' &&
        one.lookup === 'https_only');
    });
  }

  /**
   * When an entry can no longer be used for anything.
   *
   * @param held - the entry
   * @returns the moment, in milliseconds
   */
  static usableUntil(held: Held): number {
    log.debug("Entering DomainAuthorizedIssuer.usableUntil().");
    log.debug("Leaving DomainAuthorizedIssuer.usableUntil().");
    return held.state === 'affirmative' ? Math.min(held.freshUntil +
      (held.stale ? OauthOidcProperties.POLICY_STALE_MS : 0),
    held.fetchedAt + OauthOidcProperties.POLICY_AGE_MS) : held.freshUntil;
  }

  /**
   * Whether the owner of a namespace lets an issuer speak for it.
   *
   * @param method - the method object
   * @param authority - the Subject Authority, in lower-case A-labels
   * @param said - what `IssuerAuthorizationPolicy.allows()` compares
   * @param budget - what this request may still fetch
   * @returns a promise of 'yes', 'no', or 'unknown' where nobody can say
   */
  static async authorizes(method: Json, authority: string, said: Json,
      budget: Budget): Promise<'yes' | 'no' | 'unknown'> {
    log.debug("Entering DomainAuthorizedIssuer.authorizes().");
    const only = method.lookup === 'https_only';
    const key = (only ? 'https ' : 'any ') + authority;
    let held: Held | undefined = policies.get(key);
    if (held && held.freshUntil > Date.now()) {
      counts.hit();
    } else {
      counts.miss();
      const id = realms.currentId() + ' ' + key;
      let lookup = lookups.get(id);
      if (!lookup) {
        lookup = DomainAuthorizedIssuer.lookedUp(authority, only, held,
          key, budget).finally(function (): void {
          lookups.delete(id);
        });
        if (lookups.size < OauthOidcProperties.POLICY_LOOKUPS_AT_ONCE) {
          lookups.set(id, lookup);
        }
      }
      held = await lookup;
    }
    const out = held.state === 'indeterminate' ? 'unknown'
      : (held.state === 'affirmative' && Policy.allows(held.policy, said)
        ? 'yes' : 'no');
    log.debug("Leaving DomainAuthorizedIssuer.authorizes(). " + out);
    return out;
  }

  /**
   * Counts a use of something against a limit a minute, in this process.
   *
   * @param what - the thing
   * @param limit - the most in a minute
   * @returns whether it is within the limit
   */
  static within(what: string, limit: number): boolean {
    log.debug("Entering DomainAuthorizedIssuer.within().");
    const now = Date.now();
    if (rates.size > OauthOidcProperties.POLICIES_HELD) {
      rates.forEach(function (row, key): void {
        if (row.until <= now) {
          rates.delete(key);
        }
      });
    }
    const row = rates.get(what);
    const live = row && row.until > now ? row
      : { until: now + 60 * 1000, count: 0 };
    live.count += 1;
    rates.set(what, live);
    log.debug("Leaving DomainAuthorizedIssuer.within().");
    return live.count <= limit;
  }

  private static entry(state: Held['state'], freshMs: number): Held {
    log.debug("Entering DomainAuthorizedIssuer.entry().");
    const now = Date.now();
    log.debug("Leaving DomainAuthorizedIssuer.entry(). " + state);
    return { state: state, policy: null, uri: '', headers: {},
             fetchedAt: now, freshUntil: now + freshMs, stale: false };
  }

  // A lookup, and what is held after it.
  private static async lookedUp(authority: string, only: boolean,
      held: Held | undefined, key: string, budget: Budget): Promise<Held> {
    log.debug("Entering DomainAuthorizedIssuer.lookedUp().");
    const limits = OauthOidcProperties;
    if (lookups.size >= limits.POLICY_LOOKUPS_AT_ONCE || budget.left < 2 ||
        !DomainAuthorizedIssuer.within('of ' + authority,
          limits.POLICY_LOOKUPS_OF_ONE) ||
        !DomainAuthorizedIssuer.within('policies',
          limits.POLICY_LOOKUPS_A_MINUTE)) {
      log.debug("Leaving DomainAuthorizedIssuer.lookedUp(). A limit.");
      return DomainAuthorizedIssuer.entry('indeterminate', NEVER);
    }
    const found = await DomainAuthorizedIssuer.live(authority, only, held,
                                                    budget);
    const bridged = found.answer.state === 'indeterminate' &&
      found.bridge && held && DomainAuthorizedIssuer.usableUntil(held) >
        Date.now() && held.state === 'affirmative';
    if (bridged) {
      log.debug("Leaving DomainAuthorizedIssuer.lookedUp(). Held longer.");
      return held as Held;
    }
    // A failure takes the place of nothing that may still be bridged to.
    if (found.answer.state !== 'indeterminate' || !found.bridge) {
      policies.delete(key);
    }
    if (found.answer.freshUntil > Date.now() ||
        (found.answer.state === 'affirmative' && found.answer.stale)) {
      cacheRegistry.makeRoom(policies, limits.POLICIES_HELD, {
        counter: counts, expired: function (one: Held): boolean {
          return !(DomainAuthorizedIssuer.usableUntil(one) > Date.now());
        } });
      policies.set(key, found.answer);
    }
    log.debug("Leaving DomainAuthorizedIssuer.lookedUp(). " +
              found.answer.state);
    return found.answer;
  }

  // Sections 6 and 6.1. `bridge` is whether a policy held from before may
  // stand in for a failure (section 8.3).
  private static async live(authority: string, only: boolean,
      held: Held | undefined, budget: Budget):
      Promise<{ answer: Held, bridge: boolean }> {
    log.debug("Entering DomainAuthorizedIssuer.live().");
    const minute = OauthOidcProperties.POLICY_FAILURE_MS;
    const failed = function (bridge: boolean): Json {
      log.debug("Leaving DomainAuthorizedIssuer.live(). Failed.");
      return { answer: DomainAuthorizedIssuer.entry('indeterminate', minute),
               bridge: bridge };
    };
    budget.left -= 1;
    const dns = await DnsOverHttps.txt(String(config.value(
      'oauth2.trustPolicyResolver') || ''), LABEL + authority);
    if (!dns.ok) {
      return failed(dns.why !== 'validation');
    }
    const said = Policy.records(dns.texts, authority);
    const dnsMs = Math.min(dns.ttl, dns.secure ? Infinity :
      OauthOidcProperties.POLICY_INSECURE_S) * 1000;
    const home = 'https://oauth-issuer-policy.' + authority +
      '/.well-known/oauth-issuer-policy';
    if (said.kind === 'none' || (only && said.kind === 'good' &&
        said.uri !== home)) {
      log.debug("Leaving DomainAuthorizedIssuer.live(). Negative.");
      return { answer: DomainAuthorizedIssuer.entry('negative',
        Math.min(dnsMs, OauthOidcProperties.POLICY_NONE_MS)), bridge: false };
    }
    if (said.kind !== 'good') {
      return failed(said.kind === 'malformed');
    }
    if (!said.uri) {
      const answer = DomainAuthorizedIssuer.entry('affirmative', Math.min(
        Math.max(dnsMs, OauthOidcProperties.POLICY_LEAST_MS),
        OauthOidcProperties.POLICY_AGE_MS));
      answer.stale = true;
      answer.policy = { subject_authority: authority,
        authorized_issuers: said.issuers.map(function (one): Json {
          return { issuer: one };
        }) };
      log.debug("Leaving DomainAuthorizedIssuer.live(). Inline.");
      return { answer: answer, bridge: false };
    }
    budget.left -= 1;
    const same = !!held && held.state === 'affirmative' &&
      held.uri === said.uri;
    const answer = await DomainAuthorizedIssuer.fetched(said.uri, authority,
      dnsMs, same && Date.now() - (held as Held).fetchedAt <
        OauthOidcProperties.POLICY_AGE_MS ? held as Held : null);
    if (!answer) {
      return failed(same);
    }
    log.debug("Leaving DomainAuthorizedIssuer.live(). Fetched.");
    return { answer: answer, bridge: false };
  }

  // The document at an address, or null. `held` is the policy to ask about.
  private static async fetched(uri: string, authority: string,
      dnsMs: number, held: Held | null): Promise<Held | null> {
    log.debug("Entering DomainAuthorizedIssuer.fetched().");
    const ask: Record<string, string> = {};
    if (held && held.headers.etag) {
      ask['If-None-Match'] = String(held.headers.etag);
    }
    if (held && held.headers['last-modified']) {
      ask['If-Modified-Since'] = String(held.headers['last-modified']);
    }
    const got: Json = await require('../federation/federation_http')
      .fetchPublished(uri, { accept: 'application/json', headers: ask,
        maxBytes: OauthOidcProperties.POLICY_BYTES_MAX });
    const kept = got.status === HttpStatus.NOT_MODIFIED &&
      Object.keys(ask).length > 0 ? held : null;
    const policy = kept ? kept.policy : (got.ok &&
      got.status === HttpStatus.OK &&
      /^application\/([\w.!#$&^-]+\+)?json\s*(;|$)/i.test(got.contentType)
      ? Policy.document(got.body.toString('utf8'), authority) : null);
    if (!policy) {
      log.debug("Leaving DomainAuthorizedIssuer.fetched(). None.");
      return null;
    }
    const headers = Object.assign({}, kept ? kept.headers : {},
                                  got.headers || {});
    const now = Date.now();
    const rule = DomainAuthorizedIssuer.freshness(headers);
    const least = rule.strict ? 0 : OauthOidcProperties.POLICY_LEAST_MS;
    const most = policy.authorized_issuers.length ? Infinity
      : OauthOidcProperties.POLICY_NONE_MS;
    log.debug("Leaving DomainAuthorizedIssuer.fetched().");
    return { state: 'affirmative', policy: policy, uri: uri,
      headers: { etag: headers.etag,
        'last-modified': headers['last-modified'],
        'cache-control': headers['cache-control'],
        expires: headers.expires, date: headers.date },
      // A 304 does not make it younger.
      fetchedAt: kept ? kept.fetchedAt : now,
      freshUntil: rule.store ? now + Math.min(Math.max(
        Math.min(dnsMs, rule.ms), least), most) : now,
      stale: rule.store && !rule.strict };
  }

  /**
   * How long a response may be used, as a private cache reads it (RFC 9111).
   *
   * @param headers - the response's headers
   * @returns the milliseconds, whether it may be stored at all, and whether
   *   it has to be asked about again once they are over
   */
  static freshness(headers: Json):
      { ms: number, store: boolean, strict: boolean } {
    log.debug("Entering DomainAuthorizedIssuer.freshness().");
    const rules: Record<string, string> = {};
    String(headers['cache-control'] || '').toLowerCase().split(',')
      .forEach(function (one): void {
        const [name, value] = one.trim().split('=');
        rules[name] = String(value || '').replace(/"/g, '');
      });
    const age = Math.max(0, Number(headers.age) || 0) * 1000;
    let ms = OauthOidcProperties.POLICY_DEFAULT_MS;
    if (/^\d+$/.test(rules['max-age'] || '')) {
      ms = Number(rules['max-age']) * 1000;
    } else if (rules['max-age'] !== undefined) {
      ms = 0;
    } else if (headers.expires !== undefined) {
      // One that is no date is in the past.
      ms = (Date.parse(headers.expires) || 0) -
        (Date.parse(headers.date) || Date.now());
    }
    const out = { ms: rules['no-cache'] !== undefined ? 0
      : Math.max(0, ms - age), store: rules['no-store'] === undefined,
    strict: rules['no-cache'] !== undefined ||
      rules['must-revalidate'] !== undefined };
    log.debug("Leaving DomainAuthorizedIssuer.freshness().");
    return out;
  }
}

export = DomainAuthorizedIssuer;
