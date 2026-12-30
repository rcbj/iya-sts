// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: federation_http.ts
//
// ===========================================================================
// THE FIRST OUTBOUND REQUEST IN THIS REPOSITORY, AND THE STRONGEST.
//
// Until this file nothing here had ever dialled anything. This service is
// reached; it does not reach. That was not an accident of what got built — it
// is a position taken in two places and argued in both (the requesters added
// since — SSF, the XACML nudge, the embedded debugger's api, the RFC 9728
// import, a registered RFC 9101 `request_uri`, SPIFFE's node attestors'
// configured sources and `http_challenge` (#40) — each argue their own case;
// the root CLAUDE.md's non-goal index lists them):
//
//   * `oauthJwksUri` on an application entry was RECORDED AND NEVER FETCHED
//     until #120 (2026-09-22). It is fetched now, through this module's
//     `fetchPublished()` — the policy above is what answers the SSRF argument
//     that refused it — by `oauth-oidc/client_jwks.js`.
//   * WS-Federation's `wreqptr` gets the refusal in `wsfed.ts`.
//
// THE SECOND STANDS, UNCHANGED, AND THIS FILE DOES NOT CONTRADICT IT. (The
// first fell to a different argument: a `jwks_uri` is REGISTERED once, and
// RFC 7591 expects it honoured, where `wreqptr` arrives on each request.) The
// distinction is not "this feature needs it" — that is the argument every
// SSRF ever shipped was made with. It is:
//
//   **THOSE URLS ARE SUPPLIED BY THE CALLER. THESE ARE SUPPLIED BY THE
//   ADMINISTRATOR.**
//
// `POST /oauth2/register` is unauthenticated and takes any `jwks_uri` anybody
// types; a `wreqptr` rides on a query string from a browser. Following either
// turns this service into a request-forwarder for whoever can reach the port,
// and the URL that gets dialled is chosen by the attacker on the spot. A
// federation relationship is created through the admin console — which is
// gated — or through `/admin-api`, and its `fedTokenUrl` was written down
// deliberately by somebody configuring a partner. Anybody who can set it can
// already do worse things than make this process issue a GET.
//
// So the rule this file enforces, and the reason it exists at all rather than
// being three lines inside `federation_sp.ts`:
//
//   **EVERY URL DIALLED COMES OFF A FEDERATION RELATIONSHIP ENTRY, BY
//   ATTRIBUTE NAME, AND THE ATTRIBUTE NAME IS PASSED IN.** `fetchJson()` will
//   not take a bare URL. It takes the relationship and the name of the
//   attribute holding the URL, looks it up itself, and refuses a name that is
//   not one of the four it is allowed to read. A caller that has a URL from
//   somewhere else cannot use this module, which is the whole point — there is
//   no back door here for the next feature that "just needs to fetch one
//   thing".
//
// If that ever needs to change, it is a SEPARATE argument in a SEPARATE
// function, never a fourth name quietly added to `DIALLABLE`.
//
// **`deliverForm()` IS THAT SEPARATE FUNCTION, FOR THE SECOND KIND OF URL
// (2026-09-17, #36).** OpenID Connect Back-Channel Logout 1.0 has this service
// POST a signed Logout Token to each relying party's registered
// `backchannel_logout_uri`. That address can arrive through
// `POST /oauth2/register`, which is unauthenticated — so it is NOT the
// administrator's kind of URL, and the argument above does not cover it. What
// covers it is the other distinction the root CLAUDE.md's non-goal index
// draws: **a URL somebody asked to be SENT something at is not a URL to fetch
// something FROM.** Nothing this service reads comes back from it — the
// status code is the whole answer, the body is drained and discarded — and
// what goes out is a token saying one of that client's own sessions ended.
// The request-forwarder risk is what is left, and it is bounded the way the
// RFC 9728 import bounds it: in product mode the name is resolved ONCE and
// the connection is pinned to the address that was checked. A private,
// loopback, link-local or reserved address is dialled only when
// `security.outboundAllowedHosts` admits it — by a group, a CIDR or the
// address (#2587, `mode.listsInternalAddresses()`); the product default
// admits `private` and `loopback`. A public IP address or a domain name is
// dialled only when the list names it (`outboundListPermits()`). A
// `*` entry names host names and every internal address, and does not
// name a public IP. A cloud
// metadata address is not dialled. No host is diallable unlisted by every
// caller for being a configured download: the hosts of
// `devices.androidStatusUrl`, `risk.mdsUrl` and `risk.breachApiUrl` were
// until #2619, and now each setting admits its own host for its own
// download only (`vetHost()`'s `ownDownload`). It keeps every other rule
// here — the kill
// switch, https with the certificate verified (#171), no redirect, the
// body cap, a timeout — and it reads its URL off a record by an attribute
// name from its OWN list, `SENDABLE`, never from `DIALLABLE`.
//
// **AND THE INTERNAL-ADDRESS CHECK MOVED HERE WITH IT.** It was written for
// the RFC 9728 import inside `oauth-oidc/protected_resource_metadata.ts`; a
// second outbound requester needing it made this module — the one that owns
// the outbound policy — the place it lives, and that module now asks this one.
//
// ---------------------------------------------------------------------------
// FIVE MORE THINGS ARE ENFORCED HERE, AND EACH IS A DIFFERENT FAILURE.
//
// 1. **`federation.outbound` TURNS IT ALL OFF.** A deployment with no egress
//    sets it and nothing here dials anything. The refusal names the setting, so
//    somebody watching a federated sign-in fail in an air-gapped test knows
//    within one line why.
//
// 2. **https ONLY, WITH THE PARTNER'S CERTIFICATE VERIFIED.** What travels on
//    these requests is a client secret and an authorization code, at somebody
//    ELSE'S service — this is the one place in this repository where a
//    credential leaves the process, and it is the one place this service is
//    stricter than development mode ordinarily is (RFC 6749 section 3.2, RFC
// 9700
//    section 2, BCP 195). Since #171 the policy is `common/outbound_tls.ts`'s,
//    shared with GNAP, SSF and XACML, and it is three settings where there was
//    one: `federation.outboundAllowHttp` admits plain http, in development
//    only; `federation.outboundSkipTlsVerification` turns the certificate
//    check off, in development only — federating against another mock on
//    localhost is the case it exists for; and `federation.outboundCaFile`
//    names a private CA, which is what product uses instead. Every request
//    made insecurely is LOGGED as such rather than only the setting being
//    logged once: a certificate check disabled six months ago and forgotten
//    is the worst kind of leftover. The SAML SP metadata refresh, the RFC 9728
//    import and every other requester that borrows this policy ask
//    `tlsFor()` here rather than reading a setting of their own.
//
// 3. **NO REDIRECTS ARE FOLLOWED.** A 302 from a token endpoint is not a
//    protocol this service speaks, and following one would hand the credential
//    in the Authorization header to whatever the Location said — which is the
//    SSRF this whole file is arranged to avoid, arriving through the front
//    door instead of the back. A redirect is a failure and says so.
//
// 4. **THE BODY IS CAPPED AND THE REQUEST IS TIMED OUT.** A partner that
//    answers slowly is a browser hanging on a blank tab, and a partner that
//    answers forever is this process's memory. Both are bounded, and the
//    error names which bound was hit.
//
// 5. **NOTHING THAT ARRIVES IS TRUSTED.** This module returns parsed JSON and
//    a status code and makes no judgement at all. Whether the token is any
//    good, whether the issuer is the configured one, whether the signature
//    verifies — all of that is `federation_sp.ts`'s, where the relationship's
//    keys are. A fetcher that also validated would be the place both halves of
//    a check ended up half-written.
//
// ---------------------------------------------------------------------------
// IT IS A LIBRARY (rule 3). It registers nothing and requires `helpers.js`,
// `config.js`, `mode.js`, `error_codes.js` and `version.js` — plus node's own
// `https`, `http`, `url`, `dns` and `net` — so it cannot join a cycle.
// `federation.js` is NOT required from here, deliberately: this module is
// handed a relationship record and reads two attributes off it, which keeps
// the dependency pointing one way and lets a test drive this file with a
// plain object.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `FederationHttp` takes the logger, `config`, the error-code table,
// node's `http` and `https` and the User-Agent string through its
// constructor, and the module still exports `DIALLABLE`, `fetchJson()` and
// the four readers — since #50's R2 as FACADES forwarding to the instance the
// composition root builds — for the unconverted modules that require it
// (`federation_sp.ts`, `saml/sp_metadata.ts`,
// `oauth-oidc/protected_resource_metadata.ts`). A process without the root
// builds a default at load.
// ---------------------------------------------------------------------------

import https = require('https');
import http = require('http');
import url = require('url');
import dns = require('dns');
import net = require('net');
import config = require('./../common/config');
// Whether an internal address is judged by the list
// (`listsInternalAddresses()`, product), whether one is dialled unjudged and
// unpinned (`dialsInternalAddresses()`, development), and whether a literal
// public IP is pinned (`blocksPublicIpEndpoints()`).
// A leaf that requires only `config`.
import mode = require('./../common/mode');
import helpers = require('./../common/helpers');
import InstanceSlot = require('./../common/instance_slot');
// THE ERROR CODES. Every way a request fails carries its code as `errorCode` on
// the result, and `federation_sp.ts` marks the refusal page's response with it
// — the result object itself is never sent to anybody. A leaf, so no cycle.
import errorCodes = require('./../common/error_codes');
import version = require('./../common/version');
import OutboundTls = require('./../common/outbound_tls');
// The shared agent, deadline and connect timeout (#2220).
import OutboundLimits = require('./../common/outbound_limits');
// The cloud metadata names and addresses (#2480). A leaf.
import CloudMetadata = require('./../common/cloud_metadata');
import HttpStatus = require('../common/http_status');
import writeScope = require('../persistence/write_scope');

const { URL } = url;

// WHO IS CALLING, AND WHICH BUILD OF IT. This is the STRONGEST of this
// repository's outbound requesters, and the one whose requests carry a client
// secret and an authorization code — so the partner's access log is where an
// integration problem gets diagnosed, and a User-Agent naming a version is what
// makes that log worth reading. RFC 9110 product form; see common/version.js,
// which owns the one copy of the product token.
//
// Built per request since #2142, by `defaultDeps()`'s `userAgent` getter:
// product leaves the build out (`mode.publishesBuildDetail()`), and the mode
// is per realm and runtime-settable. The version itself is read once and
// cached by common/version.js, so no file is read per sign-in.

// THE ATTRIBUTES THAT MAY HOLD A URL THIS SERVICE WILL DIAL. See the header —
// this list is the mechanism, not a convenience. A new name here is a new
// argument, not a new line.
//
// **THE FOURTH, `fedEmailsUrl` (#565, 2026-10-19), IS THAT ARGUMENT MADE.**
// GitHub publishes a person's verified address on a second endpoint,
// `/user/emails`, and nowhere else: `/user`'s own `email` is the public
// address, unverified and chosen for display. The URL has exactly
// `fedUserinfoUrl`'s provenance — written onto the relationship by an
// administrator, or by the provider's profile at creation, which is the
// same administrator's act (`consumer_providers.ts`), and never by a request
// — it carries the same bearer to the same partner, and it is dialled under
// the same policy. Nothing about the SSRF position moves: it is still a URL
// off a relationship entry, by attribute name. It is read only for a
// relationship whose profile names the `emails` source.
const DIALLABLE = ['fedTokenUrl', 'fedUserinfoUrl', 'fedJwksUri',
                   'fedEmailsUrl'];

// THE ATTRIBUTES `deliverForm()` MAY SEND TO (2026-09-17, #36), and they are a
// list of their own for the header's reason: an address something is SENT to
// is a different argument from one something is fetched from, and neither
// list may borrow the other's names.
const SENDABLE = ['oauthBackchannelLogoutUri',
  // OpenID Connect CIBA's ping and push (#131): the client's registered
  // `backchannel_client_notification_endpoint`, sent the ping body or the
  // token response, with its own `client_notification_token` as the Bearer.
  'oauthBackchannelClientNotificationEndpoint',
  // OpenID Provider Commands (#151): the client's registered
  // `command_endpoint`, sent a Command Token.
  'oauthCommandEndpoint',
  // An AuthZEN access request's CALLBACK (#1180, #1202): the endpoint the
  // request named, which `authzen_access_request.ts` already held to an
  // application's `appAuthzenCallbackUri` — so it is still an address an
  // administrator registered, sent a notification carrying no result. A
  // person's `stsAuthzenCallbackUri` is not honoured.
  'authzenCallbackEndpoint'];

// ---------------------------------------------------------------------------
// WHICH ADDRESSES ARE INTERNAL. Moved from
// `oauth-oidc/protected_resource_metadata.ts` on 2026-09-17, unchanged.
//
// Loopback, the RFC 1918 and RFC 6598 private ranges, link-local (the cloud
// instance-metadata address among them), unique-local IPv6, "this network",
// multicast and the reserved blocks — every range whose address a request from
// inside this process's network would reach something that network did not
// mean to publish. The documentation ranges are included because nothing
// legitimate lives there. A NAT64 prefix is included because it embeds an IPv4
// address that may be any of the above.
//
// SINCE #2587 THE RANGES ARE FILED IN FOUR GROUPS, which
// `security.outboundAllowedHosts` names by word, and INTERNAL is their
// union, the same ranges as before:
//
//   * `private` — RFC 1918, IPv6 unique-local (fc00::/7) and RFC 6598's
//     shared address space (100.64.0.0/10). RFC 6598 is here rather than
//     in `reserved` because that is how it is used: a carrier's or a
//     cloud's internal network, and the overlay networks (Tailscale among
//     them) that number their hosts from it.
//   * `loopback` — 127.0.0.0/8 and ::1.
//   * `link-local` — 169.254.0.0/16 and fe80::/10. The cloud metadata
//     addresses live here, and are refused in product whatever the list
//     says (`CloudMetadata`).
//   * `reserved` — everything else: "this network", the documentation and
//     benchmarking ranges, IETF protocol assignments, multicast, the
//     reserved 240.0.0.0/4, ::, NAT64's 64:ff9b::/96 and the discard-only
//     100::/64.
// ---------------------------------------------------------------------------
const GROUP_RANGES: { [group: string]: Array<[string, number]> } = {
  private: [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16],
            ['100.64.0.0', 10], ['fc00::', 7]],
  loopback: [['127.0.0.0', 8], ['::1', 128]],
  'link-local': [['169.254.0.0', 16], ['fe80::', 10]],
  reserved: [['0.0.0.0', 8], ['192.0.0.0', 24], ['192.0.2.0', 24],
             ['198.18.0.0', 15], ['198.51.100.0', 24],
             ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
             ['::', 128], ['64:ff9b::', 96], ['100::', 64],
             ['2001:db8::', 32], ['ff00::', 8]]
};

// The group names, in the order a sentence lists them.
const GROUPS = Object.freeze(['private', 'loopback', 'link-local',
                              'reserved']);

// One BlockList per group, and INTERNAL, their union.
const GROUP_LISTS: { [group: string]: net.BlockList } = {};
const INTERNAL = new net.BlockList();
GROUPS.forEach(function (group) {
  const list = new net.BlockList();
  GROUP_RANGES[group].forEach(function (row) {
    const family = row[0].indexOf(':') >= 0 ? 'ipv6' : 'ipv4';
    list.addSubnet(row[0], row[1], family);
    INTERNAL.addSubnet(row[0], row[1], family);
  });
  GROUP_LISTS[group] = list;
});

// ONE ENTRY OF `security.outboundAllowedHosts`, READ (#2587). `kind` is
// `any` (`*`), `group`, `cidr`, `ip`, `suffix` (a leading dot), `name` or
// `problem`; `internal` says whether it names internal addresses (a
// group, or an IP or CIDR inside the internal ranges), which is what the
// 1.1.x marker asks.
interface HostEntry {
  kind: string;
  value: string;
  family?: number;
  length?: number;
  internal: boolean;
  why?: string;
}

// The list as `outboundListPermits()` asks it: built once per distinct
// value (`hostList()`).
interface HostList {
  any: boolean;
  names: string[];
  suffixes: string[];
  ips: string[];
  groups: string[];
  cidrs: net.BlockList;
}

// What `vetHost()` answers: an address to pin the connection to (empty in
// development, where nothing is pinned), or the reason it may not be dialled.
// `kind` is `internal`, `public-ip`, `metadata` or `unresolved` on a refusal,
// so each caller can name the refusal with a code of its own.
interface VettedHost {
  ok: boolean;
  address: string;
  family: number;
  kind?: string;
  why?: string;
}

// What `deliverForm()` answers. It never rejects. `kind` names the failure
// for a caller that codes it in its own vocabulary: `outbound-off`, `url`,
// `internal`, `public-ip`, `metadata`, `unresolved`, `redirect`, `status`,
// `timeout`, `network`, `build`, `attribute` — or '' on success.
interface DeliveryResult {
  ok: boolean;
  status: number;
  kind: string;
  why: string;
  url: string;
  cacheControl: string;
  // Only where the caller asked for it (`keepBody`, #151): the answer's body
  // as text, capped at `federation.maxBodyBytes`, and its Content-Type.
  body?: string;
  contentType?: string;
}

// A delivery's options: its timeout, whether the answer's body is kept, and
// whether only a public address may be connected to (`vetHost()`, #3516).
interface DeliverOptions {
  timeoutMs?: number;
  keepBody?: boolean;
  publicOnly?: boolean;
}

// What `fetchJson()` answers. It never rejects.
interface FetchResult {
  ok: boolean;
  status: number;
  json: any;
  text: string;
  url: string;
  errorCode: string;
  why: string;
  // The answer's headers, lower-cased, where a response arrived. A DPoP
  // nonce is read from here (#931). Absent when the request was not sent.
  headers?: Record<string, any>;
}

interface FetchOptions {
  method?: string;
  form?: Record<string, string> | URLSearchParams | string;
  bearer?: string;
  basic?: { user: unknown; pass: unknown };
  headers?: Record<string, any>;
  // A FAPI 1.0 Advanced relationship's TLS client certificate (#931):
  // `cert` (the leaf and its chain) and `key`, PEM, presented on an https
  // request and ignored on a plain one.
  clientCertificate?: { cert: string; key: string };
}

interface FederationHttpDeps {
  log: typeof helpers.log;
  config: { value(key: string): any };
  errorCodes: { tag(code: string): string };
  http: typeof http;
  https: typeof https;
  userAgent: string;
  // Since 2026-09-17: the name resolution and the address test the product
  // mode check needs, and the predicate that decides whether it applies.
  dns?: typeof dns;
  net?: typeof net;
  mode?: { dialsInternalAddresses(): boolean;
          skipsOutboundTlsVerification(): boolean;
          // Absent means false: a stub that implements only
          // `dialsInternalAddresses()` does not start refusing a public IP.
          blocksPublicIpEndpoints?(): boolean;
          // Absent means `!dialsInternalAddresses()`: wherever an internal
          // address is not dialled unjudged, the list judges it (#2587).
          listsInternalAddresses?(): boolean };
}

// THE OUTBOUND TRANSPORT POLICY, as `common/outbound_tls.ts` takes it (#171).
// No plain http in product: a client secret travels on these requests, and
// no specification a partner speaks names a loopback exception.
/**
 * The outbound transport policy federation requests are held to, as
 * `common/outbound_tls.ts` takes it: no plain http in product, and the settings
 * that allow http, skip TLS verification or name a CA file.
 */
const OUTBOUND_TRANSPORT = {
  what: 'a federation back-channel request',
  allowHttpKey: 'federation.outboundAllowHttp',
  skipTlsKey: 'federation.outboundSkipTlsVerification',
  caFileKey: 'federation.outboundCaFile',
  loopbackHttpInProduct: false,
  httpRefusedCode: 'STS-FED-0112',
  skipIgnoredCode: 'STS-FED-0113'
};

/**
 * This service's outbound requests: the back-channel of a federation
 * relationship, deliveries to registered addresses, and the bounded fetches
 * other families borrow.
 *
 * Every request is held to the kill switch (`federation.outbound`), the
 * transport policy, a body cap and a timeout, follows no redirect and, in
 * product mode, pins the connection to the address that was checked. A
 * private, loopback, link-local or reserved address is dialled in product
 * only when `security.outboundAllowedHosts` admits it, by a group, a CIDR
 * or the address; the default admits `private` and `loopback`. A public
 * IP address or a domain name is dialled only when the list names it. A
 * `*` entry names host names and every internal address, and does not
 * name a public IP. A cloud metadata address is not dialled in product.
 * The three risk downloads each admit their own URL setting's host for
 * that download only (#2619, `ownDownload`); any other caller to that host
 * needs the list.
 */
class FederationHttp {

  // ONE VALUE IN application/x-www-form-urlencoded (the WHATWG serializer:
  // a space as `+`, everything else outside A-Z a-z 0-9 `*-._` escaped),
  // which is what RFC 6749 section 2.3.1 asks of a Basic client id and
  // secret.
  /**
   * Encodes one value as application/x-www-form-urlencoded.
   *
   * @param value - the text
   * @returns the encoded text
   */
  static formEncoded(value: string): string {
    return new URLSearchParams([['v', String(value)]]).toString().slice(2);
  }
  /**
   * The three relationship attributes that may hold a URL this service will
   * fetch from.
   */
  static readonly DIALLABLE = DIALLABLE;
  /**
   * The application attributes that may hold an address this service sends a
   * delivery to.
   */
  static readonly SENDABLE = SENDABLE;

  /**
   * Builds the requester over the given dependencies.
   *
   * @param deps - the logger, settings, error codes, the http and https
   *   modules, the User-Agent, and optionally dns, net and the mode predicates
   */
  constructor(private readonly deps: FederationHttpDeps) {
    deps.log.debug("Entering FederationHttp.constructor().");
    deps.log.debug("Leaving FederationHttp.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Returns the dependencies the composition root passes, from the real
   * modules.
   *
   * @returns the dependencies
   */
  static defaultDeps(): FederationHttpDeps {
    helpers.log.debug("Entering FederationHttp.defaultDeps().");
    helpers.log.debug("Leaving FederationHttp.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      errorCodes: errorCodes,
      http: http,
      https: https,
      // ASKED PER REQUEST (#2142): product leaves the build out, and the
      // mode is per realm and may change while the process runs.
      get userAgent(): string {
        helpers.log.debug("Entering FederationHttp.defaultDeps().userAgent.");
        const out = version.userAgent('federation',
          mode.publishesBuildDetail());
        helpers.log.debug("Leaving FederationHttp.defaultDeps().userAgent.");
        return out;
      },
      dns: dns,
      net: net,
      mode: mode
    };
  }

  // A partner that answers with more than this is not answering a protocol. A
  // token response is a few hundred bytes and a JWKS a few kilobytes; 256 KiB
  // is two orders of magnitude of headroom and still a bound.
  //
  // `federation.maxResponseBytes` since 2026-09-12; it was the constant
  // MAX_BODY_BYTES. Read once per REQUEST, so a change reaches the next one
  // and a response already being read keeps the cap it started under.
  /**
   * Returns the largest response body read, `federation.maxResponseBytes`.
   *
   * @returns the cap in bytes
   */
  maxBodyBytes(): number {
    const { log, config } = this.deps;
    log.debug("Entering FederationHttp.maxBodyBytes().");
    log.debug("Leaving FederationHttp.maxBodyBytes().");
    return Number(config.value('federation.maxResponseBytes'));
  }

  /**
   * Says whether any outbound request may be made (`federation.outbound`).
   *
   * @returns whether it may
   */
  outboundAllowed(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering FederationHttp.outboundAllowed().");
    log.debug("Leaving FederationHttp.outboundAllowed().");
    return !!config.value('federation.outbound');
  }

  // THE TLS OPTIONS FOR ONE REQUEST to `origin` (#171), for this module and
  // for every requester that borrows its policy: `{ ok, why, errorCode,
  // rejectUnauthorized, ca, skipped }`. `ok: false` is a CA file that cannot
  // be used, and the request is not to be made.
  /**
   * Returns the TLS options for one request to an origin under the outbound
   * transport policy.
   *
   * @param origin - the origin to be dialled
   * @returns `{ ok, why, errorCode, rejectUnauthorized, ca, skipped }`; `ok:
   *   false` means a CA file cannot be used and the request is not made
   */
  tlsFor(origin: string): ReturnType<typeof OutboundTls.tlsVerdict> {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.tlsFor().");
    log.debug("Leaving FederationHttp.tlsFor().");
    return OutboundTls.tlsVerdict(OUTBOUND_TRANSPORT, origin);
  }

  // The three transport settings as they are IN FORCE in this realm.
  /**
   * Returns the three transport settings as they are in force in this realm.
   *
   * @returns the description
   */
  transportSettings(): ReturnType<typeof OutboundTls.describe> {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.transportSettings().");
    log.debug("Leaving FederationHttp.transportSettings().");
    return OutboundTls.describe(OUTBOUND_TRANSPORT);
  }

  // Node's request options for the policy's answer: `ca` only when a CA file
  // named one, because node reads that option by value and an explicit list
  // REPLACES its store.
  /**
   * Applies the policy's answer to node's request options:
   * `rejectUnauthorized`, `ca` only when a CA file named one, and
   * `checkServerIdentity` when present.
   *
   * @param requestOptions - node's request options, changed in place
   * @param policy - `tlsFor()`'s answer
   */
  applyTls(requestOptions: any,
           policy: ReturnType<typeof OutboundTls.tlsVerdict>): void {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.applyTls().");
    requestOptions.rejectUnauthorized = policy.rejectUnauthorized;
    if (policy.ca) {
      requestOptions.ca = policy.ca;
    }
    // The host check, and the verified chain held to the path rules (#201,
    // `OutboundTls.checkServerIdentity()`); only when present.
    if (policy.checkServerIdentity) {
      requestOptions.checkServerIdentity = policy.checkServerIdentity;
    }
    log.debug("Leaving FederationHttp.applyTls().");
  }

  private timeoutMs(): number {
    const { log, config } = this.deps;
    log.debug("Entering FederationHttp.timeoutMs().");
    log.debug("Leaving FederationHttp.timeoutMs().");
    return config.value('federation.outboundTimeoutMs');
  }

  // -------------------------------------------------------------------------
  // WHETHER THIS URL MAY BE DIALLED AT ALL, as a sentence rather than a
  // boolean.
  //
  // Every refusal here ends up on the relationship's `fedLastError` and on
  // `/admin/federation`, so each one has to name what is wrong and what to do
  // about it — "refused" would send somebody to read this file.
  // -------------------------------------------------------------------------
  /**
   * Says why a URL may not be dialled at all, as a sentence for the
   * relationship's last error.
   *
   * @param raw - the URL
   * @returns the problem, or the empty string when it may be dialled
   */
  urlProblem(raw: unknown): string {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.urlProblem().");
    log.debug("Leaving FederationHttp.urlProblem().");
    return this.urlVerdict(raw).why;
  }

  // The same answer, with `STS-FED-0112` when the refusal is plain http in
  // product mode and '' for every other, whose code is the caller's.
  /**
   * Says why a URL may not be dialled: only https, or http where the policy
   * allows it.
   *
   * @param raw - the URL
   * @returns `{ why, errorCode }`; `errorCode` is `STS-FED-0112` for plain http
   *   refused in product mode and empty otherwise
   */
  urlVerdict(raw: unknown): { why: string; errorCode: string } {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.urlVerdict().");
    const text = String(raw || '').trim();
    if (!text) {
      log.debug("Leaving FederationHttp.urlVerdict(). Empty.");
      return { why: 'there is no URL configured for it', errorCode: '' };
    }
    let parsed = null;
    try {
      parsed = new URL(text);
    } catch (e) {
      log.debug("Caught in FederationHttp.urlVerdict(): " +
                ((e && e.message) || e));
      log.debug("Leaving FederationHttp.urlVerdict(). It will not parse.");
      return { why: '"' + text + '" is not a URL (' + e.message + ')',
               errorCode: '' };
    }
    if (parsed.protocol === 'https:') {
      log.debug("Leaving FederationHttp.urlVerdict(). https, fine.");
      return { why: '', errorCode: '' };
    }
    if (parsed.protocol === 'http:') {
      const verdict = OutboundTls.httpVerdict(OUTBOUND_TRANSPORT,
                                              parsed.hostname);
      if (verdict.ok) {
        log.debug("Leaving FederationHttp.urlVerdict(). http, allowed by " +
                  'setting.');
        return { why: '', errorCode: '' };
      }
      log.debug("Leaving FederationHttp.urlVerdict(). http, refused.");
      return { why: verdict.why + '. A client secret and an authorization ' +
                    'code travel on this kind of request',
               errorCode: verdict.errorCode };
    }
    log.debug("Leaving FederationHttp.urlVerdict(). Wrong scheme.");
    return { why: 'its scheme is "' + parsed.protocol.replace(':', '') +
                  '", and only https (or http, with ' +
                  'federation.outboundAllowHttp on, in development mode) is ' +
                  'dialled',
             errorCode: '' };
  }

  // -------------------------------------------------------------------------
  // WHICH ADDRESSES COUNT AS INTERNAL, or ''. An IPv4-mapped IPv6 address
  // is judged as the IPv4 address inside it, whichever of its two spellings
  // arrived, because `::ffff:127.0.0.1` reaches loopback exactly as
  // `127.0.0.1` does. Product dials one only when
  // `security.outboundAllowedHosts` admits it (#2587). The ranges are
  // unchanged from the RFC 9728 import.
  // -------------------------------------------------------------------------
  /**
   * Classifies an IP address as loopback, private, link-local or reserved.
   * An IPv4-mapped IPv6 address is judged as the IPv4 inside it.
   *
   * @param address - the IP address
   * @returns the problem, or the empty string when the address is public
   */
  internalAddressProblem(address: unknown): string {
    const { log } = this.deps;
    const netModule = this.deps.net || net;
    log.debug("Entering FederationHttp.internalAddressProblem(). address=" +
              address);
    let text = String(address || '').replace(/^\[|\]$/g, '')
      .replace(/%.*$/, '');
    // Mapped in any spelling, SIIT-translated and IPv4-compatible (#2480):
    // `CloudMetadata.ipv4Inside()`. NAT64 and 6to4 are left to the ranges
    // (`64:ff9b::/96` is internal as a whole; 6to4 is judged as IPv6).
    const inside = CloudMetadata.ipv4Inside(text, false);
    if (inside) {
      text = inside;
    }
    const family = netModule.isIP(text);
    if (!family) {
      log.debug("Leaving FederationHttp.internalAddressProblem(). Not an " +
                "address.");
      return '"' + address + '" is not an IP address';
    }
    const internal = INTERNAL.check(text, family === 4 ? 'ipv4' : 'ipv6');
    log.debug("Leaving FederationHttp.internalAddressProblem(). internal=" +
              internal);
    return internal
      ? text + ' is a loopback, private, link-local or reserved address'
      : '';
  }

  /**
   * Tells whether a host is a cloud metadata name or address.
   *
   * The list, its sources and every spelling it understands (bracketed, a
   * zone id, a trailing dot, the IPv4 address inside an IPv6 one, the IPv4
   * shorthands) are `common/cloud_metadata.ts`'s, which audit export reads
   * too (#2480).
   *
   * @param host - the host name or address
   * @returns true for a cloud metadata host
   */
  metadataHost(host: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.metadataHost().");
    const metadata = CloudMetadata.isMetadata(host);
    log.debug("Leaving FederationHttp.metadataHost(). " + metadata);
    return metadata;
  }

  // -------------------------------------------------------------------------
  // ONE SPELLING OF A HOST, FOR COMPARISON (#2481). An IPv6 address has many
  // spellings — `2001:DB8:0:0::1`, `[2001:db8::1]`, `2001:db8::0:1` — and
  // the URL a request is built from always arrives in ONE of them, the
  // WHATWG URL parser's compressed lower-case form, without the brackets
  // (`new URL()`'s hostname, unbracketed here). An entry an operator wrote
  // in another spelling never matched it, so the list refused an address
  // it names. Each entry and each host is put into that form before they
  // are compared: an IPv6 address through the same parser, an IPv4-mapped
  // one (`::ffff:808:808`) as the IPv4 address inside it, which is what it
  // reaches; a trailing dot is dropped from a name. Anything that does not
  // parse is left as written, lower case, so it can only match itself.
  // -------------------------------------------------------------------------
  /**
   * The spelling a host or list entry is compared in: lower case, no
   * trailing dot, an IPv6 address compressed as the WHATWG URL parser
   * writes it (no brackets), and an IPv4-mapped address as its IPv4.
   *
   * @param raw - a host, a bracketed IPv6 address or a list entry
   * @returns the comparable spelling
   */
  static canonicalHost(raw: unknown): string {
    helpers.log.debug("Entering FederationHttp.canonicalHost().");
    let text = String(raw || '').trim().toLowerCase();
    const bracketed = /^\[(.*)\]$/.exec(text);
    if (bracketed) {
      text = bracketed[1];
    }
    if (text.indexOf(':') < 0 || text.charAt(0) === '.') {
      helpers.log.debug("Leaving FederationHttp.canonicalHost(). Not IPv6.");
      return text.replace(/\.$/, '');
    }
    try {
      const parsed = new URL('http://[' + text + ']/').hostname
        .replace(/^\[|\]$/g, '');
      const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(parsed);
      if (mapped) {
        const high = parseInt(mapped[1], 16);
        const low = parseInt(mapped[2], 16);
        helpers.log.debug("Leaving FederationHttp.canonicalHost(). " +
                          "IPv4-mapped.");
        return [high >> 8, high & 255, low >> 8, low & 255].join('.');
      }
      helpers.log.debug("Leaving FederationHttp.canonicalHost(). IPv6.");
      return parsed;
    } catch (e) {
      helpers.log.debug("Caught in FederationHttp.canonicalHost(): " +
                        ((e && e.message) || e));
      // Not an address the parser takes: compared as written, so it
      // matches only itself.
      helpers.log.debug("Leaving FederationHttp.canonicalHost(). As " +
                        "written.");
      return text;
    }
  }

  // -------------------------------------------------------------------------
  // ONE ENTRY OF THE LIST, READ (#2587). The list names hosts as it always
  // did — `*`, an exact name, a leading dot for a domain, an exact IP — and
  // now internal destinations too: a group word (`private`, `loopback`,
  // `link-local`, `reserved`; never a host name, which a word of one label
  // could otherwise be), or a CIDR (`10.20.0.0/16`, `fd00:1::/48`). An
  // IPv4-mapped address or prefix is its IPv4; a CIDR's host bits are
  // ignored, as node's BlockList ignores them. What is not one of those is
  // a `problem`: refused when written (`writeRule()`, STS-FED-0257) and,
  // where a value set elsewhere still holds it, matching nothing.
  // -------------------------------------------------------------------------
  /**
   * Reads one `security.outboundAllowedHosts` entry.
   *
   * @param raw - the entry as written
   * @returns its kind, its canonical value, and whether it names internal
   *   addresses; `kind` `problem` with `why` for an entry that is malformed
   */
  static parseEntry(raw: unknown): HostEntry {
    helpers.log.debug("Entering FederationHttp.parseEntry().");
    const text = String(raw === undefined || raw === null ? '' : raw).trim()
      .toLowerCase();
    const problem = function (why: string): HostEntry {
      helpers.log.debug("Entering problem().");
      helpers.log.debug("Leaving problem().");
      return { kind: 'problem', value: text, internal: false, why: why };
    };
    if (text === '*') {
      helpers.log.debug("Leaving FederationHttp.parseEntry(). Any.");
      return { kind: 'any', value: '*', internal: true };
    }
    if (GROUPS.indexOf(text) >= 0) {
      helpers.log.debug("Leaving FederationHttp.parseEntry(). A group.");
      return { kind: 'group', value: text, internal: true };
    }
    if (/\s/.test(text)) {
      helpers.log.debug("Leaving FederationHttp.parseEntry(). Spaces.");
      return problem('holds a space; entries are separated by commas');
    }
    if (text.indexOf('://') >= 0) {
      helpers.log.debug("Leaving FederationHttp.parseEntry(). A URL.");
      return problem('is a URL; write its host');
    }
    const slash = text.indexOf('/');
    if (slash >= 0) {
      const prefix = FederationHttp.canonicalHost(text.slice(0, slash));
      const family = net.isIP(prefix);
      const bits = text.slice(slash + 1);
      const length = /^\d{1,3}$/.test(bits) ? Number(bits) : -1;
      if (!family || length < 0 || length > (family === 4 ? 32 : 128)) {
        helpers.log.debug("Leaving FederationHttp.parseEntry(). Not a " +
                          "CIDR.");
        return problem('is not a CIDR: an IPv4 or IPv6 address, a slash ' +
                       'and a prefix length (10.0.0.0/8, fd00::/8)');
      }
      helpers.log.debug("Leaving FederationHttp.parseEntry(). A CIDR.");
      return { kind: 'cidr', value: prefix + '/' + length, family: family,
               length: length,
               internal: INTERNAL.check(prefix,
                                        family === 4 ? 'ipv4' : 'ipv6') };
    }
    const host = FederationHttp.canonicalHost(text);
    const family = net.isIP(host);
    if (family) {
      helpers.log.debug("Leaving FederationHttp.parseEntry(). An address.");
      return { kind: 'ip', value: host, family: family,
               internal: INTERNAL.check(host,
                                        family === 4 ? 'ipv4' : 'ipv6') };
    }
    if (text.charAt(0) === '*') {
      helpers.log.debug("Leaving FederationHttp.parseEntry(). A wildcard.");
      return problem('is a wildcard; * alone is every host name, and a ' +
                     'domain is written with a leading dot, .example.com');
    }
    if (/[:@?#[\]]/.test(host)) {
      helpers.log.debug("Leaving FederationHttp.parseEntry(). Not a host.");
      return problem('is not a host name, a domain, an IP address, a CIDR ' +
                     'or a group (' + GROUPS.join(', ') + '); a port is ' +
                     'not part of an entry');
    }
    if (host.charAt(0) === '.' || (text !== '' && host === '')) {
      if (host.length < 2 || host.charAt(1) === '.') {
        helpers.log.debug("Leaving FederationHttp.parseEntry(). An empty " +
                          "domain.");
        return problem('is not a domain: a leading dot and a DNS name');
      }
      helpers.log.debug("Leaving FederationHttp.parseEntry(). A domain.");
      return { kind: 'suffix', value: host, internal: false };
    }
    helpers.log.debug("Leaving FederationHttp.parseEntry(). A name.");
    return { kind: 'name', value: host, internal: false };
  }

  /**
   * The rule `config.addWriteRule()` asks of every write of
   * `security.outboundAllowedHosts`: each entry one
   * `parseEntry()` reads, else refused (STS-FED-0257) naming the first that
   * is not.
   *
   * @param key - the setting written
   * @param parsed - its value, parsed
   * @returns `{ problem, code }` for a refusal, or null
   */
  static writeRule(key: string, parsed: unknown): { problem: string,
                                                    code: string } | null {
    helpers.log.debug("Entering FederationHttp.writeRule(). " + key);
    if (key !== 'security.outboundAllowedHosts') {
      helpers.log.debug("Leaving FederationHttp.writeRule(). Not ours.");
      return null;
    }
    const bad = ([] as unknown[]).concat(parsed || []).join(',').split(',')
      .map(FederationHttp.parseEntry)
      .filter(function (one: HostEntry): boolean {
        return one.kind === 'problem' && one.value !== '';
      })[0];
    helpers.log.debug("Leaving FederationHttp.writeRule(). " +
                      (bad ? 'Refused.' : 'Taken.'));
    return bad ? {
      problem: 'security.outboundAllowedHosts is refused: "' +
        bad.value.slice(0, 80) + '" ' + bad.why + '.',
      code: 'STS-FED-0257' } : null;
  }

  /**
   * The entries of `security.outboundAllowedHosts` in the ambient realm,
   * each in `canonicalHost()`'s spelling, as the 1.1.x marker reads them.
   *
   * @returns the entries; `*` kept as `*`, a leading dot kept, a group as
   *   its word, a CIDR as `address/length`
   */
  allowedHostEntries(): string[] {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.allowedHostEntries().");
    const written = ([] as string[]).concat(
      this.deps.config.value('security.outboundAllowedHosts') || [])
      .join(',').split(',').map(FederationHttp.parseEntry)
      .filter(function (one: HostEntry): boolean {
        return one.value !== '';
      });
    const out = written.map(function (one: HostEntry): string {
      return one.value;
    });
    if (!this.emptyMeansAny()) {
      log.debug("Leaving FederationHttp.allowedHostEntries(). " +
                out.length);
      return out;
    }
    // THE 1.1.x READING (#2481, #2587). A list that names no host — no
    // `*`, no name or domain, no public address — is read as `*`: what an
    // empty list meant to 1.1.x, and what a list holding only the product
    // default's groups is to an install that wrote nothing. A list that
    // names hosts and no internal destination admits every internal group,
    // as every build before #2587 dialled an internal address unlisted.
    const namesHost = written.some(function (one: HostEntry): boolean {
      return one.kind === 'any' || (one.kind !== 'problem' && !one.internal);
    });
    const namesInternal = written.some(function (one: HostEntry): boolean {
      return one.kind !== 'problem' && one.internal;
    });
    if (!namesHost) {
      this.sayEmptyMeansAny('names no host, so it is read as *, any host ' +
                            'name and every internal address');
      log.debug("Leaving FederationHttp.allowedHostEntries(). Read as * on " +
                "an install upgraded from 1.1.x.");
      return out.concat(['*']);
    }
    if (!namesInternal) {
      this.sayEmptyMeansAny('names no internal destination, so it admits ' +
                            'every one (' + GROUPS.join(', ') + ')');
      log.debug("Leaving FederationHttp.allowedHostEntries(). Every group " +
                "added on an install upgraded from 1.1.x.");
      return out.concat(GROUPS);
    }
    log.debug("Leaving FederationHttp.allowedHostEntries(). " + out.length +
              ", as written.");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE LIST, BUILT ONCE PER VALUE (#2587), keyed by the effective entries
  // as one string (#2481's arrangement for the parse it kept until #2619): a
  // realm reads its own value, a change is a new key the moment it is
  // readable, and the map is this instance's only, written by this
  // process's one thread, and bounded.
  // -------------------------------------------------------------------------
  private readonly listsByValue = new Map<string, HostList>();
  private static readonly LISTS_HELD = 64;

  /**
   * The ambient realm's `security.outboundAllowedHosts`, read.
   *
   * @returns the names, domains, addresses, groups and CIDRs it names
   */
  hostList(): HostList {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.hostList().");
    const entries = this.allowedHostEntries();
    const cacheKey = entries.join(',');
    const held = this.listsByValue.get(cacheKey);
    if (held) {
      log.debug("Leaving FederationHttp.hostList(). Held.");
      return held;
    }
    const list: HostList = { any: false, names: [], suffixes: [], ips: [],
                             groups: [], cidrs: new net.BlockList() };
    entries.map(FederationHttp.parseEntry).forEach(function (one) {
      switch (one.kind) {
        case 'any':
          list.any = true;
          break;
        case 'group':
          list.groups.push(one.value);
          break;
        case 'cidr': {
          const slash = one.value.lastIndexOf('/');
          list.cidrs.addSubnet(one.value.slice(0, slash), one.length || 0,
                               one.family === 6 ? 'ipv6' : 'ipv4');
          break;
        }
        case 'ip':
          list.ips.push(one.value);
          break;
        case 'suffix':
          list.suffixes.push(one.value);
          break;
        case 'name':
          list.names.push(one.value);
          break;
      }
    });
    this.listsByValue.set(cacheKey, list);
    while (this.listsByValue.size > FederationHttp.LISTS_HELD) {
      this.listsByValue.delete(this.listsByValue.keys().next().value);
    }
    log.debug("Leaving FederationHttp.hostList(). Built.");
    return list;
  }

  /**
   * Says whether the list admits an IP address: an exact entry or a CIDR
   * holding it, and, for an internal address, `*` or the group it is in.
   * An IPv4-mapped address is judged as its IPv4.
   *
   * @param address - the IP address
   * @param list - the list, `hostList()` when absent
   * @returns true when admitted
   */
  admitsAddress(address: unknown, list?: HostList): boolean {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.admitsAddress().");
    let text = FederationHttp.canonicalHost(address).replace(/%.*$/, '');
    const inside = CloudMetadata.ipv4Inside(text, false);
    if (inside) {
      text = inside;
    }
    const family = net.isIP(text);
    if (!family) {
      log.debug("Leaving FederationHttp.admitsAddress(). Not an address.");
      return false;
    }
    const kind = family === 4 ? 'ipv4' : 'ipv6';
    const held = list || this.hostList();
    const internal = INTERNAL.check(text, kind);
    const admitted = held.ips.indexOf(text) >= 0 ||
      held.cidrs.check(text, kind) ||
      (internal && (held.any || held.groups.some(function (group) {
        return GROUP_LISTS[group].check(text, kind);
      })));
    log.debug("Leaving FederationHttp.admitsAddress(). " + admitted);
    return admitted;
  }

  // -------------------------------------------------------------------------
  // WHO JUDGES AN INTERNAL ADDRESS (#2587). In product the list does
  // (`mode.listsInternalAddresses()`), whoever named the address: a caller,
  // a published document or an administrator. Development judges none.
  // -------------------------------------------------------------------------
  /**
   * Whether `security.outboundAllowedHosts` decides which internal addresses
   * are dialled: product.
   *
   * @returns true when the list judges an internal address
   */
  listJudgesInternal(): boolean {
    const { log } = this.deps;
    const modeModule = this.deps.mode || mode;
    log.debug("Entering FederationHttp.listJudgesInternal().");
    const lists = typeof modeModule.listsInternalAddresses === 'function' ?
      !!modeModule.listsInternalAddresses() :
      !modeModule.dialsInternalAddresses();
    log.debug("Leaving FederationHttp.listJudgesInternal(). " + lists);
    return lists;
  }

  // -------------------------------------------------------------------------
  // THE 1.1.x MARKER (#2481, #2587). 1.1.x read an empty
  // `security.outboundAllowedHosts` as any public host and dialled an
  // address an administrator configured without asking the list; 1.2.0
  // reads an empty list as none, and asks the list of every internal
  // address in product. The upgrade scripts store
  // `security.outboundEmptyMeansAny` true rather than a list: a stored list
  // would be a runtime override, the first level `config.js` resolves, and
  // would replace a narrower list the install took from the environment or
  // an appconfig file. The marker changes only how the EFFECTIVE list — the
  // list after every level, a realm's own included — is read
  // (`allowedHostEntries()`): one that names no host is `*`, and one that
  // names hosts and no internal destination admits every group. A list that
  // names both is used exactly as written. A new install stores no marker
  // and keeps the strict reading.
  //
  // Said once per realm per process, as a state rather than an event,
  // under `STS-FED-0254`. The set is this instance's, touched only by this
  // process's one thread, and bounded; a realm forgotten past the bound may
  // be said again, which costs one more line.
  // -------------------------------------------------------------------------
  private readonly emptyMeansAnySaid = new Set<string>();
  private static readonly EMPTY_MEANS_ANY_HELD = 256;

  /**
   * Whether the 1.1.x reading applies in the ambient realm:
   * `security.outboundEmptyMeansAny`, which only the 1.1.x upgrade scripts
   * store.
   *
   * @returns true when the marker is set
   */
  private emptyMeansAny(): boolean {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.emptyMeansAny().");
    const set = this.deps.config.value('security.outboundEmptyMeansAny') ===
      true;
    log.debug("Leaving FederationHttp.emptyMeansAny(). " + set);
    return set;
  }

  /**
   * Warns, once per realm, that the 1.1.x reading changed the list.
   *
   * @param what - what the list names, and how it is read
   */
  private sayEmptyMeansAny(what: string): void {
    const { log, errorCodes } = this.deps;
    log.debug("Entering FederationHttp.sayEmptyMeansAny().");
    // Required lazily: realms.js reaches helpers, which reaches this module.
    const realm = String(require('./../common/realms').currentId() ||
                         'default');
    if (!this.emptyMeansAnySaid.has(realm)) {
      this.emptyMeansAnySaid.add(realm);
      while (this.emptyMeansAnySaid.size >
             FederationHttp.EMPTY_MEANS_ANY_HELD) {
        this.emptyMeansAnySaid.delete(
          this.emptyMeansAnySaid.values().next().value as string);
      }
      log.warn(errorCodes.tag('STS-FED-0254') + 'outbound: realm "' +
               realm + '": security.outboundEmptyMeansAny is on (this ' +
               'install was upgraded from 1.1.x) and ' +
               'security.outboundAllowedHosts ' + what + ', as release ' +
               '1.1.x read it. To tighten it, set ' +
               'security.outboundAllowedHosts to the hosts and internal ' +
               'destinations this service dials, or turn ' +
               'security.outboundEmptyMeansAny off so that the list is read ' +
               'as written. Said once.');
    }
    log.debug("Leaving FederationHttp.sayEmptyMeansAny().");
  }

  /**
   * Says whether `security.outboundAllowedHosts` permits a host (#2474,
   * #2587).
   *
   * A private, loopback, link-local or reserved address is permitted in
   * product only when the list admits it — its group, a CIDR holding it,
   * the address itself, or `*` — and in development without being
   * listed. A public IP address is permitted only by an exact entry or a
   * CIDR holding it: `*` and a leading dot do not name one. A domain name
   * is permitted by `*`, an exact entry or a leading-dot suffix; what it
   * resolves to is `vetHost()`'s question. No host is permitted here for
   * being a configured download URL's (#2619): the hosts of
   * `devices.androidStatusUrl`, `risk.mdsUrl` and `risk.breachApiUrl` are
   * admitted by `vetHost()`'s `ownDownload`, for their own download only,
   * and this answers for the list alone. A cloud
   * metadata host is not special here; `vetHost()` refuses one in product
   * before it asks. An IPv6 host and entry are compared in
   * `canonicalHost()`'s spelling.
   *
   * @param hostname - the host name or IP literal
   * @returns `{ ok, kind, why }`. `kind` says why (#2481): `private` or
   *   `listed` when permitted, `internal`, `public-ip` or
   *   `unlisted` when not; `why` is the refusal's sentence, or ''
   */
  outboundListPermits(hostname: unknown):
      { ok: boolean, kind: string, why: string } {
    const { log } = this.deps;
    const netModule = this.deps.net || net;
    log.debug("Entering FederationHttp.outboundListPermits().");
    const host = FederationHttp.canonicalHost(hostname);
    const address = netModule.isIP(host) !== 0;
    if (address && this.internalAddressProblem(host) !== '') {
      if (!this.listJudgesInternal() || this.admitsAddress(host)) {
        log.debug("Leaving FederationHttp.outboundListPermits(). Private.");
        return { ok: true, kind: 'private', why: '' };
      }
      log.debug("Leaving FederationHttp.outboundListPermits(). An internal " +
                "address the list does not admit.");
      return { ok: false, kind: 'internal',
               why: FederationHttp.unadmittedWhy(host) };
    }
    const list = this.hostList();
    if (address) {
      if (this.admitsAddress(host, list)) {
        log.debug("Leaving FederationHttp.outboundListPermits(). A listed " +
                  "public IP.");
        return { ok: true, kind: 'listed', why: '' };
      }
      log.debug("Leaving FederationHttp.outboundListPermits(). Public IP.");
      return { ok: false, kind: 'public-ip',
               why: '"' + host + '" is a public IP address and is not in ' +
                    'security.outboundAllowedHosts. A * entry does not ' +
                    'name a public IP address; write the address itself, ' +
                    'or a CIDR holding it.' };
    }
    const onList = list.any || list.names.indexOf(host) >= 0 ||
      list.suffixes.some(function (one) {
        return host.endsWith(one);
      });
    if (onList) {
      log.debug("Leaving FederationHttp.outboundListPermits(). Listed.");
      return { ok: true, kind: 'listed', why: '' };
    }
    log.debug("Leaving FederationHttp.outboundListPermits(). Not listed.");
    return { ok: false, kind: 'unlisted',
             why: '"' + host + '" is not in security.outboundAllowedHosts.' };
  }

  /**
   * The sentence refusing internal addresses the list does not admit.
   *
   * @param addresses - the addresses, comma separated
   * @param host - the name they were resolved from, or ''
   * @returns the sentence
   */
  static unadmittedWhy(addresses: string, host: string = ''): string {
    helpers.log.debug("Entering FederationHttp.unadmittedWhy().");
    helpers.log.debug("Leaving FederationHttp.unadmittedWhy().");
    return (host ? '"' + host + '" resolves to ' + addresses + ', '
                 : '"' + addresses + '" is ') +
      'a loopback, private, link-local or reserved address that ' +
      'security.outboundAllowedHosts does not admit. Add its group (' +
      GROUPS.join(', ') + '), a CIDR holding it or the address itself to ' +
      'dial it.';
  }

  // -------------------------------------------------------------------------
  // RESOLVE ONCE, AND SAY WHICH ADDRESS THE CONNECTION MAY USE.
  //
  // `security.outboundAllowedHosts` is asked IN BOTH MODES (#1526, #1550,
  // #1577, #2474). A public IP address or a domain name is refused unless
  // the list names it. `*` allows any host name and every internal address,
  // and does not name a public IP. Product defaults the list to `private,
  // loopback`; development defaults it to `*`. In product a private,
  // loopback, link-local or reserved address — a literal, or any address a
  // name resolves to — is dialled only when the list admits it (#2587); in
  // development without being listed. The three risk downloads each admit
  // their own URL setting's host for their own call (`ownDownload`, #2619),
  // and nothing else. `federation.outbound` is the caller's check, before
  // this, and is not
  // skipped.
  //
  // In product a cloud metadata name or address is refused BEFORE the list,
  // so an empty default does not change that refusal into a list miss.
  // Development (private
  // addresses allowed, and this predicate false) then returns unpinned,
  // including a metadata name the list allowed. Product pins every address
  // it dials. EVERY address a name resolves to is judged, and one internal
  // address the list does not admit refuses the name, so the address the
  // connection is pinned to is always one that was admitted. A listed
  // public IP is pinned. A host name the list allowed that resolves to a
  // public address is dialled and pinned.
  //
  // An address an administrator configured — a federation partner's back
  // channel, a mail relay, a database, a PEP — is judged exactly as one a
  // caller or a published document named (#2587): the list is the one
  // place an operator says which internal addresses this service may dial.
  //
  // A mode stub that implements only `dialsInternalAddresses()` false is
  // product as far as internal addresses go (the list judges them), and a
  // missing `blocksPublicIpEndpoints` is false rather than inferred from
  // the other predicate. Never rejects.
  // -------------------------------------------------------------------------
  // THE THREE DOWNLOADS WHOSE URL SETTING IS THEIR OWN ENTRY (#2619). Each
  // admits its own host for its own call (`vetHost()`'s `ownDownload`):
  // Android's attestation status list (`common/attestation_revocation.ts`
  // through `risk/risk_datasets.ts`), FIDO's MDS3 BLOB and the Pwned
  // Passwords range API (`common/breached_passwords.ts`). Until #2619 their
  // hosts were dialled by every caller whether or not the list named them;
  // now no host is exempt, and an install whose written list does not name
  // them keeps its downloads. Clearing a URL turns its download off, which
  // is how its admission is removed. A new row here is a new exemption from
  // the list and needs the argument made in `federation/CLAUDE.md` first.
  static readonly OWN_DOWNLOAD_SETTINGS: readonly string[] = Object.freeze([
    'devices.androidStatusUrl', 'risk.mdsUrl', 'risk.breachApiUrl']);

  /**
   * The host a risk download's own URL setting names, in the ambient realm,
   * lower case and without a trailing dot; `''` for a setting that is not
   * one of `OWN_DOWNLOAD_SETTINGS`, is empty, or holds no URL. Read at each
   * call, so a changed or cleared URL takes effect at the next download.
   *
   * @param setting - the URL setting the caller names
   * @returns the host, or `''`
   */
  ownDownloadHost(setting: unknown): string {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.ownDownloadHost(). " + setting);
    const key = String(setting || '');
    if (FederationHttp.OWN_DOWNLOAD_SETTINGS.indexOf(key) < 0) {
      log.debug("Leaving FederationHttp.ownDownloadHost(). Not one.");
      return '';
    }
    const raw = String(this.deps.config.value(key) || '').trim();
    if (!raw) {
      log.debug("Leaving FederationHttp.ownDownloadHost(). Empty.");
      return '';
    }
    let host = '';
    try {
      host = new URL(raw).hostname.toLowerCase().replace(/\.$/, '');
    } catch (e) {
      // A value that is no URL admits nothing; the download itself then
      // fails on `urlProblem()` with its own code.
      log.debug("Caught in FederationHttp.ownDownloadHost(): " +
                ((e && e.message) || e));
      host = '';
    }
    log.debug("Leaving FederationHttp.ownDownloadHost(). " + host);
    return host;
  }

  /**
   * Resolves a host once and says which address the connection may use.
   *
   * A public IP address or a domain name is refused unless
   * `security.outboundAllowedHosts` names it, in either mode. `*` names
   * host names and every internal address. In
   * development an internal address needs no entry, and nothing further is
   * checked or pinned. In product an internal address — a literal, or any
   * address a name resolves to — is dialled and pinned only when the list
   * admits it, a listed public IP is pinned, and a cloud metadata address is
   * refused. Never rejects.
   *
   * `options.implicitSuffixes` (#2481) are a cloud provider's own service
   * domains, permitted without an entry for that provider's SDK only
   * (`common/cloud_agent.ts`): a leading-dot entry names a suffix, any
   * other one host.
   *
   * `options.ownDownload` (#2619) names the URL setting a risk download
   * dials — one of `OWN_DOWNLOAD_SETTINGS` — and permits that setting's
   * own host, read in the ambient realm, without an entry, for that one
   * call. Only the three downloads pass it; it is never worked out from
   * the URL being vetted.
   *
   * `options.chainNamed` (#3009) says the host is one a VERIFIED chain
   * names for its own revocation, and `revocation_status.js` passes it
   * only for a verdict its caller asked to admit them (the FIDO MDS3
   * import). A host name, never an IP literal; the rest still applies.
   *
   * `options.publicOnly` (#3516) is stricter than the realm's list, and
   * never looser: every address the host resolves to must be a public one,
   * whatever `security.outboundAllowedHosts` admits, in either mode, and
   * the connection is pinned. A Client ID Metadata Document's host is
   * vetted so, because the draft forbids a special-use address there.
   *
   * @param hostname - the host name or IP literal
   * @param options - `{ implicitSuffixes, ownDownload, chainNamed,
   *   publicOnly }`
   * @returns a promise of `{ ok, address, family }`, or `{ ok: false, kind,
   *   why }` with `kind` `internal`, `public-ip`, `metadata`, `unresolved`
   *   or, under `publicOnly`, `special-use`
   */
  vetHost(hostname: unknown,
          options?: { implicitSuffixes?: readonly string[];
                      ownDownload?: string; chainNamed?: boolean;
                      publicOnly?: boolean }):
      Promise<VettedHost> {
    const { log } = this.deps;
    const self = this;
    const netModule = this.deps.net || net;
    const dnsModule = this.deps.dns || dns;
    const modeModule = this.deps.mode || mode;
    log.debug("Entering FederationHttp.vetHost(). hostname=" + hostname);
    const host = String(hostname || '').replace(/^\[|\]$/g, '');
    const allowPrivate = modeModule.dialsInternalAddresses();
    // Product: the list judges every internal address (#2587).
    const listJudges = self.listJudgesInternal();
    const blockPublic = typeof modeModule.blocksPublicIpEndpoints ===
      'function' && !!modeModule.blocksPublicIpEndpoints();
    // BEFORE THE LIST, IN PRODUCT ONLY. An empty product default would
    // otherwise refuse a metadata name as a list miss. Development still
    // returns unpinned below, including a metadata name `*` allows.
    if (blockPublic && self.metadataHost(host)) {
      log.debug("Leaving FederationHttp.vetHost(). Metadata.");
      return Promise.resolve({ ok: false, address: '', family: 0,
        kind: 'metadata',
        why: '"' + host + '" is a cloud metadata address. This service ' +
             'is running as a product (global.mode=product), so an ' +
             'outbound request may not reach it.' });
    }
    const permit = self.outboundListPermits(host);
    // A CLOUD PROVIDER'S OWN DOMAINS (#2481, `common/cloud_agent.ts`): a
    // host name under one of `implicitSuffixes` is permitted unlisted. Only
    // that provider's SDK passes them, and only from the call that uses the
    // provider an operator configured; a name, never an IP literal, and the
    // metadata refusal above and the pin below still apply.
    const implicit = !permit.ok && permit.kind === 'unlisted' &&
      netModule.isIP(host) === 0 &&
      ((options && options.implicitSuffixes) || []).some(function (one) {
        const suffix = String(one).toLowerCase();
        const name = host.toLowerCase().replace(/\.$/, '');
        return suffix.charAt(0) === '.' ? name.endsWith(suffix) :
          name === suffix;
      });
    // A RISK DOWNLOAD'S OWN HOST (#2619, rcbj's option A): the URL setting
    // the caller names is that download's entry, for that download only. A
    // host name, never an IP literal; and everything below — the metadata
    // refusal above, each resolved address judged against the list in
    // product, the pin — still applies, so a configured URL resolving to a
    // private address is refused until the list admits that address.
    const own = !permit.ok && !implicit && permit.kind === 'unlisted' &&
      netModule.isIP(host) === 0 && !!options && !!options.ownDownload &&
      self.ownDownloadHost(options.ownDownload) ===
        host.toLowerCase().replace(/\.$/, '');
    // A VERIFIED CHAIN'S OWN REVOCATION HOST (#3009): a host name the
    // certificates of a chain that already verified give as a CRL or OCSP
    // address, for that one verdict. The metadata refusal above, each
    // resolved address judged in product, and the pin below still apply.
    const chained = !permit.ok && !implicit && !own &&
      permit.kind === 'unlisted' && netModule.isIP(host) === 0 &&
      !!options && options.chainNamed === true;
    if (!permit.ok && !implicit && !own && !chained) {
      log.debug("Leaving FederationHttp.vetHost(). Not permitted.");
      return Promise.resolve({ ok: false, address: '', family: 0,
        // The refusal's kind from the permit's own (#2481), never read off
        // its sentence: a public IP keeps `public-ip`, and a host the list
        // does not name keeps `internal`, the kind callers coded it with.
        kind: permit.kind === 'public-ip' ? 'public-ip' : 'internal',
        why: permit.why });
    }
    const publicOnly = !!options && options.publicOnly === true;
    if (allowPrivate && !blockPublic && !publicOnly) {
      log.debug("Leaving FederationHttp.vetHost(). Not pinned.");
      return Promise.resolve({ ok: true, address: '', family: 0 });
    }
    const internalWhy = function (bad: string[]): string {
      log.debug("Entering internalWhy().");
      const why = '"' + host + '" resolves to ' +
        (bad.length ? bad.join('; ') : 'no address') +
        '. This service is running as a product ' +
        '(global.mode=product), so an outbound request may ' +
        'not reach an address inside this service\'s own ' +
        'network.';
      log.debug("Leaving internalWhy().");
      return why;
    };
    const judge = function (addresses): VettedHost {
      log.debug("Entering judge().");
      if (!addresses.length) {
        log.debug("Leaving judge(). Unresolved.");
        return { ok: false, address: '', family: 0, kind: 'unresolved',
                 why: internalWhy([]) };
      }
      if (addresses.some(function (one) {
        return self.metadataHost(one.address);
      })) {
        log.debug("Leaving judge(). Metadata.");
        return { ok: false, address: '', family: 0, kind: 'metadata',
                 why: '"' + host + '" resolves to a cloud metadata ' +
                      'address. This service is running as a product ' +
                      '(global.mode=product), so an outbound request may ' +
                      'not reach it.' };
      }
      const special = publicOnly ? addresses.filter(function (one) {
        return self.internalAddressProblem(one.address) !== '' ||
          self.metadataHost(one.address);
      }).map(function (one) {
        return String(one.address);
      }) : [];
      if (special.length) {
        log.debug("Leaving judge(). A special-use address.");
        return { ok: false, address: '', family: 0, kind: 'special-use',
                 why: '"' + host + '" is, or resolves to, a loopback, ' +
                      'private, link-local or reserved address (' +
                      special.join(', ') + '), and only a public one may ' +
                      'be used here.' };
      }
      if (listJudges) {
        // EVERY ADDRESS, not the first (#2587): a name that resolves to an
        // admitted address and one that is not refuses, so no answer of a
        // later lookup can be one nobody judged.
        const unadmitted = addresses.filter(function (one) {
          return self.internalAddressProblem(one.address) !== '' &&
            !self.admitsAddress(one.address);
        }).map(function (one) {
          return String(one.address);
        });
        if (unadmitted.length) {
          log.debug("Leaving judge(). An internal address the list does " +
                    "not admit.");
          return { ok: false, address: '', family: 0, kind: 'internal',
                   why: FederationHttp.unadmittedWhy(unadmitted.join(', '),
                     host === unadmitted[0] ? '' : host) };
        }
      }
      // AN UNLISTED PUBLIC IP NEVER REACHES HERE: `permit`, asked once
      // above, refused it, and the list is not asked a second time (#2481) —
      // a second reading, after the lookup, could only disagree with the
      // first if the setting changed in between, and the request is judged
      // by the value it started under. An exact entry, which is what let a
      // public IP through, is pinned below like every other address.
      log.debug("Leaving judge(). ok.");
      return { ok: true, address: addresses[0].address,
               family: addresses[0].family };
    };
    const literal = netModule.isIP(host);
    if (literal) {
      log.debug("Leaving FederationHttp.vetHost(). A literal address.");
      return Promise.resolve(judge([{ address: host, family: literal }]));
    }
    log.debug("Leaving FederationHttp.vetHost(). Resolving.");
    return new Promise<VettedHost>(function (resolve) {
      dnsModule.lookup(host, { all: true }, function (error, addresses) {
        if (error) {
          log.debug("Caught in FederationHttp.vetHost(): " +
                    ((error && error.message) || error));
          resolve({ ok: false, address: '', family: 0, kind: 'unresolved',
                    why: '"' + host + '" could not be resolved: ' +
                         error.message });
          return;
        }
        resolve(judge(addresses || []));
      });
    });
  }

  // -------------------------------------------------------------------------
  // A HOST AN OPERATOR EXEMPTED FROM THE ADDRESS RULES, STILL KEPT OFF THE
  // CLOUD METADATA SERVICE (#2480).
  //
  // `pki.revocationInternalHosts` names hosts whose revocation addresses are
  // dialled although they are private, and until #2480 such a host skipped
  // `vetHost()` entirely: nothing asked whether it was, or resolved to, a
  // metadata address, and nothing pinned the connection, so a name in a
  // listed domain could answer 169.254.170.2 at connect time. The exemption
  // is from the PRIVATE-address rule and the host list, never from this one.
  //
  // So in product (wherever `vetHost()` refuses a metadata address) the host
  // is refused when it is a metadata name or address, resolved once, refused
  // when any address it resolves to is one, and otherwise answered PINNED to
  // the first address, which is the address that was checked. Development
  // answers unpinned and checks nothing, exactly as `vetHost()` does there.
  // Never rejects.
  // -------------------------------------------------------------------------
  /**
   * Vets a host an operator exempted from the private-address rule: refuses
   * a cloud metadata name or address, by name and by what it resolves to,
   * and pins the connection to the address checked. In development nothing
   * is checked or pinned. Never rejects.
   *
   * @param hostname - the host name or IP literal
   * @returns a promise of `{ ok, address, family }`, or `{ ok: false, kind,
   *   why }` with `kind` `metadata` or `unresolved`
   */
  vetExemptHost(hostname: unknown): Promise<VettedHost> {
    const { log } = this.deps;
    const self = this;
    const netModule = this.deps.net || net;
    const dnsModule = this.deps.dns || dns;
    const modeModule = this.deps.mode || mode;
    log.debug("Entering FederationHttp.vetExemptHost(). hostname=" +
              hostname);
    const host = String(hostname || '').replace(/^\[|\]$/g, '');
    const blockPublic = typeof modeModule.blocksPublicIpEndpoints ===
      'function' && !!modeModule.blocksPublicIpEndpoints();
    if (modeModule.dialsInternalAddresses() && !blockPublic) {
      log.debug("Leaving FederationHttp.vetExemptHost(). Not pinned.");
      return Promise.resolve({ ok: true, address: '', family: 0 });
    }
    const metadataWhy = function (resolved: boolean): string {
      log.debug("Entering metadataWhy().");
      log.debug("Leaving metadataWhy().");
      return '"' + host + '" ' + (resolved ? 'resolves to' : 'is') +
        ' a cloud metadata address. This service is running as a product ' +
        '(global.mode=product), so an outbound request may not reach it, ' +
        'whatever list names the host.';
    };
    const judge = function (addresses): VettedHost {
      log.debug("Entering judge().");
      if (!addresses.length) {
        log.debug("Leaving judge(). Unresolved.");
        return { ok: false, address: '', family: 0, kind: 'unresolved',
                 why: '"' + host + '" resolves to no address.' };
      }
      if (addresses.some(function (one) {
        return self.metadataHost(one.address);
      })) {
        log.debug("Leaving judge(). Metadata.");
        return { ok: false, address: '', family: 0, kind: 'metadata',
                 why: metadataWhy(true) };
      }
      log.debug("Leaving judge(). ok.");
      return { ok: true, address: addresses[0].address,
               family: addresses[0].family };
    };
    if (self.metadataHost(host)) {
      log.debug("Leaving FederationHttp.vetExemptHost(). Metadata.");
      return Promise.resolve({ ok: false, address: '', family: 0,
                               kind: 'metadata', why: metadataWhy(false) });
    }
    const literal = netModule.isIP(host);
    if (literal) {
      log.debug("Leaving FederationHttp.vetExemptHost(). A literal.");
      return Promise.resolve(judge([{ address: host, family: literal }]));
    }
    log.debug("Leaving FederationHttp.vetExemptHost(). Resolving.");
    return new Promise<VettedHost>(function (resolve) {
      dnsModule.lookup(host, { all: true }, function (error, addresses) {
        if (error) {
          log.debug("Caught in FederationHttp.vetExemptHost(): " +
                    ((error && error.message) || error));
          resolve({ ok: false, address: '', family: 0, kind: 'unresolved',
                    why: '"' + host + '" could not be resolved: ' +
                         error.message });
          return;
        }
        resolve(judge(addresses || []));
      });
    });
  }

  // -------------------------------------------------------------------------
  // NO WRITE AT ANOTHER PARTY WHILE A UNIT IS OPEN (#1590; rcbj,
  // 2026-12-16). A request whose method is not GET or HEAD is a write unless
  // its caller says what it is instead: `exchange` is a sentence for a POST
  // that ASKS — a token, a claim, a decision — and leaves nothing at the
  // partner this service would have to take back if it rolled back. A read
  // inside a request's unit is allowed: the unit is in memory and holds no
  // store transaction while it is open (`persistence/CLAUDE.md`).
  // `tests/outbound_calls.js` lists every caller and its reason.
  // -------------------------------------------------------------------------
  private static writeInsideUnit(raw: string, options: any): string {
    const log = helpers.log;
    const method = String(options.method || 'GET').toUpperCase();
    log.debug("Entering FederationHttp.writeInsideUnit(). " + method);
    const reads = method === 'GET' || method === 'HEAD' || !!options.exchange;
    let host = '';
    try {
      host = new URL(String(raw)).host;
    } catch (e) {
      log.debug("Caught in FederationHttp.writeInsideUnit(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving FederationHttp.writeInsideUnit().");
    return reads ? '' : writeScope.insideUnit('a ' + method + ' to ' +
                                              (host || 'a partner'));
  }

  // -------------------------------------------------------------------------
  // SEND A FORM TO AN ADDRESS SOMEBODY REGISTERED TO BE SENT IT AT
  // (2026-09-17, #36). See the header for why this is a function of its own.
  //
  //   record     an object carrying the address under `attribute`, and `id`
  //              for the log — the application entry's fields, as the caller
  //              read them.
  //   attribute  one of SENDABLE, checked.
  //   form       the name/value pairs, sent
  //              application/x-www-form-urlencoded.
  //   options    { timeoutMs }
  //
  // The body of the answer is drained, capped and DISCARDED: nothing that
  // comes back is used, which is the property that makes this a delivery
  // rather than a fetch. The status and the `Cache-Control` header are the
  // whole result. It NEVER rejects.
  // -------------------------------------------------------------------------
  /**
   * Sends a form to an address somebody registered to be sent it at; the
   * answer's body is drained and discarded unless `keepBody` is asked for.
   *
   * Never rejects.
   *
   * @param record - the entry carrying the address under `attribute`, and `id`
   *   for the log
   * @param attribute - the attribute holding the address, one of `SENDABLE`
   * @param form - the name and value pairs, sent form-urlencoded
   * @param options - `timeoutMs`, and `keepBody` to keep the answer's body
   * @returns a promise of `{ ok, status, kind, why, url, cacheControl }`, with
   *   `body` and `contentType` when kept
   */
  deliverForm(record: any, attribute: string, form: Record<string, string>,
              options?: DeliverOptions): Promise<DeliveryResult> {
    this.deps.log.debug("Entering FederationHttp.deliverForm().");
    this.deps.log.debug("Leaving FederationHttp.deliverForm().");
    return this.deliver(record, attribute,
                        'application/x-www-form-urlencoded',
                        new URLSearchParams(form).toString(), {}, options);
  }

  // THE SAME, AS JSON AND WITH HEADERS OF THE CALLER'S (#131): CIBA's ping
  // and push are JSON bodies with the client's `client_notification_token` as
  // a Bearer. Everything above applies unchanged — the attribute list, the
  // kill switch, the transport policy, the internal-address refusal with the
  // connection pinned, no redirect, the cap.
  /**
   * Sends a JSON body with the caller's headers to a registered address, as
   * `deliverForm()` sends a form.
   *
   * Never rejects.
   *
   * @param record - the entry carrying the address under `attribute`
   * @param attribute - the attribute holding the address, one of `SENDABLE`
   * @param payload - the value sent as JSON
   * @param headers - extra request headers, e.g. a Bearer token
   * @param options - `timeoutMs` and `keepBody`
   * @returns a promise of the delivery result
   */
  deliverJson(record: any, attribute: string, payload: any,
              headers: Record<string, string>,
              options?: DeliverOptions): Promise<DeliveryResult> {
    this.deps.log.debug("Entering FederationHttp.deliverJson().");
    this.deps.log.debug("Leaving FederationHttp.deliverJson().");
    return this.deliver(record, attribute, 'application/json',
                        JSON.stringify(payload), headers || {}, options);
  }

  private deliver(record: any, attribute: string, contentType: string,
                  body: string, extraHeaders: Record<string, string>,
                  options?: DeliverOptions): Promise<DeliveryResult> {
    const { log, errorCodes } = this.deps;
    const self = this;
    const opts = options || {};
    const id = (record && (record.id || record.fedId)) || '?';
    log.debug("Entering FederationHttp.deliver(). id=" + id +
              ', attribute=' + attribute);
    const refused = function (kind: string, why: string,
                              raw?: string): Promise<DeliveryResult> {
      log.debug("Entering refused(). " + kind);
      log.debug("Leaving refused().");
      return Promise.resolve({ ok: false, status: 0, kind: kind, why: why,
                               url: raw || '', cacheControl: '' });
    };
    if (SENDABLE.indexOf(String(attribute)) === -1) {
      // A programming error, and loud for DIALLABLE's reason.
      log.error(errorCodes.tag('STS-FED-0046') + 'federation: something ' +
                'asked to send to "' + attribute + '" on ' + id + ', which ' +
                'is not one of the attributes this service will deliver to (' +
                SENDABLE.join(', ') + '). Refused. This is a bug in the ' +
                'caller — see the header of federation_http.ts.');
      log.debug("Leaving FederationHttp.deliver(). Not sendable.");
      return refused('attribute', 'this service will not send to a URL ' +
                     'from "' + attribute + '"');
    }
    const open = writeScope.insideUnit('a delivery to the ' + attribute +
                                       ' of ' + id);
    if (open) {
      log.debug("Leaving FederationHttp.deliver(). Inside a unit.");
      return refused('in-unit', open);
    }
    if (!this.outboundAllowed()) {
      log.debug("Leaving FederationHttp.deliver(). Outbound is off.");
      return refused('outbound-off', 'federation.outbound is off, so this ' +
                     'service makes no outbound request at all');
    }
    const raw = String((record && record[attribute]) || '');
    const problem = this.urlVerdict(raw);
    if (problem.why) {
      log.debug("Leaving FederationHttp.deliver(). " + problem.why);
      return refused('url', attribute + ' cannot be dialled: ' + problem.why,
                     raw);
    }
    const target = new URL(raw);
    const secure = target.protocol === 'https:';
    if (!secure) {
      // Every insecure request, not just the setting. See the header.
      log.warn('outbound: sending to ' + target.origin + ' over plain http ' +
               'for ' + id + ' because federation.outboundAllowHttp is ON.');
    }
    const policy = this.tlsFor(target.origin);
    if (secure && !policy.ok) {
      log.debug("Leaving FederationHttp.deliver(). " + policy.why);
      return refused('ca-file', policy.why, raw);
    }
    const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs)
                                                 : this.timeoutMs();
    const cap = this.maxBodyBytes();
    const transport = secure ? this.deps.https : this.deps.http;
    log.debug("Leaving FederationHttp.deliver(). Vetting the host.");
    return this.vetHost(target.hostname, opts.publicOnly
      ? { publicOnly: true } : undefined).then(function (vetted) {
      if (!vetted.ok) {
        return { ok: false, status: 0, kind: vetted.kind || 'internal',
                 why: vetted.why || '', url: raw, cacheControl: '' };
      }
      return new Promise<DeliveryResult>(function (resolve) {
        let settled = false;
        const done = function (result) {
          log.debug("Entering done().");
          if (!settled) {
            settled = true;
            resolve(Object.assign({ url: raw, cacheControl: '', why: '',
                                    kind: '' }, result));
          }
          log.debug("Leaving done().");
        };
        const requestOptions: any = {
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port || (secure ? 443 : 80),
          path: target.pathname + target.search,
          method: 'POST',
          headers: Object.assign({}, extraHeaders, {
            'Content-Type': contentType,
            'Content-Length': Buffer.byteLength(body),
            'User-Agent': self.deps.userAgent
          }),
          rejectUnauthorized: secure
        };
        if (secure) {
          self.applyTls(requestOptions, policy);
        }
        if (vetted.address) {
          // PINNED to the address that was checked. The Host header and the
          // TLS server name still come from the URL, so a certificate is
          // checked against the name that was registered.
          requestOptions.servername = target.hostname;
          requestOptions.lookup = self.pinnedLookup(vetted);
        }
        // The shared agent (#2220): a cap per destination and in all.
        OutboundLimits.useAgent(requestOptions, secure);
        let request = null;
        try {
          request = transport.request(requestOptions, function (response) {
            const status = response.statusCode || 0;
            const cacheControl = String(response.headers['cache-control'] ||
                                        '');
            if (status >= HttpStatus.MULTIPLE_CHOICES &&
                status < HttpStatus.BAD_REQUEST) {
              // Header point 3: a redirect is not followed. The token would
              // go wherever the Location pointed.
              response.destroy();
              done({ ok: false, status: status, kind: 'redirect',
                     cacheControl: cacheControl,
                     why: 'it answered ' + status + ' redirecting to "' +
                          (response.headers.location || '(no Location)') +
                          '", and a redirect is not followed' });
              return;
            }
            let bytes = 0;
            // KEPT ONLY WHEN ASKED (#151): an OpenID Provider Command's answer
            // is a JSON body the command's outcome is read from. Everything
            // else here still discards what comes back.
            const kept: Buffer[] = [];
            response.on('data', function (chunk) {
              bytes += chunk.length;
              if (opts.keepBody && bytes <= cap) {
                kept.push(chunk);
              }
              if (bytes > cap) {
                // Drained to the cap and no further: the body is discarded
                // anyway, and a relying party that answers forever is this
                // process's memory.
                response.destroy();
              }
            });
            const finish = function () {
              log.debug("Entering finish().");
              const ok = status >= HttpStatus.OK &&
                status < HttpStatus.MULTIPLE_CHOICES;
              const extra: any = {};
              if (opts.keepBody) {
                extra.body = Buffer.concat(kept).toString('utf8');
                extra.contentType = String(response.headers['content-type'] ||
                                           '');
              }
              done(Object.assign({ ok: ok, status: status,
                     kind: ok ? '' : 'status',
                     cacheControl: cacheControl,
                     why: ok ? '' : 'it answered ' + status }, extra));
              log.debug("Leaving finish().");
            };
            response.on('end', finish);
            response.on('close', finish);
            response.on('error', function (e) {
              log.debug("Caught in a callback in deliver(): " +
                        ((e && e.message) || e));
              finish();
            });
          });
        } catch (e) {
          log.debug("Caught in FederationHttp.deliver(): " +
                    ((e && e.message) || e));
          done({ ok: false, status: 0, kind: 'build',
                 why: 'the request could not be built: ' + e.message });
          return;
        }
        request.setTimeout(timeoutMs, function () {
          request.destroy();
          done({ ok: false, status: 0, kind: 'timeout',
                 why: 'it did not answer within ' + timeoutMs + 'ms' });
        });
        // The overall deadline and the connect timeout (#2220).
        OutboundLimits.guard(request, {
          timeoutMs: timeoutMs, secure: secure, where: target.origin,
          onTimeout: function (why) {
            done({ ok: false, status: 0, kind: 'timeout', why: 'it ' + why });
          }
        });
        request.on('error', function (e) {
          log.debug("Caught in a request callback in deliver(): " +
                    ((e && e.message) || e));
          done({ ok: false, status: 0, kind: 'network',
                 why: 'the request failed: ' +
                      (e.code ? e.code + ' — ' : '') + e.message });
        });
        request.write(body);
        request.end();
      });
    });
  }

  // -------------------------------------------------------------------------
  // A STREAMING DELIVERY (#151): OpenID Provider Commands' tenant commands
  // POST a Command Token and read the answer as SERVER-SENT EVENTS (WHATWG
  // HTML section 9.2) — an `account-state` event per account, then
  // `command-complete`. The only streaming reader in this service, and it is
  // `deliver()` in every respect but the body: the attribute list, the kill
  // switch, the transport policy, the internal-address refusal with the
  // connection pinned, no redirect.
  //
  //   form       the form body (`command_token`)
  //   options    { idleMs, maxBytes, maxEvents, lastEventId, onEvent }
  //
  // `onEvent({ id, event, data })` is called for each event as it arrives.
  // The timeout is an IDLE timeout — a stream of a million accounts is not
  // slow, a stream that stops is — and `maxBytes` / `maxEvents` bound what
  // one stream may cost. An answer that is not `text/event-stream` is read
  // whole (capped) and handed back as `body`, which is how an error answer
  // and a JSON one arrive. `lastEventId` is sent as `Last-Event-ID`, the
  // stream's own resumption. It NEVER rejects: `{ ok, status, kind, why,
  // url, events, lastEventId, ended, body, contentType }` — `ended` true
  // when the peer closed the stream itself.
  // -------------------------------------------------------------------------
  /**
   * Posts a form to a registered address and reads the answer as server-sent
   * events, calling `onEvent` for each; used for OpenID Provider Commands'
   * tenant commands.
   *
   * The timeout is an idle timeout; an answer that is not `text/event-stream`
   * is read whole and returned as `body`. Never rejects.
   *
   * @param record - the entry carrying the address under `attribute`
   * @param attribute - the attribute holding the address, one of `SENDABLE`
   * @param form - the form body
   * @param options - `idleMs`, `maxBytes`, `maxEvents`, `lastEventId` and
   *   `onEvent({ id, event, data })`
   * @returns a promise of `{ ok, status, kind, why, url, events, lastEventId,
   *   ended, body, contentType }`
   */
  streamEvents(record: any, attribute: string, form: Record<string, string>,
               options?: any): Promise<any> {
    const { log } = this.deps;
    const self = this;
    const opts = options || {};
    const id = (record && (record.id || record.fedId)) || '?';
    log.debug("Entering FederationHttp.streamEvents(). id=" + id);
    const refused = function (kind: string, why: string,
                              raw?: string): Promise<any> {
      log.debug("Entering refused(). " + kind);
      log.debug("Leaving refused().");
      return Promise.resolve({ ok: false, status: 0, kind: kind, why: why,
                               url: raw || '', events: 0, lastEventId: '',
                               ended: false });
    };
    if (SENDABLE.indexOf(String(attribute)) === -1) {
      log.debug("Leaving FederationHttp.streamEvents(). Not sendable.");
      return refused('attribute', 'this service will not send to a URL ' +
                     'from "' + attribute + '"');
    }
    const open = writeScope.insideUnit('a command to the ' + attribute +
                                       ' of ' + id);
    if (open) {
      log.debug("Leaving FederationHttp.streamEvents(). Inside a unit.");
      return refused('in-unit', open);
    }
    if (!this.outboundAllowed()) {
      log.debug("Leaving FederationHttp.streamEvents(). Outbound is off.");
      return refused('outbound-off', 'federation.outbound is off, so this ' +
                     'service makes no outbound request at all');
    }
    const raw = String((record && record[attribute]) || '');
    const problem = this.urlVerdict(raw);
    if (problem.why) {
      log.debug("Leaving FederationHttp.streamEvents(). " + problem.why);
      return refused('url', attribute + ' cannot be dialled: ' + problem.why,
                     raw);
    }
    const target = new URL(raw);
    const secure = target.protocol === 'https:';
    const policy = this.tlsFor(target.origin);
    if (secure && !policy.ok) {
      log.debug("Leaving FederationHttp.streamEvents(). " + policy.why);
      return refused('ca-file', policy.why, raw);
    }
    const idleMs = Number(opts.idleMs) > 0 ? Number(opts.idleMs)
                                           : this.timeoutMs();
    const maxBytes = Number(opts.maxBytes) > 0 ? Number(opts.maxBytes)
                                               : 64 * 1024 * 1024;
    const maxEvents = Number(opts.maxEvents) > 0 ? Number(opts.maxEvents)
                                                 : 1000000;
    const cap = this.maxBodyBytes();
    const onEvent = typeof opts.onEvent === 'function' ? opts.onEvent
                                                       : function () {};
    const body = new URLSearchParams(form).toString();
    const transport = secure ? this.deps.https : this.deps.http;
    log.debug("Leaving FederationHttp.streamEvents(). Vetting the host.");
    return this.vetHost(target.hostname).then(function (vetted) {
      if (!vetted.ok) {
        return { ok: false, status: 0, kind: vetted.kind || 'internal',
                 why: vetted.why || '', url: raw, events: 0,
                 lastEventId: '', ended: false };
      }
      return new Promise<any>(function (resolve) {
        let settled = false;
        let events = 0;
        let lastEventId = String(opts.lastEventId || '');
        const done = function (result: any) {
          log.debug("Entering done().");
          if (!settled) {
            settled = true;
            resolve(Object.assign({ url: raw, why: '', kind: '',
                                    events: events,
                                    lastEventId: lastEventId,
                                    ended: false }, result));
          }
          log.debug("Leaving done().");
        };
        const headers: any = {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Content-Length': Buffer.byteLength(body),
          'Accept': 'text/event-stream',
          'Cache-Control': 'no-cache',
          'Connection': 'keep-alive',
          'User-Agent': self.deps.userAgent
        };
        if (opts.lastEventId) {
          headers['Last-Event-ID'] = String(opts.lastEventId);
        }
        const requestOptions: any = {
          protocol: target.protocol, hostname: target.hostname,
          port: target.port || (secure ? 443 : 80),
          path: target.pathname + target.search, method: 'POST',
          headers: headers, rejectUnauthorized: secure
        };
        if (secure) {
          self.applyTls(requestOptions, policy);
        }
        if (vetted.address) {
          requestOptions.servername = target.hostname;
          requestOptions.lookup = self.pinnedLookup(vetted);
        }
        OutboundLimits.useAgent(requestOptions, secure);
        let request = null;
        try {
          request = transport.request(requestOptions, function (response) {
            const status = response.statusCode || 0;
            const contentType = String(response.headers['content-type'] ||
                                       '');
            if (status >= HttpStatus.MULTIPLE_CHOICES &&
                status < HttpStatus.BAD_REQUEST) {
              response.destroy();
              done({ ok: false, status: status, kind: 'redirect',
                     why: 'it answered ' + status + ' with a redirect, ' +
                          'which is not followed' });
              return;
            }
            const streaming = status === HttpStatus.OK &&
              /^text\/event-stream/i.test(contentType);
            if (!streaming) {
              // Read whole and capped: an error answer, or a JSON one.
              const kept: Buffer[] = [];
              let size = 0;
              response.on('data', function (chunk) {
                size += chunk.length;
                if (size <= cap) {
                  kept.push(chunk);
                } else {
                  response.destroy();
                }
              });
              const finish = function () {
                log.debug("Entering finish().");
                const ok = status >= HttpStatus.OK &&
                  status < HttpStatus.MULTIPLE_CHOICES;
                done({ ok: ok, status: status, kind: ok ? '' : 'status',
                       contentType: contentType,
                       body: Buffer.concat(kept).toString('utf8'),
                       why: ok ? '' : 'it answered ' + status });
                log.debug("Leaving finish().");
              };
              response.on('end', finish);
              response.on('close', finish);
              response.on('error', function (e) {
                log.debug("Caught in a callback in streamEvents(): " +
                          ((e && e.message) || e));
                finish();
              });
              return;
            }
            // THE EVENT STREAM, parsed as it arrives: lines split on CR, LF
            // or CRLF; `event`, `data` (joined by LF), `id`; a blank line
            // dispatches; a line starting ':' is a comment.
            let buffered = '';
            let bytes = 0;
            let eventName = '';
            let data: string[] = [];
            let eventId = '';
            const dispatch = function () {
              if (!data.length && !eventName) {
                return;
              }
              if (eventId) {
                lastEventId = eventId;
              }
              events++;
              try {
                onEvent({ id: eventId || lastEventId,
                          event: eventName || 'message',
                          data: data.join('\n') });
              } catch (e) {
                log.debug("Caught in dispatch(): " + ((e && e.message) || e));
              }
              eventName = '';
              data = [];
              eventId = '';
            };
            const line = function (text: string) {
              if (text === '') {
                dispatch();
                return;
              }
              if (text.charAt(0) === ':') {
                return;
              }
              const colon = text.indexOf(':');
              const field = colon < 0 ? text : text.slice(0, colon);
              let value = colon < 0 ? '' : text.slice(colon + 1);
              if (value.charAt(0) === ' ') {
                value = value.slice(1);
              }
              if (field === 'event') {
                eventName = value;
              } else if (field === 'data') {
                data.push(value);
              } else if (field === 'id' && value.indexOf('\u0000') < 0) {
                eventId = value;
              }
            };
            response.setEncoding('utf8');
            response.on('data', function (chunk: string) {
              bytes += Buffer.byteLength(chunk);
              if (bytes > maxBytes || events >= maxEvents) {
                response.destroy();
                done({ ok: false, status: status, kind: 'too-large',
                       why: 'the stream passed ' +
                            (bytes > maxBytes ? maxBytes + ' bytes'
                                              : maxEvents + ' events') });
                return;
              }
              buffered += chunk;
              const parts = buffered.split(/\r\n|\r|\n/);
              buffered = parts.pop() || '';
              parts.forEach(line);
            });
            response.on('end', function () {
              if (buffered) {
                line(buffered);
              }
              dispatch();
              done({ ok: true, status: status, ended: true,
                     contentType: contentType });
            });
            response.on('close', function () {
              done({ ok: false, status: status, kind: 'network',
                     why: 'the stream closed before it ended' });
            });
            response.on('error', function (e) {
              log.debug("Caught in a callback in streamEvents(): " +
                        ((e && e.message) || e));
              done({ ok: false, status: status, kind: 'network',
                     why: 'the stream failed: ' + ((e && e.message) || e) });
            });
          });
        } catch (e) {
          log.debug("Caught in FederationHttp.streamEvents(): " +
                    ((e && e.message) || e));
          done({ ok: false, status: 0, kind: 'build',
                 why: 'the request could not be built: ' + e.message });
          return;
        }
        request.setTimeout(idleMs, function () {
          request.destroy();
          done({ ok: false, status: 0, kind: 'timeout',
                 why: 'the stream was idle for ' + idleMs + 'ms' });
        });
        // A STREAM HAS NO OVERALL DEADLINE (#2220): a stream of a million
        // accounts is long, not slow, and it is bounded by its idle timeout
        // and by `maxBytes` and `maxEvents`. The connect timeout applies.
        OutboundLimits.guard(request, {
          deadlineMs: 0, secure: secure, where: target.origin,
          onTimeout: function (why) {
            done({ ok: false, status: 0, kind: 'timeout', why: 'it ' + why });
          }
        });
        request.on('error', function (e) {
          log.debug("Caught in a request callback in streamEvents(): " +
                    ((e && e.message) || e));
          done({ ok: false, status: 0, kind: 'network',
                 why: 'the request failed: ' +
                      (e.code ? e.code + ' — ' : '') + e.message });
        });
        request.write(body);
        request.end();
      });
    });
  }

  // -------------------------------------------------------------------------
  // A DOCUMENT A TRUSTED ISSUER PUBLISHED (2026-09-17, #38's follow-ups): a
  // Token Status List (draft-ietf-oauth-status-list) or a Bitstring Status
  // List credential, fetched by `oid4vc/vc_status.ts` for a credential a
  // presentation carried.
  //
  // THE THIRD ARGUMENT, AND IT IS NOT EITHER OF THE OTHER TWO. The URL comes
  // out of a CREDENTIAL, which a presenter handed over — the caller's kind of
  // URL, which the header says this module will not dial. What makes this one
  // different is where it sits inside that credential: under a signature that
  // has already VERIFIED against a certificate an ADMINISTRATOR put in
  // `oid4vp.trustedIssuerCertificates`. The presenter cannot choose it; the
  // issuer the administrator trusted did. `vc_status.ts` calls this only after
  // that verification, and never for a credential this realm signed (whose
  // list it reads from its own store). What is fetched is then verified
  // against that same certificate, so nothing that arrives is believed on
  // its own say-so (header point 5).
  //
  // Everything else here still applies: the kill switch, the transport
  // policy (`tlsFor()`, #171), the internal-address check in product
  // mode with the connection pinned, the body cap, the timeout — and NO
  // REDIRECT, which the draft's section 8.2 says a client SHOULD follow and
  // its section 11.4 says is where the risk is; a list that has moved is a
  // failure, and the verifier refuses the credential rather than follow it.
  // It sends nothing but `Accept`. It NEVER rejects: `{ ok, status, body,
  // contentType, kind, why, url }`.
  // -------------------------------------------------------------------------
  // A DISCOVERED ENDPOINT, WITH A BODY (#153): a foreign SSF transmitter's
  // stream management, status, subject, verification and poll endpoints are
  // named in the configuration document fetched from the issuer an
  // administrator registered — the same kind of URL as the document itself,
  // held to the same bounds, and so the same function with `method`,
  // `headers` (the transmitter's access token) and `body` (JSON, sent as
  // `contentType`). Every rule above still applies: the internal-address
  // refusal in product mode, the pinned connection, no redirect, the cap.
  /**
   * Fetches a document a trusted party published at an address the request did
   * not choose: a status list, a registered `jwks_uri`, a discovered endpoint,
   * and the like.
   *
   * Kill switch, transport policy, internal-address refusal in product mode
   * with the connection pinned, body cap, timeout, no redirect. Never rejects.
   *
   * @param raw - the URL
   * @param options - `accept`, `timeoutMs` (of inactivity), `deadlineMs` (the
   *   whole call, `federation.outboundDeadlineMs` when not given, #3516),
   *   `maxBytes`, for a request with
   *   a body `method`, `headers`, `body` and `contentType`, `exchange`
   *   (`writeInsideUnit()`), `publicOnly` (`vetHost()`, #3516), and for one
   *   of the three risk downloads only `ownDownload`, its URL setting
   *   (`vetHost()`, #2619)
   * @returns a promise of `{ ok, status, body, contentType, kind, why, url }`
   */
  fetchPublished(raw: string, options?: { accept?: string;
                                          timeoutMs?: number;
                                          deadlineMs?: number;
                                          maxBytes?: number;
                                          method?: string;
                                          headers?: Record<string, string>;
                                          body?: string;
                                          contentType?: string;
                                          exchange?: string;
                                          ownDownload?: string;
                                          publicOnly?: boolean }):
      Promise<{ ok: boolean; status: number; body: Buffer;
                contentType: string; kind: string; why: string;
                url: string }> {
    const { log } = this.deps;
    const self = this;
    const opts = options || {};
    log.debug("Entering FederationHttp.fetchPublished().");
    const empty = Buffer.alloc(0);
    const refused = function (kind: string, why: string): Promise<any> {
      log.debug("Entering refused(). " + kind);
      log.debug("Leaving refused().");
      return Promise.resolve({ ok: false, status: 0, body: empty,
                               contentType: '', kind: kind, why: why,
                               url: String(raw || '') });
    };
    const open = FederationHttp.writeInsideUnit(raw, opts);
    if (open) {
      log.debug("Leaving FederationHttp.fetchPublished(). Inside a unit.");
      return refused('in-unit', open);
    }
    if (!this.outboundAllowed()) {
      log.debug("Leaving FederationHttp.fetchPublished(). Outbound is off.");
      return refused('outbound-off', 'federation.outbound is off, so this ' +
                     'service makes no outbound request at all');
    }
    const problem = this.urlProblem(raw);
    if (problem) {
      log.debug("Leaving FederationHttp.fetchPublished(). " + problem);
      return refused('url', 'the URL cannot be dialled: ' + problem);
    }
    const target = new URL(String(raw));
    const secure = target.protocol === 'https:';
    if (!secure) {
      log.warn('outbound: fetching ' + target.origin + ' over plain http ' +
               'because federation.outboundAllowHttp is ON.');
    }
    const policy = this.tlsFor(target.origin);
    if (secure && !policy.ok) {
      log.debug("Leaving FederationHttp.fetchPublished(). " + policy.why);
      return refused('ca-file', policy.why);
    }
    const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs)
                                                 : this.timeoutMs();
    // A CALLER'S OWN CAP (#105): the FIDO MDS3 BLOB is megabytes, and
    // `federation.maxResponseBytes` is sized for a token response. The
    // caller's is a setting of its own, never unbounded.
    const cap = Number(opts.maxBytes) > 0 ? Number(opts.maxBytes)
                                          : this.maxBodyBytes();
    const transport = secure ? this.deps.https : this.deps.http;
    log.debug("Leaving FederationHttp.fetchPublished(). Vetting the host.");
    return this.vetHost(target.hostname,
      opts.ownDownload || opts.publicOnly
        ? { ownDownload: opts.ownDownload, publicOnly: opts.publicOnly }
        : undefined)
      .then(function (vetted) {
      if (!vetted.ok) {
        return { ok: false, status: 0, body: empty, contentType: '',
                 kind: vetted.kind || 'internal', why: vetted.why || '',
                 url: String(raw) };
      }
      return new Promise<any>(function (resolve) {
        let settled = false;
        const done = function (result) {
          log.debug("Entering done().");
          if (!settled) {
            settled = true;
            resolve(Object.assign({ body: empty, contentType: '', why: '',
                                    kind: '', url: String(raw) }, result));
          }
          log.debug("Leaving done().");
        };
        const requestOptions: any = {
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port || (secure ? 443 : 80),
          path: target.pathname + target.search,
          method: String(opts.method || 'GET').toUpperCase(),
          headers: Object.assign({}, opts.headers || {}, {
            'Accept': String(opts.accept || '*/*'),
            'User-Agent': self.deps.userAgent
          }),
          rejectUnauthorized: secure
        };
        if (opts.body !== undefined) {
          requestOptions.headers['Content-Type'] =
            String(opts.contentType || 'application/json');
          requestOptions.headers['Content-Length'] =
            Buffer.byteLength(String(opts.body));
        }
        if (secure) {
          self.applyTls(requestOptions, policy);
        }
        if (vetted.address) {
          requestOptions.servername = target.hostname;
          requestOptions.lookup = self.pinnedLookup(vetted);
        }
        OutboundLimits.useAgent(requestOptions, secure);
        let request = null;
        try {
          request = transport.request(requestOptions, function (response) {
            const status = response.statusCode || 0;
            const contentType = String(response.headers['content-type'] ||
                                       '');
            if (status >= HttpStatus.MULTIPLE_CHOICES &&
                status < HttpStatus.BAD_REQUEST) {
              response.destroy();
              done({ ok: false, status: status, kind: 'redirect',
                     why: 'it answered ' + status + ' redirecting to "' +
                          (response.headers.location || '(no Location)') +
                          '", and a redirect is not followed' });
              return;
            }
            const chunks: Buffer[] = [];
            let bytes = 0;
            response.on('data', function (chunk) {
              bytes += chunk.length;
              if (bytes > cap) {
                response.destroy();
                done({ ok: false, status: status, kind: 'too-large',
                       why: 'it answered with more than ' + cap +
                            ' bytes (federation.maxResponseBytes)' });
                return;
              }
              chunks.push(chunk);
            });
            response.on('end', function () {
              const ok = status >= HttpStatus.OK &&
                status < HttpStatus.MULTIPLE_CHOICES;
              done({ ok: ok, status: status, body: Buffer.concat(chunks),
                     contentType: contentType, headers: response.headers,
                     kind: ok ? '' : 'status',
                     why: ok ? '' : 'it answered ' + status });
            });
            response.on('error', function (e) {
              log.debug("Caught in a callback in fetchPublished(): " +
                        ((e && e.message) || e));
              done({ ok: false, status: status, kind: 'network',
                     why: 'the response failed: ' + e.message });
            });
          });
        } catch (e) {
          log.debug("Caught in FederationHttp.fetchPublished(): " +
                    ((e && e.message) || e));
          done({ ok: false, status: 0, kind: 'build',
                 why: 'the request could not be built: ' + e.message });
          return;
        }
        request.setTimeout(timeoutMs, function () {
          request.destroy();
          done({ ok: false, status: 0, kind: 'timeout',
                 why: 'it did not answer within ' + timeoutMs + 'ms' });
        });
        OutboundLimits.guard(request, {
          deadlineMs: Number(opts.deadlineMs) > 0 ? Number(opts.deadlineMs)
                                                  : undefined,
          timeoutMs: timeoutMs, secure: secure, where: target.origin,
          onTimeout: function (why) {
            done({ ok: false, status: 0, kind: 'timeout', why: 'it ' + why });
          }
        });
        request.on('error', function (e) {
          log.debug("Caught in a request callback in fetchPublished(): " +
                    ((e && e.message) || e));
          done({ ok: false, status: 0, kind: 'network',
                 why: 'the request failed: ' +
                      (e.code ? e.code + ' — ' : '') + e.message });
        });
        if (opts.body !== undefined) {
          request.write(String(opts.body));
        }
        request.end();
      });
    });
  }

  // -------------------------------------------------------------------------
  // ONE RESPONSE, READ WITHIN THE RULES EVERY REQUESTER HERE SHARES: no
  // redirect followed, the body capped at `cap`, the request timed out. The
  // two SPIFFE requesters below use it; the older three keep their own
  // readers, which grew their own messages. It NEVER rejects.
  // -------------------------------------------------------------------------
  private exchange(transport: any, requestOptions: any, body: Buffer | null,
                   cap: number, timeoutMs: number, raw: string):
      Promise<{ ok: boolean; status: number; body: Buffer; headers: any;
                kind: string; why: string; url: string }> {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.exchange().");
    const empty = Buffer.alloc(0);
    log.debug("Leaving FederationHttp.exchange().");
    return new Promise<any>(function (resolve) {
      let settled = false;
      const done = function (result) {
        log.debug("Entering done().");
        if (!settled) {
          settled = true;
          resolve(Object.assign({ body: empty, headers: {}, why: '',
                                  kind: '', url: raw }, result));
        }
        log.debug("Leaving done().");
      };
      // The shared agent (#2220), except over a local Unix socket, which
      // is not a network destination and is not pooled.
      const secure = requestOptions.protocol === 'https:';
      if (!requestOptions.socketPath && !requestOptions.agent) {
        OutboundLimits.useAgent(requestOptions, secure);
      }
      let request = null;
      try {
        request = transport.request(requestOptions, function (response) {
          const status = response.statusCode || 0;
          if (status >= HttpStatus.MULTIPLE_CHOICES &&
              status < HttpStatus.BAD_REQUEST) {
            response.destroy();
            done({ ok: false, status: status, kind: 'redirect',
                   headers: response.headers,
                   why: 'it answered ' + status + ' redirecting to "' +
                        (response.headers.location || '(no Location)') +
                        '", and a redirect is not followed' });
            return;
          }
          const chunks: Buffer[] = [];
          let bytes = 0;
          response.on('data', function (chunk) {
            bytes += chunk.length;
            if (bytes > cap) {
              response.destroy();
              done({ ok: false, status: status, kind: 'too-large',
                     headers: response.headers,
                     why: 'it answered with more than ' + cap + ' bytes' });
              return;
            }
            chunks.push(chunk);
          });
          response.on('end', function () {
            const ok = status >= HttpStatus.OK &&
              status < HttpStatus.MULTIPLE_CHOICES;
            done({ ok: ok, status: status, body: Buffer.concat(chunks),
                   headers: response.headers, kind: ok ? '' : 'status',
                   why: ok ? '' : 'it answered ' + status });
          });
          response.on('error', function (e) {
            log.debug("Caught in a callback in exchange(): " +
                      ((e && e.message) || e));
            done({ ok: false, status: status, kind: 'network',
                   why: 'the response failed: ' + e.message });
          });
        });
      } catch (e) {
        log.debug("Caught in FederationHttp.exchange(): " +
                  ((e && e.message) || e));
        done({ ok: false, status: 0, kind: 'build',
               why: 'the request could not be built: ' + e.message });
        return;
      }
      request.setTimeout(timeoutMs, function () {
        request.destroy();
        done({ ok: false, status: 0, kind: 'timeout',
               why: 'it did not answer within ' + timeoutMs + 'ms' });
      });
      OutboundLimits.guard(request, {
        timeoutMs: timeoutMs, secure: secure,
        where: String(requestOptions.hostname || requestOptions.socketPath ||
                      ''),
        onTimeout: function (why) {
          done({ ok: false, status: 0, kind: 'timeout', why: 'it ' + why });
        }
      });
      request.on('error', function (e) {
        log.debug("Caught in a request callback in exchange(): " +
                  ((e && e.message) || e));
        done({ ok: false, status: 0, kind: 'network',
               why: 'the request failed: ' +
                    (e.code ? e.code + ' — ' : '') + e.message });
      });
      if (body && body.length) {
        request.write(body);
      }
      request.end();
    });
  }

  // -------------------------------------------------------------------------
  // A SOURCE A SPIFFE NODE ATTESTOR WAS CONFIGURED TO ASK (#40, 2026-09-21):
  // a Kubernetes API server (TokenReview, a pod, a node), Google's
  // identity-token certificates, Microsoft's tenant discovery and the
  // intermediate its attested documents name.
  //
  // THE ADMINISTRATOR'S KIND OF URL, AND THE FOURTH ARGUMENT HERE. Every URL
  // that reaches this function was written into a `spiffe.*` setting by
  // somebody who administers the realm — a cluster's API server — or is a
  // constant SPIRE itself dials, which an administrator may point elsewhere
  // (for an air-gapped mirror, or a test); the agent attesting names none of
  // them. That is `fetchJson()`'s argument, not `fetchPublished()`'s, and so
  // this function does what `fetchJson()` does about PRIVATE addresses:
  // nothing. A Kubernetes API server lives on an internal address as a rule,
  // and refusing internal addresses here would refuse the one place it
  // lives. Since #2481 (rcbj: every outbound call checks the list) both are
  // held to `security.outboundAllowedHosts`, refuse a cloud metadata
  // address in product, and pin the connection (`vetHost()`); since #2587
  // the list also names the internal addresses, `private` by default.
  //
  // Everything else holds: the kill switch, the transport policy
  // (`tlsFor()`, #171), no redirect, the body cap, the
  // timeout. `options.ca` is a PEM bundle to verify the server against
  // INSTEAD of node's default roots — a cluster's own CA — and the TLS check
  // is never turned off by it.
  //
  // `options.signedArtifact` admits plain http for ONE kind of fetch: a
  // document whose own signature the caller verifies before believing a byte
  // of it — the intermediate certificate an Azure attested document's
  // signing certificate names in its CA Issuers URL, which Microsoft serves
  // over http, as AIA URLs are. Nothing secret travels on such a request and
  // nothing unverified comes back from it, which is the whole of what https
  // would have added.
  //
  // FOUR MORE OPTIONS, FOR THE KUBELET (#40 phase four), each SPIRE's k8s
  // workload attestor's: `cert` and `key` (PEM) authenticate this client with
  // a certificate; `chainOnly` verifies the server's chain against `ca` and
  // not its NAME — SPIRE's check when no node name is configured, because a
  // kubelet's certificate names the node and not 127.0.0.1; `skipVerify` is
  // `skip_kubelet_verification`, an administrator's explicit choice, logged on
  // every request and honoured in DEVELOPMENT MODE ONLY (#171); and `loopbackPlainHttp` admits http to 127.0.0.1 or ::1
  // ONLY, which is the kubelet's read-only port. It NEVER rejects.
  // -------------------------------------------------------------------------
  /**
   * Makes a request to a URL an administrator configured, such as a SPIFFE node
   * attestor's source; internal addresses are not refused, since a Kubernetes
   * API server lives on one.
   *
   * Kill switch, transport policy, no redirect, body cap and timeout still
   * apply. Never rejects.
   *
   * @param raw - the URL
   * @param options - `method`, `headers`, `body`, `ca` (a PEM bundle to verify
   *   against instead of the default roots), `timeoutMs`, `signedArtifact`
   *   (plain http for a document whose own signature the caller verifies),
   *   `cert` and `key` (a client certificate), `chainOnly`, `skipVerify`
   *   (development only), `loopbackPlainHttp` and `exchange`
   *   (`writeInsideUnit()`)
   * @returns a promise of `{ ok, status, body, headers, kind, why, url }`
   */
  requestConfigured(raw: string, options?: {
    method?: string; headers?: Record<string, string>; body?: Buffer | string;
    ca?: string; timeoutMs?: number; signedArtifact?: boolean;
    cert?: string; key?: string; chainOnly?: boolean; skipVerify?: boolean;
    loopbackPlainHttp?: boolean; exchange?: string }):
      Promise<{ ok: boolean; status: number; body: Buffer; headers: any;
                kind: string; why: string; url: string }> {
    const { log } = this.deps;
    const opts = options || {};
    log.debug("Entering FederationHttp.requestConfigured().");
    const empty = Buffer.alloc(0);
    const open = FederationHttp.writeInsideUnit(raw, opts);
    if (open) {
      log.debug("Leaving FederationHttp.requestConfigured(). Inside a unit.");
      return Promise.resolve({ ok: false, status: 0, body: empty,
        headers: {}, kind: 'in-unit', url: String(raw || ''), why: open });
    }
    if (!this.outboundAllowed()) {
      log.debug("Leaving FederationHttp.requestConfigured(). Outbound off.");
      return Promise.resolve({ ok: false, status: 0, body: empty,
        headers: {}, kind: 'outbound-off', url: String(raw || ''),
        why: 'federation.outbound is off, so this service makes no ' +
             'outbound request at all' });
    }
    const plainSigned = (!!opts.signedArtifact && !opts.body &&
      /^http:\/\//i.test(String(raw || ''))) ||
      (!!opts.loopbackPlainHttp &&
       /^http:\/\/(127\.0\.0\.1|\[::1\])(:\d+)?\//i.test(String(raw || '')));
    const problem = plainSigned ? '' : this.urlProblem(raw);
    if (problem) {
      log.debug("Leaving FederationHttp.requestConfigured(). " + problem);
      return Promise.resolve({ ok: false, status: 0, body: empty,
        headers: {}, kind: 'url', url: String(raw || ''),
        why: 'the URL cannot be dialled: ' + problem });
    }
    const target = new URL(String(raw));
    const secure = target.protocol === 'https:';
    if (!secure && !plainSigned) {
      log.warn('outbound: a SPIFFE node attestor is dialling ' +
               target.origin + ' over plain http because ' +
               'federation.outboundAllowHttp is ON.');
    }
    // THE ADMINISTRATOR'S OWN ANCHOR WINS: `opts.ca` (a cluster's CA, the
    // kubelet's) replaces node's store as it always did, and the federation
    // policy's CA file is asked only when there is none. Verification off is
    // the policy's to decide, in development only (#171).
    const policy = this.tlsFor(target.origin);
    if (secure && !opts.ca && !policy.ok) {
      log.debug("Leaving FederationHttp.requestConfigured(). " + policy.why);
      return Promise.resolve({ ok: false, status: 0, body: empty,
        headers: {}, kind: 'ca-file', url: String(raw || ''),
        why: policy.why });
    }
    const body = opts.body === undefined || opts.body === null ? null
      : Buffer.isBuffer(opts.body) ? opts.body
        : Buffer.from(String(opts.body), 'utf8');
    const headers = Object.assign({ 'Accept': 'application/json',
                                    'User-Agent': this.deps.userAgent },
                                  opts.headers || {});
    if (body) headers['Content-Length'] = String(body.length);
    const requestOptions: any = {
      protocol: target.protocol, hostname: target.hostname,
      port: target.port || (secure ? 443 : 80),
      path: target.pathname + target.search,
      method: String(opts.method || 'GET').toUpperCase(),
      headers: headers,
      rejectUnauthorized: secure
    };
    if (secure) {
      this.applyTls(requestOptions, policy);
    }
    if (secure && opts.ca) requestOptions.ca = String(opts.ca);
    if (secure && opts.cert && opts.key) {
      requestOptions.cert = String(opts.cert);
      requestOptions.key = String(opts.key);
    }
    if (secure && opts.chainOnly) {
      // The chain is still verified against `ca`, and held to the path rules
      // (#201); only the name is not.
      requestOptions.checkServerIdentity = OutboundTls.checkChainOnly;
    }
    // SPIRE's `skip_kubelet_verification` (#171): development only. The
    // attestor asks `common/outbound_tls.ts` before it sets `skipVerify`, and
    // says once when product mode ignores it; this is the same predicate
    // asked again where the option is applied, so no other caller can pass
    // it past the mode.
    const modeModule = this.deps.mode || mode;
    if (secure && opts.skipVerify &&
        modeModule.skipsOutboundTlsVerification()) {
      log.warn('outbound: ' + target.origin + ' is dialled WITHOUT ' +
               'verifying its certificate, because the configuration asks ' +
               'for that (a kubelet\'s skip_kubelet_verification).');
      requestOptions.rejectUnauthorized = false;
    }
    const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs)
                                                 : this.timeoutMs();
    log.debug("Leaving FederationHttp.requestConfigured(). Vetting.");
    // HELD TO `security.outboundAllowedHosts` (#2481): the list, the product
    // metadata refusal and the pin. A private address is diallable when the
    // list admits it (#2587), as the header above argues: a Kubernetes API
    // server and a kubelet live on one.
    return this.vetHost(target.hostname)
      .then((vetted: VettedHost) => {
        if (!vetted.ok) {
          return { ok: false, status: 0, body: empty, headers: {},
                   kind: vetted.kind || 'internal', url: String(raw || ''),
                   why: vetted.why || 'its host was refused' };
        }
        if (vetted.address) {
          requestOptions.lookup = this.pinnedLookup(vetted);
        }
        return this.exchange(secure ? this.deps.https : this.deps.http,
                             requestOptions, body, this.maxBodyBytes(),
                             timeoutMs, String(raw));
      });
  }

  // -------------------------------------------------------------------------
  // A LOCAL UNIX SOCKET AN ADMINISTRATOR NAMED (#40 phase four): the Docker
  // Engine API, which SPIRE's docker workload attestor asks about the
  // container a workload runs in. Not a network request at all — nothing
  // leaves the host — but it is a request this service makes, so it keeps the
  // rules the others do: the kill switch, no redirect, the cap, the timeout.
  // `socketPath` is a setting (`spiffe.dockerSocketPath`); `path` is built by
  // the caller from a container ID read out of the kernel's cgroup file.
  // It NEVER rejects.
  // -------------------------------------------------------------------------
  /**
   * Makes a request over a local Unix socket an administrator named, such as
   * the Docker Engine API, under the kill switch, body cap and timeout.
   *
   * Never rejects.
   *
   * @param socketPath - the socket's path
   * @param path - the request path
   * @param options - `method` and `timeoutMs`
   * @returns a promise of `{ ok, status, body, headers, kind, why, url }`
   */
  requestLocalSocket(socketPath: string, path: string, options?: {
    method?: string; timeoutMs?: number }):
      Promise<{ ok: boolean; status: number; body: Buffer; headers: any;
                kind: string; why: string; url: string }> {
    const { log } = this.deps;
    const opts = options || {};
    log.debug("Entering FederationHttp.requestLocalSocket(). " + socketPath +
              " " + path);
    const where = 'unix://' + socketPath + path;
    if (!this.outboundAllowed()) {
      log.debug("Leaving FederationHttp.requestLocalSocket(). Outbound off.");
      return Promise.resolve({ ok: false, status: 0, body: Buffer.alloc(0),
        headers: {}, kind: 'outbound-off', url: where,
        why: 'federation.outbound is off, so this service makes no ' +
             'outbound request at all' });
    }
    const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs)
                                                 : this.timeoutMs();
    log.debug("Leaving FederationHttp.requestLocalSocket().");
    return this.exchange(this.deps.http, {
      socketPath: socketPath, path: path,
      method: String(opts.method || 'GET').toUpperCase(),
      headers: { 'Accept': 'application/json', 'Host': 'docker',
                 'User-Agent': this.deps.userAgent }
    }, null, this.maxBodyBytes(), timeoutMs, where);
  }

  // -------------------------------------------------------------------------
  // SPIRE'S `http_challenge`: the one GET here to an address the CALLER
  // named (#40, 2026-09-21 — rcbj's decision, with these bounds).
  //
  // THE FIFTH ARGUMENT, AND THE ONLY ONE OF ITS KIND. An agent attesting with
  // `http_challenge` says "I am `hostname`, and I am serving on `port`", and
  // the proof is this server fetching
  // `http://<hostname>:<port>/.well-known/spiffe/nodeattestor/http_challenge/
  // <agent>/challenge` and finding the nonce it sent. The address is the
  // caller's — the header's first refusal — and what makes it acceptable is
  // what bounds it, in order:
  //
  //   1. the attestor has already matched `hostname` against the realm's
  //      `spiffe.httpChallengeAllowedDnsPatterns` BEFORE this is called — an
  //      empty list refuses every agent, which is stricter than SPIRE, whose
  //      empty list allows any name;
  //   2. the kill switch;
  //   3. `vetHost()`: a public IP or a domain name the list leaves out is
  //      refused (an empty list still dials a private address; `*` names
  //      host names and is the development default; product defaults the
  //      list to empty), then in product the connection is pinned, a cloud
  //      metadata address is refused, a listed public IP is pinned, and a
  //      private address is dialled only when
  //      `security.outboundAllowedHosts` admits it;
  //   4. no redirect, 64 bytes of body (SPIRE reads 64), a 10-second timeout
  //      (SPIRE's);
  //   5. nothing is sent but the request line and a User-Agent, and what
  //      comes back is compared with a nonce and discarded.
  //
  // It is plain HTTP, and `federation.outboundAllowHttp` is not asked:
  // SPIRE's plugin speaks http, nothing secret travels on the request, and
  // the proof is the nonce coming back from the address the name resolves
  // to — which is exactly as strong as this network's DNS, and no stronger.
  // It NEVER rejects.
  // -------------------------------------------------------------------------
  /**
   * Fetches a SPIRE `http_challenge` over plain http from the address an
   * attesting agent named, after the caller matched the host name against the
   * allowed patterns.
   *
   * Kill switch, then vetHost(): an unlisted public IP or domain name is
   * refused, then in product the connection is pinned, a cloud metadata
   * address is refused, and a private address is dialled only when
   * security.outboundAllowedHosts admits it. No redirect, 64 bytes of body and
   * a 10-second timeout. Never rejects.
   *
   * @param hostname - the host the agent named
   * @param port - the port it serves on
   * @param path - the challenge path
   * @returns a promise of `{ ok, status, body, headers, kind, why, url }`
   */
  fetchHttpChallenge(hostname: string, port: number, path: string):
      Promise<{ ok: boolean; status: number; body: Buffer; headers: any;
                kind: string; why: string; url: string }> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering FederationHttp.fetchHttpChallenge(). host=" +
              hostname + " port=" + port);
    const empty = Buffer.alloc(0);
    const where = 'http://' + (String(hostname).indexOf(':') >= 0
      ? '[' + hostname + ']' : hostname) + ':' + port + path;
    if (!this.outboundAllowed()) {
      log.debug("Leaving FederationHttp.fetchHttpChallenge(). Outbound off.");
      return Promise.resolve({ ok: false, status: 0, body: empty,
        headers: {}, kind: 'outbound-off', url: where,
        why: 'federation.outbound is off, so this service makes no ' +
             'outbound request at all' });
    }
    log.debug("Leaving FederationHttp.fetchHttpChallenge(). Vetting.");
    return this.vetHost(hostname).then(function (vetted) {
      if (!vetted.ok) {
        return { ok: false, status: 0, body: empty, headers: {},
                 kind: vetted.kind || 'internal', why: vetted.why || '',
                 url: where };
      }
      const requestOptions: any = {
        protocol: 'http:', hostname: hostname, port: port, path: path,
        method: 'GET',
        headers: { 'User-Agent': self.deps.userAgent, 'Accept': '*/*' }
      };
      if (vetted.address) {
        requestOptions.lookup = self.pinnedLookup(vetted);
      }
      return self.exchange(self.deps.http, requestOptions, null, 64, 10000,
                           where);
    });
  }

  // -------------------------------------------------------------------------
  // THE LOOKUP THAT PINS A REQUEST TO THE ADDRESS THAT WAS VETTED, and it
  // answers ASYNCHRONOUSLY (2026-09-24). Answered in the same tick, node
  // connected inside `transport.request()` itself, before the ClientRequest
  // had attached its socket listeners (they arrive on a nextTick queued
  // after the socket's own); an address that fails at once — ENETUNREACH on
  // an IPv6 route a container does not have — then emitted 'error' on a
  // TLSSocket nobody was listening to, and the PROCESS exited. The
  // request's own 'error' handler never saw it (`tests/admin_bootstrap.js`,
  // single-node, the Pwned Passwords screen resolving to an IPv6 address).
  // node's own dns.lookup is never synchronous; this now behaves like it.
  // -------------------------------------------------------------------------
  /**
   * Returns a `lookup` function for node's request options that answers the
   * vetted address, asynchronously, whatever name is asked.
   *
   * @param vetted - `vetHost()`'s answer
   * @returns the lookup function
   */
  pinnedLookup(vetted: any): (hostname: string, lookupOptions: any,
                               callback: Function) => void {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.pinnedLookup().");
    log.debug("Leaving FederationHttp.pinnedLookup().");
    const lookup: any = function (hostname: string, lookupOptions: any,
                                  callback: Function): void {
      log.debug("Entering lookup().");
      setImmediate(function () {
        if (lookupOptions && lookupOptions.all) {
          callback(null, [{ address: vetted.address,
                            family: vetted.family }]);
          return;
        }
        callback(null, vetted.address, vetted.family);
      });
      log.debug("Leaving lookup().");
    };
    // The address it answers, which the shared agent's pool key carries so
    // that a kept-alive socket serves only requests pinned where it was
    // (#2220, `common/outbound_limits.ts`).
    lookup.stsPinned = String(vetted.address);
    return lookup;
  }

  // -------------------------------------------------------------------------
  // THE REQUEST.
  //
  //   record     the federation relationship, as `federation.js` hands it back
  //   attribute  WHICH attribute holds the URL. One of DIALLABLE, checked.
  //   options    { method, form, bearer, basic, headers }
  //
  // Returns a promise of { ok, status, json, text, url, why } and NEVER
  // rejects. A rejected promise here would have to be caught at four call
  // sites in the middle of a browser redirect, and the fourth one added later
  // would not be — which is the same reasoning `audit.audit()` and the user
  // observer are written under. `ok` is false and `why` is a sentence.
  // -------------------------------------------------------------------------
  /**
   * Makes a federation relationship's back-channel request to the URL in one of
   * its `DIALLABLE` attributes and reads the answer as JSON.
   *
   * Another attribute is refused and logged under `STS-FED-0046`. Never
   * rejects.
   *
   * @param record - the federation relationship
   * @param attribute - the attribute holding the URL, one of `DIALLABLE`
   * @param options - `method`, `form`, `bearer`, `basic` and `headers`
   * @returns a promise of `{ ok, status, json, text, url, errorCode, why }`
   */
  fetchJson(record: any, attribute: string,
            options?: FetchOptions): Promise<FetchResult> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering FederationHttp.fetchJson().");
    const opts = options || {};
    const id = (record && record.fedId) || '?';
    log.debug("Entering FederationHttp.fetchJson(). id=" + id +
              ', attribute=' + attribute);

    if (DIALLABLE.indexOf(String(attribute)) === -1) {
      // A programming error rather than a configuration one, so it is loud.
      // See the header: this is the mechanism that keeps the SSRF position
      // honest, and it must never be possible to slip past it by passing a
      // string.
      log.error(errorCodes.tag('STS-FED-0046') + 'federation: something ' +
                'asked to dial ' +
                '"' + attribute + '" ' +
                'on ' + id +
                ', which is not one of the attributes this service ' +
                'will follow (' + DIALLABLE.join(', ') + '). Refused. This ' +
                'is a bug in the caller, not a misconfiguration — see the ' +
                'header of federation_http.js.');
      log.debug("Leaving FederationHttp.fetchJson(). Not a diallable " +
                'attribute.');
      log.debug("Leaving FederationHttp.fetchJson().");
      return Promise.resolve({ ok: false, status: 0, json: null, text: '',
                               url: '',
                               errorCode: 'STS-FED-0046',
                               why: 'this service will not follow a URL ' +
                                    'from "' + attribute + '"' });
    }
    if (!this.outboundAllowed()) {
      log.debug("Leaving FederationHttp.fetchJson(). Outbound is off.");
      log.debug("Leaving FederationHttp.fetchJson().");
      return Promise.resolve({ ok: false, status: 0, json: null, text: '',
                               url: '',
                               errorCode: 'STS-FED-0047',
                               why: 'federation.outbound is off, so this ' +
                                    'service makes no back-channel request ' +
                                    'at all. SAML, SAML 1.1 and ' +
                                    'WS-Federation need none; an OIDC ' +
                                    'partner can be used with ' +
                                    'fedResponseType=id_token and its ' +
                                    'keys in fedJwks' });
    }
    log.debug("Leaving FederationHttp.fetchJson(). Dialling.");
    return this.dial(record, attribute,
                     String((record && record[attribute]) || ''), opts);
  }

  // -------------------------------------------------------------------------
  // A PARTNER'S DISCOVERY DOCUMENT (#930), the fifth thing a relationship
  // may dial, and a separate argument in a separate function as the header
  // requires rather than a fifth name in DIALLABLE. Its address is not an
  // attribute: it is {fedPeer}/.well-known/openid-configuration (OpenID
  // Connect Discovery 1.0 section 4), DERIVED from the issuer an
  // administrator configured and from nothing a request carries — the same
  // provenance DIALLABLE stands on, one step removed. Only for a
  // relationship that asked for it (`fedDiscovery`), and under every rule
  // `fetchJson()` keeps: the kill switch, the transport policy, no
  // redirect, the cap, the timeout. What comes back is judged by the
  // caller: its issuer must be fedPeer exactly.
  // -------------------------------------------------------------------------
  /**
   * Fetches an OpenID Connect relationship's discovery document, from the
   * address its `fedPeer` names. Never rejects.
   *
   * @param record - the federation relationship, with `fedDiscovery` on
   * @returns a promise of `{ ok, status, json, text, url, errorCode, why }`
   */
  fetchDiscovery(record: any): Promise<FetchResult> {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.fetchDiscovery().");
    // The register's own `discovers()` is the caller's to ask (this module
    // does not require federation.js — see its header); the attribute is
    // read here as a second, cheaper guard.
    if (!record || record.fedProtocol !== 'oidc' ||
        !/^(true|yes|1|on)$/i.test(String(record.fedDiscovery || '').trim())) {
      log.debug("Leaving FederationHttp.fetchDiscovery(). Not asked for.");
      return Promise.resolve({ ok: false, status: 0, json: null, text: '',
                               url: '', errorCode: 'STS-FED-0046',
                               why: 'this relationship does not read its ' +
                                    'partner\'s discovery document ' +
                                    '(fedDiscovery is off)' });
    }
    if (!this.outboundAllowed()) {
      log.debug("Leaving FederationHttp.fetchDiscovery(). Outbound is off.");
      return Promise.resolve({ ok: false, status: 0, json: null, text: '',
                               url: '', errorCode: 'STS-FED-0047',
                               why: 'federation.outbound is off, so this ' +
                                    'service fetches no discovery document' });
    }
    const url = String(record.fedPeer || '').trim().replace(/\/+$/, '') +
      '/.well-known/openid-configuration';
    log.debug("Leaving FederationHttp.fetchDiscovery(). " + url);
    return this.dial(record, 'the discovery document of fedPeer', url,
                     { method: 'GET' });
  }

  // The request itself, for fetchJson() and fetchDiscovery(): `raw` is the
  // address their own rules allowed, and `attribute` names it in a message.
  private dial(record: any, attribute: string, raw: string,
               options?: FetchOptions): Promise<FetchResult> {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.dial().");
    const opts = options || {};
    const id = (record && record.fedId) || '?';
    const problem = this.urlVerdict(raw);
    if (problem.why) {
      log.debug("Leaving FederationHttp.dial(). " + problem.why);
      log.debug("Leaving FederationHttp.dial().");
      return Promise.resolve({ ok: false, status: 0, json: null, text: '',
                               url: raw,
                               errorCode: problem.errorCode || 'STS-FED-0048',
                               why: attribute + ' cannot be dialled: ' +
                                    problem.why });
    }

    const target = new URL(raw);
    const secure = target.protocol === 'https:';
    if (!secure) {
      // Every insecure request, not just the setting. See the header.
      log.warn('federation: dialling ' + target.origin + ' over plain http ' +
               'for ' + id +
               ' because federation.outboundAllowHttp is ON. A client ' +
               'secret and an authorization code travel on this request.');
    }
    const policy = this.tlsFor(target.origin);
    if (secure && !policy.ok) {
      log.debug("Leaving FederationHttp.dial(). " + policy.why);
      return Promise.resolve({ ok: false, status: 0, json: null, text: '',
                               url: raw, errorCode: policy.errorCode,
                               why: attribute + ' cannot be dialled: ' +
                                    policy.why });
    }
    const method = String(opts.method || 'GET').toUpperCase();
    const headers = Object.assign({ 'Accept': 'application/json',
                                    'User-Agent': this.deps.userAgent },
                                  opts.headers || {});
    let body = '';
    if (opts.form) {
      body = new URLSearchParams(opts.form).toString();
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      headers['Content-Length'] = Buffer.byteLength(body);
    }
    if (opts.bearer) {
      headers['Authorization'] = 'Bearer ' + opts.bearer;
    }
    if (opts.basic) {
      // RFC 6749 SECTION 2.3.1: the client id and the secret are EACH
      // application/x-www-form-urlencoded before they are joined and
      // base64-encoded, and the server decodes them so. Joined raw, a secret
      // holding `%`, `+`, `:` or a non-ASCII character reaches the partner
      // as some other secret; the conformance suite's dynamically
      // registered clients get such secrets on purpose (#930). An id and a
      // secret of unreserved characters are unchanged by it.
      headers['Authorization'] = 'Basic ' + Buffer.from(
        FederationHttp.formEncoded(String(opts.basic.user)) + ':' +
        FederationHttp.formEncoded(String(opts.basic.pass)))
        .toString('base64');
    }

    const cap = this.maxBodyBytes();
    const transport = secure ? this.deps.https : this.deps.http;
    log.debug("Leaving FederationHttp.dial(). Vetting the host.");
    // HELD TO `security.outboundAllowedHosts` (#2481, rcbj: every outbound
    // call checks the list). An administrator configured this address; a
    // private one is diallable when the list admits it (#2587), and the
    // product metadata refusal and the pin apply.
    return this.vetHost(target.hostname)
      .then((vetted: VettedHost): Promise<FetchResult> | FetchResult => {
        if (!vetted.ok) {
          return { ok: false, status: 0, json: null, text: '', url: raw,
                   errorCode: 'STS-FED-0255',
                   why: attribute + ' cannot be dialled: ' +
                        (vetted.why || 'its host was refused') };
        }
        return this.dialVetted(raw, target, secure, policy, method, headers,
                               body, opts, cap, transport, vetted);
      });
  }

  // The request `dial()` vetted, to the address `vetHost()` answered.
  private dialVetted(raw: string, target: URL, secure: boolean, policy: any,
                     method: string, headers: any, body: string,
                     opts: FetchOptions, cap: number, transport: any,
                     vetted: VettedHost): Promise<FetchResult> {
    const { log } = this.deps;
    log.debug("Entering FederationHttp.dialVetted().");
    log.debug("Leaving FederationHttp.dialVetted().");
    return new Promise<FetchResult>((resolve) => {
      const done = function (result) {
        log.debug("Entering done().");
        log.debug("Leaving FederationHttp.dial(). ok=" + result.ok +
                  ', status=' + result.status);
        resolve(Object.assign({ url: raw }, result));
        log.debug("Leaving done().");
      };
      let request = null;
      try {
        const requestOptions: any = {
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port || (secure ? 443 : 80),
          path: target.pathname + target.search,
          method: method,
          headers: headers,
          // The certificate check, and it is the ordinary one — this is the
          // one place in this service where a real TLS verification happens
          // against somebody else's certificate, and the mock's usual "verify
          // nothing" posture is exactly wrong for it: what is being protected
          // is the secret in the Authorization header. `policy` decides it:
          // only development mode with
          // `federation.outboundSkipTlsVerification` on turns it off, and
          // that is warned about on every request.
          rejectUnauthorized: secure
        };
        if (secure) {
          this.applyTls(requestOptions, policy);
          // RFC 8705 (#931): the relationship's client certificate, which
          // the partner may authenticate the client with and binds its
          // access tokens to. Never on plain http, where there is no
          // handshake to present it in.
          if (opts.clientCertificate && opts.clientCertificate.cert &&
              opts.clientCertificate.key) {
            requestOptions.cert = String(opts.clientCertificate.cert);
            requestOptions.key = String(opts.clientCertificate.key);
          }
        }
        if (vetted.address) {
          requestOptions.lookup = this.pinnedLookup(vetted);
        }
        OutboundLimits.useAgent(requestOptions, secure);
        request = transport.request(requestOptions, function (response) {
          const status = response.statusCode || 0;
          const location = response.headers.location;
          if (status >= HttpStatus.MULTIPLE_CHOICES &&
              status < HttpStatus.BAD_REQUEST && location) {
            // See the header, point 3. The socket is destroyed rather than
            // read: there is nothing here worth having.
            response.destroy();
            return done({ ok: false, status: status, json: null, text: '',
                          errorCode: 'STS-FED-0049',
                          why: 'it answered ' + status + ' redirecting to "' +
                               location +
                               '", and this service does not follow a ' +
                               'redirect on a back-channel request — the ' +
                               'credential in the Authorization header ' +
                               'would go wherever that pointed' });
          }
          let text = '';
          let bytes = 0;
          let overflowed = false;
          response.setEncoding('utf8');
          response.on('data', function (chunk) {
            if (overflowed) {
              return;
            }
            bytes += Buffer.byteLength(chunk);
            if (bytes > cap) {
              overflowed = true;
              response.destroy();
              return;
            }
            text += chunk;
          });
          response.on('end', function () {
            if (overflowed) {
              return done({ ok: false, status: status, json: null, text: '',
                            errorCode: 'STS-FED-0050',
                            why: 'it answered with more than ' + cap +
                                 ' bytes (federation.maxResponseBytes), ' +
                                 'which is not a token response, a ' +
                                 'UserInfo document or a JWKS' });
            }
            let json = null;
            try {
              json = JSON.parse(text);
            } catch (e) {
              log.debug("Caught in a callback in dial(): " +
                        ((e && e.message) || e));
              // Not JSON. Kept rather than failed here, because an OAuth
              // error is often served as HTML by a proxy in front of the
              // partner and the TEXT is the diagnosis — the caller decides
              // whether it needed JSON.
              json = null;
            }
            done({ ok: status >= HttpStatus.OK &&
                 status < HttpStatus.MULTIPLE_CHOICES, status: status,
                   json: json,
                   text: text,
                   headers: response.headers,
                   errorCode: status >= HttpStatus.OK &&
                     status < HttpStatus.MULTIPLE_CHOICES ? ''
                     : 'STS-FED-0051',
                   why: status >= HttpStatus.OK &&
                     status < HttpStatus.MULTIPLE_CHOICES ? ''
                     : 'it answered ' + status +
                       (json && json.error ? ' ' + json.error : '') });
          });
          response.on('error', function (e) {
            done({ ok: false, status: status, json: null, text: text,
                   errorCode: 'STS-FED-0052',
                   why: 'the response failed: ' + e.message });
          });
        });
      } catch (e) {
        log.debug("Caught in FederationHttp.dial(): " +
                  ((e && e.message) || e));
        // A malformed option rather than a network failure — new URL() has
        // already succeeded by here, so this is a bug in the caller and is
        // reported as a refusal rather than thrown into a redirect.
        return done({ ok: false, status: 0, json: null, text: '',
                      errorCode: 'STS-FED-0053',
                      why: 'the request could not be built: ' + e.message });
      }
      request.setTimeout(this.timeoutMs(), () => {
        request.destroy();
        done({ ok: false, status: 0, json: null, text: '',
               errorCode: 'STS-FED-0054',
               why: 'it did not answer within ' + this.timeoutMs() + 'ms ' +
                    '(federation.outboundTimeoutMs). A browser is waiting ' +
                    'on this request, which is why the wait is short' });
      });
      OutboundLimits.guard(request, {
        timeoutMs: this.timeoutMs(), secure: secure, where: target.origin,
        onTimeout: function (why) {
          done({ ok: false, status: 0, json: null, text: '',
                 errorCode: 'STS-FED-0054', why: 'it ' + why });
        }
      });
      request.on('error', function (e) {
        // The one that actually happens: DNS, connection refused, a
        // certificate nothing trusts. `e.code` is the useful half and is
        // named, because "self-signed certificate" and "connection refused"
        // send somebody to two completely different places.
        done({ ok: false, status: 0, json: null, text: '',
               errorCode: 'STS-FED-0055',
               why: 'the request failed: ' + (e.code ? e.code + ' — ' : '') +
                    e.message +
                    (e.code === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
                     e.code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
                     e.code === 'SELF_SIGNED_CERT_IN_CHAIN'
                       ? '. Name its CA in federation.outboundCaFile to dial a ' +
                         'partner whose certificate nothing here trusts'
                       : '') });
      });
      if (body) {
        request.write(body);
      }
      request.end();
    });
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when the module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<FederationHttp>(
  'federation/federation_http',
  () => new FederationHttp(FederationHttp.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

// AN ENTRY OF `security.outboundAllowedHosts` THAT READS AS NOTHING IS
// REFUSED WHEN IT IS WRITTEN (#2587, STS-FED-0257), at every door
// (`config.checkOverride()`). A value already stored is not re-judged
// (`checkStoredOverride()`), so a store holding one starts as it did, and
// the entry matches nothing.
config.addWriteRule(FederationHttp.writeRule);

/**
 * This service's outbound HTTP requests: a federation relationship's
 * back-channel, deliveries to registered addresses, and the bounded fetches
 * other families borrow, each held to one policy.
 *
 * @namespace
 */
export = {
  FederationHttp: FederationHttp,
  /**
   * Installs the instance the composition root built, which the facades below
   * forward to.
   *
   * @param instance - the instance to install
   */
  installInstance: (instance: FederationHttp): void => slot.install(instance),
  /**
   * Says whether the installed instance came from the root or the default.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  DIALLABLE: FederationHttp.DIALLABLE,
  SENDABLE: FederationHttp.SENDABLE,
  /**
   * Forwards to `FederationHttp.internalAddressProblem()`.
   */
  internalAddressProblem: slot.forward('internalAddressProblem'),
  /**
   * Forwards to `FederationHttp.outboundListPermits()`.
   */
  outboundListPermits: slot.forward('outboundListPermits'),
  /**
   * Forwards to `FederationHttp.admitsAddress()`.
   */
  admitsAddress: slot.forward('admitsAddress'),
  /**
   * The groups `security.outboundAllowedHosts` names internal ranges by.
   */
  ADDRESS_GROUPS: GROUPS,
  /**
   * Forwards to `FederationHttp.vetHost()`.
   */
  vetHost: slot.forward('vetHost'),
  /**
   * Forwards to `FederationHttp.vetExemptHost()`.
   */
  vetExemptHost: slot.forward('vetExemptHost'),
  /**
   * Forwards to `FederationHttp.pinnedLookup()`.
   */
  pinnedLookup: slot.forward('pinnedLookup'),
  /**
   * Forwards to `FederationHttp.deliverForm()`.
   */
  deliverForm: slot.forward('deliverForm'),
  /**
   * Forwards to `FederationHttp.deliverJson()`.
   */
  deliverJson: slot.forward('deliverJson'),
  /**
   * Forwards to `FederationHttp.streamEvents()`.
   */
  streamEvents: slot.forward('streamEvents'),
  /**
   * Forwards to `FederationHttp.fetchPublished()`.
   */
  fetchPublished: slot.forward('fetchPublished'),
  /**
   * Forwards to `FederationHttp.requestConfigured()`.
   */
  requestConfigured: slot.forward('requestConfigured'),
  /**
   * Forwards to `FederationHttp.fetchHttpChallenge()`.
   */
  fetchHttpChallenge: slot.forward('fetchHttpChallenge'),
  /**
   * Forwards to `FederationHttp.requestLocalSocket()`.
   */
  requestLocalSocket: slot.forward('requestLocalSocket'),
  /**
   * Forwards to `FederationHttp.maxBodyBytes()`.
   */
  maxBodyBytes: slot.forward('maxBodyBytes'),
  /**
   * Forwards to `FederationHttp.urlProblem()`.
   */
  urlProblem: slot.forward('urlProblem'),
  /**
   * Forwards to `FederationHttp.fetchJson()`.
   */
  fetchJson: slot.forward('fetchJson'),
  /**
   * Forwards to `FederationHttp.fetchDiscovery()`.
   */
  fetchDiscovery: slot.forward('fetchDiscovery'),
  /**
   * Forwards to `FederationHttp.outboundAllowed()`.
   */
  outboundAllowed: slot.forward('outboundAllowed'),
  /**
   * Forwards to `FederationHttp.urlVerdict()`.
   */
  urlVerdict: slot.forward('urlVerdict'),
  /**
   * Forwards to `FederationHttp.tlsFor()`.
   */
  tlsFor: slot.forward('tlsFor'),
  /**
   * Forwards to `FederationHttp.transportSettings()`.
   */
  transportSettings: slot.forward('transportSettings'),
  OUTBOUND_TRANSPORT: OUTBOUND_TRANSPORT
};
