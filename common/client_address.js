// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: common/client_address.js
//
// ===========================================================================
// WHO A REQUEST CAME FROM, AND WHICH HOPS MAY SAY SO (2026-09-14, #46 section
// 8).
//
// Three readers ask this service where a request came from — the rate
// limiter's address bucket, the request pool telling a worker, and
// `baseUrlOf()` deciding whether `X-Forwarded-Proto` and `X-Forwarded-Host`
// are believed — and until this file each had one switch, `global.trustProxy`,
// with two failures on either side of it:
//
//   * **ON, IT BELIEVED ANYBODY.** A forwarded header is an ordinary header a
//     client can set, so with the setting on, a caller who reached a node
//     DIRECTLY — past the load balancer, on the container network — chose its
//     own rate-limit address per request (a fresh bucket per guess) and chose
//     what this service believed its own issuer was. And the limiter read the
//     LEFT-MOST `X-Forwarded-For` entry, which is the one a client writes
//     itself: every proxy APPENDS, so the only entries worth anything are the
//     ones on the right that a proxy you run put there.
//   * **DISPATCHED, IT LOST THE CLIENT ENTIRELY.** A request worker is reached
//     over a unix socket, whose `remoteAddress` is `undefined`, and the limiter
//     read the socket whenever the setting was off — so in the request-worker
//     pool EVERY caller shared the one address bucket `unknown`, which the
//     comment in `request_pool.js` believed it had prevented by writing
//     `X-Forwarded-For` (measured 2026-09-14: `remoteAddress` on a unix-socket
//     request is `undefined`). With the setting on, the worker read the header
//     the front process wrote from `req.ip`, which behind a load balancer is
//     the balancer — one bucket again.
//
// `global.trustedProxies` is the boundary. EMPTY — the default — keeps the old
// rule exactly (the setting alone decides, believed from anybody), so nothing
// that runs today changes. SET to the CIDRs a deployment's proxies live in,
// the forwarded headers are believed only when the connection's own peer is
// one of them, and the client is the RIGHT-MOST `X-Forwarded-For` entry that is
// not one of them. A request worker believes what the front process wrote,
// always: the unix socket it listens on is reachable by nothing else
// (`request_worker.ts` argues that), and the front process writes ONE address,
// the one it resolved here.
//
// **WHAT THIS IS NOT.** It does not read a client certificate from a header
// and never will (`global.trustProxy`'s own description): mutual TLS behind a
// load balancer needs L4 passthrough, `common/CLAUDE.md` says how. And it does
// not speak the PROXY protocol — `common/proxy_protocol.ts` does, below this
// file: it puts the header's client address on the SOCKET, so the peer this
// file reads is already the client's and the balancer is never a hop here.
//
// A LEAF (rule 3): it registers no route and requires only `net`, bunyan and
// `config`, so `helpers.js`, `websecurity.js`, `proxy_protocol.js` and
// `request_pool.js` — which loads before the protocol stack — can all require
// it.
// ===========================================================================

const net = require('net');
const bunyan = require('bunyan');
const config = require('./config');
const cacheRegistry = require('./cache_registry');
const crypto = require('./crypto');

const log = bunyan.createLogger({ name: 'sts-client-address' });
config.registerLogger(log);

const IS_REQUEST_WORKER = !!process.env.STS_REQUEST_WORKER;

// The parsed ranges, rebuilt only when the setting's text changes — it is
// runtime, and a BlockList per request would be a parse per request.
let cachedText = null;
let edgeCached = null;
let edgeCachedText = null;
let cached = null;

// Described to `/admin/caches` (rule 3ap, 2026-09-18). It was one of the four
// single-value memos that page listed as held and not reported; a memo is a
// cache of one row, and the page now says so rather than naming it in a
// table of exceptions. A hit is a request that found the parsed ranges
// current; a miss re-parsed the setting.
const rangesCount = cacheRegistry.register({
  name: 'global.trusted-proxies',
  title: 'Trusted proxy ranges',
  description: 'global.trustedProxies, parsed into a BlockList, so a ' +
    'request does not re-parse the setting to decide whose forwarded ' +
    'address to believe.',
  owner: 'common/client_address.js',
  scope: 'process',
  settings: ['global.trustedProxies'],
  maxEntries: function () {
    return 1;
  },
  bound: 'Structural: one parsed copy of the setting.',
  lifetime: function () {
    return 'Until the text of global.trustedProxies changes.';
  },
  entries: function () {
    if (!cached) {
      return [];
    }
    return [{ key: cached.count + ' range(s) of ' + cached.configured +
                ' configured',
              validUntil: null,
              valid: cachedText === rangesText().join(','),
              basis: 'setting text' }];
  }
});

// The same thing for the CDN's edges (below).
const edgeRangesCount = cacheRegistry.register({
  name: 'global.edge-proxies',
  title: 'CDN edge ranges',
  description: 'global.edgeProxies, parsed into a BlockList, so a request ' +
    'does not re-parse the setting to decide whether it came from a CDN ' +
    'edge that must carry this deployment\'s secret.',
  owner: 'common/client_address.js',
  scope: 'process',
  settings: ['global.edgeProxies'],
  maxEntries: function () {
    return 1;
  },
  bound: 'Structural: one parsed copy of the setting.',
  lifetime: function () {
    return 'Until the text of global.edgeProxies changes.';
  },
  entries: function () {
    if (!edgeCached) {
      return [];
    }
    return [{ key: edgeCached.count + ' range(s) of ' + edgeCached.configured +
                ' configured',
              validUntil: null,
              valid: edgeCachedText === edgeRangesText().join(','),
              basis: 'setting text' }];
  }
});

// `::ffff:10.0.0.1` is an IPv4 client on a dual-stack socket, and a range
// written `10.0.0.0/8` must match it.
/**
 * Normalises an address, turning an IPv4-mapped IPv6 address
 * (`::ffff:10.0.0.1`) into its IPv4 form.
 *
 * @param address - the address
 * @returns the address, trimmed
 */
function normalise(address) {
  log.debug("Entering normalise().");
  const text = String(address || '').trim();
  log.debug("Leaving normalise().");
  return /^::ffff:\d+\.\d+\.\d+\.\d+$/i.test(text) ? text.slice(7) : text;
}

function familyOf(address) {
  log.debug("Entering familyOf().");
  const kind = net.isIP(address);
  log.debug("Leaving familyOf().");
  return kind === 4 ? 'ipv4' : (kind === 6 ? 'ipv6' : '');
}

function rangesText() {
  log.debug("Entering rangesText().");
  const raw = config.value('global.trustedProxies');
  log.debug("Leaving rangesText().");
  return (Array.isArray(raw) ? raw : String(raw || '').split(','))
    .map(function (one) { return String(one).trim(); })
    .filter(Boolean);
}

// `{ list: BlockList, count }` for the configured ranges. A value that is not
// an address or a CIDR is IGNORED AND LOGGED, never widened: a typo must not
// turn into "trust everybody".
function ranges() {
  log.debug("Entering ranges().");
  const entries = rangesText();
  const text = entries.join(',');
  if (text === cachedText && cached) {
    rangesCount.hit();
    log.debug("Leaving ranges(). Cached.");
    return cached;
  }
  rangesCount.miss();
  cachedText = text;
  cached = parseRanges(entries, 'global.trustedProxies');
  log.debug("Leaving ranges(). " + cached.count + " range(s).");
  return cached;
}

function parseRanges(entries, setting) {
  log.debug("Entering parseRanges().");
  const list = new net.BlockList();
  let count = 0;
  entries.forEach(function (entry) {
    const slash = entry.indexOf('/');
    const address = normalise(slash >= 0 ? entry.slice(0, slash) : entry);
    const family = familyOf(address);
    const bits = slash >= 0 ? Number(entry.slice(slash + 1))
      : (family === 'ipv4' ? 32 : 128);
    const max = family === 'ipv4' ? 32 : 128;
    if (!family || !Number.isInteger(bits) || bits < 0 || bits > max) {
      log.warn('client_address: "' + entry + '" in ' + setting + ' is ' +
               'not an address or a CIDR range and is ignored.');
      return;
    }
    try {
      list.addSubnet(address, bits, family);
      count += 1;
    } catch (e) {
      log.debug("Caught in parseRanges(): " + ((e && e.message) || e));
      log.warn('client_address: "' + entry + '" in ' + setting +
               ' could not be read (' + e.message + ') and is ignored.');
    }
  });
  log.debug("Leaving parseRanges(). " + count + " range(s).");
  return { list: list, count: count, configured: entries.length };
}

function inRanges(address, theRanges) {
  log.debug("Entering inRanges().");
  const clean = normalise(address);
  const family = familyOf(clean);
  if (!family) {
    log.debug("Leaving inRanges(). Not an address.");
    return false;
  }
  log.debug("Leaving inRanges().");
  return theRanges.list.check(clean, family);
}

function peerOf(req) {
  log.debug("Entering peerOf().");
  const socket = (req && (req.socket || req.connection)) || {};
  log.debug("Leaving peerOf().");
  return normalise(socket.remoteAddress);
}

/**
 * Whether the post-PROXY-rewrite peer is in `global.edgeProxies` (#1342).
 * False on a request worker: the front already decided, and the worker
 * trusts the certificate the front snapshotted. Does not remove the edge
 * secret. Not true of every `global.trustedProxies` address.
 *
 * @param req - the request
 * @returns true when the peer is an edge
 */
function peerInEdgeProxies(req) {
  log.debug("Entering peerInEdgeProxies().");
  if (fromFrontProcess(req)) {
    log.debug("Leaving peerInEdgeProxies(). From the front.");
    return false;
  }
  const theRanges = edgeRanges();
  if (!theRanges.configured) {
    log.debug("Leaving peerInEdgeProxies(). None configured.");
    return false;
  }
  const inside = inRanges(peerOf(req), theRanges);
  log.debug("Leaving peerInEdgeProxies(). " + inside);
  return inside;
}

function forwardedFor(req) {
  log.debug("Entering forwardedFor().");
  const raw = String(((req && req.headers) || {})['x-forwarded-for'] || '');
  log.debug("Leaving forwardedFor().");
  return raw.split(',').map(function (one) {
    return normalise(one);
  }).filter(Boolean);
}

// A request that reached a request worker from its own front process: the
// worker's listener is a unix socket, which has no peer address. Nothing else
// can reach that socket.
function fromFrontProcess(req) {
  log.debug("Entering fromFrontProcess().");
  log.debug("Leaving fromFrontProcess().");
  return IS_REQUEST_WORKER && !peerOf(req);
}

// Is the connection's own peer one of the proxies this deployment runs?
// Always true when no range is configured — the pre-2026-09-14 rule, in which
// `global.trustProxy` alone decided.
/**
 * Says whether the connection's own peer is one of the proxies in
 * `global.trustedProxies`.
 *
 * Always true when no range is configured, the rule in which
 * `global.trustProxy` alone decides.
 *
 * @param req - the request
 * @returns true when the peer is trusted
 */
function peerIsTrustedProxy(req) {
  log.debug("Entering peerIsTrustedProxy().");
  const theRanges = ranges();
  if (!theRanges.configured) {
    // Believing any caller lets anybody name their own address, so product
    // needs the list (ASVS 5.0.0 15.3.4).
    log.debug("Leaving peerIsTrustedProxy(). No ranges.");
    return !require('./mode').requiresTrustedProxyRanges();
  }
  log.debug("Leaving peerIsTrustedProxy().");
  return inRanges(peerOf(req), theRanges);
}

// ---------------------------------------------------------------------------
// THE SAME RANGES, ASKED ONE LAYER DOWN (2026-09-14):
// `common/proxy_protocol.ts` believes a PROXY protocol header from these
// addresses and from nobody else.
// Unlike `peerIsTrustedProxy()`, an empty list trusts NOBODY here — the old
// rule that list keeps for forwarded headers would let any caller name any
// address, which is why that file refuses to start with none.
// ---------------------------------------------------------------------------
/**
 * Returns how many trusted proxy ranges are configured and how many of them
 * parsed.
 *
 * @returns `count` (parsed) and `configured`
 */
function trustedProxyRanges() {
  log.debug("Entering trustedProxyRanges().");
  const theRanges = ranges();
  log.debug("Leaving trustedProxyRanges().");
  return { count: theRanges.count, configured: theRanges.configured };
}

/**
 * Says whether an address is in the trusted proxy ranges; asked by
 * `proxy_protocol.ts`.
 *
 * Unlike `peerIsTrustedProxy()`, an empty list trusts nobody.
 *
 * @param address - the address
 * @returns true when it is in a configured range
 */
function isTrustedProxy(address) {
  log.debug("Entering isTrustedProxy().");
  const theRanges = ranges();
  if (!theRanges.count) {
    log.debug("Leaving isTrustedProxy(). No usable range.");
    return false;
  }
  log.debug("Leaving isTrustedProxy().");
  return inRanges(address, theRanges);
}

// May this request's X-Forwarded-* headers be believed at all?
/**
 * Says whether a request's `X-Forwarded-*` headers may be believed.
 *
 * @param req - the request
 * @returns true in a request worker, or when `global.trustProxy` is on and the
 *   peer is a trusted proxy
 */
function forwardedBelieved(req) {
  log.debug("Entering forwardedBelieved().");
  if (fromFrontProcess(req)) {
    log.debug("Leaving forwardedBelieved(). From the front process.");
    return true;
  }
  if (!config.value('global.trustProxy')) {
    log.debug("Leaving forwardedBelieved(). global.trustProxy is off.");
    return false;
  }
  log.debug("Leaving forwardedBelieved().");
  return peerIsTrustedProxy(req);
}

// ---------------------------------------------------------------------------
// THE CLIENT'S ADDRESS.
//
//   * in a request worker, what the front process wrote (one address);
//   * `global.trustProxy` off: the socket's peer;
//   * on, with no ranges: the LEFT-MOST forwarded entry — the old rule, kept
//     exactly, so a deployment that has not named its proxies sees nothing
//     move;
//   * on, with ranges, from a peer outside them: the peer, and the header is
//     ignored — a caller that reached the node directly;
//   * on, with ranges, from a trusted peer: walking from the RIGHT, the first
//     entry that is not a trusted proxy. Everything to its left was written
//     by the client or by a hop nobody vouches for.
// ---------------------------------------------------------------------------
/**
 * Returns the address a request came from.
 *
 * In a request worker, what the front process wrote; with `global.trustProxy`
 * off, the socket's peer; with no ranges, the left-most forwarded entry; with
 * ranges, the right-most forwarded entry that is not a trusted proxy, and the
 * peer itself when the peer is not one.
 *
 * @param req - the request
 * @returns the address, or `unknown`
 */
function clientAddressOf(req) {
  log.debug("Entering clientAddressOf().");
  if (!req) {
    log.debug("Leaving clientAddressOf(). No request.");
    return 'unknown';
  }
  // A REQUEST RELAYED FROM ANOTHER CELL (#98): the address the sending cell
  // resolved, as it resolved it — the socket here is that cell's node, and
  // the header was read from an authenticated peer by `cell_channel.ts`.
  if (req.stsCellRelay && req.stsCellRelay.client) {
    log.debug("Leaving clientAddressOf(). As the sending cell resolved it.");
    return normalise(req.stsCellRelay.client) || 'unknown';
  }
  const peer = peerOf(req);
  const chain = forwardedFor(req);
  if (fromFrontProcess(req)) {
    log.debug("Leaving clientAddressOf(). As the front process resolved it.");
    return chain.length ? chain[chain.length - 1] : 'unknown';
  }
  if (!config.value('global.trustProxy')) {
    log.debug("Leaving clientAddressOf(). The socket.");
    return peer || 'unknown';
  }
  const theRanges = ranges();
  if (!theRanges.configured) {
    log.debug("Leaving clientAddressOf(). The old rule.");
    // A client writes the left-most entry, so product does not believe it with
    // no list of proxies (ASVS 5.0.0 4.1.3, 15.3.4).
    return require('./mode').requiresTrustedProxyRanges()
      ? (peer || 'unknown') : (chain[0] || peer || 'unknown');
  }
  if (!inRanges(peer, theRanges)) {
    log.debug("Leaving clientAddressOf(). An untrusted peer's header is " +
              "ignored.");
    return peer || 'unknown';
  }
  for (let i = chain.length - 1; i >= 0; i--) {
    if (!inRanges(chain[i], theRanges)) {
      log.debug("Leaving clientAddressOf(). Right-most untrusted hop.");
      return chain[i];
    }
  }
  log.debug("Leaving clientAddressOf(). Every hop is a trusted proxy.");
  return chain[0] || peer || 'unknown';
}

// ---------------------------------------------------------------------------
// A CDN'S EDGES ARE EVERYBODY'S, SO BEING ONE PROVES NOTHING (#1336).
//
// A load balancer that admits CloudFront admits every CloudFront customer: the
// published origin-facing prefix list is the only list there is. So somebody
// else's distribution, pointed at this load balancer, arrives from a peer that
// looks exactly like ours and has passed none of our WAF's rules. What tells
// the two apart is a secret our distribution adds to each origin request.
//
//   * `global.edgeProxies` empty, the default: no check at all.
//   * A peer in those ranges without the secret: refused. An empty
//     `global.edgeSecret` refuses every such peer, because a range named with
//     no secret is a deployment half made, and it fails closed.
//   * A peer outside them: no check, since it is not claiming to be an edge.
//     A node dialling its own public name is one of these (dns.tf).
//
// THE HEADER IS REMOVED ONCE READ, wherever it came from and whatever the
// answer, so nothing downstream can show it: a dispatched request is rebuilt
// from these headers, and Monitoring -> TLS connection draws what a request
// carried, for the very caller who sent it through the edge.
//
// A hot path in the sense of the style rule only when the setting is on; the
// usual pair of debug lines is kept.
// ---------------------------------------------------------------------------
const EDGE_SECRET_HEADER = 'x-origin-verify';

function edgeRangesText() {
  log.debug("Entering edgeRangesText().");
  const raw = config.value('global.edgeProxies');
  log.debug("Leaving edgeRangesText().");
  return (Array.isArray(raw) ? raw : String(raw || '').split(','))
    .map(function (one) { return String(one).trim(); })
    .filter(Boolean);
}

function edgeRanges() {
  log.debug("Entering edgeRanges().");
  const entries = edgeRangesText();
  const text = entries.join(',');
  if (text === edgeCachedText && edgeCached) {
    edgeRangesCount.hit();
    log.debug("Leaving edgeRanges(). Cached.");
    return edgeCached;
  }
  edgeRangesCount.miss();
  edgeCachedText = text;
  edgeCached = parseRanges(entries, 'global.edgeProxies');
  log.debug("Leaving edgeRanges().");
  return edgeCached;
}

function removeEdgeSecret(req) {
  log.debug("Entering removeEdgeSecret().");
  delete req.headers[EDGE_SECRET_HEADER];
  const raw = req.rawHeaders;
  if (Array.isArray(raw)) {
    for (let i = raw.length - 2; i >= 0; i -= 2) {
      if (String(raw[i]).toLowerCase() === EDGE_SECRET_HEADER) {
        raw.splice(i, 2);
      }
    }
  }
  log.debug("Leaving removeEdgeSecret().");
}

/**
 * Says whether a request came from a CDN edge without this deployment's
 * secret, and takes the secret off the request either way.
 *
 * @param req - the request
 * @returns true when the request must be refused
 */
function edgeRefused(req) {
  log.debug("Entering edgeRefused().");
  const theRanges = edgeRanges();
  if (!theRanges.configured || fromFrontProcess(req)) {
    log.debug("Leaving edgeRefused(). Not asked here.");
    return false;
  }
  const given = String(req.headers[EDGE_SECRET_HEADER] || '');
  removeEdgeSecret(req);
  if (!inRanges(peerOf(req), theRanges)) {
    log.debug("Leaving edgeRefused(). Not from an edge.");
    return false;
  }
  const secret = String(config.value('global.edgeSecret') || '');
  // `sha256:<hex>` IN PLACE OF THE SECRET (ASVS 5.0.0 13.3.1): the CDN holds
  // the secret, and this service need hold only its digest. A random secret
  // needs no stretching, and SHA-256 costs nothing on the hot path.
  const digestForm = /^sha256:([0-9a-f]{64})$/i.exec(secret);
  const held = secret !== '' && given !== '' &&
    (digestForm
      ? crypto.constantTimeEquals(crypto.digest('sha256', given, 'hex'),
                                  digestForm[1].toLowerCase())
      : crypto.constantTimeEquals(given, secret));
  log.debug("Leaving edgeRefused().");
  return !held;
}

// For tests: forget the parsed ranges.
/**
 * Forgets the parsed ranges; for tests.
 */
function reset() {
  log.debug("Entering reset().");
  cachedText = null;
  cached = null;
  edgeCachedText = null;
  edgeCached = null;
  log.debug("Leaving reset().");
}

/**
 * Who a request came from, and which hops may say so: `global.trustProxy`
 * bounded by `global.trustedProxies`.
 *
 * A leaf the rate limiter, the request pool and `baseUrlOf()` ask.
 *
 * @namespace
 */
module.exports = {
  clientAddressOf: clientAddressOf,
  edgeRefused: edgeRefused,
  forwardedBelieved: forwardedBelieved,
  peerIsTrustedProxy: peerIsTrustedProxy,
  fromFrontProcess: fromFrontProcess,
  trustedProxyRanges: trustedProxyRanges,
  isTrustedProxy: isTrustedProxy,
  normalise: normalise,
  // The range reader and matcher, for a list of another setting's
  // (#2012: `tls.trustedProxyAddresses`, common/forwarded_client_certificate.ts),
  // and the connection's own peer, which a forwarded header cannot change.
  parseRanges: parseRanges,
  inRanges: inRanges,
  peerAddressOf: peerOf,
  peerInEdgeProxies: peerInEdgeProxies,
  reset: reset
};
