// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// File: common/outbound_tls_profiles.ts
// ---------------------------------------------------------------------------
// NAMED OUTBOUND TLS PROFILES, AND WHICH TARGET USES WHICH (ASVS 5.0.0
// 12.1.2, rcbj's decision of 2026-12-01: "restrict outbound TLS to the
// recommended forward-secret suites. In fact, expose all the standard TLS /
// SSL configuration parameters for outbound TLS connections. Use what we
// have for TLS listeners as a guide. Be able to map a named configuration to
// a target URL, domain, or IP.").
//
// Until then no outbound TLS client set a cipher list, so every one offered
// node's `tls.DEFAULT_CIPHERS`, whose `HIGH` tail admits RSA key exchange
// and CBC suites against a TLS 1.2 server. Three settings, each a process
// setting (`perProcess`), decide it now:
//
//   * `outboundTls.profiles` — a JSON array of named profiles, each carrying
//     the listeners' own parameter names (`minVersion`, `disableTls12`,
//     `ciphers`, `tls13CipherSuites`, `pqcOnly`, `groups`,
//     `signatureAlgorithms`) held to the listener rows' own types, and the
//     ones only a client has (`maxVersion`, `sessionResumption`,
//     `renegotiation`, `servername`, `alpn`, `truststore`, and a client
//     certificate as `certificateFile` and `privateKeyFile`). A parameter
//     only a server has (`honorCipherOrder`, `clientAuth`, the session
//     cache) is refused by name, STS-TLS-0083.
//   * `outboundTls.rules` — a JSON array of `{ target, profile }`. A target
//     is an https URL prefix, an exact host (a DNS name or an IP address), a
//     domain suffix (`.example.com`, every name under it and not the name
//     itself, as `security.outboundAllowedHosts` reads one), or an IP CIDR.
//   * `outboundTls.defaultProfile` — what a target no rule names gets:
//     `auto` (the default), a built-in, or a configured profile.
//
// TWO PROFILES ARE BUILT IN. `forward-secret` is BCP 195 (RFC 9325 section
// 4.2) for a client: TLS 1.2 and 1.3, the three TLS 1.3 suites, the same
// four ECDHE AES-GCM suites the listeners default to (`tls.ciphers`; no
// ChaCha20 for TLS 1.2, because the listeners do not offer it either), the
// hybrid ML-KEM groups FIRST with a key share for X25519MLKEM768 where this
// runtime's OpenSSL has them, the listeners' signature algorithms, and no
// renegotiation. `node-default` sets nothing, so a connection under it is
// exactly what every connection was before this module. `auto` is the first
// in product and the second in development
// (`mode.restrictsOutboundTlsSuites()`), asked in the realm the connection
// is made in.
//
// PRECEDENCE, MOST SPECIFIC FIRST: a URL prefix (the longest), then an exact
// host, then a domain suffix (the longest), then a CIDR (the longest
// prefix), then the default. A URL prefix needs the request's path, which
// node's https agents hand `tls.connect()` and nothing else does: a fetch
// (undici), HTTP/2, gRPC, a database or a mail driver dials a host, so for
// them only a URL rule whose path is `/` (the whole origin) applies, beside
// the host, domain and CIDR rules. A CIDR needs an address: the host when it
// is one, the address a federation-family request pinned before dialling
// (`federation_http.ts`'s `pinnedLookup()`), or the peer of a socket
// upgraded with STARTTLS; a name dialled any other way is matched by its
// host and domain rules alone, because the cipher list is fixed before the
// name is resolved.
//
// NAMES ARE COMPARED AS A-LABELS AND ADDRESSES AS ADDRESSES. A rule's host
// or domain is lower-cased and an internationalised name converted to its
// A-label (`url.domainToASCII()`, UTS #46) when it is written, and so is
// the target when it is dialled, so `bücher.example` and
// `xn--bcher-kva.example` are one name. An IPv6 address is compared by its
// 128 bits (any spelling, a zone index ignored), and an IPv4-mapped IPv6
// address (`::ffff:192.0.2.1`) is the IPv4 address it maps.
//
// CONSTANT COST. The rules are compiled into maps once — URL prefixes by
// origin, hosts by name, domains by suffix, CIDRs by prefix length — and a
// connection costs a map lookup per kind, a walk of its own name's labels,
// and one lookup per distinct CIDR length configured. The compiled table is
// kept against the three settings' text and rebuilt when any of them
// changes; it is built whole and frozen before it replaces the one in use,
// so a connection made while the rules change sees the old table or the new
// one, never part of either (`tests/outbound_tls_profiles.js`).
//
// WHERE IT IS APPLIED: `OutboundTls.installGate()`, at `tls.connect()`, the
// one function every TLS client in this process ends in (https, undici,
// http2, grpc-js, node-postgres, mysql2, nodemailer, ldapjs). So a dialer
// added later is covered without knowing this file exists, and
// `tests/outbound_tls_profile_guard.js` fails on a dialer that would get
// round it. What a caller set is kept where it is stricter: its
// `minVersion` is a floor (the higher of the two wins), its own ALPN list
// and client certificate stay, and a profile's truststore is ADDED to the
// caller's anchors (or to node's store), never in their place.
//
// A LIBRARY and a utility class of static methods, as `outbound_tls.ts` and
// `outbound_limits.ts` are; it registers nothing. It requires `helpers`,
// `config`, `mode`, `crypto` and the error-code table at load, and
// `truststores`, `realms` and `outbound_tls` only lazily, where a profile
// names a truststore or a file.
// ---------------------------------------------------------------------------

import net = require('net');
import tls = require('tls');
import url = require('url');
import helpers = require('./helpers');
import config = require('./config');
import mode = require('./mode');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');

const log = helpers.log;

type Json = any;

const PROFILES_SETTING = 'outboundTls.profiles';
const RULES_SETTING = 'outboundTls.rules';
const DEFAULT_SETTING = 'outboundTls.defaultProfile';

// The codes, in one place: their rows are in `common/error_codes.js`.
const CODES = {
  malformed: 'STS-TLS-0081',
  value: 'STS-TLS-0082',
  serverOnly: 'STS-TLS-0083',
  rule: 'STS-TLS-0084',
  dflt: 'STS-TLS-0085',
  unusable: 'STS-TLS-0086',
  stored: 'STS-TLS-0087',
  certificate: 'STS-TLS-0088'
};

const FORWARD_SECRET = 'forward-secret';
const NODE_DEFAULT = 'node-default';
const AUTO = 'auto';
const BUILT_IN_IDS = [FORWARD_SECRET, NODE_DEFAULT];

// A profile's id: the listeners' own grammar (`listener_map.js`).
const ID_PATTERN = /^[a-z][a-z0-9-]{0,31}$/;

// Bounds, so a stored value cannot make the compiled table, or one
// connection's lookup, arbitrarily large.
const MAX_PROFILES = 64;
import CommonProperties = require('./properties');
const MAX_RULES = CommonProperties.MAX_RULES;
const MAX_ALPN = CommonProperties.MAX_ALPN;

// The members a profile may carry. Those with a `base` are the listeners'
// names, held to the listener row they mirror.
const FIELDS: { [name: string]: { base?: string } } = {
  id: {}, label: {}, base: {},
  minVersion: { base: 'tls.minVersion' },
  maxVersion: {},
  disableTls12: { base: 'tls.disableTls12' },
  ciphers: { base: 'tls.ciphers' },
  tls13CipherSuites: { base: 'tls.tls13CipherSuites' },
  pqcOnly: { base: 'tls.pqcOnly' },
  groups: { base: 'tls.groups' },
  signatureAlgorithms: { base: 'tls.signatureAlgorithms' },
  sessionResumption: {},
  renegotiation: {},
  servername: {},
  alpn: {},
  truststore: {},
  certificateFile: {},
  privateKeyFile: {}
};

// What a listener has and a client does not: refused BY NAME (STS-TLS-0083)
// rather than as an unknown member, so an operator who copied a listener's
// `tls` block is told why.
const SERVER_ONLY: { [name: string]: string } = {
  honorCipherOrder: 'the server chooses the suite; a client offers its ' +
    'list in its own order',
  clientAuth: 'a client does not ask its peer for a certificate',
  requestCert: 'a client does not ask its peer for a certificate',
  sessionTimeoutS: 'a server\'s session cache lifetime',
  sessionCacheSize: 'a server\'s session cache',
  trustAnchorsFile: 'the client truststore of a listener; a profile ' +
    'names a truststore for the server it reaches',
  trustIssuedClientCertificates: 'the client truststore of a listener',
  ocspStapling: 'a server staples; a client asks for a staple only under ' +
    'paranoid PKI mode',
  sessionTicketRotationS: 'a listener\'s ticket key',
  keepAliveTimeoutS: 'an HTTP listener\'s pooling',
  headersTimeoutS: 'an HTTP listener\'s pooling',
  maxRequestsPerSocket: 'an HTTP listener\'s pooling',
  maxConnections: 'an HTTP listener\'s pooling',
  maxHeaderBytes: 'an HTTP listener\'s bound on what it receives',
  http2: 'an HTTP listener\'s pooling',
  http2MaxConcurrentStreams: 'an HTTP listener\'s pooling'
};

const VERSIONS = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];

// RFC 8446's suites a TLS 1.3 client offers by default (OpenSSL's three).
const TLS13_DEFAULT = ['TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256',
                       'TLS_CHACHA20_POLY1305_SHA256'];
const TLS13_PQ_SAFE = ['TLS_AES_256_GCM_SHA384',
                       'TLS_CHACHA20_POLY1305_SHA256'];
const PQ_GROUPS = ['x25519mlkem768', 'secp256r1mlkem768',
                   'secp384r1mlkem1024', 'mlkem512', 'mlkem768', 'mlkem1024'];

// THE FORWARD-SECRET TLS 1.2 SUITES: `tls.ciphers`' default, the four ECDHE
// AES-GCM suites of RFC 9325 section 4.2. Read from the row's DEFAULT, not
// its value: a listener widened for an old client must not widen what this
// service offers to everybody it dials.
function listenerDefault(key: string): string {
  log.debug("Entering listenerDefault(). " + key);
  const row = (config as any).SETTINGS.filter(function (one: Json) {
    return one.key === key;
  })[0];
  log.debug("Leaving listenerDefault().");
  return row ? String(row.dflt) : '';
}

// THE CLIENT'S GROUPS, POST-QUANTUM FIRST, WITH A KEY SHARE FOR THE FIRST
// HYBRID AND FOR X25519 (OpenSSL 3.5's `*` prefix), so a server without
// ML-KEM is not asked for a second round trip. The listeners' tuple syntax
// is a server's; a client sends the shares it is told to. Each candidate is
// tried on this runtime and the first that builds a context is used, so an
// older OpenSSL falls back to the classical curves rather than failing.
const GROUP_CANDIDATES = [
  '*X25519MLKEM768:*X25519:SecP256r1MLKEM768:SecP384r1MLKEM1024:P-256:' +
    'X448:P-384:P-521',
  'X25519MLKEM768:X25519:SecP256r1MLKEM768:SecP384r1MLKEM1024:P-256:' +
    'X448:P-384:P-521',
  'X25519:P-256:X448:P-384:P-521'
];

let builtIns: { [id: string]: Json } | null = null;

// The compiled table in use, and the text it was compiled from.
let held: { signature: string; table: Json } | null = null;
// The text that failed to compile, and the table kept in its place, so a
// stored value that does not compile is compiled (and logged) once.
let failed: { signature: string; table: Json } | null = null;

// How long a truststore's certificates and a client certificate's files
// are kept for a profile before they are read again.
const MATERIAL_TTL_MS = CommonProperties.MATERIAL_TTL_MS;
// The bound on each of the module's caches.
const CACHE_LIMIT = 256;
// What node builds a secure context from: every one is part of a cached
// context's key, so two dialers differing in any of them get two contexts.
const CONTEXT_FIELDS = ['ca', 'cert', 'key', 'pfx', 'passphrase', 'crl',
  'ciphers', 'minVersion', 'maxVersion', 'ecdhCurve', 'sigalgs',
  'secureOptions', 'dhparam', 'privateKeyIdentifier', 'privateKeyEngine',
  'clientCertEngine', 'sessionIdContext', 'ticketKeys', 'sessionTimeout'];
// The generation of the table, for a test that watches it change.
let generation = 0;

interface Target {
  host: string;
  name: string;
  address: string;
  port: number;
  path: string | null;
}

class OutboundTlsProfiles {
  static readonly PROFILES_SETTING = PROFILES_SETTING;
  static readonly RULES_SETTING = RULES_SETTING;
  static readonly DEFAULT_SETTING = DEFAULT_SETTING;
  static readonly CODES = CODES;
  static readonly BUILT_IN_IDS = BUILT_IN_IDS;

  // -------------------------------------------------------------------------
  // THE BUILT-IN PROFILES, made once per process (the group list is probed
  // against this runtime's OpenSSL).
  // -------------------------------------------------------------------------
  /**
   * The two built-in profiles, compiled: `forward-secret` and
   * `node-default`.
   *
   * @returns the profiles by id
   */
  static builtIns(): { [id: string]: Json } {
    log.debug("Entering OutboundTlsProfiles.builtIns().");
    if (builtIns) {
      log.debug("Leaving OutboundTlsProfiles.builtIns(). Held.");
      return builtIns;
    }
    const groups = OutboundTlsProfiles.firstThatBuilds('ecdhCurve',
                                                       GROUP_CANDIDATES);
    const sigalgs = OutboundTlsProfiles.firstThatBuilds('sigalgs', [
      listenerDefault('tls.signatureAlgorithms'),
      listenerDefault('tls.signatureAlgorithms')
        .split(':').filter(function (one) {
          return !/^mldsa/.test(one);
        }).join(':')
    ]);
    const fs: Json = {
      id: FORWARD_SECRET, builtIn: true, base: '',
      label: 'Forward-secret (BCP 195)',
      minVersion: 'TLSv1.2', maxVersion: '',
      tls13CipherSuites: TLS13_DEFAULT.slice(),
      tls12Ciphers: listenerDefault('tls.ciphers').split(':')
        .filter(Boolean),
      groups: groups, signatureAlgorithms: sigalgs,
      sessionResumption: true, renegotiation: false,
      servername: '', alpn: [], truststore: '', certificateFile: '',
      privateKeyFile: '', nodeDefault: false
    };
    const nd: Json = {
      id: NODE_DEFAULT, builtIn: true, base: '',
      label: 'Node.js defaults',
      minVersion: '', maxVersion: '', tls13CipherSuites: [],
      tls12Ciphers: [], groups: '', signatureAlgorithms: '',
      sessionResumption: true, renegotiation: true,
      servername: '', alpn: [], truststore: '', certificateFile: '',
      privateKeyFile: '', nodeDefault: true
    };
    builtIns = {};
    builtIns[FORWARD_SECRET] = Object.freeze(OutboundTlsProfiles.finish(fs));
    builtIns[NODE_DEFAULT] = Object.freeze(OutboundTlsProfiles.finish(nd));
    Object.freeze(builtIns);
    log.debug("Leaving OutboundTlsProfiles.builtIns().");
    return builtIns;
  }

  // The first candidate value of one option that builds a client context
  // here, or '' when none does.
  private static firstThatBuilds(option: string, values: string[]): string {
    log.debug("Entering OutboundTlsProfiles.firstThatBuilds(). " + option);
    for (let i = 0; i < values.length; i += 1) {
      try {
        const one: Json = {};
        one[option] = values[i];
        tls.createSecureContext(one);
        log.debug("Leaving OutboundTlsProfiles.firstThatBuilds(). " + i);
        return values[i];
      } catch (e) {
        log.debug("Caught in OutboundTlsProfiles.firstThatBuilds(): " +
                  ((e && e.message) || e));
        // Not on this runtime: the next candidate.
      }
    }
    log.debug("Leaving OutboundTlsProfiles.firstThatBuilds(). None.");
    return '';
  }

  // A profile's node options, worked out once when it is compiled: what
  // `applyTo()` hands `tls.connect()`.
  private static finish(profile: Json): Json {
    log.debug("Entering OutboundTlsProfiles.finish(). " + profile.id);
    const options: Json = {};
    if (!profile.nodeDefault || profile.tls13CipherSuites.length ||
        profile.tls12Ciphers.length) {
      // ONE STRING, AS NODE TAKES IT (`tls_server.js`'s reason): the TLS
      // 1.3 suites first, so the string never turns TLS 1.3 off.
      const tls13 = profile.tls13CipherSuites.length ?
        profile.tls13CipherSuites : TLS13_DEFAULT;
      const tls12 = profile.minVersion === 'TLSv1.3' ? [] :
        (profile.tls12Ciphers.length ? profile.tls12Ciphers :
          String(tls.DEFAULT_CIPHERS).split(':').filter(function (one) {
            return one && !/^TLS_/.test(one);
          }));
      if (profile.tls13CipherSuites.length || profile.tls12Ciphers.length ||
          !profile.nodeDefault) {
        options.ciphers = tls13.concat(tls12).join(':');
      }
    }
    if (profile.minVersion) {
      options.minVersion = profile.minVersion;
    }
    if (profile.maxVersion) {
      options.maxVersion = profile.maxVersion;
    }
    if (profile.groups) {
      options.ecdhCurve = profile.groups;
    }
    if (profile.signatureAlgorithms) {
      options.sigalgs = profile.signatureAlgorithms;
    }
    profile.options = options;
    log.debug("Leaving OutboundTlsProfiles.finish().");
    return profile;
  }

  // -------------------------------------------------------------------------
  // READING A DEFINITION. Each answers `{ ..., problem }`, the problem a
  // `{ code, message }` or null, as `listener_map.js` answers.
  // -------------------------------------------------------------------------
  private static problem(code: string, message: string): Json {
    log.debug("Entering OutboundTlsProfiles.problem(). " + code);
    log.debug("Leaving OutboundTlsProfiles.problem().");
    return { code: code, message: message };
  }

  // A JSON array from a setting's text: '' is none.
  private static arrayOf(raw: unknown, setting: string, code: string): Json {
    log.debug("Entering OutboundTlsProfiles.arrayOf(). " + setting);
    if (Array.isArray(raw)) {
      log.debug("Leaving OutboundTlsProfiles.arrayOf(). An array.");
      return { list: raw, problem: null };
    }
    const text = String(raw === undefined || raw === null ? '' : raw).trim();
    if (!text) {
      log.debug("Leaving OutboundTlsProfiles.arrayOf(). None.");
      return { list: [], problem: null };
    }
    let list: unknown;
    try {
      list = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in OutboundTlsProfiles.arrayOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving OutboundTlsProfiles.arrayOf(). Not JSON.");
      return { list: [], problem: OutboundTlsProfiles.problem(code,
        setting + ' is not JSON: ' + ((e && e.message) || e)) };
    }
    if (!Array.isArray(list)) {
      log.debug("Leaving OutboundTlsProfiles.arrayOf(). Not an array.");
      return { list: [], problem: OutboundTlsProfiles.problem(code,
        setting + ' must be a JSON array.') };
    }
    log.debug("Leaving OutboundTlsProfiles.arrayOf().");
    return { list: list, problem: null };
  }

  // A value held to the listener row it mirrors, as `listener_map.js`'s
  // `tlsValueProblem()` holds a listener's `tls` block.
  private static rowValue(where: string, name: string, value: unknown): Json {
    log.debug("Entering OutboundTlsProfiles.rowValue(). " + name);
    const base = String(FIELDS[name].base);
    let raw = value;
    if (Array.isArray(value)) {
      raw = value.join(',');
    } else if (value === 'on' || value === 'off') {
      raw = value === 'on' ? 'true' : 'false';
    }
    const parsed = config.parseAs(base, String(raw));
    if (!parsed.ok) {
      log.debug("Leaving OutboundTlsProfiles.rowValue(). Refused.");
      return { problem: OutboundTlsProfiles.problem(CODES.value, where +
        '\'s ' + name + ' is not a value ' + base + ' takes: ' +
        parsed.problem + '.') };
    }
    log.debug("Leaving OutboundTlsProfiles.rowValue().");
    return { value: parsed.value, problem: null };
  }

  // A DNS name as it is compared: lower case, no trailing dot, its A-label.
  // '' for what is not a host name — and that includes a name whose last
  // label is all digits (`10.0.0.999`, `1.2.3`): the WHATWG URL parser reads
  // such a host as an IPv4 address, so it is never a DNS name to match.
  static asciiName(name: unknown): string {
    log.debug("Entering OutboundTlsProfiles.asciiName().");
    const text = String(name || '').trim().replace(/\.$/, '').toLowerCase();
    const ascii = text ? url.domainToASCII(text) : '';
    const ok = !!ascii && ascii.length <= 253 &&
      !/(^|\.)[0-9]+$/.test(ascii) &&
      /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/
        .test(ascii);
    log.debug("Leaving OutboundTlsProfiles.asciiName(). " + ok);
    return ok ? ascii : '';
  }

  // AN IP ADDRESS AS BITS: `{ family, bits }`, an IPv4-mapped IPv6 address
  // as the IPv4 address it maps and a zone index dropped; null for what is
  // not an address.
  static addressBits(text: unknown): { family: number; bits: bigint } | null {
    log.debug("Entering OutboundTlsProfiles.addressBits().");
    const bare = String(text || '').trim().replace(/^\[|\]$/g, '')
      .replace(/%.*$/, '');
    if (net.isIPv4(bare)) {
      const v4 = bare.split('.').reduce(function (acc: bigint, part) {
        return (acc << BigInt(8)) + BigInt(Number(part));
      }, BigInt(0));
      log.debug("Leaving OutboundTlsProfiles.addressBits(). IPv4.");
      return { family: 4, bits: v4 };
    }
    if (!net.isIPv6(bare)) {
      log.debug("Leaving OutboundTlsProfiles.addressBits(). Not one.");
      return null;
    }
    // A trailing dotted quad (`::ffff:192.0.2.1`) as two groups.
    let six = bare.toLowerCase();
    const quad = /(\d+\.\d+\.\d+\.\d+)$/.exec(six);
    if (quad) {
      const p = quad[1].split('.').map(Number);
      six = six.slice(0, quad.index) +
        ((p[0] << 8) + p[1]).toString(16) + ':' +
        ((p[2] << 8) + p[3]).toString(16);
    }
    const halves = six.split('::');
    const head = halves[0] ? halves[0].split(':') : [];
    const tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
    const groups = head.concat(new Array(8 - head.length - tail.length)
      .fill('0')).concat(tail);
    const bits = groups.reduce(function (acc: bigint, group) {
      return (acc << BigInt(16)) + BigInt(parseInt(group || '0', 16));
    }, BigInt(0));
    // ::ffff:0:0/96, the IPv4-mapped block.
    if ((bits >> BigInt(32)) === BigInt(0xffff)) {
      log.debug("Leaving OutboundTlsProfiles.addressBits(). Mapped IPv4.");
      return { family: 4, bits: bits & BigInt(0xffffffff) };
    }
    log.debug("Leaving OutboundTlsProfiles.addressBits(). IPv6.");
    return { family: 6, bits: bits };
  }

  // The key an address is filed under for one prefix length. A hot path, so
  // no Entering/Leaving pair: once per configured CIDR length per
  // connection.
  private static networkKey(family: number, bits: bigint,
                            length: number): string {
    const width = family === 4 ? 32 : 128;
    const shift = BigInt(width - length);
    return family + '/' + length + '/' + ((bits >> shift) << shift)
      .toString(16);
  }

  /**
   * Reads one target as a rule names it.
   *
   * @param target - the rule's `target`
   * @returns `{ kind, key, ... }` with `kind` one of `url`, `host`,
   *   `domain`, `cidr`; or `{ problem }`
   */
  static parseTarget(target: unknown): Json {
    log.debug("Entering OutboundTlsProfiles.parseTarget().");
    const text = String(target === undefined || target === null ? ''
                                                                : target)
      .trim();
    const refuse = function (why: string): Json {
      log.debug("Entering refuse().");
      log.debug("Leaving refuse().");
      log.debug("Leaving OutboundTlsProfiles.parseTarget(). Refused.");
      return { problem: OutboundTlsProfiles.problem(CODES.rule,
        'the target "' + text + '" ' + why) };
    };
    if (!text) {
      return refuse('is empty.');
    }
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
      let parsed: URL | null = null;
      try {
        parsed = new URL(text);
      } catch (e) {
        log.debug("Caught in OutboundTlsProfiles.parseTarget(): " +
                  ((e && e.message) || e));
      }
      if (!parsed || parsed.protocol !== 'https:') {
        return refuse('is not an https URL; a URL prefix names an https ' +
                      'origin and a path.');
      }
      if (parsed.username || parsed.password || parsed.search ||
          parsed.hash) {
        return refuse('carries a user, a query or a fragment; a URL ' +
                      'prefix is an origin and a path.');
      }
      log.debug("Leaving OutboundTlsProfiles.parseTarget(). A URL.");
      const rulePath = OutboundTlsProfiles.normalPath(parsed.pathname || '/');
      return { kind: 'url', origin: parsed.origin, path: rulePath,
               key: parsed.origin + rulePath };
    }
    const slash = text.indexOf('/');
    if (slash >= 0) {
      const at = OutboundTlsProfiles.addressBits(text.slice(0, slash));
      const length = /^\d{1,3}$/.test(text.slice(slash + 1)) ?
        Number(text.slice(slash + 1)) : -1;
      if (!at || length < 0 || length > (at.family === 4 ? 32 : 128)) {
        return refuse('is not a CIDR: an IPv4 or IPv6 address, a slash ' +
                      'and a prefix length.');
      }
      log.debug("Leaving OutboundTlsProfiles.parseTarget(). A CIDR.");
      return { kind: 'cidr', family: at.family, length: length,
               key: OutboundTlsProfiles.networkKey(at.family, at.bits,
                                                   length) };
    }
    const address = OutboundTlsProfiles.addressBits(text);
    if (address) {
      log.debug("Leaving OutboundTlsProfiles.parseTarget(). An address.");
      return { kind: 'host', key: 'ip:' + address.family + ':' +
               address.bits.toString(16) };
    }
    if (text.charAt(0) === '*') {
      return refuse('is a wildcard; a domain suffix is written with a ' +
                    'leading dot, .example.com.');
    }
    if (text.charAt(0) === '.') {
      const domain = OutboundTlsProfiles.asciiName(text.slice(1));
      if (!domain) {
        return refuse('is not a domain suffix: a leading dot and a DNS ' +
                      'name.');
      }
      log.debug("Leaving OutboundTlsProfiles.parseTarget(). A domain.");
      return { kind: 'domain', key: '.' + domain };
    }
    const name = OutboundTlsProfiles.asciiName(text);
    if (!name) {
      return refuse('is neither an https URL prefix, a host name, a ' +
                    'domain suffix (.example.com), an IP address nor a ' +
                    'CIDR.');
    }
    log.debug("Leaving OutboundTlsProfiles.parseTarget(). A host.");
    return { kind: 'host', key: 'dns:' + name };
  }

  // One profile from its definition, compiled over its base, or a problem.
  private static readProfile(one: Json, index: number): Json {
    log.debug("Entering OutboundTlsProfiles.readProfile(). " + index);
    const where = 'profile ' + (one && typeof one.id === 'string' ?
      '"' + one.id + '"' : '#' + (index + 1)) + ' in ' + PROFILES_SETTING;
    const refuse = function (code: string, why: string): Json {
      log.debug("Entering refuse().");
      log.debug("Leaving refuse().");
      log.debug("Leaving OutboundTlsProfiles.readProfile(). Refused.");
      return { problem: OutboundTlsProfiles.problem(code, where + why) };
    };
    if (!one || typeof one !== 'object' || Array.isArray(one)) {
      return refuse(CODES.malformed, ' is not an object.');
    }
    const serverOnly = Object.keys(one).filter(function (k) {
      return Object.prototype.hasOwnProperty.call(SERVER_ONLY, k);
    });
    if (serverOnly.length) {
      return refuse(CODES.serverOnly, ' sets ' + serverOnly[0] + ', which ' +
        'only a server has (' + SERVER_ONLY[serverOnly[0]] + ').');
    }
    const unknown = Object.keys(one).filter(function (k) {
      return !Object.prototype.hasOwnProperty.call(FIELDS, k);
    });
    if (unknown.length) {
      return refuse(CODES.malformed, ' has a member no profile takes: ' +
        unknown.join(', ') + '.');
    }
    const id = String(one.id || '');
    if (!ID_PATTERN.test(id) || id === AUTO ||
        BUILT_IN_IDS.indexOf(id) >= 0) {
      return refuse(CODES.malformed, ' needs an id of a lower-case letter ' +
        'then up to 31 lower-case letters, digits or hyphens, and not ' +
        'auto, ' + BUILT_IN_IDS.join(' or ') + ', which are built in.');
    }
    const baseId = one.base === undefined || one.base === '' ?
      FORWARD_SECRET : String(one.base);
    if (BUILT_IN_IDS.indexOf(baseId) < 0) {
      return refuse(CODES.malformed, '\'s base must be ' +
        BUILT_IN_IDS.join(' or ') + '.');
    }
    const base = OutboundTlsProfiles.builtIns()[baseId];
    const out: Json = {
      id: id, builtIn: false, base: baseId,
      label: one.label === undefined ? '' : String(one.label).slice(0, 120),
      minVersion: base.minVersion, maxVersion: base.maxVersion,
      tls13CipherSuites: base.tls13CipherSuites.slice(),
      tls12Ciphers: base.tls12Ciphers.slice(), groups: base.groups,
      signatureAlgorithms: base.signatureAlgorithms,
      sessionResumption: base.sessionResumption,
      renegotiation: base.renegotiation, servername: '', alpn: [],
      truststore: '', certificateFile: '', privateKeyFile: '',
      nodeDefault: base.nodeDefault
    };
    const set = function (name: string): boolean {
      log.debug("Entering set(). " + name);
      log.debug("Leaving set().");
      return one[name] !== undefined && one[name] !== null &&
        one[name] !== '' && one[name] !== 'inherit';
    };
    let found: Json = null;
    ['minVersion', 'disableTls12', 'ciphers', 'tls13CipherSuites', 'pqcOnly',
     'groups', 'signatureAlgorithms'].some(function (name) {
      if (!set(name)) {
        return false;
      }
      const read = OutboundTlsProfiles.rowValue(where, name, one[name]);
      if (read.problem) {
        found = read.problem;
        return true;
      }
      out['_' + name] = read.value;
      return false;
    });
    if (found) {
      log.debug("Leaving OutboundTlsProfiles.readProfile(). A value.");
      return { problem: found };
    }
    const flag = function (name: string): boolean | null {
      log.debug("Entering flag(). " + name);
      if (!set(name)) {
        log.debug("Leaving flag(). Not set.");
        return null;
      }
      const v = one[name];
      log.debug("Leaving flag().");
      return v === true || v === 'on' || v === 'true' ? true :
        v === false || v === 'off' || v === 'false' ? false : null;
    };
    const resumption = flag('sessionResumption');
    const renegotiation = flag('renegotiation');
    if ((set('sessionResumption') && resumption === null) ||
        (set('renegotiation') && renegotiation === null)) {
      return refuse(CODES.value, '\'s sessionResumption and renegotiation ' +
        'are true or false.');
    }
    if (set('maxVersion') && VERSIONS.indexOf(String(one.maxVersion)) < 0) {
      return refuse(CODES.value, '\'s maxVersion is one of ' +
        VERSIONS.join(', ') + '.');
    }
    if (out._minVersion) {
      out.minVersion = out._minVersion;
    }
    if (set('maxVersion')) {
      out.maxVersion = String(one.maxVersion);
    }
    if (out._ciphers !== undefined) {
      out.tls12Ciphers = String(out._ciphers).split(':')
        .map(function (s: string) { return s.trim(); }).filter(Boolean);
      if (out.tls12Ciphers.some(function (s: string) {
        return /^TLS_/.test(s);
      })) {
        return refuse(CODES.value, '\'s ciphers names a TLS 1.3 suite; ' +
          'those are tls13CipherSuites, as on a listener.');
      }
    }
    if (out._tls13CipherSuites !== undefined) {
      out.tls13CipherSuites = [].concat(out._tls13CipherSuites);
    }
    if (out._groups !== undefined) {
      out.groups = String(out._groups);
    }
    if (out._signatureAlgorithms !== undefined) {
      out.signatureAlgorithms = String(out._signatureAlgorithms);
    }
    if (out._disableTls12 === true) {
      out.minVersion = 'TLSv1.3';
    }
    if (out._pqcOnly === true) {
      // THE LISTENERS' MEANING (`tls.pqcOnly`): TLS 1.3, the 256-bit suites
      // and the ML-KEM groups alone.
      out.minVersion = 'TLSv1.3';
      out.tls13CipherSuites = (out.tls13CipherSuites.length ?
        out.tls13CipherSuites : TLS13_DEFAULT).filter(function (s: string) {
        return TLS13_PQ_SAFE.indexOf(s) >= 0;
      });
      out.groups = String(out.groups || '').split(/[:/]/)
        .map(function (s: string) { return s.trim(); })
        .filter(function (s: string) {
          return PQ_GROUPS.indexOf(s.replace(/^[*?]/, '').toLowerCase()) >=
            0;
        }).join(':');
      if (!out.tls13CipherSuites.length || !out.groups) {
        return refuse(CODES.value, ' is post-quantum only (pqcOnly) and ' +
          'leaves no 256-bit TLS 1.3 suite or no ML-KEM group to offer.');
      }
    }
    ['_minVersion', '_disableTls12', '_ciphers', '_tls13CipherSuites',
     '_pqcOnly', '_groups', '_signatureAlgorithms'].forEach(function (k) {
      delete out[k];
    });
    if (out.minVersion && out.maxVersion &&
        VERSIONS.indexOf(out.minVersion) > VERSIONS.indexOf(out.maxVersion)) {
      return refuse(CODES.value, '\'s maxVersion ' + out.maxVersion +
        ' is below its minVersion ' + out.minVersion + '.');
    }
    if (!out.nodeDefault && !out.tls13CipherSuites.length &&
        out.maxVersion !== 'TLSv1.2' && out.maxVersion !== 'TLSv1.1' &&
        out.maxVersion !== 'TLSv1') {
      return refuse(CODES.value, ' has no TLS 1.3 suite and does not stop ' +
        'at TLS 1.2 (maxVersion), so it could complete no TLS 1.3 ' +
        'handshake.');
    }
    if (resumption !== null) {
      out.sessionResumption = resumption;
    }
    if (renegotiation !== null) {
      out.renegotiation = renegotiation;
    }
    if (set('servername')) {
      const name = OutboundTlsProfiles.asciiName(one.servername);
      if (!name || OutboundTlsProfiles.addressBits(one.servername)) {
        return refuse(CODES.value, '\'s servername must be a DNS name ' +
          '(TLS server name indication carries no address).');
      }
      out.servername = name;
    }
    if (set('alpn')) {
      const list = Array.isArray(one.alpn) ? one.alpn :
        String(one.alpn).split(',');
      const alpn = list.map(function (s: unknown) {
        return String(s).trim();
      }).filter(Boolean);
      if (!alpn.length || alpn.length > MAX_ALPN ||
          alpn.some(function (s: string) {
            return Buffer.byteLength(s) > 255 || !/^[\x21-\x7e]+$/.test(s);
          })) {
        return refuse(CODES.value, '\'s alpn is a list of up to ' +
          MAX_ALPN + ' protocol ids (h2, http/1.1), each printable and at ' +
          'most 255 bytes.');
      }
      out.alpn = alpn;
    }
    if (set('truststore')) {
      out.truststore = String(one.truststore).trim();
    }
    if (set('certificateFile') !== set('privateKeyFile')) {
      return refuse(CODES.value, ' names half of a client certificate: ' +
        'certificateFile and privateKeyFile go together.');
    }
    if (set('certificateFile')) {
      out.certificateFile = String(one.certificateFile);
      out.privateKeyFile = String(one.privateKeyFile);
    }
    OutboundTlsProfiles.finish(out);
    // UNSUPPORTED HERE IS REFUSED HERE: a list this runtime's OpenSSL
    // cannot build a client context from would fail every connection.
    try {
      tls.createSecureContext(out.options);
    } catch (e) {
      log.debug("Caught in OutboundTlsProfiles.readProfile(): " +
                ((e && e.message) || e));
      return refuse(CODES.value, ' builds no TLS client context on this ' +
        'runtime (' + ((e && e.message) || e) + '): a suite, group or ' +
        'signature algorithm it names is not supported.');
    }
    log.debug("Leaving OutboundTlsProfiles.readProfile().");
    return { profile: Object.freeze(out), problem: null };
  }

  /**
   * Reads `outboundTls.profiles`.
   *
   * @param raw - the setting's text, or the array
   * @returns `{ profiles, problem }`: the compiled profiles by id, built-ins
   *   included, and the first problem or null
   */
  static parseProfiles(raw: unknown): Json {
    log.debug("Entering OutboundTlsProfiles.parseProfiles().");
    const read = OutboundTlsProfiles.arrayOf(raw, PROFILES_SETTING,
                                             CODES.malformed);
    const profiles: Json = Object.assign({}, OutboundTlsProfiles.builtIns());
    if (read.problem) {
      log.debug("Leaving OutboundTlsProfiles.parseProfiles(). Not read.");
      return { profiles: profiles, problem: read.problem };
    }
    if (read.list.length > MAX_PROFILES) {
      log.debug("Leaving OutboundTlsProfiles.parseProfiles(). Too many.");
      return { profiles: profiles, problem: OutboundTlsProfiles.problem(
        CODES.malformed, PROFILES_SETTING + ' holds ' + read.list.length +
        ' profiles; at most ' + MAX_PROFILES + '.') };
    }
    let problem: Json = null;
    read.list.some(function (one: Json, i: number) {
      const got = OutboundTlsProfiles.readProfile(one, i);
      if (got.problem) {
        problem = got.problem;
        return true;
      }
      if (Object.prototype.hasOwnProperty.call(profiles, got.profile.id)) {
        problem = OutboundTlsProfiles.problem(CODES.malformed, 'the ' +
          'profile id "' + got.profile.id + '" is used twice in ' +
          PROFILES_SETTING + '.');
        return true;
      }
      profiles[got.profile.id] = got.profile;
      return false;
    });
    log.debug("Leaving OutboundTlsProfiles.parseProfiles().");
    return { profiles: profiles, problem: problem };
  }

  /**
   * Reads `outboundTls.rules` against the profiles that exist.
   *
   * @param raw - the setting's text, or the array
   * @param profiles - the profiles by id
   * @returns `{ rules, problem }`
   */
  static parseRules(raw: unknown, profiles: Json): Json {
    log.debug("Entering OutboundTlsProfiles.parseRules().");
    const read = OutboundTlsProfiles.arrayOf(raw, RULES_SETTING, CODES.rule);
    if (read.problem) {
      log.debug("Leaving OutboundTlsProfiles.parseRules(). Not read.");
      return { rules: [], problem: read.problem };
    }
    if (read.list.length > MAX_RULES) {
      log.debug("Leaving OutboundTlsProfiles.parseRules(). Too many.");
      return { rules: [], problem: OutboundTlsProfiles.problem(CODES.rule,
        RULES_SETTING + ' holds ' + read.list.length + ' rules; at most ' +
        MAX_RULES + '.') };
    }
    const rules: Json[] = [];
    const seen: { [key: string]: boolean } = {};
    let problem: Json = null;
    read.list.some(function (one: Json, i: number) {
      const where = 'rule #' + (i + 1) + ' in ' + RULES_SETTING;
      if (!one || typeof one !== 'object' || Array.isArray(one)) {
        problem = OutboundTlsProfiles.problem(CODES.rule, where +
          ' is not an object of target and profile.');
        return true;
      }
      const strange = Object.keys(one).filter(function (k) {
        return k !== 'target' && k !== 'profile';
      });
      if (strange.length) {
        problem = OutboundTlsProfiles.problem(CODES.rule, where + ' has a ' +
          'member a rule does not take: ' + strange.join(', ') + '.');
        return true;
      }
      const target = OutboundTlsProfiles.parseTarget(one.target);
      if (target.problem) {
        problem = OutboundTlsProfiles.problem(CODES.rule, where + ': ' +
          target.problem.message);
        return true;
      }
      const profile = String(one.profile || '');
      if (!Object.prototype.hasOwnProperty.call(profiles, profile)) {
        problem = OutboundTlsProfiles.problem(CODES.rule, where + ' names ' +
          'the profile "' + profile + '", which is neither built in nor in ' +
          PROFILES_SETTING + '.');
        return true;
      }
      const key = target.kind + ' ' + target.key;
      if (seen[key]) {
        problem = OutboundTlsProfiles.problem(CODES.rule, where + ' names ' +
          'a target an earlier rule names: "' + String(one.target) + '".');
        return true;
      }
      seen[key] = true;
      rules.push(Object.freeze(Object.assign({ target: String(one.target)
        .trim(), profile: profile }, target)));
      return false;
    });
    log.debug("Leaving OutboundTlsProfiles.parseRules(). " + rules.length);
    return { rules: problem ? [] : rules, problem: problem };
  }

  /**
   * Compiles the three settings into one frozen table, or says why not.
   *
   * @param profilesRaw - `outboundTls.profiles`
   * @param rulesRaw - `outboundTls.rules`
   * @param defaultRaw - `outboundTls.defaultProfile`
   * @returns `{ table, problem }`
   */
  static compile(profilesRaw: unknown, rulesRaw: unknown,
                 defaultRaw: unknown): Json {
    log.debug("Entering OutboundTlsProfiles.compile().");
    const profiles = OutboundTlsProfiles.parseProfiles(profilesRaw);
    if (profiles.problem) {
      log.debug("Leaving OutboundTlsProfiles.compile(). The profiles.");
      return { table: null, problem: profiles.problem };
    }
    const rules = OutboundTlsProfiles.parseRules(rulesRaw,
                                                 profiles.profiles);
    if (rules.problem) {
      log.debug("Leaving OutboundTlsProfiles.compile(). The rules.");
      return { table: null, problem: rules.problem };
    }
    const dflt = String(defaultRaw || AUTO).trim() || AUTO;
    if (dflt !== AUTO &&
        !Object.prototype.hasOwnProperty.call(profiles.profiles, dflt)) {
      log.debug("Leaving OutboundTlsProfiles.compile(). The default.");
      return { table: null, problem: OutboundTlsProfiles.problem(CODES.dflt,
        DEFAULT_SETTING + ' names "' + dflt + '", which is neither auto, ' +
        'built in nor in ' + PROFILES_SETTING + '.') };
    }
    // A CLIENT CERTIFICATE GOES ONLY WHERE IT WAS MEANT TO (STS-TLS-0088).
    // A profile carrying one is sent to every server that asks under it, so
    // it may be named only by rules that name ONE server — an exact host or
    // address, or a URL prefix — and never be the default, nor named by a
    // domain suffix or a CIDR, which reach servers nobody listed.
    const broad = Object.keys(profiles.profiles).filter(function (id) {
      log.debug("Entering the client-certificate check. " + id);
      const p = profiles.profiles[id];
      if (!p.certificateFile) {
        log.debug("Leaving the client-certificate check. None.");
        return false;
      }
      log.debug("Leaving the client-certificate check.");
      return dflt === id || rules.rules.some(function (r: Json) {
        return r.profile === id && (r.kind === 'domain' || r.kind === 'cidr');
      });
    });
    if (broad.length) {
      log.debug("Leaving OutboundTlsProfiles.compile(). A certificate.");
      return { table: null, problem: OutboundTlsProfiles.problem(
        CODES.certificate, 'profile "' + broad[0] + '" carries a client ' +
        'certificate and is the default or named by a domain suffix or a ' +
        'CIDR, so it would be sent to servers no rule names one by one. ' +
        'Name it only by exact hosts, addresses or URL prefixes.') };
    }
    // THE MAPS, each built whole here and frozen below.
    const urls: { [origin: string]: Json[] } = {};
    const hosts: { [key: string]: string } = {};
    const domains: { [key: string]: string } = {};
    const cidrs: { [key: string]: string } = {};
    const lengths: { 4: number[]; 6: number[] } = { 4: [], 6: [] };
    rules.rules.forEach(function (rule: Json) {
      switch (rule.kind) {
        case 'url':
          (urls[rule.origin] = urls[rule.origin] || []).push(
            { path: rule.path, profile: rule.profile, target: rule.target });
          break;
        case 'host':
          hosts[rule.key] = rule.profile;
          break;
        case 'domain':
          domains[rule.key] = rule.profile;
          break;
        default: {
          cidrs[rule.key] = rule.profile;
          const list = lengths[rule.family as 4 | 6];
          if (list.indexOf(rule.length) < 0) {
            list.push(rule.length);
          }
          break;
        }
      }
    });
    Object.keys(urls).forEach(function (origin) {
      // The longest path first, so the first that matches is the most
      // specific.
      urls[origin].sort(function (a: Json, b: Json) {
        return b.path.length - a.path.length;
      });
      Object.freeze(urls[origin]);
    });
    lengths[4].sort(function (a, b) { return b - a; });
    lengths[6].sort(function (a, b) { return b - a; });
    generation += 1;
    const table = Object.freeze({
      generation: generation,
      profiles: Object.freeze(profiles.profiles),
      rules: Object.freeze(rules.rules),
      defaultProfile: dflt,
      urls: Object.freeze(urls), hosts: Object.freeze(hosts),
      domains: Object.freeze(domains), cidrs: Object.freeze(cidrs),
      lengths: Object.freeze({ 4: Object.freeze(lengths[4]),
                               6: Object.freeze(lengths[6]) })
    });
    log.debug("Leaving OutboundTlsProfiles.compile(). " + generation);
    return { table: table, problem: null };
  }

  /**
   * The compiled table in force: rebuilt when any of the three settings
   * changed, and replaced only once a new one is whole. A stored value that
   * does not compile (one an environment variable or an appconfig file
   * gave, which no write rule saw) keeps the table compiled before it, or
   * the built-in profiles alone, and is logged once (STS-TLS-0087). The
   * failed signature is remembered against the table kept, so the next
   * connection is one string comparison again, not a compile of up to 128
   * KB of JSON and 64 context probes.
   *
   * @returns the table
   */
  // A hot path, so the Entering/Leaving pair is only on a compile: asked on
  // every outbound connection, where it is a string comparison.
  static table(): Json {
    const profilesRaw = (config as any).processValue(PROFILES_SETTING);
    const rulesRaw = (config as any).processValue(RULES_SETTING);
    const dfltRaw = (config as any).processValue(DEFAULT_SETTING);
    const signature = String(profilesRaw || '') + '\u0000' +
      String(rulesRaw || '') + '\u0000' + String(dfltRaw || '');
    if (held && held.signature === signature) {
      return held.table;
    }
    if (failed && failed.signature === signature) {
      return failed.table;
    }
    log.debug("Entering OutboundTlsProfiles.table(). Compiling.");
    const built = OutboundTlsProfiles.compile(profilesRaw, rulesRaw,
                                              dfltRaw);
    if (built.table) {
      held = { signature: signature, table: built.table };
      failed = null;
      log.debug("Leaving OutboundTlsProfiles.table(). Built.");
      return built.table;
    }
    log.error(errorCodes.tag('STS-TLS-0087') + 'outbound TLS: the stored ' +
              'profiles, rules or default do not compile, so ' +
              (held ? 'the table compiled before them stays in force'
                    : 'only the built-in profiles and auto are in force') +
              ': ' + built.problem.message);
    const kept = held ? held.table :
      OutboundTlsProfiles.compile('', '', AUTO).table;
    if (!held) {
      held = { signature: '', table: kept };
    }
    failed = { signature: signature, table: kept };
    log.debug("Leaving OutboundTlsProfiles.table(). Kept.");
    return kept;
  }

  /**
   * Which profile `auto` is: decided by the PROCESS's mode, never a realm's.
   * Connections are pooled across realms (undici per origin, the database,
   * the secret store), so a connection a development realm opened under
   * `node-default` would otherwise be lent to a product realm's request.
   * A deployment running product realms in a development process names
   * `forward-secret` in `outboundTls.defaultProfile` instead of `auto`.
   *
   * @returns `forward-secret` in product, `node-default` in development
   */
  static autoProfileId(): string {
    log.debug("Entering OutboundTlsProfiles.autoProfileId().");
    const id = (mode as any).restrictsOutboundTlsSuites() ? FORWARD_SECRET
                                                          : NODE_DEFAULT;
    log.debug("Leaving OutboundTlsProfiles.autoProfileId(). " + id);
    return id;
  }

  // -------------------------------------------------------------------------
  // WHICH PROFILE A CONNECTION GETS. No Entering/Leaving pair on the
  // functions below that say so: once per outbound connection, inside
  // `tls.connect()` and an agent's `getName()`.
  // -------------------------------------------------------------------------

  /**
   * What a connection's options say it dials. The gate has already folded a
   * positional `tls.connect(port, host, options)` into the options.
   *
   * @param options - the options handed to `tls.connect()` or an agent
   * @returns the target
   */
  // A hot path, so no Entering/Leaving pair: once per outbound connection.
  static targetOf(options: Json): Target {
    const o = options || {};
    const host = String(o.host || o.hostname || '').replace(/^\[|\]$/g, '');
    const servername = String(o.servername || '');
    const hostIsAddress = !!OutboundTlsProfiles.addressBits(host);
    const name = OutboundTlsProfiles.asciiName(hostIsAddress ? servername :
                                               (host || servername));
    let address = hostIsAddress ? host : '';
    if (!address && o.lookup && o.lookup.stsPinned) {
      address = String(o.lookup.stsPinned);
    }
    if (!address && o.socket && o.socket.remoteAddress) {
      address = String(o.socket.remoteAddress);
    }
    const path = typeof o.path === 'string' && o.path.charAt(0) === '/' ?
      OutboundTlsProfiles.normalPath(o.path) : null;
    return { host: host, name: name, address: address,
             port: Number(o.port) || 443, path: path };
  }

  /**
   * A request path as a URL prefix rule compares it: the query and fragment
   * dropped, dot segments resolved, percent escapes in upper case.
   *
   * @param path - the path, starting with `/`
   * @returns the normalised path, `/` when it cannot be read
   */
  // A hot path, so no Entering/Leaving pair: once per https request.
  static normalPath(path: string): string {
    let out = '/';
    try {
      out = new URL(String(path).replace(/[?#].*$/, ''), 'https://x.invalid')
        .pathname;
    } catch (e) {
      // A path the URL parser will not take is compared as the root.
      log.debug("Caught in OutboundTlsProfiles.normalPath(): " +
                ((e && e.message) || e));
      out = '/';
    }
    return out.replace(/%[0-9a-f]{2}/gi, function (escape: string) {
      return escape.toUpperCase();
    });
  }

  /**
   * Whether a request path is under a URL prefix rule's path, on a SEGMENT
   * boundary: `/v1` holds `/v1` and `/v1/x`, never `/v1x`; a rule path
   * ending in `/` holds what starts with it.
   *
   * @param rulePath - the rule's normalised path
   * @param path - the request's normalised path
   * @returns true when the rule covers it
   */
  // A hot path, so no Entering/Leaving pair: per URL rule of one origin.
  static underPath(rulePath: string, path: string): boolean {
    if (rulePath === '/' || path === rulePath) {
      return true;
    }
    return path.indexOf(rulePath.charAt(rulePath.length - 1) === '/' ?
      rulePath : rulePath + '/') === 0;
  }

  /**
   * Resolves a target against a table: the most specific rule, or the
   * default.
   *
   * @param target - from `targetOf()`
   * @param table - the table; the one in force where omitted
   * @returns `{ id, profile, matchedBy, rule, generation }`
   */
  // A hot path, so no Entering/Leaving pair: once per outbound connection,
  // and `found()` inside it with it.
  static resolve(target: Target, table?: Json): Json {
    const t = table || OutboundTlsProfiles.table();
    const found = function (id: string, by: string, rule: string): Json {
      return { id: id, profile: t.profiles[id], matchedBy: by, rule: rule,
               generation: t.generation };
    };
    // 1. A URL PREFIX, the longest, for the origin dialled.
    const originHost = target.host ?
      (OutboundTlsProfiles.addressBits(target.host) ?
        (net.isIPv6(target.host.replace(/%.*$/, '')) ?
          '[' + target.host + ']' : target.host) :
        OutboundTlsProfiles.asciiName(target.host)) : '';
    if (originHost) {
      let origin = '';
      try {
        origin = new URL('https://' + originHost +
                         (target.port === 443 ? '' : ':' + target.port))
          .origin;
      } catch (e) {
        // A host the URL parser will not take has no origin to match.
        log.debug("Caught in OutboundTlsProfiles.resolve(): " +
                  ((e && e.message) || e));
        origin = '';
      }
      const list = origin ? t.urls[origin] : null;
      if (list) {
        for (let i = 0; i < list.length; i += 1) {
          const rule = list[i];
          if (target.path === null ? rule.path === '/' :
            OutboundTlsProfiles.underPath(rule.path, target.path)) {
            return found(rule.profile, 'url', rule.target);
          }
        }
      }
    }
    // 2. AN EXACT HOST: the name, then the address.
    if (target.name && t.hosts['dns:' + target.name]) {
      return found(t.hosts['dns:' + target.name], 'host', target.name);
    }
    const bits = target.address ?
      OutboundTlsProfiles.addressBits(target.address) : null;
    if (bits) {
      const key = 'ip:' + bits.family + ':' + bits.bits.toString(16);
      if (t.hosts[key]) {
        return found(t.hosts[key], 'host', target.address);
      }
    }
    // 3. A DOMAIN SUFFIX, the longest: every label boundary of the name.
    if (target.name) {
      let at = target.name.indexOf('.');
      while (at >= 0) {
        const suffix = target.name.slice(at);
        if (t.domains[suffix]) {
          return found(t.domains[suffix], 'domain', suffix);
        }
        at = target.name.indexOf('.', at + 1);
      }
    }
    // 4. A CIDR, the longest prefix configured.
    if (bits) {
      const lengths = t.lengths[bits.family];
      for (let i = 0; i < lengths.length; i += 1) {
        const key = OutboundTlsProfiles.networkKey(bits.family, bits.bits,
                                                   lengths[i]);
        if (t.cidrs[key]) {
          return found(t.cidrs[key], 'cidr', key);
        }
      }
    }
    // 5. THE DEFAULT.
    const dflt = t.defaultProfile === AUTO ?
      OutboundTlsProfiles.autoProfileId() : t.defaultProfile;
    return found(dflt, 'default', t.defaultProfile);
  }

  /**
   * The pool key part an https agent adds (`OutboundTls.installGate()`), so
   * a socket made under one profile is never lent to a request another
   * profile governs.
   *
   * @param options - the agent's options for the request
   * @returns `otp=<profile id>@<generation>`
   */
  // A hot path, so no Entering/Leaving pair: inside an agent's getName().
  static poolKeyOf(options: Json): string {
    try {
      const resolved = OutboundTlsProfiles.resolve(
        OutboundTlsProfiles.targetOf(options));
      return 'otp=' + resolved.id + '@' + resolved.generation;
    } catch (e) {
      log.debug("Caught in OutboundTlsProfiles.poolKeyOf(): " +
                ((e && e.message) || e));
      return 'otp=?';
    }
  }

  // The higher of two protocol versions; '' when neither is set. A hot
  // path, so no Entering/Leaving pair: on every outbound connection.
  private static higherVersion(a: unknown, b: unknown): string {
    const ia = VERSIONS.indexOf(String(a || ''));
    const ib = VERSIONS.indexOf(String(b || ''));
    return ia < 0 && ib < 0 ? '' : VERSIONS[Math.max(ia, ib)];
  }

  // A DIALER'S OWN CIPHER LIST AGAINST THE PROFILE'S (grpc-js hands
  // `GRPC_SSL_CIPHER_SUITES` in). The profile is the policy, so nothing
  // outside it is ever offered; the dialer may know its peer takes only
  // some of it, so what it names is not widened either: the INTERSECTION,
  // in the profile's order, for each protocol on its own — a dialer that
  // names only TLS 1.2 suites keeps the profile's TLS 1.3 suites, and the
  // other way round, because node's one `ciphers` string sets both and a
  // string with no TLS 1.3 name would turn TLS 1.3 off. A list that names
  // OpenSSL keywords (`HIGH`, `!aNULL`) cannot be intersected by name and
  // the profile's list is used. Answers the list, or '' when they share no
  // suite (refused, STS-TLS-0089). A hot path, so no Entering/Leaving pair.
  private static cipherIntersection(own: string, profile: string): string {
    const theirs = String(own).split(':').map(function (s) {
      return s.trim();
    }).filter(Boolean);
    const explicit = theirs.length > 0 && theirs.every(function (s) {
      return /^[A-Za-z0-9]+([-_][A-Za-z0-9]+)+$/.test(s);
    });
    if (!explicit) {
      return profile;
    }
    const is13 = function (s: string): boolean {
      return /^TLS_/.test(s);
    };
    const names13 = theirs.some(is13);
    const names12 = theirs.some(function (s) {
      return !is13(s);
    });
    const kept = profile.split(':').filter(function (s) {
      return is13(s) ? (!names13 || theirs.indexOf(s) >= 0) :
        (!names12 || theirs.indexOf(s) >= 0);
    });
    // Nothing in common for a protocol the dialer named is no suite in
    // common at all: what it named is what it can use.
    const left13 = kept.some(is13);
    const left12 = kept.some(function (s) {
      return !is13(s);
    });
    if ((names13 && !left13 && !names12) || (names12 && !left12 &&
        !names13) || (names12 && names13 && !left12 && !left13)) {
      return '';
    }
    return kept.join(':');
  }

  /**
   * GIVES ONE CONNECTION ITS PROFILE: called by the gate in
   * `OutboundTls.installGate()` with the COPY of the options it made (a
   * dialer that reuses its options object, as ldapjs does, would otherwise
   * see its floor, its anchors and its server name ratchet on every dial).
   * Mutates that copy, before node builds anything from it.
   *
   * What the dialer set is kept where it is the stricter or its own: its
   * `minVersion` is a floor, its `ciphers` are intersected with the
   * profile's, its ALPN list, its server name and its client certificate
   * stay, and the profile's truststore is ADDED to its anchors — to the
   * anchors of its own secure context where it brought one (mysql2).
   * A profile's server name fills in only a dial by address that named
   * none. A DNS host is written as `servername`, because a dialer that
   * passed the key unset makes Node send no name at all. A client
   * certificate fills in only what the dialer left unset.
   *
   * @param options - the gate's copy of the options
   * @returns `{ id, problem, code }`: the profile applied, and a sentence
   *   and its code when the connection is refused — the gate destroys it
   *   before anything is sent
   */
  // A hot path, so no Entering/Leaving pair: once per outbound connection.
  static applyTo(options: Json): Json {
    if (!options || typeof options !== 'object') {
      return { id: '', problem: null, code: '' };
    }
    const resolved = OutboundTlsProfiles.resolve(
      OutboundTlsProfiles.targetOf(options));
    const profile = resolved.profile;
    if (!profile) {
      return { id: resolved.id, problem: null, code: '' };
    }
    const key = profile.id + '@' + resolved.generation;
    // Inside the hot path, so no Entering/Leaving pair.
    const refuse = function (why: string, code: string): Json {
      OutboundTlsProfiles.noteState(key, why, code);
      return { id: resolved.id, problem: why, code: code };
    };
    const set = profile.options;
    if (set.ciphers) {
      options.ciphers = options.ciphers ?
        OutboundTlsProfiles.cipherIntersection(options.ciphers, set.ciphers) :
        set.ciphers;
      if (!options.ciphers) {
        return refuse('the dialer\'s own cipher list and profile "' +
          profile.id + '" share no suite', 'STS-TLS-0089');
      }
    }
    const floor = OutboundTlsProfiles.higherVersion(options.minVersion,
                                                    set.minVersion);
    if (floor) {
      options.minVersion = floor;
    }
    // THE CEILING: the lower of the dialer's and the profile's. A dialer's
    // FLOOR above the profile's ceiling raises the ceiling — the connection
    // is the dialer's protocol (the cell channel's TLS 1.3) and would
    // complete no handshake otherwise — but a dialer's own ceiling below the
    // profile's floor is refused by name (STS-TLS-0090), where OpenSSL
    // would answer with an error that names neither.
    const ownMax = options.maxVersion ? String(options.maxVersion) : '';
    let ceiling = set.maxVersion || '';
    if (ownMax) {
      ceiling = !ceiling || VERSIONS.indexOf(ownMax) <
        VERSIONS.indexOf(ceiling) ? ownMax : ceiling;
    }
    if (ceiling && floor &&
        VERSIONS.indexOf(ceiling) < VERSIONS.indexOf(floor)) {
      if (ownMax && VERSIONS.indexOf(ownMax) < VERSIONS.indexOf(floor)) {
        return refuse('the dialer asks for at most ' + ownMax +
          ' and profile "' + profile.id + '" for at least ' + floor,
          'STS-TLS-0090');
      }
      ceiling = floor;
    }
    if (ceiling) {
      options.maxVersion = ceiling;
    }
    if (set.ecdhCurve) {
      options.ecdhCurve = set.ecdhCurve;
    }
    if (set.sigalgs) {
      options.sigalgs = set.sigalgs;
    }
    if (profile.renegotiation === false) {
      options.secureOptions = (Number(options.secureOptions) || 0) |
        stsCrypto.TLS_NO_RENEGOTIATION;
    }
    if (profile.sessionResumption === false) {
      delete options.session;
    }
    // A profile name fills in only where the dialer named none and the
    // host is not a DNS name. Node verifies `servername` and does not
    // fall back to `host` when the key was passed unset, so a DNS host
    // is written as `servername`. An address has no name of its own,
    // which is what the profile's name is for.
    if (profile.servername && !options.servername) {
      const host = String(options.host || options.hostname || '')
        .replace(/^\[|\]$/g, '');
      if (!host || OutboundTlsProfiles.addressBits(host)) {
        options.servername = profile.servername;
      } else {
        options.servername = host;
      }
    }
    if (profile.alpn.length && !options.ALPNProtocols) {
      options.ALPNProtocols = profile.alpn.slice();
    }
    const material = OutboundTlsProfiles.materialFor(profile, key);
    if (material.problem) {
      return refuse(material.problem, 'STS-TLS-0086');
    }
    const ownContext = !!options.secureContext;
    const addsCertificate = !!material.cert && !options.cert &&
      !options.pfx && !(ownContext && OutboundTlsProfiles.contextHasKey(
        options.secureContext));
    const addsAnchors = material.pems.length > 0 &&
      options.rejectUnauthorized !== false;
    if (ownContext) {
      OutboundTlsProfiles.rebuildContext(options, profile, key, material,
                                         addsCertificate, addsAnchors);
    } else if (addsCertificate || addsAnchors) {
      OutboundTlsProfiles.buildContext(options, key, material,
                                       addsCertificate, addsAnchors);
    }
    OutboundTlsProfiles.noteState(key, '', '');
    return { id: resolved.id, problem: null, code: '' };
  }

  // ---- WHAT A PROFILE ADDS, KEPT PER (profile, generation) ----------------
  //
  // A truststore's certificates and a client certificate's files are read
  // ONCE per profile and generation and kept for `MATERIAL_TTL_MS`, so a
  // replaced file or a changed truststore is in force within a minute,
  // where reading them on every handshake was a synchronous file read and a
  // directory walk per connection. The secure contexts built from them are
  // kept too, keyed by everything they were built from. Both caches are
  // bounded and emptied whole when full: a handful of profiles, each with
  // a handful of dialers, is what a process holds.
  private static readonly material = new Map<string, Json>();
  private static readonly contexts = new Map<string, object>();
  private static readonly objectIds = new WeakMap<object, number>();
  private static readonly stringIds = new Map<string, number>();
  private static nextId = 1;
  // Which profiles are refusing connections, so the refusal and the
  // recovery are each logged once (STS-TLS-0086, 0089, 0090).
  private static readonly refusing = new Map<string, string>();

  // A truststore's anchors and a client certificate's files for one profile
  // in one generation. A hot path, so no Entering/Leaving pair: once per
  // connection, a map lookup but for the first in a minute.
  private static materialFor(profile: Json, key: string): Json {
    const now = Date.now();
    const kept = OutboundTlsProfiles.material.get(key);
    if (kept && now - kept.at < MATERIAL_TTL_MS) {
      return kept;
    }
    const out: Json = { at: now, version: OutboundTlsProfiles.nextId++,
                        pems: [], cert: '', key: '', problem: null };
    if (profile.truststore) {
      const anchors = OutboundTlsProfiles.truststorePems(profile.truststore);
      out.problem = anchors.problem;
      out.pems = anchors.pems;
    }
    if (!out.problem && profile.certificateFile) {
      try {
        const files = require('./outbound_tls');
        out.cert = files.readNamedFile(profile.certificateFile);
        out.key = files.readNamedFile(profile.privateKeyFile);
      } catch (e) {
        log.debug("Caught in OutboundTlsProfiles.materialFor(): " +
                  ((e && e.message) || e));
        out.problem = 'the client certificate of profile "' + profile.id +
          '" could not be read';
      }
    }
    if (OutboundTlsProfiles.material.size >= CACHE_LIMIT) {
      OutboundTlsProfiles.material.clear();
    }
    OutboundTlsProfiles.material.set(key, out);
    return out;
  }

  // An identity for a value a context is built from: an object by identity,
  // a string by its text (bounded), anything else as itself. A hot path,
  // so no Entering/Leaving pair.
  private static idOf(value: unknown): string {
    if (value === undefined || value === null) {
      return '-';
    }
    if (typeof value === 'object') {
      let id = OutboundTlsProfiles.objectIds.get(value as object);
      if (!id) {
        id = OutboundTlsProfiles.nextId++;
        OutboundTlsProfiles.objectIds.set(value as object, id);
      }
      return 'o' + id;
    }
    if (typeof value === 'string') {
      let id = OutboundTlsProfiles.stringIds.get(value);
      if (!id) {
        if (OutboundTlsProfiles.stringIds.size >= CACHE_LIMIT) {
          OutboundTlsProfiles.stringIds.clear();
          OutboundTlsProfiles.contexts.clear();
        }
        id = OutboundTlsProfiles.nextId++;
        OutboundTlsProfiles.stringIds.set(value, id);
      }
      return 's' + id;
    }
    return String(value);
  }

  // A secure context from a cache, or built and kept. A hot path, so no
  // Entering/Leaving pair.
  private static cachedContext(cacheKey: string, args: Json): object {
    let made = OutboundTlsProfiles.contexts.get(cacheKey);
    if (!made) {
      if (OutboundTlsProfiles.contexts.size >= CACHE_LIMIT) {
        OutboundTlsProfiles.contexts.clear();
      }
      made = tls.createSecureContext(args);
      OutboundTlsProfiles.contexts.set(cacheKey, made);
    }
    return made;
  }

  // Whether a dialer's own context was built with a key of its own.
  private static contextHasKey(context: object): boolean {
    const args = OutboundTlsProfiles.contextArgs.get(context);
    return !!(args && (args.key || args.pfx || args.cert));
  }

  // A dialer with no context of its own, given a truststore or a client
  // certificate: ONE context, built from every option node would have built
  // one from, kept per profile and per what the dialer passed. A hot path,
  // so no Entering/Leaving pair.
  private static buildContext(options: Json, key: string, material: Json,
                              addsCertificate: boolean,
                              addsAnchors: boolean): void {
    const args: Json = {};
    const parts = [key, String(material.version), String(addsCertificate),
                   String(addsAnchors)];
    CONTEXT_FIELDS.forEach(function (name) {
      if (options[name] !== undefined) {
        args[name] = options[name];
      }
      parts.push(OutboundTlsProfiles.idOf(options[name]));
    });
    if (addsCertificate) {
      args.cert = material.cert;
      args.key = material.key;
    }
    if (addsAnchors) {
      args.ca = (args.ca === undefined || args.ca === null ?
        require('./truststores').Truststores.systemPems() :
        [].concat(args.ca)).concat(material.pems);
    }
    options.secureContext = OutboundTlsProfiles.cachedContext(
      parts.join('|'), args);
  }

  // A context a dialer built itself (mysql2), built again with the
  // profile's options, once per context, profile and material: node takes
  // no protocol option beside a `secureContext`. THE ANCHORS ARE THE
  // CONTEXT'S OWN (the database's CA), the profile's added to them, and
  // node's store only where the context named none. A context built before
  // the gate was installed cannot be read and is left as it is.
  private static readonly contextArgs = new WeakMap<object, Json>();

  /**
   * Remembers what a secure context was built from, so it can be built
   * again under a profile. Called by `OutboundTls.installGate()`'s
   * `createSecureContext` wrapper.
   *
   * @param context - the context made
   * @param args - what it was made from
   */
  // A hot path, so no Entering/Leaving pair: on every secure context this
  // process builds.
  static rememberContext(context: object, args: Json): void {
    if (context && args && typeof args === 'object') {
      OutboundTlsProfiles.contextArgs.set(context, args);
    }
  }

  // A hot path, so no Entering/Leaving pair: once per connection handed a
  // context of its own.
  private static rebuildContext(options: Json, profile: Json, key: string,
                                material: Json, addsCertificate: boolean,
                                addsAnchors: boolean): void {
    const context = options.secureContext;
    const args = OutboundTlsProfiles.contextArgs.get(context);
    if (!args || (profile.nodeDefault && !addsAnchors && !addsCertificate)) {
      return;
    }
    const merged = Object.assign({}, args);
    ['ciphers', 'minVersion', 'maxVersion', 'ecdhCurve', 'sigalgs',
     'secureOptions'].forEach(function (name) {
      if (options[name] !== undefined) {
        merged[name] = options[name];
      }
    });
    if (addsCertificate) {
      merged.cert = material.cert;
      merged.key = material.key;
    }
    if (addsAnchors) {
      merged.ca = (args.ca === undefined || args.ca === null ?
        require('./truststores').Truststores.systemPems() :
        [].concat(args.ca)).concat(material.pems);
    }
    options.secureContext = OutboundTlsProfiles.cachedContext(
      ['ctx', OutboundTlsProfiles.idOf(context), key,
       String(material.version), String(addsCertificate), String(addsAnchors),
       OutboundTlsProfiles.idOf(merged.ciphers),
       OutboundTlsProfiles.idOf(merged.minVersion),
       OutboundTlsProfiles.idOf(merged.maxVersion),
       String(merged.secureOptions)].join('|'), merged);
  }

  // A profile refusing connections, and recovering, each logged ONCE: a
  // line per refused connection is what a partner retrying every second
  // would turn into. A hot path, so no Entering/Leaving pair.
  private static noteState(key: string, why: string, code: string): void {
    const was = OutboundTlsProfiles.refusing.get(key);
    if (why) {
      if (was !== why) {
        OutboundTlsProfiles.refusing.set(key, why);
        log.warn(errorCodes.tag(code === 'STS-TLS-0089' ? 'STS-TLS-0089' :
          code === 'STS-TLS-0090' ? 'STS-TLS-0090' : 'STS-TLS-0086') +
          'outbound TLS: connections under profile ' + key.split('@')[0] +
          ' are refused before anything is sent: ' + why + '. Said again ' +
          'only when this changes.');
      }
      return;
    }
    if (was !== undefined) {
      OutboundTlsProfiles.refusing.delete(key);
      log.info('outbound TLS: connections under profile ' +
               key.split('@')[0] + ' are made again.');
    }
  }

  /**
   * A named truststore's anchors, as a profile names one: the service's
   * (the default realm's) truststores, which a process setting can name.
   *
   * @param name - the truststore
   * @returns `{ pems, problem }`
   */
  static truststorePems(name: string): { pems: string[];
                                         problem: string | null } {
    log.debug("Entering OutboundTlsProfiles.truststorePems(). " + name);
    try {
      const realms = require('./realms');
      const got = require('./truststores').pemsOf(realms.DEFAULT_ID, name);
      if (got.problem) {
        log.debug("Leaving OutboundTlsProfiles.truststorePems(). Problem.");
        return { pems: [], problem: 'the truststore "' + name + '" could ' +
                 'not be used: ' + got.problem };
      }
      log.debug("Leaving OutboundTlsProfiles.truststorePems().");
      return { pems: got.pems, problem: null };
    } catch (e) {
      log.debug("Caught in OutboundTlsProfiles.truststorePems(): " +
                ((e && e.message) || e));
      log.debug("Leaving OutboundTlsProfiles.truststorePems(). Unread.");
      return { pems: [], problem: 'the truststore "' + name + '" could ' +
               'not be read' };
    }
  }

  // -------------------------------------------------------------------------
  // THE WRITE RULE: every door (the console, `/admin-api`, a restored value)
  // is judged with the whole state the write would leave, so no order of
  // writes reaches a state no single write could.
  // -------------------------------------------------------------------------
  /**
   * The rule `config.addWriteRule()` is given.
   *
   * @param key - the setting being written
   * @param parsed - its parsed value
   * @param inRealm - a write landing in a realm's overrides; these settings
   *   are the process's, so the realm layer refuses them first
   * @param beside - a companion setting as this write leaves it
   * @returns `{ problem, code }`, or null to allow it
   */
  static writeRule(key: string, parsed: unknown, inRealm: boolean,
                   beside?: (k: string) => unknown): Json {
    log.debug("Entering OutboundTlsProfiles.writeRule(). " + key);
    if ([PROFILES_SETTING, RULES_SETTING, DEFAULT_SETTING].indexOf(key) < 0 ||
        inRealm) {
      log.debug("Leaving OutboundTlsProfiles.writeRule(). Not ours.");
      return null;
    }
    const read = function (k: string): unknown {
      log.debug("Entering read(). " + k);
      log.debug("Leaving read().");
      if (k === key) {
        return parsed;
      }
      return beside ? beside(k) : (config as any).processValue(k);
    };
    const built = OutboundTlsProfiles.compile(read(PROFILES_SETTING),
                                              read(RULES_SETTING),
                                              read(DEFAULT_SETTING));
    let problem = built.problem;
    if (!problem && key === PROFILES_SETTING) {
      problem = OutboundTlsProfiles.usableProblem(built.table);
    }
    log.debug("Leaving OutboundTlsProfiles.writeRule(). " +
              (problem ? problem.code : 'ok'));
    return problem ? { problem: problem.message, code: problem.code } : null;
  }

  // What can only be asked with the service running: a truststore named,
  // and a client certificate's files read and paired.
  private static usableProblem(table: Json): Json {
    log.debug("Entering OutboundTlsProfiles.usableProblem().");
    const ids = Object.keys(table.profiles);
    for (let i = 0; i < ids.length; i += 1) {
      const p = table.profiles[ids[i]];
      if (p.builtIn) {
        continue;
      }
      const where = 'profile "' + p.id + '" in ' + PROFILES_SETTING;
      if (p.truststore) {
        const anchors = OutboundTlsProfiles.truststorePems(p.truststore);
        if (anchors.problem) {
          log.debug("Leaving OutboundTlsProfiles.usableProblem(). Store.");
          return OutboundTlsProfiles.problem(CODES.value, where + ': ' +
            anchors.problem + '.');
        }
      }
      if (p.certificateFile) {
        try {
          const files = require('./outbound_tls');
          tls.createSecureContext({
            cert: files.readNamedFile(p.certificateFile),
            key: files.readNamedFile(p.privateKeyFile) });
        } catch (e) {
          log.debug("Caught in OutboundTlsProfiles.usableProblem(): " +
                    ((e && e.message) || e));
          log.debug("Leaving OutboundTlsProfiles.usableProblem(). Files.");
          return OutboundTlsProfiles.problem(CODES.value, where + ': its ' +
            'certificateFile and privateKeyFile are not a readable ' +
            'certificate and the key that goes with it' +
            (e && e.namedFileRefused ? ' (' + e.message + ')' : '') + '.');
        }
      }
    }
    log.debug("Leaving OutboundTlsProfiles.usableProblem().");
    return null;
  }

  // -------------------------------------------------------------------------
  // WHAT THE CONSOLE AND `/admin-api/listeners` SHOW.
  // -------------------------------------------------------------------------
  /**
   * The profiles, the rules and the default as they are in force here.
   *
   * @returns `{ defaultProfile, defaultInForce, profiles, rules,
   *   definitions }`
   */
  static describe(): Json {
    log.debug("Entering OutboundTlsProfiles.describe().");
    const t = OutboundTlsProfiles.table();
    const profiles = Object.keys(t.profiles).map(function (id) {
      const p = t.profiles[id];
      return {
        id: p.id, label: p.label, builtIn: !!p.builtIn, base: p.base || '',
        minVersion: p.options.minVersion || '',
        maxVersion: p.options.maxVersion || '',
        tls13CipherSuites: p.tls13CipherSuites.slice(),
        tls12Ciphers: p.options.minVersion === 'TLSv1.3' ? [] :
          p.tls12Ciphers.slice(),
        groups: p.groups || '', signatureAlgorithms:
          p.signatureAlgorithms || '',
        sessionResumption: !!p.sessionResumption,
        renegotiation: !!p.renegotiation,
        servername: p.servername, alpn: p.alpn.slice(),
        truststore: p.truststore,
        clientCertificate: !!p.certificateFile,
        nodeDefault: !!p.nodeDefault
      };
    });
    const out = {
      defaultProfile: t.defaultProfile,
      defaultInForce: t.defaultProfile === AUTO ?
        OutboundTlsProfiles.autoProfileId() : t.defaultProfile,
      profiles: profiles,
      rules: t.rules.map(function (r: Json) {
        return { target: r.target, kind: r.kind, profile: r.profile };
      }),
      definitions: {
        profiles: String((config as any).processValue(PROFILES_SETTING) ||
                         ''),
        rules: String((config as any).processValue(RULES_SETTING) || '')
      }
    };
    log.debug("Leaving OutboundTlsProfiles.describe().");
    return out;
  }

  /**
   * The generation of the table in force, for a test watching it change.
   *
   * @returns a number that grows with every compile
   */
  static generation(): number {
    log.debug("Entering OutboundTlsProfiles.generation().");
    log.debug("Leaving OutboundTlsProfiles.generation().");
    return OutboundTlsProfiles.table().generation;
  }
}

config.addWriteRule(OutboundTlsProfiles.writeRule);

export = OutboundTlsProfiles;
