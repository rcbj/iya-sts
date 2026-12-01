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
  stored: 'STS-TLS-0087'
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
const MAX_RULES = 1024;
const MAX_ALPN = 8;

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
// The signature whose compile failed and was logged, so it is said once.
let failedSignature = '';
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
  // '' for what is not a host name.
  static asciiName(name: unknown): string {
    log.debug("Entering OutboundTlsProfiles.asciiName().");
    const text = String(name || '').trim().replace(/\.$/, '').toLowerCase();
    const ascii = text ? url.domainToASCII(text) : '';
    const ok = !!ascii && ascii.length <= 253 &&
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
      return { kind: 'url', origin: parsed.origin,
               path: parsed.pathname || '/',
               key: parsed.origin + (parsed.pathname || '/') };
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
      if (!set(name)) {
        return null;
      }
      const v = one[name];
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
    // THE MAPS, each built whole here and frozen below.
    const urls: { [origin: string]: Json[] } = {};
    const hosts: { [key: string]: string } = {};
    const domains: { [key: string]: string } = {};
    const cidrs: { [key: string]: string } = {};
    const lengths: { 4: number[]; 6: number[] } = { 4: [], 6: [] };
    rules.rules.forEach(function (rule: Json) {
      if (rule.kind === 'url') {
        (urls[rule.origin] = urls[rule.origin] || []).push(
          { path: rule.path, profile: rule.profile, target: rule.target });
      } else if (rule.kind === 'host') {
        hosts[rule.key] = rule.profile;
      } else if (rule.kind === 'domain') {
        domains[rule.key] = rule.profile;
      } else {
        cidrs[rule.key] = rule.profile;
        const list = lengths[rule.family as 4 | 6];
        if (list.indexOf(rule.length) < 0) {
          list.push(rule.length);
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
   * the built-in profiles alone, and is logged once (STS-TLS-0087).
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
    log.debug("Entering OutboundTlsProfiles.table(). Compiling.");
    const built = OutboundTlsProfiles.compile(profilesRaw, rulesRaw,
                                              dfltRaw);
    if (built.table) {
      held = { signature: signature, table: built.table };
      log.debug("Leaving OutboundTlsProfiles.table(). Built.");
      return built.table;
    }
    if (failedSignature !== signature) {
      failedSignature = signature;
      log.error(errorCodes.tag('STS-TLS-0087') + 'outbound TLS: the stored ' +
                'profiles, rules or default do not compile, so ' +
                (held ? 'the table compiled before them stays in force'
                      : 'only the built-in profiles and auto are in force') +
                ': ' + built.problem.message);
    }
    if (!held) {
      held = { signature: '', table: OutboundTlsProfiles.compile('', '',
        AUTO).table };
    }
    log.debug("Leaving OutboundTlsProfiles.table(). Kept.");
    return held.table;
  }

  /**
   * Which profile `auto` is in the ambient realm.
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
  // WHICH PROFILE A CONNECTION GETS. No Entering/Leaving pair on the three
  // below: once per outbound connection, inside `tls.connect()` and an
  // agent's `getName()`.
  // -------------------------------------------------------------------------

  /**
   * What a connection's options say it dials.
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
      o.path : null;
    return { host: host, name: name, address: address,
             port: Number(o.port) || 443, path: path };
  }

  /**
   * Resolves a target against a table: the most specific rule, or the
   * default.
   *
   * @param target - from `targetOf()`
   * @param table - the table; the one in force where omitted
   * @returns `{ id, profile, matchedBy, rule, generation }`
   */
  // A hot path, so no Entering/Leaving pair: once per outbound connection.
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
            target.path.indexOf(rule.path) === 0) {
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
   * @returns `otp=<profile id>`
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
  // path, so no Entering/Leaving pair: twice per outbound connection.
  private static higherVersion(a: unknown, b: unknown): string {
    const ia = VERSIONS.indexOf(String(a || ''));
    const ib = VERSIONS.indexOf(String(b || ''));
    return ia < 0 && ib < 0 ? '' : VERSIONS[Math.max(ia, ib)];
  }

  /**
   * GIVES ONE CONNECTION ITS PROFILE: called by the gate in
   * `OutboundTls.installGate()` with the options `tls.connect()` was
   * handed, before node builds anything from them. Mutates `options`.
   *
   * What the caller set is kept where it is the stricter or the caller's
   * own: its `minVersion` is a floor, its ALPN list and its client
   * certificate stay, and the profile's truststore is added to its anchors.
   * Anything else the profile names replaces the caller's.
   *
   * @param options - the options object
   * @returns `{ id, problem }`: the profile applied, and a sentence when a
   *   truststore or a client certificate it names could not be used — the
   *   caller destroys the socket before anything is sent
   */
  // A hot path, so no Entering/Leaving pair: once per outbound connection.
  static applyTo(options: Json): Json {
    if (!options || typeof options !== 'object') {
      return { id: '', problem: null };
    }
    const resolved = OutboundTlsProfiles.resolve(
      OutboundTlsProfiles.targetOf(options));
    const profile = resolved.profile;
    if (!profile) {
      return { id: resolved.id, problem: null };
    }
    const set = profile.options;
    const floor = OutboundTlsProfiles.higherVersion(options.minVersion,
                                                    set.minVersion);
    if (set.ciphers) {
      options.ciphers = set.ciphers;
    }
    if (floor) {
      options.minVersion = floor;
    }
    if (set.maxVersion) {
      // A caller's floor above the profile's ceiling wins: the connection
      // is the caller's protocol, and it would complete no handshake.
      options.maxVersion = OutboundTlsProfiles.higherVersion(set.maxVersion,
                                                             floor);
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
    if (profile.servername) {
      options.servername = profile.servername;
    }
    if (profile.alpn.length && !options.ALPNProtocols) {
      options.ALPNProtocols = profile.alpn.slice();
    }
    let problem: string | null = null;
    if (profile.certificateFile && !options.cert && !options.pfx) {
      try {
        const files = require('./outbound_tls');
        options.cert = files.readNamedFile(profile.certificateFile);
        options.key = files.readNamedFile(profile.privateKeyFile);
      } catch (e) {
        log.debug("Caught in OutboundTlsProfiles.applyTo(): " +
                  ((e && e.message) || e));
        problem = 'the client certificate of profile "' + profile.id +
          '" could not be read';
      }
    }
    if (!problem && profile.truststore &&
        options.rejectUnauthorized !== false) {
      const anchors = OutboundTlsProfiles.truststorePems(profile.truststore);
      if (anchors.problem) {
        problem = anchors.problem;
      } else if (anchors.pems.length) {
        const base = options.ca === undefined || options.ca === null ?
          require('./truststores').Truststores.systemPems() :
          [].concat(options.ca);
        options.ca = base.concat(anchors.pems);
      }
    }
    if (options.secureContext) {
      OutboundTlsProfiles.rebuildContext(options, profile);
    }
    return { id: resolved.id, problem: problem };
  }

  // A context a dialer built itself (mysql2), built again with the
  // profile's options, once per context and profile: node takes no
  // protocol option beside a `secureContext`.
  private static readonly contextArgs = new WeakMap<object, Json>();
  private static readonly rebuilt = new WeakMap<object, Map<string, object>>();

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
  private static rebuildContext(options: Json, profile: Json): void {
    const context = options.secureContext;
    const args = OutboundTlsProfiles.contextArgs.get(context);
    if (!args || profile.nodeDefault && !profile.truststore) {
      return;
    }
    let byProfile = OutboundTlsProfiles.rebuilt.get(context);
    if (!byProfile) {
      byProfile = new Map<string, object>();
      OutboundTlsProfiles.rebuilt.set(context, byProfile);
    }
    const key = profile.id + '@' + OutboundTlsProfiles.table().generation;
    let made = byProfile.get(key);
    if (!made) {
      const merged = Object.assign({}, args);
      ['ciphers', 'minVersion', 'maxVersion', 'ecdhCurve', 'sigalgs',
       'secureOptions', 'ca'].forEach(function (name) {
        if (options[name] !== undefined) {
          merged[name] = options[name];
        }
      });
      made = tls.createSecureContext(merged);
      byProfile.set(key, made);
    }
    options.secureContext = made;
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
