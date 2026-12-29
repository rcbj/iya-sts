// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: common/outbound_tls.ts
//
// ===========================================================================
// THE TRANSPORT POLICY OF EVERY OUTBOUND REQUEST THIS SERVICE MAKES TO AN
// ADDRESS SOMEBODY ELSE ANSWERS (#171, 2026-09-23): may it be plain http, and
// is the certificate of whoever answers verified.
//
// Four families send something across the network, each to an address a
// caller registered or an administrator configured: GNAP's push interaction
// finish (`gnap/gnap_http.ts`), SSF push delivery (`ssf/ssf_http.ts`),
// federation's back channels and the fetches that borrow its policy
// (`federation/federation_http.ts`), and the XACML PEP nudge
// (`xacml/xacml_pep_http.ts`). Each had ONE boolean — `…AllowInsecure` — that
// allowed plain http AND turned certificate verification off for every https
// request it covered, and product mode honoured it: with
// `gnap.pushAllowInsecure` on, a push to a registered `https://` finish URI
// went to whoever answered the TLS handshake. What travels is an interaction
// reference, a Security Event Token beside the receiver's own
// `authorization_header`, a client secret and an authorization code, and a
// "repository changed" nudge.
//
// **EACH SWITCH IS NOW THREE SETTINGS, AND NONE OF THEM IS THE OLD ONE.**
//
//   * `<family>…AllowHttp` — plain http. Development: any host, while it is
//     on. Product: REFUSED (`mode.dialsPlainHttpOutbound()`), except where the
//     family's own specification names loopback — GNAP only, RFC 9635 section
//     2.5.2.1, the rule `STS-GNAP-0103` already applied at grant time.
//   * `<family>…SkipTlsVerification` — certificate verification off.
//     DEVELOPMENT ONLY (`mode.skipsOutboundTlsVerification()`): honoured there
//     with a warning on every request; in product it is IGNORED, logged ONCE
//     per setting per process with the family's code, and refused on write
//     (`common/config.js`, the `onlyWhile` marker, STS-CORE-0103). RFC 9635
//     section 11.1, RFC 8935 and BCP 195 (RFC 9325) all require the peer to
//     be authenticated, and none of them admits an unverified one.
//   * `<family>…CaFile` — a PEM file of CA certificates the peer may chain to,
//     BESIDE node's own store (`tls.rootCertificates`), which is what product
//     uses to reach a private CA with verification ON. A file that cannot be
//     read, or holds no certificate, REFUSES the request (STS-CORE-0104)
//     rather than falling back to node's store: the operator named a trust
//     anchor, and a request made without it would fail later with a
//     certificate error that names neither the file nor the setting.
//
// **THE OLD KEYS ARE GONE, WITH NO SHIM**: `common/config.js`'s
// `REPLACED_SETTINGS` refuses to start while an appconfig file or the
// environment still names one, and says what replaced it.
//
// ---------------------------------------------------------------------------
// WHY ONE MODULE, AND WHY HERE.
//
// Four copies of this decision were four places for "is the certificate
// checked" to be answered differently — `saml/sp_metadata.ts` already had one
// that applied the old switch to the scheme and not to the certificate, the
// opposite half from its neighbour. rcbj's rule is that crypto, PKI and TLS
// code lives in a shared module rather than a feature-local helper, so the
// policy is here in `common/`, where no protocol family owns it; each family
// keeps its own settings, its own codes and its own sentences, and hands them
// in as an `OutboundFamily`. `federation/federation_http.ts` would have been
// the other candidate — it already takes `opts.ca` — but GNAP, SSF and XACML
// requiring the FEDERATION module for their transport would have been a
// dependency pointing across three directories for no reason but proximity.
//
// **NO CACHE OF THE CA FILE.** It is read on every request that uses it. A
// TLS handshake costs orders of magnitude more than reading a few kilobytes,
// and a file replaced on disk is then in force for the very next request with
// nothing to invalidate — which is the property an operator rotating a CA
// wants, and the one a memoised copy would take away.
//
// **"LOGGED ONCE" IS PER PROCESS AND PER SETTING**: a set of at most five
// names (the four families' and the kubelet's), so it is bounded by
// construction and is not a cache in `common/cache_registry.js`'s sense.
//
// A LIBRARY (rule 3), and a UTILITY CLASS OF STATIC METHODS (`common/html.ts`'s
// shape): it holds no state worth an instance and registers nothing. It
// requires `helpers`, `config`, `mode` and `error_codes`, all libraries every
// caller has already loaded, and node's own `fs`, `https` and `tls`, so it
// cannot close a cycle. `outbound_tls_profiles.ts` (ASVS 5.0.0 12.1.2), which
// the gate below asks what every connection offers, is required lazily.
// ===========================================================================

import fs = require('fs');
import https = require('https');
import net = require('net');
import tls = require('tls');
import helpers = require('./helpers');
import config = require('./config');
import mode = require('./mode');
import errorCodes = require('./error_codes');
// THE PATH RULES (#201): what OpenSSL verified is asked them too, in the host
// check below. A leaf library that requires nothing of this one.
import pki = require('./pki');

// What a family hands in: its three settings, what it calls the request in a
// sentence, whether product admits plain http to loopback, and its two codes.
interface OutboundFamily {
  what: string;
  allowHttpKey: string;
  skipTlsKey: string;
  caFileKey: string;
  loopbackHttpInProduct: boolean;
  httpRefusedCode: string;
  skipIgnoredCode: string;
}

// The seams `readNamedFile()` reads through (#2247). Each is optional and
// the default is node's own: `fs` an fs-like module (a caller's injected one,
// so its tests' fakes keep working), `beforeOpen` called after the path check
// and before the open (where a test swaps the path for a link out of the
// directories), and `descriptorLink` the path the kernel holds for an open
// descriptor (`/proc/self/fd/<fd>`; throwing means there is no such view).
interface NamedFileSeams {
  fs?: any;
  beforeOpen?: (file: string) => void;
  descriptorLink?: (fd: number) => string;
}

// The answer about plain http. `errorCode` is set only for the product-mode
// refusal; a refusal because the setting is off is the family's own URL
// refusal and carries the family's existing code.
interface HttpVerdict {
  ok: boolean;
  why: string;
  errorCode: string;
}

// The answer about TLS: the options to hand node, or why the request is not
// to be made.
interface TlsVerdict {
  ok: boolean;
  why: string;
  errorCode: string;
  rejectUnauthorized: boolean;
  ca?: string[];
  skipped: boolean;
  checkServerIdentity?: (host: string, cert: any) => Error | undefined;
}

// Where an https agent records the profile table's generation it last swept
// its idle sockets for (`sweepAgent()`).
const SWEPT = Symbol('stsOutboundTlsSwept');
// Where an https agent's options carry the profile part of their pool key,
// fixed when the request is first named.
const POOL_KEY = Symbol('stsOutboundTlsPoolKey');

// The code a refused write of a development-only setting carries; it is
// raised in `common/config.js`, beside the marker.
const CA_FILE_CODE = 'STS-CORE-0104';

const CERTIFICATE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

/**
 * The transport policy of every outbound request to an address somebody else
 * answers: whether it may be plain http, and whether the certificate of whoever
 * answers is verified.
 *
 * Each family has three settings (allow http, skip verification, a CA file);
 * product mode refuses plain http and ignores a switch that skips verification.
 */
class OutboundTls {
  // What each context built in this process names as its CA (#1360).
  private static contextAnchors = new WeakMap<object, unknown>();

  /**
   * The error code of a CA file setting that names an unusable file:
   * `STS-CORE-0104`.
   */
  static readonly CA_FILE_CODE = CA_FILE_CODE;

  // Settings whose ignored value has already been logged in this process.
  private static readonly announced = new Set<string>();

  // localhost, 127.0.0.0/8 and ::1 — the addresses a request to which does
  // not leave this host.
  /**
   * Tells whether a host name is a loopback address: localhost, 127.0.0.0/8 or
   * ::1.
   *
   * @param hostname - the host name, IPv6 brackets allowed
   * @returns true for a loopback address
   */
  static isLoopbackHost(hostname: unknown): boolean {
    helpers.log.debug("Entering OutboundTls.isLoopbackHost().");
    const host = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
    const loopback = host === 'localhost' || host === '::1' ||
      /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
    helpers.log.debug("Leaving OutboundTls.isLoopbackHost(). " + loopback);
    return loopback;
  }

  // -------------------------------------------------------------------------
  // MAY THIS http:// URL BE DIALLED? Asked only for a URL whose scheme is
  // http; https never reaches it.
  // -------------------------------------------------------------------------
  /**
   * Decides whether an http:// URL may be dialled for a family.
   *
   * Development allows any host while the family's setting is on; product
   * refuses, except a loopback host for a family that allows one.
   *
   * @param family - the family's settings and error codes
   * @param hostname - the URL's host
   * @returns `{ ok, why, errorCode }`
   */
  static httpVerdict(family: OutboundFamily, hostname: unknown): HttpVerdict {
    const log = helpers.log;
    log.debug("Entering OutboundTls.httpVerdict(). " + family.allowHttpKey);
    if (!config.value(family.allowHttpKey)) {
      log.debug("Leaving OutboundTls.httpVerdict(). The setting is off.");
      return { ok: false, errorCode: '',
               why: 'it is an http:// URL and ' + family.allowHttpKey +
                    ' is off' };
    }
    if (mode.dialsPlainHttpOutbound()) {
      log.debug("Leaving OutboundTls.httpVerdict(). Development.");
      return { ok: true, why: '', errorCode: '' };
    }
    if (family.loopbackHttpInProduct && OutboundTls.isLoopbackHost(hostname)) {
      log.debug("Leaving OutboundTls.httpVerdict(). Loopback, allowed.");
      return { ok: true, why: '', errorCode: '' };
    }
    log.debug("Leaving OutboundTls.httpVerdict(). Refused in product.");
    return { ok: false, errorCode: family.httpRefusedCode,
             why: 'it is an http:// URL, and this realm is in product mode ' +
                  '(global.mode=product), where ' + family.what + ' goes ' +
                  'over https' + (family.loopbackHttpInProduct
                    ? ' unless it is to a loopback address'
                    : ' only') + ' whatever ' + family.allowHttpKey +
                  ' says' };
  }

  // -------------------------------------------------------------------------
  // IS CERTIFICATE VERIFICATION TO BE SKIPPED? True only when the setting is
  // on AND the mode allows it. In product a setting that is on is ignored and
  // said ONCE, with the code the caller names. Exported separately from
  // `tlsVerdict()` for SPIRE's kubelet, whose setting is not a family's.
  // -------------------------------------------------------------------------
  /**
   * Tells whether certificate verification is to be skipped: only when the
   * setting is on and the mode allows it.
   *
   * In product a setting that is on is ignored, and said once per process with
   * the code given.
   *
   * @param settingKey - the setting that asks to skip verification
   * @param ignoredCode - the error code logged when product ignores it
   * @param what - what is being sent, for the log line
   * @returns true when verification is skipped
   */
  static skipsVerification(settingKey: string, ignoredCode: string,
                           what: string): boolean {
    const log = helpers.log;
    log.debug("Entering OutboundTls.skipsVerification(). " + settingKey);
    if (!config.value(settingKey)) {
      log.debug("Leaving OutboundTls.skipsVerification(). Off.");
      return false;
    }
    if (mode.skipsOutboundTlsVerification()) {
      log.debug("Leaving OutboundTls.skipsVerification(). Development: yes.");
      return true;
    }
    if (!OutboundTls.announced.has(settingKey)) {
      OutboundTls.announced.add(settingKey);
      log.warn(errorCodes.tag(ignoredCode) + 'outbound: ' + settingKey +
               ' is on and is IGNORED, because this realm is in product ' +
               'mode (global.mode=product): ' + what + ' verifies the ' +
               'certificate of whoever answers. Name a private CA in the ' +
               'family\'s CA file setting instead. Said once per process.');
    }
    log.debug("Leaving OutboundTls.skipsVerification(). Product: ignored.");
    return false;
  }

  // -------------------------------------------------------------------------
  // THE TLS OPTIONS FOR ONE REQUEST to `origin` (for the log line). Never
  // throws; a CA file that cannot be used is `ok: false` with a sentence.
  // -------------------------------------------------------------------------
  /**
   * Builds the TLS options for one request of a family: verification skipped,
   * node's store, or node's store plus the family's CA file.
   *
   * Never throws; an unusable CA file is `ok: false` with a sentence.
   *
   * @param family - the family's settings and error codes
   * @param origin - where the request goes, for the log line
   * @returns `{ ok, why, errorCode, rejectUnauthorized, skipped }`, with `ca`
   * and `checkServerIdentity` where verifying
   */
  static tlsVerdict(family: OutboundFamily, origin: string): TlsVerdict {
    const log = helpers.log;
    log.debug("Entering OutboundTls.tlsVerdict(). " + origin);
    if (OutboundTls.skipsVerification(family.skipTlsKey,
                                      family.skipIgnoredCode, family.what)) {
      // Every such request, not only the setting: a check disabled six
      // months ago and forgotten is the worst kind of leftover.
      log.warn('outbound: ' + family.what + ' to ' + origin + ' is sent ' +
               'WITHOUT verifying the certificate of whoever answers, ' +
               'because ' + family.skipTlsKey + ' is on (development mode ' +
               'only).');
      log.debug("Leaving OutboundTls.tlsVerdict(). Skipped.");
      return { ok: true, why: '', errorCode: '', rejectUnauthorized: false,
               skipped: true };
    }
    // WHAT THE FAMILY'S USE CASE TRUSTS (#2118): unassigned, node's store and
    // the family's CA file, exactly as before; assigned, its truststores.
    // Under paranoid PKI mode the realm's signer truststore is added either
    // way — until #2118 a family that named a CA file lost it, which was the
    // defect the inventory found.
    const useCase = OutboundTls.useCaseOf(family);
    const resolved = OutboundTls.truststores().caFor(useCase,
      { context: { purpose: 'tls-server-outbound' } });
    if (resolved.problems.length) {
      const why = resolved.problems[0].why;
      log.warn(errorCodes.tag(CA_FILE_CODE) + 'outbound: ' + family.what +
               ' to ' + origin + ' was not sent: ' + why);
      log.debug("Leaving OutboundTls.tlsVerdict(). A store is unusable.");
      return { ok: false, errorCode: CA_FILE_CODE, rejectUnauthorized: true,
               skipped: false, why: why };
    }
    const ca = OutboundTls.withSigners(resolved);
    log.debug("Leaving OutboundTls.tlsVerdict(). " +
              (ca ? ca.length + ' CA certificate(s)' : 'Node\'s store') + ".");
    const verdict: TlsVerdict = { ok: true, why: '', errorCode: '',
      rejectUnauthorized: true, skipped: false,
      checkServerIdentity: OutboundTls.checkServerIdentity };
    if (ca) {
      verdict.ca = ca;
    }
    return verdict;
  }

  // The outbound use case a family is (#2118), by its CA file setting, which
  // names the family uniquely.
  private static useCaseOf(family: OutboundFamily): string {
    helpers.log.debug("Entering OutboundTls.useCaseOf().");
    const byFile: { [key: string]: string } = {
      'federation.outboundCaFile': 'outbound-federation',
      'ssf.pushCaFile': 'outbound-ssf',
      'gnap.pushCaFile': 'outbound-gnap',
      'xacml.pepNotifyCaFile': 'outbound-xacml-pep',
      'auditExport.caFile': 'outbound-audit'
    };
    helpers.log.debug("Leaving OutboundTls.useCaseOf().");
    return (family as any).useCase || byFile[family.caFileKey] ||
      'outbound-federation';
  }

  // The truststores registry, required lazily: it requires this module's
  // file reader at call time, and the order of the two is nobody's business.
  private static truststores(): any {
    helpers.log.debug("Entering OutboundTls.truststores().");
    helpers.log.debug("Leaving OutboundTls.truststores().");
    return require('./truststores');
  }

  // A resolution's `ca`, with the realm's signer truststore beside it under
  // paranoid PKI mode where node's store is in the list (#1360's rule, kept);
  // undefined where node's store alone is meant.
  private static withSigners(resolved: any): string[] | undefined {
    helpers.log.debug("Entering OutboundTls.withSigners().");
    const signers = resolved.ca === undefined || resolved.names
      .indexOf('system') >= 0 ? OutboundTls.signerAnchors() : [];
    let ca: string[] | undefined = resolved.ca;
    if (signers.length) {
      ca = (ca || OutboundTls.truststores().Truststores.systemPems())
        .concat(signers);
    }
    helpers.log.debug("Leaving OutboundTls.withSigners().");
    return ca;
  }

  /**
   * For a dialer whose own CA REPLACES node's store (the kubelet, the
   * Kubernetes API, the external AuthZEN PDP): null where its use case is
   * unassigned, so the dialer keeps its own setting exactly as before;
   * otherwise what the assignment resolves to, as one PEM bundle (#2118).
   *
   * **`ca` IS NEVER EMPTY (2026-12-22).** These dialers go through
   * `federation_http.ts`'s `requestConfigured()`, which applies the
   * federation family's own anchors when it is given no `ca`. So node's
   * store is said by its certificates, and an assignment that holds none is
   * a `problem`; a caller refuses on one and never dials without.
   *
   * @param useCaseId - the outbound use case
   * @returns null, `{ ca }`, or `{ problem }`
   */
  static assignedCa(useCaseId: string): any {
    const log = helpers.log;
    log.debug("Entering OutboundTls.assignedCa(). " + useCaseId);
    const registry = OutboundTls.truststores();
    if (!registry.namesFor(useCaseId).assigned) {
      log.debug("Leaving OutboundTls.assignedCa(). Unassigned.");
      return null;
    }
    const options = OutboundTls.optionsFor(useCaseId);
    if (options.problem) {
      log.debug("Leaving OutboundTls.assignedCa(). A store is unusable.");
      return { problem: options.problem };
    }
    const ca = (options.ca || registry.Truststores.systemPems()).join('\n');
    if (!ca) {
      log.debug("Leaving OutboundTls.assignedCa(). Nothing to trust.");
      return { problem: { code: 'STS-PKI-0336', why: 'the truststores ' +
        'assigned to "' + useCaseId + '" hold no certificate, so nothing ' +
        'can be verified against them' } };
    }
    log.debug("Leaving OutboundTls.assignedCa().");
    return { ca: ca };
  }

  /**
   * Builds the options for a verified outbound connection of one outbound use
   * case (#2118): verification on, the RFC 9525 host check, and what the use
   * case's truststores hold as `ca` — node's store unchanged where the list
   * is `system` alone.
   *
   * @param useCaseId - the outbound use case
   * @param options - `{ extraPems }`: an entry's own CA certificates (a SCIM
   *   client, a secret destination, an attribute source), added
   * @returns the TLS options, or `{ problem }` where a store named cannot be
   *   used — a legacy CA file that will not read refuses the connection, as
   *   it always did
   */
  static optionsFor(useCaseId: string, options?: { extraPems?: string[] }):
      any {
    const log = helpers.log;
    log.debug("Entering OutboundTls.optionsFor(). " + useCaseId);
    const resolved = OutboundTls.truststores().caFor(useCaseId,
      { extraPems: (options && options.extraPems) || [],
        context: { purpose: 'tls-server-outbound' } });
    if (resolved.problems.length) {
      log.debug("Leaving OutboundTls.optionsFor(). A store is unusable.");
      return { problem: resolved.problems[0] };
    }
    const out: any = { rejectUnauthorized: true,
                       checkServerIdentity: OutboundTls.checkServerIdentity };
    const ca = OutboundTls.withSigners(resolved);
    if (ca) {
      out.ca = ca;
    }
    log.debug("Leaving OutboundTls.optionsFor().");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE PATH RULES WITHOUT A NAME (#201): for a request that verifies the
  // chain against a CA it was handed and deliberately not the host — SPIRE's
  // kubelet with its own CA (`chainOnly`). The chain OpenSSL verified is
  // still held to `pki.pathRuleProblem()`.
  // -------------------------------------------------------------------------
  /**
   * Holds a verified peer chain to the path rules without checking the host
   * name, for a request that deliberately names no host (SPIRE's kubelet).
   *
   * @param host - the host dialled, for the message
   * @param cert - the peer certificate node verified
   * @returns an Error when the chain breaks the rules, otherwise undefined
   */
  static checkChainOnly(host: string, cert: any): Error | undefined {
    const log = helpers.log;
    log.debug("Entering OutboundTls.checkChainOnly(). " + host);
    const problem = pki.peerChainProblem(cert);
    log.debug("Leaving OutboundTls.checkChainOnly().");
    return problem ? OutboundTls.rulesError(host, problem) : undefined;
  }

  // -------------------------------------------------------------------------
  // THE OPTIONS FOR A VERIFIED OUTBOUND CONNECTION THAT IS NOT ONE OF THE
  // FAMILIES (#201) — SMTP, a CRL or OCSP server over https, LDAPS for a CRL,
  // the risk dataset installer: verification on, `ca` (a PEM text or list)
  // BESIDE node's store when given, and the host check above. The one helper
  // every such dialer asks, so none of them carries a copy.
  // -------------------------------------------------------------------------
  /**
   * Builds the options for a verified outbound connection that is not one of
   * the families: verification on, the RFC 9525 host check, and any CA given
   * beside node's store.
   *
   * @param ca - extra CA certificates, as PEM text or a list
   * @param options - `systemRoots: false` trusts `ca` ALONE, without node's
   *   store (#94: a connection whose operator named its own chain); ignored
   *   when no `ca` is given, which would trust nothing
   * @returns the TLS options
   */
  static verifiedOptions(ca?: string | string[] | null,
                         options?: { systemRoots?: boolean }):
      { rejectUnauthorized: true; ca?: string[];
        checkServerIdentity: (host: string, cert: any) => Error | undefined } {
    helpers.log.debug("Entering OutboundTls.verifiedOptions().");
    const extra = (Array.isArray(ca) ? ca
      : (ca ? String(ca).match(CERTIFICATE) || [] : []))
      .concat(options && options.systemRoots === false ? [] :
              OutboundTls.signerAnchors());
    const out: any = { rejectUnauthorized: true,
                       checkServerIdentity: OutboundTls.checkServerIdentity };
    if (extra.length) {
      out.ca = options && options.systemRoots === false
        ? extra.slice() : tls.rootCertificates.concat(extra);
    }
    helpers.log.debug("Leaving OutboundTls.verifiedOptions().");
    return out;
  }

  // -------------------------------------------------------------------------
  // EVERY TLS CLIENT IN THIS PROCESS (#201). Node's `tls.connect()` reads
  // `tls.checkServerIdentity` when a caller names none, so replacing it here
  // puts RFC 9525's host check and the path rules under every client that
  // takes node's default: node-postgres, nodemailer, a cloud provider's SDK,
  // a secret store's client, gRPC — the dialers this module is not handed
  // options for, and any added later. A caller that names its own check (a
  // pinned receiver, the hosted surfaces' own token endpoint) keeps it; a
  // connection made with `rejectUnauthorized: false` is only marked
  // unauthorized, as node always did. Installed once, by
  // `common/protocol_stack.ts`, in the front process and every request
  // worker. Idempotent.
  // -------------------------------------------------------------------------
  private static installed = false;

  /**
   * Makes the RFC 9525 host check and the path rules node's default
   * `checkServerIdentity` for every TLS client in this process. Idempotent.
   */
  static installProcessWide(): void {
    const log = helpers.log;
    log.debug("Entering OutboundTls.installProcessWide().");
    if (!OutboundTls.installed) {
      OutboundTls.installed = true;
      (tls as any).checkServerIdentity = OutboundTls.checkServerIdentity;
      OutboundTls.installGate();
      log.info('outbound: every TLS client in this process checks the host ' +
               'as RFC 9525 does and holds the verified chain to the ' +
               'path rules (#201).');
    }
    log.debug("Leaving OutboundTls.installProcessWide().");
  }

  // -------------------------------------------------------------------------
  // THE GATE ON EVERY OUTBOUND HANDSHAKE, UNDER PARANOID PKI MODE (#1360).
  //
  // `checkServerIdentity` is synchronous and revocation is a fetch, so what this
  // use case asks cannot live there. rcbj's decision is that every dialer is
  // gated, the cloud SDKs with their own HTTP stacks and gRPC channels included,
  // with no listed exception. **SO THE GATE IS AT THE ONE FUNCTION THEY ALL END
  // IN, `tls.connect()`,** rather than an agent handed to each: https, undici,
  // http2, grpc-js, node-postgres, mysql2, nodemailer and ldapjs each call it, so
  // a dialer added next year is held to it without knowing it exists, and no
  // SDK's agent option has to exist for it to be covered.
  //
  // **THE SOCKET IS HELD IN TWO WAYS, BECAUSE WRITERS ARE OF TWO KINDS.** A
  // stream writer (http) writes as soon as it has a socket, and OpenSSL would
  // flush those bytes the moment the handshake ends: `cork()` keeps them on this
  // side. A writer that waits for `secureConnect` (undici, http2, pg, nodemailer)
  // has that one event held back until the verdict. A refusal destroys the socket
  // with an error, so no byte of the request is ever written.
  //
  // **NOT IN FORCE IT IS ONE COMPARISON AND THE SOCKET IS UNTOUCHED**, which is
  // what keeps a development process exactly as it was. A connection made with
  // `rejectUnauthorized: false` is not this gate's business: its caller chose, and
  // it is only marked unauthorized. Two dialers opt out by name, because they
  // answer the question themselves: the revocation fetch (it IS the question) and
  // the channel between cells (`cell-peer`).
  // -------------------------------------------------------------------------
  private static installGate(): void {
    const original = tls.connect;
    // A dialer may hand `tls.connect()` a context it built itself, as mysql2
    // does, and a context cannot be asked what it was built with. So what it
    // names is remembered as it is built: its `ca` is still that dialer's own.
    const originalContext = tls.createSecureContext;
    (tls as any).createSecureContext = function (...args: any[]) {
      const context = (originalContext as any).apply(tls, args);
      if (args[0] && args[0].ca) {
        OutboundTls.contextAnchors.set(context, args[0].ca);
      }
      // And everything it was built from, so an outbound TLS profile can
      // build it again with its own suites (ASVS 5.0.0 12.1.2).
      OutboundTls.profiles().rememberContext(context, args[0]);
      return context;
    };
    (tls as any).connect = function (...args: any[]) {
      // `tls.connect(port, host, options)` and `(port, options)` as well as
      // `(options)`. The options are COPIED, with a positional port and host
      // folded in as node itself folds them (the object's own members win):
      // the profile is resolved against the host dialled — http2, grpc-js
      // and the LDAPS revocation fetch dial positionally — and a dialer
      // that reuses its options object (ldapjs's `tlsOptions`) never sees
      // them changed under it.
      const given = args.filter(function (one) {
        return one && typeof one === 'object';
      })[0];
      const callback = typeof args[args.length - 1] === 'function' ?
        args[args.length - 1] : undefined;
      const options: any = {};
      const positional = typeof args[0] === 'number' ||
        (typeof args[0] === 'string' && /^[0-9]+$/.test(args[0]));
      if (positional) {
        options.port = Number(args[0]);
        if (typeof args[1] === 'string') {
          options.host = args[1];
        }
      }
      Object.assign(options, given || {});
      if (positional) {
        args = callback ? [options, callback] : [options];
      } else if (given) {
        args[args.indexOf(given)] = options;
      } else {
        args.splice(callback ? args.length - 1 : args.length, 0, options);
      }
      // THE OUTBOUND TLS PROFILE (ASVS 5.0.0 12.1.2): the suites, versions,
      // groups and signature algorithms of the profile the target maps to,
      // on every connection, before node builds a context from them. A
      // connection the profile refuses (an unusable truststore or client
      // certificate, no suite in common, versions that cannot meet) is
      // answered below without a byte, or a packet, sent.
      let refused: any = null;
      try {
        const applied = OutboundTls.profiles().applyTo(options);
        refused = applied.problem ? applied : null;
      } catch (e) {
        helpers.log.debug("Caught in the outbound gate's profile: " +
                          ((e && e.message) || e));
        refused = { problem: 'its outbound TLS profile could not be ' +
                    'resolved', code: 'STS-TLS-0086' };
      }
      if (refused) {
        return OutboundTls.refusedSocket(options, refused.problem);
      }
      let trust: any = null;
      let inForce = false;
      if (options.stsOutboundGate !== false) {
        try {
          // Lazily: the door requires `pki` and `revocation_status`.
          trust = require('./certificate_trust');
          inForce = trust.applies('tls-server-outbound');
        } catch (e) {
          // Not yet loadable: a process still starting, whose first dial is
          // answered by the rules above alone. It is logged, and not fatal.
          helpers.log.debug("Caught in the outbound gate: " +
                            ((e && e.message) || e));
        }
      }
      if (inForce) {
        options.requestOCSP = true;
        // A FULL HANDSHAKE, ALWAYS. A client resuming a session it kept gets
        // nothing from `getPeerCertificate()`, so there is nothing to hold, and
        // undici and https's agents resume on their own: every later request to
        // a host would be refused as presenting no certificate.
        delete options.session;
      }
      const socket = (original as any).apply(tls, args);
      if (inForce) {
        OutboundTls.holdSocket(socket, trust, options);
      }
      return socket;
    };
    // AN HTTPS AGENT KEEPS A SOCKET UNDER A NAME, and reuses it for the next
    // request with the same name. The profile is part of the name, so a
    // socket made under one profile (one URL prefix's) is never lent to a
    // request another profile governs. `outbound_limits.ts`'s agents reach
    // this through `super.getName()`.
    //
    // THE KEY CARRIES THE TABLE'S GENERATION, so a socket kept under an
    // earlier table would be kept for ever under a name nobody asks for
    // again. The first name an agent makes under a new generation therefore
    // closes its idle sockets kept under another (`sweepAgent()`); one in
    // use is closed by its server or the agent's own idle timeout.
    //
    // THE KEY IS FIXED FOR A REQUEST'S LIFE: node asks `getName()` again
    // when the socket comes free and when it closes, with the same options
    // (or a spread copy of them), and a key worked out afresh after the
    // table changed would file an old socket under the new name — lending
    // a connection made under one profile to a request another governs —
    // and remove it from a list it is not in. So the first key is kept on
    // the options under an enumerable symbol, which node's spreads copy.
    const originalName = https.Agent.prototype.getName;
    (https.Agent.prototype as any).getName = function (options?: any) {
      let key = options && options[POOL_KEY];
      if (!key) {
        key = OutboundTls.profiles().poolKeyOf(options);
        if (options && typeof options === 'object') {
          options[POOL_KEY] = key;
        }
        // Only a request named afresh moves the agent on: a socket of an
        // older table coming free or closing names its own, older key.
        OutboundTls.sweepAgent(this, key);
      }
      return (originalName as any).call(this, options) + ':' + key;
    };
  }

  // A refused connection: a TLS socket over a socket that was never
  // connected, destroyed on the next tick with the reason, so the dialer's
  // own `error` path reports it and nothing at all reaches the network —
  // no TCP handshake, no ClientHello. A STARTTLS dial's own socket is
  // closed with it. Logged once per change of state by the profiles module.
  // A hot path's failure branch, so no Entering/Leaving pair.
  private static refusedSocket(options: any, why: string): any {
    // A CLIENT TLSSocket made here on purpose, and the one the guard
    // (`tests/outbound_tls_profile_guard.js` S3) allows: its socket never
    // connects, so it can send nothing.
    const socket = new tls.TLSSocket(new net.Socket());
    const own = options && options.socket;
    process.nextTick(function () {
      if (own && typeof own.destroy === 'function') {
        own.destroy();
      }
      socket.destroy(Object.assign(new Error('the outbound TLS profile ' +
        'for ' + String((options && (options.servername || options.host)) ||
        'the peer') + ' refused the connection: ' + why),
      { code: 'ERR_STS_TLS_PROFILE' }));
    });
    return socket;
  }

  // Closes an agent's idle sockets kept under another generation of the
  // profile table, once per agent per generation. A hot path, so no
  // Entering/Leaving pair: inside an agent's getName().
  private static sweepAgent(agent: any, key: string): void {
    const at = key.lastIndexOf('@');
    const generation = at >= 0 ? key.slice(at + 1) : '';
    if (!agent || !generation || !(Number(generation) >
                                    Number(agent[SWEPT] || 0))) {
      return;
    }
    agent[SWEPT] = generation;
    const free = agent.freeSockets || {};
    Object.keys(free).forEach(function (name) {
      const held = /:otp=[^:@]*@([0-9]+)/.exec(name);
      if (held && held[1] !== generation) {
        (free[name] || []).slice().forEach(function (one: any) {
          one.destroy();
        });
      }
    });
  }

  // The outbound TLS profiles (ASVS 5.0.0 12.1.2), required lazily: that
  // module requires this one's file reader at call time. A hot path, so no
  // Entering/Leaving pair: on every outbound connection.
  private static profiles(): any {
    return require('./outbound_tls_profiles');
  }

  // Holds a socket until the door has answered about what it reached.
  private static holdSocket(socket: any, trust: any, options: any): void {
    const log = helpers.log;
    log.debug("Entering OutboundTls.holdSocket().");
    let staple: Buffer | null = null;
    socket.once('OCSPResponse', function (response: Buffer) {
      staple = response && response.length ? response : null;
    });
    socket.cork();
    const emit = socket.emit;
    let released = false;
    const realmId = require('./realms').currentId();
    socket.emit = function (event: string, ...args: any[]) {
      if (event !== 'secureConnect' || released) {
        return emit.call(socket, event, ...args);
      }
      released = true;
      const release = function (): void {
        socket.emit = emit;
        emit.call(socket, 'secureConnect', ...args);
        socket.uncork();
      };
      if (socket.authorized !== true) {
        // Its caller's `rejectUnauthorized: false`: see the header.
        release();
        return true;
      }
      trust.assessPeer('tls-server-outbound', socket.getPeerCertificate(true),
        { realmId: realmId, staple: staple, pinnedTo: options.ca ||
            (options.secureContext &&
             OutboundTls.contextAnchors.get(options.secureContext)),
          variant: options.stsOutboundVariant }).then(function (verdict: any) {
        if (socket.destroyed) {
          return;
        }
        if (verdict.ok) {
          release();
          return;
        }
        log.warn(errorCodes.tag(verdict.code || 'STS-PKI-0242') + 'outbound: ' +
                 String(options.servername || options.host || 'a peer') +
                 ' is refused under paranoid PKI mode, before anything was ' +
                 'sent: ' + verdict.why + ' A self-signed certificate is ' +
                 'accepted by name in the realm\'s signer truststore: kind ' +
                 '`accepted` on /admin/pki/trust.');
        socket.destroy(Object.assign(new Error('the certificate of ' +
          String(options.servername || options.host || 'the peer') +
          ' is refused: ' + verdict.why), { code: 'ERR_STS_PEER_REFUSED' }));
      }, function (e: any) {
        log.warn(errorCodes.tag('STS-PKI-0242') + 'outbound: the checks of a ' +
                 'peer could not be made, so it is refused: ' +
                 ((e && e.message) || e));
        socket.destroy(Object.assign(new Error('the certificate of the peer ' +
          'could not be checked'), { code: 'ERR_STS_PEER_REFUSED' }));
      });
      return true;
    };
    log.debug("Leaving OutboundTls.holdSocket().");
  }

  // What a realm's signer truststore adds to a dialer's `ca` under paranoid PKI
  // mode, so an operator names a private CA once (#1360). A dialer that names no
  // file then has node's store beside it, as one that does.
  private static signerAnchors(): string[] {
    helpers.log.debug("Entering OutboundTls.signerAnchors().");
    let pems: string[] = [];
    try {
      const trust = require('./certificate_trust');
      if (trust.applies('tls-server-outbound')) {
        pems = require('./signer_truststore')
          .pemsFor(undefined, 'tls-server-outbound');
      }
    } catch (e) {
      helpers.log.debug("Caught in OutboundTls.signerAnchors(): " +
                        ((e && e.message) || e));
    }
    helpers.log.debug("Leaving OutboundTls.signerAnchors(). " + pems.length);
    return pems;
  }

  private static rulesError(host: string, problem: any): Error {
    helpers.log.debug("Entering OutboundTls.rulesError().");
    helpers.log.warn(errorCodes.tag('STS-PKI-0198') + 'outbound: the ' +
                     'certificate chain ' + host + ' presented verified and ' +
                     'is refused: ' + problem.why + '.');
    helpers.log.debug("Leaving OutboundTls.rulesError().");
    return Object.assign(new Error('the certificate chain of ' + host +
                                   ' breaks RFC 5280: ' + problem.why),
                         { code: 'ERR_STS_PATH_RULES' });
  }

  // -------------------------------------------------------------------------
  // IS `host` A NAME THE CERTIFICATE HOLDS, AS RFC 9525 READS IT (#201)?
  // '' when it is, a sentence when it is not. Node's own
  // `tls.checkServerIdentity()` implements RFC 6125, and x509-limbo found the
  // two places it is more permissive than RFC 9525, which obsoleted it:
  //
  //   * it falls back to the subject's COMMON NAME when the certificate has
  //     no DNS-ID — RFC 9525 section 6.3: a client "MUST NOT seek a match
  //     for a reference identifier of CN-ID";
  //   * it accepts a wildcard that is PART of the left-most label (`f*.`,
  //     `*oo.`) — section 6.3: the wildcard is the complete left-most label
  //     or nothing, and it matches exactly one label.
  //
  // So the match is the subjectAltName's DNS-IDs and IP-IDs only, a wildcard
  // DNS-ID only as `*.` in front of at least two labels, and an IP address
  // compared as an address, not as a spelling.
  // -------------------------------------------------------------------------
  /**
   * Checks a host against a certificate's names as RFC 9525 reads them:
   * subjectAltName DNS-IDs and IP-IDs only, a wildcard only as a whole
   * left-most label, never the common name.
   *
   * @param host - the host name or IP address dialled
   * @param cert - the peer certificate, as node describes it
   * @returns '' when the certificate names the host, otherwise a sentence
   * saying why not
   */
  static hostNameProblem(host: string, cert: any): string {
    const log = helpers.log;
    log.debug("Entering OutboundTls.hostNameProblem(). " + host);
    const wanted = String(host || '').replace(/^\[|\]$/g, '')
      .replace(/\.$/, '').toLowerCase();
    const entries = String((cert && cert.subjectaltname) || '')
      .split(/,\s*/).filter(Boolean);
    const ipOf = function (text: string): string {
      log.debug("Entering ipOf().");
      const bare = String(text).trim().replace(/^\[|\]$/g, '');
      let out = '';
      if (net.isIPv4(bare)) {
        out = bare;
      } else if (net.isIPv6(bare)) {
        // The URL parser writes an IPv6 address in RFC 5952's one form.
        out = new URL('http://[' + bare + ']/').hostname;
      }
      log.debug("Leaving ipOf().");
      return out;
    };
    const isIp = !!ipOf(wanted);
    const matched = entries.some(function (entry) {
      const at = entry.indexOf(':');
      const kind = entry.slice(0, at);
      const value = entry.slice(at + 1).trim();
      if (isIp) {
        return kind === 'IP Address' && ipOf(value) === ipOf(wanted);
      }
      if (kind !== 'DNS') {
        return false;
      }
      const name = value.replace(/\.$/, '').toLowerCase();
      if (name === wanted) {
        return true;
      }
      const rest = name.slice(1);
      if (name.indexOf('*.') !== 0 || rest.indexOf('*') >= 0 ||
          rest.split('.').length < 3) {
        return false;
      }
      const dot = wanted.indexOf('.');
      return dot > 0 && wanted.slice(dot) === rest;
    });
    log.debug("Leaving OutboundTls.hostNameProblem(). " + matched);
    return matched ? ''
      : (isIp ? 'IP: ' : 'Host: ') + wanted + ' is not in the ' +
        'certificate\'s subjectAltName (' + (entries.join(', ') || 'none') +
        '); the common name is not consulted (RFC 9525 section 6.3)';
  }

  // -------------------------------------------------------------------------
  // THE HOST CHECK EVERY VERIFIED OUTBOUND REQUEST MAKES (#201): the host
  // against the certificate's names (`hostNameProblem()`, RFC 9525), and
  // then the chain OpenSSL verified held to `pki.pathRuleProblem()` —
  // the rules every other path in this service is held to, which x509-limbo
  // found OpenSSL does not apply in full (`pki.peerChainProblem()`). Handed
  // to node as `checkServerIdentity` by every caller of `tlsVerdict()` that
  // verifies, so a refusal is a TLS error on the request like any other.
  // -------------------------------------------------------------------------
  /**
   * The host check every verified outbound request makes: the host against the
   * certificate's names, then the verified chain against the path rules.
   *
   * @param host - the host dialled
   * @param cert - the peer certificate node verified
   * @returns an Error when either check fails, otherwise undefined
   */
  static checkServerIdentity(host: string, cert: any): Error | undefined {
    const log = helpers.log;
    log.debug("Entering OutboundTls.checkServerIdentity(). " + host);
    const unnamed = OutboundTls.hostNameProblem(host, cert);
    if (unnamed) {
      log.debug("Leaving OutboundTls.checkServerIdentity(). Not its name.");
      return Object.assign(new Error('Hostname/IP does not match ' +
                                     'certificate\'s altnames: ' + unnamed),
                           { code: 'ERR_TLS_CERT_ALTNAME_INVALID',
                             reason: unnamed, host: host, cert: cert });
    }
    const problem = pki.peerChainProblem(cert);
    if (problem) {
      log.debug("Leaving OutboundTls.checkServerIdentity(). The rules.");
      return OutboundTls.rulesError(host, problem);
    }
    log.debug("Leaving OutboundTls.checkServerIdentity().");
    return undefined;
  }

  // The certificates in a PEM file, or a sentence saying why there are none.
  /**
   * Says whether a CA file an administrator named may be read (#1481, ASVS
   * 5.0.0 5.3.2). In product its real path, symbolic links followed, must be
   * inside a directory `security.fileRoots` lists. A path that does not
   * exist answers the same as one outside them, so this says nothing about
   * what is on the disk.
   *
   * THIS IS A CHECK OF THE PATH, NOT OF WHAT IS READ (#2247, ASVS 5.0.0
   * 15.4.2): a link swapped in after it answers is followed by whatever opens
   * the path next. A caller that READS the file goes through
   * `readNamedFile()`, which checks the descriptor it reads through.
   *
   * @param file - the path as configured
   * @returns whether it may be read
   */
  static namedFileAllowed(file: string): boolean {
    const log = helpers.log;
    log.debug("Entering OutboundTls.namedFileAllowed().");
    if (!mode.confinesNamedFiles()) {
      log.debug("Leaving OutboundTls.namedFileAllowed(). Not confined here.");
      return true;
    }
    const nodePath = require('path');
    const named = String(file || '');
    let real = '';
    try {
      real = nodePath.isAbsolute(named) ? fs.realpathSync(named) : '';
    } catch (e) {
      log.debug("Caught in OutboundTls.namedFileAllowed(): " +
                ((e && e.code) || (e && e.message) || e));
      // No such file, or none this process may see: the same answer as a
      // file outside the directories.
      real = '';
    }
    const allowed = !!real && OutboundTls.underFileRoots(real);
    log.debug("Leaving OutboundTls.namedFileAllowed(). " + allowed);
    return allowed;
  }

  /**
   * Says whether a real path (links already resolved) lies inside a directory
   * `security.fileRoots` lists. A listed directory is itself resolved, and
   * one this image does not have is compared as written.
   *
   * @param real - an absolute path with no link left in it
   * @returns whether it is inside one of the directories
   */
  static underFileRoots(real: string): boolean {
    const log = helpers.log;
    log.debug("Entering OutboundTls.underFileRoots().");
    const nodePath = require('path');
    const listed: unknown = config.value('security.fileRoots');
    const roots = (Array.isArray(listed) ? listed : String(listed || '')
      .split(',')).map(function (one: unknown) {
      return String(one).trim();
    }).filter(Boolean);
    const inside = !!real && nodePath.isAbsolute(real) &&
      roots.some(function (root: string) {
        let base = root;
        try {
          base = fs.realpathSync(root);
        } catch (e) {
          log.debug("Caught in OutboundTls.underFileRoots(): " +
                    ((e && e.code) || (e && e.message) || e));
          // A listed directory this image does not have is compared as
          // written.
        }
        return real === base || real.indexOf(base + nodePath.sep) === 0;
      });
    log.debug("Leaving OutboundTls.underFileRoots(). " + inside);
    return inside;
  }

  /**
   * The refusal of a named file, the same Error every reader throws: it
   * names the setting and not the path, and is the same whether the file is
   * outside the directories, does not exist, or was swapped for a link out
   * of them after the check. `namedFileRefused` tells it from an fs error.
   *
   * @returns the Error, not thrown
   */
  static namedFileRefusal(): Error {
    helpers.log.debug("Entering OutboundTls.namedFileRefusal().");
    helpers.log.debug("Leaving OutboundTls.namedFileRefusal().");
    // error-code: none — each caller records its own family's code
    return Object.assign(new Error('that is not a file in a directory ' +
                                   'security.fileRoots lists'),
                         { namedFileRefused: true });
  }

  /**
   * Refuses a named file that may not be read, before a caller reads it. The
   * sentence names the setting and not the path, and is the same whether the
   * file is outside the directories or does not exist.
   *
   * A caller that reads the file itself uses `readNamedFile()` instead
   * (#2247); this stays for one that hands the PATH to a library that opens
   * it (a cloud SDK's key file), where the check is all this process can do.
   *
   * @param file - the path as configured
   * @returns nothing
   * @throws when the file may not be read
   */
  static assertNamedFile(file: string): void {
    const log = helpers.log;
    log.debug("Entering OutboundTls.assertNamedFile().");
    if (!OutboundTls.namedFileAllowed(file)) {
      log.debug("Leaving OutboundTls.assertNamedFile(). Refused.");
      throw OutboundTls.namedFileRefusal();
    }
    log.debug("Leaving OutboundTls.assertNamedFile().");
  }

  /**
   * The real path of an open descriptor: what the kernel holds for it, from
   * `/proc/self/fd/<fd>`, where there is such a view. Where there is not
   * (not Linux), the path is resolved again and accepted only when it names
   * the same file the descriptor is open on (device and inode), so a link
   * swapped in between the open and this cannot be mistaken for it.
   *
   * @param fd - the open descriptor
   * @param file - the path it was opened by
   * @param opened - its fstat
   * @param ffs - the fs-like module it was opened with
   * @param seams - the test seams
   * @returns the real path, or '' when it cannot be told
   */
  static descriptorRealPath(fd: number, file: string, opened: any, ffs: any,
                            seams: NamedFileSeams): string {
    const log = helpers.log;
    log.debug("Entering OutboundTls.descriptorRealPath().");
    try {
      const link = seams.descriptorLink ? seams.descriptorLink(fd) :
        String(ffs.readlinkSync('/proc/self/fd/' + fd));
      log.debug("Leaving OutboundTls.descriptorRealPath(). Kernel's.");
      return link;
    } catch (e) {
      log.debug("Caught in OutboundTls.descriptorRealPath(): " +
                ((e && e.code) || (e && e.message) || e));
      // No /proc here: resolve the path and compare the file it names.
    }
    try {
      const real = String(ffs.realpathSync(file));
      const named = ffs.statSync(real);
      const same = named.dev === opened.dev && named.ino === opened.ino;
      log.debug("Leaving OutboundTls.descriptorRealPath(). Same file: " +
                same);
      return same ? real : '';
    } catch (e) {
      log.debug("Caught in OutboundTls.descriptorRealPath(): " +
                ((e && e.code) || (e && e.message) || e));
      log.debug("Leaving OutboundTls.descriptorRealPath(). Unknown.");
      return '';
    }
  }

  /**
   * READS a file an administrator or a setting named, held to
   * `security.fileRoots` in product (#1481) WITHOUT a window between the
   * check and the read (#2247, ASVS 5.0.0 15.4.2). The path is checked, then
   * opened ONCE, and what is checked again is the open descriptor: it must
   * be a regular file, and its real path, as the kernel holds it, must lie
   * inside a listed directory. Only then is it read, through that
   * descriptor, and closed. A link swapped in after the path check is
   * followed by the open and refused by the second check, with the same
   * sentence as any other refusal.
   *
   * `O_NOFOLLOW` is NOT used: a link INSIDE the directories to a file inside
   * them is what `/etc/ssl/certs` and a Kubernetes secret volume (`..data`)
   * are made of, and it was always followed. `O_NONBLOCK` is, so a FIFO
   * cannot hold the open; it is then refused as not a regular file.
   *
   * Outside product nothing is confined and the file is read as before.
   *
   * @param file - the path as configured
   * @param seams - optional: the fs-like module, and the test seams
   * @returns the file's text (UTF-8)
   * @throws `namedFileRefusal()` when it may not be read, or the fs error
   *   (its `code` kept) when it is permitted and cannot be read
   */
  static readNamedFile(file: string, seams?: NamedFileSeams): string {
    const log = helpers.log;
    log.debug("Entering OutboundTls.readNamedFile().");
    const given: NamedFileSeams = seams || {};
    const ffs = given.fs || fs;
    if (!mode.confinesNamedFiles()) {
      const text = String(ffs.readFileSync(file, 'utf8'));
      log.debug("Leaving OutboundTls.readNamedFile(). Not confined here.");
      return text;
    }
    if (!OutboundTls.namedFileAllowed(file)) {
      log.debug("Leaving OutboundTls.readNamedFile(). Refused.");
      throw OutboundTls.namedFileRefusal();
    }
    if (given.beforeOpen) {
      given.beforeOpen(file);
    }
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0);
    const fd: number = ffs.openSync(file, flags);
    let text = '';
    try {
      const opened = ffs.fstatSync(fd);
      const real = opened.isFile() ?
        OutboundTls.descriptorRealPath(fd, file, opened, ffs, given) : '';
      if (!real || !OutboundTls.underFileRoots(real)) {
        log.debug("Leaving OutboundTls.readNamedFile(). The descriptor.");
        throw OutboundTls.namedFileRefusal();
      }
      text = String(ffs.readFileSync(fd, 'utf8'));
    } finally {
      ffs.closeSync(fd);
    }
    log.debug("Leaving OutboundTls.readNamedFile().");
    return text;
  }

  /**
   * Reads the certificates in a PEM file.
   *
   * @param file - the file's path
   * @returns the PEM certificates, or a sentence saying why there are none
   */
  static caFilePems(file: string): string[] | string {
    const log = helpers.log;
    log.debug("Entering OutboundTls.caFilePems(). " + file);
    let text = '';
    try {
      text = OutboundTls.readNamedFile(file);
    } catch (e) {
      log.debug("Caught in OutboundTls.caFilePems(): " +
                ((e && e.message) || e));
      if (e && e.namedFileRefused) {
        log.debug("Leaving OutboundTls.caFilePems(). Not a permitted path.");
        return 'it is not a file in a directory security.fileRoots lists';
      }
      log.debug("Leaving OutboundTls.caFilePems(). Unreadable.");
      return 'it could not be read (' + ((e && e.code) || e.message) + ')';
    }
    const pems = text.match(CERTIFICATE) || [];
    if (!pems.length) {
      log.debug("Leaving OutboundTls.caFilePems(). No certificate.");
      return 'it holds no PEM certificate';
    }
    log.debug("Leaving OutboundTls.caFilePems(). " + pems.length + ".");
    return pems;
  }

  // What the console and `/admin-api` show for a family: the three settings
  // as they are IN FORCE here, which in product is not what is stored.
  /**
   * Describes a family's three settings as they are in force here, which in
   * product is not what is stored.
   *
   * @param family - the family's settings
   * @returns `{ allowHttp, skipTlsVerification, skipTlsVerificationSet, caFile
   * }`
   */
  static describe(family: OutboundFamily): { allowHttp: boolean;
      skipTlsVerification: boolean; skipTlsVerificationSet: boolean;
      caFile: string } {
    helpers.log.debug("Entering OutboundTls.describe().");
    const set = !!config.value(family.skipTlsKey);
    helpers.log.debug("Leaving OutboundTls.describe().");
    return {
      allowHttp: !!config.value(family.allowHttpKey),
      skipTlsVerificationSet: set,
      skipTlsVerification: set && mode.skipsOutboundTlsVerification(),
      caFile: String(config.value(family.caFileKey) || '')
    };
  }
}

export = OutboundTls;
