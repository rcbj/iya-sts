// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xacml_pep_tls.ts
//
// ===========================================================================
// THE HTTPS LISTENER CERTIFICATE OF A REMOTE XACML PEP (2026-09-13).
//
// A remote Policy Enforcement Point answers its CLIENTS — the callers of
// `/protected` — and until this date it answered them in plain http, because a
// certificate for it had to come from somewhere and nothing here could provide
// one. This service already runs a certificate authority with an Issuing CA per
// use case per realm (`common/pki.js`), so the answer is one more use case,
// `pep-tls`, and this file is the XACML half of issuing from it.
//
// ---------------------------------------------------------------------------
// ISSUED TO A REGISTERED PEP, AND THE REGISTRATION IS WHAT DECIDES THE REALM.
//
// The certificate comes from the Issuing CA of **the realm the PEP registered
// to** — which is the realm this request is in, because `ou=peps` is per realm
// and the row is looked up in it. A PEP that registered against
// `/realm/acme/xacml/pep/register` is certified by acme's Intermediate, so a
// client that installed the service Root verifies it and the chain still says
// which realm vouched for that front door.
//
// **REQUIRING A ROW IS NOT A PERMISSION CHECK ON THE PEP**, and the registry's
// own header is careful about that word: registering is still not what lets a
// PEP pull or enforce. It is the only record this service has that a PEP of
// that name EXISTS in this realm, and it carries the one address the PEP
// itself published — its notify URL — which is where the certificate's default
// DNS name comes from. Issuing to a name nothing in the realm has heard of
// would be minting a front-door certificate for a component this console
// cannot show.
//
// ---------------------------------------------------------------------------
// WHAT THE CERTIFICATE NAMES.
//
// The PEP's registered NAME, the HOSTNAME it reports (#1760), and the HOST of
// its notify URL, unless the caller names others — and names the caller adds
// are ADDED rather than replacing, because the notify host is where this
// service itself would dial the PEP and a certificate that did not name it is
// one the nudge could never verify. The PEP name is only used where it is a
// DNS name (a certificate subject folded into an entry name may not be), and
// an IP host becomes an IP subjectAltName rather than a DNS one, which is the
// difference `checkServerIdentity()` reads. A name derived twice (a notify
// host that is the hostname) is named once.
//
// THE HOSTNAME IS WHAT MAKES THE DEFAULT CERTIFICATE WORK ON A FRESH INSTALL
// (#1760). A PEP that derives its notify URL picks the certificate's DNS name
// that equals its hostname, and registers with NO notify URL until it holds a
// certificate — so before the PEP reported its hostname, a first
// certificate's defaults were the registered name alone (`remote-pep-1`), the
// derivation fell through to it, and nothing resolved it. The registry holds
// what the PEP reports to a DNS name (`hostnameOf()`, STS-XACML-0261); an
// older PEP reports none, and the defaults are what they were.
//
// ---------------------------------------------------------------------------
// THE PRIVATE KEY IS HANDED OVER ONCE.
//
// `pki.issueTlsServerKeyPair()` generates it, certifies the public half and
// forgets the private half, and this function returns it to the caller — the
// console draws it once on the response page, `/admin-api` answers it once in
// the JSON. **Nothing writes it onto the PEP's entry**, which is where this
// differs from an application's RFC 7523 key pair: that key signs assertions
// this service verifies against the entry, and this key signs TLS handshakes
// between the PEP and ITS clients, which this service is never party to. A
// copy here would be a server key held by something that has no use for it.
//
// How the pair reaches the container is the operator's — or the launcher's —
// to decide: `xacml-pep/pep.js` reads it from two files and picks up a pair
// written after it started, so writing the two members of this reply to a
// mounted directory is the whole of the deployment step.
//
// A LIBRARY: it registers no route. Required by `xacml_admin.ts`, which draws
// the control and answers the action for the console and `/admin-api`.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `PepTls` takes the logger, the audit log, the error codes, the
// certificate authority, the PEP register and node's address and
// certificate parsers through its constructor. The module still exports
// `USE_CASE`, and `issue`, `certificateOf`, `derivedNames` and `listFrom` as
// FACADES forwarding to the instance the composition root builds and installs
// (#50's R2), for `xacml/xacml_admin.ts` and the tests, which may not be
// converted; a process without the root builds a default when this module
// loads. `PepTls` is exported for the root.
// ---------------------------------------------------------------------------

import net = require('net');
import helpers = require('../common/helpers');
// The one place this service parses a certificate (#453).
import stsCrypto = require('../common/crypto');
import InstanceSlot = require('../common/instance_slot');
import audit = require('../common/audit');
// The error-code registry (a leaf). A refusal carries its code as the
// non-enumerable mark `xacml_admin.ts` reads back onto its response.
import errorCodes = require('../common/error_codes');
// A LIBRARY (rule 3) that registers no route, so requiring it here moves
// nothing and closes no cycle.
import pki = require('../common/pki');
import peps = require('./xacml_pep_registry');
// The listeners defined for a PEP (#1760): which of them a certificate may be
// issued for, and the register slot each is filed under. A LIBRARY.
import pepListeners = require('./xacml_pep_listeners');
import HttpStatus = require('../common/http_status');

// The part of a register row this module reads.
interface PepRowNames {
  name?: string;
  // The hostname the PEP reported (#1760), already held to a DNS name by
  // the registry; absent from an older PEP.
  hostname?: string;
  notifyUrl?: string;
  listeners?: string;
}

// The names a certificate carries, in their two kinds.
interface CertificateNames {
  dnsNames: string[];
  ipAddresses: string[];
}

// What `issue()` answers. A refusal carries its code under a Symbol
// (`errorCodes.mark()`).
interface IssueResult {
  ok: boolean;
  why?: string;
  [member: string]: unknown;
}

interface PepTlsDeps {
  log: { debug(message: string): void };
  audit: { audit(row: object): unknown };
  errorCodes: {
    mark<T>(result: T, code: string): T;
    codeOf(result: unknown): string | null | undefined;
  };
  pki: {
    certificateFor(scope: string, useCase: string, slot: string): any;
    describeCertificate(held: any): any;
    issueTlsServerKeyPair(scope: string, useCase: string,
                          options: object): Promise<any>;
    chainThroughRoot(certificatePem: string, chainPem: string[],
                     opts?: object): string[];
  };
  peps: { read(name: string): PepRowNames | null };
  isIP(host: string): number;
  // The subjectAltName string node's X509Certificate reports for a PEM.
  // Throws on a PEM node will not parse.
  subjectAltNameOf(pem: string): string;
  // A PKCS #10 request read and its proof of possession verified
  // (`common/cert_enrollment.ts`'s `parseCsr()`), required when asked.
  parseCsr(der: Buffer): Promise<any>;
  // Whether a certificate certifies the public key in a PEM (the SPKI
  // digests of both, through `common/crypto.js`).
  certifiesKey(certificatePem: string, publicKeyPem: string): boolean;
  // The listener definitions stored for a PEP.
  listenersOf(text: string): any[] | null;
}

/**
 * Issues and reports the HTTPS listener certificate of a registered
 * remote XACML PEP, from the `pep-tls` Issuing CA of the realm it
 * registered to.
 *
 * The private key is returned once and never stored here.
 */
class PepTls {
  /**
   * The certificate authority use case the listener certificates are issued
   * under.
   */
  static readonly USE_CASE = 'pep-tls';

  /**
   * Builds the issuer over its dependencies.
   *
   * @param deps - the logger, audit log, error codes, certificate authority,
   *   PEP register and node's address and certificate parsers
   */
  constructor(private readonly deps: PepTlsDeps) {
    deps.log.debug("Entering PepTls.constructor().");
    deps.log.debug("Leaving PepTls.constructor().");
  }

  // What the composition root passes, from the real modules.
  /**
   * Returns the dependencies built from the real modules, as the
   * composition root passes them.
   *
   * @returns the dependencies
   */
  static defaultDeps(): PepTlsDeps {
    helpers.log.debug("Entering PepTls.defaultDeps().");
    helpers.log.debug("Leaving PepTls.defaultDeps().");
    return {
      log: helpers.log,
      audit: audit,
      errorCodes: errorCodes,
      pki: pki,
      // A MEMBER OF A CLUSTER IS READ AS IT PULLS (#1760, Remote PEP
      // clusters): its effective row, whose listeners are the cluster's
      // with the member's own addresses and names. A PEP in no cluster is
      // its row unchanged. The clusters module is required lazily: it
      // reads the register this module reads.
      peps: {
        read: function (name: string): any {
          helpers.log.debug("Entering read().");
          const row = peps.read(name);
          helpers.log.debug("Leaving read().");
          return require('./xacml_pep_clusters').effectiveRow(row);
        }
      },
      isIP: net.isIP,
      subjectAltNameOf: function (pem) {
        return stsCrypto.parseCertificate(pem).subjectAltName;
      },
      // LAZY: the enrollment core is built with ACME, EST and SCEP at 23e,
      // and this library is required at 23c; a request reaches it only at
      // the first certificate a PEP asks for, long after both are built.
      parseCsr: function (der) {
        helpers.log.debug("Entering parseCsr().");
        helpers.log.debug("Leaving parseCsr().");
        return require('../common/cert_enrollment').parseCsr(der);
      },
      certifiesKey: function (certificatePem, publicKeyPem) {
        helpers.log.debug("Entering certifiesKey().");
        let same = false;
        try {
          same = stsCrypto.certificateSpkiThumbprint(certificatePem) ===
            stsCrypto.publicKeySpkiThumbprint(
              stsCrypto.publicKeyOf(publicKeyPem));
        } catch (e) {
          // A certificate or key node cannot read certifies nothing, and the
          // caller issues a new certificate rather than answer an old one.
          helpers.log.debug("Caught in certifiesKey(): " +
                            ((e && e.message) || e));
          same = false;
        }
        helpers.log.debug("Leaving certifiesKey(). " + same);
        return same;
      },
      listenersOf: function (text) {
        helpers.log.debug("Entering listenersOf().");
        helpers.log.debug("Leaving listenersOf().");
        return pepListeners.stored(text || '', null).listeners;
      }
    };
  }

  // A list from either spelling a caller may send it in: a JSON array from
  // `/admin-api`, or one textarea from the console with one item per line
  // (commas accepted too, because an address list is the kind of thing
  // people type on one line).
  /**
   * Reads a list from a JSON array or from text with one item per line
   * (commas and spaces also separate).
   *
   * @param value - an array, a string, or nothing
   * @returns the trimmed, non-empty items
   */
  listFrom(value: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering PepTls.listFrom().");
    const raw: unknown[] = Array.isArray(value)
      ? value
      : String(value || '').split(/[\s,]+/);
    log.debug("Leaving PepTls.listFrom().");
    return raw.map(function (one) {
      return String(one || '').trim();
    }).filter(Boolean);
  }

  // Whether a string can be a DNS subjectAltName. The same labels
  // `pki.issueTlsServerKeyPair()` enforces, asked here only for the names
  // this file DERIVES — a derived name that cannot be carried is left out
  // quietly, where one a caller typed is refused by name over there.
  private isDnsName(text: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering PepTls.isDnsName().");
    log.debug("Leaving PepTls.isDnsName().");
    return String(text || '').length <= 253 &&
      String(text || '').split('.').every(function (label) {
        return /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label);
      });
  }

  // The names a certificate for this row carries by default — see the
  // header.
  /**
   * Returns the names a certificate for a registered PEP carries by default:
   * its name when that is a DNS name, the hostname it reported, and the host
   * of its notify URL, each once.
   *
   * A notify URL that does not parse contributes nothing.
   * @param row - the PEP's register row
   * @returns the DNS names and IP addresses
   */
  derivedNames(row: PepRowNames | null | undefined): CertificateNames {
    const { log, isIP } = this.deps;
    log.debug("Entering PepTls.derivedNames().");
    const dnsNames: string[] = [];
    const ipAddresses: string[] = [];
    // A name already derived is not derived again, case aside: a notify URL
    // whose host is the hostname would otherwise name it twice.
    const addDns = function (one: string): void {
      const lower = one.toLowerCase();
      if (!dnsNames.some(function (had) {
        return had.toLowerCase() === lower;
      })) {
        dnsNames.push(one);
      }
    };
    if (row && this.isDnsName(row.name)) {
      addDns(row.name);
    }
    // THE HOSTNAME THE PEP REPORTED (#1760) — see the header: the name its
    // notify-URL derivation looks for in this certificate.
    if (row && row.hostname && this.isDnsName(row.hostname) &&
        !isIP(row.hostname)) {
      addDns(row.hostname);
    }
    if (row && row.notifyUrl) {
      try {
        // `URL` keeps the brackets on an IPv6 host, and `net.isIP()` wants
        // them off — so a notify URL of http://[::1]:9090 is an IP name, not
        // a DNS name nothing would match.
        const host = new URL(row.notifyUrl).hostname
          .replace(/^\[|\]$/g, '');
        if (isIP(host)) {
          ipAddresses.push(host);
        } else if (this.isDnsName(host)) {
          addDns(host);
        }
      } catch (e) {
        // A notify URL that will not parse names no host. The row already
        // says so on the console (`pepHttp.urlProblem()`), and the caller can
        // still name one — so this is a name left out, not a refusal.
        log.debug("Caught in PepTls.derivedNames(): " +
                  ((e && e.message) || e));
      }
    }
    log.debug("Leaving PepTls.derivedNames().");
    return { dnsNames: dnsNames, ipAddresses: ipAddresses };
  }

  // The subjectAltName of a PEM, split into its two kinds, read back with
  // node's own parser — so what the console says a certificate names is what
  // a client will match against, and not what this service meant to write.
  private namesIn(pem: string): CertificateNames {
    const { log, subjectAltNameOf } = this.deps;
    log.debug("Entering PepTls.namesIn().");
    const out: CertificateNames = { dnsNames: [], ipAddresses: [] };
    try {
      const san = subjectAltNameOf(pem) || '';
      san.split(/,\s*/).forEach(function (one) {
        if (one.indexOf('DNS:') === 0) {
          out.dnsNames.push(one.slice(4));
        } else if (one.indexOf('IP Address:') === 0) {
          out.ipAddresses.push(one.slice(11));
        }
      });
    } catch (e) {
      // A stored certificate node will not parse is reported with no names
      // rather than failing the page that lists every PEP in the realm.
      log.debug("Caught in PepTls.namesIn(): " + ((e && e.message) || e));
    }
    log.debug("Leaving PepTls.namesIn().");
    return out;
  }

  // The listener certificate this realm has issued to a PEP, as the console
  // and `GET /admin-api/xacml/peps` draw it — PUBLIC, and never a key: the
  // register keeps none. Null when none has been issued.
  /**
   * Describes the listener certificate this realm has issued to a PEP.
   *
   * Public material only; no key is ever held.
   * @param name - the PEP's registered name
   * @returns the certificate's subject, serial, validity, names and PEMs, or
   *   null when none has been issued or there is no certificate authority
   */
  certificateOf(name: unknown): object | null {
    const { log, pki } = this.deps;
    log.debug("Entering PepTls.certificateOf().");
    let held = null;
    try {
      held = pki.certificateFor('', PepTls.USE_CASE, String(name || ''));
    } catch (e) {
      // No certificate authority in this process (a PKI switched off, a store
      // with no hierarchy yet) is "none issued", which is the truthful
      // reading for a page that only wants to know whether there is one.
      log.debug("Caught in PepTls.certificateOf(): " +
                ((e && e.message) || e));
      held = null;
    }
    if (!held) {
      log.debug("Leaving PepTls.certificateOf(). None.");
      return null;
    }
    const view = pki.describeCertificate(held);
    const names = this.namesIn(held.certificatePem);
    log.debug("Leaving PepTls.certificateOf().");
    return {
      subject: view.subject,
      serialHex: view.serialHex,
      notBefore: view.notBefore,
      notAfter: view.notAfter,
      expired: view.expired,
      thumbprint: view.thumbprint,
      keyAlg: view.keyAlg,
      signatureAlg: view.signatureAlg,
      dnsNames: names.dnsNames,
      ipAddresses: names.ipAddresses,
      issuedAt: view.createdAt ? new Date(view.createdAt).toISOString() : '',
      certificatePem: view.certificatePem,
      chainPem: view.chainPem
    };
  }

  // -------------------------------------------------------------------------
  // ISSUE. `body` is the action's: `name` (required — a registered PEP in
  // this realm), and optionally `dnsNames`, `ipAddresses`, `keyAlg` and
  // `days`. Answers a PROMISE, because generating a key pair and signing a
  // certificate are both asynchronous; `xacml_admin.ts`'s `pepAction()`
  // returns it as it is.
  // -------------------------------------------------------------------------
  /**
   * Issues an HTTPS listener certificate and key pair to a registered PEP.
   *
   * The derived names are always included and names the caller sends are
   * added. A refusal is `{ ok: false, why }` carrying its error code. The
   * reply is the only place the private key ever appears, and the issuance
   * is audited.
   * @param body - `name` (a PEP registered in this realm), and optionally
   *   `dnsNames`, `ipAddresses`, `keyAlg` and `days`
   * @returns a promise of the result: on success the certificate, its chain,
   *   `fullChainPem`, the anchor and `privateKeyPem`
   */
  async issue(body?: any): Promise<IssueResult> {
    const { log, audit, errorCodes, pki, peps } = this.deps;
    log.debug('Entering PepTls.issue(). name=' + (body || {}).name);
    const b = body || {};
    const name = String(b.name || '').trim();
    if (!name) {
      log.debug('Leaving PepTls.issue(). No name.');
      return errorCodes.mark({ ok: false,
                               why: 'Which registered PEP? Send `name`.' },
                             'STS-XACML-0038');
    }
    const row = peps.read(name);
    if (!row) {
      log.debug('Leaving PepTls.issue(). Not registered.');
      return errorCodes.mark({ ok: false,
               why: 'No Policy Enforcement Point is registered as "' + name +
                    '" in this realm, so there is no realm to issue its ' +
                    'listener certificate from. A certificate comes from the ' +
                    'Issuing CA of the realm a PEP REGISTERED to: register ' +
                    'it first (it does so on its own once it can reach ' +
                    '/xacml/pep/register), then issue here.' },
                             'STS-XACML-0071');
    }
    const derived = this.derivedNames(row);
    const dnsNames = derived.dnsNames.concat(this.listFrom(b.dnsNames));
    const ipAddresses = derived.ipAddresses
      .concat(this.listFrom(b.ipAddresses));
    const result = await pki.issueTlsServerKeyPair('', PepTls.USE_CASE, {
      slot: name,
      label: 'remote PEP ' + name,
      commonName: name,
      dnsNames: dnsNames,
      ipAddresses: ipAddresses,
      keyAlg: b.keyAlg ? String(b.keyAlg) : undefined,
      days: b.days
    });
    if (!result.ok) {
      log.debug('Leaving PepTls.issue(). The certificate authority refused.');
      return errorCodes.mark({ ok: false,
                               why: (result.errors || []).join(' ') ||
                                    'The certificate could not be issued.' },
                             errorCodes.codeOf(result) || 'STS-XACML-0072');
    }
    const issued = result.issued;
    audit.audit({ action: 'xacml.pep.certificate', actor: '',
                  protocol: 'XACML',
                  detail: 'Issued an HTTPS listener certificate to remote ' +
                          'PEP "' + name + '" (serial ' + issued.serialHex +
                          ', names ' +
                          issued.dnsNames.concat(issued.ipAddresses)
                            .join(', ') +
                          ', expires ' + issued.notAfter + ')' +
                          (issued.replacedSerialHex
                            ? '; the certificate it replaces (serial ' +
                              issued.replacedSerialHex + ') is superseded'
                            : '') + '.' });
    // WHAT node's `cert` option wants: the leaf FOLLOWED BY the chain, so the
    // PEP sends its Issuing CA and the realm Intermediate and a client
    // holding only the service Root can build the path — and, since #1064,
    // the Root after them, as every TLS listener this service certifies
    // presents it (pki.chainThroughRoot(), the one place a reported chain is
    // completed, says why). Sending it trusts nothing: the client's anchor
    // is still its own.
    const fullChainPem = pki.chainThroughRoot(issued.certificatePem,
                                              issued.chainPem || [])
      .map(function (one) {
        return String(one).replace(/\s*$/, '\n');
      }).join('');
    log.debug('Leaving PepTls.issue(). serial=' + issued.serialHex);
    return {
      ok: true,
      what: 'Issued an HTTPS listener certificate to "' + name + '" from ' +
            'the Remote PEP listeners Issuing CA of the realm it registered ' +
            'to, naming ' +
            issued.dnsNames.concat(issued.ipAddresses).join(', ') +
            '. THE PRIVATE KEY IS IN THIS REPLY AND NOWHERE ELSE: this ' +
            'service keeps the certificate and not the key, so the pair ' +
            'must be saved now. Write `fullChainPem` and `privateKeyPem` to ' +
            'the two files the container reads (PEP_HTTPS_CERT and ' +
            'PEP_HTTPS_KEY); it picks up a pair written after it started.' +
            (issued.replacedSerialHex
              ? ' The certificate this replaces (serial ' +
                issued.replacedSerialHex + ') is on its issuer\'s ' +
                'revocation list as superseded.'
              : ''),
      pep: name,
      realm: issued.scope,
      serialHex: issued.serialHex,
      subject: issued.subject,
      notBefore: issued.notBefore,
      notAfter: issued.notAfter,
      thumbprint: issued.thumbprint,
      dnsNames: issued.dnsNames,
      ipAddresses: issued.ipAddresses,
      replacedSerialHex: issued.replacedSerialHex,
      certificatePem: issued.certificatePem,
      chainPem: issued.chainPem,
      fullChainPem: fullChainPem,
      anchorPem: issued.anchorPem,
      privateKeyPem: issued.privateKeyPem
    };
  }

  // -------------------------------------------------------------------------
  // A DEFINED HTTPS LISTENER'S CERTIFICATE (#1760), for
  // `POST /xacml/pep/listener-certificate`. The PEP generated the key and
  // proves possession of it in a PKCS #10 request; the certificate is
  // issued over the PUBLIC key in it, naming what THIS SERVICE says the
  // listener is called — the PEP's derived names and the definition's — and
  // never what the request asks for. So the request's subject and
  // extensions are read for nothing, and a PEP cannot name a host its
  // definition does not.
  //
  // ASKED AGAIN WITH THE SAME KEY, IT ANSWERS THE CERTIFICATE IT HOLDS while
  // that certifies the key, carries the definition's names and has a third
  // of its life left, so a PEP that lost the answer, or restarts and asks
  // again before the heartbeat, does not supersede anything. A new key, a
  // changed name or `renew` moved by an administrator issues a new one and
  // supersedes the old, as a reissue of the environment's pair does.
  // -------------------------------------------------------------------------
  /**
   * Issues, or answers again, the certificate of an HTTPS listener defined
   * for a PEP, over the key in the PEP's own certificate request.
   *
   * @param name - the PEP's name, from its client certificate
   * @param body - `listener` (the id) and `csr` (PEM or base64 DER)
   * @returns a promise of `{ ok: true, ... }` with the certificate, the
   *   chain and `fullChainPem` and no key, or `{ ok: false, why, status }`
   *   carrying its code
   */
  async issueForListener(name: string, body?: any): Promise<IssueResult> {
    const { log, audit, errorCodes, pki, peps, parseCsr, certifiesKey,
            listenersOf } = this.deps;
    log.debug("Entering PepTls.issueForListener(). name=" + name);
    const b = body || {};
    const row = peps.read(name);
    const id = typeof b.listener === 'string' ? b.listener : '';
    const defined = row ? listenersOf(row.listeners || '') || [] : [];
    const listener = defined.filter(function (one) {
      return one.id === id && one.protocol === 'https';
    })[0];
    if (!row || !listener) {
      log.debug("Leaving PepTls.issueForListener(). No such listener.");
      return errorCodes.mark({ ok: false,
               why: row
                 ? 'No HTTPS listener "' + id + '" is defined for remote ' +
                   'PEP "' + name + '" in this realm; the listeners the ' +
                   'settings pull sends are the ones a certificate is ' +
                   'issued for.'
                 : 'No Policy Enforcement Point is registered as "' + name +
                   '" in this realm. Register first.',
               status: row ? HttpStatus.BAD_REQUEST : HttpStatus.NOT_FOUND },
                 'STS-XACML-0253');
    }
    const text = typeof b.csr === 'string' ? b.csr : '';
    const der = Buffer.from(text.replace(/-----[A-Z ]+-----/g, '')
                              .replace(/\s+/g, ''), 'base64');
    const parsed = der.length ? await parseCsr(der) : null;
    if (!parsed || !parsed.ok ||
        pepListeners.KEY_ALGS.indexOf(parsed.keyAlg) < 0) {
      log.debug("Leaving PepTls.issueForListener(). Request refused.");
      return errorCodes.mark({ ok: false,
               why: parsed && !parsed.ok
                 ? 'The certificate request was refused: ' + parsed.why
                 : 'Send `csr`, a PKCS #10 request (PEM or base64 DER) ' +
                   'signed with a key of ' + pepListeners.KEY_ALGS.join(', ') +
                   '.',
               status: HttpStatus.BAD_REQUEST }, 'STS-XACML-0254');
    }
    const slot = pepListeners.slotOf(name, id);
    const derived = this.derivedNames(row);
    const dnsNames = derived.dnsNames.concat(listener.dnsNames);
    const ipAddresses = derived.ipAddresses.concat(listener.ipAddresses);
    const held: any = this.certificateOf(slot);
    const sameNames = function (a: string[], b2: string[]): boolean {
      const x = a.map(function (one) {
        return one.toLowerCase();
      }).sort().join(',');
      const y = b2.map(function (one) {
        return one.toLowerCase();
      }).sort().join(',');
      return x === y;
    };
    const unique = function (list: string[]): string[] {
      return list.filter(function (one, i) {
        return list.map(function (o) {
          return o.toLowerCase();
        }).indexOf(one.toLowerCase()) === i;
      });
    };
    const lifeLeft = held
      ? (Date.parse(held.notAfter) - Date.now()) /
        Math.max(1, Date.parse(held.notAfter) - Date.parse(held.notBefore))
      : 0;
    if (held && !held.expired && lifeLeft > 1 / 3 &&
        certifiesKey(held.certificatePem, parsed.publicKeyPem) &&
        sameNames(held.dnsNames, unique(dnsNames)) &&
        sameNames(held.ipAddresses, unique(ipAddresses))) {
      log.debug("Leaving PepTls.issueForListener(). The one held.");
      return this.listenerAnswer(name, listener, held, false, null);
    }
    const result = await pki.issueTlsServerKeyPair('', PepTls.USE_CASE, {
      slot: slot,
      label: 'remote PEP ' + name + ' listener ' + id,
      commonName: name,
      dnsNames: dnsNames,
      ipAddresses: ipAddresses,
      keyAlg: parsed.keyAlg,
      publicKeyPem: parsed.publicKeyPem
    });
    if (!result.ok) {
      log.debug("Leaving PepTls.issueForListener(). Not issued.");
      return errorCodes.mark({ ok: false,
               why: (result.errors || []).join(' ') ||
                    'The certificate could not be issued.', status:
                      HttpStatus.INTERNAL_SERVER_ERROR },
               'STS-XACML-0255');
    }
    const issued = result.issued;
    audit.audit({ action: 'xacml.pep.listener.certificate', actor: '',
                  protocol: 'XACML',
                  detail: 'Issued the certificate of listener "' + id +
                          '" of remote PEP "' + name + '" over the key it ' +
                          'generated (serial ' + issued.serialHex +
                          ', names ' +
                          issued.dnsNames.concat(issued.ipAddresses)
                            .join(', ') +
                          ', expires ' + issued.notAfter + ')' +
                          (issued.replacedSerialHex
                            ? '; serial ' + issued.replacedSerialHex +
                              ' is superseded'
                            : '') + '.' });
    log.debug("Leaving PepTls.issueForListener(). serial=" +
              issued.serialHex);
    return this.listenerAnswer(name, listener, issued, true,
                               issued.replacedSerialHex || null);
  }

  // The answer of `POST /xacml/pep/listener-certificate`: public material
  // only — there is no key to hand back.
  private listenerAnswer(name: string, listener: any, held: any,
                         issued: boolean,
                         replaced: string | null): IssueResult {
    const { log, pki } = this.deps;
    log.debug("Entering PepTls.listenerAnswer().");
    const fullChainPem = pki.chainThroughRoot(held.certificatePem,
                                              held.chainPem || [])
      .map(function (one) {
        return String(one).replace(/\s*$/, '\n');
      }).join('');
    log.debug("Leaving PepTls.listenerAnswer().");
    return {
      ok: true,
      pep: name,
      listener: listener.id,
      renew: listener.renew,
      issued: issued,
      serialHex: held.serialHex,
      notBefore: held.notBefore,
      notAfter: held.notAfter,
      replacedSerialHex: replaced,
      certificatePem: held.certificatePem,
      fullChainPem: fullChainPem
    };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<PepTls>(
  'xacml/xacml_pep_tls',
  () => new PepTls(PepTls.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The HTTPS listener certificate of a remote XACML PEP.
 *
 * A library that registers no route; the functions forward to the
 * `PepTls` instance the composition root installs.
 * @namespace
 */
export = {
  PepTls: PepTls,
  installInstance: (instance: PepTls): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  USE_CASE: PepTls.USE_CASE,
  issue: slot.forward('issue'),
  certificateOf: slot.forward('certificateOf'),
  issueForListener: slot.forward('issueForListener'),
  derivedNames: slot.forward('derivedNames'),
  listFrom: slot.forward('listFrom')
};
