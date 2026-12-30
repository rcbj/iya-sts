// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: krb5_kdc.js
//
// ---------------------------------------------------------------------------
// The mock Key Distribution Center: the AS exchange.
//
// This is the first thing in this service that is NOT an HTTP endpoint.
// Kerberos speaks DER over TCP and UDP port 88, so the listeners here are raw
// sockets, and three consequences follow that are worth stating because none of
// them is obvious from the code:
//
//  * **Requiring this module does not start the listeners.** Every other module
//    here registers its routes at require time (see server.js's note on why),
//    and for a route that is harmless. Binding a privileged port is not: it can
//    fail, and a require that throws takes the whole service down. So the KKDCP
//    route IS registered at require time, for consistency, and the sockets are
//    started by an exported `listen()` that server.js calls and whose failure
//    it reports.
//  * **`GET /admin/sts-metadata` cannot see a raw socket.** That page's whole
//    design is that it reads the live Express router and so cannot go stale —
//    and a protocol family it cannot see is the one way it can. The port-88
//    listener therefore needs an explicit entry there; the drift test in
//    tests/protocol/sts_metadata.js has to tolerate an entry with no route
//    behind it.
//  * **Port 88 is privileged.** In the container this process is root and binds
//    it directly. A host run is not root, so `KRB5_KDC_PORT` exists — and if it
//    is changed, the api's `krb5AllowedPorts` has to allow the new one or the
//    relay will refuse to reach it. That coupling is the price of the port
//    allowlist and is worth paying.
//
// ---------------------------------------------------------------------------
// The exchange, and why the two-message dance is the interesting part.
//
// A client's first AS-REQ usually carries no pre-authentication. A real KDC
// does not treat that as an error to be logged and forgotten: it answers
// KDC_ERR_PREAUTH_REQUIRED **carrying PA-ETYPE-INFO2**, which is where the
// client learns the SALT and the iteration count it needs to turn a password
// into a key. The salt is not guessable — see krb5_principals.js — so a client
// that treats this error as a failure cannot authenticate to Active Directory
// at all.
//
// This KDC therefore implements both halves, and has a principal (`noreauth`)
// configured the other way so the one-message case can be seen too.
//
// It checks what a KDC checks, and refuses in the KDC's own vocabulary: an
// unknown principal, a locked account, an expired password, no common
// encryption type, a bad password, and a clock outside the tolerance. Those
// refusals are the product here.
//
// Every ticket it issues now carries a **PAC** ([MS-PAC]) — the account's SID,
// its groups and its UserAccountControl flags, signed. That is what a Windows
// service actually authorizes on, and each principal in krb5_principals.js
// carries the identity to fill one, including the deliberately misconfigured
// accounts: `locked`'s PAC says ACCOUNT_DISABLED, `noreauth`'s says
// DONT_REQUIRE_PREAUTH, and the computer account's says
// WORKSTATION_TRUST_ACCOUNT with Domain Computers as its primary group. See
// buildPacFor() below for the two things about it that are silent when wrong.
//
// ---------------------------------------------------------------------------
// TWO REALMS, and one shared key between them.
//
// The DEFAULT trust realm's KDC, in development mode, answers for EXAMPLE.COM
// **and** PARTNER.COM, which a real one never does — the simplification hides
// finding the other realm's KDC (DNS and SRV records) and none of the
// protocol. What it buys is that the whole cross-realm referral can be walked
// without a second container. Any other trust realm's KDC answers for its own
// Kerberos realm alone (see WHICH TRUST REALM below, and kerberos/CLAUDE.md).
//
// A trust is not a setting: it is one key,
// krbtgt/PARTNER.COM@EXAMPLE.COM, which both KDCs hold — since #430 a TRUST
// RECORD in the realm's own directory subtree (`krb5_trusts.ts`), one per
// partner, so two trust realms of this process may trust each other on the
// same port 88, each answering for its own Kerberos realm. Ask this KDC for a
// service in the other realm and it does not refuse — it issues a
// ticket-granting ticket for that realm, sealed with the trust key, and expects
// the client to notice and go and ask there. The reply is an ordinary,
// successful TGS-REP; the only signal is that its `sname` is not what was asked
// for. See issueReferral().
//
// Three consequences run through the code below, and each is silent when wrong:
//
//  * **Every principal lookup carries a REALM.** krbtgt/PARTNER.COM exists in
//    BOTH databases — the trust in one, that realm's own ticket-granting
//    service in the other, with different keys. A lookup that defaults to the
//    local realm finds the wrong one and the failure is an integrity check,
//    which names the crypto.
//  * **The realm being answered AS comes from the request**, not from a
//    constant, and every field of the reply follows it.
//  * **A PAC arriving across a trust is RE-SIGNED, not rebuilt.** The target
//    realm has no copy of the client's account. It carries the buffers across
//    and signs them with its own keys — after SID FILTERING (#430), the
//    control which stops the other realm asserting membership of groups in
//    this one: filterArriving(), and kerberos/CLAUDE.md's numbered table.
//
// ---------------------------------------------------------------------------
// DELEGATION is served too, all four ways, and the mock draws the distinctions
// on purpose: S4U2Self (PA-FOR-USER), S4U2Proxy authorized by EITHER
// msDS-AllowedToDelegateTo on the front end or
// msDS-AllowedToActOnBehalfOfOtherIdentity on the back end, FORWARDED tickets
// for unconstrained delegation, and RENEWALS. See resolveS4u() for the
// asymmetries between the two S4U2Proxy routes, which are the whole security
// story of resource-based delegation, and the FORWARDED block in handleTgsReq()
// for the one control that limits unconstrained delegation at all.
//
// It does NOT check request signatures and does not implement kpasswd. SID
// filtering across a trust is applied since #430. PKINIT (RFC 4556, with
// anonymous
// PKINIT for FAST armor) is served since #179 — krb5_pkinit.ts, reached
// through the key source like FAST, below. The AS and TGS exchanges are both
// served; the AP exchange belongs to a SERVICE rather than to a KDC and lives
// in krb5_service.js.
//
// **FAST IN THE AS EXCHANGE, OTP PRE-AUTHENTICATION AND AUTHENTICATION
// INDICATORS ARE SERVED SINCE 2026-09-22 (#173)** — RFC 6113, RFC 6560 and RFC
// 8129 — and a person who holds or must hold a second factor gets no ticket on
// a password alone in product mode. The code is krb5_fast.ts, reached through
// the principal database's key source (`principals.preauthProvider()`) so that
// this file gains no require; see handleAsReq() and kerberos/CLAUDE.md.
//
// **THE TWO REALMS, THE FIXTURE ACCOUNTS AND THE PUBLISHED PASSWORDS ARE
// DEVELOPMENT MODE (2026-09-12).** In product mode krb5_principals.js builds a
// database without them and this KDC answers for one realm (GET
// /krb5/principals, which printed both passwords, was deleted by #595). The
// ticket lifetimes, the TCP request cap, the UDP reply threshold and the
// PAC's LogonServer are settings; the PAC's invented passwordLastSet and
// logonCount are not invented there. See kerberos/CLAUDE.md.
// ---------------------------------------------------------------------------

const net = require('net');
const dgram = require('dgram');
const app = require('../common/app');
const { log } = require('../common/helpers');
const config = require('../common/config');
// The register the admin console counts tickets in. Kerberos is the one
// protocol family here whose artifacts do not pass through signJwt() or an
// assertion builder, so the two places a ticket is minted say so explicitly —
// and there are exactly two, the end of handleAsReq() and the end of
// handleTgsReq().
const stats = require('../common/admin_stats');
// The application registry (ou=applications in the embedded directory). A
// Kerberos service principal is an application like an OAuth client is, and
// this is where a ticket for one is issued.
const applications = require('../common/applications');
// The delegation register (/admin/delegation). This module is the busiest
// contributor to it — four of the eight mechanisms that page knows are
// Kerberos — and it is the only one of the three protocols that REFUSES a
// delegation, which is why the refusals are recorded here as carefully as the
// successes. A library like the two above: it registers no route.
const delegation = require('../common/delegation');
// THE ROLE GATE. A LEAF (rule 3) requiring only `helpers`, `config` and
// `error_codes`, all of which this module already has. See
// `common/issuance_gate.js`; an unfilled decider answers "allowed", so the
// parent project's in-process Kerberos jobs — which load this file and never
// the XACML family — behave exactly as they did.
//
// (History: when it was added, this require owed the parent project's `sts/`
// COPY set a line, `COPY sts/common/issuance_gate.js ./sts/common/`. Nothing
// is owed since #1280; `docs/v1.3.x/parent-project-migration.md` records it.)
const gate = require('../common/issuance_gate');
// THE MODE. A LEAF (rule 3) requiring only `config`, and already loaded:
// `common/helpers.js` requires it, and `krb5_principals.js` below does too.
const mode = require('../common/mode');
// ERROR CODES (common/error_codes.js) and the audit log. Both are already in
// this module's closure through admin_stats.js, so neither adds a file to
// what it loads. A KRB-ERROR on TCP or UDP 88 has no HTTP funnel to
// carry its code, so the transport records it with audit.failure(); over
// /KdcProxy the code is marked on the response instead, which is ONE row.
const audit = require('../common/audit');
const errorCodes = require('../common/error_codes');
const logInterval = require('../common/log_interval');
const asn1 = require('./krb5_asn1.js');
const msgs = require('./krb5_messages.js');
// Every Kerberos encryption, checksum, string-to-key and random key is a
// call of `common/crypto.js` (#2647 P2), which alone requires the RFC 3961
// engine; `helpers.js` above already requires it, so this adds no file.
const stsCrypto = require('../common/crypto');
// The codec's byte plumbing, which is not cryptography (#2647 P2).
const kbytes = require('./krb5_bytes.js');
const principals = require('./krb5_principals.js');
const kpac = require('./krb5_pac.js');
const HttpStatus = require('../common/http_status');

const KDC_PORT = config.value('krb5.kdcPort');
// The realms library, for the one thing this file does with it: entering the
// trust realm a request is FOR before answering it (see routeOf()). A LEAF that
// registers no route, already loaded through `common/app.js` and
// `krb5_principals.js`.
const realms = require('../common/realms');

// WHO MAY ACT FOR WHOM (#186): `kerberos/krb5_delegation.ts`, the Kerberos
// side of the one delegation policy — the parties of an S4U request named as
// the directory's entries, the issuance policy asked, the evidence ticket's
// PAC checked, PA-S4U-X509-USER read and answered. Required LAZILY: only a
// request that delegates (or asks for a forwardable ticket) needs it, and a
// process can load this file without a directory (the parent project's
// in-process jobs do).
let delegationFacts = null;
function krb5Delegation() {
  log.debug("Entering krb5Delegation().");
  if (!delegationFacts) {
    delegationFacts = require('./krb5_delegation');
  }
  log.debug("Leaving krb5Delegation().");
  return delegationFacts;
}

// ---------------------------------------------------------------------------
// THE APPLICATION A SERVICE IS (#2668). An application that lists an SPN on
// `krb5ServicePrincipalName` IS that Kerberos service, so the register's
// rows, the sighting and the attempts tab name it by the application's
// identifier, and the map draws ONE box for it in every protocol. The
// registry's one resolution (`applications.kerberosServiceOf()`); a
// principal no application is — a person, a krbtgt, another realm's service
// nobody here lists — stays its own `name@REALM`, as before. What goes on
// the WIRE does not change: S4U_DELEGATION_INFO still names `SPN@REALM`.
// ---------------------------------------------------------------------------
function serviceApplicationOf(nameComponents, realm) {
  log.debug("Entering serviceApplicationOf().");
  const principal = (nameComponents || []).join('/') + '@' + realm;
  let out = principal;
  try {
    out = String(applications.kerberosServiceOf(principal,
                                                principals.REALM)
      .identifier || principal);
  } catch (e) {
    log.debug("Caught in serviceApplicationOf(): " + ((e && e.message) || e));
    // A registry that cannot answer names no application: the principal
    // stands as its own name, which is what every row said before.
    out = principal;
  }
  log.debug("Leaving serviceApplicationOf(). " + out);
  return out;
}

// THE KERBEROS REALM THIS KDC IS ANSWERING AS, which since 2026-09-15 is a
// function of the AMBIENT TRUST REALM rather than a constant read at require
// time: `principals.REALM` answers for the realm the request was routed into.
// Outside any realm — an early refusal, a log line at startup — that is the
// default realm's, exactly what the constant held.
// **AND IT FALLS BACK TO THE DEFAULT REALM'S NAME.** A trust realm whose
// Kerberos is off has no Kerberos realm name at all, and a KRB-ERROR built
// inside one — the refusal for a request on that realm's own /KdcProxy — would
// otherwise carry an empty `realm` and an `sname` of `krbtgt/`. A client reads
// that field to decide where to go next, so it is answered with the name of the
// KDC that does exist.
function ourRealm() {
  log.debug("Entering ourRealm().");
  const here = principals.REALM;
  if (here) {
    log.debug("Leaving ourRealm().");
    return here;
  }
  log.debug("Leaving ourRealm(). This realm has no KDC; the default realm's.");
  return principals.nameOf(realms.DEFAULT_ID);
}

// Active Directory's default tolerance, and the reason KRB_AP_ERR_SKEW is one
// of the most common Kerberos failures in the field. Functions rather than
// constants: both are settable at runtime, and moving the clock deliberately is
// the whole point of the offset — a value captured at require time could only
// ever be moved by a restart.
function clockSkewSeconds() {
  log.debug("Entering clockSkewSeconds().");
  log.debug("Leaving clockSkewSeconds().");
  return config.value('krb5.clockSkew');
}

// Functions for the same reason, and settings since 2026-09-12: they were the
// constants 10 * 3600 and 7 * 24 * 3600 — Active Directory's defaults, which
// are still the settings' defaults — and a deployment's ticket policy is a
// deployment's to state.
function ticketLifetimeSeconds() {
  log.debug("Entering ticketLifetimeSeconds().");
  log.debug("Leaving ticketLifetimeSeconds().");
  return config.value('krb5.ticketLifetimeSeconds');
}

function renewLifetimeSeconds() {
  log.debug("Entering renewLifetimeSeconds().");
  log.debug("Leaving renewLifetimeSeconds().");
  return config.value('krb5.renewLifetimeSeconds');
}

// A test can ask this KDC to lie about its clock, so the client's skew handling
// can be exercised without changing anybody's system time. DEVELOPMENT ONLY
// since #181 (2026-09-23): read through `mode.valueInForce()`, so a product
// realm's KDC runs on the machine's clock whatever is stored, and says so
// once (STS-CORE-0106). `mode` was already required here, so this adds no
// require.
function clockOffsetSeconds() {
  log.debug("Entering clockOffsetSeconds().");
  log.debug("Leaving clockOffsetSeconds().");
  return Number(mode.valueInForce('krb5.clockOffset')) || 0;
}

// The most a client may send on one TCP connection before it is closed. It was
// `MAX_REPLY_BYTES = 128 * 1024` with a comment about REPLIES, and the one
// place it is read caps the INBOUND buffer — memory an unauthenticated caller
// controls — so the name and the comment described a different limit from the
// one it enforced. `krb5.maxRequestBytes`, default unchanged.
function maxRequestBytes() {
  log.debug("Entering maxRequestBytes().");
  log.debug("Leaving maxRequestBytes().");
  return config.value('krb5.maxRequestBytes');
}

// The largest reply sent in one UDP datagram; past it the KDC answers
// KRB_ERR_RESPONSE_TOO_BIG and the client retries over TCP.
// `krb5.udpMaxReplyBytes`, default the 1465 this used to be written as.
function udpMaxReplyBytes() {
  log.debug("Entering udpMaxReplyBytes().");
  log.debug("Leaving udpMaxReplyBytes().");
  return config.value('krb5.udpMaxReplyBytes');
}

// Where the KDC's sockets bind: `global.host`, which every other listener in
// this service honours. It was the literal '0.0.0.0', so a service configured
// to listen on 127.0.0.1 still offered its KDC on every interface — wrong in
// every mode, and the default is unchanged. Read from `config` rather than
// through `helpers.listenHost()` because this module takes only `log` from
// helpers. (Shaping that for the parent project's COPY set was an
// obligation until #1280.)
function listenHost() {
  log.debug("Entering listenHost().");
  log.debug("Leaving listenHost().");
  // Brackets are URL syntax and not socket syntax: `[::]` must reach bind() as
  // `::`.
  return String(config.value('global.host') || '0.0.0.0').replace(/^\[|\]$/g,
                                                                  '');
}

function now() {
  log.debug("Entering now().");
  log.debug("Leaving now().");
  return new Date(Date.now() + clockOffsetSeconds() * 1000);
}

function kdcTime(offsetSeconds) {
  log.debug("Entering kdcTime().");
  log.debug("Leaving kdcTime().");
  return new Date(now().getTime() + (offsetSeconds || 0) * 1000);
}

// The renew-till of a ticket being ISSUED (#897). A renewal does not call
// this: it copies the presented ticket's renew-till, and that instant does
// not move.
//
// RFC 4120 section 3.1.3 lets renew-till be the earliest of the requested
// rtime, starttime plus each principal's maximum renewable life, and
// starttime plus the realm's. This service has the one realm maximum
// (`krb5.renewLifetimeSeconds`) and no per-principal maximum. On a TGS
// exchange the presented ticket's own renew-till is a further cap, and a
// ticket that is not renewable cannot buy one that is.
//
// MIT krb5's kdc_get_ticket_renewtime, with the differences kerberos/CLAUDE.md
// records. `inherited` is the caller's choice to keep a TGT's RENEWABLE flag
// when the TGS-REQ did not repeat the option; MIT would have cleared it.
// RENEWABLE-OK (option 27) sets the flag only when the requested till was
// shortened to endtime and the capped renew-till is strictly later than that
// endtime. An explicit RENEWABLE, and an inherited flag, keep the flag even
// when rtime does not pass endtime.
//
// `spec.start` is the ticket's starttime, `spec.endtime` the endtime about
// to be issued. `spec.presented` is null on an AS exchange and
// `{ renewable, renewTill }` on a TGS exchange.
//
// `spec.notAfter` (a Date, or absent) is the client certificate's notAfter
// on a PKINIT AS exchange. RFC 4556 section 3.2.3 says the ticket "MUST NOT
// exceed" the lifetime of the client's key pair, and a renewal extends a
// ticket up to renew-till, so renew-till is capped there too (the review of
// #897, 2026-11-13; endtime alone was capped, so a PKINIT TGT stayed
// renewable for up to krb5.renewLifetimeSeconds past the certificate). A
// renew-till the certificate brings down to endtime or before is no
// renewable ticket at all, so the flag is dropped whatever was asked: an
// explicit RENEWABLE keeps the flag only when the CLIENT chose that rtime.
function decideRenewTill(spec) {
  log.debug("Entering decideRenewTill().");
  const options = spec.options || [];
  const asked = options.indexOf(msgs.KDC_OPTION.RENEWABLE) !== -1;
  const askedOk = options.indexOf(msgs.KDC_OPTION.RENEWABLE_OK) !== -1;
  const presented = spec.presented || null;
  if (presented && !presented.renewable) {
    log.debug("Leaving decideRenewTill().");
    return { renewable: false, renewTill: null };
  }
  const realmCap = spec.start.getTime() + renewLifetimeSeconds() * 1000;
  let requested = null;
  let fromOk = false;
  if (asked || spec.inherited) {
    requested = spec.rtime instanceof Date ? spec.rtime.getTime() : realmCap;
  } else if (askedOk && spec.till instanceof Date &&
             spec.till.getTime() > spec.endtime.getTime()) {
    fromOk = true;
    requested = spec.till.getTime();
  } else {
    log.debug("Leaving decideRenewTill().");
    return { renewable: false, renewTill: null };
  }
  let cap = requested;
  if (cap > realmCap) {
    cap = realmCap;
  }
  if (presented && presented.renewTill instanceof Date &&
      cap > presented.renewTill.getTime()) {
    cap = presented.renewTill.getTime();
  }
  if (spec.notAfter instanceof Date && cap > spec.notAfter.getTime()) {
    cap = spec.notAfter.getTime();
    if (cap <= spec.endtime.getTime()) {
      log.debug("Leaving decideRenewTill(). The certificate ends it.");
      return { renewable: false, renewTill: null };
    }
  }
  // RENEWABLE-OK only. An explicit request keeps the flag, so a renewal is
  // refused at once (STS-KRB-0045) rather than the ticket pretending it can
  // be extended.
  if (fromOk && cap <= spec.endtime.getTime()) {
    log.debug("Leaving decideRenewTill().");
    return { renewable: false, renewTill: null };
  }
  log.debug("Leaving decideRenewTill().");
  return { renewable: true, renewTill: new Date(cap) };
}

// ---------------------------------------------------------------------------
// THE KEY A PRESENTED TICKET IS OPENED WITH (2026-09-12).
//
// A ticket names the key version it was sealed under. For a STORED-key
// principal — a directory person, a service principal created at
// /admin/kerberos/principals — that number means a different key after a
// password change or a rotation, and `krb5_person_keys.js` keeps the previous
// version for as long as a ticket under it can still be presented. So:
//
//   * the CURRENT kvno, or no kvno, or a principal built from a password in the
//     configuration (whose key does not change with its number, and which this
//     KDC has never refused on a number) — the current key, exactly as before;
//   * a kvno the principal still KEEPS — that version's key, said at info;
//   * any other kvno of a stored-key principal — `{ key: null, eText }`, which
//     the caller answers KRB_AP_ERR_BADKEYVER (44).
//
// **ONLY FOR OPENING A TICKET.** Nothing this KDC ISSUES reads a previous
// version: every ticket it seals and every AS-REP it encrypts goes through
// `principals.longTermKey()`, which holds the current keys and nothing else.
//
// A KEY OF A TRUST THAT NAMES A REALM OF THIS SERVICE is accepted only where
// that realm holds it too (#3440): `partnerRefusal()` below, asked of a ticket
// once it has OPENED under the key this answers, so a ticket that does not
// decrypt is answered the same whatever either realm's record says.
// ---------------------------------------------------------------------------
async function ticketKeyFor(principal, encPart) {
  log.debug("Entering ticketKeyFor().");
  const kvno = encPart.kvno;
  // AN INTER-REALM KEY JUST ROTATED (#430 Phase 4): the partner goes on
  // sealing with the version it replaced until its own side changes, so a
  // ticket naming that kvno opens with the RETIRED key while the trust's
  // grace lasts (krb5.trustKeyGraceSeconds), and is KRB_AP_ERR_BADKEYVER
  // after it — the stored-key rule below, for a key the trust record holds.
  if (principal && principal.trustKey && kvno !== null &&
      kvno !== undefined && kvno !== principal.kvno) {
    const register = principals.trustRegister();
    const kept = register
      ? await register.previousKey(principal, encPart.etype, kvno) : null;
    const name = principal.name.join('/') + '@' + principal.realm;
    if (kept) {
      log.info('krb5: opening a ticket for ' + name + ' under the PREVIOUS ' +
               'trust key version ' + kvno + ' (current ' + principal.kvno +
               '), accepted until ' + new Date(kept.expiresAt).toISOString() +
               '.');
      log.debug("Leaving ticketKeyFor(). A retired trust key.");
      return { key: kept.key, retained: kept };
    }
    log.debug("Leaving ticketKeyFor(). A trust key version not kept.");
    return {
      key: null,
      eText: 'the ticket was encrypted with key version ' + kvno + ' of ' +
             name + ', which holds version ' + principal.kvno + ' and keeps ' +
             'no earlier one still in its grace (krb5.trustKeyGraceSeconds)'
    };
  }
  if (!principal.directoryKeys || kvno === null || kvno === undefined ||
      kvno === principal.kvno) {
    log.debug("Leaving ticketKeyFor().");
    return { key: await principals.longTermKey(principal, encPart.etype) };
  }
  const name = principal.name.join('/') + '@' + principal.realm;
  const retained = principals.retainedKeyFor(principal, encPart.etype, kvno);
  if (retained) {
    log.info('krb5: opening a ticket for ' + name + ' under its PREVIOUS key ' +
                                                    'version ' +
             kvno + ' (current ' + principal.kvno + '), kept until ' +
             new Date(retained.expiresAt).toISOString() + '.');
    log.debug("Leaving ticketKeyFor().");
    return { key: retained.key, retained: retained };
  }
  const kept = principals.retainedKvnosOf(principal);
  log.debug("Leaving ticketKeyFor().");
  return {
    key: null,
    eText: 'the ticket was encrypted with key version ' + kvno + ' of ' + name +
           ', which holds version ' + principal.kvno +
           (kept.length ? ' and keeps previous version ' + kept.join(', ')
                        : ' and keeps no previous version') +
           ' (krb5.retainedKeyVersions, krb5.retainedKeyTtlS)'
  };
}

// Whether a ticket that opened under `opening.key` may be taken as the
// partner realm's (#3440, `partnerHolds()` in kerberos/krb5_trusts.ts): null,
// or `{ kdc, code, message }` for the caller to answer as it is. Asked only
// AFTER the ticket's integrity check has passed.
async function partnerRefusal(principal, encPart, opening) {
  log.debug("Entering partnerRefusal().");
  const register = opening && opening.key && principal && principal.trustKey
    ? principals.trustRegister() : null;
  const refusal = register ? await register.partnerHolds(principal,
    encPart.etype, opening.retained ? encPart.kvno : principal.kvno,
    opening.key) : null;
  log.debug("Leaving partnerRefusal(). " + (refusal ? refusal.code : ''));
  return refusal;
}

// Is the ticket being asked for a ticket-granting ticket? It decides which of
// the four PAC signatures belong in it ([MS-PAC] sections 2.8.2 and 2.8.3), so
// it is a question about the SNAME rather than about which exchange we are in —
// a TGS-REQ for krbtgt is a renewal or a referral and still yields a TGT.
function isTgtRequest(sname) {
  log.debug("Entering isTgtRequest().");
  const parts = (sname || {}).name || [];
  log.debug("Leaving isTgtRequest().");
  return parts.length > 0 && parts[0] === 'krbtgt';
}

// ---------------------------------------------------------------------------
// PAC CLAIMS (#493, 2026-10-06): PAC_CLIENT_CLAIMS_INFO ([MS-PAC] 2.11,
// buffer type 13), written while `krb5.pacClaims` is on in the realm.
//
// WHERE THE CLAIMS COME FROM is admin_stats.js's sixth claim set,
// `kerberos-pac` (rcbj's decision 1 on #493) — reached through that module,
// which this file already requires, so no require is added. Three shapes:
//
//  * A TGT, and a ticket the AS exchange issues straight to a service, carry
//    the REALM's set for the client, with their realm-wide roles under it
//    (`kerberosPacClaims()`; decision 3: roles as claims, never extraSids).
//  * A SERVICE TICKET carries what the TGT it was bought with carried — read
//    back out of that TGT's PAC, not re-evaluated, as the issue asks — with
//    the rows of the application whose krb5ServicePrincipalName names the
//    service ADDED and WINNING BY CLAIM ID (`kerberosApplicationPacClaims()`).
//    That is the per-application override of 2026-10-01 applied where a
//    Kerberos application can be told apart: at the ticket for its SPN.
//  * Under S4U2Self the TGT is the SERVICE's, so the impersonated person's
//    claims are the realm's set evaluated for them, then the override. Under
//    S4U2Proxy and across a trust the PAC is RE-SIGNED rather than rebuilt,
//    and its claims buffer travels byte for byte unless the target service's
//    application has rows of its own, which are then merged in the same way.
//
// THE MERGE IS BY CLAIM ID, and an id is derived from a row's name
// (`pacClaimId()`), so "winning by name" and "winning by id" are one rule. A
// claim that cannot be encoded leaves only itself out (STS-KRB-0200, in
// admin_stats.js); a whole set over PAC_CLAIMS_MAX_BYTES or that will not
// encode leaves the BUFFER out (STS-KRB-0201, -0202) and the ticket is still
// issued — a missing claim is a fact a service can be shown, a KDC that stops
// issuing because of a configured claim is an outage. Off, no ticket this KDC
// BUILDS carries the buffer; one it only re-signs keeps whatever it carried.
// ---------------------------------------------------------------------------

// The most an encoded claims buffer may be. A cap rather than a tunable: it is
// the size of a buffer a client of this KDC has to carry in every ticket and
// fit through UDP or a header, and nothing about a realm makes a larger one
// sensible. [MS-ADTS]'s own range is 10 MiB.
const KerberosProperties = require('./properties');
const PAC_CLAIMS_MAX_BYTES = KerberosProperties.PAC_CLAIMS_MAX_BYTES;

function pacClaimsOn() {
  log.debug('Entering pacClaimsOn().');
  const on = config.value('krb5.pacClaims') === true;
  log.debug('Leaving pacClaimsOn(). ' + on);
  return on;
}

// admin_stats.js's claims, `{ id, type: 'string'|…, values }`, as the codec
// takes them.
function codecClaimsOf(list) {
  log.debug('Entering codecClaimsOf().');
  const out = (list || []).map(function (claim) {
    return { sourceType: kpac.CLAIMS_SOURCE_TYPE.AD, id: claim.id,
             type: kpac.CLAIM_TYPE[String(claim.type).toUpperCase()],
             values: claim.values };
  });
  log.debug('Leaving codecClaimsOf(). ' + out.length + '.');
  return out;
}

// The client claims a PAC already carries, flattened, each with its source
// type. A buffer that will not decode — a format this codec does not read —
// is reported and treated as none, which costs those claims and never the
// ticket.
function claimsCarriedBy(pacBytes) {
  log.debug('Entering claimsCarriedBy().');
  let buffer = null;
  try {
    buffer = kpac.bufferOfType(kpac.parsePac(pacBytes),
                               kpac.TYPE.CLIENT_CLAIMS);
  } catch (e) {
    log.debug('Caught in claimsCarriedBy(): ' + ((e && e.message) || e));
    buffer = null;
  }
  if (!buffer) {
    log.debug('Leaving claimsCarriedBy(). None.');
    return [];
  }
  if (!buffer.parsed) {
    log.warn(errorCodes.tag('STS-KRB-0203') + 'krb5: the PAC presented ' +
             'carries a client claims buffer that does not decode (' +
             (buffer.error || 'no reason recorded') + '); the ticket being ' +
             'built carries none of those claims.');
    log.debug('Leaving claimsCarriedBy(). Undecodable.');
    return [];
  }
  const out = kpac.claimsOf(buffer.parsed.claimsSet);
  log.debug('Leaving claimsCarriedBy(). ' + out.length + '.');
  return out;
}

// The codec's spec for a list of claims, grouped by source type in the order
// first met — or null for none, too many bytes, or a value the codec refuses.
function claimsSpecFor(claims, who) {
  log.debug('Entering claimsSpecFor(). ' + claims.length + ' claim(s).');
  if (!claims.length) {
    log.debug('Leaving claimsSpecFor(). None.');
    return null;
  }
  const arrays = [];
  claims.forEach(function (claim) {
    let array = arrays.filter(function (one) {
      return one.sourceType === claim.sourceType;
    })[0];
    if (!array) {
      array = { sourceType: claim.sourceType, claims: [] };
      arrays.push(array);
    }
    array.claims.push({ id: claim.id, type: claim.type,
                        values: claim.values });
  });
  const spec = { arrays: arrays };
  let size = 0;
  try {
    size = kpac.encodeClaimsSetMetadata(spec).length;
  } catch (e) {
    log.error(errorCodes.tag('STS-KRB-0202') + 'krb5: the PAC claims for ' +
              who + ' could not be encoded (' + e.message + '); the ticket ' +
              'is issued with no claims buffer.');
    log.debug('Leaving claimsSpecFor(). Not encodable.');
    return null;
  }
  if (size > PAC_CLAIMS_MAX_BYTES) {
    log.error(errorCodes.tag('STS-KRB-0201') + 'krb5: the PAC claims for ' +
              who + ' encode to ' + size + ' bytes, over the ' +
              PAC_CLAIMS_MAX_BYTES + ' a ticket may carry; the ticket is ' +
              'issued with no claims buffer.');
    log.debug('Leaving claimsSpecFor(). Too large.');
    return null;
  }
  log.debug('Leaving claimsSpecFor(). ' + size + ' bytes.');
  return spec;
}

// THE CLAIMS ONE TICKET CARRIES — see the header above. `opts`:
//   username  the person the ticket is for (the impersonated one under S4U)
//   isTgt     a ticket for a krbtgt, which takes no application's rows
//   spn       `service/host@REALM`, whose application's rows are added
//   carried   the claims the PAC it derives from carries, when it derives
//             from one; absent, the realm's set is evaluated for `username`
// Returns `{ spec, count }`, or null when the ticket carries no buffer.
function claimsForTicket(opts) {
  log.debug('Entering claimsForTicket(). user=' + opts.username +
            ', tgt=' + !!opts.isTgt);
  if (!pacClaimsOn()) {
    log.debug('Leaving claimsForTicket(). krb5.pacClaims is off.');
    return null;
  }
  const context = { username: String(opts.username || '') };
  // Claims are only a person's under their own username (#3419): what a
  // ticket carries already stays, and nothing is read under another spelling.
  let theirs = true;
  try {
    theirs = !principals.isOtherSpelling(context.username);
  } catch (e) {
    const more = logInterval.due('STS-KRB-0202');
    if (more !== null) {
      log.error(errorCodes.tag('STS-KRB-0202') + 'krb5: the PAC claims for ' +
                context.username + ' could not be read (' +
                ((e && e.message) || e) + '); the ticket is issued without ' +
                'them.' + more);
    }
    theirs = false;
  }
  let base = [];
  if (opts.carried) {
    base = opts.carried;
  } else if (theirs) {
    try {
      base = codecClaimsOf(stats.kerberosPacClaims(context));
    } catch (e) {
      log.error(errorCodes.tag('STS-KRB-0202') + 'krb5: the PAC claims for ' +
                context.username + ' could not be read (' + e.message +
                '); the ticket is issued without them.');
      base = [];
    }
  }
  let own = [];
  if (theirs && !opts.isTgt && opts.spn) {
    try {
      own = codecClaimsOf(stats.kerberosApplicationPacClaims(opts.spn,
                                                             context));
    } catch (e) {
      log.error(errorCodes.tag('STS-KRB-0202') + 'krb5: the PAC claims of ' +
                'the application for ' + opts.spn + ' could not be read (' +
                e.message + '); the ticket carries its TGT\'s alone.');
      own = [];
    }
  }
  const ownIds = own.map(function (claim) { return claim.id; });
  const merged = base.filter(function (claim) {
    return ownIds.indexOf(claim.id) < 0;
  }).concat(own);
  const spec = claimsSpecFor(merged, context.username);
  log.debug('Leaving claimsForTicket(). ' + (spec ? merged.length : 0) +
            ' claim(s), ' + own.length + ' of them the application\'s.');
  return spec ? { spec: spec, count: merged.length, own: own.length } : null;
}

// ---------------------------------------------------------------------------
// The PAC.
//
// A Kerberos ticket proves who the client is. A Windows service decides what
// the client may DO from the PAC inside it — the account's SID, its groups, its
// account flags — so a KDC that issues tickets without one is not exercising
// the half of the protocol most questions are actually about. See krb5_pac.js
// for the wire format and for why the four signatures are not interchangeable.
//
// TWO THINGS HERE ARE EASY TO GET WRONG AND SILENT WHEN WRONG.
//
// **Which key signs the server signature.** It is the key the TICKET is
// encrypted with, not the krbtgt key — that is what lets the service verify it
// alone. For a TGT those are the same key, which is exactly why testing only
// with a TGT would not reveal a mix-up.
//
// **Which signatures belong in which ticket.** [MS-PAC] sections 2.8.2 and
// 2.8.3 say the ticket signature and the extended KDC signature SHOULD be
// present in tickets NOT encrypted to the krbtgt account. So a service ticket
// carries all four and a TGT carries two, and this KDC reproduces that rather
// than always emitting four — a client that only ever saw four would happily
// require them and then fail against a real domain the moment it looked at a
// TGT.
// ---------------------------------------------------------------------------
// A PAC carried into a SERVICE ticket loses the two buffers that describe a
// TGT (buildPacFor() says which and why); one carried into a TGT keeps them.
// The re-signer keeps every content buffer it is given, so the trim
// is done here, before it: the buffers are re-laid out by the codec's own
// assemblePac() and the old signatures, which resignPac() replaces anyway,
// travel with them.
function pacForTarget(pacBytes, isTgt) {
  log.debug('Entering pacForTarget().');
  if (isTgt) {
    log.debug('Leaving pacForTarget(). A TGT keeps every buffer.');
    return pacBytes;
  }
  const parsed = kpac.parsePac(pacBytes);
  const kept = parsed.buffers.filter(function (b) {
    return b.bytes && b.type !== kpac.TYPE.ATTRIBUTES_INFO &&
           b.type !== kpac.TYPE.REQUESTOR_SID;
  }).map(function (b) {
    return { type: b.type, bytes: b.bytes };
  });
  const out = kept.length === parsed.buffers.length
    ? pacBytes : kpac.assemblePac(kept).bytes;
  log.debug('Leaving pacForTarget().');
  return out;
}

async function buildPacFor(client, opts) {
  log.debug('Entering buildPacFor(). client=' + client.name.join('/'));
  const options = opts || {};
  const identity = client.pac;
  const clientRealm = options.clientRealm || client.realm || ourRealm();
  const serverKey = options.serverKey;
  const kdcKey = options.kdcKey;

  const spec = {
    serverKey: serverKey,
    kdcKey: kdcKey,
    includeExtendedKdcSignature: !options.isTgt,
    includeTicketSignature: false,
    logonInfo: {
      logonTime: options.authtime,
      // INVENTED IN DEVELOPMENT AND ABSENT IN PRODUCT (2026-09-12). Nothing
      // here records when a password was set, so "thirty days before this
      // logon" is a value made up to give a PAC reader something to render.
      // Product mode (`mode.inventsClaimValues()` false) writes the FILETIME
      // zero, which is [MS-PAC] 2.5's encoding for a field with no value; there
      // is no "never" encoding for PasswordLastSet the way there is for
      // PasswordMustChange.
      passwordLastSet: mode.inventsClaimValues()
        ? new Date(options.authtime.getTime() - 30 * 24 * 3600 * 1000) : null,
      passwordMustChange: identity.passwordMustChange || undefined,
      effectiveName: client.name[0],
      fullName: identity.fullName,
      // `krb5.logonServer`, which was the literal 'DC01'.
      logonServer: config.value('krb5.logonServer'),
      // The CLIENT's domain, not the KDC's. They differ for a client of the
      // other realm, and the domain SID is what a service authorizes on — a PAC
      // that named the resource domain would describe an account that does not
      // exist.
      logonDomainName: clientRealm.split('.')[0],
      logonDomainId: principals.domainSidFor(clientRealm),
      userId: identity.rid,
      primaryGroupId: identity.primaryGroupRid,
      groups: identity.groups.map(function (rid) {
        return {relativeId: rid };
      }),
      extraSids: identity.extraSids.map(function (
          sid) { return { sid: sid }; }),
      userAccountControl: identity.userAccountControl,
      // Invented too: nothing counts logons. Zero in product mode, which is the
      // count of logons this KDC has a record of.
      logonCount: mode.inventsClaimValues() ? 1 : 0
    },
    clientInfo: {
      // The INITIAL authentication time, which is the same in every service
      // ticket derived from one TGT. A service compares it with the ticket's
      // own authtime.
      name: client.name[0],
      clientId: options.authtime
    },
    upnDns: {
      upn: client.name[0] + '@' + clientRealm.toLowerCase(),
      dnsDomainName: clientRealm,
      samName: client.name[0],
      sid: principals.domainSidFor(clientRealm) + '-' + identity.rid
    },
    // PAC_CLIENT_CLAIMS_INFO (#493): the caller's claimsForTicket() answer,
    // and no buffer at all when it had none.
    clientClaims: options.clientClaims ? options.clientClaims.spec : null,
    // PAC_WAS_REQUESTED when the client asked via PA-PAC-REQUEST, and
    // PAC_WAS_GIVEN_IMPLICITLY when it neither asked nor declined. Reproducing
    // that distinction is the only way the workflow can show what the flag
    // means.
    // PAC_ATTRIBUTES_INFO and PAC_REQUESTOR in a TGT ONLY (#204,
    // 2026-09-26): both describe the TGT — whether its PAC was asked for, and
    // whose request it answered, which the TGS exchange checks — and Active
    // Directory leaves both out of a service ticket. This KDC put them in
    // every ticket; Samba's PAC checks found the two extra buffers.
    attributes: options.isTgt
      ? (options.pacRequested ? 0x00000001 : 0x00000002) : undefined,
    requestorSid: options.isTgt
      ? principals.domainSidFor(clientRealm) + '-' + identity.rid : null
  };

  if (options.isTgt) {
    log.debug('Leaving buildPacFor(). a TGT, so no ticket or extended KDC ' +
              'signature.');
    return kpac.buildPac(spec);
  }

  // A service ticket needs the ticket signature, and that is a two-pass build:
  // the signature covers the EncTicketPart's DER with THIS PAC's ad-data
  // replaced by a single zero byte. The PAC's own length therefore does not
  // enter into it, which is what makes the two passes possible at all — build
  // the ticket around a one-byte placeholder, checksum that, then build the
  // real PAC and put it in the real ticket.
  const placeholderTicket = options.encodeTicketPart(
    kpac.wrapPacAsAuthorizationData(new Uint8Array([0])));
  spec.includeTicketSignature = true;
  spec.ticketBytes = placeholderTicket;
  const pacBytes = await kpac.buildPac(spec);
  log.debug('Leaving buildPacFor(). a service ticket, all four signatures, ' +
    pacBytes.length + ' bytes.');
  return pacBytes;
}

// ---------------------------------------------------------------------------
// The referral.
//
// A client asks for HTTP/app.partner.com. Its own KDC has no such principal —
// and the interesting part is what it does NOT do: it does not refuse. It
// issues a ticket-granting ticket for **krbtgt/PARTNER.COM**, sealed with the
// trust key, and the client is expected to notice and go ask that realm's KDC
// instead.
//
// THE TRAP IS ON THE CLIENT SIDE, and it is why this is worth being able to
// produce. The reply is a perfectly ordinary TGS-REP. Its `sname` is
// krbtgt/PARTNER.COM rather than the HTTP service that was asked for, and that
// difference is the ONLY signal that a referral happened. A client that assumes
// a successful TGS-REP contains the ticket it asked for will hand a
// ticket-granting ticket to a web server, and the web server will report that
// the ticket does not decrypt — a message about a ticket, for a problem about a
// realm. See readTgsRep() in the parent project's krb5_client.js, which
// reports it explicitly.
//
// Three details that are real and easy to miss:
//
//  * **The etype is negotiated against the TRUST, not the service.** The ticket
//    is sealed with the trust key, so the trust's supported etypes decide. A
//    trust with only an RC4 key is why referrals fail on a hardened domain
//    while tickets inside each realm keep working.
//  * **`transited` stays empty for a direct trust.** RFC 4120 section 3.3.3.2
//    records the realms traversed EXCLUDING the client's and the server's own,
//    so a single hop across a direct trust transits nothing. It is only a
//    multi-hop path that fills the field — and it is the field a service is
//    supposed to apply policy to. Since #430 it is filled (crossRealmPath()),
//    and the path is checked against the trust records before a referral
//    goes onward.
//  * **The PAC is carried, and re-signed only where it already crossed a
//    trust.** A first-hop referral carries the client's PAC from the issuing
//    realm; the TARGET realm's KDC re-signs it with its own keys after SID
//    filtering (#430). A referral onward from a realm the PAC already crossed
//    into is SID-filtered and re-signed here, for the next trust.
// ---------------------------------------------------------------------------
async function issueReferral(ctx) {
  log.debug('Entering issueReferral(). target=' + ctx.targetRealm);
  const body = ctx.body;
  const trust = ctx.trust;

  // THE PATH SO FAR, AND WHETHER IT MAY GO ON (#430): the hop limit, and a
  // presented cross-realm TGT's trust being transitive. See crossRealmPath().
  const path = crossRealmPath(ctx.ticketPart, ctx.apReq, ctx.answeringRealm,
                              true, ctx.carriesUser, body.sname);
  if (path.problem) {
    log.info('krb5: refused to refer ' +
             ctx.ticketPart.cname.name.join('/') + '@' +
             ctx.ticketPart.crealm + ' to ' + ctx.targetRealm + ': ' +
             path.problem.message);
    log.debug("Leaving issueReferral(). The path is refused.");
    // error-code: none — the code is the path check's own, STS-KRB-0226..0228, 0284, 0285
    return errorReply(path.problem.kdc || 28, {
      errorCode: path.problem.code,
      crealm: ctx.ticketPart.crealm, cname: ctx.ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: path.problem.message
    });
  }

  const etype = principals.chooseEtype(trust, body.etypes);
  if (etype === null) {
    // Distinguished from an ordinary etype failure on purpose: the account that
    // could not agree is the TRUST, which is not the principal the client
    // named.
    log.info('krb5: no common etype with the trust ' + trust.name.join('/') +
        ' ' +
        '— it offers [' +
      principals.supportedEtypes(trust).join(', ') + '] and the client ' +
                                                     'offered [' +
      (body.etypes || []).join(', ') + ']');
    log.debug("Leaving issueReferral().");
    return errorReply(14, {
      errorCode: 'STS-KRB-0001',
      crealm: ctx.ticketPart.crealm, cname: ctx.ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: 'a referral to ' + ctx.targetRealm + ' would be sealed with the ' +
             'trust key, and the trust account offers ' +
             '[' + principals.supportedEtypes(trust).join(', ') + '] ' +
             'while the client offered ' +
             '[' + (body.etypes || []).join(', ') + ']. ' +
             'The trust, not the service, is what has to agree here.'
    });
  }
  const profile = stsCrypto.krb5Etype(etype);
  const trustKey = await principals.longTermKey(trust, etype);
  const referralSname = { type: msgs.NAME_TYPE.SRV_INST,
                          name: ['krbtgt', ctx.targetRealm] };

  // WHOSE TICKET THIS IS (#430 Phase 2). Ordinarily the presented TGT's
  // client's. An S4U2Proxy referral is the USER's — the evidence ticket
  // turned into a cross-realm TGT for them ([MS-SFU] 3.2.5.2.3) — and takes
  // the evidence's client, times and flags (`ctx.basePart`).
  const base = ctx.basePart || ctx.ticketPart;
  const ownRealm = ctx.answeringRealm === principals.REALM;
  const presentedAcross = String(ctx.apReq.ticket.realm || '') !==
                          ctx.answeringRealm;
  const register = principals.trustRegister();

  // The referral ticket inherits the presented TGT's flags and lifetime, minus
  // `initial` — it was not obtained with a password — and carries the client's
  // authorization data forward, re-signed where it crossed a trust to get here.
  let flags = ticketFlagsForReferral(base.flags).filter(function (f) {
    return f !== msgs.TICKET_FLAG.OK_AS_DELEGATE;
  });
  if (path.checked) {
    flags = flags.concat([msgs.TICKET_FLAG.TRANSITED_POLICY_CHECKED]);
  }
  // FORWARDABLE as the caller decided (#430: an S4U2Self referral for a
  // protected user is not), and never more than the presented ticket was.
  if (ctx.forwardable === false) {
    flags = flags.filter(function (f) {
      return f !== msgs.TICKET_FLAG.FORWARDABLE;
    });
  }
  // OK-AS-DELEGATE ACROSS THE TRUST ([MS-KILE] 3.3.5.7.5, #430 Phase 2):
  // only where the trust's attributes enable TGT delegation and disable
  // nothing, and — for a ticket that crossed a trust already — where the
  // source ticket carried it. A first hop's source is this realm's own TGT,
  // which never carries the flag and is not a ticket from across a trust.
  const sourceOk = !presentedAcross ||
    (base.flags || []).indexOf(msgs.TICKET_FLAG.OK_AS_DELEGATE) !== -1;
  if (ownRealm && register && sourceOk &&
      register.tgtDelegationAllowed(ctx.targetRealm)) {
    flags = flags.concat([msgs.TICKET_FLAG.OK_AS_DELEGATE]);
  }
  // RFC 6806 section 11: every ticket issued carries enc-pa-rep.
  if (ctx.request[REQUEST_BYTES]) flags = withEncPaRep(flags);
  const sessionKey = stsCrypto.krb5RandomBytes(profile.keyBytes);
  const endtime = new Date(Math.min(
    (body.till && body.till > ctx.at ? body.till :
     kdcTime(ticketLifetimeSeconds())).getTime(),
    base.endtime.getTime(), ctx.ticketPart.endtime.getTime()));

  // THE AUTHORIZATION DATA. A caller that builds it (an S4U2Self referral
  // carrying the user's PAC, a re-signed evidence PAC) is handed the key the
  // referral is sealed in and this realm's krbtgt key; otherwise a PAC that
  // crossed a trust to get here is SID-filtered and re-signed for the next
  // hop, and one that did not is carried as it is.
  let authorizationData = base.authorizationData;
  const krbtgt = principals.find(['krbtgt', ctx.answeringRealm],
                                 ctx.answeringRealm);
  const krbtgtEtype = krbtgt ? principals.supportedEtypes(krbtgt)[0] : null;
  const kdcKey = krbtgt && krbtgtEtype !== undefined && krbtgtEtype !== null
    ? { etype: krbtgtEtype,
        key: await principals.longTermKey(krbtgt, krbtgtEtype) } : null;
  const referralKey = { etype: etype, key: trustKey };
  if (typeof ctx.authorizationDataFor === 'function') {
    authorizationData = await ctx.authorizationDataFor(referralKey, kdcKey);
  } else if (ownRealm && presentedAcross && kdcKey) {
    const carried = carriedPacs(base);
    if (carried.length) {
      const filtered = filterArriving(carried[0].bytes,
                                      String(ctx.apReq.ticket.realm || ''),
                                      ctx.answeringRealm,
                                      (base.cname.name || []).join('/') + '@' +
                                      base.crealm, base);
      if (filtered.refused) {
        log.debug("Leaving issueReferral(). SID filtering refused the PAC.");
        return errorReply(12, {
          errorCode: 'STS-KRB-0239',
          crealm: base.crealm, cname: base.cname,
          realm: ctx.answeringRealm, sname: body.sname,
          eText: 'the PAC may not cross the trust with ' +
                 ctx.apReq.ticket.realm + ': ' + filtered.refused
        });
      }
      authorizationData = kpac.wrapPacAsAuthorizationData(
        await kpac.resignPac(filtered.bytes, {
          serverKey: referralKey, kdcKey: kdcKey,
          includeTicketSignature: false, includeExtendedKdcSignature: false
        }));
    }
  }

  const ticketPartWith = function (ad) {
    log.debug("Entering ticketPartWith().");
    log.debug("Leaving ticketPartWith().");
    return msgs.encEncTicketPart({
      flags: flags,
      key: { etype: etype, key: sessionKey },
      crealm: base.crealm,
      cname: base.cname,
      // Empty for a direct trust; each realm a longer path came through
      // otherwise, DOMAIN-X500-COMPRESS. See above and crossRealmPath(). An
      // S4U2Self referral from the user's realm starts the user's journey,
      // so it starts empty (#430).
      transited: { type: 1, contents: ctx.transitedReset ?
                     new Uint8Array(0) : path.contents },
      authtime: base.authtime,
      starttime: ctx.at,
      endtime: endtime,
      renewTill: base.renewTill,
      authorizationData: ad
    });
  };
  // THE PAC OF A REFERRAL IS SIGNED WITH THE INTER-REALM KEY (#430,
  // [MS-PAC] 2.8): server, KDC and ticket signature alike, because that is
  // the one key the realm it arrives in holds, and so the one key it can
  // verify them with — which it does for S4U2Proxy evidence, the CVE-2020-
  // 17049 check made across a trust (verifyEvidence() with the incoming
  // key). Whatever signed the PAC before (a caller's builder, the filter
  // above) is replaced here. The ticket signature is the two-pass build
  // buildPacFor() argues. UNCERTAIN: [MS-PAC] does not say in so many words
  // which key a referral's KDC and ticket signatures are made with; this is
  // the reading under which the next realm can check them at all.
  const referralPacs = kpac.findPacs(authorizationData || []);
  if (referralPacs.length) {
    const placeholder = ticketPartWith(kpac.wrapPacAsAuthorizationData(
      new Uint8Array([0])));
    authorizationData = kpac.wrapPacAsAuthorizationData(
      await kpac.resignPac(referralPacs[0].bytes, {
        serverKey: referralKey, kdcKey: referralKey,
        includeTicketSignature: true, includeExtendedKdcSignature: false,
        ticketBytes: placeholder
      }));
  }
  const encTicketPart = ticketPartWith(authorizationData);

  const useSubkey = !!ctx.authenticator.subkey;
  let replyKey = useSubkey ? ctx.authenticator.subkey.key : ctx.sessionKey;
  // The SESSION KEY's enctype, not the presented ticket's (2026-12-22): the
  // two differ whenever a ticket is sealed in one and carries a key of
  // another, and the reply then named a key it was not sealed with.
  let replyEtype = useSubkey ? ctx.authenticator.subkey.etype :
                   ctx.ticketPart.key.etype;
  const replyUsage = useSubkey
    ? stsCrypto.KRB5_KEY_USAGE.TGS_REP_ENCPART_SUBKEY
    : stsCrypto.KRB5_KEY_USAGE.TGS_REP_ENCPART_SESSKEY;
  const ticket = {
    realm: ctx.answeringRealm,
    sname: referralSname,
    encPart: {
      etype: etype,
      kvno: trust.kvno,
      cipher: await stsCrypto.krb5Encrypt(profile.id, trustKey,
                                    stsCrypto.KRB5_KEY_USAGE.KDC_REP_TICKET,
                                    encTicketPart)
    }
  };
  // Armored when the request was (answerTgsReq() argues it).
  const provider = principals.preauthProvider();
  let replyPadata = null;
  if (ctx.fast && provider) {
    const finished = await provider.finishAsReply({
      fast: ctx.fast, ticket: ticket, crealm: base.crealm,
      cname: base.cname,
      replyKey: { etype: replyEtype, key: replyKey }, padata: []
    });
    replyPadata = finished.padata;
    replyKey = finished.replyKey.key;
    replyEtype = finished.replyKey.etype;
  }
  const replyProfile = stsCrypto.krb5Etype(replyEtype);

  const encRepPart = msgs.encEncKdcRepPart({
    key: { etype: etype, key: sessionKey },
    lastReq: [{ type: 0, value: base.authtime }],
    nonce: body.nonce,
    flags: flags,
    authtime: base.authtime,
    starttime: ctx.at,
    endtime: endtime,
    renewTill: base.renewTill,
    srealm: ctx.answeringRealm,
    // The reply's sname is the REFERRAL, not what was asked for. A client
    // compares this with its own request to discover that it was referred.
    sname: referralSname,
    encryptedPaData: await encPaRepData(ctx.request,
                                        { etype: replyEtype, key: replyKey })
  }, msgs.APPLICATION.ENC_TGS_REP_PART);

  log.info('krb5: ' + ctx.answeringRealm + ' has no ' +
    body.sname.name.join('/') +
    ' and REFERRED ' + base.cname.name.join(
        '/') + '@' + base.crealm +
    ' to ' + ctx.targetRealm + ' — a TGT for ' + referralSname.name.join(
        '/') + ' ' +
    'sealed with the trust key using ' + profile.name);
  log.debug('Leaving issueReferral().');
  return msgs.encKdcRep({
    msgType: msgs.MSG_TYPE.TGS_REP,
    padata: replyPadata,
    // hide-client-names (answerAsReq()).
    crealm: ctx.fast && provider
      ? provider.outerClient(ctx.fast, base.crealm,
                             base.cname).crealm
      : base.crealm,
    cname: ctx.fast && provider
      ? provider.outerClient(ctx.fast, base.crealm,
                             base.cname).cname
      : base.cname,
    ticket: ticket,
    encPart: {
      etype: replyEtype,
      cipher: await stsCrypto.krb5Encrypt(replyProfile.id, replyKey,
                                          replyUsage, encRepPart)
    }
  });
}

// `initial` never survives: it means the ticket came from an AS exchange with a
// password, and a referral did not.
// ---------------------------------------------------------------------------
// THE PATH A CROSS-REALM TICKET CAME BY, AND WHETHER THIS REALM ACCEPTS IT
// (#430; RFC 4120 sections 2.7 and 3.3.3.2).
//
// Asked before anything is issued from a TGT, and before a referral: the
// presented ticket's `transited` decoded, the realm that issued it, and the
// trust register's verdict (`krb5_trusts.ts`'s pathProblem()). Answers
// `{ problem, contents, checked }`:
//
//   * `contents` is the `transited` of the ticket about to be issued — the
//     presented one's realms, plus the realm that issued the presented ticket
//     when that is neither the client's nor this one (section 3.3.3.2), in
//     DOMAIN-X500-COMPRESS;
//   * `checked` says the path was checked against this realm's records, and
//     sets TRANSITED-POLICY-CHECKED on what is issued;
//   * the DEVELOPMENT PARTNER this KDC answers as (PARTNER.COM) holds no
//     records of its own — it is a fixture of the partner's database, not a
//     realm with a register — so a path into it is carried and NOT checked,
//     and no flag says otherwise.
//
// `onward` is a referral being made: the hop limit, and a transitive trust
// for a ticket that is already cross-realm.
//
// `walkingBack` is an S4U2Self request for the person the presented ticket's
// PAC names (crossRealmSelf()), and only there does that person stand for the
// ticket's client: a ticket that is used for its client is checked for them,
// whomever its PAC names.
//
// `sname` is the service asked for. With it, a ticket used for its client has
// its PAC held to them too (arrivalOf()); the PAC of one that carries a
// person is resolveS4u()'s to ask about, which knows whom the request names.
// ---------------------------------------------------------------------------
function crossRealmPath(ticketPart, apReq, answeringRealm, onward,
                        walkingBack, sname) {
  log.debug("Entering crossRealmPath().");
  const register = principals.trustRegister();
  const issuer = String(apReq.ticket.realm || '');
  // AN S4U2SELF REFERRAL WALKING BACK (#430 Phase 2) is the USER's journey
  // from their realm, not the requesting service's: its PAC names the user,
  // and the path is checked and recorded from the user's realm.
  const carriedUser = walkingBack && issuer && issuer !== answeringRealm ?
    pacIdentity(ticketPart.authorizationData, issuer) : null;
  const crealm = carriedUser && carriedUser.realm && carriedUser.name &&
    carriedUser.name !== (ticketPart.cname.name || []).join('/')
    ? carriedUser.realm : String(ticketPart.crealm || '');
  const transited = ticketPart.transited || { type: 1, contents: null };
  const contents = transited.contents || new Uint8Array(0);
  if (!register) {
    log.debug("Leaving crossRealmPath(). No register.");
    return { problem: null, contents: contents, checked: false };
  }
  if (contents.length && transited.type !== 1) {
    log.debug("Leaving crossRealmPath(). An encoding not read here.");
    return { problem: { code: 'STS-KRB-0228', message: 'the ticket\'s ' +
      'transited field is of type ' + transited.type + ', and this KDC ' +
      'reads DOMAIN-X500-COMPRESS (1) only' }, contents: contents,
             checked: false };
  }
  const decoded = register.decodeTransited(contents, crealm, answeringRealm);
  const ownRealm = answeringRealm === principals.REALM;
  const problem = (ownRealm ? register.pathProblem({
    crealm: crealm, issuer: issuer, transited: decoded, onward: !!onward,
    ourRealm: answeringRealm }) : null) ||
    (walkingBack ? null : arrivalOf(ticketPart, issuer, answeringRealm,
                                    sname, null));
  const realmsSoFar = decoded.realms.slice();
  if (issuer && issuer !== crealm && issuer !== answeringRealm) {
    realmsSoFar.push(issuer);
  }
  log.debug("Leaving crossRealmPath(). " + (problem ? problem.code :
            'acceptable') + ", " + realmsSoFar.length + " transited.");
  return {
    problem: problem,
    contents: register.encodeTransited(realmsSoFar),
    checked: ownRealm && issuer !== answeringRealm && !problem
  };
}

// WHOM THE PAC OF A TICKET FROM A PARTNER NAMES (#3440): the trust
// register's rule (arrivalProblem()), asked of every ticket another realm
// issued before its PAC is read — an ordinary one and the front end's own by
// crossRealmPath(), S4U2Self's carrying `person` and S4U2Proxy evidence by
// resolveS4u(). `{ code, message, kdc }`, or null. A ticket with no PAC says
// nothing here: RFC 4120 has none, and MIT's KDC may leave it out.
function arrivalOf(ticketPart, issuer, answeringRealm, sname, person) {
  log.debug("Entering arrivalOf(). from " + issuer);
  const register = principals.trustRegister();
  const pacs = register && issuer && issuer !== answeringRealm &&
    answeringRealm === principals.REALM ? carriedPacs(ticketPart) : [];
  if (!pacs.length) {
    log.debug("Leaving arrivalOf(). Nothing to ask.");
    return null;
  }
  const asked = (sname && sname.name) || [];
  const route = principals.find(asked, answeringRealm) ? '' :
    String(principals.realmForService(asked) || '');
  const found = register.arrivalProblem({
    issuer: issuer, cname: (ticketPart.cname || {}).name || [],
    crealm: ticketPart.crealm, authtime: ticketPart.authtime,
    pacBytes: pacs[0].bytes, person: person || null, asked: asked,
    askedRealm: route || answeringRealm });
  if (found) {
    const more = logInterval.due(found.code);
    if (more !== null) {
      log.warn(errorCodes.tag(found.code) + 'krb5: a ticket from ' + issuer +
               ' is refused: ' + found.message + '.' + more);
    }
  }
  log.debug("Leaving arrivalOf(). " + (found ? found.code : 'Accepted.'));
  return found ? Object.assign({ kdc: 12 }, found) : null;
}

// The realms an evidence ticket's `transited` names, or null where it holds
// an encoding this KDC does not read, which refuses as it does in
// crossRealmPath().
function evidenceRealms(evidencePart, answeringRealm) {
  log.debug("Entering evidenceRealms().");
  const transited = evidencePart.transited || {};
  const filled = !!transited.contents && transited.contents.length > 0;
  if (filled && transited.type !== 1) {
    log.debug("Leaving evidenceRealms(). An encoding not read here.");
    return null;
  }
  const read = filled ? principals.trustRegister().decodeTransited(
    transited.contents, String(evidencePart.crealm || ''),
    answeringRealm).realms : [];
  log.debug("Leaving evidenceRealms(). " + read.length);
  return read;
}

// ---------------------------------------------------------------------------
// SID FILTERING ON ARRIVAL (#430 Phase 2), at every place a PAC that crossed
// a trust is re-signed here: a service ticket from a cross-realm TGT, an
// onward referral, an S4U2Self referral walking back, and a cross-realm
// S4U2Proxy evidence ticket. The rule is the trust register's
// (`krb5_trusts.ts`'s sidFilter()); this asks it only for a PAC that came
// from ANOTHER realm, to THIS realm's own KDC — the development partner
// (PARTNER.COM) holds no record to filter by.
// ---------------------------------------------------------------------------
//
// ONCE PER TICKET: a PAC it changes writes an audit row (rcbj, 2026-10-19,
// `krb5.trust.sid-filtered`), and one TGS-REQ may need the filtered SIDs
// before it re-signs the PAC — the role gate asks what a principal of
// another realm holds (`common/roles.js`) — so the answer is kept for the
// ticket it was asked of (`memoKey`, the opened ticket part) and the second
// asker reads the first answer rather than filtering, and recording, again.
// ---------------------------------------------------------------------------
const filteredArrivals = new WeakMap();

// `evidence`: the ticket is S4U2Proxy evidence, whose delegation list goes on.
function filterArriving(pacBytes, issuer, answeringRealm, principal,
                        memoKey, evidence) {
  log.debug("Entering filterArriving(). from " + issuer);
  const register = principals.trustRegister();
  if (!register || !issuer || issuer === answeringRealm ||
      answeringRealm !== principals.REALM) {
    log.debug("Leaving filterArriving(). Nothing crossed.");
    return { bytes: pacBytes, removed: [], refused: '', sids: [] };
  }
  const memo = memoKey && typeof memoKey === 'object'
    ? filteredArrivals.get(memoKey) : null;
  if (memo && memo.issuer === issuer && memo.pacBytes === pacBytes) {
    log.debug("Leaving filterArriving(). Already filtered for this ticket.");
    return memo.out;
  }
  const out = register.sidFilter(pacBytes, issuer, principals.DOMAIN_SID,
                                 principal || '', !!evidence);
  if (memoKey && typeof memoKey === 'object') {
    filteredArrivals.set(memoKey, { issuer: issuer, pacBytes: pacBytes,
                                    out: out });
  }
  log.debug("Leaving filterArriving(). " + out.removed.length + " removed.");
  return out;
}

// THE PAC OF A TICKET, by identity (#430): findPacs() decodes afresh on every
// call, and the memo above compares the bytes it was given, so each asker
// takes the same bytes from here.
const pacsOfTicket = new WeakMap();

function carriedPacs(ticketPart) {
  log.debug("Entering carriedPacs().");
  if (!ticketPart || typeof ticketPart !== 'object') {
    log.debug("Leaving carriedPacs(). No ticket.");
    return [];
  }
  if (!pacsOfTicket.has(ticketPart)) {
    pacsOfTicket.set(ticketPart,
                     kpac.findPacs(ticketPart.authorizationData || []));
  }
  log.debug("Leaving carriedPacs().");
  return pacsOfTicket.get(ticketPart);
}

// THE SIDS A PAC CARRIES (#430): the user's and its groups' (LogonDomainId-
// RID), the extra SIDs and the resource groups — read as they stand, for a
// PAC already SID-filtered on its way here (S4U2Self evidence this realm
// issued for a user of another realm), which is what a role may be granted
// to across a trust (`common/roles.js`).
function pacSids(pacBytes) {
  log.debug("Entering pacSids().");
  const out = [];
  try {
    const buffer = kpac.bufferOfType(kpac.parsePac(pacBytes),
                                     kpac.TYPE.LOGON_INFO);
    const info = buffer ? buffer.parsed : null;
    const text = function (sid) {
      return sid ? String(sid.text || sid) : '';
    };
    const add = function (one) {
      if (one && out.indexOf(one) === -1) {
        out.push(one);
      }
    };
    if (info) {
      const domain = text(info.logonDomainId);
      if (domain) {
        add(domain + '-' + info.userId);
        add(domain + '-' + info.primaryGroupId);
        (info.groups || []).forEach(function (g) {
          add(domain + '-' + g.relativeId);
        });
      }
      (info.extraSids || []).forEach(function (one) {
        add(text(one.sid));
      });
      const resourceDomain = text(info.resourceGroupDomainSid);
      if (resourceDomain) {
        (info.resourceGroups || []).forEach(function (g) {
          add(resourceDomain + '-' + g.relativeId);
        });
      }
    }
  } catch (e) {
    log.debug('Caught in pacSids(): ' + ((e && e.message) || e));
  }
  log.debug("Leaving pacSids(). " + out.length);
  return out;
}

// Whether a PAC names a principal as its client, in any form this KDC or a
// partner's writes, and no other realm as theirs.
function pacNames(pacBytes, components, realm) {
  log.debug("Entering pacNames().");
  const who = pacIdentity(kpac.wrapPacAsAuthorizationData(pacBytes), '');
  const register = principals.trustRegister();
  const out = !!who && !!register &&
    register.nameForm(who.name, components, realm) !== '' &&
    (!who.realm || who.realm.toLowerCase() === String(realm).toLowerCase());
  log.debug("Leaving pacNames(). " + out);
  return out;
}

// A PAC with its client's name written as given, its ClientId kept.
function pacNaming(pacBytes, name) {
  log.debug("Entering pacNaming().");
  const pac = kpac.parsePac(pacBytes);
  const client = kpac.bufferOfType(pac, kpac.TYPE.CLIENT_INFO);
  const out = kpac.assemblePac(pac.buffers.filter(function (one) {
    return !!one.bytes;
  }).map(function (one) {
    return { type: one.type, bytes: one === client ? kpac.encodeClientInfo({
      name: name, clientId: client.parsed.clientId.date }) : one.bytes };
  })).bytes;
  log.debug("Leaving pacNaming().");
  return out;
}

// WHO A PAC NAMES (#430 Phase 2): PAC_CLIENT_INFO's name and UPN_DNS_INFO's
// DNS domain name. In an S4U2Self referral TGT that is the USER, while the
// ticket's own cname is the service that asked ([MS-SFU] 3.2.5.1.1) — the
// one thing that tells such a referral from the service's own.
//
// There the specification writes "username@userRealm". This KDC writes the
// bare name and the realm beside it, so a name is taken apart only where a
// partner of another service issued the ticket; a bare one of theirs is of
// their own realm.
function pacIdentity(authorizationData, issuer) {
  log.debug("Entering pacIdentity().");
  const register = principals.trustRegister();
  const outside = !!register && !!issuer && !register.trustsOurs(issuer);
  const pacs = kpac.findPacs(authorizationData || []);
  if (!pacs.length) {
    log.debug("Leaving pacIdentity(). No PAC.");
    return null;
  }
  try {
    const pac = kpac.parsePac(pacs[0].bytes);
    const client = kpac.bufferOfType(pac, kpac.TYPE.CLIENT_INFO);
    const upn = kpac.bufferOfType(pac, kpac.TYPE.UPN_DNS_INFO);
    const name = client && client.parsed ? String(client.parsed.name) : '';
    // The last "@" that is not escaped (RFC 1964 section 2.1.1).
    const parts = outside ? /^(.*[^\\])@([^@\\]+)$/.exec(name) : null;
    log.debug("Leaving pacIdentity().");
    return { name: parts ? parts[1].replace(/\\(.)/g, '$1') : name,
             realm: parts ? parts[2] : (outside ? issuer
               : (upn && upn.parsed ?
                  String(upn.parsed.dnsDomainName || '') : '')),
             whole: !!parts,
             bytes: pacs[0].bytes };
  } catch (e) {
    log.debug('Caught in pacIdentity(): ' + ((e && e.message) || e));
    log.debug("Leaving pacIdentity(). Unreadable.");
    return null;
  }
}

// THE CODES THE ISSUANCE POLICY'S CROSS-REALM REFUSALS ARE RECORDED UNDER
// (#430 Phase 3): the policy names the rule, the KDC speaks its code.
const TRUST_REFUSAL_CODES = {
  'trust-disabled': 'STS-KRB-0230',
  'trust-direction': 'STS-KRB-0230',
  'self-realm': 'STS-KRB-0231',
  'classic-across-realms': 'STS-KRB-0232',
  'tgt-delegation': 'STS-KRB-0233'
};

// ---------------------------------------------------------------------------
// THE REPLY TO AN S4U REQUEST THAT BECAME A REFERRAL, OR WAS REFUSED (#430
// Phase 2): resolveS4u()'s `self-referral` and `proxy-referral` answers are
// issued through issueReferral(), sealed in the outgoing trust key toward
// the next hop; a refusal is recorded at its one site and returned. Null for
// anything else, which answerTgsReq() goes on to issue itself.
// ---------------------------------------------------------------------------
async function s4uReferralReply(s4u, ctx) {
  log.debug("Entering s4uReferralReply().");
  if (s4u.error) {
    if (s4u.intent) delegation.record(s4u.intent);
    log.debug("Leaving s4uReferralReply(). Refused.");
    return s4u.error;
  }
  if (s4u.mode !== 'self-referral' && s4u.mode !== 'proxy-referral') {
    log.debug("Leaving s4uReferralReply(). Not a referral.");
    return null;
  }
  const trust = principals.find(['krbtgt', s4u.targetRealm],
                                ctx.answeringRealm);
  if (!trust) {
    log.debug("Leaving s4uReferralReply(). No outgoing key.");
    return errorReply(7, {
      errorCode: 'STS-KRB-0235',
      crealm: ctx.ticketPart.crealm, cname: ctx.ticketPart.cname,
      realm: ctx.answeringRealm, sname: ctx.body.sname,
      eText: 'the S4U request would be referred to ' + s4u.targetRealm +
             ', and this realm holds no usable outgoing trust key for it' +
             (principals.trustUnavailableReason(['krbtgt', s4u.targetRealm],
                                                ctx.answeringRealm)
               ? ': ' + principals.trustUnavailableReason(
                 ['krbtgt', s4u.targetRealm], ctx.answeringRealm) : '')
    });
  }
  const out = await issueReferral(Object.assign({}, ctx, {
    trust: trust, targetRealm: s4u.targetRealm,
    basePart: s4u.basePart || null,
    forwardable: s4u.forwardable,
    transitedReset: !!s4u.transitedReset,
    carriesUser: !!s4u.carriesUser,
    authorizationDataFor: s4u.authorizationDataFor || null
  }));
  log.debug("Leaving s4uReferralReply(). Referred to " + s4u.targetRealm);
  return out;
}

function ticketFlagsForReferral(presented) {
  log.debug("Entering ticketFlagsForReferral().");
  log.debug("Leaving ticketFlagsForReferral().");
  // Without TRANSITED-POLICY-CHECKED too: only the KDC that checked may say
  // so, and crossRealmPath() decides whether this one did (#430).
  return (presented || []).filter(function (f) {
    return f !== msgs.TICKET_FLAG.INITIAL &&
           f !== msgs.TICKET_FLAG.TRANSITED_POLICY_CHECKED;
  });
}

// ---------------------------------------------------------------------------
// S4U — the two halves of "on behalf of somebody else" ([MS-SFU]).
//
// Ordinarily a TGS-REQ produces a ticket for whoever presented the TGT. These
// two extensions change that, and the whole of delegation is the KDC's decision
// about whether to allow it:
//
//   **S4U2Self** (padata PA-FOR-USER). A service asks for a ticket to ITSELF naming a
//   user who is not involved at all — no password, no ticket, no consent. It is how a
//   service that authenticated somebody by other means gets a Kerberos identity for
//   them. Anyone with a service account can do this; it is not a privilege, because the
//   ticket is to yourself.
//
//   **S4U2Proxy** (option cname-in-addl-tkt, evidence in additional-tickets). The service
//   then asks for a ticket to ANOTHER service as that user. THIS is the privilege, and
//   what authorizes it is one of two attributes on two different accounts:
//
//     * CLASSIC constrained delegation — `msDS-AllowedToDelegateTo` on the
//       FRONT-END account, listing the services it may reach. Only a domain
//       admin can set it.
//     * RESOURCE-BASED (RBCD) — `msDS-AllowedToActOnBehalfOfOtherIdentity` on
//       the BACK-END account, listing who may act on its behalf. Whoever
//       controls that object can set it, which is why RBCD turns "I can write
//       to this computer account" into "I can reach this service as anybody".
//
// Two more asymmetries that matter and are easy to miss:
//
//   * **BOTH mechanisms require the evidence ticket to be FORWARDABLE**
//     (#492, 2026-10-06). [MS-SFU] 3.2.5.2.1 refuses non-forwardable evidence
//     for classic delegation (STATUS_NO_MATCH) and 3.2.5.2.3 for
//     resource-based delegation (STATUS_ACCOUNT_RESTRICTION) — the second
//     since the CVE-2020-16996 update (its footnote 27), which closed the
//     path by which a protected user's non-forwardable ticket reached a back
//     end through RBCD. Samba's KDC (`mssfu.c`) and MIT's
//     (`check_tgs_s4u2proxy()`) refuse it for both, and Samba's
//     `test_rbcd_non_forwardable` expects exactly that of Windows. Until #492
//     this KDC let RBCD through with non-forwardable evidence, which is what
//     the commonly repeated "RBCD needs no forwardable evidence" described
//     before 2020. A forwardable ticket out of S4U2Self is granted where the
//     issuance policy allows the service to impersonate and the user is not
//     protected (#186, standing for TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION
//     and NOT_DELEGATED).
//   * **RBCD additionally requires PA-PAC-OPTIONS with the RBCD bit**, and
//     [MS-SFU] says a KDC MUST answer KDC_ERR_BADOPTION without it. That error
//     mentions nothing about padata, so it is refused here with an explanation.
//
// Returns { mode, clientName, clientRealm, evidencePart, transited, error }.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// S4U2SELF ACROSS REALMS (#430 Phase 2). The four places a KDC can stand in
// [MS-SFU]'s walk (kerberos/CLAUDE.md, *DELEGATION ACROSS A TRUST*), told
// apart by three realms — this one, the user's (PA-FOR-USER's userRealm)
// and the requester's (the presented ticket's crealm) — and by whether the
// presented ticket already carries the USER's PAC:
//
//   1. OUTBOUND: the user is of another realm and the presented ticket does
//      not carry them — refer the requester toward the user's realm, with no
//      S4U information in the ticket (4.2 steps 1 and 2).
//   2. THE USER'S REALM: the user is ours and the requester is not — this
//      KDC cannot issue a ticket to a service it does not hold, so it builds
//      the user's PAC and returns it in a referral TGT toward the requester's
//      realm whose cname is still the REQUESTER's (3.2.5.1.1; step 4). Not
//      forwardable for a protected user.
//   3. WALKING BACK: neither is ours and the presented ticket carries the
//      user — refer it onward toward the requester, its PAC SID-filtered and
//      re-signed.
//   4. HOME: the requester is ours and the presented ticket carries the user
//      — issue the ticket to the service for the user (3.2.5.1.2; step 6),
//      the PAC re-signed by the cross-realm branch of answerTgsReq(). The
//      issuance policy decides it, with the trust's facts: a trust accepting
//      the user's realm and the service listing it (krb5S4uSelfRealm); a
//      trust refusal refuses the request, any other leaves the ticket not
//      forwardable, as within a realm.
//
// Answers null within one realm (and for the development partner, which
// holds no records), a `self-referral` for 1–3, `self` for 4, or a refusal.
// ---------------------------------------------------------------------------
// WHAT AN S4U2SELF REQUEST'S TICKET IS USED FOR: the person the request
// names, where the ticket's PAC carries them, else its own client; and the
// path, and the PAC's client, checked for the one it is.
function selfCrossing(ctx, forUser) {
  log.debug("Entering selfCrossing().");
  const ticketPart = ctx.ticketPart;
  const ours = ctx.answeringRealm;
  const issuer = String(ctx.apReq.ticket.realm || '');
  const userName = forUser.userName.name.join('/');
  const carried = issuer !== ours ?
    pacIdentity(ticketPart.authorizationData, issuer) : null;
  const carriesUser = !!carried && carried.name === userName &&
    carried.realm.toUpperCase() ===
      String(forUser.userRealm || '').toUpperCase() &&
    carried.name !== ticketPart.cname.name.join('/');
  const path = crossRealmPath(ticketPart, ctx.apReq, ours, false, carriesUser,
                              ctx.body.sname);
  if (carriesUser && !path.problem) {
    path.problem = arrivalOf(ticketPart, issuer, ours, ctx.body.sname,
      { name: forUser.userName.name, realm: carried.realm });
  }
  log.debug("Leaving selfCrossing(). " + (carriesUser ? 'The person\'s.' :
                                          'Its client\'s.'));
  return { carried: carried, carriesUser: carriesUser, path: path };
}

async function crossRealmSelf(ctx, forUser, intent, x509, crossing) {
  log.debug("Entering crossRealmSelf().");
  const ticketPart = ctx.ticketPart;
  const body = ctx.body;
  const ours = ctx.answeringRealm;
  let userRealm = String(forUser.userRealm || '');
  const requesterRealm = String(ticketPart.crealm || '');
  const issuer = String(ctx.apReq.ticket.realm || '');
  if (ours !== principals.REALM ||
      (userRealm === ours && requesterRealm === ours)) {
    log.debug("Leaving crossRealmSelf(). Within one realm.");
    return null;
  }
  const register = principals.trustRegister();
  const userName = forUser.userName.name.join('/');
  const carried = crossing.carried;
  const carriesUser = crossing.carriesUser;
  const presentedForwardable = (ticketPart.flags || [])
    .indexOf(msgs.TICKET_FLAG.FORWARDABLE) !== -1;
  const referTo = function (realmName, extra) {
    log.debug("Entering referTo(). " + realmName);
    const next = register ? register.nextHopForRealm(realmName) : '';
    if (!next) {
      log.debug("Leaving referTo(). No route.");
      return refuseS4u(intent, 68, {
        errorCode: 'STS-KRB-0234',
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ours, sname: body.sname,
        eText: 'S4U2Self for ' + userName + '@' + userRealm + ' needs a ' +
               'path toward ' + realmName + ', and no enabled trust of ' +
               ours + ' routes it (ou=kerberosTrusts)'
      });
    }
    log.debug("Leaving referTo(). " + next);
    return Object.assign({ mode: 'self-referral', targetRealm: next,
                           intent: null }, extra || {});
  };

  // 2. THE USER'S REALM.
  if (userRealm === ours) {
    const clash = principals.userNameRefusal(forUser.userName.name, ours);
    if (clash) {
      log.debug("Leaving crossRealmSelf(). The name is not one person's.");
      // error-code: none — the code is the refusal's own, STS-KRB-0282 or 0275
      return refuseS4u(intent, clash.code, {
        errorCode: clash.errorCode,
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ours, sname: body.sname,
        eText: 'S4U2Self: ' + clash.eText
      });
    }
    const account = principals.accountRefusal(forUser.userName.name, ours);
    if (account) {
      log.debug("Leaving crossRealmSelf(). The named account is disabled.");
      return refuseS4u(intent, account.code, {
        // error-code: none — the code is the refusal's own, STS-KRB-0129 or 0272
        errorCode: account.errorCode,
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ours, sname: body.sname,
        eText: 'S4U2Self named ' + userName + '@' + ours + ': ' +
               account.eText
      });
    }
    const user = principals.findOrCreateUser(forUser.userName.name, ours);
    if (!user) {
      log.debug("Leaving crossRealmSelf(). No such user.");
      return refuseS4u(intent, 6, {
        errorCode: 'STS-KRB-0005',
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ours, sname: body.sname,
        eText: 'S4U2Self named ' + userName + '@' + ours + ', which this ' +
               'KDC does not know and will not create'
      });
    }
    const protectedUser = krb5Delegation().isProtected(user.name, ours);
    log.info('krb5: S4U2Self across realms — ' + ours + ' is the realm of ' +
             userName + ' and builds their PAC for ' +
             ticketPart.cname.name.join('/') + '@' + requesterRealm +
             ', in a referral TGT toward that realm' +
             (protectedUser ? ' (NOT forwardable: the user is protected)' :
              ''));
    log.debug("Leaving crossRealmSelf(). The user's realm.");
    return referTo(requesterRealm, {
      transitedReset: true,
      forwardable: presentedForwardable && !protectedUser,
      authorizationDataFor: async function (serverKey, kdcKey) {
        log.debug("Entering authorizationDataFor(). The user's PAC.");
        log.debug("Leaving authorizationDataFor().");
        return kpac.wrapPacAsAuthorizationData(await buildPacFor(user, {
          authtime: ticketPart.authtime, clientRealm: ours,
          serverKey: serverKey, kdcKey: kdcKey, isTgt: true,
          pacRequested: true
        }));
      }
    });
  }

  // 1. OUTBOUND, toward the user's realm.
  if (!carriesUser) {
    log.info('krb5: S4U2Self for ' + userName + '@' + userRealm + ' by ' +
             ticketPart.cname.name.join('/') + '@' + requesterRealm + ': ' +
             'referred toward the user\'s realm, with no S4U information ' +
             '([MS-SFU] 4.2 step 2)');
    log.debug("Leaving crossRealmSelf(). Outbound.");
    return referTo(userRealm, null);
  }

  // A USER OF A REALM THAT IS SERVED HERE (#3440): the ticket names the realm
  // as it is spelled there, which the request may not, and that realm is
  // asked again, for its PAC may be older than what it knows now.
  if (principals.clientsRealm(carried.realm)) {
    userRealm = carried.realm;
  }
  const away = await principals.refusalAtHome(
    { crealm: userRealm, cname: forUser.userName }, { named: true });
  const theirs = away ? away.refusal
    : principals.namedPersonRefusal(forUser.userName.name, userRealm);
  if (theirs) {
    log.debug("Leaving crossRealmSelf(). The user's realm refused.");
    return refuseS4u(intent, theirs.code, {
      // error-code: none — the refusal's own: STS-KRB-0129, 0207, 0228, 0272, 0275, 0282, CORE-0121, CELL-0183
      errorCode: theirs.errorCode,
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ours, sname: body.sname,
      eText: 'S4U2Self named ' + userName + '@' + userRealm + ': ' +
             theirs.eText
    });
  }

  // 3. WALKING BACK, toward the requester's realm.
  if (requesterRealm !== ours) {
    log.info('krb5: S4U2Self for ' + userName + '@' + userRealm + ' walks ' +
             'back toward ' + requesterRealm + ' through ' + ours);
    log.debug("Leaving crossRealmSelf(). Walking back.");
    return referTo(requesterRealm, { carriesUser: true });
  }

  // 4. HOME: the ticket, decided by the issuance policy across the trust.
  // The user is of another realm, so what they hold is what was granted to
  // their name or to the SIDs their PAC carries once filtered (#430,
  // `common/roles.js`) — filtered here once, for the ticket it is re-signed
  // into below.
  const homePacs = carriesUser ? carriedPacs(ticketPart) : [];
  const homeArrival = homePacs.length
    ? filterArriving(homePacs[0].bytes, issuer, ours,
                     userName + '@' + userRealm, ticketPart) : null;
  const decision = krb5Delegation().decide({
    mechanism: 'self', requester: ticketPart.cname.name,
    subject: forUser.userName.name, subjectRealm: userRealm,
    target: ticketPart.cname.name, realm: ours, trustPartner: issuer,
    subjectSids: homeArrival && !homeArrival.refused
      ? (homeArrival.sids || []) : []
  });
  if (!decision.allowed && TRUST_REFUSAL_CODES[decision.refusal]) {
    log.info('krb5: REFUSING S4U2Self across realms — ' + decision.why);
    log.debug("Leaving crossRealmSelf(). The policy refused.");
    // error-code: none — the code is the policy refusal's own, STS-KRB-0230..0233
    return refuseS4u(intent, 12, {
      errorCode: TRUST_REFUSAL_CODES[decision.refusal],
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ours, sname: body.sname,
      eText: 'S4U2Self for a user of ' + userRealm + ' was refused: ' +
             decision.why
    });
  }
  const forwardable = !!decision.allowed && presentedForwardable;
  log.info('krb5: S4U2Self across realms — ' + ours + ' issues ' +
           ticketPart.cname.name.join('/') + ' a ticket for ' + userName +
           '@' + userRealm + ', the PAC ' + userRealm + ' built' +
           (forwardable ? ', FORWARDABLE' : ', NOT forwardable'));
  log.debug("Leaving crossRealmSelf(). Home.");
  return {
    mode: 'self',
    carriesUser: true,
    carriedWhole: carried.whole,
    clientName: { type: forUser.userName.type || 1,
                  name: forUser.userName.name },
    clientRealm: userRealm,
    impersonated: null,
    // #747 item 2: what the user holds here, for a role asked of them
    // (krb5.s4uRoleSubject = user) — the SIDs their PAC carried, filtered.
    subjectSids: homeArrival && !homeArrival.refused
      ? (homeArrival.sids || []) : [],
    requester: principals.find(ticketPart.cname.name, ours),
    evidencePart: null,
    transited: [],
    forwardable: forwardable,
    x509: x509,
    intent: Object.assign({}, intent, {
      outcome: 'issued',
      authorizedBy: decision.allowed
        ? decision.authorizedBy + ' Across the trust with ' + issuer +
          '. The ticket is ' + (forwardable ? '' : 'NOT ') + 'FORWARDABLE.'
        : 'nothing — S4U2Self is a request for a ticket to YOURSELF; the ' +
          'issuance policy did not allow it as an impersonation, so the ' +
          'ticket is NOT forwardable: ' + decision.why,
      note: 'Across the trust with ' + issuer + ': the user\'s realm, ' +
            userRealm + ', built the PAC.'
    })
  };
}

async function resolveS4u(ctx) {
  log.debug('Entering resolveS4u().');
  const body = ctx.body;
  const ticketPart = ctx.ticketPart;
  const plain = {
    mode: 'none',
    clientName: ticketPart.cname,
    clientRealm: ticketPart.crealm,
    evidencePart: null,
    transited: []
  };

  const forUserPa = (ctx.request.padata || []).filter(function (pa) {
    return pa.type === msgs.PA_TYPE.FOR_USER;
  })[0];
  // PA-S4U-X509-USER ([MS-SFU] 2.2.2, #186): S4U2Self naming the user by
  // name and realm or by CERTIFICATE. Where both padata are sent the KDC uses
  // this one, as [MS-SFU] 3.2.5.1.2 says.
  const x509Pa = (ctx.request.padata || []).filter(function (pa) {
    return pa.type === msgs.PA_TYPE.S4U_X509_USER;
  })[0];
  const wantsSelf = !!(forUserPa || x509Pa);
  const wantsProxy = (body.kdcOptions || []).indexOf(
      msgs.KDC_OPTION.CNAME_IN_ADDL_TKT) !== -1;

  if (!wantsSelf && !wantsProxy) {
    log.debug('Leaving resolveS4u(). an ordinary TGS request.');
    return plain;
  }

  // The account that is ASKING. For S4U it is a service acting for somebody
  // else, and its own attributes are what decide whether it may.
  const requester = principals.find(ticketPart.cname.name, ticketPart.crealm);
  const requesterName = ticketPart.cname.name.join('/');

  // ---------------------------------------------------------------------------
  // WHAT THIS REQUEST IS TRYING TO DO, for /admin/delegation.
  //
  // Built HERE — the first line at which the request is known to be an S4U one
  // at all — and carried onto every refusal below through refuseS4u(), so that
  // the twelve ways this function can say no produce twelve ROWS rather than
  // twelve log lines. A refused delegation is the row people actually come to
  // that page for: it names the two accounts, the two attributes, and which of
  // them was missing, at the moment the KDC decided.
  //
  // It is MUTATED as facts arrive rather than built once at the bottom, because
  // most of the refusals happen before most of the facts exist — the checksum
  // fails before the impersonated user is resolved, the evidence fails to
  // decrypt before the authorization is consulted — and a row that named
  // nobody would be the row that most needed to.
  //
  // `type` starts as the mechanism the OPTIONS asked for and is narrowed to
  // classic or resource-based once the authorization check has decided which
  // attribute permitted it. A refusal earlier than that keeps the provisional
  // value, which is honest: nothing had chosen between them yet.
  //
  // Note that the intermediary carries BOTH an identity and an application.
  // `HTTP/frontend.example.com` is one party with an entry in each container —
  // it authenticates, so the funnel files it under ou=users, and tickets are
  // issued FOR it, so applications.js files it under ou=applications — and the
  // page links to both. Since #2668 the APPLICATION is the one the service
  // IS — an application listing the SPN on `krb5ServicePrincipalName`, if
  // one does — so the map draws that application's one box, and the
  // principal stays on the row as the identity it presented.
  // ---------------------------------------------------------------------------
  const requesterPrincipal = requesterName + '@' + ticketPart.crealm;
  const intent = {
    protocol: 'Kerberos v5',
    type: wantsSelf ? 'krb5-s4u2self' : 'krb5-s4u2proxy-classic',
    initial: {
      // Filled in when the request says who it is impersonating: out of
      // PA-FOR-USER for S4U2Self, out of the evidence ticket for S4U2Proxy.
      presented: '',
      what: 'the user being impersonated, who is not involved in this exchange'
    },
    intermediary: {
      presented: requesterPrincipal,
      // The APPLICATION the requester is (#2668), its principal beside it.
      application: serviceApplicationOf(ticketPart.cname.name,
                                        ticketPart.crealm),
      what: 'the service that asked, and the only party here that presented ' +
            'a credential of its own'
    },
    target: {
      application: serviceApplicationOf(body.sname.name, ctx.answeringRealm),
      what: wantsSelf
        ? 'itself — S4U2Self is a request for a ticket to yourself'
        : 'the service being reached on the user\'s behalf'
    },
    consumed: [{
      kind: 'Kerberos TGS ticket',
      note: 'the requester\'s own service ticket, presented in the PA-TGS-REQ'
    }]
  };

  // ----- S4U2Self -----
  if (wantsSelf) {
    if (wantsProxy) {
      log.debug("Leaving resolveS4u().");
      return refuseS4u(intent, 13, {
        errorCode: 'STS-KRB-0002',
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ctx.answeringRealm,
        sname: body.sname,
        eText: 'PA-FOR-USER and cname-in-addl-tkt were BOTH sent. Those are ' +
               'the two halves of S4U and they are separate requests: ' +
               'S4U2Self obtains the evidence ticket, and S4U2Proxy then ' +
               'presents it.'
      });
    }
    let forUser;
    // PA-S4U-X509-USER, when sent (#186): its checksum (under the key below),
    // the request's nonce, and the user by name or by certificate.
    let x509 = null;
    // THE KEY PA-S4U-X509-USER IS CHECKSUMMED UNDER (#2704): [MS-SFU] 2.2.2,
    // "the session key from the Authenticator in the TGS request, if
    // present. Otherwise, ... the session key of the TGT", and the SAME key
    // for the reply's copy. MIT's client keys it with the subkey it always
    // sends (s4u_creds.c, build_pa_s4u_x509_user()) and MIT's KDC verifies
    // with `tgs_subkey ? tgs_subkey : tgs_session` (kdc_util.c,
    // kdc_process_s4u_x509_user()). ONE key, chosen by the request — never
    // "whichever verifies". FAST changes nothing: the subkey is the
    // PA-TGS-REQ Authenticator's, not the armor key. Until #2704 this was the
    // session key alone, and every MIT `kvno -U` was refused STS-KRB-0171.
    const s4uSubkey = ctx.authenticator && ctx.authenticator.subkey;
    const s4uChecksumKey = s4uSubkey
      ? { etype: s4uSubkey.etype, key: s4uSubkey.key }
      : { etype: ticketPart.key.etype, key: ctx.sessionKey };
    const s4uKeyName = s4uSubkey ? 'the TGS-REQ Authenticator\'s subkey'
                                 : 'the TGT session key';
    if (x509Pa) {
      const delegationLib = krb5Delegation();
      try {
        x509 = delegationLib.readS4uX509User(x509Pa.value);
      } catch (e) {
        log.debug("Leaving resolveS4u().");
        return refuseS4u(intent, 13, {
          errorCode: 'STS-KRB-0170',
          crealm: ticketPart.crealm, cname: ticketPart.cname,
          realm: ctx.answeringRealm, sname: body.sname,
          eText: 'PA-S4U-X509-USER does not decode: ' + e.message
        });
      }
      intent.initial.presented = (x509.cname
        ? x509.cname.name.join('/') : 'a certificate') + '@' + x509.crealm;
      intent.consumed.push({
        kind: 'PA-S4U-X509-USER',
        note: 'names the user by ' + (x509.certificate
          ? 'certificate' + (x509.cname ? ' and name' : '') : 'name') +
          ', checksummed under ' + s4uKeyName
      });
      if (!(await delegationLib.verifyS4uX509User(x509, s4uChecksumKey))) {
        log.info('krb5: the PA-S4U-X509-USER checksum does not verify for ' +
                 requesterName + ' under ' + s4uKeyName);
        log.debug("Leaving resolveS4u().");
        return refuseS4u(intent, 41, {
          errorCode: 'STS-KRB-0171',
          crealm: ticketPart.crealm, cname: ticketPart.cname,
          realm: ctx.answeringRealm, sname: body.sname,
          eText: 'the PA-S4U-X509-USER checksum does not verify under ' +
                 s4uKeyName + '. It is the required checksum (HMAC-MD5 ' +
                 'for RC4) of the Authenticator\'s subkey when the ' +
                 'TGS-REQ carries one, and of the TGT session key ' +
                 'otherwise ([MS-SFU] 2.2.2), at key usage 26, over the ' +
                 'DER of the S4UUserID.'
        });
      }
      if (x509.nonce !== body.nonce) {
        log.debug("Leaving resolveS4u().");
        return refuseS4u(intent, 13, {
          errorCode: 'STS-KRB-0172',
          crealm: ticketPart.crealm, cname: ticketPart.cname,
          realm: ctx.answeringRealm, sname: body.sname,
          eText: 'the S4UUserID\'s nonce (' + x509.nonce + ') is not the ' +
                 'request body\'s (' + body.nonce + ')'
        });
      }
      let userComponents = x509.cname ? x509.cname.name : null;
      if (x509.certificate) {
        const mapped = delegationLib.userFromCertificate(x509.certificate);
        if (!mapped.ok) {
          log.debug("Leaving resolveS4u().");
          return refuseS4u(intent, 6, {
            errorCode: 'STS-KRB-0173',
            crealm: ticketPart.crealm, cname: ticketPart.cname,
            realm: ctx.answeringRealm, sname: body.sname,
            eText: 'the PA-S4U-X509-USER certificate names nobody here: ' +
                   mapped.why
          });
        }
        // An NT-ENTERPRISE name beside the certificate (#2705) is compared
        // as the person it names, not as its text.
        const namedBeside = x509.cname
          ? principals.resolveEnterpriseName(x509.cname, x509.crealm) : null;
        if (namedBeside && namedBeside.outcome === 'person') {
          userComponents = namedBeside.name.name;
        }
        if (userComponents && userComponents.join('/') !== mapped.username) {
          log.debug("Leaving resolveS4u().");
          return refuseS4u(intent, 75, {
            errorCode: 'STS-KRB-0174',
            crealm: ticketPart.crealm, cname: ticketPart.cname,
            realm: ctx.answeringRealm, sname: body.sname,
            eText: 'the PA-S4U-X509-USER name ' + userComponents.join('/') +
                   ' is not the person its certificate names (' +
                   mapped.username + ')'
          });
        }
        userComponents = [mapped.username];
      }
      if (!userComponents) {
        log.debug("Leaving resolveS4u().");
        return refuseS4u(intent, 13, {
          errorCode: 'STS-KRB-0175',
          crealm: ticketPart.crealm, cname: ticketPart.cname,
          realm: ctx.answeringRealm, sname: body.sname,
          eText: 'PA-S4U-X509-USER names no user: it carries neither a ' +
                 'cname nor a subject-certificate'
        });
      }
      forUser = {
        userName: { type: x509.cname ? x509.cname.type : 1,
                    name: userComponents },
        userRealm: x509.crealm
      };
      intent.initial.presented = userComponents.join('/') + '@' +
                                 x509.crealm;
    } else {
      try {
        forUser = msgs.readPaForUser(forUserPa.value);
      } catch (e) {
        log.debug("Leaving resolveS4u().");
        return refuseS4u(intent, 13, {
          errorCode: 'STS-KRB-0003',
          crealm: ticketPart.crealm, cname: ticketPart.cname,
          realm: ctx.answeringRealm,
          sname: body.sname, eText: 'PA-FOR-USER does not decode: ' + e.message
        });
      }

      // Who is being impersonated, as soon as the padata says so — before
      // the checksum is verified, deliberately. A request that named
      // somebody and then failed the integrity check is precisely the row
      // worth having: it says who somebody TRIED to become.
      intent.initial.presented =
        forUser.userName.name.join('/') + '@' + forUser.userRealm;
      intent.consumed.push({
        kind: 'PA-FOR-USER',
        note: 'names the user, checksummed under the requester\'s TGT ' +
              'session key — integrity, not authorization'
      });

      // The checksum is what stops a service naming a user it did not
      // authenticate... and note exactly what it proves: only that whoever
      // built this padata holds the TGT's session key. It is integrity, not
      // authorization. [MS-SFU] section 2.2.1 fixes the algorithm as HMAC-MD5
      // at key usage 17 whatever the session key's etype.
      if (!mode.allowsLegacyHashes()) {
        log.debug("Leaving resolveS4u(). HMAC-MD5 is not allowed.");
        return refuseS4u(intent, 12, {
          errorCode: 'STS-KRB-0256',
          crealm: ticketPart.crealm, cname: ticketPart.cname,
          realm: ctx.answeringRealm,
          sname: body.sname,
          eText: 'S4U2Self is checksummed with HMAC-MD5, which this realm ' +
                 'does not use unless crypto.allowLegacyHashes is on.'
        });
      }
      const arcfour = stsCrypto.krb5Etype(23);
      const expected = await stsCrypto.krb5Checksum(arcfour.id, ctx.sessionKey,
        stsCrypto.KRB5_KEY_USAGE.PA_FOR_USER_CKSUM,
        s4uByteArray(forUser.userName, forUser.userRealm, forUser.authPackage));
      if (!stsCrypto.bytesEqualConstantTime(expected, forUser.cksum.checksum)) {
        log.info('krb5: the PA-FOR-USER checksum does not verify for ' +
                 requesterName);
        log.debug("Leaving resolveS4u().");
        return refuseS4u(intent, 13, {
          errorCode: 'STS-KRB-0004',
          crealm: ticketPart.crealm, cname: ticketPart.cname,
          realm: ctx.answeringRealm,
          sname: body.sname,
          eText: 'the PA-FOR-USER checksum does not verify. It is ' +
                 'HMAC-MD5 (not the session key\'s own checksum type) at ' +
                 'key usage 17, over the name type as four little-endian ' +
                 'bytes then the name components, the realm and the ' +
                 'auth-package concatenated.'
        });
      }
      if (forUser.cksum.type !== arcfour.checksumType) {
        log.info('krb5: PA-FOR-USER carries cksumtype ' + forUser.cksum.type +
            ' ' +
            'rather than -138');
      }
    }

    // AN NT-ENTERPRISE NAME (#2705, RFC 6806 section 5; [MS-SFU]
    // 3.1.5.1.1.1 lets a service name the user by UPN): resolved to the
    // person it names, AFTER the checksum — which covers the name as sent —
    // and before anything reads the name as a username. The ticket and the
    // reply's PA-S4U-X509-USER name the canonical person; a suffix a trust
    // routes becomes the user's realm, and crossRealmSelf() refers it on.
    // See krb5_principals.js's resolveEnterpriseName().
    const named = principals.resolveEnterpriseName(forUser.userName,
                                                   forUser.userRealm);
    if (named && named.outcome === 'refused') {
      log.debug("Leaving resolveS4u(). The enterprise name names nobody.");
      // error-code: none — the code is the resolver's own, STS-KRB-0273..0275
      return refuseS4u(intent, named.code, {
        errorCode: named.errorCode,
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ctx.answeringRealm, sname: body.sname,
        eText: 'S4U2Self named ' + forUser.userName.name.join('/') + ': ' +
               named.eText
      });
    }
    if (named && named.outcome === 'person') {
      intent.initial.presented = named.name.name.join('/') + '@' +
        named.realm + ' (named as ' + forUser.userName.name.join('/') + ')';
      forUser = Object.assign({}, forUser, { userName: named.name,
                                             userRealm: named.realm });
      if (x509) {
        x509 = krb5Delegation().withUser(x509, named.name, named.realm);
      }
    } else if (named && named.outcome === 'referral') {
      forUser = Object.assign({}, forUser, { userRealm: named.realm });
    }

    // A service may only ask for a ticket to ITSELF this way.
    if (body.sname.name.join('/') !== requesterName) {
      log.debug("Leaving resolveS4u().");
      return refuseS4u(intent, 13, {
        errorCode: 'STS-KRB-0006',
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ctx.answeringRealm,
        sname: body.sname,
        eText: 'S4U2Self is a request for a ticket to YOURSELF: ' +
            requesterName + ' ' +
            'asked for ' +
               body.sname.name.join('/') + '. Reaching another service on a ' +
               'user\'s behalf is S4U2Proxy, which needs the evidence ticket ' +
               'and an authorization to match.'
      });
    }
    // S4U2SELF ACROSS REALMS (#430 Phase 2, [MS-SFU] 3.1.5.1.1.2 and 4.2):
    // a referral toward the user's realm, the user's realm answering with a
    // referral TGT that carries the user's PAC, and that PAC walked back to
    // the service's realm, which issues the ticket. See crossRealmSelf().
    //
    // The ticket's path first, before anybody is looked up or created.
    const crossing = selfCrossing(ctx, forUser);
    if (crossing.path.problem) {
      const refused = crossing.path.problem;
      log.info('krb5: refused S4U2Self by ' + requesterPrincipal + ': ' +
               refused.message);
      log.debug("Leaving resolveS4u(). The ticket's path is refused.");
      // error-code: none — the path check's own, STS-KRB-0226..0228, 0284, 0285
      return refuseS4u(intent, refused.kdc || 28, {
        errorCode: refused.code,
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ctx.answeringRealm, sname: body.sname,
        eText: refused.message
      });
    }
    const across = await crossRealmSelf(ctx, forUser, intent,
      x509 ? { parsed: x509, sessionKey: s4uChecksumKey } : null,
      crossing);
    if (across) {
      log.debug("Leaving resolveS4u(). Across a trust.");
      return Object.assign(across, { path: crossing.path });
    }

    // Created on demand, exactly as at the AS exchange: a front-end may name
    // any user, and the whole point of S4U2Self is that the named account is
    // not involved and never proves anything. A reserved name still fails,
    // which is the only way to see what a service gets back when it
    // impersonates somebody who does not exist.
    // NOR A NAME THAT IS NOT ONE PERSON'S (#3349), as at the AS exchange.
    const clash = principals.userNameRefusal(forUser.userName.name,
                                             forUser.userRealm);
    if (clash) {
      log.debug("Leaving resolveS4u(). The name is not one person's.");
      // error-code: none — the code is the refusal's own, STS-KRB-0282 or 0275
      return refuseS4u(intent, clash.code, {
        errorCode: clash.errorCode,
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ctx.answeringRealm, sname: body.sname,
        eText: 'S4U2Self: ' + clash.eText
      });
    }
    // A DISABLED ACCOUNT CANNOT BE IMPERSONATED (2026-09-17) either: an
    // S4U2Self ticket is a ticket FOR that person.
    const account = principals.accountRefusal(forUser.userName.name,
                                              forUser.userRealm);
    if (account) {
      log.debug("Leaving resolveS4u(). The named account is disabled.");
      return refuseS4u(intent, account.code, {
        // error-code: none — the code is the refusal's own, STS-KRB-0129 or 0272
        errorCode: account.errorCode,
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ctx.answeringRealm,
        sname: body.sname,
        eText: 'S4U2Self named ' + forUser.userName.name.join('/') + '@' +
               forUser.userRealm + ': ' + account.eText
      });
    }
    const user = principals.findOrCreateUser(forUser.userName.name,
                                             forUser.userRealm);
    if (!user) {
      log.debug("Leaving resolveS4u().");
      return refuseS4u(intent, 6, {
        errorCode: 'STS-KRB-0005',
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ctx.answeringRealm,
        sname: body.sname,
        eText: 'S4U2Self named ' + forUser.userName.name.join('/') + '@' +
               forUser.userRealm +
               ', which this KDC does not know and will not create. The name ' +
               'is either reserved ' +
               '(' + principals.reservedUnknown().join(', ') + '), ' +
               'service-shaped, or in a realm this KDC does not serve'
      });
    }
    log.info('krb5: S4U2Self — ' + requesterName + ' is asking for a ticket ' +
      'to itself on behalf ' +
      'of ' + forUser.userName.name.join('/') + '@' + forUser.userRealm + ' ' +
      '(no involvement from that account at all)');
    // THE ISSUANCE POLICY (#186): S4U2Self is an IMPERSONATION by the service
    // of itself. It is never refused for it — a ticket to yourself is not the
    // privilege — but only an allowed one is FORWARDABLE, which is what
    // S4U2Proxy's classic form then needs: the service's semantics must allow
    // impersonation (Active Directory's TRUSTED_TO_AUTHENTICATE_FOR_
    // DELEGATION), and the user must not be protected (NOT_DELEGATED,
    // Protected Users).
    const selfDecision = krb5Delegation().decide({
      mechanism: 'self', requester: ticketPart.cname.name,
      subject: forUser.userName.name, subjectRealm: forUser.userRealm,
      target: ticketPart.cname.name, realm: ticketPart.crealm
    });
    log.debug('Leaving resolveS4u(). mode=self');
    return {
      mode: 'self',
      clientName: { type: user.type, name: user.name },
      clientRealm: forUser.userRealm,
      impersonated: user,
      requester: requester,
      evidencePart: null,
      transited: [],
      // #186: whether the ticket is FORWARDABLE, the policy's answer; and a
      // PA-S4U-X509-USER to answer in the reply.
      forwardable: !!selfDecision.allowed,
      path: crossing.path,
      x509: x509 ? { parsed: x509, sessionKey: s4uChecksumKey } : null,
      // Carried out to handleTgsReq(), which records it once the ticket has
      // actually been built — an act recorded here would be one this KDC had
      // decided to allow and might still fail to encode.
      //
      // S4U2Self is not a privilege and nothing authorizes it, which the row
      // says in the same column that names an attribute for the other two. An
      // empty `authorizedBy` beside a `policed: true` type would read as a
      // check this KDC forgot to make.
      intent: Object.assign({}, intent, {
        outcome: 'issued',
        authorizedBy: selfDecision.allowed
          ? selfDecision.authorizedBy + ' The ticket is FORWARDABLE.'
          : 'nothing — S4U2Self is a request for a ticket to YOURSELF, so ' +
            'any account with a service ticket can make it; the issuance ' +
            'policy did not allow it as an impersonation, so the ticket is ' +
            'NOT forwardable: ' + selfDecision.why,
        note: selfDecision.allowed
          ? 'The issuance policy allowed this impersonation, so the ticket ' +
            'is FORWARDABLE and classic S4U2Proxy can use it as evidence.'
          : 'The ticket is NOT forwardable. This succeeds; a classic ' +
            'S4U2Proxy with it as evidence will fail a step later, ' +
            'complaining about the evidence rather than about why.'
      })
    };
  }

  // ----- S4U2Proxy -----
  const additional = body.additionalTickets || [];
  if (!additional.length) {
    log.debug("Leaving resolveS4u().");
    return refuseS4u(intent, 13, {
      errorCode: 'STS-KRB-0007',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm,
      sname: body.sname,
      eText: 'cname-in-addl-tkt was set but additional-tickets is empty. ' +
             'That option means "read the client\'s identity out of the ' +
             'ticket I am also sending", and there is none.'
    });
  }

  // The evidence ticket is a service ticket FOR THE REQUESTER, so the
  // requester's own key opens it. That is the check: a service can only present
  // evidence addressed to itself.
  const evidence = additional[0];
  // EVIDENCE FROM ACROSS A TRUST (#430 Phase 2, [MS-SFU] 3.2.5.2.3): the
  // front end's realm turned its evidence into a cross-realm TGT for the
  // USER, krbtgt/<this realm>@<that realm>, sealed in the trust key — which
  // the front end cannot open, so its flags are the issuing realm's word.
  // It is opened with this realm's INCOMING key from that realm.
  const evidenceAcross = ctx.answeringRealm === principals.REALM &&
    String(evidence.realm || '') !== ctx.answeringRealm &&
    (evidence.sname.name || []).length === 2 &&
    evidence.sname.name[0] === 'krbtgt' &&
    evidence.sname.name[1] === ctx.answeringRealm;
  const evidenceService = principals.find(evidence.sname.name, evidence.realm);
  if (evidenceAcross && !evidenceService) {
    log.debug("Leaving resolveS4u(). Evidence through an unusable trust.");
    return refuseS4u(intent, 7, {
      errorCode: 'STS-KRB-0236',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: 'the evidence ticket came from ' + evidence.realm + ' across ' +
             'a trust this realm cannot use' +
             (principals.trustUnavailableReason(evidence.sname.name,
                                                evidence.realm)
               ? ': ' + principals.trustUnavailableReason(
                 evidence.sname.name, evidence.realm) : '')
    });
  }
  if (!evidenceAcross &&
      (!evidenceService || evidence.sname.name.join('/') !== requesterName)) {
    log.debug("Leaving resolveS4u().");
    return refuseS4u(intent, 13, {
      errorCode: 'STS-KRB-0008',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm,
      sname: body.sname,
      eText: 'the evidence ticket is for ' + evidence.sname.name.join('/') +
             ' ' +
             'but the request comes ' +
             'from ' + requesterName + '. A service may only present ' +
             'evidence addressed to itself — otherwise anyone holding any ' +
             'service ticket could delegate with it.'
    });
  }
  let evidencePart;
  // A PREVIOUS key version of the requester still opens its own evidence, for
  // the TGT's reason — see ticketKeyFor().
  let evidenceKeyVersion = '';
  // The key that opened it: across a trust, the INCOMING inter-realm key,
  // which is also the key its PAC is verified with (below).
  let evidenceOpenedWith = null;
  let evidenceOpening = null;
  try {
    const evidenceProfile = stsCrypto.krb5Etype(evidence.encPart.etype);
    const opening = await ticketKeyFor(evidenceService, evidence.encPart);
    evidenceOpening = opening;
    if (opening.key) {
      evidenceOpenedWith = { etype: evidence.encPart.etype,
                             key: opening.key };
      evidencePart = msgs.readEncTicketPart(await stsCrypto.krb5Decrypt(
        evidenceProfile.id, opening.key,
        stsCrypto.KRB5_KEY_USAGE.KDC_REP_TICKET, evidence.encPart.cipher));
    } else {
      evidenceKeyVersion = opening.eText;
    }
  } catch (e) {
    log.debug("Leaving resolveS4u().");
    return refuseS4u(intent, 13, {
      errorCode: 'STS-KRB-0009',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm,
      sname: body.sname,
      eText: 'the evidence ticket does not decrypt with ' + requesterName +
          '\'s ' +
          'key: ' + e.message
    });
  }
  if (evidenceKeyVersion) {
    log.debug("Leaving resolveS4u().");
    return refuseS4u(intent, 44, {
      errorCode: 'STS-KRB-0115',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm,
      sname: body.sname,
      eText: 'the evidence ticket: ' + evidenceKeyVersion
    });
  }
  // Only evidence that opened is asked whose it is (#3440).
  const evidenceRefusal = await partnerRefusal(evidenceService,
                                               evidence.encPart,
                                               evidenceOpening);
  if (evidenceRefusal) {
    log.debug("Leaving resolveS4u(). The key is not the partner's.");
    // error-code: none — partnerHolds()'s own, STS-KRB-0286 or 0272
    return refuseS4u(intent, evidenceRefusal.kdc, {
      errorCode: evidenceRefusal.code,
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: 'the evidence ticket: ' + evidenceRefusal.message
    });
  }

  // EVIDENCE IS A TICKET, WITH A TICKET'S LIFETIME (2026-12-22): held to its
  // own times exactly as the TGT is (answerTgsReq()). Without this a front
  // end acted for a user for as long as it could get a TGT of its own,
  // however long ago the user's ticket had ended.
  const evidenceAt = now();
  const evidenceEnded = evidencePart.endtime <= evidenceAt;
  if (evidenceEnded ||
      msgs.ticketNotYetValid(evidencePart, evidenceAt.getTime(),
                             clockSkewSeconds() * 1000)) {
    log.info('krb5: REFUSING S4U2Proxy — the evidence ticket is outside its ' +
             'own validity');
    log.debug("Leaving resolveS4u(). The evidence is not valid now.");
    return refuseS4u(intent, evidenceEnded ? 32 : 33, {
      errorCode: 'STS-KRB-0277',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm,
      sname: body.sname,
      eText: evidenceEnded
        ? 'the evidence ticket expired at ' + evidencePart.endtime.toISOString()
        : 'the evidence ticket is not yet valid'
    });
  }

  // Who the evidence says this is about. It is the ticket's cname and NOT
  // anything the request stated, which is the whole of what makes S4U2Proxy
  // different from S4U2Self: the front end cannot name a user here, it can only
  // present a ticket that already names one.
  intent.initial.presented =
    evidencePart.cname.name.join('/') + '@' + evidencePart.crealm;
  intent.consumed.push({
    kind: 'Kerberos evidence ticket',
    note: 'a service ticket to the requester itself, naming ' +
          intent.initial.presented + '; forwardable=' +
          ((evidencePart.flags ||
            []).indexOf(msgs.TICKET_FLAG.FORWARDABLE) !== -1)
  });

  // THE EVIDENCE IS THIS KDC'S OWN (#186): its PAC's ticket and KDC
  // signatures verify with the krbtgt key. The ticket is sealed in the
  // REQUESTER's key, so the requester can rewrite it — set its forwardable
  // flag (CVE-2020-17049, "Bronze Bit") or forge one for anybody — and only a
  // signature it cannot make tells the two apart. Refused in every mode.
  // ACROSS A TRUST (#430) the PAC is the issuing realm's, signed — server,
  // KDC and ticket signature — with the inter-realm key that sealed the
  // ticket (issueReferral() argues it), and it is verified with that key
  // here: the same check, made with the key that applies at this hop. Each
  // realm on a longer path verified the PAC it received the same way before
  // it re-signed it for the next. It must carry a PAC — the user is named
  // nowhere else that a realm vouched for — and that PAC is SID-filtered
  // only after it verified, before anything reads it.
  const acrossPacs = evidenceAcross ?
    kpac.findPacs(evidencePart.authorizationData || []) : [];
  const evidenceCheck = evidenceAcross
    ? (acrossPacs.length
      ? await krb5Delegation().verifyEvidence(evidencePart,
        evidenceOpenedWith, { realm: String(evidence.realm) })
      : { ok: false, why: 'the cross-realm evidence ticket from ' +
                          evidence.realm + ' carries no PAC' })
    : await krb5Delegation().verifyEvidence(evidencePart, ctx.kdcKey);
  if (evidenceAcross && !evidenceCheck.ok) {
    log.info('krb5: REFUSING S4U2Proxy across the trust with ' +
             evidence.realm + ' — ' + evidenceCheck.why);
    log.debug("Leaving resolveS4u(). Evidence across a trust unverified.");
    return refuseS4u(intent, 41, {
      errorCode: 'STS-KRB-0240',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: 'the evidence ticket from across the trust was not accepted: ' +
             evidenceCheck.why
    });
  }
  // Nor does an outside partner's evidence name a realm of this service's:
  // the trust register's rule for a presented ticket (outsideVoucher()).
  const throughRealms = evidenceAcross && principals.trustRegister()
    ? evidenceRealms(evidencePart, ctx.answeringRealm) : [];
  const spokenFor = !throughRealms ? { code: 'STS-KRB-0228', message: 'its ' +
      'transited field is of type ' + evidencePart.transited.type + ', and ' +
      'this KDC reads DOMAIN-X500-COMPRESS (1) only' }
    : (evidenceAcross && principals.trustRegister()
      ? principals.trustRegister().outsideVoucher(String(evidence.realm),
        [String(evidencePart.crealm || '')].concat(throughRealms)) : null);
  if (spokenFor) {
    log.info('krb5: REFUSING S4U2Proxy across the trust with ' +
             evidence.realm + ' — ' + spokenFor.message);
    log.debug("Leaving resolveS4u(). Evidence for a realm served here.");
    return refuseS4u(intent, 28, {
      errorCode: 'STS-KRB-0228',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: 'the evidence ticket: ' + spokenFor.message
    });
  }
  const misnamed = evidenceAcross ? arrivalOf(evidencePart,
    String(evidence.realm), ctx.answeringRealm, body.sname, null) : null;
  if (misnamed) {
    log.debug("Leaving resolveS4u(). The evidence's PAC is not its client's.");
    // error-code: none — the arrival check's own, STS-KRB-0284 or 0285
    return refuseS4u(intent, misnamed.kdc, {
      errorCode: misnamed.code,
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: 'the evidence ticket: ' + misnamed.message
    });
  }
  const evidencePac = evidenceAcross && acrossPacs.length
    ? filterArriving(acrossPacs[0].bytes, String(evidence.realm),
                     ctx.answeringRealm,
                     (evidencePart.cname.name || []).join('/') + '@' +
                     evidencePart.crealm, evidencePart, true) : null;
  if (evidencePac && evidencePac.refused) {
    log.debug("Leaving resolveS4u(). SID filtering refused the evidence.");
    return refuseS4u(intent, 12, {
      errorCode: 'STS-KRB-0239',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: 'the evidence ticket\'s PAC may not cross the trust with ' +
             evidence.realm + ': ' + evidencePac.refused
    });
  }
  if (!evidenceCheck.ok) {
    log.info('krb5: REFUSING S4U2Proxy — ' + evidenceCheck.why);
    log.debug("Leaving resolveS4u().");
    return refuseS4u(intent, 41, {
      errorCode: 'STS-KRB-0176',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: 'the evidence ticket was not accepted: ' + evidenceCheck.why
    });
  }

  // NOR DOES IT OUTLIVE A SIGN-OUT. The requester's own TGT is held to the
  // requester's sign-outs and never to the user's, so a front end went on
  // acting for somebody who had signed out until the evidence expired. After
  // the evidence verified, so nobody learns of a sign-out by forging a name.
  // The evidence names its user by their own username too.
  // Asked of the user's home cell where that is not this one.
  const away = await principals.refusalAtHome(evidencePart, {
    issued: evidencePart.starttime || evidencePart.authtime,
    signedOut: 'STS-KRB-0281' });
  const evidenceMisnamed = away ? away.refusal
    : principals.ticketNameRefusal(evidencePart);
  if (evidenceMisnamed) {
    log.debug("Leaving resolveS4u(). The evidence's client name.");
    return refuseS4u(intent, evidenceMisnamed.code, {
      // error-code: none — the refusal's own: STS-KRB-0034, 0103, 0129, 0207, 0228, 0272, 0281, CORE-0121, CELL-0183
      errorCode: evidenceMisnamed.errorCode,
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: 'the evidence ticket: ' + evidenceMisnamed.eText
    });
  }
  const evidenceSignedOut = away ? null
    : principals.signedOutSinceIssue(evidencePart);
  if (evidenceSignedOut) {
    log.info('krb5: REFUSING S4U2Proxy — ' + intent.initial.presented +
             ' signed out at ' + evidenceSignedOut.toISOString() +
             ', after the evidence ticket was issued');
    log.debug("Leaving resolveS4u(). The user signed out since.");
    return refuseS4u(intent, 20, {
      errorCode: 'STS-KRB-0281',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: 'the user signed out after the evidence ticket was issued; a ' +
             'new evidence ticket is needed'
    });
  }

  const targetName = (body.sname.name || []).join('/');
  const resourceBased = (ctx.request.padata || []).some(function (pa) {
    if (pa.type !== msgs.PA_TYPE.PAC_OPTIONS) return false;
    try {
      return msgs.readPaPacOptions(pa.value).flags
        .indexOf(msgs.PAC_OPTION.RESOURCE_BASED_CONSTRAINED_DELEGATION) !== -1;
    } catch (e) {
      // Unreadable padata is ignored rather than fatal, as AD ignores padata it
      // cannot read — but logged, because silently treating it as absent
      // changes the answer.
      log.info('krb5: could not read PA-PAC-OPTIONS, treating RBCD as not ' +
               'requested: ' + e.message);
      return false;
    }
  });

  // THE TWO MECHANISMS, read off the ENTRIES since #186: classic is the
  // front end's appAllowedToDelegateTo naming the back end, resource-based
  // the back end's appAllowedToActOnBehalfOf naming the front end — Active
  // Directory's msDS-AllowedToDelegateTo and
  // msDS-AllowedToActOnBehalfOfOtherIdentity, as one set of controls for
  // every protocol.
  //
  // ACROSS A TRUST (#430 Phase 2): a target this realm does not hold that a
  // trust routes is reached by REFERRING the evidence (the front end's
  // realm), and a front end of another realm is named `SPN@ITS-REALM` (the
  // target's realm). Classic delegation is the front end's entry's to say,
  // so a target realm cannot read it: there it is the front end's realm's
  // word, VOUCHED for by the referral it issued, where the realm allows it
  // (krb5.crossRealmClassicDelegation); resource-based delegation to a
  // foreign target is the target realm's to decide.
  const ownRealmHere = ctx.answeringRealm === principals.REALM;
  const targetHeld = !ownRealmHere ||
    !!principals.find(body.sname.name, ctx.answeringRealm);
  const targetRoute = targetHeld ? '' :
    String(principals.realmForService(body.sname.name) || '');
  const targetAcross = !!targetRoute && targetRoute !== ctx.answeringRealm;
  const requesterForeign = ticketPart.crealm !== ctx.answeringRealm;
  const relation = krb5Delegation().relationship(ticketPart.cname.name,
    body.sname.name, targetAcross ? targetRoute : ctx.answeringRealm,
    ticketPart.crealm);
  const classicAllowed = relation.classic;
  const rbcdAllowed = relation.rbcd;
  const rbcdDeferred = !classicAllowed && !rbcdAllowed && targetAcross &&
                       resourceBased;
  const classicVouched = !classicAllowed && !rbcdAllowed && evidenceAcross &&
                         requesterForeign && !resourceBased;

  // Narrow the provisional type now that the two attributes have been read.
  // Classic wins where both permit it, which is what the decision below does
  // too — the two must agree or the delegation page would name the mechanism
  // that did not apply. Where NEITHER permits it the provisional value stands,
  // because nothing chose: the row that follows says exactly that, and calling
  // it classic would invent an attribution for a refusal.
  if (classicAllowed || classicVouched) {
    intent.type = 'krb5-s4u2proxy-classic';
  } else if (rbcdAllowed || rbcdDeferred) {
    intent.type = 'krb5-s4u2proxy-rbcd';
  }

  if (!classicAllowed && !rbcdAllowed && !rbcdDeferred && !classicVouched) {
    log.info('krb5: REFUSING S4U2Proxy — ' + requesterName + ' may not ' +
        'delegate to ' + targetName +
      '. Neither its own appAllowedToDelegateTo nor that target\'s ' +
      'appAllowedToActOnBehalfOf permits it.');
    log.debug("Leaving resolveS4u().");
    return refuseS4u(intent, 13, {
      errorCode: 'STS-KRB-0010',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm,
      sname: body.sname,
      eText: requesterName + ' is not authorized to reach ' + targetName + ' ' +
             'on anybody\'s behalf. Two attributes could permit it and ' +
             'neither does: appAllowedToDelegateTo (Active Directory\'s ' +
             'msDS-AllowedToDelegateTo) on ' + requesterName + ' (classic ' +
             'constrained delegation, currently ' +
             '[' + relation.delegatesTo.join(', ') + ']), ' +
             'or appAllowedToActOnBehalfOf ' +
             '(msDS-AllowedToActOnBehalfOfOtherIdentity) on ' + targetName +
             ' (resource-based, currently ' +
             '[' + relation.accepts.join(', ') + ']).'
    });
  }

  // RBCD is the only thing permitting it, so the padata is mandatory
  // ([MS-SFU]).
  if (!classicAllowed && rbcdAllowed && !resourceBased) {
    log.info('krb5: REFUSING S4U2Proxy — only RBCD permits this and ' +
             'PA-PAC-OPTIONS is missing');
    log.debug("Leaving resolveS4u().");
    return refuseS4u(intent, 13, {
      errorCode: 'STS-KRB-0011',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm,
      sname: body.sname,
      eText: 'this delegation is permitted only by resource-based ' +
             'constrained delegation, and [MS-SFU] requires PA-PAC-OPTIONS ' +
             'carrying the resource-based bit for that. Without it the ' +
             'answer is KDC_ERR_BADOPTION — which says nothing about padata, ' +
             'so: send PA-PAC-OPTIONS (padata type 167) with bit 3 set.'
    });
  }

  // FORWARDABLE EVIDENCE, FOR BOTH MECHANISMS (#492): [MS-SFU] 3.2.5.2.1
  // for classic and 3.2.5.2.3 for resource-based delegation (the
  // CVE-2020-16996 update); Samba and MIT refuse it for both. Asked after
  // the mechanism is known, so the refusal names the one that was asked.
  const evidenceForwardable =
    (evidencePart.flags || []).indexOf(msgs.TICKET_FLAG.FORWARDABLE) !== -1;
  if (!classicAllowed && !classicVouched && (rbcdAllowed || rbcdDeferred) &&
      !evidenceForwardable) {
    log.info('krb5: REFUSING S4U2Proxy — resource-based delegation with ' +
             'evidence that is not forwardable');
    log.debug("Leaving resolveS4u().");
    return refuseS4u(intent, 13, {
      errorCode: 'STS-KRB-0199',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm,
      sname: body.sname,
      eText: 'the evidence ticket is not forwardable, and [MS-SFU] section ' +
             '3.2.5.2.3 refuses resource-based constrained delegation with ' +
             'it too (STATUS_ACCOUNT_RESTRICTION, the CVE-2020-16996 ' +
             'update). A ticket from S4U2Self is forwardable only when ' +
             'the requesting service allows impersonation ' +
             '(appDelegationSemantics) and the user is not protected ' +
             '(stsNotDelegated, a protected group).'
    });
  }
  if ((classicAllowed || classicVouched) && !evidenceForwardable) {
    log.info('krb5: REFUSING S4U2Proxy — the evidence ticket is not ' +
             'forwardable');
    log.debug("Leaving resolveS4u().");
    return refuseS4u(intent, 13, {
      errorCode: 'STS-KRB-0012',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm,
      sname: body.sname,
      eText: 'the evidence ticket is not forwardable, which classic ' +
             'constrained delegation requires. A ticket from S4U2Self is ' +
             'forwardable only when the requesting service allows ' +
             'impersonation (appDelegationSemantics, Active Directory\'s ' +
             'TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION) and the user is not ' +
             'protected, so this usually means one of those on ' +
             requesterName + '. Resource-based delegation needs it too ' +
             '([MS-SFU] 3.2.5.2.3).'
    });
  }

  // THE ISSUANCE POLICY (#186): S4U2Proxy is a DELEGATION by the front end
  // (S) to the back end (R). The relationship above is one of its rules; the
  // rest — a protected user, the front end's subject groups, the semantics,
  // authority — are its too. REFUSED IN EVERY MODE, as every Kerberos refusal
  // here is (rcbj, #186): the development fixtures make each one reachable.
  //
  // ACROSS A TRUST (#430 Phase 3) the question carries the trust's facts —
  // the one the target is referred across, else the one the evidence or the
  // front end came across — and the policy's cross-realm rules decide.
  const acrossPartner = targetAcross ? targetRoute
    : (evidenceAcross ? String(evidence.realm)
       : (requesterForeign ? String(ctx.apReq.ticket.realm) : ''));
  // A user of another realm holds what was granted to their name or to the
  // SIDs the evidence's PAC carries once filtered (#430) — for the policy
  // here and, under krb5.s4uRoleSubject = user, for the role gate (#747).
  const subjectSids = evidencePac ? (evidencePac.sids || [])
    : (evidencePart.crealm !== ctx.answeringRealm
      ? pacSids((carriedPacs(evidencePart)[0] || {}).bytes) : []);
  const proxyDecision = krb5Delegation().decide(Object.assign({
    mechanism: 'proxy', requester: ticketPart.cname.name,
    subject: evidencePart.cname.name, subjectRealm: evidencePart.crealm,
    target: body.sname.name, realm: ctx.answeringRealm,
    rbcd: !classicAllowed && !classicVouched && (rbcdAllowed || rbcdDeferred)
  }, acrossPartner ? {
    trustPartner: acrossPartner, requesterRealm: ticketPart.crealm,
    targetRealm: targetAcross ? targetRoute : ctx.answeringRealm,
    subjectSids: subjectSids
  } : {}));
  if (!proxyDecision.allowed) {
    log.info('krb5: REFUSING S4U2Proxy — the issuance policy refused it: ' +
             proxyDecision.why);
    log.debug("Leaving resolveS4u().");
    // CLASSIC ACROSS A TRUST IS REFUSED ON EITHER SIDE (rcbj, 2026-10-19):
    // the front end's realm, before it refers the evidence, under its own
    // krb5.crossRealmClassicDelegation (`STS-KRB-0232`); and the target's
    // realm, which knows the request for a classic one across a trust from
    // what [MS-SFU] already carries — evidence that arrived as a cross-realm
    // TGT (`evidenceAcross`), from a front end of another realm, with no
    // resource-based bit in PA-PAC-OPTIONS (3.2.5.2.2) — under ITS OWN
    // setting (`STS-KRB-0242`). The policy's one rule asks each realm's
    // setting where that realm decides; the code says which side refused.
    const classicTargetSide = proxyDecision.refusal ===
      'classic-across-realms' && classicVouched;
    // error-code: none — the policy refusal's own code, STS-KRB-0177 or 0230..0233, or 0242
    return refuseS4u(intent, proxyDecision.refusal === 'target' ? 13 : 12, {
      errorCode: classicTargetSide ? 'STS-KRB-0242'
        : (TRUST_REFUSAL_CODES[proxyDecision.refusal] || 'STS-KRB-0177'),
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ctx.answeringRealm, sname: body.sname,
      eText: classicTargetSide
        ? 'classic constrained delegation from ' + ticketPart.crealm +
          ' across the trust is refused by ' + ctx.answeringRealm + ', the ' +
          'target\'s realm: its own krb5.crossRealmClassicDelegation is ' +
          'off (both realms must turn it on)'
        : (proxyDecision.refusal === 'classic-across-realms'
          ? 'classic constrained delegation across the trust is refused ' +
            'by ' + ctx.answeringRealm + (targetAcross ? ', the front ' +
            'end\'s realm' : '') + ': its own ' +
            'krb5.crossRealmClassicDelegation is off (both realms must turn ' +
            'it on). '
          : '') + 'the delegation policy refused this delegation: ' +
          proxyDecision.why
    });
  }

  log.info('krb5: S4U2Proxy — ' + requesterName + ' is reaching ' + targetName +
      ' ' +
      'as ' +
    evidencePart.cname.name.join('/') + '@' + evidencePart.crealm + ', ' +
        'authorized by ' +
    (classicAllowed ? 'appAllowedToDelegateTo on ' + requesterName + ' ' +
        '(classic)'
                    : 'appAllowedToActOnBehalfOf on ' +
                        targetName + ' ' +
                        '(RBCD)'));
  // TO A TARGET ACROSS A TRUST (#430 Phase 2): the evidence becomes a
  // cross-realm TGT for the USER, its PAC re-signed for the trust, and the
  // target realm decides on it ([MS-SFU] 3.2.5.2.3). The front end then
  // presents it there beside its own cross-realm TGT.
  if (targetAcross) {
    // Evidence that itself came across a trust goes on SID-filtered, as a
    // ticket for a service here would carry it (2026-12-22): what is signed
    // for the next realm is what this one accepted.
    const evidenceBytes = evidencePac ? evidencePac.bytes
      : (kpac.findPacs(evidencePart.authorizationData || [])[0] || {}).bytes;
    log.info('krb5: S4U2Proxy across realms — ' + requesterName + ' asked ' +
             'for ' + targetName + ', which ' + targetRoute + ' holds; the ' +
             'evidence for ' + intent.initial.presented + ' is referred ' +
             'there as a cross-realm TGT');
    log.debug('Leaving resolveS4u(). mode=proxy-referral');
    return {
      mode: 'proxy-referral', targetRealm: targetRoute,
      basePart: evidencePart, forwardable: evidenceForwardable,
      intent: null,
      authorizationDataFor: async function (serverKey, kdcKey) {
        log.debug("Entering authorizationDataFor(). The evidence's PAC.");
        log.debug("Leaving authorizationDataFor().");
        return evidenceBytes ? kpac.wrapPacAsAuthorizationData(
          await kpac.resignPac(evidenceBytes, {
            serverKey: serverKey, kdcKey: kdcKey,
            includeTicketSignature: false,
            includeExtendedKdcSignature: false })) : null;
      }
    };
  }
  log.debug('Leaving resolveS4u(). mode=proxy');
  return {
    mode: 'proxy',
    clientName: evidencePart.cname,
    clientRealm: evidencePart.crealm,
    evidencePart: evidencePart,
    // #430: the evidence's PAC as it arrived across a trust, SID-filtered.
    evidencePac: evidencePac,
    subjectSids: subjectSids,
    requester: requester,
    resourceBased: resourceBased,
    classic: classicAllowed || classicVouched,
    // The audit trail that goes into the PAC: this service is now one of the
    // services the client has been delegated through — named WITH ITS REALM
    // (#489), `SPN@REALM`, as Samba (`samba_kdc_update_delegation_info_blob()`,
    // `krb5_unparse_name()`) and MIT (`update_delegation_info()`) write a
    // transited service and as Samba's s4u_tests expect of Windows
    // (`host/<service1>@<REALM>`), so a reader across realms can tell two
    // services of one name apart. S4U2proxyTarget, below, stays the bare
    // name: both write it with KRB5_PRINCIPAL_UNPARSE_NO_REALM and [MS-SFU]
    // 3.2.5.2.4 calls it "the name of Service 2", whose realm the ticket's
    // own srealm already says.
    transited: [requesterName + '@' + ticketPart.crealm],
    // For /admin/delegation, recorded by handleTgsReq() once the ticket exists.
    // `authorizedBy` names the ATTRIBUTE AND THE ACCOUNT IT IS ON, in the same
    // words as the log line above — the two halves nobody can reconstruct from
    // the ticket afterwards, and the whole reason the page is worth having.
    // The attribute is named ON THE ENTRY THAT HOLDS IT (#2668): the
    // application each service is, which is its `SPN@REALM` unless an
    // application lists the SPN.
    intent: Object.assign({}, intent, {
      outcome: 'issued',
      authorizedBy: (classicVouched
        ? 'the front end\'s realm, ' + ticketPart.crealm + ', which ' +
          'referred the evidence after checking appAllowedToDelegateTo on ' +
          requesterPrincipal + ' (classic constrained delegation across a ' +
          'trust, krb5.crossRealmClassicDelegation)'
        : classicAllowed
        ? 'appAllowedToDelegateTo on ' + intent.intermediary.application +
          ' (classic constrained delegation — the permission is on the FRONT ' +
          'END)'
        : 'appAllowedToActOnBehalfOf on ' + intent.target.application +
          ' (resource-based — the permission is on the BACK END, and whoever ' +
          'controls that entry can set it)') + '; ' +
        proxyDecision.authorizedBy,
      note: classicAllowed && rbcdAllowed
        ? 'BOTH attributes permit this. Classic is what the KDC attributes ' +
          'it to, so removing the resource-based entry alone would change ' +
          'nothing.'
        : ''
    })
  };
}

// [MS-SFU] section 2.2.1's S4UByteArray. It was duplicated from the parent
// project's client so the two ends agreed; that project's
// tests/krb5_codec_sync.js compared them until #1280, and this copy is not
// re-synced.
function s4uByteArray(userName, userRealm, authPackage) {
  log.debug("Entering s4uByteArray().");
  const parts = [Uint8Array.from([
    userName.type & 0xff, (userName.type >>> 8) & 0xff,
    (userName.type >>> 16) & 0xff, (userName.type >>> 24) & 0xff
  ])];
  (userName.name || []).forEach(function (c) { parts.push(kbytes.utf8(c)); });
  parts.push(kbytes.utf8(userRealm));
  parts.push(kbytes.utf8(authPackage || 'Kerberos'));
  log.debug("Leaving s4uByteArray().");
  return kbytes.concat(parts);
}

// Every S4U REFUSAL goes through here on top of errorReply(), so that the
// delegation register gets the same row a success gets and gets it with the
// KDC's own explanation on it.
//
// The reason is the error's own `eText` rather than a second sentence written
// for the console: that text is what the client is about to be sent, and two
// wordings of one refusal would eventually disagree about which attribute was
// missing. The page quotes it as the KDC's answer, which is what it is.
//
// It returns the same `{ error }` shape resolveS4u() already returned, with the
// intent alongside — handleTgsReq() records it at the ONE place it handles
// `s4u.error`, so twelve refusal sites are still one recording site.
function refuseS4u(intent, code, options) {
  log.debug("Entering refuseS4u().");
  const opts = options || {};
  log.debug("Leaving refuseS4u().");
  return {
    // error-code: none — the helper's own call; every caller passes its code in opts.errorCode
    error: errorReply(code, opts),
    intent: Object.assign({}, intent, {
      // error-code: none — a delegation-register intent, not an audit row; the KRB-ERROR above carries the code
      outcome: 'refused',
      reason: opts.eText || 'the KDC refused it without stating a reason.'
    })
  };
}

// Every refusal goes through here, so every one of them carries the KDC's own
// clock (which is how a client measures skew) and names the principals
// involved.
//
// `opts.errorCode` names the condition (common/error_codes.js) and is NEVER
// encoded: it rides on the returned bytes under a non-enumerable Symbol, so the
// TRANSPORT that sends the reply can record it — audit.failure() on TCP and
// UDP, a mark on the response over /KdcProxy. Recording it here instead would
// write a second row for a KdcProxy refusal the call log already records.
const REFUSAL = Symbol('krb5.kdc.refusal');

// RFC 6560's PA-OTP-REQUEST, which the codec's PA_TYPE table does not
// name (it has RFC 6113's FAST types). #173.
const PA_OTP_REQUEST = KerberosProperties.PA_OTP_REQUEST;
// RFC 4556's PA-PK-AS-REQ, which the codec's table does not name
// either (#179), and RFC 4120's AD-IF-RELEVANT, which AD-INITIAL-VERIFIED-CAS
// rides in.
const PA_PK_AS_REQ = 16;
const AD_IF_RELEVANT = 1;

// THE REPLIES THAT ARE A FAILURE OF THE EXCHANGE (#1590 P1): every
// KRB_ERR_GENERIC (60) this file builds, so the exchange's unit of work is
// rolled back rather than committed (rcbj's Q1). Any other KRB-ERROR is the
// answer the KDC chose, and commits what the exchange wrote, as a 4xx does.
// Weak, so a reply is held no longer than its sender holds it.
const genericReplies = new WeakSet();

function errorReply(code, options) {
  log.debug('Entering errorReply().');
  const opts = options || {};
  const stime = now();
  log.info('krb5: refusing with ' + msgs.describeError(code).name + ' (' +
           code + ')' +
    (opts.eText ? ' — ' + opts.eText : ''));
  const bytes = msgs.encKrbError({
    ctime: opts.ctime || null,
    cusec: opts.ctime ? 0 : null,
    stime: stime,
    susec: (stime.getMilliseconds() * 1000) % 1000000,
    errorCode: code,
    crealm: opts.crealm || null,
    cname: opts.cname || null,
    realm: opts.realm || ourRealm(),
    sname: opts.sname || { type: 2, name: ['krbtgt', ourRealm()] },
    eText: opts.eText || null,
    eData: opts.eData || null
  });
  if (code === 60 && bytes && typeof bytes === 'object') {
    genericReplies.add(bytes);
  }
  // THE REFUSED ATTEMPT ON THE PERSON'S PAGE (rcbj, 2026-11-16): a coded
  // refusal naming a client principal is that principal's refused attempt
  // (`authentication.refused`, which their Authentications tab lists). Here,
  // where every refusal is built, so every transport has it once; the
  // transport's own audit row is unchanged. KDC_ERR_PREAUTH_REQUIRED (25)
  // is a step of the exchange, not a refusal: it is the first answer to
  // every AS-REQ a client sends without pre-authentication, which is every
  // ordinary sign-in, and it DOES carry a code, so it is excluded by number
  // (until 2026-11-16 every Kerberos sign-in showed a refused attempt).
  if (opts.errorCode && code !== 25 && opts.cname &&
      Array.isArray(opts.cname.name) && opts.cname.name.length) {
    try {
      stats.recordRefusedAuthentication({
        presented: opts.cname.name.join('/') +
                   (opts.crealm ? '@' + opts.crealm : ''),
        protocol: 'Kerberos v5',
        method: 'KDC request refused with ' + msgs.describeError(code).name,
        errorCode: String(opts.errorCode), codedElsewhere: true,
        channel: 'kerberos',
        note: msgs.describeError(code).name });
    } catch (e) {
      log.debug('Caught in errorReply(): ' + ((e && e.message) || e));
      // Bookkeeping: the KRB-ERROR goes out whatever this did.
    }
  }
  if (opts.errorCode) {
    try {
      Object.defineProperty(bytes, REFUSAL, {
        enumerable: false, configurable: true,
        value: {
          code: String(opts.errorCode),
          krbError: msgs.describeError(code).name + ' (' + code + ')',
          actor: opts.cname && opts.cname.name
            ? opts.cname.name.join('/') +
              (opts.crealm ? '@' + opts.crealm : '') : '',
          target: ((opts.sname && opts.sname.name) ||
                   ['krbtgt', ourRealm()]).join('/') +
                  '@' + (opts.realm || ourRealm())
        }
      });
    } catch (e) {
      // Swallowed with a reason: the reply is correct without its code, and a
      // bookkeeping failure must not stop a KRB-ERROR reaching the client.
      log.debug('krb5: the error code could not be attached to a reply: ' +
                e.message);
    }
  }
  log.debug('Leaving errorReply().');
  return bytes;
}

// The condition a reply carries, if it is a refusal this module coded.
function refusalOf(reply) {
  log.debug("Entering refusalOf().");
  log.debug("Leaving refusalOf().");
  return (reply && reply[REFUSAL]) || null;
}

// A refusal sent on a raw socket has no HTTP funnel, so it is recorded here —
// once, by the transport, and never for a reply that is not a coded refusal.
function recordRawRefusal(reply, transport) {
  log.debug('Entering recordRawRefusal(). transport=' + transport);
  const refusal = refusalOf(reply);
  if (!refusal) {
    log.debug('Leaving recordRawRefusal(). Not a coded refusal.');
    return;
  }
  audit.failure(refusal.code, {
    protocol: 'Kerberos', channel: 'kerberos',
    actor: refusal.actor, target: refusal.target,
    summary: 'the KDC refused a request over ' + transport + ' with ' +
             refusal.krbError,
    // error-code: none — the code is the one errorReply() was given at the refusal site
    outcome: 'refused'
  });
  log.debug('Leaving recordRawRefusal(). Recorded.');
}

// KDC_ERR_PREAUTH_REQUIRED, with the ETYPE-INFO2 that makes it useful rather
// than merely negative.
//
// **AND, SINCE 2026-09-22 (#173), THE FAST METHODS.** Outside FAST the list
// gains PA-FX-FAST, empty, whenever the FAST provider is installed — RFC 6113
// section 5.4.2's advertisement, and what makes MIT's `kinit -T` upgrade an
// ordinary exchange to an armored one. INSIDE FAST (`fast` set) the methods
// are the FAST factors instead — the OTP challenge first for a person with an
// authenticator app (`offer.otp`), then the encrypted challenge, then a
// PA-FX-COOKIE — and handleAsReq() carries the whole error inside the armor.
// PA-ENC-TIMESTAMP is not offered inside FAST: MIT's client never sends it
// there, and the encrypted challenge is the same proof bound to the armor.
// ---------------------------------------------------------------------------
// RFC 6806 SECTION 11 — NEGOTIATION OF FAST AND DETECTING MODIFIED REQUESTS
// (#204, 2026-09-26). "KDCs conforming to this specification must always set
// the ticket flag enc-pa-rep (15) in all the issued tickets", and when a
// request carries PA-REQ-ENC-PA-REP (149) the reply's encrypted-pa-data MUST
// carry a PA-REQ-ENC-PA-REP whose value is a checksum over the request as
// received — keyed with the reply key, of that key's required checksum type,
// at key usage 56 (KEY_USAGE_AS_REQ) — and, since this KDC supports FAST, an
// empty PA-FX-FAST. It is what lets a client detect a request an attacker
// modified in flight when the result was a reply rather than an error, and
// what tells a client, securely, that the KDC does FAST. MIT's and Heimdal's
// clients send PA-REQ-ENC-PA-REP in every AS-REQ and REJECT a reply whose
// flag is set and whose checksum is absent or wrong, so the two halves go in
// together. This KDC did neither until Samba's compatability_tests asked.
//
// The bytes are the WHOLE message as it arrived — for an armored request the
// outer AS-REQ — which handleMessage() hangs on the request under
// REQUEST_BYTES, because the codec's decoding keeps no copy of them. A
// request that never went through handleMessage() (none today) is answered
// without the checksum and without the flag, which is RFC 4120's behaviour.
// ---------------------------------------------------------------------------
const REQUEST_BYTES = Symbol('krb5.requestBytes');
const PA_REQ_ENC_PA_REP = KerberosProperties.PA_REQ_ENC_PA_REP;
const KEY_USAGE_AS_REQ = KerberosProperties.KEY_USAGE_AS_REQ;

function sentEncPaRep(request) {
  log.debug('Entering sentEncPaRep().');
  const sent = (request.padata || []).some(function (pa) {
    return pa.type === PA_REQ_ENC_PA_REP;
  });
  log.debug('Leaving sentEncPaRep().');
  return sent;
}

// The encrypted-pa-data of a reply to `request`, sealed under `replyKey`
// ({ etype, key }): null unless the request asked for it.
async function encPaRepData(request, replyKey) {
  log.debug('Entering encPaRepData().');
  const bytes = request[REQUEST_BYTES];
  if (!bytes || !sentEncPaRep(request)) {
    log.debug('Leaving encPaRepData(). Not asked for.');
    return null;
  }
  const profile = stsCrypto.krb5Etype(replyKey.etype);
  const checksum = await stsCrypto.krb5Checksum(profile.id, replyKey.key,
                                                KEY_USAGE_AS_REQ, bytes);
  const out = [{ type: PA_REQ_ENC_PA_REP,
                 value: msgs.encChecksum({ type: profile.checksumType,
                                           checksum: checksum }) }];
  if (principals.preauthProvider()) {
    out.push({ type: msgs.PA_TYPE.FX_FAST, value: new Uint8Array(0) });
  }
  log.debug('Leaving encPaRepData().');
  return out;
}

// The flags a ticket this KDC issues carries, with enc-pa-rep added: RFC 6806
// section 11 sets it on every one.
function withEncPaRep(flags) {
  log.debug('Entering withEncPaRep().');
  const out = flags.slice();
  if (out.indexOf(msgs.TICKET_FLAG.ENC_PA_REP) === -1) {
    out.push(msgs.TICKET_FLAG.ENC_PA_REP);
  }
  log.debug('Leaving withEncPaRep().');
  return out;
}

// ---------------------------------------------------------------------------
// THE SALT HINTS A KDC-REQ IS ANSWERED WITH, and RFC 4120 section 3.1.3 fixes
// which (#204, 2026-09-26 — Samba's raw Kerberos tests found both halves):
//
//   * a request that lists at least one "newer" enctype — anything first
//     specified with or after RFC 4120, so not DES, 3DES or RC4 — is answered
//     with PA-ETYPE-INFO2 ALONE: "a KDC MUST NOT send ETYPE-INFO or PW-SALT
//     when the client's AS-REQ includes at least one newer etype" (5.2.7.5).
//     This KDC sent PA-PW-SALT in every KDC_ERR_PREAUTH_REQUIRED;
//   * a request that lists none gets PA-ETYPE-INFO2 AND PA-ETYPE-INFO, "both
//     with an entry for each enctype". This KDC never sent PA-ETYPE-INFO.
//
// The entries are the request's own enctypes, in its order
// (krb5_principals.js's etypeInfo2For() argues why).
// ---------------------------------------------------------------------------
//
// "Newer" is a list of what IS newer, not everything that is not older: a
// number nobody registered — Samba's tests send one on purpose beside rc4-hmac
// — was not "first officially specified" at any time, and treating it as newer
// would drop the PA-ETYPE-INFO such a client is owed. RFC 3962's AES, RFC
// 8009's AES-SHA2 and RFC 6803's Camellia.
const NEWER_ETYPES = [17, 18, 19, 20, 25, 26];

function listsNewerEtype(etypes) {
  log.debug('Entering listsNewerEtype().');
  const newer = (etypes || []).some(function (id) {
    return NEWER_ETYPES.indexOf(id) !== -1;
  });
  log.debug('Leaving listsNewerEtype().');
  return newer;
}

// ETYPE-INFO-ENTRY ::= SEQUENCE { etype [0] Int32, salt [1] OCTET STRING
// OPTIONAL } (RFC 4120 section 5.2.7.4). The codec reads ETYPE-INFO
// and does not write it, so the encoder is here; its salt is the same bytes
// ETYPE-INFO2 carries as a KerberosString, and arcfour's entry carries none.
function encEtypeInfo(entries) {
  log.debug('Entering encEtypeInfo().');
  const out = asn1.encSequenceOf(entries.map(function (e) {
    return asn1.encTaggedSequence([
      { tag: 0, value: asn1.encInteger(e.etype) },
      { tag: 1, value: e.salt === null || e.salt === undefined ? null :
          asn1.encOctetString(kbytes.utf8(e.salt)) }
    ]);
  }));
  log.debug('Leaving encEtypeInfo().');
  return out;
}

// The hint padata for a request's enctypes, in the order a KDC sends them.
function saltHints(client, etypes) {
  log.debug('Entering saltHints().');
  const entries = principals.etypeInfo2For(client, etypes);
  const hints = [msgs.encPaData({ type: msgs.PA_TYPE.ETYPE_INFO2,
                                  value: msgs.encEtypeInfo2(entries) })];
  if (!listsNewerEtype(etypes)) {
    hints.push(msgs.encPaData({ type: msgs.PA_TYPE.ETYPE_INFO,
                                value: encEtypeInfo(entries) }));
    hints.push(msgs.encPaData({ type: msgs.PA_TYPE.PW_SALT,
                                value: kbytes.utf8(client.salt) }));
  }
  log.debug('Leaving saltHints().');
  return { entries: entries, padata: hints };
}

async function preAuthRequiredReply(client, request, fast, offer) {
  log.debug('Entering preAuthRequiredReply().');
  const provider = principals.preauthProvider();
  // PKINIT (#179): PA-PK-AS-REQ, PA-PKINIT-KX and a freshness token, inside
  // FAST and out, after the password methods — krb5_pkinit.ts's offers().
  const pkinit = principals.pkinitProvider();
  const methods = (fast && provider
    ? await provider.offers(client, fast, offer || {})
    : [{ type: msgs.PA_TYPE.ENC_TIMESTAMP, value: new Uint8Array(0) }]
        .concat(provider ? [provider.outerAdvertisement()] : []))
    .concat(pkinit ? await pkinit.offers(request, request.reqBody.realm) : []);
  const hints = saltHints(client, request.reqBody.etypes);
  const entries = hints.entries;
  log.info('krb5: ' + client.name.join('/') + ' needs pre-authentication; ' +
                                              'sending ETYPE-INFO2 with ' +
    entries.length + ' entr' + (entries.length === 1 ? 'y' : 'ies') +
                                              ', salt ' +
    JSON.stringify(client.salt) + ', s2kparams ' +
    (principals.s2kparamsMode() === 'send'
      ? 'SENT (each key\'s explicit iteration count)'
      : 'OMITTED where the key was made at the enctype\'s default (as ' +
        'Active Directory does), SENT where it was not ' +
        '(krb5.s2kIterations). Set KRB5_S2KPARAMS=send to advertise every ' +
        'count.'));
  log.debug('Leaving preAuthRequiredReply().');
  return errorReply(25, {
    errorCode: 'STS-KRB-0013',
    crealm: request.reqBody.realm,
    cname: request.reqBody.cname,
    sname: request.reqBody.sname,
    eText: 'NEEDED_PREAUTH',
    // ---------------------------------------------------------------------
    // THE METHODS, THEN ETYPE-INFO2 AND PA-PW-SALT — and outside FAST the
    // first method is the one that makes this work with a real client.
    //
    // **PA-ENC-TIMESTAMP, EMPTY, FIRST.** RFC 4120 section 5.9.1 makes the
    // e-data of KDC_ERR_PREAUTH_REQUIRED a METHOD-DATA: the list of
    // pre-authentication methods this KDC will accept. A client reads that list
    // to decide what to send next — it does not assume. So an empty
    // PA-ENC-TIMESTAMP is not padding: it is the KDC saying "an encrypted
    // timestamp is what I want", and every real KDC sends it (MIT, Heimdal and
    // Active Directory alike).
    //
    // It was ABSENT here until 2026-08-27, and the cost was exact: `kinit` from
    // MIT Kerberos could not obtain a ticket from this KDC at all. Its trace
    // reads "Processing preauth types: PA-ETYPE-INFO2 (19), PA-PW-SALT (3)",
    // finds no method it can run, retries the same unauthenticated AS-REQ and
    // gives up with "Generic preauthentication failure while getting initial
    // credentials" — a message that names neither the padata list nor this KDC.
    // Chrome's Negotiate goes through the same GSSAPI, so no browser could
    // answer a challenge from `/spnego/protected` or `/authn/spnego` either.
    // Nothing here noticed, because the debugger's own client and this
    // repository's tests both send PA-ENC-TIMESTAMP whether it was offered or
    // not — which is the shape of every interoperability defect a mock has:
    // both ends share the assumption, so both ends agree.
    //
    // The value is a ZERO-LENGTH octet string. In a REQUEST that field carries
    // the encrypted timestamp; in this reply it is an offer, and there is
    // nothing to put in it.
    //
    // Then the salt hints — saltHints() above: PA-ETYPE-INFO2, and
    // PA-ETYPE-INFO with PA-PW-SALT only for a client that listed no newer
    // enctype. This read "PA-ETYPE-INFO2 and PA-PW-SALT, which is what AD
    // sends" until #204; RFC 4120 forbids the second beside a newer enctype.
    // ---------------------------------------------------------------------
    eData: asn1.encSequenceOf(methods.map(msgs.encPaData)
                                     .concat(hints.padata))
  });
}

// Verify PA-ENC-TIMESTAMP. Returns null on success or an error code to answer
// with.
//
// Key usage 1, and only key usage 1: a KDC that used any other number would see
// an integrity failure and report it as a wrong password, which is the single
// most misleading thing a Kerberos implementation can do.
async function checkEncTimestamp(client, etype, padata) {
  log.debug('Entering checkEncTimestamp().');
  const profile = stsCrypto.krb5Etype(etype);
  const key = await principals.longTermKey(client, etype);
  let encrypted;
  try {
    encrypted = msgs.readEncryptedData(asn1.readTlv(padata.value, 0));
  } catch (e) {
    log.warn('krb5: PA-ENC-TIMESTAMP does not decode as EncryptedData: ' +
             e.message);
    log.debug('Leaving checkEncTimestamp().');
    return { code: 24, errorCode: 'STS-KRB-0014', eText: 'PA-ENC-TIMESTAMP ' +
        'is not well formed' };
  }
  if (encrypted.etype !== etype) {
    // The client encrypted with a key of a different type from the one it asked
    // the KDC to use. Worth its own message: it means the client's own
    // negotiation is inconsistent.
    log.warn('krb5: PA-ENC-TIMESTAMP is ' + encrypted.etypeName + ' but the ' +
        'request negotiated ' +
             profile.name);
    log.debug('Leaving checkEncTimestamp().');
    return { code: 24, errorCode: 'STS-KRB-0015',
             eText: 'PA-ENC-TIMESTAMP was encrypted with a different etype' };
  }
  let plaintext;
  try {
    plaintext = await stsCrypto.krb5Decrypt(profile.id, key,
      stsCrypto.KRB5_KEY_USAGE.AS_REQ_PA_ENC_TIMESTAMP, encrypted.cipher);
  } catch (e) {
    // This is what a wrong password looks like — and also what a wrong SALT
    // looks like, and a wrong key usage number. The KDC cannot tell them apart,
    // which is exactly why the debugger showing the salt matters.
    log.info('krb5: pre-authentication failed for ' + client.name.join('/') +
             ': ' + e.message);
    log.debug('Leaving checkEncTimestamp().');
    return { code: 24, errorCode: 'STS-KRB-0016', eText: 'PREAUTH_FAILED',
             passwordRefused: true };
  }
  let stamp;
  try {
    stamp = msgs.readPaEncTsEnc(plaintext);
  } catch (e) {
    log.debug("Caught in checkEncTimestamp(): " + ((e && e.message) || e));
    log.debug('Leaving checkEncTimestamp().');
    return { code: 24, errorCode: 'STS-KRB-0014',
             eText: 'the decrypted PA-ENC-TS-ENC is not well formed' };
  }
  const skew = Math.abs(now().getTime() - stamp.patimestamp.getTime()) / 1000;
  if (skew > clockSkewSeconds()) {
    log.info('krb5: clock skew ' + Math.round(skew) + 's exceeds the ' +
             clockSkewSeconds() +
             's tolerance for ' + client.name.join('/'));
    log.debug('Leaving checkEncTimestamp().');
    return { code: 37, errorCode: 'STS-KRB-0017',
             eText: 'clock skew is ' + Math.round(skew) + ' seconds' };
  }
  log.info('krb5: pre-authentication succeeded for ' + client.name.join('/') +
           ' (' + profile.name + ', skew ' + Math.round(skew) + 's)');
  log.debug('Leaving checkEncTimestamp().');
  return null;
}

// ---------------------------------------------------------------------------
// THE AS EXCHANGE, AND FAST AROUND IT (#173, 2026-09-22).
//
// An AS-REQ carrying PA-FX-FAST is ARMORED (RFC 6113 section 5.4): the real
// request — its body and its padata — is inside, encrypted under an armor key
// made from a TGT the client host holds, and "a conforming KDC ignores the
// outer KDC-REQ-BODY field". So this function opens the armor, answers the
// INNER request with answerAsReq() exactly as it answers an ordinary one, and
// carries every error that comes back inside the armor (section 5.4.4) —
// which is what lets a KRB-ERROR name a FAST factor to the client without an
// attacker on the path reading or rewriting it.
//
// **THE FAST CODE IS NOT IN THIS FILE**, which kept it out of the parent
// project's `sts/` COPY set (an obligation until #1280; the arrangement
// stands). It is `krb5_fast.ts`, handed over inside the KEY SOURCE the
// principal database already takes (`principals.preauthProvider()`). A
// process without that source — the parent's in-process jobs — has no
// provider, so PA-FX-FAST is ignored as unknown padata was before, and
// nothing here changes for it.
// ---------------------------------------------------------------------------
// A pause inside one AS exchange, for awaitSignOutSecond(). Not periodic and
// not a timer of this module's: it resolves once, and the exchange waits on it.
function pauseMs(ms) {
  log.debug("Entering pauseMs(). " + ms + " ms");
  log.debug("Leaving pauseMs().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// WAIT FOR THE SIGN-OUT'S SECOND TO PASS (#111), so the ticket this exchange
// mints carries an authtime at or after the sign-out boundary and is not
// refused KDC_ERR_TGT_REVOKED by the TGS-REQ that follows it. Recorded as
// STS-KRB-0155 at debug and nowhere else: each wait is a state the exchange
// passes through, not a failure of anything.
//
// A boundary more than a second ahead is not waited for. On one clock that
// cannot happen — the stamp is taken on the KDC's clock and a boundary is at
// most a second after it — so it means `krb5.clockOffset` moved back after
// the sign-out, and waiting out the difference would hang a client for as
// long as the offset moved. The exchange goes on, and the ticket it mints is
// refused until the horizon, which is the documented consequence of moving
// the clock between a sign-out and a TGS-REQ.
async function awaitSignOutSecond(client) {
  log.debug("Entering awaitSignOutSecond().");
  const stamp = principals.signedOutAt(client.name, client.realm);
  const boundary = stamp ? principals.signOutBoundary(stamp).getTime() : 0;
  const ahead = boundary - now().getTime();
  if (ahead <= 0) {
    log.debug("Leaving awaitSignOutSecond(). Nothing to wait for.");
    return;
  }
  if (ahead > 1000) {
    log.info('krb5: ' + client.name.join('/') + '@' + client.realm +
             '\'s sign-out boundary is ' + ahead + ' ms ahead of this ' +
             'KDC\'s clock, which only a krb5.clockOffset moved back since ' +
             'the sign-out can do. Not waited for; the ticket about to be ' +
             'issued predates it and will be refused KDC_ERR_TGT_REVOKED.');
    log.debug("Leaving awaitSignOutSecond(). Not waited for.");
    return;
  }
  log.debug(errorCodes.tag('STS-KRB-0155') + 'krb5: waiting ' + ahead +
            ' ms for ' + client.name.join('/') + '@' + client.realm +
            '\'s sign-out second to pass, so this ticket\'s authtime is ' +
            'after it.');
  // A loop rather than one pause: a timer may fire a millisecond before the
  // wall clock this compares with has moved.
  while (now().getTime() < boundary) {
    await pauseMs(Math.max(1, boundary - now().getTime()));
  }
  log.debug("Leaving awaitSignOutSecond(). Waited.");
}

async function handleAsReq(request) {
  log.debug('Entering handleAsReq().');
  const provider = principals.preauthProvider();
  const armored = provider ? (request.padata || []).filter(function (pa) {
    return pa.type === msgs.PA_TYPE.FX_FAST;
  })[0] : null;
  if (!armored) {
    const plain = await answerAsReq(request, null);
    log.debug('Leaving handleAsReq().');
    return plain;
  }
  const opened = await provider.openAsRequest(request, armored);
  if (!opened.ok) {
    // NOT ARMORED, because the armor is what failed: there is no key to seal
    // a KrbFastResponse under, and section 5.4.4 lets a client read such an
    // error as the KDC being unable to accept its armor.
    log.debug('Leaving handleAsReq(). The armor was refused.');
    return errorReply(opened.code, {
      // error-code: none — the code is the refusal's own, STS-KRB-0136..0136, chosen in krb5_fast.ts
      errorCode: opened.errorCode,
      crealm: request.reqBody.realm, cname: request.reqBody.cname,
      sname: request.reqBody.sname, eText: opened.eText
    });
  }
  const inner = {
    pvno: request.pvno, msgType: request.msgType,
    padata: opened.padata, reqBody: opened.reqBody
  };
  // RFC 6806's checksum is over the OUTER message, as received.
  Object.defineProperty(inner, REQUEST_BYTES,
                        { value: request[REQUEST_BYTES], enumerable: false });
  const reply = await answerAsReq(inner, opened.fast);
  const kind = msgs.identify(reply);
  if (!kind || kind.applicationNumber !== msgs.APPLICATION.KRB_ERROR) {
    log.debug('Leaving handleAsReq(). An armored AS-REP.');
    return reply;
  }
  let wrapped;
  try {
    wrapped = await provider.wrapError(reply, opened.fast);
  } catch (e) {
    // The error still reaches the client, unarmored — a client may refuse an
    // unprotected error, which is the right outcome for a KDC that could not
    // protect it. Logged, because it should not happen.
    log.warn('krb5: a KRB-ERROR could not be armored, so it is sent as it ' +
             'is: ' + ((e && e.message) || e));
    log.debug('Leaving handleAsReq(). Unarmored.');
    return reply;
  }
  // The coded refusal the transport records travels with the new bytes.
  const refusal = refusalOf(reply);
  if (refusal) {
    try {
      Object.defineProperty(wrapped, REFUSAL, { enumerable: false,
                                                configurable: true,
                                                value: refusal });
    } catch (e) {
      // Swallowed with errorReply()'s reason: the reply is correct without
      // its code.
      log.debug('Caught in handleAsReq(): ' + ((e && e.message) || e));
    }
  }
  log.debug('Leaving handleAsReq(). An armored KRB-ERROR.');
  return wrapped;
}

// ---------------------------------------------------------------------------
// ANONYMOUS PKINIT (RFC 8062, #179): AN ARMOR TICKET FOR NOBODY.
//
// `kinit -n` asks for `WELLKNOWN/ANONYMOUS` with an UNSIGNED AuthPack and a
// Diffie-Hellman value, and gets a TGT naming nobody — crealm
// WELLKNOWN:ANONYMOUS, the anonymous flag, no PAC, no indicator, no
// AD-INITIAL-VERIFIED-CAS — whose session key is KRB-FX-CF2 of the KDC's
// contribution (PA-PKINIT-KX) and the reply key, so that neither side alone
// chose it (section 7). The client authenticated the KDC by its signature on
// the reply; the KDC authenticated nobody.
//
// **WHAT IT IS FOR, AND ALL IT IS FOR, HERE**: FAST armor for a client with
// no host keytab — `kinit -n -c armor`, then `kinit -T armor alice`. So only
// a TGT for this realm is issued (a request for anything else is
// KDC_ERR_POLICY, STS-KRB-0198), it is neither forwardable nor proxiable,
// and `answerTgsReq()` refuses a TGS-REQ that presents one: an anonymous
// ticket buys nothing, and armors.
// ---------------------------------------------------------------------------
// The reply-key enctypes anonymous PKINIT derives, strongest first: the
// AES enctypes `common/crypto.js` section 16 derives a key for.
const ANONYMOUS_REPLY_ETYPES = [20, 19, 18, 17];
const WELLKNOWN_ANONYMOUS_REALM = 'WELLKNOWN:ANONYMOUS';

function isAnonymousName(cname) {
  log.debug("Entering isAnonymousName().");
  const name = (cname && cname.name) || [];
  log.debug("Leaving isAnonymousName().");
  return name.length === 2 && name[0] === 'WELLKNOWN' &&
         name[1] === 'ANONYMOUS';
}

async function answerAnonymousAsReq(request, fast, pkinit) {
  log.debug('Entering answerAnonymousAsReq().');
  const body = request.reqBody;
  const asRealm = body.realm;
  const refuse = function (code, errorCode, eText, eData) {
    log.debug('Entering refuse().');
    log.debug('Leaving refuse().');
    // error-code: none — each caller below names its own code
    return errorReply(code, {
      errorCode: errorCode, crealm: body.realm, cname: body.cname,
      sname: body.sname, eText: eText, eData: eData || null
    });
  };
  if (!pkinit.anonymousEnabled()) {
    log.debug('Leaving answerAnonymousAsReq(). Off.');
    return refuse(6, 'STS-KRB-0198', 'anonymous PKINIT is off in this ' +
                  'realm (krb5.anonymousPkinit)');
  }
  // RFC 8062 section 4.1: "If the client in the AS request is anonymous, the
  // anonymous KDC option MUST be set".
  if ((body.kdcOptions || []).indexOf(msgs.KDC_OPTION.REQUEST_ANONYMOUS) ===
      -1) {
    log.debug('Leaving answerAnonymousAsReq(). No anonymous option.');
    return refuse(13, 'STS-KRB-0198', 'the anonymous principal asks with ' +
                  'the anonymous KDC option (RFC 8062 section 4.1)');
  }
  const sname = (body.sname && body.sname.name) || [];
  if (sname.length !== 2 || sname[0] !== 'krbtgt' || sname[1] !== asRealm) {
    log.debug('Leaving answerAnonymousAsReq(). Not a TGT.');
    return refuse(12, 'STS-KRB-0198', 'an anonymous ticket here is FAST ' +
                  'armor, so only krbtgt/' + asRealm + ' is issued to the ' +
                  'anonymous principal');
  }
  const krbtgt = principals.find(['krbtgt', asRealm], asRealm);
  if (!krbtgt) {
    log.debug('Leaving answerAnonymousAsReq(). No krbtgt.');
    return refuse(7, 'STS-KRB-0022', 'this KDC has no krbtgt principal');
  }
  const pa = (request.padata || []).filter(function (one) {
    return one.type === PA_PK_AS_REQ;
  })[0];
  if (!pa) {
    // RFC 8062 section 4.1.1: PA-PK-AS-REQ, and PA-PKINIT-KX to say
    // anonymous PKINIT is supported, in the error that asks for it.
    log.debug('Leaving answerAnonymousAsReq(). Pre-authentication needed.');
    return refuse(25, 'STS-KRB-0013', 'NEEDED_PREAUTH',
                  asn1.encSequenceOf((await pkinit.offers(request, asRealm))
                                       .map(msgs.encPaData)));
  }
  const etype = (body.etypes || []).filter(function (one) {
    return ANONYMOUS_REPLY_ETYPES.indexOf(one) !== -1 &&
           principals.etypePermitted(one);
  })[0];
  if (etype === undefined) {
    log.debug('Leaving answerAnonymousAsReq(). No enctype.');
    return refuse(14, 'STS-KRB-0198', 'anonymous PKINIT derives an AES ' +
                  'reply key, and the request offers none');
  }
  const result = await pkinit.checkRequest({
    pa: pa, request: request, asReqBytes: request[REQUEST_BYTES],
    realm: asRealm, etype: etype, anonymous: true
  });
  if (!result.ok) {
    log.debug('Leaving answerAnonymousAsReq(). Refused.');
    // error-code: none — the code is the refusal's own, STS-KRB-0178..0197 or 0260..0262, chosen in krb5_pkinit.ts
    return refuse(result.code, result.errorCode, result.eText, result.eData);
  }
  const authtime = now();
  const requestedTill = body.till && body.till > authtime ? body.till :
                        kdcTime(ticketLifetimeSeconds());
  const endtime = new Date(Math.min(requestedTill.getTime(),
    kdcTime(ticketLifetimeSeconds()).getTime()));
  const flags = [msgs.TICKET_FLAG.INITIAL, msgs.TICKET_FLAG.PRE_AUTHENT,
                 msgs.TICKET_FLAG.ANONYMOUS];
  if (request[REQUEST_BYTES]) flags.push(msgs.TICKET_FLAG.ENC_PA_REP);
  const anonymousName = { type: 11, name: ['WELLKNOWN', 'ANONYMOUS'] };
  const sessionEtype = principals.chooseEtype(krbtgt, body.etypes) || etype;
  const kx = await result.sessionKeyFor(sessionEtype);
  const ticketEtype = principals.supportedEtypes(krbtgt)[0] || etype;
  const krbtgtKey = await principals.longTermKey(krbtgt, ticketEtype);
  const encTicketPart = msgs.encEncTicketPart({
    flags: flags,
    key: { etype: sessionEtype, key: kx.sessionKey },
    crealm: WELLKNOWN_ANONYMOUS_REALM,
    cname: anonymousName,
    authtime: authtime,
    starttime: authtime,
    endtime: endtime,
    renewTill: null,
    authorizationData: null
  });
  const ticket = {
    realm: asRealm,
    sname: body.sname,
    encPart: {
      etype: ticketEtype,
      kvno: krbtgt.kvno,
      cipher: await stsCrypto.krb5Encrypt(ticketEtype, krbtgtKey,
        stsCrypto.KRB5_KEY_USAGE.KDC_REP_TICKET, encTicketPart)
    }
  };
  let replyKey = result.replyKey;
  let replyPadata = result.kdcPadata.concat([kx.padata]);
  const provider = principals.preauthProvider();
  if (fast && provider) {
    const finished = await provider.finishAsReply({
      fast: fast, ticket: ticket, crealm: WELLKNOWN_ANONYMOUS_REALM,
      cname: anonymousName, replyKey: replyKey, padata: replyPadata
    });
    replyPadata = finished.padata;
    replyKey = finished.replyKey;
  }
  const encRepPart = msgs.encEncKdcRepPart({
    key: { etype: sessionEtype, key: kx.sessionKey },
    lastReq: [{ type: 0, value: authtime }],
    nonce: body.nonce,
    flags: flags,
    authtime: authtime,
    starttime: authtime,
    endtime: endtime,
    renewTill: null,
    srealm: asRealm,
    sname: body.sname,
    encryptedPaData: await encPaRepData(request, replyKey)
  }, msgs.APPLICATION.ENC_AS_REP_PART);
  stats.recordTicket('TGT', {
    client: 'WELLKNOWN/ANONYMOUS@' + WELLKNOWN_ANONYMOUS_REALM,
    realm: asRealm,
    service: sname.join('/'),
    etype: stsCrypto.krb5Etype(sessionEtype).name,
    expiresAt: endtime.getTime()
  });
  log.info('krb5: issued an ANONYMOUS TGT for ' + asRealm + ' by anonymous ' +
           'PKINIT (' + result.method + '), expiring ' +
           endtime.toISOString() + '; it is FAST armor and buys nothing');
  log.debug('Leaving answerAnonymousAsReq().');
  return msgs.encKdcRep({
    msgType: msgs.MSG_TYPE.AS_REP,
    padata: replyPadata,
    crealm: WELLKNOWN_ANONYMOUS_REALM,
    cname: anonymousName,
    ticket: ticket,
    encPart: {
      etype: replyKey.etype,
      kvno: null,
      cipher: await stsCrypto.krb5Encrypt(replyKey.etype, replyKey.key,
        stsCrypto.KRB5_KEY_USAGE.AS_REP_ENCPART, encRepPart)
    }
  });
}

// Who is being checked now, by principal and realm: the promise the next
// guess at that principal waits for (`oneGuess()` in answerAsReq()). A row is
// gone when its last guess is answered.
const PREAUTH_TURNS = new Map();

// The AS exchange proper. `fast` is null for an ordinary AS-REQ and the
// provider's state for an armored one, whose INNER request `request` then is.
async function answerAsReq(request, fast) {
  log.debug('Entering answerAsReq().');
  // `let`: an NT-ENTERPRISE client name is answered as the person it
  // names, below (#2705).
  let body = request.reqBody;
  const provider = principals.preauthProvider();

  // A Kerberos realm the AMBIENT trust realm's KDC answers for — two in the
  // default realm in development, one otherwise (realmsServed()).
  // KDC_ERR_WRONG_REALM for anything else, which is a distinct and useful
  // refusal: it means the client asked the wrong KDC rather than that the
  // account does not exist.
  if (principals.realmsServed().indexOf(body.realm) === -1) {
    log.info('krb5: wrong realm ' + JSON.stringify(body.realm) + '; this KDC ' +
        'serves ' +
      principals.realmsServed().join(' and '));
    log.debug("Leaving answerAsReq().");
    return errorReply(68, {
      errorCode: 'STS-KRB-0018',
      // This KDC's OWN realm, not the one asked for: `asRealm` does not exist
      // yet, and could not — the request named a realm we do not serve, so
      // there is no answering realm to speak of. A KRB-ERROR's `realm` is the
      // sender's identity.
      realm: ourRealm(), sname: body.sname,
      eText: 'this KDC serves ' + principals.realmsServed().join(' and ') +
          ', ' +
          'not ' + body.realm
    });
  }
  const asRealm = body.realm;
  if (!body.cname) {
    log.debug("Leaving answerAsReq().");
    return errorReply(6, { errorCode: 'STS-KRB-0019',
      realm: ourRealm(), sname: body.sname,
      eText: 'no client name in the request' });
  }
  // RFC 8062's ANONYMOUS PRINCIPAL (#179) has no account to look up: it is
  // answered by anonymous PKINIT or not at all, before anything below would
  // read it as a name.
  const pkinit = principals.pkinitProvider();
  if (pkinit && pkinit.enabled() && isAnonymousName(body.cname)) {
    const anonymous = await answerAnonymousAsReq(request, fast, pkinit);
    log.debug("Leaving answerAsReq(). Anonymous.");
    return anonymous;
  }

  // AN NT-ENTERPRISE CLIENT NAME (#2705, RFC 6806 section 5): `kinit -E`,
  // and the AS-REQ MIT's `kvno -U` sends first to learn a user's realm
  // (`k5_identify_realm()`, which stops at KDC_ERR_PREAUTH_REQUIRED and
  // follows KDC_ERR_WRONG_REALM). The name is resolved to the person it
  // names and the exchange goes on AS THAT PERSON — their keys, their salt,
  // their PAC, and the canonical name in the reply and the ticket, which an
  // enterprise request lets the client accept whether or not it set
  // `canonicalize` (MIT's `verify_as_reply()`). A suffix a trust routes is
  // a client referral: KDC_ERR_WRONG_REALM with the partner in `crealm`
  // (RFC 6806 section 4). See krb5_principals.js's resolveEnterpriseName().
  const enterprise = principals.resolveEnterpriseName(body.cname, asRealm);
  if (enterprise && enterprise.outcome === 'refused') {
    log.info('krb5: the enterprise name ' + body.cname.name.join('/') +
             ' names nobody: ' + enterprise.eText);
    log.debug("Leaving answerAsReq(). An enterprise name named nobody.");
    return errorReply(enterprise.code, {
      // error-code: none — the code is the resolver's own, STS-KRB-0273..0275
      errorCode: enterprise.errorCode,
      crealm: body.realm, cname: body.cname, sname: body.sname,
      eText: enterprise.eText
    });
  }
  if (enterprise && enterprise.outcome === 'referral') {
    log.debug("Leaving answerAsReq(). A client referral.");
    return errorReply(68, {
      errorCode: 'STS-KRB-0276',
      crealm: enterprise.realm, cname: body.cname,
      realm: ourRealm(), sname: body.sname,
      eText: 'the enterprise name ' + body.cname.name.join('/') + ' is ' +
             'routed to ' + enterprise.realm + ' by the trust suffix ' +
             enterprise.suffix + ' (RFC 6806 section 4)'
    });
  }
  if (enterprise && enterprise.outcome === 'person') {
    // A COPY, never the message read off the wire: FAST's and PKINIT's
    // checksums are over the ORIGINAL bytes (`raw`, REQUEST_BYTES), which
    // the copy carries unchanged.
    const asSent = request;
    body = Object.assign({}, body, { cname: enterprise.name });
    request = Object.assign({}, asSent, { reqBody: body });
    Object.defineProperty(request, REQUEST_BYTES,
                          { value: asSent[REQUEST_BYTES], enumerable: false });
  }

  // Any username authenticates here, so a name that is not in the table gets an
  // account rather than KDC_ERR_C_PRINCIPAL_UNKNOWN — see findOrCreateUser() in
  // krb5_principals.js. It still returns null for the two cases that must keep
  // failing: a reserved name (so this error stays reachable on purpose) and a
  // service-shaped multi-component name, which is not a user and is nobody's to
  // invent.
  //
  // IN PRODUCT MODE A PERSON COMES FROM THE DIRECTORY (2026-09-12), keyed from
  // their own password — see krb5_principals.js's KEY SOURCE. `lookupUser()`
  // hands back the REASON beside a refusal, because "no such principal" is the
  // wrong sentence for somebody who exists and simply has no keys yet: that
  // person is told to sign in once, which is the thing that derives them.
  // A USER NAME THAT ALSO NAMES SOMEBODY ELSE (#3349), in both modes and
  // before anything is read or created under it. See krb5_principals.js's
  // userNameRefusal().
  const clash = principals.userNameRefusal(body.cname.name, asRealm);
  if (clash) {
    log.debug("Leaving answerAsReq(). The name is not one person's.");
    return errorReply(clash.code, {
      // error-code: none — the code is the refusal's own, STS-KRB-0282 or 0275
      errorCode: clash.errorCode,
      crealm: body.realm, cname: body.cname, sname: body.sname,
      eText: clash.eText
    });
  }
  // A DISABLED ACCOUNT (2026-09-17), in both modes and before the lookup —
  // which in development mode would create the principal. RFC 4120's
  // KDC_ERR_CLIENT_REVOKED (18), the code the `locked` fixture below already
  // answers with.
  const account = principals.accountRefusal(body.cname.name, asRealm);
  if (account) {
    log.info('krb5: ' + body.cname.name.join('/') + '@' + asRealm + ': ' +
             account.eText + '; the AS-REQ is refused.');
    log.debug("Leaving answerAsReq(). The account.");
    return errorReply(account.code, {
      // error-code: none — the code is the refusal's own, STS-KRB-0129 or 0272
      errorCode: account.errorCode,
      crealm: body.realm, cname: body.cname, sname: body.sname,
      eText: account.eText
    });
  }
  let lookup = principals.lookupUser(body.cname.name, asRealm);
  // A PERSON WITH NO KERBEROS KEYS YET (#179): with PKINIT on, a certificate
  // is a way in that needs no key — krb5_principals.js's
  // certificatePerson(). A request that brings a PASSWORD keeps the refusal
  // that tells it to sign in once (STS-KRB-0104), which is the useful
  // sentence for somebody typing one; a bare one is answered with the
  // methods, PKINIT among them, so `kinit -X` can go on.
  const passwordPadata = (request.padata || []).some(function (pa) {
    return pa.type === msgs.PA_TYPE.ENC_TIMESTAMP ||
           pa.type === msgs.PA_TYPE.ENCRYPTED_CHALLENGE ||
           pa.type === PA_OTP_REQUEST;
  });
  if (!lookup.principal && lookup.refusal && !passwordPadata &&
      lookup.refusal.errorCode === 'STS-KRB-0104' && pkinit &&
      pkinit.enabled() &&
      typeof principals.certificatePerson === 'function') {
    const keyless = principals.certificatePerson(body.cname.name, asRealm);
    if (keyless) {
      lookup = { principal: keyless, refusal: null };
    }
  }
  const client = lookup.principal;
  if (!client && lookup.refusal) {
    log.debug("Leaving answerAsReq().");
    return errorReply(6, {
      // error-code: none — the code is the refusal's own, STS-KRB-0101..0105 or 0283, chosen in krb5_principals.js
      errorCode: lookup.refusal.errorCode,
      crealm: body.realm, cname: body.cname, sname: body.sname,
      eText: lookup.refusal.eText
    });
  }
  if (!client) {
    log.debug("Leaving answerAsReq().");
    return errorReply(6, {
      errorCode: 'STS-KRB-0020',
      crealm: body.realm, cname: body.cname, sname: body.sname,
      // No em dash and no other non-ASCII in an eText: KerberosString is a
      // GeneralString, and a client that decodes it as Latin-1 renders the
      // UTF-8 bytes as mojibake in the one field whose whole job is to be read
      // by a person.
      eText: 'no such principal: ' + body.cname.name.join('/') + '. Every ' +
             'other username would have been created on the spot; this one ' +
             'is either reserved (' +
             principals.reservedUnknown().join(', ') + ') or has more than ' +
             'one component, which makes it a service name rather than a user'
    });
  }
  const service = principals.find((body.sname || {}).name || [], asRealm);
  if (!service) {
    log.debug("Leaving answerAsReq().");
    return errorReply(7, {
      errorCode: 'STS-KRB-0021',
      crealm: body.realm, cname: body.cname, sname: body.sname,
      eText: 'no such service principal: ' +
             ((body.sname || {}).name || []).join('/') +
             ' in ' + asRealm
    });
  }
  // The krbtgt key signs three of the PAC's four signatures whatever service
  // the ticket is for, so it is needed even when the ticket is not a TGT.
  const krbtgt = principals.find(['krbtgt', asRealm], asRealm);
  if (!krbtgt) {
    // Not reachable with the shipped principal table, and worth saying rather
    // than failing later inside the PAC builder with something about a missing
    // key.
    log.error(errorCodes.tag('STS-KRB-0022') +
              'krb5: there is no krbtgt principal, so no ticket can be signed');
    log.debug("Leaving answerAsReq().");
    return errorReply(7,
                      { crealm: body.realm, cname: body.cname,
      sname: body.sname,
      errorCode: 'STS-KRB-0022',
      eText: 'this KDC has no krbtgt principal' });
  }
  // MS-KILE's PA-PAC-REQUEST: the client may ask for a PAC or ask for none.
  // Which of those happened goes into PAC_ATTRIBUTES_INFO, and a client that
  // declines is honoured — a service reading groups out of a PAC that is not
  // there is a case worth being able to produce on purpose.
  let pacRequested = false;
  let pacDeclined = false;
  (request.padata || []).forEach(function (pa) {
    if (pa.type !== msgs.PA_TYPE.PAC_REQUEST) return;
    try {
      // readPaPacRequest returns an OBJECT, not a boolean — `{ includePac: …
      // }`. A strict comparison against true/false is therefore always false
      // and BOTH states stay unset, which reads as "the client said nothing"
      // and quietly grants a PAC to a client that explicitly declined one.
      const asked = msgs.readPaPacRequest(pa.value).includePac;
      pacRequested = asked === true;
      pacDeclined = asked === false;
    } catch (e) {
      // A malformed PA-PAC-REQUEST is not worth refusing the whole request
      // over: AD ignores padata it cannot read, and so does this. Logged so it
      // is not silent.
      log.info('krb5: could not read PA-PAC-REQUEST, ignoring it: ' +
               e.message);
    }
  });
  if (client.revoked) {
    log.debug("Leaving answerAsReq().");
    return errorReply(18,
                      { crealm: body.realm, cname: body.cname,
      sname: body.sname,
      errorCode: 'STS-KRB-0023',
      eText: 'the account is disabled or locked out' });
  }
  if (client.passwordExpired) {
    log.debug("Leaving answerAsReq().");
    return errorReply(23,
                      { crealm: body.realm, cname: body.cname,
      sname: body.sname,
      errorCode: 'STS-KRB-0024',
      eText: 'the password has expired and must be changed' });
  }

  // Negotiate. The client's order is its preference; a KDC honours it.
  const etype = principals.chooseEtype(client, body.etypes);
  // A request offering ONLY enctypes this realm's mode withholds — rc4-hmac
  // in product (#182, RFC 8429) — is the same KDC_ERR_ETYPE_NOSUPP under a
  // code of its own, because the fix is the client's configuration and the
  // e-text has to say which.
  const withheld = etype === null ?
    principals.onlyWithheldEtypes(body.etypes) : [];
  if (withheld.length) {
    log.info('krb5: ' + client.name.join('/') + ' offered only ' +
             withheld.map(stsCrypto.krb5EtypeName).join(', ') +
             ', which product mode does not use (RFC 8429).');
    log.debug("Leaving answerAsReq().");
    return errorReply(14, {
      errorCode: 'STS-KRB-0156',
      crealm: body.realm, cname: body.cname, sname: body.sname,
      eText: 'the request offers only ' +
             withheld.map(stsCrypto.krb5EtypeName).join(', ') +
             ', which this KDC does not use in product mode (RFC 8429 ' +
             'deprecates it); offer one of ' +
             principals.supportedEtypes(client)
                       .map(stsCrypto.krb5EtypeName)
                       .join(', ')
    });
  }
  if (etype === null) {
    log.info('krb5: no common etype for ' + client.name.join('/') + '. It ' +
        'offers [' +
      principals.supportedEtypes(client).map(stsCrypto.krb5EtypeName)
        .join(', ') +
        '], ' +
          'the client asked for [' +
      (body.etypes || []).map(stsCrypto.krb5EtypeName).join(', ') + ']');
    log.debug("Leaving answerAsReq().");
    return errorReply(14, {
      errorCode: 'STS-KRB-0025',
      crealm: body.realm, cname: body.cname, sname: body.sname,
      eText: 'no common encryption type: this principal supports ' +
             principals.supportedEtypes(client)
                       .map(stsCrypto.krb5EtypeName)
                       .join(', ')
    });
  }
  const profile = stsCrypto.krb5Etype(etype);

  // Pre-authentication.
  //
  // THREE METHODS SINCE 2026-09-22 (#173), and which one proved what is the
  // point. PA-ENC-TIMESTAMP (RFC 4120) and, inside FAST, PA-ENCRYPTED-CHALLENGE
  // (RFC 6113 section 5.4.6) prove the long-term key — the PASSWORD. Inside
  // FAST, PA-OTP-REQUEST (RFC 6560) proves the password AS WELL AS an
  // authenticator app's code: see krb5_fast.ts, which checks both. The
  // strongest one present is the one checked, OTP first.
  const padataIn = request.padata || [];
  const findPa = function (type) {
    log.debug('Entering findPa().');
    log.debug('Leaving findPa().');
    return padataIn.filter(function (pa) {
      return pa.type === type;
    })[0] || null;
  };
  const encTimestamp = findPa(msgs.PA_TYPE.ENC_TIMESTAMP);
  const encChallenge = fast ? findPa(msgs.PA_TYPE.ENCRYPTED_CHALLENGE) : null;
  const otpRequest = fast ? findPa(PA_OTP_REQUEST) : null;
  // PKINIT (#179): a certificate's signature, in FAST or out.
  const pkAsReq = pkinit && pkinit.enabled() ? findPa(PA_PK_AS_REQ) : null;
  // A SECOND FACTOR HELD OR REQUIRED (#173). Asked here, once, and acted on in
  // two places below: it forces pre-authentication, and it refuses a password
  // alone — both only where `mode.issuesTicketsOnPasswordAlone()` says no.
  const secondFactor = principals.personSecondFactor(client.name, asRealm);
  const passwordAloneRefused = !!secondFactor.needed &&
                               !mode.issuesTicketsOnPasswordAlone();
  if ((client.requiresPreAuth || passwordAloneRefused) &&
      !encTimestamp && !encChallenge && !otpRequest && !pkAsReq) {
    log.debug("Leaving answerAsReq().");
    return preAuthRequiredReply(client, request, fast,
                                { otp: !!(provider && secondFactor.totp) });
  }
  // What pre-authentication proved: the method, the indicators it puts in
  // the ticket, the padata the KDC answers with inside FAST, and — for OTP —
  // the reply key it REPLACES the long-term key with (RFC 6560 section 3.6).
  let preauth = null;
  const preauthFailed = async function (failure) {
    log.debug('Entering preauthFailed().');
    log.debug('Leaving preauthFailed().');
    return errorReply(failure.code, {
      // error-code: none — the code is the check's own, STS-KRB-0014..0017 here or STS-KRB-0142..0147 in krb5_fast.ts
      errorCode: failure.errorCode || 'STS-KRB-0016',
      crealm: body.realm, cname: body.cname, sname: body.sname,
      eText: failure.eText,
      // A KDC re-sends ETYPE-INFO2 with PREAUTH_FAILED as well, because the
      // client may have used the wrong salt and this is how it finds out.
      eData: failure.code === 24
        ? asn1.encSequenceOf(saltHints(client, body.etypes).padata)
        : null
    });
  };
  // A LIMIT ON GUESSES AT A PRINCIPAL (#1448, ASVS 5.0.0 6.3.1), for each way
  // a password-derived key is proved: PA-ENC-TIMESTAMP and, inside FAST,
  // PA-ENCRYPTED-CHALLENGE and PA-OTP-REQUEST.
  const websecurity = require('../common/websecurity');
  const preauthPrincipal = client.name.join('/') + '@' + asRealm;
  // ONE GUESS AT A PRINCIPAL IS CHECKED AT A TIME, each asking the limit after
  // the one before it was counted. A check waits for its key, so requests in
  // flight together were all admitted before any of them had failed, and the
  // right one is answered sooner than the wrong ones are: counting at the end
  // does not hold it. Past the budget a waiting guess is refused unchecked.
  const oneGuess = function (check, failedOn) {
    log.debug("Entering oneGuess().");
    const before = PREAUTH_TURNS.get(preauthPrincipal) || Promise.resolve();
    const mine = before.then(async function () {
      if (websecurity.doorBlocked('krb5-preauth', null, preauthPrincipal)) {
        return { ok: false, code: 24, errorCode: 'STS-KRB-0255',
                 eText: 'PREAUTH_FAILED' };
      }
      const result = await check();
      if (result && !result.ok) {
        if (failedOn(result)) {
          websecurity.doorFailed('krb5-preauth', null, preauthPrincipal);
        }
        notePasswordRefused(result);
        noteSecondFactorRefused(result);
      } else {
        websecurity.doorSucceeded('krb5-preauth', null, preauthPrincipal);
      }
      return result;
    });
    // What the next one waits for never rejects; this one's caller is told.
    const done = mine.then(function () {}, function (e) {
      log.debug("Caught in oneGuess(): " + ((e && e.message) || e));
    }).then(function () {
      if (PREAUTH_TURNS.get(preauthPrincipal) === done) {
        PREAUTH_TURNS.delete(preauthPrincipal);
      }
    });
    PREAUTH_TURNS.set(preauthPrincipal, done);
    log.debug("Leaving oneGuess().");
    return mine;
  };
  // A REFUSED PASSWORD GOES INTO THE FAILURE REGISTER (ASVS 5.0.0 6.3.5), as
  // `credentials.verify()` records one at every other password door: risk
  // scoring counts it, and the person is mailed about a run of them. Once per
  // guess checked, and only for a person of this realm's directory
  // (`secondFactor.person`): a service or a computer account has nobody to
  // tell. `passwordRefused` is the check's own word for a key the password
  // did not make, so malformed padata, a stale clock and a wrong one-time
  // code are not one. Not awaited, and the reply is the same either way.
  const notePasswordRefused = function (result) {
    log.debug("Entering notePasswordRefused().");
    if (!result.passwordRefused || !secondFactor.person) {
      log.debug("Leaving notePasswordRefused(). Not a person's password.");
      return;
    }
    try {
      require('../risk/risk_failures').recordFailure(client.name.join('/'),
        'a Kerberos AS-REQ', result.errorCode);
    } catch (e) {
      log.debug("Caught in notePasswordRefused(): " +
                ((e && e.message) || e));
      // The risk modules are not loaded in this process: nothing to record
      // into, and the refusal stands.
    }
    log.debug("Leaving notePasswordRefused().");
  };
  // A CODE REFUSED AFTER THE RIGHT PASSWORD is told to the person, as the
  // sign-in screen tells it (`noteSecondFactorRefused()` in authn.ts): in
  // product, at most once in `mail.secondFactorAlertWindowS`. A code that
  // could not be checked is not one that was refused.
  const noteSecondFactorRefused = function (result) {
    log.debug("Entering noteSecondFactorRefused().");
    if (!result.secondFactorRefused || !secondFactor.person ||
        !mode.verifiesCredentials()) {
      log.debug("Leaving noteSecondFactorRefused(). Nothing to tell.");
      return;
    }
    try {
      require('../common/mail_uses').secondFactorRefused(
        client.name.join('/'), { method: 'totp', firstFactor: 'password' });
    } catch (e) {
      log.debug("Caught in noteSecondFactorRefused(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-MAIL-0031') + 'krb5: the refused second ' +
               'factor notice for ' + client.name.join('/') + ' could not ' +
               'be queued: ' + ((e && e.message) || e));
    }
    log.debug("Leaving noteSecondFactorRefused().");
  };
  const isPreauthFailed = function (result) {
    return result.code === 24;
  };
  if ((encTimestamp || encChallenge || otpRequest) &&
      websecurity.doorBlocked('krb5-preauth', null, preauthPrincipal)) {
    log.debug("Leaving answerAsReq(). Too many failures.");
    return preauthFailed({ code: 24, errorCode: 'STS-KRB-0255',
                           eText: 'PREAUTH_FAILED' });
  }
  if (pkAsReq) {
    // PKINIT (#179) — the strongest method present, so it is the one checked:
    // the certificate's signature, its path to this realm's authorities, its
    // revocation and its binding to this client, and the Diffie-Hellman reply
    // key. krb5_pkinit.ts says which RFC 4556 error a refusal is.
    const result = await pkinit.checkRequest({
      pa: pkAsReq, request: request, asReqBytes: request[REQUEST_BYTES],
      realm: asRealm, etype: etype, anonymous: false
    });
    if (!result.ok) {
      log.debug("Leaving answerAsReq(). PKINIT refused.");
      return errorReply(result.code, {
        // error-code: none — the code is the refusal's own, STS-KRB-0178..0197 or 0260..0262, chosen in krb5_pkinit.ts
        errorCode: result.errorCode,
        crealm: body.realm, cname: body.cname, sname: body.sname,
        eText: result.eText, eData: result.eData || null
      });
    }
    preauth = { method: 'PA-PK-AS-REQ' + (fast ? ' inside FAST' : '') +
                        ', ' + result.method,
                indicators: result.indicators || [],
                replyKey: result.replyKey, kdcPadata: result.kdcPadata,
                pkinit: result };
  } else if (otpRequest) {
    const result = await oneGuess(function () {
      return provider.checkOtpRequest(client, etype, otpRequest, fast);
    }, isPreauthFailed);
    if (!result.ok) {
      log.debug("Leaving answerAsReq().");
      return preauthFailed(result);
    }
    preauth = { method: 'PA-OTP-REQUEST inside FAST (password and an ' +
                        'authenticator code)',
                indicators: result.indicators || [],
                replyKey: result.replyKey, kdcPadata: [] };
  } else if (encChallenge) {
    const result = await oneGuess(function () {
      return provider.checkEncryptedChallenge(client, etype, encChallenge,
                                              fast);
    }, isPreauthFailed);
    if (!result.ok) {
      log.debug("Leaving answerAsReq().");
      return preauthFailed(result);
    }
    preauth = { method: 'PA-ENCRYPTED-CHALLENGE inside FAST',
                indicators: [], replyEtype: result.etype,
                replyKey: null, kdcPadata: result.kdcPadata || [] };
  } else if (encTimestamp) {
    const failure = await oneGuess(function () {
      return checkEncTimestamp(client, etype, encTimestamp);
    }, function (one) {
      return one.errorCode === 'STS-KRB-0016';
    });
    if (failure) {
      log.debug("Leaving answerAsReq().");
      return preauthFailed(failure);
    }
    preauth = { method: 'PA-ENC-TIMESTAMP' + (fast ? ' inside FAST' : ''),
                indicators: [], replyKey: null, kdcPadata: [] };
  }

  // A TEMPORARY PASSWORD IS NOT A WAY TO A TICKET (#1446, ASVS 5.0.0 6.4.1):
  // it has to be changed first, and Kerberos has nowhere to change it.
  if (preauth && !preauth.pkinit && mode.verifiesCredentials() &&
      require('../common/credentials')
        .passwordResetRequired(client.name.join('/'))) {
    log.debug("Leaving answerAsReq(). The password must be changed.");
    return errorReply(23, {
      errorCode: 'STS-KRB-0257',
      crealm: body.realm, cname: body.cname, sname: body.sname,
      eText: 'this password has to be changed at the sign-in screen first'
    });
  }

  // A KEY BELOW THE ITERATION COUNT, PAST THE REALM'S GRACE (#2618, rcbj's
  // decision 1; ASVS 5.0.0 11.4.2). RFC 4120's KDC_ERR_KEY_EXPIRED (23) —
  // "password has expired, change password to reset" — is the code whose
  // remedy is the one asked of the person: present the password where it can
  // be turned into a new key. Not KDC_ERR_ETYPE_NOSUPP (14): the enctype is
  // supported and a re-derived key of it is accepted, and a client told 14
  // would retry with an older enctype rather than tell the person anything.
  // Not KDC_ERR_POLICY (12), which says nothing the person can act on. 23 is
  // already this KDC's answer to a temporary password (STS-KRB-0257, above),
  // and MIT's kinit prints the e-text beside it. AFTER pre-authentication,
  // like those two, so nobody without the password learns the key is old;
  // a request with none (a principal not requiring it) is refused all the
  // same, since its AS-REP would be sealed in the old key. Never for PKINIT,
  // whose reply key is not the long-term key. The reply's enctype is the one
  // PA-ENCRYPTED-CHALLENGE proved, or the one negotiated.
  if (!(preauth && preauth.pkinit) &&
      typeof principals.outdatedKeyRefusal === 'function') {
    const outdated = principals.outdatedKeyRefusal(client,
      (preauth && preauth.replyEtype) || etype);
    if (outdated) {
      log.debug("Leaving answerAsReq(). A key below the iteration count.");
      return errorReply(23, {
        // error-code: none — the code is the source's own, STS-KRB-0268, chosen in krb5_person_keys.ts
        errorCode: outdated.errorCode,
        crealm: body.realm, cname: body.cname, sname: body.sname,
        eText: outdated.eText
      });
    }
  }

  // ---------------------------------------------------------------------
  // A PASSWORD ALONE, FROM A PERSON WHO HOLDS OR OWES A SECOND FACTOR (#173).
  //
  // Refused KDC_ERR_POLICY (12) — RFC 4120's code for a request the KDC's
  // policy will not grant — under STS-KRB-0135, in product
  // (`mode.issuesTicketsOnPasswordAlone()`). **AFTER the password verified,
  // and only then**: a wrong password was answered KDC_ERR_PREAUTH_FAILED
  // above, exactly as for anybody, so this refusal tells nobody who lacks the
  // password anything — not even that the account has a second factor. A
  // person who has the password learns it is right, which is also what the
  // sign-in screen tells them by asking for the code next: this door, unlike
  // #101's five, CAN ask for the second factor, and the e-text says how.
  // ---------------------------------------------------------------------
  // PKINIT (#179) is not a password at all: its indicator passes as the OTP
  // one does.
  if (preauth && preauth.indicators.indexOf('otp') === -1 &&
      !preauth.pkinit && passwordAloneRefused) {
    const why = secondFactor.holds
      ? 'this account holds a second factor'
      : (secondFactor.byUser
        ? 'a second factor is required of this account'
        : 'this realm requires a second factor of everybody');
    log.info('krb5: ' + body.cname.name.join('/') + '@' + asRealm +
             ' proved the password alone (' + preauth.method + '), and ' +
             why + ', so no ticket is issued. KDC_ERR_POLICY.');
    log.debug("Leaving answerAsReq(). A password alone.");
    return errorReply(12, {
      errorCode: 'STS-KRB-0135',
      crealm: body.realm, cname: body.cname, sname: body.sname,
      // ASCII only, for the reason every eText here is.
      eText: 'a password alone is not enough: ' + why + '. ' +
             (secondFactor.totp
               ? 'Use FAST armor with OTP pre-authentication and your ' +
                 'authenticator app code (kinit -T <armor ccache>).'
               : 'Kerberos can take an authenticator app code (FAST with ' +
                 'OTP) or a smart-card certificate (PKINIT, kinit -X ' +
                 'X509_user_identity=...); enrol either on the portal.')
    });
  }

  // THE SIGN-IN'S RISK, ASSESSED AT THE DOOR (#499), now that the
  // pre-authentication verified and before a ticket exists: the principal
  // database asks its key source (krb5_principals.js's decideSignIn()), so
  // this file gains no require. The assessment is recorded there, which makes
  // it the person's standing for the TGS-REQs that follow; a refusal on risk
  // is KDC_ERR_POLICY (12), the code the TGS already answers a policy
  // refusal with. A database without the function refuses nobody.
  if (typeof principals.decideSignIn === 'function') {
    const riskRefusal = await principals.decideSignIn(body.cname.name, asRealm,
      { indicators: preauth ? preauth.indicators : [],
        pkinit: !!(preauth && preauth.pkinit),
        hardware: !!(preauth && preauth.pkinit && preauth.pkinit.hardware),
        method: preauth ? preauth.method : '' });
    if (riskRefusal) {
      log.info('krb5: ' + body.cname.name.join('/') + '@' + asRealm +
               ' authenticated, and the issuance policy refused the sign-in ' +
               'on risk. KDC_ERR_POLICY.');
      log.debug("Leaving answerAsReq(). Refused on risk.");
      return errorReply(12, {
        // error-code: none — the code is the policy's own (STS-RISK-0016 or 0017, or STS-XACML-0363), chosen in krb5_person_keys.ts
        errorCode: riskRefusal.errorCode,
        crealm: body.realm, cname: body.cname, sname: body.sname,
        eText: riskRefusal.eText
      });
    }
  }

  // A SERVICE TICKET ASKED FOR AT THE AS (#747): the role gate
  // answerTgsReq() asks, asked here for the one AS-REQ that names a service
  // rather than `krbtgt` (`kinit -S HTTP/web.example.com`), so a role the
  // service requires cannot be stepped round by skipping the TGS. The same
  // question in the same words — the client is always of this realm here —
  // and the same refusal, KDC_ERR_POLICY with STS-KRB-0039.
  if (!isTgtRequest(body.sname)) {
    const asServiceName = ((body.sname || {}).name || []).join('/');
    const asRoleAnswer = gate.check({
      application: asServiceName + '@' + asRealm,
      presentsClientId: false,
      kind: gate.ISSUANCE.KERBEROS_TICKET,
      subject: { kind: 'user', name: body.cname.name.join('/'),
                 authenticated: true },
      claims: null
    });
    if (!asRoleAnswer.allowed) {
      log.info('krb5: the issuance policy refused a service ticket for ' +
               body.cname.name.join('/') + ' to ' + asServiceName +
               ', asked for at the AS. ' + asRoleAnswer.why);
      log.debug("Leaving answerAsReq(). Refused by the issuance policy.");
      return errorReply(12, {
        errorCode: 'STS-KRB-0039',
        crealm: body.realm, cname: body.cname, sname: body.sname,
        eText: asRoleAnswer.why
      });
    }
  }
  // A REQUIRED DYNAMIC ROLE (#1072, rcbj's decision 5): a KDC has no
  // sign-in screen to choose one on. A service ticket is for its service's
  // application; a ticket-granting ticket names none, and is asked about the
  // realm-wide required roles. KDC_ERR_POLICY, as the policy's refusal.
  const asRoleRefusal = require('../authn/role_selection').noBrowserRefusal({
    username: body.cname.name.join('/'),
    application: isTgtRequest(body.sname) ? ''
      : ((body.sname || {}).name || []).join('/') + '@' + asRealm,
    protocol: 'Kerberos' });
  if (asRoleRefusal) {
    log.debug("Leaving answerAsReq(). A required dynamic role.");
    return errorReply(12, {
      errorCode: 'STS-XACML-0332',
      crealm: body.realm, cname: body.cname, sname: body.sname,
      eText: asRoleRefusal.why
    });
  }

  // Issue. The session key is fresh per ticket; both copies of it — the one in
  // the ticket for the service and the one in the enc-part for the client —
  // must be the same bytes, which is the whole mechanism.
  // A SUCCESSFUL AS EXCHANGE NO LONGER CLEARS A SIGN-OUT INSTANT (#111,
  // 2026-09-23). It did, and that put every ticket-granting ticket from
  // before the sign-out back into service — a renewal of one too, since a
  // renewal keeps authtime — the moment the person authenticated again. The
  // stamp stays, and handleTgsReq() goes on refusing what was authenticated
  // before it until its horizon (krb5_principals.js's signOut()).
  //
  // What the clear used to paper over is this exchange's to get right
  // instead: `authtime` goes out in whole seconds, so a ticket minted in the
  // same second as the sign-out would carry an authtime earlier than the
  // stamp and be refused by the very next TGS-REQ. So an AS exchange for a
  // principal whose sign-out boundary (the stamp rounded up to a whole
  // second) is still ahead WAITS for it before taking authtime — at most one
  // second, and only right after a sign-out. awaitSignOutSecond() says what
  // it does when the clock offset makes the wait longer than that.
  if (config.value('logout.kerberosSignOut')) {
    await awaitSignOutSecond(client);
  }
  const authtime = now();
  const requestedTill = body.till && body.till > authtime ? body.till :
                        kdcTime(ticketLifetimeSeconds());
  // RFC 4556 section 3.2.3: a PKINIT ticket "MUST NOT exceed" the lifetime
  // of the client's key pair, which is its certificate's validity (#179).
  const endtime = new Date(Math.min(requestedTill.getTime(),
    kdcTime(ticketLifetimeSeconds()).getTime(),
    preauth && preauth.pkinit && preauth.pkinit.notAfter
      ? preauth.pkinit.notAfter.getTime() : Infinity));
  // #897. renew-till follows the requested rtime, capped by the realm
  // maximum and, for PKINIT, by the certificate's notAfter (RFC 4556
  // section 3.2.3, as endtime is). RENEWABLE-OK can add the flag; an
  // explicit RENEWABLE keeps it even when rtime does not pass endtime.
  const renewal = decideRenewTill({
    options: body.kdcOptions, rtime: body.rtime, till: body.till,
    start: authtime, endtime: endtime, inherited: false, presented: null,
    notAfter: preauth && preauth.pkinit && preauth.pkinit.notAfter
      ? preauth.pkinit.notAfter : null
  });

  const wantsForwardable = (body.kdcOptions || []).indexOf(
      msgs.KDC_OPTION.FORWARDABLE) !== -1;
  const flags = [msgs.TICKET_FLAG.INITIAL];
  // "Account is sensitive and cannot be delegated". The refusal is not an error
  // — the ticket is issued, simply WITHOUT the forwardable flag — and that is
  // the design: it works no matter which service the user visits, because a
  // ticket that was never forwardable cannot be forwarded by anybody. An error
  // here would break the user's logon instead of protecting it.
  // #186: PROTECTED is read off the client's ENTRY — stsNotDelegated /
  // appNotDelegated, or a protected group (delegation.protectedGroups, the
  // console roster): Active Directory's NOT_DELEGATED and Protected Users.
  // A SERVICE THAT HOLDS A CONSOLE ROLE keeps its own forwardable (#3283),
  // as it needs one to act for users; forwarding it is refused in the TGS.
  if (wantsForwardable && krb5Delegation().isProtected(client.name, asRealm,
                                                       true)) {
    log.info('krb5: ' + client.name.join('/') + ' is protected from ' +
      'delegation (NOT_DELEGATED or a protected group), so its TGT is NOT ' +
      'forwardable however it was asked for');
  } else if (wantsForwardable) {
    flags.push(msgs.TICKET_FLAG.FORWARDABLE);
  }
  if (renewal.renewable) {
    flags.push(msgs.TICKET_FLAG.RENEWABLE);
  }
  // pre-authent is set only if pre-authentication actually happened. A service
  // can read this flag and insist on it, so setting it unconditionally would be
  // a lie with security consequences. Any of the three methods sets it; what
  // an OTP added is the authentication indicator below, not a flag —
  // hw-authent claims hardware, and an authenticator app is not that.
  if (preauth) flags.push(msgs.TICKET_FLAG.PRE_AUTHENT);
  // hw-authent for a PKINIT certificate MARKED hardware-bound (#179,
  // krb5_pkinit.ts): the smart-card logon profile over a key this service
  // did not generate. Nothing else here can say a key was in hardware.
  if (preauth && preauth.pkinit && preauth.pkinit.hardware) {
    flags.push(msgs.TICKET_FLAG.HW_AUTHENT);
  }
  // #186: unconstrained delegation is `krb5TrustedForDelegation` on the
  // service's entry, off by default.
  if (krb5Delegation().trustedForDelegation(service.name, asRealm)) {
    flags.push(msgs.TICKET_FLAG.OK_AS_DELEGATE);
  }
  // RFC 6806 section 11, on every ticket issued (encPaRepData() above).
  if (request[REQUEST_BYTES]) flags.push(msgs.TICKET_FLAG.ENC_PA_REP);
  const renewTill = renewal.renewTill;

  // THREE ENCTYPES, NOT ONE (#204, 2026-09-26). The request's etype list
  // chooses the REPLY key — the client's own, `etype` above — and the SESSION
  // key, which both the client and the service must be able to use. The
  // TICKET is sealed with the SERVICE's strongest key whatever the client
  // listed, because only the service ever opens it (RFC 4120 section 3.1.3;
  // MIT, Heimdal and Active Directory all do this). This KDC sealed the ticket
  // with the client's first choice, so a client listing rc4-hmac first got a
  // TGT sealed under the krbtgt's RC4 key — an offline target chosen by
  // whoever asked. Samba's as_req tests found it (a TGT's enc-part at 17 or
  // 23 where the krbtgt's strongest key is 18). The PAC's KDC signature is
  // the krbtgt's strongest key for the same reason.
  const sessionEtype = principals.chooseEtype(service, body.etypes) || etype;
  const ticketEtype = principals.supportedEtypes(service)[0] || etype;
  const ticketProfile = stsCrypto.krb5Etype(ticketEtype);
  const krbtgtEtype = principals.supportedEtypes(krbtgt)[0] || etype;
  const serviceKey = await principals.longTermKey(service, ticketEtype);
  const sessionKey = stsCrypto.krb5RandomKey(sessionEtype);

  // The PAC. `encodeTicketPart` is passed as a function because the ticket
  // signature has to be computed over the ticket the PAC is going INTO, which
  // does not exist until the PAC does — see buildPacFor().
  //
  // `indicatorAd` is the RFC 8129 authentication indicator (#173), appended
  // after whatever authorization data the caller passes — so the PAC's ticket
  // signature covers it, and the indicator's own kdc-verifier, computed first
  // while this is still empty, covers the ticket with its elements alone
  // (RFC 7751 section 4).
  let indicatorAd = [];
  const encodeTicketPart = function (authorizationData) {
    log.debug("Entering encodeTicketPart().");
    const ad = (authorizationData || []).concat(indicatorAd);
    log.debug("Leaving encodeTicketPart().");
    return msgs.encEncTicketPart({
      flags: flags,
      key: { etype: sessionEtype, key: sessionKey },
      crealm: asRealm,
      cname: body.cname,
      authtime: authtime,
      starttime: authtime,
      endtime: endtime,
      renewTill: renewTill,
      authorizationData: ad.length ? ad : null
    });
  };
  if (preauth && preauth.indicators.length && provider) {
    indicatorAd = await provider.indicatorAuthData({
      indicators: preauth.indicators,
      encodeTicketPart: encodeTicketPart,
      kdcKey: { etype: krbtgtEtype,
                key: await principals.longTermKey(krbtgt, krbtgtEtype) },
      serviceKey: { etype: ticketEtype, key: serviceKey }
    });
  }
  // RFC 4556 section 3.2.3's AD-INITIAL-VERIFIED-CAS (#179), in
  // AD-IF-RELEVANT because the path satisfied this realm's policy. Appended
  // after the indicator's CAMMAC, whose kdc-verifier covers its own elements
  // alone (RFC 7751 section 4).
  if (preauth && preauth.pkinit && preauth.pkinit.verifiedCas) {
    indicatorAd = indicatorAd.concat([{
      type: AD_IF_RELEVANT,
      data: msgs.encAuthorizationData([preauth.pkinit.verifiedCas]) }]);
  }
  // A client that DECLINED a PAC gets none. That is not a curiosity: it is the
  // only way to see what a Windows service does when the groups it authorizes
  // on are not there, and the request page offers it as a checkbox — so
  // honouring it is what makes that checkbox mean something rather than being a
  // control that quietly does nothing.
  let encTicketPart;
  // The PAC's client claims (#493), counted for the ticket's record.
  let asClaims = null;
  if (pacDeclined) {
    log.info('krb5: the client asked for NO PAC (PA-PAC-REQUEST ' +
      'include=false), so this ticket carries none. A Windows service ' +
      'reading group memberships from it will find nothing.');
    encTicketPart = encodeTicketPart(null);
  } else {
    asClaims = claimsForTicket({
      username: body.cname.name.join('/'),
      isTgt: isTgtRequest(body.sname),
      spn: body.sname.name.join('/') + '@' + asRealm
    });
    const pacBytes = await buildPacFor(client, {
      clientClaims: asClaims,
      authtime: authtime,
      clientRealm: asRealm,
      serverKey: { etype: ticketEtype, key: serviceKey },
      kdcKey: { etype: krbtgtEtype,
                key: await principals.longTermKey(krbtgt, krbtgtEtype) },
      // Whether the ticket is a TGT decides which two of the four signatures go
      // in.
      isTgt: isTgtRequest(body.sname),
      pacRequested: pacRequested,
      encodeTicketPart: encodeTicketPart
    });
    encTicketPart = encodeTicketPart(kpac.wrapPacAsAuthorizationData(pacBytes));
  }
  const ticket = {
    realm: asRealm,
    sname: body.sname,
    encPart: {
      etype: ticketEtype,
      kvno: service.kvno,
      cipher: await stsCrypto.krb5Encrypt(ticketProfile.id, serviceKey,
        stsCrypto.KRB5_KEY_USAGE.KDC_REP_TICKET, encTicketPart)
    }
  };

  // THE REPLY KEY. The long-term key, of the enctype the password factor
  // was proven with; for OTP the armor key (RFC 6560 section 3.6); and inside
  // FAST, STRENGTHENED (RFC 6113 section 5.4.3), which finishAsReply() does
  // below once the ticket exists for its KrbFastFinished.
  const replyEtype = (preauth && preauth.replyEtype) || etype;
  let replyKey = (preauth && preauth.replyKey) ||
    { etype: replyEtype,
      key: await principals.longTermKey(client, replyEtype) };
  log.info('krb5: issued a TGT for ' + body.cname.name.join('/') + '@' +
      asRealm + ' ' +
      'to ' +
    body.sname.name.join('/') + ' using ' + profile.name + ', flags [' +
    msgs.ticketFlagNames(flags)
        .join(', ') + '], expiring ' + endtime.toISOString());

  // A TGT is what the console counts as a Kerberos session, because that is
  // what it is: the credential the session consists of. Service tickets are
  // counted separately below for the same reason — they are uses of a session,
  // not sessions, and adding the two would report the wrong number twice.
  stats.recordTicket('TGT', {
    client: body.cname.name.join('/') + '@' + asRealm,
    realm: asRealm,
    service: body.sname.name.join('/'),
    etype: profile.name,
    expiresAt: endtime.getTime(),
    // Its PAC's client claims (#493), so a change to the PAC claim set
    // reaches the holder as CAEP token-claims-change.
    claimSet: asClaims ? 'kerberos-pac' : '',
    username: body.cname.name.join('/'),
    pacClaims: asClaims ? asClaims.count : 0
  });

  // An AS-REP is the one authentication in this whole service that a wrong
  // password really does fail: the pre-authentication timestamp had to decrypt
  // under the client's long-term key to get this far, and the reply is sealed
  // with it. So this is recorded as the strongest thing here, and the method
  // says which of the two shapes it was — a KDC that accepts an AS-REQ with no
  // padata is the interesting misconfiguration, not the ordinary case.
  stats.recordAuthentication({
    presented: body.cname.name.join('/') + '@' + asRealm,
    protocol: 'Kerberos v5',
    method: preauth ? 'AS-REQ with ' + preauth.method : 'AS-REQ without ' +
        'pre-authentication',
    note: 'Encryption type ' + profile.name + '. The client proved ' +
          'possession of its long-term key, which is the only credential ' +
          'this service genuinely checks.' +
          (preauth && preauth.indicators.length
            ? ' It also proved an authenticator app code, so the ticket ' +
              'carries the authentication indicator(s) ' +
              preauth.indicators.join(', ') + ' (RFC 8129).'
            : '')
  });

  // FAST: the reply's padata goes inside the armor with a KrbFastFinished
  // over this ticket, and the reply key is strengthened.
  //
  // OUTSIDE FAST, a reply sealed under the client's own long-term key says
  // which one (#204, 2026-09-26): PA-ETYPE-INFO2 with exactly one entry, of
  // the enc-part's enctype and the salt it was derived with (RFC 4120 section
  // 5.2.7.5 — "MAY also be sent in an AS-REP", and exactly one when it is),
  // and the key's version number in the enc-part's EncryptedData, which
  // section 5.2.9 has present "in messages encrypted under long lasting keys,
  // such as principals' secret keys". Active Directory and Heimdal send both,
  // and Samba's as_req and compatability tests expect both. Neither applies
  // to an OTP reply key (the armor key, RFC 6560 section 3.6) or inside
  // FAST, whose reply key is strengthened and whose padata is PA-FX-FAST.
  // rc4-hmac's entry would carry no salt, so no hint goes with it, as AD
  // sends none.
  const longTermReply = !fast && !(preauth && preauth.replyKey);
  let replyPadata = null;
  if (longTermReply && replyKey.etype !== 23) {
    replyPadata = [{
      type: msgs.PA_TYPE.ETYPE_INFO2,
      value: msgs.encEtypeInfo2(
        principals.etypeInfo2For(client, [replyKey.etype]))
    }];
  }
  // PKINIT outside FAST: the PA-PK-AS-REP is the reply's padata (#179).
  if (!fast && preauth && preauth.pkinit) {
    replyPadata = preauth.kdcPadata;
  }
  if (fast && provider) {
    const finished = await provider.finishAsReply({
      fast: fast, ticket: ticket, crealm: asRealm, cname: body.cname,
      replyKey: replyKey, padata: (preauth && preauth.kdcPadata) || []
    });
    replyPadata = finished.padata;
    replyKey = finished.replyKey;
  }

  // The enc-part is built once the reply key is final, because RFC 6806's
  // checksum in it is keyed with that key — strengthened, inside FAST.
  const encRepPart = msgs.encEncKdcRepPart({
    key: { etype: sessionEtype, key: sessionKey },
    lastReq: [{ type: 0, value: authtime }],
    // The nonce must come back UNCHANGED. It is the client's only defence
    // against a replayed reply, and a KDC that regenerates it breaks every
    // correct client.
    nonce: body.nonce,
    flags: flags,
    authtime: authtime,
    starttime: authtime,
    endtime: endtime,
    renewTill: renewTill,
    srealm: asRealm,
    sname: body.sname,
    encryptedPaData: await encPaRepData(request, replyKey)
  }, msgs.APPLICATION.ENC_AS_REP_PART);


  // hide-client-names (RFC 6113 section 5.4.2): the anonymous principal in
  // the outer reply, the real one in the KrbFastFinished above.
  const outer = fast && provider
    ? provider.outerClient(fast, asRealm, body.cname)
    : { crealm: asRealm, cname: body.cname };
  log.debug("Leaving answerAsReq().");
  return msgs.encKdcRep({
    msgType: msgs.MSG_TYPE.AS_REP,
    padata: replyPadata,
    crealm: outer.crealm,
    cname: outer.cname,
    ticket: ticket,
    encPart: {
      etype: replyKey.etype,
      kvno: longTermReply ? client.kvno : null,
      cipher: await stsCrypto.krb5Encrypt(replyKey.etype, replyKey.key,
        stsCrypto.KRB5_KEY_USAGE.AS_REP_ENCPART, encRepPart)
    }
  });
}

// ---------------------------------------------------------------------------
// The TGS exchange: trade a TGT for a service ticket.
//
// The structure is what surprises people. A TGS-REQ carries the TGT as
// PRE-AUTHENTICATION — a PA-TGS-REQ whose value is an entire AP-REQ — and that
// AP-REQ's Authenticator carries a checksum over the encoded KDC-REQ-BODY. So
// the KDC does, in order:
//
//   1. decrypt the ticket inside the AP-REQ with the krbtgt key (key usage 2),
//      to learn the session key and who the client is;
//   2. decrypt the Authenticator with that SESSION key (key usage 7);
//   3. verify the Authenticator's checksum over the request body (key usage 6)
//      — against the body's ORIGINAL bytes, not a re-encoding of them;
//   4. and only then look at what was actually asked for.
//
// Three checks in there are the ones a mock is tempted to skip and a debugger
// needs most: that the checksum covers the body actually sent (otherwise the
// body could be swapped after signing), that the Authenticator's cname matches
// the ticket's (otherwise one client's TGT authenticates another), and that the
// ticket is inside its validity window.
// ---------------------------------------------------------------------------
// User-to-user (answerTgsReq() argues it): null without ENC-TKT-IN-SKEY,
// `{ key: { etype, key } }` — the additional TGT's session key — or
// `{ refusal }`. The additional ticket must be a TGT for this realm's own TGS,
// unexpired, and issued to the server the request names.
async function userToUserKey(body, answeringRealm) {
  log.debug('Entering userToUserKey().');
  if ((body.kdcOptions || []).indexOf(msgs.KDC_OPTION.ENC_TKT_IN_SKEY) === -1) {
    log.debug('Leaving userToUserKey(). Not asked for.');
    return null;
  }
  const refuse = function (code, eText) {
    log.debug('Entering refuse().');
    log.info('krb5: user-to-user refused: ' + eText);
    log.debug('Leaving refuse().');
    return { refusal: { code: code, errorCode: 'STS-KRB-0169',
                        eText: eText } };
  };
  const additional = (body.additionalTickets || [])[0];
  if (!additional) {
    log.debug('Leaving userToUserKey(). No additional ticket.');
    return refuse(13, 'ENC-TKT-IN-SKEY needs the server\'s TGT in ' +
                      'additional-tickets');
  }
  const sname = additional.sname.name || [];
  if (sname.length !== 2 || sname[0] !== 'krbtgt' ||
      sname[1] !== answeringRealm || additional.realm !== answeringRealm) {
    log.debug('Leaving userToUserKey(). Not our TGT.');
    return refuse(13, 'the additional ticket is for ' + sname.join('/') +
                      '@' + additional.realm + ', not krbtgt/' +
                      answeringRealm);
  }
  const krbtgt = principals.find(['krbtgt', answeringRealm], answeringRealm);
  let part = null;
  try {
    const opened = krbtgt ? await ticketKeyFor(krbtgt, additional.encPart)
                          : { key: null };
    if (opened.key) {
      part = msgs.readEncTicketPart(
        await stsCrypto.krb5Decrypt(additional.encPart.etype, opened.key,
          stsCrypto.KRB5_KEY_USAGE.KDC_REP_TICKET,
          additional.encPart.cipher));
    }
  } catch (e) {
    log.debug('Caught in userToUserKey(): ' + ((e && e.message) || e));
    part = null;
  }
  if (!part) {
    log.debug('Leaving userToUserKey(). Does not open.');
    return refuse(31, 'the additional ticket does not open under this ' +
                      'realm\'s krbtgt key');
  }
  if (part.endtime.getTime() + clockSkewSeconds() * 1000 <=
      now().getTime()) {
    log.debug('Leaving userToUserKey(). Expired.');
    return refuse(32, 'the additional ticket expired at ' +
                      part.endtime.toISOString());
  }
  if (msgs.ticketNotYetValid(part, now().getTime(),
                             clockSkewSeconds() * 1000)) {
    log.debug('Leaving userToUserKey(). Not yet valid.');
    return refuse(33, 'the additional ticket is not yet valid');
  }
  const asked = ((body.sname || {}).name || []).join('/');
  if (asked !== part.cname.name.join('/') || part.crealm !== answeringRealm) {
    log.debug('Leaving userToUserKey(). Another server.');
    return refuse(26, 'the request names ' + asked + ' and the additional ' +
                      'ticket was issued to ' + part.cname.name.join('/') +
                      '@' + part.crealm);
  }
  const away = await principals.refusalAtHome(part);
  const misnamed = away ? away.refusal : principals.ticketNameRefusal(part);
  if (misnamed) {
    log.debug('Leaving userToUserKey(). The client\'s name.');
    // error-code: none — the refusal's own: STS-KRB-0034, 0103, 0129, 0207, 0228, 0272, 0281, CORE-0121, CELL-0183
    return { refusal: { code: misnamed.code, errorCode: misnamed.errorCode,
                        eText: 'the additional ticket: ' + misnamed.eText } };
  }
  if (!principals.etypePermitted(part.key.etype)) {
    log.debug('Leaving userToUserKey(). Withheld enctype.');
    return refuse(14, 'the additional ticket\'s session key is ' +
                      stsCrypto.krb5EtypeName(part.key.etype) +
                      ', which this KDC does not use in product mode ' +
                      '(RFC 8429)');
  }
  log.info('krb5: user-to-user: the ticket for ' + asked + ' is sealed with ' +
           'the session key of its TGT (' +
           stsCrypto.krb5EtypeName(part.key.etype) + ')');
  log.debug('Leaving userToUserKey().');
  return { key: { etype: part.key.etype, key: part.key.key } };
}

// RFC 6113's two authorization-data types a TGS-REQ is checked for
// (answerTgsReq()).
const AD_FX_FAST_ARMOR = KerberosProperties.AD_FX_FAST_ARMOR;
const AD_FX_FAST_USED = KerberosProperties.AD_FX_FAST_USED;

// Every ad-type in an AuthorizationData, looking inside AD-IF-RELEVANT (1),
// the container RFC 4120 section 5.2.6.1 has elements a KDC may not
// understand travel in. An element that does not decode contributes its own
// type only.
function authorizationTypes(entries) {
  log.debug('Entering authorizationTypes().');
  const out = [];
  (entries || []).forEach(function (entry) {
    out.push(entry.type);
    if (entry.type === 1) {
      try {
        msgs.readAuthorizationData(asn1.readTlv(entry.data, 0))
            .forEach(function (inner) {
              out.push(inner.type);
            });
      } catch (e) {
        log.debug('Caught in authorizationTypes(): ' +
                  ((e && e.message) || e));
      }
    }
  });
  log.debug('Leaving authorizationTypes().');
  return out;
}

// A TGS-REQ, and — when it was armored with FAST — every error after the
// armor opened, armored in turn (RFC 6113 section 5.4.4), as handleAsReq()
// does for the AS exchange. answerTgsReq() records in `state.fast` the moment
// the armor opens.
async function handleTgsReq(request) {
  log.debug('Entering handleTgsReq().');
  const state = { fast: null };
  const reply = await answerTgsReq(request, state);
  const provider = principals.preauthProvider();
  const kind = msgs.identify(reply);
  if (!state.fast || !provider || !kind ||
      kind.applicationNumber !== msgs.APPLICATION.KRB_ERROR) {
    log.debug('Leaving handleTgsReq().');
    return reply;
  }
  let wrapped;
  try {
    wrapped = await provider.wrapError(reply, state.fast);
  } catch (e) {
    // handleAsReq()'s reason: the error still reaches the client.
    log.warn('krb5: a TGS KRB-ERROR could not be armored, so it is sent as ' +
             'it is: ' + ((e && e.message) || e));
    log.debug('Leaving handleTgsReq(). Unarmored.');
    return reply;
  }
  const refusal = refusalOf(reply);
  if (refusal) {
    try {
      Object.defineProperty(wrapped, REFUSAL, { enumerable: false,
                                                configurable: true,
                                                value: refusal });
    } catch (e) {
      // Swallowed with errorReply()'s reason: the reply is correct without
      // its code.
      log.debug('Caught in handleTgsReq(): ' + ((e && e.message) || e));
    }
  }
  log.debug('Leaving handleTgsReq(). An armored KRB-ERROR.');
  return wrapped;
}

// ---------------------------------------------------------------------------
// WHOSE ROLE A SERVICE'S REQUIREMENT IS ASKED OF UNDER S4U (#747 item 2,
// rcbj 2026-10-20: "Obey the spec above all else. Short of that, add a flag
// that can check the service or the user.").
//
// The specifications do not settle it. [MS-SFU] 3.2.5.1 and 3.2.5.2 govern
// only WHETHER Service 1 may impersonate or delegate — its own
// TrustedToAuthenticationForDelegation and ServicesAllowedToSendForwarded
// TicketsTo, or Service 2's ServicesAllowedToReceiveForwardedTicketsFrom
// checked against a token built "for Service 1 from the PAC data in Service
// 1's TGT" (3.2.5.2.3) — and say nothing of any other access check on the
// target. RFC 4120 section 1.3 leaves authorization to the application
// server and KDC_ERR_POLICY to local policy. The nearest text, [MS-KILE]
// 3.3.5.7's Authentication Policy check ("the PAC of the user and the PAC
// of the armor TGT MUST be used to perform an access check ... against the
// AllowedToAuthenticateTo"), is Active Directory's own mechanism, and
// neither it nor [MS-SFU] says which "user" that is when a service asks for
// somebody else. So `krb5.s4uRoleSubject`, per realm and at runtime:
//
//   user     the person the ticket is FOR (its cname: the PA-FOR-USER user
//            under S4U2Self, the evidence ticket's client under S4U2Proxy,
//            classic or resource-based) holds it, asked after resolveS4u()
//            has established who that is — THE DEFAULT, rcbj's choice
//            (2026-10-20), and a change from the gate as first added;
//   service  the requesting service (the TGT's cname) holds it — what the
//            gate asked when it was added (d6ba88e1).
//
// A person of another realm is asked about as the presenter across a trust
// is (#430): `name@REALM`, `crossRealm`, and the SIDs their PAC carried once
// filtered. They are `authenticated` as far as the KDC is concerned — the
// ticket asserts their identity, which is what protocol transition is.
// ---------------------------------------------------------------------------
function s4uRoleSubjectOf(s4u, answeringRealm) {
  log.debug("Entering s4uRoleSubjectOf().");
  const name = ((s4u.clientName || {}).name || []).join('/');
  const realm = String(s4u.clientRealm || '');
  const across = answeringRealm === principals.REALM &&
    realm !== answeringRealm && !!principals.trustRegister();
  log.debug("Leaving s4uRoleSubjectOf(). " + name + "@" + realm +
            (across ? ', across a trust' : ''));
  return across
    ? { kind: 'user', name: name + '@' + realm, authenticated: true,
        crossRealm: true, sids: s4u.subjectSids || [] }
    : { kind: 'user', name: name, authenticated: true };
}

async function answerTgsReq(request, state) {
  log.debug('Entering answerTgsReq().');
  let body = request.reqBody;
  const provider = principals.preauthProvider();
  const fastPa = provider ? (request.padata || []).filter(function (pa) {
    return pa.type === msgs.PA_TYPE.FX_FAST;
  })[0] || null : null;

  // **A NAME THIS REALM DOES NOT SERVE IS REFUSED** (2026-09-15), and it is the
  // first thing asked — before the ticket is even looked for, as the AS
  // exchange has always done. Until then an unserved realm in a TGS-REQ fell
  // back silently to this KDC's own realm and answered as that, so a request
  // for another trust realm's Kerberos realm, or for one nobody serves, got a
  // ticket out of the wrong database rather than the error RFC 4120 has for
  // exactly this.
  // Under FAST the OUTER body's realm is not the request's (fastTgsRealm());
  // the inner one is checked the same way once the armor has opened.
  if (!fastPa && principals.realmsServed().indexOf(body.realm) === -1) {
    log.info('krb5: wrong realm ' + JSON.stringify(body.realm) + ' in a ' +
             'TGS-REQ; this KDC serves ' +
             (principals.realmsServed().join(' and ') || 'no realm here'));
    log.debug("Leaving answerTgsReq().");
    return errorReply(68, {
      errorCode: 'STS-KRB-0121',
      realm: ourRealm(), sname: body.sname,
      eText: 'this KDC serves ' +
             (principals.realmsServed().join(' and ') || 'no realm here') +
             ', not ' + body.realm
    });
  }

  const paTgs = (request.padata || []).filter(function (pa) {
    return pa.type === msgs.PA_TYPE.TGS_REQ;
  })[0];
  if (!paTgs) {
    log.debug("Leaving answerTgsReq().");
    // Without the TGT there is nothing to verify. This is not a policy refusal
    // but a structural one, and saying which is useful.
    return errorReply(25, {
      errorCode: 'STS-KRB-0026',
      realm: ourRealm(), sname: body.sname,
      eText: 'a TGS-REQ must carry the TGT in a PA-TGS-REQ; this request ' +
             'carries none'
    });
  }

  let apReq;
  try {
    apReq = msgs.readApReq(paTgs.value);
  } catch (e) {
    log.debug("Leaving answerTgsReq().");
    return errorReply(60, { realm: ourRealm(), sname: body.sname,
      errorCode: 'STS-KRB-0027',
      eText: 'the PA-TGS-REQ does not contain a readable AP-REQ: ' +
             e.message });
  }

  // 1. The ticket, under the krbtgt key. A ticket for anything else presented
  // here is a different error, and worth distinguishing: it means the client
  // asked the wrong server. Looked up in the TICKET'S OWN REALM, not in ours. A
  // cross-realm ticket-granting ticket is named krbtgt/OUR-REALM but was ISSUED
  // BY the other realm, so its `realm` field says EXAMPLE.COM while we are
  // answering as PARTNER.COM — and the key that opens it is the trust key held
  // under that realm's entry. Looking it up in the local realm finds this
  // realm's own krbtgt instead, whose key is a different secret, and the
  // failure is "the ticket does not decrypt": a message about the ticket, for a
  // problem about which of two identically-named principals was consulted.
  const ticketService = principals.find(apReq.ticket.sname.name,
                                        apReq.ticket.realm);
  // A CROSS-REALM TGT THROUGH A TRUST THAT IS DISABLED, OR THAT HOLDS NO
  // INCOMING KEY (#430): the record says which, so the refusal can.
  const trustWhy = ticketService ? '' :
    principals.trustUnavailableReason(apReq.ticket.sname.name,
                                      apReq.ticket.realm);
  if (trustWhy) {
    log.info('krb5: a ticket-granting ticket from ' + apReq.ticket.realm +
             ' was refused: ' + trustWhy + '.');
    log.debug("Leaving answerTgsReq(). Through a trust it cannot use.");
    return errorReply(7, { realm: ourRealm(), sname: apReq.ticket.sname,
      errorCode: 'STS-KRB-0229',
      eText: 'the ticket presented is for ' +
             apReq.ticket.sname.name.join('/') + '@' + apReq.ticket.realm +
             ', and ' + trustWhy });
  }
  if (!ticketService) {
    log.debug("Leaving answerTgsReq().");
    return errorReply(7, { realm: ourRealm(), sname: apReq.ticket.sname,
      errorCode: 'STS-KRB-0028',
      eText: 'the ticket presented is for ' +
             apReq.ticket.sname.name.join('/') +
             ', which this KDC does not know' });
  }
  const ticketProfile = stsCrypto.krb5Etype(apReq.ticket.encPart.etype);
  let ticketPart;
  // The current key, or a PREVIOUS version still kept — see ticketKeyFor().
  let badKeyVersion = '';
  // The key that opened the ticket, kept for one more use: an RFC 8129
  // indicator in a TGT is carried on only if its svc-verifier verifies under
  // it (#173, below).
  let ticketOpeningKey = null;
  let ticketOpening = null;
  try {
    const opening = await ticketKeyFor(ticketService, apReq.ticket.encPart);
    ticketOpening = opening;
    if (opening.key) {
      ticketOpeningKey = opening.key;
      ticketPart = msgs.readEncTicketPart(await stsCrypto.krb5Decrypt(
        ticketProfile.id, opening.key,
        stsCrypto.KRB5_KEY_USAGE.KDC_REP_TICKET,
        apReq.ticket.encPart.cipher));
    } else {
      badKeyVersion = opening.eText;
    }
  } catch (e) {
    log.info('krb5: the presented ticket will not decrypt: ' + e.message);
    log.debug("Leaving answerTgsReq().");
    return errorReply(31, { realm: ourRealm(), sname: body.sname,
      errorCode: 'STS-KRB-0029',
      eText: 'the ticket does not decrypt with this KDC\'s key for ' +
             apReq.ticket.sname.name.join('/') });
  }
  if (badKeyVersion) {
    log.info('krb5: refusing a TGS-REQ: ' + badKeyVersion + '. ' +
        'KRB_AP_ERR_BADKEYVER.');
    log.debug("Leaving answerTgsReq().");
    return errorReply(44, { realm: ourRealm(), sname: body.sname,
      errorCode: 'STS-KRB-0115',
      eText: badKeyVersion });
  }
  // Only a ticket that opened is asked whose it is (#3440).
  const ticketRefusal = await partnerRefusal(ticketService,
                                             apReq.ticket.encPart,
                                             ticketOpening);
  if (ticketRefusal) {
    log.debug("Leaving answerTgsReq(). The key is not the partner's.");
    // error-code: none — partnerHolds()'s own, STS-KRB-0286 or 0272
    return errorReply(ticketRefusal.kdc, { realm: ourRealm(),
      sname: body.sname, errorCode: ticketRefusal.code,
      eText: ticketRefusal.message });
  }

  // 2. The Authenticator, under the ticket's SESSION key at key usage 7.
  const sessionKey = ticketPart.key.key;
  const authProfile = stsCrypto.krb5Etype(apReq.authenticator.etype);
  let authenticator;
  try {
    authenticator = msgs.readAuthenticator(await stsCrypto.krb5Decrypt(
      authProfile.id, sessionKey, stsCrypto.KRB5_KEY_USAGE.TGS_REQ_AUTH,
      apReq.authenticator.cipher));
  } catch (e) {
    log.info('krb5: the TGS-REQ Authenticator will not decrypt: ' + e.message);
    log.debug("Leaving answerTgsReq().");
    return errorReply(31, { realm: ourRealm(), sname: body.sname,
      errorCode: 'STS-KRB-0030',
      eText: 'the Authenticator does not decrypt with the ticket\'s session ' +
             'key at key usage 7' });
  }

  // NO KEY OF AN ENCTYPE THE MODE WITHHOLDS (#182): the TGT's session key —
  // RC4 only if it was issued before the realm became product — and the
  // Authenticator's subkey, which is the CLIENT's choice and which the
  // reply's enc-part would be sealed under (key usage 9).
  const withheldKey = !principals.etypePermitted(ticketPart.key.etype) ?
    ticketPart.key.etype :
    (authenticator.subkey &&
     !principals.etypePermitted(authenticator.subkey.etype) ?
      authenticator.subkey.etype : null);
  if (withheldKey !== null) {
    log.info('krb5: refusing a TGS-REQ whose session key or subkey is ' +
             stsCrypto.krb5EtypeName(withheldKey) +
             ', which product mode does not use.');
    log.debug("Leaving answerTgsReq().");
    return errorReply(14, { realm: ourRealm(), sname: body.sname,
      errorCode: 'STS-KRB-0157',
      eText: 'the ' + (withheldKey === ticketPart.key.etype ?
                       'ticket\'s session key' : 'Authenticator\'s subkey') +
             ' is ' + stsCrypto.krb5EtypeName(withheldKey) +
             ', which this KDC does not use in product mode (RFC 8429 ' +
             'deprecates it)' });
  }

  // The Authenticator's cname must match the ticket's, or one client's TGT
  // would authenticate a request naming another.
  if (authenticator.cname.name.join('/') !== ticketPart.cname.name.join('/') ||
      authenticator.crealm !== ticketPart.crealm) {
    log.warn('krb5: the Authenticator names ' +
             authenticator.cname.name.join('/') +
             ' but the ticket names ' + ticketPart.cname.name.join('/'));
    log.debug("Leaving answerTgsReq().");
    return errorReply(36, { realm: ourRealm(), sname: body.sname,
      errorCode: 'STS-KRB-0031',
      eText: 'the Authenticator and the ticket name different clients' });
  }

  // The ticket's own validity window, and the Authenticator's freshness.
  const at = now();
  if (ticketPart.endtime <= at) {
    log.debug("Leaving answerTgsReq().");
    return errorReply(32, { crealm: ticketPart.crealm, cname: ticketPart.cname,
      errorCode: 'STS-KRB-0032',
      realm: ourRealm(), sname: body.sname,
      eText: 'the ticket expired at ' + ticketPart.endtime.toISOString() });
  }
  if (msgs.ticketNotYetValid(ticketPart, at.getTime(),
                             clockSkewSeconds() * 1000)) {
    log.debug("Leaving answerTgsReq().");
    return errorReply(33, { errorCode: 'STS-KRB-0033',
      realm: ourRealm(), sname: body.sname,
      eText: 'the ticket is not yet valid' });
  }

  // ---------------------------------------------------------------------
  // HAS THIS CLIENT SIGNED OUT SINCE THIS TICKET WAS ISSUED?
  //
  // The one thing a KDC can honestly do about a credential it handed out and
  // cannot recall. `/logout` stamps a sign-out instant on the principal
  // (krb5_principals.js's signedOutAt, where the whole argument is); a ticket
  // whose `authtime` is EARLIER than it was minted for an authentication that
  // has since been ended, and KDC_ERR_TGT_REVOKED (20) is the code RFC 4120
  // defines for exactly that.
  //
  // FOUR things about where this check sits are deliberate.
  //
  // It is on `authtime` and NOT on the ticket's issue time, because a RENEWED
  // ticket deliberately PRESERVES authtime (see the renewal block below, which
  // says why: a service reading authtime to decide how recently somebody proved
  // themselves must not be told a renewal was a fresh proof). Checking anything
  // else would let a renewal launder a signed-out ticket into a live one, which
  // is the single most obvious way to get this wrong.
  //
  // It is in handleTgsReq() and NOT in handleAsReq(), because signing out is
  // not disabling an account: the next AS exchange must succeed. It does NOT
  // clear the instant (#111, 2026-09-23 — it did, and that re-admitted every
  // older ticket): it waits for the sign-out's second to pass, and the
  // comparison below is against that whole second, so the ticket it mints is
  // newer than the instant and every ticket from before it stays refused
  // until the stamp's horizon, whatever AS exchanges come between.
  //
  // It is on the TICKET'S client and not on the request's `cname` — a TGS-REQ
  // does not carry one — so a ticket obtained for somebody through S4U2Self is
  // tested against the person it names, which is the account that signed out.
  //
  // And it is BEHIND A SETTING that defaults on (`logout.kerberosSignOut`).
  // Like most refusals in this service it is switchable for the reason RFC
  // 9700 mode is: a client is exercised by both answers, and a refusal that
  // cannot be turned off removes a test case.
  // ---------------------------------------------------------------------
  // A request is answered in its client's home cell (krb5_home.ts); one that
  // was not sent there asks it.
  const away = await principals.refusalAtHome(ticketPart, {
    issued: ticketPart.authtime, signedOut: 'STS-KRB-0034' });
  if (!away && config.value('logout.kerberosSignOut')) {
    const signedOut = principals.signedOutAt(ticketPart.cname.name,
                                             ticketPart.crealm);
    // IN WHOLE SECONDS (#111): `authtime` came off the wire truncated to the
    // second, so it is compared with the stamp rounded UP to one — which
    // refuses every ticket authenticated before the sign-out and none
    // authenticated after it, because the AS exchange waits for that same
    // boundary before it takes authtime.
    const boundary = signedOut ? principals.signOutBoundary(signedOut) : null;
    if (boundary && ticketPart.authtime && ticketPart.authtime < boundary) {
      const until = principals.signOutHorizon(ticketPart.cname.name,
                                              ticketPart.crealm);
      log.info('krb5: refusing a TGS-REQ for ' +
               ticketPart.cname.name.join('/') + '@' +
               ticketPart.crealm + ' — the ticket was authenticated at ' +
               ticketPart.authtime.toISOString() + ' and that principal ' +
                                                   'signed out at ' +
               signedOut.toISOString() + '. KDC_ERR_TGT_REVOKED' +
               ((body.kdcOptions || []).indexOf(msgs.KDC_OPTION.RENEW) !== -1
                 ? ' (a renewal, which keeps authtime)' : '') +
               ', until ' + (until ? until.toISOString() : 'the stamp is ' +
                                                           'cleared') +
               '. A fresh AS-REQ works and its ticket is accepted; this one ' +
               'stays refused. A service ticket already in the cache is ' +
               'untouched at any service but this one, because accepting ' +
               'one never reaches this KDC.');
      log.debug("Leaving answerTgsReq().");
      return errorReply(20, {
        errorCode: 'STS-KRB-0034',
        crealm: ticketPart.crealm, cname: ticketPart.cname, realm: ourRealm(),
        sname: body.sname,
        eText: 'the ticket was authenticated at ' +
               ticketPart.authtime.toISOString() +
               ' and ' + ticketPart.cname.name.join(
                   '/') + '@' + ticketPart.crealm +
               ' signed out at ' + signedOut.toISOString() +
               '; authenticate again to get a ticket newer than that instant ' +
               '(this one stays refused, renewed or not)'
      });
    }
  }
  // AND ITS CLIENT IS STILL A PERSON'S OWN USERNAME (#3419): asked for every
  // ticket and every renewal. See krb5_principals.js's ticketNameRefusal().
  const misnamed = away ? away.refusal
    : principals.ticketNameRefusal(ticketPart);
  if (misnamed) {
    log.debug("Leaving answerTgsReq(). The client's name.");
    return errorReply(misnamed.code, {
      // error-code: none — the refusal's own: STS-KRB-0034, 0103, 0129, 0207, 0228, 0272, 0281, CORE-0121, CELL-0183
      errorCode: misnamed.errorCode,
      crealm: ticketPart.crealm, cname: ticketPart.cname, realm: ourRealm(),
      sname: body.sname, eText: misnamed.eText });
  }
  const authSkew = Math.abs(at.getTime() - authenticator.ctime.getTime()) /
                   1000;
  if (authSkew > clockSkewSeconds()) {
    log.debug("Leaving answerTgsReq().");
    return errorReply(37, { crealm: ticketPart.crealm, cname: ticketPart.cname,
      errorCode: 'STS-KRB-0035',
      realm: ourRealm(), sname: body.sname,
      eText: 'the Authenticator\'s clock is ' + Math.round(authSkew) + ' ' +
          'seconds out' });
  }

  // 3. The checksum, over the body's ORIGINAL bytes. body.raw is kept by the
  // reader for exactly this: a re-encoding could differ and the checksum would
  // then cover something else, which is indistinguishable from tampering.
  if (!authenticator.cksum) {
    log.debug("Leaving answerTgsReq().");
    return errorReply(50, { realm: ourRealm(), sname: body.sname,
      errorCode: 'STS-KRB-0036',
      eText: 'the TGS-REQ Authenticator carries no checksum over the request ' +
             'body' });
  }
  let checksumOk = false;
  try {
    checksumOk = await stsCrypto.krb5VerifyChecksum(authProfile.id, sessionKey,
      stsCrypto.KRB5_KEY_USAGE.TGS_REQ_AUTH_CKSUM,
      body.raw, authenticator.cksum.checksum);
  } catch (e) {
    log.warn('krb5: could not verify the request-body checksum: ' + e.message);
  }
  if (!checksumOk) {
    log.info('krb5: the Authenticator\'s checksum does not cover this ' +
             'request body');
    log.debug("Leaving answerTgsReq().");
    return errorReply(50, { crealm: ticketPart.crealm, cname: ticketPart.cname,
      errorCode: 'STS-KRB-0037',
      realm: ourRealm(), sname: body.sname,
      eText: 'the Authenticator\'s checksum does not match the request body ' +
             '(checksum type ' +
             authenticator.cksum.type + ', key usage 6)' });
  }

  // FAST (RFC 6113, #204). The PA-TGS-REQ has verified against the OUTER
  // body, which is what its Authenticator's checksum covers; from here on the
  // armored request's body and padata are the request, beside the outer
  // PA-TGS-REQ that authenticated it.
  if (fastPa) {
    const opened = await provider.openTgsRequest(fastPa, {
      apReqBytes: paTgs.value,
      ticketKey: { etype: ticketPart.key.etype, key: sessionKey },
      subkey: authenticator.subkey || null,
      realm: apReq.ticket.realm,
      client: ticketPart.cname.name.join('/') + '@' + ticketPart.crealm
    });
    if (!opened.ok) {
      log.debug("Leaving answerTgsReq(). The armor was refused.");
      return errorReply(opened.code, {
        // error-code: none — the code is the refusal's own, STS-KRB-0137..0165, chosen in krb5_fast.ts
        errorCode: opened.errorCode,
        crealm: ticketPart.crealm, cname: ticketPart.cname,
        realm: ourRealm(), sname: body.sname, eText: opened.eText
      });
    }
    const inner = {
      pvno: request.pvno, msgType: request.msgType,
      padata: [paTgs].concat(opened.padata || []), reqBody: opened.reqBody
    };
    Object.defineProperty(inner, REQUEST_BYTES,
                          { value: request[REQUEST_BYTES], enumerable: false });
    request = inner;
    body = inner.reqBody;
    state.fast = opened.fast;
    if (principals.realmsServed().indexOf(body.realm) === -1) {
      log.debug("Leaving answerTgsReq(). The armored request's realm.");
      return errorReply(68, {
        errorCode: 'STS-KRB-0121',
        realm: ourRealm(), sname: body.sname,
        eText: 'this KDC serves ' +
               (principals.realmsServed().join(' and ') || 'no realm here') +
               ', not ' + body.realm
      });
    }
  }

  // THE PRESENTED TICKET MUST BE A TICKET-GRANTING TICKET (#204,
  // 2026-09-26) — unless the request RENEWs that very ticket: a renewal is
  // the one thing RFC 4120 section 3.3.3 has the TGS do with a ticket that is
  // not one, and it names the ticket's own server. (VALIDATE is the other,
  // and applies to a postdated ticket, which this KDC never issues.) This KDC
  // opened whatever ticket the PA-TGS-REQ carried with the key of the service
  // it named and issued from it, so a service that had ever received
  // somebody's ticket — and so held its session key — could buy tickets to
  // ANY other service as that person: unconstrained delegation for every
  // service, unasked. KRB_AP_ERR_NOT_US, as MIT's KDC answers; Samba's
  // fast_tests found it.
  const ticketIsTgt = apReq.ticket.sname.name.length === 2 &&
                      apReq.ticket.sname.name[0] === 'krbtgt';
  const renewsItself = (body.kdcOptions || [])
    .indexOf(msgs.KDC_OPTION.RENEW) !== -1 && !!body.sname &&
    body.sname.name.join('/') === apReq.ticket.sname.name.join('/') &&
    body.realm === apReq.ticket.realm;
  if (!ticketIsTgt && !renewsItself) {
    log.info('krb5: a TGS-REQ presented a ticket for ' +
             apReq.ticket.sname.name.join('/') + ', which is not a ' +
             'ticket-granting ticket, and does not renew it. ' +
             'KRB_AP_ERR_NOT_US.');
    log.debug("Leaving answerTgsReq(). Not a TGT.");
    return errorReply(35, {
      errorCode: 'STS-KRB-0166',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ourRealm(), sname: body.sname,
      eText: 'the ticket in the PA-TGS-REQ is for ' +
             apReq.ticket.sname.name.join('/') + ', not a ticket-granting ' +
             'service; only a TGT buys other tickets (a service ticket may ' +
             'only be renewed, naming its own server)'
    });
  }
  // RFC 6113 section 5.4.1.1 and 5.4.2 on two authorization-data elements a
  // TGS-REQ may carry, in its Authenticator or in its ticket (#204):
  // AD-fx-fast-armor (71) marks a ticket or Authenticator made to be FAST
  // armor and nothing else — "the TGS MUST reject" it — and AD-fx-fast-used
  // (72) says the request must have come through FAST, so without FAST "it
  // MUST return KRB_APP_ERR_MODIFIED".
  const carried = authorizationTypes(authenticator.authorizationData)
    .concat(authorizationTypes(ticketPart.authorizationData));
  if (carried.indexOf(AD_FX_FAST_ARMOR) !== -1) {
    log.debug("Leaving answerTgsReq(). AD-fx-fast-armor.");
    return errorReply(60, {
      errorCode: 'STS-KRB-0167',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ourRealm(), sname: body.sname,
      eText: 'the ticket or Authenticator carries AD-fx-fast-armor (71): ' +
             'it was made to be FAST armor and cannot buy a ticket'
    });
  }
  if (!state.fast && carried.indexOf(AD_FX_FAST_USED) !== -1) {
    log.debug("Leaving answerTgsReq(). AD-fx-fast-used without FAST.");
    return errorReply(41, {
      errorCode: 'STS-KRB-0168',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ourRealm(), sname: body.sname,
      eText: 'the ticket or Authenticator carries AD-fx-fast-used (72) and ' +
             'this request is not armored with FAST'
    });
  }
  // AN ANONYMOUS TICKET ARMORS AND BUYS NOTHING (#179, RFC 8062): this KDC
  // issues one only to be FAST armor (answerAnonymousAsReq()), and RFC 8062
  // section 4.2 leaves what a TGS does with one to policy. This policy is
  // no.
  if ((ticketPart.flags || []).indexOf(msgs.TICKET_FLAG.ANONYMOUS) !== -1) {
    log.debug("Leaving answerTgsReq(). An anonymous ticket.");
    return errorReply(12, {
      errorCode: 'STS-KRB-0198',
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: ourRealm(), sname: body.sname,
      eText: 'an anonymous ticket is FAST armor on this KDC and buys no ' +
             'other ticket'
    });
  }

  // Which realm this request is being answered AS. It comes from the request
  // body, not from a constant, because this trust realm may serve two Kerberos
  // realms: a TGS-REQ whose realm is PARTNER.COM is one the trusted realm's KDC
  // is being asked to answer, and every principal lookup and every field of the
  // reply below has to follow that. A name this realm does not serve was
  // refused at the top of this function.
  const answeringRealm = body.realm;

  // Now the request itself. `let`, not `const`: findOrCreateService() below may
  // fill it in for a host this mock is willing to be, which is the whole of the
  // on-demand registration.
  let service = principals.find((body.sname || {}).name || [], answeringRealm);
  // AN S4U REQUEST FOR A SERVICE THIS REALM DOES NOT HOLD (#430 Phase 2) is
  // not an ordinary referral: S4U2Self in the user's realm or on the walk
  // back, and S4U2Proxy to a target across a trust, are referrals that carry
  // the USER, and resolveS4u() builds them. Asked here, before the plain
  // referral below would refer the requester instead.
  const s4uAsked = (request.padata || []).some(function (pa) {
    return pa.type === msgs.PA_TYPE.FOR_USER ||
           pa.type === msgs.PA_TYPE.S4U_X509_USER;
  }) || (body.kdcOptions || []).indexOf(
    msgs.KDC_OPTION.CNAME_IN_ADDL_TKT) !== -1;
  if (!service && s4uAsked && answeringRealm === principals.REALM) {
    const ownKrbtgt = principals.find(['krbtgt', answeringRealm],
                                      answeringRealm);
    const ownEtype = ownKrbtgt ? principals.supportedEtypes(ownKrbtgt)[0]
                               : null;
    if (ownKrbtgt && ownEtype !== undefined && ownEtype !== null) {
      const early = await resolveS4u({
        request: request, body: body, ticketPart: ticketPart, service: null,
        answeringRealm: answeringRealm, sessionKey: sessionKey,
        apReq: apReq, authenticator: authenticator,
        kdcKey: { etype: ownEtype,
                  key: await principals.longTermKey(ownKrbtgt, ownEtype) }
      });
      const answered = await s4uReferralReply(early, {
        request: request, body: body, ticketPart: ticketPart,
        answeringRealm: answeringRealm, at: at, sessionKey: sessionKey,
        apReq: apReq, authenticator: authenticator, fast: state.fast
      });
      if (answered) {
        log.debug("Leaving answerTgsReq(). An S4U referral or refusal.");
        return answered;
      }
    }
  }
  if (!service) {
    // Before refusing: is this a service in a realm we have a TRUST with? If so
    // the answer is not an error at all but a REFERRAL — a ticket-granting
    // ticket for the other realm, which the client presents to that realm's
    // KDC. See issueReferral().
    const targetRealm = principals.realmForService(
        (body.sname || {}).name || []);
    if (targetRealm && targetRealm !== answeringRealm) {
      const trust = principals.find(['krbtgt', targetRealm], answeringRealm);
      if (trust) {
        log.debug("Leaving answerTgsReq().");
        return issueReferral({
          request: request, body: body, ticketPart: ticketPart, trust: trust,
          targetRealm: targetRealm, answeringRealm: answeringRealm, at: at,
          sessionKey: sessionKey, apReq: apReq, authenticator: authenticator,
          fast: state.fast
        });
      }
      log.info('krb5: ' + ((body.sname || {}).name || []).join('/') + ' ' +
          'looks like it belongs to ' +
        targetRealm + ', but there is no trust with that realm from ' +
          answeringRealm);
    }
    // AFTER the referral, and only for a host this mock is willing to be a
    // service for: an SPN in one of KRB5_SERVICE_DOMAINS is registered on first
    // sight. The order matters — a name in the trusted realm's domain has
    // already been answered with a referral above, and creating it locally
    // instead would answer a cross-realm question with a local ticket that the
    // other realm's service could not open. See findOrCreateService() for why
    // creating a service is safe HERE and is not in general.
    const created = principals.findOrCreateService((body.sname ||
                                                    {}).name || [],
        answeringRealm);
    if (!created) {
      log.debug("Leaving answerTgsReq().");
      return errorReply(7, { crealm: ticketPart.crealm, cname: ticketPart.cname,
        errorCode: 'STS-KRB-0038',
        realm: answeringRealm, sname: body.sname,
        eText: 'no such service principal: ' +
               ((body.sname || {}).name || []).join('/') +
               '. On Active Directory this is an SPN that is not registered, ' +
               'or registered on a different account' +
               (targetRealm ? ', or a trust with ' + targetRealm + ' that ' +
                   'does not exist' : '') +
               '. In development mode this service registers a service on ' +
               'first sight when its host ' +
               'matches ' +
               (principals.SERVICE_DOMAINS.join(', ') ||
                '(nothing configured)') +
               ', and this one does not — GET ' +
               '/admin-api/kerberos/principals lists what it knows.' });
    }
    service = created;
  }
  // ---------------------------------------------------------------------------
  // THE ROLE GATE, asked once the service principal is known and before
  // anything is signed.
  //
  // **THIS IS THE ONLY ISSUANCE SITE HERE THAT ALREADY POLICED SOMETHING**,
  // and the two policings are about different questions, which is worth being
  // exact about because they sit forty lines apart. The S4U checks above ask
  // whether this REQUESTER may act on somebody else's behalf — [MS-SFU], two
  // attributes, and a refusal that names them. This one asks whether the
  // PRINCIPAL the ticket is for holds a role the service requires, which is
  // the same question `/oauth2/token` and `/saml2/sso` are asked and has
  // nothing to do with delegation. Under S4U the two names differ — the
  // presenter is the service, the ticket is for somebody else — and which
  // one is asked is `krb5.s4uRoleSubject` (#747 item 2): by default the
  // person, after resolveS4u(); the presenter here when it says `service`. See
  // s4uRoleSubjectOf() for why the specifications leave it to a setting.
  //
  // A requirement belongs to the SERVICE somebody is reaching, and the TGS is
  // where a client normally asks for one. The AS asks the same question for
  // the one AS-REQ that names a service rather than `krbtgt` (`kinit -S`,
  // #747): answerAsReq(), beside its risk decision. A TGT is this KDC's own
  // ticket-granting service and no application anybody puts a requirement
  // on, so neither exchange asks about one.
  //
  // THE SERVICE IS NAMED `SPN@<answering realm>` (#747, 2026-10-20), the
  // name every door gives its entry (`create-service`, the sighting at the
  // end of this function, the delegation seeds). It was the bare SPN, and
  // the PEP's reads of `appRequiredRole` have no realm fallback, so a role
  // required on the entry those doors made was never enforced here. The gate
  // resolves the name to the entry that exists — the bare SPN's first, as
  // before, then this one (`issuance_gate.js`'s kerberosEntryOf()) — so an
  // entry an operator named by the bare SPN decides exactly as it did.
  //
  // KDC_ERR_POLICY (12) is the error the specification has for exactly this —
  // "KDC policy rejects request" — and it is the right word rather than a
  // near-enough one: the request is well formed, the ticket verifies, and the
  // answer is a policy decision. `e-text` carries the PEP's sentence, which
  // `kinit`, `kvno` and MIT's libraries all print.
  // ---------------------------------------------------------------------------
  //
  // A PRINCIPAL THAT ARRIVED THROUGH A TRUST (#430; rcbj, 2026-10-19) — a
  // ticket of another realm, presented to this realm's own KDC — is asked
  // about by its whole name, `name@REALM`, and as `crossRealm`: it holds no
  // built-in role (EVERYBODY and ALL_AUTHENTICATED_USERS mean "authenticated
  // in THIS realm"), only a role granted to that name or to one of the SIDs
  // its PAC carries once SID-filtered (`common/roles.js`). Until then it was
  // asked about by its bare name, so a local account of the same name lent
  // it its roles. The development partner this KDC also answers as
  // (PARTNER.COM) is not a trust of this realm's and is asked as before.
  // ---------------------------------------------------------------------------
  const serviceName = (service.name || []).join('/');
  // THE CROSS-REALM PATH (#430): a ticket issued from a TGT another realm
  // issued, or a krbtgt of another realm asked for by name (a referral the
  // client named itself), is checked against this realm's trust records
  // and carries the path in `transited`. See crossRealmPath(). Before the
  // role is asked about, which goes by what the ticket says.
  const snameParts = (body.sname || {}).name || [];
  const askedOnward = snameParts.length === 2 && snameParts[0] === 'krbtgt' &&
                      snameParts[1] !== answeringRealm;
  // For S4U2Self resolveS4u() asks it again, before anything else, knowing
  // whether the request is for the person the ticket's PAC names.
  const selfAsked = (request.padata || []).some(function (pa) {
    return pa.type === msgs.PA_TYPE.FOR_USER ||
           pa.type === msgs.PA_TYPE.S4U_X509_USER;
  });
  const arrived = crossRealmPath(ticketPart, apReq, answeringRealm,
                                 askedOnward, selfAsked, body.sname);
  if (arrived.problem) {
    log.info('krb5: refused a ticket for ' +
             ticketPart.cname.name.join('/') + '@' + ticketPart.crealm +
             ' to ' + serviceName + ': ' + arrived.problem.message);
    log.debug("Leaving answerTgsReq(). The path is refused.");
    // error-code: none — the code is the path check's own, STS-KRB-0226..0228, 0284, 0285
    return errorReply(arrived.problem.kdc || 28, { crealm: ticketPart.crealm,
      errorCode: arrived.problem.code,
      cname: ticketPart.cname, realm: answeringRealm, sname: body.sname,
      eText: arrived.problem.message });
  }

  const presenterName = ((ticketPart.cname || {}).name || []).join('/');
  // A TGT asked for — the next hop of a transitive path, a forwarded TGT —
  // is this KDC's own ticket-granting service and no application anybody
  // puts a requirement on (the AS exchange's reason, above): a principal
  // passing THROUGH this realm is asked nothing about roles here.
  const presenterAcross = answeringRealm === principals.REALM &&
    String(ticketPart.crealm || '') !== answeringRealm &&
    !!principals.trustRegister();
  const roleQuestionWaived = presenterAcross && isTgtRequest(body.sname);
  // UNDER S4U, UNLESS `krb5.s4uRoleSubject` = `service` (#747 item 2; the
  // default is `user`), the question is not asked here about the requesting
  // service but after resolveS4u(), about the person the ticket is for:
  // s4uRoleSubjectOf(), above it.
  const roleAskedOfUser = s4uAsked && !roleQuestionWaived &&
    String(config.value('krb5.s4uRoleSubject') || 'user') !== 'service';
  let presenterSids = [];
  if (presenterAcross && !roleQuestionWaived && !roleAskedOfUser) {
    const presented = carriedPacs(ticketPart);
    const taken = presented.length
      ? filterArriving(presented[0].bytes, String(apReq.ticket.realm || ''),
                       answeringRealm, presenterName + '@' + ticketPart.crealm,
                       ticketPart)
      : null;
    presenterSids = taken && !taken.refused ? (taken.sids || []) : [];
  }
  const kerberosRoleAnswer = roleQuestionWaived || roleAskedOfUser
    ? { allowed: true, why: '' }
    : gate.check({
      application: serviceName + '@' + answeringRealm,
      presentsClientId: false,
      kind: gate.ISSUANCE.KERBEROS_TICKET,
      subject: presenterAcross
        ? { kind: 'user', name: presenterName + '@' + ticketPart.crealm,
            authenticated: true, crossRealm: true, sids: presenterSids }
        : { kind: 'user', name: presenterName, authenticated: true },
      claims: null
    });
  if (!kerberosRoleAnswer.allowed) {
    log.info('krb5: the issuance policy refused a service ticket for ' +
             ((ticketPart.cname || {}).name || []).join('/') + ' to ' +
             serviceName + '. ' + kerberosRoleAnswer.why);
    log.debug("Leaving answerTgsReq().");
    return errorReply(12, { crealm: ticketPart.crealm,
      errorCode: 'STS-KRB-0039',
      cname: ticketPart.cname, realm: answeringRealm, sname: body.sname,
      eText: kerberosRoleAnswer.why });
  }
  // A REQUIRED DYNAMIC ROLE (#1072), for a service ticket this realm's
  // person asks for: the application is the service's.
  const tgsRoleRefusal = !presenterAcross && !isTgtRequest(body.sname)
    ? require('../authn/role_selection').noBrowserRefusal({
      username: presenterName,
      application: serviceName + '@' + answeringRealm,
      protocol: 'Kerberos' })
    : null;
  if (tgsRoleRefusal) {
    log.debug("Leaving answerTgsReq(). A required dynamic role.");
    return errorReply(12, { crealm: ticketPart.crealm,
      errorCode: 'STS-XACML-0332',
      cname: ticketPart.cname, realm: answeringRealm, sname: body.sname,
      eText: tgsRoleRefusal.why });
  }

  // The krbtgt of the ANSWERING realm, looked up by name rather than reused
  // from the presented ticket's sname: three of the PAC's four signatures are
  // made with the KRBTGT key specifically, and while the ticket presented here
  // is normally this realm's own TGT, after a cross-realm referral it is the
  // inter-realm krbtgt, whose key is the trust's and not this realm's.
  const krbtgt = principals.find(['krbtgt', answeringRealm], answeringRealm);
  if (!krbtgt) {
    log.error(errorCodes.tag('STS-KRB-0022') + 'krb5: there is no krbtgt ' +
                                               'principal for ' +
      answeringRealm + ', so no ticket can be signed');
    log.debug("Leaving answerTgsReq().");
    return errorReply(7, { crealm: ticketPart.crealm, cname: ticketPart.cname,
      errorCode: 'STS-KRB-0022',
      realm: answeringRealm, sname: body.sname,
      eText: 'this KDC has no krbtgt principal for ' + answeringRealm });
  }
  const etype = principals.chooseEtype(service, body.etypes);
  const withheld = etype === null ?
    principals.onlyWithheldEtypes(body.etypes) : [];
  if (withheld.length) {
    // STS-KRB-0156's case in the TGS exchange (#182): see answerAsReq().
    log.debug("Leaving answerTgsReq().");
    return errorReply(14, { crealm: ticketPart.crealm, cname: ticketPart.cname,
      errorCode: 'STS-KRB-0156',
      realm: answeringRealm, sname: body.sname,
      eText: 'the request offers only ' +
             withheld.map(stsCrypto.krb5EtypeName).join(', ') +
             ', which this KDC does not use in product mode (RFC 8429 ' +
             'deprecates it); ' + service.name.join('/') + ' supports ' +
             principals.supportedEtypes(service)
                       .map(stsCrypto.krb5EtypeName)
                       .join(', ') });
  }
  if (etype === null) {
    log.debug("Leaving answerTgsReq().");
    return errorReply(14, { crealm: ticketPart.crealm, cname: ticketPart.cname,
      errorCode: 'STS-KRB-0040',
      realm: answeringRealm, sname: body.sname,
      eText: 'no common encryption type for ' + service.name.join('/') + ': ' +
          'it supports ' +
             principals.supportedEtypes(service)
                       .map(stsCrypto.krb5EtypeName)
                       .join(', ') });
  }
  const profile = stsCrypto.krb5Etype(etype);
  // The SESSION key is `etype`, the first the request listed that the service
  // supports; the TICKET is sealed with the service's strongest key and the
  // PAC's KDC signature made with the krbtgt's (answerAsReq() argues it).
  const krbtgtEtype = principals.supportedEtypes(krbtgt)[0] || etype;

  // ---------------------------------------------------------------------------
  // USER-TO-USER (RFC 4120 section 3.3.3, #204 — 2026-09-26). With
  // ENC-TKT-IN-SKEY the new ticket is sealed with the SESSION KEY of the TGT
  // in additional-tickets rather than a long-term key, for a service that
  // holds only a TGT; the requested server must be that TGT's client, and the
  // ticket carries no kvno, being under no long-lasting key. This KDC ignored
  // the option and sealed the ticket with the named principal's long-term key
  // — an answer to a question nobody asked, which a user-to-user server could
  // not open. Samba's kdc_tgs_tests found it.
  // ---------------------------------------------------------------------------
  const u2u = await userToUserKey(body, answeringRealm);
  if (u2u && u2u.refusal) {
    log.debug("Leaving answerTgsReq(). User-to-user refused.");
    return errorReply(u2u.refusal.code, {
      // error-code: none — the code is the refusal's own, STS-KRB-0169, chosen in userToUserKey()
      errorCode: u2u.refusal.errorCode,
      crealm: ticketPart.crealm, cname: ticketPart.cname,
      realm: answeringRealm, sname: body.sname, eText: u2u.refusal.eText
    });
  }
  const ticketEtype = u2u ? u2u.key.etype
                          : (principals.supportedEtypes(service)[0] || etype);
  const issuedProfile = stsCrypto.krb5Etype(ticketEtype);

  // ---------------------------------------------------------------------------
  // FORWARDED — UNCONSTRAINED delegation, and the one the KDC cannot police
  // afterwards.
  //
  // The client is asking for another ticket-granting ticket, flagged
  // `forwarded`, to hand to a service inside a KRB-CRED. Once it has it, that
  // service can obtain tickets to ANYTHING as this client until the ticket
  // expires, and the KDC is never asked about it again — there is no list of
  // permitted targets, because there is no constraint. So the only place a
  // limit can be applied is HERE, at issue time, and it rests on two things:
  //
  //   * the presented ticket must itself be FORWARDABLE — which the AS exchange
  //     refuses to an account flagged NOT_DELEGATED, so a sensitive account can
  //     never reach this point;
  //   * the account is re-checked anyway, because a forwardable ticket issued
  //     before the flag was set would otherwise still work.
  // ---------------------------------------------------------------------------
  const wantsForwarded = (body.kdcOptions || []).indexOf(
      msgs.KDC_OPTION.FORWARDED) !== -1;
  if (wantsForwarded) {
    // The same intent shape the S4U half builds, for the same register. It is
    // built inline here rather than through refuseS4u() because this is not an
    // S4U request and never passed through resolveS4u() — and because the
    // parties are different in a way worth seeing on the page: under S4U the
    // service names the user, and here the USER is handing its own credentials
    // over, so the initial identity is the one presenting the ticket and the
    // intermediary is whoever it is about to give it to. This KDC is never told
    // who that is, which is the definition of unconstrained delegation and is
    // what the empty intermediary on the row means.
    const forwardedIntent = {
      protocol: 'Kerberos v5',
      type: 'krb5-forwarded',
      initial: {
        presented: ticketPart.cname.name.join('/') + '@' + ticketPart.crealm,
        what: 'the client handing its own ticket-granting ticket over'
      },
      intermediary: {
        presented: '',
        what: 'UNKNOWN, and unknowable here. The client will put this ticket ' +
              'in a KRB-CRED and give it to whichever service it chooses; ' +
              'this KDC is never told which, and is never consulted again'
      },
      target: {
        application: serviceApplicationOf(body.sname.name, answeringRealm),
        what: 'the ticket asked for — and with a forwarded TGT the holder ' +
              'can go on to ask for any other'
      },
      consumed: [{ kind: 'Kerberos TGT',
                   note:
                     'the client\'s own, which must itself be FORWARDABLE' }]
    };
    if ((ticketPart.flags || []).indexOf(msgs.TICKET_FLAG.FORWARDABLE) === -1) {
      log.info('krb5: REFUSING to forward — the presented ticket is not ' +
               'forwardable');
      const eText = 'the FORWARDED option needs a FORWARDABLE ticket to ' +
             'forward, and this one is not. An account flagged NOT_DELEGATED ' +
             '("sensitive and cannot be delegated") is never issued one, ' +
             'which is how that flag protects it from every service at once.';
      delegation.record(Object.assign({}, forwardedIntent,
        { outcome: 'refused', reason: eText }));
      log.debug("Leaving answerTgsReq().");
      return errorReply(13,
                        { crealm: ticketPart.crealm, cname: ticketPart.cname,
        errorCode: 'STS-KRB-0041',
        realm: answeringRealm, sname: body.sname, eText: eText });
    }
    const forwardingClient = principals.find(ticketPart.cname.name,
                                             ticketPart.crealm);
    // #186: protected is the client's ENTRY's word — stsNotDelegated or a
    // protected group.
    if (krb5Delegation().isProtected(ticketPart.cname.name,
                                     ticketPart.crealm)) {
      log.info('krb5: REFUSING to forward — ' +
          ticketPart.cname.name.join('/') + ' ' +
          'is sensitive');
      const eText = ticketPart.cname.name.join('/') + ' is protected from ' +
             'delegation (stsNotDelegated or a protected group, Active ' +
             'Directory\'s NOT_DELEGATED and Protected Users), so its ' +
             'credentials may not be forwarded. ' +
             'Re-checked here as well as at the AS exchange, because a ' +
             'forwardable ticket issued before the flag was set would ' +
             'otherwise still work.';
      delegation.record(Object.assign({}, forwardedIntent,
        { outcome: 'refused', reason: eText }));
      log.debug("Leaving answerTgsReq().");
      return errorReply(13,
                        { crealm: ticketPart.crealm, cname: ticketPart.cname,
        errorCode: 'STS-KRB-0042',
        realm: answeringRealm, sname: body.sname, eText: eText });
    }
    // A TGT FORWARDED ACROSS A TRUST (#430 Phases 2 and 3): the issuance
    // policy decides, on the trust's attributes ([MS-KILE] 3.3.5.7.5) and
    // what the service says (krb5ForeignTgtDelegation).
    if (String(apReq.ticket.realm || '') !== answeringRealm &&
        answeringRealm === principals.REALM) {
      const across = krb5Delegation().decide({
        mechanism: 'forwarded', requester: body.sname.name,
        subject: ticketPart.cname.name, subjectRealm: ticketPart.crealm,
        target: body.sname.name, realm: answeringRealm,
        trustPartner: String(apReq.ticket.realm)
      });
      if (!across.allowed) {
        const eText = 'a TGT is not forwarded across the trust with ' +
          apReq.ticket.realm + ': ' + across.why;
        delegation.record(Object.assign({}, forwardedIntent,
          { outcome: 'refused', reason: eText }));
        log.debug("Leaving answerTgsReq(). Not across this trust.");
        // error-code: none — the policy refusal's own code, STS-KRB-0230..0233
        return errorReply(13, { crealm: ticketPart.crealm,
          errorCode: TRUST_REFUSAL_CODES[across.refusal] || 'STS-KRB-0233',
          cname: ticketPart.cname, realm: answeringRealm,
          sname: body.sname, eText: eText });
      }
    }
    log.info('krb5: forwarding ' + ticketPart.cname.name.join('/') + '@' +
      ticketPart.crealm +
      '\'s credentials — the ticket issued is flagged `forwarded` and ' +
      'whoever receives it can act as that client anywhere, with no further ' +
      'reference to this KDC');
    // Recorded HERE rather than beside the S4U act at the bottom, because this
    // is where the decision was made and the two are different decisions. The
    // ticket itself is still recorded once, by stats.recordTicket() below.
    delegation.record(Object.assign({}, forwardedIntent, {
      outcome: 'issued',
      authorizedBy: 'nothing constrains it — that is what UNCONSTRAINED ' +
                    'means. The two checks that got this far are on the ' +
                    'ACCOUNT (a forwardable ticket, and not NOT_DELEGATED), ' +
                    'never on where the credentials may go',
      note: 'Whoever receives this ticket can obtain tickets to ANYTHING as ' +
            (forwardingClient ? ticketPart.cname.name.join('/') :
             'this client') +
            ' until it expires, and this KDC will not be asked about it ' +
            'again. The target service\'s ok-as-delegate flag is ADVICE to ' +
            'the client and was enforced nowhere.',
      produced: [{ kind: 'Kerberos TGT',
                   note:
                     'flagged `forwarded`, to be handed over in a KRB-CRED' }]
    }));
  }

  // ---------------------------------------------------------------------------
  // A RENEWAL. The RENEW option means "give me the same ticket again, later"
  // rather than "issue me a new one", and three rules make it that rather than
  // a fresh authentication:
  //
  //   * the presented ticket must be flagged RENEWABLE and carry a renew-till;
  //   * the new endtime is capped at renew-till, which does NOT move — that cap
  //     is the whole point of a renewable ticket, since otherwise it would be
  //     immortal. An rtime on the renewal is ignored (#897): recomputing
  //     renew-till here would let the client name a later one;
  //   * **authtime is preserved.** A renewed ticket must not look freshly
  //     authenticated: a service reading authtime to decide how recently the
  //     user proved themselves would otherwise be told a lie that grows more
  //     wrong with every renewal.
  // ---------------------------------------------------------------------------
  const wantsRenew = (body.kdcOptions || []).indexOf(
      msgs.KDC_OPTION.RENEW) !== -1;
  if (wantsRenew) {
    if ((ticketPart.flags || []).indexOf(msgs.TICKET_FLAG.RENEWABLE) === -1) {
      log.debug("Leaving answerTgsReq().");
      return errorReply(13,
                        { crealm: ticketPart.crealm, cname: ticketPart.cname,
        errorCode: 'STS-KRB-0043',
        realm: answeringRealm, sname: body.sname,
        eText: 'the RENEW option was set but this ticket is not renewable. ' +
               'Renewability is asked for when the ticket is FIRST obtained ' +
               '(the RENEWABLE option on the AS-REQ) and cannot be added ' +
               'afterwards.' });
    }
    if (!ticketPart.renewTill) {
      log.debug("Leaving answerTgsReq().");
      return errorReply(13,
                        { crealm: ticketPart.crealm, cname: ticketPart.cname,
        errorCode: 'STS-KRB-0044',
        realm: answeringRealm, sname: body.sname,
        eText: 'the ticket is flagged renewable but carries no renew-till, ' +
               'so there is no limit to renew it up to' });
    }
    if (ticketPart.renewTill <= at) {
      log.debug("Leaving answerTgsReq().");
      return errorReply(32,
                        { crealm: ticketPart.crealm, cname: ticketPart.cname,
        errorCode: 'STS-KRB-0045',
        realm: answeringRealm, sname: body.sname,
        eText: 'renew-till passed at ' + ticketPart.renewTill.toISOString() +
               '. ' +
               'A renewable ticket can be renewed repeatedly but only up to ' +
               'that instant, which does not move — otherwise it would never ' +
               'expire.' });
    }
    if (body.sname.name.join('/') !== apReq.ticket.sname.name.join('/')) {
      log.debug("Leaving answerTgsReq().");
      return errorReply(13,
                        { crealm: ticketPart.crealm, cname: ticketPart.cname,
        errorCode: 'STS-KRB-0046',
        realm: answeringRealm, sname: body.sname,
        eText: 'a renewal must name the SAME service as the ticket being ' +
               'renewed (' +
               apReq.ticket.sname.name.join('/') + '), not ' +
               body.sname.name.join('/') });
    }
    log.info('krb5: renewing ' + ticketPart.cname.name.join('/') + '@' +
      ticketPart.crealm +
      "'s ticket for " + body.sname.name.join('/') + ' — authtime stays at ' +
      ticketPart.authtime.toISOString() + ', capped at renew-till ' +
      ticketPart.renewTill.toISOString());
    // A renewal is the person still active (ASVS 5.0.0 14.2.7): the account
    // review counts it as it counts a refresh grant. Never throws.
    if (ticketPart.cname.name.length === 1 &&
        ticketPart.crealm === answeringRealm) {
      stats.noteActivityForReview(ticketPart.cname.name[0], '');
    }
  }

  // WHO is this ticket for? Ordinarily whoever presented the TGT — but S4U
  // changes it, and the KDC's decision about whether to allow that is the whole
  // of delegation.
  const s4u = await resolveS4u({
    request: request, body: body, ticketPart: ticketPart, service: service,
    answeringRealm: answeringRealm, sessionKey: sessionKey, apReq: apReq,
    // #2704: its subkey, when it carries one, is PA-S4U-X509-USER's key.
    authenticator: authenticator,
    // #186: the krbtgt key an evidence ticket's PAC signatures verify with.
    kdcKey: { etype: krbtgtEtype,
              key: await principals.longTermKey(krbtgt, krbtgtEtype) }
  });
  // THE ONE PLACE AN S4U REFUSAL IS RECORDED. resolveS4u() can say no twelve
  // ways and every one of them comes back through here carrying its intent, so
  // the delegation register has one recording site rather than twelve — the
  // same arrangement recordAuthentication() has for the sixteen families, and
  // for the same reason: twelve call sites means a thirteenth that is not.
  //
  // An `intent` is absent only for a refusal raised before the request was
  // known to be an S4U one at all, which today is none of them.
  if (s4u.error) {
    if (s4u.intent) delegation.record(s4u.intent);
    log.debug("Leaving answerTgsReq().");
    return s4u.error;
  }
  // A REFERRAL THE S4U REQUEST BECAME (#430 Phase 2): S4U2Self toward the
  // user's realm, from it, or back. See crossRealmSelf().
  const referred = await s4uReferralReply(s4u, {
    request: request, body: body, ticketPart: ticketPart,
    answeringRealm: answeringRealm, at: at, sessionKey: sessionKey,
    apReq: apReq, authenticator: authenticator, fast: state.fast
  });
  if (referred) {
    log.debug("Leaving answerTgsReq(). An S4U referral.");
    return referred;
  }
  // The path the issued ticket records: for S4U2Self, the one resolveS4u()
  // checked for whom the ticket is used for.
  const tgsPath = s4u.path || arrived;
  // THE ROLE GATE, ASKED OF THE PERSON THE TICKET IS FOR (#747 item 2):
  // `krb5.s4uRoleSubject` = `user` (the default), so the question the gate
  // above did not ask is asked here, now that resolveS4u() has said who that
  // is. The same
  // service name, the same refusal (KDC_ERR_POLICY, STS-KRB-0039), and the
  // delegation register's row for the act says it was refused. A request
  // that turned out to be no S4U one (mode `none`) is asked about its
  // presenter, as above.
  if (roleAskedOfUser) {
    const s4uRoleAnswer = gate.check({
      application: serviceName + '@' + answeringRealm,
      presentsClientId: false,
      kind: gate.ISSUANCE.KERBEROS_TICKET,
      subject: s4u.mode === 'none'
        ? { kind: 'user', name: presenterName, authenticated: true }
        : s4uRoleSubjectOf(s4u, answeringRealm),
      claims: null,
      // THE SERVICE ACTING FOR THE PERSON (#1396), conditional access's
      // delegation signal: the presenter of an S4U request is the actor.
      actor: s4u.mode === 'none' ? undefined : presenterName
    });
    if (!s4uRoleAnswer.allowed) {
      log.info('krb5: the issuance policy refused a service ticket for ' +
               ((s4u.clientName || {}).name || []).join('/') + ' to ' +
               serviceName + ' (S4U2' + s4u.mode + ', requested by ' +
               presenterName + '; krb5.s4uRoleSubject is user). ' +
               s4uRoleAnswer.why);
      if (s4u.intent) {
        delegation.record(Object.assign({}, s4u.intent, {
          // error-code: none — a delegation-register intent, not an audit row; the KRB-ERROR below carries the code
          outcome: 'refused',
          reason: s4uRoleAnswer.why
        }));
      }
      log.debug("Leaving answerTgsReq(). The user lacks the role.");
      return errorReply(12, { crealm: ticketPart.crealm,
        errorCode: 'STS-KRB-0039',
        cname: ticketPart.cname, realm: answeringRealm, sname: body.sname,
        eText: s4uRoleAnswer.why });
    }
  }
  const clientName = s4u.clientName;
  const clientRealm = s4u.clientRealm;

  // Issue. The new ticket inherits the TGT's flags minus `initial` — only the
  // AS exchange issues an initial ticket, and a service may rely on that
  // distinction.
  const inherited = ticketPart.flags.filter(function (f) {
    return f !== msgs.TICKET_FLAG.INITIAL &&
           f !== msgs.TICKET_FLAG.TRANSITED_POLICY_CHECKED;
  });
  let flags = inherited.slice();
  // Set by the KDC that checked the path, and only by it (#430).
  if (tgsPath.checked) {
    flags.push(msgs.TICKET_FLAG.TRANSITED_POLICY_CHECKED);
  }
  // #186: unconstrained delegation is `krb5TrustedForDelegation` on the
  // service's entry, off by default — its tickets carry ok-as-delegate.
  //
  // ACROSS A TRUST (#430 Phases 2 and 3, [MS-KILE] 3.3.5.7.5): the flag the
  // referral TGT carried is not inherited — it is the SOURCE ticket's, and
  // only says the trust allowed it on the way here. A service ticket for a
  // user of another realm carries it only where the source did, the service
  // is trusted for delegation, and the issuance policy allows a TGT
  // delegated across this trust (its attributes, krb5ForeignTgtDelegation).
  const ticketAcross = String(apReq.ticket.realm || '') !== answeringRealm &&
                       answeringRealm === principals.REALM;
  const sourceOkAsDelegate = (ticketPart.flags || [])
    .indexOf(msgs.TICKET_FLAG.OK_AS_DELEGATE) !== -1;
  if (ticketAcross) {
    flags = flags.filter(function (f) {
      return f !== msgs.TICKET_FLAG.OK_AS_DELEGATE;
    });
  }
  if (krb5Delegation().trustedForDelegation(body.sname.name, answeringRealm) &&
      flags.indexOf(msgs.TICKET_FLAG.OK_AS_DELEGATE) === -1) {
    let okAsDelegate = !ticketAcross;
    if (ticketAcross && sourceOkAsDelegate) {
      okAsDelegate = krb5Delegation().decide({
        mechanism: 'forwarded', requester: body.sname.name,
        subject: clientName.name, subjectRealm: clientRealm,
        target: body.sname.name, realm: answeringRealm,
        trustPartner: String(apReq.ticket.realm)
      }).allowed;
    }
    if (okAsDelegate) {
      flags.push(msgs.TICKET_FLAG.OK_AS_DELEGATE);
    } else {
      log.info('krb5: ' + body.sname.name.join('/') + ' is trusted for ' +
               'delegation, but its ticket for ' + clientName.name.join('/') +
               '@' + clientRealm + ' across the trust with ' +
               apReq.ticket.realm + ' does NOT carry ok-as-delegate' +
               (sourceOkAsDelegate ? ' (the issuance policy refused it)'
                                   : ' (the referral did not carry it)'));
    }
  }

  if (s4u.mode === 'self') {
    // The flags come from the POLICY, not from the TGT (#186): a ticket out
    // of S4U2Self is forwardable only where the issuance policy allowed the
    // impersonation — the service allows it (Active Directory's
    // TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION) and the user is not protected.
    // Otherwise S4U2Self still succeeds and returns a ticket that cannot be
    // used as evidence for classic S4U2Proxy — which then fails several steps
    // later for a reason that looks nothing like this.
    flags = flags.filter(function (f) {
      return f !== msgs.TICKET_FLAG.FORWARDABLE;
    });
    if (s4u.forwardable) {
      flags.push(msgs.TICKET_FLAG.FORWARDABLE);
    } else {
      log.info('krb5: the issuance policy did not allow ' +
        ticketPart.cname.name.join('/') + ' to impersonate this user, so its ' +
        'S4U2Self ticket is NOT forwardable and cannot be used as evidence ' +
        'for classic constrained delegation');
    }
  } else if (s4u.mode === 'proxy') {
    // THE S4U2PROXY TICKET'S FORWARDABLE FLAG (#492). [MS-SFU] 3.2.5.2.4
    // says nothing of it, so RFC 4120 section 3.3.3 decides, as it does in
    // MIT (`get_ticket_flags()`) and Heimdal (`tgs_make_reply()`):
    // forwardable when the request asked for it AND the requester's TGT is
    // forwardable — the evidence already is, or the request was refused
    // above — and NOT for a user nobody may delegate ([MS-SFU] 3.2.1's
    // DelegationNotAllowed: "prevent ... FORWARDABLE ticket flags in tickets
    // for the principal"). Until #492 the flag was added whatever the request
    // or the TGT said. A forwardable last hop is not a licence to go on:
    // whether sp1 may delegate is its own entry's question at the next
    // S4U2Proxy, which needs this flag as evidence and nothing more.
    const askedForwardable = (body.kdcOptions || []).indexOf(
      msgs.KDC_OPTION.FORWARDABLE) !== -1;
    const tgtForwardable = flags.indexOf(msgs.TICKET_FLAG.FORWARDABLE) !== -1;
    flags = flags.filter(function (f) {
      return f !== msgs.TICKET_FLAG.FORWARDABLE;
    });
    if (askedForwardable && tgtForwardable &&
        !krb5Delegation().isProtected(clientName.name, clientRealm)) {
      flags.push(msgs.TICKET_FLAG.FORWARDABLE);
    }
  }
  if (wantsForwarded && flags.indexOf(msgs.TICKET_FLAG.FORWARDED) === -1) {
    // The flag is the RECORD that this happened: a service receiving a ticket
    // can see the credentials were forwarded rather than presented by their
    // owner, and can refuse.
    flags.push(msgs.TICKET_FLAG.FORWARDED);
  }
  // RFC 6806 section 11: every ticket issued carries enc-pa-rep.
  if (request[REQUEST_BYTES]) flags = withEncPaRep(flags);

  const newSessionKey = stsCrypto.krb5RandomBytes(profile.keyBytes);
  const authtime = ticketPart.authtime;
  const requestedTill = body.till && body.till > at ? body.till :
                        kdcTime(ticketLifetimeSeconds());
  // A service ticket cannot outlive the TGT that bought it — EXCEPT on a
  // renewal, where the presented ticket's own endtime is the thing being
  // extended and capping against it would make every renewal a no-op. There the
  // cap is renew-till.
  const endtime = wantsRenew
    ? new Date(Math.min(requestedTill.getTime(),
                        ticketPart.renewTill.getTime()))
    : new Date(Math.min(requestedTill.getTime(), ticketPart.endtime.getTime()));
  // #897. A renewal copies renew-till. Every other TGS ticket takes
  // decideRenewTill(): a requested rtime shortens it, it cannot pass the
  // TGT's own renew-till, and a TGT that is not renewable cannot source one
  // that is. The flag is still inherited when the TGS-REQ does not repeat
  // RENEWABLE — MIT would clear it, and the clients that renew a service
  // ticket obtained with an empty kdcOptions list depend on this KDC not
  // doing so.
  const presentedRenewable = (ticketPart.flags || [])
    .indexOf(msgs.TICKET_FLAG.RENEWABLE) !== -1 &&
    ticketPart.renewTill instanceof Date;
  let renewTill = ticketPart.renewTill || null;
  if (!wantsRenew) {
    const decision = decideRenewTill({
      options: body.kdcOptions, rtime: body.rtime, till: body.till,
      start: at, endtime: endtime, inherited: presentedRenewable,
      presented: { renewable: presentedRenewable,
                   renewTill: ticketPart.renewTill }
    });
    flags = flags.filter(function (f) {
      return f !== msgs.TICKET_FLAG.RENEWABLE;
    });
    if (decision.renewable) {
      flags.push(msgs.TICKET_FLAG.RENEWABLE);
      renewTill = decision.renewTill;
    } else {
      renewTill = null;
    }
  }

  const serviceKey = u2u ? u2u.key.key
                         : await principals.longTermKey(service, ticketEtype);

  // The PAC again, and here the two keys are genuinely DIFFERENT: the server
  // signature is made with this service's key so the service can check it
  // alone, and the other three with the krbtgt key. On a TGT they coincide,
  // which is why a mix-up between them only shows up on a service ticket.
  //
  // A real KDC copies the client's groups out of the TGT's PAC rather than
  // looking the account up again. This one re-reads the principal table, which
  // is a simplification worth naming: it means a change to a principal takes
  // effect on the next service ticket rather than on the next TGT, where AD
  // would keep serving the groups the TGT was minted with until it expired.
  // `indicatorAd` is the authentication indicator carried from the TGT
  // (#173, below), appended after whatever the caller passes, as in the AS
  // exchange.
  let indicatorAd = [];
  const encodeTicketPart = function (authorizationData) {
    log.debug("Entering encodeTicketPart().");
    const ad = (authorizationData || []).concat(indicatorAd);
    log.debug("Leaving encodeTicketPart().");
    return msgs.encEncTicketPart({
      flags: flags,
      key: { etype: etype, key: newSessionKey },
      // The IMPERSONATED client under S4U, and the presenter otherwise. This
      // one field is what makes a delegated ticket a delegated ticket: the
      // service that asked is nowhere in it, and the only record that
      // delegation happened at all is the PAC's S4U_DELEGATION_INFO.
      crealm: clientRealm,
      cname: clientName,
      // The path it came by (#430), when it came across a trust; otherwise
      // what every ticket issued here has always carried.
      transited: tgsPath.checked || tgsPath.contents.length ?
        { type: 1, contents: tgsPath.contents } : undefined,
      authtime: authtime,
      starttime: at,
      endtime: endtime,
      renewTill: renewTill,
      authorizationData: ad.length ? ad : null
    });
  };
  // The client's account lives in the realm the TICKET came from, not
  // necessarily in the one being answered — after a referral those differ, and
  // that is the whole point. Under S4U it is the IMPERSONATED user's account,
  // which is the point there.
  const ticketClient = principals.find(clientName.name, clientRealm);
  const crossRealm = clientRealm !== answeringRealm;

  // ---------------------------------------------------------------------
  // THE AUTHENTICATION INDICATORS OF THE TGT GO INTO WHAT IT BUYS (#173).
  //
  // RFC 8129 section 3: "The KDC MAY copy it from a ticket-granting ticket
  // into service tickets" — and here it must, or an OTP-backed sign-in would
  // reach SPNEGO as one factor, because a service only ever sees a SERVICE
  // ticket. Copied only from this realm's own TGT for its own client, never
  // under S4U (the ticket names somebody who did not authenticate here) and
  // never across a trust (an indicator is a statement of the realm that
  // wrote it, section 5). And only a CAMMAC whose svc-verifier verifies
  // under the krbtgt key that opened this TGT counts — RFC 7751 section 7's
  // second criterion — which krb5_fast.ts checks.
  // ---------------------------------------------------------------------
  const preauthProvider = principals.preauthProvider();
  const tgtSname = apReq.ticket.sname.name || [];
  if (preauthProvider && ticketOpeningKey && s4u.mode === 'none' &&
      !crossRealm && tgtSname.length === 2 && tgtSname[0] === 'krbtgt' &&
      tgtSname[1] === answeringRealm &&
      apReq.ticket.realm === answeringRealm) {
    const carried = await preauthProvider.ticketIndicators(
      ticketPart.authorizationData || [],
      { etype: apReq.ticket.encPart.etype, key: ticketOpeningKey });
    if (carried.problem) {
      log.error(errorCodes.tag('STS-KRB-0153') + 'krb5: the TGT for ' +
                ticketPart.cname.name.join('/') + '@' + ticketPart.crealm +
                ' carries ' + carried.problem + '; its authentication ' +
                'indicators are NOT carried into the service ticket');
    }
    if (carried.indicators.length) {
      indicatorAd = await preauthProvider.indicatorAuthData({
        indicators: carried.indicators,
        encodeTicketPart: encodeTicketPart,
        kdcKey: { etype: krbtgtEtype,
                  key: await principals.longTermKey(krbtgt, krbtgtEtype) },
        serviceKey: { etype: ticketEtype, key: serviceKey }
      });
      log.info('krb5: the authentication indicator(s) ' +
               carried.indicators.join(', ') + ' of the TGT are carried ' +
               'into the ticket for ' + (body.sname.name || []).join('/'));
    }
    // RFC 4556 section 3.2.3: "any TGS MUST copy" AD-INITIAL-VERIFIED-CAS
    // from the TGT into what it buys (#179). Copied as the AS wrote it, in
    // its AD-IF-RELEVANT.
    (ticketPart.authorizationData || []).forEach(function (entry) {
      if (entry.type !== AD_IF_RELEVANT) {
        return;
      }
      try {
        const inner = msgs.readAuthorizationData(asn1.readTlv(entry.data, 0));
        if (inner.some(function (one) { return one.type === 9; })) {
          indicatorAd = indicatorAd.concat([entry]);
        }
      } catch (e) {
        log.debug('Caught in answerTgsReq(): ' + ((e && e.message) || e));
      }
    });
  }

  // The delegation audit trail, if this hop is one. It names the target and
  // every service the client has already been delegated through — appended to
  // rather than replaced, so a chain of hops is visible.
  const delegationInfo = s4u.mode === 'proxy' ? {
    s4u2proxyTarget: (body.sname.name || []).join('/'),
    transitedServices: (function () {
      const already = kpac.findPacs(s4u.evidencePart.authorizationData || []);
      let previous = [];
      if (already.length) {
        try {
          const entry = kpac.bufferOfType(kpac.parsePac(already[0].bytes),
            kpac.TYPE.DELEGATION_INFO);
          if (entry &&
              entry.parsed) previous = entry.parsed.transitedServices || [];
        } catch (e) {
          // A malformed delegation buffer must not stop the ticket being
          // issued: the audit trail is evidence, not a gate. Logged so it is
          // not lost.
          log.info('krb5: could not read the evidence ticket\'s delegation ' +
                   'info: ' + e.message);
        }
      }
      return previous.concat(s4u.transited);
    })()
  } : null;
  // Whether the TGT itself carries a PAC. A real KDC propagates the client's
  // authorization data from the TGT into the service ticket, so a client that
  // declined a PAC at the AS exchange does not acquire one by asking for a
  // service ticket — and a workflow where unticking the box only affected the
  // TGT would be misleading in a way that is hard to notice, since the TGT is
  // the ticket nobody looks inside.
  const tgtHadPac = kpac.findPacs(ticketPart.authorizationData ||
                                  []).length > 0;
  let encTicketPart;
  // THE PAC'S CLIENT CLAIMS (#493) — claimsForTicket() above says which
  // shape each branch below takes — and what the ticket's record counts.
  const ticketSpn = body.sname.name.join('/') + '@' + answeringRealm;
  let tgsClaims = null;
  // A PAC being RE-SIGNED keeps its claims buffer byte for byte unless the
  // target service's application has rows of its own, when the carried
  // claims and those rows are merged and the buffer replaced.
  //
  // A person of another realm is named WHOLE, by whichever door the ticket
  // came: an attribute row of the service's reads the entry this realm keeps
  // for them, and never a local one of the same name.
  const claimsName = clientName.name.join('/') +
                     (crossRealm ? '@' + clientRealm : '');
  const resignedClaims = function (pacBytes) {
    log.debug('Entering resignedClaims().');
    if (!pacClaimsOn() || isTgtRequest(body.sname)) {
      log.debug('Leaving resignedClaims(). Carried as it came.');
      return {};
    }
    const merged = claimsForTicket({ username: claimsName, isTgt: false,
                                     spn: ticketSpn,
                                     carried: claimsCarriedBy(pacBytes) });
    if (!merged || !merged.own) {
      log.debug('Leaving resignedClaims(). No rows of the service\'s own.');
      return {};
    }
    tgsClaims = merged;
    log.debug('Leaving resignedClaims(). ' + merged.own + ' of the ' +
              'service\'s own merged in.');
    return { clientClaims: merged.spec };
  };
  if (s4u.mode === 'proxy') {
    // The user's PAC comes from the EVIDENCE ticket — the requester never had
    // the user's credentials, and this KDC must not invent authorization data
    // for an account on the strength of a service asking nicely. It is
    // re-signed for the target service and the delegation trail is added.
    // #430: an evidence PAC that crossed a trust is the SID-filtered one.
    const carried = s4u.evidencePac
      ? [{ bytes: s4u.evidencePac.bytes }]
      : kpac.findPacs(s4u.evidencePart.authorizationData || []);
    if (!carried.length) {
      log.info('krb5: the evidence ticket carries no PAC, so the delegated ' +
               'ticket has none either');
      encTicketPart = encodeTicketPart(null);
    } else {
      const placeholder = encodeTicketPart(kpac.wrapPacAsAuthorizationData(
          new Uint8Array([0])));
      const resigned = await kpac.resignPac(
        pacForTarget(carried[0].bytes, isTgtRequest(body.sname)),
        Object.assign({
          serverKey: { etype: ticketEtype, key: serviceKey },
          kdcKey: { etype: krbtgtEtype,
                    key: await principals.longTermKey(krbtgt, krbtgtEtype) },
          includeTicketSignature: !isTgtRequest(body.sname),
          includeExtendedKdcSignature: !isTgtRequest(body.sname),
          ticketBytes: placeholder,
          delegationInfo: delegationInfo
        }, resignedClaims(carried[0].bytes)));
      encTicketPart = encodeTicketPart(kpac.wrapPacAsAuthorizationData(
          resigned));
    }
  } else if (!tgtHadPac) {
    log.info('krb5: the presented TGT carries no PAC, so neither does the ' +
      'service ticket issued from it');
    encTicketPart = encodeTicketPart(null);
  } else if (crossRealm) {
    // A referral has arrived. This realm has no copy of the client's account —
    // it lives in ticketPart.crealm — so the PAC is carried across and
    // RE-SIGNED with this realm's keys rather than rebuilt. The signatures it
    // came with were made with the other realm's krbtgt key and the trust key,
    // neither of which the service being issued to holds.
    const carried = carriedPacs(ticketPart);
    const placeholder = encodeTicketPart(kpac.wrapPacAsAuthorizationData(
        new Uint8Array([0])));
    // SID FILTERING ON ARRIVAL (#430 Phase 2): see filterArriving(). The
    // role gate above may already have filtered this ticket's PAC.
    const filtered = filterArriving(carried[0].bytes,
                                    String(apReq.ticket.realm || ''),
                                    answeringRealm,
                                    clientName.name.join('/') + '@' +
                                    clientRealm, ticketPart);
    if (filtered.refused) {
      log.info('krb5: REFUSING a ticket across the trust with ' +
               apReq.ticket.realm + ' — ' + filtered.refused);
      log.debug("Leaving answerTgsReq(). SID filtering refused the PAC.");
      return errorReply(12, { crealm: ticketPart.crealm,
        errorCode: 'STS-KRB-0239',
        cname: ticketPart.cname, realm: answeringRealm, sname: body.sname,
        eText: 'the PAC may not cross the trust with ' + apReq.ticket.realm +
               ': ' + filtered.refused });
    }
    // [MS-SFU] 3.2.5.1.1's `name@REALM` is the referral's; a ticket's own
    // client is named without the realm ([MS-PAC] 2.7).
    const named = s4u.carriedWhole
      ? pacNaming(filtered.bytes, clientName.name.join('/')) : filtered.bytes;
    const resigned = await kpac.resignPac(
      pacForTarget(named, isTgtRequest(body.sname)),
      Object.assign({
        serverKey: { etype: ticketEtype, key: serviceKey },
        kdcKey: { etype: krbtgtEtype,
                  key: await principals.longTermKey(krbtgt, krbtgtEtype) },
        includeTicketSignature: !isTgtRequest(body.sname),
        includeExtendedKdcSignature: !isTgtRequest(body.sname),
        ticketBytes: placeholder
        // The claims merged with a service's own rows are the FILTERED PAC's
        // (2026-12-22): read from the one that arrived, a partner's claims
        // came back into a ticket the trust drops them from.
      }, resignedClaims(filtered.bytes)));
    // WHAT SID FILTERING REMOVED is the audit log's (`krb5.trust.sid-filtered`,
    // rcbj 2026-10-19), one row per ticket; here, a debug line at most.
    log.debug('krb5: SID filtering removed ' + filtered.removed.length +
              ' SID(s) from the PAC for ' + clientName.name.join('/') + '@' +
              clientRealm);
    log.info('krb5: ' + answeringRealm + ' re-signed the PAC that ' +
      ticketPart.crealm +
      ' issued for ' + clientName.name.join('/') + ', and all of its ' +
      'signatures are new');
    encTicketPart = encodeTicketPart(kpac.wrapPacAsAuthorizationData(resigned));
  } else if (!ticketClient) {
    // The TGT names a principal this KDC no longer has. The ticket is still
    // issuable — the TGT's signature is what authorized it — so it is issued
    // without a PAC rather than refused, and said out loud, because a service
    // ticket with no PAC is a situation worth being able to reach on purpose.
    log.info('krb5: the TGT names ' + ticketPart.cname.name.join('/') + ', ' +
      'which is not in the principal table; issuing a service ticket with NO ' +
      'PAC');
    encTicketPart = encodeTicketPart(null);
  } else {
    // Under S4U2Self the presented TGT is the SERVICE's, so the impersonated
    // person's claims are evaluated afresh; otherwise they are the TGT's own.
    tgsClaims = claimsForTicket({
      username: clientName.name.join('/'),
      isTgt: isTgtRequest(body.sname),
      spn: ticketSpn,
      carried: s4u.mode === 'self' ? undefined : claimsCarriedBy(
        kpac.findPacs(ticketPart.authorizationData || [])[0].bytes)
    });
    const pacBytes = await buildPacFor(ticketClient, {
      clientClaims: tgsClaims,
      authtime: authtime,
      clientRealm: clientRealm,
      serverKey: { etype: ticketEtype, key: serviceKey },
      kdcKey: { etype: krbtgtEtype,
                key: await principals.longTermKey(krbtgt, krbtgtEtype) },
      isTgt: isTgtRequest(body.sname),
      // In a TGS exchange the client asked for its PAC back when it got the
      // TGT, so the attribute records that it was requested rather than given
      // implicitly.
      pacRequested: true,
      encodeTicketPart: encodeTicketPart
    });
    encTicketPart = encodeTicketPart(kpac.wrapPacAsAuthorizationData(pacBytes));
  }

  // The reply's enc-part: key usage 9 under the Authenticator's subkey when one
  // was sent, 8 under the TGT's session key otherwise. A client that always
  // tries one fails whenever the other applies, so which was used is logged.
  const useSubkey = !!authenticator.subkey;
  let replyKey = useSubkey ? authenticator.subkey.key : sessionKey;
  // The session key's enctype, as issueReferral() says.
  let replyEtype = useSubkey ? authenticator.subkey.etype :
                   ticketPart.key.etype;
  const replyUsage = useSubkey
    ? stsCrypto.KRB5_KEY_USAGE.TGS_REP_ENCPART_SUBKEY
    : stsCrypto.KRB5_KEY_USAGE.TGS_REP_ENCPART_SESSKEY;
  const ticket = {
    realm: answeringRealm,
    sname: body.sname,
    encPart: {
      etype: ticketEtype,
      kvno: u2u ? null : service.kvno,
      cipher: await stsCrypto.krb5Encrypt(issuedProfile.id, serviceKey,
        stsCrypto.KRB5_KEY_USAGE.KDC_REP_TICKET, encTicketPart)
    }
  };
  // FAST (#204): the reply's padata goes inside the armor with a
  // KrbFastFinished over this ticket, and the reply key is strengthened —
  // which section 5.4.3 makes a MUST in a TGS reply, so that nobody can strip
  // the FAST padata and make this KDC look as if it had none.
  let replyPadata = null;
  // PA-S4U-X509-USER is answered in the reply ([MS-SFU] 2.2.2, #186): the
  // request's S4UUserID with a checksum under the key the request's was
  // verified with — the Authenticator's subkey when it carried one, the TGT
  // session key otherwise (#2704; MIT's kdc_make_s4u2self_rep()).
  const x509Reply = s4u.x509
    ? await krb5Delegation().replyS4uX509User(s4u.x509.parsed,
                                              s4u.x509.sessionKey)
    : null;
  if (x509Reply && !(state.fast && provider)) {
    replyPadata = [x509Reply];
  }
  if (state.fast && provider) {
    const finished = await provider.finishAsReply({
      fast: state.fast, ticket: ticket, crealm: clientRealm,
      cname: clientName, replyKey: { etype: replyEtype, key: replyKey },
      padata: x509Reply ? [x509Reply] : []
    });
    replyPadata = finished.padata;
    replyKey = finished.replyKey.key;
    replyEtype = finished.replyKey.etype;
  }
  const replyProfile = stsCrypto.krb5Etype(replyEtype);

  const encRepPart = msgs.encEncKdcRepPart({
    key: { etype: etype, key: newSessionKey },
    lastReq: [{ type: 0, value: authtime }],
    nonce: body.nonce,
    flags: flags,
    authtime: authtime,
    starttime: at,
    endtime: endtime,
    renewTill: renewTill,
    srealm: answeringRealm,
    sname: body.sname,
    // RFC 6806 section 11's checksum, when the TGS-REQ asked for it — "any
    // generated KDC reply", the TGS-REP included.
    encryptedPaData: await encPaRepData(request, { etype: replyEtype,
                                                  key: replyKey })
  }, msgs.APPLICATION.ENC_TGS_REP_PART);

  const s4uNote = s4u.mode === 'none' ? ''
    : ' [S4U2' + s4u.mode + ', requested by ' +
      ticketPart.cname.name.join('/') +
      (s4u.mode === 'proxy' ?
       ', via ' + (s4u.classic ? 'classic' : 'resource-based') +
        ' constrained delegation' : '') + ']';
  log.info('krb5: ' + answeringRealm + ' issued a service ticket for ' +
    clientName.name.join('/') + '@' + clientRealm + s4uNote + ' to ' +
    body.sname.name.join('/') + ' using ' + profile.name +
    ', flags [' + msgs.ticketFlagNames(flags).join(', ') + '], enc-part at ' +
        'key usage ' + replyUsage +
    (useSubkey ? ' (the Authenticator carried a subkey)' : ' (no subkey was ' +
        'sent)'));

  // The ticket is named by the client it is FOR, which under S4U is the
  // impersonated user rather than the service that asked — the same distinction
  // the reply itself makes just below, and getting it the other way round here
  // would make the console's session count describe the wrong people.
  stats.recordTicket(isTgtRequest(body.sname) ? 'TGT' : 'service ticket', {
    client: clientName.name.join('/') + '@' + clientRealm,
    realm: answeringRealm,
    service: body.sname.name.join('/'),
    etype: profile.name,
    expiresAt: endtime.getTime(),
    // Its PAC's client claims when this KDC built or merged them (#493).
    claimSet: tgsClaims && !crossRealm ? 'kerberos-pac' : '',
    username: clientName.name.join('/'),
    pacClaims: tgsClaims ? tgsClaims.count : 0
  });

  // THE DELEGATION ACT, recorded here and not in resolveS4u(), for the reason
  // the ticket above is recorded here: this is the first line at which the
  // ticket EXISTS. An act written where the decision was made would claim a
  // credential that a later failure to encode would have meant nobody ever
  // held.
  //
  // `s4u.intent` is absent for an ordinary TGS request, which is most of them —
  // that test is what keeps this page a list of delegations rather than a
  // second copy of the tickets page.
  if (s4u.intent) {
    delegation.record(Object.assign({}, s4u.intent, {
      produced: [{
        kind: 'Kerberos ' +
              (isTgtRequest(body.sname) ? 'TGT' : 'service ticket'),
        // A Kerberos ticket has no identifier to quote — there is no jti and no
        // AssertionID in the protocol — so the row says what it is FOR instead.
        // The page explains the empty column rather than leaving it to be read
        // as a defect.
        note: 'for ' + clientName.name.join('/') + '@' + clientRealm + ' to ' +
              body.sname.name.join('/') + ', ' + profile.name + ', flags [' +
              msgs.ticketFlagNames(flags).join(', ') + ']'
      }]
    }));
  }

  // A TGS-REQ presents a TGT rather than a password, so it is an authentication
  // of a different kind and the method says so. **Under S4U it is not an
  // authentication of the named client at all** — the impersonated user
  // presented nothing, a service asked on their behalf — and recording that as
  // if they had signed in would be the one place this console could libel
  // somebody. So the requester is named in the note and the method says which
  // of the three this was.
  //
  // THE SERVICE. A TGS-REP is a ticket FOR a named service principal, which
  // is Kerberos's application identity — the only one in this service that
  // this process may have created on demand (KRB5_SERVICE_DOMAINS). It is
  // recorded here rather than at the AS exchange because an AS-REQ names no
  // service but the krbtgt: a TGT is a ticket for the KDC itself, and filing
  // that as an application would put this service in its own registry.
  //
  // AN APPLICATION THAT LISTS THE SPN IS THE ONE SEEN (#2668): no entry of
  // the principal's own name is made beside it, which would be a second
  // claim on the one principal (STS-REG-0378) and a second box.
  const servicePrincipal = body.sname.name.join('/') + '@' + answeringRealm;
  const serviceApplication = serviceApplicationOf(body.sname.name,
                                                  answeringRealm);
  applications.seen({
    identifier: serviceApplication,
    kind: 'kerberos-service',
    protocol: 'Kerberos v5',
    user: clientName.name.join('/') + '@' + clientRealm,
    note: 'a service ticket was issued for this principal',
    fields: serviceApplication === servicePrincipal
      ? { krb5ServicePrincipalName: servicePrincipal }
      : {}
  });
  stats.recordAuthentication({
    presented: clientName.name.join('/') + '@' + clientRealm,
    protocol: 'Kerberos v5',
    method: s4u.mode === 'none' ? 'TGS-REQ with a TGT (PA-TGS-REQ)'
                                : 'S4U2' + s4u.mode + ' (impersonated; ' +
                                                      'presented nothing)',
    // The application the service is (#2668) — its `SPN@REALM` when no
    // application lists the SPN — the same string seen() filed above, so
    // the attempts tab finds the entry. Not client_id: the funnel would
    // count the sighting seen() already recorded.
    application: serviceApplication,
    note: s4u.mode === 'none'
      ? 'Asked ' + answeringRealm + ' for ' + body.sname.name.join('/') + '.'
      : 'Requested by ' + ticketPart.cname.name.join('/') + ', which asked ' +
        'for a ticket in this user\'s name. The user was not here.'
  });

  log.debug('Leaving answerTgsReq().');
  return msgs.encKdcRep({
    msgType: msgs.MSG_TYPE.TGS_REP,
    // The reply names the client the TICKET is for, which under S4U is the
    // impersonated user rather than the service that asked. Leaving the
    // requester here would make the reply disagree with the ticket inside it —
    // and a client reads its own identity off the reply, so it would believe it
    // had a ticket for itself.
    padata: replyPadata,
    // hide-client-names (answerAsReq()).
    crealm: state.fast && provider
      ? provider.outerClient(state.fast, clientRealm, clientName).crealm
      : clientRealm,
    cname: state.fast && provider
      ? provider.outerClient(state.fast, clientRealm, clientName).cname
      : clientName,
    ticket: ticket,
    encPart: {
      etype: replyEtype,
      cipher: await stsCrypto.krb5Encrypt(replyProfile.id, replyKey,
                                          replyUsage, encRepPart)
    }
  });
}

// ---------------------------------------------------------------------------
// A KDC REQUEST CATCHES UP WITH THE OTHER NODES FIRST, IN ACTIVE-ACTIVE MODE
// (2026-09-14, #46 section 4).
//
// A sign-out stamps `signedOutAt` on the principal, and a TGS-REQ presenting a
// ticket authenticated before it is refused KDC_ERR_TGT_REVOKED. The stamp is
// a replicated row, so a TGS-REQ that DNS round-robin sent to another node
// inside the replication window was answered from a copy without it and the
// signed-out ticket was honoured. Every HTTP request is held to the cluster
// barrier (`cluster/cluster_barrier.js`); these raw TCP and UDP sockets are
// not the express app and never were. So both exchanges that read or clear
// the stamp first apply everything other nodes had committed when the request
// arrived — the barrier's rule 1, one shared read of the change log's head per
// batch. The sign-out's own answer is held until its stamp commits (rule 2,
// on the HTTP side), so a TGS-REQ that follows it on any node sees it.
//
// **WHAT IS LEFT, AND IT IS A RACE RATHER THAN A WINDOW**: an AS-REQ on one
// node CLEARS the stamp by writing the principal back, and one that caught up
// a moment BEFORE a concurrent sign-out on another node committed can write
// its clear after that sign-out's stamp — last writer wins on the whole row,
// section 3 of the issue. Milliseconds wide, not a replication interval.
//
// ~~Only with `logout.kerberosSignOut` on~~ — **EVERY KDC REQUEST IN
// ACTIVE-ACTIVE SINCE 2026-11-19 (GitHub run #569, cluster mode).** "Nothing
// else reads replicated state here" was wrong: the principal table is
// replicated, and the development KDC WRITES it on first sight. Samba's
// `fast_tests.test_fast_ad_fx_fast_armor` had an AS-REQ for a fresh name
// answered on node A (04:01:38.567) and its TGS-REQ, 22 ms later, answered
// on node B from a copy without the principal — a service ticket with NO
// PAC, which the test refused. A password set, an account disabled, a
// second factor required and a krbtgt rotated on another node are the same
// shape. So the pull is `cluster_barrier.catchUp()`, LDAP's arrangement
// since run #510, whatever the setting says, and its counters and its
// warning (STS-CLUSTER-0018) are the barrier's; STS-KRB-0118 is still
// logged beside it when the setting is on, because it names what a sign-out
// costs. The other half — a reply HELD until what its request wrote has
// committed, rule 2, without which no pull on B could have found A's row —
// is `handleMessage()`'s, below. A single node is exactly as it was.
// The requires are LAZY and guarded, so a process that loads this file on
// its own (an in-process test, say) needs neither module; both are already
// loaded through common/app.js. (They were made lazy for the parent
// project's COPY set, an obligation until #1280 and history now.)
// ---------------------------------------------------------------------------
// **AND WITH REQUEST WORKERS, ON ONE NODE TOO (2026-09-23).** A password
// set, a principal created, an authenticator enrolled or a sign-out stamped is
// written by whichever request WORKER answered it, and this KDC answers in the
// FRONT process, which learns of it through the change log. Port 88 had no
// read-your-write barrier, so in the single-node mode a KDC request 7-16 ms
// after such a write was answered from the old copy:
// KDC_ERR_C_PRINCIPAL_UNKNOWN for a principal that exists, a TGT on a
// password alone for an account whose second factor had just been enrolled,
// and a ticket for somebody who had just signed out. So first, wherever
// `workers.readYourWrite` is on and workers exist, the front process waits
// for what the workers have answered to commit and pulls it — the same two
// steps `request_pool.js` takes for an HTTP request it keeps. Lazy and
// guarded, as below (for the parent's COPY set, until #1280).
//
// **AND NOT IN A REQUEST WORKER (2026-10-07).** Port 88's messages are
// answered in a worker now (`answerSocketMessage()`, below), and so is
// MS-KKDCP over HTTP; both reach a worker through the request pool's read
// barrier — `runOperation()` for an operation, `dispatch()` for a request —
// which already waited for every answered write to commit and brought this
// worker up to the generation they made. Waiting again here was a second
// pull of the change log per message, in a process that has no workers of
// its own to wait for: `pool.size()` answers the CONFIGURED count, which a
// worker reads too, so the check below did not tell the two apart.
async function catchUpWithWorkers() {
  log.debug('Entering catchUpWithWorkers().');
  if (process.env.STS_REQUEST_WORKER) {
    log.debug('Leaving catchUpWithWorkers(). A worker; the pool\'s barrier ' +
              'brought it here.');
    return;
  }
  let pool = null;
  let persistence = null;
  try {
    pool = require('../common/request_pool');
    persistence = require('../persistence/persistence');
  } catch (e) {
    log.debug('Caught in catchUpWithWorkers(): ' + ((e && e.message) || e));
    log.debug('Leaving catchUpWithWorkers(). No request pool here.');
    return;
  }
  if (!pool.readYourWrite() || !(pool.size() > 0)) {
    log.debug('Leaving catchUpWithWorkers(). No workers to wait for.');
    return;
  }
  try {
    await pool.awaitCommitConfirmations(null);
    await persistence.syncNow();
  } catch (e) {
    log.debug('Caught in catchUpWithWorkers(): ' + ((e && e.message) || e));
    // Answered from what this process has, as every other caller of the
    // barrier is when the store cannot be read.
  }
  log.debug('Leaving catchUpWithWorkers().');
}

// The cluster barrier, or null in a process that cannot load it — the LAZY,
// guarded require the two functions here and handleMessage() share.
function clusterBarrier() {
  log.debug('Entering clusterBarrier().');
  try {
    log.debug('Leaving clusterBarrier().');
    return require('../cluster/cluster_barrier');
  } catch (e) {
    log.debug('Caught in clusterBarrier(): ' + ((e && e.message) || e));
    log.debug('Leaving clusterBarrier(). No cluster layer here.');
    return null;
  }
}

async function catchUpWithCluster() {
  log.debug('Entering catchUpWithCluster().');
  await catchUpWithWorkers();
  const barrier = clusterBarrier();
  if (!barrier) {
    log.debug('Leaving catchUpWithCluster(). No cluster layer here.');
    return null;
  }
  if (!barrier.isActive()) {
    log.debug('Leaving catchUpWithCluster(). Not active-active.');
    return null;
  }
  const answer = await barrier.catchUp('a Kerberos request');
  if (config.value('logout.kerberosSignOut') &&
      (!answer || !answer.caughtUp)) {
    log.warn(errorCodes.tag('STS-KRB-0118') + 'krb5: a KDC request is ' +
             'answered before this node caught up with the others (' +
             JSON.stringify(answer || {}) + '); a sign-out committed on ' +
             'another node in the last moment may not be honoured by it.');
  }
  log.debug('Leaving catchUpWithCluster().');
  return answer;
}

// ---------------------------------------------------------------------------
// WHICH TRUST REALM A REQUEST IS FOR (2026-09-15), AND WHY IT IS ONE STEP HERE.
//
// Port 88 is one socket for every trust realm — a raw socket has no path to put
// a realm segment in — and the Kerberos realm NAME inside every AS-REQ and
// TGS-REQ is the discriminator the protocol already carries. So the realm is
// chosen once, here, in the one function every door reaches (both sockets and
// MS-KKDCP), and the request is answered INSIDE that realm: `realms.run()` puts
// it in scope for the settings every handler reads, the principal database it
// looks names up in, and the statistics, audit rows and delegation acts it
// records. Routing at each handler instead would be two places to forget, and
// the thing forgotten would be silent — an answer from the wrong realm's
// database is a ticket, not an error.
//
// TWO DOORS, TWO RULES:
//
//   * **A REALM-PREFIXED `/realm/<id>/KdcProxy`** is PINNED to that realm: the
//     name in the request must be one that realm serves, and anything else is
//     KDC_ERR_WRONG_REALM (STS-KRB-0122). The prefix is an address somebody
//     chose, so answering a different realm's request on it would make the
//     prefix a decoration.
//   * **THE SOCKETS AND THE UNPREFIXED `/KdcProxy`** route by NAME, which is
//     what a Kerberos client configures (`kdc = …` per realm in krb5.conf) and
//     what makes one port serve every realm.
//
// A name no realm answers to is left to the handlers, which refuse it with the
// sentence they always did — KDC_ERR_WRONG_REALM naming the realms the DEFAULT
// realm serves. That is deliberate: this is an unauthenticated socket, and
// listing every trust realm's Kerberos name on it would publish the realms of a
// service whose realms are otherwise told apart by a path somebody has to know.
// ---------------------------------------------------------------------------
// A FAST-ARMORED TGS-REQ IS ROUTED BY ITS TICKET, NOT ITS OUTER BODY (#204).
// RFC 6113 section 5.4.2 has the KDC ignore the outer request once the
// armored one opens, and a client may put anything there — Samba's
// test_fast_tgs_outer_wrong_realm sends "TEST". The inner body cannot be read
// before the realm's keys are in hand, so the realm is taken from the ticket
// in the PA-TGS-REQ, whose `realm` field — the realm of the service it is
// for, the ticket-granting service being asked — travels in the clear. Null
// for anything else, which routes by the body as it always has.
function fastTgsRealm(request) {
  log.debug("Entering fastTgsRealm().");
  const padata = (request && request.padata) || [];
  const armored = padata.some(function (pa) {
    return pa.type === msgs.PA_TYPE.FX_FAST;
  });
  const paTgs = padata.filter(function (pa) {
    return pa.type === msgs.PA_TYPE.TGS_REQ;
  })[0];
  let realm = null;
  if (armored && paTgs) {
    try {
      realm = String(msgs.readApReq(paTgs.value).ticket.realm || '') || null;
    } catch (e) {
      // An unreadable PA-TGS-REQ is refused by handleTgsReq() in its own
      // words; here it only means the body routes the request.
      log.debug("Caught in fastTgsRealm(): " + ((e && e.message) || e));
      realm = null;
    }
  }
  log.debug("Leaving fastTgsRealm().");
  return realm;
}

function routeOf(request, options) {
  log.debug("Entering routeOf().");
  const asked = fastTgsRealm(request) ||
                String(((request || {}).reqBody || {}).realm || '');
  const pinned = (options && options.realm) || null;
  if (pinned) {
    if (principals.servedIn(pinned.id).indexOf(asked) === -1) {
      log.info('krb5: a request on realm "' + pinned.id + '"\'s own KdcProxy ' +
               'named ' + JSON.stringify(asked) + ', which that realm does ' +
               'not serve.');
      log.debug("Leaving routeOf(). The prefix does not serve it.");
      return { realm: pinned, refusal: { errorCode: 'STS-KRB-0122',
        eText: 'this address serves ' +
               (principals.servedIn(pinned.id).join(' and ') ||
                'no Kerberos realm') + ', not ' + asked } };
    }
    log.debug("Leaving routeOf(). Pinned by the path.");
    return { realm: pinned, refusal: null };
  }
  const routed = principals.trustRealmFor(asked);
  log.debug("Leaving routeOf(). " +
            (routed ? routed.id : 'no realm answers to that name'));
  return { realm: routed || realms.DEFAULT_REALM, refusal: null };
}

// The dispatcher. Anything that is not a request this KDC serves gets an error
// rather than silence: a client waiting for a reply that never comes learns
// nothing, and "I do not do that yet" is information.
//
// `options.realm` is the trust realm a realm-prefixed /KdcProxy arrived under —
// see routeOf(). The sockets pass none.
async function handleMessage(bytes, options) {
  log.debug('Entering handleMessage(). bytes=' + bytes.length);
  let identified = null;
  try {
    identified = msgs.identify(bytes);
    if (!identified) throw new Error('no [APPLICATION n] tag');
    if (identified.applicationNumber === msgs.APPLICATION.AS_REQ ||
        identified.applicationNumber === msgs.APPLICATION.TGS_REQ) {
      const isAs = identified.applicationNumber === msgs.APPLICATION.AS_REQ;
      const request = msgs.readKdcReq(bytes);
      // The message as received, for RFC 6806's checksum (encPaRepData()).
      Object.defineProperty(request, REQUEST_BYTES, { value: bytes,
                                                      enumerable: false });
      const route = routeOf(request, options);
      log.debug("Leaving handleMessage().");
      return await realms.run(route.realm, async function () {
        log.debug("Entering an answer in realm " + route.realm.id + ".");
        // THE CLUSTER BARRIER IS RUN INSIDE THE ROUTED REALM (2026-09-15).
        // It reads `logout.kerberosSignOut`, which is a setting a realm
        // carries — run before the route it would have read the DEFAULT
        // realm's value for every request on the socket, so a realm that
        // turned sign-out stamps on would have skipped the barrier its own
        // setting asks for, and STS-KRB-0118 would not even have been logged.
        await catchUpWithCluster();
        if (route.refusal) {
          log.debug("Leaving the answer. Refused by the route.");
          // error-code: none — the code is the route's own, chosen in routeOf()
          return errorReply(68, {
            errorCode: route.refusal.errorCode,
            realm: ourRealm(), sname: request.reqBody.sname,
            eText: route.refusal.eText
          });
        }
        // AND HELD UNTIL WHAT IT WROTE HAS COMMITTED (2026-11-19, run #569):
        // `cluster_barrier.js`'s rule 2, which an HTTP response and an LDAP
        // result already had. An AS-REP for a principal created on first
        // sight went before that row committed, and the TGS-REQ that
        // followed on the other node was answered without it. A commit that
        // fails is KDC_ERR_SVC_UNAVAILABLE (29), which MIT's and Heimdal's
        // clients retry, as for a worker that failed (STS-KRB-0204): a
        // ticket whose principal the store does not hold is an
        // acknowledgement this process can lose.
        const barrier = clusterBarrier();
        const arrival = barrier ? barrier.writePosition() : null;
        const answer = function () {
          log.debug("Entering answer().");
          const out = isAs ? handleAsReq(request) : handleTgsReq(request);
          log.debug("Leaving answer().");
          return out;
        };
        // ONE EXCHANGE IS ONE UNIT OF WORK (#1590 P1): a throw rolls back
        // what it wrote and goes on to the KRB_ERR_GENERIC below; a
        // KRB_ERR_GENERIC reply rolls it back too; and one that wrote on
        // top of an exchange that was rolled back is rolled back as well
        // and answered KDC_ERR_SVC_UNAVAILABLE (29), which a client retries.
        let reply;
        try {
          reply = await (barrier && typeof barrier.tracked === 'function'
            ? barrier.tracked(arrival, answer) : answer());
        } catch (e) {
          if (barrier && typeof barrier.abandon === 'function') {
            barrier.abandon(arrival, e);
          }
          throw e;
        }
        const doomed = barrier && typeof barrier.settleAnswered === 'function'
          ? await barrier.settleAnswered(arrival, genericReplies.has(reply))
          : null;
        if (doomed) {
          log.debug("Leaving the answer. Rolled back with another exchange.");
          // error-code: none — the code is the doom's own (STS-STORE-0194,
          // -0195 or -0196), logged by the barrier and carried here.
          return errorReply(29, { errorCode: doomed.code,
            realm: ourRealm(), sname: request.reqBody.sname,
            eText: 'the KDC could not complete this request; try again' });
        }
        const failed = barrier ? await barrier.commitAnswered(arrival)
                               : Object.assign([], { lost: [] });
        const lost = /** @type {any} */ (failed).lost || [];
        if (lost.length) {
          // A VALUE THE STORE DROPPED (#1590's smaller option): permanent,
          // so KRB_ERR_GENERIC (60), which MIT's and Heimdal's clients do
          // not retry. KDC_ERR_SVC_UNAVAILABLE (29) would have them send
          // the same request, and meet the same drop, in a loop.
          log.error(errorCodes.tag('STS-STORE-0183') + 'krb5: ' +
                    (isAs ? 'an AS-REQ' : 'a TGS-REQ') + ' wrote a value ' +
                    'the store can never hold, which was dropped (' +
                    lost.join('; ') + '); it is answered KRB_ERR_GENERIC ' +
                    'instead of its reply.');
          log.debug("Leaving the answer. A value it wrote was dropped.");
          return errorReply(60, { errorCode: 'STS-STORE-0183',
            realm: ourRealm(), sname: request.reqBody.sname,
            eText: 'the KDC could not store what this request changed' });
        }
        if (failed.length) {
          log.error(errorCodes.tag('STS-KRB-0259') + 'krb5: ' +
                    (isAs ? 'an AS-REQ' : 'a TGS-REQ') + ' changed the ' +
                    'store and the commit of that change failed (' +
                    failed.join('; ') + '); it is answered ' +
                    'KDC_ERR_SVC_UNAVAILABLE instead of its reply. The ' +
                    'change is still in memory, and the store\'s own ' +
                    'retry writes it once the store answers again.');
          log.debug("Leaving the answer. Its commit failed.");
          return errorReply(29, { errorCode: 'STS-KRB-0259',
            realm: ourRealm(), sname: request.reqBody.sname,
            eText: 'the KDC could not complete this request; try again' });
        }
        log.debug("Leaving the answer.");
        return reply;
      });
    }
    log.info('krb5: received ' + identified.name + ', which is not a request ' +
                                                   'a KDC answers');
    log.debug("Leaving handleMessage().");
    return errorReply(40, { errorCode: 'STS-KRB-0047',
      eText: identified.name + ' is not a request this KDC answers' });
  } catch (e) {
    log.warn('krb5: could not handle the message: ' + (e.stack || e.message));
    log.debug("Leaving handleMessage().");
    // KRB_ERR_GENERIC with the reason in e-text, which is where a KDC says what
    // it actually objected to.
    return errorReply(60, { errorCode: 'STS-KRB-0048',
      eText: 'could not decode the request: ' + e.message });
  }
}

// ---------------------------------------------------------------------------
// PORT 88 IS ANSWERED IN A REQUEST WORKER (2026-10-07, rcbj's decision).
//
// The front process owns every listener this service has and node runs them
// all on one thread, so every AS-REQ and TGS-REQ on TCP and UDP 88 — string-
// to-key, the PAC's signatures, PKINIT's Diffie-Hellman, the risk assessment
// — was work on the one event loop every socket shares. And it was answered
// from the FRONT process's copy of the store, which learns of a worker's
// write through the change log: `sts_kerberos_signout` in single-node had a
// sign-in's principal row written here and a global logout answered 3 s later
// by a worker that had not received it, so the logout stamped nothing
// (STS-LOGOUT-0007, "ended 0 of 1") and the old TGT was honoured.
//
// So the socket and the framing stay here — the TCP length prefix, the
// datagram, the reply written back — and each complete message is the
// request pool's OPERATION `krb5.message`, LDAP's arrangement
// (`ldap/ldap_server.js`, `throughTheRequestPool()`) and SPIFFE's
// (`spiffe/spiffe_grpc.ts`, `dispatchUnary()`). A worker runs the SAME
// `handleMessage()` MS-KKDCP has run in workers since the pool dispatched
// HTTP, so nothing the KDC holds is new to a worker: the principal database,
// the krbtgt keys, FAST's cookie and PKINIT's freshness token (both sealed
// under the krbtgt key, so any process opens them), the OTP step (a cluster
// counter), the PKINIT AuthPack and the acceptor's Authenticator (cluster
// claims). **`runOperation()` puts it through the read barrier**, which is
// what orders a KDC write after the HTTP write before it and before the HTTP
// read after it; with both ends in workers, that is the whole fix, and the
// front process no longer waits for anything (`catchUpWithWorkers()` runs
// only where there is no worker to give the message to).
//
// WHAT CROSSES, AND WHY THAT IS ALL OF IT. `handleMessage()` reads exactly
// one thing off the socket — nothing — and the AMBIENT AUDIT SOURCE, which
// `startTcp()` and `startUdp()` enter around each message so that every row
// it causes names the client (2026-09-18), and which #499's risk assessment
// reads as the sign-in's address. A worker has no socket, so the address
// crosses beside the bytes and the worker enters the same source. The
// transport and the port are carried for the worker's log line. **No realm
// crosses**: the sockets pass none, and the realm is chosen inside
// `handleMessage()` from the Kerberos realm NAME in the request (`routeOf()`),
// which is in the bytes.
//
// WHAT COMES BACK is the reply's bytes and its REFUSAL — the condition
// `errorReply()` hangs under a Symbol, which does not survive a structured
// clone. The front process puts it back on the reply, so `recordRawRefusal()`
// writes the transport's audit row exactly as it did.
//
// NO AFFINITY. A Kerberos message carries its own credential (a password-
// derived timestamp, a TGT, a certificate) and is answered on its own, which
// is the property the HTTP side's fanout list has; a TCP connection is a
// framing, not a session, and almost every client sends one message on it.
//
// NOT DISPATCHED is handled HERE, as it always was: no pool module (the
// parent project's in-process copies), `krb5` not named in `workers.dispatch`,
// or no worker ready — `runOperation()` answers `{ dispatched: false }` for
// all three.
//
// A WORKER THAT FAILS MID-MESSAGE IS NOT RETRIED HERE, LDAP's rule: it may
// already have written — a principal registered, an AuthPack spent, an OTP
// step consumed, a risk assessment recorded — and answering the same request
// again here would refuse the client's own retry as a replay or count it
// twice. The client is told KDC_ERR_SVC_UNAVAILABLE (29) (STS-KRB-0204),
// which MIT's and Heimdal's clients read as "this KDC did not answer" and
// retry, against the next KDC in their list or this one again.
//
// The require of the pool is LAZY and guarded: a process without it answers
// here, as before. (It was made lazy for the parent project's COPY set, an
// obligation until #1280 and history now.)
// ---------------------------------------------------------------------------
const MESSAGE_OPERATION = 'krb5.message';

function requestPool() {
  log.debug('Entering requestPool().');
  try {
    log.debug('Leaving requestPool().');
    return require('../common/request_pool');
  } catch (e) {
    log.debug('Caught in requestPool(): ' + ((e && e.message) || e));
    log.debug('Leaving requestPool(). No request pool here.');
    // A process with no pool module cannot dispatch, which is the ordinary
    // state of the parent project's in-process loaders of this file.
    return null;
  }
}

// What a worker is sent for one message: a function of its own so that a test
// drives the same shape the socket sends.
function messageRequest(bytes, transport, address, port) {
  log.debug('Entering messageRequest().');
  log.debug('Leaving messageRequest().');
  return {
    // A Buffer, and it arrives as a Uint8Array that `worker_channel.ts`
    // revives into one; `performMessage()` takes either.
    bytes: Buffer.from(bytes),
    transport: String(transport || ''),
    // THE CLIENT, as the socket saw it — with global.proxyProtocol on,
    // the address in the PROXY header (common/proxy_protocol.ts).
    address: String(address || ''),
    port: Number(port) || 0
  };
}

// The worker's half: the message answered inside the client's audit source,
// and the reply returned with the refusal its Symbol would not carry across.
function performMessage(args) {
  log.debug('Entering performMessage().');
  const a = args || {};
  const raw = a.bytes;
  const bytes = (raw && typeof raw.length === 'number')
    ? Buffer.from(raw) : Buffer.alloc(0);
  log.debug('krb5: a ' + (a.transport || '?') + ' message of ' + bytes.length +
            ' bytes from ' + (a.address || '?') + ':' + (a.port || '?') +
            ', answered in a request worker.');
  log.debug('Leaving performMessage().');
  return audit.withSource({ address: String(a.address || '') }, function () {
    return handleMessage(bytes);
  }).then(function (reply) {
    return { reply: Buffer.from(reply), refusal: refusalOf(reply) };
  });
}

// The front process's half, turned back into what `handleMessage()` answers:
// a reply carrying its refusal under the Symbol. Null for an answer with no
// reply in it.
function replyFromResult(result) {
  log.debug('Entering replyFromResult().');
  const raw = result && result.reply;
  if (!raw || typeof raw.length !== 'number' || !raw.length) {
    log.debug('Leaving replyFromResult(). No reply.');
    return null;
  }
  const reply = Buffer.from(raw);
  if (result.refusal && typeof result.refusal === 'object') {
    Object.defineProperty(reply, REFUSAL, {
      enumerable: false, configurable: true, value: result.refusal
    });
  }
  log.debug('Leaving replyFromResult().');
  return reply;
}

// What a socket's complete message comes to once no router has placed it
// elsewhere (`answerFromSocket()`, below), and what `answerMessage()` runs
// for a message another cell relayed here. Resolves the reply bytes, never
// rejects: a failure is a KRB-ERROR the client can act on.
async function answerSocketMessage(bytes, transport, address, port) {
  log.debug('Entering answerSocketMessage(). transport=' + transport);
  const pool = requestPool();
  if (!pool || typeof pool.runOperation !== 'function') {
    log.debug('Leaving answerSocketMessage(). Answered here: no pool.');
    return handleMessage(bytes);
  }
  let answer = null;
  try {
    answer = await pool.runOperation(MESSAGE_OPERATION,
      messageRequest(bytes, transport, address, port));
  } catch (e) {
    log.debug('Caught in answerSocketMessage(): ' + ((e && e.message) || e));
    log.error(errorCodes.tag('STS-KRB-0204') + 'krb5: a request worker ' +
              'failed a ' + transport + ' message from ' + (address || '?') +
              ': ' + String((e && e.message) || e).replace(/\.$/, '') +
              '. The client is told ' +
              'KDC_ERR_SVC_UNAVAILABLE rather than having it answered here, ' +
              'because a worker that failed part way through may already ' +
              'have written.');
    log.debug('Leaving answerSocketMessage(). The worker failed.');
    return errorReply(29, { errorCode: 'STS-KRB-0204',
      eText: 'the KDC could not complete this request; try again' });
  }
  if (!answer || !answer.dispatched) {
    log.debug('Leaving answerSocketMessage(). Answered here: not ' +
              'dispatched.');
    return handleMessage(bytes);
  }
  const reply = replyFromResult(answer.result);
  if (!reply) {
    log.error(errorCodes.tag('STS-KRB-0205') + 'krb5: a request worker ' +
              'answered a ' + transport + ' message from ' +
              (address || '?') + ' with no reply bytes. The client is told ' +
              'KDC_ERR_SVC_UNAVAILABLE.');
    log.debug('Leaving answerSocketMessage(). No reply from the worker.');
    return errorReply(29, { errorCode: 'STS-KRB-0205',
      eText: 'the KDC could not complete this request; try again' });
  }
  log.debug('Leaving answerSocketMessage(). Answered by a worker.');
  return reply;
}

// ---------------------------------------------------------------------------
// THE MESSAGE ROUTER: A PORT-88 MESSAGE ANSWERED IN ITS CLIENT'S HOME CELL
// (#98, #588, 2026-10-12).
//
// In a service deployed as cells a person's keys, disabled flag, second
// factor, PAC facts and sign-out instant are all in their HOME cell
// (`kerberos/CLAUDE.md`, *Cells*), and MS-KKDCP has relayed a request there
// since 2026-09-28 (`krb5_home.ts`'s `POST /KdcProxy`, ahead of ours). The
// raw sockets had no such seam: a traveller whose packets reached a visiting
// cell's port 88 was answered THERE — an unknown principal in product, a
// freshly made one in development. This is the seam.
//
// `setMessageRouter(fn)` installs one function that both sockets ask before
// they answer a complete message themselves:
//
//   fn(bytes, { transport: 'tcp' | 'udp', peer: { address, port } })
//
// It may answer
//   * a Buffer (or Uint8Array) — the reply, written and framed by the socket
//     exactly as one this module made: the TCP length prefix, and on UDP
//     RFC 4120 section 7.2.1's size limit, so an oversized RELAYED reply is
//     KRB_ERR_RESPONSE_TOO_BIG and the client retries over TCP, as it would
//     have for one made here (rcbj's decision on #588); a refusal it carries
//     under this module's Symbol is recorded on the transport's audit row;
//   * `{ reply, refusal }` — the same, with the refusal carried in the clear
//     because it crossed a process boundary (a structured clone, or JSON
//     from another cell) that drops a Symbol; `replyFromResult()` puts it
//     back, the very function a worker's answer goes through;
//   * null (or an empty reply) — go on, and the message is answered here as
//     it always was.
// A router that THROWS is logged (STS-KRB-0206) and the message is answered
// here: a placement that failed must not leave a client waiting for a reply
// that never comes, and the KDC's own answer is what it got before this seam.
//
// THE ROUTER IS NOT THIS FILE'S, ON PURPOSE. Placement is a concern of
// cells and this file knows nothing of them, so it requires nothing new:
// `krb5_home.ts` installs the router from outside
// (`common/protocol_stack.ts`, right after requiring this file), and only in
// a service deployed as cells. (Requiring nothing new was first an
// obligation to the parent project's tests-image COPY closure, until #1280;
// that is history now.) With no router — single-cell mode, and every
// in-process loader of this file — `answerFromSocket()` calls
// `answerSocketMessage()` and nothing else, byte for byte what the sockets
// did before. No realm is passed, because the sockets have none: `routeOf()`
// chooses it from the Kerberos realm NAME in the bytes, at home as here.
//
// `answerMessage(bytes, transport, client)` is the other half: what a socket
// would answer for a message, with no socket — the home cell runs it for a
// request another cell relayed. It is `answerSocketMessage()` (the request
// pool, else `handleMessage()`) inside the client's audit source, so a
// relayed message is answered by the SAME code, in a worker where there is
// one, and every row it causes names the client the visiting cell saw. It
// never asks the router: a relayed message is answered where it was sent, one
// hop (`common/cell_channel.ts`).
// ---------------------------------------------------------------------------
let messageRouter = null;

function setMessageRouter(fn) {
  log.debug('Entering setMessageRouter().');
  if (fn !== null && fn !== undefined && typeof fn !== 'function') {
    log.debug('Leaving setMessageRouter(). Not a function.');
    throw new TypeError('krb5: setMessageRouter() takes a function or null.');
  }
  messageRouter = fn || null;
  log.debug('Leaving setMessageRouter(). ' +
            (messageRouter ? 'Installed.' : 'Cleared.'));
}

// What a router answered, as a reply a socket writes; null to go on.
function routedReply(answer) {
  log.debug('Entering routedReply().');
  if (answer === null || answer === undefined) {
    log.debug('Leaving routedReply(). Not routed.');
    return null;
  }
  if (answer instanceof Uint8Array) {
    // Returned as it is, not copied: a copy would drop the refusal a reply
    // made by errorReply() carries under its Symbol.
    log.debug('Leaving routedReply(). Bytes.');
    return answer.length ? answer : null;
  }
  log.debug('Leaving routedReply(). A result.');
  return replyFromResult(answer);
}

// What a socket calls for one complete message: the router first, where one
// is installed, and then `answerSocketMessage()`. Resolves the reply bytes,
// never rejects.
async function answerFromSocket(bytes, transport, address, port) {
  log.debug('Entering answerFromSocket(). transport=' + transport);
  const router = messageRouter;
  if (!router) {
    log.debug('Leaving answerFromSocket(). No router.');
    return answerSocketMessage(bytes, transport, address, port);
  }
  let reply = null;
  try {
    reply = routedReply(await router(bytes, {
      transport: transport,
      peer: { address: String(address || ''), port: Number(port) || 0 }
    }));
  } catch (e) {
    log.error(errorCodes.tag('STS-KRB-0206') + 'krb5: the message router ' +
              'failed on a ' + transport + ' message from ' +
              (address || '?') + ': ' +
              String((e && e.message) || e).replace(/\.$/, '') +
              '. The message is answered here.');
    reply = null;
  }
  if (reply) {
    log.debug('Leaving answerFromSocket(). Answered by the router.');
    return reply;
  }
  log.debug('Leaving answerFromSocket(). Answered here.');
  return answerSocketMessage(bytes, transport, address, port);
}

// A message with no socket — see the header above. `client` is
// `{ address, port }` as the socket that received it saw them.
function answerMessage(bytes, transport, client) {
  log.debug('Entering answerMessage(). transport=' + transport);
  const c = client || {};
  const message = (bytes && typeof bytes.length === 'number')
    ? Buffer.from(bytes) : Buffer.alloc(0);
  log.debug('Leaving answerMessage().');
  return audit.withSource({ address: String(c.address || '') }, function () {
    return answerSocketMessage(message, String(transport || 'tcp'),
                               c.address, c.port);
  });
}

// ---------------------------------------------------------------------------
// AND THE REGISTRATION ON THE WORKER SIDE, ONLY IN A WORKER.
//
// `spiffe_grpc.ts`'s `registerWorkerMethod()` carries the argument and the
// test it cost: requiring `common/request_worker.ts` pulls
// `common/service_state.ts` in at module scope, and in any other process that
// is half the service's start-up machinery loaded for a table nothing reads.
// (Reaching the parent project's in-process copies of this file, which never
// set `STS_REQUEST_WORKER`, was an obligation until #1280.) The require runs
// at the foot of this file, at load, which in a worker is
// `protocol_stack.ts`'s require of it; idempotent, because `register()`
// throws on a second registration.
// ---------------------------------------------------------------------------
function registerWorkerOperation() {
  log.debug('Entering registerWorkerOperation().');
  if (!process.env.STS_REQUEST_WORKER) {
    log.debug('Leaving registerWorkerOperation(). Not a request worker.');
    return false;
  }
  let worker = null;
  try {
    worker = require('../common/request_worker');
  } catch (e) {
    log.debug('Caught in registerWorkerOperation(): ' +
              ((e && e.message) || e));
    log.debug('Leaving registerWorkerOperation(). No worker module.');
    return false;
  }
  if (!worker || typeof worker.register !== 'function' ||
      (worker.OPERATIONS && worker.OPERATIONS.has(MESSAGE_OPERATION))) {
    log.debug('Leaving registerWorkerOperation(). Nothing to do.');
    return false;
  }
  worker.register(MESSAGE_OPERATION, performMessage);
  log.debug('Leaving registerWorkerOperation(). Registered.');
  return true;
}

// ---------------------------------------------------------------------------
// The listeners.
// ---------------------------------------------------------------------------
function startTcp(port) {
  log.debug('Entering startTcp().');
  const server = net.createServer(function (socket) {
    let buffer = Buffer.alloc(0);
    // THE CLIENT'S ADDRESS, read off the socket — which, with
    // global.proxyProtocol on, `common/proxy_protocol.ts` (installed from
    // server.js, so this file gains no require) has already set to the
    // address in the PROXY header rather than the load balancer's.
    const peer = (socket.remoteAddress || '?') + ':' +
                 (socket.remotePort || '?');
    log.debug('krb5: a TCP connection from ' + peer);
    socket.on('error', function (err) {
      // A client that disappears mid-exchange is ordinary, not exceptional. An
      // unhandled 'error' on a socket takes the whole process down.
      log.debug('krb5: TCP socket error: ' + err.message);
    });
    // EVERY AUDIT ROW THIS CONNECTION CAUSES NAMES ITS CLIENT (2026-09-18):
    // the AS-REQ's `authentication` row is written by `admin_stats.js`, which
    // is handed no socket, so each chunk is handled inside an audit source
    // naming the peer (`common/audit.js`, `withSource()`). No require is
    // added — `audit` was already one.
    socket.on('data', function (chunk) {
      audit.withSource({ address: socket.remoteAddress || '' }, function () {
        buffer = Buffer.concat([buffer, chunk]);
        if (buffer.length > maxRequestBytes()) {
          log.warn('krb5: a TCP client at ' + peer + ' sent more than ' +
                   maxRequestBytes() +
                   ' bytes (krb5.maxRequestBytes); closing');
          audit.failure('STS-KRB-0049', {
            protocol: 'Kerberos', channel: 'kerberos',
            target: 'KDC TCP ' + port,
            summary: 'a TCP request to the KDC exceeded krb5.maxRequestBytes ' +
                     'and the connection was closed',
            outcome: 'refused'
          });
          socket.destroy();
          return;
        }
        if (buffer.length < 4) return;
        const declared = buffer.readUInt32BE(0);
        if (declared & 0x80000000) {
          log.warn('krb5: a TCP client at ' + peer + ' sent a length prefix ' +
                   'with the reserved top bit set; closing');
          audit.failure('STS-KRB-0050', {
            protocol: 'Kerberos', channel: 'kerberos',
            target: 'KDC TCP ' + port,
            summary: 'a TCP request to the KDC carried a length prefix with ' +
                     'the reserved top bit set and the connection was closed',
            outcome: 'refused'
          });
          socket.destroy();
          return;
        }
        if (buffer.length < 4 + declared) return;
        const message = buffer.subarray(4, 4 + declared);
        buffer = buffer.subarray(4 + declared);
        // Answered in the client's home cell where a router places it
        // there, else in a request worker where there is one — see
        // answerFromSocket() and answerSocketMessage() above; the framing
        // stays here.
        answerFromSocket(message, 'tcp', socket.remoteAddress,
                         socket.remotePort).then(function (reply) {
          const framed = Buffer.alloc(4 + reply.length);
          framed.writeUInt32BE(reply.length, 0);
          Buffer.from(reply).copy(framed, 4);
          socket.write(framed);
          recordRawRefusal(reply, 'TCP');
        }).catch(function (e) {
          // handleMessage catches its own errors; this is the last resort, and
          // it must still answer rather than leave the client waiting.
          log.error(errorCodes.tag('STS-KRB-0051') +
                    'krb5: failed to build a reply: ' +
                    (e.stack || e.message));
          socket.destroy();
        });
      });
    });
  });
  server.on('error', /** @param {any} err */ function (err) {
    log.error(errorCodes.tag('STS-KRB-0052') +
      'krb5: the TCP listener on port ' + port + ' failed: ' + err.message +
      (err.code === 'EACCES'
        ? ' — port 88 is privileged. Set KRB5_KDC_PORT to something above ' +
          '1024 for a host run, and add that port to the api\'s ' +
          'krb5AllowedPorts or the relay will refuse to reach it.'
        : ''));
  });
  server.listen(port, listenHost(), function () {
    // The BOUND port, not the requested one: asked for 0 the OS picks, and
    // logging the request would print "listening on TCP 0".
    log.info('krb5: KDC listening on TCP ' +
             (/** @type {any} */ (server.address())).port + ' for ' +
        'realm ' + ourRealm());
  });
  log.debug('Leaving startTcp().');
  return server;
}

function startUdp(port) {
  log.debug('Entering startUdp().');
  // udp6 for an IPv6 bind address: a udp4 socket cannot bind '::', and
  // global.host is where the address comes from now.
  const socket = dgram.createSocket(listenHost().indexOf(':') >= 0 ? 'udp6' :
                                    'udp4');
  socket.on('error', function (err) {
    log.error(errorCodes.tag('STS-KRB-0053') +
              'krb5: the UDP listener on port ' + port +
              ' failed: ' + err.message);
  });
  // The datagram's sender on every audit row it causes — see startTcp().
  socket.on('message', function (message, rinfo) {
    audit.withSource({ address: rinfo.address }, function () {
      answerFromSocket(message, 'udp', rinfo.address,
                       rinfo.port).then(function (reply) {
        // A real KDC answers KRB_ERR_RESPONSE_TOO_BIG when its reply will not
        // fit in a datagram, and a client then retries over TCP. Reproducing
        // that is worth more than sending an oversized datagram, because the
        // retry is the behaviour a client has to get right. A reply another
        // cell made is held to the same limit (#588, rcbj's decision): the
        // client sees the same behaviour wherever its datagram landed.
        if (reply.length > udpMaxReplyBytes()) {
          log.info('krb5: the reply is ' + reply.length +
                   ' bytes, too big for UDP; answering ' +
                   'KRB_ERR_RESPONSE_TOO_BIG so the client ' +
                   'retries over TCP');
          const tooBig = errorReply(52, { errorCode: 'STS-KRB-0054',
            eText: 'the reply is ' + reply.length + ' bytes; retry over TCP' });
          recordRawRefusal(tooBig, 'UDP');
          return socket.send(Buffer.from(tooBig), rinfo.port, rinfo.address);
        }
        socket.send(Buffer.from(reply), rinfo.port, rinfo.address);
        recordRawRefusal(reply, 'UDP');
      }).catch(function (e) {
        log.error(errorCodes.tag('STS-KRB-0051') + 'krb5: failed to build a ' +
                                                   'UDP reply: ' +
                  (e.stack || e.message));
      });
    });
  });
  socket.bind(port, listenHost(), function () {
    log.info('krb5: KDC listening on UDP ' + socket.address().port + ' for ' +
        'realm ' + ourRealm());
  });
  log.debug('Leaving startUdp().');
  return socket;
}

// ---------------------------------------------------------------------------
// MS-KKDCP, the KDC Proxy: the same messages over HTTPS.
//
// Registered at require time like every other route here. It is how a domain
// controller behind a firewall gets reached in practice, and it costs almost
// nothing once the framing exists — the body is the TCP-framed message wrapped
// in a small DER envelope.
// ---------------------------------------------------------------------------
app.post('/KdcProxy', function (req, res) {
  log.debug('Entering POST /KdcProxy.');
  const body = req.body;
  if (!body || !body.length) {
    log.debug('Leaving POST /KdcProxy. Empty body.');
    errorCodes.mark(res, 'STS-KRB-0055');
    return res.status(HttpStatus.BAD_REQUEST).type('text/plain')
      .send('a KDC-PROXY-MESSAGE is ' +
                                                   'required');
  }
  let framed;
  try {
    // KDC-PROXY-MESSAGE ::= SEQUENCE { kerb-message [0] OCTET STRING, ... }
    const outer = asn1.readTlv(kbytes.toBytes(body), 0);
    const fields = asn1.readTaggedSequence(outer.value);
    framed = asn1.decOctetString(fields[0]);
  } catch (e) {
    log.warn('krb5: KdcProxy body does not decode: ' + e.message);
    log.debug('Leaving POST /KdcProxy. Undecodable.');
    errorCodes.mark(res, 'STS-KRB-0056');
    return res.status(HttpStatus.BAD_REQUEST).type('text/plain')
      .send('the KDC-PROXY-MESSAGE ' +
                                                   'does not ' +
                                                   'decode: ' + e.message);
  }
  if (framed.length < 4) {
    log.debug('Leaving POST /KdcProxy. Too short.');
    errorCodes.mark(res, 'STS-KRB-0057');
    return res.status(HttpStatus.BAD_REQUEST).type('text/plain')
      .send('the kerb-message is too ' +
                                                   'short to be framed');
  }
  const declared =
      (framed[0] << 24 | framed[1] << 16 | framed[2] << 8 | framed[3]) >>> 0;
  const message = framed.subarray(4, 4 + declared);
  // `req.realm` is set by app.js's first middleware ONLY for a path that
  // carried a realm prefix, which is exactly the distinction routeOf() needs:
  // /realm/acme/KdcProxy is pinned to acme, and a bare /KdcProxy routes by the
  // realm name in the request like the sockets do.
  handleMessage(message, { realm: req.realm || null }).then(function (reply) {
    const replyFramed = new Uint8Array(4 + reply.length);
    replyFramed[0] = (reply.length >>> 24) & 255;
    replyFramed[1] = (reply.length >>> 16) & 255;
    replyFramed[2] = (reply.length >>> 8) & 255;
    replyFramed[3] = reply.length & 255;
    replyFramed.set(reply, 4);
    const envelope = asn1.encSequence([asn1.encContext(0,
                                                       asn1.encOctetString(
                                                           replyFramed))]);
    log.debug('Leaving POST /KdcProxy. reply=' + reply.length + ' bytes');
    // A KRB-ERROR over MS-KKDCP is still an HTTP 200. Marking the response is
    // what makes the call log's ONE row for it a refusal carrying the KDC's
    // condition, rather than a success beside a second row from
    // audit.failure().
    const refusal = refusalOf(reply);
    if (refusal) {
      errorCodes.mark(res, refusal.code);
    }
    res.status(HttpStatus.OK).type('application/kerberos').send(Buffer
      .from(envelope));
  }).catch(function (e) {
    log.error('krb5: KdcProxy failed: ' + (e.stack || e.message));
    log.debug('Leaving POST /KdcProxy. Failed.');
    errorCodes.mark(res, 'STS-KRB-0051');
    // THE ERROR'S OWN TEXT STAYS IN THE LOG IN PRODUCT (ASVS 5.0.0 16.5.1),
    // as every other handler's does: it can name a file, a key or a row.
    res.status(HttpStatus.INTERNAL_SERVER_ERROR)
       .type('text/plain')
       .send(mode.hidesFailureDetail()
         ? 'the KDC could not answer.'
         : 'the KDC could not answer: ' + e.message);
  });
});

// `GET /krb5/principals`, a demonstration document listing this KDC's
// principals with the two shared development passwords, was DELETED by #595
// (rcbj's decisions on #591): `GET /admin-api/kerberos/principals` lists the
// same rows — `database`, from `principals.describeAll()` — and the account
// policy, behind the API's token and with no password in either mode.

// Start both listeners on ONE port.
//
// The subtlety is port 0. A real KDC is reached at a single port number over
// both transports — a client that fails over from UDP to TCP after
// KRB_ERR_RESPONSE_TOO_BIG sends the retry to the same place. Binding TCP and
// UDP independently with port 0 gives two DIFFERENT ephemeral ports, so the UDP
// listener silently becomes unreachable at the address anything else was told
// about. (Found by the parent project's tests/krb5_as_exchange.js, whose UDP
// case timed out against a KDC that was listening perfectly well on a port
// nobody knew.)
//
// So TCP binds first and UDP follows it onto whatever port it actually got.
// `whenReady` resolves once both are up, for a caller that needs to know.
function listen(port) {
  log.debug('Entering listen().');
  const requested = (port === undefined || port === null) ? KDC_PORT : port;
  const tcp = startTcp(requested);
  const result = { tcp: tcp, udp: null, port: requested };
  result.whenReady = new Promise(function (resolve, reject) {
    function bindUdp() {
      log.debug("Entering bindUdp().");
      const bound = tcp.address()
        ? (/** @type {any} */ (tcp.address())).port : requested;
      result.port = bound;
      result.udp = startUdp(bound);
      result.udp.once('listening', function () { resolve(result); });
      result.udp.once('error', reject);
      log.debug("Leaving bindUdp().");
    }
    if (tcp.listening) return bindUdp();
    tcp.once('listening', bindUdp);
    tcp.once('error', reject);
  });
  log.debug('Leaving listen().');
  return result;
}

// In a request worker, the table it answers `krb5.message` from — see
// registerWorkerOperation().
registerWorkerOperation();

// ---------------------------------------------------------------------------
// A TICKET THE SECURITY TOKEN SERVICE ISSUES AS A TOKEN (#658).
//
// WS-Trust's `wst:TokenType` and RFC 8693's `requested_token_type` may ask
// for a Kerberos token (the Web Services Security Kerberos Token Profile
// 1.1's AP-REQ), and the ticket inside it is THIS KDC's: the STS and the KDC
// are one process, so the ticket is sealed here, with the keys and the PAC
// builder every other ticket of this realm goes through — not by a second
// ticket builder in `kerberos/krb5_tokens.ts`, which would be a second copy
// of what a ticket of this realm says. `krb5_tokens.ts` wraps what this
// returns in an Authenticator and an AP-REQ.
//
// WHAT IS DIFFERENT FROM A TGS-REQ, and why each is right:
//
//   * NO TGT IS PRESENTED. The subject proved themselves to the STS (a
//     UsernameToken, an assertion, a JWT, an earlier Kerberos token), and
//     the STS's issuance and delegation policies decided the exchange before
//     this is reached. This function decides nothing of the kind: it is
//     asked to seal a ticket already decided, which is the position the
//     KDC's own S4U2Self branch is in once the policy has answered.
//   * THE PAC IS BUILT FRESH from the principal database (`buildPacFor()`),
//     exactly as for a TGS-REQ whose client this KDC holds; a subject of
//     ANOTHER Kerberos realm has no account here, so their PAC is the one
//     their own token carried (`spec.carriedPac`, already SID-filtered on
//     arrival), re-signed for the target — the referral branch's rule.
//   * `S4U_DELEGATION_INFO` is written when the exchange was a DELEGATION
//     (`spec.delegationInfo`), naming the target and every party that acted,
//     in the order they acted — the record an S4U2Proxy ticket carries
//     (#489's syntax: `SPN@REALM`, or an application's identifier for a
//     party with no SPN, rcbj's decision D4 on #658).
//   * PRE-AUTHENT IS NOT SET. RFC 4120 section 2.2 says the flag reports the
//     client's INITIAL authentication; this ticket asserts an identity the
//     STS was shown, not an AS exchange this KDC verified. A service that
//     reads the flag is told the truth.
//   * FORWARDABLE only where the caller asks AND the subject is not
//     protected (`isProtected()`, [MS-SFU] 3.2.1's DelegationNotAllowed), as
//     the S4U2Proxy branch decides it; OK-AS-DELEGATE on the service's
//     `krb5TrustedForDelegation`, as every TGS-REP decides it.
//   * A ticket for `krbtgt/<another realm>` is a REFERRAL toward a trust
//     (#430), and its PAC is signed with the inter-realm key, server, KDC and
//     ticket signature alike, as `issueReferral()` signs one — the one key
//     the partner's KDC holds to check them with.
//
// NO REQUIRE WAS ADDED: every function this calls is in this file or in a
// module it already requires. (Keeping the parent project's COPY closure
// unchanged was an obligation until #1280.) `krb5_tokens.ts`, which calls
// this, is reached from WS-Trust and the token endpoint.
//
// `spec`: { client: { name, realm }, service: { name }, forwardable,
// forwarded, delegationInfo, carriedPac, lifetimeSeconds, etypes }.
// Answers `{ ok: true, ticket, sessionKey, flags, … }` or `{ ok: false,
// errorCode, reason }`.
// ---------------------------------------------------------------------------
async function mintTicket(spec) {
  log.debug('Entering mintTicket(). ' + (spec && spec.client &&
            (spec.client.name || []).join('/')) + ' for ' +
            (spec && spec.service && (spec.service.name || []).join('/')));
  const answeringRealm = ourRealm();
  const refuse = function (code, reason) {
    log.debug('Entering refuse().');
    log.info(errorCodes.tag(code) + 'krb5: no ticket was minted for the ' +
             'security token service: ' + reason);
    log.debug('Leaving refuse().');
    return { ok: false, errorCode: code, reason: reason };
  };
  const clientName = { type: msgs.NAME_TYPE.PRINCIPAL,
                       name: (spec.client.name || []).map(String) };
  const clientRealm = String(spec.client.realm || answeringRealm);
  const sname = { type: msgs.NAME_TYPE.SRV_INST,
                  name: (spec.service.name || []).map(String) };
  const isTgt = isTgtRequest(sname);
  const referral = isTgt && sname.name[1] !== answeringRealm;
  const service = principals.find(sname.name, answeringRealm);
  if (!service) {
    log.debug('Leaving mintTicket(). No such service.');
    return refuse('STS-KRB-0244', 'this realm (' + answeringRealm + ') ' +
                  'holds no principal ' + sname.name.join('/') + ', so ' +
                  'there is no key to seal a ticket for it with');
  }
  const offered = principals.supportedEtypes(service).filter(function (id) {
    return principals.etypePermitted(id);
  });
  const preference = spec.etypes && spec.etypes.length ? spec.etypes
                                                        : offered;
  let etype = null;
  for (const id of preference) {
    if (offered.indexOf(id) !== -1) {
      etype = id;
      break;
    }
  }
  if (etype === null) {
    log.debug('Leaving mintTicket(). No enctype.');
    return refuse('STS-KRB-0245', sname.name.join('/') + ' offers [' +
                  offered.join(', ') + '] and the request named [' +
                  (preference || []).join(', ') + ']');
  }
  let client = null;
  if (clientRealm === answeringRealm) {
    const clash = principals.userNameRefusal(clientName.name, clientRealm);
    if (clash) {
      log.debug('Leaving mintTicket(). The name is not one person\'s.');
      // error-code: none — the code is the refusal's own, STS-KRB-0282 or 0275
      return refuse(clash.errorCode, clash.eText);
    }
    const account = principals.accountRefusal(clientName.name, clientRealm);
    if (account && account.errorCode === 'STS-KRB-0272') {
      log.debug('Leaving mintTicket(). The directory cannot be read.');
      return refuse('STS-KRB-0272', account.eText);
    }
    if (account) {
      log.debug('Leaving mintTicket(). A disabled subject.');
      return refuse('STS-KRB-0246', clientName.name.join('/') + '@' +
                    clientRealm + ' is disabled');
    }
    const looked = principals.lookupUser(clientName.name, clientRealm);
    // A person whose keys were never derived — nobody needs their key for
    // this ticket, which nobody's password sealed — is the keyless record
    // PKINIT uses (`certificatePerson()`).
    client = looked.principal ||
      principals.certificatePerson(clientName.name, clientRealm);
    if (!client) {
      log.debug('Leaving mintTicket(). Nobody to issue for.');
      return refuse('STS-KRB-0247', 'this KDC holds no account for ' +
                    clientName.name.join('/') + '@' + clientRealm +
                    (looked.refusal ? ' (' + looked.refusal.eText + ')' : ''));
    }
  } else if (!spec.carriedPac) {
    log.debug('Leaving mintTicket(). A foreign subject with no PAC.');
    return refuse('STS-KRB-0248', clientName.name.join('/') + '@' +
                  clientRealm + ' is of another Kerberos realm and brought ' +
                  'no PAC of their own, and this KDC may not invent one');
  } else if (!pacNames(spec.carriedPac, clientName.name, clientRealm)) {
    // Whoever sent it, and whatever was asked of it on the way here.
    log.debug('Leaving mintTicket(). Another\'s PAC.');
    return refuse('STS-KRB-0284', 'the PAC brought for ' +
                  clientName.name.join('/') + '@' + clientRealm + ' does ' +
                  'not name them as its client');
  }
  const flags = [];
  if (spec.forwardable &&
      !krb5Delegation().isProtected(clientName.name, clientRealm)) {
    flags.push(msgs.TICKET_FLAG.FORWARDABLE);
  }
  if (spec.forwarded) {
    flags.push(msgs.TICKET_FLAG.FORWARDED);
  }
  if (!isTgt &&
      krb5Delegation().trustedForDelegation(sname.name, answeringRealm)) {
    flags.push(msgs.TICKET_FLAG.OK_AS_DELEGATE);
  }
  const at = now();
  const lifetime = Math.min(Number(spec.lifetimeSeconds) ||
                            ticketLifetimeSeconds(), ticketLifetimeSeconds());
  const authtime = spec.authtime instanceof Date ? spec.authtime : at;
  const endtime = kdcTime(lifetime);
  const profile = stsCrypto.krb5Etype(etype);
  const sessionKey = stsCrypto.krb5RandomBytes(profile.keyBytes);
  const serverKey = await principals.longTermKey(service, etype);
  const krbtgt = principals.find(['krbtgt', answeringRealm], answeringRealm);
  const krbtgtEtype = krbtgt ? principals.supportedEtypes(krbtgt)[0] : null;
  if (!krbtgt || krbtgtEtype === undefined || krbtgtEtype === null) {
    log.debug('Leaving mintTicket(). No krbtgt key.');
    return refuse('STS-KRB-0244', 'this realm (' + answeringRealm + ') ' +
                  'holds no krbtgt key to sign the PAC with');
  }
  const serverKeyObj = { etype: etype, key: serverKey };
  const kdcKey = referral ? serverKeyObj
    : { etype: krbtgtEtype,
        key: await principals.longTermKey(krbtgt, krbtgtEtype) };
  const encodeTicketPart = function (authorizationData) {
    log.debug('Entering encodeTicketPart().');
    log.debug('Leaving encodeTicketPart().');
    return msgs.encEncTicketPart({
      flags: flags,
      key: { etype: etype, key: sessionKey },
      crealm: clientRealm,
      cname: clientName,
      authtime: authtime,
      starttime: at,
      endtime: endtime,
      renewTill: null,
      authorizationData: authorizationData || null
    });
  };
  const spn = sname.name.join('/') + '@' + answeringRealm;
  let claims = null;
  let pacBytes;
  if (client) {
    claims = claimsForTicket({ username: clientName.name.join('/'),
                               isTgt: isTgt, spn: spn });
    pacBytes = await buildPacFor(client, {
      clientClaims: claims,
      authtime: authtime,
      clientRealm: clientRealm,
      serverKey: serverKeyObj,
      kdcKey: kdcKey,
      isTgt: isTgt,
      pacRequested: true,
      encodeTicketPart: encodeTicketPart
    });
  } else {
    pacBytes = spec.carriedPac;
  }
  if (spec.delegationInfo || referral || !client) {
    const placeholder = encodeTicketPart(kpac.wrapPacAsAuthorizationData(
      new Uint8Array([0])));
    pacBytes = await kpac.resignPac(pacForTarget(pacBytes, isTgt),
      Object.assign({
        serverKey: serverKeyObj,
        kdcKey: kdcKey,
        includeTicketSignature: !isTgt || referral,
        includeExtendedKdcSignature: !isTgt,
        ticketBytes: placeholder
      }, spec.delegationInfo ? { delegationInfo: spec.delegationInfo } : {}));
  }
  const encTicketPart = encodeTicketPart(
    kpac.wrapPacAsAuthorizationData(pacBytes));
  const ticket = {
    realm: answeringRealm,
    sname: sname,
    encPart: {
      etype: etype,
      kvno: service.kvno,
      cipher: await stsCrypto.krb5Encrypt(profile.id, serverKey,
                                    stsCrypto.KRB5_KEY_USAGE.KDC_REP_TICKET,
                                    encTicketPart)
    }
  };
  stats.recordTicket(isTgt ? 'TGT' : 'service ticket', {
    client: clientName.name.join('/') + '@' + clientRealm,
    realm: answeringRealm,
    service: sname.name.join('/'),
    etype: profile.name,
    expiresAt: endtime.getTime(),
    claimSet: claims ? 'kerberos-pac' : '',
    username: clientName.name.join('/'),
    pacClaims: claims ? claims.count : 0
  });
  log.info('krb5: minted a ' + (isTgt ? 'TGT' : 'service ticket') + ' for ' +
           clientName.name.join('/') + '@' + clientRealm + ' to ' + spn +
           ' for the security token service (' + profile.name +
           (spec.delegationInfo ? ', with S4U_DELEGATION_INFO' : '') + ')');
  log.debug('Leaving mintTicket().');
  return {
    ok: true,
    ticket: ticket,
    sessionKey: { etype: etype, key: sessionKey },
    flags: msgs.ticketFlagNames(flags),
    flagBits: flags.slice(),
    authtime: authtime,
    starttime: at,
    endtime: endtime,
    crealm: clientRealm,
    cname: clientName,
    sname: sname,
    realm: answeringRealm
  };
}

module.exports = {
  listen: listen,
  handleMessage: handleMessage,
  // #658: a ticket sealed for the security token service, decided there.
  mintTicket: mintTicket,
  // PORT 88'S OPERATION SEAM (2026-10-07), exported for
  // tests/kerberos_worker_operation.js and for nothing else in the service:
  // the sockets call answerSocketMessage() and a worker reaches
  // performMessage() through the table registerWorkerOperation() filled.
  MESSAGE_OPERATION: MESSAGE_OPERATION,
  messageRequest: messageRequest,
  performMessage: performMessage,
  answerSocketMessage: answerSocketMessage,
  registerWorkerOperation: registerWorkerOperation,
  refusalOf: refusalOf,
  // THE CELLS SEAM (#588): `kerberos/krb5_home.ts` installs the router and
  // answers a relayed message with answerMessage(); errorReply() is how it
  // refuses one it cannot place (a home unreachable, a hard geofence).
  setMessageRouter: setMessageRouter,
  answerMessage: answerMessage,
  answerFromSocket: answerFromSocket,
  errorReply: errorReply,
  KDC_PORT: KDC_PORT,
  // The Kerberos realm of the AMBIENT trust realm — a getter since 2026-09-15,
  // for `krb5_principals.js`'s reason.
  get REALM() {
    log.debug("Entering REALM().");
    log.debug("Leaving REALM().");
    return ourRealm();
  },
  clockSkewSeconds: clockSkewSeconds,
  // The offset the KDC's clock runs at, as the mode lets `krb5.clockOffset`
  // be: what `/krb5/principals` published until #595 deleted it, for a
  // reader in a realm that was not served that demonstration (#585).
  clockOffsetSeconds: clockOffsetSeconds
};
