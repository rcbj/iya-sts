// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: tlsfuzzer_kit.js
//
// ===========================================================================
// TLSFUZZER AGAINST THIS SERVICE'S THREE TLS LISTENERS (#212, 2026-09-26).
//
// Not a job. `sts_tlsfuzzer.js` (the main port and LDAPS 636 of a running
// stack) and `tests/tlsfuzzer_debugger.js` (the debugger's listener, which no
// test stack binds) run the same PLAN below through this file.
//
// tlsfuzzer (GPL-2.0) and tlslite-ng (LGPL-2.1) are fetched at pinned
// commits into the tests image by tests/tlsfuzzer/build-tlsfuzzer.sh and are
// never vendored; STS_TLSFUZZER_DIR names where they are (/opt/tlsfuzzer).
// Every script runs UNMODIFIED through tests/tlsfuzzer/sts_adapter.py, which
// answers three facts about the far end no script can be told on its command
// line — each argued in its header:
//
//   --client-cert-request  the main port and the debugger ASK for a client
//                          certificate and require none;
//   --ldap                 LDAPS speaks LDAP, so "GET / HTTP/1.0" becomes an
//                          LDAP bind of the same length;
//   --tls12-aead           TLS 1.2 is BCP 195's ECDHE AES-GCM and nothing
//                          else, so a TLS 1.2 script's default suites (RSA
//                          key exchange, CBC) are swapped for it. The suite
//                          is ECDHE-RSA when the listener's certificate is
//                          RSA, and ECDHE-ECDSA when it is ECDSA (#321):
//                          --server-key ec, set from the certificate the
//                          listener presented;
//   --retarget-sigalgs     on an ECDSA listener only, for the entries that
//                          carry `retargetSigAlgs` (#1303): the script's
//                          own RSA signature schemes are boilerplate, and
//                          each becomes the ECDSA scheme of the same hash,
//                          entry for entry.
//
// THE PLAN IS EVERY SCRIPT tlsfuzzer SHIPS, EACH ONE OF THREE THINGS:
//
//   * RUN, with the arguments that fit this service (its groups, signature
//     algorithms, ticket count, whether the listener staples OCSP: #2265),
//     and every probe that does not pass named with -x (expected to fail,
//     with the alert it must fail with: -X) or -e (not run) and the
//     REASON — `design` (a choice this service made and documents),
//     `openssl` (Node/OpenSSL behaviour this service cannot
//     change) or `tool` (the probe cannot be pointed at this service). A
//     probe marked -x that passes fails the script (XPASS), so a behaviour
//     that changes cannot go unnoticed;
//   * NOT APPLICABLE, with the reason: the script tests a feature this
//     service does not offer at all (CBC, RSA key exchange, finite-field
//     DHE, heartbeat, PSK, an echo server's replies), it needs a server
//     certificate of the other key (#321 — RSA is what this service issues,
//     and a supplied ECDSA certificate selects the other plan), or it
//     measures TIMING, which needs a quiet dedicated host and a packet
//     capture;
//   * RUN AS A REFUSAL, where the whole script is an attack or a version
//     this service must refuse (SSLv2, export suites, TLS 1.0 and 1.1).
//
// A script passes when it exits 0 with FAIL: 0 and XPASS: 0 in its summary.
// ===========================================================================

const childProcess = require("child_process");
const fs = require("fs");
const nodeCrypto = require("crypto");
const path = require("path");
const tls = require("tls");
const serviceTrust = require("../tools/service_trust.js");

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, for the reason tests/protocol/wait_for.js gives.
  appconfigProblem = e;
  appconfig = {};
}

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "tlsfuzzer_kit",
                                level: appconfig.LOG_LEVEL ||
                                       process.env.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

const TLSFUZZER_DIR = process.env.STS_TLSFUZZER_DIR || "/opt/tlsfuzzer";
const ADAPTER = path.join(__dirname, "..", "tlsfuzzer", "sts_adapter.py");

// What each listener is, to the adapter.
const LISTENERS = {
  main: { flags: ["--client-cert-request"], requestsCertificate: true,
          label: "the main HTTPS port" },
  ldaps: { flags: ["--ldap"], requestsCertificate: false,
           label: "LDAPS 636" },
  debugger: { flags: ["--client-cert-request"], requestsCertificate: true,
              label: "the debugger's listener" }
};

// ---------------------------------------------------------------------------
// WHY A PROBE MAY FAIL, ONCE EACH. Every exception below names one of these
// and says which kind it is: DESIGN (a choice this service made, documented
// in tls/CLAUDE.md and docs/tls.md), OPENSSL (Node/OpenSSL behaviour this
// service cannot change — recorded on #212 with the evidence) or TOOL (the
// probe cannot be pointed at this service as written).
// ---------------------------------------------------------------------------
const WHY = {
  oldVersion: { why: "design", reason: "tls.minVersion is TLS 1.2 (BCP " +
    "195; RFC 8996 deprecates TLS 1.0 and 1.1), so an SSL 3.0, TLS 1.0 or " +
    "TLS 1.1 handshake is refused, with protocol_version (or " +
    "handshake_failure where the hello offers nothing else in common)" },
  renegotiation: { why: "design", reason: "TLS 1.2 renegotiation is " +
    "refused on every listener (SSL_OP_NO_RENEGOTIATION, #212): OpenSSL " +
    "answers a renegotiating ClientHello with a no_renegotiation warning; " +
    "test-renegotiation-disabled holds the refusal" },
  // #507: since tls.sessionCacheSize went to 2048 (2026-10-07) a session
  // ID IS resumed on the listener that made it, so these exceptions are
  // the cluster mode's only: the balancer may put the resumption on the
  // other node, whose cache never saw the session.
  sessionCache: { why: "design", reason: "the cluster mode only: this " +
    "service's session-ID cache (#429) is per listener and per PROCESS, " +
    "sized by sessionCacheSize (2048), so a session ID offered to the " +
    "other node is not resumed and that node answers with a full " +
    "handshake; on one node the session is resumed, and resumption works " +
    "everywhere through session tickets (test-session-ticket-resumption, " +
    "and TLS 1.3 PSK)" },
  // #703 (#407). Seen when the cache resumes the session and the HTTP/2
  // preface reaches the script before its close_notify is answered, which
  // is a race: the script sends that alert straight after its Finished. A
  // bare node http2 server with a session-ID cache loses it every time;
  // the memory-mode run of the build that found it passed, single-node's
  // did not. An exception not seen is reported and fails nothing.
  h2Preface: { why: "tool", reason: "the resumed handshake selects h2 — " +
    "RFC 7301 section 3.1: ALPN establishes a property of the connection, " +
    "not the session, so a resumption negotiates it afresh and the " +
    "earlier http/1.1 is irrelevant — and RFC 9113 section 3.4 makes the " +
    "server's SETTINGS frame the first thing it sends on an HTTP/2 " +
    "connection, without waiting for the client's preface; the script " +
    "expects a close_notify answer and nothing before it, so the SETTINGS " +
    "record is an \"unexpected message\". Not TLS 1.3's rule (RFC 8446 " +
    "section 4.2.11 holds only 0-RTT data to the original ALPN): this is " +
    "a TLS 1.2 resumption with no early data" },
  noFfdhe: { why: "design", reason: "tls.groups offers no finite-field " +
    "group (#212): ffdhe2048 and up are an order of magnitude slower than " +
    "any curve, and every TLS 1.3 client offers a curve" },
  noSha1: { why: "design", reason: "tls.signatureAlgorithms has no SHA-1 " +
    "scheme (RFC 9155), so a hello offering only SHA-1 signatures has " +
    "nothing to sign with" },
  noCcm: { why: "design", reason: "tls.ciphers is BCP 195's list; " +
    "TLS_AES_128_CCM_SHA256 and TLS_AES_128_CCM_8_SHA256 are not on it" },
  noDhe: { why: "design", reason: "TLS 1.2 is ECDHE AES-GCM alone " +
    "(BCP 195, RFC 9325 section 4.2): ECDHE-RSA when the listener's " +
    "certificate is RSA, ECDHE-ECDSA when it is ECDSA. With no curve in " +
    "common there is no finite-field DHE or RSA key exchange to fall " +
    "back to, and handshake_failure is the answer" },
  rsaKey: { why: "openssl", reason: "the listener's key is rsaEncryption, " +
    "which cannot sign an rsa_pss_pss_* scheme (RFC 8446 section 4.2.3); " +
    "OpenSSL refuses with handshake_failure" },
  overflow: { why: "tool", reason: "the probe fills a length field to its " +
    "maximum, and the two extensions the adapter adds so that a TLS 1.2 " +
    "hello can negotiate ECDHE (signature_algorithms, supported_groups) " +
    "overflow it inside tlslite before anything is sent" },
  addedSigAlgs: { why: "tool", reason: "the probe sends a TLS 1.2 hello with " +
    "no signature_algorithms or supported_groups; the adapter adds both, " +
    "because this service's only TLS 1.2 key exchange is ECDHE, so the " +
    "probe tests something else" },
  sniParse: { why: "openssl", reason: "OpenSSL's server_name parsing: " +
    "node binds no SNICallback on these listeners, so a name is not " +
    "judged — OpenSSL continues the handshake for an unknown, empty or " +
    "control-character name (RFC 6066 section 3 allows continuing), and " +
    "answers malformed lists with decode_error or unrecognized_name where " +
    "tlsfuzzer expects illegal_parameter" },
  alertChoice: { why: "openssl", reason: "OpenSSL refuses the malformed " +
    "message with a different alert description from the one tlsfuzzer " +
    "expects (both abort the handshake)" },
  keyUpdateLazy: { why: "openssl", reason: "OpenSSL answers a KeyUpdate " +
    "with update_requested when it next WRITES, which RFC 8446 section " +
    "4.6.3 allows (\"prior to sending its next Application Data record\"); " +
    "the probe's request is incomplete, so the server writes nothing and " +
    "tlsfuzzer times out waiting. On LDAPS it depends on timing: seen in " +
    "one run of two" },
  noTicketAfterResumption: { why: "openssl", reason: "after a PSK " +
    "resumption node's OpenSSL sends no new NewSessionTicket (a full " +
    "handshake gets two); RFC 8446 section 4.6.1 makes tickets optional" },
  noPskKe: { why: "openssl", reason: "OpenSSL does not accept psk_ke " +
    "(resumption without (EC)DHE), which would give up forward secrecy; " +
    "it falls back to a full handshake" },
  secondHelloOrder: { why: "openssl", reason: "OpenSSL does not compare " +
    "the ORDER of the extensions in the ClientHello that answers a " +
    "HelloRetryRequest with the first one's; tlsfuzzer expects " +
    "illegal_parameter" },
  recordVersion: { why: "openssl", reason: "OpenSSL checks the " +
    "legacy_record_version of the records around a TLS 1.3 handshake " +
    "(tls13_validate_record_header: wrong version number) and aborts with " +
    "decode_error on the 0x0300 tlsfuzzer writes on its compatibility " +
    "ChangeCipherSpec — or closes before the alert reaches the client, as " +
    "the in-process debugger listener does; RFC 8446 section 5.1 says the " +
    "field MUST be ignored" },
  paddedRecord: { why: "openssl", reason: "OpenSSL takes a TLS 1.3 record " +
    "whose content plus padding exceeds 2^14 + 1 bytes (RFC 8446 section " +
    "5.4 asks for record_overflow), and waits for more of a padded " +
    "maximum-size Finished rather than refusing it" },
  pointFormats: { why: "openssl", reason: "OpenSSL accepts a TLS 1.2 " +
    "ECDHE key share in the hybrid point encoding and a client " +
    "ec_point_formats list without `uncompressed`, both of which RFC 8422 " +
    "section 5.1.2 excludes; it then waits for the rest of the handshake" },
  hybridPointMlkem: { why: "openssl", reason: "OpenSSL accepts the " +
    "ECDH half of a SecP256r1MLKEM768 or SecP384r1MLKEM1024 key share in " +
    "the hybrid point encoding (0x06/0x07); the hybrid-group draft " +
    "(draft-ietf-tls-ecdhe-mlkem) asks for the uncompressed point, and so " +
    "does tlsfuzzer. X25519MLKEM768, the default's first group, has no " +
    "point encoding to get wrong" },
  defaultCurve: { why: "openssl", reason: "a TLS 1.2 client that sends no " +
    "supported_groups is given OpenSSL's first configured curve (X25519, " +
    "tls.groups) where tlsfuzzer expects P-256" },
  legacyVersion: { why: "openssl", reason: "OpenSSL answers a TLS 1.3 " +
    "hello whose legacy_version is SSL 3.0 with handshake_failure where " +
    "tlsfuzzer expects protocol_version" },
  certAuthorities: { why: "design", reason: "the CertificateRequest " +
    "carries certificate_authorities (RFC 8446 section 4.2.4) naming the " +
    "anchors the client truststore holds — the service Root, so a client " +
    "can pick the certificate this service issued it (tls/CLAUDE.md)" },
  noSha224: { why: "design", reason: "tls.signatureAlgorithms has no " +
    "SHA-224 scheme (#212), so a hello offering only SHA-224, and a " +
    "CertificateVerify made or labelled with one, is refused" },
  noBrainpoolSig: { why: "design", reason: "brainpool is omitted from " +
    "tls.signatureAlgorithms by policy (#212), so a hello whose only " +
    "ECDSA scheme is a brainpool one is refused" },
  curveScheme: { why: "design", reason: "a TLS 1.3 ECDSA scheme names " +
    "the certificate's curve (RFC 8446 section 4.2.3). A supplied " +
    "certificate is one curve, and a scheme for another curve is " +
    "refused" },
  sha1Envelope: { why: "design", reason: "tls.signatureAlgorithms has no " +
    "SHA-1 scheme (RFC 9155): a CertificateVerify that NAMES one is refused " +
    "with illegal_parameter before its signature is checked, where " +
    "tlsfuzzer expects decrypt_error" },
  schemeBeforeSignature: { why: "openssl", reason: "OpenSSL checks the " +
    "signature scheme against the certificate's key type before it checks " +
    "the signature, so a scheme the key cannot use is illegal_parameter " +
    "where tlsfuzzer expects decrypt_error" },
  sslv2Hello: { why: "design", reason: "an SSLv2-compatible ClientHello " +
    "carries no extensions — no supported_groups, no " +
    "signature_algorithms — and this service's only TLS 1.2 key exchange " +
    "is ECDHE signed with SHA-2, so there is nothing to agree on" },
  emptySslv2: { why: "openssl", reason: "OpenSSL closes the connection " +
    "on an empty SSLv2-format record without sending an alert" },
  ticketAsPsk: { why: "openssl", reason: "OpenSSL answers a TLS 1.2 " +
    "session ticket presented as a TLS 1.3 PSK identity with decode_error; " +
    "RFC 8446 section 4.2.11 has the server ignore an identity it cannot " +
    "use and continue with a full handshake" },
  lateAlert: { why: "tool", reason: "the script waits a short " +
    "ExpectNoMessage timeout for the server's decode_error; when a busy " +
    "service (other lanes of the suite running beside it) sends the alert " +
    "after that, tlsfuzzer takes its no-message branch, and FlushMessageList " +
    "pops split_message's post-send hook as though it were a fragment and " +
    "fails before anything is judged. The same probe passes on a quiet " +
    "service (2026-09-26, memory mode)" },
  overflowClose: { why: "openssl", reason: "an oversized TLS 1.3 record " +
    "is refused either way: OpenSSL sends record_overflow and node closes " +
    "the socket, and on a busy service (other lanes beside it) the close can " +
    "reach the client before the alert does. Passes on a quiet service " +
    "(2026-09-26, memory mode)" },
  refusalCloseRace: { why: "openssl", reason: "a probe this service " +
    "refuses (the documented exception beside this one) is refused either " +
    "way: OpenSSL sends its fatal alert and node closes the socket, and on " +
    "a busy host the close can reach the client first. Seen on the " +
    "debugger listener with the suite's other lanes running, for the " +
    "SHA-224 probe (2026-09-26), the SHA-1 one (2026-09-27) and an invalid " +
    "KeyUpdate message type (2026-10-28)" },
  compression48Busy: { why: "openssl", reason: "the probe claims 48 " +
    "compression methods in a TLS 1.2 hello; every listener refuses it, " +
    "with decode_error on a quiet service (all 7930 probes of the script " +
    "pass alone on the main port, LDAPS and the debugger, 2026-10-05) and " +
    "with handshake_failure under a full suite run's load — the debugger " +
    "(cluster 2026-10-03, memory 2026-10-05) and LDAPS (single-node " +
    "2026-10-05). Refused either way; why the alert differs under load is " +
    "NOT established — plain OpenSSL and a node server with the listeners' " +
    "options both send decode_error. The script runs with -n 0 so the " +
    "probe is asked every run rather than when sampled" },
  levelZeroAlert: { why: "tool", reason: "the script's closing alert is " +
    "built with the DESCRIPTION as its level (AlertGenerator(" +
    "close_notify)), so it is sent with level 0; the directory keeps the " +
    "connection open, reads it, and answers illegal_parameter — correctly. " +
    "The main port's HTTP/1.0 server has closed the connection first" },
  nonNistCurveRefused: { why: "design", reason: "a client certificate " +
    "whose EC key is on a curve other than P-256/P-384/P-521 is refused " +
    "(#212): brainpool is omitted from the offered signature schemes by " +
    "policy, so the handshake fails in OpenSSL, and " +
    "refuseNonNistCurveCertificatesOn() closes any that gets through " +
    "(STS-TLS-0035)" },
  perNodeKey: { why: "design", reason: "the cluster mode only: each node's " +
    "listener presents a certificate over a key of its own " +
    "(tls/CLAUDE.md), and the balancer may put the script's second " +
    "connection on the other node; tlsfuzzer checks that connection's " +
    "signature against the key the first node presented, so it fails" },
  perNodeTicketKey: { why: "design", reason: "the cluster mode only: the " +
    "main port keeps a session-ticket key per node, where LDAPS shares one " +
    "(tls/session_tickets.ts). It asks for a client certificate, and a " +
    "session resumed on another node has no remembered chain there to " +
    "walk for revocation (common/revocation_status.js), so a ticket from " +
    "one node is not accepted by the other and the client makes a full " +
    "handshake: the script's resumption on the other node fails" },
  emptyAssignedExtension: { why: "openssl", reason: "the script's list " +
    "of unassigned extension ids is stale. Its first empty-extension " +
    "chunk is ids 2 through 4119, which includes extensions IANA has " +
    "since assigned and OpenSSL implements (compress_certificate, " +
    "ticket_request, delegated_credential and others) sent with an " +
    "empty body. RFC 8446 section 4.2 requires decode_error when an " +
    "implementation parses an extension whose body does not match; " +
    "later chunks are ids nobody has assigned and are ignored" },
  randomAssignedExtension: { why: "openssl", reason: "the same stale " +
    "range, on the random-payload probe: ids 2 through 1047 include " +
    "extensions IANA has since assigned (compress_certificate is 27), " +
    "and a random body does not match their structure. RFC 8446 " +
    "section 4.2 requires decode_error. The script samples 20 probes, " +
    "so a run that does not draw this one reports the exception as " +
    "not seen; every listener sends decode_error when it is drawn" },
  // #1303, from the first run against an ECDSA listener (2026-11-04).
  ecCertCurve: { why: "tool", reason: "an ECDSA listener only: the probe " +
    "is a TLS 1.2 hello whose supported_groups names one group, and the " +
    "listener's certificate is on another curve. RFC 8422 section 5.3 " +
    "says the server certificate's public key MUST respect the client's " +
    "choice of curves, and that a server that cannot MUST NOT choose an " +
    "ECC suite, so OpenSSL answers handshake_failure — correctly. The " +
    "script was written for an RSA certificate, which has no curve; the " +
    "group the certificate is on is still asked and passes" },
  cipherOrder: { why: "design", reason: "honorCipherOrder: the SERVER's " +
    "BCP 195 order wins, which puts AES-128-GCM before AES-256-GCM for TLS " +
    "1.2 where the probe expects the client's first choice" }
};

// The signature algorithms this service advertises (tls.signatureAlgorithms'
// default), in tlsfuzzer's names and the order a CertificateRequest carries
// them: the TLS 1.3 list, and the TLS 1.2 list OpenSSL derives from it (no
// ML-DSA, a TLS 1.3 scheme). Brainpool is omitted from both by policy
// (#212).
const SIGALGS_13 = "mldsa65 mldsa87 mldsa44 ecdsa_secp256r1_sha256 " +
  "ecdsa_secp384r1_sha384 ecdsa_secp521r1_sha512 ed25519 ed448 " +
  "rsa_pss_pss_sha256 rsa_pss_pss_sha384 " +
  "rsa_pss_pss_sha512 rsa_pss_rsae_sha256 rsa_pss_rsae_sha384 " +
  "rsa_pss_rsae_sha512 rsa_pkcs1_sha256 rsa_pkcs1_sha384 rsa_pkcs1_sha512";
const SIGALGS_12 = "ecdsa_secp256r1_sha256 ecdsa_secp384r1_sha384 " +
  "ecdsa_secp521r1_sha512 ed25519 ed448 rsa_pss_pss_sha256 " +
  "rsa_pss_pss_sha384 rsa_pss_pss_sha512 rsa_pss_rsae_sha256 " +
  "rsa_pss_rsae_sha384 rsa_pss_rsae_sha512 rsa_pkcs1_sha256 " +
  "rsa_pkcs1_sha384 rsa_pkcs1_sha512";
// tls.groups' default, in tlsfuzzer's names.
const GROUPS = "x25519mlkem768,secp256r1mlkem768,secp384r1mlkem1024," +
  "x25519,secp256r1,x448,secp384r1,secp521r1";

const OLD = /Protocol \(3, [012]\)|TLSv1\.[01]|SSLv3|SSL3\.0|\(3, [012]\)/;

// #1303. A TLS 1.2 probe that offers one group (tlsfuzzer names it
// "Protocol (3, 3) with <group> group") is refused on an ECDSA listener
// whose certificate is on another curve (ecCertCurve): one exception per
// group, each excusing the curves that are not that group.
function tls12GroupOnly() {
  log.debug("Entering tls12GroupOnly().");
  const nist = { secp256r1: "P-256", secp384r1: "P-384",
                 secp521r1: "P-521" };
  const all = ["P-256", "P-384", "P-521"];
  const list = ["secp256r1", "secp384r1", "secp521r1", "x25519", "x448"]
    .map(function (group) {
      return ex("Protocol (3, 3) with " + group + " group",
                "handshake_failure", "ecCertCurve",
                { serverKey: "ec", curves: all.filter(function (curve) {
                  return curve !== nist[group];
                }) });
    });
  log.debug("Leaving tls12GroupOnly().");
  return list;
}
const REFUSED_OLD = ["protocol_version", "handshake_failure"];

// One exception: the probe (a name, or a pattern for a family of names),
// the text its failure must carry (one string or several), and its reason.
function ex(probe, alert, key, extra) {
  log.debug("Entering ex(). " + key);
  log.debug("Leaving ex().");
  return Object.assign({ probe: probe, alert: alert }, WHY[key],
                       extra || {});
}

const CR = ["main", "debugger"];
const NOT_CR = "LDAPS asks for no client certificate (ldap/CLAUDE.md), so " +
  "there is no CertificateRequest to check or certificate to send";

// #321. A script that can run against only one server-certificate key type
// carries `serverKey` and, in `skip`, the reason it is not applicable to the
// other. The default key is RSA: that is the certificate this service issues
// for itself (`tls.certificateAlgorithms`). A supplied ECDSA certificate
// selects the other plan. A script with `skip` and no `serverKey` never runs.
//
// #1303 (2026-11-04). Until then fifty-four scripts carried `serverKey:
// "rsa"`, written from their names. Read against the pinned sources and RUN
// against a P-256 listener, fifty-one test something other than the
// server's key and now run for both:
//   * fourteen needed nothing: their RSA is a TLS 1.2 suite the adapter
//     already retargets, with no signature list of their own (or one the
//     adapter adds);
//   * thirty-seven write the RSA signature schemes into their hello as
//     boilerplate, so an ECDSA listener had nothing to sign with and every
//     probe ended in handshake_failure. They carry `retargetSigAlgs` — and
//     so do three that already ran for both keys and, run for the first
//     time against ECDSA, failed the same way (test-tls13-certificate-
//     request, test-tls13-session-resumption, one probe of
//     test-tls13-mldsa-in-certificate-verify) — and
//     the adapter rewrites that list hash for hash (sts_adapter.py,
//     --retarget-sigalgs). A probe NAME that says rsa then runs with the
//     ECDSA scheme of the same hash. The CertificateVerify scripts among
//     them keep their RSA CLIENT certificate, which is what they test:
//     the server's key only carries the handshake.
// Three stay RSA-only, each saying why: test-tls13-rsa-signatures and
// test-tls13-pkcs-signature (every probe is an RSA scheme the server must
// sign with, or refuse to) and test-x25519 (its TLS 1.2 groups cannot carry
// an ECDSA certificate's curve). An exception that only an RSA key explains
// carries `serverKey: "rsa"` (exceptionsFor()).
//
// THE ECDSA PLAN WAS FIRST RUN ON 2026-11-04, against a supplied P-256
// leaf on the main port and LDAPS of a development-mode service (#1303).
// It CONFIRMED the exceptions #321 wrote from the scripts: SHA-1 and
// SHA-224 refused (test-ecdsa-sig-flexibility, and the client side in
// test-ecdsa-in-certificate-verify), brainpool refused and the P-384 and
// P-521 schemes refused for a P-256 certificate (test-tls13-ecdsa-support).
// The closure races beside them (refusalCloseRace) were not seen, quiet or
// with both listeners' lanes running: they stay, as on RSA, for a busy
// host. It FOUND three things nobody had predicted: a TLS 1.2 hello that
// offers one group not the certificate's curve (ecCertCurve, RFC 8422
// section 5.3), test-signature-algorithms needing its own --ecdsa
// (`keyArgs`), and a different alert for one malformed compression list.
const RSA_SERVER = "needs an RSA server certificate; this listener " +
  "presents ECDSA";
const EC_SERVER = "needs an ECDSA server certificate; this listener " +
  "presents RSA";

const PLAN = [
  // --- not applicable: a feature this service does not offer ------------
  { script: "test-aesccm.py", skip: "AES-CCM suites are not offered " +
    "(tls.ciphers is BCP 195: AES-GCM and ChaCha20-Poly1305 only)" },
  { script: "test-atypical-padding.py", skip: "CBC record padding: no CBC " +
    "suite is offered (BCP 195)" },
  { script: "test-bleichenbacher-workaround.py", skip: "RSA key exchange " +
    "is not offered (BCP 195: ECDHE only), so there is no PKCS #1 v1.5 " +
    "decryption to attack" },
  { script: "test-bleichenbacher-timing-marvin.py", skip: "TIMING, and RSA " +
    "key exchange is not offered: a Marvin/ROBOT measurement needs an RSA " +
    "key exchange, a quiet dedicated host and a packet capture" },
  { script: "test-bleichenbacher-timing-pregenerate.py", skip: "TIMING " +
    "(the Marvin ciphertext pre-generation for the above); RSA key " +
    "exchange is not offered" },
  { script: "test-chacha20.py", skip: "the TLS 1.2 ChaCha20-Poly1305 suites " +
    "are not offered (BCP 195's four TLS 1.2 suites are AES-GCM); TLS 1.3's " +
    "is, and test-tls13-symetric-ciphers covers it" },
  { script: "test-cve-2016-2107.py", skip: "the AES-NI CBC padding oracle: " +
    "no CBC suite is offered" },
  { script: "test-cve-2016-7054.py", skip: "a TLS 1.2 ChaCha20-Poly1305 " +
    "heap overflow: no TLS 1.2 ChaCha20 suite is offered" },
  { script: "test-dhe-key-share-random.py", skip: "finite-field DHE is " +
    "not offered in TLS 1.2 (BCP 195) or 1.3 (tls.groups)" },
  { script: "test-dhe-no-shared-secret-padding.py", skip: "finite-field " +
    "DHE is not offered" },
  { script: "test-dhe-rsa-key-exchange.py", skip: "finite-field DHE is " +
    "not offered" },
  { script: "test-dhe-rsa-key-exchange-signatures.py", skip: "finite-field " +
    "DHE is not offered" },
  { script: "test-dhe-rsa-key-exchange-with-bad-messages.py", skip:
    "finite-field DHE is not offered" },
  { script: "test-dsa-in-certificate-verify.py", skip: "DSA is not in " +
    "tls.signatureAlgorithms (#212; FIPS 186-5 withdrew it for signing), " +
    "so a DSA client certificate cannot sign a CertificateVerify here" },
  { script: "test-dsa-sig-flexibility.py", skip: "needs a DSA server " +
    "certificate; a listener presents RSA, or the key of a supplied " +
    "certificate, and DSA is neither" },
  { script: "test-encrypt-then-mac.py", skip: "encrypt-then-MAC (RFC 7366) " +
    "applies to CBC suites, and none is offered" },
  { script: "test-encrypt-then-mac-renegotiation.py", skip: "CBC " +
    "encrypt-then-MAC across a renegotiation: neither is offered" },
  { script: "test-ffdhe-expected-params.py", skip: "finite-field DHE is " +
    "not offered" },
  { script: "test-ffdhe-negotiation.py", skip: "finite-field DHE is not " +
    "offered" },
  { script: "test-fuzzed-MAC.py", skip: "HMAC record protection: no CBC " +
    "suite is offered, and the AEAD tag is fuzzed by test-fuzzed-ciphertext " +
    "and test-tls13-symetric-ciphers" },
  { script: "test-fuzzed-padding.py", skip: "CBC padding: no CBC suite is " +
    "offered" },
  { script: "test-fuzzed-plaintext.py", skip: "fuzzed CBC plaintext " +
    "(padding and MAC): no CBC suite is offered" },
  { script: "test-heartbeat.py", skip: "the heartbeat extension (RFC 6520) " +
    "is not supported; test-no-heartbeat holds that it is refused" },
  { script: "test-invalid-rsa-key-exchange-messages.py", skip: "RSA key " +
    "exchange is not offered" },
  { script: "test-lengths.py", skip: "needs an ECHO server (tlsfuzzer runs " +
    "it against `tls.py server --echo`); record lengths are covered by " +
    "test-record-layer-fragmentation and test-tls13-record-layer-limits" },
  { script: "test-tls13-lengths.py", skip: "needs an echo server, as " +
    "test-lengths" },
  { script: "test-lucky13.py", skip: "TIMING, and CBC is not offered" },
  { script: "test-record-size-limit.py", skip: "the record_size_limit " +
    "extension (RFC 8449) is not implemented by node's OpenSSL; the script " +
    "tests a server that implements it" },
  { script: "test-renegotiation-changed-clienthello.py", skip: "every probe " +
    "renegotiates, and renegotiation is refused (#212); " +
    "test-renegotiation-disabled holds the refusal" },
  { script: "test-interleaved-application-data-and-fragmented-handshakes-" +
    "in-renegotiation.py", skip: "every probe renegotiates; refused (#212)" },
  { script: "test-interleaved-application-data-in-renegotiation.py", skip:
    "every probe renegotiates; refused (#212)" },
  // #507: the session-ID cache resumes a session now (2026-10-07), so the
  // old reason ("node does not cache session IDs") is gone; what keeps the
  // script out is its cipher list.
  { script: "test-resumption-with-wrong-ciphers.py", skip: "every probe, " +
    "the sanity ones included, offers only CBC suites " +
    "(TLS_*_WITH_AES_*_CBC_SHA, or NULL_SHA), and the TLS 1.2 list is BCP " +
    "195's four GCM suites, so every hello is refused with " +
    "handshake_failure before a session exists to resume; the cipher " +
    "check on a session-ID resumption is OpenSSL's (an offered list " +
    "without the session's suite is illegal_parameter), and " +
    "test-sessionID-resumption holds the resumption itself" },
  { script: "test-SSLv3-padding.py", skip: "SSL 3.0 is refused " +
    "(tls.minVersion); test-version-numbers and the SSLv2 scripts hold " +
    "the refusals" },
  { script: "test-TLSv1_2-rejected-without-TLSv1_2.py", skip: "for a " +
    "server that does not support TLS 1.2; this one does" },
  { script: "test-tls13-certificate-compression.py", skip: "certificate " +
    "compression (RFC 8879) is not offered: node's OpenSSL is built " +
    "without zlib and brotli" },
  { script: "test-tls13-client-certificate-compression.py", skip: "the " +
    "server offers no certificate compression (RFC 8879)" },
  { script: "test-tls13-ecdhe-brainpool-curves.py", skip: "the brainpool " +
    "TLS 1.3 groups (RFC 8734) are not in tls.groups" },
  { script: "test-tls13-eddsa.py", skip: "needs an EdDSA server " +
    "certificate; a listener presents RSA, or the key of a supplied " +
    "certificate, and EdDSA is neither" },
  { script: "test-tls13-ffdhe-groups.py", skip: "finite-field groups are " +
    "not in tls.groups (#212)" },
  { script: "test-tls13-ffdhe-sanity.py", skip: "finite-field groups are " +
    "not in tls.groups (#212)" },
  { script: "test-tls13-keyupdate-from-server.py", skip: "needs a server " +
    "that sends a KeyUpdate when asked by an application request" },
  { script: "test-tls13-minerva.py", skip: "TIMING of ECDSA signing: it " +
    "needs a quiet dedicated host and a packet capture, whichever key " +
    "the listener signs with" },
  { script: "test-tls13-non-support.py", skip: "for a server without TLS " +
    "1.3; this one has it" },
  { script: "test-tls13-psk_dhe_ke.py", skip: "external PSKs are not " +
    "configured on any listener" },
  { script: "test-tls13-psk_ke.py", skip: "external PSKs are not " +
    "configured on any listener" },
  { script: "test-tls13-rsapss-signatures.py", skip: "needs an RSA-PSS " +
    "(id-RSASSA-PSS) server key. A certificate this service issues is " +
    "rsaEncryption, and a supplied ECDSA certificate is not RSA-PSS " +
    "either; an rsaEncryption key's PSS signatures are " +
    "test-tls13-rsa-signatures and test-tls13-signature-algorithms" },
  { script: "test-truncating-of-kRSA-client-key-exchange.py", skip: "RSA " +
    "key exchange is not offered" },
  { script: "test-tls13-post-handshake-auth.py", skip: "no listener asks " +
    "for a certificate after the handshake: the main port and the " +
    "debugger ask during it, LDAPS never" },

  // --- run as written (with the arguments that describe this service) --
  { script: "test-aes-gcm-nonces.py" },
  { script: "test-alpn-negotiation.py", on: CR,
    notOn: { ldaps: "LDAPS negotiates no ALPN: ldapjs sets no " +
    "ALPNProtocols, no identifier is registered for LDAP, and RFC 7301 " +
    "lets a server ignore the extension" },
    exceptions: [
      ex(/^renegotiation/, "no_renegotiation", "renegotiation"),
      ex(/^resumption with(out)? alpn( change)?$/,
         ["session_id == srv_hello.session_id", "no_application_protocol"],
         "sessionCache"),
      ex("resumption with alpn change",
         "Unexpected message from peer: ApplicationData", "h2Preface")] },
  { script: "test-ccs.py" },
  { script: "test-certificate-malformed.py",
    retargetSigAlgs: true, on: CR, certificate: "rsa",
    exceptions: [ex(/^fuzz empty certificate/, "decode_error",
                    "alertChoice")] },
  { script: "test-certificate-request.py", on: CR,
    args: ["-s", SIGALGS_12, "-T", "rsa_sign ecdsa_sign"] },
  { script: "test-certificate-verify.py",
    retargetSigAlgs: true, on: CR, certificate: "rsa" },
  { script: "test-certificate-verify-malformed.py",
    retargetSigAlgs: true, on: CR,
    certificate: "rsa" },
  { script: "test-certificate-verify-malformed-sig.py",
    retargetSigAlgs: true, on: CR,
    certificate: "rsa",
    exceptions: [ex(/sha1|SHA-1/, "illegal_parameter", "sha1Envelope")] },
  { script: "test-client-compatibility.py",
    args: ["-n", "0"],
    exceptions: [ex(/./, REFUSED_OLD, "oldVersion", { reason:
      WHY.oldVersion.reason + " — the replayed hellos of 2013-era " +
      "browsers, crawlers and Java/Android runtimes that offer nothing " +
      "BCP 195 allows" })] },
  { script: "test-client-hello-max-size.py",
    exceptions: [ex("max client hello", "Can't represent value",
                    "overflow")] },
  { script: "test-clienthello-md5.py" },
  { script: "test-connection-abort.py" },
  { script: "test-conversation.py" },
  { script: "test-cve-2004-0079.py" },
  { script: "test-cve-2016-6309.py" },
  { script: "test-downgrade-protection.py",
    retargetSigAlgs: true,
    args: ["--server-max-protocol=TLSv1.3"],
    exceptions: [ex(OLD, REFUSED_OLD, "oldVersion")] },
  { script: "test-early-application-data.py" },
  { script: "test-ecdhe-padded-shared-secret.py", args: ["-n", "0"],
    exceptions: [ex(OLD, REFUSED_OLD, "oldVersion"),
                 ex(/in SSLv2 compatible ClientHello/, "handshake_failure",
                    "sslv2Hello")].concat(tls12GroupOnly()) },
  { script: "test-ecdhe-rsa-key-exchange.py" },
  { script: "test-ecdhe-rsa-key-exchange-with-bad-messages.py" },
  { script: "test-ecdhe-rsa-key-share-random.py",
    exceptions: [ex(OLD, REFUSED_OLD, "oldVersion"),
                 ex(/in SSLv2 compatible ClientHello/, "handshake_failure",
                    "sslv2Hello")].concat(tls12GroupOnly()) },
  // ECDSA SERVER CERTIFICATE (#321). The adapter retargets TLS 1.2 suites
  // to ECDHE-ECDSA. SHA-1 and SHA-224 are refused by policy; a TLS 1.3
  // scheme for a curve other than the certificate's is refused because the
  // scheme names the curve. Brainpool schemes are refused by the same
  // policy, and the script expects the TLS 1.2 ones to fail on their own.
  { script: "test-ecdsa-sig-flexibility.py", serverKey: "ec",
    skip: EC_SERVER,
    exceptions: [ex("connect with sha1+ecdsa only", "handshake_failure",
                    "noSha1"),
                 ex("connect with sha224+ecdsa only", "handshake_failure",
                    "noSha224"),
                 ex(/sha(1|224)\+ecdsa/, "Unexpected closure from peer",
                    "refusalCloseRace")] },
  { script: "test-tls13-ecdsa-support.py", serverKey: "ec",
    skip: EC_SERVER,
    exceptions: [ex(/brainpool/, "handshake_failure", "noBrainpoolSig"),
                 ex(/brainpool/, "Unexpected closure from peer",
                    "refusalCloseRace"),
                 ex("Test with ecdsa_secp256r1_sha256", "handshake_failure",
                    "curveScheme", { curves: ["P-384", "P-521"] }),
                 ex("Test with ecdsa_secp384r1_sha384", "handshake_failure",
                    "curveScheme", { curves: ["P-256", "P-521"] }),
                 ex("Test with ecdsa_secp521r1_sha512", "handshake_failure",
                    "curveScheme", { curves: ["P-256", "P-384"] }),
                 ex(/ecdsa_secp(256|384|521)r1_sha/,
                    "Unexpected closure from peer", "refusalCloseRace",
                    { curves: ["P-256", "P-384", "P-521"] })] },
  { script: "test-ecdsa-in-certificate-verify.py", on: CR,
    certificate: "ec",
    exceptions: [ex(/sha1\+ecdsa/, "illegal_parameter", "sha1Envelope"),
                 ex(/sha224\+ecdsa/, "handshake_failure", "noSha224"),
                 ex(/sha(1|224)\+ecdsa/, "Unexpected closure from peer",
                    "refusalCloseRace")] },
  { script: "test-eddsa-in-certificate-verify.py", on: CR,
    certificate: "ed25519" },
  { script: "test-empty-extensions.py" },
  { script: "test-export-ciphers-rejected.py",
    refusal: true,
    exceptions: [ex(/./, REFUSED_OLD, "noDhe", { why: "design", reason:
      "RUN AS A REFUSAL: no export suite, and no CBC suite for the " +
      "script's AES_128 fallback either, so every hello is refused — " +
      "handshake_failure in TLS 1.2, protocol_version below it" })] },
  { script: "test-extended-master-secret-extension.py",
    retargetSigAlgs: true,
    exceptions: [
      ex(/renegotiat/, "no_renegotiation", "renegotiation"),
      ex(/^EMS with session resume/, ["session_id == srv_hello.session_id",
         "server_hello"], "sessionCache", { clustered: true }),
      ex(/TLSv1\.1/, REFUSED_OLD, "oldVersion"),
      // A full handshake by design (RFC 7627 refuses to resume a non-EMS
      // session with EMS), which the balancer may put on the other node:
      // either listener, whatever its ticket key.
      ex(/^resume non-EMS session with EMS extension$/,
         "Server Key Exchange signature invalid", "perNodeKey",
         { clustered: true })] },
  { script: "test-extended-master-secret-extension-with-client-cert.py",
    retargetSigAlgs: true,
    on: CR, certificate: "rsa",
    exceptions: [ex("resume with certificate and EMS",
                    "session_id == srv_hello", "sessionCache")] },
  { script: "test-extensions.py",
    exceptions: [ex(/^16383 extensions/, "Can't represent value",
                    "overflow")] },
  { script: "test-fallback-scsv.py",
    args: ["--tls-1.3"],
    exceptions: [ex(/TLSv1\.[01]|SSL3\.0/, REFUSED_OLD, "oldVersion")] },
  { script: "test-fuzzed-ciphertext.py" },
  { script: "test-fuzzed-finished.py" },
  { script: "test-hello-request-by-client.py" },
  { script: "test-interleaved-CKE-with-CCS.py" },
  { script: "test-invalid-cipher-suites.py" },
  { script: "test-invalid-client-hello.py" },
  { script: "test-invalid-client-hello-w-record-overflow.py",
    args: ["-n", "0"],
    exceptions: [ex("compression methods len fuzz to 48 w/ext",
                    "handshake_failure", "compression48Busy"),
                 // #1303: every time on a quiet ECDSA listener, the main
                 // port and LDAPS alike (2026-11-04, three runs).
                 ex("compression methods len fuzz to 30 w/ext",
                    "handshake_failure", "alertChoice",
                    { serverKey: "ec", reason: WHY.alertChoice.reason +
                      ". On an ECDSA listener only: the same bytes get " +
                      "decode_error from an RSA one, so OpenSSL meets " +
                      "the key's refusal before the malformed field's; " +
                      "which check that is was not established" })] },
  { script: "test-invalid-compression-methods.py" },
  { script: "test-invalid-content-type.py" },
  { script: "test-invalid-server-name-extension.py",
    retargetSigAlgs: true,
    exceptions: [ex(/^sanity$|^Sanity check, SNI$/, "\"illegal_parameter\"",
                    "levelZeroAlert", { on: ["ldaps"] }),
                 ex(/SNI|hostname|host_name/,
                    ["server_hello", "decode_error", "unrecognized_name"],
                    "sniParse")] },
  { script: "test-invalid-server-name-extension-resumption.py",
    retargetSigAlgs: true,
    exceptions: [ex(/^sanity$|^Sanity check, SNI$/, "\"illegal_parameter\"",
                    "levelZeroAlert", { on: ["ldaps"] }),
                 ex(/bad SNI|malformed SNI/, "unrecognized_name",
                    "sniParse"),
                 ex("session resume with different SNI",
                    "Server Key Exchange signature invalid", "perNodeKey",
                    { clustered: true })] },
  { script: "test-invalid-session-id.py" },
  { script: "test-invalid-version.py" },
  { script: "test-large-hello.py",
    timeoutMs: 1800000,
    exceptions: [ex(/./, "Can't represent value", "overflow")] },
  { script: "test-large-number-of-extensions.py",
    exceptions: [ex(/^16383 extensions/, "Can't represent value",
                    "overflow")] },
  { script: "test-legacy-renegotiation.py",
    exceptions: [ex(/renegotiat/, "no_renegotiation", "renegotiation")] },
  { script: "test-message-duplication.py" },
  { script: "test-message-skipping.py" },
  { script: "test-no-heartbeat.py" },
  { script: "test-no-mlkem-in-old-tls.py" },
  // #2265: every probe of this script SENDS status_request, so a listener
  // that staples answers each one with status_request in its ServerHello
  // and a CertificateStatus (RFC 6066 section 8) — which is what
  // `tls.ocspStapling` does, `auto` being on in product (#2254). The
  // script's default expects exactly that; `--no-status` expects neither,
  // and is passed only where the listener is not to staple
  // (staplesOcsp()). The renegotiating probes still meet the refusal.
  { script: "test-ocsp-stapling.py",
    stapleArgs: { off: ["--no-status"] },
    exceptions: [ex(/^renegotiate/, "no_renegotiation", "renegotiation")] },
  { script: "test-openssl-3712.py",
    exceptions: [ex("weaved app data and handshake proto",
                    "no_renegotiation", "renegotiation")] },
  { script: "test-point-extension.py", args: ["--ec-point-f", "0:1:2"],
    exceptions: [ex(/hybrid encoding|compressed encoding|code point missing/,
                    ["Timeout", "server_hello"], "pointFormats")] },
  { script: "test-record-layer-fragmentation.py",
    exceptions: [ex(/^maximum size/, "Can't represent value",
                    "overflow")] },
  { script: "test-renegotiation-disabled.py" },
  { script: "test-renegotiation-disabled-client-cert.py", on: CR,
    certificate: "rsa",
    // tlsfuzzer's own run excludes these two too: they renegotiate from a
    // handshake that did not expect a CertificateRequest.
    exceptions: [
      Object.assign({ exclude: true, probe: "try insecure (legacy) " +
                      "renegotiation" }, WHY.renegotiation),
      Object.assign({ exclude: true, probe: "try secure renegotiation" },
                    WHY.renegotiation)] },
  { script: "test-rsa-pss-sigs-on-certificate-verify.py",
    retargetSigAlgs: true, on: CR,
    certificate: "rsa",
    exceptions: [ex(/^rsa_pss_pss_sha\d+ in CertificateVerify with rsa key$/,
                    "illegal_parameter", "schemeBeforeSignature")] },
  { script: "test-rsa-sigs-on-certificate-verify.py",
    retargetSigAlgs: true, on: CR,
    certificate: "rsa",
    exceptions: [ex(/sha1/, "illegal_parameter", "sha1Envelope")] },
  { script: "test-serverhello-random.py",
    exceptions: [ex(OLD, REFUSED_OLD, "oldVersion"),
                 ex(/in SSLv2 compatible ClientHello/, "handshake_failure",
                    "sslv2Hello")] },
  { script: "test-sessionID-resumption.py",
    exceptions: [ex("session ID resume", "session_id == srv_hello",
                    "sessionCache", { clustered: true })] },
  { script: "test-session-ticket-resumption.py",
    args: ["--no-new-ticket-on-resumption"],
    exceptions: [ex(/renegotiation/, "no_renegotiation",
                    "renegotiation"),
                 // The other node cannot open the ticket, so it makes a full
                 // handshake and issues a new one (or signs with its own key).
                 ex(/^session resumption/, ["session_ticket",
                    "Server Key Exchange signature invalid"],
                    "perNodeTicketKey", { clustered: true, on: ["main"] })] },
  { script: "test-sig-algs.py",
    retargetSigAlgs: true,
    exceptions: [ex(/^rsa_pss_pss_sha\d+ only$/, "handshake_failure",
                    "rsaKey", { serverKey: "rsa" })] },
  { script: "test-sig-algs-renegotiation-resumption.py",
    exceptions: [
      ex(/renegotiation/, "no_renegotiation", "renegotiation"),
      ex(/sha1|sha-1/, "handshake_failure", "noSha1"),
      ex("without signature_algorithms ext", "server_hello",
         "addedSigAlgs")] },
  // #1303: the script's own --ecdsa makes its expected signature ECDSA.
  { script: "test-signature-algorithms.py", keyArgs: { ec: ["--ecdsa"] },
    exceptions: [ex("explicit SHA-1+RSA/ECDSA", "handshake_failure",
                    "noSha1")] },
  { script: "test-ssl-death-alert.py" },
  { script: "test-sslv2-connection.py" },
  { script: "test-sslv2-force-cipher-3des.py" },
  { script: "test-sslv2-force-cipher-non3des.py" },
  { script: "test-sslv2-force-cipher.py" },
  { script: "test-sslv2-force-export-cipher.py" },
  { script: "test-sslv2hello-protocol.py",
    args: ["--no-ssl2"],
    exceptions: [ex(/^Empty SSLv2 record/, "Unexpected closure",
                    "emptySslv2")] },
  { script: "test-tls13-0rtt-garbage.py",
    retargetSigAlgs: true },
  { script: "test-tls13-ccs.py",
    retargetSigAlgs: true },
  { script: "test-tls13-certificate-request.py", on: CR,
    retargetSigAlgs: true, args: ["-s", SIGALGS_13],
    exceptions: [ex("verify extensions in CertificateRequest",
                    "unexpected extension(s): 47", "certAuthorities")] },
  { script: "test-tls13-certificate-verify.py",
    retargetSigAlgs: true, on: CR, certificate: "rsa",
    args: ["-s", SIGALGS_13] },
  { script: "test-tls13-connection-abort.py" },
  { script: "test-tls13-conversation.py" },
  { script: "test-tls13-count-tickets.py",
    retargetSigAlgs: true, args: ["-t", "2"] },
  { script: "test-tls13-crfg-curves.py",
    retargetSigAlgs: true,
    exceptions: [ex(/^empty x(25519|448) key share$/, "decode_error",
                    "alertChoice")] },
  { script: "test-tls13-dhe-shared-secret-padding.py",
    retargetSigAlgs: true,
    exceptions: [ex(/ffdhe/, "handshake_failure", "noFfdhe")] },
  { script: "test-tls13-ecdhe-curves.py" },
  // RUN AS A REFUSAL, AND THE REGRESSION CHECK FOR THE NIST-CURVE GUARD
  // (#212): a client certificate on a curve other than P-256/P-384/P-521.
  // Every probe must be refused in the handshake, and the service must
  // still be serving after.
  { script: "test-tls13-ecdsa-brainpool-in-certificate-verify.py", on: CR,
    certificate: "nonNist", args: ["-s", SIGALGS_13], refusal: true,
    exceptions: [ex(/./, ["illegal_parameter", "handshake_failure",
                          "Unexpected closure"], "nonNistCurveRefused")] },
  { script: "test-tls13-ecdsa-in-certificate-verify.py", on: CR,
    certificate: "ec", args: ["-s", SIGALGS_13] },
  { script: "test-tls13-eddsa-in-certificate-verify.py", on: CR,
    certificate: "ed25519", args: ["-s", SIGALGS_13] },
  { script: "test-tls13-empty-alert.py",
    retargetSigAlgs: true },
  { script: "test-tls13-finished.py",
    retargetSigAlgs: true,
    exceptions: [ex(/^padding - /, "illegal_parameter", "alertChoice")] },
  { script: "test-tls13-finished-plaintext.py",
    retargetSigAlgs: true },
  { script: "test-tls13-hrr.py",
    retargetSigAlgs: true },
  { script: "test-tls13-invalid-ciphers.py",
    retargetSigAlgs: true },
  { script: "test-tls13-keyshare-omitted.py",
    retargetSigAlgs: true },
  { script: "test-tls13-keyupdate.py",
    retargetSigAlgs: true,
    exceptions: [ex("app data split, conversation with KeyUpdate msg",
                    "Timeout", "keyUpdateLazy"),
                 ex("large KeyUpdate message", "illegal_parameter",
                    "alertChoice"),
                 // A KeyUpdate whose message type is not a KeyUpdate at
                 // all is refused with unexpected_message, and on a busy
                 // host the close reaches the probe first (run #10 of
                 // 2026-10-28, the debugger listener, memory mode).
                 ex(/^invalid message_type - \d+, in KeyUpdate msg$/,
                    "Unexpected closure from peer", "refusalCloseRace")] },
  { script: "test-tls13-large-number-of-extensions.py",
    retargetSigAlgs: true,
    args: ["--supgroup"],
    exceptions: [ex("empty unassigned extensions, ids in range from " +
                    "2 to 4119", "decode_error",
                    "emptyAssignedExtension"),
                 ex("unassigned extensions with random payload, ids in " +
                    "range from 2 to 1047", "decode_error",
                    "randomAssignedExtension")] },
  { script: "test-tls13-legacy-version.py",
    retargetSigAlgs: true,
    exceptions: [ex("version (3, 0)", "handshake_failure",
                    "legacyVersion")] },
  { script: "test-tls13-mldsa-in-certificate-verify.py", on: CR,
    retargetSigAlgs: true, certificate: "mldsa",
    args: ["-s", SIGALGS_13] },
  { script: "test-tls13-mlkem.py",
    exceptions: [ex(/mlkem\d+: invalid ECDH point format: hybrid$/,
                    "server_hello", "hybridPointMlkem")] },
  { script: "test-tls13-multiple-ccs-messages.py",
    exceptions: [ex(/CCS/, ["decode_error", "Unexpected closure",
                            "BrokenPipe"], "recordVersion")] },
  { script: "test-tls13-nociphers.py",
    retargetSigAlgs: true },
  { script: "test-tls13-no-unknown-groups.py", args: ["--groups", GROUPS] },
  { script: "test-tls13-obsolete-curves.py",
    args: ["--relaxed", "-a", "handshake_failure"] },
  // #1303: RSA-only. Every probe asks whether the server signs its TLS
  // 1.3 CertificateVerify with RSA-PSS when PKCS #1 v1.5 is also offered
  // (RFC 8446 section 4.2.3); an ECDSA key has no such choice, and its
  // counterpart is test-tls13-ecdsa-support.
  { script: "test-tls13-pkcs-signature.py",
    serverKey: "rsa", skip: RSA_SERVER + ": every probe is about which " +
    "RSA scheme (PSS, never PKCS #1 v1.5) the server signs TLS 1.3 with; " +
    "test-tls13-ecdsa-support is the ECDSA counterpart" },
  { script: "test-tls13-record-layer-limits.py",
    retargetSigAlgs: true,
    exceptions: [
      ex(/^too big plaintext/, "ApplicationData", "paddedRecord"),
      ex(/^max size of Finished msg/, "Timeout", "paddedRecord"),
      ex(/^max size payload/, "illegal_parameter", "alertChoice"),
      ex(/^too big payload in app_data/, "Unexpected closure from peer",
         "overflowClose")] },
  { script: "test-tls13-record-padding.py",
    retargetSigAlgs: true },
  // #1303: RSA-only, for the same reason: the probes are the RSA-PSS
  // schemes one by one, and an ECDSA key can sign none of them.
  { script: "test-tls13-rsa-signatures.py",
    serverKey: "rsa", skip: RSA_SERVER + ": every probe offers one " +
    "RSA scheme and checks the server signs with it; " +
    "test-tls13-ecdsa-support is the ECDSA counterpart" },
  { script: "test-tls13-serverhello-random.py",
    retargetSigAlgs: true,
    exceptions: [ex(/ffdhe/, "handshake_failure", "noFfdhe")] },
  { script: "test-tls13-session-resumption.py", retargetSigAlgs: true,
    exceptions: [
      ex(/^session resumption( - PSK_WITH_DHE)?$/, "ApplicationData",
         "noTicketAfterResumption"),
      ex("session resumption - PSK_ONLY", "pre_shared_key", "noPskKe"),
      ex("use TLS 1.2 ticket in TLS 1.3", "decode_error", "ticketAsPsk"),
      ex("use TLS 1.2 ticket in TLS 1.3", "Signature verification failed",
         "perNodeKey", { clustered: true }),
      ex(/^session resumption( - PSK_WITH_DHE)?$/, "pre_shared_key",
         "perNodeTicketKey", { clustered: true, on: ["main"] })] },
  { script: "test-tls13-shuffled-extentions.py",
    retargetSigAlgs: true,
    exceptions: [ex(/^HRR reversed order/, "server_hello",
                    "secondHelloOrder")] },
  { script: "test-tls13-signature-algorithms.py",
    retargetSigAlgs: true },
  { script: "test-tls13-symetric-ciphers.py",
    retargetSigAlgs: true,
    exceptions: [ex(/CCM/, "handshake_failure", "noCcm")] },
  { script: "test-tls13-unencrypted-alert.py" },
  { script: "test-tls13-unrecognised-groups.py",
    retargetSigAlgs: true,
    exceptions: [ex(/ffdhe2048/, "handshake_failure", "noFfdhe")] },
  { script: "test-tls13-version-negotiation.py",
    retargetSigAlgs: true,
    exceptions: [ex(/ to 1\.[01]$/, REFUSED_OLD, "oldVersion")] },
  { script: "test-tls13-zero-content-type.py" },
  { script: "test-tls13-zero-length-data.py",
    retargetSigAlgs: true },
  { script: "test-truncating-of-client-hello.py",
    exceptions: [
      ex(/^max pad/, "Can't represent value", "overflow"),
      ex(/^hello truncate|^huge pad/, ["handshake_failure",
         "illegal_parameter"], "alertChoice"),
      ex(/^(small|hello) truncate|pad/,
         "'function' object has no attribute 'contentType'", "lateAlert")] },
  { script: "test-truncating-of-finished.py" },
  { script: "test-unsupported-curve-fallback.py",
    exceptions: [ex("check for unsupported curve fallback",
                    "handshake_failure", "noDhe")] },
  { script: "test-version-numbers.py" },
  // #1303: RSA-only, and not for the suite. Its probes are TLS 1.2
  // hellos whose supported_groups holds x25519 or x448 ALONE; with an
  // ECDSA certificate that list must also name the certificate's curve
  // (RFC 8422 section 5.3), so OpenSSL refuses every one with
  // handshake_failure and the script would test that instead (run against
  // P-256, 2026-11-04: 17 of 24 probes). TLS 1.3 X25519 and X448 on an
  // ECDSA listener are test-tls13-ecdhe-curves and test-tls13-crfg-curves.
  { script: "test-x25519.py",
    serverKey: "rsa", skip: RSA_SERVER + ": its TLS 1.2 hellos offer " +
    "x25519 or x448 alone, and an ECDSA certificate's curve must be in " +
    "supported_groups (RFC 8422 section 5.3), so every probe would be " +
    "refused for that (ecCertCurve)",
    exceptions: [
      ex(/^empty x(25519|448) key share$/, "illegal_parameter",
         "alertChoice"),
      ex("default to P-256 when no groups specified", "Server picked curve",
         "defaultCurve"),
      ex("default to P-256/sha-1 when no extensions specified",
         "Server picked curve", "addedSigAlgs"),
      ex(/fallback to DHE$/, "handshake_failure", "noDhe")] },
  { script: "test-zero-length-data.py" }
];

// ---------------------------------------------------------------------------
// The command line for one script on one listener.
// ---------------------------------------------------------------------------
function argsFor(entry, listener, target) {
  log.debug("Entering argsFor(). " + entry.script + " " + listener);
  const argv = [ADAPTER].concat(LISTENERS[listener].flags);
  // Every script: the swap touches TLS 1.2 suites only, and a TLS 1.3
  // script's fallback probes offer those too. RSA is the adapter's default,
  // so an RSA listener's command line does not carry --server-key.
  if ((target.serverKey || "rsa") === "ec") {
    argv.push("--server-key", "ec");
    // #1303: the script's own RSA signature list is boilerplate, so the
    // adapter rewrites it hash for hash (its header argues it).
    if (entry.retargetSigAlgs) {
      argv.push("--retarget-sigalgs");
    }
  }
  argv.push("--tls12-aead");
  argv.push(path.join(TLSFUZZER_DIR, "tlsfuzzer", "scripts", entry.script),
            "-h", target.host, "-p", String(target.port));
  // A script's own option for the key, where it has one (#1303), and for
  // whether the listener staples an OCSP response (#2265): `target.staples`,
  // which staplesOcsp() works out, and off when it is not given.
  (entry.args || []).concat((entry.keyArgs &&
    entry.keyArgs[target.serverKey || "rsa"]) || [])
    .concat((entry.stapleArgs &&
      entry.stapleArgs[target.staples ? "on" : "off"]) || [])
    .forEach(function (one) {
      argv.push(one);
    });
  if (entry.certificate) {
    const pair = target.certificates && target.certificates[entry.certificate];
    if (!pair) {
      log.debug("Leaving argsFor(). No " + entry.certificate + " pair.");
      throw new Error(entry.script + " needs a " + entry.certificate +
                      " client certificate and none was made");
    }
    argv.push("-k", pair.key, "-c", pair.cert);
  }
  exceptionsFor(entry, listener, target && target.curve,
                target && target.serverKey).filter(function (one) {
    return one.exclude;
  }).forEach(function (one) {
    argv.push("-e", one.probe);
  });
  log.debug("Leaving argsFor().");
  return argv;
}

// Whether the listener is two or more nodes behind a balancer: the cluster
// mode hands the runner STS_TEST_CLUSTER_NODES
// (tests/docker-compose-run-tests-cluster.yml).
function clustered() {
  log.debug("Entering clustered().");
  log.debug("Leaving clustered().");
  return Number(process.env.STS_TEST_CLUSTER_NODES || 1) > 1;
}

// The exceptions that apply on this listener. One marked `clustered` applies
// only behind a balancer, so it cannot excuse the same failure on one node.
// One marked `curves` applies only when the listener's certificate is on one
// of those curves (#321): a TLS 1.3 ECDSA scheme for a different curve. One
// marked `serverKey` applies only to a listener presenting that key (#1303),
// so an RSA-key failure cannot excuse the same probe on an ECDSA listener;
// an omitted key is RSA, as everywhere in this file.
function exceptionsFor(entry, listener, curve, serverKey) {
  log.debug("Entering exceptionsFor().");
  const key = serverKey || "rsa";
  log.debug("Leaving exceptionsFor().");
  return (entry.exceptions || []).filter(function (one) {
    return (!one.on || one.on.indexOf(listener) >= 0) &&
      (!one.clustered || clustered()) &&
      (!one.curves || (curve && one.curves.indexOf(curve) >= 0)) &&
      (!one.serverKey || one.serverKey === key);
  });
}

// Whether a script runs on this listener, for this server-certificate key.
// `serverKey` defaults to RSA. A script that names a key runs only for that
// key; its `skip` is the reason it does not run for the other (#321). A
// script with `skip` and no key never runs.
function appliesTo(entry, listener, serverKey) {
  log.debug("Entering appliesTo().");
  const key = serverKey || "rsa";
  let run = true;
  if (entry.serverKey) {
    run = entry.serverKey === key;
  } else if (entry.skip) {
    run = false;
  }
  if (entry.on && entry.on.indexOf(listener) < 0) {
    run = false;
  }
  log.debug("Leaving appliesTo(). " + run);
  return run;
}

// The text tlsfuzzer printed for one failed probe: from the line that
// starts it ("name ..." or "\"name\" repeat N...") to the next probe's.
function probeBlock(out, name) {
  log.debug("Entering probeBlock().");
  const lines = out.split("\n");
  const blocks = [];
  let current = null;
  lines.forEach(function (l) {
    const starts = / \.\.\.$/.test(l) || /" repeat \d+\.\.\.$/.test(l);
    if (starts) {
      current = { head: l, text: [] };
      blocks.push(current);
    } else if (current) {
      current.text.push(l);
    }
  });
  const mine = blocks.filter(function (b) {
    return b.head === name + " ..." ||
      b.head.indexOf("\"" + name + "\" repeat") === 0;
  });
  log.debug("Leaving probeBlock(). " + mine.length);
  return mine.map(function (b) {
    return b.text.join("\n");
  }).join("\n");
}

// Every failed probe, each either explained by an exception of this entry
// on this listener — its name matches and its failure text carries the
// alert the exception names — or unexplained.
function classify(entry, listener, out, failed, curve, serverKey) {
  log.debug("Entering classify().");
  const exceptions = exceptionsFor(entry, listener, curve, serverKey)
    .filter(function (one) {
      return !one.exclude;
    });
  const seen = new Set();
  const unexplained = [];
  const explained = [];
  Array.from(new Set(failed)).forEach(function (name) {
    const text = probeBlock(out, name);
    const hit = exceptions.find(function (one) {
      const named = one.probe instanceof RegExp ? one.probe.test(name)
                                                : one.probe === name;
      const alerts = [].concat(one.alert);
      return named && alerts.some(function (a) {
        return text.indexOf(a) >= 0;
      });
    });
    if (hit) {
      seen.add(hit);
      explained.push({ probe: name, why: hit.why, reason: hit.reason });
    } else {
      const last = (text.match(/^(?:AssertionError|\w+Error)\b.*$/gm) ||
                    [text.trim().split("\n").pop() || "no output"]).pop();
      unexplained.push(name + ": " + last);
    }
  });
  const unseen = exceptions.filter(function (one) {
    return !seen.has(one);
  }).map(function (one) {
    return String(one.probe);
  });
  log.debug("Leaving classify().");
  return { explained: explained, unexplained: unexplained, unseen: unseen };
}

// The summary block every tlsfuzzer script prints last.
function summarise(out) {
  log.debug("Entering summarise().");
  const counts = {};
  ["TOTAL", "SKIP", "PASS", "XFAIL", "FAIL", "XPASS"].forEach(function (k) {
    const m = new RegExp("^" + k + ":\\s*(\\d+)\\s*$", "m").exec(out);
    counts[k.toLowerCase()] = m ? Number(m[1]) : null;
  });
  const failed = /^FAILED:\n((?:\t.*\n?)+)/m.exec(out);
  // Each name is printed quoted, 'like this' (or "like this" when it has
  // an apostrophe of its own).
  const unquote = function (l) {
    log.debug("Entering unquote().");
    log.debug("Leaving unquote().");
    return l.trim().replace(/^'(.*)'$/, "$1").replace(/^"(.*)"$/, "$1");
  };
  counts.failed = failed
    ? failed[1].split("\n").map(unquote).filter(Boolean) : [];
  const xpassed = /^XPASSED:\n((?:\t.*\n?)+)/m.exec(out);
  counts.xpassed = xpassed
    ? xpassed[1].split("\n").map(unquote).filter(Boolean) : [];
  log.debug("Leaving summarise().");
  return counts;
}

// One script, asynchronously and with a bound: a spawnSync would hold the
// event loop of the in-process file for as long as the script runs.
function runScript(entry, listener, target) {
  log.debug("Entering runScript(). " + entry.script);
  const argv = argsFor(entry, listener, target);
  const python = path.join(TLSFUZZER_DIR, "venv", "bin", "python");
  const env = Object.assign({}, process.env, {
    PYTHONPATH: [path.join(TLSFUZZER_DIR, "tlsfuzzer"),
                 path.join(TLSFUZZER_DIR, "tlslite-ng")].join(path.delimiter),
    PYTHONUNBUFFERED: "1"
  });
  const bound = entry.timeoutMs || 900000;
  log.debug("Leaving runScript().");
  return new Promise(function (resolve) {
    const started = Date.now();
    const child = childProcess.spawn(python, argv,
      { cwd: path.join(TLSFUZZER_DIR, "tlsfuzzer"), env: env,
        stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", function (chunk) {
      out += chunk;
    });
    child.stderr.on("data", function (chunk) {
      out += chunk;
    });
    const timer = setTimeout(function () {
      child.kill("SIGKILL");
    }, bound);
    child.on("error", function (e) {
      log.debug("Caught in runScript(): " + ((e && e.message) || e));
      out += "\n[could not start " + python + ": " + e.message + "]";
    });
    child.on("close", function (code, signal) {
      clearTimeout(timer);
      const counts = summarise(out);
      const verdict = classify(entry, listener, out, counts.failed,
                               target.curve, target.serverKey);
      // Passed: a summary, nothing unexpectedly passing, and every failed
      // probe explained. A script with failures exits 1, so the exit code
      // is read only where nothing failed.
      const ok = counts.total !== null && counts.xpass === 0 &&
        verdict.unexplained.length === 0 &&
        (counts.fail > 0 || code === 0);
      resolve({ script: entry.script, listener: listener, code: code,
                verdict: verdict,
                signal: signal, seconds: Math.round((Date.now() - started) /
                                                    1000),
                counts: counts, ok: ok, output: out,
                command: ["python"].concat(argv).join(" ") });
    });
  });
}

// ---------------------------------------------------------------------------
// The whole plan against one listener, `concurrency` scripts at a time.
// `only` narrows it to scripts whose names contain one of its strings.
// ---------------------------------------------------------------------------
async function runPlan(target, listener, options) {
  log.debug("Entering runPlan(). " + listener);
  const opts = options || {};
  const serverKey = opts.serverKey || target.serverKey || "rsa";
  const runTarget = Object.assign({}, target, { serverKey: serverKey });
  const entries = PLAN.filter(function (entry) {
    return appliesTo(entry, listener, serverKey) &&
      (!entry.certificate || LISTENERS[listener].requestsCertificate) &&
      (!opts.only || !opts.only.length || opts.only.some(function (o) {
        return entry.script.indexOf(o) >= 0;
      }));
  });
  const results = [];
  let next = 0;
  async function worker() {
    log.debug("Entering worker().");
    while (next < entries.length) {
      const entry = entries[next];
      next += 1;
      const r = await runScript(entry, listener, runTarget);
      (opts.onResult || function () {})(r);
      results.push(r);
    }
    log.debug("Leaving worker().");
  }
  const workers = [];
  for (let i = 0; i < (opts.concurrency || 6); i += 1) {
    workers.push(worker());
  }
  await Promise.all(workers);
  log.debug("Leaving runPlan(). " + results.length + " script(s)");
  return results;
}

// The one line a result is reported as.
function line(r) {
  log.debug("Entering line().");
  const c = r.counts;
  log.debug("Leaving line().");
  const v = r.verdict;
  return (r.ok ? "[ok] " : "[FAILED] ") + r.listener + " " + r.script +
    " — " + (c.total === null ? "no summary" : c.pass + " passed, " +
    v.explained.length + " failed as documented, " + c.skip +
    " skipped, " + v.unexplained.length + " unexplained, " + c.xpass +
    " unexpectedly passed") + " (" + r.seconds + " s" +
    (r.code !== 0 ? ", exit " + r.code : "") + ")" +
    (v.unexplained.length ? "\n      UNEXPLAINED: " +
      v.unexplained.slice(0, 20).join("\n      UNEXPLAINED: ") : "") +
    (v.unseen.length ? "\n      (exception not seen this run: " +
      v.unseen.join(" | ") + ")" : "");
}

// Node's name for a certificate's curve, as the plan's exceptions spell
// the three NIST curves. An unknown curve is kept, so a curve exception
// does not excuse it. No curve is "".
function curveName(named) {
  log.debug("Entering curveName().");
  const name = String(named || "");
  let curve = name;
  switch (name) {
    case "prime256v1":
    case "P-256":
    case "secp256r1":
      curve = "P-256";
      break;
    case "secp384r1":
    case "P-384":
      curve = "P-384";
      break;
    case "secp521r1":
    case "P-521":
      curve = "P-521";
      break;
  }
  log.debug("Leaving curveName(). " + curve);
  return curve;
}

// The key type and curve of the certificate a listener presents, and
// whether it is self-signed (#2265). type is "" when the handshake fails,
// which the caller reads as "not detected".
//
// THE HANDSHAKE IS VERIFIED (2026-11-20), against `ca` when given (an
// in-process test's own listener, tests/tlsfuzzer_plan.js) and otherwise
// against the service's chain (tools/service_trust.js), chain and name.
// Reading the key needs no trust, but a handshake this client refuses is
// the anchor gone stale, and it REJECTS rather than reading as "not
// detected": a stale anchor would otherwise quietly pick the RSA plan.
function presentedCertificate(host, port, ca) {
  log.debug("Entering presentedCertificate().");
  const answer = new Promise(function (resolve, reject) {
    const finish = function (found) {
      log.debug("Entering finish().");
      log.debug("Leaving finish(). " + (found.type || "no handshake") +
                (found.curve ? " " + found.curve : ""));
      resolve(found);
    };
    // An IP address is not a server name (RFC 6066). Node warns, and a
    // later node ignores it, so the handshake that only reads the
    // certificate sends SNI for a hostname alone.
    const options = { host: host, port: Number(port),
      ca: ca || serviceTrust.trustedCa() };
    if (!/^[0-9.]+$/.test(host) && host.indexOf(":") < 0) {
      options.servername = host;
    }
    const socket = tls.connect(options, function () {
        const found = { type: "", curve: "", selfSigned: false };
        try {
          const raw = socket.getPeerCertificate(false).raw;
          const x509 = new nodeCrypto.X509Certificate(raw);
          const key = x509.publicKey;
          // #2265: a self-signed certificate is never stapled.
          found.selfSigned = x509.issuer === x509.subject;
          found.type = String(key.asymmetricKeyType || "");
          const details = key.asymmetricKeyDetails;
          found.curve = curveName(details && details.namedCurve);
        } catch (e) {
          log.debug("Caught in presentedCertificate(): " +
                    ((e && e.message) || e));
          // An unreadable certificate is reported as no key so the
          // caller keeps the RSA plan, rather than failing the probe.
        }
        socket.end();
        finish(found);
      });
    socket.on("error", function (e) {
      log.debug("Caught in presentedCertificate(): " +
                ((e && e.message) || e));
      if (serviceTrust.isUntrusted(e)) {
        reject(e);
        return;
      }
      finish({ type: "", curve: "" });
    });
  });
  log.debug("Leaving presentedCertificate().");
  return answer;
}

// ---------------------------------------------------------------------------
// WHETHER A LISTENER STAPLES AN OCSP RESPONSE (#2265), as the service decides
// it (tls/ocsp_stapling.ts, `OcspStapling.enabled()`): `tls.ocspStapling`
// `on` or `off` forces it, and `auto` (the default) is `mode.staplesOcsp()`,
// on in product and off in development. A certificate from an outside
// authority (`tls.certificateFile`, which the main port and LDAPS share) is
// never stapled, by choice: `pki_revocation.stapleFor()` finds no authority
// of this service that issued it. Nor is a SELF-SIGNED one, the fallback a
// process with no certificate authority presents (an in-process listener,
// tests/tlsfuzzer_debugger.js): its context sends no issuer, so node hands
// `OCSPRequest` none and the service answers no staple — seen 2026-11-25.
// tests/tlsfuzzer_plan.js holds this
// function to `OcspStapling.enabled()` for every value in both modes, so
// the two cannot drift.
//
//   facts.setting          `tls.ocspStapling` ("auto" when empty)
//   facts.product          `global.mode` is "product"
//   facts.certificateFile  `tls.certificateFile` (empty: this service's own)
//   facts.selfSigned       the listener presents a self-signed certificate
//                          (presentedCertificate()'s `selfSigned`)
// ---------------------------------------------------------------------------
function staplesOcsp(facts) {
  log.debug("Entering staplesOcsp().");
  const given = facts || {};
  const value = String(given.setting || "auto");
  const on = value === "on" ? true
    : value === "off" ? false
      : !!given.product;
  const staples = on && !given.certificateFile && !given.selfSigned;
  log.debug("Leaving staplesOcsp(). " + staples);
  return staples;
}

// Whether one handshake that ASKS for the certificate status (RFC 6066
// status_request, node's `requestOCSP`) is answered with a staple. VERIFIED
// as presentedCertificate() is; a handshake that fails answers false, and
// one this client refused rejects.
function stapled(host, port, ca) {
  log.debug("Entering stapled().");
  const answer = new Promise(function (resolve, reject) {
    let staple = false;
    const options = { host: host, port: Number(port), requestOCSP: true,
      ca: ca || serviceTrust.trustedCa() };
    if (!/^[0-9.]+$/.test(host) && host.indexOf(":") < 0) {
      options.servername = host;
    }
    const socket = tls.connect(options, function () {
      socket.end();
    });
    socket.on("OCSPResponse", function (response) {
      staple = !!(response && response.length);
    });
    socket.on("error", function (e) {
      log.debug("Caught in stapled(): " + ((e && e.message) || e));
      if (serviceTrust.isUntrusted(e)) {
        reject(e);
        return;
      }
      resolve(false);
    });
    socket.on("close", function () {
      resolve(staple);
    });
    socket.setTimeout(20000, function () {
      socket.destroy();
    });
  });
  log.debug("Leaving stapled().");
  return answer;
}

// The key one listener's plan runs under. A listener whose handshake named
// nothing takes the other's key when that key is RSA or ECDSA, and RSA
// when neither handshake named one. The caller has already declined a key
// the plan does not have.
function planFor(own, other) {
  log.debug("Entering planFor().");
  let chosen = own;
  if (!own.type && (other.type === "rsa" || other.type === "ec")) {
    chosen = { type: other.type, curve: other.curve };
  } else if (!own.type) {
    chosen = { type: "rsa", curve: "" };
  }
  log.debug("Leaving planFor(). " + chosen.type);
  return chosen;
}

// The sentence the job declines with when a listener presents a key the
// plan has no variant for. Empty when both are RSA, ECDSA, or unnamed.
function declineReason(seen) {
  log.debug("Entering declineReason().");
  const foreign = ["main", "ldaps"].filter(function (name) {
    const type = seen[name] && seen[name].type;
    return type && type !== "rsa" && type !== "ec";
  });
  let reason = "";
  if (foreign.length) {
    reason = "the " + foreign[0] + " listener presents a " +
      seen[foreign[0]].type + " certificate, and the plan has a " +
      "variant for RSA and for ECDSA only";
  }
  log.debug("Leaving declineReason()." + (reason ? " declined" : ""));
  return reason;
}

// What is not run, and why — logged by each job so the record is in its
// output as well as here.
function notApplicable(listener, serverKey) {
  log.debug("Entering notApplicable().");
  const key = serverKey || "rsa";
  log.debug("Leaving notApplicable().");
  return PLAN.filter(function (entry) {
    return !appliesTo(entry, listener || "main", key) ||
      (listener && entry.on && entry.on.indexOf(listener) < 0);
  }).filter(function (entry) {
    // appliesTo("main") keeps a script whose `on` excludes main. Asked
    // without a listener, those are not "not applicable": each job passes
    // its listener. A key mismatch is, whichever listener was asked.
    if (!listener && entry.on && entry.serverKey === key) {
      return false;
    }
    if (!listener && entry.on && !entry.serverKey && !entry.skip) {
      return false;
    }
    return true;
  }).map(function (entry) {
    let reason = "";
    if (entry.serverKey && entry.serverKey !== key) {
      reason = entry.skip;
    } else if (!entry.serverKey && entry.skip) {
      reason = entry.skip;
    } else if (listener && entry.notOn && entry.notOn[listener]) {
      reason = entry.notOn[listener];
    } else if (entry.certificate || entry.on === CR) {
      reason = NOT_CR;
    }
    return { script: entry.script, reason: reason };
  });
}

module.exports = {
  PLAN: PLAN,
  LISTENERS: LISTENERS,
  TLSFUZZER_DIR: TLSFUZZER_DIR,
  argsFor: argsFor,
  appliesTo: appliesTo,
  runPlan: runPlan,
  line: line,
  notApplicable: notApplicable,
  summarise: summarise,
  classify: classify,
  exceptionsFor: exceptionsFor,
  curveName: curveName,
  presentedCertificate: presentedCertificate,
  staplesOcsp: staplesOcsp,
  stapled: stapled,
  planFor: planFor,
  declineReason: declineReason,
  WHY: WHY
};

// ---------------------------------------------------------------------------
// BY HAND: node tests/protocol/tlsfuzzer_kit.js <listener> <host> <port>
//   [script-substring...] — with STS_TLSFUZZER_DIR pointing at a tree
// build-tlsfuzzer.sh made, and STS_TLSFUZZER_CERTS at a directory holding
// <kind>.key and <kind>.crt for each client certificate the plan names.
// ---------------------------------------------------------------------------
if (require.main === module) {
  const [listener, host, port, ...only] = process.argv.slice(2);
  const certDir = process.env.STS_TLSFUZZER_CERTS || "";
  const certificates = {};
  if (certDir) {
    fs.readdirSync(certDir).filter(function (f) {
      return /\.key$/.test(f);
    }).forEach(function (f) {
      const kind = f.replace(/\.key$/, "");
      certificates[kind] = { key: path.join(certDir, f),
                             cert: path.join(certDir, kind + ".crt") };
    });
  }
  // The plan follows the certificate the listener presents, as the jobs'
  // does (#321); until #1303 a hand run always ran the RSA plan. A hand run
  // has no /admin-api to read `tls.ocspStapling` from (#2265), so it takes
  // whether the listener staples from a handshake that asks; the job works
  // it out from the setting instead (staplesOcsp()).
  const byHand = async function () {
    log.debug("Entering byHand().");
    const seen = await presentedCertificate(host, port);
    const declined = declineReason({ main: seen });
    if (declined) {
      process.stdout.write("declined: " + declined + "\n");
      log.debug("Leaving byHand(). Declined.");
      return [];
    }
    const cert = planFor(seen, { type: "", curve: "" });
    const staples = await stapled(host, port);
    process.stdout.write("the listener presents " + cert.type +
                         (cert.curve ? " " + cert.curve : "") + " and " +
                         (staples ? "staples" : "does not staple") +
                         " an OCSP response\n");
    log.debug("Leaving byHand().");
    return runPlan({ host: host, port: Number(port),
                     certificates: certificates, serverKey: cert.type,
                     curve: cert.curve, staples: staples },
          listener, { only: only, concurrency: Number(process.env
            .STS_TLSFUZZER_CONCURRENCY || 6),
          onResult: function (r) {
            process.stdout.write(line(r) + "\n");
            if (!r.ok && process.env.STS_TLSFUZZER_OUT) {
              fs.writeFileSync(path.join(process.env.STS_TLSFUZZER_OUT,
                listener + "-" + r.script + ".log"), r.command + "\n" +
                r.output);
            }
          } });
  };
  byHand().then(function (results) {
    const bad = results.filter(function (r) {
      return !r.ok;
    });
    process.stdout.write(results.length + " script(s), " + bad.length +
                         " failed\n");
    process.exit(bad.length ? 1 : 0);
  });
}
