# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: sts_adapter.py
#
# Runs ONE unmodified tlsfuzzer script against one of this service's TLS
# listeners, adapting the far end in ways no tlsfuzzer script can be told
# on its command line. Nothing here is tlsfuzzer's code: it
# imports the pinned upstream at run time (tests/tlsfuzzer/build-tlsfuzzer.sh)
# and wraps three of its methods, then hands control to the script itself.
#
#   python3 sts_adapter.py [--client-cert-request] [--ldap]
#       [--tls12-aead] [--server-key rsa|ec] SCRIPT ARGS...
#
# --client-cert-request   THE MAIN PORT AND THE DEBUGGER LISTENER ASK EVERY
#   connection for a client certificate and require none (tls/CLAUDE.md), so
#   the server's flight carries a CertificateRequest that almost no tlsfuzzer
#   script expects: each would fail at its first handshake on a message RFC
#   8446 section 4.3.2 and RFC 5246 section 7.4.4 allow. Where the script's
#   own graph has no ExpectCertificateRequest, a CertificateRequest the server
#   sends is PROCESSED by tlsfuzzer's own ExpectCertificateRequest (so its
#   structure is still checked, and it enters the transcript), and the client
#   answers it as a client with no certificate must: an EMPTY Certificate
#   before its ClientKeyExchange (TLS 1.2) or before its Finished (TLS 1.3).
#   A script that does expect one is left exactly as written.
#
# --ldap   LDAPS ON 636 SPEAKS LDAP, and tlsfuzzer's scripts send
#   "GET / HTTP/1.0" and wait for an answer. The directory closes the
#   connection on a request it cannot parse, so every probe that needs the
#   server to answer application data would fail on a question of protocol
#   above TLS. A complete HTTP request a script sends (ending in a blank
#   line, CRLF or bare LF — scripts use both; in one record or split over
#   several, sliced back into the same sizes) is replaced by an LDAP
#   BindRequest (RFC 4511 section 4.2) of THE SAME LENGTH — the name is padded
#   to fit — which the directory answers with one BindResponse in every mode
#   (success, or 48 where product mode refuses the bind). Record sizes and
#   the lengths the length and record-limit scripts compute are unchanged.
#
# --server-key rsa|ec   WHICH CERTIFICATE THE LISTENER PRESENTS (#321),
#   read together with --tls12-aead. rsa is the default, and what is used
#   when the flag is absent: TLS 1.2 suites are retargeted to ECDHE-RSA
#   AES-GCM, and where a script sent no signature_algorithms the RSA list
#   is added. ec retargets those suites to ECDHE-ECDSA AES-GCM and adds the
#   three NIST ECDSA schemes (ecdsa_secp256r1_sha256,
#   ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512) instead. A script's own
#   signature_algorithms list is never rewritten, unless the plan also asks
#   for --retarget-sigalgs.
#
# --retarget-sigalgs   WITH --server-key ec ONLY (#1303). Many scripts test
#   something that has nothing to do with the server's key — record padding,
#   KeyUpdate, a HelloRetryRequest — and still write the RSA schemes into
#   their hello as boilerplate, so an ECDSA listener has nothing to sign with
#   and every probe ends in handshake_failure before it tests anything. This
#   rewrites such a list HASH FOR HASH, entry for entry: each RSA scheme
#   (PKCS #1 v1.5, rsa_pss_rsae_*, rsa_pss_pss_*) becomes the ECDSA scheme
#   with the same hash, so rsa_pss_rsae_sha256 is ecdsa_secp256r1_sha256 and
#   (sha1, rsa) is (sha1, ecdsa). A list keeps its LENGTH — some scripts
#   count the hello's bytes — and its order; duplicates it creates are left
#   in. A list that already names an ECDSA scheme is the script catering for
#   ECDSA on purpose and is left alone. It applies to the signature_algorithms
#   and signature_algorithms_cert extensions a script builds, to the
#   valid_sig_algs of an ExpectServerKeyExchange and to the sig_alg of an
#   ExpectCertificateVerify, which are the same list seen from the server.
#   The plan asks for it only for scripts whose RSA schemes are boilerplate;
#   a script that TESTS RSA signatures (test-sig-algs,
#   test-tls13-rsa-signatures and the rest) never gets it.
#
# This file carries no licence of tlsfuzzer's and no copy of any of its code;
# tlsfuzzer is GPL-2.0 and tlslite-ng LGPL-2.1, fetched and run, never
# vendored (tests/CLAUDE.md, THE TLS FUZZER).
import os
import runpy
import sys


def ber_length(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(body)]) + body


def ldap_bind(total):
    """An LDAPv3 simple BindRequest exactly `total` bytes long, or None."""
    for name_len in range(total, -1, -1):
        name = b'cn=' + b'x' * max(0, name_len - 3) if name_len >= 3 \
            else b'x' * name_len
        body = (b'\x02\x01\x03' + b'\x04' + ber_length(len(name)) + name +
                b'\x80\x00')
        op = b'\x60' + ber_length(len(body)) + body
        seq = b'\x02\x01\x01' + op
        msg = b'\x30' + ber_length(len(seq)) + seq
        if len(msg) == total:
            return msg
        if len(msg) < total:
            return None
    return None


def main():
    argv = sys.argv[1:]
    cert_request = False
    ldap = False
    aead = False
    sigalgs = False
    server_key = 'rsa'
    flags = ('--client-cert-request', '--ldap', '--tls12-aead',
             '--server-key', '--retarget-sigalgs')
    while argv and argv[0] in flags:
        flag = argv[0]
        argv = argv[1:]
        if flag == '--client-cert-request':
            cert_request = True
        elif flag == '--ldap':
            ldap = True
        elif flag == '--tls12-aead':
            aead = True
        elif flag == '--retarget-sigalgs':
            sigalgs = True
        elif not argv or argv[0] not in ('rsa', 'ec'):
            sys.stderr.write('sts_adapter.py: --server-key needs rsa or ' +
                             'ec\n')
            sys.exit(2)
        else:
            server_key = argv[0]
            argv = argv[1:]
    if not argv:
        sys.stderr.write('usage: sts_adapter.py [--client-cert-request] '
                         '[--ldap] [--tls12-aead] [--server-key rsa|ec] '
                         '[--retarget-sigalgs] SCRIPT [ARGS...]\n')
        sys.exit(2)
    script = argv[0]
    root = os.path.dirname(os.path.dirname(os.path.abspath(script)))
    sys.path[:0] = [root]

    from tlsfuzzer import runner as fuzz_runner
    from tlsfuzzer import messages as fuzz_messages
    from tlsfuzzer.expect import ExpectCertificateRequest, \
        ExpectCertificateVerify, ExpectServerHello, ExpectServerKeyExchange
    from tlslite import messagesocket
    from tlsfuzzer.helpers import RSA_SIG_ALL
    from tlslite.constants import CipherSuite, ContentType, ExtensionType, \
        GroupName, HandshakeType
    from tlslite.extensions import SignatureAlgorithmsExtension, \
        SupportedGroupsExtension

    # A REPLY IS WAITED FOR LONGER THAN tlsfuzzer's FIVE SECONDS
    # (2026-09-27). Every script builds `Connect(host, port)` with that
    # module's default, and under the suite's parallel lanes a busy service
    # took longer than five seconds over a handshake now and then — a
    # "Timeout when waiting for peer message" on a probe that passes alone,
    # in a different script each run. The documented exceptions that expect
    # a timeout still get one, later. STS_TLSFUZZER_TIMEOUT_S overrides.
    wait = float(os.environ.get('STS_TLSFUZZER_TIMEOUT_S') or 15)
    original_connect_init = fuzz_messages.Connect.__init__

    def connect_init(self, hostname, port, version=(3, 0), timeout=5):
        original_connect_init(self, hostname, port, version,
                              max(timeout, wait))
    fuzz_messages.Connect.__init__ = connect_init

    current = {'state': None, 'request': False, 'key_exchange': False}

    original_init = fuzz_runner.Runner.__init__

    def runner_init(self, conversation):
        original_init(self, conversation)
        current['state'] = self.state
        current['request'] = cert_request and not graph_has(
            conversation, ExpectCertificateRequest)
        current['key_exchange'] = aead and not graph_has(
            conversation, ExpectServerKeyExchange)
        self.state.sts_request_pending = False
    fuzz_runner.Runner.__init__ = runner_init

    original_recv = messagesocket.MessageSocket.recvMessageBlocking

    def handshake_type(res):
        if (isinstance(res, tuple) and
                res[0].type == ContentType.handshake and res[1].bytes):
            return res[1].bytes[0]
        return None

    def recv(self):
        while True:
            res = original_recv(self)
            state = current['state']
            kind = handshake_type(res)
            if state is None or kind is None:
                return res
            msg = fuzz_messages.Message(res[0].type, res[1].bytes)
            if current['request'] and \
                    kind == HandshakeType.certificate_request:
                ExpectCertificateRequest().process(state, msg)
                state.sts_request_pending = True
                continue
            if current['key_exchange'] and \
                    kind == HandshakeType.server_key_exchange:
                ExpectServerKeyExchange().process(state, msg)
                continue
            return res
    messagesocket.MessageSocket.recvMessageBlocking = recv

    if aead:
        swap = aead_substitutes(CipherSuite, server_key)
        ecdhe = set(swap.values())
        if server_key == 'ec':
            from tlslite.constants import SignatureScheme
            injected_sigs = [getattr(SignatureScheme, name)
                             for name in ecdsa_schemes()]
        else:
            injected_sigs = RSA_SIG_ALL

        # Suite for suite, never merged: a list keeps its LENGTH, because
        # the fuzzing scripts address a ClientHello's bytes by offset.
        def substitute(ciphers):
            if not ciphers:
                return ciphers
            return [swap.get(one, one) for one in ciphers]

        chg = fuzz_messages.ClientHelloGenerator
        original_chg = chg.__init__

        def chg_init(self, ciphers=None, *args, **kwargs):
            original_chg(self, substitute(ciphers), *args, **kwargs)
        chg.__init__ = chg_init

        # A script written for RSA key exchange sends neither extension, and
        # ECDHE needs both: without signature_algorithms a TLS 1.2 server may
        # only sign with SHA-1 (RFC 5246 section 7.4.1.4.1), which OpenSSL's
        # default security level refuses. Added only where the script sent
        # none of its own, at GENERATION, FIRST in the script's own
        # dictionary — some scripts go on to change the dictionary they
        # passed, and fuzz at offsets counted from the end — and NEVER to a
        # ClientHello a script fuzzes, pads or truncates by byte position:
        # added bytes would move every offset it names. Such a hello is
        # built to be refused while it is parsed, before any suite is chosen.
        original_generate = chg.generate

        def chg_generate(self, state):
            if self.ciphers and ecdhe.intersection(self.ciphers) and \
                    not self.ssl2 and not getattr(self, 'sts_by_offset',
                                                  False):
                if self.extensions is None:
                    self.extensions = {}
                added = []
                if ExtensionType.signature_algorithms not in self.extensions:
                    added.append((ExtensionType.signature_algorithms,
                                  SignatureAlgorithmsExtension()
                                  .create(injected_sigs)))
                if ExtensionType.supported_groups not in self.extensions:
                    added.append((ExtensionType.supported_groups,
                                  SupportedGroupsExtension().create(
                                      [GroupName.x25519,
                                       GroupName.secp256r1])))
                if added:
                    theirs = list(self.extensions.items())
                    self.extensions.clear()
                    self.extensions.update(added)
                    self.extensions.update(theirs)
            return original_generate(self, state)
        chg.generate = chg_generate

        def by_offset(name):
            original = getattr(fuzz_messages, name)

            def wrapped(generator, *args, **kwargs):
                generator.sts_by_offset = True
                return original(generator, *args, **kwargs)
            setattr(fuzz_messages, name, wrapped)
        for name in ('fuzz_message', 'pad_handshake', 'truncate_handshake'):
            by_offset(name)

        esh = ExpectServerHello
        original_esh = esh.__init__

        def esh_init(self, *args, **kwargs):
            if kwargs.get('cipher') is not None:
                kwargs['cipher'] = swap.get(kwargs['cipher'],
                                            kwargs['cipher'])
            original_esh(self, *args, **kwargs)
        esh.__init__ = esh_init

    if sigalgs and server_key == 'ec':
        # At CONSTRUCTION: the scripts build every extension and every
        # expectation before anything is sent, and a fuzzer that later
        # rewrites the hello's bytes by offset finds them where they were,
        # since no entry changed size.
        # Both extension classes inherit one create(values) from tlslite's
        # ListExtension, shared with supported_groups and the rest, so the
        # wrapper is set on each of the two classes and on no other.
        from tlslite.extensions import SignatureAlgorithmsCertExtension

        def retarget_create(ext_class):
            original = ext_class.create

            def create(self, values=None, *args, **kwargs):
                return original(self, ecdsa_for_rsa(values), *args,
                                **kwargs)
            ext_class.create = create
        retarget_create(SignatureAlgorithmsExtension)
        retarget_create(SignatureAlgorithmsCertExtension)

        original_ske = ExpectServerKeyExchange.__init__

        def ske_init(self, *args, **kwargs):
            args = list(args)
            if len(args) > 2:
                args[2] = ecdsa_for_rsa(args[2])
            if 'valid_sig_algs' in kwargs:
                kwargs['valid_sig_algs'] = ecdsa_for_rsa(
                    kwargs['valid_sig_algs'])
            original_ske(self, *args, **kwargs)
        ExpectServerKeyExchange.__init__ = ske_init

        original_cv = ExpectCertificateVerify.__init__

        def cv_init(self, *args, **kwargs):
            args = list(args)
            if len(args) > 1 and args[1] is not None:
                args[1] = ecdsa_for_rsa([args[1]])[0]
            if kwargs.get('sig_alg') is not None:
                kwargs['sig_alg'] = ecdsa_for_rsa([kwargs['sig_alg']])[0]
            original_cv(self, *args, **kwargs)
        ExpectCertificateVerify.__init__ = cv_init

    if cert_request:
        def send_empty_certificate(state, queue):
            gen = fuzz_messages.CertificateGenerator()
            msg = gen.generate(state)
            if queue:
                state.msg_sock.queueMessageBlocking(msg)
            else:
                state.msg_sock.sendMessageBlocking(msg)
            gen.post_send(state)
            state.sts_request_pending = False

        cke = fuzz_messages.ClientKeyExchangeGenerator
        original_cke = cke.generate

        def cke_generate(self, state):
            if getattr(state, 'sts_request_pending', False) and \
                    state.version < (3, 4):
                send_empty_certificate(state, self.queue)
            return original_cke(self, state)
        cke.generate = cke_generate

        fin = fuzz_messages.FinishedGenerator
        original_fin = fin.generate

        def fin_generate(self, state):
            if getattr(state, 'sts_request_pending', False) and \
                    state.version >= (3, 4):
                send_empty_certificate(state, self.queue)
            return original_fin(self, state)
        fin.generate = fin_generate

    if ldap:
        adg = fuzz_messages.ApplicationDataGenerator
        original_adg = adg.__init__
        # A request a script splits over several records ("GET", KeyUpdate,
        # " / HTTP/1.0\r\n\r\n") is gathered as its generators are built —
        # the conversation is a graph built before anything is sent — and
        # the bind is sliced back into the same fragment sizes. Until the
        # request is complete, and if it never is ("GET /", then the record
        # under test), its pieces are the beginning of a longer bind: the
        # directory closes a connection whose first octet begins no LDAP
        # message (#3128), and waits for the rest of one that does (#3210).
        pending = []
        # What the script wrote so far: the payloads are rewritten at once.
        asked = []

        def adg_init(self, payload, *args, **kwargs):
            original_adg(self, payload, *args, **kwargs)
            data = bytes(payload)
            begins = data.startswith(b'GET ') or \
                (data and b'GET '.startswith(data))
            if begins:
                del pending[:]
                del asked[:]
            if not pending and not begins:
                return
            pending.append(self)
            whole = b''.join(asked + [data])
            del asked[:]
            complete = whole.endswith((b'\n\n', b'\r\n\r\n'))
            bind = ldap_bind(len(whole) + (0 if complete else 64))
            if bind is not None:
                at = 0
                for one in pending:
                    size = len(one.payload)
                    one.payload = bytearray(bind[at:at + size])
                    at += size
            if complete:
                del pending[:]
            else:
                asked.append(whole)
        adg.__init__ = adg_init

    sys.argv = argv
    runpy.run_path(script, run_name='__main__')


def ecdsa_schemes():
    """The NIST ECDSA schemes added for an ECDSA listener when a script
    sent no signature_algorithms (#321). SHA-1, SHA-224 and brainpool
    are not among them."""
    return ('ecdsa_secp256r1_sha256',
            'ecdsa_secp384r1_sha384',
            'ecdsa_secp521r1_sha512')


# Each RSA scheme, as tlslite writes it (hash, signature), and the hash of
# the ECDSA scheme that replaces it: PKCS #1 v1.5 with MD5 through SHA-512
# (signature 1), rsa_pss_rsae_sha256/384/512 (8, 4-6) and
# rsa_pss_pss_sha256/384/512 (8, 9-11). ECDSA is signature 3, and (4, 3),
# (5, 3) and (6, 3) are ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384 and
# ecdsa_secp521r1_sha512 in TLS 1.3's names.
RSA_TO_ECDSA_HASH = {
    (1, 1): 1, (2, 1): 2, (3, 1): 3, (4, 1): 4, (5, 1): 5, (6, 1): 6,
    (8, 4): 4, (8, 5): 5, (8, 6): 6,
    (8, 9): 4, (8, 10): 5, (8, 11): 6}


def ecdsa_for_rsa(algs):
    """A signature list with each RSA scheme replaced by the ECDSA scheme
    of the same hash, entry for entry (#1303). None, an empty list and a
    list that already names an ECDSA scheme come back unchanged."""
    if not algs:
        return algs
    pairs = [tuple(one) for one in algs]
    if any(len(one) == 2 and one[1] == 3 for one in pairs):
        return algs
    return [(RSA_TO_ECDSA_HASH[one], 3) if one in RSA_TO_ECDSA_HASH
            else orig for one, orig in zip(pairs, algs)]


def aead_substitutes(suite, server_key):
    """The TLS 1.2 suites scripts offer by default — CBC or GCM, with RSA,
    DHE or ECDHE key exchange — each mapped to the ECDHE AES-GCM suite of
    the same key size this service offers. ECDHE-RSA when the listener's
    certificate is RSA, ECDHE-ECDSA when it is ECDSA (#321)."""
    if server_key == 'ec':
        small = suite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        large = suite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    else:
        small = suite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        large = suite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    swap = {}
    for kex in ('RSA', 'DHE_RSA', 'ECDHE_RSA', 'ECDHE_ECDSA'):
        for bulk, target in (('AES_128_CBC_SHA', small),
                             ('AES_128_CBC_SHA256', small),
                             ('AES_256_CBC_SHA', large),
                             ('AES_256_CBC_SHA256', large),
                             ('AES_256_CBC_SHA384', large),
                             ('AES_128_GCM_SHA256', small),
                             ('AES_256_GCM_SHA384', large)):
            name = 'TLS_' + kex + '_WITH_' + bulk
            if hasattr(suite, name):
                swap[getattr(suite, name)] = target
    return swap


def graph_has(conversation, kind):
    seen = set()
    todo = [conversation]
    while todo:
        node = todo.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, kind):
            return True
        todo.append(getattr(node, 'child', None))
        todo.append(getattr(node, 'next_sibling', None))
    return False


if __name__ == '__main__':
    main()
