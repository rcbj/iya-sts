---
title: "Outbound TLS offers only forward-secret suites in product mode, and named profiles map a target to its own parameters"
kind: behaviour-change
issue: 2406
pr: 2410
---

Every TLS connection this service makes — to the database, the secret store,
a mail relay, SCIM and Shared Signals receivers, audit export destinations,
federation partners and the rest — now takes its versions, suites,
key-exchange groups and signature algorithms from an **outbound TLS
profile** (ASVS 5.0.0 12.1.2). Until now no outbound client set a cipher
list, so each offered Node.js's own list, which admits RSA key exchange and
CBC suites against a TLS 1.2 server.

`outboundTls.defaultProfile` is `auto`: in **product mode** that is the
built-in `forward-secret` profile — TLS 1.2 or 1.3, the TLS 1.3 suites and
the four ECDHE AES-GCM TLS 1.2 suites the listeners use, hybrid ML-KEM key
exchange first, no renegotiation. **Development mode is unchanged**
(`node-default`). Named profiles (`outboundTls.profiles`) carry the
listeners' own parameter names plus a client's (`maxVersion`,
`sessionResumption`, `servername`, `alpn`, a truststore to add, a client
certificate), and `outboundTls.rules` maps an https URL prefix, a host, a
domain suffix or a CIDR to one, most specific first. They are on Server
configuration → **Listeners** → *Outbound TLS* and in
`GET /admin-api/listeners`.

**Before upgrading a product deployment**, check that every partner speaks
TLS 1.3 or an ECDHE AES-GCM TLS 1.2 suite. One that does not now fails its
handshake; map it to a wider profile, for example
`[{"id":"legacy-partner","base":"node-default"}]` in `outboundTls.profiles`
and `[{"target":"idp.partner.example","profile":"legacy-partner"}]` in
`outboundTls.rules`, or set `outboundTls.defaultProfile` to `node-default`
to keep the old behaviour everywhere. See
[Outbound TLS profiles](configure-tls.md#outbound-tls-profiles).

The [communication inventory](communications.md#limit-the-hosts-this-service-dials)
now describes filling `security.outboundAllowedHosts`, which stays empty by
default, as a hardening step.
