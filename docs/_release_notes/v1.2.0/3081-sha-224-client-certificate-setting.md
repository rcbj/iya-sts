---
title: "A setting admits client certificates signed over SHA-224 in product mode, off by default"
kind: security
issue: 3081
pr: 3086
backport: "1.1.x"
---

A new setting, `tls.acceptSha224ClientCertificates`, is off by default in
every mode. When it is on, product mode accepts a TLS client certificate
chain in which the leaf, or a certificate above it other than the anchor, is
signed over SHA-224 or SHA3-224. Such a chain is otherwise refused at three
places since #3070:

* the listeners, where the chain is treated as unverified (`STS-TLS-0104`);
* the SPIRE Server API and the Broker API, which refuse such an X509-SVID
  (`STS-SPIFFE-0160`);
* a certificate forwarded by a trusted proxy under RFC 9440, which is
  refused.

With the setting on, all three accept the chain. No certificate is accepted
silently: each one accepted this way is logged as weak (`STS-TLS-0105`), once
per certificate and process, with its SHA-256 fingerprint.

The setting exists for a partner whose certificate authority cannot yet
re-issue with SHA-256 or better. Development mode is unchanged and accepts
these chains whatever the setting says.

**Upgrading.** Nothing to run, and nothing changes unless the setting is
turned on. Leave it off. If a partner needs it, turn it on, and turn it off
again once the partner has re-issued. See
[TLS](tls.md#client-certificates-signed-over-sha-224).
