---
title: "An empty email or URI name constraint is read as every name of its form"
kind: fixed
issue: 2800
pr: 2803
---

A CA certificate can hold an empty `rfc822Name` or URI name constraint,
usually as an excluded subtree, to say that nothing below it may name an
e-mail address or a URI. Such a certificate, and every one under it, was
refused as malformed (`STS-PKI-0196`). The constraint is now applied:
excluded, it refuses a certificate below it that names any address or URI;
permitted, it allows all of them. An empty DNS constraint was already read
this way. A URI that names no host is still refused wherever URIs are
constrained. See [Public key infrastructure](pki.md).
