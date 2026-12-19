---
title: A federated sign-in keeps only a digest of its nonce
kind: security
issue: 2866
pr: 2876
backport: "1.1.x"
---
While a federated OpenID Connect or DiscourseConnect sign-in was in flight,
this service kept the nonce it sent to the partner in the clear in the
sign-in's stored state. It now keeps only a SHA-256 digest of it, compares
the nonce the partner sends back by digest in constant time, and no longer
quotes either nonce in a refusal. The PKCE code verifier is still kept, as
RFC 7636 requires it to be sent to the token endpoint. Sign-ins already in
flight when the service is upgraded are still checked.
