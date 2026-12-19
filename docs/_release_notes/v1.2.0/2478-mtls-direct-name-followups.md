---
title: "The mutual TLS direct name is the service's, and a certificate transfer is bound to its browser"
kind: security
issue: 2478
pr: 2494
backport: "none — the direct mutual-TLS name is new in 1.2.0"
---

Follow-ups to #1342's direct name for mutual TLS behind a CDN.

`global.mtlsBaseUrl` is a service setting: a realm override is refused
(`STS-CORE-0015`), and a realm administrator cannot write it. A realm
override stored by an earlier 1.2.0 development build stays in the store
and is no longer read (`STS-CORE-0008` at the start); 1.1.0 had no such
setting. While the base is set, `global.publicBaseUrl` and `oauth2.issuer`
cannot be emptied so that nothing pins the issuer, or pinned on the direct
host (`STS-TLS-0100`).

`mtls_endpoint_aliases` gains the device authorization, CIBA and grant
management endpoints where they are on. Each alias is built from the
endpoint's own path, so a realm pinned only by `oauth2.issuer` moves too;
an endpoint the service cannot place is logged once (`STS-TLS-0099`).
AuthZEN's batch and search endpoints move to the direct name with the
single evaluation endpoint, for `mtls` and `mtls+bearer` callers.

The browser's certificate transfer (`certxfer`) is bound to the session of
the browser its navigation token was minted for. Another browser can
neither read the holder nor accept it (`STS-TLS-0098`, 403), which closes
a login cross-site request forgery, and a browser with no session is
offered no token. `/tls/sign-in` answers a failure after the certificate
was placed with a 500 rather than leaving the request open
(`STS-TLS-0101`). The sign-in screen's link reads a custom listener's
advertised base when the sign-in application is mapped to one.

A client using `private_key_jwt` or `client_secret_jwt` behind a CDN
should put the issuer in the assertion's `aud`
([A client assertion's audience](cdn.md#a-client-assertions-audience)).
