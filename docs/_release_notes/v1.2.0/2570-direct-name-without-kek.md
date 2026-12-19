---
title: "The direct mutual-TLS name's sign-in is offered without a key-encryption key"
kind: fixed
issue: 2570
pr: 2571
---
A development-mode service running without request workers holds no
key-encryption key, and on such a service the sign-in screen never offered
the certificate sign-in on the direct mutual-TLS name: the navigation token
it needs could not be made. The token is now made under a key the process
holds when there is no key-encryption key. A service with request workers,
several nodes or product mode is unchanged.
