---
title: "A cryptographic inventory, discovered from the source"
kind: added
issue: 2321
pr: 2345
---
[Cryptographic inventory](crypto-inventory.md) is a new page listing every
place the service performs cryptography: each purpose with its algorithms,
every library that performs cryptography and where it is used, and every
file outside `common/crypto.js` that holds any (ASVS 5.0.0 11.1.3). The page
is generated from `common/crypto_impl/crypto_inventory.js`, and a test parses
every source file of the service and fails when it finds a call of Node.js's
`crypto` or Web Crypto, a use of a crypto engine or a crypto library that the
inventory does not list, or a listed one it no longer finds.
