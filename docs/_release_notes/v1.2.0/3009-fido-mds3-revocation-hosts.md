---
title: "FIDO's metadata passes its revocation check in product mode with no settings changed"
kind: fixed
issue: 3009
---

In product mode the revocation check of FIDO's MDS3 BLOB could not reach
GlobalSign's CRL and OCSP servers, which `security.outboundAllowedHosts` does
not name, so under hard-fail every genuine BLOB was refused. Once the BLOB's
chain has verified to the FIDO root, the import may now reach the revocation
addresses that chain's own certificates name, for that check only. A host
name is required (never an IP address), and every other outbound rule still
applies.
