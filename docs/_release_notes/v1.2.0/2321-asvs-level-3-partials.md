---
title: "ASVS 5.0.0 Level 3: methods refused, outbound limits, archive symlinks"
kind: behaviour-change
issue: 2321
pr: 2322
---

A request for a method a matched route does not serve is answered
**405 Method Not Allowed** with an `Allow` header (`STS-HTTP-0037`); an
unknown path is still 404, and TRACE and CONNECT are never allowed. The SCIM
client, the remote XACML PEP's HTTP client and audit export check the
outbound size limits before they send. A risk-dataset archive entry that is a
symbolic link is refused (`STS-RISK-0033`). The reports application signs in
with `openid profile report:read` only, no longer asking for `email` or
`offline_access`, so its refresh token lasts for the sign-on session; a write
scope is still asked for when a page writes, and an `sts-report` registration
already stored keeps its scopes. A GCP instance-identity document that is
not JSON is refused (`STS-SPIFFE-0156`), and audit export claims its rotation
file name before it renames (`STS-AUDIT-0023`). New settings bound what one
entry keeps: `risk.maxVersionsKept` (8) and `ldap.maxCertificatesPerEntry`
(8, `STS-LDAP-0228`). `keys.kekMaxAgeDays` (365) lets the daily
`keys.kek-age` job rotate the key-encryption key. Identity-assurance claims
released to a relying party no longer carry document, serial or reference
numbers.
