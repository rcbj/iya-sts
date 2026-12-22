---
title: "Per-person quotas on uploads, report results, certificates and key pairs"
kind: security
issue: 2321
pr: 2373
backport: "none — the feature is new in 1.2.0"
---
What one person may store in total is now bounded, beside the cap each file
already had (ASVS 5.0.0 5.2.4). Each limit is a runtime setting, per realm,
and is counted across every node:

* **Risk dataset uploads in progress**: at most
  `risk.uploadsInProgressPerPerson` (2) and
  `risk.uploadBytesInProgressPerPerson` (4 GiB) per administrator, and
  `risk.uploadsInProgressPerRealm` (4) and
  `risk.uploadBytesInProgressPerRealm` (8 GiB) per realm. An upload counts
  from the moment its file begins until its import ends, however it ends.
  One more is refused with HTTP 429 (`STS-RISK-0059`) before a byte is
  stored, on the console and on `POST /admin-api/risk/upload`. A node that
  stops mid-import gives its places back after `risk.importStallMinutes`.
* **Finished report results**: at most `report.artifactsPerPerson` (20),
  counting jobs still queued or running, and `report.artifactBytesPerPerson`
  (256 MB). A new job is refused with `quota_exceeded` (HTTP 429,
  `STS-REPORT-0063`); a job queued earlier fails with the same error before
  it runs or before a result that would pass the bytes is stored. A result
  stops counting when it expires.
* **SSH user certificates**: at most `pki.personSshCertificateMax` (20)
  unexpired, revoked ones included, on the portal and through
  `/admin-api/hardware-tokens/issue-ssh` (HTTP 429, `STS-SSHCA-0012`).

* **A revoked certificate or key pair now counts until it expires** (#2373):
  `pki.personTlsClientCertificateMax`, `pki.applicationTlsClientCertificateMax`,
  `pki.messageSigningCertificateMax` and `pki.personSigningKeyMax` counted
  only valid ones, while a revoked one stays stored until it expires, so
  revoking and issuing again grew the total past the cap. Revoking one no
  longer makes room for another. Somebody who already holds more keeps it
  all and is refused only the next one. TLS client and message-signing
  certificates are counted from a per-holder index, filled from the register
  once per realm, and one is issued to a holder at a time across every node:
  a second at the same moment is refused with HTTP 429 (`STS-PKI-0317`).
  Signing key pairs are issued one at a time per person too. **A key pair
  replaced in the act that issued its successor does not count**: a remote
  PEP's key rotated with `revokePrevious` stops counting as soon as it is
  revoked, so rotation is never refused at the cap. A key pair revoked on
  its own still counts until it expires. A TLS client or message-signing
  certificate issued with `replaces`, naming the valid certificates it
  replaces, is exempt the same way (`STS-PKI-0320` for a serial that is not
  one of them). A revoked key pair stops counting at its expiry date.
  A replaced key pair whose CRL listing fails at the time is listed by the
  `pki.replaced-key-listing` job within minutes (`STS-PKI-0321`), without
  the person acting again.
  Every capped credential (signing key pairs, TLS client and message-signing
  certificates, SSH user certificates) is issued to one holder at a time on
  every node, and a certificate issued and never recorded is revoked
  (`STS-PKI-0322`). An SSH issuance counts the ML-DSA certificate issued
  beside the classical one.
* **ACME External Account Binding keys**: an entry keeps at most 50, bound
  ones included (`STS-ENROLL-0098`, HTTP 429); only unused ones were counted.

See [File uploads](file-uploads.md#how-much-one-person-may-store).
