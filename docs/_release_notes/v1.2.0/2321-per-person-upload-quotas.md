---
title: "Per-person quotas on dataset uploads, report results and SSH certificates"
kind: security
issue: 2321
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

See [File uploads](file-uploads.md#how-much-one-person-may-store).
