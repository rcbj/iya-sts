---
title: File uploads
nav_order: 15
---

# File uploads

This page lists every place iya-sts accepts a file: which types and extensions,
the largest size, and what happens to it.

## The uploads

| Upload | Who | Permitted type and extension | Largest size | What happens to the file |
|---|---|---|---|---|
| **Profile photo**, on the portal | The person | JPEG or PNG, decided by the bytes. The name is not used | `profilePhoto.maxFileBytes` (5 MiB) to choose; the browser crops it, and `profilePhoto.maxStoredBytes` (1 MiB, at most 3 MiB) is what the service keeps. Pixels: `profilePhoto.minPixels` (250) to `profilePhoto.maxPixels` (4096) | Its metadata is removed before it is kept. Served with `X-Content-Type-Options: nosniff` under a sandboxing policy |
| **Partner's profile photo** | A federation partner | JPEG or PNG, decided by the bytes | `profilePhoto.maxStoredBytes` | The same. Dropped if it is not an image |
| **Sign-in logo**, console or `POST /admin-api/branding/logo` | Admin Write | PNG, JPEG or WebP, decided by the bytes | `branding.logoMaxBytes` (256 KiB, at most 2 MiB). Sides from a fixed minimum to 2048 pixels | Its metadata is removed before it is kept (since 1.2.0): EXIF, XMP, a PNG's text chunks and anything after the image's end. A file that cannot be read to its end is refused (`STS-AUTHN-0624`). Served with `nosniff` under a sandboxing policy |
| **Risk dataset** | Admin Write | The format chosen for the dataset; on the console, a format that fixes an extension must have it (optionally with `.gz` or `.zip`). gzip, and zip holding exactly one file, are detected from the bytes. A file in which more than `risk.maxSkippedLinesPercent` (10) of the lines are not rows of the format is refused | `risk.uploadMaxBytes` (2 GiB) as sent. Expanded: `risk.expandedMaxBytes` (8 GiB) and `risk.expansionMaxRatio` (100) | Streamed to `risk.uploadDirectory`, read into the database as data, and deleted when the import ends |
| **Application LDIF import** | Admin Write | `.ldif`, `text/plain` or `text/x-ldif`. Exactly one application record | The 5 MB request body limit | Read as text and written as one application. A record carrying anything an import does not take is refused. The file is not kept |
| **RFC 9728 resource metadata** | Admin Write | `.json`, `application/json` | `federation.maxResponseBytes` | Read as JSON and used to fill in the application. The file is not kept |
| **SAML metadata for a service provider** | Admin Write | `.xml`, `application/samlmetadata+xml` | `saml2.spMetadataMaxBytes` (512 KiB) | Parsed with no document type or external entities, checked, and written onto the application's entry |
| **FIDO and Android datasets** | Scheduled jobs | The publisher's format, after signature or hash checks | `risk.mdsMaxBytes`, and each job's own cap | Stored as data |

An operator can also place a risk dataset in `risk.datasetsDirectory`, and run a
[bulk directory import](bulk-import.md) from the command line. Neither is an
upload.

## How much one person may store

Each file above has its own limit, and since 1.2.0 so does each person's total
(ASVS 5.0.0 5.2.4). Every limit is a setting, per realm, changed at runtime,
and counted across every node:

| What a person stores | How many | How many bytes | Refused with |
|---|---|---|---|
| **Profile photo** | One, replaced in place | `profilePhoto.maxStoredBytes` | — |
| **Sign-in logo** | One per realm, replaced in place | `branding.logoMaxBytes` | — |
| **Risk dataset uploads in progress**, from the moment the file begins until its import ends | `risk.uploadsInProgressPerPerson` (2), and `risk.uploadsInProgressPerRealm` (4) for everybody in the realm | `risk.uploadBytesInProgressPerPerson` (4 GiB) and `risk.uploadBytesInProgressPerRealm` (8 GiB). An upload counts the length it declares, or `risk.uploadMaxBytes` without one | HTTP 429, `STS-RISK-0059`, before a byte is stored |
| **Finished report results** ([Reports](reporting.md)) | `report.artifactsPerPerson` (20), queued and running jobs included | `report.artifactBytesPerPerson` (256 MB) | HTTP 429 `quota_exceeded` when a job is queued; a job already queued fails with `quota_exceeded` before it runs, or before its result is stored |
| **SSH user certificates** ([PKI](pki.md)) | `pki.personSshCertificateMax` (20) unexpired, revoked ones included | each is a few kilobytes | HTTP 429, `STS-SSHCA-0012`; a request naming no person, HTTP 400, `STS-SSHCA-0013` |
| **TLS client and message-signing certificates** | `pki.personTlsClientCertificateMax`, `pki.applicationTlsClientCertificateMax`, `pki.messageSigningCertificateMax` (5 each) unexpired, revoked ones included | each is a few kilobytes | the cap's code (`STS-PKI-0170`, `0180`, `0220`); a second issuance to the same holder while one is running, HTTP 429 `STS-PKI-0317`; while the realm's count is first filled, HTTP 503 `STS-PKI-0324` |
| **Assertion signing key pairs** | `pki.personSigningKeyMax` (5) unexpired per profile, revoked ones included | each is a few kilobytes | `STS-PKI-0223` |
| **ACME External Account Binding keys** | 10 unused, and 50 kept, bound ones included | each is a few hundred bytes | HTTP 409 `STS-ENROLL-0044`; HTTP 429 `STS-ENROLL-0098` |

**A revoked certificate or key pair is kept until it expires, so it counts
until then** (since 1.2.0, #2373): revoking one no longer makes room for
another. Somebody who already held more than the cap keeps what they hold and
is refused only the next one. The one exception is a rotation that revokes
the key pair it replaces in the same act — a remote PEP's signing key issued
with `revokePrevious` ([Remote PEP](remote-pep.md)): the replaced key pair
stops counting at once, so such a rotation can run indefinitely. The same
holds for a TLS client or message-signing certificate issued with
`replaces`, naming the valid certificates it replaces. Expiry is read from
the certificate's date, so a revoked one stops counting when it expires.
Each of these is issued to one holder at a time, on every node.

The other things a person keeps on the portal were already capped per person
by everything they hold: enrolled certificates
(`pki.enrollmentMaxCertificatesPerEntry`, unexpired, revoked ones included),
certificates on the entry (`ldap.maxCertificatesPerEntry`), passkeys
(`webauthn.maxKeysPerPerson`), devices (`devices.maxPerPerson`), app passwords
(`appPasswords.maxPerPerson`), SCEP challenges (10 unused; a used one is
dropped) and DIDs (`did.personMaxPerPerson` active and 25 records in all). An
OpenPGP key and an S/MIME certificate are one each, replaced in place.

A dataset upload's place is given back when its import ends, however it ends.
If a node stops in the middle of one, its places are given back within two
periods of `risk.importStallMinutes` (15), however busy the realm is: a
live upload is carried into each new period by its process, and one nobody
carries forward leaves the count. A report result is given
back when it expires (`report.artifactRetentionS`).

## When a file is malicious

With [malware scanning](malware-scanning.md) on, profile photos, logos, partner
photos and uploaded risk datasets go to the antivirus service before they are
kept. A flagged file is refused and nothing is stored. A file the scanner cannot
answer for is refused too.

LDIF, RFC 9728 and SAML metadata files are not scanned. They are never served to
anybody. Each is parsed as data and either becomes configuration or is refused.

A risk dataset is read as rows and is never executed or served.

## How a file is made safe to download

Images are the only uploaded files the service serves to others. Each is served
with its checked type, `X-Content-Type-Options: nosniff`, a sandboxing Content
Security Policy, so a browser cannot run one as a page, and a
`Content-Disposition` with a fixed file name (`profile-photo` or `logo`), never
the name it was uploaded under.

Files the service generates for an administrator (exports, reports, the LDIF
export) are sent as named downloads.

## Related

* [Malware scanning](malware-scanning.md)
* [Sign-in appearance](sign-in-appearance.md)
* [Risk scoring](risk-scoring.md#uploading-a-file)
