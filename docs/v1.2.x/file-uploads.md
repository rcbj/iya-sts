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
| **Person LDIF import**, a person's Import / export tab or `POST /admin-api/users/import-ldif` | Admin Write, after a recent sign-in. A file that names a policy reference needs the Security Administrator | `.ldif`, `text/plain` or `text/x-ldif`, read as text in the browser, or pasted. Exactly one person's record, `uid=<name>,ou=users,…` | 1 MiB (`STS-LDAP-0229`), refused before the file is read; the 5 MB request body limit around it | Created through the same create as the console's form, with its checks. A record carrying anything an import does not take, an `entryUUID`, or a username already in the realm is refused. Credentials in the file are written only in their stored forms; a password only as a hash this service writes. The file is not kept |
| **YubiKey OTP CSV**, Directory → Hardware tokens → YubiKey OTP, or `POST /admin-api/hardware-tokens/import-yubiotp` | Admin Write | `.csv`, `text/csv` or `text/plain`, read as text into the form. One row per key: serial, modhex public identity, hexadecimal private identity, hexadecimal AES key | 4,194,304 characters (the management API's request model). The 5 MB request body limit applies first | Refused in product mode unless `yubiotp.allowPlaintextImport` is on, because the file holds secrets in the clear. Each row is checked; a bad row, a serial or public identity already in the realm, is skipped and named. Each secret is sealed before it is kept. The file is not kept |
| **OATH seed file (PSKC)**, Directory → Hardware tokens → OATH tokens, or `POST /admin-api/hardware-tokens/import-pskc` | Admin Write | `.pskc`, `.xml`, `application/pskc+xml` or `text/xml`, read as text into the form. An RFC 6030 key container, in the clear, under a pre-shared key or under a password | 4,194,304 characters, and from 1 to 2,000 key packages | Parsed with no document type or entity. Each secret's MAC is checked before it is decrypted. A file in the clear is refused in product mode unless `pskc.allowPlaintextImport` is on. Each secret is sealed before it is kept. The file is not kept. See [One-time code tokens](one-time-code-tokens.md#importing-a-vendors-seed-file) |
| **Certificates for certificate sign-in**: an issuer read from its certificate in a sign-in profile (Protocols → PIV, or Server configuration → Listeners), and a person's binding derived from their certificate (Directory → Users → Credentials → Certificate sign-in) | Admin Write | `.pem`, `.crt` or `.cer`, read as text into a box. PEM certificates | 262,144 characters and 64 certificates, checked by `POST /admin-api/console/certificates/inspect` (`STS-ADMIN-0953`) | Read and described, and nothing is kept: the editor takes the digests it needs from the answer. The setting or the person's binding is then saved through its own form |
| **PEM lists for outside PIV issuers and attestation roots** (`piv.externalIssuers`, `piv.attestationAnchors`), on Protocols → PIV | Admin Write | `.pem`, `.crt` or `.cer`, read as text and added to the list | 262,144 characters for each setting (its `maxLength`), refused when the setting is saved; the 5 MB request body limit around it, through `POST /admin-api/config/set-many`. The inspect check above applies to each block added from a file | Kept as the setting's value. Trusted only for the use the setting names |
| **Remote PEP certificate request**, a remote PEP's page, or `POST /admin-api/xacml/issue-pep-credential` | Admin Write | `.csr`, `.pem`, `.req` or `text/plain`, read as text into the form. A PKCS #10 request, PEM or base64 DER, EC P-256 or RSA of 2048 bits or more | 32,768 characters (`STS-XACML-0354`), refused before the request is parsed; the 5 MB request body limit around it | The request's key is certified by the realm's Issuing CA. The request's subject and names are ignored. The request is not kept; the certificate is |
| **Remote PEP reverse-proxy document**, a remote PEP's Reverse proxy tab, or `POST /admin-api/xacml/set-pep-proxy` | Admin Write | `.json` or `application/json`, read as text into the form | 1 MiB of JSON text (`STS-XACML-0355`), refused before it is parsed; the 5 MB request body limit around it. Inside it, at most 64 routes, and 1,024 characters for each text member | Parsed as JSON and checked against the document's grammar; a member it does not name is refused. The normalised document is kept on the PEP's entry |
| **Portal certificate and key files**, on Tokens and keys and OpenPGP keys | The person, after a recent sign-in | A certificate or request (`.pem`, `.crt`, `.cer`, `.csr`, `.req`, `.txt`), an OpenSSH public key (`.pub`, `.txt`), an OpenPGP key or signed message (`.asc`, `.gpg`, `.txt`), or a public key (`.pem`, `.pub`, `.txt`). Checked in the browser for the expected shape, then put in the box | 64 KiB, read in the browser. The account API then limits each value: a PIV request or attestation certificate 32,768 characters, an SSH public key 8,192, an OpenPGP key 65,536, a signed message or S/MIME certificate 16,384 | Only the checked block goes in the box. The server checks the signature, the key and what a certificate says. Text around the block in the file is not sent. For an OpenSSH key, a private key is refused in the browser |
| **RFC 9728 resource metadata** | Admin Write | `.json`, `application/json` | `federation.maxResponseBytes` | Read as JSON and used to fill in the application. The file is not kept |
| **SAML metadata for a service provider** | Admin Write | `.xml`, `application/samlmetadata+xml` | `saml2.spMetadataMaxBytes` (512 KiB) | Parsed with no document type or external entities, checked, and written onto the application's entry |
| **WS-Federation metadata for a relying party** (#2993) | Admin Write | `.xml`, `application/samlmetadata+xml` | `saml2.spMetadataMaxBytes` (512 KiB) | Parsed the same way; its encryption certificate, and its passive endpoint where the entry has no reply URL, are written onto the application's entry |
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

LDIF, RFC 9728 and SAML metadata files are not scanned, and neither are the
YubiKey OTP and PSKC seed files, the certificate and request files, and the
reverse-proxy document. They are never served to anybody. Each is parsed as
data and either becomes configuration or a credential, or is refused.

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
