---
title: Data classification
nav_order: 15
---

# Data classification

This page sorts the data iya-sts handles into protection levels and says what
each level requires. It describes **product mode on a PostgreSQL store**, which
is the only configuration that keeps the data this page covers.
[Encryption at rest](encryption-at-rest.md) explains the sealing mechanism, and
`/admin/encryption` in the running service lists exactly what is sealed. This
page says why it is sealed and what else applies.

The service does not know which laws apply to your deployment. The two personal
levels below are the data that privacy laws such as the GDPR usually cover.
Deciding the lawful basis, the notice you give people, and the retention your
policy requires is your responsibility. The settings named here are how you put
those decisions into effect.

## The levels

| Level | What it is | Examples |
|---|---|---|
| **Restricted** | Lets whoever holds it act as the service, as an application, or as a person, for as long as it stays valid | The key-encryption key, data encryption keys, signing and CA private keys, Kerberos long-term keys, client secrets, GNAP shared and macaroon keys, federation client secrets, TOTP secrets, the database password, audit export tokens, secret-destination credentials |
| **Restricted (verifier)** | One-way form of a credential, which still allows offline guessing | Password hashes, recovery codes, app passwords, device secrets |
| **Bearer** | Works when presented, for a short time | Session cookies, access, refresh and ID tokens, authorization codes, SAML artifacts, emailed link tokens, sign-in step ids, Kerberos tickets |
| **Sensitive personal** | Personal data whose exposure causes particular harm | Identity verification evidence with document numbers (`stsIdaVerification`), the IP addresses kept for risk scoring |
| **Personal** | Identifies or describes a person | Directory attributes (names, mail, telephone, group memberships), profile photos, sign-in history, the claims in a token or an assertion, consent records, device records |
| **Internal** | Describes the deployment and its operation | Settings, audit rows, statistics, scheduler runs |
| **Public** | Published on purpose | JWKS, metadata documents, certificates, CRLs, OCSP answers |

Data that is only encoded is protected at the level of what it contains. See
[Encoded is not encrypted](#encoded-is-not-encrypted).

## What each level requires

### Restricted

| Requirement | Rule, and the control that implements it |
|---|---|
| Encryption | Sealed with AES-256-GCM before it reaches the store, under a data key per realm and kind of data, or AES-256-SIV for directory data when `keys.directoryCipher` says so. The key-encryption key stays outside the database. |
| Integrity | Authenticated encryption. A sealed value is bound to its data key, and a data key to its realm and kind of data. Tampering fails the decryption. |
| Transit | TLS only, and never in a URL. A private key leaves the service only in the reply that hands it over: to the person it was made for, or to a caller holding Admin Write. |
| Retention | As long as it is needed. Keys follow the [key lifecycle](key-management.md). A superseded data key is destroyed once nothing is sealed under it. |
| Logging | Never recorded. The audit log carries no credential, by construction. Export destinations remove `password`, `secret`, `token`, `authorization`, `client_secret` and the other names on [Audit export](audit-export.md#what-a-destination-receives). |
| Access | Withheld from every LDAP read, administrators included (`withholdsDirectorySecrets`), and masked in every GET answer of the management API. See [Field-level access](field-access.md). |
| Database encryption | Application-level sealing, so a copy of the database does not reveal it. Add storage-level encryption for everything else. |
| Privacy | Not applicable. |

A verifier is hashed with scrypt, not sealed, and the plaintext is never stored.
An app password or recovery code is shown once.

### Bearer

| Requirement | Rule, and the control that implements it |
|---|---|
| Encryption | Minted rows (sessions, tokens, codes, artifacts) are sealed in the store. The row's name, which is often the credential itself, is sealed too and found by a keyed digest. |
| Integrity | Tokens and assertions are signed. A refresh token is encrypted. |
| Transit | TLS. Over TLS the session cookie is `__Host-` or `__Secure-` prefixed, and Secure. Emailed links carry their token in the URL fragment. |
| Retention | The artifact's own lifetime. See [Sessions](sessions.md#how-long-a-session-may-last-and-why). |
| Logging | Never recorded in the audit log. Authorization codes, step ids and similar values in a path or query are replaced with `(redacted)`. |
| Access | Only the holder. `/admin/sessions` shows who is signed in, never the cookie. |
| Database encryption | As for Restricted. |
| Privacy | A pairwise or ephemeral `sub` keeps relying parties from correlating a person. |

### Sensitive personal

| Requirement | Rule, and the control that implements it |
|---|---|
| Encryption | Sealed. `stsIdaVerification` is sealed under the home cell's key where there is one. A risk assessment's address is sealed, and also kept as its /24 or /48 network. |
| Integrity | Authenticated encryption. |
| Transit | TLS. |
| Retention | Identity verification evidence is removed `oauth2.idaEvidenceRetentionDays` (730) after the verification's time by a daily job; the record keeps its trust framework, level, time, process and verified claims, and says when the evidence went. 0 keeps it until the entry is deleted. See [Retention](#retention). Risk data follows `risk.assessmentRetentionDays` (90), `risk.historyRetentionDays` (180) and `risk.failureRetentionDays` (30). |
| Logging | Never in the audit log. |
| Access | `stsIdaVerification` is withheld from every LDAP read. |
| Database encryption | Application-level sealing. |
| Privacy | Reduced precision for addresses (a network, a keyed digest). Released in a token only where the request and consent allow it. Browser fingerprinting is off by default. |

### Personal

| Requirement | Rule, and the control that implements it |
|---|---|
| Encryption | On PostgreSQL every entry's attributes are sealed as one blob. The DN and the attribute names stay readable, and lookup values are stored as keyed digests. |
| Integrity | Authenticated encryption in the store. Signatures in a token or assertion. |
| Transit | TLS. Encrypting a token is optional per client; see below. |
| Retention | Until the entry is deleted. Dormant and disabled accounts are listed for review (`account.dormantAfterDays`, 365; `account.disabledReviewAfterDays`, 90) and deleted only where `account.deleteDormantAfterDays` is set; see [Retention](#retention). Sign-in history follows `audit.authenticationHistoryDays` on the portal and the audit log's own cap. |
| Logging | Named in the audit log only as far as needed: an actor, a target, a DN. A modify names the attributes changed and never their values. |
| Access | A person reads their own entry. Another person's entry is not readable over LDAP by default. See [Field-level access](field-access.md). |
| Database encryption | Sealing of the entry. Use storage-level encryption underneath. |
| Privacy | Consent before release, pairwise or ephemeral subjects, selective disclosure in verifiable credentials, the realm's scope and claim rules, and a person's DID released only on their own consent. |

### Internal

| Requirement | Rule, and the control that implements it |
|---|---|
| Encryption | Audit rows and other minted rows are sealed where they persist. Secret settings are sealed. Other settings are plain JSON. |
| Integrity | Sealing where sealed. Audit rows carry a keyed checksum chained to the row before, and their table refuses an update or delete by the service's role. Stored settings rely on the database's own access control. |
| Transit | TLS, including the database connection, which is verified by default on this stack. |
| Retention | `audit.maxEvents` (5000 per realm) and the destinations you export to. Stored audit rows are in `sts_audit`, which the service's own database role can add to and read and cannot change or delete (ASVS 5.0.0 16.4.2); the table owner's retention keeps at least 1000 per realm, and nothing younger than thirty days. |
| Logging | See [the logging inventory](logging-inventory.md). |
| Access | Admin Read in the realm. |
| Database encryption | Storage-level encryption. |

### Public

No confidentiality requirement. Key documents are served with
`Cache-Control: no-store` so that a client never holds a stale key.

## Retention

Each class's retention is enforced by the service, not left to an operator's
script (ASVS 5.0.0 14.2.7).

**Identity-verification evidence expires.** The evidence on a person's
identity verifications (document numbers, an issuer and a serial, the details
of a record or a voucher) is removed `oauth2.idaEvidenceRetentionDays` after
the verification's `time`: 730 days by default, set per realm on Protocols →
OAuth 2.0 / OIDC, 0 to keep it. A daily job,
`identity-assurance.evidence-retention`, does it. What stays is what a released
claim stands on: the trust framework, the assurance level, the time, the
verification process and the claims with the values that were verified.
OpenID Connect for Identity Assurance makes `evidence` optional on a
verification, so the record is still a whole one, and the person's identity
assurance level and their ordinary `verified_claims` do not change. A request
that asks for evidence is no longer satisfied by that record and its element is
omitted, as the specification says. Each record carries `evidenceRemoved` with
the time, and each person is audited
(`identity-assurance.evidence-expired`, naming the records, never a value),
with one row per run (`identity-assurance.evidence-retention`). The job reads
an index of when each person's oldest evidence was verified, never the whole
directory.

**Dormant and disabled accounts are flagged, not deleted.** Directory →
Account review (and `GET /admin-api/account-review`) lists, a page at a time,
the people who have not been active for `account.dormantAfterDays` (365) and
the accounts disabled for more than `account.disabledReviewAfterDays` (90).
Active means a sign-in, a refresh token redeemed, a sign-on session used
again, a GNAP grant continued or a Kerberos ticket renewed, so somebody using
only a mobile app's refresh token is not dormant. The
service records each person's last activity from 1.2.0; a person not seen since
is counted from their last multi-factor sign-in or their creation, and the list
says which. An optional daily job, `account.delete-dormant`, is off until
`account.deleteDormantAfterDays` is set above 0; then it deletes an account
that has stayed listed that many days more, through the same delete an
administrator uses and only if the name still belongs to the person who was
listed. It never deletes a service account, anybody still holding a sign-on
session or a token, the bootstrap administrator or the last holder of a
console role, and it leaves console administrators and people a SCIM client or
a federation partner provisioned listed but not deleted unless
`account.deleteIncludes` names them. A person whose entry cannot be read at
that moment is skipped and asked again the next day. Two SCIM cases are not
recognised as SCIM: a person moved to another cell, and a person created by
hand whom a SCIM client manages later. A realm with such people leaves the
delete off. Time before the service began recording
activity is not counted, so an upgrade never makes anybody due for deletion.
With the defaults nothing about people is deleted automatically.

## Masked in the user interface

The admin console and the user portal draw some values masked until somebody
asks to see them (ASVS 5.0.0 14.2.6): two dots-and-digits groups such as
`•••• ••21`, keeping the last two characters of a value of six or more, and
a date or a short value wholly masked. Every mask is the same length, so it
says nothing about the value's length.

**What is masked by default** is set once, in the directory model
(`models/directory/names.tsp`, the `masked` list beside `secret`): every
telephone number (`telephoneNumber`, `mobile`, `homePhone`, `pager`,
`facsimileTelephoneNumber`, `internationalISDNNumber`, `telexNumber`), a home
address (`homePostalAddress`), a date and place of birth
(`schacDateOfBirth`, `placeOfBirthCountry`, `placeOfBirthRegion`,
`placeOfBirthLocality`) and identity evidence (`stsIdaVerification`). A
realm adds its own by marking a custom attribute **masked** in
[the attribute policy](policies.md#the-attribute-policy). Names, usernames
and email addresses are never masked.

**Show** beside a masked value reveals that one value in place, and
**Hide** masks it again. Both are buttons, reached from the keyboard and
labelled in the reader's language.

**Masking keeps a value off the screen until Show is pressed. It does not
withhold the value from the browser.** The page already holds the whole
value, in an element that is hidden until Show, because the API answer the
page is drawn from carries it. Anybody who can open the page, read its
source or call the API can read the value without pressing Show. Masking
protects against a value being read off a screen by somebody standing
nearby, or captured in a screenshot or a screen share. It is not an access
control: who may read a value at all is decided by the console's roles and
the API's gate.

* **On the console**, pressing Show on a value of somebody else's entry
  writes the audit row `directory.value-revealed` first, naming who, which
  entry and which attribute, never the value. If that request is refused or
  fails, the value is not shown on the screen. An administrator's own entry
  writes no row. Admin Read is enough, and the request counts against the
  same per-person budget as the management API's writes.
  **The row records that Show was pressed in the console. It is not a record
  of access to the data**, and a missing row does not mean nobody saw the
  value: it was already in the page, in every API answer, in the exports and
  in the reports.
* **On the portal**, a person sees their own values with Show and nothing is
  recorded.

**Every API still answers the whole value** (`/admin-api`, `/account-api`,
SCIM, LDAP), because a program reading it needs it, and the exports are
deliberate full-value acts and are not masked: a person's or an
application's LDIF file, a report's CSV or JSON, and the configuration dump.
`security.maskSensitiveValues` (on by default, per realm) turns masking off
for a realm.

## Encoded is not encrypted

Base64 and Base64url hide nothing. These values look opaque and are not:

| Value | What is readable by anyone holding it | Level |
|---|---|---|
| A JWT access token or ID Token | Every claim: `sub`, names, mail, groups, `amr`, `acr` | Personal, and Bearer as a whole |
| A SAML assertion or WS-Federation token | Every attribute, unless the assertion is encrypted | Personal, and Bearer as a whole |
| A verifiable credential in JWT form | Every claim except those withheld by selective disclosure | Personal |
| `state`, `nonce` and sign-in step ids | Whatever the client put in `state` | Bearer |
| `oauthClientSecret` in a Basic header | The client secret | Restricted |

To keep the claims out of a client's reach, use an opaque access token
(`oauth2.accessTokenFormat`), encrypted ID Tokens
(`id_token_encrypted_response_alg` on the client) or encrypted assertions. A
JWT access token is the default.

## What is outside these rules

* **The service log at debug level.** `global.logLevel=debug` or `trace` writes
  request and response headers and bodies, and every token before it is signed,
  to the service log. Those are Restricted and Bearer data. Product mode leaves
  out credential headers and request and response bodies, and writes each
  token and assertion as its length and the start of its SHA-256 digest
  rather than its text (ASVS 5.0.0 16.2.5). It does not refuse the setting,
  and a debug log still names people, applications and addresses, so **use
  debug or trace on a deployment that holds real data only while diagnosing,
  and turn it back off**.
* **The `ldif` store.** It holds entries as the filesystem protects them. Use
  PostgreSQL in product.
* **A report job while it runs.** Its working file is on local disk in the
  clear, readable only by the service's own user. The finished report is sealed.
  See [Reports](reporting.md#security).

## Related

* [Encryption at rest](encryption-at-rest.md)
* [Key management](key-management.md)
* [Logging inventory](logging-inventory.md)
* [Field-level access](field-access.md)
