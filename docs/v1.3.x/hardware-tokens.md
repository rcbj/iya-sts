---
title: Hardware tokens
---

# Hardware tokens

A **hardware token** is one physical security key or smart card, such as a
YubiKey. One token can hold several credentials: passkeys, certificates,
one-time code secrets from a vendor's seed file or a YubiKey OTP slot (see
[One-time code tokens](one-time-code-tokens.md) and
[YubiKey OTP](yubiotp.md)), an OpenSSH user certificate for an attested
security key, and an OpenPGP key. Each trust realm keeps a **register of
its hardware tokens**. There is one record per physical token, keyed by
its vendor and serial number. The record holds:

- who holds the token (the person's directory entry);
- its model, firmware and form factor, where its evidence gives them;
- every credential on it, with who registered it and, when the door that
  wrote a passkey named one, the signature algorithm (an ML-DSA passkey
  shows as such);
- the evidence the serial came from;
- whether it is in use or was reported lost.

**Moving a token's credentials to post-quantum algorithms** is a
[post-login activity](post-login-activities.md): the passkeys
(`pqc-passkey-migration`), and the mail-encryption key (an OpenPGP key or an
S/MIME certificate, `pqc-mail-encryption`). Recording that an OpenPGP
signature was made on a card has no draft, so a key that activity
registers is not marked hardware-bound and is not recorded on a token
here; the card's own key keeps working for signing elsewhere.

The register is a sibling of the [device register](devices.md), not part of
it. A device there is the computer or phone a person signs in *from*, and a
roaming security key identifies no such device.

## Where each kind lives

Every credential a token or card carries is held on **the person's directory
entry**, which is the master copy. The stores beside the entries are indexes
for the questions that are not one person's: a KRL, which token holds a
credential at a sign-in, a serial typed at a claim. A person registers each
kind on the portal's **Tokens and keys** page (`/portal/tokens-and-keys`,
under *How I sign in*), a tab per kind. An administrator works on one
person's on their page, **Directory → Users → Credentials**, whose sub-tabs
have the same names in the same order, or on the central Directory page.
Each kind's settings are on a Protocols page of its own, a **Metadata** tab
and a **Settings** tab.

| Kind | On the entry | Portal | Central console page | Settings |
|---|---|---|---|---|
| Hardware tokens | `stsHardwareToken` | **Hardware tokens** (`/portal/tokens-and-keys#tk-hardware-tokens`) | Directory → Hardware tokens, *Hardware tokens* tab | Protocols → Hardware tokens (`/admin/hardware-tokens-settings`) |
| [OATH tokens](one-time-code-tokens.md) (HOTP, PSKC) | `stsOathToken` | **OATH tokens** (`/portal/tokens-and-keys#tk-oath-tokens`), and **Authenticator app** (`/portal/mfa`) for a token you set up yourself | Directory → Hardware tokens, *OATH tokens* tab | Protocols → OATH tokens (`/admin/oath-tokens`) |
| [YubiKey OTP](yubiotp.md) | `stsYubiOtpToken` | **YubiKey OTP** (`/portal/tokens-and-keys#tk-yubiotp`), and **Authenticator app** (`/portal/mfa`) | Directory → Hardware tokens, *YubiKey OTP* tab (the inventory and the CSV import) | Protocols → YubiKey OTP (`/admin/yubiotp`) |
| [PIV certificates](#piv-key-attestation) | `stsEnrolledCertificate`, and the card in `stsHardwareToken` | **PIV** (`/portal/tokens-and-keys#tk-piv`) | Directory → Hardware tokens, *Enrol PIV* and *Escrowed keys* tabs | Protocols → PIV (`/admin/piv`) |
| [SSH user certificates](pki.md#openssh-user-certificates) | `stsSshUserCertificate` | **SSH user certificates** (`/portal/tokens-and-keys#tk-ssh`) | Directory → Hardware tokens, *SSH certificates* tab (list, issue, revoke) | Protocols → SSH user certificates (`/admin/ssh-user-ca`) |
| [OpenPGP keys and S/MIME certificates](openpgp.md) | `stsOpenPgpKey`, `userSMIMECertificate` | **OpenPGP and S/MIME** (`/portal/tokens-and-keys#tk-openpgp`) | Directory → OpenPGP keys (`/admin/openpgp`) | Protocols → OpenPGP (`/admin/openpgp-settings`) |

An old address still opens the tab it used to be a page for: `/portal/tokens`
opens **Hardware tokens**, and `/portal/openpgp` opens **OpenPGP and S/MIME**.

**A write of the entry by another door** — the console's attribute editor,
`/admin-api`, SCIM, an `ldapmodify` — is held to the same rules for every
kind, and its audit row names who wrote it:

- **Removing a value gives the credential up.** An SSH certificate is
  revoked and goes on the KRL; a hardware token's credentials stop counting
  as hardware evidence; an OATH or YubiKey OTP token is retired.
- **Adding or changing a value is refused**, and the value is taken off or
  put back: only the CA issues a certificate, only attestation records a
  serial, and only the inventory assigns a token (`STS-HWTOKEN-0017`). An SSH
  certificate written back after it was revoked or expired, one issued to
  somebody else and one this realm never issued are refused the same way
  (`STS-SSHCA-0009`), and so is an S/MIME value that holds no certificate
  (`STS-OPENPGP-0034`).
- **An imported token nobody holds yet is staged.** Its sealed secret stays
  in the inventory until it is assigned or claimed, and from then on the
  holder's entry is the master.

The detail is [below](#on-the-persons-directory-entry) for tokens, in
[PKI](pki.md#openssh-user-certificates) for SSH certificates and in
[OpenPGP and S/MIME](openpgp.md#encrypted-mail) for S/MIME.

## Where a token comes from

**A serial is recorded only from attestation.** No form, API or import takes
a serial typed by a person or an administrator. A self-declared serial would
let anybody claim somebody else's key.

Two sources record tokens: **a security key registered with enterprise
attestation** (see [Passkeys and WebAuthn](passkeys.md)), and **a PIV
certificate issued from a YubiKey PIV key attestation** (below). The service
recognises two places a key's attestation certificate can carry a serial:
the certificate subject's `serialNumber` attribute, or Yubico's serial
extension. The service must also trust the attestation, and the registration
must have asked for enterprise attestation. When all of that holds, the
service records a token at the moment it writes the passkey.

**One device is one record, whoever made it.** The maker comes from the
attestation certificate's organization name, or from a seed file's
`Manufacturer`. Two names are the same maker when they differ only in an
`iana.` prefix or in the company's legal form, such as "Inc." or "Co., Ltd.".
A one-word name shorter than six letters is compared as it is written. A
credential from the same maker with the same serial joins the record that
exists, which keeps its key. So does one that names the same model (AAGUID),
unless the two makers' names disagree. A `Manufacturer` that is an `oath.`
prefix code is matched only with itself.

**A serial number is compared without its upper and lower case.** `AB12` and
`ab12` are one number. Leading zeros count: `0012` and `12` are two, because
two devices can differ by those alone.

**Give a seed file the maker's registered name.** A file that says "Example"
for a device whose certificate says "Example Technologies Co., Ltd." makes a
second record of the same device.

**A seed file that names no maker is imported, with a warning.** Nothing in it
says whether a token is a device already recorded here. The answer lists those
tokens, and **Directory → Hardware tokens → OATH tokens** marks each one.
Name the maker there, or give it with the import for every key that names none.
Until then such a token is not given to anybody (`STS-HWTOKEN-0029`) while its
serial number is on a device that was reported lost, or, in product mode, that
somebody else holds. It works the other way round too: while such a token is
held, or was reported lost, a device with its serial number is refused to other
people. Name the maker of a token already assigned on the first tab. Naming a
maker asks for a recent sign-in, because it can let a held token go.

**Devices that may be recorded twice are listed for you to merge.** Choose
**May be recorded twice** as the status in **Directory → Hardware tokens**. It
lists a record when another has the same serial number and one of the two names
no maker, or their makers' names are spellings of one. A new record appears
there after a few minutes. **Merge** keeps the record that names the maker and
moves every credential of the other to it.

- **Merge only records of one device.** Two makers can use the same serial
  number, and a merge cannot be undone. Records that name two different makers
  are refused.
- **If either record was reported lost, the device is lost:** the credentials
  on the other record are retired first, as a report retires them.
- A merge of two people's credentials gives a device that two people hold. It
  keeps working for both, and takes no new holder.
- Nothing is merged unless an administrator does it.

After an upgrade to 1.3.0 the records already there are read once, by the job
that blocks the devices reported lost before. Until it has finished, a serial
number an earlier release recorded in mixed case is found only as it was
written, or all in one case.

**A loss report covers every record of the device** that names the same maker
or model. A record an earlier release filed under a model alone, and one from
a seed file, share neither: merge them where they are listed as recorded
twice, or report each of them lost.
So do records whose makers' names differ by more than a legal form, such as
"Example" in a seed file and "Example Technologies Co., Ltd." in the device's
certificate.

**You are warned when that may have happened.** When a device is reported lost
and its serial number is also on a record in use under another maker's name,
the answer and the device's row in the hardware token list name that record for
as long as it is in use. A device that was unblocked is in use again. It is not
blocked, because two makers can use the same number: report it if it is the
same device. People reporting their own device are told only of other records of
their own.

At most 20 records of one serial number are read. The row and the answer say so
when there are more, and when the records could not be read.

**A credential added at the moment of the report** at another server is
retired by the `token.entries` job a few minutes later. Reporting the token a
second time retires it at once, and tries again anything the first report could
not retire.

**The vendor of a key that is not Yubico's is its maker's name**
(`example-keys`), in the token's key and in the
`urn:sts:xacml:hardware-token-vendor` attribute. Before this release it was
`aaguid:<aaguid>`, and tokens recorded then keep that value. An access policy
that names such a vendor needs both values.

A key registered without enterprise attestation still works as a passkey. It
does not appear among the person's hardware tokens.

A second source is **a vendor's PSKC seed file**: when an administrator
assigns an imported one-time code token, or its holder claims it, the
service records the token by the serial the file's `DeviceInfo` names, with
evidence `pskc-import`. See [One-time code tokens](one-time-code-tokens.md).
A YubiKey PIV key attestation records a smart-card certificate the same way,
with evidence `piv-attestation`, and an attested
[OpenPGP key](openpgp.md#which-device-holds-the-key) with evidence
`openpgp-attestation`.

**A token's holder is whoever registered it first.** A second person who
registers a credential on the same physical key is recorded as that
credential's holder; the token's holder does not change (the audit row
`hardware-token.holder-change` says a second person's credential was
added). Either person may report the token lost or stolen, and the report
retires every credential on it, whoever registered it. A token with nobody's
credential left on it belongs to whoever registers it next.

### One person per device

In **product mode** a hardware device that holds one person's credential is
refused to anybody else in the realm (`STS-HWTOKEN-0026`), for every kind of
credential: a passkey, a certificate, an SSH or OpenPGP key, a code token. The
refusal says that somebody holds the device, and not who.

- **A device is recognized only where its attestation names a serial number.**
  A passkey registered with ordinary attestation names none, so a second
  person's passkey on the same key is not refused.
- **A device several people already hold keeps working for them**, and each of
  them may add to it. It takes no new holder.
- **To hand a device on**, first remove every credential its last holder has on
  it, or delete that person. A revoked or expired certificate no longer counts.
  An SSH key does, until the person is deleted: for one, report the device lost
  and then unblock it. The next person to register it becomes its holder. The
  former holder's keys on it are blocked too if it is later reported, unless
  that person was deleted or removed a passkey from it: those are forgotten.
- Two registrations of one device at the same moment are settled one at a time,
  on every node. The one that has to wait is refused and can be tried again
  (`STS-HWTOKEN-0027`).

To let people share devices, turn on **Allow one hardware device to be shared
between people** (`allowSharedDevices`) in the `default`
[passkey policy](authentication.md#the-passkey-policy). It is for the whole realm,
so a named passkey policy cannot set it (`STS-HWTOKEN-0028`). Remember that one
person's loss report then removes everybody's credentials on that device.

Development mode refuses nobody, so one test key can serve several test people.

**A certificate is recorded by its SHA-256 thumbprint**, with its serial
beside it. A serial is unique only within one issuer, so a certificate that
an outside CA issued with the same serial as an attested one earns nothing.
A certificate also earns nothing when someone other than its holder
presents it. Certificates recorded by serial before this release are still
read, and count only when the certificate presented is the one enrolled
under that serial.

| Evidence source | What records it |
|---|---|
| `fido-enterprise-attestation` | A passkey registration whose trusted enterprise attestation names a serial |
| `piv-attestation` | A certificate issued from a verified YubiKey PIV key attestation |
| `openpgp-attestation` | An OpenPGP key registered with a verified YubiKey attestation of it |
| `pskc-import` | The serial a vendor's PSKC seed file names, recorded when that token is assigned or claimed |
| `yubiotp-import` | The serial an administrator's YubiKey OTP CSV names, recorded when that token is assigned or claimed |
| `ssh-security-key-attestation` | The device serial a trusted OpenSSH security-key attestation names when an SSH user certificate is issued for that key. An attestation that names no device serial records no token: the evidence stays on the issued certificate |
| `vendor-import` | A token recorded from a vendor's file. The vendor imports this release ships record the more specific `pskc-import` (PSKC seed files) and `yubiotp-import` (YubiKey OTP CSV) instead |

## Seeing them

- **People** see their own tokens on the portal's **Tokens and keys** page
  (`/portal/tokens-and-keys`, under *How I sign in*). It has a tab per kind
  a person registers: **Hardware tokens**, **OATH tokens**, **YubiKey
  OTP**, **PIV**, **SSH user certificates**, and **OpenPGP and S/MIME** —
  the same names and order as the Credentials sub-tabs of a person's page
  in the console. A form on a tab is answered on that tab. The OATH and
  YubiKey OTP tabs are also on **Authenticator app** (`/portal/mfa`) for
  the token you set up yourself and for YubiKey OTP. The SSH tab lists
  your SSH user certificates, issues one for an OpenSSH public key you
  paste and revokes one, over `/account-api/ssh/certificates` (see
  [PKI](pki.md#openssh-user-certificates)). The page draws from
  `GET /account-api/tokens-and-keys` and asks `GET /account-api/mfa`,
  `GET /account-api/openpgp` and `GET /account-api/ssh/certificates` for
  the other tabs. The hardware-token table and the SSH user certificate
  table are twenty to a page. `/portal/tokens` opens the Hardware tokens
  tab, and `/portal/openpgp` opens the OpenPGP and S/MIME tab.
- **Administrators** see the realm's tokens under **Directory → Hardware
  tokens** (`/admin/hardware-tokens`). The list can be filtered by status,
  or to the devices **shared by several people**, and searched by serial or
  by person. Where the store is read on demand,
  the unsearched list shows the newest thousand tokens and says so. The page
  draws from `GET /admin-api/hardware-tokens`. Its other tabs are *OATH
  tokens*, *Enrol PIV*, *Escrowed keys* and *SSH certificates*.
- **One person's** tokens and keys are on their page, **Directory → Users →
  Credentials**, in the sub-tabs **Hardware tokens**, **OATH tokens**,
  **YubiKey OTP**, **PIV**, **SSH user certificates** and **OpenPGP and
  S/MIME**. Each is the central page's own list and forms with the person
  fixed, and each act reaches the same `/admin-api` operation (see
  [the admin console](admin-console.md#password-and-second-factors)).

## On the person's directory entry

**The person's entry is the master record of the tokens they hold.**
Every token is on its holder's entry, one JSON value per token, and an
LDAP read of the person returns it:

| Attribute | What each value holds |
|---|---|
| `stsHardwareToken` | the token's key (`vendor/serial`), vendor, serial, model, firmware, form factor, status and loss, the attestation evidence, whether this person is its holder, and their credentials on it |
| `stsOathToken` | an imported OATH token assigned to them: its key, kind, vendor, serial, model, key id, status and who assigned it when. Never the secret, which is their HOTP or authenticator credential |
| `stsYubiOtpToken` | an imported YubiKey OTP assigned to them: serial, public identity, status, when it was imported and assigned. Never the AES key |

The hardware token register and the OATH and YubiKey OTP inventories are
**indexes** derived from those values. They answer the questions that are
not one person's: which token holds the credential at a sign-in, a serial
typed at a claim, a YubiKey's public identity at YK-VAL, the console's
lists, and a lost report. A change is written to the entry first and to
the index after, the same order as for S/MIME and SSH user certificates.

**Every write of the entry keeps the indexes in step**, whichever door
made it — the console, `/admin-api`, SCIM or an `ldapmodify`:

- **Removing a value gives the token up.** A hardware token's credentials
  of that person leave the register, so they no longer count as hardware
  evidence at a sign-in. An OATH or YubiKey OTP token is retired: its
  credential is removed, a YubiKey's public identity is dropped, and the
  token is not assigned again. The audit log names who removed it.
- **Adding or changing a value is refused.** The value is put back to what
  the register or inventory recorded for that person, or taken off, and
  audited (`STS-HWTOKEN-0017`). A serial is recorded only from attestation,
  and a token is assigned only from its inventory.

An index row whose entry could not be written is written again by the
`hardware-tokens.entries` scheduler job, every ten minutes.

**Rebuilding an index** is a recovery tool, not how the indexes stay
right. Where an index disagrees with the entries — after a restore, say —
run the manual job `hardware-tokens.rebuild-index` from **Monitoring →
Scheduler**. It rewrites the register's rows, the inventories' assigned and
retired rows and the YubiKey public identities from the entries. It reads
the realm's people a page at a time in the background, never on a request,
and never runs on a schedule.

An **unassigned** imported token belongs to nobody yet. Its sealed secret
stays in the inventory until it is assigned or claimed, and from then on
the person's entry is the master.

Tokens recorded before 1.2.0 are copied onto their holders' entries by the
`hardware-tokens.entries` job's first run.

## Reporting a token lost

A person, from the portal, or an administrator, from the console, can report
a device **lost** or **stolen**. The device is then refused in this realm, for
everybody and every application on it, until an administrator
[unblocks it](#unblocking-a-recovered-device).

| Door | How |
|---|---|
| Portal, Tokens and keys → Hardware tokens | *I lost this key* or *This key was stolen* on the token |
| Portal, Passkeys | *I lost the device it is on* or *That device was stolen* on a passkey, for a device that is not listed as a hardware token |
| Console, Directory → Hardware tokens | *Report lost* or *Report stolen* |
| `POST /account-api/tokens` | `action` `lost`, `reason` `lost` (the default) or `stolen`, and `key` or `credentialId` |
| `POST /admin-api/hardware-tokens/lost` | `reason`, `evidence`, and `key`, or `username` with `credentialId` |

In product mode an administrator also says **how the report was verified**
(`evidence`, 8 to 500 characters), for example "called back on the number on
file". It is kept on the audit rows. Without it the report is refused
(`STS-HWTOKEN-0035`).

The `key` is `<vendor>/<serial>`. It may also be the one a
[PSKC import](one-time-code-tokens.md) answered for an OATH token,
`<vendor>/<serial>/<key id>`, once that token is assigned. The service then
does all of the following at once:

1. The device, and every key on it, is **blocked** in the realm. Nobody can
   register a passkey, a PIV or SSH certificate, a one-time code token or an
   OpenPGP key from it, and a credential that could not be removed below is
   refused at sign-in. The block outlives the person's account.
2. The token is marked **lost**. From that moment none of its credentials
   counts as hardware evidence.
3. Each **passkey** on it is removed from its holder's entry. The removal
   goes through even when the key was the person's only way to sign in,
   because whoever found the key could otherwise still use it. A person left
   with no way in needs an activation link or their recovery codes. The
   portal says so.
4. Each **certificate** on it is revoked for `keyCompromise` through the
   ordinary revocation path, so the CRL and OCSP show it, and the sign-on
   sessions the certificate signed in end.
   Each **one-time code secret** imported from a seed file is taken off its
   holder's entry (where it is still that token's), and the token is marked
   retired in the inventory.
5. A CAEP **credential-change** is sent through Shared Signals for each
   credential, and the sign-on sessions those credentials started are ended.
6. An audit row (`hardware-token.lost`) lists what was retired and what was
   not.
7. A person whose **every passkey** was on the lost token is handed to the
   [account recovery](passkeys.md) rules: a `lost-key` recovery is recorded
   on their entry before the keys go. Under the passkey policy's
   `recoveryAssurance` `not-weaker` (the default in product mode), the next
   sign-in that a passkey did not answer leads to registering a new passkey
   and not to an application. A passkey sign-in then completes the
   recovery. Under `any` nothing is recorded.

The report retires **every** credential on the device, including one another
person registered. On the portal, the answer names only the caller's own. The
portal asks for a recent sign-in. When an administrator reports a token on
which a Security Administrator holds a credential, the act needs
`admin:security`, as clearing that person's factors does.

If a credential cannot be retired, the service names it in the answer and on
the audit row.

**A device that gave no serial.** Most security keys sold to individuals do not
name their serial, so the service cannot recognize the device itself. Reporting
its passkey removes the passkey and blocks it. A *new* passkey made on the same
device looks like one from any other device and is not refused. To have a
device recognized, register it with
[enterprise attestation](passkeys.md).

### When a node cannot tell

Several nodes share the list of blocked devices through the database. A node
that has read none of the others' changes for a minute, or whose change-log
pull (`persistence.change-log-pull`) is switched off under Scheduler, cannot
tell which devices were reported lost elsewhere.

- **In product mode** it refuses sign-ins and enrolments with a passkey, a
  client certificate or an imported code token until it reads them again
  (`STS-HWTOKEN-0019`). Directory → Hardware tokens says so at the top.
- **In development mode** it answers from the reports it holds, so a device
  reported lost elsewhere since then still signs in at that node.

`GET /admin-api/hardware-tokens` answers it as `blockCheck`, for the node that
answered. A list of blocked devices that cannot be read at all refuses in both
modes.

### Unblocking a recovered device

An administrator unblocks a device that was found again on Directory →
Hardware tokens, or with `POST /admin-api/hardware-tokens/unblock` and
`{ "key": "<vendor>/<serial>", "reason": "..." }`. The reason is required and
is on the audit row (`hardware-token.unblock`) with the administrator's name.
The act asks for a recent sign-in. A person cannot unblock their own device.

- **The device can be used again**, for every application: its owner registers
  new passkeys, certificates and keys on it.
- **The old credentials stay revoked and their keys stay blocked.** Whoever
  had the device might have used them.
- **A one-time code token or YubiKey OTP** has a secret set at the factory or
  when it was programmed. Import its seed file again and assign it. Codes used
  before the loss stay used. Unblock one only if you are sure nobody copied its
  secret, because the service cannot replace it.

### Devices reported lost before 1.3.0

A device reported lost in an earlier release is blocked too, with the keys that
were on it, until an administrator unblocks it as above. Earlier releases let
the device be registered again without one.

The `hardware-tokens.block-old-losses` job does this after the upgrade. It
reads each realm's tokens once, a page at a time, goes on from where it stopped
if it is interrupted, and is then off. A device you have unblocked is not
blocked again, and neither is one that an earlier release registered again under
another spelling of its maker's name: only its old keys are blocked.

The same job then reads the tokens once more to list the devices that several
people already held, so the **shared** filter shows them too.

If a device was reported lost at a node still on the earlier release while the
nodes were being upgraded, run `hardware-tokens.block-old-losses-again` in that
realm from **Monitoring → Scheduler** once every node is upgraded.

## What a sign-in claims

RFC 8176 `amr` values that say a key is in hardware are earned from
**evidence**:

- A **certificate sign-in** (`/tls/sign-in`, or a certificate on the sign-in
  screen) records `swk`, as before. The service records `hwk` only when a
  hardware token's attestation evidence covers the certificate. It adds `sc`
  when that evidence says the key is on a smart card.
- A **PKINIT** sign-in earns `pkinit-hardware` (and `hwk`) from that
  evidence, and `pkinit-smartcard` (and `sc`) when the key is on a card. By
  default it also keeps the inference it used before: a smart-card logon
  certificate whose key this service did not generate. The setting
  `hardwareTokens.hardwareClaims` (the *Hardware tokens* group, on
  Protocols → Hardware tokens) controls this.

| `hardwareTokens.hardwareClaims` | PKINIT earns a hardware claim from |
|---|---|
| `inference` (the default) | the inference above, or recorded evidence |
| `evidence` | recorded evidence only |

A passkey sign-in records `hwk` as it always has while the setting is
`inference`. Under `evidence` it records `hwk` only when the key's
attestation was verified and trusted, and `swk` otherwise: a synced passkey,
or a key registered with `none` attestation, proves possession of a key and
not where the key lives. Whether its attestation was trusted is also a
separate fact that phishing-resistance policy reads (`phrh`).

**A slot 9e key is never evidence.** The PIV Card Authentication key works
without a PIN, so a certificate for it earns neither `hwk` nor `sc`, and an
attestation of slot 9e is accepted only for the `piv-card-auth` profile.

**The `attested-hardware` sign-in mechanism is asked again at every
issuance.** A session that signed in with a token's credential stops
meeting it when the token is reported lost.

## Requiring a hardware token

Each sign-in records the token its passkey or certificate is on, if a token
holds it. Policy can use that fact in two ways:

- **The authentication policy's `attested-hardware` mechanism.** A named
  authentication policy's first-factor list (`stsAuthnPolicyMechanism`)
  may name `attested-hardware`. A sign-in satisfies it only with a passkey
  or certificate on an attested token that is still in use. An application
  whose policy names only `attested-hardware` therefore gets a sign-in
  screen with a passkey and, where the realm accepts one, a certificate,
  and no password field. A session made any other way is asked again.
- **The realm's `requireAttestedHardware`** (#2031). At `always`, every
  sign-in in the realm must end on a credential on an attested token, by
  the same test; see [the authentication policy](authentication.md#attested-hardware-for-everybody).
- **The smart-card rows** (#2031). A certificate whose key the register says
  is on a smart card, or one enrolled under a PIV slot profile, signs in
  under the authentication policy's *Smart card (PIV/CAC) certificate* row
  rather than *TLS client certificate*, and a SPNEGO ticket carrying
  `pkinit-smartcard` under *Kerberos PKINIT with a smart card*; see
  [Smart cards](authentication.md#smart-cards-2031).
- **XACML attributes**, sent as environment attributes on every browser
  issuance. No built-in rule reads them; they are there for a realm's own
  rules.

| Attribute | Value |
|---|---|
| `urn:sts:xacml:hardware-token-attested` | boolean: the credential is on an attested token still in use (always sent) |
| `urn:sts:xacml:hardware-token-key` | `<vendor>/<serial>` |
| `urn:sts:xacml:hardware-token-vendor` | e.g. `yubico` |
| `urn:sts:xacml:hardware-token-model` | e.g. `YubiKey 5 NFC` |
| `urn:sts:xacml:hardware-token-evidence` | `fido-enterprise-attestation`, `piv-attestation`, `vendor-import`, `pskc-import`, `yubiotp-import` or `ssh-security-key-attestation` |
| `urn:sts:xacml:hardware-token-smart-card` | boolean: the evidence says the key is on a smart card |
| `urn:sts:xacml:hardware-token-holder-matches` | boolean: the subject is the token's recorded holder |
| `urn:sts:xacml:hardware-token-status` | `active` or `lost` |
| `urn:sts:xacml:hardware-token-pin-policy` | a PIV key's attested PIN policy: `never`, `once`, `always`, `match-once` or `match-always` |
| `urn:sts:xacml:hardware-token-touch-policy` | a PIV key's attested touch policy: `never`, `cached` or `always` |
| `urn:sts:xacml:hardware-token-firmware` | the token's firmware, e.g. `5.4.3` |
| `urn:sts:xacml:hardware-token-form-factor` | e.g. `usb-a`, `usb-c`, `lightning` |
| `urn:sts:xacml:hardware-token-fips` | boolean, sent only when true: the key is FIPS certified |

The last five are sent only for a token still attested whose attestation
said them, so a rule about them does not apply to any other sign-in. A rule
over `hardware-token-touch-policy` can, for example, let administrators sign
in only with a key whose touch policy is `always`. The settings
`piv.pinPolicy` and `piv.touchPolicy` still decide which keys may be
enrolled at all.

A token reported lost after the sign-in reads `attested` false from then on.

## PIV key attestation

See also: [Smart cards](smart-cards.md), every place a card is used.

A YubiKey can prove that the key in one of its PIV slots was generated on the
key and has never left it. `ykman piv keys attest <slot>` produces an
**attestation certificate** for the slot's key, signed by the key's factory
**f9 attestation certificate**, which chains to Yubico's PIV root. The service
accepts that proof when a certificate is enrolled, in two ways:

1. **Inside the certificate request**, in the `id-aa-attestation` attribute
   (`1.2.840.113549.1.9.16.2.59`) of
   [draft-ietf-lamps-csr-attestation](https://datatracker.ietf.org/doc/draft-ietf-lamps-csr-attestation/)
   (read in revision 33). This works over EST, SCEP and ACME alike. The
   attribute holds one `AttestationBundle`. Its `attestations` list holds one
   `AttestationStatement` whose `type` is `1.3.6.1.4.1.41482.3.2` and whose
   `stmt` is the slot attestation certificate (DER). Its `certs` list holds the
   f9 certificate, and any intermediate after it. The draft defines no
   statement type for a PIV attestation, so this type is this service's
   choice: Yubico's own identifier for an attestation certificate.
2. **On the enrolment form**: the **PIV** tab of **Tokens and keys**, the
   console's **Directory → Hardware tokens → Enrol PIV** tab, and the
   **PIV** sub-tab of a person's Credentials
   (`POST /admin-api/hardware-tokens/enrol-piv`, and for a person
   `POST /account-api/tokens` with `action` `enrol-piv`). Paste the
   certificate request
   from `ykman piv certificates request`, the slot attestation certificate and
   the f9 certificate. The form issues over the realm's EST Issuing CA, so the
   profile must be in `est.allowedProfiles`. A person enrols only themselves;
   an administrator names the person.

```
ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy ALWAYS 9a public.pem
ykman piv certificates request --subject "CN=alice" 9a public.pem request.csr
ykman piv keys attest 9a attestation.pem
ykman piv certificates export f9 f9.pem
```

The service checks all of the following, and refuses the request if any one
fails. An attestation that does not verify is never "issued without
evidence": the client sent it, so it meant it.

| Check | Refused with |
|---|---|
| The request carries a readable attestation: one slot attestation certificate and the f9 certificate (and any intermediate after it) | `STS-PIV-0004` |
| The slot certificate's SubjectPublicKeyInfo is the request's, compared byte for byte. A post-quantum key (ML-DSA, SLH-DSA), which the runtime cannot construct, is compared the same way. A request key this service cannot read is refused too | `STS-PIV-0005` |
| The slot certificate chains to one of the realm's **PIV attestation anchors** through the f9 certificate: the slot certificate's issuer is the f9 certificate's subject, and the f9 certificate chains to the anchor. The check goes through the validation door (use case `piv-attestation`, see [PKI use cases](pki-use-cases.md)). By default the anchors are Yubico's two published roots, shipped with the service and pinned by their SHA-256: *Yubico PIV Root CA Serial 263751*, and *Yubico Attestation Root 1* for firmware 5.7.4 and later, with Yubico's PIV intermediates. Setting `piv.attestationAnchors` replaces the roots | `STS-PIV-0006` |
| The slot certificate names the key's serial number (extension `.3.7`) | `STS-PIV-0007` |
| Its subject names a slot ("YubiKey PIV Attestation 9a"), for a PIV profile and for a profile that signs in | `STS-PIV-0036` |
| That slot is the profile's ([below](#piv-certificate-profiles)); a 9e key only ever for `piv-card-auth` | `STS-PIV-0008`, `STS-PIV-0037` |
| The key's PIN and touch policies (extension `.3.8`) meet the realm's `piv.pinPolicy` and `piv.touchPolicy` | `STS-PIV-0011`, `STS-PIV-0012` |
| A PIV profile asked without an attestation, where `piv.requireAttestation` is on | `STS-PIV-0010` |

A smart card that does not attest as a YubiKey does — a card whose slot
certificates carry no Yubico serial, or are signed under a fixed issuer
name rather than by its f9 certificate — is refused by the serial check or
the chain check, and no token is recorded for it.

The service reads Yubico's extensions: `1.3.6.1.4.1.41482.3.3` (firmware,
three octets), `.3.7` (serial, an integer), `.3.8` (PIN policy, then touch
policy), `.3.9` (form factor), and `.3.10` and `.3.11` (FIPS and CSPN keys) on
the f9 certificate. Only the serial is required; the firmware, form factor and
FIPS mark are recorded when present and are what the
[XACML attributes](#requiring-a-hardware-token) carry. These are documented on Yubico's
[PIV attestation](https://developers.yubico.com/PIV/Introduction/PIV_attestation.html)
page.

When the attestation verifies, the issued certificate's record is marked
`attested-hardware`, with the attestation's facts. The YubiKey is recorded in
the register under its serial, with the certificate on it as a smart-card
credential. From then on, a TLS certificate sign-in with that certificate
records `hwk` and `sc`, and PKINIT records `pkinit-hardware` and
`pkinit-smartcard`. If the key is reported lost, the certificate is revoked.

A request for a PIV profile without an attestation is still issued, with no
hardware evidence, unless `piv.requireAttestation` is on.

## PIV certificate profiles

Four certificate profiles follow the YubiKey's PIV slots (NIST SP 800-73-4
and FIPS 201-3). They are available over ACME, EST and SCEP and on the
enrolment form, but **no realm issues them until an operator adds them** to
the family's `allowedProfiles`.

| Profile | Slot | Key usage | Extended key usage | Names |
|---|---|---|---|---|
| `piv-auth` | 9a | digitalSignature | clientAuth, id-pkinit-KPClientAuth, smart-card logon | the person's Kerberos principal (id-pkinit-san), and their `userPrincipalName` where they have one |
| `piv-sign` | 9c | digitalSignature, nonRepudiation | emailProtection | the person's mail address |
| `piv-key-management` | 9d | keyEncipherment, keyAgreement | emailProtection | the person's mail address |
| `piv-card-auth` | 9e | digitalSignature | id-PIV-cardAuth | — |

The PIV profiles are issued to people only. **A `piv-card-auth` certificate
does not sign anybody in** by default: the 9e key works without a PIN, for
door readers. The authentication policy's *PIV card authentication key (no
PIN)* row lets it sign in over TLS; while the policy stores no value for that
row it follows `piv.cardAuthSignIn` (#2031). PKINIT refuses it
(`STS-PIV-0013`), and it carries neither PKINIT purpose anyway. A card
authentication certificate is a smart card, so the policy's *Smart card
(PIV/CAC) certificate* row must be on too.

**The attestation's slot must fit the profile.** An attestation of slot 9e is
accepted only for `piv-card-auth` (`STS-PIV-0037`), whatever profile the
request names, so a key with no PIN cannot be certified for smart-card logon
or TLS client authentication. An attestation whose subject names no slot is
refused for a PIV profile and for `tls-client`, `tls-server-client` and
`smartcard-logon` (`STS-PIV-0036`). The FIPS mark is read from the f9
certificate that signed the slot's certificate, never from whichever
certificate the request sent first.

**Replacing them after a sign-in.** The post-login activity
[`piv-reissue`](post-login-activities.md#the-piv-re-issue) asks a person
to enrol new slot certificates through the same form when a classical CA
signed theirs and the realm's EST Issuing CA is now post-quantum, or when
one is about to expire. The old certificate is revoked (`superseded`) the
first time the new one is used to sign in. To reach card holders who rarely
sign in, [start the activity](post-login-activities.md#starting-an-activity)
for their groups: they are mailed a reminder to sign in and renew.

The certificate issued for a profile is signed by that profile's issuing
CA. The key in the slot is the subject's. A YubiKey 5 attests a classical
key there. How each algorithm is chosen is
[below](#signature-algorithms).

**The holder is reminded before a PIV slot certificate expires** (#2247): 30,
7 and 1 days before by default, by mail, naming the PIV tab of Tokens and
keys, whether or not the PIV re-issue post-login activity is on. See
[Mail](mail.md#the-uses).

## Signature algorithms

A PIV certificate involves three algorithms. The first two have settings.
The attestation signature has none of its own.

**The signature on the issued certificate** is the issuing CA's, chosen
when that CA was built. A certificate already issued keeps it. The default
for the next hierarchy build is `pki.signatureAlgorithm`
(`STS_PKI_SIGNATURE_ALGORITHM`), on **Protocols → PKI** (`/admin/pki`).
Empty, the default, means the signature that matches the CA's key.
`sha1-rsa` and `sha1-ecdsa` are available in development mode only. The
CA's own key for that build is `pki.keyAlgorithm`
(`STS_PKI_KEY_ALGORITHM`): `rsa-2048` in development and `rsa-3072` in
product, unless the build names another of `rsa-2048`, `rsa-3072`,
`rsa-4096`, `ec-p256`, `ec-p384`, `ec-p521`, `ed25519`, ML-DSA or
SLH-DSA. A composite ML-DSA id is accepted and the authority is still
built with a classical key. Both settings are read at the next build.
See [The hierarchy](pki.md#the-hierarchy).

**The subject's key** is chosen apart from those two settings. A key
generated on the YubiKey uses the algorithm
`ykman piv keys generate --algorithm` names, and this service accepts the
public key the certificate request carries. A YubiKey 5 attests a
classical key in the slot. A key generated here — EST `/serverkeygen`,
including an escrowed `piv-key-management` key — uses the request's
`keyAlg`. When `keyAlg` is omitted the key is `ec-p384`, except a `key-encipherment` profile, which stays `rsa-2048`. The names are the
ones this service generates: `rsa-2048`, `rsa-3072`, `rsa-4096`,
`ec-p256`, `ec-p384`, `ec-p521`, `ed25519`, and the ML-DSA, SLH-DSA,
composite ML-DSA and ML-KEM ids. An unknown name is refused
(`STS-ENROLL-0035`). ML-KEM can be a subject key. It cannot be a CA key.

**The f9 attestation signature** has no setting. Yubico's f9 key signs
with ECDSA and SHA-256, or with RSASSA-PKCS1-v1_5 and SHA-256. The
statement is verified as use case `piv-attestation`
([PKI use cases](pki-use-cases.md)). To narrow every certificate path this
realm validates, including that attestation, set
`pki.acceptedSignatureAlgorithms`
(`STS_PKI_ACCEPTED_SIGNATURE_ALGORITHMS`) in the **Signing algorithms**
group on **Configuration** (`/admin/config`). Empty, the default, accepts
everything path validation otherwise accepts. SHA-1 and MD5 are already
refused. A list that leaves out the algorithm this realm's own hierarchy
signs with refuses that hierarchy.

The signature on the certificate request is the proof of possession: it
has to verify with the public key the request carries (`STS-ENROLL-0033`).
EST tells a client which algorithms to sign with, in `/csrattrs`: ECDSA
with SHA-256 and SHA-384, RSA with SHA-256, Ed25519, and ML-DSA-44,
ML-DSA-65 and ML-DSA-87. See
[What `csrattrs` says](est.md#what-csrattrs-says). An ACME account key
uses a separate list.

## Escrowed encryption keys

A 9d key decrypts S/MIME mail. A key generated on the card is lost with the
card, and so is every message encrypted to it. A realm can turn on
**`piv.keyEscrow`** (off by default). Then EST `/serverkeygen` for the
`piv-key-management` profile generates the key pair here, returns it to the
client to import into slot 9d (`ykman piv keys import 9d key.pem`), and keeps
it, sealed under the key-encryption key. Where no key-encryption key is held,
the request is refused rather than the key kept in plain. With escrow off,
`/serverkeygen` refuses that profile.

- An escrowed key is **never hardware evidence**: this service had it in
  memory. Its certificate earns no `hwk`.
- **The holder** recovers their own escrowed key on the PIV tab of Tokens
  and keys, after a fresh sign-in.
- **An administrator** recovers a person's escrowed key on Directory →
  Hardware tokens → Escrowed keys, on the PIV sub-tab of the person's
  Credentials, or with
  `POST /admin-api/hardware-tokens/recover-key` and
  `{ "username": "...", "serial": "..." }`. The administrator must have
  signed in within `account.recentAuthMinutes`, as the holder must; an
  older sign-in is answered `401` with RFC 9470's
  `insufficient_user_authentication`, and the console signs in again. Admin
  Write is not enough. The
  access-control policy decides it (resource `piv-key-escrow`, action
  `recover-key`), and the built-in policy permits only a caller holding the
  **PIV_KEY_RECOVERY** role. That role is held by members of the group that
  `roles.pivKeyRecoveryGroup` names (`piv-key-recovery` by default). Nobody is
  in that group until an administrator adds them.
- Every recovery, and every refused one, is on the audit log
  (`piv-escrow.recover`), and the holder is told over CAEP.
- `GET /admin-api/hardware-tokens/escrowed?username=...` lists a person's
  escrowed certificates, never a key.
- The holder can note which YubiKey an escrowed key was loaded on ("It is on
  this key"). If that key is then reported lost, the escrowed certificate is
  revoked with the rest, and **the escrow is kept**, so old mail can still be
  read.

## Outside PIV and CAC cards

A realm can let government-issued PIV and CAC cards sign people in, by the
card's **FIPS 201 card UUID**. This is off by default. Set
`piv.externalIssuers` to the issuing CAs that sign the cards (PEM). A client
certificate is then mapped to a person when all of these hold:

- one of those issuing CAs issued it directly (use case `piv-card`);
- it asserts one of the policies in `piv.externalPolicyOids` (by default
  `id-fpki-common-authentication`, the Federal PKI Common Policy's PIV
  Authentication, and `id-fpki-certpcy-pivi-hardware`, PIV-I);
- its subjectAltName carries exactly one `urn:uuid:` URI, the card UUID;
- exactly one person's entry holds that UUID in `stsPivCardUuid`.

An administrator records the UUID on the person's page (Directory → Users,
*Outside PIV or CAC card UUIDs*), or by LDAP, SCIM or an import. Every write
normalises it (a `urn:uuid:` prefix is removed and the value lower-cased) and
refuses one that is not an RFC 9562 UUID, the nil UUID, or one another entry
already holds. A person cannot set it on the portal.

The certificate's name is never used: an issuing CA this service does not run
could write anybody's. No entry is created. A UUID on two entries maps
nobody. A reissued card has a new UUID, which an administrator records again.
The issuing CA must also be in a client truststore, or the TLS handshake
refuses the certificate before this mapping is asked.

This mapping is one hop: it accepts a card only from an issuing CA listed
here. A [certificate sign-in profile](configure-tls.md#smart-card-and-certificate-sign-in)
with the `card-uuid` binding names the Federal Common Policy root instead and
accepts every agency CA under it, checking `id-fpki-common-authentication`
over the whole Federal PKI path, policy mappings included. It reads the same
`stsPivCardUuid`. A card a profile covers is answered by that profile, and
this mapping is not asked for it.

## Tested with real clients

This service's test suite enrols and uses a PIV card whose keys are
generated on the card and never leave it, with the clients a person uses
rather than with code of its own. What it establishes:

| Client | What works |
|---|---|
| `yubico-piv-tool` and OpenSC's PKCS#11 module (`opensc-pkcs11.so`) | generating keys in slots 9a, 9c and 9d, signing a certificate request on the card, and importing the issued certificate into its slot |
| The portal's PIV enrolment and EST `/.well-known/est/piv-sign/simpleenroll` | an attested certificate from a request signed on the card, with the attestation on the form or in the request's `id-aa-attestation` attribute; the card is then in the register under its serial, evidence `piv-attestation` |
| `curl` with the card's key as a `pkcs11:` URI (OpenSSL's PKCS#11 engine) | a mutual-TLS sign-in at `GET /tls/sign-in` |
| MIT `kinit -X X509_user_identity=PKCS11:…` | a PKINIT TGT; `klist -f` shows the flags `A` (pre-authenticated) and `H` (hardware authenticated). MIT Kerberos 1.20 signs through PKCS#11 with **RSA only**, so put an RSA key in slot 9a for PKINIT ([Kerberos](kerberos.md#a-certificate-as-the-pre-authentication-pkinit-179)) |
| `openssl cms -decrypt` with the card's 9d key through PKCS#11 | reading the S/MIME mail this service sends to the 9d certificate ([OpenPGP and S/MIME](openpgp.md#encrypted-mail)); without the card the mail cannot be read |
| A card reported lost on the portal | its certificates are revoked (`keyCompromise`): the same `curl` starts no session, and the same `kinit` is answered `KDC_ERR_REVOKED_CERTIFICATE` |
| A card that does not attest as a YubiKey | refused at enrolment (`STS-PIV-0006` or `STS-PIV-0007`), and no token recorded |

## Settings

| Setting | Default | What it does |
|---|---|---|
| `piv.offered` | on | Whether the user portal offers the PIV tab. On by default. A certificate already on the entry stays. Sign-in is the authentication policy and `piv.cardAuthSignIn`. |
| `piv.attestationAnchors` | empty (Yubico's roots) | The roots a PIV attestation must chain to |
| `piv.requireAttestation` | off | Refuse a PIV profile without an attestation |
| `piv.pinPolicy` | `any` | The weakest PIN policy an attested key may have (`once`, `always`) |
| `piv.touchPolicy` | `any` | The weakest touch policy an attested key may have (`cached`, `always`) |
| `piv.cardAuthSignIn` | off | Let a `piv-card-auth` certificate sign in over TLS |
| `piv.keyEscrow` | off | Escrow `piv-key-management` keys from EST `/serverkeygen` |
| `piv.externalIssuers` | empty | The outside PIV and CAC issuing CAs mapped by card UUID |
| `piv.externalPolicyOids` | the two PIV Authentication policies | The policies an outside card must assert |
| `roles.pivKeyRecoveryGroup` | `piv-key-recovery` | The group whose members hold PIV_KEY_RECOVERY |
| `pki.paranoidOpenpgpAttestation` | on | The OpenPGP attestation's row under paranoid PKI mode |
| `pki.paranoidPivAttestation`, `pki.paranoidPivCard` | on | The two use cases' rows under paranoid PKI mode |
| `hardwareTokens.offered` | on | Whether the user portal offers the Hardware tokens tab to a person who holds none. On by default. A token already on the entry stays. |
| `hardwareTokens.hardwareClaims` | `inference` | Whether a PKINIT inference, and a passkey without trusted attestation, still earns `hwk` |
| `certSignIn.profiles`, `certSignIn.requireRevocation`, `certSignIn.handoff`, `tls.trustedProxyCertificates`, `tls.trustedProxyAddresses` | empty, `auto`, off, empty, empty | [Smart-card and certificate sign-in](configure-tls.md#smart-card-and-certificate-sign-in): the profiles, the revocation a sign-in needs, the handoff to a listener of its own, and a TLS-terminating proxy |

The `piv.*` rows are the *PIV* group, on **Protocols → PIV** (`/admin/piv`),
beside the *Certificate sign-in* group (#2080), which is also on **Server
configuration → Listeners**. The certificate sign-in profiles are a form
there, one card per profile, each CA picked from the client truststore by
subject; `piv.externalIssuers` and `piv.attestationAnchors` are lists of
certificates, each shown by its subject, SHA-256 and expiry, to which a PEM is
pasted or a file chosen. The page's notes link everything a smart-card
sign-in needs: the client truststore, revocation on **PKI**, the custom
listener and `tls.mainPortDisableOptionalClientCertificate` on **Listeners**,
and the authentication policy's smart card row. A person's
`stsCertificateBinding` values are derived from their certificate on their
**Credentials → Certificate sign-in** tab
([Recording a binding on a person](configure-tls.md#recording-a-binding-on-a-person)).

`roles.pivKeyRecoveryGroup` is in the *Roles* group, the two
`pki.paranoid*` rows are in the *PKI* group (**Protocols → PKI**), and
`hardwareTokens.offered` and `hardwareTokens.hardwareClaims` are the *Hardware tokens* group, on
**Protocols → Hardware tokens** (`/admin/hardware-tokens-settings`), whose
Metadata tab says what a token register is and what a sign-in earns. Until
#2049 it and the `piv.*` rows were in the *Devices* group, and until #2080
the certificate sign-in rows were in *TLS*; keys, variables and defaults did
not change. **Directory → Hardware tokens** (`/admin/hardware-tokens`) keeps the
tokens, the OATH inventory, PIV enrolment, escrow and SSH certificates. Every
row is also in [Configuration](configuration.md#piv), under *PIV* and
*Hardware tokens*.

## Error codes

The `STS-HWTOKEN-*` and `STS-PIV-*` codes are listed in
[Error codes](error-codes.md).
