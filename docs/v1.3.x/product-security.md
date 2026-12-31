---
title: Security in product mode
---

# Security in product mode

Product mode (`global.mode=product`) turns on the controls described here. They
line up with [OWASP ASVS 5.0.0](https://owasp.org/www-project-application-security-verification-standard/)
Level 2, which includes Level 1. Development mode leaves most of them off so that clients can be
exercised against behaviour a production service would refuse.

`/admin/mode` shows what each mode does in the running service, and shows a row
as not met when a setting on this page weakens it. Read that page to see the
state of your own deployment.

A few ASVS requirements are left to the operator by a default product install,
by the owner's decision of 2026-12-19. Each is described in its section below,
with the setting or deployment step that meets it: 12.2.2 under
[Certificates](#certificates), 7.5.3 under [Signing in](#signing-in), 3.5.4
under [Browser pages](#browser-pages), 4.1.5 under [Tokens](#tokens) and
5.4.3 under [Uploaded files](#uploaded-files).

## Before people use a product deployment

1. **Give the main port a publicly trusted certificate.** Set
   `tls.certificateFile` and `tls.keyFile`. Browsers remember HSTS for a year,
   and then refuse an untrusted certificate with no way to click through
   (ASVS 5.0.0 12.2.2; see [A publicly trusted certificate](#a-publicly-trusted-certificate)
   and [TLS](tls.md#the-server-certificate)).
2. **Decide which applications need a host name of their own.** By default
   the console, the portal, the reports application, the sign-in screens and
   the protocol endpoints share one origin. To put them on separate origins,
   see [Separate host names for the applications](#separate-host-names-for-the-applications)
   (ASVS 5.0.0 3.5.4).
3. **Find the administrator's name and password at first start.** Unless you
   set `admin.bootstrapUsername` to a name of your own, the name is generated.
   Both are written to `bootstrap-admin-password` in `persistence.dataDir`,
   readable only by the service, and the log says where; a trust realm's file
   is `bootstrap-admin-password-<realm id>`. A later start deletes a file once
   the password in it no longer opens its account, that is once the
   administrator has changed it at the first sign-in. See
   [The admin console](admin-console.md#the-bootstrap-administrator).
4. **Check that your clients can use the defaults.** The settings below turn
   older behaviour back on where a client cannot manage without it.

## Settings that weaken a default

Each of these is off by default, and each one moves the deployment away from
Level 2. Turn one on only for the clients that need it.

| Setting | What turning it on allows | Who needs it |
|---|---|---|
| `krb5.allowSha1Enctypes` | Kerberos enctypes 17 and 18 (AES with HMAC-SHA1-96) | Kerberos clients that speak nothing newer |
| `scep.allowInProduct` | SCEP, which requires RSAES-PKCS1-v1.5 and AES-CBC | Devices that can only enroll over SCEP |
| `ldap.plainListener` | The plain LDAP listener on 389, where a password can cross in the clear even though the bind is refused | Directory clients that cannot use LDAPS on 636 |
| `federation.allowAssertionWithoutAudience` | A partner's SAML 1.1 or WS-Federation assertion that names no audience | A partner that cannot send one |
| `oauth2.allowUndeclaredGrants` | Any grant and response type for a client that lists none (its response modes stay `code`'s unless `oauth2.emptyResponseModesMeanAny`) | Test stacks |
| `oauth2.emptyResponseModesMeanAny` | Any response mode for a client that lists none | A client whose list is still being written |
| `admin.allowDefaultUsername` | A bootstrap administrator named `admin`, `root`, `sa` or `administrator` | Test stacks |
| `spiffe.allowWeakAttestation` | A SPIFFE node attestation signed over SHA-1 or with an RSA key under 2048 bits | A SPIRE agent whose host key is RSA and cannot be replaced |
| `security.fileRoots` | Where a file an administrator names may be read from. Set only in the environment or appconfig file | Add the directory your certificates and tokens are mounted in |
| `security.allowUnscopedPeople` | Any authenticated person at SCIM and Shared Signals, by a scheme with no scope | Test stacks; use OAuth scopes for real provisioning clients |
| `authn.allowOptionalSecondFactor` | Signing in without a second factor where the authentication policy allows it | A deployment that accepts ASVS 6.3.3 not being met |
| `oauth2.allowConfidentialWithoutPkce` | A confidential client omitting PKCE | A client that cannot send it |
| `federation.allowUntypedLogoutToken` | A partner's Logout Token typed `jwt` or carrying no type | A partner that does not send `logout+jwt` |
| `admin.logBootstrapPassword` | The generated first administrator password in the service log | Never outside a test stack |
| `crypto.allowCbcJwe` | JWE's CBC-HMAC content encryption | A partner that cannot read AES-GCM |
| `crypto.allowLegacyHashes` | OAEP over SHA-1 in XML encryption and JWE, the SHA-1 PKINIT key derivation, and S4U2Self's HMAC-MD5 checksum | Partners and Kerberos clients that support nothing newer |
| `persistence.allowDefaultDatabasePassword` | Starting with a well-known database password, such as `sts`, `sts_app` or `postgres`, or one equal to the user name | Test stacks |
| `audit.allowPlainSyslog` | A syslog audit destination over `tcp` or `udp` | A collector on a network you trust that cannot accept TLS |
| `secrets.allowLocalSecrets` | A key-encryption key in a file, or a database password in a file or the connection string | A host whose only secret store is its own file system |
| `security.pbes2MinIterations` | Set below 600000, a password-encrypted JWE (PBES2) with fewer PBKDF2 iterations | A sender whose library uses a smaller count |
| `keys.peerRsaMinBits` | Set below 3072 (an upgraded installation is given 2048), a JWS, HTTP message signature or certificate from a partner's 2048-bit RSA key, and PKINIT over RFC 3526 group 14 | A partner, a `jwks_uri` or an outside CA still on 2048-bit keys |
| `saml.xmlSignatureMinRsaBits` | Set below 3072, an XML signature (SAML, WS-Federation, WS-Trust) made with a smaller RSA key. To accept one partner rather than every partner, list its key in `saml.xmlSignatureRsaExemptKeys` instead | A partner that still signs with a 2048-bit key |
| `krb5.s2kIterations` | Set below 600000, a person's new Kerberos keys derived with fewer PBKDF2 iterations | Kerberos clients that cannot take a larger count |
| `malwareScan.allowCleartext` | A plain `icap://` malware scanner | A scanner on a network you trust |

Three settings are on by default in product mode, and turning one off weakens it
in the same way:

| Setting | Off means |
|---|---|
| `security.hstsIncludeSubDomains` | HSTS stops covering subdomains of the service's host name |
| `tls.ocspStapling` | Set to `off`, no listener staples an OCSP response, so a client checking the certificate asks the responder itself or not at all |
| `security.requestsPerAddressPerMinute` | Set to `0`, no ceiling on requests from one address (6000 a minute by default) |

One setting is on by default for backwards compatibility, and turning it
off strengthens product mode:

| Setting | Off means |
|---|---|
| `authn.allowOptionalAttestedHardware` | Every browser sign-in needs a phishing-resistant hardware factor (ASVS 5.0.0 6.3.3 Level 3); see [Second factors without hardware](#second-factors-without-hardware) |

Two switches exist to recover from a bad policy, and `/admin/mode` shows either
one when it is off:

| Setting | Off means |
|---|---|
| `xacml.enforceAccess` | The admin console, management API, portal, SCIM and SPIRE Server API stop asking the policy decision point |
| `roles.enforceIssuance` | Issuance stops checking roles |

Use them only to get back in after a policy has locked you out, and turn them
back on afterwards.

Five more have a stricter default in product mode, and setting them back to the
development value weakens it: `oauth2.refreshTokenMaxChainS` (30 days; `0` is no
limit), `oauth2.consentAlwaysForPublicClients` (on), and the three
single sign-on consent switches `saml2.ssoConsent`, `saml11.ssoConsent` and
`wsfed.ssoConsent` (on).

## Connections and browsers

* **HTTPS.** The main port is HTTPS, and a process with `global.https` off does
  not start. The plain-HTTP revocation and SCEP listener stays, because
  RFC 5280, RFC 5019 and RFC 8894 expect those services over HTTP.
* **OCSP stapling.** Every listener (the main port, LDAPS, the debugger, the
  custom listeners) staples this service's own OCSP response for its
  certificate (`tls.ocspStapling=auto`), refreshed before its `nextUpdate`. A
  certificate you supply from an outside authority is not stapled: staple it
  at the TLS terminator in front. The certificates carry no must-staple
  extension, and a staple that cannot be made never fails a handshake. See
  [OCSP stapling](tls.md#ocsp-stapling).
* **The build.** No page, API answer or outbound request that someone other
  than an administrator can see names the exact version, build number, build
  time or commit: the page footer has no version line, the sign-in and portal
  APIs' OpenAPI documents give the API's own version (`1`), the reports, portal
  and front-page answers carry an empty version, and the User-Agent of every
  request to a partner is `sts (<component>)`. The console and the management
  API still show the build. `security.publishBuildInfo` set to `on` shows it
  everywhere again (ASVS 5.0.0 13.4.6).
* **The product's name.** Every page's footer names this service, links its
  documentation and repository and carries its copyright. A realm that would
  rather not say which identity provider it runs sets
  `branding.hideProduct`: its pages carry no footer, and its front page at
  `/` is a blank white page. It is off by default, in product mode too. See
  [Sign-in appearance](sign-in-appearance.md#the-settings).
* **HSTS.** Every response over TLS carries
  `Strict-Transport-Security: max-age=31536000; includeSubDomains`. Turn off
  `security.hstsIncludeSubDomains` if a subdomain of the host name must still
  answer over plain HTTP. `security.hstsPreload`, off by default, adds
  `preload` so the domain can be submitted to the browsers' preload list;
  that commits the whole registrable domain and every subdomain to HTTPS in
  every browser and takes months to undo, so read
  [Preloading](tls.md#preloading) first. See
  [TLS](tls.md#strict-transport-security).
* **Content Security Policy reports.** Every page tells browsers to report a
  policy violation to `/web/csp-report`, and Monitoring → CSP reports counts
  them. Set `cspReports.forwardUrl` to send each one to your own collector as
  well. See [OAuth security](oauth-security.md#content-security-policy-violation-reports).
* **Forwarded addresses.** With `global.trustProxy` on, `X-Forwarded-For`,
  `X-Forwarded-Proto` and `X-Forwarded-Host` are believed only from the proxies
  listed in `global.trustedProxies`. With no list, they are believed from nobody,
  so behind a proxy set both. See
  [TLS](tls.md#reverse-proxies-and-load-balancers).
* **Outbound requests.** A request a partner, client or caller can influence
  reaches a private, loopback, link-local or reserved address, and product
  mode pins the connection, when `security.outboundAllowedHosts` admits it.
  A public IP address or a domain name is dialled only when
  `security.outboundAllowedHosts` names it. A `*` entry allows any host name
  and does not name a public IP address. Product defaults the list to
  `private,loopback`, which admits private and loopback addresses and names
  no host; development defaults it to `*`. `devices.androidStatusUrl`,
  `risk.mdsUrl` and `risk.breachApiUrl` each admit their own host for their
  own download only, when it is not listed; any other call to that host
  needs the list, and in product so does a private address it resolves to.
  A cloud metadata address is not dialled in product. Development
  dials an address the list allows and leaves the connection unpinned. See
  [Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).
* **Dependencies.** Every outbound call has a timeout, and a request a person
  or client is waiting on does not retry. Delivery that must happen is queued
  and retried in the background. [Dependencies, limits and
  timeouts](dependencies.md) lists, for the database, the secret store, the
  HSM, the mail relay and every partner, the connection limit, the timeouts,
  the retries and what happens when it is down. The rotation of every key and
  secret is in [Key management](key-management.md#rotation-schedule).
* **Requests per address.** One address may make 6000 requests a minute to one
  process, `security.requestsPerAddressPerMinute`. More are answered `429`. See
  [Availability](availability.md).
* **Changes per administrator.** One administrator may make 1200 changes in
  ten minutes through `/admin-api` and the console, counted by who they are
  rather than by address (`adminApi.writesPerSubject` in
  `adminApi.writeWindowS`, #2247). More are answered `429` with `Retry-After`;
  reading goes on. A program (a `client_credentials` token or a service
  account) is not counted by it, and has its own limit,
  `adminApi.programWritesPerSubject`, which is off unless you set it.
* **Changes in a burst.** The budgets above could be spent in a few seconds,
  so a person is also held to human timing (ASVS 5.0.0 2.4.2): 40 changes in
  ten seconds through `/admin-api` (`adminApi.burstWritesPerSubject`), 20
  through `/account-api` (`account.burstWritesPerSubject`) and 10 expensive
  report acts (`report.burstActsPerSubject`), each in its `burstWindowS`.
  More are answered `429` with `Retry-After` for the seconds left. Both
  windows count every act, a refused one included, so a client that keeps
  retrying through a burst refusal also spends its ten-minute budget; that
  is intended, since what is bounded is attempted work. A burst window set
  longer than its ten-minute window is counted as that window. A
  program's writes through `/admin-api` are never held to it, and stay
  unlimited unless you set `adminApi.programWritesPerSubject`.
* **Cookie names.** Over TLS, every cookie this service sets is prefixed: `__Host-`,
  or `__Secure-` when it carries a `Domain` (see `authn.cookieDomain`) or a path
  narrower than `/`.
  `sts_session` arrives in a browser as `__Host-sts_session`, for example. An
  unprefixed cookie of the same name is ignored, so a client that reads or
  sends a cookie by name must use the prefixed one.
* **Character sets.** Text and XML responses name `charset=utf-8`.

## Certificates

* **Paranoid PKI mode is on.** `pki.paranoid` is `auto`, which is on in product
  mode: every certificate this service relies on, at a TLS handshake in either
  direction, under a signature, as an encryption recipient or in an attestation,
  needs a path to an anchor it was told about, validity now, revocation where a
  source is named, and the key usages its use case asks. See
  [Paranoid PKI mode](pki.md#paranoid-pki-mode).
* **A partner's CA goes in a truststore.** A third party's certificate that is
  not registered on the application or relationship it is used for must chain
  to an anchor this service holds: the
  [client-certificate truststore](tls.md#the-client-truststore) at a TLS
  handshake, and the realm's [signer truststore](signer-truststore.md) for
  everything else. A server this service dials that presents a self-signed certificate is
  refused until it is
  [accepted by name](signer-truststore.md#accepting-one-certificate-by-name).
* **One row per use case.** If one kind of certificate cannot meet the checks,
  turn off that use case's `pki.paranoid<UseCase>` row in the realm that needs
  it, not the whole mode. A row off in product is logged (`STS-PKI-0239`) and
  drawn red on `/admin/pki/trust`, which also lists every pinned certificate
  and its status.
* **A client certificate signed over SHA-224 is not trusted.** A TLS client
  certificate chain in which the leaf or any certificate above it, other
  than the anchor, is signed over SHA-224 or SHA3-224 is treated as
  unverified (`STS-TLS-0104`). This applies on the main port, a custom
  listener, LDAPS and the debugger listener, and to a session that resumes
  such a handshake. OpenSSL accepts these signatures at the handshake, so
  this service checks the chain after it. The certificate can still bind a
  token under RFC 8705, but it authenticates nobody. The SPIRE Server API
  and Broker API refuse such an X509-SVID (`STS-SPIFFE-0160`), and a
  certificate forwarded by a trusted proxy is refused for the same reason.
  `tls.acceptSha224ClientCertificates`, off by default, accepts these
  chains for a partner that cannot re-issue yet, and each certificate
  accepted that way is still logged as weak (`STS-TLS-0105`). Keep it off.
  Development mode accepts these chains. See
  [TLS](tls.md#client-certificates-signed-over-sha-224).
* **A revoked certificate is never re-issued.** Renewing, reissuing or
  importing an Issuing CA re-issues only the certificates that are still
  valid; a revoked or expired one keeps its serial and its revocation entry.
  Importing an Issuing CA puts the one it replaces on its Intermediate's
  list. After replacing the Root, remove the old Root from every trust store:
  nothing can sign a revocation list for the old tree any more. See
  [Editing it](pki.md#editing-it).

### A publicly trusted certificate

By default the main port presents a certificate issued under this service's
own Root CA, which no browser or operating system trusts until the Root is
installed. That keeps a new install working with no outside authority, and
the certificate is OCSP-stapled by the service. ASVS 5.0.0 12.2.2 (Level 1)
asks for a publicly trusted certificate on every external connection, and that
is a deployment step: set `tls.certificateFile` (the certificate, or a chain
with the leaf first) and `tls.keyFile` together, both empty by default, and
restart. A custom listener takes its own `certificateFile` and
`privateKeyFile` in `listeners.custom`. Alternatively, terminate TLS at a
load balancer that presents a public certificate.

A certificate you supply is not OCSP-stapled by this service, since this
service is not its issuer. Staple it at the TLS terminator in front if your
clients rely on stapling. See [The server certificate](tls.md#the-server-certificate)
and [OCSP stapling](tls.md#ocsp-stapling).

## Passwords

* **Any composition is accepted.** A policy can set a minimum length and a
  history, but it cannot require symbols, upper-case letters or numbers.
* **Words that identify you are refused**: the service's names, the realm's name
  and domain, and `security.passwordContextWords`. See
  [Words a password may not contain](password-words.md).
* **Passwords known from data breaches are refused** (`risk.breachCheck`,
  on by default). A password on a bundled list, of the ten thousand most
  common passwords (#3040) and of the ten thousand most common of 12
  characters or more (#3635), is refused with no network access; any other is
  asked about at Pwned Passwords by k-anonymity. If that API does not
  answer, the password is set unchecked (`STS-AUTHN-0224`), unless you turn
  on `risk.breachCheckFailClosed`, which refuses it and asks to try again.
  See [Breached passwords](risk-scoring.md#breached-passwords).
* **A password somebody else chose is temporary.** One made by
  `reset-password`, by `set-password` with `generate: true`, or when a person
  is created, must be changed at the next sign-in, and Kerberos gives no
  ticket for it until it is. **So must one an administrator types** (since
  1.2.0, #2160): through `set-password`, a create with
  `credential: "password"`, or an LDAP write of somebody else's
  `userPassword`. The administrator knows it, so it is not left as the
  person's password. A service account's password is not, since a program
  holds it. A person's own change, on the portal or over LDAP, never is.
* **A password is changed where the current one is proved.** A person cannot
  replace their own `userPassword` over LDAP unless an operator adds it to
  `ldap.selfWritableAttributes`, which would weaken this.
* **Stored passwords.** A new password is scrypt at N=2^15, r=8, p=3 by
  default, one of OWASP's pairs, in both modes. A pair below that table is
  refused, and one that reaches the writer another way is raised to the table.
  A stored hash keeps verifying. One in another algorithm, or in the same
  algorithm at a strictly lower cost, is hashed again at the person's next
  successful sign-in. A same-algorithm hash already at least that cost is
  left. See
  [How a password is stored](configure-ldap.md#how-a-password-is-stored).
* **Repeated guesses are slowed, and no account is locked.** See
  [Authentication](authentication.md#how-repeated-password-guesses-are-slowed).

## Signing in

* **Second factor.** Required of everybody who signs in with a browser,
  administrators included, including with a certificate: `GET /tls/sign-in`
  starts no session for a person who owes one, and the sign-in screen's
  certificate button asks for it. A federation partner is
  the authentication, so federated sign-ins are not asked for one, and nor are
  programs that present a client certificate. The
  password-only doors (LDAP, WS-Trust, SCIM, Shared Signals and EST Basic) cannot
  ask for one, so a person uses an app password there, with no second factor. This
  is intentional: see [Authentication](authentication.md) and
  [Authentication pathways](authentication-pathways.md).
* **A TOTP code is good for one time step.** `totp.window` defaults to 0.

* **Changing how somebody signs in needs a recent sign-in**, within
  `account.recentAuthMinutes` (15 minutes). On the portal that covers the second
  factors, recovery codes, passkeys, app passwords, certificates, signing keys,
  self-issued IDs, the email address and a wallet credential offer; the person
  is sent to sign in again and returned to the page. It is asked as well before
  a sign-in name or a device is added, something is shared, or an access request
  is approved. An administrator changing a
  person's password, second factor, passkey, recovery codes, email address or
  app passwords, linking an account at a partner or a self-issued ID to a
  person, issuing them a certificate, granting or resuming an agent's
  delegation, registering or updating an agent platform or host, lifting an
  agent's hold, exporting or importing a person, or deleting one, through the
  console or `/admin-api` must have signed in within
  the same time: the console asks them to sign in again and carries on, and the
  API answers RFC 9470's `insufficient_user_authentication`. **Since #2161 the
  same holds for** granting or removing a role (an administrator role
  included), creating, changing or removing a trust realm, every PKI act (a
  CA, an Intermediate, a certificate, a revocation, the signer truststore),
  rotating, exporting or emergency-replacing the signing keys, the data keys
  and the key-encryption key, the TLS client truststore, the secret push
  destinations, the krbtgt key and a person's keytab, every setting (the mode
  among them) and every change only a Security Administrator may make.
  **Since #2247 it also holds for** the access policies (XACML and ALFA, the
  PEPs, AuthZEN), applications (their secrets, certificates, redirect
  addresses, client authentication, grant types, scopes and claims),
  federation relationships, SAML service providers, the authorization servers
  and OpenID Federation trust, SPIFFE registrations, the named policies,
  delegated permission grants and global consent, owners, groups, devices,
  token lifetimes, the claims and attributes a token or assertion carries,
  outbound SCIM clients, the risk datasets, UMA, ACME, EST and SCEP, the
  attribute sources, hardware tokens, mail-encryption keys, cross-realm
  Kerberos trusts, claim providers, Shared Signals streams, the listeners,
  the audit export, a mail template, and on a person: an activation link, MFA
  no longer required, a certificate added, the service-account settings, who
  may act for them and a CIBA answer; and to restoring a revoked token. A
  program using the API with its own credentials is not asked.
* **A recent sign-in, not a new factor for each act.** ASVS 5.0.0 7.5.3
  (Level 3) asks for a further authentication, or a secondary verification,
  before each highly sensitive act. The acts above are allowed for
  `account.recentAuthMinutes` after a sign-in, which is 15 minutes in product
  mode and 0 (not asked) in development. A person is not asked for a second
  factor again for each act inside that window. This is the default
  because a session that has just been through the second factor is the
  check, and asking again for every change would make an administrator's
  routine work a series of sign-ins. To narrow it, lower
  `account.recentAuthMinutes` (from 1 to 1440 minutes), so each act needs a
  sign-in made within that many minutes. No setting asks for a factor on
  every act.
* **Clearing a lost factor needs a reason.** An administrator removing a
  person's authenticator app, passkeys, recovery codes or emailed factor must say
  how the person's identity was verified. It is kept on the audit row.

### Second factors without hardware

ASVS 5.0.0 requirement 6.3.3 asks at Level 3 that one factor be
phishing-resistant hardware the person acts on. **By the owner's decision
of 2026-12-09, every second factor this service accepted before 1.2.0 is
still accepted by default**: a TOTP code from an authenticator app, a
recovery code, an emailed sign-in link and an emailed code, besides
passkeys and security keys. So `authn.allowOptionalAttestedHardware` is on
by default, and the authentication policy decides which second factors
are accepted. TOTP and recovery codes are on in the built-in policy. The
two emailed factors are off there, and an administrator turns them on in
the policy once the realm can send mail (see
[Authentication](authentication.md)). A second factor is still required
of everybody unless `authn.allowOptionalSecondFactor` is on.

**The Level 3 hardware clause of 6.3.3 is met only when
`authn.allowOptionalAttestedHardware` is off, or where the authentication
policy requires attested hardware.** Turn the setting off to require a
passkey, security key or smart card of every browser sign-in, as
[Attested hardware for everybody](authentication.md#attested-hardware-for-everybody)
describes. To require one for some applications only, leave the setting
on and allow only `webauthn` or `attested-hardware` in those applications'
named authentication policies (see
[Authentication](authentication.md#named-authentication-policies)).

A recovery code, an emailed code and an emailed link are also ways back
into an account. For a person who holds a passkey or a PIV card, product
mode's passkey policy (`recoveryAssurance`, `not-weaker`) treats a sign-in completed with
one of them as a recovery: the sign-in screen asks the person to register
a passkey and sign in with it before the session reaches an application
(`STS-AUTHN-0381`). Signing in with a PIV card does as well. A person with
neither is not asked.

## Sessions

* **An unused session ends after 30 minutes** (`authn.sessionIdleTimeoutS`), and
  every session after one hour (`authn.sessionLifetimeS`).
* **Ending a session revokes the access tokens issued on it**, and its refresh
  tokens other than `offline_access` ones, and tells the browser to clear this
  site's storage when no other account remains in it.
  [Sessions](sessions.md#what-ending-a-session-stops) says what cannot be
  recalled.
* **A sign-out never asks the person to sign in again**, including ending
  their other sessions. See [Signing out](signing-out.md#post-logout).
* **An administrator can end every session in a realm** at once, on
  `/admin/sessions`. See [Sessions](sessions.md#how-one-ends).

## Browser pages

Every page in the console, the portal, the report application and the sign-in
screens is drawn through one renderer. It removes scripts, event handlers and
unsafe addresses from the markup before it reaches the page, on top of each
page's Content Security Policy.

[Browser requirements](browser-requirements.md) lists the browser features
those pages need and what a person sees when one is missing (ASVS 5.0.0
3.1.1).

A link on the portal, the front page, the reports application or the
console that goes to a site outside this service asks first (ASVS 5.0.0
3.7.3): a dialog shows the whole address, with **Continue** and **Cancel**.
This service's own addresses, on any of its listeners, do not ask. Every
outside site asks by default; to let the hosts this service already trusts
for outbound requests open without the notice, turn on
`security.leavingNoticeTrustsOutboundHosts`, which uses the
`security.outboundAllowedHosts` list and writes that list into those pages.
A `*` entry trusts every host name. That asterisk is the development
default; product defaults the list to `private,loopback`, which names no
host. Turn the switch on only after
the list names the hosts you mean.
On the sign-in screen, its steps and the consent screen, the outside links
that are the page's own ask the same way: a client's privacy policy and
terms of service (`policy_uri`, `tos_uri`) and the realm logo's link
(`branding.logoLinkUrl`). There every outside site asks, whatever
`security.leavingNoticeTrustsOutboundHosts` says, because those pages are
open to anybody and never carry the trusted-host list. Their other links,
to a wallet or a federation partner, are a protocol's hand-off and open
directly.
A protocol redirect that leaves this service asks while
`security.protocolLeavingNotice` is on, which is the product default
(ASVS 5.0.0 3.7.3). A browser's top-level navigation to a registered
relying party or a federation partner stops on a page that shows the
address, with **Continue** and **Cancel**, and nothing is sent until
Continue. That covers an authorization redirect, a form post, a SAML or
WS-Federation reply, a federation hand-off, a post-logout redirect, an
identity-provider-initiated launch, GNAP's finish redirect, the OpenID4VP
and SIOPv2 verifier's return to the completion page a verification named
(`response_mode=form_post`) and UMA's return to a client's claims
redirect URI. On the user portal, connecting an account to a sign-in
provider or linking a claim source shows the same dialog its outside links
use before the browser goes to that provider. A completion page on this
service's own address leaves at once. An
authorization error page waits for the click: its
`oauth2.errorPageAutoRedirectS` refresh is dropped while the notice would
ask. Development mode leaves at once, and so does a program that does not
send a browser's navigation headers. An address on this service does not
ask. A front-channel logout frame is not that navigation. A test or
conformance deployment that follows those hops in product mode turns the
setting off. `docker-compose.yml` passes `STS_SECURITY_PROTOCOL_LEAVING_NOTICE`
from the host when it is set, and `docker-compose-quick.yml` keeps it on
unless the host sets it.
A link to another scheme, such as a wallet's
`openid-credential-offer://`, is left to the browser.

Both notices can remember a **Continue** while
`security.leavingNoticeRemember` is on, which is the default in every mode.
The notice offers a box, not ticked: *Don't ask again for* the site *during
this session*. Continue with it ticked, and later links and protocol
redirects to that site (its scheme, host and port, never a path) open
without the notice for the rest of the session. **Cancel** is never
remembered.

* On the portal, the console, the reports application and the front page,
  the choice is kept in the browser tab, for the person signed in to that
  page. Another person in the same tab is asked again. Signing out, or
  closing the tab, forgets it. Nothing but the site is kept: no token and no
  session identifier.
* A protocol redirect's notice keeps the choice on the sign-on session. It
  is offered only to somebody signed in, and it ends with the session.
  Where the notice is a partner's form (a SAML or WS-Federation response,
  `form_post`, a federation hand-off), the page has a second button,
  **Continue, and don't ask again for** the site, because a box inside that
  form would be sent to the partner. The partner receives exactly the
  fields it always did.
* Turning the setting off asks again at once: no box is drawn, and nothing
  remembered earlier is honoured.

An unexpected failure is answered without its internal error text: at the
management API, the OAuth and OpenID Connect endpoints (the sign-out page
included), WS-Trust and the wallet sign-in. The text is in the log, under the
failure's error code.

### Separate host names for the applications

By default the console, the portal, the reports application, the sign-in
screens and every protocol endpoint are answered on the main port, so they
share one origin, and the sign-in service, the portal, the reports
application and the identity providers read one sign-on session cookie, which
is host-only. ASVS 5.0.0
3.5.4 (Level 2) asks for separate applications on separate host names, so the
browser's same-origin policy keeps one application's pages from reading
another's. Every page is drawn under a Content Security Policy that allows no
inline script, and the console, the portal and the reports application hold
their tokens in memory rather than in a cookie, which is why one origin is the default: one host name,
one certificate and no cross-origin set-up.

To meet 3.5.4, define a custom listener for each application or group of
applications in `listeners.custom`, each with a `publicBaseUrl` on its own host
name, and map the applications to them in `listeners.applications`; both are
empty by default, which puts every application on the main port. The console
and the management API (`admin-console`, `management-api`) do not read the
sign-on cookie and can move to a host name of their own with nothing else
changed. Putting the portal, the reports application or an identity provider
on a host name other than the sign-in service's needs `authn.cookieDomain`, a
domain all of them share, and that sends the cookie to every host under it:
read
[The sign-on session across host names](listeners.md#the-sign-on-session-across-host-names)
first. See [Mapping applications to listeners](listeners.md#mapping-applications-to-listeners).
The embedded debugger is always on an origin of its own (`debugger.port`).

## Secrets in addresses

* The admin console, portal and report application receive their authorization
  code in the URL fragment, which a browser does not send to any server. Other
  registered clients may still use `response_mode=query`, the OAuth 2.0 default.
* Emailed links carry their token in the fragment too. A portal page sends it in
  the `X-Link-Token` header, and the APIs refuse one in a query string.
* A sign-in, password-change or consent step's id travels in the URL fragment
  and an `X-Step-Id` header, not in anything a server logs. Only the browser that
  first asked about a step can use it.
* Two hops have no script to read a fragment: the SPNEGO exchange (RFC 4559)
  and the start of a federated sign-in. Their step id travels in a short-lived
  `HttpOnly` cookie instead, and the wallet's return and wait addresses carry
  it in the fragment.

## Access decisions

A decision the policy engine cannot make is a refusal: an error in the engine,
an empty answer, or a check that names no resource or action. In development
mode the same faults allow the request and are logged.

Issuing is held to the same rule. When the issuance decision cannot be made (the
engine throws or answers nothing), or the application register cannot be read
to judge a sign-in, no token is issued (`STS-XACML-0183`).

An administrator's `admin:read` is permission to read every object in that
realm: a realm is the boundary between tenants. A realm's own token is refused
at any other realm's `/admin-api`; a default-realm token is the service's and
reaches every realm. See [Management API](management-api.md).

At SCIM and Shared Signals, a scheme that carries no scope (HTTP Basic, the
session cookie) needs Admin Read to read and Admin Write to write.

## Clients and grants

* **A client gets only the code flow unless it declares more.** One that declares
  no grant types may use `authorization_code` and `refresh_token` alone, and one
  that declares no response types (and not the `implicit` grant) may use
  `response_type=code` alone (`unauthorized_client`). List what else it needs in
  `oauthGrantType` and `oauthResponseType`. See
  [Configuring OpenID Connect flows](configure-oidc-flows.md).
* **A client that declares no scopes is issued `openid` alone** (since 1.2.0,
  ASVS 5.0.0 10.4.11). One that registered itself without a `scope` gets no
  `profile`, no `offline_access` and so no refresh token, until its
  `oauthAllowedScope` lists them (`invalid_scope`, `STS-OAUTH-0578`).
  `oauth2.undeclaredClientScopes` widens the set; an upgraded store keeps
  `legacy`, the old set, and `/admin/mode` says so. See
  [Configuration](configuration.md).
* **PKCE is required of every client**, confidential ones included. An
  authorization request with no `code_challenge` is refused `invalid_request`.
* **A repeated parameter is refused** at the authorization and token endpoints
  (RFC 6749 section 3.2), rather than the last value being taken.
* **A repeated SAML, WS-Federation or federation parameter is refused** —
  repeated in the query string, repeated in a form body, or given in both —
  with HTTP 400 (`STS-CORE-0173`) on the protocol's error page, and
  `invalid_request` at the back-channel logout endpoint. Every other path
  under `/saml2`, `/saml11` and `/wsfed` — the metadata documents, the SOAP
  endpoints, the scripts — refuses one too, as plain text. Development merges
  them, the body winning. See [SAML 2.0](saml2-sso.md),
  [SAML 1.1](saml11.md), [WS-Federation](ws-federation.md) and
  [Federation](federation.md).
* **A public client is asked consent every time.** Nothing proves which program
  holds a public client's `client_id`, so an earlier answer does not cover it.
  This service's own applications are not asked. See
  [Consent](oauth-oidc.md#consent).
* **A client authenticates with a public key**
  (`oauth2.requirePublicKeyClientAuthentication`, on in product). A shared
  secret (`client_secret_basic`, `client_secret_post`, `client_secret_jwt`)
  is refused `invalid_client` (`STS-OAUTH-1057`), and so is a public client,
  except `sts-admin-console`, `sts-user-portal`, `sts-report` and
  `sts-remote-pep` while their method is `none`. Those four stay public and
  do not meet ASVS 5.0.0 10.4.16: the three browsers cannot hold a private
  key, and the remote PEP proves its key on the grant assertion rather than
  as client authentication. An omitted method is `client_secret_basic` and
  is refused. Device authorization and revocation refuse any other public
  client. The seeded `sts-api-client` uses a shared secret, so it does not
  authenticate until
  `STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION=false`; the console
  remains the way in. Development leaves the setting off. See
  [Client authentication](oauth-oidc.md#client-authentication).
* **An authorization request is pushed.** Product requires a `request_uri`
  this service issued at `/oauth2/par`
  (`oauth2.requirePushedAuthorizationRequests`, ASVS 5.0.0 10.4.13).
  `authorization_details` must come through that push
  (`oauth2.authorizationDetailsRequirePar`, ASVS 5.0.0 10.4.15). A signed
  request object passed by value is refused, because it travels in the
  browser. A request with no `authorization_details` is unaffected. The
  three browser applications push when discovery requires it. Development
  leaves both settings off. See
  [Pushed authorization requests](configure-oidc-flows.md#pushed-authorization-requests).
* **Single sign-on asks before it signs a person in** to a SAML 2.0 service
  provider, a SAML 1.1 relying party or a WS-Federation relying party, once
  per application, on the same consent screen (ASVS 5.0.0 7.6.2).
  `saml2.ssoConsent`, `saml11.ssoConsent` and `wsfed.ssoConsent` turn it off,
  and `saml2SsoConsent`, `saml11SsoConsent` and `wsfedSsoConsent` on an
  application's entry turn it off or on for that application.

## Tokens

* **A chain of refresh tokens ends 30 days after its first token**, however
  often it was renewed; the person then signs in again.
* **A token whose `sub` no longer names a person is refused** at `/account-api`
  and `/report-api` (`invalid_token`), and holds no role at `/admin-api`, SCIM
  or any other door that asks a token's roles. It is not matched by its
  username, which may now belong to somebody else. In every mode these doors
  find the person by `sub` first.
* **A partner's Logout Token must be typed `logout+jwt`** unless
  `federation.allowUntypedLogoutToken` is on.
* **A GNAP user assertion that has expired is refused** unless an operator sets
  `gnap.assertionMaxAgeS`.
* **A request to `/admin-api` or SCIM carries no signature over its body.**
  ASVS 5.0.0 4.1.5 (Level 3) asks for a per-message signature on top of TLS
  for highly sensitive requests. These requests are protected by TLS and by
  their token. The console's token is always DPoP-bound, and its DPoP proof
  (RFC 9449) signs the method, the address and a hash of the token, but not
  the body. No setting adds a body signature. Product already refuses an
  access token bound to neither a proved DPoP key nor a matching client
  certificate (`oauth2.accessTokenRequireSenderConstraint`,
  `STS-OAUTH-1056`) at `/admin-api`, SCIM and the other resources that take
  a presented access token, and the token endpoint refuses to mint one
  (`STS-OAUTH-1013`). Either binding is enough. The two named-binding
  settings, `oauth2.accessTokenRequireDpop` and
  `oauth2.accessTokenRequireMtls`, stay off and still refuse a token that
  lacks the one binding they name. Set
  `STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT=false` to mint and
  accept bearer tokens. An operator can turn that setting off, and the
  four public clients this service seeds stay public, so a later assessment
  can still find the control incomplete.

## Algorithms

* **Post-quantum.** [Post-quantum migration plan](post-quantum-migration.md)
  sets out, surface by surface, what is post-quantum today, what the
  ecosystem still prevents and the order a realm moves in (ASVS 5.0.0
  11.1.4).
* **Kerberos** uses enctypes 19 and 20 (RFC 8009).
* **RSA keys** this service generates are 3072 bits by default: RSA signing
  keys, certificate authorities, the self-signed listener certificate and the
  realms' encryption keys. A setting that names a size still decides, and keys
  that already exist stay until they are rotated.
* **Hashes.** SHA-1 and MD5 are off for key transport, PKINIT key derivation and
  S4U2Self unless `crypto.allowLegacyHashes` is on. Two uses remain. TOTP
  defaults to HMAC-SHA-1 for compatibility with authenticator apps, many of which
  support nothing else. PKINIT checks the SHA-1 `paChecksum` because RFC 4556
  section 3.2.1 requires it and RFC 8636 section 9 leaves it fixed at SHA-1; the
  request's security rests on a signature digest that is not SHA-1, a
  Diffie-Hellman reply key, and RFC 8636's KDF over SHA-256 or better, which
  binds the request to the reply.
* **JWE** offers and accepts AES-GCM only, and answers in A256GCM when a client
  names an algorithm and no `enc`, unless `crypto.allowCbcJwe` is on. Kerberos
  (RFC 8009) and the TPM credential step use the only ciphers their
  specifications define.
* **Validated implementations.** Product mode refuses the HPKE key
  derivation functions TurboSHAKE128 and TurboSHAKE256 (`STS-KEYS-0281`),
  which run in JavaScript because OpenSSL has none. No JWE algorithm this
  service offers uses them. See
  [Cryptographic inventory](crypto-inventory.md#what-is-still-computed-in-javascript).
* **Composite ML-DSA signatures** (ML-DSA with ECDSA, EdDSA or RSA, in JOSE,
  COSE, X.509, CMS, XML and OpenPGP) are signed and verified by node's
  OpenSSL from end to end: both halves, the classical keys, and the SHA-2
  or SHAKE256 pre-hash of the message. No JavaScript cryptography library
  remains on that path. Keys, signatures and algorithm identifiers are
  unchanged. One verdict is stricter than before: an EdDSA half whose
  signature or public key is not canonically encoded is refused, as
  RFC 8032 requires; no conforming signer writes one.
* **XML encryption** selects and accepts AES-GCM only. AES-CBC is refused when
  decrypting, and cannot be chosen in `saml2.encryptionAlgorithm`.
* **secp256k1.** ES256K is not offered in discovery, its key is not in
  `/oauth2/jwks`, and signing with it is refused (`STS-KEYS-0166`), unless
  `keys.signingAlgorithms` lists it. A signature in it from anybody else, a DPoP
  proof among them, is refused (`STS-KEYS-0179`) unless
  `keys.acceptedSigningAlgorithms` or `keys.signingAlgorithms` lists it, and the
  published `*_alg_values_supported` lists leave it out. An XML signature on
  secp256k1 follows the same rule (`STS-KEYS-0077`), and a COSE one is accepted
  only where `cose.acceptedAlgorithms` lists ES256K. See
  [OAuth and OpenID Connect](oauth-oidc.md#limiting-a-realm-to-named-signing-algorithms).
* **PBES2.** A JWE whose `p2c` is under `security.pbes2MinIterations` is refused
  before anything is derived: 600,000 in product mode, RFC 7518's recommended
  1000 in development, and one over 600,000 (the count this service encrypts
  with) is refused too. The key is derived on libuv's thread pool, never on the
  event loop. A request object or an RFC 7523 assertion encrypted with PBES2 is
  opened only for a client that registered that algorithm as its
  `request_object_encryption_alg`. A
  PKCS#12 export uses PBKDF2 with SHA-256 at 600,000
  iterations, and so does a password-protected JWK export (a PBES2 JWE with
  `p2c` 600,000), in either mode.
* **SCEP** answers 503 until `scep.allowInProduct` is on. See [SCEP](scep.md).

## Uploaded files

Malware scanning of uploaded images and risk datasets is optional and off by
default (`malwareScan.enabled`). When it is on, product mode reaches the
scanner over TLS only. See [Malware scanning](malware-scanning.md) and
[File uploads](file-uploads.md).

ASVS 5.0.0 5.4.3 (Level 2) asks that uploaded files be scanned for malicious
content. With scanning off, a profile photo or sign-in logo is accepted only
when its bytes are an image of a permitted type (JPEG or PNG, and WebP for the
logo), has its metadata removed before it is kept, and is served with
`X-Content-Type-Options: nosniff` under a sandboxing policy. A risk dataset is
read into the database as data and the file deleted. Scanning is off by
default because it needs a scanner this service does not ship in its image.
To meet 5.4.3, run an ICAP scanner (the ICAP adapter in front of ClamAV in
this repository is one), set `malwareScan.url` to it and turn on
`malwareScan.enabled`; a file the scanner flags, or cannot answer for, is then
refused. See [Turn it on](malware-scanning.md#turn-it-on).

## Keys in memory

In product mode, as in development, the service starts with OpenSSL's secure
heap (`keys.secureHeapBytes`, 64 MiB) and with core dumps off, holds its
key-encryption key, data keys and decrypted signing keys as `KeyObject`s, holds
the certificate authority's keys, the SSH user authorities', imported pinned
signers' and the Certificate Workbench's sealed in memory and unseals one only
for the signature that needs it (kept unsealed for
`keys.caKeyIdleS`, 60 seconds), and drops a data key unused for
`keys.dataKeyIdleS`. The
secure heap is `locked` only when the container's locked-memory limit
(`RLIMIT_MEMLOCK`) is at least its size; the shipped compose files and
GCP and Azure deployments set 128 MiB (AWS Fargate cannot, so there it is
`unlocked`). Check the start log for `STS-KEYS-0252` (the heap is
`unlocked`: it still keeps keys apart, guard-paged, out of a core dump and
zeroed on free, but may be swapped; raise the memlock limit),
`STS-KEYS-0249` (no secure heap) and `STS-KEYS-0251` (core dumps not off), and
watch for `STS-KEYS-0250` (the secure heap is 80 % used: raise the setting). The key-encryption key stays in memory unless it is in a key
management service or an HSM. See [Keys in memory](key-management.md#keys-in-memory).

## Errors and logs

* **An internal error's text stays in the log.** A WS-Trust fault, the JWKS
  endpoint, a `500` from `/admin-api` and the OpenID Connect logout error page
  answer with a general message.
* **Request logs leave credentials out.** At `debug` and `trace`, the logged
  request and response headers lose `Authorization`, `Cookie`, `Set-Cookie`,
  `DPoP` and `X-API-Key`, and bodies are withheld. Tokens and assertions are still
  written before and after signing, so keep to `info` on a deployment with real
  data. See [Logging inventory](logging-inventory.md#log-level).
* **Audit log.** Configure an [audit export](audit-export.md) destination, so that
  a copy of the log leaves this service as it is written and a compromise here
  cannot alter it. Syslog destinations use TLS unless `audit.allowPlainSyslog` is
  on. Each held row also carries a keyed checksum and the checksum of the row
  before it: `GET /admin-api/audit/integrity` lists any row that no longer
  matches, any place a row is missing, and whether the newest rows are there.
  By default the log this service keeps in its own database counts as the
  audit export target (the owner's decision of 2026-12-09), so a product
  install starts with no destination; only a PostgreSQL or MariaDB store
  keeps it across a restart. That table is not on a separate system, so
  ASVS 5.0.0 16.4.3 is met only once a destination outside the service is
  added. Set
  `auditExport.localDatabase` to `false` to require a destination outside
  the service ([When there is no destination](audit-export.md#when-there-is-no-destination)).
* **Clocks.** With a database store, a node whose clock differs from the
  database's by more than five seconds logs a warning (`STS-SCHED-0022`), and a
  line when they agree again.

## Dependencies

[`SECURITY.md`](https://github.com/rcbj/iya-sts/blob/main/SECURITY.md) sets how
quickly a vulnerable dependency is fixed and how to report a vulnerability. Images
install exactly what the lockfiles name, with `npm ci` and no package's install
script run, and a daily check covers the published image as well as the
lockfiles, and the remote PEP, ICAP adapter and ClamAV images beside it. That includes the optional SDKs
under `/opt/sts-sdk`, the Vault client every image carries and whatever
`STS_CLOUD_SDKS` adds: each is pinned in the repository's `sdk/` directory and
installed from `sdk/package-lock.json` with install scripts off (only `pkcs11js`,
a native module, is built after). A build that names an SDK the lockfile does not
pin, or a version it does not hold, fails. The advisory check that runs on every
CI run audits `sdk/package-lock.json` under the same windows as the root
lockfile. The base images are named by version tag, not by digest.

[Risky third-party components](risky-components.md) lists the components that
carry more risk than the rest, and how the service contains each one.
[Dangerous functionality](dangerous-functionality.md) lists the parts of the
service that parse hostile input, fetch, take files or run code, and their
controls.

The image holds a CycloneDX inventory of its npm dependencies at
`/usr/src/sts/sbom.cdx.json`, one of the optional SDKs under `/opt/sts-sdk` at
`/usr/src/sts/sbom-sdks.cdx.json`, and a list of its operating-system packages
at `/usr/src/sts/os-packages.txt`. It holds no source control metadata. The
remote PEP's image holds a CycloneDX inventory of its Rust crates, the OpenSSL
built into it included, at `/usr/src/pep/sbom.cdx.json`.

## Memory encryption

The service decrypts its keys and data in its own memory, and nothing in its
code can encrypt that memory. Encrypted memory is a property of the hardware
the container runs on, so choose it when you deploy:

* **On a public cloud**, run the nodes on confidential-computing instances:
  AMD SEV-SNP instances on AWS EC2, Confidential VMs (AMD SEV-SNP or Intel TDX)
  on Google Cloud, or confidential VMs (AMD SEV-SNP or Intel TDX) on Azure.
  Memory is encrypted with a key the host cannot read, and nothing in the image
  or its settings changes.
* **In your own data center**, use servers whose processors encrypt memory, and
  turn it on in the firmware: AMD SME or Intel TME for all of memory, or AMD
  SEV-SNP or Intel TDX to isolate each virtual machine from its host.

A [hardware security module](key-management.md) keeps the key-encryption key
out of the process's memory altogether. It is off by default.

## Database

Product mode does not start with a well-known database password (`sts`,
`sts_app`, `postgres` and the like) or one equal to the user name, unless
`persistence.allowDefaultDatabasePassword` is on. The compose stack generates its
passwords at first start. See [The compose stack](docker-compose.md).

Product mode also takes the database password from a secret store, and the
key-encryption key from a secret store or a key management service. A password
written into the connection string, the `file` provider, or a key-encryption key
in a file stops the service unless `secrets.allowLocalSecrets` is on. The compose
stack uses OpenBao for both. See [Key management](key-management.md).

The service authenticates to the database with a password by default. Where
your database team can issue and trust one, authenticate it with a client
certificate instead, or as well: see
[A client certificate for the database](persistence.md#a-client-certificate-for-the-database).

## Related

* [Phishing-resistant sign-in](phishing-resistance.md): every defence against phishing, in one place
* [What is not checked](what-is-not-checked.md), in development mode
* [Input validation](validation.md)
* [Risky third-party components](risky-components.md)
* [Dangerous functionality](dangerous-functionality.md)
* [Departures from the specifications](spec-departures.md)
* [Security profiles](oauth-security.md)
