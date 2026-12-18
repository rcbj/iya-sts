---
title: Release notes
---

# Release notes

## 1.1.1

*Prerelease: not yet published.*

### Security

#### A GNAP approval covers only what the resource owner was shown ([#2802](https://github.com/rcbj/iya-sts/pull/2802))

When a client changes a GNAP request while its resource owner is being asked
about it, the owner's answer now counts only for the request they were shown.
An approval of a request that has changed is refused, and the page asks again.
A change that is refused alters nothing, and one that is accepted ends the open
question at every node.

A token bound to a key is not an approval of a bearer token for the same
rights. The owner is asked again, both approval pages say when a token is a
bearer token, and a resource server can no longer derive a bearer token from a
key-bound one.

What you may notice:

* **An approval posted straight to the API must send back `shown`**, from the
  view that was answered: `POST /gnap-api/approve/{id}`, and `gnap-approve` at
  `/account-api/ciba`. One without it is refused.
* **`GET /account-api/ciba` has a new member**, `bearer`, on each right of a
  waiting GNAP request. An approval page that was open during the upgrade is
  refused once and works after a reload.
* **A bearer token approved before the upgrade is asked for once more** the
  next time a client modifies its grant or asks again. A client that offers no
  way to interact is refused that once.

There is no database change.

**Known limit in a cluster, in 1.1.0 and 1.1.1.** If a client's change is
refused because it offers no way to interact, at the same moment as the owner
approves at another node, the approval can be lost although the owner was told
it was recorded. No extra access is issued. The client gets no token, and the
request cannot be answered again until it expires, by default after ten
minutes. Ask the application to start again.

#### A revoked OAuth grant stays revoked on every node ([#2812](https://github.com/rcbj/iya-sts/pull/2812))

In a service of several nodes, a grant revoked through Grant Management, the
console or a sign-out is revoked on every node, with every access token and
refresh token issued under it. On 1.1.0 another node could bring a revoked
grant back. This holds once every node runs 1.1.1.

**After upgrading a service of several nodes**, check that no grant revoked
earlier is still live: an upgrade does not end one. Compare the audit log's
`oauth2.grant-revoked` records with the grants the console lists under
*Grant Management* (`GET /admin-api/grants`), and revoke again any that
appears in both.

#### An ACME account's deactivation and key change hold on every node ([#2813](https://github.com/rcbj/iya-sts/pull/2813))

In a service of several nodes, an ACME account that is deactivated, by its
client or by an administrator, is deactivated on every node, and no
certificate is issued for it once the change has reached every node. A key an
account has replaced signs for nothing on any node, and the key an account
was opened with opens no other account. This holds once every node runs
1.1.1, and the last part for accounts opened on 1.1.1.

**After upgrading a service of several nodes**, check that no account
deactivated earlier is still live: an upgrade does not end one. Compare the
audit log's `enrollment.acme.account.deactivate` records with the accounts the
console lists under *ACME* (`GET /admin-api/acme`), and deactivate again any
whose status is `valid`.

#### A revoked credential stays revoked ([#2828](https://github.com/rcbj/iya-sts/pull/2828))

A revoked verifiable credential now reads revoked in the status lists for as
long as it is valid. Four things could undo a revocation before:

* **An entry shorter than its credential.** A status entry lasted
  `oid4vci.credentialLifetimeS` (30 days) whatever the credential's own
  validity, so an mdoc (valid for `oid4vci.mdocValidityDays`, 365) read valid
  again once its entry was gone. Each entry now lasts as long as its
  credential, and one issued through the VC API with no `validUntil` is kept
  for good. A list with no free index refuses to issue (`STS-VC-0075`); a
  credential the VC API's register has forgotten (it holds 4,096 per realm)
  is revoked by its index under **Monitoring → Verifiable Credentials**.
* **A suspension over a revocation.** A revoked credential that was also
  suspended was published as suspended. A revocation now always wins, and a
  revoked credential can be neither suspended nor reinstated.
* **Two nodes at once.** A suspension or reinstatement at another node could
  undo a revocation. The revocation now always stands; of a suspension and a
  reinstatement at the same moment, one is answered `409`.
* **One index for two credentials.** Two cells, or nodes of two versions,
  could give one index to two credentials. The index now reads revoked for
  both while the revoked one is valid (`STS-VC-0199` is logged).

Revoking a credential that is already revoked now succeeds. There is no
database change.

##### Upgrading

* **Upgrade every node**: a node on 1.1.0 can still write its copy of an
  entry over a revocation.
* Finish before day 30 of any mdoc already issued: an older node removes an
  entry made before the upgrade at its stored 30 days, on every node.
* Don't lower `oid4vci.mdocValidityDays` until the mdocs issued before the
  upgrade have expired.

##### What the upgrade cannot repair

An mdoc revoked more than `oid4vci.credentialLifetimeS` before the upgrade
may already have lost its entry. This service still refuses it, but another
verifier reads its index as valid. To find them, search every node's log for
`is now INVALID` (each line names an index) and look the index up under
**Monitoring → Verifiable Credentials** (`GET /admin-api/vc-status`):

* not listed, or allocated after that line's time: the entry was lost.
  Nothing here can mark it revoked again for other verifiers; tell them, or
  ask the holder to replace the credential.
* listed `VALID` or `SUSPENDED` and allocated before that line's time: revoke
  it again.

A verifier may keep a list it already has for `oid4vci.statusListTtlS`
seconds (300 by default).

#### The debug request log writes no credential found in a URL ([#2815](https://github.com/rcbj/iya-sts/pull/2815))

At `debug` level in product mode, the request log now writes `(redacted)` in place of the value of every URL parameter that carries a credential (`code`, `access_token`, `id_token`, `refresh_token`, `SAMLResponse`, `SAMLart`, `wresult`, `pre-authorized_code`, `tx_code`, `subject_token`, `actor_token`, `device_code`, `code_verifier`, `logout_token`, `otp` and the rest). This applies to a request's path and query, and to the query and fragment of a `Location`, `Content-Location` or `Referer` header, and in the address the sign-in service sends a browser back to. The rest of the URL is kept. Development mode writes the values as before. No setting changes and no upgrade step is needed. See [Logging inventory](logging-inventory.md#log-level).

#### An LDAP substring filter cannot stall the directory ([#2816](https://github.com/rcbj/iya-sts/pull/2816))

An LDAP search's substring assertion (`(cn=*smith*)`) is matched in one linear pass instead of by a regular expression, which a filter such as `(cn=*a*a*a*...*b)` against a long value made backtrack for a very long time (#2137). Ordinary filters match exactly what they matched before; a value holding a line break is now matched across it, as RFC 4517 asks. A search whose substring assertion holds more than 32 components is refused with adminLimitExceeded (11), recorded as `STS-LDAP-0226`. No setting changes, and no upgrade step is needed. See [LDAP](ldap.md).

#### Cloud metadata addresses are refused in every spelling ([#2818](https://github.com/rcbj/iya-sts/pull/2818))

In product mode an outbound request whose address a caller can influence (a client's `jwks_uri`, a `request_uri`, a back-channel logout URI, a GNAP push and the others in [Communications](communications.md#outbound-locations-a-caller-can-name)) now refuses every cloud metadata endpoint, by name, by literal address and by the address a name resolves to. Most were already refused as link-local or private addresses. Newly refused are the Azure WireServer (`168.63.129.16`, a public address) and `metadata.tencentyun.com`, and an internal address written inside an IPv6 address other than the IPv4-mapped form: IPv4-compatible (`::127.0.0.1`), SIIT (`::ffff:0:a00:1`) and 6to4 (`2002:7f00:1::`). Audit export destinations refuse the same list, which now includes the ECS task credentials address (`169.254.170.2`), the EKS Pod Identity agent, the EC2 and GCE IPv6 metadata addresses, Alibaba Cloud and Oracle Cloud Classic, even when `auditExport.allowPrivateDestinations` is on. Development mode is unchanged.

**Upgrading.** Nothing to run, no setting.

#### A deleted device or SPIFFE entry leaves its groups ([#2819](https://github.com/rcbj/iya-sts/pull/2819))

Deleting a registered device, a SPIFFE registration entry or an attested SPIFFE agent now takes it out of every group that listed it, as deleting a person, a group or an application already does (#2767). Until now the group kept a member naming nothing, and a registration entry made again under the same id was back in those groups. A membership left behind by a delete before the upgrade is not removed by it; no upgrade step is needed.

#### UserInfo refuses a token whose person was deleted ([#2821](https://github.com/rcbj/iya-sts/pull/2821))

In product mode, UserInfo answered an access token whose person had been deleted with the claims of whoever was later given the same username, because it fell back to the username the token carried (#2402). It now refuses such a token with `invalid_token` (401, with the RFC 6750 challenge), recorded as `STS-OAUTH-1030`, as `/account-api`, `/report-api` and `/admin-api` already did. Development mode is unchanged.

The shared JWT verifier also no longer takes the acceptable algorithms from the token itself when a caller names none (RFC 8725 section 3.1); every caller in this release names them, so nothing a client sends is treated differently. A call that names none is refused and recorded as `STS-KEYS-0254`. No setting changes, and no upgrade step is needed.

#### The credential endpoint issues only a configuration the access token authorizes ([#2822](https://github.com/rcbj/iya-sts/pull/2822))

In product mode, `POST /oid4vci/credential` used to issue any `credential_configuration_id` the issuer offers on any access token this realm had issued, so a token a relying party obtained for `openid profile` could be spent on a credential about its subject. It now issues a configuration only when the token's `scope` carries that configuration's `scope`, or its `authorization_details` hold an `openid_credential` entry for it (OpenID4VCI 1.0 section 8.2), and refuses anything else `unknown_credential_configuration` (HTTP 400, `STS-VC-0188`). A token from a pre-authorized code now carries the scopes of the configurations its offer named, rather than `identity_credential` whatever the offer was for, so offers for the JWT, Data Integrity, DID and mdoc configurations keep working. Development mode is unchanged. No setting is added.

**Upgrade note:** a wallet registered with a non-empty `oauthAllowedScope` is issued only the scopes on it; add its credential scopes (each configuration's `scope` in the issuer metadata) to that list, or its credential requests are refused in product mode. A wallet with an empty list, and an anonymous wallet, need nothing.

#### Revocation addresses a certificate names are checked in product mode, and internal ones are warned about ([#2824](https://github.com/rcbj/iya-sts/pull/2824))

In product mode the host of a CRL distribution point, an OCSP responder or an LDAP directory that a certificate names is now resolved once, and the connection goes to the address that was checked. A cloud metadata address is never dialled, and a loopback address is dialled only when its host is named in the new setting `pki.revocationInternalHosts`. Development mode is unchanged.

**Before upgrading:**

* **A loopback revocation host is now refused unless listed.** A CRL, OCSP or LDAP host that resolves to a loopback address (`127.0.0.0/8`, `0.0.0.0/8`, `::1`, `::`) is not dialled in product unless it is named in `pki.revocationInternalHosts` (`STS_PKI_REVOCATION_INTERNAL_HOSTS`). That includes a caching proxy on `localhost`, a sidecar in the same pod, a name that `/etc/hosts` or Compose's `extra_hosts` points at loopback, and a host reached over host networking. To keep it working, list the host.
* **The pin has one edge case.** An internal host is pinned to the first address its name resolved to, with no fallback to the other address family, so a dual-stack CRL host whose first address does not answer is unreachable.

Internal hosts are still fetched. A revocation address on any other private, link-local or reserved address is dialled, as in 1.1.0, and when its host is not named in `pki.revocationInternalHosts`, 1.1.1 logs a warning once per host under `STS-PKI-0326`, naming the setting. **1.2.0 refuses such a host unless it is listed.** Before upgrading to 1.2.0, name your internal CRL and OCSP hosts, and the domain controller `pki.revocationLdapDirectory` points at, in `pki.revocationInternalHosts`: comma separated, an exact host name or a leading dot for a domain of at least two labels, such as `crl.corp.example,.pki.corp.example.internal`. A one-label domain such as `.internal` is refused (`STS-PKI-0327`). Search the log for `STS-PKI-0326` to find the hosts to list. A listed host is still refused when it is or resolves to a cloud metadata address, and its connection is still pinned to the address checked. `security.outboundAllowedHosts` is unchanged.

#### A CA's name constraint with a malformed base refuses the certificate path ([#2829](https://github.com/rcbj/iya-sts/pull/2829))

A certificate path is now refused when a CA in it carries a name constraint whose own base is malformed: a dNSName with a wildcard or two leading periods (`*.example.com`, `..example.com`), an rfc822Name that is not a mailbox, host or domain, a URI constraint that is not a host or domain, or an iPAddress whose mask is not contiguous. RFC 5280 section 4.2.1.10 gives no meaning to such a constraint, so no name below it can be judged inside or outside it. Until now an excluded subtree with a malformed base excluded nothing, so a leaf under it passed whatever its names. The refusal is `malformed` (`STS-PKI-0196`) and names the base. It applies wherever a path is validated: TLS client certificates, signer and partner certificates, and every other path check.

A dNSName base with one leading period (`DNS:.corp.example`) is read as OpenSSL reads it: every name below `corp.example`, not `corp.example` itself. 1.1.0 matched no name against such a base, so answers change in both directions. A CA that excludes `.corp.example` now refuses `a.corp.example` and every other name below `corp.example` (`STS-PKI-0194`), which 1.1.0 let through, so a certificate that passed on 1.1.0 can now be refused. A CA that permits `.corp.example` now admits `a.corp.example`, which 1.1.0 refused. Such a base constrains only DNS names, so a certificate under it that names only an e-mail address or a UPN is not affected. An empty e-mail or URI constraint is well formed and means every name of its form: excluded, it refuses a certificate below it that names any address or URI; permitted, it allows them all, as an empty DNS constraint already did.

**Upgrading.** Nothing to run. A CA that carries a malformed constraint is refused from this release on; the refusal says which base, and the CA has to be reissued with a well-formed one.

#### The passkey sign-in no longer tells who holds a passkey ([#2830](https://github.com/rcbj/iya-sts/pull/2830))

In product, typing a name in the sign-in screen's passwordless box used to answer "There is no passkey registered for signing in to this account" for a name with no passkey, and start the passkey ceremony for a name with one. So anybody could find out which accounts sign in with a passkey (ASVS 5.0.0 6.3.8).

Every name now gets an assertion ceremony. A passkey holder's lists their passkeys. Anybody else's lists credential ids derived from the name, the same each time, that no authenticator holds (WebAuthn Level 3 section 14.6.2). Whatever comes back for those is refused in the words a holder's failed passkey gets: "That passkey did not sign you in. Try again, or sign in with your password." The audit log records `STS-AUTHN-0206`. Nothing is enrolled at the sign-in screen in product, as before. Some answers still differ: a holder who is disabled, must give a second factor, or would be refused on risk or by the issuance policy is told so, and with `aggregateDevices` off a holder of two passkeys is shown a choice between them.

The passwordless step no longer offers an authenticator-app code, a recovery code or an emailed factor in the passkey's place. It refuses a one-time or recovery code posted against it (`STS-AUTHN-0638`), and refuses a wallet presentation in the passkey's words (`STS-AUTHN-0640`). Each of those is a second factor; offered after a passkey that stood in for the password, it signed the person in on the code alone while the session claimed a password and two factors. A person who signs in with a password is offered them as before. Development mode is unchanged: the passwordless box still registers a passkey on first use there. No setting is added and no upgrade step is needed.

#### SCIM never replicates administrators or role groups ([#2831](https://github.com/rcbj/iya-sts/pull/2831))

**Before upgrading:**

1. **If your identity provider offboards administrators over SCIM, decide how they will be offboarded.** After the upgrade, `/scim/v2` answers `403` (`STS-SCIM-0091`) to each of these:
   - a `PATCH` of `active: false` on an administrator's User;
   - a `PUT` or `DELETE` of an administrator's User;
   - any change to a role group, including removing a departed administrator from `admin-write`.

   A departed administrator then keeps console access until removed on the console. Either remove departing administrators on **Admin roles** (`/admin/rbac`) from now on, or allow these inbound writes again. To allow them from the first start, set **`SCIM_PROTECT_ADMINISTRATORS=false`** in the environment of every 1.1.1 node before starting it, or put `scim: { protectAdministrators: false }` in the appconfig file the node reads. 1.1.0 has no such setting, so this cannot be changed in 1.1.0 itself. Turning it off per realm is possible only once the node runs 1.1.1, which leaves a window in which the refusals apply.
2. **The outbound exclusion has no switch.** Administrators that an earlier release pushed are deprovisioned at each service provider on the first sync, and under `deprovision: delete` their accounts there are deleted. To avoid deletion, switch the client's `deprovision` to `deactivate` on 1.1.0 before upgrading.

**The outbound SCIM client no longer pushes an administrator, whatever its scope says.** It never sends a person who holds a console role in the realm (Admin Read, Admin Write or Security Administrator) or who is its bootstrap administrator. It never sends a group that confers one of this service's own roles: the console's three groups, the groups of `roles.remotePepGroup`, `roles.xacmlUserGroup` and `roles.authzenPepGroup`, and the SSF and report roles' groups. A pushed group leaves its administrators out. Each such decision is logged (`STS-SCIMC-0037`).

In 1.1.0, a client with `groupMode: all` pushed a realm's administrators and its `admin-write` group, and a target realm made them its own console administrators.

A role group is never deleted at a service provider: the client removes the members it linked itself and forgets the group. When the client cannot read who is an administrator, it sends nothing and retries (`STS-SCIMC-0038`).

**`/scim/v2` refuses every write of an administrator, from every caller.** It answers `403` (`STS-SCIM-0091`), in a Bulk request too, to each of these:
- a create, `PUT`, `PATCH` or `DELETE` of one of those groups;
- a `POST` or rename naming one of those groups;
- a change or delete of an administrator's User.

Reads are unchanged.

**New setting:** `scim.protectAdministrators` (`SCIM_PROTECT_ADMINISTRATORS`) is per realm, changeable at runtime, and on by default. It governs the `/scim/v2` refusals only; off allows those writes again. The outbound client keeps administrators out whatever it says.

**After upgrading:** reconcile each SCIM client. The upgrade does not remove administrators that 1.1.0 created at a provider, other than those this client linked or finds there by `externalId`. Check each provider's administrators by hand. See [SCIM](scim.md#administrators-are-not-written-over-scim).

#### A password check takes as long for an account that does not exist ([#2833](https://github.com/rcbj/iya-sts/pull/2833))

In product mode, a password presented for a name with no stored password, for an account holding a stored value this service cannot read, for a disabled account, or for a service account at a door its policy closes was refused at once, while a wrong password for a real person took one password-hash computation, so the response time said which accounts exist (#2136). Those refusals now verify the presented password against a hash nobody holds, made once per process at the password policy's current parameters, and discard the result, so every refusal costs the same. What is refused, and the error code recorded for it, are unchanged. This applies at every door that checks a person's password: the sign-in screen, the password grant, an LDAP bind, a WS-Trust UsernameToken, SCIM, SSF and EST HTTP Basic. No setting changes, and no upgrade step is needed.

Two consequences. In product, each refusal of an unknown or disabled account now costs one scrypt computation on the event loop, so password spraying with invented names costs the service CPU as a real account's wrong password always did. An account whose stored hash was made at older password-policy parameters can still be told apart by timing until its next sign-in upgrades the hash.

#### An LDAP message has a maximum size, smaller before a bind ([#2836](https://github.com/rcbj/iya-sts/pull/2836))

The directory now reads each message's BER header on 389 and 636 before the LDAP library buffers any of it (#2220). It closes a connection whose next message declares more than `ldap.maxMessageBytesBeforeBind` (128 KiB) before a bind, or more than `ldap.maxMessageBytes` (5 MiB) after one. It does the same for a message that uses BER's indefinite length, which LDAP does not allow. None of the message is read, and the refusal is logged as `STS-LDAP-0227` at most once a minute. Until now an unauthenticated client could make the directory hold an arbitrarily large message.

Search results are not counted. A bind or a root DSE search never comes near the first limit. After a bind, only a single add or modify over 5 MiB is refused, such as a group replaced whole with about 80,000 members or a very large photo; raise `ldap.maxMessageBytes` if you send those.

**In development mode**, where 1.1.x lets a connection write without binding, an unbound add or modify over 128 KiB is now refused and the connection reset. Bind first, or raise `ldap.maxMessageBytesBeforeBind`. Both settings can be changed at runtime. No upgrade step is needed.

#### An XML signature vouches only for the element that is read ([#2837](https://github.com/rcbj/iya-sts/pull/2837))

Where this service accepts a signed SAML assertion, it now reads the subject, audience and conditions from the same element whose signature it verified. Before, a document could carry a genuinely signed assertion beside or inside an unsigned one, and the unsigned one could be read. This affected:

- federation's relying party (SAML 2.0, SAML 1.1 and WS-Federation responses from a partner)
- GNAP's SAML subject assertions
- a SAML assertion presented to WS-Trust
- the RFC 7522 grant
- AuthnRequest and SP metadata signatures

A document whose signed element is not the one this service reads is now refused as unsigned (`STS-KEYS-0008`). Correctly signed responses, assertions and requests are accepted as before. There is no new setting and no upgrade step. Upgrading is recommended for every deployment that federates with partners or accepts SAML assertions.

#### The remote PEP acts only on a nudge its PDP signed ([#2838](https://github.com/rcbj/iya-sts/pull/2838))

A remote XACML PEP used to pull its policy whenever anybody who could reach its HTTPS listener posted to `POST /notify`. With `full`, which a console Sync sends, it made the service send every document again. Now the service signs each nudge with the realm's signing key: a short-lived JWS in a new `jws` member of the body, addressed to the PEP's registered name. The PEP verifies it against the realm's key set, which it fetches from its own PDP at `PEP_PDP_URL` + `/oauth2/jwks`. Any other nudge is answered 401 `invalid_nudge` and nothing is pulled (`STS-XPEP-0144` to `0147`, logged once per reason). A realm that cannot sign sends no nudge (`STS-XACML-0353`). There are no new settings.

**Upgrading: redeploy the PEPs too.** Upgrading only the service closes nothing. The fault is in the PEP, so each `xacml-pep` container has to run the 1.1.1 image as well. Upgrade the service first, then the PEPs. A PEP also has to reach `PEP_PDP_URL` + `/oauth2/jwks` now. Behind a proxy that passes only `/xacml/pep/*`, every nudge fails and the PEP falls back to polling.

The nudge keeps its plain members, so a 1.1.0 PEP behind a 1.1.1 service works as before. A PEP upgraded before its service refuses that service's unsigned nudges and picks up changes on its next poll (`PEP_POLL_INTERVAL_MS`) until the service is upgraded. A realm that signs only with post-quantum algorithms sends nudges the PEP cannot verify, and its PEPs likewise converge by polling. See *The nudge is signed* in remote-pep.md.

#### A revoked GNAP grant stays revoked on every node ([#2842](https://github.com/rcbj/iya-sts/pull/2842))

On a service of several nodes, a GNAP client continuing its grant at one node while it was revoked at another could have the revocation undone, and keep a working token. A resource owner's decision could also be lost. Now an ended grant stays ended, a token issued while it was being ended is revoked, and the owner's decision stands. **Finish upgrading every node first**: a node of the older version still writes a grant whole.

#### A RISC opt-out stands on every node ([#2847](https://github.com/rcbj/iya-sts/pull/2847))

On a service of several nodes, an account holder who opted out of RISC events on the portal could find the opt-out undone. This happened when an event about the account, such as an administrator disabling it, was recorded at another node at about the same moment. The account was then sent events it had opted out of. Now the holder's opt-out stands against another node's event about the account.

**Finish upgrading every node first.** While some nodes run the older version, an opt move made at one of them is still decided by when it was written, as before. **After upgrading a service of several nodes**, check the accounts whose holders opted out: compare the audit log's `portal.risc.*` moves with each account's opt state under **Signals → RISC accounts** (`GET /admin-api/risc/accounts`), and ask a holder whose opt-out is missing to opt out again.

Images now carry a tag for each release line: `:1.1` (on `ghcr.io/rcbj/iya-sts`, `docker.io/iyasec/iya-sts` and the `-xacml-pep` images) names the newest published 1.1 release, so pulling `:1.1` gets 1.1's fixes without moving to 1.2. `latest` is not moved by 1.1.1 while it names a 1.2.0 image.

#### Clearing the RISC register no longer removes an opt-out another node recorded ([#2861](https://github.com/rcbj/iya-sts/pull/2861))

On several nodes over one store, clearing the RISC account register at one node, or the register's cap evicting a row, deleted the register's row in the store whatever another node had just written there. An account holder's opt-out recorded at the other node a moment earlier was lost with it, and the account was sent the events it had opted out of.

A dropped row is now kept as a marker that the nodes' rows are merged into, so an opt-out recorded at another node stays with the account. Markers count against `risc.maxAccountsTracked`, and an opted-in marker is removed a day later by the `risc.opt-out-effective` job.

#### An AuthZEN access request is decided once, on every node ([#2870](https://github.com/rcbj/iya-sts/pull/2870))

On several nodes over one store, an access request approved at one node and denied at another was answered OK at both, and whichever node's write reached the store last decided it. A revocation could also be undone by a callback's write-back of an older copy.

Now each approval, denial or cancellation takes the request's one decision claim on the cluster first, and a second is refused (`STS-AUTHZEN-0089`). A claim store that cannot be asked decides nothing (`STS-AUTHZEN-0161`). Two nodes' copies of a request are merged, in any order to the same result, and an approval counts only while its request is approved. A person deleted from the directory at one node revokes an approval decided for them at another.

#### A federation partner's rotated or deleted Shared Signals stream stays so on every node ([#2880](https://github.com/rcbj/iya-sts/pull/2880))

On several nodes over one store, a federation partner's Shared Signals stream state was written whole by every stream act, push and poll. A node that had not yet heard of a push secret replaced, or of a stream deleted, at another node could write its older copy back. The old push secret was then accepted again, and a deleted stream's events acted on.

Each write now changes only the fields it set, and two nodes' copies are merged field by field, the later change standing. A forgotten relationship leaves a marker for a day, which a late write cannot bring back. During a rolling upgrade, a node still on an older build reads that marker as a relationship with no stream, and a change it makes may not stand until every node runs this build.

#### A token pasted on the console to revoke or restore is never kept ([#2872](https://github.com/rcbj/iya-sts/pull/2872))

Revoking or restoring a token on `/admin/tokens`, `/admin-api/tokens` or
`/admin-api/logout` took a pasted value this service could not read a `jti`
out of as the `jti` itself: an opaque access token, another realm's
encrypted token or a malformed JWT. The value was then kept in full in the
persisted set of revoked tokens, written to the log, and repeated in the
answer.

Such a value is now refused (`STS-ADMIN-1133`), and the action neither
stores, logs nor repeats it. (In development mode, debug-level request
logging still records request bodies, this one included.) An opaque access token this realm issued is revoked by
the `jti` it carries. A bare `jti` is accepted when this realm knows it;
for one it has forgotten, paste the token itself.

#### A disabled account stays refused when the directory cannot be read ([#2875](https://github.com/rcbj/iya-sts/pull/2875))

When the directory could not be read, the check of whether an account is
disabled answered "not disabled", so a disabled account could sign in, be
issued tokens, bind over LDAP or be issued a Kerberos ticket for as long as
the read failed. It now answers "disabled": every door refuses the person and
logs `STS-AUTHN-0642` (or `STS-KRB-0272` at the KDC). While the directory
cannot be read, everybody it is asked about is refused until it answers. A
session already held is not honoured during that time but is not ended, and
signing out still ends it.

#### A federated sign-in keeps only a digest of its nonce ([#2877](https://github.com/rcbj/iya-sts/pull/2877))

While a federated OpenID Connect or DiscourseConnect sign-in was in flight,
this service kept the nonce it sent to the partner in the clear in the
sign-in's stored state. It now keeps only a SHA-256 digest of it, compares
the nonce the partner sends back by digest in constant time, and no longer
quotes either nonce in a refusal. The PKCE code verifier is still kept, as
RFC 7636 requires it to be sent to the token endpoint. Sign-ins already in
flight when the service is upgraded are still checked.

Images now carry a tag for each release line: `:1.1` (on `ghcr.io/rcbj/iya-sts`, `docker.io/iyasec/iya-sts` and the `-xacml-pep` images) names the newest published 1.1 release, so pulling `:1.1` gets 1.1's fixes without moving to 1.2. `latest` is not moved by 1.1.1 while it names a 1.2.0 image.

#### A merged GNAP grant keeps what its approval was given for ([#2914](https://github.com/rcbj/iya-sts/pull/2914))

On a service with several nodes, when one node's copy of a GNAP grant held the resource owner's approval and another node's older copy had been changed more often, merging the two kept the approval but took the policy's interaction requirement and its narrowed rights from the older copy (#2801). The merged grant now keeps the requirement and narrowing that the approval was given for. A single-node service is not affected. No setting changes, and no upgrade step is needed.

#### A SCIM filter can no longer hold a request in the filter parser ([#2915](https://github.com/rcbj/iya-sts/pull/2915))

A crafted SCIM filter, path or id could make the SCIM library's filter parser backtrack for a long time, holding a request, and the process serving it, with a short text. 1.1.x now refuses such a text with `400 invalidFilter` (`STS-SCIM-0092`) before the library reads it. The bound applies to every text the library parses as a filter:
* `filter`, `attributes` and `excludedAttributes`, on the query string or in a SearchRequest body;
* the resource id in the path;
* a PATCH path, and the values of a PATCH `remove`;
* any of these inside a Bulk request.

Each such text is also limited to 4096 characters (`STS-SCIM-0004`, until now applied to the query string only). Ordinary filters are unaffected. No setting, no upgrade step.

1.1.x does not bound regular expressions that an administrator or a policy author writes: XACML `*-regexp-match` patterns, `spiffe.httpChallengeAllowedDnsPatterns`, `spiffe.dockerSigstoreAllowedIdentities`, and RFC 9396 access-type schema `pattern`s. Write those without nested quantifiers. 1.2.0 refuses the unsafe shapes.

#### The growing wait after a refused password counts every node's refusals ([#2900](https://github.com/rcbj/iya-sts/pull/2900))

The wait after each refused password (ASVS 5.0.0 6.3.1) was counted in a
row each node read, added to and wrote back. On several nodes, refusals
made at the same moment counted about once, so guessing at several nodes at
once kept the wait short. Where the service shares rate-limit windows (on
PostgreSQL), each refusal is now also counted there in one atomic step, and
the wait is the longer of the two counts. While the shared count cannot be
read, each attempt waits the longest wait (STS-HTTP-0038). A node on an
older build neither counts nor reads the shared count, so during a rolling
upgrade this holds once every node runs this build.

When the rate-limit table reached its cap, the oldest entries were dropped
at every node, so many fresh names could evict the entry of a name being
guessed. The cap now drops finished entries first, then those that counted
least.

#### Every token of a revoked OAuth grant reaches the list of revoked tokens ([#2857](https://github.com/rcbj/iya-sts/pull/2857))

When an OAuth grant is revoked while another node mints a token under it,
the grant's own cell refuses that token at once, but other cells and the
status list only refuse it once it is listed as revoked. The job
`oauth2.grant-management-ended` listed such tokens once per grant, thirty
seconds after the revocation by the clock of the node that revoked it. A
node whose clock ran ahead had the grant swept before the token arrived,
and a token whose record arrived after the sweep was never listed, so other
cells accepted it until it expired.

The job now lists, at every run, each token recorded under a revoked grant
that is not listed yet, whatever any node's clock says, and a token recorded
under a grant the node already knows was revoked is listed at once. A token
that is past its expiry but still inside `oauth2.clockSkewS`, which a
verifier still accepts, is listed too. Another
cell refuses such a token within a minute of its record arriving. Tokens
missed before the upgrade are listed at the first run once every node in a
cell runs this release.

#### A token of a revoked OAuth grant can no longer be restored ([#2856](https://github.com/rcbj/iya-sts/pull/2856))

The console's NON-SPEC restore of a revoked token (`/admin/tokens` and
`/admin/logout`, and `POST /admin-api/tokens/restore` and
`POST /admin-api/logout/restore-token`) now refuses a token that was issued
under an OAuth grant that has been revoked. Such a token stays refused
while the grant's revocation is kept, so the restore used to report success
and change nothing in the grant's own cell, while it took the token off the
list of revoked tokens that every other cell and the status list read. The
refusal is recorded as STS-ADMIN-1132. It holds in every cell: a token
revoked because its grant was revoked says so on its revocation, which every
cell reads, so a restore served by a cell that does not hold the grant is
refused too. A restore of a whole set (`restore-set`) that holds such a
token is refused and restores nothing. A token of a grant that is still
live is restored as before.

### Fixes

#### Federated sign-ins no longer pile up cookies in the browser ([#2832](https://github.com/rcbj/iya-sts/pull/2832))

In product mode, each federated sign-in sets a cookie that binds it to the browser that started it. These cookies were never removed. A page that sent a browser to start many sign-ins could therefore grow its cookies until every request to the service was refused (HTTP 431) for up to ten minutes. Now the answer that ends a sign-in clears its cookie, whether the person is signed in or the answer is refused. A browser also holds at most eight of these cookies: a ninth sign-in, started before the others finish, clears the oldest, and that oldest sign-in's answer is then refused as coming from another browser (`STS-FED-0237`). No setting changes and no upgrade step is needed.

#### A person's answer to a CIBA or device sign-in request is not lost ([#2843](https://github.com/rcbj/iya-sts/pull/2843))

On a service of several nodes, a client polling at one node could undo the approval or denial the person had just given at another, and be told to keep waiting until the request expired. Now the person's answer stands. **Finish upgrading every node first.**

#### A named authorization server keeps every change made to it on several nodes ([#2846](https://github.com/rcbj/iya-sts/pull/2846))

Two administrators changing one named authorization server at the same moment could both be told it was changed while only one change was kept, a `fapi` security profile among them, and a change made while another node deleted the server could bring it back. Now both changes are kept, and a change that cannot be made in turn is refused with `409` or `503`. A deleted server stays deleted while clients still ask for it and for a day after the deletion: a client still asking for it does not bring it back on the **Authorization servers** page, and its URLs answer as before. A day after the last request for the name, a client's next request can create it again, with the defaults. **Finish upgrading every node before changing or deleting a named authorization server.** After upgrading, check that each still has the members you set, `fapi` first (`GET /admin-api/authorization-servers`).

#### A remembered browser is recognised again ([#2913](https://github.com/rcbj/iya-sts/pull/2913))

In product mode, a browser a person had chosen to remember was not recognised at their next sign-in. The service wrote the browser cookie with its `__Host-` prefix already in place, while the cookie layer took the prefix off incoming cookies before they were read. So "Remember this browser" never took effect, and a copied browser cookie was never detected (#2407). The cookie is now named the same way as every other cookie of this service. Browsers that already hold a remembered-browser cookie are recognised with nothing to do. No setting changes, and no upgrade step is needed.

### Dependencies

#### protobufjs 7.6.6 ([#2823](https://github.com/rcbj/iya-sts/pull/2823))

protobufjs is updated from 7.6.5 to 7.6.6, which fixes two moderate advisories: GHSA-vr58-973w-rrxh (unbounded recursion in `Any.fromObject`) and GHSA-85hq-9rm8-3w8q (malformed protobuf input decoded across field and message boundaries). It decodes the gRPC messages of the SPIFFE Workload API, SPIRE Server API and Broker API. Only the lockfile changes; nothing to configure.

#### node-forge 1.4.4 ([#2835](https://github.com/rcbj/iya-sts/pull/2835))

node-forge is updated from 1.4.2 to 1.4.4, which fixes GHSA-w4xr-hqv8-ch44 (moderate): a TLS client built on node-forge could crash on a ServerHello naming a compression method it does not support. Nothing to configure.

## 1.1.0

1.1.0 upgrades a deployment that is already running 1.0.0. Keep the
database volume. The 1.0.0 service can keep answering while the database
is upgraded. Start the 1.1.0 image after the upgrade script exits 0.

A store that is only in memory has nothing to upgrade. A database whose
schema version is below 31 is a pre-release build, and the script refuses
it. Those builds are covered under
[Not backwards compatible with earlier builds](#not-backwards-compatible-with-earlier-builds).

### PostgreSQL

Release 1.0.0's database is schema version 31. 1.1.0 adds two indexes on
`sts_sessions` and records schema version 32 beside it:

* `sts_sessions_started`, so the console's session pages can list sessions
  newest first without sorting the whole table.
* `sts_sessions_subject_band`, used by the per-subject session sweep.

The script also stores `xacml.pepAuthentication` = `either` in every realm
that has a registered remote PEP and no value of its own, so PEPs that
authenticate by client certificate keep working on 1.1.0's new default,
`token` ([The remote PEP authenticates with its key](#the-remote-pep-authenticates-with-its-key-the-client-certificate-is-retired)).
It prints what it stored. That step needs the directory and the settings
in the same database; in a cell or tier database that lacks either, it
writes nothing and says so.

Run the script as the table owner, from a checkout of 1.1.0. On the
compose stack the owner is `sts`. The application role `sts_app` cannot
create an index.

```bash
docker compose exec -T postgres \
  psql -U sts -d sts -v ON_ERROR_STOP=1 \
  -f - < postgres/upgrade-1.0.0.sql
```

Against a database you reach directly:

```bash
psql -v ON_ERROR_STOP=1 -f postgres/upgrade-1.0.0.sql \
     "postgres://owner@host:5432/sts"
```

Do not pass `--single-transaction`. The indexes are built with
`CREATE INDEX CONCURRENTLY`, which PostgreSQL refuses inside a
transaction. For a large `sts_sessions` table,
`-v sts_maintenance_work_mem=1GB` gives this session more memory for the
build and does not change the server. `-v sts_schema=sts` selects the
schema and is the default.

Then start the 1.1.0 image. If it starts before the script has run, it
still starts and answers every request; the session pages and the
per-person session sweep are slower until the indexes exist:

* As the application role (`sts_app`, the normal case), which cannot
  create an index, it logs `STS-STORE-0172` once, naming the two indexes
  and this script. Run the script; nothing needs restarting afterwards.
* As a role that owns `sts_sessions`, it builds the missing indexes
  itself, in the background, with `CREATE INDEX CONCURRENTLY`, without
  holding up writes or its own start. A build that fails logs
  `STS-STORE-0173` and is tried again at the next start.

Replacing the image before the script does not damage the volume.

**Leave the volume in place.** `docker compose down -v` deletes the
directory, the realm registry and the setting overrides, and in product
mode the sealed signing keys and everything minted under them.

**Do not run `postgres/schema.sql` again for this upgrade.** On a 1.0.0
database that script rebuilds `sts_ldap_entries_asked_names`, which
version 31 already has, and sets the application role's password again.
`postgres/upgrade-1.0.0.sql` does neither.

A second run finds the indexes already valid and changes nothing else. If
the script stops because an index of one of those names has the wrong
definition, drop that index and run the script again. An index left
invalid by an interrupted build is dropped and built again by the script.

Returning to the 1.0.0 image ignores both indexes. Leave them.

[PostgreSQL schema](postgres-schema.md) records what version 32 adds.

### MariaDB

MariaDB is the [second engine](persistence.md#a-second-engine-mariadb).
Its upgrade adds `sts_sessions_started`, records schema version 32, and
stores `xacml.pepAuthentication` = `either` in each realm with a registered
remote PEP, as the PostgreSQL script does.
`sts_sessions_subject_band` is PostgreSQL only. The build does not block
writers. Run it as an account that can `ALTER` the table,
in the service's database, and pass `--abort-source-on-error`:

```bash
mariadb --abort-source-on-error -u root -p sts \
  < mariadb/upgrade-1.0.0.sql
```

`sts` is that database's name. Use the name from the connection string
when it differs (`sts_store` in the MariaDB example). The same cautions
apply: leave the database in place, and do not run `mariadb/schema.sql`
again, which sets the application account's password on every run. A
second run inserts nothing. A valid index of the wrong shape is left as
it is; drop it and run the script again, then start the 1.1.0 image.
A 1.1.0 image started first still starts: an account that may not alter
the table logs `STS-STORE-0172`, and one that may builds the index in
place in the background (`STS-STORE-0173` if that fails).

### Behaviour changes: a deleted object leaves nothing behind

1.1.0 makes a delete complete. An application, person or group created
again under a deleted one's identifier, username or DN inherits nothing
from it. Each of these changes what 1.0.0 did:

* **Over LDAP, a group may not list a member that does not exist.** An
  add or modify that names a `member`, `uniqueMember` or `memberUid` with
  no entry behind it is refused with result code 19
  (`constraintViolation`). 1.0.0 accepted it. A script that adds a group's
  members before their entries must create the entries first. A dangling
  member that a 1.0.0 directory already holds is kept, and the console
  still reports it.
* **A delete takes the deleted entry's references with it.** A deleted
  person, group or application is taken out of every group that listed
  it and every role it was a member of. A deleted application no longer
  confers any role, and a deleted person or group is no longer an owner
  of any role, group, application or service account. 1.0.0 left these
  references in place, so whatever was next created under the same name
  or DN got them. Each removal is written to the audit log.
* **Deleting an application deletes the roles it owns.** A role made for
  one application (`<role>@<application>`, its `roleApplication` naming
  that application) is deleted with it, as the console's Delete role
  deletes one, with a `roles.delete` audit row for each. Its members and
  permissions go with it. A role owned by another application, and a
  realm-wide role, are not touched. In 1.0.0 these roles stayed, and an
  application registered again under the same identifier found them
  waiting, members included. If you still need such a role, create it
  again once the new application exists.

None of these changes the stored data or needs a migration step. They
apply to deletes made after the 1.1.0 image starts. References a 1.0.0
service left behind before the upgrade stay until you remove them on the
console or through `/admin-api`.

### Behaviour changes: a service account is for good

1.1.0 holds three rules about [service accounts](service-accounts.md#it-cannot-be-undone)
at every door: the console, `/admin-api` and an LDAP modify. Each changes
what 1.0.0 did:

* **A service account cannot be made an ordinary person again.**
  `POST /admin-api/users/set-service-account` with `serviceAccount: false`
  on a service account is answered 400 (`STS-SVCACCT-0060`), and an LDAP
  modify that deletes or replaces `stsServiceAccount` is refused with
  result code 19 (`STS-SVCACCT-0064`). 1.0.0 cleared the flag, the owners,
  the destination and the rotation state. The console's **Make them an
  ordinary person** button is gone, and its **Make them a service
  account** button now asks you to confirm that it cannot be undone.
  Deleting the entry is still allowed.
* **A service account that has an owner always keeps one**, whatever the
  policy's `requireOwner` says. Removing the last owner, sending
  `owners: []`, or an LDAP modify deleting the last
  `stsServiceAccountOwner` is refused (`STS-SVCACCT-0061`,
  `STS-SVCACCT-0065`). In 1.0.0 this was allowed while `requireOwner` was
  off. An account made with no owner under `requireOwner` off can still
  be edited without naming one.
* **An owner cannot remove themselves.** Taking your own DN off an
  account's owners, or the group that is your only way of owning it, is
  refused (`STS-SVCACCT-0062`, `STS-SVCACCT-0063`; over LDAP, for the bound
  DN, `STS-SVCACCT-0066`, `STS-SVCACCT-0067`). Another administrator may
  remove you.
* **Deleting an account's last owner makes the realm's administrator the
  owner.** When the person or group that is a service account's only owner
  is deleted (SCIM `DELETE`, an LDAP delete), the realm's Admin Write group
  becomes its owner, or the realm's bootstrap administrator if there is no
  such group. An `admin.service-account.owner-added` row by `system` says
  so. In 1.0.0 the account was left with no owner. If the realm has
  neither, it still is, and `STS-SVCACCT-0068` is logged.

Existing service accounts are unchanged, and nothing needs a migration
step. A script that un-made a service account, or emptied its owners,
gets the refusal instead.

### AuthZEN ignores members it does not define

In 1.0.0, an [AuthZEN](authzen.md) request carrying a member that AuthZEN
1.0 does not define was refused with 400. In 1.1.0 it is accepted, and the
member is ignored, as AuthZEN 1.0 section 10.1.1 requires ("receivers MUST
ignore unknown fields"). This covers every request under `/access/v1`:
an evaluation, an evaluations batch, the three searches and an access
request. It applies at the top level and inside `subject`, `action`,
`resource`, `page` and `options`. An Action Search's `action`, which the
search does not define, is ignored too.

Nothing else about a request changes. A defined member is still checked
for type and presence. A property inside `properties` or `context` still
needs a conversion rule. BULK's `items` on an access request is still
refused. A request that worked in 1.0.0 gets the same answer.

`STS-AUTHZEN-0009` is retired. Other APIs still refuse members they do not
declare. The remote PEP's AuthZEN endpoint in the `xacml-pep` container
follows the same rule.

### AuthZEN requires `Content-Type: application/json`

AuthZEN 1.0 section 10.1 says a request MUST carry `Content-Type:
application/json`. In 1.0.0 the evaluation, the evaluations batch and the
three searches read any body as JSON, whatever it was labelled. In 1.1.0
a request labelled anything else, or not labelled at all, is answered
`415 Unsupported Media Type` (`STS-AUTHZEN-0117`) once the caller is
admitted. A `charset` parameter is accepted. A caller that sent JSON as
`text/plain`, or with no `Content-Type`, has to send the header. The
remote PEP's AuthZEN endpoint is unchanged.

### An AuthZEN resource search names the policy's resource ids

In 1.0.0 a [Resource Search](authzen.md#searching) for a resource type
this service has no objects of (anything but `application`, `api` and
`delegation`) answered no results, whatever the policy permitted. In
1.1.0 its candidates are the resource ids the realm's policies compare
`resource-id` with, and each is a result only where the policy permits
it as that type. Section 8.5 asks for every resource of the type the
subject may act on. The three types this service has objects of answer as
before.

### Policies can be exported and imported, whole or one at a time

New in 1.1.0: Directory → Policies has an **Export and import** tab, and
`/admin-api` has `POST /admin-api/policies/transfer/export`, `inspect` and
`import` with `GET /admin-api/policies/transfer` beside them. An export is a
JSON document signed under the realm's new Policy Export Signing CA, with the
signer's whole chain inside it. An import from another realm asks whether to
trust that realm's signer first. An export may carry every policy the realm
stores or only the ones named, each by its kind and name, and every stored
policy has an Export button of its own. An import may write every policy in
the document or only the ones ticked. [Policies](policies.md#export-and-import)
has the details.

### A federated OpenID Provider may leave out its `issuer`

This applies to a federation relationship that finds its OpenID Provider
through an [OpenID Federation](configure-oidfed.md#this-service-as-a-federated-relying-party) Trust Anchor
(`fedTrustAnchor`). In 1.0.0, the sign-in was refused with `STS-FED-0149`
when the provider's resolved `openid_provider` metadata had no `issuer`.
In 1.1.0 an absent `issuer` is read as the provider's Entity Identifier.
OpenID Federation for OpenID Connect 1.1 section 5.1.2 allows no other
value. An `issuer` that is present and names another entity is still
refused. The ID Token's `iss` is still checked against the Entity
Identifier. Nothing this service publishes changes.

### New: export and import a person as LDIF

A person's page under **Directory → Users** has an **Import / export** tab,
the one an application's page has had since 1.0.0. **Export** saves the
person as an LDIF file of one record: the attributes a create takes, and,
only when its box is ticked, their credentials **unencrypted** (the
password as its stored hash, the authenticator app, passkeys, recovery
codes, app passwords and stored certificates). **Import** creates a person
from such a file in the realm the console is in, and never overwrites one
who is already there. Both need Admin Write and a recent sign-in. The API
is `POST /admin-api/users/export-ldif` and `/import-ldif`; see
[Exporting and importing a person as LDIF](admin-console.md#exporting-and-importing-a-person-as-ldif).
Nothing that existed in 1.0.0 changes.

### An ISO mdoc is issued

The issuer offers `IdentityCredentialMdoc` (`mso_mdoc`). It is signed with
COSE ES256 (`-7`) or ESP256 (`-9`) by a document signer that chains to an
ECDSA Issuing Authority CA this realm mints on first use
(`GET /oid4vci/mdoc-iaca`, and `GET /admin-api/mdoc-iaca`). The credential
names `GET /oid4vci/status-lists/mdoc`. A wallet sign-in accepts an mdoc
only when this realm issued it. The Digital Credentials API still does not
carry one, and the Mobile Security Object is not signed with a post-quantum
algorithm.

The verifier's default document type and namespace are now the type this
realm issues (`urn:iya:sts:mdoc:identity`, `urn:iya:sts:mdoc`), not the
mobile driving licence. A deployment that asked for
`org.iso.18013.5.1.mDL` sets `oid4vp.expectedDoctype` and
`oid4vp.mdocNamespace`.

### `bbs-2023` is the W3C cryptosuite

Until 1.1.0 an `ldp_vc` this service issued was labelled `bbs-2023` but
used a private format: no W3C bbs-2023 implementation could verify it, and
the Verifier could verify no other issuer's. It now follows *W3C Data
Integrity BBS Cryptosuites v1.0* (baseline), in issuance, presentation and
verification ([Verifiable credentials](verifiable-credentials.md#bbs-2023)).

* **The base proof** is the specification's: blank nodes relabelled by HMAC,
  the statements named by the configuration's mandatory JSON pointers hashed
  into the BBS header, and the other statements signed as messages
  (`oid4vci.ldpVcMandatoryPointers`, `oid4vci.ldpVcDidMandatoryPointers`;
  default `/issuer,/type,/validFrom,/validUntil`). The proof carries no
  `created`.
* **A presentation is a reveal document**, the credential with only what the
  holder reveals, carrying a derived `DataIntegrityProof`. Presented on its
  own, its presentation header must be the request's nonce; inside a
  `VerifiablePresentation`, the presentation's proof carries the nonce as its
  `challenge` and the client as its `domain` (OpenID4VP 1.0 B.1.3.2.5), and
  the header may be the nonce or empty.
* **The BBS key is published as the specification's Multikey**:
  `publicKeyMultibase` is `z` and base58btc of `0xeb01` and the 96-byte key,
  at `/bbs/keys/{kid}` and in the DID document. It was `u` and the raw bytes.
* **Credentials issued by 1.0.x cannot be presented by default.** Their
  proofs are in the old, non-standard format and cannot be turned into the
  new one, so a realm refuses a presentation in it, naming it as the pre-W3C
  format (`STS-VC-0181`). **Holders need their credential issued again**:
  a refresh or a new issuance from 1.1.0 gives a W3C one. A 1.0.x credential
  expires after `oid4vci.credentialLifetimeS` (thirty days by default)
  anyway.
* **`oid4vc.bbs2023LegacyFormat`** (per realm, default `false`) makes a realm
  use the old format again: it issues its `ldp_vc` credentials in it and
  accepts presentations in it, as well as W3C ones. Turn it on only while a
  wallet that has not moved to W3C bbs-2023 is in use, and off once it has;
  a credential issued under it cannot be presented once it is off. The old
  format is named `iya-bbs-2023-legacy` in the metadata and in the
  credential, never `bbs-2023`, and every use is logged
  (`STS-VC-0182` for a presentation, `STS-VC-0183` for an issuance).

### The remote PEP authenticates with its key; the client certificate is retired

A remote XACML PEP authenticates every call it makes to the service — the
registration, the pulls, the heartbeat, the PIP, the decision records and
the AuthZEN forward — with a DPoP-bound access token from an RFC 7523
assertion it signs with its own key (`PEP_ASSERTION_KEY`). The key is
generated where the PEP runs and certified with `issue-pep-credential`; the
service never holds it ([How the PEP authenticates to the service](remote-pep.md#how-the-pep-authenticates-to-the-service)).

* **`xacml.pepAuthentication` defaults to `token`.** A PEP that presents only
  a client certificate is refused (401, `STS-XACML-0289`). `either` and
  `certificate` stay available for an older PEP image or another
  implementation.
* **The 1.1.0 upgrade script keeps a 1.0.0 deployment's PEPs working.**
  Every PEP 1.0.0 registered authenticated by its client certificate, so
  `postgres/upgrade-1.0.0.sql` and `mariadb/upgrade-1.0.0.sql` store
  `xacml.pepAuthentication` = `either` in every realm with at least one
  registered remote PEP (an entry under its `ou=peps`), only where the realm
  stores no value. When the default realm has a PEP its `either` is
  service-wide, so the script also stores `token` in each other realm with no
  PEP and no value. A realm with no PEP, and a new installation, get
  `token`.
* **Then move each realm to `token`**: give each PEP its key
  (`issue-pep-credential`, then `PEP_ASSERTION_KEY` on the 1.1.0 PEP image),
  and once every PEP in the realm holds its tokens, set
  `xacml.pepAuthentication` to `token` or reset it
  ([Upgrading a deployment whose PEPs use a certificate](remote-pep.md#upgrading-a-deployment-whose-peps-use-a-certificate)).
  Without the script (the LDIF store, or a split cell database), set
  `either` yourself before the PEPs reconnect. If a PEP is refused anyway,
  the 401 says that `either` would accept its certificate, and the service
  logs a warning under `STS-XACML-0289` once per realm.
* **The PEP ignores `PEP_TLS_CERT`** and says so once at start
  (`STS-XPEP-0135`). `PEP_TLS_KEY` is still read as the assertion key while
  `PEP_ASSERTION_KEY` is unset. `GET /`'s `credential.clientCertificate` is
  always `false`.
* **The CRL-only plain listener binds only with `PEP_CRL_HTTP=true`.** It
  served the client certificate's CRLs. A PEP with a CRL directory and no
  switch says once that it is not bound (`STS-XPEP-0136`).
* **An anonymous request to `/xacml/pep/*`** is now a 401 (`STS-XACML-0289`)
  in a realm on the default, where it was the access policy's 403.
* **The seeded client `sts-remote-pep`** no longer declares
  certificate-bound tokens; an entry a pre-release build seeded with the flag
  has it removed at the next start (audited as `application.update`). A token
  request through it with no DPoP proof is `STS-OAUTH-1012`.
* **The test stacks and the AWS suite runner** mint no client certificate
  for the PEP and post no trust anchor for it.

### A remote PEP's directory entry is a service account

The entry a remote XACML PEP's client certificate maps to is now a
[service account](service-accounts.md), owned by the realm's Admin Write
group, or by its bootstrap administrator where that group does not exist
([details](remote-pep.md#the-peps-entry-is-a-service-account)).

* **When it happens.** An entry becomes one when it joins `remote-peps`. The
  seeded `remote-pep-1` and every entry already in the group become one at
  the next start, so an existing deployment needs no step of its own.
* **What changes.** The PEP's connection is unaffected: mutual TLS is not a
  service-account door. A browser sign-in as the entry is now refused
  (STS-SVCACCT-0010) unless the realm's service-account policy allows it.
* **When it waits.** A realm with no Admin Write group and no bootstrap
  administrator leaves the entry as it is and logs STS-SVCACCT-0051: a
  service account is never made without an owner.
* **The console and the API.** The PEP's Overview tab shows it, with the
  owners and a link to the person's Service account tab. Each row of
  `GET /admin-api/xacml/peps` carries `identityAccount`. The change is
  additive.

### The remote PEP binds no plain-HTTP listener by default

The remote XACML PEP container (`iyasec/iya-sts-xacml-pep`) no longer binds
its plain-HTTP decision API on 9090 or its plain-HTTP reverse proxy on 9180
unless you ask for them. Over HTTPS, 9443 and 9543 behave as before.

* **To keep the old behaviour**, add `PEP_HTTP=true` (the API) and
  `PEP_PROXY_HTTP=true` (the proxy) to the container's environment. With
  `docker-compose.yml`, set `XACML_PEP_HTTP=true` and
  `XACML_PEP_PROXY_HTTP=true` on the host.
* **A container that sets `PEP_PORT` or `PEP_PROXY_PORT` without the
  switch** logs `STS-XPEP-0106` once at start, naming the line that brings
  the listener back. A switch set to anything other than `true` or `false`
  leaves the listener off and logs `STS-XPEP-0107`.
* **The image's healthcheck** probes `/healthcheck` over HTTPS on
  `PEP_HTTPS_PORT` when plain HTTP is off. A PEP with no HTTPS pair yet
  reports itself unhealthy until it has one. If something gates on that
  health, turn `PEP_HTTP=true` on.
* **`docker-compose.yml`'s default `PEP_NOTIFY_URL`** is now
  `https://xacml-pep:9443/notify`. The old `http://` default was refused unless
  `xacml.pepNotifyAllowHttp` was on.
* **The client credential's CRL stays reachable.** A credential minted with
  `tests/tools/pep-credential.js --crl-base=http://<pep>:9090/crl` names the
  PEP's plain port, and with plain HTTP off nothing answered there, so the
  service could not fetch the list and refused every pull as
  unauthenticated. With `PEP_HTTP` off the PEP now binds `PEP_PORT` for
  `GET /crl/<name>` and nothing else, whenever it has a CRL directory to
  serve. `PEP_CRL_HTTP=false` turns it off and `PEP_CRL_HTTP=true` binds it
  even with no directory; a value that is neither logs `STS-XPEP-0115`.
  **Since the client certificate was retired (above), only
  `PEP_CRL_HTTP=true` binds it.**
  Anything else asked of that port is a 404 (`STS-XPEP-0114`). The Listener
  tab shows it as *listening, CRLs only*.
* **Admin console**: the remote PEP's Listener tab shows the two listeners as
  *off*, each with its switch. A listener the PEP reports *off* no longer
  holds its port, so a listener defined on the tab may use 9090. A listener
  the PEP has not reported, or reported with no state, reads *not reported*
  (it read *listening* before), and an environment plain-HTTP listener with
  no report reads as its default, *off*.

### The nudge to a remote PEP is HTTPS only, and verifies with no setting

The service sends a remote PEP's "pull now" nudge over HTTPS only, in every
mode, and always verifies the PEP's certificate.

* **Trust with nothing set.** The PEP's HTTPS listener certificate is issued
  by the realm's Remote PEP listeners (`pep-tls`) Issuing CA, and the nudge
  verifies against that chain by default, with the host checked against the
  notify URL's. A certificate from this service's Root but another Issuing
  CA (another realm's PEP, a custom listener) is refused (`STS-XACML-0260`).
  `xacml.pepNotifyCaFile` is still read, as an additional anchor for a PEP
  certified elsewhere. The nudge that 8081 refused with "self-signed
  certificate in certificate chain" (`STS-XACML-0070`) is delivered.
* **`xacml.pepNotifyAllowHttp` and `xacml.pepNotifySkipTlsVerification` are
  retired.** Both are still accepted, so a configuration naming them keeps
  starting, and both are ignored; one that is on logs `STS-XACML-0258` once
  per process. Remove them. `GET /admin-api/xacml/peps`' `notify.transport`
  reports `allowHttp` and `skipTlsVerification` as `false`.
* **A PEP registered with an `http://` notify URL** is shown with that URL
  unusable, *plain http, the nudge is sent over HTTPS only*, and goes on
  converging by polling. Set its notify URL to
  `https://<host>:<PEP_HTTPS_PORT>/notify` (the PEP's Settings tab now
  refuses an `http://` one, `STS-XACML-0239`). `STS-XACML-0259` is recorded
  for a nudge refused that way; `STS-XACML-0073` and `STS-XACML-0074` are
  retired.
* **The PEP** answers `POST /notify` on its HTTPS listener only (a 404 over
  plain HTTP, `STS-XPEP-0112`), and **rejects** an `http://`
  `PEP_NOTIFY_URL`, or an `http://` `notifyUrl` an older service stored
  (`STS-XPEP-0113`, at ERROR, once per value). A rejected URL means the PEP
  advertises no notify URL at all, not the derived one, until it is fixed
  or unset. It is reported with `rejected: true`
  (`peps[].settingsInUse.values.notifyUrl.rejected` on
  `GET /admin-api/xacml/peps`), and the PEP's Settings tab and Notify column
  say it is rejected.
* **Admin console**: the Notify column of the Remote PEPs tab, and the PEP's
  Overview, show *usable*, *unusable* with a one-line reason, or *none*, and
  two words about the last nudge; the full sentences are under *Details*.
* **The PEP derives its notify URL when none is set.** With neither the
  PEP's Settings tab `notifyUrl` nor `PEP_NOTIFY_URL` set, the PEP advertises
  `https://<host>:<PEP_HTTPS_PORT>/notify`. `<host>` is the DNS name in the
  HTTPS listener certificate it serves that equals its hostname, else the
  certificate's first DNS name, else `PEP_NAME` if that is a DNS name, else
  the container's hostname. So a certificate naming the PEP's registered
  name first and `xacml-pep` second, on a container named `xacml-pep`, gives
  `xacml-pep`. A PEP with no HTTPS certificate yet
  advertises none until it has one, and a new certificate derives the URL
  again. The PEP logs the derived URL at INFO, and reports its source as
  `derived` (`GET /admin-api/xacml/peps`'
  `peps[].settingsInUse.values.notifyUrl.source`). The Notify column says
  *derived by the PEP from its HTTPS listener certificate*. The service still
  checks the URL as before: https only, the certificate verified, and the
  host checked against it. **`docker-compose.yml` and the test stack no
  longer set a notify URL**, so they derive it. `XACML_PEP_NOTIFY_URL`
  still sets one, and an empty one now means unset.
* **The PEP reports its hostname, and the realm's default certificate names
  it.** The PEP sends `hostname` (the value the derivation reads) on its
  registration and heartbeat. The service stores it and adds it to the
  default names of the PEP's HTTPS listener certificate, beside the
  registered name and the notify host, for both the environment pair and a
  defined listener's certificate. So on a fresh install the derived notify
  URL uses the hostname with no names added by hand. The PEP's Overview tab
  and `GET /admin-api/xacml/peps` (`peps[].hostname`) show it. The service
  accepts only a DNS name, never an IP address, and refuses anything else
  with 400 (`STS-XACML-0261`). A PEP that reports none keeps today's
  defaults, and an older service ignores the member. A certificate issued
  before this does not name the hostname: issue it again, or let a defined
  listener renew.

### The reverse proxy's fixes from the 8081 demonstration

* **The service's cookies never reach the application.** A browser sends
  cookies by host, not port, so where the service and the proxy share a host
  `__Host-sts_session` and the rest were forwarded upstream. The proxy now
  strips every cookie the service names on the pull
  (`realm.serviceCookiePrefixes`: `sts_*`, `__Host-sts_*`, `__Secure-sts_*`),
  and the managed setting `proxyStripCookies` (`PEP_PROXY_STRIP_COOKIES`) adds
  names, a trailing `*` for a prefix. The application's own cookies are
  untouched. A service older than this sends no list, and the PEP strips the
  same three prefixes.
* **An identity header with no value is not sent.** A person in no group sent
  an empty `X-Iya-Groups`; an empty string or list now sends no header, for
  every identity header.
* **`X-Iya-Amr` is sent.** The identity endpoint answered every proxy
  session's access token with no `amr`; it now reads the token's own `amr`,
  `acr` and `auth_time`.
* **A proxy session a CAEP signal ended clears its cookie** on the redirect
  to sign in, as the documentation said.
* **Between a sign-out and its signal**, a browser whose identity the service
  refused because its session had ended got a 403; it is now sent to sign in
  with the proxy session ended, and anything else gets a 401.
* **The account chooser shows usernames.** The service's ID Token carries no
  `preferred_username`, so an account was labelled by its `urn:uuid` subject;
  the sign-in now asks the service's session endpoint, whose answer also
  carries the person's display name (`name`), shown beside it.
* **A route's identity is edited on the route's own page.** The Reverse
  proxy tab drew a *How route … forwards the identity* form under its table
  for every route; that is now only the identity part of the route page's
  form, which the route id in the table links to.
  `POST /admin-api/xacml/set-pep-route-identity` is unchanged.
* **`/admin-api/xacml/*` PEP acts take `pep` as well as `name`**, the name
  `GET /admin-api/xacml/peps` takes as `?pep=`. `name` still works; both
  naming different PEPs is refused (`STS-XACML-0038`).

[Plain HTTP is off by default](remote-pep.md#plain-http-is-off-by-default)
has the precedence and the reasons.

### New: a remote PEP route's own page, and several accounts in one browser

* Each reverse-proxy route has a console page of its own, where every
  value can be edited and the route renamed
  ([A route's own page](remote-pep.md#a-routes-own-page)).
* A session route can let one browser hold several signed-in accounts and
  switch between them (`multipleAccounts`, off by default; the bound is
  `proxyMaxAccounts`, `PEP_PROXY_MAX_ACCOUNTS`, default 5;
  [Several accounts in one browser](remote-pep.md#several-accounts-in-one-browser)).

### Changed: every reverse-proxy route is authorized by its own policy

* **Every request on every route is decided in XACML by that route's own
  policy, never by the realm's root.** Each route makes one `authorization`
  choice: an existing policy, a simple generated policy (a resource, CRUD
  or read/write, and the roles for each action), or Public, which generates
  a policy too ([Authorizing a route](xacml.md#authorizing-a-route)). The
  route forms draw the choice as one selector, with a search for the policy
  and for each action's roles.
* **An empty methods list is deny-all**, and a route takes any method by
  listing all seven. Every route states its `methods`.
* **Not compatible with the proxy documents of earlier builds**, which the
  proxy feature's unreleased state allows: `public`, `resource` and
  `action` are refused as members, `methods` and `authorization` are
  required, and a remote PEP and the service upgrade together. Save each
  route's choice again (or edit the document) after the upgrade.

### Credentials are signed by a key of their own, whose certificate names the issuer

Until now, a `dc+sd-jwt` or `jwt_vc_json` credential and its Token Status
List Token were signed with the realm's general JOSE key. That key also
signs ID Tokens, access tokens, metadata and Security Event Tokens, and its
certificate named no issuer. A wallet following HAIP 1.0 section 6.1.1 had
nothing in `x5c` to compare the credential's `iss` with
([Verifiable credentials](verifiable-credentials.md#the-credential-signing-certificate)).

* **Each realm signs its credentials and their status lists with a
  dedicated key** for each algorithm family (RSA, each curve, each
  post-quantum algorithm). That key signs nothing else. It is made the first
  time a credential needs it, is published in `/oauth2/jwks` and in the DID
  document, and is accepted by this realm's Verifier. It is not accepted
  for any of the realm's other tokens.
* **Its certificate binds the issuer.** The subjectAltName holds one
  `uniformResourceIdentifier` for every issuer identifier the realm answers
  to, plus the `did:web` of each. With `global.publicBaseUrl` (or the
  credential application's listener) pinned, that is exactly one issuer.
  Otherwise it is each `tls.hostnames` and `tls.ips` name on the main port.
  The extended key usage is `id-kp-documentSigning` (RFC 9336). There is no
  DNS name and no TLS usage, so no TLS stack takes the certificate for a
  server certificate. keyUsage is `digitalSignature` alone. A post-quantum
  key, ML-DSA included, has a certificate over itself, never over a
  partner's key.
* **It is re-issued when the issuer identifiers change** (a new
  `global.publicBaseUrl`, a listener, a host name), at the next credential.
  The certificate it replaces is not revoked, so credentials issued under it
  keep verifying.
* **Revoking the live certificate takes effect at once.**
  * After `superseded`, `affiliationChanged` or `cessationOfOperation`, the
    same key gets a new certificate.
  * After any other reason, including `keyCompromise` and
    `certificateHold`, the next credential is signed by a new key. The old
    key is no longer published or accepted while the revocation stands
    (`STS-PKI-0287`).
* **A credential whose `iss` the certificate does not name** is still
  issued with its `x5c`. That happens when a request reaches the service by
  a name nobody configured. The service logs a warning once per realm and
  address (`STS-PKI-0283`), and a strict wallet refuses the credential. Pin
  `global.publicBaseUrl`, or add the name to `tls.hostnames`.
* **`keys.credentialSigner`** (`STS_KEYS_CREDENTIAL_SIGNER`): `dedicated`, the
  default, or `realm-key`, which keeps 1.0.0's behaviour for a deployment
  whose verifiers pinned the realm's general key. Credentials already issued
  verify either way. `ldp_vc` and `mso_mdoc` are not affected, and neither
  is the trusted list, which its scheme operator signs.

### WS-Trust uses XML Encryption selected by an XPath expression map; `?encrypt=1` is retired

`POST /sts?encrypt=1` encrypted the issued SAML 2.0 assertion to the
requester's certificate. That query parameter was this service's own test
control. It was never part of WS-Trust, and it is retired. A request that
still carries `encrypt=1` is handled as if the parameter were absent:
nothing is encrypted because of it, and the parameter alone is not a fault.

XML Encryption of a WS-Trust message is now chosen per application, once
for the request and once for the response. Each direction is a checkbox
and an XPath expression map: a list of expressions, one per value, naming
what must be element-encrypted. An expression may select a SOAP header,
the SOAP body, or any other element, so a SAML assertion, a JWT, a
username token and any other token are covered by the same map. Each
selected element is replaced by `xenc:EncryptedData` with `Type`
`http://www.w3.org/2001/04/xmlenc#Element`, and the key sits inside that
element. The response is not wrapped in `saml:EncryptedAssertion`.

This does not use the SAML assertion settings.
`saml2.encryptAssertion`, `saml2.encryptionAlgorithm`,
`saml2.keyTransportAlgorithm` and `samlEncryptionCertificate` are
unchanged and apply to SAML only. WS-Trust has its own settings and its
own attributes.

* **Each direction has a checkbox and its XPath map.** Both checkboxes
  default to off, and an application may override either.
  * `wstrust.encryptRequest` (`wstrustEncryptRequest`) requires every
    expression in `wstrustEncryptRequestElements` to arrive as XML
    Encryption. The service verifies a WS-Security signature on the
    message as it arrived, then decrypts those elements with the realm's
    XML private keys.
  * `wstrust.encryptResponse` (`wstrustEncryptResponse`) replaces every
    match of `wstrustEncryptResponseElements` in the response.
  * A switch that is on with an empty map is a fault. An expression that
    matches nothing is a fault. Either one stops processing at once and
    returns that fault: nothing is issued, and the clear response is not
    sent.
* **An expression is a stated subset of XPath.** It may use `/` and `//`,
  `*`, an element name, `prefix:local`, a union with `|`, and the
  predicates `local-name()`, `namespace-uri()` and `@attr`, joined by
  `and`. Any other expression is `wst:RequestFailed`
  (`STS-WSTRUST-0079`). Write `local-name()` and `namespace-uri()` when
  one expression should match SOAP 1.1 and SOAP 1.2. A prefix is resolved
  from the namespaces declared on the element, and from SOAP 1.1, SOAP
  1.2, WS-Addressing, WS-Security, WS-Security Utility, WS-Trust, SAML,
  XML Signature and XML Encryption.
* **The algorithms are WS-Trust settings, overridable per application.**
  `wstrust.encryptionAlgorithm` (`wstrustEncryptionAlgorithm`) defaults to
  `aes256-gcm`. `aes128-gcm` is also available, and `aes256-cbc` and
  `aes128-cbc` only where broken algorithms are allowed.
  `wstrust.keyTransportAlgorithm` (`wstrustKeyTransportAlgorithm`)
  defaults to `rsa-oaep-mgf1p`. `rsa-oaep` is also available, and
  `rsa-1_5` only where broken algorithms are allowed. Where legacy hashes
  are not allowed, `rsa-oaep-mgf1p` is used as `rsa-oaep`. An
  elliptic-curve recipient uses ECDH-ES whatever the key transport says.
* **The response is encrypted to one recipient, and a configured step
  that cannot be used does not fall through to the next.**
  1. `wstrustEncryptionCertificate` on the application, when it is set:
     base64 DER or PEM. A value that cannot be used is a fault.
  2. Otherwise `wstrustResponseRecipientXPath`: the first
     `ds:X509Certificate` or `#X509v3` `BinarySecurityToken` that
     expression selects in the request. An expression that is set and
     matches nothing, or that selects an element that is not one of
     those two, is `wst:InvalidRequest` (`STS-WSTRUST-0076`). A
     certificate element whose text is not a certificate is
     `wst:RequestFailed` (`STS-WSTRUST-0077`). The next source is not
     tried.
  3. Otherwise the first signer certificate element the request's
     WS-Security signature names, in document order. That is the
     `#X509v3` `BinarySecurityToken` the signature's reference points
     at, or a `ds:X509Certificate` in that signature's `KeyInfo`.
  A thumbprint, Subject Key Identifier or issuer-serial that does not
  carry the certificate element is not a recipient. A certificate inside
  an assertion, or inside `OnBehalfOf` or `ActAs`, is not the signer's.
  With response encryption on and no recipient, the fault is
  `wst:InvalidRequest` (`STS-WSTRUST-0076`) in both modes. A cipher
  failure, a response expression that matches nothing, or a certificate
  the encryption-recipient check refuses is `wst:RequestFailed`
  (`STS-WSTRUST-0077`). Under paranoid PKI mode the certificate must
  permit `keyEncipherment` or `keyAgreement`. A message-signing
  certificate permits `digitalSignature` only, so set
  `wstrustEncryptionCertificate` when the signer's certificate cannot be
  an encryption recipient. A certificate with no `keyUsage` may encrypt
  (RFC 5280).
* **A request element the map requires, sent in clear, is refused in both
  modes.** After decryption every request expression must select at least
  one node, and every selected node must be one restored from ciphertext
  or inside one. A clear match, a miss, or a decrypt that fails is
  `wsse:FailedCheck` (`STS-WSTRUST-0075`), WS-Security 1.1's code. Development mode no longer
  answers in clear when encryption was required and could not be done.
* **Arbitrary ciphertext is a setting, off by default.** With
  `wstrust.acceptEncryptedElements` (an application's
  `wstrustAcceptEncryptedElements`) on, an encrypted element anywhere in a
  request is opened: an `EncryptedData` of type Element or Content, a
  WS-Security 1.1 `EncryptedHeader`, its key in its own `KeyInfo` or in an
  `EncryptedKey` in the security header that lists it. Off, ciphertext is
  accepted only where the request map names it, and anything else is
  `STS-WSTRUST-0080`. A ciphertext must open with this realm's keys either
  way. A signature is verified in the order the security header gives, so
  a request signed before it was encrypted verifies, and what opens outside
  the signed Body is `STS-WSTRUST-0046` in product.
* **A map's prefixes are the service's.** `wst`, `wsa`, `saml` and the
  rest mean what [WS-Trust](ws-trust.md#xml-encryption) lists, whatever the
  request declares.
* **An encrypted answer announces itself.** Its `EncryptedKey` and
  `ReferenceList` are in a `wsse:Security` header, so WSS4J and WCF decrypt
  it in their own security processing.
* **A recipient expression selects only what the signature covers.** The
  certificate `wstrustResponseRecipientXPath` selects must be the signer's
  own token or inside a part the accepted signature references, or the
  request is `STS-WSTRUST-0081`.
* **The WSDL describes it** ([the metadata document](ws-trust.md#the-metadata-document)).
  The message signature is an `sp:AsymmetricBinding` under
  `sp:Basic256Sha256` on the eight ports, and under this service's own
  suite, `urn:iya-sts:ws-securitypolicy:algorithm-suite:1`
  `Basic256GcmRsaOaepSha256` (AES-256-GCM, RSA-OAEP over SHA-256,
  RSA-SHA256), on eight more `IyaSuite` ports. A request may
  sign every header and the Body, and may be encrypted where the realm
  accepts it under the port's suite; an answer may be encrypted where the
  service-wide cipher is that suite's. Each choice is optional. An
  `sp:IssuedToken` now carries the nested `wsp:Policy` WS-SecurityPolicy
  requires; without it Apache CXF would not load the WSDL.
* **The encryption certificate as each port's identity is a setting, off by
  default.** With `wstrust.advertiseEndpointIdentity` on, every port
  carries the realm's encryption certificate in a
  `wsa:EndpointReference/wsid:Identity`, where WCF reads it. That element is
  from WS-AddressingIdentity, a Microsoft specification that was never
  standardised, so the WSDL does not carry it by default. Off, a client is
  configured with the certificate from `/saml2/metadata`
  ([The encryption certificate](ws-trust.md#the-encryption-certificate)).
* **An RST may name a cipher only inside the application's policy.**
  Absent `wst:EncryptionAlgorithm` and `wst:EncryptWith`, the
  application's settings are used as they stand. Either element may name
  a cipher only when response encryption is already on and the name is
  the configured algorithm. Anything beyond that is `wst:InvalidRequest`
  (`STS-WSTRUST-0078`). `wst:UseKey` and `wst:ProofEncryption` stay
  unimplemented, because this service issues bearer tokens.
* **`STS-WSTRUST-0012` and `STS-WSTRUST-0013` are retired.** They named
  the query parameter. A fault response is not encrypted.

To encrypt the issued SAML 2.0 assertion, set `wstrustEncryptResponse`
to `true` and add this as one value of
`wstrustEncryptResponseElements`:

```
//*[local-name()='Assertion' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:assertion']
```

Callers that looked for `EncryptedAssertion` find `EncryptedData`.

Nothing already stored has to be migrated, and there is no upgrade-script
step. Both switches default to off, so a deployment that never sent
`?encrypt=1` is unchanged. A caller that did has to set the application
as above. The query parameter no longer encrypts the assertion.

### New: an application's own WS-Trust decryption key pair

An application may now hold a decryption key pair of its own, so a request
for it is encrypted to its certificate rather than to the realm's XML
Encryption certificate (#1668). On the application's **Credentials** tab,
**WS-Trust decryption key pair**, and through three new management API
operations:

* **Issue** one from the realm's certificate authority
  (`POST /admin-api/applications/issue-wstrust-decryption-key`): the
  `key-encipherment` profile, `rsa-3072` or `ec-p256`, subject
  `CN=<application>-encrypt` with the realm's organisation.
* **Upload** a PEM certificate and its unencrypted private key
  (`upload-wstrust-decryption-key`). The key must be the certificate's, RSA
  of 2048 bits or more or EC on P-256, P-384 or P-521; each refusal has its
  code, `STS-ADMIN-0946` to `0950`.
* **Remove** it (`remove-wstrust-decryption-key`).

The private key is sealed where keys persist and is never shown, answered
or logged. The certificate is on the page, with a download, and in
`credentials.wstrustDecryption` of `GET /admin-api/applications?application=`.
The WSDL does not name it: configure the client out of band.

A request is opened with the key its `EncryptedKey` names, so a request
whose `AppliesTo` is inside the ciphertext still opens. Ciphertext opened
with an application's key in another application's request is
`wsse:FailedCheck` (`STS-WSTRUST-0082`), and a request for an application
with its own key encrypted to the realm's key is `STS-WSTRUST-0083`. An
application without one is unchanged. Four new directory attributes carry
it (`wstrustDecryptionCertificate`, `wstrustDecryptionCertificateChain`,
`wstrustDecryptionPrivateKey`, `wstrustDecryptionKeySource`); nothing
existing has to be migrated, and there is no upgrade-script step.

## 1.0.0

1.0.0 is the first release of iya-sts. Every build before it was a
pre-release.

### SAML service provider metadata written through the API is read

Writing an application's `samlSpMetadata` through `POST /admin-api/applications/set`
or `add`, or through the console's field grid, now reads the document the way
creating the application or uploading the document always has: its assertion
consumer services, their bindings and its certificates are registered. Until
1.1.0 those doors stored the text and registered nothing, so a SAML 1.1 relying
party updated that way was answered with the Browser/POST profile at a consumer
its metadata declares for Browser/Artifact.

A document that does not describe the application is now refused with HTTP 400
and nothing is written, as the create and upload doors already refuse it
(`STS-ADMIN-0935`). Writing an empty value still clears it.

### An inbound OpenID Connect ID Token's `iat` is held to the sign-in

A federation relationship that signs people in from an OpenID Connect partner
now refuses an ID Token whose `iat` is before the sign-in started or after now,
each end widened by `oauth2.clockSkewS` (OpenID Connect Core 3.1.3.7, step 10;
`STS-FED-0253`). Nothing is redeemed and UserInfo is not asked after the
refusal. Until 1.1.0 any `iat` was accepted, so an ID Token issued a week
earlier signed a person in. This applies to every relationship, not only the
FAPI profiles. A partner whose clock is behind this service's by more than the
skew is now refused; raise `oauth2.clockSkewS` for it.

### Not backwards compatible with earlier builds

**1.0.0 is not backwards compatible with the pre-release builds that came
before it.** Moving an existing deployment from a pre-release build to 1.0.0
works in many situations, but there are edge cases with no clean upgrade path.
Stored settings, directory entries, persisted data or client configurations
created by an earlier build may need to be recreated rather than carried
forward.

This is deliberate. The earlier builds were pre-release versions, and we are
not attempting to keep 1.0.0 compatible with them.

**If this causes you trouble, open an issue** on the GitHub repository:
[github.com/rcbj/iya-sts/issues](https://github.com/rcbj/iya-sts/issues). Say
which build you are moving from and what did not carry over.

### Backwards compatibility from here on

**Our goal is backwards compatibility going forward.** Releases after 1.0.0
are intended to upgrade cleanly from 1.0.0 and from each other. The steps
from a running 1.0.0 deployment to 1.1.0 are in
[1.1.0](#110) above. Where a later release cannot upgrade cleanly, its
notes on this page will say so and describe the path.

### Version numbers

A build reports its version as `M.N.O.<build>`. `M.N.O` is the release, and
for 1.0.0 the release build is `1.0.0.0`. Other builds of the same code carry
the UTC time they were built as their build number. After 1.0.0, each change
published from `main` is the next patch release (1.0.1, 1.0.2, …), and a new
minor or major release starts when the repository's `VERSION` file is set to
it. **A release that needs an upgrade script is a minor (or major) release,
never a patch**: going from one patch release to the next never asks you to
run anything against your database. That is why the release after 1.0.0 is
1.1.0. The running service shows its version on the admin console and in its
metadata.

**Release candidates.** Before a release is published, its candidate may be:
`iyasec/iya-sts:1.1.0-candidate` and `iyasec/iya-sts-xacml-pep:1.1.0-candidate`
(also on `ghcr.io/rcbj`), each beside its full `1.1.0.<build>` tag. A candidate
is for testing. It reports its version as `1.1.0.<build>` like any other build,
and it is not the release: `:1.1.0` and `:latest` are published only by the
release itself. A newer candidate replaces the `-candidate` tag.
