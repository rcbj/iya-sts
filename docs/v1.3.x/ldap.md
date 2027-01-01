---
title: LDAP
---

# LDAP

iya-sts runs an **embedded LDAP v3 directory**
([RFC 4511](https://www.rfc-editor.org/rfc/rfc4511)) on two raw sockets: TCP
389 in the clear and TCP 636 over TLS (LDAPS). It is not a side feature. The
directory is the store for people, groups, applications, federation partners,
roles, policies, password policies and the SPIFFE registry, so what any other
protocol here reads about somebody is what an `ldapsearch` shows. Every
[trust realm](trust-realms.md) has a directory tree of its own, behind the same
two sockets.

## Features

### Operations

The directory implements simple bind, unbind, add, delete, modify, modifyDN,
compare and search. Search takes
[RFC 4515](https://www.rfc-editor.org/rfc/rfc4515) filters and all three scopes,
and there is a root DSE. Result codes 0, 2, 4, 11, 16, 32, 49, 66 and 68 can all
be produced, along with the product-mode refusals below.

A modify is **atomic**. The changes are applied to a copy, and the copy replaces
the stored entry only once every change has been accepted — applying them in
place and rolling back on failure is the same thing written so that a bug leaves
half a change behind. `deleteOldRdn` on a
modifyDN is honoured, as RFC 4511 section 4.9 requires.

There is no StartTLS and no extended operation, and the one SASL mechanism is
EXTERNAL, over LDAPS (see *Binding with a client certificate*, below). The
directory is built on the [`rcbj/node-ldapjs`](https://github.com/rcbj/node-ldapjs)
fork, and ldapjs implements none of the rest. LDAPS on 636 is the encrypted way
in.

### Two sockets, one directory

Port 636 is the **same directory over TLS**: the same handlers, the same store
and the same rules. It presents the certificate the main HTTPS port presents, so
one truststore covers both. `GET /tls/server-certificate` returns that
certificate followed by its chain and this service's Root:

```bash
curl -k -s https://localhost:8081/tls/server-certificate > /tmp/sts.pem
LDAPTLS_CACERT=/tmp/sts.pem ldapsearch -H ldaps://localhost:636 -x \
  -D "cn=admin,dc=example,dc=com" -w 'password!' \
  -b "dc=example,dc=com" "(objectClass=*)"
```

The certificate is issued under this service's Root, unless
`tls.certificateFile` supplies one. Its key is kept across restarts only where
minted state persists ([TLS](tls.md)), so fetch the Root again after a restart
in development rather than switching verification off —
`LDAPTLS_REQCERT=never` is the habit that endpoint exists to avoid, and here
it would also hide the one thing on this listener worth checking. The
certificate is re-keyed on 636 whenever the listener certificate is
re-issued, for example after a new Root is built on `/admin/pki`.

**No client certificate is asked for on 636, by default.** This listener
proves the *server* to the client and nothing more. Two settings in the
**Listener: LDAPS** group on `/admin/listeners` change what it asks for:
`ldap.ldapsDisableOptionalClientCertificate` (on by default) off asks every
connection for a certificate and requires none (optional), and
`ldap.ldapsRequireClientCertificate` (off by default) on refuses at the
handshake a connection without one that chains to the client truststore
(required). `/admin/ldap/service` says which of the three is in force, and
whether a certificate bind is available.

### Binding with a client certificate

A connection that presented a client certificate may bind with **SASL
EXTERNAL** (RFC 4513 section 5.2.1.2): the bind carries no password, and the
connection is bound as the person the certificate was issued to. There is no
setting of its own. It is available **exactly when 636 asks for a
certificate** — in the optional or the required mode above — because only then
can a connection carry one. At the defaults 636 asks for nothing, and an
EXTERNAL bind is refused as having no certificate.

Two kinds of certificate bind, both to a **person's entry that already
exists** — none is created:

* one **this service issued to a person**: a TLS client certificate from the
  person's portal (`/portal/signing-key`), or one enrolled over ACME, EST or
  SCEP, naming the person in its `urn:sts:person:` subjectAltName (a service
  account's `urn:sts:sa:`);
* one from an **outside certificate authority** trusted through
  `/admin/tls/trust`, decided as at every other door that reads a
  certificate as a person
  ([What decides a certificate](configure-tls.md#what-decides-a-certificate)):
  * where one of the realm's **certificate sign-in profiles**
    (`certSignIn.profiles`) covers it, by the profile's checks and its
    binding methods, such as `issuer-serial` or `card-uuid`, against the
    person's `stsCertificateBinding` or `stsPivCardUuid`
    ([Smart-card and certificate sign-in](configure-tls.md#smart-card-and-certificate-sign-in));
  * otherwise **stored byte for byte in `userCertificate` on exactly one
    person entry** of the bind's realm, or, for an outside PIV or CAC card
    from a CA in `piv.externalIssuers`, its card UUID in exactly one
    person's `stsPivCardUuid`
    ([Outside PIV and CAC cards](hardware-tokens.md#outside-piv-and-cac-cards)).
    Store the certificate on the person's console page (**Stored
    certificates**), with `POST /admin-api/users/add-certificate`, or with an
    LDAP modify of `userCertificate;binary`; a renewed certificate is stored
    again. [TLS](tls.md#a-certificate-from-an-outside-certificate-authority)
    has the whole rule.

  Its common name and subject are never read, except by a profile's
  low-affinity name method where an administrator opted in.

These are refused, each with its own error code:

| Refused | Result code |
|---|---|
| a mechanism other than EXTERNAL | 7 authMethodNotSupported |
| EXTERNAL on the plain listener (389), or no verified certificate on the connection | 48 inappropriateAuthentication |
| a revoked certificate | 49 invalidCredentials |
| a certificate from an outside certificate authority that names nobody in the realm — stored on no entry, bound to nobody, or outside the profile that covers it (`STS-LDAP-0192`) — or more than one account (`STS-LDAP-0193`) | 49 |
| a certificate issued in another trust realm, or one that is not a TLS client identity | 49 |
| an application's certificate (only a person binds to the directory) | 49 |
| a certificate no longer on its holder's record, a person with no entry, a disabled account | 49 |
| an authorization identity that names anybody else | 50 insufficientAccessRights |

The bind name should be empty. An authorization identity, if one is sent, must
be `dn:` followed by that person's entry or `u:` followed by their user name.
The connection's realm is the realm whose Issuing CA signed the certificate,
unless the bind names one. A certificate from an outside authority names no
realm, so its bind is in the **default realm** unless the authorization
identity is `dn:` followed by the person's entry in another realm.

OpenLDAP's tools send it like this, with the certificate and key the portal
handed out:

```bash
LDAPTLS_CACERT=/tmp/sts.pem LDAPTLS_CERT=alice.crt LDAPTLS_KEY=alice.key \
  ldapwhoami -H ldaps://localhost:636 -Y EXTERNAL
```

`ldapwhoami` itself is an extended operation this directory does not answer,
so it reports an error after the bind has succeeded; `ldapsearch -Y EXTERNAL`
shows the bind by what it may read. The bind behaves the same in both modes:
the handshake has verified the certificate, and nothing is left unchecked in
development.

**TLS does not make a bind checked.** What 636 adds is that the password is not
on the wire in the clear. In development mode it is still not verified — "it is
over TLS" is exactly the sentence people substitute for "it is authenticated".

The two listeners bind separately. "389 is up and 636 is not" is an ordinary
outcome, for example on a host run that is not root. A listener that fails to
bind does not stop the service. The failure is recorded and published on
`GET /admin/ldap/service` — `listening` and `listenError` for 389, and a `tls`
object carrying `ldaps`, `port`, `listening` and `error` for 636 — because that
page is HTTP and answers 200 whichever of them is up; it is the only way to tell
a running listener from one whose port another process (the host's own `slapd`,
say) holds. The console's user page reads the same fields and warns in three
cases rather than two, because telling somebody no client can connect while
LDAPS is answering costs them an afternoon. Both sockets bind `global.host`, and LDAPS
takes its TLS settings from the per-listener `listenerLdaps.*` rows, which inherit
`tls.minVersion` and `tls.ciphers` ([TLS](tls.md)). With `global.proxyProtocol` set to
`v2`, both sockets read a PROXY protocol header first, so the audit log and the
bind rate limit see the client's real address.

### A tree per trust realm, named by DN

Each realm's directory is rooted at the
[RFC 2247](https://www.rfc-editor.org/rfc/rfc2247) mapping of its DNS domain.
The default realm's domain is `global.domain` (`example.com`, so
`dc=example,dc=com`). A realm created without a domain of its own gets
`<id>.<global.domain>`, and a realm's domain is fixed when the realm is created.

```
dc=example,dc=com            the default realm
dc=acme,dc=example,dc=com    realm "acme", created with no domain
dc=iyasec,dc=io              a realm whose domain is iyasec.io
```

LDAP has no path or header to carry a realm in, so **the DN is the realm**. An
operation is answered in the realm whose base contains the DN it names. Where
one realm's domain sits inside another's, the deepest base wins. The root DSE
publishes one `namingContexts` value per realm, and a DN outside every realm's
base is refused. **A modifyDN may not move an entry between realms.** That is
refused with `affectsMultipleDSAs` (71). Each realm's entries are in a separate
store, so a subtree search from one base never returns another realm's entries.

### The containers

Every realm's tree has the same containers under its base. The main ones are
below; [LDAP schema → The tree](ldap-schema.md#the-tree) lists every one,
with the policy, device, OpenID Federation and Kerberos trust containers:

| Container | What it holds |
|---|---|
| `ou=users` | people, and every identity that is the subject of a credential: a TLS client certificate, a DID, a SPIFFE workload |
| `ou=groups` | groups (`groupOfNames` and the other group classes) |
| `ou=applications` | the application registry: OAuth clients, relying parties, SAML service providers, Kerberos services, GNAP clients |
| `ou=federations` | federation relationships with foreign identity services |
| `ou=roles` | role membership |
| `ou=policies` | the XACML policy repository |
| `ou=peps` | remote XACML Policy Enforcement Points |
| `ou=passwordPolicies` | password policy profiles |
| `ou=attributePolicies` | attribute policy profiles: what every person must hold (#396) |
| `ou=attributeDefinitions` | the realm's custom attributes (#396) |
| `ou=spiffe` | SPIFFE registration entries (`ou=entries`) and attested agents (`ou=agents`) |
| `ou=trustAnchors` | the client-certificate truststore, in the default realm only |
| `ou=truststores` | the realm's named truststores and their use-case assignments (#2118) |

`ou=crl` is created when a CRL is first published. The containers are seeded in
both modes. **Nothing caches these registries.** An `ldapmodify` of an
application's `oauthRedirectUri` changes which redirect URI is accepted on the
next request. An `ldapmodify` of an entry under `ou=federations` is a
**security change**, because `fedSigningCertificate` decides whose assertions
this service believes.

### An entry for everybody who authenticates

With `ldap.autocreateUsers` on (the default), an entry appears at
`uid=<name>,ou=users,<base>` the first time somebody authenticates through a
protocol that has no switch of its own. **One person is one entry**, however
they arrive by those protocols. `alice`, `alice@REALM`, her `sub` and a live sign-in name
([People](people.md#sign-in-names)) all name
one entry, and a client certificate whose subject CN is `alice` folds onto
that entry too. A DID or a SPIFFE ID, which names nobody by itself, is filed
under a name made from a digest of it, with the identifier on the entry as
`didSubject` or `spiffeSubject`. An LDAP bind never creates an entry, because
the DN it presents already names one. A federated sign-in does not follow
this setting: the relationship's `fedAutocreateUsers` decides. An entry it
creates under `link-at-first-sign-in` or `jit-namespaced` is
`<relationship>~<subject>`, so a partner's `alice@partner.example` is not
this `alice`. `any-existing` creates under the confirm-lookup name
([Federation](federation.md#provisioning-dynamic-or-pre-provisioned)).

An add under `ou=users` for a username that another entry already answers to is
refused `entryAlreadyExists` (68), whichever door it comes through: an LDAP add,
the console, `/admin-api` or [SCIM](scim.md).

Beside the person's own attributes, the directory records what this service
learned about them. The names are this service's own, not schema:

* `authnMethod`, `mfaAuthenticated` and `mfaLastAuthTime`: how they
  authenticated, where the protocol said so.
* The `x509*` attributes: a verified client certificate or an issued X509-SVID.
* `oauthConsent`: the scopes they consented to.
* `federationAttribute`: which attributes came from a federation partner.
* `pwdAccountLockedTime`: the account is **disabled**. Every door refuses the
  person, and everything they hold is ended. See
  [signing out](signing-out.md).

In development mode an auto-created person is also given an invented `cn`, `sn`,
`givenName`, `displayName` and `mail`. Product mode invents nothing.

How each kind of identity — a name, a certificate, a DID, a SPIFFE ID — is
placed, and what the `authnMethod` attributes mean exactly, is under
[How an identity becomes an entry](#how-an-identity-becomes-an-entry) below.

### `entryUUID`: the stable identifier

Every entry carries an operational `entryUUID`
([RFC 4530](https://www.rfc-editor.org/rfc/rfc4530)). The value is kept through
a rename and is new when an entry is deleted and created again. **A person's
`sub` in every token is `urn:uuid:<entryUUID>`**, and a SCIM `id` is the bare
value. It is returned only when a search asks for it by name. No client can
write it in either mode (`STS-LDAP-0076`, result 19). In product mode
`createTimestamp`, `modifyTimestamp` and `entryDN` are read-only too, for
administrators as well.

### Schemaless, with five rules

The directory is **schemaless on purpose**. No object class is enforced, no
attribute syntax is checked, and no `must`/`may` is consulted.
`/admin/ldap/service` says so. Eight rules are enforced anyway:

* an add whose parent does not exist is `noSuchObject` (32) — a directory is a
  tree, and a client that has never seen this refusal will write its first
  entry into another directory and not understand the error;
* a delete of an entry with children is `notAllowedOnNonLeaf` (66);
* a modify `delete` of an absent attribute is `noSuchAttribute` (16);
* deleting an attribute's last value deletes the attribute, since an LDAP
  attribute always has at least one value (RFC 4511 section 4.1.7) — which is
  why a second delete of the same attribute is a 16 rather than a no-op;
* an add under `ou=users` whose username is already taken is
  `entryAlreadyExists` (68). This rule is the service's own, not the protocol's;
* an add or a modify that gives an application's true-or-false attribute
  another value, or a second one, is `constraintViolation` (19). See
  [Applications](applications.md#the-directory-is-the-source-of-truth);
* so is one that gives an application's `oauthSubjectType`,
  `oauthStepUpAcrValues` or `oauthStepUpMaxAge` a value the console does not
  take, or a second one;
* an add, a modify or a rename that gives an attribute the name `constructor`
  or `__proto__`, in any case and with or without an option, is
  `undefinedAttributeType` (17, recorded as `STS-LDAP-0313`). Every object
  answers to those two names, and an entry is one. An attribute already held
  under one can be deleted.

A schema-enforcing directory would refuse most of what this one accepts;
where that matters it is a difference a client developer should be told
about, rather than one hidden by an invented schema.

**A delete keeps the groups consistent** (#1612). Deleting an entry, over
LDAP or any other door, takes its DN out of every group that lists it, so
something created again at the same DN inherits no membership (see the design
decisions below). A member that names no entry cannot be added either
(`constraintViolation`, 19). A dangling member is therefore only what a store
written before 1.0.0 holds; `/admin/groups` reports those separately from the
members that resolve, rather than one number that would make a group of seven
whose members are five look untouched.

### Search size limit

A search that matches more than `ldap.sizeLimit` entries (500) returns that many
entries and then `sizeLimitExceeded` (4). The entries already sent are a valid
partial answer, and the result code is how the client knows the answer is
partial. Page through a large directory with a narrower filter or base.

### Search time limit

A search also stops at `ldap.timeLimit` seconds (30), or at the client's own
`timeLimit` when that is shorter, and ends with `timeLimitExceeded` (3) after
the entries it had already sent. Where the service holds its people as a
window onto PostgreSQL, a search that no index can narrow (an equality on
`uid` or `mail`, or a search for groups) reads the store a page at a time
without holding up anything else, sends each entry as it is found, and stops
paging as soon as it reaches either limit.

### Size of one message

A client's message is read from its BER header before any of it is held:
when the length the header declares is over the limit, the connection is
closed and none of the message is read (`STS-LDAP-0227`, logged at most once
a minute). Before a bind the limit is `ldap.maxMessageBytesBeforeBind`
(128 KiB), which a bind, StartTLS or a root DSE search never comes near and
a SASL bind's Kerberos token fits twice over. After a bind it is
`ldap.maxMessageBytes` (5 MiB), the limit on every HTTP body here, so an add
or a modify carrying a photo, a certificate chain or a large group's members
goes through. Search results are sent by the server and are not counted. A
message using BER's indefinite length, which LDAP does not allow, is closed
the same way. Both listeners, 389 and 636, apply it.

### Size of the directory

`ldap.maxEntries` (2000) caps how many entries the process holds, counted across
every realm. When the directory is full, a create is refused through any door.
Over SCIM that refusal is a 500.

### Groups

What counts as a group is two rules: an entry under `ou=groups`, **or** an entry
with a group object class wherever it sits. `member` and `uniqueMember` hold DNs
and `memberUid` holds a bare name. Nesting is shown and never expanded.

**The directory keeps `memberOf` and `stsMemberOfRole` on every member**
(since 1.2.0). `memberOf` holds the DN of each group that lists the entry, and
`stsMemberOfRole` the DN of each role under `ou=roles` that names it — both
direct only, both updated with every membership change through any door (the
console, `/admin-api`, SCIM, an LDAP add, modify, delete or rename), and
neither writable by a client (`STS-LDAP-0076`). When several nodes change
memberships at once their writes are merged, and the scheduler job
`ldap.back-link-repair` (daily, and **Run now** on `/admin/scheduler`) sets
every link to what the groups and roles say.

**Upgrading a store from before 1.2.0.** A `memberOf` a client wrote used to
grant the group even when the group did not list the entry. It grants nothing
now: group membership is what the group lists, written only by an
administrator (`admin:write`, Admin Write). The realm's first
`ldap.back-link-repair` run drops every `memberOf` value no group's member
list backs, records each one in the audit log as
`directory.memberof-dropped` (the entry and the group it named), logs the
count (`STS-LDAP-0307`) and records `stsBackLinkVersion: 1` on the realm's
base entry. Nothing has to be run by hand. Where a dropped value was a real
membership, add the person to the group.

### Protected fields

**Some fields of an existing entry can be changed only by an
administrator, in every mode — development included** (since 1.2.0, #2971).
They are each directory model's naming and required fields and its
memberships: a person's `uid`, `cn` and `sn`; a group's `cn`, `member`,
`uniqueMember` and `memberUid`; a role's name and members; an application's
identifier and `cn`; the naming `cn` of a device, a SPIFFE registration, a
federation relationship and an attribute source; and the back-links
`memberOf` and `stsMemberOfRole`, which no client writes at all. The list is
the model's, and [Directory models](data-model-directory.md#protected-fields)
draws it.

"An administrator" is a principal holding **ADMIN_WRITE** in the realm:

| Door | Who may change a protected field | Refusal |
|---|---|---|
| LDAP modify, modifyDN | A bound DN holding Admin Write, in the default realm or the entry's realm. An anonymous connection never does. | `insufficientAccessRights` (50), `STS-LDAP-0309` |
| SCIM | A caller holding ADMIN_WRITE: a provisioning application that is a member of the ADMIN_WRITE role, or a person on the roster. An unauthenticated caller never does. See [SCIM](scim.md#setting-up-a-provisioning-application). | `403`, `STS-SCIM-0093` |
| `/admin-api` | A token carrying `admin:write` whose subject holds ADMIN_WRITE. A Security Administrator's token (`admin:security`, its subject holding SECURITY_ADMIN) may add and remove who holds SECURITY_ADMIN (the role's members, and the Security Administrator group's on the console roster), in its own realm (a default-realm token in any realm), without holding Admin Write, and change nothing else that is protected. An owner's token (`owner:write`) may add and remove the members of a role or a group its subject owns, while it is open to its owners, and change nothing else that is protected; the Security Administrator role (`SECURITY_ADMIN`) and the console's roster groups are never one, even for their owners. Development's open API never does. | `403`, `STS-API-0152` |
| `/account-api` | The signed-in person, only while they hold ADMIN_WRITE. A person's name is changed by an administrator or by provisioning, never on the portal. | `403`, `STS-SREG-0048` on the profile form |

Whether the principal holds the role is asked when the write is made, so a
role taken away while a request waits is taken away for its write. Writing
back the values a field already holds changes nothing and is not refused.
**Creating an entry, and deleting one, keep each door's own rule**: a SCIM
client with `scim:write` still creates a User with its name and a Group with
its members, and still deletes them. What follows from a delete or a rename
(the DN taken out of every group) is the directory's own write. So is what
the service writes for itself: a seed, a job, a federated sign-in's
provisioning.

In development a bind checks no password, so a bind as an administrator's DN
is as good as an administrator's, the same as the console's development
sign-in. What the rule stops there is an anonymous connection, or a bind as
somebody who is not an administrator, changing a membership or a name.

### Administrator roles while two-person approval is on

While [two-person approval](admin-console.md#two-person-approval) is on in the
realm (`admin.dualControl`), an add, a modify or a modifyDN that would give
somebody an administrator role is refused with `unwillingToPerform` (53),
recorded as `STS-LDAP-0310`, whoever is bound. That is a member added to the
group of Admin Read, Admin Write or Security Administrator (under the names the
settings give them), such a group added or renamed with members in it, and an
application added to one of those roles under `ou=roles`. The diagnostic
message says to make the change on the console, where it is held for a second
administrator. Taking a member away, writing the members as they are, and
creating the group with nobody in it are allowed. In development mode nothing
is refused for this: the change is made and recorded as `STS-ADMIN-1161`,
since the console would not hold it either.

**A group grants nothing by being a group.** The exceptions are the groups a
role or roster names: the console's `cn=admin-read`,
`cn=admin-write` and `cn=security-admin`, the
XACML `REMOTE_PEPS` and `XACML_USER` groups, and a configured role's members.
Tokens can carry the groups a person is in. See the `groups.*` settings below.

### The password policy is a directory entry

A realm's password policy is the entry `cn=default,ou=passwordPolicies,<base>`.
It is not seeded: an absent entry means the built-in defaults apply. A named
password policy is `cn=<name>` in the same container with the same
attributes and `stsPasswordPrecedence`. A group names one in
`stsPasswordPolicy`, and an application names one in `appPasswordPolicy`.
An LDAP write of `userPassword` has no application, so the person's groups
decide and `default` applies where they name none
([Policies](policies.md#password-policy),
[named password policies](authentication.md#different-password-rules-for-different-applications-or-groups)).
Its attributes are:

| Attribute | Default | Meaning |
|---|---|---|
| `pwdMinLength` | 12 | minimum length |
| `pwdInHistory` | 5 | how many previous passwords may not be reused (the current one is refused as well) |
| `stsPwdMinSymbols` | 0 | always 0: a policy may not ask for symbols (ASVS 5.0.0 6.2.5) |
| `stsPwdRequireUppercase` | FALSE | always FALSE, for the same reason |
| `stsPwdRequireDigit` | FALSE | always FALSE, for the same reason |
| `stsPwdGeneratedLength` | 20 | the length of a generated password |

The `pwd*` names are those of
[draft-behera-ldap-password-policy](https://datatracker.ietf.org/doc/html/draft-behera-ldap-password-policy),
which OpenLDAP's ppolicy overlay reads. The draft defines no composition rule,
so those attributes are `stsPwd*`. Edit the policy on **Directory → Policies**
(`/admin/policies`), or with an `ldapmodify`.

**An LDAP add or modify of `userPassword` is hashed**, in both modes. The value
is stored as a scrypt hash and never as sent. A person's entry also carries
`pwdHistory` (previous hashes, in the draft's form) and `pwdChangedTime`. In
product mode the policy is enforced on an LDAP write, and a refusal is
`constraintViolation` (19). A password set over LDAP also gives the person
[Kerberos](kerberos.md) keys.

An entry has one password, written under its own name, `userPassword`, in any
case. An add that gives two values, under any mix of spellings, and a write
that names the attribute with an option (`userPassword;x-old`), by its OID
(`2.5.4.35`) or in the entry's own name, are `constraintViolation` (19,
`STS-LDAP-0010`) in both modes, and nothing is stored. Deleting a value held
under such a name is allowed. In product mode a clear password is stored on no
entry: over LDAP it is set on a person under `ou=users`, and one given to any
other entry, or on an entry moved under `ou=users`, is refused (19,
`STS-LDAP-0314`). `pwdHistory` and `pwdChangedTime` are written to no entry (19,
`STS-LDAP-0009`).

A modifyDN is held to the same rules as an add or a modify. The new RDN is
exactly one RDN (34, `STS-LDAP-0315`), and a new parent has to exist (32). No
part of the new name may be `userPassword`, and the new RDN may not be an
attribute that a modify may not write. A person moved out of `ou=users` and back
keeps their password and credentials. The value of a credential attribute in a
DN or a search filter is left out of the log and the audit log.

The activation link, the password reset link and the address verification link
are credentials too: their attributes (`stsActivation*`, `stsPasswordReset*`,
`stsMailVerify*`) and a service principal's Kerberos keys
(`krb5ServiceKeys`, `krb5ServiceKeyInfo`) are refused over LDAP in both modes,
in an add, a modify and a rename (53, `STS-LDAP-0111`), like an authenticator
or recovery codes. The refusal names the page that writes each.

Entries stored before this rule are left as they are. To find those that hold
a password under another name, in their own name, or outside `ou=users`, ask
the store. On PostgreSQL:

```sql
SELECT DISTINCT e.realm,
       regexp_replace(e.dn, '((oid\.)?(userpassword|2\.5\.4\.35)\s*=)([^,+\\]|\\.)*', '\1(withheld)', 'gi') AS dn
  FROM sts_ldap_entries e
 WHERE e.dn ~* '(userpassword|2\.5\.4\.35)\s*='
    OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(e.attr_names) n
                WHERE n ~* '^\s*(oid\.)?(userpassword|2\.5\.4\.35)\s*(;|$)'
                  AND (n <> 'userpassword' OR e.dn_key !~ ',ou=users,'))
 ORDER BY 1, 2;
```

On MariaDB:

```sql
SELECT DISTINCT e.realm,
       REGEXP_REPLACE(e.dn, '(?i)((oid\\.)?(userpassword|2\\.5\\.4\\.35)\\s*=)([^,+\\\\]|\\\\.)*', '\\1(withheld)') AS dn
  FROM sts_ldap_entries e
  LEFT JOIN JSON_TABLE(e.attr_names, '$[*]' COLUMNS (n LONGTEXT PATH '$')) j
    ON j.n REGEXP '(?i)^\\s*(oid\\.)?(userpassword|2\\.5\\.4\\.35)\\s*(;|$)'
   AND (j.n <> 'userpassword' OR e.dn_key NOT LIKE '%,ou=users,%')
 WHERE j.n IS NOT NULL
    OR e.dn REGEXP '(?i)(userpassword|2\\.5\\.4\\.35)\\s*='
 ORDER BY 1, 2;
```

The queries read names and not values, so:

* an entry outside `ou=users` is listed whether its password is a hash or
  clear;
* a clear value under the plain name on a person's own entry is not found.
  Such a value signs nobody in: set the person a new password;
* they ask about passwords only, and not about another credential attribute,
  such as an authenticator or recovery codes;
* a `dn` shown with `(withheld)` has the value in the entry's stored name.
  Treat that row, and any copy of the store that has it, as holding a secret.

Take a value away with a delete of the attribute under the name it is stored
by, which is never refused, or delete the entry; then set the person's password
again.

### Signing out closes the connection

A bind sets the authorization state of a **connection** (RFC 4511 section 4.2),
so the connection is the session. A [global sign-out](signing-out.md) at
`/logout` closes every connection, on 389 and 636, bound as that person
(`logout.ldapDisconnect`). There is no Notice of Disconnection. The socket is
closed. Each connection closed is a `directory.disconnect` row with the reason
`sign-out` ([Every operation is audited](#every-operation-is-audited)).

## Development and product mode

| | Product | Development |
|---|---|---|
| Bind | An anonymous bind is `inappropriateAuthentication` (48). **Any bind on 389** is `confidentialityRequired` (13). A DN with an empty password is `unwillingToPerform` (53). **Only a person binds**: a DN that is not under `ou=users` — an application's, a federation's — is 49 before its password is read; an application reads the directory through [SCIM](scim.md) instead. A DN or address past its failed-bind limit is 53, even with the right password. After those checks the password is verified against the entry's `userPassword`, and a wrong one is 49. A person who holds or must hold a second factor is refused their own password with the same 49 (a bind cannot ask for the second factor) and binds with an [app password](authentication.md#the-password-only-doors-and-app-passwords) scoped to `ldap` | Every bind succeeds: any DN, any password, anonymous, on 389 and 636 alike. The exceptions are the password `invalid` and a disabled account, which get 49 |
| Read | A read needs a bind (`insufficientAccessRights`, 50). The root DSE and a base read of a CRL entry can be read first. What a bound identity may then read is below | No restriction |
| Who reads what | Admin Read, Admin Write or Security Administrator reads everything in scope (the default realm's roster: every realm; a realm's own: that realm). Anybody else reads **their own entry**; of **other people**, only `ldap.directoryReadableAttributes` (**none by default**); a **group** only if they are in it, and then `cn`, `description` and `objectClass` (members too with `ldap.groupMembersReadable`); and the containers by name. Applications, federations, policies, roles, trust anchors and SPIFFE registrations are invisible. An entry they may not see answers `noSuchObject` (32), exactly as a missing one; an attribute they may not read is absent from the result and **cannot be matched by a filter**; a compare of one is 50 | Everything |
| Credentials on the wire | A search never returns a secret attribute (`userPassword`, client secrets, reset tokens, private keys). A filter cannot match on one, and a compare against one is refused. An attribute is the same one in any case, with any option (`userPassword;x-old`) and by its OID. Administrators are included | Returned like any attribute |
| Write | Anonymous writes nothing. Admin Write in the default realm writes anything, and a realm's own administrator writes that realm. Anybody else may modify only the attributes in `ldap.selfWritableAttributes`, on their own entry. Refusals are 50 | Any connection may add, modify, rename or delete any entry in any realm, **except** a change to a [protected field](#protected-fields) of an existing entry, which needs a bind as Admin Write (50, `STS-LDAP-0309`) |
| `userPassword` | Held to the password policy (19). A pre-hashed `$scrypt$` value is refused, and so is a change to `pwdHistory` or `pwdChangedTime`. On an entry that is not a person a clear value is refused (19) | A person's is hashed. A pre-hashed value is kept as given, which is how a directory moves between two instances |
| Seed data | The containers only. The `roles.remotePepGroup` and `roles.xacmlUserGroup` groups are created **empty** | `cn=admin`, alice, bob and carol, `uid=sensitive` (never delegated, `stsNotDelegated`), `cn=developers`, `cn=directory-admins`, and the two privileged identities `cn=remote-pep-1` and `cn=xacml-user-1` |
| Invented attributes | None | A persona for each auto-created person |

The failed-bind limit is the sign-in screen's: `security.rateLimitPerIdentity`
and `security.rateLimitPerAddress` inside `security.rateLimitWindowS`. **Only
failures count**, so a connection pool that binds fifty times at once is not
locked out. On a cluster the count is shared across nodes.

Product mode leaves the plain listener off unless `ldap.plainListener` is set
on, because a client's password can cross 389 in the clear even when the bind is
refused. Set on, it logs a warning at startup, refuses every bind there and
answers only the root DSE.

### What a bound identity may read (product mode)

A person bound over LDAPS reads their own entry and, by default, **nobody
else's** — another person's DN answers `noSuchObject` exactly as a DN that does
not exist, so the directory cannot be walked for usernames. To publish an
address book, list the attributes in `ldap.directoryReadableAttributes`, for
example `objectClass,cn,displayName,uid,mail`.

> **Warning.** Widening `ldap.directoryReadableAttributes` shows every person
> in the realm to every other person who has a password: a list of usernames
> and addresses to phish or to guess passwords against. `telephoneNumber` and
> the like are personal data, and `memberOf` or `employeeType` say who the
> administrators are. `ldap.groupMembersReadable` has the same effect for the
> groups a person is in — on the console role groups, it names every
> administrator.

A filter is evaluated against only what the reader may read, so
`(telephoneNumber=555*)` cannot find another person's number a digit at a time,
and a compare of an attribute the reader may not read is refused with 50
whether or not the entry holds it. The console, `/admin-api` and SCIM read the
directory through the service itself, never through this socket, and have
gates of their own; a SCIM client with `scim:read` reads the whole realm, as a
provisioning client must.

## Configuration

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `ldap.port` | `LDAP_PORT` | `389` | restart | The plain LDAP listener. A host run that is not root fails to bind 389; the failure is recorded, not thrown. |
| `ldap.tlsPort` | `LDAPS_PORT` | `636` | restart | The LDAPS listener, presenting the service's TLS certificate; it binds independently of 389. |
| `ldap.plainListener` | `LDAP_PLAIN_LISTENER` | `true` (`false` in product) | restart | Whether the plain listener starts at all; off leaves LDAPS as the only way in. Product mode leaves it off unless it is set. |
| `ldap.autocreateUsers` | `LDAP_AUTOCREATE_USERS` | `true` | yes | Creates `uid=<name>,ou=users,<base>` the first time somebody authenticates through a protocol with no switch of its own. A federation relationship follows `fedAutocreateUsers` instead. |
| `ldap.maxEntries` | `LDAP_MAX_ENTRIES` | `2000` | yes | How large the directory may grow, across every realm in the process. |
| `ldap.sizeLimit` | `LDAP_SIZE_LIMIT` | `500` | yes | The server-side search size limit, past which a search ends with `sizeLimitExceeded`. |
| `ldap.timeLimit` | `LDAP_TIME_LIMIT` | `30` | yes | The server-side search time limit in seconds (a client's shorter `timeLimit` wins), past which a search ends with `timeLimitExceeded` and the entries already sent. |
| `ldap.maxMessageBytes` | `LDAP_MAX_MESSAGE_BYTES` | `5242880` | yes | The largest message a bound client may send, read from its BER header; a connection whose next message declares more is closed with none of it read (`STS-LDAP-0227`). Search results are the server's and do not count. |
| `ldap.maxMessageBytesBeforeBind` | `LDAP_MAX_MESSAGE_BYTES_BEFORE_BIND` | `131072` | yes | The same, before the connection has bound: a bind, StartTLS or a root DSE search. Never more than `ldap.maxMessageBytes` in effect. |
| `ldap.selfWritableAttributes` | `LDAP_SELF_WRITABLE_ATTRIBUTES` | `telephoneNumber,mobile,homePhone,displayName,preferredLanguage,postalAddress,street,l,st,postalCode` | yes | In product mode, the attributes a person bound as themselves may modify on their own entry; empty allows none. |
| `ldap.directoryReadableAttributes` | `LDAP_DIRECTORY_READABLE_ATTRIBUTES` | empty | yes | In product mode, the attributes a person may read on **other** people's entries; empty (the default) means they read only their own. See the warning above before widening it. |
| `ldap.groupMembersReadable` | `LDAP_GROUP_MEMBERS_READABLE` | `false` | yes | In product mode, whether a person may read the member list of a group they are in. See the warning above. |
| `ldap.ldapsDisableOptionalClientCertificate` | `STS_LDAPS_DISABLE_OPTIONAL_CLIENT_CERT` | `true` | yes | LDAPS sends no CertificateRequest (what it always did). |
| `ldap.ldapsRequireClientCertificate` | `STS_LDAPS_REQUIRE_CLIENT_CERT` | `false` | yes | LDAPS requires a client certificate chaining to the client truststore. |
| `ldap.workerDirectory` | `LDAP_WORKER_DIRECTORY` | `auto` | **restart** — the directory's store is chosen when the process loads it | How every process — the front process and each request or surface worker — holds the directory. `auto` (the default, #320): `postgres-lru` wherever it can work (`persistence.mode=postgres` and a single cell) and `memory` everywhere else. `memory`: every entry, in every process. `postgres-lru`: the people and devices as a window of at most `ldap.workerCacheEntries` entries per process, the rest read from PostgreSQL when asked for — memory no longer grows with the number of people, and a miss costs one database round trip during which that process does nothing else. Requires `persistence.mode=postgres` and a single cell; set explicitly where it cannot work, the service does not start (STS-LDAP-0133). Measured: 20,000 people cost the front process 47 MB less heap windowed. |
| `ldap.workerCacheEntries` | `LDAP_WORKER_CACHE_ENTRIES` | `10000` | yes | With `ldap.workerDirectory=postgres-lru`, how many people and devices a request worker holds at once (about 2.5 KB each), the least recently read dropped first. An entry it changed and has not yet written is never dropped. |
| `ldap.workerDirectoryTimeoutMs` | `LDAP_WORKER_DIRECTORY_TIMEOUT_MS` | `2000` | yes | With `ldap.workerDirectory=postgres-lru`, how long a request worker waits for the database when it needs a directory entry it does not hold. The worker does nothing else while it waits, so this is also the longest a database outage can hold one of its requests; past it the request is refused (503, `STS-LDAP-0130`). |
| `ldap.workerDirectoryBudgetMs` | `LDAP_WORKER_DIRECTORY_BUDGET_MS` | `5000` | yes | With `ldap.workerDirectory=postgres-lru`, how long one `/admin` or `/admin-api` request may spend waiting, in all, on synchronous directory reads. A question that would pass the budget is refused (503, `STS-LDAP-0175`) and is not asked; one slow question still fails as `STS-LDAP-0130` when it exceeds its own timeout first. Other requests have no such budget. |
| `groups.claim` | `STS_GROUPS_CLAIM` | `true` | yes | Puts the person's directory groups in every access token, ID Token and SAML assertion, omitted for somebody in no group. |
| `groups.claimName` | `STS_GROUPS_CLAIM_NAME` | `groups` | yes | The claim or SAML attribute name the groups are carried under. |
| `groups.claimValue` | `STS_GROUPS_CLAIM_VALUE` | `cn` | yes | Whether each group is named by its common name or its whole DN. |
| `groups.claimFromMemberOf` | `STS_GROUPS_CLAIM_FROM_MEMBEROF` | `false` | yes | **Retired in 1.2.0 and ignored**: a person's own `memberOf` never counts. Still accepted; on, it logs `STS-REG-0381` once per process. |
| `groups.claimMaxBytes` | `STS_GROUPS_CLAIM_MAX_BYTES` | `4096` | yes | The largest groups claim an access token or ID Token carries. Past it the token points at `/oauth2/groups` for the whole list instead (OpenID Connect Core section 5.6.2). `0` turns the cap off. |
| `credentials.factorScanLimit` | `STS_CREDENTIALS_FACTOR_SCAN_LIMIT` | `5000` | yes | How many entries the second-factor columns on `/admin/users` and `GET /admin-api/mfa` read before they stop. |
| `logout.ldapDisconnect` | `LOGOUT_LDAP_DISCONNECT` | `true` | yes | Whether a sign-out closes the directory connections bound as that person. |
| `global.domain` | `STS_DOMAIN` | `example.com` | restart | The default realm's DNS domain, whose RFC 2247 mapping is its directory base. |

The bind rate limit uses `security.rateLimitPerIdentity`,
`security.rateLimitPerAddress` and `security.rateLimitWindowS`. The console's
role groups are named by the `admin.*` settings, and the XACML groups by
`roles.remotePepGroup` and `roles.xacmlUserGroup`.

This table is a copy of the rows in the service's settings table. The live
source is **Protocols → LDAP / LDAPS** (`/admin/ldap`), where the `ldap.*`
settings are drawn, and `GET /admin-api/config`. `POST /admin-api/config/set`
changes one, and a runtime setting can be set per trust realm. See
[Configuration](configuration.md) for how a value is resolved.

## Design decisions

* **The directory is the store, not a copy of one.** SCIM, the console,
  `/admin-api` and LDAP write the same entries, and nothing caches them. A value
  changed with `ldapmodify` is what the next token, redirect or policy decision
  reads.
* **The realm is named by the DN, not by a port.** An LDAP request carries no
  path or header, and a listener per realm would make a realm reachable by port
  as well as by name. Putting the realm in the base DN makes
  `ldapsearch -b "dc=acme,dc=example,dc=com"` mean what it says, and new realms
  are reachable at once.
* **Every bind succeeds in development, except `invalid`.** A development service that checked
  passwords could not be pointed at by a client that has none. The reserved
  value keeps `invalidCredentials` (49) reachable, and 49 is the code an LDAP
  client's error handling is built around: a directory that could not produce
  one would make "the bind failed" untestable. It is the same convention the
  password grant, WS-Trust and the WS-Federation sign-in screen follow.
* **Schemaless, with the rules whose absence would teach something false.** A
  directory is still a tree, a leaf is still a leaf, and one person is still one
  entry. Inventing a schema would hide the difference from a
  schema-enforcing directory instead of stating it.
* **A group lists only what is there.** Adding a group member that names no
  entry is refused, over LDAP with `constraintViolation` (19), and over SCIM,
  the console and `/admin-api` with a 400 naming the missing member. The
  console still reports a dangling member that an older store holds.
* **A delete takes the entry out of every group and role.** Deleting a person,
  a group or an application removes its DN from every group that listed it and
  its name from every role. Something created again under the same name starts
  with no memberships and no roles, and has to be added back. A deleted
  application also stops conferring every role it conferred on the people
  signing in through it, and a deleted person or group is taken off the
  owners of every role, group, application and service account that named
  it. Something created again at the same DN owns nothing.
* **A rename keeps the entry's memberships and what it owns.** A modifyDN
  updates every group that listed the old DN, every role that listed the old
  username or group name, and every owner list that named the old DN, to the
  new one.
* **Two ports rather than StartTLS.** StartTLS is an extended operation
  (RFC 4511 section 4.14) that upgrades a connection already in progress,
  ldapjs implements none, and LDAPS on 636 is what most clients speak. Which of
  the two is the standardised one is the opposite of what the port numbers
  suggest: RFC 4513 specifies StartTLS, and left `ldaps://` as the de-facto
  scheme it already was.
* **Two server objects, one set of handlers.** ldapjs chooses between a plain
  and a TLS server at construction, so LDAPS is a second server object and every
  handler is registered on both. The failure this prevents is a handler that
  lands on one listener and not the other — a search that works on 389 and fails
  on 636, read as a TLS fault when it is not. Each socket keeps its own port,
  its own bind failure and its own answer to "are you up".
* **One certificate for every TLS socket.** LDAPS presents the main port's
  certificate rather than a second one, so one anchor, fetched once, verifies
  every socket. Two keypairs would mean an `ldapsearch` that fails with
  `unable to get local issuer certificate` against a truststore built for the
  HTTPS port — an error that names nothing and reads as a broken directory.
* **Write authorization reuses Admin Write.** The console, the management API
  and SCIM already decide who may change what this service holds. A second
  roster for the socket would drift from the first.
* **Self-service writes use an allowlist.** The directory is schemaless, and the
  attributes that matter look ordinary. `memberOf` grants console roles,
  `employeeType` feeds the seeded XACML policy, and `mail` and `cn` are asserted
  in tokens.
* **Credentials never leave on the wire in product mode, even to an
  administrator.** Every reader that needs a secret goes through the service's
  own functions. A socket that handed an administrator every client secret would
  make one stolen administrator password worth every application's credentials.
* **The bind rate limit counts failures only.** Counting successes would lock a
  connection pool out of its own directory. A success clears its DN's counter
  and never its address's.
* **`entryUUID` is the subject.** A rename does not change a person's `sub` or
  SCIM `id`, and a name deleted and reused does not inherit somebody else's.
* **A size-limited search always ends.** It ends with `sizeLimitExceeded` after
  the entries it sent, because RFC 4511 section 4.5.2 makes the final result
  mandatory.
* **A disabled account is `pwdAccountLockedTime`**, the draft's standard name
  for an administrative lock. It is enforced at every door, not only at a
  password bind.
* **Listeners start after the service loads, and a failure is recorded.** A port
  already held by the host's own `slapd` must not stop the rest of the service.

## How an identity becomes an entry

With `ldap.autocreateUsers` on, an entry is grown at `uid=<name>,ou=users,<base>`
the first time anybody authenticates through a family that has no switch of
its own — the sign-in screen, WS-Trust, WS-Federation, a Kerberos AS-REQ, a
passwordless WebAuthn assertion. Every one of those reaches the directory
through the single point at which a credential is ACCEPTED, so it is one rule
and not one per protocol. A failure to write the entry is caught and logged:
**a directory must never be able to fail an authentication.**

Federation is not one of those families. A service-provider relationship
creates a person only when `fedAutocreateUsers` is on, even if this setting is
off, and creates nobody when that switch is off, even if this setting is on.
The `uid` is `<relationship>~<subject>` except under `any-existing`.
[Federation](federation.md#provisioning-dynamic-or-pre-provisioned).

Two identities are skipped on purpose:

* **An LDAP bind** seeds nothing, because the identity a bind presents is a DN
  that already names an object in this very directory —
  `uid=cn=admin\,dc=example…` would be nonsense, and this service's own binds
  would grow the directory without bound.
* **An OAuth client** seeds nothing: a client is not a person, and `ou=users` is
  for people.

### One entry per person, however they get in

`rcbj` at the sign-in screen, `urn:uuid:<entryUUID>` in a token, `rcbj@EXAMPLE.COM`
in a Kerberos AS-REQ and `rcbj` on a WS-Security `UsernameToken` are one entry.
The subject is resolved through the directory, and the realm (and the legacy
`urn:sts:user:` prefix an older token may carry) is stripped first, so every
name-shaped family — OAuth 2.0, OpenID Connect, both SAML profiles,
WS-Federation, WS-Trust, Kerberos, SPNEGO — lands on `uid=rcbj,ou=users` and
simply adds a line to its `description`.

Before any entry is named, the directory asks whether this person already has
one, matching on the two things that can carry a username under `ou=users`: the
entry's own **naming RDN value**, whatever attribute type names it, and any
**`uid`** it carries. Case-insensitively, and only among entries directly under
`ou=users`, because the directory is schemaless and placement is the only rule
that cannot be lied to. So a client certificate saying `CN=rcbj` folds onto
`uid=rcbj` rather than building `cn=rcbj` beside it, in either order.

**The same check answers at every other door.** An `ldapadd` under `ou=users`
whose username is already here is `entryAlreadyExists` (68) naming the entry
that holds it — so `uid=rcbj` and `cn=rcbj` cannot both exist, and neither can
`sn=someone` carrying `uid: rcbj`. The console's create form on `/admin/users`,
`POST /admin-api/users/create` and SCIM get the same refusal. Without that the
fold could be undone from the other side in a single operation.

### How they authenticated

Most families say nothing about *how*: `amr` is an OIDC vocabulary, and a
Kerberos AS-REQ, a WS-Trust UsernameToken and an LDAP bind have nothing to put
in it, so nothing is written for them. An absent attribute means "this service
was never told", which is a different claim from "this service checked and it
was one factor". What the sign-in screen does say lands in three attributes,
kept separate because merging them loses one of the three:

* `authnMethod` — every RFC 8176 method this person has *ever* used here,
  accumulated;
* `mfaAuthenticated` — `TRUE` or `FALSE` for the **most recent**
  authentication, overwritten rather than appended;
* `mfaLastAuthTime` — when multi-factor last happened, never cleared.

So a person who used a key yesterday and a password today reads `FALSE` with the
timestamp still there, the honest answer to both questions. A WebAuthn second
factor writes `mfaAuthenticated: TRUE` on the entry the password step already
named, not a second entry. A **passwordless** WebAuthn sign-in is recorded as
`authnMethod: hwk` with no `pwd` beside it — the only place a reader can tell it
from a password sign-in afterwards — and `["hwk"]` alone is one factor, so
`FALSE`. These names are this service's own and not schema (there is no
standard attribute for "this account used more than one factor"; Active
Directory's `msDS-*` attributes name something else). Like a group they **grant
nothing** — nothing decides anything on them — and, unlike a group, no token
carries them.

### A client certificate

A verified TLS client certificate's subject is already a DN, so it is not placed
as `uid=<name>`. It goes at the subject itself where that lies under this
directory's base, and otherwise under `ou=users` named by the CN — or, where
that CN is somebody this directory already holds, **onto their existing
entry**. The subject's other RDNs are kept as attributes, and the certificate's
own facts (the whole subject, the issuer, the serial, the validity) are written
as `x509*` attributes, which are this service's names rather than schema. The
console finds such an entry again by the `x509subject` it recorded rather than
by a name, which is exact and stays right if the naming rule ever changes.
[TLS](tls.md) carries the reasoning, including why `userCertificate` is not one
of those attributes.

### A decentralized identifier

Two places hand over a DID: the subject of an issued `ldp_vc` (a `did:jwk`
built from the holder key the wallet proved possession of), and whatever DID
presents a credential to the OID4VP Verifier. Each gets an entry, which matters most at the
Credential Issuer: OID4VCI lets the authorization server be somebody else, so a
**foreign** access token whose subject this service has never seen is the
ordinary case, and without an entry the credential would describe somebody with
no directory entry to read from.

A DID is neither a DN nor a name but one long opaque string. Writing it out as
`uid=<the did>` is correct and unusable — a `did:jwk` carries a base64url JWK,
so the DN runs to several hundred characters of key material — and a container
of its own would put it outside `ou=users`, where credential attributes are
filled in and group membership is reported. So the entry goes under `ou=users`,
**named by a short digest** — `uid=did-<12 hex of the SHA-256 of the DID>` —
with the identifier kept whole as `didSubject` and its method as `didMethod`
(this service's names; nobody has registered LDAP attributes for DID Core).
**On those entries the `uid` is not the identity; `didSubject` is.** The console
finds the entry by it, and in development the persona that fills a credential's
claims is invented from the DID rather than from the digest.

A DID generally names nobody by itself, but at the Credential Endpoint this
service *does* know who it belongs to: it decides who a credential is about from
the access token and derives the holder's DID from the proved key in one call,
so the DID goes onto **that person's** entry as a `didSubject` value beside
their name. `didSubject` is multi-valued, so a wallet holding several keys for
one person puts several DIDs on one entry. When that DID is later presented to
the Verifier, the entry that records it is found and nothing new is created. A
DID with no link still gets its own digest-named entry, because inventing a
person to attach it to would be worse.

**Neither is a sign-on**, and each record says so. A presentation to
the Verifier for a verification started at `POST /admin-api/verifications/start`
starts no session and issues no token; it is
*recorded*. (A presentation to `/authn/wallet` is a sign-on, of the entry the
credential was issued for rather than of its DID — see
[OpenID4VP and wallet sign-in](oid4vp.md).) A credential request records that an access token was
presented, not that anybody authenticated; in development mode this service does
not verify one it did not issue, and product mode refuses one it cannot verify.
This service's own `did:web`, published at `/.well-known/did.json`, gets no
entry: an entry for it would file the issuer among the people.

### A SPIFFE identity

Filed exactly like a DID and for the same reasons: `uid=spiffe-<12 hex>,ou=users`,
with the identifier kept whole as a multi-valued `spiffeSubject` and
`spiffeTrustDomain` and `spiffePath` beside it. The entry is found by that
attribute, so one workload arriving three ways (an X509-SVID at the SPIRE Server
API, an agent attesting, a JWT-SVID validated) is **one** entry with one
description line per route. Two differences are deliberate:

* It **never folds onto a person** of a similar name: the last segment of a
  SPIFFE path is exactly the kind of short word (`db`, `web`, `api`) that
  collides with a username, and a workload called `db` is not the DBA.
* It goes under `ou=users`, not `ou=applications`: that container holds what
  this service is *asked about* — the audience of a token — and a SPIFFE
  identity is the **subject** of one, like a machine's TLS client certificate.

**Issuing an X509-SVID also writes the entry.** Every SVID this trust domain
mints writes the certificate onto the holder's entry using the **same six
`x509*` attributes**, in the same strings, that a verified TLS client
certificate writes — two spellings of one DN would be two people on
`/admin/users`. These six are **assigned** rather than appended, because an SVID
is re-minted every half-lifetime; `x509svidsIssued`, `x509firstIssued` and
`x509lastIssued` keep the history. [SPIFFE](spiffe.md) has the rest, including
why `spiffeCredentialStatus` is not a revocation.

### What the entry holds (development mode)

The attributes that make an entry a person — `objectClass`, `uid`, `cn`, `sn`,
`givenName`, `displayName` and `mail` — are written when it is created, and in
development the name in them is an **invented** one rather than the login name
repeated: those are attributes an issued credential asserts, so deriving them
from the login name would make every credential say the login name back. The
`uid` and the DN stay the login name, because those two *are* the identity. On
top of that, every attribute the credential claim set on `/admin/vc` selects and
the entry does not already carry is filled in — a birthdate, a nationality, the
five components of an address — invented from the same username seed, so an
LDAP client and a wallet describe one person. **Nothing already on the entry is
ever overwritten**, which is why seeded people keep their own names and an
operator's `ldapmodify` survives every later sweep. Product mode invents
nothing.

## Every operation is audited

Every operation on the directory is an audit event:
`/admin/audit?category=directory` lists an entry created, deleted, updated,
renamed, searched, compared or bound to, over 389 and 636 alike, with the bound
DN as the actor and the socket as the channel. In product mode a named simple
bind's row says it was verified.

* **No value is ever recorded.** A modify names the attributes it changed,
  because a modify is where a `userPassword` gets set; a compare says whether it
  matched and not what was tried, because comparing against `userPassword` is
  how a client checks a password without binding.
* **What counts as a user is placement**, the same rule `/admin/groups` reports
  by: an add under `ou=users` is a `user.create`, and the identical add one level
  over is a `group.create`. Believing the `objectClass` the client sent would
  file both wrongly in a directory with no schema.
* **A delete records how many groups it took the entry out of**
  (`detail.membershipsRemoved`), so the audit row says which memberships the
  delete ended.
* **The end of a bound connection is a row too** (#2603). A bind makes the
  connection that person's session, and its end is recorded once:
  `directory.unbind` when the client sent an Unbind, and
  `directory.disconnect` when the connection closed without one, with
  `detail.reason` saying how — `client-closed`, `sign-out` (this service
  closed it, as [signing out](#signing-out-closes-the-connection) does),
  `message-too-large` (the message size guard, refused and coded
  `STS-LDAP-0227`), `not-ldap` (what arrived was not an LDAP message,
  refused and coded the same) or `error`. The row
  names the identity bound when the connection ended (after a re-bind, the
  second one) as its actor, and carries the bind mechanism (`simple`,
  `simple (app password)` or `SASL EXTERNAL`), LDAP or LDAPS and the port, the
  client's address, and how long the connection was bound. A connection that
  was never bound as anybody, or whose last bind was anonymous, ends without
  a row: it was nobody's session.

## How an attribute name is spelt

The store lower-cases every attribute name, because `@ldapjs/attribute`
lower-cases a type on the way in — an entry added as `objectClass` comes back
as `objectclass`. That is harmless for matching, since attribute descriptions
are case-insensitive (RFC 4512 section 2.5), and not harmless for *reading*: a
page showing `givenname` where every schema document says `givenName` reads as a
bug. So the directory keeps a table of conventional spellings and puts them back
on the way out.

The table covers about a hundred and fifty names, far more than this service
writes, and that is the point: a client can `add` almost any attribute it
likes, and a verified client certificate's subject becomes attributes RDN by
RDN, so which types arrive is decided by whoever issued the certificate. The reader who most
needs the conventional spelling is the one looking at an attribute this service
did not write (`seeAlso`, an ordinary RFC 4519 type, is the example that made
the case).

It is two lists split by who defined the name — the standard types, with the
specification named per group (RFC 4519, RFC 4524's COSINE, RFC 2798's
inetOrgPerson, RFC 2307's NIS, RFC 4512's operational and root-DSE attributes,
RFC 4530, RFC 5020, RFC 3045, PKCS#9), and this service's own inventions, each
saying why nothing standard was used. `memberOf` sits in neither: it is
ubiquitous and was never registered by anybody. Since 1.2.0 the directory
maintains it, as Active Directory and OpenLDAP's `memberof` overlay do.

Each name is written once, as the canonical spelling, and the lower-cased key is
derived from it, so a typo cannot hide in a key. Four sets of spellings reach
the table — the two lists, the credential claim catalogue and the applications
schema — through one function, and a **second spelling of a name already known
is logged as a warning** naming both, first spelling winning. It is a warning
and not a failure, because a table of capitalisations must never stop the
service starting.

## How a filter value is matched

A search filter's equality and substring assertions are matched by **the
attribute's own equality rule**, as the standard schema defines it. The
attributes whose rule ignores case — RFC 4519's `uid`, `cn`, `sn`, `givenName`,
`ou`, `o`, `dc` and the rest of its directory strings, RFC 4524's `mail` and
COSINE strings, and RFC 2798's `displayName`, `employeeNumber` and the other
inetOrgPerson strings — match in any case: `(uid=ALICE)` and `(uid=Ali*)` find
`uid=alice`, and `(mail=Alice@Example.COM)` finds `alice@example.com`. Every
other attribute — `memberUid` (caseExactIA5Match), the octet strings, and this
service's own `sts*` attributes — is compared exactly, as it always was, and
`objectClass` ignores case as it always did. Case is the whole of it: the
insignificant-space handling of RFC 4518's string preparation is not done.

Until 2026-10-14 (#632) every value but `objectClass`'s was compared exactly,
so a search for a person in a case other than the one stored found nobody,
while a sign-in, the console and SCIM found them.

A substring assertion — `initial*any*...*final` — is matched in one pass from
left to right: the initial is a prefix, each `any` is found after the one
before it, and the final is a suffix that overlaps nothing before it (RFC 4517
section 4.2.29). It is matched that way for every attribute, exact or not, and
a value holding a line break is matched across it. **A search whose filter
holds a substring assertion of more than 32 components** (the initial, each
`any` and the final, counted together) is refused with **adminLimitExceeded
(11)** before any entry is read, and recorded under `STS-LDAP-0226`. Until
1.2.0 (#2137) a substring was matched by a regular expression, which a filter
such as `(cn=*a*a*a*...*b)` could keep busy for a very long time.

## Two ldapjs defects this service routes around

Both are in ldapjs's `SearchResponse.prototype.send()`, and both would hit a
real client built on ldapjs too.

* **A second, case-sensitive attribute filter.** After the handler has chosen
  what to send, `send()` compares each attribute name *lower-cased* against the
  requested list held *exactly as the client sent it*, so a client asking for
  `telephoneNumber` gets back everything it asked for except `telephoneNumber`.
  Every attribute whose conventional spelling has a capital in it is silently
  dropped from a *selective* search, and a search asking for everything looks
  perfect. `send()`'s `nofiltering` argument does **not** turn this off, though
  its documentation reads as if it does.
* **`messageId` defaults to 1.** Passing a `SearchResultEntry` instance avoids
  the filter, but then `send()`'s `if (!entry.messageId)` never fires and the
  next line throws `SearchEntry messageId mismatch` for every search after the
  first on a connection — a search that returns zero entries and ends
  successfully, which reads as an empty directory.

This service builds each result as a `SearchResultEntry` carrying the request's
own `messageId`, which sidesteps both.

## In the running service

* **Protocols → LDAP / LDAPS** (`/admin/ldap`): what the sockets are set to (the
  ports, the base, auto-creation and the two ceilings), with every `ldap.*`
  setting.
* **Directory → The directory service** (`/admin/ldap/service`): whether 389 and
  636 actually bound, how many entries are held, whether they persist, the bind
  policy, and the structural rules.
* **Directory → Every entry** (`/admin/ldap/directory`): the whole store, DN by
  DN, with where each entry came from (seeded, added over LDAP, or created
  because somebody authenticated) and every attribute — which is what lets a
  reader tell an empty directory from a search filter that matched nothing. The
  filter searches whole entries, not only DNs.
* **Application entries**, **Federation entries**, **Role entries**, **Policy
  entries**, **PEP entries** and **SPIFFE entries** (`/admin/ldap/applications`,
  `/federations`, `/roles`, `/policies`, `/peps`, `/spiffe`): each container as
  the directory holds it, with its published attribute schema.
* **Users**, **Groups** and **Policies** (`/admin/users`, `/admin/groups`,
  `/admin/policies`): people, groups with dangling and nested members, and the
  password policy.

These pages need an Admin Read session, because they show client secrets in the
clear. The management API mirrors all of them: `GET /admin-api/ldap`,
`/admin-api/ldap/directory`, `/admin-api/ldap/service` and the rest.
`GET /admin/sts-metadata` cannot list the two raw sockets, because they register
no HTTP route. `/admin/ldap/service` is where they are reported.

Every LDAP failure is recorded under an `STS-LDAP-NNNN` code on the audit row
and the log line, and never sent to a client. See [error codes](error-codes.md).


## What is not built yet, and why

* **StartTLS** and every other extended operation: TLS is LDAPS on 636.
* SASL mechanisms other than EXTERNAL, controls (paged results, sorting) and
  referrals.
* **Schema enforcement**: the directory is schemaless.
* LDIF change records: LDIF is the on-disk snapshot format only.

The record of each item, with why it is missing and whether it is coming, is
[What is not built yet](spec-compliance-roadmap.md#ldap).

## Post-quantum support

**Through TLS.** LDAPS on 636 uses the service's TLS listener settings, so
its key exchange is hybrid ML-KEM by default and its certificate may be
ML-DSA ([TLS](tls.md#post-quantum-support)). Plain 389 has no encryption.

**Every algorithm, by name:** [TLS](supported-algorithms.md#tls), [X.509](supported-algorithms.md#x509-certificates) on [Supported algorithms](supported-algorithms.md). **What a running realm signs with and accepts:** `GET /crypto/metadata` (no sign-in), or **Cryptography → Algorithms, by surface** at `/admin/crypto-metadata`. **Every use case:** [Post-quantum cryptography support](post-quantum.md).

## Related

* [LDAP over LDAPS, in one video](ldap-video.md): binds, adds, searches, modifies and unbinds with the protocol debugger, and the audit rows
* [SCIM](scim.md): provisioning into this directory over HTTP
* [SPIFFE](spiffe.md): the registry under `ou=spiffe`
* [TLS and mutual TLS](tls.md): the certificate 636 presents
* [Trust realms](trust-realms.md)
* [Persistence](persistence.md): where the directory is written down
* [Signing out](signing-out.md) and [sessions](sessions.md)
* [Kerberos](kerberos.md): keys derived from a directory password
* [XACML](xacml.md): policies and PEPs held in this directory
* [What is not checked](what-is-not-checked.md)
* [Configuration](configuration.md)
