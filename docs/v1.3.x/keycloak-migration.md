---
title: Keycloak migration
nav_order: 21
---

# Migrating a Keycloak realm

`utilities/keycloak_migrate.js` reads a Keycloak realm export and creates
the applications, roles, people and groups in an iya-sts realm. It is a
command-line tool. The admin console is unchanged, and the tool adds no
page and no route. It calls the management API, SCIM and, for UMA
resource registration, the protection API.

Plan first. The plan is a JSON file you can read, and it is the moment
to see every warning, before anything is written. Apply posts that plan.
An object that already exists is left as it is.

* TOC
{:toc}

## Where the tool is

The tool is in the service image at
`/usr/src/sts/utilities/keycloak_migrate.js`, and in a checkout at
`utilities/keycloak_migrate.js`. It needs Node 18 or newer, because it
uses `fetch`, and it installs nothing.

```bash
node utilities/keycloak_migrate.js --help
```

The iya-sts realm must already exist. The tool does not create one.
[Trust realms](trust-realms.md) says how a realm is added. With no
`--sts-realm`, the plan is applied to the default realm.

## Export the realm from Keycloak

Export **one realm**. A file that holds every realm is not read as one
realm.

The export that carries people, and the real client secrets, is
Keycloak's command-line export. Stop the Keycloak nodes first, as
Keycloak's own guide requires, so the file is consistent. Keycloak
documents the command at
[Importing and exporting realms](https://www.keycloak.org/server/importExport).

```bash
bin/kc.sh export --dir /tmp/kc-export --realm demo --users realm_file
```

For a realm named `demo`, that writes `demo-realm.json`, with the
people in the same file. Pass that file as `--realm`.

`--users realm_file` and `--users same_file` are the two strategies
that fit this tool. `realm_file` puts the people in the realm file.
`same_file` writes a second file, which you pass as `--users`. The
default, `different_files`, splits people across many files, and the
tool reads one user file.

The Admin Console can export clients, groups and roles while Keycloak
is running: **Realm settings**, then **Action**, then **Partial
export**. The file is `realm-export.json`. That export has no people.
It also replaces every client secret and every password with a string
of `*` characters. This tool copies a secret that is present, so a mask
of asterisks would become the application's secret. Delete a masked
`secret` before you apply. With the field gone, the tool generates a
secret and prints it once.

`--users` replaces the people in the realm file. The file is a JSON
array of user objects, or an object with a `users` array.
`--groups` replaces the groups. The file is an object with a `groups`
array, Keycloak's tree with `subGroups`. A bare array of groups is not
read. A normal realm export already contains `groups`, so `--groups`
is only for a file you built yourself.

Federated users, when Keycloak wrote them to their own files, can be
passed as `--users`. The person is created. The link to the other
identity provider stays behind.

## The client that applies the plan

Apply mints two tokens, both with `client_secret_basic`.

| Token | Scope | Audience |
|---|---|---|
| Management | `admin:read` and `admin:write` | the realm's `/admin-api` |
| SCIM, when the plan has people or groups | `scim:write` | the realm's `/scim/v2` |

The client is `sts-api-client` unless `--client-id` or `CLIENT_ID`
names another. `sts-api-client` is seeded with the management scopes
and as a member of `ADMIN_WRITE`. It is not seeded with `scim:write`.
Add `scim:write` to that client's allowed scopes before a plan that
includes people or groups, or use a confidential client of your own
that has all three scopes and `client_credentials`.
[A provisioning client](configure-scim.md#a-provisioning-client-with-an-oauth-token)
is the same scope on a client you register, and
[Getting a token](management-api.md#getting-a-token) is the management
half.

Each realm has its own `sts-api-client` and its own secret. The
default realm's `adminApi.clientSecret` does not open another realm.
With `--sts-realm`, use the secret of the client in that realm.

The secret is read from a file. It is never a command argument.

```bash
umask 077
printf '%s' "$SECRET" > app.secret
```

A second apply that adds people to a group that already exists also
needs the client to hold `ADMIN_WRITE`. `sts-api-client` already does.
A client of your own needs that role as well as `scim:write`.

## Plan

```bash
node utilities/keycloak_migrate.js plan \
  --realm demo-realm.json --out plan.json
```

The count of applications, people and groups is printed to standard
error, and so is every warning. With no `--out`, the plan itself is
written to standard output.

`apply --realm demo-realm.json` plans and then applies, with no file
in between. Prefer a plan file: you can read the warnings, and you can
apply the same plan twice.

`--dry-run` prints every step and takes no token, so it needs neither
`--base` nor the secret file.

```bash
node utilities/keycloak_migrate.js apply --plan plan.json --dry-run
```

The plan file is version 1. It holds the calls apply will make, the
people, the groups, the UMA registrations and the warnings. When a
confidential client's secret was in the export, the secret is in this
file too. The first warning says how many. Protect the file, and do
not commit it.

## What is copied

### OpenID Connect and OAuth

Keycloak records both OAuth and OpenID Connect clients as
`openid-connect`. A client that runs a browser flow, or that asks for
the `openid` scope, becomes an OAuth application and an OpenID Connect
application. A bearer-only resource server, and a service account with
no browser flow and no `openid` scope, becomes an OAuth application
only.

| Keycloak | What is stored |
|---|---|
| Standard flow | `authorization_code`, response type `code`, and `refresh_token` |
| Implicit flow, with `openid` | `implicit`, and the `id_token` response types. Combined with the standard flow, the `code id_token` response types are stored too |
| Implicit flow, without `openid` | response type `token`, and `code token` when the standard flow is on too |
| Direct access grants | the `password` grant |
| Service account | `client_credentials` |
| `offline_access`, with a browser flow | `refresh_token`, and the scope `offline_access` |
| Client attribute `oauth2.device.authorization.grant.enabled` | `urn:ietf:params:oauth:grant-type:device_code` |
| Client attribute `oidc.ciba.grant.enabled` | `urn:openid:params:grant-type:ciba` |
| Authorization services, and UMA is included | `urn:ietf:params:oauth:grant-type:uma-ticket`, and `client_credentials` so a protection token can be minted |

Every OAuth client is given an explicit grant list. An empty list would
mean every grant.

| Keycloak authenticator | Token endpoint method |
|---|---|
| Public client | `none`. A secret in the export is left out |
| Bearer-only, and UMA is not included | `none`. The secret is left out |
| Bearer-only, and UMA is included | stays confidential, so it can take a protection token |
| Client secret, the usual case | `client_secret_basic` and `client_secret_post` |
| Signed JWT, `client-secret-jwt` | `client_secret_jwt` |
| Private key, `client-jwt` | `private_key_jwt`. The key is not copied. Upload the key or the JWKS before the client can take a token |
| X.509, `client-x509` | `tls_client_auth`. Add the certificate before the client can take a token |

A confidential client whose export has a real secret keeps that secret.
One whose export has none is given a new secret at apply time, and that
value is printed once, as `secret`, the client id and the value.

Redirect URIs that are exact `http` or `https` URLs are copied. A
relative redirect is resolved against an absolute `rootUrl`. A redirect
or a web origin that contains `*` is left out. `+` in the web origins
becomes the origins of the redirects that were kept. Post-logout
redirects are the `##`-separated list in
`post.logout.redirect.uris`. Front-channel and back-channel logout URLs
are copied, and so are the flags that say a logout needs the session.
The home URL is an absolute `baseUrl`, or else an absolute `rootUrl`.

These scopes are copied when the client has them: `openid`, `profile`,
`email`, `address`, `phone` and `offline_access`. Any other scope name
the directory can store is copied too. These Keycloak built-ins are
left out and named in a warning, because they are not scopes here:
`web-origins`, `acr`, `roles`, `microprofile-jwt`, `basic`,
`role_list`, `saml_organization` and `service_account`.
`fullScopeAllowed` does not copy every realm client scope; it is named
in a warning. When the client requires consent, global consent is left
unset and a warning says so. When it does not, global consent is the
standard scopes that were kept. With UMA included, `uma_protection` is
added.

A PKCE method other than `S256` is named in a warning and is not
copied. Protocol mappers are not translated. Each client names how many
were left out. The application's name is the client's name, then its
description, then its client id. The description is not stored as a
field of its own.

### SAML 2.0

A SAML client becomes a SAML 2.0 application. The client id is the
entity id. The POST and redirect assertion-consumer URLs, and the POST
and redirect logout URLs, are copied. A client with no assertion
consumer is still created, and a warning names it.

| NameID in the export | What is stored |
|---|---|
| `username` | unspecified |
| `email` | the email-address format |
| `persistent` | persistent |
| `transient` | transient |
| A value that already contains `nameid-format` | that value |

A format the tool does not recognize is left out and named in a
warning. The assertion signature, the response signature and assertion
encryption are copied only when the export states the flag.

### Authorization services

Authorization Services become permissions on the application and roles
that hold those permissions. They do not become fine-grained
authorization policies, and they do not become XACML. Each
authorization scope becomes one permission. A scope granted on one
Keycloak resource is granted for the application. Decision strategies
are not copied.

The permission's address is the client's absolute root URL, with a
trailing slash, and then the scope name. When the root URL is not an
absolute `http` or `https` URL, the address starts with
`api://keycloak/`, the Keycloak realm and the client id.

| Policy | What it becomes |
|---|---|
| Role | That role, granted the permission |
| Group, user or client | A realm role named `kc-` plus the policy name, granted the permission. A group policy's members are the groups. A user policy's members are the people, or the application when the username is a service account. A client policy's member is the application, when that client is in the plan |
| JavaScript, regular expression or time | Skipped, and named in a warning |
| Aggregate | The policies it names, one level down |

A group policy that extends to child groups is named in a warning. The
people are members of each ancestor group, which is how a role held by
a group reaches them. A role on a group is not walked into its children.

`--skip-authorization` leaves this section out. The realm roles and the
client roles that people and groups hold are still copied.

### UMA

UMA is included for a client that has Authorization Services enabled,
unless `--skip-uma` is set. The client gains the `uma` protocol, the
UMA ticket grant and `client_credentials`. `uma.enabled` is set to
`true` for the whole realm, in one call. A bearer-only client stays
confidential so it can take the protection token.

The application is made a resource server and is set to own what it
registers. Each resource is then registered with its name, its type,
its description and its scopes. A resource's URIs are not stored. A
resource with no scopes is not registered. Owner-managed access in
Keycloak is the application's ownership here: the application still
owns the resource.

A resource server with no client secret is still enabled. Its resources
are not registered, because a protection token needs that secret, and
the tool says so once for that client.

Applying the plan a second time registers those resources again. Delete
the earlier ones first. [The protection API](uma.md#the-protection-api)
lists and deletes them.

### People and groups

People and groups are written over SCIM. A person is the username, the
given name, the family name, the display name, the email and whether
the account is active. A disabled Keycloak user is created inactive.
Passwords are not sent, including a hash in `secretData`. People need
a new password.

The username `invalid` is refused and skipped. A username Keycloak
generated for a service account, `service-account-` plus a client id,
is not created as a person. Its roles are granted to the application,
when that client is in the plan.

A person with no email is still in the plan. A warning names them,
because product mode's attribute policy requires mail.

A person placed in a nested group is also placed in each ancestor. A
path in the user's groups that the export does not contain is named in
a warning, and the group is created from that path.

A group's display name is its own name when that name is unique. Two
groups that share a name are created from the path, with `/` turned
into `-`, and a warning names the path. A further clash adds a number.

These characters in a username or a group name are stored as `-`:
`"`, `+`, `,`, `;`, `<`, `>`, `\`, and control characters. A leading
`#` or space is removed, and so is a trailing space. A name that is
empty after that is stored as `unnamed`.

Groups are created children first. People are attached to a group when
this run created those people or found them already in the directory.
`--skip-users` still creates the groups, without those people.

### Roles

Realm roles are created under their own names. A client role is stored
as `name@application`. A role that appears only on a person or a group,
and not in the role catalogue, is created too.

Keycloak's `offline_access`, `uma_authorization` and every
`default-roles-*` role are not created. The realm roles inside a
`default-roles-*` composite are granted to every person in the export,
and to the application for a service-account user. A role this service
skips is left out of that list. Any other composite role is created,
and the nesting is not.

A role this service already reserves, such as `ADMIN_READ`, is not
created. A role name is stored in the directory's form: a letter or a
digit, then letters, digits, spaces and `. _ : @ -`. In a realm role,
`@` is turned into `-`, because `@` marks which application a client
role belongs to.

### Clients and applications that are skipped

These Keycloak clients are skipped, with no warning:
`account`, `account-console`, `admin-cli`, `broker`,
`realm-management` and `security-admin-console`. A client with no
client id is skipped and named in a warning. A protocol other than
`openid-connect` and `saml` is skipped and named in a warning. A
missing protocol is read as `openid-connect`, and a warning says so.

A disabled Keycloak client is created enabled, because an application
has no disabled flag, and a warning says so. `--skip-disabled` leaves
it out.

## Apply

```bash
node utilities/keycloak_migrate.js apply --plan plan.json \
  --base https://localhost:8081 \
  --client-secret-file app.secret
```

`--sts-realm acme` prefixes every URL with `/realm/acme`. That is the
iya-sts realm. It is not the name of the Keycloak realm. The Keycloak
name is recorded on the plan and is used where a permission address
has to be invented.

Apply runs in this order:

1. Realm roles.
2. Applications, then a new secret for each confidential client whose
   export had none.
3. Client roles.
4. Permissions defined on the applications.
5. `uma.enabled`, when any client needs UMA, and each resource server
   enabled and set to own what it registers.
6. Those permissions granted to roles, and applications added to roles
   (a client policy, or a service account).
7. People, in batches of 100.
8. Groups, children first.
9. People and groups added to roles.
10. UMA resource registration.

Each step is one line on standard output. `ok` finished. `skip` means
the object was already there. `pend` means the service accepted the
call and is holding it for a second administrator
([two-person approval](admin-console.md#two-person-approval)). `fail`
is a step that was refused. After the run, each failure is repeated on
standard error as `failed`. The process then exits 1.

A call that waits on two-person approval does not stop the run. The
change is in effect when the second administrator approves it.

Regenerating a client secret, and adding a member to a role, each
require a [transaction identifier](transactions.md) in product mode.
The tool requests one per call and sends it as `Iya-Transaction-ID`.
One identifier is used once.

The first failure stops the rest of the run. `--keep-going` continues,
and the exit status is still 1 when anything failed. What was created
stays. Apply the plan again: an application, a role, a permission or a
person that already exists is skipped.

A few things a second run does not skip:

* A confidential client whose export had no secret is given another
  new secret. The new value is printed once.
* A group that already exists keeps its name. People from this run who
  are missing from it are added. That add needs `ADMIN_WRITE`. Without
  the role, the tool reports that the members were not updated, and
  the run continues.
* UMA resources are registered again. Delete the earlier ones first.

An export secret is not written over an application that is already
there, and it is not printed again.

Each request waits at most 60 seconds.

## HTTP and certificates

`--base` is `https://` in every deployment this service ships.
`http://` is accepted for `localhost`, `127.0.0.1` and `::1`. Any
other host needs `--allow-http`.

Certificate checking stays on. Trust a private certificate by starting
Node with `NODE_EXTRA_CA_CERTS` set to that file.
[TLS](tls.md) is where the service's own certificate comes from.
`--ca-file` refuses to continue unless the process was already started
with `NODE_EXTRA_CA_CERTS` naming that same file.

## Flags

| Flag | What it does |
|---|---|
| `--realm FILE` | The Keycloak export. Required for `plan`. `apply` takes this or `--plan` |
| `--users FILE` | Replaces the people in the realm file |
| `--groups FILE` | Replaces the groups. An object with a `groups` array |
| `--out FILE` | Writes the plan. Without it, the plan goes to standard output |
| `--plan FILE` | Applies a plan already written |
| `--dry-run` | Prints the plan. Takes no token and writes nothing |
| `--base URL` | The service, or `STS_URL`, or `STS_BASE`. Required to apply, and not for `--dry-run` |
| `--sts-realm ID` | Prefixes `/realm/ID` on every URL. The iya-sts realm, already created |
| `--client-id ID` | Default `sts-api-client`, or `CLIENT_ID` |
| `--client-secret-file FILE` | Or `CLIENT_SECRET_FILE`. The secret is read from the file |
| `--ca-file FILE` | Requires `NODE_EXTRA_CA_CERTS` to name that file already |
| `--allow-http` | Plain HTTP to a host that is not loopback |
| `--skip-users` | Leaves people out. Groups are still created |
| `--skip-groups` | Leaves groups out |
| `--skip-uma` | Leaves the UMA grant, the protection API and `uma.enabled` out. A bearer-only client is then recorded with no secret |
| `--skip-authorization` | Leaves permissions and authorization policies out. Realm and client roles are still copied |
| `--skip-disabled` | Leaves a disabled Keycloak client out |
| `--keep-going` | Continues after a step fails |
| `--help` | Prints the usage and exits 0 |

`--skip-users` and `--skip-groups` on `apply --plan` do nothing to a
plan already written. Set them on `plan`, or on `apply --realm`, which
builds the plan in that run.

## Exit status

| Status | When |
|---|---|
| 0 | The plan was written, or every step succeeded, or `--help` |
| 1 | A step failed, the export or the plan could not be read, `--realm` was missing, `--base` was missing, the secret file was missing, or `--ca-file` does not match `NODE_EXTRA_CA_CERTS` |
| 2 | The command is missing or unknown, or a flag that needs a value was given none |

## Related

[Applications](applications.md) is the object a Keycloak client becomes.
[Configuring OAuth 2.0 grants](configure-oauth2-grants.md),
[Configuring OpenID Connect flows](configure-oidc-flows.md) and
[Configuring SAML](configure-saml.md) are the fields the plan fills in.
[User-Managed Access](uma.md) is the protection API the tool calls.
[SCIM](scim.md) is how the people and groups are written.
[Management API](management-api.md) is the token apply uses.
[Trust realms](trust-realms.md) is `--sts-realm`.
[Transaction replay protection](transactions.md) is the identifier on a
new secret and on a role membership.
[Two-person approval](admin-console.md#two-person-approval) is a step
the terminal marks `pend`.
