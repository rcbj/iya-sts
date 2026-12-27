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

## What is copied

Keycloak records both OAuth and OpenID Connect clients as
`openid-connect`. A client that runs a user-facing flow, or that asks
for the `openid` scope, becomes an OAuth application and an OpenID
Connect application. A bearer-only resource server becomes an OAuth
application only. When UMA is included, that same client also becomes a
UMA resource server and stays confidential, because a protection token
is `client_credentials` and a public client cannot take one.

A SAML client becomes a SAML 2.0 application. The entity id, assertion
consumer URLs, logout URLs and the NameID format are copied. A format
the tool does not recognize is left out and named in a warning.

Authorization Services become permissions on the application and roles
that hold those permissions. They do not become fine-grained
authorization policies and they do not become XACML. A scope granted on
one Keycloak resource is granted for the application. Decision
strategies are not copied. A JavaScript, regular-expression or time
policy is skipped. A role, group, user or client policy becomes a role
and the memberships that policy named.

UMA resources are registered after `uma.enabled` is turned on. The
protection API stores the name, the type, the description and the
scopes. It does not store a resource's URIs. The application is made a
resource server and is set to own what it registers. Owner-managed
access in Keycloak is not a person's ownership here: the application
still owns the resource. Applying the plan a second time registers
those resources again, so delete the earlier ones first.

People and groups are written over SCIM. A person placed in a nested
group is also placed in each ancestor, because a role held by a group
is not walked into its children. Passwords, one-time passwords, sessions
and federated identities are not credentials this directory stores.
People need a new password. A Keycloak service-account user is not
created as a person. Its roles are granted to the application.

## What is left out

Protocol mappers are not translated. A redirect URI or a web origin that
contains `*` is not written, because a redirect here is an exact match.
`+` in the web origins becomes the origins of the redirects that were
kept. A public client's secret is not copied. A confidential client
whose export has no secret is given a new one, and that value is
printed once.

These Keycloak clients are skipped: `account`, `account-console`,
`admin-cli`, `broker`, `realm-management` and
`security-admin-console`. Keycloak's `offline_access`,
`uma_authorization` and `default-roles-*` roles are not created. A role
this service already reserves, such as `ADMIN_READ`, is not created
either. A disabled Keycloak client is created enabled, because an
application has no disabled flag. `--skip-disabled` leaves it out.

The device, CIBA and UMA ticket grants are stored as the URNs the
directory's closed set names. An empty grant list would restrict
nothing, so every OAuth client is given an explicit list.

## How to run it

Plan, without connecting:

```
node utilities/keycloak_migrate.js plan \
  --realm realm-export.json --out plan.json
```

Separate user and group files, when the realm export does not carry
them, are `--users` and `--groups`. With no `--out`, the plan is
written to standard output and the warnings to standard error.

The plan file contains client secrets copied from the export. Protect
the file.

Apply it:

```
node utilities/keycloak_migrate.js apply --plan plan.json \
  --base https://localhost:8081 \
  --client-secret-file app.secret
```

`apply --realm realm-export.json` plans and then applies. `--dry-run`
prints the plan and does not take a token. `--keep-going` continues
after a step fails. An identifier that already exists is skipped. A
change that waits for a second administrator, HTTP 202, is reported
and the tool continues.

`--sts-realm acme` prefixes every URL with `/realm/acme`. That is the
iya-sts realm. It is not the Keycloak realm's name.

The client, `sts-api-client` unless `--client-id` or `CLIENT_ID` says
otherwise, needs `admin:read` and `admin:write` on `/admin-api`. When
people or groups are included it also needs `scim:write` on
`/scim/v2`. The management token is not sent to SCIM. A second apply
that adds members to a group that already exists also needs that
client to hold `ADMIN_WRITE`.

Product mode redeems an `Iya-Transaction-ID` on regenerate-secret and
on add-member. The tool requests one identifier per call.

Plain HTTP is accepted for a loopback address. Any other host needs
`--allow-http`. There is no switch that turns certificate checking
off. Trust a private certificate by starting Node with
`NODE_EXTRA_CA_CERTS` set to that file. `--ca-file` refuses to
continue unless the process was already started that way.

`--skip-users`, `--skip-groups`, `--skip-uma` and
`--skip-authorization` each leave that part out.
`--skip-authorization` still copies the realm and client roles that
people and groups hold. It does not define permissions or translate
policies. `--skip-uma` does not call the protection API and does not
add the UMA ticket grant. A bearer-only client is kept confidential
only when UMA registration is included.

`tests/keycloak_migrate.js` checks the plan in process. It does not
run the tool against a service.
