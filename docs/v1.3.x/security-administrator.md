---
title: Security Administrator
---

# The Security Administrator

The **Security Administrator** is a built-in console role. It is the only
role that may change the security policies of a realm. **Admin Write**
cannot, so managing security can be one person's job while administering
the service is another's.

## What only a Security Administrator may do

* **Save, reset or act on a policy** on **Directory → Policies**: the
  password, authentication, service-account, passkey, locale, attribute and
  post-login activity policies, and any policy kind added later.
* **Name a policy** on an application, a group or a person (an application's
  `appPasswordPolicy`, a group's `stsPasswordPolicy`, a service account's
  `stsServiceAccountPolicy` and the rest). A form that posts the reference
  unchanged is not a change, so Admin Write can still save an application's
  or a person's other fields.
* **Grant or revoke the Security Administrator role**, by any door: the
  **Admin roles** page, `POST /admin-api/rbac/grant`, the `SECURITY_ADMIN`
  role on **Directory → Roles**, the `cn=security-admin` group, and the
  `admin.securityGroup` setting that names that group.
* **Act on the account of a person who holds the role**: reset or set their
  password, disable or delete them, clear a second factor, or issue a
  certificate in their name. Without this, somebody with Admin Write could
  reset a Security Administrator's password and sign in as them.
* **Change what an application that holds the role authenticates with**, such
  as `sts-api-client`: make, rotate, show or remove its secrets, issue or
  revoke its certificates, change its keys, its authentication methods or its
  `client_id`, or create or delete its entry. The rest of its entry stays with
  Admin Write.
* **Say what an [AI agent](agents.md#agent-risk) nobody has scored counts as**:
  `agents.unassessedRisk`, and one agent's own with `setUnassessedRisk`. Over
  LDAP, `stsAgentUnassessedRisk`, `stsAgentApprovalPolicy`,
  `stsAgentCompromised` and `stsAgentOnwardOnly` need the role in every mode.
* **Say whether a person may delegate to an agent directly** with
  `setOnwardOnly` ([onward only](agent-delegation.md#an-agent-that-takes-delegations-only-from-another-agent)).
  Marking an agent revokes every direct delegation to it, and taking the mark
  off lets people delegate to the agent again, so it is not Admin Write's
  either. Over SCIM the Agent resource's `onwardOnly` is the same act.
* **Register a version of an agent's
  [schemas](agents.md#what-a-request-must-hold)** with `registerSchema`. Nobody
  changes or removes one, whatever their role.
* **Take the mark off a [compromised agent](agents.md#a-compromised-agent)**.
  Admin Write puts one on.

* **Create, change, enable, disable, rename or delete an XACML policy that
  decides [standing approvals](agent-approvals.md#the-policy)**: the entry
  named `agent-approval`, and any entry that sets their limits, which is what
  an agent can name. What counts is the entry before the change and after it.

All other XACML policies, fine-grained authorization, AuthZEN and delegation
policy are not on this list. They stay with Admin Write.

The role **implies Admin Read and not Admin Write**: a Security Administrator
can see every console page and change only the things above.

## Who holds it

* **The default realm's bootstrap administrator** (`admin`) holds it. That
  account is the global administrator, so it is the global Security
  Administrator, over every realm.
* **A trust realm's own bootstrap administrator does not.** A realm's
  Security Administrator is granted explicitly, by a global Security
  Administrator or by one already in that realm, and is confined to that
  realm, as every realm administrator is.
* **On an existing deployment**, the first start with this version creates
  `cn=security-admin` with the bootstrap administrator in it, and nobody
  else. Members of Admin Write are not copied. If the group already exists,
  it is left alone, even when it is empty.
* **`sts-api-client`**, the management API's machine client, is a member of
  `SECURITY_ADMIN`, so a script that saves policies keeps working. Take it out
  on **Directory → Roles** if no machine should.

## Giving the role to somebody who is not an administrator

1. Sign in to the console as a Security Administrator (on a new service,
   the bootstrap administrator).
2. On **Admin roles** (`/admin/rbac`), grant **Security Administrator** to
   the person. Do not grant them Admin Write.
3. They sign in to the console and see every page. They can save policies
   and nothing else.
4. If you want the bootstrap administrator out of the role, revoke it there
   too, once somebody else holds it.

**A Security Administrator adds and removes other Security
Administrators** in their own realm (a global one in any realm). They do not
need Admin Write for this, and somebody with Admin Write but not this role
cannot do it. An owner of the `cn=security-admin` group cannot do it either.
Each grant and each revoke is audited as `admin.role.change`, which names
who made it. **The realm's last Security Administrator can never be
removed**, by anybody and through any door (`STS-ADMIN-1135`). That covers
a revoke, a `cn=security-admin` change or delete over LDAP or SCIM, and
deleting the last holder's own entry. An LDAP client is answered
`constraintViolation`, and a SCIM client `400` with `scimType`
`mutability`. Grant the role to somebody else first. If two removals would
together take out the last two, only one of them is made. The other is
refused, with `STS-ADMIN-1136` when it came from the same roster at the
same moment, and can be retried a few seconds later.

**Nor can they close their own account.** Where people may ask in the user
portal for their account to be deleted (`selfService.accountDeletion`), the
last Security Administrator who can sign in is refused, and nothing is
changed. Grant the role to somebody else first. A holder whose account is
disabled does not count as somebody who is left.

Where [two-person approval](admin-console.md#two-person-approval)
(`admin.dualControl`) is on in the realm, a grant of the role, and a revoke
that would leave fewer than two holders, waits for a second, different
administrator with the same authority to approve it.

The same with the management API:

```bash
curl -X POST "$BASE/admin-api/rbac/grant" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"username": "sec-officer", "role": "security"}'
```

`$TOKEN` must carry `admin:security`.

## The management API

A security change takes the scope **`admin:security`** instead of
`admin:write`, and its subject must hold `SECURITY_ADMIN`:

* a person is issued `admin:security` only while they hold the role on the
  realm's roster;
* an application is issued it only while it is a member of `SECURITY_ADMIN`.

A request without it is refused **403** and recorded as `STS-API-0138`. This
is checked by the API itself, not only by the access-control policy, so
turning `xacml.enforceAccess` off does not open it. Ask for the scope as
well as the others:

```bash
curl -u "sts-api-client:$SECRET" "$BASE/oauth2/token" \
  -d grant_type=client_credentials \
  -d 'scope=admin:read admin:write admin:security' \
  -d "resource=$BASE/admin-api"
```

**A deployment whose clients were seeded before this version** has
`sts-api-client` and `sts-admin-console` entries without a delegated
permission grant of `admin:security`: give each one
`urn:sts:admin-api:admin:security` (**Applications →** the client **→
Permissions**, or `POST /admin-api/permissions/grant-permission`), or the
console cannot save a policy even for a Security Administrator.

## The directory and SCIM

In product mode an LDAP write needs the role when it is under a
Directory → Policies container, is the `cn=security-admin` group, writes a
policy reference attribute, writes a `memberOf` naming that group, or is the
entry of a person who holds the role (`STS-LDAP-0203`). In every mode it needs
the role when it adds, changes, renames or deletes an entry under
`ou=policies` that decides standing approvals. A SCIM write of the
group, or of the User of a person who holds the role, needs it too
(`STS-SCIM-0086`).

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `admin.securityGroup` | `security-admin` | The cn of the role's group. Changing or resetting it is itself a Security Administrator's change, and so is a reset of every setting where it has been changed. |
