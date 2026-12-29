---
title: "SCIM 2.0: SCIM servers and SCIM clients, in one video"
---

# SCIM 2.0: SCIM servers and SCIM clients

A narrated video. iya-sts is both ends of [SCIM 2.0](scim.md): every realm has a **SCIM service provider** at `/scim/v2`, which any SCIM client can provision into, and can run **outbound SCIM clients**, which push the realm's people and groups to any SCIM 2.0 service provider. The video puts both ends on one screen by using two [trust realms](trust-realms.md) of one service: **acme** runs the client, and **partner** is the service provider it pushes to. Nothing in it depends on the peer being iya-sts, except where the page says so below. iya-sts runs in **product mode**, and everything is done on the admin console.

What the video shows:

* **partner** defining the custom attribute `costCenter`, which it must do before it will accept one, its application for acme's client, and `scim.protectAdministrators`, on by default;
* **acme** creating two people with a cost center, `jdoe` in the group `engineering` and `msmith` in no group, then adding the SCIM client, testing the connection, reconciling and sending;
* what acme **kept out**: its own administrators and the groups that confer a role, which no client ever pushes;
* **partner** after the push: both people, the **group membership**, the **custom attribute**, and its own `admin-write` group untouched.

* TOC
{:toc}

## The video

* **Video:** [SCIM 2.0: SCIM servers and SCIM clients](https://www.youtube.com/watch?v=oPiI-15koU0) (3 min 52 s)

  {% include video.html file="scim-servers-and-clients.mp4" length="3 min 52 s" %}
  [Watch on YouTube](https://www.youtube.com/watch?v=oPiI-15koU0)

## The setup

**Two realms.** `acme` (the source, with the SCIM client) and `partner` (the target, with the service provider at `/realm/partner/scim/v2`). Either end could be another product: the client speaks RFC 7644 to any service provider, and `/scim/v2` takes any client that brings one of the [six credentials](scim.md#authentication-all-six-schemes-of-rfc-7644-section-2).

**Dialling its own address.** Both realms are on one service, so the client dials the service itself. Product mode refuses a dial to a loopback address unless `security.outboundAllowedHosts` admits it, and for the recording it held `localhost,loopback` ([Configuration](configuration.md)). Against a real service provider this step is not needed, but its host must be one the setting admits.

**partner's application for the client.** `acme-scim`, a confidential client (`client_secret_basic`) with the `client_credentials` grant and the scopes `scim:read` and `scim:write`, and a client secret. The client asks partner's token endpoint for a token with it ([Authenticating to the service provider](scim.md#authenticating-to-the-service-provider)).

**The custom attribute.** `costCenter`, a single-valued string, on **Directory → Policies → Attribute policy → Custom attributes**, defined in BOTH realms under the same name (partner's on camera). **The target must define it**: a realm publishes in its `CustomAttributes` extension only the attributes it defines, and the client sends only those ([What the client sends](scim.md#what-the-client-sends-rfc-7643-and-rfc-7644)). A service provider that is not iya-sts gets the custom attributes only if its `/ResourceTypes` lists that extension for User.

**acme's administrator.** `acmeadmin`, who holds **Admin Write** in acme, so that there is an administrator for the client to keep out.

**The client.** On acme, **Protocols → SCIM → Clients**:

| Field | Value |
|---|---|
| Base URL | partner's `/realm/partner/scim/v2`, at the service's own address |
| Authentication | OAuth 2.0: partner's token endpoint, `acme-scim` and its secret, scope `scim:read scim:write` |
| CA certificates | the service's Root, which signed the listener's certificate |
| Scope | `all`: every person in the realm |
| Groups | `member-groups`: every group with a person in scope |
| Deprovisioning | `deactivate` |

A client added after the people exist pushes nothing until **Reconcile now**, which queues everyone in scope; **Send now** then delivers without waiting for the scheduler ([Reconciliation](scim.md#reconciliation)). [Configuring SCIM 2.0](configure-scim.md) has the same steps as `/admin-api` calls.

## What the audit log records

| Action | Where | When |
|---|---|---|
| `scim-client.change` | acme | the client was added |
| `scim-client.reconcile` | acme | a reconciliation, with what it queued |
| `scim-client.delivery` | acme | each delivery that finished, or became a dead letter |
| `scim-client.kept-out` | acme | an administrator or a role group was kept out (`STS-SCIMC-0037`), once per change of the decision |
| `user.create`, `group.create` | partner | a person or group created over SCIM, naming SCIM as the protocol |
| `user.update`, `group.update` | partner | a replace or a `PATCH` over SCIM, such as a group's members |

A write `scim.protectAdministrators` refuses is answered `403` and recorded under `STS-SCIM-0091`; a client that sent it holds the delivery as a dead letter ([Administrators are not written over SCIM](scim.md#administrators-are-not-written-over-scim)). The rows are on the console's audit log of each realm, and through `GET /admin-api/audit`.

## The shots

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | SCIM 2.0 · SCIM servers and SCIM clients | SCIM in iya STS: one realm pushes its people and groups to another, as a SCIM client and a SCIM service provider. We will replicate two people and a group, a custom attribute, and show that administrators and built-in groups are never replicated. |
| 2 | Administrator — iya-sts admin console | One iya STS, two trust realms: acme pushes, partner receives | One iya STS instance with two trust realms. Acme holds the people and groups, and runs a SCIM client. Partner is the SCIM service provider it pushes to. First, the target: partner. |
| 3 | Administrator — iya-sts admin console | REQUIRED: partner must define the custom attribute, or it will not accept it | This step is required. Partner only accepts the custom attributes it defines itself. So, under Policies, Attribute policy, Custom attributes, partner defines cost center, with the same name acme uses. |
| 4 | Administrator — iya-sts admin console | partner's application acme-scim: client credentials, scim:read and scim:write | Partner registered one application for acme's client, acme scim. It authenticates with client credentials, and holds the scopes SCIM read and SCIM write. |
| 5 | Administrator — iya-sts admin console | scim.protectAdministrators: on by default — no SCIM write to administrators or role groups | And on partner's SCIM server, protect administrators is on, the default. No SCIM caller may write partner's administrators, or any group that confers one of iya STS's roles. |
| 6 | Administrator — iya-sts admin console | acme: the source realm, with the same custom attribute | Now the source, acme. It defines cost center too. |
| 7 | Administrator — iya-sts admin console | jdoe, with a cost center | Two people. Jane Doe, user name J doe, with cost center C C forty-four ten. |
| 8 | Administrator — iya-sts admin console | msmith, with a cost center, and in no group | And Mark Smith, M smith, cost center C C twenty-two oh one. He will stay in no group. |
| 9 | Administrator — iya-sts admin console | The group engineering, with jdoe as its member | The group engineering, with J doe as its only member. |
| 10 | Administrator — iya-sts admin console | acme's own administrator: acmeadmin holds Admin Write in acme | Acme also has an administrator of its own: acme admin, who holds Admin Write in acme. Administrators are protected: watch what happens to him. |
| 11 | Administrator — iya-sts admin console | The SCIM client: partner's /scim/v2, OAuth client credentials, the instance's Root | Now the client. Under Protocols, SCIM, Clients: partner's SCIM base URL, OAuth with partner's token endpoint, the acme scim client and its secret, the scopes, and the Root certificate to trust. Everyone in scope is pushed, with the groups they are members of. |
| 12 | Administrator — iya-sts admin console | Test the connection: partner advertises the custom attribute costCenter | Test the connection. The client reads partner's discovery documents, and partner advertises its custom attributes extension, with cost center in it. |
| 13 | Administrator — iya-sts admin console | Reconcile now, then Send now: the people and groups in scope are pushed | Reconcile queues everyone in scope, and send now delivers. Users are created at partner with POST, and the group follows with its members. |
| 14 | Administrator — iya-sts admin console | Kept out at the source: acme's administrators, and the groups that confer a role | And what was not pushed. Acme admin, who holds a console role, and acme's bootstrap administrator are kept out. So are admin read and admin write, the groups that confer roles. The client never sends them, whatever its scope says. |
| 15 | Administrator — iya-sts admin console | partner: jdoe and msmith arrived; acmeadmin did not | Back in partner. J doe and M smith arrived. Acme admin did not. The other account here is partner's own administrator. |
| 16 | Administrator — iya-sts admin console | The custom attribute replicated: jdoe's cost center at partner is CC-4410 | J doe's custom attributes at partner: cost center C C forty-four ten. The custom attribute replicated. |
| 17 | Administrator — iya-sts admin console | The membership survived replication: engineering, with jdoe | And the group engineering is here, with J doe as its member. The group membership survived replication. M smith is in no group, as at acme. |
| 18 | Administrator — iya-sts admin console | partner's admin-write is untouched: only partner's own administrator | Partner's own admin write group is untouched: only partner's administrator is in it. Had anything tried to write it over SCIM, partner would have refused, because protect administrators is on. |
| 19 | Closing card | People, memberships and custom attributes replicate; administrators and role groups never do | People, group memberships and custom attributes replicate, once the target defines the attribute. Administrators and the groups that confer roles never leave the source, and the target refuses SCIM writes to its own, by default. |

## How it was made

The tools, and how the recording, the narration and the captions were put together, are on [How the videos are made](how-the-videos-are-made.md#scim-video).

## Related

* [SCIM](scim.md) and [Configuring SCIM 2.0](configure-scim.md)
* [The outbound SCIM client](scim.md#the-outbound-scim-client): who is pushed, what is sent, retries and dead letters
* [Administrators are not written over SCIM](scim.md#administrators-are-not-written-over-scim)
* [The realm's custom attributes](scim.md#the-realms-custom-attributes)
* [Trust realms](trust-realms.md)
* [LDAP](ldap.md): the directory SCIM writes into
