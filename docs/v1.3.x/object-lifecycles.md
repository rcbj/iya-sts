---
title: Object lifecycles
---

# Object lifecycles

Every object in the directory is created, may change state, and may be
deleted. This page has the states of each kind, what moves an object from one
to the next, who may do that, what happens to its sessions, tokens and
delegations, and whether there is a way back. The table below each diagram
says the same as the diagram.

| Kind of object | States |
|---|---|
| [Person](#person) | not activated, enabled, disabled |
| [Self-registration](#self-registration) | pending, pending-verification, pending-approval, inactive, active, rejected |
| [Service account](#service-account) | as a person |
| [Application](#application) | seen, registered, withdrawn |
| [Agent](#agent) | pending, active, restricted, suspended, quarantined, expired, revoked, terminated |
| [Agent delegation](#agent-delegation) | active, suspended, revoked |
| [Agent platform](#agent-platform) | active, suspended |
| [Device](#device) | active, compromised |
| [Federation relationship, XACML policy, remote PEP, Kerberos trust, attribute source](#objects-that-are-switched-on-and-off) | disabled, enabled |
| [OpenID Federation subordinate](#openid-federation-subordinate) | registered, suspended, revoked |
| [Group, role and the others](#objects-with-no-state-of-their-own) | none |

**Two rules hold for all of them:**

- **An administrator with Admin Write can make every move below**, on the
  console or through the [management API](management-api.md), unless the
  object's section says otherwise. The *Who* column names the others.
- **Deleting cannot be undone.** An object created again under the same name is
  a new one and inherits nothing.

## Person

![A person starts without a credential or enabled, can be disabled and enabled again, can be disabled before the first sign-in too, and can be deleted from every state](lifecycles/person.svg)

| From | Act | To | Who, beside an administrator |
|---|---|---|---|
| not activated | activate: open the activation link and choose a credential | enabled | the person |
| not activated, enabled | disable | disabled | the person, by asking for their account to be deleted; a SCIM client; a federation partner's settings, when the person has been idle |
| disabled | enable | enabled, or not activated if there is no credential | a SCIM client |
| enabled | remove the password, when there is no other credential | not activated | |
| any | delete | deleted | a SCIM client; the retention job, after the person asked |

- **Disabled:** every door refuses the person. Their sessions, tokens and
  Kerberos tickets are ended at once. The agents they sponsor are suspended,
  and so is every delegation that names them as sponsor.
- **Enabled again:** the person can sign in. Nothing that was ended comes back.
  Agents and delegations stay suspended until somebody resumes each one.
- **Deleted:** everything a disable ends is ended, their certificates are
  revoked, and their devices are removed.

More: [People](people.md), [Deleting a person](admin-console.md#deleting-a-person).

## Self-registration

A person who registers themselves has a second state beside the one above. Only
**active** lets them sign in.

![A registration waits for its address, for an approval or for both, and then becomes active or is rejected](lifecycles/registration.svg)

| From | Act | To | Who |
|---|---|---|---|
| pending | verify the address | pending-approval | the person |
| pending | approve | pending-verification | an administrator |
| pending, when the other check was met before | verify the address or approve | active | the person or an administrator |
| pending-verification | verify the address | active | the person |
| pending-approval, inactive | approve | active | an administrator |
| pending, pending-verification, pending-approval, inactive | reject | rejected | an administrator |

**The first state depends on the realm's settings.** With both checks on it is
pending. With one it is pending-verification or pending-approval. With neither
it is what `selfService.defaultAccountStatus` says: active or inactive.

**A registration nobody verifies is deleted.** A job removes a pending or
pending-verification registration that is older than
`selfService.registrationExpiration`. A rejected one stays until it is deleted,
and cannot be approved later.

More: [Self-registration](self-registration.md).

## Service account

A service account is a person entry with a flag, so it has the states of a
[person](#person). Two things differ. **The flag cannot be taken off again**:
a service account never becomes a person. And its password is replaced by a
[rotation](service-accounts.md#rotation) and not by its holder.

More: [Service accounts](service-accounts.md).

## Application

![An application is seen or registered, its registration can be withdrawn and made again, and it can be deleted from every state](lifecycles/application.svg)

| From | Act | To | Who, beside an administrator |
|---|---|---|---|
| seen, withdrawn | register | registered | the client, when it registers through OpenID Federation. An administrator cannot: delete the entry and create it again |
| registered | withdraw a dynamic registration | withdrawn | the client, with its registration access token (RFC 7592) |
| any | delete | deleted | the service, when a registration through OpenID Federation has ended |

- **Seen:** in development mode this service records a client it has never
  heard of. In product mode only a registered application is served.
- **Withdrawn:** the client secret and the registration access token are
  removed. The entry, its history and its redirect URIs stay. In product mode
  a client that registered itself (RFC 7591) gets no further token. One it
  already has ends with its own lifetime.
- **Registered again:** the client has the same entry, so its history, its
  redirect URIs and what people consented to are there again, and a refresh
  token that has not expired works again. The old client secret and the old
  registration access token do not come back: the new registration has its own.
  RFC 7591 gives every registration a new client ID, so only a client of an
  OpenID Federation, whose ID is its own address, registers again as the same
  application.
- **Deleted:** the application's GNAP grants are ended. Its fine-grained
  authorization policy is disabled and kept for audit. The applications that
  are part of this service cannot be deleted.

More: [Applications](applications.md).

## Agent

![An agent starts pending, is activated, can be restricted, suspended and quarantined and brought back, and ends expired, revoked or terminated](lifecycles/agent.svg)

| From | Act | To | Who, beside an administrator |
|---|---|---|---|
| pending | activate | active | the owner, an operator |
| active | restrict | restricted | the owner, an operator |
| restricted | unrestrict | active | the owner, an operator |
| active, restricted | suspend | suspended | the owner, an operator; the service, for a pause rule, a drill, a reported compromise or a sponsor who left |
| suspended | resume | active, or restricted if it was that before | the owner, an operator |
| active, restricted, suspended | quarantine | quarantined | the owner, an operator; the service, for a pause rule |
| quarantined | release | suspended | nobody |
| pending, active, restricted, suspended | expire, revoke, terminate | expired, revoked, terminated | the owner, an operator |
| quarantined | expire, revoke, terminate | expired, revoked, terminated | nobody |
| expired | revoke, terminate | revoked, terminated | the owner, an operator |
| revoked | terminate | terminated | the owner, an operator |

| State | Is it issued tokens? | Its credentials | Its delegations |
|---|---|---|---|
| pending | no | as they are | can be made, cannot be used |
| active | yes | as they are | as they are |
| restricted | yes, and it cannot delegate further | as they are | as they are |
| suspended, quarantined, expired | no | suspended | suspended |
| revoked, terminated | no | revoked | revoked, with every one below them |

**Only an administrator moves an agent that is in quarantine**, whichever way
it goes. What an owner and an operator may do is a
[policy](agents.md#who-may-administer-an-agent-is-a-policy) that a realm can
change.

**A resume does not resume the delegations.** Resume each one that should work
again.

**Two dates change what a reader sees and not what is stored.** Before its
start date an agent is shown as pending. After its expiry date a pending,
active or restricted agent is shown as expired. In both cases every use is
refused. Changing the date changes what is shown.

**Expired, revoked and terminated are final.** No act makes such an agent
active again, and its entry is kept. An ended agent can only go forward, from
expired to revoked to terminated: an act that would record a weaker end is
refused, so a terminated agent is never shown as merely expired. The act that
ended an agent can be repeated, which finishes one that answered 503.

More: [Agents](agents.md#lifecycle),
[Governance of agents](agent-governance.md).

## Agent delegation

![A delegation is active or suspended, and ends revoked](lifecycles/delegation.svg)

| From | Act | To | Who, beside an administrator |
|---|---|---|---|
| active | suspend | suspended | the delegator; the agent's suspension; the sponsor's departure |
| suspended | resume | active | the delegator, if they suspended it themselves |
| active, suspended | revoke | revoked | the delegator; the agent's revocation |

**A delegation past its expiry is refused**, whatever its state, and cannot be
resumed. **One delegation between the same two parties decides at a time**:
another that is still active is not used. A new delegation between the two
takes the place of a revoked one, whose entry is removed. Revoking one revokes
every delegation made under it and ends the sessions opened on them. A token already issued is not recalled: it ends with
its own short lifetime, and introspection answers that it is not active.

More: [Agent delegation](agent-delegation.md).

## Agent platform

The registration of a platform whose agents this service accepts. Only a
[Security Administrator](security-administrator.md) changes one.

![A platform registration is active or suspended, and can be removed](lifecycles/platform.svg)

| From | Act | To |
|---|---|---|
| active | suspend | suspended |
| suspended | resume | active |
| active, suspended | remove | deleted |

While it is suspended, nothing the platform issued is accepted.

## Device

![A device is active or compromised, can be restored, and can be removed](lifecycles/device.svg)

| From | Act | To | Who, beside an administrator |
|---|---|---|---|
| active | mark compromised | compromised | |
| compromised | restore | active | |
| active, compromised | remove | deleted | the owner |

- **Compromised:** the sessions, tokens and grants that rest on the device are
  ended and its certificates are revoked. The device stays in the register.
- **Restored:** its risk level goes back to what it was. Nothing revoked comes
  back.
- **Removed:** its sessions are ended and its certificates are revoked.

A device also has a compliance: `compliant`, `not-compliant` or `unknown`. It
changes apart from the state above, and policy decides what it means.

More: [Devices](devices.md#a-compromised-or-removed-device).

## Objects that are switched on and off

![An object is disabled or enabled, moves between the two, and can be deleted from both](lifecycles/switched.svg)

| Object | First state | While it is disabled |
|---|---|---|
| Federation relationship | disabled | nobody can sign in through it |
| XACML policy | what was chosen when it was added | it stays in the repository and is not evaluated |
| Remote PEP | enabled | it is not told about changes. **It does not stop enforcing** |
| Kerberos trust | enabled | nobody is referred to that realm and no ticket of it is accepted. Its keys are kept |
| Attribute source | enabled | nothing is read from it. What it wrote stays on people's entries |

More: [Federation](federation.md), [XACML](xacml.md),
[The remote PEP](remote-pep.md), [Kerberos](kerberos.md),
[Attribute sources](attribute-sources.md).

## OpenID Federation subordinate

![A subordinate is registered or suspended, can be revoked, and can be registered again](lifecycles/subordinate.svg)

| From | Act | To |
|---|---|---|
| registered | suspend | suspended |
| suspended | reinstate | registered |
| registered, suspended | revoke | revoked |
| revoked | register | registered |

While it is suspended or revoked, the realm does not vouch for it. Its history
is kept for good, and goes on when a revoked one is registered again. It has to
be given its keys and its policy anew. A realm beneath the default realm is registered when it is
created and revoked when it is deleted.

More: [OpenID Federation](oidfed.md#subordinate-history-suspension-and-revocation).

## Objects with no state of their own

![An object is in the directory until it is deleted](lifecycles/kept.svg)

These have no state. They count from the moment they are stored, and a change
counts from the next request that reads them.

| Object | When it is deleted |
|---|---|
| Group | its members stay. Whatever named the group stops applying to them |
| Role | nobody holds it any more. The policy of a [dynamic role](dynamic-roles.md) goes with it |
| Password, authentication, passkey, locale, post-login, attribute and service-account policy | refused while something still names the policy, for the kinds that check it. See [Policies](policies.md#writing-and-deleting) |
| Truststore, trust anchor, signer trust anchor | what chained to it is not trusted any more. See [Truststores](truststores.md) |
| Claims provider | nothing is read from it any more |
| Secret destination | no secret is pushed to it any more |
| Remote PEP cluster | its members go back to their own settings |
| SPIFFE registration entry | the workload gets no new SVID. One it already has is valid until it expires. See [SPIFFE](spiffe.md#spiffecredentialstatus-is-not-a-revocation) |
