---
title: "Cross-domain agent delegation"
---

# Cross-domain agent delegation

An assistant works for a person who signs in at one organization, and has to
use an application that trusts another authorization server. This page is how
Iya-STS lets it do that: which agent acts, for whom, how far the work may
travel, and how it is stopped.

**Cross-domain agent delegation is Iya-STS's name for a use case, and for the
set of specifications that serve it. It is not a standard, and nothing on the
wire carries the name.** It is one of
[the kinds of agent delegation](agent-identity.md#the-kinds-of-agent-delegation),
and has three forms:

| Form | When | Carried by |
|---|---|---|
| Direct | Both authorization servers trust the person's identity provider | An ID-JAG |
| [Continued](#work-that-goes-on) | A service that was called goes on to a further authorization server | An identity continuation assertion, and then a new ID-JAG |
| [Chained](#no-identity-provider-in-common) | The two servers share no identity provider | The JWT authorization grant of RFC 10092 |

These names are easy to mix up:

| Name | What it is |
|---|---|
| ID-JAG | One grant: an assertion about a person, issued by their identity provider for one other authorization server, which exchanges it for its own access token |
| Cross-App Access | The pattern an ID-JAG is used in: one application reaches another through the identity provider both trust |
| Cross-domain agent delegation | The use case, in any of its forms. It starts from an ID-JAG or an RFC 10092 grant, and adds what an agent needs that those leave open: who is acting, work that goes on to a further service, which issuers to believe, and taking it all back |

An ID-JAG alone is enough where an application acts for the person who is
using it. Add the rest where an agent acts, and especially where one agent
calls the next.

## The parts

Each part is a draft, and each but the first is off until you turn it on.
Where a setting names a revision, both sides have to follow the same one.

| Part | Specification | Turned on by |
|---|---|---|
| The assertion | [Identity Assertion JWT Authorization Grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/), revision 06 | A client's `oauthIdentityAssertionAudience`, and an authorization server's `resource_authorization` |
| The agent's key | The same, with DPoP (RFC 9449) or mutual TLS (RFC 8705) | `oauth2.identityAssertionBinding`, required in product mode |
| Which agent acts | [OAuth Actor Profile for Delegation](https://datatracker.ietf.org/doc/draft-ietf-oauth-actor-profile/), revision 00 | `oauth2.actorProfile` |
| Work that goes on | [Identity Continuation Assertion](https://datatracker.ietf.org/doc/draft-mcguinness-oauth-id-continuation-assertion/), revision 02 | `oauth2.identityContinuation` |
| Which issuers are believed | [Trust Framework for JWT Authorization Grants](https://datatracker.ietf.org/doc/draft-mcguinness-oauth-id-assertion-framework/), revision 01 | `oauth2.identityAssertionTrustPolicy` |
| Taking it back | Shared Signals and CAEP | A federation relationship that receives signals |

How an assertion is asked for and redeemed is in
[Agent tokens](agent-tokens.md). Every setting is in
[Configuration](configuration.md).

## The agent's key

An assertion that is bound to no key is worth something to whoever finds it.
So a client proves a key when it asks, the assertion names that key, and only
that key redeems it.

`oauth2.identityAssertionBinding` has three values:

| Value | A request with no key | An assertion that names none |
|---|---|---|
| `required` | Refused | Refused |
| `optional` | Issued unbound | Redeemed |
| `auto`, the default | As `required` in product mode, as `optional` in development | The same |

Choose `optional` in a realm that has to work with a partner whose assertions
name no key. An assertion that does name one is always held to it.

## Who may be asked for

At the identity provider, the named or default authorization server that
issues may keep a record for each authorization server it issues for, in
`identity_assertion_targets`. The record says what that server knows this
realm's clients and people as, which claims it is told, how recent the
sign-in has to be, and what may follow. A server without a record is issued
for on the client's `oauthIdentityAssertionAudience` alone.

A SAML application can take part too. Its client exchanges the assertion of
the sign-in for a refresh token (`requested_token_type`
`urn:ietf:params:oauth:token-type:refresh_token`), and that refresh token for
identity assertions.

## Which agent acts

With `oauth2.actorProfile` on, an agent sends an `actor_token` that says who it
is, and the assertion carries it in `act`. Where one agent was called by
another, the earlier ones are inside it. The authorization server that
redeems the assertion checks the chain and puts the same actors in its access
token, so the API sees the person and every agent between. A
[Transaction Token](agent-tokens.md#transaction-tokens) made from that token
names them too, with the service that asked for it outermost.

The two servers know the agent by different names. At the one that redeems,
give the agent a `workload` credential with the first server's issuer and the
`sub` it puts in `act` (**Agents → the agent → Credentials**). An actor that no
agent there answers to is refused.

A resource can say that it needs them: `actor_profile_required` in its
[protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728). A token
for it whose chain names an actor without `iss` and `sub` is refused.

`oauth2.actorChainDepth` limits the length, 4 unless you change it. A chain
that is too long is refused, and is never shortened.

## Work that goes on

This is continued cross-domain agent delegation. A service that is called with a person's access token sometimes has to call a
further service, at a further authorization server. It holds no sign-in of
that person's to exchange. With `oauth2.identityContinuation` on:

1. The first assertion carries a handle that means nothing to anybody but the
   identity provider.
2. The service asks the authorization server that accepted the assertion to
   attest that it did.
3. The service takes that attestation to the identity provider, which issues
   the next assertion, for the next authorization server, under the person's
   first authorization.

Turning it on permits nothing by itself. The record of an authorization server
has a `continuation` member that names the clients that may continue, the
servers they may continue to, who may attest, and the most that may be asked
for. Where an agent began the work, the person's delegation to it limits every
later step too, whoever asks, and taking the delegation back stops the work.
The next assertion never asks for more than was allowed when the work
began, nor for what the record has since taken away.

No work goes on from a token issued for one
[approved transaction](agent-approvals.md). That token is for its one operation
at its own service.

The work ends when the sign-in or the grant it began from ends, after
`oauth2.continuationLifetimeS`, or when somebody ends it.

It also ends when an application it came from has its registration withdrawn or
its entry deleted. For that, each assertion lists the client IDs of those
applications, with the ones of the steps before it. Work that has come through
more than 16 applications is refused, however long
`oauth2.actorChainDepth` allows a chain to be. By default the authorization
server that receives the assertion can read the list. To encrypt it for
servers outside the realm, set `oauthSealOriginClients` to `TRUE` on an
application: it covers every assertion issued to that application, and every
one that lists it. `oauth2.sealOriginClients` encrypts it for the whole realm.
Neither changes when the work ends.

**Directory → Agents → Continued work** lists it, with every step. End the
work, or revoke one step and those after it. The same is at
`GET /admin-api/agent-sessions/continuations`, with `/end` and `/revoke`.
Tokens another authorization server issued already stay good until they
expire, or until that server ends them.

## No identity provider in common

This is chained cross-domain agent delegation. An ID-JAG is for servers that trust the same identity provider. Where two
domains share none, a service takes the JWT authorization grant of
[RFC 10092](https://www.rfc-editor.org/rfc/rfc10092) instead, from the same
server, under the same policies:

1. The service exchanges the access token it was called with, or an ID Token or
   a refresh token of its own. It asks for `requested_token_type`
   `urn:ietf:params:oauth:token-type:jwt`, and names the other domain's
   authorization server in `audience`, or in `resource`. Its application has to
   list that server in `oauthIdentityAssertionAudience`.
2. It redeems the grant there, with `jwt-bearer`, or with `jwt-dpop` where the
   grant names its key.

The grant never has a scope the access token lacks. It lives five minutes at
most, and none is issued once the token is revoked or its session or
delegation has ended. None is issued from an access token for one
[approved transaction](agent-approvals.md) either.

Nor is one issued about a person Iya-STS never verified: `invalid_request`
(`STS-AGENT-1076`). Development mode exchanges a token from elsewhere without
verifying it, and neither what that brings nor a WS-Trust token about its
subject can become a grant or an ID-JAG.

The other server decides whom it believes. Where it is an Iya-STS, register
this server there as an assertion issuer, with `oauthAssertionIssuer` and
`oauthJwks` or `oauthJwksUri` on an application. It has to know the person by
the name in `sub`. `audienceSubject` in that server's
`identity_assertion_targets` record says which of the person's attributes that
is.

The header's `typ` is `authorization-grant+jwt`. RFC 10092 names none, and this
one keeps the grant from being taken for an ID Token.

## Which issuers are believed

An authorization server that accepts assertions lists the issuers it trusts.
That stays the default, and nothing else is believed.

With `oauth2.identityAssertionTrustPolicy` on, a server may also have a
`trustPolicy`. Every assertion has to satisfy every method it lists, those of
listed issuers as well:

* **`openid_federation`**: the issuer is a member of an OpenID Federation that
  leads to one of your trust anchors, with the trust marks you ask for.
* **`domain_authorized_issuer`**: the owner of the domain in the person's
  email address has published that this issuer may speak for it. The answer
  comes from DNS, through the resolver in `oauth2.trustPolicyResolver`, and has
  to be validated with DNSSEC.

With `openid_federation`, an `unlisted` row accepts issuers nobody wrote down.
What such an issuer may ask for is still what the person delegated to the
agent.

An email address identifies nobody by itself. It is used only where the
domain's owner authorized the issuer, or where the issuer's row lists the
domain in `domains`. Otherwise it is removed before anything reads it.

The policy is published at `/oauth2/trust-policy`, and
`grant_issuer_trust_policy_uri` in the server's metadata points to it. It says
what is asked of an issuer and never which issuers are listed. A client that
authenticates may ask about itself with `POST
/oauth2/identity-assertion-issuer` and an `issuer`: the answer says whether an
assertion of that issuer would be accepted from that client.

The policies do not cover Workload Authorization Grants, whose issuers are
always registered one by one. In product mode the resolver, the host of the
public suffix list and the hosts of the policies have to be in
`security.outboundAllowedHosts`.

## Taking it back

| What happens | What ends |
|---|---|
| The person's account is disabled at the identity provider | No more assertions name them, and work that rests on their sign-in stops |
| The person signs out, or the grant is revoked | Work that began from it goes no further |
| The partner sends a signal that a session or account ended | The tokens this server issued for that partner's assertions about the person are revoked |
| A signal blocks the relationship for the person | The same, and no further assertion of that partner is redeemed for them |
| The person's account here is disabled | No assertion is redeemed for them |
| The delegation to the agent is revoked | The agent is issued nothing more |
| An application is deleted, or its registration is withdrawn | No assertion is issued from its tokens or its SAML assertions, not even to another application given its SAML entity ID since, and its steps of a work end with everything after them |

An assertion names no session of the partner's. So a signal about one session
ends every token that rests on that partner's word about that person.
