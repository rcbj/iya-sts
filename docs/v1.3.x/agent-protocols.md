---
title: "Agent identity: supported protocols"
---

# Agent identity: supported protocols

> **Draft for 1.3.0**, which is not released yet, so details can still change.

This page lists every protocol and specification that the agent identity
features of Iya-STS use, and the ones that are named for agents and are not
implemented. Each row gives the specification and its version, the body that
publishes it, what Iya-STS does with it, how much of it is supported, and the
page that covers it.

**A support level is not a claim of full conformance.** It starts with
**full**, **partial** or **minimal** and says what is missing. **Not yet**
means the work is planned or under way and is not in this release. **Not
supported** means Iya-STS does not implement it. The coverage notes of a
running service are the live record: the console shows them at
`/admin/sts-metadata`, and a program reads them from
`GET /admin-api/sts-metadata` ([Specifications](specifications.md)). Many of
these specifications are drafts. A draft may change between revisions, and
the row names the revision Iya-STS follows.

## Delegation and tokens

| Specification | Body | What Iya-STS does with it | Support | Covered in |
|---|---|---|---|---|
| [OAuth 2.0 Token Exchange (RFC 8693)](https://www.rfc-editor.org/rfc/rfc8693) | IETF | Issues an agent's tokens on a delegation, and a downstream delegation actor's token for the next party, such as one tool. The `act` claim names the agents acting, the current one outermost, and `may_act` is honored | partial: the issuance policy decides who may act for whom, and a token exchange is decided on the delegation, the agent's state and its host. See the coverage note for the parameters it does not take | [Agent sessions and tokens](agent-tokens.md#token-exchange), [Delegation and impersonation](delegation.md) |
| [OAuth Actor Profile for Delegation (draft-ietf-oauth-actor-profile-00)](https://datatracker.ietf.org/doc/draft-ietf-oauth-actor-profile/) | IETF | Names who acts in an identity assertion, and keeps the chain whole in the access token, in introspection and in a Transaction Token | partial: off by default (`oauth2.actorProfile`). No actor is ever left out of a chain | [Cross-domain agent delegation](cross-domain-agents.md#which-agent-acts) |
| [OAuth 2.0 Entity Profiles (draft-mora-oauth-entity-profiles-02)](https://datatracker.ietf.org/doc/draft-mora-oauth-entity-profiles/) | IETF, individual draft | `sub_profile` and `client_profile` say what a subject, an actor and a client are | partial: only with the Actor Profile on. An unknown value is kept | [Cross-domain agent delegation](cross-domain-agents.md#which-agent-acts) |
| [Ena OAuth 2.0 Token Exchange Profile for Chaining Identity and Authorization](https://ena-infrastructure.github.io/specifications/ena-oauth2-chaining.html), version 1.0, draft 01 | Ena Infrastructure | The `act` chain Iya-STS writes, beginning with the original client | partial: see the coverage note | [Delegation and impersonation](delegation.md) |
| [MITRE Token and Identity Chaining (PR 21-1421, PR 21-1422)](https://mitre.org/sites/default/files/2021-11/pr-21-1421-token-and-identity-chaining-between-protected-resources-in-a-single-icam-ecosystem-using-oauth-token-exchange.pdf) | MITRE | The `iss` in each entry of that chain | partial: see the coverage note | [Delegation and impersonation](delegation.md) |
| [OAuth 2.0 Transaction Tokens (draft-ietf-oauth-transaction-tokens-11)](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/) | IETF | A signed, short-lived record of why a chain of calls is happening, issued by token exchange. It travels beside the access token and never replaces it | partial: issued and replaced for an authenticated client that the realm's policy permits. A refresh token, an ID Token and a SAML assertion are refused as the subject | [Transaction Tokens](agent-tokens.md#transaction-tokens) |
| [JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens (RFC 9068)](https://www.rfc-editor.org/rfc/rfc9068) | IETF | Every access token issued to or for an agent, with `situation`, `relationshipId` and `sessionId` beside the standard claims | full | [What the token says](agent-tokens.md#what-the-token-says) |
| [OAuth 2.0 Token Introspection (RFC 7662)](https://www.rfc-editor.org/rfc/rfc7662) | IETF | Reads the agent, the delegation and the session again, and answers only the scopes the person still holds | full | [What the token says](agent-tokens.md#what-the-token-says) |
| [Rich Authorization Requests (RFC 9396)](https://www.rfc-editor.org/rfc/rfc9396) | IETF | Carries one transaction an agent asks to be approved, as an `agent_transaction` entry of `authorization_details` | full. The type `agent_transaction` is Iya-STS's own | [Agent approvals](agent-approvals.md#one-transaction), [What is a standard's, and what is Iya-STS's](agents.md#what-is-a-standards-and-what-is-iya-stss) |
| [Resource Indicators for OAuth 2.0 (RFC 8707)](https://www.rfc-editor.org/rfc/rfc8707) | IETF | The `resource` an agent's token is addressed to, checked against the delegation's resources | full for the authorization code flow. The other grants do not take the parameter as RFC 8707 describes it | [Audiences and resources](agent-delegation.md#audiences-and-resources) |
| [Grant Negotiation and Authorization Protocol (GNAP, RFC 9635)](https://www.rfc-editor.org/rfc/rfc9635) and [GNAP Resource Server Connections (RFC 9767)](https://www.rfc-editor.org/rfc/rfc9767) | IETF | The same delegation decides a GNAP grant and a derived token as it decides a token exchange. A derived token can wait for an approval | full, authorization server side | [GNAP and WS-Trust](agent-tokens.md#gnap-and-ws-trust), [Agent approvals with GNAP](agent-approvals.md#with-gnap) |
| [WS-Trust 1.4](https://docs.oasis-open.org/ws-sx/ws-trust/v1.4/ws-trust.html) (and 1.0 to 1.3) | OASIS | `ActAs` follows the delegation. `OnBehalfOf` hides the actor, so it is refused for an agent | partial: a delegation that requires an approval cannot be used over WS-Trust | [GNAP and WS-Trust](agent-tokens.md#gnap-and-ws-trust) |
| [SAML 2.0 Core](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf), and [MS-SFU](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/) with a Kerberos ticket | OASIS, Microsoft | An agent's token exchanged for a SAML 2.0 assertion or a Kerberos ticket that names the person and the agents, for an older system | partial: see the coverage notes of each | [A back end that takes no token](downstream-delegation-actors.md#a-back-end-that-takes-no-token) |

## Across domains

| Specification | Body | What Iya-STS does with it | Support | Covered in |
|---|---|---|---|---|
| [Identity Assertion JWT Authorization Grant (draft-ietf-oauth-identity-assertion-authz-grant-06)](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) | IETF | Issues an identity assertion (ID-JAG) for one authorization server, from an ID Token, a refresh token or a SAML 2.0 assertion. A named Resource Authorization Server redeems one. An identity assertion from an outside identity provider is accepted for an agent with a live delegation | partial: at most five minutes, bound to the client's key, no refresh token. Redeeming one never creates a delegation | [A person from an outside identity provider](agent-tokens.md#a-person-from-an-outside-identity-provider), [Cross-domain agent delegation](cross-domain-agents.md) |
| [Identity Continuation Assertion for OAuth 2.0 Token Exchange (draft-mcguinness-oauth-id-continuation-assertion-02)](https://datatracker.ietf.org/doc/draft-mcguinness-oauth-id-continuation-assertion/) | IETF, individual draft | Work that goes on from one Resource Authorization Server to another under the same sign-in | partial: off by default (`oauth2.identityContinuation`). Both ends are implemented | [Work that goes on](cross-domain-agents.md#work-that-goes-on) |
| [OAuth Trust Framework for JWT Authorization Grants (draft-mcguinness-oauth-id-assertion-framework-01)](https://datatracker.ietf.org/doc/draft-mcguinness-oauth-id-assertion-framework/) | IETF, individual draft | Which issuers a Resource Authorization Server believes: those it lists, those an address's domain vouches for, or those an OpenID Federation vouches for | partial: off by default (`oauth2.identityAssertionTrustPolicy`). A policy that cannot be read refuses | [Which issuers are believed](cross-domain-agents.md#which-issuers-are-believed) |
| [OAuth Identity and Authorization Chaining Across Domains (RFC 10092)](https://www.rfc-editor.org/rfc/rfc10092) | IETF | A JWT authorization grant for a server that shares no identity provider with the first | full | [No identity provider in common](cross-domain-agents.md#no-identity-provider-in-common) |
| [JWT Profile for OAuth 2.0 Client Authentication and Authorization Grants (RFC 7523)](https://www.rfc-editor.org/rfc/rfc7523), under the [Assertion Framework (RFC 7521)](https://www.rfc-editor.org/rfc/rfc7521) | IETF | How an identity assertion, a Workload Authorization Grant and a chained grant are redeemed | full | [Agents from an outside platform](agent-tokens.md#agents-from-an-outside-platform) |
| [OAuth 2.0 JWT Authorization Grant with DPoP Binding (draft-parecki-oauth-jwt-dpop-grant-02)](https://datatracker.ietf.org/doc/draft-parecki-oauth-jwt-dpop-grant/) | IETF, individual draft | A grant bound to a DPoP key is redeemed with `jwt-dpop` and a proof of that key, and refused under `jwt-bearer` | full | [The agent's key](cross-domain-agents.md#the-agents-key) |
| [OpenID Federation 1.1](https://openid.net/specs/openid-federation-1_1.html) | OpenID Foundation | One of the ways a Resource Authorization Server decides that an identity assertion's issuer is believed | full for the protocol-independent core. For agents, used only by the trust policy above | [Which issuers are believed](cross-domain-agents.md#which-issuers-are-believed), [OpenID Federation](oidfed.md) |

## Agent authentication and workload identity

| Specification | Body | What Iya-STS does with it | Support | Covered in |
|---|---|---|---|---|
| [Workload Authorization Grant (draft-carleton-workload-authz-grant-02)](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/) | IETF, individual draft | A registered agent platform vouches for the agent it runs, with a grant redeemed as an RFC 7523 assertion. An agent of this realm can be issued a grant of its own, for another authorization server | partial: a grant is good once, for one resource, and bound to a key unless its registration needs none. No refresh token. `aud_tenant` and the token endpoint as `aud` are not supported. With no platform registered, no grant is accepted | [Agents from an outside platform](agent-tokens.md#agents-from-an-outside-platform), [Agent platforms](agents.md#agent-platforms) |
| [SPIFFE-ID](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md), [X509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) and [JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) | CNCF (SPIFFE) | A SPIFFE ID is one of an agent's credentials. In a token exchange an agent can send its workload's JWT-SVID as the `actor_token`, and a delegation can require that workload evidence | full for issuing both kinds of SVID. A token is not bound to the SVID's key, and only a token exchange takes an SVID as the actor | [Credentials and workload bindings](agents.md#credentials-and-workload-bindings), [SPIFFE](spiffe.md) |
| [SPIFFE Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md) and the [SPIRE Server API](https://github.com/spiffe/spire-api-sdk) | CNCF (SPIFFE, SPIRE) | Where an agent's workload gets its SVIDs, a trust domain per realm | partial: five of the seven Workload API methods. A caller over TCP is not attested | [The Workload API](spiffe.md#the-workload-api) |
| [Mutual-TLS Client Authentication and Certificate-Bound Access Tokens (RFC 8705)](https://www.rfc-editor.org/rfc/rfc8705) | IETF | A certificate is one of an agent's credentials, and the agent's own certificate on the connection proves which agent it is. An identity assertion or a workload grant can be bound to the client certificate | full | [Credentials and workload bindings](agents.md#credentials-and-workload-bindings), [The agent's key](cross-domain-agents.md#the-agents-key) |
| [JSON Web Key Thumbprint (RFC 7638)](https://www.rfc-editor.org/rfc/rfc7638) and [JWK Thumbprint URI (RFC 9278)](https://www.rfc-editor.org/rfc/rfc9278) | IETF | An agent's own public key is recorded by its thumbprint URI, and the key is not kept | full | [Credentials and workload bindings](agents.md#credentials-and-workload-bindings) |
| [OAuth 2.0 Demonstrating Proof of Possession (DPoP, RFC 9449)](https://www.rfc-editor.org/rfc/rfc9449) | IETF | Binds an agent's token, an identity assertion or a workload grant to the agent's key. A DPoP proof made with the agent's own recorded key proves which agent it is | full | [The agent's key](cross-domain-agents.md#the-agents-key), [Agent sessions and tokens](agent-tokens.md) |
| Workload Identity in Multi-System Environments (WIMSE), the [IETF working group](https://datatracker.ietf.org/wg/wimse/about/)'s drafts | IETF | Nothing. The Workload API's WIT methods answer `Unimplemented` | not supported | [SPIFFE](spiffe.md) |
| [Kindred Agent Identity Framework (KAIF, draft-lundholm-kaif-00)](https://datatracker.ietf.org/doc/draft-lundholm-kaif/) | IETF, individual draft | Nothing in this release | not yet | — |
| [Identity and Policy Standards for Enterprise (IPSIE)](https://openid.net/wg/ipsie/) | OpenID Foundation | Nothing specific to agents | not supported | — |

## Authorization

| Specification | Body | What Iya-STS does with it | Support | Covered in |
|---|---|---|---|---|
| [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html) | OpenID Foundation | A tool or a downstream delegation actor asks whether an agent may take an action, with the agent as the subject and `context.sts_agent` naming the work | partial: the evaluation, evaluations, search and metadata APIs. The delegation, the session, the host and the risk are read from the realm's own records, never from the request | [Agent authorization, risk and signals](agent-authorization.md), [What an agent may do](agents.md#what-an-agent-may-do), [AuthZEN](authzen.md) |
| [AuthZEN Access Request and Approval Profile 1.0 (draft)](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html) and its [Actor Delegation Profile](https://openid.github.io/authzen/authzen-access-request-actor-profile-1_0.html) | OpenID Foundation | A denial that can be requested, and the acting parties in an access request | partial: see the coverage notes | [Access requests and approvals](authzen.md#access-requests-and-approvals), [Acting parties](authzen.md#acting-parties) |
| [AuthZEN Binding for OAuth 2.0 Token Exchange](https://github.com/openid/authzen/blob/main/profiles/authzen-oauth/authzen-oauth-token-exchange-1_0.md) (draft) | OpenID Foundation | Decides a token exchange for another authorization server, as its own exchanges are decided | partial | [OAuth token exchange: deciding for another authorization server](authzen.md#oauth-token-exchange-deciding-for-another-authorization-server) |
| [OASIS XACML 3.0](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html) and [ALFA for XACML 1.0](https://docs.oasis-open.org/xacml/alfa-for-xacml/v1.0/alfa-for-xacml-v1.0.html) (draft) | OASIS | The policy decision point behind AuthZEN. The realm's `agent-authorization` policy decides what any agent may do, and an agent's tokens | full for XACML's mandatory feature set; ALFA partial | [The policy](agents.md#the-policy), [XACML 3.0 and ALFA](xacml.md) |
| [External authorization, envoy.service.auth.v3](https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/external_auth.proto) | The Envoy project | A gateway asks about each request it receives, and each is decided as an AuthZEN evaluation. A call that needs a person's approval can wait | partial: the gRPC `Authorization/Check` only. Off by default (`authzen.extAuthz`) | [Envoy external authorization](external-authorization.md) |

## Approval by a person

| Specification | Body | What Iya-STS does with it | Support | Covered in |
|---|---|---|---|---|
| [OpenID Connect Client-Initiated Backchannel Authentication Flow, Core 1.0 (CIBA)](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html) | OpenID Foundation | An agent's client can ask for a person's approval of one transaction at the backchannel authentication endpoint, and is told by poll, ping or push | full, where `oauth2.ciba` is on (off by default). `ciba` is also the name of a kind of approval on a delegation, whatever the realm's CIBA setting | [Agent approvals with CIBA](agent-approvals.md#with-ciba) |
| [Web Authentication (WebAuthn) Level 3](https://www.w3.org/TR/webauthn-3/) | W3C | A person approves an agent's action with a passkey or a security key (the `webauthn` kind of approval) | partial: see the coverage note | [Agent approvals](agent-approvals.md) |

## Signals

| Specification | Body | What Iya-STS does with it | Support | Covered in |
|---|---|---|---|---|
| [OpenID Shared Signals Framework 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) | OpenID Foundation | Sends what happens to an agent on the realm's streams | partial: the transmitter half in full | [Telling others: Shared Signals](agents.md#telling-others-shared-signals), [Shared Signals](shared-signals.md) |
| [OpenID Continuous Access Evaluation Profile 1.0 (CAEP)](https://openid.net/specs/openid-caep-1_0-final.html) | OpenID Foundation | `credential-change`, `session-revoked` and `risk-level-change` with `principal` `AGENT`. The other agent events (`agent-status-changed`, `agent-delegation-changed` and the rest) are Iya-STS's own types | full for the transmitter half. The agent event types are not CAEP's | [Telling others: Shared Signals](agents.md#telling-others-shared-signals) |
| [OpenID RISC Profile Specification 1.0](https://openid.net/specs/openid-risc-1_0-final.html) | OpenID Foundation | Sent on the same streams. No RISC event is specific to agents | full for the transmitter half | [Shared Signals](shared-signals.md) |
| [Security Event Token (RFC 8417)](https://www.rfc-editor.org/rfc/rfc8417), [push (RFC 8935)](https://www.rfc-editor.org/rfc/rfc8935) and [poll (RFC 8936)](https://www.rfc-editor.org/rfc/rfc8936) delivery, and [Subject Identifiers (RFC 9493)](https://www.rfc-editor.org/rfc/rfc9493) | IETF | The envelope and delivery of every agent event. The subject is a complex subject whose `agent` is the agent's `urn:uuid:` | RFC 8417 and RFC 9493 full; RFC 8935 and RFC 8936 partial | [Telling others: Shared Signals](agents.md#telling-others-shared-signals) |

## Gateways, tools and agent-to-agent

| Specification | Body | What Iya-STS does with it | Support | Covered in |
|---|---|---|---|---|
| [Model Context Protocol, Authorization, revision 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) | Model Context Protocol project | Iya-STS is the authorization server an MCP client and server rely on, with the metadata MCP's authorization reads (RFC 8414, RFC 9728, RFC 8707). Iya-STS speaks no MCP itself: the MCP client, a gateway if there is one, and the tools do | minimal | [Downstream delegation actors](downstream-delegation-actors.md#what-a-downstream-delegation-actor-does) |
| [Model Context Protocol, revision 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), Authorization | Model Context Protocol project | Nothing in this release | not yet | — |
| [Model Context Protocol, revision 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28), *Multi Round-Trip Requests* | Model Context Protocol project | A call that needs a person's approval, asked by external authorization, is answered with an `InputRequiredResult` and a `requestState`, for a client that says it speaks that version | partial: that one result, off by default (`authzen.extAuthzHoldCalls`) | [A call that waits](external-authorization.md#a-call-that-waits) |
| MCP workload identity federation ([SEP-1933](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/1933)), a proposal | Model Context Protocol project | Nothing | not supported | — |
| [Agent2Agent (A2A) Protocol](https://a2a-protocol.org/latest/specification/) | Linux Foundation (A2A project) | Iya-STS is not an A2A server. Two tested products pass A2A messages on with a token of the realm. Agent Cards, a registry of them, and an approval for one A2A task are not in this release | not yet | [Tested products](downstream-delegation-actors.md#tested-products), [An agent that hands on part of its task](downstream-delegation-actors.md#an-agent-that-hands-on-part-of-its-task) |
| [The OAuth 2.1 Authorization Framework (draft-ietf-oauth-v2-1-16)](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) | IETF | The base of MCP's authorization. A realm can be put in OAuth 2.1 mode | partial: off by default (`oauth2.oauth21`) | [OAuth 2.1 mode](oauth-security.md#oauth-21-mode) |
| [OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03)](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html) | IETF | A client, such as an MCP client, whose `client_id` is an https URL is read from the document there | full for the authorization server. Off by default (`oauth2.clientIdMetadataDocuments`) | [Clients that describe themselves](oauth-oidc.md#clients-that-describe-themselves-client-id-metadata-documents) |

## Registration and discovery

| Specification | Body | What Iya-STS does with it | Support | Covered in |
|---|---|---|---|---|
| [OAuth 2.0 Dynamic Client Registration (RFC 7591)](https://www.rfc-editor.org/rfc/rfc7591) and [Management (RFC 7592)](https://www.rfc-editor.org/rfc/rfc7592) | IETF | An agent registers itself with its client, through an extension of RFC 7591, `agent_registration`. The extension is Iya-STS's own, version `1` | full for RFC 7591. The extension is not a standard | [Agents that register themselves](agent-registration.md) |
| [OAuth 2.0 Authorization Server Metadata (RFC 8414)](https://www.rfc-editor.org/rfc/rfc8414) | IETF | Where a client finds the registration endpoint, the grant types and the token types an agent uses | full | [Agents that register themselves](agent-registration.md#how-a-client-finds-out) |
| [OAuth 2.0 Protected Resource Metadata (RFC 9728)](https://www.rfc-editor.org/rfc/rfc9728) | IETF | Published by a Resource Authorization Server for the resources it was configured with, and read to create an application for a protected resource | partial: no document is published for every audience | [Downstream delegation actors](downstream-delegation-actors.md), [Protected resource metadata](oauth-oidc.md#protected-resource-metadata) |
| [SCIM: Protocol (RFC 7644)](https://www.rfc-editor.org/rfc/rfc7644), and the [SCIM Agent Governance Extension (draft-kushwaha-scim-agent-governance-00)](https://datatracker.ietf.org/doc/draft-kushwaha-scim-agent-governance/) | IETF | The agent register over SCIM at `/scim/v2/Agents`, with the extension's quarantine state, `validFrom` and `autonomyLevel` | SCIM partial. The extension minimal: off by default (`scim.agentGovernance`) | [SCIM: Agents](scim.md#agents), [Governance of agents](agent-governance.md) |
| [Agent Audit Trail (draft-sharif-agent-audit-trail-12)](https://datatracker.ietf.org/doc/draft-sharif-agent-audit-trail/) | IETF, individual draft | Exports the decisions about one agent or session in the draft's record format, each record chained to the one before and signed | partial: off by default (`agents.auditTrailExport`) | [The audit trail](agent-governance.md#the-audit-trail) |

## Credentials

| Specification | Body | What Iya-STS does with it | Support | Covered in |
|---|---|---|---|---|
| [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) | OpenID Foundation | Offers an `AgentCredential` about an agent of the register and a `DelegationCredential` about a delegation to one. They grant nothing | partial: off by default (`oid4vci.agentCredentials`) | [Credentials about agents](oid4vci.md#credentials-about-agents) |
| [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) | OpenID Foundation | Nothing specific to agents. A presentation in the middle of an agent's task is not built | not supported for agents | [OpenID for Verifiable Presentations](oid4vp.md) |

## Security profiles

| Specification | Body | What Iya-STS does with it | Support | Covered in |
|---|---|---|---|---|
| [FAPI 1.0](https://openid.net/specs/openid-financial-api-part-2-1_0.html) and [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) | OpenID Foundation | A realm's FAPI mode applies to OAuth clients in general. Nothing in it is specific to agents | full for the authorization server, off by default (`oauth2.fapi`). No profile for agents | [FAPI 2.0 Security Profile](oauth-security.md#fapi-20-security-profile) |

## What no standard covers

No published standard covers registering an agent in a directory, the
delegation from a person to an agent, execution sessions, agent hosts,
restriction holds, standing approvals or the reviews that go with them. Those
are Iya-STS's own records, and each page above says which part of it is a
standard's and which is Iya-STS's.

## Related

* [Agent identity](agent-identity.md)
* [Specifications](specifications.md): every specification Iya-STS names
* [Spec compliance roadmap](spec-compliance-roadmap.md): what is not built, and why
