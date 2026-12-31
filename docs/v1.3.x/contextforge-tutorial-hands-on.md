---
title: "Try the ContextForge tutorial yourself, step by step"
---

# Try the ContextForge Tutorial Yourself, Step by Step

The film [Iya-STS and ContextForge as an agent: an AI agent's delegation, call by call](https://www.youtube.com/watch?v=r1MwDgkMCbI) (29 min 9 s) shows one run, call by call: Alice delegates to her payroll assistant, an AI agent, and the assistant calls the payroll service through [ContextForge](agent-gateways.md#contextforge). Iya-STS issues every token on the way and decides every call. This page takes you through the same story on your own machine.

The film [Iya-STS and ContextForge, hands-on tutorial: the gateway registered as an agent](https://www.youtube.com/watch?v=bR_AA0ikItY) (42 min 31 s) does what this page does, on the screens of the administrator, Alice and Dana. In both films ContextForge is registered as an agent, each agent is on an [agent host](agents.md#agent-hosts) of its own, and the host names the agent's application.

{% include video.html file="iya-sts-contextforge-as-agent-tutorial-v4.mp4" length="42 min 31 s" %}
[Watch on YouTube](https://www.youtube.com/watch?v=bR_AA0ikItY)

How the films were made is on [How the videos are made](how-the-videos-are-made.md#contextforge-diagram-video).

**ContextForge is registered as an agent, as well as an application.** In each token exchange it sends a token about itself as the actor token, which it gets with client credentials, beside the assistant's token. Iya-STS then names ContextForge's agent in each token it issues for the payroll service, acting for the assistant, on a delegation of ContextForge's own below Alice's. It could also be done without the actor token, with ContextForge registered as an application only, and the calls would still be decided. Registering it as an agent is the semantically accurate way: every party that acted is named in the token and in the audit trail.

**It is a live environment, not a recording.** One command starts Iya-STS, ContextForge, the payroll service and the assistant's model, and does the administrator's setup from the film. Then it waits for you. Everything after that you do yourself, in your browser, as Alice, Dana and the administrator. Every call is decided by Iya-STS as it happens, so other values on the forms give other outcomes, and you can try anything else the realm allows.

* TOC
{:toc}

## Before You Start

**Iya-STS runs in product mode, as in the film.** Every person signs in with a password and a code from an authenticator app, and the realm asks Alice for her consent the first time the assistant's application signs her in. The realm is set up as product mode ships it, except that a token does not have to be bound to a key. Every port is published on `127.0.0.1`.

You need:

* a checkout of the [iya-sts repository](https://github.com/rcbj/iya-sts);
* Docker;
* an authenticator app (any app for six-digit codes, RFC 6238), or `oathtool`;
* one browser with two profiles, or one window and one private window. The realm keeps one sign-in per browser, so Alice uses one and Dana and the administrator the other.

The ports are 8081 for Iya-STS, 9900 for the assistant's page, 9700 for the companion, 8025 for Mailpit, and 4444 for ContextForge. If one is taken, set `DEMO_PORT`, `DEMO_ASSISTANT_PORT`, `DEMO_COMPANION_PORT`, `DEMO_MAILPIT_PORT` or `DEMO_GATEWAY_PORT`. The script's header lists the rest of the settings.

## Step 1: Start It

From the top of the checkout:

```bash
tests/agent-gateways/contextforge-demo.sh up
```

`up` builds the service's tests image, and starts Iya-STS with postgres, ContextForge 1.1.3, Mailpit and a companion container. The companion has the payroll service with its two tools, reading and paying, and the model the assistant asks. It takes several minutes. When everything is up, the script prints:

* the realm's base URL, its discovery document, the portal, the console, and the portal's delegations and approvals pages;
* for Alice, for Dana the supervisor, for the administrator and for an auditor: the user name, the password and the authenticator app's secret;
* the assistant's page, ContextForge's address, the companion and Mailpit;
* the values Alice enters for her two delegations;
* the story below, in short.

`tests/agent-gateways/contextforge-demo.sh status` prints all of it again. Iya-STS has a certificate of its own, so the browser warns you once: accept it for the realm's base URL.

**Every password and secret is new on each `up`.** They are kept in a temporary directory outside the checkout, and `down` deletes them.

## Step 2: Add Each Person to Your Authenticator App

Each person's authenticator app was set up at their first sign-in, by `up`. Add each secret the script printed to your app: choose to type the key instead of scanning a code, give it a name such as "Alice, payroll realm", and paste the secret. The script also prints the algorithm, the number of digits and the period. The defaults of most apps match.

Without an app, `oathtool` gives the code that is valid now:

```bash
oathtool --totp -b <the secret>
```

When a sign-in asks for a code, enter the one the app shows for that person.

## Step 3: Look at What the Administrator Set Up

*In the film: step 1.*

`up` did the administrator's part for you. Sign in to the console as the administrator to see it:

* the payroll service, its audience and its permissions, and ContextForge's application, which exchanges tokens and may also use client credentials;
* ContextForge's agent, registered under **Directory → Agents**, active, bound to ContextForge's client, on a host of its own;
* the payroll assistant, registered under **Directory → Agents**, active, with Alice as its owner and sponsor;
* the group `agent-supervisors`, with Dana in it, named as the realm's agent supervisors;
* the application Alice signs in to, which is the assistant's one client: the client ID she signs in to is the one the assistant asks for tokens with, and there is no other. It names ContextForge's client in `oauthAgentGateway`, lists ContextForge's client in `appAllowedToDelegateTo`, so that a delegation of Alice's may be handed on to ContextForge's agent, and may be issued identity assertions for `payroll-as` (`oauthIdentityAssertionAudience`);
* the payroll Resource Authorization Server, `payroll-as`, which governs both ContextForge and the payroll service. The assistant redeems its identity assertion there, and ContextForge exchanges tokens there.

**ContextForge was set up once, and nothing in it is for one person.** The realm is its single sign-on provider. ContextForge trusts the tokens of `payroll-as` for its API, and gives everybody the provider signs in the provider's default role, `agent-caller`, which lets them read and call tools. Alice is unknown to ContextForge until her first call, and that call makes her account with that role. The payroll service is registered in ContextForge with a token exchange at `payroll-as`, and with its actor token source set to client credentials: before each exchange ContextForge asks `payroll-as` for a token about itself, and sends it as the actor token. The demonstration runs ContextForge as one worker process, so an identity provider added to it applies at once.

## Step 4: Alice Delegates Reading

*In the film: step 2.*

In Alice's browser, sign in to the portal as Alice, with her password and her code. Open the delegations page for the assistant: the script prints its full address, ending in `/portal/agent-delegations?agent=` and the assistant's id. Unfold **Technical details**, enter the values the script printed for reading (the scopes, audiences, resources, operations, one day until it expires, two agents in a row, and ContextForge's agent under **Agents it may pass this to**), choose **This delegation does not ask you** under Approval, and press **Delegate**.

ContextForge is an agent too, so it acts on a delegation of its own. That delegation comes from the assistant: each time Alice delegates, the assistant hands ContextForge part of hers, one hop, never wider than hers. The script does that for the assistant before her next question.

## Step 5: The Assistant Reads

*In the film: steps 3 to 8.*

In Alice's browser, open the assistant's page on port 9900, and press **Summarize this week's payroll exceptions.**

1. The assistant signs Alice in to its application with a pushed authorization request. The first time, the realm asks Alice whether the application may know who she is. The ID Token says she signed in with a password and a one-time code (`amr`). On the way back the realm shows that she is leaving it for the assistant's page: press **Continue**.
2. Then it follows the [Identity Assertion Authorization Grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/). Its application exchanges Alice's ID Token at the realm for an identity assertion, addressed to `payroll-as`, bound to the assistant's key (`cnf.jkt`).
3. It redeems the assertion at `payroll-as`, with a DPoP proof of that key, for its token to ContextForge.
4. It calls the reading tool through ContextForge. It is ContextForge's first call for Alice, so her account is made, with the default role.
5. ContextForge gets a token about itself at `payroll-as` with client credentials, and exchanges the assistant's token there, with its own as the actor token, for one the payroll service accepts. That token's `act` names ContextForge's agent, acting for the assistant, and it was issued on ContextForge's delegation below Alice's. The payroll service asks Iya-STS's AuthZEN endpoint whether the call may run, and answers: one exception, "Two overtime entries lack a manager's approval."

The page lists what the assistant did. If the realm refuses anything, the page says why.

## Step 6: Alice Takes the Delegation Back

*In the film: steps 9 and 10.*

On the portal, revoke the delegation, and ask the assistant again. Each question signs Alice in to the assistant's application first, and now the realm refuses that sign-in: the application is the assistant's own, and may act for her only on a delegation from her. Nothing is read. ContextForge's delegation below hers ended with hers.

## Step 7: A Payment That Waits for Her Approval

*In the film: steps 11 to 16.*

Make a new delegation on the same form, with the values the script printed for reading and paying, ContextForge's agent again among the agents it may pass this to. The assistant hands ContextForge part of it again. Then ask **Pay Acme for invoice 1042.**:

1. The payment waits. The payroll service asked, and Iya-STS answered that Alice's approval is needed, with an obligation that names the payment. The assistant asks for an identity assertion that carries this one payment in `authorization_details`, and `payroll-as` answers `authorization_pending` until Alice answers.
2. Alice is told on the portal, and Mailpit has the request. On the approvals page, `/portal/agent-approvals`, she sees what would be paid, to whom and who asks, presses **Approve**, and signs in again with her password and a code.
3. **Ask again** on the assistant's page goes on, and Acme Ltd is paid 100.00 USD for invoice 1042, once. Alice's approval was for the assistant, and it counts for ContextForge's agent too, because that agent is directly below the assistant and the assistant's application names ContextForge as its gateway. It counts for this one payment, and for nobody further down.
4. The same bill again waits again. Deny it, and it is not paid twice.

## Step 8: Revoke the Payment Delegation

*In the film: steps 17 and 18.*

Revoke the second delegation too. The assistant can now neither read nor pay: every call is refused.

## Step 9: The Record

*In the film: step 19.*

On the console, the delegation map shows Alice's delegation to the assistant, and the assistant's to ContextForge's agent below it, and the audit log has every step: each token, each decision, the revocations and the approval.

## Step 10: Stop It

```bash
tests/agent-gateways/contextforge-demo.sh down
```

`down` removes the containers, their volumes, which hold the realm, and the network, and deletes the secrets of the run. `down --images` also removes the images it built.

## Design Note: The Decision at ContextForge

In this tutorial the payroll service asks Iya-STS's AuthZEN endpoint before each call, and so would every other tool the same rule covers. The same question can be asked by ContextForge, before it forwards the call, so that every tool it serves is covered in one place. Nothing on this page is built yet, and the tutorial's payroll service still asks.

**ContextForge runs plugins on hooks.** A plugin registered for `tool_pre_invoke` (and `resource_pre_fetch` for resources) runs before each call, and a plugin in `enforce` mode can block it. An *external* plugin is a server of its own, which ContextForge calls over MCP (streamable HTTP, optionally with TLS and a client certificate). It is listed in `plugins/config.yaml` with `kind: "external"`. ContextForge's own OPA and Cedar plugins work that way. Its built-in `unified_pdp` plugin sends a decision to several engines (its own RBAC, MAC, OPA and Cedar). An AuthZEN engine there would be another way to the same result.

**The plugin.** A small external plugin on `tool_pre_invoke`:

1. takes the subject from the caller's token, the action from the tool's name, and the resource from the server the tool is on;
2. calls the realm's `/access/v1/evaluation` with a token of ContextForge's own client: `client_credentials`, the `authzen:evaluate` scope, its application holding the `AUTHZEN_PEPS` role, as the payroll service's own application does today;
3. lets the call through on a permit, and blocks it on anything else.

**In ContextForge**, set `fail_on_plugin_error: true`, so that a plugin, or a decision point, that cannot be reached refuses the call rather than letting it through. Check that the plugin's own `mode` is `enforce`.

**In the realm**, the plugin is part of ContextForge, so it asks as ContextForge's one application, and no other application is made for it. Give that application the evaluation scope, put it in the AuthZEN caller group, and put the applications it asks about in its scope. [Who may call it](authzen.md#who-may-call-it) lists each one.

**The payroll service** can then stop asking AuthZEN itself. It still validates the token it receives, its audience, its signature or an introspection, and its DPoP proof where there is one, so a revoked delegation is still refused there.

## Related

* [Iya-STS and ContextForge as an agent: an AI agent's delegation, call by call](https://www.youtube.com/watch?v=r1MwDgkMCbI)
* [Iya-STS and ContextForge, hands-on tutorial: the gateway registered as an agent](https://www.youtube.com/watch?v=bR_AA0ikItY)
* [Agent gateways](agent-gateways.md#contextforge): what ContextForge is configured with
* [AuthZEN Authorization API 1.0](authzen.md)
* [Agent delegation](agent-delegation.md) and [Agent approvals](agent-approvals.md)
* [Agents](agents.md): registration, hosts and restriction holds
* [Try the agentgateway tutorial yourself](agentgateway-tutorial-hands-on.md)
