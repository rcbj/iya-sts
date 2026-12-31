---
title: "Try the ContextForge tutorial yourself, step by step"
---

# Try the ContextForge Tutorial Yourself, Step by Step

The film [Iya-STS and ContextForge, hands-on tutorial: the gateway registered as an agent](https://www.youtube.com/watch?v=bR_AA0ikItY) (42 min 31 s) is recorded from one run of Iya-STS in product mode with IBM [ContextForge](downstream-delegation-actors.md#contextforge) 1.1.3, configured and not changed. Alice delegates to her payroll assistant, an AI agent, which calls the payroll service through ContextForge. Iya-STS issues every token on the way and decides every call. This page follows the film step by step, in its order, on your own machine. Each step gives the time in the film where it starts.

{% include video.html file="iya-sts-contextforge-as-agent-tutorial-v4.mp4" length="42 min 31 s" %}
[Watch on YouTube](https://www.youtube.com/watch?v=bR_AA0ikItY)

The film [Iya-STS and ContextForge as an agent: an AI agent's delegation, call by call](https://www.youtube.com/watch?v=r1MwDgkMCbI) (29 min 9 s) shows the same run as one sequence diagram, with every token decoded beside the step that carries it. Both films are on [Iya-STS and ContextForge, in two videos](contextforge-videos.md), with their chapters.

* TOC
{:toc}

## The Model

*In the film: 2:17 to 5:53.*

**Three people.** Alice works in payroll. An administrator sets things up on the admin console. Dana is an Agent Supervisor, who can place a hold on an agent from the user portal.

**Three applications.** The administrator registers one application for each piece of software:

* **the payroll assistant**, the one client Alice signs in to with OpenID Connect, which the assistant also uses to ask for its tokens. It acts for Alice, never as Alice, and names ContextForge as the gateway it works through;
* **ContextForge**, the gateway: the assistant's token is addressed to it, and it signs in with this client when it exchanges a token;
* **the payroll service**, the tool, with two permissions, reading payroll and paying somebody. It asks Iya-STS whether each call may run.

**Two agents, each on its host.** Each [agent host](agents.md#agent-hosts) is made first, and the host carries the application: *Assistant server* runs on the payroll assistant's application, *Gateway server* on ContextForge's. Each agent names its host, and has no application or OAuth client of its own: it acts as its host's application.

**ContextForge is one application, and it is also registered as an agent.** In each token exchange it first gets a token about itself with client credentials, and sends it as the actor token beside the assistant's token. Iya-STS then names ContextForge's agent in the token it issues for the payroll service, acting for the assistant, on a delegation of ContextForge's own below Alice's. The exchange could be done without the actor token, but sending it is the semantically accurate way: every party that acted is named in the token and in the audit trail.

**Who decides.** The payroll service asks Iya-STS before every call, with AuthZEN, and does what it is told. A second authorization server inside Iya-STS, `payroll-as`, issues the tokens for ContextForge and for the payroll service.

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

`up` builds the service's tests image, and starts Iya-STS with postgres, ContextForge 1.1.3, Mailpit and a companion container. The companion has the payroll service with its two tools, reading and paying, and a script that stands in for the assistant's language model, so the assistant does the same thing every time. It takes several minutes. `up` also does the administrator's part of the film for you (Step 3). When everything is up, the script prints:

* the realm's base URL, its discovery document, the portal, the console, and the portal's delegations and approvals pages;
* for Alice, for Dana the supervisor, for the administrator and for an auditor: the user name, the password and the authenticator app's secret;
* the assistant's page, ContextForge's address, the companion and Mailpit.

`tests/agent-gateways/contextforge-demo.sh status` prints all of it again. Iya-STS has a certificate of its own, so the browser warns you once: accept it for the realm's base URL.

**Every password and secret is new on each `up`.** They are kept in a temporary directory outside the checkout, and `down` deletes them.

## Step 2: Add Each Person to Your Authenticator App

Each person's authenticator app was set up at their first sign-in, by `up`. Add each secret the script printed to your app: choose to type the key instead of scanning a code, give it a name such as "Alice, payroll realm", and paste the secret. The script also prints the algorithm, the number of digits and the period. The defaults of most apps match.

Without an app, `oathtool` gives the code that is valid now:

```bash
oathtool --totp -b <the secret>
```

When a sign-in asks for a code, enter the one the app shows for that person.

## Step 3: What the Administrator Set Up

*In the film: Part 1, 5:53 to 17:26. The band at the top is red.*

`up` did this for you. Sign in to the console as the administrator, in the second browser profile, and look at each piece in the film's order.

1. **The operation classes** (6:41). On **Configuration**, find the setting by its name, *operation classes* (`agents.operationClasses`, labeled *Classes of operations*). It is empty when Iya-STS is installed, and while an operation is not on it an agent needs a person's approval every time. The film adds one line for each operation: `list` is `read`, `payroll.read` is `read`, and `payroll.pay` is `consequential`. An agent may do a read or a reversible operation alone, if it was allowed to; a consequential one also needs a person to approve that one action.
2. **The payroll service's application** (8:19). It speaks OAuth, is a confidential client that proves who it is with `private_key_jwt` and the public half of its key, has its audience, and defines two permissions, `payroll.read` and `payroll.pay`, each with a description in plain words (*Read payroll entries*, *Pay somebody*), which is what Alice is shown later. It lists the assistant and ContextForge as the software that may come to it on behalf of a person. It is in the group `authzen-peps`, so that it may ask AuthZEN.
3. **The policy** (9:28). On **XACML**, a policy written in ALFA, about AuthZEN questions, with one rule: permit. It is wide open on purpose, so that every refusal you see comes from the agent rules built in to Iya-STS. It is marked root, as the first policy of a realm is.
4. **ContextForge's application** (10:19). It speaks OAuth, signs in with a key (`private_key_jwt`), and may use two grants: token exchange, to trade the assistant's token, and client credentials, to get the token about itself that it sends as the actor token. Its audience is ContextForge's address, the place the assistant's token is made out to, and it has the permissions `payroll.read` and `payroll.pay`, with descriptions Alice reads. It acts as itself, for somebody, and never as somebody.
5. **The assistant's host and agent** (11:27). Under **Directory → Agents**, the **Hosts** tab lists *Assistant server*, made on **New agent host** with its owner and the payroll assistant's application, the client Alice signs in with. The agent, *Payroll assistant*, has Alice as its owner and its sponsor, a purpose, and names that host; its own application is left empty. It was created pending, and a pending agent is refused everywhere, then made active with a reason, which is kept in the record. Its page shows the host it runs on.
6. **ContextForge's host and agent** (13:41). The same again: the host *Gateway server* carries ContextForge's application, and ContextForge's agent names that host, with Alice as owner and sponsor (in a real company, the team that runs the gateway), activated with a reason. Without a host, no token is issued to an agent.
7. **Dana, the supervisor** (14:14). The group `agent-supervisors`, with Dana in it, and the setting `roles.agentSupervisorGroup` naming that group, which gives its members the role Agent Supervisor.
8. **The payroll Resource Authorization Server** (14:37). On **Authorization servers**, `payroll-as`. It signs nobody in: it accepts an identity assertion from this realm and gives the assistant its token for ContextForge, and it gives ContextForge its token for the payroll service. ContextForge and the payroll service are both resources of this server. Its discovery document, `/.well-known/oauth-authorization-server/payroll-as` under the realm's base URL, offers the three grants the film uses: `urn:ietf:params:oauth:grant-type:jwt-dpop`, token exchange, and client credentials.
9. **ContextForge's own setup** (15:50). `up` set it up through ContextForge's own API, once, and nothing in it is for one person. The payroll service is registered in ContextForge with a token exchange at `payroll-as`, the payroll service's audience as the target, ContextForge's key as its client authentication, and `actor_token_source: client_credentials`. The realm is ContextForge's single sign-on provider: ContextForge trusts the tokens of `payroll-as`, checks them with that server's keys, requires the gateway's audience, and gives every person it signs in the default role `agent-caller`. The configuration is in [Downstream delegation actors](downstream-delegation-actors.md#contextforge).
10. **The payroll assistant's application** (16:59). The one entry and one client ID that Alice signs in to and that the assistant asks for its tokens with. It names ContextForge's client in `oauthDownstreamDelegationActor` and in `appAllowedToDelegateTo`, and may be issued identity assertions for `payroll-as` (`oauthIdentityAssertionAudience`).

## Step 4: Alice Delegates Reading

*In the film: Part 2, 17:26. The band is green.*

In Alice's browser, sign in to the portal as Alice, with her password and her code. Under **Resources I own**, open **Agents**, and on the **Delegations** tab pick *Payroll assistant* from the list. Everything on the form comes from what the administrator set up:

1. Under **What it may do**, tick **Read payroll entries**, and leave **Pay somebody** unticked.
2. Under **How it may act**, `list` and `payroll.read` are ticked: each one *looks at something, and changes nothing*, and *it does this without asking you*. Untick `payroll.pay`. The form says that the assistant works through ContextForge, which acts for it.
3. For **For how long?**, choose 1 day, and leave **When should it ask you?** at *Only when it says so above*.
4. Press **Allow Payroll assistant**.

The delegation is in her list, until this time tomorrow, with an ID of its own that you will meet again inside the token. She can suspend it or revoke it from here. **Technical details** on the form takes the same terms as values; the script printed them.

**ContextForge's delegation** (19:05). ContextForge is an agent too, so it needs a delegation as well. It comes from the assistant: each time Alice delegates, the assistant hands part of hers on to ContextForge, one hop, never wider than hers. The demonstration does that for the assistant, before her next question. On the console it is listed as delegated by the payroll assistant to ContextForge, and it ends when hers does.

## Step 5: The Assistant Reads

*In the film: Part 3, 19:36 to 25:12.*

In Alice's browser, open the assistant's page on port 9900, and press **Summarize this week's payroll exceptions.**

1. **The sign-in.** The assistant sends Alice to Iya-STS to sign in with OpenID Connect. The first time, the realm asks whether the application may work on her behalf: say yes. A last page says she is leaving Iya-STS for the payroll assistant: press **Continue**. The ID Token says who signed in, and for which application.
2. **The identity assertion.** The assistant sends Alice's ID Token to the realm, with its client ID, and gets an [identity assertion](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/): its subject is Alice, its audience `payroll-as`, its resource ContextForge, its scope reading. Iya-STS signs it only because Alice's delegation allows it.
3. **The assistant's token.** It redeems the assertion at `payroll-as` with the JWT DPoP grant and a DPoP proof of its key (RFC 9449). The token that comes back is bound to that key. Its subject is Alice, its actor the assistant, its audience ContextForge, and it carries the ID of Alice's delegation.
4. **Through ContextForge.** The assistant calls the reading tool. ContextForge gets a token about itself at `payroll-as` with client credentials, and exchanges the assistant's token there, with its own as the actor token, for one the payroll service accepts. Its subject is still Alice; its `act` names ContextForge's agent, acting for the assistant; and it was issued on ContextForge's delegation below Alice's. ContextForge asks for reading and paying on every call, and gets reading only, because Alice allowed nothing else. It is ContextForge's first call for Alice, so her account there is made, with the default role.
5. **The decision.** The payroll service introspects the token, then asks Iya-STS's AuthZEN endpoint: the subject is ContextForge's agent, the action `payroll.read`, the resource the payroll tool, and the context names ContextForge's client and its delegation, which leads back through the assistant to Alice. The decision is true, and the assistant answers: "Two overtime entries lack a manager's approval."

**A payment she never allowed** (24:10). Press **Pay Acme for invoice 1042.** ContextForge exchanges the token as on every call, and the payroll service asks again, with the action `payroll.pay`. The answer is status 200 with the decision false, and nobody is paid. The assistant's page says it was refused.

## Step 6: Alice Suspends, and Dana Holds

*In the film: Part 4, 25:12 to 27:16.*

1. **Suspend** (25:22). On the portal, open the delegation and press **Suspend**. Ask for the summary again: Iya-STS refuses the identity assertion, so the assistant never gets a token, and never reaches ContextForge. Press **Resume**, and the assistant may work again.
2. **Dana places a hold** (26:14). In the second browser profile, sign in to the portal as Dana, and open the **Supervision** tab of **Agents**. Find Alice by part of her user name, open the assistant, and press **Place a hold**, with a reason from the list or one of your own. A hold stops the agents that act for one person on one agent host. Ask for the summary again in Alice's browser: the assistant is refused a token. Nothing was deleted: the agent is active, and Alice's delegation is still there.
3. **Dana lifts it** (26:55). The hold waits in Dana's list, with who placed it, when and why. Press **Lift the hold**, and the assistant can work again.

## Step 7: Alice Takes the Delegation Back

*In the film: 27:16 to 28:29.*

On the portal, open the delegation and press **Revoke**. This is not a pause; it is over, and it ends what the assistant passed on to ContextForge. In the film she revokes it while the assistant is working: the assistant's token has not expired, but when ContextForge brings it to `payroll-as` to exchange it, Iya-STS refuses, so the call never reaches the payroll service. Ask again on the assistant's page: it is refused.

## Step 8: Ask, Approve, Go On

*In the film: Part 5, 28:29 to 38:31.*

**How long a request waits** (29:59). On the console, the setting `agents.approvalLifetimeS` (*Approval request lifetime (seconds)*) is how long a payment waits for Alice. When Iya-STS is installed, it is one hour.

1. **She delegates again** (30:21). On the same form, tick **Read payroll entries** and **Pay somebody**, and under **How it may act** `list`, `payroll.read` and `payroll.pay`. The form says paying *does something that cannot be undone* and *you are asked every time*: that follows from the operation classes, not from a choice of hers. One day, and **Allow Payroll assistant**. The assistant hands part of it on to ContextForge again.
2. **The payment waits** (30:45). Press **Pay Acme for invoice 1042.** The payroll service asks, and Iya-STS answers no, with an obligation that names the payment: an approval is needed. ContextForge hands that answer back as it is. The assistant asks for an identity assertion that carries this one payment in `authorization_details` (RFC 9396): `payroll.pay`, the payee Acme Ltd, 100.00 USD, invoice 1042. Iya-STS signs it, because her delegation covers paying, and `payroll-as` answers `authorization_pending`. The assistant's page says it waits.
3. **Alice is told** (32:42). With her portal open on any page, a banner tells her, and the list of requests is updated by itself (Shared Signals, from Iya-STS to its own portal). Mailpit, on port 8025, has the email: which agent asks and what it wants to do, without the amount or the payee, and a link that approves nothing. Asking again changes nothing: there is one request, and one email.
4. **She approves** (34:37). On the approvals page, `/portal/agent-approvals`, she sees which agent asks and for whom, and the call as the assistant sent it: Acme Ltd, 100.00 USD, invoice 1042. She presses **Approve**, and signs in again in a small window, with her password and a code. It is approved, and the page says the assistant has not used it yet.
5. **The payment goes on** (35:34). Press **Ask again** on the assistant's page. It gets its token for this one payment, short-lived and not renewable, and calls again. ContextForge exchanges it with its own token as the actor token, and the new token is for the same payment, for paying only. Alice's approval was for the assistant, and it counts for ContextForge's agent too: that agent is directly below the assistant on its own delegation, and the assistant's application names ContextForge as its gateway (`agents.approvalCarriesToDownstreamActor`, on by default). The payroll service asks once more, and the decision is true. Acme Ltd is paid, once.
6. **The same bill again** (37:11). Press **Pay Acme for invoice 1042.** again. It waits again: one approval was good for one payment. Alice sees it is the bill she has paid already and presses **Deny**. The assistant's next ask gets `access_denied`, and nothing is paid twice.

## Step 9: The Record

*In the film: Part 6, 38:31 to 41:37. The band is red again.*

As the administrator, on the console:

1. **The delegation map** (39:19). The green line from Alice reaches ContextForge, its one application with its agent drawn inside, and the line from ContextForge reaches the payroll service. Both say *token exchange* and how many tokens were issued for Alice. The map does not count identity assertions, so the lines from the assistant say they were never used.
2. **The audit log** (40:39). Search it by the session ID of one of the assistant's runs, for example the one Alice stopped with a pause. Each line says when it happened, which agent it was, and which delegation it worked under; the last says why the run ended.

## Step 10: Stop It

```bash
tests/agent-gateways/contextforge-demo.sh down
```

`down` removes the containers, their volumes, which hold the realm, and the network, and deletes the secrets of the run. `down --images` also removes the images it built.

## Design Note: The Decision at ContextForge

In this tutorial the payroll service asks Iya-STS's AuthZEN endpoint before each call; an external ContextForge plugin on its `tool_pre_invoke` hook could ask the same question before it forwards a call, asking as ContextForge's one application ([Who may call it](authzen.md#who-may-call-it)), and nothing of it is built yet.

## Related

* [Iya-STS and ContextForge, in two videos](contextforge-videos.md): both films, with their chapters
* [Downstream delegation actors](downstream-delegation-actors.md#contextforge): what ContextForge is configured with
* [AuthZEN Authorization API 1.0](authzen.md)
* [Agent delegation](agent-delegation.md) and [Agent approvals](agent-approvals.md)
* [Agents](agents.md): registration, hosts and restriction holds
* [Try the agentgateway tutorial yourself](agentgateway-tutorial-hands-on.md)
