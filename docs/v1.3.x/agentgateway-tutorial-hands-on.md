---
title: "Try the agentgateway tutorial yourself, step by step"
---

# Try the agentgateway Tutorial Yourself, Step by Step

[The agentgateway tutorial videos](agentgateway-tutorial-video.md) show one run: Alice delegates to her payroll assistant, an AI agent, and [agentgateway](downstream-delegation-actors.md) asks Iya-STS before every call the assistant makes. This page takes you through the same story on your own machine.

**It is a live environment, not a recording.** One command starts Iya-STS, agentgateway, the payroll service and the assistant's model, and does the administrator's setup from the video. Then it waits for you. Everything after that you do yourself, in your browser, as Alice, Dana and the administrator. Every call goes through agentgateway and is decided by Iya-STS as it happens, so other values on the forms give other outcomes, and you can try anything else the realm allows. The steps below follow the video, with its timestamps beside each step to compare against.

* TOC
{:toc}

## Before You Start

**This is for local evaluation only.** The service runs in development mode: it checks no password, and nobody needs a second factor. Every port is published on `127.0.0.1`.

You need:

* a checkout of the [iya-sts repository](https://github.com/rcbj/iya-sts);
* Docker, with Compose;
* one browser with two profiles, or one window and one private window. The realm keeps one sign-in per browser, so Alice uses one and Dana the other.

The ports are 8081 for Iya-STS, 9900 for the assistant's page, 9700 for the companion, 8025 for Mailpit, and 3000 and 3001 for agentgateway. If one is taken, set `DEMO_PORT`, `DEMO_ASSISTANT_PORT`, `DEMO_COMPANION_PORT`, `DEMO_MAILPIT_PORT`, `DEMO_GATEWAY_PORT` or `DEMO_GATEWAY_AGENTS_PORT`. [Run the example yourself](downstream-delegation-actors.md#run-the-example-yourself) lists the rest of the settings.

## Step 1: Start It

From the top of the checkout:

```bash
tests/agent-gateways/agentgateway-demo.sh up
```

`up` builds the service's tests image, and starts Iya-STS with postgres, agentgateway 1.8.1, Mailpit and a companion container. The companion has the payroll service with its two tools, reading and paying, and the model the assistant asks. When everything is up, the script prints:

* the realm's base URL, its discovery document, the portal, the console, and the portal's delegations, approvals and supervision pages;
* the user names of Alice, of Dana the supervisor, of the administrator and of an auditor;
* the assistant's page, agentgateway's address, the companion and Mailpit;
* the values Alice enters for her two delegations;
* the story below, in short.

`tests/agent-gateways/agentgateway-demo.sh status` prints those addresses again. Iya-STS has a certificate of its own, so the browser warns you once: accept it for the realm's base URL.

## Step 2: Look at What the Administrator Set Up

*In the video: 5:32 to 21:14.*

`up` did Part 1 of the video for you. Sign in to the console as the administrator to see it:

* the payroll service, its audience and its permissions, and the gateway, an application that exchanges tokens and may ask for decisions;
* the payroll assistant, registered under **Directory → Agents**, active, with Alice as its owner and sponsor, naming the agent host it runs on. It has no OAuth client of its own: the host names the application, and the assistant acts as it;
* the group `agent-supervisors`, with Dana in it, named as the realm's agent supervisors;
* the application Alice signs in to, the application the assistant's host names, which names the gateway's client in `oauthDownstreamDelegationActor` and may be issued identity assertions for `payroll-as` (`oauthIdentityAssertionAudience`);
* the payroll Resource Authorization Server, `payroll-as`, which governs both the gateway and the payroll service. The assistant redeems its identity assertion there, and agentgateway exchanges tokens there.

agentgateway's configuration (15:35 in the video) is already written: its MCP listener is on port 3000.

## Step 3: Alice Delegates Reading

*In the video: 19:45.*

In Alice's browser, sign in to the portal as Alice and open the delegations page for the assistant. The script prints its full address, ending in `/portal/agent-delegations?agent=` and the assistant's id. Unfold **Technical details**, enter the values the script printed for reading (the scopes, audiences, resources, operations, one day until it expires, and two agents in a row), choose **This delegation does not ask you** under Approval, and press **Delegate**.

## Step 4: The Assistant Reads

*In the video: 21:14 to 26:00.*

In Alice's browser, open the assistant's page on port 9900, and press **Summarize this week's payroll exceptions.** The assistant signs Alice in to its application first. She is asked nothing while her portal sign-in lasts. Then it follows the [Identity Assertion Authorization Grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/):

1. Its application exchanges Alice's ID Token at the realm for an identity assertion, addressed to `payroll-as`, for the gateway and for reading.
2. It redeems the assertion at `payroll-as` for its token to agentgateway.
3. It calls the reading tool through agentgateway. agentgateway checks that token against `payroll-as`'s keys and asks Iya-STS.
4. agentgateway exchanges the token at `payroll-as` for the payroll service, and the answer comes back. If the realm refuses the sign-in, the page says why.

**Every token of this step, decoded.** The diagram below is the sequence of one reading call, with the header and payload of each token beside it: the ID Token and the access token of Alice's sign-in, the identity assertion, the DPoP proof sent with its redemption, the assistant's token, and the payroll service's token as the service received it. Each one is from a run of this tutorial in a test realm. Signatures are left out. Open it full size to read the tokens.

[![The sequence of one reading call: Alice signs in, the assistant exchanges her ID Token for an identity assertion and redeems it at payroll-as with a DPoP proof, calls the tool through agentgateway, agentgateway asks Iya-STS and exchanges the token for the payroll service. Beside the sequence, the decoded header and payload of each token](agentgateway-every-call-tokens.svg)](agentgateway-every-call-tokens.svg)

## Step 5: A Payment She Never Allowed

*In the video: 26:00.*

Ask **Pay Acme for invoice 1042.** Alice delegated reading only, so agentgateway is told no, and the payroll service never hears of it.

## Step 6: Suspend and Resume

*In the video: 26:50.*

On the portal's page for the delegation, suspend it, and ask the assistant again: it is refused at once. Resume the delegation, and it reads again.

## Step 7: The Supervisor's Hold

*In the video: 27:36.*

In the other browser, sign in to the portal as Dana and open the supervision page, `/portal/agent-supervision`. Find Alice, open the assistant and place a hold, with a reason. The assistant stops for Alice, and Alice is mailed: Mailpit, on port 8025, shows the notice. Restore the assistant from **held**, and it reads again.

## Step 8: Alice Takes the Delegation Back

*In the video: 29:01.*

Back as Alice, revoke the delegation. The next call is refused, although the token it holds has not expired.

## Step 9: A Payment That Waits for Her Approval

*In the video: 29:50 to 38:39.*

Make a new delegation on the same form, with the values the script printed for reading and paying. Then ask **Pay Acme for invoice 1042.** again:

1. The payment waits. agentgateway asked, and Iya-STS answered that Alice's approval is needed. The assistant asks for an identity assertion that carries this one payment, and redeems it at `payroll-as`, which waits for Alice.
2. **Ask again** on the assistant's page still waits, and asks Alice nothing new.
3. Alice is told on the portal's approvals page, `/portal/agent-approvals`, and Mailpit has the request. She sees what would be paid, to whom and who asks, presses **Approve**, and signs in again with her password and a one-time code, or a passkey: any MFA method the realm allows.
4. **Ask again** goes on, and Acme Ltd is paid 100.00 USD, once.
5. The same bill again waits again. Deny it, and it is not paid twice.

**Every token of the payment, decoded.** The diagram below is the sequence of the payment, with the header and payload of each token beside it: the sign-in's ID Token and access token, the identity assertion that carries the payment in `authorization_details`, the DPoP proof of the redemption that went through once Alice approved, the token for this one payment, and the payroll service's token for it. Each one is from a run of this tutorial in a test realm. Signatures are left out. Open it full size to read the tokens.

[![The sequence of the payment: the assistant asks for an identity assertion that carries the payment, its redemption at payroll-as waits until Alice approves in her portal, then the assistant gets a token for this one payment, agentgateway asks Iya-STS and exchanges it, and the payroll service pays once. Beside the sequence, the decoded header and payload of each token](agentgateway-payment-tokens.svg)](agentgateway-payment-tokens.svg)

## Step 10: The Record

*In the video: 38:39.*

On the console, the delegation map shows Alice, the assistant and the gateway, and the audit log has every step of the task: each token, each decision, the hold, the revocation and the approval.

## Step 11: Stop It

```bash
tests/agent-gateways/agentgateway-demo.sh down
```

`down` removes the containers, their volumes, which hold the realm, and the network, and deletes the secrets of the run, which `up` generated and kept outside the checkout. `down --images` also removes the images it built.

## Related

* [The agentgateway tutorial videos](agentgateway-tutorial-video.md)
* [Downstream delegation actors](downstream-delegation-actors.md): what a downstream delegation actor asks, and how agentgateway is configured
* [Agent delegation](agent-delegation.md) and [Agent approvals](agent-approvals.md)
* [Agents](agents.md): registration, hosts and restriction holds
* [Agent identity](agent-identity.md): the overview of agents in Iya-STS
