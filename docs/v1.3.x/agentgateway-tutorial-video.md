---
title: "Iya-STS and agentgateway: a person's delegation to an AI agent, in two videos"
---

# Iya-STS and agentgateway: A Person's Delegation to an AI Agent

Two narrated videos of one run. Alice works in payroll, and her payroll assistant is an AI agent that calls tools for her. [agentgateway](downstream-delegation-actors.md), configured and not changed, stands in front of every tool and of the assistant's language model, asks Iya-STS before each tool call and exchanges the token on the way. The gateway is an application of the realm, not an agent: Alice delegates to the assistant alone. Iya-STS knows who each party is, keeps Alice's delegation, decides, and keeps the record. The short video tells the story in fourteen minutes; the full one also shows every step of the setup, on the admin console and on agentgateway's own page. [Agent identity](agent-identity.md) explains the model the videos follow.

* TOC
{:toc}

## Try It Yourself

One command starts a live environment on your own machine, set up as the video is, for you to use yourself. [Try the agentgateway tutorial yourself](agentgateway-tutorial-hands-on.md) takes you through it step by step, with the video's timestamps beside each step. The command itself is in [Run the example yourself](downstream-delegation-actors.md#run-the-example-yourself).

## The Videos

* **The short version:** [Iya-STS and agentgateway, in fourteen minutes](https://www.youtube.com/watch?v=pM5OAi4-BvU) (14 min 13 s). Cut from the full video: Alice's delegation, her sign-in, the assistant's read through agentgateway with both token exchanges, the supervisor's hold, Alice taking the delegation back, a payment that waits for her approval, what agentgateway does for security and what it does not, and a recap.

  {% include video.html file="agentgateway-summary.mp4" length="14 min 13 s" %}
  [Watch on YouTube](https://www.youtube.com/watch?v=pM5OAi4-BvU)

* **The full video:** [Iya-STS and agentgateway: a person's delegation to an AI agent, end to end](https://www.youtube.com/watch?v=NPxxsdNCSQE) (41 min 30 s).

  {% include video.html file="agentgateway-tutorial.mp4" length="41 min 30 s" %}
  [Watch on YouTube](https://www.youtube.com/watch?v=NPxxsdNCSQE)

## What Each Part of the Full Video Shows

The colored band at the top of the picture says whose window it is: red for the administrator, green for Alice, orange for Dana, the supervisor, and purple for agentgateway's own page. A blue band is a look behind the scenes, drawn from the messages of the run.

| Starts at | Part | What it shows |
|---|---|---|
| 0:00 | The cast | Alice; the payroll assistant, an AI agent; agentgateway, an application in front of every tool and of the model; the payroll service; and Iya-STS. The gateway asks, Iya-STS decides |
| 1:25 | The map, and who calls whom | The eight steps and the specification of each, then a sequence diagram of every call and the token that comes back |
| 5:32 | Part 1: operation classes and three applications | Which operations read and which are consequential; the payroll service, its audience and permissions; the gateway, an application that exchanges tokens, may ask for decisions and proves who it is with a certificate |
| 10:32 | Rules and the access policy | Which question a request is, the access policy written in ALFA, and the root policy that answers |
| 12:01 | Registering the assistant | Directory, Agents: an owner and a sponsor, a pending agent, its activation with a reason, its client and its host; Dana joins the supervisors, and the realm signs with algorithms agentgateway 1.8.1 knows. Then the resource authorization server, its discovery document and the protected-resource metadata (13:41 to 14:54) |
| 15:35 | Configuring agentgateway | agentgateway's own page: the MCP listener that fails closed, the payroll service behind it, the token exchange, the tokens it accepts, external authorization at Iya-STS with its certificate, and the file the page wrote |
| 19:14 | The sign-in application | The one application Alice signs in to, and the one gateway that may exchange tokens for it |
| 19:45 | Part 2: Alice delegates | In her portal, she picks the assistant, chooses what it may do in plain words, for one day, and sees what she allowed |
| 21:14 | Alice signs in | OpenID Connect sign-in to the application, her consent, and the ID token |
| 22:02 | Part 3: the assistant reads | Alice asks a question; the ID token is traded for an identity assertion, which is redeemed for the assistant's token; agentgateway asks Iya-STS before the call goes through; the token is exchanged again for the payroll service; Alice gets her answer |
| 26:00 | A payment she never allowed | The same question for the paying tool, and the answer is no: the payroll service never hears of it |
| 26:50 | Part 4: Alice suspends and resumes | A suspended delegation, and the assistant refused a token at once |
| 27:36 | The supervisor's hold | Dana finds the agent by its owner and places a hold with a reason; Alice gets an email; the assistant is refused while the hold stands; Dana lifts it |
| 29:01 | Alice takes the delegation back | In the middle of the work: the next call is refused with a token that has not expired |
| 29:50 | Part 5: ask, approve, go on | The whole story on one picture, who keeps what, how long an approval waits, and a new delegation that lets the assistant pay, asked every time |
| 31:56 | The payment waits | agentgateway asks, and Iya-STS answers that an approval is needed. The approval belongs to Alice's delegation to the assistant, not to the gateway: the assistant asks the realm for an identity assertion (ID-JAG) that carries this one payment, and the payroll Resource Authorization Server answers `authorization_pending` while Alice has not answered, an Iya-STS extension. Alice is told in her portal and by email (OpenID CIBA, a third way, is explained and not used in this run), and the assistant tries again |
| 35:30 | Alice approves, and the payment is made once | She sees the request: what would be paid, to whom and who asks. She presses Approve and signs in again, with her password and a one-time code (36:03), and the payment is approved (36:19). A passkey or any other MFA method the realm allows would do as well. The assistant gets its token for that payment, and agentgateway makes its ordinary exchange. On the call the gateway passes the token and its DPoP proof to Iya-STS, which checks the proof, so a copy of the token gets nobody a tool. The call that waited runs once; the same bill again is denied, and what happens if something goes wrong while it waits |
| 38:39 | Part 6: the record | The delegation map, the audit log of the task, and the JSON Schema Iya-STS keeps of each operation's requests, version by version |
| 39:59 | What agentgateway does for security, and what it does not | What agentgateway does in this setup: it checks who gets in, asks Iya-STS before every tool call and gets a new token for each one. Where it is weaker: Iya-STS is not asked about calls to the language model, the list of tools shows every tool, and it does not know post-quantum signatures |
| 40:50 | What you just saw | The recap, and the closing card |

## How It Was Made

The tools, and how the recording, the narration and the captions were put together, are on [How the videos are made](how-the-videos-are-made.md#agentgateway-tutorial-video).

## Related

* [Try the agentgateway tutorial yourself](agentgateway-tutorial-hands-on.md): a live environment on your own machine, step by step
* [Agent identity](agent-identity.md): the overview of agents in Iya-STS
* [Downstream delegation actors](downstream-delegation-actors.md): what a downstream delegation actor asks, and how agentgateway is configured
* [Agent delegation](agent-delegation.md) and [Agent approvals](agent-approvals.md)
* [Agents](agents.md): registration, hosts and restriction holds
* [Envoy external authorization](external-authorization.md): the protocol agentgateway asks with
