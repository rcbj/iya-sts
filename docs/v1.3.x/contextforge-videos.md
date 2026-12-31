---
title: "Iya-STS and ContextForge: an AI agent's delegation, in two videos"
---

# Iya-STS and ContextForge: An AI Agent's Delegation, in Two Videos

Two narrated videos of one run of Iya-STS in product mode with IBM [ContextForge](downstream-delegation-actors.md#contextforge) 1.1.3, configured and not changed. Alice works in payroll, and her payroll assistant is an AI agent that calls a payroll tool for her through ContextForge. ContextForge is one application of the realm, and it is also registered as an agent: in each token exchange it sends a token about itself as the actor token, so every party that acted is named in the token and in the audit trail. Each agent runs on an [agent host](agents.md#agent-hosts), and the host carries its application. Iya-STS issues every token, keeps Alice's delegation, decides every call, and keeps the record. [Agent identity](agent-identity.md) explains the model the videos follow.

* TOC
{:toc}

## Try It Yourself

One command starts a live environment on your own machine, set up as the videos are, for you to use yourself. [Try the ContextForge tutorial yourself](contextforge-tutorial-hands-on.md) takes you through it step by step, with the hands-on video's timestamps beside each step. The command itself is in [Run the ContextForge tutorial yourself](downstream-delegation-actors.md#run-the-contextforge-tutorial-yourself).

## The Videos

* **The diagram film:** [Iya-STS and ContextForge as an agent: an AI agent's delegation, call by call](https://www.youtube.com/watch?v=r1MwDgkMCbI) (29 min 9 s). Alice's two tasks, a list of payroll exceptions and one bill paid, step by step on one large sequence diagram: who calls whom, which specification each step uses, and what each token says. It follows her delegation, its revocation, a payment that waits for her yes, and the delegation map at the end.

  {% include video.html file="iya-sts-contextforge-as-agent-diagram-film-v2.mp4" length="29 min 9 s" %}
  [Watch on YouTube](https://www.youtube.com/watch?v=r1MwDgkMCbI)

* **The hands-on tutorial:** [Iya-STS and ContextForge, hands-on tutorial: the gateway registered as an agent](https://www.youtube.com/watch?v=bR_AA0ikItY) (42 min 31 s). The same story on the screens of the people in it: the administrator sets everything up on the console, Alice delegates on her portal, the assistant reads payroll for her, Alice takes it back, a supervisor places a hold, a payment waits for Alice's yes, and the record shows who did what, for whom.

  {% include video.html file="iya-sts-contextforge-as-agent-tutorial-v4.mp4" length="42 min 31 s" %}
  [Watch on YouTube](https://www.youtube.com/watch?v=bR_AA0ikItY)

## The Chapters of the Diagram Film

| Starts at | Chapter |
|---|---|
| 0:00 | Introduction |
| 0:45 | What Alice wants done |
| 2:07 | Eight steps to one answer |
| 3:22 | The whole story on one picture |
| 4:35 | Steps 1 and 2: setup, and Alice delegates |
| 6:44 | Steps 3 and 4: the sign-in, and the assistant's token |
| 10:52 | Steps 5 and 6: ContextForge trades the token |
| 14:15 | Steps 7 and 8: the payroll service asks, then answers |
| 15:58 | Steps 9 and 10: Alice takes the delegation back |
| 17:33 | Steps 11 to 13: delegating again, now to pay |
| 20:23 | Steps 14 to 16: Alice approves one payment |
| 24:29 | Steps 17 and 18: taken back again |
| 26:34 | Step 19: the delegation map, and the record |
| 28:16 | What happened |

## The Chapters of the Hands-On Tutorial

The colored band at the top of the picture says whose window it is: red for the administrator, green for Alice, and orange for Dana, the supervisor. A blue band is a look behind the scenes, drawn from the messages of the run.

| Starts at | Chapter | What it shows |
|---|---|---|
| 0:00 | Introduction | Alice's two tasks: summarize this week's payroll exceptions, and pay a bill from Acme |
| 2:17 | Who is who: the people, the programs, and Iya-STS | The administrator, Alice and Dana; the assistant on its host, ContextForge as one application with its agent on a host of its own, and the payroll service |
| 3:35 | The map: who calls whom, and the specification of each step | The eight steps, and ContextForge's actor token |
| 5:53 | Part 1: the administrator sets it up | The operation classes: which operations read, and which are consequential |
| 7:31 | Three applications | The payroll service, its permissions and its AuthZEN group; the access policy in ALFA; ContextForge, which exchanges tokens and uses client credentials for its actor token |
| 11:27 | The agents, each on its host | Each host made first, carrying its application; the assistant and ContextForge's agent, each naming its host, activated with a reason; Dana as Agent Supervisor; the payroll Resource Authorization Server; ContextForge's own setup; the assistant's application |
| 17:26 | Part 2: Alice decides what it may do | Her delegation in plain words, for one day, and ContextForge's delegation below hers; her sign-in and the ID Token |
| 20:21 | Part 3: the assistant works | The identity assertion, the assistant's token, ContextForge's exchange with its actor token, the AuthZEN decision, and her answer; a payment she never allowed, refused |
| 25:12 | Part 4: Alice stops it | She suspends the delegation and resumes it |
| 25:58 | The supervisor steps in | Dana places a hold, the assistant is refused, Dana lifts it; Alice takes the delegation back in the middle of the work |
| 28:29 | Part 5: ask, approve, go on | A new delegation that lets the assistant pay, the payment that waits, Alice told on her portal and by email, her approval with a fresh sign-in, the payment made once, and the same bill again denied |
| 38:31 | Part 6: the record | The bill, the delegation map, and the audit log of one run |
| 41:37 | What you just saw | The recap, and the closing card |

## How They Were Made

The tools, and how the recording, the narration and the captions were put together, are on [How the videos are made](how-the-videos-are-made.md#contextforge-diagram-video).

## Related

* [Try the ContextForge tutorial yourself](contextforge-tutorial-hands-on.md): a live environment on your own machine, step by step
* [Downstream delegation actors](downstream-delegation-actors.md): what a downstream delegation actor asks, and how ContextForge is configured
* [Agent identity](agent-identity.md): the overview of agents in Iya-STS
* [Agent delegation](agent-delegation.md) and [Agent approvals](agent-approvals.md)
* [Agents](agents.md): registration, hosts and restriction holds
* [Iya-STS and agentgateway, in two videos](agentgateway-tutorial-video.md)
