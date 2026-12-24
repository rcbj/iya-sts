---
title: "Risk scoring, in one video"
---

# Risk scoring, in one video

A narrated video about [risk scoring](risk-scoring.md): how iya-sts scores every sign-in against how that person usually signs in and what is known about the network, and what the realm's issuance policy does with the score. iya-sts runs in **product mode**, and everything is configured on camera, on the admin console. The sign-ins are made at the realm's user portal.

What the video shows:

* **The datasets:** accepting each provider's terms, then loading DB-IP Lite's city and ASN databases, the Tor Project's exit list and a FireHOL reputation list. Each one then shows its version, row count and attribution, and a lookup shows what they say about one address;
* **The realm:** a new trust realm, `acme`, with its own risk lines (`risk.minimumHistory` lowered to three for the demonstration), its own operator deny list naming one network, and Alice in its directory;
* **Alice's sign-ins** from her own computer at home: UNSCORED while there is too little history, then LOW;
* **A new computer** (a Mac): MEDIUM, so the issuance policy asks for her second factor;
* **A café**, another network: still LOW;
* **Somebody else** on the flagged network, guessing her password and then using the real one: HIGH, and refused before the second factor;
* **The portal:** Alice's Recent sign-ins, and *This wasn't me*, which raises her standing to HIGH and ends every session she holds;
* **The console:** each assessment factor by factor, people by current standing, her standing on her directory page, and **Monitoring → Risk scoring**.

* TOC
{:toc}

## The video

* **Video:** [Risk scoring in Iya-STS](https://www.youtube.com/watch?v=BqdPTa0R8EQ) (6 min 44 s)

  {% include video.html file="risk-scoring.mp4" length="6 min 44 s" %}
  [Watch on YouTube](https://www.youtube.com/watch?v=BqdPTa0R8EQ)

## The setup

**One realm, `acme`,** created on camera, in a service in product mode. The default realm holds only the administrator.

**Four places to sign in from.** Alice's home is the address her browser reaches the service from. The café and the flagged network are two other Docker networks, each with a small forwarding proxy on it, so a sign-in through one arrives from that network's address: `10.72.10.50` for the café and `10.72.66.66` for the flagged network. The new computer is the same home network with a browser that reports itself as Chrome on a Mac, and the other person's is Chrome on Windows. These are private addresses, so the geolocation and network datasets say nothing about them; the address, the browser and the operating system are what the model compares.

**The datasets** were downloaded from their providers before the recording and loaded on camera:

| Dataset | Provider and file | Licence |
|---|---|---|
| Geolocation | DB-IP Lite, city, December 2026 (`.csv.gz`) | CC BY 4.0 |
| Network (ASN) | DB-IP Lite, ASN, December 2026 (`.csv.gz`) | CC BY 4.0 |
| Tor exit nodes | the Tor Project's exit list | as published by the Tor Project |
| IP reputation | FireHOL level 3 (`firehol_level3.netset`) | each list's own terms |

**FireHOL level 1 works as well, as of 1.2.0.** The video uses level 3 because, when it was recorded, level 1's bogon entries (`10.0.0.0/8` among them) marked every private-network sign-in as a bad-reputation address. The reputation list is now never counted for a private, loopback or reserved address (#3003), so level 1 can be loaded as published.

**What the score is.** The model is a likelihood ratio, the product of a factor for the network, one for the browser and one for the person, times any evidence: a list the address is on, refused passwords in the last hour. A realm's settings decide where MEDIUM and HIGH begin (3 and 10 by default), and its issuance policy decides what each level costs: at MEDIUM a second factor, at HIGH a refusal. [Risk scoring](risk-scoring.md) explains each factor and setting.

## The shots

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | Risk scoring · every sign-in is scored | Risk scoring in iya STS. Every sign-in is compared with how that person usually signs in, and with what is known about its network. We load the datasets, configure a realm, then sign in as alice from home, a new computer and a café; then somebody else tries her password. |
| 2 | Administrator — iya STS admin console | Monitoring → Risk → Whose data, on what terms | Before any realm: the datasets the scoring reads. iya-sts ships none of them. Each comes from its provider, under that provider's licence, and the administrator accepts those terms when loading it. |
| 3 | Administrator — iya STS admin console | Risk → Load a dataset: DB-IP Lite city, December 2026 (CC BY 4.0) | First, geolocation: D B I P's free city database for December, gzipped, as D B I P publishes it. Seven and a half million address ranges. The file is stored, and the load runs in the background. |
| 4 | Administrator — iya STS admin console | Risk → Load a dataset: ASN (DB-IP), Tor exit nodes (Tor Project), IP reputation (FireHOL level 3) | Then the network each address belongs to, from D B I P too; the Tor Project's current list of exit nodes; and FireHOL's level three reputation list, the addresses reported for attacks in the last thirty days. Each one goes through the same form. |
| 5 | Administrator — iya STS admin console | Risk → Datasets: each one active, with its version, its rows and its attribution | On the Datasets tab, each is active once it has loaded: its version, how many rows, and the attribution its licence asks for. A newer file replaces a version, and an old one can be rolled back to. Google's list of revoked Android attestation keys the service fetches on its own. |
| 6 | Administrator — iya STS admin console | Risk → Lookups: what the datasets say about 171.25.193.25 | A lookup shows what they say about one address: Stockholm, its network, and the Tor Project's exit list, with each provider's attribution. alice's networks in this demonstration are private addresses: they have no country and no network, but the lists still match them. |
| 7 | Administrator — iya STS admin console | Server configuration → Trust realms: define the realm acme | First, the realm. The administrator defines a new trust realm, acme, with its own D N S domain. A realm has its own people, its own settings, and its own risk history. |
| 8 | Administrator — iya STS admin console | acme → Monitoring → Risk → Settings: the realm's own risk lines | Now into acme, Monitoring, Risk. Every risk setting can be set per realm. A score of three or more is medium, ten or more is high. And before a person is scored at all, the model needs earlier sign-ins: five by default. For this demonstration acme needs three. |
| 9 | Administrator — iya STS admin console | Load a dataset → acme's operator deny list: one flagged network, 10.72.66.0/24 | The same tab takes a list pasted in. acme's own operator deny list: its security team has flagged one network, and a sign-in from it is multiplied by twenty. |
| 10 | Administrator — iya STS admin console | acme → Directory → Users: alice, with a first password | Last, a person: alice, in acme's directory, with a first password the administrator types. She will replace it, and set up her authenticator app, at her first sign-in. |
| 11 | Alice — user portal, her own computer, at home | Sign-in 2: password and code — UNSCORED | Alice signed in once already, off camera, to choose her password and set up her authenticator app. Here is her second sign-in, at acme's portal: her password, then her code. |
| 12 | Alice — user portal, her own computer, at home | Recent sign-ins: both UNSCORED — too little history to compare with | In the portal, Recent sign-ins. Every sign-in is checked against how she usually signs in. Both are unscored: with fewer than three earlier sign-ins there is nothing yet to compare with. |
| 13 | Alice — user portal, her own computer, at home | Sign-in 3: same computer, same network | Sign-in three, from the same computer and the same network. |
| 14 | Alice — user portal, her own computer, at home | Sign-in 4: now there is history — LOW | And sign-in four. Now there are three earlier ones. |
| 15 | Alice — user portal, her own computer, at home | LOW: everything about this sign-in is familiar | Low. Her address, her browser, her operating system: all familiar, so the score is well under one. |
| 16 | Administrator — iya STS admin console | Monitoring → Risk → Sign-ins assessed: the score is a product of factors | The administrator's view of the same sign-ins: acme, Monitoring, Risk, Sign-ins assessed. The score is the model of Freeman and colleagues: a likelihood ratio, the product of a factor for the network, one for the browser, and one for the person. Each is below one, because each is familiar. |
| 17 | Alice — user portal, a NEW computer (a Mac), at home | A new computer: a Mac, on the same home network | Now alice signs in from a new computer. To play it, this window reports itself as Chrome on a Mac. Same network, same password, same code. |
| 18 | Alice — user portal, a NEW computer (a Mac), at home | MEDIUM: an unfamiliar browser and operating system | Medium. The browser and its operating system are new to her, and the browser factor alone is several times the line. At medium, acme's issuance policy asks for a second factor. She gave one, her code, so she is in, and the sign-in is recorded. |
| 19 | Alice — user portal, her own computer, at a café (another network) | Her own computer, from a café: another network | Her own computer again, this time from a café: another network, so another address. |
| 20 | Alice — user portal, her own computer, at a café (another network) | LOW: a new network on its own stays under the line | Still low. A new network raises the score, by nearly two, but on its own, with a familiar browser, it stays under the medium line. |
| 21 | Somebody else — a Windows computer, on a network acme deny-lists | Somebody else, on the flagged network, guessing alice's password | Now somebody else. A Windows computer, on the network acme flagged. First, guesses at alice's password. Five of them, all refused. |
| 22 | Somebody else — a Windows computer, on a network acme deny-lists | Then her real password: accepted — and the sign-in refused by policy | Then her real password, stolen somewhere. The password is accepted, and the sign-in is refused: high risk. It never reaches the code. |
| 23 | Alice — user portal, her own computer, at home | Back home: alice signs in | Back home, alice signs in. |
| 24 | Alice — user portal, her own computer, at home | Recent sign-ins: a HIGH attempt from a Windows computer she does not own | Her Recent sign-ins show the attempt: a Windows computer, on a network she has never used, high, and refused. It was not her. |
| 25 | Alice — user portal, her own computer, at home | "This wasn't me": her standing goes to HIGH and every session she holds is ended | She says so. This wasn't me puts her standing at high, and acme's risk response ends every session she holds, this one too. Next, she should change her password. |
| 26 | Administrator — iya STS admin console | Sign-ins assessed: the refused attempt, factor by factor | In the console, the refused attempt, factor by factor. The model alone, a new network times a new browser, is about seventeen: already high. Then the evidence: acme's deny list, times twenty, and five refused passwords in the last hour, times three. high, and refused. |
| 27 | Administrator — iya STS admin console | People by current standing: alice HIGH, reported-not-me | People by current standing: alice is high, for the reason she gave. |
| 28 | Administrator — iya STS admin console | Directory → Users → alice: her standing, large, on her page — and no session left | And on alice's own page in the directory: her standing, large, where nobody can miss it, with its reason. And no active sessions: all of them were ended. |
| 29 | Administrator — iya STS admin console | Monitoring → Risk scoring: the realm's sign-ins by level, signal and decision | Monitoring, Risk scoring: acme's sign-ins counted by level, by signal and by decision, and what people said about them. It is what the lines and factors are calibrated from. |
| 30 | Closing card | Familiar is LOW; new things raise the score; evidence decides; the issuance policy acts | Familiar sign-ins score low. Something new raises the score, and at medium the policy asks for a second factor. Evidence, a deny list or a run of refused passwords, multiplies it, and at high the sign-in is refused even with the right password. Every number is shown, to the person and to the administrator, and every line is a realm setting. |

## How it was made

The tools, and how the recording, the narration and the captions were put together, are on [How the videos are made](how-the-videos-are-made.md#risk-scoring-video).

## Related

* [Risk scoring](risk-scoring.md): the model, every signal and setting, and the datasets
* [Trust realms](trust-realms.md): a realm's own settings and people
* [Sessions](sessions.md): what *This wasn't me* ends
