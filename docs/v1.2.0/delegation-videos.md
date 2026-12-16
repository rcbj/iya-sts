---
title: "Delegation and impersonation, token by token: six videos"
---

# Delegation and impersonation, token by token: six videos

Six narrated videos, each under five minutes, that follow one person's request through four tiers in every protocol iya-sts can delegate in. **bob** signs in to a web application, **webapp1**, which calls an API gateway, **apigw1**, which calls a service bus, **esb1**, which calls the service provider at the end, **sp1**. At each hop the tier trades the token it was handed for one about bob, addressed to the next tier. With **delegation** the last token says *this is bob, and esb1 is acting for him, after apigw1, after webapp1*; with **impersonation** it says only *this is bob*.

The first video makes the configuration; the other five run the chain over RFC 8693 token exchange, WS-Trust, Kerberos (twice) and GNAP **on that same configuration**, with nothing changed between them but the two settings video 5 and video 6 turn on and off on camera. Each video points out the claims that matter in each token, shows the sequence diagram of each run, and ends on the console's delegation register and its picture. iya-sts runs in product mode. [Delegation and impersonation](delegation.md) is the reference for everything shown.

* TOC
{:toc}

## The cast

One directory entry per party, in every protocol: an application is the OAuth client, the WS-Trust `AppliesTo`, the SAML entity, the Kerberos service (its SPN in `krb5ServicePrincipalName`, its keys on the same entry) and the GNAP client at once.

| Party | Who | Its delegation rule |
|---|---|---|
| bob | the person; a password and an authenticator app | not protected: anybody permitted may act for him |
| webapp1 | the web application bob signs in to | `appAllowedToDelegateTo` apigw1 |
| apigw1 | the API gateway | `appAllowedToDelegateTo` esb1 |
| esb1 | the service bus | `appAllowedToDelegateTo` sp1 (set on camera in video 1) |
| sp1 | the service provider at the end | none: nothing comes after it |

Every acting tier allows both semantics (`appDelegationSemantics` delegation and impersonation) and delegates unless asked otherwise (`appDefaultDelegationSemantics` delegation). The same through the management API, for one tier:

```bash
curl -s -X POST "$STS/admin-api/applications/add" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"application":"esb1","attribute":"appAllowedToDelegateTo","value":"sp1"}'
curl -s -X POST "$STS/admin-api/applications/add" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"application":"esb1","attribute":"appDelegationSemantics","value":"impersonation"}'
```

**The client** in every video is a local instance of the [OAuth2/OIDC debugger](https://idptools.com), which plays each tier in turn: a local one because the Kerberos videos speak to the KDC over TCP port 88, which a page in a browser cannot.

**Which reading is iya-sts's.** RFC 8693 defines delegation and impersonation; WS-Trust, Kerberos and GNAP do not use the words. That `ActAs` is delegation and `OnBehalfOf` impersonation, that S4U2Self is impersonation, and that a GNAP user assertion is impersonation and a GNAP derivation delegation, is how iya-sts files each act, and the narration says so each time.

## Tools used

The tools these videos were made with:

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | The [protocol debugger](https://github.com/rcbj/id-proto-debugger), run locally |
| Browser control and screen capture | Google Chrome (headless for the console, a visible window for the client), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Second factor (videos 2, 4, 5 and 6) | `oathtool`, for the authenticator app's codes |
| Sequence diagrams | From the article [Iya-STS: Delegation Chains, Token By Token](https://medium.com/p/f44c6b843f20) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

No screen recorder application or video editor was used.

The licences of the recording tools are on [how the flow videos were made](oidc-saml-flow-demos-production.md#licences).

## 1. One configuration for every protocol

* **Video:** [delegation-1-configuration.mp4](videos/delegation-1-configuration.mp4) (3 min 08 s)

  <video controls preload="metadata" width="100%" src="videos/delegation-1-configuration.mp4"></video>

* **The chain in the abstract**: four tiers, one person, and what the last token says under each semantics.
* **One entry per tier**: webapp1's protocol families, all ticked on one application, and its delegation rules on the *Every protocol* tab.
* **Configured on camera**: esb1 is given its rule — may delegate to sp1, by delegation or impersonation — and the delegation page's *Who may act for whom* table then shows the whole chain, webapp1 → apigw1 → esb1 → sp1.
* **bob**: an ordinary person, not marked never-delegate.

## 2. RFC 8693 token exchange: delegation and impersonation

* **Video:** [delegation-2-token-exchange.mp4](videos/delegation-2-token-exchange.mp4) (4 min 39 s)

  <video controls preload="metadata" width="100%" src="videos/delegation-2-token-exchange.mp4"></video>

* **bob signs in** to webapp1 with the code flow and PKCE, a password and then his authenticator app, and consents; his access token is for apigw1.
* **Delegation**: each tier exchanges the token it was handed, with its own actor token, and `act` grows by one actor per hop. sp1's token is bob's, with `act` esb1, then apigw1, then webapp1, nested.
* **Impersonation**: the same hops with `exchange_semantics=impersonation`, iya-sts's extension, and no actor token; sp1's token is bob's with no `act` at all.

## 3. WS-Trust: ActAs and OnBehalfOf

* **Video:** [delegation-3-wstrust-actas-onbehalfof.mp4](videos/delegation-3-wstrust-actas-onbehalfof.mp4) (4 min 39 s)

  <video controls preload="metadata" width="100%" src="videos/delegation-3-wstrust-actas-onbehalfof.mp4"></video>

* **bob signs in** to webapp1 with a WS-Trust Issue for a SAML 2.0 token.
* **ActAs**: each tier presents the token it was handed in `ActAs`, with its own credential. sp1's SAML 2.0 token names three delegates, oldest first; the last hop again as SAML 1.1 carries a delegates attribute, and as a JWT the RFC 8693 `act` claim.
* **OnBehalfOf**: the same hops, and every token issued is simply bob's, with no delegation condition.

## 4. Kerberos: S4U2Proxy and S4U2Self

* **Video:** [delegation-4-kerberos-s4u.mp4](videos/delegation-4-kerberos-s4u.mp4) (4 min 34 s)

  <video controls preload="metadata" width="100%" src="videos/delegation-4-kerberos-s4u.mp4"></video>

* **bob's ticket-granting ticket**: in product mode the KDC issues none on a password alone. bob's laptop armors the request (FAST, RFC 6113) with its own host principal, and inside the armor go the code from his authenticator app and his password as the PIN (RFC 6560).
* **S4U2Proxy all the way**: each tier presents the ticket it received as evidence; sp1's ticket is bob's, with webapp1, apigw1 and esb1 in the transited list.
* **S4U2Self, then S4U2Proxy**: apigw1 starts the chain from bob's name alone, with `PA-S4U-X509-USER`; bob never touches Kerberos, and webapp1 is not in the chain.

## 5. Kerberos: the Microsoft extensions

* **Video:** [delegation-5-kerberos-microsoft-extensions.mp4](videos/delegation-5-kerberos-microsoft-extensions.mp4) (3 min 35 s)

  <video controls preload="metadata" width="100%" src="videos/delegation-5-kerberos-microsoft-extensions.mp4"></video>

* **Unconstrained delegation**: webapp1 is trusted for delegation, so bob's ticket to it carries `ok-as-delegate`, and bob's forwarded TGT reaches esb1 as bob with no rule asked.
* **Resource-based constrained delegation**: apigw1 → sp1 is refused without the resource-based bit (`KDC_ERR_BADOPTION`); with it the KDC reads sp1's own list, `appAllowedToActOnBehalfOf`, which names apigw1.
* **A protected person**: *Never delegate this person* on bob (`stsNotDelegated`, Active Directory's *account is sensitive and cannot be delegated*, which membership of Protected Users turns on too), and the same request is refused with `KDC_ERR_POLICY`.

## 6. GNAP: interaction, user assertion and derivation

* **Video:** [delegation-6-gnap.mp4](videos/delegation-6-gnap.mp4) (4 min 54 s)

  <video controls preload="metadata" width="100%" src="videos/delegation-6-gnap.mp4"></video>

* **Interaction**: webapp1 asks for apigw1's rights with a redirect interaction; bob signs in at iya-sts and approves the grant himself. His token is bound to webapp1's key and carries no `act`.
* **Derivation** (RFC 9767): apigw1 derives a narrower token for esb1, and esb1 one for sp1; `act` names esb1, then apigw1, then webapp1.
* **User assertion**: webapp1 is made a trusted client (`gnapSkipInteraction`, RFC 9635 section 2.3.3) only so that one cast can show both kinds; it presents bob's ID Token and is issued his token with nobody asked. The derivations follow as before, and the setting is turned off again.

## How they were made

Recorded against iya-sts 1.2.0 in product mode, on one container, with a local debugger; the tools are listed under [Tools used](#tools-used). The sequence diagrams are from the article [Iya-STS: Delegation Chains, Token By Token](https://medium.com/p/f44c6b843f20), which the narration follows. Making them found and fixed, in iya-sts: a Kerberos service is now the application that lists its SPN, so each tier is one entry in every protocol (#2675), and the KDC verifies `PA-S4U-X509-USER` under the request's subkey when there is one (#2706). In the debugger: WS-Trust `ActAs` and `OnBehalfOf` chains, token exchange's *Use as next subject token* and its claims tab, FAST armor with OTP pre-authentication, and S4U2Self with `PA-S4U-X509-USER`.

## Narration: one configuration

10 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Delegation chains · One configuration for every protocol | Delegation chains, part one: one configuration for every protocol. The same directory entries govern token exchange, WS-Trust, Kerberos and GNAP. |
| 2 | Sequence diagram | Four tiers, one person: each hop trades its token for one about bob, addressed to the next tier | Four tiers, one person. bob signs in to webapp1. webapp1 calls apigw1, apigw1 calls esb1, and esb1 calls sp1. At each hop the tier trades the token it was handed for one about bob, addressed to the next tier. With impersonation the last token says only: this is bob. With delegation it also names who is acting for him: esb1, after apigw1, after webapp1. |
| 3 | Administrator — admin console | webapp1: one application entry, every protocol family ticked | In iya STS each tier is one application entry, whatever protocol it speaks. webapp1's entry is ticked for OAuth and OpenID Connect, SAML 2.0 and 1.1, WS-Trust, Kerberos and GNAP. One entry is the OAuth client, the relying party, the Kerberos service and the GNAP client. |
| 4 | Administrator — admin console | webapp1's delegation rules: may delegate to apigw1, by delegation or impersonation | The delegation rules are on the Every protocol tab, because they are not kept per protocol. webapp1 may delegate to apigw1, and it may use delegation or impersonation, with delegation as the default. These echo Active Directory: a list of services an account may delegate to, and allowing impersonation plays the role of the option called: trusted to authenticate for delegation. |
| 5 | Administrator — admin console | Configured on camera: esb1 may delegate to sp1, by delegation or impersonation | esb1 has no rule yet, so the administrator adds it now. Allowed to delegate to: sp1. Delegation and impersonation both ticked. Save writes it to esb1's one entry, for every protocol at once. |
| 6 | Administrator — admin console | The chain, as the delegation page draws it: webapp1 → apigw1 → esb1 → sp1 | The delegation page draws the result: webapp1 to apigw1, apigw1 to esb1, and now esb1 to sp1. apigw1 and esb1 have the same semantics as webapp1. Token exchange, WS-Trust and Kerberos all read these rules. |
| 7 | Administrator — admin console | bob: an ordinary person, not marked never-delegate | And bob, the person every chain is about. He signs in with a password and an authenticator app. Nothing on his entry says never delegate him, so the tiers may act for him. Video five turns that protection on. |
| 8 | Administrator — admin console | The register: every act, from every protocol, issued or refused | Each protocol asks in its own words: token exchange's actor token, WS-Trust's ActAs and OnBehalfOf, Kerberos's S4U extensions, GNAP's user assertions and token derivation. iya STS answers all of them from this one configuration, and records every act here. |
| 9 | Administrator — admin console | The same acts as a picture | And as a picture: the four tiers and bob, whichever protocol they acted in. The next five videos fill it in. |
| 10 | Closing card | One entry per tier, one set of rules, used by every protocol | One entry per tier and one set of rules, written once and used by every protocol. The next five videos run the chain over each of them. |

## Narration: token exchange

21 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Delegation chains · Token exchange: delegation and impersonation | Delegation chains, part two: OAuth 2.0 token exchange, RFC 8693. In delegation, the token records who acted for bob; in impersonation, it does not. |
| 2 | Administrator — admin console | The same configuration: who may act for whom | This is the chain from video one, unchanged. For token exchange, apigw1 and esb1 also hold the token exchange grant, and client credentials so each can prove who it is with an actor token. |
| 3 | id-proto-debugger — each tier's OAuth 2.0 client | webapp1 discovers iya STS | The debugger plays every tier. First webapp1, a browser application, reads iya STS's OpenID Connect discovery document. |
| 4 | id-proto-debugger — each tier's OAuth 2.0 client | Code flow with PKCE: client webapp1, resource apigw1 | bob signs in to webapp1 with the authorization code flow and PKCE. The resource parameter names apigw1, the API webapp1 is about to call, so the access token is addressed to it. |
| 5 | id-proto-debugger — each tier's OAuth 2.0 client | bob signs in: password, then his authenticator app | iya STS asks bob for his password, then for a code from his authenticator app. In product mode everybody has a second factor. |
| 6 | id-proto-debugger — each tier's OAuth 2.0 client | bob allows webapp1: openid and app1-scope, for use at apigw1 | Then bob is asked to consent: webapp1 gets the openid and app1 scope scopes, to be used at apigw1. He allows it. |
| 7 | id-proto-debugger — each tier's OAuth 2.0 client | The code redeemed at the token endpoint | Back in webapp1, the authorization code is redeemed at the token endpoint, with the PKCE verifier. |
| 8 | id-proto-debugger — each tier's OAuth 2.0 client | bob's access token: sub bob, aud apigw1, scope, teams, tier | The access token is about bob: its subject is his directory identifier, and its username claim says bob. The audience is apigw1 and the scope is app1 scope. teams and tier are bob's group and custom claim, and amr says he used a password and a one-time code. |
| 9 | Sequence diagram | Delegation: each tier sends its own actor token, and act grows by one actor per hop | Here is the delegation run as a sequence. Each middle tier gets its own actor token with client credentials and sends it with the token it was handed, so the act claim grows by one actor at every hop: apigw1 over webapp1, then esb1 over both. |
| 10 | id-proto-debugger — each tier's OAuth 2.0 client | apigw1 exchanges bob's token for esb1 — delegation, with its own actor token | apigw1 now calls esb1 for bob. bob's token is the subject token; apigw1 gets its own actor token with client credentials; the audience is esb1. |
| 11 | id-proto-debugger — each tier's OAuth 2.0 client | Still bob, now for esb1; act: apigw1, with webapp1 nested inside | The new token is still about bob, now addressed to esb1, and it carries an act claim. apigw1 is the current actor, and nested inside it is webapp1, the application bob signed in to: that is where the chain starts. |
| 12 | id-proto-debugger — each tier's OAuth 2.0 client | esb1 → sp1: Use as next subject token, esb1's actor token | Use as next subject token carries it to the next hop. esb1 gets its own actor token and exchanges it for sp1. |
| 13 | id-proto-debugger — each tier's OAuth 2.0 client | sp1's token: bob, for sp1, act esb1 → apigw1 → webapp1 | This is what sp1 receives. Still bob, with his scope, teams and tier. The outermost act is esb1, the current actor, then apigw1, then webapp1. The whole chain travels in the token, most recent first. |
| 14 | Sequence diagram | Impersonation: each tier asks for impersonation, and no act is recorded | And the impersonation run. Each tier exchanges the token it was handed and asks for impersonation, so no act claim is recorded. |
| 15 | id-proto-debugger — each tier's OAuth 2.0 client | Impersonation: bob's token again, exchange_semantics=impersonation, no actor token | Now impersonation: bob's token again, no actor token, and exchange semantics, iya STS's extension parameter, set to impersonation. Without it, the default is delegation. |
| 16 | id-proto-debugger — each tier's OAuth 2.0 client | bob, for esb1, and no act claim | The token is about bob and addressed to esb1, and its claims end at scope: there is no act claim. esb1 cannot tell that apigw1 or webapp1 were involved. |
| 17 | id-proto-debugger — each tier's OAuth 2.0 client | esb1 → sp1, impersonation again | esb1 does the same for sp1. |
| 18 | id-proto-debugger — each tier's OAuth 2.0 client | sp1's token: bob, for sp1, no act at all | sp1 receives a token about bob, with his claims, and nothing in it names webapp1, apigw1 or esb1. |
| 19 | Administrator — admin console | The delegation register: every exchange, delegation and impersonation | The impersonated token doesn't record the chain, but iya STS does. The register has one row per exchange: delegation or impersonation, who the token is about, who asked, the target, and the rule that allowed it. |
| 20 | Administrator — admin console | The same acts as a picture, beside video three's WS-Trust acts | And the picture, with video three's WS-Trust acts beside these: one configuration, one register. |
| 21 | Closing card | Delegation nests every actor in act; impersonation names none; the register records both | Delegation gives sp1 a token whose act claim names every party that acted for bob. Impersonation gives a token about bob alone. The register records both. |

## Narration: WS-Trust

20 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Delegation chains · WS-Trust: ActAs and OnBehalfOf | Delegation chains, part three: WS-Trust. WS-Trust defines the ActAs and OnBehalfOf elements; iya STS reads ActAs as delegation and OnBehalfOf as impersonation. |
| 2 | Administrator — admin console | The series' configuration: who may act for whom | This is the chain from video one. bob signs in to webapp1. webapp1 calls apigw1, apigw1 calls esb1, and esb1 calls sp1. Each application names the next one it may delegate to, and allows both delegation and impersonation. The same entries govern token exchange, Kerberos and GNAP. |
| 3 | id-proto-debugger — each tier's WS-Trust client | bob signs in to webapp1: Issue, SAML 2.0, AppliesTo webapp1 | The debugger plays every tier. First, webapp1 signs bob in with a WS-Trust Issue request, version 1.4, asking for a SAML 2.0 token addressed to webapp1. The credential is bob's user name token. bob has an authenticator app, so the password is an app password scoped to WS-Trust. |
| 4 | id-proto-debugger — each tier's WS-Trust client | bob's token: subject bob, audience webapp1, teams, roles, tier | The assertion's subject is bob, its audience is webapp1, and its authentication context says a password over TLS. Three attributes come from the directory: teams, from bob's group; roles, from the role that group holds; and tier, webapp1's own claim about bob. |
| 5 | Sequence diagram | ActAs: each tier asks for a token for the next one, with the token it was handed in ActAs | Here is the ActAs run as a sequence. Each tier proves who it is, puts the token it was handed in ActAs, and asks for one addressed to the next tier. In the post each tier first gets a token of its own; here each signs with its service account directly. The tier is the same either way. |
| 6 | id-proto-debugger — each tier's WS-Trust client | webapp1 → apigw1: bob's assertion in ActAs, webapp1's own credential | webapp1 now calls apigw1 for bob. Use as next ActAs puts bob's assertion in ActAs, which iya STS reads as delegation. AppliesTo is apigw1, and webapp1 authenticates as itself, with its service account. |
| 7 | id-proto-debugger — each tier's WS-Trust client | Still bob, now for apigw1, and one delegate: webapp1 | The new assertion is still about bob, now for apigw1, and it carries a Delegation Restriction condition naming one delegate: webapp1. |
| 8 | id-proto-debugger — each tier's WS-Trust client | apigw1 → esb1, the same way | apigw1 does the same for esb1. |
| 9 | id-proto-debugger — each tier's WS-Trust client | esb1 → sp1, the last hop | And esb1 for sp1, the end of the chain. |
| 10 | id-proto-debugger — each tier's WS-Trust client | sp1's token: bob, three delegates oldest first, bob's own attributes | This is what sp1 receives. The subject is still bob, the audience is sp1, and the delegates are listed oldest first: webapp1, apigw1, then esb1, each with the instant it acted. The attributes are bob's, not the tiers': his team, his role, and his tier. |
| 11 | id-proto-debugger — each tier's WS-Trust client | esb1's last hop again, as SAML 1.1: the delegates attribute | esb1's last hop again, asking for SAML 1.1. SAML 1.1 has no delegation condition, so iya STS names the same three parties in a delegates attribute. |
| 12 | id-proto-debugger — each tier's WS-Trust client | And as a JWT: the RFC 8693 act claim, nested, most recent outermost | And as a JWT. The chain is now token exchange's nested act claim: the outermost act is esb1, the current actor, then apigw1, then webapp1. The subject is still bob. |
| 13 | Sequence diagram | OnBehalfOf: the same hops, and every token issued is simply bob's | Now the OnBehalfOf run: the same hops, but every token issued is simply bob's, with no delegation condition and no act. Only iya STS knows who asked. |
| 14 | id-proto-debugger — each tier's WS-Trust client | Impersonation: the same sign-in, then OnBehalfOf | bob signs in to webapp1 again. |
| 15 | id-proto-debugger — each tier's WS-Trust client | webapp1 → apigw1 with bob's assertion in OnBehalfOf | This time each tier puts the token in OnBehalfOf, which iya STS reads as impersonation: a token about bob that does not say who asked. |
| 16 | id-proto-debugger — each tier's WS-Trust client | apigw1 → esb1 → sp1, OnBehalfOf each time | apigw1 and esb1 do the same. |
| 17 | id-proto-debugger — each tier's WS-Trust client | sp1's token: bob, for sp1, and no delegation condition at all | sp1's token is about bob and addressed to sp1, with bob's attributes, and there is no Delegation Restriction: nothing in it shows that webapp1, apigw1 or esb1 were ever involved. |
| 18 | Administrator — admin console | The delegation register: every act, delegation and impersonation | The token doesn't record it, but iya STS does. The delegation register has one row per act: the mechanism, ActAs or OnBehalfOf, the kind, who the token is about, who asked, the target, and which rule allowed it. |
| 19 | Administrator — admin console | The same acts as a picture | And the same acts as a picture: bob, the three tiers, sp1, and an arrow for each kind of act. |
| 20 | Closing card | ActAs names every party that acted; OnBehalfOf names none; the register records both | ActAs gives sp1 a token that names every party that acted for bob. OnBehalfOf gives a token about bob alone. The register records both. |

## Narration: Kerberos S4U

18 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Delegation chains · Kerberos: S4U2Proxy and S4U2Self | Delegation chains, part four: Kerberos. Constrained delegation with S4U2Proxy, and protocol transition with S4U2Self, which iya STS files as impersonation. |
| 2 | Administrator — admin console | The same configuration: who may act for whom | This is the chain from video one, unchanged. The same rules govern Kerberos: webapp1 may delegate to apigw1, apigw1 to esb1, and esb1 to sp1. |
| 3 | Administrator — admin console | Each tier is one application: it lists its SPN and holds its key | For Kerberos, each application lists its service principal name and holds that service's key, so one entry is the whole application in every protocol. |
| 4 | id-proto-debugger — bob's Kerberos client, and each tier | bob asks the KDC for a ticket-granting ticket, over TCP 88 | The debugger plays bob's Kerberos client, then every tier. bob asks the KDC for a ticket-granting ticket. It asks for pre-authentication, and names the salt for his password key. |
| 5 | id-proto-debugger — bob's Kerberos client, and each tier | Product mode: no ticket on a password alone — bob's laptop armors the request (FAST) | bob has an authenticator app, so this KDC will not issue a ticket on his password alone. His laptop wraps the request in FAST armor: a ticket-granting ticket it gets with its own host keytab. webapp1 takes no part in bob's sign-in. |
| 6 | id-proto-debugger — bob's Kerberos client, and each tier | Inside the armor: the code from bob's app, and his password as the PIN | Inside the armor the KDC asks for a one-time code. bob sends the code from his app, with his password as the PIN. He gets a forwardable ticket-granting ticket. |
| 7 | id-proto-debugger — bob's Kerberos client, and each tier | bob's ticket to webapp1: cname bob, sname HTTP/webapp1, forwardable | With it, bob gets a service ticket to webapp1. The client is bob, the service is webapp1, and it is forwardable, which constrained delegation needs. |
| 8 | Sequence diagram | S4U2Proxy all the way: each tier presents the ticket it received as evidence | Here is the delegation run as a sequence. Each tier gets its own ticket-granting ticket from its keytab, then makes an S4U2Proxy request, presenting the ticket it received as evidence. Every new ticket still names bob, and the PAC lists the services it passed through. |
| 9 | id-proto-debugger — bob's Kerberos client, and each tier | webapp1 acts, with bob's ticket as the evidence; it carries the otp indicator | Now webapp1. The debugger loads the tiers' keytabs and acts as webapp1, and bob's ticket becomes the evidence. Opened with webapp1's key, it carries the authentication indicator otp: bob used two factors. |
| 10 | id-proto-debugger — bob's Kerberos client, and each tier | webapp1 → apigw1 (S4U2Proxy): bob's ticket, transited webapp1 | webapp1 asks for a ticket to apigw1 with bob's ticket as evidence. The new ticket is still bob's, and the PAC's delegation info names webapp1 as the service it passed through. |
| 11 | id-proto-debugger — bob's Kerberos client, and each tier | apigw1 → esb1 → sp1: Continue the chain | Continue the chain makes apigw1 the acting service, with that ticket as its evidence. apigw1 reaches esb1, and esb1 reaches sp1. |
| 12 | id-proto-debugger — bob's Kerberos client, and each tier | sp1's ticket: bob; transited webapp1, apigw1, esb1, oldest first | This is what sp1 receives. The client is bob. The transited services are webapp1, apigw1, then esb1, oldest first. |
| 13 | Sequence diagram | S4U2Self then S4U2Proxy: bob never touches Kerberos | Now the other run. bob signs in to webapp1 without Kerberos, so apigw1 has only his name. It asks the KDC for a ticket to itself in bob's name: S4U2Self, which the Microsoft extension calls protocol transition, and which iya STS files as impersonation. Then S4U2Proxy, hop by hop. |
| 14 | id-proto-debugger — bob's Kerberos client, and each tier | apigw1: S4U2Self for bob, naming him with PA-S4U-X509-USER | apigw1 acts with its own ticket-granting ticket and names bob. The page sends the user's name in PA S4U X509 USER, checksummed with apigw1's session key, and the KDC answers with a forwardable ticket for bob. |
| 15 | id-proto-debugger — bob's Kerberos client, and each tier | apigw1 → esb1 → sp1: transited apigw1, esb1; webapp1 is not there | S4U2Proxy to esb1, continue the chain, and to sp1. sp1's ticket is bob's, but its trail starts at apigw1: webapp1 held nothing of bob's, so it is not there. |
| 16 | Administrator — admin console | The delegation register: every S4U2Self and S4U2Proxy | iya STS records every act. The register has a row for each S4U2Proxy, filed as delegation, and the S4U2Self, filed as impersonation, with who asked, for whom, and the rule that allowed it. |
| 17 | Administrator — admin console | The same acts as a picture: one box per application | And the picture. Each application is one box, whichever protocol it acted in. |
| 18 | Closing card | S4U2Proxy carries bob's own ticket along the chain; S4U2Self starts it from his name; the PAC and the register record both | Constrained delegation carries bob's own ticket along the chain, and the PAC names every service it passed through. Protocol transition starts the chain from his name alone. The register records both. |

## Narration: the Microsoft Kerberos extensions

16 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Delegation chains · Kerberos: the Microsoft extensions | Delegation chains, part five: the Microsoft extensions to Kerberos. Unconstrained delegation with a forwarded ticket-granting ticket, resource-based constrained delegation, and protecting a person from both. |
| 2 | Administrator — admin console | Resource-based: sp1 itself names apigw1 (msDS-AllowedToActOnBehalfOfOtherIdentity) | The same chain, with two settings added for this video. First, sp1 names apigw1 as allowed to act toward it. That is resource-based delegation: the rule is set on the target, not on the front end. |
| 3 | Administrator — admin console | Unconstrained: webapp1 is trusted for delegation, so its tickets carry ok-as-delegate | Second, webapp1 is trusted for delegation, Active Directory's trusted for delegation flag. Its service tickets will carry ok-as-delegate. |
| 4 | id-proto-debugger — bob's Kerberos client, and each tier | bob signs in from his laptop: FAST armor, his code, his password | bob signs in as in part four: his laptop's armor, the code from his app, and his password. He gets a forwardable ticket-granting ticket. |
| 5 | id-proto-debugger — bob's Kerberos client, and each tier | bob's ticket to webapp1 carries ok-as-delegate: advice to his client, enforced nowhere | His ticket to webapp1 carries ok-as-delegate. That is advice to bob's client: webapp1 may be given his ticket-granting ticket. Nothing enforces it. |
| 6 | id-proto-debugger — bob's Kerberos client, and each tier | Unconstrained delegation: bob's TGT, flagged forwarded, in a KRB-CRED for webapp1 | So bob's client asks for a second ticket-granting ticket, flagged forwarded, and wraps it in a KRB-CRED for webapp1. The KDC is never told who receives it. |
| 7 | id-proto-debugger — bob's Kerberos client, and each tier | webapp1 holds bob's TGT, and reaches esb1 as bob: no rule is asked | webapp1 opens it and holds bob's ticket-granting ticket. Now it can ask for a ticket to any service as bob, here esb1, and no rule is consulted. That is unconstrained delegation. |
| 8 | Sequence diagram | Constrained delegation, from part four: every hop goes back to the KDC | Constrained delegation is the opposite: every hop goes back to the KDC, which checks a rule. In part four, the rule was on the front end. Resource-based delegation puts it on the target. |
| 9 | id-proto-debugger — bob's Kerberos client, and each tier | webapp1 → apigw1, classic constrained delegation, as in part four | webapp1 acts with its own keytab, presents bob's ticket as evidence, and reaches apigw1 under its classic rule. |
| 10 | id-proto-debugger — bob's Kerberos client, and each tier | apigw1 → sp1 without PA-PAC-OPTIONS: refused, KDC_ERR_BADOPTION | Continue the chain: apigw1 asks for sp1. apigw1 has no classic rule for sp1, and without the resource-based bit, the KDC answers bad option. |
| 11 | id-proto-debugger — bob's Kerberos client, and each tier | With the resource-based bit: the KDC reads sp1's own list, which names apigw1 | With PA-PAC-OPTIONS and the resource-based bit, the KDC reads the target's own list. sp1 names apigw1, so the ticket is issued: bob's, transited webapp1 and apigw1. |
| 12 | Administrator — admin console | bob: Never delegate this person (stsNotDelegated — AD's NOT_DELEGATED, Protected Users) | Now protection. On bob's page, the administrator marks him never to be delegated. It is the same protection as the Active Directory option called: account is sensitive and cannot be delegated. Putting a user in the Protected Users group turns it on too. |
| 13 | id-proto-debugger — bob's Kerberos client, and each tier | The same request again: refused, because bob is now protected | Back in the debugger, apigw1 sends the same request with the same evidence. It is refused: the KDC checks bob's entry on every act, so tickets issued before the change cannot be used to act for him. |
| 14 | Administrator — admin console | The register: the forwarded TGT, with no intermediary; the resource-based act; the refusals | The register shows all of it: the forwarded ticket, whose intermediary is unknown, because the KDC is never told; the resource-based act; and the refusals, each with its reason. |
| 15 | Administrator — admin console | The same acts as a picture | And the picture, one box per application. |
| 16 | Closing card | A forwarded TGT goes anywhere; resource-based delegation is the target's choice; a protected person is never acted for | A forwarded ticket-granting ticket goes anywhere, and only the account's protection stops it. Resource-based delegation lets the target decide who may act toward it. A protected person is never acted for, and the register records every refusal. |

## Narration: GNAP

19 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Delegation chains · GNAP: interaction, user assertion and derivation | Delegation chains, part six: GNAP, and token derivation under RFC 9767. GNAP itself names neither delegation nor impersonation; iya STS files an approved grant with derivation as delegation, and a user assertion as impersonation. |
| 2 | Administrator — admin console | webapp1's GNAP settings: its key, its finish URI, and skip interaction off | The same chain, now as GNAP client instances. Each application has a GNAP key registered on its entry. webapp1 also has a finish address back to its page, and skip interaction is off: bob will be asked. |
| 3 | id-proto-debugger — each tier's GNAP client | The debugger holds each tier's key, by name: webapp1, apigw1, esb1 | The debugger plays every client instance. It holds each tier's private key under the tier's name, and each request is signed by the tier that makes it. |
| 4 | Sequence diagram | bob approves webapp1's grant himself; each later tier derives a narrower token, and act grows by one tier | The delegation run. webapp1 asks for access for apigw1, and bob approves it himself. Then each later tier derives a narrower token for the next, under RFC 9767, and the act claim grows by one tier at each step. iya STS files this run as delegation. |
| 5 | id-proto-debugger — each tier's GNAP client | webapp1's grant request: apigw1's rights, with a redirect interaction | webapp1's grant request asks for apigw1's rights, with an interaction: bob is to be sent to iya STS to approve it. The request is signed with webapp1's key. |
| 6 | id-proto-debugger — each tier's GNAP client | bob signs in at iya STS: password, then his authenticator app | bob follows the interaction link and signs in at iya STS, with his password and his authenticator app. |
| 7 | id-proto-debugger — each tier's GNAP client | The approval page: webapp1 asks for access on bob's behalf; bob allows it | iya STS shows him what webapp1 is asking for, on his behalf. He allows it, and his browser goes back to webapp1's page. |
| 8 | id-proto-debugger — each tier's GNAP client | webapp1 continues the grant: bob's token for apigw1, bound to webapp1's key, no act | webapp1 continues the grant and is issued bob's token. It is addressed to apigw1, bound to webapp1's key, and has no act claim: bob approved it himself. |
| 9 | id-proto-debugger — each tier's GNAP client | apigw1 derives a token for esb1 (RFC 9767): act names apigw1, then webapp1 | apigw1 is handed that token. Signing with its own key, it presents it as the existing access token and asks for esb1's rights, with no interaction. The derived token is still bob's, now for esb1, and act names apigw1 as the current actor, with webapp1, the client bob approved, inside it. |
| 10 | id-proto-debugger — each tier's GNAP client | esb1 derives for sp1: act names esb1, then apigw1, then webapp1 | esb1 does the same for sp1. sp1's token is bob's, and act names esb1, then apigw1, then webapp1, where the chain started. |
| 11 | Administrator — admin console | Second run: webapp1 made a trusted client (gnapSkipInteraction), only so one cast can show both kinds | Why change it? A real application is set up one way or the other; webapp1 plays both kinds here to keep the same chain. The administrator makes it a trusted client: iya STS knows its key, so RFC 9635 section 2.3.3 lets it be issued tokens with no interaction. |
| 12 | Sequence diagram | A trusted client presents bob's ID Token and is issued his token with nobody asked | The impersonation run. bob signs in to webapp1 with OpenID Connect. webapp1 presents his ID Token as a user assertion and is issued his token, with nobody asked. iya STS files this as impersonation. The later tiers derive as before. |
| 13 | id-proto-debugger — each tier's GNAP client | bob signs in to webapp1 with OpenID Connect: webapp1 holds his ID Token | bob signs in to webapp1 with OpenID Connect. He is already signed in at iya STS, so he is not asked again, and webapp1 now holds his ID Token, addressed to webapp1. |
| 14 | id-proto-debugger — each tier's GNAP client | webapp1 presents bob's ID Token as a user assertion: no interaction, no act | On the GNAP page, webapp1 presents that ID Token in user assertions, asks for apigw1's rights, and sends no interaction. It is issued bob's token at once. Nobody was asked, and there is no act claim. |
| 15 | id-proto-debugger — each tier's GNAP client | apigw1 and esb1 derive as before: sp1's token is bob's, act esb1, then apigw1, then webapp1 | apigw1 and esb1 derive as before. sp1's token is bob's, and act names esb1, apigw1 and webapp1, as before. The difference is at the start: bob was never asked. |
| 16 | Administrator — admin console | Skip interaction off again: webapp1 is an ordinary client once more | Afterwards it is turned back off: webapp1 is an ordinary client again. |
| 17 | Administrator — admin console | The register: the user assertion as impersonation, each derivation as delegation | The register records it all: the user assertion filed as impersonation, and each derivation filed as delegation, with who asked and for whom. |
| 18 | Administrator — admin console | The same acts as a picture | And the picture: the same applications, whichever protocol they acted in. |
| 19 | Closing card | Approved by bob or asserted for him, each later tier derives a narrower token, and act names every tier of the chain | Whether bob approved the grant himself or a trusted client asserted him, each later tier derives a narrower token, bound to its own key, and the act claim names every tier of the chain. The register records both runs. |

## Related

* [Delegation and impersonation](delegation.md): the controls, the claims and a worked example of each act
* [Configuring OAuth 2.0 grants](configure-oauth2-grants.md#token-exchange-rfc-8693), [Configuring WS-Trust](configure-ws-trust.md), [Configuring Kerberos](configure-kerberos.md#delegation-s4u2self-s4u2proxy-rbcd-and-forwarded-tgts) and [GNAP](gnap.md#acting-for-somebody-else)
* [Admin console → Delegation](admin-console.md#delegation--admindelegation): the register and the picture each video ends on
