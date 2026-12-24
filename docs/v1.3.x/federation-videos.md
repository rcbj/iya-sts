---
title: "Federation between two trust realms: five videos, one per protocol"
---

# Federation between two trust realms, in five videos

Five narrated videos of [federation](federation.md), one for each protocol iya-sts federates in: OpenID Connect, SAML 2.0, SAML 1.1, WS-Federation and OAuth 2.0. Each one uses two [trust realms](trust-realms.md) of the same instance:

* **Acme Corp** (realm `acme`) is the identity provider. Alice works there and signs in there.
* **HR Cloud** (realm `hrcloud`) is the service provider. It runs **Payroll** for Acme and trusts Acme to say who its people are. Payroll is the development companion's demonstration application, a public OpenID Connect client of HR Cloud.

iya-sts runs in **product mode**, and everything that decides the outcome is done on camera, on the admin console:

* creating both realms;
* the claims Acme releases;
* the relationship at HR Cloud;
* registering HR Cloud at Acme;
* consent;
* the claims mapping.

The token is encrypted wherever the protocol defines a way to do it. Each video then follows Alice's sign-in to Payroll, and shows what arrived on both sides:

* **The claims:** her given name, surname and email address, the standard claims, and her employee number, a custom claim (`employee_id`) that HR Cloud maps onto `employeeNumber` with one line of `fedAttributeMap`;
* **The entry HR Cloud creates at her first sign-in:** named for the relationship (`acme-oidc~…`), with what the partner supplied and the link to Alice at Acme;
* **What Acme issued:** the tokens or the assertion, on Alice's page at Acme;
* **The actors:** the console's federation map, **Federation → the picture**: Payroll, HR Cloud, the relationship, and Acme.

* TOC
{:toc}

## The five videos

| Protocol | Video | Length | The token HR Cloud receives |
|---|---|---|---|
| OpenID Connect | [Federation between two trust realms: OpenID Connect](https://www.youtube.com/watch?v=TLsWbLZQPTM) | 6 min 12 s | An ID Token, **encrypted** to HR Cloud (ECDH-ES, A256GCM) |
| SAML 2.0 | [Federation between two trust realms: SAML 2.0](https://www.youtube.com/watch?v=c68Hbp0t2Rg) | 5 min 46 s | An assertion, signed and **encrypted** to HR Cloud's RSA-3072 certificate; HR Cloud's AuthnRequest is signed |
| SAML 1.1 | [Federation between two trust realms: SAML 1.1](https://www.youtube.com/watch?v=kTJ6HC-6xv4) | 5 min 27 s | An assertion, **signed**: SAML 1.1 defines no encryption |
| WS-Federation | [Federation between two trust realms: WS-Federation](https://www.youtube.com/watch?v=dVVznbay-FU) | 5 min 48 s | A SAML 1.1 assertion in the `wresult`, **encrypted** to HR Cloud (RSA-OAEP, AES-256-GCM) |
| OAuth 2.0 | [Federation between two trust realms: OAuth 2.0](https://www.youtube.com/watch?v=sruSL9XtEbc) | 5 min 53 s | A JWT access token (RFC 9068), **signed**, whose `aud` must be HR Cloud's API: plain OAuth 2.0 defines no encryption for the client |

## What is the same in all five

**The service.** One iya-sts 1.2.0 instance in product mode. Two settings, made off camera, let one realm dial the other over the back channel:

* `security.outboundAllowedHosts` lets the instance reach its own address;
* `federation.outboundCaFile` trusts the instance's Root certificate.

**Alice** is created at Acme on camera, with an employee number, `E-1042`. She chose her password and set up her authenticator app off camera, so on camera she signs in with both.

**Payroll** is registered at HR Cloud off camera, as a public client with the code flow and PKCE. It is tied to the relationship on camera by `appFederationRelationship`, which is what sends its users to Acme.

**Consent.** Acme's administrator consents for everybody (**Consent → Global consent**), so Alice sees no consent screen at Acme. HR Cloud still asks her once for Payroll, because a public client is always asked (ASVS 5.0.0 10.7.1, `oauth2.consentAlwaysForPublicClients`).

**The entry at HR Cloud** is created at the first sign-in (`fedAutocreateUsers`), and its name is the relationship's name and the partner's subject, so two partners can never collide.

**Recorded before #3054.** In the SAML 2.0, SAML 1.1 and WS-Federation videos, Payroll names Alice by her username, "alice". HR Cloud's default map wrote the WS claim `…/identity/claims/name` onto `cn`, and Acme, like AD FS, puts the account name in that claim. #3054 removes that row from the default map, so the claim is unmapped unless a relationship maps it, and the SAML 2.0 video's `name` attribute ("Alice Demo") becomes `cn`'s only value (see [Federation](federation.md)).

## OpenID Connect {#oidc}

{% include video.html file="federation-oidc.mp4" length="6 min 12 s" %}
[Watch on YouTube](https://www.youtube.com/watch?v=TLsWbLZQPTM)

| Where | What is configured |
|---|---|
| Acme, **Custom claims** | The ID Token set gets `employee_id`, read from `employeeNumber`. The standard claims come with the `profile` and `email` scopes. |
| HR Cloud, **Federation → Add a relationship** | `acme-oidc`: service provider, OpenID Connect, partner Acme's issuer |
| Acme, **Applications → New** | `hrcloud`: OpenID Connect, the code flow, `client_secret_basic`, a generated client secret |
| Acme, the application's entry | Its redirect URI (HR Cloud's assertion consumer service), the scopes `openid`, `profile`, `email`, its `jwks_uri` (HR Cloud's key for this relationship) and ID Token encryption `ECDH-ES` / `A256GCM` |
| HR Cloud, the relationship | Discovery, the client id and secret, the scope, `fedAttributeMap` `employee_id=employeeNumber`, create at first sign-in, enable |

Acme encrypts the ID Token to HR Cloud's key, or refuses: it never sends it in the clear to a client that registered encryption. A sign-in that succeeds therefore shows the encryption worked.

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | Federation · OpenID Connect between two trust realms | Identity federation with OpenID Connect, between two trust realms of one iya STS instance. Acme Corp is the identity provider. HR Cloud runs Payroll for Acme, and trusts Acme to sign its people in. We set up both sides, with the ID Token encrypted to HR Cloud, and follow the claims from one directory to the other. |
| 2 | Administrator — iya STS admin console | Server configuration → Trust realms → Define: acme (Acme Corp) — the IDENTITY PROVIDER | One iya STS instance, in product mode, and two trust realms in it. First, acme: Acme Corp, the identity provider, where alice works and signs in. |
| 3 | Administrator — iya STS admin console | Trust realms → Define: hrcloud (HR Cloud) — the SERVICE PROVIDER, which runs Payroll | Then hrcloud: HR Cloud, the service provider. It runs Payroll for Acme, and it will trust acme to say who its people are. |
| 4 | Administrator — iya STS admin console | acme → Directory → Users → new: alice — given name, surname, email, employee number E-1042 | In acme, a person: alice. Her given name, her surname, her email address, and one more attribute that is not a standard claim: her employee number, E 1042. |
| 5 | Administrator — iya STS admin console | acme → Custom claims → OIDC ID Token: employee_id ← employeeNumber; for alice: E-1042, given_name, family_name, email | Now the claims acme releases. Given name, family name and email are standard OpenID Connect claims. The employee number is not, so acme adds a custom claim to its ID Tokens: employee underscore I D, read from each person's employee number. Shown for alice: employee I D is E 1042, and the standard claims come from given name, surname and mail. |
| 6 | Administrator — iya STS admin console | hrcloud → Federation → Add a relationship: acme-oidc, this service is the service provider, OpenID Connect, partner https://localhost:18743/realm/acme | Over to hrcloud, Federation. A new relationship: acme oidc. hrcloud is the service provider, the protocol is OpenID Connect, and the partner is acme's issuer. It is created disabled, with an encryption key of its own. |
| 7 | Administrator — iya STS admin console | acme-oidc → What to configure at the partner: the redirect URI, hrcloud's JWKS, and ID Token encryption ECDH-ES + A256GCM | The relationship's page says what to configure at the partner: the redirect URI acme must send alice back to, and hrcloud's key set. hrcloud made itself an encryption key for this relationship, so acme can encrypt the ID Token to it: E C D H E S with A 256 G C M. |
| 8 | Administrator — iya STS admin console | acme → Applications → New: hrcloud, OpenID Connect, client_secret_basic, the code flow — and a generated client secret | Back in acme, hrcloud is registered as an OpenID Connect client: a confidential one, authenticating to the token endpoint with a client secret, using the authorization code flow. The console generates the secret. |
| 9 | Administrator — iya STS admin console | hrcloud's entry at acme: redirect URI, scopes openid profile email, jwks_uri, ID Token encryption ECDH-ES / A256GCM | On its directory entry, the rest of what the relationship page listed: the redirect URI; the scopes it may ask for, openid, profile and email; hrcloud's key set; and the ID Token encryption, E C D H E S and A 256 G C M. From now on every ID Token acme issues to hrcloud is a J W E only hrcloud can open. |
| 10 | Administrator — iya STS admin console | acme → Consent → Global consent: hrcloud may have openid, profile and email (OIDC Core 3.1.2.4, administrative consent) | And consent. Acme's administrator agrees, for everyone, that hrcloud may have openid, profile and email. OpenID Connect allows this, as prior administrative consent, so alice is not asked at acme. |
| 11 | Administrator — iya STS admin console | hrcloud → acme-oidc → Settings: client id, client secret, scope, discovery | In hrcloud, the relationship gets the client I D and the secret acme issued, the scopes to ask for, and discovery: hrcloud reads acme's endpoints and keys from its OpenID configuration. |
| 12 | Administrator — iya STS admin console | acme-oidc → fedAttributeMap: employee_id=employeeNumber; create the person at first sign-in; enable | Now the claims mapping. given name, family name and email map onto the directory's own attributes by default. The custom claim needs a line: employee I D becomes employee number. Then: create alice's entry at her first sign-in, and enable the relationship. |
| 13 | Administrator — iya STS admin console | hrcloud → Applications → Payroll: appFederationRelationship = acme-oidc | Payroll is already registered in hrcloud, as a public client of the companion's Payroll application. Naming the relationship on it sends Payroll's people to acme to sign in. |
| 14 | Administrator — iya STS admin console | hrcloud → Federation → the picture: Payroll → HR Cloud → acme-oidc → Acme Corp | hrcloud's federation map draws the actors: Payroll, an application here; hrcloud, this service; and through the relationship, Acme Corp, the identity provider. |
| 15 | Alice's browser | Payroll (the companion container) → Sign in: a public OIDC client of hrcloud | Alice opens Payroll and signs in. Payroll sends her to hrcloud, and hrcloud, through the relationship, sends her on to acme. |
| 16 | Alice's browser | acme's sign-in: password, then her authenticator app — no consent screen at acme (administrative consent) | At acme: her password, and a code from her authenticator app. There is no consent screen at acme: its administrator consented for hrcloud. |
| 17 | Alice's browser | hrcloud asks for Payroll: a public client is always asked (ASVS 5.0.0 10.7.1) | Back at hrcloud, alice is asked about Payroll. Payroll is a public client, and a public client's identity cannot be proven, so hrcloud asks every time. |
| 18 | Alice's browser | Payroll: alice's payslip — signed in through hrcloud, authenticated at acme (amr federated, pwd, otp; acr mfa) | Payroll shows her payslip. She is Alice Demo, signed in by hrcloud with a federated sign in, carrying how acme authenticated her: a password and a one time code. |
| 19 | Administrator — iya STS admin console | hrcloud → Users: acme-oidc~… — givenName, sn, mail, employeeNumber E-1042, from acme's ID Token | In hrcloud, the entry the sign-in created. Its name is namespaced to the relationship, so two partners can never collide. Given name, surname, email: the standard claims. Employee number E 1042: the custom claim, through the mapping. And it records which attributes the partner supplied, and the link to alice at acme. |
| 20 | Administrator — iya STS admin console | acme → Users → alice → Sessions & tokens: an ID Token and an access token issued to hrcloud | At acme, alice's page lists what was issued to hrcloud: an ID Token and an access token for openid, profile and email. The ID Token went out encrypted to hrcloud's key. acme encrypts it or refuses; it never sends it in the clear to a client that registered encryption. |
| 21 | Administrator — iya STS admin console | The picture again: one person, one sign-in, through acme-oidc | Back in hrcloud, the map now counts it. One federated sign in, one person, through the relationship to acme, on behalf of Payroll. |
| 22 | Closing card | The partner says who; the relationship maps the claims; the ID Token is encrypted to the service provider | Acme authenticated alice and released her claims, in an ID Token encrypted to HR Cloud. HR Cloud mapped them onto its own directory, the custom one included, and signed her in to Payroll. Every setting is on the relationship, and every step is in the console. |

## SAML 2.0 {#saml2}

{% include video.html file="federation-saml2.mp4" length="5 min 46 s" %}
[Watch on YouTube](https://www.youtube.com/watch?v=c68Hbp0t2Rg)

| Where | What is configured |
|---|---|
| Acme, **SAML → Custom SAML attributes** | The SAML 2.0 set releases `givenName`, `sn`, `mail` and `cn`, sent as `given_name`, `family_name`, `email` and `name`, and gets `employee_id`, read from `employeeNumber` |
| HR Cloud, **Federation → Add a relationship** | `acme-saml2`: service provider, SAML 2.0, partner Acme |
| Acme, **Applications → New** | HR Cloud by its entityID, SAML 2.0, with its SAML metadata URL: Acme reads HR Cloud's encryption certificate from it |
| HR Cloud, the relationship | Acme's single sign-on URL, Acme's signing certificate (from Acme's metadata), and `fedSignRequest`: in product mode Acme verifies the AuthnRequest |
| HR Cloud, the relationship | `fedAttributeMap` `employee_id=employeeNumber`, create at first sign-in, enable |

In product mode a plaintext assertion is refused at HR Cloud, and Acme will not send one to a service provider that holds an encryption certificate.

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | Federation · SAML 2.0 between two trust realms | Identity federation with SAML 2.0, between two trust realms of one iya STS instance. Acme Corp is the identity provider. HR Cloud runs Payroll for Acme, and trusts Acme to sign its people in. We set up both sides, with the assertion encrypted to HR Cloud, and follow the claims from one directory to the other. |
| 2 | Administrator — iya STS admin console | Server configuration → Trust realms → Define: acme (Acme Corp) — the IDENTITY PROVIDER | One iya STS instance, in product mode, and two trust realms in it. First, acme: Acme Corp, the identity provider, where alice works and signs in. |
| 3 | Administrator — iya STS admin console | Trust realms → Define: hrcloud (HR Cloud) — the SERVICE PROVIDER, which runs Payroll | Then hrcloud: HR Cloud, the service provider. It runs Payroll for Acme, and it will trust acme to say who its people are. |
| 4 | Administrator — iya STS admin console | acme → Directory → Users → new: alice — given name, surname, email, employee number E-1042 | In acme, a person: alice. Her given name, her surname, her email address, and one more attribute that is not a standard claim: her employee number, E 1042. |
| 5 | Administrator — iya STS admin console | acme → SAML → Attributes → SAML 2.0: givenName, sn, mail, cn; employee_id ← employeeNumber; for alice: E-1042 | Now what acme puts in its SAML assertions. By default, no directory attribute at all. acme releases given name, surname, mail and common name, and adds a custom attribute: employee underscore I D, read from each person's employee number. Shown for alice. |
| 6 | Administrator — iya STS admin console | hrcloud → Federation → Add a relationship: acme-saml2, this service is the service provider, SAML 2.0, partner https://localhost:18744/realm/acme | Over to hrcloud, Federation. A new relationship: acme saml 2. hrcloud is the service provider, the protocol is SAML 2.0, and the partner is acme's entity I D. It is created disabled, with an encryption key of its own. |
| 7 | Administrator — iya STS admin console | acme-saml2 → What to configure at the partner: entityID and ACS, its SAML metadata, its encryption certificate (rsa-3072) | What to configure at the partner: hrcloud's entity I D and assertion consumer service, one U R L, and its SAML metadata, which carries both, its signing keys, and the R S A encryption certificate it just made. An assertion encrypted to it can be read only by hrcloud. |
| 8 | Administrator — iya STS admin console | acme → Applications → New: hrcloud's entityID, SAML 2.0, its metadata URL | Back in acme, hrcloud is registered as a SAML service provider: its entity I D, and the U R L of its metadata. |
| 9 | Administrator — iya STS admin console | Metadata → Refresh: the ACS, the logout services, the signing and encryption certificates consumed; encrypt assertions | Refresh reads the metadata: the assertion consumer service, the logout services, the certificates hrcloud signs its requests with, and its encryption certificate. Then, assertions to hrcloud are encrypted. |
| 10 | Administrator — iya STS admin console | acme → Consent → Global consent: hrcloud may sign people in (urn:iya-sts:scope:sign-in) | And consent. SAML has no scopes, so acme asks a person once whether hrcloud may sign them in. Acme's administrator agrees for everyone, so alice is not asked at acme. |
| 11 | Administrator — iya STS admin console | acme-saml2 → Settings: acme's SSO URL and signing certificate (from acme's metadata); sign the AuthnRequest | In hrcloud, the relationship gets acme's single sign on U R L and acme's signing certificate, from acme's published metadata, so only assertions acme signed are accepted. And hrcloud signs its own requests: in product mode acme refuses an unsigned one. |
| 12 | Administrator — iya STS admin console | acme-saml2 → fedAttributeMap: employee_id=employeeNumber; create the person at first sign-in; enable | Now the claims mapping. given name, family name and email map onto the directory's own attributes by default. The custom claim needs a line: employee I D becomes employee number. Then: create alice's entry at her first sign-in, and enable the relationship. |
| 13 | Administrator — iya STS admin console | hrcloud → Applications → Payroll: appFederationRelationship = acme-saml2 | Payroll is already registered in hrcloud, as a public client of the companion's Payroll application. Naming the relationship on it sends Payroll's people to acme to sign in. |
| 14 | Administrator — iya STS admin console | hrcloud → Federation → the picture: Payroll → HR Cloud → acme-saml2 → Acme Corp | hrcloud's federation map draws the actors: Payroll, an application here; hrcloud, this service; and through the relationship, Acme Corp, the identity provider. |
| 15 | Alice's browser | Payroll (the companion container) → Sign in: a public OIDC client of hrcloud | Alice opens Payroll and signs in. Payroll sends her to hrcloud, and hrcloud, through the relationship, sends her on to acme. |
| 16 | Alice's browser | acme's sign-in: password, then her authenticator app — no consent screen at acme (administrative consent) | At acme: her password, and a code from her authenticator app. There is no consent screen at acme: its administrator consented for hrcloud. |
| 17 | Alice's browser | hrcloud asks for Payroll: a public client is always asked (ASVS 5.0.0 10.7.1) | Back at hrcloud, alice is asked about Payroll. Payroll is a public client, and a public client's identity cannot be proven, so hrcloud asks every time. |
| 18 | Alice's browser | Payroll: alice's payslip — signed in through hrcloud, authenticated at acme (acr: acme's multi-factor AuthnContext) | Payroll shows her payslip, signed in by hrcloud with a federated sign in. The assurance is the authentication context acme put in its assertion: more than one factor. |
| 19 | Administrator — iya STS admin console | hrcloud → Users: acme-saml2~… — givenName, sn, mail, employeeNumber E-1042, from acme's SAML assertion | In hrcloud, the entry the sign-in created. Its name is namespaced to the relationship, so two partners can never collide. Given name, surname, email: the standard claims. Employee number E 1042: the custom claim, through the mapping. And it records which attributes the partner supplied, and the link to alice at acme. |
| 20 | Administrator — iya STS admin console | acme → Users → alice: one SAML 2.0 sign-in (password, one-time code), one SAML assertion issued | At acme, alice's page counts what was issued in her name: one assertion, from one SAML 2.0 sign in with her password and her authenticator app. It went out encrypted to hrcloud's certificate: in product mode, acme will not send it in the clear to a service provider that holds one, and hrcloud would refuse it. |
| 21 | Administrator — iya STS admin console | The picture again: one person, one sign-in, through acme-saml2 | Back in hrcloud, the map now counts it. One federated sign in, one person, through the relationship to acme, on behalf of Payroll. |
| 22 | Closing card | The partner says who; the relationship maps the claims; the SAML assertion is encrypted to the service provider | Acme authenticated alice and released her claims, in a SAML assertion encrypted to HR Cloud. HR Cloud mapped them onto its own directory, the custom one included, and signed her in to Payroll. Every setting is on the relationship, and every step is in the console. |

## SAML 1.1 {#saml11}

{% include video.html file="federation-saml11.mp4" length="5 min 27 s" %}
[Watch on YouTube](https://www.youtube.com/watch?v=kTJ6HC-6xv4)

| Where | What is configured |
|---|---|
| Acme, **SAML → Custom SAML attributes** | The SAML 1.1 set gets `employee_id`, read from `employeeNumber`. The standard claims are already there, in the WS claims namespace. |
| HR Cloud, **Federation → Add a relationship** | `acme-saml11`: service provider, SAML 1.1, partner Acme |
| Acme, **SAML → SAML 1.1 IdP → Register a relying party** | HR Cloud's providerId and its shire (assertion consumer service) |
| HR Cloud, the relationship | Acme's SAML 1.1 single sign-on URL and signing certificate |
| HR Cloud, the relationship | `fedAttributeMap` `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/employee_id=employeeNumber`: a SAML 1.1 attribute is named by its namespace and its name together. Create at first sign-in, enable. |

SAML 1.1 defines no encryption, so the assertion is signed, and verified against Acme's certificate.

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | Federation · SAML 1.1 between two trust realms | Identity federation with SAML 1.1, between two trust realms of one iya STS instance. Acme Corp is the identity provider. HR Cloud runs Payroll for Acme, and trusts Acme to sign its people in. We set up both sides, with the assertion signed, since SAML 1.1 defines no encryption, and follow the claims from one directory to the other. |
| 2 | Administrator — iya STS admin console | Server configuration → Trust realms → Define: acme (Acme Corp) — the IDENTITY PROVIDER | One iya STS instance, in product mode, and two trust realms in it. First, acme: Acme Corp, the identity provider, where alice works and signs in. |
| 3 | Administrator — iya STS admin console | Trust realms → Define: hrcloud (HR Cloud) — the SERVICE PROVIDER, which runs Payroll | Then hrcloud: HR Cloud, the service provider. It runs Payroll for Acme, and it will trust acme to say who its people are. |
| 4 | Administrator — iya STS admin console | acme → Directory → Users → new: alice — given name, surname, email, employee number E-1042 | In acme, a person: alice. Her given name, her surname, her email address, and one more attribute that is not a standard claim: her employee number, E 1042. |
| 5 | Administrator — iya STS admin console | acme → SAML → Attributes → SAML 1.1: the standard claims go by default; add employee_id ← employeeNumber | Now what acme puts in its SAML 1.1 assertions. They already carry the standard claims: given name, surname, email address and name, in the W S claims namespace. acme adds one custom attribute: employee underscore I D, read from each person's employee number. |
| 6 | Administrator — iya STS admin console | hrcloud → Federation → Add a relationship: acme-saml2, this service is the service provider, SAML 1.1, partner https://localhost:18745/realm/acme | Over to hrcloud, Federation. A new relationship: acme saml 1 1. hrcloud is the service provider, the protocol is SAML 1.1, the browser POST profile, and the partner is acme. |
| 7 | Administrator — iya STS admin console | acme-saml11 → What to configure at the partner: the shire (its assertion consumer service), its providerId and its SAML metadata | What to configure at the partner: hrcloud's assertion consumer service, which SAML 1.1 calls the shire, and its provider I D, the same U R L. SAML 1.1 defines no encryption of the assertion: it is signed by acme, and travels only over T L S. |
| 8 | Administrator — iya STS admin console | acme → SAML → SAML 1.1: register hrcloud — its providerId and its shire | Back in acme, SAML, the SAML 1.1 tab: hrcloud is registered as a relying party, by its provider I D and its shire, where acme posts the assertion. |
| 9 | Administrator — iya STS admin console | acme → Consent → Global consent: hrcloud may sign people in (urn:iya-sts:scope:sign-in) | And consent. SAML 1.1 has no scopes, so acme asks a person once whether hrcloud may sign them in. Acme's administrator agrees for everyone, so alice is not asked at acme. |
| 10 | Administrator — iya STS admin console | acme-saml11 → Settings: acme's SAML 1.1 SSO URL and signing certificate (from acme's metadata) | In hrcloud, the relationship gets acme's SAML 1.1 single sign on U R L, and acme's signing certificate from its published metadata, so only assertions acme signed are accepted. |
| 11 | Administrator — iya STS admin console | acme-saml11 → fedAttributeMap: http://schemas.xmlsoap.org/ws/2005/05/identity/claims/employee_id=employeeNumber; create at first sign-in; enable | Now the claims mapping. The standard claims, given name, surname and email address, map onto the directory's own attributes by default. A SAML 1.1 attribute is named by its namespace and its name, so the custom one is mapped by its full U R I: employee I D becomes employee number. Then: create alice's entry at her first sign-in, and enable the relationship. |
| 12 | Administrator — iya STS admin console | hrcloud → Applications → Payroll: appFederationRelationship = acme-saml11 | Payroll is already registered in hrcloud, as a public client of the companion's Payroll application. Naming the relationship on it sends Payroll's people to acme to sign in. |
| 13 | Administrator — iya STS admin console | hrcloud → Federation → the picture: Payroll → HR Cloud → acme-saml11 → Acme Corp | hrcloud's federation map draws the actors: Payroll, an application here; hrcloud, this service; and through the relationship, Acme Corp, the identity provider. |
| 14 | Alice's browser | Payroll (the companion container) → Sign in: a public OIDC client of hrcloud | Alice opens Payroll and signs in. Payroll sends her to hrcloud, and hrcloud, through the relationship, sends her on to acme. |
| 15 | Alice's browser | acme's sign-in: password, then her authenticator app — no consent screen at acme (administrative consent) | At acme: her password, and a code from her authenticator app. There is no consent screen at acme: its administrator consented for hrcloud. |
| 16 | Alice's browser | hrcloud asks for Payroll: a public client is always asked (ASVS 5.0.0 10.7.1) | Back at hrcloud, alice is asked about Payroll. Payroll is a public client, and a public client's identity cannot be proven, so hrcloud asks every time. |
| 17 | Alice's browser | Payroll: alice's payslip — signed in through hrcloud, authenticated at acme | Payroll shows her payslip, signed in by hrcloud with a federated sign in, on acme's signed SAML 1.1 assertion. |
| 18 | Administrator — iya STS admin console | hrcloud → Users: acme-saml11~… — givenName, sn, mail, employeeNumber E-1042, from acme's SAML 1.1 assertion | In hrcloud, the entry the sign-in created. Its name is namespaced to the relationship, so two partners can never collide. Given name, surname, email: the standard claims. Employee number E 1042: the custom claim, through the mapping. And it records which attributes the partner supplied, and the link to alice at acme. |
| 19 | Administrator — iya STS admin console | acme → Users → alice: one SAML 1.1 sign-in (password, one-time code), one SAML 1.1 assertion issued | At acme, alice's page counts what was issued in her name: one assertion, from one SAML 1.1 sign in with her password and her authenticator app. It went out signed with acme's key, which is what hrcloud verified. |
| 20 | Administrator — iya STS admin console | The picture again: one person, one sign-in, through acme-saml11 | Back in hrcloud, the map now counts it. One federated sign in, one person, through the relationship to acme, on behalf of Payroll. |
| 21 | Closing card | The partner says who; the relationship maps the claims; the SAML 1.1 assertion is signed, and verified against the partner's key | Acme authenticated alice and released her claims, in a SAML 1.1 assertion it signed. HR Cloud mapped them onto its own directory, the custom one included, and signed her in to Payroll. Every setting is on the relationship, and every step is in the console. |

## WS-Federation {#wsfed}

{% include video.html file="federation-wsfed.mp4" length="5 min 48 s" %}
[Watch on YouTube](https://www.youtube.com/watch?v=dVVznbay-FU)

| Where | What is configured |
|---|---|
| Acme, **SAML → Custom SAML attributes** | The SAML 1.1 set, which is what a WS-Federation token carries, gets `employee_id`, read from `employeeNumber` |
| HR Cloud, **Federation → Add a relationship** | `acme-wsfed`: service provider, WS-Federation 1.2, partner Acme. Its federation metadata (a `fed:ApplicationServiceType` role) carries its realm, its reply address and an RSA-3072 encryption certificate. |
| Acme, **Applications → New** | HR Cloud by its `wtrealm`, WS-Federation |
| Acme, **Configuration → WS-Federation → Its metadata** | HR Cloud's metadata, uploaded: its `PassiveRequestorEndpoint` becomes the registered reply address, and its encryption certificate the one Acme encrypts to |
| HR Cloud, the relationship | Acme's WS-Federation URL and signing certificate, `fedAttributeMap` with the full claim URI as for SAML 1.1, create at first sign-in, enable |

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | Federation · WS-Federation between two trust realms | Identity federation with WS-Federation, between two trust realms of one iya STS instance. Acme Corp is the identity provider. HR Cloud runs Payroll for Acme, and trusts Acme to sign its people in. We set up both sides, with the token encrypted to HR Cloud, and follow the claims from one directory to the other. |
| 2 | Administrator — iya STS admin console | Server configuration → Trust realms → Define: acme (Acme Corp) — the IDENTITY PROVIDER | One iya STS instance, in product mode, and two trust realms in it. First, acme: Acme Corp, the identity provider, where alice works and signs in. |
| 3 | Administrator — iya STS admin console | Trust realms → Define: hrcloud (HR Cloud) — the SERVICE PROVIDER, which runs Payroll | Then hrcloud: HR Cloud, the service provider. It runs Payroll for Acme, and it will trust acme to say who its people are. |
| 4 | Administrator — iya STS admin console | acme → Directory → Users → new: alice — given name, surname, email, employee number E-1042 | In acme, a person: alice. Her given name, her surname, her email address, and one more attribute that is not a standard claim: her employee number, E 1042. |
| 5 | Administrator — iya STS admin console | acme → SAML → Attributes → SAML 1.1 (WS-Federation's token): the standard claims go by default; add employee_id ← employeeNumber | Now what acme puts in its WS-Federation tokens, which are SAML 1.1 assertions. They already carry the standard claims: given name, surname, email address and name, in the W S claims namespace. acme adds one custom attribute: employee underscore I D, read from each person's employee number. |
| 6 | Administrator — iya STS admin console | hrcloud → Federation → Add a relationship: acme-wsfed, this service is the service provider, WS-Federation, partner https://localhost:18746/realm/acme | Over to hrcloud, Federation. A new relationship: acme W S fed. hrcloud is the service provider, the protocol is WS-Federation's passive requestor profile, and the partner is acme. It is created disabled, with an encryption key of its own. |
| 7 | Administrator — iya STS admin console | acme-wsfed → What to configure at the partner: wtrealm and wreply, its federation metadata, its encryption certificate (rsa-3072) | What to configure at the partner: hrcloud's realm and reply address, one U R L, and its federation metadata, which carries both and the R S A encryption certificate it just made. |
| 8 | Administrator — iya STS admin console | acme → Applications → New: hrcloud's wtrealm, WS-Federation | Back in acme, hrcloud is registered as a WS-Federation relying party, by its realm. |
| 9 | Administrator — iya STS admin console | Configuration → WS-Federation → its metadata (fed:ApplicationServiceType): reply address and encryption certificate consumed | On its configuration, the WS-Federation tab takes hrcloud's federation metadata, the document its relationship page links to. acme reads the reply address and the encryption certificate from it, and from now on the token it sends hrcloud is encrypted to that certificate. |
| 10 | Administrator — iya STS admin console | acme → Consent → Global consent: hrcloud may sign people in (urn:iya-sts:scope:sign-in) | And consent. SAML 1.1 has no scopes, so acme asks a person once whether hrcloud may sign them in. Acme's administrator agrees for everyone, so alice is not asked at acme. |
| 11 | Administrator — iya STS admin console | acme-wsfed → Settings: acme's WS-Federation URL and signing certificate (from acme's metadata) | In hrcloud, the relationship gets acme's WS-Federation U R L, and acme's signing certificate from its published metadata, so only tokens acme signed are accepted. |
| 12 | Administrator — iya STS admin console | acme-wsfed → fedAttributeMap: http://schemas.xmlsoap.org/ws/2005/05/identity/claims/employee_id=employeeNumber; create at first sign-in; enable | Now the claims mapping. The standard claims, given name, surname and email address, map onto the directory's own attributes by default. A SAML 1.1 attribute, in a WS-Federation token, is named by its namespace and its name, so the custom one is mapped by its full U R I: employee I D becomes employee number. Then: create alice's entry at her first sign-in, and enable the relationship. |
| 13 | Administrator — iya STS admin console | hrcloud → Applications → Payroll: appFederationRelationship = acme-wsfed | Payroll is already registered in hrcloud, as a public client of the companion's Payroll application. Naming the relationship on it sends Payroll's people to acme to sign in. |
| 14 | Administrator — iya STS admin console | hrcloud → Federation → the picture: Payroll → HR Cloud → acme-wsfed → Acme Corp | hrcloud's federation map draws the actors: Payroll, an application here; hrcloud, this service; and through the relationship, Acme Corp, the identity provider. |
| 15 | Alice's browser | Payroll (the companion container) → Sign in: a public OIDC client of hrcloud | Alice opens Payroll and signs in. Payroll sends her to hrcloud, and hrcloud, through the relationship, sends her on to acme. |
| 16 | Alice's browser | acme's sign-in: password, then her authenticator app — no consent screen at acme (administrative consent) | At acme: her password, and a code from her authenticator app. There is no consent screen at acme: its administrator consented for hrcloud. |
| 17 | Alice's browser | hrcloud asks for Payroll: a public client is always asked (ASVS 5.0.0 10.7.1) | Back at hrcloud, alice is asked about Payroll. Payroll is a public client, and a public client's identity cannot be proven, so hrcloud asks every time. |
| 18 | Alice's browser | Payroll: alice's payslip — signed in through hrcloud, authenticated at acme | Payroll shows her payslip, signed in by hrcloud with a federated sign in, on acme's encrypted WS-Federation token. |
| 19 | Administrator — iya STS admin console | hrcloud → Users: acme-wsfed~… — givenName, sn, mail, employeeNumber E-1042, from acme's WS-Federation token | In hrcloud, the entry the sign-in created. Its name is namespaced to the relationship, so two partners can never collide. Given name, surname, email: the standard claims. Employee number E 1042: the custom claim, through the mapping. And it records which attributes the partner supplied, and the link to alice at acme. |
| 20 | Administrator — iya STS admin console | acme → Users → alice: one WS-Federation sign-in (password, one-time code), one WS-Federation token issued | At acme, alice's page counts what was issued in her name: one assertion, from one WS-Federation sign in with her password and her authenticator app. It went out encrypted to hrcloud's certificate: in product mode, acme will not send it in the clear to a service provider that holds one, and hrcloud would refuse it. |
| 21 | Administrator — iya STS admin console | The picture again: one person, one sign-in, through acme-wsfed | Back in hrcloud, the map now counts it. One federated sign in, one person, through the relationship to acme, on behalf of Payroll. |
| 22 | Closing card | The partner says who; the relationship maps the claims; the WS-Federation token is encrypted to the service provider | Acme authenticated alice and released her claims, in a WS-Federation token encrypted to HR Cloud. HR Cloud mapped them onto its own directory, the custom one included, and signed her in to Payroll. Every setting is on the relationship, and every step is in the console. |

## OAuth 2.0 {#oauth2}

{% include video.html file="federation-oauth2.mp4" length="5 min 53 s" %}
[Watch on YouTube](https://www.youtube.com/watch?v=sruSL9XtEbc)

Plain OAuth 2.0 has no ID Token, so who Alice is comes from the access token itself: a JWT access token, RFC 9068. HR Cloud verifies its signature against Acme's key set, its type `at+jwt`, and its audience, which must be HR Cloud's own API (RFC 9068 section 4).

| Where | What is configured |
|---|---|
| Acme, **Custom claims** | The OAuth 2.0 access token set carries `givenName`, `sn`, `mail` and `cn`, and gets `employee_id`, read from `employeeNumber` |
| HR Cloud, **Federation → Add a relationship** | `acme-oauth2`: service provider, OAuth 2.0, partner Acme |
| Acme, **Applications → New** | `https://api.hrcloud.example.com`, HR Cloud's API, the token's audience. Acme addresses a token only to a resource it knows, and answers an unknown one `invalid_target` (RFC 8707). |
| Acme, **Applications → New** | `hrcloud-oauth2`: OAuth 2.0, the code flow, `client_secret_basic`, a generated client secret. Its entry: the redirect URI, and the scopes `profile` and `email`. |
| HR Cloud, the relationship | Acme's authorization, token and JWKS URLs, `fedAccessTokenAudience` `https://api.hrcloud.example.com`, the client id and secret, the scope, `fedAttributeMap` `employee_id=employeeNumber`, create at first sign-in, enable |

The access token comes over the back channel, from Acme's token endpoint over TLS. Plain OAuth 2.0 defines no encryption of it for the client, and HR Cloud refuses an encrypted one by name, since an OAuth 2.0 relationship holds no decryption key.

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | Federation · OAuth 2.0 between two trust realms | Identity federation with OAuth 2.0, between two trust realms of one iya STS instance. Acme Corp is the identity provider. HR Cloud runs Payroll for Acme, and trusts Acme to sign its people in. We set up both sides, with the access token signed and addressed to HR Cloud's A P I, since plain OAuth 2.0 defines no encryption for the client, and follow the claims from one directory to the other. |
| 2 | Administrator — iya STS admin console | Server configuration → Trust realms → Define: acme (Acme Corp) — the IDENTITY PROVIDER | One iya STS instance, in product mode, and two trust realms in it. First, acme: Acme Corp, the identity provider, where alice works and signs in. |
| 3 | Administrator — iya STS admin console | Trust realms → Define: hrcloud (HR Cloud) — the SERVICE PROVIDER, which runs Payroll | Then hrcloud: HR Cloud, the service provider. It runs Payroll for Acme, and it will trust acme to say who its people are. |
| 4 | Administrator — iya STS admin console | acme → Directory → Users → new: alice — given name, surname, email, employee number E-1042 | In acme, a person: alice. Her given name, her surname, her email address, and one more attribute that is not a standard claim: her employee number, E 1042. |
| 5 | Administrator — iya STS admin console | acme → Custom claims → OAuth 2.0 access token: givenName, sn, mail, cn; employee_id ← employeeNumber; for alice | Plain OAuth 2.0 has no ID Token, so the claims go in the access token: J W T access tokens, RFC 9068. acme's access tokens carry no directory attribute by default. It adds given name, surname, mail and common name, and the custom claim employee underscore I D. Shown for alice. |
| 6 | Administrator — iya STS admin console | hrcloud → Federation → Add a relationship: acme-oauth2, this service is the service provider, OAuth 2.0, partner https://localhost:18747/realm/acme | Over to hrcloud, Federation. A new relationship: acme oauth 2. hrcloud is the service provider, and the protocol is plain OAuth 2.0: no ID Token, so who alice is comes from the access token itself. |
| 7 | Administrator — iya STS admin console | acme-oauth2 → What to configure at the partner: the redirect URI (no encryption: the access token comes over the back channel) | What to configure at the partner is one redirect U R L. Plain OAuth 2.0 defines no encryption of the token for the client: the access token comes straight from acme's token endpoint, over T L S, and is signed. |
| 8 | Administrator — iya STS admin console | acme → Applications → New: HR Cloud's API, https://api.hrcloud.example.com — the access token's audience (RFC 8707, RFC 9068) | hrcloud will name its own A P I as the resource the token is for, and acme addresses tokens only to resources it knows. So acme registers it: H R Cloud A P I. The access token's audience will be its U R I. |
| 9 | Administrator — iya STS admin console | acme → Applications → New: hrcloud-oauth2, OAuth 2.0, client_secret_basic, the code flow — and a generated client secret | In acme, hrcloud is registered as an OAuth 2.0 client: a confidential one, with a client secret the console generates, using the authorization code flow. |
| 10 | Administrator — iya STS admin console | hrcloud-oauth2's entry at acme: redirect URI, scopes profile and email | On its directory entry: the redirect U R L, and the scopes it may ask for, profile and email. |
| 11 | Administrator — iya STS admin console | acme → Consent → Global consent: hrcloud-oauth2 may have profile and email | And consent: acme's administrator agrees, for everyone, that hrcloud may have profile and email, so alice is not asked at acme. |
| 12 | Administrator — iya STS admin console | hrcloud → acme-oauth2 → Settings: authorization, token and JWKS URLs, client id and secret, scope, the access token's audience | In hrcloud, the relationship gets acme's authorization and token endpoints, and its key set: the access token is a J W T, and hrcloud verifies its signature, its type, and its audience, which must be hrcloud's A P I. Then the client I D and secret, and the scopes. |
| 13 | Administrator — iya STS admin console | acme-oauth2 → fedAttributeMap: employee_id=employeeNumber; create the person at first sign-in; enable | Now the claims mapping. given name, family name and email map onto the directory's own attributes by default. The custom claim needs a line: employee I D becomes employee number. Then: create alice's entry at her first sign-in, and enable the relationship. |
| 14 | Administrator — iya STS admin console | hrcloud → Applications → Payroll: appFederationRelationship = acme-oauth2 | Payroll is already registered in hrcloud, as a public client of the companion's Payroll application. Naming the relationship on it sends Payroll's people to acme to sign in. |
| 15 | Administrator — iya STS admin console | hrcloud → Federation → the picture: Payroll → HR Cloud → acme-oauth2 → Acme Corp | hrcloud's federation map draws the actors: Payroll, an application here; hrcloud, this service; and through the relationship, Acme Corp, the identity provider. |
| 16 | Alice's browser | Payroll (the companion container) → Sign in: a public OIDC client of hrcloud | Alice opens Payroll and signs in. Payroll sends her to hrcloud, and hrcloud, through the relationship, sends her on to acme. |
| 17 | Alice's browser | acme's sign-in: password, then her authenticator app — no consent screen at acme (administrative consent) | At acme: her password, and a code from her authenticator app. There is no consent screen at acme: its administrator consented for hrcloud. |
| 18 | Alice's browser | hrcloud asks for Payroll: a public client is always asked (ASVS 5.0.0 10.7.1) | Back at hrcloud, alice is asked about Payroll. Payroll is a public client, and a public client's identity cannot be proven, so hrcloud asks every time. |
| 19 | Alice's browser | Payroll: alice's payslip — Alice Demo, from the claims in acme's access token | Payroll shows her payslip. She is Alice Demo: hrcloud read who she is from acme's signed access token, after checking it was meant for hrcloud's A P I. |
| 20 | Administrator — iya STS admin console | hrcloud → Users: acme-oauth2~… — givenName, sn, mail, employeeNumber E-1042, from acme's access token | In hrcloud, the entry the sign-in created. Its name is namespaced to the relationship, so two partners can never collide. Given name, surname, email: the standard claims. Employee number E 1042: the custom claim, through the mapping. And it records which attributes the partner supplied, and the link to alice at acme. |
| 21 | Administrator — iya STS admin console | acme → Users → alice → Sessions & tokens: the access token issued to hrcloud-oauth2, for profile and email | At acme, alice's page lists the access token issued to hrcloud, for profile and email. No ID Token: this is plain OAuth 2.0. |
| 22 | Administrator — iya STS admin console | The picture again: one person, one sign-in, through acme-oauth2 | Back in hrcloud, the map now counts it. One federated sign in, one person, through the relationship to acme, on behalf of Payroll. |
| 23 | Closing card | The partner says who; the relationship maps the claims; the access token is signed, and verified against the partner's key | Acme authenticated alice and released her claims, in an access token it signed. HR Cloud mapped them onto its own directory, the custom one included, and signed her in to Payroll. Every setting is on the relationship, and every step is in the console. |

## How they were made

The tools, and how the recording, the narration and the captions were put together, are on [How the videos are made](how-the-videos-are-made.md#federation-videos).

## Related

* [Federation](federation.md): every setting of a relationship, and the default claims mapping
* [Trust realms](trust-realms.md): several logical copies of iya-sts in one process
* [Configuring SAML 2.0 and 1.1](configure-saml.md), [Configuring WS-Federation](configure-ws-federation.md) and [Configuring OpenID Connect flows](configure-oidc-flows.md): the identity provider's side
* [Videos: every sign-in flow, with idptools.com](oidc-saml-flow-demos.md): the same protocols with an outside client
