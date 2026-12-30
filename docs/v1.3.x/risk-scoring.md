---
title: Risk scoring
---

# Risk scoring

iya-sts scores every sign-in for the risk that it is not the person it claims
to be, and records why. It compares where and how a person is signing in with
where and how they have signed in before, and with the whole realm's
sign-ins. It also looks for signals that a comparison can't see: an address
on a Tor or reputation list, an automated client, a TLS client this person
has never used, and a run of refused passwords.

> **The decision is an XACML policy, not code.** The score, its level and
> its signals are given to the issuance policy that every session and every
> token already passes through, and the policy decides: by default HIGH is
> refused, and MEDIUM asks for a second factor or a security key. You can
> change those rules in the policy without a new release. Product mode
> enforces what the policy decides; development mode records it and lets the
> sign-in through (see [How a score decides](#how-a-score-decides)).

Every assessment is shown in the admin console at **Monitoring → Risk**
(`/admin/risk`) and returned by `GET /admin-api/risk`.

## Features

- **A score for every sign-in** that starts or re-authenticates a session:
  the sign-in screen and its second factors, federation, SPNEGO, a client
  certificate, a wallet and WS-Trust. API callers that authenticate on
  every request (SCIM, SPIRE) are not scored, and neither is a session
  started without authenticating.
- **A published statistical model.** The score is Freeman et al.'s model
  ("Who Are You? A Statistical Approach to Measuring User Authenticity",
  NDSS 2016), ported from das-group's reference implementation
  (`rba-algorithm`, MIT). It weighs how
  unusual a sign-in's features are for this person against how common they
  are in the realm.
- **Evaluators** add what the model can't see. Each one multiplies the score
  when it is present (see [Evaluators](#evaluators)).
- **A level** in CAEP's own terms: LOW, MEDIUM or HIGH. A person's first
  sign-in is UNSCORED, because there is nothing yet to compare it with.
- **A history of refused passwords** from every door that checks one: the
  sign-in screen, an LDAP bind, the OAuth password grant, WS-Trust, SCIM and
  Shared Signals Basic authentication, EST, and Kerberos pre-authentication.
  Each is attributed to a person, or to a digest of a name that matched
  nobody, and to a network. Kerberos records people only.
- **External datasets** supply geolocation, the network an address belongs
  to, Tor exits, IP reputation and your own allow and deny lists. The
  deployment supplies them and imports them into its own database at install
  time. None is shipped with iya-sts (see [Datasets](#datasets)).

## How a sign-in is scored

For each sign-in the service:

1. **Looks the address up** in the active datasets: its country, city and
   network (ASN), and which lists it is on.
2. **Reads the device** from the browser's `User-Agent`: the browser and its
   major version, the operating system and the device type. It also notes
   whether the client is automated. The header itself is never kept; a
   fingerprint of it stands in for it.
3. **Scores it with the model** against the person's history and the realm's,
   both as they stood before this sign-in.
4. **Applies the evaluators** and sets the level.
5. **Records the assessment**, adds the sign-in to both histories, and
   updates the person's current standing and the session's last context.

### The model

The model compares two things for each feature: how likely this sign-in's
value is for the whole realm, and how likely it is for this person. A value
the person uses all the time scores low. A value they have never used scores
high, and higher still if it is rare in the realm too. The two features are
hierarchies, so a value seen before at a coarser level still counts for
something:

| Feature | Levels, most specific first |
|---|---|
| Where | the address → its network (ASN) → its country |
| What with | the User-Agent → browser and version → operating system and version → device type |

The score is the product of three factors, and each assessment shows all
three (`model: ip ×… · ua ×… · user ×…` on Monitoring → Risk, and
`signals[0].factors` in `GET /admin-api/risk`):

- **ip** and **ua**: for each feature, how likely the value is in the realm
  divided by how likely it is for this person. Below 1 means the value is
  more typical of this person than of everybody; a value the person has
  never used scores 4.
- **user**: the paper's user term, one divided by the number of people who
  have signed in, over this person's share of the realm's sign-ins
  (`signals[0].terms`). It is 1 for a person who signs in as often as the
  average, above 1 for one who signs in less, and the same whatever address
  or browser they use. The number of people is counted once and kept for
  `risk.populationUsersCacheS` seconds (60). When it is due, the sign-in
  that finds it so is scored with the kept number while it is counted again
  in the background, so no sign-in waits for the count except a realm's
  very first. A realm of fewer than 1,000 people is counted at every
  sign-in.

**When a lookup finds nothing.** A private, loopback or container-bridge
address is in no dataset, and without the ASN and geolocation datasets (or
with stale ones) no address has a network or a country. Such a level is
**unknown**, and the model counts it as never seen, for this person and for
the realm alike (Freeman et al., section II-C, Eq. 9). The same goes for a
browser, operating system or device type the `User-Agent` does not name. So
an address the person has used before is still familiar, and an address
they have never used is new (ip ×4) even when nobody can say what network
it is on. Each assessment lists the unknown levels (`unknown: asn, country`
on Monitoring → Risk, `signals[0].unknown` in `GET /admin-api/risk`). A
request with no `User-Agent` at all, such as a Kerberos one, is not an
unknown: having no header is itself the value.

A familiar sign-in usually scores far below 1, because a person's own
address and browser are rare in the realm. **Where everybody shares one
address and one browser** — behind a NAT, a VPN or a container bridge — the
ip and ua factors are near 1, and the score is close to the user term. A
person who signs in less than the average then scores above 1 from their
usual context. A sign-in from a new network on a new device scores well
above the person's usual score.

### Evaluators

| Signal | Factor | When |
|---|---|---|
| `tor-exit` | ×5 | the address is on the active Tor exit list |
| `reputation` | ×5 | the address is on the active IP reputation list |
| `operator-deny` | ×20 | the address is on this realm's operator deny list |
| `operator-allow` | ×0.2 | the address is on this realm's operator allow list |
| `automated-client` | ×10 | the User-Agent belongs to an automated client |
| `new-tls-stack` | ×2 | the connection's TLS client fingerprint (JA4) is one this person has not successfully signed in with before. A refused attempt does not record it, so a retry from the same new browser is still this signal. A rise that is this signal alone, with the score without it still below MEDIUM, is scored and logged and is not stepped up (#1389) |
| `new-device` | ×2 | the browser's fingerprint is one this person has not signed in from before (only with `risk.fingerprinting` on) |
| `account-failures` | ×3 | `risk.accountFailureThreshold` (five) or more refused passwords for this person in the last hour |
| `network-failures` | ×3 | `risk.networkFailureThreshold` (twenty) or more refused passwords from this network in the last hour — **not counted for an address on the realm's operator allow list**, which the operator has declared trusted (#311) |
| `authenticator-compromised` | ×50 | the security key's model is reported revoked or compromised in the FIDO metadata. A key whose signature counter went backwards (a clone) sets the person's standing to HIGH with this signal at once, and RISC `credential-compromise` is sent once: the policy's credential-compromise reaction to that standing is recorded as already sent |
| `network-signups` | ×3 | `risk.networkSignupThreshold` (ten) or more accounts created by federated sign-ins from this network in the last hour (#565). Not counted for an address on the realm's operator allow list, and capped in a known context like the other address signals |
| `new-federated-provider` | ×2 | a federation partner or consumer provider this person has not signed in through before (#565). Waits for `risk.minimumHistory`, as `new-device` does |
| `federated-provider-weight` | the operator's | the sign-in came through a relationship the realm weights with a `federation:<id>=<factor>` entry in `risk.signalFactors` (#565). It never makes an unscored sign-in scored by itself |
| `totp-replay` | ×2 | a one-time code was presented a second time for this person in the last hour. The code is refused, and it is not counted as a refused password. It is not a security event on its own, because somebody who pressed submit twice looks the same |

**Lists and private addresses.** The reputation list never counts for a
loopback, private, link-local or reserved address. FireHOL's level 1 list
includes the bogons (10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16), and
those entries are about spoofed traffic on the public internet, not about
somebody on your own network. So level 1 can be loaded as published, and
sign-ins from a corporate network, a VPN or a container network are not
marked by it. The assessment records the list as set aside.

The Tor and deny lists match such an address exactly as the list says.
Behind a container bridge, a NAT or a proxy whose address is private, every
person arrives from the same address, so one listed address puts a signal on
everybody. Turn off `risk.listsMatchSpecialPurpose` (Monitoring → Risk) when
you test on one machine or run that way. The Tor and deny lists are then set
aside for such an address too, and the assessment records which lists were
set aside. The allow list is not affected. The setting is about lists only:
a private address the person has never used is still new to the model.

**A known context caps the address evidence at MEDIUM.** A person may have at
least `risk.minimumHistory` earlier sign-ins from this exact address and this
browser. For that person, the address signals (`tor-exit`, `reputation`,
`operator-deny`, `network-failures`) can raise a sign-in to MEDIUM, which asks
for a step-up, but not to HIGH. The score is held just under the HIGH line,
and the assessment says what was capped. Evidence about the credential is not
capped, because a network does not share it: `account-failures`,
`automated-client`, `authenticator-compromised` and "this wasn't me". The cap
also bounds how far the `risk.rescore` job can raise that session on a list it
gains later. Unknown network or country levels change nothing here, because a
known context is counted by address and browser only.

These factors are a first calibration. You can change any of them for a
realm with `risk.signalFactors`, without a new release. It takes a list of
`signal=factor` pairs, such as `tor-exit=8,new-device=1.5`. The service
ignores an entry that names no signal, or whose factor is not a positive
number, and logs it once (`STS-RISK-0026`).

### Calibration

Monitoring → Risk Scoring has a **Calibration** section, and
`GET /admin-api/risk/metrics` has a `calibration` member. They suggest
changes from the window's own assessments; nothing is applied until you
apply it.

- **Thresholds**: for MEDIUM-or-worse and for HIGH, the report shows the
  share of sign-ins at that level now, and the score that the target share
  of sign-ins reaches. The targets are `risk.calibrationMediumPercent` (5)
  and `risk.calibrationHighPercent` (1). A threshold is suggested only once
  the window has 100 assessments.
- **Factors**: for each signal, the report compares how often a sign-in
  carrying it was answered "this wasn't me" on `/portal/sign-ins` with how
  often any answered sign-in was. It suggests the current factor scaled by
  that ratio, bounded to ×0.1–×100, and says whether to raise it, lower it
  or keep it. A signal needs 20 answered sign-ins before a factor is
  suggested.

The page gives the `risk.signalFactors` value that would apply every
suggestion. The answers are a biased sample: people are more likely to be
asked about a sign-in that was flagged. Read a suggestion as a direction to
check, not a measurement.

### Levels

| Level | Score |
|---|---|
| LOW | below `risk.mediumScorePercent` ÷ 100 (3 by default) |
| MEDIUM | from `risk.mediumScorePercent` ÷ 100 |
| HIGH | from `risk.highScorePercent` ÷ 100 (10 by default) |
| UNSCORED | a first sign-in with no evaluator signal |

**Why MEDIUM starts at 3, not 1.** The score is a likelihood ratio: how much
likelier this sign-in is from an attacker than from the person. Freeman et
al. (Eq. (4)) compare it with a threshold θ, the odds that a sign-in with
the right password is the person's. Those odds are far above 1, and the
paper sets θ for a chosen false-positive rate. A line at 1 would assume
that half of all correct-password sign-ins are attacks. It would also make
MEDIUM anybody who signs in less often than average from a shared network,
because the user factor alone is then above 1. On a test stack, where
everybody shares one address and one browser, the largest user factor seen
was 1.98. So the default is 3.

A lower line is stricter. To tune it for a realm, use the **Calibration**
section above: `risk.calibrationMediumPercent` sets the share of sign-ins
the suggested MEDIUM line puts at MEDIUM or worse.

With MEDIUM at 3, a single evaluator raises a sign-in to MEDIUM only when
the model already scored it above 3 ÷ the factor. For example, `tor-exit`
(×5) needs a model score of at least 0.6. A sign-in from the person's own
address and browser on an unshared network usually scores far lower, so the
Tor signal alone leaves it LOW. HIGH is unchanged at 10, so `operator-deny`
(×20) still makes HIGH any sign-in that scored 0.5 or more, unless it comes
from a known context, which caps address evidence at MEDIUM.

**That is why the three list signals decide on their own (#503).** The
factors were not raised to match the line: a factor is evidence about the
sign-in and the line is the odds for the whole population, so scaling one by
the other would count the odds twice. Instead the issuance policy asks for a
second factor at LOW whenever `tor-exit`, `reputation` or `operator-deny`
fired — the `role-issuance` template's `stepUpSignals` parameter, described
under *How a score decides*. A list the operator loaded says something about
the address whatever the model thinks of the person's habits, and what to do
about it is a decision, so it is made in the policy.

## How a score decides

**A sign-in whose risk could not be read** (the store or a dataset lookup
failed, `STS-RISK-0013`) is not treated as one with no risk. In product mode
what it would be issued, a Kerberos ticket included, is refused
(`STS-XACML-0363`) until the risk can be read; development mode issues it and logs the failure.

A score decides nothing by itself. The service's **issuance policy** — the
XACML policy asked before anything is issued, whether a session, an access
token, an ID token, a SAML assertion, a WS-Federation or WS-Trust token, a
Kerberos ticket or a GNAP grant — is given the risk of the authentication as
these attributes, and decides on them in the same evaluation that decides the
person's roles:

| Attribute | What it holds |
|---|---|
| `urn:sts:xacml:risk-level` | `LOW`, `MEDIUM`, `HIGH` or `UNSCORED` |
| `urn:sts:xacml:risk-score` | the score (absent for a first sign-in) |
| `urn:sts:xacml:risk-signal` | every evaluator that fired, such as `tor-exit` |
| `urn:sts:xacml:risk-satisfied` | the step-ups the authentication already meets: `second-factor`, and `security-key` when a WebAuthn key was used |
| `urn:sts:xacml:risk-held` | the step-ups the person could answer: `second-factor` if they hold an authenticator app or a security key, and `security-key` if they hold a key |
| `urn:sts:xacml:risk-tls-only` | `true` when `new-tls-stack` is the only raising signal and the score without that factor is still below MEDIUM. Absent otherwise, including on an assessment made before this attribute existed. A missing value is not tls-only |

The built-in policy has four risk rules, ahead of the role rule, and a risk
Deny overrides a role Permit. The console (`sts-admin-console`) is the
exception, described below.

| Risk | Decision |
|---|---|
| UNSCORED | decided on roles alone |
| LOW, with a signal on the `stepUpSignals` list (`tor-exit`, `reputation`, `operator-deny` by default; #503) | refused until the authentication carried a **second factor** |
| any other LOW | decided on roles alone |
| MEDIUM, with a signal about the device or TLS client (`automated-client`, `new-tls-stack`), other than a TLS-only rise | refused until the authentication used a **security key** |
| any other MEDIUM, other than a TLS-only rise | refused until the authentication carried a **second factor** |
| MEDIUM that is the TLS stack alone (`new-tls-stack` is the only raising signal, and the score without it is below MEDIUM) | decided on roles alone. The level and the signal stay on the assessment |
| HIGH | refused |

A fifth rule exists only when the template's `refuseSignals` parameter names
a signal: an authentication carrying one is then **refused at any level**,
however many factors it presented, as HIGH is. The list is empty by default,
because a refusal on an address signal is what locked every administrator
out on #226.

**An authentication with no assessment is decided on roles alone.** Nothing
unknown is ever a reason to refuse.

**The admin console is never refused on risk.** A console that nobody can sign
in to leaves a cluster that nobody can repair (#226). For the applications
named by the `role-issuance` template's `neverLockOut` parameter
(`sts-admin-console` by default), HIGH, a MEDIUM that is not the TLS stack
alone, and a signal on either list above ask for a step-up instead. A
MEDIUM that is the TLS stack alone is decided on roles, with no step-up
and no alarm:

| The person holds | Decision at HIGH or MEDIUM, or on a listed signal |
|---|---|
| a security key | refused until the authentication used the key |
| a second factor but no key | refused until the authentication carried a second factor |
| neither | **permitted on roles, with an alarm**: an `xacml.issuance.alarm` audit record and a warning in the log, both `STS-RISK-0038` |

The alarm is the one place where a step-up the person cannot answer is not a
refusal. If you see it, enrol a second factor for that administrator and read
the assessment's signals. An administrator with no second factor is also offered one,
or required to set one up, by the authentication policy's
`requireSecondFactorForAdministrators` (#246). When that happens at HIGH or
MEDIUM it is recorded under `STS-RISK-0039`, because whoever has the password
could be the one enrolling. Set `neverLockOut` to `none` to put the console
under the ordinary rules.

**To refuse instead of alarming at HIGH**, turn on
`risk.refuseProtectedHighWithoutStepUp` (off by default). An authentication
at HIGH for one of those applications, by a person who holds no second
factor, is then refused, recorded on the audit row as `STS-RISK-0058`. MEDIUM
keeps the alarm, and a person who holds a factor is still asked for it. It is
enforced where risk is: in product mode, or with `risk.enforceInDevelopment`
on. Enrol a second factor for every administrator before you turn it on. An
administrator it refuses can still be helped through `/admin-api` with the
deployment's management credential, a program, which no risk rule asks. A
realm that keeps its own `role-issuance` document must rebuild it from the
template to get the rule.

**If you are locked out anyway**, for example by an override of the policy,
start the service with `STS_RISK_ASSESS_SIGN_INS=false`. No sign-in is
assessed, and every authentication is then decided on roles alone.

**Where a person can act, a step-up is a question, not a refusal:**

- **The sign-in screen** asks for the factor before any session exists.
- **The wallet sign-in** asks for it after the presentation.
- **`/oauth2/authorize`** on an existing session sends the person to sign in
  again with the factor demanded.
- **Doors that cannot ask** refuse, unless the authentication already meets
  the demand: SPNEGO, a federated sign-in, WS-Trust, the token endpoint and
  the Kerberos KDC.

**A step-up never offers to enrol a new factor.** A person who holds nothing
that answers it is refused, because an elevated risk suspects exactly the
person who knows the password and would enrol their own.

**A program is told nothing about the risk.** A protocol refusal says only
that authentication failed: the password grant, a WS-Trust fault and the
KDC's error text are the same sentence whatever the reason. The level, the
signals and the assessment are on the audit record, under `STS-RISK-0016`
(refused) and `STS-RISK-0017` (a step-up the door could not ask for). The
sign-in screen is the exception. When this service already accepted the
password, or verified a wallet presentation or a partner, and then its own
policy refused, the screen says the credential was accepted and the sign-in
was refused by policy. It does not name the level or a signal.

**Every session carries the risk it was decided on**, and every token issued
on it is decided on that risk. That includes a credential offer a person makes
for themselves on the user portal: the wallet's token request is decided on
the risk of the session the offer was made on. An issuance with no session,
such as a Kerberos service ticket, uses the person's last assessed risk held
by that process, for `risk.standingValidMinutes`. With postgres persistence,
when a person's level changes, every other process drops the risk it holds
for them and reads it again, so an earlier refused sign-in does not keep
refusing after a later one has scored lower.

**WS-Trust and the Kerberos KDC assess the sign-in being made.** Each WS-Trust
Issue or Renew that signs its requester in, and each Kerberos AS-REQ whose
pre-authentication verified, is assessed and recorded before anything is
issued. The decision is made on that assessment, not on an earlier one. A
person refused at MEDIUM is assessed again on their next attempt, and is let
through as soon as that attempt scores lower. A new TLS stack is not one of
those recoveries: a refusal does not record the fingerprint, so the next
attempt from the same new browser is still `new-tls-stack`. A rise that is
that signal alone is scored and is not stepped up. Other signals can still
recover when the next attempt genuinely scores lower. The KDC refuses a
ticket on risk with `KDC_ERR_POLICY` (12). The service tickets that follow a ticket-granting
ticket, and a WS-Trust request that delegates (`OnBehalfOf`, `ActAs`), are
decided on the person's last assessment, which is the sign-in's.

### Changing the rules

The rules are an ordinary policy on **XACML → Policies**: a realm's own
override of `role-issuance` replaces the built-in document in that realm. You
can permit MEDIUM, refuse it outright for administrators, add a rule on any
attribute of the person's directory entry, or change which signals demand a
key — the `role-issuance` template's `keySignals` parameter. `new-tls-stack`
stays in that list, so a companion signal still asks for a key. A MEDIUM
that is the TLS stack alone is not stepped up. A stored override that lists
`new-tls-stack` and does not exclude `urn:sts:xacml:risk-tls-only` keeps the
old step-up until the document is rebuilt from the template. Two more
parameters key a decision on the signal rather than the level (#503):
`stepUpSignals` names the signals that ask for a second factor at LOW
(`none` builds no such rule), and `refuseSignals` the signals that refuse
at any level. Building the template with `decideRisk` set to `no` gives
the roles-only policy.

**An override written before these rules existed reads no risk attribute**,
and that realm then refuses nothing on risk. The console says so on the
policy's status.

## When a person's risk changes

Every assessment updates the person's **standing**: their current level.
When the level changes, a second built-in policy, **`risk-response`**, is
asked what should happen. It is asked once for each possible reaction, and a
Permit means the reaction is taken:

| Reaction | The built-in policy takes it when |
|---|---|
| **Announce** a CAEP `risk-level-change`, naming the person | the level changes, except a person's first level being LOW |
| **End everything the person holds** — every session and token, with back-channel Logout Tokens | the level crosses into HIGH |
| **Tell RISC a credential is compromised** (`credential-compromise`) | the level crosses into HIGH on evidence about a credential (`account-failures` by default) |
| **Disable the account** (RISC reason `hijacking`) | never, unless you build the policy with a score (`disableFromScore`): anyone who can make a person's sign-ins look risky could otherwise lock them out |

Each reaction is taken once per assessment, however many times the change is
seen. In development mode only the announcement is made; the other reactions
are recorded as observed, unless `risk.enforceInDevelopment` is on. The
console, the portal and the reports application are receivers of this
service's own Shared Signals, so an announcement also reaches their signal
inboxes.

A change the policy could not decide on, because it does not load or cannot be
evaluated, or because the store could not be read, stays owed its reactions
(`STS-RISK-0020` in the log). It is decided again at the person's next
sign-in (from ten seconds on), and every five minutes by the `risk.owed-reactions` job, which can be
run at once from the scheduler's page. The policy in force then decides, and
each reaction is still taken once. By then the person may have signed in again:
where a sign-in raised the risk, only what began before it is ended.

Like the issuance policy, `risk-response` is an ordinary policy on **XACML →
Policies**, named by `xacml.riskResponsePolicy`. A realm's own override
decides for that realm, and disabling the override takes no reaction at all.

### Live sessions

A session's risk is not fixed at sign-in:

- **A session presented from a different device, TLS client or network** is
  assessed again in the background. A different device means a different
  browser or operating system; a browser that updated itself is not one. The
  new assessment becomes the session's risk, so the next token issued on it
  is decided on it. A cookie replayed from another machine is the case this
  is for, and it usually scores HIGH.
- **The `risk.rescore` job** re-checks every live session, every
  `risk.rescoreEveryS` seconds, against the active datasets and the failure
  history. A session whose address has since become a Tor exit or been
  denied, or whose person's password is being guessed, is raised, never
  lowered.

Both update the person's standing, so a change is answered by `risk-response`
as any other is.

### The person is told of an unusual sign-in

When a sign-in **succeeds** and looks unusual, the person is mailed at the
address on their entry (#2162). A sign-in looks unusual when it
shows one of these:

- a device or browser they have not signed in from before (`new-device`,
  `unregistered-device`)
- a country they have not signed in from before. This needs as much history
  as `risk.minimumHistory` asks, and an address with no country is never new.
- an anonymising network: a Tor exit, the reputation list, or the operator's
  deny list
- refused passwords for them just before (`account-failures`)
- a level of MEDIUM or higher with none of the above

A new country and a Tor exit are told at any level, LOW and UNSCORED
included. The others must also reach `mail.signInAlertLevel`, which is MEDIUM
by default. A Tor exit is "new" as every kind is: it is told at most once in
the window below. The message gives the time and roughly where it came from (city and country, from
the location dataset where one is loaded). It also gives the browser and
operating system, the method, and what looked unusual. It links to **Recent
sign-ins**, where **This wasn't me** signs every session out. Each kind is told
at most once in `mail.signInAlertWindowS`, which is a day by default.

**A run of refused passwords is told too**, whether or not anybody then signs
in. The count is the sign-in limit's own: `security.rateLimitPerIdentity`
refusals in `security.rateLimitWindowS`. The person is told at most once in
`mail.signInAlertWindowS`.

Both are security notices. `mail.signInAlerts` turns them off for a realm.
Nothing is sent without a mail transport or while `mail.securityNotices` is
off. A live session assessed again is not a sign-in and is never told. In
product mode the link needs `global.publicBaseUrl`, as every mailed link does.

### What people say about their own sign-ins

Each person sees their own assessed sign-ins on the user portal, at
**Recent sign-ins** (`/portal/sign-ins`): when, from where, with what
browser and system, through which door, for which application, and at what
level, newest first and twenty a page. The window is the realm's
`audit.authenticationHistoryDays`, thirty days by default. Each has two
buttons:

- **This wasn't me** puts the person's risk at HIGH. By default that ends
  every session they hold, this one included, and RISC is told their
  credential is compromised. They are asked to sign in again and change their
  password.
- **This was me** is recorded, and lowers the person's risk to LOW only when
  it is said from a different session that is itself low-risk. Said from the
  flagged session itself, it moves nothing: that session could be the one an
  attacker is using.

Each sign-in can be answered once. Administrators see the answers on
Monitoring → Risk.

## Browser fingerprinting (optional, off by default)

With `risk.fingerprinting` on in a realm, the sign-in screen runs one
script, [FingerprintJS](https://github.com/fingerprintjs/fingerprintjs)
(MIT). It computes an identifier from what the browser exposes (its canvas,
audio and font behaviour, and similar) and puts it in a hidden field of the
form. The script sends nothing anywhere, and the form works exactly as before
if the script is blocked. The service keeps only a keyed digest of the
identifier, never the identifier. A browser this person has never signed in
from is the signal `new-device` (×2).

The history counts the fingerprint, or the person's own registered device,
as its own feature, `device-id`. It is not the model's device type (desktop,
mobile, tablet), which is a level of the User-Agent. Until October 2026
(#506) both were counted under one name, `device`. The fingerprints counted
there are not converted: nothing reads them any more, and they are deleted
under `risk.historyRetentionDays` like any history nobody adds to. The one effect
you may see: the first sign-in after the upgrade from a browser a person has
used before can carry `new-device` once.

**A browser fingerprint is personal data** about the person's device,
collected without them doing anything, so turning it on is your decision to
make and document. Before you turn it on, complete a privacy impact
assessment. At least:

| Question | What to record |
|---|---|
| Purpose | Detecting sign-ins from a browser the person has not used before, as one input to the risk score. |
| Lawful basis | Yours to decide: legitimate interest in account security is the usual one. Record the balancing test. |
| Data collected | A digest of the FingerprintJS identifier, per sign-in, in the risk history. No raw identifier is kept. |
| Retention | `risk.assessmentRetentionDays` and `risk.historyRetentionDays`. |
| Who can see it | Administrators, on Monitoring → Risk (as a digest), and the person, on `/portal/sign-ins` (as a device). |
| Notice | What the people who sign in are told, and where. |
| Alternatives considered | Security keys and passkeys identify a device far better and are not personal data in the same way. JA4 and the User-Agent are already scored without a script. |
| Opt-out | The setting is per realm; there is no per-person opt-out. |

## Breached passwords

In product mode, a password is checked against Have I Been Pwned's **Pwned
Passwords** when it is set, and one that has appeared in a data breach is
refused (NIST SP 800-63B section 3.1.1.2). The check uses **k-anonymity**:
only the first five characters of the password's SHA-1 are sent, to
`risk.breachApiUrl`. The service matches the rest itself, so neither the
password nor its full digest ever leaves it. Nothing from the corpus is kept
beyond a short cache of the answers.

**A list of the ten thousand most common passwords is bundled, and checked
first** (#3040). A password on it is refused without asking anybody, so a
deployment with no outbound access, or an outage of the API, still refuses
`password1`, `qwerty123` and the rest of the first guesses. It is matched
in lower case. The list is SecLists' `10k-most-common.txt`, under the MIT
licence (see [Datasets](#datasets)). A second list holds the ten thousand most
common passwords of 12 characters or more, the shortest product mode accepts
by default, taken from two larger SecLists lists (#3635).

Every door that sets a password is checked: the portal's password change,
activation link and reset link, the forced change at sign-in, native
self-registration, the console and `/admin-api`, and an LDAP add or modify of
`userPassword`. A password the service generates is not checked, and nor is
`admin.bootstrapPassword`, which is set before anybody can sign in and must
be changed at the first sign-in, where the change is checked.

With `risk.breachCheckAtSignIn` on, a correct password typed at the sign-in
screen is checked too. One that has appeared in a breach must be changed
before the sign-in finishes.

**If the API cannot be reached, the password is set unchecked** once it has
passed the bundled list, and `STS-AUTHN-0224` is logged. An outage of a
service you do not run should not stop people changing their passwords.
If your policy says otherwise, turn on `risk.breachCheckFailClosed` (off by
default in every mode): a password the API could not be asked about is then
refused with a request to try again (`STS-AUTHN-0646`), and nobody can set a
password until the API answers.
The request goes through the same outbound rules as every other:
`federation.outbound` switches it off, and product mode verifies its TLS.
Point `risk.breachApiUrl` at a mirror to keep the check inside your network.
The setting admits its own host for this check whether or not
`security.outboundAllowedHosts` names it, but in product a private address
the mirror resolves to must still be on that list (`private`, or a CIDR). See
[The risk downloads](communications.md#the-risk-downloads).
Development mode checks no password.

## Datasets

**iya-sts distributes no third-party risk dataset.** None is in the
repository, the container images or the tests: the test fixtures are
synthetic, and `tests/no_third_party_datasets.js` fails if a provider's file
is added. What it does ship is the two bundled lists of common passwords
above (#3040, #3635): SecLists' `Passwords/Common-Credentials/10k-most-common.txt`,
and a selection from its `Pwdb_top-1000000.txt` and
`xato-net-10-million-passwords-1000000.txt`,
copyright Daniel Miessler, under the MIT licence, which permits
redistribution; `LICENSE.md` carries its notice. Each deployment obtains its datasets under
the provider's terms and imports them into its own database. There are three
ways in:

- **Uploaded, on the console or the API.** Choose the file on Monitoring →
  Risk's *Upload a file* form, or send it as the body of
  `POST /admin-api/risk/upload`. Upload the file exactly as the provider
  publishes it — `.gz`, a `.zip` holding the one file, or plain text. It is
  expanded as it is read, and nothing expanded is written to disk. See
  [Uploading a file](#uploading-a-file). A short list can also be pasted on
  the same page, or sent as `content` to `POST /admin-api/risk/import`.
  Both forms have one *Dataset and its format* drop-down that offers only
  the pairs that go together — each dataset with the formats it is read
  from — and the table above them, *Which file goes with which dataset*,
  says what each format's file looks like. Through the API, `dataset` and
  `format` are two fields as before, and a pair that does not go together
  is refused.
- **At install time, with the loader.** Run it inside the image. It
  connects to the database the way the service does, from the same
  settings (see step 3 below):

  ```bash
  node risk/risk_install.js \
    --manifest datasets.json \
    --accept-terms dbip-lite,tor-project \
    --operator "Jo Operator" \
    --terms-log ./risk-terms-acceptance.log \
    --check-terms
  ```

  `datasets.json` lists the datasets, each with `dataset`, `format`, and
  either a `url` or a `file`. Each can also carry `version`, `publishedAt`
  and `sha256`. The loader downloads over HTTPS only, keeps the file as it
  arrived, and imports each dataset the same way an upload is imported: a
  `.gz` or `.zip` is expanded as it is read. A `sha256` is of the file as
  downloaded.
- **Through a watched directory.** Set `risk.datasetsDirectory` and put each
  file beside a JSON manifest with the same fields, `file` naming the file.
  The `risk.dataset-directory` job imports each manifest once. A `.gz` or
  `.zip` file there is expanded in the same way.

The running service never fetches a dataset. It does fetch the CRLs of a
FIDO BLOB's signing chain when a BLOB is uploaded to it, as it does for any
certificate chain presented to it.

| Dataset | What it holds | Formats |
|---|---|---|
| `geo.city` | country, region, city and coordinates | DB-IP Lite "IP to City" CSV |
| `geo.country` | country; used where no city dataset answers | DB-IP Lite "IP to Country" CSV, IPinfo Lite CSV |
| `asn` | the network (ASN) and its operator | DB-IP Lite "IP to ASN" CSV, IPinfo Lite CSV |
| `iplist.tor-exit` | Tor exit addresses | one address, CIDR block or range per line |
| `iplist.reputation` | an IP reputation list | the same |
| `iplist.operator-deny`, `iplist.operator-allow` | your own lists, one per realm | the same |
| `fido.mds3` | every FIDO-certified authenticator model and its status reports, by AAGUID | the MDS3 BLOB exactly as FIDO publishes it: one signed JWT |
| `android.attestation-status` | the Android attestation certificates Google has revoked or suspended, by serial (#256); consulted by device registration and WebAuthn, not scored ([Devices](devices.md#googles-android-attestation-status-list)) | Google's status list as it publishes it: JSON `entries` keyed by lower-case hex serial; downloaded daily by `devices.android-status-refresh` |

### Uploading a file

Monitoring → Risk's *Upload a file* form takes the dataset, the format, the
realm (for an operator list), and optionally a version name, the SHA-256 of
the file as you downloaded it, and your acceptance of the provider's terms.
It needs Admin Write. The same upload for a script is
`POST /admin-api/risk/upload`, with the file as the body and the same fields
as query parameters:

```bash
curl -X POST "https://sts.example.com/admin-api/risk/upload?dataset=geo.city&format=dbip-city-csv&acceptTerms=true" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/gzip" \
  --data-binary @dbip-city-lite-2026-09.csv.gz
```

The body type can be `application/octet-stream`, `application/gzip` or
`application/zip`. Whichever you send, the service decides how to read the
file from its first bytes:

- **gzip** is expanded as it is read.
- **zip** must hold exactly one file. Folders, and the `__MACOSX` entries a
  Mac adds, are ignored. An archive with two files is refused, because the
  service would have to guess which one you meant.
- **Anything else** is read as plain text.

**The answer comes as soon as the file is stored.** The version then shows
as *loading* on the page (reload to follow it) and in `GET /admin-api/risk`,
and becomes *active*, or *refused* with the reason. A city file of a few
million rows takes minutes to load into the database. A refusal found before
the file is stored, such as terms nobody has accepted, is the answer itself.

The upload is written to `risk.uploadDirectory` while it is imported, and
deleted when the import ends. Report jobs are built in the same directory
([Reports](reporting.md#where-a-job-is-built)), so size it for both. Every stack this repository ships mounts a
volume there; on AWS it is an encrypted EBS volume per node, created and
deleted with the node's task ([A cluster in AWS](aws-cluster.md#where-a-risk-dataset-upload-goes)). Give it room for the largest file you will upload, as
compressed. Several limits apply:

| Setting | Default | What it refuses |
|---|---|---|
| `risk.uploadMaxBytes` | 2 GiB | A larger file. A declared length over it is refused before anything is read. |
| (free space) | | An upload the directory has no room for. Send a `Content-Length`: without one, the whole of `risk.uploadMaxBytes` must be free. |
| `risk.expandedMaxBytes` | 8 GiB | A compressed file that expands past it. |
| `risk.expansionMaxRatio` | 100 | A compressed file that expands more than this many times its size, past 16 MiB. Real datasets compress 5 to 20 times; a decompression bomb, a thousand. |
| `risk.maxSkippedLinesPercent` | 10 | A file in which more than this share of its non-comment lines are not rows of the chosen format. Nothing of it is kept. |
| (file name) | | On the console's form, a file whose extension does not fit the format chosen, after any `.gz` or `.zip` (`STS-RISK-0055`). The API's body has no name, so this is not asked of it. |
| `risk.uploadsInProgressPerPerson` | 2 | A third upload of the same administrator while two are still in progress — from the moment the file begins until its import ends — on every node together (`STS-RISK-0059`, HTTP 429). |
| `risk.uploadBytesInProgressPerPerson` | 4 GiB | An upload that would take that administrator's uploads in progress past this. Each counts its `Content-Length`, or `risk.uploadMaxBytes` without one. |
| `risk.uploadsInProgressPerRealm` | 4 | The same, for everybody uploading through the realm. |
| `risk.uploadBytesInProgressPerRealm` | 8 GiB | The same, in bytes. |

The two expansion limits apply to a `.gz` or `.zip` from the watched
directory and the loader too.

The whole upload has to arrive within five minutes, the service's request
timeout. On a slow link, use the loader or the watched directory for a very
large file.

If the service stops part-way through an import, the version is left
*loading*. The `risk.stalled-imports` job marks it *refused* once it has made
no progress for `risk.importStallMinutes` (15). The `risk.upload-cleanup` job,
which runs in every process, deletes a file left behind in the same way.

### Loading datasets on a new deployment

A new instance or cluster starts with no datasets at all. Scoring still runs,
but with no location, network, Tor or authenticator signals, and Monitoring →
Risk shows every dataset as missing. Nothing is loaded for you. Loading the
data is a step of the installation, like setting the database password.

**1. Decide which providers you will use, and accept their terms.** Read the
table in [Providers and their terms](#providers-and-their-terms) first. DB-IP
Lite is the recommended default for geolocation and ASN data. Accepting is
recorded under your name, so do it as the person responsible for the
deployment. Pass the provider names to the loader's `--accept-terms`, or
accept on Monitoring → Risk or with `POST /admin-api/risk/accept-terms`. The
provider names are `dbip-lite`, `ipinfo-lite`, `tor-project`, `firehol` and
`fido-mds3`. Your own allow and deny lists need no acceptance, and nor does
Google's Android attestation status list (`google-android-attestation`), a
public list published for every verifier to consult.

**2. Download the files.** DB-IP Lite's city and ASN data, the Tor exit list,
FireHOL's level 1 reputation list and the FIDO metadata are published at the
addresses in the manifest below. Keep each file as it downloads: there is no
need to unpack a `.gz`.

**3. Upload each file on Monitoring → Risk.** This is the easy way. For each
file, choose its dataset and format, tick the box accepting the provider's
terms if you have not accepted them yet, choose the file, and press *Upload
and import*. See [Uploading a file](#uploading-a-file) for what happens next.
To script the same thing, use `POST /admin-api/risk/upload`.

| File | Dataset | Format |
|---|---|---|
| `dbip-city-lite-YYYY-MM.csv.gz` | `geo.city` | `dbip-city-csv` |
| `dbip-asn-lite-YYYY-MM.csv.gz` | `asn` | `dbip-asn-csv` |
| `torbulkexitlist` | `iplist.tor-exit` | `ip-list` |
| `firehol_level1.netset` | `iplist.reputation` | `ip-list` |
| the FIDO MDS3 BLOB | `fido.mds3` | `fido-mds3-jwt` |
| Google's Android attestation status list | `android.attestation-status` | `android-attestation-status-json` |

**Or run the install-time loader instead.** It downloads and imports every
file in one command, which suits an automated installation. It reads a
manifest like this one:

```json
{ "datasets": [
  { "dataset": "geo.city", "format": "dbip-city-csv",
    "url": "https://download.db-ip.com/free/dbip-city-lite-2026-09.csv.gz" },
  { "dataset": "asn", "format": "dbip-asn-csv",
    "url": "https://download.db-ip.com/free/dbip-asn-lite-2026-09.csv.gz" },
  { "dataset": "iplist.tor-exit", "format": "ip-list",
    "url": "https://check.torproject.org/torbulkexitlist" },
  { "dataset": "iplist.reputation", "format": "ip-list",
    "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset" },
  { "dataset": "fido.mds3", "format": "fido-mds3-jwt",
    "url": "https://mds3.fidoalliance.org/" }
] }
```

DB-IP publishes a new release each month, and the year and month are in the
file name. Use the current month's, from
[db-ip.com/db/lite.php](https://db-ip.com/db/lite.php). `geo.country` is only
needed if you load no city data. Add `"sha256"` to an entry to have the file
checked before it is imported.

Run the loader where it can reach the database. The loader is in the service
image, so run it in a container of that image:

```bash
docker cp datasets.json sts:/tmp/datasets.json
docker exec sts node risk/risk_install.js \
  --manifest /tmp/datasets.json \
  --accept-terms dbip-lite,tor-project,firehol,fido-mds3 \
  --operator "Jo Operator" --check-terms
```

The loader needs the machine it runs on to reach the providers over HTTPS.
The service itself dials none of them. On AWS, run the same command as a
one-off task of the service's task definition, which is on the database's
network.

The loader connects to the database exactly as the service does. It reads
the same settings: the connection string from `STS_DATABASE_URL` or
`persistence.databaseUrl`, and the password from
`persistence.databasePasswordProvider` (OpenBao, AWS Secrets Manager or
another secret store). It also verifies the database server's certificate
as the service does: when `persistence.databaseTlsRejectUnauthorized` is on
(the default), or when the connection string says `sslmode=verify-ca` or
`verify-full`, against `persistence.databaseTlsCaFile` when it is set. So in a
container of the service's image it needs nothing else: no password on the
command line and no `PGPASSWORD`. For a throwaway database with no secret store, a
password written into `STS_DATABASE_URL` still works. If the secret store is
configured but cannot be read, the loader stops with `STS-RISK-0040` and the
store's own reason, and imports nothing.

The loader prints one line per dataset, and exits non-zero if any failed.
Running it again is safe: a version already loaded is skipped.

**4. Keep the data fresh.** Loading once is not enough. A dataset past its age
limit counts for nothing (see
[Each version is checked before it becomes active](#each-version-is-checked-before-it-becomes-active)):

| Dataset | Stale after | How to keep it current |
|---|---|---|
| Tor exits, reputation list | `risk.ipListStaleAfterHours` (24 hours) | Upload them again, re-run the loader, or feed the watched directory, at least daily. |
| Geolocation and ASN | `risk.geoStaleAfterDays` (45 days) | Upload each monthly release. |
| FIDO metadata | its own `nextUpdate`, plus `risk.mdsStaleGraceDays` | Set `risk.mdsUrl` to `https://mds3.fidoalliance.org/`, and the `risk.mds-refresh` job downloads it daily. |

For the lists, the watched directory is usually easier than re-running the
loader. Set `risk.datasetsDirectory` to a directory the service can read, and
have a scheduled job of your own (cron, a sidecar, a pipeline) write each new
file there beside its manifest. In a cluster, make it a volume every node
mounts, because the import job runs on whichever node leads.

**5. Check the result.** Monitoring → Risk lists each dataset with its active
version and whether it is fresh, stale or empty. It also lists every version
recorded, with its row count, and gives the reason for any version that was
refused. To see what the datasets now say about an address, look it up on the
same page.

### The FIDO metadata

The FIDO Alliance's Metadata Service (MDS3) lists every certified
authenticator model. It also says when a model has been **revoked**, or its
keys can be extracted, or its user verification bypassed. A security key of
such a model proves possession of something anybody may hold, so a sign-in
with one carries the signal `authenticator-compromised` (×50) and is HIGH.
The `risk.rescore` job raises a live session resting on such a key when a new
BLOB reports it. RISC's `credential-compromise` then names a FIDO credential,
not a password.

Load it with the loader, adding `fido-mds3` to `--accept-terms`:

```json
{ "datasets": [ { "dataset": "fido.mds3", "format": "fido-mds3-jwt",
                  "url": "https://mds3.fidoalliance.org/" } ] }
```

Before anything is kept, each BLOB goes through the checks MDS3 section 3.1.8
names:

- **The signature and the chain.** The chain must end at the FIDO root,
  GlobalSign Root CA - R3, which is found in the Node.js root store; iya-sts
  ships no FIDO certificate. `risk.mdsTrustAnchors` pins a different root.
  FIDO signs the BLOB with an RSA-2048 key, so the signature and the signing certificate's
  key are held to the 2048-bit floor of RFC 7518 rather than `keys.peerRsaMinBits` (3072 in
  product mode) while `risk.mdsAcceptRsa2048` is on. It is on in development
  and off in product since 1.3.0. Off, product mode refuses FIDO's current BLOB.
- **Revocation.** Each certificate in the chain is checked against its CRL,
  under the same revocation policy as any other presented certificate.
  The CRL and OCSP addresses the chain's own certificates name (GlobalSign's
  `crl.globalsign.com` and `ocsp.globalsign.com` today) are reachable for
  this check without an entry in `security.outboundAllowedHosts`, so product
  mode loads FIDO's BLOB with no further settings.
- **A serial number greater than any BLOB already processed.** An older one
  is a rollback and is refused.

### When FIDO publishes a BLOB that does not verify

It has happened: a BLOB whose signature does not verify under its own
signing certificate. The download job refuses it (`STS-RISK-0022`) and keeps
the BLOB you already have. If you have none, or yours has gone stale, you can
load that BLOB anyway **by uploading it** on Monitoring → Risk with **FIDO
MDS3 only: load the BLOB even if its signature or signing chain does not
verify** ticked, or with `overrideSignature=true` on
`POST /admin-api/risk/upload`.

> **Warning.** An overridden BLOB is unauthenticated: nothing shows it came
> from FIDO, and its chain's revocation is not checked. A BLOB that marks an
> authenticator model compromised decides registrations and risk scores, so
> check where the file came from before you override. Load a BLOB that
> verifies as soon as FIDO publishes one.

What the override does and does not change:

- It lets through a chain that does not reach the root and a signature that
  does not verify. A file that is not a JWS with an `x5c` header, or whose
  payload is not a BLOB, is still refused.
- It also lets through a chain that verifies but whose revocation status
  cannot be established when `pki.revocationCheck` is `hard-fail` (product
  mode's default). A signing chain that is positively **revoked** is still
  refused (`STS-RISK-0023`), with or without the override.
- The serial-number check still applies, so an overridden BLOB cannot roll
  back to an older one, and the next BLOB FIDO publishes replaces it as usual.
- The version is recorded with verification `overridden`. The reason it did
  not verify and the administrator who overrode it are kept on the version
  and the audit row, and a warning is logged (`STS-RISK-0043`).
- It is refused for every dataset other than `fido.mds3`, and the
  `risk.mds-refresh` job never uses it.

As FIDO's terms require, **only the latest BLOB is kept**: when a new one
becomes active, the older one's rows are deleted at once. It stops answering
`risk.mdsStaleGraceDays` after the date the BLOB says the next one is due; run
the loader again before then, or set `risk.mdsUrl` and let the
`risk.mds-refresh` scheduler job download it daily (MDS3 section 3.2 — hourly
once the active BLOB is overdue), under the same acceptance and the same
checks. An authenticator the metadata does not list, including one that
attests nothing (the all-zero AAGUID), is simply unknown.

### Looking up an authenticator

To see what the loaded BLOB says about one authenticator model, open the
**Lookups** tab of Monitoring → Risk and use **Look up an authenticator**, or
call `GET /admin-api/risk?authenticator=<key>`. The key can be any of the
three the BLOB lists models under, and its kind is told by its shape:

| Key | Looks like |
|---|---|
| an AAGUID (FIDO2 / WebAuthn) | a UUID, with or without dashes, `{…}` or capitals |
| an AAID (FIDO UAF) | `XXXX#XXXX`, hex |
| an attestation certificate key identifier (FIDO U2F) | 40 hex digits |

For a listed model the answer gives its description, protocol family,
certification level, latest status and date, whether it is **compromised**
(any status report of REVOKED, USER_VERIFICATION_BYPASS or a KEY_COMPROMISE —
a passkey from it is refused at registration and HIGH at sign-in), every
status report, and the metadata statement as kept (without its icon). The
API answers it as `authenticatorLookup`: `keyKind`, `key`, `listed`,
`version`, `stale` and `model`.

When nothing is listed it says why, in `why`: `no-blob` (no BLOB is
loaded), `not-listed`, `all-zero` (the all-zero AAGUID, which an
authenticator that attests nothing sends), `not-a-key` (none of the three
shapes) or `unreadable` (the store could not answer; `detail` says what
happened).

A stale BLOB is still asked, and the answer says `stale`, so you can see
what it says while you wait for the next one. Attestation and risk scoring
still ignore a stale BLOB. The lookup only reads the metadata; nothing that
decides a registration or a score reads its answer.

**The same BLOB serves WebAuthn attestation (#105).** A security key's
registration is checked against it: the model's attestation root
certificates anchor its attestation chain, and a model a status report calls
REVOKED, USER_VERIFICATION_BYPASS or a KEY_COMPROMISE is refused outright
(`STS-AUTHN-0237`) rather than scored. See
[Authentication](authentication.md).

### Each version is checked before it becomes active

- **A SHA-256 you name must match the file.**
- **A version with far fewer rows than the active one is refused.** "Far
  fewer" is set by `risk.datasetShrinkLimitPercent` (50 by default); a
  truncated download looks exactly like a smaller dataset.
- **A file with no valid row is refused.**
- **A refused version is kept**, with its reason, and the active version
  stays active.
- **Loading the same version twice loads nothing.**

**Rollback** makes the previous version active again. A superseded version's
rows are deleted after `risk.supersededRetentionDays`; its record stays.

**Remove** is on every version whose rows are loaded, in the Datasets tab
(`POST /admin-api/risk/delete`). It deletes that version's rows, and the
version's record stays, marked `deleted`. It cannot be activated, and the
scheduled downloads, the dataset directory and the install-time loader treat
it as already recorded. **An administrator can upload or import the same
version again** (console upload or paste, `POST /admin-api/risk/import` or
`/upload`). Its record is reused and loaded like a new one.

A removed version's row has one of two controls:

- **Reload**, for a version this service downloaded itself, from the address
  it is configured with now: the Android attestation status list
  (`devices.androidStatusUrl`), and the FIDO MDS3 BLOB when `risk.mdsUrl` is
  set. It downloads the file again and loads it as that version
  (`POST /admin-api/risk/reload`). If the address now serves a different
  file, the reload is refused: that file is a newer version, and the
  scheduled download loads it.
- **Upload again**, for every other version: an upload form with the
  dataset, format, realm and version already set, so you only choose the
  file. A FIDO MDS3 BLOB that was uploaded, which is the usual way, is
  reloaded this way. Removing the **active** version unloads the dataset. It
then has no active version and risk scores stop reading it. Nothing else is
activated in its place, and **Roll back** is still offered when there is an
earlier version. A version that is still loading cannot be removed.

**A stale dataset counts for nothing.** Geolocation and ASN data older than
`risk.geoStaleAfterDays`, and Tor or reputation lists older than
`risk.ipListStaleAfterHours`, are left out of every lookup and marked stale
on the page. Stale or missing data never refuses anybody, and never stops the
service from starting.

### Providers and their terms

**No provider's data is imported until somebody has accepted that provider's
current terms.** The acceptance is recorded in the database
(`sts_risk_terms_acceptances`) and on the audit log, with:

- who accepted,
- through which door (the loader, the console or the API),
- from which deployment,
- when,
- the text of the terms they accepted.

The loader also appends each acceptance to its `--terms-log` file. You can
accept terms in three ways:

- with the loader's `--accept-terms`,
- on Monitoring → Risk, with the button beside each provider or the checkbox
  on the import form,
- with `POST /admin-api/risk/accept-terms`.

The dataset directory never accepts terms on anyone's behalf.

If a later iya-sts release restates a provider's terms, the earlier
acceptance no longer covers them, and imports from that provider stop until
somebody accepts again. With `--check-terms` the loader also fetches each
provider's own terms page, and warns when it has changed since the last
acceptance.

| Provider | Terms | What it means for you |
|---|---|---|
| **DB-IP Lite** | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | **The recommended default.** Attribution with a link back is required wherever its results are shown. The console credits it everywhere a result appears: the source linked, the licence named and linked, and a note that the data was reformatted here. |
| **IPinfo Lite** | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) | **IPinfo data must stay in your database and must not be bundled with a software distribution.** ShareAlike binds whoever distributes the data. DB-IP Lite covers the same country and ASN data without ShareAlike. |
| **Tor Project exit list** | as published by the Tor Project | Check the terms of the exact list you download. |
| **FireHOL lists** | each list's own terms | An aggregate: each list inside it (DShield, Feodo, Fullbogons, Spamhaus DROP and others) keeps its own terms. Use it internally and never redistribute it. |
| Your own lists | yours | Nothing to accept. |
| **MaxMind GeoLite2** | GeoLite EULA | **Not supported.** An import naming it is refused. |
| **FIDO MDS3** | FIDO Alliance metadata terms | Contractual metadata, not open data: use it for FIDO authentication, keep only the latest BLOB, and do not copy or redistribute it. |
| **Pwned Passwords** | the range API, which carries no licensing or attribution requirement | Asked by k-anonymity when a password is set; nothing is imported, so there is nothing to accept. |

## What is kept about the people who sign in

Risk scoring builds a profile of how each person signs in. That profile is
personal data:

| What | Table | Kept for |
|---|---|---|
| **Each assessment.** The address is sealed under the key-encryption key and also kept as its /24 (IPv4) or /48 (IPv6) network. It also holds the country, city and ASN; the browser family, OS and device type; a fingerprint of the User-Agent (never the header itself); the TLS client fingerprint; which kind of credential answered; the score, the level and the signals. | `sts_risk_assessments` | `risk.assessmentRetentionDays` (90 days) |
| **How often each person has used each network, address and device.** The address is kept only as a keyed digest. | `sts_risk_feature_counts` | `risk.historyRetentionDays` (180 days since last use) |
| **Each refused password.** It names the person, or holds a keyed digest of a name that matched nobody (never the name as typed), with the network and the error code. | `sts_risk_failures` | `risk.failureRetentionDays` (30 days) |

This data is written to the database **only where the key-encryption key can
seal it**, and product mode requires a key-encryption key. Without one it is
held in the service process and is gone at the next restart. The page says
which applies.

The `risk.retention` job deletes whatever is past its retention every hour.
`risk.assessSignIns` turns scoring off, and `risk.recordFailures` turns off
the failure history.

**The lawful basis for this processing, the notice you give the people who
sign in, and the retention your policy requires are yours to decide and
document.** The settings above are how you put those decisions into effect.

## Development and product mode

| | Development | Product |
|---|---|---|
| Scoring and recording | on | on |
| Where the history is kept | in the process, unless a key-encryption key exists | in the database (a key-encryption key is required) |
| The issuance policy decides on the risk | yes, and the decision is recorded | yes |
| A refusal or step-up on risk is enforced | no, unless `risk.enforceInDevelopment` is on | yes |

## Configuration

Every setting below can be changed while the service runs, on Monitoring →
Risk or with `POST /admin-api/config/set`. The live list, with current
values, is on that page and at `GET /admin-api/config`. This table is a copy,
kept in step with `common/config.js`.

| Setting | Environment variable | Default | What it does |
|---|---|---|---|
| `risk.assessSignIns` | `STS_RISK_ASSESS_SIGN_INS` | `true` | Score and record every sign-in, and give the issuance policy its risk. |
| `risk.enforceInDevelopment` | `STS_RISK_ENFORCE_IN_DEVELOPMENT` | `false` | Enforce the policy's risk decisions in development mode too. |
| `risk.refuseProtectedHighWithoutStepUp` | `STS_RISK_REFUSE_PROTECTED_HIGH_WITHOUT_STEP_UP` | `false` | Refuse, at HIGH, an administrator of a `neverLockOut` application who holds no second factor, instead of permitting with the alarm. |
| `risk.fingerprinting` | `STS_RISK_FINGERPRINTING` | `false` | Fingerprint the browser at the sign-in screen. Complete the privacy impact assessment first. |
| `risk.breachCheck` | `STS_RISK_BREACH_CHECK` | `on` | Refuse a password known from a data breach (product mode). |
| `risk.breachCheckFailClosed` | `STS_RISK_BREACH_CHECK_FAIL_CLOSED` | `false` | Refuse a password being set while the API does not answer, instead of setting it unchecked. |
| `risk.breachCheckAtSignIn` | `STS_RISK_BREACH_CHECK_AT_SIGN_IN` | `true` | Also ask for a breached password to be changed at sign-in. |
| `risk.breachApiUrl` | `STS_RISK_BREACH_API_URL` | `https://api.pwnedpasswords.com/range/` | Where the five-character prefix is sent. |
| `risk.breachCacheMinutes` | `STS_RISK_BREACH_CACHE_MINUTES` | `60` | How long one prefix's answer is reused. |
| `risk.breachCacheSize` | `STS_RISK_BREACH_CACHE_SIZE` | `5000` | How many answers each process keeps. |
| `risk.breachTimeoutMs` | `STS_RISK_BREACH_TIMEOUT_MS` | `3000` | How long a password being set waits for the API. |
| `risk.mdsTrustAnchors` | `STS_RISK_MDS_TRUST_ANCHORS` | *(empty)* | The certificates a FIDO MDS3 BLOB's chain must end at; empty uses GlobalSign Root CA - R3 from the Node.js root store. |
| `risk.mdsAcceptRsa2048` | `STS_RISK_MDS_ACCEPT_RSA2048` | `false` (`true` in development) | Holds the BLOB's signature and its signer's key to RFC 7518's 2048-bit RSA floor rather than `keys.peerRsaMinBits`, because FIDO signs it with RSA-2048. Off, the product default since 1.3.0, product mode refuses FIDO's current BLOB. Development stays on. |
| `risk.mdsStaleGraceDays` | `STS_RISK_MDS_STALE_GRACE_DAYS` | `7` | How long past its `nextUpdate` the active BLOB still answers. |
| `risk.mdsUrl` | `STS_RISK_MDS_URL` | *(empty)* | Where `risk.mds-refresh` downloads the BLOB from; empty dials nobody. |
| `risk.mdsRefreshS` | `STS_RISK_MDS_REFRESH_S` | `86400` | How often it does, hourly once the BLOB is overdue. |
| `risk.mdsMaxBytes` | `STS_RISK_MDS_MAX_BYTES` | `33554432` | The most it reads of a BLOB. |
| `risk.rescoreEveryS` | `STS_RISK_RESCORE_EVERY_S` | `300` | How often the `risk.rescore` job re-checks every live session. |
| `xacml.riskResponsePolicy` | `STS_XACML_RISK_RESPONSE_POLICY` | `risk-response` | The policy asked what happens when a person's risk changes. |
| `risk.standingValidMinutes` | `STS_RISK_STANDING_VALID_MINUTES` | `720` | How long a person's last assessed risk stands in for an issuance with no session. |
| `risk.standingCacheSize` | `STS_RISK_STANDING_CACHE_SIZE` | `20000` | How many people's standing each process holds. |
| `risk.mediumScorePercent` | `STS_RISK_MEDIUM_SCORE_PERCENT` | `300` | The score, in hundredths, from which a sign-in is MEDIUM. |
| `risk.highScorePercent` | `STS_RISK_HIGH_SCORE_PERCENT` | `1000` | The score, in hundredths, from which a sign-in is HIGH. |
| `risk.signalFactors` | `STS_RISK_SIGNAL_FACTORS` | *(empty)* | Factors over the built-in ones, as `signal=factor`, comma-separated. |
| `risk.listsMatchSpecialPurpose` | `STS_RISK_LISTS_MATCH_SPECIAL_PURPOSE` | `true` | Let the Tor and deny lists match loopback, private and reserved addresses. Turn off for a service on one machine, or behind a private bridge, NAT or proxy. The reputation list never matches them. |
| `risk.calibrationMediumPercent` | `STS_RISK_CALIBRATION_MEDIUM_PERCENT` | `5` | The share of sign-ins calibration aims to have at MEDIUM or worse. |
| `risk.calibrationHighPercent` | `STS_RISK_CALIBRATION_HIGH_PERCENT` | `1` | The share of sign-ins calibration aims to have at HIGH. |
| `risk.recordFailures` | `STS_RISK_RECORD_FAILURES` | `true` | Record every refused password. |
| `risk.failureRetentionDays` | `STS_RISK_FAILURE_RETENTION_DAYS` | `30` | How long a refused password is kept. |
| `risk.accountFailureThreshold` | `STS_RISK_ACCOUNT_FAILURE_THRESHOLD` | `5` | How many refused passwords for one person in the last hour put `account-failures` on their next sign-in. |
| `risk.networkFailureThreshold` | `STS_RISK_NETWORK_FAILURE_THRESHOLD` | `20` | How many refused passwords from one network in the last hour put `network-failures` on every sign-in from it. |
| `risk.assessmentRetentionDays` | `STS_RISK_ASSESSMENT_RETENTION_DAYS` | `90` | How long an assessment is kept. |
| `risk.historyRetentionDays` | `STS_RISK_HISTORY_RETENTION_DAYS` | `180` | How long a value nobody has signed in with since is remembered. |
| `risk.datasetsDirectory` | `STS_RISK_DATASETS_DIRECTORY` | *(empty)* | The directory the dataset job imports from; empty turns the job off. |
| `risk.datasetsDirectoryScanS` | `STS_RISK_DATASETS_DIRECTORY_SCAN_S` | `300` | How often that directory is read. |
| `risk.datasetShrinkLimitPercent` | `STS_RISK_DATASET_SHRINK_LIMIT_PERCENT` | `50` | How much smaller than the active version a new one may be before it is refused. |
| `risk.maxSkippedLinesPercent` | `STS_RISK_MAX_SKIPPED_LINES_PERCENT` | `10` | The largest share of a file's non-comment lines that may fail to parse; past it the file is refused. `100` accepts any file holding one row. |
| `risk.supersededRetentionDays` | `STS_RISK_SUPERSEDED_RETENTION_DAYS` | `30` | How long a superseded version's rows are kept for rollback. |
| `risk.maxVersionsKept` | `STS_RISK_MAX_VERSIONS_KEPT` | `8` | How many versions of one dataset are kept: the active one, superseded ones and ones ready to activate (2 to 100). The oldest superseded version is dropped first. |
| `risk.uploadSweepS` | `STS_RISK_UPLOAD_SWEEP_S` | `60` | How often the `risk.upload-cleanup` and `risk.stalled-imports` jobs run. Keep it well under `risk.importStallMinutes`. |
| `risk.geoStaleAfterDays` | `STS_RISK_GEO_STALE_AFTER_DAYS` | `45` | Age after which geolocation and ASN data counts for nothing. |
| `risk.ipListStaleAfterHours` | `STS_RISK_IP_LIST_STALE_AFTER_HOURS` | `24` | Age after which a Tor or reputation list counts for nothing. |
| `risk.geoMinimumCount` | `STS_RISK_GEO_MINIMUM_COUNT` | `3` | The fewest people a place is numbered with on Monitoring → Geolocation; fewer is shaded and not numbered, and such a city is not drawn. |

## Design decisions

- **Every score can be explained after the fact.** An assessment keeps every
  value that went into it, the dataset versions that answered, and the
  signals. It can be explained after the datasets have rotated.
- **Nothing is fetched while anybody signs in.** Datasets are imported ahead
  of time and read locally, so a provider outage delays a refresh and nothing
  else.
- **One published model, calibrated in the open.** The model is ported
  rather than invented, and it is held to the reference implementation's own
  scores on a synthetic history. The evaluator factors are visible on every
  assessment.
- **Addresses are never kept in the clear.** An address is kept sealed, as a
  network prefix, or as a keyed digest.
- **Authorization is policy.** What a score leads to is written in XACML, in
  the one policy every issuance passes through, so it can be changed without
  a release and read in one place.

## Receivers act on it

This service's own console, portal and reports application receive the CAEP
`risk-level-change` events it sends. At `HIGH`, each one revokes the tokens
its own client holds for that person (product mode), as the
`signal-response` policy permits. See
[Signals received](signals-received.md#what-the-three-applications-do-with-a-signal).

## In the running service

- **Monitoring → Risk** (`/admin/risk`) shows everything on this page: the
  assessments, people by current standing, a lookup of any address and of
  any authenticator in the FIDO metadata, every
  dataset and its versions, the providers, their terms and who accepted
  them, and the refused passwords. It also shows the data credits and these
  settings. `?subject=` narrows the assessments to one person. The
  assessments and the standings are paged, each on its own parameter
  (`assessmentsPage`, `subjectsPage`) with `per` shared, as every other
  console list is; `GET /admin-api/risk` takes the same parameters and
  answers `assessmentsPaging` and `subjectsPaging`. Every person is shown
  by username, linked to their Directory → Users page, with the
  `urn:uuid:` subject under it; the API's rows carry `username` too.
- **Both pages are per realm.** Each shows the realm it is opened in:
  `/admin/risk` is the default realm's, and another realm's risk is at
  `/realm/<id>/admin/risk` (`/realm/<id>/admin-api/risk` in the API).
  Nothing in the request names another realm.
- **A realm's own administrators** see both pages for their realm, at
  `/realm/<id>/admin/risk` and `/realm/<id>/admin/risk-scoring`. They see:
  - the realm's assessments;
  - its people's standings;
  - its refused passwords;
  - its operator allow and deny lists, which they can also manage.

  The following belong to the whole service, so they are left off the page
  for them and refused if they try:
  - the shared datasets;
  - the providers' terms and who accepted them;
  - the `risk.` settings;
  - the per-process counts.
- **Monitoring → Risk Scoring** (`/admin/risk-scoring`) measures the
  scoring itself over the last hour, day, week or 30 days:
  - assessments over time, stacked by level;
  - the counts by level, by score band, by decision, by door, by phase and
    by country;
  - how many people stand at each level now;
  - every signal beside its factor and how often it fired, which is where
    calibration starts;
  - what people said about their own sign-ins.

  The counts above come from the store. On postgres they cover every node.
  The page also shows figures for the process that drew it, since that
  process started:
  - assessments made and failed, and the time to assess (mean, p50, p95,
    p99 and max);
  - the reactions taken, observed only, or failed;
  - the `risk.rescore` runs;
  - the breached-password screening counts.

  `GET /admin-api/risk/metrics?window=24h` returns the same data as JSON.
- **Monitoring → Geolocation** (`/admin/geolocation`, #255) draws where
  the realm's people signed in from, as a map. It starts with the world,
  each country shaded by how many people it counts and each continent
  labelled with its total. Select a country to see its continent, and a
  country on a continent to see its cities, drawn as circles whose area is
  proportional to the people counted there. Every level is a link, and the
  map is drawn on the server with no script.
  - **Live sessions** is the default: the realm's live sessions, each
    counted where its latest assessment placed it. The other windows count
    everybody who signed in over the last 24 hours, 7 days or 30 days,
    wherever they were.
  - **People are counted at each level, not summed.** A person seen in two
    cities is one person in their country.
  - **Small counts are suppressed.** A place with fewer than
    `risk.geoMinimumCount` people (3) is shaded but carries no number, and
    such a city is neither drawn nor listed; it is counted in its country's
    "other cities" line.
  - It needs a geolocation dataset. Without one, every sign-in is counted
    under *Location unknown*.
  - The country outlines are Natural Earth's 1:50m countries, which are in
    the public domain and ship with the service. They are the one third-party
    dataset that does.

  `GET /admin-api/geolocation` returns the same counts, with the same
  suppression. It takes `window` (`live`, `24h`, `7d` or `30d`),
  `continent` and `country`.
- **Each person's page under Directory → Users** opens with their current
  risk, drawn large in the level's colour: LOW green, MEDIUM amber, HIGH
  red, grey for someone never assessed. It shows the score, the level it
  came from, when it changed, the signals that moved it, and a link to that
  person's assessments. `GET /admin-api/users?user=` carries the same
  standing as `risk` (`null` when never assessed).
- **`GET /admin-api/risk`** returns the same view as JSON. Its actions are
  `POST /admin-api/risk/import`, `activate`, `rollback`, `delete` and
  `accept-terms`, described in the
  [OpenAPI document](management-api.md).
- **Error codes** `STS-RISK-0001` to `STS-RISK-0042` are listed on
  [Error codes](error-codes.md).

## Related

- [Risk scoring, in one video](risk-scoring-video.md): the datasets loaded, a realm configured, and one person's sign-ins scored LOW, MEDIUM and HIGH, on the console and the portal
- [XACML](xacml.md): the issuance policy, and the console where it is
  edited.
- [CAEP events](caep-events.md): `risk-level-change`, which risk scoring will
  send.
- [Sessions](sessions.md) and [Authentication](authentication.md): what is
  scored.
- [Persistence](persistence.md) and
  [Encryption at rest](encryption-at-rest.md): where the history is kept, and
  what seals it.
- [TLS and mutual TLS](tls.md): the connection a JA4 fingerprint is read from.
