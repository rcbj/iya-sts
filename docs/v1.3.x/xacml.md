---
title: XACML
---

# XACML 3.0 and ALFA

iya-sts contains a **XACML 3.0 Policy Decision Point**
([OASIS XACML 3.0 core](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html)).
It accepts requests in the
[JSON Profile 1.1](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/xacml-json-http-v1.1.html),
and it reads and writes policies as XACML XML and as
[ALFA](https://docs.oasis-open.org/xacml/alfa-for-xacml/v1.0/alfa-for-xacml-v1.0.html).
Around the PDP it has a policy repository (the PAP), a Policy Information
Point backed by the embedded directory, a guided policy editor, and
**embedded** enforcement points that decide this service's own token
issuance, its own access control and its reactions to risk and signals. It
also supplies policy to **remote** PEPs that run in other processes; the
[remote PEP](remote-pep.md) container is the one to point a client at to
watch a decision enforced. Every trust realm has
its own repository, its own register of remote PEPs and its own counters.

Every other protocol family here authenticates or provisions someone. This one
is given a subject that was authenticated elsewhere and asked whether that
subject may do something.

## Features

### The engine, held to the OASIS conformance suite

The engine evaluates the XACML 3.0 core, apart from XPath (see *Not
implemented*):

* the seventeen datatypes and the standard function library, including the
  higher-order functions;
* targets, rules, conditions and variable definitions;
* all twelve combining algorithms;
* obligations and advice;
* policy and policy-set references;
* all seven decisions, including `Indeterminate{P}`, `{D}` and `{DP}`.

A policy that does not typecheck is **refused when it is loaded**, not
evaluated to Indeterminate on every request.

The engine passes **454 of the 455 mandatory cases** of the vendored OASIS
conformance suite. The one exception is `IIE003`, a policy-reference case,
which the suite's manifest records and explains. The suite is Apache-2.0
licensed, unlike this repository.

### Asking for a decision

| Path | What it does |
|---|---|
| `GET /xacml` | describes the surface, including which role each endpoint requires. `?format=json` returns the same as data |
| `POST /xacml/pdp` | a decision: a JSON Profile request in, a JSON Profile response out |
| `GET /xacml/policies` | the repository as the PDP sees it, with the policy documents |

A demonstration resource that a PEP guards — 200 or 403 for the `?subject=`
you name — is the [remote PEP](remote-pep.md)'s `GET /protected` (it was
`GET /xacml/protected` on this service until #596).

In a trust realm every path is under `/realm/{id}`. A malformed request gets a
400, never an Indeterminate. `xacml.returnPolicyIdList` returns the list of
policies that applied, even when the request did not ask for it.

**A PDP is not an authorization boundary.** The subject the decision is about
is in the request. The identity on the connection only decides who may *ask*,
and it never reaches the decision.

### The policy repository (`ou=policies`)

The repository **is** `ou=policies` in the embedded directory. There is no
separate copy. That means policies persist in every persistence mode, each
trust realm has its own repository, and `ldapsearch` or
`/admin/ldap/policies` can inspect them. Each entry holds the document exactly
as it was written, and every write is statically validated first.

**A regular expression is bounded** (1.2.0, #2220). The six
`*-regexp-match` functions run on JavaScript's backtracking engine, so a
save refuses a policy whose literal pattern is longer than 1024 characters,
uses a backreference, or applies a quantifier to a group that is itself
quantified or an alternation, such as `(a+)+` or `(a|aa)*`
(`STS-XACML-0338`); write the repetition once, as `a+`. A policy stored
before 1.2.0 still loads, and the Policies page lists such a pattern among
its problems. The page also says when the realm's `signal-response` policy has
no rule for an event about an AI agent, as one saved before 1.3.0 has none
([What a partner reports](agents.md#what-a-partner-reports)). At evaluation the
same shapes, and a value longer than 4096
characters, make the match **Indeterminate** (`STS-XACML-0339`), whether the
pattern was written in the policy or taken from an attribute. A match that takes
longer than a quarter of a second, or that comes after a second of slow matching
in the same decision, is stopped, and is Indeterminate as well. So is one after
five seconds of timed matching in all. Under
`permit-unless-deny` a Deny rule that is Indeterminate does not deny, so do not
rest such a policy on a slow pattern. A remote PEP decides the same way, except
that its matching takes linear time and is never stopped.

A policy can be enabled, disabled without being deleted, deleted, or made the
**root**, which is the policy the PDP starts from. The default realm is seeded
with one role-based policy, `seeded-rbac`. It grants on the `employeeType`
attribute that the seeded people carry: alice and bob are staff, and carol is
an admin. **A new realm's repository starts empty**, and a PDP with an empty
repository answers NotApplicable to everything.

New policies come from eight templates: **RBAC**, **ABAC**, this service's own
four (`role-issuance`, `access-control`, `risk-response` and
`signal-response`), **blank**, an empty `Policy` or `PolicySet`, and
`fga-default`, the policy every application is created with (see
[fine-grained authorization](fga.md)). A blank `deny-unless-permit` policy **denies everything**, and
the console says so wherever you meet one. You can also import a policy
written in ALFA.

### ALFA

ALFA is a third rendering of the same model. Forty lines of XML become about
eight lines of ALFA:

```
policy staffAccess {
    apply denyUnlessPermit
    rule allowStaff {
        permit
        target clause employeeType == "staff" and actionId == "GET"
    }
}
```

ALFA is an OASIS Committee Specification Draft, not a ratified standard, so
this service makes one promise about it: **anything the emitter writes, the
parser reads back, and the policy decides the same way either way**. ALFA is a
**view**. An imported policy is stored as XACML XML, and the editor renders
the ALFA from that. Where ALFA is vague, this dialect is strict:

* literals of the thirteen datatypes that have no native ALFA syntax are
  typed, for example `date("2026-01-01")`;
* the three target levels map onto `clause`, `or` and `and`;
* **an attribute has to be declared before it is used**. Without this rule, a
  typo in an attribute name gives a policy that silently matches nothing.

A round trip through ALFA changes one thing: a legacy 1.0 or 1.1 combining
algorithm comes back as its 3.0 equivalent.

### The Policy Information Point

The PIP resolves attributes in the access-subject category from **the
subject's own entry in the embedded directory**. A policy can ask about any
attribute the entry holds, such as a title, a department or a group, and
nothing has to be configured first. An attribute that is missing gives an
**empty bag**, never an error and never an invented value. `employeeType` is
answered under its bare name and under `urn:sts:xacml:attribute:employeeType`.
A credential attribute, such as `userPassword` or `stsTotpCredential`, gives an
empty bag whoever asks, a remote PEP included.

**It also answers the subject's roles** (#303). A designator for
`urn:sts:xacml:role` returns the configured roles the subject holds in the
realm: roles held directly, through a group, or as an application, plus
`ADMIN_READ`, `ADMIN_WRITE` and `SECURITY_ADMIN` for a person on the console
roster. A role that belongs to one application is answered by its full name,
`<role>@<application>` (#310). This is the same answer the service uses when it
issues tokens. That lets a policy decide
on roles for a subject that came with no scopes: a person named in a SAML
assertion, a Kerberos principal, or a client ID. Built-in roles such as
`ALL_AUTHENTICATED_USERS` are not returned, because they describe the request
rather than the subject; the PEP asserts those itself. If the subject is an
application, send `urn:sts:xacml:subject-kind` with the value `application`
in the access-subject category, because the same name could be a person. The
remote PEP sends it when `/protected` is called with `subjectKind=application`.

**`POST /xacml/pip`** makes the same PIP available over HTTP, so that a remote
PEP decides with the same attributes the embedded PDP would use. The request
and the response are both **XACML's own XML**, inside a two-element envelope:

```
REQUEST   <PIPRequest xmlns="urn:sts:xacml:pip:1.0">
            <Request …/>                  the request being decided; it names the subject
            <AttributeDesignator …/>      one per attribute wanted
          </PIPRequest>

RESPONSE  <PIPResponse xmlns="urn:sts:xacml:pip:1.0">
            <Attributes Category="…">     XACML core namespace, ready to splice into a request
            <Unresolved>…</Unresolved>    this service's namespace: why a bag came back empty
```

The `<Attributes>` in the response are a request fragment. A PEP can splice
them into its own request, and they are written `IncludeInResult="false"`. An
empty bag is an **absent** `<Attribute>`. `MustBePresent` is read but not
applied here, because the caller's engine is the one that decides what an
empty bag means. `<Unresolved>` gives the reason for each empty bag in this
service's own namespace, where a PEP reading only XACML never sees it. A query
names at most `xacml.pipMaxDesignators` designators, is rate-limited by
`xacml.pipMaxPerWindow`, and is audited as `xacml.pip.query`. Nothing is
cached, so each decision makes a fresh query.

### The embedded PEPs: this service's own issuance and access

Four PEPs are built into the process:

| PEP | Decides | Policy |
|---|---|---|
| **issuance** | every one of the nine kinds of issuance: session, access token, ID token, refresh token, authorization code, SAML assertion, WS-Federation token, WS-Trust token and Kerberos ticket | `xacml.issuancePolicy` (`role-issuance`) |
| **access** | who may reach the admin console, the management API, the User Portal, SCIM, the SPIRE Server API, the embedded debugger, the `/xacml` surface, and — one definition or job at a time — the report API | `xacml.accessPolicy` (`access-control`) |
| **risk response** | what happens when a person's risk level changes: a CAEP announcement, ending everything they hold, a RISC credential-compromise, disabling the account — one question per reaction, a Permit meaning do it ([Risk scoring](risk-scoring.md#when-a-persons-risk-changes)) | `xacml.riskResponsePolicy` (`risk-response`) |
| **signal response** | what this service's own console, portal and reports application do with a verified CAEP or RISC event they receive: whether each revokes the tokens it holds for the person it names ([Signals received](signals-received.md#what-the-three-applications-do-with-a-signal)) | `xacml.signalResponsePolicy` (`signal-response`) |

**The issuance policy also decides which OAuth scopes are issued** (#304,
#305). For each requested scope, the issuance PEP asks one more question: the
action is `issue-scope` and the resource is the scope. The request carries the
facts: whether the client declares the scope, whether it is one of this
service's protected scopes, whether a delegated permission was granted, which
roles authorize it, and whether the person consented. It also carries the
realm's mode, the relevant settings, and the stage (`request`, `mint` or
`consent`). The answer's obligation `urn:sts:xacml:obligation:scope` says
`keep`, `drop`, `refuse` or `consent`, with an error code. The built-in
`role-issuance` policy holds the rules; before this change they were code. To
change what is issued, edit the policy: for example, add a rule that refuses a
scope, or remove the consent rule. If a policy gives no verdict on a scope (for
example an older override without these rules, or `xacml.enabled` off), the
built-in policy decides. RFC 9396 authorization details are asked about in the
same way (action `issue-authorization-detail`) for the client's registered
types and the types the server publishes.

**The issuance policy also decides each GNAP access right** (#432). For every
right a GNAP grant asks for, the grant engine asks one question: the action is
`issue-gnap-right` and the resource is the right's type (or its reference
string). The facts are under `urn:sts:xacml:gnap:` — the right's `kind`, its
`right-action`, `right-location`, `right-datatype`, `right-identifier` and
`right-privilege`; whether the access-type catalogue declares its type
(`catalogued`) and what it declares (`type-owner`, `type-bearer`,
`type-max-lifetime`, `type-acr`, `type-interaction`, `type-consent-action`,
`type-derivable-from`, `type-introspection-claim`); the token (`token-label`,
`token-bearer`, `token-format`, `token-target`); the client
(`client-class`, `client-has-allowed-access`, `client-bearer-refused`,
`right-listed`, `reference-registered`, `protected`, `protected-declared`);
and who approved it and how (`approver`, `approval`), the session
(`session-acr`, `session-amr`), its risk (`risk-level`, `risk-signal`) and
registered device (`device-*`). The stage is `request` or `issue`. The
answer's obligation `urn:sts:xacml:obligation:gnap-right` carries
`urn:sts:xacml:gnap-right-verdict` (`keep`, `narrow` or `refuse`),
`urn:sts:xacml:gnap-right-code`, any number of
`urn:sts:xacml:gnap-right-drop-action`, `-drop-location`, `-drop-datatype`
and `-drop-privilege` values, and `urn:sts:xacml:gnap-right-max-lifetime`.
Several obligations in one answer are merged: refuse over narrow over keep,
the drops together, the shortest lifetime. The built-in `role-issuance`
policy holds the rules (`decideGnapRights`); a document without them leaves
the question to the built-in policy, and a verdict this service does not
know refuses the right. [GNAP](gnap.md#each-right-is-a-question-to-the-issuance-policy)
describes what each rule does.

**Where the service is deployed as cells, the issuance policy also decides
where a person's data may go** (#98). A cell asks three questions: may a
visitor's session be held here (`hold-session`), may a request about them be
served here at all, even by relaying it to their home cell
(`serve-request`), and may another cell's residents be released to a reader
here (`release-attributes`). The request carries the person's home
jurisdiction, the cell's jurisdiction, the client's country when it is known,
whether the realm lists the transfer in `cells.permittedTransfers`, and
`cells.hardGeofence`. The answer's obligation
`urn:sts:xacml:obligation:transfer` says `hold` or `relay`, `serve` or
`refuse`, `release` or `withhold`. The built-in rule is strict: a session is
held, and residents released, only within one jurisdiction or where the realm
lists the transfer; anything else is relayed to the home cell, and refused
only under a hard geofence. A realm can loosen this in its own issuance
policy, for example with a rule that lets `us` subjects hold sessions in
`eu`. **Each loosening is a decision that personal data may be processed in
another jurisdiction; make it only where the law of both allows it.** A
document without the transfer rules leaves them to the built-in policy.

The issuance PEP builds a request in which the subject is the party being
authenticated (in a `client_credentials` grant, that is the client). The
request carries the roles the subject holds and any roles found in a token it
presented (the claim named by `roles.claimName`). The resource is the
application, with the roles it requires, and the action is the kind of
issuance. **Nothing else in the service tests roles.** The reason someone was
refused is always a document that you can read, edit, try out and find in the
audit log.

**A role can belong to one application** (#310). Create it on `/admin/roles`
(or `POST /admin-api/roles/create-role`) with `application` set to the
application's identifier. It is registered as `<role>@<application>`, so two
applications can each have a `reader`. When the service issues something for
that application, the role counts under its short name (`reader`): the
application's `appRequiredRole` can name it, and tokens and assertions for that
application carry it in the roles claim. Tokens for any other application never
carry it. Realm-wide roles work as before and appear everywhere.

**The roles an application requires are set on its own page** (#458): the
*Roles* tab of `/admin/applications?application=<id>`, in the section *Roles a
person must hold to use it*. Each required role is listed with what it
resolves to — a built-in role, a realm-wide role, one of the application's own
roles, or nothing (a requirement nobody can meet, so everybody is refused) —
with a **Remove** button, and a **Require** control adds one from the roles
that could meet it. Empty means everybody. The user portal's *Applications*
page lists the application only to people who hold one of the roles. Through
the management API the same list is `POST /admin-api/applications/add` and
`remove` with `attribute: appRequiredRole`, and `GET
/admin-api/applications?application=<id>` returns it, resolved, as
`applicationRoles.required`.

**An application can hold a role as itself** (#93): add it as a member, on
`/admin/roles` or in the *Application permissions* section of its own page on
`/admin/applications` (`POST /admin-api/roles/add-member` with
`kind: application`). Its `client_credentials` access tokens then carry the
role in the roles claim: a realm-wide role in every token, another
application's role only in a token for that application, under its short
name. Such a token has no `username`; its `sub` names the application. A role
can be limited to people or to applications (`memberTypes`), and it can have a
display name. Its stable id is the entry's `entryUUID`.

**The request also carries the RISK of the authentication** the issuance
rests on, as four environment attributes (`urn:sts:xacml:risk-level`,
`-score`, `-signal` and `-satisfied`), and the built-in `role-issuance`
policy decides on it in the same evaluation: HIGH is refused, and MEDIUM is
refused until the authentication carries a second factor or, for a signal
about the device, a security key. A risk rule's Deny carries the obligation
`urn:sts:xacml:obligation:risk`, which says whether to refuse or step up and
with what; the doors that can ask a person for that factor do. Product mode
enforces a risk Deny, and development mode records it and lets the issuance
through. [Risk scoring](risk-scoring.md#how-a-score-decides) has the rules and
how to change them.

The four service policies are **built in and called directly, not seeded**. The
same built-in document applies in every realm. A realm that wants something
different writes a repository entry with the name in the setting, and that
override applies only to its own realm. Delete the entry and the built-in
document is used again. **The issuance and access policies are never sent to
a remote PEP.**

A fifth policy, `agent-authorization`, decides what an AI agent may do with a
delegation. It is in the repository, not built in: a realm with no such
policy refuses every agent. It is never sent to a remote PEP either.
[Agents](agents.md#what-an-agent-may-do) has its attributes and an example.

A sixth, `transaction-token-issuance`, decides which client may be issued a
[Transaction Token](agent-tokens.md#transaction-tokens), and how often one may
be replaced. A realm with no policy of that name uses the built-in one, which
permits a client bound to an agent host. A disabled policy refuses everybody.
For work that began at another issuer it is given that issuer, as
`urn:sts:xacml:transaction-token:origin-issuer`, and `outsideIssuers` limits
which are permitted.
It is never sent to a remote PEP.

Its rules also hold a client to what the subject token gives: the token was
issued to that client or addressed to it, no scope is wider than its own, and
the person's sign-on session is live. A policy of your own that permits
everything takes these away for ordinary clients. Start from the template, and
change what differs.

When there is no issuance policy to decide with, the answer depends on the
application:

* An application that requires only `EVERYBODY`, which is the default for
  every application, is **allowed**. Refusing would lock everyone out,
  including the administrator who needs to restore the policy.
* An application that requires any other role is **refused**. Someone asked
  for that restriction, and silently allowing it would be the worst failure
  this feature could have.

A Deny, NotApplicable or Indeterminate always refuses an issuance: the
issuance PEP is deny-biased, and nothing makes it otherwise.

### The gated surfaces: two roles, two groups

Every `/xacml` endpoint requires a client certificate on the main port,
except that a remote PEP at the second row's endpoints below presents a
DPoP-bound access token instead, by default since 1.1.0
(`xacml.pepAuthentication`; see
[Remote PEP](remote-pep.md#instead-of-a-certificate-a-dpop-bound-access-token)).
A caller is admitted through a chain of four checks:

1. the certificate is **verified** against this service's truststore;
2. it resolves to a **directory entry**: one this service issued names its
   person; one from your own CA is the entry that stores it, byte for byte, in
   `userCertificate`, and nobody when no entry or several do
   (`STS-XACML-0177` to `0180`) — its common name and subject are never read
   ([TLS](tls.md#a-certificate-from-an-outside-certificate-authority));
   A certificate issued here is its holder's under their present name. The
   certificate of an account that is disabled, or that a registration status
   keeps from signing in, is nobody's (`STS-XACML-0359`);
3. that entry holds the **role** the endpoint requires;
4. the **access policy** permits it.

| Endpoints | Role | Group |
|---|---|---|
| `GET /xacml`, `POST /xacml/pdp`, `GET /xacml/policies` | `XACML_USER` | `roles.xacmlUserGroup` (`xacml-users`) |
| `POST /xacml/pep/register`, `GET /xacml/pep/policies`, `POST /xacml/pep/heartbeat`, `POST /xacml/pip` | `REMOTE_PEPS` | `roles.remotePepGroup` (`remote-peps`) |

**The certificate says who the caller is, and the group says whether they get
in.** A valid certificate for an entry outside the group is refused, and the
refusal says the certificate itself was fine. There are **two** groups because
the second set of endpoints hands out the documents this service enforces its
own access with, and a named person's directory attributes. Admitting a caller
to the XACML endpoints proper must not admit it to those. `POST /xacml/pip`
is outside `/xacml/pep/`, but it takes the narrower role because what it
returns is personal data. A person is given a role by being added to the
group, and that takes effect on their next request.

### The report API's rows

`/report-api` asks the access policy on the resource `report-api`: once per
call, for the API (a report role, `REPORT_USE` or `REPORT_ADMIN`, held
now by the token's subject and carried by the token), and once for every
definition or job the call reaches, with the row's owner as the question's
owner and the row's shared groups beside it. The built-in `access-control`
document then decides with its first rule — the owner, the same comparison
that reaches a person their own portal account — and a third rule,
`report-administrators-and-shares`: a person holding `REPORT_ADMIN`
reaches any row, and a person holding a report role reaches a row shared
with a group they are in (the PIP answers their groups) for the actions
the parameter `reportSharedActions` lists, `read` and `run` by default.
An application holding a report role is a subject of kind `application`,
which the rule excludes, so it reaches only what it defined.
`permitReportSharing: no` builds the document without the rule. A realm
writes its own reading into an override ([Reports](reporting.md#who-can-open-it)).

Before a report is defined, run or downloaded, the question also carries the
source it reads, as `urn:sts:xacml:report-source`, and — for `auditEvents`,
`authActivity` and `credentialHolders`, which the report catalog marks for
administrators — as `urn:sts:xacml:report-admin-source` too. Both the first
and the third rule permit a question carrying an administrators' source only
to a subject holding `REPORT_ADMIN`, and the parameter `reportAdminSources`
(empty by default) names further sources the policy treats the same way.
The report API also checks the catalog's mark itself, so an override written
before 1.2.0 does not open them.

### The remote PEPs' PDP side

A remote PEP holds its own copy of the engine and decides in its own process.
[Remote PEP](remote-pep.md) documents the container. On this side:

* **The PEP pulls; this service does not push.** `GET /xacml/pep/policies`
  returns the enabled policies and which one is the root, along with a **sync
  token**. The token is a digest of exactly what would be sent. Editing a
  policy and then editing it back changes nothing. Disabling a policy moves
  the token. So does a change made through any route, including
  `ldapmodify`.
* **Registration** (`POST /xacml/pep/register`) gives the PEP a row in
  `ou=peps`, named by its entry's username (the subject of its access token,
  or the common name of its client certificate). A PEP that registers again
  keeps its counters and its disabled flag. **Registering is not a
  permission**: an unregistered PEP can pull and enforce just as well. A
  registration made without a certificate, which `xacml.pepRequireCertificate`
  off allows, is marked unauthenticated.
* **Heartbeats** (`POST /xacml/pep/heartbeat`) report the PEP's own
  cumulative counts. They *set* the row's counters rather than add to them, so
  a PEP that restarts makes its row go down.
* **A heartbeat rewrites the `ou=peps` entry only when something durable
  changed** (#1882): the PEP's version, hostname, notify URL, bias, the
  policies it holds, the settings in force or a listener's state or
  certificate. Its last-seen time, its counters and its statistics are kept
  beside the entry instead, so an unchanged heartbeat adds no directory write
  and no audit `entry.update` row. Every console page and `/admin-api` answer
  shows the newest values. Another node of a cluster sees a PEP's last-seen
  time at most a fifth of `xacml.pepStaleAfterS` late (a minute at the
  default), so it calls a PEP stale exactly when the node that heard it
  does. `ldapsearch` shows the entry as of its last durable change.
* **The nudge.** When the repository changes, the service POSTs a small
  notice to every registered PEP that gave a notify URL: something changed,
  pull now. The notice carries no policy and no token, so losing one only
  costs a polling interval. It is limited in the same way as Shared Signals
  push: an on/off switch, a host allowlist, https only, and a timeout.
* **An HTTPS listener certificate.** A registered PEP can be issued a
  `serverAuth` key pair from its realm's `pep-tls` Issuing CA. The private key
  appears in one reply and is never stored.

### Authorizing a route

A remote PEP in front of an application as a reverse proxy
([Remote PEP](remote-pep.md#in-front-of-an-application-the-reverse-proxy-1760))
decides every request on every route in XACML, against **that route's own
policy**: never the realm's root, and a public route is decided too. Each
route makes exactly one choice, its `authorization`:

| `kind` | The route's policy |
|---|---|
| `policy` | **An existing policy** of the realm's repository, by name (`policy`). It must be enabled and one a remote PEP is sent: not one of this service's own policies (access, issuance, risk response, signal response), and not an application's fine-grained policy (`STS-XACML-0265`). `actionModel` is what the PEP sends as the action-id: `method` (the default, the HTTP method), `crud` or `read-write`. `resource` empty sends the request's normalised path, so a hand-written policy can decide by path. |
| `simple` | **A generated policy**: a `resource`, an `actionModel` (`crud` or `read-write`), and `roles`, for each action the route permits one to eight configured roles of the realm, any of which permits it (`STS-XACML-0266` for a role that is not configured: the built-in roles describe a request, not a person, and the PIP never answers them). |
| `public` | **A generated policy** permitting anyone, signed in or not, the route's methods on its `resource`. The route takes no credential, names no application and forwards no identity. |

```json
{ "id": "api", "path": "/pep-app/api", "match": "prefix",
  "methods": ["GET", "HEAD", "POST"],
  "mechanisms": ["session"], "application": "pep-app",
  "authorization": { "kind": "simple", "actionModel": "read-write",
                     "roles": { "read": ["pep-demo-users"],
                                "write": ["pep-demo-admins"] } } }
```

**The action.** Under `crud`, GET, HEAD and OPTIONS are `read`, POST is
`create`, PUT and PATCH are `update` and DELETE is `delete`; under
`read-write`, GET, HEAD and OPTIONS are `read` and the rest `write`.

**The resource.** A simple or public route's `resource` is the full URL the
PEP sends as the resource-id (typed anyURI) for every request on the route.
Left empty it is filled when the route is saved with the proxy's
`publicBaseUrl` and the route's path, or, with no `publicBaseUrl`, the PEP's
HTTPS proxy listener as `https://<the hostname it reports>:<the port it
reports for proxy-https, 9543 by default>`. The route's page shows the
application's home page (`appHomePageUrl`) beside it, offers it as the
resource, and flags a different origin.

**The generated policy** is named `pep-<pep>-<route>` and marked with
`xacmlPepRoute` = `<pep>/<route>`. It is written as ALFA and stored through
the same validating write the policy editor uses: a first-applicable policy
with one Permit rule per action (the resource, the action-id and the roles)
and a last rule that denies everything else, so a permit-biased PEP admits
nothing it does not name. It is never the root (`STS-XACML-0267` for
set-root). Saving the route's choice writes it again; it may be edited in the
policy editor, and choosing an existing policy keeps a hand-written one.
Renaming the route renames it; removing the route removes it, with
`removePolicy: true` to confirm (`STS-XACML-0268`); switching to an existing
policy leaves it in the repository, unreferenced, and the answer says so. A
name already held by a policy not generated for the route is never
overwritten (`STS-XACML-0267`). `generate-pep-route-policy` writes it again
from the route as saved.

**Methods.** A route with no method is deny-all: its generated policy is the
deny rule alone, and the PEP refuses every request on it after asking the
policy (`STS-XPEP-0116`, or `STS-XPEP-0086` where the policy denied). A route whose policy the PEP does not hold is
refused whatever its bias (`STS-XPEP-0117`).

| Operation | What it does |
|---|---|
| `GET /admin-api/xacml/policies?q=&per=&page=&routable=true` | The policy chooser's search: a page of the policies a route may choose |
| `GET /admin-api/roles?q=&per=&rolesPage=` | The role chooser's search: the realm's configured roles |
| `POST /admin-api/xacml/set-pep-route-authorization` | One route's choice, saved through the whole document's checks |
| `POST /admin-api/xacml/generate-pep-route-policy` | A simple or public route's policy written again |

### What is not built yet, and why

The record of each item below, with why it is missing and whether it is coming, is [What is not built yet](spec-compliance-roadmap.md#xacml).

* **`AttributeSelector` and the XPath functions are not evaluated.** A policy
  that uses one is **Indeterminate**, not silently empty. The editor can still
  build selectors and keeps their namespace bindings.
* **`<PolicyIssuer>`** (the administrative delegation profile) is not
  implemented. `MaxDelegationDepth` is kept on the policy, but nothing reads
  it.
* **The editor offers no way to add combiner parameters.** None of the twelve
  standard algorithms takes one. Parameters that arrive in a document are
  shown and can be removed.
* **Variable names may not contain a dot.** The editor uses dots to address
  elements.
* **The PIP does not cache.**

## Development and product mode

| | Development | Product |
|---|---|---|
| The two XACML role groups | seeded with demonstration members (`remote-pep-1` in `remote-peps`, `xacml-user-1` in `xacml-users`) | exist, but are **empty** |
| Demonstration people (alice, bob, carol) | seeded | not seeded |
| Revocation of a presented certificate (`pki.revocationCheck=auto`) | soft-fail | hard-fail |

The four-check chain, the policies and the embedded PEPs work the same in both
modes. See [What is not checked](what-is-not-checked.md).

## Configuration

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `xacml.enabled` | `STS_XACML_ENABLED` | `true` | yes | Whether the `/xacml` endpoints answer. When off they answer 501, and the repository is untouched. |
| `xacml.enforceAccess` | `STS_XACML_ENFORCE_ACCESS` | `true` | yes | Whether the gated surfaces ask the embedded PDP. The role checks underneath still apply. |
| `xacml.accessPolicy` | `STS_XACML_ACCESS_POLICY` | `access-control` | yes | The policy the access PEP evaluates. A repository entry with this name overrides the built-in one. |
| `xacml.issuancePolicy` | `STS_XACML_ISSUANCE_POLICY` | `role-issuance` | yes | The policy the issuance PEP evaluates. A repository entry with this name overrides the built-in one. |
| `xacml.riskResponsePolicy` | `STS_XACML_RISK_RESPONSE_POLICY` | `risk-response` | yes | The policy asked what happens when a person's risk level changes. A repository entry with this name overrides the built-in one. |
| `xacml.signalResponsePolicy` | `STS_XACML_SIGNAL_RESPONSE_POLICY` | `signal-response` | yes | The policy asked what this service's console, portal and reports application do with a verified CAEP or RISC event they receive. A repository entry with this name overrides the built-in one; a disabled one ends nothing. |
| `xacml.maxPolicies` | `STS_XACML_MAX_POLICIES` | `200` | yes | How many of the policies administrators write `ou=policies` may hold. A create past the limit is refused, and nothing is evicted. Applications' own [fine-grained authorization](fga.md) policies do not count. |
| `xacml.maxApplicationPolicies` | `STS_XACML_MAX_APPLICATION_POLICIES` | `500` | yes | How many applications' own [fine-grained authorization](fga.md) policies `ou=policies` may hold, orphaned ones included. The default is `applications.max`'s. A create past the limit is refused (`STS-FGA-0024`). |
| `xacml.returnPolicyIdList` | `STS_XACML_RETURN_POLICY_ID_LIST` | `false` | yes | Returns the list of policies that applied, even when the request did not ask for it. |
| `xacml.remotePeps` | `STS_XACML_REMOTE_PEPS` | `true` | yes | Whether `/xacml/pep/*` and `POST /xacml/pip` answer. When off they answer 501. |
| `xacml.pepAuthentication` | `STS_XACML_PEP_AUTHENTICATION` | `token` | yes | How a remote PEP authenticates at `/xacml/pep/*` and `POST /xacml/pip`: `token` (a DPoP-bound access token only), `either`, or `certificate`. See [Remote PEP](remote-pep.md#instead-of-a-certificate-a-dpop-bound-access-token). |
| `xacml.pepRequireCertificate` | `STS_XACML_PEP_REQUIRE_CERTIFICATE` | `true` | yes | Whether a PEP registration needs a client certificate. When off, a registration without one is marked unauthenticated. |
| `xacml.pepPlainHttpProxyListeners` | `STS_XACML_PEP_PLAIN_HTTP_PROXY_LISTENERS` | `false` | yes | In product mode, whether a listener defined on a remote PEP's page may serve its reverse proxy over plain HTTP. Turn it on only where something in front of the PEP terminates TLS. Development allows it regardless. |
| `xacml.pipMaxPerWindow` | `STS_XACML_PIP_MAX_PER_WINDOW` | `600` | yes | `POST /xacml/pip` queries allowed per PEP and per address in one `security.rateLimitWindowS` window. |
| `xacml.pipMaxDesignators` | `STS_XACML_PIP_MAX_DESIGNATORS` | `50` | yes | The most attribute designators one PIP query may name. |
| `xacml.maxPeps` | `STS_XACML_MAX_PEPS` | `50` | yes | How many entries `ou=peps` may hold. A registration past the limit is refused. |
| `xacml.pepStaleAfterS` | `STS_XACML_PEP_STALE_AFTER_S` | `300` | yes | How long after its last heartbeat the console calls a PEP stale. The service behaves no differently. |
| `xacml.pepNotify` | `STS_XACML_PEP_NOTIFY` | `true` | yes | Whether a repository change nudges registered PEPs. When off, changes take up to one poll interval longer to reach them. |
| `xacml.pepNotifyAllowedHosts` | `STS_XACML_PEP_NOTIFY_ALLOWED_HOSTS` | *(empty)* | yes | Hosts that may be nudged. Empty means any host. |
| `xacml.pepNotifyAllowHttp` | `STS_XACML_PEP_NOTIFY_ALLOW_HTTP` | `false` | yes | **Retired on 2026-11-14 and ignored**: a nudge is https only. Still accepted; on, it logs `STS-XACML-0258` once per process. |
| `xacml.pepNotifySkipTlsVerification` | `STS_XACML_PEP_NOTIFY_SKIP_TLS_VERIFICATION` | `false` | yes | **Retired on 2026-11-14 and ignored**: a nudge always verifies the PEP's certificate. Still accepted; on, it logs `STS-XACML-0258` once per process. |
| `xacml.pepNotifyCaFile` | `STS_XACML_PEP_NOTIFY_CA_FILE` | *(empty)* | yes | A PEM file of more CA certificates a PEP's notify listener may chain to, beside the realm's `pep-tls` Issuing CA (which verifies a PEP this realm certified with nothing set) and node's own store. |
| `xacml.pepNotifyTimeoutMs` | `STS_XACML_PEP_NOTIFY_TIMEOUT_MS` | `2000` | yes | How long to wait for a PEP to answer a nudge. |
| `roles.enforceIssuance` | `STS_ROLES_ENFORCE_ISSUANCE` | `true` | yes | Whether issuance asks the issuance PEP. When off, everything is issued. |
| `roles.remotePepGroup` | `STS_ROLES_REMOTE_PEP_GROUP` | `remote-peps` | yes | The group whose members hold `REMOTE_PEPS`. Empty closes those endpoints to everyone. |
| `roles.xacmlUserGroup` | `STS_ROLES_XACML_USER_GROUP` | `xacml-users` | yes | The group whose members hold `XACML_USER`. Empty closes those endpoints to everyone. |
| `roles.claim` | `STS_ROLES_CLAIM` | `true` | yes | Whether issued tokens and assertions name the configured roles their subject holds. |
| `roles.claimName` | `STS_ROLES_CLAIM_NAME` | `roles` | yes | The name of that claim, which is also what the issuance PEP reads from a presented token. |
| `roles.maxRoles` | `STS_ROLES_MAX` | `200` | yes | How many entries `ou=roles` may hold. |

For how a value is resolved and where it can be changed, see
[Configuration](configuration.md). The `xacml.*` settings are on
`/admin/xacml`, and every setting can also be changed with
`POST /admin-api/config/set`.

## Design decisions

* **One model, three renderings.** XML, JSON and ALFA are all read into one
  model, and the evaluator never asks which syntax a policy arrived in.
  Separate readings would be separate chances to disagree with the PDP at the
  other end.
* **The repository is the directory.** `ou=policies` gets persistence,
  per-realm isolation and inspection tools for free, and there is no second
  copy that could drift.
* **A policy that does not typecheck is refused when it is written.** This
  surfaces the error while someone is still looking at it, not as an
  Indeterminate on every request afterwards.
* **Unimplemented XPath is Indeterminate, not an empty bag.** An empty bag is
  an ordinary result that a policy may be written to expect, so returning one
  would make a missing feature look like a decision.
* **Remote PEPs pull.** A push would be an outbound request carrying policy.
  A PEP that pulls knows when it is out of date, and a pull works from behind
  NAT or in another cluster.
* **The nudge only ever speeds things up.** It carries nothing a PEP could
  not get otherwise, so it has no retries and nothing to redeliver, and it can
  be turned off without breaking anything.
* **The PIP protocol uses XACML's own XML.** An invented JSON envelope would
  force the remote PEP to translate, and every translation is a place where
  two engines can disagree about a datatype or an absent value.
* **The PIP rate limit runs before the access check,** so a caller that will
  be refused cannot make the service build certificate chains and evaluate
  policies without limit. It has its own ceiling, because the sign-in limit
  of five would silently shut off the endpoint's only caller.
* **The certificate says who; the group says whether.** Authentication and
  permission are kept separate, and there are two groups so that one surface
  can be granted without the other.
* **This service's own policies are built in, overridable per realm, and
  never pushed.** Seeding them would leave realms created later without them.
  Pushing them would break every remote PEP, because they depend on
  attributes only this process has, and a deny-biased PEP turns the resulting
  NotApplicable into a refusal.
* **A missing issuance policy allows an application with no restriction and
  refuses an application with one.** The first avoids locking everyone out,
  including the administrator. The second avoids silently skipping a
  restriction someone asked for.
* **The policy editor has no draft state.** Every menu is computed on the
  server by the same code that validates the result, and the console draws it
  from `GET /admin-api/xacml/editor`, so the editor cannot offer something
  that will then be refused. Every edit changes
  the stored, live policy.
* **A decision is not an enforcement.** The PEP's bias and any obligation it
  cannot discharge sit between the two, so the monitor counts both.

## In the running service

**Protocols → XACML** (`/admin/xacml`) is one page with eight tabs:
**Metadata**, **Global settings**, **Policies**, **Policy editor**, **Remote
PEPs**, **PEP clusters**, **Try a decision** and **AuthZEN**; the sections
below are named by the paths those tabs had as pages. PEP clusters are
described in [Remote PEP](remote-pep.md#remote-pep-clusters) and the AuthZEN
tab in [AuthZEN](authzen.md). The decision counts are under **Monitoring**.

### `/admin/xacml` — XACML settings

What the PDP is, whether it is on, and every `xacml.*` setting. None of them
is a PEP's bias: a deny-biased PEP refuses an Indeterminate that a
permit-biased PEP allows, and that is each remote PEP's own option
(`PEP_BIAS`, see [Remote PEP](remote-pep.md)), not the PDP's.

### `/admin/xacml/policies` — Policies

The repository, which **is** `ou=policies`. From here you can enable,
disable, delete and choose the root. **This is the only page that creates a
policy**, from a template (RBAC, ABAC, the service's own four, blank) or by
importing ALFA. Below the table there is a section on the two built-in
policies that decide this service's issuance and access. Each has a **Create
an override** button, prefilled with the name the setting uses.

### `/admin/xacml/editor` — Policy editor

The guided editor. At each point it offers exactly the elements XACML allows
there. It covers policies and policy sets, targets, matches, conditions,
variables, selectors, obligations, advice and their assignments. It renders
the policy as ALFA alongside. Editing is **live**, with no draft: an edit that
would leave the policy invalid is refused, the refusal names the type error,
and the stored document is left unchanged. Each element costs one round trip,
so the templates are the faster way to start.

### `/admin/xacml/peps` — Remote PEPs

The registered remote PEPs, and whether each is deciding with the **same**
policy this service holds (its sync token compared with the current one),
plus its reported counters, version and last contact. The controls are **stop
nudging** and **resume**, **forget**, and **issue certificate**. Nothing on
this page reaches into another process. A PEP you stop nudging keeps
enforcing, and each disabled row says so.

### `/admin/xacml/decide` — Try a decision

Ask the PDP about a subject. You see the decision, which policies applied,
what the PIP found on the subject's directory entry, and, separately, what a
deny-biased PEP would do with that decision (the API answer,
`GET /admin-api/xacml/decide`, carries the permit-biased outcome beside it).
When a policy seems not to work, it is nearly always because only one of those
two answers was being looked at. What a PEP *would* do here is not counted as
an enforcement.

### Elsewhere

* **Monitoring → XACML decisions** (`/admin/xacml/monitor`) shows decisions
  and enforcements per PEP: the issuance and access PEPs, every remote PEP, and
  `POST /xacml/pdp`. Totals are given for this service, for the remote PEPs
  and combined. The counters start with the process and have no reset. The
  lasting record of a refusal is the audit log (`/admin/audit`), under
  `xacml.access.refused` and `xacml.issuance.refused`.
* **Monitoring → Remote PEPs** (`/admin/xacml/pep/monitor`) shows what each
  remote PEP is serving: listener stats, its thread pool, requests per path
  and memory. The figures are the PEP's, cumulative since that process
  started. [Its page](remote-pep.md#what-a-remote-pep-is-serving) says how
  they are counted. The page reads `GET /admin-api/xacml/peps`.
* **`/admin/roles`**: who holds which role, which roles an application
  requires, and a preview of whether a person would be issued a token. The
  preview is a dry run and is not audited.
* **`/admin/ldap/policies`** and **`/admin/ldap/peps`** show the two
  directory containers.
* **The management API**: `GET /admin-api/xacml`, `/xacml/policies`,
  `/xacml/editor`, `/xacml/peps`, `/xacml/decide` and `/xacml/monitor`, and
  `POST /admin-api/xacml/{action}` for every policy, editor and PEP action
  (for example `create-from-template`, `set-root`, `import-alfa`,
  `issue-pep-certificate`). The request bodies are in
  `/admin-api/openapi.json`.
* Every endpoint is listed live on `/admin/sts-metadata`. Every failure is
  recorded under an `STS-XACML-NNNN` code; see [error codes](error-codes.md).


## Post-quantum support

**Through TLS.** The remote PEPs and PIPs authenticate with client
certificates over the service's TLS listener, whose key exchange is hybrid
ML-KEM by default ([TLS](tls.md#post-quantum-support)).

**Every algorithm, by name:** [TLS](supported-algorithms.md#tls), [X.509](supported-algorithms.md#x509-certificates) on [Supported algorithms](supported-algorithms.md). **What a running realm signs with and accepts:** `GET /crypto/metadata` (no sign-in), or **Cryptography → Algorithms, by surface** at `/admin/crypto-metadata`. **Every use case:** [Post-quantum cryptography support](post-quantum.md).

## Related

* [Authorization overview](authorization.md): every authorization decision
  this service makes, and where each is documented
* [Remote PEP](remote-pep.md): the `xacml-pep/` container, with a worked
  example
* [Envoy external authorization](external-authorization.md): a gateway asks
  these policies about each request it receives
* [TLS and mutual TLS](tls.md) and [PKI](pki.md): the client certificate and
  the truststore behind the gate
* [LDAP](ldap.md): the directory that is the repository and the PIP
* [SCIM](scim.md), [SPIFFE](spiffe.md): surfaces the access PEP decides
* [OAuth 2.0 & OpenID Connect](oauth-oidc.md), [SAML 2.0](saml2-sso.md),
  [Kerberos](kerberos.md): issuance the issuance PEP decides
* [Trust realms](trust-realms.md), [What is not checked](what-is-not-checked.md),
  [Configuration](configuration.md)
