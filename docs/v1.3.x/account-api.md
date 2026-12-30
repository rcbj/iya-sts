---
title: Account API
---

# Account API

`/account-api` is the API behind the [user portal](user-facing-pages.md#the-user-portal).
Since #568 the portal at `/portal` is a static application: the page you load
is a script that signs you in and then draws every page from an
`/account-api` answer. Every form on it is sent here too. Whatever a person
can see or change about their own account in the portal, they can do through
this API.

It works per [trust realm](trust-realms.md). In the realm `acme` it is
`/realm/acme/account-api`, and it answers only to tokens issued by that
realm's authorization server.

## The person is always the token's subject

No operation takes a username, an id or a DN that says whose account to act
on. The account is the one whose access token was presented, and nothing in
the request can change that. This is the portal's own rule (OWASP A01,
broken access control), now enforced at the API.

The exceptions are the operations behind links that a person is mailed: an
account activation, a password reset, an address verification, a sign-in-name
confirmation and the forgotten-password form. Nobody is signed in when those
are used, so they take no token. Their authority is the single-use secret in
the link they carry. In the OpenAPI document they are marked `x-access: link`
(or `public` for the forgotten-password form, which spends nothing).

A sign-in name is another name for the same person.
[People](people.md#sign-in-names) says what one is. The operations behind
`/portal/pseudonyms` take no username. Confirming an email name is
`/portal/verify-pseudonym`, a mailed link of its own, and a different page
from `/portal/verify-email`.

The signed-in person reads and writes their own claim languages at
`GET /account-api/localized-claims` and `POST /account-api/localized-claims`.
Neither operation takes a username: the person is the access token's
subject. The portal page is `/portal/claim-languages`. See
[Claims languages](oauth-oidc.md#claims-languages).

The realm's optional self-service operations are under
`/account-api/self-service`. `GET /account-api/self-service` says which
parts the realm's switches offer and what each draws; the portal page
`/portal/self-service` is drawn from it, and each of its forms posts to the
operation that mirrors it. `POST /account-api/self-service/export` answers
the same record as `GET /account-api/self-service/export` as a file.
`POST /account-api/self-service/marketing/accept` is the marketing opt-in,
beside the withdrawal. Their answers are in the person's language, like the
rest of this API's. See
[Self-registration](self-registration.md#the-hosted-self-service-page).

## Getting a token

The portal signs in as the seeded public client **`sts-user-portal`**, in
every realm, using:

- the authorization code flow with PKCE (`S256`);
- `scope=openid account:read owner:read` — read scopes only. The first
  change the portal sends is refused `insufficient_scope` naming
  `account:manage`, and the portal asks for it by a second authorization
  in a small window, silently (`prompt=none`) while the sign-on session
  lasts, then sends the change again with that token. That token is used
  for changes only, is never refreshed and is dropped after ten minutes;
- `resource` set to the realm's `/account-api` URL ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707));
- a **DPoP** proof ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) on
  the token request.

The client holds no secret. Every token issued to it is DPoP-bound, and the
token endpoint refuses that client a request without a proof. Send the token
as `Authorization: DPoP <token>`, with a `DPoP` header carrying `ath` on
every call.

A call is refused (`401`, or `403` where noted) when the token:

- was issued by another realm, or by another issuer or audience (`403`);
- has expired or been revoked;
- belongs to a disabled account;
- in product mode, names in `sub` a person who no longer exists
  (`invalid_token`);
- was issued on a sign-on session that has since ended (a sign-out, or the
  session running out);
- is presented without its proof, or as a Bearer token;
- does not carry `account:manage` (`403`, `WWW-Authenticate: DPoP
  error="insufficient_scope", scope="account:manage"`). A GET also
  accepts `account:read`, which changes nothing; `account:manage` still
  reaches every operation, so a token or client that asks for it works as
  before;
- was issued to a client that no longer declares that scope (`403`).

The person is found by the token's `sub`, which is never reassigned, and only
then by its `username` claim, which a rename or a reuse can move to somebody
else. In product mode a `sub` that names nobody is refused rather than matched
by username.

The access policy is then asked, as it was for the portal's pages:
resource `user-portal`, action `read` for a GET and `manage-own` for
anything else, with the owner being the subject.

`account:manage` and `account:read` are protected scopes. A client gets one
only if its application entry holds a delegated permission grant of it, and
only `sts-user-portal` holds them out of the box. To let a native application
manage a person's own account, declare the scope on that application. It
then signs the person in through an authorization-code flow or RFC 8628's
device authorization flow. A browserless CLI requests
`scope=openid account:manage` and the realm's `/account-api` as its `resource`;
the person sees both the scopes and resource before approving on the portal.
The CLI polls `/oauth2/token` with the device code and uses the resulting
access token at the API.

The API itself is represented in every realm by the application
**`sts-account-api`**, which holds the audience a token for it names. It is an
OAuth 2.0 resource and never a client: its client_id is refused at the
authorization and token endpoints (`STS-OAUTH-0985`). The seeded machine
client `sts-api-client` does not call this API, because every operation acts
on a signed-in person and a client-credentials token has none.

## The document

The OpenAPI 3.1 document is built from the same table that registers the
routes. Read it rather than any list here:

- `GET /account-api/openapi.json`. It is public: it describes the API and
  carries no secret.
- **Admin console → Account API** (`/admin/account-api`), which draws the
  same document by tag: each operation, the portal page or form it backs,
  who may call it, its parameters and its request body. The console page
  calls nothing, because every operation acts on the signed-in person's own
  account.
- `GET /admin-api/account-api` returns the same document to a management API
  token.

`GET /account-api` is the index: each operation's method and path, its access
(`person`, `link` or `public`), and `mirrors`, the portal page or form it is
the door of (`GET /portal/keys`, `POST /portal/keys`).

## What an answer looks like

A page's GET operation answers that page's view as JSON. A POST answers one
of the following:

| Answer | Meaning |
|---|---|
| `{ "ok": true, "message": "…" }` | Done. The message is in the person's language. |
| `{ "ok": true, "view": { … } }` | Done, and here is something to show once: a generated secret, recovery codes, a private key. It is shown on the page and never put in a URL. |
| `{ "ok": true, "go": "/portal/…" }` | Done; the portal moves to that page. |
| `{ "ok": false, "errors": ["…"] }` | Refused, with a 4xx status. A `view` may come with it. |
| `{ "ok": false, "errors": ["…"], "messages": [{ "key": "refusals.limits.tooManyActs", "params": { "seconds": … } }] }` | 429, with `Retry-After`: this person has made more changes to their account than `account.writesPerSubject` allows in `account.writeWindowS` (300 in ten minutes by default in product mode; off in development), or more than `account.burstWritesPerSubject` in `account.burstWindowS` (20 in ten seconds in product mode), in which case `Retry-After` is the seconds left of that short window. A refused write still counts against the ten-minute budget, so writes retried through a burst refusal spend it too. Every operation that takes a token and is not a `GET` counts, by the token's subject rather than the address, so nobody else is affected; reading the account goes on (`STS-ACCOUNT-0024`). `messages` names the sentence, which the portal draws in its own language. |
| `{ "ok": false, "stepUp": { "acrValues": "…" } }` | Sign in again, more strongly, then retry (CIBA and GNAP approvals). |
| `{ "ok": false, "stepUp": { "prompt": "login", "maxAge": … } }` | Sign in again, then retry. Changing how a person signs in needs a sign-in within `account.recentAuthMinutes` (15 by default in product mode, not asked in development): a second factor, recovery codes, a passkey, an app password, a certificate, a signing key, a self-issued ID or published DID, the email address, or a wallet credential offer. So does letting somebody else in or adding a name or a device: a sign-in name, a registered device, a share, or an approved access request, resuming an agent, accepting to answer for one, or changing who runs agents on a host. What only stops or removes something of these does not. |
| `{ "ok": true, "location": "https://…" }` | Continue at another site (linking a claim source). |

**An act answered `stepUp` was not done, and the portal says so.** The
portal's window goes to the sign-in and comes back to the same page. The page
then says that nothing was sent and names the button that was pressed, for
example: "You are signed in again, and nothing was sent. “Approve” still has
to be done: check the page, then press the button again to send it." It is
said once, to the same person on the same page, and the portal never sends
the act by itself. Where the person had ticked a box or chosen from a list,
the choice is put back only on the same request, and the page says so. The same is said when the session ended while an act was
sent. An application of your own that calls this API has to do the same:
after `stepUp`, the person has approved nothing yet.

Request bodies are JSON (`Content-Type: application/json`) and are checked
against the operation's schema before anything is done. Error text is in
English, as everywhere in this service (beside it, `messages` names a
catalog sentence where there is one), and every refusal is recorded under
an [error code](error-codes.md) (the `ACCOUNT` subsystem for the gate).

## In a cluster of cells

A request is answered at the person's home cell. It is relayed there when it
arrives elsewhere: the token's person for a signed-in call, or the person a
link names.

## Related

- [User-facing pages](user-facing-pages.md): the portal's pages.
- [Management API](management-api.md): the administrator's API, `/admin-api`.
- [Signing out](signing-out.md): the portal's Sign out ends the sign-on
  session, and with it every token issued on it.
- [Transaction replay protection](transactions.md): one-time identifiers
  for account operations that redeem one.

## What a request may name

Each operation takes the query parameters its entry in the OpenAPI document
lists, and the headers it declares (`DPoP`, and `X-Requested-With`, which an
Android WebView adds) or that a browser, proxy, CDN or tracing system adds. A
query parameter it does not list, a value that does not fit a listed type, and
any other custom header are each refused with a 400
(`STS-ACCOUNT-0020`, `0021`, `0022`), naming the parameter or header and never
its value. An empty value counts as absent. A protected operation also
declares `Iya-Transaction-ID`. Sending that header to an operation that does
not declare it is still this 400. [Transaction replay
protection](transactions.md) is how an identifier is created and redeemed.
