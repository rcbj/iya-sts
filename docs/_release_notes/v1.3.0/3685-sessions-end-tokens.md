---
title: "Ending every session ends the tokens issued on them"
kind: security
issue: 3685
backport: "1.2.x, 1.1.x"
---
"End every session" in the console, and `POST /admin-api/sessions/end-all`, now end the
tokens those sessions were issued, by the rule one sign-out has: refresh tokens, and access
tokens too in product mode. A refresh token with `offline_access` stays, as it does after a
sign-out, and so does a token a program obtained for itself. This service refuses those
tokens from the moment of the act. It then puts them on the realm's status list; if that
part fails, the act still succeeds and `STS-ADMIN-1163` is logged. A token ended this way
cannot be restored (`STS-ADMIN-1162`). An authorization code, a device code, a CIBA
request or a credential offer made on one of those sessions is refused at the token endpoint
(`STS-OAUTH-1135`), and a GNAP grant approved on one is refused with its tokens
(`STS-GNAP-0915`), as it is when that one session is revoked.

Used in the default realm, whose administrators administer the whole service, the act ends
the sessions, tokens and grants of every realm, and the button says so. That holds also for
a realm that had ended its own sessions earlier. Used in any other realm, it ends that
realm's alone.
