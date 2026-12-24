---
title: "Opaque access tokens can be chosen for one application"
kind: added
issue: 3236
pr: 3246
backport: "1.2.x"
---

`oauthAccessTokenFormat` on an application (`jwt` or `opaque`) overrides the
realm's `oauth2.accessTokenFormat`. The resource server a token is for decides
first, then the client, then the realm. Use it to give opaque tokens to the one
service whose proxy cannot carry a post-quantum token, while the rest of the
realm keeps its JWTs. Nothing changes until you set it
([how the format is decided](oauth-oidc.md#opaque-access-tokens-for-one-application)).

Set it once every node runs this version: an older node ignores it and issues
in the realm's format. Clear it before you go back to an older version.
