---
title: "A grant too large for the token register is decided at its refresh, not revoked by every policy edit"
kind: fixed
issue: 2393
pr: 2394
---
A token whose RFC 9396 `authorization_details` are larger than the token
register keeps (2 KiB), at an application that enforces fine-grained
authorization, was revoked by every realm-wide policy change and every
change to that application's fine-grained policy, whatever changed, refresh
token included. Such a token is now left to its next refresh, which decides
the whole details against the current fine-grained policy and refuses the
refresh when the policy no longer permits them. The token endpoint now takes a
refresh token as long as introspection takes one: at 4096 characters a grant
carrying more than about 1.3 KiB of details could never be refreshed at all.
The register keeps a digest of the details. Two nodes folding realm-wide policy changes into one walk of
the token register can no longer overwrite each other's record of which
changes the walk covers. See [When a policy or an attribute narrows what is
granted](authorization.md#when-a-policy-or-an-attribute-narrows-what-is-granted).
