---
title: "A token for an application is issued only by the authorization server it maps to"
kind: behaviour-change
issue: 3028
---

`oauthResourceAuthorizationServer` is read when an access token is issued,
when an identity assertion that names a resource is issued, and when an
identity assertion is redeemed. Empty and the id `default` are the realm's
default authorization server. A stored id that is not `default` is that
profile even when the profile is no longer stored. An audience or a resource
that names no registered application is not refused for this. The mapping is
not published in protected resource metadata.

**A token for an application mapped to the default authorization server,
including this service's own APIs, is refused at a named authorization
server after the upgrade.** Ask the authorization server the application
maps to. The refusal is `invalid_target`. A redemption that is refused for
this does not spend the assertion.
