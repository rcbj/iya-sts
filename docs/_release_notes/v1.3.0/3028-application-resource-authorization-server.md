---
title: "An application can name its Resource Authorization Server"
kind: added
issue: 3028
---

`oauthResourceAuthorizationServer` on an application stores the id of the
authorization server profile it is mapped to. Leave it empty and the
application is mapped to the realm's default authorization server, whose id
is `default`. On the console it is a dropdown on the OAuth 2.0 / OpenID
Connect tab, in the advanced view: each choice shows the profile's name and
the stored value is the id.
