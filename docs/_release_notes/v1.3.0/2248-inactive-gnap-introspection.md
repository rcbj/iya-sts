---
title: "An inactive GNAP token introspection records an operator code"
kind: behaviour-change
issue: 2248
---
`POST /gnap/introspect` answers `{active: false}` and no other fields when a
GNAP access token is not live, as RFC 9767 section 3.3 requires. The audit row
for that answer now carries an operator code: the code already named when the
token's owner, client, or agent delegation ended it, and `STS-GNAP-0547`
otherwise. The HTTP answer does not include the code.
