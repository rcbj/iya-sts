---
title: "The KDC resolves enterprise names (UPNs) in the AS exchange and S4U2Self"
kind: fixed
issue: 2705
pr: 2955
---

The KDC read an NT-ENTERPRISE name (RFC 6806 section 5), such as the
`bob@EXAMPLE.COM` that MIT Kerberos's `kvno -U bob@EXAMPLE.COM` and
`kinit -E` send, as a username. In development mode it created an account
with that name, which no policy allowed to be impersonated, so the S4U2Proxy
after it was refused. In product mode the name was unknown. The KDC now
resolves an enterprise name in an AS-REQ, PA-FOR-USER and PA-S4U-X509-USER to
the person whose `userPrincipalName` it is, to the implicit UPN
`<username>@<realm>`, or to the person whose `mail` it is. A suffix routed by
a Kerberos trust is referred to that realm. The reply names the canonical
person. A name that two people hold is refused (`STS-KRB-0274`), and a name
that nobody holds is unknown (`STS-KRB-0273`) instead of being created.
