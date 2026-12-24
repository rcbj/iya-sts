---
title: "A custom attribute cannot take the name of a token's own claim"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
A custom attribute named as a claim this service sets itself (`typ`, `cnf`,
`act`, `scope` and the others a typed claim is refused for) was released into
tokens when it was selected or requested. An ID Token could then be taken for
an AuthZEN binding token. Such an attribute is left out of JWT claim sets and
the UserInfo response now; SAML assertions carry it as before. The access
request endpoint also refuses a token that says anything of a sign-in.
