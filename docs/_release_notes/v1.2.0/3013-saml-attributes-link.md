---
title: "The claims pages' Custom SAML attributes links open the SAML page's Attributes tab"
kind: fixed
issue: 3013
pr: 3014
---

On the custom claims and UserInfo claims pages, the links to the custom SAML
attributes drew "Not a console page", because those attributes are a tab of
the SAML page since the SAML pages were combined. Every such link now opens
the Attributes tab of `/admin/saml2`, keeping a chosen user, and an old
`/admin/saml-attributes` address, with or without a realm prefix, opens that
tab too.
