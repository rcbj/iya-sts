---
title: "The SAML 1.1 description page's metadata button has its label again"
kind: fixed
issue: 2744
pr: 2746
---

The SAML 1.1 description page at `/saml11` drew its metadata link as an
empty button and left the button, the link and the row unclosed: the page's
script stopped building it at the button's opening tag. The button reads
*The metadata* again and the row closes. Nothing else on the page changed.
