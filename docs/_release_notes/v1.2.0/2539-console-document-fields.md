---
title: "Console forms with a document field send it again"
kind: fixed
issue: 2539
pr: 2540
---

Since an earlier 1.2.0 development build, seven console forms were
sent without the text box named `document`, and each was refused. The
forms were the SPIFFE federated bundle, the policy import, two on PKI
trust, two on Applications and SAML metadata. The console's protection
against page markup that could shadow a browser built-in removed that
field's name. The name of a form field cannot shadow one, so it is kept.
An `id`, and a form named `document`, are still removed.
