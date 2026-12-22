---
title: "In product mode, mail is on when a transport is configured"
kind: behaviour-change
issue: 63
pr: 2363
---

In product mode, `mail.transport` `default` now sends through the transport
whose settings are configured: `smtp` by `mail.smtpHost` or a
`mail.smtpPreset`, `ses` by `mail.sesRegion` or `mail.sesConfigurationSet`,
`acs` by `mail.acsEndpoint` or `mail.acsConnectionStringProvider`, `gmail` by
`mail.gmailKeyProvider`. Until 1.2.0 `default` was off in product whatever was
configured, and a relay sent nothing until `mail.transport` named it as well.
With nothing configured `default` is still off. With more than one transport
configured it is off too, and `STS-MAIL-0248` names them: name the one to use.
Development is unchanged (`default` captures), an explicit `mail.transport`
keeps its meaning, and `capture` is still refused in product. Server
configuration → Mail, and `resolved` on `GET /admin-api/mail`, say which
transport is in force and why.

A transport `default` finds configured that cannot be built does not stop the
service, as a named one does (`STS-MAIL-0002`): it is logged at every start
(`STS-MAIL-0249`) and each message is a dead letter until it can be built.
While it cannot be built, nothing that mails is offered — forgot password,
address and sign-in-name verification, the emailed factor, post-login
reminders — and the offers come back once it builds.

**Upgrading.** Nothing to run. A product service with `mail.transport` at
`default` and one transport's settings configured starts sending mail through
it: password reset links, security notices and sign-in alerts. To keep mail
off, set `mail.transport` to `off`. A service whose half-configured transport
cannot be built starts as before, and its log says why mail is not sent. See
[Mail](mail.md#default-in-product-mode).
