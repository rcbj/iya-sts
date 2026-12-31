---
title: "A person is told when a provider withdraws their linked account"
kind: security
issue: 3685
backport: "1.2.x"
---
When a partner's own notification removes a person's federation link (the consent was
revoked, or the account there was deleted), the person is sent the message any other change
of a sign-in method sends, and it says the provider did it.
`mail.credentialChangeNotices` turns these messages off, as before.
