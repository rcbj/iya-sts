---
title: "A password policy's minimum length may not be below 8"
kind: behaviour-change
issue: 2403
pr: 2409
---
A password policy saved with a minimum length below 8 characters is refused
(`STS-AUTHN-0641`, ASVS 5.0.0 6.2.1). A policy already stored below 8 is read
at the floor of 8, and Directory → Policies shows the problem
until the policy is saved again. Passwords already set are not affected. See
[Authentication](authentication.md).
