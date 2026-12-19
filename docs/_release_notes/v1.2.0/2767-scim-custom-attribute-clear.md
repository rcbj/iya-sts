---
title: "SCIM clears a custom attribute the provider defines again"
kind: fixed
issue: 2767
pr: 2770
---
A custom attribute a person lost while the service provider did not define it is
now cleared there once the provider defines it again. The outbound SCIM client
forgot that it had sent it, so the old value stayed.
