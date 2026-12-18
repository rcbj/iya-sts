---
title: "Sensitive values are masked on the console and the portal"
kind: security
issue: 2321
pr: 2355
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
The admin console and the user portal now draw telephone numbers, a home
address, a date and place of birth, identity evidence, and any custom
attribute a realm marks **masked**, as dots with a **Show** button that
reveals that one value (ASVS 5.0.0 14.2.6). Masking keeps a value off the
screen until Show is pressed; it does not withhold the value from the
browser, which already holds it. On the console, pressing Show on a value of
somebody else's entry is recorded in the audit log as
`directory.value-revealed` (who, which entry and which attribute, never the
value). That row records a Show pressed in the console, not access to the
data: a missing row does not mean nobody saw the value. On the portal a
person sees their own values without a record. The
default list is in the directory model, a custom attribute takes a new
`masked` flag, and the new setting `security.maskSensitiveValues` (on) turns
masking off for a realm. The APIs and the exports still carry the whole
value. See
[Masked in the user interface](data-classification.md#masked-in-the-user-interface).
