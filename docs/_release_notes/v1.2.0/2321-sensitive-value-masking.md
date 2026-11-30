---
title: "Sensitive values are masked on the console and the portal"
kind: security
issue: 2321
---
The admin console and the user portal now draw telephone numbers, a home
address, a date and place of birth, identity evidence, and any custom
attribute a realm marks **masked**, as dots with a **Show** button that
reveals that one value (ASVS 5.0.0 14.2.6). On the console, showing a value
of somebody else's entry is recorded in the audit log as
`directory.value-revealed` (who, which entry and which attribute, never the
value); on the portal a person sees their own values without a record. The
default list is in the directory model, a custom attribute takes a new
`masked` flag, and the new setting `security.maskSensitiveValues` (on) turns
masking off for a realm. The APIs and the exports still carry the whole
value. See
[Masked in the user interface](data-classification.md#masked-in-the-user-interface).
