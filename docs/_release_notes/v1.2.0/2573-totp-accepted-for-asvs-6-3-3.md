---
title: "TOTP, recovery codes and emailed codes and links are accepted second factors"
kind: changed
issue: 2573
---
Running product mode with `authn.allowOptionalAttestedHardware` on, so that
the authentication policy accepts a password with a TOTP code from an
authenticator app, a recovery code, or an emailed sign-in link or code, is
an accepted configuration. It leaves the Level 3
hardware clause of ASVS 5.0.0 requirement 6.3.3 unmet. The setting is
still off by default, and nothing this service checks has changed. See
[Second factors without hardware](product-security.md#second-factors-without-hardware).
