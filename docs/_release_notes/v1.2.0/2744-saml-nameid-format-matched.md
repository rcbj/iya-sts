---
title: "SAML 2.0 Single Logout and the attribute query match the NameID's Format"
kind: behaviour-change
issue: 2744
pr: 2747
---

A LogoutRequest or an AttributeQuery from a service provider now has to name
the NameID a session gave it in both value and Format. SAML core section
2.2.2 identifies a NameID by both. Until now only the value was compared, so
the right value under a different Format (an `emailAddress` NameID asked
about as `persistent`) named the session. A request whose Format does not
match ends nothing and is answered `UnknownPrincipal` (`STS-SAML-0090` for a
back-channel logout, `STS-SAML-0094` for the attribute query). A request
with no Format, or `unspecified`, still matches on the value alone, as SAML
core section 8.3.1 leaves `unspecified` to the parties.

**Upgrading.** Nothing to run. A service provider that names a Format
names the one it was given, as SAML profiles require. One that sends
another Format is refused from this release on, and the log line names the
Format it sent.
