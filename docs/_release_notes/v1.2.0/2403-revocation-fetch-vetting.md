---
title: "Revocation addresses are vetted like every other outbound request"
kind: behaviour-change
issue: 2403
pr: 2409
---
In product mode the CRL distribution points, OCSP responders and LDAP
directories a presented certificate names are now resolved once, checked,
and dialled at the address that was checked, as every other outbound request
is. An address that is loopback, private, link-local or reserved is not
dialled (`STS-PKI-0326`); under hard-fail a certificate whose status then
cannot be established is refused, as for any address this service will not
read. `security.outboundAllowedHosts` now applies to `ldap:` and `ldaps:`
addresses as well as http(s), and the fetches share the outbound connection
caps. Development mode is unchanged.

**Upgrading.** A certificate authority that publishes its CRL or OCSP
responder on an internal host is no longer read in product mode until that
host is named in the new setting `pki.revocationInternalHosts` (an exact
name, or `.domain` for a whole domain). See [PKI](pki.md).
