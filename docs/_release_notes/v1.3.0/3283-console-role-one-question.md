---
title: "Whoever holds a console role is treated as an administrator, however they hold it"
kind: security
issue: 3283
backport: "1.2.x, 1.1.x"
---

Admin Read, Admin Write and Security Administrator can be held by a person or
a service account through the role's group, and by an application that is a
member of the role, as `sts-api-client` is. Every rule for administrators now
asks one question about all of them.

**What an administrator will notice after upgrading:**

* **A delegation that acts for a holder of a console role is refused**, for an
  application as for a person, in the OAuth token exchange, WS-Trust, GNAP and
  Kerberos. A holder may still act for others and exchange its own token. While
  the roles or the subject's entry cannot be read, such a delegation is refused
  too (`STS-XACML-0361` in the log).
* **Somebody who is only a Security Administrator falls under the rules for
  administrators**: the authentication policy's second factor for
  administrators, a remembered browser that does not stand in for it, and the
  registered device where one is required. Somebody who has no second factor
  yet is led to set one up at the next sign-in.
* **The credentials of an application that holds the Security Administrator's
  role are a Security Administrator's to change**: its secrets, keys,
  certificates, `client_id` and stored registration, and creating or deleting
  its entry. A script that rotates or reads the secret of `sts-api-client`
  needs a token with `admin:security`.
* **The stored registration no longer supplies credentials.** The client secret
  and the registration access token of a registered application are the ones its
  entry holds.
* **A client named on a console role confers nothing.** Look at the entries
  `ADMIN_READ`, `ADMIN_WRITE` and `SECURITY_ADMIN` under `ou=roles` in every
  realm: one that has a `roleConferredBy` value is named in the log with
  `STS-XACML-0362`, and the value should be taken off.
