---
title: "A command-line tool migrates a Keycloak realm"
kind: added
issue: 2945
---

`utilities/keycloak_migrate.js` reads a Keycloak realm export and creates
the applications, roles, people and groups in an iya-sts realm. It is a
command-line tool. The admin console is unchanged.

OpenID Connect and OAuth clients, SAML 2.0 service providers, UMA resource
servers and Keycloak authorization services are copied. Authorization
services become permissions and roles. People and groups are written over
SCIM. Passwords, one-time passwords, sessions and federated identities are
left behind.

[Keycloak migration](../v1.3.x/keycloak-migration.md) says what is copied
and how to run it.
