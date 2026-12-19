---
title: "The embedded LDAP directory over LDAPS, in one video"
kind: added
issue: 2611
pr: 2612
---

A new page, [LDAP over LDAPS, in one video](ldap-video.md), drives the
embedded directory on port 636 with the protocol debugger's LDAP page in
product mode: an administrator binds with an LDAP app password, adds a person
and an application, reads and modifies each, and unbinds; an ordinary person
binds with an app password and then with SASL EXTERNAL and a TLS client
certificate; the audit log shows every bind, change and unbind.
