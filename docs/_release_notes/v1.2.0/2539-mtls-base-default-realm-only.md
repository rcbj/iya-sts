---
title: "Global.mtlsBaseUrl can no longer be changed from inside a trust realm"
kind: fixed
issue: 2539
pr: 2540
---

`global.mtlsBaseUrl` is the service's setting, never one realm's. A
service administrator working in a realm's console, or calling
`POST /realm/<id>/admin-api/config/set`, could still set or reset it, and
the change applied to every realm. Both are now refused with
`STS-TLS-0102`. Change it in the default realm. The realm's console shows it
read-only. See [A CDN in front of a cloud deployment](cdn.md).
