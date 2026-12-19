---
title: "A trust realm may not be called device"
kind: fixed
issue: 2662
pr: 2665
---

EST reads `device` as a label (`/.well-known/est/device/...`, a
certificate for a device entry), but a trust realm could still be created
with that name, so the same segment named both. Creating a realm called
`device` is now refused with `STS-CORE-0107`, as for every other EST
label. A realm that already has the name keeps it and is reached through
its `/realm/device/` prefix. In the label position, `device` means the
EST label.
