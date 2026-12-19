---
title: "A deleted device or SPIFFE entry leaves its groups"
kind: fixed
issue: 2767
pr: 2770
backport: "1.1.x"
---
Deleting a registered device, a SPIFFE registration entry or an attested SPIFFE
agent now takes it out of every group that listed it, as deleting a person, a
group or an application does. A registration entry made again under the same id
is in none of them.
