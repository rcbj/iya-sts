---
title: "The sign-in map on MariaDB answers only the world for an empty window"
kind: fixed
issue: 9999
---

On MariaDB 11.8.10, the sign-in map of a realm with no sign-ins in the chosen
window could list an unnamed continent beside the world, both with nobody in
them. It lists the world alone, as on PostgreSQL.
