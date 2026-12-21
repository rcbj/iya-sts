---
title: "The 1.1 upgrade script brings a store to schema version 34"
kind: fixed
issue: 2662
pr: 2665
---

`postgres/upgrade-1.1.0.sql` now rebuilds `sts_ldap_entries_asked_names`
with `stslocalizedclaims` among its names, and records schema version 34,
the version 1.2.0 runs at. Before, a store upgraded with the script stayed
at version 33 with the 1.1 index, so a search for the people who hold a
language document missed them until the owner ran `schema.sql`. The
rebuild runs only where the index lacks the name, so a second run builds
nothing. It reads the whole directory once and holds directory writes
until it finishes, so on a large store run the script at a quiet time.
`mariadb/upgrade-1.1.0.sql` records version 34 as well. MariaDB has no
such index and needs no rebuild.
