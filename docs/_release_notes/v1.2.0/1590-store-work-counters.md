---
title: "What a write costs the store, counted"
kind: added
issue: 1590
pr: 2629
---

`GET /admin-api/persistence` and `GET /admin/ldap/service` report a new
`flush` object. It counts the database work the answering process has done
since it started. The counts are grouped by kind of operation:

* `flush`: one write of the directory, realms, settings and minted rows.
* `mintedFlush`: one minted write.
* `keyRow`: one write of a signing-key row.
* `other`: all other database work.

Each kind reports its transactions, statements sent outside a transaction,
round trips, deadlock retries and connections used. It also reports how long
connections were held and waited for. `recent` gives the mean, median, 95th
percentile and maximum per operation, over the latest operations of that kind.

Nothing that is written changes. These numbers are the baseline for the
change that will make one request's writes a single transaction.
