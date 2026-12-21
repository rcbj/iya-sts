---
title: An active person no longer reads as dormant after a lock is filed at another node
kind: security
issue: 1590
pr: 2901
backport: "none — the dormant-account review is new in 1.2.0"
---

The dormant-account review (ASVS 5.0.0 14.2.7) keeps one row per person,
and every act that filed it wrote the row whole. On several nodes, a lock or
rename filed at one node from a copy older than a sign-in at another wrote
the older last activity back. The person then read as dormant early, and
with `account.deleteDormantAfterDays` set, an active person with no live
session or token could be deleted. In the other order, the lock was lost and
the account was missing from the disabled list.

Two nodes' copies of a row are now merged. The later activity, the earlier
start of tracking, and each lock, rename or service-account mark counted
more often all stand, whatever order the copies arrive in. A lift of a lock
is kept even at a node that had not heard of the lock. The deletion of a
disabled account now also checks that the account's entry is still locked.
During a rolling upgrade, a node on an older build writes the row whole, so
this holds once every node runs this build.
