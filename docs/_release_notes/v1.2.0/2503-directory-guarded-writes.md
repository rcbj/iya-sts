---
title: "A directory write that depends on what it read is decided by the store"
kind: fixed
issue: 2503
pr: 2505
---

Some directory writes are only correct while the entry is unchanged since it
was read. The password-hash upgrade at sign-in is one: it must happen only
while the verified hash is still stored. The Kerberos key writes are another:
they must happen only while their password is still stored. A change to an
attribute on the portal's Overview is a third: it must happen only while the
attribute still holds what the page showed. Each request
worker and each node checked this against its own copy of the directory. So
two of them could both pass the check, and the later write overwrote the
earlier one. Such a write now names the attributes it compared. The store
decides it against the stored entry, under the row lock it already takes to
merge the write. Of several workers or nodes making the change, exactly one
holds. The others take the stored values and do not report success; on
Overview, the person is told the value changed (`409`), as when the change
was made in the same worker. A guard
that did not hold is logged at info as `STS-STORE-0189`.

**Upgrading.** Nothing to run: there is no schema change. A directory write
that names nothing to compare is merged as in 1.1, and the later value wins.
A single process (memory or ldif persistence) behaves as before. See
[How the cluster works](cluster-concepts.md#10-two-nodes-writing-at-once).
