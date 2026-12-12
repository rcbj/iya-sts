---
title: Parent project migration
nav_order: 18
---

# What `../id-proto-debugger` needs when the `sts/` pin is bumped

This repository is a git submodule of the
[OAuth2/OIDC Debugger](https://idptools.com), where it is checked out as `sts/`.
That project reaches into this one **by path** in three places.

**THE MIGRATION IS DONE.** All three edits landed over there, the `sts/` gitlink is at
`d2345c3` rather than at the pre-reorganisation `cae2066`, and the four
in-process Kerberos jobs load their modules out of this repository's
subdirectories without complaint. If a document here still reads as though a
reorganisation is pending, that document is the one that is wrong.

**THE STANDING OBLIGATION ENDED WITH #1280 (2026-11-02).** This page used to
say that what remained was a standing obligation — *The COPY set was a closure*
below — to keep the parent's `tests/Dockerfile` able to load this repository's
Kerberos modules. Nothing in this repository is vendored to or from the parent
any more, so that is the parent's business now, and this page is history.

---

## What the three edits became

Worth recording rather than deleting, because one of them came out differently
from what this document prescribed, and somebody reading the old advice would
"fix" working code.

**1. `tests/Dockerfile` — done as described.** Every `COPY sts/…` line names a
folder now (`sts/kerberos/krb5_kdc.js`, `sts/common/helpers.js`,
`sts/common/crypto_impl/bbs2023.js`), and the file's own comment records why: the
subdirectories have to be preserved in the image, because `krb5_kdc.js` requires
`../common/helpers` and a flattened copy resolves that outside the submodule and
fails as a missing dependency rather than as a misplaced file. The two modules
that are still copied flat and renamed — `sts_bbs2023.js` among them — are
loaded on their own and have no relative requires to satisfy, which the
Dockerfile says at each one.

**2. `tests/module_paths.js` — done DIFFERENTLY, and this is the paragraph that
matters.** This document proposed that callers pass a path with its directory,
`mockStsModule("kerberos/krb5_kdc.js")`. That is *not* what was built. The
resolver SEARCHES instead: `mockStsSearchDirs()` walks this service's top-level
directories plus `common/crypto_impl/`, so `mockStsModule("krb5_kdc.js")` still
takes a **bare filename** and finds `kerberos/krb5_kdc.js` on its own.

The consequence is the useful half: **the four callers were never edited and
must not be.** `tests/krb5_as_exchange.js`, `tests/krb5_tgs_ap.js`,
`tests/krb5_spnego_http.js` and `tests/krb5_delegation_interop.js` still name
bare filenames, correctly, and a future move of a module between directories
here costs that project nothing at all. The table of "was / is now" renames this
document used to carry has been deleted rather than corrected, because every row
of it was an edit that would now break something that works.

`MOCK_STS_DIR` keeps working unchanged, and there is a third candidate below it:
a sibling `../../iya-sts` checkout, which resolves and then says loudly that the
run reflects an unpushed working copy rather than the commit the gitlink points
at.

**3. The two byte-compare tests — done.** `tests/krb5_codec_sync.js` discovers
the directory its eight vendored codec modules live in rather than joining bare
names to a fixed one, and `tests/bbs2023_cryptosuite.js` goes through
`mockStsModule()` instead of a hardcoded `ROOT/sts/bbs2023.js`. Both comment the
change at the line.

---

## The COPY set was a closure, and it moved on THIS repository's schedule

Until #1280 this was the part that did not expire, and it was why bumping the
pin was never purely a bump. Since #1280 it is the parent's business, and what
follows is the record.

The `sts/` lines in `tests/Dockerfile` were the **transitive closure** of what
`krb5_kdc.js`, `krb5_service.js` and `spnego.js` require — the modules the four
in-process Kerberos jobs load directly. That set was computed from this
repository's require graph, so **adding one `require()` to any module reachable
from those three obliged that project to add a `COPY` line**, in the commit that
bumped the pin across the change. A missed one made the job die at load with
`Cannot find module`, which named a file nobody edited and said nothing about a
missing COPY line.

The closure grew four times, and each was invisible until it wasn't:

* `common/config_file.js`, when `CONFIG_FILE` began resolving against the
  package root;
* `env/` **as a whole directory**, when `config.js` started requiring
  `env/defaults.js` by absolute path off that root whatever `CONFIG_FILE` says —
  narrowing it to the one file a job names puts every in-process job back to
  dying at load;
* `common/delegation.js`, when `krb5_kdc.js` began recording four of the eight
  delegation mechanisms there;
* `federation/federation.js`, which `admin_stats.js` requires for the
  per-partner release filter — a leaf, but a leaf on the far side of a `require`
  that `app.js` performs.

And two changes that added NOTHING, which is worth as much: `admin-ui/`'s two
diagram modules are required only by `admin.js`, which is not copied because no
in-process job loads a console page — so `@dagrejs/dagre` needs no line either.

**The walk was rerun after every bump**, until #1280: seeded with every
`sts/**/*.js` the Dockerfile copied, it followed each `require('./x')` and
`require('../y/x')`, and required the result to be a subset of what was
copied.

---

## The last walk: clean

The last walk before #1280 was clean. Seeded from the three entry points
against the pin the parent carried then — `c3b4294` on `feature/201` — the
closure was **thirty files and every one of them was COPYd**.

**`common/pq_jose.js` was the last outstanding one and it was paid**, which is
worth keeping here rather than deleting, because it is the example of everything
above and of the one rule that matters. `common/crypto.js` requires it for the
post-quantum and composite signatures, and `crypto.js` is deep in the closure,
so every in-process Kerberos job loads it. For a few days the parent's WORKING
TREE carried the line while its COMMITTED `tests/Dockerfile` did not and the
pinned commit had no such file — three facts consistent with each other and with
a green build, which is exactly why this is easy to get wrong. They stop being
consistent the moment one moves alone: bump the pin without the COPY line and
the Kerberos jobs die at load; commit the COPY line without the pin bump and the
image fails to build with `COPY … not found`. **They land together or not at
all** — and they did, in the parent's `ab6b9cc`:

```dockerfile
COPY sts/common/pq_jose.js ./sts/common/
```

**The obligation was the WALK, not any particular file**: it was rerun after
every bump, and after any commit here that added a require reachable from
`krb5_kdc.js`, `krb5_service.js` or `spnego.js`. Since #1280 a require added
here owes the parent nothing.

---

## What did NOT change

* **The container build.** The parent's compose files build `./sts` with this
  repository's own Dockerfile, which copies the whole context — so this service
  builds and runs there with no edit at all, whatever moves here. Only the
  *tests* image hand-picks files, and only because it has no `.dockerignore` of
  its own.
* **`CONFIG_FILE` and the `KRB5_*` environment variables.** The resolution order
  is the same and the environment still wins over the appconfig file.
* **Every vendored file, byte for byte.** Nothing in `common/crypto_impl/` or
  `kerberos/krb5_spnego.js` was edited for any of this — they were moved, and the
  two byte-compare tests passed against them where they then sat. (Since
  #1280 none of them is a copy, and those tests are the parent's own.)

---

## `sts_persistence_postgres.js` asserts a claim this tree reverses

**Resolved.** The job has since moved into this repository
(`tests/protocol/sts_persistence_postgres.js`) and asserts what the store
reports about coordination. What follows is the record of what had to change.

It started two instances of the service against one database and asserted `coordinates: false`,
demonstrating that neither sees the other's writes. `persistence_replication.js`
makes that false: every change is written to a monotonic log inside the
transaction that made it, and each process applies what the others committed.

**Two assertions in it need to change and one of them is mode-dependent:**

1. `coordinates: false` becomes the inversion — process A writes an entry and
   process B sees it within `persistence.pollInterval` without restarting, with
   `status.replication.appliedSeq` moving. `STS_PERSISTENCE_COORDINATE=false`
   restores the old behaviour exactly and is worth a section of its own, because
   that is what keeps the off-switch honest.
2. **"the `kid` differs after a restart, and a token minted before it is dead at
   introspection"** is still true in DEVELOPMENT mode and false in PRODUCT mode,
   where the signing keys persist. The claim has to become mode-aware rather
   than being deleted — it is the property that made the old rule about minted
   state correct, and asserting it in the mode where it still holds is what
   stops that rule quietly becoming untrue everywhere.

What has NOT changed and should stay asserted: a database that is not there
leaves this service running out of its seeded directory.
