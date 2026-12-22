---
title: Support policy
nav_order: 3
---

# Support policy

This page says which iya-sts release lines receive fixes, what kind of
fixes, and until when. Plan your upgrades against the table below.

## Release lines

A **release line** is every release that shares a major and minor
version: `1.2.0`, `1.2.1`, `1.2.2`, … make up the **1.2.x** line. A line
receives patch releases only. A patch release never adds a feature and
never needs an upgrade script; anything that does goes into the next
minor release.

There are two kinds of line:

* A **long-term support (LTS) line**, designated once a year. It is
  supported for **two years** from its first release.
* A **standard line**, every other minor release. It is supported until
  the next minor release ships, and then for a further **three months**
  with security fixes only, so there is time to upgrade.

At most three lines receive fixes at once: the newest line, the line
before it during its three months, and the current LTS line.

## Phases

| Phase | What a line receives |
|---|---|
| **Active** | Security fixes, bug fixes and dependency updates, in patch releases |
| **Security only** | Fixes for security vulnerabilities and critical defects only |
| **End of life** | Nothing. Its images and documentation stay published, but it is not patched |

An LTS line is **Active for its first 12 months** and **Security only for
the next 12**. A standard line is **Active** until the next minor release
ships, then **Security only** for three months.

A fix is made on the newest line first and then ported, in its own pull
request, to every older line still in a phase that takes it. Each
release's notes say which lines a security fix was ported to.
[Branches and releases](branching.md) is how that is done.

## Which line is LTS

The LTS line is named when it is released, here and in its release notes,
and is labelled **LTS** in the documentation's version switcher and in the
list of [release notes](../release-notes/index.md). The first is
**1.2.x**, from its first release, 1.2.0; the next is designated about a
year after 1.2.0's release. No version-number rule marks a line as LTS:
look for the label.

## Lines and their dates

| Line | Kind | Released | Active until | Security only until | End of life |
|---|---|---|---|---|---|
| 1.3.x | Standard | 1.3.0's release (not yet released) | 1.4.0's release | 1.4.0 + 3 months | 1.4.0 + 3 months |
| **1.2.x** | **LTS** | 2026-12-21 | 2027-12-21 | 2028-12-21 | 2028-12-21 |
| 1.1.x | Standard | 2026-11-19 | 2026-12-21 | 2027-03-31 | 2027-03-31 |
| 1.0.x | Standard | 2026-11-10 | 2026-11-19 | — | **Ended** |

The 1.1.x line is supported to the end of March 2027, ten days more than
its three months.

A line's end of life is
announced in the release notes of the release that starts its last phase,
and on this page, at least three months ahead.

## Reporting a vulnerability

Report a suspected vulnerability privately, as
[`SECURITY.md`](https://github.com/rcbj/iya-sts/blob/main/SECURITY.md)
describes, whichever line you run. It is fixed on every line still in a
phase that takes security fixes.

## Related

* [Branches and releases](branching.md)
* [Release notes](../release-notes/index.md)
