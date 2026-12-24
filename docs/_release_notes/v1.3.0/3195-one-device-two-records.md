---
title: "Hardware devices that are recorded twice can be found and merged"
kind: changed
issue: 3195
pr: 3232
---

One hardware device could get two records, so reporting it lost blocked only
one of them.

- **A seed file that names no maker** is still imported, and the answer now
  warns and lists its tokens. Name the maker on the token, or with the import
  (`manufacturer`). Until then such a token is not given to anybody while its
  serial number is on a device that was reported lost, or, in product mode, that
  somebody else holds.
- **Serial numbers are compared without upper and lower case**, so `AB12` and
  `ab12` are one device. Leading zeros still count.
- **Devices that may be recorded twice are listed** in **Directory → Hardware
  tokens** under **May be recorded twice**, where an administrator can merge
  two records. Nothing is merged automatically.

The admin API has two new operations, `mergeHardwareTokens` and
`nameOathTokenMaker`.
