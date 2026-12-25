---
title: "Nothing is stored under a data key that was not stored"
kind: fixed
issue: 3344
backport: "1.2.x, 1.1.x"
---
When the store refused the row of a new data encryption key and then took the
writes that followed, the values sealed under that key were stored without it.
The key was written by a later retry, so a restart in between left values that
could not be opened. Now what is sealed under a new key is written only once
the key is. Until then it is kept and tried again, and a request that waits
for the write is answered 503. The failure is logged as `STS-KEYS-0093` for
the key and `STS-KEYS-0301` for what waited.
