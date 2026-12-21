---
title: "Issuing a TLS client or signing certificate no longer fails on a database store"
kind: fixed
issue: 2537
pr: 2538
---

On postgres and MariaDB, the first TLS client or message-signing
certificate issued in a realm could be answered 500, "The change could not
be stored". The index that counts what each holder holds marked its first
fill with a key that began with a NUL character, which no text column can
hold. That affected the console, `/admin-api` and the portal's signing key.
The marker is now an ordinary key. A store that never held the old marker
fills the index once more, which changes no count.
