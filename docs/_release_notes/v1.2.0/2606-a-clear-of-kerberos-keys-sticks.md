---
title: "Clearing a person's Kerberos keys now sticks"
kind: fixed
issue: 2606
pr: 2609
---
* **A clear of a person's Kerberos keys is no longer undone by a key
  derivation already running.** Setting or verifying a password derives the
  person's keys in the background, and a derivation that started before an
  administrator cleared the keys could write new keys after the clear. Now a
  clear cancels every derivation that started before it, on every node and
  request worker. The next password set or verified sign-in derives keys as
  before.
* A clear now leaves a small record with no keys in `stsKrb5KeyInfo`: a
  generation number and the time of the clear. Pages and the API still show
  the person as holding no keys, and a second clear still answers
  `cleared: false`.
