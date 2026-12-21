---
title: "A patch release's notes appear on the website, and a stale release run cannot publish"
kind: changed
issue: 2908
pr: 2885
---
Preparing a patch of an older line, such as 1.1.2, now also opens a pull
request into `develop` that puts the release's notes on that line's release
notes page, the one the website shows, marked as not yet published. Once the
GitHub release is published, a scheduled workflow opens the pull request that
removes the mark. Until now the notes were copied there by hand.

A pull request into a maintenance branch writes its release note under
`## 1.1.x release note`, for the line rather than for one patch, and names the
`develop` pull request it ports on a line `ports: #N`. A security note on
`develop` counts as ported only when a merged pull request names that `develop`
pull request, and a note written for a patch that has already shipped stops the
next patch from being prepared instead of being left out. See [Branches and
releases](branching.md#security-fixes-and-older-releases).

A release run that waits for its approval while its branch moves on is refused
before it publishes anything when `VERSION` was changed again or a pull request
with a note for the release merged after it. Prepare the release again
instead. This covers runs started after the change.
