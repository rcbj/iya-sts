---
title: "Images carry a tag for each release line, and older lines are released from their own branch"
kind: added
issue: 2806
---
Each release line now has its own image tag, `M.N`
(`ghcr.io/rcbj/iya-sts:1.2`, `docker.io/iyasec/iya-sts:1.2`, and the same for
`iya-sts-xacml-pep`). It names the newest published release of that line, so
pulling `:1.1` gets the fixes for 1.1 without moving to 1.2.

`latest` names the newest published release. Both tags move when a release
is published, never when an image is only built, and neither ever moves to
an older version than the one it names. A patch of an older line, published
after a newer line, moves only its own line's tag.

A patch of an older line, such as 1.1.1, is published from that line's
maintenance branch (`1.1.x`), with the same images, registries and tags as any
other release. See [Branches and releases](branching.md).

A release candidate (`M.N.O-candidate`) may be published to `ghcr.io` only,
when the run that builds it cannot read the Docker Hub credentials. A
release is always published to both registries.
