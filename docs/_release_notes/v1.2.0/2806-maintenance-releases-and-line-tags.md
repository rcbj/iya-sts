---
title: "Images carry a tag for each release line, and older lines are released from their own branch"
kind: added
issue: 2806
---
Each release now also tags its images with its release line, `M.N`
(`ghcr.io/rcbj/iya-sts:1.2`, `docker.io/iyasec/iya-sts:1.2`, and the same for
`iya-sts-xacml-pep`). The tag always names the newest patch of that line, so
pulling `:1.1` gets fixes for 1.1 without moving to 1.2.

A patch of an older line, such as 1.1.1, is published from that line's
maintenance branch (`1.1.x`) with the same images, registries and tags as any
other release. `latest` only ever moves forward: it names the highest release,
and a patch of an older line, published after a newer line, leaves it where it
is.
