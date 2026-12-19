---
title: "The fuzz mode and the coverage run are split across CI runners so a full run reports"
kind: fixed
issue: 3022
pr: 3034
---

A full test run on GitHub Actions had stopped reporting two of its parts.
The fuzz mode ran into its time limit on every full run since late
November, and the nightly coverage run was cancelled at its limit on about
one night in three, with no report. Each now runs on several runners.

The fuzz mode is four runners, one for each lane: each of the three realm
profiles, and the remote PEP's documents together with the default-realm
service cell. Every cell still runs once. A local
`./run-tests.sh --modes=fuzz` still runs every lane on one stack, and the
new `STS_SCHEMATHESIS_LANES` variable picks some of them.

The coverage run is three jobs: the in-process half, the protocol half, and
a job that builds the same two-column report from the raw data of both
(`./run-coverage.sh --render-only`). Nothing about the service changes.
