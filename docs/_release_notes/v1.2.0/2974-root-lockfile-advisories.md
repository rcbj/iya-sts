---
title: "semver 7.8.6 and a patched glob in the service image"
kind: dependency
issue: 2974
pr: 2974
backport: "1.1.x"
---

The service image's lockfile had two moderate advisories. It carried
semver 7.8.5, which JSON Web Token handling pulls in (GHSA-rfgr-cjwv-66j6);
it now holds 7.8.6, the patched release of the same line. And the logger's
optional `mv` pulled in rimraf 2.4.5 and its glob 6.0.4
(GHSA-c6wh-w8c3-cv3g), which has no patched 6.x release. `package.json` now
overrides that rimraf to rimraf 6, whose glob is 14.0.6 or later, and
`npm audit` reports nothing for the shipped tree.

**One consequence, and a test that holds it.** rimraf 6 has no callback
API, and `mv` uses it only when a bunyan `rotating-file` stream moves a log
across file systems. This service never configures such a stream, and must
not: a new test fails if any code does. Logging to stdout and the audit
exports are unchanged.
