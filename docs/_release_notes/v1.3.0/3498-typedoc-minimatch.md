---
title: "The API reference is built again with minimatch 11.0.28"
kind: fixed
issue: 3498
pr: 3499
---
TypeDoc 0.28.20, the latest, still asks for `minimatch` 10 and calls a
method `minimatch` 11 made private, so once `minimatch` was raised to
11.0.28 the documentation build stopped before the API reference. TypeDoc
now gets `tests/tools/jsdoc/minimatch-typedoc`, which is `minimatch`
11.0.28 with that one method put back on top of its `partial` option.
Every match is still made by 11.0.28. Build tooling only: nothing in the
service image changes.
