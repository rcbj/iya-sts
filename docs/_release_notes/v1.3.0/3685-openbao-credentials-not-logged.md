---
title: "The OpenBao seeder prints no credential unless it is asked"
kind: security
issue: 3685
backport: "none — a changed default of the compose stacks"
---
The compose stacks' `openbao-seed` container writes neither the store's recovery key nor
an operator token to its log. It prints them only with
`STS_BAO_PRINT_CREDENTIALS=true`. To see them without keeping a log, run
`docker compose run --rm -e STS_BAO_PRINT_CREDENTIALS=true openbao-seed`.
`STS_BAO_RECOVERY_PGP_KEY` (new) has the store encrypt the recovery key to an OpenPGP key
instead.

**Before you upgrade:** nothing changes for a store that already exists. For a new stack,
decide before the first start how you will take the recovery key: it exists only on the run
that initializes the store. A run that prints none says how to start again.
