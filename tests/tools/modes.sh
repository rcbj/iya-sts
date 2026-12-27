# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# shellcheck shell=bash
# ===========================================================================
# tests/tools/modes.sh — THE CONFIGURATIONS THE SUITE IS RUN IN: SIX, AND A
# BARE `./run-tests.sh` RUNS ALL OF THEM (2026-11-14; three from 2026-09-21).
#
# `./run-tests.sh` runs the whole suite once per mode, and this file is
# the ONE place the modes are defined. It was written when
# `./local-run-tests.sh` did the same (it was removed on 2026-09-16): two
# copies would have been two answers to "what does a green run cover", and the
# two launchers would have drifted apart in exactly the way that matters — the
# one CI runs would stop testing something the developer's one still did, or
# the reverse, and nothing would say so. It stays a file of its own so that a
# second launcher, if one comes back, reads the same definition.
#
# ---------------------------------------------------------------------------
# WHY THESE THREE (2026-09-21), AND WHAT THEY REPLACED.
#
# Until that day there were `memory`, `postgres` (then `product`) and
# `dispatch` by default and `cluster` on request, each adding ONE axis — the
# store, product mode, request workers, a second node — so a mode red where
# the one before it was green named the axis at fault. rcbj replaced them with
# the two ways this service is actually DEPLOYED, beside the baseline:
#
#   memory       THE BASELINE. One process, development mode, nothing
#                persisted, nothing coordinated. A failure here is a failure
#                in the service rather than in anything about how it was
#                deployed, and it is first so that is reported before the
#                heavier modes fail for the same reason in more words.
#
#   single-node  A SINGLE-NODE PRODUCTION DEPLOYMENT: `global.mode=product`,
#                postgres, coordinating, the keystore under OpenBao's KEK, and
#                request workers — three protocol workers and one for the
#                console and portal, every path dispatched, read-your-write on.
#                It is `product` and `dispatch` MERGED, because product mode
#                with workers is how a node is run, and bugs that need both at
#                once (a derivation racing a clear across workers) were
#                reachable only on AWS.
#
#   cluster      A MULTI-NODE PRODUCTION DEPLOYMENT: two such nodes —
#                product, postgres, workers on BOTH — active-active behind an
#                HAProxy in TCP mode with PROXY protocol v2, on one postgres
#                and one OpenBao. A separate mode rather than a flag on
#                `single-node`, because single-node and multi-node differ in
#                too many ways to read one run's failure: what one node holds
#                that the other cannot see, two nodes deciding one thing twice,
#                a balancer between the client and the service.
#
# **WHAT THE MERGE COSTS, SAID SO NOBODY REDISCOVERS IT.** A failure in
# `single-node` and not in `memory` can be the store, product mode or the
# workers, and the job's own log has to say which — the old three-mode split
# answered that by construction. A failure in `cluster` and not in
# `single-node` is still a CROSS-NODE defect, which is the comparison worth
# keeping and why the two production modes are separate.
#
# **AND THE COST IN TIME.** `cluster` is a whole run on two nodes of five
# processes each, the heaviest stack this suite starts. CI runs every mode
# of STS_ALL_MODES, this one included, on a runner of its own
# (`.github/workflows/tests.yml`'s `mode` matrix, 2026-11-14), each through
# `./run-tests.sh`, so each job's timeout still covers its mode
# (tests/teardown_bounds.js holds that arithmetic).
#
# ---------------------------------------------------------------------------
# SIX SINCE 2026-11-14, BY rcbj: "Make all six part of the standard test run."
# `mariadb` (#677), `cells` (#98) and `fuzz` (#1299) were asked for by name
# only until that day, so a bare run never ran them and each went unrun for
# days at a time between the runs somebody remembered to ask for:
#
#   mariadb      `single-node` with its store on MariaDB: a failure here and
#                not in `single-node` is a finding about the second engine.
#
#   cells        two cells of one service, each a single product node on a
#                database of its own over a shared global tier. The WHOLE
#                suite runs against cell A; the `sts_cells_*` jobs drive both.
#
#   fuzz         `single-node` on a network-isolated stack, for Schemathesis.
#                It runs ITS OWN JOBS ONLY — stsModeJobFilter() below — which
#                the launcher applies to this mode alone, so nobody types
#                `--only=schemathesis` and the other modes in the same run
#                keep their full lists.
#
# `cluster-portable` stays by name only (`--modes=cluster-portable`): it is
# `cluster` on the statements a second engine runs, and `mariadb` is now that
# engine in every bare run. The `schema-validation` container (#1353) is not a
# mode of this file at all and stays named-only too.
#
# ---------------------------------------------------------------------------
# THE ORDER IS DELIBERATE: cheapest and most fundamental first, and the
# longest, isolated one last.
#
#   memory -> single-node -> mariadb -> cluster -> cells -> fuzz
#
# one process, then one production node, then the same node on the second
# engine (read beside `single-node`, which is why it follows it), then two
# nodes behind a balancer, then two cells on three databases, and the fuzz
# gate — the longest mode, on a stack with no egress — at the end, so that
# every functional verdict is in before it starts. A failure in an early mode
# is reported before the heavier modes fail for the same reason in more words.
# ===========================================================================

# The mode names a bare run runs, in the order they run.
STS_ALL_MODES=(memory single-node mariadb cluster cells fuzz)


# ---------------------------------------------------------------------------
# The environment each mode adds to the stack, one `NAME=value` per line.
#
# EVERY MODE NAMES EVERY VARIABLE IT CARES ABOUT, including the ones it wants
# OFF. Leaving a variable unset to mean "off" works exactly until a launcher
# runs two modes in one shell, at which point the second inherits the first —
# so `dispatch` would leak into a later `memory` run and the report would say a
# mode had passed that never ran. Naming them all is what makes the modes
# independent of the order they happen to run in.
#
# THERE ARE TWO SOURCES OF A DEFAULT AND THIS RULE WAS WRITTEN ABOUT ONE OF
# THEM, WHICH COST A WHOLE RUN ON 2026-09-08. An unnamed variable does not fall
# back to "off": it falls back to whatever `docker-compose.yml` says, and that
# file is not this suite's. On that day it started defaulting `STS_MODE` to
# `product` — deliberately, so that the stack somebody runs by hand is the
# hardened one — and `memory` mode, which had never mentioned `STS_MODE`
# because there had only ever been one, inherited it. Product mode requires a
# persistence store, memory mode is the absence of one, and the service refused
# to start: the launcher reported that nothing had been checked, which is the
# right report and is three modes' worth of run time after the mistake.
#
# So the rule is not "name what the other modes set". It is NAME WHAT THE STACK
# COULD OTHERWISE DECIDE FOR YOU. `STS_MODE` was the fourth such variable, and
# every arm below now names twelve.
#
# `STS_DATABASE_URL` is deliberately NOT here: docker-compose.yml has the
# in-network default and the launchers do not override it. A mode that named it
# would be a second place that has to know the compose network's hostname.
# ---------------------------------------------------------------------------
stsModeEnv()
{
  case "$1" in
    memory)
      # `STS_MODE=development` IS NOT OPTIONAL HERE and is not merely this
      # mode's preference: product mode requires a persistence store and this
      # mode is defined by not having one. Compose defaults it to `product`, so
      # leaving this line out is a service that does not start at all.
      cat <<'EOF'
STS_MODE=development
STS_PERSISTENCE_MODE=memory
STS_MARIADB_BUFFER_POOL=128M
STS_POSTGRES_SHARED_BUFFERS=2GB
STS_WORKERS_HEAP_LIMIT_MB=0
STS_PERSISTENCE_COORDINATE=false
STS_PERSISTENCE_SQL_DIALECT=native
STS_WORKERS_REQUEST_COUNT=0
STS_WORKERS_SURFACE_COUNT=0
STS_WORKERS_DISPATCH=
STS_WORKERS_READ_YOUR_WRITE=false
STS_KEYS_SOURCE=generated
STS_CLUSTER_MODE=off
STS_PROXY_PROTOCOL=off
STS_TEST_FRESH_CONNECTIONS=0
STS_TEST_CLUSTER_NODES=1
STS_TEST_BULK_LAST=0
STS_TEST_RESTART_POINTS=0
STS_TEST_BULK_USERS=1000
STS_TEST_BULK_GROUPS=10
STS_TEST_BULK_MEMBERS_PER_GROUP=100
EOF
      ;;
    single-node)
      # A SINGLE-NODE PRODUCTION DEPLOYMENT (2026-09-21) — see the header.
      #
      # `STS_MODE=product` REACHES THE SERVICE ONLY BECAUSE
      # docker-compose-run-tests.yml FORWARDS IT, which it did not until the
      # day `product` became a mode: the `development` every arm had named was
      # a no-op that matched the setting's default. The launcher adds what a
      # product node is GIVEN — the pinned base URL and generated Kerberos
      # passwords — for any mode whose STS_MODE is product (run-tests.sh,
      # "THE `product` MODE" block).
      #
      # THREE PROTOCOL WORKERS rather than one, because one worker cannot show
      # a routing mistake: every request lands on it whatever the affinity
      # says. ONE surface worker for the console and portal, because what a
      # second pool can get wrong is the CROSSING — a console sign-in minted in
      # a protocol worker and read in a surface worker — and one is enough to
      # cross on every sign-in. READ-YOUR-WRITE ON, because the suite is full
      # of write-then-read-it-back assertions by cookie-less API clients that
      # spread across workers by design.
      #
      # THE KEYSTORE UNDER OPENBAO'S KEK (`persisted`), which product mode
      # requires anyway. CLUSTER OFF, explicitly: product mode on postgres
      # otherwise defaults `auto` to active-passive, which is `cluster`'s axis
      # and not this one's. PROXY PROTOCOL OFF: there is no balancer.
      cat <<'EOF'
STS_MODE=product
STS_PERSISTENCE_MODE=postgres
STS_MARIADB_BUFFER_POOL=128M
STS_POSTGRES_SHARED_BUFFERS=2GB
STS_WORKERS_HEAP_LIMIT_MB=0
STS_PERSISTENCE_COORDINATE=true
STS_PERSISTENCE_SQL_DIALECT=native
STS_WORKERS_REQUEST_COUNT=3
STS_WORKERS_SURFACE_COUNT=1
STS_WORKERS_DISPATCH=*
STS_WORKERS_READ_YOUR_WRITE=true
STS_KEYS_SOURCE=persisted
STS_CLUSTER_MODE=off
STS_PROXY_PROTOCOL=off
STS_TEST_FRESH_CONNECTIONS=0
STS_TEST_CLUSTER_NODES=1
STS_TEST_BULK_LAST=0
STS_TEST_RESTART_POINTS=0
STS_TEST_BULK_USERS=1000
STS_TEST_BULK_GROUPS=10
STS_TEST_BULK_MEMBERS_PER_GROUP=100
EOF
      ;;
    mariadb)
      # THE SINGLE-NODE PRODUCTION DEPLOYMENT ON MARIADB (#677) — in
      # STS_ALL_MODES since 2026-11-14, after `single-node`, whose run it is
      # read beside. Every value `single-node` names, with
      # `persistence.mode=mariadb`: the store is the database `sts_store` on
      # the stack's `mariadb` server, built by the layer's one-shot from
      # mariadb/schema.sql (tests/docker-compose-run-tests-mariadb.yml).
      # PostgreSQL stays this service's primary store (rcbj on #677); this
      # mode is the suite run against the second engine, and a failure here
      # and not in `single-node` is a finding about the MariaDB driver.
      # Here the `mariadb` server is the whole store, so its buffer pool is
      # sized for that (STS_MARIADB_BUFFER_POOL); every other mode, where it
      # serves one job, names the laptop-sized 128M (rcbj on #695) — named
      # rather than left to the compose default, since a mode that does not
      # name a variable inherits the previous mode's (unit_job_environment).
      cat <<'EOF'
STS_MODE=product
STS_PERSISTENCE_MODE=mariadb
STS_MARIADB_BUFFER_POOL=1G
STS_POSTGRES_SHARED_BUFFERS=2GB
STS_WORKERS_HEAP_LIMIT_MB=0
STS_PERSISTENCE_COORDINATE=true
STS_PERSISTENCE_SQL_DIALECT=native
STS_WORKERS_REQUEST_COUNT=3
STS_WORKERS_SURFACE_COUNT=1
STS_WORKERS_DISPATCH=*
STS_WORKERS_READ_YOUR_WRITE=true
STS_KEYS_SOURCE=persisted
STS_CLUSTER_MODE=off
STS_PROXY_PROTOCOL=off
STS_TEST_FRESH_CONNECTIONS=0
STS_TEST_CLUSTER_NODES=1
STS_TEST_BULK_LAST=0
STS_TEST_RESTART_POINTS=0
STS_TEST_BULK_USERS=1000
STS_TEST_BULK_GROUPS=10
STS_TEST_BULK_MEMBERS_PER_GROUP=100
EOF
      ;;
    cluster)
      # A MULTI-NODE PRODUCTION DEPLOYMENT (2026-09-14, #46; product mode and
      # workers since 2026-09-21). The stack is
      # tests/docker-compose-run-tests-cluster.yml layered over the mode's
      # usual one; what follows is what each NODE is, and both are given
      # exactly the same — `sts2` extends `sts`, so every value here, and the
      # launcher's generated product values, reach both.
      #
      # PRODUCT MODE AND WORKERS ON BOTH NODES, BY rcbj's DECISION. It was
      # development mode with one process per node until that day, to keep
      # the cluster the one axis it added, and because two nodes of four
      # processes each had been killed for memory on the machine that runs
      # this. The mode is a production deployment now; if memory bites again,
      # that is a finding about the machine or the service, not a reason to
      # shrink the mode back.
      #
      # `active-active` named rather than left to `cluster.mode=auto`, which
      # in product on postgres is active-passive. THE KEY-ENCRYPTION KEY FROM
      # OPENBAO is not optional here: active-active refuses to start without
      # an operator key-encryption key (STS-CLUSTER-0008).
      #
      # PROXY PROTOCOL v2 ON, as behind the NLB this imitates: the balancer
      # sends a header naming the real peer and both nodes require it from the
      # balancer's address, which the launcher names as the one trusted proxy
      # (STS_TRUSTED_PROXIES, an address it pins). A launcher run with
      # STS_TEST_CLUSTER_PROXY_PROTOCOL=off turns it off for both halves, to
      # tell a PROXY-protocol failure from a cluster one.
      #
      # NOTHING IS ACCEPTED AS MISSING: no STS_CLUSTER_ACCEPT_MISSING_CAPABILITIES.
      # The gate must pass on its own, and a node that refuses is a finding.
      #
      # THE THREE `STS_TEST_*` NAMES ARE THE RUNNER'S, not the service's:
      # a new connection per request (tools/fresh-connections.js), how many
      # nodes `sts_cluster_alternation.js` must see answer, and whether the
      # `bulk` lane waits for every other protocol job to finish
      # (tools/run-report.js, runScheduled()). The last is on HERE ONLY
      # (2026-09-27, CI run 36369109378): beside the protocol jobs, 5000 SCIM
      # creates and their RISC signals on two nodes held the one postgres
      # store long enough that three sign-ins' back-channel fetch of the
      # realm's own JWKS missed its 10 s, and the load itself was killed at
      # its watchdog. The bound was right and stays; the overlap goes.
      #
      # TWO RESTARTS AND A SMALLER POSTGRES CACHE (2026-11-18), for the
      # one mode that ran its runner into swap: GitHub Actions run #468,
      # four vCPU and 16 GB, both nodes at 5.1-5.2 GB, postgres at 2.2 GB
      # and 6 GB of swap by the end. STS_TEST_RESTART_POINTS=2 restarts every
      # node twice during the protocol half (tests/CLAUDE.md, *The cluster
      # restarted during the run*), and STS_POSTGRES_SHARED_BUFFERS is 1GB
      # where the other modes keep docker-compose.yml's 2GB (#630's, for an
      # operator's server): the database was 179 MB after 180 realm-making
      # jobs on a local product node, and the kernel's page cache holds
      # what the buffers do not.
      #
      # AND EACH ISOLATE IS SIZED (2026-11-18): the suite's containers have
      # no memory limit, so `process_memory.ts` derived no heap budget and
      # each of a node's five isolates ran with V8's machine-sized defaults,
      # a 192 MiB young generation among them. STS_WORKERS_HEAP_LIMIT_MB=1024
      # is the setting an operator's node derives from its container (a 48
      # MiB young generation, the old space capped), at about three times
      # the largest isolate's live heap measured with 74 realms held. A
      # fresh local product node with 3 + 1 workers: 2426 MB without it,
      # 1844 MB with it; after 65 realm-making jobs, 3575 MB and 2719 MB
      # (768 there). MALLOC_ARENA_MAX=2 was measured too and saved 31 MB at
      # rest, so it is not set.
      #
      # THE BULK SIZES ARE THE SAME IN EVERY MODE (2026-09-27, rcbj's
      # decision after the same run): 1000 people, 10 groups of 100, about a
      # fifth of the library's 5000 / 50 / 100. On the single-node mode the
      # three loads took 38 minutes beside the protocol jobs, and all four of
      # that mode's failures fell inside them; a fifth of the writes is still
      # a thousand of each kind, which is what the loads measure — a cost per
      # write that stays flat — and one size in every mode keeps their
      # numbers comparable between modes as well as between doors. The
      # coverage run reads no mode and keeps the library's sizes.
      cat <<'EOF'
STS_MODE=product
STS_PERSISTENCE_MODE=postgres
STS_MARIADB_BUFFER_POOL=128M
STS_POSTGRES_SHARED_BUFFERS=1GB
STS_WORKERS_HEAP_LIMIT_MB=1024
STS_PERSISTENCE_COORDINATE=true
STS_PERSISTENCE_SQL_DIALECT=native
STS_WORKERS_REQUEST_COUNT=3
STS_WORKERS_SURFACE_COUNT=1
STS_WORKERS_DISPATCH=*
STS_WORKERS_READ_YOUR_WRITE=true
STS_KEYS_SOURCE=persisted
STS_CLUSTER_MODE=active-active
STS_PROXY_PROTOCOL=v2
STS_TEST_FRESH_CONNECTIONS=1
STS_TEST_CLUSTER_NODES=2
STS_TEST_BULK_LAST=1
STS_TEST_RESTART_POINTS=2
STS_TEST_BULK_USERS=1000
STS_TEST_BULK_GROUPS=10
STS_TEST_BULK_MEMBERS_PER_GROUP=100
EOF
      ;;
    cluster-portable)
      # THE `cluster` MODE ON THE PORTABLE STATEMENTS (#677) — ASKED FOR BY
      # NAME ONLY: `--modes=cluster-portable`, the one mode NOT in
      # STS_ALL_MODES. The same two product nodes active-active on one
      # postgres, every value `cluster` names, and one more:
      # `persistence.sqlDialect=portable`, so both nodes coordinate through
      # the statements MariaDB runs (persistence/cluster_portable.js) —
      # inserts that do nothing on a duplicate, row locks in
      # sts_cluster_locks, no LISTEN/NOTIFY and a one-second poll. A failure
      # here and not in `cluster` is a finding about the portable
      # statements, which is exactly what rcbj asked this mode to find before
      # a second database exists.
      cat <<'EOF'
STS_MODE=product
STS_PERSISTENCE_MODE=postgres
STS_MARIADB_BUFFER_POOL=128M
STS_POSTGRES_SHARED_BUFFERS=1GB
STS_WORKERS_HEAP_LIMIT_MB=1024
STS_PERSISTENCE_COORDINATE=true
STS_PERSISTENCE_SQL_DIALECT=portable
STS_WORKERS_REQUEST_COUNT=3
STS_WORKERS_SURFACE_COUNT=1
STS_WORKERS_DISPATCH=*
STS_WORKERS_READ_YOUR_WRITE=true
STS_KEYS_SOURCE=persisted
STS_CLUSTER_MODE=active-active
STS_PROXY_PROTOCOL=v2
STS_TEST_FRESH_CONNECTIONS=1
STS_TEST_CLUSTER_NODES=2
STS_TEST_BULK_LAST=1
STS_TEST_RESTART_POINTS=2
STS_TEST_BULK_USERS=1000
STS_TEST_BULK_GROUPS=10
STS_TEST_BULK_MEMBERS_PER_GROUP=100
EOF
      ;;
    cells)
      # TWO CELLS OF ONE SERVICE (#98, 2026-09-28) — in STS_ALL_MODES since
      # 2026-11-14 (it was asked for by name only until then). The
      # `sts_cells_*.js` jobs prove #98 end to end, and every other job in it
      # asserts what it always did against cell A (`sts`): the WHOLE list
      # runs here, there is no job filter for this mode.
      #
      # The stack is tests/docker-compose-run-tests-cells.yml over the usual
      # one: cell `cella` (jurisdiction `us`) is `sts` on the `postgres` it
      # always had, cell `cellb` (`ca`) is `sts2` on a database of its own,
      # and the GLOBAL tier both read is a third postgres. Each cell seals
      # its rows under a key-encryption key of its own, generated per run
      # into a volume only that cell mounts. What follows is what each CELL
      # is, and both get it: `sts2` extends `sts`.
      #
      # PRODUCT MODE ON POSTGRES, AS IN `single-node` — a cell refuses to
      # start without a persisted keystore and the operator's
      # key-encryption key (STS-CELL-0004) and, in product mode, without a
      # cell key (STS-CELL-0003). NO REQUEST WORKERS: what this mode tests
      # is BETWEEN cells, and one process per cell keeps the stack small
      # and its failures about cells; the workers are `single-node`'s axis.
      # CLUSTER OFF: each cell is one node, and a cell's membership is the
      # cell's own (persistence/CLAUDE.md, *Tiers*).
      cat <<'EOF'
STS_MODE=product
STS_PERSISTENCE_MODE=postgres
STS_MARIADB_BUFFER_POOL=128M
STS_POSTGRES_SHARED_BUFFERS=2GB
STS_WORKERS_HEAP_LIMIT_MB=0
STS_PERSISTENCE_COORDINATE=true
STS_PERSISTENCE_SQL_DIALECT=native
STS_WORKERS_REQUEST_COUNT=0
STS_WORKERS_SURFACE_COUNT=0
STS_WORKERS_DISPATCH=
STS_WORKERS_READ_YOUR_WRITE=false
STS_KEYS_SOURCE=persisted
STS_CLUSTER_MODE=off
STS_PROXY_PROTOCOL=off
STS_TEST_FRESH_CONNECTIONS=0
STS_TEST_CLUSTER_NODES=1
STS_TEST_BULK_LAST=0
STS_TEST_RESTART_POINTS=0
STS_TEST_BULK_USERS=1000
STS_TEST_BULK_GROUPS=10
STS_TEST_BULK_MEMBERS_PER_GROUP=100
EOF
      ;;
    fuzz)
      # THE `fuzz` MODE (#1299) — in STS_ALL_MODES since 2026-11-14, LAST. A
      # single-node production deployment (every value `single-node` names) on
      # a NETWORK-ISOLATED stack (tests/docker-compose-run-tests-fuzz.yml, the
      # `internal` network: no egress), for `sts_schemathesis.js` to throw
      # malformed inputs at without anything leaving the device. It runs only
      # the jobs stsModeJobFilter() names, which the launcher applies itself:
      # `--modes=fuzz` is the whole command. STS_MARIADB_BUFFER_POOL is named
      # since the same day, for the rule above: it was the one variable this
      # arm left to the compose default.
      cat <<'EOF'
STS_MODE=product
STS_PERSISTENCE_MODE=postgres
STS_MARIADB_BUFFER_POOL=128M
STS_POSTGRES_SHARED_BUFFERS=2GB
STS_WORKERS_HEAP_LIMIT_MB=0
STS_PERSISTENCE_COORDINATE=true
STS_PERSISTENCE_SQL_DIALECT=native
STS_WORKERS_REQUEST_COUNT=3
STS_WORKERS_SURFACE_COUNT=1
STS_WORKERS_DISPATCH=*
STS_WORKERS_READ_YOUR_WRITE=true
STS_KEYS_SOURCE=persisted
STS_CLUSTER_MODE=off
STS_PROXY_PROTOCOL=off
STS_TEST_FRESH_CONNECTIONS=0
STS_TEST_CLUSTER_NODES=1
STS_TEST_BULK_LAST=0
STS_TEST_RESTART_POINTS=0
STS_TEST_BULK_USERS=1000
STS_TEST_BULK_GROUPS=10
STS_TEST_BULK_MEMBERS_PER_GROUP=100
EOF
      ;;
    *)
      echo "modes.sh: there is no \"$1\" mode. There are: ${STS_ALL_MODES[*]}." >&2
      return 1
      ;;
  esac
}

# One line about a mode, for the launcher's own output. Kept beside the
# definitions so that a mode added here cannot be added without a sentence
# saying what it is for.
stsModeDescription()
{
  case "$1" in
    memory)   echo "one process, nothing persisted, nothing coordinated — the baseline" ;;
    single-node) echo "a single-node production deployment: product mode, postgres, 3 request workers + 1 surface worker, read-your-write" ;;
    mariadb)  echo "the single-node production deployment with its store on MariaDB (#677): persistence.mode=mariadb, the database sts_store on the stack's mariadb server" ;;
    cluster)  echo "a multi-node production deployment: 2 such nodes active-active on one postgres, behind an L4 load balancer, a new connection per request" ;;
    cluster-portable) echo "the cluster mode on the portable coordination statements a second database engine runs (#677): no LISTEN/NOTIFY, lock rows, a one-second poll — by name only (--modes=cluster-portable)" ;;
    cells)    echo "two cells of one service (#98): cella (us) and cellb (ca), product mode, each on its own postgres over a shared global-tier postgres, the inter-cell channel between them" ;;
    fuzz)     echo "the single-node product stack on an internal, network-isolated network (#1299, #2248), with Schemathesis and OAuth/OIDC, SAML, GNAP and Kerberos credential mutation fuzzing — its own jobs only (stsModeJobFilter: schemathesis,credential_fuzz)" ;;
    *)        echo "unknown" ;;
  esac
}

# Whether a mode needs the database container. `memory` does not, and bringing
# postgres up for it would be starting a dependency the mode exists to be
# without — which is also how the compose stack is told to skip it.
stsModeNeedsPostgres()
{
  case "$1" in
    memory) return 1 ;;
    *)      return 0 ;;
  esac
}

# ---------------------------------------------------------------------------
# How long the launcher lets a mode run before it stops the stack
# (STS_MODE_TIMEOUT, run-tests.sh), in seconds, per mode (2026-09-21).
#
# `cluster` has a bound of its own because a write there is two production
# nodes coordinating through one postgres, and the three bulk loads are 15,000
# of them: on 2026-09-21 the SCIM load alone took 22 minutes, and the mode was
# stopped at job 289 of 290 by the 50-minute bound every mode shared, with
# nothing failing. 100 minutes is that run's pace (about 80) with room;
# STS_CLUSTER_MODE_TIMEOUT overrides it, as STS_MODE_TIMEOUT does the others.
# The CI cluster job's own timeout is held above it by tests/teardown_bounds.js.
# 130 MINUTES SINCE 2026-10-13: CI's cluster run on main 8fe81efa was stopped
# by the 100-minute bound at job 734 of 774, nothing wedged — the suite had
# simply grown past it (#591-#604 added jobs and the console's tabs).
# 200 MINUTES SINCE 2026-10-20: CI's cluster run on main 1f01ce51 (run
# 39464473145) was stopped by the 130-minute bound at job 841 of 871, nothing
# wedged — 830 jobs had finished (93 minutes of job time, sts_admin_console
# alone 26 of them), and the 30 not yet run included the three bulk loads,
# which took 13.5 minutes between them in that run's single-node mode and
# are the slowest thing a cluster does (above). On that pace the mode needs
# about 170 minutes on a GitHub runner; 200 is that with room. The laptop
# runs it in far less, which is why it passed there.
#
# `single-node` HAS ONE OF ITS OWN SINCE 2026-09-24, for the same reason one
# step smaller: product mode on postgres with request workers, and the same
# three 5000-entry bulk loads (about 14 minutes of the mode between them). It
# measured 2965s against the shared 3000s bound on 2026-09-24, and was stopped
# in its last job, the /admin-api bulk load, on the next run with two jobs
# more and nothing failing. 80 minutes is that pace with room;
# STS_SINGLE_NODE_MODE_TIMEOUT overrides it. tests/teardown_bounds.js holds
# each CI mode job's timeout above the bound it runs with.
# 150 MINUTES SINCE 2026-11-10: run 14's single-node mode on 942307fd1 was
# stopped by the 80-minute bound with 43 of about 1,136 jobs never started —
# every conformance job among them — nothing wedged. The same suite's memory
# mode took 104 minutes, 67 of them the OpenID Connect conformance job, and
# product on postgres is slower than that.
# ---------------------------------------------------------------------------
stsModeTimeout()
{
  case "$1" in
    cluster) echo "${STS_CLUSTER_MODE_TIMEOUT:-12000}" ;;
    cluster-portable) echo "${STS_CLUSTER_MODE_TIMEOUT:-12000}" ;;
    # The whole suite on the second engine: it was stopped at job 948 of 1067
    # by the 3000 s a mode with no bound of its own gets, nothing wedged (#677).
    mariadb) echo "${STS_CLUSTER_MODE_TIMEOUT:-12000}" ;;
    single-node) echo "${STS_SINGLE_NODE_MODE_TIMEOUT:-9000}" ;;
    # The whole suite on two cells (2026-11-14): a bare run puts every job
    # in it now, where the named runs were the `sts_cells_*` jobs under the
    # 3000 s every mode with no bound of its own gets. Product on postgres
    # with no request workers; single-node's pace (88-112 minutes on the
    # laptop, 2026-11-14) is the nearest measurement, so single-node's bound.
    cells)   echo "${STS_CELLS_MODE_TIMEOUT:-9000}" ;;
    fuzz)     echo "${STS_FUZZ_MODE_TIMEOUT:-21600}" ;;
    *)       echo "${STS_BASE_MODE_TIMEOUT:-3000}" ;;
  esac
}

# ---------------------------------------------------------------------------
# Whether a mode is the TWO-NODE stack (2026-09-14). Asked by both launchers
# at every place the answer changes what they do — which compose files are
# layered, which containers come up and are logged, and which address the
# runner and the jobs are handed (the balancer's rather than a node's). One
# question here rather than `[ "${MODE}" = cluster ]` in a dozen places, so a
# second multi-node mode is one line.
# ---------------------------------------------------------------------------
stsModeIsCluster()
{
  case "$1" in
    cluster|cluster-portable) return 0 ;;
    *)       return 1 ;;
  esac
}

# ---------------------------------------------------------------------------
# Whether a mode keeps its store on MARIADB (#677): which compose layer is
# added (tests/docker-compose-run-tests-mariadb.yml) and which one-shot is
# not attached. Asked as the two questions below it are.
# ---------------------------------------------------------------------------
stsModeIsMariadb()
{
  case "$1" in
    mariadb) return 0 ;;
    *)       return 1 ;;
  esac
}

# ---------------------------------------------------------------------------
# Whether a mode is the TWO-CELL stack (#98, 2026-09-28): two cells of one
# service, each a single node on a database of its own, over a shared
# global-tier database. Asked by the launcher wherever it asks
# stsModeIsCluster(), for the same reasons: which compose files are layered,
# which containers come up and are logged. Unlike `cluster` there is no
# balancer, so the runner is handed cell A (`sts`) as the service and each
# cell by name besides (the overlay's STS_TEST_CELL_*_URL).
# ---------------------------------------------------------------------------
stsModeIsCells()
{
  case "$1" in
    cells) return 0 ;;
    *)     return 1 ;;
  esac
}

# Whether a mode runs on the network-isolated fuzzing stack (#1299): which
# compose layer run-tests.sh adds.
stsModeIsFuzz()
{
  case "$1" in
    fuzz) return 0 ;;
    *)    return 1 ;;
  esac
}

# ---------------------------------------------------------------------------
# THE JOBS A MODE RUNS, WHEN IT DOES NOT RUN THEM ALL (2026-11-14).
#
# Comma-separated fragments in run-report.js's `--only=` grammar (a job is
# kept when its file name contains one of them); empty is the whole list.
# run-tests.sh hands a non-empty answer to the runner as `--mode-only=` FOR
# THAT MODE ALONE, so the other modes of the same invocation keep every job.
# An operator's own `--only=` still narrows every mode, and for a mode named
# here the two are INTERSECTED (run-report.js): a job runs only if both keep
# it. When the intersection is empty the launcher skips the mode and says
# why, rather than start a stack to run nothing (run-tests.sh,
# modeFilterLeavesNothing()).
#
# `fuzz` is the only mode with a fixed subset: Schemathesis and its
# in-process files, plus the credential mutation job and plan check
# (`credential_fuzz`).
# `cells` and `mariadb` run the whole list.
# ---------------------------------------------------------------------------
stsModeJobFilter()
{
  case "$1" in
    fuzz) echo "schemathesis,credential_fuzz" ;;
    *)    echo "" ;;
  esac
}
