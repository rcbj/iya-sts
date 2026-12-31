#!/bin/bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# THE CONTEXTFORGE TUTORIAL ON THIS MACHINE (#3656), for a person to play by
# hand: Iya-STS in product mode, ContextForge, the companion's payroll service
# and model, Mailpit and postgres, with the tutorial's world built in a realm
# of its own.
#
#   tests/agent-gateways/contextforge-demo.sh up       build, start, set up
#   tests/agent-gateways/contextforge-demo.sh status   what runs, and the URLs
#   tests/agent-gateways/contextforge-demo.sh down     remove all of it
#                                    down --images also removes the images
#
# IN PRODUCT MODE, as the ContextForge films were recorded: every person signs
# in with a password and an authenticator app's code, and the realm asks Alice
# for her consent. Every port is published on 127.0.0.1 only.
#
# WHAT IT STARTS. One container of the service and, in ITS network
# namespace, the companion, Mailpit, ContextForge and the driver
# (contextforge_demo.js), so that `https://localhost:<DEMO_PORT>` is one
# address in all of them and in the browser: the service listens on that same
# port inside (STS_PORT), which is what its public base URL says. Postgres 18
# with TLS is on a network of its own with the service, set up from the
# repository's postgres/ files as the test stack does.
#
# THE SERVICE RUNS FROM AN IMAGE, never from the checkout: `up` builds the
# tests image from tests/Dockerfile the way docker-npm-test.sh does (it has
# the service, the protocol kits and the browser the first sign-ins are made
# in). DEMO_IMAGE names one already built instead, and skips the build.
#
# SECRETS are made by each `up`: the key-encryption key product mode seals
# the signing keys under, the /admin-api client secret, the database and
# Kerberos passwords, Mailpit's TLS key pair, and, in the driver, every
# person's password and authenticator-app secret and ContextForge's own.
# Files go in a `mktemp -d` outside every git worktree, which the service
# container's label records and `down` deletes. Nothing is written into the
# repository.
#
# THE SERVICE'S FOUR OAUTH RULES. Product mode requires a sender-constrained
# token, a pushed authorization request, authorization_details only through
# one, and public-key client authentication. The service starts with them
# off, as the suite's stack does, for the set-up's own /admin-api client; the
# tutorial's realm turns three back on, and the bound-token rule stays off
# there (tests/protocol/agent_e2e_world.js, RULES).
#
# Settings, each with its default:
#   DEMO_PORT=8081              the service (https), inside and out
#   DEMO_ASSISTANT_PORT=9900    the assistant's page Alice talks to
#   DEMO_COMPANION_PORT=9700    the companion
#   DEMO_MAILPIT_PORT=8025      Mailpit's page
#   DEMO_GATEWAY_PORT=4444      ContextForge's API
#   DEMO_BIND=127.0.0.1         the host address the ports are published on
#   DEMO_PREFIX=iya-cf-demo     names of containers, volumes and the network
#   DEMO_IMAGE=                 an Iya-STS tests image to use, unbuilt
#   DEMO_DOCKER_ARGS=           more arguments for every `docker run`/`create`
#   DEMO_BUILD_ARGS=            more arguments for every `docker build`
#   DEMO_TIMEOUT=1500           seconds `up` waits for the world
#   DEMO_KEEP_ON_FAILURE=       1: a failed `up` leaves everything to look at
#   TMPDIR=/tmp                 where the run's directory of secrets is made
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"

PREFIX="${DEMO_PREFIX:-iya-cf-demo}"
PORT="${DEMO_PORT:-8081}"
ASSISTANT_PORT="${DEMO_ASSISTANT_PORT:-9900}"
COMPANION_PORT="${DEMO_COMPANION_PORT:-9700}"
MAILPIT_PORT="${DEMO_MAILPIT_PORT:-8025}"
GATEWAY_PORT="${DEMO_GATEWAY_PORT:-4444}"
BIND="${DEMO_BIND:-127.0.0.1}"
TIMEOUT="${DEMO_TIMEOUT:-1500}"
# Word-split on purpose: each is a list of arguments.
read -r -a RUN_ARGS <<< "${DEMO_DOCKER_ARGS:-}"
read -r -a BUILD_ARGS <<< "${DEMO_BUILD_ARGS:-}"

# Where each listens INSIDE the shared namespace.
IN_ASSISTANT=9900 IN_COMPANION=9700 IN_MAILPIT=8025 IN_GATEWAY=4444

CF_IMAGE=ghcr.io/ibm/mcp-context-forge:v1.1.3@sha256:527b7e267387f8631d45380fcfec4a25f88e4b5a1a160ec80a1f3a8784f59c0f
POSTGRES_IMAGE="${DEMO_POSTGRES_IMAGE:-postgres:18}"
MAILPIT_IMAGE="${DEMO_MAILPIT_IMAGE:-axllent/mailpit:latest}"
BUILT_IMAGE="${PREFIX}-sts:local"
COMPANION_IMAGE="${PREFIX}-companion:local"

N="$PREFIX-service" C="$PREFIX-companion" G="$PREFIX-contextforge"
M="$PREFIX-mailpit" D="$PREFIX-driver" DB="$PREFIX-postgres"
NET="$PREFIX-net" V="$PREFIX-gateway-files" CA="$PREFIX-db-ca"
OWN="iya-cf-demo=$PREFIX"
# A compose label on a container nobody's compose made aborts another run's
# `docker compose` on the same machine; `none` is the project nobody has.
LABELS=(--label com.docker.compose.project=none --label "$OWN")

say() { printf 'contextforge-demo: %s\n' "$*"; }
die() { say "$*" >&2; exit 1; }

# The directory of this run's secrets, as the service container records it.
state_dir() {
  docker inspect -f '{{ index .Config.Labels "iya-cf-demo.state" }}' "$N" \
    2>/dev/null || true
}

ours() {
  docker ps -aq --filter "label=$OWN"
}

down() {
  local images="${1:-}"
  local dir
  dir="$(state_dir)"
  local ids
  ids="$(ours)"
  if [ -n "$ids" ]; then
    # The driver and the namespace's guests first, the namespace's owner last.
    docker rm -fv "$D" "$G" "$M" "$C" >/dev/null 2>&1 || true
    docker rm -fv $(ours) >/dev/null 2>&1 || true
  fi
  local vols
  vols="$(docker volume ls -q --filter "label=$OWN")"
  if [ -n "$vols" ]; then
    docker volume rm $vols >/dev/null
  fi
  local nets
  nets="$(docker network ls -q --filter "label=$OWN")"
  if [ -n "$nets" ]; then
    docker network rm $nets >/dev/null
  fi
  if [ -n "$dir" ] && [ -d "$dir" ]; then
    case "$(basename "$dir")" in
      iya-cf-demo.*) rm -rf "$dir" ;;
      *) say "not deleting $dir: not a directory this script made" ;;
    esac
  fi
  if [ "$images" = "--images" ]; then
    docker image rm "$COMPANION_IMAGE" "$BUILT_IMAGE" >/dev/null 2>&1 || true
  fi
  say "down: nothing of $PREFIX is left"
}

status() {
  local ids
  ids="$(ours)"
  if [ -z "$ids" ]; then
    say "nothing of $PREFIX runs"
    return 0
  fi
  docker ps -a --filter "label=$OWN" \
    --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
  local dir
  dir="$(state_dir)"
  if [ -n "$dir" ] && [ -f "$dir/state/instructions.txt" ]; then
    echo
    cat "$dir/state/instructions.txt"
    echo "ContextForge's own administrator is in $dir/state/contextforge-admin.txt"
  elif [ -n "$dir" ] && [ -f "$dir/state/failed" ]; then
    echo
    say "the set-up failed:"
    cat "$dir/state/failed"
  elif [ -n "$dir" ]; then
    echo
    say "the world is still being built (docker logs $D)"
  fi
}

# The tests image, from tests/Dockerfile, as docker-npm-test.sh builds it.
build_service() {
  say "building $BUILT_IMAGE from tests/Dockerfile (this takes a while)"
  (
    cd "$REPO"
    . tests/tools/host-platform.sh
    tests/tools/corpora-preflight.sh
    # shellcheck disable=SC2046
    docker build "${BUILD_ARGS[@]}" $(tests/tools/mirror-contexts.sh) \
      $(tests/tools/maven-deps.sh build-flags) \
      $(tests/tools/dependency-images.sh all build-flags tests/Dockerfile) \
      -f tests/Dockerfile -t "$BUILT_IMAGE" .
  )
}

fresh() {
  head -c 24 /dev/urandom | base64 | tr -dc a-zA-Z0-9
}

up() {
  command -v docker >/dev/null || die "docker is needed"
  [ -z "$(ours)" ] || die "$PREFIX is already up: run '$0 down' first"
  for p in "$PORT" "$ASSISTANT_PORT" "$COMPANION_PORT" "$MAILPIT_PORT" \
           "$GATEWAY_PORT"; do
    [[ "$p" =~ ^[0-9]+$ ]] || die "not a port: $p"
  done
  # The service's own port is the same inside, beside the guests' ports.
  case " $IN_ASSISTANT $IN_COMPANION $IN_MAILPIT $IN_GATEWAY \
1025 389 636 88 " in
    *" $PORT "*) die "DEMO_PORT=$PORT is a port used inside; choose another" ;;
  esac

  # This run's directory, outside every git worktree. Global, for the trap.
  RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/iya-cf-demo.XXXXXX")"
  local dir="$RUN_DIR"
  if git -C "$dir" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    rm -rf "$dir"
    die "TMPDIR is inside a git worktree; set it to somewhere outside"
  fi
  trap 'fail "$RUN_DIR"' EXIT

  local image="${DEMO_IMAGE:-}"
  if [ -z "$image" ]; then
    build_service
    image="$BUILT_IMAGE"
  fi
  docker image inspect "$image" >/dev/null 2>&1 || die "no image $image"
  say "building $COMPANION_IMAGE from companion/"
  docker build -q "${BUILD_ARGS[@]}" -t "$COMPANION_IMAGE" \
    "$REPO/companion" >/dev/null

  # Mailpit's key pair, for this run only. Made in the service's image, so
  # the host needs no openssl, as the person who runs this. Product mode
  # reads a file a setting names only under /run/secrets and a few other
  # directories (security.fileRoots), which is where the service has it.
  mkdir -m 0755 "$dir/mailtls"
  docker run --rm "${RUN_ARGS[@]}" "${LABELS[@]}" --user "$(id -u):$(id -g)" \
    -v "$dir/mailtls:/out" --entrypoint openssl "$image" req -x509 \
    -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -days 7 \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
    -keyout /out/mail.key -out /out/mail.crt 2>/dev/null
  # Read in the containers by users of their own; the directory goes at down.
  chmod 0644 "$dir/mailtls/mail.key" "$dir/mailtls/mail.crt"
  # The key-encryption key: 32 random bytes, base64, read once at start.
  # Nobody but its owner may read it (the tests image's service runs as
  # root, which reads it all the same).
  mkdir -m 0700 "$dir/kek"
  ( umask 077; head -c 32 /dev/urandom | base64 > "$dir/kek/sts-kek" )
  # Written by the driver, which runs as root.
  mkdir -m 0700 "$dir/state"

  local pgw sec
  pgw="$(fresh)"
  sec="$(fresh)"

  # ContextForge's directory: it reads it, the driver writes it. It starts
  # when the driver writes `ready` (tests/agent-gateways/wait.sh).
  docker volume create "${LABELS[@]:2}" "$V" >/dev/null
  docker run --rm "${RUN_ARGS[@]}" "${LABELS[@]}" --user 0 --entrypoint sh \
    -v "$V:/gateways/contextforge" "$image" -c '
      chown 0:10001 /gateways/contextforge
      chmod 2750 /gateways/contextforge
      cp /usr/src/sts/tests/agent-gateways/wait.sh /gateways/contextforge/
      chmod 0750 /gateways/contextforge/wait.sh'

  say "starting postgres"
  docker network create "${LABELS[@]:2}" "$NET" >/dev/null
  docker volume create "${LABELS[@]:2}" "$CA" >/dev/null
  docker run -d "${RUN_ARGS[@]}" "${LABELS[@]}" --name "$DB" \
    --network "$NET" --network-alias postgres --hostname postgres \
    -e POSTGRES_USER=sts -e POSTGRES_DB=sts \
    -e STS_POSTGRES_PASSWORD="$pgw$pgw" -e STS_DB_APP_USER=sts_app \
    -e STS_DB_APP_PASSWORD="$pgw" -e POSTGRES_TLS_PUBLIC_DIR=/run/sts-db-ca \
    -v "$CA:/run/sts-db-ca" \
    -v "$REPO/postgres/db-secrets.sh:/usr/local/bin/db-secrets.sh:ro" \
    -v "$REPO/postgres/generate-tls.sh:/usr/local/bin/generate-tls.sh:ro" \
    -v "$REPO/postgres/require-tls.sh:/docker-entrypoint-initdb.d/00-require-tls.sh:ro" \
    -v "$REPO/postgres/apply-schema.sh:/docker-entrypoint-initdb.d/10-apply-schema.sh:ro" \
    -v "$REPO/postgres/schema.sql:/usr/local/share/sts/schema.sql:ro" \
    "$POSTGRES_IMAGE" bash -c '. /usr/local/bin/db-secrets.sh &&
      /usr/local/bin/generate-tls.sh &&
      exec docker-entrypoint.sh postgres -c ssl=on \
        -c ssl_cert_file=/var/lib/postgresql/tls/server.crt \
        -c ssl_key_file=/var/lib/postgresql/tls/server.key' >/dev/null
  # Ready when it answers on TCP: while it is initialized it has the socket
  # only.
  local i
  for i in $(seq 120); do
    if docker exec "$DB" pg_isready -h postgres -U sts -d sts \
         >/dev/null 2>&1; then
      break
    fi
    [ "$i" = 120 ] && { docker logs --tail 20 "$DB"; die "postgres did not start"; }
    sleep 1
  done

  say "starting Iya-STS, in product mode, on https://localhost:$PORT"
  local base="https://localhost:$PORT"
  # The key and the database password are local secrets (a file, a URL),
  # which product mode accepts only when told to: a deployment names a
  # secret store (docs/v1.3.x/encryption-at-rest.md). The audit waiver is
  # this machine's, which has no SIEM; a deployment leaves it off.
  docker create "${RUN_ARGS[@]}" "${LABELS[@]}" \
    --label "iya-cf-demo.state=$dir" --name "$N" --network "$NET" \
    -p "$BIND:$PORT:$PORT" \
    -p "$BIND:$ASSISTANT_PORT:$IN_ASSISTANT" \
    -p "$BIND:$COMPANION_PORT:$IN_COMPANION" \
    -p "$BIND:$MAILPIT_PORT:$IN_MAILPIT" \
    -p "$BIND:$GATEWAY_PORT:$IN_GATEWAY" \
    -v "$CA:/run/secrets/database-ca:ro" -v "$dir/mailtls:/run/secrets/mail:ro" \
    -v "$dir/kek/sts-kek:/run/secrets/sts-kek:ro" \
    -e STS_MODE=product -e STS_KEYS_KEK_PROVIDER=file \
    -e STS_SECRETS_ALLOW_LOCAL_SECRETS=true \
    -e STS_PERSISTENCE_MODE=postgres \
    -e STS_DATABASE_URL="postgres://sts_app:$pgw@postgres:5432/sts?sslmode=verify-full" \
    -e STS_DATABASE_TLS_CA_FILE=/run/secrets/database-ca/postgres.crt \
    -e CONFIG_FILE=./env/test.js -e STS_PORT="$PORT" \
    -e STS_PUBLIC_BASE_URL="$base" \
    -e KRB5_KRBTGT_PASSWORD="$(fresh)" -e KRB5_SERVICE_PASSWORD="$(fresh)" \
    -e AUDIT_EXPORT_ALLOW_NONE=true \
    -e STS_SECURITY_OUTBOUND_ALLOWED_HOSTS=localhost,127.0.0.1,postgres \
    -e STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT=false \
    -e STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS=false \
    -e STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR=false \
    -e STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION=false \
    -e ADMIN_API_CLIENT_SECRET="$sec" -e STS_ADMIN_API_CLIENT_SECRET="$sec" \
    "$image" node server.js >/dev/null
  docker start "$N" >/dev/null

  say "starting the companion, Mailpit and ContextForge"
  docker run -d "${RUN_ARGS[@]}" "${LABELS[@]}" --name "$C" \
    --network "container:$N" -e COMPANION_STS_URL="$base" \
    -e COMPANION_PORT="$IN_COMPANION" \
    -e COMPANION_PUBLIC_URL="http://localhost:$COMPANION_PORT" \
    -e COMPANION_KRB5_SERVICE_PORT=off \
    -e COMPANION_AGENT_ORIGINS="http://localhost:$IN_GATEWAY" \
    "$COMPANION_IMAGE" >/dev/null
  # The relay needs TLS, as every relay this service sends through. Its page
  # listens on every address of the namespace, so that it can be published;
  # the relay itself only on the loopback the service reaches it on. The
  # realm names it by address: `localhost` is ::1 first in the service, and
  # the relay is on 127.0.0.1, which its certificate names too.
  local MAIL_KEY_FILE=/tls/mail.key
  docker run -d "${RUN_ARGS[@]}" "${LABELS[@]}" --name "$M" \
    --network "container:$N" -v "$dir/mailtls:/tls:ro" \
    -e MP_UI_BIND_ADDR="0.0.0.0:$IN_MAILPIT" \
    -e MP_SMTP_BIND_ADDR=127.0.0.1:1025 -e MP_SMTP_TLS_CERT=/tls/mail.crt \
    -e MP_SMTP_TLS_KEY="$MAIL_KEY_FILE" -e MP_SMTP_REQUIRE_STARTTLS=true \
    -e MP_DISABLE_VERSION_CHECK=true "$MAILPIT_IMAGE" >/dev/null
  # It waits for the configuration the driver writes, then starts.
  docker run -d "${RUN_ARGS[@]}" "${LABELS[@]}" --name "$G" \
    --network "container:$N" -v "$V:/gateway:ro" --entrypoint sh \
    "$CF_IMAGE" /gateway/wait.sh ./docker-entrypoint.sh >/dev/null

  say "building the tutorial's world (several minutes)"
  # The driver's files come from this checkout, so an image built from an
  # older one still plays this world.
  docker run -d "${RUN_ARGS[@]}" "${LABELS[@]}" --name "$D" --user 0 \
    --network "container:$N" --entrypoint sh \
    -v "$V:/run/agent-gateways/contextforge" -v "$dir/state:/state" \
    -v "$HERE/contextforge_demo.js:/usr/src/sts/tests/agent-gateways/contextforge_demo.js:ro" \
    -v "$HERE/agentgateway-demo-run.sh:/usr/src/sts/tests/agent-gateways/agentgateway-demo-run.sh:ro" \
    -v "$REPO/tests/protocol/agent_e2e_tutorial_world.js:/usr/src/sts/tests/protocol/agent_e2e_tutorial_world.js:ro" \
    -v "$REPO/tests/protocol/agent_e2e_world.js:/usr/src/sts/tests/protocol/agent_e2e_world.js:ro" \
    -v "$REPO/tests/protocol/agent_e2e_gateways.js:/usr/src/sts/tests/protocol/agent_e2e_gateways.js:ro" \
    -e DEMO_DRIVER=/usr/src/sts/tests/agent-gateways/contextforge_demo.js \
    -e DEMO_BASE_URL="$base" -e ADMIN_API_CLIENT_SECRET="$sec" \
    -e STS_ADMIN_API_CLIENT_SECRET="$sec" \
    -e STS_COMPANION_URL="http://localhost:$IN_COMPANION" \
    -e AGENT_GATEWAYS_DIR=/run/agent-gateways \
    -e AGENT_GATEWAY_CONTEXTFORGE_URL="http://localhost:$IN_GATEWAY" \
    -e AGENT_GATEWAY_CALLBACK_HOST=localhost \
    -e MAILPIT_API_URL="http://localhost:$IN_MAILPIT" \
    -e MAILPIT_SMTP_HOST=127.0.0.1 -e MAILPIT_SMTP_PORT=1025 \
    -e MAILPIT_CA_FILE=/run/secrets/mail/mail.crt \
    -e DEMO_ASSISTANT_URL="http://localhost:$ASSISTANT_PORT" \
    -e DEMO_ASSISTANT_INNER_PORT="$IN_ASSISTANT" \
    -e DEMO_COMPANION_URL="http://localhost:$COMPANION_PORT" \
    -e DEMO_MAILPIT_URL="http://localhost:$MAILPIT_PORT" \
    -e DEMO_GATEWAY_URL="http://localhost:$GATEWAY_PORT" \
    "$image" /usr/src/sts/tests/agent-gateways/agentgateway-demo-run.sh \
    >/dev/null

  local waited=0
  while [ ! -f "$dir/state/instructions.txt" ]; do
    if [ -f "$dir/state/failed" ]; then
      cat "$dir/state/failed" >&2
      die "the world could not be set up"
    fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$D" 2>/dev/null)" \
         != true ]; then
      docker logs --tail 40 "$D" >&2 2>&1 || true
      die "the driver stopped"
    fi
    if [ "$waited" -ge "$TIMEOUT" ]; then
      docker logs --tail 40 "$D" >&2 2>&1 || true
      die "no world after $TIMEOUT s"
    fi
    sleep 5
    waited=$((waited + 5))
  done
  trap - EXIT
  echo
  cat "$dir/state/instructions.txt"
}

# A failed `up` says where to look and takes everything away, unless asked to
# keep it.
fail() {
  local dir="$1"
  if [ -n "${DEMO_KEEP_ON_FAILURE:-}" ]; then
    say "up failed; everything is left in place (DEMO_KEEP_ON_FAILURE)."
    say "look with: docker logs $D (or $N, $C, $G); then: $0 down"
    return
  fi
  say "up failed; the last lines of each container:"
  local x
  for x in "$D" "$N" "$C" "$G"; do
    if docker inspect "$x" >/dev/null 2>&1; then
      echo "--- $x" >&2
      docker logs --tail 15 "$x" 2>&1 | cut -c1-400 >&2 || true
    fi
  done
  down
  # A run that failed before its container was made has no label to find
  # its directory by.
  case "$(basename "$dir")" in
    iya-cf-demo.*) rm -rf "$dir" ;;
  esac
}

main() {
  case "${1:-}" in
    up) up ;;
    down) down "${2:-}" ;;
    status) status ;;
    *) echo "usage: $0 up | status | down [--images]" >&2; exit 2 ;;
  esac
}

# On one line, so that bash has read all it will run before it starts: an
# `up` takes minutes, and a checkout that changes under a running script
# would otherwise have it read on in the middle of a line.
main "$@"; exit $?
