#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: docker-npm-test.sh
#
# ---------------------------------------------------------------------------
# `npm test`, IN THE TESTS IMAGE (#50, 2026-09-16).
#
# Since part of this service is TypeScript, and TypeScript is compiled only
# inside an image build (issue #50), the in-process suite cannot run on a
# checkout — `tests/run.js` refuses there and says so. This builds the tests
# image from this tree (`tests/Dockerfile`, which compiles it) and runs
# `npm test` in a throwaway container of it. Arguments go to `tests/run.js`:
#
#   ./docker-npm-test.sh                       every in-process test
#   ./docker-npm-test.sh --only=typecheck      the files whose name matches
#
# The image is tagged for this script alone, so it never replaces the one
# `./run-tests.sh` builds, and no compose project is involved: nothing
# listens, nothing is left running, and nothing is written to the host.
# ---------------------------------------------------------------------------
set -euo pipefail

cd "$(dirname "$0")"

# Under Cygwin (#512), the shim that takes the CR off what docker.exe prints;
# nothing on Linux. See its header.
# shellcheck source=tests/tools/host-platform.sh
. tests/tools/host-platform.sh

TAG="${STS_NPM_TEST_IMAGE:-iya-sts-npm-test:local}"

echo "docker-npm-test.sh: building ${TAG} from tests/Dockerfile"
# The test corpora are a PRIVATE image on ghcr.io (#253); a missing login is
# said in a sentence rather than as a pull error.
tests/tools/corpora-preflight.sh
# Every FROM from the ghcr.io mirror, as docker-compose-run-tests.yml's
# x-mirror-contexts does for a build compose runs (.github/image-mirror.txt).
# And the Maven drivers' deps image when ghcr.io has it for these poms
# (#2264): its build arg and named context, or nothing, and the Maven stages
# resolve online with backoff. And each apt and npm stage's image the same
# way (tests/tools/dependency-images.sh), or its stage runs in-line.
# shellcheck disable=SC2046
docker build $(tests/tools/mirror-contexts.sh) \
  $(tests/tools/maven-deps.sh build-flags) \
  $(tests/tools/dependency-images.sh all build-flags tests/Dockerfile) \
  -f tests/Dockerfile -t "${TAG}" .

echo "docker-npm-test.sh: npm test $*"
exec docker run --rm "${TAG}" npm test -- "$@"
