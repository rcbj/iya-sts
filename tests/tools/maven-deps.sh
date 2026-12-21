#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: tests/tools/maven-deps.sh
#
# ---------------------------------------------------------------------------
# THE MAVEN DRIVERS' DEPENDENCY IMAGE: ITS TAG, WHETHER IT EXISTS, AND HOW A
# BUILD TAKES IT (#2264, 2026-11-30).
#
#   maven-deps.sh inputs        the text the tag hashes, one input a line
#   maven-deps.sh hash          the tag: sha256 of `inputs`
#   maven-deps.sh ref           <IMAGE_MIRROR>/maven-deps:<hash>
#   maven-deps.sh present       exit 0 when that image is in the local image
#                               store or on the registry
#   maven-deps.sh build-flags   `docker build` flags taking it (an arg and a
#                               named context), or nothing when it is absent
#   maven-deps.sh compose-env   the same as NAME=value lines for compose
#   maven-deps.sh build [--load|--push]
#                               build it (tests/tools/maven-deps/Dockerfile);
#                               --push is amd64 + arm64 and needs a
#                               docker-container builder and a login that can
#                               write packages
#   maven-deps.sh publish       `build --push` unless the tag is there already
#
# THE ONE PLACE THE TAG IS COMPUTED. .github/workflows/maven-deps.yml
# publishes under it, ./run-tests.sh and ./run-coverage.sh (through
# tests/tools/compose.sh), docker-npm-test.sh (through
# tests/tools/mirror-contexts.sh) build against it, and
# tests/maven_deps_image.js recomputes it from the same files and fails on a
# disagreement. The inputs are everything that decides what /m2 must hold:
#
#   * each driver's pom.xml and jars.sha256 (what is resolved, and what it
#     must come out as);
#   * maven-dependency-plugin's version (tests/tools/maven-resolve.sh), which
#     is resolved too;
#   * the Maven image's tag (tests/Dockerfile's three Maven stages, which must
#     agree with each other and with the deps image's own FROM), since the
#     Maven version decides what the resolver asks for;
#   * LAYOUT, bumped by hand when how the image is made changes in a way the
#     files above do not show.
#
# A routine build makes ZERO requests to Maven Central: the image for the
# tree's hash exists, so the Maven stages run `mvn -o`. When it does not —
# a pull request that changes a pom, or the minutes between such a change
# landing and the workflow pushing — `build-flags` and `compose-env` say
# nothing that selects it, the stages mount an empty stage, and
# maven-resolve.sh resolves online with retry and backoff. The probe that
# decides is one manifest request against ghcr.io (or none, for an image in
# the local store); without a login it fails, and the build goes online —
# slower, never broken.
#
# IMAGE_MIRROR overrides the prefix, as everywhere else.
# ---------------------------------------------------------------------------
set -euo pipefail
# A failure inside $(...) stops the script too, so a refusal can never be
# followed by a tag computed without the input that was refused.
shopt -s inherit_errexit

cd "$(dirname "$0")/../.."

IMAGE_MIRROR="${IMAGE_MIRROR:-ghcr.io/rcbj/iya-sts/mirror}"
LAYOUT=1
DRIVERS="jscep-driver keycloak-uma-driver wss4j-driver"
# The arg value and the named context's name tests/Dockerfile selects.
CONTEXT_NAME="maven-deps"
DEPS_DOCKERFILE="tests/tools/maven-deps/Dockerfile"

fail()
{
  echo "maven-deps: $*" >&2
  exit 1
}

# The Maven image's tag: the FROM of each of tests/Dockerfile's three Maven
# stages, which must be one tag, and the deps image's own FROM, which must be
# it too.
mavenImage()
{
  local tags deps
  tags="$(sed -n -E \
    's/^FROM[[:space:]]+(maven:[^[:space:]]+)[[:space:]]+AS[[:space:]]+(enroll-java|uma-java|wss4j-java)[[:space:]]*$/\1/p' \
    tests/Dockerfile | sort -u)"
  if [ -z "${tags}" ] || [ "$(echo "${tags}" | wc -l)" -ne 1 ];
  then
    fail "tests/Dockerfile's Maven stages must name ONE maven image; found: ${tags:-none}"
  fi
  deps="$(sed -n -E \
    's/^FROM[[:space:]]+(--[^[:space:]]+[[:space:]]+)*(maven:[^[:space:]]+)[[:space:]]+AS[[:space:]]+resolve[[:space:]]*$/\2/p' \
    "${DEPS_DOCKERFILE}")"
  if [ "${deps}" != "${tags}" ];
  then
    fail "${DEPS_DOCKERFILE} builds FROM '${deps}', tests/Dockerfile from '${tags}'"
  fi
  echo "${tags}"
}

pluginVersion()
{
  local v
  v="$(sed -n -E 's/^DEPENDENCY_PLUGIN_VERSION=([0-9][^[:space:]]*)$/\1/p' \
    tests/tools/maven-resolve.sh)"
  if [ -z "${v}" ];
  then
    fail "tests/tools/maven-resolve.sh names no DEPENDENCY_PLUGIN_VERSION"
  fi
  echo "${v}"
}

inputs()
{
  # Assigned before use: a failure inside `echo "$(...)"` would not stop the
  # script under `set -e`, and a tag would be printed over a refusal.
  local d f image plugin
  image="$(mavenImage)"
  plugin="$(pluginVersion)"
  echo "iya-sts maven-deps layout ${LAYOUT}"
  echo "maven-image ${image}"
  echo "dependency-plugin ${plugin}"
  for d in ${DRIVERS};
  do
    for f in pom.xml jars.sha256;
    do
      sha256sum "tests/tools/${d}/${f}"
    done
  done
}

tagHash()
{
  local text
  text="$(inputs)"
  printf '%s\n' "${text}" | sha256sum | cut -d' ' -f1
}

ref()
{
  echo "${IMAGE_MIRROR}/maven-deps:$(tagHash)"
}

present()
{
  local r
  r="$(ref)"
  if docker image inspect "${r}" >/dev/null 2>&1;
  then
    return 0
  fi
  timeout 60 docker buildx imagetools inspect "${r}" >/dev/null 2>&1
}

buildFlags()
{
  local r
  r="$(ref)"
  if present;
  then
    echo "maven-deps: ${r} is there; the Maven stages build offline." >&2
    echo "--build-arg STS_MAVEN_DEPS=${CONTEXT_NAME}" \
         "--build-context ${CONTEXT_NAME}=docker-image://${r}"
    return 0
  fi
  echo "maven-deps: ${r} is not there (or not readable); the Maven" \
       "stages resolve from Maven Central, with retry and backoff." >&2
  echo ""
}

composeEnv()
{
  local h
  h="$(tagHash)"
  echo "STS_MAVEN_DEPS_TAG=${h}"
  if present;
  then
    echo "maven-deps: ${IMAGE_MIRROR}/maven-deps:${h} is there; the Maven" \
         "stages build offline." >&2
    echo "STS_MAVEN_DEPS=${CONTEXT_NAME}"
    return 0
  fi
  echo "maven-deps: ${IMAGE_MIRROR}/maven-deps:${h} is not there (or not" \
       "readable); the Maven stages resolve from Maven Central, with retry" \
       "and backoff." >&2
  echo "STS_MAVEN_DEPS=maven-deps-none"
}

build()
{
  local how="${1:---load}" r image
  r="$(ref)"
  image="$(mavenImage)"
  local flags=(-f "${DEPS_DOCKERFILE}" -t "${r}"
    --build-context "${image}=docker-image://${IMAGE_MIRROR}/${image}"
    --label "net.iyasec.sts.maven-deps.inputs=$(tagHash)")
  case "${how}" in
    --load)
      docker buildx build "${flags[@]}" --load .
      ;;
    --push)
      docker buildx build "${flags[@]}" \
        --platform linux/amd64,linux/arm64 --push .
      ;;
    *)
      fail "build takes --load or --push, not ${how}"
      ;;
  esac
  echo "maven-deps: built ${r} (${how#--})." >&2
}

publish()
{
  local r
  r="$(ref)"
  if timeout 60 docker buildx imagetools inspect "${r}" >/dev/null 2>&1;
  then
    echo "maven-deps: present on the registry: ${r}" >&2
    return 0
  fi
  echo "maven-deps: absent; building and pushing ${r}" >&2
  build --push
}

case "${1:-}" in
  inputs)
    inputs
    ;;
  hash)
    tagHash
    ;;
  ref)
    ref
    ;;
  present)
    present
    ;;
  build-flags)
    buildFlags
    ;;
  compose-env)
    composeEnv
    ;;
  build)
    build "${2:---load}"
    ;;
  publish)
    publish
    ;;
  *)
    echo "usage: $0 inputs|hash|ref|present|build-flags|compose-env|build [--load|--push]|publish" >&2
    exit 2
    ;;
esac
