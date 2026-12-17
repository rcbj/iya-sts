#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: tests/tools/maven-deps.sh
#
# ---------------------------------------------------------------------------
# THE MAVEN DRIVERS' DEPENDENCY IMAGE ON 1.1.x: ITS TAG, WHETHER IT EXISTS,
# AND HOW A BUILD TAKES IT (#2264 on develop, 2026-11-30; ported to 1.1.x
# 2026-12-17, when Maven Central answered GitHub's runners 429 for twenty
# minutes and every 1.1.x pull request's `build` and `openapi-breaking` jobs
# failed in the two Maven stages).
#
#   maven-deps.sh inputs        the text the tag hashes, one input a line
#   maven-deps.sh hash          the tag: sha256 of `inputs`
#   maven-deps.sh ref           <IMAGE_MIRROR>/maven-deps:<hash>
#   maven-deps.sh present       exit 0 when that image is in the local image
#                               store or on the registry
#   maven-deps.sh build-flags   `docker build` flags taking it (an arg and a
#                               named context), or nothing when it is absent
#   maven-deps.sh compose-env   the same as NAME=value lines for compose
#
# 1.1.x READS DEVELOP'S IMAGE AND NEVER BUILDS ONE. develop's copy of this
# script names its image by a sha256 over its THREE drivers' pom.xml and
# jars.sha256 (jscep, Keycloak UMA, WSS4J), the dependency plugin's version
# and the Maven image's tag; develop's .github/workflows/maven-deps.yml
# publishes it. 1.1.x has no wss4j-driver, so hashing only its own files
# would name an image nobody publishes. Instead the two WSS4J lines are
# held below as develop's VALUES (WSS4J_INPUTS), and every other line is
# still computed from THIS tree. While 1.1.x's two drivers, its plugin
# version and its Maven tag are what develop's were when that image was
# published, the hash is develop's and the image exists, and it holds every
# jar these two drivers need (develop built it from the same two poms and
# checked them against the same jars.sha256). When any of them changes
# here, the hash names no image, `present` says so, and the Maven stages
# resolve online with tests/tools/maven-resolve.sh's retry and backoff —
# exactly what develop does in the window before its workflow pushes.
# A newer develop image does not move 1.1.x: an image on the mirror is
# never deleted, so the one this hash names stays there.
#
# So there is no `build` or `publish` here, no tests/tools/maven-deps/
# Dockerfile and no workflow: an image built from this tree would be filed
# under a hash that claims WSS4J inputs it never resolved. If 1.1.x ever
# needs an image of its own (a pom changed here and Central is refusing),
# it is develop's tests/tools/maven-deps/Dockerfile with the WSS4J driver
# taken out, keyed by a hash WITHOUT WSS4J_INPUTS, and this file changes to
# match.
#
# A routine build makes ZERO requests to Maven Central: the image for the
# tree's hash exists, so the Maven stages run `mvn -o`. The probe that
# decides is one manifest request against ghcr.io (or none, for an image in
# the local store); without a login it fails, and the build goes online —
# slower, never broken. tests/maven_deps_image.js recomputes the hash from
# the same files and fails on a disagreement.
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
DRIVERS="jscep-driver keycloak-uma-driver"
# develop's tests/tools/wss4j-driver/pom.xml and jars.sha256 as sha256sum
# printed them when develop's image
# ghcr.io/rcbj/iya-sts/mirror/maven-deps:e18a0d91e8f25ae9014e5009a4f1ed9bbcc5af742f5022976dc6d535a760ee26
# was published (develop's 306ed0d6a, unchanged at d878748f9). Values, not
# files: there is no WSS4J driver on this branch. See the header.
WSS4J_INPUTS="fad9627990f8ee94d4274a26a9ab61ab49500d35ac8d81ea4d0176e27f09ac2a  tests/tools/wss4j-driver/pom.xml
cb01bc785649df334d5c88b01e7f55fe20fcfa5ac377f684b0bfa68d6b5dce24  tests/tools/wss4j-driver/jars.sha256"
# The arg value and the named context's name tests/Dockerfile selects.
CONTEXT_NAME="maven-deps"

fail()
{
  echo "maven-deps: $*" >&2
  exit 1
}

# The Maven image's tag: the FROM of each of tests/Dockerfile's two Maven
# stages, which must be one tag.
mavenImage()
{
  local tags
  tags="$(sed -n -E \
    's/^FROM[[:space:]]+(maven:[^[:space:]]+)[[:space:]]+AS[[:space:]]+(enroll-java|uma-java)[[:space:]]*$/\1/p' \
    tests/Dockerfile | sort -u)"
  if [ -z "${tags}" ] || [ "$(echo "${tags}" | wc -l)" -ne 1 ];
  then
    fail "tests/Dockerfile's Maven stages must name ONE maven image; found: ${tags:-none}"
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
  # develop's third driver, as values (the header).
  echo "${WSS4J_INPUTS}"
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
  *)
    echo "usage: $0 inputs|hash|ref|present|build-flags|compose-env" >&2
    exit 2
    ;;
esac
