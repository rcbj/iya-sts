#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: tests/tools/apt-images.sh
#
# ---------------------------------------------------------------------------
# THE apt STAGES AS IMAGES ON THE ghcr.io MIRROR: THEIR TAGS, WHETHER THEY
# EXIST, AND HOW A BUILD TAKES THEM (2026-12-09).
#
#   apt-images.sh list                  the names in .github/apt-images.txt
#   apt-images.sh inputs NAME           the text NAME's tag hashes
#   apt-images.sh hash NAME             the tag: sha256 of `inputs`
#   apt-images.sh ref NAME              <IMAGE_MIRROR>/apt/NAME:<hash>
#   apt-images.sh present NAME          exit 0 when that image is in the
#                                       local image store or on the registry
#   apt-images.sh build-flags DOCKERFILE
#                                       `docker build` flags taking every
#                                       image of that Dockerfile that is
#                                       there (an arg and a named context
#                                       each), nothing for one that is not
#   apt-images.sh compose-env           the same as NAME=value lines for
#                                       docker-compose-run-tests.yml, every
#                                       image
#   apt-images.sh build NAME [--load|--push]
#                                       build the `-apt` stage (linux/amd64)
#   apt-images.sh publish [NAME...]     `build --push` of each (default:
#                                       all, top to bottom) whose tag is not
#                                       there already
#
# CI's builds failed whenever archive.ubuntu.com, security.ubuntu.com or
# deb.debian.org was mid-sync ("File has unexpected size … Mirror sync in
# progress?", a 404 for a .deb the index still named). Every apt install a
# test-stack Dockerfile runs is therefore in a `-apt` stage of its own
# (.github/apt-images.txt lists them), and that stage's RESULT is an image on
# the private mirror. THE ONE PLACE THE TAG IS COMPUTED IS HERE:
# .github/workflows/apt-images.yml publishes under it, ./run-tests.sh and
# ./run-coverage.sh (through tests/tools/compose.sh, aptImagesEnv()),
# docker-npm-test.sh and tests/tools/oasdiff-gate.sh build against it, and
# tests/apt_images.js recomputes it. The inputs are everything that decides
# what the stage installs:
#
#   * the `-apt` stage's own text, comment and blank lines dropped (Docker
#     drops them too), so the package list, the apt options and the order;
#   * the text of every stage it depends on, and every file those copy
#     (the manifest's last column), for the one stage that installs what
#     another stage's build found it links (tests-runner);
#   * the DIGEST of each such stage's base image on the mirror, so the
#     weekly refresh of a moving tag (ubuntu:latest) gives a new tag rather
#     than an image built on a base the in-line build no longer has;
#   * the platform (linux/amd64: the runners, the tests image's certmonger
#     .deb and Chrome are amd64), and LAYOUT, bumped by hand when how the
#     image is made changes in a way the above does not show.
#
# The digest is the one input that needs the registry, so without a login
# (or with ghcr.io down) no tag can be computed: `build-flags` and
# `compose-env` then select nothing and the stages install in-line — slower
# and exposed to the apt mirrors again, never broken. The same is true of a
# tag that is not there yet: a pull request that changes a package list, or
# the minutes between a change landing (or the mirror refreshing a base) and
# the workflow pushing the image.
#
# An image here is the BASE OF A STAGE, not something mounted into one, so
# it carries no label and no attestation: either would reach the config of
# every image built FROM it, the service's included. IMAGE_MIRROR overrides
# the prefix, as everywhere else.
# ---------------------------------------------------------------------------
set -euo pipefail
# A failure inside $(...) stops the script too, so a refusal can never be
# followed by a tag computed without the input that was refused.
shopt -s inherit_errexit

cd "$(dirname "$0")/../.."

IMAGE_MIRROR="${IMAGE_MIRROR:-ghcr.io/rcbj/iya-sts/mirror}"
LAYOUT=1
PLATFORM="linux/amd64"
MANIFEST=".github/apt-images.txt"
MIRROR_LIST=".github/image-mirror.txt"

# Base digests looked up once per invocation, in files, because every
# $(...) is a subshell and a variable set in one is gone in the next.
if [ -z "${APT_IMAGES_CACHE:-}" ];
then
  APT_IMAGES_CACHE="$(mktemp -d)"
  export APT_IMAGES_CACHE
  trap 'rm -rf "${APT_IMAGES_CACHE}"' EXIT
fi

fail()
{
  echo "apt-images: $*" >&2
  exit 1
}

# The manifest's lines for NAME, or every line: name dockerfile context
# stage deps.
entries()
{
  awk '$1 !~ /^#/ && NF == 5 { print }' "${MANIFEST}"
}

entry()
{
  local line
  line="$(entries | awk -v n="$1" '$1 == n { print }')"
  if [ -z "${line}" ];
  then
    fail "no image called '$1' in ${MANIFEST}"
  fi
  echo "${line}"
}

field()
{
  local n="$2"
  echo "$1" | awk -v n="${n}" '{ print $n }'
}

argName()
{
  echo "STS_APT_$(echo "$1" | tr 'a-z-' 'A-Z_')"
}

# A stage's lines, from its FROM to the line before the next FROM, without
# comment or blank lines and without trailing blanks. Refuses a stage that
# is not there, or is there twice.
stageText()
{
  local dockerfile="$1" stage="$2" text count
  count="$(grep -c -i -E "^FROM[[:space:]].*[[:space:]]AS[[:space:]]+${stage}[[:space:]]*$" \
    "${dockerfile}" || true)"
  if [ "${count}" != "1" ];
  then
    fail "${dockerfile} has ${count} stages called ${stage}, not one"
  fi
  text="$(awk -v s="${stage}" '
    BEGIN { re = "^[Ff][Rr][Oo][Mm][ \t].*[ \t][Aa][Ss][ \t]+" s "[ \t]*$" }
    /^[Ff][Rr][Oo][Mm][ \t]/ { inside = ($0 ~ re) }
    inside && $0 !~ /^[ \t]*#/ && $0 !~ /^[ \t]*$/ {
      sub(/[ \t]+$/, ""); print
    }' "${dockerfile}")"
  echo "${text}"
}

# The FROM of a stage's text.
stageBase()
{
  echo "$1" | head -1 | awk '{
    for (i = 2; i <= NF; i++) { if ($i !~ /^--/) { print $i; exit } } }'
}

# The mirror path of an upstream reference, or nothing.
mirrorPath()
{
  awk -v r="$1" '$1 !~ /^#/ && $1 == r { print $2; exit }' "${MIRROR_LIST}"
}

# The digest of a base image as the mirror holds it now: the sha256 of its
# manifest (list), which is what `@sha256:` names. APT_IMAGES_BASE_DIGEST
# replaces every lookup, for tests/apt_images.js, which has no registry.
baseDigest()
{
  local ref="$1" path cache digest
  if [ -n "${APT_IMAGES_BASE_DIGEST:-}" ];
  then
    echo "${APT_IMAGES_BASE_DIGEST}"
    return 0
  fi
  path="$(mirrorPath "${ref}")"
  if [ -z "${path}" ];
  then
    fail "${ref} is not in ${MIRROR_LIST}; add it there first"
  fi
  cache="${APT_IMAGES_CACHE}/$(echo "${ref}" | tr '/:@' '___')"
  if [ -s "${cache}" ];
  then
    cat "${cache}"
    return 0
  fi
  digest="$(timeout 60 docker buildx imagetools inspect --raw \
    "${IMAGE_MIRROR}/${path}" | sha256sum | cut -d' ' -f1)"
  # The sha256 of nothing: the lookup printed nothing (and a pipeline's
  # status is its last command's, so it did not stop us).
  if [ "${digest}" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ];
  then
    fail "cannot read ${IMAGE_MIRROR}/${path} (no login, or not mirrored)"
  fi
  echo "sha256:${digest}" > "${cache}"
  echo "sha256:${digest}"
}

inputs()
{
  # Assigned before use: a failure inside `echo "$(...)"` would not stop
  # the script under `set -e`, and a tag would be printed over a refusal.
  local line name dockerfile stage deps text base dep kind value digest
  local copied
  line="$(entry "$1")"
  name="$(field "${line}" 1)"
  dockerfile="$(field "${line}" 2)"
  stage="$(field "${line}" 4)"
  deps="$(field "${line}" 5)"
  echo "iya-sts apt-image layout ${LAYOUT}"
  echo "name ${name}"
  echo "dockerfile ${dockerfile}"
  echo "platform ${PLATFORM}"
  for dep in "stage:${stage}" $(echo "${deps}" | tr ',' ' ');
  do
    kind="${dep%%:*}"
    value="${dep#*:}"
    case "${kind}" in
      -)
        ;;
      stage)
        text="$(stageText "${dockerfile}" "${value}")"
        # Nothing from the context except what the manifest names.
        copied="$(echo "${text}" | grep -i -E '^(COPY|ADD)[[:space:]]' |
          grep -v -i -E '^COPY[[:space:]]+--from=' || true)"
        if [ -n "${copied}" ] && [ "${value}" = "${stage}" ];
        then
          fail "${dockerfile}'s ${stage} copies from the build context: ${copied}"
        fi
        base="$(stageBase "${text}")"
        if [ -n "$(mirrorPath "${base}")" ];
        then
          digest="$(baseDigest "${base}")"
          echo "base ${value} ${base} ${digest}"
        fi
        echo "--- stage ${value}"
        echo "${text}"
        ;;
      file)
        if [ ! -f "${value}" ];
        then
          fail "${value}, which ${name} depends on, is not here"
        fi
        sha256sum "${value}"
        ;;
      *)
        fail "${name}: '${dep}' is neither stage:<name> nor file:<path>"
        ;;
    esac
  done
}

tagHash()
{
  local text
  text="$(inputs "$1")"
  printf '%s\n' "${text}" | sha256sum | cut -d' ' -f1
}

ref()
{
  local h
  h="$(tagHash "$1")"
  echo "${IMAGE_MIRROR}/apt/$1:${h}"
}

present()
{
  local r
  r="$(ref "$1")"
  if docker image inspect "${r}" >/dev/null 2>&1;
  then
    return 0
  fi
  timeout 60 docker buildx imagetools inspect "${r}" >/dev/null 2>&1
}

# The images are amd64 only; a machine of another architecture builds
# in-line rather than through emulation.
amd64()
{
  [ "$(docker version -f '{{.Server.Arch}}' 2>/dev/null)" = "amd64" ]
}

buildFlags()
{
  local dockerfile="$1" name r flags=()
  if ! amd64;
  then
    echo "apt-images: not an amd64 docker; every apt stage installs" \
         "in-line." >&2
    echo ""
    return 0
  fi
  for name in $(entries | awk -v d="${dockerfile}" '$2 == d { print $1 }');
  do
    if r="$(ref "${name}" 2>/dev/null)" && present "${name}" 2>/dev/null;
    then
      echo "apt-images: ${name}: ${r}" >&2
      flags+=("--build-arg" "$(argName "${name}")=apt-${name}"
              "--build-context" "apt-${name}=docker-image://${r}")
    else
      echo "apt-images: ${name}: not there (or not readable); its stage" \
           "installs in-line." >&2
    fi
  done
  echo "${flags[*]:-}"
}

composeEnv()
{
  local line name stage arg h ok=1
  if ! amd64;
  then
    ok=0
  fi
  while read -r line;
  do
    name="$(field "${line}" 1)"
    stage="$(field "${line}" 4)"
    arg="$(argName "${name}")"
    if [ "${ok}" = "1" ] && h="$(tagHash "${name}" 2>/dev/null)" &&
       present "${name}" 2>/dev/null;
    then
      echo "apt-images: ${name}: ${IMAGE_MIRROR}/apt/${name}:${h}" >&2
      echo "${arg}_TAG=${h}"
      echo "${arg}=apt-${name}"
    else
      echo "apt-images: ${name}: not there (or not readable); its stage" \
           "installs in-line." >&2
      echo "${arg}_TAG=absent"
      echo "${arg}=${stage}"
    fi
  done <<< "$(entries)"
}

build()
{
  local name="$1" how="${2:---load}" line dockerfile context stage r text
  local base src path key flags=() extra
  line="$(entry "${name}")"
  dockerfile="$(field "${line}" 2)"
  context="$(field "${line}" 3)"
  stage="$(field "${line}" 4)"
  r="$(ref "${name}")"
  text="$(stageText "${dockerfile}" "${stage}")"
  base="$(stageBase "${text}")"
  # Every base from the mirror, and this stage's own AT THE DIGEST THE TAG
  # WAS COMPUTED OVER, so a refresh between the hash and the build cannot
  # publish an image under a tag that does not describe it.
  while read -r src path;
  do
    case "${src}" in
      ''|'#'*)
        continue
        ;;
    esac
    key="${src%:latest}"
    if [ "${src}" = "${base}" ];
    then
      flags+=("--build-context"
              "${key}=docker-image://${IMAGE_MIRROR}/${path%:*}@$(baseDigest "${base}")")
    else
      flags+=("--build-context" "${key}=docker-image://${IMAGE_MIRROR}/${path}")
    fi
  done < "${MIRROR_LIST}"
  # The stages it depends on, from their own images where those are there
  # (tests-runner's Samba and Heimdal builds run on their -apt images).
  # shellcheck disable=SC2207
  extra=($(buildFlags "${dockerfile}" 2>/dev/null))
  flags+=("${extra[@]}" -f "${dockerfile}" --target "${stage}"
          --platform "${PLATFORM}" --provenance=false --sbom=false
          -t "${r}")
  case "${how}" in
    --load)
      docker buildx build "${flags[@]}" --load "${context}"
      ;;
    --push)
      docker buildx build "${flags[@]}" --push "${context}"
      ;;
    *)
      fail "build takes --load or --push, not ${how}"
      ;;
  esac
  echo "apt-images: built ${r} (${how#--})." >&2
}

publish()
{
  local names name r failed=""
  if [ "$#" -gt 0 ];
  then
    names="$*"
  else
    names="$(entries | awk '{ print $1 }')"
  fi
  for name in ${names};
  do
    r="$(ref "${name}")"
    if timeout 60 docker buildx imagetools inspect "${r}" >/dev/null 2>&1;
    then
      echo "apt-images: present on the registry: ${r}" >&2
      continue
    fi
    echo "apt-images: absent; building and pushing ${r}" >&2
    # One image failing (an apt mirror mid-sync after every retry) does
    # not stop the others; the run still fails at the end.
    if ! build "${name}" --push;
    then
      failed="${failed} ${name}"
    fi
  done
  if [ -n "${failed}" ];
  then
    fail "not published:${failed}"
  fi
}

case "${1:-}" in
  list)
    entries | awk '{ print $1 }'
    ;;
  inputs)
    inputs "${2:?inputs NAME}"
    ;;
  hash)
    tagHash "${2:?hash NAME}"
    ;;
  ref)
    ref "${2:?ref NAME}"
    ;;
  present)
    present "${2:?present NAME}"
    ;;
  build-flags)
    buildFlags "${2:?build-flags DOCKERFILE}"
    ;;
  compose-env)
    composeEnv
    ;;
  build)
    build "${2:?build NAME}" "${3:---load}"
    ;;
  publish)
    shift
    publish "$@"
    ;;
  *)
    echo "usage: $0 list|inputs NAME|hash NAME|ref NAME|present NAME|build-flags DOCKERFILE|compose-env|build NAME [--load|--push]|publish [NAME...]" >&2
    exit 2
    ;;
esac
