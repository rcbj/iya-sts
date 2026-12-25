#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: tests/tools/dependency-images.sh
#
# ---------------------------------------------------------------------------
# THE DEPENDENCY STAGES AS IMAGES ON THE ghcr.io MIRROR: THEIR TAGS, WHETHER
# THEY EXIST, AND HOW A BUILD TAKES THEM (apt 2026-12-09, npm and fetch
# #2854 2026-12-17).
#
#   dependency-images.sh KIND list      the names in .github/KIND-images.txt
#   dependency-images.sh KIND inputs NAME
#                                       the text NAME's tag hashes
#   dependency-images.sh KIND hash NAME the tag: sha256 of `inputs`
#   dependency-images.sh KIND ref NAME  <IMAGE_MIRROR>/KIND/NAME:<hash>
#   dependency-images.sh KIND present NAME
#                                       exit 0 when that image is in the
#                                       local image store or on the registry
#   dependency-images.sh KIND build-flags DOCKERFILE
#                                       `docker build` flags taking every
#                                       image of that Dockerfile that is
#                                       there (an arg and a named context
#                                       each), nothing for one that is not
#   dependency-images.sh KIND action-inputs DOCKERFILE
#                                       the same as a GitHub Actions step's
#                                       outputs `build-args` and
#                                       `build-contexts`, one a line, for
#                                       docker/build-push-action (#2854:
#                                       build-container.yml's and
#                                       dependency-windows.yml's PEP builds)
#   dependency-images.sh KIND compose-env
#                                       the same as NAME=value lines for
#                                       docker-compose-run-tests.yml, every
#                                       image
#   dependency-images.sh KIND build NAME [--load|--push]
#                                       build the stage (linux/amd64)
#   dependency-images.sh KIND publish [NAME...]
#                                       `build --push` of each (default:
#                                       all, top to bottom) whose tag is not
#                                       there already
#
# KIND is `apt`, `npm` or `fetch`, or `all` (every kind, in that order) for
# `build-flags`, `action-inputs` and `compose-env`, which is what a
# launcher asks. `fetch`
# is the GENERIC kind: any download a build makes that is neither an apt
# install nor an npm one — a tarball held to its sha256, a Go or cargo
# build from a pinned commit, a hash-pinned pip venv, a pinned browser.
#
# CI's builds failed whenever an outside service did: an Ubuntu or Debian
# mirror mid-sync ("File has unexpected size … Mirror sync in progress?", a
# 404 for a .deb the index still named), the npm registry timing out, a 504
# from download.samba.org, the Go proxy dropping a stream. Every
# such fetch a test-stack Dockerfile runs is therefore in a stage of its own
# called `<something>-KIND` (.github/KIND-images.txt lists them), and that
# stage's RESULT is an image on the private mirror. THE ONE PLACE THE TAG IS
# COMPUTED IS HERE: .github/workflows/dependency-images.yml publishes under
# it, ./run-tests.sh and ./run-coverage.sh (through tests/tools/compose.sh,
# dependencyImagesEnv()), docker-npm-test.sh, tests/tools/oasdiff-gate.sh
# and tests/schema-validation/run.sh build against it, and
# tests/apt_images.js and tests/npm_images.js recompute it. The inputs are
# everything that decides what the stage holds:
#
#   * the stage's own text, comment and blank lines dropped (Docker drops
#     them too): the package list, the command and its flags, the order;
#   * the text of every stage it depends on, and every file those copy
#     (the manifest's last column): an npm stage built on an apt stage, so
#     that a native module is compiled on the base of the stage that loads
#     it (companion-build);
#   * the TAG of every image of another row it depends on (`<kind>:<name>`):
#     a fetch stage built FROM an apt stage's image (the Samba build on its
#     packages, the Python venvs on the runner's own Python), and the
#     runner's apt stage, which installs what the Samba and Heimdal builds
#     found they link. One line carries everything that image's tag does,
#     so a row never repeats another row's inputs;
#   * every file or directory the stage itself copies from the build
#     context, each of which the row must name (`file:`, `dir:`): an npm
#     stage's package.json and lockfile, so that its tag moves when the
#     lockfile does and at no other edit of the tree;
#   * a build argument the image is built with (`arg:`), for the one stage
#     whose content an argument decides (the service's optional SDKs);
#   * the DIGEST of each such stage's base image on the mirror, so the
#     weekly refresh of a moving tag (ubuntu:latest) gives a new tag rather
#     than an image built on a base the in-line build no longer has — and a
#     node image with another npm gives a new npm tag;
#   * the platform (linux/amd64: the runners, the tests image's certmonger
#     .deb and Chrome are amd64), the kind, and LAYOUT, bumped by hand when
#     how the image is made changes in a way the above does not show.
#
# The digest is the one input that needs the registry, so without a login
# (or with ghcr.io down) no tag can be computed: `build-flags` and
# `compose-env` then select nothing and the stages run in-line — slower and
# exposed to the outside services again, never broken. The same is true of
# a tag that is not there yet: a pull request that changes a package list
# or a lockfile, or the minutes between a change landing (or the mirror
# refreshing a base) and the workflow pushing the image.
#
# An image here is the BASE OF A STAGE, not something mounted into one, so
# it carries no label and no attestation: either would reach the config of
# every image built FROM it, the service's included. IMAGE_MIRROR overrides
# the prefix, as everywhere else.
#
# ONE SCRIPT FOR EVERY KIND, NOT ONE PER KIND (#2854): this was
# apt-images.sh until npm became the second kind and fetch the third, and
# everything it does —
# the hash, the probe, the arg and the named context, the publish of an
# absent tag — is the same for all three. What differs is the manifest, the
# stage suffix, the `STS_<KIND>_` prefix and the `<kind>-` context names,
# and all of them follow from KIND. An apt tag is what it was: the inputs
# of a row that copies nothing and names no `dir:` or `arg:` are unchanged.
# ---------------------------------------------------------------------------
set -euo pipefail
# A failure inside $(...) stops the script too, so a refusal can never be
# followed by a tag computed without the input that was refused.
shopt -s inherit_errexit

# This script by its absolute path, for `publish` to run itself on another
# kind's row: a process of its own, so that its refusals stop it (`set -e`
# does not hold inside a function called as an `if` condition).
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

cd "$(dirname "$0")/../.."

IMAGE_MIRROR="${IMAGE_MIRROR:-ghcr.io/rcbj/iya-sts/mirror}"
LAYOUT=1
PLATFORM="linux/amd64"
MIRROR_LIST=".github/image-mirror.txt"
# Apt first: an npm or fetch stage may be built on an apt stage's image.
# `publish` does not rely on the order — it publishes a row's `<kind>:<name>`
# images before the row — but `all` answers in it.
KINDS="apt npm fetch"

# Base digests looked up once per invocation, in files, because every
# $(...) is a subshell and a variable set in one is gone in the next.
if [ -z "${DEPENDENCY_IMAGES_CACHE:-}" ];
then
  DEPENDENCY_IMAGES_CACHE="$(mktemp -d)"
  export DEPENDENCY_IMAGES_CACHE
  trap 'rm -rf "${DEPENDENCY_IMAGES_CACHE}"' EXIT
fi

fail()
{
  echo "dependency-images: $*" >&2
  exit 1
}

manifest()
{
  echo ".github/${KIND}-images.txt"
}

# The manifest's lines for NAME, or every line: name dockerfile context
# stage deps.
entries()
{
  awk '$1 !~ /^#/ && NF == 5 { print }' "$(manifest)"
}

entry()
{
  local line
  line="$(entries | awk -v n="$1" '$1 == n { print }')"
  if [ -z "${line}" ];
  then
    fail "no image called '$1' in $(manifest)"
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
  echo "STS_$(echo "${KIND}" | tr 'a-z' 'A-Z')_$(echo "$1" |
    tr 'a-z-' 'A-Z_')"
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

# The FROM of a stage's text. awk reads the text to its end: bash writes it
# a line at a time, and a reader that stops at the first line (`head -1`, or
# awk's `exit`) now and then breaks the pipe under that write, which
# `pipefail` makes a failure with no message.
stageBase()
{
  echo "$1" | awk 'NR == 1 {
    for (i = 2; i <= NF; i++) { if ($i !~ /^--/) { print $i; break } } }'
}

# The paths a stage's text copies from the build context, one a line,
# relative to the repository root: each COPY or ADD without --from, its
# continuation lines joined, flags and the destination dropped, the context
# directory put in front, and `./` and a trailing `/` taken off.
contextSources()
{
  local text="$1" context="$2"
  echo "${text}" | awk -v ctx="${context}" '
    {
      line = $0
      while (line ~ /\\$/ && (getline more) > 0) {
        sub(/\\$/, "", line)
        line = line " " more
      }
      n = split(line, w, /[ \t]+/)
      if (toupper(w[1]) != "COPY" && toupper(w[1]) != "ADD") {
        next
      }
      if (line ~ /[ \t]--from=/) {
        next
      }
      count = 0
      for (i = 2; i <= n; i++) {
        if (w[i] != "" && w[i] !~ /^--/) {
          src[++count] = w[i]
        }
      }
      for (i = 1; i < count; i++) {
        p = src[i]
        sub(/^\.\//, "", p)
        sub(/\/$/, "", p)
        if (ctx != ".") {
          p = ctx "/" p
        }
        print p
      }
    }'
}

# A directory's files as the build context carries them, each with its
# sha256: what .dockerignore leaves out of every directory (`.git`,
# `.gitignore`, `node_modules`, and node-ldapjs's `.github`) is left out
# here too, so a checkout with a local install hashes as one without.
dirDigest()
{
  find "$1" \( -name .git -o -name .github -o -name node_modules \) \
       -prune -o -type f ! -name .gitignore -print0 |
    LC_ALL=C sort -z | xargs -0 -r sha256sum
}

# The mirror path of an upstream reference, or nothing.
mirrorPath()
{
  awk -v r="$1" '$1 !~ /^#/ && $1 == r { print $2; exit }' "${MIRROR_LIST}"
}

# The digest of a base image as the mirror holds it now: the sha256 of its
# manifest (list), which is what `@sha256:` names.
# DEPENDENCY_IMAGES_BASE_DIGEST replaces every lookup, for the in-process
# tests, which have no registry.
baseDigest()
{
  local ref="$1" path cache digest
  if [ -n "${DEPENDENCY_IMAGES_BASE_DIGEST:-}" ];
  then
    echo "${DEPENDENCY_IMAGES_BASE_DIGEST}"
    return 0
  fi
  path="$(mirrorPath "${ref}")"
  if [ -z "${path}" ];
  then
    fail "${ref} is not in ${MIRROR_LIST}; add it there first"
  fi
  cache="${DEPENDENCY_IMAGES_CACHE}/$(echo "${ref}" | tr '/:@' '___')"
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
  local line name dockerfile context stage deps text base dep kind value
  local digest src sources
  line="$(entry "$1")"
  name="$(field "${line}" 1)"
  dockerfile="$(field "${line}" 2)"
  context="$(field "${line}" 3)"
  stage="$(field "${line}" 4)"
  deps="$(field "${line}" 5)"
  echo "iya-sts ${KIND}-image layout ${LAYOUT}"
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
        # Nothing from the context except what the row names: anything
        # else would decide the image's content without moving its tag.
        if [ "${value}" = "${stage}" ];
        then
          sources="$(contextSources "${text}" "${context}")"
          for src in ${sources};
          do
            if ! echo "${deps}" | tr ',' '\n' |
                 grep -x -F -e "file:${src}" -e "dir:${src}" > /dev/null;
            then
              fail "${dockerfile}'s ${stage} copies ${src} from the" \
                   "build context, which ${name}'s row does not name"
            fi
          done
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
      dir)
        # An uninitialised submodule is an EMPTY directory, and a tag
        # computed over it would name an image nobody could build.
        if [ ! -d "${value}" ] || [ -z "$(ls -A "${value}")" ];
        then
          fail "${value}/, which ${name} depends on, is missing or empty"
        fi
        echo "--- dir ${value}"
        dirDigest "${value}"
        ;;
      arg)
        echo "arg ${value}"
        ;;
      apt|npm|fetch)
        # Another row's image, by its tag: everything that decides it.
        digest="$(KIND="${kind}" tagHash "${value}")"
        echo "image ${kind} ${value} ${digest}"
        ;;
      *)
        fail "${name}: '${dep}' is not stage:, file:, dir:, arg:," \
             "apt:, npm: or fetch:"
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
  echo "${IMAGE_MIRROR}/${KIND}/$1:${h}"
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
    echo "dependency-images: not an amd64 docker; every ${KIND} stage" \
         "runs in-line." >&2
    echo ""
    return 0
  fi
  for name in $(entries | awk -v d="${dockerfile}" '$2 == d { print $1 }');
  do
    if r="$(ref "${name}" 2>/dev/null)" && present "${name}" 2>/dev/null;
    then
      echo "dependency-images: ${KIND} ${name}: ${r}" >&2
      flags+=("--build-arg" "$(argName "${name}")=${KIND}-${name}"
              "--build-context" "${KIND}-${name}=docker-image://${r}")
    else
      echo "dependency-images: ${KIND} ${name}: not there (or not" \
           "readable); its stage runs in-line." >&2
    fi
  done
  echo "${flags[*]:-}"
}

# `build-flags`' answer as the two multi-line outputs a workflow step
# appends to $GITHUB_OUTPUT: an arg a line and a named context a line, or
# neither, which build-push-action reads as nothing to add.
actionInputs()
{
  local words i args="" contexts=""
  read -r -a words <<< "$1"
  for ((i = 0; i + 1 < ${#words[@]}; i += 2));
  do
    case "${words[i]}" in
      --build-arg)
        args="${args}${words[i + 1]}"$'\n'
        ;;
      --build-context)
        contexts="${contexts}${words[i + 1]}"$'\n'
        ;;
    esac
  done
  printf 'build-args<<STS_EOF\n%sSTS_EOF\n' "${args}"
  printf 'build-contexts<<STS_EOF\n%sSTS_EOF\n' "${contexts}"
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
      echo "dependency-images: ${KIND} ${name}:" \
           "${IMAGE_MIRROR}/${KIND}/${name}:${h}" >&2
      echo "${arg}_TAG=${h}"
      echo "${arg}=${KIND}-${name}"
    else
      echo "dependency-images: ${KIND} ${name}: not there (or not" \
           "readable); its stage runs in-line." >&2
      echo "${arg}_TAG=absent"
      echo "${arg}=${stage}"
    fi
  done <<< "$(entries)"
}

build()
{
  local name="$1" how="${2:---load}" line dockerfile context stage deps r
  local text base src path key flags=() extra dep k
  line="$(entry "${name}")"
  dockerfile="$(field "${line}" 2)"
  context="$(field "${line}" 3)"
  stage="$(field "${line}" 4)"
  deps="$(field "${line}" 5)"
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
  # The build arguments the tag was computed over, and only those.
  for dep in $(echo "${deps}" | tr ',' ' ');
  do
    if [ "${dep%%:*}" = "arg" ];
    then
      flags+=("--build-arg" "${dep#arg:}")
    fi
  done
  # The stages it depends on, from their own images where those are there,
  # of every kind: tests-runner's Samba and Heimdal builds run on their apt
  # images, companion-build's npm install on its apt image.
  for k in ${KINDS};
  do
    # shellcheck disable=SC2207
    extra=($(KIND="${k}" buildFlags "${dockerfile}" 2>/dev/null))
    flags+=("${extra[@]}")
  done
  flags+=(-f "${dockerfile}" --target "${stage}"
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
  echo "dependency-images: built ${r} (${how#--})." >&2
}

publish()
{
  local names name r dep failed=""
  if [ "$#" -gt 0 ];
  then
    names="$*"
  else
    names="$(entries | awk '{ print $1 }')"
  fi
  for name in ${names};
  do
    # The images this one is built on or from, of any kind, first: each is
    # a no-op when its tag is there, and otherwise this one's build would
    # run that stage in-line rather than take it.
    for dep in $(field "$(entry "${name}")" 5 | tr ',' ' ');
    do
      case "${dep%%:*}" in
        apt|npm|fetch)
          if ! "${SELF}" "${dep%%:*}" publish "${dep#*:}";
          then
            failed="${failed} ${dep}"
          fi
          ;;
      esac
    done
    r="$(ref "${name}")"
    if timeout 60 docker buildx imagetools inspect "${r}" >/dev/null 2>&1;
    then
      echo "dependency-images: present on the registry: ${r}" >&2
      continue
    fi
    echo "dependency-images: absent; building and pushing ${r}" >&2
    # One image failing (a mirror or the registry down after every retry)
    # does not stop the others; the run still fails at the end.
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

usage()
{
  echo "usage: $0 apt|npm|fetch list|inputs NAME|hash NAME|ref NAME|present NAME|build-flags DOCKERFILE|action-inputs DOCKERFILE|compose-env|build NAME [--load|--push]|publish [NAME...]" >&2
  echo "       $0 all build-flags DOCKERFILE|compose-env" >&2
  echo "       $0 all action-inputs DOCKERFILE" >&2
  exit 2
}

KIND="${1:-}"
COMMAND="${2:-}"
case "${KIND}" in
  apt|npm|fetch)
    if [ ! -f "$(manifest)" ];
    then
      fail "$(manifest) is not here"
    fi
    ;;
  all)
    # Every kind's answer, in KINDS' order; a kind whose manifest an older
    # tree does not have yet answers nothing.
    out=""
    for KIND in ${KINDS};
    do
      if [ ! -f "$(manifest)" ];
      then
        continue
      fi
      case "${COMMAND}" in
        build-flags|action-inputs)
          out="${out} $(buildFlags "${3:?${COMMAND} DOCKERFILE}")"
          ;;
        compose-env)
          composeEnv
          ;;
        *)
          usage
          ;;
      esac
    done
    if [ "${COMMAND}" = "build-flags" ];
    then
      # Word-split on purpose: the flags, one space apart.
      # shellcheck disable=SC2086
      echo ${out}
    elif [ "${COMMAND}" = "action-inputs" ];
    then
      actionInputs "${out}"
    fi
    exit 0
    ;;
  *)
    usage
    ;;
esac

case "${COMMAND}" in
  list)
    entries | awk '{ print $1 }'
    ;;
  inputs)
    inputs "${3:?inputs NAME}"
    ;;
  hash)
    tagHash "${3:?hash NAME}"
    ;;
  ref)
    ref "${3:?ref NAME}"
    ;;
  present)
    present "${3:?present NAME}"
    ;;
  build-flags)
    buildFlags "${3:?build-flags DOCKERFILE}"
    ;;
  action-inputs)
    actionInputs "$(buildFlags "${3:?action-inputs DOCKERFILE}")"
    ;;
  compose-env)
    composeEnv
    ;;
  build)
    build "${3:?build NAME}" "${4:---load}"
    ;;
  publish)
    shift 2
    publish "$@"
    ;;
  *)
    usage
    ;;
esac
