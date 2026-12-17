#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: publish-images.sh
#
# ---------------------------------------------------------------------------
# THE STEPS THE PUBLISHING JOBS TAKE (#2806): build-container.yml's
# `release` job (behind the `release` environment's approval) and its
# `candidate` job (no approval) publish the same two images in the same way
# and differ only in which tags they make, and release-published.yml's
# `floats` job (behind the same approval) moves `M.N` and `latest`. What
# they share is here, once, rather than written out in each workflow:
#
#   load                     load the images the `build` job saved, and
#                            refuse unless their image IDs are the ones it
#                            checked (STS_ID, PEP_ID): what was approved is
#                            what ships
#   docker-hub-login [optional]
#                            log in to docker.io/iyasec and record
#                            DOCKERHUB_PUSH=true in $GITHUB_ENV. Without
#                            the two secrets it REFUSES, rather than
#                            publishing to one registry of two; with
#                            `optional` (the candidate's, #2806: the
#                            secrets may live in the `release` environment,
#                            which a candidate never enters) it records
#                            DOCKERHUB_PUSH=false and says so in the run
#                            summary, and `push` publishes to ghcr.io only
#   push [TAG...]            push both images as their full version
#                            (VERSION, PEP_VERSION) and each TAG, to ghcr.io
#                            and, unless DOCKERHUB_PUSH=false, docker.io;
#                            refuses when DOCKERHUB_PUSH is unset (no login
#                            step ran). The digest table goes to the run
#                            summary and to $RUNNER_TEMP/published-images.md
#   artifacthub              Artifact Hub's repository metadata, ghcr.io
#   image-version REPO TAG   print `VERSION DIGEST` of REPO:TAG (REPO is
#                            ghcr.io/… or docker.io/…): the manifest digest
#                            the registry answers now, and the version.json
#                            of the image AT THAT DIGEST; nothing when there
#                            is no such tag, and a failure when the registry
#                            answers anything but 200 or 404
#   floats vM.N.O            move `M.N` and `latest` (release-published.yml
#                            argues the rule and when it runs)
#   tag-commit NAME          print the commit git tag NAME names, peeled
#                            (an annotated tag pushed by hand is a tag
#                            object); nothing when there is no such tag
#   git-tag NAME SHA once|move
#                            `once`: make NAME on SHA, or keep it when it is
#                            there already, refusing when it names another
#                            commit; `move`: make it or force it to SHA
#   changelog TAG RELEASE SHA
#                            print GitHub's generated notes for TAG at SHA,
#                            since the release before vRELEASE, rewritten by
#                            tests/tools/release-changelog.js
#
# The registries, the image names and the reasons behind each step are
# argued in the workflows, beside the jobs that call this.
# tests/release_gate.js reads this file as well as the workflows: each
# command here that publishes is allowed in ONE function only, `push` tags
# exactly the version and its arguments, and no command is named by a
# variable.
# ---------------------------------------------------------------------------
set -euo pipefail

die() {
  echo "::error::$*" >&2
  exit 1
}

cmd_load() {
  local archive="${RUNNER_TEMP}/publish/images.tar.gz" sts pep
  test -f "${archive}" || die "${archive} is missing: nothing to publish."
  docker load -i "${archive}"
  sts="$(docker image inspect --format '{{.Id}}' rcbj/sts:ci)"
  pep="$(docker image inspect --format '{{.Id}}' rcbj/xacml-pep:ci)"
  test "${sts}" = "${STS_ID}" ||
    die "The service image is ${sts}, not the ${STS_ID} that was built."
  test "${pep}" = "${PEP_ID}" ||
    die "The PEP image is ${pep}, not the ${PEP_ID} that was built."
  echo "Loaded the images that were built: ${sts}, ${pep}."
}

cmd_docker_hub_login() {
  local mode="${1:-required}"
  case "${mode}" in
    required|optional) ;;
    *) die "docker-hub-login takes \`optional\` or nothing, not ${mode}." ;;
  esac
  if [ -z "${DOCKERHUB_USERNAME:-}" ] || [ -z "${DOCKERHUB_TOKEN:-}" ]; then
    if [ "${mode}" = optional ]; then
      echo "DOCKERHUB_PUSH=false" >> "${GITHUB_ENV}"
      {
        echo ""
        echo "Docker Hub SKIPPED: this job has no DOCKERHUB_USERNAME and" \
             "DOCKERHUB_TOKEN, so it publishes to ghcr.io only."
      } >> "${GITHUB_STEP_SUMMARY}"
      echo "::warning::No Docker Hub secrets in this job: ghcr.io only."
      return 0
    fi
    die "DOCKERHUB_USERNAME and DOCKERHUB_TOKEN must both be set (as" \
        "repository secrets, or the \`release\` environment's) to publish" \
        "to docker.io/iyasec; a release goes to both registries."
  fi
  echo "${DOCKERHUB_TOKEN}" |
    docker login docker.io -u "${DOCKERHUB_USERNAME}" --password-stdin
  echo "DOCKERHUB_PUSH=true" >> "${GITHUB_ENV}"
}

cmd_push() {
  local rows="" src name version registry dst tag repo digest also=""
  local -a registries=(ghcr.io/rcbj)
  case "${DOCKERHUB_PUSH:-}" in
    true)  registries+=(docker.io/iyasec) ;;
    false) ;;
    *) die "DOCKERHUB_PUSH is not set: run docker-hub-login first." ;;
  esac
  while read -r src name version; do
    for registry in "${registries[@]}"; do
      dst="${registry}/${name}"
      for tag in "${version}" "$@"; do
        docker tag "${src}" "${dst}:${tag}"
        docker push "${dst}:${tag}"
      done
      # One RepoDigests entry per registry; Docker records docker.io
      # repositories without the host.
      repo="${dst#docker.io/}"
      digest="$(docker image inspect --format \
          '{{range .RepoDigests}}{{println .}}{{end}}' "${src}" |
          grep -m1 "^${repo}@" || true)"
      rows="${rows}| \`${dst}:${version}\` | \`${digest#*@}\` |"$'\n'
    done
  done <<EOF
rcbj/sts:ci iya-sts ${VERSION}
rcbj/xacml-pep:ci iya-sts-xacml-pep ${PEP_VERSION}
EOF
  for tag in "$@"; do
    also="${also:+${also}, }\`${tag}\`"
  done
  {
    echo "### Published images (also ${also:-no other tag})"
    echo ""
    echo "| Image | Digest |"
    echo "|---|---|"
    printf '%s' "${rows}"
    if [ "${DOCKERHUB_PUSH}" = false ]; then
      echo ""
      echo "Not on Docker Hub: no Docker Hub secrets in this job."
    fi
  } >> "${GITHUB_STEP_SUMMARY}"
  printf '%s' "${rows}" > "${RUNNER_TEMP}/published-images.md"
}

cmd_artifacthub() {
  local name dir
  for name in iya-sts iya-sts-xacml-pep; do
    dir=".github/artifacthub/${name}"
    if [ ! -f "${dir}/artifacthub-repo.yml" ]; then
      echo "No ${dir}/artifacthub-repo.yml yet: ${name} is skipped."
      continue
    fi
    # oras takes the path as given into the layer's title, so push from the
    # file's own directory and it is named artifacthub-repo.yml.
    (
      cd "${dir}"
      oras push "ghcr.io/rcbj/${name}:artifacthub.io" \
        --config /dev/null:application/vnd.cncf.artifacthub.config.v1+yaml \
        artifacthub-repo.yml:application/vnd.cncf.artifacthub.repository-metadata.layer.v1.yaml
    )
  done
}

# The registry's answer for REPO:TAG — 200 there, 404 (MANIFEST_UNKNOWN)
# not — and, when there, the manifest digest it names. Anything else fails,
# rather than reading as "not there". Anonymous: both are public.
manifest_head() {
  local repo="$1" tag="$2" host path token code digest headers
  case "${repo}" in
    ghcr.io/*)
      host=ghcr.io
      path="${repo#ghcr.io/}"
      token="$(curl -fsS \
        "https://ghcr.io/token?scope=repository:${path}:pull" |
        jq -r .token)" ;;
    docker.io/*)
      host='registry-1.docker.io'
      path="${repo#docker.io/}"
      token="$(curl -fsS \
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:${path}:pull" |
        jq -r .token)" ;;
    *) die "image-version reads ghcr.io/… or docker.io/…, not ${repo}." ;;
  esac
  headers="$(mktemp)"
  code="$(curl -sS -o /dev/null -D "${headers}" -w '%{http_code}' -I \
    -H "Authorization: Bearer ${token}" \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json' \
    "https://${host}/v2/${path}/manifests/${tag}")"
  digest="$(tr -d '\r' < "${headers}" |
    awk -F': ' 'tolower($1) == "docker-content-digest" { print $2 }')"
  rm -f "${headers}"
  case "${code}" in
    200)
      [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] ||
        die "${repo}:${tag} answered no Docker-Content-Digest."
      echo "${digest}" ;;
    404) ;;
    *) die "${repo}:${tag} answered ${code}; nothing was decided." ;;
  esac
}

cmd_image_version() {
  local repo="$1" tag="$2" digest image version
  digest="$(manifest_head "${repo}" "${tag}")"
  if [ -z "${digest}" ]; then
    return 0
  fi
  # By DIGEST, so the version is that of the manifest just named, however
  # the tag moves meanwhile; Docker names docker.io images without the host.
  image="${repo#docker.io/}@${digest}"
  docker pull -q "${image}" >/dev/null
  version="$(docker run --rm --entrypoint cat "${image}" version.json |
    jq -r .version)"
  [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    die "${repo}@${digest} reports version '${version}'."
  echo "${version} ${digest}"
}

higher() {
  printf '%s\n%s\n' "$1" "$2" | sed '/^$/d' | sort -V | tail -n 1
}

# One line's floating tags: LINE's newest published release RELEASE moves
# `LINE`, and `latest` when release-floats.js says so. Reads what the tags
# hold now, so it is right however many runs came before it.
float_line() {
  local release="$1" required="$2" line="${1%.*}" registry name
  local built="" v_latest v_line current_latest="" current_line="" decided
  local -A digest=()
  local -a moves=()
  local answer version at
  for registry in ghcr.io/rcbj docker.io/iyasec; do
    for name in iya-sts iya-sts-xacml-pep; do
      # Assigned alone, so a registry that cannot be asked fails here
      # instead of reading as "no such tag".
      answer="$(cmd_image_version "${registry}/${name}" "${release}")"
      read -r version at <<<"${answer}"
      if [ -z "${version:-}" ]; then
        if [ "${required}" = yes ]; then
          die "${registry}/${name}:${release} does not exist; nothing" \
              "was moved."
        fi
        echo "::warning::${registry}/${name}:${release} does not exist:" \
             "line ${line} is left as it is." >&2
        echo "* \`${line}\`: ${release}'s images are not all there; left."
        return 0
      fi
      case "${version}" in
        "${release}".*) ;;
        *) die "${registry}/${name}:${release} reports ${version}, not a" \
               "build of ${release}." ;;
      esac
      if [ "${name}" = iya-sts ]; then
        if [ -n "${built}" ] && [ "${built}" != "${version}" ]; then
          die "The registries hold different builds of ${release}:" \
              "${built} and ${version}."
        fi
        built="${version}"
      fi
      digest["${registry}/${name}"]="${at}"
    done
  done
  for registry in ghcr.io/rcbj docker.io/iyasec; do
    # Assigned alone, so a registry that cannot be asked fails here
    # instead of reading as "no such tag".
    v_latest="$(cmd_image_version "${registry}/iya-sts" latest)"
    v_line="$(cmd_image_version "${registry}/iya-sts" "${line}")"
    current_latest="$(higher "${current_latest}" "${v_latest%% *}")"
    current_line="$(higher "${current_line}" "${v_line%% *}")"
  done
  decided="$(printf '%s\n' "${PUBLISHED_RELEASES}" |
    node tests/tools/release-floats.js --release "${release}" \
      --current-latest "${current_latest}" \
      --current-line "${current_line}")"
  if grep -qx 'line=true' <<<"${decided}"; then
    moves+=("${line}")
  fi
  if grep -qx 'latest=true' <<<"${decided}"; then
    moves+=(latest)
  fi
  for registry in ghcr.io/rcbj docker.io/iyasec; do
    for name in iya-sts iya-sts-xacml-pep; do
      for tag in "${moves[@]}"; do
        # From the DIGEST read and checked above, never from the tag
        # `:M.N.O`, so the floating tag names exactly the build checked.
        docker buildx imagetools create --prefer-index=false \
          --tag "${registry}/${name}:${tag}" \
          "${registry}/${name}@${digest["${registry}/${name}"]}" >&2
      done
    done
  done
  echo "* \`${line}\` (${release}, \`${built}\`): was" \
       "${current_line:-none}; $(grep -qx 'line=true' <<<"${decided}" &&
       echo moved || echo 'NOT moved'). \`latest\`: was" \
       "${current_latest:-none}; $(grep -qx 'latest=true' <<<"${decided}" &&
       echo "moved to ${built}" || echo 'NOT moved')."
  if grep -qx 'latest=true' <<<"${decided}"; then
    LATEST_MOVED="v${release}"
  fi
}

cmd_floats() {
  local tag="$1" release state line lines highest
  [[ "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    die "${tag} is not a release tag vM.N.O."
  release="${tag#v}"
  # Asked of the release itself: published, not a pre-release (a dispatch
  # names a tag, and a draft has none to be found by).
  state="$(gh api "repos/${GITHUB_REPOSITORY}/releases/tags/${tag}" \
           --jq '[.draft, .prerelease] | @tsv')" ||
    die "${tag} has no published GitHub release."
  test "${state}" = "$(printf 'false\tfalse')" ||
    die "${tag} is a draft or a pre-release (${state})."
  PUBLISHED_RELEASES="$(gh api --paginate \
    "repos/${GITHUB_REPOSITORY}/releases?per_page=100" \
    --jq '.[] | select(.draft == false and .prerelease == false)
          | .tag_name')"
  LATEST_MOVED=""
  # EVERY line's newest published release, oldest line first, so a run
  # also does the work of any run GitHub cancelled while it waited, and
  # `latest` is decided last by the newest line.
  lines="$(sed -n 's/^v\([0-9]*\.[0-9]*\)\.[0-9]*$/\1/p' \
    <<<"${PUBLISHED_RELEASES}" | sort -uV)"
  {
    echo "### Floating image tags (run for ${tag})"
    echo ""
  } >> "${GITHUB_STEP_SUMMARY}"
  for line in ${lines}; do
    highest="$(sed -n "s/^v\(${line//./\\.}\.[0-9]*\)$/\1/p" \
      <<<"${PUBLISHED_RELEASES}" | sort -V | tail -n 1)"
    if [ "${line}" = "${release%.*}" ]; then
      float_line "${highest}" yes >> "${GITHUB_STEP_SUMMARY}"
    else
      float_line "${highest}" no >> "${GITHUB_STEP_SUMMARY}"
    fi
  done
  {
    echo ""
    if [ -n "${LATEST_MOVED}" ]; then
      echo "Mark the GitHub release the latest:" \
           "\`gh release edit ${LATEST_MOVED} --latest\`."
    else
      echo "\`latest\` did not move: leave the GitHub releases as they are."
    fi
  } >> "${GITHUB_STEP_SUMMARY}"
}

cmd_tag_commit() {
  local ref type sha
  ref="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/tags/$1" 2>/dev/null)" ||
    return 0
  type="$(jq -r .object.type <<<"${ref}")"
  sha="$(jq -r .object.sha <<<"${ref}")"
  if [ "${type}" = tag ]; then
    sha="$(gh api "repos/${GITHUB_REPOSITORY}/git/tags/${sha}" \
           --jq .object.sha)"
  fi
  echo "${sha}"
}

cmd_git_tag() {
  local name="$1" sha="$2" how="$3" at
  at="$(cmd_tag_commit "${name}")"
  if [ -z "${at}" ]; then
    gh api -X POST "repos/${GITHUB_REPOSITORY}/git/refs" \
      -f ref="refs/tags/${name}" -f sha="${sha}" >/dev/null
    echo "Made ${name} on ${sha}."
  elif [ "${at}" = "${sha}" ]; then
    echo "${name} already names ${sha}; kept."
  elif [ "${how}" = move ]; then
    gh api -X PATCH "repos/${GITHUB_REPOSITORY}/git/refs/tags/${name}" \
      -f sha="${sha}" -F force=true >/dev/null
    echo "Moved ${name} from ${at} to ${sha}."
  else
    die "${name} already names ${at}, not ${sha}."
  fi
}

cmd_changelog() {
  local tag="$1" release="$2" sha="$3" previous
  local -a gen
  # The previous release: the highest three-component vM.N.P tag below
  # this one. Four-component build tags never count, as in
  # tests/tools/release-number.js.
  previous="$(git ls-remote --tags origin 'refs/tags/v*' |
    sed -n 's#^[0-9a-f]*[[:space:]]*refs/tags/\(v[0-9]*\.[0-9]*\.[0-9]*\)$#\1#p' |
    { cat; echo "v${release}"; } | sort -uV |
    awk -v r="v${release}" '$0 == r { print p; exit } { p = $0 }')"
  gen=(-f tag_name="${tag}" -f target_commitish="${sha}")
  if [ -n "${previous}" ]; then
    gen+=(-f previous_tag_name="${previous}")
  fi
  gh api -X POST "repos/${GITHUB_REPOSITORY}/releases/generate-notes" \
    "${gen[@]}" --jq .body |
    node tests/tools/release-changelog.js --repo "${GITHUB_REPOSITORY}"
}

command="${1:-}"
shift || true
case "${command}" in
  load)             cmd_load ;;
  docker-hub-login) cmd_docker_hub_login "$@" ;;
  push)             cmd_push "$@" ;;
  artifacthub)      cmd_artifacthub ;;
  image-version)    cmd_image_version "$@" ;;
  floats)           cmd_floats "$@" ;;
  tag-commit)       cmd_tag_commit "$@" ;;
  git-tag)          cmd_git_tag "$@" ;;
  changelog)        cmd_changelog "$@" ;;
  *) die "usage: publish-images.sh load|docker-hub-login|push|artifacthub|image-version|floats|tag-commit|git-tag|changelog" ;;
esac
