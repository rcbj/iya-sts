#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: publish-images.sh
#
# ---------------------------------------------------------------------------
# THE STEPS BOTH PUBLISHING JOBS OF .github/workflows/build-container.yml
# TAKE (#2806). The `release` job (behind the `release` environment's
# approval) and the `candidate` job (no approval) publish the same two
# images in the same way and differ only in which tags they make, so what
# they share is here, once, rather than written out twice in the workflow:
#
#   load                     load the images the `build` job saved, and
#                            refuse unless their image IDs are the ones it
#                            checked (STS_ID, PEP_ID): what was approved is
#                            what ships
#   docker-hub-login         log in to docker.io/iyasec, refusing when either
#                            secret is missing rather than publishing to one
#                            registry of two
#   push [TAG...]            push both images to both registries as their
#                            full version (VERSION, PEP_VERSION) and each
#                            TAG; the digest table goes to the run summary
#                            and to $RUNNER_TEMP/published-images.md
#   artifacthub              Artifact Hub's repository metadata, ghcr.io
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
# argued in build-container.yml, beside the jobs that call this.
# ---------------------------------------------------------------------------
set -euo pipefail

REGISTRIES=(ghcr.io/rcbj docker.io/iyasec)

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
  if [ -z "${DOCKERHUB_USERNAME:-}" ] || [ -z "${DOCKERHUB_TOKEN:-}" ]; then
    die "DOCKERHUB_USERNAME and DOCKERHUB_TOKEN must both be set as" \
        "repository secrets to publish to docker.io/iyasec."
  fi
  echo "${DOCKERHUB_TOKEN}" |
    docker login docker.io -u "${DOCKERHUB_USERNAME}" --password-stdin
}

cmd_push() {
  local rows="" src name version registry dst tag repo digest also=""
  while read -r src name version; do
    for registry in "${REGISTRIES[@]}"; do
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
  docker-hub-login) cmd_docker_hub_login ;;
  push)             cmd_push "$@" ;;
  artifacthub)      cmd_artifacthub ;;
  tag-commit)       cmd_tag_commit "$@" ;;
  git-tag)          cmd_git_tag "$@" ;;
  changelog)        cmd_changelog "$@" ;;
  *) die "usage: publish-images.sh load|docker-hub-login|push|artifacthub|tag-commit|git-tag|changelog" ;;
esac
