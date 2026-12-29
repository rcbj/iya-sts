#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: publish-images.sh
#
# ---------------------------------------------------------------------------
# THE STEPS THE PUBLISHING JOBS TAKE (#2806): build-container.yml's
# `release` job (behind the `release` environment's ONE approval: it
# publishes the images, the tags and the release, and then moves `M.N` and
# `latest`) and its `candidate` job (no approval) publish the same two
# images in the same way and differ only in which tags they make;
# release-published.yml's `floats` job (behind the same approval) is the
# repair path for `M.N` and `latest`. What they share is here, once, rather
# than written out in each workflow:
#
#   load                     load the images the `build` job saved, and
#                            refuse unless their image IDs are the ones it
#                            checked (STS_ID, PEP_ID): what was approved is
#                            what ships
#   docker-hub-login         log in to docker.io/iyasec and record
#                            DOCKERHUB_PUSH=true in $GITHUB_ENV. Without
#                            the two secrets it REFUSES, rather than
#                            publishing to one registry of two. Only the
#                            jobs in the `release` environment call it
#   push [TAG...]            a RELEASE's push: both images as their full
#                            version (VERSION, PEP_VERSION) and each TAG, to
#                            ghcr.io AND docker.io; refuses unless
#                            DOCKERHUB_PUSH=true (the login ran). The digest
#                            table goes to the run summary and to
#                            $RUNNER_TEMP/published-images.md
#   push-candidate [TAG...]  a CANDIDATE's push, the same to ghcr.io ONLY:
#                            candidates never go to Docker Hub, by decision
#                            (rcbj, 2026-12-17), and nothing here lets one
#   artifacthub              Artifact Hub's repository metadata, ghcr.io
#   image-version REPO TAG   print `VERSION DIGEST` of REPO:TAG (REPO is
#                            ghcr.io/… or docker.io/…): the manifest digest
#                            the registry answers now, and the version.json
#                            of the image AT THAT DIGEST; nothing when there
#                            is no such tag, and a failure when the registry
#                            answers anything but 200 or 404
#   check-held               refuse unless each of a release's tags
#                            (RELEASE_TAG and the full version, both images,
#                            both registries) is absent or already holds
#                            THIS build's image config (STS_ID, PEP_ID), or
#                            is a RELEASE_TAG a candidate holds, which the
#                            push then replaces (#3114, candidate_of);
#                            `pushed=true` in $GITHUB_OUTPUT when all hold it
#   floats vM.N.O            move `M.N` and `latest`, re-reading each tag
#                            immediately before it copies it
#                            (release-published.yml argues the rule);
#                            `latest_moved=` in $GITHUB_OUTPUT
#   point-latest SOURCE      THE OPERATOR'S OVERRIDE (point-latest.yml, rcbj
#                            2026-12-17): point `latest` of both images, in
#                            both registries, at the existing tag SOURCE,
#                            outside a published release, never lower
#                            (argued above cmd_point_latest)
#   tag-commit NAME          print the commit git tag NAME names, peeled
#                            (an annotated tag pushed by hand is a tag
#                            object); nothing when there is no such tag
#   git-tag NAME SHA once|move
#                            `once`: make NAME on SHA, or keep it when it is
#                            there already, refusing when it names another
#                            commit; `move`: make it or force it to SHA
#   in-run SHA PRS_JSON      print the merge commits PRS_JSON (`gh pr list
#                            --json mergeCommit`) names that are SHA or its
#                            ancestors, one a line, as GitHub's compare API
#                            answers (argued above cmd_in_run)
#   changelog TAG RELEASE SHA
#                            print GitHub's generated notes for TAG at SHA,
#                            since the release before vRELEASE, rewritten by
#                            tests/tools/release-changelog.js with the files
#                            of each pull request they name, under the
#                            heading "What's changed in RELEASE"
#
# The registries, the image names and the reasons behind each step are
# argued in the workflows, beside the jobs that call this.
# tests/release_gate.js reads this file as well as the workflows: each
# command here that publishes is allowed in ONE function only, `push` tags
# exactly the version and its arguments, and no command is named by a
# variable.
# ---------------------------------------------------------------------------
set -euo pipefail
# A function inside "$( … )" keeps `set -e` (#2806, third review; see
# *WHERE A REGISTRY'S ANSWER DECIDES A PUSH*, below).
shopt -s inherit_errexit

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
  test "$#" -eq 0 ||
    die "docker-hub-login takes no argument: a release goes to both" \
        "registries, and a candidate never logs in to Docker Hub."
  if [ -z "${DOCKERHUB_USERNAME:-}" ] || [ -z "${DOCKERHUB_TOKEN:-}" ]; then
    die "DOCKERHUB_USERNAME and DOCKERHUB_TOKEN must both be set (as" \
        "the \`release\` environment's secrets) to publish to" \
        "docker.io/iyasec; a release goes to both registries."
  fi
  echo "${DOCKERHUB_TOKEN}" |
    docker login docker.io -u "${DOCKERHUB_USERNAME}" --password-stdin
  echo "DOCKERHUB_PUSH=true" >> "${GITHUB_ENV}"
}

# The one place an image is pushed: both images, to each registry in the
# space-separated list REGISTRIES, as their full version and each TAG.
push_images() {
  local registries_list="$1"
  shift
  local rows="" src name version registry dst tag repo digest also=""
  local -a registries
  read -ra registries <<<"${registries_list}"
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
    if [ "${registries_list}" = ghcr.io/rcbj ]; then
      echo ""
      echo "Not on Docker Hub: a candidate is published to ghcr.io only," \
           "by decision."
    fi
  } >> "${GITHUB_STEP_SUMMARY}"
  printf '%s' "${rows}" > "${RUNNER_TEMP}/published-images.md"
}

# A release: both registries, or nothing.
cmd_push() {
  test "${DOCKERHUB_PUSH:-}" = true ||
    die "DOCKERHUB_PUSH is not true: run docker-hub-login first; a" \
        "release goes to both registries."
  push_images "ghcr.io/rcbj docker.io/iyasec" "$@"
}

# A CANDIDATE GOES TO ghcr.io ONLY, BY DECISION (rcbj, 2026-12-17, relayed
# by the merger): there is no Docker Hub credential a candidate may read,
# and there never will be a repository-wide one for it. So this names one
# registry and reads no Docker Hub variable at all; tests/release_gate.js
# holds its text.
cmd_push_candidate() {
  push_images ghcr.io/rcbj "$@"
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

# WHERE A REGISTRY'S ANSWER DECIDES A PUSH, IT FAILS CLOSED (#2806, third
# review). A function called inside "$( … )" runs with `set -e` OFF unless
# `inherit_errexit` is set (above), so a 503 answered to a token or a
# manifest read as "no such tag" and `floats` moved `latest` over an image
# it could not see. Every "$( … )" below that feeds a decision is therefore
# also followed by an explicit `|| die`/`|| return 1`: the setting is the
# net, and the explicit test is what a reader can check line by line.
# tests/release_floats.js drives these functions against a registry that
# answers 503, 401 or no token, and requires a failure and no push.

# `HOST PATH` of a public repository REPO (ghcr.io/… or docker.io/…).
registry_of() {
  case "$1" in
    ghcr.io/*)   echo "ghcr.io ${1#ghcr.io/}" ;;
    docker.io/*) echo "registry-1.docker.io ${1#docker.io/}" ;;
    *) die "a registry read takes ghcr.io/… or docker.io/…, not $1." ;;
  esac
}

# An anonymous pull token for REPO; fails when none is given.
registry_token() {
  local repo="$1" where host path url answer token
  where="$(registry_of "${repo}")" || return 1
  read -r host path <<<"${where}"
  if [ "${host}" = ghcr.io ]; then
    url="https://ghcr.io/token?scope=repository:${path}:pull"
  else
    url="https://auth.docker.io/token?service=registry.docker.io&scope=repository:${path}:pull"
  fi
  answer="$(curl -fsS "${url}")" ||
    die "no pull token for ${repo}; nothing was decided."
  token="$(jq -r '.token // empty' <<<"${answer}")" ||
    die "the pull token answer for ${repo} is not JSON."
  [ -n "${token}" ] || die "no pull token for ${repo}; nothing was decided."
  echo "${token}"
}

# REPO:TAG's manifest: prints its digest and writes its body to FILE; prints
# nothing for a 404 (MANIFEST_UNKNOWN), and FAILS on any other answer,
# rather than reading it as "not there".
manifest_get() {
  local repo="$1" tag="$2" body="$3" where host path token code digest
  local headers
  where="$(registry_of "${repo}")" || return 1
  read -r host path <<<"${where}"
  token="$(registry_token "${repo}")" || return 1
  headers="$(mktemp)" || return 1
  code="$(curl -sS -o "${body}" -D "${headers}" -w '%{http_code}' \
    -H "Authorization: Bearer ${token}" \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json' \
    "https://${host}/v2/${path}/manifests/${tag}")" ||
    die "${repo}:${tag} could not be asked; nothing was decided."
  digest="$(tr -d '\r' < "${headers}" |
    awk -F': ' 'tolower($1) == "docker-content-digest" { print $2 }')" ||
    die "${repo}:${tag}'s headers could not be read."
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

# The version.json of the image REPO@DIGEST: pulled by DIGEST, so the
# version is that of the manifest just named, however a tag moves meanwhile;
# Docker names docker.io images without the host.
version_at() {
  local repo="$1" digest="$2" image version
  image="${repo#docker.io/}@${digest}"
  docker pull -q "${image}" >/dev/null ||
    die "${repo}@${digest} could not be pulled."
  version="$(docker run --rm --entrypoint cat "${image}" version.json |
    jq -r .version)" || die "${repo}@${digest} has no readable version.json."
  [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    die "${repo}@${digest} reports version '${version}'."
  echo "${version}"
}

cmd_image_version() {
  local repo="$1" tag="$2" digest version body
  body="$(mktemp)" || return 1
  digest="$(manifest_get "${repo}" "${tag}" "${body}")" || return 1
  rm -f "${body}"
  if [ -z "${digest}" ]; then
    return 0
  fi
  version="$(version_at "${repo}" "${digest}")" || return 1
  echo "${version} ${digest}"
}

# The image CONFIG digest REPO:TAG holds — what `docker image inspect
# --format '{{.Id}}'` names for the same image on the classic image store
# GitHub's runners use — or nothing when the tag does not exist. An index
# (several platforms) is refused: this repository pushes single manifests.
cmd_image_config() {
  local repo="$1" tag="$2" answer
  answer="$(manifest_config "${repo}" "${tag}")" || return 1
  if [ -n "${answer}" ]; then
    echo "${answer#* }"
  fi
}

# `DIGEST CONFIG` of REPO:TAG from ONE manifest read — the manifest digest
# the registry answers now and the image config digest that manifest names —
# or nothing when the tag does not exist. An index (several platforms) is
# refused: this repository pushes single manifests.
manifest_config() {
  local repo="$1" tag="$2" digest body config
  body="$(mktemp)" || return 1
  digest="$(manifest_get "${repo}" "${tag}" "${body}")" || return 1
  if [ -z "${digest}" ]; then
    rm -f "${body}"
    return 0
  fi
  config="$(jq -r '.config.digest // empty' "${body}")" ||
    die "${repo}:${tag}'s manifest is not JSON."
  rm -f "${body}"
  [[ "${config}" =~ ^sha256:[0-9a-f]{64}$ ]] ||
    die "${repo}:${tag} is not a single image manifest; nothing was decided."
  echo "${digest} ${config}"
}

# WHETHER :RELEASE_TAG, HELD BY ANOTHER IMAGE, IS A CANDIDATE (#3114). It
# is one when nothing says RELEASE_TAG was released: no git tag
# vRELEASE_TAG; no GitHub release, published OR draft, whose tag is
# vRELEASE_TAG or whose title names it (the release job titles one
# "vM.N.O (M.N.O.<build>)", release-prepare-notes.js `title`); and no
# GitHub release whose body names the manifest digest the tag holds (the
# release job writes its images' digests there, so a release that was
# published under another tag still counts). A draft counts as a release
# because somebody began publishing it, and the release job's own *Publish
# the GitHub release* step refuses one rather than guess what it was for.
#
# AND NO OTHER RELEASE RUN PUSHED IT (the merger's review of #3115). A
# candidate no longer pushes :M.N.O at all (`push-candidate` pushes
# M.N.O-candidate), so another image there comes from one of two places:
# a build from before the release gate (1.2.0's of 2026-11-27), or an
# EARLIER RELEASE ATTEMPT, which pushes its images several steps before it
# makes v<M.N.O>. The second must still refuse: a release that pushed and
# then failed, followed by another approved run (the push run beside the
# dispatch fallback, "Re-run all jobs", a fallback after the artifact
# expired), would otherwise push its build over the first's. So it is
# asked POSITIVELY, of the Actions API (release_push_runs): any run of
# build-container.yml on a branch that may release line M.N (main, M.N.x,
# and this run's own) whose *Publish the release* job
# reached *Publish the images* (the step started, and was not skipped) for
# a commit whose VERSION is RELEASE_TAG makes the tag a release's. Another
# run counts in any attempt. THIS run counts in every attempt before this
# one (the second review of #3115): a "Re-run all jobs" builds a new image
# under a new build number, so its own :M.N.O.<build> is absent, and
# without this the first attempt's :M.N.O would read as a candidate's and
# be pushed over. A "Re-run failed jobs" is never refused by it, because
# it reuses the approved build: an earlier attempt's push left THIS build's
# config under :M.N.O, which check-held takes as "already holds this
# build", and where that push stopped half way (ghcr.io done, docker.io
# still the candidate's; the third review of #3115) an earlier attempt of
# this run counts only when its log names ANOTHER build than this
# attempt's STS_ID (built_by), so the same build finishes the release. An
# attempt that rebuilt and then reached its push counts even if it pushed
# nothing: refusing is the side to err on, and the next patch is the way
# on. Run 50843268411, refused before its push, reached
# its push as `skipped`, so 1.2.0 is still a candidate.
#
# Then the release replaces the tag and the run logs which digest it
# replaced and why, as a notice. Any of those questions that cannot be
# answered DIES: "cannot tell" must never read as "a candidate", because
# a real release's tags are made once.
#
# REPO TAG HELD AT WANT: REPO:TAG holds config HELD at manifest AT, and
# this run would push WANT. Prints the notice and returns 0 for a
# candidate; dies with the refusal otherwise.
# The git tag, the releases and the release runs are read once per run
# (RELEASE_FACTS, RELEASE_LIST, RELEASE_PUSHES).
RELEASE_FACTS=""
RELEASE_LIST=""
RELEASE_PUSHES=""

# How many *Publish the images* steps in the jobs at API path JOBS (a run's
# or one attempt's jobs) started and were not skipped. Fails on any error.
pushes_in() {
  gh api --paginate "repos/${GITHUB_REPOSITORY}/$1" </dev/null |
    jq -rs '[.[].jobs[]
      | select(.name == "Publish the release")
      | .steps[]? | select(.name == "Publish the images")
      | select(.status == "in_progress" or (.status == "completed"
               and .conclusion != "skipped"))] | length'
}

# The ids of the *Publish the release* jobs at API path JOBS whose *Publish
# the images* started and was not skipped, one a line. Fails on any error.
push_jobs_in() {
  gh api --paginate "repos/${GITHUB_REPOSITORY}/$1" </dev/null |
    jq -rs '.[].jobs[]
      | select(.name == "Publish the release")
      | select([.steps[]? | select(.name == "Publish the images")
                | select(.status == "in_progress" or (.status == "completed"
                         and .conclusion != "skipped"))] | length > 0)
      | .id'
}

# WHICH BUILD release job JOB published: the STS_ID its log records (the
# runner prints every step's env, and STS_ID is the job's, the image config
# `build` checked and `load` refused any other than). Not the build job's
# attempt number: whether a job reused by "Re-run failed jobs" is listed
# under the new attempt is not something the API documents, and the log
# names the image itself. A log that cannot be read, or names no STS_ID,
# FAILS (logs are kept 90 days by default; a release is re-run within
# days).
built_by() {
  local job="$1" log sts
  log="$(gh api "repos/${GITHUB_REPOSITORY}/actions/jobs/${job}/logs" \
    </dev/null)" || return 1
  sts="$(sed -n \
    's/^.*[[:space:]]STS_ID: \(sha256:[0-9a-f]*\)[[:space:]]*$/\1/p' \
    <<<"${log}" | sed -n 1p)" || return 1
  [[ "${sts}" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  echo "${sts}"
}

# The runs of build-container.yml on the branches that may release
# RELEASE_TAG's line whose *Publish the release* job reached *Publish the
# images* for a commit whose VERSION is
# RELEASE_TAG — another run in any attempt, this run in an attempt before
# GITHUB_RUN_ATTEMPT that pushed another build than STS_ID (argued above
# candidate_of and in the loop below) — their ids, one a line,
# or `none`. Every run's jobs are read, so a release that pushed long ago
# still counts; any failed read FAILS, never "none". Needs the job's
# token to hold `actions: read`.
release_push_runs() {
  local branch="${GITHUB_REF_NAME:-}" self="${GITHUB_RUN_ID:-}"
  local attempt="${GITHUB_RUN_ATTEMPT:-}" n ids job built
  local runs run sha jobs version found=""
  [ -n "${branch}" ] && [ -n "${self}" ] &&
    [[ "${attempt}" =~ ^[1-9][0-9]*$ ]] ||
    die "GITHUB_REF_NAME, GITHUB_RUN_ID and GITHUB_RUN_ATTEMPT must be" \
        "set to ask which runs pushed ${RELEASE_TAG}; nothing was published."
  # This run's own earlier attempts: this commit's VERSION is RELEASE_TAG.
  # Only an attempt that pushed ANOTHER build counts (the third review of
  # #3115): push_images pushes ghcr.io before docker.io, so a release whose
  # docker.io push failed leaves this build under ghcr.io's :M.N.O and the
  # candidate under docker.io's, and "Re-run failed jobs" — the same build
  # — must finish it, not be refused by its own first attempt.
  n=1
  while [ "${n}" -lt "${attempt}" ]; do
    ids="$(push_jobs_in \
      "actions/runs/${self}/attempts/${n}/jobs?per_page=100")" ||
      die "the jobs of attempt ${n} of this run (${self}) could not be" \
          "read; nothing was published."
    for job in ${ids}; do
      built="$(built_by "${job}")" ||
        die "which build attempt ${n} of this run (${self}) pushed could" \
            "not be read (job ${job}); nothing was published."
      if [ "${built}" != "${STS_ID}" ]; then
        found="${found}${self} (attempt ${n}, this run)"$'\n'
        break
      fi
    done
    n=$((n + 1))
  done
  # NOT THIS BRANCH ONLY (#3119, the reviews of #3122 and #3123): main
  # and M.N.x could both be releasing M.N.O at once (each has its own
  # concurrency group), and the other's push read from this branch's runs
  # alone would look like a candidate's and be pushed over. Every branch
  # that may release line M.N is asked: main, M.N.x and this run's own
  # (the release environment admits only main and M.N.x, and M.N.x
  # releases its own line only). Not every branch: develop's runs are most
  # of the workflow's, and each run listed costs a read of its jobs. A run
  # listed under two of them is read once.
  local mn="${RELEASE_TAG%.*}" b listed
  runs=""
  for b in $(printf '%s\n' "${branch}" main "${mn}.x" | sort -u); do
    listed="$(gh api --paginate \
      "repos/${GITHUB_REPOSITORY}/actions/workflows/build-container.yml/runs?branch=${b}&per_page=100" |
      jq -rs --arg self "${self}" '[.[].workflow_runs[]]
        | .[] | select((.id | tostring) != $self)
        | "\(.id) \(.head_sha)"')" ||
      die "the runs of build-container.yml on ${b} could not be" \
          "listed; nothing was published."
    runs="${runs}${listed}"$'\n'
  done
  runs="$(printf '%s' "${runs}" | sed '/^$/d' | sort -u)"
  while read -r run sha; do
    [ -n "${run}" ] || continue
    jobs="$(pushes_in "actions/runs/${run}/jobs?filter=all&per_page=100")" ||
      die "the jobs of run ${run} could not be read; nothing was published."
    [ "${jobs}" != 0 ] || continue
    version="$(gh api "repos/${GITHUB_REPOSITORY}/contents/VERSION?ref=${sha}" \
      </dev/null |
      jq -r '.content' | base64 -d | tr -d '[:space:]')" ||
      die "VERSION at ${sha} (run ${run}) could not be read; nothing was" \
          "published."
    if [ "${version}" = "${RELEASE_TAG}" ]; then
      found="${found}${run}"$'\n'
    fi
  done <<<"${runs}"
  printf '%s' "${found:-none}"
}

candidate_of() {
  local repo="$1" tag="$2" held="$3" at="$4" want="$5"
  local release="v${RELEASE_TAG}"
  local named bodies once
  once="a release's tags are made once. Use \"Re-run failed jobs\" (the"
  once="${once} approved build), or release the next patch."
  [[ "${at}" =~ ^sha256:[0-9a-f]{64}$ ]] ||
    die "${repo}:${tag}'s manifest digest '${at}' is not a digest;" \
        "nothing was published."
  if [ -z "${RELEASE_FACTS}" ]; then
    RELEASE_FACTS="$(cmd_tag_commit "${release}")" ||
      die "git tag ${release} could not be read; nothing was published."
    RELEASE_FACTS="${RELEASE_FACTS:-none}"
    # --paginate prints one array per page; -s and add make them one.
    RELEASE_LIST="$(gh api --paginate \
      "repos/${GITHUB_REPOSITORY}/releases?per_page=100" |
      jq -s 'add // []')" ||
      die "the GitHub releases could not be listed; nothing was published."
  fi
  if [ "${RELEASE_FACTS}" != none ]; then
    die "${repo}:${tag} already holds ${held}, not this run's ${want}," \
        "and git tag ${release} exists (${RELEASE_FACTS}): ${once}"
  fi
  named="$(jq -r --arg t "${release}" '.[]
    | select(.tag_name == $t or .name == $t
             or ((.name // "") | startswith($t + " ")))
    | (if .draft then "a draft" else "a published" end)
      + " GitHub release " + .tag_name' <<<"${RELEASE_LIST}")" ||
    die "the GitHub releases are not a list; nothing was published."
  if [ -n "${named}" ]; then
    die "${repo}:${tag} already holds ${held}, not this run's ${want}," \
        "and ${named//$'\n'/, } exists: ${once}"
  fi
  if [ -z "${RELEASE_PUSHES}" ]; then
    RELEASE_PUSHES="$(release_push_runs)" ||
      die "which runs pushed ${RELEASE_TAG} could not be told; nothing was" \
          "published."
  fi
  if [ "${RELEASE_PUSHES}" != none ]; then
    die "${repo}:${tag} already holds ${held}, not this run's ${want}," \
        "and build-container.yml run ${RELEASE_PUSHES//$'\n'/, } already" \
        "pushed release ${RELEASE_TAG}'s images: ${once}"
  fi
  bodies="$(jq -r --arg d "${at}" '.[]
    | select((.body // "") | contains($d)) | .tag_name' \
    <<<"${RELEASE_LIST}")" ||
    die "the GitHub releases are not a list; nothing was published."
  if [ -n "${bodies}" ]; then
    die "${repo}:${tag} already holds ${held} (${at}), not this run's" \
        "${want}, and the GitHub release ${bodies//$'\n'/, } names it as" \
        "published: ${once}"
  fi
  echo "::notice::${repo}:${tag} holds the candidate ${at} (image" \
       "${held}): no git tag ${release}, no GitHub release ${release}" \
       "(published or draft), no release names that digest, and no other" \
       "release run pushed ${RELEASE_TAG}, so this release replaces it" \
       "with ${want}."
}

# A RELEASE'S TAGS ARE MADE ONCE (#2806, third review): before the release
# job's first push, each of :RELEASE_TAG and the image's own :VERSION, in
# each registry, must be absent or hold THIS build — the image config
# digest STS_ID or PEP_ID that `build` checked. The same digest is a re-run
# of failed jobs, and its push changes nothing; another is refused. A
# version string would not do: a build numbered by hand stamps the same
# VERSION (1.1.1.0) on a different image when it is built again.
#
# EXCEPT THAT A BARE :RELEASE_TAG BEFORE ITS RELEASE IS A CANDIDATE'S, AND
# THE RELEASE REPLACES IT (#3114, rcbj 2026-12-21: "make the job smart
# enough to deal with candidate releases that are currently tagged", and
# "it will be like that every time"). Builds made before a release tag
# M.N.O, so finding it held by another image is the ORDINARY case, not a
# fault: 1.2.0's tag in both registries was made on 2026-11-27 by a push
# build of main that was never released, and the approved 1.2.0 run was
# refused over it. candidate_of() below decides, and only :RELEASE_TAG is
# asked: the image's own :VERSION is a new name per build, and another
# image under it is still refused, as are a candidate's own M.N.O.<build>
# tags, which nothing here touches.
#
# AND WHEN EVERY ONE OF THEM HOLDS THIS BUILD (#2806, one approval) it
# writes `pushed=true` to $GITHUB_OUTPUT and the digest table `push` would
# have written to $RUNNER_TEMP/published-images.md, so the release job
# skips the download, the load and the push: a re-run of a release whose
# images went out works after its artifact has expired. Otherwise
# `pushed=false`.
cmd_check_held() {
  local registry name want held tag version answer at rows="" all=true
  for registry in ghcr.io/rcbj docker.io/iyasec; do
    for name in iya-sts iya-sts-xacml-pep; do
      if [ "${name}" = iya-sts ]; then
        want="${STS_ID}"
        version="${VERSION}"
      else
        want="${PEP_ID}"
        version="${PEP_VERSION}"
      fi
      for tag in "${RELEASE_TAG}" "${version}"; do
        answer="$(manifest_config "${registry}/${name}" "${tag}")" ||
          die "${registry}/${name}:${tag} could not be read; nothing was" \
              "published."
        held="${answer#* }"
        at="${answer%% *}"
        if [ -z "${answer}" ]; then
          echo "${registry}/${name}:${tag} is not there yet."
          all=false
        elif [ "${held}" = "${want}" ]; then
          echo "${registry}/${name}:${tag} already holds this build."
          if [ "${tag}" = "${version}" ]; then
            rows="${rows}| \`${registry}/${name}:${version}\` |"
            rows="${rows} \`${at}\` |"$'\n'
          fi
        elif [ "${tag}" = "${RELEASE_TAG}" ]; then
          # Only the bare M.N.O can be a candidate's; the push replaces it.
          candidate_of "${registry}/${name}" "${tag}" "${held}" "${at}" \
            "${want}"
          all=false
        else
          die "${registry}/${name}:${tag} already holds ${held}, not this" \
              "run's ${want}: a release's tags are made once. Use" \
              "\"Re-run failed jobs\" (the approved build), or release the" \
              "next patch."
        fi
      done
    done
  done
  if [ "${all}" = true ]; then
    printf '%s' "${rows}" > "${RUNNER_TEMP}/published-images.md"
    echo "Every tag holds this build already: nothing is pushed again."
  fi
  echo "pushed=${all}" >> "${GITHUB_OUTPUT:-/dev/null}"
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
  local answer version at now skipped=""
  for registry in ghcr.io/rcbj docker.io/iyasec; do
    for name in iya-sts iya-sts-xacml-pep; do
      answer="$(cmd_image_version "${registry}/${name}" "${release}")" ||
        die "${registry}/${name}:${release} could not be read; nothing" \
            "was moved."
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
    v_latest="$(cmd_image_version "${registry}/iya-sts" latest)" ||
      die "${registry}/iya-sts:latest could not be read; nothing was moved."
    v_line="$(cmd_image_version "${registry}/iya-sts" "${line}")" ||
      die "${registry}/iya-sts:${line} could not be read; nothing was moved."
    current_latest="$(higher "${current_latest}" "${v_latest%% *}")" ||
      return 1
    current_line="$(higher "${current_line}" "${v_line%% *}")" || return 1
  done
  decided="$(printf '%s\n' "${PUBLISHED_RELEASES}" |
    node tests/tools/release-floats.js --release "${release}" \
      --current-latest "${current_latest}" \
      --current-line "${current_line}")" ||
    die "release-floats.js refused ${release}; nothing was moved."
  if grep -qx 'line=true' <<<"${decided}"; then
    moves+=("${line}")
  fi
  if grep -qx 'latest=true' <<<"${decided}"; then
    moves+=(latest)
  fi
  for registry in ghcr.io/rcbj docker.io/iyasec; do
    for tag in "${moves[@]}"; do
      # RE-READ IMMEDIATELY BEFORE THE COPY (#2806, one approval): the
      # release job of another line may run at the same moment (each line
      # has its own concurrency group), and may have moved this tag since it
      # was read above. Never lower, by the service image's version, as
      # read now; the PEP follows the service.
      now="$(cmd_image_version "${registry}/iya-sts" "${tag}")" ||
        die "${registry}/iya-sts:${tag} could not be read again; it was" \
            "not moved."
      if ! node tests/tools/release-floats.js --point "${built}" \
           --current-latest "${now%% *}" </dev/null >/dev/null; then
        echo "::warning::${registry}/iya-sts:${tag} holds ${now%% *} now," \
             "above ${built}: left." >&2
        skipped="${skipped} ${registry}:${tag}"
        continue
      fi
      for name in iya-sts iya-sts-xacml-pep; do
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
  if [ -n "${skipped}" ]; then
    echo "  Left, being higher when re-read:${skipped}."
  fi
  if grep -qx 'latest=true' <<<"${decided}" &&
     [[ "${skipped}" != *":latest"* ]]; then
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
          | .tag_name')" ||
    die "the published releases could not be listed; nothing was moved."
  LATEST_MOVED=""
  # EVERY line's newest published release, oldest line first, so a run
  # also does the work of any run GitHub cancelled while it waited, and
  # `latest` is decided last by the newest line.
  lines="$(sed -n 's/^v\([0-9]*\.[0-9]*\)\.[0-9]*$/\1/p' \
    <<<"${PUBLISHED_RELEASES}" | sort -uV)" || return 1
  {
    echo "### Floating image tags (run for ${tag})"
    echo ""
  } >> "${GITHUB_STEP_SUMMARY}"
  for line in ${lines}; do
    highest="$(sed -n "s/^v\(${line//./\\.}\.[0-9]*\)$/\1/p" \
      <<<"${PUBLISHED_RELEASES}" | sort -V | tail -n 1)" || return 1
    if [ "${line}" = "${release%.*}" ]; then
      float_line "${highest}" yes >> "${GITHUB_STEP_SUMMARY}"
    else
      float_line "${highest}" no >> "${GITHUB_STEP_SUMMARY}"
    fi
  done
  {
    echo ""
    if [ -n "${LATEST_MOVED}" ]; then
      echo "\`latest\` moved to ${LATEST_MOVED}: the release job marks that" \
           "GitHub release the latest; after a repair run, mark it on the" \
           "Releases page."
    else
      echo "\`latest\` did not move: leave the GitHub releases as they are."
    fi
  } >> "${GITHUB_STEP_SUMMARY}"
  echo "latest_moved=${LATEST_MOVED}" >> "${GITHUB_OUTPUT:-/dev/null}"
}

# POINT `latest` AT AN EXISTING TAG: THE OPERATOR'S OVERRIDE (rcbj,
# 2026-12-17). Releasing what `latest` means is `floats`' job, when a
# GitHub release is published (release-published.yml). This is the one
# other way `latest` moves, and it exists for the case that job cannot
# reach: `latest` put somewhere by hand (on 2026-12-17 ghcr.io's was moved
# from a laptop to the 1.2.0 candidate while Docker Hub's stayed on main's
# 27 November build) and the registries to be brought back into one state
# by a workflow. It is run only through .github/workflows/point-latest.yml,
# whose job waits in the `release` environment, so a person approves each
# run; it may name an UNRELEASED candidate only because that person did.
#
# For both images (the service and the remote PEP), in both registries:
#
#   * SOURCE is read ONCE per registry as a manifest digest and the image
#     config digest it names; SOURCE missing anywhere, or the two
#     registries naming different images (config digests), refuses;
#   * the service image's version.json, read AT THAT DIGEST, is the version
#     decided on; the two registries must report the same one;
#   * `latest` NEVER MOVES LOWER (release-floats.js's rule 4, `--point`):
#     what `latest` reports now in either registry, the higher of the two,
#     holds it back when its M.N.O is above SOURCE's (a build number
#     ignored; equal goes through);
#   * each `latest` is made from the DIGEST checked, never from the tag.
#
# Every read fails closed, as `floats`' do, and nothing is copied until
# every read and the rule have passed. It makes and moves no git tag and no
# GitHub release.
cmd_point_latest() {
  local source="${1:-}" registry name answer at config version
  local built="" current="" v_latest decided
  local -A digest=() image=()
  [[ "${source}" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] ||
    die "'${source}' is not an image tag."
  [ "${source}" != latest ] ||
    die "SOURCE is \`latest\` itself: name the tag to point it at."
  for name in iya-sts iya-sts-xacml-pep; do
    for registry in ghcr.io/rcbj docker.io/iyasec; do
      answer="$(manifest_config "${registry}/${name}" "${source}")" ||
        die "${registry}/${name}:${source} could not be read; nothing was" \
            "moved."
      [ -n "${answer}" ] ||
        die "${registry}/${name}:${source} does not exist; nothing was moved."
      read -r at config <<<"${answer}"
      digest["${registry}/${name}"]="${at}"
      if [ -z "${image[${name}]:-}" ]; then
        image["${name}"]="${config}"
      elif [ "${image[${name}]}" != "${config}" ]; then
        die "${name}:${source} is image ${image[${name}]} in ghcr.io and" \
            "${config} in docker.io: not the same image; nothing was moved."
      fi
    done
  done
  for registry in ghcr.io/rcbj docker.io/iyasec; do
    version="$(version_at "${registry}/iya-sts" \
      "${digest["${registry}/iya-sts"]}")" ||
      die "${registry}/iya-sts:${source} has no readable version; nothing" \
          "was moved."
    if [ -n "${built}" ] && [ "${built}" != "${version}" ]; then
      die "The registries report different versions for ${source}:" \
          "${built} and ${version}; nothing was moved."
    fi
    built="${version}"
    v_latest="$(cmd_image_version "${registry}/iya-sts" latest)" ||
      die "${registry}/iya-sts:latest could not be read; nothing was moved."
    current="$(higher "${current}" "${v_latest%% *}")" || return 1
  done
  decided="$(node tests/tools/release-floats.js --point "${built}" \
    --current-latest "${current}" </dev/null)" ||
    die "\`latest\` holds ${current}, above ${source}'s ${built}: it" \
        "never moves lower; nothing was moved."
  grep -qx 'latest=true' <<<"${decided}" ||
    die "release-floats.js did not allow ${built}; nothing was moved."
  for registry in ghcr.io/rcbj docker.io/iyasec; do
    for name in iya-sts iya-sts-xacml-pep; do
      # From the DIGEST read and checked above, never from the tag.
      docker buildx imagetools create --prefer-index=false \
        --tag "${registry}/${name}:latest" \
        "${registry}/${name}@${digest["${registry}/${name}"]}" >&2
    done
  done
  {
    echo "### \`latest\` pointed at \`${source}\` (operator override)"
    echo ""
    echo "Approved in the \`release\` environment; not a published release" \
         "unless \`${source}\` is one. \`latest\` was ${current:-none};" \
         "it is now ${built}. No git tag or GitHub release was changed."
    echo ""
    echo "| Image | Manifest | Image config |"
    echo "|---|---|---|"
    for registry in ghcr.io/rcbj docker.io/iyasec; do
      for name in iya-sts iya-sts-xacml-pep; do
        echo "| \`${registry}/${name}:latest\` |" \
             "\`${digest["${registry}/${name}"]}\` | \`${image[${name}]}\` |"
      done
    done
  } >> "${GITHUB_STEP_SUMMARY}"
}

# The commit tag NAME names, peeled; nothing when the API answers 404, and a
# FAILURE on any other error, which must not read as "no such tag".
cmd_tag_commit() {
  local ref type sha err
  err="$(mktemp)" || return 1
  if ! ref="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/tags/$1" \
              2>"${err}")"; then
    if grep -q 'HTTP 404' "${err}"; then
      rm -f "${err}"
      return 0
    fi
    cat "${err}" >&2
    rm -f "${err}"
    die "tag $1 could not be read."
  fi
  rm -f "${err}"
  type="$(jq -r .object.type <<<"${ref}")" || die "tag $1: not JSON."
  sha="$(jq -r .object.sha <<<"${ref}")" || die "tag $1: not JSON."
  if [ "${type}" = tag ]; then
    sha="$(gh api "repos/${GITHUB_REPOSITORY}/git/tags/${sha}" \
           --jq .object.sha)" || die "tag $1 could not be peeled."
  fi
  echo "${sha}"
}

cmd_git_tag() {
  local name="$1" sha="$2" how="$3" at
  at="$(cmd_tag_commit "${name}")" || die "${name} could not be read."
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

# WHICH MERGED PULL REQUESTS A RELEASE RUN ALREADY HOLDS, asked of GitHub
# rather than of the checkout. *Check the release is still this run's*
# asked `git merge-base --is-ancestor` in a clone fetched with
# --shallow-since a day before the run's commit, and the 1.1.1 run of
# 2026-12-18 (50255188162) was refused for #2802 and #2812, whose merge
# commits ARE its ancestors: `gh pr list --search merged:>=DAY` counts
# whole days and the shallow cut is to the second (#2802 merged 52 minutes
# before it), and a shallow fetch also leaves out commits newer than its
# date that sit beyond an older one (#2812). A commit the clone does not
# hold made `merge-base` fail, and the loop read the failure as "not this
# run's". The compare API answers from the whole history: `ahead` (SHA is
# ahead of OID, so OID is its ancestor) or `identical` is in the run;
# `behind` and `diverged` are not; any other answer or a failed call
# FAILS, because "cannot tell" must never read as either.
cmd_in_run() {
  local sha="$1" prs="$2" oid status
  [ -n "${sha}" ] && [ -f "${prs}" ] || die "usage: in-run SHA PRS_JSON"
  local oids
  oids="$(jq -r '.[].mergeCommit.oid // empty' "${prs}")" ||
    die "${prs} is not a pull request list."
  while read -r oid; do
    [ -n "${oid}" ] || continue
    status="$(gh api \
      "repos/${GITHUB_REPOSITORY}/compare/${oid}...${sha}" \
      --jq .status)" || die "${oid} could not be compared with ${sha}."
    case "${status}" in
      ahead|identical) echo "${oid}" ;;
      behind|diverged) : ;;
      *) die "${oid} compared with ${sha} answered '${status}'." ;;
    esac
  done <<<"${oids}"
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
  local body prs n
  body="$(gh api -X POST "repos/${GITHUB_REPOSITORY}/releases/generate-notes" \
    "${gen[@]}" --jq .body)" || die "${tag}: no generated notes."
  # The files of every pull request the notes name, so the change log can
  # fold the documentation and the pipeline into a line each and drop a
  # batch (release-changelog.js rules 4 and 5). A pull request that cannot
  # be read FAILS the step: folding on a guess could hide a change.
  prs="$(mktemp)" || die "no temporary file."
  for n in $(grep -oE "github\.com/${GITHUB_REPOSITORY}/pull/[0-9]+" \
               <<<"${body}" | grep -oE '[0-9]+$' | sort -un); do
    gh pr view "${n}" --repo "${GITHUB_REPOSITORY}" \
      --json number,headRefName,files || die "#${n} could not be read."
  done | jq -s . > "${prs}" || die "the pull requests could not be read."
  node tests/tools/release-changelog.js --repo "${GITHUB_REPOSITORY}" \
    --prs "${prs}" --heading "What's changed in ${release}" <<<"${body}"
  rm -f "${prs}"
}

command="${1:-}"
shift || true
case "${command}" in
  load)             cmd_load ;;
  docker-hub-login) cmd_docker_hub_login "$@" ;;
  push-candidate)   cmd_push_candidate "$@" ;;
  push)             cmd_push "$@" ;;
  artifacthub)      cmd_artifacthub ;;
  image-version)    cmd_image_version "$@" ;;
  check-held)       cmd_check_held ;;
  floats)           cmd_floats "$@" ;;
  point-latest)     cmd_point_latest "$@" ;;
  tag-commit)       cmd_tag_commit "$@" ;;
  git-tag)          cmd_git_tag "$@" ;;
  in-run)           cmd_in_run "$@" ;;
  changelog)        cmd_changelog "$@" ;;
  *) die "usage: publish-images.sh load|docker-hub-login|push|push-candidate|artifacthub|image-version|check-held|floats|point-latest|tag-commit|git-tag|in-run|changelog" ;;
esac
