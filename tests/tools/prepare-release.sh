#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: prepare-release.sh
#
# ---------------------------------------------------------------------------
# PREPARE A RELEASE: THE ONE PULL REQUEST THAT, MERGED, STARTS IT (#2806,
# rcbj 2026-12-17).
#
#   tests/tools/prepare-release.sh LINE [--dry-run] [--allow-owed]
#
# LINE is `main` or a maintenance branch `M.N.x`. The script opens a pull
# request into LINE that sets VERSION to the release and writes its notes.
# Merging that pull request changes VERSION on LINE, which is what starts
# the release in .github/workflows/build-container.yml: it builds, checks,
# and waits for the one approval (the `release` environment's reviewer).
# PREPARING PUBLISHES NOTHING: no image, no tag, no release. The pull request
# is opened with the caller's own `gh` credentials, so CI runs on it.
#
# What it does, in a temporary worktree (the checkout it runs from is not
# touched, and keeps no branch):
#
#   M.N.x  from origin/M.N.x: VERSION becomes the next patch after the
#          line's highest vM.N.P tag (tests/tools/release-number.js's rule
#          with VERSION's patch at that tag: 1.1.0 tagged -> 1.1.1), unless
#          VERSION already names an untagged patch above it, which is kept.
#          The notes are gathered into the `## M.N.O` section of the line's
#          release-notes.md (docs/vM.N.x/, or docs/vM.N.0/ on a branch cut
#          before #2897): every pull request merged into
#          M.N.x after the last release tag's commit that has a
#          `## M.N.O release note` section in its body, and every develop
#          note whose `backport` names the line and whose port carried no
#          note of its own (tests/tools/release-prepare-notes.js `gather`).
#          A develop note naming the line that no merged pull request
#          answers is a backport OWED, and refuses unless --allow-owed.
#   main   from origin/main, with origin/develop merged in (a merge commit:
#          the pull request IS the develop -> main merge). VERSION is
#          develop's, as written: a minor or major release is made by
#          editing it on develop. The `## M.N.O` section's Liquid loop is
#          folded into the text the site draws and the fragments folder is
#          removed (docs/CLAUDE.md, *Making the next release's snapshot*).
#
# and then, in both: `node common/version.js --sync-manifests`, the version
# tests/version.js pins, one commit, `git push origin
# HEAD:refs/heads/release/prepare-M.N.O` (never forced), and
# `gh pr create --base LINE`.
#
# IT REFUSES, before anything is pushed: a LINE that is neither `main` nor
# ^[0-9]+\.[0-9]+\.x$; an unclean working tree where it is run; a release
# that already has its tag vM.N.O; a VERSION that is not above every tag of
# its line; an empty (or still Liquid) `## M.N.O` section; a
# release/prepare-M.N.O branch that is already on origin (close or delete
# it first: nothing is overwritten); a develop that does not merge into
# main cleanly.
#
# --dry-run prints the diff (on main, the preparing commit's own diff and
# the merge's file count) and the pull request's body, and pushes nothing.
# tests/prepare_release.js runs it against a temporary repository.
# ---------------------------------------------------------------------------
set -euo pipefail
shopt -s inherit_errexit

die() {
  echo "prepare-release: $*" >&2
  exit 1
}

here="$(cd "$(dirname "$0")" && pwd)"
notes_tool="${here}/release-prepare-notes.js"
number_tool="${here}/release-number.js"

line=""
dry=false
allow_owed=""
for arg in "$@"; do
  case "${arg}" in
    --dry-run)    dry=true ;;
    --allow-owed) allow_owed=--allow-owed ;;
    -*)           die "unknown option ${arg}." ;;
    *)
      [ -z "${line}" ] || die "one LINE only (${line}, then ${arg})."
      line="${arg}" ;;
  esac
done
[ -n "${line}" ] ||
  die "usage: prepare-release.sh main|M.N.x [--dry-run] [--allow-owed]"
if [ "${line}" != main ] && ! [[ "${line}" =~ ^[0-9]+\.[0-9]+\.x$ ]]; then
  die "'${line}' is neither main nor a maintenance branch M.N.x."
fi

top="$(git rev-parse --show-toplevel)" ||
  die "not inside a git checkout."
cd "${top}"
[ -z "$(git status --porcelain --untracked-files=normal)" ] ||
  die "the working tree is not clean; commit or stash first."

git fetch -q origin "refs/heads/${line}" ||
  die "origin has no branch ${line}."
base="$(git rev-parse FETCH_HEAD)"
develop=""
if [ "${line}" = main ]; then
  git fetch -q origin refs/heads/develop ||
    die "origin has no branch develop."
  develop="$(git rev-parse FETCH_HEAD)"
fi
tags="$(git ls-remote --tags origin 'refs/tags/v*')" ||
  die "the tags could not be listed."

# The release tag NAME's commit, peeled, or nothing.
tag_commit() {
  local name="$1" peeled plain
  peeled="$(awk -v r="refs/tags/${name}^{}" '$2 == r { print $1 }' \
    <<<"${tags}")"
  plain="$(awk -v r="refs/tags/${name}" '$2 == r { print $1 }' \
    <<<"${tags}")"
  echo "${peeled:-${plain}}"
}

work="$(mktemp -d)"
cleanup() {
  git -C "${top}" worktree remove --force "${work}/tree" >/dev/null 2>&1 ||
    echo "prepare-release: left ${work}/tree" >&2
  rm -rf "${work}"
}
trap cleanup EXIT
git worktree add -q --detach "${work}/tree" "${base}" ||
  die "a worktree of ${line} could not be made."
cd "${work}/tree"

if [ "${line}" = main ]; then
  release="$(git show "${develop}:VERSION" | tr -d '[:space:]')" ||
    die "develop has no VERSION."
else
  written="$(tr -d '[:space:]' < VERSION)"
  mn="${line%.x}"
  [[ "${written}" == "${mn}".* ]] ||
    die "VERSION on ${line} says ${written}, not a release of ${mn}."
  highest="$(sed -n "s#^[0-9a-f]*[[:space:]]*refs/tags/v${mn//./\\.}\.\([0-9][0-9]*\)\$#\1#p" \
    <<<"${tags}" | sort -n | tail -n 1)"
  if [ -z "${highest}" ]; then
    release="${written}"
  elif [ "${written##*.}" -gt "${highest}" ]; then
    release="${written}"
  else
    release="${mn}.$((highest + 1))"
  fi
fi
[[ "${release}" =~ ^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}$ ]] ||
  die "the release would be '${release}', which is not M.N.O."
[ -z "$(tag_commit "v${release}")" ] ||
  die "v${release} already exists (on $(tag_commit "v${release}")):" \
      "${release} is released. Set VERSION to the next release first."
# VERSION must be above every tag of its line, as the build checks
# (release-number.js answers VERSION as written exactly then), and main's
# must not be below the newest release line (its rule 5, `--main`).
on_main=()
if [ "${line}" = main ]; then
  on_main=(--main)
fi
check="$(printf '%s\n' "${tags}" | node "${number_tool}" \
  --commit 0000000000000000000000000000000000000000 \
  --version-file <(echo "${release}") "${on_main[@]}" \
  2>"${work}/number.err")" ||
  die "release-number.js refused ${release}:" \
      "$(tail -n 1 "${work}/number.err")"
[ "${check}" = "${release}" ] ||
  die "${release} is not above every tag of its line (the next is" \
      "${check})."
branch="release/prepare-${release}"
[ -z "$(git ls-remote --heads origin "refs/heads/${branch}")" ] ||
  die "${branch} is already on origin: close its pull request and delete" \
      "it, or merge it; nothing was pushed."

mn="${release%.*}"
# The line's page: docs/vM.N.x/ since #2897, docs/vM.N.0/ on a maintenance
# branch cut before it (release-prepare-notes.js `page` decides, for this
# and both of build-container.yml's readers). On main it is asked after
# develop is merged in, since the page main releases is develop's.
page=""
report=""
merged_files=""
if [ "${line}" = main ]; then
  git merge -q --no-ff --no-edit -m "Merge develop into main for ${release}" \
    "${develop}" >/dev/null ||
    die "develop does not merge into main cleanly; nothing was pushed."
  merged_files="$(git diff --name-only "${base}" HEAD | wc -l | tr -d ' ')"
  page="$(node "${notes_tool}" page "${release}")" ||
    die "develop has no docs/v${mn}.x/release-notes.md."
  folded="$(node "${notes_tool}" fold "${page}" "${release}" \
    docs/_release_notes)" || die "${page} could not be folded."
  folder="${folded%% *}"
  if [ "${folder}" != - ]; then
    git rm -q -r "docs/_release_notes/${folder}"
    report="The \`## ${release}\` section's loop is folded into the text it"
    report="${report} draws (${folded##* } notes from"
    report="${report} docs/_release_notes/${folder}/, now removed)."
  else
    report="The \`## ${release}\` section was already text."
  fi
else
  page="$(node "${notes_tool}" page "${release}")" ||
    die "${line} has no docs/v${mn}.x/ or docs/v${mn}.0/release-notes.md."
  last="$(sed -n "s#^[0-9a-f]*[[:space:]]*refs/tags/\(v${mn//./\\.}\.[0-9][0-9]*\)\$#\1#p" \
    <<<"${tags}" | sort -V | tail -n 1)"
  since=""
  if [ -n "${last}" ]; then
    git fetch -q origin "refs/tags/${last}" ||
      die "${last} could not be fetched."
    since="$(git show -s --format=%cI 'FETCH_HEAD^{commit}')" ||
      die "${last}'s commit has no date."
  fi
  gh pr list --base "${line}" --state merged --limit 1000 \
    --json number,title,body,url,files,mergedAt > "${work}/all.json" ||
    die "the merged pull requests into ${line} could not be listed."
  node -e '
    const fs = require("fs");
    const all = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const since = process.argv[2] ? Date.parse(process.argv[2]) : 0;
    fs.writeFileSync(process.argv[3], JSON.stringify(all.filter(
      function (p) { return Date.parse(p.mergedAt) > since; })));
  ' "${work}/all.json" "${since}" "${work}/prs.json" ||
    die "the pull requests could not be read."
  git fetch -q origin refs/heads/develop ||
    die "origin has no branch develop."
  mkdir -p "${work}/develop"
  if git cat-file -e 'FETCH_HEAD:docs/_release_notes' 2>/dev/null; then
    git archive FETCH_HEAD docs/_release_notes | tar -x -C "${work}/develop"
  fi
  rc=0
  gathered="$(node "${notes_tool}" gather "${page}" "${release}" "${line}" \
    "${work}/prs.json" "${work}/develop/docs/_release_notes" \
    "${allow_owed:---}" "${page}")" || rc=$?
  report="Gathered from the pull requests merged into \`${line}\` since"
  report="${report} ${last:-the line began} (${since:-ever}):"$'\n\n'
  report="${report}${gathered}"
  if [ "${rc}" -ne 0 ]; then
    printf '%s\n' "${report}" >&2
    die "the notes were refused (above); nothing was pushed."
  fi
fi
node "${notes_tool}" section "${page}" "${release}" > "${work}/notes.md" ||
  die "${page} has no usable \`## ${release}\` section; nothing was pushed."

previous="$(tr -d '[:space:]' < VERSION)"
printf '%s\n' "${release}" > VERSION
node common/version.js --sync-manifests >/dev/null ||
  die "node common/version.js --sync-manifests failed."
# tests/version.js pins VERSION's text; it follows the release.
if [ -f tests/version.js ] && [ "${previous}" != "${release}" ]; then
  pinned="t.equal(raw.trim(), '${previous}',"
  count="$(grep -cF "${pinned}" tests/version.js || true)"
  [ "${count}" = 1 ] ||
    die "tests/version.js does not pin '${previous}' once (${count})."
  old="${previous//./\\.}"
  # The literal alone: the message beside it names no version (#2806).
  sed -i -e "s/t\.equal(raw\.trim(), '${old}',/t.equal(raw.trim(), '${release}',/" \
    tests/version.js
  # And its message names no release (a dated sentence would go stale).
  ! grep -A2 -F "t.equal(raw.trim(), '${release}'," tests/version.js |
    grep -qF "${previous}" ||
    die "tests/version.js's pin message still names ${previous}: make" \
        "it name no release."
fi
git add -A
git commit -q \
  -m "Release ${release}: VERSION, the manifests and the release notes" \
  -m "Prepared by tests/tools/prepare-release.sh ${line}." ||
  die "nothing to commit."

starts="Merging it changes \`VERSION\` on \`${line}\` from \`${previous}\` to"
starts="${starts} \`${release}\`, which has no tag yet, so the **Build"
starts="${starts} container** run of that push is the release: it builds and"
starts="${starts} checks both images, then waits for **one approval** in the"
starts="${starts} \`release\` environment (rcbjLevvel, on the web or GitHub"
starts="${starts} Mobile; the person who merges may not approve it). Once"
starts="${starts} approved it pushes both images to both registries, makes"
starts="${starts} \`v${release}\` and \`v${release}.<build>\`, publishes the"
starts="${starts} GitHub release with the notes below, and moves \`${mn}\` and,"
starts="${starts} when it is the newest release, \`latest\`."
if [ "${previous}" = "${release}" ]; then
  starts="**\`VERSION\` on \`${line}\` already says \`${release}\`, so merging"
  starts="${starts} this does NOT start the release by itself.** After the"
  starts="${starts} merge, start it: \`gh workflow run build-container.yml"
  starts="${starts} --ref ${line}\`; it then waits for the same one approval."
fi
{
  echo "Prepares release **${release}** of \`${line}\`. Preparing published"
  echo "nothing."
  echo ""
  echo "${starts}"
  echo ""
  if [ "${line}" = main ]; then
    echo "This pull request is the merge of \`develop\` into \`main\`"
    echo "(${merged_files} files), plus one commit: \`VERSION\`, the"
    echo "manifests and the release notes."
    echo ""
  fi
  echo "## The release notes (\`${page}\`, \`## ${release}\`)"
  echo ""
  echo "${report}"
  echo ""
  echo "<details><summary>The section, as the GitHub release will carry" \
       "it</summary>"
  echo ""
  cat "${work}/notes.md"
  echo ""
  echo "</details>"
  echo ""
  echo "Prepared by \`tests/tools/prepare-release.sh ${line}\`."
} > "${work}/body.md"

if [ "${dry}" = true ]; then
  echo "=== prepare-release ${line}: ${release} (dry run; nothing pushed) ==="
  if [ "${line}" = main ]; then
    echo "--- the merge of develop: ${merged_files} files"
    git diff HEAD^ HEAD
  else
    git diff "${base}" HEAD
  fi
  echo "=== the pull request: ${branch} -> ${line} ==="
  echo "Title: Release ${release}"
  echo ""
  cat "${work}/body.md"
  exit 0
fi

git push -q origin "HEAD:refs/heads/${branch}" ||
  die "${branch} could not be pushed (it is never forced)."
gh pr create --base "${line}" --head "${branch}" \
  --title "Release ${release}" --body-file "${work}/body.md" ||
  die "the pull request could not be opened; ${branch} is pushed: open it" \
      "with gh pr create --base ${line} --head ${branch}."
