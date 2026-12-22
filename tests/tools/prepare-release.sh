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
#          The notes are gathered into the `## M.N.O` section of the
#          release's own page, docs/release-notes/vM.N.O.md (rcbj,
#          2026-12-18: a page per release, made when it is not there; a
#          branch without docs/release-notes/ keeps its line's
#          release-notes.md): every pull request merged into
#          M.N.x after the last release tag's commit that has a
#          `## M.N.x release note` (or `## M.N.O release note`) section in
#          its body, and every develop note whose `backport` names the line
#          and whose port carried no note of its own
#          (tests/tools/release-prepare-notes.js `gather`). A port answers
#          a develop note when it names, as `#N` (`ports: #N`, the port
#          template), the develop pull request that ADDED the note's file
#          (#2908): a develop note naming the line that no merged pull
#          request answers so, or whose develop pull request cannot be
#          found, is a backport OWED, and refuses unless --allow-owed. A
#          merged pull request with a note for ANOTHER patch of the line
#          (`## 1.1.1 release note` while 1.1.2 is prepared) refuses.
#          The same section then goes to DEVELOP's page of the line, marked
#          as a prerelease, on a branch release/notes-M.N.O from
#          origin/develop with a pull request into develop of its own
#          (#2908: the website is built from develop).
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
# `gh pr create --base LINE`; on M.N.x, then, the same for
# release/notes-M.N.O and `gh pr create --base develop`.
#
# IT REFUSES, before anything is pushed: a LINE that is neither `main` nor
# ^[0-9]+\.[0-9]+\.x$; an unclean working tree where it is run; a release
# that already has its tag vM.N.O; a VERSION that is not above every tag of
# its line; an empty (or still Liquid) `## M.N.O` section; a
# release/prepare-M.N.O branch that is already on origin (close or delete
# it first: nothing is overwritten), and on M.N.x a release/notes-M.N.O
# one; a develop that does not merge into main cleanly; on M.N.x, a
# develop with no page of the line.
#
# --dry-run prints the diff (on main, the preparing commit's own diff and
# the merge's file count) and the pull request's body, and on M.N.x
# develop's diff and its pull request's body as well, and pushes nothing.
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
  if [ -d "${work}/develop-tree" ]; then
    git -C "${top}" worktree remove --force "${work}/develop-tree" \
      >/dev/null 2>&1 ||
      echo "prepare-release: left ${work}/develop-tree" >&2
  fi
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
# A maintenance release's notes go to develop's page as well (#2908,
# below), on a branch of their own that is refused the same way.
notes_branch=""
if [ "${line}" != main ]; then
  notes_branch="release/notes-${release}"
  [ -z "$(git ls-remote --heads origin "refs/heads/${notes_branch}")" ] ||
    die "${notes_branch} is already on origin: close its pull request and" \
        "delete it, or merge it; nothing was pushed."
fi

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
  # Those merged before the tag too: a port among them was released in an
  # earlier patch, and answers its develop note (#2908).
  node -e '
    const fs = require("fs");
    const all = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const since = process.argv[2] ? Date.parse(process.argv[2]) : 0;
    fs.writeFileSync(process.argv[3], JSON.stringify(all.filter(
      function (p) { return Date.parse(p.mergedAt) > since; })));
    fs.writeFileSync(process.argv[4], JSON.stringify(all.filter(
      function (p) { return !(Date.parse(p.mergedAt) > since); })));
  ' "${work}/all.json" "${since}" "${work}/prs.json" \
    "${work}/earlier.json" ||
    die "the pull requests could not be read."
  git fetch -q origin refs/heads/develop ||
    die "origin has no branch develop."
  develop="$(git rev-parse FETCH_HEAD)"
  mkdir -p "${work}/develop"
  if git cat-file -e "${develop}:docs/_release_notes" 2>/dev/null; then
    git archive "${develop}" docs/_release_notes |
      tar -x -C "${work}/develop"
  fi
  # A BACKPORT OWED IS MATCHED BY THE DEVELOP PULL REQUEST, NOT THE ISSUE
  # (#2908). Each develop note naming the line is answered by a port that
  # names, as `#N`, the pull request that ADDED the note's file to develop:
  # the merge on develop's first-parent history that brought it in
  # (`Merge pull request #N …`), or, for a commit that is no such merge,
  # the merged pull request into develop GitHub associates with it. One
  # that cannot be found is recorded with the reason, and gather counts it
  # OWED: failing closed, because a note that reads as ported is exactly
  # the fault this replaced. The history has to be whole for the
  # first-parent walk, so a shallow checkout is deepened first.
  if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
    git fetch -q --unshallow origin refs/heads/develop ||
      die "develop's history could not be fetched whole."
  fi
  : > "${work}/develop-prs.tsv"
  while IFS= read -r frag; do
    [ -n "${frag}" ] || continue
    pr=""
    why=""
    added="$(git log -1 --first-parent --diff-filter=A \
      --format='%H %s' "${develop}" -- "docs/_release_notes/${frag}")" ||
      added=""
    if [ -z "${added}" ]; then
      why="no commit on develop's first-parent history adds it"
    elif [[ "${added#* }" =~ ^Merge\ pull\ request\ \#([0-9]+)\  ]]; then
      pr="${BASH_REMATCH[1]}"
    else
      pr="$(gh api "repos/{owner}/{repo}/commits/${added%% *}/pulls" \
        --jq '[.[] | select(.base.ref == "develop" and .merged_at != null)
               | .number] | if length == 1 then .[0] else empty end' \
        2>/dev/null)" || pr=""
      [ -n "${pr}" ] ||
        why="${added%% *} is no merge of a pull request, and GitHub names"
      [ -n "${pr}" ] ||
        why="${why} no one merged pull request into develop for it"
    fi
    printf '%s\t%s\t%s\n' "${frag}" "${pr}" "${why}" \
      >> "${work}/develop-prs.tsv"
  done < <(node "${notes_tool}" backports \
    "${work}/develop/docs/_release_notes" "${line}")
  node -e '
    const fs = require("fs");
    const out = {};
    fs.readFileSync(process.argv[1], "utf8").split("\n").forEach(
      function (l) {
        if (!l) { return; }
        const c = l.split("\t");
        out[c[0]] = c[1] ? { pr: Number(c[1]) } : { pr: null, why: c[2] };
      });
    fs.writeFileSync(process.argv[2], JSON.stringify(out, null, 2));
  ' "${work}/develop-prs.tsv" "${work}/develop-prs.json" ||
    die "the develop pull requests could not be written down."
  rc=0
  gathered="$(node "${notes_tool}" gather "${page}" "${release}" "${line}" \
    "${work}/prs.json" "${work}/develop/docs/_release_notes" \
    "${work}/develop-prs.json" "${allow_owed:---}" "${page}" \
    "${work}/earlier.json")" || rc=$?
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
} > "${work}/body-before.md"
{
  echo ""
  echo "</details>"
  echo ""
  echo "Prepared by \`tests/tools/prepare-release.sh ${line}\`."
} > "${work}/body-after.md"
# A PULL REQUEST'S BODY IS AT MOST 65,536 CHARACTERS (#3112): 1.2.0's
# section alone is 472,848, and `gh pr create` refused it. So the section
# is carried whole when it fits, as before, and otherwise as its headings
# with a link to the page on the branch (release-prepare-notes.js `body`).
# The repository is origin's on GitHub; this repository's, failing that.
repo="$(git remote get-url origin |
  sed -n 's#^.*github\.com[:/]\([^/]*/[^/]*\)$#\1#p' | sed 's#\.git$##')"
repo="${repo:-rcbj/iya-sts}"
node "${notes_tool}" body "${page}" "${release}" pull-request \
  "https://github.com/${repo}/blob/${branch}/${page}" \
  "${work}/body-before.md" "${work}/body-after.md" > "${work}/body.md" ||
  die "the pull request's body could not be made to fit; nothing was" \
      "pushed."

# A MAINTENANCE RELEASE'S NOTES ON THE WEBSITE (#2908). The site is built
# from develop, where the release's own page (`page`, asked in develop's
# tree: docs/release-notes/vM.N.O.md) is what the site shows. So the same
# section goes to develop too, on its own branch
# from develop and its own pull request, under the line's newest section
# and marked as a prerelease (release-prepare-notes.js `prerelease`, whose
# PRERELEASE_MARKER is the line). Once v<M.N.O> is a published GitHub
# release, develop's .github/workflows/release-notes-published.yml opens
# the pull request that removes the marker; that workflow is develop's
# alone, since the page is develop's and GitHub runs a schedule only from
# the default branch's copy of a workflow, so no maintenance branch carries
# it. The develop commit is made here, before
# anything is pushed, so that a page develop does not have refuses as
# cleanly as anything above.
if [ -n "${notes_branch}" ]; then
  git -C "${top}" worktree add -q --detach "${work}/develop-tree" \
    "${develop}" || die "a worktree of develop could not be made."
  devpage="$(cd "${work}/develop-tree" &&
    node "${notes_tool}" page "${release}")" ||
    die "develop has no docs/v${mn}.x/ or docs/v${mn}.0/release-notes.md;" \
        "nothing was pushed."
  (cd "${work}/develop-tree" &&
    node "${notes_tool}" prerelease "${devpage}" "${release}" \
      "${work}/notes.md") ||
    die "develop's ${devpage} could not be written; nothing was pushed."
  git -C "${work}/develop-tree" add "${devpage}"
  if git -C "${work}/develop-tree" diff --cached --quiet; then
    # Already there, word for word, marker and all.
    notes_branch=""
  else
    git -C "${work}/develop-tree" commit -q \
      -m "Release notes: ${release} on develop's page, as a prerelease" \
      -m "Prepared by tests/tools/prepare-release.sh ${line}." ||
      die "develop's page could not be committed."
  fi
  {
    echo "Puts the \`## ${release}\` section of \`${line}\`'s release notes"
    echo "on develop's \`${devpage}\`, the page the website shows, marked"
    echo "as a prerelease. It is the section of the pull request that"
    echo "prepares the release, \`${branch}\` into \`${line}\`, word for"
    echo "word: correct it there, and prepare again."
    echo ""
    echo "Merge it whenever; it publishes nothing. Once \`v${release}\` is"
    echo "a published GitHub release, **Release notes published**"
    echo "(\`.github/workflows/release-notes-published.yml\`) opens the"
    echo "pull request that removes the marker."
    echo ""
    echo "Prepared by \`tests/tools/prepare-release.sh ${line}\`."
  } > "${work}/develop-body.md"
fi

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
  if [ -n "${notes_branch}" ]; then
    echo "=== develop's page: ${notes_branch} -> develop ==="
    git -C "${work}/develop-tree" diff "${develop}" HEAD
    echo "=== the pull request: ${notes_branch} -> develop ==="
    echo "Title: Release notes: ${release} (prerelease)"
    echo ""
    cat "${work}/develop-body.md"
  elif [ "${line}" != main ]; then
    echo "=== develop's page already holds the section; no pull request ==="
  fi
  exit 0
fi

git push -q origin "HEAD:refs/heads/${branch}" ||
  die "${branch} could not be pushed (it is never forced)."
gh pr create --base "${line}" --head "${branch}" \
  --title "Release ${release}" --body-file "${work}/body.md" ||
  die "the pull request could not be opened; ${branch} is pushed: open it" \
      "with gh pr create --base ${line} --head ${branch}."
if [ -n "${notes_branch}" ]; then
  git -C "${work}/develop-tree" push -q origin \
    "HEAD:refs/heads/${notes_branch}" ||
    die "${notes_branch} could not be pushed (it is never forced); the" \
        "release's own pull request is open."
  gh pr create --base develop --head "${notes_branch}" \
    --title "Release notes: ${release} (prerelease)" \
    --body-file "${work}/develop-body.md" ||
    die "the develop pull request could not be opened; ${notes_branch} is" \
        "pushed: open it with gh pr create --base develop --head" \
        "${notes_branch}."
fi
