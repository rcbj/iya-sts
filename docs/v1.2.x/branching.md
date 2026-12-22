---
title: Branches and releases
nav_order: 18
---

# Branches and releases

For contributors. More than one release can be active at a time: the next one
is being written while an earlier one still gets fixes. Each has a branch of
its own.

Which release lines get fixes, of what kind and until when is the
[support policy](support-policy.md): a line is **Active**, **Security only**
or at its **End of life**, and 1.2.x is the first long-term support (LTS)
line. This page is how a fix reaches each line the policy says takes it.

## The branches

| Branch | What it holds | What is merged into it |
|---|---|---|
| `develop` | The next release, 1.3.0 today | Every new feature and every fix |
| `main` | The release published last from `develop` | `develop`, when a release is made |
| `M.N.x`, such as `1.2.x` and `1.1.x` | The patches of release M.N | Fixes only |

```
develop  ──●────●────●────●────●────●──▶   1.3.0
            \         \
main         ●  v1.1.0  ●  v1.2.0
              \          \
1.1.x          ●────●──▶  \                v1.1.1, v1.1.2 ...
                           \
1.2.x                       ●────●──▶      v1.2.1, v1.2.2 ...
```

A maintenance branch is cut from its release's tag, so `1.1.x` began as exactly
`v1.1.0`. It is made when that release needs its first patch, and lives for as
long as the line gets fixes under the [support policy](support-policy.md). It
is never merged back into `develop` or `main`.

## Where a change goes

* **A new feature** goes into `develop` only.
* **A fix** goes into `develop` first, and then into the maintenance branch
  of each line that has the fault and is in a phase that takes it: an
  **Active** line takes every fix, a **Security only** line takes security
  fixes and fixes for critical defects
  ([support policy](support-policy.md#phases)).
* **A fix for a fault that only an old release has** goes into that release's
  branch only.

A patch release changes as little as it can. A change that needs a database
upgrade script never goes into one: moving from 1.1.0 to 1.1.1 must not need a
script.

## Fixing more than one release

1. Open one issue, naming the releases that have the fault.
2. Branch from `develop`, make the fix with its test, and open a pull request
   into `develop`.
3. Branch from the maintenance branch and make the same fix there. Use
   `git cherry-pick -x` when the commit applies. When the code has moved on,
   write the fix again for the older code.
4. Open a second pull request into the maintenance branch, naming the same
   issue.

```bash
git fetch origin
git switch --no-track -c fix/1234-short-name-1.1.x origin/1.1.x
git cherry-pick -x <commit on develop>
git push -u origin HEAD
gh pr create --base 1.1.x
```

Open both at about the same time, so that no active release is left without a
fix that is already public. Run the tests on each branch. A fix that passes on
`develop` has not been tested on `1.1.x`.

Each branch has its own release notes:

* on `develop`, add a file under `docs/_release_notes/v1.3.0/` (the
  release `develop` is writing; it was `v1.2.0/` until 1.2.0 shipped);
* on `1.2.x` or `1.1.x`, write it in the pull request's description,
  under `## 1.2.x release note` or `## 1.1.x release note`. When the
  patch is prepared, the note goes on the patch's own page, such as
  `docs/release-notes/v1.2.1.md`. Every release has a page of its own
  there, in one place for all release lines, and the site publishes them
  from `develop`.

## Security fixes and older releases

Every security fix is checked against each line that still takes security
fixes under the [support policy](support-policy.md), when the fix is made. Nobody searches the history for them when a patch
release is being put together.

* **The release note says which releases need the fix.** A note of kind
  `security` carries `backport`: the maintenance branches that have the fault,
  or `none —` and the reason none does.

  ```markdown
  ---
  title: "an approval covers only what was shown"
  kind: security
  issue: 2799
  backport: "1.1.x"
  ---
  ```

  ```markdown
  backport: "none — the code is new in 1.2.0"
  ```

  The test `tests/release_notes.js` refuses a security note without it.
* **Each branch it names gets its own pull request**, opened at about the
  same time as the one into `develop`, with its own entry in that branch's
  release notes. When the fault is in the old code but the fix cannot be
  carried over, the reason goes in the issue, and the note says
  `none —` and that reason.
* **A port names the `develop` pull request it ports**, on a line of its
  own, and writes its release note for the branch, not for a patch. The
  template `.github/PULL_REQUEST_TEMPLATE/port.md` has both (add
  `?template=port.md` to the compare URL; GitHub reads templates from the
  default branch, `main`, so until 1.2.0 is released copy it from
  `develop`):

  ```markdown
  ports: #2801

  ## 1.1.x release note

  ### Security: an approval covers only what was shown

  When a client changes a GNAP request ...
  ```

  `ports:` names the pull request that added the note to `develop`, not
  the issue: one issue can have many ports. Write `## 1.1.x release note`
  rather than `## 1.1.1 release note`, because nobody knows which patch a
  port will ship in when it is written. Write `None` and the reason when
  there is nothing for the notes.
* **Before a patch release is tagged**, every security note on `develop`
  that names the branch is matched to a merged pull request into it: one
  that names, as `#N`, the `develop` pull request that added the note.
  Mentioning the issue is not enough. A note whose `develop` pull request
  cannot be found counts as not ported. Preparing the release stops while
  a backport is owed, and stops when a pull request merged since the last
  release carries a note for an older patch (`## 1.1.1 release note` while
  preparing 1.1.2): change it to `## 1.1.x release note` and prepare
  again.
* **A fix that is not a security fix** is ported to each line in its
  **Active** phase that has the fault, and to a **Security only** line only
  when it fixes a critical defect
  ([support policy](support-policy.md#phases)). It is ported the same way: its
  own pull request, its own release note.
* **Dependencies:** a security advisory for a package that a maintained
  release uses is fixed on that release's branch as well.

## Tests

A push to `develop`, `main` or an `M.N.x` branch starts the **Tests**
workflow, and so does a pull request into one. The workflow, the test code and
the service all come from the branch being tested, so `1.1.x` is tested by the
tests of 1.1. The API compatibility check compares a pull request with the
branch it is going into.

Those runs leave out the long jobs: the protocol suite in each mode, and the
OpenID conformance plans. Start them by hand for the branch:

```bash
gh workflow run tests.yml --ref 1.1.x
```

A change to how a release is tested is made on that release's branch, because
GitHub reads the workflow from there.

## Versions and tags

The file `VERSION` on each branch holds the release that branch builds, and
`package.json` holds the same number. Every surface reports it with a build
number after it: the moment the image was built, in UTC
(`1.2.0.20261127085500`).

**A release is started by merging a pull request that changes `VERSION`,
and published once one person approves it.** Nobody types a version into a
workflow, and nothing is pushed from a workstation.

### Making a release, step by step

1. **Prepare it.** From any clean checkout, with the GitHub CLI signed in:

   ```bash
   bash tests/tools/prepare-release.sh 1.1.x --dry-run   # look first
   bash tests/tools/prepare-release.sh 1.1.x             # then for real
   ```

   For a maintenance branch it takes the next patch (`1.1.1` after
   `v1.1.0`). For `main` it merges `develop` and takes `develop`'s
   `VERSION`. It sets `VERSION` and the files that carry the same number,
   writes the release's own release notes page
   (`docs/release-notes/v1.1.1.md`, made when it is not there), pushes a branch `release/prepare-1.1.1` and opens a pull request
   into the line. It publishes nothing. The dry run prints the change and
   the pull request's text and pushes nothing.

   The notes of a patch come from the pull requests merged into the line
   since its last release (each one's `## 1.1.x release note` section, so
   write one in every pull request into a maintenance branch; `None` adds
   nothing) and from the `develop` release notes that name the line in
   `backport`. If a note names the line and no merged pull request names
   the `develop` pull request that added it, the backport is still owed,
   and the tool stops and says so (see
   [Security fixes and older releases](#security-fixes-and-older-releases)).
   The notes of a release from `main` are `develop`'s release notes,
   written into the page as text.

   For a maintenance branch it also opens a second pull request, into
   `develop`, from a branch `release/notes-1.1.1`. It puts the same page
   on `develop`, which the website is built from, with this line under the
   heading:

   ```markdown
   *Prerelease: not yet published.*
   ```

   Merge it whenever you like; it publishes nothing. Once `v1.1.1` is a
   published GitHub release, the workflow **Release notes published**
   (`.github/workflows/release-notes-published.yml`, hourly) opens a pull
   request from `release/notes-published-1.1.1` that removes that line. It
   is opened with the workflow's own token, so CI does not start on it by
   itself: close and reopen it, then merge it. GitHub runs a scheduled
   workflow from the default branch, `main`, so this one starts running
   once it reaches `main`, and the repository has to allow GitHub Actions
   to open pull requests (Settings, Actions, General).

   It refuses when the checkout has uncommitted changes, when the release's
   tag exists, when the line is neither `main` nor `M.N.x`, when there
   is nothing to put in the notes, and when `release/prepare-1.1.1` or
   `release/notes-1.1.1` is already on GitHub.
2. **Review and merge the pull request.** The notes in it are exactly what
   the GitHub release will print, so this is where they are corrected.
   Merging it is what starts the release: a push to `main` or a maintenance
   branch that changes `VERSION` to a version with no tag yet. For `main`,
   this pull request is the merge of `develop` into `main`, so merging
   `develop` into `main` this way starts the release by itself. Any other
   push to those branches builds and checks the images and publishes
   nothing.
3. **Approve it.** The **Build container** run builds and checks the
   images, then waits at **Publish the release**. GitHub notifies the
   approver, **rcbjLevvel**, by mail and in GitHub Mobile. Open the run and
   read its summary, *What this run publishes*: the release, both image
   versions, the commit, both image IDs and the release notes as they will
   be printed. Then **Review deployments**, tick `release`, **Approve and
   deploy**. The person who merged the pull request cannot approve it.
4. **That is all.** The one approved job pushes the images to `ghcr.io` and
   Docker Hub, makes the git tags `v1.1.1` and `v1.1.1.<build>`, publishes
   the GitHub release with the notes, moves the image tags `1.1` and, when
   this is the newest release, `latest`, and marks the GitHub release the
   latest when `latest` moved to it. After a release from `main`, merge
   `main` back into `develop` and set `develop`'s `VERSION` to the next
   minor release.

**If a step fails**, open the run and choose **Re-run failed jobs**. It asks
for the approval again and publishes the same build: whatever an earlier
attempt made is kept, and anything that is not this build's is refused.
The build is kept for seven days. After that, a release whose images were
all pushed still re-runs. Otherwise start the workflow on the line, with no
inputs, which builds again under a new build number:

```bash
gh workflow run build-container.yml --ref 1.1.x
```

Do not use **Re-run all jobs** once anything was published: it builds a new
image, and a release's image tags are made once, so it is refused.

**A build made before the release usually holds the `M.N.O` image tag
already, and the release replaces it.** That is the ordinary path, not a
repair: the tag is a candidate's until the release is published. The
release job counts the image under `M.N.O` as a candidate when there is no
git tag `vM.N.O`, no GitHub release `vM.N.O` (published or draft), no
GitHub release whose notes name that image's digest, and no other run of
the workflow, on `main` or on the line's branch `M.N.x`, that reached its
*Publish the images* step for `M.N.O` (an earlier attempt at the same
release, or the same release under way from the other branch, which is
refused, unless it is an
earlier attempt of this same run with this same build, which
**Re-run failed jobs** finishes). It then pushes the
release over it, in both registries and for both images, and the run shows
a notice naming the digest it replaced. Only `M.N.O` moves: the candidate's
own `M.N.O.<build>` tags stay as they are. When any of the four says the
release was made, the job refuses as above.

Started by hand on another branch with `candidate` ticked, the workflow
publishes that branch as a release candidate, such as `1.2.0-candidate`,
without an approval. **Candidates are published to `ghcr.io` only, by
decision**: never to Docker Hub, and no Docker Hub credential is ever given
to the job that publishes them. A release always goes to both registries,
and fails without the Docker Hub credentials.

### The approval gate

A release cannot be taken back once it is in the registries, so every
release waits for a person, once. The repository's `release` environment has
one required reviewer, **rcbjLevvel**, who may not be the person who started
the run, and it admits only `main` and the maintenance branches. Nothing
approves it automatically. The workflow builds and checks the images first,
without waiting. Develop builds and release candidates never wait.

Before it pushes anything, the approved job checks again that the release
is still its own: neither `v1.1.1` nor the build's own tag
(`v1.1.1.<build>`) may name another commit, and neither registry may
already hold a different image as `1.1.1` or `1.1.1.<build>`. If a registry
cannot be asked, the job fails rather than guessing.

It also refuses a run that has gone stale while it waited: one whose
branch has had `VERSION` changed again since the run's commit, or has had
a pull request merged since then with a release note for the release (a
`## 1.1.1 release note` or `## 1.1.x release note` that is not `None`, or a
change to a release notes page). Approving such a run would publish
`1.1.1` without what merged after it. Prepare the release again instead
(the tool adds the newer notes; merged, its pull request starts a new run,
or start the workflow on the line after the merge), and cancel the old run.
A release that is already partly published is finished by a re-run whatever
merged since. The check is in the workflow, so it covers runs started after
it was added, not a run that was already waiting then.

Releases of different lines (`1.1.x` and `main`) may run at the same time;
releases of one line are built one after the other, and **one release is
published by one run at a time, whichever branch it comes from**: a second
run publishing the same version, from the same branch or the other one,
waits for the first and is then refused, because the version's images,
tags or release are the first run's. For `main`, the approved job also asks
again whether the line has a maintenance branch, so a branch cut while the
run waited for its approval stops it. A push that does not
start a release never waits for one, and never holds one up.

`main` releases only the newest release line or a newer one. Lowering its
`VERSION` to an older line (say `1.1.9` while `1.2.0` exists) is refused:
an older line is released from its maintenance branch.

A maintenance branch releases a line below `main`'s, or `main`'s own line
once `develop` has moved on to a higher one. So `1.2.x` may release `1.2.1`
while `main` is still at `1.2.0`, as long as `develop`'s `VERSION` reads
`1.3.0` (or `2.0.0`): the next release from `main` is then `1.3.0`. While
`develop` still reads `1.2.x` the maintenance release is refused, and so is a
line above `main`'s (`1.3.x` beside a `main` at `1.2.0`). The workflow reads
`VERSION` from `main` and `develop` and refuses the release when either
cannot be read.

The other half is enforced on `main`: **once a line has its maintenance
branch, `main` releases nothing of that line.** A release from `main` whose
`VERSION` is `1.2.1` is refused while `1.2.x` exists on GitHub, so a hotfix
merged into `main` cannot race the branch for the same patch. Make the fix
on `1.2.x` instead. A new line from `main` (`1.3.0` beside `1.2.x`) is not
affected. The workflow asks GitHub for the branch before anything is built,
and refuses the release when it cannot ask.

### Image tags with several release lines

Every release, from `main` or from a maintenance branch, publishes both
images (`iya-sts` and `iya-sts-xacml-pep`, on `ghcr.io/rcbj` and
`docker.io/iyasec`) as `M.N.O.<build>` and `M.N.O`. Two tags float:

* **`M.N`** (`1.1`, `1.2`) is the newest published release of that line.
* **`latest`** is the newest published release of all.

Both move in the release's own approved job, after its GitHub release is
published, never when an image is only built. Neither ever moves to a
lower version than the one it names, and each is read again just before it
is moved, so two lines released at once cannot take one lower. While
`latest` names a 1.2.0 candidate, releasing 1.1.1 moves `1.1` and leaves
`latest` alone; releasing 1.2.0 then moves both. A later 1.1.2 moves only
`1.1`. Each move looks at every release line, not only the one released, so
a later run also finishes the work of an earlier one.

If the move failed and cannot be re-run, start it again from the line's
branch (it waits for the same approval):

```bash
gh workflow run release-published.yml --ref 1.1.x -f tag=v1.1.1
```

### Pointing `latest` at an existing image

Nobody pushes to `ghcr.io` or Docker Hub from a workstation: every push,
and every tag moved in a registry, goes through a GitHub Actions workflow.
When `latest` has to be put somewhere the usual rule cannot take it (on
17 December 2026 the two registries' `latest` named different builds), an
operator dispatches **Point latest at an existing tag**
(`point-latest.yml`), naming an image tag that already exists:

```bash
gh workflow run point-latest.yml --ref 1.1.x -f source=1.2.0-candidate
```

It is an explicit override of the usual rule, not a release. It waits for
the same approval as a release (**rcbjLevvel**, in the `release`
environment, who may not be the person who started it), and runs only from
`main` or a maintenance branch. Before it moves anything it checks that
the tag exists in both registries for both images and names the same image
in both, and it refuses to move `latest` to a lower version than the one
it names now (equal versions are allowed). It may name an unreleased
candidate only because the approver agreed to it. It changes no git tag
and no GitHub release. The next release moves `latest` again by the usual
rule.

### The first release of 1.2.0

The tag `v1.2.0`, with a draft release, was made on a `develop` commit
before these workflows existed, and `main`'s `VERSION` already reads
`1.2.0`, so merging `develop` into `main` does not change `VERSION` and does
not start the release. Delete that tag and its draft first (the tag
protection's bypass), merge the pull request
`prepare-release.sh main` opens, and then start the release once by hand:

```bash
gh workflow run build-container.yml --ref main
```

It waits for the approval like any other release.

## Related

* [Support policy](support-policy.md)
* [Repository layout](layout.md)
* [Release notes](../release-notes/index.md)
