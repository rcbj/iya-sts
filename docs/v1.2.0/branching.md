---
title: Branches and releases
nav_order: 18
---

# Branches and releases

For contributors. More than one release can be active at a time: the next one
is being written while an earlier one still gets fixes. Each has a branch of
its own.

## The branches

| Branch | What it holds | What is merged into it |
|---|---|---|
| `develop` | The next release, 1.2.0 today | Every new feature and every fix |
| `main` | The release published last from `develop` | `develop`, when a release is made |
| `M.N.x`, such as `1.1.x` | The patches of release M.N | Fixes only |

```
develop  ──●────●────●────●────●────●──▶   1.2.0
            \
main         ●  v1.1.0
              \
1.1.x          ●────●────●──▶              v1.1.1, v1.1.2 ...
```

A maintenance branch is cut from its release's tag, so `1.1.x` began as exactly
`v1.1.0`. It is made when that release needs its first patch, and lives for as
long as the release gets fixes. It is never merged back into `develop` or
`main`.

## Where a change goes

* **A new feature** goes into `develop` only.
* **A fix** goes into `develop`, and into the maintenance branch of each
  active release that has the fault.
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

* on `develop`, add a file under `docs/_release_notes/v1.2.0/`;
* on `1.1.x`, add the entry to `docs/v1.1.0/release-notes.md`, under the
  patch's own heading (`## 1.1.1`).

## Security fixes and older releases

Every security fix is checked against each release that still gets patches,
when the fix is made. Nobody searches the history for them when a patch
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
* **Before a patch release is tagged**, every security note on `develop`
  that names the branch is matched to a merged pull request into it.
* **A fix that is not a security fix** is ported only when it is asked for.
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
number after it.

* **From `main`.** Merging `develop` into `main` builds the next release,
  creates its tag (`v1.2.0`) and a draft GitHub release, and publishes its
  images, once the release is approved (below).
* **From a maintenance branch.** When every fix for the patch is in, set
  `VERSION` to the patch (`1.1.1`), run
  `node common/version.js --sync-manifests`, make sure
  `docs/v1.1.0/release-notes.md` has a `## 1.1.1` section first (above
  `## 1.1.0`), and run the whole test suite on the branch. You may tag that commit `v1.1.1` yourself; a tag never moves
  once it names a published release. Then start the **Build container**
  workflow on the branch with `release` ticked and a build number:

  ```bash
  gh workflow run build-container.yml --ref 1.1.x \
    -f release=true -f build_number=0
  ```

  It publishes the release that `VERSION` names, with the same images,
  registries and tags as a release from `main`. It refuses to start when
  `VERSION` is not a release of the branch's line, when the line is not
  older than the one `main` is on, when `v1.1.1` is on another commit, or
  when `docs/v1.1.0/release-notes.md` on the branch has no `## 1.1.1`
  section. That section becomes the GitHub release's notes.

Pushing to a maintenance branch, or starting the workflow there without
`release`, builds and checks the images and publishes nothing. Started by
hand on another branch with `candidate` ticked, the workflow publishes that
branch as a release candidate, such as `1.1.1-candidate`. Ticking both
`candidate` and `release` is refused: the candidate would take the names
the release needs. A candidate goes to Docker Hub only when its job can
read the Docker Hub secrets; otherwise it goes to `ghcr.io` alone and its
run summary says so. A release always goes to both, and fails without
them.

### The approval gate

A release cannot be taken back once it is in the registries, so every
release waits for a person. The repository's `release` environment has one
required reviewer, **rcbjLevvel**, who may not be the person who started the
run, and it admits only `main` and the maintenance branches. The workflow
builds and checks the images first, without waiting. The job that pushes
them, tags the release in git and creates the draft GitHub release then
waits in the Actions tab for **Review deployments**, and publishes exactly
the images that were checked. The build's run summary lists what the
approval covers: the release, both image versions, the commit and both
image IDs. Develop builds and release candidates never wait.

Before it pushes anything, the approved job checks again that the release
is still its own: neither `v1.1.1` nor the build's own tag
(`v1.1.1.<build>`) may name another commit, and neither registry may
already hold a different image as `1.1.1` or `1.1.1.<build>`. A release's
image tags are made once. If a registry cannot be asked, the job fails
rather than guessing, and so does the move of `M.N` and `latest`. If the job fails after the approval, use **Re-run failed jobs**,
which publishes the same build; re-running every job builds a new one, which
is refused.

### Image tags with several release lines

Every release, from `main` or from a maintenance branch, publishes both
images (`iya-sts` and `iya-sts-xacml-pep`, on `ghcr.io/rcbj` and
`docker.io/iyasec`) as `M.N.O.<build>` and `M.N.O`. Two tags float:

* **`M.N`** (`1.1`, `1.2`) is the newest published release of that line.
* **`latest`** is the newest published release of all.

Both move when a release's draft is **published** on the Releases page, not
when it is built, and that move waits for the same approval. Neither ever
moves to a lower version than the one it names. While `latest` names a
1.2.0 candidate, publishing 1.1.1 moves `1.1` and leaves `latest` alone;
publishing 1.2.0 then moves both. A later 1.1.2 moves only `1.1`.

Each move looks at every release line, not only the one just published,
so a later run also finishes the work of an earlier one. That matters
because GitHub keeps only one waiting run: if a third release is published
while one move runs and another waits, the waiting one is cancelled, and
the newest run does its work.

The move starts by itself when a draft is published, or when a pre-release
is changed into a release, but only if the tag's commit has the workflow.
Otherwise, or after a failed run, start it from the line's branch:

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
and no GitHub release. The next published release moves `latest` again by
the usual rule.

### The first release of 1.2.0

The tag `v1.2.0`, with a draft release, was made on a `develop` commit
before these workflows existed. `main`'s build treats a release tag on
another commit as taken and would number its release `1.2.1`. So delete
that tag and its draft before `develop` is merged into `main` for 1.2.0.
`main`'s build then makes `v1.2.0` on its own commit, which contains these
workflows.

Publishing the new draft starts the move of `1.2` and `latest` only if the
tag's commit has `release-published.yml`. If it does not start, run:

```bash
gh workflow run release-published.yml --ref main -f tag=v1.2.0
```

## Related

* [Repository layout](layout.md)
* [Release notes](release-notes.md)
