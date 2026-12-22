<!--
A PORT into a maintenance branch (1.2.x, 1.1.x, ...): docs/v1.3.x/branching.md,
*Security fixes and older releases*. Use it with ?template=port.md on the
compare URL. Two lines are read by tests/tools/prepare-release.sh:

* `ports: #N` names the DEVELOP pull request this ports (the one that
  added the develop release note), not the issue. A develop note that names
  the branch in `backport` counts as ported only when a merged port names
  its develop pull request.
* `## M.N.x release note` is the note for the branch's next patch, whichever
  it turns out to be: write the LINE (`## 1.1.x release note`), never a
  patch number. A note for a patch that has already shipped stops the
  release from being prepared. Write `None` and the reason when there is
  nothing for the notes.
-->

ports: #

## What it changes on the branch

## M.N.x release note

### Kind: what changed

What changes for somebody running the release, or `None` and why.
