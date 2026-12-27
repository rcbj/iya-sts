# docs/

The user-facing documentation, published as a GitHub Pages site by
`../.github/workflows/pages.yml`.

## The versioned site (2026-11-17)

**The site is versioned, one folder per release LINE, and the pages
being written are in `v1.3.x/`** (`v1.2.x/` until 1.2.0 shipped). Every page name below (`error-codes.md`,
`openapi/`, `debugger/`, ...) is a path inside that folder. What stays at
this root is the Jekyll machinery the versions share and nothing else:
`_config.yml`, `_layouts/`, `_includes/`, `_data/`, `assets/main.scss`,
`assets/search.js` (the header's search box, *Search* below),
`assets/docs-chrome.js` and `assets/fonts/` (the reading layout, #2312),
`release-notes/` (every release's own notes page, *Release notes*
below), `logo.png` (the header draws it on every page, and both Dockerfiles'
`io.artifacthub.package.logo-url` name `docs/logo.png` on main), this file,
`search.md` (the results page) and `index.md`, the landing page that lists
the versions.

* **`v1.0.0/` IS A FROZEN SNAPSHOT** of `docs/` on main at 7907e7e86, the
  site 1.0.0 was published with, taken with `git archive` less the
  machinery above. It is not edited, regenerated or checked: a fix to
  1.0.0's documentation is not something this repository makes after the
  release. `_data/navigation/v1-0-0.yml` is main's `navigation.yml` from
  the same commit, with only its header comment changed.
* **A RELEASE LINE IS NAMED `M.N.x`, AND SO IS ITS FOLDER** (rcbj,
  2026-12-17: "Refer to it as 1.1.x, 1.2.x"). The 1.3 pages are
  `v1.3.x/`, the 1.2 pages `v1.2.x/` and the 1.1 pages `v1.1.x/`; the
  last two were `v1.2.0/` and `v1.1.0/` until that day. A line's patch releases (1.1.1, 1.1.2) share
  its folder and change nothing in it: each adds its own page under
  `release-notes/`. Where text names the documentation set (a label, a
  heading, the switcher, the landing page) it says `1.3.x`; where it
  names a release (`## 1.2.0`, "since 1.1.0", an upgrade) it keeps the
  number. `v1.0.0/` keeps its name: 1.0 has no line of its own.
* **`v1.2.x/` IS THE 1.2.x LINE**, the first LTS line: a snapshot of
  this folder at the `v1.2.0` tag, taken when develop moved on to 1.3.0,
  and its sidebar is `_data/navigation/v1-2-x.yml` from the same tag.
  **It is NOT frozen: it is kept IDENTICAL on develop and on the `1.2.x`
  branch** (rcbj, 2026-12-22), because 1.2.x is still patched and its
  pages change with it. A change to a page in it is made in both, in the
  same PR pair as the fix it documents: the 1.2.x port carries it on
  `1.2.x`, and the develop change carries it here as well as in `v1.3.x/`.
  `git diff origin/1.2.x origin/develop -- docs/v1.2.x` is empty when
  nothing is in flight. On the `1.2.x` branch this is the latest folder,
  so its generators write into it there; on develop they write into
  `v1.3.x/` only, and a generated page here (`error-codes.md`, the OpenAPI
  pages) is copied from the `1.2.x` branch's. Whether its overview
  and sidebar follow the latest's layout, as 1.1.x's do, is not decided:
  `tests/docs_layout.js` holds 1.1.x only.
* **`v1.1.x/` IS THE 1.1.x LINE**: a snapshot of this folder at the
  `v1.1.0` tag (13122f15e, which is main when 1.1.0 shipped). Its text is
  not edited, regenerated or checked, for the same reason as `v1.0.0/`,
  with two exceptions. Its overview (`index.md`) and its sidebar
  (`_data/navigation/v1-1-x.yml`) follow the latest's order and sections
  for the pages 1.1.x has (rcbj, 2026-12-17: the same layout as 1.2.x);
  `tests/docs_layout.js` holds both. Its patch releases' notes are not in
  it: each has its page under `release-notes/` (*Release notes*, below).
* **EVERY GENERATOR AND EVERY TEST TOUCHES THE LATEST FOLDER ONLY**
  (rcbj, 2026-11-17: deliberately simple, to be made cleverer later).
  `common/error_codes.js --docs`, `tests/tools/regenerate-openapi-pages.sh`,
  `tests/tools/regenerate-model-docs.sh` and `common/certificate_trust.ts`
  write into `v1.3.x/`, and the tests that read a page read it there. Each
  names the folder once, as a literal; there is no version-aware machinery.
* **The service links to its OWN version's folder**:
  `common/web_doc_links.ts`'s `ORIGIN`, the footer (`common/web_footer.ts`)
  and the front door (`home/home.ts`) name
  `https://rcbj.github.io/iya-sts/v1.3.x/`.
* **The sidebar is version-aware.** `_includes/version.html` reads the
  version from the page's first path segment, against
  `_data/versions.yml` (newest first; the first row is the latest).
  `_includes/sidebar.html` draws that version's
  `_data/navigation/<nav>.yml` with every `url` prefixed by the folder, so
  a url in a navigation file is the page's address INSIDE its version
  (`/configuration.html`), the API reference's `/api/` included. The
  latest's data file is named `v1-3-x.yml`, not `v1.3.x.yml`, because
  Jekyll drops the dots from a data file's name when it makes the key.
  The older versions keep `v1-2-x.yml`, `v1-1-x.yml` and `v1-0-0.yml`. The header carries the switcher: the version
  read, and each other one linked to the same page when it has it and to
  its overview when it does not. A row's `status`, when it has one, is
  drawn beside that version in the switcher (`_data/versions.yml`). A
  row's `lts: true` marks a long-term support line (rcbj, 2026-12-19,
  #2992; `v1.3.x/support-policy.md` is the policy): the switcher, the
  landing list, `release-notes/index.md` and the layout's line on a
  release's own notes page draw **LTS** beside it. Unlike `status`, it
  stays on the row when the version ships. A
  page of an older version opens with a line naming the latest
  (`_layouts/default.html`).

* **THE API REFERENCE IS PER VERSION TOO** (rcbj, 2026-11-17). TypeDoc
  is not committed: `pages.yml`'s `jsdoc` job generates one reference per
  row of `_data/versions.yml`, the latest from the commit being deployed
  and every other from its row's `ref` (a release tag, `v1.1.0`, `v1.0.0`), each
  with THAT tree's own `run-jsdoc.sh`, and the build copies each to
  `/<folder>/api/`. `api/index.html` here is a redirect to the latest
  version's reference, so the address 1.0.0 published still answers.

* **THE RENAMED FOLDERS' OLD ADDRESSES REDIRECT** (rcbj, 2026-12-17:
  "Make all links redirect to the new stuff so no 404s occur with search
  engines"). Every file the site published under `/v1.2.0/` and
  `/v1.1.0/`, the API references included, still answers.
  `.github/scripts/renamed-version-redirects.sh` reads each
  `_data/versions.yml` row's `was` (the old folder) and writes, into the
  BUILT site in `pages.yml` after the API references are copied in, a
  redirect page at the old address of every HTML page, and a copy of every
  other file (an image served as a redirect page is a broken image). The
  redirect page carries a `<link rel="canonical">` to the new address, a
  `location.replace()` that keeps the query and the `#fragment`, and a
  zero-second meta refresh for a reader with no script: GitHub Pages
  cannot send a 301, and that is the static equivalent search engines
  treat as one. Generated rather than committed, as the top-level
  redirects below are, so a page added to a line is covered with no hand
  edit; `jekyll-redirect-from` was not used because it cannot cover the
  API references (TypeDoc, copied in after Jekyll) or a file that is not a
  page, and would have meant editing the front matter of every 1.1.x page.
  The site has no sitemap; the canonical links are what keeps the old
  addresses from being indexed as duplicates. **Our own links never rely
  on the redirect**: the service, the README and every page name the new
  folders. Keep a row's `was` for as long as the site is published.
* **THE OLD TOP-LEVEL ADDRESSES REDIRECT** (rcbj, 2026-11-17). Every
  address the unversioned site published (`/configure-oauth2-grants.html`),
  which bookmarks and every running 1.0.0 service link to, gets a small
  no-script redirect page to the same page in the newest version that has
  it. `.github/scripts/root-redirects.sh` writes them into the built site
  in `pages.yml`, so none is committed and a new page is covered without a
  hand edit; a real top-level page (`index.md`, `api/index.html`) is
  never overwritten.

**Making the next release's snapshot** (done for 1.2.0, when develop
moved on to 1.3; next when 1.3.0 ships and develop moves on to 1.4, with
the numbers moved up one): `git mv` the pages in `v1.2.x/` to `v1.3.x/`
and restore `v1.2.x/` from the `v1.2.0` tag, which is what `v1.1.x/` was
made from for 1.1.0. The 1.2.x line then gets its patch notes as 1.1.x
does (above). Add the new row at the TOP of `_data/versions.yml` and its
`_data/navigation/<nav>.yml`, drop `status` from the row that just
shipped and give it the release's tag as its `ref`, and repoint every
reference to the latest
folder: `git grep -n 'docs/v1\.2\.x'` and `git grep -n 'iya-sts/v1\.2\.x'`
find them, and so does a path joined as `'docs', 'v1.2.x'` (generators,
tests, `REUSE.toml`, the prose catalogs, the `CLAUDE.md` files, the
README). A translated catalog changes only the path; its entry's `en`
hash is updated to the new English, since the wording did not change.
`REUSE.toml` keeps the MIT annotation of each frozen debugger chapter as
well as the latest one.
**The release notes are folded in at the same time** (*Release notes*,
below): `prepare-release.sh main` replaces the loop in the shipping
release's page, `release-notes/v1.2.0.md`, with the text it renders (every
note under its heading, in the page's order: the kinds, then the issue
number; each body as written, its links pointed at `../v1.2.x/`) and
deletes `_release_notes/v1.2.0/`, so the page is static text like every
other. Then make the next release's page, `release-notes/v1.3.0.md`, from
`notes.skeleton()`'s front matter with a `## 1.3.0` section holding the
loop with its folder names changed, add `_release_notes/v1.3.0/`, and move
`tests/release_notes.js`'s paths to it. A built site of the shipping release, before and after the
fold, must render the same entries.

## Release notes: one file per change (#2218, rcbj 2026-11-25)

**EVERY RELEASE HAS A PAGE OF ITS OWN, IN ONE PLACE FOR EVERY LINE** (rcbj,
2026-12-18: "it should be its own release notes page (in common place)").
`release-notes/vM.N.O.md` holds one release's notes as its one `## M.N.O`
section, under the front matter `title`, `release` and `release_order`
(M, N and O at a thousand each, what the lists sort by; a test holds it to
`release-prepare-notes.js` `skeleton()`, which makes a new page).
`release-notes/index.md` lists them by line, newest first, and marks a
prerelease; a page outside every version folder draws them in its
sidebar; and each version's sidebar item *Release notes* is `root: true`,
an item `_includes/sidebar.html` does not prefix with the folder.
A line's old `release-notes.md` (`v1.3.x/`, `v1.2.x/`, `v1.1.x/`, `v1.0.0/`, frozen
or not) is a page that sends the reader to `release-notes/`, and to the
line's release page when the address carries a `#` section, so no link a
search engine or a frozen page holds is lost. A link in a release's page
names a line's page as `../v1.1.x/ldap.md`.

**A change to the release being written adds a FILE of its own and never
edits `release-notes/v1.3.0.md`** (`v1.2.0.md` until 1.2.0 shipped).
Almost every pull request that dropped
out of the develop merge queue on 2026-11-24/25 dropped on a conflict in
that page, because every change appended at the same spot. The file is
`_release_notes/v1.3.0/<issue>-<slug>.md` (the slug a few lowercase words
of the title, hyphenated). That folder keeps the RELEASE's number, not the
line's: it holds the notes of release 1.3.0, which the `## 1.3.0` section
of `release-notes/v1.3.0.md` gathers, and it goes when that release is
folded in. **The first note of a release makes its folder**: git keeps no
empty one, so between develop's move to a release and its first note the
page's loop names a folder that is not there, which `tests/release_notes.js`
allows (and folding such a page is refused).

```markdown
---
title: "LDAP messages have a maximum size before bind"
kind: security
issue: 2220
pr: 2236
---
The paragraph or paragraphs you would have written under 1.3.0, in
markdown. A link is relative to `docs/v1.3.x/` (`[LDAP](ldap.md#limits)`).
```

* **`kind`** is one of `security`, `behaviour-change`, `added`,
  `changed`, `fixed`, `dependency` (a library bump), `metadata`, and
  decides the GROUP the note is drawn in (rcbj, 2026-12-18): `### Security`,
  `### Behaviour changes`, `### New features`, `### Changes`, `### Fixes`,
  `### Dependencies`, `### Metadata`, in that order, a group drawn only
  when it has notes. **Metadata** (rcbj, 2026-12-19) is a change to what
  describes a release rather than to what it does, such as the tags an
  image carries; it is last because it is the least urgent for an
  operator.
  Each note is a `####` heading: its **`title`**, a sentence that starts
  with a capital (a package and its version keep their case,
  `protobufjs 7.6.6`) and carries no label, since the group says it.
  `heading` is gone with the labels it existed to keep.
* **`pr`** is the pull request that adds the note, and the heading ends
  with it, linked: the pull request's number only, never the issue
  (rcbj, 2026-12-18). The author adds it once the pull request has its
  number. A note without one is drawn without a link, so it is optional to
  `tests/release_notes.js`, which holds that a `pr` given is a number;
  every note had one when the field arrived (backfilled from the develop
  merge that added each file; a note migrated by #2222 names the first
  pull request that carried its issue).
* **A `security` note carries `backport`** (rcbj, 2026-12-16): the
  maintenance branches that need the fix too (`"1.1.x"`), each owing a pull
  request there, or `"none — "` and why none does. It is decided when the
  fix is written, so a patch release is never assembled by searching
  develop's history (`v1.3.x/branching.md`, *Security fixes and older
  releases*).
* **The body has no `#`, `##` or `###` heading** (it would break the page's
  outline); `####` is fine, and is drawn as `#####` under the note's own
  `####`. Two notes for one issue take two slugs.
* **The page gathers them at build**: `_config.yml` declares the
  `release_notes` collection with `output: false`, and the `## 1.3.0`
  section of the page is a Liquid loop over the notes under
  `_release_notes/v1.3.0/`, drawn by group (above) and by issue number
  within a group. Two notes of one issue come in no fixed order. The
  page's "On this page" list shows `h2` and `h3` only, so it lists the
  release and its groups, not the notes, which is what rcbj asked for.
  `release-prepare-notes.js` `fold` draws the same text when the release
  is prepared (`grouped()`). The body arrives already
  converted to HTML, which is why `jekyll-relative-links` (a generator that
  runs on the page's own source) never sees its links, and the loop turns
  `.md"` and `.md#` into `.html` itself.
* **A released version's section stays static text**, on this page and on
  the frozen pages; the fold at release time is in *Making the next
  release's snapshot*, above.
* `tests/release_notes.js` holds the names, the front matter, the kinds,
  the links and the loop. It cannot build the site; a change to the loop
  is checked by building it, which works locally with GitHub's own image
  (`ghcr.io/actions/jekyll-build-pages`, `bundle exec jekyll build` with
  `BUNDLE_GEMFILE=/Gemfile`, since its entrypoint needs a GitHub token for
  the metadata plugin), removed afterwards.

**A maintenance release's `## M.N.O` section takes the same shape**
(rcbj, 2026-12-18; 1.1.1 was the first): `### Security`, `### Fixes`,
`### Dependencies`, `### Metadata` (and any other of the seven groups, in
their order, when a patch changes something that is none of them), each
entry a `####` sentence with no label, ending with its pull request.
**`prepare-release.sh` reads and writes that form**
(`release-prepare-notes.js` `gather`): a port's note is in the section
already when an entry ends with its pull request or has its heading
without the label, and a note it adds goes into its group as a `####`
entry with its pull request — `### Security:`, `### Fixed:` and
`### Metadata:` in a port's `## M.N.x release note` say which group, a
title `<package> <version>` is Dependencies, a develop note a port carried
goes by its `kind`, and a note nothing places is refused by name, so the
person preparing it writes it into the section by hand.

**The change log on a GitHub release is `## What's changed in M.N.O`**,
GitHub's generated list rewritten by `tests/tools/release-changelog.js`
(its header has the rules): each product change one line, its pull
request first and no author; the documentation-only and the CI /
release-tooling / test-only pull requests one line each, decided by their
files; the merger's batches dropped; *Full Changelog* still lists
everything. The workflow appends it to the release notes when it publishes
(`.github/workflows/build-container.yml`, *Publish the GitHub release*).

**The split with `CLAUDE.md` is by AUDIENCE, and it is the thing to get right
when adding a page.** A `CLAUDE.md` answers "why is this code the way it is" for
whoever is about to change it. A page here answers "how do I use this service"
for somebody who is not going to read the source. The same fact belongs in one of
them, not both — if a page here starts explaining why a module inverts a
dependency, it is in the wrong file.

**Do not restate what the service publishes about itself.** This project's
strongest documentation is live: `GET /admin/sts-metadata` lists every endpoint from
the running Express router and cannot go stale, `GET /oauth2/rfc9700` publishes
every requirement with what is and is not enforced, `GET /spiffe` publishes the
forty-two SPIRE methods with a reason for each of the six that are unimplemented,
`GET /admin/ldap/service` says the directory is schemaless, and `GET /admin-api/openapi.json`
is generated from the model in `models/api/` (#1390). A page that copies any of those lists is a
second copy that will be wrong within a month — LINK to them and say what a
reader should look for.

**Every page is plain markdown with a YAML front matter block** carrying `title`
and `nav_order`. Jekyll's `minima` theme renders it. The search index is the
one file a script writes, and it writes it into the built site rather than
into this directory (*Search*, below). The page of the release being
written, `release-notes/v1.3.0.md`, is the one page that is ASSEMBLED, by Jekyll itself and not by a script here
(*Release notes*, above).

**ONE PAGE IS GENERATED, AND IT IS THE EXCEPTION THAT PARAGRAPH NOW NAMES.**
`error-codes.md` is written by `node common/error_codes.js --docs` from the
table in that module, and must not be edited by hand — `tests/error_codes.js`
fails when the two differ. It passes both tests above rather than breaking them:
the list of codes is published by NO endpoint a reader could be linked to
instead (a code is recorded on the audit row and in the log, and is never sent
to a client), and a hand-kept copy of several hundred rows beside the table
they come from is the second copy that is wrong within a week. The page is
committed, so it still reads in the repository and on the site with no build
step here; what the generator replaces is the typing, not the file. **It
carries no count of codes** (#2638): a count is a line every pull request that
adds a code changes, so any two such pull requests conflicted in it, and the
merge queue dropped one each time the other landed. The counts are on
`/admin/error-codes`.

**AND `openapi/` IS THE SECOND (rcbj, 2026-11-06).** Each published API's OpenAPI
document as pages to read, written by `tests/tools/regenerate-openapi-pages.sh`
and held by `tests/openapi_pages.js`. It is a copy of what the service publishes,
which the rule above refuses; rcbj asked for it because a reader of this site
has no running service to ask, and generating it removes the reason for the rule.
A changed operation or model owes a regeneration in the same commit.

**AND THE MODEL READING PAGES ARE THE THIRD (#1390).**
`data-model-directory.md` and `data-model-persistence.md` are written by
`node common/model_emit.js --docs` from the directory catalogue and the
PostgreSQL model, the same model the TypeSpec emitter writes. A host
runs that as `tests/tools/regenerate-model-docs.sh`, because the emitter
is compiled only in an image. They must not be edited by hand.
`tests/model_directory.js` and `tests/model_postgres.js` fail when they
differ. The API models are not another copy of this kind: their reading
form is `openapi/`, above. `postgres-schema.md` stays the explanation of
the tables and is not regenerated. `ldap-schema.md` stays the explanation
of the names.

**AND `supported-algorithms.md` IS THE FIFTH (#2684, rcbj 2026-12-12).**
Every signature algorithm in `common/crypto_impl/algorithm_registry.js`, by
surface, written between two markers by
`node common/crypto_impl/algorithm_docs.js --docs` and held by
`tests/supported_algorithms_page.js`. It copies what `GET /crypto/metadata`
publishes, which the rule above refuses. rcbj asked for it because a reader of
the site (or a search engine, or a language model) has no running service, and
could not find that this service signs with ML-DSA at all. A registry row owes a
regeneration in the same commit. **Every protocol page's
`## Post-quantum support` section links to one of its surface anchors and to
`post-quantum.md`.** The test holds each link to a heading. A new protocol page
owes such a section. `post-quantum.md` itself is written by hand, one row per
use case. A change that moves a use case's post-quantum support changes its
row and the protocol page's section in the same commit.

Adding a page: write the markdown in the latest version's folder, add it
to the right section of that version's `_data/navigation/<nav>.yml` so it
appears in the sidebar, and link it from
`index.md`. A console or portal screen that page explains gets its row in
`common/web_doc_links.ts` in the same change (`admin-ui/CLAUDE.md`, *A link
to the documentation*). There is no index to regenerate.

**A sidebar item may link to a SECTION of another page** (rcbj, 2026-10-30,
#564): the *Authorization* section gathers the pages about a decision
(`authorization.md`, the overview, then XACML, FGA, AuthZEN, the remote PEP,
delegation) and LINKS to the authorization sections that belong on the
OAuth, configuration, GNAP, devices and console pages, rather than moving
them and splitting those pages. Such an item's `url` carries a `#` fragment,
which is a kramdown id of the target page; the sidebar never marks it
current, because `page.url` has no fragment. `tests/doc_links.js` holds
every sidebar fragment, and every link in `authorization.md`, to a heading
of its page, so renaming a heading fails there rather than quietly landing a
reader at the top of a long page.

**The sidebar is four small overrides of minima 2.5.1, the version GitHub
Pages ships**: `_layouts/default.html` (minima's, with the sidebar
beside the content), `_includes/header.html` (the logo, `docs/logo.png`, as
the title, the version switcher, and the menu button a narrow screen
needs), `_includes/sidebar.html` and `assets/main.scss` (minima's
stylesheet imported, then the layout). `_includes/version.html` is the
versioned site's, above. No script draws the menu: the narrow-screen
menu is a checkbox, as minima's own header was, and a version's sections
are `<details>`, closed except the one that contains the page being read
(#2312). The header's search box is
`assets/search.js` (*Search*, below). `header_pages` is gone: it put
every page across the top, and at twenty-six pages that was not navigation.

**The presentation is that same machinery (#2312).** `assets/main.scss`
holds the type (Inter for text, JetBrains Mono for code — the latin
subsets under `assets/fonts/`, SIL OFL 1.1), the 740px measure and the
palette. Light is the default. `assets/docs-chrome.js` does only what
the checkbox and `<details>` cannot: the dark-theme switch, the copy
button on a code block, and the "On this page" list of `h2` and `h3`
when the window is wide enough. The frozen folders' markdown is not
edited for this. A rebuild draws 1.0.0 and 1.1.0 with the current
presentation, because the theme is not a file inside a version folder.

## A link or a `<word>` where a line is wrapped

**A link's text may run over the end of a line.** `jekyll-relative-links` reads
a line at a time and leaves `page.md` in such an address, a 404. `pages.yml`
runs `.github/scripts/docs-page-links.js` on the built site, right after
Jekyll: it corrects the address in the rendered page. If the page is absent
from the current version, it points to the newest version that has it, and
fails the build when no version has it. A local `jekyll build` has the wrong
addresses until the script is run on its `_site`.

**No line may START with a word in angle brackets** (`<id>`, `<the
application>`), in a code span or not: it is read as an HTML element, and the
rest of the page is drawn as plain text. Six pages of 1.3.x were, for that
reason. `tests/docs_page_links.js` holds both.

## Search (#2305)

The header's box searches the guides of the version the reader is on. The
landing page, and `search.md`, search the latest until a query names
another (`?v=v1.0.0`). `assets/search.js` fetches
`<folder>/search-index.json` the first time a reader searches that
version and matches in the browser. The index is not a file in `docs/`.
`pages.yml` runs `.github/scripts/docs-search-index.js` on the built
site, after Jekyll, the API copy and the root redirects, under sudo. The
script reads the rendered HTML, the `<main class="page-content">` only
(the sidebar lists every page), and skips `<folder>/api/` (the TypeDoc
tree). A new page is included on the next build, with no hand edit. A
local `jekyll serve` has no index until the script is run on that
`_site`, and the box then says the index is not available.

**An UNLISTED page** (front matter `unlisted: true`, rcbj 2026-12-06 for
the post-quantum passkey demonstration videos) is published and linked from
nowhere: no sidebar row, no link from another page, no release note.
`_includes/head.html` (minima's, with this one line added) gives it a robots
`noindex, nofollow`, and the script leaves it out of the search index.
Listing it later is removing the flag and adding the links.

**How a video was made is on ONE page, `how-the-videos-are-made.md`, never on
the video's page** (rcbj, 2026-12-16). The video page stays clean: one sentence
linking to its section there, `how-the-videos-are-made.md#<page>`, in the
page's own *How it was made* section (or one made for it before *Related*).
The page has the method once and, per video page, a table of the tools that
page's videos used: what was recorded, the browser control and capture, the
narration (and that the voice is synthetic), the composition, the encoding and
the scripting by Claude Code. Name only what that video used. A new video page
owes its section there. An unlisted video page is not named on it: its own
unlisted production page carries the tools.

**The videos are on YouTube, on the channel @iyasec** (rcbj, 2026-12-21:
the Pages artifact had passed GitHub's 1 GB limit, the MP4s being most of
it). A page plays one with `{% include video.html file="x.mp4"
length="N min M s" %}`, never a `<video>` or an `<iframe>` of its own; the
include reads the video's YouTube id from `_data/videos.yml`, keyed by the
file name, which `tests/tools/video-ids.js <videos-manifest.json>` writes
from the uploader's manifest. **Every LINK to a video is plain markdown with
the id written in it**, `[Watch on YouTube](https://www.youtube.com/watch?v=ID)`
on the line straight after each player, and the video's title (its YouTube
title without the trailing ` | iya-sts`) as the text of any other link:
GitHub's own view of a page, which `_config.yml` calls the case that
matters most, renders no Liquid, so an include there is raw text and a link
drawn by one would be no link at all. The test holds every inline id to
the data file's entry. **A video with no id is drawn from its MP4, and only
the six YubiKey videos may have none** (rcbj: they are not uploaded, and
keep their MP4s in `v1.3.x/videos/` and `v1.2.x/videos/`); their links are
`[x.mp4](videos/x.mp4)`. `introduction-video.md` (#3196), whose video is
not uploaded either, keeps its own `<video>` tag. **No other MP4 is in the
repository**: an uploaded video's file was removed from both folders, and
an old `.../videos/x.mp4` address answers 404 (GitHub Pages cannot redirect
a file that is not a page). The player is YouTube's
privacy-enhanced one, in a box of the recordings' shape (1280 by 1040,
`.video-embed` in `assets/main.scss`). `tests/docs_videos.js` holds it.
A new video is uploaded first, and its page names it by the file name it
was uploaded under.

`search.md` stays at this root, outside every version folder, so a frozen
version's pages are not edited to add a results page. The box on a frozen
version still searches that version: the script indexes every folder
`_data/versions.yml` names.

**A protocol page has one shape**: Features, Development and
product mode, Configuration (a table of every `common/config.js` key for the
family: setting, environment variable, default, runtime, what it does), Design
decisions, In the running service, Related. The configuration table is a copy
of rows in `common/config.js` and will drift when a row changes — the live
source is the protocol's console page and `GET /admin-api/config`, and the
table says so; update it when you change a row for that family.

## `debugger/`, a chapter that is mostly a COPY (#1717, 2026-11-13)

**rcbj asked for the embedded debugger's documentation to be a chapter here.**
Two of its pages are this service's own and are written like any other page
here: `debugger/index.md`, the chapter and its table of guides, and
`debugger/access.md`, which covers reaching the debugger, who may use it, turning it on, and
`DEBUGGER_IMAGE=debugger-none`. **Everything else under `debugger/` is a
COPY of the id-proto-debugger user guides at the release the image embeds
(0.9.5)** — its `docs/v0.9.5/oauth2-oidc/`, `saml/` and `wstrust/` with the
screenshots, `saml-assertion.md`, `saml-decoders.md`, `jwt-tools.md`,
`digital-signature.md` and `what-is-a-protocol-debugger.md` — under that
project's MIT licence (`REUSE.toml`).

The copies were changed in exactly these ways, and a refresh repeats them:
`nav_order` added; a note under the title saying where the page came from;
`https://localhost:3000` → `https://localhost:8444` and `:4000` → `:8444/api`
(the embedded build's own addresses); "the mock STS" → iya-sts; links to this
site made relative; links to debugger pages that were NOT copied pointed at
`github.com/rcbj/id-proto-debugger/blob/<release>/docs/v<release>/`; and
the "start it from a checkout" and "regenerating the screenshots" passages replaced by
pointers to `access.md` and to that project. Its developer notes (`kerberos.md`,
`scim.md`, `ssf.md` and the rest, which begin by listing the source files they
cover) were not copied: this directory is for somebody using the service.

**A bump of `DEBUGGER_IMAGE` owes a refresh of the copies**, or the guides
describe a debugger the image no longer carries; the release named in
`index.md`, in each page's note and in the GitHub links is the one to move.

## `spec-compliance-roadmap.md` is the official record of what is not built (rcbj, 2026-12-19)

**What this service deliberately does not implement, or not yet, in a
specification it claims — what, why and the roadmap — is recorded on ONE
page, `spec-compliance-roadmap.md`, and that page is the official record.**
One section per protocol family, each a heading whose kramdown id is the
family (`#authzen`, `#asvs`, `#gnap`, `#kerberos`, `#acme`, ...), each row
*what / why / roadmap* with a roadmap value from the page's legend (in
progress, waiting on the specification, parked, not scheduled, not
planned) and the ticket where there is one. **A new gap or decision is
recorded there first**, in the change that makes it, and the family's
protocol page lists it in one line in its `What is not built yet, and why`
section, which links to the family's section there; closing a gap removes
its row in the same change. The page links to, and does not copy, the live
coverage notes (`/admin/sts-metadata`), `spec-departures.md` (defaults that
are weaker, stricter or different) and `what-is-not-checked.md`
(development mode). A protocol page's section heading is exactly `What is
not built yet, and why`, so every link to it is
`<page>.md#what-is-not-built-yet-and-why`.

## `sessions.md` and `caep-events.md`, and the line between them

`sessions.md` and `caep-events.md` are close enough together that the split
needs stating, or the next person to add to either will add to the wrong one:

* **`sessions.md` defines the NOUN.** What a session IS in each of the three
  senses this service uses the word, what the record holds, how one is created
  and ended, and the six places one is visible. It is the page every other one
  can point at instead of re-explaining.
* **`caep-events.md` is about what goes OUT.** Which activity fires each of the
  eight CAEP events, what each carries, and the three gates one passes on its
  way to a receiver.

Both were written against a rule this directory already had and which they
strain: *do not restate what the service publishes about itself.* The catalogue
of CAEP members IS published live, at `/admin/caep` and `/admin-api/caep`, so
that page links to it and documents the TRIGGERS instead — which no endpoint
can report, because a trigger is a fact about the code. The same test decided
`sessions.md`: the session RECORD's fields are published nowhere, so they are
written out; the row shape of `/admin-api/sessions` is in the OpenAPI document,
so it is not.

## `directory.md`, and the pages that own one object

`directory.md` is the Directory chapter. A user and an application are
protocol-independent, and that pair is what the service is about. The
chapter says how they relate to a policy, and which page configures
each. It does not restate the object. The objects' own pages stay where
they are:

* **`people.md` defines the person.** The subject, the filing name, and
  sign-in names (`stsPseudonym`, #644). The attribute rows stay in
  `ldap-schema.md`, the console's Users page stays in `admin-console.md`,
  how an identity is placed stays in `ldap.md`, and the session record
  stays in `sessions.md`.
* **`applications.md` defines the application.** The identifier, the
  filing name, the name each protocol calls it, and a registration
  beside a sighting, then its fields, the console page and the
  per-application settings.
* **`policies.md` is which profile applies**, and the attribute policy's
  fields. The split with the kind's own page is the section below. An
  XACML policy in `ou=policies` is `authorization.md` and `xacml.md`, not
  a profile.
* **`agents.md` is the agent register** (#3028). The entry, the lifecycle
  and the credential references. The attribute rows stay in
  `ldap-schema.md`.

A new fact about how the three objects relate goes in `directory.md`. A
new fact about one object goes on that object's page. The sidebar's
*Configuring a person*, *Configuring an application* and *Configuring a
policy* items are sections of `directory.md`, so renaming those headings
fails `tests/doc_links.js`.

## `policies.md`, and the pages that own one kind

`policies.md` is the account of **Directory → Policies** after #1234: the
seven kinds, and the one rule they share — the holder names the profile, the
lowest precedence applies, and a dangling name means what that kind says.
The fields of a kind stay on the page that already owned them
(`authentication.md`, `passkeys.md`, `languages.md`, `service-accounts.md`,
`post-login-activities.md`, `configure-scim.md`). A new fact about *which
profile applies* goes in `policies.md`. A new fact about *what a profile's
rows do* goes on the kind's page. The console's documentation link for
`/admin/policies` points here (`common/web_doc_links.ts`).

## The API reference under /api/ is generated, not written here (2026-09-27)

The sidebar's *API reference* is TypeDoc output built from the source's
`/** */` blocks. `.github/workflows/pages.yml` runs it in a `jsdoc` job and
copies the pages into the built site after Jekyll, so nothing under `docs/`
holds them. Locally, `./run-jsdoc.sh` writes the same pages to `./apidocs/`.

- **Tooling:** `tests/tools/jsdoc/` holds the TypeDoc config, a tsconfig, and
  its own pinned TypeScript 6. The repository's TypeScript 7 has no JavaScript
  API for TypeDoc to call.
- **What is covered:** `server.js`, `sts_metadata.ts` and every service
  directory. The TypeDoc exclude list leaves out the eight Kerberos codecs,
  `common/crypto_impl/` and `debugger/embedded/`.
- **Page text:** a function's page shows its JSDoc block and nothing else.
  The `//` prose above it stays in the source.
- **Rebuilds:** `pages.yml` no longer filters on `docs/**`, because a source
  change now changes the site.
