# docs/

The user-facing documentation, published as a GitHub Pages site by
`../.github/workflows/pages.yml`.

## The versioned site (2026-11-17)

**The site is versioned, one folder per release, and the pages being
written are in `v1.1.0/`.** Every page name below (`error-codes.md`,
`openapi/`, `debugger/`, ...) is a path inside that folder. What stays at
this root is the Jekyll machinery the versions share and nothing else:
`_config.yml`, `_layouts/`, `_includes/`, `_data/`, `assets/main.scss`,
`logo.png` (the header draws it on every page, and both Dockerfiles'
`io.artifacthub.package.logo-url` name `docs/logo.png` on main), this file,
and `index.md`, the landing page that lists the versions.

* **`v1.0.0/` IS A FROZEN SNAPSHOT** of `docs/` on main at 7907e7e86, the
  site 1.0.0 was published with, taken with `git archive` less the
  machinery above. It is not edited, regenerated or checked: a fix to
  1.0.0's documentation is not something this repository makes after the
  release. `_data/navigation/v1-0-0.yml` is main's `navigation.yml` from
  the same commit, with only its header comment changed.
* **EVERY GENERATOR AND EVERY TEST TOUCHES THE LATEST FOLDER ONLY**
  (rcbj, 2026-11-17: deliberately simple, to be made cleverer later).
  `common/error_codes.js --docs`, `tests/tools/regenerate-openapi-pages.sh`,
  `tests/tools/regenerate-model-docs.sh` and `common/certificate_trust.ts`
  write into `v1.1.0/`, and the tests that read a page read it there. Each
  names the folder once, as a literal; there is no version-aware machinery.
* **The service links to its OWN version's folder**:
  `common/web_doc_links.ts`'s `ORIGIN`, the footer (`common/web_footer.ts`)
  and the front door (`home/home.ts`) name
  `https://rcbj.github.io/iya-sts/v1.1.0/`.
* **The sidebar is version-aware.** `_includes/version.html` reads the
  version from the page's first path segment, against
  `_data/versions.yml` (newest first; the first row is the latest).
  `_includes/sidebar.html` draws that version's
  `_data/navigation/<nav>.yml` with every `url` prefixed by the folder, so
  a url in a navigation file is the page's address INSIDE its version
  (`/configuration.html`), the API reference's `/api/` included. The data file is named `v1-1-0.yml`,
  not `v1.1.0.yml`, because Jekyll drops the dots from a data file's name
  when it makes the key. The header carries the switcher: the version
  read, and each other one linked to the same page when it has it and to
  its overview when it does not. A page of an older version opens with a
  line naming the latest (`_layouts/default.html`).

* **THE API REFERENCE IS PER VERSION TOO** (rcbj, 2026-11-17). TypeDoc
  is not committed: `pages.yml`'s `jsdoc` job generates one reference per
  row of `_data/versions.yml`, the latest from the commit being deployed
  and every other from its row's `ref` (a release tag, `v1.0.0`), each
  with THAT tree's own `run-jsdoc.sh`, and the build copies each to
  `/<folder>/api/`. `api/index.html` here is a redirect to the latest
  version's reference, so the address 1.0.0 published still answers.

* **THE OLD TOP-LEVEL ADDRESSES REDIRECT** (rcbj, 2026-11-17). Every
  address the unversioned site published (`/configure-oauth2-grants.html`),
  which bookmarks and every running 1.0.0 service link to, gets a small
  no-script redirect page to the same page in the newest version that has
  it. `.github/scripts/root-redirects.sh` writes them into the built site
  in `pages.yml`, so none is committed and a new page is covered without a
  hand edit; a real top-level page (`index.md`, `api/index.html`) is
  never overwritten.

**Making the next release's snapshot** (when 1.1.0 ships and develop moves
on): copy `v1.1.0/` to the new release's folder — or, if `v1.1.0/` is
itself to become the frozen copy, `git mv` the current pages to the new
folder and leave `v1.1.0/` as it is on main — add its row at the TOP of
`_data/versions.yml` and its `_data/navigation/<nav>.yml`, and repoint
every reference to the latest folder: `git grep -n 'docs/v1\.1\.0'` and
`git grep -n 'iya-sts/v1\.1\.0'` find them all (generators, tests,
`REUSE.toml`, the prose catalogs, the `CLAUDE.md` files, the README). A
translated catalog changes only the path; its entry's `en` hash is
updated to the new English, since the wording did not change.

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
and `nav_order`. Jekyll's `minima` theme renders it; nothing here is generated by
a script in this repository, and adding one would be a build step to maintain.

**ONE PAGE IS GENERATED, AND IT IS THE EXCEPTION THAT PARAGRAPH NOW NAMES.**
`error-codes.md` is written by `node common/error_codes.js --docs` from the
table in that module, and must not be edited by hand — `tests/error_codes.js`
fails when the two differ. It passes both tests above rather than breaking them:
the list of codes is published by NO endpoint a reader could be linked to
instead (a code is recorded on the audit row and in the log, and is never sent
to a client), and a hand-kept copy of several hundred rows beside the table
they come from is the second copy that is wrong within a week. The page is
committed, so it still reads in the repository and on the site with no build
step here; what the generator replaces is the typing, not the file.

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
versioned site's, above. No script — the narrow-screen
menu is a checkbox, as minima's own header was. `header_pages` is gone: it put
every page across the top, and at twenty-six pages that was not navigation.

**A protocol page has one shape**: Features, Development and
product mode, Configuration (a table of every `common/config.js` key for the
family: setting, environment variable, default, runtime, what it does), Design
decisions, In the running service, Related. The configuration table is a copy
of rows in `common/config.js` and will drift when a row changes — the live
source is the protocol's console page and `GET /admin-api/config`, and the
table says so; update it when you change a row for that family.

## A maintenance release's notes and change log: the format (rcbj, 2026-12-18)

**EVERY RELEASE HAS A PAGE OF ITS OWN** (rcbj, 2026-12-18: "it should be
its own release notes page (in common place)"): `release-notes/vM.N.O.md`,
its one `## M.N.O` section under the front matter `title`, `release` and
`release_order` (`release-prepare-notes.js` `skeleton()` makes a new one).
`prepare-release.sh` writes it on this branch and the same page on
develop, whose `docs/release-notes/` the site is built from;
`v1.1.0/release-notes.md` keeps 1.1.0 and 1.0.0 only. A link in a release's
page names a line's page as `../v1.1.x/ldap.md`, the site's folder.

**That `## M.N.O` section groups its entries
under `### Security`, `### Fixes` and `### Dependencies`, in that order,
and only the groups it has.** Each entry is a `####` heading: a sentence
with a capital (a package keeps its own case, `protobufjs 7.6.6`), no
`Security:` or `Fixed:` label, ending with its pull request,
`([#NNNN](…/pull/NNNN))`, never an issue number. A heading inside an entry
is `#####`. The page's "On this page" list shows `h2` and `h3` only, so it
lists the release and its groups, not the entries, which is what rcbj
asked for. Security is a refusal, revocation, disclosure, stall or
privacy fault; Fixes is anything else broken; Dependencies is a library
bump. Upgrade or recovery steps an operator needs stay in their entry.
**`### Metadata`** (rcbj, 2026-12-19) comes after Dependencies: a change
to what describes a release rather than to what it does, such as the tags
an image carries, and it is last because it is the least urgent for an
operator. A section may also hold `### Changes` (or any of 1.2.0's seven
groups, in their order) when a patch release changes something that is
none of these.

**`prepare-release.sh` reads and writes that form**
(`release-prepare-notes.js` `gather`): a port's note is in the section
already when an entry ends with its pull request or has its heading
without the label, and a note it adds goes into its group as a `####`
entry with its pull request — `### Security:`, `### Fixed:` and
`### Metadata:` in a port's `## M.N.x release note` say which group, a
title `<package> <version>` is Dependencies, and a note nothing places is
refused by name, so the person preparing it writes it into the section
by hand.

**The change log on the GitHub release is `## What's changed in M.N.O`**,
GitHub's generated list rewritten by `tests/tools/release-changelog.js`
(its header has the rules): each product change one line, its pull
request first and no author; the documentation-only and the CI /
release-tooling / test-only pull requests one line each, decided by their
files; the merger's batches dropped; *Full Changelog* still lists
everything. The workflow appends it to the release notes when it publishes
(`.github/workflows/build-container.yml`, *Publish the GitHub release*).

## `debugger/`, a chapter that is mostly a COPY (#1717, 2026-11-13)

**rcbj asked for the embedded debugger's documentation to be a chapter here.**
Two of its pages are this service's own and are written like any other page
here: `debugger/index.md`, the chapter and its table of guides, and
`debugger/access.md`, which covers reaching the debugger, who may use it, turning it on, and
`DEBUGGER_IMAGE=debugger-none`. **Everything else under `debugger/` is a
COPY of the id-proto-debugger user guides at the release the image embeds
(0.9.3)** — its `docs/oauth2-oidc/` with the screenshots, `saml.md`,
`saml-assertion.md`, `saml-decoders.md`, `wstrust.md`, `jwt-tools.md`,
`digital-signature.md` and `what-is-a-protocol-debugger.md` — under that
project's MIT licence (`REUSE.toml`).

The copies were changed in exactly these ways, and a refresh repeats them:
`nav_order` added; a note under the title saying where the page came from;
`https://localhost:3000` → `https://localhost:8444` and `:4000` → `:8444/api`
(the embedded build's own addresses); "the mock STS" → iya-sts; links to this
site made relative; links to debugger pages that were NOT copied pointed at
`github.com/rcbj/id-proto-debugger/blob/<release>/docs/`; and the "start it
from a checkout" and "regenerating the screenshots" passages replaced by
pointers to `access.md` and to that project. Its developer notes (`kerberos.md`,
`scim.md`, `ssf.md` and the rest, which begin by listing the source files they
cover) were not copied: this directory is for somebody using the service.

**A bump of `DEBUGGER_IMAGE` owes a refresh of the copies**, or the guides
describe a debugger the image no longer carries; the release named in
`index.md`, in each page's note and in the GitHub links is the one to move.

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
  directory, never the vendored copies.
- **Page text:** a function's page shows its JSDoc block and nothing else.
  The `//` prose above it stays in the source.
- **Rebuilds:** `pages.yml` no longer filters on `docs/**`, because a source
  change now changes the site.
