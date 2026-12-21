# CI dependency mirror: a portable recipe

How iya-sts stopped losing CI runs to a package registry's rate limit
(#2264), written so the same pattern can be applied to any repository and any
package ecosystem. The iya-sts implementation is the reference:
`tests/tools/maven-deps.sh`, `tests/tools/maven-resolve.sh`,
`tests/tools/maven-deps/Dockerfile`, `.github/workflows/maven-deps.yml`, and
`tests/CLAUDE.md`, *The Maven drivers' dependencies*.

## The problem

A cold CI build downloads its dependencies from a public registry every
time. When the registry throttles the runner's shared IP address (HTTP 429)
or has a bad minute, the build fails and so does everything after it. Retries
help, but they do not remove the dependency on the registry. The fix is to
keep a copy of exactly what the build needs in a registry you control, and to
build offline from it.

## The pattern

1. **A deps image.** An OCI image `FROM scratch` that holds one directory: the
   ecosystem's populated local cache (a Maven repository, an npm cache, a
   wheelhouse, ...). It is pushed to `ghcr.io/<owner>/<repo>/mirror/<eco>-deps:<key>`
   and kept **private**.
2. **Keyed by the lockfile.** `<key>` is a sha256 over everything that decides
   what the cache must hold: the lockfile(s), the toolchain version, the
   versions of any build plugins that are also downloaded, and a `LAYOUT`
   number you bump by hand when you change how the image is made. The
   key is content-addressed, so an image is never overwritten and never goes
   stale: new inputs mean a new tag.
3. **One script computes the key**, and every consumer calls it: the publish
   workflow, the Docker build, local launchers, and a test that recomputes
   the key from the files and fails on disagreement. Two copies of the key
   computation is how a build ends up asking for an image that never exists.
4. **One workflow publishes it**, and it is the only place that talks to the
   public registry on purpose. It runs on a push to the default branches
   when an input changes, and by hand (`workflow_dispatch`). It checks for
   the tag first (`docker buildx imagetools inspect`) and builds and pushes
   only when it is absent. Not on pull requests: their lockfiles are not
   reviewed, and fork PRs cannot push anyway.
5. **The build consumes it offline.** In a Dockerfile, mount the image's
   directory into the RUN step that installs dependencies, and run the
   package manager in offline mode (table below). An offline package manager
   that misses an artifact FAILS, naming it; it never quietly goes online.
6. **Fallback when the tag is absent** (a PR that changes the lockfile, or the
   minutes between merging such a change and the workflow finishing): the
   build resolves online, with retry and exponential backoff. Slower, exposed
   to the rate limit again, but never broken by the mirror's absence.
7. **Integrity is checked twice before publishing**: the resolved artifacts
   against the lockfile's hashes, and an offline re-resolution from a copy
   of the cache in a `RUN --network=none` step. An image that cannot build
   offline is never published.

## Keys and offline flags, per ecosystem

| Ecosystem | Key inputs | Populate (in the deps image) | Build offline | Integrity | Rate-limits in practice? |
|---|---|---|---|---|---|
| Java / Maven | every `pom.xml`, Maven version, versions of plugins invoked (they are downloaded too), your own jar sha256 list if any | run the real goals once with `-Dmaven.repo.local=/m2` (`dependency:go-offline` misses plugins resolved lazily) | `mvn -o -Dmaven.repo.local=/m2 ...`; mount read-write (`rw`), Maven writes tracking files even offline | `--strict-checksums` when populating; Maven has no lockfile, so pin jars with a `sha256sum -c --strict` list | **Yes.** Maven Central answers 429 to busy shared runner IPs; iya-sts lost two full runs to it (#2264) |
| Node / npm | `package-lock.json` (or `npm-shrinkwrap.json`), Node major and npm version | `npm ci --cache /npm-cache --ignore-scripts` | `npm ci --offline --cache /npm-cache` | the lockfile's `integrity` (sha512) is checked by `npm ci` | Occasionally: registry.npmjs.org returns 429 under heavy anonymous load; rare for one repo |
| Python / pip | the hashed requirements lock (`pip-compile --generate-hashes`), Python version **and platform/ABI** (wheels are platform-specific: key per platform or build one image per platform) | `pip download --require-hashes -r requirements.txt -d /wheels` | `pip install --no-index --find-links /wheels --require-hashes -r requirements.txt` | `--require-hashes` | Rarely: PyPI is CDN-served and publishes no download limit |
| C# / NuGet | `packages.lock.json` (`RestorePackagesWithLockFile`), `global.json` SDK version, `nuget.config` | `dotnet restore --locked-mode --packages /nuget` | `dotnet restore --locked-mode --source /nuget --packages /nuget` (a folder is a valid source) then `dotnet build --no-restore` | `--locked-mode` checks `contentHash` | Sometimes: api.nuget.org throttles with 429 |
| Go modules | `go.sum`, `go.mod`'s `go`/`toolchain` lines | `GOMODCACHE=/gomod go mod download` | `GOMODCACHE=/gomod GOPROXY=off GOFLAGS=-mod=mod go build ./...` (prefer `-mod=readonly` in CI, so go.mod cannot change); `GOTOOLCHAIN=local` | go.sum is checked against the cache; with `GOPROXY=off` nothing is fetched | Rarely a 429; transient stream errors from proxy.golang.org do happen (iya-sts saw them) |
| Rust / cargo | `Cargo.lock`, toolchain (`rust-toolchain.toml`) | `cargo vendor --locked /vendor` (print the `[source]` replacement into `.cargo/config.toml`), or `CARGO_HOME=/cargo cargo fetch --locked` | `cargo build --frozen` (`--offline --locked`), with the vendored source configured or `CARGO_HOME=/cargo` | `Cargo.lock` checksums; vendored crates carry `.cargo-checksum.json` | Rarely: crates are served from a CDN (static.crates.io); the API has a crawler limit, not a download one |
| C++ / Conan 2 | `conan.lock`, the profile (compiler, version, settings) | `conan install . --lockfile=conan.lock --build=missing` with `CONAN_HOME=/conan` (or `conan cache save` to a tarball) | `conan install . --lockfile=conan.lock --no-remote` with `CONAN_HOME=/conan` (or `conan cache restore`) | lockfile recipe revisions; `conan cache check-integrity "*"` | Not commonly reported for ConanCenter |
| C++ / CMake FetchContent | the `FetchContent_Declare` lines (pin `URL_HASH` or a commit `GIT_TAG`), CMake version | `cmake -S . -B b -DFETCHCONTENT_BASE_DIR=/fc` | `cmake -S . -B b -DFETCHCONTENT_BASE_DIR=/fc -DFETCHCONTENT_FULLY_DISCONNECTED=ON` | `URL_HASH SHA256=...` on every declaration | **Yes** for GitHub: unauthenticated API calls are limited to 60/hour per IP, and release/archive downloads are throttled under load |
| Base images | the image tag | `docker buildx imagetools create` (copies every platform) | a named build context per `FROM` | pin by digest where it matters | **Yes.** Docker Hub limits anonymous pulls per IP |

## The Docker side

The deps image (iya-sts: `tests/tools/maven-deps/Dockerfile`):

```dockerfile
FROM --platform=$BUILDPLATFORM <toolchain image> AS resolve
COPY <lockfiles> /src/
RUN <populate /cache online, with retry>; <check hashes>
RUN --network=none cp -a /cache /check && <build offline from /check>
FROM scratch
COPY --from=resolve /cache /cache
```

Resolving on `$BUILDPLATFORM` and copying into `scratch` lets one build push
`linux/amd64,linux/arm64` without emulation, for ecosystems whose cache is
platform-independent (Maven, npm without native addons, Go source, cargo
sources). For pip wheels and Conan binaries it is NOT: key by platform.

The consuming Dockerfile selects the image or an empty stage with a build
arg, so the context can always be passed and the arg decides:

```dockerfile
ARG DEPS=deps-none                   # before the first FROM
FROM scratch AS deps-none            # empty: the fallback
FROM ${DEPS} AS deps
...
RUN --mount=type=bind,from=deps,target=/deps,rw ./build.sh
```

`build.sh` checks `/deps/cache`: present, build offline; absent, resolve
online with retry and backoff. A launcher passes
`--build-arg DEPS=<eco>-deps --build-context <eco>-deps=docker-image://<ref>`
only after the key script has seen the image. Facts this rests on (BuildKit,
tested): a named context that no `FROM` or `--from` names is never resolved,
so a context pointing at a missing tag is harmless; a `docker-image://`
context finds an image in the local image store before any registry, so a
locally built deps image can be tested before it is pushed; a named context
whose name equals a stage name REPLACES that stage, so do not name the stage
what you name the context.

Repositories that do not build in Docker can use the same image:
`docker create --name d <ref> noop && docker cp d:/cache <dest> && docker rm d`
before the build step. `actions/cache` keyed by the lockfile hash is the
lighter alternative there; it is per repository, evicted after seven days
unused and capped in size, where the ghcr.io image is permanent and can be
shared between repositories.

## The publish workflow (shape)

```yaml
on:
  push:
    branches: [develop, main]
    paths: [<every key input>, <the key script>, <the deps Dockerfile>, <this workflow>]
  workflow_dispatch:
permissions: { contents: read, packages: write }
concurrency: { group: deps-${{ github.ref }}, cancel-in-progress: false }
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ secrets.GITHUB_TOKEN }}" | docker login ghcr.io -u "${{ github.actor }}" --password-stdin
      - uses: docker/setup-buildx-action@v3      # docker-container driver, for multi-platform
      - run: ./tools/deps.sh publish             # inspect the tag; build --push only if absent
      - run: <fail if the package is not private>   # gh api .../packages/container/<pkg> --jq .visibility
```

The workflow's `paths` must list every key input; a test should assert it,
because a missed path means the new image is never published and every
build silently takes the fallback.

## Retry and backoff, for the fallback and the publish step

Wrap the whole resolution, not each download: up to five attempts, 30 s
doubling, with a few seconds of jitter, keeping the partly filled cache
between attempts. Use the package manager's own retry as well where it has
one that honours `Retry-After` (Maven:
`-Daether.connector.http.retryHandler.serviceUnavailable=429,503`; npm:
`--fetch-retries`, `--fetch-retry-maxtimeout`; pip: `--retries`; cargo:
`CARGO_NET_RETRY`; Go and dotnet have none worth tuning).

## Checks worth copying

* A test that recomputes the key from the files and compares it with the
  script's; that every consumer calls the script; that the workflow's
  `paths` cover every input; that a changed lockfile changes the key.
* In the key script, `set -euo pipefail` and `shopt -s inherit_errexit`, and
  assign each `$(...)` to a variable before using it: under plain `set -e`
  a failure inside `echo "$(...)"` is ignored, and a key is printed over
  the refusal.
* A visibility check on the package after every push. A container package
  created by `GITHUB_TOKEN` is private and linked to the repository through
  the `org.opencontainers.image.source` label; a reader in another
  repository needs that package's access settings changed by hand.
* Prove "offline" with `RUN --network=none`, not with the absence of
  download lines in a log: quiet modes print none either way.
