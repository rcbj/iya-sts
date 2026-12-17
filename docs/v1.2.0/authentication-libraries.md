---
title: Authentication libraries
nav_order: 21
---

# Authentication libraries

These libraries are the relying party's side of a protocol iya-sts
implements, packaged so an application can sign people in without writing
the protocol itself. They are a set of client libraries for integrating
applications with iya-sts. Each one is written to its specification, so it
also works with other providers that implement the same specification.

There are four server-side libraries — OpenID Connect, GNAP, SAML 2.0 and
WS-Federation — in Node.js, Python, Java, Rust, Go, C#, and C and C++.
There are also two in-browser clients, for OpenID Connect and GNAP, a
Swift client for native macOS apps and a Kotlin client for native Android
apps. Beside them is `iya-pep`, the [embedded Policy Enforcement
Point](#the-embedded-policy-enforcement-point-iya-pep), in seven languages.
Every repository is public and every library is under the MIT License.

| Language | Where the packages are published |
|---|---|
| Node.js (TypeScript and JavaScript) | [npm](https://www.npmjs.com/~rcbj) |
| Python | [PyPI](https://pypi.org/) |
| Java | [Maven Central](https://central.sonatype.com/namespace/com.iyasec), group `com.iyasec` |
| Rust | [crates.io](https://crates.io/), with API documentation on [docs.rs](https://docs.rs/) |
| Go | Git tags `v<version>`, served by the [Go module proxy](https://pkg.go.dev/), with API documentation on pkg.go.dev |
| C# | [NuGet](https://www.nuget.org/profiles/IyaSec) |
| C and C++ | Not published to a package manager; build it from the repository with CMake, or put it in your Conan cache from a clone of a release tag. Releases are tagged on GitHub |
| Swift | [GitHub Releases](https://github.com/rcbj/swift-oidc-caep-native-app/releases), through Swift Package Manager |
| Kotlin (Android) | [Maven Central](https://central.sonatype.com/artifact/com.iyasec/oidc-caep-android), `com.iyasec:oidc-caep-android`, an Android library (AAR) |

Each repository has a test that signs its demo application in to a fresh
iya-sts built from the latest `main` branch. The test then sends two CAEP
events — a credential change and a revoked session — and checks the library
acted on both. A nightly workflow in each repository runs that test with
the rest of the suite.

How a library is called is in that library's own documentation. How
iya-sts behaves as the provider is on the protocol page for that family:
[OAuth 2.0 and OpenID Connect](oauth-oidc.md),
[SAML 2.0 Web Browser SSO](saml2-sso.md),
[WS-Federation](ws-federation.md), [GNAP](gnap.md) and
[Shared Signals](shared-signals.md).

A [narrated video](authentication-libraries-video.md) tours the libraries,
with the six Node.js demos as the examples.

A longer guide to the browser OpenID Connect client, to the Swift client
for native macOS apps and to the Kotlin client for native Android apps, is
[OpenID Connect and CAEP clients](client-libraries.md).

## Signature and encryption algorithms

Every authentication library on this page verifies the post-quantum
signature algorithms iya-sts publishes for that library's protocol, and
accepts an `AKP` key (RFC 9964). A relying party that is not one of these
libraries may still reject ML-DSA, or reject a JWK Set that holds an
`AKP` key. That is why a new realm still signs access tokens ES384 and ID
Tokens RS256 until a client registers another algorithm, and why
`keys.offerKemEncryption` and `keys.encryptionKemAlgs` stay off until an
administrator turns them on. OpenID Connect Discovery also requires RS256
for ID Tokens.

`iya-pep` is not one of these libraries. This section does not describe
what it signs.

The [post-quantum and hybrid overview video](pqc-hybrid-overview-video.md)
shows this section and one library's own algorithms page.

Each library's own page lists every algorithm it verifies, every one it
signs, and, where it decrypts, every one it decrypts. The page is
`algorithms.html` on that library's documentation site, for example
[oidc-caep-risc-java](https://rcbj.github.io/oidc-caep-risc-java/algorithms.html),
[oidc-caep-client](https://rcbj.github.io/oidc-caep-client/algorithms.html),
[gnap-caep-js](https://rcbj.github.io/gnap-caep-js/algorithms.html),
[saml2-sp-python](https://rcbj.github.io/saml2-sp-python/algorithms.html)
and
[wsfed-caep-go](https://rcbj.github.io/wsfed-caep-go/algorithms.html).
The same page exists for every repository named below, including
[Android](https://rcbj.github.io/android-oidc-caep-native-app/algorithms.html)
and
[Swift](https://rcbj.github.io/swift-oidc-caep-native-app/algorithms.html).

### JSON Web Signatures

The OpenID Connect libraries (the seven server-side languages, the browser
client, Swift and Android) and the GNAP libraries (the seven server-side
languages and the browser client) verify a JWS whose `alg` is one of:

* `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (FIPS 204, RFC 9964)
* `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` (FIPS 205)
* `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`,
  `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`,
  `ML-DSA-87-Ed448` (draft-ietf-jose-pq-composite-sigs)

The SAML 2.0 and WS-Federation libraries verify the same names on a
Security Event Token. The key is an `AKP` JWK whose `alg` is the token's.

An OpenID Connect library can sign a DPoP proof and a `private_key_jwt`
client assertion with the same names. A GNAP library can sign an `httpsig`
or detached-JWS key proof with them. The browser clients sign the proofs
they send with the same names, except that the browser GNAP client does
not offer Ed448 for the key it signs with.

Two signatures a library can make are still refused by iya-sts:

* An Ed448 DPoP proof
  ([#2708](https://github.com/rcbj/iya-sts/issues/2708)). Ed25519 DPoP
  works. An Ed448 client assertion is accepted.
* A post-quantum GNAP key proof
  ([#2709](https://github.com/rcbj/iya-sts/issues/2709)). iya-sts
  advertises the algorithms and then refuses the key. Use a classical
  GNAP key until that is fixed.

### XML signatures

Every SAML 2.0 and WS-Federation library verifies these SignatureMethod
URIs, and can sign an XML message with the same methods:

* `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`
* `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65`
* `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87`
* `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s`

XML Signature has no composite method, so none of these libraries signs
or verifies a composite XML signature. iya-sts does not sign XML with
`slh-dsa-shake-128s`, so that URI is not in the verified set. A library's
own page says whether it can sign with that key.

### Encryption

None of these libraries encrypts a protocol message.

* **OpenID Connect** decrypts a nested JWE ID Token and a JWE UserInfo
  response: ML-KEM-512, ML-KEM-768 and ML-KEM-1024, direct and with AES
  key wrap, and the HPKE suites iya-sts offers while
  `keys.offerKemEncryption` is on. The browser client does not decrypt an
  HPKE suite whose AEAD is ChaCha20-Poly1305 (`HPKE-4`, `HPKE-6`,
  `HPKE-9`, `HPKE-9-KE`, `HPKE-11`, `HPKE-11-KE`, `HPKE-13`,
  `HPKE-13-KE`). The server-side, Swift and Android clients do.
* **SAML 2.0 and WS-Federation** decrypt XML Encryption to the relying
  party's key: RSA-OAEP, ECDH-ES, and ML-KEM-512, ML-KEM-768 and
  ML-KEM-1024.
* **GNAP** performs no encryption or decryption.

`keys.offerKemEncryption` is off by default, so a realm does not offer
the ML-KEM and HPKE algorithms until an administrator turns it on. The
OpenID conformance suite, and a client library outside this set, may
reject a discovery list that names an algorithm it does not know.

## Trusting iya-sts's TLS certificate

Every server-side library has a setting for the CA trust chain of
iya-sts's TLS listener: `tlsCa` for OpenID Connect and GNAP, `idpCa` for
SAML 2.0 and WS-Federation. Each repository's install script writes the
whole chain iya-sts publishes at `GET /tls/server-certificate` to the
file that setting names, and the demo's image build copies that file in.
Run the install script again and rebuild the image when you point the demo
at a different iya-sts. The libraries trust only that chain when the
setting is present, and they check the host name against the certificate.

## What the OpenID Connect confidential client checks

The seven server-side OpenID Connect libraries (`oidc-caep-risc` in every
language) behave the same way, with the same JSON configuration keys and
the same defaults. Every check below applies however the client is
created: loaded from a configuration file, or built directly in code.

- **PKCE, `state`, `nonce` and issuer identification.** Every
  authorization request carries an S256 code challenge, a `state` and a
  `nonce`. The response's `iss` parameter (RFC 9207) is checked when the
  provider advertises it, and iya-sts does.
- **Pushed Authorization Requests (RFC 9126).** `par` is `auto` (the
  default), `always` or `never`. `auto` pushes whenever the provider has a
  PAR endpoint. When the provider sets
  `require_pushed_authorization_requests`, `par: never` fails when the
  client is created, and so does `par: always` against a provider with no
  PAR endpoint.
- **DPoP (RFC 9449).** `dpop` is `auto` (the default), `always` or
  `never`. `auto` turns DPoP on when the provider lists ES256 in
  `dpop_signing_alg_values_supported`, which iya-sts does. The client
  sends a proof to the PAR and token endpoints, and to UserInfo and the
  Shared Signals transmitter with the access token's hash (`ath`). It
  sends `dpop_jkt` on the authorization request. When a server answers
  `use_dpop_nonce`, the client retries once with the nonce it was given.
  The token response's `token_type` must be `DPoP` when a proof was sent
  and `Bearer` when none was. The key is an ES256 key pair generated when
  the client is created and held in memory. An application that runs
  several processes names one P-256 key for all of them with `dpopKey`.
- **The ID token's signature.** `idTokenSigningAlgs` is the list of
  algorithms the client accepts, `["RS256"]` by default. Only the
  algorithms in that list that the provider also advertises are used, and
  the client fails at creation when none are left. `none` is never
  accepted, and an HMAC algorithm only when the list names it.
- **The ID token's `typ`, `at_hash` and `iat`.** The header's `typ` must be
  `JWT` or `application/jwt`. When the token response carries an access
  token, the ID token must carry a matching `at_hash`. Setting
  `requireIdTokenTypAndAtHash` to `false` checks each only when it is
  present, for a provider that leaves them out; iya-sts includes both. An
  ID token issued more than `maxIdTokenAgeSec` ago (600 seconds by
  default), or more than `clockToleranceSec` in the future (30 seconds by
  default), is refused.
- **`acr`.** `acrValues` (a string or a list) is sent as `acr_values` on
  every authorization request, and a single sign-in can name its own. When
  values were requested, the ID token must carry an `acr` that is one of
  them. A refresh does not check `acr` again.
- **TLS.** The issuer and every provider endpoint must be `https`, unless
  `allowInsecure` is set, which is for development only. A redirect URI
  and the post-logout redirect URI must be `https`, or `http` on a
  loopback host (`localhost`, `127.0.0.1`, `[::1]`), and so must a
  redirect URI a single sign-in overrides. `allowInsecure` does not relax
  that rule.
- **A token cache per session.** After a sign-in, the client keeps its
  tokens under a session identifier the application chooses. Asking for
  that session's access token returns the cached one while it has more
  than 30 seconds left, and otherwise refreshes it, with a DPoP proof
  when DPoP is on. A failed refresh removes the session. So does a CAEP
  `session-revoked` event for that person, and so does the application
  signing the person out. The cache is in memory by default; an
  application that runs several processes can replace it with a shared
  store. Each library's README names the calls in that language.

**Changes for an application upgrading from an earlier version.** A
provider that does not advertise RS256 needs `idTokenSigningAlgs` set, and
a provider that leaves out `typ` or `at_hash` needs
`requireIdTokenTypAndAtHash: false`. `allowInsecure` no longer allows a
plain `http` redirect URI outside loopback. Each repository's install
script registers its demo at iya-sts with `RS256` as the ID token
algorithm.

## Node.js (TypeScript and JavaScript)

Six modules, published on npm by
[rcbj](https://www.npmjs.com/~rcbj). Each is written in TypeScript and can
be required from JavaScript. Install one with `npm install <name>`. The
`latest` tag is the release from `main`; the `next` tag is the
pre-release from `develop`.

| Module | Description | Repository | Documentation |
|---|---|---|---|
| [`oidc-caep-client`](https://www.npmjs.com/package/oidc-caep-client) | In-browser OpenID Connect public client (PKCE, PAR, DPoP, RFC 9207) with token caching and auto-refresh, and a Shared Signals (SSF) / CAEP event receiver | [rcbj/oidc-caep-client](https://github.com/rcbj/oidc-caep-client) | [documentation](https://rcbj.github.io/oidc-caep-client/) |
| [`oidc-caep-risc-nodejs`](https://www.npmjs.com/package/oidc-caep-risc-nodejs) | Server-side OpenID Connect confidential client: Authorization Code with PKCE, PAR and DPoP, client authentication, a per-session token cache with auto-refresh, and a CAEP and RISC Shared Signals receiver ([what it checks](#what-the-openid-connect-confidential-client-checks)) | [rcbj/oidc-caep-risc-nodejs](https://github.com/rcbj/oidc-caep-risc-nodejs) | [documentation](https://rcbj.github.io/oidc-caep-risc-nodejs/) |
| [`gnap-caep-client`](https://www.npmjs.com/package/gnap-caep-client) | In-browser GNAP (RFC 9635) client: HTTP message signature key proofs, redirect interaction, subject information for user sign-in, key-bound token caching and rotation, and a Shared Signals (SSF) / CAEP event receiver | [rcbj/gnap-caep-js](https://github.com/rcbj/gnap-caep-js) | [documentation](https://rcbj.github.io/gnap-caep-js/) |
| [`gnap-caep-risc-nodejs`](https://www.npmjs.com/package/gnap-caep-risc-nodejs) | Server-side GNAP (RFC 9635) client for traditional web applications: a registered key proved by mutual TLS, HTTP message signatures or detached JWS, key-bound tokens, redirect and push interaction finish, and a CAEP and RISC Shared Signals receiver | [rcbj/gnap-caep-risc-nodejs](https://github.com/rcbj/gnap-caep-risc-nodejs) | [documentation](https://rcbj.github.io/gnap-caep-risc-nodejs/) |
| [`saml2-sp-nodejs`](https://www.npmjs.com/package/saml2-sp-nodejs) | Server-side SAML 2.0 service provider: signed AuthnRequests on HTTP-Redirect or HTTP-POST, and Responses on HTTP-POST, HTTP-Redirect or HTTP-Artifact (with SOAP artifact resolution), validated strictly | [rcbj/saml2-sp-nodejs](https://github.com/rcbj/saml2-sp-nodejs) | [documentation](https://rcbj.github.io/saml2-sp-nodejs/) |
| [`wsfed-caep-nodejs`](https://www.npmjs.com/package/wsfed-caep-nodejs) | Server-side WS-Federation relying party: the passive requestor profile (`wsignin1.0`, `wsignout1.0`, `wsignoutcleanup1.0`) with SAML 2.0 assertions validated strictly, and a CAEP and RISC receiver that ends sessions | [rcbj/wsfed-caep-nodejs](https://github.com/rcbj/wsfed-caep-nodejs) | [documentation](https://rcbj.github.io/wsfed-caep-nodejs/) |

## Python, Java, Rust, Go, C#, and C and C++

The four server-side libraries in the Node.js table also exist in these
languages. The two in-browser clients stay in that table. The Swift client
for native macOS apps is [below](#swift), and so is the Kotlin client for
native Android apps ([Android](#android)).

Each library follows its Node.js module: the same protocol behaviour and
the same JSON configuration keys. `signals` omitted or true keeps the CAEP
and RISC receiver. `false` does not start that receiver and does not
require transmitter metadata, so the library can sign people in at a
provider that does not implement Shared Signals. OpenID Connect and GNAP
also leave `ssf.read` and `ssf.manage` out of the request when `signals`
is false. SAML 2.0 and WS-Federation do not send OAuth scopes, so the flag
only gates the receiver.

The package column is the name in that language, linked to its page on the
registry where it is published. The documentation link is the repository
README.

### Python

Install with `pip install <package>`. Import `gnap_caep_risc`,
`oidc_caep_risc`, `wsfed_caep`, or `saml2_sp`.

| Package | Protocol | Repository | Documentation |
|---|---|---|---|
| [`gnap-caep-risc`](https://pypi.org/project/gnap-caep-risc/) | GNAP | [rcbj/gnap-caep-risc-python](https://github.com/rcbj/gnap-caep-risc-python) | [README](https://github.com/rcbj/gnap-caep-risc-python/blob/main/README.md) |
| [`oidc-caep-risc`](https://pypi.org/project/oidc-caep-risc/) | OpenID Connect | [rcbj/oidc-caep-risc-python](https://github.com/rcbj/oidc-caep-risc-python) | [README](https://github.com/rcbj/oidc-caep-risc-python/blob/main/README.md) |
| [`saml2-sp`](https://pypi.org/project/saml2-sp/) | SAML 2.0 | [rcbj/saml2-sp-python](https://github.com/rcbj/saml2-sp-python) | [README](https://github.com/rcbj/saml2-sp-python/blob/main/README.md) |
| [`wsfed-caep`](https://pypi.org/project/wsfed-caep/) | WS-Federation | [rcbj/wsfed-caep-python](https://github.com/rcbj/wsfed-caep-python) | [README](https://github.com/rcbj/wsfed-caep-python/blob/main/README.md) |

### Java

Java 17. The Maven group is `com.iyasec`, and each artifact is on Maven
Central. Add one to a Maven build:

```xml
<dependency>
  <groupId>com.iyasec</groupId>
  <artifactId>gnap-caep-risc</artifactId>
  <version>0.1.3</version>
</dependency>
```

or to a Gradle build with `implementation("com.iyasec:gnap-caep-risc:0.1.3")`.
The *Version* column below is the latest release on Maven Central when this
page was written; the artifact's own page always shows the current one.
Each repository builds the library module (`library/`), which is the
published artifact, and the demo module (`demo/`), which is not published.

| Artifact | Version | Protocol | Repository | Documentation |
|---|---|---|---|---|
| [`gnap-caep-risc`](https://central.sonatype.com/artifact/com.iyasec/gnap-caep-risc) | 0.1.3 | GNAP | [rcbj/gnap-caep-risc-java](https://github.com/rcbj/gnap-caep-risc-java) | [README](https://github.com/rcbj/gnap-caep-risc-java/blob/main/README.md) |
| [`oidc-caep-risc`](https://central.sonatype.com/artifact/com.iyasec/oidc-caep-risc) | 0.2.2 | OpenID Connect | [rcbj/oidc-caep-risc-java](https://github.com/rcbj/oidc-caep-risc-java) | [README](https://github.com/rcbj/oidc-caep-risc-java/blob/main/README.md) |
| [`saml2-sp`](https://central.sonatype.com/artifact/com.iyasec/saml2-sp) | 0.1.3 | SAML 2.0 | [rcbj/saml2-sp-java](https://github.com/rcbj/saml2-sp-java) | [README](https://github.com/rcbj/saml2-sp-java/blob/main/README.md) |
| [`wsfed-caep`](https://central.sonatype.com/artifact/com.iyasec/wsfed-caep) | 0.1.4 | WS-Federation | [rcbj/wsfed-caep-java](https://github.com/rcbj/wsfed-caep-java) | [README](https://github.com/rcbj/wsfed-caep-java/blob/main/README.md) |

### Rust

Add one with `cargo add <crate>`.

| Crate | Protocol | Repository | Documentation |
|---|---|---|---|
| [`gnap-caep-risc`](https://crates.io/crates/gnap-caep-risc) | GNAP | [rcbj/gnap-caep-risc-rust](https://github.com/rcbj/gnap-caep-risc-rust) | [docs.rs](https://docs.rs/gnap-caep-risc), [README](https://github.com/rcbj/gnap-caep-risc-rust/blob/main/README.md) |
| [`oidc-caep-risc`](https://crates.io/crates/oidc-caep-risc) | OpenID Connect | [rcbj/oidc-caep-risc-rust](https://github.com/rcbj/oidc-caep-risc-rust) | [docs.rs](https://docs.rs/oidc-caep-risc), [README](https://github.com/rcbj/oidc-caep-risc-rust/blob/main/README.md) |
| [`saml2-sp`](https://crates.io/crates/saml2-sp) | SAML 2.0 | [rcbj/saml2-sp-rust](https://github.com/rcbj/saml2-sp-rust) | [docs.rs](https://docs.rs/saml2-sp), [README](https://github.com/rcbj/saml2-sp-rust/blob/main/README.md) |
| [`wsfed-caep`](https://crates.io/crates/wsfed-caep) | WS-Federation | [rcbj/wsfed-caep-rust](https://github.com/rcbj/wsfed-caep-rust) | [docs.rs](https://docs.rs/wsfed-caep), [README](https://github.com/rcbj/wsfed-caep-rust/blob/main/README.md) |

### Go

The module path is `github.com/rcbj/` plus the repository name. The
repositories require Go 1.27. Each release is a `v<version>` git tag, so
`go get github.com/rcbj/<repository>@latest` resolves the latest release
through the Go module proxy, and `@v<version>` pins one.

| Module | Protocol | Repository | Documentation |
|---|---|---|---|
| `github.com/rcbj/gnap-caep-risc-go` | GNAP | [rcbj/gnap-caep-risc-go](https://github.com/rcbj/gnap-caep-risc-go) | [README](https://github.com/rcbj/gnap-caep-risc-go/blob/main/README.md) |
| `github.com/rcbj/oidc-caep-risc-go` | OpenID Connect | [rcbj/oidc-caep-risc-go](https://github.com/rcbj/oidc-caep-risc-go) | [README](https://github.com/rcbj/oidc-caep-risc-go/blob/main/README.md) |
| `github.com/rcbj/saml2-sp-go` | SAML 2.0 | [rcbj/saml2-sp-go](https://github.com/rcbj/saml2-sp-go) | [README](https://github.com/rcbj/saml2-sp-go/blob/main/README.md) |
| `github.com/rcbj/wsfed-caep-go` | WS-Federation | [rcbj/wsfed-caep-go](https://github.com/rcbj/wsfed-caep-go) | [README](https://github.com/rcbj/wsfed-caep-go/blob/main/README.md) |

### C#

The packages target `net8.0`. Add one with `dotnet add package <package>`.

| Package | Namespace | Protocol | Repository | Documentation |
|---|---|---|---|---|
| [`IyaSec.GnapCaepRisc`](https://www.nuget.org/packages/IyaSec.GnapCaepRisc) | `IyaSec.Gnap` | GNAP | [rcbj/gnap-caep-risc-csharp](https://github.com/rcbj/gnap-caep-risc-csharp) | [README](https://github.com/rcbj/gnap-caep-risc-csharp/blob/main/README.md) |
| [`IyaSec.OidcCaepRisc`](https://www.nuget.org/packages/IyaSec.OidcCaepRisc) | `IyaSec.Oidc` | OpenID Connect | [rcbj/oidc-caep-risc-csharp](https://github.com/rcbj/oidc-caep-risc-csharp) | [README](https://github.com/rcbj/oidc-caep-risc-csharp/blob/main/README.md) |
| [`IyaSec.Saml2Sp`](https://www.nuget.org/packages/IyaSec.Saml2Sp) | `IyaSec.Saml` | SAML 2.0 | [rcbj/saml2-sp-csharp](https://github.com/rcbj/saml2-sp-csharp) | [README](https://github.com/rcbj/saml2-sp-csharp/blob/main/README.md) |
| [`IyaSec.WsFedCaep`](https://www.nuget.org/packages/IyaSec.WsFedCaep) | `IyaSec.WsFed` | WS-Federation | [rcbj/wsfed-caep-csharp](https://github.com/rcbj/wsfed-caep-csharp) | [README](https://github.com/rcbj/wsfed-caep-csharp/blob/main/README.md) |

### C and C++

One implementation per protocol, written in C++17. A C program calls it
through the C header, which is an `extern "C"` interface; a C++ program
can use the C++ header's classes. Both link the same library. OpenSSL
provides the cryptography. The libraries are not published to a package
manager; the README says how to build one with CMake.

Each repository also has a `conanfile.py` at its root, so a
[Conan](https://conan.io/) 2 user can clone a release tag and create the
package in their own local cache, then require it as usual. For example:

```sh
git clone --branch v0.2.1 https://github.com/rcbj/saml2-sp-c.git
conan create saml2-sp-c --version=0.2.1 --build=missing
```

That gives `iya-saml2-sp/0.2.1`. The `--version` must be the tag's own
version: the recipe reads it from the checkout's `VERSION` file and refuses
another. The packages are `iya-gnap-caep-risc`,
`iya-oidc-caep-risc`, `iya-saml2-sp` and `iya-wsfed-caep`; each README's
*Using it from Conan* has its own command and version. They are not on
ConanCenter.

| Library | Protocol | Repository | Documentation |
|---|---|---|---|
| `gnap-caep-risc` | GNAP | [rcbj/gnap-caep-risc-c](https://github.com/rcbj/gnap-caep-risc-c) | [README](https://github.com/rcbj/gnap-caep-risc-c/blob/main/README.md) |
| `oidc-caep-risc` | OpenID Connect | [rcbj/oidc-caep-risc-c](https://github.com/rcbj/oidc-caep-risc-c) | [README](https://github.com/rcbj/oidc-caep-risc-c/blob/main/README.md) |
| `saml2-sp` | SAML 2.0 | [rcbj/saml2-sp-c](https://github.com/rcbj/saml2-sp-c) | [README](https://github.com/rcbj/saml2-sp-c/blob/main/README.md) |
| `wsfed-caep` | WS-Federation | [rcbj/wsfed-caep-c](https://github.com/rcbj/wsfed-caep-c) | [README](https://github.com/rcbj/wsfed-caep-c/blob/main/README.md) |

## The embedded Policy Enforcement Point (`iya-pep`)

`iya-pep` is iya-sts's [remote Policy Enforcement Point](remote-pep.md)
built into an application instead of run as a container. It registers with
iya-sts as an embedded PEP bound to one application, and decides in one of
two modes: `local`, where a small XACML 3.0 engine evaluates that
application's own policies in process and refreshes them when a
[`pep-policies-changed`](caep-events.md#this-services-own-event-for-an-embedded-pep-pep-policies-changed)
event arrives, or `central`, where every decision is an AuthZEN evaluation
at iya-sts. Any failure is a refusal, never a Permit.

It is the shared PEP of the server-side libraries in each language, and an
optional dependency of them: an application turns it on with a `pep`
section in the library's configuration, and does not normally call the
package itself. The PEP has a key of its own, certified with
[`issue-pep-credential`](remote-pep.md#provisioning-the-key-issue-pep-credential);
each library's install script runs every step. The first release, 0.1.0,
was published on 2 December 2026. The *Version* column is the latest
release when this page was written.

| Language | Package | Version | Repository |
|---|---|---|---|
| Java | [`com.iyasec:iya-pep`](https://central.sonatype.com/artifact/com.iyasec/iya-pep) on Maven Central | 0.1.0 | [rcbj/iya-pep-java](https://github.com/rcbj/iya-pep-java) |
| Rust | [`iya-pep`](https://crates.io/crates/iya-pep) on crates.io | 0.1.1 | [rcbj/iya-pep-rust](https://github.com/rcbj/iya-pep-rust) |
| Node.js | [`iya-pep`](https://www.npmjs.com/package/iya-pep) on npm | 0.1.1 | [rcbj/iya-pep-nodejs](https://github.com/rcbj/iya-pep-nodejs) |
| Python | [`iya-pep`](https://pypi.org/project/iya-pep/) on PyPI | 0.1.0 | [rcbj/iya-pep-python](https://github.com/rcbj/iya-pep-python) |
| C# | [`IyaSec.IyaPep`](https://www.nuget.org/packages/IyaSec.IyaPep) on NuGet | 0.1.0 | [rcbj/iya-pep-csharp](https://github.com/rcbj/iya-pep-csharp) |
| Go | `github.com/rcbj/iya-pep-go`, through the Go module proxy | v0.1.0 | [rcbj/iya-pep-go](https://github.com/rcbj/iya-pep-go) |
| C and C++ | A [GitHub Release](https://github.com/rcbj/iya-pep-c/releases/tag/v0.1.0), built with CMake | v0.1.0 | [rcbj/iya-pep-c](https://github.com/rcbj/iya-pep-c) |

Each repository's README is its documentation: the modes, the
configuration keys, and how the PEP follows the service's policy revisions.

## Swift

`OIDCCAEPClient` is an OpenID Connect public client (PKCE, PAR, DPoP) and
a CAEP receiver for native macOS apps, the native counterpart of
`oidc-caep-client`. Releases are tagged on GitHub; the first is
[0.1.0](https://github.com/rcbj/swift-oidc-caep-native-app/releases/tag/0.1.0).
Add `https://github.com/rcbj/swift-oidc-caep-native-app` to Swift Package
Manager, for example
`.package(url: "https://github.com/rcbj/swift-oidc-caep-native-app", from: "0.1.0")`,
and depend on the `OIDCCAEPClient` product. The detailed guide is
[OpenID Connect and CAEP clients](client-libraries.md).

| Product | Platform | Repository | Documentation |
|---|---|---|---|
| `OIDCCAEPClient` | macOS 13 or later; Linux desktops too | [rcbj/swift-oidc-caep-native-app](https://github.com/rcbj/swift-oidc-caep-native-app) | [documentation](https://rcbj.github.io/swift-oidc-caep-native-app/) |

## Android

`net.rcbj.oidccaep` is an OpenID Connect public client (PKCE, PAR, DPoP)
and a CAEP receiver for native Android apps, written in Kotlin. It is a
port of the Swift client: the same API shape and protections, with the DPoP
key generated in the Android Keystore (StrongBox where the device has it,
else the TEE), tokens encrypted at rest under a Keystore key, and sign-in
in a Custom Tab. It is an Android library (AAR) on Maven Central: add
`implementation("com.iyasec:oidc-caep-android:0.1.0")` to a Gradle build,
or include the repository's `library` module instead. The detailed guide is
[OpenID Connect and CAEP clients](client-libraries.md).

| Module | Platform | Repository | Documentation |
|---|---|---|---|
| [`com.iyasec:oidc-caep-android`](https://central.sonatype.com/artifact/com.iyasec/oidc-caep-android) 0.1.0, the `library` module (package `net.rcbj.oidccaep`) | Android 9 (API 28) or later | [rcbj/android-oidc-caep-native-app](https://github.com/rcbj/android-oidc-caep-native-app) | [README](https://github.com/rcbj/android-oidc-caep-native-app/blob/main/README.md) |
