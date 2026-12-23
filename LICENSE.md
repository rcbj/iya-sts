```
Business Source License 1.1

Parameters

Licensor:             Iya CyberSecurity Solutions, LLC

Licensed Work:        iya-sts 0.1 and later
                      The Licensed Work is (c) 2026 Iya CyberSecurity
                      Solutions, LLC.

Additional Use Grant: None

Change Date:          Four years from the date the Licensed Work is
                      published.

Change License:       MIT License

Production use of the Licensed Work requires a commercial license, which
Iya CyberSecurity Solutions, LLC grants only as part of a paid support
subscription. For a subscription, or for information about alternative
licensing arrangements for the Licensed Work, please contact Iya
CyberSecurity Solutions, LLC.

Notice

The Business Source License (this document, or the "License") is not an Open
Source license. However, the Licensed Work will eventually be made available
under an Open Source License, as stated in this License.

License text copyright © 2017 MariaDB Corporation Ab, All Rights Reserved.
"Business Source License" is a trademark of MariaDB Corporation Ab.

-----------------------------------------------------------------------------

Business Source License 1.1

Terms

The Licensor hereby grants you the right to copy, modify, create derivative
works, redistribute, and make non-production use of the Licensed Work. The
Licensor may make an Additional Use Grant, above, permitting limited
production use.

Effective on the Change Date, or the fourth anniversary of the first publicly
available distribution of a specific version of the Licensed Work under this
License, whichever comes first, the Licensor hereby grants you rights under
the terms of the Change License, and the rights granted in the paragraph
above terminate.

If your use of the Licensed Work does not comply with the requirements
currently in effect as described in this License, you must purchase a
commercial license from the Licensor, its affiliated entities, or authorized
resellers, or you must refrain from using the Licensed Work.

All copies of the original and modified Licensed Work, and derivative works
of the Licensed Work, are subject to this License. This License applies
separately for each version of the Licensed Work and the Change Date may vary
for each version of the Licensed Work released by Licensor.

You must conspicuously display this License on each original or modified copy
of the Licensed Work. If you receive the Licensed Work in original or
modified form from a third party, the terms and conditions set forth in this
License apply to your use of that work.

Any use of the Licensed Work in violation of this License will automatically
terminate your rights under this License for the current and all other
versions of the Licensed Work.

This License does not grant you any right in any trademark or logo of
Licensor or its affiliates (provided that you may use a trademark or logo of
Licensor as expressly required by this License).

TO THE EXTENT PERMITTED BY APPLICABLE LAW, THE LICENSED WORK IS PROVIDED ON
AN “AS IS” BASIS. LICENSOR HEREBY DISCLAIMS ALL WARRANTIES AND CONDITIONS,
EXPRESS OR IMPLIED, INCLUDING (WITHOUT LIMITATION) WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND
TITLE.

MariaDB hereby grants you permission to use this License’s text to license
your works, and to refer to it using the trademark “Business Source License”,
as long as you comply with the Covenants of Licensor below.

Covenants of Licensor

In consideration of the right to use this License’s text and the “Business
Source License” name and trademark, Licensor covenants to MariaDB, and to all
other recipients of the licensed work to be provided by Licensor:

1. To specify as the Change License the GPL Version 2.0 or any later version,
   or a license that is compatible with GPL Version 2.0 or a later version,
   where “compatible” means that software provided under the Change License can
   be included in a program with software provided under GPL Version 2.0 or a
   later version. Licensor may specify additional Change Licenses without
   limitation.

2. To either: (a) specify an additional grant of rights to use that does not
   impose any additional restriction on the right granted in this License, as
   the Additional Use Grant; or (b) insert the text “None”.

3. To specify a Change Date.

4. Not to modify this License in any other way.
```

---

## What is not under the Business Source License

The licence above has governed this repository since 2026-09-30. Every
release and commit published before that is under the MIT licence it was
published with, and stays so.

The byte-identical copies of the parent project's files (below) are MIT.
What was written by somebody else keeps its own licence. `REUSE.toml`
declares each path in machine-readable form and `LICENSES/` holds the texts:

| Path | From | Licence |
|---|---|---|
| `xacml/conformance/` | The OASIS XACML 3.0 conformance test suite, taken from [`authzforce/core`](https://github.com/authzforce/core). `xacml/conformance/PROVENANCE.md` records the full chain — OASIS XACML TC, then AT&T (April 2014, MIT), then AuthzForce — together with the one link in that chain that public sources do not establish. Its own `LICENSE` file sits beside it. | Apache-2.0 |
| `xacml/pep-corpus/oasis/` | The embedded PEP corpus's cases (#2024): the OASIS suite's mandatory cases above, converted by `rust/crates/sts-xacml/tests/pep_corpus.rs` (the policies verbatim, the request as attributes, the expected answer the reference engine's). A modified form of the suite, so under its licence; `xacml/pep-corpus/README.md` says what changed. The manifest, `enforcement.json` and the README beside them are MIT, so the MIT `iya-pep-<lang>` packages can vendor the whole corpus. | Apache-2.0 (cases), MIT (the rest) |
| `spiffe/protos/` | The SPIRE API SDK's protobuf definitions, the SPIFFE Workload API and the SPIFFE Broker API, copied verbatim. | Apache-2.0 |
| `common/specification_schemas/openapi-3.1-schema-2025-09-15.json` | The OpenAPI 3.1 meta-schema, iteration 2025-09-15, as [spec.openapis.org](https://spec.openapis.org/oas/3.1/schema/2025-09-15) publishes it from the OpenAPI Initiative's [`OAI/OpenAPI-Specification`](https://github.com/OAI/OpenAPI-Specification) (copyright The Linux Foundation), copied byte for byte (#2672). The response check holds the pieces of an OpenAPI document an answer relays to it. | Apache-2.0 |
| `common/crypto_impl/contexts/credentials_v1.json`, `credentials_v2.json`, and the copies of both in `rust/crates/sts-crypto/contexts/` | The W3C Verifiable Credentials JSON-LD contexts. | W3C Software and Document License |
| `admin-ui/natural_earth/` | Country outlines derived from Natural Earth's 1:50m Admin 0 – Countries by `tests/tools/natural-earth.js`. | Public domain |
| `tests/client-lab/patches/pivapplet-yubikey-attestation.patch` | A patch to [`arekinath/PivApplet`](https://github.com/arekinath/PivApplet)'s `PivApplet.java` (#2056) that makes the client lab's virtual PIV card attest as a YubiKey 5. It is a modified form of that file, so it is under that file's licence. It is applied to the pinned upstream source only when the TEST image `tests/client-lab/` is built. That build also fetches PivApplet, SmartPGP (GPL-2.0), jcardsim (Apache-2.0) and Oracle's Java Card API jar, and installs vsmartcard's vpcd (GPL-3.0). None of these is in this repository or in the service image. | MPL-2.0 |
| `tests/saml-peers/shibboleth/shibboleth-cantor.repomd.xml.key` | The Shibboleth Consortium's package-signing OpenPGP public key, as [shibboleth.net](https://shibboleth.net/downloads/service-provider/RPMS/cantor.repomd.xml.key) publishes it, unchanged, so the TEST image `tests/saml-peers/shibboleth/` checks the Consortium's packages against a pinned key. | A published public key (`LicenseRef-Published-Public-Key`) |
| `docs/assets/fonts/` | Latin subsets of [Inter](https://github.com/rsms/inter) (variable weight) and [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) (regular), as packaged by fontsource, for the documentation theme (#2312). The font names are the upstream names. | SIL Open Font License 1.1 |

The Business Source License above covers every other file, with one
exception. The rest of `common/crypto_impl/` (all but `pqc.js`, `pqc_x509.js` and
`xmldsig.js`, this repository's own since #363), the eight Kerberos codec files
in `kerberos/` and the non-`local` jobs in `tests/protocol/` are byte-identical
copies of the parent project's files. They have the same owner and keep the
parent project's MIT licence (`LICENSES/MIT.txt`), and carry no header because
they may not be edited here.

## How each file says so

Every source file this repository owns starts with two
[SPDX](https://spdx.dev/) lines. They come after a `#!` line or
`// @ts-check` where the file has one:

```
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
```

Files that cannot carry a comment (JSON, Markdown, data), the copies above,
and the third-party trees are covered by `REUSE.toml`. Together they meet the
[REUSE specification](https://reuse.software/), and `reuse lint` passes.
`tests/copyright_notices.js` fails when a source file this repository owns
lacks the two lines, when a file that may not be edited here was given them,
or when `REUSE.toml` names a licence with no text in `LICENSES/` or a
third-party path that no longer exists. `env/generate_defaults.js` writes the
lines into `env/defaults.js`.

## Runtime dependencies in the service image

The service image installs the npm packages in `package.json`'s
`dependencies`. Each carries its own licence in its `node_modules/`
directory:

| Licence | Packages |
|---|---|
| MIT | @dagrejs/dagre, @fingerprintjs/fingerprintjs, @noble/hashes, @noble/post-quantum, @xmldom/xmldom, ajv, ajv-formats, body-parser, bowser, bunyan, busboy, croner, express, jsonwebtoken, knex, ldapjs (the `node-ldapjs` submodule, fork `rcbj/node-ldapjs`), pg, qrcode, scimmy, xml-crypto, yauzl, zod |
| MIT-0 | nodemailer |
| BSD-3-Clause | @digitalbazaar/bbs-signatures, @digitalbazaar/ed25519-signature-2020, @digitalbazaar/ed25519-verification-key-2020, @digitalbazaar/security-context, @digitalbazaar/zcap, asn1js, jsonld, jsonld-signatures, pkijs |
| Apache-2.0 | @grpc/grpc-js, @grpc/proto-loader |
| BSD-3-Clause OR GPL-2.0 | node-forge, used under BSD-3-Clause |
| Unlicense | isbot |
| LGPL-3.0-or-later | openpgp (openpgp.js, #1955), used unmodified as a separate npm module that can be replaced in `node_modules/` |

## Runtime dependencies in the remote PEP image

The remote XACML PEP (`xacml-pep/`) is a Rust binary, and its crates are
compiled into it from crates.io at the versions `rust/Cargo.lock` pins. Each
carries its own licence in the Cargo registry. One of them is named here
because it was added for a protocol rather than a primitive (#1760,
`rust/DESIGN.md` section 7), and one because it is the one signature scheme
OpenSSL does not have (#444, the service's own Rust runtime):

| Licence | Crate |
|---|---|
| MIT | `oidc-caep-risc` 0.3.0 (crates.io; source github.com/rcbj/oidc-caep-risc-rust, the same owner): the reverse proxy's OpenID Connect relying party and CAEP/RISC receiver |
| Apache-2.0 | `zkryptium` 0.9.0 (crates.io; source github.com/Cybersecurity-LINKS/zkryptium): BBS signatures, for bbs-2023 credentials |

The npm packages' transitive dependencies, and the optional packages under
`peerDependencies` — the cloud SDKs, and the attribute sources' database
drivers `mysql2` and `tedious` (MIT) and `oracledb` (Apache-2.0 OR UPL-1.0) —
carry their licences the same way. The test suite's
tools, corpora and conformance suites are fetched or built into the TESTS
image only. None of them is in the service image or committed here, and
`tests/CLAUDE.md` names each one's pin and licence.

---

## Third-party notices

### JA4 (TLS client fingerprinting)

`tls/client_hello.ts` computes the JA4 TLS client fingerprint, written here
from FoxIO's published specification. JA4 — and only JA4 — is licensed by
FoxIO under the BSD 3-Clause licence below. **The rest of JA4+ (JA4S, JA4H,
JA4L, JA4X, JA4SSH, JA4T and the others) is under the FoxIO License 1.1, which
restricts commercial use; none of it is implemented in this repository, and
none may be added under this notice.**

```
Copyright (c) 2026 FoxIO
All rights reserved.
Software: JA4 (TLS client fingerprinting)

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.

* Neither the name of FoxIO nor the names of its contributors may be used to
  endorse or promote products derived from this software without specific
  prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### The Freeman et al. risk model (das-group/rba-algorithm)

`risk/risk_model.ts` is a port of `freeman_rba_score()` and the functions it
calls in [`das-group/rba-algorithm`](https://github.com/das-group/rba-algorithm)'s
notebook, an implementation of Freeman et al., "Who Are You? A Statistical
Approach to Measuring User Authenticity" (NDSS 2016). The notebook is under the
MIT licence below, and the same notice is at the head of the ported file,
where it travels into every image that carries the compiled code.

```
MIT License

Copyright (c) 2022 Stephan Wiefling / Data and Application Security Group

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

The notebook's own test compares against das-group's RBA dataset, which this
repository does not carry; `tests/risk_model.js` instead holds the port to the
notebook's functions run on a synthetic history.

### FingerprintJS (optional browser fingerprinting)

When `risk.fingerprinting` is on, the sign-in screen serves
[FingerprintJS](https://github.com/fingerprintjs/fingerprintjs) v5
(`@fingerprintjs/fingerprintjs`, a dependency) to the browser, as
`/authn/fingerprint.js`. It is served as published, with its licence header
intact. Its licence:

```
MIT License

Copyright (c) 2025 FingerprintJS, Inc

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### The bundled list of common passwords (SecLists)

`common/common_passwords.txt` (and its copy in
`rust/crates/sts-credentials/tables/`) is the list breached-password screening checks
without a network (#3040): [SecLists](https://github.com/danielmiessler/SecLists)'
`Passwords/Common-Credentials/10k-most-common.txt`, copied byte for byte from
commit `e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9`, and shipped in the image.
It is under the MIT licence below. It is not Pwned Passwords, and nothing of
Have I Been Pwned's is in it.

```
MIT License

Copyright (c) 2018 Daniel Miessler

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Risk-scoring datasets are not distributed

Risk scoring (issue #62) reads geolocation, ASN, Tor exit, IP reputation, FIDO
metadata and breached-password data. **None of it is part of this repository,
its container images or its tests.** Each is an administrator-supplied input:
the deployment obtains it under its provider's terms — DB-IP Lite (CC BY 4.0,
with a link back that the Risk console page draws), IPinfo Lite (CC BY-SA
4.0), the Tor Project's exit list, FireHOL's lists (each constituent list
under its own terms), the FIDO Metadata Service (FIDO Alliance terms), Pwned
Passwords (HIBP's terms), MaxMind GeoLite2 (the GeoLite EULA, not yet
supported) — and pulls it into its own database at install time with
`risk/risk_install.ts`. **No provider's data is imported until somebody has
accepted that provider's current terms, and each acceptance is recorded** —
who, when, through which door, from which deployment, and the terms text —
in the deployment's database and audit log (`risk/risk_terms.ts`). IPinfo
data in particular must remain isolated in that database and must not be
bundled with a software distribution. The fixtures in `tests/` are synthetic:
documentation address ranges and invented names in each provider's format.
`tests/no_third_party_datasets.js` fails if a provider's file is ever added. The
bundled list of common passwords above is not one of these providers' data:
it is SecLists', under the MIT licence, which permits redistribution.
