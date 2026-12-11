// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/crypto_centralised.js
//
// ---------------------------------------------------------------------------
// EVERY CRYPTOGRAPHIC OPERATION IS `common/crypto.js`'S (#453, 2026-10-07).
//
// rcbj's rule, restated on 2026-10-05 during #178: "All crypto operations
// across all protocols and use cases are to be centralized in a common
// module." Signing and verifying, MACs and constant-time compares, digests,
// key derivation, ciphers, key import and export, certificate parsing, key
// generation and random values: a feature module asks `common/crypto.js`, and
// never node's `crypto` itself. #453 moved 130 files onto it, and this file is
// what keeps the 131st from appearing.
//
// Three claims:
//
//   1. no file this repository runs `require`s node's `crypto` (or imports
//      it for a value) except `common/crypto.js` and the two post-quantum
//      engines it is built on (`pq_native.js`, `pq_jose.js`), and the
//      parent project's copies that may not be edited here — `common/
//      vendored/` and the eight Kerberos codec files (#431 decides those
//      case by case). A TYPE-only import (`import type … from 'crypto'`,
//      a JSDoc `import('crypto')`) loads nothing and is allowed;
//   2. the libraries that compute a token format's cryptography — GNAP's
//      macaroon, zcap and Biscuit engines (rcbj's decision of 2026-10-05 on
//      #453) — are required by `common/crypto.js` and nothing else, so it
//      alone holds their keys and decides their algorithms;
//   3. PENDING, the list of files still allowed while a decision about them
//      is open, may only SHRINK: an entry whose file no longer requires the
//      module fails, so a fixed file cannot leave its permission behind;
//   4. a STANDALONE tool — one that runs outside the service's module
//      graph, where crypto.js cannot load — is required by no module the
//      service runs (the tests are not walked, and may).
//
// And since #2647 (rcbj, 2026-12-11: "Everything passes through the crypto
// module"), the ticket's rules 2 and 3 and the half of rule 4 a reading of
// the source can hold:
//
//   5. an ENGINE — `common/crypto_impl/*`, `common/pq_jose.js`,
//      `common/pq_native.js`, `kerberos/krb5_crypto.js`,
//      `kerberos/krb5_primitives.js` — is required by `common/crypto.js` and
//      the other engines alone. A feature module that needs an engine's
//      TABLE reads it through crypto.js too. The one exception is
//      `crypto_impl/algorithm_registry.js` (see NOT_AN_ENGINE);
//   6. a LIBRARY THAT COMPUTES CRYPTOGRAPHY — every package the inventory's
//      `LIBRARIES` classes `algorithm`, `remote` or `hsm` (jsonld, pkcs11js,
//      the KMS and Key Vault SDKs, node-vault, ...), read from there so the
//      two cannot drift — is required by the layer alone. pkijs is the one
//      such package a feature module may still require, to parse and build
//      structures (claim 7 holds the rest of it);
//   7. no file outside the layer that requires pkijs calls one of its
//      CRYPTOGRAPHIC methods — `sign`, `verify`, `getPublicKey`,
//      `verifySignature`, a digest, the OCSP hashes, or the engine itself.
//      The receiver tells a pkijs object from `common/crypto.js`: see
//      `pkijsCryptoCalls()`, and the planted cases the claim is pinned by;
//   8. the inventory's `OUTSIDE` has no row classed `outside` or `pki-layer`
//      but a PENDING file's. A file still waiting for its phase is named in
//      PENDING with the phase, and PENDING may only shrink (claim 3 holds
//      it for every claim above, not only claim 1).
//
// It reads every line that is not a comment, so a comment QUOTING the
// require — this one, `crypto.js`'s header — is not a use. It walks the file
// system rather than `git ls-files`, because it runs in the tests image,
// which has no .git, and skips the compiled x.js beside every x.ts: the
// source is what is checked.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({
  name: 'crypto_centralised',
  level: process.env.STS_LOG_LEVEL || 'info'
});

const ROOT = path.resolve(__dirname, '..');

// The cryptographic inventory, whose `LIBRARIES` says which packages compute
// cryptography (claim 6) and whose `OUTSIDE` says where each file outside the
// layer stands (claim 8).
const inventory = require('../common/crypto_impl/crypto_inventory');

// Directories never walked: generated, somebody else's, not this service's
// runtime (the tests, the deployment trees, the documentation, the Rust
// conversion, the development companion container of #591 — a separate
// party that reaches this service only over its doors, and ships in no
// image of it), or common/crypto_impl/ — the engines common/crypto.js itself
// rests on, which is what they are whoever wrote them (this service's own
// since #1280; they were skipped as the parent project's copies before).
const SKIP_DIRS = new Set(['node_modules', '.git', '.terraform', 'coverage',
                           '__pycache__']);
const SKIP_PATHS = ['.claude', 'node-ldapjs', 'debugger/embedded', 'tests',
                    'deploy', 'docs', 'rust', 'data', 'apidocs',
                    'common/crypto_impl', 'companion'];

// The files that ARE the common module.
const THE_MODULE = ['common/crypto.js', 'common/pq_native.js',
                    'common/pq_jose.js'];

// The Kerberos codec modules (#431), exempt for the same reason as
// common/crypto_impl/: they are the RFC 3961/3962/8009 engines the KDC runs
// on, not callers that could ask crypto.js. This service's own since #1280.
const KERBEROS_COPIES = ['kerberos/krb5_primitives.js',
                         'kerberos/krb5_asn1.js', 'kerberos/krb5_crypto.js',
                         'kerberos/krb5_messages.js', 'kerberos/krb5_ndr.js',
                         'kerberos/krb5_pac.js', 'kerberos/krb5_gss.js',
                         'kerberos/krb5_spnego.js'];

// Files still allowed while a decision about them is open, each with the
// reason. It may only shrink (claim 3): an entry whose file offends none of
// claims 1, 5, 6 and 7 any more fails, so a fixed file cannot leave its
// permission behind.
// Empty from #1280 until #2647: `authn/webauthn.js` was the last entry, kept
// for the parent project's standalone copy of it until rcbj ended that
// (#453). Since #2647 P1 (2026-12-11) it names every file the ticket's later
// phases move onto `common/crypto.js`, each with its phase: P2 Kerberos (the
// modules and the codecs, through `krb5_crypto.js` and the MD4, MD5 and RC4
// of `krb5_primitives.js`), P3 the PKI layer, P4 the key-encryption key.
const P2 = 'P2 (#2647): Kerberos, through kerberos/krb5_crypto.js and ' +
  'krb5_primitives.js';
const P3 = 'P3 (#2647): the PKI layer, through x509.js, key_material.js, ' +
  'pqc*.js and pkijs';
const P4 = 'P4 (#2647): the key-encryption key\'s remote wraps and PKCS#11';
const PENDING = {
  'kerberos/krb5_asn1.js': P2,
  'kerberos/krb5_delegation.ts': P2,
  'kerberos/krb5_fast.ts': P2,
  'kerberos/krb5_gss.js': P2,
  'kerberos/krb5_home.ts': P2,
  'kerberos/krb5_kdc.js': P2,
  'kerberos/krb5_messages.js': P2,
  'kerberos/krb5_ndr.js': P2,
  'kerberos/krb5_pac.js': P2,
  'kerberos/krb5_person_keys.ts': P2,
  'kerberos/krb5_pkinit.ts': P2,
  'kerberos/krb5_principals.js': P2,
  'kerberos/krb5_service.js': P2,
  'kerberos/krb5_spnego.js': P2,
  'kerberos/krb5_tokens.ts': P2,
  'kerberos/krb5_trusts.ts': P2,
  'kerberos/spnego_exchange.js': P2,
  'common/pki.js': P3,
  'common/pki_revocation.js': P3,
  'common/pki_authoring.ts': P3,
  'common/secrets.js': P4
};

// Tools that run OUTSIDE the service's module graph and cannot load
// `common/crypto.js`, each with the reason. No module the service runs may
// require one (claim 4), so what they compute decides nothing at runtime.
const STANDALONE = {
  // The XACML conformance suite's integrity manifest: SHA-256 digests of
  // the vendored OASIS files, recomputed by `node xacml/conformance/
  // MANIFEST.js --check` in a bare checkout, before CONFIG_FILE is set —
  // where crypto.js cannot load (it requires config.js, and a .ts compiled
  // only in an image). Read by tests/xacml_conformance.js and nothing else.
  'xacml/conformance/MANIFEST.js': 'a checkout-time integrity tool',
  // The SPIFFE workload agent (#324): a sidecar of its own, a LEAF by
  // design (its header), that requires bunyan, gRPC, pkijs and
  // error_codes.js and none of the service's configuration — crypto.js
  // requires config.js, so the sidecar would load the service to sign one
  // certificate request. It verifies the server's JWT-SVIDs and makes its
  // own CSR key; nothing in the service requires it.
  'spiffe/workload_agent.ts': 'the Workload API sidecar, a separate process',
  // OpenBao's seal key (ASVS 5.0.0 13.3.1, #1553): 32 random bytes made once
  // at a stack's first start, in the secret store's own container, which
  // holds no service to load crypto.js from. Its compose command runs it;
  // nothing in the service requires it.
  'openbao/generate-seal.js': 'the secret store container\'s first-start tool',
  // The operator's remote PEP registration tool (2026-11-16): a client of
  // the management API, run from the image or a checkout with no
  // CONFIG_FILE, where crypto.js cannot load. It reads the serial and the
  // public key of the certificate it wrote, to tell whether the key in its
  // output directory is already registered; its key and request come from
  // the X.509 engine (utilities/pep-assertion-request.js). Nothing in the
  // service requires it.
  'utilities/register-remote-pep.js': 'an operator\'s management API client',
  // The container healthcheck (2026-11-20): run every few seconds as a
  // process of its own, which by design requires nothing of this service
  // and loads no configuration (its header) — crypto.js would load both.
  // It parses the Root the revocation listener answers, to hand it to the
  // TLS verify as an anchor; it signs and decides nothing. Nothing in the
  // service requires it.
  'common/healthcheck_probe.js': 'the container healthcheck, a process of ' +
    'its own',
  // The secret store's listener certificate (#2647 names it here, where
  // claim 5 needs it; the X.509 claim below already exempted it by name):
  // run in OpenBao's own container at a stack's first start, which holds no
  // service to load crypto.js or pki.js from. It makes its key and
  // certificate through key_material.js and x509.js. Its compose command
  // runs it; nothing in the service requires it.
  'openbao/generate-tls.js': 'the secret store container\'s certificate tool'
};

// Node's module, by either spelling, required or imported for a value.
const NODE_CRYPTO = [
  /\brequire\(\s*['"](?:node:)?crypto['"]\s*\)/,
  /^\s*import\s+(?!type\b)[^;]*\bfrom\s+['"](?:node:)?crypto['"]/,
  /^\s*import\s+\w+\s*=\s*require\(\s*['"](?:node:)?crypto['"]\s*\)/
];

// The token-format libraries only `common/crypto.js` may hold (claim 2).
// Matched on the SPECIFIER of a require or a dynamic import, never on a bare
// string: gnap/token_zcap.ts still NAMES its packages,
// for the version it reports on the console. The `@digitalbazaar` packages
// are the zcap and Ed25519 ones; the BBS suite is common/crypto_impl's
// (bbs2023.js), which is not walked.
// jsonwebtoken and node-forge, which only common/crypto.js and the engines
// under it may hold (#1368). Empty, and so it stays. openpgp.js too (#1955
// P6, rcbj's D3): only `common/crypto_impl/openpgp_engine.js` requires it.
const JOSE_LIBRARIES = [
  /(?:require)\s*\(\s*['"](?:jsonwebtoken|node-forge|openpgp(?:\/[^'"]*)?)['"]\s*\)/
];
const LIBRARY_PENDING = {};

// The post-quantum engine's signature calls, the BBS suite, and the X.509
// engine's (#1368). `PqJose.generate` and the key readers stay open: they sign
// nothing.
const PQ_ENGINE_CALLS = [/\bpqJose\.(?:sign|verify|signAsync|verifyAsync)\s*\(/];
const BBS_SUITE = [/require\(\s*['"][^'"]*crypto_impl\/bbs2023(?:\.js)?['"]\s*\)/];
const X509_ENGINE_CALLS = [
  /\bx509\.(?:issueCertificate|signCertificate|verifyChain|verifyBytes)\s*\(/,
  /getCrypto\([^)]*\)\s*\.verifyWithPublicKey\s*\(/
];
// Empty since #1368's X.509 moves, and it stays empty.
const X509_PENDING = {};

const TOKEN_LIBRARIES = [
  new RegExp('(?:require|import)\\s*\\(\\s*[\'"](?:macaroon|' +
    'jsonld-signatures|@digitalbazaar/(?:zcap|zcap-context|' +
    'ed25519-[a-z0-9-]+|security-context)|@biscuit-auth/biscuit-wasm)' +
    '(?:/[^\'"]*)?[\'"]'),
  /^\s*import\s+\w+\s*=\s*require\(\s*['"](?:macaroon|jsonld-signatures)['"]/,
  /\bWebAssembly\.(?:instantiate|compile)\b/,
  // This service's own Biscuit engine (#2413): the N-API addon built into
  // common/crypto_impl/biscuit/. crypto.js names it as path segments, so the
  // file name is what is matched, and a `process.dlopen` of anything.
  /['"](?:[^'"]*\/)?biscuit\.node['"]/,
  /\bprocess\.dlopen\s*\(/
];

// The package the native engine replaced (#2413): a test-only oracle now
// (tests/tools/biscuit_oracle.js), required by no module the service runs,
// common/crypto.js included.
const BISCUIT_WASM = [
  /(?:require|import)\s*\(\s*['"]@biscuit-auth\/biscuit-wasm(?:\/[^'"]*)?['"]/
];

// ---------------------------------------------------------------------------
// THE ENGINE LAYER (#2647, claims 5 to 8).
//
// An engine is a file whose require is a reach past `common/crypto.js`: every
// file under `common/crypto_impl/`, the post-quantum pair, and Kerberos's
// RFC 3961 engine with the primitives under it. The layer is those and
// `common/crypto.js`; a file in it may require any engine.
// ---------------------------------------------------------------------------
const ENGINE_DIR = 'common/crypto_impl/';
const ENGINES = ['common/pq_jose', 'common/pq_native',
                 'kerberos/krb5_crypto', 'kerberos/krb5_primitives'];

// Under `crypto_impl/` and not an engine, each with the reason.
const NOT_AN_ENGINE = {
  // The ticket's one exception. It is pure data — every signature algorithm
  // once, with the surfaces that sign and accept it (#1368) — and computes
  // nothing. `common/config.js` reads it to bound the signature settings,
  // and `common/crypto.js` requires `config.js`, so config.js reaching it
  // through crypto.js would be a cycle; the policy and the registers beside
  // it read the same rows the same way.
  'common/crypto_impl/algorithm_registry': 'pure data, read by config.js',
  // The inventory itself, a table that computes nothing; the tests read it,
  // and no service file requires it.
  'common/crypto_impl/crypto_inventory': 'a table the tests read'
};

// The libraries claim 6 keeps inside the layer: every package the inventory
// classes as computing cryptography, itself or by asking a key service or a
// token. pkijs is left to claim 7: a feature module may parse and build its
// structures, and only its cryptographic methods are the layer's.
const CRYPTO_LIBRARY_KINDS = ['algorithm', 'remote', 'hsm'];
const LIBRARIES_ELSEWHERE = { pkijs: 'structures outside, methods inside ' +
                              '(claim 7)' };

// The methods of pkijs that perform cryptography: a signature made or
// checked, a public key imported, a hash (a certificate's key hash, an OCSP
// CertID's two, a digest), and the engine everything else runs on.
const PKIJS_CRYPTO_METHODS = ['sign', 'verify', 'getPublicKey',
  'verifySignature', 'getKeyHash', 'getIssuerNameHash', 'isForCertificate',
  'createForCertificate', 'getCertificateStatus', 'digest', 'getCrypto',
  'getEngine', 'setEngine', 'verifyWithPublicKey', 'signWithPrivateKey'];

// The names a file may hold `common/crypto.js` under without requiring it
// itself: the two its classes' dependencies carry it by. Neither can be
// node's `crypto` in a file claim 1 passes, so a call on one is crypto.js's.
const CRYPTO_MODULE_NAMES = ['crypto', 'stsCrypto'];

// A path from the root, without its extension.
function bare(rel) {
  log.debug("Entering bare().");
  const out = rel.replace(/\.(js|ts|cjs|mjs)$/, '');
  log.debug("Leaving bare().");
  return out;
}

// Whether a module (from the root, extension or not) is an engine.
function isEngine(rel) {
  log.debug("Entering isEngine().");
  const b = bare(rel);
  const answer = ENGINES.indexOf(b) >= 0 ||
    (b.indexOf(ENGINE_DIR) === 0 &&
     !Object.prototype.hasOwnProperty.call(NOT_AN_ENGINE, b));
  log.debug("Leaving isEngine().");
  return answer;
}

// Whether a file is in the engine layer, where claims 5 to 7 do not apply.
function inLayer(rel) {
  log.debug("Entering inLayer().");
  const b = bare(rel);
  const answer = b === 'common/crypto' || b.indexOf(ENGINE_DIR) === 0 ||
    ENGINES.indexOf(b) >= 0;
  log.debug("Leaving inLayer().");
  return answer;
}

// Every module specifier a text requires or imports, by a require (split
// over lines or not), an `import x = require()`, an `import ... from` or a
// dynamic import. A TYPE (`typeof import('...')`, `import type ... from`)
// loads nothing, as claim 1 already says, and is not one. A module a loader
// is HANDED by name (`loadSdk('pkcs11js')`) is claim 6's, which matches the
// name itself.
function specifiersOf(code) {
  log.debug("Entering specifiersOf().");
  const out = [];
  const res = [/\brequire\s*\(\s*['"`]([^'"`]+)['"`]\s*\)/g,
               /(?<!\btypeof\s*)\bimport\s*\(\s*['"`]([^'"`]+)['"`]\s*\)/g,
               /^\s*import\s+(?!type\b)[^;]*?\bfrom\s+['"]([^'"]+)['"]/gm];
  res.forEach(function (re) {
    let m;
    while ((m = re.exec(code)) !== null) {
      out.push(m[1]);
    }
  });
  log.debug("Leaving specifiersOf().");
  return out;
}

// A specifier as a path from the root without its extension, or the
// package's own name for a bare one.
function resolved(rel, spec) {
  log.debug("Entering resolved().");
  if (spec.charAt(0) !== '.') {
    log.debug("Leaving resolved(). A package.");
    return spec;
  }
  const out = bare(path.posix.normalize(
    path.posix.join(path.posix.dirname(rel), spec)));
  log.debug("Leaving resolved().");
  return out;
}

// The engines a file requires (claim 5).
function enginesRequiredBy(rel, code) {
  log.debug("Entering enginesRequiredBy().");
  const out = specifiersOf(code).map(function (spec) {
    return resolved(rel, spec);
  }).filter(function (target) {
    return target.charAt(0) !== '@' && target.indexOf('/') > 0 &&
      isEngine(target);
  });
  log.debug("Leaving enginesRequiredBy().");
  return out;
}

// The packages claim 6 keeps in the layer, read from the inventory.
function cryptoLibraries() {
  log.debug("Entering cryptoLibraries().");
  const out = Object.keys(inventory.LIBRARIES).filter(function (pkg) {
    return CRYPTO_LIBRARY_KINDS.indexOf(inventory.LIBRARIES[pkg].kind) >= 0 &&
      !Object.prototype.hasOwnProperty.call(LIBRARIES_ELSEWHERE, pkg);
  }).sort();
  log.debug("Leaving cryptoLibraries().");
  return out;
}

// The crypto libraries a text requires, imports or hands a loader as the
// first argument: `require`, `import`, a `load…` function
// (`loadSdk('node-vault')`) or `LazyModule.of('jsonld', …)`, the loaders
// this tree has. A package only NAMED — in gnap/token_zcap.ts's list of
// versions, or `openpgp` as a mail-encryption kind — is not a load.
function librariesLoadedBy(code, libraries) {
  log.debug("Entering librariesLoadedBy().");
  const out = libraries.filter(function (pkg) {
    const name = pkg.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    const re = new RegExp('(?:(?:\\brequire|\\bimport|\\bload[A-Za-z]*|' +
      '\\.of)\\s*\\(\\s*[\'"`]|\\bfrom\\s+[\'"])' + name +
      '(?:\\/[^\'"`]*)?[\'"`]');
    return re.test(code);
  });
  log.debug("Leaving librariesLoadedBy().");
  return out;
}

// Whether a text requires pkijs, statically or inside a loader.
function requiresPkijs(code) {
  log.debug("Entering requiresPkijs().");
  const answer = specifiersOf(code).indexOf('pkijs') >= 0;
  log.debug("Leaving requiresPkijs().");
  return answer;
}

// THE pkijs CRYPTOGRAPHIC METHOD CALLS IN A TEXT (claim 7): `x.verify(`,
// `x.sign(`, `pkijs.getCrypto(` and the rest, in a text that requires pkijs.
// The question a parse would have to answer — is `x` a pkijs object? —
// cannot be answered from the text, so it is turned round: a call is
// `common/crypto.js`'s when its receiver is a name the file holds crypto.js
// under (a require of it, or `crypto` / `stsCrypto`, which claim 1 leaves
// meaning nothing else), and every other receiver is suspect. A receiver
// that is not a bare name (`(await x).verify(`) is suspect too. That errs
// towards finding: a false finding is a rename of a binding, a missed one is
// a signature checked outside the layer. Answers `receiver.method` strings.
function pkijsCryptoCalls(rel, code) {
  log.debug("Entering pkijsCryptoCalls().");
  if (!requiresPkijs(code)) {
    log.debug("Leaving pkijsCryptoCalls(). No pkijs.");
    return [];
  }
  const ours = CRYPTO_MODULE_NAMES.slice(0);
  const bound = /(?:\b(?:const|let|var)\s+|\bimport\s+)([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  let m;
  while ((m = bound.exec(code)) !== null) {
    if (resolved(rel, m[2]) === 'common/crypto') {
      ours.push(m[1]);
    }
  }
  const call = new RegExp('([A-Za-z_$][\\w$]*|\\))\\s*\\.\\s*(' +
    PKIJS_CRYPTO_METHODS.join('|') + ')\\s*\\(', 'g');
  const out = [];
  while ((m = call.exec(code)) !== null) {
    if (ours.indexOf(m[1]) < 0) {
      out.push(m[1] + '.' + m[2]);
    }
  }
  log.debug("Leaving pkijsCryptoCalls(). " + out.length);
  return out;
}

// What a text owes the layer under claims 5 to 7, one string per finding;
// empty when it owes nothing.
function layerFindings(rel, code) {
  log.debug("Entering layerFindings().");
  const out = [];
  enginesRequiredBy(rel, code).forEach(function (engine) {
    out.push('requires the engine ' + engine);
  });
  librariesLoadedBy(code, cryptoLibraries()).forEach(function (pkg) {
    out.push('loads the library ' + pkg);
  });
  pkijsCryptoCalls(rel, code).forEach(function (one) {
    out.push('calls pkijs\'s ' + one + '()');
  });
  log.debug("Leaving layerFindings().");
  return out;
}

// Every .js and .ts under the root, less the skipped directories, and less
// a compiled x.js beside its x.ts.
function walk() {
  log.debug("Entering walk().");
  const out = [];
  const stack = [''];
  while (stack.length) {
    const dir = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true });
    } catch (e) {
      log.debug("Caught in walk(): " + ((e && e.message) || e));
      continue;
    }
    entries.forEach(function (entry) {
      const rel = dir ? dir + '/' + entry.name : entry.name;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name) && SKIP_PATHS.indexOf(rel) < 0) {
          stack.push(rel);
        }
        return;
      }
      if (!entry.isFile() || !/\.(js|ts|cjs|mjs)$/.test(rel) ||
          /\.d\.ts$/.test(rel)) {
        return;
      }
      if (/\.js$/.test(rel) &&
          fs.existsSync(path.join(ROOT, rel.replace(/\.js$/, '.ts')))) {
        return;
      }
      out.push(rel);
    });
  }
  log.debug("Leaving walk().");
  return out.sort();
}

// The lines of a text that are not comments: a line whose first characters
// are `//`, `/*` or `*` is prose. A require is never written after code on
// a comment line in this tree, so this is enough, and it keeps the test from
// failing on a header that quotes what it forbids.
function codeOf(text) {
  log.debug("Entering codeOf().");
  const out = String(text).split('\n').filter(function (line) {
    return !/^\s*(\/\/|\/\*|\*)/.test(line);
  });
  log.debug("Leaving codeOf().");
  return out;
}

// The code lines of a file.
function codeLines(rel) {
  log.debug("Entering codeLines().");
  const out = codeOf(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
  log.debug("Leaving codeLines().");
  return out;
}

// A file's findings under claims 5 to 7, read from its code lines.
function fileFindings(rel) {
  log.debug("Entering fileFindings().");
  const out = layerFindings(rel, codeLines(rel).join('\n'));
  log.debug("Leaving fileFindings().");
  return out;
}

// Whether any code line of a file matches any of the patterns.
function uses(rel, patterns) {
  log.debug("Entering uses().");
  const answer = codeLines(rel).some(function (line) {
    return patterns.some(function (re) {
      return re.test(line);
    });
  });
  log.debug("Leaving uses().");
  return answer;
}

// THE PLANTED CASES claims 5 to 7 are pinned by: texts that must be found
// and texts that must not, run through the same functions the walk uses, so
// a pattern that stops matching fails here rather than passing everything.
function pinLayerFindings(t) {
  log.debug("Entering pinLayerFindings().");
  const found = function (rel, lines) {
    return layerFindings(rel, codeOf(lines.join('\n')).join('\n'));
  };
  t.check(found('admin-ui/x.ts', [
    "import keys = require('../common/crypto_impl/key_material');"]).length ===
    1 && found('common/x.js', ["const q = require('./pq_jose');"])
      .length === 1 && found('kerberos/x.ts', [
      "    const k = require(", "      './krb5_crypto.js');"]).length === 1,
    'planted: an engine required, by import, require or a split require, ' +
    'is found', '');
  t.check(found('common/x.js', [
    "const r = require('./crypto_impl/algorithm_registry');",
    "const c = require('./crypto');",
    "// const k = require('./crypto_impl/key_material');"]).length === 0,
    'planted: the algorithm registry, crypto.js and a comment quoting a ' +
    'require are not', '');
  t.check(found('oid4vc/x.ts', [
    "const j = LazyModule.of('jsonld', function () {",
    "  return require('jsonld');", "});"]).length === 1 &&
    found('common/x.js', ["const b = loadSdk('pkcs11js');"]).length === 1,
    'planted: a crypto library required, or handed to a loader, is found',
    '');
  t.check(found('gnap/x.ts', [
    "const named = { libraries: ['jsonld', 'jsonld-signatures'] };",
    "const p = require('pkijs');",
    "note('openpgp', e);",
    "type B = typeof import('../common/crypto_impl/bbs2023.js');"]).length ===
    0,
    'planted: a crypto library only NAMED (in a list, as a call\'s ' +
    'argument), pkijs itself and an engine\'s TYPE are not', '');
  const pkijsPositive = found('common/x.ts', [
    "import pkijs = require('pkijs');",
    "const signed = new pkijs.SignedData({ schema: s });",
    "const ok = await signed.verify({ signer: 0 });",
    "await csr.sign(key, 'SHA-256');",
    "const engine = pkijs.getCrypto(true);",
    "const k = await (await x).getPublicKey();"]);
  t.check(pkijsPositive.length === 4,
    'planted: pkijs\'s verify, sign, getCrypto and getPublicKey are found',
    pkijsPositive.join('; '));
  const pkijsNegative = found('common/x.ts', [
    "import pkijs = require('pkijs');",
    "import c = require('./crypto');",
    "const cert = pkijs.Certificate.fromBER(der);",
    "const h = stsCrypto.digest('sha256', der, 'hex');",
    "const v = crypto.verify(alg, data, key, sig);",
    "const w = c.verify(alg, data, key, sig);",
    "// await signed.verify({ signer: 0 });"]);
  t.check(pkijsNegative.length === 0,
    'planted: a pkijs parse, calls on crypto.js by any name it is held ' +
    'under, and a comment are not', pkijsNegative.join('; '));
  t.check(found('common/x.ts', [
    "const ok = await signed.verify({ signer: 0 });"]).length === 0,
    'planted: a verify in a file that does not require pkijs is not ' +
    'claim 7\'s', '');
  log.debug("Leaving pinLayerFindings().");
}

module.exports = {
  name: 'crypto_centralised',
  describe: 'only common/crypto.js (and its two post-quantum engines and ' +
    'the crypto engines it rests on) requires node\'s crypto, an engine, ' +
    'a token-format or crypto library, or calls pkijs\'s cryptography; ' +
    'every other module asks crypto.js (#453, #2647)',
  run: function run(t) {
    const files = walk();
    t.check(files.length > 500, 'the walk found the source files it checks',
      files.length + ' file(s)');
    t.check(files.indexOf('common/crypto.js') >= 0,
      'the walk reached common/crypto.js', '');

    const outside = files.filter(function (rel) {
      return THE_MODULE.indexOf(rel) < 0 &&
        KERBEROS_COPIES.indexOf(rel) < 0 &&
        !Object.prototype.hasOwnProperty.call(PENDING, rel) &&
        !Object.prototype.hasOwnProperty.call(STANDALONE, rel) &&
        uses(rel, NODE_CRYPTO);
    });
    t.check(outside.length === 0,
      'no module but common/crypto.js requires node\'s crypto ' +
      '(ask crypto.js; add a named function there if it has none)',
      outside.join(', '));

    t.check(uses('common/crypto.js', NODE_CRYPTO),
      'common/crypto.js itself is still where node\'s crypto is required',
      '');

    const holders = files.filter(function (rel) {
      return rel !== 'common/crypto.js' && uses(rel, TOKEN_LIBRARIES);
    });
    t.check(holders.length === 0,
      'no module but common/crypto.js requires the macaroon, zcap or ' +
      'Biscuit library',
      holders.join(', '));

    // #2413: crypto.js loads the native Biscuit engine and nothing loads
    // the WebAssembly package it replaced.
    t.check(uses('common/crypto.js', [/['"]biscuit\.node['"]/]),
      'common/crypto.js is where the native Biscuit engine is loaded', '');
    const wasmHolders = files.filter(function (rel) {
      return uses(rel, BISCUIT_WASM);
    });
    t.check(wasmHolders.length === 0,
      'no module the service runs requires @biscuit-auth/biscuit-wasm ' +
      '(a test-only oracle since #2413)', wasmHolders.join(', '));

    // The two libraries (#1368): a feature module reads a token through
    // `decodeJws()` and a key through `rsaPublicJwkOf()`, and asks for a
    // digest. The crypto engines under common/crypto_impl are the crypto
    // module's own.
    const libraryHolders = files.filter(function (rel) {
      return rel !== 'common/crypto.js' &&
        rel.indexOf('common/crypto_impl/') !== 0 &&
        !Object.prototype.hasOwnProperty.call(LIBRARY_PENDING, rel) &&
        uses(rel, JOSE_LIBRARIES);
    });
    t.check(libraryHolders.length === 0,
      'no module but common/crypto.js requires jsonwebtoken or node-forge',
      libraryHolders.join(', '));
    Object.keys(LIBRARY_PENDING).forEach(function (rel) {
      t.check(files.indexOf(rel) >= 0 && uses(rel, JOSE_LIBRARIES),
        'a LIBRARY_PENDING entry still requires one (the list may only ' +
        'shrink: delete the entry once the file is moved)', rel);
    });

    // The doors section 2 of #1368 closed. A signature goes through crypto.js:
    // nobody else calls the post-quantum engine's sign or verify, or holds the
    // BBS suite. The file it replaced in vc_status_codec.ts cannot come back.
    const pqCallers = files.filter(function (rel) {
      return THE_MODULE.indexOf(rel) < 0 && uses(rel, PQ_ENGINE_CALLS);
    });
    t.check(pqCallers.length === 0,
      'no module but crypto.js calls pq_jose.js to sign or verify',
      pqCallers.join(', '));
    const bbsHolders = files.filter(function (rel) {
      return THE_MODULE.indexOf(rel) < 0 && uses(rel, BBS_SUITE);
    });
    t.check(bbsHolders.length === 0,
      'no module but crypto.js requires the BBS suite', bbsHolders.join(', '));
    const x509Callers = files.filter(function (rel) {
      return rel !== 'common/crypto.js' && rel !== 'common/pki.js' &&
        rel !== 'common/pki_revocation.js' &&
        // The Certificate Workbench's model, part of the PKI layer (rule 3aa).
        rel !== 'common/pki_authoring.ts' &&
        // Runs in the secret store's container, which holds no service to load
        // crypto.js or pki.js from, to mint that store's listener certificate.
        rel !== 'openbao/generate-tls.js' &&
        rel.indexOf('common/crypto_impl/') !== 0 &&
        !Object.prototype.hasOwnProperty.call(X509_PENDING, rel) &&
        uses(rel, X509_ENGINE_CALLS);
    });
    t.check(x509Callers.length === 0,
      'no module but crypto.js and pki.js calls the X.509 engine to issue or ' +
      'verify', x509Callers.join(', '));
    Object.keys(X509_PENDING).forEach(function (rel) {
      t.check(files.indexOf(rel) >= 0 && uses(rel, X509_ENGINE_CALLS),
        'an X509_PENDING entry still calls it (the list may only shrink)', rel);
    });

    // #2647: claims 5 to 7, the engine layer. A file that is neither in it,
    // standalone nor PENDING owes it nothing.
    pinLayerFindings(t);
    t.check(cryptoLibraries().indexOf('jsonld') >= 0 &&
            cryptoLibraries().indexOf('pkcs11js') >= 0 &&
            cryptoLibraries().indexOf('node-vault') >= 0,
      'claim 6 reads the crypto libraries from the inventory (jsonld, ' +
      'pkcs11js and node-vault among them)', cryptoLibraries().join(', '));
    const reaching = [];
    files.forEach(function (rel) {
      if (inLayer(rel) ||
          Object.prototype.hasOwnProperty.call(STANDALONE, rel) ||
          Object.prototype.hasOwnProperty.call(PENDING, rel)) {
        return;
      }
      fileFindings(rel).forEach(function (finding) {
        reaching.push(rel + ' ' + finding);
      });
    });
    t.check(reaching.length === 0,
      'no module outside the crypto layer requires an engine or a crypto ' +
      'library, or calls a pkijs cryptographic method (ask crypto.js; add a ' +
      'named function there if it has none)', reaching.join('; '));

    // Claim 8: what the inventory records as cryptography outside the
    // module is a PENDING file's, and only until its phase lands.
    const unclaimed = Object.keys(inventory.OUTSIDE).filter(function (rel) {
      const status = inventory.OUTSIDE[rel][0];
      return (status === 'outside' || status === 'pki-layer') &&
        !Object.prototype.hasOwnProperty.call(PENDING, rel);
    });
    t.check(unclaimed.length === 0,
      'the inventory\'s OUTSIDE has no `outside` or `pki-layer` row but a ' +
      'PENDING file\'s', unclaimed.join(', '));

    Object.keys(PENDING).forEach(function (rel) {
      t.check(files.indexOf(rel) >= 0 &&
              (uses(rel, NODE_CRYPTO) || fileFindings(rel).length > 0),
        'a PENDING entry still requires node\'s crypto, an engine or a ' +
        'crypto library, or calls a pkijs cryptographic method (the list ' +
        'may only shrink: delete the entry once the file is moved)',
        rel + ' — ' + PENDING[rel]);
    });

    Object.keys(STANDALONE).forEach(function (rel) {
      const base = path.basename(rel).replace(/\.[jt]s$/, '');
      const pattern = new RegExp('\\brequire\\(\\s*[\'"][^\'"]*' +
        rel.replace(/\.[jt]s$/, '').split('/').slice(-2).join('/')
          .replace(/[.]/g, '\\.') + '(?:\\.js)?[\'"]');
      const requirers = files.filter(function (other) {
        return other !== rel && uses(other, [pattern]);
      });
      t.check(requirers.length === 0,
        'no module the service runs requires the standalone tool ' + base,
        requirers.join(', '));
    });

    KERBEROS_COPIES.forEach(function (rel) {
      t.check(fs.existsSync(path.join(ROOT, rel)),
        'each Kerberos copy the guard exempts still exists', rel);
    });
  }
};
