// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/crypto_object_methods.js
//
// ---------------------------------------------------------------------------
// NO METHOD OF A CRYPTOGRAPHIC OBJECT PERFORMS CRYPTOGRAPHY OUTSIDE THE
// LAYER (#2647, rule 4; phase P3, 2026-12-11).
//
// rcbj, 2026-12-11: "Everything passes through the crypto module."
// `tests/crypto_centralised.js` holds who may REQUIRE node's crypto, and
// `tests/crypto_algorithm_inventory.js` finds every CALL of it — but neither
// can see a method of an object `crypto.js` handed out (the discovery
// walk's header says so: "a method of an object node's crypto returned").
// A `KeyObject.export()`, an `X509Certificate.verify(publicKey)` or a
// pkijs `crl.sign(key)` in a feature module is cryptography performed
// outside `crypto.js` all the same. This file is that claim, kept in a
// file of its own while P1 rewrites `crypto_centralised.js`.
//
// Four claims:
//
//   1. no service file outside the layer calls one of the methods below on
//      a cryptographic object, except a file PENDING names (another phase
//      of #2647 still owes it);
//   2. PENDING may only SHRINK: an entry whose file no longer offends
//      fails, so a fixed file cannot keep its permission;
//   3. the certificate authority — `common/pki.js`, `pki_revocation.js`,
//      `pki_authoring.ts` — requires no engine but the algorithm registry,
//      which is pure data (#2647's rule 2). Until P3 it was a "PKI layer"
//      allowed to call `x509.js`, `key_material.js`, `pqc.js` and
//      `pqc_x509.js` itself;
//   4. the detector finds what it should and nothing it should not, on
//      planted sources (POSITIVE and NEGATIVE below), so a change to it
//      that stops seeing a shape fails here rather than going quiet.
//
// THE OBJECTS AND THE METHODS (rule 4's list): node's `KeyObject`
// (`export`) and `X509Certificate` (`verify`, `checkPrivateKey`), and
// pkijs's `Certificate`, `CertificationRequest`,
// `CertificateRevocationList`, `SignedData` and `BasicOCSPResponse`
// (`sign`, `verify`, `getPublicKey`, `verifySignature`, `getKeyHash`).
// What a file does instead is `crypto.js`'s: `exportSpkiPem()`,
// `exportSpkiDer()`, `exportJwk()`, `exportPkcs8Pem()`, `exportPem()`,
// `exportSecretKey()`, `certificateSignedWith()`,
// `certificateHoldsPrivateKey()`, `pkijsSignCrl()`,
// `pkijsSignOcspResponse()`, `pkijsVerifyCrl()` and
// `pkijsVerifyCertificationRequest()` (`common/crypto_impl/door_pki.js`).
//
// HOW IT KNOWS THE RECEIVER IS A CRYPTOGRAPHIC OBJECT — a heuristic, chosen
// to be reliable rather than clever, over the source with its comments and
// the contents of its string literals blanked:
//
//   * `.checkPrivateKey(` — node's X509Certificate is the only object here
//     with that method;
//   * `.getPublicKey(` — pkijs's Certificate and CertificationRequest are;
//   * `.export(` whose argument is an object literal naming `format` or
//     `type`, or `.export()` with no argument — a KeyObject's export, the
//     only `export` method in this tree that takes those options;
//   * `.verify(` whose one argument ends in `publicKey` (`cert.verify(
//     issuer.publicKey)`, `x.verify(parseCertificate(p).publicKey)`), or is
//     empty (`csr.verify()`), or an object literal opening with pkijs's
//     option names (`issuerCertificate`, `signer`, `trustedCerts`,
//     `checkChain`);
//   * `.sign(`, `.verify(`, `.verifySignature(` and `.getKeyHash(` on a name
//     the same file binds to a pkijs object: `const x = new pkijs.Y(`,
//     `pkijs.Y.fromBER(`, or `new Y(` for one of rule 4's five classes.
//
// WHAT IT CANNOT SEE, so nobody reads it as more:
//
//   * a KeyObject's `export(opts)` with the options in a variable, and an
//     X509Certificate's `verify(key)` where the key is named anything but
//     `publicKey`;
//   * a pkijs object reached through a property, a parameter, an array, or
//     a function's return (`this.crl.sign(…)`, `f().verify(…)`) rather than
//     a name the file binds from a constructor or `fromBER`;
//   * a method called through `call`, `apply`, `bind`, a computed member
//     (`key['export']`) or destructuring (`const { verify } = cert`);
//   * code inside a template literal's `${…}` (blanked with the string);
//   * a call split by a comment between the receiver and the method.
//   `tests/crypto_algorithm_inventory.js`'s discovery walk is the parse;
//   this is a reading, and says so.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({
  name: 'crypto_object_methods',
  level: process.env.STS_LOG_LEVEL || 'info'
});

const ROOT = path.resolve(__dirname, '..');

// The walk crypto_centralised.js makes, for the same reasons (its header).
const SKIP_DIRS = new Set(['node_modules', '.git', '.terraform', 'coverage',
                           '__pycache__']);
const SKIP_PATHS = ['.claude', 'node-ldapjs', 'debugger/embedded', 'tests',
                    'deploy', 'docs', 'rust', 'data', 'apidocs',
                    'common/crypto_impl', 'companion'];

// THE LAYER: `crypto.js`, the engines outside `crypto_impl/` (#2647's rule
// 2), and nothing else.
const THE_LAYER = ['common/crypto.js', 'common/pq_native.js',
                   'common/pq_jose.js', 'kerberos/krb5_crypto.js',
                   'kerberos/krb5_primitives.js'];

// The inventory's own standings for what cannot load crypto.js (#2647's
// rule 5): a process of its own, or code that runs in the browser. Read
// from `crypto_inventory.js`'s OUTSIDE, so the two cannot disagree.
const EXEMPT_STANDINGS = ['engine', 'standalone', 'browser'];

// Files still allowed, each naming the phase of #2647 that owes it. It may
// only shrink (claim 2).
const PENDING = {
  'admin-ui/crypto_metadata.ts': 'P1 (key exports and a self-signature ' +
    'check for /admin/crypto-metadata)',
  'common/credential_signer.js': 'P1 (a credential signer\'s key exports)',
  'common/helpers.js': 'P1 (the realm keys\' JWK and PEM exports)',
  'common/passkey_evidence.ts': 'P1 (an RFC 3161 token\'s CMS verify)',
  'oid4vc/mdoc_authority.ts': 'P1 (the mdoc authority key\'s JWK)',
  'spiffe/spiffe_ca.ts': 'P1 (X509-SVID key exports)'
};

// The engines the certificate authority may no longer require (claim 3).
const PKI_FILES = ['common/pki.js', 'common/pki_revocation.js',
                   'common/pki_authoring.ts'];
const ENGINE_REQUIRE = new RegExp('require\\(\\s*[\'"](?:[^\'"]*/)?' +
  '(?:crypto_impl/(?!algorithm_registry\\b)[\\w.]+|pq_jose|pq_native|' +
  'krb5_crypto)(?:\\.js)?[\'"]\\s*\\)');

// pkijs's classes rule 4 names, when a file has them by their own name.
const PKIJS_CLASSES = 'Certificate|CertificationRequest|' +
  'CertificateRevocationList|SignedData|BasicOCSPResponse';

// A source with its comments removed and the contents of its string,
// template and regular-expression literals replaced by spaces, newlines
// kept so a line number still means the same line. A `/` is a regular
// expression where the code before it could not end an operand.
function blank(source) {
  log.debug("Entering blank().");
  let out = '';
  let i = 0;
  const n = source.length;
  let last = '';
  while (i < n) {
    const c = source[i];
    const d = source[i + 1];
    if (c === '/' && d === '/') {
      while (i < n && source[i] !== '\n') {
        i += 1;
      }
      continue;
    }
    if (c === '/' && d === '*') {
      i += 2;
      while (i < n && !(source[i] === '*' && source[i + 1] === '/')) {
        out += source[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      i += 2;
      continue;
    }
    const regexStart = c === '/' && !/[\w$)\]]/.test(last);
    if (c === '\'' || c === '"' || c === '`' || regexStart) {
      const close = c;
      out += c;
      i += 1;
      let inClass = false;
      while (i < n) {
        const e = source[i];
        if (e === '\\') {
          out += '  ';
          i += 2;
          continue;
        }
        if (regexStart && e === '[') {
          inClass = true;
        } else if (regexStart && e === ']') {
          inClass = false;
        } else if (e === close && !inClass) {
          break;
        } else if (e === '\n' && close !== '`') {
          break;
        }
        out += e === '\n' ? '\n' : ' ';
        i += 1;
      }
      out += close;
      i += 1;
      last = close;
      continue;
    }
    out += c;
    if (!/\s/.test(c)) {
      last = c;
    }
    i += 1;
  }
  log.debug("Leaving blank().");
  return out;
}

// Every call of a method of a cryptographic object in one blanked source:
// `{ line, what }`, in source order.
function offences(code) {
  log.debug("Entering offences().");
  const found = [];
  const patterns = [
    ['checkPrivateKey', /\.\s*checkPrivateKey\s*\(/g],
    ['getPublicKey', /\.\s*getPublicKey\s*\(/g],
    ['KeyObject.export', /\.\s*export\s*\(\s*\{[^}]*\b(?:format|type)\s*:/g],
    ['KeyObject.export', /\.\s*export\s*\(\s*\)/g],
    ['X509Certificate.verify',
     /\.\s*verify\s*\(\s*[\w$.]*(?:\([^()]*\))?[\w$.]*\bpublicKey\s*\)/g],
    ['pkijs verify', /\.\s*verify\s*\(\s*\)/g],
    ['pkijs verify',
     /\.\s*verify\s*\(\s*\{\s*(?:issuerCertificate|signer|trustedCerts|checkChain)\b/g]
  ];
  patterns.forEach(function (one) {
    const re = one[1];
    re.lastIndex = 0;
    let m = re.exec(code);
    while (m) {
      found.push({ index: m.index, what: one[0] });
      m = re.exec(code);
    }
  });
  const bound = {};
  const binds = new RegExp('\\b(?:const|let|var)\\s+([\\w$]+)\\s*' +
    '(?::[^=;]+)?=\\s*(?:await\\s+)?(?:new\\s+pkijs\\.\\w+|' +
    'pkijs\\.\\w+\\.fromBER|new\\s+(?:' + PKIJS_CLASSES + ')\\b)', 'g');
  let b = binds.exec(code);
  while (b) {
    bound[b[1]] = true;
    b = binds.exec(code);
  }
  const calls = /(^|[^\w$.])([\w$]+)\s*\.\s*(sign|verify|verifySignature|getKeyHash)\s*\(/g;
  let c = calls.exec(code);
  while (c) {
    if (bound[c[2]]) {
      found.push({ index: c.index + c[1].length, what: 'pkijs ' + c[3] });
    }
    c = calls.exec(code);
  }
  const seen = {};
  const out = found.sort(function (x, y) {
    return x.index - y.index;
  }).filter(function (one) {
    if (seen[one.index]) {
      return false;
    }
    seen[one.index] = true;
    return true;
  }).map(function (one) {
    return { line: code.slice(0, one.index).split('\n').length,
             what: one.what };
  });
  log.debug("Leaving offences().");
  return out;
}

// Every .js and .ts under the root, less the skipped directories and a
// compiled x.js beside its x.ts (crypto_centralised.js's walk).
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

function codeOf(rel) {
  log.debug("Entering codeOf().");
  const out = blank(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
  log.debug("Leaving codeOf().");
  return out;
}

// Planted sources the detector must flag, one shape each.
const POSITIVE = [
  'const pem = pair.publicKey.export({ type: \'spki\', format: \'pem\' });',
  'const jwk = stsCrypto.publicKeyOf(p)\n  .export({ format: \'jwk\' });',
  'const raw = secret.export();',
  'const pem = key.export(\n  { type: \'pkcs8\', format: \'pem\' });',
  'if (!cert.checkPrivateKey(key)) { refuse(); }',
  'ok = cert.checkIssued(issuer) && cert.verify(issuer.publicKey);',
  'ok = leaf.x509.verify(authority.x509.publicKey);',
  'ok = top.verify(stsCrypto.parseCertificate(pem).publicKey);',
  'const ok = await csr.verify();',
  'ok = await crl.verify({ issuerCertificate: issuer });',
  'ok = await signed.verify({ signer: 0, data: content });',
  'const spki = cert.getPublicKey();',
  'const crl = new pkijs.CertificateRevocationList();\nawait crl.sign(k, h);',
  'const b = pkijs.BasicOCSPResponse.fromBER(der);\nawait b.verify(x);',
  'const r = new CertificationRequest({});\nawait r.sign(key, \'SHA-256\');',
  'const s: any = new pkijs.SignedData();\ns.verifySignature(1);'
];

// Planted sources it must NOT flag: crypto.js's own functions, a method of
// the same name on something else, and the methods named only in prose.
const NEGATIVE = [
  'const pem = stsCrypto.exportSpkiPem(pair.publicKey);',
  'ok = stsCrypto.certificateSignedWith(cert, issuer.publicKey);',
  'ok = stsCrypto.verify(alg, data, key, sig);',
  'const jwt = crypto.sign(claims, key, opts);',
  'const verdict = totp.verify(record, code);',
  'const out = await macaroon.verify(value, key, context);',
  'log.debug("Entering Hotp.verify().");',
  '// cert.verify(issuer.publicKey) is what this replaced',
  '/* key.export({ format: \'jwk\' }) */ const x = 1;',
  'const help = \'call key.export({ format: "jwk" }) yourself\';',
  'const re = /\\.export\\(\\{ format/;',
  'if (key && typeof key.export === \'function\') { use(key); }',
  'module.exports = { verify: verify, sign: sign };',
  'const s = tokens.sign(claims, signer);',
  'await bbs.verifySignature({ publicKey: pk });',
  'checked = await assertionGrant.verify({ assertion: a });'
];

module.exports = {
  name: 'crypto_object_methods',
  describe: 'no method of a cryptographic object (KeyObject.export, ' +
    'X509Certificate.verify and checkPrivateKey, pkijs sign and verify) ' +
    'is called outside the crypto layer, and the certificate authority ' +
    'requires no engine (#2647 rule 4, P3)',
  run: function run(t) {
    // Claim 4 first: a detector that misfires makes the others meaningless.
    POSITIVE.forEach(function (source) {
      t.check(offences(blank(source)).length > 0,
        'the detector flags a planted call', source);
    });
    NEGATIVE.forEach(function (source) {
      t.check(offences(blank(source)).length === 0,
        'the detector does not flag a planted non-call', source);
    });
    t.check(offences(blank('a.export({ format: \'jwk\' });\n' +
                           'b.checkPrivateKey(k);'))[1].line === 2,
      'the detector reports the line of a call', '');

    const files = walk();
    t.check(files.length > 500, 'the walk found the source files it checks',
      files.length + ' file(s)');
    t.check(files.indexOf('common/pki.js') >= 0 &&
            files.indexOf('common/crypto.js') >= 0,
      'the walk reached common/pki.js and common/crypto.js', '');

    const inventory = require(path.join(ROOT, 'common', 'crypto_impl',
                                        'crypto_inventory.js'));
    const exempt = Object.keys(inventory.OUTSIDE).filter(function (rel) {
      return EXEMPT_STANDINGS.indexOf(inventory.OUTSIDE[rel][0]) >= 0;
    });
    t.check(exempt.indexOf('spiffe/workload_agent.ts') >= 0,
      'the inventory still names the standalone processes it exempts',
      exempt.join(', '));

    // Claim 1.
    const offending = {};
    files.forEach(function (rel) {
      if (THE_LAYER.indexOf(rel) >= 0 || exempt.indexOf(rel) >= 0) {
        return;
      }
      const found = offences(codeOf(rel));
      if (found.length) {
        offending[rel] = found;
      }
    });
    const outside = Object.keys(offending).filter(function (rel) {
      return !Object.prototype.hasOwnProperty.call(PENDING, rel);
    }).map(function (rel) {
      return offending[rel].map(function (one) {
        return rel + ':' + one.line + ' ' + one.what;
      }).join(', ');
    });
    t.check(outside.length === 0,
      'no module outside the crypto layer calls a method of a ' +
      'cryptographic object (ask crypto.js: exportSpkiPem(), exportJwk(), ' +
      'certificateSignedWith(), certificateHoldsPrivateKey(), ' +
      'pkijsVerifyCrl(), ...; add a named function there if it has none)',
      outside.join('; '));

    // Claim 2.
    Object.keys(PENDING).forEach(function (rel) {
      t.check(files.indexOf(rel) >= 0 &&
              Object.prototype.hasOwnProperty.call(offending, rel),
        'a PENDING entry still calls one (the list may only shrink: delete ' +
        'the entry once ' + PENDING[rel].split(' ')[0] + ' moves the file)',
        rel);
    });

    // Claim 3.
    PKI_FILES.forEach(function (rel) {
      const code = fs.readFileSync(path.join(ROOT, rel), 'utf8')
        .split('\n').filter(function (line) {
          return !/^\s*(\/\/|\/\*|\*)/.test(line);
        }).join('\n');
      t.check(files.indexOf(rel) >= 0 && !ENGINE_REQUIRE.test(code),
        'the certificate authority requires no crypto engine but the ' +
        'algorithm registry (#2647 P3)', rel);
    });
    t.check(ENGINE_REQUIRE.test('require(\'./crypto_impl/x509\')') &&
            ENGINE_REQUIRE.test('import k = require("./crypto_impl/' +
                                'key_material");') &&
            !ENGINE_REQUIRE.test('require(\'./crypto_impl/' +
                                 'algorithm_registry\')'),
      'the engine-require pattern sees an engine and not the registry', '');

    // The door the moved calls go through is where this file says.
    const cryptoJs = fs.readFileSync(path.join(ROOT, 'common', 'crypto.js'),
                                     'utf8');
    t.check(/require\(\s*'\.\/crypto_impl\/door_pki'\s*\)/.test(cryptoJs),
      'common/crypto.js requires the PKI door (crypto_impl/door_pki.js)', '');
  }
};
