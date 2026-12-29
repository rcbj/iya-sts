// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: crypto_discovery.js
//
// ---------------------------------------------------------------------------
// FIND EVERY INSTANCE OF CRYPTOGRAPHY IN THE SERVICE'S SOURCE (ASVS 5.0.0
// 11.1.3, 2026-11-30).
//
// `tests/crypto_algorithm_inventory.js` holds what this finds against the
// declared inventory, `common/crypto_impl/crypto_inventory.js`. This file
// only FINDS; it decides nothing. It is in `tools/` because `run.js` would
// otherwise run it as a test.
//
// WHAT IS WALKED: every `.js`, `.cjs`, `.mjs` and `.ts` under the repository
// root (a compiled `x.js` beside its `x.ts` is skipped: the source is what is
// read), less what is not this service's code — `node_modules`, the tests,
// the documentation, the deployment trees, the Rust conversion and the
// remote PEP (Rust), the SDK workspaces, the development companion, the
// `node-ldapjs` submodule, the two database containers' files, the ICAP
// adapter, the TypeScript declarations and the debugger's build output —
// and less the browser bundles `build-typescript.sh` writes in the image,
// whose sources (`web_*.ts`) are read instead.
//
// HOW: each file is PARSED, never read line by line — a `.ts` is first
// turned into JavaScript by esbuild (types removed, `import x = require()`
// kept as a require), then acorn builds the tree. A comment that quotes a
// call is therefore not a call, a statement split over ten lines is one
// statement, and a name is RESOLVED through the scopes it is declared in, so
// a local `crypto` destructured from a class's dependencies (which is
// `common/crypto.js`) is not node's `crypto`, while the global one is.
//
// WHAT IS FOUND, in four kinds:
//
//   * NODE CALLS: a call (or `new`) of an API of node's `crypto` module that
//     performs an algorithm or makes key or random material — hashes, MACs,
//     ciphers, signatures, key generation, import, derivation and agreement,
//     KEMs, X.509 parsing, constant-time comparison and the CSPRNG — reached
//     through a binding of `require('crypto')` (or `node:crypto`), a name
//     destructured from it, the require itself, `crypto.webcrypto`, the
//     global `crypto` (Web Crypto, in node and in a browser bundle alike),
//     `globalThis.crypto`, and any `subtle` — including a function whose
//     body returns one (`kerberos/krb5_crypto.js`'s `subtle()`). Each is
//     keyed `file#function` (the enclosing named function, class method or
//     `<module>`), with a count per API.
//
//     Since 2026-12-02 it follows the ALIASES a name can be given in one
//     file: a function taken off the module into a name (`const h =
//     require('crypto').createHash; h(...)`) or destructured from Web Crypto
//     or `subtle`; one called through `.call` or `.apply`, or bound with
//     `.bind` and called later; a name declared one way and ASSIGNED crypto
//     anywhere in the file, before or after its use (`let c; c =
//     require('crypto')`), or by a destructuring assignment; crypto kept on
//     an object (`lib.c = ...`, `const lib = { c: ... }`, `this.subtle =
//     ...`), by its dotted path, file-wide; the global object through a name
//     (`const g = globalThis; g.crypto.subtle`); a function expression or an
//     arrow that returns one (`const s = () => crypto.subtle`); a member key
//     written out (`nc['createHash']`); and a require spelt
//     `require(\`crypto\`)`, `(0, require)('crypto')`,
//     `module.require('crypto')` or through `createRequire()`, called at
//     once or kept in a name. These are flow-insensitive: a name that is
//     crypto anywhere in its scope is crypto everywhere in it, which can
//     only find more.
//   * HAND-WRITTEN PRIMITIVES: a call of one of the functions `HAND_WRITTEN`
//     lists on a binding of its module (`kerberos/krb5_primitives.js`'s MD4,
//     MD5, HMAC-MD5 and RC4, which etype 23 needs and no runtime here
//     offers), keyed like a node call, its API named
//     `krb5_primitives.md4`. A primitive written out in a module this list
//     does not name is NOT found: the walk finds calls of APIs, and cannot
//     recognise an algorithm from its arithmetic. The list is the one place
//     to name a new one.
//   * UNRESOLVED CALLS: a call of one of node's DISTINCTIVE crypto names
//     (`createHash`, `createCipheriv`, `publicEncrypt`, ...) on a receiver
//     this walk could not resolve — an object handed in through a
//     constructor, say. It is reported rather than guessed about, so it
//     too must be in the inventory.
//   * PACKAGES: every bare specifier a file requires or imports (statically
//     or by a dynamic `import()`), and every string literal equal to the
//     name of a package `package.json` declares (how `common/secrets.js`'s
//     `loadSdk('pkcs11js')` and the Biscuit loader name theirs), keyed by
//     package with the files that name it. Node's built-in modules are
//     reported too: `tls`, `https` and `http2` carry TLS.
//   * ENGINES: a require of one of this repository's crypto engines
//     (`common/crypto_impl/*`, `common/pq_native.js`, `common/pq_jose.js`,
//     `kerberos/krb5_crypto.js`, `kerberos/krb5_primitives.js`) from a file
//     that is neither an engine nor `common/crypto.js`.
//
// WHAT IT CANNOT SEE, stated so nobody reads it as more:
//
//   * a method of an object node's crypto returned (`keyObject.export()`,
//     `x509.verify(key)`) — the call that made the object is found, its
//     methods are not;
//   * crypto handed ACROSS a function or a module boundary: passed as an
//     argument (`function f(c) { c.randomBytes(8) }; f(require('crypto'))`
//     — a parameter is never node's crypto, which is what keeps a
//     `crypto.js` binding named `crypto` from being one), exported by one
//     file and called in another, or returned by a function the walk
//     cannot name (a method, an immediately called function). A
//     DISTINCTIVE name called on such a receiver is still reported as
//     unresolved; `randomBytes`, `sign`, `verify`, `hash`, `digest` and the
//     other names shared with this repository's own modules are not;
//   * an alias the walk would have to evaluate: a member key or a module
//     name built at run time (`nc[name]` on a receiver it knows is
//     reported as `[computed]`; on one it does not, nothing), `Reflect`,
//     `Function.prototype.call.call(...)`, `eval`, a getter, an object
//     spread or `Object.assign()` of crypto into another object, an
//     element of an array, and `require.cache` or
//     `process.mainModule.require`;
//   * cryptography written out by hand in a module `HAND_WRITTEN` does not
//     list (see above);
//   * a package loaded by a name built at run time from parts (none is,
//     today).
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const nodeModule = require('module');
const acorn = require('acorn');
const esbuild = require('esbuild');

const log = require('bunyan').createLogger({
  name: 'crypto_discovery',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');

// Directory NAMES never walked wherever they are.
const SKIP_DIRS = ['node_modules', '.git', '.terraform', 'coverage',
                   '__pycache__'];

// Paths from the root never walked, each not this service's code.
const SKIP_PATHS = ['.claude', 'node-ldapjs', 'debugger/embedded', 'tests',
                    'docs', 'deploy', 'rust', 'xacml-pep', 'sdk',
                    'companion', 'postgres', 'mariadb', 'icap-clamav',
                    'types', 'data', 'apidocs', 'models/generated'];

// Node's crypto API names that perform an algorithm or make key or random
// material. A name here on a node `crypto` receiver is a site.
const NODE_APIS = [
  'createHash', 'createHmac', 'createMac', 'createCipheriv',
  'createDecipheriv', 'createSign', 'createVerify', 'sign', 'verify',
  'hash',
  'generateKeyPair', 'generateKeyPairSync', 'generateKey',
  'generateKeySync', 'generatePrime', 'generatePrimeSync', 'checkPrime',
  'checkPrimeSync', 'pbkdf2', 'pbkdf2Sync', 'scrypt', 'scryptSync', 'hkdf',
  'hkdfSync', 'argon2', 'argon2Sync', 'diffieHellman', 'createECDH',
  'createDiffieHellman', 'createDiffieHellmanGroup', 'getDiffieHellman',
  'publicEncrypt', 'privateDecrypt', 'privateEncrypt', 'publicDecrypt',
  'encapsulate', 'decapsulate', 'createPrivateKey', 'createPublicKey',
  'createSecretKey', 'X509Certificate', 'Certificate', 'timingSafeEqual',
  'randomBytes', 'randomFillSync', 'randomFill', 'randomInt', 'randomUUID',
  'getRandomValues'
];

// The ones no other module of this repository exports under the same name,
// so that a call of one on a receiver nothing resolves is worth reporting.
const DISTINCTIVE = [
  'createHash', 'createHmac', 'createMac', 'createCipheriv',
  'createDecipheriv', 'createSign', 'createVerify', 'pbkdf2',
  'pbkdf2Sync', 'scrypt', 'scryptSync', 'hkdfSync', 'argon2',
  'argon2Sync', 'createECDH', 'createDiffieHellman',
  'createDiffieHellmanGroup', 'getDiffieHellman', 'publicEncrypt',
  'privateDecrypt', 'privateEncrypt', 'publicDecrypt', 'createPrivateKey',
  'createPublicKey', 'createSecretKey', 'timingSafeEqual', 'randomFillSync',
  'getRandomValues'
];

// Web Crypto's `crypto` object (global, or node's `webcrypto`).
const WEB_APIS = ['getRandomValues', 'randomUUID'];

// `SubtleCrypto`'s methods.
const SUBTLE_APIS = [
  'encrypt', 'decrypt', 'sign', 'verify', 'digest', 'generateKey',
  'deriveKey', 'deriveBits', 'importKey', 'exportKey', 'wrapKey',
  'unwrapKey', 'encapsulateKey', 'encapsulateBits', 'decapsulateKey',
  'decapsulateBits', 'getPublicKey'
];

// The names the global object goes by. `globalThis.crypto` is Web Crypto,
// and so is `g.crypto` after `const g = globalThis`.
const GLOBAL_NAMES = ['globalThis', 'window', 'self', 'global'];

// HAND-WRITTEN PRIMITIVES: modules of this repository that compute a
// cryptographic algorithm in JavaScript themselves rather than calling node's
// crypto or Web Crypto, by path from the root without `.js`, with the
// functions that do. A call of one of those functions on a binding of the
// module (`prim.md4(...)`) is a site, named `<module>.<function>`
// (`krb5_primitives.md4`). `kerberos/krb5_primitives.js` writes out what
// etype 23 (arcfour-hmac-md5, RFC 4757) needs and no runtime offers it: MD4
// for the NT hash, RC4, and MD5 and HMAC-MD5, which Web Crypto lacks. Its
// other exports (n-fold, the constant-time compare) compute no algorithm on
// their own; the byte plumbing left it for `kerberos/krb5_bytes.js` (#2647
// P2).
const HAND_WRITTEN = {
  'kerberos/krb5_primitives': ['md4', 'md5', 'hmacMd5', 'rc4']
};

// This repository's crypto engines, by path from the root without `.js`:
// what `common/crypto.js` rests on. A require of one from anywhere else is
// a site. The Kerberos pair is the RFC 3961 engine and the hand-written
// primitives under it. Until #2647 P2 (2026-12-11) the other six Kerberos
// codecs were listed here as the engines' PEERS, whose requires of
// `krb5_crypto` were not sites; they ask `common/crypto.js` now, so they
// are ordinary files, and a require of either engine from one of them is a
// site like any other.
const ENGINE_PREFIX = 'common/crypto_impl/';
const ENGINES = ['common/pq_native', 'common/pq_jose',
                 'kerberos/krb5_crypto', 'kerberos/krb5_primitives'];
// Tables under `crypto_impl` that compute nothing: a require of one names
// algorithms and performs none.
const NOT_ENGINES = ['common/crypto_impl/algorithm_registry',
                     'common/crypto_impl/crypto_inventory'];
const THE_MODULE = 'common/crypto';

// Whether a path (from the root, with or without its extension) is an
// engine a require of which is a site.
function isEngine(rel) {
  log.debug("Entering isEngine().");
  const bare = rel.replace(/\.(js|ts|cjs|mjs)$/, '');
  const answer = NOT_ENGINES.indexOf(bare) < 0 &&
    (bare.indexOf(ENGINE_PREFIX) === 0 || ENGINES.indexOf(bare) >= 0);
  log.debug("Leaving isEngine().");
  return answer;
}

// Whether a file is itself part of the engine layer, so that its requires
// of an engine are not sites.
function inEngineLayer(rel) {
  log.debug("Entering inEngineLayer().");
  const bare = rel.replace(/\.(js|ts|cjs|mjs)$/, '');
  const answer = bare === THE_MODULE || isEngine(bare) ||
    bare.indexOf(ENGINE_PREFIX) === 0;
  log.debug("Leaving inEngineLayer().");
  return answer;
}

// The browser bundles `build-typescript.sh` writes into the tree (the
// outputs of each `bundle_surface` and each literal `--outfile=`), which in
// the tests image sit beside their sources with no `.ts` of their own. They
// are build output: every call in one is a call in the `web_*.ts` it was
// bundled from, which the walk reads.
function builtOutputs(root) {
  log.debug("Entering builtOutputs().");
  const out = {};
  let script = '';
  try {
    script = fs.readFileSync(path.join(root || ROOT, 'build-typescript.sh'),
                             'utf8');
  } catch (e) {
    log.debug("Caught in builtOutputs(): " + ((e && e.message) || e));
    log.debug("Leaving builtOutputs(). No build script.");
    return out;
  }
  script.replace(/\\\n/g, ' ').split('\n').forEach(function (line) {
    if (/^\s*bundle_surface\s/.test(line)) {
      line.split(/\s+/).forEach(function (word) {
        if (/^[\w./-]+\.js$/.test(word)) {
          out[word] = true;
        }
      });
    }
    const literal = /--outfile=([\w./-]+\.js)\b/.exec(line);
    if (literal) {
      out[literal[1]] = true;
    }
  });
  log.debug("Leaving builtOutputs().");
  return out;
}

// Whether `.dockerignore` keeps a path out of the images, read from its
// plain lines (a path or a directory, `!` to put one back; a line with a
// wildcard is not read, so such a path is walked). The load and soak tools
// under `utilities/` are the case: no image carries them, so they are not
// the service's, and the tests image, where this runs, does not hold them
// either. With no `.dockerignore` (inside an image) nothing is excluded.
function dockerIgnored(root) {
  log.debug("Entering dockerIgnored().");
  let rules = [];
  try {
    rules = fs.readFileSync(path.join(root || ROOT, '.dockerignore'), 'utf8')
      .split('\n').map(function (line) {
        return line.trim();
      }).filter(function (line) {
        return line && line[0] !== '#' && !/[*?[\]]/.test(line);
      }).map(function (line) {
        const negated = line[0] === '!';
        return { negated: negated,
                 path: line.replace(/^!/, '').replace(/^\/+|\/+$/g, '') };
      });
  } catch (e) {
    log.debug("Caught in dockerIgnored(): " + ((e && e.message) || e));
  }
  log.debug("Leaving dockerIgnored().");
  // Hot path: asked for every file of the walk; no Entering/Leaving pair.
  return function ignored(rel) {
    let answer = false;
    rules.forEach(function (rule) {
      if (rel === rule.path || rel.indexOf(rule.path + '/') === 0) {
        answer = !rule.negated;
      }
    });
    return answer;
  };
}

// Every service source file, relative to the root, sorted.
function walk(root) {
  log.debug("Entering walk().");
  const base = root || ROOT;
  const built = builtOutputs(base);
  const ignored = dockerIgnored(base);
  const out = [];
  const stack = [''];
  while (stack.length) {
    const dir = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(path.join(base, dir), { withFileTypes: true });
    } catch (e) {
      log.debug("Caught in walk(): " + ((e && e.message) || e));
      continue;
    }
    entries.forEach(function (entry) {
      const rel = dir ? dir + '/' + entry.name : entry.name;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.indexOf(entry.name) < 0 &&
            SKIP_PATHS.indexOf(rel) < 0) {
          stack.push(rel);
        }
        return;
      }
      if (!entry.isFile() || !/\.(js|ts|cjs|mjs)$/.test(rel) ||
          /\.d\.ts$/.test(rel)) {
        return;
      }
      if (/\.js$/.test(rel) &&
          fs.existsSync(path.join(base, rel.replace(/\.js$/, '.ts')))) {
        return;
      }
      if (built[rel] || ignored(rel)) {
        return;
      }
      out.push(rel);
    });
  }
  log.debug("Leaving walk().");
  return out.sort();
}

// A file's syntax tree. A `.ts` is made JavaScript first.
function parse(rel, source) {
  log.debug("Entering parse().");
  let text = source;
  if (/\.ts$/.test(rel)) {
    text = esbuild.transformSync(source, { loader: 'ts' }).code;
  }
  const options = {
    ecmaVersion: 'latest', allowHashBang: true,
    allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true,
    locations: true
  };
  let tree = null;
  try {
    tree = acorn.parse(text, Object.assign({ sourceType: 'script' },
                                           options));
  } catch (e) {
    // An ES module (an `import` statement) does not parse as a script.
    log.debug("Caught in parse(): " + ((e && e.message) || e));
    tree = acorn.parse(text, Object.assign({ sourceType: 'module' },
                                           options));
  }
  log.debug("Leaving parse().");
  return tree;
}

// The children of a node, in source order.
// Hot path: called for every node of every file; no Entering/Leaving pair
// here, which would print some two million lines a walk.
function children(node) {
  const out = [];
  Object.keys(node).forEach(function (key) {
    if (key === 'loc' || key === 'start' || key === 'end') {
      return;
    }
    const value = node[key];
    if (Array.isArray(value)) {
      value.forEach(function (child) {
        if (child && typeof child.type === 'string') {
          out.push(child);
        }
      });
    } else if (value && typeof value.type === 'string') {
      out.push(value);
    }
  });
  return out;
}

// The string a module specifier spells: a string literal, or a template
// literal with no substitution (`require(\`crypto\`)`). Null for anything
// built at run time.
// Hot path (every call): no Entering/Leaving pair.
function literalString(node) {
  if (!node) {
    return null;
  }
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return node.value;
  }
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0 &&
      node.quasis.length === 1) {
    return node.quasis[0].value.cooked;
  }
  return null;
}

// Whether a callee is a require by its spelling alone: `require`,
// `(0, require)`, or a function `createRequire()` (or
// `module.createRequire()`) has just made. An alias of one (`const r =
// createRequire(__filename)`) is resolved through the scopes instead, in
// `discoverFile()`.
// Hot path (every call): no Entering/Leaving pair.
function isRequireCallee(callee) {
  if (callee.type === 'Identifier') {
    return callee.name === 'require';
  }
  if (callee.type === 'SequenceExpression') {
    return isRequireCallee(
      callee.expressions[callee.expressions.length - 1]);
  }
  if (callee.type === 'ParenthesizedExpression') {
    return isRequireCallee(callee.expression);
  }
  return isCreateRequire(callee);
}

// Whether an expression is a call of `createRequire()`, whatever it is
// reached through (`createRequire`, `module.createRequire`).
// Hot path: no Entering/Leaving pair.
function isCreateRequire(expr) {
  if (!expr || expr.type !== 'CallExpression') {
    return false;
  }
  const c = expr.callee;
  return (c.type === 'Identifier' && c.name === 'createRequire') ||
    (c.type === 'MemberExpression' && !c.computed &&
     c.property.name === 'createRequire');
}

// The module a `require('x')`, `import('x')` or `await import('x')` names,
// by the spellings `isRequireCallee()` knows.
// Hot path (every node): no Entering/Leaving pair.
function specifierOf(node) {
  if (!node) {
    return null;
  }
  if (node.type === 'AwaitExpression') {
    return specifierOf(node.argument);
  }
  if (node.type === 'CallExpression' && isRequireCallee(node.callee) &&
      node.arguments.length === 1) {
    return literalString(node.arguments[0]);
  }
  if (node.type === 'ImportExpression') {
    return literalString(node.source);
  }
  return null;
}

function isNodeCrypto(spec) {
  log.debug("Entering isNodeCrypto().");
  const answer = spec === 'crypto' || spec === 'node:crypto';
  log.debug("Leaving isNodeCrypto().");
  return answer;
}

// The package a bare specifier names (`@scope/name` or `name`), or null for
// a relative or absolute one.
function packageOf(spec) {
  log.debug("Entering packageOf().");
  if (!spec || /^[./]/.test(spec)) {
    log.debug("Leaving packageOf(). Not a package.");
    return null;
  }
  const bare = spec.replace(/^node:/, '');
  const parts = bare.split('/');
  const answer = bare[0] === '@' ? parts.slice(0, 2).join('/') : parts[0];
  log.debug("Leaving packageOf().");
  return answer;
}

// The name of the function a node sits in: a declaration, a class method
// (`Class.method`), an object member, or a function assigned to a name.
// Hot path (every call found): no Entering/Leaving pair.
function enclosingName(parents) {
  for (let i = parents.length - 1; i >= 0; i--) {
    const p = parents[i];
    if (p.type === 'FunctionDeclaration' && p.id) {
      return p.id.name;
    }
    if ((p.type === 'MethodDefinition' || p.type === 'PropertyDefinition' ||
         p.type === 'Property') && p.key &&
        (p.key.name || typeof p.key.value === 'string') &&
        parents[i + 1] && parents[i + 1] === p.value &&
        /Function/.test(p.value.type)) {
      let cls = null;
      for (let j = i - 1; j >= 0; j--) {
        if (parents[j].type === 'ClassDeclaration' ||
            parents[j].type === 'ClassExpression') {
          cls = parents[j];
          break;
        }
      }
      const name = p.key.name || p.key.value;
      return (cls && cls.id && p.type !== 'Property' ?
              cls.id.name + '.' : '') + name;
    }
    if (p.type === 'FunctionExpression' ||
        p.type === 'ArrowFunctionExpression') {
      if (p.id) {
        return p.id.name;
      }
      const q = parents[i - 1];
      if (q && q.type === 'VariableDeclarator' && q.id.type === 'Identifier') {
        return q.id.name;
      }
      if (q && q.type === 'AssignmentExpression') {
        if (q.left.type === 'Identifier') {
          return q.left.name;
        }
        if (q.left.type === 'MemberExpression' && !q.left.computed) {
          return q.left.property.name;
        }
      }
    }
  }
  // Top-level code: the constant whose value the call computes, if any
  // (`const PROCESS_COMPARE_KEY = nodeCrypto.randomBytes(32)`), so two
  // unrelated top-level calls in one file are two rows.
  for (let i = parents.length - 1; i >= 0; i--) {
    if (parents[i].type === 'VariableDeclarator' &&
        parents[i].id.type === 'Identifier') {
      return parents[i].id.name;
    }
  }
  return '<module>';
}

// The identifiers a pattern declares.
function patternNames(pattern, out) {
  log.debug("Entering patternNames().");
  if (!pattern) {
    log.debug("Leaving patternNames().");
    return out;
  }
  switch (pattern.type) {
    case 'Identifier':
      out.push(pattern.name);
      break;
    case 'ObjectPattern':
      pattern.properties.forEach(function (p) {
        patternNames(p.type === 'RestElement' ? p.argument : p.value, out);
      });
      break;
    case 'ArrayPattern':
      pattern.elements.forEach(function (e) {
        patternNames(e, out);
      });
      break;
    case 'AssignmentPattern':
      patternNames(pattern.left, out);
      break;
    case 'RestElement':
      patternNames(pattern.argument, out);
      break;
  }
  log.debug("Leaving patternNames().");
  return out;
}

// Whether a node opens a scope, and which.
// Hot path (every node): no Entering/Leaving pair.
function opensScope(node) {
  return node.type === 'Program' || node.type === 'BlockStatement' ||
    node.type === 'StaticBlock' || /Function/.test(node.type) ||
    node.type === 'ForStatement' || node.type === 'ForInStatement' ||
    node.type === 'ForOfStatement' || node.type === 'CatchClause' ||
    node.type === 'ClassBody' || node.type === 'SwitchStatement';
}

// Whether a string literal equal to a package's name is that package being
// LOADED by name rather than a word that happens to be spelt the same
// (`'openpgp'` is also a mechanism's name): an argument of a call of a
// loader (`loadSdk('pkcs11js')`, `require.resolve(...)`), or the value of a
// constant named for a package (`BISCUIT_PACKAGE`).
// Hot path (every literal): no Entering/Leaving pair.
function namesALoad(node, parents) {
  const parent = parents[parents.length - 1];
  if (!parent) {
    return false;
  }
  if (parent.type === 'CallExpression' && parent.arguments.indexOf(node) >= 0) {
    const callee = parent.callee;
    const name = callee.type === 'Identifier' ? callee.name :
      (callee.type === 'MemberExpression' && !callee.computed ?
       callee.property.name : '');
    return /require|resolve|load|import/i.test(name);
  }
  return parent.type === 'VariableDeclarator' && parent.init === node &&
    parent.id.type === 'Identifier' &&
    /PACKAGE|MODULE|SDK/.test(parent.id.name);
}

// The name a member expression reads: `a.b`'s `b`, and `a['b']`'s too when
// the key is written out. Null for a key computed at run time.
// Hot path (every member): no Entering/Leaving pair.
function propertyName(member) {
  if (!member.computed) {
    return member.property.type === 'Identifier' ? member.property.name :
      null;
  }
  return literalString(member.property);
}

// The dotted path of a member expression rooted at a name or `this`
// (`lib.c`, `this.subtle`), or null.
// Hot path: no Entering/Leaving pair.
function memberPath(expr) {
  if (!expr) {
    return null;
  }
  if (expr.type === 'Identifier') {
    return expr.name;
  }
  if (expr.type === 'ThisExpression') {
    return 'this';
  }
  if (expr.type === 'MemberExpression') {
    const prop = propertyName(expr);
    const base = memberPath(expr.object);
    return prop !== null && base !== null ? base + '.' + prop : null;
  }
  return null;
}

// Whether a kind is one of crypto's (anything but nothing and `other`).
// Hot path: no Entering/Leaving pair.
function isCryptoKind(kind) {
  return !!kind && kind !== 'other';
}

// What reading `prop` of something of kind `inner` gives: an object of
// crypto's, or one of its functions (`api:<name>`), or null.
// Hot path: no Entering/Leaving pair.
function memberKind(inner, prop) {
  if (!inner || prop === null) {
    return null;
  }
  if (inner === 'node') {
    if (prop === 'webcrypto') {
      return 'web';
    }
    if (prop === 'subtle') {
      return 'subtle';
    }
    return NODE_APIS.indexOf(prop) >= 0 ? 'api:' + prop : null;
  }
  if (inner === 'web') {
    if (prop === 'subtle') {
      return 'subtle';
    }
    return WEB_APIS.indexOf(prop) >= 0 ? 'api:webcrypto.' + prop : null;
  }
  if (inner === 'subtle') {
    return SUBTLE_APIS.indexOf(prop) >= 0 ? 'api:subtle.' + prop : null;
  }
  if (inner === 'global') {
    if (prop === 'crypto') {
      return 'web';
    }
    return GLOBAL_NAMES.indexOf(prop) >= 0 ? 'global' : null;
  }
  if (inner.indexOf('prims:') === 0) {
    const engine = inner.slice('prims:'.length);
    return HAND_WRITTEN[engine].indexOf(prop) >= 0 ?
      'api:' + path.posix.basename(engine) + '.' + prop : null;
  }
  return null;
}

// One file's discoveries.
function discoverFile(rel, source, packageNames) {
  log.debug("Entering discoverFile().");
  const tree = parse(rel, source);
  const sites = Object.create(null);
  const unresolved = Object.create(null);
  const packages = Object.create(null);
  const engines = Object.create(null);
  // A stack of scopes; each maps a declared name to what it is bound to:
  // { kind, returns? }. `kind` is `node` (node's crypto), `web` (a Web
  // Crypto object), `subtle`, `global` (the global object), `require` (a
  // require function), `prims:<engine>` (a hand-written primitives module,
  // HAND_WRITTEN), `api:<name>` (one crypto function, taken off its object)
  // or `other`; `returns` is what a function bound to the name hands back.
  const scopes = [];
  // Which node opened each scope, so that a name assigned later is found
  // again where it was declared.
  const scopeKeys = new Map();
  // What each function of the file returns, if it returns any of crypto's
  // kinds: filled by the first pass, read by the second, so a call written
  // above the function it calls is resolved. Keyed by the function's name
  // (a declaration, or the name a function expression is bound to).
  const returnKinds = Object.create(null);
  // A name declared one way and ASSIGNED crypto later (`let c; c =
  // require('crypto')`, or a destructuring assignment): the declaration's
  // scope and name, to the kind assigned. Filled in both passes; read where
  // the name is declared, so a use written above the assignment resolves.
  // It never lowers a binding: once a name is crypto anywhere, it is.
  const assigned = Object.create(null);
  // Crypto stored on an object (`lib.c = require('crypto')`, `const lib =
  // { c: require('crypto') }`, `this.subtle = crypto.subtle`), by its
  // dotted path, file-wide.
  const memberKinds = Object.create(null);
  let firstPass = true;

  function scopeIndexOf(name) {
    log.debug("Entering scopeIndexOf().");
    for (let i = scopes.length - 1; i >= 0; i--) {
      if (Object.prototype.hasOwnProperty.call(scopes[i], name)) {
        log.debug("Leaving scopeIndexOf(). Bound.");
        return i;
      }
    }
    log.debug("Leaving scopeIndexOf(). Free.");
    return -1;
  }

  function lookup(name) {
    log.debug("Entering lookup().");
    const i = scopeIndexOf(name);
    log.debug("Leaving lookup().");
    return i >= 0 ? scopes[i][name] : null;
  }

  // Binds a name in a scope, unless an assignment found it crypto.
  function setBinding(scope, name, binding) {
    log.debug("Entering setBinding().");
    const late = assigned[scopeKeys.get(scope) + ':' + name];
    scope[name] = !isCryptoKind(binding.kind) && late ? late : binding;
    log.debug("Leaving setBinding().");
  }

  // The module a call loads: by spelling (`specifierOf()`), through a name
  // bound to a require (`const r = createRequire(__filename)`), or
  // `module.require()`.
  function specOf(node) {
    log.debug("Entering specOf().");
    let answer = specifierOf(node);
    if (answer === null && node.type === 'CallExpression' &&
        node.arguments.length === 1 &&
        (node.callee.type === 'Identifier' ||
         (node.callee.type === 'MemberExpression' &&
          propertyName(node.callee) === 'require')) &&
        kindOf(node.callee) === 'require') {
      answer = literalString(node.arguments[0]);
    }
    log.debug("Leaving specOf().");
    return answer;
  }

  // What an expression evaluates to, as far as crypto goes (a kind, as the
  // scopes hold them), or null.
  function kindOf(expr) {
    log.debug("Entering kindOf().");
    let answer = null;
    if (!expr) {
      answer = null;
    } else if (expr.type === 'AwaitExpression' ||
               expr.type === 'ParenthesizedExpression' ||
               expr.type === 'ChainExpression') {
      answer = kindOf(expr.argument || expr.expression);
    } else if (expr.type === 'SequenceExpression') {
      answer = kindOf(expr.expressions[expr.expressions.length - 1]);
    } else if (expr.type === 'Identifier') {
      const bound = lookup(expr.name);
      if (bound) {
        answer = bound.kind === 'other' && expr.name === 'require' ?
          'require' : bound.kind;
      } else if (expr.name === 'crypto') {
        answer = 'web';
      } else if (GLOBAL_NAMES.indexOf(expr.name) >= 0) {
        answer = 'global';
      } else if (expr.name === 'require') {
        answer = 'require';
      }
    } else if (expr.type === 'ThisExpression') {
      answer = null;
    } else if (expr.type === 'MemberExpression') {
      const prop = propertyName(expr);
      const holder = expr.object.type === 'MemberExpression' ?
        propertyName(expr.object) :
        (expr.object.type === 'Identifier' ? expr.object.name : null);
      if (prop === 'crypto' && holder === 'env') {
        // A static surface's runtime reaches the browser through the
        // environment it was handed (`this.env.crypto`, #570), and a static
        // function through its parameter (`env.crypto`, #3240).
        answer = 'web';
      } else if (prop === 'require' && expr.object.type === 'Identifier' &&
                 expr.object.name === 'module') {
        answer = 'require';
      } else {
        answer = memberKind(kindOf(expr.object), prop);
      }
      if (!answer) {
        const where = memberPath(expr);
        if (where !== null && memberKinds[where]) {
          answer = memberKinds[where];
        }
      }
    } else if (expr.type === 'CallExpression') {
      const spec = specOf(expr);
      const callee = expr.callee;
      if (isNodeCrypto(spec)) {
        answer = 'node';
      } else if (spec && /^\./.test(spec) &&
                 HAND_WRITTEN[resolveRelative(spec)]) {
        answer = 'prims:' + resolveRelative(spec);
      } else if (isCreateRequire(expr)) {
        answer = 'require';
      } else if (callee.type === 'MemberExpression' &&
                 propertyName(callee) === 'bind' &&
                 /^api:/.test(kindOf(callee.object) || '')) {
        // `c.sign.bind(c)`: the same function, bound.
        answer = kindOf(callee.object);
      } else if (callee.type === 'Identifier' && lookup(callee.name) &&
                 lookup(callee.name).returns) {
        // A function declared to hand back node's crypto, Web Crypto or a
        // SubtleCrypto (`krb5_crypto.js`'s `subtle()`, `crypto.js`'s
        // `argon2Api()`), as the first pass found it.
        answer = lookup(callee.name).returns;
      }
    } else if (expr.type === 'LogicalExpression' &&
               expr.operator === '&&') {
      // `a && a.crypto && a.crypto.subtle` is its last part, or nothing to
      // call. The first one answered for it until #3240, and a digest of it
      // was not found.
      answer = kindOf(expr.right);
    } else if (expr.type === 'LogicalExpression' ||
               expr.type === 'ConditionalExpression') {
      answer = kindOf(expr.consequent || expr.left) ||
        kindOf(expr.alternate || expr.right);
    }
    log.debug("Leaving kindOf().");
    return answer;
  }

  // A relative specifier from this file, as a path from the root with no
  // extension.
  function resolveRelative(spec) {
    log.debug("Entering resolveRelative().");
    const out = path.posix.normalize(
      path.posix.join(path.posix.dirname(rel), spec))
      .replace(/\.(js|ts)$/, '');
    log.debug("Leaving resolveRelative().");
    return out;
  }

  // What a pattern binds when the value it takes apart is of `kind`: a list
  // of [name, binding], each crypto or `other`.
  function bindingsOf(pattern, kind) {
    log.debug("Entering bindingsOf().");
    const out = [];
    if (!pattern) {
      log.debug("Leaving bindingsOf(). Nothing.");
      return out;
    }
    if (pattern.type === 'Identifier') {
      out.push([pattern.name, { kind: kind || 'other' }]);
    } else if (pattern.type === 'AssignmentPattern') {
      log.debug("Leaving bindingsOf(). A default.");
      return bindingsOf(pattern.left, kind);
    } else if (pattern.type === 'ObjectPattern' && isCryptoKind(kind)) {
      pattern.properties.forEach(function (p) {
        if (p.type !== 'Property' || !p.key) {
          patternNames(p, []).forEach(function (n) {
            out.push([n, { kind: 'other' }]);
          });
          return;
        }
        const key = p.computed ? literalString(p.key) :
          (p.key.name || p.key.value);
        bindingsOf(p.value, memberKind(kind, key)).forEach(function (b) {
          out.push(b);
        });
      });
    } else {
      patternNames(pattern, []).forEach(function (n) {
        out.push([n, { kind: 'other' }]);
      });
    }
    log.debug("Leaving bindingsOf().");
    return out;
  }

  // Whether a node is a function written as an expression.
  function isFunctionValue(node) {
    log.debug("Entering isFunctionValue().");
    const answer = !!node && (node.type === 'FunctionExpression' ||
                              node.type === 'ArrowFunctionExpression');
    log.debug("Leaving isFunctionValue().");
    return answer;
  }

  // What a declarator with this initialiser binds its names to.
  function bindDeclarator(scope, id, init) {
    log.debug("Entering bindDeclarator().");
    bindingsOf(id, kindOf(init)).forEach(function (b) {
      if (id.type === 'Identifier' && isFunctionValue(init)) {
        b[1].returns = returnKinds[id.name] || null;
      }
      setBinding(scope, b[0], b[1]);
    });
    if (id.type === 'Identifier' && init && init.type === 'ObjectExpression') {
      storeMembers(id.name, init);
    }
    log.debug("Leaving bindDeclarator().");
  }

  // Crypto stored in an object literal's members, under `base`.
  function storeMembers(base, object) {
    log.debug("Entering storeMembers().");
    object.properties.forEach(function (p) {
      if (p.type !== 'Property' || p.kind !== 'init') {
        return;
      }
      const key = p.computed ? literalString(p.key) :
        (p.key.name || (typeof p.key.value === 'string' ? p.key.value : null));
      if (key === null) {
        return;
      }
      if (p.value.type === 'ObjectExpression') {
        storeMembers(base + '.' + key, p.value);
        return;
      }
      const kind = kindOf(p.value);
      if (isCryptoKind(kind)) {
        memberKinds[base + '.' + key] = kind;
      }
    });
    log.debug("Leaving storeMembers().");
  }

  // `x = <crypto>`, `({ createHash: h } = require('crypto'))` and
  // `lib.c = <crypto>`: the names or paths assigned take the kind, where
  // they were declared.
  function assign(node) {
    log.debug("Entering assign().");
    const left = node.left;
    if (left.type === 'MemberExpression') {
      const where = memberPath(left);
      if (where !== null) {
        if (node.right.type === 'ObjectExpression') {
          storeMembers(where, node.right);
        } else if (isCryptoKind(kindOf(node.right))) {
          memberKinds[where] = kindOf(node.right);
        }
      }
      log.debug("Leaving assign(). A member.");
      return;
    }
    bindingsOf(left, kindOf(node.right)).forEach(function (b) {
      if (left.type === 'Identifier' && isFunctionValue(node.right) &&
          returnKinds[left.name]) {
        b[1].returns = returnKinds[left.name];
      }
      if (!isCryptoKind(b[1].kind) && !b[1].returns) {
        return;
      }
      const i = Math.max(scopeIndexOf(b[0]), 0);
      if (!scopes.length) {
        return;
      }
      scopes[i][b[0]] = b[1];
      assigned[scopeKeys.get(scopes[i]) + ':' + b[0]] = b[1];
    });
    log.debug("Leaving assign().");
  }

  // The names a scope-opening node declares directly (and, for a function
  // body, its `var`s and nested function declarations).
  function declare(node, scope) {
    log.debug("Entering declare().");
    if (/Function/.test(node.type)) {
      node.params.forEach(function (p) {
        patternNames(p, []).forEach(function (n) {
          setBinding(scope, n, { kind: 'other' });
        });
      });
      if (node.type === 'FunctionExpression' && node.id) {
        scope[node.id.name] = { kind: 'other' };
      }
      log.debug("Leaving declare(). Parameters.");
      return;
    }
    if (node.type === 'CatchClause') {
      patternNames(node.param, []).forEach(function (n) {
        scope[n] = { kind: 'other' };
      });
      log.debug("Leaving declare(). Catch.");
      return;
    }
    let body = [];
    switch (node.type) {
      case 'Program':
      case 'BlockStatement':
      case 'StaticBlock':
        body = node.body;
        break;
      case 'SwitchStatement':
        node.cases.forEach(function (c) {
          body = body.concat(c.consequent);
        });
        break;
      case 'ForStatement':
        body = node.init ? [node.init] : [];
        break;
      case 'ForInStatement':
      case 'ForOfStatement':
        body = [node.left];
        break;
    }
    body.forEach(function (stmt) {
      if (stmt.type === 'VariableDeclaration') {
        stmt.declarations.forEach(function (d) {
          bindDeclarator(scope, d.id, d.init);
        });
      } else if (stmt.type === 'FunctionDeclaration' && stmt.id) {
        scope[stmt.id.name] = {
          kind: 'other', returns: returnKinds[stmt.id.name] || null };
      } else if (stmt.type === 'ClassDeclaration' && stmt.id) {
        scope[stmt.id.name] = { kind: 'other' };
      } else if (stmt.type === 'ImportDeclaration') {
        const nodeCrypto = isNodeCrypto(stmt.source.value);
        stmt.specifiers.forEach(function (s) {
          if (!nodeCrypto) {
            scope[s.local.name] = { kind: 'other' };
          } else if (s.type === 'ImportSpecifier') {
            scope[s.local.name] = {
              kind: memberKind('node', s.imported.name ||
                               s.imported.value) || 'other' };
          } else {
            scope[s.local.name] = { kind: 'node' };
          }
        });
      }
    });
    log.debug("Leaving declare().");
  }

  function record(map, key, api) {
    log.debug("Entering record().");
    map[key] = map[key] || Object.create(null);
    map[key][api] = (map[key][api] || 0) + 1;
    log.debug("Leaving record().");
  }

  function noteSpecifier(spec) {
    log.debug("Entering noteSpecifier().");
    const pkg = packageOf(spec);
    if (pkg) {
      packages[pkg] = true;
    } else if (spec && /^\./.test(spec)) {
      const target = resolveRelative(spec);
      if (!inEngineLayer(rel) && isEngine(target)) {
        engines[target] = true;
      }
    }
    log.debug("Leaving noteSpecifier().");
  }

  // The API a call reaches, or null.
  function callOf(node) {
    log.debug("Entering callOf().");
    let callee = node.callee;
    while (callee.type === 'ChainExpression' ||
           callee.type === 'ParenthesizedExpression') {
      callee = callee.expression;
    }
    let answer = null;
    if (callee.type === 'MemberExpression') {
      const prop = propertyName(callee);
      const kind = kindOf(callee.object);
      const reached = kindOf(callee);
      if (/^api:/.test(reached || '')) {
        answer = { api: reached.slice(4) };
      } else if ((prop === 'call' || prop === 'apply') &&
                 /^api:/.test(kind || '')) {
        // `crypto.createHash.call(crypto, 'sha256')`.
        answer = { api: kind.slice(4) };
      } else if (prop === null &&
                 (['node', 'web', 'subtle', 'global'].indexOf(kind) >= 0 ||
                  /^prims:/.test(kind || ''))) {
        // `nodeCrypto[name](...)`: which API is chosen at run time, so it is
        // reported for a person to inventory rather than guessed.
        answer = { api: '[computed]', unresolved: true };
      } else if (prop !== null && !isCryptoKind(kind) &&
                 DISTINCTIVE.indexOf(prop) >= 0) {
        answer = { api: prop, unresolved: true };
      }
    } else {
      // A name, or anything else that evaluates to a function: `h(...)`
      // where `h` was taken off node's crypto, a bound one, a function
      // returned by another.
      const reached = kindOf(callee);
      if (/^api:/.test(reached || '')) {
        answer = { api: reached.slice(4) };
      }
    }
    log.debug("Leaving callOf().");
    return answer;
  }

  // The name of the function a `return` or an arrow's body belongs to, for
  // `returnKinds`: a declaration's, or the name a function expression is
  // bound to (`const s = () => crypto.subtle`).
  function functionName(fn, parents, at) {
    log.debug("Entering functionName().");
    let answer = null;
    if (fn.type === 'FunctionDeclaration' && fn.id) {
      answer = fn.id.name;
    } else if (isFunctionValue(fn)) {
      const q = parents[at - 1];
      if (q && q.type === 'VariableDeclarator' && q.init === fn &&
          q.id.type === 'Identifier') {
        answer = q.id.name;
      } else if (q && q.type === 'AssignmentExpression' && q.right === fn &&
                 q.left.type === 'Identifier') {
        answer = q.left.name;
      }
    }
    log.debug("Leaving functionName().");
    return answer;
  }

  // Hot path: every node of the file; no Entering/Leaving pair.
  function visit(node, parents) {
    const scoped = opensScope(node);
    if (scoped) {
      const scope = Object.create(null);
      scopes.push(scope);
      scopeKeys.set(scope, node.type + '@' + node.start);
      declare(node, scope);
    }
    if (node.type === 'VariableDeclarator' && scopes.length) {
      // A declaration nested where `declare()` did not look (a `for` head
      // seen already is simply re-bound to the same answer).
      const top = scopes[scopes.length - 1];
      bindDeclarator(top, node.id, node.init);
    }
    if (node.type === 'AssignmentExpression' && node.operator === '=') {
      assign(node);
    }
    const spec = (node.type === 'CallExpression' ||
                  node.type === 'ImportExpression' ||
                  node.type === 'AwaitExpression' ? specOf(node) : null) ||
      (node.type === 'ImportDeclaration' ? node.source.value : null);
    if (spec) {
      noteSpecifier(spec);
    }
    if (node.type === 'Literal' && typeof node.value === 'string' &&
        packageNames[node.value] === true && namesALoad(node, parents)) {
      packages[node.value] = true;
    }
    if (firstPass) {
      let kind = null;
      let fn = null;
      let at = -1;
      if (node.type === 'ReturnStatement' && node.argument) {
        kind = kindOf(node.argument);
        for (let i = parents.length - 1; i >= 0 && !fn; i--) {
          if (/Function/.test(parents[i].type)) {
            fn = parents[i];
            at = i;
          }
        }
      } else if (node.type === 'ArrowFunctionExpression' && node.expression) {
        kind = kindOf(node.body);
        fn = node;
        at = parents.length;
      }
      const name = fn && isCryptoKind(kind) ?
        functionName(fn, parents.concat([node]), at) : null;
      if (name) {
        returnKinds[name] = kind;
      }
    } else if (node.type === 'CallExpression' ||
               node.type === 'NewExpression') {
      const call = callOf(node);
      if (call) {
        const key = rel + '#' + enclosingName(parents);
        record(call.unresolved ? unresolved : sites, key, call.api);
      }
    }
    parents.push(node);
    children(node).forEach(function (child) {
      visit(child, parents);
    });
    parents.pop();
    if (scoped) {
      scopes.pop();
    }
  }

  visit(tree, []);
  firstPass = false;
  Object.keys(packages).forEach(function (pkg) {
    delete packages[pkg];
  });
  Object.keys(engines).forEach(function (engine) {
    delete engines[engine];
  });
  visit(tree, []);
  log.debug("Leaving discoverFile().");
  return { sites: sites, unresolved: unresolved,
           packages: Object.keys(packages), engines: Object.keys(engines) };
}

// The package names `package.json` declares, in every section.
function declaredPackages(root) {
  log.debug("Entering declaredPackages().");
  const manifest = JSON.parse(fs.readFileSync(
    path.join(root || ROOT, 'package.json'), 'utf8'));
  const out = Object.create(null);
  ['dependencies', 'optionalDependencies', 'peerDependencies']
    .forEach(function (section) {
      Object.keys(manifest[section] || {}).forEach(function (name) {
        out[name] = true;
      });
    });
  log.debug("Leaving declaredPackages().");
  return out;
}

// Everything, over the whole walk. `options.root` reads another tree, and
// `options.extra` adds a file's text in memory (`{ rel: source }`), which is
// how a test proves the walk sees a call it was not shown before.
function discover(options) {
  log.debug("Entering discover().");
  const opts = options || {};
  const root = opts.root || ROOT;
  const packageNames = declaredPackages(root);
  const files = walk(root);
  const extra = opts.extra || {};
  Object.keys(extra).forEach(function (rel) {
    if (files.indexOf(rel) < 0) {
      files.push(rel);
    }
  });
  const out = {
    files: files.length, sites: Object.create(null),
    unresolved: Object.create(null), packages: Object.create(null),
    engines: Object.create(null), failures: []
  };
  files.forEach(function (rel) {
    let found = null;
    try {
      const source = Object.prototype.hasOwnProperty.call(extra, rel) ?
        extra[rel] : fs.readFileSync(path.join(root, rel), 'utf8');
      found = discoverFile(rel, source, packageNames);
    } catch (e) {
      // A file the walk cannot read is a FAILURE the caller reports: a
      // skipped file is a file nobody inventoried.
      log.debug("Caught in discover(): " + ((e && e.message) || e));
      out.failures.push(rel + ': ' + ((e && e.message) || e));
      return;
    }
    Object.assign(out.sites, found.sites);
    Object.assign(out.unresolved, found.unresolved);
    found.packages.forEach(function (pkg) {
      (out.packages[pkg] = out.packages[pkg] || []).push(rel);
    });
    found.engines.forEach(function (engine) {
      (out.engines[engine] = out.engines[engine] || []).push(rel);
    });
  });
  log.debug("Leaving discover().");
  return out;
}

function isBuiltin(pkg) {
  log.debug("Entering isBuiltin().");
  const answer = nodeModule.builtinModules.indexOf(pkg) >= 0;
  log.debug("Leaving isBuiltin().");
  return answer;
}

module.exports = {
  discover: discover,
  discoverFile: discoverFile,
  declaredPackages: declaredPackages,
  isBuiltin: isBuiltin,
  walk: walk,
  builtOutputs: builtOutputs,
  NODE_APIS: NODE_APIS,
  SUBTLE_APIS: SUBTLE_APIS
};
