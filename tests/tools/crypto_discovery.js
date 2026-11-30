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
//     `kerberos/krb5_crypto.js`) from a file that is neither an engine nor
//     `common/crypto.js`.
//
// WHAT IT CANNOT SEE, stated so nobody reads it as more: a method of an
// object node's crypto returned (`keyObject.export()`,
// `x509.verify(key)`) — the call that made the object is found, its
// methods are not; and a package loaded by a name built at run time from
// parts (none is, today).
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
  'createHash', 'createHmac', 'createCipheriv', 'createDecipheriv',
  'createSign', 'createVerify', 'sign', 'verify', 'hash',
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
  'createHash', 'createHmac', 'createCipheriv', 'createDecipheriv',
  'createSign', 'createVerify', 'pbkdf2',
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

// This repository's crypto engines, by path from the root without `.js`:
// what `common/crypto.js` rests on. A require of one from anywhere else is
// a site. The eight Kerberos codecs are engines in the other direction too
// (they call `krb5_crypto` between themselves, which is not a site), as are
// the post-quantum pair.
const ENGINE_PREFIX = 'common/crypto_impl/';
const ENGINES = ['common/pq_native', 'common/pq_jose',
                 'kerberos/krb5_crypto'];
const ENGINE_PEERS = ['kerberos/krb5_primitives', 'kerberos/krb5_asn1',
                      'kerberos/krb5_messages', 'kerberos/krb5_ndr',
                      'kerberos/krb5_pac', 'kerberos/krb5_gss',
                      'kerberos/krb5_spnego'];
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
    bare.indexOf(ENGINE_PREFIX) === 0 || ENGINE_PEERS.indexOf(bare) >= 0;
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

// The module a `require('x')`, `import('x')` or `await import('x')` names.
// Hot path (every node): no Entering/Leaving pair.
function specifierOf(node) {
  if (!node) {
    return null;
  }
  if (node.type === 'AwaitExpression') {
    return specifierOf(node.argument);
  }
  if (node.type === 'CallExpression' && node.callee.type === 'Identifier' &&
      node.callee.name === 'require' && node.arguments.length === 1 &&
      node.arguments[0].type === 'Literal' &&
      typeof node.arguments[0].value === 'string') {
    return node.arguments[0].value;
  }
  if (node.type === 'ImportExpression' && node.source.type === 'Literal' &&
      typeof node.source.value === 'string') {
    return node.source.value;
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
  if (pattern.type === 'Identifier') {
    out.push(pattern.name);
  } else if (pattern.type === 'ObjectPattern') {
    pattern.properties.forEach(function (p) {
      patternNames(p.type === 'RestElement' ? p.argument : p.value, out);
    });
  } else if (pattern.type === 'ArrayPattern') {
    pattern.elements.forEach(function (e) {
      patternNames(e, out);
    });
  } else if (pattern.type === 'AssignmentPattern') {
    patternNames(pattern.left, out);
  } else if (pattern.type === 'RestElement') {
    patternNames(pattern.argument, out);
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

// One file's discoveries.
function discoverFile(rel, source, packageNames) {
  log.debug("Entering discoverFile().");
  const tree = parse(rel, source);
  const sites = Object.create(null);
  const unresolved = Object.create(null);
  const packages = Object.create(null);
  const engines = Object.create(null);
  // A stack of scopes; each maps a declared name to what it is bound to:
  // { kind: 'node' | 'web' | 'subtle' | 'api' | 'other', returns?: kind,
  //   api?: name }.
  const scopes = [];
  // What each function declaration of the file returns, if it returns node's
  // crypto, Web Crypto or a SubtleCrypto: filled by the first pass, read by
  // the second, so a call written above the function it calls is resolved.
  const returnKinds = Object.create(null);
  let firstPass = true;

  function lookup(name) {
    log.debug("Entering lookup().");
    for (let i = scopes.length - 1; i >= 0; i--) {
      if (Object.prototype.hasOwnProperty.call(scopes[i], name)) {
        log.debug("Leaving lookup(). Bound.");
        return scopes[i][name];
      }
    }
    log.debug("Leaving lookup(). Free.");
    return null;
  }

  // What an expression evaluates to, as far as crypto goes.
  function kindOf(expr) {
    log.debug("Entering kindOf().");
    let answer = null;
    if (!expr) {
      answer = null;
    } else if (expr.type === 'AwaitExpression' ||
               expr.type === 'ParenthesizedExpression') {
      answer = kindOf(expr.argument || expr.expression);
    } else if (expr.type === 'Identifier') {
      const bound = lookup(expr.name);
      if (bound) {
        answer = bound.kind;
      } else if (expr.name === 'crypto') {
        answer = 'web';
      } else if (expr.name === 'subtle') {
        answer = null;
      }
    } else if (expr.type === 'MemberExpression' && !expr.computed &&
               expr.property.type === 'Identifier') {
      const prop = expr.property.name;
      const inner = kindOf(expr.object);
      if (prop === 'webcrypto' && inner === 'node') {
        answer = 'web';
      } else if (prop === 'subtle' && (inner === 'web' || inner === 'node')) {
        answer = 'subtle';
      } else if (prop === 'crypto' && expr.object.type === 'Identifier' &&
                 /^(globalThis|window|self|global)$/.test(expr.object.name) &&
                 !lookup(expr.object.name)) {
        answer = 'web';
      } else if (prop === 'crypto' && expr.object.type === 'MemberExpression' &&
                 !expr.object.computed &&
                 expr.object.property.name === 'env') {
        // A static surface's runtime reaches the browser through the
        // environment it was handed (`this.env.crypto`, #570).
        answer = 'web';
      }
    } else if (expr.type === 'CallExpression') {
      if (isNodeCrypto(specifierOf(expr))) {
        answer = 'node';
      } else if (expr.callee.type === 'Identifier' &&
                 lookup(expr.callee.name) &&
                 lookup(expr.callee.name).returns) {
        // A function declared to hand back node's crypto, Web Crypto or a
        // SubtleCrypto (`krb5_crypto.js`'s `subtle()`, `crypto.js`'s
        // `argon2Api()`), as the first pass found it.
        answer = lookup(expr.callee.name).returns;
      }
    } else if (expr.type === 'LogicalExpression' ||
               expr.type === 'ConditionalExpression') {
      answer = kindOf(expr.consequent || expr.left) ||
        kindOf(expr.alternate || expr.right);
    }
    log.debug("Leaving kindOf().");
    return answer;
  }

  // What a declarator with this initialiser binds its names to.
  function bindDeclarator(scope, id, init) {
    log.debug("Entering bindDeclarator().");
    const kind = kindOf(init);
    if (id.type === 'Identifier') {
      scope[id.name] = { kind: kind || 'other' };
    } else if (id.type === 'ObjectPattern' && (kind === 'node' ||
                                               kind === 'web')) {
      id.properties.forEach(function (p) {
        if (p.type !== 'Property' || !p.key) {
          patternNames(p, []).forEach(function (n) {
            scope[n] = { kind: 'other' };
          });
          return;
        }
        const key = p.key.name || p.key.value;
        const names = patternNames(p.value, []);
        names.forEach(function (n) {
          if (key === 'webcrypto') {
            scope[n] = { kind: 'web' };
          } else if (key === 'subtle') {
            scope[n] = { kind: 'subtle' };
          } else if ((kind === 'node' && NODE_APIS.indexOf(key) >= 0) ||
                     (kind === 'web' && WEB_APIS.indexOf(key) >= 0)) {
            scope[n] = { kind: 'api', api: key };
          } else {
            scope[n] = { kind: 'other' };
          }
        });
      });
    } else {
      patternNames(id, []).forEach(function (n) {
        scope[n] = { kind: 'other' };
      });
    }
    log.debug("Leaving bindDeclarator().");
  }

  // The names a scope-opening node declares directly (and, for a function
  // body, its `var`s and nested function declarations).
  function declare(node, scope) {
    log.debug("Entering declare().");
    if (/Function/.test(node.type)) {
      node.params.forEach(function (p) {
        patternNames(p, []).forEach(function (n) {
          scope[n] = { kind: 'other' };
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
    if (node.type === 'Program' || node.type === 'BlockStatement' ||
        node.type === 'StaticBlock') {
      body = node.body;
    } else if (node.type === 'SwitchStatement') {
      node.cases.forEach(function (c) {
        body = body.concat(c.consequent);
      });
    } else if (node.type === 'ForStatement') {
      body = node.init ? [node.init] : [];
    } else if (node.type === 'ForInStatement' ||
               node.type === 'ForOfStatement') {
      body = [node.left];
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
          } else if (s.type === 'ImportSpecifier' &&
                     NODE_APIS.indexOf(s.imported.name) >= 0) {
            scope[s.local.name] = { kind: 'api', api: s.imported.name };
          } else if (s.type === 'ImportSpecifier' &&
                     s.imported.name === 'webcrypto') {
            scope[s.local.name] = { kind: 'web' };
          } else {
            scope[s.local.name] = {
              kind: s.type === 'ImportSpecifier' ? 'other' : 'node' };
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
      const target = path.posix.normalize(
        path.posix.join(path.posix.dirname(rel), spec))
        .replace(/\.(js|ts)$/, '');
      if (!inEngineLayer(rel) && isEngine(target)) {
        engines[target] = true;
      }
    }
    log.debug("Leaving noteSpecifier().");
  }

  // The API a call reaches, or null.
  function callOf(node) {
    log.debug("Entering callOf().");
    const callee = node.callee;
    let answer = null;
    if (callee.type === 'Identifier') {
      const bound = lookup(callee.name);
      if (bound && bound.kind === 'api') {
        answer = { api: bound.api };
      }
    } else if (callee.type === 'MemberExpression' && !callee.computed &&
               callee.property.type === 'Identifier') {
      const prop = callee.property.name;
      const kind = kindOf(callee.object);
      if (kind === 'node' && NODE_APIS.indexOf(prop) >= 0) {
        answer = { api: prop };
      } else if (kind === 'web' && WEB_APIS.indexOf(prop) >= 0) {
        answer = { api: 'webcrypto.' + prop };
      } else if (kind === 'subtle' && SUBTLE_APIS.indexOf(prop) >= 0) {
        answer = { api: 'subtle.' + prop };
      } else if ((!kind || kind === 'other') &&
                 DISTINCTIVE.indexOf(prop) >= 0) {
        answer = { api: prop, unresolved: true };
      }
    } else if (callee.type === 'MemberExpression' && callee.computed &&
               ['node', 'web', 'subtle'].indexOf(kindOf(callee.object)) >= 0) {
      // `nodeCrypto[name](...)`: which API is chosen at run time, so it is
      // reported for a person to inventory rather than guessed.
      answer = { api: '[computed]', unresolved: true };
    }
    log.debug("Leaving callOf().");
    return answer;
  }

  // Hot path: every node of the file; no Entering/Leaving pair.
  function visit(node, parents) {
    const scoped = opensScope(node);
    if (scoped) {
      const scope = Object.create(null);
      scopes.push(scope);
      declare(node, scope);
    }
    if (node.type === 'VariableDeclarator' && scopes.length) {
      // A declaration nested where `declare()` did not look (a `for` head
      // seen already is simply re-bound to the same answer).
      const top = scopes[scopes.length - 1];
      bindDeclarator(top, node.id, node.init);
    }
    const spec = specifierOf(node) ||
      (node.type === 'ImportDeclaration' ? node.source.value : null);
    if (spec) {
      noteSpecifier(spec);
    }
    if (node.type === 'Literal' && typeof node.value === 'string' &&
        packageNames[node.value] === true && namesALoad(node, parents)) {
      packages[node.value] = true;
    }
    if (firstPass) {
      if (node.type === 'ReturnStatement' && node.argument) {
        const kind = kindOf(node.argument);
        let fn = null;
        for (let i = parents.length - 1; i >= 0 && !fn; i--) {
          if (/Function/.test(parents[i].type)) {
            fn = parents[i];
          }
        }
        if (kind && kind !== 'other' && kind !== 'api' && fn &&
            fn.type === 'FunctionDeclaration' && fn.id) {
          returnKinds[fn.id.name] = kind;
        }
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
