// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: crypto_algorithm_inventory.js
//
// ===========================================================================
// EVERY INSTANCE OF CRYPTOGRAPHY IN THE SERVICE IS IN THE INVENTORY, AND
// EVERY NODE CIPHER AND DIGEST THE ENGINES NAME IS A NAME IT KNOWS
// (ASVS 5.0.0 11.1.3).
//
// TWO CLAIMS.
//
// THE FIRST (2026-11-30) IS DISCOVERY. `tools/crypto_discovery.js` parses
// every service source file — `common/crypto.js` and the engines under it
// included — and finds every call of node's crypto and of Web Crypto, every
// require of a crypto engine from outside the engine layer, and every
// package a file loads. `common/crypto_impl/crypto_inventory.js` must
// account for all of it, IN BOTH DIRECTIONS: a site, engine require or
// crypto library the walk finds and the inventory does not list fails; so
// does a row the walk no longer finds; so does a count that moved (a second
// call in a function already listed); so does a call on a receiver the walk
// could not resolve. Before this, the check below read four call kinds in
// `common/crypto_impl/` and the Kerberos codecs only, by pattern; an
// independent review found it saw neither `crypto.js` itself, nor a
// signature, a KDF, a key agreement, Web Crypto, nor any library. The walk
// is also handed calls it was never shown — node's crypto by five spellings
// and Web Crypto by two, the aliases it resolves (2026-12-02: a function
// taken off the module into a name, `.call` and `.bind`, a late assignment,
// crypto kept on an object, a destructuring assignment, the global object
// through a name, an arrow returning `subtle`, template-literal, `(0,
// require)` and `createRequire()` requires), and a call of a hand-written
// Kerberos primitive — and must find every one, so a walk gone blind
// fails here rather than passing with nothing to compare. And the
// documentation page must be what the inventory writes.
//
// THE SECOND (PR #2320) IS NAMES. The inventory of algorithms is the source
// of `admin-ui/crypto_metadata.ts` (what
// `hashing()` draws) and `common/crypto_impl/algorithm_registry.js`, not
// the JSON a running console returns. A quoted string or a hyphenated word
// is a name. A call whose argument is not a string literal is allowed only
// where the file already passes a value the registry selected.
//
// `aes-256-ocb` and `id-aes256-wrap` are not rows. They are named in the
// registry's comment because OpenPGP v2 SEIPD and AES-256 key wrap pass
// them to `createCipheriv`, and this file reads that comment.
// ===========================================================================

const fs = require('fs');
const path = require('path');
const discovery = require('./tools/crypto_discovery');
const inventory = require('../common/crypto_impl/crypto_inventory');

const log = require('bunyan').createLogger({
  name: 'crypto_algorithm_inventory',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const KINDS = ['createHash', 'createHmac', 'createCipheriv',
               'createDecipheriv'];
const ENCODINGS = {
  utf8: true, hex: true, base64: true, base64url: true, binary: true,
  latin1: true, ascii: true, ucs2: true, utf16le: true
};
const KERBEROS = ['krb5_primitives.js', 'krb5_asn1.js', 'krb5_crypto.js',
                  'krb5_messages.js', 'krb5_ndr.js', 'krb5_pac.js',
                  'krb5_gss.js', 'krb5_spnego.js'];

function normalize(text) {
  log.debug("Entering normalize().");
  const out = String(text).toLowerCase().replace(/[^a-z0-9]/g, '');
  log.debug("Leaving normalize().");
  return out;
}

function stripComments(source) {
  log.debug("Entering stripComments().");
  let out = '';
  let i = 0;
  let state = 'code';
  while (i < source.length) {
    const c = source[i];
    const n = source[i + 1];
    if (state === 'code') {
      if (c === '/' && n === '/') {
        state = 'line';
        out += '  ';
        i += 2;
        continue;
      }
      if (c === '/' && n === '*') {
        state = 'block';
        out += '  ';
        i += 2;
        continue;
      }
      switch (c) {
        case '\'':
          state = 'sq';
          break;
        case '"':
          state = 'dq';
          break;
        case '`':
          state = 'bt';
          break;
      }
      out += c;
      i += 1;
      continue;
    }
    if (state === 'line') {
      if (c === '\n') {
        state = 'code';
        out += c;
      } else {
        out += ' ';
      }
      i += 1;
      continue;
    }
    if (state === 'block') {
      if (c === '*' && n === '/') {
        state = 'code';
        out += '  ';
        i += 2;
        continue;
      }
      out += c === '\n' ? '\n' : ' ';
      i += 1;
      continue;
    }
    out += c;
    if (c === '\\' && i + 1 < source.length) {
      out += source[i + 1];
      i += 2;
      continue;
    }
    if ((state === 'sq' && c === '\'') || (state === 'dq' && c === '"') ||
        (state === 'bt' && c === '`')) {
      state = 'code';
    }
    i += 1;
  }
  log.debug("Leaving stripComments().");
  return out;
}

function addToken(set, text) {
  log.debug("Entering addToken().");
  const name = normalize(text);
  if (name) {
    set[name] = true;
  }
  log.debug("Leaving addToken().");
}

function catalog() {
  log.debug("Entering catalog().");
  const hashing = fs.readFileSync(path.join(ROOT, 'admin-ui',
                                            'crypto_metadata.ts'), 'utf8');
  const registry = fs.readFileSync(path.join(ROOT, 'common', 'crypto_impl',
                                             'algorithm_registry.js'), 'utf8');
  const text = hashing + '\n' + registry;
  const set = {};
  const quoted = /(['"`])([^'"`]*)\1/g;
  let match = quoted.exec(text);
  while (match) {
    addToken(set, match[2]);
    match = quoted.exec(text);
  }
  const hyphenated = /[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+/g;
  match = hyphenated.exec(text);
  while (match) {
    addToken(set, match[0]);
    match = hyphenated.exec(text);
  }
  log.debug("Leaving catalog().");
  return set;
}

function firstArgument(source, openAt) {
  log.debug("Entering firstArgument().");
  let depth = 1;
  let i = openAt + 1;
  while (i < source.length && /\s/.test(source[i])) {
    i += 1;
  }
  const start = i;
  while (i < source.length && depth > 0) {
    const c = source[i];
    if (c === '\'' || c === '"' || c === '`') {
      const quote = c;
      i += 1;
      while (i < source.length && source[i] !== quote) {
        if (source[i] === '\\') {
          i += 1;
        }
        i += 1;
      }
      i += 1;
      continue;
    }
    if (c === '(') {
      depth += 1;
    } else if (c === ')') {
      depth -= 1;
      if (depth === 0) {
        break;
      }
    } else if (c === ',' && depth === 1) {
      break;
    }
    i += 1;
  }
  log.debug("Leaving firstArgument().");
  return source.slice(start, i).trim();
}

function lineOf(source, index) {
  log.debug("Entering lineOf().");
  let line = 1;
  for (let i = 0; i < index && i < source.length; i++) {
    if (source[i] === '\n') {
      line += 1;
    }
  }
  log.debug("Leaving lineOf().");
  return line;
}

function allowlist() {
  log.debug("Entering allowlist().");
  const out = {
    'pkcs11.js': { createHash: ['s.hash'] },
    // encryptSeipd()'s OCB at the session key's AES size (#2321).
    'openpgp_pqc.js': { createHash: ['name', 'hash.name'],
                        createCipheriv: ['name'] },
    // X-Wing's SHAKE256 expansion of the seed (ASVS 11.2.4, 2026-11-30),
    // and the composite signatures' SHAKE256 pre-hash (#3042).
    'pqc.js': { createHash: ['COMPOSITE_XOF', 'XWING_XOF'] },
    'pqc_x509.js': { createHash: ['COMPOSITE_XOF'] },
    'xmldsig.js': {
      createHash: ['hash', 'hash', 'hash'],
      createCipheriv: ['nodeCipherName(spec)'],
      createDecipheriv: ['nodeCipherName(spec)', 'nodeCipherName(spec)'],
      createHmac: ['md.algorithm']
    }
  };
  log.debug("Leaving allowlist().");
  return out;
}

function takeDynamic(allowed, file, kind, arg) {
  log.debug("Entering takeDynamic().");
  const row = allowed[file];
  const list = row && row[kind];
  const at = list ? list.indexOf(arg) : -1;
  if (at < 0) {
    log.debug("Leaving takeDynamic(). No.");
    return false;
  }
  list.splice(at, 1);
  log.debug("Leaving takeDynamic(). Yes.");
  return true;
}

function files() {
  log.debug("Entering files().");
  const impl = path.join(ROOT, 'common', 'crypto_impl');
  const out = fs.readdirSync(impl).filter(function (name) {
    return name.endsWith('.js');
  }).map(function (name) {
    return path.join(impl, name);
  });
  KERBEROS.forEach(function (name) {
    out.push(path.join(ROOT, 'kerberos', name));
  });
  log.debug("Leaving files().");
  return out;
}

function scan(names) {
  log.debug("Entering scan().");
  const allowed = allowlist();
  const problems = [];
  const seen = {};
  let calls = 0;
  files().forEach(function (file) {
    const raw = fs.readFileSync(file, 'utf8');
    const source = stripComments(raw);
    const base = path.basename(file);
    const re = new RegExp('\\.(?:' + KINDS.join('|') + ')\\s*\\(', 'g');
    let found = re.exec(source);
    while (found) {
      calls += 1;
      const kind = found[0].replace(/^\./, '').replace(/\s*\($/, '');
      const arg = firstArgument(source, found.index + found[0].length - 1);
      const literal = /^(['"])([\s\S]*)\1$/.exec(arg);
      const where = base + ':' + lineOf(source, found.index);
      if (literal) {
        const norm = normalize(literal[2]);
        seen[norm] = true;
        if (!ENCODINGS[norm] && !names[norm]) {
          problems.push(where + ' ' + kind + ' ' + literal[2]);
        }
      } else if (!takeDynamic(allowed, base, kind, arg)) {
        problems.push(where + ' ' + kind + '(' + arg + ')');
      }
      found = re.exec(source);
    }
  });
  log.debug("Leaving scan().");
  return { problems: problems, seen: seen, calls: calls };
}

function namesCheck(t) {
  log.debug("Entering namesCheck().");
  const names = catalog();
  t.check(names.aes256ocb === true && names.idaes256wrap === true &&
          names.sha256 === true && names.sha3256 === true,
          'the inventory names SHA-256, SHA3-256, AES-256-OCB and ' +
          'AES-256 key wrap');
  const walked = KERBEROS.filter(function (name) {
    return fs.existsSync(path.join(ROOT, 'kerberos', name));
  });
  t.check(walked.length === KERBEROS.length,
          'the eight Kerberos codecs are part of the walk',
          walked.join(' '));
  const result = scan(names);
  t.check(result.calls > 0 && result.seen.sha256 === true &&
          result.seen.sha3256 === true && result.seen.aes256ocb === true &&
          result.seen.idaes256wrap === true,
          'the engines\' literal calls were found',
          JSON.stringify(result.seen));
  t.check(result.problems.length === 0,
          'every node cipher and digest call is in the inventory or on ' +
          'the dynamic allowlist',
          result.problems.slice(0, 12).join('; '));
  log.debug("Leaving namesCheck().");
}

function has(object, key) {
  log.debug("Entering has().");
  const answer = Object.prototype.hasOwnProperty.call(object, key);
  log.debug("Leaving has().");
  return answer;
}

// What the walk found and a table do not agree on, both ways, as sentences.
function compareKeys(found, listed, what) {
  log.debug("Entering compareKeys().");
  const missing = Object.keys(found).filter(function (key) {
    return !has(listed, key);
  }).sort().map(function (key) {
    return what + ' not in the inventory: ' + key;
  });
  const stale = Object.keys(listed).filter(function (key) {
    return !has(found, key);
  }).sort().map(function (key) {
    return what + ' the walk no longer finds: ' + key;
  });
  log.debug("Leaving compareKeys().");
  return { missing: missing, stale: stale };
}

// Whether two `{ api: calls }` maps are the same.
function sameCalls(a, b) {
  log.debug("Entering sameCalls().");
  const answer = Object.keys(a).concat(Object.keys(b)).every(function (k) {
    return a[k] === b[k];
  });
  log.debug("Leaving sameCalls().");
  return answer;
}

// Whether two lists hold the same values, in any order.
function sameList(a, b) {
  log.debug("Entering sameList().");
  const x = a.slice().sort();
  const y = b.slice().sort();
  const answer = x.length === y.length && x.every(function (v, i) {
    return v === y[i];
  });
  log.debug("Leaving sameList().");
  return answer;
}

function isOutside(file) {
  log.debug("Entering isOutside().");
  const answer = file !== 'common/crypto.js' &&
    file.indexOf('common/crypto_impl/') !== 0;
  log.debug("Leaving isOutside().");
  return answer;
}

// Text the walk was never shown, and the calls it must find in it: node's
// crypto required by both names, destructured, inline and aliased through
// a function; Web Crypto global and through a function that returns
// `subtle`; every alias `zz_probe_d.js` spells; and a hand-written
// primitive. `zz_probe_c.js`'s last line's receiver is a crypto.js binding
// (a parameter named like one), which must NOT be found.
const PROBES = {
  'common/zz_probe_a.js':
    "'use strict';\n" +
    "const nc = require('crypto');\n" +
    "function digestIt(x) {\n" +
    "  return nc\n" +
    "    .createHash('sha256')\n" +
    "    .update(x).digest();\n" +
    "}\n" +
    "function apiOf() { return nc; }\n" +
    "function viaAlias(k) {\n" +
    "  const api = apiOf();\n" +
    "  return api.createCipheriv('aes-256-gcm', k, k);\n" +
    "}\n" +
    "module.exports = { digestIt, viaAlias };\n",
  'common/zz_probe_b.ts':
    "import nodeCrypto = require('node:crypto');\n" +
    "const { createHmac: mac } = require('crypto');\n" +
    "export class Probe {\n" +
    "  sign(k: string, d: Buffer): Buffer {\n" +
    "    return nodeCrypto.sign('sha256', d, k);\n" +
    "  }\n" +
    "  tag(k: string): string { return mac('sha256', k).digest('hex'); }\n" +
    "  inline(): Buffer { return require('crypto').randomBytes(8); }\n" +
    "}\n",
  'common/zz_probe_c.js':
    "'use strict';\n" +
    "function s() { return globalThis.crypto.subtle; }\n" +
    "async function h(d) { return s().digest('SHA-256', d); }\n" +
    "async function g(d) { return crypto.subtle.sign('HMAC', d, d); }\n" +
    "function deps(crypto) { return crypto.randomBytes(8); }\n" +
    "module.exports = { h, g, deps };\n",
  // Aliases (2026-12-02): a function taken off node's crypto into a name,
  // called through `.call` and `.bind`, a name assigned crypto BELOW the
  // function that uses it, crypto kept on an object (a literal's member and
  // an assigned one), a destructuring assignment into names declared
  // before, the global object through a name, an arrow returning `subtle`,
  // a template-literal require, `(0, require)`, a `createRequire()`
  // require, and a written-out computed member.
  'common/zz_probe_d.js':
    "'use strict';\n" +
    "const h = require('crypto').createHash;\n" +
    "function aliasFn(x) { return h('sha256').update(x).digest(); }\n" +
    "const nc = require(`crypto`);\n" +
    "function viaCall(k, d) { return nc.sign.call(nc, 'sha256', d, k); }\n" +
    "function viaBind(k) {\n" +
    "  const mac = nc.createHmac.bind(nc);\n" +
    "  return mac('sha256', k);\n" +
    "}\n" +
    "let late;\n" +
    "function useLate() { return late.randomBytes(16); }\n" +
    "late = (0, require)('node:crypto');\n" +
    "const lib = { c: nc };\n" +
    "function viaMember() { return lib.c.randomInt(10); }\n" +
    "const holder = {};\n" +
    "holder.sub = globalThis.crypto.subtle;\n" +
    "async function viaStored(d) {\n" +
    "  return holder.sub.digest('SHA-256', d);\n" +
    "}\n" +
    "let pbk, scr;\n" +
    "({ pbkdf2Sync: pbk, scryptSync: scr } = nc);\n" +
    "function viaDestructuring(p, s) {\n" +
    "  return [pbk(p, s, 1, 32, 'sha256'), scr(p, s, 32)];\n" +
    "}\n" +
    "const g = globalThis;\n" +
    "async function viaGlobal(d) {\n" +
    "  return g.crypto.subtle.digest('SHA-256', d);\n" +
    "}\n" +
    "const sub = () => crypto.subtle;\n" +
    "async function viaArrow(d) { return sub().sign('HMAC', d, d); }\n" +
    "const { createRequire } = require('module');\n" +
    "const req = createRequire(__filename);\n" +
    "function viaCreateRequire() { return req('crypto').randomUUID(); }\n" +
    "function viaComputed(k) {\n" +
    "  return nc['createCipheriv']('aes-256-gcm', k, k);\n" +
    "}\n",
  // A hand-written primitive (HAND_WRITTEN in the walk): MD4 from
  // `krb5_primitives.js`, which no runtime this service has offers.
  'kerberos/zz_probe_e.js':
    "'use strict';\n" +
    "const prim = require('./krb5_primitives.js');\n" +
    "function nt(p) { return prim.md4(p); }\n" +
    "module.exports = { nt };\n",
  // The browser's crypto through a parameter, asked for part by part
  // (#3240), as `common/web_page_state.ts` has it.
  'common/zz_probe_f.ts':
    "class Page {\n" +
    "  static async id(env: any, d: any) {\n" +
    "    const subtle = env && env.crypto && env.crypto.subtle;\n" +
    "    return subtle ? subtle.digest('SHA-256', d) : '';\n" +
    "  }\n" +
    "  static salt(env: any) {\n" +
    "    return env.crypto && env.crypto.getRandomValues\n" +
    "      ? env.crypto.getRandomValues(new Uint8Array(16)) : '';\n" +
    "  }\n" +
    "}\n" +
    "export = Page;\n"
};

const PROBE_EXPECTED = {
  'common/zz_probe_a.js#digestIt': { createHash: 1 },
  'common/zz_probe_a.js#viaAlias': { createCipheriv: 1 },
  'common/zz_probe_b.ts#Probe.sign': { sign: 1 },
  'common/zz_probe_b.ts#Probe.tag': { createHmac: 1 },
  'common/zz_probe_b.ts#Probe.inline': { randomBytes: 1 },
  'common/zz_probe_c.js#h': { 'subtle.digest': 1 },
  'common/zz_probe_c.js#g': { 'subtle.sign': 1 },
  'common/zz_probe_d.js#aliasFn': { createHash: 1 },
  'common/zz_probe_d.js#viaCall': { sign: 1 },
  'common/zz_probe_d.js#viaBind': { createHmac: 1 },
  'common/zz_probe_d.js#useLate': { randomBytes: 1 },
  'common/zz_probe_d.js#viaMember': { randomInt: 1 },
  'common/zz_probe_d.js#viaStored': { 'subtle.digest': 1 },
  'common/zz_probe_d.js#viaDestructuring': { pbkdf2Sync: 1, scryptSync: 1 },
  'common/zz_probe_d.js#viaGlobal': { 'subtle.digest': 1 },
  'common/zz_probe_d.js#viaArrow': { 'subtle.sign': 1 },
  'common/zz_probe_d.js#viaCreateRequire': { randomUUID: 1 },
  'common/zz_probe_d.js#viaComputed': { createCipheriv: 1 },
  'kerberos/zz_probe_e.js#nt': { 'krb5_primitives.md4': 1 },
  'common/zz_probe_f.ts#Page.id': { 'subtle.digest': 1 },
  'common/zz_probe_f.ts#Page.salt': { 'webcrypto.getRandomValues': 1 }
};

// The walk reaches what it must, and finds what it was never shown.
function walkCheck(t, found) {
  log.debug("Entering walkCheck().");
  t.check(found.failures.length === 0, 'every service source file parses',
          found.failures.slice(0, 8).join('; '));
  t.check(found.files > 500, 'the walk reached the service\'s source files',
          found.files + ' file(s)');
  const keys = Object.keys(found.sites);
  t.check(['common/crypto.js#', 'common/crypto_impl/',
           'kerberos/krb5_crypto.js#', 'common/web_spa_client.ts#']
    .every(function (prefix) {
      return keys.some(function (key) {
        return key.indexOf(prefix) === 0;
      });
    }), 'the walk reads common/crypto.js, its engines, the Kerberos engine ' +
    'and a browser runtime', '');
  const built = discovery.builtOutputs();
  t.check(built['admin-ui/console.js'] === true &&
          built['portal/portal-spa.js'] === true &&
          built['common/browser-check.js'] === true,
          'the browser bundles the image build writes are known as build ' +
          'output (their web_*.ts sources are what is read)',
          Object.keys(built).join(' '));
  const probed = discovery.discover({ extra: PROBES });
  const probeKeys = Object.keys(probed.sites).filter(function (key) {
    return /^[\w-]+\/zz_probe_/.test(key);
  });
  const wrong = Object.keys(PROBE_EXPECTED).filter(function (key) {
    return !probed.sites[key] ||
      !sameCalls(probed.sites[key], PROBE_EXPECTED[key]);
  });
  t.check(wrong.length === 0 &&
          probeKeys.length === Object.keys(PROBE_EXPECTED).length,
          'the walk finds node\'s crypto by every spelling, Web Crypto ' +
          'global and through a function, each through the aliases it ' +
          'resolves, and a hand-written primitive, and not a crypto.js ' +
          'binding',
          wrong.join(', ') + ' / found ' + probeKeys.join(', '));
  const flagged = compareKeys(probed.sites, inventory.SITES, 'a site').missing
    .join('; ');
  t.check(flagged.indexOf('zz_probe_f.ts#Page.id') > 0 &&
          flagged.indexOf('zz_probe_f.ts#Page.salt') > 0,
          'a call through `env && env.crypto && env.crypto.subtle` with no ' +
          'row in SITES is reported', flagged);
  log.debug("Leaving walkCheck().");
}

// Every call site, both ways, with its counts.
function sitesCheck(t, found) {
  log.debug("Entering sitesCheck().");
  const listed = inventory.SITES;
  const sites = compareKeys(found.sites, listed, 'a crypto call site');
  t.check(sites.missing.length === 0,
          'every call of node\'s crypto or Web Crypto is in the inventory ' +
          '(a row in SITES, common/crypto_impl/crypto_inventory.js)',
          sites.missing.slice(0, 12).join('; '));
  t.check(sites.stale.length === 0,
          'no SITES row names a function the walk no longer finds',
          sites.stale.slice(0, 12).join('; '));
  const counts = Object.keys(found.sites).filter(function (key) {
    return has(listed, key) && !sameCalls(found.sites[key], listed[key][1]);
  }).map(function (key) {
    return key + ' found ' + JSON.stringify(found.sites[key]) +
      ', listed ' + JSON.stringify(listed[key][1]);
  });
  t.check(counts.length === 0,
          'every SITES row counts the calls its function makes',
          counts.slice(0, 8).join('; '));
  t.check(Object.keys(found.unresolved).length === 0,
          'no crypto API is called on a receiver the walk cannot resolve ' +
          '(bind node\'s crypto by name, or ask crypto.js)',
          JSON.stringify(found.unresolved));
  log.debug("Leaving sitesCheck().");
}

// Every row names an entry the inventory has, and every entry is used.
function entriesCheck(t) {
  log.debug("Entering entriesCheck().");
  const used = {};
  const dangling = [];
  function use(id, where) {
    log.debug("Entering use().");
    used[id] = true;
    if (!has(inventory.ENTRIES, id)) {
      dangling.push(where + ' -> ' + id);
    }
    log.debug("Leaving use().");
  }
  Object.keys(inventory.SITES).forEach(function (key) {
    use(inventory.SITES[key][0], key);
  });
  Object.keys(inventory.ENGINE_USES).forEach(function (engine) {
    use(inventory.ENGINE_USES[engine].entry, engine);
  });
  Object.keys(inventory.LIBRARIES).forEach(function (pkg) {
    const lib = inventory.LIBRARIES[pkg];
    if (inventory.LIBRARY_KINDS.indexOf(lib.kind) < 0) {
      dangling.push(pkg + ' -> kind ' + lib.kind);
    }
    if (lib.entry) {
      use(lib.entry, pkg);
    }
  });
  t.check(dangling.length === 0,
          'every row names an entry and a kind the inventory has',
          dangling.join(', '));
  const unused = Object.keys(inventory.ENTRIES).filter(function (id) {
    return !used[id];
  });
  t.check(unused.length === 0,
          'every entry is what some site, engine use or library implements',
          unused.join(', '));
  log.debug("Leaving entriesCheck().");
}

// Engine requires and packages, both ways, with their files.
function requiresCheck(t, found) {
  log.debug("Entering requiresCheck().");
  const engines = compareKeys(found.engines, inventory.ENGINE_USES,
                              'an engine required from outside the layer');
  const engineFiles = Object.keys(found.engines).filter(function (engine) {
    return has(inventory.ENGINE_USES, engine) &&
      !sameList(found.engines[engine],
                Object.keys(inventory.ENGINE_USES[engine].files));
  }).map(function (engine) {
    return engine + ' is required by ' + found.engines[engine].join(' ');
  });
  const engineProblems = engines.missing.concat(engines.stale, engineFiles);
  t.check(engineProblems.length === 0,
          'every require of a crypto engine from outside the engine layer ' +
          'is in ENGINE_USES, with what it is used for',
          engineProblems.slice(0, 8).join('; '));
  const libs = compareKeys(found.packages, inventory.LIBRARIES, 'a package');
  t.check(libs.missing.length === 0,
          'every package a service file loads is classified in LIBRARIES',
          libs.missing.join('; '));
  t.check(libs.stale.length === 0,
          'no LIBRARIES row names a package nothing loads',
          libs.stale.join('; '));
  const libFiles = Object.keys(inventory.LIBRARIES).filter(function (pkg) {
    const lib = inventory.LIBRARIES[pkg];
    return lib.kind !== 'none' && has(found.packages, pkg) &&
      !sameList(found.packages[pkg], lib.files || []);
  }).map(function (pkg) {
    return pkg + ' is loaded by ' + found.packages[pkg].join(' ');
  });
  t.check(libFiles.length === 0,
          'every file that loads a library performing cryptography is listed',
          libFiles.slice(0, 6).join('; '));
  // A package.json dependency whose name says cryptography and that nothing
  // loads, or that is classified as performing none, is the gap a library
  // loaded in some way the walk cannot read would leave.
  const declared = discovery.declaredPackages();
  const cryptoNamed = new RegExp('crypto|forge|noble|pkijs|jose|jwt|' +
    'jsonwebtoken|pgp|sodium|bbs|signature|kms|keyvault-keys|pkcs11|' +
    'biscuit|zcap|macaroon|node-vault|tls|ssl');
  const hidden = Object.keys(declared).filter(function (pkg) {
    return cryptoNamed.test(pkg) && (!has(inventory.LIBRARIES, pkg) ||
      inventory.LIBRARIES[pkg].kind === 'none');
  });
  t.check(hidden.length === 0,
          'every declared package whose name says cryptography is loaded ' +
          'and classified as performing it',
          hidden.join(', '));
  log.debug("Leaving requiresCheck().");
}

// Every file outside common/crypto.js and crypto_impl that holds
// cryptography is listed, with where it stands against the crypto rule.
function outsideCheck(t, found) {
  log.debug("Entering outsideCheck().");
  const outside = {};
  Object.keys(found.sites).forEach(function (key) {
    const file = key.split('#')[0];
    if (isOutside(file)) {
      outside[file] = true;
    }
  });
  Object.keys(found.engines).forEach(function (engine) {
    found.engines[engine].forEach(function (file) {
      if (isOutside(file)) {
        outside[file] = true;
      }
    });
  });
  Object.keys(found.packages).forEach(function (pkg) {
    const lib = inventory.LIBRARIES[pkg];
    if (lib && ['algorithm', 'remote', 'hsm'].indexOf(lib.kind) >= 0) {
      found.packages[pkg].forEach(function (file) {
        if (isOutside(file)) {
          outside[file] = true;
        }
      });
    }
  });
  const out = compareKeys(outside, inventory.OUTSIDE,
                          'cryptography outside common/crypto.js');
  t.check(out.missing.length === 0 && out.stale.length === 0,
          'every file outside common/crypto.js and crypto_impl that holds ' +
          'cryptography is in OUTSIDE, with where it stands',
          out.missing.concat(out.stale).join('; '));
  const badStatus = Object.keys(inventory.OUTSIDE).filter(function (file) {
    return inventory.OUTSIDE_STATUSES.indexOf(inventory.OUTSIDE[file][0]) <
      0;
  });
  t.check(badStatus.length === 0, 'every OUTSIDE row has a known standing',
          badStatus.join(', '));
  log.debug("Leaving outsideCheck().");
}

function run(t) {
  log.debug("Entering run().");
  const found = discovery.discover();
  walkCheck(t, found);
  sitesCheck(t, found);
  entriesCheck(t);
  requiresCheck(t, found);
  outsideCheck(t, found);
  const page = fs.readFileSync(inventory.DOC_FILE, 'utf8');
  t.check(inventory.pageWith(page) === page,
          'docs/v1.3.x/crypto-inventory.md is what the inventory writes ' +
          '(node common/crypto_impl/crypto_inventory.js --docs)', '');
  namesCheck(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'crypto_algorithm_inventory',
  describe: 'every instance of cryptography the walk finds is in the ' +
    'inventory, and the engines\' cipher and digest names are known',
  run: run
};
