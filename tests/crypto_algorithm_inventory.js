// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: crypto_algorithm_inventory.js
//
// ===========================================================================
// EVERY NODE CIPHER AND DIGEST THE ENGINES NAME IS IN THE INVENTORY
// (ASVS 5.0.0 11.1.3).
//
// The inventory is the source of `admin-ui/crypto_metadata.ts` (what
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
      if (c === '\'') {
        state = 'sq';
      } else if (c === '"') {
        state = 'dq';
      } else if (c === '`') {
        state = 'bt';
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
    'openpgp_pqc.js': { createHash: ['name', 'hash.name'] },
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

function run(t) {
  log.debug("Entering run().");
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
  log.debug("Leaving run().");
}

module.exports = {
  name: 'crypto_algorithm_inventory',
  describe: 'node ciphers and digests the engines name are inventoried',
  run: run
};
