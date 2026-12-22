// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence/persistence_ldif.js
//
// ---------------------------------------------------------------------------
// LOCAL DEVELOPMENT'S STORE: A DIRECTORY OF FILES, AND THE DIRECTORY ONE IS
// LDIF.
//
// `persistence.mode=ldif` is for the run where there is no database and nobody
// is going to start one — a `node server.js` on a laptop, a single container
// with a volume, a demonstration. It writes:
//
//   <dataDir>/realm-default.ldif   the default realm's directory
//   <dataDir>/realm-<id>.ldif      one per defined trust realm
//   <dataDir>/realms.json          the realm registry: names and overrides
//   <dataDir>/appconfig.json       the runtime appconfig overrides
//
// **WHY LDIF FOR THE FIRST OF THOSE AND JSON FOR THE OTHER TWO.** They are
// different kinds of thing. A directory has an interchange format that predates
// this service by thirty years and that every other tool in the ecosystem
// speaks: RFC 2849. Writing the entries as LDIF means the file is something
// `ldapadd -f`, `slapadd`, `ldifde` and a human reviewer can all read, and it
// means the answer to "how do I get this data into a real directory" is "you
// already have it" rather than "write a converter". A realm registry and a map
// of overrides have no such format — inventing an LDIF spelling for them would
// be a private format wearing a public one's syntax, which is worse than plain
// JSON that says what it is.
//
// **WHAT LDIF COSTS, AND WHAT IS DONE ABOUT IT.** The stored entry carries one
// thing LDIF has no home for: `origin`, this service's marker for how an entry
// came to exist (`seed`, or absent). It is written as an RFC 2849 COMMENT
// immediately above the record — `# sts-origin: seed` — which every other LDIF
// reader ignores and this one reads back. The alternative was an invented
// attribute, and that is worse in a way that is easy to miss: an attribute
// would be REAL on reload, would appear in search results, would match filters,
// and would turn a private marker into part of the directory's content.
//
// Everything else round-trips exactly. `dn` is written as it was typed and
// re-normalised on load by ldap_server.js, which is the only module allowed to
// normalise a DN here; `createdAt`/`modifiedAt` are not written separately
// because they are already the `createTimestamp` and `modifyTimestamp`
// attributes, and writing them twice is how two copies of one fact come to
// disagree.
//
// ---------------------------------------------------------------------------
// EVERY WRITE IS ATOMIC, AND ON THIS PATH THAT IS NOT PEDANTRY.
//
// A file is written to `<name>.tmp` and renamed over the target. `rename(2)` is
// atomic within a filesystem, so a reader — including the next start of this
// service — sees either the whole previous file or the whole new one and never
// a half-written directory. Without it, a `docker kill` timed a millisecond
// into a write produces an LDIF file that is truncated mid-record, and the next
// start restores most of a directory and reports success, which is the worst
// available outcome: silent partial data loss that looks like nothing happened.
//
// ---------------------------------------------------------------------------
// IT WRITES WHOLE FILES, AND THE DIFF IT IS HANDED IS USED ONLY TO CHOOSE
// WHICH.
//
// `saveDirectory()` receives both a per-entry diff and the whole live picture.
// A database driver uses the first; this one uses the second, and reads the
// diff for exactly one thing — `touched`, the list of realms something actually
// happened in. Rewriting only those is what stops a change in `acme` from
// rewriting the default realm's file, which matters because these files are
// meant to be diffable and a rewrite with no change is still a new mtime and a
// new line in a `git status` somebody is watching.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
// A LEAF with no requires: the failure codes on the log lines below.
const errorCodes = require('../common/error_codes');

// This driver's own logger. It is a leaf and requires nothing that could hand
// it the service's, so the level is read directly: STS_LOG_LEVEL, then
// CONFIG_FILE's logLevel, then info.
let logLevelProblem = null;
const log = require('bunyan').createLogger({
  name: 'sts-persistence-ldif',
  level: (function () {
    if (process.env.STS_LOG_LEVEL) {
      return process.env.STS_LOG_LEVEL;
    }
    try {
      return require(process.env.CONFIG_FILE).logLevel || 'info';
    } catch (e) {
      logLevelProblem = e;
      return 'info';
    }
  })()
});
if (logLevelProblem) {
  log.debug('No log level from CONFIG_FILE, so info: ' +
            logLevelProblem.message);
}

// RFC 2849 says lines SHOULD be wrapped, and does not say where. 76 is what
// OpenLDAP's tools emit and is therefore what a diff of our file against one
// they wrote will line up with.
const PersistenceProperties = require('./properties');
const WRAP_AT = PersistenceProperties.WRAP_AT;

// The marker that carries `origin` through a format that has no field for it.
// A comment, deliberately — see the header.
const ORIGIN_COMMENT = '# sts-origin: ';

// ---------------------------------------------------------------------------
// RFC 2849 section 2, the value-encoding rules, spelt out because getting one
// of them wrong is a silent corruption rather than an error.
//
// A value may be written as plain text only if it is a SAFE-STRING:
//   SAFE-INIT-CHAR  any octet except NUL, LF, CR, SPACE, ':' and '<'
//   SAFE-CHAR       any octet except NUL, LF and CR
// and — this one is not in the grammar but is in section 2's prose and in every
// implementation — it must not END with a space, because a trailing space is
// indistinguishable from the line wrapping that section 2 also defines.
//
// Anything else is base64 after a double colon. We also base64 anything
// non-ASCII: the grammar permits UTF-8 octets in a SAFE-STRING, but a file
// whose encoding is guessed by whoever opens it is a file that will come back
// wrong, and base64 removes the guess.
// ---------------------------------------------------------------------------
/**
 * Tells whether an LDIF value must be written base64-encoded.
 *
 * True for anything that is not an RFC 2849 SAFE-STRING — a leading space,
 * colon or '<', a trailing space, NUL, LF or CR — and for anything non-ASCII.
 * @param value - the attribute value, converted to a string
 * @returns true when the value needs the `::` base64 form
 */
function needsBase64(value) {
  log.debug("Entering needsBase64().");
  const s = String(value);
  if (s === '') {
    log.debug("Leaving needsBase64().");
    return false;
  }
  const first = s.charCodeAt(0);
  if (first === 0x20 || first === 0x3a || first === 0x3c) {
    log.debug("Leaving needsBase64().");
    return true;
  }
  if (s.charCodeAt(s.length - 1) === 0x20) {
    log.debug("Leaving needsBase64().");
    return true;
  }
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x00 || c === 0x0a || c === 0x0d || c > 0x7f) {
      log.debug("Leaving needsBase64().");
      return true;
    }
  }
  log.debug("Leaving needsBase64().");
  return false;
}

// One `name: value` line, encoded and folded. Folding is a newline followed by
// a single SPACE, and the continuation is what that space introduces — so a
// value that itself begins with a space would be ambiguous, which is exactly
// why such a value is base64 above.
/**
 * Builds one `name: value` LDIF line, encoded and folded at 76 columns.
 * @param name - the attribute name (or `dn`)
 * @param value - the value, base64-encoded when `needsBase64()` says so
 * @returns the line, with continuation lines joined by a newline and a space
 */
function ldifLine(name, value) {
  log.debug("Entering ldifLine().");
  let line;
  if (needsBase64(value)) {
    line = name + ':: ' + Buffer.from(String(value), 'utf8').toString('base64');
  } else {
    line = name + ': ' + String(value);
  }
  if (line.length <= WRAP_AT) {
    log.debug("Leaving ldifLine().");
    return line;
  }
  const parts = [line.slice(0, WRAP_AT)];
  let rest = line.slice(WRAP_AT);
  while (rest.length) {
    // WRAP_AT - 1 because the leading space of a continuation counts toward
    // the line's width. Off by one here produces a file that is still valid
    // and no longer lines up with anybody else's, which is the kind of thing
    // that is noticed a year later in a diff.
    parts.push(' ' + rest.slice(0, WRAP_AT - 1));
    rest = rest.slice(WRAP_AT - 1);
  }
  log.debug("Leaving ldifLine().");
  return parts.join('\n');
}

// One stored entry as an LDIF record. `dn` first, as the specification
// requires; then the attributes in the order the entry holds them, which is the
// order they were written and is therefore stable across runs.
function entryToLdif(entry) {
  log.debug("Entering entryToLdif().");
  const lines = [];
  if (entry.origin) {
    lines.push(ORIGIN_COMMENT + entry.origin);
  }
  lines.push(ldifLine('dn', entry.dn));
  const attributes = entry.attributes || {};
  Object.keys(attributes).forEach(function (name) {
    const values = attributes[name] || [];
    values.forEach(function (value) {
      lines.push(ldifLine(name, value));
    });
  });
  log.debug("Leaving entryToLdif().");
  return lines.join('\n');
}

/**
 * Serialises stored directory entries as an RFC 2849 LDIF document.
 *
 * Each entry's `origin` is carried as a `# sts-origin:` comment above its
 * record.
 * @param rows - the stored entries, each `{ dn, attributes, origin }`
 * @param header - comment lines written above `version: 1`
 * @returns the LDIF text
 */
function toLdif(rows, header) {
  log.debug("Entering toLdif().");
  const out = [];
  // Comments before `version:` are legal and are where this file explains
  // itself to whoever opens it without having read any of this.
  header.forEach(function (line) { out.push('# ' + line); });
  out.push('version: 1');
  out.push('');
  rows.forEach(function (entry) {
    out.push(entryToLdif(entry));
    out.push('');
  });
  log.debug("Leaving toLdif().");
  return out.join('\n');
}

// ---------------------------------------------------------------------------
// READING IT BACK. Unfolding first, because every other rule operates on
// logical lines: a continuation is a line beginning with exactly one space, and
// what it continues is the line before it with no separator at all.
// ---------------------------------------------------------------------------
function unfold(text) {
  log.debug("Entering unfold().");
  const raw = String(text).split(/\r?\n/);
  const out = [];
  raw.forEach(function (line) {
    if (line.length && line.charAt(0) === ' ' && out.length) {
      out[out.length - 1] += line.slice(1);
      return;
    }
    out.push(line);
  });
  log.debug("Leaving unfold().");
  return out;
}

// `name: value`, `name:: base64` or `name:< url`. The third is a URL reference,
// which this service does not write and will not follow: dereferencing a file:
// or http: URL out of a data file is a way to read something somebody else
// chose, and there is no reason for it here.
function parseLine(line) {
  log.debug("Entering parseLine().");
  const colon = line.indexOf(':');
  if (colon < 0) {
    log.debug("Leaving parseLine().");
    return null;
  }
  const name = line.slice(0, colon);
  const rest = line.slice(colon + 1);
  if (rest.charAt(0) === '<') {
    log.debug("Leaving parseLine().");
    return { name: name, value: null, url: true };
  }
  if (rest.charAt(0) === ':') {
    log.debug("Leaving parseLine().");
    return { name: name,
             value: Buffer.from(rest.slice(1).trim(), 'base64')
                          .toString('utf8') };
  }
  log.debug("Leaving parseLine().");
  // Exactly ONE leading space is the separator and is dropped; a second is part
  // of the value. `.trim()` here would be a data-losing convenience.
  return { name: name,
           value: rest.charAt(0) === ' ' ? rest.slice(1) : rest };
}

/**
 * Parses an LDIF document back into stored directory entries.
 *
 * URL-valued attributes and lines before the first `dn:` are skipped and
 * reported in one warning; `createdAt` and `modifiedAt` are rebuilt from the
 * `createTimestamp` and `modifyTimestamp` attributes.
 * @param text - the LDIF text
 * @param log - the logger to report on
 * @returns the entries, each `{ dn, attributes, createdAt, modifiedAt }` with
 * `origin` where the file carried one
 */
function fromLdif(text, log) {
  log.debug('Entering fromLdif().');
  const lines = unfold(text);
  const entries = [];
  let current = null;
  let pendingOrigin = '';
  let skipped = 0;

  function finish() {
    log.debug("Entering finish().");
    if (current) {
      entries.push(current);
    }
    current = null;
    log.debug("Leaving finish().");
  }

  lines.forEach(function (line) {
    if (line === '') {
      finish();
      pendingOrigin = '';
      return;
    }
    if (line.charAt(0) === '#') {
      if (line.indexOf(ORIGIN_COMMENT) === 0) {
        pendingOrigin = line.slice(ORIGIN_COMMENT.length).trim();
      }
      return;
    }
    const parsed = parseLine(line);
    if (!parsed) {
      return;
    }
    if (parsed.url) {
      // Reported rather than silently dropped: the value is genuinely absent
      // from the entry that gets loaded, and an attribute quietly missing from
      // a restored directory is the hardest kind of difference to notice.
      skipped++;
      return;
    }
    const name = parsed.name.toLowerCase();
    if (name === 'version') {
      return;
    }
    if (name === 'dn') {
      finish();
      current = { dn: parsed.value, attributes: {},
                  origin: pendingOrigin || undefined };
      pendingOrigin = '';
      return;
    }
    if (!current) {
      // An attribute before any `dn:`. A truncated or hand-edited file.
      skipped++;
      return;
    }
    if (!current.attributes[name]) {
      current.attributes[name] = [];
    }
    current.attributes[name].push(parsed.value);
  });
  finish();

  // The two operational timestamps are already attributes, so the stored
  // object's own copies are rebuilt from them rather than written twice. An
  // entry whose file predates them — or that somebody added by hand with
  // ldapadd — gets nulls, and ldap_server.js fills those the way it fills them
  // for any entry that arrives without them.
  entries.forEach(function (entry) {
    const created = (entry.attributes.createtimestamp || [])[0];
    const modified = (entry.attributes.modifytimestamp || [])[0];
    entry.createdAt = created || null;
    entry.modifiedAt = modified || created || null;
  });

  if (skipped) {
    log.warn(errorCodes.tag('STS-STORE-0010') +
             'persistence: ' + skipped + ' LDIF line(s) were not loaded — a ' +
             'URL-valued attribute (which this service will not dereference) ' +
             'or a line before the first dn:.');
  }
  log.debug('Leaving fromLdif(). ' + entries.length + ' entry/entries.');
  return entries;
}

// ---------------------------------------------------------------------------
// The driver.
// ---------------------------------------------------------------------------
/**
 * Creates the ldif persistence driver over a data directory.
 *
 * The directory holds one `realm-<id>.ldif` per realm plus JSON files for the
 * realm registry, the overrides, the sealed keys and the used-assertion
 * history; every write is to a temporary file renamed over the target.
 * @param options - `dir`, the data directory, and `log`, the logger
 * @returns the driver object, with the `open`, `close`, `load*` and `save*`
 * methods the persistence contract names
 */
function create(options) {
  const dir = options.dir;
  const log = options.log;

  // `realm-<id>.ldif`. The id is validated by realms.js against a pattern that
  // admits only lower-case letters, digits and hyphens, so it cannot contain a
  // separator — but this is a filename built from data, so the check is made
  // HERE too rather than assumed from over there. A path that escaped the data
  // directory would be a write anywhere the process can reach.
  function realmFile(realmId) {
    log.debug("Entering realmFile().");
    const id = String(realmId || '');
    if (!/^[a-z0-9][a-z0-9-]*$/.test(id)) {
      throw new Error('persistence: "' + id + '" is not a realm id this ' +
                      'driver will build a filename from.');
    }
    log.debug("Leaving realmFile().");
    return path.join(dir, 'realm-' + id + '.ldif');
  }

  // `used-assertions-<id>.json`, with `realmFile()`'s check for the same
  // reason: a filename built from data.
  function usedAssertionsFile(realmId) {
    log.debug("Entering usedAssertionsFile().");
    const id = String(realmId || '');
    if (!/^[a-z0-9][a-z0-9-]*$/.test(id)) {
      throw new Error('persistence: "' + id + '" is not a realm id this ' +
                      'driver will build a filename from.');
    }
    log.debug("Leaving usedAssertionsFile().");
    return path.join(dir, 'used-assertions-' + id + '.json');
  }

  function writeAtomic(file, text) {
    log.debug('Entering writeAtomic(). file=' + file);
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, text, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, file);
    log.debug('Leaving writeAtomic().');
  }

  function readIfPresent(file) {
    log.debug("Entering readIfPresent().");
    try {
      log.debug("Leaving readIfPresent().");
      return fs.readFileSync(file, 'utf8');
    } catch (err) {
      if (err.code === 'ENOENT') {
        log.debug("Leaving readIfPresent().");
        // The ordinary first run. Not an error, and the caller's null means
        // "nothing has ever been written" rather than "it was empty".
        return null;
      }
      throw err;
    }
  }

  // One of this driver's own JSON files, or an empty object where there is
  // none, or none that reads.
  function storedJson(name) {
    log.debug("Entering storedJson().");
    try {
      const text = readIfPresent(path.join(dir, name));
      log.debug("Leaving storedJson().");
      return (text && JSON.parse(text)) || {};
    } catch (err) {
      log.debug("Caught in storedJson(): " + ((err && err.message) || err));
      log.debug("Leaving storedJson(). It does not read.");
      return {};
    }
  }

  // `map` with the named overrides as the file already holds them. A sealed
  // value stays sealed: it is copied, not opened.
  function keepRefused(map, was, keys) {
    log.debug("Entering keepRefused().");
    const out = Object.assign({}, map);
    keys.forEach(function (key) {
      if (Object.prototype.hasOwnProperty.call(was || {}, key)) {
        out[key] = was[key];
      }
    });
    log.debug("Leaving keepRefused().");
    return out;
  }

  return {
    name: 'ldif',

    open: function () {
      log.debug('Entering the ldif driver open().');
      log.debug("Leaving open().");
      return Promise.resolve().then(function () {
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        // Written and removed rather than assumed, because a volume mounted
        // read-only is a real deployment mistake and the failure it produces
        // otherwise arrives 1500ms later from inside a timer, detached from
        // the thing that caused it.
        const probe = path.join(dir, '.writable');
        fs.writeFileSync(probe, 'sts', { encoding: 'utf8', mode: 0o600 });
        fs.unlinkSync(probe);
        log.info('persistence: the ldif store is ' + dir + '.');
        log.debug('Leaving the ldif driver open().');
      });
    },

    close: function () {
      log.debug("Entering close().");
      log.debug("Leaving close().");
      // Nothing to close: every write is its own open/write/rename. The
      // function exists because the driver contract has it and a driver that
      // omitted it would make every caller test for it.
      return Promise.resolve();
    },

    loadDirectory: function () {
      log.debug('Entering the ldif driver loadDirectory().');
      log.debug("Leaving loadDirectory().");
      return Promise.resolve().then(function () {
        let names;
        try {
          names = fs.readdirSync(dir);
        } catch (err) {
          if (err.code === 'ENOENT') {
            log.debug('Leaving loadDirectory(). No data directory yet.');
            return null;
          }
          throw err;
        }
        const files = names.filter(function (name) {
          return /^realm-[a-z0-9][a-z0-9-]*\.ldif$/.test(name);
        });
        if (!files.length) {
          log.debug('Leaving loadDirectory(). Nothing has been written yet.');
          return null;
        }
        const out = {};
        files.forEach(function (name) {
          const realmId = name.replace(/^realm-/, '').replace(/\.ldif$/, '');
          const text = readIfPresent(path.join(dir, name));
          if (text === null) {
            return;
          }
          out[realmId] = fromLdif(text, log);
          log.info('persistence: read ' + out[realmId].length + ' entry/ies ' +
                   'for the realm "' + realmId + '" from ' + name + '.');
        });
        log.debug('Leaving loadDirectory(). ' + files.length + ' file(s).');
        return out;
      });
    },

    loadRealms: function () {
      log.debug('Entering the ldif driver loadRealms().');
      log.debug("Leaving loadRealms().");
      return Promise.resolve().then(function () {
        const text = readIfPresent(path.join(dir, 'realms.json'));
        if (text === null) {
          log.debug('Leaving loadRealms(). No file.');
          return null;
        }
        const parsed = JSON.parse(text);
        log.debug('Leaving loadRealms(). ' +
                  (parsed.realms || []).length + ' realm(s).');
        return parsed.realms || [];
      });
    },

    loadOverrides: function () {
      log.debug('Entering the ldif driver loadOverrides().');
      log.debug("Leaving loadOverrides().");
      return Promise.resolve().then(function () {
        const text = readIfPresent(path.join(dir, 'appconfig.json'));
        if (text === null) {
          log.debug('Leaving loadOverrides(). No file.');
          return null;
        }
        const parsed = JSON.parse(text);
        log.debug('Leaving loadOverrides().');
        return parsed.overrides || {};
      });
    },

    // Whole files, one per realm that something happened in. See the header:
    // the per-entry diff is read only for `touched`.
    saveDirectory: function (change) {
      log.debug('Entering the ldif driver saveDirectory().');
      log.debug("Leaving saveDirectory().");
      return Promise.resolve().then(function () {
        change.removedRealms.forEach(function (realmId) {
          try {
            fs.unlinkSync(realmFile(realmId));
            log.info('persistence: the realm "' + realmId + '" is gone; its ' +
                     'LDIF file was removed with it.');
          } catch (err) {
            if (err.code !== 'ENOENT') {
              throw err;
            }
            // Already absent, which is the state this was trying to reach.
          }
        });
        change.touched.forEach(function (realmId) {
          const rows = change.all.get(realmId);
          if (!rows) {
            return;
          }
          const list = [];
          rows.forEach(function (entry) { list.push(entry); });
          writeAtomic(realmFile(realmId), toLdif(list, [
            'The "' + realmId + '" realm\'s directory, written by iya-sts.',
            'RFC 2849 LDIF. It is read back at startup when ' +
              'persistence.mode=ldif, and it is ordinary LDIF otherwise: ' +
              'ldapadd -f will load it into any directory.',
            'A "# sts-origin:" comment above a record is this service\'s own ' +
              'marker for how the entry came to exist. Every other reader ' +
              'ignores it.',
            'Editing this file by hand is fine while the service is STOPPED. ' +
              'While it is running, the service rewrites the whole file on ' +
              'the next change and your edit is gone.'
          ]));
          log.info('persistence: wrote ' + list.length + ' entry/ies for the ' +
                   'realm "' + realmId + '".');
        });
        log.debug('Leaving the ldif driver saveDirectory().');
      });
    },

    // The whole file, with the stored overrides this process refused
    // (`delta.kept`, realm id -> keys, #3127) carried over from the last one.
    saveRealms: function (rows, delta) {
      log.debug('Entering the ldif driver saveRealms().');
      log.debug("Leaving saveRealms().");
      return Promise.resolve().then(function () {
        const kept = (delta && delta.kept) || {};
        const before = Object.keys(kept).length
          ? storedJson('realms.json').realms || [] : [];
        const written = rows.map(function (row) {
          const was = before.filter(function (one) {
            return one.id === row.id;
          })[0];
          return was && kept[row.id]
            ? Object.assign({}, row, { overrides:
                keepRefused(row.overrides, was.overrides, kept[row.id]) })
            : row;
        });
        writeAtomic(path.join(dir, 'realms.json'), JSON.stringify({
          version: 1,
          note: 'The trust realms iya-sts had defined when this was ' +
                'written. The DEFAULT realm is not here and never will be: ' +
                'it is a constant in common/realms.js, not a row.',
          realms: written
        }, null, 2) + '\n');
        log.debug('Leaving the ldif driver saveRealms(). ' + rows.length +
                  ' realm(s).');
      });
    },

    // The whole file, with the stored settings this process refused
    // (`delta.kept`, #3127) carried over from the last one as they are there.
    saveOverrides: function (map, delta) {
      log.debug('Entering the ldif driver saveOverrides().');
      log.debug("Leaving saveOverrides().");
      return Promise.resolve().then(function () {
        const kept = (delta && delta.kept) || [];
        const written = kept.length
          ? keepRefused(map, storedJson('appconfig.json').overrides, kept)
          : map;
        writeAtomic(path.join(dir, 'appconfig.json'), JSON.stringify({
          version: 1,
          note: 'Runtime appconfig overrides — the TOP of config.js\'s five ' +
                'layers, which is what a console Save and POST ' +
                '/admin-api/config/set write. They are re-applied at startup ' +
                'through the same setOverride() a caller uses, so this file ' +
                'adds no layer. Only a runtime-changeable setting can be ' +
                'here; a restart-only one is refused at the writing end.',
          overrides: written
        }, null, 2) + '\n');
        log.debug('Leaving the ldif driver saveOverrides(). ' +
                  Object.keys(written).length + ' override(s).');
      });
    },

    // -----------------------------------------------------------------------
    // THE KEY MATERIAL (2026-09-06), and it is the FOURTH thing this driver
    // stores and the first that is a SECRET.
    //
    // **THE FILE HOLDS CIPHERTEXT AND NOTHING ELSE.** `keystore.js` encrypts
    // with AES-256-GCM before it gets here and this driver never sees a private
    // key — which is why it can be a file in a directory beside the others
    // rather than needing protection of its own. The key that opens it comes
    // from outside the service entirely (see `common/secrets.js`).
    //
    // ONE FILE FOR EVERY REALM rather than one per realm, matching
    // `realms.json` beside it: the whole set is read at startup and rewritten
    // whenever one realm's keys change, which for a value that changes about
    // once per deployment is simpler than managing a file per realm and
    // reconciling what is on disk with what is defined.
    //
    // **`mode: 0o600` LIKE EVERY OTHER FILE THIS DRIVER WRITES.** It is
    // ciphertext, so the permissions are not what protects it — but a file of
    // encrypted signing keys readable by everything on the host is an offline
    // attack waiting for the KEK to leak, and defence in depth costs one
    // argument that `writeAtomic()` already takes.
    // -----------------------------------------------------------------------
    loadKeys: function () {
      log.debug('Entering the ldif driver loadKeys().');
      log.debug("Leaving loadKeys().");
      return Promise.resolve().then(function () {
        const file = path.join(dir, 'keys.json');
        if (!fs.existsSync(file)) {
          log.debug('Leaving the ldif driver loadKeys(). No file yet.');
          return [];
        }
        const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
        const rows = (parsed && parsed.keys) || [];
        log.debug('Leaving the ldif driver loadKeys(). ' + rows.length +
                  ' realm(s).');
        return rows;
      });
    },

    saveKeys: function (realmId, ciphertext) {
      log.debug('Entering the ldif driver saveKeys(). realm=' + realmId);
      log.debug("Leaving saveKeys().");
      return Promise.resolve().then(function () {
        const file = path.join(dir, 'keys.json');
        let rows = [];
        if (fs.existsSync(file)) {
          try {
            rows = (JSON.parse(fs.readFileSync(file, 'utf8')) || {}).keys || [];
          } catch (e) {
            // A file this service cannot read is REPLACED rather than appended
            // to, and the warning says so: appending to something unparseable
            // produces a file that is unparseable for ever.
            log.warn(errorCodes.tag('STS-STORE-0011') +
                     'persistence: keys.json could not be parsed and is ' +
                     'being rewritten: ' + e.message);
            rows = [];
          }
        }
        rows = rows.filter(function (row) { return row.realm !== realmId; });
        rows.push({ realm: realmId, material: ciphertext,
                    writtenAt: new Date().toISOString() });
        writeAtomic(file, JSON.stringify({
          version: 1,
          note: 'This service\'s signing keys, one row per trust realm, ' +
                'ENCRYPTED with AES-256-GCM. The key that opens them is not ' +
                'here and is never written by this service — see ' +
                'common/secrets.js for the five places it can be read from. ' +
                'Deleting a row makes that realm generate new keys on next ' +
                'use, and everything signed with the old ones stops verifying.',
          keys: rows
        }, null, 2) + '\n');
        log.debug('Leaving the ldif driver saveKeys(). ' + rows.length +
                  ' realm(s).');
      });
    },

    deleteKeys: function (realmId) {
      log.debug('Entering the ldif driver deleteKeys(). realm=' + realmId);
      log.debug("Leaving deleteKeys().");
      return Promise.resolve().then(function () {
        const file = path.join(dir, 'keys.json');
        if (!fs.existsSync(file)) {
          log.debug('Leaving the ldif driver deleteKeys(). No file.');
          return;
        }
        let rows = [];
        try {
          rows = (JSON.parse(fs.readFileSync(file, 'utf8')) || {}).keys || [];
        } catch (e) {
          log.warn(errorCodes.tag('STS-STORE-0011') +
                   'persistence: keys.json could not be parsed while ' +
                   'removing a realm\'s keys: ' + e.message);
          return;
        }
        const kept =
            rows.filter(function (row) { return row.realm !== realmId; });
        writeAtomic(file,
                    JSON.stringify({ version: 1, keys: kept }, null, 2) + '\n');
        log.debug('Leaving the ldif driver deleteKeys(). ' + kept.length +
                  ' realm(s) left.');
      });
    },

    // -----------------------------------------------------------------------
    // THE USED-ASSERTION HISTORY (2026-09-13), and it is the one thing this
    // driver holds that a REQUEST writes rather than a person typing.
    //
    // **THE ARGUMENT BELOW AGAINST MINTED STATE IS WHY THIS IS AFFORDABLE AND
    // NOT A CONTRADICTION OF IT.** That argument is about SIZE AND RATE — an
    // audit ring and a session table rewritten per request. This file is one
    // realm's UNEXPIRED rows, bounded by `oauth2.assertionReplayCacheSize`
    // (a thousand by default), each a couple of hundred bytes, and it changes
    // only when an assertion is presented, which is a fraction of token
    // requests. What it buys is the property `common/used_assertions.js` exists
    // for: an assertion spent before a restart is still spent after one, and a
    // deployment that chose this store is owed that as much as one that chose
    // a database.
    //
    // ONE FILE PER REALM, `used-assertions-<id>.json`, so a claim in `acme`
    // rewrites acme's rows and nobody else's. The rows hold no credential — an
    // issuer, a `jti` or `ID`, a client, a subject — but the file is `0o600`
    // like everything else this driver writes.
    // -----------------------------------------------------------------------
    loadUsedAssertions: function () {
      log.debug('Entering the ldif driver loadUsedAssertions().');
      log.debug("Leaving loadUsedAssertions().");
      return Promise.resolve().then(function () {
        let names;
        try {
          names = fs.readdirSync(dir);
        } catch (err) {
          if (err.code === 'ENOENT') {
            log.debug('Leaving loadUsedAssertions(). No data directory yet.');
            return {};
          }
          throw err;
        }
        const out = {};
        names.filter(function (name) {
          return /^used-assertions-[a-z0-9][a-z0-9-]*\.json$/.test(name);
        }).forEach(function (name) {
          const realmId = name.replace(/^used-assertions-/, '')
            .replace(/\.json$/, '');
          const text = readIfPresent(path.join(dir, name));
          if (text === null) {
            return;
          }
          try {
            out[realmId] = (JSON.parse(text) || {}).rows || [];
          } catch (e) {
            // NOT RETHROWN, AND NOT SILENTLY EMPTY EITHER. A file this service
            // cannot parse is a history it cannot consult, and starting with
            // no history is the restart-replay this file exists to close — so
            // it is logged at error, named, and the realm starts empty only
            // because refusing to start over one realm's history would take
            // every other protocol down with it.
            log.error(errorCodes.tag('STS-STORE-0045') +
                      'persistence: ' + name + ' could not be parsed (' +
                      e.message + '). The used-assertion history for the ' +
                      'realm "' + realmId + '" starts EMPTY, so an assertion ' +
                      'spent before this restart and still unexpired will be ' +
                      'accepted once more.');
            out[realmId] = [];
          }
        });
        log.debug('Leaving the ldif driver loadUsedAssertions(). ' +
                  Object.keys(out).length + ' realm(s).');
        return out;
      });
    },

    saveUsedAssertions: function (realmId, rows) {
      log.debug('Entering the ldif driver saveUsedAssertions(). realm=' +
                realmId);
      log.debug("Leaving saveUsedAssertions().");
      return Promise.resolve().then(function () {
        writeAtomic(usedAssertionsFile(realmId), JSON.stringify({
          version: 1,
          note: 'Every RFC 7523 and RFC 7522 assertion the "' + realmId +
                '" realm has accepted and that has not yet expired, so that ' +
                'none is accepted twice across a restart. It holds no ' +
                'assertion and no credential. Rewritten whenever an ' +
                'assertion is presented; editing it while the service runs ' +
                'is lost at the next one, and deleting a row while the ' +
                'service is stopped lets that assertion be used again.',
          rows: rows
        }) + '\n');
        log.debug('Leaving the ldif driver saveUsedAssertions(). ' +
                  rows.length + ' row(s).');
      });
    },

    removeUsedAssertions: function (realmId) {
      log.debug('Entering the ldif driver removeUsedAssertions(). realm=' +
                realmId);
      log.debug("Leaving removeUsedAssertions().");
      return Promise.resolve().then(function () {
        try {
          fs.unlinkSync(usedAssertionsFile(realmId));
        } catch (err) {
          if (err.code !== 'ENOENT') {
            throw err;
          }
          log.debug('Caught in removeUsedAssertions(): there was no file, ' +
                    'which is the state this was trying to reach.');
        }
      });
    }

    // -----------------------------------------------------------------------
    // AND NO `loadMinted`, `saveMinted` OR `purgeMinted` — DELIBERATELY, AND
    // THE ABSENCE IS THE ANSWER RATHER THAN AN OMISSION. (The used-assertion
    // history above is the one request-written thing this driver holds, and
    // its header says why the argument below does not reach it.)
    //
    // Since 2026-09-06 product mode writes down what this process MINTS:
    // sessions, tokens, authorization codes, SAML artifacts, Kerberos
    // principals, the replay caches, the counters and the audit log. This
    // driver cannot hold them, and the reason is the sentence at the top of
    // this file rather than anything missing from it: **IT WRITES WHOLE FILES,
    // ATOMICALLY, PER FLUSH.** That is exactly right for a directory that
    // changes when somebody types — thirteen entries of a realm build in one
    // rewrite — and exactly wrong for a session table and an audit ring that
    // change on EVERY REQUEST. A product deployment on this driver would
    // rewrite megabytes per write delay for as long as it had traffic.
    //
    // `persistence_minted.js`'s `supports()` tests for these three functions by
    // name and reports the absence as a REASON on `/admin/persistence` and in
    // one warning at startup, so an operator who chose `ldif` and `product`
    // together learns it on the way up rather than at the next restart. The
    // three things somebody TYPED — the directory, the realm registry, the
    // settings — and the signing keys are all still written here and restored.
    //
    // Adding them here would be a second write mechanism in this file (an
    // appended journal, plus a compaction pass nothing else here needs), and
    // it was refused rather than deferred: the deployment that wants durable
    // sessions wants a database, and saying so is cheaper than half-building
    // one out of files.
    // -----------------------------------------------------------------------
  };
}

/**
 * The ldif persistence driver: local development's store as files, the
 * directory in LDIF.
 *
 * Written for `persistence.mode=ldif`, a run with no database. The codec
 * functions are exported for the tests.
 * @namespace
 */
module.exports = {
  create: create,
  // Exported for tests/ — the codec is the half of this file that can be
  // wrong in a way that is invisible until a restart, so it is the half that
  // has to be assertable without a filesystem — and, since #546, for
  // `common/applications.js`'s application export and import, so that this
  // service reads and writes LDIF one way.
  toLdif: toLdif,
  fromLdif: fromLdif,
  needsBase64: needsBase64,
  ldifLine: ldifLine
};
