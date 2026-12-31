// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: keystore.js
//
// ---------------------------------------------------------------------------
// THE SIGNING KEYS THIS SERVICE HOLDS, AND WHETHER THEY SURVIVE A RESTART.
//
// **DEVELOPMENT GENERATES ON EVERY START, AND THAT IS A FEATURE.** A mock is
// disposable, its tokens are meant to die with it, and a key regenerated per
// start is what makes two instances impossible to confuse — the `kid` is
// derived from the key material, so a stale container and a fresh one cannot
// publish one name over two keys. Everything below is off in that mode and this
// file does nothing.
//
// **PRODUCT GENERATES ONCE.** A token issued yesterday has to verify today, so
// the keys are written down — which is the moment this service acquires a
// private key at rest and everything in this file exists because of it:
//
//   * it is ENCRYPTED, AES-256-GCM, under a data encryption key that is
//     itself wrapped under the key-encryption key (#391 — see DATA
//     ENCRYPTION KEYS below, and `crypto.js`'s `encryptWithDek()`);
//   * the key that opens it is READ from outside — a mounted file, AWS, GCP,
//     Azure or HashiCorp Vault — by `secrets.js`, and is never generated here
//     and never written anywhere by this service;
//   * it lives in the PERSISTENCE STORE, which product mode therefore requires.
//
// ---------------------------------------------------------------------------
// AND IT IS DECRYPTED ONLY WHILE SOMETHING SIGNS WITH IT (2026-09-06).
//
// The three bullets above are about the key AT REST. They said nothing about
// the running process, which until this date held every realm's private key in
// the clear from `start()` until it exited — so a store encrypted with a key
// from a cloud secret manager sat behind a process any core dump gave the
// plaintext up from.
//
// What is resident now is the CIPHERTEXT. `storedFor()` decrypts on demand and
// `purgeFor()` drops the result, on a policy `keys.plaintextRetention` names
// in three words. The map's own header below carries the whole argument,
// including what this does NOT defend against, which is the half worth reading.
//
// ---------------------------------------------------------------------------
// LOADED ONCE, SYNCHRONOUSLY SERVED.
//
// `helpers.js`'s `stsKeysFor` is a `realms.keyed()` factory reached through a
// PROXY — eight modules do `STS.privateKey` on a property read — so it cannot
// await anything. Reading a secret from AWS can only be asynchronous. The two
// are reconciled the way `persistence.js` already reconciles opening a
// connection pool: **everything asynchronous happens in `start()`, before the
// listener binds**, and what remains is an in-memory map that answers
// instantly.
//
// **THAT CONSTRAINT IS ALSO WHY THE ON-DEMAND DECRYPT IS AFFORDABLE.** The
// expensive, asynchronous thing is reading the KEK from a secret manager, and
// that still happens exactly once in `start()`. What happens per use is an
// AES-256-GCM open of a few kilobytes and a PEM parse — microseconds and a
// fraction of a millisecond — against an RSA signature that costs more than
// both. It is measurable under `per-use` and invisible under `timed`, which is
// why `timed` is the default.
//
// A realm created at RUNTIME is the one case that does not fit, and it is
// handled honestly rather than by blocking: its keys are generated on the spot
// (off the event loop where `helpers.prepareKeySet()` got there first, since
// 2026-09-14, and synchronously otherwise) and WRITTEN asynchronously
// afterwards. So a realm made
// at 11:00 has the same keys at 11:05, and if the process dies between the two
// it has new ones — which is the same window `persistence.js`'s write delay
// already has for everything else it stores.
//
// ---------------------------------------------------------------------------
// WHAT IS STORED, AND WHAT IS DELIBERATELY NOT.
//
// The RSA key and certificate, and the six EC/Ed keys `makeStsKeys()` builds
// beside it — the material every `kid` this service publishes is derived from.
// And, since they joined the set, the eleven post-quantum keys (2026-09-07,
// written down since 2026-09-12 — see `serialise()`), the OpenID4VCI
// request-encryption key, the refresh-token encryption keys and the RFC 9101
// request object encryption keys.
//
// **This section used to say NOT the post-quantum keys**, as a decision: they
// are generated on libuv's thread pool because generating them is expensive,
// and were reachable only through the process's own cache. The blob carries
// them now; `common/CLAUDE.md` (*AND THE POST-QUANTUM HALF WAS WRITTEN AND
// NEVER READ BACK*) records what that took.
//
// **NOT the TLS server certificate and NOT the SPIFFE JWT authority.** Both are
// held by their own modules and are shared across realms. The SPIFFE X.509
// authority was on this list until 2026-09-11; it is `pki.js`'s SPIFFE Issuing
// CA now and lives in the `pki:` rows below.
//
// A LIBRARY (rule 3): it registers no route. It requires `config`, `crypto`,
// `mode`, `realms`, `secrets`, `error_codes`, `pki_merge` and
// `cluster/cluster_capabilities`, none of which requires it back — so it is a
// LEAF and `helpers.js` may require it.
// ---------------------------------------------------------------------------

// A LOGGER OF ITS OWN RATHER THAN helpers.js's, AND IT HAS TO BE.
// `helpers.js` requires this module — it is where the signing keys are built —
// so requiring it back would close a cycle, and a cycle in node does not fail
// loudly: it hands back a half-initialised module whose exports are
// `undefined`, and the symptom arrives later as something that is not a
// function (rule 2). `crypto.js` and `config.js` make their own for the same
// reason.
const bunyan = require('bunyan');
const config = require('./config');

const log = bunyan.createLogger({
  name: 'keystore',
  level: config.value('global.logLevel')
});
// This service's ONE cryptographic module (#453): the key-encryption key,
// the data keys, and the private-key import every stored set is parsed with
// (`privateKeyFrom()`). Node's own `crypto` is not required here any more.
const crypto = require('./crypto');
const mode = require('./mode');
// FOR onRemove() ALONE — see the handler at the bottom of this file. A plain
// require in the ordinary direction: `realms.js` requires `config` and
// nothing else here, so it cannot close a cycle back to this module, and
// this file registers no route so it cannot move one.
const realms = require('./realms');
const secrets = require('./secrets');
// A LEAF with no requires: the failure codes on the log lines and the fatal
// refusals below. NOT audit.js, which requires helpers.js, which requires this.
const errorCodes = require('./error_codes');
const cacheRegistry = require('./cache_registry');
// THE THREE-WAY MERGE OF A CERTIFICATE AUTHORITY ROW (#46). A LEAF that
// requires config and bunyan and nothing here, so it cannot close a cycle.
const pkiMerge = require('./pki_merge');
// A leaf: the unit of work a hierarchy's change belongs to (#1590 P3).
const writeScope = require('../persistence/write_scope');
// The table of what active-active mode depends on, for the one row this file
// provides (at the bottom). A LEAF requiring config and bunyan.
const capabilities = require('../cluster/cluster_capabilities');

// The KEK, read once in `start()` and held for the life of the process. Never
// written anywhere, never logged, and never handed out — `wrapDek()` and
// `unwrapDek()` take it as an argument, it wraps the data encryption keys and
// nothing else (#391), and this is the only variable in the service that holds
// it.
let kek = null;
// THE CELL KEY (#98, 2026-09-28), read beside it when `keys.cellKekProvider`
// names one: what a cell stores of its own — the people homed in it and what
// it mints — is sealed under this and never under `kek`, so a copy of the
// cell's rows opens nowhere else (`persistence/tiers.js`). Null in
// single-cell mode and wherever no cell key is configured, and then the cell
// tier is sealed under `kek`: the same code path with one key.
let cellKek = null;

// ---------------------------------------------------------------------------
// realm id -> what this process is holding for that realm. Serves `helpers.js`
// synchronously.
//
// **THE CIPHERTEXT IS WHAT IS RESIDENT AND THE PLAINTEXT IS WHAT COMES AND
// GOES.** Until 2026-09-06 this map held the decrypted blob for the life of
// the process: the store was encrypted at rest and the running service kept
// every realm's private key in the clear, for weeks, whether or not anything
// was signing. Now each entry is
//
//   { cipher, createdAt, plain, parsed, timer, immediate }
//
// where `cipher` and `createdAt` are always there — the second so that
// `report()` and the console can answer without a decrypt — and `plain` and
// `parsed` are made on demand and dropped again by `purgeFor()`.
//
// ---------------------------------------------------------------------------
// WHAT THIS DEFENDS AGAINST, AND WHAT IT DOES NOT. Read this before believing
// anything about it, because the honest claim is narrow.
//
// It defends against a SNAPSHOT: a core dump, a heap dump, a swapped-out page,
// a `/proc/<pid>/mem` read, a container image made from a live process, a
// debugger attached for a moment. Those catch whatever is in memory at ONE
// instant, and a signing key that is resident for a fortnight is in every one
// of them while a key that is resident for the milliseconds around a signature
// is in almost none.
//
// **IT DOES NOT DEFEND AGAINST AN ATTACKER WHO CAN READ THIS PROCESS'S MEMORY
// AT A MOMENT OF THEIR CHOOSING**, because the key-encryption key is resident
// too — it has to be, or nothing could ever decrypt — and because such an
// attacker can simply wait for the next signature. Narrowing the window is the
// whole of what is being claimed. Anything stronger needs the private key to
// live somewhere this process cannot read it at all, which is an HSM or a KMS
// that signs on your behalf, and is named in `common/mode.js`'s `NOT_YET`.
//
// **AND A JAVASCRIPT STRING CANNOT BE WIPED.** A PEM is a string, strings are
// immutable, and there is no `memset` available from here: dropping the last
// reference makes it collectable and nothing more. The plaintext is decrypted
// into a Buffer and that Buffer IS zeroed, which covers the one copy this file
// controls; the strings `JSON.parse()` makes out of it, and the copy OpenSSL
// keeps inside a `KeyObject`, are released rather than erased. Saying so is
// the point — a feature like this is worth having and is worth exactly nothing
// if somebody reads it as "the key is not in memory".
// ---------------------------------------------------------------------------
const material = new Map();

// ---------------------------------------------------------------------------
// THE DECRYPTED HALF OF `material`, DESCRIBED TO `/admin/caches` (#74, rule
// 3ap). A row is a realm and when its plaintext will be dropped — NEVER the
// key, which `cache_registry.js` could not carry anyway. Only entries holding
// plaintext are rows: the ciphertext is the stored record, not a cache. A hit
// is a signature that found the key already decrypted; a miss is a decrypt.
// ---------------------------------------------------------------------------
const plaintextCount = cacheRegistry.register({
  name: 'keys.plaintext',
  title: 'Decrypted signing keys',
  description: 'A realm\'s signing-key material, decrypted from the ' +
    'persistence store under the key-encryption key and held for an idle ' +
    'window so steady signing does not pay a decrypt each time. Product ' +
    'mode only; development keys are never stored encrypted.',
  owner: 'common/keystore.js',
  scope: 'realm',
  settings: ['keys.plaintextRetention', 'keys.plaintextTtlS'],
  maxEntries: function () {
    return 1;
  },
  bound: 'Structural: one realm\'s key material per realm, whatever the ' +
    'retention policy; the policy decides only how long it is held.',
  lifetime: function () {
    const policy = retention();
    if (policy === 'resident') {
      return 'keys.plaintextRetention=resident: held until the process ' +
        'stops.';
    }
    if (policy === 'per-use' || plaintextTtlMs() === 0) {
      return 'keys.plaintextRetention=per-use: dropped at the end of the ' +
        'event-loop turn that used it.';
    }
    return 'keys.plaintextRetention=timed: dropped keys.plaintextTtlS (' +
      Math.floor(plaintextTtlMs() / 1000) + ' s) after the last use.';
  },
  entries: function () {
    const out = [];
    const policy = retention();
    material.forEach(function (entry, id) {
      if (!entry.plain && !entry.parsed) {
        return;
      }
      out.push({
        realm: id || 'default',
        key: 'signing-key material',
        validUntil: policy === 'resident' ? null
          : (typeof entry.purgeAt === 'number' ? entry.purgeAt : null),
        valid: true,
        basis: policy === 'resident' ? 'held until the process stops'
          : 'idle timeout'
      });
    });
    return out;
  }
});

// The store's own hooks, filled by `persistence.js` at require time. An
// INVERTED HOOK for the reason every other one on this path is (rule 3e):
// `helpers.js` requires this file and `persistence.js` requires `config`, so a
// require in the obvious direction from here would build a cycle through the
// module that opens the database.
let store = null;

/**
 * Fills the persistence store's hooks the keystore reads and writes keys
 * through; `persistence.js` fills it.
 *
 * Validated whole: hooks without `loadKeys` and `saveKeys` are refused
 * (STS-KEYS-0026).
 *
 * @param hooks - the store's hooks, or null to clear them
 * @returns true when installed or cleared, false when refused
 */
function setStore(hooks) {
  log.debug('Entering setStore().');
  // A NEW STORE IS A NEW START: the once-only start (#222) is for one store,
  // and a caller that hands over another expects `start()` to read it.
  startPromise = null;
  // null clears, so a test can put back "there was no store". An omitted
  // or incomplete object is still refused below.
  if (hooks === null) {
    store = null;
    log.debug('Leaving setStore(). Cleared.');
    return true;
  }
  const needed = ['loadKeys', 'saveKeys'];
  const missing = needed.filter(function (name) {
    return !hooks || typeof hooks[name] !== 'function';
  });
  if (missing.length) {
    log.error(errorCodes.tag('STS-KEYS-0026') +
              'keystore: setStore() was given something without ' +
              missing.join(', ') + ', so it was refused whole. Half of it ' +
              'would be a service that reads its keys and cannot write them, ' +
              'or writes them and cannot read them back — and the second one ' +
              'generates a new signing key on every start while reporting ' +
              'that it persists them.');
    log.debug('Leaving setStore(). Refused.');
    return false;
  }
  store = hooks;
  log.debug('Leaving setStore(). The keystore is backed by the persistence ' +
            'store.');
  return true;
}

/**
 * The hooks `setStore()` last installed, or null when none are.
 *
 * A test captures this before replacing the store and passes it back,
 * including null.
 * @returns the current hooks
 */
function installedStore() {
  log.debug('Entering installedStore().');
  log.debug('Leaving installedStore().');
  return store;
}

// ---------------------------------------------------------------------------
// IS THE KEYSTORE IN USE? `keys.source` decides, and `auto` follows the mode —
// which is what almost every deployment wants and is why it is the default.
//
// `persisted` in DEVELOPMENT is the setting that makes this testable without
// turning on everything else product mode does: a test can point at a temporary
// directory, restart, and assert that the `kid` did not change.
// ---------------------------------------------------------------------------
/**
 * Tells whether the keystore is in use: `keys.source`, where `auto` follows the
 * mode (product persists).
 *
 * @returns true when keys are stored and read back across restarts
 */
function persists() {
  log.debug("Entering persists().");
  const source = String(config.value('keys.source') || 'auto');
  if (source === 'generated') {
    log.debug("Leaving persists().");
    return false;
  }
  if (source === 'persisted') {
    log.debug("Leaving persists().");
    return true;
  }
  log.debug("Leaving persists().");
  return mode.isProduct();
}

// ---------------------------------------------------------------------------
// THE RETENTION POLICY. Three words, read fresh every time — a value captured
// at require time is the one thing a runtime override cannot change, which is
// `common/CLAUDE.md`'s rule and bites hardest on settings somebody turns up in
// order to WATCH something happen.
//
// An unrecognised word falls to `timed` rather than to `resident`, which is the
// safe end of the range to fall off: a typo shortens the window rather than
// opening it for ever.
// ---------------------------------------------------------------------------
/**
 * Reads the plaintext retention policy, `keys.plaintextRetention`: `resident`,
 * `timed` or `per-use`. An unrecognised word is `timed`.
 *
 * @returns the policy
 */
function retention() {
  log.debug("Entering retention().");
  const word = String(config.value('keys.plaintextRetention') || 'timed');
  if (word === 'resident' || word === 'per-use') {
    log.debug("Leaving retention().");
    return word;
  }
  log.debug("Leaving retention().");
  return 'timed';
}

// Zero seconds means `per-use`, and it is folded here rather than at three call
// sites: "keep it for no time at all" and "purge it at the end of this turn"
// are the same request, and a `timed` policy with a zero timeout would arm a
// `setTimeout(0)` per signature, which is strictly worse than the immediate.
function plaintextTtlMs() {
  log.debug("Entering plaintextTtlMs().");
  const seconds = Number(config.value('keys.plaintextTtlS'));
  if (!isFinite(seconds) || seconds < 0) {
    log.debug("Leaving plaintextTtlMs().");
    return 300000;
  }
  log.debug("Leaving plaintextTtlMs().");
  return Math.floor(seconds) * 1000;
}

// ---------------------------------------------------------------------------
// DROP THE PLAINTEXT. Everything this file can do about a key already in memory
// happens here, and the header above says what that amounts to.
//
// The Buffer the decrypt produced IS zeroed. The strings `JSON.parse()` made
// out of it and the `KeyObject`s node built from those are RELEASED, because
// there is no other verb available: a JavaScript string is immutable and a
// KeyObject's copy lives in the OpenSSL heap.
// ---------------------------------------------------------------------------
/**
 * Drops a realm's decrypted key material from memory: the decrypted buffer is
 * zeroed and the parsed keys released.
 *
 * @param realmId - the realm
 */
function purgeFor(realmId) {
  log.debug("Entering purgeFor().");
  const id = String(realmId || '');
  const entry = material.get(id);
  if (!entry) {
    log.debug("Leaving purgeFor().");
    return false;
  }
  if (entry.timer) {
    clearTimeout(entry.timer);
    entry.timer = null;
  }
  entry.immediate = false;
  if (!entry.plain && !entry.parsed) {
    log.debug("Leaving purgeFor().");
    return false;
  }
  if (entry.buffer && Buffer.isBuffer(entry.buffer)) {
    entry.buffer.fill(0);
  }
  wipeParsed(entry.parsed);
  entry.buffer = null;
  entry.plain = null;
  entry.parsed = null;
  entry.purgeAt = null;
  log.debug('purgeFor(): the "' + id + '" realm\'s decrypted signing key was ' +
            'dropped.');
  log.debug("Leaving purgeFor().");
  return true;
}

// Every realm at once. `reset()` calls it, so that a test doing what a restart
// does leaves nothing decrypted behind, and the residency tests call it
// directly. (`/admin/keys` deliberately offers no Purge button —
// `common/CLAUDE.md` says why.)
/**
 * Drops every realm's decrypted key material from memory.
 */
function purgeAll() {
  log.debug('Entering purgeAll().');
  let dropped = 0;
  material.forEach(function (entry, id) {
    if (purgeFor(id)) dropped += 1;
  });
  log.debug('Leaving purgeAll(). ' + dropped + ' realm(s).');
  return dropped;
}

// ---------------------------------------------------------------------------
// ARM THE PURGE. Called on every USE rather than on every decrypt, which is
// what makes `timed` an IDLE timeout rather than an absolute one: a realm
// signing steadily keeps its key and stops paying the decrypt, and a realm that
// goes quiet lets it go.
//
// **THE TIMER IS `unref()`d.** Without that, a service holding a decrypted key
// would keep the event loop alive for the whole TTL after everything else had
// finished — so `npm test` would hang for five minutes at the end and the cause
// would be a key that had been purged correctly.
//
// `per-use` is a `setImmediate` and NOT a synchronous purge at the end of
// `storedFor()`, because this is reached through a PROPERTY READ: the caller
// has the plaintext in hand and has not signed with it yet. The unit is
// therefore the TURN OF THE EVENT LOOP and not the operation — which for a
// synchronous signature is exactly the operation, and for one that awaits the
// worker pool is the tick it was dispatched on. That is a real difference and
// it is stated rather than rounded off.
// ---------------------------------------------------------------------------
function armPurge(realmId) {
  log.debug("Entering armPurge().");
  const id = String(realmId || '');
  const entry = material.get(id);
  if (!entry) {
    log.debug("Leaving armPurge().");
    return;
  }
  const policy = retention();
  if (policy === 'resident') {
    log.debug("Leaving armPurge().");
    return;
  }
  const ttl = plaintextTtlMs();
  if (policy === 'per-use' || ttl === 0) {
    if (entry.immediate) {
      log.debug("Leaving armPurge().");
      return;
    }
    entry.immediate = true;
    entry.purgeAt = Date.now();
    setImmediate(function () {
      // Re-read the policy: it is runtime-settable, and an immediate queued
      // under `per-use` must not purge a key the operator has since asked to
      // keep resident.
      if (retention() === 'resident') {
        entry.immediate = false;
        return;
      }
      purgeFor(id);
    });
    log.debug("Leaving armPurge().");
    return;
  }
  if (entry.timer) clearTimeout(entry.timer);
  entry.purgeAt = Date.now() + ttl;
  entry.timer = setTimeout(function () { purgeFor(id); }, ttl);
  if (typeof entry.timer.unref === 'function') entry.timer.unref();
  log.debug("Leaving armPurge().");
}

// ---------------------------------------------------------------------------
// THE REFRESH-TOKEN ENCRYPTION KEYS, AS THE STORED BLOB CARRIES THEM
// (2026-09-12). Three members because the JWE algorithms are three kinds:
// RSA-OAEP needs an RSA pair, ECDH-ES an EC pair, and the symmetric families a
// shared secret. PEM for the two private keys, for `extraKeys`' reason; base64
// for the secret, because a Buffer does not survive JSON. Null when a set has
// none, which `deserialiseRefreshTokenKeys()` reads back as nothing to restore.
// ---------------------------------------------------------------------------
function serialiseRefreshTokenKeys(held) {
  log.debug("Entering serialiseRefreshTokenKeys().");
  if (!held || !held.rsa || !held.ec || !held.secret) {
    log.debug("Leaving serialiseRefreshTokenKeys().");
    return null;
  }
  log.debug("Leaving serialiseRefreshTokenKeys().");
  return {
    rsa: { privateKeyPem: crypto.exportPkcs8Pem(held.rsa.privateKey),
           publicJwk: held.rsa.publicJwk },
    ec: { privateKeyPem: crypto.exportPkcs8Pem(held.ec.privateKey),
          publicJwk: held.ec.publicJwk },
    secret: Buffer.from(held.secret).toString('base64'),
    secretKid: held.secretKid
  };
}

function deserialiseRefreshTokenKeys(blob) {
  log.debug("Entering deserialiseRefreshTokenKeys().");
  if (!blob || !blob.rsa || !blob.ec || !blob.secret ||
      !blob.rsa.privateKeyPem || !blob.ec.privateKeyPem) {
    log.debug("Leaving deserialiseRefreshTokenKeys().");
    return null;
  }
  log.debug("Leaving deserialiseRefreshTokenKeys().");
  return {
    rsa: { privateKey: crypto.privateKeyFrom(
        blob.rsa.privateKeyPem),
           publicJwk: blob.rsa.publicJwk },
    ec: { privateKey: crypto.privateKeyFrom(blob.ec.privateKeyPem),
          publicJwk: blob.ec.publicJwk },
    secret: Buffer.from(String(blob.secret), 'base64'),
    secretKid: blob.secretKid
  };
}

// THE REQUEST OBJECT ENCRYPTION KEYS (2026-09-13): an RSA pair and an EC pair,
// the refresh-token shape without the secret. NULL rather than absent for the
// refresh-token keys' reason, and read back as null from a blob that lacks
// them, which `helpers.js`'s requestObjectKeysFor() backfills.
function serialiseRequestObjectKeys(held) {
  log.debug("Entering serialiseRequestObjectKeys().");
  if (!held || !held.rsa || !held.ec) {
    log.debug("Leaving serialiseRequestObjectKeys().");
    return null;
  }
  log.debug("Leaving serialiseRequestObjectKeys().");
  return {
    rsa: { privateKeyPem: crypto.exportPkcs8Pem(held.rsa.privateKey),
           publicJwk: held.rsa.publicJwk },
    ec: { privateKeyPem: crypto.exportPkcs8Pem(held.ec.privateKey),
          publicJwk: held.ec.publicJwk }
  };
}

function deserialiseRequestObjectKeys(blob) {
  log.debug("Entering deserialiseRequestObjectKeys().");
  if (!blob || !blob.rsa || !blob.ec || !blob.rsa.privateKeyPem ||
      !blob.ec.privateKeyPem) {
    log.debug("Leaving deserialiseRequestObjectKeys().");
    return null;
  }
  log.debug("Leaving deserialiseRequestObjectKeys().");
  return {
    rsa: { privateKey: crypto.privateKeyFrom(
        blob.rsa.privateKeyPem),
           publicJwk: blob.rsa.publicJwk },
    ec: { privateKey: crypto.privateKeyFrom(blob.ec.privateKeyPem),
          publicJwk: blob.ec.publicJwk }
  };
}

// ---------------------------------------------------------------------------
// THE REALM'S KEM DECRYPTION KEYS (#82, 2026-09-27): one key pair per ML-KEM
// or HPKE JWE alg the realm's `keys.encryptionKemAlgs` names, each a JWK
// (AKP with the seed as `priv`, or EC / OKP for the classical HPKE suites)
// because that is the only form an AKP key has. A LIST member, like the
// post-quantum signing keys: made lazily as the setting names algs, so a set
// gains members after it is shared. Empty rather than null for none.
// ---------------------------------------------------------------------------
function serialiseKemEncKeys(held) {
  log.debug("Entering serialiseKemEncKeys().");
  const out = (Array.isArray(held) ? held : []).filter(function (one) {
    return one && one.alg && one.privateJwk && one.publicJwk;
  }).map(function (one) {
    return { alg: one.alg, privateJwk: one.privateJwk,
             publicJwk: one.publicJwk };
  });
  log.debug("Leaving serialiseKemEncKeys(). " + out.length + " key(s).");
  return out;
}

function deserialiseKemEncKeys(blob) {
  log.debug("Entering deserialiseKemEncKeys().");
  const out = serialiseKemEncKeys(blob);
  log.debug("Leaving deserialiseKemEncKeys().");
  return out.length ? out : null;
}

// ---------------------------------------------------------------------------
// A RETIRED REQUEST-DECRYPTION KEY (#2220): a request object encryption
// pair, the OpenID4VCI request-encryption key or one KEM key, replaced by
// `helpers.rotateEncryptionKeys()` and kept ONLY to decrypt what a client
// encrypted to it before it read the new one, until `retiredUntil`. Each kind
// in the shape its own member is written in above, so one reader opens both.
// ---------------------------------------------------------------------------
function serialiseRetiredEncKeys(one) {
  log.debug("Entering serialiseRetiredEncKeys(). " + (one && one.kind));
  let keys = null;
  if (one && one.kind === 'ro') {
    keys = serialiseRequestObjectKeys(one.keys);
  } else if (one && one.kind === 'vci' && one.keys &&
             one.keys.privateKey && one.keys.publicJwk) {
    keys = { privateKeyPem: crypto.exportPkcs8Pem(one.keys.privateKey),
             publicJwk: one.keys.publicJwk };
  } else if (one && one.kind === 'kem') {
    keys = serialiseKemEncKeys([one.keys])[0] || null;
  }
  log.debug("Leaving serialiseRetiredEncKeys(). " + (keys ? 'Kept.'
                                                          : 'None.'));
  return keys ? { kind: one.kind, kid: one.kid, retiredAt: one.retiredAt,
                  retiredUntil: one.retiredUntil, keys: keys } : null;
}

function deserialiseRetiredEncKeys(row) {
  log.debug("Entering deserialiseRetiredEncKeys(). " + (row && row.kind));
  let keys = null;
  if (row && row.kind === 'ro') {
    keys = deserialiseRequestObjectKeys(row.keys);
  } else if (row && row.kind === 'vci' && row.keys &&
             row.keys.privateKeyPem) {
    keys = { privateKey: crypto.privateKeyFrom(row.keys.privateKeyPem),
             publicJwk: row.keys.publicJwk };
  } else if (row && row.kind === 'kem') {
    keys = (deserialiseKemEncKeys([row.keys]) || [])[0] || null;
  }
  log.debug("Leaving deserialiseRetiredEncKeys().");
  return keys;
}

// ---------------------------------------------------------------------------
// THE BROWSER DEVICE KEYS (2026-09-26, #265): the realm's key pair that signs
// a remembered browser's device token and the key pair it is encrypted to —
// used for nothing else, so a token can never be minted with a key that signs
// access tokens and no access token with this one. `sign` is ES256 and `enc`
// ECDH-ES on P-256: a cookie holds about 4 KB, and a post-quantum signature
// does not fit in one (`common/browser_devices.ts`).
// ---------------------------------------------------------------------------
function serialiseBrowserDeviceKeys(held) {
  log.debug("Entering serialiseBrowserDeviceKeys().");
  if (!held || !held.sign || !held.enc) {
    log.debug("Leaving serialiseBrowserDeviceKeys(). None.");
    return null;
  }
  log.debug("Leaving serialiseBrowserDeviceKeys().");
  return {
    sign: { privateKeyPem: crypto.exportPkcs8Pem(held.sign.privateKey),
            publicJwk: held.sign.publicJwk },
    enc: { privateKeyPem: crypto.exportPkcs8Pem(held.enc.privateKey),
           publicJwk: held.enc.publicJwk }
  };
}

// ---------------------------------------------------------------------------
// THE VC-API KEYS (#598): an Ed25519, a P-256 and a P-384 key pair that sign
// what `oid4vc/vc_api.ts` issues and presents, and nothing else — so a JWS
// over a document a caller wrote can never verify as a token of this realm
// (`helpers.js`, makeVcApiKeys()). PEM private halves, as the members above.
// ---------------------------------------------------------------------------
const VC_API_KEY_NAMES = ['ed25519', 'p256', 'p384'];

function serialiseVcApiKeys(held) {
  log.debug("Entering serialiseVcApiKeys().");
  if (!held || VC_API_KEY_NAMES.some(function (name) {
    return !held[name] || !held[name].privateKey;
  })) {
    log.debug("Leaving serialiseVcApiKeys(). None.");
    return null;
  }
  const out = {};
  VC_API_KEY_NAMES.forEach(function (name) {
    out[name] = { privateKeyPem: crypto.exportPkcs8Pem(held[name].privateKey),
                  publicJwk: held[name].publicJwk };
  });
  log.debug("Leaving serialiseVcApiKeys().");
  return out;
}

function deserialiseVcApiKeys(blob) {
  log.debug("Entering deserialiseVcApiKeys().");
  if (!blob || VC_API_KEY_NAMES.some(function (name) {
    return !blob[name] || !blob[name].privateKeyPem;
  })) {
    log.debug("Leaving deserialiseVcApiKeys(). None.");
    return null;
  }
  const out = {};
  VC_API_KEY_NAMES.forEach(function (name) {
    out[name] = { privateKey: crypto.privateKeyFrom(blob[name].privateKeyPem),
                  publicJwk: blob[name].publicJwk };
  });
  log.debug("Leaving deserialiseVcApiKeys().");
  return out;
}

function deserialiseBrowserDeviceKeys(blob) {
  log.debug("Entering deserialiseBrowserDeviceKeys().");
  if (!blob || !blob.sign || !blob.enc || !blob.sign.privateKeyPem ||
      !blob.enc.privateKeyPem) {
    log.debug("Leaving deserialiseBrowserDeviceKeys(). None.");
    return null;
  }
  log.debug("Leaving deserialiseBrowserDeviceKeys().");
  return {
    sign: { privateKey: crypto.privateKeyFrom(
        blob.sign.privateKeyPem),
            publicJwk: blob.sign.publicJwk },
    enc: { privateKey: crypto.privateKeyFrom(
        blob.enc.privateKeyPem),
           publicJwk: blob.enc.publicJwk }
  };
}

// ---------------------------------------------------------------------------
// THE XML SIGNING KEY (2026-09-22, #42 — the plan's D2). Until then one RSA
// key signed every JWT AND every XML signature, certified twice (a `jose` leaf
// and an `xml` leaf) and published with the `jose` one everywhere — so the
// `xml` leaf was issued and never shown to anybody. Rotation is per (realm,
// use case, algorithm), so the two use cases have a key each. PEM for the
// private key, and the certificate it was born with, which names it.
// ---------------------------------------------------------------------------
function serialiseXmlKey(held) {
  log.debug("Entering serialiseXmlKey().");
  if (!held || !held.privateKeyPem) {
    log.debug("Leaving serialiseXmlKey(). None.");
    return null;
  }
  log.debug("Leaving serialiseXmlKey().");
  return {
    privateKeyPem: held.privateKeyPem,
    certPem: held.selfSignedCertPem || held.certPem,
    certB64: held.selfSignedCertB64 || held.certB64
  };
}

// ---------------------------------------------------------------------------
// THE BBS KEY (2026-09-22, #49 P5, rcbj's D6 answer): a MEMBER of the realm's
// key set, where it was one pair for the whole service in a cluster secret.
// A realm's own, so it has generations like every signing key and travels
// the way the set does — the sibling channel, the store, the enrichment
// rule. The two halves are raw BLS12-381 bytes, stored base64.
// ---------------------------------------------------------------------------
function serialiseBbsKey(held) {
  log.debug("Entering serialiseBbsKey().");
  if (!held || !held.secretKey || !held.publicKey) {
    log.debug("Leaving serialiseBbsKey(). None.");
    return null;
  }
  log.debug("Leaving serialiseBbsKey().");
  return { secretKey: Buffer.from(held.secretKey).toString('base64'),
           publicKey: Buffer.from(held.publicKey).toString('base64') };
}

function deserialiseBbsKey(blob) {
  log.debug("Entering deserialiseBbsKey().");
  if (!blob || !blob.secretKey || !blob.publicKey) {
    log.debug("Leaving deserialiseBbsKey(). None.");
    return null;
  }
  log.debug("Leaving deserialiseBbsKey().");
  return {
    secretKey: Uint8Array.from(Buffer.from(String(blob.secretKey), 'base64')),
    publicKey: Uint8Array.from(Buffer.from(String(blob.publicKey), 'base64'))
  };
}

// ---------------------------------------------------------------------------
// THE SIGNER GROUPS (2026-09-26, #68) — `common/signer_groups.js`: per group,
// an RSA-3072, a P-256 and a P-384 key, three ML-DSA keys and an SLH-DSA key,
// each a member `{ group, slot, alg, kind, pairedSlot, publicJwk,
// privateKey }`. A classical private key travels as PKCS#8 PEM (a KeyObject
// does not survive JSON), a post-quantum one as base64 of the raw bytes
// `pq_jose.js` signs with — the two encodings `extraKeys` and `pqKeys` use,
// chosen by `kind` as a standby entry's is. NULL when the realm has made none,
// which is every realm in the default `per-algorithm` model.
// ---------------------------------------------------------------------------
/**
 * Serialises a realm's signer-group keys for storage: classical private keys as
 * PKCS#8 PEM, post-quantum ones as base64 raw bytes.
 *
 * @param members - the group members
 * @returns the stored rows, or null when there are none
 */
function serialiseSignerGroups(members) {
  log.debug("Entering serialiseSignerGroups().");
  if (!members || !members.length) {
    log.debug("Leaving serialiseSignerGroups(). None.");
    return null;
  }
  log.debug("Leaving serialiseSignerGroups(). " + members.length + ".");
  return members.map(function (one) {
    const out = { group: one.group, slot: one.slot, alg: one.alg,
                  kind: one.kind, pairedSlot: one.pairedSlot || null,
                  publicJwk: one.publicJwk };
    if (one.kind === 'pq') {
      out.privateKey = Buffer.from(one.privateKey).toString('base64');
    } else {
      out.privateKeyPem = crypto.exportPkcs8Pem(one.privateKey);
    }
    // An mdoc authority's certificate (#1862). A JOSE credential signer
    // has none on the row — its certificate lives in the PKI store — so
    // the field is written only when the row carries one.
    if (one.certPem) {
      out.certPem = one.certPem;
    }
    return out;
  });
}

/**
 * Rebuilds signer-group keys from their stored rows.
 *
 * @param rows - the stored rows
 * @returns the members, or null when there are none
 */
function deserialiseSignerGroups(rows) {
  log.debug("Entering deserialiseSignerGroups().");
  if (!rows || !rows.length) {
    log.debug("Leaving deserialiseSignerGroups(). None.");
    return null;
  }
  log.debug("Leaving deserialiseSignerGroups(). " + rows.length + ".");
  return rows.map(function (one) {
    const out = {
      group: one.group, slot: one.slot, alg: one.alg, kind: one.kind,
      pairedSlot: one.pairedSlot || null, publicJwk: one.publicJwk,
      privateKey: one.kind === 'pq'
        ? (Buffer.isBuffer(one.privateKey)
            ? one.privateKey
            : Buffer.from(String(one.privateKey), 'base64'))
        : crypto.privateKeyFrom(one.privateKeyPem)
    };
    // See serialiseSignerGroups(): only an mdoc row has a certificate.
    if (one.certPem) {
      out.certPem = one.certPem;
    }
    return out;
  });
}

function deserialiseXmlKey(blob) {
  log.debug("Entering deserialiseXmlKey().");
  if (!blob || !blob.privateKeyPem || !blob.certB64) {
    log.debug("Leaving deserialiseXmlKey(). None.");
    return null;
  }
  log.debug("Leaving deserialiseXmlKey().");
  const out = {
    privateKey: crypto.privateKeyFrom(blob.privateKeyPem),
    certPem: blob.certPem,
    certB64: blob.certB64
  };
  pemOnRead(out, blob.privateKeyPem);
  return out;
}

// ---------------------------------------------------------------------------
// THE KEY GENERATIONS (2026-09-22, #42): every signing key but the CURRENT one
// of its unit — the `next` key published ahead of its promotion, and the
// `retired` keys still verifying (and, for RSA, still decrypting) until their
// `retiredUntil`. `helpers.js`'s KEY GENERATIONS block argues the model; what
// is stored is a counter, when each unit last rotated, and the entries. A
// private key is PEM for RSA and the curves and base64 raw bytes for the
// post-quantum keys, exactly as the current ones are stored above.
//
// **THE COUNTER IS WHAT TWO COPIES ARE JUDGED BY.** Every change to which key
// is current — a promotion, a new `next`, a retirement ending — bumps it, and
// the higher one wins wherever two copies of a realm's set meet: the store's
// merge, the sibling channel, a row another node wrote. Without it a promotion
// would change the set's identifying certificate and read, everywhere, as a
// DIFFERENT set that lost a race.
//
// **A HIGHER COUNTER WINS ONLY AS A ROTATION OF THE SET IT MEETS
// (2026-11-01).**
// `supersedes()` is that test: the same birth certificate, or the held
// certificate named in `parentCerts` or on a retired standby entry. A counter
// minted from a set the store or the key channel already refused does not
// win. A next-key mint does not change the current key, so it carries the
// same birth certificate; a promotion that drops the old key (an emergency)
// records that certificate in `parentCerts` before the blob is sealed.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// A PRIVATE KEY'S PEM, MADE WHEN IT IS READ AND NEVER KEPT (ASVS 11.7.2,
// 2026-11-30). A holder that used to carry `privateKeyPem` as a string beside
// its `privateKey` KeyObject gets a GETTER instead, which exports the
// KeyObject in the encoding the stored PEM had (PKCS#1, SEC 1 or PKCS#8,
// read off its header), so a reader gets the same text it always did and
// nothing keeps it: the one string is the reader's, for its own call. Every
// reader is a library that takes only a PEM (node-forge's XML signer), and
// `serialise()` when a set is written. An HSM key's "PEM" is its reference,
// not key material, and is kept as it is.
// ---------------------------------------------------------------------------
function pemOnRead(holder, pem) {
  log.debug("Entering pemOnRead().");
  // THE SAME FIDELITY CHECK A CA TIER'S KEY GETS (the review of #2369):
  // `heldKeyText()` trusts the KeyObject only where exporting it gives the
  // stored text back byte for byte, holds the DER bytes where only they do,
  // and keeps the text where neither does — so a reader, and `serialise()`
  // writing the blob again, always gets exactly what was stored. The holder's
  // own KeyObject is the one checked: it is not parsed a second time.
  const text = typeof pem === 'string' ? pem : '';
  const own = holder.privateKey && crypto.isKeyObject(holder.privateKey)
    ? holder.privateKey : null;
  const held = text ? heldKeyText(text, own) : null;
  if (!held || !held.read) {
    if (held) {
      log.warn('keystore: a private key\'s PEM is kept as text: neither ' +
               'its KeyObject nor its bytes give the stored text back.');
    }
    holder.privateKeyPem = pem;
    log.debug("Leaving pemOnRead(). Kept as it is.");
    return holder;
  }
  const read = held.read;
  // NOT ENUMERABLE (the review of #2350): a spread, `Object.assign()` or
  // `JSON.stringify()` of the holder must not copy a PEM out of it; every
  // reader names the member.
  Object.defineProperty(holder, 'privateKeyPem', {
    enumerable: false,
    configurable: true,
    get: function () {
      return read();
    },
    set: function (value) {
      Object.defineProperty(holder, 'privateKeyPem', {
        enumerable: true, configurable: true, writable: true, value: value
      });
    }
  });
  log.debug("Leaving pemOnRead(). Made at each read.");
  return holder;
}

// Zeroes the raw key bytes a parsed record holds — the post-quantum private
// keys, the BBS secret key, the refresh-token secrets, a signer group's
// post-quantum half, a raw standby key — when `purgeFor()` drops it (ASVS
// 11.7.2). The KeyObjects are released, and an HSM reference is a string
// and no key. Every reader takes these bytes for its own call and copies
// them (`pq_jose.js` hands OpenSSL a KeyObject made at the call), so a
// signature already started is not affected.
function wipeParsed(parsed) {
  log.debug("Entering wipeParsed().");
  if (!parsed) {
    log.debug("Leaving wipeParsed(). Nothing.");
    return 0;
  }
  let wiped = 0;
  const wipe = function (value) {
    if (value instanceof Uint8Array) {
      value.fill(0);
      wiped += 1;
    }
  };
  const refresh = function (rt) {
    if (rt) {
      wipe(rt.secret);
    }
  };
  (parsed.pq || []).forEach(function (one) {
    wipe(one && one.privateKey);
  });
  refresh(parsed.rt);
  if (parsed.bbs) {
    wipe(parsed.bbs.secretKey);
  }
  [parsed.groups, parsed.credential].forEach(function (map) {
    if (map) {
      map.forEach(function (value) {
        wipe(value);
      });
    }
  });
  if (parsed.standby) {
    parsed.standby.forEach(function (one) {
      wipe(one && one.privateKey);
    });
  }
  if (parsed.retiredRefresh) {
    parsed.retiredRefresh.forEach(refresh);
  }
  log.debug("Leaving wipeParsed(). " + wiped + " buffer(s) zeroed.");
  return wiped;
}

const STANDBY_META = ['unit', 'role', 'alg', 'crv', 'kid', 'kind', 'useCase',
                      'slot', 'createdAt', 'retiredAt', 'retiredUntil',
                      'reason', 'publicJwk', 'certPem', 'certB64',
                      'publicKeyB64', 'group', 'memberKind', 'pairedSlot'];

// ---------------------------------------------------------------------------
// A POST-QUANTUM PRIVATE KEY AS IT TRAVELS (#2220): base64 of its raw bytes,
// as ever — or, for an ML-DSA or SLH-DSA key the realm made IN THE HSM
// (`helpers.js`'s `pqPairFor()`), its reference, `pkcs11-key:v1:…`, as is.
// The two cannot be confused: the reference has a colon, and base64 none.
// A blob written before #2220 holds base64 only and reads as it did.
// ---------------------------------------------------------------------------
/**
 * Encodes a post-quantum private key for storage.
 *
 * @param key - the raw bytes, or an HSM key's reference
 * @returns the stored text
 */
function pqPrivateOut(key) {
  log.debug("Entering pqPrivateOut().");
  if (typeof key === 'string' && crypto.isHsmKey(key)) {
    log.debug("Leaving pqPrivateOut(). An HSM reference.");
    return key;
  }
  log.debug("Leaving pqPrivateOut().");
  return Buffer.from(key).toString('base64');
}

/**
 * Decodes a stored post-quantum private key.
 *
 * @param stored - what `pqPrivateOut()` wrote, or bytes already
 * @returns the raw bytes, or the HSM key's reference
 */
function pqPrivateIn(stored) {
  log.debug("Entering pqPrivateIn().");
  if (Buffer.isBuffer(stored)) {
    log.debug("Leaving pqPrivateIn(). Bytes.");
    return stored;
  }
  if (typeof stored === 'string' && crypto.isHsmKey(stored)) {
    log.debug("Leaving pqPrivateIn(). An HSM reference.");
    return stored;
  }
  log.debug("Leaving pqPrivateIn().");
  return Buffer.from(String(stored), 'base64');
}

// Does a standby row's private half travel as raw bytes (base64) — a
// post-quantum or BBS key, or a signer-group member that is one (#68)?
function standbyIsRaw(row) {
  log.debug("Entering standbyIsRaw().");
  log.debug("Leaving standbyIsRaw().");
  return row.kind === 'pq' || row.kind === 'bbs' ||
         (row.kind === 'group' && row.memberKind === 'pq');
}

function serialiseGenerations(held) {
  log.debug("Entering serialiseGenerations().");
  if (!held) {
    log.debug("Leaving serialiseGenerations(). None.");
    return null;
  }
  const out = {
    generation: Number(held.generation) || 0,
    rotated: Object.assign({}, held.rotated || {}),
    standby: (held.standby || []).map(function (one) {
      const row = {};
      STANDBY_META.forEach(function (k) {
        if (one[k] !== undefined) {
          row[k] = one[k];
        }
      });
      if (standbyIsRaw(one)) {
        row.privateKey = pqPrivateOut(one.privateKey);
      } else if (one.kind === 'rsa') {
        row.privateKeyPem = one.privateKeyPem;
      } else {
        row.privateKeyPem = crypto.exportPkcs8Pem(one.privateKey);
      }
      return row;
    }),
    // THE RETIRED REFRESH-TOKEN ENCRYPTION KEYS (#42, D7): a set replaced by
    // a rotation, kept only to DECRYPT the refresh tokens sealed under it
    // until the longest of them expires. A member of its own rather than
    // standby entries, which every reader of those takes for a signing key.
    retiredRefresh: (held.retiredRefresh || []).map(function (one) {
      return { kid: one.kid, retiredAt: one.retiredAt,
               retiredUntil: one.retiredUntil,
               keys: serialiseRefreshTokenKeys(one.keys) };
    })
  };
  // THE RETIRED REQUEST-DECRYPTION KEYS (#2220), the retired refresh-token
  // sets' arrangement. Omitted when empty, so a blob written before the
  // field existed still compares equal to one that has never rotated them.
  const retiredEnc = (held.retiredEnc || []).map(serialiseRetiredEncKeys)
    .filter(Boolean);
  if (retiredEnc.length) {
    out.retiredEnc = retiredEnc;
  }
  // THE BIRTH CERTIFICATES THIS GENERATION DESCENDS FROM (2026-11-01).
  // Omitted when empty, so a blob written before the field existed still
  // compares equal to one that has never rotated. A later generation names
  // the certificate it replaced.
  const parents = (held.parentCerts || []).filter(function (one) {
    return typeof one === 'string' && one.length > 0;
  });
  if (parents.length) {
    out.parentCerts = parents;
  }
  log.debug("Leaving serialiseGenerations(). " + out.standby.length +
            " standby key(s).");
  return out;
}

function deserialiseStandbyEntry(row) {
  log.debug("Entering deserialiseStandbyEntry().");
  const one = {};
  STANDBY_META.forEach(function (k) {
    if (row[k] !== undefined) {
      one[k] = row[k];
    }
  });
  if (standbyIsRaw(row)) {
    one.privateKey = pqPrivateIn(row.privateKey);
  } else {
    one.privateKey = crypto.privateKeyFrom(row.privateKeyPem);
    if (row.kind === 'rsa') {
      pemOnRead(one, row.privateKeyPem);
    }
  }
  log.debug("Leaving deserialiseStandbyEntry().");
  return one;
}

function deserialiseGenerations(blob) {
  log.debug("Entering deserialiseGenerations().");
  if (!blob) {
    log.debug("Leaving deserialiseGenerations(). None.");
    return null;
  }
  const parents = (blob.parentCerts || []).filter(function (one) {
    return typeof one === 'string' && one.length > 0;
  });
  log.debug("Leaving deserialiseGenerations().");
  return {
    generation: Number(blob.generation) || 0,
    rotated: Object.assign({}, blob.rotated || {}),
    parentCerts: parents,
    standby: (blob.standby || []).map(function (row) {
      return deserialiseStandbyEntry(row);
    }),
    retiredRefresh: (blob.retiredRefresh || []).map(function (row) {
      return { kid: row.kid, retiredAt: row.retiredAt,
               retiredUntil: row.retiredUntil,
               keys: deserialiseRefreshTokenKeys(row.keys) };
    }).filter(function (one) {
      return !!one.keys;
    }),
    retiredEnc: (blob.retiredEnc || []).map(function (row) {
      return { kind: row.kind, kid: row.kid, retiredAt: row.retiredAt,
               retiredUntil: row.retiredUntil,
               keys: deserialiseRetiredEncKeys(row) };
    }).filter(function (one) {
      return !!one.keys;
    })
  };
}

// The counter a stored or offered blob carries; 0 for a set that has never
// had a second generation.
/**
 * Reads the generation counter a stored or offered key-set blob carries.
 *
 * @param blob - the blob
 * @returns the generation; 0 for a set never given a second one
 */
function generationOf(blob) {
  log.debug("Entering generationOf().");
  log.debug("Leaving generationOf().");
  return Number(blob && blob.generations && blob.generations.generation) || 0;
}

// A later generation of THIS set, rather than a larger counter on another
// set. The birth certificate names the set (`serialise()`). A next-key mint
// keeps it. A promotion either leaves the old certificate on standby or,
// when the old key is dropped, names it in `parentCerts`.
/**
 * Tells whether `candidate` is a later generation of the set `held` is.
 *
 * @param candidate - the blob offered
 * @param held - the blob already chosen
 * @returns true when the candidate is a rotation of the held set
 */
function supersedes(candidate, held) {
  log.debug("Entering supersedes().");
  if (!candidate || !held ||
      generationOf(candidate) <= generationOf(held)) {
    log.debug("Leaving supersedes(). Not a later generation.");
    return false;
  }
  if (candidate.certB64 && candidate.certB64 === held.certB64) {
    log.debug("Leaving supersedes(). The same birth certificate.");
    return true;
  }
  const parents = (candidate.generations &&
                   candidate.generations.parentCerts) || [];
  if (held.certB64 && parents.indexOf(held.certB64) >= 0) {
    log.debug("Leaving supersedes(). The held certificate is a parent.");
    return true;
  }
  const standby = (candidate.generations &&
                   candidate.generations.standby) || [];
  const retired = standby.some(function (one) {
    return !!(one && held.certB64 && one.certB64 === held.certB64);
  });
  log.debug("Leaving supersedes(). " +
            (retired ? "Retired onto standby." : "Another set."));
  return retired;
}

// The publish `replaceKeySet()` marks confirmed: a higher generation that is
// not a rotation of the set already held. A lower confirmed generation is
// not this — that publish is the store's winner, and it is still adopted.
/**
 * Tells whether `blob` is a higher generation of a set other than `held`.
 *
 * @param held - the blob already chosen
 * @param blob - the blob offered
 * @returns true when the offer must not replace the set in use
 */
function strangerGeneration(held, blob) {
  log.debug("Entering strangerGeneration().");
  const answer = !!(held && blob &&
                    generationOf(blob) > generationOf(held) &&
                    !supersedes(blob, held));
  log.debug("Leaving strangerGeneration(). " + answer);
  return answer;
}

// A CONFIRMED PUBLISH THAT WOULD ROLL THE HELD SET BACK, where nothing but
// the front process arbitrates (#1392's review). A confirmed publish of a
// LOWER generation is the store's answer where a store arbitrates
// (`adoptStoredKeys()`) and is adopted there. With no such store nothing
// sends one but a worker that minted from a copy older than the one held
// here — and adopting it put back a key whose certificate was revoked, or
// a next key another worker had already replaced. The same generation with
// other keys is the same race.
/**
 * Tells whether a confirmed publish is an older or rival generation of the
 * held set, where no store arbitrates.
 *
 * @param held - the blob this process holds
 * @param blob - the blob published
 * @returns true when the publish must not be adopted
 */
function rollsBack(held, blob) {
  log.debug("Entering rollsBack().");
  if (!held || !blob || arbitrates()) {
    log.debug("Leaving rollsBack(). No.");
    return false;
  }
  const mine = generationOf(held);
  const theirs = generationOf(blob);
  const rival = theirs === mine &&
    (held.certB64 !== blob.certB64 ||
     JSON.stringify((held.generations || {}).standby || []) !==
       JSON.stringify((blob.generations || {}).standby || []));
  const answer = theirs < mine || rival;
  log.debug("Leaving rollsBack(). " + answer);
  return answer;
}

// ---------------------------------------------------------------------------
// SERIALISING A KEY SET. PEM in, PEM out — `makeStsKeys()` already produces
// PEM for the RSA pair, and node's `KeyObject.export()` gives it for the other
// eight, so nothing here has to know what an EC key looks like.
//
// The DERIVED members are deliberately not stored: `privateKey` is a parsed
// `KeyObject` built from `privateKeyPem`, and every `kid` is a hash of the
// public material. Storing a derived value is how a store comes to disagree
// with itself after a change to the derivation.
// ---------------------------------------------------------------------------
/**
 * Serialises a key set as PEM for storage; derived members (parsed keys,
 * `kid`s) are left out.
 *
 * @param keys - the key set
 * @returns the blob
 */
function serialise(keys) {
  log.debug('Entering serialise().');
  const out = {
    version: 1,
    createdAt: keys.createdAt || Date.now(),
    privateKeyPem: keys.privateKeyPem,
    // **THE CERTIFICATE THIS KEY SET WAS BORN WITH, AND NOT THE ONE IT
    // CURRENTLY PUBLISHES (2026-09-11).** `helpers.js`'s `certifiedView()`
    // makes `certPem` and `certB64` GETTERS that switch to the certificate
    // `pki.js` issued over this key as soon as it has issued one — so reading
    // them here wrote a MOVING value into a blob whose whole job is to
    // identify a fixed key.
    //
    // It broke two things, and neither of them failed loudly. `publishShared()`
    // compares `certB64` to decide whether a second publish is the SAME key set
    // gaining its post-quantum half or a different process's set losing a race:
    // after certification the comparison was false for ever, the enrichment was
    // refused, and every process in a dispatched service kept eleven
    // post-quantum keys of its own while `/oauth2/jwks` published a sibling's —
    // so a UserInfo response or an ID Token signed by one worker could not be
    // verified against the JWKS served by another. And `certifiedView()`
    // derives the `kid` from whatever certificate it is handed as the
    // self-signed one, so a restored set would have taken its name from the
    // certificate rather than from the key, and the `kid` would have moved
    // across a restart.
    //
    // The fallback is for a key set built before this existed and for
    // `makeStsKeys()`'s raw return, which has no view installed yet.
    certPem: keys.selfSignedCertPem || keys.certPem,
    certB64: keys.selfSignedCertB64 || keys.certB64,
    // **THE POST-QUANTUM SET TRAVELS TOO (2026-09-07).** `pqKeysForAsync()`
    // makes these LAZILY and per process, after the key set already exists, so
    // they were the one part of a realm's material that stayed local: every
    // worker signed ML-DSA and SLH-DSA with a key of its own and published a
    // different one, and a UserInfo response signed by one could not be
    // verified against the JWKS served by another.
    //
    // A private key here is raw bytes rather than a PEM, so it goes as base64;
    // `publicJwk` is already JSON.
    pqKeys: (keys.pqKeys || []).map(function (one) {
      return {
        alg: one.alg,
        // An HSM key's reference as is (#2220, pqPrivateOut()).
        privateKey: pqPrivateOut(one.privateKey),
        publicJwk: one.publicJwk
      };
    }),
    extraKeys: (keys.extraKeys || []).map(function (one) {
      return {
        alg: one.alg,
        // The PEM rather than the KeyObject, because a KeyObject does not
        // survive JSON and rebuilding one from PEM is what the loader does
        // anyway.
        privateKeyPem: crypto.exportPkcs8Pem(one.privateKey),
        publicJwk: one.publicJwk
      };
    }),
    // **THE OPENID4VCI REQUEST-ENCRYPTION KEY TRAVELS AND IS WRITTEN DOWN WITH
    // THE SET (2026-09-12)** — which is the whole of what making it a member
    // bought: sealed in `sts_keys` in product mode, shared over the pool's key
    // channel in every mode, per realm because the set is. `helpers.js`'s
    // makeRequestEncryptionKey() argues why it is here at all.
    //
    // NULL rather than absent when a set has none, so that "a blob from before
    // this existed" and "a blob that says it has no such key" read the same on
    // the way back — `deserialise()` and `privateMaterialFor()` both treat a
    // missing member as nothing to restore, and `helpers.js` backfills.
    vciRequestEncKey: (keys.vciRequestEncKey && keys.vciRequestEncKey.publicJwk)
      ? {
          privateKeyPem: crypto.exportPkcs8Pem(
            keys.vciRequestEncKey.privateKey),
          publicJwk: keys.vciRequestEncKey.publicJwk
        }
      : null,
    // **THE REFRESH-TOKEN ENCRYPTION KEYS (2026-09-12)** — the realm's own RSA
    // pair, EC pair and symmetric secret that
    // `oauth-oidc/refresh_token_crypto.ts` encrypts every refresh token to.
    // Written down and shared exactly as the request-encryption key above is,
    // and for its reason: a refresh token outlives the process that minted it
    // in product mode, and a request worker that encrypted to a key another
    // worker does not hold would mint a token nothing else can open. NULL
    // rather than absent for the same reason too; `helpers.js`'s
    // refreshTokenKeysFor() backfills a set written before it.
    refreshTokenEncKeys: serialiseRefreshTokenKeys(keys.refreshTokenEncKeys),
    // **THE REQUEST OBJECT ENCRYPTION KEYS (RFC 9101, 2026-09-13)** — written
    // down and shared exactly as the two members above are, and for a reason
    // that is sharper here: these public halves are PUBLISHED, so a process
    // holding keys of its own would serve a JWKS a client encrypts to and a
    // sibling cannot open.
    requestObjectEncKeys: serialiseRequestObjectKeys(keys.requestObjectEncKeys),
    // THE BROWSER DEVICE KEYS (#265) — see serialiseBrowserDeviceKeys().
    browserDeviceKeys: serialiseBrowserDeviceKeys(keys.browserDeviceKeys),
    // THE VC-API KEYS (#598) — see serialiseVcApiKeys().
    vcApiKeys: serialiseVcApiKeys(keys.vcApiKeys),
    // THE KEM DECRYPTION KEYS (#82) — see serialiseKemEncKeys(). Written down
    // and shared for the request object keys' reason: their public halves
    // are PUBLISHED, and a sibling that cannot open what a client encrypted
    // to the JWKS this process served is a refusal nobody can explain.
    kemEncKeys: serialiseKemEncKeys(keys.kemEncKeys),
    // THE XML SIGNING KEY AND THE KEY GENERATIONS (2026-09-22, #42) — see
    // serialiseXmlKey() and serialiseGenerations() above.
    xmlKey: serialiseXmlKey(keys.xmlKey),
    // THE BBS KEY (2026-09-22, #49 P5) — see serialiseBbsKey() above.
    bbsKey: serialiseBbsKey(keys.bbsKey),
    // THE SIGNER GROUPS (2026-09-26, #68) — see serialiseSignerGroups().
    signerGroups: serialiseSignerGroups(keys.signerGroups),
    // THE CREDENTIAL SIGNERS (#1880) — the signer groups' row shape, so
    // serialiseSignerGroups() writes them too. See signerGroupsHeldFor()'s
    // twin, credentialSignersHeldFor(), below.
    credentialSigners: serialiseSignerGroups(keys.credentialSigners),
    generations: serialiseGenerations(keys.generations)
  };
  log.debug('Leaving serialise(). ' + out.extraKeys.length + ' extra key(s).');
  return out;
}

/**
 * Rebuilds a key set from its stored blob, deriving the parsed keys and `kid`s
 * again.
 *
 * @param blob - the stored blob
 * @returns the key set
 */
function deserialise(blob) {
  log.debug('Entering deserialise().');
  const out = {
    createdAt: blob.createdAt || 0,
    // THE MAIN KEY AS A KeyObject (#2361, ASVS 11.7.2): `pemOnRead()` below
    // makes `privateKeyPem` at each read and keeps no text. An HSM key's
    // reference stays as it is.
    privateKey: blob.privateKeyPem
      ? crypto.privateKeyFrom(blob.privateKeyPem) : null,
    certPem: blob.certPem,
    certB64: blob.certB64,
    // Absent on a blob written before this existed, and on one whose realm has
    // not warmed its post-quantum keys yet — both mean "generate them here",
    // which is what the code did before any of this.
    pqKeys: (blob.pqKeys || []).length
      ? blob.pqKeys.map(function (one) {
          return {
            alg: one.alg,
            privateKey: pqPrivateIn(one.privateKey),
            publicJwk: one.publicJwk
          };
        })
      : null,
    extraKeys: (blob.extraKeys || []).map(function (one) {
      return {
        alg: one.alg,
        privateKey: crypto.privateKeyFrom(one.privateKeyPem),
        publicJwk: one.publicJwk
      };
    }),
    // THE REQUEST-ENCRYPTION KEY, put back. Null on a blob written before it
    // joined the set, which `helpers.js`'s requestEncryptionKeyFor() backfills.
    vciRequestEncKey: (blob.vciRequestEncKey &&
                       blob.vciRequestEncKey.privateKeyPem)
      ? {
          privateKey: crypto.privateKeyFrom(
              blob.vciRequestEncKey.privateKeyPem),
          publicJwk: blob.vciRequestEncKey.publicJwk
        }
      : null,
    refreshTokenEncKeys: deserialiseRefreshTokenKeys(blob.refreshTokenEncKeys),
    requestObjectEncKeys: deserialiseRequestObjectKeys(
        blob.requestObjectEncKeys),
    browserDeviceKeys: deserialiseBrowserDeviceKeys(blob.browserDeviceKeys),
    vcApiKeys: deserialiseVcApiKeys(blob.vcApiKeys),
    kemEncKeys: deserialiseKemEncKeys(blob.kemEncKeys),
    xmlKey: deserialiseXmlKey(blob.xmlKey),
    bbsKey: deserialiseBbsKey(blob.bbsKey),
    signerGroups: deserialiseSignerGroups(blob.signerGroups),
    credentialSigners: deserialiseSignerGroups(blob.credentialSigners),
    generations: deserialiseGenerations(blob.generations)
  };
  pemOnRead(out, blob.privateKeyPem);
  log.debug('Leaving deserialise(). ' + out.extraKeys.length +
            ' extra key(s).');
  return out;
}

// ---------------------------------------------------------------------------
// START. Everything asynchronous happens here, before the listener binds.
//
// **A FAILURE IS FATAL AND THE CALLER MUST TREAT IT SO.** That is the same
// decision `persistence.js` makes about its own store and for a sharper reason:
// a product-mode service that cannot read its signing keys and starts anyway
// generates new ones, and every token, assertion and document it ever issued
// stops verifying — silently, at somebody else's relying party, with nothing in
// any log here to point at. Refusing to start is the only honest answer.
// ---------------------------------------------------------------------------
/**
 * Reads the key-encryption key and every stored key set and hierarchy, before
 * the listener binds.
 *
 * A failure is fatal and must be treated so: a product service that cannot read
 * its signing keys must not start and generate new ones.
 *
 * @returns `{ persisting }`, and what was loaded when persisting
 * @throws Error (STS-KEYS-0027 to STS-KEYS-0029) when the store or the
 * key-encryption key cannot be used
 */
// ---------------------------------------------------------------------------
// THE CELL KEY, READ ONCE (#98). `secrets.readCellKek()` refuses a location
// that is empty or is the service key's; this refuses a key whose BYTES are
// the service key's, which the location check cannot see (two secrets holding
// one value). A product-mode service of several cells with no cell key is
// refused by `persistence.js` before this runs (STS-CELL-0003).
// ---------------------------------------------------------------------------
async function readCellKey() {
  log.debug("Entering readCellKey().");
  const read = await secrets.readCellKek();
  if (read === null || read === undefined) {
    cellKek = null;
    log.debug("Leaving readCellKey(). None configured.");
    return;
  }
  // A CELL KEY IN AN HSM (#1955) is a handle, like a KMS key-encryption
  // key: it has no bytes to compare, and `secrets.readCellKek()` has already
  // refused a location that is the service key's. Two handles naming one
  // HSM key are refused here instead, by their reference.
  if (isRemote(read)) {
    if (isRemote(kek) && kek.provider === read.provider &&
        kek.keyRef === read.keyRef) {
      throw new Error(errorCodes.tag('STS-CELL-0012') + 'the cell ' +
                      'key-encryption key is the same HSM key as the ' +
                      'service key-encryption key. A cell key that is the ' +
                      'service key keeps nothing in its cell.');
    }
    cellKek = read;
    log.info('keystore: this cell\'s own key-encryption key is the HSM key ' +
             read.label + '; what the cell stores of its own is wrapped ' +
             'under it and opens in no other cell.');
    log.debug("Leaving readCellKey(). A handle.");
    return;
  }
  // Compared as bytes, and both copies zeroed whatever the answer.
  const bytes = crypto.kekBytes(read);
  const service = kek && !isRemote(kek) ? crypto.kekBytes(kek) : null;
  const same = !!service && Buffer.compare(bytes, service) === 0;
  if (service) {
    service.fill(0);
  }
  if (bytes !== read) {
    bytes.fill(0);
  }
  if (same) {
    throw new Error(errorCodes.tag('STS-CELL-0012') + 'the cell ' +
                    'key-encryption key is the same key as the service ' +
                    'key-encryption key. A cell key that is the service ' +
                    'key keeps nothing in its cell.');
  }
  cellKek = heldKek(read);
  log.info('keystore: this cell\'s own key-encryption key is held; what ' +
           'the cell stores of its own is sealed under it and opens in no ' +
           'other cell.');
  log.debug("Leaving readCellKey().");
}

/**
 * Tells whether a cell key is held separately from the service key (#98).
 *
 * @returns true when `keys.cellKekProvider` supplied one
 */
function hasCellKek() {
  log.debug("Entering hasCellKek().");
  log.debug("Leaving hasCellKek().");
  return !!cellKek;
}

// WHETHER `start()` HAS FINISHED in this process (#357). Until it has, a
// product process has not read its key-encryption key YET, which is not the
// same as having none: `persistence_minted.js`'s flush defers rather than
// dropping what it was asked to write.
let started = false;

/**
 * Tells whether `start()` has finished in this process.
 *
 * @returns true once the keystore has started
 */
function hasStarted() {
  log.debug("Entering hasStarted().");
  log.debug("Leaving hasStarted().");
  return started;
}

// ONCE PER PROCESS (#222): `persistence.start()` starts the keystore the
// moment the store is open — before it restores anything sealed: secret
// settings, realm overrides, the directory — and `service_state` asks again
// after, as it always did. The second call is answered with the first's
// promise. `reset()` forgets it, for the tests that restart.
let startPromise = null;

/**
 * Starts the keystore, once: reads the key-encryption key and the stored
 * keys. A second call answers the first call's promise.
 *
 * @returns a promise of what the start found
 */
function start() {
  log.debug('Entering start().');
  if (!startPromise) {
    startPromise = startOnce().catch(function (e) {
      // A failed start is fatal to the process; forgetting it lets a test
      // that expects the refusal start again.
      startPromise = null;
      throw e;
    });
  }
  log.debug('Leaving start().');
  return startPromise;
}

// The keys of `rows` whose realm the store no longer holds, or none where
// the store cannot say which realms it holds (realms not written down, or
// a store from before `storedRealmIds()`): then every row is read as it
// always was. A row of the default realm or of an internal scope (`*service`,
// `*process`) is never one: `realmOfRow()` answers '' for it.
async function orphanRowsOf(rows) {
  log.debug("Entering orphanRowsOf().");
  if (typeof store.storedRealmIds !== 'function') {
    log.debug("Leaving orphanRowsOf(). The store cannot say.");
    return [];
  }
  let held = null;
  try {
    held = new Set((await store.storedRealmIds()) || []);
  } catch (e) {
    // Not fatal: the rows are then read as they always were, and a row that
    // will not open refuses the start as it always did.
    log.debug("Caught in orphanRowsOf(): " + ((e && e.message) || e));
    log.debug("Leaving orphanRowsOf(). Unreadable.");
    return [];
  }
  const out = (rows || []).map(function (row) {
    return String(row.realm || '');
  }).filter(function (rowKey) {
    const realmId = realmOfRow(rowKey);
    return realmId !== '' && !held.has(realmId);
  });
  log.debug("Leaving orphanRowsOf(). " + out.length + " row(s).");
  return out;
}

// Deletes rows of realms that no longer exist, one at a time, each said once
// (STS-KEYS-0199). Never throws: a row that could not be deleted is set
// aside again at the next start.
async function purgeOrphanRows(rowKeys, when) {
  log.debug("Entering purgeOrphanRows(). " + rowKeys.length);
  for (const rowKey of rowKeys) {
    try {
      await store.deleteKeys(rowKey);
      log.warn(errorCodes.tag('STS-KEYS-0199') + 'keystore: the "' + rowKey +
               '" row belongs to the "' + realmOfRow(rowKey) + '" realm, ' +
               'which no longer exists — it was written after that realm ' +
               'was removed, under a data key the removal destroyed — so it ' +
               'was deleted ' + when + ' rather than read.');
    } catch (e) {
      log.debug("Caught in purgeOrphanRows(): " + ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-KEYS-0199') + 'keystore: the "' + rowKey +
               '" row belongs to a realm that no longer exists and could ' +
               'not be deleted (' + ((e && e.message) || e) + '); it is ' +
               'set aside again at the next start.');
    }
  }
  log.debug("Leaving purgeOrphanRows().");
}

async function startOnce() {
  log.debug('Entering startOnce().');
  if (!persists()) {
    started = true;
    log.debug('Leaving startOnce(). Keys are generated per start.');
    return { persisting: false,
             why: mode.isProduct()
               ? 'keys.source is "generated", so this product-mode service ' +
                 'makes new signing keys on every start'
               : 'development mode generates a signing key on every start' };
  }
  if (!store) {
    throw new Error(errorCodes.tag('STS-KEYS-0027') +
                    'key material is configured to persist (keys.source=' +
                    config.value('keys.source') + ') and no persistence ' +
                    'store is open. Product mode requires one: set ' +
                    'persistence.mode to ldif or postgres.');
  }
  // Fail here rather than at the first decrypt, so the message names the KEK
  // rather than a record. A key management service's key is a HANDLE (#391
  // P3): it was checked by its provider, and has no bytes here. One read
  // into this process is held as a KeyObject from here on (`heldKek()`).
  kek = heldKek(await secrets.readKek());
  // THE DATA ENCRYPTION KEYS ARE RANDOM AND STORED from here on (#391).
  durableKek = true;
  ephemeral = false;
  // A ROTATED KEY-ENCRYPTION KEY (#391 P2): the previous one, read only
  // where it is configured, opens the DEKs not yet re-wrapped.
  previousKek = null;
  if (secrets.configuredFor(secrets.PREVIOUS_KEK)) {
    previousKek = heldKek(await secrets.readPreviousKek());
  }
  // ONLY WHERE A CELL KEY IS CONFIGURED (#98). An `await` here, even one that
  // answers "none" at once, yields to the event loop in the middle of every
  // start — and a key write another caller left pending then landed in the
  // store this start had just been handed (tests/key_residency.js after
  // tests/key_generations.js, 2026-09-28). A single-cell service starts
  // exactly as it did before cells.
  if (secrets.configuredFor(secrets.CELL_KEK)) {
    await readCellKey();
  } else {
    cellKek = null;
  }
  // THE PREVIOUS CELL KEY (#2220), only where one is configured, for the
  // reason the line above gives about an `await`. Without a cell key it has
  // nothing to be the previous one of, and is refused.
  previousCellKek = null;
  if (secrets.configuredFor(secrets.PREVIOUS_CELL_KEK)) {
    if (!cellKek) {
      throw new Error(errorCodes.tag('STS-CELL-0213') + 'keys.' +
                      'previousCellKekProvider is set and no cell key is ' +
                      '(keys.cellKekProvider is none). The previous cell ' +
                      'key is read only to re-wrap under a new cell key.');
    }
    previousCellKek = heldKek(await secrets.readPreviousCellKek());
  }
  // THE SIGNING KEYS' TOKEN (#1955 P8), opened in this process BEFORE a key
  // set is read: a realm's signing keys in the HSM are stored as references,
  // and a reference is resolved synchronously through a token already held
  // (`secrets.openSigningToken()`). A token that will not open stops the
  // start, as a key-encryption key that will not read does.
  if (String(config.value('keys.signingKeyToken') || '').trim()) {
    await secrets.openSigningToken();
  }
  let rows = [];
  try {
    rows = (await store.loadKeys()) || [];
  } catch (e) {
    throw new Error(errorCodes.tag('STS-KEYS-0028') +
                    'the stored key material could not be read: ' + e.message);
  }
  // A ROW OF A REALM THE STORE NO LONGER HOLDS IS NOT A WRONG KEY (2026-11-18,
  // GitHub Actions run #496). A key-set write that landed after its realm's
  // removal outlived the purge, sealed under a data key the purge destroyed,
  // and every later start of every node refused below with STS-KEYS-0029:
  // remove a realm, restart a node, and it never came back. Such a row is
  // set aside here, before anything is opened, and deleted once the start
  // has succeeded (STS-KEYS-0199). The refusal stays for every realm the
  // store DOES hold: a live realm whose key will not open is still the wrong
  // key-encryption key.
  const orphans = await orphanRowsOf(rows);
  if (orphans.length) {
    rows = rows.filter(function (row) {
      return orphans.indexOf(String(row.realm || '')) < 0;
    });
  }
  let loaded = 0;
  let pkiLoaded = 0;
  let dekRows = 0;
  // The HSM key references the key sets hold, resolved off the event loop
  // below before this process serves (#1955 P8 follow-up).
  const hsmRefs = [];
  // THE DATA-KEY ROWS FIRST (#391): every other row is sealed under one of
  // their DEKs. A DEK of this process's scope that will not unwrap stops the
  // start here, for the reason the error below gives about a signing key.
  // SEVERAL ROWS AT ONCE (#639): a row is one scope and realm's keys and
  // nothing in one row's adoption reads another's, so up to DEK_ROWS_AT_ONCE
  // go together, each unwrapping UNWRAPS_AT_ONCE at a time; the first failure
  // still stops the start.
  const dekRowList = rows.filter(function (row) {
    return String(row.realm || '').indexOf(DEK_ROW_PREFIX) === 0;
  });
  await inBatches(dekRowList, DEK_ROWS_AT_ONCE, function (row) {
    return adoptDekRow(String(row.realm || ''), row.material, true);
  });
  dekRows = dekRowList.length;
  rewrapRotated();
  // THE DIGEST KEY (#391 P2), before anything is digested: made once for the
  // service and stored, so a keyed digest survives a rotated KEK.
  await ensureDigestKey();
  rows.forEach(function (row) {
    const realmId = String(row.realm || '');
    if (realmId.indexOf(DEK_ROW_PREFIX) === 0) {
      return;
    }
    let plain;
    try {
      plain = openRow(row.material, 'signing-keys');
    } catch (e) {
      if (String(e.message).indexOf('STS-KEYS-0095') >= 0) {
        throw new Error(errorCodes.tag('STS-KEYS-0095') + 'the stored key ' +
                        'material for the "' + realmId + '" realm was ' +
                        'written before data encryption keys (#391), and ' +
                        'this build does not read that format. Recreate the ' +
                        'store: this service will not start rather than ' +
                        'generate new signing keys over it.');
      }
      // THE MOST IMPORTANT ERROR IN THIS FILE. The overwhelmingly likely cause
      // is the wrong key-encryption key — a rotated secret, a different
      // provider, the wrong file mounted — and the overwhelmingly wrong
      // response is to generate a new signing key and carry on.
      throw new Error(errorCodes.tag('STS-KEYS-0029') +
                      'the stored key material for the "' + realmId + '" ' +
                      'realm could not be decrypted. The key-encryption key ' +
                      'is almost certainly not the one it was encrypted with ' +
                      '(provider: ' + secrets.describe().provider + '). This ' +
                      'service will NOT start rather than generate a new ' +
                      'signing key, because doing that would silently stop ' +
                      'every token it has ever issued from verifying. The ' +
                      'underlying error was: ' + e.message);
    }
    // **THE DECRYPT ABOVE IS A CHECK AND ITS RESULT IS THROWN AWAY.** It has to
    // happen here — the wrong key-encryption key must stop the service before
    // it binds, rather than at the first signature hours later — and the
    // plaintext must NOT be kept, because keeping it is the thing this change
    // was made to stop. `JSON.parse` runs too, so a row that decrypts to
    // something malformed also fails at startup rather than at first use.
    const blob = JSON.parse(plain);
    if (realmId.indexOf(PKI_ROW_PREFIX) !== 0) {
      Array.prototype.push.apply(hsmRefs, crypto.hsmRefsIn(blob));
    }
    // ---------------------------------------------------------------------
    // **A `pki:` ROW IS A CERTIFICATE AUTHORITY AND NOT A KEY SET.** They
    // share this table on purpose — see attachPki() — and they are told apart
    // by the row key rather than by a column, because `sts_keys` has one and
    // adding a second would mean a schema version for a distinction the key
    // already carries. A row whose realm begins `pki:` is routed here and
    // never reaches `material`, where it would be handed to `deserialise()`
    // and come back as a key set with no private key in it.
    // ---------------------------------------------------------------------
    if (realmId.indexOf(PKI_ROW_PREFIX) === 0) {
      pkiHeld.set(realmId.slice(PKI_ROW_PREFIX.length), blob);
      // THE BASE THIS PROCESS'S FIRST SAVE OF THE ROW MERGES FROM (#46) —
      // see `writePki()`.
      pkiBase.set(realmId.slice(PKI_ROW_PREFIX.length), row.material);
      reportKeylessTiers(realmId.slice(PKI_ROW_PREFIX.length));
      pkiLoaded += 1;
      return;
    }
    material.set(realmId, {
      cipher: row.material,
      // Public metadata, kept in the clear so `report()` and the console can
      // say when a key was made without decrypting it to find out.
      createdAt: blob.createdAt || 0,
      plain: null, parsed: null, buffer: null, timer: null, immediate: false
    });
    loaded += 1;
  });
  if (pkiLoaded) {
    log.info('keystore: ' + pkiLoaded + ' certificate authority/authorities ' +
             'were read back from the store. A hierarchy built in a previous ' +
             'run still signs, so everything issued from it still chains.');
  }
  log.info('keystore: key material is PERSISTED. ' + loaded + ' realm(s) ' +
           'loaded from the ' + config.value('persistence.mode') + ' store, ' +
           'encrypted with AES-256-GCM under ' + deks.size + ' data ' +
           'encryption key(s) from ' + dekRows + ' row(s), each wrapped ' +
           'under a key read from ' + secrets.describe().label + '. A realm with no stored keys gets ' +
           'them generated and written on first use. WHAT IS RESIDENT IN ' +
           'THIS PROCESS IS THE CIPHERTEXT: a private key is decrypted when ' +
           'something signs with it and dropped again (' +
           retentionSentence() + ').');
  // A REALM'S HSM KEYS, FOUND BEFORE THIS PROCESS SERVES (#1955 P8
  // follow-up): every reference above is resolved through the token's
  // control thread now, so a key set read later finds its keys held and no
  // first use searches the token on the event loop
  // (`crypto.resolveHsmKeysAsync()`). Never refuses: a reference that does
  // not resolve here is resolved, and refused, where it is used.
  if (hsmRefs.length) {
    const found = await crypto.resolveHsmKeysAsync(hsmRefs);
    log.info('keystore: ' + found + ' of ' + hsmRefs.length + ' signing ' +
             'key(s) in the HSM were found on the token off the event loop.');
  }
  started = true;
  await purgeOrphanRows(orphans, 'at this start');
  log.debug('Leaving startOnce(). ' + loaded + ' realm(s).');
  return { persisting: true, loaded: loaded, pki: pkiLoaded,
           dataKeys: deks.size, provider: secrets.describe().provider };
}

// ---------------------------------------------------------------------------
// SHARED KEY MATERIAL: ONE SET OF SIGNING KEYS ACROSS THE FRONT PROCESS AND
// EVERY REQUEST WORKER (2026-09-07).
//
// **THIS IS THE SECOND HALF OF A RULE THIS SERVICE ALREADY HAD AND APPLIED TO
// ONE THING.** `request_pool.js`'s setServerCertificate() says it outright —
// "every process in this service must present and pin the SAME certificate" —
// and hands the TLS material down the fork's IPC channel. The JWS SIGNING KEYS
// were never put on that channel, so each process generated its own: the front
// process and three workers advertised four different `kid`s from one port. A
// token signed by one did not verify at another, and the suite measured it as
// 16 distinct kids in a dispatch run against 7 in a single-process one.
//
// **IT IS SEPARATE FROM `material` ON PURPOSE.** That map is the PRODUCT-mode
// store — sealed under the key-encryption key, written to `sts_keys`, read back
// across restarts. This one is neither sealed nor stored and does not survive
// the process: it is the answer to "has a sibling process already generated
// this realm's keys", and it is exactly as durable as the pool is. Putting
// shared keys in `material` would have made `persists()` true in development
// and turned every product-mode gate into a lie.
//
// **FIRST GENERATOR WINS, AND THE PARENT ARBITRATES.** A realm created at
// runtime is generated by whichever process first has a request that needs
// its keys (no watcher generates them since 2026-08-30 — see the block below
// helpers.js's warmPqKeys()); that process publishes, the parent records
// it if the realm is new and broadcasts, and a process that generated a second
// set for the same realm is told to adopt the first and throws its own away.
// The window in which two processes hold different keys for one realm is the
// microseconds between generating and publishing, and anything signed in it is
// lost — which is the price of a synchronous property read that cannot await,
// and is written down here rather than discovered.
// ---------------------------------------------------------------------------
const shared = new Map();
let publisher = null;
let proposer = null;
let adoptListener = null;

// Filled by whoever owns the IPC channel — request_pool.js in the front process
// and request_worker.ts in a worker. Unset in a service with no pool, where
// every one of these functions is inert and nothing calls them twice.
/**
 * Installs the function that offers a generated key set to the other processes
 * of the request pool; set by whoever owns the IPC channel.
 *
 * @param fn - the publisher; anything but a function clears it
 */
function setKeyPublisher(fn) {
  log.debug("Entering setKeyPublisher().");
  publisher = typeof fn === 'function' ? fn : null;
  log.debug("Leaving setKeyPublisher().");
}

// A NEW GENERATION OFFERED TO THE FRONT PROCESS BEFORE IT IS USED (#1392's
// review). Filled by `request_worker.ts` only: where no store arbitrates
// (one node), the front process is the one arbiter of this node's key sets,
// and two request workers minting one set's next key at once each published
// theirs as confirmed — so the front adopted the second over the first,
// and each worker certified its own key. `proposeKeySet()` asks through
// this and installs what the front process answers. Unset in the front
// process and in a service with no pool: there `proposeKeySet()` decides
// against its own copy, which nothing else writes.
/**
 * Installs the function that offers a new key generation to the front
 * process and answers its decision; set by `request_worker.ts`.
 *
 * @param fn - `(realmId, blob) => Promise<{ won, blob }>`; anything but a
 *   function clears it
 */
function setKeyProposer(fn) {
  log.debug("Entering setKeyProposer().");
  proposer = typeof fn === 'function' ? fn : null;
  log.debug("Leaving setKeyProposer().");
}

// Filled by helpers.js: "drop the cached key set for this realm". See
// adoptShared() for why adopting without it changes nothing.
/**
 * Installs the listener told to drop a realm's cached key set when another
 * process's set is adopted; `helpers.js` fills it.
 *
 * @param fn - the listener; anything but a function clears it
 */
function onAdopt(fn) {
  log.debug("Entering onAdopt().");
  adoptListener = typeof fn === 'function' ? fn : null;
  log.debug("Leaving onAdopt().");
}

// What a sibling process already generated, as a key set this process can use,
// or null. Unlike storedFor() this does NOT consult persists(): sharing is
// about several processes agreeing within one run, which is a different
// question from whether anything is written down.
/**
 * Returns the key set a sibling process already generated for a realm, in any
 * mode.
 *
 * @param realmId - the realm
 * @returns the key set, or null
 */
function sharedFor(realmId) {
  log.debug("Entering sharedFor().");
  // -------------------------------------------------------------------------
  // **THIS ANSWERED `null` WHENEVER THE KEYSTORE PERSISTED UNTIL 2026-09-09,
  // AND THAT WAS A BUG WITH A CORRECT-SOUNDING REASON.** The reason read:
  //
  //   "Sharing over IPC is the DEVELOPMENT-mode substitute for a store: where
  //    there is a store, every process already reads the same `sts_keys` and
  //    that is the channel."
  //
  // Every clause of that is true EXCEPT on the start where the store is empty,
  // which is the first start of every product deployment there has ever been.
  // There is nothing in `sts_keys` to read, so all four processes fall through
  // to generating — and each keeps what it made. Measured on a default
  // `docker compose up` (product mode, three request workers): `/oauth2/jwks`
  // answered THREE DIFFERENT key sets depending on which worker took the
  // request, and an access token minted at `/oauth2/token` was refused by
  // `/admin-api` as unverifiable. A restart cleared it — by then the store had
  // a row and everybody loaded the same one — which is the worst shape for a
  // defect to have, because the first thing anybody does is restart.
  //
  // **WHAT THE GUARD WAS REALLY PROTECTING IS AN ORDERING, AND THE ORDERING IS
  // IN `helpers.js` RATHER THAN HERE.** The regression it was written for was
  // this map being consulted BEFORE the store: helpers.js returns as soon as it
  // has a key set, so a product service whose sibling had already generated a
  // realm's keys never called `remember()` and never wrote them down.
  // `stsKeysFor` asks `storedFor()` first, then this, then generates — so the
  // stored set still wins wherever there is one, and this is only ever reached
  // in the window the store cannot cover. **Do not reorder those three
  // lookups**; that, and not this early return, is what keeps the write.
  //
  // The adopting process writes the set down as well (`helpers.js` calls
  // `remember()` on this path too), so the row exists even if the generator's
  // own asynchronous write failed. Two writes of identical bytes are the cheap
  // side of that trade.
  // -------------------------------------------------------------------------
  const blob = shared.get(String(realmId || ''));
  if (!blob) {
    log.debug("Leaving sharedFor().");
    return null;
  }
  log.debug("Leaving sharedFor().");
  return deserialise(blob);
}

// A blob that arrived from another process. Recorded whatever this process may
// have generated already — the sender is the authority, and the caller decided
// that before calling.
/**
 * Records a key-set blob that arrived from another process, whatever this
 * process generated already.
 *
 * @param realmId - the realm
 * @param blob - the stored form of the set
 * @returns true when adopted
 */
function adoptShared(realmId, blob) {
  log.debug("Entering adoptShared().");
  if (!blob) {
    log.debug("Leaving adoptShared().");
    return false;
  }
  const id = String(realmId || '');
  // A SET FOR A REALM THIS PROCESS NO LONGER HOLDS IS NOT ADOPTED
  // (2026-11-18). A key set published by another process while a realm was
  // being removed — a `signing.rotate` run that finished after the purge —
  // arrived here after this process had removed the realm, was held again,
  // and its write failed under the realm's destroyed data keys
  // (`removedSince()`'s measurement). A realm this process removed and has
  // not defined again (`realms.acceptsRows()`) takes no set; one that has not
  // arrived yet still does.
  if (realmOfRow(id) !== '' && !realms.acceptsRows(id)) {
    log.debug("Leaving adoptShared(). A realm removed here.");
    return false;
  }
  let replacing = shared.has(id) && shared.get(id) !== blob;
  // **AND A SET HELD ONLY AS STORED MATERIAL IS REPLACED TOO (2026-09-14,
  // #46).** A process that RESTORED a realm's keys has nothing in `shared`, so
  // the line above called a confirmed set from the store "not replacing" and
  // left the cached key set in place — whose PUBLIC half is copied out once,
  // while its private half is read from `material`, which the hold below is
  // about to change. A JWKS naming one key and signatures made with another.
  // A DIFFERENT set only (another certificate): the same set gaining a member
  // leaves every public half the cache copied true, and
  // `tests/vci_request_encryption_key.js` holds that such a set is NOT dropped
  // — the backfill asks the keystore for the member instead.
  if (!replacing && !shared.has(id) && material.has(id) && kek) {
    try {
      const entry = material.get(id);
      const heldBlob = entry.plain || openBlob(entry.cipher, 'signing-keys');
      replacing = !heldBlob || heldBlob.certB64 !== blob.certB64 ||
                  generationOf(heldBlob) !== generationOf(blob);
    } catch (e) {
      log.debug("Caught in adoptShared(): " + ((e && e.message) || e));
      replacing = true;
    }
  }
  shared.set(id, blob);
  // ---------------------------------------------------------------------
  // **AND THE STORED SET HAS TO GO TOO, OR THE ADOPTION IS UNDONE ON THE
  // NEXT READ (2026-09-12).** The paragraph below is about the CACHED key
  // set; this is about the one this process persisted, and until this line
  // existed the second silently won.
  //
  // `helpers.js` looks a realm's keys up in three places in a fixed order —
  // STORED, then a SIBLING'S, then generate — and that order is right. What
  // it means here is that a process which generated its own set, wrote it to
  // `sts_keys` and THEN lost the race would drop its cached set, rebuild, and
  // find its own material in the store again. Adopting became a no-op with a
  // log line saying it had happened.
  //
  // **MEASURED, on a dispatched run with `keys.source=persisted`:** a realm
  // created at runtime got FOUR key sets in four processes — three generated
  // within 43ms of each other and each written down — so `/oauth2/jwks`
  // answered a different `kid` per worker and an assertion encrypted to the
  // key one worker published would not decrypt on another. In development
  // with no keystore `storedFor()` answers null, so the channel worked and
  // this was invisible; it is PRODUCT MODE WITH REQUEST WORKERS that had it
  // all along.
  //
  // Writing the winner down from here is deliberate as well: the loser's row
  // is in the store, and every process that adopts writes the same plaintext
  // over it, so the row converges on the set everybody is using rather than on
  // whichever process wrote last.
  // ---------------------------------------------------------------------
  // **BUT NOT FOR A REALM THAT IS NOT DEFINED HERE (2026-11-20, #1938).**
  // Such a set is kept in `shared` — the guard above lets it in, so that a
  // realm still on its way here arrives to the set the rest of the service
  // signs with rather than generating a second one (`sharedFor()`; the
  // multi-key-set race this channel exists to close) — and it is NOT held or
  // written. Nothing here signs with it, and a process that never defined
  // the realm has no set of its own in the store to converge: in run #569 a
  // process that never defined `cbc-mwoe2uxmho123` adopted its set a moment
  // after every other process had removed the realm, and wrote it back.
  // When the realm does arrive, `helpers.js` adopts the set from `shared`
  // and writes it down there (`remember()`), as any adopting process does.
  // What is kept is forgotten once the store no longer lists the realm or
  // its row (`forgetUnarrivedKeys()`, `applyStoredChange()`).
  const undefinedHere = undefinedRealmOf(id) !== '';
  if (undefinedHere) {
    log.debug('adoptShared(): the "' + id + '" realm is not defined here, ' +
              'so its set is kept for its arrival and not written.');
  }
  if (persists() && store && kek && !undefinedHere) {
    try {
      hold(id, blob, 'adopted from another process in this service');
    } catch (e) {
      log.error(errorCodes.tag('STS-KEYS-0030') +
                'keystore: the "' + id + '" realm\'s adopted signing keys ' +
                'could not be held: ' + e.message + '. This process will go ' +
                'on using its own, which means it disagrees with the rest of ' +
                'this service.');
    }
  }
  // **AND THE CACHED SET HAS TO GO, OR ADOPTING IS A NO-OP.** `helpers.js`
  // holds the built key set in a `realms.keyed()` map, so a process that
  // generated its own and then lost the race would go on signing with what it
  // made: the blob would be right and the key in use wrong, which is the
  // failure this whole channel exists to remove and would have been invisible.
  // An inverted hook because helpers.js requires THIS file and not the reverse.
  if (replacing && adoptListener) {
    try {
      adoptListener(id);
    } catch (e) {
      log.error(errorCodes.tag('STS-KEYS-0030') +
                'keystore: the "' + id + '" realm\'s cached key set could ' +
                'not be dropped after adopting another process\'s: ' +
                e.message + '. This process is still signing with its own.');
    }
  }
  log.debug('adoptShared(): the "' + realmId + '" realm\'s signing keys came ' +
            'from another process in this service.');
  log.debug("Leaving adoptShared().");
  return true;
}

// Called by helpers.js the moment it GENERATES a realm's keys. Records them as
// this process's answer and offers them to the rest of the service; the
// publisher decides whether they win.
/**
 * Records a key set this process just generated and offers it to the rest of
 * the service; the publisher decides whether it wins.
 *
 * @param realmId - the realm
 * @param keys - the key set
 * @returns true when recorded and offered
 */
function publishShared(realmId, keys) {
  log.debug("Entering publishShared().");
  // **THIS RETURNED EARLY WHENEVER THE KEYSTORE PERSISTED UNTIL 2026-09-09,
  // AND IT IS THE OTHER HALF OF THE BUG `sharedFor()` DESCRIBES.** Removing
  // that guard alone changed NOTHING measurable: with nobody publishing, the
  // parent never learns which set a realm's keys are, so it never arbitrates
  // and no worker is ever told to adopt. The default stack still answered
  // three different key sets from `/oauth2/jwks` — the same symptom, one layer
  // further back, which is why both had to go together and why the fix was not
  // finished when the first one looked right.
  //
  // The argument for it was `sharedFor()`'s: "with a store there is nothing to
  // share this way". True once the store has a row for the realm, and false on
  // the start that creates it — which is where every process is generating at
  // once and arbitration is the only thing that can make them agree.
  const id = String(realmId || '');
  const held = shared.get(id);
  if (held) {
    // **AN ENRICHMENT IS NOT A SECOND KEY SET.** First-generator-wins is about
    // two processes racing to MAKE a realm's keys; this is the same key set
    // gaining its post-quantum half, which `pqKeysForAsync()` adds later. The
    // certificate is what identifies the set, so a blob carrying the same one
    // and more content replaces what is held and is published on; a different
    // certificate is the race and still loses.
    let enriching = false;
    try {
      enriching = enriches(serialise(keys), held);
    } catch (e) {
      log.debug("Caught in publishShared(): " + ((e && e.message) || e));
      // A set that cannot be serialised is not an enrichment of anything; the
      // branch below reports the serialisation failure on the path that
      // actually tries to share it.
      enriching = false;
    }
    if (!enriching) {
      log.debug("Leaving publishShared().");
      // **FALSE AND NOT undefined SINCE 2026-09-12**, and it is read: the
      // caller that warms a realm's post-quantum keys writes them to the
      // STORE as well, and a process whose offer lost the race must not write
      // the set it is about to be told to discard. See `pqKeysForAsync()`.
      return false;
    }
  }
  let blob;
  try {
    blob = serialise(keys);
  } catch (e) {
    log.error(errorCodes.tag('STS-KEYS-0031') +
              'keystore: the "' + id + '" realm\'s keys could not be ' +
              'serialised for sharing: ' + e.message + '. This process will ' +
              'use them alone, which means a second process holds different ' +
              'ones.');
    log.debug("Leaving publishShared().");
    return false;
  }
  shared.set(id, blob);
  if (publisher) {
    publisher(id, blob);
  }
  log.debug("Leaving publishShared().");
  return true;
}

// ---------------------------------------------------------------------------
// IS `candidate` THE SAME KEY SET AS `held`, CARRYING MORE? (2026-09-12)
//
// The enrichment rule, in ONE place, because both ends of the key channel
// apply it — `publishShared()` above in the process that offers, and
// `request_pool.js`'s `receivePublishedKeys()` in the process that arbitrates —
// and it was written out twice with ONE member in it (the post-quantum count).
// A second member arriving is exactly how two copies of a rule come to
// disagree.
//
// **THE SAME SET** is the certificate the key was born with (see serialise()).
// **CARRYING MORE** is "at least everything held has, and strictly more of
// something" — never "more of one thing": a set gaining its request-encryption
// key before its post-quantum keys, offered against a held blob that already
// has the post-quantum keys, would otherwise replace the held blob with one
// that has lost them, and every process would go back to generating its own.
// ---------------------------------------------------------------------------
/**
 * Tells whether a candidate blob is the same key set as the held one, at the
 * same generation, carrying at least everything held and strictly more of
 * something.
 *
 * @param candidate - the offered blob
 * @param held - the held blob
 * @returns true when the candidate enriches the held set
 */
function enriches(candidate, held) {
  log.debug("Entering enriches().");
  if (!candidate || !held || candidate.certB64 !== held.certB64 ||
      generationOf(candidate) !== generationOf(held)) {
    log.debug("Leaving enriches().");
    return false;
  }
  const pqHere = (candidate.pqKeys || []).length;
  const pqThere = (held.pqKeys || []).length;
  const vciHere = candidate.vciRequestEncKey ? 1 : 0;
  const vciThere = held.vciRequestEncKey ? 1 : 0;
  // The refresh-token encryption keys are the THIRD member, and the rule is
  // unchanged: at least everything held has, and strictly more of something.
  const rtHere = candidate.refreshTokenEncKeys ? 1 : 0;
  const rtThere = held.refreshTokenEncKeys ? 1 : 0;
  // And the request object encryption keys, the FOURTH (2026-09-13).
  const roHere = candidate.requestObjectEncKeys ? 1 : 0;
  const roThere = held.requestObjectEncKeys ? 1 : 0;
  // And the XML signing key, the FIFTH (2026-09-22, #42).
  const xmlHere = candidate.xmlKey ? 1 : 0;
  const xmlThere = held.xmlKey ? 1 : 0;
  // And the BBS key, the SIXTH (2026-09-22, #49 P5).
  const bbsHere = candidate.bbsKey ? 1 : 0;
  const bbsThere = held.bbsKey ? 1 : 0;
  // And the signer groups, the SEVENTH (2026-09-26, #68) — made lazily, as
  // the post-quantum keys are, so a set gains them after it is shared.
  const grpHere = (candidate.signerGroups || []).length;
  const grpThere = (held.signerGroups || []).length;
  // And the browser device keys, the EIGHTH (2026-09-26, #265).
  const bdHere = candidate.browserDeviceKeys ? 1 : 0;
  const bdThere = held.browserDeviceKeys ? 1 : 0;
  // And the KEM decryption keys, the NINTH (#82) — a list, made lazily.
  const kemHere = (candidate.kemEncKeys || []).length;
  const kemThere = (held.kemEncKeys || []).length;
  // And the VC-API keys, the TENTH (#598).
  const vcHere = candidate.vcApiKeys ? 1 : 0;
  const vcThere = held.vcApiKeys ? 1 : 0;
  // And the credential signers, the ELEVENTH (#1880) — a list, made one key
  // family at a time as credentials ask for them.
  const csHere = (candidate.credentialSigners || []).length;
  const csThere = (held.credentialSigners || []).length;
  if (pqHere < pqThere || vciHere < vciThere || rtHere < rtThere ||
      roHere < roThere || xmlHere < xmlThere || bbsHere < bbsThere ||
      grpHere < grpThere || bdHere < bdThere || kemHere < kemThere ||
      vcHere < vcThere || csHere < csThere) {
    log.debug("Leaving enriches().");
    return false;
  }
  log.debug("Leaving enriches().");
  return pqHere > pqThere || vciHere > vciThere || rtHere > rtThere ||
         roHere > roThere || xmlHere > xmlThere || bbsHere > bbsThere ||
         grpHere > grpThere || bdHere > bdThere || kemHere > kemThere ||
         csHere > csThere;
}

// ---------------------------------------------------------------------------
// A REQUEST-ENCRYPTION KEY SOME PROCESS OF THIS SERVICE ALREADY MADE FOR THIS
// REALM, as `{ privateKey, publicJwk }`, or null. It READS and never makes.
//
// Asked by `helpers.js`'s backfill before it generates, for the case the key
// channel cannot see: a process holding a set built before the key existed,
// whose realm has since been backfilled somewhere else and ADOPTED here —
// into the stored material in product mode, into `shared` in every mode —
// without the set it already built being dropped. Stored first, then shared,
// which is `stsKeysFor`'s own order and for its reason.
// ---------------------------------------------------------------------------
/**
 * Returns a request-encryption key some process already made for a realm,
 * stored first and then shared. It reads and never makes.
 *
 * @param realmId - the realm
 * @returns `{ privateKey, publicJwk }`, or null
 */
function requestEncryptionKeyHeldFor(realmId) {
  log.debug("Entering requestEncryptionKeyHeldFor().");
  const id = String(realmId || '');
  const fromStore = storedFor(id);
  const blob = (fromStore && fromStore.vciRequestEncKey)
    ? fromStore
    : shared.get(id);
  const member = blob && blob.vciRequestEncKey;
  if (!member || !member.privateKeyPem || !member.publicJwk) {
    log.debug("Leaving requestEncryptionKeyHeldFor().");
    return null;
  }
  log.debug("Leaving requestEncryptionKeyHeldFor().");
  return { privateKey: crypto.privateKeyFrom(member.privateKeyPem),
           publicJwk: member.publicJwk };
}

// ---------------------------------------------------------------------------
// THE REFRESH-TOKEN ENCRYPTION KEYS SOME PROCESS ALREADY MADE FOR THIS REALM,
// deserialised, or null. It READS and never makes —
// `requestEncryptionKeyHeldFor()` above, for the same backfill, in the same
// order: stored, then shared.
// ---------------------------------------------------------------------------
/**
 * Returns the refresh-token encryption keys some process already made for a
 * realm, stored first and then shared. It reads and never makes.
 *
 * @param realmId - the realm
 * @returns the keys, or null
 */
function refreshTokenKeysHeldFor(realmId) {
  log.debug("Entering refreshTokenKeysHeldFor().");
  const id = String(realmId || '');
  const fromStore = storedFor(id);
  const blob = (fromStore && fromStore.refreshTokenEncKeys)
    ? fromStore
    : shared.get(id);
  log.debug("Leaving refreshTokenKeysHeldFor().");
  return deserialiseRefreshTokenKeys(blob && blob.refreshTokenEncKeys);
}

// ---------------------------------------------------------------------------
// THE REQUEST OBJECT ENCRYPTION KEYS SOME PROCESS ALREADY MADE FOR THIS REALM,
// deserialised, or null — `refreshTokenKeysHeldFor()` for the other member, in
// the same order: stored, then shared. It READS and never makes.
// ---------------------------------------------------------------------------
/**
 * Returns the request object encryption keys some process already made for a
 * realm, stored first and then shared. It reads and never makes.
 *
 * @param realmId - the realm
 * @returns the keys, or null
 */
function requestObjectKeysHeldFor(realmId) {
  log.debug("Entering requestObjectKeysHeldFor().");
  const id = String(realmId || '');
  const fromStore = storedFor(id);
  const blob = (fromStore && fromStore.requestObjectEncKeys)
    ? fromStore
    : shared.get(id);
  log.debug("Leaving requestObjectKeysHeldFor().");
  return deserialiseRequestObjectKeys(blob && blob.requestObjectEncKeys);
}

// The KEM decryption keys some process of this service already made for this
// realm (#82), or null — `requestObjectKeysHeldFor()`'s question, for
// `helpers.js`'s kemEncryptionKeysFor(). It READS and never makes.
/**
 * The KEM decryption keys some process already made for a realm (#82);
 * it reads and never makes.
 *
 * @param realmId - the realm
 * @returns `[{ alg, privateJwk, publicJwk }]`, or null
 */
function kemEncKeysHeldFor(realmId) {
  log.debug("Entering kemEncKeysHeldFor().");
  const id = String(realmId || '');
  const fromStore = storedFor(id);
  const blob = (fromStore && (fromStore.kemEncKeys || []).length)
    ? fromStore
    : shared.get(id);
  log.debug("Leaving kemEncKeysHeldFor().");
  return deserialiseKemEncKeys(blob && blob.kemEncKeys);
}

// The VC-API keys some process of this service already made for this realm
// (#598), or null — `browserDeviceKeysHeldFor()`'s question, for
// `helpers.js`'s vcApiKeysFor() backfill.
/**
 * Returns the VC-API keys some process already made for a realm, stored first
 * and then shared.
 *
 * @param realmId - the realm
 * @returns the keys, or null
 */
function vcApiKeysHeldFor(realmId) {
  log.debug("Entering vcApiKeysHeldFor().");
  const id = String(realmId || '');
  const fromStore = storedFor(id);
  const blob = (fromStore && fromStore.vcApiKeys)
    ? fromStore
    : shared.get(id);
  log.debug("Leaving vcApiKeysHeldFor().");
  return deserialiseVcApiKeys(blob && blob.vcApiKeys);
}

// The browser device keys some process of this service already made for this
// realm (#265), or null — `requestObjectKeysHeldFor()`'s question, for
// `helpers.js`'s browserDeviceKeysFor() backfill.
/**
 * Returns the browser device keys some process already made for a realm,
 * stored first and then shared.
 *
 * @param realmId - the realm
 * @returns the keys, or null
 */
function browserDeviceKeysHeldFor(realmId) {
  log.debug("Entering browserDeviceKeysHeldFor().");
  const id = String(realmId || '');
  const fromStore = storedFor(id);
  const blob = (fromStore && fromStore.browserDeviceKeys)
    ? fromStore
    : shared.get(id);
  log.debug("Leaving browserDeviceKeysHeldFor().");
  return deserialiseBrowserDeviceKeys(blob && blob.browserDeviceKeys);
}

// The XML signing key some process of this service already made for this
// realm (2026-09-22, #42), or null — `requestObjectKeysHeldFor()`'s question,
// for `helpers.js`'s xmlKeyFor() backfill.
/**
 * Returns the XML signing key some process already made for a realm, stored
 * first and then shared.
 *
 * @param realmId - the realm
 * @returns the key, or null
 */
function xmlKeyHeldFor(realmId) {
  log.debug("Entering xmlKeyHeldFor().");
  const id = String(realmId || '');
  const fromStore = storedFor(id);
  const blob = (fromStore && fromStore.xmlKey) ? fromStore : shared.get(id);
  log.debug("Leaving xmlKeyHeldFor().");
  return deserialiseXmlKey(blob && blob.xmlKey);
}

// The BBS key some process of this service already made for this realm
// (2026-09-22, #49 P5), or null — `xmlKeyHeldFor()`'s question, for
// `helpers.js`'s bbsKeyPair() backfill.
/**
 * Returns the BBS key some process already made for a realm, stored first and
 * then shared.
 *
 * @param realmId - the realm
 * @returns the key, or null
 */
function bbsKeyHeldFor(realmId) {
  log.debug("Entering bbsKeyHeldFor().");
  const id = String(realmId || '');
  const fromStore = storedFor(id);
  const blob = (fromStore && fromStore.bbsKey) ? fromStore : shared.get(id);
  log.debug("Leaving bbsKeyHeldFor().");
  return deserialiseBbsKey(blob && blob.bbsKey);
}

// The realm's signer-group keys (#68), from the store or a sibling, PUBLIC
// halves only: `{ group, slot, alg, kind, pairedSlot, publicJwk }`. The
// private halves are `privateMaterialFor().groups`, by kid, on the residency
// timer — `helpers.js`'s lazy set reads them through a getter.
/**
 * Returns a realm's signer-group keys from the store or a sibling, public
 * halves only.
 *
 * @param realmId - the realm
 * @returns `{ group, slot, alg, kind, pairedSlot, publicJwk }` per member, or
 * null
 */
function signerGroupsHeldFor(realmId) {
  log.debug("Entering signerGroupsHeldFor().");
  const id = String(realmId || '');
  const fromStore = storedFor(id);
  const blob = (fromStore && (fromStore.signerGroups || []).length)
    ? fromStore : shared.get(id);
  const rows = (blob && blob.signerGroups) || [];
  log.debug("Leaving signerGroupsHeldFor(). " + rows.length + ".");
  return rows.length ? rows.map(function (one) {
    return { group: one.group, slot: one.slot, alg: one.alg, kind: one.kind,
             pairedSlot: one.pairedSlot || null, publicJwk: one.publicJwk };
  }) : null;
}

// ---------------------------------------------------------------------------
// THE REALM'S CREDENTIAL SIGNERS (#1880), from the store or a sibling, PUBLIC
// halves only — `signerGroupsHeldFor()`'s question for the list
// `common/credential_signer.js` keeps: one key per key family, made the first
// time a credential is signed with that family. The private halves are
// `privateMaterialFor().credential`, by kid, on the residency timer.
// ---------------------------------------------------------------------------
/**
 * Returns a realm's credential-signing keys from the store or a sibling,
 * public halves only.
 *
 * @param realmId - the realm
 * @returns `{ group, slot, alg, kind, publicJwk }` per key, or null
 */
function credentialSignersHeldFor(realmId) {
  log.debug("Entering credentialSignersHeldFor().");
  const id = String(realmId || '');
  const fromStore = storedFor(id);
  const fromShared = shared.get(id);
  // THE UNION, BY SLOT, the stored key winning: a key family made by a
  // sibling and not yet written down is still one this realm signs with.
  const rows = [];
  [fromStore, fromShared].forEach(function (blob) {
    ((blob && blob.credentialSigners) || []).forEach(function (one) {
      const known = rows.some(function (have) {
        return have.slot === one.slot;
      });
      if (!known) {
        const view = { group: one.group, slot: one.slot, alg: one.alg,
                       kind: one.kind, pairedSlot: null,
                       publicJwk: one.publicJwk };
        // The IACA and the document signer (#1862) are public
        // certificates. A JOSE row has no certPem, and the view does
        // not grow a field it did not have.
        if (one.certPem) {
          view.certPem = one.certPem;
        }
        rows.push(view);
      }
    });
  });
  log.debug("Leaving credentialSignersHeldFor(). " + rows.length + ".");
  return rows.length ? rows : null;
}

// The private half of one credential signer (#1880), by kid: the stored
// material's, on its residency timer, and otherwise the shared blob's — in a
// service that persists nothing, a key a sibling made reaches this process
// only through the sibling channel. Null where neither holds it.
/**
 * Returns the private half of one of a realm's credential signers.
 *
 * @param realmId - the realm
 * @param kid - the signer's `kid`
 * @returns the private key (a KeyObject, or raw bytes for a post-quantum
 *   key), or null
 */
function credentialSignerPrivateFor(realmId, kid) {
  log.debug("Entering credentialSignerPrivateFor().");
  const id = String(realmId || '');
  const held = privateMaterialFor(id);
  if (held && held.credential && held.credential.has(kid)) {
    log.debug("Leaving credentialSignerPrivateFor(). Stored.");
    return held.credential.get(kid);
  }
  const blob = shared.get(id);
  const row = ((blob && blob.credentialSigners) || []).filter(function (one) {
    return one && one.publicJwk && one.publicJwk.kid === kid;
  })[0];
  const parsed = row ? (deserialiseSignerGroups([row]) || [])[0] : null;
  log.debug("Leaving credentialSignerPrivateFor(). " +
            (parsed ? 'Shared.' : 'None.'));
  return parsed ? parsed.privateKey : null;
}

// ---------------------------------------------------------------------------
// JOIN CREDENTIAL SIGNERS TO A REALM'S SET — shared and stored, the signer
// groups' rule below applied to the rows a mint just made.
//
// The mdoc authority kept its IACA and document signers with
// `remember(keys)` and `publishShared(keys)`: the whole set as this process
// sees it. Where that view lagged the held copy — a `next` generation
// `signing.rotate` minted just after the realm was created, or a member a
// sibling added — `publishShared()` refused it as no enrichment, said
// nothing, and the siblings never heard of the new rows; the store, offered
// the older generation, refused it too. A wallet's presentation answered by
// another worker 130 ms after the issuance was then checked against anchors
// without the ML-DSA-87 IACA and refused "does not chain to
// oid4vp.mdocTrustAnchors" (the single-node and mariadb runs of
// tests/protocol/sts_oid4vp_mdoc_pq.js). So a whole-set offer is still made
// first, and where it is refused the HELD blob plus these rows is offered
// instead — to the sibling channel and to the store alike, as
// `joinSignerGroups()` does — the rows replacing the held ones of the same
// slots, which is what the minting caller decided. The store's own merge
// (`decideKeys()`) still keeps a slot it holds.
// ---------------------------------------------------------------------------
/**
 * Joins the credential-signer rows of `slots` to a realm's held key set,
 * shared and stored, offering the whole set first and the held blob plus the
 * rows where the whole set is refused.
 *
 * @param realmId - the realm
 * @param keys - the key set carrying the rows in `credentialSigners`
 * @param slots - the slots just made
 * @returns true when the rows were shared
 */
function joinCredentialSigners(realmId, keys, slots) {
  log.debug("Entering joinCredentialSigners(). realm=" + realmId);
  const id = String(realmId || '');
  const wanted = [].concat(slots || []).map(String);
  const rows = serialiseSignerGroups(((keys && keys.credentialSigners) || [])
    .filter(function (one) {
      return one && wanted.indexOf(String(one.slot)) >= 0;
    })) || [];
  if (!rows.length) {
    log.debug("Leaving joinCredentialSigners(). Nothing to join.");
    return false;
  }
  const withRows = function withRows(blob) {
    log.debug("Entering withRows().");
    const kept = ((blob && blob.credentialSigners) || [])
      .filter(function (one) {
        return one && wanted.indexOf(String(one.slot)) < 0;
      });
    log.debug("Leaving withRows().");
    return Object.assign({}, blob, { credentialSigners: kept.concat(rows) });
  };
  if (publishShared(id, keys) !== false) {
    remember(id, keys);
    log.debug("Leaving joinCredentialSigners(). The whole set.");
    return true;
  }
  const held = shared.get(id);
  if (!held) {
    log.debug("Leaving joinCredentialSigners(). Not shareable.");
    return false;
  }
  const candidate = withRows(held);
  shared.set(id, candidate);
  if (publisher) {
    publisher(id, candidate);
  }
  if (persists() && store && kek) {
    const base = storedFor(id);
    hold(id, base ? withRows(base) : candidate, 'credential signers joined');
  }
  log.info('keystore: the "' + id + '" realm\'s key set as this process ' +
           'saw it was behind the one held, so its ' + rows.length +
           ' new credential signer(s) (' + wanted.join(', ') + ') were ' +
           'joined to the held set and offered on.');
  log.debug("Leaving joinCredentialSigners(). Joined to the held set.");
  return true;
}

// ---------------------------------------------------------------------------
// JOIN THE SIGNER GROUPS TO A REALM'S SET — shared and stored (#68).
//
// `publishShared()` treats an offer as an ENRICHMENT only when it is the same
// set, at the same generation, carrying at least every member the held copy
// carries. A request worker's own view of a set can lag the held one — in
// product mode `signing.rotate` mints `next` generations just after a realm
// is created, and siblings add members — and then its whole-set offer is
// refused and the groups it just made stay in that worker alone: the
// single-node run of tests/protocol/sts_signer_groups.js served a JWKS with
// none of them for three minutes. So what is offered here is the HELD blob
// plus the groups, to the sibling channel and to the store alike; nothing
// else about the set is this process's to assert. First generator still
// wins: a held copy that already carries groups answers false, and the
// caller certifies nothing.
// ---------------------------------------------------------------------------
/**
 * Adds signer groups to a realm's held key set, shared and stored, offering the
 * held blob plus the groups.
 *
 * First generator wins: a held set that already carries groups answers false.
 *
 * @param realmId - the realm
 * @param keys - the key set carrying `signerGroups`
 * @returns true when the groups were joined
 */
function joinSignerGroups(realmId, keys) {
  log.debug("Entering joinSignerGroups(). realm=" + realmId);
  const id = String(realmId || '');
  const rows = serialiseSignerGroups(keys && keys.signerGroups);
  if (!rows) {
    log.debug("Leaving joinSignerGroups(). Nothing to join.");
    return false;
  }
  const held = shared.get(id);
  let took;
  if (!held) {
    took = publishShared(id, keys);
  } else if ((held.signerGroups || []).length) {
    took = false;
  } else {
    const candidate = Object.assign({}, held, { signerGroups: rows });
    shared.set(id, candidate);
    if (publisher) {
      publisher(id, candidate);
    }
    took = true;
  }
  if (took !== false && persists() && store && kek) {
    const base = storedFor(id);
    if (!(base && (base.signerGroups || []).length)) {
      hold(id, base ? Object.assign({}, base, { signerGroups: rows })
                    : serialise(keys), 'signer groups joined');
    }
  }
  log.debug("Leaving joinSignerGroups(). took=" + took);
  return took;
}

// The raw blob a realm is held under, for request_pool.js's enrichment test.// The raw blob a realm is held under, for request_pool.js's enrichment test.
// `sharedFor()` deserialises; this is the stored form, which is what has to be
// compared and rebroadcast.
/**
 * Returns the raw blob a realm's shared key set is held under.
 *
 * @param realmId - the realm
 * @returns the blob, or null
 */
function sharedBlobFor(realmId) {
  log.debug("Entering sharedBlobFor().");
  log.debug("Leaving sharedBlobFor().");
  return shared.get(String(realmId || '')) || null;
}

// Every realm this process holds keys for, for the fork-time seed.
/**
 * Lists every realm's shared key set this process holds, for the fork-time
 * seed.
 *
 * @returns `{ realm, blob }` per realm
 */
function sharedAll() {
  log.debug("Entering sharedAll().");
  const out = [];
  shared.forEach(function (blob, id) { out.push({ realm: id, blob: blob }); });
  log.debug("Leaving sharedAll().");
  return out;
}

// ---------------------------------------------------------------------------
// THE STORED MATERIAL FOR A REALM, DECRYPTED, OR NULL.
//
// Synchronous — see the header; it is reached through a property read and
// cannot await. Every call ARMS THE PURGE, which is what makes `timed` an idle
// timeout: the clock restarts on use rather than on decrypt.
//
// A caller must not hold what this returns across a turn of the event loop. The
// two that matter — `helpers.js`'s key set and `privateMaterialFor()` below —
// both copy the PUBLIC half out and re-ask for the private half every time,
// which is the whole arrangement.
// ---------------------------------------------------------------------------
/**
 * Returns a realm's stored key material, decrypted, and arms the plaintext
 * purge.
 *
 * Synchronous; a caller must not hold the answer across a turn of the event
 * loop.
 *
 * @param realmId - the realm
 * @returns the decrypted blob, or null when nothing is persisted or stored
 */
function storedFor(realmId) {
  log.debug("Entering storedFor().");
  if (!persists()) {
    log.debug("Leaving storedFor().");
    return null;
  }
  const id = String(realmId || '');
  const entry = material.get(id);
  if (!entry) {
    log.debug("Leaving storedFor().");
    return null;
  }
  if (!kek) {
    // Not an assertion about the caller: `start()` refuses to finish without a
    // KEK, so reaching here means somebody called `reset()` and did not start
    // again — which is a test, and a null answer sends `helpers.js` down the
    // generate path rather than throwing out of a property read.
    log.error(errorCodes.tag('STS-KEYS-0032') +
              'keystore: the "' + id + '" realm\'s key material is held ' +
              'encrypted and there is no key-encryption key to open it with. ' +
              'A new signing key will be generated, and every token issued ' +
              'under the stored one stops verifying.');
    log.debug("Leaving storedFor().");
    return null;
  }
  let buffer;
  try {
    buffer = Buffer.from(openRow(entry.cipher, 'signing-keys'), 'utf8');
  } catch (e) {
    // The wrong KEK cannot be the cause here — `start()` decrypted this very
    // record — so this is corruption or a bug, and it is louder for that.
    log.error(errorCodes.tag('STS-KEYS-0033') +
              'keystore: the "' + id + '" realm\'s key material decrypted at ' +
              'startup and does NOT decrypt now: ' + e.message);
    log.debug("Leaving storedFor().");
    return null;
  }
  // **THE BLOB IS NOT KEPT (ASVS 11.7.2, 2026-11-30).** It is the
  // serialised set, every private key in it a PEM or base64 STRING, and a
  // string cannot be wiped — so until this date the strings sat on the entry
  // for the whole retention window beside the KeyObjects parsed from them.
  // Now the decrypted Buffer is zeroed at once, the blob goes to the caller
  // (who may not hold it across a turn, as before) and nothing here keeps
  // it: what is kept for the window is `privateMaterialFor()`'s parsed
  // record, KeyObjects and the raw bytes a library needs, which `purgeFor()`
  // zeroes. A caller asking again pays a decrypt, which only the rare paths
  // do — building a key set, a backfill — since signing reads the parsed
  // record.
  let blob = null;
  try {
    blob = JSON.parse(buffer.toString('utf8'));
  } finally {
    buffer.fill(0);
  }
  log.debug('storedFor(): the "' + id +
            '" realm\'s signing key was decrypted, and not kept.');
  log.debug("Leaving storedFor().");
  return blob;
}

// ---------------------------------------------------------------------------
// THE SAME MATERIAL WITH THE PRIVATE HALVES ALREADY PARSED, and it is here for
// speed rather than tidiness — the same argument `helpers.js` makes beside
// `STS.privateKey`, which measured the PEM-to-KeyObject parse at 21% of this
// service's non-idle CPU.
//
// It is cached ON THE ENTRY and purged BY THE SAME TIMER as the plaintext, so
// the parsed key can never outlive the string it was parsed from. That is the
// property to preserve if any of this is reworked: a KeyObject cache with a
// lifetime of its own would make the purge above cosmetic.
//
// Under `per-use` this parses on every signature, which is the cost the word
// names. Under `timed` a realm signing steadily parses once.
// ---------------------------------------------------------------------------
/**
 * Returns a realm's stored material with the private halves already parsed,
 * cached on the entry and purged by the same timer as the plaintext.
 *
 * @param realmId - the realm
 * @returns the parsed private keys, or null
 */
function privateMaterialFor(realmId) {
  log.debug("Entering privateMaterialFor().");
  const id = String(realmId || '');
  const held = persists() ? material.get(id) : null;
  if (held && held.parsed) {
    plaintextCount.hit();
    armPurge(id);
    log.debug("Leaving privateMaterialFor(). Held.");
    return held.parsed;
  }
  const blob = storedFor(id);
  if (!blob) {
    log.debug("Leaving privateMaterialFor().");
    return null;
  }
  plaintextCount.miss();
  const entry = material.get(id);
  const parsed = {
    privateKey: crypto.privateKeyFrom(blob.privateKeyPem),
    extra: new Map(),
    // ---------------------------------------------------------------------
    // **THE POST-QUANTUM SET, WHICH THIS FUNCTION DID NOT CARRY UNTIL
    // 2026-09-12 AND `lazyKeySet()` THEREFORE COULD NOT RESTORE.**
    //
    // `serialise()` has written these since 2026-09-07 and `deserialise()`
    // has read them back — and the RESTORED path threw them away, because
    // `helpers.js`'s `lazyKeySet()` had nowhere to get them from. So a
    // process that built its key set from the STORE generated eleven
    // post-quantum keys of its own and published them; the sibling channel
    // refused the offer (another process had got there first) and it kept
    // them anyway.
    //
    // **MEASURED IN A DISPATCHED STACK**: three workers, three different
    // ML-DSA and SLH-DSA kids for the default realm, so a UserInfo response
    // signed by one could not be verified against the JWKS served by another
    // — `No key in the set has kid "sts-slh-dsa-shake-128s-…"`. It is
    // the same defect `publishShared()`'s enrichment branch was written for,
    // arriving by the one door that branch cannot see.
    //
    // They are RAW BYTES rather than KeyObjects — `pq_jose.js` signs with the
    // bytes — so there is nothing to parse, and they live here rather than on
    // the key set for the residency reason every other private key here does:
    // this record is purged on the same timer.
    // ---------------------------------------------------------------------
    // **DECODED HERE, AND THE FIRST VERSION OF THIS LINE DID NOT.**
    // `storedFor()` hands back the SERIALISED blob — `deserialise()` is a
    // different door — so a post-quantum private key is 44 characters of
    // base64 at this point and 32 bytes after it. Handing the string on
    // reached `pq_jose.js` as *an ML-DSA "priv" is the 32-byte seed of RFC
    // 9964 section 3.2; this one is 44 bytes*, which is the encoding trap
    // this file's own header records having been caught by twice.
    pq: (blob.pqKeys || []).length
      ? blob.pqKeys.map(function (one) {
          return {
            alg: one.alg,
            privateKey: pqPrivateIn(one.privateKey),
            publicJwk: one.publicJwk
          };
        })
      : null,
    // THE OPENID4VCI REQUEST-ENCRYPTION KEY, parsed and purged on the same
    // timer as everything else on this record — the line `pq` above had to be
    // added for the post-quantum half, added here on the day the key joined
    // the set rather than a day later. `helpers.js`'s lazy key set reads it
    // through a getter; the PUBLIC JWK is kept on the set and never comes
    // through here, so publishing the issuer metadata decrypts nothing.
    vci: (blob.vciRequestEncKey && blob.vciRequestEncKey.privateKeyPem)
      ? crypto.privateKeyFrom(blob.vciRequestEncKey.privateKeyPem)
      : null,
    // THE REFRESH-TOKEN ENCRYPTION KEYS — both private keys AND the secret,
    // parsed and purged on this record's timer. The secret is private material
    // exactly as a private key is: anybody holding it opens every refresh token
    // encrypted under a symmetric algorithm.
    rt: deserialiseRefreshTokenKeys(blob.refreshTokenEncKeys),
    // THE REQUEST OBJECT ENCRYPTION KEYS — both private keys, parsed and
    // purged on this record's timer. The public halves stay on the set.
    ro: deserialiseRequestObjectKeys(blob.requestObjectEncKeys),
    // THE BROWSER DEVICE KEYS (#265), both private halves, on this timer too.
    bd: deserialiseBrowserDeviceKeys(blob.browserDeviceKeys),
    // THE VC-API KEYS (#598), the three private halves, on this timer too.
    vc: deserialiseVcApiKeys(blob.vcApiKeys),
    // THE KEM DECRYPTION KEYS (#82), private JWKs by kid, on this timer too.
    kem: new Map((deserialiseKemEncKeys(blob.kemEncKeys) || []).map(
      function (one) {
        return [one.publicJwk.kid, one.privateJwk];
      })),
    // THE XML SIGNING KEY AND EVERY STANDBY KEY (2026-09-22, #42), parsed and
    // purged on this record's timer like the rest. A standby key is keyed by
    // its kid: a `next` key signs nothing until it is promoted, and a retired
    // one only decrypts.
    xml: deserialiseXmlKey(blob.xmlKey),
    bbs: deserialiseBbsKey(blob.bbsKey),
    // THE SIGNER GROUPS' PRIVATE HALVES (#68), by kid, on this record's
    // timer like every other private key here.
    groups: new Map(),
    // THE CREDENTIAL SIGNERS' PRIVATE HALVES (#1880), by kid, the same.
    credential: new Map(),
    standby: new Map()
  };
  (deserialiseSignerGroups(blob.signerGroups) || []).forEach(
    function (one) {
      parsed.groups.set(one.publicJwk && one.publicJwk.kid, one.privateKey);
    });
  (deserialiseSignerGroups(blob.credentialSigners) || []).forEach(
    function (one) {
      parsed.credential.set(one.publicJwk && one.publicJwk.kid,
                            one.privateKey);
    });
  ((blob.generations && blob.generations.standby) || []).forEach(
    function (row) {
      parsed.standby.set(row.kid, deserialiseStandbyEntry(row));
    });
  // And the retired request-decryption keys (#2220), by kid.
  parsed.retiredEnc = new Map();
  ((blob.generations && blob.generations.retiredEnc) || []).forEach(
    function (row) {
      parsed.retiredEnc.set(row.kid, deserialiseRetiredEncKeys(row));
    });
  parsed.retiredRefresh = new Map();
  ((blob.generations && blob.generations.retiredRefresh) || []).forEach(
    function (row) {
      parsed.retiredRefresh.set(row.kid,
                                deserialiseRefreshTokenKeys(row.keys));
    });
  (blob.extraKeys || []).forEach(function (one) {
    parsed.extra.set(one.publicJwk && one.publicJwk.kid,
                     crypto.privateKeyFrom(one.privateKeyPem));
  });
  // THE PEM IS MADE AT EACH READ FROM THE KeyObject (ASVS 11.7.2) and never
  // kept here: node-forge's XML signer is the reader that needs one.
  pemOnRead(parsed, blob.privateKeyPem);
  entry.parsed = parsed;
  armPurge(id);
  log.debug('privateMaterialFor(): the "' + id + '" realm\'s ' +
            (parsed.extra.size + 1) + ' private key(s) were parsed.');
  log.debug("Leaving privateMaterialFor().");
  return parsed;
}

// One sentence naming the policy in force, used by the startup line, the
// report and the console so that three surfaces cannot describe it differently.
/**
 * Describes the plaintext retention policy in force in one sentence, for the
 * startup line, the report and the console.
 *
 * @returns the sentence
 */
function retentionSentence() {
  log.debug("Entering retentionSentence().");
  const policy = retention();
  if (policy === 'resident') {
    log.debug("Leaving retentionSentence().");
    return 'keys.plaintextRetention is "resident", so a decrypted key is ' +
           'kept for the life of the process — which is what this service ' +
           'did before the setting existed';
  }
  if (policy === 'per-use' || plaintextTtlMs() === 0) {
    log.debug("Leaving retentionSentence().");
    return 'keys.plaintextRetention is "' + policy + '", so a decrypted key ' +
           'is dropped at the end of the turn of the event loop that needed it';
  }
  log.debug("Leaving retentionSentence().");
  return 'keys.plaintextRetention is "timed", so a decrypted key is dropped ' +
         'after ' + (plaintextTtlMs() / 1000) + 's unused';
}

// Remember and write. The write is asynchronous and NOT awaited by the caller,
// which is `helpers.js` building a key set inside a property read; a failure is
// logged loudly rather than thrown, because throwing out of a getter would take
// down the request that happened to be first.
/**
 * Holds a realm's newly built key set and writes it to the store, without
 * waiting for the write.
 *
 * A failed write is logged rather than thrown. Does nothing when keys are not
 * persisted.
 *
 * @param realmId - the realm
 * @param keys - the key set
 */
function remember(realmId, keys) {
  log.debug('Entering remember(). realm=' + realmId);
  if (!persists()) {
    log.debug('Leaving remember(). Not persisting.');
    return;
  }
  const id = String(realmId || '');
  const blob = serialise(keys);
  if (!store || !kek) {
    log.error(errorCodes.tag('STS-KEYS-0034') +
              'keystore: the "' + id + '" realm\'s signing keys were ' +
              'generated and CANNOT BE WRITTEN — ' +
              (!store ? 'no persistence store is open'
                      : 'no key-encryption key was read') + '. They will be ' +
              'different after the next restart, and every token issued with ' +
              'them will stop verifying.');
    log.debug('Leaving remember(). Nowhere to write.');
    return;
  }
  // ---------------------------------------------------------------------
  // **ENCRYPTED HERE AND NOT INSIDE THE WRITE**, which is what changed on
  // 2026-09-06. The ciphertext is now what this process HOLDS as well as what
  // it stores, so it has to exist synchronously — and doing it once means the
  // bytes in memory and the bytes in the store are the same bytes rather than
  // two encryptions of one blob under two per-record subkeys.
  //
  // The freshly generated plaintext is put in `plain` and the purge is armed
  // exactly as a decrypt would arm it. It is NOT dropped on the spot: the
  // caller is `helpers.js` in the middle of building a key set and is about to
  // read it, and purging under that would decrypt the record we just made.
  // ---------------------------------------------------------------------
  hold(id, blob, 'generated');
  log.debug('Leaving remember(). Queued a write.');
}

// ---------------------------------------------------------------------------
// A NEWER GENERATION OF A REALM'S KEY SET (2026-09-22, #42): what a rotation
// hands over once it has promoted a key or minted a `next` one. It is the one
// door by which a realm's keys change while they are in use, and it reaches
// every place a copy lives, in the order `adoptShared()` argues:
//
//   * the SHARED blob, which is also what a development-mode process rebuilds
//     from — there it is the only copy there is;
//   * the STORED material, sealed and written, where this service persists —
//     the store's merge takes it when `supersedes()` says this generation is
//     a rotation of the set in the row (`decideKeys()`), and every other
//     node adopts the row;
//   * the CACHED set `helpers.js` signs with (the adopt listener), so the next
//     read rebuilds from the blob above;
//   * every other process of this node, through the key channel, marked
//     CONFIRMED so the front process adopts it rather than arbitrating it.
//
// Refused — `{ ok: false, reason: 'not-newer' }` — for a blob whose generation
// is not above the one held: a rotation that lost to another node's is not
// applied over it. Never throws.
// ---------------------------------------------------------------------------
/**
 * Installs a newer generation of a realm's key set everywhere a copy lives: the
 * shared blob, the store, the signing cache and the other processes.
 *
 * Refused when its generation is not above the one held. Never throws.
 *
 * @param realmId - the realm
 * @param keys - the new key set
 * @param why - the reason, for the log
 * @returns `{ ok, generation }`, or `{ ok: false, reason }`
 */
function replaceKeySet(realmId, keys, why) {
  log.debug("Entering replaceKeySet(). realm=" + realmId);
  const id = String(realmId || '');
  let blob;
  try {
    blob = serialise(keys);
  } catch (e) {
    log.error(errorCodes.tag('STS-KEYS-0031') + 'keystore: the "' + id +
              '" realm\'s new key generation could not be serialised: ' +
              e.message + '. Nothing was changed.');
    log.debug("Leaving replaceKeySet(). Unserialisable.");
    return { ok: false, reason: 'serialise', why: e.message };
  }
  let held = shared.get(id) || null;
  if (!held && material.has(id) && kek) {
    try {
      const entry = material.get(id);
      held = entry.plain || openBlob(entry.cipher, 'signing-keys');
    } catch (e) {
      log.debug("Caught in replaceKeySet(): " + ((e && e.message) || e));
      held = null;
    }
  }
  if (held && generationOf(held) >= generationOf(blob)) {
    log.debug("Leaving replaceKeySet(). Not newer.");
    return { ok: false, reason: 'not-newer', held: generationOf(held),
             offered: generationOf(blob) };
  }
  shared.set(id, blob);
  if (persists() && store && kek) {
    hold(id, blob, why || 'rotated');
  }
  if (adoptListener) {
    try {
      adoptListener(id);
    } catch (e) {
      log.error(errorCodes.tag('STS-KEYS-0030') + 'keystore: the "' + id +
                '" realm\'s cached key set could not be dropped after a ' +
                'rotation: ' + e.message + '. This process is still signing ' +
                'with the previous generation.');
    }
  }
  if (publisher) {
    publisher(id, blob, { confirmed: true });
  }
  log.info('keystore: the "' + (id || 'default') + '" realm\'s signing keys ' +
           'moved to generation ' + generationOf(blob) + ' (' +
           (why || 'rotated') + ').');
  log.debug("Leaving replaceKeySet().");
  return { ok: true, generation: generationOf(blob) };
}

// ---------------------------------------------------------------------------
// A NEW GENERATION THE STORE DECIDES BEFORE ANY PROCESS USES IT (#1392).
//
// `replaceKeySet()` installs a generation here, publishes it to this node's
// processes and only then queues the row's merge. Two nodes minting the next
// key of one set at once each did that: both published a next key of their
// own, and each certified it, until the merge told the loser to adopt the
// winner's — whose next key is another key, so the loser's certificate was
// left issued over a key nobody holds. Here the merge comes FIRST: the
// generation is offered to the store under the row's lock, and this process
// installs whatever the store then holds. The winner installs its own; the
// loser adopts the winner's set and its own keys are never published,
// certified or written. Where the store does not arbitrate (one node) this
// is `replaceKeySet()`.
// ---------------------------------------------------------------------------
/**
 * Offers a newer generation of a realm's key set to the store, and installs
 * what the store then holds.
 *
 * Where the store does not arbitrate, the same as `replaceKeySet()`.
 *
 * @param realmId - the realm
 * @param keys - the new key set
 * @param why - the reason, for the log
 * @returns a promise of `{ ok, generation }` when this generation was taken,
 *   or `{ ok: false, reason }` (`not-newer`, `lost` with `adopted: true`,
 *   `store`, `serialise`)
 */
async function proposeKeySet(realmId, keys, why) {
  log.debug("Entering proposeKeySet(). realm=" + realmId);
  const id = String(realmId || '');
  if (!arbitrates() && !proposer) {
    log.debug("Leaving proposeKeySet(). This process arbitrates.");
    return replaceKeySet(id, keys, why);
  }
  let blob;
  try {
    blob = serialise(keys);
  } catch (e) {
    log.error(errorCodes.tag('STS-KEYS-0031') + 'keystore: the "' + id +
              '" realm\'s new key generation could not be serialised: ' +
              e.message + '. Nothing was changed.');
    log.debug("Leaving proposeKeySet(). Unserialisable.");
    return { ok: false, reason: 'serialise', why: e.message };
  }
  const held = shared.get(id) || null;
  if (held && generationOf(held) >= generationOf(blob)) {
    log.debug("Leaving proposeKeySet(). Not newer.");
    return { ok: false, reason: 'not-newer', held: generationOf(held),
             offered: generationOf(blob) };
  }
  if (!arbitrates()) {
    log.debug("Leaving proposeKeySet(). Asked of the front process.");
    return proposeToFront(id, blob, why);
  }
  // A write of this realm already queued here lands first, so the merge
  // below is not decided against a row this process is about to change.
  await settle(id);
  // THROUGH THE DATA-KEY ORDERING EVERY KEY-ROW WRITE TAKES (#391): the
  // data-key rows queued here land first and are read again, the row is
  // sealed only then, and a row another node sealed under a data key not
  // held here yet is read again once and retried (`writeAfterDeks()`).
  let decided = null;
  let result = null;
  const offerNow = function (_rowKey, _payload) {
    log.debug("Entering offerNow(). realm=" + id);
    decided = null;
    result = null;
    return Promise.resolve().then(function () {
      const cipher = sealRow(JSON.stringify(blob), 'signing-keys', id);
      return store.mergeKeys(id, cipher, function (current) {
        log.debug("Entering the proposed key-set merge. realm=" + id);
        decided = decideKeys(current ? openBlob(current, 'signing-keys')
                                     : null, blob);
        log.debug("Leaving the proposed key-set merge. " + decided.outcome);
        if (!decided.write) {
          return null;
        }
        return decided.blob === blob
          ? cipher
          : sealRow(JSON.stringify(decided.blob), 'signing-keys', id);
      });
    }).then(function (merged) {
      result = merged;
      log.debug("Leaving offerNow().");
      return { ok: true };
    }, function (e) {
      log.debug("Caught in offerNow(): " + ((e && e.message) || e));
      log.debug("Leaving offerNow(). Refused.");
      return { ok: false, error: (e && e.message) || String(e) };
    });
  };
  const offered = await writeAfterDeks(offerNow, id, null,
                                       { label: 'signing-keys', realm: id });
  if (!offered || offered.ok === false) {
    const why2 = (offered && offered.error) || 'the store did not answer';
    log.error(errorCodes.tag('STS-KEYS-0035') + 'keystore: the "' + id +
              '" realm\'s new key generation could not be offered to the ' +
              'store: ' + why2 + '. Nothing was changed.');
    log.debug("Leaving proposeKeySet(). The store failed.");
    return { ok: false, reason: 'store', why: why2 };
  }
  const stored = result && result.material;
  if (!decided || !stored) {
    // A driver that did not ask, or a row that vanished: nothing this
    // process can reason about, so nothing is installed.
    log.debug("Leaving proposeKeySet(). Undecided.");
    return { ok: false, reason: 'store', why: 'the merge did not decide' };
  }
  // What the store holds is what every node uses, this one included: the
  // generation offered (perhaps joined with members the row already had),
  // or another node's.
  adoptStoredKeys(id, decided.blob, stored, { publish: true });
  if (decided.outcome !== 'won') {
    log.warn('keystore: the "' + id + '" realm\'s new key generation (' +
             (why || 'rotated') + ') lost to one another node wrote first; ' +
             'this process adopted that one, and its own keys were never ' +
             'used.');
    log.debug("Leaving proposeKeySet(). Lost.");
    return { ok: false, reason: 'lost', adopted: true,
             generation: generationOf(decided.blob) };
  }
  log.info('keystore: the "' + (id || 'default') + '" realm\'s signing keys ' +
           'moved to generation ' + generationOf(decided.blob) + ' (' +
           (why || 'rotated') + '), agreed with the store first.');
  log.debug("Leaving proposeKeySet().");
  return { ok: true, generation: generationOf(decided.blob) };
}

// The worker's half of a proposal (#1392's review): the front process
// decides (`arbitrateProposal()`, there) and answers the set it now holds,
// which this process adopts whichever way it went — its own generation,
// perhaps joined with members the front's copy had, or the set that came
// first. Nothing is published from here: the front has already told every
// other process. A front that does not answer is a refusal; nothing is
// installed, and the caller's set is unchanged.
async function proposeToFront(id, blob, why) {
  log.debug("Entering proposeToFront(). realm=" + id);
  let answer = null;
  try {
    answer = await proposer(id, blob);
  } catch (e) {
    log.debug("Caught in proposeToFront(): " + ((e && e.message) || e));
    answer = null;
  }
  if (!answer || !answer.blob) {
    log.error(errorCodes.tag('STS-KEYS-0035') + 'keystore: the "' + id +
              '" realm\'s new key generation (' + (why || 'rotated') +
              ') could not be offered to the front process: ' +
              ((answer && answer.why) || 'no answer') + '. Nothing was ' +
              'changed.');
    log.debug("Leaving proposeToFront(). No answer.");
    return { ok: false, reason: 'store',
             why: (answer && answer.why) || 'no answer' };
  }
  adoptShared(id, answer.blob);
  if (!answer.won) {
    log.warn('keystore: the "' + id + '" realm\'s new key generation (' +
             (why || 'rotated') + ') lost to one another process of this ' +
             'node offered first; this process adopted that one, and its ' +
             'own keys were never used.');
    log.debug("Leaving proposeToFront(). Lost.");
    return { ok: false, reason: 'lost', adopted: true,
             generation: generationOf(answer.blob) };
  }
  log.info('keystore: the "' + (id || 'default') + '" realm\'s signing keys ' +
           'moved to generation ' + generationOf(answer.blob) + ' (' +
           (why || 'rotated') + '), agreed with the front process first.');
  log.debug("Leaving proposeToFront().");
  return { ok: true, generation: generationOf(answer.blob) };
}

// THE FRONT PROCESS'S DECISION ON A PROPOSAL (#1392's review), called by
// `request_pool.js` for a worker's offer. First offer wins: a generation is
// taken only when it is above the one held here AND a rotation of it
// (`supersedes()`) — the rule `strangerGeneration()` applies to a publish —
// so of two workers offering one set's next key, the second is a generation
// that is not above the first's and is told the first's. A taken offer
// keeps what the held set has gained since the worker read it
// (`withHeldMembers()`), and is adopted here before the answer, so a third
// offer is decided against it.
/**
 * Decides a worker's offer of a new key generation against the set this
 * process holds, and adopts it when it is taken.
 *
 * @param realmId - the realm
 * @param blob - the generation offered
 * @returns `{ won, blob }`: the set this process holds after deciding
 */
function arbitrateProposal(realmId, blob) {
  log.debug("Entering arbitrateProposal(). realm=" + realmId);
  const id = String(realmId || '');
  const held = shared.get(id) || null;
  if (!blob) {
    log.debug("Leaving arbitrateProposal(). Nothing offered.");
    return { won: false, blob: held };
  }
  if (held && !(generationOf(blob) > generationOf(held) &&
                supersedes(blob, held))) {
    log.info('keystore: a worker\'s generation ' + generationOf(blob) +
             ' of the "' + (id || 'default') + '" realm\'s key set was ' +
             'refused: this process holds generation ' + generationOf(held) +
             ', offered first, and the worker was told it.');
    log.debug("Leaving arbitrateProposal(). Refused.");
    return { won: false, blob: held };
  }
  const kept = held ? withHeldMembers(blob, held) : blob;
  adoptShared(id, kept);
  log.debug("Leaving arbitrateProposal(). Taken.");
  return { won: true, blob: kept };
}

// The half of `remember()` that takes an ALREADY SERIALISED blob: seal it,
// hold it as this process's material for that realm, and queue the write.
// Split out for `adoptShared()`, which has a blob and must never re-serialise
// a key set it did not build.
function hold(id, blob, why) {
  log.debug('Entering hold(). realm=' + id + ' why=' + why);
  const cipher = sealRow(JSON.stringify(blob), 'signing-keys', id);
  // The timer closes over the realm and drops whatever that realm
  // holds when it fires. This write replaces the entry, so a key
  // decrypted afterwards would go on the old clock (#1392).
  const previous = material.get(id);
  if (previous && previous.timer) {
    clearTimeout(previous.timer);
    previous.timer = null;
  }
  // The blob is NOT kept as `plain` (ASVS 11.7.2): `privateMaterialFor()`
  // decrypts and parses what it needs at first use, as after a restart.
  material.set(id, { cipher: cipher, createdAt: blob.createdAt || Date.now(),
                     plain: null, parsed: null, buffer: null,
                     timer: null, immediate: false });
  armPurge(id);
  // QUEUED PER REALM AND DECIDED BY THE STORE (2026-09-14, #46) — see
  // `writeKeys()` below. It was a bare `saveKeys()` upsert here, and the
  // later of two nodes' upserts won the row while the earlier went on signing.
  queueWrite(id, { cipher: cipher, blob: blob, why: why }, writeKeys);
  log.debug('Leaving hold().');
}

// ---------------------------------------------------------------------------
// ROTATION. Forget a realm's stored keys so the next read generates and stores
// new ones.
//
// **IT IS DESTRUCTIVE AND SAYS SO.** Every token, assertion and signed document
// issued under the old key stops verifying the moment the new one is in use —
// there is no overlap, because this service publishes ONE key per realm per
// algorithm and a JWKS carrying both would need the old private key kept, which
// is the thing rotation is for getting rid of. Overlapping keys are the obvious
// next increment and are named in `mode.js`'s `NOT_YET`.
// ---------------------------------------------------------------------------
/**
 * Forgets a realm's stored keys so the next read generates and stores new ones.
 *
 * Destructive: everything signed under the old keys stops verifying, since
 * there is no overlap.
 *
 * @param realmId - the realm
 * @returns `{ ok, realm }`, or `{ ok: false, errors }`
 */
async function rotate(realmId) {
  log.debug('Entering rotate(). realm=' + realmId);
  const id = String(realmId || '');
  if (!persists()) {
    log.debug('Leaving rotate(). Nothing is stored.');
    return { ok: false, errors: ['Key material is not being persisted, so ' +
                                 'there is nothing to rotate: this service ' +
                                 'already generates a new signing key on ' +
                                 'every start.'] };
  }
  // Purge first, so the timer is cleared: deleting the entry alone would leave
  // a `setTimeout` holding a closure over the id of a realm that no longer has
  // one, which fires harmlessly and is exactly the kind of thing that is read
  // as a leak six months later.
  // A WRITE OF THIS REALM'S KEYS STILL QUEUED WOULD PUT THEM BACK after the
  // delete below (2026-09-14, #46), so it lands first.
  await settle(id);
  purgeFor(id);
  material.delete(id);
  // AND THE SHARED COPY, or rotation hands back the key it just removed. The
  // set is republished by whichever process generates the next one, so this is
  // a removal and not a gap: `tests/keystore.js` asserts the new kid differs
  // from the old, and it did not until this line existed.
  shared.delete(id);
  // AND THE CACHED SET — which nothing dropped until rotation reached other
  // nodes, because the only caller was a console button followed by a
  // restart-shaped test. A node told by the change log that the row is gone
  // drops it the same way (`applyStoredChange()`).
  if (adoptListener) {
    try {
      adoptListener(id);
    } catch (e) {
      log.debug("Caught in rotate(): " + ((e && e.message) || e));
    }
  }
  if (store && typeof store.deleteKeys === 'function') {
    try {
      await store.deleteKeys(id);
    } catch (e) {
      log.error(errorCodes.tag('STS-KEYS-0036') +
                'keystore: the stored keys for "' + id + '" could not be ' +
                'removed: ' + e.message);
      log.debug("Leaving rotate().");
      return { ok: false, errors: ['The stored keys could not be removed: ' +
                                   e.message] };
    }
  }
  log.warn('keystore: the "' + id + '" realm\'s stored signing keys were ' +
           'REMOVED. New ones are generated the next time the realm signs ' +
           'anything, and EVERY TOKEN, ASSERTION AND SIGNED DOCUMENT ISSUED ' +
           'UNDER THE OLD KEY STOPS VERIFYING at that moment. There is no ' +
           'overlap: this service publishes one key per realm per algorithm.');
  log.debug('Leaving rotate(). Removed.');
  return { ok: true, realm: id,
           message: 'The stored signing keys for "' + id + '" were removed. ' +
                    'New ones are generated on next use. Everything signed ' +
                    'with the old key stops verifying.' };
}

// ---------------------------------------------------------------------------
// A REALM THAT IS GONE TAKES ITS SIGNING KEYS WITH IT (2026-09-07).
//
// Until this, removing a realm left BOTH halves behind: the decrypted material
// in this process's `material` Map, with the `plaintextRetention` timer still
// holding a closure over the id of a realm that no longer has one, and the
// encrypted row in the store. Nothing collected either — `deleteKeys()` had
// exactly one caller, `rotate()`, which is an operator pressing a button.
//
// **THE STORED HALF IS THE ONE THAT MATTERED.** A realm id is a name an
// operator chooses, so a realm deleted and then re-created under the same name
// silently INHERITED the old realm's signing keys — and with them the `kid`
// derived from that key material, so a relying party holding a JWKS from the
// first realm would have verified the second one's tokens without noticing
// anything had changed. That is the opposite of what deleting a realm means.
//
// **IT IS DONE HERE RATHER THAN IN THE DRIVER'S removedRealms LOOP**, where
// the directory rows and the minted rows go, for two reasons. This module owns
// the keys — `rotate()` is the same three steps and they belong together — and
// that loop rides on the DIRECTORY diff, so it does not run at all when the
// directory is not being persisted while the keys are. Here it reaches both
// drivers through the same `store` hook and needs neither.
//
// Failures are logged and never thrown: a realm is already gone by the time
// this runs, and taking down a removal that has otherwise succeeded would
// leave the service holding a realm the caller was told was deleted.
// ---------------------------------------------------------------------------
realms.onRemove(function (id, info) {
  const realmId = String(id || '');
  log.debug('Entering the keystore realm purge. realm=' + realmId);
  // The timer first, for the reason rotate() gives: dropping the entry alone
  // would leave a setTimeout holding a closure over a realm that is gone.
  purgeFor(realmId);
  material.delete(realmId);
  // The shared copy goes with it, for rotate()'s reason and one of its own: a
  // realm re-created under the same name must not be handed the keys a sibling
  // process is still holding for the realm that was deleted.
  shared.delete(realmId);
  // AND THE CERTIFICATE AUTHORITY, for the same reason: a realm re-created
  // under the same name must not inherit the last one's CA, or certificates
  // issued to the applications of a realm that is gone would go on chaining.
  pkiHeld.delete(realmId);
  pkiBase.delete(realmId);
  // AND EVERY WRITE OF ITS ROWS NOT YET LANDED (2026-11-18) — its key set,
  // its certificate authority and its data-key rows: queued, running or
  // waiting for a retry, each is sealed under or names a data key the next
  // lines destroy — see `removedRowAt` above. A stamp only where a write is
  // pending, and it goes with the row's last pending write, so a removed
  // realm leaves nothing here.
  const ownRows = [realmId, PKI_ROW_PREFIX + realmId,
                   dekRowKey('service', dekRealm(realmId))];
  if (cellKek) {
    ownRows.push(dekRowKey(ownCellScope(), dekRealm(realmId)));
  }
  ownRows.forEach(function (rowKey) {
    failedWrites.delete(rowKey);
    lastOutcome.delete(rowKey);
    if (writes.has(rowKey)) {
      removedRowAt.set(rowKey, ++writeSeq);
    }
  });
  // AND ITS DATA ENCRYPTION KEYS (#391): a realm re-created under the same
  // name gets keys of its own, and nothing of the last one's opens under them.
  const dekRealmId = dekRealm(realmId);
  dropDeks(function (rec) {
    return rec.realm === dekRealmId;
  });
  if (!store || typeof store.deleteKeys !== 'function') {
    log.debug('Leaving the keystore realm purge. Nothing is stored.');
    return;
  }
  // A REMOVAL ANOTHER PROCESS MADE DELETES NOTHING HERE (#2403's
  // follow-up): that process deleted the rows, and where the id has been
  // defined again since, the rows under it are the new realm's key set,
  // certificate authority and data keys. Deleting them would leave every
  // other process to make keys of its own for the new realm.
  if (info && info.replicated) {
    log.debug('Leaving the keystore realm purge. Removed elsewhere; the ' +
              'store is that process\'s to change.');
    return;
  }
  Promise.resolve().then(function () {
    return store.deleteKeys(realmId);
  }).then(function () {
    return store.deleteKeys(PKI_ROW_PREFIX + realmId);
  }).then(function () {
    return store.deleteKeys(dekRowKey('service', dekRealmId));
  }).then(function () {
    return cellKek ? store.deleteKeys(dekRowKey(ownCellScope(), dekRealmId))
                   : null;
  }).then(function () {
    log.info('keystore: the "' + realmId + '" realm was removed, and its ' +
             'stored signing keys went with it.');
    log.debug('Leaving the keystore realm purge.');
  }).catch(function (e) {
    log.error(errorCodes.tag('STS-KEYS-0037') +
              'keystore: the "' + realmId + '" realm was removed but its ' +
              'stored signing keys could not be: ' + e.message + '. A realm ' +
              'later created under the same name would inherit them.');
  });
});

// ---------------------------------------------------------------------------
// AND A REALM THAT NEVER ARRIVED HERE, WHICH THE STORE NO LONGER LISTS, TAKES
// WHAT THIS PROCESS ADOPTED FOR IT (2026-11-20, #1938).
//
// The purge above runs only where `realms.remove()` runs, which is only where
// the realm was defined. A process that never defined it — the realm was
// created and removed elsewhere between two of its realm reads — still
// adopted its rows (`realms.acceptsRows()` takes a realm that has not
// arrived) and its key set from the key channel (`adoptShared()`), and kept
// them: in run #569 the data keys (#1937, `forgetUnlistedDeks()`) and the
// signing-key set, re-adopted a moment after the removal and held for the
// life of the process — a removed realm's private keys, which a realm later
// created under the same id would have been handed by `sharedFor()`.
//
// Two doors, both the store's answer and neither a timer:
//
//   * the realm's KEY-SET ROW is gone — `applyStoredChange()` (where the
//     store does not arbitrate; where it does, `adoptKeyRow()` always
//     dropped a set whose row went);
//   * the realm is not in `sts_realms` — `realms.forgetUnarrived()`, called
//     by `persistence.js`'s realm applier with what was held before its
//     read, which covers a set adopted after the row's delete, where no
//     change of the row will come again. Its signing-key set, certificate
//     authority and data keys are dropped together.
//
// Memory only, and never a row with a write of this process queued or
// failed: that write decides. Dropping is safe even when wrong: the realm is
// not retired, so its rows are adopted again whenever they are listed, and
// a set is made or adopted again when it is first needed.
// ---------------------------------------------------------------------------
function dropUnarrivedKeySet(id, why) {
  log.debug("Entering dropUnarrivedKeySet(). realm=" + id);
  const had = material.has(id) || shared.has(id);
  purgeFor(id);
  material.delete(id);
  shared.delete(id);
  if (had && adoptListener) {
    try {
      adoptListener(id);
    } catch (e) {
      log.error(errorCodes.tag('STS-KEYS-0200') + 'keystore: the "' + id +
                '" realm, never defined here, had its signing keys dropped (' +
                why + ') and its cached key set could not be: ' +
                ((e && e.message) || e) + '.');
    }
  }
  if (had) {
    log.info('keystore: the "' + id + '" realm was never defined in this ' +
             'process and ' + why + ', so the signing-key set this process ' +
             'adopted for it was dropped.');
  }
  log.debug("Leaving dropUnarrivedKeySet().");
  return had;
}

// The realms not defined here that this process holds a key set, a
// certificate authority or a data key for. For `realms.heldUnarrivedIds()`.
function heldUnarrivedKeyRealms() {
  log.debug("Entering heldUnarrivedKeyRealms().");
  const out = new Set();
  const note = function (rowKey) {
    log.debug("Entering note().");
    const realmId = undefinedRealmOf(rowKey);
    if (realmId) {
      out.add(realmId);
    }
    log.debug("Leaving note().");
  };
  shared.forEach(function (blob, id) {
    note(id);
  });
  material.forEach(function (entry, id) {
    note(id);
  });
  pkiHeld.forEach(function (chain, id) {
    note(PKI_ROW_PREFIX + id);
  });
  pkiBase.forEach(function (cipher, id) {
    note(PKI_ROW_PREFIX + id);
  });
  deks.forEach(function (rec) {
    if (!rec.derived) {
      note(dekRowKey(rec.scope, rec.realm));
    }
  });
  log.debug("Leaving heldUnarrivedKeyRealms(). " + out.size);
  return out;
}

// What `realms.forgetUnarrived()` asks of this module for one realm: every
// part whose row has no write of this process queued or failed.
function forgetUnarrivedKeys(realmId) {
  log.debug("Entering forgetUnarrivedKeys(). realm=" + realmId);
  const id = String(realmId || '');
  if (!undefinedRealmOf(id)) {
    log.debug("Leaving forgetUnarrivedKeys(). Defined here.");
    return;
  }
  const busy = function (rowKey) {
    log.debug("Entering busy().");
    log.debug("Leaving busy().");
    return writes.has(rowKey) || failedWrites.has(rowKey);
  };
  if (!busy(id)) {
    dropUnarrivedKeySet(id, 'the store no longer lists the realm');
  }
  const pkiRow = PKI_ROW_PREFIX + id;
  if (!busy(pkiRow) && (pkiHeld.has(id) || pkiBase.has(id))) {
    pkiHeld.delete(id);
    pkiBase.delete(id);
    log.info('keystore: the "' + id + '" realm was never defined in this ' +
             'process and the store no longer lists it, so the certificate ' +
             'authority this process adopted for it was dropped.');
  }
  const dekRealmId = dekRealm(id);
  const dropped = dropDeks(function (rec) {
    return !rec.derived && rec.realm === dekRealmId &&
           !busy(dekRowKey(rec.scope, rec.realm));
  });
  if (dropped) {
    log.info('keystore: ' + dropped + ' data encryption key(s) of the "' +
             id + '" realm, never defined in this process and no longer ' +
             'listed by the store, were dropped.');
  }
  log.debug("Leaving forgetUnarrivedKeys().");
}

realms.onForget(forgetUnarrivedKeys, heldUnarrivedKeyRealms);

// What the console and the metadata report draw. Says WHERE and never WHAT.
/**
 * Reports where the keys are kept and what is decrypted now, for the console
 * and the metadata report; never the keys themselves.
 *
 * @returns the report
 */
function report() {
  log.debug("Entering report().");
  const on = persists();
  log.debug("Leaving report().");
  return {
    persisting: on,
    source: String(config.value('keys.source') || 'auto'),
    realmsHeld: on ? Array.from(material.keys()) : [],
    // WHAT IS DECRYPTED RIGHT NOW, which is the number this feature exists to
    // keep small and the only way to see from outside that it is working.
    //
    // **`plain` OR `parsed`, AND THE `parsed` HALF IS NOT PEDANTRY.** A parsed
    // `KeyObject` is decrypted key material — it is the thing that actually
    // signs — so a report that counted only the JSON blob would answer "nothing
    // is held" about a process holding every private key node can sign with. It
    // is exactly the state a purge that forgot one of the two fields would
    // leave behind, and it would look like the feature working.
    retention: retention(),
    plaintextTtlS: plaintextTtlMs() / 1000,
    retentionNote: retentionSentence(),
    plaintextHeld: on
      ? Array.from(material.keys()).filter(function (id) {
          const e = material.get(id);
          return !!(e && (e.plain || e.parsed));
        })
      : [],
    kek: secrets.describe(),
    kekRead: !!kek,
    // WHERE THE KEY IS (#391 P3): in a key management service that wraps each
    // data key, or read into this process.
    kekInKms: isRemote(kek),
    kekKms: isRemote(kek) ? { provider: kek.provider, label: kek.label }
                          : null,
    encryption: 'AES-256-GCM under a data encryption key per realm per ' +
                'data class, each wrapped under the key-encryption key (#391)',
    // HOW MANY DATA ENCRYPTION KEYS ARE HELD, and how (#391). Never a key.
    dataKeys: {
      held: deks.size,
      stored: deksStored(),
      derived: dataKeys().filter(function (one) {
        return one.derived;
      }).length
    },
    storeOpen: !!store,
    note: on
      ? 'Signing keys are generated once and read back on every start, so a ' +
        'token issued before a restart still verifies after it.'
      : 'Signing keys are generated on every start and held in memory. A ' +
        'token does not survive a restart, which is what makes this service ' +
        'disposable — and the `kid` is derived from the key material, so two ' +
        'instances can never publish one name over two keys.'
  };
}

// ---------------------------------------------------------------------------
// THE EPHEMERAL KEY-ENCRYPTION KEY: THE THIRD PIECE OF GENERATED MATERIAL THAT
// HAS TO BE THE SAME IN EVERY PROCESS (2026-09-07).
//
// The TLS certificate was shared first, then the signing keys. This is the
// same rule reaching the last thing that stopped a request worker pool from
// working: WHAT THIS SERVICE MINTS.
//
// Sessions, access and ID tokens, refresh tokens, authorization codes and
// revoked jtis live in `sts_minted`, every row sealed under a KEK — and in
// development mode there is no KEK, so `persistence_minted.js` is off and each
// worker keeps its own. A token minted on one worker then introspected on
// another came back INACTIVE, which is most of what a dispatched run measured
// as broken after the signing keys were shared.
//
// **THIS KEY IS GENERATED, NOT READ, AND THAT IS THE WHOLE OF WHY IT IS SAFE.**
// The product-mode KEK comes from outside the database entirely — a mounted
// file or a cloud secret store — precisely so that a dump of the store is not a
// set of live sessions. This one is 32 random bytes made at startup, shared
// over the fork's IPC channel and never written anywhere, so:
//
//   * every process in the run seals and opens the same rows;
//   * the rows are STILL ciphertext at rest, so the trade the schema comment
//     describes is unchanged;
//   * and a RESTART cannot read them, which is exactly what development mode
//     already promises — it persists nothing it minted ACROSS RESTARTS. The
//     rows from a previous run are unreadable by construction rather than by
//     a policy somebody has to remember, and they are purged on the way up.
//
// It is refused in product mode. There the KEK is the operator's and the store
// is meant to outlive the process; quietly substituting a per-run key would
// turn a product deployment's persisted sessions into garbage on restart.
// ---------------------------------------------------------------------------
let ephemeral = false;

/**
 * Installs a per-run key-encryption key shared across the request pool in
 * development, so minted state can be shared between workers.
 *
 * Refused in product mode (STS-KEYS-0038), where the key-encryption key is the
 * operator's.
 *
 * @param hex - the key, in hex
 * @returns true when installed
 */
// ---------------------------------------------------------------------------
// A CELL KEY FOR A PROCESS THAT PERSISTS NOTHING (#98) — the development and
// test counterpart of `useEphemeralKek()`, refused for the same reason when
// the keystore persists: a persisting cell's key is the operator's
// (`keys.cellKekProvider`). An empty value drops it, so the cell tier falls
// back to the service key, which is what `tests/cell_tiers.js` asserts a
// cell-tier row does NOT survive.
// ---------------------------------------------------------------------------
/**
 * Installs a cell key-encryption key in a process that persists nothing.
 *
 * @param hex - the key, or '' to drop the one held
 * @returns true when installed or dropped, false when refused
 */
function useEphemeralCellKek(hex) {
  log.debug("Entering useEphemeralCellKek().");
  if (persists()) {
    log.error(errorCodes.tag('STS-KEYS-0038') +
              'keystore: an ephemeral cell key-encryption key was offered ' +
              'while the keystore persists. Refused.');
    log.debug("Leaving useEphemeralCellKek(). Refused.");
    return false;
  }
  const bytes = crypto.isKeyObject(hex) ? hex : String(hex || '');
  // THE CELL SCOPE'S DATA ENCRYPTION KEYS GO WITH THE KEY THEY CAME FROM
  // (#391): what was sealed in the cell no longer opens without it.
  dropDeks(function (rec) {
    return rec.scope.indexOf('cell.') === 0;
  });
  if (!bytes) {
    cellKek = null;
    log.debug("Leaving useEphemeralCellKek(). Dropped.");
    return true;
  }
  cellKek = heldKek(bytes);
  log.debug("Leaving useEphemeralCellKek().");
  return true;
}

function useEphemeralKek(hex) {
  log.debug("Entering useEphemeralKek().");
  if (persists()) {
    log.error(errorCodes.tag('STS-KEYS-0038') +
              'keystore: an ephemeral key-encryption key was offered while ' +
              'the keystore persists. Refused: in product mode the KEK is ' +
              'the operator\'s and the store outlives this process.');
    log.debug("Leaving useEphemeralKek().");
    return false;
  }
  const bytes = crypto.isKeyObject(hex) ? hex : String(hex || '');
  if (!bytes) {
    log.debug("Leaving useEphemeralKek().");
    return false;
  }
  kek = null;
  // Derived data encryption keys from here on (#391): every thread holding
  // this key derives the same ones.
  durableKek = false;
  dropDeks(function () {
    return true;
  });
  try {
    kek = heldKek(bytes);
  } catch (e) {
    kek = null;
    log.error(errorCodes.tag('STS-KEYS-0039') +
              'keystore: the ephemeral key-encryption key was not usable: ' +
              e.message);
    log.debug("Leaving useEphemeralKek().");
    return false;
  }
  ephemeral = true;
  log.info('keystore: an ephemeral key-encryption key is in use, so every ' +
           'process in this service seals and opens the same minted rows. It ' +
           'is generated per run and never written down, so nothing minted ' +
           'survives a restart — which is what development mode has always ' +
           'promised.');
  log.debug("Leaving useEphemeralKek().");
  return true;
}

// True when minted state is shareable BECAUSE of the line above rather than
// because this is a product deployment. `persistence_minted.js` reads it.
/**
 * Tells whether minted state is shareable because of an ephemeral
 * key-encryption key.
 *
 * @returns true when one is in use
 */
function hasEphemeralKek() {
  log.debug("Entering hasEphemeralKek().");
  log.debug("Leaving hasEphemeralKek().");
  return ephemeral && !!kek;
}

// The material, for handing to a request worker over IPC. Null unless this
// process generated one.
/**
 * Returns the ephemeral key-encryption key, for handing to a request worker.
 *
 * @returns the key, or null unless this process generated one
 */
function ephemeralKek() {
  log.debug("Entering ephemeralKek().");
  if (!ephemeral || !kek) {
    log.debug("Leaving ephemeralKek(). None.");
    return null;
  }
  // HEX, MADE FOR THE ONE MESSAGE THAT CARRIES IT TO A WORKER: the key is
  // held as a KeyObject (ASVS 11.7.2), and the copy of its bytes is zeroed.
  const bytes = crypto.kekBytes(kek);
  const hex = bytes.toString('hex');
  bytes.fill(0);
  log.debug("Leaving ephemeralKek().");
  return hex;
}

// ---------------------------------------------------------------------------
// DATA ENCRYPTION KEYS (#391, 2026-10-01): ENVELOPE ENCRYPTION AT REST.
//
// Every value this file seals — its own key-set and certificate-authority
// rows, and everything `seal()` is handed — is encrypted under a DATA
// ENCRYPTION KEY, and only the DEK is encrypted under the key-encryption key.
// rcbj's decisions on #391:
//
//   * **ONE DEK PER REALM PER DATA CLASS, never shared between realms.** The
//     class is the caller's label (`minted-rows`, `totp-secret`, …), made safe
//     by `dekClass()`; the realm is the one named, or the ambient one. A
//     value's envelope names its DEK, so opening it needs neither.
//   * **A SCOPE BESIDE THE REALM**: `service` for what every cell reads, and
//     `cell.<id>` for what `seal(…, 'cell')` keeps in one cell (#98), wrapped
//     under that cell's own key. A DEK row of another cell's scope is held
//     unopened and never written here.
//   * **THE DEKS ARE UNWRAPPED ONCE AND HELD.** A minted-row flush seals
//     thousands of values, so a DEK cannot be asked of a key management
//     service per value; it is asked per DEK.
//
// **WHERE KEYS PERSIST A DEK IS RANDOM AND STORED WRAPPED**, one `sts_keys`
// row per scope and realm (`dek:<scope>:<realm>`, plain JSON — the DEKs in it
// are wrapped one by one, and nothing else in it is secret). Two processes may
// make a DEK for one class at once; the row is a UNION, merged under the row's
// lock, so both are kept and every value either sealed still opens, and every
// process converges on the same ACTIVE one (the oldest, then the lowest id).
// What makes a DEK known before anything sealed under it is read is ORDER: a
// DEK row is queued the moment the DEK is made, and every writer of sealed
// rows — this file's own, `persistence.js`'s and `persistence_minted.js`'s
// flushes — waits for `settleDeks()` first, so the change log carries the DEK
// row ahead of anything sealed under it. **And the DEK has to EXIST before
// that wait** (`writeAfterDeks()`'s `sealedAs`, and `ensureDek()` for the
// directory flush, 2026-10-27): a DEK made lazily by the first seal INSIDE
// the write it waited for is queued after the wait, and its row commits
// after the rows sealed under it — on the full run of 2026-10-27 every new
// realm's role groups reached the other processes' change-log readers that
// way (STS-STORE-0042/0072, hundreds of realms) and were dropped for good.
// A value naming a DEK this process does not hold yet is refused (`open()`
// answers null, STS-KEYS-0092) and the rows are read again in the
// background.
//
// **WHERE NOTHING IS STORED A DEK IS DERIVED** (`crypto.deriveDek()`), and
// its id carries what it was derived for, so a sibling thread holding the
// same ephemeral key derives the same DEK from the id alone.
// ---------------------------------------------------------------------------
const DEK_ROW_PREFIX = 'dek:';
const DEK_ROW_VERSION = 1;
const DERIVED_DEK_PREFIX = 'd.';
const DEK_ID_PATTERN = /^[A-Za-z0-9_.-]{8,200}$/;
// A bound on DEKs derived from ids nobody here made: an id is attacker-shaped
// only for somebody who can already write the store, and the bound keeps even
// that from growing a map without end.
const CommonProperties = require('./properties');
const MAX_DERIVED_DEKS = CommonProperties.MAX_DERIVED_DEKS;
const DEK_RELOAD_INTERVAL_MS = CommonProperties.DEK_RELOAD_INTERVAL_MS;
const deks = new Map();        // DEK id -> record
const dekActive = new Map();   // scope|realm|class -> DEK id
// The derived key each slot seals under in THIS process (ASVS 11.3.4): a
// successor of its own once its share of the shared one is used, which no
// other process seals under (`nextDerived()`).
const derivedHere = new Map(); // scope|realm|class -> derived record
let dekDrops = 0;
let dekReloadAt = 0;
let dekReloading = null;
const dekMissWarned = new Set();

// ---------------------------------------------------------------------------
// A DATA KEY UNUSED FOR `keys.dataKeyIdleS` IS DROPPED FROM MEMORY (ASVS
// 11.7.2, 2026-11-30), and unwrapped again at its next use — what
// `keys.plaintextRetention: timed` has done for the signing keys since
// 2026-09-06, for the other half of what this process decrypts. Until then
// every DEK was unwrapped at start (or at first use) and held for the life of
// the process, because #391 decided a KMS is asked per DEK and never per
// value. That decision stands: a DEK in steady use is never dropped, so a
// flush that seals thousands of values still unwraps once.
//
// * **ONLY A KEY THIS PROCESS CAN UNWRAP AGAIN WITHOUT WAITING IS DROPPED**
//   (`dekEvictable()`): wrapped under a key-encryption key held here, or
//   derived from one. A DEK wrapped by a KMS or an HSM (`isRemote()`) is a
//   network call to unwrap, and `seal()` and `open()` are synchronous, so
//   dropping one would turn its next value into a refusal (`STS-KEYS-0092`)
//   while the unwrap ran. Nor is a DEK not yet wrapped (`needsWrap`), one
//   waiting to be re-wrapped under a rotated KEK (`rewrap`), or the keyed
//   digest key, which every directory write and lookup reads and which the
//   derived HMAC keys are compared against by identity.
// * **THE RECORD STAYS**: only its `key` goes, and `evicted` says so. Every
//   question the rotation, re-encryption and destruction jobs ask of a DEK
//   ("is it held", "is it current") reads `dekHeld()`, which counts a
//   dropped key as held, so dropping one changes no decision of theirs;
//   `currentDek(…, peek)` answers which key is current without bringing one
//   back.
// * **WHEN**: at the PER-PROCESS scheduler job `keys.memory-residency`
//   (`common/memory_protection.ts`), and at use — `noteDekUse()` runs the
//   same sweep when it is due, so a process whose job is paused still drops
//   its idle keys. No timer of its own (root `CLAUDE.md`, *Anything
//   periodic is a scheduler job*).
// * **WHAT IT DOES NOT DO**: the key-encryption key is not dropped — it is
//   what unwraps the others — and a dropped KeyObject's memory is RELEASED
//   to the collector, not wiped. The claim is a window, as the signing
//   keys' is.
// ---------------------------------------------------------------------------
let dekSweepAt = 0;
let dekEvictions = 0;
let dekRehydrations = 0;

/**
 * How long a data encryption key may go unused before it is dropped from
 * memory: `keys.dataKeyIdleS` in milliseconds, 0 when it is off.
 *
 * @returns the idle time in milliseconds, or 0
 */
function dataKeyIdleMs() {
  log.debug("Entering dataKeyIdleMs().");
  const seconds = Number(config.value('keys.dataKeyIdleS'));
  if (!isFinite(seconds) || seconds <= 0) {
    log.debug("Leaving dataKeyIdleMs(). Off.");
    return 0;
  }
  log.debug("Leaving dataKeyIdleMs().");
  return Math.floor(seconds) * 1000;
}

/**
 * How often the idle data keys are looked for: a fifth of the idle time,
 * between one second and a minute; a minute when eviction is off.
 *
 * @returns milliseconds
 */
function dataKeySweepEveryMs() {
  log.debug("Entering dataKeySweepEveryMs().");
  const idle = dataKeyIdleMs();
  log.debug("Leaving dataKeySweepEveryMs().");
  return idle ? Math.max(1000, Math.min(60000, Math.floor(idle / 5)))
              : 60000;
}

// Whether a DEK is HELD here: in memory, or dropped while idle and able to
// come back. HOT PATH: every seal and open asks it, so no Entering/Leaving
// pair.
function dekHeld(rec) {
  return !!(rec && (rec.key || rec.evicted));
}

// A DEK was used: its idle clock restarts, and the sweep runs if it is due.
// HOT PATH: every seal and open passes here, so no Entering/Leaving pair;
// what it costs is a clock read and a comparison.
function noteDekUse(rec) {
  const now = Date.now();
  rec.usedAt = now;
  if (now >= dekSweepAt) {
    dekSweepAt = now + dataKeySweepEveryMs();
    evictIdleDeks(now);
  }
}

// Whether a DEK may be dropped now: see the block above.
function dekEvictable(rec, now, idleMs) {
  log.debug("Entering dekEvictable().");
  if (!rec.key || rec.status === 'destroyed' || rec.cls === DIGEST_CLASS ||
      rec.needsWrap || rec.rewrap || unwrapping.has(rec.id) ||
      (!rec.derived && !rec.wrapped)) {
    log.debug("Leaving dekEvictable(). Not this one.");
    return false;
  }
  const wk = wrappingKeyOf(rec.scope);
  if (!wk || isRemote(wk)) {
    log.debug("Leaving dekEvictable(). No local key to unwrap it again.");
    return false;
  }
  log.debug("Leaving dekEvictable().");
  return now - (Number(rec.usedAt) || 0) >= idleMs;
}

/**
 * Drops from memory every data encryption key unused for
 * `keys.dataKeyIdleS`; each is unwrapped again at its next use. Run by the
 * per-process job `keys.memory-residency` and at use.
 *
 * @param now - optional; the time to judge idleness at, for a test
 * @returns how many were dropped
 */
function evictIdleDeks(now) {
  log.debug("Entering evictIdleDeks().");
  const idle = dataKeyIdleMs();
  if (!idle) {
    log.debug("Leaving evictIdleDeks(). Off.");
    return 0;
  }
  const at = typeof now === 'number' ? now : Date.now();
  let dropped = 0;
  deks.forEach(function (rec) {
    if (dekEvictable(rec, at, idle)) {
      rec.key = null;
      rec.evicted = true;
      dropped += 1;
    }
  });
  dekEvictions += dropped;
  if (dropped) {
    log.debug('evictIdleDeks(): ' + dropped + ' data encryption key(s) ' +
              'unused for ' + (idle / 1000) + ' s were dropped from memory.');
  }
  log.debug("Leaving evictIdleDeks(). " + dropped + ".");
  return dropped;
}

// A dropped DEK, unwrapped (or derived) again, synchronously. False when it
// cannot be: its scope's key is not held here or is a KMS's, or the unwrap
// fails, which is logged.
function rehydrateDek(rec) {
  log.debug("Entering rehydrateDek().");
  const wk = wrappingKeyOf(rec.scope);
  if (!wk || isRemote(wk) || rec.status === 'destroyed') {
    log.debug("Leaving rehydrateDek(). No local key.");
    return false;
  }
  try {
    if (rec.derived) {
      // The context is the id's own: a successor's carries its generation
      // and tag (ASVS 11.3.4), which the slot alone does not.
      const context = Buffer.from(rec.id.slice(DERIVED_DEK_PREFIX.length),
                                  'base64url').toString('utf8');
      rec.key = crypto.dekKeyObject(crypto.deriveDek(wk, context).key);
    } else {
      rec.key = crypto.dekKeyObject(crypto.unwrapDek(wk, rec.wrapped,
                                                     dekAad(rec)));
    }
  } catch (e) {
    log.error(errorCodes.tag('STS-KEYS-0248') + 'keystore: the data ' +
              'encryption key "' + rec.id + '" (' + rec.cls + ', "' +
              rec.realm + '" realm) was dropped from memory while idle and ' +
              'does not unwrap again: ' + ((e && e.message) || e));
    log.debug("Leaving rehydrateDek(). It failed.");
    return false;
  }
  rec.evicted = false;
  rec.usedAt = Date.now();
  dekRehydrations += 1;
  log.debug("Leaving rehydrateDek().");
  return true;
}

/**
 * HOW each key this file holds is held — a KeyObject, a KMS or HSM handle,
 * or something else — for the tests that hold ASVS 11.7.2's "keys as
 * KeyObjects only" to the code. Never a key, never a length.
 *
 * @returns `{ kek, cellKek, previousKek, dataKeys: { keyObjects, other,
 *   evicted }, signing: [{ realm, pemStrings, keyObjects }] }`
 */
function keyHolding() {
  log.debug("Entering keyHolding().");
  const kind = function (value) {
    if (value === null || value === undefined) {
      return 'none';
    }
    if (isRemote(value)) {
      return 'handle';
    }
    return crypto.isKeyObject(value) ? 'KeyObject' : typeof value;
  };
  const dataKeys = { keyObjects: 0, other: 0, evicted: 0 };
  deks.forEach(function (rec) {
    if (rec.key) {
      if (crypto.isKeyObject(rec.key)) {
        dataKeys.keyObjects += 1;
      } else {
        dataKeys.other += 1;
      }
    } else if (rec.evicted) {
      dataKeys.evicted += 1;
    }
  });
  // A private key's PEM held as a DATA property anywhere in a realm's
  // parsed record is what ASVS 11.7.2's change removed: the getters
  // `pemOnRead()` installs are not counted, and nothing is read through
  // them here.
  const signing = [];
  material.forEach(function (entry, id) {
    const seen = { realm: id || 'default', blob: !!entry.plain,
                   pemStrings: 0, keyObjects: 0 };
    const walk = function (node, depth) {
      if (!node || typeof node !== 'object' || depth > 6) {
        return;
      }
      if (crypto.isKeyObject(node)) {
        seen.keyObjects += 1;
        return;
      }
      if (node instanceof Map) {
        node.forEach(function (value) {
          walk(value, depth + 1);
        });
        return;
      }
      Object.keys(node).forEach(function (k) {
        const d = Object.getOwnPropertyDescriptor(node, k);
        if (!d || !('value' in d)) {
          return;
        }
        if (typeof d.value === 'string' &&
            d.value.indexOf('PRIVATE KEY-----') >= 0) {
          seen.pemStrings += 1;
        } else {
          walk(d.value, depth + 1);
        }
      });
    };
    walk(entry.parsed, 0);
    signing.push(seen);
  });
  log.debug("Leaving keyHolding().");
  return { kek: kind(kek), cellKek: kind(cellKek),
           previousKek: kind(previousKek), dataKeys: dataKeys,
           signing: signing };
}

/**
 * What this process holds of its data encryption keys in memory now, for
 * the console and `/admin-api/encryption`: never a key.
 *
 * @returns `{ idleS, held, resident, evicted, evictions, rehydrations }`
 */
function dataKeyResidency() {
  log.debug("Entering dataKeyResidency().");
  let held = 0;
  let resident = 0;
  let evicted = 0;
  deks.forEach(function (rec) {
    if (rec.status === 'destroyed') {
      return;
    }
    if (dekHeld(rec)) {
      held += 1;
    }
    if (rec.key) {
      resident += 1;
    } else if (rec.evicted) {
      evicted += 1;
    }
  });
  log.debug("Leaving dataKeyResidency().");
  return { idleS: dataKeyIdleMs() / 1000, held: held, resident: resident,
           evicted: evicted, evictions: dekEvictions,
           rehydrations: dekRehydrations };
}

// Whether `dekRealmId` (a data key's realm: 'default' or a realm id) is a
// realm this process has not removed — `realms.acceptsRows()`, which also
// accepts a realm that has not arrived here yet.
function realmAccepted(dekRealmId) {
  log.debug("Entering realmAccepted().");
  const id = String(dekRealmId || '');
  log.debug("Leaving realmAccepted().");
  return !id || id === 'default' || realms.acceptsRows(id);
}

// Whether `dekRealmId` is a realm DEFINED in this process now — the default
// realm, or one `realms.get()` answers. Narrower than realmAccepted(): a
// realm that has not arrived here is accepted (its rows may come first) and
// is not defined. See dataKeys() and forgetUnlistedDeks() for why the
// difference matters (GitHub Actions run #569).
function realmDefinedHere(dekRealmId) {
  log.debug("Entering realmDefinedHere().");
  const id = String(dekRealmId || '');
  log.debug("Leaving realmDefinedHere().");
  return !id || id === 'default' || !!realms.get(id);
}

function dekRealm(realm) {
  log.debug("Entering dekRealm().");
  log.debug("Leaving dekRealm().");
  return String(realm || '') || 'default';
}

// The data class a caller's label names: lower-case letters, digits, dots
// and hyphens, at most 48, and `general` for no label at all.
function dekClass(label) {
  log.debug("Entering dekClass().");
  const id = String(label || '').toLowerCase()
    .replace(/[^a-z0-9.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);
  log.debug("Leaving dekClass().");
  return id || 'general';
}

function ownCellScope() {
  log.debug("Entering ownCellScope().");
  let id = '';
  try {
    id = String(config.value('cells.id') || '');
  } catch (e) {
    log.debug("Caught in ownCellScope(): " + ((e && e.message) || e));
    id = '';
  }
  log.debug("Leaving ownCellScope().");
  return 'cell.' + (id || 'local');
}

// The scope a tier seals in: the cell's own where a cell key is held, the
// service's everywhere else — exactly the key `seal()` chose before #391.
function dekScopeFor(tier) {
  log.debug("Entering dekScopeFor().");
  log.debug("Leaving dekScopeFor().");
  return tier === 'cell' && cellKek ? ownCellScope() : 'service';
}

// The key-encryption key a scope's DEKs are wrapped under, or null for a
// scope this process holds no key for (another cell's).
function wrappingKeyOf(scope) {
  log.debug("Entering wrappingKeyOf().");
  if (scope === 'service') {
    log.debug("Leaving wrappingKeyOf(). The service key.");
    return kek;
  }
  log.debug("Leaving wrappingKeyOf().");
  return scope === ownCellScope() ? cellKek : null;
}

function dekSlot(scope, realm, cls) {
  log.debug("Entering dekSlot().");
  log.debug("Leaving dekSlot().");
  return scope + '|' + realm + '|' + cls;
}

function dekRowKey(scope, realm) {
  log.debug("Entering dekRowKey().");
  log.debug("Leaving dekRowKey().");
  return DEK_ROW_PREFIX + scope + ':' + realm;
}

// What a wrapped DEK is bound to: a wrapped DEK copied onto another realm's
// row, or relabelled as another class, does not unwrap.
function dekAad(rec) {
  log.debug("Entering dekAad().");
  log.debug("Leaving dekAad().");
  return 'sts dek v1|' + rec.id + '|' + rec.scope + '|' + rec.realm + '|' +
         rec.cls;
}

// Where the DEKs are random and stored, rather than derived: where `start()`
// read a key-encryption key from its provider for a store to keep keys in.
// A process-wide fact rather than `persists()`, which follows the AMBIENT
// realm's mode and would make one process derive some DEKs and store others.
let durableKek = false;

function deksStored() {
  log.debug("Entering deksStored().");
  log.debug("Leaving deksStored().");
  return durableKek && !!store;
}

// THE CURRENT DEK OF A SLOT (#391 P2): the usable one ACTIVATED most recently
// (`activateAt` at or before now), then the lowest id — what every process
// converges on once it holds the same row. A rotation publishes its DEK with
// an activation time ahead of now, so every process holds it before anything
// is sealed under it; until then the previous DEK stays current. The answer is
// cached per slot until the next activation the slot is waiting for.
function activationOf(rec) {
  log.debug("Entering activationOf().");
  log.debug("Leaving activationOf().");
  return Number(rec.activateAt) || Number(rec.createdAt) || 0;
}

function chooseActive(scope, realm, cls) {
  log.debug("Entering chooseActive().");
  const now = Date.now();
  let best = null;
  let until = Infinity;
  deks.forEach(function (rec) {
    // A DERIVED key is never chosen here (ASVS 11.3.4): another process's
    // successor is held once one of its values is opened, and sealing under
    // it would be two processes counting one key apart. `activeDek()`
    // answers this process's own.
    if (rec.scope !== scope || rec.realm !== realm || rec.cls !== cls ||
        rec.status === 'destroyed' || !dekHeld(rec) || rec.derived) {
      return;
    }
    const at = activationOf(rec);
    if (at > now) {
      until = Math.min(until, at);
      return;
    }
    if (!best || at > activationOf(best) ||
        (at === activationOf(best) && rec.id < best.id)) {
      best = rec;
    }
  });
  const slot = dekSlot(scope, realm, cls);
  if (best) {
    dekActive.set(slot, { id: best.id, until: until });
  } else {
    dekActive.delete(slot);
  }
  log.debug("Leaving chooseActive().");
  return best;
}

// The current DEK of a slot, from the cache while it holds. Unwrapped again
// if it was dropped while idle, unless the caller only PEEKS (a report, the
// re-encryption pass's question of which key is current), which must not
// bring a dropped key back.
function currentDek(scope, realm, cls, peek) {
  log.debug("Entering currentDek().");
  let found = null;
  const cached = dekActive.get(dekSlot(scope, realm, cls));
  if (cached && Date.now() < cached.until) {
    const held = deks.get(cached.id);
    if (held && dekHeld(held) && held.status !== 'destroyed') {
      found = held;
    }
  }
  if (!found) {
    found = chooseActive(scope, realm, cls);
  }
  if (found && !peek) {
    if (!found.key && !rehydrateDek(found)) {
      log.debug("Leaving currentDek(). It would not unwrap again.");
      return null;
    }
    noteDekUse(found);
  }
  log.debug("Leaving currentDek().");
  return found;
}

// A new random DEK for a slot, wrapped and queued for the store; `activateAt`
// is when it becomes the one values are sealed under.
// ---------------------------------------------------------------------------
// THE CIPHER OF DIRECTORY DATA (#391): `keys.directoryCipher`, AES-256-GCM by
// default or AES-256-SIV (RFC 5297, a 512-bit key). It applies to the data
// classes whose values are stored ON DIRECTORY ENTRIES — the list below, which
// `tests/encryption_report.js` holds to `/admin/encryption`'s table — and is
// read when a data key is MADE: a key keeps its cipher for life, a changed
// setting makes the slot due a rotation (`rotationDue()`), and the
// re-encryption job then moves what the old key sealed.
// ---------------------------------------------------------------------------
const DIRECTORY_CLASSES = [
  'application-private-key', 'client-secret', 'registration-access-token',
  'federation-client-secret', 'identity-verifications', 'gnap-shared-key',
  'gnap-macaroon-key', 'person-private-key', 'federation-encryption-key',
  'federation-client-certificate', 'kerberos-keys', 'totp-secret',
  'recovery-codes', 'directory',
  'secret-destination-credential', 'scim-client-credential',
  'wstrust-decryption-key'
];

// The cipher a NEW data key of a class is made for.
function cipherFor(cls) {
  log.debug("Entering cipherFor().");
  const siv = DIRECTORY_CLASSES.indexOf(cls) >= 0 &&
    String(config.value('keys.directoryCipher') || '') === 'aes-256-siv';
  log.debug("Leaving cipherFor().");
  return siv ? 'aes-256-siv' : 'aes-256-gcm';
}

function makeDek(scope, realm, cls, wk, activateAt) {
  log.debug("Entering makeDek().");
  const now = Date.now();
  // A KeyObject from the moment it exists (ASVS 11.7.2); the random bytes
  // it was made from are zeroed.
  const key = crypto.dekKeyObject(crypto.generateDek(cipherFor(cls)));
  const rec = { id: crypto.generateDekId(), scope: scope, realm: realm,
                cls: cls, createdAt: now, activateAt: activateAt || now,
                wrappedAt: now, status: 'active', wrapped: null,
                key: key, alg: crypto.dekAlgOf(key), derived: false,
                usedAt: now, evicted: false, reserved: 0, lease: 0,
                // NOT IN THE STORE YET (#3344): cleared once a write of its
                // row has landed, and what `settleDeks()` refuses over.
                unlanded: true };
  // THE FIRST BLOCK OF ENCRYPTIONS IS THE CREATOR'S (ASVS 11.3.4): nobody
  // else seals under a key whose row it has not read, and the row this
  // write carries says it is reserved.
  if (usageBounded(rec)) {
    rec.reserved = encryptionBlock();
    rec.lease = rec.reserved;
  }
  if (isRemote(wk)) {
    // A KEY MANAGEMENT SERVICE WRAPS IT, which is a network call: the DEK is
    // usable here at once, and its row's write wraps it first
    // (`wrapPending()`). Every writer of sealed rows waits for that write
    // (`settleDeks()`), so nothing names it before it is stored.
    rec.wrapped = null;
    rec.needsWrap = true;
  } else {
    rec.wrapped = crypto.wrapDek(wk, rec.key, dekAad(rec));
  }
  deks.set(rec.id, rec);
  queueWrite(dekRowKey(scope, realm), { scope: scope, realm: realm },
             writeDekRow);
  log.debug("Leaving makeDek().");
  return rec;
}

// The DEK a value of this scope, realm and class is sealed under: the current
// one, or a new one — derived where nothing is stored, random and queued for
// the store where it is. Null without the scope's key-encryption key.
function activeDek(scope, realm, cls) {
  log.debug("Entering activeDek().");
  const held = currentDek(scope, realm, cls);
  if (held) {
    log.debug("Leaving activeDek(). Held.");
    return held;
  }
  const wk = wrappingKeyOf(scope);
  if (!wk) {
    log.debug("Leaving activeDek(). No key for the scope.");
    return null;
  }
  const slot = dekSlot(scope, realm, cls);
  if (!deksStored()) {
    const derived = derivedHere.get(slot) ||
      deriveDekFor(scope, realm, cls, wk);
    derivedHere.set(slot, derived);
    dekActive.set(slot, { id: derived.id, until: Infinity });
    log.debug("Leaving activeDek(). Derived.");
    return derived;
  }
  const rec = makeDek(scope, realm, cls, wk, 0);
  dekActive.set(slot, { id: rec.id, until: Infinity });
  log.info('keystore: a data encryption key was made for "' + cls +
           '" in the "' + realm + '" realm (' + scope + '), wrapped under ' +
           'the key-encryption key and queued for the store.');
  log.debug("Leaving activeDek(). Made.");
  return rec;
}

// `gen` and `tag` name a successor only this process seals under (ASVS
// 11.3.4); without them it is the key every process of the container derives.
function deriveDekFor(scope, realm, cls, wk, gen, tag) {
  log.debug("Entering deriveDekFor().");
  const context = dekSlot(scope, realm, cls) +
    (gen ? '|' + Number(gen) + '|' + String(tag) : '');
  const derived = crypto.deriveDek(wk, context);
  const id = DERIVED_DEK_PREFIX +
             Buffer.from(context, 'utf8').toString('base64url');
  const rec = { id: id, scope: scope, realm: realm, cls: cls, createdAt: 0,
                status: 'active', wrapped: null,
                key: crypto.dekKeyObject(derived.key),
                derived: true, gen: Number(gen) || 0, used: 0,
                alg: 'aes-256-gcm', usedAt: Date.now(), evicted: false };
  deks.set(id, rec);
  log.debug("Leaving deriveDekFor().");
  return rec;
}

// The DEK a sealed value names, unwrapped or derived as needed; null when this
// process cannot hold it.
function dekFor(id) {
  log.debug("Entering dekFor().");
  const rec = deks.get(id);
  if (rec && rec.key) {
    noteDekUse(rec);
    log.debug("Leaving dekFor(). Held.");
    return rec;
  }
  // DROPPED WHILE IDLE (ASVS 11.7.2) and asked for again: unwrapped, or
  // derived, again here, synchronously — only a key this process can
  // unwrap without a network call is ever dropped (`dekEvictable()`).
  if (rec && rec.evicted) {
    const back = rehydrateDek(rec);
    log.debug("Leaving dekFor(). " + (back ? 'Unwrapped again.'
                                           : 'It would not unwrap again.'));
    return back ? rec : null;
  }
  if (rec && rec.wrapped) {
    const wk = wrappingKeyOf(rec.scope);
    if (!wk) {
      log.debug("Leaving dekFor(). Another scope's.");
      return null;
    }
    if (isRemote(wk)) {
      // A network call: started now, held for the next caller.
      unwrapLater(rec, wk);
      log.debug("Leaving dekFor(). Being unwrapped by the KMS.");
      return null;
    }
    try {
      rec.key = crypto.dekKeyObject(crypto.unwrapDek(wk, rec.wrapped,
                                                     dekAad(rec)));
      noteDekUse(rec);
    } catch (e) {
      log.debug("Caught in dekFor(): " + ((e && e.message) || e));
      log.debug("Leaving dekFor(). It would not unwrap.");
      return null;
    }
    log.debug("Leaving dekFor(). Unwrapped.");
    return rec;
  }
  if (!rec && !deksStored() && id.indexOf(DERIVED_DEK_PREFIX) === 0 &&
      deks.size < MAX_DERIVED_DEKS) {
    const context = Buffer.from(id.slice(DERIVED_DEK_PREFIX.length),
                                'base64url').toString('utf8').split('|');
    // Five parts: a successor one process derived for itself (ASVS
    // 11.3.4), its generation and its tag after the slot.
    const successor = context.length === 5 && /^[1-9][0-9]{0,8}$/.test(
      context[3]) && /^[0-9a-f]{1,32}$/.test(context[4]);
    if (context.length === 3 || successor) {
      const wk = wrappingKeyOf(context[0]);
      if (wk) {
        log.debug("Leaving dekFor(). Derived from its id.");
        return deriveDekFor(context[0], context[1], context[2], wk,
                            successor ? Number(context[3]) : 0,
                            successor ? context[4] : '');
      }
    }
  }
  log.debug("Leaving dekFor(). Not held.");
  return null;
}

// A value named a DEK this process does not hold: said once per DEK, and the
// stored rows read again (at most every two seconds), because the ordinary
// cause is a DEK another process made a moment ago.
function noteDekMiss(id, label) {
  log.debug("Entering noteDekMiss().");
  if (!dekMissWarned.has(id)) {
    if (dekMissWarned.size < MAX_DERIVED_DEKS) {
      dekMissWarned.add(id);
    }
    log.warn(errorCodes.tag('STS-KEYS-0092') + 'keystore: a "' +
             dekClass(label) + '" value names the data encryption key "' +
             id + '", which this process does not hold; it does not open. ' +
             'Said once per key.');
  }
  reloadDekRows();
  log.debug("Leaving noteDekMiss().");
}

/**
 * Reads every stored data-key row again and adopts what is new, at most every
 * two seconds; for a process that met a value under a DEK it does not hold.
 *
 * @returns a promise of how many DEKs were adopted
 */
function reloadDekRows() {
  log.debug("Entering reloadDekRows().");
  if (!deksStored() || dekReloading ||
      Date.now() - dekReloadAt < DEK_RELOAD_INTERVAL_MS) {
    log.debug("Leaving reloadDekRows(). Not now.");
    return dekReloading || Promise.resolve(0);
  }
  log.debug("Leaving reloadDekRows().");
  return refreshDekRows();
}

/**
 * Reads every stored data-key row again now, whatever the interval: for a
 * caller about to open a row another process wrote, which may be sealed under
 * a data encryption key made a moment ago. One read at a time is shared.
 *
 * @returns a promise of how many DEKs were adopted
 */
function refreshDekRows(opts) {
  log.debug("Entering refreshDekRows().");
  if (!deksStored()) {
    log.debug("Leaving refreshDekRows(). Nothing is stored.");
    return Promise.resolve(0);
  }
  // A FRESH READ (#1118) is one that STARTS after the caller asked: a read
  // already running may have been sent before the row the caller is
  // waiting for committed, so it is waited out and another one is made.
  // Callers that arrive while that one runs share it — it, too, started
  // after them.
  if (dekReloading && opts && opts.fresh) {
    log.debug("Leaving refreshDekRows(). After the one running.");
    return dekReloading.then(function () {
      return refreshDekRows();
    });
  }
  if (dekReloading) {
    log.debug("Leaving refreshDekRows(). One is running.");
    return dekReloading;
  }
  dekReloadAt = Date.now();
  // ---------------------------------------------------------------------
  // THE DATA-KEY ROWS AND NOTHING ELSE (2026-11-11), where it read the whole
  // of `sts_keys` and threw away everything but them. This runs before EVERY
  // key-set and certificate-authority write where the store merges
  // (`writeAfterDeks()`), and for every directory and minted row met under
  // a data key not held yet, so its cost was the size of every realm's key
  // set and hierarchy together — rows that grow with every realm and every
  // rebuild (an issued register keeps a record per certificate it ever
  // published) — and was paid once per write, in every process. In fuzz run
  // 16's single-node stack (165 realms with a hierarchy, three of them
  // rebuilt every twenty seconds) a builder's own writes queued behind it,
  // and the change-log pull waiting for those writes (`applyStoredChange()`
  // `afterOurWrite`) spent 2-26 s on one "keys" row, so read barriers gave
  // up (STS-STORE-0039, STS-WORKER-0027). A driver that cannot select by
  // prefix still answers `loadKeys()`, and the filter below holds either
  // way. Measured against PostgreSQL 18 with a 71 MB `sts_keys` of 500 rows:
  // the whole table 61 ms median, four at once 303 ms; the data-key rows
  // alone 1 ms (tests/key_row_dek_reads.js holds the shape).
  // ---------------------------------------------------------------------
  const reading = typeof store.loadDekRows === 'function'
    ? function () {
      return store.loadDekRows();
    }
    : function () {
      return store.loadKeys();
    };
  dekReloading = Promise.resolve().then(reading).then(async function (rows) {
    let adopted = 0;
    const listed = new Set();
    for (const row of rows || []) {
      if (String(row.realm || '').indexOf(DEK_ROW_PREFIX) === 0) {
        listed.add(String(row.realm));
        adopted += await adoptDekRow(String(row.realm), row.material, false);
      }
    }
    forgetUnlistedDeks(listed);
    return adopted;
  }, function (e) {
    log.debug("Caught in reloadDekRows(): " + ((e && e.message) || e));
    return 0;
  }).then(function (adopted) {
    dekReloading = null;
    return adopted;
  });
  log.debug("Leaving refreshDekRows().");
  return dekReloading;
}

// ---------------------------------------------------------------------------
// THE DATA KEYS OF A REALM THAT NEVER ARRIVED HERE, WHOSE ROW IS GONE, ARE
// DROPPED (2026-11-20, GitHub Actions run #569).
//
// A process that never defined a realm still adopts its data-key row — a
// realm's rows may reach a process before the realm does, so
// `realmAccepted()` takes them — and when that realm is created and removed
// between two of this process's realm loads, it never runs `realms.remove()`
// for it, so the keystore purge (above, `realms.onRemove()`) never drops
// what it adopted. In run #569's single-node stack `cbc-mwoe2uxmho123` was
// created and removed within nine seconds; four processes removed it, one
// held its data keys from then on, listed them as current in the encryption
// report for the 26 minutes until `sts_data_keys` ran, and no count could
// reach them: the counting worker held none of them, and their row had been
// deleted. The same process wrote that row back during the re-encryption
// pass (every other process then deleted it again, STS-KEYS-0199).
//
// The store is the judge, not a timer: a data-key row is deleted only with
// its realm (the purge) or as a removed realm's orphan, so a row this
// process adopted that the store no longer lists is a removed realm's. Only
// a realm NOT DEFINED here qualifies — a defined realm's row may simply not
// be written yet — and never one whose own write is queued or failed here.
// Dropping is safe even when wrong: the realm is not retired, so its row is
// adopted again whenever it is listed (`noteDekMiss()` reads it on demand).
// ---------------------------------------------------------------------------
function forgetUnlistedDeks(listedRowKeys) {
  log.debug("Entering forgetUnlistedDeks().");
  const gone = new Set();
  deks.forEach(function (rec) {
    if (rec.derived || realmDefinedHere(rec.realm)) {
      return;
    }
    const rowKey = dekRowKey(rec.scope, rec.realm);
    if (listedRowKeys.has(rowKey) || writes.has(rowKey) ||
        failedWrites.has(rowKey)) {
      return;
    }
    gone.add(rowKey);
  });
  if (!gone.size) {
    log.debug("Leaving forgetUnlistedDeks(). None.");
    return 0;
  }
  const dropped = dropDeks(function (rec) {
    return !rec.derived && gone.has(dekRowKey(rec.scope, rec.realm));
  });
  log.info('keystore: ' + dropped + ' data encryption key(s) of ' +
           gone.size + ' realm(s) never defined in this process were ' +
           'dropped: their row is no longer in the store, so the realm was ' +
           'removed before it arrived here (' +
           Array.from(gone).join(', ') + ').');
  log.debug("Leaving forgetUnlistedDeks(). " + dropped + " dropped.");
  return dropped;
}

// Whether a sealed row names a data encryption key this process does not
// hold yet.
function namesUnheldDek(cipher) {
  log.debug("Entering namesUnheldDek().");
  const id = crypto.dekIdOf(cipher);
  log.debug("Leaving namesUnheldDek().");
  return !!id && !dekFor(id);
}

// A key or certificate-authority row is written once the data-key rows queued
// before it have landed, and — where the store merges, so the row another
// process wrote is opened under the row's lock — once this process has read
// the data-key rows the other processes wrote. A merge that still meets a
// data encryption key it does not hold (made in between) reads them again and
// tries once more.
//
// **THE DEK IS MADE BEFORE THE WAIT (2026-10-05).** A realm's DEK is made
// lazily, by the first sealRow() for its class — and that happens inside
// `perform`, AFTER settleDeks() has resolved. So the first row a new realm
// sealed went out ahead of its DEK's row, every other process met a value
// naming a DEK it did not hold (STS-KEYS-0058, ~30 times a realm in a
// cluster run), and one that applied the row in that window kept its old
// certificate authority. `sealedAs` names the class and realm `perform` will
// seal under, and activeDek() is asked for it first, so a new DEK's row is
// queued before the wait and is one of the writes the wait waits for.
function writeAfterDeks(perform, rowKey, payload, sealedAs) {
  log.debug("Entering writeAfterDeks(). row=" + rowKey);
  const merges = !!store && typeof store.mergeKeys === 'function';
  if (sealedAs) {
    try {
      activeDek('service', dekRealm(sealedAs.realm), dekClass(sealedAs.label));
    } catch (e) {
      // sealRow() asks the same question inside `perform` and reports a
      // failure there, where the write is refused; nothing is lost here.
      log.debug("Caught in writeAfterDeks(): " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving writeAfterDeks().");
  return settleDeks().then(function () {
    return merges ? refreshDekRows() : 0;
  }).then(function () {
    return perform(rowKey, payload);
  }).then(function (outcome) {
    if (merges && outcome && outcome.ok === false &&
        /it names is not held here/.test(String(outcome.error || ''))) {
      return refreshDekRows().then(function () {
        return perform(rowKey, payload);
      });
    }
    return outcome;
  }, function (e) {
    // THE KEY IT WOULD BE SEALED UNDER IS NOT STORED (#3344): this row is
    // not written either, and is kept as any failed write of a row is.
    if (errorCodes.codeOf(e) !== 'STS-KEYS-0301') {
      throw e;
    }
    log.debug("Caught in writeAfterDeks(): " + e.message);
    return { ok: false, error: e.message };
  });
}

function parseDekRow(text) {
  log.debug("Entering parseDekRow().");
  if (!text) {
    log.debug("Leaving parseDekRow(). None.");
    return null;
  }
  const row = JSON.parse(String(text));
  if (!row || row.v !== DEK_ROW_VERSION || !Array.isArray(row.deks) ||
      typeof row.scope !== 'string' || typeof row.realm !== 'string') {
    throw new Error('this is not a data-key row');
  }
  log.debug("Leaving parseDekRow().");
  return row;
}

// A stored data-key row, adopted: every DEK in it this process does not hold
// is added (unwrapped where the scope is ours, held wrapped where it is not),
// and the active DEK of each class chosen again. A DEK of our scope that will
// not unwrap is the wrong key-encryption key, and `fatal` makes it stop the
// start; otherwise it is logged and left out.
// How many data keys a row's adoption unwraps at once (#639): enough that a
// row of a realm's keys is one or two round trips to a KMS, few enough not
// to queue a burst on it when every worker starts together.
const UNWRAPS_AT_ONCE = CommonProperties.UNWRAPS_AT_ONCE;
// And how many data-key rows a start adopts at once (#639): with the above,
// at most 32 unwraps in flight from one process.
const DEK_ROWS_AT_ONCE = CommonProperties.DEK_ROWS_AT_ONCE;

// Runs `fn` over `list` at most `size` at a time and answers its results in
// the list's order.
async function inBatches(list, size, fn) {
  log.debug("Entering inBatches(). " + list.length + " item(s).");
  const out = [];
  for (let i = 0; i < list.length; i += size) {
    const batch = await Promise.all(list.slice(i, i + size).map(fn));
    batch.forEach(function (one) {
      out.push(one);
    });
  }
  log.debug("Leaving inBatches().");
  return out;
}

async function adoptDekRow(rowKey, text, fatal) {
  log.debug("Entering adoptDekRow(). row=" + rowKey);
  let row = null;
  try {
    row = parseDekRow(text);
  } catch (e) {
    log.error(errorCodes.tag('STS-KEYS-0094') + 'keystore: the "' + rowKey +
              '" data-key row could not be read: ' +
              String((e && e.message) || e).replace(/\.+$/, '') + '.');
    if (fatal) {
      throw new Error(errorCodes.tag('STS-KEYS-0094') + 'the "' + rowKey +
                      '" data-key row could not be read: ' + e.message);
    }
    log.debug("Leaving adoptDekRow(). Unreadable.");
    return 0;
  }
  if (!row) {
    log.debug("Leaving adoptDekRow(). No row.");
    return 0;
  }
  // THE DATA KEYS OF A REALM REMOVED HERE ARE NOT ADOPTED BACK (2026-11-18,
  // GitHub Actions run #493). The purge drops them and deletes their row,
  // the delete after the removal has answered; a re-read of the data-key
  // rows in between (`refreshDekRows()`) brought the removed realm's keys
  // back into this process, where the encryption report listed them as
  // current and no count ever reached them — `sts_data_keys` waited a
  // minute for a count of keys of `keys-…`, removed 0.4 s before it began.
  if (!realmAccepted(row.realm)) {
    log.debug("Leaving adoptDekRow(). A realm removed here.");
    return 0;
  }
  let adopted = 0;
  const classes = new Set();
  const fresh = [];
  for (const one of row.deks) {
    if (!one || !DEK_ID_PATTERN.test(String(one.id || ''))) {
      continue;
    }
    const held = deks.get(one.id);
    if (held) {
      // A DESTROYED DEK STAYS DESTROYED (#391 P2), and a newer wrap (a
      // re-wrap under a rotated key-encryption key) replaces an older one.
      if (one.status === 'destroyed' && held.status !== 'destroyed') {
        held.status = 'destroyed';
        held.key = null;
        held.evicted = false;
        held.wrapped = '';
        dekDrops += 1;
        classes.add(held.cls);
      } else if (held.status !== 'destroyed' &&
                 (Number(one.wrappedAt) || 0) > (Number(held.wrappedAt) || 0)) {
        held.wrapped = String(one.wrapped || '');
        held.wrappedAt = Number(one.wrappedAt) || 0;
        held.needsWrap = false;
      }
      // A NEWER COUNT of what is sealed under it (#391 P5) replaces the
      // older, whoever counted.
      if ((Number(one.countedAt) || 0) > (Number(held.countedAt) || 0)) {
        held.values = Number(one.values) || 0;
        held.countedAt = Number(one.countedAt) || 0;
      }
      // The encryptions every process has reserved under it (ASVS 11.3.4)
      // only ever grow.
      if ((Number(one.reserved) || 0) > (Number(held.reserved) || 0)) {
        held.reserved = Number(one.reserved) || 0;
      }
      continue;
    }
    fresh.push({ id: String(one.id), scope: row.scope, realm: row.realm,
                 cls: dekClass(one.cls),
                 createdAt: Number(one.createdAt) || 0,
                 activateAt: Number(one.activateAt) ||
                             Number(one.createdAt) || 0,
                 wrappedAt: Number(one.wrappedAt) || 0,
                 status: one.status === 'destroyed' ? 'destroyed' : 'active',
                 wrapped: String(one.wrapped || ''), key: null,
                 alg: one.alg === 'aes-256-siv' ? 'aes-256-siv'
                                                : 'aes-256-gcm',
                 values: Number(one.values) || 0,
                 countedAt: Number(one.countedAt) || 0,
                 reserved: Number(one.reserved) || 0, lease: 0,
                 derived: false, rewrap: false });
  }
  // THE UNWRAPS, SEVERAL AT ONCE (#639, 2026-10-15). A key management
  // service unwraps each DEK with a network call (#391 P3), and this was a
  // loop of awaits: 204 data keys on the 50.2M-entry stack, one round trip to
  // the Transit engine after another, about half a second of EVERY process's
  // start. They are independent calls, so up to UNWRAPS_AT_ONCE go together;
  // what each answered is applied afterwards in the row's own order, exactly
  // as the loop applied it, and a failure is what it was: fatal at start (the
  // row's first failure is the one thrown), logged otherwise.
  const answers = await inBatches(fresh, UNWRAPS_AT_ONCE, function (rec) {
    const wk = rec.status === 'destroyed' ? null : wrappingKeyOf(rec.scope);
    if (!wk) {
      return Promise.resolve({ rec: rec, key: null, error: null });
    }
    return unwrapWithRotation(rec, wk).then(function (key) {
      return { rec: rec, key: key, error: null };
    }, function (e) {
      return { rec: rec, key: null, error: e };
    });
  });
  for (const answer of answers) {
    const rec = answer.rec;
    if (answer.error) {
      const e = answer.error;
      const why = errorCodes.tag('STS-KEYS-0091') + 'the data encryption ' +
        'key "' + rec.id + '" (' + rec.cls + ', "' + rec.realm + '" realm, ' +
        rec.scope + ') could not be unwrapped. The key-encryption key is ' +
        'almost certainly not the one it was wrapped under (provider: ' +
        secrets.describe().provider + '): ' + e.message;
      if (fatal) {
        log.debug("Leaving adoptDekRow(). A key would not unwrap.");
        throw new Error(why + '. This service will NOT start rather than ' +
                        'make new keys, because everything sealed under ' +
                        'this one would stop opening.');
      }
      // `why` opens with its STS-KEYS-0091 tag.
      log.error(errorCodes.tag('STS-KEYS-0091') + 'keystore: ' +
                why.slice(why.indexOf(']') + 1).trim() + '.');
      continue;
    }
    if (answer.key) {
      rec.key = crypto.dekKeyObject(answer.key);
      rec.usedAt = Date.now();
      rec.evicted = false;
      // The key's length is the truth; a row naming another cipher is
      // corrected rather than believed.
      rec.alg = crypto.dekAlgOf(rec.key);
    }
    // Another adoption of the same row may have finished during the await.
    if (deks.has(rec.id)) {
      continue;
    }
    deks.set(rec.id, rec);
    classes.add(rec.cls);
    adopted += 1;
  }
  classes.forEach(function (cls) {
    chooseActive(row.scope, row.realm, cls);
  });
  log.debug("Leaving adoptDekRow(). " + adopted + " adopted.");
  return adopted;
}

// The row this process would write for a scope and realm: every DEK it holds
// there, oldest first.
// `asks` (ASVS 11.3.4), where given, adds each key's reservation to what
// this process holds; the merge replaces it with the stored total plus it.
function dekRowText(scope, realm, asks) {
  log.debug("Entering dekRowText().");
  const list = [];
  deks.forEach(function (rec) {
    if (rec.scope === scope && rec.realm === realm && !rec.derived &&
        (rec.wrapped || rec.status === 'destroyed')) {
      const item = { id: rec.id, cls: rec.cls, createdAt: rec.createdAt,
                     alg: rec.alg || 'aes-256-gcm',
                     activateAt: activationOf(rec),
                     wrappedAt: rec.wrappedAt || 0, status: rec.status,
                     wrapped: rec.status === 'destroyed' ? '' : rec.wrapped };
      if (rec.countedAt) {
        item.values = rec.values || 0;
        item.countedAt = rec.countedAt;
      }
      const ask = asks && asks.get(rec.id);
      const reserved = (Number(rec.reserved) || 0) + (ask ? ask.ask : 0);
      if (reserved) {
        item.reserved = reserved;
      }
      list.push(item);
    }
  });
  list.sort(function (a, b) {
    return a.createdAt - b.createdAt || (a.id < b.id ? -1 : 1);
  });
  log.debug("Leaving dekRowText().");
  return JSON.stringify({ v: DEK_ROW_VERSION, scope: scope, realm: realm,
                          deks: list });
}

// The union of two data-key rows: every DEK of either, a destruction on
// either side kept, the newer wrap of each kept. Null when `mine` adds
// nothing to `current`.
function unionDekRows(current, mine) {
  log.debug("Entering unionDekRows().");
  const byId = new Map();
  (current ? current.deks : []).forEach(function (one) {
    byId.set(one.id, Object.assign({}, one));
  });
  let changed = !current;
  // ONE DIGEST KEY, FIRST WRITER WINS: two processes starting on an empty
  // store each make one, and every keyed digest in the service must be made
  // under the same key, so the second's is dropped here and pruned from its
  // process when it adopts the row.
  const storedDigest = (current ? current.deks : []).some(function (one) {
    return dekClass(one.cls) === DIGEST_CLASS && one.status !== 'destroyed';
  });
  mine.deks.forEach(function (one) {
    const theirs = byId.get(one.id);
    if (!theirs && storedDigest && dekClass(one.cls) === DIGEST_CLASS) {
      return;
    }
    if (!theirs) {
      byId.set(one.id, Object.assign({}, one));
      changed = true;
    } else if (theirs.status === 'destroyed') {
      // Destroyed on either side is destroyed: nothing resurrects it.
      return;
    } else if (one.status === 'destroyed') {
      theirs.status = 'destroyed';
      theirs.wrapped = '';
      changed = true;
    } else {
      if ((Number(one.wrappedAt) || 0) > (Number(theirs.wrappedAt) || 0)) {
        theirs.wrapped = one.wrapped;
        theirs.wrappedAt = one.wrappedAt;
        changed = true;
      }
      // The newer count of what is sealed under it (#391 P5).
      if ((Number(one.countedAt) || 0) > (Number(theirs.countedAt) || 0)) {
        theirs.values = Number(one.values) || 0;
        theirs.countedAt = one.countedAt;
        changed = true;
      }
    }
  });
  if (!changed) {
    log.debug("Leaving unionDekRows(). Nothing new.");
    return null;
  }
  const list = Array.from(byId.values()).sort(function (a, b) {
    return a.createdAt - b.createdAt || (a.id < b.id ? -1 : 1);
  });
  log.debug("Leaving unionDekRows().");
  return { v: DEK_ROW_VERSION, scope: mine.scope, realm: mine.realm,
           deks: list };
}

// ---------------------------------------------------------------------------
// THE DIGEST KEY (#391 P2). `keyedDigest()` — the cell routing index, a cell
// locator's tag, a rate-limit bucket's name — was an HMAC under a key derived
// from the KEK, so ROTATING THE KEK WOULD CHANGE EVERY DIGEST: the routing
// index would stop finding anybody and every outstanding locator tag would
// name no cell. Where data keys are stored, the HMAC key is instead one
// random key of its own, the `keyed-digest` class of the service scope's
// default-realm row: wrapped by the KEK like every data key (so a rotated KEK
// re-wraps it and changes nothing it made), never rotated, never superseded
// and never destroyed. Where data keys are derived per run, nothing a digest
// names outlives the process and the KEK-derived key is kept.
//
// **WHY IT IS NOT ROTATED (#2220, ASVS 5.0.0 13.3.4).** It is a BLIND-INDEX
// key, not a key that protects a value: every digest it makes is STORED and
// later LOOKED UP by recomputing it — the cell routing index, each sealed
// directory value's lookup column (`persistence/directory_codec.js`), the
// session index's subject, username and parent keys (`authn/`), the minted
// store's row keys, the shared claims' keys (`cluster/cluster_claims.js`)
// and the cluster's settings fingerprint. A rotation would ORPHAN every one:
// a lookup under the new key finds nothing stored under the old, so a person
// would vanish from the routing index, a session from its index and a claim
// from its table, and nothing about the old key could be verified "with an
// overlap", because a lookup is not a verification — it would have to be
// made under every key ever used, at every lookup, for ever. A rotation that
// worked would have to RE-INDEX every stored digest from its plaintext,
// which for a claim or a settings fingerprint no longer exists. So, as the
// pairwise subject secret is (`cluster/cluster_secrets.ts`), it is an
// identifier's key and is kept: what protects it is the key-encryption key
// it is wrapped under, which DOES rotate and re-wraps it without changing
// it. What it costs to lose is bounded: a stolen digest key and a copy of
// the store let a guessable lookup value (a username) be confirmed, never a
// sealed value be read.
// ---------------------------------------------------------------------------
const DIGEST_CLASS = 'keyed-digest';

// The digest key this process holds: the one stored row's, or — between
// making one and its write landing — this process's own.
function digestKeyRec() {
  log.debug("Entering digestKeyRec().");
  let best = null;
  deks.forEach(function (rec) {
    if (rec.cls !== DIGEST_CLASS || rec.scope !== 'service' ||
        rec.realm !== 'default' || !rec.key || rec.derived ||
        rec.status === 'destroyed') {
      return;
    }
    if (!best || rec.createdAt < best.createdAt ||
        (rec.createdAt === best.createdAt && rec.id < best.id)) {
      best = rec;
    }
  });
  log.debug("Leaving digestKeyRec().");
  return best;
}

// Makes the digest key where none is stored, and waits for its row: the
// merge keeps whichever process wrote first, and the loser prunes its own.
async function ensureDigestKey() {
  log.debug("Entering ensureDigestKey().");
  if (!deksStored() || digestKeyRec()) {
    log.debug("Leaving ensureDigestKey(). Not needed.");
    return;
  }
  const wk = wrappingKeyOf('service');
  if (!wk) {
    log.debug("Leaving ensureDigestKey(). No key-encryption key.");
    return;
  }
  makeDek('service', 'default', DIGEST_CLASS, wk, 0);
  // Not refused here: every flush is, until the row has landed (#3344).
  await awaitDekRows();
  log.debug("Leaving ensureDigestKey().");
}

// Drops a digest key this process made that the stored row did not keep.
function pruneDigestKeys(material) {
  log.debug("Entering pruneDigestKeys().");
  let row = null;
  try {
    row = parseDekRow(material);
  } catch (e) {
    log.debug("Caught in pruneDigestKeys(): " + ((e && e.message) || e));
    row = null;
  }
  if (!row || row.scope !== 'service' || row.realm !== 'default') {
    log.debug("Leaving pruneDigestKeys(). Not the row.");
    return;
  }
  const kept = new Set();
  row.deks.forEach(function (one) {
    if (one && dekClass(one.cls) === DIGEST_CLASS) {
      kept.add(String(one.id));
    }
  });
  if (!kept.size) {
    log.debug("Leaving pruneDigestKeys(). The row holds none yet.");
    return;
  }
  Array.from(deks.values()).forEach(function (rec) {
    if (rec.cls === DIGEST_CLASS && rec.scope === 'service' &&
        rec.realm === 'default' && !kept.has(rec.id)) {
      deks.delete(rec.id);
    }
  });
  log.debug("Leaving pruneDigestKeys().");
}

// The keys a written row carried are in the store (#3344). One made while the
// write was out is not among them: its own write is queued behind this one.
function landedDeks(text) {
  log.debug("Entering landedDeks().");
  JSON.parse(text).deks.forEach(function (one) {
    const rec = deks.get(String(one.id));
    if (rec) {
      rec.unlanded = false;
    }
  });
  log.debug("Leaving landedDeks().");
}

// Writes a scope and realm's data-key row: a union under the row's lock where
// the store can merge (two processes making a DEK for one class at once keep
// both), an upsert where it cannot (one process, an ldif store). What the
// store then holds is adopted.
function writeDekRow(rowKey, payload) {
  log.debug("Entering writeDekRow(). row=" + rowKey);
  const merges = typeof store.mergeKeys === 'function' &&
                 typeof store.loadKey === 'function';
  let text = '';
  // THE RESERVATIONS THIS WRITE CARRIES (ASVS 11.3.4), taken when it runs
  // and BEFORE the KMS wrap: a wrap that fails must still release them
  // (`failAsks()`), or every key of the row stays marked as asking and is
  // never asked for again. One asked while the write is out rides on the
  // next write of the row.
  const asks = asksOf(payload.scope, payload.realm);
  log.debug("Leaving writeDekRow().");
  return wrapPending(payload.scope, payload.realm).then(function () {
    text = dekRowText(payload.scope, payload.realm, asks);
    if (!merges) {
      // One process owns a store with no merge: its own total is the total.
      asks.forEach(function (a) {
        a.base = a.localBase;
      });
      return Promise.resolve(store.saveKeys(rowKey, text)).then(function () {
        return { material: text };
      });
    }
    return store.mergeKeys(rowKey, text, function (current) {
      log.debug("Entering the data-key row merge. row=" + rowKey);
      let theirs = null;
      try {
        theirs = parseDekRow(current);
      } catch (e) {
        // A row this build cannot read is NOT overwritten: replacing it would
        // throw away DEKs other values were sealed under.
        log.debug("Caught in the data-key row merge: " +
                  ((e && e.message) || e));
        throw new Error('the stored row is not a data-key row (' +
                        e.message + ')');
      }
      let merged = unionDekRows(theirs, JSON.parse(text));
      if (asks.size) {
        // Under the lock, each reservation is added to the STORED total.
        if (!merged) {
          merged = { v: DEK_ROW_VERSION, scope: theirs.scope,
                     realm: theirs.realm,
                     deks: theirs.deks.map(function (one) {
                       return Object.assign({}, one);
                     }) };
        }
        applyAsks(merged, theirs, asks);
      }
      log.debug("Leaving the data-key row merge.");
      return merged ? JSON.stringify(merged) : null;
    });
  }).then(function (result) {
    // A store that wrote `text` without calling the merge (a row it did not
    // hold) wrote this process's own totals plus what it asks.
    asks.forEach(function (a) {
      if (a.base === undefined && result && result.material === text) {
        a.base = a.localBase;
      }
    });
    grantAsks(asks);
    noteReservationRecovered();
    landedDeks(text);
    if (!result || !result.material) {
      return { ok: true };
    }
    return adoptDekRow(rowKey, result.material, false).then(function () {
      pruneDigestKeys(result.material);
      return { ok: true };
    });
  }, function (e) {
    failAsks(asks, e.message);
    releaseAsks(payload.scope, payload.realm);
    // Said once per outage (`noteReservationFailure()`), not once per
    // failed write: while the store refuses, every seal past a block
    // writes this row again.
    if (noteReservationFailure(asks, e.message)) {
      log.error(errorCodes.tag('STS-KEYS-0093') + 'keystore: the "' +
                rowKey + '" data-key row could not be written: ' +
                e.message + '. What was sealed under its new keys will not ' +
                'open after a restart until it is.');
    } else {
      log.debug('keystore: the "' + rowKey + '" data-key row could not be ' +
                'written again (counted): ' + e.message);
    }
    return { ok: false, error: e.message };
  });
}

/**
 * Makes the data encryption key a seal under `label` for `tier` and the
 * realm would make, now, so its row is queued BEFORE `settleDeks()` is
 * waited for (2026-10-27; the order rule above). A no-op where keys are
 * derived, or where the scope has no wrapping key yet.
 *
 * @param label - the data class a seal would name
 * @param tier - the tier a seal would name (`'service'` or a cell's)
 * @param options - `{ realm }`, else the ambient realm
 * @returns true when a DEK is held for it
 */
function ensureDek(label, tier, options) {
  log.debug("Entering ensureDek(). " + label);
  const realm = options && options.realm !== undefined
    ? options.realm : realms.currentId();
  let rec = null;
  try {
    rec = activeDek(dekScopeFor(tier), dekRealm(realm), dekClass(label));
    // AND ITS ENCRYPTIONS (ASVS 11.3.4): the flush that asked waits for the
    // data-key rows next, so a block asked for here lands before it seals.
    // `count` is how many values the caller is about to seal: what this
    // process holds short of it is asked for in one reservation.
    const want = Math.floor(Number(options && options.count) || 0);
    if (rec && usageBounded(rec) && !rec.derived &&
        ((Number(rec.lease) || 0) <= Math.floor(encryptionBlock() / 2) ||
         (Number(rec.lease) || 0) < want)) {
      rec.askWant = Math.max(Number(rec.askWant) || 0,
                             want - (Number(rec.lease) || 0));
      askForBlock(rec);
    }
  } catch (e) {
    // The seal asks the same question and reports its failure where the
    // write is refused; nothing is lost by answering false here.
    log.debug("Caught in ensureDek(): " + ((e && e.message) || e));
    rec = null;
  }
  log.debug("Leaving ensureDek(). " + !!rec);
  return !!rec;
}

// Waits for every queued data-key row to be answered, whatever the answer: a
// reservation's wait, which holds nothing back when it fails.
function awaitDekRows() {
  log.debug("Entering awaitDekRows().");
  const tails = [];
  writes.forEach(function (slot, rowKey) {
    if (rowKey.indexOf(DEK_ROW_PREFIX) === 0) {
      tails.push(slot.tail);
    }
  });
  log.debug("Leaving awaitDekRows(). " + tails.length + " row(s).");
  return tails.length ? Promise.all(tails) : Promise.resolve([]);
}

/**
 * Waits for every queued data-key row to land, so a writer of sealed values
 * stores nothing before the keys it was sealed under. Every flusher of sealed
 * rows calls it first.
 *
 * **IT REJECTS WHEN A KEY MADE HERE IS NOT IN THE STORE (#3344,
 * STS-KEYS-0301).** It resolved whatever the outcome, so with the key's row
 * refused the rows sealed under it were written all the same, and a restart
 * before the retry left them sealed under a key nobody held. A caller's
 * flush now fails whole, its rows stay journalled, and its retry comes
 * through here again, which tries the key's row first. A row that failed
 * and carries no new key (a reservation, a count) refuses nobody.
 *
 * @returns a promise, resolved once every key made here is stored
 */
function settleDeks() {
  log.debug("Entering settleDeks().");
  Array.from(failedWrites.keys()).forEach(function (rowKey) {
    const failed = failedWrites.get(rowKey);
    if (rowKey.indexOf(DEK_ROW_PREFIX) !== 0 || writes.has(rowKey)) {
      return;
    }
    failedWrites.delete(rowKey);
    queueWrite(rowKey, failed.payload, failed.perform);
  });
  // The keys not stored as of now: one made during the wait is asked about
  // by whoever seals under it.
  const asked = [];
  deks.forEach(function (rec) {
    if (rec.unlanded) {
      asked.push(rec);
    }
  });
  log.debug("Leaving settleDeks(). " + asked.length + " new key(s).");
  return awaitDekRows().then(function (outcomes) {
    const missing = [];
    asked.forEach(function (rec) {
      const rowKey = dekRowKey(rec.scope, rec.realm);
      // A write abandoned because its realm was removed, or the store
      // replaced, left nothing to seal for.
      const last = lastOutcome.get(rowKey);
      if (rec.unlanded && deks.get(rec.id) === rec &&
          !(last && last.abandoned) && missing.indexOf(rowKey) < 0) {
        missing.push(rowKey);
      }
    });
    if (missing.length) {
      throw errorCodes.mark(new Error(errorCodes.tag('STS-KEYS-0301') +
        'the data key row(s) ' + missing.join(', ') + ' could not be ' +
        'written, so nothing sealed under the new key(s) is; it is kept ' +
        'and tried again'), 'STS-KEYS-0301');
    }
    return outcomes;
  });
}

// Drops every DEK of a scope, or of a realm, from memory: the scope's key is
// gone (a dropped cell key) or the realm is.
function dropDeks(test) {
  log.debug("Entering dropDeks().");
  let dropped = 0;
  Array.from(deks.keys()).forEach(function (id) {
    const rec = deks.get(id);
    if (rec && test(rec)) {
      deks.delete(id);
      dekActive.delete(dekSlot(rec.scope, rec.realm, rec.cls));
      derivedHere.delete(dekSlot(rec.scope, rec.realm, rec.cls));
      dropped += 1;
    }
  });
  if (dropped) {
    dekDrops += 1;
  }
  log.debug("Leaving dropDeks(). " + dropped + " dropped.");
  return dropped;
}

// A keystore row of this file's own, sealed under the service scope's DEK for
// its realm and class. Throws without one: these rows are written only where
// a key-encryption key is held.
function sealRow(text, label, realmId) {
  log.debug("Entering sealRow().");
  const rec = sealingDek('service', dekRealm(realmId), dekClass(label));
  if (rec === false) {
    throw new Error(errorCodes.tag('STS-KEYS-0245') + 'the data key for "' +
                    dekClass(label) + '" has no encryptions left here');
  }
  if (!rec) {
    throw new Error('no key-encryption key is held');
  }
  log.debug("Leaving sealRow().");
  // A BUFFER IS SEALED AS IT IS (#2361's follow-up): a CA hierarchy's row is
  // built into one (`pkiJsonBytes()`) so that its keys' PEMs are never a
  // string, and `String()` of it would make exactly that string.
  return crypto.encryptWithDek(rec.id, rec.key,
                               Buffer.isBuffer(text) ? text : String(text),
                               label);
}

// A keystore row of this file's own, opened. Throws when it cannot be, which
// at startup is fatal.
function openRow(cipher, label) {
  log.debug("Entering openRow().");
  const id = crypto.dekIdOf(cipher);
  if (!id) {
    throw new Error(errorCodes.tag('STS-KEYS-0095') + 'the row is not a ' +
                    'version-2 envelope. A store written before data ' +
                    'encryption keys (#391) is not read by this build: ' +
                    'recreate it');
  }
  const rec = dekFor(id);
  if (!rec) {
    throw new Error('the data encryption key "' + id + '" it names is not ' +
                    'held here');
  }
  log.debug("Leaving openRow().");
  return crypto.decryptWithDek(rec.key, cipher, label, rec.cls);
}

/**
 * Reports the data encryption keys held, for the console: how many per scope,
 * realm and class, and which is active; never a key.
 *
 * @returns the rows
 */
function dataKeys() {
  log.debug("Entering dataKeys().");
  const rows = [];
  deks.forEach(function (rec) {
    // Not a removed realm's (see adoptDekRow()): its keys are on their way
    // out of this process and the store, and are no key anything uses.
    // NOR A REALM NOT DEFINED HERE (run #569, forgetUnlistedDeks()): nothing
    // in this process can seal or open under its keys, and where it was
    // removed before it arrived they would be listed as current for ever,
    // with no count to come.
    if (!realmDefinedHere(rec.realm)) {
      return;
    }
    rows.push({ id: rec.id, scope: rec.scope, realm: rec.realm, cls: rec.cls,
                alg: rec.alg || (rec.key ? crypto.dekAlgOf(rec.key)
                                         : 'aes-256-gcm'),
                createdAt: rec.createdAt, status: rec.status,
                wrappedAt: rec.wrappedAt || 0,
                values: rec.countedAt ? (rec.values || 0) : null,
                countedAt: rec.countedAt || 0,
                // ENCRYPTIONS (ASVS 11.3.4): reserved across every process
                // for a stored key, made here for a derived one; null for a
                // key that is not bound (AES-SIV) or not held.
                encryptions: !usageBounded(rec) ? null
                  : rec.derived ? (Number(rec.used) || 0)
                    : (Number(rec.reserved) || 0),
                maxEncryptions: !usageBounded(rec) ? null
                  : rec.derived ? derivedCap(rec) : encryptionBound(),
                derived: !!rec.derived, held: dekHeld(rec),
                // In memory now, or dropped while idle (ASVS 11.7.2).
                resident: !!rec.key,
                activateAt: activationOf(rec),
                active: dekHeld(rec) && rec.status !== 'destroyed' &&
                  (currentDek(rec.scope, rec.realm, rec.cls, true) || {})
                    .id === rec.id });
  });
  rows.sort(function (a, b) {
    return (a.realm + '|' + a.cls).localeCompare(b.realm + '|' + b.cls) ||
           a.createdAt - b.createdAt;
  });
  log.debug("Leaving dataKeys().");
  return rows;
}

// ---------------------------------------------------------------------------
// ENCRYPTIONS PER DATA KEY (ASVS 5.0.0 11.3.4, 2026-11-30).
//
// A value is sealed with AES-256-GCM under a random 96-bit IV, and NIST SP
// 800-38D section 8.3 bounds that construction at 2^32 invocations of one
// key: past it the chance that two IVs collide, which gives away the GCM
// authentication key, is above 2^-32. A data key rotated only by AGE
// (`keys.dataKeyRotationDays`) is unbounded in COUNT. rcbj: rotate on usage
// as well. So every encryption under a stored AES-GCM data key is counted
// against `keys.dataKeyMaxEncryptions` (2^31 by default, never more than
// 2^32), and the key is rotated before the bound.
//
// **THE COUNT IS THE STORE'S, IN BLOCKS.** Every process and every node seals
// under the same key, and a round trip per encryption is not affordable. So a
// process RESERVES a block of encryptions (`keys.dataKeyEncryptionBlock`) and
// seals only inside the blocks it holds. The reservation is a member of the
// key's own data-key row, `reserved`, the total ever reserved for that key,
// and it is ADDED TO UNDER THE ROW'S LOCK by `writeDekRow()`'s merge: the
// merge reads the stored total, writes total + block, and the block is
// (total, total + block]. The row lock (`mergeKeys()`, `FOR UPDATE`) makes
// two processes' additions serial, so no two blocks overlap and no
// reservation is lost; a store with no merge (an `ldif` file) has one
// process, which adds in memory and writes the row. The row's change is
// replicated like every data-key row, so every process sees the total.
//
// * **A NEW KEY'S FIRST BLOCK IS ITS CREATOR'S** (`makeDek()`): nobody else
//   can seal under a key whose row it has not read, and the row carries the
//   block.
// * **A PROCESS ASKS FOR ITS NEXT BLOCK AT HALF A BLOCK LEFT**, so a seal
//   rarely waits for the store.
// * **THE ADVANCE, AND ITS THREE LIMITS.** A process with no block left may
//   seal a few more under the key while its reservation is on its way, so a
//   first seal under a key it adopted does not fail. (1) THE BOUND:
//   `advanceSize()`, at most 64 per key per process, or a sixty-fourth of
//   `keys.dataKeyMaxEncryptions` when that is smaller, and none past the
//   total this process last saw. (2) WHAT CHARGES IT: the next reservation
//   this process writes asks for its block PLUS what it sealed in advance
//   (`asksOf()`), so the store's total covers it, and the advance is free
//   again only once that has landed. A store that is down leaves the process
//   with that one advance and nothing more. (3) A CRASH BEFORE THE
//   RESERVATION LANDS: those encryptions, at most the advance, are never
//   counted. The bound may not be set above 2^32 less 2^24, and that 2^24 of
//   headroom absorbs 2^18 such crashes (or stale-total overshoots, two
//   processes each passing the bound by their advance) per key lifetime;
//   rotation is asked for at three quarters of the bound, which leaves a
//   further quarter. `tests/data_key_usage.js` H holds the crash case.
//   Every other seal past what is held is REFUSED (`STS-KEYS-0245`), and a
//   reservation that cannot be written (`STS-KEYS-0246`) leaves the process
//   with nothing but that advance: a store that is down never lets a process
//   seal without limit.
// * **ROTATION AT THREE QUARTERS OF THE BOUND.** When a reservation takes the
//   total to `USAGE_HIGH_WATER` of the bound and the slot has no successor,
//   the process queues a run of `keys.data-key-usage-rotate` (the scheduler's
//   own manual-run door, one queued run whatever asks), which rotates every
//   such slot through `rotateDeks()` — the same act as the yearly rotation,
//   with its activation lead and its re-encryption after. The job also runs
//   hourly, so a lost request is caught. The quarter left covers the
//   activation lead and every block already out.
// * **AES-SIV KEYS ARE NOT BOUND.** SIV derives its IV from the value and is
//   misuse resistant (RFC 5297); `keys.directoryCipher` makes them.
// * **A DERIVED KEY IS COUNTED IN THIS PROCESS.** Where nothing is stored the
//   key is derived from the ephemeral key-encryption key and its id, and the
//   sibling threads of one container derive the same one. Each process seals
//   under the shared derived key at most the bound divided by the processes
//   that could share it, then under one derived for it alone (`nextDerived()`:
//   a generation and this process's tag in the id), which only it counts.
// * **A KEY MADE BEFORE THIS BUILD STARTS AT ZERO.** Nothing counted its
//   encryptions, and the yearly rotation is what bounds it.
// ---------------------------------------------------------------------------
// NIST SP 800-38D section 8.3: random 96-bit IVs, at most 2^32 invocations,
// less 2^24 for the advances (at most 64 a process a key) that can pass a
// bound every process last saw: room for 2^18 processes.
const GCM_RANDOM_IV_LIMIT = CommonProperties.GCM_RANDOM_IV_LIMIT;
const DEFAULT_ENCRYPTION_BOUND = CommonProperties.DEFAULT_ENCRYPTION_BOUND;
const DEFAULT_ENCRYPTION_BLOCK = CommonProperties.DEFAULT_ENCRYPTION_BLOCK;
// The share of the bound at which a rotation is asked for.
const USAGE_HIGH_WATER = CommonProperties.USAGE_HIGH_WATER;
// The most a process seals under a key with no block held, charged later.
const ADVANCE_MAX = CommonProperties.ADVANCE_MAX;
// This process's tag in the id of a derived key only it seals under.
let usageTag = '';

/**
 * The most encryptions one AES-GCM data key may make, from
 * `keys.dataKeyMaxEncryptions`, never above 2^32.
 *
 * @returns the bound
 */
function encryptionBound() {
  log.debug("Entering encryptionBound().");
  let n = 0;
  try {
    n = Math.floor(Number(config.value('keys.dataKeyMaxEncryptions')));
  } catch (e) {
    log.debug("Caught in encryptionBound(): " + ((e && e.message) || e));
    n = 0;
  }
  if (!(n >= 1)) {
    n = DEFAULT_ENCRYPTION_BOUND;
  }
  log.debug("Leaving encryptionBound().");
  return Math.min(n, GCM_RANDOM_IV_LIMIT);
}

/**
 * How many encryptions a process reserves at once: the setting, never more
 * than a sixty-fourth of the bound and never less than one.
 *
 * @returns the block
 */
function encryptionBlock() {
  log.debug("Entering encryptionBlock().");
  let n = 0;
  try {
    n = Math.floor(Number(config.value('keys.dataKeyEncryptionBlock')));
  } catch (e) {
    log.debug("Caught in encryptionBlock(): " + ((e && e.message) || e));
    n = 0;
  }
  if (!(n >= 1)) {
    n = DEFAULT_ENCRYPTION_BLOCK;
  }
  log.debug("Leaving encryptionBlock().");
  return Math.max(1, Math.min(n, Math.floor(encryptionBound() / 64)));
}

// The most a process seals with no block held (see the header).
function advanceSize() {
  log.debug("Entering advanceSize().");
  log.debug("Leaving advanceSize().");
  return Math.min(ADVANCE_MAX, Math.floor(encryptionBound() / 64));
}

// The total at which a rotation is asked for.
function usageHighWater(bound) {
  log.debug("Entering usageHighWater().");
  log.debug("Leaving usageHighWater().");
  return Math.max(1, Math.ceil(bound * USAGE_HIGH_WATER));
}

// Whether encryptions under this key are bounded: an AES-GCM key. An
// AES-SIV key is misuse resistant and is not; the digest key makes HMACs.
function usageBounded(rec) {
  log.debug("Entering usageBounded().");
  // A key dropped while idle (ASVS 11.7.2) is still held and still bounded:
  // its cipher is the record's, read without bringing the key back.
  const out = !!rec && dekHeld(rec) && rec.cls !== DIGEST_CLASS &&
    (rec.key ? crypto.dekAlgOf(rec.key) : (rec.alg || 'aes-256-gcm')) ===
      'aes-256-gcm';
  log.debug("Leaving usageBounded().");
  return out;
}

// How many encryptions this process may make under a derived key: all of
// the bound under one only it derives, the bound shared among every process
// that could derive the first one (the front and its worker threads).
function derivedCap(rec) {
  log.debug("Entering derivedCap().");
  const bound = encryptionBound();
  if (rec.gen) {
    log.debug("Leaving derivedCap(). Its own.");
    return bound;
  }
  let sharers = 1;
  try {
    sharers += Math.max(0, Number(config.value('workers.requestCount')) || 0) +
      Math.max(0, Number(config.value('workers.surfaceCount')) || 0);
  } catch (e) {
    log.debug("Caught in derivedCap(): " + ((e && e.message) || e));
    sharers = 1;
  }
  log.debug("Leaving derivedCap(). Shared by " + sharers + ".");
  return Math.max(1, Math.floor(bound / sharers));
}

// This process's tag in a derived key's id: random, made once.
function processUsageTag() {
  log.debug("Entering processUsageTag().");
  if (!usageTag) {
    usageTag = crypto.randomBytes(6).toString('hex');
  }
  log.debug("Leaving processUsageTag().");
  return usageTag;
}

// The derived key this process seals under once it has used its share of
// the one before: a generation higher, with this process's tag.
function nextDerived(rec) {
  log.debug("Entering nextDerived().");
  const wk = wrappingKeyOf(rec.scope);
  if (!wk) {
    log.debug("Leaving nextDerived(). No key for the scope.");
    return null;
  }
  const next = deriveDekFor(rec.scope, rec.realm, rec.cls, wk,
                            (Number(rec.gen) || 0) + 1, processUsageTag());
  const slot = dekSlot(rec.scope, rec.realm, rec.cls);
  derivedHere.set(slot, next);
  dekActive.set(slot, { id: next.id, until: Infinity });
  log.info('keystore: the derived data key for "' + rec.cls + '" in the "' +
           rec.realm + '" realm reached its encryptions (' + derivedCap(rec) +
           '); this process now seals under a successor of its own.');
  log.debug("Leaving nextDerived().");
  return next;
}

// One encryption under a derived key, counted here.
function takeDerived(rec) {
  log.debug("Entering takeDerived().");
  if ((Number(rec.used) || 0) < derivedCap(rec)) {
    rec.used = (Number(rec.used) || 0) + 1;
    log.debug("Leaving takeDerived(). Taken.");
    return true;
  }
  log.debug("Leaving takeDerived(). Its share is used.");
  return false;
}

// Whether a slot has a key activated after this one: a successor, current or
// waiting, so no rotation need be asked for.
function hasSuccessor(rec) {
  log.debug("Entering hasSuccessor().");
  const at = activationOf(rec);
  let found = false;
  deks.forEach(function (other) {
    if (!found && other.id !== rec.id && other.scope === rec.scope &&
        other.realm === rec.realm && other.cls === rec.cls &&
        !other.derived && other.status !== 'destroyed' &&
        activationOf(other) > at) {
      found = true;
    }
  });
  log.debug("Leaving hasSuccessor(). " + found);
  return found;
}

/**
 * Asks the scheduler to rotate a key past the high-water mark: one queued run
 * of `keys.data-key-usage-rotate`, once per key in this process. The module
 * is required here, lazily: it requires `helpers`, which requires this file.
 *
 * @param rec - the data key
 */
function askUsageRotation(rec) {
  log.debug("Entering askUsageRotation().");
  if (rec.usageRotationAsked || rec.derived || hasSuccessor(rec)) {
    log.debug("Leaving askUsageRotation(). Not needed.");
    return;
  }
  rec.usageRotationAsked = true;
  let answer = null;
  let why = '';
  try {
    answer = require('./data_key_rotation').requestUsageRotation({
      id: rec.id, scope: rec.scope, realm: rec.realm, cls: rec.cls,
      reserved: Number(rec.reserved) || 0, bound: encryptionBound() });
  } catch (e) {
    log.debug("Caught in askUsageRotation(): " + ((e && e.message) || e));
    why = (e && e.message) || String(e);
  }
  if (answer && answer.ok) {
    log.info('keystore: the data key "' + rec.id + '" (' + rec.cls +
             ', "' + rec.realm + '" realm) has ' + rec.reserved +
             ' of its ' + encryptionBound() + ' encryptions reserved; its ' +
             'rotation was asked for.');
  } else {
    log.warn(errorCodes.tag('STS-KEYS-0247') + 'keystore: the rotation of ' +
             'the data key "' + rec.id + '" (' + rec.cls + ', "' +
             rec.realm + '" realm), which has ' + rec.reserved + ' of its ' +
             encryptionBound() + ' encryptions reserved, could not be asked ' +
             'for: ' + (why || (answer && answer.why) || 'no answer') +
             '. The hourly keys.data-key-usage-rotate run rotates it.');
  }
  log.debug("Leaving askUsageRotation().");
}

/**
 * Queues a reservation of the next block of encryptions under a key, in its
 * data-key row; a no-op while one is on its way, where nothing is stored, or
 * where the bound is spent and nothing waits to be charged.
 *
 * @param rec - the data key
 * @returns the row write's promise, or null when nothing was queued
 */
function askForBlock(rec) {
  log.debug("Entering askForBlock().");
  if (rec.asking || rec.derived || !deksStored() ||
      rec.status === 'destroyed' || !wrappingKeyOf(rec.scope)) {
    log.debug("Leaving askForBlock(). Not now.");
    return null;
  }
  if ((Number(rec.reserved) || 0) >= encryptionBound() &&
      !(Number(rec.advanced) > 0)) {
    askUsageRotation(rec);
    log.debug("Leaving askForBlock(). The bound is reserved.");
    return null;
  }
  rec.asking = true;
  log.debug("Leaving askForBlock(). Queued.");
  return queueWrite(dekRowKey(rec.scope, rec.realm),
                    { scope: rec.scope, realm: rec.realm }, writeDekRow);
}

/**
 * One encryption under a key, from what this process holds: a block, else
 * the advance. False when neither allows it.
 *
 * @param rec - the data key a value is about to be sealed under
 * @returns true when the encryption may be made
 */
function takeEncryption(rec) {
  log.debug("Entering takeEncryption().");
  if (!usageBounded(rec)) {
    log.debug("Leaving takeEncryption(). Not bounded.");
    return true;
  }
  if (rec.derived) {
    log.debug("Leaving takeEncryption(). Derived.");
    return takeDerived(rec);
  }
  if ((Number(rec.lease) || 0) > 0) {
    rec.lease -= 1;
    rec.used = (Number(rec.used) || 0) + 1;
    if (rec.lease <= Math.floor(encryptionBlock() / 2)) {
      askForBlock(rec);
    }
    log.debug("Leaving takeEncryption(). From a block.");
    return true;
  }
  askForBlock(rec);
  const advanced = Number(rec.advanced) || 0;
  if (advanced < advanceSize() &&
      (Number(rec.reserved) || 0) + advanced + 1 <= encryptionBound()) {
    rec.advanced = advanced + 1;
    rec.used = (Number(rec.used) || 0) + 1;
    log.debug("Leaving takeEncryption(). In advance.");
    return true;
  }
  log.debug("Leaving takeEncryption(). Nothing held.");
  return false;
}

// A seal refused for want of encryptions: said once per key until a block
// arrives (a refusal is a state, not an event to log per value).
function refuseSeal(rec) {
  log.debug("Entering refuseSeal().");
  if (!rec.refusalLogged) {
    rec.refusalLogged = true;
    const bound = encryptionBound();
    log.error(errorCodes.tag('STS-KEYS-0245') + 'keystore: a value was not ' +
              'sealed under the data key "' + rec.id + '" (' + rec.cls +
              ', "' + rec.realm + '" realm): ' +
              ((Number(rec.reserved) || 0) >= bound
                ? 'its ' + bound + ' encryptions are spent and its ' +
                  'successor is not current yet'
                : 'this process holds no reserved encryptions under it and ' +
                  'the store has not answered its reservation') +
              '. Further values under it are refused until it has.');
  }
  log.debug("Leaving refuseSeal().");
}

/**
 * The data key a value is sealed under now, with one encryption taken from
 * what this process holds: false when the key has none left for it (the
 * value must not be sealed), null when there is no key.
 *
 * @param scope - the DEK scope
 * @param realm - the DEK realm
 * @param cls - the data class
 * @returns the key record, false, or null
 */
function sealingDek(scope, realm, cls) {
  log.debug("Entering sealingDek().");
  const rec = activeDek(scope, realm, cls);
  if (!rec) {
    log.debug("Leaving sealingDek(). No key.");
    return null;
  }
  if (takeEncryption(rec)) {
    log.debug("Leaving sealingDek().");
    return rec;
  }
  if (rec.derived) {
    const next = nextDerived(rec);
    if (next && takeEncryption(next)) {
      log.debug("Leaving sealingDek(). A successor of its own.");
      return next;
    }
  }
  refuseSeal(rec);
  log.debug("Leaving sealingDek(). Refused.");
  return false;
}

// The reservations a data-key row write carries: every key of the row this
// process is asking a block for, with what it asks and what it charges.
function asksOf(scope, realm) {
  log.debug("Entering asksOf().");
  const asks = new Map();
  const block = encryptionBlock();
  deks.forEach(function (rec) {
    if (rec.asking && rec.scope === scope && rec.realm === realm &&
        !rec.derived) {
      const adv = Number(rec.advanced) || 0;
      const wanted = Math.max(block, Number(rec.askWant) || 0);
      rec.askWant = 0;
      asks.set(rec.id, { rec: rec, ask: wanted + adv, adv: adv,
                         localBase: Number(rec.reserved) || 0,
                         base: undefined });
    }
  });
  log.debug("Leaving asksOf(). " + asks.size + ".");
  return asks;
}

// Applies the reservations to a merged row under its lock: each key's total
// is the STORED total plus what this process asks.
function applyAsks(row, theirs, asks) {
  log.debug("Entering applyAsks().");
  const stored = new Map();
  (theirs ? theirs.deks : []).forEach(function (one) {
    stored.set(String(one.id), Number(one.reserved) || 0);
  });
  row.deks.forEach(function (item) {
    const a = asks.get(String(item.id));
    if (!a || item.status === 'destroyed') {
      return;
    }
    a.base = stored.has(String(item.id)) ? stored.get(String(item.id))
                                         : a.localBase;
    item.reserved = a.base + a.ask;
  });
  log.debug("Leaving applyAsks().");
}

// What a written reservation grants: the block (base, base + ask], less what
// passes the bound, less the advance it charges.
function grantAsks(asks) {
  log.debug("Entering grantAsks().");
  const bound = encryptionBound();
  asks.forEach(function (a) {
    const rec = a.rec;
    rec.asking = false;
    if (a.base === undefined) {
      return;
    }
    const top = a.base + a.ask;
    rec.reserved = Math.max(Number(rec.reserved) || 0, top);
    const usable = Math.max(0, Math.min(top, bound) - a.base);
    rec.advanced = Math.max(0, (Number(rec.advanced) || 0) - a.adv);
    rec.lease = (Number(rec.lease) || 0) + Math.max(0, usable - a.adv);
    if (rec.lease > 0) {
      rec.refusalLogged = false;
    }
    if (top >= usageHighWater(bound)) {
      askUsageRotation(rec);
    }
  });
  log.debug("Leaving grantAsks().");
}

// A reservation the store did not take: nothing granted, and said.
// A DATA-KEY ROW THE STORE WILL NOT TAKE IS A STATE, NOT AN EVENT (the
// rule against a failure log line per event). While the store refuses,
// every seal past a block re-asks and every ask is a failed write, so
// the first failure is said (STS-KEYS-0246) and the outage begins; the
// rest are counted, and said again as one summary at most every
// RESERVATION_SUMMARY_MS, on the next failure after it (no timer); the
// first reservation that lands says the outage is over, with the count.
const RESERVATION_SUMMARY_MS = CommonProperties.RESERVATION_SUMMARY_MS;
let reservationOutage = null;

// One failed reservation write: the outage begun, or counted.
function noteReservationFailure(asks, why) {
  log.debug("Entering noteReservationFailure().");
  const now = Date.now();
  // A Map, data key id -> its ask.
  const asked = Array.from(asks ? asks.values() : []);
  const ids = asked.map(function (a) {
    return a.rec.id;
  });
  if (!reservationOutage) {
    reservationOutage = { since: now, failures: 1, keys: new Set(ids),
                          why: String(why || ''), summarisedAt: now };
    const first = asked[0];
    log.error(errorCodes.tag('STS-KEYS-0246') + 'keystore: reservations ' +
              'of encryptions under data encryption keys cannot be ' +
              'written to the store: ' + why + (first ? ' (first: ' +
              first.ask + ' under "' + first.rec.id + '", ' + first.rec.cls +
              ', "' + first.rec.realm + '" realm)' : '') + '. This process ' +
              'seals under each key only what it already holds; further ' +
              'failures are counted and summarised, and the recovery is ' +
              'said.');
    log.debug("Leaving noteReservationFailure(). Begun.");
    return true;
  }
  reservationOutage.failures += 1;
  ids.forEach(function (id) {
    reservationOutage.keys.add(id);
  });
  reservationOutage.why = String(why || reservationOutage.why);
  if (now - reservationOutage.summarisedAt >= RESERVATION_SUMMARY_MS) {
    reservationOutage.summarisedAt = now;
    log.warn(errorCodes.tag('STS-KEYS-0246') + 'keystore: reservations ' +
             'of encryptions still cannot be written, ' +
             reservationOutage.failures + ' failed write(s) over ' +
             reservationOutage.keys.size + ' data key(s) since ' +
             new Date(reservationOutage.since).toISOString() + ': ' +
             reservationOutage.why + '.');
  }
  log.debug("Leaving noteReservationFailure(). Counted.");
  return false;
}

// A reservation landed: an outage, if there was one, is over.
function noteReservationRecovered() {
  log.debug("Entering noteReservationRecovered().");
  if (reservationOutage) {
    log.info('keystore: reservations of encryptions are written to the ' +
             'store again, after ' + reservationOutage.failures +
             ' failed write(s) over ' + reservationOutage.keys.size +
             ' data key(s) since ' +
             new Date(reservationOutage.since).toISOString() + '.');
    reservationOutage = null;
  }
  log.debug("Leaving noteReservationRecovered().");
}

/**
 * The reservation outage this process is in, or null: when it began, how
 * many writes failed over how many keys, and the last reason.
 *
 * @returns the outage, or null
 */
function reservationOutageOf() {
  log.debug("Entering reservationOutageOf().");
  log.debug("Leaving reservationOutageOf().");
  return reservationOutage ? {
    since: reservationOutage.since, failures: reservationOutage.failures,
    keys: reservationOutage.keys.size, why: reservationOutage.why } : null;
}

function failAsks(asks, _why) {
  log.debug("Entering failAsks().");
  asks.forEach(function (a) {
    a.rec.asking = false;
  });
  log.debug("Leaving failAsks().");
}

// Every key of a data-key row is no longer asking (ASVS 11.3.4): the write
// that would have carried its reservation failed or was abandoned, so the
// next seal under it asks again rather than finding a request outstanding.
function releaseAsks(scope, realm) {
  log.debug("Entering releaseAsks().");
  deks.forEach(function (rec) {
    if (rec.scope === scope && rec.realm === realm) {
      rec.asking = false;
    }
  });
  log.debug("Leaving releaseAsks().");
}

// A queued row write that was abandoned (the store replaced, the realm
// removed): a data-key row's reservations are released.
function abandonedRow(rowKey, payload) {
  log.debug("Entering abandonedRow().");
  if (String(rowKey).indexOf(DEK_ROW_PREFIX) === 0 && payload) {
    releaseAsks(payload.scope, payload.realm);
  }
  log.debug("Leaving abandonedRow().");
}

/**
 * Reserves encryptions under the current data key of a class now and waits
 * for the store: what a caller about to seal a batch asks first (the bulk
 * import, a cell conversion), and what a test asks. With `count`, it asks
 * until this process holds that many or the bound is reached.
 *
 * @param label - the data class
 * @param tier - the tier
 * @param options - `{ realm, count }`: the ambient realm and one block by
 *   default
 * @returns a promise of `{ id, lease, reserved, bound }`, or null without a
 *   key
 */
async function reserveEncryptions(label, tier, options) {
  log.debug("Entering reserveEncryptions().");
  const realm = options && options.realm !== undefined
    ? options.realm : realms.currentId();
  const want = Math.max(1, Math.floor(Number(options && options.count) || 1));
  const rec = activeDek(dekScopeFor(tier), dekRealm(realm), dekClass(label));
  if (!rec) {
    log.debug("Leaving reserveEncryptions(). No key.");
    return null;
  }
  const answer = function () {
    return { id: rec.id, lease: Number(rec.lease) || 0,
             reserved: Number(rec.reserved) || 0, bound: encryptionBound() };
  };
  if (!usageBounded(rec) || rec.derived) {
    log.debug("Leaving reserveEncryptions(). Not reserved in the store.");
    return answer();
  }
  // At most one round per block wanted and two more; each round is one
  // reservation, or a wait for the one already on its way.
  const rounds = Math.ceil(want / encryptionBlock()) + 2;
  for (let i = 0; i < rounds; i++) {
    const before = Number(rec.reserved) || 0;
    await (askForBlock(rec) || settle(dekRowKey(rec.scope, rec.realm)));
    if ((Number(rec.lease) || 0) >= want ||
        (Number(rec.reserved) || 0) >= encryptionBound() ||
        ((Number(rec.reserved) || 0) === before && !rec.asking)) {
      break;
    }
  }
  log.debug("Leaving reserveEncryptions().");
  return answer();
}

/**
 * Whether this process may seal `count` more values now, from its block and
 * its advance, under the current data key of a class: what a caller that can
 * wait asks before it seals, so that it waits (`reserveEncryptions()`) where
 * `seal()` would refuse it (#3293). True without a key, or where nothing is
 * reserved in a store: `seal()` answers for those.
 *
 * @param label - the data class
 * @param tier - the tier
 * @param options - `{ realm, count }`: the ambient realm and one by default
 * @returns true when it may
 */
function holdsEncryptions(label, tier, options) {
  log.debug("Entering holdsEncryptions().");
  const realm = options && options.realm !== undefined
    ? options.realm : realms.currentId();
  const want = Math.max(1, Math.floor(Number(options && options.count) || 1));
  const rec = activeDek(dekScopeFor(tier), dekRealm(realm), dekClass(label));
  const held = !rec || !usageBounded(rec) || !!rec.derived ||
    (Number(rec.lease) || 0) +
      Math.max(0, advanceSize() - (Number(rec.advanced) || 0)) >= want;
  log.debug("Leaving holdsEncryptions(). " + held);
  return held;
}

/**
 * Reserves a block under the current key of each slot named, for a pass
 * about to re-seal into them, and waits for the rows.
 *
 * @param slots - `[{ scope, realm, cls }]`
 * @returns a promise, resolved when the rows have landed
 */
function reserveForSlots(slots) {
  log.debug("Entering reserveForSlots().");
  const block = encryptionBlock();
  (slots || []).forEach(function (one) {
    const rec = currentDek(one.scope, one.realm, one.cls);
    if (rec && usageBounded(rec) && !rec.derived &&
        (Number(rec.lease) || 0) < block) {
      askForBlock(rec);
    }
  });
  log.debug("Leaving reserveForSlots().");
  return awaitDekRows();
}

/**
 * The current data keys whose reserved encryptions have passed the
 * high-water mark and that have no successor: what
 * `keys.data-key-usage-rotate` rotates.
 *
 * @returns `[{ id, scope, realm, cls, reserved, bound }]`
 */
function usageDue() {
  log.debug("Entering usageDue().");
  const out = [];
  if (!deksStored()) {
    log.debug("Leaving usageDue(). Nothing stored.");
    return out;
  }
  const bound = encryptionBound();
  const high = usageHighWater(bound);
  deks.forEach(function (rec) {
    if (rec.derived || rec.status === 'destroyed' || !usageBounded(rec) ||
        !wrappingKeyOf(rec.scope) || !realmDefinedHere(rec.realm) ||
        (Number(rec.reserved) || 0) < high || hasSuccessor(rec)) {
      return;
    }
    // A PEEK (ASVS 11.7.2): which key is current, without unwrapping one
    // dropped while idle every time the job asks.
    const current = currentDek(rec.scope, rec.realm, rec.cls, true);
    if (!current || current.id !== rec.id) {
      return;
    }
    out.push({ id: rec.id, scope: rec.scope, realm: rec.realm, cls: rec.cls,
               reserved: Number(rec.reserved) || 0, bound: bound });
  });
  log.debug("Leaving usageDue(). " + out.length + ".");
  return out;
}

/**
 * A promise of the data-key rows landing while a reservation of encryptions
 * is on its way, or null when none is.
 *
 * @returns the promise, or null
 */
function encryptionsArriving() {
  log.debug("Entering encryptionsArriving().");
  let asking = false;
  deks.forEach(function (rec) {
    if (rec.asking) {
      asking = true;
    }
  });
  log.debug("Leaving encryptionsArriving(). " + asking);
  return asking ? awaitDekRows() : null;
}

/**
 * The bound and the block, for the console and the API.
 *
 * @returns `{ maxEncryptions, encryptionBlock, highWater }`
 */
function encryptionLimits() {
  log.debug("Entering encryptionLimits().");
  const bound = encryptionBound();
  log.debug("Leaving encryptionLimits().");
  return { maxEncryptions: bound, encryptionBlock: encryptionBlock(),
           highWater: usageHighWater(bound) };
}


// ---------------------------------------------------------------------------
// THE DEK LIFECYCLE (#391 P2): ROTATION, RE-SEALING, DESTRUCTION, AND A
// ROTATED KEY-ENCRYPTION KEY.
//
// rcbj's decision: a yearly scheduled rotation of every DEK, with a
// re-encryption job, and rotation by hand from the console and the API; a
// rotated key-encryption key RE-WRAPS the DEKs rather than re-encrypting the
// store. The jobs are `common/data_key_rotation.ts`'s; the mechanism is here.
//
//   * **ROTATE** publishes a new DEK for a slot with `activateAt` a lead time
//     ahead (`keys.dataKeyActivationLeadSeconds`), so every process holds it
//     before anything is sealed under it. The previous DEK is then
//     SUPERSEDED: it still opens, nothing new is sealed under it.
//   * **RESEAL** (`reseal()`) opens a value under a superseded DEK and seals it
//     again under the current DEK of the same scope, realm and class — the
//     DEK records all three, so a re-sealer needs to know nothing about what
//     the value is.
//   * **DESTROY** forgets a superseded DEK once nothing in the store is
//     sealed under it and it has been superseded for
//     `keys.dataKeyRetireAfterDays`. Destruction is written to the row and
//     wins every merge, so no process's stale copy brings the key back.
//   * **A ROTATED KEK** is read as `keys.previousKek*` beside the new one: a
//     DEK that unwraps only under the previous key is re-wrapped under the
//     new one at start and written back. Once every row has been re-wrapped,
//     the previous key is no longer needed.
// ---------------------------------------------------------------------------
let previousKek = null;
// THE PREVIOUS CELL KEY (#2220), read beside the cell key while it is being
// rotated: a data key of this cell's scope that unwraps only under it is
// re-wrapped under `cellKek`, exactly as `previousKek` does for the service
// scope. Null everywhere else.
let previousCellKek = null;

// ---------------------------------------------------------------------------
// A KEY-ENCRYPTION KEY IN A KEY MANAGEMENT SERVICE (#391 P3). `secrets.js`
// hands back a HANDLE for `vault-transit`, `aws-kms`, `gcp-kms`,
// `azure-keys` and `pkcs11` (#1955; the cell key may be one too) rather
// than bytes:
// it wraps and unwraps a DEK in the KMS, asynchronously, and the key never
// enters this process. Everything below asks `isRemote()` and either calls
// the handle or does what it always did with bytes.
// ---------------------------------------------------------------------------
function isRemote(wk) {
  log.debug("Entering isRemote().");
  log.debug("Leaving isRemote().");
  return !!(wk && typeof wk === 'object' && wk.remote === true);
}

// ---------------------------------------------------------------------------
// A KEY-ENCRYPTION KEY READ INTO THIS PROCESS IS HELD AS A KeyObject (ASVS
// 11.7.2, 2026-11-30). Until then `kek` held what the provider handed back —
// hex or base64 TEXT, or a Buffer — for the life of the process, and every
// wrap decoded another Buffer of it. Now the bytes are decoded once into a
// secret KeyObject (node's native memory, out of the JavaScript heap and so
// out of a heap snapshot), a Buffer the provider handed back is zeroed, and
// `crypto.js` hands the KeyObject to HKDF without copying it. A text the
// provider handed back is a string and is RELEASED, not wiped: there is no
// other verb for a string. A KMS or HSM key is a handle and is returned as
// it is. **The KEK is still resident** — it has to be, or nothing opens —
// unless it is in a KMS or an HSM (`keys.kekProvider`), which rcbj kept
// opt-in; `docs/v1.3.x/key-management.md` says so.
// ---------------------------------------------------------------------------
function heldKek(read) {
  log.debug("Entering heldKek().");
  if (read === null || read === undefined || isRemote(read)) {
    log.debug("Leaving heldKek(). A handle, or nothing.");
    return read;
  }
  const key = crypto.kekKeyObject(read);
  if (Buffer.isBuffer(read)) {
    read.fill(0);
  }
  log.debug("Leaving heldKek(). A KeyObject.");
  return key;
}

// Unwraps a wrapped DEK under one key, local or remote. A promise either way.
function unwrapUnder(wk, wrapped, rec) {
  log.debug("Entering unwrapUnder().");
  if (isRemote(wk)) {
    log.debug("Leaving unwrapUnder(). The KMS.");
    return Promise.resolve().then(function () {
      return wk.unwrap(wrapped, dekAad(rec));
    }).then(function (key) {
      if (!Buffer.isBuffer(key) || (key.length !== 32 && key.length !== 64)) {
        throw new Error(errorCodes.tag('STS-KEYS-0103') + 'the KMS ' +
                        'unwrapped something that is not a 32- or 64-byte ' +
                        'key');
      }
      return key;
    });
  }
  log.debug("Leaving unwrapUnder(). Local.");
  return Promise.resolve().then(function () {
    return crypto.unwrapDek(wk, wrapped, dekAad(rec));
  });
}

// A KMS unwrap started for a DEK this process found wrapped and not yet
// unwrapped (`dekFor()`); one at a time per DEK.
const unwrapping = new Map();
function unwrapLater(rec, wk) {
  log.debug("Entering unwrapLater().");
  if (!unwrapping.has(rec.id)) {
    unwrapping.set(rec.id, unwrapUnder(wk, rec.wrapped, rec).then(
      function (key) {
        rec.key = crypto.dekKeyObject(key);
        rec.usedAt = Date.now();
        rec.evicted = false;
      }, function (e) {
        log.error(errorCodes.tag('STS-KEYS-0103') + 'keystore: the data ' +
                  'encryption key "' + rec.id + '" could not be unwrapped ' +
                  'by the key management service: ' + e.message);
      }).then(function () {
      unwrapping.delete(rec.id);
    }));
  }
  log.debug("Leaving unwrapLater().");
}

// WRAPS EVERY DEK OF A ROW THAT IS WAITING FOR THE KMS — made here, or
// re-wrapped after a rotation — before the row is written: a row never
// carries an unwrapped DEK, or a DEK without its wrap.
async function wrapPending(scope, realm) {
  log.debug("Entering wrapPending().");
  const waiting = [];
  deks.forEach(function (rec) {
    if (rec.scope === scope && rec.realm === realm && rec.needsWrap &&
        rec.key && rec.status !== 'destroyed') {
      waiting.push(rec);
    }
  });
  for (const rec of waiting) {
    const wk = wrappingKeyOf(rec.scope);
    if (!isRemote(wk)) {
      rec.wrapped = crypto.wrapDek(wk, rec.key, dekAad(rec));
    } else {
      // The KMS adapter takes bytes: a copy of the KeyObject's, zeroed once
      // the wrap has answered (ASVS 11.7.2).
      const bytes = crypto.exportSecretKey(rec.key);
      try {
        rec.wrapped = await wk.wrap(bytes, dekAad(rec));
      } finally {
        bytes.fill(0);
      }
    }
    rec.wrappedAt = Math.max(Date.now(), (Number(rec.wrappedAt) || 0) + 1);
    rec.needsWrap = false;
  }
  log.debug("Leaving wrapPending(). " + waiting.length + " wrapped.");
}

// Unwraps a stored DEK under its scope's key, or — for the service scope —
// under the previous key-encryption key, marking it to be re-wrapped. Either
// key may be bytes or a key management service's handle.
async function unwrapWithRotation(rec, wk) {
  log.debug("Entering unwrapWithRotation().");
  try {
    const key = await unwrapUnder(wk, rec.wrapped, rec);
    log.debug("Leaving unwrapWithRotation(). Under the current key.");
    return key;
  } catch (e) {
    // THE SCOPE'S OWN PREVIOUS KEY: the service key's for the service
    // scope, the cell key's (#2220) for this cell's.
    const previous = rec.scope === 'service' ? previousKek
      : rec.scope === ownCellScope() ? previousCellKek : null;
    if (!previous) {
      throw e;
    }
    log.debug("Caught in unwrapWithRotation(): " + ((e && e.message) || e) +
              "; trying the scope's previous key-encryption key.");
    const key = await unwrapUnder(previous, rec.wrapped, rec);
    rec.rewrap = true;
    log.debug("Leaving unwrapWithRotation(). Under the previous key.");
    return key;
  }
}

// Re-wraps under the current key-encryption key every DEK that unwrapped only
// under the previous one, and queues their rows. Answers how many.
function rewrapRotated() {
  log.debug("Entering rewrapRotated().");
  const rows = new Set();
  let count = 0;
  let previous = 0;
  deks.forEach(function (rec) {
    if (!dekHeld(rec) || rec.status === 'destroyed' || rec.derived) {
      return;
    }
    const wk = wrappingKeyOf(rec.scope);
    if (rec.rewrap) {
      previous += 1;
    }
    // A KMS key rotated INSIDE the KMS (a new Transit version): the DEK
    // unwraps, and is moved to the newest version.
    if (!rec.rewrap && isRemote(wk) && typeof wk.isStale === 'function' &&
        rec.wrapped && wk.isStale(rec.wrapped)) {
      rec.rewrap = true;
    }
    if (!rec.rewrap) {
      return;
    }
    if (isRemote(wk)) {
      // Wrapped by the KMS when its row is written (`wrapPending()`).
      rec.needsWrap = true;
      rec.rewrap = false;
      rows.add(rec.scope + '\n' + rec.realm);
      count += 1;
      return;
    }
    if (!rec.key && !rehydrateDek(rec)) {
      return;
    }
    rec.wrapped = crypto.wrapDek(wk, rec.key, dekAad(rec));
    // LATER THAN THE WRAP IT REPLACES, whatever this clock says: the row's
    // merge keeps the newer `wrappedAt`, and a stamp from a node whose clock
    // ran ahead would otherwise keep the wrap under the previous key.
    rec.wrappedAt = Math.max(Date.now(), (Number(rec.wrappedAt) || 0) + 1);
    rec.rewrap = false;
    rows.add(rec.scope + '\n' + rec.realm);
    count += 1;
  });
  rows.forEach(function (both) {
    const parts = both.split('\n');
    queueWrite(dekRowKey(parts[0], parts[1]),
               { scope: parts[0], realm: parts[1] }, writeDekRow);
  });
  if (previous) {
    log.warn(errorCodes.tag('STS-KEYS-0096') + 'keystore: ' + previous +
             ' data encryption key(s) were wrapped under the PREVIOUS ' +
             'key-encryption key and have been re-wrapped under the current ' +
             'one. Once every node has started with the current key, ' +
             'keys.previousKekProvider can be set back to none' +
             (previousCellKek ? ', and keys.previousCellKekProvider once ' +
                                'every node of this cell has' : '') + '.');
  }
  if (count > previous) {
    log.info('keystore: ' + (count - previous) + ' data encryption key(s) ' +
             'were wrapped under an older version of the key-encryption key ' +
             'in its key management service and are being re-wrapped under ' +
             'the current version.');
  }
  log.debug("Leaving rewrapRotated(). " + count + " re-wrapped.");
  return count;
}

// ---------------------------------------------------------------------------
// WHAT IS SEALED UNDER EACH DATA KEY, COUNTED (#391 P5). Counting walks the
// store, so it is a scheduler job (`keys.data-key-count`,
// `common/data_key_rotation.ts`) and never a page view; the count is kept ON
// THE DATA KEY'S OWN RECORD with the time it was taken, written to its row and
// merged newest-count-wins, so whichever node draws `/admin/encryption` shows
// the same figure.
// ---------------------------------------------------------------------------
/**
 * Records counts of the values sealed under data keys, and writes the rows of
 * the keys whose count changed.
 *
 * @param counts - `{ <dek id>: <values> }`; a stored key this process holds
 *   and the map does not name is recorded as 0 when `complete` is set
 * @param options - `{ at, complete }`: when it was counted (now by default),
 *   and whether the map covers every key (a count of the whole store)
 * @returns how many keys' counts were recorded
 */
function recordCounts(counts, options) {
  log.debug("Entering recordCounts().");
  const opts = options || {};
  const at = Number(opts.at) || Date.now();
  const map = counts || {};
  const rows = new Set();
  let recorded = 0;
  deks.forEach(function (rec) {
    // Only this process's own scopes: another cell's keys are held unopened,
    // and its values are in a database this one did not count.
    // Nor a realm not defined here (run #569): its row written from here
    // is a removed realm's written back, which every other process deletes
    // on arrival (STS-KEYS-0199). See forgetUnlistedDeks().
    if (rec.derived || rec.status === 'destroyed' ||
        !wrappingKeyOf(rec.scope) || !realmDefinedHere(rec.realm)) {
      return;
    }
    const has = Object.prototype.hasOwnProperty.call(map, rec.id);
    if (!has && !opts.complete) {
      return;
    }
    const n = has ? Math.max(0, Number(map[rec.id]) || 0) : 0;
    // Later than the count it replaces, as `wrappedAt` is.
    rec.countedAt = Math.max(at, (Number(rec.countedAt) || 0) + 1);
    rec.values = n;
    rows.add(rec.scope + '\n' + rec.realm);
    recorded += 1;
  });
  rows.forEach(function (both) {
    const parts = both.split('\n');
    queueWrite(dekRowKey(parts[0], parts[1]),
               { scope: parts[0], realm: parts[1] }, writeDekRow);
  });
  log.debug("Leaving recordCounts(). " + recorded + " recorded.");
  return recorded;
}

// ---------------------------------------------------------------------------
// ROTATING A KEY-ENCRYPTION KEY THAT IS IN A KEY MANAGEMENT SERVICE, NOW
// (#391 P5). The KMS makes a new version (`handle.rotate()`), and every data
// key wrapped under an older one is re-wrapped under it here, live, and its
// row written; the other nodes adopt the newer wrap through the row's merge.
// A key READ into this process cannot be rotated from here — its successor is
// bytes somebody has to put where `keys.kek*` reads, and `keys.previousKek*`
// beside it — so that is refused with the way to do it.
// ---------------------------------------------------------------------------
/**
 * Rotates the key-encryption key inside its key management service and
 * re-wraps every data key under the new version.
 *
 * @returns `{ ok, provider, version, rewrapped }`, or `{ ok: false, why }`
 */
async function rotateKek() {
  log.debug("Entering rotateKek().");
  const wk = wrappingKeyOf('service');
  if (!deksStored() || !isRemote(wk)) {
    log.debug("Leaving rotateKek(). Not in a KMS.");
    return { ok: false,
             why: !deksStored()
               ? 'Data encryption keys are derived per run here, so there ' +
                 'is no key-encryption key that wraps a stored one.'
               : 'The key-encryption key is read into this process (' +
                 secrets.describe().provider + '), so this service cannot ' +
                 'make its successor: put the new key where keys.kek* ' +
                 'reads, the old one in keys.previousKek*, and restart ' +
                 'every node. Only a key in a key management service ' +
                 '(vault-transit, aws-kms, gcp-kms, azure-keys) is rotated ' +
                 'from here.' };
  }
  if (typeof wk.rotate !== 'function') {
    log.debug("Leaving rotateKek(). No rotate().");
    // `pkcs11` (#1955) is the one that lands here: a PKCS#11 key has no
    // versions, so its successor is a new object named in keys.kek* with the
    // old one in keys.previousKek*, as for a key read into the process.
    return { ok: false, why: 'The ' + wk.provider + ' provider cannot ' +
                             'rotate its key from here.' +
                             (wk.provider === 'pkcs11'
                               ? ' A PKCS#11 key has no versions: make a ' +
                                 'new key in the HSM, name it in ' +
                                 'keys.kekRef, name the old one in ' +
                                 'keys.previousKek*, and restart every ' +
                                 'node.'
                               : '') };
  }
  const done = await wk.rotate();
  if (done && done.inProgress) {
    // AWS answered ConflictException: a rotation another cell or node
    // started is still running (the review of #2347). Nothing was started
    // here and nothing is re-wrapped; the caller restarts its clock.
    log.info('keystore: the key-encryption key (' + wk.label + ') is ' +
             'already being rotated in its key management service; no ' +
             'second rotation was started.');
    log.debug("Leaving rotateKek(). Already rotating.");
    return { ok: true, inProgress: true, provider: wk.provider, version: '',
             note: String(done.note || ''), rewrapped: 0 };
  }
  const count = rewrapRotated();
  log.info('keystore: the key-encryption key (' + wk.label + ') was rotated ' +
           'in its key management service' +
           (done && done.version ? ' to version ' + done.version : '') +
           '; ' + count + ' data encryption key(s) are being re-wrapped ' +
           'under it.');
  log.debug("Leaving rotateKek(). " + count + " re-wrapped.");
  return { ok: true, provider: wk.provider,
           version: done && done.version ? String(done.version) : '',
           note: (done && done.note) || '', rewrapped: count };
}

// A label on the handle, never a key and never an object. A file
// key-encryption key is a Buffer; hashing those bytes would publish them.
function kekLabel(value) {
  log.debug("Entering kekLabel().");
  let out = '';
  if (value !== null && value !== undefined &&
      !Buffer.isBuffer(value) && typeof value !== 'object') {
    out = String(value);
  }
  log.debug("Leaving kekLabel().");
  return out;
}

/**
 * Whether rotateKek() can make a successor from here: data keys are stored,
 * and the key-encryption key is a remote handle that exposes rotate.
 * A key read into the process, and a PKCS#11 key, are not.
 *
 * @returns true when a rotation from here can succeed
 */
function kekCanRotate() {
  log.debug("Entering kekCanRotate().");
  const wk = wrappingKeyOf('service');
  const can = !!(deksStored() && isRemote(wk) &&
                 typeof wk.rotate === 'function');
  log.debug("Leaving kekCanRotate(). " + can + ".");
  return can;
}

/**
 * When the key-encryption key's current material was made, as its key
 * management service says: the newest rotation (AWS, through the primary for
 * a multi-region replica), the primary version's creation (Cloud KMS), the
 * current version's (Key Vault) or the latest version's (Transit). Whoever
 * rotated it — this process, another node or cell, the service's own
 * schedule, an operator — the answer is the same, which is what lets
 * `keys.kek-age` restart its clock instead of rotating twice (2026-11-30).
 * Null where the key is not in a KMS, the handle cannot say, or the answer
 * has no date; a KMS refusal is thrown to the caller.
 *
 * @returns milliseconds since the epoch, or null
 */
async function kekLastRotated() {
  log.debug("Entering kekLastRotated().");
  const wk = wrappingKeyOf('service');
  if (!isRemote(wk) || typeof wk.lastRotated !== 'function') {
    log.debug("Leaving kekLastRotated(). Not known here.");
    return null;
  }
  const at = await wk.lastRotated();
  const out = typeof at === 'number' && Number.isFinite(at) && at > 0 ?
    at : null;
  log.debug("Leaving kekLastRotated().");
  return out;
}

/**
 * What the key-encryption key's management service says of its rotation
 * (the review of #2347): when the current material was made (`last`),
 * when a rotation still under way began (`inProgressSince`, AWS's
 * asynchronous on-demand rotation), and how often the service rotates the
 * key on its own (`scheduleDays`; `scheduleError` when that could not be
 * read). Every member null where the key is not in a KMS. A handle with
 * no `rotationFacts()` answers its `lastRotated()` alone. A failure to read
 * the last rotation is thrown to the caller.
 *
 * @returns `{ last, inProgressSince, scheduleDays, scheduleError }`
 */
async function kekRotationFacts() {
  log.debug("Entering kekRotationFacts().");
  const wk = wrappingKeyOf('service');
  const none = { last: null, inProgressSince: null, scheduleDays: null,
                 scheduleError: '' };
  if (!isRemote(wk)) {
    log.debug("Leaving kekRotationFacts(). Not in a KMS.");
    return none;
  }
  const instant = function (v) {
    return typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : null;
  };
  if (typeof wk.rotationFacts !== 'function') {
    const last = typeof wk.lastRotated === 'function' ?
      instant(await wk.lastRotated()) : null;
    log.debug("Leaving kekRotationFacts(). Last only.");
    return Object.assign(none, { last: last });
  }
  const f = (await wk.rotationFacts()) || {};
  const days = Number(f.scheduleDays);
  const out = {
    last: instant(f.last),
    inProgressSince: instant(f.inProgressSince),
    scheduleDays: Number.isFinite(days) && days > 0 ? days : null,
    scheduleError: String(f.scheduleError || '')
  };
  log.debug("Leaving kekRotationFacts().");
  return out;
}

/**
 * A name for the current key-encryption key that is not the key: sha256 of
 * its provider, label, version and key reference. Empty when the key is
 * bytes in this process. The digest is not logged.
 *
 * The digest is `./crypto`'s `sha256Hex()`: rule 3r keeps every hash in that
 * module (`tests/crypto_centralised.js`), and node's own `crypto` is never
 * required here.
 *
 * @returns the hex digest, or ''
 */
function kekFingerprint() {
  log.debug("Entering kekFingerprint().");
  const wk = wrappingKeyOf('service');
  if (!isRemote(wk)) {
    log.debug("Leaving kekFingerprint(). Not remote.");
    return '';
  }
  const id = kekLabel(wk.keyId) || kekLabel(wk.keyRef);
  const text = [kekLabel(wk.provider), kekLabel(wk.label),
                kekLabel(wk.version), id, kekLabel(wk.name)].join('\n');
  const digest = crypto.sha256Hex(Buffer.from(text, 'utf8'));
  log.debug("Leaving kekFingerprint().");
  return digest;
}

/**
 * Rotates data encryption keys: a new DEK for every current slot this
 * process can wrap for, matching the realm and class given (all when
 * omitted), active after `keys.dataKeyActivationLeadSeconds`. A slot that
 * already has a DEK waiting to activate is left alone.
 *
 * @param options - `{ realm, cls, scope, reason }`, each optional
 * @returns `{ ok, rotated: [{ id, scope, realm, cls, activateAt }] }`, or
 * `{ ok: false, why }` where DEKs are not stored
 */
function rotateDeks(options) {
  log.debug("Entering rotateDeks().");
  const opts = options || {};
  if (!deksStored()) {
    log.debug("Leaving rotateDeks(). Nothing is stored.");
    return { ok: false, rotated: [],
             why: 'Data encryption keys are derived per run here, because ' +
                  'nothing is stored; there is nothing to rotate.' };
  }
  const now = Date.now();
  const lead = Math.max(0, Number(config.value(
    'keys.dataKeyActivationLeadSeconds')) || 0) * 1000;
  const wantRealm = opts.realm === undefined || opts.realm === null ||
    opts.realm === '' ? null : dekRealm(opts.realm);
  const wantClass = opts.cls ? dekClass(opts.cls) : null;
  const slots = new Map();
  deks.forEach(function (rec) {
    if (rec.derived || rec.cls === DIGEST_CLASS ||
        rec.status === 'destroyed' || !dekHeld(rec) ||
        !wrappingKeyOf(rec.scope) ||
        (opts.scope && rec.scope !== opts.scope) ||
        (wantRealm && rec.realm !== wantRealm) ||
        (wantClass && rec.cls !== wantClass)) {
      return;
    }
    const slot = dekSlot(rec.scope, rec.realm, rec.cls);
    const seen = slots.get(slot) || { pending: false, rec: rec };
    if (activationOf(rec) > now) {
      seen.pending = true;
    }
    slots.set(slot, seen);
  });
  const rotated = [];
  slots.forEach(function (seen) {
    if (seen.pending) {
      return;
    }
    const rec = seen.rec;
    const made = makeDek(rec.scope, rec.realm, rec.cls,
                         wrappingKeyOf(rec.scope), now + lead);
    rotated.push({ id: made.id, scope: made.scope, realm: made.realm,
                   cls: made.cls, activateAt: made.activateAt });
  });
  rotated.forEach(function (one) {
    dekActive.delete(dekSlot(one.scope, one.realm, one.cls));
  });
  log.info('keystore: ' + rotated.length + ' data encryption key(s) ' +
           'rotated (' + (opts.reason || 'requested') + '); each becomes ' +
           'current in ' + Math.round(lead / 1000) + 's, and what was sealed ' +
           'under the keys they replace is re-sealed by the re-encryption ' +
           'job.');
  log.debug("Leaving rotateDeks(). " + rotated.length + " rotated.");
  return { ok: true, rotated: rotated };
}

/**
 * The DEKs that are due a rotation: the current DEK of every slot that has
 * been current for `days` days and has no DEK waiting to activate.
 *
 * @param days - the rotation interval
 * @returns `[{ scope, realm, cls }]`
 */
function rotationDue(days) {
  log.debug("Entering rotationDue().");
  const out = [];
  if (!deksStored() || !(Number(days) > 0)) {
    log.debug("Leaving rotationDue(). None.");
    return out;
  }
  const now = Date.now();
  const age = Number(days) * 86400000;
  const seen = new Map();
  deks.forEach(function (rec) {
    if (rec.derived || rec.cls === DIGEST_CLASS ||
        rec.status === 'destroyed' || !dekHeld(rec) ||
        !wrappingKeyOf(rec.scope)) {
      return;
    }
    const slot = dekSlot(rec.scope, rec.realm, rec.cls);
    const one = seen.get(slot) || { scope: rec.scope, realm: rec.realm,
                                    cls: rec.cls, newest: 0, alg: '' };
    if (activationOf(rec) >= one.newest) {
      one.newest = activationOf(rec);
      one.alg = rec.alg || crypto.dekAlgOf(rec.key);
    }
    seen.set(slot, one);
  });
  seen.forEach(function (one) {
    // DUE BY AGE, or because its newest key is not of the cipher its class
    // is now made with (`keys.directoryCipher` changed).
    if (one.newest <= now && (now - one.newest >= age ||
                              one.alg !== cipherFor(one.cls))) {
      out.push({ scope: one.scope, realm: one.realm, cls: one.cls });
    }
  });
  log.debug("Leaving rotationDue(). " + out.length + " due.");
  return out;
}

/**
 * The superseded DEKs this process holds: not current for their slot,
 * activated before the current one, not destroyed.
 *
 * @returns `[{ id, scope, realm, cls, supersededAt, values, countedAt }]` —
 *   `values` the last recorded count of what is sealed under the key and
 *   `countedAt` when it was taken (null and 0 where it was never counted),
 *   which the re-encryption job reads to skip a pass with nothing to do
 *   (#623)
 */
function supersededDeks() {
  log.debug("Entering supersededDeks().");
  const out = [];
  deks.forEach(function (rec) {
    if (rec.derived || rec.cls === DIGEST_CLASS ||
        rec.status === 'destroyed' || !dekHeld(rec)) {
      return;
    }
    const current = currentDek(rec.scope, rec.realm, rec.cls, true);
    if (!current || current.id === rec.id ||
        activationOf(rec) > activationOf(current)) {
      return;
    }
    out.push({ id: rec.id, scope: rec.scope, realm: rec.realm, cls: rec.cls,
               supersededAt: activationOf(current),
               values: rec.countedAt ? (Number(rec.values) || 0) : null,
               countedAt: Number(rec.countedAt) || 0 });
  });
  log.debug("Leaving supersededDeks(). " + out.length + ".");
  return out;
}

/**
 * Seals a value again under the current DEK of the scope, realm and class its
 * own DEK was for. Null when it is already under the current DEK, or its DEK
 * is not held here.
 *
 * @param cipher - a sealed value
 * @returns the value re-sealed, or null
 */
function reseal(cipher) {
  log.debug("Entering reseal().");
  const id = crypto.dekIdOf(cipher);
  const rec = id ? dekFor(id) : null;
  if (!rec) {
    log.debug("Leaving reseal(). Its DEK is not held.");
    return null;
  }
  const held = activeDek(rec.scope, rec.realm, rec.cls);
  if (!held || held.id === rec.id) {
    log.debug("Leaving reseal(). Already current.");
    return null;
  }
  // One encryption under the current key (ASVS 11.3.4): none left, and the
  // value stays where it is for the next pass.
  const current = sealingDek(rec.scope, rec.realm, rec.cls);
  if (!current) {
    log.debug("Leaving reseal(). No encryptions left under the current key.");
    return null;
  }
  let plain;
  try {
    plain = crypto.decryptWithDek(rec.key, cipher, rec.cls, rec.cls);
  } catch (e) {
    log.debug("Caught in reseal(): " + ((e && e.message) || e));
    log.debug("Leaving reseal(). It would not open.");
    return null;
  }
  // A VALUE BOUND TO ITS RECORD STAYS BOUND: the digest is on the envelope,
  // so it is carried without knowing what it names.
  const digest = crypto.envelopeBindingOf(cipher);
  log.debug("Leaving reseal().");
  return crypto.encryptWithDek(current.id, current.key, plain, rec.cls,
                               digest ? { cls: current.cls, digest: digest }
                                      : undefined);
}

/**
 * Re-seals this file's own key-set and certificate-authority rows that are
 * under a DEK not current for them, by writing them again.
 *
 * @returns how many rows were queued
 */
function resealOwnRows() {
  log.debug("Entering resealOwnRows().");
  let queued = 0;
  const stale = function (cipher) {
    const id = crypto.dekIdOf(cipher);
    const rec = id ? deks.get(id) : null;
    if (!rec) {
      return false;
    }
    // A peek: the question is which key is current, not its bytes.
    const current = currentDek(rec.scope, rec.realm, rec.cls, true);
    return !!current && current.id !== rec.id;
  };
  material.forEach(function (entry, id) {
    if (entry && entry.cipher && stale(entry.cipher)) {
      try {
        hold(id, openBlob(entry.cipher, 'signing-keys'), 'resealed');
        queued += 1;
      } catch (e) {
        log.error(errorCodes.tag('STS-KEYS-0097') + 'keystore: the "' + id +
                  '" realm\'s key row could not be re-sealed: ' + e.message);
      }
    }
  });
  pkiBase.forEach(function (cipher, id) {
    if (cipher && stale(cipher) && pkiHeld.has(id)) {
      attachPki(id, pkiHeld.get(id));
      queued += 1;
    }
  });
  log.debug("Leaving resealOwnRows(). " + queued + " queued.");
  return queued;
}

/**
 * Destroys DEKs: forgets the key and writes the destruction to its row, which
 * wins every merge. Only ever for a DEK nothing is sealed under any longer.
 *
 * @param ids - the DEK ids
 * @returns how many were destroyed
 */
function destroyDeks(ids) {
  log.debug("Entering destroyDeks().");
  const rows = new Set();
  let count = 0;
  (ids || []).forEach(function (id) {
    const rec = deks.get(String(id));
    if (!rec || rec.derived || rec.cls === DIGEST_CLASS ||
        rec.status === 'destroyed') {
      return;
    }
    const current = currentDek(rec.scope, rec.realm, rec.cls, true);
    if (current && current.id === rec.id) {
      return;
    }
    rec.status = 'destroyed';
    rec.key = null;
    rec.evicted = false;
    rec.wrapped = '';
    rows.add(rec.scope + '\n' + rec.realm);
    count += 1;
  });
  if (count) {
    dekDrops += 1;
  }
  rows.forEach(function (both) {
    const parts = both.split('\n');
    queueWrite(dekRowKey(parts[0], parts[1]),
               { scope: parts[0], realm: parts[1] }, writeDekRow);
  });
  log.debug("Leaving destroyDeks(). " + count + " destroyed.");
  return count;
}

/**
 * What the store hooks offer for the re-encryption job: whether this store
 * can count and re-seal what is sealed under a DEK.
 *
 * @returns the hooks, or null
 */
function sealedStore() {
  log.debug("Entering sealedStore().");
  const ok = !!store && typeof store.countSealed === 'function' &&
             typeof store.resealSealed === 'function';
  log.debug("Leaving sealedStore().");
  return ok ? { count: store.countSealed, reseal: store.resealSealed,
                countAll: typeof store.countAllSealed === 'function'
                  ? store.countAllSealed : null,
                // The directory's data-key index brought up to date for the
                // rows written before it existed (#623); null where the
                // store keeps none.
                index: typeof store.indexSealed === 'function'
                  ? store.indexSealed : null } : null;
}

// ---------------------------------------------------------------------------
// SEALING SOMETHING THAT IS NOT A SIGNING KEY (2026-09-06) — `sealed()`,
// `seal()` and `open()` below.
//
// Product mode writes down what this process MINTS — sessions, tokens,
// authorization codes, SAML artifact handles, Kerberos long-term keys — and
// every one of those is bearer-equivalent: a database dump holding them in the
// clear is a set of live sessions and usable codes. So each row is sealed, and
// it is sealed WITH THE KEY THAT IS ALREADY HERE rather than with a second one
// of `persistence_minted.js`'s own.
//
// **THE KEK IS PRIVATE TO THIS FILE AND THAT IS THE WHOLE ARGUMENT FOR THESE
// FUNCTIONS EXISTING.** `secrets.readKek()` is called in exactly one place
// (`start()`, above) and the bytes are held in exactly one binding. A second
// module reading `common/secrets.js` for itself would be a second answer to
// "where does the key come from" and a second thing to get wrong when a
// deployment moves from a mounted file to Vault — and it would double the
// number of places a KEK is in memory for no gain at all. So callers hand this
// file text and get ciphertext, and the key never leaves.
//
// They answer NULL rather than throwing when there is no KEK, because both
// callers are on paths that must not fail the request that reached them: a
// flush that cannot seal logs and retries, and a restore that cannot open
// reports and drops the row. `sealed()` is how a caller asks before it starts.
// ---------------------------------------------------------------------------
/**
 * Tells whether a key-encryption key is held, so `seal()` and `open()` can
 * work.
 *
 * @returns true when one is held
 */
function sealed() {
  log.debug("Entering sealed().");
  log.debug("Leaving sealed().");
  return !!kek;
}

// ---------------------------------------------------------------------------
// A KEYED DIGEST UNDER THE KEY-ENCRYPTION KEY (2026-09-14, #46), or null when
// there is none.
//
// `cluster/cluster.js` writes a fingerprint of the settings every node must
// agree on into the membership table, and several of those settings are
// PASSWORDS — `krb5.krbtgtPassword` IS the key every ticket is sealed under. A
// bare SHA-256 of a password in a database row is a password a dictionary can
// read back; an HMAC under a key the database never holds is not. The HMAC key
// is DERIVED (HKDF, with the label as its info) rather than the KEK itself, so
// this use can never produce a value that means anything to the sealing path.
// ---------------------------------------------------------------------------
/**
 * Computes an HMAC under a key derived from the key-encryption key, for a
 * fingerprint that must not be readable by dictionary.
 *
 * @param label - the HKDF info the HMAC key is derived with
 * @param text - the text to digest
 * @returns the digest, or null without a key-encryption key
 */
function keyedDigest(label, text) {
  log.debug("Entering keyedDigest().");
  if (!kek) {
    log.debug("Leaving keyedDigest(). No key-encryption key.");
    return null;
  }
  let ikm = null;
  if (deksStored()) {
    // The stored digest key, so a rotated KEK changes no digest (#391 P2).
    const rec = digestKeyRec();
    if (!rec) {
      log.debug("Leaving keyedDigest(). No digest key is held.");
      return null;
    }
    ikm = rec.key;
  } else if (!isRemote(kek)) {
    // The KeyObject itself (ASVS 11.7.2): no copy of the KEK's bytes.
    ikm = kek;
  } else {
    log.debug("Leaving keyedDigest(). A KMS key and nothing stored.");
    return null;
  }
  const derived = derivedDigestKey(ikm, String(label));
  const out = crypto.hmac('sha256', derived, String(text), 'base64url');
  log.debug("Leaving keyedDigest().");
  return out;
}

// ---------------------------------------------------------------------------
// THE DERIVED DIGEST KEYS, ONE PER LABEL (#760, 2026-10-20).
//
// `keyedDigest()` ran HKDF on every call, and the minted store asks it for
// every row it flushes, prefetches or applies (`keyColumnOf()`), and the
// session window on every membership test: about 5% of a request worker
// under a sign-in load. What HKDF answers depends on the input key and the
// label and nothing else, so it is kept per label beside the input key it
// was derived from, and that input — the stored digest key, or the KEK's
// bytes — is compared, as bytes, on every call: a rotated digest key, a new
// KEK, an ephemeral KEK replacing a durable one each derive again at once,
// and the same digests come out as before.
//
// **WHAT THIS HOLDS IN MEMORY IS NOT A NEW KIND OF EXPOSURE**, and the
// narrow claim `keys.plaintextRetention` makes (`key-material residency`)
// is about decrypted SIGNING keys: the KEK and the digest key this is
// derived from are resident already, in the clear, for as long as the
// process holds them, and anything that can read this derived key can read
// what it came from. The rows on `/admin/caches` name the label only.
// Bounded at MAX_DERIVED_DIGEST_KEYS labels; `reset()` drops them.
// ---------------------------------------------------------------------------
const MAX_DERIVED_DIGEST_KEYS = CommonProperties.MAX_DERIVED_DIGEST_KEYS;

/** @type {Map<string, {ikm: any, key: any}>} */
const derivedDigestKeys = new Map();

const derivedDigestCount = cacheRegistry.register({
  name: 'keys.derived-digest-keys',
  title: 'Derived digest keys',
  description: 'The HMAC key each keyed-digest label is derived with, so a ' +
    'digest does not run HKDF on every call. Kept beside the key it was ' +
    'derived from, which is compared on every use.',
  owner: 'common/keystore.js',
  scope: 'process',
  maxEntries: function () {
    return MAX_DERIVED_DIGEST_KEYS;
  },
  bound: 'Enforced: MAX_DERIVED_DIGEST_KEYS (' + MAX_DERIVED_DIGEST_KEYS +
    ') labels; past it every derived key is dropped.',
  lifetime: function () {
    log.debug("Entering the derived digest keys' lifetime().");
    log.debug("Leaving the derived digest keys' lifetime().");
    return 'Until the key it was derived from changes (a new digest key or ' +
      'key-encryption key), which is checked on every use.';
  },
  entries: function () {
    log.debug("Entering the derived digest keys' entries().");
    const out = [];
    derivedDigestKeys.forEach(function (held, label) {
      out.push({ key: label, validUntil: null, valid: true,
                 basis: 'input key compared on use' });
    });
    log.debug("Leaving the derived digest keys' entries().");
    return out;
  }
});

// Hot path (every keyed digest): no Entering/Leaving pair, the exception
// the code style allows, stated as it requires.
function derivedDigestKey(ikm, label) {
  // A KEY HELD AS A KeyObject (the KEK, the digest key; ASVS 11.7.2) is
  // compared by IDENTITY: a new key is a new KeyObject, and no copy of its
  // bytes is kept here to compare against. The derived HMAC key is held as
  // a KeyObject too.
  const keyed = crypto.isKeyObject(ikm);
  // `any`: a Buffer or a KeyObject, which the checker cannot narrow by
  // `keyed`; the branches below read each as what it is.
  const input = /** @type {any} */ (keyed ? ikm
    : (Buffer.isBuffer(ikm) ? ikm : Buffer.from(ikm)));
  const held = derivedDigestKeys.get(label);
  if (held && (keyed
    ? held.ikm === input
    : (Buffer.isBuffer(held.ikm) && held.ikm.length === input.length &&
       held.ikm.equals(input)))) {
    derivedDigestCount.hit();
    return held.key;
  }
  derivedDigestCount.miss();
  const bytes = Buffer.from(crypto.hkdf('sha256', input, Buffer.alloc(0),
                                        'sts-keyed-digest:' + label, 32));
  const key = crypto.secretKeyObject(bytes);
  if (!held && derivedDigestKeys.size >= MAX_DERIVED_DIGEST_KEYS) {
    derivedDigestKeys.clear();
  }
  derivedDigestKeys.set(label, { ikm: keyed ? input : Buffer.from(input),
                                 key: key });
  return key;
}

// **THE `label` IS THE DATA'S CLASS AND ITS ACCOUNTING ROW.** `seal()`
// chooses the DEK of that class (`dekClass()`), `open()` refuses a value
// whose DEK is of another class (see *WHAT A SEALED VALUE IS OPENED AS*), and
// `/admin/encryption` breaks the operation count down by it. It reaches
// `crypto.js`'s tally unchanged; a caller that passes none is still counted,
// in `(unlabelled)`, and its value is opened without a class check.
/**
 * Seals text under the data encryption key of its realm and class, itself
 * wrapped under the key-encryption key, which never leaves this file (#391).
 *
 * @param plaintext - the text
 * @param label - what kind of data it is: its DEK's class, and the row
 * `/admin/encryption` counts it on
 * @param tier - 'cell' to seal under this cell's own DEKs where a cell key is
 * held (#98); anything else seals under the service's
 * @param options - `{ realm, binding }`: the realm whose DEK seals it, when
 * that is not the ambient realm (a flush writing another realm's rows); and
 * what the value belongs to (a realm, a record and an attribute, as one
 * string), which binds it to that record — see `open()`
 * @returns the ciphertext, or null without a key-encryption key
 */
// Whether the last `seal()` was refused for want of encryptions under its
// data key (ASVS 11.3.4), not for any other reason: a flush that meets one
// keeps the value journalled rather than dropping it.
let lastSealRefused = false;

function seal(plaintext, label, tier, options) {
  log.debug('Entering seal().');
  lastSealRefused = false;
  if (!kek) {
    log.debug('Leaving seal(). No key-encryption key.');
    return null;
  }
  try {
    const realm = options && options.realm !== undefined
      ? options.realm : realms.currentId();
    const rec = sealingDek(dekScopeFor(tier), dekRealm(realm),
                           dekClass(label));
    if (rec === false) {
      // FAIL CLOSED (ASVS 11.3.4): no encryptions are held under the key,
      // and `refuseSeal()` has said so (STS-KEYS-0245). The caller treats
      // it as a value that could not be sealed.
      lastSealRefused = true;
      log.debug('Leaving seal(). No encryptions held under the key.');
      return null;
    }
    if (!rec) {
      log.debug('Leaving seal(). No data encryption key.');
      return null;
    }
    // BOUND TO ITS RECORD where the caller names one (2026-12-02): the
    // envelope is version 3, its DEK's class and the binding's digest in
    // the AAD, so the value opens only for a reader naming the same record.
    // ...and only once every node of the cluster reads one (above).
    const named = bindingOf(options);
    const binding = named.length && clusterReadsBoundEnvelopes() ? named : [];
    const out = crypto.encryptWithDek(rec.id, rec.key, String(plaintext),
                                      label, binding.length
                                        ? { cls: rec.cls,
                                            digest: crypto.bindingDigest(
                                              binding[0]) }
                                        : undefined);
    log.debug('Leaving seal(). Sealed' + (binding.length ? ', bound.' : '.'));
    return out;
  } catch (e) {
    log.error(errorCodes.tag('STS-KEYS-0040') +
              'keystore: something could not be sealed: ' + e.message);
    log.debug('Leaving seal(). It threw.');
    return null;
  }
}

/**
 * The data class of the key a sealed value is under, without opening it:
 * what a reader of every class (re-homing a person) seals it again as.
 *
 * @param ciphertext - the sealed text
 * @returns the class, or '' when its key is not held here
 */
function classOf(ciphertext) {
  log.debug("Entering classOf().");
  const id = crypto.dekIdOf(ciphertext);
  const rec = id ? dekFor(id) : null;
  log.debug("Leaving classOf().");
  return rec ? String(rec.cls || '') : '';
}

/**
 * Whether the last `seal()` answered null because its data key had no
 * encryptions left for this process (ASVS 11.3.4; STS-KEYS-0245), so the
 * value is to be sealed again once a reservation lands rather than dropped.
 *
 * @returns true for that refusal
 */
function sealWasRefused() {
  log.debug("Entering sealWasRefused().");
  log.debug("Leaving sealWasRefused().");
  return lastSealRefused;
}

// `persists()` is asked of the AMBIENT REALM and the key-encryption key is the
// PROCESS's, read once at start. So a realm in product mode inside a service
// started in development mode must seal what it stores and has nothing to seal
// it with (#3028): "could not be encrypted" alone sent an operator to look for
// a broken key where there is none.
/**
 * Why the last `seal()` answered null, as a clause for an administrator.
 *
 * Asked straight after the `seal()` that failed, with no await between them.
 *
 * @returns the cause, with no full stop
 */
function sealProblem() {
  log.debug("Entering sealProblem().");
  let why = 'the key-encryption key did not encrypt it, and the service log ' +
            'says why';
  if (!kek) {
    why = 'this service was started without persisted keys and so holds no ' +
          'key-encryption key, while this trust realm stores a key only ' +
          'encrypted. Start the service itself with persisted keys ' +
          '(global.mode=product, or keys.source=persisted) and a ' +
          'key-encryption key';
  } else if (lastSealRefused) {
    why = 'no encryptions are left under the data key until more are ' +
          'reserved. Try again in a moment';
  }
  log.debug("Leaving sealProblem().");
  return why;
}

// ---------------------------------------------------------------------------
// WHAT A SEALED VALUE IS OPENED AS (2026-12-02).
//
// The envelope names its DEK, and until this date any DEK this process held
// opened it, whatever the caller was reading: a value sealed for one realm,
// one class of data or one record opened just as well wherever its text was
// put. `open()` now compares what the caller expects with what the DEK and
// the envelope say:
//
//   * **THE CLASS.** A caller passing a label is reading that class of data,
//     and the DEK should be of that class (`dekClass(label)`), STS-KEYS-0259:
//     a version-3 value under another class is refused (the class is in its
//     AAD); a version-2 value is opened and the mismatch said once
//     (`noteAdvisory()`), since its class was never bound to it and a
//     refusal would make stored data unopenable after an upgrade.
//     Every reader's label is its writer's (each was checked); the two
//     exceptions are `cell_rehome.ts`, which opens every sealed attribute of
//     a person it moves and passes `anyClass`, and a version-2 value under a
//     `rehomed` DEK, which a re-homing before this date sealed whatever it
//     was, and which still opens for its reader.
//   * **THE REALM**, where the caller names one (`options.realm`): the DEK
//     should be that realm's, STS-KEYS-0260 — refused for a version-3
//     value, said once and opened for a version-2 one, as for the class.
//     Most readers cannot say (a flush reads every realm's rows), so it is
//     asked only where one is given.
//   * **THE RECORD**, where the caller names one (`options.binding`, a
//     string or a list of the strings it may have been sealed under): a
//     version-3 value must carry the digest of one of them, STS-KEYS-0261.
//     A version-2 value carries none and still opens — every value sealed
//     before this date is one — and its writer seals it bound the next time
//     it writes it.
//
// A refusal answers null, as a value that will not open always has, so every
// reader's existing handling applies; the code says which it was. A
// version-2 value is refused for none of the three: it carries no binding,
// and a class or realm mismatch on one is said, not refused.
// ---------------------------------------------------------------------------
const REHOMED_CLASS = 'rehomed';

// ---------------------------------------------------------------------------
// A BOUND (VERSION-3) VALUE WAITS FOR EVERY NODE (2026-12-02).
//
// A release before 1.2.0 reads version 2 only, so a TOTP secret a 1.2 node
// sealed bound would not open on a 1.1 node of the same cluster during a
// rolling upgrade: that node would report the person's second factor
// unusable and refuse the sign-in. So `seal()` writes version 3 only while
// every live member of the cluster reports at least `BOUND_MIN_VERSION`
// (`krb5_person_keys.ts`'s gate on a raised Kerberos iteration count, the
// same question asked the same way): no cluster is yes; a cluster whose
// membership has not been read, no live node, or any live node older or
// reporting no version is no, and the value is sealed as version 2 — still
// held to its class and realm when it is opened — and sealed bound at a
// later write, once the last old node has gone. The membership is read at
// each bound seal, so a node joining or leaving moves the next one.
//
// The same gate is what covers the re-encryption job's count: an older node
// counts only version-2 values (its patterns read `$2$`), so while one is
// live no version-3 value exists for it to miss, and no data key it counts
// at zero holds one.
// ---------------------------------------------------------------------------
const BOUND_MIN_VERSION = [1, 2, 0];
// The membership the gate reads: `cluster/cluster.js`, loaded lazily (it
// loads after this file, and a process with no cluster never wants it); a
// test hands in a double (`setMembershipReader()`).
let membershipReader = null;

/**
 * Replaces what the bound-envelope gate reads the cluster's membership from;
 * null puts back `cluster/cluster.js`. For a test.
 *
 * @param fn - a function answering an object with `mode()` and
 *   `snapshot()`, or null
 */
function setMembershipReader(fn) {
  log.debug("Entering setMembershipReader().");
  membershipReader = typeof fn === 'function' ? fn : null;
  log.debug("Leaving setMembershipReader().");
}

// Whether a version string `M.N.O[.build]` is at least `least`; an empty or
// unreadable one is not.
function versionAtLeast(version, least) {
  log.debug("Entering versionAtLeast().");
  const parts = String(version || '').split('.');
  if (parts.length < 3) {
    log.debug("Leaving versionAtLeast(). Unread.");
    return false;
  }
  for (let i = 0; i < 3; i++) {
    if (!/^[0-9]+$/.test(parts[i])) {
      log.debug("Leaving versionAtLeast(). Unread.");
      return false;
    }
    const n = Number(parts[i]);
    if (n !== least[i]) {
      log.debug("Leaving versionAtLeast(). " + (n > least[i]));
      return n > least[i];
    }
  }
  log.debug("Leaving versionAtLeast(). Equal.");
  return true;
}

/**
 * Says whether every live member of the cluster reads a version-3 (bound)
 * envelope, so `seal()` may write one. No cluster is yes.
 *
 * @returns true when a bound value may be written
 */
function clusterReadsBoundEnvelopes() {
  log.debug("Entering clusterReadsBoundEnvelopes().");
  let membership = null;
  try {
    membership = membershipReader ? membershipReader()
      : require('../cluster/cluster');
  } catch (e) {
    log.debug("Caught in clusterReadsBoundEnvelopes(): " +
              ((e && e.message) || e));
    membership = null;
  }
  if (!membership || typeof membership.mode !== 'function' ||
      membership.mode() === 'off') {
    log.debug("Leaving clusterReadsBoundEnvelopes(). No cluster.");
    return true;
  }
  const snap = typeof membership.snapshot === 'function'
    ? membership.snapshot() : null;
  const state = snap && snap.state;
  const nodes = state && Array.isArray(state.nodes) ? state.nodes : null;
  if (!nodes) {
    log.debug("Leaving clusterReadsBoundEnvelopes(). Membership not read.");
    return false;
  }
  const now = Number(state.now) || Date.now();
  const live = nodes.filter(function (node) {
    return node && !node.leftAt && Number(node.expiresAt) > now;
  });
  const old = live.filter(function (node) {
    return !versionAtLeast(String(node.version || ''), BOUND_MIN_VERSION);
  });
  log.debug("Leaving clusterReadsBoundEnvelopes(). live=" + live.length +
            " old=" + old.length);
  return live.length > 0 && old.length === 0;
}

// The binding strings a caller's options name: a string or a list, empty
// strings dropped; [] where it named none.
function bindingOf(options) {
  log.debug("Entering bindingOf().");
  const given = options && options.binding;
  if (given === undefined || given === null) {
    log.debug("Leaving bindingOf(). None.");
    return [];
  }
  const list = (Array.isArray(given) ? given : [given]).map(function (one) {
    return String(one == null ? '' : one);
  }).filter(function (one) {
    return one !== '';
  });
  log.debug("Leaving bindingOf(). " + list.length);
  return list;
}

// Why a sealed value under `rec` is not opened for this caller, or null:
// `{ code, why }`.
// What has been said about version-2 values under STS-KEYS-0259/0260, per
// data key, label and code, bounded like `dekMissWarned`.
const advisoriesSaid = new Set();

function noteAdvisory(refused, id, label) {
  log.debug("Entering noteAdvisory().");
  const key = refused.code + '|' + id + '|' + dekClass(label);
  if (!advisoriesSaid.has(key)) {
    if (advisoriesSaid.size < MAX_DERIVED_DEKS) {
      advisoriesSaid.add(key);
    }
    log.warn(errorCodes.tag(refused.code) + 'keystore: a sealed "' +
             dekClass(label) + '" value under the data encryption key "' +
             id + '" was opened, though ' + refused.why + '. It is a ' +
             'version-2 value, whose class and realm are not bound to it; ' +
             'a reader and a writer that name its class differently, or a ' +
             'copy in the store. Said once per key and label.');
  }
  log.debug("Leaving noteAdvisory().");
}

function openRefusal(rec, ciphertext, label, options) {
  log.debug("Entering openRefusal().");
  const opts = options || {};
  const stored = crypto.envelopeBindingOf(ciphertext) || '';
  // `advisory` for a version-2 value (`stored` empty): said, and opened.
  if (label && !opts.anyClass && rec.cls !== dekClass(label) &&
      !(rec.cls === REHOMED_CLASS && !stored)) {
    log.debug("Leaving openRefusal(). Another class.");
    return { code: 'STS-KEYS-0259', advisory: !stored,
             why: 'its data encryption key is of the class "' + rec.cls +
                  '" and it was read as "' + dekClass(label) + '"' };
  }
  if (opts.realm !== undefined && dekRealm(opts.realm) !== rec.realm) {
    log.debug("Leaving openRefusal(). Another realm.");
    return { code: 'STS-KEYS-0260', advisory: !stored,
             why: 'its data encryption key is the "' + rec.realm +
                  '" realm\'s and it was read for the "' +
                  dekRealm(opts.realm) + '" realm' };
  }
  const expected = bindingOf(opts);
  if (stored && expected.length && !expected.some(function (one) {
    return crypto.bindingDigest(one) === stored;
  })) {
    log.debug("Leaving openRefusal(). Another record.");
    return { code: 'STS-KEYS-0261',
             why: 'it is bound to another record than the one it was ' +
                  'read from' };
  }
  log.debug("Leaving openRefusal().");
  return null;
}

/**
 * Opens text `seal()` sealed: the envelope names its data encryption key,
 * and a DEK this process holds opens it — when the DEK is of the class the
 * label names, of the realm `options.realm` names (where given), and, for a
 * value bound to its record, the binding is one `options.binding` names.
 *
 * @param ciphertext - the sealed text
 * @param label - what kind of data it is: the class its DEK must be, and the
 * row `/admin/encryption` counts it on
 * @param options - `{ realm, binding, anyClass }`: the realm the value must
 * be sealed for; the record it must be bound to (a string, or a list of the
 * strings it may have been sealed under); `anyClass` for the one reader of
 * every class (re-homing a person)
 * @returns the plaintext, or null when it will not open
 */
function open(ciphertext, label, options) {
  log.debug('Entering open().');
  const id = crypto.dekIdOf(ciphertext);
  if (!id) {
    log.debug('Leaving open(). Not a version-2 or version-3 envelope.');
    return null;
  }
  const rec = dekFor(id);
  if (!rec) {
    noteDekMiss(id, label);
    log.debug('Leaving open(). Its data encryption key is not held.');
    return null;
  }
  const refused = openRefusal(rec, ciphertext, label, options);
  if (refused && refused.advisory) {
    // A VERSION-2 VALUE IS OPENED AND SAID, once per data key, label and
    // code in this process: its class and realm are not in its AAD, a
    // reader whose label differs from its writer's can hide from an audit
    // (the escrowed PIV key did), and refusing would leave stored data
    // unopenable after an upgrade. A copy from another class or realm is
    // of little use without the plaintext anyway; the copy that matters,
    // within one class and realm, only the version-3 binding stops.
    noteAdvisory(refused, id, label);
  } else if (refused) {
    // REFUSED, NOT OPENED, and said: a value whose DEK or binding is not
    // what its reader expects was put where it is by something other than
    // its writer — a copy between records, realms or classes in the store.
    log.warn(errorCodes.tag(refused.code) + 'keystore: a sealed "' +
             dekClass(label) + '" value under the data encryption key "' +
             id + '" was not opened: ' + refused.why + '.');
    log.debug('Leaving open(). Refused.');
    return null;
  }
  try {
    const out = crypto.decryptWithDek(rec.key, ciphertext, label, rec.cls);
    log.debug('Leaving open(). Opened.');
    return out;
  } catch (e) {
    // NOT rethrown, and the caller is what makes that right: a row that will
    // not open is reported and dropped by its reader, and the alternative is
    // a service that will not start because of a session from last week.
    log.debug('Leaving open(). It would not open: ' + e.message);
    return null;
  }
}

// ---------------------------------------------------------------------------
// WHICH KEYS `open()` WOULD TRY, AS A NUMBER (#352, 2026-09-29).
//
// Whether a given ciphertext opens is a pure function of the ciphertext and
// of the two keys above, so a caller that only needs the VERDICT — does this
// sealed TOTP secret open here, yes or no — may remember it, and
// `common/credentials.ts` does, so that `/admin/users` stops unsealing every
// enrolled person's secret on every request to report a count. What such a
// memo must be keyed on is the key set, and the key set is the one thing this
// file never hands out.
//
// So it hands out a COUNTER instead: it moves whenever `kek` or `cellKek` is
// not the value it was when last asked — `start()`, an ephemeral key installed
// or dropped by a test, `reset()` — and a verdict remembered under an older
// number is a verdict about keys this process no longer holds. The values are
// compared by identity inside this file and nothing derived from them leaves:
// no digest, no fingerprint, only how many times they have changed.
// ---------------------------------------------------------------------------
let epochSeen = { kek: null, cellKek: null, drops: 0, epoch: 0 };

/**
 * Returns a number that changes whenever the keys `open()` tries change, for
 * a caller that remembers whether a ciphertext opens.
 *
 * @returns the epoch
 */
function kekEpoch() {
  log.debug("Entering kekEpoch().");
  // AND WHENEVER DATA ENCRYPTION KEYS WERE DROPPED (#391): a value under a
  // dropped DEK no longer opens, so a verdict remembered before is stale.
  if (epochSeen.kek !== kek || epochSeen.cellKek !== cellKek ||
      epochSeen.drops !== dekDrops) {
    epochSeen = { kek: kek, cellKek: cellKek, drops: dekDrops,
                  epoch: epochSeen.epoch + 1 };
  }
  log.debug("Leaving kekEpoch().");
  return epochSeen.epoch;
}

// ---------------------------------------------------------------------------
// THE CERTIFICATE AUTHORITY MATERIAL (2026-09-10), AND WHY IT IS IN THIS FILE.
//
// `common/pki.js` builds a Root, an Intermediate and an Issuing CA per trust
// realm and issues application signing keys from the bottom of it. Those are
// PRIVATE KEYS THIS SERVICE GENERATED, which is the exact description of what
// this file already holds — so they go in the same table, under the same
// key-encryption key, read back by the same `start()` and shared across the
// request-worker pool by the same kind of channel. A store of their own would
// have been a second answer to *where does this service keep a private key*,
// and the second answer is the one nobody remembers to rotate.
//
// **THE ROW KEY IS `pki:<realm>` AND THAT IS THE WHOLE OF THE SCHEMA CHANGE.**
// `sts_keys` has one key column, `realm`, and a hierarchy is per realm — so
// prefixing it distinguishes the two kinds of row without a migration and
// without a column whose only value is a discriminator. `start()` routes them
// on the way in.
//
// **IT IS PLAINTEXT IN THIS PROCESS AND CIPHERTEXT EVERYWHERE ELSE, WHICH IS A
// WEAKER CLAIM THAN THE SIGNING KEYS GET AND IS SAID RATHER THAN GLOSSED.**
// The signing keys hold their ciphertext resident and decrypt per signature
// (see the header); the CA keys do not, because every read of them is an
// OPERATOR ACTION — build a hierarchy, issue a key pair, draw the page — and a
// page that had to decrypt to print a serial number would decrypt on every
// render, which is the opposite of what that policy is for. **Since #2361's
// follow-up they are not in the clear between uses either**: sealed in
// memory under a per-process key and unsealed per use, with a short idle
// window (`keys.caKeyIdleS`; the blocks above `ObservedPkiMap`).
// ---------------------------------------------------------------------------
const PKI_ROW_PREFIX = 'pki:';
// The scope `pki.js` keeps the service Root in (its SERVICE_SCOPE), whose
// `revoked.root` list is where a replaced Intermediate is superseded.
const PKI_SERVICE_SCOPE = '*service';
// THE HELD HIERARCHIES TELL WHOEVER ASKED WHEN ONE CHANGES (#2292). The TLS
// listeners name every realm's Intermediate and client Issuing CAs in their
// CertificateRequest, so a branch built, adopted from another process or
// dropped has to reach them. Ten places in this file write the Map, so the
// Map notifies rather than each of them: a write site added later cannot
// forget. An observer's throw is logged and never reaches the writer.
const pkiObservers = [];

// ---------------------------------------------------------------------------
// THE CERTIFICATE AUTHORITY'S TIER KEYS HOLD NO PEM TEXT (#2361, ASVS 5.0.0
// 11.7.2, 2026-11-30). #2350 took the PEM text out of a realm's signing
// material; the hierarchy's tiers — the service Root, a scope's Intermediate
// and its Issuing CAs — kept `privateKeyPem` and `altPrivateKeyPem` as
// strings for the life of the process, and a string cannot be wiped.
//
// **EVERY HIERARCHY THIS PROCESS HOLDS PASSES `ObservedPkiMap.set()`** — a
// local build, a row read from the store, one another process or node sent,
// a merge — so that is the one place a tier is converted, and a write site
// added later cannot forget. What is held is a COPY of the row whose tiers
// are copies: the caller's object is its own (a channel forwards it as it
// came). A tier's two members become non-enumerable getters over what the
// PEM was parsed into, made at each read in the stored text's own encoding
// and line endings, so `x509.js`, node-forge and pkijs get the text they
// always got and nothing keeps it:
//
//   * a KeyObject (`crypto.privateKeyFrom()`), wherever exporting it gives
//     back the stored text exactly — RSA, the curves, EdDSA: OpenSSL's secure
//     heap, out of the JavaScript heap;
//   * otherwise the DER BYTES in a Buffer of their own, with everything
//     around the base64 kept verbatim (`pemShape()`) — an ML-DSA key
//     OpenSSL parses but would export in another form or does not parse at
//     all, EVERY composite ML-DSA key (no OpenSSL reads one), a key under a
//     hyphenated label, an imported key written at another width — rebuilt
//     byte for byte;
//   * kept as TEXT only where neither gives the stored text back: base64
//     that is not canonical, a header line inside the block (an encrypted
//     legacy PEM), a second private key beside it. This service writes none
//     of those; `pkiKeyHolding()` counts one as `text`;
//   * an HSM key's reference (#2351) as it is: no key material.
//
// **AND SINCE #2361'S FOLLOW-UP, SEALED BETWEEN USES** (the block above
// `caKeyIdleMs()`): #2361 first chose KeyObjects over decryption per use,
// because every reader of a CA key took a PEM and a key unsealed per use
// would have been a fresh PEM STRING per certificate, CRL and OCSP answer.
// The signers now take a KeyObject or DER bytes (`x509.js`,
// `key_material.js`, `pki_revocation.js`), so a key is unsealed into one of
// those for a use and no PEM is made; development mode needs no
// key-encryption key, because the sealing key is this process's own. An
// operator who wants the keys out of the process altogether has #2351's HSM.
//
// NOT ENUMERABLE, for `pemOnRead()`'s reason: a spread, `Object.assign()` or
// `JSON.stringify()` of a tier copies no key, so a copy that must carry one
// names the members (`pki.js`'s renewal), and the store, the IPC channels and
// the fork-time seed are handed `pkiPlain()`'s copy, made for that one write.
// ---------------------------------------------------------------------------
//
// **AND EVERY OTHER PRIVATE KEY OF THE ROW** (2026-12-29): the SSH user
// certificate authorities (`sshUserCa`, `sshUserCaPqc`), a recorded
// certificate that carries its key (a pinned signer's, `certs`) and the
// Certificate Workbench's stored objects (`objects`) are held by the same
// mechanism, so "tier" below means any member `mapTiers()` visits. The ML-DSA
// SSH authority keeps a raw seed as base64 rather than a PEM
// (`PKI_SEED_KEY`); its shape is "canonical base64" and nothing else about it
// differs.
const PKI_SEED_KEY = 'privateSeedB64';
const PKI_TIER_KEYS = ['privateKeyPem', 'altPrivateKeyPem', PKI_SEED_KEY];
const heldTiers = new WeakSet();

// A PEM's shape and its DER, or null where the text is not one PEM block of
// canonical base64 that rebuilds to itself.
//
// **EVERYTHING BUT THE BASE64 IS KEPT VERBATIM** (the review of #2369): the
// text before the header, the header and footer, each line's width and the
// line break after it (LF, CRLF or CR, line by line), and the text after the
// footer — which for every PEM this service writes is one "\n". The first
// cut split on the line break and lost that last one, so no PEM it was given
// rebuilt and every key the bytes arm existed for (an ML-DSA alternative
// key, a composite) was kept as text.
//
// The label is RFC 7468 section 3's: printable characters other than '-',
// joined by single spaces or hyphens ("ML-DSA-44 PRIVATE KEY" included).
// A block with a second private key around it is not one block.
function pemShape(text) {
  log.debug("Entering pemShape().");
  const head = new RegExp('-----BEGIN ((?:[\\x21-\\x2C\\x2E-\\x7E]' +
    '(?:[- ]?[\\x21-\\x2C\\x2E-\\x7E])*)?)-----').exec(text);
  if (!head) {
    log.debug("Leaving pemShape(). Not a PEM.");
    return null;
  }
  const footer = '-----END ' + head[1] + '-----';
  const start = head.index + head[0].length;
  const end = text.indexOf(footer, start);
  if (end < 0) {
    log.debug("Leaving pemShape(). No footer.");
    return null;
  }
  const leading = text.slice(0, head.index);
  const trailing = text.slice(end + footer.length);
  if (leading.indexOf('PRIVATE KEY-----') >= 0 ||
      trailing.indexOf('PRIVATE KEY-----') >= 0) {
    log.debug("Leaving pemShape(). More than one key.");
    return null;
  }
  // Alternately a line's base64 and the break after it.
  const parts = text.slice(start, end).split(/(\r\n|\n|\r)/);
  const widths = [];
  const breaks = [];
  let b64 = '';
  for (let i = 0; i < parts.length; i += 1) {
    if (i % 2) {
      breaks.push(parts[i]);
    } else if (/^[A-Za-z0-9+/=]*$/.test(parts[i])) {
      widths.push(parts[i].length);
      b64 += parts[i];
    } else {
      log.debug("Leaving pemShape(). Not base64 (a header line?).");
      return null;
    }
  }
  if (!b64) {
    log.debug("Leaving pemShape(). No body.");
    return null;
  }
  // A buffer of its own, not a slice of node's shared pool, so that zeroing
  // it touches nothing else and nothing else shares its memory.
  const decoded = Buffer.from(b64, 'base64');
  const der = Buffer.alloc(decoded.length);
  decoded.copy(der);
  decoded.fill(0);
  if (der.toString('base64') !== b64) {
    // Not canonical (padding left off, bits after the last byte): the bytes
    // would not give this text back.
    der.fill(0);
    log.debug("Leaving pemShape(). Not canonical base64.");
    return null;
  }
  const shape = { leading: leading, head: head[0], footer: footer,
                  widths: widths, breaks: breaks, trailing: trailing,
                  der: der };
  log.debug("Leaving pemShape().");
  return shape;
}

function pemFromShape(shape) {
  log.debug("Entering pemFromShape().");
  const b64 = shape.der.toString('base64');
  let at = 0;
  let body = '';
  shape.widths.forEach(function (width, i) {
    body += b64.slice(at, at + width);
    at += width;
    if (i < shape.breaks.length) {
      body += shape.breaks[i];
    }
  });
  log.debug("Leaving pemFromShape().");
  return shape.leading + shape.head + body + shape.footer + shape.trailing;
}

// How one private key's PEM is held: `{ kind, read, key }`, `read` making
// the stored text at each call; `kind: 'text'` with no `read` where neither
// arm gives that text back; null where the value is kept as it is (none, or
// an HSM key's reference). `key` is a KeyObject the caller parsed already (no
// second parse), null for "do not parse", undefined for "parse it here".
//
// **EVERY ARM IS CHECKED AGAINST THE STORED TEXT BEFORE IT IS TRUSTED**:
// what a reader gets is what was stored, byte for byte, or the text is kept
// (and counted: `pkiKeyHolding()`, `keyMemoryReport()`).
//
//   * `KeyObject` — exporting it in the header's encoding gives the text
//     back: RSA (PKCS#1, PKCS#8), the curves (SEC 1, PKCS#8), EdDSA. The
//     KeyObject is returned as `key`, so a signer can be handed it rather
//     than a PEM (`pki_revocation.js`).
//   * `bytes` — the DER in a Buffer of its own with the PEM's shape around
//     it. **This is how an ML-DSA alternative key and a composite key are
//     held**, and it is not a KeyObject on purpose: OpenSSL 3.5 parses an
//     RFC 9881 seed-only ML-DSA key but exports it as seed AND expanded key,
//     a different PEM; OpenSSL 3.0 does not parse one at all; and no OpenSSL
//     parses a composite. The bytes are in no string and can be zeroed,
//     which a string cannot.
function heldKeyText(pem, key) {
  log.debug("Entering heldKeyText().");
  const text = typeof pem === 'string' ? pem : '';
  if (!text || crypto.isHsmKey(text) ||
      text.indexOf('PRIVATE KEY-----') < 0) {
    log.debug("Leaving heldKeyText(). Kept as it is.");
    return null;
  }
  const type = text.indexOf('-----BEGIN RSA PRIVATE KEY') === 0 ? 'pkcs1'
    : (text.indexOf('-----BEGIN EC PRIVATE KEY') === 0 ? 'sec1' : 'pkcs8');
  // node-forge writes a PEM with CRLF line ends and node with LF: the text
  // made keeps the stored one's.
  const crlf = text.indexOf('\r\n') >= 0;
  let parsed = key;
  if (parsed === undefined) {
    try {
      parsed = crypto.privateKeyFrom(text);
    } catch (e) {
      // A key OpenSSL does not parse (a post-quantum or composite key): its
      // bytes are held instead, below.
      log.debug("Caught in heldKeyText(): " + ((e && e.message) || e));
      parsed = null;
    }
  }
  if (parsed && crypto.isKeyObject(parsed)) {
    const object = parsed;
    const fromKey = function () {
      log.debug("Entering fromKey().");
      const out = String(crypto.exportPem(object, type));
      log.debug("Leaving fromKey().");
      return crlf ? out.replace(/\r?\n/g, '\r\n') : out;
    };
    let same = false;
    try {
      same = fromKey() === text;
    } catch (e) {
      // An export OpenSSL refuses for this kind of key: bytes, below.
      log.debug("Caught in heldKeyText(): " + ((e && e.message) || e));
      same = false;
    }
    if (same) {
      log.debug("Leaving heldKeyText(). A KeyObject.");
      return { kind: 'KeyObject', read: fromKey, key: object };
    }
  }
  const shape = pemShape(text);
  if (shape && pemFromShape(shape) === text) {
    log.debug("Leaving heldKeyText(). Bytes.");
    return { kind: 'bytes', key: null, read: function () {
      return pemFromShape(shape);
    } };
  }
  if (shape) {
    shape.der.fill(0);
  }
  log.debug("Leaving heldKeyText(). Kept as text: it does not rebuild.");
  return { kind: 'text', read: null, key: null };
}

// ---------------------------------------------------------------------------
// AND SEALED BETWEEN USES (#2361's follow-up, ASVS 5.0.0 11.7.2,
// 2026-11-30). Held as a KeyObject or its bytes, a tier's key was still in
// the clear for the life of the process, and every read of the PEM getter
// made a string nobody could wipe. Now:
//
//   * **A TIER KEY IS HELD SEALED**: its DER under AES-256-GCM
//     (`crypto.sealInMemory()`) with a key this process made at random and
//     holds as a secret KeyObject (`caSealKeyHere()`), the additional data
//     naming the key. Each request worker thread is an isolate with its own
//     copy of this module, so it makes its own sealing key and holds its
//     own sealed copies; nothing sealed crosses a channel.
//   * **IT IS UNSEALED FOR A USE** (`leaseTierKey()`): into a KeyObject for
//     a classical key (RSA, the curves, EdDSA), which `x509.js`,
//     `key_material.js` and `pki_revocation.js` sign with as it is; into a
//     Buffer of its PKCS#8 (or PKCS#1, SEC 1) DER for a post-quantum or
//     composite key, which the caller zeroes when the signature is made.
//   * **AN IDLE WINDOW, `keys.caKeyIdleS`** (60 seconds; 0 unseals at every
//     use): an unsealed key is kept that long after its last use, so an
//     OCSP responder answering many requests unseals once. A KeyObject kept
//     is released when it is dropped; DER kept is zeroed. Dropped AT USE
//     (a stale one is never handed out) and by the per-process job
//     `keys.memory-residency` (`evictIdleCaKeys()`), as the data keys are —
//     no timer of this file's own.
//   * **NO PEM IS MADE ON THE SIGNING PATHS**: a lease never makes one. The
//     getter `privateKeyPem` still answers the stored text for a caller that
//     asks (a key exported on purpose, an old reader); the store's row is
//     written from bytes into a Buffer that is zeroed once sealed
//     (`pkiJsonBytes()`), and a message to another thread of this process
//     carries the key as PEM BYTES (`pkiPlain(row, { bytes: true })`),
//     zeroed by both ends once delivered (`wipePkiPlain()`).
//
// **CONCURRENCY.** Unsealing is synchronous — open, parse, cache — so two
// signatures in one thread cannot interleave inside it: the second finds
// the first's cache or unseals its own. A KeyObject handed to a signature
// is the signature's reference; dropping the cache does not touch it. DER
// is never shared: a lease gets a COPY of what the cache holds, so an
// eviction zeroing the cache cannot zero bytes a signature is still using.
//
// **THE TEXT IS STILL CHECKED BEFORE IT IS TRUSTED**: a tier key is sealed
// only where its bytes rebuild the stored text exactly (`tierPemShape()`,
// byte for byte, every line break and the text around the block kept);
// otherwise it is kept as text and counted (`pkiKeyHolding()`), as before.
// ---------------------------------------------------------------------------
const CA_DER_TYPES = { 'RSA PRIVATE KEY': 'pkcs1', 'EC PRIVATE KEY': 'sec1',
                       'PRIVATE KEY': 'pkcs8' };
const CLASSICAL_KEY_TYPES = ['rsa', 'rsa-pss', 'ec', 'ed25519', 'ed448'];
const B64_ALPHABET = Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn' +
                                 'opqrstuvwxyz0123456789+/', 'latin1');
const B64_INDEX = (function () {
  const out = new Int16Array(256).fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i += 1) {
    out[B64_ALPHABET[i]] = i;
  }
  return out;
}());
const PEM_BEGIN = Buffer.from('-----BEGIN ', 'latin1');
const PEM_DASHES = Buffer.from('-----', 'latin1');
const PEM_LABEL = new RegExp('^(?:[\\x21-\\x2C\\x2E-\\x7E]' +
                             '(?:[- ]?[\\x21-\\x2C\\x2E-\\x7E])*)?$');
const BYTE_EQUALS = CommonProperties.BYTE_EQUALS;
const BYTE_CR = CommonProperties.BYTE_CR;
const BYTE_LF = CommonProperties.BYTE_LF;
// Every tier's sealed keys, by the held tier: `{ privateKeyPem: record,
// altPrivateKeyPem: record }`. Weak, so a tier nobody holds takes its
// sealed copies with it.
const tierRecords = new WeakMap();
// The records holding an unsealed key now, for the sweep. A record leaves
// it when its key is dropped.
const unsealedCaKeys = new Set();
let caSealKey = null;
let caKeySeq = 0;
let caSweepAt = 0;
let caUnseals = 0;
let caEvictions = 0;

// The key this process seals CA keys in memory under, made at first use.
function caSealKeyHere() {
  log.debug("Entering caSealKeyHere().");
  if (!caSealKey) {
    caSealKey = crypto.memorySealKey();
  }
  log.debug("Leaving caSealKeyHere().");
  return caSealKey;
}

/**
 * How long an unsealed CA key is kept after its last use:
 * `keys.caKeyIdleS` in milliseconds, 0 when every use unseals.
 *
 * @returns the idle time in milliseconds, or 0
 */
function caKeyIdleMs() {
  log.debug("Entering caKeyIdleMs().");
  const seconds = Number(config.value('keys.caKeyIdleS'));
  if (!isFinite(seconds) || seconds <= 0) {
    log.debug("Leaving caKeyIdleMs(). Every use unseals.");
    return 0;
  }
  log.debug("Leaving caKeyIdleMs().");
  return Math.floor(seconds) * 1000;
}

/**
 * How often the idle CA keys are looked for: a fifth of the window,
 * between one second and a minute.
 *
 * @returns milliseconds
 */
function caKeySweepEveryMs() {
  log.debug("Entering caKeySweepEveryMs().");
  const idle = caKeyIdleMs();
  log.debug("Leaving caKeySweepEveryMs().");
  return idle ? Math.max(1000, Math.min(60000, Math.floor(idle / 5)))
              : 60000;
}

// Bytes as base64, into a Buffer: no string of a key's DER is made.
function base64Bytes(bytes) {
  log.debug("Entering base64Bytes().");
  const n = bytes.length;
  const out = Buffer.alloc(Math.ceil(n / 3) * 4);
  let o = 0;
  for (let i = 0; i < n; i += 3) {
    const a = bytes[i];
    const b = i + 1 < n ? bytes[i + 1] : 0;
    const c = i + 2 < n ? bytes[i + 2] : 0;
    out[o++] = B64_ALPHABET[a >> 2];
    out[o++] = B64_ALPHABET[((a & 3) << 4) | (b >> 4)];
    out[o++] = i + 1 < n ? B64_ALPHABET[((b & 15) << 2) | (c >> 6)]
                         : BYTE_EQUALS;
    out[o++] = i + 2 < n ? B64_ALPHABET[c & 63] : BYTE_EQUALS;
  }
  log.debug("Leaving base64Bytes().");
  return out;
}

// Canonical base64 bytes decoded into a Buffer of their own, or null where
// they are not canonical (they would not give the same text back).
function bytesFromBase64(b64) {
  log.debug("Entering bytesFromBase64().");
  const n = b64.length;
  if (!n || n % 4) {
    log.debug("Leaving bytesFromBase64(). Not whole quanta.");
    return null;
  }
  const pad = (b64[n - 1] === BYTE_EQUALS ? 1 : 0) +
              (b64[n - 2] === BYTE_EQUALS ? 1 : 0);
  const out = Buffer.alloc(n / 4 * 3 - pad);
  let o = 0;
  let bad = false;
  for (let i = 0; i < n && !bad; i += 4) {
    let v = 0;
    for (let k = 0; k < 4; k += 1) {
      const ch = b64[i + k];
      const d = ch === BYTE_EQUALS && i + k >= n - pad ? 0 : B64_INDEX[ch];
      if (d < 0) {
        bad = true;
      }
      v = (v << 6) | (d & 63);
    }
    if (o < out.length) {
      out[o++] = (v >> 16) & 255;
    }
    if (o < out.length) {
      out[o++] = (v >> 8) & 255;
    }
    if (o < out.length && (i + 4 < n || pad === 0)) {
      out[o++] = v & 255;
    }
  }
  const again = bad ? null : base64Bytes(out);
  const same = !!again && again.equals(b64);
  if (again) {
    again.fill(0);
  }
  if (!same) {
    out.fill(0);
    log.debug("Leaving bytesFromBase64(). Not canonical.");
    return null;
  }
  log.debug("Leaving bytesFromBase64().");
  return out;
}

// One PEM block's shape and its DER, read from BYTES: the byte-level twin
// of `pemShape()`, so a key that arrives as bytes (a message from another
// thread) is never made a string. Everything but the base64 is kept as it
// was — the text around the block, the header and footer, each line's
// width and the break after it — and null is answered for anything
// `pemShape()` would refuse.
function tierPemShape(buf) {
  log.debug("Entering tierPemShape().");
  const at = buf.indexOf(PEM_BEGIN);
  const labelEnd = at < 0 ? -1 : buf.indexOf(PEM_DASHES,
                                              at + PEM_BEGIN.length);
  if (labelEnd < 0) {
    log.debug("Leaving tierPemShape(). Not a PEM.");
    return null;
  }
  const label = buf.toString('latin1', at + PEM_BEGIN.length, labelEnd);
  if (!PEM_LABEL.test(label)) {
    log.debug("Leaving tierPemShape(). Not a label.");
    return null;
  }
  const head = '-----BEGIN ' + label + '-----';
  const footer = '-----END ' + label + '-----';
  const start = labelEnd + PEM_DASHES.length;
  const end = buf.indexOf(Buffer.from(footer, 'latin1'), start);
  if (end < 0) {
    log.debug("Leaving tierPemShape(). No footer.");
    return null;
  }
  const leading = buf.toString('utf8', 0, at);
  const trailing = buf.toString('utf8', end + footer.length);
  if (leading.indexOf('PRIVATE KEY-----') >= 0 ||
      trailing.indexOf('PRIVATE KEY-----') >= 0) {
    log.debug("Leaving tierPemShape(). More than one key.");
    return null;
  }
  const widths = [];
  const breaks = [];
  const b64 = Buffer.alloc(end - start);
  let n = 0;
  let width = 0;
  let bad = false;
  for (let i = start; i < end && !bad; i += 1) {
    const ch = buf[i];
    if (ch === BYTE_CR || ch === BYTE_LF) {
      const crlf = ch === BYTE_CR && i + 1 < end && buf[i + 1] === BYTE_LF;
      breaks.push(crlf ? '\r\n' : (ch === BYTE_CR ? '\r' : '\n'));
      widths.push(width);
      width = 0;
      i += crlf ? 1 : 0;
    } else if (B64_INDEX[ch] >= 0 || ch === BYTE_EQUALS) {
      b64[n++] = ch;
      width += 1;
    } else {
      bad = true;
    }
  }
  widths.push(width);
  const der = !bad && n ? bytesFromBase64(b64.subarray(0, n)) : null;
  b64.fill(0);
  if (!der) {
    log.debug("Leaving tierPemShape(). No canonical base64 body.");
    return null;
  }
  log.debug("Leaving tierPemShape().");
  return { leading: leading, head: head, footer: footer, label: label,
           widths: widths, breaks: breaks, trailing: trailing, der: der };
}

// A PEM's bytes from its shape and its DER, into a Buffer the caller
// zeroes. With `json`, the bytes are the JSON string's CONTENT (no quotes),
// escaped as `JSON.stringify()` would escape them, for `pkiJsonBytes()`.
function pemBytesFromShape(shape, der, json) {
  log.debug("Entering pemBytesFromShape().");
  if (shape.seed) {
    // Base64 alone: nothing in its alphabet is escaped in JSON.
    log.debug("Leaving pemBytesFromShape(). A seed.");
    return base64Bytes(der);
  }
  const text = function (s) {
    return Buffer.from(json ? JSON.stringify(s).slice(1, -1) : s, 'utf8');
  };
  const b64 = base64Bytes(der);
  const parts = [text(shape.leading + shape.head)];
  let at = 0;
  shape.widths.forEach(function (width, i) {
    parts.push(b64.subarray(at, at + width));
    at += width;
    if (i < shape.breaks.length) {
      parts.push(text(shape.breaks[i]));
    }
  });
  parts.push(text(shape.footer + shape.trailing));
  let total = 0;
  parts.forEach(function (one) {
    total += one.length;
  });
  const out = Buffer.alloc(total);
  let o = 0;
  parts.forEach(function (one) {
    one.copy(out, o);
    o += one.length;
  });
  b64.fill(0);
  log.debug("Leaving pemBytesFromShape().");
  return out;
}

// A raw seed's shape: its base64 and nothing around it, or null where the
// text is not canonical base64.
function seedShape(bytes) {
  log.debug("Entering seedShape().");
  const der = bytesFromBase64(bytes);
  log.debug("Leaving seedShape().");
  return der ? { seed: true, label: '', der: der } : null;
}

// The keyed digest one stored key is known by in this process, under a random
// key of its own: it is compared here, never stored, sent or logged. Asked
// for every key of an arriving row, so no Entering/Leaving pair.
let tierDigestKey = null;
function tierKeyDigest(name, bytes) {
  if (!tierDigestKey) {
    tierDigestKey = crypto.memorySealKey();
  }
  return name + ':' + crypto.hmac('sha256', tierDigestKey, bytes,
                                  'base64url');
}

// A tier key's stored bytes (a PEM's, or a seed's base64) sealed, or null
// where they do not rebuild the stored text exactly (kept as text, as
// before). The caller zeroes `bytes`.
function sealTierKey(bytes, name) {
  log.debug("Entering sealTierKey().");
  const shape = name === PKI_SEED_KEY ? seedShape(bytes)
                                      : tierPemShape(bytes);
  if (!shape) {
    log.debug("Leaving sealTierKey(). Not one canonical PEM or seed.");
    return null;
  }
  const rebuilt = pemBytesFromShape(shape, shape.der, false);
  const same = rebuilt.equals(bytes);
  rebuilt.fill(0);
  if (!same) {
    shape.der.fill(0);
    log.debug("Leaving sealTierKey(). It does not rebuild.");
    return null;
  }
  const derType = CA_DER_TYPES[shape.label] || null;
  // WHAT IT IS UNSEALED INTO: a KeyObject where OpenSSL reads it as a
  // classical key, its DER otherwise (an ML-DSA key, a composite, a key
  // under another label), because `x509.js` signs post-quantum from bytes.
  let form = 'der';
  if (derType) {
    try {
      const probe = crypto.privateKeyFrom({ key: shape.der, format: 'der',
                                            type: derType });
      if (CLASSICAL_KEY_TYPES.indexOf(probe.asymmetricKeyType) >= 0) {
        form = 'object';
      }
    } catch (e) {
      // Not a key OpenSSL reads (a composite): unsealed into its bytes.
      log.debug("Caught in sealTierKey(): " + ((e && e.message) || e));
      form = 'der';
    }
  }
  caKeySeq += 1;
  const aad = Buffer.from('sts-ca-key:' + caKeySeq, 'latin1');
  const sealed = crypto.sealInMemory(caSealKeyHere(), shape.der, aad);
  shape.der.fill(0);
  delete shape.der;
  log.debug("Leaving sealTierKey(). " + form + ".");
  return { id: caKeySeq, aad: aad, sealed: sealed, shape: shape,
           derType: derType || 'pkcs8', form: form, cache: null,
           digest: tierKeyDigest(name, bytes),
           usedAt: 0 };
}

// The DER of one sealed key, in a Buffer of its own the caller zeroes.
function unsealCaKey(rec) {
  log.debug("Entering unsealCaKey().");
  let der = null;
  try {
    der = crypto.openFromMemory(caSealKeyHere(), rec.sealed, rec.aad);
  } catch (e) {
    log.error(errorCodes.tag('STS-KEYS-0253') + 'keystore: a private ' +
              'key held sealed in memory did not open: ' +
              ((e && e.message) || e) + '. What needed it was not signed.');
    log.debug("Leaving unsealCaKey(). It did not open.");
    throw e;
  }
  caUnseals += 1;
  log.debug("Leaving unsealCaKey().");
  return der;
}

// A record's unsealed key dropped: DER zeroed, a KeyObject released.
function dropCaCache(rec) {
  log.debug("Entering dropCaCache().");
  if (rec.cache && rec.cache.der) {
    rec.cache.der.fill(0);
  }
  rec.cache = null;
  unsealedCaKeys.delete(rec);
  log.debug("Leaving dropCaCache().");
}

// A CA key was used: the sweep runs when it is due, so a process whose job
// is paused still drops its idle keys.
function noteCaKeyUse(now) {
  log.debug("Entering noteCaKeyUse().");
  if (now >= caSweepAt) {
    caSweepAt = now + caKeySweepEveryMs();
    evictIdleCaKeys(now);
  }
  log.debug("Leaving noteCaKeyUse().");
}

// Whether a record's unsealed key may be handed out now.
function caCacheFresh(rec, now, idle) {
  log.debug("Entering caCacheFresh().");
  log.debug("Leaving caCacheFresh().");
  return !!rec.cache && idle > 0 && now - rec.usedAt < idle;
}

// A classical tier key as a KeyObject, unsealed or from the window.
function caKeyObject(rec) {
  log.debug("Entering caKeyObject().");
  const now = Date.now();
  const idle = caKeyIdleMs();
  noteCaKeyUse(now);
  if (caCacheFresh(rec, now, idle) && rec.cache.object) {
    rec.usedAt = now;
    log.debug("Leaving caKeyObject(). Within the window.");
    return rec.cache.object;
  }
  dropCaCache(rec);
  const der = unsealCaKey(rec);
  let key = null;
  try {
    key = crypto.privateKeyFrom({ key: der, format: 'der',
                                  type: rec.derType });
  } finally {
    der.fill(0);
  }
  if (idle) {
    rec.cache = { object: key };
    rec.usedAt = now;
    unsealedCaKeys.add(rec);
  }
  log.debug("Leaving caKeyObject(). Unsealed.");
  return key;
}

// A tier key's DER in a Buffer the CALLER owns and zeroes: a copy of what
// the window holds, so an eviction never zeroes bytes still in use.
function caKeyBytes(rec) {
  log.debug("Entering caKeyBytes().");
  const now = Date.now();
  const idle = caKeyIdleMs();
  noteCaKeyUse(now);
  if (caCacheFresh(rec, now, idle) && rec.cache.der) {
    rec.usedAt = now;
    log.debug("Leaving caKeyBytes(). Within the window.");
    return Buffer.from(rec.cache.der);
  }
  if (rec.form !== 'der' || !idle) {
    // A KeyObject's record keeps a KeyObject in its window, not bytes; and
    // with no window nothing is kept.
    log.debug("Leaving caKeyBytes(). Unsealed for this use.");
    return unsealCaKey(rec);
  }
  dropCaCache(rec);
  const der = unsealCaKey(rec);
  rec.cache = { der: der };
  rec.usedAt = now;
  unsealedCaKeys.add(rec);
  log.debug("Leaving caKeyBytes(). Unsealed.");
  return Buffer.from(der);
}

// A tier key's PEM as BYTES, the caller zeroing them; `json` as in
// `pemBytesFromShape()`. **WRITING A KEY OUT IS NOT A USE OF IT**: a row is
// saved at every certificate issued under it, and every key in it is written
// each time, so this neither opens a key's idle window nor extends it. What
// the window holds already is copied.
function caKeyPemBytes(rec, json) {
  log.debug("Entering caKeyPemBytes().");
  const der = rec.cache && rec.cache.der ? Buffer.from(rec.cache.der)
                                         : unsealCaKey(rec);
  try {
    log.debug("Leaving caKeyPemBytes().");
    return pemBytesFromShape(rec.shape, der, !!json);
  } finally {
    der.fill(0);
  }
}

// A tier key's PEM as TEXT: the getter's answer, for a caller that asks for
// the PEM itself. Nothing on a signing path asks.
function caKeyPem(rec) {
  log.debug("Entering caKeyPem().");
  const bytes = caKeyPemBytes(rec, false);
  const out = bytes.toString('utf8');
  bytes.fill(0);
  log.debug("Leaving caKeyPem().");
  return out;
}

/**
 * Drops every CA key unsealed and unused for `keys.caKeyIdleS` (every one
 * when the window is 0): DER is zeroed, a KeyObject released. Run by the
 * per-process job `keys.memory-residency` and at use.
 *
 * @param now - optional; the time to judge idleness at, for a test
 * @returns how many were dropped
 */
function evictIdleCaKeys(now) {
  log.debug("Entering evictIdleCaKeys().");
  const idle = caKeyIdleMs();
  const at = typeof now === 'number' ? now : Date.now();
  let dropped = 0;
  Array.from(unsealedCaKeys).forEach(function (rec) {
    if (!idle || at - rec.usedAt >= idle) {
      dropCaCache(rec);
      dropped += 1;
    }
  });
  caEvictions += dropped;
  if (dropped) {
    log.debug('evictIdleCaKeys(): ' + dropped + ' certificate authority ' +
              'key(s) unused for ' + (idle / 1000) + ' s were sealed again.');
  }
  log.debug("Leaving evictIdleCaKeys(). " + dropped + ".");
  return dropped;
}

// The sealed record behind a tier's key, following a view `pki.js` lent
// (`lentFrom`); null for a key not held sealed.
function tierKeyRecord(holder, name) {
  log.debug("Entering tierKeyRecord().");
  if (!holder || typeof holder !== 'object') {
    log.debug("Leaving tierKeyRecord(). No holder.");
    return null;
  }
  const recs = tierRecords.get(holder) ||
               (holder.lentFrom ? tierRecords.get(holder.lentFrom) : null);
  log.debug("Leaving tierKeyRecord().");
  return (recs && recs[name]) || null;
}

/**
 * A tier's private key, unsealed for ONE use: `{ key, form, release }`.
 * `key` is a KeyObject for a classical key, a Buffer of its DER for a
 * post-quantum or composite one, or the value as it is (an HSM reference,
 * text, a tier this process does not hold, null). Call `release()` once the
 * signature is made: it zeroes the DER. No PEM is made.
 *
 * @param holder - a held tier, or a view `pki.js` lent from one
 * @param name - `privateKeyPem`, `altPrivateKeyPem` or `privateSeedB64`
 * @returns the lease
 */
function leaseTierKey(holder, name) {
  log.debug("Entering leaseTierKey(). " + name);
  const rec = tierKeyRecord(holder, name);
  const nothing = function () {
    return undefined;
  };
  if (!rec) {
    log.debug("Leaving leaseTierKey(). Not sealed here.");
    return { key: holder ? (holder[name] || null) : null, form: 'as-is',
             release: nothing };
  }
  if (rec.form === 'object') {
    log.debug("Leaving leaseTierKey(). A KeyObject.");
    return { key: caKeyObject(rec), form: 'KeyObject', release: nothing };
  }
  const der = caKeyBytes(rec);
  log.debug("Leaving leaseTierKey(). Bytes.");
  return { key: der, form: 'bytes', release: function () {
    der.fill(0);
  } };
}

/**
 * Whether a tier holds this key, asked without unsealing it.
 *
 * @param holder - a tier or a lent view
 * @param name - `privateKeyPem`, `altPrivateKeyPem` or `privateSeedB64`
 * @returns true when there is one
 */
function tierKeyPresent(holder, name) {
  log.debug("Entering tierKeyPresent().");
  if (tierKeyRecord(holder, name)) {
    log.debug("Leaving tierKeyPresent(). Sealed.");
    return true;
  }
  log.debug("Leaving tierKeyPresent().");
  return !!(holder && typeof holder === 'object' && holder[name]);
}

/**
 * Carries a held tier's SEALED key onto a new tier object (a renewed tier,
 * built from the old one), so the new one is held with the same sealed copy
 * when it is attached and no PEM is made. False where the key is not held
 * sealed: the caller copies the value instead.
 *
 * @param out - the new tier object, not yet attached
 * @param from - the held tier (or a lent view of one)
 * @param name - `privateKeyPem`, `altPrivateKeyPem` or `privateSeedB64`
 * @returns true when it was carried
 */
function carryTierKey(out, from, name) {
  log.debug("Entering carryTierKey().");
  const rec = tierKeyRecord(from, name);
  if (!rec || !out || typeof out !== 'object') {
    log.debug("Leaving carryTierKey(). Not sealed.");
    return false;
  }
  const recs = tierRecords.get(out) || {};
  recs[name] = rec;
  tierRecords.set(out, recs);
  log.debug("Leaving carryTierKey().");
  return true;
}

/**
 * Whether a tier's key is held sealed here (so in software, not an HSM's
 * reference), asked without unsealing it.
 *
 * @param holder - a tier or a lent view
 * @param name - `privateKeyPem`, `altPrivateKeyPem` or `privateSeedB64`
 * @returns true when it is sealed
 */
function tierKeySealed(holder, name) {
  log.debug("Entering tierKeySealed().");
  log.debug("Leaving tierKeySealed().");
  return !!tierKeyRecord(holder, name);
}

// One tier key's value as it arrived — a PEM string, PEM bytes from a
// message, an HSM reference — as bytes to seal, or null for one that is not
// a private key's PEM (or, under `PKI_SEED_KEY`, any seed).
function tierKeyBytes(value, name) {
  log.debug("Entering tierKeyBytes().");
  if (value instanceof Uint8Array) {
    log.debug("Leaving tierKeyBytes(). Bytes.");
    return { bytes: Buffer.from(value.buffer, value.byteOffset,
                                value.byteLength), own: false };
  }
  if (typeof value !== 'string' || !value || crypto.isHsmKey(value) ||
      (name !== PKI_SEED_KEY && value.indexOf('PRIVATE KEY-----') < 0)) {
    log.debug("Leaving tierKeyBytes(). Not a private key's PEM.");
    return null;
  }
  log.debug("Leaving tierKeyBytes(). Text.");
  return { bytes: Buffer.from(value, 'utf8'), own: true };
}

// One sealed key's members on a held tier: the getter that unseals it, what
// it is held as, and a classical key's KeyObject.
//
// **A FUNCTION OF ITS OWN, AND IT MAY NOT MOVE BACK INTO `heldTier()`.** A
// closure keeps every variable any closure of the same call uses, so getters
// made there kept `tier`, the plain row they were made from, and with it the
// text of every key held (`tests/pki_key_text_memory.js` reads the heap).
function defineSealedKey(out, name, rec) {
  log.debug("Entering defineSealedKey().");
  // `privateKeyObject` / `altPrivateKeyObject`: a classical key's
  // KeyObject, unsealed at the read (for a caller that holds a tier and
  // not a lease); `leaseTierKey()` is the door the signers use.
  const objectName = name.replace(/Pem$/, 'Object');
  Object.defineProperty(out, name, {
    enumerable: false,
    configurable: true,
    get: function () {
      return caKeyPem(rec);
    },
    set: function (value) {
      Object.defineProperty(out, name, {
        enumerable: true, configurable: true, writable: true, value: value
      });
      // A key written over the held one: the sealed copy is not its key.
      const held = tierRecords.get(out);
      if (held) {
        delete held[name];
      }
      dropCaCache(rec);
      if (rec.form === 'object') {
        delete out[objectName];
      }
      delete out[name + 'Held'];
    }
  });
  Object.defineProperty(out, name + 'Held', {
    enumerable: false, configurable: true,
    value: rec.form === 'object' ? 'KeyObject' : 'bytes'
  });
  if (rec.form === 'object') {
    Object.defineProperty(out, objectName, {
      enumerable: false, configurable: true,
      get: function () {
        return caKeyObject(rec);
      }
    });
  }
  log.debug("Leaving defineSealedKey().");
}

// One tier as this process holds it: a copy with its keys sealed, or the
// tier itself when it is held already or carries no key. A key whose bytes `known`
// already holds sealed (`sealedKeysOf()`) keeps that record.
function heldTier(tier, known) {
  log.debug("Entering heldTier().");
  if (!tier || typeof tier !== 'object' || heldTiers.has(tier)) {
    log.debug("Leaving heldTier(). As it is.");
    return tier;
  }
  const recs = {};
  const texts = {};
  let changed = false;
  // Keys carried sealed from the tier this one was made from
  // (`carryTierKey()`), where the tier does not name another.
  const carried = tierRecords.get(tier) || null;
  PKI_TIER_KEYS.forEach(function (name) {
    if (carried && carried[name] && tier[name] === undefined) {
      recs[name] = carried[name];
      changed = true;
      return;
    }
    const got = tierKeyBytes(tier[name], name);
    if (!got) {
      return;
    }
    const rec = (known && known(name, got.bytes)) ||
                sealTierKey(got.bytes, name);
    changed = true;
    if (rec) {
      recs[name] = rec;
    } else {
      // Kept as text, as before: counted by `pkiKeyHolding()`.
      log.warn('keystore: a private key of a certificate authority row is ' +
               'kept as text: its bytes do not give the stored text back.');
      texts[name] = got.bytes.toString('utf8');
    }
    if (got.own) {
      got.bytes.fill(0);
    }
  });
  if (!changed) {
    // No key to hold: the tier itself, so a row without keys is the object
    // it was (a caller comparing what is held with what it attached).
    log.debug("Leaving heldTier(). No key to hold.");
    return tier;
  }
  const out = {};
  Object.keys(tier).forEach(function (k) {
    out[k] = tier[k];
  });
  Object.keys(texts).forEach(function (name) {
    out[name] = texts[name];
  });
  Object.keys(recs).forEach(function (name) {
    defineSealedKey(out, name, recs[name]);
  });
  tierRecords.set(out, recs);
  heldTiers.add(out);
  log.debug("Leaving heldTier().");
  return out;
}

// The members of a row that may hold a private key, by where they sit: the
// service Root, the Intermediate and each Issuing CA; the SSH user
// authorities; each recorded certificate (a pinned signer's carries its key);
// and each Certificate Workbench object. `fn(holder, where)` answers the
// member to put in its place.
// The row itself when `fn` changed none, so a row with no key to hold or
// write out keeps its identity.
function mapTiers(row, fn) {
  log.debug("Entering mapTiers().");
  const out = Object.assign({}, row);
  let changed = false;
  ['root', 'intermediate', 'sshUserCa', 'sshUserCaPqc']
    .forEach(function (name) {
      if (out[name] && typeof out[name] === 'object') {
        const next = fn(out[name], name);
        changed = changed || next !== out[name];
        out[name] = next;
      }
    });
  ['issuing', 'certs'].forEach(function (member) {
    if (!out[member] || typeof out[member] !== 'object') {
      return;
    }
    // Copied only where one of them changed: a row can record thousands of
    // certificates, and almost none carries a key.
    let map = null;
    Object.keys(out[member]).forEach(function (key) {
      const next = fn(out[member][key], member + ':' + key);
      if (next !== out[member][key]) {
        map = map || Object.assign({}, out[member]);
        map[key] = next;
      }
    });
    if (map) {
      changed = true;
      out[member] = map;
    }
  });
  if (Array.isArray(out.objects)) {
    const objects = out.objects.map(function (one) {
      return fn(one, 'object:' + String((one && one.id) || ''));
    });
    if (objects.some(function (one, i) {
      return one !== out.objects[i];
    })) {
      changed = true;
      out.objects = objects;
    }
  }
  // AND A STORED `tiers` (the review of #2369): `pki.js` composes the
  // three-tier view on the way out and never stores it, but a row written
  // before `saveRow()` dropped it carried the service Root's key there, as
  // text, until it was next saved. Its tiers are held like the others.
  if (Array.isArray(out.tiers)) {
    const tiers = out.tiers.map(function (one) {
      return fn(one, 'tiers');
    });
    changed = changed || tiers.some(function (one, i) {
      return one !== out.tiers[i];
    });
    out.tiers = tiers;
  }
  log.debug("Leaving mapTiers(). " + (changed ? "A copy." : "As it is."));
  return changed ? out : row;
}

// THE KEYS A HELD ROW HAS SEALED ALREADY, found by a keyed digest of their
// stored bytes. A row another process wrote arrives whole and as text, and
// almost every key in it is one this process holds: with two hundred
// Workbench keys, parsing and sealing each again held the event loop for
// about 140 ms at every certificate issued in the realm. The index is built
// at the first key asked for, so a row that brings none costs nothing.
function sealedKeysOf(held) {
  log.debug("Entering sealedKeysOf().");
  let index = null;
  log.debug("Leaving sealedKeysOf().");
  // Asked for every key of a row, so no Entering/Leaving pair.
  return function (name, bytes) {
    if (!held) {
      return null;
    }
    if (!index) {
      index = new Map();
      mapTiers(held, function (tier) {
        const recs = (tier && tierRecords.get(tier)) || {};
        Object.keys(recs).forEach(function (one) {
          index.set(recs[one].digest, recs[one]);
        });
        return tier;
      });
    }
    return index.get(tierKeyDigest(name, bytes)) || null;
  };
}

/**
 * A hierarchy as this process holds it: a copy whose tiers hold their
 * private keys sealed, never as PEM text.
 *
 * @param row - the hierarchy, or null
 * @param held - the hierarchy this one replaces, or null; a key it holds
 *   sealed is not parsed and sealed again
 * @returns the held copy, or the value itself when it is not a row
 */
function heldPkiRow(row, held) {
  log.debug("Entering heldPkiRow().");
  if (!row || typeof row !== 'object') {
    log.debug("Leaving heldPkiRow(). Not a row.");
    return row;
  }
  log.debug("Leaving heldPkiRow().");
  const known = sealedKeysOf(held);
  return mapTiers(row, function (tier) {
    return heldTier(tier, known);
  });
}

// Whether a tier's keys must be written out by name: it is held, or it is a
// new one that carries a sealed key (`carryTierKey()`) and has not been held
// yet. The store's write and the channel are handed the row as the caller
// attached it, so a renewed tier reaches them in that state.
function tierCarriesSealed(tier) {
  log.debug("Entering tierCarriesSealed().");
  log.debug("Leaving tierCarriesSealed().");
  return !!tier && typeof tier === 'object' &&
         (heldTiers.has(tier) || tierRecords.has(tier));
}

// The sealed record to write for one key of such a tier, or null where the
// tier names a value of its own.
function recordToWrite(tier, name) {
  log.debug("Entering recordToWrite().");
  if (!heldTiers.has(tier) && tier[name] !== undefined) {
    log.debug("Leaving recordToWrite(). Its own value.");
    return null;
  }
  log.debug("Leaving recordToWrite().");
  return tierKeyRecord(tier, name);
}

/**
 * A hierarchy with its tiers' private keys written out, for the one write
 * it is made for and kept by nobody: as PEM TEXT by default (a reader that
 * wants the stored shape), or with `{ bytes: true }` as Buffers of the PEM's
 * bytes — what a message to another thread of this process carries, zeroed
 * by `wipePkiPlain()` once it is delivered.
 *
 * @param row - the hierarchy, held or not, or null
 * @param options - `{ bytes }`
 * @returns the plain copy
 */
function pkiPlain(row, options) {
  log.debug("Entering pkiPlain().");
  if (!row || typeof row !== 'object') {
    log.debug("Leaving pkiPlain(). Not a row.");
    return row;
  }
  const bytes = !!(options && options.bytes);
  const out = mapTiers(row, function (tier) {
    if (!tierCarriesSealed(tier)) {
      return tier;
    }
    const copy = Object.assign({}, tier);
    PKI_TIER_KEYS.forEach(function (name) {
      const rec = recordToWrite(tier, name);
      if (rec) {
        copy[name] = bytes ? caKeyPemBytes(rec, false) : caKeyPem(rec);
      } else if (tier[name] !== undefined) {
        copy[name] = tier[name];
      }
    });
    return copy;
  });
  log.debug("Leaving pkiPlain().");
  return out;
}

/**
 * Zeroes the key bytes in a copy `pkiPlain(row, { bytes: true })` made, or
 * one a message delivered, once it has been sent or held.
 *
 * @param row - the plain copy, or null
 * @returns how many were zeroed
 */
function wipePkiPlain(row) {
  log.debug("Entering wipePkiPlain().");
  let wiped = 0;
  if (row && typeof row === 'object') {
    mapTiers(row, function (tier) {
      if (tier && typeof tier === 'object') {
        PKI_TIER_KEYS.forEach(function (name) {
          const d = Object.getOwnPropertyDescriptor(tier, name);
          if (d && d.value instanceof Uint8Array) {
            d.value.fill(0);
            wiped += 1;
          }
        });
      }
      return tier;
    });
  }
  log.debug("Leaving wipePkiPlain(). " + wiped + ".");
  return wiped;
}

/**
 * A hierarchy as the JSON its store row seals, in a Buffer the caller zeroes
 * once it is sealed: the tiers' keys are written into it from their bytes,
 * so no PEM string is made. The same JSON `JSON.stringify(pkiPlain(row))`
 * would write, byte for byte.
 *
 * @param row - the hierarchy
 * @returns the bytes
 */
function pkiJsonBytes(row) {
  log.debug("Entering pkiJsonBytes().");
  const marks = [];
  const tag = 'sts-ca-key-' + Date.now().toString(36) + '-' + caKeySeq + '-';
  const marked = mapTiers(row, function (tier) {
    if (!tierCarriesSealed(tier)) {
      return tier;
    }
    const copy = Object.assign({}, tier);
    PKI_TIER_KEYS.forEach(function (name) {
      const rec = recordToWrite(tier, name);
      if (rec) {
        copy[name] = tag + marks.length;
        marks.push(rec);
      } else if (tier[name] !== undefined) {
        copy[name] = tier[name];
      }
    });
    return copy;
  });
  const text = JSON.stringify(marked);
  if (!marks.length) {
    log.debug("Leaving pkiJsonBytes(). No sealed key.");
    return Buffer.from(text, 'utf8');
  }
  const parts = [];
  let from = 0;
  const pattern = new RegExp('"' + tag + '(\\d+)"', 'g');
  let m = pattern.exec(text);
  while (m) {
    parts.push(Buffer.from(text.slice(from, m.index + 1), 'utf8'));
    parts.push(caKeyPemBytes(marks[Number(m[1])], true));
    from = m.index + m[0].length - 1;
    m = pattern.exec(text);
  }
  parts.push(Buffer.from(text.slice(from), 'utf8'));
  let total = 0;
  parts.forEach(function (one) {
    total += one.length;
  });
  const out = Buffer.alloc(total);
  let o = 0;
  parts.forEach(function (one) {
    one.copy(out, o);
    o += one.length;
    one.fill(0);
  });
  log.debug("Leaving pkiJsonBytes(). " + marks.length + " key(s).");
  return out;
}

/**
 * HOW each held tier's private keys are held, for `tests/ca_key_memory.js`
 * and the residency report: never a key.
 *
 * @returns `[{ scope, tier, key, held, sealed, unsealed }]`, `tier` the
 *   CA tier's name, or `sshUserCa`, `sshUserCaPqc`, `certs:<slot>` or
 *   `object:<id>` for the row's other key holders; `held` one of
 *   `KeyObject` and `bytes` (what a sealed key is unsealed into),
 *   `reference` (an HSM's) and `text` (a PEM string as a data property);
 *   `sealed` true for the first two, `unsealed` true while its window holds
 *   it in the clear
 */
function pkiKeyHolding() {
  log.debug("Entering pkiKeyHolding().");
  const out = [];
  pkiHeld.forEach(function (row, scope) {
    const note = function (where) {
      log.debug("Entering note().");
      log.debug("Leaving note().");
      return function (tier, member) {
        if (!tier || typeof tier !== 'object') {
          return tier;
        }
        PKI_TIER_KEYS.forEach(function (name) {
          const d = Object.getOwnPropertyDescriptor(tier, name);
          if (!d) {
            return;
          }
          const rec = tierKeyRecord(tier, name);
          let held = null;
          if (rec) {
            held = rec.form === 'object' ? 'KeyObject' : 'bytes';
          } else if (!('value' in d)) {
            held = 'getter';
          } else if (typeof d.value === 'string' && d.value &&
                     (name === PKI_SEED_KEY ||
                      d.value.indexOf('PRIVATE KEY-----') >= 0)) {
            held = 'text';
          } else if (typeof d.value === 'string' && d.value) {
            held = 'reference';
          }
          if (held) {
            out.push({ scope: scope, tier: where(tier, member), key: name,
                       held: held, sealed: !!rec,
                       unsealed: !!(rec && rec.cache) });
          }
        });
        return tier;
      };
    };
    mapTiers(row, note(function (tier, member) {
      if (/^(sshUserCa|certs:|object:)/.test(member)) {
        return member;
      }
      return tier.tier || (tier.useCase ? 'issuing:' + tier.useCase : '?');
    }));
  });
  log.debug("Leaving pkiKeyHolding(). " + out.length + " key(s).");
  return out;
}

/**
 * What this process holds of the certificate authority's keys in memory
 * now: how many are sealed, unsealed within their window, an HSM's or kept
 * as text, and the counts since start. Never a key.
 *
 * @returns `{ idleS, sealed, unsealed, references, text, unseals,
 *   evictions }`
 */
// The last row buffer a hierarchy's save sealed, for
// `tests/ca_key_memory.js` to see that it was zeroed: never read here.
let pkiRowBytesSealed = null;

/**
 * The bytes the last hierarchy save sealed, for a test asserting they were
 * zeroed once sealed (#2361's follow-up). Never a key: by the time anybody
 * can ask, the buffer holds zeros.
 *
 * @returns the Buffer, or null before the first save
 */
function lastSealedPkiRow() {
  log.debug("Entering lastSealedPkiRow().");
  log.debug("Leaving lastSealedPkiRow().");
  return pkiRowBytesSealed;
}

function caKeyResidency() {
  log.debug("Entering caKeyResidency().");
  const out = { idleS: caKeyIdleMs() / 1000, sealed: 0, unsealed: 0,
                references: 0, text: 0, unseals: caUnseals,
                evictions: caEvictions };
  pkiKeyHolding().forEach(function (one) {
    if (one.sealed) {
      out.sealed += 1;
    }
    if (one.unsealed) {
      out.unsealed += 1;
    }
    if (one.held === 'reference') {
      out.references += 1;
    }
    if (one.held === 'text') {
      out.text += 1;
    }
  });
  log.debug("Leaving caKeyResidency().");
  return out;
}

class ObservedPkiMap extends Map {
  set(key, value) {
    super.set(key, heldPkiRow(value, super.get(key) || null));
    // The row as it is held, before any caller edits it in place: what a
    // rolled-back operation puts back (`pkiAfter`).
    const held = super.get(key);
    if (held) {
      pkiAfter.set(key, { held: held, image: pkiImageOf(held) });
    } else {
      pkiAfter.delete(key);
    }
    notifyPkiObservers(key);
    return this;
  }

  delete(key) {
    const had = super.delete(key);
    pkiAfter.delete(key);
    if (had) {
      notifyPkiObservers(key);
    }
    return had;
  }

  clear() {
    super.clear();
    pkiAfter.clear();
  }
}

/**
 * Tells every observer that a held hierarchy changed.
 *
 * @param scopeId - the scope whose hierarchy was set or dropped
 */
function notifyPkiObservers(scopeId) {
  log.debug("Entering notifyPkiObservers(). scope=" + scopeId);
  pkiObservers.forEach(function (fn) {
    try {
      fn(String(scopeId));
    } catch (e) {
      log.warn(errorCodes.tag('STS-KEYS-0218') + 'keystore: an observer ' +
               'of the certificate authority hierarchies failed: ' +
               ((e && e.message) || e));
    }
  });
  log.debug("Leaving notifyPkiObservers().");
}

/**
 * Registers a function told the scope id each time a held hierarchy is set
 * or dropped, in this process.
 *
 * @param fn - the observer
 */
function onPkiChange(fn) {
  log.debug("Entering onPkiChange().");
  if (typeof fn === 'function') {
    pkiObservers.push(fn);
  }
  log.debug("Leaving onPkiChange().");
}

const pkiHeld = new ObservedPkiMap(); // realm id -> the hierarchy, in the clear

// Described to `/admin/caches` (#74, rule 3ap): a row is a scope and
// nothing of the hierarchy, which holds CA private keys. A hit is a signing
// or path check that found the scope's hierarchy held; a miss found none.
const pkiHeldCount = cacheRegistry.register({
  name: 'keys.ca-hierarchies',
  title: 'Certificate authorities',
  description: 'Each scope\'s certificate authority hierarchy — the service ' +
    'Root, a realm\'s Intermediate and its Issuing CAs — held decrypted ' +
    'for signing, read from the store at start or adopted from another ' +
    'process.',
  owner: 'common/keystore.js',
  scope: 'realm',
  maxEntries: function () {
    return 1;
  },
  bound: 'Structural: one hierarchy per scope (the service Root, the ' +
    'process branch, and one per realm), replaced rather than added to.',
  lifetime: function () {
    return 'No expiry: replaced when the hierarchy changes here or on ' +
      'another node, and dropped with its realm.';
  },
  entries: function () {
    const out = [];
    pkiHeld.forEach(function (chain, id) {
      out.push({ realm: id || 'default', key: 'CA hierarchy',
                 validUntil: null, basis: 'until the hierarchy changes' });
    });
    return out;
  }
});
let pkiPublisher = null;

// Filled by whoever owns the IPC channel — `request_pool.js` in the front
// process and `request_worker.ts` in a worker — exactly as `setKeyPublisher()`
// is, and unset in a service with no pool, where it is inert.
//
// **A SECOND CHANNEL RATHER THAN MORE MEMBERS ON THE FIRST**, and the test is
// rule 3e's read one layer down: the key channel arbitrates FIRST-GENERATOR-
// WINS, because two processes racing to make a realm's signing keys is a race
// nobody asked for. A hierarchy is built by an OPERATOR pressing a button, so
// there is no race and the last write wins — putting it on the key channel
// would have meant teaching that arbitration to tell an enrichment from a
// replacement for a second kind of payload, and getting it wrong there would
// have broken signing.
/**
 * Installs the function that offers a certificate authority hierarchy to the
 * other processes of the request pool.
 *
 * @param fn - the publisher; anything but a function clears it
 */
function setPkiPublisher(fn) {
  log.debug("Entering setPkiPublisher().");
  pkiPublisher = typeof fn === 'function' ? fn : null;
  log.debug("Leaving setPkiPublisher().");
}

// A hierarchy handed to the publisher (null for a removal) as the plain copy
// with its tier keys as BYTES (#2361's follow-up), zeroed once the
// publisher returns: a channel message is cloned when it is sent, so what
// the publisher was handed is nobody's afterwards.
function publishPki(id, chain) {
  log.debug("Entering publishPki().");
  if (!pkiPublisher) {
    log.debug("Leaving publishPki(). No publisher.");
    return;
  }
  const plain = chain ? pkiPlain(chain, { bytes: true }) : null;
  try {
    pkiPublisher(id, plain);
  } finally {
    wipePkiPlain(plain);
  }
  log.debug("Leaving publishPki().");
}

// ---------------------------------------------------------------------------
// FILLED BY `pki.js`: "certify these slots' keys again from the live Issuing
// CA" (2026-09-24). A merged row can publish a certificate its own Issuing
// CAs did not sign — `pki_merge.js`'s orphanedSlots() argues how — and only
// `pki.js` can issue a certificate. It cannot be a require from here: `pki.js`
// requires this file at load, so the require would close a cycle, and a lazy
// one would make the keystore, which knows nothing of certificates, the
// module that decides to issue them. `onAdopt()`'s shape: one listener, told
// the scope and the slot keys, by the process whose write made the row.
// ---------------------------------------------------------------------------
let orphanListener = null;

/**
 * Installs the listener, filled by `pki.js`, told to certify slots' keys again
 * when a merged hierarchy row publishes certificates its own Issuing CAs did
 * not sign.
 *
 * @param fn - the listener; anything but a function clears it
 */
function onOrphanedCertificates(fn) {
  log.debug("Entering onOrphanedCertificates().");
  orphanListener = typeof fn === 'function' ? fn : null;
  log.debug("Leaving onOrphanedCertificates().");
}

// What another process built, adopted whole. The sender is the authority: see
// the paragraph above on why there is no arbitration here — WITH ONE
// EXCEPTION, a copy from before a rebuild (2026-09-24).
//
// "Nothing races here" was not true. A rebuild on one worker and a save on
// another process that started before it — the front process certifying a
// new realm's generation-1 keys while the job's `POST …/pki/build` rebuilt
// the branch — cross on this channel: the late save, made from the old
// branch, arrived after the rebuild and was adopted over it by every process,
// the rebuilding worker included. The realm went on publishing the
// Intermediate the Root's CRL had just superseded (`sts_gnap_mtls`,
// `sts_pki_distribution_points`, single-node, where `cluster.mode` is off and
// the store keeps the last upsert). A supersession is permanent, so a chain
// that PUBLISHES a tier which what this process holds — the scope's own row,
// or the Root's for a branch — lists as superseded is that old copy, and it
// is refused. Only superseded: a `certificateHold` can be lifted, and a
// newer row without it is not a stale one.
//
// The refusing process then asserts what it holds (a store write and a
// publish), because the sender has already written its old copy to the store
// and told everyone else — unless what it holds publishes a superseded tier
// too, which is a rebuild caught halfway, whose last row is still to come.
// Answers whether the chain was adopted.
function staleChainTiers(id, chain) {
  log.debug("Entering staleChainTiers().");
  const held = pkiHeld.get(id) || null;
  const service = id === PKI_SERVICE_SCOPE ? null
    : (pkiHeld.get(PKI_SERVICE_SCOPE) || null);
  const lists = [];
  if (held && held.revoked) {
    lists.push(held.revoked);
  }
  if (service && service.revoked) {
    lists.push(service.revoked);
  }
  const stale = lists.length ? pkiMerge.supersededLiveTiers(chain, lists) : [];
  log.debug("Leaving staleChainTiers(). " + stale.length + " stale.");
  return stale;
}

/**
 * Records a certificate authority hierarchy that arrived from another process.
 *
 * @param realmId - the realm, or the service scope
 * @param chain - the hierarchy; null removes it
 * @returns true when adopted; false when it publishes certificates this
 * process holds as superseded (STS-KEYS-0075)
 */
function adoptPki(realmId, chain) {
  log.debug("Entering adoptPki().");
  const id = String(realmId || '');
  if (chain) {
    const stale = staleChainTiers(id, chain);
    if (stale.length) {
      const held = pkiHeld.get(id) || null;
      const reassert = !!held && !staleChainTiers(id, held).length;
      log.warn(errorCodes.tag('STS-KEYS-0075') + 'keystore: the "' +
               (id || 'default') + '" certificate authority another ' +
               'process sent publishes ' + stale.length + ' certificate(s) ' +
               'this one holds as SUPERSEDED (' + stale.join(', ') + ') — ' +
               'a copy made before a rebuild — so it was refused' +
               (reassert ? ', and the hierarchy held here was written and ' +
                           'published again over it.'
                         : '; what is held here is a rebuild still being ' +
                           'saved, whose last row settles it.'));
      if (reassert) {
        holdAndWritePki(id, held);
      }
      log.debug("Leaving adoptPki(). Refused a stale copy.");
      return false;
    }
    // WHERE THE STORE MERGES THIS ROW, A BROADCAST IS A NUDGE AND NOT A COPY
    // (2026-09-28). A process publishes its row when it saves it, built from
    // what it held before; another process may by then hold a NEWER row the
    // store merged (another save's change in it), and replacing that with the
    // publisher's copy lost the change here until the next save — the xml
    // pin in `sts_pinned_signer` (single-node and CI's cluster job): pinned
    // and merged into the stored row by one worker, then wiped from every
    // process by a post-quantum certification another worker published a
    // moment later. The stored row is the merge of both, so it is read
    // instead; the change row and the read barrier bring the publisher's own
    // save once it commits. Nothing held yet (a worker's fork-time seed)
    // still takes the copy.
    if (pkiHeld.has(id) && mergesPkiRows()) {
      applyStoredChange(PKI_ROW_PREFIX + id).then(null, function (e) {
        log.debug("Caught in adoptPki(): " + ((e && e.message) || e));
      });
      log.debug("Leaving adoptPki(). Read the stored row instead.");
      return true;
    }
    pkiHeld.set(id, chain);
  } else {
    pkiHeld.delete(id);
  }
  log.debug('adoptPki(): the "' + id + '" realm\'s certificate authority ' +
            'came from another process in this service.');
  log.debug("Leaving adoptPki().");
  return true;
}

// Every hierarchy this process holds, for the fork-time seed.
/**
 * Lists every hierarchy this process holds, for the fork-time seed.
 *
 * @param options - `{ plain, bytes }`: `plain` for the copies a message to
 *   another process carries, the tier keys written out (`pkiPlain()`,
 *   #2361); `bytes` writes them as Buffers, which the sender zeroes with
 *   `wipePkiPlain()` once the message is sent
 * @returns `{ realm, chain }` per scope
 */
function pkiAll(options) {
  log.debug("Entering pkiAll().");
  const plain = !!(options && options.plain);
  const out = [];
  pkiHeld.forEach(function (chain, id) {
    out.push({ realm: id, chain: plain ? pkiPlain(chain, options) : chain });
  });
  log.debug("Leaving pkiAll().");
  return out;
}

// The hierarchy this realm holds, or null. Synchronous, for `pki.js`'s reason:
// the console draws it inside a render and the token endpoint reads its trust
// anchors inside a client-authentication check.
/**
 * Returns the certificate authority hierarchy a realm holds.
 *
 * @param realmId - the realm, or the service scope
 * @returns the hierarchy, or null
 */
function pkiFor(realmId) {
  log.debug("Entering pkiFor().");
  const held = pkiHeld.get(String(realmId || '')) || null;
  if (held) {
    pkiHeldCount.hit();
  } else {
    pkiHeldCount.miss();
  }
  log.debug("Leaving pkiFor().");
  return held;
}

// Record it, share it, and write it down. `null` REMOVES the hierarchy, which
// is what `pki.clearChain()` asks for — and the removal has to reach all three
// places or a worker goes on issuing from a CA the operator threw away.
/**
 * Records a realm's hierarchy, shares it with the other processes and writes it
 * to the store.
 *
 * @param realmId - the realm, or the service scope
 * @param chain - the hierarchy; null removes it everywhere
 */
function attachPki(realmId, chain) {
  log.debug('Entering attachPki(). realm=' + realmId);
  holdAndWritePki(String(realmId || ''), chain, true);
  log.debug('Leaving attachPki().');
}

// ===========================================================================
// A HIERARCHY'S CHANGE IS ITS OPERATION'S (ASVS 5.0.0 2.3.3, #1590 P3).
//
// A save made inside a unit of work (`persistence/write_scope.js`) keeps
// the row as the scope last came to hold it (`ObservedPkiMap`: a save, the
// store, another process) as the unit's before-image,
// under kind `p`, and `pki.js`'s applier puts it back if the operation is
// rolled back. Not the row held at this save: callers edit the held row in
// place before they save it (`fresh.issuing[uc.id] = made` on
// `rawRowFor()`'s answer), so by the time `attachPki()` runs the held row
// already IS the change.
//
// **THE IMAGE IS A STRUCTURAL COPY, NOT A SERIALISATION.** Each member is
// copied one level — a map of slots, a list of serials — and a TIER (the
// Root, an Intermediate, an Issuing CA) is shared by reference: a tier is
// always replaced, never edited, and its private key is held non-enumerable
// (ASVS 11.7.2), which JSON would lose and a plain copy would duplicate.
// One copy per save, of pointers; the hierarchy's bytes stay where they
// are.
//
// **WHAT IS NOT PUT BACK** is `pki.js`'s applier's business, through
// `pki_merge.merge(current, image, current)`: the image's tiers and slots
// come back, but a revocation and an issued serial are unions and stay,
// the CRL number never goes down, and a tier that comes back is not left
// on its own CRL.
// ===========================================================================
// scope id -> { held: the row object held, image: its copy then }
const pkiAfter = new Map();

// The structural copy described above. Hot path, once per save: no
// Entering/Leaving pair.
function pkiImageOf(row) {
  if (!row || typeof row !== 'object') {
    return null;
  }
  const out = {};
  Object.keys(row).forEach(function (member) {
    const value = row[member];
    if (Array.isArray(value)) {
      out[member] = value.slice();
    } else if (value && typeof value === 'object' && !heldTiers.has(value)) {
      out[member] = Object.assign({}, value);
    } else {
      out[member] = value;
    }
  });
  return out;
}

/**
 * Puts a scope's hierarchy back to `row` after its operation was rolled
 * back (#1590 P3): held, shared with this container's other processes and
 * written to the store as any save is, and NOT noted as a write of any
 * unit. `pki.js`'s applier is the one caller.
 *
 * @param realmId - the scope
 * @param row - the hierarchy to hold, or null to remove it
 */
function restorePki(realmId, row) {
  log.debug('Entering restorePki(). realm=' + realmId);
  writeScope.independent(function () {
    holdAndWritePki(String(realmId || ''), row || null, false);
  });
  // A ROLLED-BACK ROOT IS NO NEW ROOT (#3102): the answer of the act that
  // failed is not held for the listener.
  if (String(realmId || '') === PKI_SERVICE_SCOPE) {
    tellListenerRoot(false);
  }
  log.debug('Leaving restorePki().');
}

// ---------------------------------------------------------------------------
// THE SERVICE ROOT WAS REPLACED, SAID TO WHOEVER IS ANSWERING (#3102,
// 2026-12-20). `POST /admin-api/pki/build-root` answered on a worker while
// the front process still presented a chain under the old Root — nine
// seconds on MariaDB in run 50660909304 — and a client that read the new
// Root off the revocation listener could not verify the main port. The act
// that replaces the Root AND re-issues the process branch under it in the
// same act (`admin-ui/pki_admin.ts`, `rebuildEveryScope()`, through
// `pki.listenerRootReplaced()`) calls `listenerRootReplaced()`, and the
// observer a request worker installs (`request_worker.ts`,
// `installListenerRootMarker()`) marks THE ANSWER OF THAT REQUEST, through
// its own async context: the front process holds that answer until its
// listener chains to the new Root (`request_pool.js`, `holdForListener()`).
//
// **ONLY THAT ACT, AND NOT A ROLLBACK** (the two reviews of #3103). A
// process-wide count of saves held every request in flight beside a
// build-root. A save that moved the Root without rebuilding the branch —
// `import-ca` with a Root, `ensureRoot()` building a missing one inside a
// sign-in — was marked and then waited the whole budget for a branch nobody
// was building. And a rolled-back build-root restored the old Root through
// `restorePki()` and stamped its error answer with that fingerprint. So
// nothing here fires on a save: the act says so once its branch is
// rebuilt, and a rollback of the service row CLEARS the mark
// (`observer(false)`), so a failed act is answered at once.
// ---------------------------------------------------------------------------
let listenerRootObserver = null;

/**
 * Installs the function told, in the request's context, that the act it is
 * answering replaced the service Root and rebuilt the process branch under
 * it (`true`), or that a rollback undid the service row (`false`); with
 * the first, the fingerprint of the Root the act replaced, or ''.
 *
 * @param fn - the observer; anything but a function clears it
 */
function onListenerRootSaved(fn) {
  log.debug("Entering onListenerRootSaved().");
  listenerRootObserver = typeof fn === 'function' ? fn : null;
  log.debug("Leaving onListenerRootSaved().");
}

// Tells the observer, if there is one; its throw never reaches the caller,
// and the answer then goes unmarked and is forwarded at once.
function tellListenerRoot(replaced, replacedRoot) {
  log.debug("Entering tellListenerRoot(). " + replaced);
  if (!listenerRootObserver) {
    log.debug("Leaving tellListenerRoot(). No observer.");
    return;
  }
  try {
    listenerRootObserver(replaced, replacedRoot || '');
  } catch (e) {
    log.debug("Caught in tellListenerRoot(): " + ((e && e.message) || e));
  }
  log.debug("Leaving tellListenerRoot().");
}

/**
 * Says, in the answering request's context, that its act replaced the
 * service Root and rebuilt the process branch under it in the same act.
 *
 * @param replacedRoot - the fingerprint of the Root the act replaced, or ''
 */
function listenerRootReplaced(replacedRoot) {
  log.debug("Entering listenerRootReplaced().");
  tellListenerRoot(true, replacedRoot || '');
  log.debug("Leaving listenerRootReplaced().");
}

// A LOCAL save is never refused as stale: it was made from what this process
// holds, which is what adoptPki() compares against. `noted` is false for a
// restore (#1590 P3), which is no operation's write.
function holdAndWritePki(id, chain, noted) {
  log.debug('Entering holdAndWritePki(). realm=' + id);
  if (noted && writeScope.active()) {
    const after = pkiAfter.get(id);
    const now = pkiHeld.get(id) || null;
    const image = after && after.held === now ? after.image
      : pkiImageOf(now);
    writeScope.remember('p', id, { present: !!now, row: image });
  }
  if (chain) {
    pkiHeld.set(id, chain);
  } else {
    pkiHeld.delete(id);
  }
  const heldNow = pkiHeld.get(id) || null;
  if (noted) {
    writeScope.wrote('p', id);
  }
  // The plain copy (#2361): a held tier's keys are not enumerable, and a
  // message carries only what is — as bytes, zeroed once sent.
  publishPki(id, chain);
  if (!persists()) {
    // Development mode, where a signing key is generated per start and dies
    // with the process. A hierarchy behaves the same way, which is the honest
    // answer rather than a gap — `pki.js`'s header and `/admin/pki` both say
    // so, and `report()` below reports it.
    log.debug('Leaving holdAndWritePki(). Held in memory; nothing ' +
              'persists here.');
    return;
  }
  if (!store || !kek) {
    log.error(errorCodes.tag('STS-KEYS-0041') +
              'keystore: the "' + id + '" realm\'s certificate authority ' +
              'CANNOT BE WRITTEN — ' +
              (!store ? 'no persistence store is open'
                      : 'no key-encryption key was read') + '. It will be ' +
              'gone after the next restart, and every certificate issued ' +
              'from it will chain to nothing.');
    log.debug('Leaving holdAndWritePki(). Nowhere to write.');
    return;
  }
  // QUEUED PER ROW, COALESCED, AND MERGED UNDER THE ROW'S LOCK (2026-09-14,
  // #46) — see `writePki()`. `gen` is how the write knows, when it lands,
  // whether this process has attached something newer since.
  const gen = (pkiLocalGen.get(id) || 0) + 1;
  pkiLocalGen.set(id, gen);
  // THE HELD ROW, NOT THE CALLER'S: a write waits in the queue, and one that
  // failed waits for its retry, so its payload holds its keys sealed too.
  queueWrite(PKI_ROW_PREFIX + id, { chain: heldNow, gen: gen },
             writePki);
  log.debug('Leaving holdAndWritePki(). Queued a write.');
}

// ===========================================================================
// THE STORE IS THE ARBITER BETWEEN NODES (2026-09-14, #46 section 1).
//
// Everything above this line was built for ONE container, where the request
// pool's IPC channels made every process agree — first generator wins for a
// key set, last write wins for a certificate authority — and the store was a
// mirror each process wrote whole. Between containers the only link is the
// store, and the issue's worst section is what that did:
//
//   * two nodes cold-starting against an empty store each generated a realm's
//     signing keys, and the later UPSERT won the row while the earlier node
//     went on signing — one JWKS per node, a token from A refused at B, and
//     everything the loser signed stranded at the next restart;
//   * `applyKeysChange()` did nothing, so a rotation, a realm created on A and
//     first used on B, and a rebuilt Root each reached one node;
//   * the whole certificate authority of a scope is one row, and any node's
//     next save of its copy threw another node's revocations out of it.
//
// **THE ANSWER IS ONE RULE: A WRITE ASKS THE STORE WHAT IS THERE, UNDER THE
// ROW'S LOCK, AND EVERY NODE ENDS UP HOLDING WHAT THE STORE HOLDS.**
// `persistence_postgres.js`'s `mergeKeys()` locks the row and calls back with
// its current ciphertext; this file decides, because it alone holds the
// key-encryption key:
//
//   * **a key set is FIRST WRITER WINS** (`decideKeys()`) — a different set in
//     the row is kept and THIS process adopts it; the same set is JOINED, the
//     members one side lacks (the post-quantum keys, the three encryption key
//     pairs) taken from the other, because they are made lazily and either
//     node may make them first;
//   * **a certificate authority is a THREE-WAY MERGE** (`common/pki_merge.js`
//     argues every rule, and why a merge rather than a row per revocation);
//   * **and a row another node wrote is ADOPTED** (`applyStoredChange()`,
//     which `persistence.js`'s `keys` applier calls), reading the CURRENT row
//     rather than replaying an operation — the replication rule every other
//     applier already keeps.
//
// **WHAT ADOPTING STRANDS, AND WHY THAT IS THE RIGHT TRADE.** A process that
// signed with keys it then adopts away from has signed something no JWKS will
// publish. `applyKeysChange()` refused to adopt for exactly that reason. But
// the keys it would refuse are, by construction, the ones the store REJECTED
// — every other node is already signing with the winner — so refusing strands
// the same tokens for ever instead of for a window. The window is the round
// trip of the first write: a cold start closes it by settling BEFORE anything
// is served (`common/service_state.ts`), and a realm created at runtime keeps
// the one this service already had inside a container, from generation to the
// commit that says who won. There are no retained keys to fall back on: this
// service publishes one key per realm per algorithm (`rotate()` says so, and
// overlapping keys are in `mode.js`'s `NOT_YET`).
//
// **A STORE THAT CANNOT ARBITRATE CHANGES NOTHING.** `arbitrates()` is false on
// `ldif` (one process's file), in development (nothing persists), with a
// driver from before this, and with `cluster.mode=off`, and every write below
// is then the `saveKeys()` upsert it always was.
// ===========================================================================
const writes = new Map();        // row key -> { tail, queued, pending }
// How many times `applyStoredChange()` waits for a write of its own to land
// before it answers `pending` (see its header).
const APPLY_WAIT_ROUNDS = CommonProperties.APPLY_WAIT_ROUNDS;
const lastOutcome = new Map();   // row key -> what its last write decided
// row key -> { payload, perform } of a write whose outcome carried `error`,
// until a later write of the row succeeds (#351). `retryFailed()` queues it
// again; `failing()` says whether any is waiting.
const failedWrites = new Map();
// ---------------------------------------------------------------------------
// A ROW WHOSE REALM WAS REMOVED IS NEVER WRITTEN, AND NEVER RETRIED
// (2026-11-18). The removal destroys the realm's data encryption keys
// (`dropDeks()` in the purge below), so a write of its key set or its
// certificate authority that was queued, running or waiting for a retry
// cannot be sealed or merged any more: it failed "the data encryption key it
// names is not held here", was kept in `failedWrites`, and because
// `persistence.commitThrough()` makes every writing request wait for every
// failed key row, EVERY request that changed anything was answered 503
// (STS-STORE-0066) from then on, the token endpoint included. Reproduced on
// a single product node by removing 74 realms the suite had just made: one
// realm's key-set write was in flight, and the node answered nothing that
// wrote until it was restarted. So the removal stamps each of the realm's
// rows with a sequence number, and a write queued before that stamp is
// abandoned rather than run, and not kept as a failure if it was already
// running. A realm defined again under the same id queues writes after the
// stamp, which run as they always did.
// ---------------------------------------------------------------------------
let writeSeq = 0;
const removedRowAt = new Map();  // row key -> writeSeq at its realm's removal

// The realm a row belongs to: a key set's row is its realm id, a
// certificate authority's `pki:<scope>`, a data-key row's `dek:<scope>:<realm>`
// ('default' for the default realm). '' for the default realm and for every
// INTERNAL SCOPE, which are never removed — and this is the ONE predicate
// every door that deletes or refuses a row "of a removed realm" asks
// (`orphanRowsOf()` at a start, `applyStoredChange()` on arrival,
// `removedSince()`, `adoptShared()`), so they cannot disagree.
//
// **AN INTERNAL SCOPE IS NOT A REALM (2026-11-18, #1900's regression).** This
// named only `*service`, which is why the service Root survived #1900; the
// process branch, `pki.js`'s PROCESS_SCOPE `*process`, was read as a realm
// `sts_realms` does not hold, so every start of a product instance deleted
// `pki:*process` and `dek:service:*process` (STS-KEYS-0199) and built a new
// Intermediate and TLS Issuing CA — a new listener certificate per restart,
// and in a cluster each node deleting the other's. A scope is recognised by
// its leading `*`, which no realm id can carry (`realms.js`'s ID_PATTERN is
// `[a-z0-9][a-z0-9-]*`), so a scope added later is covered without a list.
function isInternalScope(id) {
  log.debug("Entering isInternalScope().");
  log.debug("Leaving isInternalScope().");
  return String(id || '').charAt(0) === '*';
}

function realmOfRow(rowKey) {
  log.debug("Entering realmOfRow().");
  let id = String(rowKey || '');
  if (id.indexOf(DEK_ROW_PREFIX) === 0) {
    id = id.slice(id.lastIndexOf(':') + 1);
  } else if (id.indexOf(PKI_ROW_PREFIX) === 0) {
    id = id.slice(PKI_ROW_PREFIX.length);
  }
  log.debug("Leaving realmOfRow().");
  return id === 'default' || id === PKI_SERVICE_SCOPE ||
         isInternalScope(id) || id === realms.DEFAULT_ID ? '' : id;
}

// The realm a row belongs to when that realm is NOT DEFINED in this process,
// or '' — '' also for the default realm and every internal scope, which are
// always defined (#1938). A row of such a realm is adopted (its realm may be
// on its way, `realms.acceptsRows()`) and never written from here: nothing
// in this process seals or signs under it, and where the realm was removed
// before it arrived a write is a removed realm's written back.
function undefinedRealmOf(rowKey) {
  log.debug("Entering undefinedRealmOf().");
  const realmId = realmOfRow(rowKey);
  log.debug("Leaving undefinedRealmOf().");
  return realmId !== '' && !realms.get(realmId) ? realmId : '';
}

// Whether a write queued at `seq` is of a row whose realm was removed since
// — stamped by the purge below — or of a realm this process removed and has
// not defined again (`realms.acceptsRows()`; a realm not yet ARRIVED here is
// accepted): a write queued for a realm AFTER its removal here (a delivery or
// a sweep that reached the realm's keys on its way out) is sealed under a
// data key the purge has already destroyed, and fails exactly as the queued
// one did. Measured: 943 STS-KEYS-0035 in five minutes for a realm removed two
// rounds earlier, and every write on that worker answered 503 again.
function removedSince(rowKey, seq) {
  log.debug("Entering removedSince().");
  const realmId = realmOfRow(rowKey);
  log.debug("Leaving removedSince().");
  return (removedRowAt.get(rowKey) || 0) > seq ||
         (realmId !== '' && !realms.acceptsRows(realmId));
}
const pkiBase = new Map();       // scope id -> ciphertext last read or written
const pkiLocalGen = new Map();   // scope id -> attachPki() calls so far

// **AND ONLY WHERE THIS SERVICE IS A CLUSTER** — `cluster.mode` resolved to
// anything but `off`, which in product mode on postgres is the default
// (`cluster/CLAUDE.md`). `off` is the operator saying this is one container,
// and one container already agrees over the request pool's channels, so it
// keeps the upsert it had: the brief for #46 was that nothing about a single
// node changes. Required lazily, because `cluster.js` is a library this leaf
// has no other reason to load.
/**
 * Tells whether the store arbitrates between nodes: persisting, a merging
 * store, a key-encryption key and a clustered service.
 *
 * @returns true when writes are merged rather than upserted
 */
function arbitrates() {
  log.debug("Entering arbitrates().");
  if (!persists() || !store || !kek ||
      typeof store.mergeKeys !== 'function' ||
      typeof store.loadKey !== 'function') {
    log.debug("Leaving arbitrates(). No arbitrating store.");
    return false;
  }
  let clustered = false;
  try {
    // OR A SERVICE OF SEVERAL CELLS (#98 D8), whose realm keys and
    // certificate authorities are ONE set in the global tier that every cell
    // writes — each cell is a single node (`cluster.mode=off`) and still one
    // of several writers of these rows. Without it, a realm created at one
    // cell got keys generated by both, each cell upserting its own over the
    // other's, and a token minted at one cell did not verify against the
    // other's key set (the `cells` mode's first run, 2026-09-28,
    // tests/protocol/sts_cells_traveller.js).
    clustered = require('../cluster/cluster').mode() !== 'off' ||
      require('./cells').isMulti();
  } catch (e) {
    log.debug("Caught in arbitrates(): " + ((e && e.message) || e));
    clustered = false;
  }
  log.debug("Leaving arbitrates(). " + clustered);
  return clustered;
}

// ---------------------------------------------------------------------------
// **A CERTIFICATE AUTHORITY ROW IS MERGED WHEREVER THE STORE CAN MERGE, IN
// ONE CONTAINER AS WELL AS A CLUSTER (2026-09-28).** `arbitrates()`' argument
// for keeping the upsert with `cluster.mode=off` — one container already
// agrees over the request pool's channels — is true of a KEY SET, which those
// channels arbitrate first-generator-wins, and false of this row: the channel
// hands a hierarchy over WHOLE and `adoptPki()` REPLACES what is held, so two
// processes writing at once lost whichever record the other had not seen.
// Measured in single-node (`sts_scep_sscep`): a worker recorded an enrolled
// certificate, the front process certified the realm's post-quantum keys from
// a copy made just before, the worker adopted that copy, and the renewal
// found nothing to supersede — the old certificate never reached the CRL.
// Every process in a container is a writer of the row exactly as every node
// is, so the row takes the cluster's three-way merge (`pki_merge.js`: issued
// serials and revocations are unions) wherever the store holds it. Key sets
// keep `arbitrates()`.
// ---------------------------------------------------------------------------
/**
 * Tells whether a certificate authority row is merged under the row's lock
 * rather than upserted: persisting, a merging store and a key-encryption key,
 * whatever `cluster.mode` says.
 *
 * @returns true when a hierarchy write is a merge
 */
function mergesPkiRows() {
  log.debug("Entering mergesPkiRows().");
  const answer = persists() && !!store && !!kek &&
                 typeof store.mergeKeys === 'function' &&
                 typeof store.loadKey === 'function';
  log.debug("Leaving mergesPkiRows(). " + answer);
  return answer;
}

// ---------------------------------------------------------------------------
// ONE WRITE OF A ROW AT A TIME, AND A WRITE NOT YET STARTED TAKES THE LATEST
// PAYLOAD. A realm's branch build saves its row a dozen times in one turn; a
// merge per save would be a dozen locked round trips, and two in flight at
// once from one process would merge against each other. So a row has a queue
// of one running write and at most one waiting, and the waiting one is handed
// whatever was attached last — which is cumulative, because every attach is
// the whole row.
// ---------------------------------------------------------------------------
function queueWrite(rowKey, payload, perform) {
  log.debug("Entering queueWrite(). row=" + rowKey);
  let slot = writes.get(rowKey);
  if (!slot) {
    slot = { tail: Promise.resolve(null), queued: null, pending: 0 };
    writes.set(rowKey, slot);
  }
  if (slot.queued) {
    slot.queued.payload = payload;
    slot.queued.seq = ++writeSeq;
    log.debug("Leaving queueWrite(). Coalesced into the waiting write.");
    return slot.queued.promise;
  }
  // THE STORE THE WRITE WAS QUEUED FOR (#391): a write still waiting when
  // the store is replaced — a restart in a test, `setStore()` after
  // `reset()` — is abandoned rather than landing in the new store, sealed
  // under data encryption keys that store has never held.
  const entry = { payload: payload, promise: null, store: store,
                  seq: ++writeSeq };
  slot.queued = entry;
  slot.pending += 1;
  entry.promise = slot.tail.then(function () {
    if (slot.queued === entry) {
      slot.queued = null;
    }
    if (entry.store !== store) {
      log.debug("queueWrite(): the store was replaced; " + rowKey +
                " is not written.");
      abandonedRow(rowKey, entry.payload);
      return { ok: true, abandoned: true };
    }
    if (removedSince(rowKey, entry.seq)) {
      log.debug("queueWrite(): the realm of " + rowKey + " was removed; " +
                "it is not written.");
      abandonedRow(rowKey, entry.payload);
      return { ok: true, abandoned: true };
    }
    return perform(rowKey, entry.payload);
  }).then(function (outcome) {
    return outcome;
  }, function (e) {
    // `perform` reports its own failures with their codes; this is the net
    // under a bug in one, so the queue behind it still runs.
    log.error(errorCodes.tag('STS-KEYS-0056') + 'keystore: a write of the "' +
              rowKey + '" row failed unexpectedly: ' +
              ((e && e.message) || e));
    abandonedRow(rowKey, entry.payload);
    return { ok: false, error: (e && e.message) || String(e) };
  }).then(function (outcome) {
    lastOutcome.set(rowKey, outcome);
    // THE PAYLOAD OF A FAILED WRITE IS KEPT (#351), so the write can be tried
    // again without anybody attaching the row anew: until then a key set or
    // a certificate authority that failed to reach the store stayed in memory
    // only, and a restart generated different keys. A refusal that is an
    // answer — `not-newer`, a merge that decided — carries no `error` and is
    // not a failure.
    if (outcome && outcome.ok === false && outcome.error &&
        !removedSince(rowKey, entry.seq)) {
      failedWrites.set(rowKey, { payload: entry.payload, perform: perform });
    } else {
      failedWrites.delete(rowKey);
    }
    slot.pending -= 1;
    if (!slot.pending && writes.get(rowKey) === slot) {
      writes.delete(rowKey);
      removedRowAt.delete(rowKey);
    }
    return outcome;
  });
  slot.tail = entry.promise;
  log.debug("Leaving queueWrite(). Queued.");
  return entry.promise;
}

// Whether any row this process holds is not yet written — for the cluster
// barrier's commit-before-respond, through `persistence.pendingWrites()`.
/**
 * Tells whether any key or hierarchy row this process holds is not yet written.
 *
 * @returns true while a write is queued
 */
function pendingWrites() {
  log.debug("Entering pendingWrites().");
  log.debug("Leaving pendingWrites().");
  return writes.size > 0;
}

// The outcome of the last write of one row, once everything queued for it has
// landed.
/**
 * Waits for every queued write of one row to land.
 *
 * @param rowKey - the row: a realm id, or `pki:` and a scope
 * @returns a promise of the last write's outcome
 */
function settle(rowKey) {
  log.debug("Entering settle().");
  const slot = writes.get(String(rowKey));
  log.debug("Leaving settle().");
  return slot ? slot.tail : Promise.resolve(lastOutcome.get(String(rowKey)) ||
                                            null);
}

// ---------------------------------------------------------------------------
// THE ROWS WHOSE LAST WRITE FAILED, AND ONE MORE TRY OF EACH (#351), for
// `persistence.js`'s retry of a failed write. A row already queued again is
// left to that write, which carries a newer payload.
// ---------------------------------------------------------------------------
/**
 * Tells whether a row's last write failed and no later write has landed.
 *
 * @returns true while a failed row waits for its retry
 */
function failing() {
  log.debug("Entering failing().");
  log.debug("Leaving failing().");
  return failedWrites.size > 0;
}

/**
 * Queues every row whose last write failed once more, with the payload it
 * failed with.
 *
 * @returns how many rows were queued
 */
function retryFailed() {
  log.debug("Entering retryFailed().");
  let queued = 0;
  Array.from(failedWrites.keys()).forEach(function (rowKey) {
    const failed = failedWrites.get(rowKey);
    failedWrites.delete(rowKey);
    if (writes.has(rowKey)) {
      return;
    }
    queueWrite(rowKey, failed.payload, failed.perform);
    queued += 1;
  });
  log.debug("Leaving retryFailed(). " + queued + " row(s).");
  return queued;
}

/**
 * Waits for every queued write of every row to land.
 *
 * @returns a promise of the outcomes
 */
function settleAll() {
  log.debug("Entering settleAll().");
  const tails = [];
  writes.forEach(function (slot) {
    tails.push(slot.tail);
  });
  log.debug("Leaving settleAll(). " + tails.length + " row(s).");
  return Promise.all(tails);
}

/**
 * Waits for every queued write of a scope's hierarchy row to land.
 *
 * @param scopeId - the scope
 * @returns a promise of the last write's outcome
 */
function pkiSettled(scopeId) {
  log.debug("Entering pkiSettled().");
  log.debug("Leaving pkiSettled().");
  return settle(PKI_ROW_PREFIX + String(scopeId || ''));
}

// ---------------------------------------------------------------------------
// TWO BLOBS, ONE KEY SET? The certificate a set was born with names it (see
// `serialise()`), and the MEMBERS are the parts made lazily and independently.
// ---------------------------------------------------------------------------
const KEY_SET_MEMBERS = ['pqKeys', 'vciRequestEncKey', 'refreshTokenEncKeys',
                         'requestObjectEncKeys', 'xmlKey', 'bbsKey',
                         'signerGroups', 'browserDeviceKeys', 'kemEncKeys',
                         'vcApiKeys', 'credentialSigners'];

// The ARRAY members, where an empty list is "none" (#68 added the second,
// #82 the third).
const LIST_MEMBERS = ['pqKeys', 'signerGroups', 'kemEncKeys',
                      'credentialSigners'];

function hasMember(blob, member) {
  log.debug("Entering hasMember().");
  const value = blob && blob[member];
  log.debug("Leaving hasMember().");
  return LIST_MEMBERS.indexOf(member) >= 0 ? !!(value && value.length)
                                           : !!value;
}

// ---------------------------------------------------------------------------
// AN OFFER OF THIS SET KEEPS WHAT THE HOLDER ALREADY HAS (2026-11-05).
//
// The store's rule for two offers of one generation is a union of members
// (`decideKeys()`, below), and a confirmed publish or a next-key mint skipped
// it, because each is adopted whole. So a worker that lost the row before the
// groups were written published the row as it found it, 1ms after a sibling
// published the groups, and the request pool replaced the held set with one
// that had none and told every process. The sibling that made them dropped its
// cached set too, nothing asked again, and the single-node run of
// tests/protocol/sts_signer_groups.js served a JWKS without them for three
// minutes.
//
// Only a member the offer LACKS is filled, and only for the same birth
// certificate: a different certificate is another set, whose members are not
// this one's to carry.
// ---------------------------------------------------------------------------
/**
 * Fills in the members an offered blob lacks from the held copy of the same set.
 *
 * @param offered - the blob being adopted
 * @param held - the blob held now, or null
 * @returns `offered` itself when nothing is missing, otherwise a joined copy
 */
function withHeldMembers(offered, held) {
  log.debug("Entering withHeldMembers().");
  if (!offered || !held || offered.certB64 !== held.certB64) {
    log.debug("Leaving withHeldMembers(). Not the same set.");
    return offered;
  }
  const missing = KEY_SET_MEMBERS.filter(function (member) {
    return !hasMember(offered, member) && hasMember(held, member);
  });
  if (!missing.length) {
    log.debug("Leaving withHeldMembers(). Nothing is missing.");
    return offered;
  }
  const joined = Object.assign({}, offered);
  missing.forEach(function (member) {
    joined[member] = held[member];
  });
  log.debug("Leaving withHeldMembers(). " + missing.length + " filled.");
  return joined;
}

function sameKeySet(a, b) {
  log.debug("Entering sameKeySet().");
  if (!a || !b || a.certB64 !== b.certB64 ||
      generationOf(a) !== generationOf(b) ||
      JSON.stringify(a.generations || null) !==
        JSON.stringify(b.generations || null)) {
    log.debug("Leaving sameKeySet(). Different sets.");
    return false;
  }
  const differing = KEY_SET_MEMBERS.filter(function (member) {
    return hasMember(a, member) !== hasMember(b, member) ||
           (hasMember(a, member) &&
            JSON.stringify(a[member]) !== JSON.stringify(b[member]));
  });
  log.debug("Leaving sameKeySet(). " + differing.length + " member(s) differ.");
  return !differing.length;
}

// What the row should hold, given what is in it (`stored`, or null for no row)
// and what this process offers. `{ keep: true }` leaves the row alone.
function decideKeys(stored, offered) {
  log.debug("Entering decideKeys().");
  if (!stored) {
    log.debug("Leaving decideKeys(). No row: first writer.");
    return { outcome: 'won', blob: offered, write: true };
  }
  // A ROTATION IS NOT A RACE (2026-09-22, #42), AND A LARGER COUNTER IS NOT
  // BY ITSELF A ROTATION (2026-11-01). The higher generation wins when it is
  // this set — the same birth certificate, a next-key mint — or a rotation
  // of it. A generation minted from a set this store already refused is
  // another set with a larger integer, and it loses.
  if (supersedes(offered, stored)) {
    log.debug("Leaving decideKeys(). A newer generation of this set.");
    return { outcome: 'won', blob: withHeldMembers(offered, stored),
             write: true };
  }
  if (generationOf(offered) > generationOf(stored)) {
    log.debug("Leaving decideKeys(). A higher generation of another set.");
    return { outcome: 'lost', blob: stored, write: false };
  }
  if (generationOf(offered) < generationOf(stored)) {
    log.debug("Leaving decideKeys(). The store holds a newer generation.");
    return { outcome: 'lost', blob: stored, write: false };
  }
  if (stored.certB64 !== offered.certB64) {
    log.debug("Leaving decideKeys(). Another set was first.");
    return { outcome: 'lost', blob: stored, write: false };
  }
  const joined = Object.assign({}, stored);
  let added = 0;
  KEY_SET_MEMBERS.forEach(function (member) {
    if (!hasMember(stored, member) && hasMember(offered, member)) {
      joined[member] = offered[member];
      added += 1;
    }
  });
  // THE KEM DECRYPTION KEYS GROW ONE ALG AT A TIME (#82): an administrator
  // adds an alg to `keys.encryptionKemAlgs` after the set was written, so a
  // row that already holds some of them must still take a new one. A union
  // BY ALG, the stored key winning where both hold one — the published key
  // a client may already have encrypted to is never replaced by a race.
  if (hasMember(stored, 'kemEncKeys') && hasMember(offered, 'kemEncKeys')) {
    const have = stored.kemEncKeys.map(function (one) {
      return one.alg;
    });
    const fresh = offered.kemEncKeys.filter(function (one) {
      return have.indexOf(one.alg) === -1;
    });
    if (fresh.length) {
      joined.kemEncKeys = stored.kemEncKeys.concat(fresh);
      added += 1;
    }
  }
  // THE CREDENTIAL SIGNERS GROW ONE KEY FAMILY AT A TIME (#1880), the KEM
  // keys' rule above BY SLOT: a credential already signed with the stored
  // key must go on verifying, so a race never replaces it.
  if (hasMember(stored, 'credentialSigners') &&
      hasMember(offered, 'credentialSigners')) {
    const slots = stored.credentialSigners.map(function (one) {
      return one.slot;
    });
    const fresh = offered.credentialSigners.filter(function (one) {
      return slots.indexOf(one.slot) === -1;
    });
    if (fresh.length) {
      joined.credentialSigners = stored.credentialSigners.concat(fresh);
      added += 1;
    }
  }
  log.debug("Leaving decideKeys(). " + added + " member(s) added.");
  return { outcome: added ? 'joined' : 'kept', blob: added ? joined : stored,
           write: added > 0 };
}

function openBlob(cipher, label) {
  log.debug("Entering openBlob().");
  log.debug("Leaving openBlob().");
  return JSON.parse(openRow(cipher, label));
}

// ---------------------------------------------------------------------------
// ADOPT A KEY SET THE STORE HOLDS, replacing whatever this process built.
// Every place a set is dropped for another goes through here, because each of
// the three halves has a defect behind it when skipped: the SHARED blob
// (`sharedFor()`), the STORED material (`adoptShared()`'s 2026-09-12 note), and
// the CACHED set `helpers.js` signs with (the adopt listener).
// ---------------------------------------------------------------------------
function adoptStoredKeys(id, blob, cipher, options) {
  log.debug("Entering adoptStoredKeys(). realm=" + id);
  purgeFor(id);
  material.set(id, { cipher: cipher, createdAt: blob.createdAt || 0,
                     plain: null, parsed: null, buffer: null, timer: null,
                     immediate: false });
  shared.set(id, blob);
  if (adoptListener) {
    try {
      adoptListener(id);
    } catch (e) {
      log.error(errorCodes.tag('STS-KEYS-0030') + 'keystore: the "' + id +
                '" realm\'s cached key set could not be dropped after ' +
                'adopting the one the store holds: ' + e.message + '. This ' +
                'process is still signing with its own.');
    }
  }
  // **CONFIRMED**, so the request pool's arbitration adopts it rather than
  // telling this process to take the set the front process happened to hear
  // about first — see `request_pool.js`'s `receivePublishedKeys()`.
  if (options && options.publish && publisher) {
    publisher(id, blob, { confirmed: true });
  }
  log.debug("Leaving adoptStoredKeys().");
}

// A key set's row is written only once every data-key row queued before it
// has landed: the row is sealed under a DEK that may be new, and a process
// reading the row must find that DEK's row first (#391).
function writeKeys(id, payload) {
  log.debug("Entering writeKeys(). realm=" + id);
  log.debug("Leaving writeKeys(). After the data-key rows.");
  return writeAfterDeks(writeKeysNow, id, payload,
                        { label: 'signing-keys', realm: id });
}

function writeKeysNow(id, payload) {
  log.debug("Entering writeKeysNow(). realm=" + id);
  if (!arbitrates()) {
    log.debug("Leaving writeKeysNow(). An upsert.");
    return Promise.resolve().then(function () {
      return store.saveKeys(id, payload.cipher);
    }).then(function () {
      log.info('keystore: the "' + id + '" realm\'s signing keys were ' +
               payload.why + ' and written to the store, encrypted.');
      return { ok: true, outcome: 'written' };
    }, function (e) {
      log.error(errorCodes.tag('STS-KEYS-0035') +
                'keystore: the "' + id + '" realm\'s signing keys could not ' +
                'be written: ' + e.message + '. They will be different after ' +
                'the next restart.');
      return { ok: false, error: e.message };
    });
  }
  let decided = null;
  log.debug("Leaving writeKeysNow(). A merge under the row's lock.");
  return Promise.resolve().then(function () {
    return store.mergeKeys(id, payload.cipher, function (current) {
      log.debug("Entering the key-set merge. realm=" + id);
      decided = decideKeys(current ? openBlob(current, 'signing-keys') : null,
                           payload.blob);
      log.debug("Leaving the key-set merge. " + decided.outcome);
      if (!decided.write) {
        return null;
      }
      return decided.blob === payload.blob
        ? payload.cipher
        : sealRow(JSON.stringify(decided.blob), 'signing-keys', id);
    });
  }).then(function (result) {
    if (!decided) {
      // `mergeKeys()` always asks; a driver that did not has written nothing
      // this process can reason about, and the next start reads the row.
      return { ok: true, outcome: 'unknown' };
    }
    const stored = result.material;
    const entry = material.get(id);
    const slot = writes.get(id);
    const queued = slot && slot.queued;
    // A NEWER WRITE OF THIS REALM IS WAITING, or the realm's keys were
    // removed while this one was in flight. A removal decides what this
    // process holds. A waiting write decides it ONLY when that write is a
    // rotation of the set the store kept: a generation minted from a set
    // the store refused would otherwise be the next payload, and skipping
    // the adopt would leave this process signing with it.
    const superseded = !entry || !!queued;
    if (superseded) {
      const queuedBlob = queued && queued.payload && queued.payload.blob;
      if (entry && queued && stored && queuedBlob &&
          !supersedes(queuedBlob, decided.blob) &&
          !sameKeySet(decided.blob, payload.blob)) {
        queued.payload = {
          cipher: stored,
          blob: decided.blob,
          why: 'the set the store kept, in place of a generation minted ' +
               'from a set it did not choose'
        };
        adoptStoredKeys(id, decided.blob, stored, { publish: true });
        log.warn('keystore: the "' + id + '" realm had a newer generation ' +
                 'queued from a set the store did not choose; this process ' +
                 'adopted the store\'s set and will write that instead.');
        return { ok: true, outcome: decided.outcome, adopted: true,
                 superseded: true };
      }
      return { ok: true, outcome: decided.outcome, superseded: true };
    }
    if (sameKeySet(decided.blob, payload.blob)) {
      // What this process holds IS what the store holds. The ciphertext is
      // taken from the store so the bytes match, and nothing is rebuilt.
      entry.cipher = stored;
      log.info('keystore: the "' + id + '" realm\'s signing keys were ' +
               payload.why + ' and ' + (decided.outcome === 'kept'
                 ? 'were already in the store'
                 : 'written to the store, encrypted') + '.');
      return { ok: true, outcome: decided.outcome };
    }
    // THE STORE HOLDS OTHER KEYS — another node's set, or this set with a
    // member another node made first — and they are the ones every node uses.
    adoptStoredKeys(id, decided.blob, stored, { publish: true });
    log.warn('keystore: the "' + id + '" realm\'s signing keys ' +
             (decided.outcome === 'lost'
               ? 'were generated here and ANOTHER NODE\'S were already in ' +
                 'the store; this process adopted those'
               : 'gained members another node had made first; this process ' +
                 'adopted them') + '. Anything this process signed with what ' +
             'it held in between will not verify against the published keys.');
    return { ok: true, outcome: decided.outcome, adopted: true };
  }, function (e) {
    log.error(errorCodes.tag('STS-KEYS-0035') +
              'keystore: the "' + id + '" realm\'s signing keys could not ' +
              'be written: ' + e.message + '. They will be different after ' +
              'the next restart, and another node may hold different ones.');
    return { ok: false, error: e.message };
  });
}

// The same, for a certificate-authority row (#391).
function writePki(rowKey, payload) {
  log.debug("Entering writePki(). row=" + rowKey);
  log.debug("Leaving writePki(). After the data-key rows.");
  return writeAfterDeks(writePkiNow, rowKey, payload,
                        { label: 'pki-hierarchy',
                          realm: rowKey.slice(PKI_ROW_PREFIX.length) });
}

function writePkiNow(rowKey, payload) {
  log.debug("Entering writePkiNow(). row=" + rowKey);
  const id = rowKey.slice(PKI_ROW_PREFIX.length);
  const chain = payload.chain;
  if (!chain) {
    log.debug("Leaving writePkiNow(). A removal.");
    return Promise.resolve().then(function () {
      return typeof store.deleteKeys === 'function'
        ? store.deleteKeys(rowKey)
        // A driver with no delete is told to store an EMPTY hierarchy rather
        // than being left with the old one. `start()` reads a falsy `tiers`
        // back as no hierarchy, so the two spellings mean the same thing.
        : store.saveKeys(rowKey, sealRow(JSON.stringify({}),
                                         'pki-hierarchy', id));
    }).then(function () {
      pkiBase.delete(id);
      log.info('keystore: the "' + id + '" realm\'s certificate authority ' +
               'was removed from the store.');
      return { ok: true, removed: true, lost: [] };
    }, function (e) {
      log.error(errorCodes.tag('STS-KEYS-0042') +
                'keystore: the "' + id + '" realm\'s certificate authority ' +
                'could not be removed from the store: ' +
                String((e && e.message) || e).replace(/\.+$/, '') + '.');
      return { ok: false, error: e.message, lost: [] };
    });
  }
  // **A CERTIFICATE THIS ROW PUBLISHES MAY NOT BE ON ITS OWN CRL**
  // (2026-09-22), applied to every row this process seals rather than only to
  // a merged one. `merge()` enforces it for the path where another node wrote
  // underneath us; this is the path where NOBODY did, which is where the
  // cluster failure actually came from — a rebuild superseded the
  // Intermediate it replaced and then did not get its new tier into the row,
  // so the row went on publishing a certificate its own CRL called revoked
  // (`sts_pki_distribution_points`, in cluster mode). `pki_merge.js`'s
  // liveAgain() argues the invariant; it answers what it dropped, which is
  // evidence of the lost write rather than something to tidy away.
  const dropped = pkiMerge.dropRevocationsOfLiveTiers(chain);
  if (dropped.length) {
    log.warn(errorCodes.tag('STS-KEYS-0069') + 'keystore: the "' + id +
             '" certificate authority listed ' + dropped.length +
             ' certificate(s) it still PUBLISHES as revoked (' +
             dropped.map(function (one) {
               return one.ca + ' ' + one.serialHex;
             }).join(', ') + '); the revocation(s) were dropped rather than ' +
             'written, because a row may not publish a certificate its own ' +
             'CRL calls revoked. A tier this process replaced and did not ' +
             'get into the row is how that happens.');
  }
  // THE ROW AS BYTES (#2361 and its follow-up): what this process holds
  // keeps its tier keys out of `JSON.stringify()`, and the sealed row must
  // carry them, so they are written into a Buffer from their sealed bytes
  // and the Buffer is zeroed once it is sealed. No PEM string is made here.
  const rowBytes = pkiJsonBytes(chain);
  const merges = mergesPkiRows();
  let cipher = null;
  try {
    cipher = sealRow(rowBytes, 'pki-hierarchy', id);
  } finally {
    // Zeroed once sealed, unless a merge under the row's lock may still
    // need to read it back; that path zeroes it when the merge settles.
    if (!merges || !cipher) {
      rowBytes.fill(0);
    }
    pkiRowBytesSealed = rowBytes;
  }
  if (!merges) {
    log.debug("Leaving writePkiNow(). An upsert.");
    return Promise.resolve().then(function () {
      return store.saveKeys(rowKey, cipher);
    }).then(function () {
      log.info('keystore: the "' + id + '" realm\'s certificate authority ' +
               'was written to the store, encrypted.');
      return { ok: true, merged: false, lost: [] };
    }, function (e) {
      log.error(errorCodes.tag('STS-KEYS-0042') +
                'keystore: the "' + id + '" realm\'s certificate authority ' +
                'could not be written: ' + e.message + '. It will be ' +
                'different after the next restart.');
      return { ok: false, error: e.message, lost: [] };
    });
  }
  const baseCipher = pkiBase.has(id) ? pkiBase.get(id) : null;
  let decided = null;
  log.debug("Leaving writePkiNow(). A merge under the row's lock.");
  return Promise.resolve().then(function () {
    return store.mergeKeys(rowKey, cipher, function (current) {
      log.debug("Entering the hierarchy merge. scope=" + id);
      // NOBODY ELSE HAS WRITTEN THE ROW SINCE THIS PROCESS LAST SAW IT — the
      // ordinary case, and a comparison of ciphertexts rather than a decrypt:
      // every seal has a fresh IV, so equal bytes are the same write.
      if (current === baseCipher) {
        decided = { merged: false, lost: [], displaced: 0 };
        log.debug("Leaving the hierarchy merge. Unchanged underneath.");
        return cipher;
      }
      const base = baseCipher ? openBlob(baseCipher, 'pki-hierarchy') : null;
      let theirs = current ? openBlob(current, 'pki-hierarchy') : {};
      // A MERGE READS THIS PROCESS'S ROW BACK AS TEXT: the one place a
      // write of a hierarchy makes its keys' PEM strings, and only where
      // another process wrote the row underneath this one.
      const mine = JSON.parse(rowBytes.toString('utf8'));
      // Theirs with any tier key it lacks and ours has (keepHeldTierKeys()):
      // the merge takes a tier whole, from whichever side changed it.
      // The row both started from is asked too: where this process issued
      // the tier anew, only that row still has the key theirs is over.
      theirs = pkiMerge.keepTierKeys(theirs, mine).row;
      theirs = pkiMerge.keepTierKeys(theirs, base).row;
      const answer = pkiMerge.merge(base, mine, theirs);
      decided = { merged: true, lost: answer.lost,
                  displaced: answer.displaced, row: answer.row,
                  orphaned: answer.orphaned || [] };
      log.debug("Leaving the hierarchy merge. Merged.");
      return sealRow(JSON.stringify(answer.row), 'pki-hierarchy', id);
    });
  }).then(function (result) {
    rowBytes.fill(0);
    const newer = pkiLocalGen.get(id) !== payload.gen;
    // THE BASE IS THE ROW THE NEXT PAYLOAD DESCENDS FROM (2026-09-23). A
    // merged row this process does NOT adopt — because it attached again
    // while this write ran, from its pre-merge copy — is not that row, and
    // making it the base turned the waiting write into "unchanged
    // underneath", written VERBATIM over the other writer's new tier: a
    // realm's rebuilt Intermediate went back to the one the Root's CRL had
    // just superseded (`sts_pki_distribution_points`, single-node and
    // cluster; `tests/cluster_key_pki_agreement.js` 6c). Keeping the old base
    // makes that write a real three-way merge instead.
    if (!(decided && decided.merged && newer)) {
      pkiBase.set(id, result.material);
    }
    if (!decided) {
      return { ok: true, merged: false, lost: [] };
    }
    if (decided.merged && !newer) {
      // WHAT THE STORE NOW HOLDS IS WHAT THIS PROCESS HOLDS — held, shared
      // with the rest of this container, and reconciled with the listener
      // where this process has one, exactly as a row another node wrote is.
      pkiHeld.set(id, decided.row);
      publishPki(id, pkiHeld.get(id));
      notifyHierarchyAdopted(id);
      // AND WHAT THE MERGE LEFT UNDER AN AUTHORITY THE ROW NO LONGER HOLDS
      // is certified again here, by the one process whose write made the row
      // — every other process only adopts it (orphanedSlots()'s block). Not
      // where this process attached again meanwhile (`newer`): that write
      // merges next and reports whatever is still orphaned then.
      if (decided.orphaned.length) {
        log.warn(errorCodes.tag('STS-KEYS-0076') + 'keystore: the "' + id +
                 '" certificate authority, merged with a copy another ' +
                 'process had written, publishes ' + decided.orphaned.length +
                 ' certificate(s) its own Issuing CAs did not sign (' +
                 decided.orphaned.join(', ') + ') — a key certified from ' +
                 'the branch a rebuild replaced. Each is certified again ' +
                 'from the live one.');
        if (orphanListener) {
          try {
            orphanListener(id, decided.orphaned.slice());
          } catch (e) {
            log.debug("Caught in writePki(): " + ((e && e.message) || e));
          }
        }
      }
    }
    if (decided.lost.length) {
      log.warn(errorCodes.tag('STS-KEYS-0057') + 'keystore: the "' + id +
               '" certificate authority was changed by another node at the ' +
               'same moment, and ITS ' + decided.lost.join(', ') + ' ' +
               (decided.lost.length === 1 ? 'was' : 'were') + ' kept — the ' +
               'first to commit wins a CA tier or a certificate slot, ' +
               'because the other has already issued under it.' +
               (decided.displaced ? ' ' + decided.displaced + ' displaced ' +
                'certificate serial(s) were kept in the issued register.'
                                  : ''));
    } else {
      log.info('keystore: the "' + id + '" realm\'s certificate authority ' +
               'was ' + (decided.merged
                 ? 'MERGED with a copy another node had written, and stored'
                 : 'written to the store, encrypted') + '.');
    }
    return { ok: true, merged: decided.merged, lost: decided.lost,
             displaced: decided.displaced };
  }, function (e) {
    rowBytes.fill(0);
    log.error(errorCodes.tag('STS-KEYS-0042') +
              'keystore: the "' + id + '" realm\'s certificate authority ' +
              'could not be written: ' + e.message + '. It will be ' +
              'different after the next restart, and another node may hold ' +
              'a different one.');
    return { ok: false, error: e.message, lost: [] };
  });
}

function notifyHierarchyAdopted(id) {
  log.debug("Entering notifyHierarchyAdopted().");
  if (store && typeof store.hierarchyAdopted === 'function') {
    try {
      store.hierarchyAdopted(id);
    } catch (e) {
      log.debug("Caught in notifyHierarchyAdopted(): " +
                ((e && e.message) || e));
    }
  }
  log.debug("Leaving notifyHierarchyAdopted().");
}

// ---------------------------------------------------------------------------
// A ROW ANOTHER PROCESS WROTE. `persistence.js`'s `keys` applier calls this
// for every change row, and `pki.js` before it builds anything, so a node does
// not build what the store already has.
//
// **IT READS THE CURRENT ROW**, never an operation, which is what makes a late
// change, a duplicate and an out-of-order pair all safe. **AND IT DEFERS TO A
// WRITE OF ITS OWN IN FLIGHT**, whose merge is about to decide against the
// same row and will adopt the answer — adopting underneath it would replace
// this process's unwritten change with a copy that lacks it.
//
// **DEFERS BY WAITING, NOT BY RETURNING (2026-09-28).** It answered `pending`
// at once, and the cluster barrier — which awaits this applier before a
// request is served — took that as caught up. So a node whose own write of a
// realm's certificate-authority row was out answered from its copy WITHOUT
// the other node's change, until its write landed a moment later:
// `sts_pinned_signer` in CI's cluster job (runs 36382542145, 36394938951), an
// xml key pinned on one node and the other serving `/saml2/metadata` with the
// generated encryption certificate. It now waits for its own write to land —
// which merged the other node's row under the lock — and looks again. Three
// rounds at most, so writes that keep coming cannot hold a request; after
// that it answers `pending` as it did.
// ---------------------------------------------------------------------------
/**
 * Adopts a key or hierarchy row another process wrote, reading the current row;
 * defers to a write of its own in flight.
 *
 * @param rowKey - the row: a realm id, or `pki:` and a scope
 * @returns a promise of `{ kind, realm, adopted }`
 */
function applyStoredChange(rowKey, round) {
  log.debug("Entering applyStoredChange(). row=" + rowKey);
  const key = String(rowKey || '');
  const turn = Number(round) || 0;
  // A ROW OF A REALM REMOVED HERE, WRITTEN BY A PROCESS THAT HAD NOT HEARD
  // YET (2026-11-18, run #496): a key-set merge in flight on another process
  // landed after this realm's purge, sealed under a data key the purge
  // destroyed. Nothing can open it, nothing uses it, and a later start would
  // have refused over it, so it is deleted here (STS-KEYS-0199). A realm
  // defined again under the same id is accepted again, and its rows are not
  // touched.
  const ownerRealm = realmOfRow(key);
  if (ownerRealm !== '' && !realms.acceptsRows(ownerRealm) && store &&
      typeof store.deleteKeys === 'function') {
    log.debug("Leaving applyStoredChange(). A removed realm's late row.");
    return purgeOrphanRows([key], 'when it arrived').then(function () {
      return { kind: 'purged', realm: ownerRealm, adopted: false };
    });
  }
  // A DATA-KEY ROW (#391) is a union nobody arbitrates: whatever another
  // process added is adopted, in every mode a store can be shared in.
  if (key.indexOf(DEK_ROW_PREFIX) === 0) {
    log.debug("Leaving applyStoredChange(). A data-key row.");
    return Promise.resolve().then(function () {
      return store.loadKey(key);
    }).then(function (text) {
      return adoptDekRow(key, text, false);
    }).then(function (adopted) {
      return { kind: 'deks', realm: key, adopted: adopted > 0 };
    });
  }
  const isPki = key.indexOf(PKI_ROW_PREFIX) === 0;
  const id = isPki ? key.slice(PKI_ROW_PREFIX.length) : key;
  const kind = isPki ? 'pki' : 'keys';
  // ONLY WHERE THE STORE ARBITRATES. With `cluster.mode=off` every write is
  // still the last-writer-wins upsert, and adopting rows under that would be
  // two processes each adopting the other's set in the same moment and ending
  // as split as they started — which is the argument `applyKeysChange()` used
  // to make for doing nothing, and it still holds there.
  // A CERTIFICATE AUTHORITY ROW IS ADOPTED WHEREVER IT IS MERGED
  // (mergesPkiRows()): a merged row is the store's answer, and a process
  // that holds less than it must take it.
  //
  // **BUT A RE-SEAL IS TAKEN EVERYWHERE (#704).** `keys.data-key-reencrypt`
  // re-seals the key-set rows under the current data key, in the process
  // that runs it (`resealOwnRows()`), and writes them with a change row. With
  // `cluster.mode=off` every OTHER process — a container's request workers,
  // or its front when a worker ran the pass — returned here and kept its own
  // copy sealed under the superseded key; once that key was destroyed, its
  // next unseal of the set failed (STS-KEYS-0033) and every signature in
  // that process threw until it restarted. A re-seal is the same key set
  // under a new data key, so taking it decides nothing between two sets and
  // the argument above does not reach it: `adoptResealedKeyRow()` takes the
  // row's ciphertext only when the set inside is the one already held, and
  // leaves a different set, or a removal, to the pool's key channel as before.
  if (!isPki && !arbitrates()) {
    // A SET HELD FOR A REALM NOT DEFINED HERE GOES WITH ITS ROW (#1938):
    // where the store arbitrates, `adoptKeyRow()` drops a set whose row is
    // gone; here nothing did, so a never-defined realm's set — adopted from
    // the key channel, or read from the store — outlived the realm's
    // removal. The store is the judge: the row read now is gone.
    const unarrivedRealm = undefinedRealmOf(key);
    if (unarrivedRealm && !writes.has(key) && !failedWrites.has(key) &&
        (material.has(id) || shared.has(id)) && store &&
        typeof store.loadKey === 'function') {
      log.debug("Leaving applyStoredChange(). A set of a realm not " +
                "defined here; reading its row.");
      return Promise.resolve().then(function () {
        return store.loadKey(key);
      }).then(function (cipher) {
        if (cipher) {
          // Still listed: the re-seal below, as for any held set.
          return (namesUnheldDek(cipher) ? refreshDekRows()
                                         : Promise.resolve(0))
            .then(function () {
              return adoptResealedKeyRow(id, cipher);
            });
        }
        if (writes.has(key) || failedWrites.has(key)) {
          return { kind: kind, realm: id, adopted: false };
        }
        dropUnarrivedKeySet(id, 'its row is no longer in the store');
        return { kind: kind, realm: id, adopted: true, removed: true };
      }).catch(function (e) {
        log.debug("Caught in applyStoredChange(): " + ((e && e.message) || e));
        log.error(errorCodes.tag('STS-KEYS-0058') + 'keystore: the "' + key +
                  '" row another process wrote could not be opened: ' +
                  ((e && e.message) || e) + '. This process keeps what it ' +
                  'holds.');
        return { kind: kind, realm: id, adopted: false,
                 error: String((e && e.message) || e) };
      });
    }
    if (writes.has(key) || !material.has(id) || !store ||
        typeof store.loadKey !== 'function') {
      log.debug("Leaving applyStoredChange(). The store does not " +
                "arbitrate, and there is no held copy to re-seal.");
      return Promise.resolve({ kind: kind, realm: id, adopted: false });
    }
    log.debug("Leaving applyStoredChange(). Reading the row for a re-seal.");
    return Promise.resolve().then(function () {
      return store.loadKey(key);
    }).then(function (cipher) {
      return (cipher && namesUnheldDek(cipher) ? refreshDekRows()
                                               : Promise.resolve(0))
        .then(function () {
          return adoptResealedKeyRow(id, cipher);
        });
    }).catch(function (e) {
      log.debug("Caught in applyStoredChange(): " + ((e && e.message) || e));
      log.error(errorCodes.tag('STS-KEYS-0058') + 'keystore: the "' + key +
                '" row another process wrote could not be opened: ' +
                ((e && e.message) || e) + '. This process keeps what it ' +
                'holds.');
      return { kind: kind, realm: id, adopted: false,
               error: String((e && e.message) || e) };
    });
  }
  if (isPki ? !mergesPkiRows() : !arbitrates()) {
    log.debug("Leaving applyStoredChange(). The store does not arbitrate.");
    // `read: false`: nothing was read, so what this process holds is not
    // known to be the store's (the re-review of #3139; `request_pool.js`'s
    // listener hold never ends a wait as superseded on such an answer).
    return Promise.resolve({ kind: kind, realm: id, adopted: false,
                             read: false });
  }
  // A write of ours in flight: wait for it to land, then look again.
  const afterOurWrite = function () {
    if (turn >= APPLY_WAIT_ROUNDS) {
      log.debug('applyStoredChange(): ' + key + ' is still being written ' +
                'here after ' + turn + ' round(s); its merge decides.');
      return Promise.resolve({ kind: kind, realm: id, adopted: false,
                               pending: true });
    }
    return settle(key).then(function () {
      return applyStoredChange(key, turn + 1);
    });
  };
  if (writes.has(key)) {
    log.debug("Leaving applyStoredChange(). A write of ours is in flight.");
    return afterOurWrite();
  }
  log.debug("Leaving applyStoredChange(). Reading the row.");
  return Promise.resolve().then(function () {
    return store.loadKey(key);
  }).then(function (cipher) {
    // A ROW SEALED UNDER A DATA ENCRYPTION KEY ANOTHER PROCESS MADE A MOMENT
    // AGO (#391): its data-key row landed first, so read them again now.
    return (cipher && namesUnheldDek(cipher) ? refreshDekRows()
                                             : Promise.resolve(0))
      .then(function () {
        return cipher;
      });
  }).then(function (cipher) {
    if (writes.has(key)) {
      return afterOurWrite();
    }
    try {
      // `read: true`: the row was read from the store and what this process
      // holds is now what the store holds (the re-review of #3139).
      return Object.assign(
        isPki ? adoptPkiRow(id, cipher) : adoptKeyRow(id, cipher),
        { read: true });
    } catch (e) {
      log.error(errorCodes.tag('STS-KEYS-0058') + 'keystore: the "' + key +
                '" row another process wrote could not be opened: ' +
                e.message + '. This process keeps what it holds.');
      return { kind: kind, realm: id, adopted: false, error: e.message };
    }
  });
}

// A KEY-SET ROW TAKEN ONLY AS A RE-SEAL (#704; `applyStoredChange()` where
// the store does not arbitrate): the row's ciphertext replaces the one held
// when the set it seals is the set already held — the same data, under the
// data key the row names — and nothing else changes. A different set, or a
// row gone, is left alone: deciding between two sets is the pool's key
// channel's in one container, and this is not the place to start.
function adoptResealedKeyRow(id, cipher) {
  log.debug("Entering adoptResealedKeyRow(). realm=" + id);
  const entry = material.get(id);
  if (!entry || !cipher || entry.cipher === cipher) {
    log.debug("Leaving adoptResealedKeyRow(). Nothing to take.");
    return { kind: 'keys', realm: id, adopted: false };
  }
  const stored = openBlob(cipher, 'signing-keys');
  const held = entry.plain || openBlob(entry.cipher, 'signing-keys');
  if (!held || !sameKeySet(held, stored)) {
    log.debug("Leaving adoptResealedKeyRow(). Another set; not taken.");
    return { kind: 'keys', realm: id, adopted: false };
  }
  entry.cipher = cipher;
  log.debug("Leaving adoptResealedKeyRow(). Re-sealed.");
  return { kind: 'keys', realm: id, adopted: false, resealed: true };
}

function adoptKeyRow(id, cipher) {
  log.debug("Entering adoptKeyRow(). realm=" + id);
  const entry = material.get(id);
  if (!cipher) {
    if (!entry && !shared.has(id)) {
      log.debug("Leaving adoptKeyRow(). Nothing held, nothing stored.");
      return { kind: 'keys', realm: id, adopted: false };
    }
    // ROTATED OR REMOVED ON ANOTHER NODE. The set is dropped here as
    // `rotate()` drops it there, and whichever node signs next makes the
    // next one — which the store then arbitrates.
    purgeFor(id);
    material.delete(id);
    shared.delete(id);
    if (adoptListener) {
      adoptListener(id);
    }
    log.warn('keystore: the "' + (id || 'default') + '" realm\'s signing ' +
             'keys were REMOVED by another node (a rotation, or the realm ' +
             'went); this process dropped them too.');
    log.debug("Leaving adoptKeyRow(). Removed.");
    return { kind: 'keys', realm: id, adopted: true, removed: true };
  }
  if (entry && entry.cipher === cipher) {
    log.debug("Leaving adoptKeyRow(). Already held.");
    return { kind: 'keys', realm: id, adopted: false };
  }
  const stored = openBlob(cipher, 'signing-keys');
  const held = entry ? (entry.plain || openBlob(entry.cipher, 'signing-keys'))
                     : shared.get(id);
  if (held && sameKeySet(held, stored)) {
    if (entry) {
      entry.cipher = cipher;
    } else {
      material.set(id, { cipher: cipher, createdAt: stored.createdAt || 0,
                         plain: null, parsed: null, buffer: null, timer: null,
                         immediate: false });
    }
    log.debug("Leaving adoptKeyRow(). The same set.");
    return { kind: 'keys', realm: id, adopted: false };
  }
  adoptStoredKeys(id, stored, cipher, { publish: false });
  log.info('keystore: the "' + (id || 'default') + '" realm\'s signing keys ' +
           'were written by another node' + (held ? ', replacing the set ' +
           'this process held' : '') + '; this process uses them now.');
  log.debug("Leaving adoptKeyRow(). Adopted.");
  return { kind: 'keys', realm: id, adopted: true };
}

// A CERTIFICATE AUTHORITY TIER THAT ARRIVED WITHOUT ITS KEY, where this
// process holds the same tier with it: the key is carried over, sealed.
// A release before 2026-12-29 stored a tier renewed over its own key without
// that key, and in a cluster being upgraded such a node may still write one.
// Answers `{ row, kept }`, `kept` naming the tiers.
function keepHeldTierKeys(row, held) {
  log.debug("Entering keepHeldTierKeys().");
  const answer = pkiMerge.keepTierKeys(row, held, function (out, from, name) {
    if (carryTierKey(out, from, name)) {
      return true;
    }
    // Not held sealed: an HSM's reference, or a key kept as text.
    const d = Object.getOwnPropertyDescriptor(from, name);
    if (d && d.value) {
      out[name] = d.value;
    }
    return !!(d && d.value);
  });
  log.debug("Leaving keepHeldTierKeys(). " + answer.kept.length + ".");
  return answer;
}

// Says which certificate authorities of a held row have a certificate and no
// private key, in the log: nothing can be issued or revoked under one, and
// its scheduled renewal passes it by. Once for as long as they are the same
// ones, since the row is adopted again at every save of it elsewhere.
const keylessSaid = new Map();   // scope id -> the tiers last named
function reportKeylessTiers(id) {
  log.debug("Entering reportKeylessTiers().");
  const without = pkiMerge.keylessTiers(pkiHeld.get(id), function (tier) {
    return tierKeyPresent(tier, 'privateKeyPem');
  });
  const said = without.join(', ');
  if (said && keylessSaid.get(id) !== said) {
    log.error(errorCodes.tag('STS-KEYS-0303') + 'keystore: the "' +
              (id || 'default') + '" certificate authority was read from ' +
              'the store without the private key of ' + said +
              '. Nothing can be issued under it and its revocation list ' +
              'cannot be signed; reissue it with a new key.');
  }
  keylessSaid.set(id, said);
  log.debug("Leaving reportKeylessTiers(). " + without.length + ".");
  return without;
}

function adoptPkiRow(id, cipher) {
  log.debug("Entering adoptPkiRow(). scope=" + id);
  if (cipher === (pkiBase.has(id) ? pkiBase.get(id) : null)) {
    log.debug("Leaving adoptPkiRow(). Already the base.");
    return { kind: 'pki', realm: id, adopted: false };
  }
  const chain = cipher ? openBlob(cipher, 'pki-hierarchy') : null;
  const empty = !chain || !Object.keys(chain).length;
  let kept = [];
  if (empty) {
    pkiBase.delete(id);
    if (!pkiHeld.has(id)) {
      log.debug("Leaving adoptPkiRow(). Nothing held, nothing stored.");
      return { kind: 'pki', realm: id, adopted: false };
    }
    pkiHeld.delete(id);
  } else {
    const answer = keepHeldTierKeys(chain, pkiHeld.get(id) || null);
    kept = answer.kept;
    pkiHeld.set(id, answer.row);
    pkiBase.set(id, cipher);
    reportKeylessTiers(id);
  }
  if (kept.length) {
    log.warn(errorCodes.tag('STS-KEYS-0303') + 'keystore: the "' +
             (id || 'default') + '" certificate authority another node ' +
             'wrote lacked the private key of ' + kept.join(', ') + ', ' +
             'which this process holds. It was kept, and the row is ' +
             'written again with it.');
    writeScope.independent(function () {
      holdAndWritePki(id, pkiHeld.get(id), false);
    });
  }
  notifyHierarchyAdopted(id);
  log.info('keystore: the "' + (id || 'default') + '" certificate authority ' +
           'was ' + (empty ? 'removed' : 'written') + ' by another node; ' +
           'this process holds what the store holds.');
  log.debug("Leaving adoptPkiRow().");
  return { kind: 'pki', realm: id, adopted: true, removed: empty };
}

// For `pki.js`: land this process's queued writes of a scope's row, then take
// what the store holds. Resolves the adoption answer.
/**
 * Lands this process's queued writes of a scope's hierarchy row, then adopts
 * what the store holds.
 *
 * @param scopeId - the scope
 * @returns a promise of the adoption answer
 */
function refreshPki(scopeId) {
  log.debug("Entering refreshPki().");
  const rowKey = PKI_ROW_PREFIX + String(scopeId || '');
  log.debug("Leaving refreshPki().");
  return settle(rowKey).then(function () {
    return applyStoredChange(rowKey);
  });
}

// FORGET EVERYTHING HELD IN MEMORY, so a test can do what a restart does
// without being a restart. It clears the loaded material and the KEK; the
// STORE is not cleared, because a caller that wanted that would be testing
// `setStore()` rather than a restart.
//
// It is exported for the tests (`tests/keystore.js` and its neighbours) and
// for nothing else. That is a real cost — an export that exists for a test is
// a seam somebody can misuse — and it is paid because the alternative is a
// test that launches two processes and therefore cannot run in the in-process
// suite at all.
/**
 * Forgets everything held in memory, as a restart would, for the tests; the
 * store is not cleared.
 */
function reset() {
  log.debug("Entering reset().");
  started = false;
  startPromise = null;
  shared.clear();
  pkiHeld.clear();
  // What the store arbitration holds (#46): a test doing what a restart does
  // starts with nothing queued and no base to merge from.
  writes.clear();
  lastOutcome.clear();
  failedWrites.clear();
  removedRowAt.clear();
  reservationOutage = null;
  pkiBase.clear();
  pkiLocalGen.clear();
  keylessSaid.clear();
  publisher = null;
  pkiPublisher = null;
  ephemeral = false;
  purgeAll();
  material.clear();
  // The data encryption keys go with the key-encryption key that wrapped
  // them (#391); a restart reads them back from the store.
  deks.clear();
  dekActive.clear();
  derivedHere.clear();
  dekMissWarned.clear();
  advisoriesSaid.clear();
  dekSweepAt = 0;
  dekDrops += 1;
  dekReloadAt = 0;
  dekReloading = null;
  durableKek = false;
  previousKek = null;
  previousCellKek = null;
  kek = null;
  cellKek = null;
  derivedDigestKeys.clear();
  log.debug('Leaving reset().');
}

/**
 * The signing keys and certificate authority material this service holds, and
 * whether they survive a restart.
 *
 * Development generates keys on every start. Product generates once and keeps
 * them in the persistence store, sealed under a key-encryption key read from
 * outside; the plaintext is decrypted only while in use.
 *
 * @namespace
 */
module.exports = {
  // The shared-key channel. See the SHARED KEY MATERIAL block above
  // sharedFor().
  setKeyPublisher: setKeyPublisher,
  useEphemeralKek: useEphemeralKek,
  useEphemeralCellKek: useEphemeralCellKek,
  hasEphemeralKek: hasEphemeralKek,
  hasStarted: hasStarted,
  ephemeralKek: ephemeralKek,
  onAdopt: onAdopt,
  onOrphanedCertificates: onOrphanedCertificates,
  // THE KEY GENERATIONS (2026-09-22, #42).
  replaceKeySet: replaceKeySet,
  proposeKeySet: proposeKeySet,
  setKeyProposer: setKeyProposer,
  arbitrateProposal: arbitrateProposal,
  generationOf: generationOf,
  supersedes: supersedes,
  strangerGeneration: strangerGeneration,
  sharedFor: sharedFor,
  sharedBlobFor: sharedBlobFor,
  adoptShared: adoptShared,
  publishShared: publishShared,
  sharedAll: sharedAll,
  // The enrichment rule both ends of that channel apply, and the read-only
  // question `helpers.js` asks before it backfills a request-encryption key.
  enriches: enriches,
  requestEncryptionKeyHeldFor: requestEncryptionKeyHeldFor,
  refreshTokenKeysHeldFor: refreshTokenKeysHeldFor,
  requestObjectKeysHeldFor: requestObjectKeysHeldFor,
  kemEncKeysHeldFor: kemEncKeysHeldFor,
  browserDeviceKeysHeldFor: browserDeviceKeysHeldFor,
  vcApiKeysHeldFor: vcApiKeysHeldFor,
  xmlKeyHeldFor: xmlKeyHeldFor,
  bbsKeyHeldFor: bbsKeyHeldFor,
  signerGroupsHeldFor: signerGroupsHeldFor,
  credentialSignersHeldFor: credentialSignersHeldFor,
  credentialSignerPrivateFor: credentialSignerPrivateFor,
  withHeldMembers: withHeldMembers,
  joinSignerGroups: joinSignerGroups,
  joinCredentialSigners: joinCredentialSigners,
  serialiseSignerGroups: serialiseSignerGroups,
  deserialiseSignerGroups: deserialiseSignerGroups,
  reset: reset,
  setStore: setStore,
  installedStore: installedStore,
  persists: persists,
  sealed: sealed,
  hasCellKek: hasCellKek,
  keyedDigest: keyedDigest,
  seal: seal,
  open: open,
  classOf: classOf,
  clusterReadsBoundEnvelopes: clusterReadsBoundEnvelopes,
  setMembershipReader: setMembershipReader,
  kekEpoch: kekEpoch,
  // ENVELOPE ENCRYPTION (#391): every writer of sealed rows waits for the
  // data-key rows first; the console reads what is held.
  settleDeks: settleDeks,
  awaitDekRows: awaitDekRows,
  ensureDek: ensureDek,
  reloadDekRows: reloadDekRows,
  refreshDekRows: refreshDekRows,
  // For a reader that has to tell "not held YET" from "malformed" before it
  // gives a sealed value up (#1070, `persistence_minted.js`'s change names).
  namesUnheldDek: namesUnheldDek,
  dataKeys: dataKeys,
  // Encryptions per data key (ASVS 5.0.0 11.3.4).
  reserveEncryptions: reserveEncryptions,
  holdsEncryptions: holdsEncryptions,
  sealWasRefused: sealWasRefused,
  sealProblem: sealProblem,
  reservationOutage: reservationOutageOf,
  encryptionsArriving: encryptionsArriving,
  reserveForSlots: reserveForSlots,
  usageDue: usageDue,
  encryptionLimits: encryptionLimits,
  // THE DEK LIFECYCLE (#391 P2), for `common/data_key_rotation.ts`.
  rotateDeks: rotateDeks,
  recordCounts: recordCounts,
  rotateKek: rotateKek,
  kekCanRotate: kekCanRotate,
  kekLastRotated: kekLastRotated,
  kekRotationFacts: kekRotationFacts,
  kekFingerprint: kekFingerprint,
  rotationDue: rotationDue,
  supersededDeks: supersededDeks,
  reseal: reseal,
  resealOwnRows: resealOwnRows,
  destroyDeks: destroyDeks,
  sealedStore: sealedStore,
  rewrapRotated: rewrapRotated,
  deksStored: deksStored,
  DIRECTORY_CLASSES: DIRECTORY_CLASSES,
  start: start,
  storedFor: storedFor,
  privateMaterialFor: privateMaterialFor,
  purgeFor: purgeFor,
  purgeAll: purgeAll,
  retention: retention,
  retentionSentence: retentionSentence,
  remember: remember,
  // `serialise()` beside it (2026-09-12), so a test can hold a blob's shape
  // without driving the key channel to get one. Pure; it writes nothing.
  serialise: serialise,
  deserialise: deserialise,
  // How a post-quantum private key travels, raw or an HSM reference (#2220).
  pqPrivateOut: pqPrivateOut,
  pqPrivateIn: pqPrivateIn,
  rotate: rotate,
  // The certificate authority material. See the block above attachPki() for
  // why it is in this file and why it has a channel of its own.
  setPkiPublisher: setPkiPublisher,
  adoptPki: adoptPki,
  onListenerRootSaved: onListenerRootSaved,
  listenerRootReplaced: listenerRootReplaced,
  pkiAll: pkiAll,
  pkiFor: pkiFor,
  // The CA tiers' keys held without PEM text (#2361), and how.
  pkiPlain: pkiPlain,
  pkiKeyHolding: pkiKeyHolding,
  // ...and sealed between uses (#2361's follow-up): a key leased for one
  // signature, the window, and what a message carried zeroed.
  leaseTierKey: leaseTierKey,
  tierKeyPresent: tierKeyPresent,
  tierKeySealed: tierKeySealed,
  carryTierKey: carryTierKey,
  wipePkiPlain: wipePkiPlain,
  pkiJsonBytes: pkiJsonBytes,
  evictIdleCaKeys: evictIdleCaKeys,
  caKeySweepEveryMs: caKeySweepEveryMs,
  caKeyResidency: caKeyResidency,
  lastSealedPkiRow: lastSealedPkiRow,
  pemOnRead: pemOnRead,
  onPkiChange: onPkiChange,
  attachPki: attachPki,
  restorePki: restorePki,
  // THE STORE AS THE ARBITER BETWEEN NODES (#46). See the block above
  // `arbitrates()`.
  arbitrates: arbitrates,
  rollsBack: rollsBack,
  mergesPkiRows: mergesPkiRows,
  applyStoredChange: applyStoredChange,
  refreshPki: refreshPki,
  pendingWrites: pendingWrites,
  settle: settle,
  settleAll: settleAll,
  failing: failing,
  retryFailed: retryFailed,
  pkiSettled: pkiSettled,
  report: report,
  evictIdleDeks: evictIdleDeks,
  keyHolding: keyHolding,
  dataKeyResidency: dataKeyResidency,
  dataKeySweepEveryMs: dataKeySweepEveryMs
};

// DECLARED AT REQUIRE TIME (cluster/CLAUDE.md): the code that makes a realm's
// signing keys one set for the cluster — the first-writer-wins write, the
// adoption of a row another node wrote, rotation reaching every node — is
// this file, and a cold start settles through it before anything is served
// (`common/service_state.ts`).
capabilities.provide('keys.agreement');
