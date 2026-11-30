// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: key_memory_protection.js
//
// ===========================================================================
// KEY MATERIAL IN MEMORY IS EXPOSED AS LITTLE AS THIS PROCESS CAN MAKE IT
// (ASVS 5.0.0 11.7.2, 2026-11-30).
//
//   A. OpenSSL's secure heap and RLIMIT_CORE 0, in a REAL child re-executed
//      through `process_memory.reexecWithHeapLimit()`: the same pid, the
//      arena reported by `crypto.secureHeapUsed()` in the front thread AND
//      in a worker thread, private keys allocated in it, and core dumps off.
//   B. `memory_protection.ts`'s decisions over fake arguments and files: the
//      size (a power of two, 0 off), an operator's own flag left alone, the
//      `/proc/self/limits` reading, the shell wrapper, the 80 % warning.
//   C. Keys as KeyObjects: the KEK and every DEK, the copies `crypto.js`
//      zeroes, and a realm's parsed signing material holding no PEM string
//      (the getters make one at each read, the same text as stored).
//   D. Raw bytes a library needs are zeroed when the record is purged.
//   E. A DEK unused for `keys.dataKeyIdleS` is dropped (a fake clock) and
//      unwrapped again, transparently, at its next use — stored DEKs under a
//      KEK read from a file, and derived ones under an ephemeral KEK.
//   F. `keys.memory-residency` is registered as a PER-PROCESS job.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'key_memory_protection',
  level: process.env.LOG_LEVEL || 'info' });

function fakeStore() {
  log.debug("Entering fakeStore().");
  const rows = new Map();
  log.debug("Leaving fakeStore().");
  return {
    rows: rows,
    loadKeys: function () {
      log.debug("Entering loadKeys().");
      log.debug("Leaving loadKeys().");
      return Promise.resolve(Array.from(rows.entries()).map(function (pair) {
        return { realm: pair[0], material: pair[1] };
      }));
    },
    saveKeys: function (realm, material) {
      log.debug("Entering saveKeys().");
      rows.set(realm, material);
      log.debug("Leaving saveKeys().");
      return Promise.resolve();
    },
    deleteKeys: function (realm) {
      log.debug("Entering deleteKeys().");
      rows.delete(realm);
      log.debug("Leaving deleteKeys().");
      return Promise.resolve();
    }
  };
}

function allZero(bytes) {
  log.debug("Entering allZero().");
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) {
      log.debug("Leaving allZero(). No.");
      return false;
    }
  }
  log.debug("Leaving allZero().");
  return bytes.length > 0;
}

// A. The real re-exec, in a child.
function checkTheReexec(t) {
  log.debug("Entering checkTheReexec().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-memprot-'));
  const script = path.join(dir, 'child.js');
  fs.writeFileSync(script, [
    "'use strict';",
    "if (!process.env.STS_HEAP_REEXEC) {",
    "  process.stdout.write('before ' + process.pid + '\\n');",
    "}",
    "const pm = require(" + JSON.stringify(
      path.join(__dirname, '..', 'common', 'process_memory')) + ");",
    "pm.reexecWithHeapLimit();",
    "const c = require('crypto');",
    "const mp = require(" + JSON.stringify(
      path.join(__dirname, '..', 'common', 'memory_protection')) + ");",
    "const before = c.secureHeapUsed().used;",
    "const k = c.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    "const grew = c.secureHeapUsed().used > before;",
    "c.sign('sha256', Buffer.from('x'), k.privateKey);",
    "const { Worker } = require('worker_threads');",
    "const w = new Worker(\"require('worker_threads').parentPort\" +",
    "  \".postMessage(require('crypto').secureHeapUsed().total);\",",
    "  { eval: true });",
    "w.on('message', function (total) {",
    "  process.stdout.write('after ' + JSON.stringify({ pid: process.pid,",
    "    argv: process.execArgv, heap: c.secureHeapUsed(), grew: grew,",
    "    worker: total, status: mp.status() }) + '\\n');",
    "  w.terminate();",
    "});",
    ""].join('\n'));
  const env = Object.assign({}, process.env,
                            { STS_WORKERS_HEAP_LIMIT_MB: '-1',
                              STS_KEYS_SECURE_HEAP_BYTES: '1048576',
                              LOG_LEVEL: 'fatal' });
  delete env.STS_HEAP_REEXEC;
  delete env.STS_HEAP_BUDGET;
  delete env.NODE_OPTIONS;
  let out = '';
  try {
    out = childProcess.execFileSync(process.execPath, [script],
      { env: env, encoding: 'utf8', timeout: 60000 });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const lines = out.split('\n').filter(function (line) {
    return /^(before|after) /.test(line);
  });
  const before = /^before (\d+)/.exec(lines[0] || '');
  const after = /^after (.*)$/.exec(lines[1] || '');
  t.check(!!before && !!after, 'A1. the child ran twice: before and after',
          JSON.stringify(lines));
  if (!before || !after) {
    log.debug("Leaving checkTheReexec(). No output.");
    return;
  }
  const got = JSON.parse(after[1]);
  t.equal(got.pid, Number(before[1]),
          'A2. the same pid: replaced through execve (and /bin/sh), not ' +
          'spawned');
  t.check(got.argv.indexOf('--secure-heap=1048576') >= 0 &&
          got.argv.indexOf('--secure-heap-min=64') >= 0,
          'A3. restarted with --secure-heap=1048576 and --secure-heap-min=64 ' +
          'although no heap limit was due', JSON.stringify(got.argv));
  t.equal(got.heap.total, 1048576,
          'A4. crypto.secureHeapUsed() reports the arena in the front thread');
  t.check(got.grew === true,
          'A5. an RSA private key OpenSSL made is allocated in the arena');
  t.equal(got.worker, 1048576,
          'A6. a worker thread reports the same arena: one flag on the ' +
          'process covers the request workers');
  t.check(got.status.secureHeap.enabled === true &&
          got.status.secureHeap.configuredBytes === 1048576,
          'A7. memory_protection.status() says so', JSON.stringify(got.status));
  if (got.status.secureHeap.lockedBytes !== null) {
    t.equal(got.status.secureHeap.state, 'locked',
            'A7b. a 1 MiB arena under the container\'s locked-memory limit ' +
            'is LOCKED, read from VmLck');
  } else {
    t.log.info('A7b. skipped: no /proc/self/status on this platform');
  }
  if (got.status.coreDumps.known) {
    t.check(got.status.coreDumps.disabled === true,
            'A8. RLIMIT_CORE is 0 after the restart (`ulimit -c 0`)',
            JSON.stringify(got.status.coreDumps));
  } else {
    t.log.info('A8. skipped: no /proc/self/limits on this platform');
  }
  log.debug("Leaving checkTheReexec().");
}

// B. The decisions, over fakes.
function checkTheDecisions(t) {
  log.debug("Entering checkTheDecisions().");
  const mp = require('../common/memory_protection');
  t.equal(mp.wantedBytes(), 67108864, 'B1. the default is 64 MiB');
  t.equal(mp.bytesFrom(100000), 65536,
          'B2. a size that is not a power of two is rounded down to one');
  t.equal(mp.bytesFrom(0), 0, 'B3. zero turns it off');
  t.equal(mp.heapArgs([], '', 0).length, 0, 'B4. and asks for no flag');
  t.equal(mp.heapArgs(['--secure-heap=4096'], '').length, 0,
          'B5. an operator\'s own --secure-heap is left alone');
  t.equal(mp.heapArgs([], '--secure-heap=4096').length, 0,
          'B6. in NODE_OPTIONS too');
  t.equal(JSON.stringify(mp.heapArgs([], '')),
          JSON.stringify(['--secure-heap=67108864', '--secure-heap-min=64']),
          'B7. otherwise both flags');
  const limits = 'Limit                     Soft Limit           Hard Limit' +
    '           Units     \nMax core file size        unlimited            ' +
    'unlimited            bytes     \nMax locked memory         8388608     ' +
    '         8388608              bytes     \n';
  const read = function () {
    return limits;
  };
  t.equal(JSON.stringify(mp.limit('Max core file size', read)),
          JSON.stringify({ soft: null, hard: null }),
          'B8. an unlimited core limit reads as null');
  t.equal(mp.limit('Max locked memory', read).soft, 8388608,
          'B9. the locked-memory limit reads as bytes');
  t.check(mp.coreLimitDue(read) === fs.existsSync('/bin/sh'),
          'B10. an unlimited core limit is due to be set where there is a ' +
          'shell');
  t.equal(mp.coreLimitDue(function () {
    return limits.replace('unlimited            unlimited', '0 0');
  }), false, 'B11. a limit already 0 is left alone');
  t.equal(mp.coreLimitDue(function () {
    throw new Error('no such file');
  }), false, 'B12. a platform with no /proc/self/limits restarts for nothing');
  const wrapped = mp.throughCoreLimit(['/usr/bin/node', 'server.js']);
  t.check(wrapped.file === '/bin/sh' && wrapped.args[2] ===
          'ulimit -c 0 && exec "$@"' && wrapped.args[4] === '/usr/bin/node' &&
          wrapped.args[5] === 'server.js',
          'B13. the wrapper sets the limit and execs the same arguments',
          JSON.stringify(wrapped));
  mp.resetWatch();
  t.equal(mp.watch({ total: 1000, used: 500, utilization: 0.5 }), false,
          'B14. half full is not nearly full');
  t.equal(mp.watch({ total: 1000, used: 850, utilization: 0.85 }), true,
          'B15. 85 % is nearly full (STS-KEYS-0250, logged once)');
  t.equal(mp.watch({ total: 0, used: 0, utilization: 0 }), false,
          'B16. no arena is never nearly full');
  const status = function (vmLck) {
    return function () {
      return 'Name:\tnode\nVmPeak:\t  900000 kB\nVmLck:\t' + vmLck +
        ' kB\nVmPin:\t       0 kB\n';
    };
  };
  t.equal(mp.lockedBytes(status('   65536')), 67108864,
          'B17. VmLck is read in kB and answered in bytes');
  t.equal(mp.lockedBytes(function () {
    throw new Error('no such file');
  }), null, 'B18. no /proc/self/status answers null');
  t.equal(mp.heapState(67108864, 67108864), 'locked',
          'B19. an arena whose size is locked is `locked`');
  t.equal(mp.heapState(67108864, 8388608), 'unlocked',
          'B20. an arena larger than what is locked is `unlocked` (mlock ' +
          'refused: it may be swapped)');
  t.equal(mp.heapState(67108864, null), 'unlocked',
          'B21. an arena whose lock cannot be read is not called locked');
  t.equal(mp.heapState(0, 67108864), 'off', 'B22. no arena is `off`');
  log.debug("Leaving checkTheDecisions().");
}

// C, D, E with a KEK read from a file: stored DEKs.
async function checkStoredKeys(t, dir) {
  log.debug("Entering checkStoredKeys().");
  const config = require('../common/config');
  const crypto = require('../common/crypto');
  const keystore = require('../common/keystore');
  const helpers = require('../common/helpers');
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { mode: 0o600 });
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_KEK_FILE = kekFile;
  const store = fakeStore();
  try {
    keystore.reset();
    keystore.setStore(store);
    await keystore.start();
    helpers.resetStsKeys();
    void helpers.STS.kid;
    await new Promise(function (r) { setTimeout(r, 50); });
    await keystore.settleAll();
    // A restart: what is held now is what was read back from the store.
    keystore.reset();
    keystore.setStore(store);
    await keystore.start();
    helpers.resetStsKeys();

    let held = keystore.keyHolding();
    t.equal(held.kek, 'KeyObject',
            'C1. the key-encryption key read from a file is a KeyObject');
    t.check(held.dataKeys.keyObjects > 0 && held.dataKeys.other === 0,
            'C2. every data key unwrapped at start is a KeyObject',
            JSON.stringify(held.dataKeys));

    // C3–C5: the signing material, parsed for a signature.
    config.setOverride('keys.plaintextRetention', 'resident');
    const signed = crypto.signJws({ sub: 'memory' }, helpers.STS.privateKey,
                                  { alg: 'RS256', kid: helpers.STS.kid });
    t.check(typeof signed === 'string' && signed.split('.').length === 3,
            'C3. a signature is still made from the stored key');
    const pem = helpers.STS.privateKeyPem;
    t.check(typeof pem === 'string' && pem.indexOf('PRIVATE KEY') > 0 &&
            nodeCrypto.createPrivateKey(pem).asymmetricKeyType === 'rsa',
            'C4. privateKeyPem still reads as a PEM the libraries can parse');
    held = keystore.keyHolding();
    const realm = held.signing.filter(function (one) {
      return one.realm === 'default';
    })[0] || {};
    t.check(realm.keyObjects > 0 && realm.pemStrings === 0 && !realm.blob,
            'C5. the realm\'s parsed record holds KeyObjects and NO PEM ' +
            'string, and the decrypted blob is not kept',
            JSON.stringify(realm));
    const parsed = keystore.privateMaterialFor('default');
    t.check(!!parsed && Object.getOwnPropertyDescriptor(parsed,
            'privateKeyPem').get !== undefined,
            'C6. privateKeyPem on the record is a getter, not a string');

    // D: raw bytes a library needs are zeroed when the record is purged.
    const secret = parsed && parsed.rt && parsed.rt.secret;
    if (secret && secret.length) {
      t.check(!allZero(secret), 'D1. the refresh-token secret is held');
      keystore.purgeAll();
      t.check(allZero(secret),
              'D2. and is ZEROED when the record is purged, not only ' +
              'released');
    } else {
      t.log.info('D. skipped: no refresh-token secret on this set');
    }
    config.clearOverride('keys.plaintextRetention');

    // E: a stored DEK dropped while idle and unwrapped again.
    const sealed = keystore.seal('a value', 'memory-test');
    t.check(typeof sealed === 'string', 'E1. a value is sealed');
    config.setOverride('keys.dataKeyIdleS', '1');
    const dropped = keystore.evictIdleDeks(Date.now() + 5000);
    const after = keystore.dataKeyResidency();
    t.check(dropped > 0 && after.evicted > 0,
            'E2. a fake clock past keys.dataKeyIdleS drops the idle data ' +
            'keys', JSON.stringify(after));
    t.equal(keystore.keyHolding().dataKeys.evicted, after.evicted,
            'E3. a dropped key holds no KeyObject');
    t.equal(keystore.open(sealed, 'memory-test'), 'a value',
            'E4. and the value opens: its key is unwrapped again at use');
    t.check(keystore.dataKeyResidency().rehydrations > 0,
            'E5. counted as unwrapped again');
    const again = keystore.seal('another', 'memory-test');
    t.equal(crypto.dekIdOf(again), crypto.dekIdOf(sealed),
            'E6. a seal after a drop uses the same data key, not a new one');
    config.setOverride('keys.dataKeyIdleS', '0');
    t.equal(keystore.evictIdleDeks(Date.now() + 1e9), 0,
            'E7. zero keeps every data key');
    config.clearOverride('keys.dataKeyIdleS');
  } finally {
    config.clearOverride('keys.dataKeyIdleS');
    config.clearOverride('keys.plaintextRetention');
    delete process.env.STS_KEYS_SOURCE;
    delete process.env.STS_KEYS_KEK_PROVIDER;
    delete process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS;
    delete process.env.STS_KEYS_KEK_FILE;
    keystore.reset();
    helpers.resetStsKeys();
  }
  log.debug("Leaving checkStoredKeys().");
}

// C and E with an ephemeral KEK: derived DEKs.
function checkDerivedKeys(t) {
  log.debug("Entering checkDerivedKeys().");
  const config = require('../common/config');
  const crypto = require('../common/crypto');
  const keystore = require('../common/keystore');
  const hex = nodeCrypto.randomBytes(32).toString('hex');
  try {
    keystore.reset();
    t.check(keystore.useEphemeralKek(hex), 'C7. an ephemeral KEK is taken');
    t.equal(keystore.keyHolding().kek, 'KeyObject',
            'C8. and held as a KeyObject, not the hex it was handed');
    t.equal(keystore.ephemeralKek(), hex,
            'C9. a worker is still handed the same key, as hex made for ' +
            'the message');
    const sealed = keystore.seal('derived', 'memory-test');
    t.check(keystore.keyHolding().dataKeys.keyObjects > 0,
            'C10. a derived data key is a KeyObject too');
    config.setOverride('keys.dataKeyIdleS', '1');
    t.check(keystore.evictIdleDeks(Date.now() + 5000) > 0,
            'E8. a derived data key is dropped while idle');
    t.equal(keystore.open(sealed, 'memory-test'), 'derived',
            'E9. and derived again at its next use');
    const raw = nodeCrypto.randomBytes(32);
    const ko = crypto.dekKeyObject(raw);
    t.check(crypto.isKeyObject(ko) && allZero(raw),
            'C11. dekKeyObject() zeroes the bytes it was made from');
    const kek = crypto.kekKeyObject(hex);
    t.check(crypto.isKeyObject(kek) && kek.symmetricKeySize === 32,
            'C12. kekKeyObject() reads hex into a 32-byte KeyObject');
  } finally {
    config.clearOverride('keys.dataKeyIdleS');
    keystore.reset();
  }
  log.debug("Leaving checkDerivedKeys().");
}

// G. The `memory` member of /admin-api/encryption carries the three states.
function checkTheMember(t) {
  log.debug("Entering checkTheMember().");
  const mp = require('../common/memory_protection');
  const ea = require('../admin-ui/encryption_admin');
  const helpers = require('../common/helpers');
  const real = mp.status;
  const admin = new ea.EncryptionAdmin(Object.assign(
    ea.EncryptionAdmin.defaultDeps(), {
      log: helpers.log,
      keystore: { dataKeyResidency: function () {
        return { idleS: 300, held: 2, resident: 1, evicted: 1,
                 evictions: 1, rehydrations: 0 };
      } }
    }));
  try {
    ['locked', 'unlocked', 'off'].forEach(function (state) {
      mp.status = function () {
        return { secureHeap: { enabled: state !== 'off',
                               configuredBytes: 67108864,
                               totalBytes: state === 'off' ? 0 : 67108864,
                               usedBytes: 0, state: state },
                 coreDumps: { known: true, disabled: true } };
      };
      const m = admin.memoryJson({ kekRead: true, kekInKms: false });
      t.equal(m.secureHeap.state, state,
              'G. the member answers the secure heap as `' + state + '`');
    });
    mp.status = function () {
      throw new Error('no status');
    };
    t.equal(admin.memoryJson({}).secureHeap.state, 'off',
            'G. a status that cannot be read answers `off`, never `locked`');
  } finally {
    mp.status = real;
  }
  log.debug("Leaving checkTheMember().");
}

// F. The job.
function checkTheJob(t) {
  log.debug("Entering checkTheJob().");
  const mp = require('../common/memory_protection');
  let registered = null;
  const fake = {
    job: function () {
      return registered;
    },
    register: function (def) {
      registered = def;
    }
  };
  mp.ensureJob(fake);
  t.check(!!registered && registered.id === 'keys.memory-residency' &&
          registered.kind === 'per-process',
          'F1. keys.memory-residency is registered as a PER-PROCESS job',
          JSON.stringify(registered && { id: registered.id,
                                         kind: registered.kind }));
  t.check(registered && registered.everyMs() >= 1000 &&
          registered.everyMs() <= 60000,
          'F2. every second to every minute');
  const first = registered;
  mp.ensureJob(fake);
  t.check(registered === first, 'F3. registered once');
  const ran = registered.run();
  t.check(typeof ran.dropped === 'number', 'F4. a run answers what it did');
  log.debug("Leaving checkTheJob().");
}

async function run(t) {
  log.debug("Entering run().");
  checkTheReexec(t);
  checkTheDecisions(t);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-memprot-keys-'));
  try {
    await checkStoredKeys(t, dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  checkDerivedKeys(t);
  checkTheMember(t);
  checkTheJob(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'key memory protection',
  describe: 'the secure heap, no core dumps, keys held as KeyObjects and ' +
            'idle data keys dropped (ASVS 5.0.0 11.7.2)',
  run: run
};
