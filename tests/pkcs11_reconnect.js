// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pkcs11_reconnect.js
//
// ===========================================================================
// AN HSM RECONNECT IS SINGLE-FLIGHT PER PROCESS (#1955 P8, rcbj 2026-11-23:
// "fix it"). Every request worker is a `worker_threads` Worker that loads
// the PKCS#11 binding and `common/crypto_impl/pkcs11.js` itself, while
// C_Finalize and C_Initialize are the process's. Two threads that met an
// outage at the same moment both finalized the module, the second after the
// first had initialised it again, and the first's retry failed
// (STS-KEYS-0201): a spurious failed signature during an outage. The fix is
// a lock and a generation in a SharedArrayBuffer every Worker inherits
// (`worker_threads.setEnvironmentData()`), and this file holds it.
//
// In a CHILD PROCESS per module, whose main thread loads the engine first
// (as the front does, at `crypto.js`'s require) and then starts two worker
// threads on the same module path:
//
//   * a FAKE binding (`tests/tools/fake-pkcs11.js`), always. Each thread's
//     fake is its own, so its C_Finalize is counted in a shared counter and
//     made slow (300 ms), which is what holds the two threads inside the
//     window that used to race. Both threads sign, lose the device, meet
//     the barrier and sign again.
//       R1. the module was finalized ONCE for the two outages;
//       R2. both second signatures were made and verify — each caller got
//           the reconnected result, neither was refused;
//       R3. the process's generation moved by exactly one, seen alike by
//           both threads and by the main thread (the table is shared);
//       R4. the thread that did not reconnect took the other's result in:
//           its epoch moved once, its sessions from before were forgotten.
//   * SOFTHSM2 where the image has it: both threads meet an outage at once
//     on sessions of the same generation (`recover()`), and
//       S1. the generation moved by exactly one — one re-initialisation of
//           the real module — and both threads sign after it, verified.
//     Where it is missing that half is SKIPPED, not passed.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const workerThreads = require('worker_threads');

const log = require('bunyan').createLogger({ name: 'pkcs11_reconnect',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const SLOW_FINALIZE_MS = 300;

// ONE WORKER THREAD of the child: a token on the module, a key, a
// signature, the outage, the barrier, and the signature after it.
async function workerMain() {
  log.debug('Entering workerMain().');
  const wd = workerThreads.workerData;
  const nodeCrypto = require('crypto');
  const pk = require(ROOT + '/common/crypto_impl/pkcs11');
  const shared = new Int32Array(wd.shared);
  // [0] C_Finalize calls, [1] the barrier, [2] a word nobody moves (the
  // slow finalize waits on it).
  let binding;
  let fake = null;
  if (wd.which === 'fake') {
    fake = require(ROOT + '/tests/tools/fake-pkcs11.js').fakeBinding({
      modulePath: wd.modulePath, tokens: [{ label: 'sts', pin: '1234' }] });
    binding = fake;
    const finalize = binding.PKCS11.prototype.C_Finalize;
    binding.PKCS11.prototype.C_Finalize = function () {
      Atomics.add(shared, 0, 1);
      Atomics.wait(shared, 2, 0, wd.slowMs);
      return finalize.apply(this, arguments);
    };
    // ONE OUTAGE, MET BY BOTH. Each thread has a fake of its own, so one that
    // came late would lose a device the other had already reconnected, which is
    // a second outage and rightly a second C_Finalize. The call that meets the
    // loss therefore waits in the module until the other thread's has too.
    let armed = false;
    Object.defineProperty(fake.state, 'loseOnce', {
      get: function () {
        const met = armed;
        if (met) {
          armed = false;
          meet(shared, 4);
        }
        return met ? 1 : 0;
      },
      set: function (value) {
        armed = !!value;
      } });
  } else {
    binding = require(wd.bindingPath);
  }
  const t = pk.openToken(binding, {
    modulePath: wd.modulePath, tokenLabel: wd.which === 'fake' ? 'sts' :
      'reconnect', pin: wd.which === 'fake' ? '1234' : '4321',
    maxSessions: 2 });
  const k = await t.generateKeyPairAsync({ kty: 'EC', crv: 'P-256' },
    'r-' + wd.name, nodeCrypto.randomBytes(8));
  await t.sign(k.key, 'ES256', Buffer.from('before'));
  const epoch0 = t.entry.epoch;
  const gen0 = pk.sharedGeneration(t.entry);
  const reconnects0 = t.reconnects;
  // The barrier: both threads past it at once.
  meet(shared, 2);
  let sig = null;
  let error = null;
  try {
    if (fake) {
      fake.loseDevice();
      sig = await t.sign(k.key, 'ES256', Buffer.from('after'));
    } else {
      await t.recover({ code: 0x30, message: 'test outage' }, epoch0, gen0);
      sig = await t.sign(k.key, 'ES256', Buffer.from('after'));
    }
  } catch (e) {
    log.debug('Caught in workerMain(): ' + ((e && e.message) || e));
    error = String((e && e.stack) || e).slice(0, 600);
  }
  const verifies = !!sig && nodeCrypto.verify('sha256', Buffer.from('after'),
    { key: k.publicKey, dsaEncoding: 'ieee-p1363' }, sig);
  workerThreads.parentPort.postMessage({
    name: wd.name, error: error, verifies: verifies,
    epochMoved: t.entry.epoch - epoch0, gen0: gen0,
    gen: pk.sharedGeneration(t.entry), reconnects: t.reconnects - reconnects0
  });
  t.close();
  log.debug('Leaving workerMain().');
}

// ---------------------------------------------------------------------------
// ONE THREAD INSIDE THE MODULE WHILE ANOTHER INITIALISES IT (#2794). The order
// is forced, never waited for by chance: `a` meets the outage only once `b`
// has said that its call is in the module. With the fake every call of both
// threads is counted in shared memory (`guarded()`); SoftHSM2 needs no
// counting, since the process does not survive the overlap.
//
// Words: [0] C_Finalize calls, [1] a barrier, [2] a word nobody moves, [3]
// the calls inside the module, [4] a C_Initialize or C_Finalize inside it,
// [5] the overlaps, [6] `b`'s call is in the module, [7] `a` is done.
// ---------------------------------------------------------------------------
function guarded(PKCS11, shared) {
  log.debug('Entering guarded().');
  Object.keys(PKCS11.prototype).filter(function (name) {
    return /^C_/.test(name);
  }).forEach(function (name) {
    const real = PKCS11.prototype[name];
    const alone = name === 'C_Initialize' || name === 'C_Finalize';
    PKCS11.prototype[name] = function () {
      if (alone) {
        if (Atomics.add(shared, 4, 1) > 0 || Atomics.load(shared, 3) > 0) {
          Atomics.add(shared, 5, 1);
        }
        Atomics.add(shared, 0, name === 'C_Finalize' ? 1 : 0);
        try {
          Atomics.wait(shared, 2, 0, SLOW_FINALIZE_MS);
          return real.apply(this, arguments);
        } finally {
          Atomics.sub(shared, 4, 1);
        }
      }
      Atomics.add(shared, 3, 1);
      if (Atomics.load(shared, 4) > 0) {
        Atomics.add(shared, 5, 1);
      }
      const left = function () {
        log.debug('Entering left().');
        Atomics.sub(shared, 3, 1);
        log.debug('Leaving left().');
      };
      let out;
      try {
        out = real.apply(this, arguments);
      } catch (e) {
        left();
        throw e;
      }
      if (out && typeof out.then === 'function') {
        out.then(left, left);
      } else {
        left();
      }
      return out;
    };
  });
  log.debug('Leaving guarded().');
}

// Both threads at one point: past it together.
function meet(shared, count) {
  log.debug('Entering meet(). ' + count);
  Atomics.add(shared, 1, 1);
  Atomics.notify(shared, 1);
  for (;;) {
    const at = Atomics.load(shared, 1);
    if (at >= count) {
      break;
    }
    Atomics.wait(shared, 1, at, 5000);
  }
  log.debug('Leaving meet().');
}

// Until a word is no longer 0, with the thread's own loop running.
async function until(shared, word) {
  log.debug('Entering until(). ' + word);
  while (Atomics.load(shared, word) === 0) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 2);
    });
  }
  log.debug('Leaving until().');
}

async function overlapMain() {
  log.debug('Entering overlapMain().');
  const wd = workerThreads.workerData;
  const nodeCrypto = require('crypto');
  const shared = new Int32Array(wd.shared);
  if (wd.scene === 'hung') {
    // The bound itself, made short: nothing here is waited for that long.
    require(ROOT + '/common/crypto_impl/properties').REINIT_QUIET_WAIT_MS =
      200;
  }
  const pk = require(ROOT + '/common/crypto_impl/pkcs11');
  const out = { name: wd.name };
  let fake = null;
  let binding;
  if (wd.which === 'fake') {
    fake = require(ROOT + '/tests/tools/fake-pkcs11.js').fakeBinding({
      modulePath: wd.modulePath, tokens: [{ label: 'sts', pin: '1234' }] });
    binding = fake;
    guarded(binding.PKCS11, shared);
  } else {
    binding = require(wd.bindingPath);
  }
  const signed = async function (t, k, text) {
    log.debug('Entering signed(). ' + text);
    const sig = await t.sign(k.key, 'ES256', Buffer.from(text));
    log.debug('Leaving signed().');
    return nodeCrypto.verify('sha256', Buffer.from(text),
      { key: k.publicKey, dsaEncoding: 'ieee-p1363' }, sig);
  };
  // The first C_Initialize of both threads, at once.
  meet(shared, 2);
  const t = pk.openToken(binding, {
    modulePath: wd.modulePath, tokenLabel: fake ? 'sts' : 'reconnect',
    pin: fake ? '1234' : '4321', maxSessions: 2 });
  const k = await t.generateKeyPairAsync({ kty: 'EC', crv: 'P-256' },
    'o-' + wd.name, nodeCrypto.randomBytes(8));
  meet(shared, 4);
  out.startOverlaps = Atomics.load(shared, 5);
  const gen0 = pk.sharedGeneration(t.entry);
  if (wd.name === 'b') {
    // The long call, and the word that it is in the module.
    const lib = t.entry.lib;
    const long = fake ? 'C_SignAsync' : 'C_GenerateKeyPairAsync';
    const real = lib[long];
    lib[long] = function () {
      const made = real.apply(lib, arguments);
      Atomics.store(shared, 6, 1);
      return wd.scene === 'hung' ? new Promise(function () {
        log.debug('The module never answers.');
      }) : made;
    };
    if (fake) {
      fake.slowAsyncOnly(400);
    }
    const held = fake ? signed(t, k, 'held')
      : t.generateKeyPairAsync({ kty: 'RSA', bits: 4096 }, 'long',
                               nodeCrypto.randomBytes(8));
    held.catch(function (e) {
      log.debug('Caught in overlapMain(): ' + ((e && e.message) || e));
    });
    await until(shared, 6);
    if (wd.scene === 'hung') {
      await until(shared, 7);
    } else {
      // One asked for while the module is being initialised, too.
      if (fake) {
        await Promise.race([until(shared, 4), until(shared, 7)]);
      }
      out.late = await signed(t, k, 'late');
      out.held = !!(await held);
      // The key pair of SoftHSM2 may be made before `a` has the lock.
      await until(shared, 7);
    }
  } else {
    await until(shared, 6);
    try {
      if (fake) {
        fake.loseDevice();
      } else {
        await t.recover({ code: 0x30, message: 'test outage' }, undefined,
                        gen0);
      }
      out.after = await signed(t, k, 'after');
    } finally {
      Atomics.store(shared, 7, 1);
    }
  }
  out.overlaps = Atomics.load(shared, 5);
  out.moved = pk.sharedGeneration(t.entry) - gen0;
  workerThreads.parentPort.postMessage(out);
  log.debug('Leaving overlapMain().');
}

// WHAT AN OUTAGE DOES TO ONE THREAD'S KEY GENERATION (#2794), each on a fake
// of its own.
async function oneThread() {
  log.debug('Entering oneThread().');
  const nodeCrypto = require('crypto');
  const pk = require(ROOT + '/common/crypto_impl/pkcs11');
  const tools = require(ROOT + '/tests/tools/fake-pkcs11.js');
  const out = {};
  // `arrange(proto, fake)` changes the fake before the token is opened.
  const scene = async function (name, arrange) {
    log.debug('Entering scene(). ' + name);
    const made = { generations: 0 };
    const fake = tools.fakeBinding({ modulePath: '/fake/' + name + '.so',
      tokens: [{ label: 'sts', pin: '1234' }] });
    const proto = fake.PKCS11.prototype;
    const real = proto.C_GenerateKeyPair;
    proto.C_GenerateKeyPair = function () {
      made.generations++;
      return real.apply(this, arguments);
    };
    arrange(proto, fake);
    try {
      const t = pk.openToken(fake, { modulePath: '/fake/' + name + '.so',
        tokenLabel: 'sts', pin: '1234', maxSessions: 2 });
      const k = await t.generateKeyPairAsync({ kty: 'EC', crv: 'P-256' },
        'one', nodeCrypto.randomBytes(8));
      const sig = await t.sign(k.key, 'ES256', Buffer.from('x'));
      made.verifies = nodeCrypto.verify('sha256', Buffer.from('x'),
        { key: k.publicKey, dsaEncoding: 'ieee-p1363' }, sig);
    } catch (e) {
      log.debug('Caught in scene(): ' + ((e && e.message) || e));
      made.code = require(ROOT + '/common/error_codes').codeOf(e);
      made.error = String((e && e.message) || e);
    }
    made.objects = fake.state.tokens[0].objects.size;
    out[name] = made;
    log.debug('Leaving scene().');
  };
  const noSlot = function (times) {
    log.debug('Entering noSlot(). ' + times);
    log.debug('Leaving noSlot().');
    return function (proto) {
      const real = proto.C_GetMechanismList;
      let left = times;
      proto.C_GetMechanismList = function () {
        if (left-- > 0) {
          throw Object.assign(new Error('CKR_SLOT_ID_INVALID'), { code: 3 });
        }
        return real.apply(this, arguments);
      };
    };
  };
  await scene('slot-twice', noSlot(2));
  await scene('slot-always', noSlot(1000));
  await scene('lost-after', function (proto, fake) {
    const real = proto.C_GenerateKeyPair;
    let once = true;
    proto.C_GenerateKeyPair = function () {
      const pair = real.apply(this, arguments);
      if (once) {
        once = false;
        fake.loseDevice();
      }
      return pair;
    };
  });
  await scene('lost-before', function (proto, fake) {
    const real = proto.C_GenerateKeyPair;
    let once = true;
    proto.C_GenerateKeyPair = function () {
      if (once) {
        once = false;
        fake.loseDevice();
      }
      return real.apply(this, arguments);
    };
  });
  log.debug('Leaving oneThread().');
  return out;
}

// A HOLD THAT COMES BACK AFTER IT WAS COUNTED OUT (#2794), each step made in
// its order: the hold taken, counted out, a new one taken, the old one given
// back. And the same by the exit of the thread that had it (`lateExitMain()`).
// And a session whose hold was counted out is not handed to a waiting call.
async function lateHolds() {
  log.debug('Entering lateHolds().');
  const pk = require(ROOT + '/common/crypto_impl/pkcs11');
  const out = {};
  const entry = pk.newEntry({}, null, '/fake/late.so');
  const first = await pk.enterModule(entry);
  out.taken = pk.holdsNow(entry);
  await pk.moduleQuiet(entry);
  out.countedOut = pk.holdsNow(entry);
  const second = await pk.enterModule(entry);
  pk.leaveModule(entry, first);
  out.afterLate = pk.holdsNow(entry);
  pk.leaveModule(entry, second);
  pk.leaveModule(entry, second);
  out.afterOwn = pk.holdsNow(entry);

  // A thread takes one, is counted out and exits.
  const word = new Int32Array(new SharedArrayBuffer(4));
  const w = new workerThreads.Worker(__filename, {
    workerData: { pkcs11Reconnect: true, scene: 'exit', word: word.buffer } });
  const gone = new Promise(function (resolve) {
    w.once('exit', resolve);
  });
  await until(word, 0);
  out.exitTaken = pk.holdsNow(entry);
  await pk.moduleQuiet(entry);
  const third = await pk.enterModule(entry);
  w.postMessage('exit');
  await gone;
  out.exitAfter = pk.holdsNow(entry);
  pk.leaveModule(entry, third);

  // One that exits with a hold that still counts gives it back.
  const again = new Int32Array(new SharedArrayBuffer(4));
  const v = new workerThreads.Worker(__filename, {
    workerData: { pkcs11Reconnect: true, scene: 'exit',
                  word: again.buffer } });
  const goneToo = new Promise(function (resolve) {
    v.once('exit', resolve);
  });
  await until(again, 0);
  out.ownTaken = pk.holdsNow(entry);
  v.postMessage('exit');
  await goneToo;
  out.ownAfter = pk.holdsNow(entry);

  // This thread's first C_Initialize, asked for while another has a call in
  // the module.
  const last = new Int32Array(new SharedArrayBuffer(4));
  const x = new workerThreads.Worker(__filename, {
    workerData: { pkcs11Reconnect: true, scene: 'exit', word: last.buffer } });
  const goneLast = new Promise(function (resolve) {
    x.once('exit', resolve);
  });
  await until(last, 0);
  const starting = require(ROOT + '/tests/tools/fake-pkcs11.js').fakeBinding({
    modulePath: '/fake/late.so', tokens: [{ label: 'sts', pin: '1234' }] });
  const initialise = starting.PKCS11.prototype.C_Initialize;
  starting.PKCS11.prototype.C_Initialize = function () {
    out.insideAtStart = pk.holdsNow(entry);
    return initialise.apply(this, arguments);
  };
  out.beforeStart = pk.holdsNow(entry);
  x.postMessage('exit');
  pk.openToken(starting, { modulePath: '/fake/late.so', tokenLabel: 'sts',
                           pin: '1234', maxSessions: 1 }).close();
  await goneLast;

  // A session's own road: its call answers after it was counted out and
  // before the generation moves, with another call waiting for a session.
  const fake = require(ROOT + '/tests/tools/fake-pkcs11.js').fakeBinding({
    modulePath: '/fake/handed.so', tokens: [{ label: 'sts', pin: '1234' }] });
  const t = pk.openToken(fake, { modulePath: '/fake/handed.so',
    tokenLabel: 'sts', pin: '1234', maxSessions: 1 });
  let answer = null;
  const running = t.run('held', function () {
    return new Promise(function (resolve) {
      answer = resolve;
    });
  });
  while (!answer) {
    await new Promise(setImmediate);
  }
  const waiting = t.run('waiting', async function () {
    // Counted, for as long as it is in the module.
    return pk.holdsNow(t.entry);
  });
  await new Promise(setImmediate);
  out.queued = t.waiters.length;
  await pk.moduleQuiet(t.entry);
  answer(true);
  await running;
  out.handedHolds = await waiting;
  t.close();

  // Another thread has the lock: what is asked for meanwhile waits within the
  // limits of the queue.
  const few = pk.openToken(fake, { modulePath: '/fake/handed.so',
    tokenLabel: 'sts', pin: '1234', maxSessions: 1, queueLimit: 1,
    timeoutMs: 100 });
  const codes = require(ROOT + '/common/error_codes');
  const ask = function () {
    log.debug('Entering ask().');
    log.debug('Leaving ask().');
    return few.run('asked', async function () {
      return 'made';
    }).catch(function (e) {
      log.debug('Caught in ask(): ' + ((e && e.message) || e));
      return codes.codeOf(e);
    });
  };
  const giveLock = pk.lockModule(few.entry);
  const outages = [ask(), ask()];
  out.door = await Promise.all(outages);
  giveLock();
  // The hold that came too late is given back, and the next one is made.
  await new Promise(setImmediate);
  out.doorHolds = pk.holdsNow(few.entry);
  out.doorAfter = await ask();
  few.close();
  log.debug('Leaving lateHolds().');
  return out;
}

async function lateExitMain() {
  log.debug('Entering lateExitMain().');
  const pk = require(ROOT + '/common/crypto_impl/pkcs11');
  const word = new Int32Array(workerThreads.workerData.word);
  await pk.enterModule(pk.newEntry({}, null, '/fake/late.so'));
  workerThreads.parentPort.once('message', function () {
    // Still in the module for a while after it is told.
    setTimeout(function () {
      process.exit(0);
    }, 100);
  });
  Atomics.store(word, 0, 1);
  log.debug('Leaving lateExitMain().');
}

// THE CHILD PROCESS: the engine loaded here first, then two threads.
async function childMain(which, scene) {
  log.debug('Entering childMain(). ' + which + ' ' + scene);
  if (scene === 'late') {
    // Read when the engine is loaded, so before it is.
    require(ROOT + '/common/crypto_impl/properties').REINIT_QUIET_WAIT_MS =
      100;
  }
  const pk = require(ROOT + '/common/crypto_impl/pkcs11');
  const out = { which: which };
  if (scene === 'one' || scene === 'late') {
    process.stdout.write('PKCS11-RECONNECT ' + JSON.stringify(
      await (scene === 'one' ? oneThread() : lateHolds())) + '\n');
    log.debug('Leaving childMain(). One thread.');
    return;
  }
  let modulePath = '/fake/libreconnect-' + process.pid + '.so';
  let bindingPath = null;
  if (which === 'softhsm') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-pkcs11r-'));
    const conf = dir + '/softhsm2.conf';
    fs.mkdirSync(dir + '/tokens');
    fs.writeFileSync(conf, 'directories.tokendir = ' + dir + '/tokens\n' +
                     'objectstore.backend = file\n');
    process.env.SOFTHSM2_CONF = conf;
    childProcess.execFileSync('softhsm2-util', ['--init-token', '--free',
      '--label', 'reconnect', '--so-pin', '5678', '--pin', '4321'],
      { stdio: 'ignore', env: process.env });
    modulePath = process.env.PR_SOFTHSM_MODULE;
    bindingPath = process.env.PR_PKCS11JS;
  }
  const shared = new SharedArrayBuffer(4 * 8);
  const genBefore = pk.sharedGeneration({ modulePath: modulePath });
  const started = ['a', 'b'].map(function (name) {
    const w = new workerThreads.Worker(__filename, {
      workerData: { pkcs11Reconnect: true, which: which, name: name,
                    scene: scene,
                    modulePath: modulePath, bindingPath: bindingPath,
                    shared: shared, slowMs: SLOW_FINALIZE_MS } });
    return new Promise(function (resolve) {
      w.once('message', resolve);
      w.once('error', function (e) {
        resolve({ name: name, error: String((e && e.stack) || e) });
      });
      w.once('exit', function (code) {
        resolve({ name: name, error: 'the thread exited (' + code + ')' });
      });
    });
  });
  out.threads = await Promise.all(started);
  out.finalizes = Atomics.load(new Int32Array(shared), 0);
  out.genBefore = genBefore;
  out.genAfter = pk.sharedGeneration({ modulePath: modulePath });
  process.stdout.write('PKCS11-RECONNECT ' + JSON.stringify(out) + '\n');
  log.debug('Leaving childMain().');
}

function runChild(which, scene) {
  log.debug('Entering runChild(). ' + which + ' ' + scene);
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_(?!TEST_)|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    [__filename, '--child', which, scene], {
      env: Object.assign(clean, {
        LOG_LEVEL: 'fatal',
        PR_PKCS11JS: process.env.STS_TEST_PKCS11JS ||
                     '/opt/pkcs11js/node_modules/pkcs11js',
        PR_SOFTHSM_MODULE: process.env.STS_TEST_SOFTHSM_MODULE ||
                           '/usr/lib/softhsm/libsofthsm2.so' }),
      encoding: 'utf8', timeout: 120000, cwd: ROOT });
  const line = String(result.stdout || '').split('\n').find(function (l) {
    return l.indexOf('PKCS11-RECONNECT ') === 0;
  });
  let got = null;
  try {
    got = line ? JSON.parse(line.slice('PKCS11-RECONNECT '.length)) : null;
  } catch (e) {
    log.debug('Caught in runChild(): ' + ((e && e.message) || e));
    got = null;
  }
  log.debug('Leaving runChild().');
  return { got: got, result: result };
}

// Whether this image has SoftHSM2 and the binding.
function softHsmHere() {
  log.debug('Entering softHsmHere().');
  const module = process.env.STS_TEST_SOFTHSM_MODULE ||
                 '/usr/lib/softhsm/libsofthsm2.so';
  const binding = process.env.STS_TEST_PKCS11JS ||
                  '/opt/pkcs11js/node_modules/pkcs11js';
  let util = false;
  try {
    childProcess.execFileSync('softhsm2-util', ['--version'],
                              { stdio: 'ignore' });
    util = true;
  } catch (e) {
    log.debug('Caught in softHsmHere(): ' + ((e && e.message) || e));
    util = false;
  }
  log.debug('Leaving softHsmHere().');
  return util && fs.existsSync(module) && fs.existsSync(binding);
}

// What a child that did not report left behind.
function leftBy(child) {
  log.debug('Entering leftBy().');
  log.debug('Leaving leftBy().');
  return 'exit ' + child.result.status + ', signal ' + child.result.signal +
         ' ' + String(child.result.stderr || '').slice(-1500);
}

function overlapRows(t, which, letter) {
  log.debug('Entering overlapRows(). ' + which);
  const child = runChild(which, 'overlap');
  if (!t.check(!!child.got, which + ': the process survives one thread ' +
               'initialising the module again while another has a call in it',
               leftBy(child))) {
    log.debug('Leaving overlapRows(). No report.');
    return;
  }
  const detail = JSON.stringify(child.got);
  const a = child.got.threads[0];
  const b = child.got.threads[1];
  if (which === 'fake') {
    t.check(a.startOverlaps === 0, 'O1. two threads opening a token at once ' +
            'are never both inside C_Initialize', detail);
    t.check(a.overlaps === 0 && b.overlaps === 0 && child.got.finalizes === 1,
            'O2. the module is finalized once, with no call of the other ' +
            'thread inside it: not the one that was running, not the one ' +
            'asked for meanwhile', detail);
  }
  t.check(!a.error && !b.error && a.after && b.held && b.late &&
          a.moved === 1 && b.moved === 1, letter + '3. the call that was in ' +
          'the module answers, and the ones that met the recovery waited for ' +
          'it: none is refused', detail);
  log.debug('Leaving overlapRows().');
}

function hungRows(t) {
  log.debug('Entering hungRows().');
  const child = runChild('fake', 'hung');
  const a = child.got ? child.got.threads[0] : {};
  t.check(!!child.got && !a.error && a.after && a.moved === 1, 'O4. a call ' +
          'the module never answers does not hold the recovery for ever: ' +
          'after the bound the module is initialised again and signs',
          child.got ? JSON.stringify(child.got) : leftBy(child));
  log.debug('Leaving hungRows().');
}

function lateRows(t) {
  log.debug('Entering lateRows().');
  const child = runChild('fake', 'late');
  if (!t.check(!!child.got, 'fake: the late-hold child reported',
               leftBy(child))) {
    log.debug('Leaving lateRows(). No report.');
    return;
  }
  const g = child.got;
  const detail = JSON.stringify(g);
  t.check(g.taken === 1 && g.countedOut === 0 && g.afterLate === 1, 'L1. a ' +
          'hold given back after it was counted out takes nothing off the ' +
          'one taken since', detail);
  t.check(g.afterOwn === 0, 'L2. a hold that counts is given back, and only ' +
          'once', detail);
  t.check(g.exitTaken === 1 && g.exitAfter === 1, 'L3. nor does the exit of ' +
          'a thread whose hold was counted out', detail);
  t.check(g.ownTaken === 1 && g.ownAfter === 0, 'L4. the exit of a thread ' +
          'whose hold still counts gives it back', detail);
  t.check(g.queued === 1 && g.handedHolds === 1, 'L5. a session whose hold ' +
          'was counted out is not handed on: the call that waited for it is ' +
          'counted while it is in the module', detail);
  t.check(g.beforeStart === 1 && g.insideAtStart === 0, 'L6. a thread that ' +
          'starts waits for the calls of the others before its first ' +
          'C_Initialize', detail);
  t.check(JSON.stringify(g.door) === '["STS-KEYS-0216","STS-KEYS-0215"]' &&
          g.doorHolds === 0 && g.doorAfter === 'made', 'L7. operations that ' +
          'wait for another thread\'s recovery are bounded in number and ' +
          'time as the ones that wait for a session are, and leave no hold ' +
          'behind', detail);
  log.debug('Leaving lateRows().');
}

function oneThreadRows(t) {
  log.debug('Entering oneThreadRows().');
  const child = runChild('fake', 'one');
  if (!t.check(!!child.got, 'fake: the one-thread child reported',
               leftBy(child))) {
    log.debug('Leaving oneThreadRows(). No report.');
    return;
  }
  const g = child.got;
  t.check(g['slot-twice'].verifies === true, 'G1. a slot the module does ' +
          'not know when the mechanisms are read is found again and the ' +
          'generation goes on', JSON.stringify(g['slot-twice']));
  t.check(g['slot-always'].code === 'STS-KEYS-0204' &&
          /could not be read/.test(g['slot-always'].error) &&
          g['slot-always'].generations === 0, 'G2. one it never knows is ' +
          'refused, and as a list that could not be read',
          JSON.stringify(g['slot-always']));
  t.check(g['lost-after'].verifies === true &&
          g['lost-after'].generations === 1 && g['lost-after'].objects === 2,
          'G3. a device lost after the pair was made: the second try takes ' +
          'that pair, and one pair is on the token',
          JSON.stringify(g['lost-after']));
  t.check(g['lost-before'].verifies === true &&
          g['lost-before'].generations === 2 &&
          g['lost-before'].objects === 2, 'G4. a device lost before it was ' +
          'made: the second try makes it, once',
          JSON.stringify(g['lost-before']));
  log.debug('Leaving oneThreadRows().');
}

function run(t) {
  log.debug('Entering run().');
  const fake = runChild('fake', 'outage');
  const f = fake.got;
  if (t.check(!!f, 'fake: the child process reported its findings',
              'exit ' + fake.result.status + ' ' +
              String(fake.result.stderr || '').slice(-1500))) {
    const detail = JSON.stringify(f);
    const a = f.threads[0] || {};
    const b = f.threads[1] || {};
    t.check(f.finalizes === 1, 'R1. two threads meeting an outage at the ' +
            'same moment finalize the module ONCE, not once each', detail);
    t.check(!a.error && !b.error && a.verifies && b.verifies,
            'R2. both callers get the reconnected result: each signature ' +
            'after the outage is made and verifies, neither is refused',
            detail);
    t.check(f.genAfter === f.genBefore + 1 && a.gen === f.genAfter &&
            b.gen === f.genAfter, 'R3. the process\'s generation of the ' +
            'module moved by exactly one, and both threads and the main ' +
            'thread read it from the same shared table', detail);
    t.check(a.epochMoved === 1 && b.epochMoved === 1,
            'R4. the thread that waited took the other\'s re-initialisation ' +
            'in: each thread\'s epoch moved once', detail);
  }
  overlapRows(t, 'fake', 'O');
  hungRows(t);
  lateRows(t);
  oneThreadRows(t);
  if (softHsmHere()) {
    overlapRows(t, 'softhsm', 'S');
    const soft = runChild('softhsm', 'outage');
    const s = soft.got;
    if (t.check(!!s, 'softhsm: the child process reported its findings',
                'exit ' + soft.result.status + ' ' +
                String(soft.result.stderr || '').slice(-1500))) {
      const a = s.threads[0] || {};
      const b = s.threads[1] || {};
      t.check(s.genAfter === s.genBefore + 1 && !a.error && !b.error &&
              a.verifies && b.verifies, 'S1. (SoftHSM2) two threads ' +
              'recovering from one outage at once initialise the module ' +
              'again ONCE, and both sign after it', JSON.stringify(s));
    }
  } else {
    t.check(true, 'SKIPPED, NOT PASSED: no SoftHSM2 here, so the reconnect ' +
                  'was held only to the fake module');
  }
  log.debug('Leaving run().');
}

if (!workerThreads.isMainThread && workerThreads.workerData &&
    workerThreads.workerData.pkcs11Reconnect) {
  ({ outage: workerMain, exit: lateExitMain }[
    workerThreads.workerData.scene] || overlapMain)().catch(function (e) {
    log.debug('Caught in the worker: ' + ((e && e.message) || e));
    workerThreads.parentPort.postMessage({ error: String((e && e.stack) ||
                                                          e) });
  });
} else if (require.main === module && process.argv[2] === '--child') {
  childMain(process.argv[3], process.argv[4]).then(function () {
    process.exit(0);
  }, function (e) {
    log.debug('Caught in the child: ' + ((e && e.message) || e));
    process.stdout.write('PKCS11-RECONNECT-FAILED ' +
                         String((e && e.stack) || e) + '\n');
    process.exit(1);
  });
}

module.exports = {
  name: 'pkcs11_reconnect',
  describe: 'an HSM reconnect is single-flight per process: two worker ' +
            'threads meeting one outage at once re-initialise the PKCS#11 ' +
            'module once, and both get the reconnected result — against a ' +
            'fake module and SoftHSM2',
  run: run
};
