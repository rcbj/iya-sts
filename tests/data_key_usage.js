// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: data_key_usage.js
//
// ===========================================================================
// ENCRYPTIONS PER DATA KEY (ASVS 5.0.0 11.3.4, #2321): every encryption under
// a stored AES-GCM data key counted against `keys.dataKeyMaxEncryptions`, in
// blocks each process reserves in the key's own data-key row under the row's
// lock, and the key rotated before the bound.
//
// In CHILD PROCESSES, because the keystore's state is the process's, over a
// store kept in a FILE with a lock file standing for the row lock, so that
// two real processes can share it. A tiny bound (640) and block (10).
//
//   A. a new key's first block is its creator's; a seal takes one; a block is
//      asked for at half a block left and lands as `reserved` in the row;
//      `reserveEncryptions()` holds a count;
//   B. FAIL CLOSED: with the store refusing, a process seals what it holds
//      and its advance and no more (`sealWasRefused()`), and the reservation
//      that lands afterwards charges the advance;
//   C. ROTATION AT THE THRESHOLD: a reservation passing three quarters of the
//      bound asks for `keys.data-key-usage-rotate` once; `usageDue()` names
//      the key; the job rotates it; the successor seals after its lead; the
//      old ciphertext still opens;
//   D. THE BOUND: a key seals exactly its bound and is then refused;
//   E. THE CONSOLE AND THE API: `/admin-api/encryption`'s view carries each
//      key's encryptions and bound, and the lifecycle the bound, the block
//      and the mark; the console's table draws the column;
//   F. TWO PROCESSES SHARING ONE STORE: both seal under one key until
//      refused; together they never pass the bound by more than their two
//      advances, and the stored total is at least what both sealed;
//   G. A DERIVED KEY (no store): counted in the process, its share used, a
//      successor of the process's own with a five-part id, both opening.
//   H. A CRASH BEFORE THE RESERVATION LANDS: a process that adopted the
//      key seals its advance with the store refusing and exits; it sealed
//      at most the advance, and the stored total does not include them.
//   I. A BURST OF CLAIMS (#3293): a process that adopted the key, with no
//      block of its own, is asked to record thirty assertions at once, four
//      values each: every claim waits for the reservation and is recorded.
//      With the store refusing, the claims past the advance are refused and
//      nothing of them is recorded.
//   J. THE KEY BEFORE WHAT IT SEALS (#3344): with the store refusing the row
//      of a new key, `settleDeks()` rejects (STS-KEYS-0301), at every wait
//      until the row lands; a failed RESERVATION under a stored key rejects
//      nothing;
//      once the store takes the row again the wait passes, and a process
//      started afterwards opens the value.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'data_key_usage',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.DU_ROOT;
  const OUT = process.env.DU_OUT;
  const DIR = process.env.DU_DIR;
  const MODE = process.env.DU_MODE;
  const fs = require('fs');
  const nodeCrypto = require('crypto');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function sleep(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }
  // THE STORE: one JSON file of key rows, merged under a lock file, which is
  // what `FOR UPDATE` is to two processes.
  function fileStore(file) {
    const lockFile = file + '.lock';
    const pause = new Int32Array(new SharedArrayBuffer(4));
    let failing = false;
    function lock() {
      for (;;) {
        try {
          fs.closeSync(fs.openSync(lockFile, 'wx'));
          return;
        } catch (e) {
          if (e.code !== 'EEXIST') {
            throw e;
          }
          Atomics.wait(pause, 0, 0, 2);
        }
      }
    }
    function read() {
      try {
        return JSON.parse(fs.readFileSync(file, 'utf8'));
      } catch {
        // Not JSON: the fallback below is what is read.
        return {};
      }
    }
    function write(o) {
      fs.writeFileSync(file + '.tmp' + process.pid, JSON.stringify(o));
      fs.renameSync(file + '.tmp' + process.pid, file);
    }
    function under(fn) {
      lock();
      try {
        return fn();
      } finally {
        fs.unlinkSync(lockFile);
      }
    }
    return {
      setFailing: function (v) { failing = v; },
      // A refusal of some rows only.
      refuse: null,
      row: function (k) { return read()[k] || null; },
      all: read,
      loadKeys: function () {
        const o = read();
        return Promise.resolve(Object.keys(o).map(function (k) {
          return { realm: k, material: o[k] };
        }));
      },
      loadKey: function (k) {
        const o = read();
        return Promise.resolve(Object.prototype.hasOwnProperty.call(o, k)
          ? { realm: k, material: o[k] } : null);
      },
      saveKeys: function (k, t) {
        if (failing || (this.refuse && this.refuse(k))) {
          return Promise.reject(new Error('the store is down'));
        }
        under(function () {
          const o = read();
          o[k] = t;
          write(o);
        });
        return Promise.resolve();
      },
      deleteKeys: function (k) {
        under(function () {
          const o = read();
          delete o[k];
          write(o);
        });
        return Promise.resolve();
      },
      mergeKeys: function (k, text, merge) {
        const refused = this.refuse && this.refuse(k);
        return Promise.resolve().then(function () {
          if (failing || refused) {
            throw new Error('the store is down');
          }
          return under(function () {
            const o = read();
            const cur = Object.prototype.hasOwnProperty.call(o, k) ? o[k]
                                                                   : null;
            const next = cur === null ? text : merge(cur);
            if (next !== null && next !== undefined) {
              o[k] = next;
              write(o);
            }
            return { material: o[k], merged: cur !== null };
          });
        });
      }
    };
  }
  function reservedIn(store, id) {
    const row = JSON.parse(store.row('dek:service:default') || '{"deks":[]}');
    const one = row.deks.find(function (d) { return d.id === id; });
    return one ? Number(one.reserved) || 0 : -1;
  }

  if (MODE !== 'derived') {
    process.env.STS_KEYS_SOURCE = 'persisted';
    process.env.STS_KEYS_KEK_PROVIDER = 'file';
    process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
    process.env.STS_KEYS_KEK_FILE = DIR + '/kek';
  }
  process.env.STS_KEYS_DATA_KEY_ACTIVATION_LEAD_SECONDS = '1';
  process.env.STS_KEYS_DATA_KEY_MAX_ENCRYPTIONS = '640';
  process.env.STS_KEYS_DATA_KEY_ENCRYPTION_BLOCK = '10';

  (async function () {
    const keystore = require(ROOT + '/common/keystore');
    const stsCrypto = require(ROOT + '/common/crypto');
    const idOf = function (v) { return stsCrypto.dekIdOf(v); };
    const seal = function (text, cls) {
      return keystore.seal(text, cls || 'minted-rows', undefined,
                           { realm: '' });
    };

    if (MODE === 'derived') {
      // ------------------------------------------------------------- G
      keystore.useEphemeralKek(nodeCrypto.randomBytes(32).toString('hex'));
      note(!keystore.deksStored(), 'G0. with no store data keys are derived');
      const first = seal('g-0');
      let made = 1;
      let last = first;
      while (made < 400 && idOf(last) === idOf(first)) {
        last = seal('g-' + made);
        made += 1;
      }
      const rows = keystore.dataKeys();
      const shared = rows.find(function (r) { return r.id === idOf(first); });
      note(shared && shared.encryptions === 320 &&
           shared.maxEncryptions === 320 && made === 321,
           'G1. the shared derived key seals its share (the bound over the ' +
           'front and its one worker) and no more',
           JSON.stringify({ made: made, row: shared }));
      const context = Buffer.from(idOf(last).slice(2), 'base64url')
        .toString('utf8').split('|');
      note(idOf(last) !== idOf(first) && context.length === 5 &&
           context[3] === '1' && /^[0-9a-f]{12}$/.test(context[4]),
           'G2. the next is a successor of this process\'s own: a ' +
           'generation and a tag in its id', context.join('|'));
      note(keystore.open(first, 'minted-rows') === 'g-0' &&
           keystore.open(last, 'minted-rows') === 'g-' + (made - 1),
           'G3. both keys open what they sealed');
      return;
    }

    const store = fileStore(DIR + '/store.json');
    keystore.setStore(store);
    await keystore.start();

    if (MODE === 'unstored') {
      // ------------------------------------------------------------- J
      const errorCodes = require(ROOT + '/common/error_codes');
      const settled = function () {
        return keystore.settleDeks().then(function () {
          return '';
        }, function (e) {
          return errorCodes.codeOf(e) || e.message;
        });
      };
      const stored = function (id) {
        return (store.row('dek:service:default') || '').indexOf(id) >= 0;
      };
      store.refuse = function (k) { return k.indexOf('dek:') === 0; };
      const value = seal('j-0');
      const id = idOf(value);
      const first = await settled();
      const second = await settled();
      note(first === 'STS-KEYS-0301' && second === 'STS-KEYS-0301' &&
           !stored(id), 'J1. a new key whose row the store refuses fails ' +
           'every wait for it, so nothing sealed under it is written',
           JSON.stringify([first, second, stored(id)]));
      note(keystore.failing(), 'J2. and its row waits for a retry');
      // A REAL WRITER: the audit log keeps its events, and writes them once
      // the key is stored.
      const auditStore = require(ROOT + '/persistence/audit_store');
      require(ROOT + '/persistence/persistence_minted').enabled =
        function () { return true; };
      const inserted = [];
      auditStore.setDriver({ auditInsert: function (rows) {
        rows.forEach(function (row) { inserted.push(row); });
        return Promise.resolve(rows.length);
      } });
      auditStore.append('default', { origin: 'j', seq: 1, at: Date.now(),
                                     action: 'j.event' });
      const none = await auditStore.flush();
      const before = inserted.length;
      store.refuse = null;
      const wrote = await auditStore.flush();
      note(none === 0 && before === 0 && wrote === 1 &&
           inserted.length === 1 &&
           (Object.values(store.all()).join('') || '')
             .indexOf(idOf(inserted[0].body)) >= 0 &&
           keystore.open(inserted[0].body, auditStore.LABEL).indexOf(
             'j.event') > 0,
           'J2b. the audit log holds an event back while its key is not ' +
           'stored, and writes it once the key is',
           JSON.stringify([none, before, wrote, inserted.length]));
      auditStore.setDriver(null);
      const third = await settled();
      note(third === '' && stored(id),
           'J3. the next wait writes the key\'s row first, and passes',
           JSON.stringify([third, stored(id)]));
      // A reservation under the key, which is stored now.
      store.setFailing(true);
      let made = 0;
      while (made < 200 && seal('j-r-' + made) !== null) {
        made += 1;
      }
      const reserving = await settled();
      note(made < 200 && reserving === '',
           'J4. a reservation the store refuses, under a key it holds, ' +
           'fails no wait', JSON.stringify([made, reserving]));
      const outage = keystore.reservationOutage();
      note(!!outage && outage.failures > 0 && !!outage.why,
           'J4a. and is recorded as an outage', JSON.stringify(outage));
      store.setFailing(false);
      await keystore.settleDeks();
      note(keystore.reservationOutage() === null,
           'J4b. which is over once the store takes the row');
      fs.writeFileSync(DIR + '/value', value);
      return;
    }

    if (MODE === 'open-stored') {
      note(keystore.open(fs.readFileSync(DIR + '/value', 'utf8'),
                         'minted-rows') === 'j-0',
           'J5. a process started afterwards opens the value');
      return;
    }

    if (MODE === 'create-claims') {
      note(keystore.seal('i', 'used-assertion', undefined, { realm: '' }) !==
           null, 'I0. another process made the key');
      await keystore.settleAll();
      return;
    }

    if (MODE === 'burst') {
      // ------------------------------------------------------------- I
      const used = require(ROOT + '/common/used_assertions');
      const rows = [];
      used.ensurePurgeJob({ register: function () {},
                            job: function () { return true; } });
      await used.setStore({
        claimUsedAssertion: function (row) {
          rows.push(row);
          return Promise.resolve({ claimed: true, live: rows.length });
        },
        settleUsedAssertion: function () { return Promise.resolve(true); },
        listUsedAssertions: function () { return Promise.resolve([]); },
        purgeUsedAssertions: function () { return Promise.resolve(0); },
        removeUsedAssertions: function () { return Promise.resolve(0); }
      }, 'postgres');
      const burst = function (name) {
        return Promise.all(Array.from({ length: 30 }, function (_, i) {
          return used.claim({ format: 'jwt', use: 'client-authentication',
            issuer: 'gateway', identifier: name + i, clientId: 'gateway',
            subject: 'gateway', expiresAt: Date.now() + 120000 });
        }));
      };
      const answers = await burst('one-');
      const good = answers.filter(function (a) { return a.ok; }).length;
      note(good === 30 && rows.length === 30,
           'I1. thirty claims at once are all recorded, by a process that ' +
           'held no block', good + ' accepted, ' + rows.length + ' recorded');
      note(rows.every(function (row) {
        return ['issuer', 'identifier', 'clientId', 'subject'].every(
          function (field) { return !!stsCrypto.dekIdOf(row[field]); });
      }), 'I2. each with its four values sealed');
      store.setFailing(true);
      rows.length = 0;
      let refused = 0;
      for (let i = 0; i < 10 && !refused; i++) {
        const later = await burst('down-' + i + '-');
        const no = later.filter(function (a) { return !a.ok; });
        refused = no.length;
        note(no.every(function (a) { return a.reason === 'store'; }) &&
             rows.length === (i + 1) * 30 - refused,
             'I3. with the store down, what is not accepted is not recorded',
             refused + ' refused, ' + rows.length + ' recorded');
      }
      note(refused > 0, 'I4. and past what is held, claims are refused',
           refused);
      store.setFailing(false);
      return;
    }

    if (MODE === 'create') {
      fs.writeFileSync(DIR + '/first', idOf(seal('created')));
      await keystore.settleAll();
      return;
    }

    if (MODE === 'crash') {
      // ------------------------------------------------------------- H
      // A process that adopted the key holds no block; with the store
      // refusing, it seals its advance and then refuses, and EXITS before
      // any reservation lands: the "crash" whose encryptions go uncounted.
      store.setFailing(true);
      let made = 0;
      for (let i = 0; i < 200; i++) {
        if (seal('h-' + i) === null) {
          note(keystore.sealWasRefused(),
               'H0. the crashing process was refused after its advance');
          break;
        }
        made += 1;
      }
      fs.writeFileSync(OUT + '.made', String(made));
      return;
    }

    if (MODE === 'proc') {
      // ------------------------------------------------------------- F
      const id = fs.readFileSync(DIR + '/first', 'utf8');
      // F is about two processes sealing AT ONCE, so neither starts until
      // both have loaded the stack. Without this barrier the first to
      // finish loading could spend the whole bound before the second
      // sealed once, and F1 failed "0 and 630" on a CI runner with nothing
      // wrong in the key store.
      fs.writeFileSync(DIR + '/ready-' + process.pid, '');
      for (let w = 0; w < 1200; w++) {
        const ready = fs.readdirSync(DIR).filter(function (name) {
          return name.indexOf('ready-') === 0;
        });
        if (ready.length >= 2) {
          break;
        }
        await sleep(50);
      }
      let made = 0;
      let refusedAt = -1;
      for (let i = 0; i < 1200 && refusedAt < 0; i++) {
        const v = seal('p' + process.pid + '-' + i);
        if (v === null) {
          if (!keystore.sealWasRefused()) {
            note(false, 'a seal failed for another reason');
            break;
          }
          // Refused: wait for a reservation and try again, until the
          // bound itself refuses.
          const before = made;
          await keystore.settleDeks();
          await sleep(5);
          const again = seal('p' + process.pid + '-again-' + i);
          if (again === null) {
            refusedAt = before;
          } else {
            made += 1;
          }
          continue;
        }
        if (idOf(v) !== id) {
          note(false, 'a value was sealed under another key', idOf(v));
          break;
        }
        made += 1;
        if (i % 7 === 0) {
          await sleep(1);
        }
      }
      fs.writeFileSync(OUT + '.made', String(made));
      note(refusedAt >= 0, 'F0. process ' + process.pid + ' was refused ' +
           'once the bound was reached', 'made ' + made);
      await keystore.settleAll();
      return;
    }

    // MODE main: A to E.
    const rotation = require(ROOT + '/common/data_key_rotation');
    const asked = [];
    rotation.requestUsageRotation = function (key) {
      asked.push(key);
      return { ok: true, runId: 'm-test' };
    };
    const audited = [];
    function job() {
      const deps = rotation.DataKeyRotation.defaultDeps();
      deps.audit = function () {
        return { record: function (row) { audited.push(row); } };
      };
      return new rotation.DataKeyRotation(deps);
    }
    function rowOf(id) {
      return keystore.dataKeys().find(function (r) { return r.id === id; });
    }

    // --------------------------------------------------------------- A
    const v0 = seal('a-0');
    const id = idOf(v0);
    let made = 1;
    note(rowOf(id) && rowOf(id).encryptions === 10 &&
         rowOf(id).maxEncryptions === 640,
         'A1. a new key\'s first block (10) is its creator\'s, the bound 640',
         JSON.stringify(rowOf(id)));
    for (let i = 1; i < 6; i++) {
      seal('a-' + i);
      made += 1;
    }
    await keystore.settleDeks();
    note(reservedIn(store, id) === 20 && rowOf(id).encryptions === 20,
         'A2. at half a block left a second block is reserved in the row',
         reservedIn(store, id));
    const held = await keystore.reserveEncryptions('minted-rows', undefined,
                                                   { realm: '', count: 35 });
    note(held && held.lease >= 35 && held.reserved === reservedIn(store, id),
         'A3. reserveEncryptions() holds the count asked for, from the row',
         JSON.stringify(held));

    // --------------------------------------------------------------- B
    store.setFailing(true);
    let sealed = 0;
    let refused = false;
    for (let i = 0; i < 200; i++) {
      if (seal('b-' + i) === null) {
        refused = keystore.sealWasRefused();
        break;
      }
      sealed += 1;
    }
    await keystore.settleDeks();
    made += sealed;
    note(refused && sealed === held.lease + 10,
         'B1. with the store down, a process seals what it holds and its ' +
         'advance (10) and then refuses', sealed + ' sealed of ' +
         held.lease + ' held');
    note(seal('b-still') === null && keystore.sealWasRefused(),
         'B2. and goes on refusing while the store cannot be asked');
    const beforeUp = reservedIn(store, id);
    store.setFailing(false);
    await keystore.settleDeks();
    await keystore.reserveEncryptions('minted-rows', undefined,
                                      { realm: '' });
    const up = seal('b-up');
    made += up ? 1 : 0;
    note(up !== null && idOf(up) === id,
         'B3. once the store answers, sealing resumes');
    note(reservedIn(store, id) >= beforeUp + 20 &&
         reservedIn(store, id) >= made,
         'B4. the reservation charged the advance: what is reserved is at ' +
         'least what was sealed', reservedIn(store, id) + ' >= ' + made);

    // --------------------------------------------------------------- C
    note(asked.length === 0, 'C0. no rotation is asked below the mark');
    await keystore.reserveEncryptions('minted-rows', undefined,
                                      { realm: '', count: 470 });
    note(reservedIn(store, id) >= 480 && asked.length === 1 &&
         asked[0].id === id && asked[0].bound === 640,
         'C1. a reservation passing three quarters of the bound asks for ' +
         'the usage rotation once', JSON.stringify(asked));
    note(keystore.usageDue().some(function (d) { return d.id === id; }),
         'C2. usageDue() names the key');
    const run = job().rotateUsageDue({ trigger: 'test' });
    note(run.rotated === 1 && keystore.usageDue().length === 0,
         'C3. keys.data-key-usage-rotate gives it a successor',
         JSON.stringify(run));
    note(audited.some(function (r) {
      return r.action === 'keys.data-key-rotate' &&
        r.detail && r.detail.reason === 'usage';
    }), 'C4. the rotation is audited with the reason "usage"');
    await keystore.reserveEncryptions('minted-rows', undefined,
                                      { realm: '' });
    note(asked.length === 1, 'C5. a later reservation does not ask again');
    const during = seal('c-during');
    note(during && idOf(during) === id,
         'C6. within its lead the successor seals nothing');
    await sleep(1200);
    const after = seal('c-after');
    note(after && idOf(after) !== id &&
         keystore.open(v0, 'minted-rows') === 'a-0',
         'C7. after its lead the successor seals, and the old key still ' +
         'opens what it sealed', after && idOf(after));

    // --------------------------------------------------------------- D
    const d0 = seal('d-0', 'bound-test');
    const did = idOf(d0);
    await keystore.reserveEncryptions('bound-test', undefined,
                                      { realm: '', count: 1000 });
    let dmade = 1;
    let drefused = false;
    for (let i = 1; i < 800; i++) {
      if (seal('d-' + i, 'bound-test') === null) {
        drefused = keystore.sealWasRefused();
        break;
      }
      dmade += 1;
    }
    note(dmade === 640 && drefused,
         'D1. a key seals exactly its bound and is then refused', dmade);
    const dRow = JSON.parse(store.row('dek:service:default')).deks
      .find(function (x) { return x.id === did; });
    note(dRow && dRow.reserved >= 640,
         'D2. the row records the bound as reserved',
         JSON.stringify(dRow && dRow.reserved));

    // --------------------------------------------------------------- E
    try {
      const encryption = require(ROOT + '/admin-ui/encryption_admin');
      const view = encryption.encryptionView({ per: 300 });
      const keys = view.dataKeys.keys;
      const mine = keys.find(function (k) { return k.id === did; });
      note(mine && mine.encryptions >= 640 && mine.maxEncryptions === 640,
           'E1. GET /admin-api/encryption carries a key\'s encryptions and ' +
           'its bound', JSON.stringify(mine));
      const life = view.dataKeys.lifecycle || {};
      note(life.maxEncryptions === 640 && life.encryptionBlock === 10 &&
           life.usageRotationAt === 480 &&
           (life.jobs || []).indexOf('keys.data-key-usage-rotate') >= 0,
           'E2. and the lifecycle the bound, the block, the mark and the job',
           JSON.stringify(life));
      const page = require(ROOT + '/admin-ui/web_encryption');
      const t = { html: function (k) { return k; },
                  text: function (k) { return k; } };
      const html = page.renderDataKeys(
        { t: t, query: { per: '300' }, write: false }, view);
      note(html.indexOf('consoleEncryption.thEncryptions') >= 0 &&
           html.indexOf('/ 640') >= 0,
           'E3. the console\'s table draws the encryptions column');
    } catch (e) {
      note(false, 'E. the console view', e && e.stack);
    }
    await keystore.settleAll();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

// Runs the child in one mode and answers its findings.
function child(dir, mode, out, wait) {
  log.debug("Entering child(). " + mode);
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const options = {
    env: Object.assign(clean, { LOG_LEVEL: 'fatal', DU_ROOT: ROOT,
                                DU_OUT: out, DU_DIR: dir, DU_MODE: mode }),
    encoding: 'utf8', timeout: 300000, cwd: ROOT
  };
  const args = ['-e', '(' + childMain.toString() + ')()'];
  if (wait) {
    const result = childProcess.spawnSync(process.execPath, args, options);
    log.debug("Leaving child(). " + result.status);
    return result;
  }
  log.debug("Leaving child(). Started.");
  return new Promise(function (resolve) {
    const p = childProcess.spawn(process.execPath, args, options);
    let stderr = '';
    p.stderr.on('data', function (chunk) {
      stderr += chunk;
    });
    p.on('exit', function (status) {
      resolve({ status: status, stderr: stderr });
    });
  });
}

// The findings a child wrote, reported; false when it wrote none.
function report(t, out, result, what) {
  log.debug("Entering report(). " + what);
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in report(): " + ((e && e.message) || e));
    findings = null;
  }
  if (t.check(Array.isArray(findings), what + ': the child process reported ' +
              'its findings', 'exit ' + result.status + ' ' +
              String(result.stderr || '').slice(-1500))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving report().");
  return Array.isArray(findings);
}

async function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-dek-usage-'));
  try {
    fs.writeFileSync(dir + '/kek', require('crypto').randomBytes(32)
      .toString('base64'), { mode: 0o600 });
    const main = path.join(dir, 'main.json');
    report(t, main, child(dir, 'main', main, true), 'A-E');

    const derived = path.join(dir, 'derived.json');
    report(t, derived, child(dir, 'derived', derived, true), 'G');

    // F: a store of its own, a key made by one process, then two at once.
    const shared = fs.mkdtempSync(path.join(dir, 'shared-'));
    fs.copyFileSync(dir + '/kek', shared + '/kek');
    const made = path.join(shared, 'create.json');
    report(t, made, child(shared, 'create', made, true), 'F create');
    const outA = path.join(shared, 'a.json');
    const outB = path.join(shared, 'b.json');
    const both = await Promise.all([child(shared, 'proc', outA, false),
                                    child(shared, 'proc', outB, false)]);
    report(t, outA, both[0], 'F process 1');
    report(t, outB, both[1], 'F process 2');
    const count = function (file) {
      try {
        return Number(fs.readFileSync(file + '.made', 'utf8')) || 0;
      } catch (e) {
        log.debug("Caught in run(): " + ((e && e.message) || e));
        return -1;
      }
    };
    const a = count(outA);
    const b = count(outB);
    const id = fs.readFileSync(shared + '/first', 'utf8');
    const row = JSON.parse(JSON.parse(fs.readFileSync(shared + '/store.json',
      'utf8'))['dek:service:default']).deks.find(function (d) {
      return d.id === id;
    });
    const total = a + b + 1;
    t.check(a > 0 && b > 0, 'F1. both processes sealed under the one key',
            a + ' and ' + b);
    t.check(total <= 640 + 2 * 10,
            'F2. together they never passed the bound by more than their ' +
            'two advances', total + ' sealed, bound 640');
    t.check(total >= 600,
            'F3. and between them used it (each reserving from the shared ' +
            'total, none lost)', total);
    t.check(row && row.reserved >= total,
            'F4. the stored total is at least what both sealed: no block ' +
            'was handed out twice', JSON.stringify(row && row.reserved) +
            ' >= ' + total);

    // H: a crash before the reservation lands loses at most the advance.
    const crashed = fs.mkdtempSync(path.join(dir, 'crash-'));
    fs.copyFileSync(dir + '/kek', crashed + '/kek');
    const crashMade = path.join(crashed, 'create.json');
    report(t, crashMade, child(crashed, 'create', crashMade, true),
           'H create');
    const storeOf = function () {
      const key = fs.readFileSync(crashed + '/first', 'utf8');
      return JSON.parse(JSON.parse(fs.readFileSync(crashed + '/store.json',
        'utf8'))['dek:service:default']).deks.find(function (d) {
        return d.id === key;
      });
    };
    const before = storeOf().reserved;
    const outH = path.join(crashed, 'h.json');
    report(t, outH, child(crashed, 'crash', outH, true), 'H crash');
    const lost = count(outH);
    t.check(lost > 0 && lost <= 10,
            'H1. a process that crashes before its reservation lands has ' +
            'sealed at most its advance (10 at this bound)', lost);
    t.check(storeOf().reserved === before,
            'H2. and those encryptions are not in the stored total: the ' +
            'uncounted loss of one crash is the advance, no more',
            before + ' then ' + storeOf().reserved);

    // I: a burst of claims in a process that adopted the key.
    const claims = fs.mkdtempSync(path.join(dir, 'claims-'));
    fs.copyFileSync(dir + '/kek', claims + '/kek');
    const claimsMade = path.join(claims, 'create.json');
    report(t, claimsMade, child(claims, 'create-claims', claimsMade, true),
           'I create');
    const outI = path.join(claims, 'i.json');
    report(t, outI, child(claims, 'burst', outI, true), 'I burst');

    // J: a new key the store refuses, then takes; and a process after it.
    const unstored = fs.mkdtempSync(path.join(dir, 'unstored-'));
    fs.copyFileSync(dir + '/kek', unstored + '/kek');
    const outJ = path.join(unstored, 'j.json');
    report(t, outJ, child(unstored, 'unstored', outJ, true), 'J');
    const outJ2 = path.join(unstored, 'j2.json');
    report(t, outJ2, child(unstored, 'open-stored', outJ2, true), 'J open');
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'data_key_usage',
  describe: 'encryptions per data key (ASVS 5.0.0 11.3.4): blocks reserved ' +
            'in the data-key row, rotation at the threshold, the bound, ' +
            'fail-closed, two processes on one store, the console view',
  run: run
};
