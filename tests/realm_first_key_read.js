// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: realm_first_key_read.js
//
// ===========================================================================
// THE FIRST TIME A NEW REALM'S KEYS ARE NEEDED (#3251).
//
// Two things stopped somebody else. The create of a product realm gives its
// administrator a password, and the event of that was signed in the new realm
// with keys made on the event loop: the middleware had prepared the keys of
// the realm that was ASKED. And the first reader of a realm's JWKS waited for
// a certificate of each next key, longer than a client gives an answer.
//
//   A  a product realm is created with no key pair made on the event loop,
//      and its keys are there; CONTROL: a set that a read makes does it there
//   B  several signers at once in a new realm that nobody prepared: no pair on
//      the loop, one key set, signatures of its key
//   C  with every certification held back, the JWKS's key list is answered,
//      with the current and the next key of each post-quantum algorithm
//   D  and a signature whose use case asks for its certificate waits for it,
//      and carries it
//   E  the two hourly jobs that read a realm's key set make none, on the loop
//      or off it, and take the realm once it has one
//
// In a CHILD: the whole stack, with its certificate authority started.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'realm_first_key_read',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Shipped as source with `node -e`, so everything it needs is required inside.
function childMain() {
  const ROOT_DIR = process.env.RFK_ROOT;
  const OUT = process.env.RFK_OUT;
  const fs = require('fs');
  const nodeCrypto = require('crypto');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function sleep(ms) {
    return new Promise(function (r) { setTimeout(r, ms); });
  }
  async function until(fn) {
    for (let i = 0; i < 600 && !fn(); i++) {
      await sleep(100);
    }
    return !!fn();
  }
  // Every pair made on this thread, and who asked.
  const onLoop = [];
  const real = nodeCrypto.generateKeyPairSync;
  nodeCrypto.generateKeyPairSync = function (type) {
    onLoop.push(type + String(new Error().stack).split('\n').slice(2, 7)
      .join(' <'));
    return real.apply(this, arguments);
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    await require(ROOT_DIR + '/common/service_state').start();
    const realms = require(ROOT_DIR + '/common/realms');
    const helpers = require(ROOT_DIR + '/common/helpers');
    const pki = require(ROOT_DIR + '/common/pki');
    const actions = require(ROOT_DIR + '/admin-core/admin_actions');
    const held = function (id) {
      const all = helpers.stsKeysFor.existing();
      return !!(all && all.has(id));
    };

    // ---- A. a product realm is created ------------------------------------
    onLoop.length = 0;
    const made = await actions.realmsAction({ action: 'create', id: 'rfk-a',
      name: 'rfk-a', overrides: { 'global.mode': 'product' } });
    note(made && made.ok && made.password, 'A1. a product realm is created, ' +
         'and its administrator given a password',
         JSON.stringify(made && made.errors));
    note(await until(function () { return held('rfk-a'); }),
         'A2. its keys are made with nobody asking the realm for anything');
    note(onLoop.length === 0, 'A3. and no key pair of it on the event loop',
         onLoop.length + ': ' + onLoop.slice(0, 2).join(' | '));
    realms.create({ id: 'rfk-ctl', name: 'rfk-ctl' });
    onLoop.length = 0;
    helpers.stsKeysFor.of('rfk-ctl');
    note(onLoop.length >= 10, 'A4. CONTROL: a set that a read makes has its ' +
         'pairs made there', String(onLoop.length));

    // ---- B. several signers at once ---------------------------------------
    realms.create({ id: 'rfk-b', name: 'rfk-b' });
    onLoop.length = 0;
    const signed = await realms.run(realms.get('rfk-b'), function () {
      return Promise.all([
        helpers.signJwtAsync({ typ: 'one' }, null, {}),
        helpers.signJwtAsAsync({ n: 2 }, 'ES256', '', {}),
        helpers.signJwtAsAsync({ n: 3 }, 'RS256', '', {}),
        helpers.signingKeyForAsync('RS256')]);
    });
    const set = helpers.stsKeysFor.of('rfk-b');
    const kidOf = function (jws) {
      return JSON.parse(Buffer.from(jws.split('.')[0], 'base64url')).kid;
    };
    note(onLoop.length === 0, 'B1. four signers at once in a new realm make ' +
         'no pair on the loop', onLoop.length + ': ' + onLoop[0]);
    note(kidOf(signed[0]) === set.kid && kidOf(signed[2]) === set.kid &&
         signed[3].kid === set.kid && set.extraKeys.some(function (one) {
      return one.publicJwk.kid === kidOf(signed[1]);
    }), 'B2. and all sign with the keys of one set',
         [kidOf(signed[0]), kidOf(signed[1]), kidOf(signed[2]), set.kid]
           .join());

    // ---- C. the first reader, while nothing can be certified --------------
    const opened = [];
    let release = null;
    const gate = new Promise(function (resolve) { release = resolve; });
    ['certifyKeySetWhenBranched', 'certifyPqKeys'].forEach(function (name) {
      const own = pki[name];
      pki[name] = function () {
        const given = arguments;
        opened.push(name);
        return gate.then(function () { return own.apply(pki, given); });
      };
    });
    realms.create({ id: 'rfk-c', name: 'rfk-c' });
    // Its branch first, and the realm's own watcher finding no keys to
    // certify: that one asks for certificates past the two held here.
    await pki.ensureScope('rfk-c');
    await sleep(100);
    await helpers.prepareKeySet('rfk-c', { awaitCertificate: false });
    const read = realms.run(realms.get('rfk-c'), function () {
      return helpers.allSigningKeysAsync();
    });
    const list = await Promise.race([read, sleep(90000).then(function () {
      return null;
    })]);
    note(list && opened.length > 0 && !pki.certificateFor('rfk-c', 'jose',
      'RS256'), 'C1. the key list is answered while no certificate can be ' +
         'issued', list ? opened.join() : 'no answer');
    const now = helpers.stsKeysFor.of('rfk-c');
    const next = ((now.generations || {}).standby || []).filter(
      function (one) { return one.role === 'next'; });
    const pq = (list || []).filter(function (one) {
      return one.publicJwk && one.publicJwk.kty === 'AKP';
    });
    note(pq.length > 0 && pq.every(function (one) {
      return next.some(function (row) {
        return row.alg === one.alg;
      });
    }), 'C2. with the current and the next key of each post-quantum ' +
         'algorithm', pq.length + ' current, next: ' +
         next.map(function (one) { return one.unit; }).join());

    // ---- D. and a signature that carries its certificate ------------------
    const alg = pq.length ? pq[0].alg : 'ML-DSA-44';
    let landed = false;
    const signing = realms.run(realms.get('rfk-c'), function () {
      return helpers.signJwtAsAsync({ n: 1 }, alg, '',
                                    { certificateHeader: 'vci-credential' });
    }).then(function (jws) {
      landed = true;
      return jws;
    });
    await sleep(500);
    const early = landed;
    release();
    const header = JSON.parse(Buffer.from((await signing).split('.')[0],
                                          'base64url'));
    note(!early && Array.isArray(header.x5c) && header.x5c.length >= 2,
         'D1. a signature whose use case asks for the certificate waits for ' +
         'it and carries it', 'early=' + early + ' ' +
         Object.keys(header).join());

    // ---- E. the jobs that come by before the realm has keys ---------------
    const renewal = require(ROOT_DIR + '/common/key_renewal');
    realms.create({ id: 'rfk-e', name: 'rfk-e' });
    onLoop.length = 0;
    const early1 = await renewal.rotateCredentialSignersDue('rfk-e');
    const early2 = await renewal.rotateEncryptionKeysDue('rfk-e');
    note(!held('rfk-e') && onLoop.length === 0 &&
         !early1.rotated.length && !early2.rotated.length,
         'E1. neither key renewal job makes a new realm its first keys',
         onLoop.length + ' ' + early1.summary + ', ' + early2.summary);
    await helpers.prepareKeySet('rfk-e', { awaitCertificate: false });
    const later1 = await renewal.rotateCredentialSignersDue('rfk-e');
    const later2 = await renewal.rotateEncryptionKeysDue('rfk-e');
    note(later1.summary !== early1.summary && later2.summary !==
         early2.summary, 'E2. and each takes the realm once it has them',
         later1.summary + ', ' + later2.summary);
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: (e && e.stack) || String(e) });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(1);
  });
}

async function run(t) {
  log.debug('Entering run().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rfk-'));
  const out = path.join(dir, 'out.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', RFK_ROOT: ROOT,
                                  RFK_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    // The child died before it wrote one, which the check below reports.
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  fs.rmSync(dir, { recursive: true, force: true });
  if (t.check(Array.isArray(findings), 'the child reported its findings',
              'exit ' + result.status + ' ' +
              String(result.stderr || '').slice(-800))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'realm_first_key_read',
  describe: 'the first need of a new realm\'s keys (#3251): none made on the ' +
    'event loop, a key list that waits for no certificate, a signature that ' +
    'does',
  run: run
};
