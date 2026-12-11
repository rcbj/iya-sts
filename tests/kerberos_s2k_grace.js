// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kerberos_s2k_grace.js
//
// ===========================================================================
// OLD-COUNT KERBEROS KEYS REFUSED AFTER A GRACE, AND GENERATED TRUST KEYS BY
// DEFAULT IN PRODUCT (#2618, rcbj's decisions 1 and 2; ASVS 5.0.0 11.4.2 and
// 11.4.4).
//
//   A. THE QUESTION (`Krb5PersonKeys.outdatedKeyRefusal()`, over a grace
//      double): an RFC 8009 key below krb5.s2kIterations is answered before
//      the grace begins and inside it, refused STS-KRB-0268 after it; a key
//      at the count, an RFC 3962 key at its 4096 and every key in
//      development are not; a person inside the grace is logged once a day,
//      not per request; the console's row says which keys are below.
//   B. THE GRACE'S START (`kerberos/krb5_s2k_grace.js`): recorded once per
//      realm, the first writer winning among concurrent starts, never
//      rewritten; not where it would not survive a restart; the days
//      setting decides when it has passed.
//   C. A PRODUCT KDC, in a child process: a person whose keys are at the
//      old 32,768 gets a ticket before the grace begins and inside it, is
//      refused KDC_ERR_KEY_EXPIRED (23) after it with an e-text telling
//      them to sign in on the web, still gets one with the RFC 3962 key,
//      and after one verified sign-in (the key derived again at 600,000)
//      gets one with the new key.
//   D. TRUST KEYS: in product a password is refused STS-KRB-0270 unless
//      krb5.allowPasswordTrustKeys is on, a side or a rotation with no
//      source is a generated key, and a trust already holding a password
//      key keeps it through an update and is still built for use; in
//      development a password is taken as before.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'kerberos_s2k_grace',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const RAISED = 600000;
const DAY_MS = 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------
// A. The question, over doubles.
// ---------------------------------------------------------------------------
function question(t) {
  log.debug("Entering question().");
  t.log.info('=== A. an old-count key, before, inside and after the ' +
             'grace ===');
  const config = require('../common/config');
  const principals = require('../kerberos/krb5_principals.js');
  const Krb5PersonKeys = require('../kerberos/krb5_person_keys')
    .Krb5PersonKeys;
  const kit = require('./tools/saml_signing_kit');
  let grace = { startedAt: '', days: 90, endsAt: '', passed: false };
  const lines = [];
  const realLog = Krb5PersonKeys.defaultDeps().log;
  const logDouble = {
    debug: function debug() {
      return false;
    },
    info: function info(text) {
      lines.push(String(text));
    },
    warn: function warn(text) {
      realLog.warn(text);
    },
    error: function error(text) {
      realLog.error(text);
    }
  };
  const productPrincipals = Object.create(principals);
  Object.defineProperty(productPrincipals, 'seedsDemoPrincipals',
                        { value: false });
  const keys = new Krb5PersonKeys(Object.assign(
    {}, Krb5PersonKeys.defaultDeps(), {
      log: logDouble,
      principals: productPrincipals,
      cluster: function cluster() {
        log.debug("Entering cluster().");
        log.debug("Leaving cluster().");
        return { mode: function mode() {
          return 'off';
        } };
      },
      s2kGrace: function s2kGrace() {
        log.debug("Entering s2kGrace().");
        log.debug("Leaving s2kGrace().");
        return { state: function state() {
          return grace;
        } };
      }
    }));
  const ask = function (modeName, etype, had) {
    log.debug("Entering ask().");
    log.debug("Leaving ask().");
    return kit.withSettings(config, { 'global.mode': modeName }, function () {
      return keys.outdatedKeyRefusal('kgalice', etype, had);
    });
  };
  t.check(ask('product', 20, 32768) === null,
          'A1. before the grace begins an old-count key is answered');
  grace = { startedAt: '2026-12-10T00:00:00.000Z', days: 90,
            endsAt: '2027-03-10T00:00:00.000Z', passed: false };
  const inside = [ask('product', 20, 32768), ask('product', 19, null),
                  ask('product', 20, 32768)];
  t.check(inside.every(function (one) {
    return one === null;
  }), 'A2. inside the grace it is answered');
  const graceLines = function () {
    return lines.filter(function (line) {
      return /derived below krb5\.s2kIterations/.test(line);
    });
  };
  t.equal(graceLines().length, 1,
          'A3. and the person is logged once that day, not per request');
  grace = Object.assign({}, grace, { passed: true });
  const refused = ask('product', 20, 32768);
  t.check(!!refused && refused.errorCode === 'STS-KRB-0268' &&
          /Sign in once on the web/.test(refused.eText) &&
          /^[\x20-\x7e]*$/.test(refused.eText),
          'A4. after the grace it is refused STS-KRB-0268 with an ASCII ' +
          'e-text telling the person to sign in on the web',
          JSON.stringify(refused));
  t.check(!!ask('product', 19, null),
          'A5. a record from before counts were stored reads as 32768 and ' +
          'is refused too');
  t.check(ask('product', 20, RAISED) === null &&
          ask('product', 20, RAISED * 2) === null,
          'A6. a key at the count, or above it, is answered');
  t.check(ask('product', 18, 4096) === null &&
          ask('product', 17, 4096) === null,
          'A7. an RFC 3962 key at its 4096 is exempt');
  t.check(ask('development', 20, 32768) === null,
          'A8. development never refuses one');
  t.check(kit.withSettings(config, { 'global.mode': 'product' }, function () {
    return keys.infoBelowCount(JSON.stringify(
      { kvno: 3, etypes: [20, 19, 18], iterations: { 20: 32768, 19: 32768,
                                                     18: 4096 } })) &&
      !keys.infoBelowCount(JSON.stringify(
        { kvno: 4, etypes: [20, 18], iterations: { 20: RAISED,
                                                   18: 4096 } })) &&
      !keys.infoBelowCount('');
  }), 'A9. the public information says which people hold an old-count key');
  const row = kit.withSettings(config, { 'global.mode': 'product' },
    function () {
      return keys.describePeople([{ username: 'kgalice', passwordHash: '',
        info: JSON.stringify({ kvno: 3, etypes: [20],
                               iterations: { 20: 32768 } }) }])[0];
    });
  t.check(!!row && row.iterationsCurrent === false,
          'A10. and the console\'s row carries it', JSON.stringify(row));
  log.debug("Leaving question().");
}

// ---------------------------------------------------------------------------
// B. The grace's start.
// ---------------------------------------------------------------------------
async function graceStart(t) {
  log.debug("Entering graceStart().");
  t.log.info('=== B. the grace begins once per realm ===');
  const config = require('../common/config');
  const realms = require('../common/realms');
  const grace = require('../kerberos/krb5_s2k_grace');
  const kit = require('./tools/saml_signing_kit');
  const id = 'kg-' + nodeCrypto.randomBytes(3).toString('hex');
  realms.create({ id: id, domain: id + '.example.test', name: id });
  const realm = realms.get(id);
  try {
    await realms.run(realm, async function () {
      t.check(grace.state().startedAt === '',
              'B1. a realm whose grace has not begun says so');
      const off = await grace.startOnce();
      t.check(!!off.off && grace.record() === null,
              'B2. where the record would not survive a restart nothing ' +
              'is recorded', JSON.stringify(off));
      const answers = await Promise.all([1, 2, 3, 4, 5].map(function () {
        return grace.startOnce({ anywhere: true });
      }));
      const started = answers.filter(function (one) {
        return one.started;
      });
      t.check(started.length === 1 && answers.every(function (one) {
        return one.started || one.busy || one.already;
      }), 'B3. five concurrent starts: exactly one records the instant',
      JSON.stringify(answers));
      const at = grace.record() && grace.record().at;
      t.check(!!at && at === started[0].at,
              'B4. the record is the winner\'s instant', String(at));
      const again = await grace.startOnce({ anywhere: true });
      t.check(!!again.already && again.at === at &&
              grace.record().at === at,
              'B5. a later start writes nothing', JSON.stringify(again));
      const passedAt = function (days, nowMs) {
        return kit.withSettings(config,
          { 'krb5.s2kIterationsGraceDays': String(days) }, function () {
            return grace.state(nowMs).passed;
          });
      };
      const startMs = Date.parse(at);
      t.check(!passedAt(90, startMs + DAY_MS) &&
              passedAt(90, startMs + 91 * DAY_MS) &&
              passedAt(0, startMs),
              'B6. krb5.s2kIterationsGraceDays decides when it has passed');
    });
  } finally {
    realms.remove(id);
  }
  log.debug("Leaving graceStart().");
}

// ---------------------------------------------------------------------------
// C. A product KDC, in a child.
// ---------------------------------------------------------------------------
/* eslint-disable no-undef */
async function productChild() {
  const R = process.env.KG_ROOT;
  const out = {};
  const keystore = require(R + '/common/keystore');
  keystore.reset();
  keystore.setStore({
    loadKeys: function () { return Promise.resolve([]); },
    saveKeys: function () { return Promise.resolve(); },
    deleteKeys: function () { return Promise.resolve(); }
  });
  await keystore.start();
  const config = require(R + '/common/config');
  const principals = require(R + '/kerberos/krb5_principals.js');
  const kdc = require(R + '/kerberos/krb5_kdc.js');
  const msgs = require(R + '/kerberos/krb5_messages.js');
  const kcrypto = require(R + '/kerberos/krb5_crypto.js');
  const prim = require(R + '/kerberos/krb5_primitives.js');
  const directory = require(R + '/ldap/ldap_server');
  const credentials = require(R + '/common/credentials');
  const personKeys = require(R + '/kerberos/krb5_person_keys');
  const grace = require(R + '/kerberos/krb5_s2k_grace');
  out.productKdc = personKeys.productKdc();

  const NAME = 'kgcarol';
  const PW = 'Correct-Horse-Battery-9!';
  const salt = principals.REALM + NAME;

  async function clientKey(etype, count) {
    const params = count ? new Uint8Array([(count >>> 24) & 255,
      (count >>> 16) & 255, (count >>> 8) & 255, count & 255]) : null;
    return kcrypto.etypeById(etype).stringToKey(PW, prim.utf8(salt), params);
  }

  async function asReq(etype, key) {
    const profile = kcrypto.etypeById(etype);
    const now = new Date();
    const padata = [{ type: msgs.PA_TYPE.ENC_TIMESTAMP,
      value: msgs.encEncryptedData({ etype: etype,
        cipher: await profile.encrypt(key,
          kcrypto.KEY_USAGE.AS_REQ_PA_ENC_TIMESTAMP,
          msgs.encPaEncTsEnc(now, now.getMilliseconds() * 1000)) }) }];
    const bytes = msgs.encKdcReq({
      msgType: msgs.MSG_TYPE.AS_REQ, padata: padata,
      reqBody: { kdcOptions: [], cname: { type: 1, name: [NAME] },
                 realm: principals.REALM,
                 sname: { type: 2, name: ['krbtgt', principals.REALM] },
                 till: new Date(Date.now() + 3600000), nonce: 4242,
                 etypes: [etype] }
    });
    const reply = await kdc.handleMessage(bytes);
    if (msgs.identify(reply).applicationNumber ===
        msgs.APPLICATION.KRB_ERROR) {
      const e = msgs.readKrbError(reply);
      return { ok: false, code: e.errorCode, eText: e.eText || '' };
    }
    const rep = msgs.readKdcRep(reply);
    try {
      const enc = msgs.readEncKdcRepPart(await profile.decrypt(key,
        kcrypto.KEY_USAGE.AS_REP_ENCPART, rep.encPart.cipher));
      return { ok: enc.nonce === 4242, kvno: rep.encPart.kvno };
    } catch (e) {
      // The AS-REP did not open under the key: carried on the result.
      return { ok: false, code: -1, why: String((e && e.message) || e) };
    }
  }

  // KEYS AT THE OLD COUNT: derived as 1.1.x derived them, at 32768.
  directory.createUser(NAME, { invent: false, attributes: {
    givenName: 'Kg', sn: NAME, mail: NAME + '@example.test' } });
  config.setOverride('krb5.s2kIterations', '0');
  credentials.setPassword(NAME, PW);
  await personKeys.idle();
  config.clearOverride('krb5.s2kIterations');

  out.beforeGrace = await asReq(20, await clientKey(20, 0));
  out.started = await grace.startOnce({ anywhere: true });
  out.insideGrace = await asReq(20, await clientKey(20, 0));
  config.setOverride('krb5.s2kIterationsGraceDays', '0');
  out.afterGrace = await asReq(20, await clientKey(20, 0));
  out.afterGrace18 = await asReq(18, await clientKey(18, 0));
  out.verified = (await credentials.verifyAsync(NAME, PW,
                                                { via: 'test' })).ok;
  await personKeys.idle();
  out.afterSignIn = await asReq(20, await clientKey(20, 600000));
  config.clearOverride('krb5.s2kIterationsGraceDays');

  // D. TRUST KEYS, where a product process can seal them. AES-SHA2 only:
  // product refuses the SHA-1 enctypes without krb5.allowSha1Enctypes,
  // which is not what this asks about.
  const trusts = require(R + '/kerberos/krb5_trusts');
  const SHARED = 'a shared inter-realm trust password';
  const ENCTYPES = [20, 19];
  const viewOf = function (answer) {
    return { ok: !!answer.ok, errors: answer.errors || [],
             source: answer.trust && answer.trust.outgoing &&
               answer.trust.outgoing.source,
             kvno: answer.trust && answer.trust.outgoing &&
               answer.trust.outgoing.kvno,
             shown: !!(answer.shown && answer.shown.outgoing) };
  };
  out.trustAllowed = trusts.passwordKeysAllowed();
  out.trustRefused = viewOf(trusts.add({ partnerRealm: 'KGA.TEST',
    enctypes: ENCTYPES, outgoing: { password: SHARED } }));
  out.trustRefusedWrote = !!trusts.get('KGA.TEST');
  out.trustGenerated = viewOf(trusts.add({ partnerRealm: 'KGA.TEST',
    enctypes: ENCTYPES, outgoing: {} }));
  out.trustRotated = viewOf(trusts.rotateKey('KGA.TEST', {}));
  out.trustNoRotate = viewOf(trusts.rotateKey('KGA.TEST',
                                              { password: SHARED }));
  config.setOverride('krb5.allowPasswordTrustKeys', 'true');
  out.trustOpted = viewOf(trusts.add({ partnerRealm: 'KGB.TEST',
    enctypes: ENCTYPES, outgoing: { password: SHARED } }));
  config.clearOverride('krb5.allowPasswordTrustKeys');
  out.trustUpdated = viewOf(trusts.update('KGB.TEST',
                                          { suffixes: ['kgb.test'] }));
  out.trustUsed = !!trusts.trustPrincipal(['krbtgt', 'KGB.TEST'],
                                          principals.REALM,
                                          principals.REALM);
  return out;
}
/* eslint-enable no-undef */

function inAProductChild(t) {
  log.debug("Entering inAProductChild().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krb5-grace-'));
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  const outFile = path.join(dir, 'report.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const script = 'delete process.env.CONFIG_FILE;' +
    '(' + productChild.toString() + ')().then(function (r) ' +
    '{require("fs").writeFileSync(process.env.KG_OUT, JSON.stringify(r)); ' +
    'process.exit(0); }).catch(function (e) { ' +
    'require("fs").writeFileSync(process.env.KG_OUT, JSON.stringify({ ' +
    'crashed: e.stack || e.message })); process.exit(0); });';
  const run = childProcess.spawnSync(process.execPath, ['-e', script], {
    env: Object.assign(clean, {
      LOG_LEVEL: 'fatal', KG_ROOT: ROOT, KG_OUT: outFile,
      STS_MODE: 'product', STS_AUTHN_ALLOW_OPTIONAL_SECOND_FACTOR: 'true',
      STS_AUTHN_ALLOW_OPTIONAL_ATTESTED_HARDWARE: 'true',
      STS_ADMIN_LOG_BOOTSTRAP_PASSWORD: 'true',
      STS_OAUTH2_ALLOW_CONFIDENTIAL_WITHOUT_PKCE: 'true',
      STS_CRYPTO_ALLOW_LEGACY_HASHES: 'true',
      STS_SECURITY_ALLOW_UNSCOPED_PEOPLE: 'true',
      STS_ADMIN_ALLOW_DEFAULT_USERNAME: 'true',
      KRB5_ALLOW_SHA1_ENCTYPES: 'true',
      KRB5_KRBTGT_PASSWORD: 'not-the-published-krbtgt-secret',
      STS_KEYS_SOURCE: 'persisted', STS_KEYS_KEK_PROVIDER: 'file',
      STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true',
      STS_KEYS_KEK_FILE: kekFile
    }),
    encoding: 'utf8', timeout: 180000
  });
  let report = null;
  try {
    report = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAProductChild(): " + ((e && e.message) || e));
    // No report: the child died before writing one; the check below says so.
    report = null;
  }
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    // Best effort: a temporary directory left behind is litter, not a failure.
    log.debug("Caught in inAProductChild(): " + ((e && e.message) || e));
  }
  t.check(report !== null && !report.crashed,
          'C0. the product-mode child ran to the end',
          'exit ' + run.status + ' ' + (report && report.crashed) + ' ' +
          String(run.stderr || '').slice(0, 800));
  log.debug("Leaving inAProductChild().");
  return report || {};
}

function productKdc(t, r) {
  log.debug("Entering productKdc().");
  t.log.info('=== C. a product KDC ===');
  t.check(r.productKdc === true, 'C1. the child is a product KDC');
  t.check(!!r.beforeGrace && r.beforeGrace.ok === true,
          'C2. before the grace begins an old-count key gets a ticket',
          JSON.stringify(r.beforeGrace));
  t.check(!!r.started && r.started.started === true &&
          !!r.insideGrace && r.insideGrace.ok === true,
          'C3. inside the grace it still does',
          JSON.stringify([r.started, r.insideGrace]));
  t.check(!!r.afterGrace && r.afterGrace.ok === false &&
          r.afterGrace.code === 23 &&
          /Sign in once on the web/.test(r.afterGrace.eText),
          'C4. after it the AS-REQ is refused KDC_ERR_KEY_EXPIRED (23), ' +
          'telling the person to sign in on the web',
          JSON.stringify(r.afterGrace));
  t.check(!!r.afterGrace18 && r.afterGrace18.ok === true,
          'C5. the RFC 3962 key at its 4096 is exempt',
          JSON.stringify(r.afterGrace18));
  t.check(r.verified === true && !!r.afterSignIn &&
          r.afterSignIn.ok === true,
          'C6. one verified sign-in derives the key again at ' + RAISED +
          ', and it gets a ticket', JSON.stringify(r.afterSignIn));
  log.debug("Leaving productKdc().");
}

function productTrusts(t, r) {
  log.debug("Entering productTrusts().");
  t.log.info('=== D. inter-realm trust keys in product ===');
  const codes = function (view) {
    return ((view && view.errors) || []).map(function (one) {
      return one.code;
    });
  };
  t.check(r.trustAllowed === false,
          'D2. product does not allow a password-derived trust key by ' +
          'default');
  t.check(codes(r.trustRefused).indexOf('STS-KRB-0270') >= 0 &&
          r.trustRefusedWrote === false,
          'D3. a trust given a password is refused STS-KRB-0270 and ' +
          'nothing is written', JSON.stringify(r.trustRefused));
  t.check(!!r.trustGenerated && r.trustGenerated.ok &&
          r.trustGenerated.source === 'generated' && r.trustGenerated.shown,
          'D4. a side given with no source is a generated key, shown once',
          JSON.stringify(r.trustGenerated));
  t.check(!!r.trustRotated && r.trustRotated.ok &&
          r.trustRotated.kvno === 2 &&
          r.trustRotated.source === 'generated',
          'D5. a rotation with no source is a generated key',
          JSON.stringify(r.trustRotated));
  t.check(codes(r.trustNoRotate).indexOf('STS-KRB-0270') >= 0,
          'D6. and a rotation to a password is refused',
          JSON.stringify(r.trustNoRotate));
  t.check(!!r.trustOpted && r.trustOpted.ok &&
          r.trustOpted.source === 'password',
          'D7. with krb5.allowPasswordTrustKeys on, a password is taken',
          JSON.stringify(r.trustOpted));
  t.check(!!r.trustUpdated && r.trustUpdated.ok &&
          r.trustUpdated.source === 'password' &&
          r.trustUpdated.kvno === 1,
          'D8. with it off again, that trust keeps its password key ' +
          'through an update', JSON.stringify(r.trustUpdated));
  t.check(r.trustUsed === true, 'D9. and is still used: its inter-realm ' +
          'principal is built from the password');
  log.debug("Leaving productTrusts().");
}

// ---------------------------------------------------------------------------
// D. Trust keys.
// ---------------------------------------------------------------------------
function trustKeys(t) {
  log.debug("Entering trustKeys().");
  t.log.info('=== D. inter-realm trust keys in development ===');
  const config = require('../common/config');
  const trusts = require('../kerberos/krb5_trusts');
  const kit = require('./tools/saml_signing_kit');
  const SHARED = 'a shared inter-realm trust password';
  const tag = nodeCrypto.randomBytes(3).toString('hex').toUpperCase();
  const C = 'KGC' + tag + '.TEST';
  try {
    kit.withSettings(config, { 'global.mode': 'development' }, function () {
      const dev = trusts.add({ partnerRealm: C,
                               outgoing: { password: SHARED } });
      t.check(trusts.passwordKeysAllowed() === true && dev.ok &&
              dev.trust.outgoing.source === 'password',
              'D1. development takes a password as before',
              JSON.stringify(dev.errors || dev.trust));
    });
  } finally {
    if (trusts.get(C)) {
      trusts.remove(C);
    }
  }
  log.debug("Leaving trustKeys().");
}

async function run(t) {
  log.debug("Entering run().");
  question(t);
  await graceStart(t);
  trustKeys(t);
  const report = inAProductChild(t);
  productKdc(t, report);
  productTrusts(t, report);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'kerberos_s2k_grace',
  describe: 'Old-count Kerberos keys refused after a per-realm grace ' +
            '(recorded once, first writer wins), RFC 3962 and development ' +
            'exempt, one web sign-in clearing it; and generated trust keys ' +
            'by default in product, a password only by opt-in',
  run: run
};
