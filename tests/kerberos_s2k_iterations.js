// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kerberos_s2k_iterations.js
//
// ===========================================================================
// A PERSON'S KERBEROS KEYS AT A RAISED PBKDF2 ITERATION COUNT (ASVS 5.0.0
// 11.4.2 and 11.4.4, rcbj 2026-12-01).
//
// `krb5.s2kIterations` is the count a person's new keys for the RFC 8009
// enctypes are derived with: 600,000 in product, RFC 8009's 32,768 in
// development. The claims:
//
//   A. THE DERIVATION IS RFC 8009's AT ANY COUNT. An independent string-to-key
//      written here from RFC 8009 section 4 (node's PBKDF2 and HMAC, not the
//      service's Web Crypto path) reproduces RFC 8009 Appendix A's published
//      keys at 32,768, and the service's `deriveKey()` agrees with it at
//      600,000 for both enctypes.
//   B. THE COUNT ASKED FOR: 32,768 in development, 600,000 in product, and
//      the RFC 3962 enctypes keep 4,096 in both.
//   C. IN A PRODUCT KDC (a child process):
//      1. a record written before counts were stored (its keys at 32,768,
//         no `iterations`) still pre-authenticates with a client key derived
//         at the default, and ETYPE-INFO2 sends no s2kparams for it;
//      2. the next verified sign-in derives it again: the record stores
//         `iterations` 600,000 for enctypes 19 and 20 and 4,096 for 17 and
//         18, and the kvno moves up by one;
//      3. ETYPE-INFO2 now SENDS s2kparams 600,000 for enctype 20, though
//         `krb5.s2kparams` is `omit`;
//      4. a client key derived at 600,000 pre-authenticates and one at the
//         default no longer does.
// ===========================================================================

// Deleted rather than set, for the reason `config_realm_layer.js` gives.
delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'kerberos_s2k_iterations',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const RAISED = 600000;

// RFC 8009 Appendix A: pass phrase "password", the salt below, 32768
// iterations.
const RFC8009_SALT = Buffer.concat([
  Buffer.from('10df9dd783e5bc8acea1730e74355f61', 'hex'),
  Buffer.from('ATHENA.MIT.EDUraeburn', 'utf8')]);
const RFC8009_KEYS = {
  19: '089bca48b105ea6ea77ca5d2f39dc5e7',
  20: '45bd806dbf6a833a9cffc1c94589a222367a79bc21c413718906e9f578a78467'
};

// RFC 8009 section 4, written from the text: saltp = enctype name | 0x00 |
// salt; tkey = PBKDF2-HMAC-SHA2(passphrase, saltp, iterations, k); key =
// KDF-HMAC-SHA2(tkey, "kerberos", k), whose one HMAC block is
// HMAC(tkey, 00000001 | "kerberos" | 00 | k as 32 bits), truncated to k.
function independentStringToKey(etype, password, salt, iterations) {
  log.debug("Entering independentStringToKey(). " + etype);
  const row = etype === 19
    ? { name: 'aes128-cts-hmac-sha256-128', hash: 'sha256', bytes: 16 }
    : { name: 'aes256-cts-hmac-sha384-192', hash: 'sha384', bytes: 32 };
  const saltp = Buffer.concat([Buffer.from(row.name, 'utf8'),
                               Buffer.from([0]), Buffer.from(salt)]);
  const tkey = nodeCrypto.pbkdf2Sync(Buffer.from(password, 'utf8'), saltp,
                                     iterations, row.bytes, row.hash);
  const k = Buffer.alloc(4);
  k.writeUInt32BE(row.bytes * 8, 0);
  const block = nodeCrypto.createHmac(row.hash, tkey)
    .update(Buffer.concat([Buffer.from([0, 0, 0, 1]),
                           Buffer.from('kerberos', 'utf8'),
                           Buffer.from([0]), k]))
    .digest();
  log.debug("Leaving independentStringToKey().");
  return block.subarray(0, row.bytes).toString('hex');
}

function countBytes(n) {
  log.debug("Entering countBytes(). " + n);
  const out = Buffer.alloc(4);
  out.writeUInt32BE(n, 0);
  log.debug("Leaving countBytes().");
  return new Uint8Array(out);
}

async function vectors(t) {
  log.debug("Entering vectors().");
  t.log.info('=== A. RFC 8009 string-to-key at any count ===');
  const personKeys = require('../kerberos/krb5_person_keys');
  for (const etype of [19, 20]) {
    t.equal(independentStringToKey(etype, 'password', RFC8009_SALT, 32768),
            RFC8009_KEYS[etype],
            'A1. the independent string-to-key reproduces RFC 8009 ' +
            'Appendix A\'s key for enctype ' + etype + ' at 32768');
    // The vector's salt is not UTF-8, so it goes to the enctype's own
    // string-to-key as bytes rather than through deriveKey()'s string.
    const kcrypto = require('../kerberos/krb5_crypto.js');
    const serviceAt32768 = Buffer.from(await kcrypto.etypeById(etype)
      .stringToKey('password', new Uint8Array(RFC8009_SALT), null))
      .toString('hex');
    t.equal(serviceAt32768, RFC8009_KEYS[etype],
            'A2. and so does the service\'s string-to-key at its default');
    const salt = 'EXAMPLE.TESTkpcarol';
    const independent = independentStringToKey(etype, 'Correct-Horse-9!',
                                               Buffer.from(salt), RAISED);
    const service = Buffer.from(await personKeys.deriveKey(etype,
      'Correct-Horse-9!', salt, countBytes(RAISED))).toString('hex');
    t.equal(service, independent,
            'A3. the service\'s key for enctype ' + etype + ' at ' + RAISED +
            ' iterations is RFC 8009\'s, computed independently');
    t.check(service !== independentStringToKey(etype, 'Correct-Horse-9!',
                                               Buffer.from(salt), 32768),
            'A4. and it is not the key the default count gives');
  }
  log.debug("Leaving vectors().");
}

function countsAskedFor(t) {
  log.debug("Entering countsAskedFor().");
  t.log.info('=== B. the count a new key is derived with ===');
  const config = require('../common/config');
  const personKeys = require('../kerberos/krb5_person_keys');
  const kit = require('./tools/saml_signing_kit');
  const read = function (mode) {
    log.debug("Entering read(). " + mode);
    log.debug("Leaving read().");
    return kit.withSettings(config, { 'global.mode': mode }, function () {
      return [17, 18, 19, 20].map(function (etype) {
        return personKeys.wantedIterations(etype);
      }).join(',');
    });
  };
  t.equal(read('development'), '4096,4096,32768,32768',
          'B1. development derives at the RFCs\' own counts');
  t.equal(read('product'), '4096,4096,' + RAISED + ',' + RAISED,
          'B2. product derives the RFC 8009 enctypes at ' + RAISED + ' and ' +
          'keeps RFC 3962\'s 4096');
  log.debug("Leaving countsAskedFor().");
}

// ---------------------------------------------------------------------------
// D. THE CLUSTER VERSION GATE (#2404): a raised count only while every live
// member reads `iterations`. Over a cluster double whose membership changes
// between asks, as a node joining or leaving would, the same instance's
// answer follows the membership at each ask.
// ---------------------------------------------------------------------------
function clusterGate(t) {
  log.debug("Entering clusterGate().");
  t.log.info('=== D. a raised count waits for every cluster node ===');
  const config = require('../common/config');
  const Krb5PersonKeys = require('../kerberos/krb5_person_keys')
    .Krb5PersonKeys;
  const kit = require('./tools/saml_signing_kit');
  if (typeof Krb5PersonKeys !== 'function') {
    t.check(false, 'D0. the class is exported');
    log.debug("Leaving clusterGate(). No class.");
    return;
  }
  const now = Date.now();
  const node = function (version, extra) {
    log.debug("Entering node(). " + version);
    log.debug("Leaving node().");
    return Object.assign({ version: version, expiresAt: now + 30000 },
                         extra || {});
  };
  let membership = { mode: 'off', state: null };
  let asks = 0;
  const double = {
    mode: function mode() {
      log.debug("Entering mode().");
      log.debug("Leaving mode().");
      return membership.mode;
    },
    snapshot: function snapshot() {
      log.debug("Entering snapshot().");
      asks += 1;
      log.debug("Leaving snapshot().");
      return { state: membership.state, ageMs: 0 };
    }
  };
  const deps = Object.assign({}, Krb5PersonKeys.defaultDeps(), {
    cluster: function cluster() {
      log.debug("Entering cluster().");
      log.debug("Leaving cluster().");
      return double;
    }
  });
  const keys = new Krb5PersonKeys(deps);
  const at = function (state, modeName) {
    log.debug("Entering at().");
    membership = { mode: modeName || 'active-active', state: state };
    log.debug("Leaving at().");
    return kit.withSettings(config, { 'global.mode': 'product' }, function () {
      return keys.wantedIterations(18) + ',' + keys.wantedIterations(20);
    });
  };
  t.equal(at(null, 'off'), '4096,' + RAISED,
          'D1. no cluster: the raised count');
  t.equal(at(null), '4096,32768',
          'D2. a cluster whose membership has not been read: the default');
  t.equal(at({ now: now, nodes: [node('1.2.0.20261201000000'),
                                  node('1.3.0.0')] }),
          '4096,' + RAISED, 'D3. every live node 1.2.0 or later: raised');
  t.equal(at({ now: now, nodes: [node('1.2.0.1'), node('1.1.1.5')] }),
          '4096,32768', 'D4. a 1.1.1 node is live: the default');
  t.equal(at({ now: now, nodes: [node('1.2.0.1'), node('')] }),
          '4096,32768', 'D5. a node reporting no version: the default');
  t.equal(at({ now: now, nodes: [node('1.2.0.1'),
                                  node('1.1.0.0', { leftAt: now - 5 }),
                                  node('1.0.0.0', { expiresAt: now - 1 })] }),
          '4096,' + RAISED,
          'D6. a 1.1 node that left and a 1.0 node whose row lapsed are not ' +
          'counted');
  // A node JOINING between two asks: the gate reads the membership at each
  // ask, so the next derivation after the join sees it.
  const before = at({ now: now, nodes: [node('1.2.0.1')] });
  const after = at({ now: now, nodes: [node('1.2.0.1'), node('1.1.1.3')] });
  t.check(before === '4096,' + RAISED && after === '4096,32768',
          'D7. a 1.1 node joining between two derivations: the next one ' +
          'derives at the default', before + ' then ' + after);
  t.equal(at({ now: now, nodes: [] }), '4096,32768',
          'D8. a cluster with no live node read: the default');
  t.check(asks >= 7, 'D9. the membership is asked at each derivation',
          String(asks));
  t.check(Krb5PersonKeys.versionAtLeast('1.10.0', [1, 2, 0]) &&
          !Krb5PersonKeys.versionAtLeast('1.2', [1, 2, 0]) &&
          !Krb5PersonKeys.versionAtLeast('1.2.x', [1, 2, 0]) &&
          !Krb5PersonKeys.versionAtLeast('0.9.9', [1, 2, 0]),
          'D10. versions compared by number, an unreadable one is older');
  // S1 (the review of #2408): never derive DOWNWARD. With the gate closed
  // the wanted count is the default, and a key already at the raised count
  // is still current; with it open, a key above the setting (an operator
  // who lowered it) is not.
  const current = function (state, had) {
    log.debug("Entering current().");
    membership = { mode: state === 'open' ? 'off' : 'active-active',
                   state: null };
    log.debug("Leaving current().");
    return kit.withSettings(config, { 'global.mode': 'product' }, function () {
      return keys.countIsCurrent(had, 20);
    });
  };
  t.check(current('closed', RAISED) && !current('closed', 4096) &&
          current('closed', 32768),
          'D11. the gate closed: a key at the raised count stays current, ' +
          'the default is current, nothing is derived down');
  t.check(current('open', RAISED) && !current('open', 32768) &&
          !current('open', RAISED * 2),
          'D12. the gate open: the setting is current, the default and a ' +
          'count above the setting are not');
  log.debug("Leaving clusterGate().");
}

// ---------------------------------------------------------------------------
// C. THE PRODUCT KDC, in a child: serialised with toString() and run with
// `node -e`, so it is self-contained.
// ---------------------------------------------------------------------------
/* eslint-disable no-undef */
async function productChild() {
  const R = process.env.KS_ROOT;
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
  const realms = require(R + '/common/realms');
  const principals = require(R + '/kerberos/krb5_principals.js');
  const kdc = require(R + '/kerberos/krb5_kdc.js');
  const msgs = require(R + '/kerberos/krb5_messages.js');
  const kcrypto = require(R + '/kerberos/krb5_crypto.js');
  const prim = require(R + '/kerberos/krb5_primitives.js');
  const directory = require(R + '/ldap/ldap_server');
  const credentials = require(R + '/common/credentials');
  const personKeys = require(R + '/kerberos/krb5_person_keys');
  out.productKdc = personKeys.productKdc();
  out.s2kparamsMode = principals.s2kparamsMode();

  const NAME = 'kscarol';
  const PW = 'Correct-Horse-Battery-9!';
  const salt = principals.REALM + NAME;

  function hex(bytes) {
    return bytes ? Buffer.from(bytes).toString('hex') : null;
  }

  async function clientKey(etype, count) {
    const params = count ? new Uint8Array([(count >>> 24) & 255,
      (count >>> 16) & 255, (count >>> 8) & 255, count & 255]) : null;
    return kcrypto.etypeById(etype).stringToKey(PW, prim.utf8(salt), params);
  }

  async function asReq(etype, key) {
    const profile = kcrypto.etypeById(etype);
    const padata = [];
    if (key) {
      const now = new Date();
      padata.push({ type: msgs.PA_TYPE.ENC_TIMESTAMP,
        value: msgs.encEncryptedData({ etype: etype,
          cipher: await profile.encrypt(key,
            kcrypto.KEY_USAGE.AS_REQ_PA_ENC_TIMESTAMP,
            msgs.encPaEncTsEnc(now, now.getMilliseconds() * 1000)) }) });
    }
    const bytes = msgs.encKdcReq({
      msgType: msgs.MSG_TYPE.AS_REQ, padata: padata,
      reqBody: { kdcOptions: [], cname: { type: 1, name: [NAME] },
                 realm: principals.REALM,
                 sname: { type: 2, name: ['krbtgt', principals.REALM] },
                 till: new Date(Date.now() + 3600000), nonce: 9191,
                 etypes: [etype] }
    });
    const reply = await kdc.handleMessage(bytes);
    if (msgs.identify(reply).applicationNumber ===
        msgs.APPLICATION.KRB_ERROR) {
      const e = msgs.readKrbError(reply);
      const pa = (e.eDataPaData || []).filter(function (one) {
        return one.type === msgs.PA_TYPE.ETYPE_INFO2;
      })[0];
      const info = pa ? msgs.readEtypeInfo2(pa.value) : [];
      return { ok: false, code: e.errorCode, info: info.map(function (i) {
        return { etype: i.etype, s2kparams: hex(i.s2kparams) };
      }) };
    }
    const rep = msgs.readKdcRep(reply);
    try {
      const enc = msgs.readEncKdcRepPart(await profile.decrypt(key,
        kcrypto.KEY_USAGE.AS_REP_ENCPART, rep.encPart.cipher));
      return { ok: enc.nonce === 9191, kvno: rep.encPart.kvno };
    } catch (e) {
      // The AS-REP did not open under the key: carried on the result.
      return { ok: false, code: -1, why: String((e && e.message) || e) };
    }
  }

  function recordOf() {
    const entry = realms.run(realms.DEFAULT_REALM, function () {
      return directory.existingUserEntry(NAME);
    });
    const raw = (entry && entry.attributes.stskrb5keys) || [];
    return raw.length
      ? JSON.parse(keystore.open(String(raw[0]), 'kerberos-keys')) : null;
  }

  // A RECORD FROM BEFORE COUNTS WERE STORED: keys at the RFC's 32768, and
  // `iterations` taken off, sealed and written back as the old code wrote it.
  directory.createUser(NAME, { invent: false, attributes: {
    givenName: 'Ks', sn: NAME, mail: NAME + '@example.test' } });
  config.setOverride('krb5.s2kIterations', '0');
  credentials.setPassword(NAME, PW);
  await personKeys.idle();
  config.clearOverride('krb5.s2kIterations');
  const fresh = recordOf();
  out.writtenWithCounts = fresh ? fresh.iterations || null : null;
  const old = Object.assign({}, fresh);
  delete old.iterations;
  const hooks = personKeys.currentDirectory();
  const current = hooks.readPerson(NAME);
  out.oldWritten = hooks.writePerson(NAME,
    keystore.seal(JSON.stringify(old), 'kerberos-keys'), current.info);
  out.oldKvno = old.kvno;
  out.oldHasCounts = recordOf().iterations !== undefined;

  out.oldInfo2 = (await asReq(20, null)).info;
  out.oldAsDefault = await asReq(20, await clientKey(20, 0));

  // AN EXPORTED KEYTAB (#2404, rcbj's option B): the holder is warned
  // before the re-derivation and after it, and a re-export clears it.
  const audit = require(R + '/common/audit');
  const backfill = require(R + '/kerberos/krb5_keytab_backfill');
  const makePerson = async function (who) {
    directory.createUser(who, { invent: false, attributes: {
      givenName: 'Ks', sn: who, mail: who + '@example.test' } });
    config.setOverride('krb5.s2kIterations', '0');
    credentials.setPassword(who, PW);
    await personKeys.idle();
    config.clearOverride('krb5.s2kIterations');
  };
  const stateOf = function (who) {
    return personKeys.personKerberosState(who).keytab;
  };
  // B1: before the backfill a person below the count may have exported.
  out.keytabBeforeBackfill = stateOf(NAME);
  // A keytab exported on 1.1.0: only its audit row, no mark.
  await makePerson('ksbob');
  const bobKvno = hooks.readPerson('ksbob') &&
    JSON.parse(hooks.readPerson('ksbob').info).kvno;
  audit.audit({ action: 'krb5.keytab.person', actor: 'ksbob',
    protocol: 'Kerberos', channel: 'internal',
    target: 'ksbob@' + principals.REALM, summary: 'a 1.1.0 export',
    detail: { kvno: bobKvno, source: 'password', via: 'portal' } });
  out.bobBeforeBackfill = stateOf('ksbob');
  out.backfilled = await backfill.backfillOnce();
  out.backfillState = backfill.state();
  out.bobAfterBackfill = stateOf('ksbob');
  out.backfillAgain = await backfill.backfillOnce();
  // The rule past the audit horizon: a derivation older than the oldest row
  // the realm keeps may have had an export the log no longer holds.
  await makePerson('kseve');
  const eve = hooks.readPerson('kseve');
  const eveInfo = JSON.parse(eve.info);
  out.eveAfterHorizon = stateOf('kseve');
  hooks.writePerson('kseve', eve.keys, JSON.stringify(Object.assign({},
    eveInfo, { derivedAt: '2001-01-01T00:00:00.000Z' })));
  out.eveBeforeHorizon = stateOf('kseve');
  await makePerson('ksdave');
  out.keytabOther = stateOf('ksdave');

  const made1 = await personKeys.personKeytab(NAME, PW, { via: 'test' });
  out.exportOk = !!made1.ok;
  out.exportKvno = made1.kvno;
  out.keytabBefore = stateOf(NAME);

  // THE UPGRADE: a verified sign-in holds the password, and the record's
  // counts are not what a new key gets, so it derives again.
  out.verified = (await credentials.verifyAsync(NAME, PW,
                                                { via: 'test' })).ok;
  await personKeys.idle();
  out.keytabAfter = stateOf(NAME);
  out.bobVerified = (await credentials.verifyAsync('ksbob', PW,
                                                   { via: 'test' })).ok;
  await personKeys.idle();
  out.bobAfterSupersede = stateOf('ksbob');
  out.supersededRows = audit.localEvents().filter(function (row) {
    return row.action === 'krb5.keytab.superseded';
  }).map(function (row) {
    return { target: row.target, code: row.errorCode || '',
             detail: row.detail || null };
  });

  // S2: a mark written from a STALE copy of the entry must not carry the
  // older keys back. The copy here is made stale by hand; the catch-up is
  // what a cluster node does before the write, and here it brings the
  // newer record back, as the change log would.
  const newer = hooks.readPerson(NAME);
  const newerKvno = JSON.parse(newer.info).kvno;
  hooks.writePerson(NAME, keystore.seal(JSON.stringify(old), 'kerberos-keys'),
                    JSON.stringify(Object.assign({}, JSON.parse(newer.info),
                                                 { kvno: old.kvno })));
  const barrier = require(R + '/cluster/cluster_barrier');
  const catchUp = barrier.catchUp;
  barrier.catchUp = function () {
    hooks.writePerson(NAME, newer.keys, newer.info);
    return Promise.resolve({ caughtUp: true });
  };
  try {
    out.staleMark = await personKeys.recordKeytabExport(NAME, old.kvno,
                                                        new Date());
  } finally {
    barrier.catchUp = catchUp;
  }
  out.afterStaleMark = { kvno: recordOf().kvno, fresh: newerKvno,
                         mark: (JSON.parse(hooks.readPerson(NAME).info)
                           .keytab || {}).kvno };

  const made2 = await personKeys.personKeytab(NAME, PW, { via: 'test' });
  out.reexportKvno = made2.kvno;
  out.keytabReexported = stateOf(NAME);
  const upgraded = recordOf();
  out.newCounts = upgraded ? upgraded.iterations || null : null;
  out.newKvno = upgraded ? upgraded.kvno : null;

  out.newInfo2 = (await asReq(20, null)).info;
  out.newAsRaised = await asReq(20, await clientKey(20, 600000));
  out.newAsDefault = await asReq(20, await clientKey(20, 0));
  out.newAs18 = await asReq(18, await clientKey(18, 0));
  return out;
}
/* eslint-enable no-undef */

function inAProductChild(t) {
  log.debug("Entering inAProductChild().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krb5-s2k-'));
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
    '{require("fs").writeFileSync(process.env.KS_OUT, JSON.stringify(r)); ' +
    'process.exit(0); }).catch(function (e) { ' +
    'require("fs").writeFileSync(process.env.KS_OUT, JSON.stringify({ ' +
    'crashed: e.stack || e.message })); process.exit(0); });';
  const run = childProcess.spawnSync(process.execPath, ['-e', script], {
    env: Object.assign(clean, {
      LOG_LEVEL: 'fatal', KS_ROOT: ROOT, KS_OUT: outFile,
      STS_MODE: 'product', STS_AUTHN_ALLOW_OPTIONAL_SECOND_FACTOR: 'true', STS_AUTHN_ALLOW_OPTIONAL_ATTESTED_HARDWARE: 'true',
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
  const RAISED_HEX = countBytes(RAISED);
  const raisedHex = Buffer.from(RAISED_HEX).toString('hex');
  const entry20 = function (info) {
    log.debug("Entering entry20().");
    log.debug("Leaving entry20().");
    return (info || []).filter(function (one) {
      return one.etype === 20;
    })[0] || null;
  };
  t.check(r.productKdc === true && r.s2kparamsMode === 'omit',
          'C1. the child is a product KDC with krb5.s2kparams at omit',
          JSON.stringify({ productKdc: r.productKdc, mode: r.s2kparamsMode }));
  t.check(!!r.writtenWithCounts &&
          Number(r.writtenWithCounts[20]) === 32768 &&
          Number(r.writtenWithCounts[18]) === 4096,
          'C2. a record carries the count each key was made with',
          JSON.stringify(r.writtenWithCounts));
  t.check(r.oldWritten === true && r.oldHasCounts === false,
          'C3. the record rewritten as the old code wrote it has no counts');
  const oldEntry = entry20(r.oldInfo2);
  t.check(!!oldEntry && oldEntry.s2kparams === null,
          'C4. for an old record ETYPE-INFO2 sends no s2kparams (the ' +
          'default, as Active Directory does)', JSON.stringify(r.oldInfo2));
  t.check(r.oldAsDefault && r.oldAsDefault.ok === true,
          'C5. and the old record still pre-authenticates a client key ' +
          'derived at the default count', JSON.stringify(r.oldAsDefault));
  t.check(r.verified === true && !!r.newCounts &&
          Number(r.newCounts[20]) === RAISED &&
          Number(r.newCounts[19]) === RAISED &&
          Number(r.newCounts[18]) === 4096 &&
          Number(r.newCounts[17]) === 4096,
          'C6. a verified sign-in derives the keys again: ' + RAISED +
          ' iterations for enctypes 19 and 20 are stored, 4096 kept for ' +
          '17 and 18', JSON.stringify(r.newCounts));
  t.equal(r.newKvno, Number(r.oldKvno) + 1,
          'C7. at the next key version, the old one retired');
  const newEntry = entry20(r.newInfo2);
  t.check(!!newEntry && newEntry.s2kparams === raisedHex,
          'C8. ETYPE-INFO2 SENDS s2kparams ' + raisedHex + ' (' + RAISED +
          ') for enctype 20, though krb5.s2kparams is omit',
          JSON.stringify(r.newInfo2));
  t.check(r.newAsRaised && r.newAsRaised.ok === true &&
          r.newAsRaised.kvno === r.newKvno,
          'C9. a client key derived at ' + RAISED + ' pre-authenticates',
          JSON.stringify(r.newAsRaised));
  t.check(r.newAsDefault && r.newAsDefault.ok === false,
          'C10. and one derived at the default no longer does',
          JSON.stringify(r.newAsDefault));
  t.log.info('=== E. an exported keytab warns its holder ===');
  t.check(!!r.keytabBeforeBackfill &&
          r.keytabBeforeBackfill.status === 'may-expire' &&
          !!r.bobBeforeBackfill && r.bobBeforeBackfill.status === 'may-expire',
          'E0. before the audit backfill a person below the count is warned ' +
          'that a keytab may expire', JSON.stringify([r.keytabBeforeBackfill,
                                                      r.bobBeforeBackfill]));
  t.check(!!r.backfilled && r.backfilled.marked === 1 &&
          !!r.backfillState && r.backfillState.complete === true &&
          !!r.backfillAgain && r.backfillAgain.already === true,
          'E0b. the backfill marks the person a 1.1.0 audit row names, once',
          JSON.stringify([r.backfilled, r.backfillState, r.backfillAgain]));
  t.check(!!r.bobAfterBackfill && r.bobAfterBackfill.status === 'will-expire' &&
          r.bobAfterBackfill.exportedKvno !== null,
          'E0c. a keytab exported on 1.1.0 is will-expire after the backfill',
          JSON.stringify(r.bobAfterBackfill));
  t.check(r.eveAfterHorizon === null && !!r.eveBeforeHorizon &&
          r.eveBeforeHorizon.status === 'may-expire',
          'E0d. no mark: no warning for keys derived after the audit ' +
          'horizon, ' +
          'may-expire for keys derived before it',
          JSON.stringify([r.eveAfterHorizon, r.eveBeforeHorizon]));
  t.check(r.keytabOther === null,
          'E1. a person who exported no keytab has no keytab warning',
          JSON.stringify(r.keytabOther));
  t.check(r.exportOk && !!r.keytabBefore &&
          r.keytabBefore.status === 'will-expire' &&
          r.keytabBefore.exportedKvno === r.oldKvno,
          'E2. before the re-derivation the holder\'s keytab is will-expire',
          JSON.stringify(r.keytabBefore));
  t.check(!!r.keytabAfter && r.keytabAfter.status === 'out-of-date' &&
          r.keytabAfter.exportedKvno === r.oldKvno &&
          r.keytabAfter.currentKvno === r.newKvno,
          'E3. after it the keytab is out-of-date, naming both kvnos',
          JSON.stringify(r.keytabAfter));
  const rowsFor = function (who) {
    return (r.supersededRows || []).filter(function (row) {
      return String(row.target).indexOf(who + '@') === 0;
    });
  };
  t.check(rowsFor('kscarol').length === 1 &&
          rowsFor('kscarol')[0].code === 'STS-KRB-0265',
          'E4. one audit row krb5.keytab.superseded, STS-KRB-0265',
          JSON.stringify(r.supersededRows));
  t.check(r.bobVerified && rowsFor('ksbob').length === 1 &&
          !!r.bobAfterSupersede &&
          r.bobAfterSupersede.status === 'out-of-date',
          'E4b. the 1.1.0 export is superseded with its audit row, and is ' +
          'out-of-date', JSON.stringify([rowsFor('ksbob'),
                                         r.bobAfterSupersede]));
  t.check(r.staleMark === true && !!r.afterStaleMark &&
          r.afterStaleMark.kvno === r.afterStaleMark.fresh &&
          r.afterStaleMark.mark === r.oldKvno,
          'E4c. a mark written after the catch-up keeps the newer keys',
          JSON.stringify(r.afterStaleMark));
  t.check(!!r.keytabReexported && r.keytabReexported.status === 'current' &&
          r.reexportKvno === r.newKvno,
          'E5. a new export clears the warning',
          JSON.stringify(r.keytabReexported));
  t.check(r.newAs18 && r.newAs18.ok === true,
          'C11. an RFC 3962 key at its default 4096 still pre-authenticates',
          JSON.stringify(r.newAs18));
  log.debug("Leaving productKdc().");
}

async function run(t) {
  log.debug("Entering run().");
  await vectors(t);
  countsAskedFor(t);
  clusterGate(t);
  productKdc(t, inAProductChild(t));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'kerberos_s2k_iterations',
  describe: 'A person\'s RFC 8009 Kerberos keys at krb5.s2kIterations: the ' +
            'derivation is RFC 8009\'s at any count (independent ' +
            'implementation, Appendix A), 600000 in product and 4096 kept ' +
            'for RFC 3962, the count stored with the keys, old records ' +
            'verifying and upgraded at the next kvno, and s2kparams sent ' +
            'for a non-default count',
  run: run
};
