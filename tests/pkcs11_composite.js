// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pkcs11_composite.js
//
// ===========================================================================
// COMPOSITE ML-DSA-87-ES384 AND ML-DSA-65-ES384 KEYS IN A PKCS#11 HSM, AS
// TWO TOKEN KEYS UNDER ONE REFERENCE (#2637, umbrella #2632).
//
// In a child process per case, with the protocol stack loaded, a
// persisting keystore and the token opened by `secrets.js` (as
// `tests/pkcs11_signing.js` does):
//
//   fake      — `tests/tools/fake-pkcs11.js` with ML-DSA (`pq`) and a
//               binding that declares CK_PARAMS_SIGN_ADDITIONAL_CONTEXT
//               (`contextParams`), and keys.pkcs11CompositeKeys ON. NO REAL
//               MODULE AND BINDING OFFER BOTH TODAY: SoftHSM2 2.6 has no
//               CKM_ML_DSA and pkcs11js 2.1.7 no CK_SIGN_ADDITIONAL_CONTEXT,
//               so this is the only place the signing road runs end to end.
//               The fake signs each half with keys it never hands out
//               (@noble/post-quantum and @noble/curves), and every signature
//               is checked by an INDEPENDENT verifier written here — noble's
//               ML-DSA with the Label as its context, node's ECDSA over a DER
//               signature — never by the code that assembled it.
//                 A. refusals before anything is made or signed (0291): a
//                    binding with no context type, a third composite, the
//                    engine's context check before C_SignInit;
//                 B. generation: the reference (a NAME, two CKA_IDs, the
//                    fingerprint, no key material), two sensitive,
//                    non-extractable, sign-only private objects, the
//                    published AKP JWK and RFC 10073 SubjectPublicKeyInfo,
//                    a JWS that verifies, the Label passed as the context,
//                    the blocking door refused (0209);
//                 C. X.509: a composite CA key made by `pki.caKeyPair()`
//                    in the token and a TBS signed through x509.js's
//                    external signer, verified independently and by
//                    x509.js;
//                 D. the realm's published set: both composites in the
//                    token, the other composites in software;
//                 E. a half missing (at resolution, and destroyed under a
//                    held key at a signature): 0292, nothing signed;
//                 F. halves that are not the pair (another composite's
//                    half, another parameter set): 0293;
//                 I. the second half cannot be made: the first destroyed,
//                    0294;
//                 G. rotation: the next key and the promoted key are both
//                    whole composites with two NEW halves;
//                 K. concurrency: eight composites made at once, resolved
//                    again in a new thread's first use at once, and 32
//                    signatures across them at once; and signatures made
//                    while the unit is promoted each verify against exactly
//                    one whole public key, the old or the new.
//   off       — the same fake with keys.pkcs11CompositeKeys left OFF: the
//               published composites and a composite CA key are made in
//               software (off by default).
//   softhsm   — SoftHSM2 and the real pkcs11js, where the image has them:
//               a composite is refused with STS-KEYS-0291 before any half
//               is made (no object left behind), and the published set
//               makes it in software. Missing SoftHSM2 is reported SKIPPED.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'pkcs11_composite',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.PC_ROOT;
  const OUT = process.env.PC_OUT;
  const DIR = process.env.PC_DIR;
  const WHICH = process.env.PC_WHICH;
  const fs = require('fs');
  const nodeCrypto = require('crypto');
  const childProcess = require('child_process');
  const nobleDsa = require('@noble/post-quantum/ml-dsa.js');
  const findings = [];
  const tag = WHICH === 'softhsm' ? 'SoftHSM2: '
    : WHICH === 'off' ? 'setting off: ' : '';
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: tag + what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  async function refusedWith(fn) {
    try {
      const got = await fn();
      return 'not refused: ' + String(got).slice(0, 80);
    } catch (e) {
      const marked = require(ROOT + '/common/error_codes').codeOf(e);
      return (marked ? marked + ' ' : '') + ':: ' +
        String((e && e.message) || e).slice(0, 300);
    }
  }

  // THE INDEPENDENT VERIFIER: M' built here from the draft, noble's ML-DSA
  // with the Label as ctx, node's ECDSA P-384 over SHA-384 of M', DER.
  const COMPOSITE = {
    'ML-DSA-87-ES384': { ml: nobleDsa.ml_dsa87, pub: 2592, sig: 4627,
                         label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512',
                         pki: 'mldsa87-ecdsa-p384-sha512' },
    'ML-DSA-65-ES384': { ml: nobleDsa.ml_dsa65, pub: 1952, sig: 3309,
                         label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512',
                         pki: 'mldsa65-ecdsa-p384-sha512' }
  };
  function mPrimeOf(alg, data) {
    return Buffer.concat([
      Buffer.from('CompositeAlgorithmSignatures2025', 'ascii'),
      Buffer.from(COMPOSITE[alg].label, 'ascii'), Buffer.from([0x00]),
      nodeCrypto.createHash('sha512').update(data).digest()]);
  }
  function verifies(alg, pubRaw, data, signature) {
    const c = COMPOSITE[alg];
    const pub = Buffer.from(pubRaw);
    const sig = Buffer.from(signature);
    const point = pub.subarray(c.pub);
    if (pub.length !== c.pub + 97 || point[0] !== 0x04 ||
        sig.length <= c.sig) {
      return false;
    }
    const mp = mPrimeOf(alg, data);
    const mlOk = c.ml.verify(pub.subarray(0, c.pub), mp,
                             sig.subarray(0, c.sig),
                             Buffer.from(c.label, 'ascii'));
    const ecKey = nodeCrypto.createPublicKey({ format: 'jwk', key: {
      kty: 'EC', crv: 'P-384',
      x: point.subarray(1, 49).toString('base64url'),
      y: point.subarray(49).toString('base64url') } });
    let ecOk = false;
    try {
      ecOk = nodeCrypto.verify('sha384', mp,
        { key: ecKey, dsaEncoding: 'der' }, sig.subarray(c.sig));
    } catch {
      // A signature that does not verify is the answer, not an error.
      ecOk = false;
    }
    return mlOk && ecOk;
  }
  function jwsVerifies(alg, pubRaw, jws) {
    const p = String(jws).split('.');
    return p.length === 3 && verifies(alg, pubRaw,
      Buffer.from(p[0] + '.' + p[1], 'ascii'), Buffer.from(p[2], 'base64url'));
  }
  function refText(ref) {
    return 'pkcs11-key:v1:' + Buffer.from(JSON.stringify(ref), 'utf8')
      .toString('base64url');
  }

  const rows = new Map();
  const store = {
    rows: rows,
    loadKeys: function () {
      return Promise.resolve(Array.from(rows.entries()).map(function (p) {
        return { realm: p[0], material: p[1] };
      }));
    },
    loadKey: function (key) {
      return Promise.resolve(rows.has(key) ? rows.get(key) : null);
    },
    saveKeys: function (key, text) {
      rows.set(key, text);
      return Promise.resolve();
    },
    deleteKeys: function (key) {
      rows.delete(key);
      return Promise.resolve();
    },
    mergeKeys: function (key, text, merge) {
      return Promise.resolve().then(function () {
        const current = rows.has(key) ? rows.get(key) : null;
        const next = current === null ? text : merge(current);
        if (next !== null && next !== undefined) {
          rows.set(key, next);
        }
        return { material: rows.get(key) };
      });
    }
  };

  const pinFile = DIR + '/pin';
  const kekFile = DIR + '/kek';
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { mode: 0o600 });
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_KEYS_KEK_FILE = kekFile;
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_SIGNING_KEY_STORE = 'pkcs11';
  process.env.STS_KEYS_PKCS11_PIN_PROVIDER = 'file';
  process.env.STS_KEYS_PKCS11_PIN_REF = pinFile;
  process.env.STS_PKI_CA_KEYS_IN_HSM = 'auto';
  if (WHICH !== 'off') {
    process.env.STS_KEYS_PKCS11_COMPOSITE_KEYS = 'true';
  }

  let binding;
  let noContext = null;
  if (WHICH === 'softhsm') {
    const conf = DIR + '/softhsm2.conf';
    fs.mkdirSync(DIR + '/tokens');
    fs.writeFileSync(conf, 'directories.tokendir = ' + DIR + '/tokens\n' +
                     'objectstore.backend = file\n');
    process.env.SOFTHSM2_CONF = conf;
    childProcess.execFileSync('softhsm2-util', ['--init-token', '--free',
      '--label', 'signing', '--so-pin', '5678', '--pin', '4321'],
      { stdio: 'ignore', env: process.env });
    fs.writeFileSync(pinFile, '4321');
    binding = require(process.env.PC_PKCS11JS);
    process.env.STS_KEYS_PKCS11_MODULE = process.env.PC_SOFTHSM_MODULE;
  } else {
    const fake = require(ROOT + '/tests/tools/fake-pkcs11.js');
    binding = fake.fakeBinding({ tokens: [{ label: 'signing', pin: '4321' }],
                                 pq: true, contextParams: true });
    noContext = fake.fakeBinding({ modulePath: '/fake/libnoctx.so',
                                   tokens: [{ label: 'noctx', pin: '1' }],
                                   pq: true });
    fs.writeFileSync(pinFile, '4321');
    process.env.STS_KEYS_PKCS11_MODULE = '/fake/libfake-pkcs11.so';
  }
  process.env.STS_KEYS_SIGNING_KEY_TOKEN = 'pkcs11:token=signing';

  (async function () {
    const secrets = require(ROOT + '/common/secrets');
    secrets.setSdkLoader(function (name) {
      if (name === 'pkcs11js') {
        return binding;
      }
      throw new Error('Cannot find module \'' + name + '\'');
    });
    require(ROOT + '/common/protocol_stack');
    const keystore = require(ROOT + '/common/keystore');
    const helpers = require(ROOT + '/common/helpers');
    const realms = require(ROOT + '/common/realms');
    const stsCrypto = require(ROOT + '/common/crypto');
    const pqJose = require(ROOT + '/common/pq_jose');
    const pqcX509 = require(ROOT + '/common/crypto_impl/pqc_x509');
    const x509 = require(ROOT + '/common/crypto_impl/x509');
    const pki = require(ROOT + '/common/pki');
    const codes = require(ROOT + '/common/error_codes');
    keystore.setStore(store);
    await keystore.start();
    helpers.resetStsKeys();
    const REALM = realms.DEFAULT_ID;
    const held = secrets.heldSigningToken();
    const keysNow = function () {
      return helpers.stsKeysFor.of(REALM);
    };
    const objectsOn = function () {
      return held.token.find([]).length;
    };

    // ------------------------------------------------------------- softhsm
    if (WHICH === 'softhsm') {
      note(typeof binding.CK_PARAMS_SIGN_ADDITIONAL_CONTEXT !== 'number',
           'S1. pkcs11js declares no CK_PARAMS_SIGN_ADDITIONAL_CONTEXT, so ' +
           'no ML-DSA context can be passed through it',
           String(binding.CK_PARAMS_SIGN_ADDITIONAL_CONTEXT));
      const problem = stsCrypto.hsmCompositeProblem(held.token,
                                                    'ML-DSA-87-ES384');
      note(codes.codeOf(problem) === 'STS-KEYS-0291' &&
           /context/.test(String(problem && problem.message)),
           'S2. SoftHSM2 cannot hold a composite: STS-KEYS-0291, naming ' +
           'the context string', problem && problem.message);
      const before = objectsOn();
      const gen = await refusedWith(function () {
        return stsCrypto.generatePkcs11CompositeKeyPairAsync(held.token,
          held.uri, 'ML-DSA-87-ES384', 'composite-test');
      });
      note(/^STS-KEYS-0291/.test(gen) && objectsOn() === before,
           'S3. a generation is refused before any half is made: no object ' +
           'is left in the token', gen + ' (' + before + ' -> ' +
           objectsOn() + ')');
      const soft = await helpers.pqPairForAsync('ML-DSA-65-ES384', held,
                                                REALM);
      note(!stsCrypto.isHsmKey(soft.priv) &&
           Buffer.from(soft.pub).length === 1952 + 97,
           'S4. with keys.pkcs11CompositeKeys on, the published composite ' +
           'is made in software where the token cannot hold it',
           Buffer.from(soft.pub).length);
      note(held.token.canGenerate({ kty: 'EC', crv: 'P-384' }),
           'S5. (the P-384 half alone SoftHSM2 could make)');
      return;
    }

    // ------------------------------------------------------------------ A
    const other = stsCrypto.openPkcs11Token(noContext, {
      modulePath: '/fake/libnoctx.so', tokenLabel: 'noctx', pin: '1' });
    note(held.token.contextSigning() === true &&
         other.contextSigning() === false,
         'A1. an ML-DSA context can be asked only where the binding ' +
         'declares CK_PARAMS_SIGN_ADDITIONAL_CONTEXT');
    const noCtx = await refusedWith(function () {
      return stsCrypto.generatePkcs11CompositeKeyPairAsync(other,
        'pkcs11:token=noctx', 'ML-DSA-87-ES384', 'x');
    });
    note(/^STS-KEYS-0291/.test(noCtx) &&
         noContext.state.tokens[0].objects.size === 0,
         'A2. without it a composite is refused (STS-KEYS-0291) and no ' +
         'half is made', noCtx);
    const third = await refusedWith(function () {
      return stsCrypto.generatePkcs11CompositeKeyPairAsync(held.token,
        held.uri, 'ML-DSA-65-ES256', 'x');
    });
    note(/^STS-KEYS-0291/.test(third) &&
         !stsCrypto.isHsmCompositeAlg('ML-DSA-65-ES256'),
         'A3. only ML-DSA-87-ES384 and ML-DSA-65-ES384 are held in an HSM',
         third);
    const mlOnly = await other.generateKeyPairAsync(
      { kty: 'AKP', alg: 'ML-DSA-87', signOnly: true }, 'ml',
      nodeCrypto.randomBytes(16));
    const initsBefore = noContext.state.calls.filter(function (c) {
      return c === 'C_SignInit';
    }).length;
    const ctxSign = await refusedWith(function () {
      return other.sign(mlOnly.key, 'ML-DSA-87', Buffer.from('m'),
                        { context: Buffer.from('COMPSIG') });
    });
    const initsAfter = noContext.state.calls.filter(function (c) {
      return c === 'C_SignInit';
    }).length;
    note(/^STS-KEYS-0291/.test(ctxSign) && initsAfter === initsBefore,
         'A4. an ML-DSA signature with a context the binding cannot pass is ' +
         'refused before C_SignInit, never made without it', ctxSign);

    if (WHICH === 'off') {
      const pub = await helpers.pqPairForAsync('ML-DSA-87-ES384', held,
                                               REALM);
      note(!stsCrypto.isHsmKey(pub.priv),
           'O1. off by default: the published composite is made in ' +
           'software even where the token could hold it');
      const ca = await pki.caKeyPair('mldsa87-ecdsa-p384-sha512',
                                     'sts-ca-off-test');
      note(!stsCrypto.isHsmKey(ca.privatePem),
           'O2. off by default: a composite CA key is made in software');
      return;
    }

    // ------------------------------------------------------------------ B
    const made = {};
    for (const alg of Object.keys(COMPOSITE)) {
      const before = objectsOn();
      const pair = await stsCrypto.generatePkcs11CompositeKeyPairAsync(
        held.token, held.uri, alg, 'composite-test-' + alg.toLowerCase());
      made[alg] = pair;
      const ref = pair.privateKey.ref;
      const members = stsCrypto.hsmRefOf(ref) || {};
      const c = members.composite || {};
      note(typeof ref === 'string' && ref.indexOf('pkcs11-key:v1:') === 0 &&
           members.alg === alg && /^[0-9a-f]{32}$/.test(c.ml) &&
           /^[0-9a-f]{32}$/.test(c.trad) && c.ml !== c.trad &&
           c.pub === nodeCrypto.createHash('sha256')
             .update(pair.publicKey.raw).digest('base64url') &&
           ref.length < 600,
           'B1. ' + alg + ': one reference names both halves, by the ' +
           'algorithm\'s NAME, two CKA_IDs and the public key\'s ' +
           'fingerprint, and holds no key material', JSON.stringify(members));
      note(objectsOn() === before + 4,
           'B2. ' + alg + ': four objects in the token, a pair per half',
           objectsOn() - before);
      const privAttrs = [c.ml, c.trad].map(function (id) {
        const h = held.token.find([{ type: 0x0, value: 3 },
                                   { type: 0x102,
                                     value: Buffer.from(id, 'hex') }]);
        const a = held.token.attributes(h[0], [0x103, 0x162, 0x108, 0x105,
                                               0x10c]);
        return [0x103, 0x162, 0x108, 0x105, 0x10c].map(function (t) {
          return a.get(t) ? a.get(t)[0] : null;
        });
      });
      note(privAttrs.every(function (p) {
        return p[0] === 1 && p[1] === 0 && p[2] === 1 && p[3] === 0 &&
               p[4] === 0;
      }), 'B3. ' + alg + ': each private half is sensitive, not ' +
          'extractable, and signs only', JSON.stringify(privAttrs));
      const jwk = pair.publicKey.export({ format: 'jwk' });
      const spki = pqcX509.decodeSpki(new Uint8Array(
        pair.publicKey.export({ format: 'der' })));
      note(jwk.kty === 'AKP' && jwk.alg === alg &&
           Buffer.from(jwk.pub, 'base64url').equals(pair.publicKey.raw) &&
           pair.publicKey.raw.length === COMPOSITE[alg].pub + 97 &&
           spki && spki.alg === COMPOSITE[alg].pki &&
           Buffer.from(spki.pub).equals(pair.publicKey.raw),
           'B4. ' + alg + ': the AKP JWK\'s `pub` is ML-DSA || 0x04 || x ' +
           '|| y, and the SubjectPublicKeyInfo is RFC 10073\'s',
           JSON.stringify({ kty: jwk.kty, alg: jwk.alg,
                            spki: spki && spki.alg }));
      const contexts = binding.state.mlDsaContexts.length;
      const jws = await stsCrypto.signJwsAsync({ sub: 'composite' }, ref,
                                               { algorithm: alg });
      note(jwsVerifies(alg, pair.publicKey.raw, jws),
           'B5. ' + alg + ': a JWS signed in the token verifies under the ' +
           'independent verifier');
      const p = String(jws).split('.');
      note(pqJose.verify(alg, pair.publicKey.raw,
                         Buffer.from(p[0] + '.' + p[1]),
                         Buffer.from(p[2], 'base64url')),
           'B6. ' + alg + ': and under the service\'s own pq_jose.verify()');
      const asked = binding.state.mlDsaContexts.slice(contexts);
      note(asked.length === 1 && asked[0] &&
           asked[0].toString('ascii') === COMPOSITE[alg].label,
           'B7. ' + alg + ': the ML-DSA half was asked with the Label as ' +
           'its context string', asked.map(String).join(','));
      const blocking = await refusedWith(function () {
        return stsCrypto.signJws({ sub: 'x' }, ref, { algorithm: alg });
      });
      note(/^STS-KEYS-0209/.test(blocking),
           'B8. ' + alg + ': the blocking door is refused while ' +
           'keys.pkcs11SynchronousSign is off', blocking);
      const wrongAlg = await refusedWith(function () {
        return stsCrypto.signJwsAsync({ sub: 'x' }, ref,
                                      { algorithm: 'ML-DSA-87' });
      });
      note(/^STS-KEYS-0206/.test(wrongAlg),
           'B9. ' + alg + ': the key signs its own algorithm only', wrongAlg);
    }

    // ------------------------------------------------------------------ C
    const ca = await pki.caKeyPair('mldsa87-ecdsa-p384-sha512',
                                   'sts-ca-composite-test');
    const caRef = stsCrypto.hsmRefOf(ca.privatePem) || {};
    const caSpki = pqcX509.decodeSpki(new Uint8Array(Buffer.from(
      String(ca.publicPem).replace(/-----[^-]+-----|\s/g, ''), 'base64')));
    note(stsCrypto.isHsmKey(ca.privatePem) &&
         caRef.alg === 'ML-DSA-87-ES384' && !!caRef.composite &&
         caSpki && caSpki.alg === 'mldsa87-ecdsa-p384-sha512',
         'C1. a composite CA key is made in the token, its row holding the ' +
         'reference and RFC 10073\'s public key', JSON.stringify(caRef));
    const tbs = nodeCrypto.randomBytes(300);
    const sigAlg = x509.sigAlg('mldsa87-ecdsa-p384-sha512');
    const caSig = await x509.signBytes(sigAlg, ca.privatePem, null, tbs);
    note(verifies('ML-DSA-87-ES384', Buffer.from(caSpki.pub), tbs, caSig),
         'C2. a TBS signed by the CA key through x509.js\'s external signer ' +
         'verifies under the independent verifier');
    note(await x509.verifyBytes(sigAlg, ca.publicPem, caSig, tbs),
         'C3. and under x509.js\'s own composite verifier');

    // ------------------------------------------------------------------ D
    const p87 = await helpers.pqPairForAsync('ML-DSA-87-ES384', held, REALM);
    const p65 = helpers.pqPairFor('ML-DSA-65-ES384', held, REALM);
    const p256 = await helpers.pqPairForAsync('ML-DSA-65-ES256', held,
                                              REALM);
    note(stsCrypto.isHsmKey(p87.priv) && stsCrypto.isHsmKey(p65.priv) &&
         !stsCrypto.isHsmKey(p256.priv),
         'D1. the realm\'s published ML-DSA-87-ES384 and ML-DSA-65-ES384 ' +
         'are made in the token (off the loop and on it); ML-DSA-65-ES256 ' +
         'in software');
    note(keystore.pqPrivateOut(p87.priv) === p87.priv &&
         keystore.pqPrivateIn(p87.priv) === p87.priv,
         'D2. the keystore carries the composite\'s one reference as is');

    // ------------------------------------------------------------------ E
    const destroyHalf = function (idHex) {
      const t = binding.state.tokens[0];
      Array.from(t.objects.entries()).forEach(function (e) {
        const id = e[1].attrs.get(0x102);
        if (id && id.toString('hex') === idHex) {
          t.objects.delete(e[0]);
        }
      });
    };
    for (const which of ['trad', 'ml']) {
      const victim = await stsCrypto.generatePkcs11CompositeKeyPairAsync(
        held.token, held.uri, 'ML-DSA-87-ES384', 'victim-' + which);
      const vRef = victim.privateKey.ref;
      destroyHalf(stsCrypto.hsmRefOf(vRef).composite[which]);
      stsCrypto.forgetHsmKeys();
      const found = await refusedWith(function () {
        return stsCrypto.findPkcs11KeyPairAsync(held.token,
                                                stsCrypto.hsmRefOf(vRef));
      });
      const signed = await refusedWith(function () {
        return stsCrypto.signJwsAsync({ sub: 'x' }, vRef,
                                      { algorithm: 'ML-DSA-87-ES384' });
      });
      note(/^STS-KEYS-0292/.test(found) && /^STS-KEYS-0292/.test(signed),
           'E1. the ' + (which === 'ml' ? 'ML-DSA' : 'P-384') + ' half ' +
           'missing at a resolution: STS-KEYS-0292, and nothing signed',
           found + ' | ' + signed);
    }
    const live = await stsCrypto.generatePkcs11CompositeKeyPairAsync(
      held.token, held.uri, 'ML-DSA-65-ES384', 'live');
    const liveRef = live.privateKey.ref;
    await stsCrypto.signJwsAsync({ sub: 'warm' }, liveRef,
                                 { algorithm: 'ML-DSA-65-ES384' });
    destroyHalf(stsCrypto.hsmRefOf(liveRef).composite.trad);
    const underHeld = await refusedWith(function () {
      return stsCrypto.signJwsAsync({ sub: 'x' }, liveRef,
                                    { algorithm: 'ML-DSA-65-ES384' });
    });
    note(/^STS-KEYS-0292/.test(underHeld),
         'E2. a half destroyed under a key already held: the signature is ' +
         'STS-KEYS-0292, and no half-signature comes back', underHeld);

    // ------------------------------------------------------------------ I
    // The second half cannot be made: the first is destroyed, not left.
    const beforeOrphan = objectsOn();
    binding.failGenerate(0x1040);
    const orphan = await refusedWith(function () {
      return stsCrypto.generatePkcs11CompositeKeyPairAsync(held.token,
        held.uri, 'ML-DSA-87-ES384', 'orphan');
    });
    binding.failGenerate(null);
    note(/^STS-KEYS-0294/.test(orphan) && objectsOn() === beforeOrphan,
         'I1. the P-384 half refused after the ML-DSA half was made: ' +
         'STS-KEYS-0294, and the ML-DSA half destroyed', orphan + ' (' +
         beforeOrphan + ' -> ' + objectsOn() + ')');

    // ------------------------------------------------------------------ F
    const a87 = stsCrypto.hsmRefOf(made['ML-DSA-87-ES384'].privateKey.ref);
    const b87 = stsCrypto.hsmRefOf(p87.priv);
    const mixed = refText(Object.assign({}, a87, {
      composite: Object.assign({}, a87.composite,
                               { trad: b87.composite.trad }) }));
    stsCrypto.forgetHsmKeys();
    const mixFound = await refusedWith(function () {
      return stsCrypto.findPkcs11KeyPairAsync(held.token,
                                              stsCrypto.hsmRefOf(mixed));
    });
    const mixSigned = await refusedWith(function () {
      return stsCrypto.signJwsAsync({ sub: 'x' }, mixed,
                                    { algorithm: 'ML-DSA-87-ES384' });
    });
    note(/^STS-KEYS-0293/.test(mixFound) && /^STS-KEYS-0293/.test(mixSigned),
         'F1. one composite\'s ML-DSA half with another\'s P-384 half: ' +
         'STS-KEYS-0293, never a signature', mixFound + ' | ' + mixSigned);
    const wrongSet = refText(Object.assign({}, a87,
                                           { alg: 'ML-DSA-65-ES384' }));
    const setFound = await refusedWith(function () {
      return stsCrypto.findPkcs11KeyPairAsync(held.token,
                                              stsCrypto.hsmRefOf(wrongSet));
    });
    note(/^STS-KEYS-0293/.test(setFound),
         'F2. an ML-DSA-87 half named as an ML-DSA-65-ES384 key\'s: ' +
         'STS-KEYS-0293', setFound);

    // ------------------------------------------------------------------ G
    // The realm's set made off the loop, as the service makes it
    // (`prepareKeySet()`), then its post-quantum set.
    await helpers.prepareKeySet(REALM);
    await helpers.warmPqKeys(REALM);
    const unit = 'jose:ML-DSA-87-ES384';
    const entryOf = function () {
      return (keysNow().pqKeys || []).filter(function (one) {
        return one.alg === 'ML-DSA-87-ES384';
      })[0];
    };
    const current = entryOf();
    note(current && stsCrypto.isHsmKey(current.privateKey),
         'G1. the realm\'s current ML-DSA-87-ES384 key is in the token',
         current && typeof current.privateKey);
    const minted = await helpers.ensureNextGenerations(REALM,
                                                       { units: [unit] });
    const next = helpers.standbyOf(keysNow(), unit).filter(function (one) {
      return one.role === 'next';
    })[0];
    // Read now: once promoted, the standby entry is gone.
    const nextRef = next && next.privateKey;
    const oldHalves = stsCrypto.hsmRefOf(current.privateKey).composite;
    const nextHalves = nextRef && stsCrypto.hsmRefOf(nextRef) &&
      stsCrypto.hsmRefOf(nextRef).composite;
    note(minted.ok && nextHalves && nextHalves.ml !== oldHalves.ml &&
         nextHalves.trad !== oldHalves.trad,
         'G2. a rotation\'s next key is a whole composite in the token, ' +
         'with BOTH halves new', JSON.stringify(nextHalves));

    // ------------------------------------------------------------------ K
    // Signatures in flight while the unit is promoted: each one verifies
    // against exactly one whole public key, the old or the new.
    const oldPub = Buffer.from(current.publicJwk.pub, 'base64url');
    const newPub = Buffer.from(next.publicJwk.pub, 'base64url');
    const inFlight = [];
    for (let i = 0; i < 12; i++) {
      inFlight.push(stsCrypto.signJwsAsync({ n: i }, entryOf().privateKey,
        { algorithm: 'ML-DSA-87-ES384' }));
    }
    const promoted = helpers.promoteGenerations(REALM, { units: [unit] });
    for (let i = 12; i < 24; i++) {
      inFlight.push(Promise.resolve().then(function () {
        return stsCrypto.signJwsAsync({ n: i }, entryOf().privateKey,
                                      { algorithm: 'ML-DSA-87-ES384' });
      }));
    }
    const promotion = await promoted;
    const flown = await Promise.all(inFlight);
    const each = flown.map(function (jws) {
      return (jwsVerifies('ML-DSA-87-ES384', oldPub, jws) ? 1 : 0) +
             (jwsVerifies('ML-DSA-87-ES384', newPub, jws) ? 2 : 0);
    });
    note(promotion.ok && each.every(function (v) {
      return v === 1 || v === 2;
    }), 'K1. 24 signatures made while the unit was promoted each verify ' +
        'against exactly one whole key, old or new',
        JSON.stringify(each) + ' ' + JSON.stringify(promotion.rotated));
    const after = entryOf();
    note(after && after.privateKey === nextRef,
         'K2. the promoted key is the next key\'s one reference, whole',
         after && after.publicJwk.kid);
    const many = await Promise.all([0, 1, 2, 3, 4, 5, 6, 7].map(function (i) {
      return stsCrypto.generatePkcs11CompositeKeyPairAsync(held.token,
        held.uri, i % 2 ? 'ML-DSA-65-ES384' : 'ML-DSA-87-ES384',
        'concurrent-' + i);
    }));
    const ids = new Set();
    many.forEach(function (pair) {
      const c = stsCrypto.hsmRefOf(pair.privateKey.ref).composite;
      ids.add(c.ml);
      ids.add(c.trad);
    });
    note(ids.size === 16, 'K3. eight composites made at once: sixteen ' +
         'distinct halves', ids.size);
    stsCrypto.forgetHsmKeys();
    const refs = many.map(function (pair) {
      return pair.privateKey.ref;
    });
    const resolved = await Promise.all(refs.map(function (ref) {
      return stsCrypto.resolveHsmKeysAsync([ref]);
    }));
    const sigs = await Promise.all(Array.from({ length: 32 }, function (_, i) {
      const pair = many[i % many.length];
      return stsCrypto.signJwsAsync({ i: i }, pair.privateKey.ref,
        { algorithm: i % 2 ? 'ML-DSA-65-ES384' : 'ML-DSA-87-ES384' })
        .then(function (jws) {
          return jwsVerifies(i % 2 ? 'ML-DSA-65-ES384' : 'ML-DSA-87-ES384',
                             pair.publicKey.raw, jws);
        });
    }));
    note(resolved.reduce(function (s, n) { return s + n; }, 0) === 8 &&
         sigs.every(Boolean),
         'K4. a new thread\'s first use of eight composites at once, and 32 ' +
         'signatures across them at once: every one whole and verifying',
         JSON.stringify(resolved) + ' ' + sigs.filter(Boolean).length);
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function runChild(which) {
  log.debug("Entering runChild(). " + which);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-pkcs11c-'));
  const out = path.join(dir, 'findings.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_(?!TEST_)|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, {
        LOG_LEVEL: 'fatal', PC_ROOT: ROOT, PC_OUT: out, PC_DIR: dir,
        PC_WHICH: which,
        PC_PKCS11JS: process.env.STS_TEST_PKCS11JS ||
                     '/opt/pkcs11js/node_modules/pkcs11js',
        PC_SOFTHSM_MODULE: process.env.STS_TEST_SOFTHSM_MODULE ||
                           '/usr/lib/softhsm/libsofthsm2.so' }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in runChild(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    log.debug("Caught in runChild(): " + ((e && e.message) || e));
  }
  log.debug("Leaving runChild().");
  return { findings: findings, result: result };
}

// Whether this image has SoftHSM2 and the binding.
function softHsmHere() {
  log.debug("Entering softHsmHere().");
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
    log.debug("Caught in softHsmHere(): " + ((e && e.message) || e));
    util = false;
  }
  log.debug("Leaving softHsmHere().");
  return util && fs.existsSync(module) && fs.existsSync(binding);
}

function run(t) {
  log.debug("Entering run().");
  const cases = ['fake', 'off'].concat(softHsmHere() ? ['softhsm'] : []);
  cases.forEach(function (which) {
    const got = runChild(which);
    if (t.check(Array.isArray(got.findings) && got.findings.length > 0,
                which + ': the child process reported its findings',
                'exit ' + got.result.status + ' ' +
                String(got.result.stderr || '').slice(-1500))) {
      got.findings.forEach(function (one) {
        t.check(one.ok, one.what, one.detail);
      });
    }
  });
  if (cases.length === 2) {
    t.check(true, 'SKIPPED, NOT PASSED: no SoftHSM2 here, so the refusal ' +
                  'on a real module was not run');
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'pkcs11_composite',
  describe: 'composite ML-DSA-87-ES384 and ML-DSA-65-ES384 keys in a ' +
            'PKCS#11 HSM as two token keys under one reference (#2637): ' +
            'made, published, signing JWS and X.509, verified ' +
            'independently, refused when a half is missing or mismatched ' +
            'or the token cannot take a context, rotated whole, and ' +
            'concurrent — against a fake module with ML-DSA and SoftHSM2',
  run: run
};
