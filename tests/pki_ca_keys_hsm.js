// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pki_ca_keys_hsm.js
//
// ===========================================================================
// THE CERTIFICATE AUTHORITY KEYS IN THE HSM BY DEFAULT WHEN THERE IS ONE
// (ASVS 5.0.0 13.3.3, 2026-11-30): `pki.caKeysInHsm`, `common/pki.js`'s
// `caKeyPair()`, x509.js's external signer and `rekey-ca-into-hsm`.
//
// In a CHILD PROCESS per case (the keystore and the hierarchy are the
// process's), with the protocol stack loaded and the keystore persisting
// into a store held in memory:
//
//   * `fake`: the token keys.signingKeyToken names on the fake binding
//     (`tests/tools/fake-pkcs11.js`), its blocking C_Sign made to throw, so
//     every CA signature is shown to be C_SignAsync, off the event loop;
//   * `softhsm`: the same on SoftHSM2, where the image has it (SKIPPED, not
//     passed, where it does not);
//   * `nohsm`: no token configured.
//
// Asserted, with an HSM (fake and SoftHSM2):
//   A. `auto` resolves on, and with the setting `off` a hierarchy is built
//      in software, exactly as before.
//   B. an EXISTING software CA key is not moved when the setting resolves
//      on: every tier is still software, and the PKI view says so.
//   C. the operator's re-key (`rekey-ca-into-hsm`) of an Issuing CA: its new
//      key is in the token, the leaves re-minted under it verify, and a
//      certificate the old key signed still verifies against the old CA
//      certificate. Asked again it is refused (STS-PKI-0316).
//   D. the Intermediate and then the Root re-keyed: every CA of the
//      default realm's branch and the Root is in the token, a NEW branch
//      (a realm met later) is made in the token too, and the chain
//      verifies, leaf to Root.
//   E. the token holds every CA key sensitive, NOT extractable, sign only.
//   F. a CRL and an OCSP answer signed by HSM-held CA keys verify.
//   G. the PKI view (`describeTree().caKeys`) says where each key lives.
// And without an HSM (nohsm):
//   H. `auto` resolves off and says why; a hierarchy is built in software;
//      the re-key is refused (STS-PKI-0315); `on` refuses to build a CA
//      (STS-PKI-0313).
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'pki_ca_keys_hsm',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.CK_ROOT;
  const OUT = process.env.CK_OUT;
  const DIR = process.env.CK_DIR;
  const WHICH = process.env.CK_WHICH;
  const fs = require('fs');
  const nodeCrypto = require('crypto');
  const childProcess = require('child_process');
  const findings = [];
  const tag = WHICH + ': ';
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: tag + what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  const rows = new Map();
  const store = {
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
  fs.writeFileSync(pinFile, '4321');
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_KEYS_KEK_FILE = kekFile;
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_PKCS11_PIN_PROVIDER = 'file';
  process.env.STS_KEYS_PKCS11_PIN_REF = pinFile;
  // A hierarchy built first with the setting OFF, so the re-key has a
  // software CA to move (B, C); `nohsm` starts at the default.
  if (WHICH !== 'nohsm') {
    process.env.STS_PKI_CA_KEYS_IN_HSM = 'off';
  }

  let binding = null;
  if (WHICH === 'softhsm') {
    const conf = DIR + '/softhsm2.conf';
    fs.mkdirSync(DIR + '/tokens');
    fs.writeFileSync(conf, 'directories.tokendir = ' + DIR + '/tokens\n' +
                     'objectstore.backend = file\n');
    process.env.SOFTHSM2_CONF = conf;
    childProcess.execFileSync('softhsm2-util', ['--init-token', '--free',
      '--label', 'signing', '--so-pin', '5678', '--pin', '4321'],
      { stdio: 'ignore', env: process.env });
    binding = require(process.env.CK_PKCS11JS);
    process.env.STS_KEYS_PKCS11_MODULE = process.env.CK_SOFTHSM_MODULE;
    process.env.STS_KEYS_SIGNING_KEY_TOKEN = 'pkcs11:token=signing';
  } else if (WHICH === 'fake') {
    binding = require(ROOT + '/tests/tools/fake-pkcs11.js').fakeBinding({
      tokens: [{ label: 'signing', pin: '4321' }] });
    process.env.STS_KEYS_PKCS11_MODULE = '/fake/libfake-pkcs11.so';
    process.env.STS_KEYS_SIGNING_KEY_TOKEN = 'pkcs11:token=signing';
  }

  // The signature of a CRL or an OCSP answer, checked by node against the
  // issuer's public key: the algorithm read off the document.
  const HASHES = { '1.2.840.113549.1.1.11': 'sha256',
                   '1.2.840.113549.1.1.12': 'sha384',
                   '1.2.840.113549.1.1.13': 'sha512',
                   '1.2.840.10045.4.3.2': 'sha256',
                   '1.2.840.10045.4.3.3': 'sha384',
                   '1.2.840.10045.4.3.4': 'sha512',
                   '1.3.101.112': null };
  function signedBy(tbs, algorithmId, signature, publicKey) {
    if (!(algorithmId in HASHES)) {
      return 'unexpected algorithm ' + algorithmId;
    }
    const ok = nodeCrypto.verify(HASHES[algorithmId], Buffer.from(tbs),
                                 publicKey, Buffer.from(signature));
    return ok ? 'verified' : 'did not verify';
  }

  (async function () {
    const secrets = require(ROOT + '/common/secrets');
    if (binding) {
      secrets.setSdkLoader(function (name) {
        if (name === 'pkcs11js') {
          return binding;
        }
        throw new Error('Cannot find module \'' + name + '\'');
      });
    }
    require(ROOT + '/common/protocol_stack');
    const keystore = require(ROOT + '/common/keystore');
    const helpers = require(ROOT + '/common/helpers');
    const config = require(ROOT + '/common/config');
    const pki = require(ROOT + '/common/pki');
    const revocation = require(ROOT + '/common/pki_revocation');
    const stsCrypto = require(ROOT + '/common/crypto');
    const errorCodes = require(ROOT + '/common/error_codes');
    const pkiAdmin = require(ROOT + '/admin-ui/pki_admin');
    const pkijs = require('pkijs');
    const asn1js = require('asn1js');
    keystore.setStore(store);
    await keystore.start();
    if (WHICH === 'fake') {
      // A blocking C_Sign throws from here on: a CA signature that is not
      // C_SignAsync fails (the realm's own keys are in software).
      binding.slowAsyncOnly(5);
    }
    const started = await pki.start({
      realmIds: [''],
      keySetFor: function (id) {
        return helpers.stsKeysFor.of(id);
      }
    });
    const tiersOf = function () {
      const row = pki.rawRowFor('');
      const proc = pki.rawRowFor(pki.PROCESS_SCOPE);
      const out = [['root', pki.serviceRoot()],
                   ['intermediate', row && row.intermediate],
                   ['process intermediate', proc && proc.intermediate]];
      Object.keys((row && row.issuing) || {}).forEach(function (id) {
        out.push(['issuing ' + id, row.issuing[id]]);
      });
      Object.keys((proc && proc.issuing) || {}).forEach(function (id) {
        out.push(['process issuing ' + id, proc.issuing[id]]);
      });
      return out;
    };
    const where = function () {
      return tiersOf().map(function (p) {
        return p[0] + '=' + (p[1] ? pki.caKeyLocation(p[1]) : 'none');
      }).join(' ');
    };
    const allIn = function (place) {
      return tiersOf().every(function (p) {
        return p[1] && pki.caKeyLocation(p[1]) === place;
      });
    };

    if (WHICH === 'nohsm') {
      // ------------------------------------------------------------ H
      const resolved = pki.caKeysInHsm();
      note(resolved.setting === 'auto' && !resolved.inHsm &&
           /keys\.signingKeyToken/.test(resolved.why),
           'H1. auto resolves off with no HSM configured, and says why',
           JSON.stringify(resolved));
      note(started.ok && allIn('software'),
           'H2. and the hierarchy is built in software, as before',
           where());
      const refused = pki.rekeyIntoHsmProblem('', 'issuing', 'jose');
      note(refused && errorCodes.codeOf(refused) === 'STS-PKI-0315',
           'H3. a re-key into the HSM is refused (STS-PKI-0315)',
           JSON.stringify(refused));
      config.setOverride('pki.caKeysInHsm', 'on');
      const built = await pki.buildScope('ck-on', {});
      note(built && built.ok === false &&
           /pki\.caKeysInHsm is on/.test((built.errors || []).join(' ')),
           'H4. with the setting on, no CA is built without an HSM ' +
           '(STS-PKI-0313)', JSON.stringify(built.errors || built));
      return;
    }

    // ------------------------------------------------------------ A
    note(started.ok && allIn('software') && !pki.caKeysInHsm().inHsm,
         'A1. with pki.caKeysInHsm off, the hierarchy is built in ' +
         'software', where());
    config.setOverride('pki.caKeysInHsm', 'auto');
    const resolved = pki.caKeysInHsm();
    note(resolved.inHsm && resolved.setting === 'auto' &&
         /signing/.test(resolved.token),
         'A2. auto resolves on with the token open and the keystore ' +
         'persisting', JSON.stringify(resolved));

    // ------------------------------------------------------------ B
    note(allIn('software'),
         'B1. a CA key already held is not moved when the setting resolves ' +
         'on', where());
    const viewBefore = pki.describeTree(['']).caKeys;
    note(viewBefore && viewBefore.inHsm && viewBefore.tiers.length >= 3 &&
         viewBefore.tiers.every(function (one) {
           return one.location === 'software';
         }), 'B2. the PKI view says every CA key is in software',
         JSON.stringify(viewBefore && viewBefore.tiers.slice(0, 3)));

    // ------------------------------------------------------------ C
    // A HYBRID DEFAULT FROM HERE ON (the merger's review of #2351): the
    // re-keys below must keep each classical CA classical — a re-key
    // changes where the key lives and nothing else.
    const hybrid = config.setOverride('pki.alternativeKeyAlgorithm',
                                      'ml-dsa-44');
    note(!hybrid || hybrid.ok !== false,
         'C0. the hybrid default is set', JSON.stringify(hybrid));
    const oldJose = pki.rawRowFor('').issuing.jose;
    const oldLeaves = pki.certificatesFor('', 'jose');
    const oldCa = new nodeCrypto.X509Certificate(oldJose.certificatePem);
    const rekeyed = await pkiAdmin.pkiAction({ action: 'rekey-ca-into-hsm',
      scope: '', tier: 'issuing', useCase: 'jose' });
    const newJose = pki.rawRowFor('').issuing.jose;
    note(rekeyed && rekeyed.ok && stsCrypto.isHsmKey(newJose.privateKeyPem) &&
         newJose.serialHex !== oldJose.serialHex,
         'C1. the jose Issuing CA is re-keyed and its new key is in the ' +
         'token', JSON.stringify(rekeyed && (rekeyed.errors || rekeyed.why)));
    const newCa = new nodeCrypto.X509Certificate(newJose.certificatePem);
    const leaves = pki.certificatesFor('', 'jose');
    note(leaves.length > 0 && leaves.every(function (one) {
      return new nodeCrypto.X509Certificate(one.certificatePem)
        .verify(newCa.publicKey);
    }), 'C2. the leaves re-minted under it verify against the new CA',
         leaves.length + ' leaf/leaves');
    note(oldLeaves.length > 0 && oldLeaves.every(function (one) {
      return new nodeCrypto.X509Certificate(one.certificatePem)
        .verify(oldCa.publicKey);
    }), 'C3. what the old key signed still verifies against the old CA ' +
        'certificate', oldLeaves.length + ' old leaf/leaves');
    const again = await pkiAdmin.pkiAction({ action: 'rekey-ca-into-hsm',
      scope: '', tier: 'issuing', useCase: 'jose' });
    note(again && again.ok === false &&
         errorCodes.codeOf(again) === 'STS-PKI-0316',
         'C4. a CA already in the HSM is not re-keyed again (STS-PKI-0316)',
         JSON.stringify(again && again.errors));

    // ------------------------------------------------------------ D
    const inter = await pkiAdmin.pkiAction({ action: 'rekey-ca-into-hsm',
      scope: '', tier: 'intermediate' });
    const branch = pki.rawRowFor('');
    note(inter && inter.ok && stsCrypto.isHsmKey(
      branch.intermediate.privateKeyPem) &&
         Object.keys(branch.issuing).every(function (id) {
           return stsCrypto.isHsmKey(branch.issuing[id].privateKeyPem);
         }),
         'D1. the Intermediate re-keyed: its branch, every Issuing CA ' +
         'with it, is in the token',
         JSON.stringify(inter && (inter.errors || inter.why)));
    const rooted = await pkiAdmin.pkiAction({ action: 'rekey-ca-into-hsm',
      tier: 'root' });
    note(rooted && rooted.ok && allIn('hsm'),
         'D2. the Root re-keyed, every branch rebuilt under it: every CA of ' +
         'the service, the process and the realm is in the token',
         JSON.stringify(rooted && rooted.errors) + ' ' + where());
    // ------------------------------------------------------------ D5
    const ALT_OIDS = ['2.5.29.72', '2.5.29.73', '2.5.29.74'];
    const altOf = function (tier) {
      const parsed = pkijs.Certificate.fromBER(new Uint8Array(
        new nodeCrypto.X509Certificate(tier.certificatePem).raw));
      const ext = (parsed.extensions || []).filter(function (e) {
        return ALT_OIDS.indexOf(e.extnID) >= 0;
      }).map(function (e) {
        return e.extnID;
      });
      return (tier.altKeyAlg || tier.altPrivateKeyPem || ext.length)
        ? (tier.altKeyAlg || 'alt') + ' ' + ext.join(',') : '';
    };
    const hybridTiers = tiersOf().filter(function (p) {
      return p[1] && altOf(p[1]);
    }).map(function (p) {
      return p[0] + ': ' + altOf(p[1]);
    });
    note(hybridTiers.length === 0,
         'D5. under a hybrid default, every classical CA re-keyed into ' +
         'the HSM stays classical: no alternative key or extension',
         hybridTiers.join('; ') || 'none');
    const made = await pki.buildScope('ck-later', {});
    const later = pki.rawRowFor('ck-later');
    note(made.ok && later && stsCrypto.isHsmKey(
      later.intermediate.privateKeyPem) &&
         Object.keys(later.issuing).every(function (id) {
           return stsCrypto.isHsmKey(later.issuing[id].privateKeyPem);
         }), 'D3. a NEW branch is made in the token',
         JSON.stringify(made.errors || ''));
    const root = new nodeCrypto.X509Certificate(
      pki.serviceRoot().certificatePem);
    const nowRow = pki.rawRowFor('');
    const im = new nodeCrypto.X509Certificate(
      nowRow.intermediate.certificatePem);
    const jose = new nodeCrypto.X509Certificate(
      nowRow.issuing.jose.certificatePem);
    const leaf = pki.certificatesFor('', 'jose')[0];
    note(root.verify(root.publicKey) && im.verify(root.publicKey) &&
         jose.verify(im.publicKey) && !!leaf &&
         new nodeCrypto.X509Certificate(leaf.certificatePem)
           .verify(jose.publicKey),
         'D4. the chain verifies, leaf to Root, every signature an HSM ' +
         'key\'s', leaf ? leaf.subject : 'no leaf');

    // ------------------------------------------------------------ E
    const token = secrets.heldSigningToken().token;
    const privs = token.find([{ type: 0x0, value: 3 }]);
    const attrs = privs.map(function (h) {
      const a = token.attributes(h, [0x103, 0x162, 0x108, 0x105, 0x10c,
                                     0x109]);
      const one = function (t) {
        return a.get(t) && a.get(t).length ? a.get(t)[0] : 0;
      };
      return { sensitive: one(0x103), extractable: one(0x162),
               sign: one(0x108), decrypt: one(0x105), derive: one(0x10c),
               signRecover: one(0x109) };
    });
    const wrong = attrs.filter(function (p) {
      return !(p.sensitive === 1 && p.extractable === 0 && p.sign === 1 &&
               p.decrypt === 0 && p.derive === 0 &&
               p.signRecover === 0);
    });
    note(privs.length >= 4 && wrong.length === 0,
         'E1. every CA key in the token is sensitive, not extractable and ' +
         'may only sign (no decrypt, derive or sign-recover)',
         privs.length + ' key(s), ' + wrong.length +
         ' not: ' + JSON.stringify(wrong[0] || attrs[0]));

    // ------------------------------------------------------------ F
    const crl = await revocation.buildCrl('', 'jose');
    let crlVerdict = 'not built';
    if (crl && crl.ok) {
      const parsed = pkijs.CertificateRevocationList.fromBER(
        new Uint8Array(crl.der));
      crlVerdict = signedBy(parsed.tbsView,
        parsed.signatureAlgorithm.algorithmId,
        parsed.signatureValue.valueBlock.valueHexView, jose.publicKey);
    }
    note(crlVerdict === 'verified',
         'F1. a CRL signed by the HSM-held Issuing CA verifies', crlVerdict);
    const imCrl = await revocation.buildCrl('', 'intermediate');
    let imVerdict = 'not built';
    if (imCrl && imCrl.ok) {
      const parsed = pkijs.CertificateRevocationList.fromBER(
        new Uint8Array(imCrl.der));
      imVerdict = signedBy(parsed.tbsView,
        parsed.signatureAlgorithm.algorithmId,
        parsed.signatureValue.valueBlock.valueHexView, im.publicKey);
    }
    note(imVerdict === 'verified',
         'F2. and so does one signed by the HSM-held Intermediate',
         imVerdict);
    let ocspVerdict = 'no openssl here';
    let haveOpenSsl = true;
    try {
      childProcess.execFileSync('openssl', ['version'], { stdio: 'pipe' });
    } catch {
      // The tool is absent: the checks that need it are skipped.
      haveOpenSsl = false;
    }
    if (haveOpenSsl && leaf) {
      const issuerFile = DIR + '/issuer.pem';
      const reqFile = DIR + '/req.der';
      fs.writeFileSync(issuerFile, nowRow.issuing.jose.certificatePem);
      childProcess.execFileSync('openssl', ['ocsp', '-no_nonce', '-issuer',
        issuerFile, '-serial', '0x' + leaf.serialHex, '-reqout', reqFile],
        { stdio: 'pipe' });
      const answer = await revocation.answerOcsp('', 'jose',
                                                 fs.readFileSync(reqFile));
      const response = pkijs.OCSPResponse.fromBER(new Uint8Array(answer.der));
      const basic = new pkijs.BasicOCSPResponse({
        schema: asn1js.fromBER(response.responseBytes.response.valueBlock
          .valueHexView).result });
      ocspVerdict = signedBy(basic.tbsResponseData.tbsView,
        basic.signatureAlgorithm.algorithmId,
        basic.signature.valueBlock.valueHexView, jose.publicKey) + ' (' +
        ((answer.answers || [])[0] || {}).status + ')';
    }
    note(/^verified/.test(ocspVerdict) || ocspVerdict === 'no openssl here',
         'F3. an OCSP answer signed by the HSM-held Issuing CA verifies' +
         (haveOpenSsl ? '' : ' (SKIPPED, not passed: no openssl)'),
         ocspVerdict);

    // ------------------------------------------------------------ G
    const view = pki.describeTree(['']).caKeys;
    note(view && view.inHsm && view.setting === 'auto' &&
         view.tiers.length >= 3 && view.tiers.every(function (one) {
           return one.location === 'hsm';
         }) && view.tiers.some(function (one) {
           return one.tier === 'root' && one.scope === pki.SERVICE_SCOPE;
         }), 'G1. the PKI view says every CA key is in the HSM',
         JSON.stringify(view && view.tiers.slice(0, 2)));
    if (WHICH === 'fake') {
      const blocking = binding.slowAsyncOnly(0);
      note(blocking.length === 0,
           'G2. no blocking C_Sign was made: every CA signature was ' +
           'C_SignAsync', JSON.stringify(blocking));
    }
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function runChild(which) {
  log.debug("Entering runChild(). " + which);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-cakeys-'));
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
        LOG_LEVEL: 'fatal', CK_ROOT: ROOT, CK_OUT: out, CK_DIR: dir,
        CK_WHICH: which,
        CK_PKCS11JS: process.env.STS_TEST_PKCS11JS ||
                     '/opt/pkcs11js/node_modules/pkcs11js',
        CK_SOFTHSM_MODULE: process.env.STS_TEST_SOFTHSM_MODULE ||
                           '/usr/lib/softhsm/libsofthsm2.so' }),
      encoding: 'utf8', timeout: 600000, cwd: ROOT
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
  const cases = ['nohsm', 'fake'].concat(softHsmHere() ? ['softhsm'] : []);
  cases.forEach(function (which) {
    const got = runChild(which);
    if (t.check(Array.isArray(got.findings), which + ': the child process ' +
                'reported its findings',
                'exit ' + got.result.status + ' ' +
                String(got.result.stderr || '').slice(-1500))) {
      got.findings.forEach(function (one) {
        t.check(one.ok, one.what, one.detail);
      });
    }
  });
  if (cases.indexOf('softhsm') < 0) {
    t.check(true, 'SKIPPED, NOT PASSED: no SoftHSM2 here, so the CA keys ' +
                  'were held only to the fake module');
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'pki_ca_keys_hsm',
  describe: 'the certificate authority keys in the HSM by default when one ' +
            'is configured (ASVS 5.0.0 13.3.3): made there under ' +
            'pki.caKeysInHsm auto, non-extractable and sign only, signing ' +
            'certificates, CRLs and OCSP answers off the event loop; an ' +
            'existing software CA key moved only by the operator\'s re-key; ' +
            'nothing changed without an HSM — against a fake module and ' +
            'SoftHSM2',
  run: run
};
