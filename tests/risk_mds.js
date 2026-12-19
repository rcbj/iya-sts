// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: risk_mds.js
//
// ===========================================================================
// THE FIDO METADATA SERVICE (#62 P5, 2026-09-22), in process, on the memory
// store, with a SYNTHETIC BLOB: a root and a signing certificate minted here,
// and entries invented here. No FIDO data is in this repository (the licence
// review on #62: MDS3 is contractual metadata, not open data).
//
//   A. AN ENTRY AS ROWS: one per key the model is listed under; the latest
//      status by date; compromised if any report ever said so; the
//      certification level; the icon dropped.
//   B. THE BLOB VERIFIED (`pki.verifyFidoMdsBlob()`, MDS3 section 3.1.8): a
//      good one; a changed payload; no x5c; a chain to somebody else's root.
//   C. IMPORTED: verified, activated, one row per key.
//   D. NOT NEWER IS REFUSED — a rollback (STS-RISK-0024).
//   E. THE LATEST ONLY: a newer BLOB is active and the older one's rows are
//      gone at once.
//   F. LOOKED UP by AAGUID: a revoked model is compromised; a model not
//      listed and the all-zero AAGUID are unknown, which decides nothing.
//   G. STALE past `nextUpdate` and the grace: nothing is known.
//   H. SCORED: a sign-in with a key whose model is revoked carries
//      `authenticator-compromised` and is HIGH. A familiar sign-in whose
//      model scores below 0.2 stays LOW until that signal or
//      `compromised-device`; the floor, not the factor alone, then makes
//      it HIGH, and a rescore does the same when the stored score times
//      50 does not.
//   I. A BLOB SIGNED UNDER ANOTHER ROOT is refused (STS-RISK-0022) and
//      recorded as a refused version.
//   J. THE SIGNATURE OVERRIDE (an upload's checkbox): a BLOB whose
//      signature does not verify is LOADED, recorded `overridden` with the
//      reason and its revocation unchecked; still refused if not newer, if
//      its payload is not a BLOB, and for any dataset but fido.mds3.
//   K. AN x5c ENDING BELOW THE ROOT, as FIDO's does, loads under hard-fail
//      (the walk is handed the verified path, anchor included); a
//      revocation status that cannot be established is loaded under the
//      override, and a REVOKED chain is refused even then.
//   L. THE ADMINISTRATOR'S LOOKUP (#1080, `describeAuthenticator()`): the
//      kind told by the key's shape, each reason for saying nothing said
//      (no BLOB, unlisted, the all-zero AAGUID, no key at all), the model
//      when listed, a stale BLOB still answered and marked, the view's
//      `authenticatorLookup` and the page that draws it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const config = require('../common/config');
const pki = require('../common/pki');
const x509 = require('../common/crypto_impl/x509');
const keyMaterial = require('../common/crypto_impl/key_material');
const riskStore = require('../risk/risk_store');
const riskDatasets = require('../risk/risk_datasets');
const riskTerms = require('../risk/risk_terms');
const riskEngine = require('../risk/risk_engine');
const riskAdmin = require('../admin-ui/risk_admin');

const log = require('bunyan').createLogger({ name: 'risk_mds',
  level: process.env.LOG_LEVEL || 'info' });

const REVOKED = '11111111-2222-4333-8444-555555555555';
const CERTIFIED = '66666666-7777-4888-9999-aaaaaaaaaaaa';
const DAY = 86400000;

// A root and a signing certificate under it, as FIDO's chain is shaped.
async function hierarchy(name) {
  log.debug("Entering hierarchy().");
  const rootPair = await keyMaterial.generateKeyPair('rsa-2048');
  const root = await x509.issueCertificate({
    subject: [{ name: 'CN', value: name + ' Root' }],
    subjectPublicKey: rootPair.publicPem, signatureAlg: 'sha256-rsa',
    profile: 'root-ca',
    issuer: { privateKeyPem: rootPair.privatePem, keyAlg: 'rsa-2048' },
    extensions: {
      basicConstraints: { present: true, critical: true, ca: true,
                          pathLen: null },
      keyUsage: { present: true, critical: true,
                  usages: ['keyCertSign', 'cRLSign'] } } });
  const signerPair = await keyMaterial.generateKeyPair('rsa-2048');
  const signer = await x509.issueCertificate({
    subject: [{ name: 'CN', value: name + ' MDS signer' }],
    subjectPublicKey: signerPair.publicPem, signatureAlg: 'sha256-rsa',
    profile: 'digital-signature',
    issuer: { certificatePem: root.pem, privateKeyPem: rootPair.privatePem,
              keyAlg: 'rsa-2048' },
    extensions: {
      basicConstraints: { present: true, critical: true, ca: false },
      keyUsage: { present: true, critical: true,
                  usages: ['digitalSignature'] } } });
  log.debug("Leaving hierarchy().");
  return { rootPem: root.pem, signerPem: signer.pem,
           signerKey: signerPair.privatePem };
}

function derOf(pem) {
  log.debug("Entering derOf().");
  log.debug("Leaving derOf().");
  return String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
}

// A BLOB: an RS256 JWS over the payload, the chain in x5c. `withoutRoot`
// shapes the x5c as FIDO's is, ending BELOW the root.
function blobOf(h, payload, withoutRoot) {
  log.debug("Entering blobOf().");
  const x5c = withoutRoot ? [derOf(h.signerPem)]
                          : [derOf(h.signerPem), derOf(h.rootPem)];
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT',
    x5c: x5c })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = nodeCrypto.sign('sha256', Buffer.from(header + '.' +
                                                          body),
                                    h.signerKey).toString('base64url');
  log.debug("Leaving blobOf().");
  return header + '.' + body + '.' + signature;
}

function payloadOf(no, nextUpdateMs) {
  log.debug("Entering payloadOf().");
  log.debug("Leaving payloadOf().");
  return {
    legalHeader: 'A synthetic BLOB for a test.', no: no,
    nextUpdate: new Date(nextUpdateMs).toISOString().slice(0, 10),
    entries: [
      { aaguid: REVOKED,
        metadataStatement: { description: 'Synthetic key, since revoked',
                             protocolFamily: 'fido2', icon: 'data:,x' },
        statusReports: [
          { status: 'FIDO_CERTIFIED_L1', effectiveDate: '2021-01-01' },
          { status: 'REVOKED', effectiveDate: '2025-06-01' }] },
      { aaguid: CERTIFIED,
        attestationCertificateKeyIdentifiers: ['ab01', 'AB02'],
        metadataStatement: { description: 'Synthetic key, certified',
                             protocolFamily: 'fido2' },
        statusReports: [
          { status: 'FIDO_CERTIFIED_L2', effectiveDate: '2022-01-01' }] }
    ] };
}

async function run(t) {
  log.debug("Entering run().");
  riskStore.reset();
  riskDatasets.forget();
  const now = Date.now();

  // --- A. an entry as rows ------------------------------------------------
  const rows = riskDatasets.mdsRowsOf(payloadOf(1, now).entries[0]);
  const certifiedRows = riskDatasets.mdsRowsOf(payloadOf(1, now).entries[1]);
  t.check(rows.length === 1 && rows[0].compromised === true &&
          rows[0].latestStatus === 'REVOKED' &&
          rows[0].certificationLevel === 'FIDO_CERTIFIED_L1' &&
          !rows[0].metadataStatement.icon,
          'A1. a revoked model: compromised, its latest status REVOKED, its ' +
          'certification kept, and no icon', JSON.stringify(rows[0]));
  t.check(certifiedRows.length === 3 &&
          certifiedRows.map(function (r) { return r.keyKind; }).join() ===
            'aaguid,acki,acki' && certifiedRows[2].key === 'ab02' &&
          certifiedRows[0].compromised === false,
          'A2. one row per key a model is listed under, keys lower-cased',
          JSON.stringify(certifiedRows.map(function (r) {
            return r.keyKind + ':' + r.key;
          })));

  // --- B. the BLOB verified ------------------------------------------------
  const fido = await hierarchy('Synthetic FIDO');
  const other = await hierarchy('Somebody Else');
  const good = blobOf(fido, payloadOf(5, now + 30 * DAY));
  const ok = await pki.verifyFidoMdsBlob(good, { anchorsPem: fido.rootPem });
  t.check(ok.ok && ok.payload.no === 5 && ok.chainPems.length === 2,
          'B1. a BLOB signed under the anchor verifies', ok.reason);
  const parts = good.split('.');
  const tampered = parts[0] + '.' + Buffer.from(JSON.stringify(
    payloadOf(99, now))).toString('base64url') + '.' + parts[2];
  const bad = await pki.verifyFidoMdsBlob(tampered,
                                          { anchorsPem: fido.rootPem });
  t.check(!bad.ok && /signature/.test(bad.reason),
          'B2. a changed payload does not', bad.reason);
  const bare = Buffer.from(JSON.stringify({ alg: 'RS256' }))
    .toString('base64url') + '.' + parts[1] + '.' + parts[2];
  const noChain = await pki.verifyFidoMdsBlob(bare,
                                              { anchorsPem: fido.rootPem });
  t.check(!noChain.ok && /x5c/.test(noChain.reason),
          'B3. nor one with no x5c', noChain.reason);
  const elsewhere = await pki.verifyFidoMdsBlob(
    blobOf(other, payloadOf(5, now)), { anchorsPem: fido.rootPem });
  t.check(!elsewhere.ok && /chain/.test(elsewhere.reason),
          'B4. nor one whose chain ends at somebody else\'s root',
          elsewhere.reason);

  // --- B5. FIDO's RSA-2048 signer under product's peer floor (#3005) ------
  // FIDO signs the real BLOB with RSA-2048; keys.peerRsaMinBits is 3072 in
  // product. risk.mdsAcceptRsa2048, on by default, holds the BLOB to RFC
  // 7518's 2048 instead; off, the peer floor refuses it.
  // In product: development skips the size check altogether
  // (mode.usesBrokenAlgorithms), as tests/acme_jws.js says.
  config.setOverride('global.mode', 'product');
  config.setOverride('keys.peerRsaMinBits', 3072);
  const at3072 = await pki.verifyFidoMdsBlob(good,
                                             { anchorsPem: fido.rootPem });
  config.setOverride('risk.mdsAcceptRsa2048', false);
  const strict = await pki.verifyFidoMdsBlob(good,
                                             { anchorsPem: fido.rootPem });
  config.clearOverride('risk.mdsAcceptRsa2048');
  config.clearOverride('keys.peerRsaMinBits');
  config.clearOverride('global.mode');
  t.check(at3072.ok && at3072.payload.no === 5,
          'B5a. under keys.peerRsaMinBits 3072, a BLOB signed with ' +
          'RSA-2048 verifies by default (risk.mdsAcceptRsa2048)',
          at3072.reason);
  t.check(!strict.ok && /3072-bit floor/.test(strict.reason),
          'B5b. and with risk.mdsAcceptRsa2048 off, the peer floor refuses ' +
          'it', strict.reason);

  // --- L0. asked before any BLOB is loaded (#1080) -------------------------
  const before = await riskDatasets.describeAuthenticator(REVOKED);
  t.check(!before.listed && before.why === 'no-blob' &&
          before.keyKind === 'aaguid' && before.key === REVOKED,
          'L0. the administrator\'s lookup says no BLOB is loaded, rather ' +
          'than nothing', JSON.stringify(before));

  // --- C. imported ----------------------------------------------------------
  config.setOverride('risk.mdsTrustAnchors', fido.rootPem);
  await riskTerms.accept({ provider: 'fido-mds3', acceptedBy: 'a test',
                           via: 'upload' });
  const first = await riskDatasets.importVersion({ dataset: 'fido.mds3',
    format: 'fido-mds3-jwt', content: good, source: 'upload' });
  t.check(first.ok && first.activated && first.rows === 4 &&
          first.serial === 5 && first.version === 'no-5',
          'C1. the BLOB is verified, loaded (four keys) and active',
          JSON.stringify(first));

  // --- D. not newer --------------------------------------------------------
  const older = await riskDatasets.importVersion({ dataset: 'fido.mds3',
    format: 'fido-mds3-jwt',
    content: blobOf(fido, payloadOf(4, now + 30 * DAY)), source: 'upload' });
  t.check(!older.ok && /serial number is 4/.test(older.errors[0]),
          'D1. an older BLOB is refused as a rollback (STS-RISK-0024)',
          JSON.stringify(older.errors));

  // --- E. the latest only --------------------------------------------------
  const newer = await riskDatasets.importVersion({ dataset: 'fido.mds3',
    format: 'fido-mds3-jwt',
    content: blobOf(fido, payloadOf(6, now + 30 * DAY)), source: 'upload' });
  const oldRow = await riskStore.lookupFido('fido.mds3', 'no-5', 'aaguid',
                                            REVOKED);
  t.check(newer.ok && newer.activated && oldRow === null,
          'E1. a newer BLOB is active, and the older one\'s rows are gone ' +
          'at once — FIDO\'s terms keep nothing to roll back to',
          JSON.stringify(newer));

  // --- F. looked up --------------------------------------------------------
  const revoked = await riskDatasets.lookupAuthenticator(REVOKED);
  const unlisted = await riskDatasets.lookupAuthenticator(
    '00000000-1111-4222-8333-444444444444');
  const zero = await riskDatasets.lookupAuthenticator(
    '00000000-0000-0000-0000-000000000000');
  t.check(revoked && revoked.model.compromised === true &&
          revoked.version === 'no-6' && unlisted === null && zero === null,
          'F1. a revoked model is compromised; an unlisted model and the ' +
          'all-zero AAGUID are unknown', JSON.stringify(revoked));

  // --- L. the administrator's lookup (#1080) ------------------------------
  // `describeAuthenticator()`: the kind told by the key's shape, the reason
  // said when nothing is listed, the model when it is; and the view and the
  // page that carry it.
  const typedUpper = await riskDatasets.describeAuthenticator(
    '{' + REVOKED.replace(/-/g, '').toUpperCase() + '}');
  t.check(typedUpper.listed && typedUpper.keyKind === 'aaguid' &&
          typedUpper.key === REVOKED && typedUpper.version === 'no-6' &&
          !typedUpper.stale && typedUpper.model.compromised === true &&
          typedUpper.model.description === 'Synthetic key, since revoked' &&
          typedUpper.model.certificationLevel === 'FIDO_CERTIFIED_L1' &&
          typedUpper.model.statusReports.length === 2 &&
          !typedUpper.model.metadataStatement.icon,
          'L1. an AAGUID typed without dashes, in capitals and braces, is ' +
          'found, with its model, certification, status reports and ' +
          'statement (no icon)', JSON.stringify(typedUpper));
  const asked = await Promise.all([
    riskDatasets.describeAuthenticator('00000000-1111-4222-8333-444444444444'),
    riskDatasets.describeAuthenticator('00000000-0000-0000-0000-000000000000'),
    riskDatasets.describeAuthenticator('4E4E#4005'),
    riskDatasets.describeAuthenticator('ab'.repeat(20)),
    riskDatasets.describeAuthenticator('not a key'),
    riskDatasets.describeAuthenticator('1111-2222')]);
  t.check(asked[0].why === 'not-listed' && asked[0].version === 'no-6' &&
          asked[1].why === 'all-zero' &&
          asked[2].keyKind === 'aaid' && asked[2].key === '4e4e#4005' &&
          asked[2].why === 'not-listed' &&
          asked[3].keyKind === 'acki' && asked[3].why === 'not-listed' &&
          asked[4].why === 'not-a-key' && asked[4].keyKind === '' &&
          asked[5].why === 'not-a-key' &&
          asked.every(function (a) { return !a.listed && !a.model; }),
          'L2. each reason for saying nothing is said: unlisted, the ' +
          'all-zero AAGUID, an AAID and a key identifier by shape, and ' +
          'something that is no key', JSON.stringify(asked.map(function (a) {
            return a.keyKind + ':' + a.why;
          })));
  const view = await riskAdmin.riskView({ authenticator: REVOKED });
  t.check(view.authenticatorLookup && view.authenticatorLookup.listed &&
          view.lookup === null,
          'L3. GET /admin/risk?authenticator= (and its /admin-api twin) ' +
          'answers it as authenticatorLookup',
          JSON.stringify(view.authenticatorLookup));
  const RiskPage = require('../admin-ui/web_risk');
  const pageT = require('../admin-ui/web_kit').context({}, true).t;
  const listedHtml = RiskPage.authenticatorHtml(
    JSON.parse(JSON.stringify(view)), pageT);
  const refusedHtml = RiskPage.authenticatorHtml(
    { realm: '', authenticatorLookup: asked[4] }, pageT);
  const formOnly = RiskPage.authenticatorHtml({ realm: '' }, pageT);
  t.check(/name="authenticator"/.test(formOnly) &&
          formOnly.indexOf('risk-authenticator"') < 0 &&
          listedHtml.indexOf('Synthetic key, since revoked') >= 0 &&
          /id="risk-authenticator-compromised"/.test(listedHtml) &&
          listedHtml.indexOf('FIDO_CERTIFIED_L1') >= 0 &&
          /<details><summary>Metadata statement/.test(listedHtml) &&
          /id="risk-authenticator-why">No: that is not an AAGUID/
            .test(refusedHtml) &&
          refusedHtml.indexOf('<details>') < 0,
          'L4. the page draws the form, the listed model with its ' +
          'compromise, and the reason when nothing is listed',
          listedHtml + ' ' + refusedHtml);

  // --- G. stale -------------------------------------------------------------
  const due = await riskDatasets.importVersion({ dataset: 'fido.mds3',
    format: 'fido-mds3-jwt',
    content: blobOf(fido, payloadOf(7, now - 2 * DAY)), source: 'upload' });
  config.setOverride('risk.mdsStaleGraceDays', 7);
  const withinGrace = await riskDatasets.lookupAuthenticator(REVOKED);
  config.setOverride('risk.mdsStaleGraceDays', 0);
  const pastGrace = await riskDatasets.lookupAuthenticator(REVOKED);
  const staleAsked = await riskDatasets.describeAuthenticator(REVOKED);
  config.setOverride('risk.mdsStaleGraceDays', 7);
  t.check(due.ok && withinGrace !== null && pastGrace === null,
          'G1. a BLOB past its nextUpdate answers within the grace, and ' +
          'says nothing after it');
  t.check(staleAsked.listed && staleAsked.stale &&
          staleAsked.version === 'no-7',
          'L5. the administrator\'s lookup still answers from a stale BLOB, ' +
          'and says it is stale (#1080)', JSON.stringify(staleAsked));

  // --- H. scored -----------------------------------------------------------
  const assessed = await riskEngine.assess({ realm: '', subject:
    'urn:uuid:00000000-0000-4000-8000-0000000000f1', sessionId: '',
    door: 'a test', clientId: '',
    context: { address: '192.0.2.44', uaFingerprint: 'fp',
               credential: { kind: 'webauthn', aaguid: REVOKED } },
    userAgent: '' });
  t.check(assessed && assessed.level === 'HIGH' &&
          assessed.signals.some(function (s) {
            return s.signal === 'authenticator-compromised';
          }) && assessed.authenticatorCert === 'FIDO_CERTIFIED_L1' &&
          assessed.datasets['fido.mds3'] === 'no-7',
          'H1. a sign-in with a key whose model is revoked is HIGH, and the ' +
          'assessment records the BLOB that said so',
          JSON.stringify(assessed && { level: assessed.level,
                                       signals: assessed.signals }));

  // A familiar address and browser, and a crowd of other addresses, so the
  // model scores below 0.2. ×50 of that stays under the HIGH line; H1 has
  // no history, so its 1 × 50 is HIGH without the floor. No username, so
  // a compromised device is not also unregistered-device.
  const highLine = Number(config.value('risk.highScorePercent')) / 100;
  const familiar = 'urn:uuid:00000000-0000-4000-8000-000000000965';
  const familiarAddress = '192.0.2.77';
  const familiarFp = 'fp-965';
  async function sign(subject, address, fingerprint, extra) {
    log.debug("Entering sign().");
    const answer = await riskEngine.assess(Object.assign({
      realm: '', subject: subject, sessionId: '', door: 'a test',
      clientId: '', username: '', userAgent: '',
      context: { address: address, uaFingerprint: fingerprint } },
      extra || {}));
    log.debug("Leaving sign().");
    return answer;
  }
  let earlier = 0;
  while (earlier < 8) {
    await sign(familiar, familiarAddress, familiarFp);
    earlier++;
  }
  let crowd = 0;
  while (crowd < 16) {
    const n = crowd + 1;
    const tail = ('000000000000' + n).slice(-12);
    await sign('urn:uuid:00000000-0000-4000-8000-' + tail,
               '198.51.100.' + n, 'fp-crowd-' + n);
    crowd++;
  }
  const plain = await sign(familiar, familiarAddress, familiarFp);
  const plainModel = (plain && plain.signals || []).filter(function (s) {
    return s.signal === 'model';
  })[0];
  const modelScore = plainModel ? Number(plainModel.score) : NaN;
  t.check(plain && plain.level === 'LOW' && modelScore < 0.2 &&
          modelScore * 50 < highLine &&
          (plain.signals || []).every(function (s) {
            return s.signal === 'model';
          }),
          'H2. a familiar sign-in, before either signal, is LOW and the ' +
          'model scores below 0.2, so ×50 stays under the HIGH line',
          JSON.stringify(plain && { level: plain.level, score: plain.score,
                                    model: modelScore }));
  const revokedKey = await sign(familiar, familiarAddress, familiarFp, {
    context: { address: familiarAddress, uaFingerprint: familiarFp,
               credential: { kind: 'webauthn', aaguid: REVOKED } } });
  const revokedModel = (revokedKey && revokedKey.signals || [])
    .filter(function (s) {
      return s.signal === 'model';
    })[0];
  const revokedModelScore = revokedModel && revokedModel.score;
  t.check(revokedKey && revokedKey.level === 'HIGH' &&
          revokedKey.score >= highLine &&
          typeof revokedModelScore === 'number' &&
          revokedModelScore < 0.2 &&
          revokedModelScore * 50 < highLine &&
          revokedKey.signals.some(function (s) {
            return s.signal === 'authenticator-compromised';
          }),
          'H3. the same sign-in with a revoked model is HIGH: the floor, ' +
          'not the factor alone, once the model scores below 0.2',
          JSON.stringify(revokedKey && { level: revokedKey.level,
                                         score: revokedKey.score,
                                         model: revokedModelScore }));
  const device = await riskEngine.assess({
    realm: '', subject: familiar, sessionId: '', door: 'a test',
    clientId: '', username: '', userAgent: '',
    context: { address: familiarAddress, uaFingerprint: familiarFp },
    registeredDevice: { id: 'dev-965', status: 'compromised',
                        via: 'webauthn', ownerMatches: true,
                        compliance: 'compliant' } });
  const deviceModel = (device && device.signals || []).filter(function (s) {
    return s.signal === 'model';
  })[0];
  const deviceModelScore = deviceModel && deviceModel.score;
  t.check(device && device.level === 'HIGH' && device.score >= highLine &&
          typeof deviceModelScore === 'number' &&
          deviceModelScore < 0.2 &&
          deviceModelScore * 50 < highLine &&
          device.signals.some(function (s) {
            return s.signal === 'compromised-device';
          }) && !device.signals.some(function (s) {
            return s.signal === 'compliant-device' ||
                   s.signal === 'unregistered-device';
          }),
          'H4. a compromised device on that same history is HIGH by the ' +
          'floor, and not also "compliant"',
          JSON.stringify(device && { level: device.level,
                                     score: device.score,
                                     model: deviceModelScore }));
  const session = {
    id: 'sess-965',
    user: { sub: familiar, username: '' },
    risk: { score: plain.score, level: 'LOW', signals: [],
            knownContext: true },
    events: [{ context: { address: familiarAddress,
      credential: { kind: 'webauthn', aaguid: REVOKED } } }] };
  const raised = await riskEngine.rescoreSession('', session);
  t.check(raised && raised.level === 'HIGH' && raised.score >= highLine &&
          plain.score * 50 < highLine &&
          raised.signals.indexOf('authenticator-compromised') >= 0,
          'H5. a rescore whose key the metadata has since marked ' +
          'compromised reaches HIGH even when the stored score times 50 ' +
          'does not', JSON.stringify(raised));
  session.risk = raised;
  const again = await riskEngine.rescoreSession('', session);
  t.check(again === null,
          'H6. the signal held, the score already at the line and nothing ' +
          'else fresh is not written again', JSON.stringify(again));
  const heldLow = {
    id: 'sess-965-held',
    user: { sub: familiar, username: '' },
    risk: { score: plain.score, level: 'LOW',
            signals: ['compromised-device'], knownContext: true },
    events: [{ context: { address: familiarAddress } }] };
  const heldRaised = await riskEngine.rescoreSession('', heldLow);
  t.check(heldRaised && heldRaised.level === 'HIGH' &&
          heldRaised.score >= highLine &&
          heldRaised.signals.indexOf('compromised-device') >= 0,
          'H7. a compromising signal already held, the stored score still ' +
          'under the line and nothing fresh, is still raised',
          JSON.stringify(heldRaised));

  // --- I. another root -----------------------------------------------------
  const foreign = await riskDatasets.importVersion({ dataset: 'fido.mds3',
    format: 'fido-mds3-jwt', content: blobOf(other, payloadOf(8, now)),
    source: 'upload' });
  const recorded = (await riskStore.listVersions('', 'fido.mds3'))
    .filter(function (v) { return v.state === 'refused'; });
  t.check(!foreign.ok && /does not verify/.test(foreign.errors[0]) &&
          recorded.length >= 2,
          'I1. a BLOB signed under another root is refused (STS-RISK-0022), ' +
          'and recorded as a refused version, as the rollback was',
          JSON.stringify(foreign.errors));

  // --- J. the signature override ------------------------------------------
  const forced = blobOf(other, payloadOf(9, now + 30 * DAY));
  const unforced = await pki.verifyFidoMdsBlob(forced,
                                               { anchorsPem: fido.rootPem });
  const forcedCheck = await pki.verifyFidoMdsBlob(forced,
    { anchorsPem: fido.rootPem, overrideSignature: true });
  t.check(!unforced.ok && forcedCheck.ok && forcedCheck.payload.no === 9 &&
          /chain/.test(forcedCheck.overridden),
          'J1. under the override a BLOB that does not verify is read, and ' +
          'says why it did not verify', JSON.stringify(forcedCheck.overridden));
  const tamperedCheck = await pki.verifyFidoMdsBlob(tampered,
    { anchorsPem: fido.rootPem, overrideSignature: true });
  t.check(tamperedCheck.ok && /signature/.test(tamperedCheck.overridden),
          'J2. a bad signature under a good chain is overridden too',
          tamperedCheck.reason);
  const notBlob = await pki.verifyFidoMdsBlob(parts[0] + '.' +
    Buffer.from('{"no":1}').toString('base64url') + '.' + parts[2],
    { anchorsPem: fido.rootPem, overrideSignature: true });
  const noChainForced = await pki.verifyFidoMdsBlob(bare,
    { anchorsPem: fido.rootPem, overrideSignature: true });
  t.check(!notBlob.ok && !noChainForced.ok,
          'J3. the override does not admit a payload that is not a BLOB, ' +
          'nor a token with no x5c', notBlob.reason + ' / ' +
          noChainForced.reason);
  const loaded = await riskDatasets.importVersion({ dataset: 'fido.mds3',
    format: 'fido-mds3-jwt', content: forced, source: 'upload',
    overrideSignature: true, actor: 'a test' });
  const loadedRow = (await riskStore.listVersions('', 'fido.mds3'))
    .filter(function (v) { return v.version === 'no-9'; })[0];
  t.check(loaded.ok && loaded.activated && /chain/.test(loaded.overridden) &&
          loadedRow && loadedRow.verification === 'overridden' &&
          /chain/.test(loadedRow.parameters.signatureOverride) &&
          loadedRow.parameters.signatureOverrideBy === 'a test' &&
          /unchecked/.test(loadedRow.parameters.revocation),
          'J4. imported with the override, the BLOB is active, recorded ' +
          '`overridden` with its reason and actor, its revocation unchecked',
          JSON.stringify(loaded) + ' ' + JSON.stringify(loadedRow));
  const forcedOlder = await riskDatasets.importVersion({ dataset: 'fido.mds3',
    format: 'fido-mds3-jwt', content: blobOf(other, payloadOf(8, now)),
    source: 'upload', overrideSignature: true, actor: 'a test' });
  t.check(!forcedOlder.ok && /serial number is 8/.test(forcedOlder.errors[0]),
          'J5. the override does not admit a rollback',
          JSON.stringify(forcedOlder.errors));
  const wrongDataset = await riskDatasets.importVersion({
    dataset: 'iplist.tor-exit', format: 'ip-list', content: '192.0.2.1\n',
    source: 'upload', overrideSignature: true, actor: 'a test' });
  t.check(!wrongDataset.ok &&
          /\(fido\.mds3\) only/.test(wrongDataset.errors[0]),
          'J6. the override is refused for any dataset but fido.mds3 ' +
          '(STS-RISK-0001)', JSON.stringify(wrongDataset.errors));

  // --- K. an x5c that ends below the root, under hard-fail ----------------
  const rootless = blobOf(fido, payloadOf(10, now + 30 * DAY), true);
  const rootlessCheck = await pki.verifyFidoMdsBlob(rootless,
    { anchorsPem: fido.rootPem });
  t.check(rootlessCheck.ok && rootlessCheck.chainPems.length === 2 &&
          derOf(rootlessCheck.chainPems[1]) === derOf(fido.rootPem),
          'K1. an x5c ending below the root (FIDO\'s shape) verifies, and ' +
          'the chain handed on is the verified path, the anchor last',
          rootlessCheck.reason);
  config.setOverride('pki.revocationCheck', 'hard-fail');
  const hardFail = await riskDatasets.importVersion({ dataset: 'fido.mds3',
    format: 'fido-mds3-jwt', content: rootless, source: 'upload' });
  t.check(hardFail.ok && hardFail.activated && !hardFail.overridden,
          'K2. under hard-fail such a BLOB is loaded: the revocation walk ' +
          'ends at the anchor instead of at an issuer nobody presented',
          JSON.stringify(hardFail));
  // A revocation verdict this node cannot establish, and one that says
  // REVOKED — stubbed, because a synthetic chain has nobody to ask.
  const revocation = require('../common/revocation_status');
  const realVerdictFor = revocation.verdictFor;
  let stubbed = { status: 'unknown', refused: true, policy: 'hard-fail',
                  why: 'a synthetic unknown' };
  revocation.verdictFor = async function () {
    return stubbed;
  };
  try {
    const unknownPlain = await riskDatasets.importVersion({
      dataset: 'fido.mds3', format: 'fido-mds3-jwt',
      content: blobOf(fido, payloadOf(11, now + 30 * DAY), true),
      source: 'upload' });
    const unknownForced = await riskDatasets.importVersion({
      dataset: 'fido.mds3', format: 'fido-mds3-jwt',
      content: blobOf(fido, payloadOf(11, now + 30 * DAY), true),
      source: 'upload', version: 'no-11-forced', overrideSignature: true,
      actor: 'a test' });
    const unknownRow = (await riskStore.listVersions('', 'fido.mds3'))
      .filter(function (v) { return v.version === 'no-11-forced'; })[0];
    t.check(!unknownPlain.ok && /unknown status/.test(unknownPlain.errors[0]) &&
            unknownForced.ok && unknownForced.activated &&
            /revocation status could not be established/
              .test(unknownForced.overridden) &&
            unknownRow && unknownRow.verification === 'overridden',
            'K3. a revocation status that cannot be established refuses ' +
            'the BLOB, and the override loads it, recorded `overridden`',
            JSON.stringify(unknownPlain.errors) + ' ' +
            JSON.stringify(unknownForced));
    stubbed = { status: 'revoked', refused: true, policy: 'hard-fail',
                why: 'a synthetic revocation' };
    const revokedForced = await riskDatasets.importVersion({
      dataset: 'fido.mds3', format: 'fido-mds3-jwt',
      content: blobOf(fido, payloadOf(12, now + 30 * DAY), true),
      source: 'upload', overrideSignature: true, actor: 'a test' });
    t.check(!revokedForced.ok && /REVOKED/.test(revokedForced.errors[0]),
            'K4. a signing chain positively REVOKED is refused even under ' +
            'the override', JSON.stringify(revokedForced.errors));
  } finally {
    revocation.verdictFor = realVerdictFor;
    config.clearOverride('pki.revocationCheck');
  }

  config.clearOverride('risk.mdsTrustAnchors');
  config.clearOverride('risk.mdsStaleGraceDays');
  riskStore.reset();
  riskDatasets.forget();
  log.debug("Leaving run().");
}

module.exports = {
  name: 'risk_mds',
  describe: 'the FIDO Metadata Service (#62 P5) with a synthetic BLOB: an ' +
            'entry as rows, the signature and chain verified, a rollback ' +
            'refused, the latest only, a revoked model found by AAGUID, ' +
            'staleness past nextUpdate, a sign-in with such a key HIGH ' +
            'even when the model scores below 0.2, and the administrator\'s ' +
            'signature override, and the administrator\'s lookup of a key ' +
            '(#1080)',
  run: run
};
