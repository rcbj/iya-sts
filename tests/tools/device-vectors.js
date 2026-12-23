// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: device-vectors.js
//
// ---------------------------------------------------------------------------
// THE REGISTER OF DEVICES (#444, `rust/crates/sts-devices`): one story told
// to Node's register through the administrators' door, `devices_admin.ts`,
// and a few of the register's own functions, and what it answered, told the
// receivers and wrote in the audit log at every step.
//
// WHAT A REGISTER DRAWS AT RANDOM IS NAMED BY WHEN IT WAS FIRST SEEN
// (`Seen`): a device's id, a key's id, and an instant, which the Rust side
// (`tests/device_vectors.rs`) names the same way. A step names an earlier
// one's device as `$name`, and the key it made as `$name.key`.
//
// Written by `tests/tools/crypto-vectors.js` as `devices-node.json`
// (`STS_ONLY=devices`).
// ---------------------------------------------------------------------------

const path = require('path');

const log = require('bunyan').createLogger({ name: 'device-vectors',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ANN = 'dv-ann';
const BOB = 'dv-bob';
const HOST = 'dv-host';
const APP = 'dv-app';

/**
 * Names what is random by when it was first seen.
 */
class Seen {
  constructor() {
    log.debug("Entering Seen.constructor().");
    this.names = {};
    this.count = 0;
    log.debug("Leaving Seen.constructor().");
  }

  /**
   * An answer with its random members named.
   *
   * @param {any} answer - what a step answered
   * @returns {any} a copy
   */
  settle(answer) {
    log.debug("Entering Seen.settle().");
    const self = this;
    const text = JSON.stringify(answer === undefined ? null : answer)
      .replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z/g, '<at>')
      .replace(/"at":\d{13}/g, '"at":0')
      .replace(new RegExp('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|' +
                          'k-[A-Za-z0-9_-]{6,}', 'g'),
               function (one) {
                 if (!self.names[one]) {
                   self.count += 1;
                   self.names[one] = '<' + self.count + '>';
                 }
                 return self.names[one];
               });
    log.debug("Leaving Seen.settle().");
    return JSON.parse(text);
  }
}

/**
 * The story: each step is `[door, arguments, name]`.
 *
 * @param {any} made - the keys and certificates the steps use
 * @returns {any[]} the steps
 */
function story(made) {
  log.debug("Entering story().");
  const act = function (action, body, name) {
    log.debug("Entering act().");
    log.debug("Leaving act().");
    return ['action', Object.assign({ action: action }, body), name];
  };
  const steps = [
    ['list', {}], ['monitor', {}], ['new', {}],
    act('create', { owner: ANN, label: 'Ann laptop', platform: 'macos',
      model: 'MacBook', os: 'macOS 16', applications: [APP] }, 'laptop'),
    act('create', { owner: HOST, ownerKind: 'application',
      label: 'Build host', platform: 'linux' }, 'host'),
    act('create', { label: 'x' }), act('create', { owner: 'dv-nobody' }),
    act('create', { owner: ANN, ownerKind: 'robot' }),
    act('create', { owner: ANN, ownerKind: 'application' }),
    act('create', { owner: ANN, label: 'two\nlines' }),
    act('create', { owner: ANN, platform: 'amiga' }),
    act('create', { owner: ANN, applications: ['dv-no-app'] }),
    ['set', { 'devices.maxPerPerson': 1 }],
    act('create', { owner: ANN, label: 'one too many' }),
    ['set', { 'devices.maxPerPerson': null, 'devices.maxPerApplication': 1 }],
    act('create', { owner: HOST, ownerKind: 'application' }),
    ['set', { 'devices.maxPerApplication': null }],
    act('add-key', { id: '$laptop', keyKind: 'x509', key: made.cert,
      keyLabel: 'device certificate' }, 'x509'),
    act('add-key', { id: '$laptop', kind: 'jwk',
      jwk: JSON.stringify(made.pub) }, 'jwk'),
    act('add-key', { id: '$laptop', kind: 'jwk', value: made.priv }),
    act('add-key', { id: '$laptop', kind: 'jwk',
      value: { kty: 'oct', k: 'c2VjcmV0' } }),
    act('add-key', { id: '$laptop', kind: 'x509', value: 'not one' }),
    act('add-key', { id: '$laptop', kind: 'rsa', value: 'x' }),
    act('add-key', { id: '$laptop', kind: 'jwk', value: '{"kty":' }),
    act('add-key', { id: '$host', kind: 'jwk', value: made.pub }),
    act('add-key', { id: '$laptop', kind: 'jwk', value: made.pub }),
    act('add-key', { id: '$laptop', kind: 'webauthn', value: 'dv-none' }),
    act('add-key', { id: 'nothing', kind: 'jwk', value: made.pub2 }),
    act('add-key', { kind: 'jwk', value: made.pub2 }),
    ['set', { 'devices.maxKeysPerDevice': 2 }],
    act('add-key', { id: '$laptop', kind: 'jwk', value: made.pub2 }),
    ['set', { 'devices.maxKeysPerDevice': null }],
    act('create', { owner: BOB, label: 'Bob tablet', keyKind: 'jwk',
      key: JSON.stringify(made.pub2), applications: APP }, 'tablet'),
    act('update', { id: '$tablet', label: 'Bob slate', os: 'x 2' }),
    act('update', { id: '$tablet', label: 'Bob slate' }),
    act('update', { id: '$tablet', owner: ANN }),
    act('update', { id: '$tablet', owner: BOB, applications: [HOST] }),
    act('update', { id: 'nothing', label: 'x' }),
    act('update', { id: '$tablet', platform: 'amiga' }),
    act('set-compliance', { id: '$laptop', status: 'compliant',
      reason: 'checked' }),
    act('set-compliance', { id: '$laptop', compliance: 'compliant' }),
    act('set-compliance', { id: '$laptop', status: 'fine' }),
    act('set-compliance', { id: 'nothing', status: 'compliant' }),
    ['feed', [{ reports: [
      { id: '$laptop', status: 'not-compliant', reason: 'no disk lock' },
      { thumbprint: made.jkt2, keyKind: 'jwk', status: 'compliant' },
      { certificate: made.cert, status: 'compliant' },
      { certificate: 'not one', status: 'compliant' },
      { thumbprint: made.jkt2, keyKind: 'x509', status: 'compliant' },
      { status: 'compliant' }, { id: '$laptop', status: 'perhaps' },
      { id: 'nothing', status: 'compliant' }] }, 'dv-mdm']],
    ['feed', [{ id: '$host', status: 'compliant' }, '']],
    ['feed', [{ id: 'nothing', status: 'compliant' }, '']],
    ['feed', [{ reports: [] }, '']],
    ['set', { 'devices.complianceFeedMaxReports': 1 }],
    ['feed', [{ reports: [{}, {}] }, 'dv-mdm']],
    ['set', { 'devices.complianceFeedMaxReports': null }],
    ['list', {}], ['list', { ownerKind: 'application' }],
    ['list', { owner: ANN }], ['list', { owner: HOST,
      ownerKind: 'application' }], ['list', { application: HOST }],
    ['list', { compliance: 'compliant' }], ['list', { keyKind: 'x509' }],
    ['list', { attestation: 'attested' }], ['list', { status: 'active' }],
    ['list', { compliance: 'complaint' }], ['list', { q: 'SLATE' }],
    ['list', { q: made.jkt.slice(0, 20) }], ['list', { q: ' dv-ann ' }],
    ['list', { per: '1', page: '99' }], ['list', { per: '2', page: '2' }],
    ['list', { device: '$laptop' }], ['list', { device: 'nothing' }],
    ['list', { device: '' }], ['held', ANN], ['held', 'dv-nobody'],
    ['recognise', { dpopJkt: made.jkt, subject: ANN, clientId: APP }],
    ['recognise', { dpopJkt: made.jkt2, subject: ANN }],
    ['recognise', { dpopJkt: 'nothing', subject: ANN }],
    ['risk', ['$laptop', 'LOW', 'usual']],
    ['risk', ['$laptop', 'LOW', 'usual']],
    ['risk', ['$laptop', 'EXTREME', '']],
    act('set-status', { id: '$laptop', status: 'compromised',
      reason: 'stolen' }),
    ['risk', ['$laptop', 'LOW', 'usual']],
    act('set-status', { id: '$laptop', status: 'compromised' }),
    act('set-status', { id: '$laptop', status: 'lost' }),
    act('set-status', { id: '$laptop', status: 'active' }),
    act('remove-key', { id: '$laptop', key: 'k-none' }),
    act('remove-key', { id: '$laptop', key: '$jwk.key' }),
    act('remove-key', { id: '$laptop', keyId: '$x509.key' }),
    ['monitor', { days: '7' }], ['monitor', {}],
    act('remove', { id: 'nothing' }), act('remove', { device: '$tablet' }),
    act('remove', {}), act('frobnicate', {}), act('', {}),
    ['forget', HOST], ['list', {}], ['monitor', { days: '2' }]
  ];
  log.debug("Leaving story().");
  return steps;
}

/**
 * An extension of a certificate made here.
 *
 * @param {string} oid - its identifier
 * @param {any} value - its value, an asn1js object
 * @returns {any} the extension
 */
function extension(oid, value) {
  log.debug("Entering extension(). " + oid);
  const pkijs = require('pkijs');
  log.debug("Leaving extension().");
  return new pkijs.Extension({ extnID: oid, critical: false,
                               extnValue: value.toBER(false) });
}

/**
 * Android's KeyDescription extension.
 *
 * @param {string} challenge - the attestationChallenge
 * @param {number} level - the security level
 * @returns {any} the extension
 */
function keyDescription(challenge, level) {
  log.debug("Entering keyDescription().");
  const asn1js = require('asn1js');
  const octets = function (text) {
    return new asn1js.OctetString({ valueHex: new Uint8Array(
      Buffer.from(text, 'utf8')).buffer });
  };
  log.debug("Leaving keyDescription().");
  return extension('1.3.6.1.4.1.11129.2.1.17', new asn1js.Sequence({ value: [
    new asn1js.Integer({ value: 300 }), new asn1js.Enumerated({ value: level }),
    new asn1js.Integer({ value: 300 }), new asn1js.Enumerated({ value: level }),
    octets(challenge), octets(''), new asn1js.Sequence({ value: [] }),
    new asn1js.Sequence({ value: [] })] }));
}

/**
 * An Apple App Attest statement for a fresh key.
 *
 * @param {any} kit - tests/webauthn_attestation_kit.js
 * @param {any} anchor - the root that signs
 * @param {any} o - `challenge`, `app`, and what is spoilt: `count`,
 *   `aaguid`, `keyId`
 * @returns {Promise<any>} the key id and the statement
 */
async function appAttest(kit, anchor, o) {
  log.debug("Entering appAttest().");
  const asn1js = require('asn1js');
  const crypto = require('crypto');
  const sha256 = function (data) {
    return crypto.createHash('sha256').update(data).digest();
  };
  const pair = await kit.keyPair('ec');
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  const keyId = sha256(Buffer.concat([Buffer.from([4]), x, y]));
  const count = Buffer.alloc(4);
  count.writeUInt32BE(o.count || 0, 0);
  const aaguid = Buffer.alloc(16);
  aaguid.write(o.aaguid || 'appattest', 'latin1');
  const data = Buffer.concat([sha256(o.app), Buffer.from([0x40]), count,
    aaguid, Buffer.from([0, 32]), keyId,
    kit.cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]]))]);
  const nonce = sha256(Buffer.concat([data, sha256(o.challenge)]));
  const leaf = await kit.certificate({
    subject: [['2.5.4.3', 'Synthetic App Attest key']],
    publicKey: pair.crypto.publicKey, issuer: anchor, ca: false,
    extensions: [extension('1.2.840.113635.100.8.2',
      new asn1js.Sequence({ value: [new asn1js.Constructed({
        idBlock: { tagClass: 3, tagNumber: 1 },
        value: [new asn1js.OctetString({
          valueHex: new Uint8Array(nonce).buffer })] })] }))] });
  log.debug("Leaving appAttest().");
  return { keyId: (o.keyId || keyId).toString('base64'),
           attestation: kit.cbor(new Map([['fmt', 'apple-appattest'],
             ['attStmt', new Map([['x5c', [leaf.der, anchor.der]],
                                  ['receipt', Buffer.from('a receipt')]])],
             ['authData', data]])).toString('base64') };
}

/**
 * A certificate request's id-aa-attestation value: a TPM2_Certify of a P-256
 * key, signed by an attestation key a TPM's maker certified.
 *
 * @param {any} kit - tests/webauthn_attestation_kit.js
 * @param {any} jwk - the key certified
 * @param {any} anchor - the root that certifies the attestation key
 * @param {any} o - `extra` (what the TPM signed over), and what is spoilt:
 *   `name`, `attributes`, `magic`, `kind`, `signed`, `alg`, `hash`, `use`,
 *   `bare` (no public area), `type`, `pss`
 * @returns {Promise<Buffer>} the bundle's DER
 */
async function tpmBundle(kit, jwk, anchor, o) {
  log.debug("Entering tpmBundle().");
  const asn1js = require('asn1js');
  const pkijs = require('pkijs');
  const crypto = require('crypto');
  const number = function (size, value) {
    const out = Buffer.alloc(size);
    out.writeUIntBE(value, 0, size);
    return out;
  };
  const sized = function (bytes) {
    return Buffer.concat([number(2, bytes.length), Buffer.from(bytes)]);
  };
  const named = function (bytes) {
    return Buffer.concat([number(2, 0x000b), bytes]);
  };
  const area = Buffer.concat([number(2, 0x0023), number(2, 0x000b),
    number(4, o.attributes || 0x00060472), sized(Buffer.alloc(0)),
    number(2, 0x0010), number(2, 0x0010), number(2, 0x0003),
    number(2, 0x0010), sized(Buffer.from(jwk.x, 'base64url')),
    sized(Buffer.from(jwk.y, 'base64url'))]);
  const attest = Buffer.concat([number(4, o.magic || 0xff544347),
    number(2, o.kind || 0x8017), sized(named(Buffer.alloc(32, 1))),
    sized(o.extra === undefined ? Buffer.from('freshness') : o.extra),
    Buffer.alloc(17), Buffer.alloc(8),
    sized(named(o.name || crypto.createHash('sha256').update(area).digest())),
    sized(named(Buffer.alloc(32, 2)))]);
  const maker = await kit.keyPair('rsa');
  const certificate = await kit.certificate({ subject: [['2.5.4.3', 'AK']],
    publicKey: maker.crypto.publicKey, issuer: anchor, ca: false,
    extensions: [extension('2.5.29.37', new pkijs.ExtKeyUsage({
      keyPurposes: [o.use || '2.23.133.8.3'] }).toSchema())] });
  const pss = { key: maker.privateKey, saltLength: 32,
                padding: crypto.constants.RSA_PKCS1_PSS_PADDING };
  const raw = crypto.sign(o.hash || 'sha256', o.signed || attest,
                          o.pss ? pss : maker.privateKey);
  const signature = Buffer.concat([number(2, o.pss ? 0x0016 : 0x0014),
    number(2, o.alg || 0x000b), sized(raw)]);
  const octets = function (bytes) {
    return new asn1js.OctetString({ valueHex: new Uint8Array(bytes).buffer });
  };
  const parts = [octets(sized(attest)), octets(signature)]
    .concat(o.bare ? [] : [octets(sized(area))]);
  const statement = new asn1js.Sequence({ value: [
    new asn1js.ObjectIdentifier({ value: o.type || '2.23.133.20.1' }),
    new asn1js.Sequence({ value: parts })] });
  const bundle = new asn1js.Sequence({ value: [
    new asn1js.Sequence({ value: [statement] }),
    new asn1js.Sequence({ value: [asn1js.fromBER(
      new Uint8Array(certificate.der).buffer).result] })] });
  log.debug("Leaving tpmBundle().");
  return Buffer.from(bundle.toBER(false));
}

/**
 * A TPM's attestations in certificate requests, and Node's answer to each.
 *
 * @param {string} root - the repository
 * @param {any} config - `common/config`
 * @param {number} now - the instant of every answer
 * @returns {Promise<any>} the key, the anchor and the cases
 */
async function requests(root, config, now) {
  log.debug("Entering requests().");
  const kit = require(path.join(root, 'tests', 'webauthn_attestation_kit'));
  const errorCodes = require(path.join(root, 'common', 'error_codes'));
  const made = require(path.join(root, 'common', 'device_attestation'));
  const maker = await kit.root('Synthetic TPM', 'ec');
  const pair = await kit.keyPair('ec');
  const other = (await kit.keyPair('ec')).publicKey.export({ format: 'jwk' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const deps = made.DeviceAttestation.defaultDeps();
  const verifier = function (strict) {
    return new made.DeviceAttestation(Object.assign({}, deps, {
      now: function () {
        return now;
      } }, strict ? { mode: { usesBrokenAlgorithms: function () {
        return false;
      } } } : {}));
  };
  const pem = pair.publicKey.export({ type: 'spki', format: 'pem' });
  const kinds = [
    ['no attestation', null], ['an attestation', {}],
    ['no anchor', {}, true], ['another name', { name: Buffer.alloc(32, 3) }],
    ['a key that may leave', { attributes: 0x00060440 }],
    ['another magic', { magic: 0x01020304 }],
    ['a quote', { kind: 0x8018 }],
    ['signed over something else', { signed: Buffer.from('else') }],
    ['SHA-1', { hash: 'sha1', alg: 0x0004 }],
    ['SHA-1 where it is not taken', { hash: 'sha1', alg: 0x0004 }, false,
     true],
    ['PSS', { pss: true }], ['no nonce', { extra: Buffer.alloc(0) }],
    ['a long nonce', { extra: Buffer.alloc(48, 9) }],
    ['a certificate for something else', { use: '1.3.6.1.5.5.7.3.2' }],
    ['no public area', { bare: true }],
    ['a statement of another type', { type: '2.23.133.20.9' }],
    ['another key', { other: true }]
  ];
  const out = [];
  for (const one of kinds) {
    const bundle = one[1] ? await tpmBundle(kit, one[1].other ? other : jwk,
                                            maker, one[1]) : null;
    out.push([one[0], bundle, !!one[2], !!one[3]]);
  }
  out.push(['no bundle at all', Buffer.from('0500', 'hex'), false]);
  out.push(['an empty bundle', Buffer.from('30043000' + '3000', 'hex'),
            false]);
  const cases = [];
  for (const one of out) {
    if (!one[2]) {
      config.setOverride('devices.tpmTrustAnchors', maker.pem);
    }
    const answer = await verifier(one[3]).csrAttestation({
      bundle: one[1], publicKeyPem: pem });
    config.clearOverride('devices.tpmTrustAnchors');
    const extra = answer.extraData;
    cases.push({ name: one[0], unanchored: one[2], strict: !!one[3],
                 bundle: one[1] ? one[1].toString('base64') : null,
                 code: errorCodes.codeOf(answer) || '',
                 extra: extra ? Buffer.from(extra).toString('hex') : null,
                 answer: Object.assign({}, answer, { extraData: undefined }) });
  }
  log.debug("Leaving requests().");
  return { key: pem, tpm: maker.der.toString('base64'), cases: cases };
}

/**
 * Key proofs and App Attest statements, and Node's answer to each.
 *
 * @param {string} root - the repository
 * @param {any} config - `common/config`
 * @returns {Promise<any>} the anchors, the instant, and the cases
 */
async function attestations(root, config) {
  log.debug("Entering attestations().");
  const crypto = require('crypto');
  const kit = require(path.join(root, 'tests', 'webauthn_attestation_kit'));
  const errorCodes = require(path.join(root, 'common', 'error_codes'));
  const made = require(path.join(root, 'common', 'device_attestation'));
  const AUD = 'https://sts.example/portal/devices';
  const NONCE = 'the-challenge-of-the-vectors';
  const APP_ID = 'ABCDE12345.com.example.app';
  const google = await kit.root('Synthetic Google', 'ec');
  const apple = await kit.root('Synthetic Apple', 'ec');
  const now = Date.now();
  const verifier = new made.DeviceAttestation(Object.assign({},
    made.DeviceAttestation.defaultDeps(), { now: function () {
      return now;
    } }));
  const b64u = function (value) {
    return Buffer.from(JSON.stringify(value)).toString('base64url');
  };
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const other = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    .publicKey.export({ format: 'jwk' });
  const token = function (header, claims) {
    const input = b64u(Object.assign({ alg: 'ES256', typ: made.PROOF_TYP,
                                       jwk: jwk }, header)) + '.' +
      b64u(Object.assign({ nonce: NONCE, aud: AUD,
                           iat: Math.floor(now / 1000) }, claims));
    return input + '.' + crypto.sign('sha256', Buffer.from(input),
      { key: pair.privateKey, dsaEncoding: 'ieee-p1363' })
      .toString('base64url');
  };
  const chain = async function (challenge, level, of) {
    const leaf = await kit.certificate({
      subject: [['2.5.4.3', 'Android Keystore Key']],
      publicKey: await crypto.webcrypto.subtle.importKey('jwk', of || jwk,
        { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']),
      issuer: google, ca: false,
      extensions: [keyDescription(challenge, level)] });
    return { x5c: [leaf.der.toString('base64'),
                   google.der.toString('base64')] };
  };
  const plain = await kit.certificate({ subject: [['2.5.4.3', 'Plain']],
    publicKey: await crypto.webcrypto.subtle.importKey('jwk', jwk,
      { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']),
    issuer: google, ca: false });
  const seconds = Math.floor(now / 1000);
  const good = await chain(NONCE, 1);
  const strong = { 'devices.androidMinimumSecurityLevel': 'strongbox' };
  const dev = { 'devices.appleAppAttestAllowDevelopment': true };
  const spoilt = token({}, {});
  const cases = [
    ['a proof', { token: token({}, {}) }],
    ['no JWS', { token: 'one.two' }],
    ['a header that is no JSON', { token: 'one.two.three' }],
    ['no typ', { token: token({ typ: undefined }, {}) }],
    ['another typ', { token: token({ typ: 'dpop+jwt' }, {}) }],
    ['no key', { token: token({ jwk: undefined }, {}) }],
    ['a symmetric key', { token: token({ jwk: { kty: 'oct', k: 'AAAA' } },
                                       {}) }],
    ['another nonce', { token: token({}, { nonce: 'another' }) }],
    ['another audience', { token: token({}, { aud: 'https://else' }) }],
    ['one audience of two', { token: token({}, { aud: ['x', AUD] }) }],
    ['made long ago', { token: token({}, { iat: seconds - 86400 }) }],
    ['made later', { token: token({}, { iat: seconds + 3600 }) }],
    ['no iat', { token: token({}, { iat: undefined }) }],
    ['an Android key', { token: token(good, {}) }],
    ['a StrongBox key', { token: token(await chain(NONCE, 2), {}) }, strong],
    ['a TEE key where StrongBox is asked', { token: token(good, {}) },
     strong],
    ['a software key', { token: token(await chain(NONCE, 0), {}) }],
    ['another attestation challenge',
     { token: token(await chain('another', 1), {}) }],
    ['a certificate of another key',
     { token: token(await chain(NONCE, 1, other), {}) }],
    ['a certificate with no description',
     { token: token({ x5c: [plain.der.toString('base64')] }, {}) }],
    ['x5c that is no list', { token: token({ x5c: 'a' }, {}) }],
    ['x5c of what is no certificate',
     { token: token({ x5c: ['AAAA'] }, {}) }],
    ['an Android key and no root',
     { token: token(good, {}), unanchored: true }],
    ['App Attest', await appAttest(kit, apple, { challenge: NONCE,
                                                 app: APP_ID })],
    ['App Attest for another app',
     await appAttest(kit, apple, { challenge: NONCE, app: 'X.not.ours' })],
    ['App Attest over another challenge',
     await appAttest(kit, apple, { challenge: 'another', app: APP_ID })],
    ['App Attest used before',
     await appAttest(kit, apple, { challenge: NONCE, app: APP_ID,
                                   count: 3 })],
    ['App Attest of development',
     await appAttest(kit, apple, { challenge: NONCE, app: APP_ID,
                                   aaguid: 'appattestdevelop' })],
    ['App Attest of development, allowed',
     await appAttest(kit, apple, { challenge: NONCE, app: APP_ID,
                                   aaguid: 'appattestdevelop' }), dev],
    ['App Attest of another environment',
     await appAttest(kit, apple, { challenge: NONCE, app: APP_ID,
                                   aaguid: 'something' })],
    ['App Attest with another key id',
     await appAttest(kit, apple, { challenge: NONCE, app: APP_ID,
                                   keyId: Buffer.alloc(32, 7) })],
    ['App Attest that is no object',
     { keyId: Buffer.alloc(32).toString('base64'), attestation: 'AAAA' }],
    ['App Attest where no app is named',
     { keyId: '', attestation: '' },
     { 'devices.appleAppAttestAppIds': [] }]
  ];
  // One octet of a signature changed.
  cases.push(['a signature that is not of it', { token:
    spoilt.slice(0, -6) + (spoilt.slice(-6, -5) === 'A' ? 'B' : 'A') +
    spoilt.slice(-5) }]);
  const out = [];
  for (const one of cases) {
    const set = Object.assign({
      'devices.androidAttestationTrustAnchors':
        one[1].unanchored ? '' : google.pem,
      'devices.appleAppAttestTrustAnchors': apple.pem,
      'devices.appleAppAttestAppIds': APP_ID }, one[2]);
    Object.keys(set).forEach(function (key) {
      const done = config.setOverride(key, set[key]);
      if (done && done.ok === false) {
        throw new Error(key + ': ' + JSON.stringify(done));
      }
    });
    const answer = one[1].token
      ? await verifier.verifyJwkProof({ token: one[1].token, nonce: NONCE,
                                        audience: AUD })
      : await verifier.appAttest(Object.assign({ nonce: NONCE }, one[1]));
    Object.keys(set).forEach(function (key) {
      config.clearOverride(key);
    });
    out.push({ name: one[0], sent: one[1], set: one[2] || {},
               code: errorCodes.codeOf(answer) || '', answer: answer });
  }
  log.debug("Leaving attestations().");
  return { now: now, nonce: NONCE, audience: AUD, app: APP_ID,
           google: google.der.toString('base64'),
           apple: apple.der.toString('base64'), cases: out,
           requests: await requests(root, config, now) };
}

/**
 * The vectors.
 *
 * @param {string} ROOT - the repository
 * @returns {any} the set
 */
async function build(ROOT) {
  log.debug("Entering build().");
  require(path.join(ROOT, 'common', 'protocol_stack'));
  const at = function (name) {
    log.debug("Entering at().");
    log.debug("Leaving at().");
    return require(path.join(ROOT, name));
  };
  const config = at('common/config');
  const errorCodes = at('common/error_codes');
  const audit = at('common/audit');
  const signals = at('ssf/account_signals');
  const devices = at('common/devices');
  const recognition = at('common/device_recognition');
  const admin = at('admin-ui/devices_admin');
  const stsCrypto = at('common/crypto');
  const nodeCrypto = require('crypto');
  at('ldap/ldap_server').createUser(ANN, { invent: false,
    attributes: { givenName: 'Ann', sn: 'Device' } });
  at('ldap/ldap_server').createUser(BOB, { invent: false,
    attributes: { givenName: 'Bob', sn: 'Device' } });
  [HOST, APP].forEach(function (id) {
    at('common/applications').createApplication({ identifier: id,
      protocols: ['oauth2'], fields: { oauthClientId: id } });
  });
  const pair = function () {
    log.debug("Entering pair().");
    const keys = nodeCrypto.generateKeyPairSync('ec',
                                                { namedCurve: 'P-256' });
    log.debug("Leaving pair().");
    return { pub: keys.publicKey.export({ format: 'jwk' }),
             priv: keys.privateKey.export({ format: 'jwk' }) };
  };
  const one = pair();
  const two = pair();
  const made = { pub: one.pub, priv: one.priv, pub2: two.pub,
                 jkt: stsCrypto.jwkThumbprint(one.pub),
                 jkt2: stsCrypto.jwkThumbprint(two.pub),
                 cert: stsCrypto.selfSignedRsaCertificate(
                   { commonName: 'dv-device', bits: 2048 }).certPem };

  const told = [];
  ['deviceEvent', 'credentialChanged', 'credentialCompromised',
   'sessionsRevoked'].forEach(function (name) {
    const was = signals[name];
    signals[name] = function (notice) {
      told.push({ signal: name, notice: notice });
      return was.apply(this, arguments);
    };
  });
  const auditWas = audit.audit;
  const rows = [];
  audit.audit = function (row) {
    if (String((row && row.action) || '').indexOf('device.') === 0) {
      rows.push(row);
    }
    return auditWas.apply(this, arguments);
  };

  const held = {};
  const named = function (value) {
    log.debug("Entering named().");
    log.debug("Leaving named().");
    return JSON.parse(JSON.stringify(value).replace(/"\$([a-z0-9.]+)"/g,
      function (all, name) {
        return JSON.stringify(held[name] || all);
      }));
  };
  const doors = {
    list: function (query) { return admin.listView({}, query); },
    monitor: function (query) {
      const view = admin.monitorView({}, query);
      // The process's own tally is another test's.
      delete view.activity;
      view.timeline.rows.forEach(function (row) { delete row.day; });
      return view;
    },
    new: function () { return admin.newView(); },
    set: function (values) {
      Object.keys(values).forEach(function (key) {
        if (values[key] === null) {
          config.clearOverride(key);
        } else {
          config.setOverride(key, values[key]);
        }
      });
      return null;
    },
    action: function (body) {
      return admin.action(body, '', 'the vectors');
    },
    feed: function (args) { return admin.mdmFeed(args[0], args[1]); },
    held: function (who) {
      return devices.listFor(who).map(function (device) {
        return devices.view(device, function () { return false; });
      });
    },
    recognise: function (evidence) {
      return recognition.recognize(evidence);
    },
    risk: function (args) {
      const done = devices.setRiskLevel(args[0], args[1], args[2]);
      delete done.device;
      return done;
    },
    forget: function (who) {
      return devices.forgetOwner(
        devices.list({ ownerKind: 'application', owner: who })
          .map(function (d) { return d.owner; })[0], 'the vectors');
    }
  };
  const seen = new Seen();
  const steps = story(made).map(function (step) {
    told.length = 0;
    rows.length = 0;
    const args = named(step[1]);
    const answer = doors[step[0]](args);
    if (step[2]) {
      held[step[2]] = answer.id;
      held[step[2] + '.key'] = answer.key;
    }
    return { door: step[0], args: step[1], name: step[2] || '',
             code: errorCodes.codeOf(answer) || '',
             answer: seen.settle(answer),
             told: seen.settle(told), audit: seen.settle(rows) };
  });
  audit.audit = auditWas;
  const registration = admin.registrationView({});
  delete registration.settings;
  const proofs = await attestations(ROOT, config);
  log.debug("Leaving build().");
  return { people: [ANN, BOB], applications: [HOST, APP],
           steps: steps, registration: registration,
           schema: devices.SCHEMA, attestations: proofs };
}

module.exports = { build: build };
