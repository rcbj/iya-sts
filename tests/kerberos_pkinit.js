// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kerberos_pkinit.js
//
// ===========================================================================
// PKINIT ON THE KDC (#179, 2026-10-05): A CERTIFICATE AS THE KERBEROS
// PRE-AUTHENTICATION, AND AN ANONYMOUS TICKET AS FAST ARMOR.
//
// What it holds, section by section:
//
//   1. RFC 8636 section 8's KDF vectors through the codec's OtherInfo and
//      `common/crypto.js` section 16 — EXTERNAL answers, so a mistake made
//      the same way on both ends of an exchange is still caught;
//   2. the codec: PA-PK-AS-REP's dhInfo [0] EXPLICIT, as RFC 4556's module
//      says and MIT's client reads, the AuthPack's round trip, and the
//      editor's copy of draft-ietf-kitten-pkinit-pqc (kemInfo [2] EXPLICIT,
//      an AlgorithmIdentifier supportedKDF, KDCKEMInfo), and an ML-DSA
//      SignedData under RFC 9882, including Table 1's digest refusal;
//   3. `spnego_authn.ts` turning `pkinit` into `swk` and `pkinit-hardware`
//      (with hw-authent) into `hwk` — never `pwd`, and `acr "1"`;
//   4. real AS-REQs through `handleMessage()` with a client written here: a
//      smart-card logon certificate enrolled on a person's entry over EST, a
//      freshness token, ECDH, RFC 8636's KDF — the reply's signature, the KDC
//      certificate's EKU and id-pkinit-san, the reply key, the indicators,
//      hw-authent and AD-INITIAL-VERIFIED-CAS in the TGT — and the refusals:
//      no freshness token, another person's certificate, a replayed
//      AuthPack, group-2-sized MODP, no KDF, a revoked certificate, RSA key
//      transport, an ML-KEM-768 exchange, a clientDHNonce on that exchange,
//      an RFC 8636 KDF offered for it, a composite KEM, and an ML-DSA-65
//      KDC key issued beside the default; and MS-PKCA's
//      paChecksum2 (#2125): SHA-256 and SHA-384
//      accepted, a wrong one refused, an unlisted digest refused, SHA-1
//      accepted in development, and krb5.pkinitRequirePaChecksum2;
//   5. anonymous PKINIT: the unsigned AuthPack, the anonymous TGT, the KDC's
//      contribution to its session key (PA-PKINIT-KX), and the TGS refusing
//      to sell anything for it;
//   6. in a PRODUCT-MODE CHILD: a person who must hold a second factor is
//      refused on the password alone and admitted by certificate, and a
//      person with no Kerberos keys at all is admitted by certificate and
//      told to sign in once when they bring a password; and a paChecksum2
//      over SHA-1 refused there, while one over SHA-256 is taken.
//
// WHY IN PROCESS (tests/CLAUDE.md's first question): the vectors need chosen
// inputs, and what the KDC wrote INTO a TGT is sealed under the krbtgt key,
// which only the inside holds. The protocol half — MIT's `kinit -X` and
// `kinit -n` over TCP 88 — is `tests/protocol/sts_kerberos_pkinit.js`.
// Every key pair here is generated at run time; none is in the repository.
// ===========================================================================

const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'kerberos_pkinit',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(3).toString('hex');

// The digests the test client can put in a paChecksum2, by node's name: the
// four MS-PKCA section 2.2.3 lists, and SHA-224, which it does not.
const PACHECKSUM2_OIDS = {
  sha1: '1.3.14.3.2.26',
  sha224: '2.16.840.1.101.3.4.2.4',
  sha256: '2.16.840.1.101.3.4.2.1',
  sha384: '2.16.840.1.101.3.4.2.2',
  sha512: '2.16.840.1.101.3.4.2.3'
};

// Pure ML-KEM, the editor's copy of draft-ietf-kitten-pkinit-pqc.
const KEM_OIDS = {
  'ML-KEM-512': '2.16.840.1.101.3.4.4.1',
  'ML-KEM-768': '2.16.840.1.101.3.4.4.2',
  'ML-KEM-1024': '2.16.840.1.101.3.4.4.3'
};
const HKDF_SHA512 = '1.2.840.113549.1.9.16.3.30';

// The KRB5PrincipalName of RFC 8636 section 8's vectors, and the vectors.
const VECTOR_AS_REQ = Buffer.from('aaaaaaaaaaaaaaaaaaaa', 'hex');
const VECTOR_PK_AS_REP = Buffer.from('bbbbbbbbbbbbbbbbbb', 'hex');
const VECTORS = [
  { kdf: '1.3.6.1.5.2.3.6.1', etype: 18,
    key: 'e6ab38c9413e035bb079201ed0b6b73d8d49a814a737c04ee6649614206f73ad' },
  { kdf: '1.3.6.1.5.2.3.6.2', etype: 18,
    key: '77ef4e48c420ae3fec75109d7981697eed5d295c90c62564f7bfd101fa9bc1d5' }
];

// ---------------------------------------------------------------------------
// 1. THE KDF, AGAINST RFC 8636 SECTION 8.
// ---------------------------------------------------------------------------
function kdfMatchesTheVectors(t) {
  log.debug("Entering kdfMatchesTheVectors().");
  t.log.info('=== 1. RFC 8636 section 8: the KDF vectors ===');
  const cryptoLib = require('../common/crypto');
  const codec = require('../kerberos/krb5_pkinit_codec');
  // The vectors' names are strings MIT's parser reads, so both are
  // NT-PRINCIPAL (1) — the one reading that reproduces them.
  const client = codec.encKrb5PrincipalName('SU.SE',
                                            { type: 1, name: ['lha'] });
  const server = codec.encKrb5PrincipalName('SU.SE',
    { type: 1, name: ['krbtgt', 'SU.SE'] });
  VECTORS.forEach(function (v) {
    const otherInfo = codec.encOtherInfo({ kdf: v.kdf, client: client,
      server: server, etype: v.etype, asReq: VECTOR_AS_REQ,
      pkAsRep: VECTOR_PK_AS_REP });
    const key = cryptoLib.pkinitKdf(v.kdf, Buffer.alloc(256), otherInfo,
                                    v.etype);
    t.equal(Buffer.from(key.key).toString('hex'), v.key,
            'RFC 8636 section 8: ' + v.kdf + ', enctype ' + v.etype);
  });
  const legacy = cryptoLib.pkinitOctetString2Key(18, Buffer.alloc(256, 1));
  const expected = Buffer.concat([
    nodeCrypto.createHash('sha1').update(Buffer.from([0]))
      .update(Buffer.alloc(256, 1)).digest(),
    nodeCrypto.createHash('sha1').update(Buffer.from([1]))
      .update(Buffer.alloc(256, 1)).digest()]).subarray(0, 32);
  t.equal(Buffer.from(legacy.key).toString('hex'), expected.toString('hex'),
          'RFC 4556 section 3.2.3.1: octetstring2key is SHA-1 of a counter ' +
          'octet and the secret, truncated');
  // Node's hkdf refuses an info longer than 1024 bytes. A short info must
  // still match it, so the KEM reply key is RFC 5869 and not a private KDF.
  const ikm = Buffer.alloc(32, 9);
  const shortInfo = Buffer.from('pkinit');
  const viaNode = Buffer.from(nodeCrypto.hkdfSync('sha512', ikm,
    Buffer.alloc(0), shortInfo, 32));
  const viaUs = cryptoLib.pkinitKemHkdf(ikm, shortInfo, 18);
  t.check(Buffer.from(viaUs.key).equals(viaNode),
          'HKDF-SHA-512 with the salt not provided matches node for a ' +
          'short info');
  const longKey = cryptoLib.pkinitKemHkdf(ikm, Buffer.alloc(8000, 7), 18);
  t.check(longKey.etype === 18 && longKey.key.length === 32,
          'the same HKDF accepts an info longer than 1024 bytes, which ' +
          'PkinitKEMSuppPubInfo is');
  log.debug("Leaving kdfMatchesTheVectors().");
}

// ---------------------------------------------------------------------------
// 2. THE CODEC.
// ---------------------------------------------------------------------------
function theCodec(t) {
  log.debug("Entering theCodec().");
  t.log.info('=== 2. the PKINIT codec ===');
  const codec = require('../kerberos/krb5_pkinit_codec');
  const rep = Buffer.from(codec.encPaPkAsRep({
    dhSignedData: Buffer.from('0102', 'hex'), kdf: '1.3.6.1.5.2.3.6.2' }));
  t.equal(rep.subarray(0, 6).toString('hex'), 'a0' +
          rep[1].toString(16).padStart(2, '0') + '30' +
          rep[3].toString(16).padStart(2, '0') + '8002',
          'PA-PK-AS-REP: dhInfo [0] EXPLICIT round DHRepInfo\'s SEQUENCE, ' +
          'then dhSignedData [0] IMPLICIT OCTET STRING — what MIT reads');
  const back = codec.readPaPkAsRep(new Uint8Array(rep));
  t.equal(back.kdf, '1.3.6.1.5.2.3.6.2', 'the KDF reads back');
  const pack = codec.readAuthPack(codec.encAuthPack({
    cusec: 5, ctime: new Date('2026-10-05T00:00:00Z'), nonce: -12345,
    paChecksum: Buffer.alloc(20, 7), freshnessToken: Buffer.from('tok'),
    paChecksum2: { checksum: Buffer.alloc(32, 9),
                   algorithm: '2.16.840.1.101.3.4.2.1' },
    supportedKdfs: ['1.3.6.1.5.2.3.6.2', '1.3.6.1.5.2.3.6.3'] }));
  t.check(pack.nonce === -12345 && pack.cusec === 5 &&
          Buffer.from(pack.freshnessToken).toString() === 'tok' &&
          pack.supportedKdfs.join(',') ===
            '1.3.6.1.5.2.3.6.2,1.3.6.1.5.2.3.6.3',
          'an AuthPack round-trips, a negative (signed 32-bit) nonce as MIT ' +
          'sends one included', JSON.stringify(pack));
  t.check(!!pack.paChecksum2 &&
          pack.paChecksum2.algorithm === '2.16.840.1.101.3.4.2.1' &&
          Buffer.from(pack.paChecksum2.checksum)
            .equals(Buffer.alloc(32, 9)),
          'MS-PKCA 2.2.3: paChecksum2 [5] round-trips, its ' +
          'AlgorithmIdentifier\'s OID read back',
          JSON.stringify(pack.paChecksum2));
  const cryptoLib = require('../common/crypto');
  const kemRep = Buffer.from(codec.encPaPkAsRepKem({
    kemSignedData: Buffer.from('010203', 'hex') }));
  t.equal(kemRep[0], 0xa2,
          'PA-PK-AS-REP: kemInfo [2] EXPLICIT, then KEMRepInfo');
  const kemBack = codec.readPaPkAsRepKem(new Uint8Array(kemRep));
  t.check(Buffer.from(kemBack.kemSignedData)
            .equals(Buffer.from('010203', 'hex')),
          'kemSignedData reads back from A2 / 30 / 80');
  const info = codec.readKdcKemInfo(codec.encKdcKemInfo({
    algorithm: KEM_OIDS['ML-KEM-768'],
    ciphertext: Buffer.from('ct'),
    kdf: HKDF_SHA512,
    nonce: -12345
  }));
  t.check(info.algorithm === KEM_OIDS['ML-KEM-768'] &&
          info.kdf === HKDF_SHA512 && info.nonce === -12345 &&
          Buffer.from(info.ciphertext).toString() === 'ct',
          'KDCKEMInfo round-trips, a signed 32-bit nonce included',
          JSON.stringify({ algorithm: info.algorithm, nonce: info.nonce }));
  const kdfPack = codec.readAuthPack(codec.encAuthPack({
    cusec: 1, ctime: new Date('2026-10-05T00:00:00Z'), nonce: 1,
    supportedKdfs: [HKDF_SHA512],
    kdfEncoding: 'algorithm-identifier' }));
  t.check(kdfPack.supportedKdfs && kdfPack.supportedKdfs.join(',') ===
            HKDF_SHA512,
          'an AlgorithmIdentifier supportedKDF round-trips',
          JSON.stringify(kdfPack.supportedKdfs));
  const supp = Buffer.from(codec.encPkinitKemSuppPubInfo({
    etype: 18, asReq: Buffer.from('aa', 'hex'),
    kemSignedData: Buffer.from('bb', 'hex') }));
  t.equal(supp[0], 0x30,
          'PkinitKEMSuppPubInfo is a SEQUENCE and is not a padata value');
  const offered = cryptoLib.pkinitEphemeralParameters();
  const dh = cryptoLib.pkinitDhParameters();
  t.check(offered.length === dh.length + 3 &&
          Buffer.from(offered[0]).equals(Buffer.from(dh[0])),
          'TD-EPHEMERAL-KEY-PARAMETERS lists the DH groups first, then ' +
          'three pure ML-KEM AlgorithmIdentifiers');
  log.debug("Leaving theCodec().");
}

// Product drops 2048-bit MODP group 14. Development still lists it, which
// is what the length check above relies on.
function acceptedGroups(t) {
  log.debug("Entering acceptedGroups().");
  t.log.info('=== 2b. product drops MODP group 14 ===');
  const config = require('../common/config');
  const cryptoLib = require('../common/crypto');
  const ids = function () {
    log.debug("Entering ids().");
    const out = cryptoLib.pkinitAcceptedGroups().map(function (one) {
      return one.id;
    });
    log.debug("Leaving ids().");
    return out;
  };
  let dev = [];
  let prod = [];
  let prod2048 = [];
  let offered = [];
  config.setOverride('global.mode', 'development');
  try {
    dev = ids();
    config.setOverride('global.mode', 'product');
    prod = ids();
    offered = cryptoLib.pkinitDhParameters();
    config.setOverride('keys.peerRsaMinBits', 2048);
    prod2048 = ids();
  } finally {
    config.clearOverride('keys.peerRsaMinBits');
    config.clearOverride('global.mode');
  }
  t.check(prod2048.indexOf('modp14') >= 0,
          'keys.peerRsaMinBits at 2048 keeps group 14 in product (#2479)',
          prod2048.join(','));
  t.check(dev.indexOf('modp14') >= 0 && dev.indexOf('modp15') >= 0,
          'development still accepts MODP group 14', dev.join(','));
  t.check(prod.indexOf('modp14') < 0 && prod.indexOf('modp15') >= 0 &&
          prod.indexOf('P-256') >= 0,
          'product omits MODP group 14 and keeps group 15 and P-256',
          prod.join(','));
  t.equal(offered.length, cryptoLib.PKINIT_DH_GROUPS.length - 1,
          'product TD-DH-PARAMETERS drops the one group');
  log.debug("Leaving acceptedGroups().");
}

// ---------------------------------------------------------------------------
// 3. SPNEGO'S READING OF THE INDICATORS.
// ---------------------------------------------------------------------------
function spnegoReadsPkinit(t) {
  log.debug("Entering spnegoReadsPkinit().");
  t.log.info('=== 3. what a PKINIT ticket claims at /authn/spnego ===');
  const spnego = require('../kerberos/spnego_authn');
  const factorsFor = spnego.factorsFor;
  const soft = factorsFor(['initial', 'pre-authent'], ['pkinit']);
  t.check(soft.amr.join(',') === 'swk' && soft.acr === '1',
          'pkinit: amr ["swk"], acr "1" — no password was proven',
          JSON.stringify(soft));
  const hard = factorsFor(['initial', 'pre-authent', 'hw-authent'],
                          ['pkinit', 'pkinit-hardware']);
  t.check(hard.amr.join(',') === 'hwk' && hard.acr === '1',
          'pkinit-hardware with hw-authent: amr ["hwk"], acr "1"',
          JSON.stringify(hard));
  const foreign = factorsFor(['pre-authent'], ['pkinit'], false);
  t.check(foreign.amr.join(',') === 'pwd',
          'a foreign realm\'s indicator counts for nothing',
          JSON.stringify(foreign));
  log.debug("Leaving spnegoReadsPkinit().");
}

// ---------------------------------------------------------------------------
// 4 and 5. AS-REQs THROUGH THE KDC, WITH A CLIENT WRITTEN HERE.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE CLIENT, written here: an EST enrolment for a person, and an AS-REQ with
// PA-PK-AS-REQ (or, with `o.password`, PA-ENC-TIMESTAMP) whose reply it
// opens itself — the Diffie-Hellman, RFC 8636's KDF, the enc-part — and
// whose TGT it opens with the krbtgt key to read what the KDC wrote in it.
// One copy, for the development run here and the product child below.
// ---------------------------------------------------------------------------
function makeClient() {
  log.debug("Entering makeClient().");
  const pki = require('../common/pki');
  const realms = require('../common/realms');
  const cryptoLib = require('../common/crypto');
  const keyMaterial = require('../common/crypto_impl/key_material');
  const ldap = require('../ldap/ldap_server');
  const core = require('../common/cert_enrollment');
  require('../kerberos/krb5_person_keys');
  const principals = require('../kerberos/krb5_principals.js');
  const kdc = require('../kerberos/krb5_kdc.js');
  const msgs = require('../kerberos/krb5_messages.js');
  const kcrypto = require('../kerberos/krb5_crypto.js');
  const asn1 = require('../kerberos/krb5_asn1.js');
  const codec = require('../kerberos/krb5_pkinit_codec');
  const REALM = principals.REALM;
  const enrol = async function (who) {
    log.debug("Entering enrol().");
    const pair = await keyMaterial.generateKeyPair('ec-p256');
    const issued = await core.issue({
      family: 'est', profile: 'smartcard-logon',
      principal: { kind: 'person', id: who, admin: false, hasEntry: true,
                   via: 'test' },
      target: { kind: 'person', id: who }, publicKeyPem: pair.publicPem,
      requested: {}, via: 'test'
    });
    log.debug("Leaving enrol().");
    return { ok: !!issued.ok, why: JSON.stringify(issued.errors || ''),
             pair: pair, record: issued.record };
  };
  const derOf = function (pem) {
    log.debug("Entering derOf().");
    log.debug("Leaving derOf().");
    return Buffer.from(String(pem).replace(/-----[^-]+-----/g, '')
                                  .replace(/\s+/g, ''), 'base64');
  };

  // THE CLIENT. `o` chooses what it sends.
  const asReq = async function (who, cert, o) {
    log.debug("Entering asReq().");
    const opts = o || {};
    const anonymous = !!opts.anonymous;
    const body = {
      kdcOptions: anonymous ? [msgs.KDC_OPTION.REQUEST_ANONYMOUS]
        : (opts.kdcOptions || []),
      cname: anonymous ? { type: 11, name: ['WELLKNOWN', 'ANONYMOUS'] }
                       : { type: 1, name: [who] },
      realm: REALM, sname: { type: 2, name: ['krbtgt', REALM] },
      till: opts.till || new Date(Date.now() + 3600000),
      nonce: 4242 + nodeCrypto.randomInt(1000), etypes: [18, 17] };
    if (opts.rtime) {
      body.rtime = opts.rtime;
    }
    const raw = msgs.encKdcReqBody(body);
    const padata = [];
    let ecdh = null;
    let modp = null;
    let kem = null;
    let passwordKey = null;
    if (opts.password) {
      passwordKey = await kcrypto.etypeById(18).stringToKey(opts.password,
        Buffer.from(REALM + who, 'utf8'), null);
      const now = new Date();
      padata.push({ type: msgs.PA_TYPE.ENC_TIMESTAMP,
        value: msgs.encEncryptedData({ etype: 18,
          cipher: await kcrypto.etypeById(18).encrypt(passwordKey,
            kcrypto.KEY_USAGE.AS_REQ_PA_ENC_TIMESTAMP,
            msgs.encPaEncTsEnc(now, now.getMilliseconds() * 1000)) }) });
    } else if (!opts.bare) {
      let spki;
      if (opts.kem === 'composite') {
        // id-MLKEM768-X25519-SHA3-256, refused by OID before encapsulation.
        spki = Buffer.from(asn1.encSequence([
          asn1.encSequence([codec.encOid('1.3.6.1.5.5.7.6.58')]),
          codec.encBitString(new Uint8Array([1, 2]))]));
      } else if (opts.kem) {
        const name = opts.kem === true ? 'ML-KEM-768' : opts.kem;
        const pqc = require('../common/crypto_impl/pqc');
        const pqcX509 = require('../common/crypto_impl/pqc_x509');
        const made = pqc.KEM_ALGS[name].keygen();
        kem = { name: name, secretKey: made.secretKey,
                oid: KEM_OIDS[name] };
        spki = Buffer.from(pqcX509.encodeSpki(name, made.publicKey));
      } else {
      const curve = /^modp/.test(String(opts.dh || '')) ? null
        : 'prime256v1';
      if (curve) {
        ecdh = nodeCrypto.generateKeyPairSync('ec', { namedCurve: curve });
        spki = ecdh.publicKey.export({ type: 'spki', format: 'der' });
      } else {
        // An RFC 3526 MODP group by node's name: 'modp2' (1024 bits,
        // always refused), 'modp14' (2048, refused under a 3072 floor,
        // #2479) or 'modp15' (3072). q is (p - 1) / 2, as the KDC's own
        // TD-DH-PARAMETERS write it (RFC 3279 section 2.3.3).
        const dh = nodeCrypto.getDiffieHellman(opts.dh);
        dh.generateKeys();
        modp = dh;
        const intDer = function (b) {
          const v = (b[0] & 0x80) ? Buffer.concat([Buffer.from([0]), b]) : b;
          return asn1.tlv(0x02, new Uint8Array(v));
        };
        const p = BigInt('0x' + dh.getPrime().toString('hex'));
        const q = Buffer.from(((p - 1n) / 2n).toString(16)
          .padStart(dh.getPrime().length * 2, '0'), 'hex');
        spki = Buffer.from(asn1.encSequence([
          asn1.encSequence([codec.encOid('1.2.840.10046.2.1'),
                            asn1.encSequence([intDer(dh.getPrime()),
                                              intDer(dh.getGenerator()),
                                              intDer(q)])]),
          codec.encBitString(intDer(dh.getPublicKey()))]));
      }
      }
      // MS-PKCA section 2.2.3's paChecksum2, when asked for: the digest
      // named by `opts.paChecksum2`, spoiled with `opts.paChecksum2Wrong`.
      let paChecksum2 = null;
      if (opts.paChecksum2) {
        const sum = nodeCrypto.createHash(opts.paChecksum2).update(raw)
          .digest();
        if (opts.paChecksum2Wrong) {
          sum[0] ^= 0xff;
        }
        paChecksum2 = { checksum: sum,
                        algorithm: PACHECKSUM2_OIDS[opts.paChecksum2] };
      }
      const now = new Date();
      const pack = codec.encAuthPack({
        cusec: (now.getMilliseconds() * 1000) % 1000000, ctime: now,
        nonce: 123456789,
        paChecksum: nodeCrypto.createHash('sha1').update(raw).digest(),
        freshnessToken: opts.token || null,
        paChecksum2: paChecksum2,
        clientPublicValue: opts.noDh ? null : new Uint8Array(spki),
        clientDhNonce: opts.clientDhNonce || null,
        // A KEM success omits supportedKDFs, so the KDC defaults to
        // HKDF-SHA-512. The RFC 8636 OID is the Diffie-Hellman default.
        supportedKdfs: opts.noKdf ? null
          : (opts.supportedKdfs || (opts.kem && opts.kem !== 'composite'
              ? null : ['1.3.6.1.5.2.3.6.2'])),
        kdfEncoding: opts.kdfEncoding || null
      });
      const signed = cryptoLib.pkinitSignedData(anonymous
        ? { contentType: cryptoLib.PKINIT_OID.authData, content: pack }
        : { contentType: cryptoLib.PKINIT_OID.authData, content: pack,
            signerCertDer: derOf(cert.record.certificatePem),
            chainDers: [], privateKey: cert.pair.privatePem });
      padata.push({ type: codec.PA.PK_AS_REQ,
                    value: codec.encPaPkAsReq({ signedAuthPack: signed }) });
    }
    padata.push({ type: codec.PA.AS_FRESHNESS, value: new Uint8Array(0) });
    const bytes = opts.resend || msgs.encKdcReq({
      msgType: msgs.MSG_TYPE.AS_REQ, padata: padata, reqBody: { raw: raw } });
    if (opts.keep) {
      opts.keep.bytes = bytes;
    }
    const reply = await kdc.handleMessage(bytes);
    if (msgs.identify(reply).applicationNumber ===
        msgs.APPLICATION.KRB_ERROR) {
      const e = msgs.readKrbError(reply);
      const token = (e.eDataPaData || []).filter(function (p) {
        return p.type === codec.PA.AS_FRESHNESS;
      })[0];
      log.debug("Leaving asReq(). KRB-ERROR " + e.errorCode);
      return { ok: false, code: e.errorCode, eText: e.eText,
               eData: e.eData || null,
               offered: (e.eDataPaData || []).map(function (p) {
                 return p.type;
               }),
               token: token ? token.value : null };
    }
    const rep = msgs.readKdcRep(reply);
    if (passwordKey) {
      const plain = msgs.readEncKdcRepPart(await kcrypto.etypeById(18)
        .decrypt(passwordKey, kcrypto.KEY_USAGE.AS_REP_ENCPART,
                 rep.encPart.cipher));
      log.debug("Leaving asReq(). AS-REP to a password.");
      return { ok: true, rep: rep, enc: plain,
               flags: msgs.ticketFlagNames(plain.flags), indicators: [] };
    }
    const pkRep = (rep.padata || []).filter(function (p) {
      return p.type === codec.PA.PK_AS_REP;
    })[0];
    const kx = (rep.padata || []).filter(function (p) {
      return p.type === codec.PA.PKINIT_KX;
    })[0];
    const openReply = async function (replyKey, verified, kdcCert,
                                      nonceOk) {
      log.debug("Entering openReply().");
      let enc = null;
      try {
        enc = msgs.readEncKdcRepPart(await kcrypto.etypeById(replyKey.etype)
          .decrypt(replyKey.key, kcrypto.KEY_USAGE.AS_REP_ENCPART,
                   rep.encPart.cipher));
      } catch (e) {
        log.debug("Caught in openReply(): " + ((e && e.message) || e));
        enc = null;
      }
      // What the KDC wrote INTO the TGT, opened with the krbtgt key.
      const krbtgt = principals.find(['krbtgt', REALM], REALM);
      const tgtKey = await principals.longTermKey(krbtgt,
                                                  rep.ticket.encPart.etype);
      const part = msgs.readEncTicketPart(await kcrypto.etypeById(
        rep.ticket.encPart.etype).decrypt(tgtKey,
          kcrypto.KEY_USAGE.KDC_REP_TICKET, rep.ticket.encPart.cipher));
      const carried = await principals.preauthProvider().ticketIndicators(
        part.authorizationData || [],
        { etype: rep.ticket.encPart.etype, key: tgtKey });
      const verifiedCas = (part.authorizationData || []).some(function (ad) {
        if (ad.type !== 1) {
          return false;
        }
        return msgs.readAuthorizationData(asn1.readTlv(ad.data, 0))
          .some(function (one) { return one.type === 9; });
      });
      let kxOk = null;
      if (kx && enc) {
        const contribution = msgs.readEncryptionKey(asn1.readTlv(
          await kcrypto.etypeById(replyKey.etype).decrypt(replyKey.key, 44,
            msgs.readEncryptedData(asn1.readTlv(kx.value, 0)).cipher), 0));
        const combined = cryptoLib.krbFxCf2(contribution, replyKey, 'PKINIT',
                                            'KEYEXCHANGE');
        kxOk = Buffer.from(combined.key).equals(Buffer.from(enc.key.key));
      }
      log.debug("Leaving openReply().");
      return { ok: !!enc, rep: rep, enc: enc, signatureOk: verified.ok,
               kdcCert: kdcCert, nonceOk: nonceOk,
               flags: enc ? msgs.ticketFlagNames(enc.flags) : [],
               indicators: carried.indicators, verifiedCas: verifiedCas,
               kxOk: kxOk, crealm: rep.crealm, sessionKey: enc && enc.key };
    };
    if (kem) {
      const kemRep = codec.readPaPkAsRepKem(pkRep.value);
      const signedReply = cryptoLib.pkinitReadSignedData(
        kemRep.kemSignedData);
      const kdcCert = signedReply.certificates[0];
      const verified = cryptoLib.pkinitVerifySignedData(signedReply,
                                                         kdcCert);
      const info = codec.readKdcKemInfo(new Uint8Array(
        signedReply.eContent));
      const ss = require('../common/crypto_impl/pqc').KEM_ALGS[kem.name]
        .decapsulate(info.ciphertext, kem.secretKey);
      const replyKey = cryptoLib.pkinitKemHkdf(Buffer.from(ss),
        codec.encPkinitKemSuppPubInfo({
          etype: 18, asReq: bytes,
          kemSignedData: kemRep.kemSignedData
        }), 18);
      const opened = await openReply(replyKey, verified, kdcCert,
        info.nonce === 123456789);
      opened.kemWire = pkRep.value[0] === 0xa2;
      opened.kemContent = signedReply.eContentType ===
        cryptoLib.PKINIT_OID.kemKeyData;
      opened.kemAlgorithm = info.algorithm === kem.oid;
      opened.kemKdf = info.kdf === HKDF_SHA512;
      log.debug("Leaving asReq(). AS-REP, ML-KEM.");
      return opened;
    }
    const dh = codec.readPaPkAsRep(pkRep.value);
    const signedReply = cryptoLib.pkinitReadSignedData(dh.dhSignedData);
    const kdcCert = signedReply.certificates[0];
    const verified = cryptoLib.pkinitVerifySignedData(signedReply, kdcCert);
    const keyInfo = codec.readKdcDhKeyInfo(new Uint8Array(
      signedReply.eContent));
    let z;
    if (modp) {
      // The KDC's value is a DER INTEGER (RFC 3279 DHPublicKey); the
      // shared secret is padded to the modulus (RFC 4556 section 3.2.3.1).
      const der = Buffer.from(keyInfo.subjectPublicKey);
      let at = 1;
      let len = der[at++];
      if (len & 0x80) {
        const n = len & 0x7f;
        len = 0;
        for (let i = 0; i < n; i++) {
          len = len * 256 + der[at++];
        }
      }
      const size = modp.getPrime().length;
      const y = BigInt('0x' + der.subarray(at, at + len).toString('hex'));
      const raw = modp.computeSecret(Buffer.from(
        y.toString(16).padStart(size * 2, '0'), 'hex'));
      z = Buffer.concat([Buffer.alloc(Math.max(0, size - raw.length)), raw]);
    } else {
      const kdcPub = nodeCrypto.createPublicKey({ key: {
        kty: 'EC', crv: 'P-256',
        x: Buffer.from(keyInfo.subjectPublicKey.subarray(1, 33))
          .toString('base64url'),
        y: Buffer.from(keyInfo.subjectPublicKey.subarray(33, 65))
          .toString('base64url') }, format: 'jwk' });
      z = nodeCrypto.diffieHellman({ privateKey: ecdh.privateKey,
                                    publicKey: kdcPub });
    }
    const replyKey = cryptoLib.pkinitKdf(dh.kdf, z, codec.encOtherInfo({
      kdf: dh.kdf,
      client: codec.encKrb5PrincipalName(anonymous ? 'WELLKNOWN:ANONYMOUS'
                                                   : REALM, body.cname),
      server: codec.encKrb5PrincipalName(REALM, body.sname), etype: 18,
      asReq: bytes, pkAsRep: pkRep.value }), 18);
    const opened = await openReply(replyKey, verified, kdcCert,
      keyInfo.nonce === 123456789);
    log.debug("Leaving asReq(). AS-REP.");
    return opened;
  };

  log.debug("Leaving makeClient().");
  return { pki: pki, realms: realms, ldap: ldap, core: core,
           principals: principals, kdc: kdc, msgs: msgs, kcrypto: kcrypto,
           asn1: asn1, codec: codec, enrol: enrol, asReq: asReq,
           REALM: REALM };
}

// THE CODE A PKINIT REFUSAL RECORDED. It is never sent (the root CLAUDE.md's
// error-code rule), so it is read where `krb5_kdc.js` gets it: the PKINIT
// provider's checkRequest() is wrapped for one request.
async function refusalCodeOf(c, send) {
  log.debug("Entering refusalCodeOf().");
  const provider = c.principals.pkinitProvider();
  const original = provider.checkRequest;
  let seen = null;
  provider.checkRequest = async function (opts) {
    const result = await original.call(provider, opts);
    seen = result && !result.ok ? result.errorCode : null;
    return result;
  };
  let reply = null;
  try {
    reply = await send();
  } finally {
    delete provider.checkRequest;
  }
  log.debug("Leaving refusalCodeOf().");
  return Object.assign({}, reply, { errorCode: seen });
}

// MS-PKCA's paChecksum2 (#2125, ASVS 5.0.0 11.4.3), in development mode.
async function paChecksum2(t, c, who, cert, token) {
  log.debug("Entering paChecksum2().");
  t.log.info('=== 4c. MS-PKCA paChecksum2 ===');
  const settings = require('../common/config');
  const { asReq } = c;
  const sha256 = await asReq(who, cert, { token: token,
                                          paChecksum2: 'sha256' });
  t.check(sha256.ok, 'a valid paChecksum2 over SHA-256 beside the paChecksum ' +
          'gets a TGT', JSON.stringify(sha256.code || sha256.eText || ''));
  const sha384 = await asReq(who, cert, { token: token,
                                          paChecksum2: 'sha384' });
  t.check(sha384.ok, 'and one over SHA-384',
          JSON.stringify(sha384.code || sha384.eText || ''));
  const wrong = await refusalCodeOf(c, function () {
    return asReq(who, cert, { token: token, paChecksum2: 'sha256',
                              paChecksum2Wrong: true });
  });
  t.check(!wrong.ok && wrong.code === 41 &&
          wrong.errorCode === 'STS-KRB-0261',
          'a paChecksum2 that is not the SHA-256 of the body is ' +
          'KRB_AP_ERR_MODIFIED, STS-KRB-0261', JSON.stringify(wrong));
  const unlisted = await refusalCodeOf(c, function () {
    return asReq(who, cert, { token: token, paChecksum2: 'sha224' });
  });
  t.check(!unlisted.ok && unlisted.code === 79 &&
          unlisted.errorCode === 'STS-KRB-0260',
          'a paChecksum2 over a digest MS-PKCA does not list (SHA-224) is ' +
          'KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED, STS-KRB-0260',
          JSON.stringify(unlisted));
  if (!require('../common/mode').isProduct()) {
    const sha1 = await asReq(who, cert, { token: token,
                                          paChecksum2: 'sha1' });
    t.check(sha1.ok, 'in development, a paChecksum2 over SHA-1 is checked ' +
            'and taken (product refuses it: section 6)',
            JSON.stringify(sha1.code || sha1.eText || ''));
    const sha1Wrong = await refusalCodeOf(c, function () {
      return asReq(who, cert, { token: token, paChecksum2: 'sha1',
                                paChecksum2Wrong: true });
    });
    t.check(!sha1Wrong.ok && sha1Wrong.errorCode === 'STS-KRB-0261',
            'and a wrong one over SHA-1 is still refused: MS-PKCA says a ' +
            'present paChecksum2 "will always be validated"',
            JSON.stringify(sha1Wrong));
  }
  const none = await asReq(who, cert, { token: token });
  t.check(none.ok, 'without krb5.pkinitRequirePaChecksum2, the SHA-1 ' +
          'paChecksum alone still gets a TGT',
          JSON.stringify(none.code || none.eText || ''));
  settings.setOverride('krb5.pkinitRequirePaChecksum2', true);
  let required = null;
  let requiredGood = null;
  try {
    required = await refusalCodeOf(c, function () {
      return asReq(who, cert, { token: token });
    });
    requiredGood = await asReq(who, cert, { token: token,
                                            paChecksum2: 'sha512' });
  } finally {
    settings.clearOverride('krb5.pkinitRequirePaChecksum2');
  }
  t.check(!required.ok && required.code === 79 &&
          required.errorCode === 'STS-KRB-0262',
          'with krb5.pkinitRequirePaChecksum2 on, a request without one is ' +
          'KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED, STS-KRB-0262',
          JSON.stringify(required));
  t.check(requiredGood.ok, 'and one with a valid paChecksum2 over SHA-512 ' +
          'gets a TGT',
          JSON.stringify(requiredGood.code || requiredGood.eText || ''));
  log.debug("Leaving paChecksum2().");
}

// RENEW-TILL IS CAPPED AT THE CERTIFICATE TOO (the review of #897,
// 2026-11-13): RFC 4556 section 3.2.3's "MUST NOT exceed" holds for what a
// renewal can reach, not only for endtime. A certificate of one day: a
// RENEWABLE TGT with the realm's seven-day maximum renews to its notAfter
// and no further, and one whose endtime the certificate already ends is not
// renewable at all.
async function renewTillCapped(t, c, who, token) {
  log.debug("Entering renewTillCapped().");
  t.log.info('=== 4b. renew-till no later than the certificate ===');
  const { msgs, enrol, asReq } = c;
  const settings = require('../common/config');
  settings.setOverride('est.certificateLifetimeDays', 1);
  let short = null;
  try {
    short = await enrol(who);
  } finally {
    settings.clearOverride('est.certificateLifetimeDays');
  }
  t.check(short.ok, 'a one-day smart-card logon certificate is enrolled',
          short.why);
  if (!short.ok) {
    log.debug("Leaving renewTillCapped(). No certificate.");
    return;
  }
  const notAfter = new Date(short.record.notAfter).getTime();
  const renewable = [msgs.KDC_OPTION.RENEWABLE];
  const plain = await asReq(who, short, { token: token,
                                          kdcOptions: renewable });
  const renewTill = plain.enc && plain.enc.renewTill
    ? new Date(plain.enc.renewTill).getTime() : null;
  t.check(plain.ok && plain.flags.indexOf('renewable') !== -1 &&
          renewTill !== null && renewTill <= notAfter &&
          renewTill > new Date(plain.enc.endtime).getTime(),
          'RENEWABLE with no rtime: renewable, its renew-till the ' +
          'certificate\'s notAfter rather than seven days on',
          JSON.stringify({ renewTill: plain.enc && plain.enc.renewTill,
                           notAfter: short.record.notAfter,
                           flags: plain.flags }));
  const asked = await asReq(who, short, { token: token,
    kdcOptions: renewable, rtime: new Date(notAfter + 7 * 86400000) });
  t.check(asked.ok && asked.enc.renewTill &&
          new Date(asked.enc.renewTill).getTime() <= notAfter,
          'an rtime past the certificate is cut to its notAfter',
          JSON.stringify(asked.enc && asked.enc.renewTill));
  settings.setOverride('krb5.ticketLifetimeSeconds', 3 * 86400);
  let ended = null;
  try {
    ended = await asReq(who, short, { token: token, kdcOptions: renewable,
      till: new Date(Date.now() + 3 * 86400000) });
  } finally {
    settings.clearOverride('krb5.ticketLifetimeSeconds');
  }
  t.check(ended.ok &&
          new Date(ended.enc.endtime).getTime() <= notAfter &&
          ended.flags.indexOf('renewable') === -1 && !ended.enc.renewTill,
          'a ticket the certificate ends is issued NOT renewable, with no ' +
          'renew-till', JSON.stringify({ flags: ended.flags,
            renewTill: ended.enc && ended.enc.renewTill }));
  log.debug("Leaving renewTillCapped().");
}

// RFC 9882: an ML-DSA KDC signs the SET OF signed attributes (tag 0x31)
// with SHA-512. Table 1 then refuses SHA-256 for ML-DSA-65 before the
// signature itself is checked, so a broken signature does not matter.
function cmsMlDsa(t) {
  log.debug("Entering cmsMlDsa().");
  t.log.info('=== 2b. an ML-DSA SignedData (RFC 9882) ===');
  const cryptoLib = require('../common/crypto');
  let made = null;
  try {
    made = cryptoLib.selfSignedMlDsaCertificate({
      algorithm: 'ml-dsa-65' });
  } catch (e) {
    log.debug("Caught in cmsMlDsa(): " + ((e && e.message) || e));
    // The tests image is node 24 / OpenSSL 3.5, which can make this key.
    // A runtime that cannot is a failure of this job, not a skip.
    t.check(false, 'this runtime can make an ML-DSA-65 certificate',
            (e && e.message) || String(e));
    log.debug("Leaving cmsMlDsa(). No certificate.");
    return;
  }
  const certDer = Buffer.from(made.certB64, 'base64');
  const signed = cryptoLib.pkinitSignedData({
    contentType: cryptoLib.PKINIT_OID.kemKeyData,
    content: Buffer.from('kem-content'),
    signerCertDer: certDer,
    chainDers: [],
    privateKey: made.privateKeyPem,
    keyAlg: 'ml-dsa-65'
  });
  const read = cryptoLib.pkinitReadSignedData(signed);
  const verified = cryptoLib.pkinitVerifySignedData(read, certDer);
  t.check(verified.ok && verified.digest === 'sha512' &&
          read.eContentType === cryptoLib.PKINIT_OID.kemKeyData,
          'an ML-DSA-65 signer uses SHA-512 and id-pkinit-KEMKeyData',
          JSON.stringify(verified));
  // SHA-512 is 2.16.840.1.101.3.4.2.3. SHA-256 is the same OID with the
  // last byte 0x01. The first two copies sit in digestAlgorithms and in
  // SignerInfo.digestAlgorithm, outside the signer certificate.
  const sha512Oid = Buffer.from('0609608648016503040203', 'hex');
  const broken = Buffer.from(signed);
  let patched = 0;
  let from = 0;
  while (patched < 2) {
    const at = broken.indexOf(sha512Oid, from);
    if (at < 0) {
      break;
    }
    broken[at + sha512Oid.length - 1] = 0x01;
    patched += 1;
    from = at + sha512Oid.length;
  }
  t.check(patched === 2, 'both SHA-512 digest OIDs were found outside ' +
          'the signer certificate', String(patched));
  const bad = cryptoLib.pkinitVerifySignedData(
    cryptoLib.pkinitReadSignedData(broken), certDer);
  t.check(!bad.ok && bad.reason === 'digest',
          'ML-DSA-65 refuses SHA-256 (RFC 9882 Table 1) before the ' +
          'signature is checked', JSON.stringify(bad));
  log.debug("Leaving cmsMlDsa().");
}

async function throughTheKdc(t) {
  log.debug("Entering throughTheKdc().");
  const c = makeClient();
  const { pki, realms, ldap, core, principals, kdc, msgs, kcrypto,
          codec, enrol, asReq } = c;
  if (!pki.hasRoot()) {
    await pki.start({});
  }
  await pki.ensureScope(realms.currentId());
  t.check(!!principals.pkinitProvider(), 'the key source carries the PKINIT ' +
          'provider');
  if (!principals.pkinitProvider()) {
    log.debug("Leaving throughTheKdc(). No provider.");
    return;
  }
  const REALM = principals.REALM;
  const ALICE = 'pkalice' + RUN;
  const BOB = 'pkbob' + RUN;
  [ALICE, BOB].forEach(function (who) {
    ldap.createUser(who, { invent: false, attributes: {
      mail: who + '@example.com' } });
  });
  const alice = await enrol(ALICE);
  t.check(alice.ok, 'a smart-card logon certificate is enrolled for ' +
          ALICE + ' over EST', alice.why);
  if (!alice.ok) {
    log.debug("Leaving throughTheKdc(). No certificate.");
    return;
  }
  t.log.info('=== 4. PKINIT through the KDC ===');
  const first = await asReq(ALICE, alice, { bare: true });
  t.check(!first.ok && first.code === 25 &&
          first.offered.indexOf(codec.PA.PK_AS_REQ) !== -1 &&
          first.offered.indexOf(codec.PA.PKINIT_KX) !== -1 && !!first.token,
          'KDC_ERR_PREAUTH_REQUIRED offers PA-PK-AS-REQ, PA-PKINIT-KX and a ' +
          'freshness token', JSON.stringify(first));
  const noToken = await asReq(ALICE, alice, {});
  t.check(!noToken.ok && noToken.code === 24 && !!noToken.token,
          'without the freshness token: KDC_ERR_PREAUTH_FAILED, with a ' +
          'fresh token in the METHOD-DATA (RFC 8070 section 2.4)',
          JSON.stringify(noToken));
  const keep = {};
  const good = await asReq(ALICE, alice, { token: first.token, keep: keep });
  t.check(good.ok, 'a smart-card logon certificate on the entry gets a TGT',
          JSON.stringify(good.code || good.eText || ''));
  if (good.ok) {
    t.check(good.signatureOk && good.nonceOk, 'the KDCDHKeyInfo is signed ' +
            'with the KDC\'s certificate and echoes the nonce');
    const facts = pki.pkinitCertificateFacts(good.kdcCert);
    const san = codec.readKrb5PrincipalName(new Uint8Array(
      facts.pkinitSans[0] || []));
    t.check(facts.ekus.indexOf('1.3.6.1.5.2.3.5') !== -1 &&
            san.name.name.join('/') === 'krbtgt/' + REALM &&
            san.realm === REALM,
            'the KDC certificate carries id-pkinit-KPKdc and an ' +
            'id-pkinit-san of krbtgt/' + REALM, JSON.stringify(facts.ekus));
    t.check(good.indicators.indexOf('pkinit') !== -1 &&
            good.indicators.indexOf('pkinit-hardware') !== -1 &&
            good.flags.indexOf('hw-authent') !== -1,
            'a smart-card logon certificate over a client key: indicators ' +
            'pkinit and pkinit-hardware, and hw-authent',
            JSON.stringify([good.indicators, good.flags]));
    t.check(good.verifiedCas, 'the TGT carries AD-INITIAL-VERIFIED-CAS');
    t.check(good.kxOk === null, 'a named client gets no PA-PKINIT-KX');
    t.check(new Date(good.enc.endtime).getTime() <=
            new Date(alice.record.notAfter).getTime(),
            'the ticket ends no later than the certificate');
  }
  const replay = await asReq(ALICE, alice, { resend: keep.bytes });
  t.check(!replay.ok && replay.code === 34, 'the same signed AuthPack again ' +
          'is KRB_AP_ERR_REPEAT', JSON.stringify(replay));
  const asBob = await asReq(BOB, alice, { token: first.token });
  t.check(!asBob.ok && asBob.code === 75, ALICE + '\'s certificate for ' +
          BOB + ' is KDC_ERR_CLIENT_NAME_MISMATCH', JSON.stringify(asBob));
  const weak = await asReq(ALICE, alice, { token: first.token,
                                           dh: 'modp2' });
  t.check(!weak.ok && weak.code === 65, 'a 1024-bit MODP group is ' +
          'KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED', JSON.stringify(weak));
  const noKdf = await asReq(ALICE, alice, { token: first.token,
                                            noKdf: true });
  // RFC 4556's OWN KDF IS SHA-1, SO ITS OPT-IN ALONE DOES NOT ADMIT IT IN
  // PRODUCT (ASVS 5.0.0 11.4.1).
  if (require('../common/mode').isProduct()) {
    const pkinitConfig = require('../common/config');
    pkinitConfig.setOverride('crypto.allowLegacyHashes', false);
    pkinitConfig.setOverride('krb5.pkinitLegacyKdf', true);
    const legacyOnly = await asReq(ALICE, alice, { token: first.token,
                                                   noKdf: true });
    pkinitConfig.clearOverride('krb5.pkinitLegacyKdf');
    pkinitConfig.clearOverride('crypto.allowLegacyHashes');
    t.check(!legacyOnly.ok && legacyOnly.code === 100,
            'pkinitLegacyKdf alone does not admit a SHA-1 KDF in product',
            JSON.stringify(legacyOnly));
  }
  t.check(!noKdf.ok && noKdf.code === 100, 'no RFC 8636 KDF, with ' +
          'krb5.pkinitLegacyKdf off, is KDC_ERR_NO_ACCEPTABLE_KDF',
          JSON.stringify(noKdf));
  const noDh = await asReq(ALICE, alice, { token: first.token, noDh: true });
  t.check(!noDh.ok && noDh.code === 81, 'no clientPublicValue (RSA key ' +
          'transport) is KDC_ERR_PUBLIC_KEY_ENCRYPTION_NOT_SUPPORTED',
          JSON.stringify(noDh));
  await renewTillCapped(t, c, ALICE, first.token);
  await paChecksum2(t, c, ALICE, alice, first.token);
  // Pure ML-KEM, the editor's copy of draft-ietf-kitten-pkinit-pqc. The
  // certificate stays the classical smart-card logon one; the KEM is the
  // ephemeral clientPublicValue. These run before the revocation below.
  const kemGood = await asReq(ALICE, alice, { token: first.token,
                                              kem: true });
  t.check(kemGood.ok && kemGood.signatureOk && kemGood.nonceOk &&
          kemGood.kemWire && kemGood.kemContent &&
          kemGood.kemAlgorithm && kemGood.kemKdf &&
          kemGood.indicators.indexOf('pkinit') !== -1 &&
          kemGood.indicators.indexOf('pkinit-hardware') !== -1,
          'an ML-KEM-768 AuthPack agrees the reply key with HKDF-SHA-512 ' +
          'and the TGT carries pkinit and pkinit-hardware',
          JSON.stringify(kemGood.ok ? {
            wire: kemGood.kemWire, content: kemGood.kemContent,
            algorithm: kemGood.kemAlgorithm, kdf: kemGood.kemKdf,
            indicators: kemGood.indicators
          } : kemGood));
  const kemNamed = await asReq(ALICE, alice, {
    token: first.token, kem: true,
    kdfEncoding: 'algorithm-identifier',
    supportedKdfs: [HKDF_SHA512] });
  t.check(kemNamed.ok && kemNamed.kemKdf,
          'an AlgorithmIdentifier supportedKDF of HKDF-SHA-512 is taken',
          JSON.stringify(kemNamed.ok ? { kdf: kemNamed.kemKdf }
                                     : kemNamed));
  const kemNonce = await refusalCodeOf(c, function () {
    return asReq(ALICE, alice, { token: first.token, kem: true,
      clientDhNonce: Buffer.from('abcd'),
      supportedKdfs: ['1.3.6.1.5.2.3.6.2'] });
  });
  t.check(!kemNonce.ok && kemNonce.code === 24 &&
          kemNonce.errorCode === 'STS-KRB-0264',
          'a clientDHNonce on a pure ML-KEM request is ' +
          'KDC_ERR_PREAUTH_FAILED, STS-KRB-0264',
          JSON.stringify(kemNonce));
  const kemKdf = await refusalCodeOf(c, function () {
    return asReq(ALICE, alice, { token: first.token, kem: true,
      supportedKdfs: ['1.3.6.1.5.2.3.6.2'] });
  });
  t.check(!kemKdf.ok && kemKdf.code === 100 &&
          kemKdf.errorCode === 'STS-KRB-0196',
          'an RFC 8636 KDF on a KEM request is ' +
          'KDC_ERR_NO_ACCEPTABLE_KDF, STS-KRB-0196',
          JSON.stringify(kemKdf));
  const composite = await refusalCodeOf(c, function () {
    return asReq(ALICE, alice, { token: first.token,
                                 kem: 'composite' });
  });
  t.check(!composite.ok && composite.code === 65 &&
          composite.errorCode === 'STS-KRB-0195',
          'a composite KEM is refused ' +
          'KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED, STS-KRB-0195',
          JSON.stringify(composite));
  const kdcPqc = await pki.issueKdcKeyPair(realms.currentId(), {
    slot: 'kdc:pqc-test',
    principalNameDer: codec.encKrb5PrincipalName(REALM, {
      type: 2, name: ['krbtgt', REALM] }),
    commonName: 'kdc-pqc', keyAlg: 'ml-dsa-65'
  });
  t.check(kdcPqc.ok && kdcPqc.issued &&
          kdcPqc.issued.keyAlg === 'ml-dsa-65' &&
          Array.isArray(kdcPqc.issued.chainWithoutRootPem),
          'an ML-DSA-65 KDC key is issued in its own slot, beside the ' +
          'cached EC key the exchanges above were signed with',
          JSON.stringify(kdcPqc.ok ? { keyAlg: kdcPqc.issued.keyAlg }
                                   : kdcPqc));
  // RFC 10082 (#2636): the KDC's own key a hybrid composite, for the DH
  // and the ML-KEM exchange; the reply's signerInfo is the composite's OID
  // over SHA-512 and verifies with the KDC certificate it carries. With
  // keys.postQuantumSigning off the KDC signs nothing (STS-KRB-0197).
  // cms_composite.js holds the CMS itself against an independent signer.
  const kdcSettings = require('../common/config');
  const pkinitProvider = principals.pkinitProvider();
  const replyCache = pkinitProvider.kdcCredentials;
  const hybrid = {};
  for (const keyAlg of ['mldsa87-ecdsa-p384-sha512',
                        'mldsa65-ecdsa-p384-sha512']) {
    kdcSettings.setOverride('krb5.pkinitKdcKeyAlgorithm', keyAlg);
    replyCache.clear();
    try {
      const dhReply = await asReq(ALICE, alice, { token: first.token });
      const kemReply = await asReq(ALICE, alice, { token: first.token,
                                                   kem: true });
      const held = pkinitProvider.policy().kdcCertificate;
      hybrid[keyAlg] = { dh: dhReply.ok && dhReply.signatureOk,
                         kem: kemReply.ok && kemReply.signatureOk,
                         keyAlg: held && held.keyAlg };
      if (keyAlg === 'mldsa87-ecdsa-p384-sha512') {
        kdcSettings.setOverride('keys.postQuantumSigning', false);
        hybrid.off = await refusalCodeOf(c, function () {
          return asReq(ALICE, alice, { token: first.token });
        });
        kdcSettings.clearOverride('keys.postQuantumSigning');
      }
    } finally {
      kdcSettings.clearOverride('keys.postQuantumSigning');
      kdcSettings.clearOverride('krb5.pkinitKdcKeyAlgorithm');
      replyCache.clear();
    }
  }
  t.check(['mldsa87-ecdsa-p384-sha512', 'mldsa65-ecdsa-p384-sha512']
            .every(function (keyAlg) {
              return hybrid[keyAlg].dh && hybrid[keyAlg].kem &&
                     hybrid[keyAlg].keyAlg === keyAlg;
            }),
          'a composite KDC key (ML-DSA-87-ES384, ML-DSA-65-ES384) signs ' +
          'the DH and the ML-KEM reply under RFC 10082, and both verify',
          JSON.stringify(hybrid));
  t.check(hybrid.off && !hybrid.off.ok &&
          hybrid.off.errorCode === 'STS-KRB-0197',
          'with keys.postQuantumSigning off a composite KDC key signs no ' +
          'reply (STS-KRB-0197)', JSON.stringify(hybrid.off));
  const revoked = await core.revokeEnrolled(alice.record.serialHex,
                                            'keyCompromise', 'test');
  t.check(revoked && revoked.ok !== false, 'the certificate is revoked');
  const afterRevoke = await asReq(ALICE, alice, { token: first.token });
  t.check(!afterRevoke.ok && afterRevoke.code === 72, 'a revoked ' +
          'certificate is KDC_ERR_REVOKED_CERTIFICATE',
          JSON.stringify(afterRevoke));

  // WHOSE A CERTIFICATE IS (2026-12-22), asked of the provider itself: no
  // authority here issues a certificate with the names below.
  const provider = principals.pkinitProvider();
  const leaf = Buffer.from(String(alice.record.certificatePem)
    .replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
  const sanOf = function (names) {
    log.debug("Entering sanOf().");
    log.debug("Leaving sanOf().");
    return { pkinitSans: [codec.encKrb5PrincipalName(REALM,
      { type: 1, name: names })] };
  };
  const twoNames = provider.binding(leaf, [], sanOf(['a', 'b']),
                                    { type: 1, name: ['a/b'] }, REALM);
  t.check(!twoNames.ok && twoNames.errorCode === 'STS-KRB-0188',
          'an id-pkinit-san of two components is not the principal of one ' +
          'whose name holds a slash', JSON.stringify(twoNames.errorCode));
  const lookup = provider.deps.tlsClientCertificates;
  let unasked;
  try {
    provider.deps.tlsClientCertificates = function () {
      throw new Error('the directory did not answer');
    };
    unasked = provider.binding(leaf, [], sanOf([BOB]),
                               { type: 1, name: [BOB] }, REALM);
  } finally {
    provider.deps.tlsClientCertificates = lookup;
  }
  t.check(!unasked.ok && unasked.errorCode === 'STS-KRB-0278',
          'a certificate whose holder could not be looked up is refused, ' +
          'its id-pkinit-san or not', JSON.stringify(unasked.errorCode));
  const unsigned = await provider.checkCertificate(
    { signerInfos: [], certificates: [leaf] }, { type: 1, name: [ALICE] },
    REALM);
  t.check(!unsigned.ok && unsigned.errorCode === 'STS-KRB-0181',
          'certificates with no signature over the AuthPack are refused ' +
          'by name', JSON.stringify(unsigned.errorCode));

  t.log.info('=== 5. anonymous PKINIT, as FAST armor ===');
  const anon = await asReq(null, null, { anonymous: true,
                                         token: first.token });
  t.check(anon.ok && anon.crealm === 'WELLKNOWN:ANONYMOUS' &&
          anon.flags.indexOf('anonymous') !== -1,
          'anonymous PKINIT issues a TGT in WELLKNOWN:ANONYMOUS with the ' +
          'anonymous flag', JSON.stringify(anon.code || anon.flags || ''));
  if (anon.ok) {
    t.check(anon.kxOk === true, 'its session key is KRB-FX-CF2 of the ' +
            'PA-PKINIT-KX contribution and the reply key (RFC 8062 ' +
            'section 7)');
    t.check(!anon.indicators.length && !anon.verifiedCas,
            'it carries no indicator and no AD-INITIAL-VERIFIED-CAS');
    // A TGS-REQ with it: refused, it only armors.
    const session = anon.sessionKey;
    const sbody = { kdcOptions: [], realm: REALM,
                    sname: { type: 2, name: ['krbtgt', REALM] },
                    till: new Date(Date.now() + 3600000), nonce: 99,
                    etypes: [18] };
    const sraw = msgs.encKdcReqBody(sbody);
    const profile = kcrypto.etypeById(session.etype);
    const auth = msgs.encAuthenticator({ crealm: anon.crealm,
      cname: anon.rep.cname, cusec: 1, ctime: new Date(),
      cksum: { type: profile.checksumType,
               checksum: await profile.checksum(session.key,
                 kcrypto.KEY_USAGE.TGS_REQ_AUTH_CKSUM, sraw) } });
    const apReq = msgs.encApReq({ apOptions: [], ticket: anon.rep.ticket,
      authenticator: { etype: session.etype,
        cipher: await profile.encrypt(session.key,
          kcrypto.KEY_USAGE.TGS_REQ_AUTH, auth) } });
    const tgsBytes = msgs.encKdcReq({ msgType: msgs.MSG_TYPE.TGS_REQ,
      padata: [{ type: msgs.PA_TYPE.TGS_REQ, value: apReq }],
      reqBody: { raw: sraw } });
    const tgsReply = msgs.readKrbError(await kdc.handleMessage(tgsBytes));
    t.check(tgsReply.errorCode === 12, 'a TGS-REQ presenting the anonymous ' +
            'TGT is KDC_ERR_POLICY: it is FAST armor and buys nothing',
            JSON.stringify(tgsReply.eText));
  }
  log.debug("Leaving throughTheKdc().");
}

// ---------------------------------------------------------------------------
// 6. PRODUCT MODE, IN A CHILD PROCESS — where PKINIT is for. A person who must
// hold a second factor is refused a ticket on the password alone (#173) and
// gets one with a certificate; a person with NO Kerberos keys (never signed
// in with a password) gets one with a certificate, and with a password is
// told to sign in once, as before. The child requires this file and calls
// the function below: the product KDC's principal database is built at require
// time in the mode the process starts in, as `kerberos_fast_otp.js` explains.
// ---------------------------------------------------------------------------
async function productScenario() {
  log.debug("Entering productScenario().");
  const out = {};
  const keystore = require('../common/keystore');
  keystore.reset();
  keystore.setStore({
    loadKeys: function () { return Promise.resolve([]); },
    saveKeys: function () { return Promise.resolve(); },
    deleteKeys: function () { return Promise.resolve(); }
  });
  await keystore.start();
  const c = makeClient();
  if (!c.pki.hasRoot()) {
    await c.pki.start({});
  }
  await c.pki.ensureScope(c.realms.currentId());
  const credentials = require('../common/credentials');
  const personKeys = require('../kerberos/krb5_person_keys');
  out.product = require('../common/mode').isProduct();
  const P = 'pkmfa' + RUN;
  const K = 'pknokeys' + RUN;
  const PW = 'Correct-Horse-Battery-9!';
  // The realm's attribute policy (#396) requires givenName, sn and mail of
  // every person in product mode.
  [P, K].forEach(function (who) {
    c.ldap.createUser(who, { invent: false, attributes: {
      givenName: 'Pk', sn: who, mail: who + '@example.com' } });
  });
  credentials.setPassword(P, PW);
  out.required = credentials.setMfaRequired(P, true).ok;
  await personKeys.idle();
  const brief = function (r) {
    log.debug("Entering brief().");
    log.debug("Leaving brief().");
    return { ok: r.ok, code: r.code, eText: r.eText,
             errorCode: r.errorCode || null,
             indicators: r.indicators, flags: r.flags };
  };
  const certP = await c.enrol(P);
  const certK = await c.enrol(K);
  out.enrolled = certP.ok && certK.ok;
  const first = await c.asReq(P, certP, { bare: true });
  out.passwordAlone = brief(await c.asReq(P, null, { password: PW }));
  out.pkinitMfa = brief(await c.asReq(P, certP, { token: first.token }));
  out.pkinitKeyless = brief(await c.asReq(K, certK, { token: first.token }));
  out.passwordKeyless = brief(await c.asReq(K, null,
                                            { password: 'Any-Password-1!' }));
  // MS-PKCA's paChecksum2 over SHA-1 (#2125): the child runs with
  // crypto.allowLegacyHashes on for other reasons, so it is switched off for
  // these two, as the legacy KDF's check above does.
  const settings = require('../common/config');
  settings.setOverride('crypto.allowLegacyHashes', false);
  try {
    out.paChecksum2Sha1 = brief(await refusalCodeOf(c, function () {
      return c.asReq(P, certP, { token: first.token, paChecksum2: 'sha1' });
    }));
    out.paChecksum2Sha256 = brief(await c.asReq(P, certP, {
      token: first.token, paChecksum2: 'sha256' }));
  } finally {
    settings.clearOverride('crypto.allowLegacyHashes');
  }
  // #2479: MODP group 14 offered under the product floor is refused with
  // TD-DH-PARAMETERS, and the client retries with a group the list names.
  const group14 = await c.asReq(P, certP, { token: first.token,
                                            dh: 'modp14' });
  out.group14 = brief(group14);
  const prime14 = nodeCrypto.getDiffieHellman('modp14').getPrime()
    .toString('hex');
  const prime15 = nodeCrypto.getDiffieHellman('modp15').getPrime()
    .toString('hex');
  let td = null;
  try {
    td = c.codec.readTypedData(new Uint8Array(group14.eData || []))
      .filter(function (one) {
        return one.type === c.codec.TD.DH_PARAMETERS;
      })[0] || null;
  } catch (e) {
    log.debug("Caught in productScenario(): " + ((e && e.message) || e));
    td = null;
  }
  const offered = td ? Buffer.from(td.value).toString('hex') : '';
  out.tdParameters = { present: !!td,
                       lists15: offered.indexOf(prime15) >= 0,
                       lists14: offered.indexOf(prime14) >= 0 };
  out.group15 = brief(await c.asReq(P, certP, { token: first.token,
                                                dh: 'modp15' }));
  // An upgraded store keeps 2048 (keys.peerRsaMinBits): group 14 again.
  settings.setOverride('keys.peerRsaMinBits', 2048);
  try {
    out.group14At2048 = brief(await c.asReq(P, certP, { token: first.token,
                                                        dh: 'modp14' }));
  } finally {
    settings.clearOverride('keys.peerRsaMinBits');
  }
  log.debug("Leaving productScenario().");
  return out;
}

function inAProductChild(t) {
  log.debug("Entering inAProductChild().");
  const fs = require('fs');
  const os = require('os');
  const path = require('path');
  const childProcess = require('child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krb5-pkinit-'));
  // A key-encryption key made HERE, at run time, and removed with the
  // directory — no key material lives in the repository.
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
    'require(' + JSON.stringify(__filename) + ').productScenario()' +
    '.then(function (r) { require("fs").writeFileSync(process.env.KP_OUT, ' +
    'JSON.stringify(r)); process.exit(0); }).catch(function (e) { ' +
    'require("fs").writeFileSync(process.env.KP_OUT, JSON.stringify({ ' +
    'crashed: e.stack || e.message })); process.exit(0); });';
  const run = childProcess.spawnSync(process.execPath, ['-e', script], {
    env: Object.assign(clean, {
      LOG_LEVEL: 'fatal', KP_OUT: outFile, STS_MODE: 'product', STS_AUTHN_ALLOW_OPTIONAL_SECOND_FACTOR: 'true', STS_AUTHN_ALLOW_OPTIONAL_ATTESTED_HARDWARE: 'true', STS_ADMIN_LOG_BOOTSTRAP_PASSWORD: 'true', STS_OAUTH2_ALLOW_CONFIDENTIAL_WITHOUT_PKCE: 'true', STS_CRYPTO_ALLOW_LEGACY_HASHES: 'true', STS_SECURITY_ALLOW_UNSCOPED_PEOPLE: 'true', STS_ADMIN_ALLOW_DEFAULT_USERNAME: 'true', KRB5_ALLOW_SHA1_ENCTYPES: 'true',
      KRB5_KRBTGT_PASSWORD: 'pkinit-' +
                            nodeCrypto.randomBytes(12).toString('hex'),
      STS_KEYS_SOURCE: 'persisted', STS_KEYS_KEK_PROVIDER: 'file',
      STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true',
      STS_KEYS_KEK_FILE: kekFile
    }),
    encoding: 'utf8', timeout: 240000
  });
  let report = null;
  try {
    report = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAProductChild(): " + ((e && e.message) || e));
    // No report: the child died before writing one. The check below says so.
    report = null;
  }
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    // Best effort: a temporary directory left behind is litter.
    log.debug("Caught in inAProductChild(): " + ((e && e.message) || e));
  }
  t.check(report !== null && !report.crashed, 'the product-mode child ran to ' +
          'the end', 'exit ' + run.status + ' ' + (report && report.crashed) +
          ' ' + String(run.stderr || '').slice(0, 800));
  log.debug("Leaving inAProductChild().");
  return report && !report.crashed ? report : null;
}

function inProduct(t) {
  log.debug("Entering inProduct().");
  t.log.info('=== 6. product mode: a second factor, and no keys at all ===');
  const r = inAProductChild(t);
  if (!r) {
    log.debug("Leaving inProduct(). No report.");
    return;
  }
  t.check(r.product && r.required && r.enrolled, 'the child is in product ' +
          'mode, the person must hold a second factor, both certificates are ' +
          'enrolled', JSON.stringify(r));
  t.check(!r.passwordAlone.ok && r.passwordAlone.code === 12,
          'the password alone, for a person who must hold a second factor, ' +
          'is KDC_ERR_POLICY (#173)', JSON.stringify(r.passwordAlone));
  t.check(r.pkinitMfa.ok &&
          (r.pkinitMfa.indicators || []).indexOf('pkinit') !== -1,
          'the same person with a certificate gets a TGT carrying pkinit — ' +
          'what #179 is for', JSON.stringify(r.pkinitMfa));
  t.check(r.pkinitKeyless.ok, 'a person with NO Kerberos keys gets a TGT ' +
          'with a certificate', JSON.stringify(r.pkinitKeyless));
  t.check(!r.passwordKeyless.ok && r.passwordKeyless.code === 6 &&
          /no Kerberos keys yet/.test(String(r.passwordKeyless.eText)),
          'and a password from them is still refused with the sentence that ' +
          'says to sign in once (STS-KRB-0104), as before PKINIT',
          JSON.stringify(r.passwordKeyless));
  t.check(!r.paChecksum2Sha1.ok && r.paChecksum2Sha1.code === 79 &&
          r.paChecksum2Sha1.errorCode === 'STS-KRB-0260',
          'in product, a paChecksum2 over SHA-1 is ' +
          'KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED, STS-KRB-0260 (#2125)',
          JSON.stringify(r.paChecksum2Sha1));
  t.check(r.paChecksum2Sha256.ok, 'and one over SHA-256 gets a TGT',
          JSON.stringify(r.paChecksum2Sha256));
  t.check(r.group14 && !r.group14.ok && r.group14.code === 65,
          'in product, MODP group 14 is ' +
          'KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED (#2479)',
          JSON.stringify(r.group14));
  t.check(r.tdParameters && r.tdParameters.present &&
          r.tdParameters.lists15 && !r.tdParameters.lists14,
          'the refusal carries TD-DH-PARAMETERS naming group 15 and not 14',
          JSON.stringify(r.tdParameters));
  t.check(r.group15 && r.group15.ok &&
          (r.group15.indicators || []).indexOf('pkinit') !== -1,
          'the client retrying with group 15 gets a TGT',
          JSON.stringify(r.group15));
  t.check(r.group14At2048 && r.group14At2048.ok,
          'keys.peerRsaMinBits at 2048 (an upgraded store) takes group 14 ' +
          'in product', JSON.stringify(r.group14At2048));
  log.debug("Leaving inProduct().");
}

module.exports = {
  productScenario: productScenario,
  // The PKINIT client, for kerberos_address_names.js (#3349) and
  // kerberos_own_username.js (#3419).
  makeClient: makeClient,
  name: 'kerberos_pkinit',
  describe: 'PKINIT (RFC 4556, 8070, 8636, 5349): a certificate as the ' +
            'Kerberos pre-authentication, and anonymous PKINIT (RFC 8062) ' +
            'as FAST armor (#179)',
  run: async function (t) {
    log.debug("Entering run().");
    kdfMatchesTheVectors(t);
    theCodec(t);
    acceptedGroups(t);
    cmsMlDsa(t);
    spnegoReadsPkinit(t);
    await throughTheKdc(t);
    inProduct(t);
    log.debug("Leaving run().");
  }
};
