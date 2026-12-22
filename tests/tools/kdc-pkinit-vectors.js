// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: kdc-pkinit-vectors.js
//
// PKINIT FOR `kdc-preauth-vectors.js` (#444, phase 9): what
// `kerberos/krb5_pkinit.ts` makes of requests good, hostile and malformed,
// for `sts-kdc`'s tests to reproduce. That file requires this one and puts
// its rows in `kdc-preauth-node.json`.
//
// The certificates are made here, by a CA made here. What a certificate is
// trusted for is the row's to say, because in `sts-kdc` it is a port. The
// ephemeral keys and the signatures of a reply are random, so a row holds
// them, and a reply built with them is the same to the byte.
//
// Every key in here is a test key, made anew by each run.
// A tool, so it logs nothing.

'use strict';

const nodeCrypto = require('crypto');
const kdcVectors = require('./kdc-vectors.js');

const { hex, spoil, NOW } = kdcVectors.helpers;
const R = 'EXAMPLE.COM';
const DAY = 24 * 3600000;
const HASHES = { sha1: '1.3.14.3.2.26', md5: '1.2.840.113549.2.5',
  sha224: '2.16.840.1.101.3.4.2.4', sha256: '2.16.840.1.101.3.4.2.1',
  sha384: '2.16.840.1.101.3.4.2.2', sha512: '2.16.840.1.101.3.4.2.3' };
const KDF = { sha1: '1.3.6.1.5.2.3.6.1', sha256: '1.3.6.1.5.2.3.6.2',
  sha512: '1.3.6.1.5.2.3.6.3', sha384: '1.3.6.1.5.2.3.6.4',
  hkdf: '1.2.840.113549.1.9.16.3.30' };
const SIGNED = { rsa: '1.2.840.113549.1.1.1',
  rsa256: '1.2.840.113549.1.1.11', rsa384: '1.2.840.113549.1.1.12',
  rsa512: '1.2.840.113549.1.1.13', ec256: '1.2.840.10045.4.3.2',
  ec384: '1.2.840.10045.4.3.3', ec512: '1.2.840.10045.4.3.4' };
const PKINIT_SAN = '1.3.6.1.5.2.2';
const EMAIL = 'emailProtection';

const der = function (pem) {
  return Buffer.from(String(pem).replace(/-----[^-]+-----/g, '')
    .replace(/\s+/g, ''), 'base64');
};
const person = function (name, type) {
  return { type: type || 1, name: [].concat(name) };
};
const ANONYMOUS = { type: 11, name: ['WELLKNOWN', 'ANONYMOUS'] };

// The CA, everybody's certificates and the KDC's own.
const makeCards = async function (at) {
  const x509 = at('common/crypto_impl/x509.js');
  const keys = at('common/crypto_impl/key_material.js');
  const codec = at('kerberos/krb5_pkinit_codec.js');
  const issue = async function (o) {
    const pair = o.pair || await keys.generateKeyPair(o.key || 'ec-p256');
    const extensions = x509.defaultExtensions(o.profile || 'smartcard-logon');
    if (o.purposes) {
      extensions.extKeyUsage = { present: !!o.purposes.length,
        usages: o.purposes, critical: false };
    }
    if (o.usage) {
      extensions.keyUsage = { present: !!o.usage.length, usages: o.usage,
                              critical: true };
    }
    if (o.names) {
      extensions.subjectAltName = { present: true, critical: false,
        names: o.names.map(function (name) {
          return typeof name === 'string'
            ? { kind: 'otherName', oid: name,
                value: Buffer.from('0c0178', 'hex').toString('base64') }
            : { kind: 'otherName', oid: PKINIT_SAN,
                value: Buffer.from(name).toString('base64') };
        }) };
    }
    const issuer = o.by || null;
    const made = await x509.issueCertificate({ subject: 'CN=' + o.cn,
      subjectPublicKey: pair.publicPem, profile: o.profile,
      issuer: issuer ? { certificatePem: issuer.pem,
                         privateKeyPem: issuer.pair.privatePem } : null,
      issuerPrivateKey: issuer ? null : pair.privatePem,
      signatureAlg: o.signed || 'sha256-ecdsa', serial: o.serial,
      notBefore: new Date(NOW - DAY),
      notAfter: new Date(NOW + (o.days || 300) * DAY),
      extensions: extensions });
    const pem = made.certificatePem || made.pem || made;
    return { pem: pem, der: der(pem), pair: pair, keyAlg: o.key || 'ec-p256' };
  };
  const san = function (name, realm) {
    return codec.encKrb5PrincipalName(realm || R, person(name));
  };
  const root = await issue({ cn: 'Root', profile: 'root-ca', days: 4000 });
  const ca = await issue({ cn: 'People CA', profile: 'issuing-ca', by: root,
                           days: 2000 });
  const kdcCa = await issue({ cn: 'KDC CA', profile: 'issuing-ca', by: root,
                              days: 2000 });
  const leaf = function (o) {
    return issue(Object.assign({ cn: 'alice', by: ca }, o));
  };
  const cards = { root: root, ca: ca, kdcCa: kdcCa };
  const wanted = {
    alice: {}, rsa: { key: 'rsa-3072' }, p384: { key: 'ec-p384' },
    p521: { key: 'ec-p521' }, ed25519: { key: 'ed25519' },
    mldsa44: { key: 'ml-dsa-44' }, mldsa65: { key: 'ml-dsa-65' },
    mldsa87: { key: 'ml-dsa-87' },
    composite65: { key: 'mldsa65-ecdsa-p384-sha512' },
    composite87: { key: 'mldsa87-ecdsa-p384-sha512' },
    clientAuth: { purposes: ['pkinitClientAuth'] },
    noPurpose: { purposes: [EMAIL] }, noPurposes: { purposes: [] },
    noSigning: { usage: ['keyEncipherment'] }, noUsage: { usage: [] },
    named: { names: [san('alice')] },
    namedBob: { names: [san('bob')] },
    namedBoth: { names: [san('alice'), san('bob')] },
    namedTwice: { names: [san('alice'), san('alice')] },
    namedElsewhere: { names: [san('alice', 'PARTNER.COM')] },
    namedService: { names: [san(['HTTP', 'web'])] },
    namedRubbish: { names: [Buffer.from('3003020105', 'hex')] },
    namedOther: { names: ['1.3.6.1.4.1.311.20.2.3'] },
    signed384: { signed: 'sha384-ecdsa' },
    signed512: { signed: 'sha512-ecdsa' }, sha1: { signed: 'sha1-ecdsa' },
    highSerial: { serial: 'ff00000000000001' }, short: { days: 1 }
  };
  for (const name of Object.keys(wanted)) {
    cards[name] = await leaf(wanted[name]);
  }
  const pqRoot = await issue({ cn: 'PQ CA', profile: 'root-ca',
    key: 'ml-dsa-65', signed: 'ml-dsa-65' });
  cards.byMldsa = await issue({ cn: 'alice', by: pqRoot,
                                signed: 'ml-dsa-65' });
  const rsaRoot = await issue({ cn: 'RSA CA', profile: 'root-ca',
    key: 'rsa-2048', signed: 'sha256-rsa' });
  cards.byPss = await issue({ cn: 'alice', by: rsaRoot,
                              signed: 'sha256-rsapss' });
  const kdc = function (key) {
    return issue({ cn: 'krbtgt/' + R, by: kdcCa, key: key, profile: 'kdc',
      names: [codec.encKrb5PrincipalName(R, person(['krbtgt', R], 2))] });
  };
  cards.kdc = {};
  for (const key of ['ec-p256', 'rsa-2048', 'ml-dsa-44', 'ml-dsa-65',
                     'ml-dsa-87', 'mldsa65-ecdsa-p384-sha512',
                     'mldsa87-ecdsa-p384-sha512']) {
    cards.kdc[key] = await kdc(key);
  }
  cards.kdcP384 = await kdc('ec-p384');
  return cards;
};

// What a client sends, with every part of it to be got wrong.
const makeClient = function (at) {
  const asn1 = at('kerberos/krb5_asn1.js');
  const codec = at('kerberos/krb5_pkinit_codec.js');
  const crypto = at('common/crypto.js');
  const pqc = at('common/crypto_impl/pqc.js');
  const pqcX509 = at('common/crypto_impl/pqc_x509.js');
  const makeSigned = crypto.pkinitSignedData.bind(crypto);
  const seq = function (parts) { return Buffer.from(asn1.encSequence(parts)); };
  const tlv = function (tag, parts) {
    return Buffer.from(asn1.tlv(tag, new Uint8Array(Buffer.concat(
      parts.map(function (one) { return Buffer.from(one); })))));
  };
  const oid = function (dotted) { return codec.encOid(dotted); };
  const alg = function (dotted, parameters) {
    return seq([oid(dotted)].concat(parameters ? [parameters] : []));
  };
  const NULL = Buffer.from([5, 0]);
  const octets = function (b) {
    return Buffer.from(asn1.encOctetString(new Uint8Array(b)));
  };
  const integer = function (b) {
    const v = (b[0] & 0x80) ? Buffer.concat([Buffer.from([0]), b]) : b;
    return asn1.tlv(0x02, new Uint8Array(v));
  };
  const small = function (n) { return Buffer.from(asn1.encInteger(n)); };
  const sha1 = function (b) {
    return nodeCrypto.createHash('sha1').update(b).digest();
  };

  const attribute = function (type, values) {
    return seq([oid(type), tlv(0x31, values)]);
  };
  // One SignerInfo over the content, by the card's key.
  const signerInfo = function (card, type, content, s) {
    const hash = s.hash || 'sha256';
    const ids = idsOf(card.der);
    const attributes = s.attributes || [
      attribute('1.2.840.113549.1.9.3', [oid(s.attrType || type)]),
      attribute('1.2.840.113549.1.9.4', [octets(s.digest ||
        nodeCrypto.createHash(hash).update(content).digest())])
    ].concat(s.more || []);
    const set = tlv(0x31, attributes);
    const signature = s.signature || nodeCrypto.sign(s.signWith || hash,
      s.over || set, nodeCrypto.createPrivateKey((s.key ||
        card).pair.privatePem));
    return seq([small(1), s.sid || seq([ids.issuer, ids.serial]),
      alg(s.digestOid || HASHES[hash], s.digestParameters)]
      .concat(s.bare ? [] : [Buffer.concat([Buffer.from([0xa0]),
                                            set.subarray(1)])])
      .concat([alg(s.sigOid || SIGNED.ec256, s.sigParameters),
               octets(signature)]));
  };
  const idsOf = function (cert) {
    const tbs = asn1.readChildren(asn1.readChildren(asn1.readTlv(
      new Uint8Array(cert), 0).value)[0].value);
    return { serial: Buffer.from(tbs[1].raw), issuer: Buffer.from(tbs[3].raw) };
  };
  // A ContentInfo written by hand.
  const signedData = function (o) {
    const type = o.contentType || '1.3.6.1.5.2.3.1';
    const signers = (o.signers || [{}]).map(function (s) {
      return s.raw || signerInfo(s.card || o.card, type, o.content, s);
    });
    const certs = (o.certs || [o.card]).map(function (c) {
      return c.der || c;
    });
    const inside = [small(3), tlv(0x31, [alg(HASHES.sha256)]),
      seq([oid(o.outerType || type)].concat(o.noContent ? []
        : [tlv(0xa0, [o.rawContent || octets(o.content)])]))]
      .concat(certs.length ? [tlv(0xa0, certs)] : [])
      .concat(o.crls ? [tlv(0xa1, [seq([])])] : [])
      .concat([tlv(o.signerTag || 0x31, signers)]).concat(o.after || []);
    if (o.indefinite) {
      const open = function (tag, parts) {
        return Buffer.concat([Buffer.from([tag, 0x80])].concat(parts.map(
          function (one) { return Buffer.from(one); }),
        [Buffer.from([0, 0])]));
      };
      return open(0x30, [oid('1.2.840.113549.1.7.2'),
                         open(0xa0, [open(0x30, inside)])]);
    }
    return seq([oid(o.infoType || '1.2.840.113549.1.7.2'),
                tlv(0xa0, [seq(inside)])]);
  };

  const spki = {
    ec: function (curve, point) {
      const pair = nodeCrypto.createECDH(curve);
      pair.generateKeys();
      const oids = { prime256v1: '1.2.840.10045.3.1.7',
        secp384r1: '1.3.132.0.34', secp521r1: '1.3.132.0.35',
        secp256k1: '1.3.132.0.10' };
      return seq([alg('1.2.840.10045.2.1', oid(oids[curve])),
        codec.encBitString(new Uint8Array(point ||
          pair.getPublicKey(null, 'uncompressed')))]);
    },
    modp: function (name, o) {
      const dh = nodeCrypto.getDiffieHellman(name);
      const p = dh.getPrime();
      const g = (o || {}).g || dh.getGenerator();
      let y = (o || {}).y;
      if (y === undefined) {
        dh.generateKeys();
        y = dh.getPublicKey();
      } else if (typeof y === 'bigint') {
        const n = BigInt('0x' + p.toString('hex')) + y;
        y = Buffer.from(n.toString(16).padStart(p.length * 2, '0'), 'hex');
      }
      return seq([alg('1.2.840.10046.2.1', seq([integer(p),
        integer(Buffer.from(g))])), codec.encBitString(new Uint8Array(
        (o || {}).value || integer(y)))]);
    },
    kem: function (name, o) {
      const made = pqc.KEM_ALGS[name].keygen();
      const key = o && o.key ? o.key(Buffer.from(made.publicKey))
        : made.publicKey;
      if (o && o.key) {
        const oids = { 'ML-KEM-512': '2.16.840.1.101.3.4.4.1',
          'ML-KEM-768': '2.16.840.1.101.3.4.4.2',
          'ML-KEM-1024': '2.16.840.1.101.3.4.4.3' };
        return seq([alg(oids[name]), codec.encBitString(new Uint8Array(
          key))]);
      }
      return Buffer.from(pqcX509.encodeSpki(name, key));
    },
    of: function (algorithm, bits) {
      return seq([algorithm, codec.encBitString(new Uint8Array(bits))]);
    }
  };
  // The AuthPack of a request whose body is `raw`.
  const authPack = function (raw, o) {
    const second = o.second ? { algorithm: HASHES[o.second] || o.second,
      checksum: o.secondSum || nodeCrypto.createHash(HASHES[o.second]
        ? o.second : 'sha256').update(raw).digest() } : null;
    return Buffer.from(codec.encAuthPack({ cusec: 7, ctime: o.ctime ||
      new Date(NOW), nonce: o.nonce === undefined ? 123456789 : o.nonce,
      paChecksum: o.sum === undefined ? sha1(raw) : o.sum,
      freshnessToken: o.token || null, paChecksum2: second,
      clientPublicValue: o.dh === null ? null
        : new Uint8Array(o.dh || spki.ec('prime256v1')),
      clientDhNonce: o.dhNonce || null,
      supportedKdfs: o.kdfs === undefined ? [KDF.sha256] : o.kdfs,
      kdfEncoding: o.kdfEncoding || null }));
  };
  const signedPack = function (card, pack, o) {
    if (o.signed) {
      return signedData(Object.assign({ card: card, content: pack },
                                      o.signed));
    }
    return makeSigned(card ? { contentType: '1.3.6.1.5.2.3.1',
      content: pack, signerCertDer: card.der, chainDers: o.chain || [],
      privateKey: card.pair.privatePem, keyAlg: card.keyAlg }
      : { contentType: '1.3.6.1.5.2.3.1', content: pack });
  };
  const paOf = function (signed) {
    return { type: 16, value: codec.encPaPkAsReq({ signedAuthPack: signed }) };
  };
  return { spki: spki, authPack: authPack, signedPack: signedPack,
    paOf: paOf, signedData: signedData, alg: alg, seq: seq, tlv: tlv,
    oid: oid, NULL: NULL, octets: octets, attribute: attribute,
    integer: integer, idsOf: idsOf, codec: codec, asn1: asn1,
    makeSigned: makeSigned };
};

// The provider over a card index of the row's making. `W.card` says what is
// known of the certificate, `W.kdcKey` which credential the CA issues.
const makeProvider = function (at, cards, W, base, patch) {
  const Pkinit = at('kerberos/krb5_pkinit.js');
  const crypto = base.cryptoLib;
  const seen = { asked: [], agreed: null, signed: null, kdc: null };
  const card = function () {
    return Object.assign({ path: null, issuer: { ca: 'est', scope: '' },
      revocation: null, person: { username: 'alice', realm: '',
        held: true, keySource: '' }, evidence: { hardware: false,
        smartCard: false, inferenceAllowed: true, cardAuth: '' } }, W.card);
  };
  patch(at('common/truststores.js'), 'resolve', function () {
    return function () { return { anchors: [cards.root.pem] }; };
  });
  patch(at('common/certificate_trust.js'), 'path', function () {
    return async function (id, leaf) {
      const failed = card().path;
      return failed ? { ok: false, reason: failed.reason,
        check: failed.bad ? 'signature' : 'no-path' }
        : { ok: true, chain: [{ der: leaf }, { der: cards.ca.der },
                              { der: cards.root.der }] };
    };
  });
  patch(at('common/cert_enrollment.js'), 'findEnrolled', function () {
    return function () {
      return { record: { keySource: card().person.keySource } };
    };
  });
  patch(crypto, 'pkinitKeyAgreement', function (before) {
    return function () {
      const got = before.apply(crypto, arguments);
      const value = got.ok && got.kdcPublicValue;
      seen.agreed = got.ok ? { secret: hex(got.secret),
        ciphertext: got.ciphertext ? hex(got.ciphertext) : null,
        public: !value ? null : got.group.kind === 'ec' ? hex(value)
          : hex(base.asn1.readTlv(new Uint8Array(value), 0).value) } : null;
      return got;
    };
  });
  patch(crypto, 'pkinitSignedData', function (before) {
    return function () {
      const out = before.apply(crypto, arguments);
      const signer = crypto.pkinitReadSignedData(out).signerInfos[0];
      const over = Buffer.from(signer.signedAttrsRaw);
      over[0] = 0x31;
      seen.signed = { over: hex(over), signature: hex(signer.signature) };
      return out;
    };
  });
  const pki = Object.create(base.pki);
  pki.describeIssuer = function () { return { chainPem: [cards.ca.pem] }; };
  pki.issueKdcKeyPair = async function (id, ask) {
    seen.asked.push(['issue', ask.keyAlg, ask.commonName,
                     hex(ask.principalNameDer)]);
    if (W.kdcKey === 'none') {
      return { ok: false, errors: ['no CA'] };
    }
    const made = cards.kdc[W.kdcKey || 'ec-p256'];
    seen.kdc = { certificate: hex(made.der), chain: [hex(cards.kdcCa.der)],
                 notAfter: NOW + 300 * DAY };
    return { ok: true, issued: { privateKeyPem: made.pair.privatePem,
      certificatePem: made.pem, chainWithoutRootPem: [cards.kdcCa.pem],
      notAfter: new Date(NOW + 300 * DAY).toISOString(),
      keyAlg: made.keyAlg, serialHex: '01' } };
  };
  const provider = function () {
    return new Pkinit(Object.assign({}, base, {
      pki: pki, realms: { currentId: function () { return ''; } },
      codec: at('kerberos/krb5_pkinit_codec.js'),
      nodeName: function () { return 'node'; },
      tlsClientCertificates: function () {
        return { IDENTITY_USE_CASES: ['tls-client', 'acme', 'est', 'scep'],
          identityOf: function () {
            const one = card().person;
            return one ? { accepted: true, kind: 'person', realm: one.realm,
              username: one.username, serialHex: '01',
              authority: { ca: 'est' } } : { accepted: false };
          },
          stillHeld: function () { return card().person.held; } };
      },
      revocationStatus: function () {
        return {
          walk: function () {
            const by = card().issuer;
            return { links: [by ? { source: 'register', authority: by }
              : { source: 'extension' }] };
          },
          localVerdictFor: function () {
            const one = card().revocation;
            return one ? { refused: true, revoked: one.revoked, why: one.why }
              : { refused: false };
          } };
      },
      hardwareEvidence: function (leaf, username) {
        seen.asked.push(['evidence', username]);
        return card().evidence;
      }
    }));
  };
  return { seen: seen, make: provider,
    enter: function () {
      seen.asked = [];
      seen.agreed = null;
      seen.signed = null;
      seen.kdc = null;
    },
    // What `sts-kdc`'s ports answer in this row.
    said: function () {
      return { card: card(), chain: [hex(cards.ca.der), hex(cards.root.der)],
        anchors: [hex(cards.root.der)], agreed: seen.agreed,
        signed: seen.signed, kdc: seen.kdc, asked: seen.asked };
    } };
};

const primes = function () {
  const out = {};
  [14, 15, 16, 17, 18].forEach(function (n) {
    const p = nodeCrypto.getDiffieHellman('modp' + n).getPrime();
    out[p.length * 8] = hex(p);
  });
  return out;
};

const shownPa = function (list) {
  return (list || []).map(function (pa) {
    return { type: pa.type, value: hex(pa.value) };
  });
};

// Every request put to the provider alone.
const buildPkinit = async function (ROOT, makeWorld) {
  const world = makeWorld(ROOT);
  const { at, deps, W, enter, row } = world;
  const { msgs } = deps;
  const undo = [];
  const patch = function (object, name, make) {
    const before = object[name];
    undo.push(function () { object[name] = before; });
    object[name] = make(before);
  };
  const out = { primes: primes(), checked: [], offers: [], p384: null };
  try {
    const cards = await makeCards(at);
    const c = makeClient(at);
    patch(at('common/config.js'), 'value', function (before) {
      return function (name) {
        return W.cfg && name in W.cfg ? W.cfg[name]
          : before.apply(this, arguments);
      };
    });
    patch(at('common/mode.js'), 'allowsLegacyHashes', function () {
      return function () { return W.legacy; };
    });
    const made = makeProvider(at, cards, W, Object.assign({}, deps,
      { pki: at('common/pki.js') }), patch);
    const settings = { 'krb5.pkinit': true, 'krb5.anonymousPkinit': true,
      'krb5.pkinitRequireFreshness': false,
      'krb5.pkinitRequirePaChecksum2': false, 'krb5.pkinitLegacyKdf': false,
      'krb5.pkinitKdcKeyAlgorithm': '', 'keys.peerRsaMinBits': 2048,
      'keys.postQuantumSigning': true };
    const into = function (over) {
      const o = Object.assign({}, over);
      o.cfg = Object.assign({}, settings, o.cfg);
      enter(o);
      made.enter();
    };
    const token = async function (o) {
      into(o);
      return made.make().freshnessToken((o || {}).realm || R);
    };
    const checkBytes = async function (name, o, bytes, pa, over) {
      into(over);
      const provider = made.make();
      const request = msgs.readKdcReq(bytes);
      const etype = o.etype || 18;
      let got;
      let session = null;
      try {
        got = await provider.checkRequest({ pa: pa, request: request,
          realm: R, anonymous: !!o.anonymous, etype: etype,
          asReqBytes: bytes });
        if (got.ok && o.anonymous) {
          const both = await got.sessionKeyFor(o.sessionEtype || 17);
          session = { key: hex(both.sessionKey),
                      padata: shownPa([both.padata])[0] };
        }
      } catch (e) {
        got = { threw: String(e.message) };
      }
      out.checked.push(row({ name: name, request: hex(bytes),
        sent: hex(pa.value), etype: etype, anonymous: !!o.anonymous,
        sessionEtype: o.sessionEtype || 17, pkinit: made.said(),
        session: session, got: got.threw ? { threw: got.threw }
          : got.ok ? { ok: { method: got.method, indicators: got.indicators,
            replyKey: { etype: got.replyKey.etype,
                        key: hex(got.replyKey.key) },
            padata: shownPa(got.kdcPadata), hardware: got.hardware,
            notAfter: got.notAfter ? got.notAfter.getTime() : null,
            verifiedCas: got.verifiedCas ? hex(got.verifiedCas.data)
              : null } }
            : { refused: { code: got.code, errorCode: got.errorCode,
                eText: got.eText, eData: got.eData ? hex(got.eData)
                  : null } } }));
      return got;
    };
    const bodyOf = function (o) {
      return msgs.encKdcReqBody({ kdcOptions: [1], cname: o.anonymous
        ? ANONYMOUS : o.cname || person('alice'), realm: R,
      sname: person(['krbtgt', R], 2), till: new Date(NOW + 3600000),
      nonce: 77, etypes: [18, 17] });
    };
    const check = async function (name, o, over) {
      const raw = bodyOf(o);
      const card = o.anonymous && !o.card ? null : o.card || cards.alice;
      const pack = o.pack ? o.pack(raw) : c.authPack(raw, o);
      const pa = o.pa || c.paOf(c.signedPack(card, pack, o));
      const bytes = msgs.encKdcReq({ msgType: 10, padata: [pa],
                                     reqBody: { raw: raw } });
      return checkBytes(name, o, bytes, pa, over);
    };

    await check('good', {});
    for (const etype of [17, 18, 19, 20, 23]) {
      for (const kdf of ['sha1', 'sha256', 'sha384', 'sha512']) {
        await check('enctype ' + etype + ', ' + kdf, { etype: etype,
          kdfs: [KDF[kdf]] });
      }
      await check('RFC 4556\'s own key, ' + etype, { etype: etype,
        kdfs: null }, { cfg: { 'krb5.pkinitLegacyKdf': true } });
      await check('ML-KEM, ' + etype, { etype: etype, kdfs: null,
        dh: c.spki.kem('ML-KEM-768') });
    }
    await check('the KDF this KDC likes best', { kdfs: [KDF.sha1, KDF.sha256,
      '1.2.3', KDF.sha384, KDF.sha512] });
    await check('KDFs as AlgorithmIdentifiers', { kdfs: [KDF.sha512],
      kdfEncoding: 'algorithm-identifier' });
    await check('SHA-1 alone, where it is not allowed', {
      kdfs: [KDF.sha1] }, { legacy: false });
    await check('SHA-1 and another, where it is not allowed', {
      kdfs: [KDF.sha1, KDF.sha256] }, { legacy: false });
    await check('a KDF nobody has', { kdfs: ['1.2.3'] });
    await check('no KDF in the list', { kdfs: [] });
    await check('no KDFs', { kdfs: null });
    await check('no KDFs, SHA-1 not allowed', { kdfs: null }, {
      legacy: false, cfg: { 'krb5.pkinitLegacyKdf': true } });
    // Key agreement.
    for (const curve of ['prime256v1', 'secp384r1', 'secp521r1',
                         'secp256k1']) {
      await check('ECDH, ' + curve, { dh: c.spki.ec(curve) });
      await check('ECDH, no point, ' + curve, { dh: c.spki.ec(curve,
        Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 7)])) });
      await check('ECDH, infinity, ' + curve, { dh: c.spki.ec(curve,
        Buffer.from([0])) });
    }
    await check('ECDH, no curve named', { dh: c.spki.of(c.alg(
      '1.2.840.10045.2.1'), Buffer.alloc(65, 4)) });
    for (const floor of [0, 2048, 3072, 4096]) {
      for (const group of ['modp2', 'modp14', 'modp15', 'modp16']) {
        await check(group + ' over ' + floor, { dh: c.spki.modp(group) }, {
          cfg: { 'keys.peerRsaMinBits': floor } });
      }
    }
    await check('modp17', { dh: c.spki.modp('modp17') });
    await check('modp18', { dh: c.spki.modp('modp18') });
    await check('modp14, RFC 4556\'s own key', { kdfs: null,
      dh: c.spki.modp('modp14') }, { cfg: { 'krb5.pkinitLegacyKdf': true } });
    await check('another generator', { dh: c.spki.modp('modp14',
                                                       { g: [5] }) });
    for (const y of [Buffer.from([0]), Buffer.from([1]), Buffer.from([2]),
                     -2n, -1n, 0n, 1n]) {
      await check('a public value of ' + (typeof y === 'bigint' ? 'p' + y
        : hex(y)), { dh: c.spki.modp('modp14', { y: y }) });
    }
    await check('a public value that is none', { dh: c.spki.modp('modp14',
      { value: Buffer.from('0401', 'hex') }) });
    await check('Diffie-Hellman with no parameters', { dh: c.spki.of(c.alg(
      '1.2.840.10046.2.1'), Buffer.from([2, 1, 5])) });
    await check('an RSA key', { dh: c.spki.of(c.alg(SIGNED.rsa, c.NULL),
                                              Buffer.from([1])) });
    await check('no public value', { dh: null });
    await check('a public value with no key', { dh: c.seq([c.alg(
      '1.2.840.10045.2.1')]) });
    await check('an empty public value', { dh: c.seq([]) });
    for (const kem of ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']) {
      const o = { kdfs: null, dh: c.spki.kem(kem) };
      await check(kem, o);
      await check(kem + ', its KDF named', Object.assign({}, o, {
        kdfs: [KDF.sha256, KDF.hkdf] }));
      await check(kem + ', no KDF of its own', Object.assign({}, o, {
        kdfs: [KDF.sha256] }));
      await check(kem + ' with a nonce', Object.assign({}, o, {
        dhNonce: Buffer.alloc(16, 1) }));
      await check(kem + ', a zero before it', { kdfs: null,
        dh: c.spki.kem(kem, { key: function (b) {
          return Buffer.concat([Buffer.alloc(1), b]);
        } }) });
      await check(kem + ', cut short', { kdfs: null,
        dh: c.spki.kem(kem, { key: function (b) {
          return b.subarray(1);
        } }) });
      await check(kem + ', out of range', { kdfs: null,
        dh: c.spki.kem(kem, { key: function (b) {
          return Buffer.alloc(b.length, 0xff);
        } }) });
    }
    for (const oid of ['1.3.6.1.5.5.7.6.58', '1.3.6.1.5.5.7.6.59',
                       '1.3.6.1.5.5.7.6.63', '1.2.3']) {
      await check('a KEM of ' + oid, { dh: c.spki.of(c.alg(oid),
                                                     Buffer.from([1, 2])) });
    }
    // The KDC's own certificate.
    for (const kdcKey of Object.keys(cards.kdc)) {
      for (const pq of [true, false]) {
        await check('signed by ' + kdcKey + ', ' + pq, {}, { kdcKey: kdcKey,
          cfg: { 'krb5.pkinitKdcKeyAlgorithm': kdcKey,
                 'keys.postQuantumSigning': pq } });
      }
      await check('ML-KEM, signed by ' + kdcKey, { kdfs: null,
        dh: c.spki.kem('ML-KEM-1024') }, { kdcKey: kdcKey,
        cfg: { 'krb5.pkinitKdcKeyAlgorithm': kdcKey } });
    }
    await check('no KDC certificate', {}, { kdcKey: 'none' });
    await check('no KDC certificate for a KEM', { kdfs: null,
      dh: c.spki.kem('ML-KEM-768') }, { kdcKey: 'none' });
    // The PKAuthenticator.
    await check('no checksum', { sum: null });
    await check('another checksum', { sum: Buffer.alloc(20, 1) });
    await check('a short checksum', { sum: Buffer.alloc(3) });
    for (const second of Object.keys(HASHES).concat(['1.2.3'])) {
      for (const legacy of [true, false]) {
        await check('a second checksum, ' + second, { second: second },
                    { legacy: legacy });
      }
      await check('a wrong second checksum, ' + second, { second: second,
        secondSum: Buffer.alloc(32, 9) });
    }
    const must = { cfg: { 'krb5.pkinitRequirePaChecksum2': true } };
    await check('a second checksum is required', {}, must);
    await check('a second checksum is required and there', {
      second: 'sha256' }, must);
    for (const ms of [-301000, -300000, -299000, 0, 300000, 301000]) {
      await check('a time of ' + ms, { ctime: new Date(NOW + ms) });
      await check('a time of ' + ms + ' by a KDC clock', { ctime: new Date(
        NOW + ms + 3600000) }, { offset: 3600 });
    }
    for (const nonce of [0, -5, 4294967295]) {
      await check('a nonce of ' + nonce, { nonce: nonce });
    }
    // Freshness.
    const fresh = { cfg: { 'krb5.pkinitRequireFreshness': true } };
    await check('no token where one is required', {}, fresh);
    await check('no token, and no krbtgt', {}, Object.assign({ krbtgt: null },
                                                             fresh));
    for (const [name, o] of [['now', {}], ['old', { now: NOW - 299000 }],
      ['older', { now: NOW - 299750 }], ['too old', { now: NOW - 299751 }],
      ['of tomorrow', { now: NOW + DAY }],
      ['another realm\'s', { realm: 'PARTNER.COM' }],
      ['under a kept key', { krbtgt: Object.assign({}, world.krbtgt, {
        kvno: 2, keys: world.krbtgt.retainedKeys[0].keys }) }],
      ['under a key gone', { krbtgt: Object.assign({}, world.krbtgt, {
        kvno: 1, keys: world.krbtgt.retainedKeys[1].keys }) }]]) {
      const partner = o.realm ? Object.assign({}, world.krbtgt) : null;
      const find = deps.principals.find;
      if (partner) {
        deps.principals.find = function () { return partner; };
      }
      const value = await token(o);
      deps.principals.find = find;
      await check('a token of ' + name, { token: value }, fresh);
      await check('a token of ' + name + ', not asked for', { token: value });
      if (name === 'now') {
        for (const bad of spoil(value, 12)) {
          await check('a damaged token', { token: bad.length ? bad
            : new Uint8Array([1]) }, fresh);
        }
      }
    }
    await check('a token that is none', { token: Buffer.from('STSP') });
    // Used once.
    await check('used before', {}, { claim: 'used' });
    await check('nobody can say', {}, { claim: 'store' });
    // Anonymous, or not.
    for (const etype of [17, 18, 19, 20]) {
      for (const session of [17, 18, 19, 20, 23]) {
        await check('anonymous, ' + etype + ' and ' + session, {
          anonymous: true, etype: etype, sessionEtype: session });
      }
    }
    await check('anonymous, ML-KEM', { anonymous: true, kdfs: null,
      dh: c.spki.kem('ML-KEM-768') });
    await check('anonymous, used before', { anonymous: true },
                { claim: 'used' });
    await check('anonymous, no token', { anonymous: true }, fresh);
    await check('anonymous and signed', { anonymous: true,
                                          card: cards.alice });
    await check('anonymous with a certificate', { anonymous: true,
      signed: { signers: [], certs: [cards.alice] } });
    await check('a name and no signature', { signed: { signers: [],
                                                       certs: [] } });
    // Whose certificate it is.
    for (const name of Object.keys(cards)) {
      if (['root', 'ca', 'kdcCa', 'kdc', 'kdcP384'].includes(name)) {
        continue;
      }
      const card = cards[name];
      const o = { card: card };
      if (name === 'p384') {
        o.signed = { signers: [{ hash: 'sha384', sigOid: SIGNED.ec384 }] };
      }
      if (name === 'ed25519') {
        o.signed = { signers: [{ signature: Buffer.alloc(64) }] };
      }
      await check('certificate ' + name, o);
      await check('certificate ' + name + ', on nobody\'s entry', o, {
        card: { person: null } });
      await check('certificate ' + name + ', no longer held', o, {
        card: { person: { username: 'alice', realm: '', held: false,
                          keySource: '' } } });
    }
    const about = function (name, card, o) {
      return check(name, o || {}, { card: card });
    };
    const alice = { username: 'alice', realm: '', held: true,
                    keySource: '' };
    await about('bob\'s certificate', { person: Object.assign({}, alice, {
      username: 'bob' }) });
    await about('bob\'s certificate, naming alice', { person: Object.assign(
      {}, alice, { username: 'bob' }) }, { card: cards.named });
    await about('an alice of another realm', { person: Object.assign({},
      alice, { realm: 'acme' }) });
    await about('an alice of another realm, named', { person: Object.assign(
      {}, alice, { realm: 'acme' }) }, { card: cards.named });
    await about('for a service', {}, { cname: person(['HTTP', 'web'], 3) });
    await about('for a service it names', {}, { cname: person(['HTTP',
      'web'], 3), card: cards.namedService });
    await about('no path', { path: { reason: 'no issuer' } });
    await about('a bad signature on the way', { path: { bad: true,
                                                        reason: 'link 1' } });
    for (const issuer of [null, { ca: 'server', scope: '' },
      { ca: 'est', scope: 'acme' }, { ca: 'tls-client', scope: '' },
      { ca: 'acme', scope: '' }, { ca: 'scep', scope: '' }]) {
      await about('issued by ' + JSON.stringify(issuer), { issuer: issuer });
    }
    await about('revoked', { revocation: { revoked: true, why: 'lost' } });
    await about('no status', { revocation: { revoked: false,
                                             why: 'no CRL' } });
    for (const hardware of [true, false]) {
      for (const smartCard of [true, false]) {
        for (const inferenceAllowed of [true, false]) {
          const evidence = { hardware: hardware, smartCard: smartCard,
            inferenceAllowed: inferenceAllowed, cardAuth: '' };
          const label = JSON.stringify([hardware, smartCard,
                                        inferenceAllowed]);
          await about('hardware ' + label, { evidence: evidence });
          await about('hardware ' + label + ', the key made here', {
            evidence: evidence, person: Object.assign({}, alice, {
              keySource: 'server' }) });
          await about('hardware ' + label + ', no smart card purpose', {
            evidence: evidence }, { card: cards.clientAuth });
        }
      }
    }
    await about('a card authentication key', { evidence: { hardware: true,
      smartCard: true, inferenceAllowed: true, cardAuth: 'slot 9e' } });
    // The SignedData.
    const signed = function (name, o, over) {
      return check('CMS: ' + name, Object.assign({}, o.request, {
        signed: o }), over);
    };
    const ids = c.idsOf(cards.alice.der);
    await signed('written by hand', {});
    await signed('indefinite lengths', { indefinite: true });
    await signed('with CRLs', { crls: true });
    await signed('something after the signers', { after: [c.NULL] });
    await signed('signers under another tag', { signerTag: 0x30 });
    await signed('no content', { noContent: true });
    await signed('another kind of content', {
      contentType: '1.2.840.113549.1.7.1' });
    await signed('not a SignedData', { infoType: '1.2.840.113549.1.7.3' });
    await signed('the issuers beside it', { certs: [cards.ca, cards.alice,
                                                    cards.root] });
    await signed('no certificate', { certs: [] });
    await signed('another\'s certificate', { certs: [cards.rsa] });
    await signed('a certificate that is none', { certs: [c.seq([c.NULL])] });
    await signed('two signers', { signers: [{}, {}] });
    await signed('two signers, the second good', { signers: [{
      signature: Buffer.alloc(70) }, {}] });
    await signed('signed by another key', { signers: [{ key: cards.named }] });
    await signed('signed by the first of two', { certs: [cards.alice,
      cards.named], signers: [{ key: cards.named }] });
    await signed('no signer, and a certificate', { signers: [] });
    await signed('no signed attributes', { signers: [{ bare: true }] });
    await signed('no attributes in the set', { signers: [{
      attributes: [] }] });
    await signed('another content type', { signers: [{
      attrType: '1.2.840.113549.1.7.1' }] });
    await signed('another digest', { signers: [{ digest: Buffer.alloc(
      32) }] });
    await signed('an attribute of two values', { signers: [{ more: [
      c.attribute('1.2.3', [c.NULL, c.NULL])] }] });
    await signed('an attribute more', { signers: [{ more: [
      c.attribute('1.2.3', [c.NULL])] }] });
    await signed('signed as it was sent', { signers: [{
      over: Buffer.from('a000', 'hex') }] });
    await signed('no signature', { signers: [{ signature: Buffer.alloc(
      0) }] });
    const ski = nodeCrypto.createHash('sha1');
    await signed('another\'s key identifier', { signers: [{
      sid: c.tlv(0x80, [ski.update('x').digest()]) }] });
    const extension = cards.alice.der.indexOf(Buffer.from('0603551d0e',
                                                          'hex'));
    const keyId = cards.alice.der.subarray(extension + 9, extension + 29);
    await signed('its key identifier', { signers: [{
      sid: c.tlv(0x80, [keyId]) }] });
    await signed('an empty key identifier', { signers: [{
      sid: c.tlv(0x80, []) }] });
    await signed('another serial', { signers: [{ sid: c.seq([ids.issuer,
      c.integer(Buffer.from([5]))]) }] });
    for (const hash of ['md5', 'sha1', 'sha224', 'sha256', 'sha384',
                        'sha512']) {
      for (const sigOid of ['ec256', 'ec384', 'ec512', 'rsa', 'rsa256',
                            'rsa384', 'rsa512']) {
        await signed('ECDSA, ' + hash + ' as ' + sigOid, { signers: [{
          hash: hash, sigOid: SIGNED[sigOid] }] });
        await signed('RSA, ' + hash + ' as ' + sigOid, { signers: [{
          hash: hash, sigOid: SIGNED[sigOid] }], request: {
          card: cards.rsa } });
      }
    }
    await signed('digest parameters', { signers: [{
      digestParameters: c.NULL, sigParameters: c.NULL }] });
    await signed('an unknown signature algorithm', { signers: [{
      sigOid: '1.2.3' }] });
    await signed('Ed25519', { signers: [{ sigOid: '1.3.101.112',
      signature: Buffer.alloc(64) }], request: { card: cards.ed25519 } });
    // Post-quantum, with what is wrong about each.
    const later = [['mldsa44', '2.16.840.1.101.3.4.3.17'],
      ['mldsa65', '2.16.840.1.101.3.4.3.18'],
      ['mldsa87', '2.16.840.1.101.3.4.3.19'],
      ['composite65', '1.3.6.1.5.5.7.6.46'],
      ['composite87', '1.3.6.1.5.5.7.6.49'],
      ['composite65', '1.3.6.1.5.5.7.6.45']];
    for (const [name, sigOid] of later) {
      await check('off: ' + name, { card: cards[name] }, {
        cfg: { 'keys.postQuantumSigning': false } });
      for (const hash of ['sha256', 'sha384', 'sha512']) {
        await signed(name + ' over ' + hash, { signers: [{ hash: hash,
          sigOid: sigOid, signature: Buffer.alloc(3309, 1) }],
        request: { card: cards[name] } });
      }
      await signed(name + ' with parameters', { signers: [{ hash: 'sha512',
        sigOid: sigOid, sigParameters: c.NULL, digestParameters: c.NULL,
        signature: Buffer.alloc(10) }], request: { card: cards[name] } });
      await signed(name + ' with digest parameters', { signers: [{
        hash: 'sha512', sigOid: sigOid, digestParameters: c.NULL,
        signature: Buffer.alloc(10) }], request: { card: cards[name] } });
      await signed(name + ' by an EC certificate', { signers: [{
        hash: 'sha512', sigOid: sigOid }] });
      const protection = function (values) {
        return { signers: [{ hash: 'sha512', sigOid: sigOid,
          signature: Buffer.alloc(9), more: values.map(function (value) {
            return c.attribute('1.2.840.113549.1.9.52', [value]);
          }) }], request: { card: cards[name] } };
      };
      const said = c.seq([c.alg(HASHES.sha512), c.tlv(0xa1, [c.oid(
        sigOid)])]);
      await signed(name + ', protected', protection([said]));
      await signed(name + ', protected twice', protection([said, said]));
      await signed(name + ', another protected', protection([c.seq([c.alg(
        HASHES.sha256), c.tlv(0xa1, [c.oid(sigOid)])])]));
      await signed(name + ', protected by a MAC', protection([c.seq([c.alg(
        HASHES.sha512), c.tlv(0xa2, [c.oid(sigOid)])])]));
      await signed(name + ', protected by nothing', protection([c.NULL]));
      await signed(name + ', no attributes', { signers: [{ hash: 'sha512',
        sigOid: sigOid, bare: true, signature: Buffer.alloc(9) }],
      request: { card: cards[name] } });
    }
    // Damage, everywhere.
    const raw = bodyOf({});
    const damage = async function (name, card, limit, over) {
      const good = c.paOf(c.signedPack(card, c.authPack(raw, {}), {}));
      for (const value of spoil(good.value, limit)) {
        const pa = { type: 16, value: value };
        await checkBytes('damaged ' + name, {}, msgs.encKdcReq({ msgType: 10,
          padata: [pa], reqBody: { raw: raw } }), pa, over);
      }
    };
    await damage('EC request', cards.alice, 200);
    await damage('RSA request', cards.rsa, 80);
    await damage('ML-DSA request', cards.mldsa44, 60);
    await damage('composite request', cards.composite65, 60);
    const small = c.paOf(c.makeSigned({ contentType: '1.3.6.1.5.2.3.1',
      content: c.authPack(bodyOf({ anonymous: true }), {}) }));
    for (const value of spoil(small.value, 200)) {
      const pa = { type: 16, value: value };
      await checkBytes('damaged anonymous request', { anonymous: true },
        msgs.encKdcReq({ msgType: 10, padata: [pa], reqBody: {
          raw: bodyOf({ anonymous: true }) } }), pa);
    }
    // What is offered.
    for (const pkinit of [true, false]) {
      for (const anonymous of [true, false]) {
        for (const required of [true, false]) {
          for (const asked of [true, false]) {
            for (const krbtgt of [world.krbtgt, null]) {
              into({ krbtgt: krbtgt, cfg: { 'krb5.pkinit': pkinit,
                'krb5.anonymousPkinit': anonymous,
                'krb5.pkinitRequireFreshness': required } });
              const got = await made.make().offers({ padata: asked
                ? [{ type: 150, value: new Uint8Array(0) }] : [] }, R);
              out.offers.push(row({ name: JSON.stringify([pkinit, anonymous,
                required, asked, !!krbtgt]), fresh: asked,
              got: shownPa(got) }));
            }
          }
        }
      }
    }
    out.p384 = { certificate: hex(cards.kdcP384.der),
                 chain: [hex(cards.kdcCa.der)],
                 key: cards.kdcP384.pair.privatePem };
  } finally {
    undo.reverse().forEach(function (one) { one(); });
    world.undo();
  }
  return out;
};

// Whole exchanges through the KDC, with this provider in it. `put` sends one
// message; `deps` is what the KDC's own provider is built over.
const pkinitExchanges = async function (k, deps, patch) {
  const { at, W, person: who, service } = k;
  const msgs = at('kerberos/krb5_messages.js');
  const cards = await makeCards(at);
  const c = makeClient(at);
  const made = makeProvider(at, cards, W, deps, patch);
  const put = function (name, bytes, world) {
    made.enter();
    return k.put('PKINIT: ' + name, bytes, Object.assign({
      realPkinit: made.make(), extra: function () {
        return { pkinitSaid: made.said() };
      } }, world));
  };
  const as = async function (name, o, world) {
    const raw = msgs.encKdcReqBody(k.bodyOf(Object.assign({
      cname: who('alice') }, o.body)));
    const pack = c.authPack(raw, o);
    const card = o.anonymous ? null : o.card || cards.alice;
    const pa = c.paOf(c.signedPack(card, pack, o));
    return put(name, msgs.encKdcReq({ msgType: 10, reqBody: { raw: raw },
      padata: (o.bare ? [] : [pa]).concat(o.beside || []) }), world);
  };
  const lax = { 'krb5.pkinitRequireFreshness': false };
  const asked = [{ type: 150, value: new Uint8Array(0) }];
  await as('nothing proved', { bare: true });
  await as('nothing proved, a token asked for', { bare: true,
    beside: asked }, { cfg: lax });
  const first = await as('a token is due', {});
  const token = msgs.readKrbError(first.reply).eDataPaData
    .filter(function (pa) { return pa.type === 150; })[0].value;
  const good = await as('a certificate', { token: token });
  await as('a certificate, in product', { token: token }, { product: true });
  await as('a certificate, no token', {}, { cfg: lax });
  for (const etype of [17, 18, 19, 20]) {
    await as('enctype ' + etype, { token: token, kdfs: [KDF.sha512],
                                   body: { etypes: [etype] } });
  }
  await as('ML-KEM', { token: token, kdfs: null,
                       dh: c.spki.kem('ML-KEM-768') });
  await as('an ML-DSA certificate', { token: token, card: cards.mldsa65 });
  await as('a composite one, and the KDC\'s', { token: token,
    card: cards.composite87 }, { kdcKey: 'mldsa87-ecdsa-p384-sha512',
    cfg: { 'krb5.pkinitKdcKeyAlgorithm': 'mldsa87-ecdsa-p384-sha512',
           'keys.postQuantumSigning': true } });
  await as('a certificate that ends first', { token: token,
    card: cards.short, body: { till: new Date(NOW + 30 * DAY) } });
  await as('evidence of a smart card', { token: token }, { card: {
    evidence: { hardware: true, smartCard: true, inferenceAllowed: false,
                cardAuth: '' } } });
  await as('for a service', { token: token, body: { sname: service(k.web) } });
  await as('bob\'s name', { token: token, body: { cname: who('bob') } });
  await as('nobody\'s name', { token: token, body: {
    cname: who('unknown') } }, { product: true });
  await as('disabled', { token: token }, { disabled: ['alice@' + R] });
  await as('revoked', { token: token }, { card: { revocation: {
    revoked: true, why: 'lost' } } });
  await as('used before', { token: token }, { second: { claim: 'used' } });
  await as('nobody can say', { token: token }, { second: {
    claim: 'store' } });
  await as('off', { token: token }, { cfg: { 'krb5.pkinit': false } });
  await as('no KDC certificate', { token: token }, { kdcKey: 'none' });
  const nobody = { type: 11, name: ['WELLKNOWN', 'ANONYMOUS'] };
  const anonymous = function (o) {
    return Object.assign({ anonymous: true, token: token }, o, {
      body: Object.assign({ cname: nobody, options: [1, 16] }, (o ||
        {}).body) });
  };
  const hidden = await as('anonymous', anonymous());
  await as('anonymous, ML-KEM', anonymous({ kdfs: null,
    dh: c.spki.kem('ML-KEM-768') }));
  await as('anonymous, no option', anonymous({ body: { options: [1] } }));
  await as('anonymous, for a service', anonymous({ body: {
    sname: service(k.web) } }));
  await as('anonymous, nothing sent', anonymous({ bare: true }));
  await as('anonymous, off', anonymous(), { cfg: {
    'krb5.anonymousPkinit': false } });
  await as('anonymous, used before', anonymous(), { second: {
    claim: 'used' } });
  const tgs = async function (name, t, world) {
    await put('TGS, ' + name, await k.tgsReq(t, { sname: service(k.web) }),
              world);
  };
  await tgs('with a certificate\'s ticket', k.ticketOf(good));
  await tgs('with an anonymous ticket', k.ticketOf(hidden));
};

module.exports = { buildPkinit: buildPkinit,
                   pkinitExchanges: pkinitExchanges };
