// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/wsfed-encryption-vectors.js
//
// ---------------------------------------------------------------------------
// WS-FEDERATION'S TOKEN ENCRYPTION, AS NODE DOES IT (#444, phase 7, the
// `ws-federation` slice; #2981): the vectors `rust/crates/sts-ws-federation/
// tests/encryption_vectors.rs` reads, run by `crypto-vectors.js`
// (`wsfed-encryption-node.json`).
//
//   keys       the certificates a relying party registers, by name;
//   responses  `issueSignInResponse()` to each of them, for each token type,
//              in both modes, with paranoid PKI mode on and off: the page or
//              the refusal, what the certificate checks were asked and
//              answered, and the token opened with the recipient's key.
//
// A ciphertext is made of random values, so Rust opens Node's and writes the
// same page but for them. The other direction is this file run by itself:
//
//   node tests/tools/wsfed-encryption-vectors.js <directory>
//
// opens every token the Rust test left in `wsfed-encryption-rust.json`
// there, with the algorithms a relationship of this service accepts. The
// certificate checks are the service's own. A builder is a tool, not service
// code, and logs nothing.
// ---------------------------------------------------------------------------

const fs = require('fs');
const nodeCrypto = require('crypto');
const path = require('path');

const DAY = 86400000;
const REALM = 'urn:rp:one';

const COMPOSITES = ['ml-kem-768-x25519', 'ml-kem-768-p256',
                    'ml-kem-1024-p384'];

function base64Of(pem) {
  return pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
}

function classical(kind, options) {
  const pair = nodeCrypto.generateKeyPairSync(kind, options || {});
  return { privatePem: pair.privateKey.export({ type: 'pkcs8',
                                                format: 'pem' }),
           publicPem: pair.publicKey.export({ type: 'spki',
                                              format: 'pem' }) };
}

async function postQuantum(at, id) {
  const pqc = at('common/crypto_impl/pqc_x509');
  const pair = await pqc.generateKeyPair(id);
  return { privatePem: pqc.privatePem(id, pair.priv),
           publicPem: pqc.publicPem(id, pair.pub) };
}

// Every kind of key a certificate may hold, and every certificate the
// checks may refuse. The clock stands still, so the dates are from it.
async function certificates(at) {
  const kit = require('./trust_kit.js');
  const now = Date.now();
  const issuer = await kit.mint({ cn: 'CA', ca: true });
  const out = {};
  const made = async function (name, pair, more) {
    const cert = await kit.mint(Object.assign({
      cn: name, pair: pair, issuer: issuer,
      usages: ['keyEncipherment', 'keyAgreement'] }, more || {}));
    out[name] = { pem: cert.pem, key: pair.privatePem };
  };
  const rsa = classical('rsa', { modulusLength: 3072 });
  await made('RSA-3072', rsa);
  await made('RSA-2048', classical('rsa', { modulusLength: 2048 }));
  await made('RSA-1024', classical('rsa', { modulusLength: 1024 }));
  // OAEP over SHA-256 has no room for a 256-bit key in 512 bits.
  await made('RSA-512', classical('rsa', { modulusLength: 512 }));
  await made('RSASSA-PSS', classical('rsa-pss', { modulusLength: 2048 }));
  for (const curve of ['P-256', 'P-384', 'P-521', 'secp256k1',
                       'brainpoolP256r1']) {
    await made(curve, classical('ec', { namedCurve: curve }));
  }
  for (const kind of ['ed25519', 'ed448', 'x25519', 'x448']) {
    await made(kind, classical(kind));
  }
  for (const id of ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024',
                    'ML-KEM-768-X25519', 'ML-KEM-768-P256',
                    'ML-KEM-1024-P384', 'ML-DSA-65',
                    'mldsa65-ecdsa-p384-sha512']) {
    await made(id, await postQuantum(at, id));
  }
  await made('signs only', rsa, { usages: ['digitalSignature'] });
  await made('no keyUsage', rsa, { noKeyUsage: true });
  await made('agrees only, RSA', rsa, { usages: ['keyAgreement'] });
  await made('expired', rsa, { notBefore: now - 30 * DAY,
                               notAfter: now - DAY });
  await made('not yet valid', rsa, { notBefore: now + DAY });
  await made('expired, Ed25519', classical('ed25519'),
             { notBefore: now - 30 * DAY, notAfter: now - DAY });
  await made('a CA', rsa, { ca: true });
  await made('an unknown critical extension', rsa, { critical: '1.2.3.4' });
  await made('its own issuer', rsa, { issuer: undefined });
  await made('a CRL nobody has fetched', rsa,
             { crls: ['http://127.0.0.1:9/none.crl'] });
  return out;
}

// What the entry holds, for a certificate and for what is not one.
function registrations(keys) {
  const good = keys['RSA-3072'];
  const text = base64Of(good.pem);
  const out = Object.keys(keys).map(function (name) {
    return { name: name, value: base64Of(keys[name].pem), key: name };
  });
  const add = function (name, value, key) {
    out.push({ name: name, value: value, key: key || '' });
  };
  add('PEM', good.pem, 'RSA-3072');
  add('PEM, white space around it', ' \n' + good.pem + '\n ', 'RSA-3072');
  add('base64 in lines', text.replace(/(.{76})/g, '$1\r\n'), 'RSA-3072');
  add('a list of one', [text], 'RSA-3072');
  add('a list of two', [keys['P-256'].pem, good.pem], 'P-256');
  add('nothing');
  add('empty', '');
  add('white space', ' \n\t');
  add('an empty list', []);
  add('not a certificate', 'bm90IGEgY2VydA==');
  add('words', 'not a certificate!');
  add('a public key', nodeCrypto.createPublicKey(good.key)
    .export({ type: 'spki', format: 'pem' }));
  add('cut short', text.slice(0, 400));
  return out;
}

// The page's `wresult`, as the relying party receives it.
function wresultOf(page) {
  const m = /name="wresult" value="([^"]*)"/.exec(page);
  return m ? m[1].replace(/&quot;/g, '"').replace(/&apos;/g, '\'')
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&') : '';
}

// The token of a `wresult`, opened as a relying party opens it: only by the
// algorithms this profile sends.
function opened(stsCrypto, wresult, key) {
  const m = /<t:RequestedSecurityToken>([\s\S]*)<\/t:RequestedSecurityToken>/
    .exec(wresult);
  const token = m ? m[1] : '';
  if (token.indexOf('<xenc:EncryptedData') < 0) {
    return { sealed: false, xml: token };
  }
  const got = stsCrypto.decryptElement(token, key, {
    allowedCiphers: ['aes256-gcm'], allowedOaepDigests: ['sha256'] });
  if (!got.ok) {
    throw new Error('a token does not open: ' + got.why);
  }
  return { sealed: true, xml: got.xml, algorithm: got.algorithm || '',
           keyTransport: got.keyTransport || '', keyWrap: got.keyWrap || '',
           oaepDigest: got.oaepDigest || '' };
}

function onSurface(at, act) {
  let out;
  at('common/signature_policy').xmlSurfaceMiddleware('wsfed')({}, {},
    function () {
      out = act();
    });
  return out;
}

async function responses(b, tools, known, keys) {
  const config = b.at('common/config');
  const stsCrypto = b.at('common/crypto');
  const trust = b.at('common/certificate_trust');
  const real = trust.pinnedSync;
  let asked = [];
  trust.pinnedSync = function (id, pem, options) {
    const answer = real.call(trust, id, pem, options);
    asked.push({ purpose: id, pem: pem, named: !!(options && options.named),
                 ok: !!answer.ok, code: String(answer.code || ''),
                 why: String(answer.why || '') });
    return answer;
  };
  const out = [];
  const one = async function (registered, tokenType, product, paranoid,
                              composites) {
    config.setOverride('pki.paranoid', paranoid ? 'on' : 'off');
    if (composites) {
      const set = config.setOverride('wsfed.xmlComposites', COMPOSITES);
      if (set && set.ok === false) {
        throw new Error('wsfed.xmlComposites: ' + set.errors.join(' '));
      }
    }
    const fields = b.entries[REALM].fields;
    if (registered.value !== undefined) {
      fields.samlEncryptionCertificate = registered.value;
    }
    asked = [];
    try {
      const got = await onSurface(b.at, function () {
        return tools.answered(b, known, {
          session: 'mfa', realm: REALM, tokenType: tokenType,
          product: product, wreply: 'https://rp.one.example/acs',
          params: [['wtrealm', REALM], ['wctx', 'a&b']] });
      });
      const said = got.answer;
      out.push({ name: registered.name, key: registered.key,
                 certificates: registered.value === undefined ? []
                   : [].concat(registered.value),
                 session: 'mfa', realm: REALM, tokenType: tokenType,
                 wreply: got.wreply, params: got.params,
                 product: product, paranoid: paranoid,
                 composites: composites ? COMPOSITES : [],
                 asked: asked, sent: said.sent, code: said.code,
                 refused: said.refused || null, page: said.page || null,
                 seen: !!said.seen,
                 opened: !said.sent ? null : onSurface(b.at, function () {
                   return opened(stsCrypto, wresultOf(said.sent),
                     registered.key ? keys[registered.key].key : '');
                 }) });
    } finally {
      delete fields.samlEncryptionCertificate;
      config.clearOverride('pki.paranoid');
      if (composites) {
        config.clearOverride('wsfed.xmlComposites');
      }
    }
  };
  const types = [b.at('ws-federation/wsfed').SAML11_TOKEN_TYPE, tools.SAML2];
  try {
    for (const registered of registrations(keys)) {
      for (const tokenType of types) {
        for (const product of [false, true]) {
          for (const paranoid of [false, true]) {
            await one(registered, tokenType, product, paranoid, false);
          }
          if (/^ML-(KEM|DSA)|^mldsa/.test(registered.name)) {
            await one(registered, tokenType, product, false, true);
          }
        }
      }
    }
  } finally {
    trust.pinnedSync = real;
  }
  return out;
}

async function build(ROOT) {
  const tools = require('./wsfed-vectors.js');
  const b = tools.bench(ROOT);
  const known = tools.sessions();
  const how = b.at('saml/document_settings').signatureOptions();
  const signer = b.at('common/helpers').STS.xmlSigner;
  const stats = b.at('common/admin_stats');
  return tools.stopped(async function () {
    const keys = await certificates(b.at);
    const custom = {};
    [['saml2', tools.SAML2], ['saml11', '']].forEach(function (row) {
      custom[row[0]] = JSON.parse(JSON.stringify(stats.samlAttributes(row[0],
        { subject: known.mfa.user.username, audience: REALM })));
    });
    return {
      now: Date.now(), issuer: b.at('common/issuer_names').issuer(),
      skewS: Number(b.at('common/config').value('saml.clockSkewS')),
      signer: { privateKeyPem: signer.privateKeyPem, certPem: signer.certPem,
                chainPem: signer.certChainPem || [],
                sigAlg: how.sigAlg, c14nAlg: how.c14nAlg,
                policy: require('./wssec-vectors.js').policyNow(ROOT) },
      messages: b.keys, custom: custom,
      session: { record: known.mfa,
                 authTime: b.authn.sessionView(known.mfa).authTime || 0 },
      lifetime: b.entries[REALM].settings['wsfed.assertionLifetimeMin'],
      keys: Object.keys(keys).map(function (name) {
        return { name: name, pem: keys[name].pem, key: keys[name].key };
      }),
      responses: await responses(b, tools, known, keys)
    };
  });
}

// THE OTHER DIRECTION: what Rust sealed, opened here.
function openRusts(ROOT, directory) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  const stsCrypto = at('common/crypto');
  const config = at('common/config');
  config.setOverride('wsfed.xmlComposites', COMPOSITES);
  const cases = JSON.parse(fs.readFileSync(
    path.join(directory, 'wsfed-encryption-rust.json'), 'utf8'));
  let wrong = 0;
  cases.forEach(function (one) {
    let got;
    try {
      got = onSurface(at, function () {
        return opened(stsCrypto, one.wresult, one.key);
      });
    } catch (e) {
      got = { why: String((e && e.message) || e) };
    }
    if (!got.sealed || got.xml !== one.assertion ||
        got.algorithm !== 'aes256-gcm') {
      wrong += 1;
      console.error(one.name + ': ' + (got.why || 'it opened to something ' +
                                                  'else, or was not sealed'));
    }
  });
  console.log(cases.length + ' tokens sealed by Rust, ' + wrong +
              ' not opened by Node');
  if (wrong || !cases.length) {
    process.exitCode = 1;
  }
}

module.exports = { build: build };

if (require.main === module) {
  openRusts(path.join(__dirname, '..', '..'), process.argv[2] || '.');
}
