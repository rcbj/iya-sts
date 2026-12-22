// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/oid4vc-presenting-vectors.js
//
// ---------------------------------------------------------------------------
// OPENID4VP'S AND SIOP'S RULES, AS NODE ANSWERS THEM (#444): the
// `presenting` section of `oid4vc-node.json`, required by
// `oid4vc-vectors.js`.
//
//   queries      vc_verifier_config.ts: the claims asked for, and the DCQL
//                query of each format;
//   requests     buildVpRequest() for verifications and sign-ins, with the
//                Request Objects it would sign;
//   names        the Client Identifiers, wallet addresses and return
//                addresses that are accepted and refused;
//   vpjwt        verifyVpJwt();
//   answers      POST /oid4vp/response and the Digital Credentials API's
//                answer, by their own handlers: what each was told, and the
//                transaction it left;
//   idtokens     siop.verifyIdToken() and whom it signs in;
//   subjects     normalise(), enrol(), remove(), setPreferred() and the
//                readings of a did:web document;
//   returns      the browser that comes back, by VcSignin.status().
//
// The stores and the claims are maps. A tool, not service code: it logs
// nothing.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');
const path = require('path');

const shared = require('./oid4vc-issuing-vectors');

const { claimsOf, clone, handlersOf, jws, pairOf, responseOf } = shared;

const T = 1750000000000;
const NOW = T / 1000;
const BASE = 'https://sts.example.com';
const KEYS = ['oid4vp.expectedVct', 'oid4vp.expectedDoctype',
  'oid4vp.mdocNamespace', 'oid4vp.maxRequestedClaims', 'oid4vp.signInFormats',
  'oid4vci.mdocNamespace', 'oid4vci.mdocDoctype', 'oid4vc.bbs2023LegacyFormat',
  'oid4vp.presentationRequestTtlS', 'oid4vp.signInResponseMode',
  'oid4vp.signInDcApiResponseMode', 'oid4vp.walletInvocation',
  'oid4vp.clientIdPrefix', 'oid4vp.signInClientIdPrefix', 'oid4vp.x509DnsName',
  'oid4vp.walletUrl', 'oid4vp.walletPresentationPath',
  'oid4vp.allowedWalletUrls', 'oid4vp.kbMaxAgeS',
  'oid4vp.requireStatusReference', 'oid4vp.siopIdTokenMaxAgeS'];

const nothing = function () {};

function counting() {
  let n = 0;
  return function (count) {
    return Buffer.from(Array.from({ length: count }, function () {
      n += 1;
      return n % 256;
    })).toString('base64url');
  };
}

function attempt(fn) {
  try {
    return { ok: fn() };
  } catch (e) {
    return { error: e.message, code: e.code || '' };
  }
}

function digest(text) {
  return nodeCrypto.createHash('sha256').update(text).digest('base64url');
}

// A Verifier whose stores are maps, and what it was asked to sign.
function verifierOf(ROOT, state, more) {
  const { VcVerifier } = require(path.join(ROOT, 'oid4vc/vc_verifier'));
  const { VcVerifierConfig } =
    require(path.join(ROOT, 'oid4vc/vc_verifier_config'));
  const transactions = new Map();
  const vpConfig = new VcVerifierConfig(Object.assign(
    VcVerifierConfig.defaultDeps(),
    { state: state, isSelected: function () { return true; } }));
  const signed = [];
  const verifier = new VcVerifier(Object.assign(VcVerifier.defaultDeps(), {
    logArtifact: nothing, randomId: counting(), vpConfig: vpConfig,
    vpTransactions: transactions, vpRequests: new Map(),
    baseUrlOf: function () { return BASE; },
    nowSec: function () { return NOW; },
    parseBody: function (req) { return req.body; },
    stats: { recordAuthentication: nothing } }, more));
  verifier.signedClientId = function () {
    return { clientId: 'x509_hash:abc', header: { x5c: ['AA'] }, kidDid: '' };
  };
  verifier.signRequestObject = function (payload, client) {
    signed.push({ payload: clone(payload), header: client.header });
    return 'signed';
  };
  verifier.responseKeys = function (base) {
    const keys = ['.a', '.b'].map(function (suffix) {
      return { kty: 'EC', crv: 'P-256', use: 'enc', kid: base + suffix,
               x: digest('x' + suffix), y: digest('y' + suffix) };
    });
    return { encKey: { kid: keys[0].kid, label: 'l', keys: keys },
             publicJwks: keys };
  };
  // An encrypted response is its header and its plain text here.
  verifier.openResponse = function (held, compact, kid) {
    if (!held.keys.some(function (one) { return one.kid === kid; })) {
      throw new Error('the JWE kid "' + (kid || '(absent)') + '" names none ' +
                      'of the keys this request offered');
    }
    const body = compact.split('.')[1];
    if (body === 'bad') {
      throw new Error('it would not open');
    }
    return { plaintext: Buffer.from(body, 'base64url').toString() };
  };
  return { verifier: verifier, vpConfig: vpConfig, signed: signed,
           transactions: transactions };
}

function sealed(kid, body) {
  const segment = function (value) {
    return Buffer.from(JSON.stringify(value)).toString('base64url');
  };
  return segment(kid === undefined ? {} : { kid: kid }) + '.' +
    (body === 'bad' ? 'bad' : segment(body)) + '...';
}

// ---------------------------------------------------------------------------
// What is asked for.

async function queryVectors(ROOT, under) {
  const configs = require(path.join(ROOT, 'oid4vc/vc_verifier_config'));
  const NAMES = [[], ['given_name'], ['birthdate', 'address', 'email'],
    ['zzz', 'email', 'given_name', 'aaa', 'email'], [' given_name ', ''],
    ['a.b'], ['1a', 'ok', '-x', 'caf\u00e9'], ['_a-1'], 'email  given_name,x',
    'one,two three', ['a', 'b', 'c', 'd'], null, [null, 7, 'x'],
    Array.from({ length: 41 }, function (_, i) { return 'c' + i; })];
  const FORMATS = ['', 'dc+sd-jwt', 'dc sd-jwt', ' jwt_vc_json ', 'ldp_vc',
                   'mso_mdoc', 'nonsense', 'DC+SD-JWT'];
  const out = [];
  for (const settings of [{}, { 'oid4vp.expectedVct': 'urn:v',
    'oid4vp.expectedDoctype': 'org.d', 'oid4vp.mdocNamespace': 'org.n',
    'oid4vp.maxRequestedClaims': 3 }]) {
    out.push(await under(settings, KEYS, function () {
      const asked = NAMES.map(function (names) {
        const state = { requested: [], format: 'jwt_vc_json' };
        const { vpConfig } = verifierOf(ROOT, state);
        const set = vpConfig.setRequested(names);
        return { names: names, set: set,
          queries: FORMATS.map(function (format) {
            return { format: format, of: vpConfig.formatOf(format),
                     query: vpConfig.dcqlQuery(format) };
          }) };
      });
      return { asked: asked };
    }));
  }
  return { catalogue: configs.REQUESTABLE.map(function (row) {
    return { claim: row.claim, ldpTerms: row.ldpTerms };
  }), cases: out };
}

function txOf(record) {
  const signIn = record.signIn;
  const dc = signIn && signIn.dcApi;
  return clone({ id: record.id, state: record.state, nonce: record.nonce,
    clientId: record.clientId, responseType: record.responseType,
    responseMode: record.responseMode, request: record.request,
    byReference: record.byReference, requested: record.requested,
    queries: signIn ? signIn.queries
      : record.format ? { identity_credential: record.format } : {},
    expectedVct: record.expectedVct,
    mdoc: record.mdoc && { doctype: record.mdoc.doctype,
      namespace: record.mdoc.namespace, elements: record.mdoc.elements },
    responseUri: BASE + '/oid4vp/response', expires: record.expires,
    signIn: signIn && { authnId: signIn.authnId, mfaId: signIn.mfaId || '',
      bindingHash: signIn.bindingHash, completePath: signIn.completePath,
      enrol: (signIn.enrol && signIn.enrol.username) || '',
      dcApi: dc && { origin: dc.origin,
        encrypted: dc.responseMode === 'dc_api.jwt',
        kids: dc.encKey ? dc.encKey.keys.map(function (one) {
          return one.kid;
        }) : [] } } });
}

async function requestVectors(ROOT, under) {
  const SIGN_IN = { authnId: 'a 1', bindingHash: 'h',
    completePath: '/authn/wallet/wait', issuerDids: [] };
  const ASKED = [];
  for (const responseType of ['vp_token', 'id_token', 'vp_token id_token']) {
    for (const responseMode of ['', 'form_post', 'direct_post.jwt', 'x']) {
      for (const byReference of [false, true]) {
        ASKED.push({ responseType: responseType, responseMode: responseMode,
                     byReference: byReference, format: 'mso_mdoc' });
      }
    }
    for (const signIn of [{}, { formats: ['ldp_vc', 'x', 'dc sd-jwt', 'ldp_vc'],
      ttlMs: 90500, responseMode: 'direct_post' }, { responseMode: 'x',
      formats: ['mso_mdoc'], ttlMs: -1 }]) {
      ASKED.push({ responseType: responseType,
                   signIn: Object.assign({}, SIGN_IN, signIn) });
    }
  }
  ['dc+sd-jwt', 'jwt_vc_json', 'ldp_vc', ''].forEach(function (format) {
    ASKED.push({ format: format });
  });
  ['', 'dc_api', 'dc_api.jwt', 'x'].forEach(function (mode) {
    ASKED.push({ signIn: Object.assign({ dcApiOrigin: 'https://rp.test',
                                         dcApiResponseMode: mode }, SIGN_IN) });
  });
  const out = [];
  for (const settings of [{}, { 'oid4vp.signInFormats': 'jwt_vc_json',
    'oid4vp.signInResponseMode': 'direct_post',
    'oid4vp.signInDcApiResponseMode': 'dc_api',
    'oid4vp.presentationRequestTtlS': 77,
    'oid4vp.walletInvocation': 'haip-vp', 'oid4vci.mdocDoctype': 'org.d',
    'oid4vci.mdocNamespace': 'org.n', 'keys.eddsaSigning': 'true' }]) {
    out.push(await under(settings, KEYS, function () {
      return { cases: ASKED.map(function (asked) {
        const state = { requested: ['given_name', 'birthdate'],
                        format: 'dc+sd-jwt' };
        const { verifier, signed } = verifierOf(ROOT, state);
        const record = verifier.buildVpRequest({}, clone(asked));
        return { asked: asked, tx: txOf(record), signed: signed,
          query: verifier.vpRequestQuery({}, record),
          web: verifier.vpRequestQuery({}, record, 'web'),
          scheme: verifier.walletScheme(record) };
      }) };
    }));
  }
  return out;
}

async function nameVectors(ROOT, under) {
  const helpers = require(path.join(ROOT, 'common/helpers'));
  const applications = require(path.join(ROOT, 'common/applications'));
  const pinnedBaseUrl = helpers.pinnedBaseUrl;
  const clientConfigOf = applications.clientConfigOf;
  const state = { requested: [], format: 'dc+sd-jwt' };
  const names = [];
  const wallets = [];
  const returns = [];
  const prefixes = [];
  const attestations = [];
  const mode = function (yes) {
    return { certifiesRequestHost: function () { return yes; },
             acceptsUnregisteredAddresses: function () { return yes; } };
  };
  const ask = function (settings, fn) {
    return under(settings, KEYS, function () { return { answer: fn() }; });
  };
  try {
    for (const configured of ['', ' STS.example.com ', 'other.test',
                              '10.0.0.1']) {
      for (const base of [BASE, 'https://10.0.0.1:8081', 'https://[::1]:8',
                          'nonsense', 'https://STS.example.com/realm/x']) {
        for (const pinned of ['', BASE + '/x', 'https://pin.test']) {
          for (const yes of [true, false]) {
            helpers.pinnedBaseUrl = function () { return pinned; };
            const { verifier } = verifierOf(ROOT, state, { mode: mode(yes),
              baseUrlOf: function () { return base; } });
            const read = await ask({ 'oid4vp.x509DnsName': configured },
              function () { return verifier.x509DnsNameFor({}); });
            names.push(Object.assign({ base: base, pinned: pinned,
                                       certifies: yes }, read));
          }
        }
      }
    }
    for (const configured of ['', 'https://w.test//']) {
      for (const asked of ['', 'https://w.test/', 'https://ok.test',
                           'https://ok.test//', 'https://no.test',
                           'https://ok.test/x']) {
        for (const yes of [true, false]) {
          const { verifier } = verifierOf(ROOT, state, { mode: mode(yes) });
          const read = await ask({ 'oid4vp.walletUrl': configured,
            'oid4vp.allowedWalletUrls': 'https://ok.test/' }, function () {
            const got = verifier.vpWalletFor({}, asked);
            return { url: got.url || '', refused: !!got.error };
          });
          wallets.push(Object.assign({ asked: asked, accepts: yes }, read));
        }
      }
    }
    applications.clientConfigOf = function (id) {
      return id === 'c' ? { redirect_uris: ['https://c.test/cb'] } : {};
    };
    for (const asked of ['', 'https://c.test/cb', 'https://c.test/cb#',
      'https://c.test/cb#x', 'https://c.test/other', '/x', 'javascript:x',
      'http://c.test', 'nonsense']) {
      for (const client of ['', 'c', 'd']) {
        for (const yes of [true, false]) {
          const { verifier } = verifierOf(ROOT, state, { mode: mode(yes) });
          returns.push({ asked: asked, client: client, accepts: yes,
            registered: client === 'c' ? ['https://c.test/cb'] : [],
            answer: verifier.completionUriFor(asked, client) });
        }
      }
    }
    for (const configured of ['x509_hash', 'x509_san_dns']) {
      const read = await under({ 'oid4vp.clientIdPrefix': configured,
        'oid4vp.signInClientIdPrefix': configured }, KEYS, function () {
        const { verifier } = verifierOf(ROOT, state);
        return { signIn: verifier.signInClientIdPrefix(),
          asked: ['', 'x', 'openid_federation', 'redirect_uri',
                  'x509_san_dns'].map(function (one) {
            return [one, verifier.clientIdPrefixFor(one)];
          }) };
      });
      prefixes.push(read);
    }
    const ours = pairOf('ec', { namedCurve: 'P-256' });
    const other = pairOf('ec', { namedCurve: 'P-256' });
    const good = { sub: 's', exp: NOW + 1, cnf: { jwk: ours.public } };
    const TYP = { typ: 'verifier-attestation+jwt' };
    const texts = [[TYP, good], [{ typ: 'JWT' }, good], [{}, good],
      [TYP, Object.assign({}, good, { sub: '' })],
      [TYP, Object.assign({}, good, { sub: 7 })],
      [TYP, Object.assign({}, good, { exp: NOW })],
      [TYP, Object.assign({}, good, { exp: undefined })],
      [TYP, Object.assign({}, good, { exp: String(NOW + 5) })],
      [TYP, Object.assign({}, good, { cnf: undefined })],
      [TYP, Object.assign({}, good, { cnf: { jwk: other.public } })],
      [null, good], [TYP, null]].map(function (one) {
      return one.map(function (part) {
        return Buffer.from(JSON.stringify(part)).toString('base64url');
      }).join('.') + '.x';
    }).concat(['a', 'a.b.c']);
    for (const text of texts) {
      const { verifier } = verifierOf(ROOT, state, {
        config: { value: function () { return text; } } });
      verifier.requestSigningJwk = function () { return ours.public; };
      attestations.push({ text: text, key: ours.public,
        answer: attempt(function () {
          return verifier.verifierAttestation({}).sub;
        }) });
    }
  } finally {
    helpers.pinnedBaseUrl = pinnedBaseUrl;
    applications.clientConfigOf = clientConfigOf;
  }
  return { names: names, wallets: wallets, returns: returns,
           prefixes: prefixes, attestations: attestations };
}

// ---------------------------------------------------------------------------
// What is answered.

function presenterOf(ROOT) {
  const issuer = pairOf('ed25519');
  const holder = pairOf('ec', { namedCurve: 'P-256' });
  const other = pairOf('ec', { namedCurve: 'P-256' });
  const configs = require(path.join(ROOT, 'oid4vc/vc_configs'));
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const VC = { iss: 'https://i.test', sub: 'urn:uuid:1', nbf: NOW,
    exp: NOW + 60, cnf: { jwk: holder.public },
    vc: { type: configs.VCI_JWT_TYPES,
          credentialSubject: { id: 'urn:uuid:1', given_name: 'Ada',
                               age: 36 } } };
  const vcJwt = function (o) {
    return jws(issuer, Object.assign({ alg: 'EdDSA', typ: 'JWT', kid: 'k' },
                                     o.vcHeader),
               Object.assign({}, VC, o.vc));
  };
  // A Verifiable Presentation JWT, but for what `o` says.
  const vpJwt = function (o) {
    const credential = vcJwt(o);
    return { credential: credential, text: jws(o.key || holder,
      Object.assign({ alg: 'ES256', typ: 'JWT' }, o.header),
      Object.assign({ nonce: 'n', aud: 'v', iat: NOW,
                      vp: { verifiableCredential: [credential] } },
                    o.payload)) };
  };
  const sdJwt = function (o) {
    const credential = jws(issuer, { alg: 'EdDSA', typ: 'dc+sd-jwt' },
      Object.assign({ iss: 'https://i.test', vct: configs.VCI_VCT,
        sub: 'urn:uuid:1', nbf: NOW, exp: NOW + 60, _sd_alg: 'sha-256',
        cnf: { jwk: holder.public } }, o.vc));
    const unbound = credential + '~';
    return { credential: credential, text: unbound + jws(o.key || holder,
      { alg: 'ES256', typ: 'kb+jwt' },
      Object.assign({ nonce: 'n', aud: 'v', iat: NOW,
                      sd_hash: digest(unbound) }, o.payload)) };
  };
  const verifies = async function (token) {
    if (String(token).split('.').length !== 3) {
      throw new Error('not one of ours');
    }
    await stsCrypto.verifyCompactJwsAsync(token, issuer.public,
                                          { algorithms: ['EdDSA'] });
    return {};
  };
  return { issuer: issuer, holder: holder, other: other, vpJwt: vpJwt,
           sdJwt: sdJwt, verifies: verifies };
}

async function vpJwtVectors(ROOT, who) {
  const { vpJwt, issuer, holder, other } = who;
  const one = vpJwt({}).credential;
  const ONES = [{}, { header: { alg: 'none' } }, { header: { alg: 'ES384' } },
    { header: { alg: undefined } }, { key: other },
    { payload: { nonce: 'm' } }, { payload: { nonce: undefined } },
    { payload: { nonce: ['n'] } }, { payload: { aud: 'w' } },
    { payload: { aud: ['w', 'v'] } }, { payload: { aud: undefined } },
    { payload: { iat: NOW - 300 } }, { payload: { iat: NOW - 301 } },
    { payload: { iat: NOW + 301 } }, { payload: { iat: undefined } },
    { payload: { iat: 'x' } }, { payload: { iat: 0 } },
    { payload: { iat: String(NOW) } }, { payload: { exp: NOW } },
    { payload: { exp: NOW + 1 } }, { payload: { exp: 0 } },
    { payload: { nbf: NOW + 1 } }, { payload: { nbf: NOW } },
    { payload: { vp: undefined } }, { payload: { vp: {} } },
    { payload: { vp: { verifiableCredential: [] } } },
    { payload: { vp: { verifiableCredential: one } } },
    { payload: { vp: { verifiableCredential: [one, one] } } },
    { payload: { vp: { verifiableCredential: [{ a: 1 }] } } },
    { payload: { vp: { verifiableCredential: ['a'] } } },
    { payload: { vp: { verifiableCredential: ['a.b.c'] } } },
    { payload: { vp: { verifiableCredential: 7 } } },
    { payload: { vp: 'x' } }, { vcHeader: { alg: 'none' } },
    { vcHeader: { alg: 'ES256' } }, { vc: { exp: NOW } },
    { vc: { exp: undefined } }, { vc: { nbf: NOW + 1 } },
    { vc: { nbf: undefined } }, { vc: { sub: undefined } },
    { vc: { sub: 7 } }, { vc: { sub: { a: 1 } } }, { vc: { cnf: undefined } },
    { vc: { cnf: {} } }, { vc: { cnf: { jwk: other.public } } },
    { vc: { cnf: { jwk: issuer.public } } }, { vc: { cnf: { kid: 'x' } } },
    { vc: { vc: undefined } }, { vc: { vc: { type: 'X' } } },
    { vc: { vc: { type: ['VerifiableCredential'],
                  credentialSubject: 'x' } } },
    { vc: { vc: { type: undefined, credentialSubject: null } } },
    { vc: { vc: { type: ['IdentityCredential', 'VerifiableCredential', 'Z'],
                  credentialSubject: { iss: 'x', 7: [1] } } } }];
  const texts = ONES.map(function (o) { return vpJwt(o).text; })
    .concat(['', 'a', 'a~b', 'a.b', 'a.b.c', 'e30.e30.', 'bnVsbA.e30.x',
             'e30.bnVsbA.x', 'W10.W10.x', vpJwt({}).text + 'A']);
  const { verifier } = verifierOf(ROOT, { requested: [], format: '' }, {
    config: { value: function () { return 300; } },
    hostedKey: function () { return { error: 'x' }; } });
  verifier.verifyIssuerSignatureAsync = who.verifies;
  const out = [];
  for (let i = 0; i < texts.length; i++) {
    for (const requested of i ? [['given_name']]
      : [['given_name'], [], ['given_name', 'nothing'], ['given_name',
                                                         'age']]) {
      let answer;
      try {
        answer = { ok: await verifier.verifyVpJwt(texts[i],
          { nonce: 'n', clientId: 'v', requested: requested }, {}) };
      } catch (e) {
        answer = { error: e.message };
      }
      out.push({ text: texts[i], requested: requested, answer: answer });
    }
  }
  void holder;
  return out;
}

const PEOPLE = { ada: 'urn:uuid:1', bob: 'urn:uuid:2' };

function peopleOf(gone) {
  return {
    nameForSubject: function (subject) {
      const name = Object.keys(PEOPLE).filter(function (one) {
        return PEOPLE[one] === subject;
      })[0];
      return gone ? '' : name || '';
    },
    subjectForName: function (name) { return PEOPLE[name] || ''; }
  };
}

async function answerVectors(ROOT, who, under) {
  const errorCodes = require(path.join(ROOT, 'common/error_codes'));
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const { VcIssued } = require(path.join(ROOT, 'oid4vc/vc_issued'));
  const issuedOf = new VcIssued(VcIssued.defaultDeps
    ? VcIssued.defaultDeps() : {});
  const jkt = stsCrypto.jwkThumbprint(who.holder.public);
  const HIGH = { keyStorage: ['iso_18045_high'],
                 userAuthentication: ['iso_18045_moderate'] };
  const WINDOW = { validFrom: 'f', validUntil: 'u' };
  const run = async function (o) {
    const row = o.row === null ? null : Object.assign({ jkt: jkt,
      subject: 'urn:uuid:1', kind: 'jwt', credentials: [{}] }, o.row);
    const rows = [row].concat(o.others || []).filter(Boolean);
    const vcIssued = {
      lookup: function (text) {
        return text && !o.unknown ? row : null;
      },
      lookupHolder: function (print) {
        return rows.filter(function (one) { return one.jkt === print; });
      },
      credentialsMatching: issuedOf.credentialsMatching.bind(issuedOf),
      disownedFact: function (one) { return one.disowned || null; }
    };
    const state = { requested: o.requested || [], format: 'dc+sd-jwt' };
    const { verifier, transactions } = verifierOf(ROOT, state, Object.assign({
      vcIssued: vcIssued,
      hostedKey: function () { return { error: 'x' }; },
      revocationStatus: { registeredVerdictFor: async function () {
        return { refused: !!o.certificateRevoked, why: 'it was asked',
                 status: 's' };
      } },
      vcStatus: { checkPresented: async function () {
        return o.status || { ok: true, detail: 'it is good', errorCode: '' };
      } } }, peopleOf(o.gone)));
    verifier.verifyIssuerSignatureAsync = async function (token) {
      await who.verifies(token);
      return o.anotherIssuer ? { certificatePem: 'cert' } : {};
    };
    verifier.verifyLdpVc = async function () { return clone(o.ldp); };
    const record = verifier.buildVpRequest({}, clone(o.asked));
    if (o.expired) {
      record.expires = T - 1;
    }
    const tx = txOf(record);
    const context = { nonce: record.nonce, aud: o.aud || record.clientId };
    const made = o.present ? o.present(context) : null;
    const id = o.id || 'identity_credential';
    let body = o.body ? o.body(record, made && made.text)
      : { state: record.state,
          vp_token: JSON.stringify({ [id]: [made && made.text] }) };
    if (o.encrypt) {
      body = o.encrypt(record, body);
    }
    const answers = [];
    for (let i = 0; i < (o.times || 1); i++) {
      if (o.origin) {
        const told = await verifier.answerDcApi(record, body, o.origin);
        answers.push({ ok: told.ok, why: told.why, code: told.errorCode });
      } else {
        const { res, answer } = responseOf(errorCodes);
        await handlersOf(verifier)['/oid4vp/response']({
          headers: {}, body: body, query: {},
          get: function () { return ''; } }, res);
        answers.push(answer());
      }
    }
    const left = transactions.get(record.state);
    const outcome = left.signIn && left.signIn.outcome;
    return clone({ name: o.name, tx: tx, body: body, origin: o.origin || '',
      answers: answers, verdict: left.verdict,
      outcome: outcome && { ok: outcome.ok, errorCode: outcome.errorCode,
        username: outcome.username, subject: outcome.subject,
        message: outcome.reasonMessage || null, amr: outcome.amr || null,
        acr: outcome.acr || '', keyStorage: outcome.keyStorage || '',
        disowned: outcome.disowned || null },
      coded: !!(left.signIn && left.signIn.responseCodeHash),
      world: { rows: rows, unknown: !!o.unknown, gone: !!o.gone,
        status: o.status || null, ldp: o.ldp || null,
        anotherIssuer: !!o.anotherIssuer,
        certificateRevoked: !!o.certificateRevoked,
        credential: (made && made.credential) || '' } });
  };
  const VP = { asked: { responseType: 'vp_token' } };
  const IN = { asked: { signIn: { authnId: 'a', bindingHash: 'h',
    completePath: '/w?x=1', responseMode: 'direct_post' } } };
  const JWE = { asked: { signIn: Object.assign({}, IN.asked.signIn,
    { responseMode: 'direct_post.jwt' }) } };
  const DC = { asked: { signIn: Object.assign({ dcApiOrigin:
    'https://rp.test', dcApiResponseMode: 'dc_api' }, IN.asked.signIn) },
    origin: 'https://rp.test' };
  const DCJ = { asked: { signIn: Object.assign({}, DC.asked.signIn,
    { dcApiResponseMode: 'dc_api.jwt' }) }, origin: 'https://rp.test' };
  const sd = function (more) {
    return function (context) {
      return who.sdJwt(Object.assign({}, more, { payload: Object.assign({
        nonce: context.nonce, aud: context.aud }, more && more.payload) }));
    };
  };
  const vp = function (context) {
    return who.vpJwt({ payload: { nonce: context.nonce, aud: context.aud } });
  };
  const LDP = { ok: true, checks: [{ name: 'Format', ok: true, detail: 'd' }],
    claims: {}, disclosed: [], vct: 'IdentityCredential', sub: 'did:jwk:x',
    holderJwk: who.holder.public, credentialStatus: [{ id: 's' }],
    validFrom: 'f', validUntil: 'u' };
  const dcBody = function (data, protocol) {
    return function (record, text) {
      return { protocol: protocol || 'openid4vp-v1-signed',
        data: data || { vp_token: { identity_credential: [text] } } };
    };
  };
  const seal = function (kidOf, body) {
    return function (record, plain) {
      const kid = kidOf ? kidOf(record) : record.encKey.kid;
      return { response: sealed(kid, body || plain) };
    };
  };
  const shapes = [undefined, '', 'x', '7', 'null', '[]', '{}',
    '{"other":["x"]}', '{"identity_credential":[]}',
    '{"identity_credential":7}', '{"identity_credential":null}',
    { identity_credential: 'x' }, { identity_credential: ['x', 'y'] },
    { identity_credential: ['x'], identity_credential_ldp_vc: ['y'] }];
  const cases = [];
  shapes.forEach(function (token, i) {
    [VP, IN].forEach(function (kind) {
      cases.push(Object.assign({ name: 'shape ' + i,
        body: function (record) {
          return { state: record.state, vp_token: token };
        } }, kind));
    });
  });
  const add = function (name, kind, more) {
    cases.push(Object.assign({ name: name, present: sd() }, kind, more));
  };
  add('a verification', VP, {});
  add('a verification with its claims', VP, { requested: ['given_name'] });
  add('an unanswered state', VP, { body: function () {
    return { state: 'nothing', vp_token: '{}' };
  } });
  add('no state', IN, { body: function () { return {}; } });
  add('an expired sign-in', IN, { expired: true });
  add('declined', VP, { body: function (record) {
    return { state: record.state, error: 'access_denied',
             error_description: 'no' };
  } });
  add('declined', IN, { times: 2, body: function (record) {
    return { state: record.state, error: 'access_denied' };
  } });
  add('a sign-in', IN, { times: 2 });
  add('high assurance', IN, { row: { credentials: [HIGH] } });
  add('the weakest of them', IN, { row: { credentials: [HIGH, {}] } });
  add('hardware and one factor', IN, { row: { credentials: [
    { keyStorage: ['iso_18045_basic', 'iso_18045_moderate'] }] } });
  add('an unknown level', IN, { row: { credentials: [
    { keyStorage: ['iso_18045_very'], userAuthentication: ['x'] }] } });
  add('no credentials', IN, { row: { credentials: [] } });
  add('not issued here', IN, { unknown: true });
  add('another subject', IN, { row: { subject: 'urn:uuid:2' } });
  add('bound to a DID', IN, { row: { credentials: [
    { holderDid: 'did:jwk:x' }] },
    present: sd({ vc: { sub: 'did:jwk:x' } }) });
  add('bound to another DID', IN, { row: { credentials: [
    { holderDid: 'did:jwk:y' }] },
    present: sd({ vc: { sub: 'did:jwk:x' } }) });
  add('no subject', IN, { row: { credentials: [{ holderDid: '' }] },
    present: sd({ vc: { sub: undefined } }) });
  add('another key registered', IN, { row: { jkt: 'other' } });
  add('another key presenting', IN, { present: sd({ key: who.other }) });
  add('another issuer', IN, { anotherIssuer: true });
  add('another issuer', VP, { anotherIssuer: true });
  add('a revoked issuer', IN, { anotherIssuer: true,
                                certificateRevoked: true });
  add('a revoked issuer', VP, { anotherIssuer: true,
                                certificateRevoked: true });
  add('disowned', IN, { row: { disowned: { reason: 'gone', reissue: true,
                                           kind: 'k' } } });
  add('suspended', IN, { row: { disowned: { reason: 'held', reissue: false,
                                            kind: 'k' } } });
  const BAD = { ok: false, detail: 'revoked', errorCode: 'STS-VC-0072' };
  add('a bad status', IN, { status: BAD });
  add('a bad status', VP, { status: BAD });
  add('an unread status', IN, { status: { ok: false, detail: '',
                                          errorCode: '' } });
  add('a bad status, disowned', IN, { status: BAD, row: {
    disowned: { reason: 'gone', reissue: true, kind: 'k' } } });
  add('a bad status, disowned', VP, { status: BAD, row: {
    disowned: { reason: 'gone', reissue: true, kind: 'k' } } });
  add('nobody has it', IN, { gone: true });
  add('another nonce', IN, { present: sd({ payload: { nonce: 'z' } }) });
  add('another audience', VP, { present: sd({ payload: { aud: 'z' } }) });
  add('a JWT VC', IN, { present: vp, id: 'identity_credential_jwt_vc' });
  add('a JWT VC as an SD-JWT', IN, { present: vp });
  add('a JWT VC', { asked: { format: 'jwt_vc_json' } }, { present: vp });
  const L = { id: 'identity_credential_ldp_vc', ldp: LDP,
              row: { kind: 'holder', credentials: [WINDOW] } };
  add('an LDP VC', IN, L);
  add('two copies', IN, Object.assign({}, L, { row: { kind: 'holder',
    credentials: [Object.assign({}, WINDOW, HIGH),
                  { validFrom: 'f', validUntil: 'z' }] } }));
  add('another window', IN, Object.assign({}, L, { row: { kind: 'holder',
    credentials: [{ validFrom: 'f', validUntil: 'z' }] } }));
  add('no window', IN, Object.assign({}, L, { ldp: Object.assign({}, LDP,
    { validFrom: '' }) }));
  add('one key, two people', IN, Object.assign({}, L, { others: [
    { jkt: jkt, subject: 'urn:uuid:2', kind: 'holder', credentials: [] }] }));
  add('one key, one person twice', IN, Object.assign({}, L, { others: [
    { jkt: jkt, subject: 'urn:uuid:1', kind: 'holder', credentials: [] }] }));
  add('an LDP VC nobody has', IN, Object.assign({}, L, { row: null }));
  add('no holder key', IN, Object.assign({}, L, { ldp: Object.assign({}, LDP,
    { holderJwk: null }) }));
  const HIDDEN = Object.assign({}, L, { ldp: Object.assign({}, LDP,
    { credentialStatus: [] }) });
  add('a withheld status', IN, HIDDEN);
  add('a withheld status', { asked: { format: 'ldp_vc' } },
      Object.assign({}, HIDDEN, { id: '' }));
  add('an LDP VC refused', IN, Object.assign({}, L, { ldp: Object.assign({},
    LDP, { ok: false, checks: [{ name: 'Format', ok: false,
                                 detail: 'no' }] }) }));
  add('encrypted', JWE, { encrypt: seal() });
  add('encrypted to the second key', JWE, { encrypt: seal(function (record) {
    return record.encKey.keys[1].kid;
  }) });
  add('not encrypted', JWE, {});
  add('encrypted unasked', IN, { encrypt: seal(function () {
    return 'dpj-x.a';
  }) });
  add('encrypted to nothing', JWE, { encrypt: seal(function (record) {
    return record.encKey.kid + 'z';
  }) });
  add('encrypted with no kid', JWE, { encrypt: seal(function () {
    return undefined;
  }) });
  add('not opened', JWE, { encrypt: seal(null, 'bad') });
  add('declined, encrypted', JWE, { encrypt: seal(null, {
    error: 'access_denied' }) });
  const from = { aud: 'origin:https://rp.test' };
  add('from a page', DC, Object.assign({ body: dcBody() }, from));
  add('from a page twice', DC, Object.assign({ body: dcBody(), times: 2 },
                                             from));
  add('from a page, with a slash', DC, { body: dcBody(),
    aud: 'origin:https://rp.test/' });
  add('from a page, for the client', DC, { body: dcBody() });
  add('from another page', DC, Object.assign({ body: dcBody() }, from,
    { origin: 'https://rp.test.evil' }));
  add('of another protocol', DC, Object.assign({ body: dcBody(null, 'x') },
                                               from));
  add('with no data', DC, Object.assign({ body: dcBody('x') }, from));
  add('declined on a page', DC, Object.assign({ body: dcBody({
    error: 'no' }) }, from));
  add('encrypted on a page unasked', DC, Object.assign({ body: dcBody({
    response: 'x' }) }, from));
  add('no page', IN, Object.assign({ body: dcBody() }, from,
    { origin: 'https://rp.test' }));
  add('plain on a page', DCJ, Object.assign({ body: dcBody() }, from));
  [function (record) { return record.signIn.dcApi.encKey.kid; },
   function () { return undefined; }, function () { return 'other'; }]
    .forEach(function (kidOf, i) {
      add('encrypted on a page ' + i, DCJ, Object.assign({
        body: function (record, text) {
          return { protocol: 'openid4vp-v1-signed', data: { response: sealed(
            kidOf(record), { vp_token: { identity_credential:
                                         [text] } }) } };
        } }, from));
    });
  add('not opened on a page', DCJ, Object.assign({ body: function (record) {
    return JSON.stringify({ protocol: 'openid4vp-v1-signed', data: {
      response: sealed(record.signIn.dcApi.encKey.kid, 'bad') } });
  } }, from));
  const out = [];
  for (const settings of [{}, { 'oid4vp.requireStatusReference': 'off' }]) {
    out.push(await under(Object.assign({ 'keys.eddsaSigning': 'true' },
      settings), KEYS, async function () {
      const done = [];
      for (const one of cases) {
        done.push(await run(one));
      }
      return { cases: done };
    }));
  }
  return { issuerKey: who.issuer.public, all: out };
}

// ---------------------------------------------------------------------------
// Self-issued ID Tokens.

function siopOf(ROOT, held, world) {
  const { Siop } = require(path.join(ROOT, 'oid4vc/siop'));
  const store = clone(held);
  const fetched = [];
  const siop = new Siop(Object.assign(Siop.defaultDeps(), {
    credentials: {
      readSelfIssuedSubjects: function (name) {
        return store[name.toLowerCase()] || null;
      },
      selfIssuedSubjectOwner: function (is) {
        return Object.keys(store).filter(function (name) {
          return store[name].some(is);
        })[0] || '';
      },
      writeSelfIssuedSubjects: function (name, values) {
        store[name.toLowerCase()] = values;
        return true;
      }
    },
    mode: { pinsSelfIssuedKeysOnFirstUse: function () { return world.pins; } },
    audit: nothing, nowSec: function () { return NOW; },
    config: { value: function () { return 300; } },
    hostedKey: function (didUrl) {
      return didUrl.indexOf('did:web:mine#') !== 0 ? null
        : didUrl === 'did:web:mine#k' ? { jwk: world.hosted }
          : { error: 'no such key' };
    },
    publishedKeys: function () { return world.published || []; },
    fetchDocument: async function (url) {
      fetched.push(url);
      if (!world.documents[url]) {
        throw new Error('HTTP 404');
      }
      return clone(world.documents[url]);
    } }));
  siop.signalChange = nothing;
  return { siop: siop, store: store, fetched: fetched };
}

async function idTokenVectors(ROOT, who) {
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const di = require(path.join(ROOT, 'oid4vc/vc_data_integrity'));
  const { holder, other, issuer } = who;
  const print = stsCrypto.jwkThumbprint(holder.public);
  const uri = 'urn:ietf:params:oauth:jwk-thumbprint:sha-256:' + print;
  const jwkDid = di.didJwkOf(holder.public);
  const doc = function (did, more) {
    return Object.assign({ id: did, verificationMethod: [
      { id: did + '#k', publicKeyJwk: holder.public },
      { id: '#o', publicKeyJwk: other.public }, { id: did + '#none' },
      null], authentication: ['#k', did + '#none',
      { id: '#inline', publicKeyJwk: other.public }, 7, null] }, more);
  };
  const documents = {
    'https://w.test/.well-known/did.json': doc('did:web:w.test'),
    'https://w.test/a/b/did.json': doc('did:web:w.test:a:b'),
    'https://old.test/.well-known/did.json': doc('did:web:old.test'),
    'https://moved.test/.well-known/did.json': doc('did:web:moved.test'),
    'https://liar.test/.well-known/did.json': doc('did:web:w.test'),
    'https://p.test:8443/.well-known/did.json': doc('did:web:p.test%3A8443')
  };
  const value = function (subject, more) {
    return JSON.stringify(Object.assign({ subject: subject, label: 'l',
      enrolledAt: 'then', by: 'self', proof: 'wallet' }, more));
  };
  const held = {
    ada: [value(uri), value(jwkDid, { proof: 'admin', by: 'root' }),
      value('did:web:w.test', { pinnedKeys: [print] }),
      value('did:web:old.test'), 'nonsense', '{"a":1}',
      value('did:web:moved.test', { pinnedKeys: ['x'.repeat(43)] }),
      value('did:web:liar.test', { pinnedKeys: [print] }),
      value('did:web:gone.test', { pinnedKeys: [print] }),
      value('did:web:p.test%3A8443', { pinnedKeys: [print] })],
    bob: [value('did:web:mine', { proof: 'realm', pinnedKeys: [print] })],
    cat: [value(uri.slice(0, -1) + 'A', { proof: 'issued' })]
  };
  const base = { nonce: 'n', aud: 'v', iat: NOW, exp: NOW + 60 };
  const token = function (subject, o) {
    return jws(o.key || holder, Object.assign({ alg: 'ES256', kid: o.kid },
                                              o.header),
      Object.assign({ iss: subject, sub: subject }, base,
        /^did:/.test(subject) ? {} : { sub_jwk: holder.public }, o.claims));
  };
  const ones = [[print, {}], [uri, {}], [uri, { key: other }],
    [print, { header: { alg: 'none' } }], [print, { header: { alg:
                                                             undefined } }],
    [print, { header: { alg: 'ES384' } }],
    ['x', {}], ['', {}], [print, { claims: { iss: 'x' } }],
    [print, { claims: { iss: undefined } }],
    [print, { claims: { sub_jwk: undefined } }],
    [print, { claims: { sub_jwk: 'x' } }],
    [print, { claims: { sub_jwk: {} } }],
    [print, { claims: { sub_jwk: other.public } }],
    [print, { claims: { sub_jwk: Object.assign({ d: 'x' },
                                               holder.public) } }],
    [print, { claims: { aud: 'w' } }], [print, { claims: { aud: ['w', 'v'] } }],
    [print, { claims: { aud: undefined } }],
    [print, { claims: { aud: [['v']] } }],
    [print, { claims: { nonce: 'm' } }], [print, { claims: { nonce: 7 } }],
    [print, { claims: { nonce: undefined } }],
    [print, { claims: { exp: NOW - 59 } }],
    [print, { claims: { exp: NOW - 60 } }],
    [print, { claims: { exp: undefined } }], [print, { claims: { exp: 'x' } }],
    [print, { claims: { exp: String(NOW + 1) } }],
    [print, { claims: { exp: null } }], [print, { claims: { iat: NOW + 60 } }],
    [print, { claims: { iat: NOW + 61 } }],
    [print, { claims: { iat: NOW - 300 } }],
    [print, { claims: { iat: NOW - 301 } }],
    [print, { claims: { iat: undefined } }], [print, { claims: { iat: 'x' } }],
    [jwkDid, { kid: '#0' }], [jwkDid, { kid: jwkDid + '#0' }],
    [jwkDid, { kid: jwkDid }], [jwkDid, { kid: '#1' }], [jwkDid, {}],
    [jwkDid, { kid: 'did:jwk:other#0' }], [jwkDid + '#0', { kid: '#0' }],
    [di.didJwkOf(other.public), { kid: '#0' }],
    ['did:key:zzz', { kid: '#zzz' }], ['did:example:x', { kid: '#k' }],
    ['did:web:a/b', { kid: '#k' }],
    ['did:web:w.test', { kid: '#k' }], ['did:web:w.test', { kid: '#o' }],
    ['did:web:w.test', { kid: '#none' }],
    ['did:web:w.test', { kid: '#inline' }],
    ['did:web:w.test', { kid: '#inline', key: other }],
    ['did:web:w.test', { kid: '#k', claims: { nonce: 'm' } }],
    ['did:web:w.test', { kid: '#k', key: other }],
    ['did:web:w.test:a:b', { kid: '#k' }],
    ['did:web:p.test%3A8443', { kid: '#k' }],
    ['did:web:old.test', { kid: '#k' }],
    ['did:web:moved.test', { kid: '#k' }],
    ['did:web:liar.test', { kid: '#k' }], ['did:web:gone.test', { kid: '#k' }],
    ['did:web:stranger.test', { kid: '#k' }], ['did:web:mine', { kid: '#k' }],
    ['did:web:mine', { kid: '#other' }]];
  const texts = ones.map(function (one) { return token(one[0], one[1]); })
    .concat(['', 'a', 'a.b.c', 'e30.e30', 'e30.e30.', 'bnVsbA.e30.x',
             'e30.bnVsbA.x', 'Nw.Nw.x', 'W10.W10.x',
             ' ' + token(print, {}) + '\n', token(print, {}) + '.x', 7, null]);
  const out = [];
  for (const text of texts) {
    for (const enrolling of [false, true]) {
      for (const pins of [true, false]) {
        const { siop, store, fetched } = siopOf(ROOT, held,
          { pins: pins, hosted: holder.public, documents: documents });
        let dialled = false;
        const expect = { clientId: 'v', nonce: 'n', enrolment: enrolling ? {
          username: 'ada', mayDial: function () {
            const first = !dialled;
            dialled = true;
            return first;
          } } : null };
        const report = await siop.verifyIdToken(text, expect);
        const again = enrolling && fetched.length
          ? await siop.verifyIdToken(text, expect) : null;
        const outcome = siop.signInOutcome(report);
        out.push(clone({ text: text, enrolling: enrolling, pins: pins,
          report: report, again: again && { ok: again.ok,
            checks: again.checks, code: again.errorCode },
          outcome: { ok: outcome.ok, errorCode: outcome.errorCode,
            username: outcome.username, subject: outcome.subject,
            amr: outcome.amr || null, acr: outcome.acr || '',
            message: outcome.reasonMessage || null,
            reason: String(outcome.reason) },
          fetched: fetched, pinned: JSON.stringify(store) !==
                                    JSON.stringify(held) }));
      }
    }
  }
  const { siop } = siopOf(ROOT, held, { pins: true, documents: documents });
  void issuer;
  return { cases: out, held: held, documents: documents,
    hosted: holder.public, same: [
      siop.sameHolder(holder.public, holder.public),
      siop.sameHolder(holder.public, other.public)] };
}

function subjectVectors(ROOT, who) {
  const { Siop } = require(path.join(ROOT, 'oid4vc/siop'));
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const di = require(path.join(ROOT, 'oid4vc/vc_data_integrity'));
  const { holder, other } = who;
  const print = stsCrypto.jwkThumbprint(holder.public);
  const uri = 'urn:ietf:params:oauth:jwk-thumbprint:sha-256:' + print;
  const did = di.didJwkOf(other.public);
  const row = function (subject, more) {
    return JSON.stringify(Object.assign({ subject: subject, label: 'l',
      enrolledAt: 'then', by: 'self', proof: 'wallet' }, more));
  };
  const held = { ada: [row(uri, { preferred: true }), row('did:web:w.test',
    { pinnedKeys: ['p'.repeat(43)], preferred: true }),
    row('did:key:zAdmin', { proof: 'admin', by: 'root', preferred: true })],
    bob: [row('did:web:b.test', { proof: '', by: 'self-service' }),
      row('did:web:c.test', { proof: 'x', by: 'selfish' })],
    full: Array.from({ length: 10 }, function (_, i) {
      return row('did:web:f' + i);
    }), empty: [] };
  const RAW = ['', ' ', 'x', print, ' ' + uri + ' ', uri + 'A', uri + '#x',
    did, did + '#0', did + '#', 'did:web:w.test#a#b', 'did:web:w.test#a\nb',
    'did:web:', 'did:web:w/x', 'did:web:w?x', 'did:webs:w', 'DID:web:w',
    JSON.stringify(holder.public), JSON.stringify(Object.assign({ d: 'x' },
      holder.public)), '{', '{}', '{"kty":"EC"}', '{"kty":"oct","k":"AA"}'];
  const normalised = RAW.map(function (raw) {
    return [raw, siopOf(ROOT, held, {}).siop.normalise(raw)];
  });
  const PIN = 'q'.repeat(43);
  const enrolled = [];
  const LOCATIONS = [null, 'x', { kind: 'x' }, { kind: 'web' },
    { kind: 'web', value: 'https://w.test/a b' },
    { kind: 'web', value: 'https://w.test/' + 'a'.repeat(2100) },
    { kind: 'web', value: 'https://' }, { kind: 'admin', value: 'x' },
    { kind: 'dc_api', value: 'https://[::1]:8' },
    { kind: 'dc_api', value: 'https://a/b' }, { kind: 'app', value: 7 },
    { kind: 'app', value: 'Wallet/1.0 (iPhone; (x) y) Core/2 caf\u00e9 a/b/c' },
    { kind: 'app', value: 'a'.repeat(79) + ' b' },
    { kind: 'app', value: 'a'.repeat(78) + ' b c' },
    { kind: 'app', value: 'a'.repeat(81) + ' b' },
    { kind: 'app', value: '((a) b' }, { kind: 'app', value: 'a) (b' }];
  const enrol = function (name, subject, label, by, options, published) {
    const { siop, store } = siopOf(ROOT, held, { published: published });
    const answer = siop.enrol(name, subject, label, by, options);
    // `new Date()` is not the clock that was set.
    const values = store[name.trim().toLowerCase()];
    const stored = values && values.map(function (one) {
      return one.replace(/"\d{4}-\d\d-\d\dT[\d:.]+Z"/g,
                         JSON.stringify(new Date(T).toISOString()));
    });
    enrolled.push(clone({ name: name, subject: subject, label: label, by: by,
      options: options, published: published || [],
      answer: { ok: answer.ok, error: answer.error || '',
                code: answer.code || '' },
      stored: stored || null }));
  };
  for (const proof of ['wallet', 'admin', 'realm', 'issued']) {
    for (const [name, subject] of [['ada', uri], ['bob', print], ['ada', did],
      [' ada ', did + '#0'], ['ada', 'did:web:w.test'], ['full', did],
      ['full', 'did:web:f3'], ['nobody', did], ['ada', 'x'], ['ADA', uri],
      ['empty', 'did:web:n.test'], ['ada', 'did:key:zAdmin']]) {
      for (const pins of [undefined, [PIN, 'short', PIN]]) {
        enrol(name, subject, '', 'self', { proof: proof, pinnedKeys: pins,
                                           keyAlg: 'ES256' });
      }
    }
  }
  LOCATIONS.forEach(function (location) {
    enrol('empty', did, ' ' + 'x'.repeat(70) + ' ', 'root',
          { proof: 'wallet', location: location, keyAlg: 'k'.repeat(40) });
  });
  enrol('empty', did, '', 'self', { proof: 'wallet' },
        [stsCrypto.jwkThumbprint(other.public)]);
  enrol('empty', print, '', 'self', { proof: 'wallet' }, [print]);
  enrol('ada', print, '', 'self', { proof: 'wallet' }, [print]);
  const changed = [];
  for (const name of ['ada', 'bob', 'nobody', ' ada ']) {
    for (const subject of ['', ' ', 'x', uri, print, 'did:web:w.test#k',
                           'did:key:zAdmin', 'did:web:b.test',
                           'did:web:c.test']) {
      for (const act of ['remove', 'setPreferred']) {
        const { siop, store } = siopOf(ROOT, held, {});
        const answer = siop[act](name, subject);
        changed.push(clone({ act: act, name: name, subject: subject,
          answer: { ok: answer.ok, error: answer.error || '' },
          stored: store[name.trim()] || null }));
      }
    }
  }
  const urls = ['did:web:w.test', 'did:web:w.test:a:b', 'did:web:w%3A8443',
    'did:web:', 'did:web:w:%zz', 'did:web:w:%C3%A9', 'did:web:w:%ff',
    'did:web:w::x', 'did:web:w%2Fx'].map(function (one) {
    return [one, attempt(function () { return Siop.didWebUrl(one); })];
  });
  const DOC = { id: 'did:web:w', verificationMethod: [
    { id: '#a', publicKeyJwk: holder.public },
    { id: 'did:web:w#b', publicKeyJwk: other.public },
    { id: '#bad', publicKeyJwk: { kty: 'EC' } }] };
  const documents = [null, {}, { id: 'did:web:x' }, DOC,
    Object.assign({ authentication: ['#a'] }, DOC),
    Object.assign({ authentication: ['#a', 'did:web:w#a', '#b'] }, DOC),
    Object.assign({ authentication: ['#c', '#bad', null, 7] }, DOC),
    Object.assign({ authentication: 'x' }, DOC),
    Object.assign({ authentication: [{ id: '#z',
      publicKeyJwk: other.public }, { id: '#y' }] }, DOC),
    Object.assign({ authentication: ['#a'] }, DOC,
                  { verificationMethod: null })].map(function (one) {
    return [one, attempt(function () {
      return siopOf(ROOT, held, {}).siop.authenticationKeys(one,
                                                            'did:web:w');
    })];
  });
  return { held: held, normalised: normalised, enrolled: enrolled,
           changed: changed, urls: urls, documents: documents };
}

// ---------------------------------------------------------------------------
// The browser that comes back.

async function returnVectors(ROOT) {
  const { VcSignin } = require(path.join(ROOT, 'oid4vc/vc_signin'));
  const errorCodes = require(path.join(ROOT, 'common/error_codes'));
  const { VcVerifier } = require(path.join(ROOT, 'oid4vc/vc_verifier'));
  const plain = new VcSignin(VcSignin.defaultDeps());
  const hashed = plain.hashOf.bind(plain);
  const GOOD = { ok: true, errorCode: '', username: 'ada',
                 subject: 'urn:uuid:1', amr: ['pop'], acr: '1' };
  const BAD = { ok: false, errorCode: 'STS-VC-0059', reason: 'r' };
  const VERDICT = { ok: true, checks: [] };
  const out = [];
  const ONES = [{}, { asked: { authn: '' } }, { asked: { authn: 'b' } },
    { asked: { state: 'other' } }, { expires: T - 1 }, { expires: T },
    { signIn: null }, { binding: '' }, { binding: 'other' },
    { signIn: { mfaId: 'm' } }, { asked: { mfa: 'm' } },
    { signIn: { mfaId: 'm' }, asked: { mfa: 'm' } },
    { signIn: { completed: true } },
    { signIn: { completed: true }, binding: 'other' },
    { asked: { response_code: 'c' } }, { asked: { response_code: 'd' } },
    { asked: { response_code: '' } },
    { asked: { response_code: 'c' }, signIn: { responseCodeHash: '' } },
    { verdict: null }, { signIn: { outcome: null } },
    { signIn: { outcome: BAD } }, { verdict: null, asked: {
      response_code: 'd' } }, { times: 2 }, { down: true },
    { signIn: { enrol: { username: 'Ada' } } },
    { asked: { enrol: '1' } },
    { signIn: { enrol: { username: 'Ada' } }, asked: { enrol: '1' },
      person: 'ada' },
    { signIn: { enrol: { username: 'Ada' } }, asked: { enrol: '1' },
      person: 'bob' },
    { signIn: { enrol: { username: 'Ada' } }, asked: { enrol: '1' },
      person: '' },
    { signIn: { enrol: { username: 'Ada' }, completed: true },
      asked: { enrol: '1' }, person: 'bob' }];
  for (const o of ONES) {
    const tx = { state: 's', expires: o.expires === undefined ? T + 60000
      : o.expires, verdict: o.verdict === undefined ? VERDICT : o.verdict,
      responseType: 'vp_token', signIn: o.signIn === null ? null
        : Object.assign({ authnId: 'a', mfaId: '', bindingHash: hashed('b'),
          responseCodeHash: hashed('c'), outcome: GOOD, completed: false },
          o.signIn) };
    const before = clone(tx);
    const transactions = new Map([['s', tx]]);
    const verifier = new VcVerifier(Object.assign(VcVerifier.defaultDeps(),
      { vpTransactions: transactions }));
    const reached = { claimed: false };
    const deps = Object.assign(VcSignin.defaultDeps(), {
      verifier: verifier, clusterClaims: claimsOf(o.down),
      config: { value: function () { return true; } },
      authn: { pendingFor: function (id) { return id ? { id: id } : null; },
        mfaStepFor: function () { return { authn: { id: 'a' } }; },
        hintAccount: nothing, WALLET_PATH: '/authn/wallet',
        answerJson: function (res, status, body) { reached.body = body; } } });
    const signin = new VcSignin(deps);
    signin.bindingOf = function () {
      return o.binding === undefined ? 'b' : o.binding;
    };
    signin.personOf = function () { return o.person || ''; };
    signin.backOf = function () { return {}; };
    const save = verifier.saveTransaction.bind(verifier);
    verifier.saveTransaction = function (record) {
      save(record);
      reached.claimed = true;
      throw new Error('finished');
    };
    const body = Object.assign({ authn: 'a' }, o.asked);
    const state = body.state || 's';
    delete body.state;
    const answers = [];
    for (let i = 0; i < (o.times || 1); i++) {
      const { res } = responseOf(errorCodes);
      reached.claimed = false;
      reached.body = null;
      try {
        await signin.status({ headers: {} }, res, { state: state,
                                                    body: body });
      } catch (e) {
        if (!reached.claimed) {
          throw e;
        }
      }
      answers.push({ code: errorCodes.codeOf(res) || '',
        next: reached.claimed ? 'finished'
          : (reached.body && reached.body.next) || '',
        message: (reached.body && reached.body.messages) || null });
    }
    out.push(clone({ tx: before, state: state, body: body,
      binding: o.binding === undefined ? 'b' : o.binding,
      person: o.person || '', down: !!o.down, answers: answers }));
  }
  return out;
}

async function build(ROOT, under) {
  const clock = Date.now;
  Date.now = function () { return T; };
  try {
    const who = presenterOf(ROOT);
    const eddsa = { 'keys.eddsaSigning': 'true' };
    return {
      queries: await queryVectors(ROOT, under),
      requests: await requestVectors(ROOT, under),
      names: await nameVectors(ROOT, under),
      vpjwt: await under(eddsa, KEYS, async function () {
        return { issuerKey: who.issuer.public,
                 cases: await vpJwtVectors(ROOT, who) };
      }),
      answers: await answerVectors(ROOT, who, under),
      idtokens: await under(eddsa, KEYS, function () {
        return idTokenVectors(ROOT, who);
      }),
      subjects: subjectVectors(ROOT, who),
      returns: await returnVectors(ROOT)
    };
  } finally {
    Date.now = clock;
  }
}

module.exports = { build: build };
