// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/wstrust-protection-vectors.js
//
// ---------------------------------------------------------------------------
// WS-TRUST'S MESSAGE PROTECTION, AS NODE DOES IT (#444, phase 7, the
// `ws-trust` slice): the `protection` member of `wstrust-node.json`, read by
// `rust/crates/sts-ws-trust/tests/protection_vectors.rs`.
//
//   keys       the key pairs and certificates every other member names;
//   xpath      each expression over each document: the elements it selects
//              by their place, or its fault;
//   exchanges  one request, opened, held to its application's maps, its
//              algorithms and its signature, and one answer protected for
//              it: the documents, the faults, and what the certificate
//              check was asked;
//   acts       what the application page's three acts write, answer, refuse
//              and audit.
//
// The registry, the settings and the certificate check are stood in for, by
// the case. A ciphertext is made of random values, so Rust opens Node's and
// writes the same answer but for them. A builder is a tool, not service
// code, and logs nothing.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');

const NOW = Date.UTC(2026, 11, 22, 10, 11, 12, 345);
const APP = 'https://app.example/';
const SOAP = ['http://schemas.xmlsoap.org/soap/envelope/',
              'http://www.w3.org/2003/05/soap-envelope'];
const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
const WSS = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-';
const WSSE = WSS + 'wssecurity-secext-1.0.xsd';
const WSU = WSS + 'wssecurity-utility-1.0.xsd';
const X509V3 = WSS + 'x509-token-profile-1.0#X509v3';
const BASE64 = WSS + 'soap-message-security-1.0#Base64Binary';
const XENC = 'http://www.w3.org/2001/04/xmlenc#';
const DS = 'http://www.w3.org/2000/09/xmldsig#';
const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
const WSA = 'http://www.w3.org/2005/08/addressing';
const WSP = 'http://schemas.xmlsoap.org/ws/2004/09/policy';

const b64 = function (pem) {
  return pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
};

// A key pair and its certificate, which carries a subject key identifier.
async function certified(at, name, curve) {
  const x509 = at('common/crypto_impl/x509');
  const pair = nodeCrypto.generateKeyPairSync(curve ? 'ec' : 'rsa',
    curve ? { namedCurve: curve } : { modulusLength: 2048 });
  const key = pair.privateKey.export({ type: 'pkcs8', format: 'pem' });
  return { key: key, cert: await x509.selfSignedCertPem({
    subject: 'CN=' + name + ',O=Vectors', privatePem: key,
    publicPem: pair.publicKey.export({ type: 'spki', format: 'pem' }),
    signatureAlg: curve ? 'sha256-ecdsa' : 'sha256-rsa',
    serial: '0a' + nodeCrypto.randomBytes(8).toString('hex') }) };
}

const HEADERS = '<wsa:Action wsu:Id="act">' + WST + '/RST/Issue</wsa:Action>' +
  '<wsa:To wsu:Id="to">https://sts.example/sts</wsa:To>';

function request(opts) {
  const o = Object.assign({ soap: 1, headers: HEADERS, security: '',
                            address: APP, inner: '' }, opts);
  const applies = o.address === null ? '' : '<wsp:AppliesTo xmlns:wsp="' +
    WSP + '"><wsa:EndpointReference><wsa:Address>' + o.address +
    '</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>';
  return '<s:Envelope xmlns:s="' + SOAP[o.soap] + '" xmlns:wsa="' + WSA +
    '" xmlns:wsse="' + WSSE + '" xmlns:wsu="' + WSU + '"><s:Header>' +
    o.headers + (o.security === null ? '' : '<wsse:Security>' + o.security +
      '</wsse:Security>') + '</s:Header><s:Body wsu:Id="body">' +
    '<wst:RequestSecurityToken xmlns:wst="' + WST + '" Context="c1">' +
    '<wst:RequestType>' + WST + '/Issue</wst:RequestType>' + applies +
    '<wst:Lifetime><wsu:Created>2026-12-22T10:00:00Z</wsu:Created>' +
    '<wsu:Expires>2026-12-22T11:00:00Z</wsu:Expires></wst:Lifetime>' +
    o.inner + '</wst:RequestSecurityToken></s:Body></s:Envelope>';
}

function response(soap) {
  return '<?xml version="1.0" encoding="UTF-8"?><soap:Envelope xmlns:soap="' +
    SOAP[soap] + '"><soap:Header><wsa:Action xmlns:wsa="' + WSA + '">' + WST +
    '/RSTRC/IssueFinal</wsa:Action></soap:Header><soap:Body>' +
    '<wst:RequestSecurityTokenResponseCollection xmlns:wst="' + WST + '">' +
    '<wst:RequestSecurityTokenResponse Context="c1">' +
    '<wst:RequestedSecurityToken><saml:Assertion xmlns:saml="urn:oasis:' +
    'names:tc:SAML:2.0:assertion" ID="_a1" xmlns:xs="urn:xs"><saml:Issuer>' +
    'https://sts.example é &amp; co</saml:Issuer><saml:AttributeValue ' +
    'xmlns:xsi="urn:xsi" xsi:type="xs:string">v</saml:AttributeValue>' +
    '</saml:Assertion></wst:RequestedSecurityToken><wst:Lifetime>' +
    '<wsu:Created xmlns:wsu="' + WSU + '">2026-12-22T10:00:00Z' +
    '</wsu:Created></wst:Lifetime></wst:RequestSecurityTokenResponse>' +
    '</wst:RequestSecurityTokenResponseCollection></soap:Body>' +
    '</soap:Envelope>';
}

const token = function (cert, id) {
  return '<wsse:BinarySecurityToken wsu:Id="' + id + '" ValueType="' + X509V3 +
    '" EncodingType="' + BASE64 + '">' + b64(cert) +
    '</wsse:BinarySecurityToken>';
};
const STAMP = '<wsu:Timestamp wsu:Id="ts"><wsu:Created>2026-12-22T10:11:00Z' +
  '</wsu:Created><wsu:Expires>2026-12-22T10:16:00Z</wsu:Expires>' +
  '</wsu:Timestamp>';

const EXPRESSIONS = [
  '/soap11:Envelope/soap11:Body/* | /soap12:Envelope/soap12:Body/*',
  '/soap11:Envelope/soap11:Body | /soap12:Envelope/soap12:Body',
  "/soap12:Envelope/soap12:Header/*[not(local-name()='Security' and " +
    "namespace-uri()='" + WSSE + "')]",
  '//*', '//wst:Lifetime', '//wst:Lifetime/wsu:Created', '/*', '/*/*/*',
  '//*[@Context]', "//*[@Context='c1']", "//*[@Context='c2']",
  "//*[@wsu:Id='act']", '//*[@wsu:Id]', '//*[@Id]', "//*[@ Id]",
  "//*[local-name()='Lifetime']", "//*[ local-name() = 'Lifetime' ]",
  "//*[local-name()='Lifetime' and namespace-uri()='" + WST + "']",
  "//*[namespace-uri()='']", "//*[not(@Context) and local-name()='Body']",
  "//wst:RequestSecurityToken//wsa:Address", '//plain', '//wst:plain',
  '//wst:Lifetime | //wst:Lifetime | //wsa:To', '//wsa:To|//wst:Lifetime',
  '//*//*//wsu:Created', "//*[@name='a and b']", "//*[@name='a]b']",
  "//*[@name='it(s']", "//*[@xmlns:wst]", '//*[@xmlns]',
  // Outside the subset, or not an expression.
  '', '  ', '|', '/a|', 'a', 'a/b', '/', '//', '/a/', '/a//', '/wst:*',
  '//unbound:a', '//*[@unbound:a]', '/nothing/unbound:a', '//*[1]',
  '//*[last()]', "//*[text()='a']", "//*[@a='b", '//*[@a', '/a]', '/a)',
  '/a(', "//*[not(not(@a))]", "//*[not(@a and not(@b))]", '//*[]',
  "//*[@a or @b]", '//@a', '/..', '/.', "//*[local-name()=\"Body\"]",
  "//*[@a='b'c]", '/1a', '///a', '/a:b:c', '//*[@a:]', "//*[ ]",
  "//*[@Context][@Context='c1']", "/s Envelope", '//*[not()]',
  "//*[local-name()='Lifetime'and @a]", '//*[@Context ]',
  '//wst:RequestSecurityToken[@Context=\'c1\']/wst:Lifetime/*'
];

function xpathVectors(WsEncryption, parse) {
  const documents = [request(), request({ soap: 0, inner:
    '<plain xmlns="" name="a and b"><plain name="a]b"/><wst:plain ' +
    'name="it(s"/></plain><q xmlns="urn:q"><!-- c --><r Id="r1"/></q>' })];
  return { documents: documents, cases: documents.map(function (xml, d) {
    const doc = parse(xml);
    const all = Array.from(doc.getElementsByTagNameNS('*', '*'));
    return EXPRESSIONS.map(function (expression) {
      const got = WsEncryption.select(doc, expression);
      return got.ok ? { document: d, expression: expression, selected:
          got.nodes.map(function (one) {
            return all.indexOf(one);
          }) }
        : { document: d, expression: expression, code: got.code,
            fault: got.trustFault, reason: got.reason };
    });
  }).flat() };
}

// Every member of an application, as the case names it, into the settings
// and the attributes the two modules read.
const SWITCH = { acceptEncryptedElements: 1, encryptRequest: 1,
  encryptResponse: 1, recipientIgnoresKeyUsage: 1, encryptionAlgorithm: 1,
  keyTransportAlgorithm: 1, signRequest: 1, signResponse: 1,
  responseProtectionOrder: 1, encryptSignature: 1 };

class Stage {
  constructor(at) {
    this.applications = at('common/applications');
    this.mode = at('common/mode');
    this.trust = at('common/certificate_trust');
    this.helpers = at('common/helpers');
    this.settings = at('saml/document_settings');
    this.held = [];
  }

  replace(on, name, value) {
    this.held.push([on, name, on[name]]);
    on[name] = value;
  }

  restore() {
    this.held.reverse().forEach(function (one) {
      one[0][one[1]] = one[2];
    });
    this.held = [];
  }

  // The service a case is asked of. `asked` is what the certificate check
  // was asked.
  set(c, keys, asked) {
    const apps = c.apps || {};
    const crypto = this.crypto;
    const applications = this.applications;
    this.replace(applications, 'forAppliesTo', function (address) {
      const id = Object.keys(apps).filter(function (one) {
        return apps[one].address === String(address).trim();
      })[0];
      return id ? { identifier: id } : null;
    });
    this.replace(applications, 'get', function (id) {
      return apps[id] ? { identifier: id, fields: apps[id].fields || {} }
        : null;
    });
    this.replace(applications, 'settingFor', function (id, key) {
      const name = key.replace('wstrust.', '');
      if (!SWITCH[name]) {
        throw new Error('a setting no case gives: ' + key);
      }
      const own = apps[id] && apps[id].settings;
      return own && own[name] !== undefined ? own[name]
        : (c.service || {})[name];
    });
    this.replace(applications, 'wstrustDecryptionKeyFacts', function (id) {
      return { held: !!(apps[id] && apps[id].holds) };
    });
    this.replace(applications, 'forDecryptionKey', function (handle) {
      const found = Object.keys(apps).filter(function (id) {
        return apps[id].holds && crypto.wssCertificateHandles(
          keys[apps[id].holds].cert).indexOf(handle) >= 0;
      });
      return found.length === 1 ? found[0] : '';
    });
    this.replace(applications, 'wstrustDecryptionKeyOf', function (id) {
      return apps[id].sealed ? null
        : { certificate: keys[apps[id].holds].cert,
            privateKey: keys[apps[id].holds].key };
    });
    this.replace(this.helpers, 'decryptOwnElement', function (xml, opts) {
      let first = null;
      for (const name of c.realm || ['realm']) {
        const opened = crypto.decryptElement(xml, keys[name].key, opts);
        if (opened.ok) {
          return opened;
        }
        first = first || opened;
      }
      return first;
    });
    this.replace(this.helpers, 'STS', { xmlSigner: c.uncertified ? {}
      : { certPem: keys.realm.cert, privateKeyPem: keys.realm.key } });
    this.replace(this.settings, 'signatureOptions', function () {
      return { sigAlg: RSA_SHA256 };
    });
    this.replace(this.mode, 'allowsLegacyHashes', function () {
      return !c.strict;
    });
    this.replace(this.mode, 'usesBrokenAlgorithms', function () {
      return !c.strict;
    });
    this.replace(this.trust, 'pinnedSync', function (id, pem, options) {
      asked.push({ door: id, pem: pem,
                   ignoreKeyUsage: options.ignoreKeyUsage,
                   named: options.named });
      return c.refuses ? { ok: false, why: c.refuses } : { ok: true };
    });
    this.replace(Date, 'now', function () {
      return NOW;
    });
  }
}

function outcome(got, text) {
  return got.ok ? { ok: true, xml: text ? text(got) : undefined }
    : { ok: false, code: got.code, fault: got.trustFault,
        reason: got.reason };
}

// What a message is made of, for the cases below.
class Bench {
  constructor(at, stage, keys) {
    this.WsEncryption = at('ws-trust/ws_encryption');
    this.crypto = at('common/crypto');
    const xmldom = at('common/xml_parser');
    this.parse = function (xml) {
      return new xmldom.DOMParser().parseFromString(xml, 'text/xml');
    };
    this.text = function (doc) {
      return new xmldom.XMLSerializer().serializeToString(doc);
    };
    this.stage = stage;
    this.keys = keys;
  }

  // The elements a map names, encrypted as this service encrypts an
  // answer: the key in the security header.
  sealed(xml, paths, to, how) {
    const doc = this.parse(xml);
    this.stage.set({ service: Object.assign({
      encryptionAlgorithm: 'aes256-gcm', keyTransportAlgorithm: 'rsa-oaep'
    }, how) }, this.keys, []);
    try {
      const got = this.WsEncryption.seal(doc, paths, this.keys[to].cert, '');
      if (!got.ok) {
        throw new Error('a case could not be encrypted: ' + got.reason);
      }
    } finally {
      this.stage.restore();
    }
    return this.text(doc);
  }

  // A text of the message, encrypted where it stands, the key inside.
  inline(xml, piece, to, type, plain) {
    if (xml.indexOf(piece) < 0) {
      throw new Error('a case names a piece it has not: ' + piece);
    }
    let data = this.crypto.encryptElement(plain === undefined ? piece : plain,
      this.keys[to].cert, { bare: true, algorithm: 'aes256-gcm',
                            keyTransport: 'rsa-oaep' });
    if (type) {
      data = data.replace('xmlenc#Element"', 'xmlenc#' + type + '"');
    }
    return xml.replace(piece, function () {
      return data;
    });
  }

  signed(xml, by, ids) {
    return this.crypto.signWsSecurityMessage(xml, {
      privateKeyPem: this.keys[by].key, sigAlg: RSA_SHA256, ids: ids,
      tokenId: 'x509', after: 'x509', signatureId: 'sig' });
  }
}

const HEADER_BLOCKS = "/soap11:Envelope/soap11:Header/*[not(local-name()=" +
  "'Security')] | /soap12:Envelope/soap12:Header/*[not(local-name()=" +
  "'Security')]";
const BODY = EXPRESSIONS[1];
const BODY_CONTENT = EXPRESSIONS[0];
const SIGNATURE = '/soap11:Envelope/soap11:Header/wsse:Security/ds:Signature' +
  ' | /soap12:Envelope/soap12:Header/wsse:Security/ds:Signature';

// The requests: `{ name, xml, signed }`, each with no word of what it is
// held to.
function requests(bench, keys) {
  const { crypto } = bench;
  const out = [];
  const add = function (name, xml, signed) {
    out.push({ name: name, xml: xml, signed: signed || '' });
  };
  const plain = request();
  const secured = request({ security: STAMP + token(keys.alice.cert,
                                                    'x509') });
  const LIFETIME = /<wst:Lifetime>.*?<\/wst:Lifetime>/.exec(plain)[0];
  const APPLIES = /<wsp:AppliesTo.*?<\/wsp:AppliesTo>/.exec(plain)[0];
  add('clear', plain);
  add('clear, SOAP 1.1', request({ soap: 0 }));
  add('clear, no AppliesTo', request({ address: null }));
  add('clear, another application', request({ address: 'https://b.example' }));
  add('clear, nobody\'s AppliesTo', request({ address: 'urn:nobody' }));
  [0, 1].forEach(function (soap) {
    ['realm', 'own', 'other', 'curve', 'stranger'].forEach(function (to) {
      const xml = request({ soap: soap });
      const name = ', SOAP 1.' + (soap + 1) + ', to ' + to;
      add('the Body\'s content' + name,
          bench.sealed(xml, [BODY_CONTENT], to));
      add('the header blocks' + name, bench.sealed(xml, [HEADER_BLOCKS], to));
      add('one inside another' + name,
          bench.sealed(xml, [BODY_CONTENT, '//wst:Lifetime'], to));
    });
  });
  ['aes128-gcm', 'aes256-cbc', 'aes192-cbc'].forEach(function (cipher) {
    ['rsa-oaep', 'rsa-oaep-mgf1p', 'rsa-1_5'].forEach(function (transport) {
      add(cipher + ' by ' + transport, bench.sealed(plain, [BODY_CONTENT],
        'realm', { encryptionAlgorithm: cipher,
                   keyTransportAlgorithm: transport }));
    });
  });
  ['realm', 'own', 'curve', 'stranger'].forEach(function (to) {
    add('the key in the ciphertext, to ' + to,
        bench.inline(plain, LIFETIME, to));
    add('the AppliesTo encrypted, to ' + to,
        bench.inline(plain, APPLIES, to));
  });
  add('to the realm and to the application', bench.inline(
    bench.inline(plain, LIFETIME, 'realm'), HEADERS.slice(0,
      HEADERS.indexOf('<wsa:To')), 'own'));
  add('to two applications', bench.inline(
    bench.inline(plain, LIFETIME, 'other'), APPLIES, 'own'));
  // What a ciphertext holds.
  [['two elements', LIFETIME + '<a/>'], ['text', 'words'],
   ['an element and text', LIFETIME + 'words'],
   ['an element and white space', ' \n' + LIFETIME + '\t'],
   ['an element and a comment', LIFETIME + '<!-- c -->'],
   ['what is not XML', '<a><b></a>'], ['an unbound prefix', '<nope:a/>'],
   ['one end tag too many', '<a/></b><c/>']]
    .forEach(function (one) {
      ['Element', 'Content', 'Other'].forEach(function (type) {
        let xml;
        try {
          xml = bench.inline(plain, LIFETIME, 'realm', type, one[1]);
        } catch (e) {
          throw new Error(one[0] + ': ' + ((e && e.message) || e));
        }
        add(one[0] + ', as ' + type, xml);
      });
    });
  const nest = function (levels) {
    let piece = '<wst:Extra xmlns:wst="' + WST + '">x</wst:Extra>';
    for (let i = 0; i < levels; i++) {
      piece = crypto.encryptElement(piece, keys.realm.cert,
        { bare: true, algorithm: 'aes128-gcm', keyTransport: 'rsa-oaep' });
    }
    return request({ inner: piece });
  };
  [2, 7, 8, 9].forEach(function (levels) {
    add(levels + ' deep', nest(levels));
  });
  const one = crypto.encryptElement('<x/>', keys.realm.cert,
    { bare: true, algorithm: 'aes128-gcm', keyTransport: 'rsa-oaep' });
  [64, 65].forEach(function (n) {
    add(n + ' ciphertexts', request({ inner: one.repeat(n) }));
  });
  const body = bench.sealed(plain, [BODY_CONTENT], 'own');
  add('altered', body.replace(/(<xenc:EncryptedData.*<xenc:CipherValue>)(.)/,
    function (all, before, first) {
      return before + (first === 'A' ? 'B' : 'A');
    }));
  add('a type that is neither', body.replace('xmlenc#Element"',
                                             'xmlenc#Other"'));
  // THE RECIPIENT, in every form a key names one.
  const cert = b64(keys.own.cert);
  const x509 = new nodeCrypto.X509Certificate(keys.own.cert);
  const facts = crypto.certificateFacts(keys.own.cert);
  const IDENTIFIER = new RegExp('<wsse:SecurityTokenReference>' +
    '<wsse:KeyIdentifier.*?</wsse:SecurityTokenReference>');
  if (!IDENTIFIER.test(body)) {
    throw new Error('the sealed request names no recipient');
  }
  const wss = function (type, encoding, value) {
    return '<wsse:SecurityTokenReference><wsse:KeyIdentifier ValueType="' +
      'urn:x#' + type + '" EncodingType="urn:x#' + encoding + '">' + value +
      '</wsse:KeyIdentifier></wsse:SecurityTokenReference>';
  };
  const data = function (inner) {
    return '<ds:X509Data xmlns:ds="' + DS + '">' + inner + '</ds:X509Data>';
  };
  const sha1 = crypto.wssThumbprintSha1(keys.own.cert);
  const serial = BigInt('0x' + x509.serialNumber);
  const issuer = function (name, number) {
    return data('<ds:X509IssuerSerial><ds:X509IssuerName>' + name +
      '</ds:X509IssuerName><ds:X509SerialNumber>' + number +
      '</ds:X509SerialNumber></ds:X509IssuerSerial>');
  };
  const spki = x509.publicKey.export({ type: 'spki', format: 'der' })
    .toString('base64');
  [['none', ''], ['a thumbprint', wss('ThumbprintSHA1', 'Base64Binary',
                                      sha1)],
   ['a thumbprint in hexadecimal', wss('ThumbprintSHA1', 'HexBinary',
     Buffer.from(sha1, 'base64').toString('hex').toUpperCase())],
   ['a thumbprint of another type', wss('Other', 'Base64Binary', sha1)],
   ['an empty identifier', wss('ThumbprintSHA1', 'Base64Binary', '')],
   ['a key identifier', wss('X509SubjectKeyIdentifier', 'Base64Binary',
     Buffer.from(facts.ski, 'hex').toString('base64'))],
   ['the certificate', data('<ds:X509Certificate>\n ' + cert.slice(0, 64) +
     '\n' + cert.slice(64) + '</ds:X509Certificate>')],
   ['an X509SKI', data('<ds:X509SKI>' + Buffer.from(facts.ski, 'hex')
     .toString('base64') + '</ds:X509SKI>')],
   ['an issuer and serial', issuer('CN=own,O=Vectors', serial)],
   ['an issuer the other way round', issuer('O=Vectors, CN=own', serial)],
   ['a serial with zeros', issuer('O=Vectors,CN=own', ' 000' + serial + ' ')],
   ['a serial in hexadecimal', issuer('O=Vectors,CN=own', x509.serialNumber)],
   ['another serial', issuer('O=Vectors,CN=own', serial + 1n)],
   ['no issuer', issuer('', serial)],
   ['the key itself', '<d:DEREncodedKeyValue xmlns:d="http://www.w3.org/' +
     '2009/xmldsig11#">' + spki + '</d:DEREncodedKeyValue>'],
   ['the originator\'s', '<xenc:OriginatorKeyInfo xmlns:xenc="' + XENC +
     '">' + data('<ds:X509Certificate>' + cert + '</ds:X509Certificate>') +
     '</xenc:OriginatorKeyInfo>'],
   ['another\'s first', data('<ds:X509Certificate>' + b64(keys.other.cert) +
     '</ds:X509Certificate><ds:X509Certificate>' + cert +
     '</ds:X509Certificate>')],
   ['a reference to nothing', '<wsse:SecurityTokenReference><wsse:Reference ' +
     'URI="#gone"/></wsse:SecurityTokenReference>']
  ].forEach(function (form) {
    add('the recipient by ' + form[0], body.replace(IDENTIFIER, function () {
      return form[1];
    }));
  });
  const carried = bench.sealed(request({ security: token(keys.own.cert,
    'recipient') }), [BODY_CONTENT], 'own').replace(IDENTIFIER,
    '<wsse:SecurityTokenReference><wsse:Reference URI="#recipient"/>' +
    '</wsse:SecurityTokenReference>');
  add('the recipient by a token', carried);
  add('the recipient by a token of another type',
      carried.replace(X509V3, 'urn:x#PKCS7'));
  // WHERE THE KEY IS: found by the ciphertext's reference, or by the key's
  // list, and only in a security header.
  add('no reference to the key', body.replace(new RegExp(
    '<ds:KeyInfo[^>]*><wsse:SecurityTokenReference><wsse:Reference URI=' +
    '"#iya-ek-1"/></wsse:SecurityTokenReference></ds:KeyInfo>'), ''));
  add('no list on the key', body.replace(
    /<xenc:ReferenceList.*?<\/xenc:ReferenceList>/, ''));
  add('a list naming another', body.replace('URI="#iya-ed-1"',
                                            'URI="#iya-ed-2"'));
  add('the key outside a security header', body
    .replace(/<wsse:Security[^>]*>/, '<wsa:FaultTo>')
    .replace('</wsse:Security>', '</wsa:FaultTo>'));
  // SIGNED: before the encryption, after it, and with none.
  const every = ['ts', 'body', 'act', 'to'];
  const signed = bench.signed(secured, 'alice', every);
  const bodyOnly = bench.signed(secured, 'alice', ['ts', 'body']);
  const tokenToo = bench.signed(secured, 'alice', ['ts', 'body', 'x509']);
  add('signed', signed, 'arrival');
  add('signed, read as opened', signed, 'opened');
  add('signed, the Body alone', bodyOnly, 'arrival');
  add('signed, its token too', tokenToo, 'arrival');
  add('signed and not accepted', signed);
  add('unsigned and accepted', secured, 'arrival');
  ['realm', 'own'].forEach(function (to) {
    const sealed = bench.sealed(signed, [BODY_CONTENT], to);
    add('signed, then encrypted, to ' + to, sealed, 'opened');
    add('signed, then encrypted, read as it arrived, to ' + to, sealed,
        'arrival');
    add('signed, then all of it encrypted, to ' + to, bench.sealed(signed,
      [BODY_CONTENT, HEADER_BLOCKS, SIGNATURE], to), 'opened');
    const over = bench.sealed(secured, [BODY_CONTENT, HEADER_BLOCKS], to);
    const ids = ['ts', 'body', 'iya-eh-2', 'iya-eh-3'].filter(function (id) {
      return over.indexOf('"' + id + '"') >= 0;
    });
    add('encrypted, then signed, to ' + to,
        bench.signed(over, 'alice', ids), 'arrival');
    add('encrypted, then the ciphertext signed, to ' + to,
        bench.signed(over, 'alice', ['ts', 'iya-ed-1']), 'arrival');
  });
  // WHAT THE SIGNATURE NAMES ITS KEY BY.
  const NAMED = new RegExp('<wsse:SecurityTokenReference[^>]*>' +
    '<wsse:Reference[^>]*#x509".*?</wsse:SecurityTokenReference>');
  const named = function (inner) {
    const full = signed.replace(NAMED, function () {
      return inner;
    });
    if (full === signed) {
      throw new Error('the signature names its key another way');
    }
    return full;
  };
  const alice = new nodeCrypto.X509Certificate(keys.alice.cert);
  add('signed, by a thumbprint', named('<wsse:SecurityTokenReference>' +
    '<wsse:KeyIdentifier ValueType="http://docs.oasis-open.org/wss/oasis-' +
    'wss-soap-message-security-1.1#ThumbprintSHA1" EncodingType="' + BASE64 +
    '">' + crypto.wssThumbprintSha1(keys.alice.cert) +
    '</wsse:KeyIdentifier></wsse:SecurityTokenReference>'), 'arrival');
  add('signed, by its certificate', named(data('<ds:X509Certificate>' +
    b64(keys.alice.cert) + '</ds:X509Certificate>')), 'arrival');
  add('signed, by an issuer and serial', named('<wsse:SecurityTokenReference>' +
    issuer('O=Vectors,CN=alice', BigInt('0x' + alice.serialNumber)) +
    '</wsse:SecurityTokenReference>'), 'arrival');
  // The algorithms a request may name.
  [['the cipher by name', 'EncryptionAlgorithm', 'aes256-gcm'],
   ['the cipher', 'EncryptionAlgorithm',
    'http://www.w3.org/2009/xmlenc11#aes256-gcm'],
   ['another cipher', 'EncryptionAlgorithm', XENC + 'aes128-cbc'],
   ['no cipher', 'EncryptionAlgorithm', ' '],
   ['the transport by name', 'EncryptWith', 'rsa-oaep'],
   ['the transport over SHA-1', 'EncryptWith', XENC + 'rsa-oaep-mgf1p'],
   ['another transport', 'EncryptWith', XENC + 'rsa-1_5']
  ].forEach(function (row) {
    add('asks for ' + row[0], bench.signed(request({ security: STAMP +
      token(keys.alice.cert, 'x509'), inner: '<wst:' + row[1] + '> ' +
      row[2] + '</wst:' + row[1] + '>' }), 'alice', ['ts', 'body']),
      'arrival');
  });
  return out;
}

// What a request is held to and how its answer is protected.
function applicationsOf(keys) {
  const app = function (settings, fields, more) {
    return Object.assign({ settings: settings, fields: fields || {} }, more);
  };
  const on = { acceptEncryptedElements: true };
  const answered = { acceptEncryptedElements: true, encryptResponse: true };
  const content = { wstrustEncryptResponseElements: [BODY_CONTENT] };
  const own = Object.assign({ wstrustEncryptionCertificate:
                                [keys.own.cert] }, content);
  const selects = function (expression) {
    return Object.assign({ wstrustResponseRecipientXPath: [expression] },
                         content);
  };
  return {
    'nothing set': app({}),
    'ciphertext accepted': app(on),
    'ciphertext accepted, a key of its own': app(on, {}, { holds: 'own' }),
    'ciphertext accepted, its key sealed': app(on, {}, { holds: 'own',
                                                         sealed: true }),
    'a map of the Body\'s content': app({}, {
      wstrustEncryptRequestElements: [BODY_CONTENT] }, { holds: 'own' }),
    'a map of the header and the Lifetime': app({}, {
      wstrustEncryptRequestElements: [' ' + HEADER_BLOCKS + ' ', ' ',
                                      '//wst:Lifetime'] }),
    'a map that is no expression': app({}, {
      wstrustEncryptRequestElements: ['//*[1]'] }),
    'encryption required': app({ encryptRequest: true }, {
      wstrustEncryptRequestElements: [BODY_CONTENT] }, { holds: 'own' }),
    'encryption required of the Lifetime': app({ encryptRequest: true,
      acceptEncryptedElements: true }, {
      wstrustEncryptRequestElements: ['//wst:Lifetime'] }, { holds: 'own' }),
    'encryption required of what is not there': app({ encryptRequest: true,
      acceptEncryptedElements: true }, {
      wstrustEncryptRequestElements: ['//wst:Entropy'] }, { holds: 'own' }),
    'encryption required and no map': app({ encryptRequest: true,
      acceptEncryptedElements: true }, {}, { holds: 'own' }),
    'a signature required': app({ acceptEncryptedElements: true,
      signRequest: true }, {}, { holds: 'own' }),
    'the header blocks signed': app({ acceptEncryptedElements: true,
      signRequest: true }, { wstrustSignRequestElements: [HEADER_BLOCKS,
      BODY] }, { holds: 'own' }),
    'the token signed': app({ acceptEncryptedElements: true,
      signRequest: true }, { wstrustSignRequestElements:
      ['//wsse:BinarySecurityToken'] }, { holds: 'own' }),
    'something not there signed': app({ acceptEncryptedElements: true,
      signRequest: true }, { wstrustSignRequestElements: ['//wst:Entropy'] }),
    'answers encrypted to a certificate': app(answered, own,
                                              { holds: 'own' }),
    'answers encrypted to a certificate on one line': app(Object.assign({
      recipientIgnoresKeyUsage: true }, answered), Object.assign({}, content,
      { wstrustEncryptionCertificate: [keys.curve.cert.replace(/\s/g, ' ')]
      })),
    'answers encrypted to the signer': app(answered, content),
    'answers encrypted, and no map': app(answered, { },
                                         { holds: 'own' }),
    'answers encrypted to what is not a certificate': app(answered,
      Object.assign({}, content, { wstrustEncryptionCertificate: ['AAAA'] })),
    'answers encrypted to the token': app(answered,
      selects('//wsse:BinarySecurityToken'), { holds: 'own' }),
    'answers encrypted to the signature\'s certificate': app(answered,
      selects('//ds:X509Certificate')),
    'answers encrypted to no certificate': app(answered,
      selects('//wst:Lifetime')),
    'answers encrypted to nothing': app(answered, selects('//wst:Entropy')),
    'answers encrypted to no expression': app(answered, selects('nothing')),
    'answers signed': app({ acceptEncryptedElements: true,
                            signResponse: true }, {}, { holds: 'own' })
  };
}

function exchange(at, bench, c, keys) {
  const { WsEncryption } = bench;
  const WsIntegrity = at('ws-trust/ws_integrity');
  const asked = [];
  bench.stage.set(c, keys, asked);
  try {
    const node = {};
    if (c.xml) {
      const doc = bench.parse(c.xml);
      node.ciphertext = WsEncryption.hasCiphertext(doc);
      node.before = WsEncryption.decryptsBeforeVerifying(doc);
      if (node.ciphertext) {
        const copy = WsEncryption.openedCopyOrWhy(doc);
        node.copy = copy.copy ? { ok: true, xml: bench.text(copy.copy) }
          : outcome(copy.refused);
      }
      if (c.signed) {
        WsEncryption.markSigned(doc, c.signed === 'opened');
      }
      let consulted = 0;
      const opened = WsEncryption.openRequest(doc, function () {
        consulted += 1;
        return null;
      });
      node.consulted = consulted;
      node.open = outcome(opened, function () {
        return bench.text(doc);
      });
      if (!opened.ok) {
        return node;
      }
      node.application = WsEncryption.applicationId(doc);
      node.hold = outcome(WsIntegrity.holdRequest(doc, !!c.signed));
      node.algorithms = outcome(WsEncryption.beyondPolicy(doc,
        node.application));
      node.protect = outcome(WsIntegrity.protect(c.answer, doc,
        node.application), function (got) {
          return got.xml;
        });
      node.asked = asked;
    }
    return node;
  } finally {
    bench.stage.restore();
  }
}

// AN ANSWER, in every combination of what protects it.
function answers(keys) {
  const out = [];
  const add = function (name, settings, fields, more) {
    out.push(Object.assign({ name: 'answer: ' + name, settings: settings,
                             fields: fields }, more));
  };
  const cert = { wstrustEncryptionCertificate: [keys.own.cert] };
  [0, 1].forEach(function (soap) {
    [[BODY_CONTENT], [HEADER_BLOCKS, '//saml:Assertion'],
     ['//saml:Issuer', '//saml:Assertion', BODY_CONTENT],
     ['//wsu:Created', '//saml:AttributeValue']].forEach(function (map, m) {
      ['sign-then-encrypt', 'encrypt-then-sign'].forEach(function (order) {
        [false, true].forEach(function (also) {
          ['own', 'curve'].forEach(function (to) {
            add(['SOAP 1.' + (soap + 1), 'map ' + m, order, also, to]
              .join(', '), { signResponse: true, encryptResponse: true,
              responseProtectionOrder: order, encryptSignature: also },
              { wstrustEncryptResponseElements: map,
                wstrustSignResponseElements: m % 2 ? [HEADER_BLOCKS, BODY]
                  : [],
                wstrustEncryptionCertificate: [keys[to].cert] },
              { soap: soap, opens: to });
          });
        });
      });
    });
    [[], [BODY], [HEADER_BLOCKS, BODY, '//saml:Assertion', '//saml:*'],
     ['//*[@ID]', '//*[@ID]', '//wst:Lifetime'], ['//wsse:Security'],
     ['//wst:Entropy'], ['//*[1]'],
     ["//*[local-name()='Issuer' or @a]"]].forEach(function (map) {
      add('signed, ' + map.join(' + '), { signResponse: true },
          { wstrustSignResponseElements: map }, { soap: soap });
    });
  });
  ['aes128-gcm', 'aes256-cbc', '', 'nonsense'].forEach(function (cipher) {
    ['rsa-oaep', 'rsa-oaep-mgf1p', 'rsa-1_5', ''].forEach(
      function (transport) {
        [false, true].forEach(function (strict) {
          add([cipher, transport, strict].join(', '),
              { encryptResponse: true, encryptionAlgorithm: cipher,
                keyTransportAlgorithm: transport },
              Object.assign({ wstrustEncryptResponseElements:
                                ['//saml:Assertion'] }, cert),
              { strict: strict, opens: 'own' });
        });
      });
  });
  add('refused by the certificate check', { encryptResponse: true },
      Object.assign({ wstrustEncryptResponseElements: [BODY_CONTENT] }, cert),
      { refuses: 'it has expired' });
  add('matching nothing', { encryptResponse: true },
      Object.assign({ wstrustEncryptResponseElements: ['//wst:Entropy'] },
                    cert));
  add('by no expression', { encryptResponse: true },
      Object.assign({ wstrustEncryptResponseElements: ['//*[1]'] }, cert));
  add('its security header signed', { signResponse: true,
      encryptResponse: true, responseProtectionOrder: 'encrypt-then-sign' },
      Object.assign({ wstrustEncryptResponseElements: [BODY_CONTENT],
                      wstrustSignResponseElements: ['//wsse:Security'] },
                    cert));
  add('signed with no certificate', { signResponse: true }, {},
      { uncertified: true });
  return out;
}

// THE THREE ACTS of an application's page.
async function actVectors(at, keys) {
  const WsDecryptionKey = at('ws-trust/ws_decryption_key');
  const applications = at('common/applications');
  const audit = at('common/audit');
  const pki = at('common/pki');
  const crypto = at('common/crypto');
  const errorCodes = at('common/error_codes');
  const stage = new Stage(at);
  const cases = [];
  const run = async function (c, act) {
    const written = [];
    const audited = [];
    stage.replace(applications, 'get', function (id) {
      return c.known !== false && id.toLowerCase() === 'app'
        ? { identifier: 'app', fields: {} } : null;
    });
    stage.replace(applications, 'setWstrustDecryptionKey',
      function (id, pair, options) {
        written.push({ application: id, actor: options.actor, pair: pair });
        return c.refusal ? errorCodes.mark({ ok: false,
          errors: [c.refusal[1]] }, c.refusal[0]) : { ok: true };
      });
    stage.replace(applications, 'wstrustDecryptionKeyFacts', function () {
      return { held: c.held !== false };
    });
    stage.replace(applications, 'forDecryptionKey', function (handle) {
      return c.holder && crypto.wssCertificateHandles(keys.own.cert)
        .indexOf(handle) >= 0 ? c.holder : '';
    });
    stage.replace(audit, 'audit', function (row) {
      audited.push({ action: row.action, actor: row.actor,
                     target: row.target, summary: row.summary,
                     detail: row.detail });
    });
    stage.replace(pki, 'issueEncryptionKeyPair', async function (realm, o) {
      written.push({ asked: o });
      return c.unissued ? { ok: false, errors: c.unissued }
        : { ok: true, issued: { certificatePem: keys.own.cert,
            chainPem: [keys.realm.cert], privateKeyPem: keys.own.key,
            serialHex: '0a1b', keyAlg: o.keyAlg, subject: 'CN=app-encrypt',
            notAfter: '2027-12-22T00:00:00.000Z' } };
    });
    try {
      const got = await act();
      cases.push(Object.assign({ written: written, audited: audited,
        answer: got.ok ? { ok: true, message: got.message,
                           application: got.application }
          : { ok: false, code: errorCodes.codeOf(got),
              errors: got.errors } }, c));
    } finally {
      stage.restore();
    }
  };
  const ctx = [{ actor: 'admin', via: 'api' }, {}];
  for (const one of [{}, { known: false }, { unissued: ['No.', 'Never.'] },
                     { refusal: ['STS-REG-0371', 'It is not sealed.'] }]) {
    for (const body of [{}, { keyAlg: ' ec-p384 ', days: 30.5 },
                        { days: 0 }]) {
      const c = Object.assign({ act: 'issue', body: body, ctx: ctx[0] }, one);
      await run(c, function () {
        return WsDecryptionKey.issue('APP', c.body, c.ctx);
      });
    }
  }
  const bodies = [['own', 'own'], ['curve', 'curve'], ['own', 'other'],
                  ['own', null], [null, 'own'], ['curve', 'own']];
  for (const one of [{}, { known: false }, { holder: 'another' },
                     { holder: 'app' },
                     { refusal: ['STS-REG-0372', 'The directory.'] }]) {
    for (const pair of bodies) {
      const c = Object.assign({ act: 'upload', ctx: ctx[1], body: {
        certificate: pair[0] ? keys[pair[0]].cert : 'words',
        privateKey: pair[1] ? keys[pair[1]].key : 'words' } }, one);
      c.facts = pair[0] ? WsDecryptionKey.summary(keys[pair[0]].cert) : {};
      await run(c, function () {
        return WsDecryptionKey.upload('APP', c.body, c.ctx);
      });
    }
  }
  for (const one of [{}, { known: false }, { held: false },
                     { refusal: ['STS-REG-0372', 'The directory.'] }]) {
    const c = Object.assign({ act: 'remove', ctx: ctx[0] }, one);
    await run(c, function () {
      return WsDecryptionKey.remove('APP', c.ctx);
    });
  }
  return cases;
}

async function build(at) {
  const keys = {};
  for (const name of ['realm', 'own', 'other', 'stranger', 'alice']) {
    keys[name] = await certified(at, name);
  }
  keys.curve = await certified(at, 'curve', 'P-256');
  const stage = new Stage(at);
  stage.crypto = at('common/crypto');
  const bench = new Bench(at, stage, keys);
  const other = { address: 'https://b.example', holds: 'other', settings:
    { acceptEncryptedElements: true }, fields: {} };
  const curve = { address: 'https://c.example', holds: 'curve', settings:
    { acceptEncryptedElements: true }, fields: {} };
  const held = applicationsOf(keys);
  const exchanges = [];
  const add = function (c) {
    c.node = exchange(at, bench, c, keys);
    exchanges.push(c);
  };
  const made = requests(bench, keys);
  made.forEach(function (one) {
    Object.keys(held).forEach(function (id) {
      add({ name: one.name + ' / ' + id, xml: one.xml, signed: one.signed,
            apps: { app: Object.assign({ address: APP }, held[id]),
                    b: other, c: curve },
            service: { acceptEncryptedElements: /AppliesTo/.test(one.name) },
            answer: response(1) });
    });
    ['ciphertext accepted', 'encryption required'].forEach(function (id) {
      add({ name: one.name + ' / strict, ' + id, xml: one.xml, strict: true,
            signed: one.signed, realm: ['stranger', 'realm'], service: {},
            apps: { app: Object.assign({ address: APP }, held[id]) },
            answer: response(0) });
    });
  });
  const clear = request();
  answers(keys).forEach(function (one) {
    add({ name: one.name, xml: clear, signed: '', strict: one.strict,
          refuses: one.refuses, uncertified: one.uncertified,
          opens: one.opens, service: {},
          apps: { app: { address: APP, settings: one.settings,
                         fields: one.fields } },
          answer: response(one.soap === undefined ? 1 : one.soap) });
  });
  return { now: NOW, keys: keys,
           xpath: xpathVectors(bench.WsEncryption, bench.parse),
           exchanges: exchanges, acts: await actVectors(at, keys) };
}

module.exports = { build: build, certified: certified, request: request,
                   token: token, b64: b64, Stage: Stage, Bench: Bench,
                   NOW: NOW, STAMP: STAMP, HEADERS: HEADERS, WST: WST,
                   WSSE: WSSE, WSU: WSU, APP: APP, BODY: BODY,
                   BODY_CONTENT: BODY_CONTENT };
