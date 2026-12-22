// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/wstrust-credential-vectors.js
//
// ---------------------------------------------------------------------------
// WHO A WS-TRUST REQUESTER IS, AS NODE DECIDES IT (#444, phase 7, the
// `ws-trust` slice): the `credentials` member of `wstrust-node.json`, read
// by `rust/crates/sts-ws-trust/tests/verification_vectors.rs`.
//
//   keys     the key pairs the requests are signed with;
//   world    the people, applications, passwords, certificates and tickets
//            every case is asked of;
//   cases    a request, what the connection and the stores answer, and what
//            Node made of it: the signature's reading, then the requester,
//            what was spent and which refused attempt was recorded.
//
// The signatures, the assertions and the JWTs are real; the directory, the
// passwords, the certificate gate, the Kerberos acceptor and the one-time
// history are stood in for, by the world. A builder is a tool, not service
// code, and logs nothing.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');
const P = require('./wstrust-protection-vectors.js');

const ISSUER = 'https://sts.example';
const BASE = 'https://sts.example';
const SAML2 = 'urn:oasis:names:tc:SAML:2.0:assertion';
const SAML1 = 'urn:oasis:names:tc:SAML:1.0:assertion';
const KRB = 'http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-' +
  'profile-1.1#';
const HMAC = 'http://www.w3.org/2001/04/xmldsig-more#hmac-sha256';
const JWT = 'urn:ietf:params:oauth:token-type:jwt';
const NOW_S = Math.floor(P.NOW / 1000);

const ticketText = function (name) {
  return Buffer.from('ticket ' + name).toString('base64');
};

// Everything a case is asked of, but for what it says itself.
function worldOf(keys) {
  const session = Buffer.from('0123456789abcdef0123456789abcdef');
  const ticket = function (more) {
    return Object.assign({ ok: true, name: 'alice', components: ['alice'],
      realm: 'STS.EXAMPLE', isService: false, ownRealm: true, amr: ['pwd'],
      method: 'a method', shape: 'none', transited: [],
      key: session.toString('base64') }, more);
  };
  const holder = function (username, kind, stored) {
    return { ok: true, username: username, kind: kind, stored: stored,
             issuedHere: !stored, dn: 'uid=' + username + ',ou=x',
             serialHex: '0a1b', authority: { ca: 'tls-client' } };
  };
  const service = 'HTTP/svc.example@STS.EXAMPLE';
  return {
    issuer: ISSUER, endpoint: BASE + '/sts',
    people: { alice: 'urn:uuid:a', bob: 'urn:uuid:b', carol: 'urn:uuid:c',
              dave: 'urn:uuid:d', erin: 'urn:uuid:e', mid2: 'urn:uuid:m' },
    disabled: ['carol'],
    passwords: { alice: { password: 'pw a' }, bob: { password: 'pw' },
                 carol: { password: 'pw' },
                 dave: { password: 'pw', factor: true },
                 erin: { password: 'pw', blocked: true },
                 mid2: { password: 'pw', app: 'my "laptop"' } },
    applications: {
      mid: { clientId: 'mid-client', secrets: ['s one', 's two'],
             addresses: ['https://mid.example/', 'urn:mid'] },
      mid2: { clientId: 'c2', secrets: ['x'], addresses: [] },
      alice: { clientId: 'ca', secrets: [], addresses: ['urn:alice-app'] },
      [service]: { clientId: 'svc', secrets: ['k'],
                   addresses: ['https://svc.example/'] }
    },
    // By the key whose certificate it is.
    holders: {
      alice: holder('alice', 'person', false),
      own: holder('mid', 'application', false),
      other: holder('bob', 'person', true),
      curve: holder('carol', 'person', false)
    },
    // The names written in the certificates nobody holds.
    stated: { stranger: { name: 'stranger', isClient: false } },
    tickets: {
      alice: ticket({}),
      carol: ticket({ name: 'carol', components: ['carol'] }),
      service: ticket({ name: service, isService: true, amr: [],
                        components: ['HTTP', 'svc.example'] }),
      unknown: ticket({ name: 'HTTP/x@STS.EXAMPLE', isService: true,
                        components: ['HTTP', 'x'] }),
      partner: ticket({ name: 'bob@PARTNER.TEST', realm: 'PARTNER.TEST',
                        ownRealm: false, components: ['bob'],
                        amr: ['pwd', 'otp'] }),
      refused: { ok: false, reason: 'The Kerberos token was refused: a & b.' }
    },
    service: service, certs: Object.keys(keys)
  };
}

// The stores and gates of a world and a case, in Node's place.
class World {
  constructor(at, stage, keys, world) {
    this.at = at;
    this.stage = stage;
    this.keys = keys;
    this.world = world;
    this.WsTrust = at('ws-trust/wstrust').WsTrust;
    this.crypto = at('common/crypto');
    this.helpers = at('common/helpers');
    this.krb = at('kerberos/krb5_tokens');
    this.byToken = {};
    Object.keys(world.tickets).forEach((name) => {
      const text = ticketText(name);
      const one = world.tickets[name];
      this.byToken[text] = Object.assign({}, one, one.ok ? {
        keyIdentifier: this.krb.keyIdentifierOf(Buffer.from(text, 'base64')),
        sessionKey: { key: Buffer.from(one.key, 'base64') } }
        : { errorCode: 'STS-KRB-0250' });
    });
  }

  keyOf(certificate) {
    const der = P.b64(Buffer.isBuffer(certificate)
      ? certificate.toString('base64') : String(certificate));
    return Object.keys(this.keys).filter((name) => {
      return P.b64(this.keys[name].cert) === der;
    })[0] || '';
  }

  application(id) {
    const one = this.world.applications[id];
    return one ? { identifier: id, fields: Object.assign({
      oauthClientId: one.clientId }, one.fields) } : null;
  }

  // The register of applications, as WsTrust reads it.
  applications() {
    const all = this.world.applications;
    const by = (test) => {
      const id = Object.keys(all).filter(test)[0];
      return id === undefined ? null : this.application(id);
    };
    return {
      get: (id) => this.application(id),
      forClientId: (id) => by((one) => all[one].clientId === id),
      forAppliesTo: (address) => by((one) => {
        return all[one].addresses.indexOf(address) >= 0;
      }),
      clientConfigOf: (clientId) => {
        const id = Object.keys(all).filter((one) => {
          return all[one].clientId === clientId;
        })[0];
        return { client_secrets: all[id].secrets.map(function (secret, i) {
          return { secret: secret, expiresAt: i ? NOW_S + 60 : 0 };
        }).concat([{ secret: 'stale', expiresAt: NOW_S }]) };
      },
      kerberosServiceOf: () => null,
      seen: () => null
    };
  }

  identity(certificate) {
    const name = this.keyOf(certificate);
    const leaf = Buffer.from(P.b64(this.keys[name].cert), 'base64');
    const held = this.world.holders[name];
    return held ? Object.assign({ leaf: leaf }, held)
      : { ok: false, error: this.c.unheld || 'NOT_STORED', leaf: leaf,
          why: 'nobody holds it' };
  }

  // One case's service: a WsTrust, and the modules it reaches by name.
  open(c, seen) {
    this.c = c;
    const real = this.WsTrust.defaultDeps();
    const people = this.world.people;
    const stage = this.stage;
    stage.set({ service: { acceptEncryptedElements: true,
      encryptionAlgorithm: 'aes256-gcm', keyTransportAlgorithm: 'rsa-oaep' },
    apps: c.protected, realm: c.realm }, this.keys, []);
    const helpers = this.helpers;
    const verifies = function () {
      return !c.development;
    };
    stage.replace(this.at('common/mode'), 'verifiesCredentials', verifies);
    stage.replace(helpers, 'nameForSubject', function (sub) {
      return Object.keys(people).filter(function (name) {
        return people[name] === sub;
      })[0] || '';
    });
    stage.replace(helpers, 'verifyOwnXml', (xml, opts) => {
      const got = this.crypto.verifyXmlSignature(xml, Object.assign({}, opts,
        { certPem: this.keys.realm.cert, rfcRsaFloor: true }));
      seen.assertions.push({ xml: xml, ok: !!got.ok, why: got.why || '' });
      return got;
    });
    stage.replace(helpers, 'verifyOwnJws', (jwt) => {
      try {
        const claims = this.crypto.verifyJws(jwt, this.keys.realm.cert,
          { algorithms: ['RS256'], rfcRsaFloor: true });
        seen.jwts.push({ jwt: jwt, claims: claims });
        return claims;
      } catch (e) {
        seen.jwts.push({ jwt: jwt, why: e.message });
        throw e;
      }
    });
    const websecurity = this.at('common/websecurity');
    const passwords = this.world.passwords;
    stage.replace(websecurity, 'doorBlocked', function (door, ip, user) {
      return !!(passwords[user] && passwords[user].blocked);
    });
    stage.replace(websecurity, 'doorFailed', function () {
      return undefined;
    });
    stage.replace(websecurity, 'doorSucceeded', function () {
      return undefined;
    });
    const trust = this.at('common/certificate_trust');
    stage.replace(trust, 'applies', function () {
      return !!c.paranoid;
    });
    stage.replace(trust, 'pinnedSync', function (id, der, options) {
      return c.paranoid === 'all' || !options.named
        ? { ok: false, code: 'STS-PKI-0188', why: 'its path is unknown' }
        : { ok: true };
    });
    const status = this.at('common/revocation_status');
    const revocation = function () {
      return c.revoked === undefined ? { refused: false }
        : { refused: true, why: c.revoked };
    };
    stage.replace(status, 'localVerdictFor', revocation);
    stage.replace(status, 'registeredVerdictFor', async function () {
      return revocation();
    });
    stage.replace(this.at('common/used_assertions'), 'claim',
                  async function (claim) {
        seen.spent.push({ format: claim.format, use: claim.use,
          issuer: claim.issuer, identifier: claim.identifier,
          expiresAt: claim.expiresAt, subject: claim.subject });
        return c.history ? { ok: false, reason: c.history } : { ok: true };
      });
    stage.replace(this.krb, 'settingOn', function () {
      return !c.kerberosOff;
    });
    stage.replace(this.krb, 'accept', async (text, type, options) => {
      seen.accepted.push({ token: text, type: type, via: options.via });
      return this.byToken[text];
    });
    const gate = c.gate;
    return new this.WsTrust(Object.assign({}, real, {
      mode: Object.assign({}, real.mode, { verifiesCredentials: verifies }),
      config: Object.assign({}, real.config, { value: function (key) {
        return key === 'oauth2.clockSkewS' ? 60
          : key === 'wstrust.acceptClientCertificate' ? true
            : real.config.value(key);
      } }),
      credentials: Object.assign({}, real.credentials, {
        accountDisabled: (name) => this.world.disabled.indexOf(name) >= 0,
        verify: function (user, pass) {
          const held = passwords[user];
          if (pass === 'invalid' ||
              (verifies() && (!held || held.password !== pass))) {
            return { ok: false, reason: 'bad', detail: '' };
          }
          if (verifies() && held.factor) {
            return { ok: false, reason: 'second-factor-required',
                     detail: '' };
          }
          return held && held.app ? { ok: true, reason: 'app-password',
            appPassword: { name: held.app } } : { ok: true };
        } }),
      applications: this.applications(),
      hasSubjectResolver: function () {
        return !c.noDirectory;
      },
      subjectForName: function (name) {
        return (!c.noDirectory && people[name]) || '';
      },
      stats: Object.assign({}, real.stats, {
        recordAuthentication: function (row) {
          seen.recorded.push(row);
        },
        recordRefusedAuthentication: function (row) {
          seen.recorded.push(Object.assign({ refused: true }, row));
        } }),
      loadTlsClientCertificates: () => {
        return {
          checkSocket: function () {
            return gate.answer;
          },
          stillHeld: function () {
            return !gate.gone;
          },
          signingIdentityOf: (certificate) => this.identity(certificate),
          signingCertificateFor: () => {
            return c.issued ? P.b64(this.keys[c.issued].cert) : '';
          }
        };
      }
    }));
  }

  close() {
    this.stage.restore();
  }
}

function summary(w, got) {
  if (!got) {
    return null;
  }
  return got.ok ? { ok: true, subject: got.subject, kind: got.kind,
      isClient: !!got.isClient, method: got.method, note: got.note,
      tokenId: String(got.tokenId || ''), issuer: String(got.issuer || ''),
      serial: String(got.certificateSerial || ''), amr: w.amrOf(got) }
    : { ok: false, code: got.errorCode, reason: got.reason,
        fault: got.trustFault || 'FailedAuthentication' };
}

const same = function (xml) {
  return xml;
};

// The messages, each `{ name, xml }`, and what a case of it says.
function messages(W, bench, keys) {
  const out = [];
  const add = function (name, xml, more) {
    out.push(Object.assign({ name: name, xml: xml }, more));
  };
  const crypto = W.crypto;
  const ut = function (user, pass) {
    return '<wsse:UsernameToken><wsse:Username>' + user +
      '</wsse:Username><wsse:Password>' + pass +
      '</wsse:Password></wsse:UsernameToken>';
  };
  const bst = function (type, text) {
    return '<wsse:BinarySecurityToken ValueType="' + type + '">' + text +
      '</wsse:BinarySecurityToken>';
  };
  const saml = function (o) {
    const s = Object.assign({ name: 'alice', id: '_s1', by: 'realm',
      from: '2026-12-22T10:00:00Z', to: '2026-12-22T11:00:00Z',
      audiences: [ISSUER], more: '' }, o);
    const xml = '<saml:Assertion xmlns:saml="' + SAML2 + '" ID="' + s.id +
      '" Version="2.0"><saml:Issuer>' + ISSUER + '</saml:Issuer>' +
      (s.name === null ? '' : '<saml:Subject><saml:NameID>' + s.name +
        '</saml:NameID></saml:Subject>') + '<saml:Conditions' +
      (s.from ? ' NotBefore="' + s.from + '"' : '') +
      (s.to ? ' NotOnOrAfter="' + s.to + '"' : '') + '>' +
      '<saml:AudienceRestriction>' + s.audiences.map(function (one) {
        return '<saml:Audience>' + one + '</saml:Audience>';
      }).join('') + '</saml:AudienceRestriction></saml:Conditions>' +
      s.more + '</saml:Assertion>';
    return s.by ? crypto.signXml(xml, { privateKeyPem: keys[s.by].key,
      certPem: keys[s.by].cert }) : xml;
  };
  const saml11 = function () {
    return crypto.signXml('<a:Assertion xmlns:a="' + SAML1 +
      '" AssertionID="_11"><a:Conditions><a:AudienceRestrictionCondition>' +
      '<a:Audience>https://mid.example/</a:Audience>' +
      '</a:AudienceRestrictionCondition></a:Conditions><a:Subject>' +
      '<a:NameIdentifier>mid</a:NameIdentifier></a:Subject></a:Assertion>',
    { privateKeyPem: keys.realm.key, certPem: keys.realm.cert,
      placement: 'append' });
  };
  const jwt = function (claims, header, by) {
    return bst(JWT, crypto.signJws(Object.assign({ iss: ISSUER,
      sub: 'urn:uuid:a', aud: ISSUER, iat: NOW_S, exp: NOW_S + 600,
      jti: 'j1' }, claims), keys[by || 'realm'].key,
    { algorithm: 'RS256', header: header }));
  };
  const plain = function (name, security, more) {
    add(name, P.request(Object.assign({ security: security }, more)));
  };

  // --- a UsernameToken ----------------------------------------------------
  [['alice', 'pw a'], ['alice', ' pw a'], ['alice', 'pw a '],
   ['alice', 'wrong'], ['alice', 'invalid'], ['nobody', 'pw'],
   ['carol', 'pw'], ['dave', 'pw'], ['dave', 'wrong'], ['erin', 'pw'],
   ['mid2', 'pw'], ['mid', 's one'], ['mid', 's two'], ['mid', 'stale'],
   ['mid', 'invalid'], ['mid', 'wrong'], ['mid-client', 's one'],
   [' mid ', 's one'], ['ca', 'x'], ['a&lt;b&gt;', 'x'],
   ['ALICE', 'pw a']].forEach(function (one) {
    plain('password of ' + one.join(':'), ut(one[0], one[1]));
  });
  plain('password missing', ut('alice', ''));
  plain('name missing', ut('', 'pw'));
  add('password with no directory', P.request({ security: ut('mid', 'pw') }),
      { noDirectory: true });
  plain('nothing', '');
  plain('nothing, no header', null);

  // --- an assertion -------------------------------------------------------
  const assertions = {
    'good': {}, 'by a stranger': { by: 'stranger' }, 'unsigned': { by: null },
    'expired': { to: '2026-12-22T10:10:00Z' },
    'expired inside the skew': { to: '2026-12-22T10:10:30Z' },
    'expired at the skew': { to: '2026-12-22T10:10:12.345Z' },
    'not yet valid': { from: '2026-12-22T10:13:00Z' },
    'early inside the skew': { from: '2026-12-22T10:12:00Z' },
    'no Conditions dates': { from: '', to: '' },
    'names nobody': { name: null }, 'names white space': { name: ' ' },
    'to the endpoint': { audiences: [BASE + '/sts'] },
    'to somebody else': { audiences: ['urn:x', 'https://mid.example/'] },
    'to nobody': { audiences: [] }, 'to blanks': { audiences: [' ', ''] },
    'to an application of the same name': { audiences: ['urn:alice-app'] },
    'about an application, to it': { name: 'mid', audiences: ['urn:mid'] },
    'about an application, by client id': { name: 'urn:sts:client:mid-client',
      audiences: ['urn:mid'] },
    'about an application, to another': { name: 'mid',
      audiences: ['https://svc.example/'] },
    'about somebody unknown': { name: 'zed' },
    'to a quoted name': { audiences: ['a"b\\c é'] }
  };
  Object.keys(assertions).forEach(function (name) {
    plain('assertion ' + name, saml(assertions[name]));
  });
  plain('assertion of SAML 1.1', saml11());
  plain('assertion altered', saml({}).replace('>alice<', '>bob<'));
  plain('assertion wrapped in an unsigned one', saml({ by: null, id: '_w',
    name: 'bob', more: '<saml:Advice>' + saml({}) + '</saml:Advice>' }));
  plain('assertion in an unsigned one that names nobody', saml({ by: null,
    id: '_w', name: null, more: '<saml:Advice>' + saml({}) +
      '</saml:Advice>' }));
  plain('assertion with a copy of its id', saml({ by: null, name: 'bob',
    more: '<saml:Advice>' + saml({}) + '</saml:Advice>' }));

  // --- a JWT --------------------------------------------------------------
  const tokens = {
    'good': [{}], 'by a stranger': [{}, undefined, 'stranger'],
    'expired': [{ exp: NOW_S - 600 }], 'not yet valid': [{ nbf: NOW_S + 600 }],
    'another issuer': [{ iss: 'https://x' }], 'no issuer': [{ iss: undefined }],
    'issuer null': [{ iss: null }], 'issuer number': [{ iss: 5 }],
    'about nobody': [{ sub: 'urn:uuid:z' }], 'no sub': [{ sub: undefined }],
    'no sub, a name': [{ sub: undefined, name: 'Zed' }],
    'about an application': [{ sub: 'urn:sts:client:mid-client',
                               aud: 'urn:mid' }],
    'about an application, bare': [{ sub: 'mid-client', aud: ['urn:mid'] }],
    'about a prefix alone': [{ sub: 'urn:sts:client:' }],
    'to somebody else': [{ aud: ['urn:mid', 'urn:x'] }],
    'to nobody': [{ aud: undefined }], 'to nothing': [{ aud: '' }],
    'to the endpoint': [{ aud: [BASE + '/sts', 'urn:x'] }],
    'events': [{ events: {} }], 'events null': [{ events: null }],
    'a logout token': [{}, { typ: 'Logout+JWT' }],
    'a refresh token': [{ typ: 'Refresh' }],
    'an access token': [{}, { typ: 'at+jwt' }], 'no jti': [{ jti: undefined }]
  };
  Object.keys(tokens).forEach(function (name) {
    plain('JWT ' + name, jwt.apply(null, tokens[name]));
  });
  ['', 'x', 'a.b.c', 'a.' + Buffer.from('{"sub":"urn:uuid:b"}')
    .toString('base64url'), 'a.' + Buffer.from('[1]').toString('base64') +
    '.'].forEach(function (text) {
    plain('JWT text ' + text, bst(JWT, text));
  });

  // --- a Kerberos token ---------------------------------------------------
  const krb = function (name) {
    return bst(KRB + 'GSS_Kerberosv5_AP_REQ', ticketText(name));
  };
  Object.keys(W.world.tickets).forEach(function (name) {
    plain('ticket ' + name, krb(name));
  });
  add('ticket while they are off', P.request({ security: krb('alice') }),
      { kerberosOff: true });

  // --- the connection -----------------------------------------------------
  const held = function (identity, more) {
    return Object.assign({ answer: { ok: true, identity: identity } }, more);
  };
  const refusedGate = function (error, why) {
    return { answer: { ok: false, error: error, why: why } };
  };
  const gates = {
    'a person': held(W.world.holders.alice),
    'an application': held(W.world.holders.own),
    'a stored one': held(Object.assign({ accepted: true },
                                       W.world.holders.other)),
    'a disabled person': held(W.world.holders.curve),
    'no longer held': held(W.world.holders.own, { gone: true }),
    'an outside one': held({ issuedHere: false }),
    'revoked': held(W.world.holders.alice, { revoked: 'its CRL' }),
    'revoked, no reason': held(W.world.holders.alice, { revoked: '' }),
    'not stored': refusedGate('NOT_STORED', 'no entry stores it'),
    'stored twice': refusedGate('STORED_TWICE', 'two entries store it'),
    'another realm': refusedGate('OTHER_REALM', 'it is another realm\'s')
  };
  Object.keys(gates).forEach(function (name) {
    add('TLS certificate of ' + name, P.request(), { gate: gates[name] });
  });
  add('TLS certificate beside a password', P.request({ security:
    ut('bob', 'pw') }), { gate: gates['a person'] });
  add('TLS certificate beside a wrong password', P.request({ security:
    ut('bob', 'x') }), { gate: gates['a person'] });

  // --- a signature --------------------------------------------------------
  const signed = function (o) {
    const s = Object.assign({ by: 'alice', cert: null, stamp: P.STAMP,
      ids: ['body', 'ts'], soap: 1, beside: '', more: {}, before: same,
      after: same }, o);
    const security = P.token(keys[s.cert || s.by].cert, 'x509') + s.stamp +
      s.beside;
    return s.after(bench.signed(s.before(P.request(Object.assign({
      soap: s.soap, security: security }, s.more))), s.by, s.ids));
  };
  const stamp = function (created, expires) {
    return '<wsu:Timestamp wsu:Id="ts"><wsu:Created>' + created +
      '</wsu:Created><wsu:Expires>' + expires +
      '</wsu:Expires></wsu:Timestamp>';
  };
  const reference = function (inner) {
    return function (xml) {
      const at = /<wsse:Reference [^>]*#x509"[^>]*\/>/;
      if (!at.test(xml)) {
        throw new Error('a signature names no token');
      }
      return xml.replace(at, inner);
    };
  };
  const keyId = '<wsse:KeyIdentifier ValueType="http://docs.oasis-open.org/' +
    'wss/oasis-wss-soap-message-security-1.1#ThumbprintSHA1">' +
    'AAAAAAAAAAAAAAAAAAAAAAAAAAA=</wsse:KeyIdentifier>';
  const inHeader = P.HEADERS + '<wst:RequestSecurityToken xmlns:wst="' +
    P.WST + '"/>';
  const T = '2026-12-22T';
  const signatures = {
    'a person': [{}], 'a person, SOAP 1.1': [{ soap: 0 }],
    'an application': [{ by: 'own' }], 'a stored certificate':
      [{ by: 'other' }],
    'not stored': [{ by: 'stranger' }],
    'stored twice': [{ by: 'stranger' }, { unheld: 'STORED_TWICE' }],
    'nobody\'s': [{ by: 'stranger' }, { unheld: 'NO_HOLDER' }],
    'another key': [{ by: 'stranger', cert: 'alice' }],
    'the Body alone': [{ ids: ['body'] }],
    'the Timestamp alone': [{ ids: ['ts'] }],
    'more than the two': [{ ids: ['body', 'ts', 'to'] }],
    'a request altered': [{ after: function (xml) {
      return xml.replace('T11:00:00Z', 'T12:00:00Z');
    } }],
    'a header altered': [{ after: function (xml) {
      return xml.replace('sts.example/sts', 'sts.example/x');
    } }],
    'a request in the header': [{ more: { headers: inHeader } }],
    'created ahead': [{ stamp: stamp(T + '10:13:00Z', T + '10:20:00Z') }],
    'created inside the skew': [{ stamp: stamp(T + '10:12:12.345Z',
                                               T + '10:20:00Z') }],
    'expired': [{ stamp: stamp(T + '10:00:00Z', T + '10:05:00Z') }],
    'expired inside the skew': [{ stamp: stamp(T + '10:00:00Z',
                                               T + '10:10:13Z') }],
    'a Timestamp unread': [{ stamp: stamp('x', T + '10:20:00Z') }],
    'no Expires': [{ stamp: stamp(T + '10:00:00Z', '') }],
    'revoked': [{}, { revoked: 'its CRL' }],
    'revoked, stored': [{ by: 'other' }, { revoked: '' }],
    'a replay': [{}, { history: 'replay' }],
    'a history that failed': [{}, { history: 'full' }],
    'a disabled person': [{ by: 'other' }, { disabled: 'bob' }],
    'paranoid, issued here': [{}, { paranoid: 'all' }],
    'paranoid, stored': [{ by: 'other' }, { paranoid: 'unnamed' }],
    'paranoid, stored and refused': [{ by: 'other' }, { paranoid: 'all' }],
    'paranoid, nobody\'s': [{ by: 'stranger' }, { paranoid: 'all' }],
    'by a thumbprint': [{ after: reference(keyId) }, { issued: 'alice' }],
    'by a thumbprint of nobody\'s': [{ after: reference(keyId) }],
    'a reference to nothing': [{ after: reference('<wsse:Reference ' +
      'URI="#none"/>') }],
    'beside the same password': [{ beside: ut('alice', 'pw a') }],
    'beside the same name in capitals': [{ beside: ut('ALICE', 'pw a') }],
    'beside another\'s password': [{ beside: ut('bob', 'pw') }],
    'beside a wrong password': [{ beside: ut('alice', 'x') }],
    'beside half a password': [{ beside: ut('alice', '') }],
    'beside an application\'s secret': [{ beside: ut('mid', 's one') }],
    'of an application beside its secret': [{ by: 'own',
      beside: ut('mid-client', 's one') }],
    'beside an assertion': [{ beside: saml({}) }],
    'beside a JWT': [{ beside: jwt({}) }],
    'beside a JWT of another': [{ beside: jwt({ sub: 'urn:uuid:b' }) }],
    'beside a ticket': [{ beside: krb('alice') }]
  };
  Object.keys(signatures).forEach(function (name) {
    add('signature of ' + name, signed(signatures[name][0]),
        signatures[name][1]);
  });
  add('signature beside a TLS certificate', signed({}),
      { gate: gates['an application'] });

  // --- a signature and ciphertext -----------------------------------------
  const seal = function (paths, to) {
    return function (xml) {
      return bench.sealed(xml, paths, to || 'realm');
    };
  };
  const lifetime = ['//wst:Lifetime'];
  const covered = {
    'before the Body was encrypted': [{ after: seal([P.BODY_CONTENT]) }],
    'after the Body was encrypted': [{ before: seal([P.BODY_CONTENT]) }],
    'before, altered inside': [{ after: function (xml) {
      return bench.sealed(xml.replace('T11:00:00Z', 'T12:00:00Z'), lifetime,
                          'realm');
    } }],
    'before, to another\'s key': [{ after: seal([P.BODY_CONTENT],
                                                'stranger') }],
    'after, to another\'s key': [{ before: seal([P.BODY_CONTENT],
                                                'stranger') }],
    'before, revoked': [{ after: seal(lifetime) }, { revoked: 'its CRL' }],
    'before, a replay': [{ after: seal(lifetime) }, { history: 'replay' }],
    'before, expired': [{ stamp: stamp(T + '10:00:00Z', T + '10:05:00Z'),
                          after: seal(lifetime) }],
    'before, a disabled person': [{ by: 'other', after: seal(lifetime) },
                                  { disabled: 'bob' }],
    'after, a replay': [{ before: seal(lifetime) }, { history: 'replay' }],
    'before, with a password': [{ beside: ut('alice', 'pw a'),
                                  after: seal([P.BODY_CONTENT]) }],
    'after, by another key': [{ by: 'stranger', cert: 'alice',
                                before: seal(lifetime) }]
  };
  Object.keys(covered).forEach(function (name) {
    add('signature ' + name, signed(covered[name][0]), covered[name][1]);
  });
  add('ciphertext and a password', seal([P.BODY_CONTENT])(P.request({
    security: ut('alice', 'pw a') })));

  // --- a signature with a ticket's key --------------------------------------
  const xmldsig = W.at('common/crypto_impl/xmldsig');
  const hmac = function (name, o) {
    const s = Object.assign({ key: null, stamp: P.STAMP, reference: 'token',
                              timestamp: true, beside: '', more: {},
                              after: same }, o);
    const text = ticketText(name);
    const key = Buffer.from(s.key || W.world.tickets.alice.key, 'base64');
    const refs = {
      token: '<wsse:Reference URI="#krb" ValueType="' + KRB +
        'GSS_Kerberosv5_AP_REQ"/>',
      id: '<wsse:KeyIdentifier ValueType="' + KRB + 'Kerberosv5APREQSHA1">' +
        W.krb.keyIdentifierOf(Buffer.from(text, 'base64')) +
        '</wsse:KeyIdentifier>',
      absent: '<wsse:KeyIdentifier ValueType="' + KRB +
        'Kerberosv5APREQSHA1">AAAA</wsse:KeyIdentifier>'
    };
    const xml = P.request(Object.assign({ security:
      '<wsse:BinarySecurityToken wsu:Id="krb" ValueType="' + KRB +
      'GSS_Kerberosv5_AP_REQ">' + text + '</wsse:BinarySecurityToken>' +
      s.stamp + s.beside }, s.more));
    return s.after(xmldsig.signWsSecurity(xml, { sigAlg: HMAC,
      signTimestamp: s.timestamp,
      keyInfoXml: '<wsse:SecurityTokenReference xmlns:wsse="' + P.WSSE +
        '">' + refs[s.reference] + '</wsse:SecurityTokenReference>',
      signer: function (octets) {
        return nodeCrypto.createHmac('sha256', key)
          .update(Buffer.from(octets, 'binary')).digest('binary');
      } }));
  };
  const keyed = {
    'alice': ['alice', {}], 'alice, by identifier': ['alice',
                                                     { reference: 'id' }],
    'a service': ['service', {}], 'a partner': ['partner', {}],
    'a disabled person': ['carol', {}], 'a refused ticket': ['refused', {}],
    'another key': ['alice', { key: Buffer.from('x'.repeat(32))
      .toString('base64') }],
    'a ticket not there': ['alice', { reference: 'absent' }],
    'an altered request': ['alice', { after: function (xml) {
      return xml.replace('T11:00:00Z', 'T12:00:00Z');
    } }],
    'expired': ['alice', { stamp: stamp(T + '10:00:00Z', T + '10:05:00Z') }],
    'a request in the header': ['alice', { more: { headers: inHeader } }],
    'no Timestamp signed': ['alice', { timestamp: false }],
    'beside the same password': ['alice', { beside: ut('alice', 'pw a') }],
    'beside another\'s password': ['alice', { beside: ut('bob', 'pw') }]
  };
  Object.keys(keyed).forEach(function (name) {
    add('ticket\'s key of ' + name, hmac.apply(null, keyed[name]));
  });
  add('ticket\'s key while they are off', hmac('alice'),
      { kerberosOff: true });
  return out;
}

async function decide(W, bench, c) {
  const seen = { assertions: [], jwts: [], spent: [], accepted: [],
                 recorded: [] };
  const w = W.open(c, seen);
  const kept = W.world.disabled;
  W.world.disabled = kept.concat(c.disabled ? [c.disabled] : []);
  try {
    const WsEncryption = W.at('ws-trust/ws_encryption');
    const doc = bench.parse(c.xml);
    const req = {};
    await w.prepareMessageSignature(req, doc);
    await w.prepareKerberosAt(req, doc);
    const connection = { signature: req.stsMessageSignature || null,
      kerberos: req.stsKerberosTokens || null,
      socket: c.gate ? { authorized: true, getPeerCertificate: function () {
        return {};
      } } : null,
      revocation: c.gate && c.gate.revoked !== undefined
        ? { refused: true, why: c.gate.revoked } : null };
    const signed = w.signedReading(doc, connection, false);
    const out = { signed: summary(w, signed), requester: null };
    if (!signed || signed.ok) {
      if (signed) {
        connection.acceptedSignature = signed;
        out.overOpened = !!signed.overOpened;
      }
      const view = WsEncryption.hasCiphertext(doc)
        ? WsEncryption.openedCopy(doc) : doc;
      if (view) {
        const got = w.requesterCredential(view, ISSUER, BASE, connection);
        out.requester = summary(w, got);
        if (got && !got.ok) {
          w.recordRefusedRequester(view, got, '');
        }
      }
    }
    // The sentence JSON drops an undefined claim from is the token's own.
    return Object.assign(out, JSON.parse(JSON.stringify(seen)));
  } finally {
    W.world.disabled = kept;
    W.close();
  }
}

async function build(at) {
  const keys = {};
  for (const name of ['realm', 'own', 'other', 'stranger', 'alice']) {
    keys[name] = await P.certified(at, name);
  }
  keys.curve = await P.certified(at, 'curve', 'P-256');
  const stage = new P.Stage(at);
  stage.crypto = at('common/crypto');
  const world = worldOf(keys);
  const W = new World(at, stage, keys, world);
  const bench = new P.Bench(at, stage, keys);
  const cases = [];
  for (const one of messages(W, bench, keys)) {
    for (const development of [false, true]) {
      const c = Object.assign({ development: development }, one);
      c.node = await decide(W, bench, c);
      cases.push(c);
    }
  }
  const identifiers = {};
  Object.keys(world.tickets).forEach(function (name) {
    const text = ticketText(name);
    identifiers[text] = W.krb.keyIdentifierOf(Buffer.from(text, 'base64'));
  });
  return { now: P.NOW, keys: keys, world: world, identifiers: identifiers,
           ticketTexts: Object.fromEntries(Object.keys(world.tickets).map(
             function (name) {
               return [ticketText(name), name];
             })), cases: cases };
}

module.exports = { build: build, World: World, worldOf: worldOf,
                   ticketText: ticketText, ISSUER: ISSUER, BASE: BASE,
                   NOW_S: NOW_S };
