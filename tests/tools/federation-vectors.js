// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/federation-vectors.js
//
// ---------------------------------------------------------------------------
// BILATERAL FEDERATION'S REGISTER AND RULES, AS NODE ANSWERS THEM (#444): the
// vectors `rust/crates/sts-federation/tests/register_vectors.rs` reads, run
// by `crypto-vectors.js` (`federation-node.json`) in a child of its own.
//
//   acts        create(), update() and remove() in order over one register,
//               in both modes: each answer, its code, what was recorded and
//               the entry left behind;
//   records     readiness, the encryption policy and what is derived, over
//               relationships of every protocol, whole and half configured;
//   named       who an application may sign in through, and brokering;
//   links       the link, the names made from a subject, and what an
//               administrator may ask for;
//   maps        what a partner sent, mapped;
//   unmapped    what nothing maps, recorded and merged;
//   decisions   whose session a partner's subject is, under every policy;
//   providers   what is read through a consumer provider;
//   patterns    fedSubjectPattern;
//   uses        the counters;
//   pictures    the register as a graph, and the words of its drawing.
//
// The functions are the real ones over a directory of this file's. A builder
// is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');

const NOW = Date.parse('2026-12-01T12:00:00.000Z');
const RealDate = Date;

// The clock, stopped.
class StoppedDate extends RealDate {
  constructor(...args) {
    if (args.length) {
      super(...args);
    } else {
      super(NOW);
    }
  }

  static now() {
    return NOW;
  }
}

function plain(value) {
  return value === undefined ? null : JSON.parse(JSON.stringify(value));
}

// `ou=federations`, as ldap_server.js answers it.
class Directory {
  constructor(most) {
    this.most = most;
    this.rows = new Map();
    this.people = [];
  }

  allFederations() {
    return Array.from(this.rows.values());
  }

  readFederation(id) {
    return this.rows.get(id) || null;
  }

  writeFederation(id, attributes) {
    if (!this.rows.has(id) && this.rows.size >= this.most) {
      return false;
    }
    this.rows.set(id, { dn: 'cn=' + id + ',ou=federations,dc=v',
                        attributes: plain(attributes) });
    return true;
  }

  deleteFederation(id) {
    return this.rows.delete(id);
  }

  countFederations() {
    return this.rows.size;
  }

  maxFederations() {
    return this.most;
  }

  containerDn() {
    return 'ou=federations,dc=v';
  }

  federationPerson(name) {
    return this.people.filter(function (one) {
      return one.username.toLowerCase() === String(name).toLowerCase();
    })[0] || null;
  }

  peopleByFederationLink(value) {
    return this.people.filter(function (one) {
      return one.links.indexOf(value) >= 0;
    });
  }

  federationLinksThrough(id) {
    const out = [];
    this.people.forEach(function (one) {
      one.links.forEach(function (value) {
        if (value.indexOf(id + ' ') === 0) {
          out.push({ username: one.username, dn: one.dn, value: value });
        }
      });
    });
    return out;
  }

  plannedPersonDn(name) {
    return 'uid=' + name + ',ou=users,dc=v';
  }
}

const ACTS = [
  ['create', {}],
  ['create', { id: 'one', role: 'service-provider', protocol: 'saml2',
               peer: 'https://idp.example' }],
  ['create', { id: 'one', role: 'service-provider', protocol: 'saml2' }],
  ['create', { fedId: 'two', fedRole: 'service-provider',
               fedProtocol: 'oidc', fedPeer: ' https://op.example ',
               fedName: 'Two' }],
  ['create', { id: 'bad id', role: 'x', protocol: 'y' }],
  ['create', { id: '-x', role: 'service-provider', protocol: 'oidc' }],
  ['create', { id: 'x'.repeat(64), role: 'service-provider',
               protocol: 'oidc' }],
  ['create', { id: 'three', role: 'identity-provider', protocol: 'saml2',
               application: 'urn:sp:three' }],
  ['create', { id: 'sig', role: 'service-provider', protocol: 'ssf',
               peer: 'https://tx.example' }],
  ['create', { id: 'sig2', role: 'identity-provider', protocol: 'ssf' }],
  ['create', { id: 'w', role: 'service-provider', protocol: 'wsfed' }],
  ['create', { id: 's11', role: 'service-provider', protocol: 'saml11' }],
  ['create', { id: 'oa', role: 'service-provider', protocol: 'oauth2' }],
  ['create', { id: 'g', provider: 'google' }],
  ['create', { id: 'g2', provider: 'nobody' }],
  ['create', { id: 'g3', provider: 'google', role: 'identity-provider' }],
  ['create', { id: 'g4', provider: 'github', protocol: 'oidc' }],
  ['setting', 'federation.consumerProviders', true],
  ['create', { id: 'g', provider: 'google', fedScope: ' openid ' }],
  ['create', { id: 'hub', provider: 'github', fedProvisionCap: ' 7 ' }],
  ['create', { id: 'hub2', provider: 'github', fedProvisionCap: '-7' }],
  ['update', 'nobody', { field: 'fedName', value: 'x' }],
  ['update', 'one', { field: 'nothing', value: 'x' }],
  ['update', 'one', { field: 'fedId', value: 'x' }],
  ['update', 'one', { field: 'fedUsers', value: '9' }],
  ['update', 'one', { field: 'fedRelease', value: 'mail' }],
  ['update', 'sig', { field: 'fedSsoUrl', value: 'https://x' }],
  ['update', 'sig', { field: 'fedSignalsBearer', value: 'b' }],
  ['update', 'sig', { field: 'fedEnabled', value: 'true' }],
  ['update', 'one', { field: 'fedName', value: 'One', mode: 'remove',
                      valueOfList: true }],
  ['update', 'one', { field: 'fedSsoUrl', value: 'https://idp.example/s' }],
  ['update', 'one', { field: 'fedEnabled', value: 'yes' }],
  ['update', 'one', { field: 'fedSigningCertificate', value: '' }],
  ['update', 'one', { field: 'fedSubjectPolicy', value: 'any-existing' }],
  ['update', 'one', { field: 'fedSubjectPolicy', value: 'whatever' }],
  ['update', 'one', { field: 'fedSubjectPolicy', value: 'pre-linked' }],
  ['update', 'one', { field: 'fedSubjectPattern', value: '(a+)+' }],
  ['update', 'one', { field: 'fedSubjectPattern', value: 'uid=.*' }],
  ['update', 'one', { field: 'fedSubjectDomain', value: ' @@Work.Example' }],
  ['update', 'one', { field: 'fedSubjectDomain', value: 'work.example' }],
  ['update', 'one', { field: 'fedSubjectDomain', value: 'gone',
                      mode: 'remove' }],
  ['update', 'one', { field: 'fedSubjectDomain', value: 'work.example',
                      mode: 'remove' }],
  ['update', 'one', { field: 'fedSubjectDomain', value: '' }],
  ['update', 'one', { field: 'fedSloBinding', value: 'SOAP' }],
  ['update', 'one', { field: 'fedSloBinding', value: 'HTTP-POST' }],
  ['update', 'one', { field: 'fedRequireSignedLogout', value: 'off' }],
  ['update', 'one', { field: 'fedAcceptSignout', value: 'what' }],
  ['update', 'one', { field: 'fedUserinfo', value: ' no ' }],
  ['update', 'one', { field: 'fedUserinfo', value: '' }],
  ['update', 'one', { field: 'fedProvisionCap', value: 'many' }],
  ['update', 'one', { field: 'fedProvisionCap', value: ' 12 ' }],
  ['update', 'one', { field: 'fedProvisionIdleMinutes', value: '-1' }],
  ['update', 'one', { field: 'fedAttributeMap', value: 'x' }],
  ['update', 'one', { field: 'fedAttributeMap', value: '=mail' }],
  ['update', 'one', { field: 'fedAttributeMap', value: 'x=stsRoles' }],
  ['update', 'one', { field: 'fedAttributeMap', value: 'x=userPassword' }],
  ['update', 'one', { field: 'fedAttributeMap', value: 'x=mail' }],
  ['update', 'one', { field: 'fedAttributeMap', value: 'x=stsRoles',
                      mode: 'remove' }],
  ['update', 'one', { field: 'fedEncryptionKeyType', value: 'x-wing' }],
  ['update', 'one', { field: 'fedEncryptionKeyType', value: 'ec-p384' }],
  ['update', 'one', { field: 'fedKeyManagementAlgorithm',
                      value: 'rsa-oaep' }],
  ['update', 'one', { field: 'fedKeyManagementAlgorithm',
                      value: 'rsa-1_5' }],
  ['update', 'one', { field: 'fedContentEncryptionAlgorithm',
                      value: 'aes256-cbc' }],
  ['update', 'one', { field: 'fedContentEncryptionAlgorithm',
                      value: 'A256GCM' }],
  ['update', 'one', { field: 'fedBinding', value: 'SOAP' }],
  ['update', 'one', { field: 'fedClientSecret', value: 's3cret' }],
  ['update', 'two', { field: 'fedEncryptionKeyType', value: 'ml-kem-768' }],
  ['update', 'two', { field: 'fedEncryptionKeyType', value: 'nope' }],
  ['update', 'two', { field: 'fedEncryptionKeyType', value: 'rsa-3072' }],
  ['update', 'two', { field: 'fedAuthorizeParams', value: 'state=1' }],
  ['update', 'two', { field: 'fedAuthorizeParams', value: 'no value' }],
  ['update', 'two', { field: 'fedAuthorizeParams', value: 'hd=a.example' }],
  ['update', 'two', { field: 'fedSubjectClaim', value: 'id' }],
  ['update', 'oa', { field: 'fedSubjectClaim', value: 'a..b' }],
  ['update', 'oa', { field: 'fedSubjectClaim', value: 'a.__proto__' }],
  ['update', 'oa', { field: 'fedSubjectClaim', value: 'data.id' }],
  ['update', 'oa', { field: 'fedEncryptionKeyType', value: 'ec-p256' }],
  ['update', 'g', { field: 'fedSubjectPolicy', value: 'any-existing' }],
  ['update', 'g', { field: 'fedEnabled', value: 'TRUE' }],
  ['setting', 'federation.consumerProviders', false],
  ['update', 'g', { field: 'fedEnabled', value: 'TRUE' }],
  ['update', 'g', { field: 'fedEnabled', value: 'FALSE' }],
  ['update', 'three', { field: 'fedRelease', value: 'mail' }],
  ['update', 'three', { field: 'fedAuthnMechanism', value: 'magic' }],
  ['update', 'three', { field: 'fedAuthnMechanism', value: 'federation' }],
  ['update', 'three', { field: 'fedAuthnRelationship', value: 'one' }],
  ['update', 'three', { field: 'description', value: 'another line' }],
  ['remove', 'nobody'],
  ['remove', 'three'],
  ['create', { id: 'n1', role: 'service-provider', protocol: 'oidc' }],
  ['create', { id: 'n2', role: 'service-provider', protocol: 'oidc' }]
];

function base(more) {
  return Object.assign({ fedId: 'p', cn: 'p', fedEnabled: 'TRUE',
                         fedRole: 'service-provider',
                         fedPeer: 'https://p.example' }, more);
}

const KEY = JSON.stringify({ v: 1, kid: 'k1', state: 'current',
                             certificate: 'AA==', keyType: 'rsa-3072' });
const OIDC = { fedProtocol: 'oidc', fedSsoUrl: 'https://p.example/a',
               fedClientId: 'us', fedTokenUrl: 'https://p.example/t',
               fedJwksUri: 'https://p.example/j' };

const RECORDS = [
  null,
  base({ fedProtocol: 'saml2' }),
  base({ fedProtocol: 'saml2', fedSsoUrl: 'https://x',
         fedSigningCertificate: 'AA==' }),
  base({ fedProtocol: 'saml2', fedSsoUrl: 'https://x',
         fedSigningCertificate: 'AA==', fedEncryptionKey: [KEY, 'junk',
                                                          '{"kid":"x"}'] }),
  base({ fedProtocol: 'saml2', fedSsoUrl: 'https://x',
         fedSigningCertificate: 'AA==', fedAllowUnencrypted: 'TRUE' }),
  base({ fedProtocol: 'saml11', fedSsoUrl: 'https://x',
         fedSigningCertificate: 'AA==' }),
  base({ fedProtocol: 'wsfed', fedSsoUrl: 'https://x',
         fedSigningCertificate: 'AA==', fedEncryptionKeyType: 'ec-p256',
         fedKeyManagementAlgorithm: 'rsa-oaep' }),
  base({ fedProtocol: 'nothing' }),
  base(OIDC),
  base(Object.assign({}, OIDC, { fedTokenUrl: '' })),
  base(Object.assign({}, OIDC, { fedJwksUri: '' })),
  base(Object.assign({}, OIDC, { fedJwksUri: '',
                                 fedResponseType: 'code token' })),
  base(Object.assign({}, OIDC, { fedResponseType: 'id_token',
                                 fedResponseMode: 'query' })),
  base(Object.assign({}, OIDC, { fedResponseType: ' code  id_token ',
                                 fedEncryptionKeyType: 'x-wing' })),
  base(Object.assign({}, OIDC, { fedTokenAuth: 'tls_client_auth' })),
  base(Object.assign({}, OIDC, { fedTokenAuth: 'tls_client_auth',
                                 fedFapi: '1-advanced' })),
  base({ fedProtocol: 'oidc', fedDiscovery: 'on' }),
  base({ fedProtocol: 'oidc', fedDiscovery: 'on', fedRegister: '1',
         fedWebFinger: 'YES', fedRefreshTokens: 'TRUE',
         fedRefreshEverySeconds: '90s' }),
  base({ fedProtocol: 'oidc', fedTrustAnchor: 'https://ta', fedPeer: '',
         fedResponseType: 'id_token' }),
  base({ fedProtocol: 'oidc', fedTrustAnchor: 'https://ta',
         fedDiscovery: 'on', fedTokenAuth: 'tls_client_auth',
         fedFapi: '1-advanced' }),
  base({ fedProtocol: 'oauth2', fedSsoUrl: 'https://x', fedTokenUrl: 'y',
         fedClientId: 'us' }),
  base({ fedProtocol: 'oauth2', fedSsoUrl: 'https://x', fedTokenUrl: 'y',
         fedClientId: 'us', fedJwks: '{}' }),
  base({ fedProtocol: 'oauth2', fedSsoUrl: 'https://x', fedTokenUrl: 'y',
         fedClientId: 'us', fedJwks: '{}', fedAccessTokenAudience: 'us',
         fedUserinfo: 'off' }),
  base({ fedProtocol: 'oauth2', fedProvider: 'github', fedSsoUrl: 'https://x',
         fedTokenUrl: 'y', fedClientId: 'us' }),
  base({ fedProtocol: 'oauth2', fedProvider: 'nobody', fedSsoUrl: 'https://x',
         fedTokenUrl: 'y', fedClientId: 'us', fedUserinfoUrl: 'z' }),
  base({ fedProtocol: 'oauth2', fedProvider: 'discourse',
         fedSsoUrl: 'https://x', fedClientId: 'us', fedClientSecret: 's' }),
  base({ fedProtocol: 'ssf', fedPeer: '' }),
  base({ fedProtocol: 'ssf', fedSignalsBearer: 'b' }),
  base({ fedProtocol: 'ssf', fedSignalsTokenUrl: 't', fedClientId: 'us',
         fedSignalsIssuer: ' https://tx ' }),
  base({ fedRole: 'identity-provider', fedProtocol: 'saml2' }),
  base({ fedRole: 'identity-provider', fedProtocol: 'saml2',
         fedApplication: 'a', fedAuthnMechanism: 'magic' }),
  base({ fedRole: 'identity-provider', fedProtocol: 'saml2',
         fedApplication: 'a', fedAuthnMechanism: 'federation' }),
  base({ fedRole: 'identity-provider', fedProtocol: 'saml2',
         fedApplication: 'a', fedAuthnMechanism: 'password' })
];

const SUBJECTS = ['ann', ' ann ', '', '  ', 'a b c', 'line\nbreak',
                  'urn:uuid:0B1C-AA', 'URN:UUID:0B1C-AA', 'x'.repeat(2048),
                  'cn=ann,o=x', 'ann@work.example', 'ann;b', '\u00e9mile'];

const BAGS = [
  {},
  { email: 'ann@work.example', given_name: 'Ann', family_name: 'Archer' },
  { email: ['a@x', 'a@x', 'b@x'], Mail: 'c@x', nothing: 'n', empty: '',
    none: null, list: [null, '', 'v'], deep: { a: [1, { b: 2 }] },
    flag: true, number: 4.5 },
  { address: { locality: 'Oslo', country: 'NO', formatted: 'x' },
    place_of_birth: { country: 'NO', locality: 'Oslo' } },
  { address: 'one line', place_of_birth: ['a'] },
  { 'urn:oid:2.5.4.42': 'Ann', 'URN:OID:2.5.4.4': 'Archer',
    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn':
      'ann@corp' },
  { stsRoles: 'admin', userPassword: 'x', memberOf: 'admins',
    Groups: [' a ', 'A', 'b'], entryUUID: 'u', mine: 'v', evil: 'w' }
];

const MAPPERS = [
  {},
  { fedUsernameSource: 'email' },
  { fedUsernameSource: 'EMAIL', fedAttributeMap: ['mine = mail',
      'evil=stsRoles', 'novalue=', '=x', 'junk', 'email=description',
      'number=employeeNumber'] },
  { fedUsernameSource: 'absent' }
];

const PEOPLE = [
  { username: 'ann', dn: 'uid=ann,ou=users,dc=v', mail: ['ann@work.example'],
    links: [], groups: [{ cn: 'Staff', dn: 'cn=Staff,ou=groups,dc=v' }] },
  { username: 'bea', dn: 'uid=bea,ou=users,dc=v', mail: [],
    links: ['p https://p.example sub-bea'], groups: [] },
  { username: 'root', dn: 'uid=root,ou=users,dc=v', mail: ['r@work.example'],
    links: ['p https://p.example sub-root'], groups: [] },
  { username: 'pep', dn: 'uid=pep,ou=users,dc=v', mail: [],
    links: ['p https://p.example sub-pep'], groups: [] },
  { username: 'twin1', dn: 'uid=twin1,ou=users,dc=v', mail: [],
    links: ['p https://p.example twins'], groups: [] },
  { username: 'twin2', dn: 'uid=twin2,ou=users,dc=v', mail: [],
    links: ['p https://p.example twins'], groups: [] },
  { username: 'p~taken', dn: 'uid=p~taken,ou=users,dc=v', mail: [],
    links: [], groups: [] },
  { username: 'cut', dn: 'uid=cut,ou=users,dc=v', mail: [],
    links: ['p https://p.example sub-cut'], groups: [] }
];

const RULES = [
  {},
  { fedMayAssertAdministrators: 'TRUE' },
  { fedAutocreateUsers: 'FALSE' },
  { fedAutocreateUsers: 'TRUE', fedProvisionCap: '7' },
  { fedAutocreateUsers: 'TRUE', fedProvisionCap: '6' },
  { fedSubjectGroup: ['staff', ' '] },
  { fedSubjectGroup: ['CN=Staff , OU=groups, dc=v'] },
  { fedSubjectDomain: ['@Work.Example'] },
  { fedSubjectPattern: 'uid=[a-z~]+,ou=users,dc=v' },
  { fedSubjectPattern: '(a+)+' }
];

const ASSERTED = [
  { subject: 'ann' }, { subject: 'newcomer' }, { subject: 'sub-bea' },
  { subject: 'sub-root' }, { subject: 'sub-pep' }, { subject: 'twins' },
  { subject: 'taken' }, { subject: 'sub-cut' }, { subject: '' },
  { subject: 'a,b' }, { subject: 'ann', issuer: 'https://other.example' },
  { subject: 'sub-bea', issuer: 'https://other.example' },
  { subject: 'ann',
    nameFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient' },
  { subject: 'ann', nameQualifier: 'https://q.example' },
  { subject: 'ann', nameQualifier: 'two words' },
  { subject: 'ann', bag: { email: 'ann@other.example' } },
  { subject: 'ann', bag: { email: 'ann@work.example' } }
];

const PATTERNS = [
  ['', 'x'], ['ann', 'ANN'], ['ann', 'anna'], ['a|b', 'ab'], ['a.c', 'a\nc'],
  ['\\d+', '\u0661'], ['\\d+', '12'], ['[\\w.]+@x', 'a.b@x'], ['(', 'x'],
  ['(a+)+', 'aa'], ['(a)\\1', 'aa'], ['kim', '\u212aim'],
  ['sam', '\u017fam'], ['a'.repeat(257), 'a'], ['a*', 'a'.repeat(1025)],
  ['[^,]+,ou=x', 'uid=a,ou=x'], ['[a&&b]', '&'],
  ['\\s', '\u00a0'], ['.*', 'a\u2028b'], ['\\bann\\b', 'ann']
];

const PROVIDED = [
  ['google', { id_token: { sub: '1', email: 'a@g', email_verified: true,
                           name: 'A', picture: '' } }],
  ['google', { id_token: { sub: 1, email: ['a'], email_verified: 'yes' } }],
  ['github', { userinfo: { id: 77, login: 'ann', email: 'public@x' },
               emails: [{ email: 'o@x', verified: true },
                        { email: 'p@x', primary: true, verified: true }] }],
  ['github', { userinfo: { id: 77, login: 'ann', email: 'public@x' },
               emails: [{ email: 'p@x', primary: true,
                          verified: false }] }],
  ['github', { userinfo: { id: { a: 1 } }, emails: {} }],
  ['x', { userinfo: { data: { id: '9', username: 'ann', name: null } } }],
  ['stackoverflow', { userinfo: { items: [{ account_id: 5,
                                            display_name: 'A' }] } }],
  ['stackoverflow', { userinfo: { items: [] } }],
  ['bitbucket', { userinfo: { uuid: '{u}' },
                  emails: { values: [{ is_primary: true, email: 'b@x',
                                       is_confirmed: 'true' }] } }],
  ['facebook', { userinfo: { id: '3', email: 'f@x' } }],
  ['generic-oidc', { id_token: { sub: 's', email_verified: true } }]
];

/**
 * The vectors.
 *
 * @param {string} ROOT - the service's tree
 * @returns {any} the document
 */
// What a person typed, for WebFinger.
const TYPED = [
  '', ' ', 'ann@op.test', ' ann@op.test ', 'op.test', 'op.test:8443',
  'op.test/ann', 'op.test/ann#f', 'https://op.test/ann?x=1#f',
  'http://op.test', 'HTTPS://OP.test/', 'acct:ann@op.test',
  'ACCT:ann@op.test', 'acct:ann', 'mailto:ann@op.test', 'ann@b@op.test',
  '@op.test', 'ann@', 'ann@op.test/path', 'ann@op.test?x', 'ann@[::1]',
  'https://[::1]/', 'https://u:p@op.test/', 'ann@op.test:99999',
  'ann@op.test:123456', 'ann@op test', 'ann@\u00f6p.test',
  'https://\u00f6p.test/', 'ann+x&y=z@op.test', 'op.test:8443/ann',
  'javascript:alert(1)', 'https://', 'https://127.1/', 'ann@op.test\n'
];

// An issuer that was found, and the partner it has to lie within.
const WITHIN = [
  ['https://op.test', 'https://op.test'],
  ['https://op.test/', 'https://op.test'],
  ['https://op.test/a', 'https://op.test'],
  ['https://op.test/a', 'https://op.test/a/'],
  ['https://op.test/a/b', 'https://op.test/a'],
  ['https://op.test/ab', 'https://op.test/a'],
  ['https://op.test/A', 'https://op.test/a'],
  ['https://op.test/a/../b', 'https://op.test/a'],
  ['https://op.test/a/%2e%2e/b', 'https://op.test/a'],
  ['https://op.test/a/..%2fb', 'https://op.test/a'],
  ['https://op.test\\@evil.test/', 'https://op.test'],
  ['https://op.test:443', 'https://op.test'],
  ['https://op.test:444', 'https://op.test'],
  ['http://op.test', 'https://op.test'],
  ['http://op.test:80/x', 'http://op.test'],
  ['https://OP.TEST', 'https://op.test'],
  ['https://op.test.evil.test', 'https://op.test'],
  ['https://op.test@evil.test', 'https://op.test'],
  ['https://u@op.test', 'https://op.test'],
  ['https://op.test?x', 'https://op.test'],
  ['https://op.test?', 'https://op.test'],
  ['https://op.test#', 'https://op.test'],
  ['ftp://op.test', 'ftp://op.test'],
  ['', ''], ['x', 'https://op.test'], ['https://op.test', '']
];

const HELD = [
  { relationship: 'p', protocol: 'oidc', sid: 'a', sub: 's' },
  { relationship: 'p', protocol: 'oidc', sid: '', sub: 's' },
  { relationship: 'p', protocol: 'oidc', sub: 's' },
  { relationship: 'p', protocol: 'oidc' },
  { relationship: 'p', protocol: 'saml2', sid: 'a', sub: 's' }
];

const NAMED = [
  ['a', 's'], ['a', ''], ['', 's'], ['', ''], ['b', 's'], ['a', 'x'],
  ['A', ''], ['', 'S']
];

// The relying side's rules that are functions of what they are given.
function relyingRules(mod) {
  const sp = mod('federation/federation_sp');
  const slo = mod('federation/federation_slo');
  const atproto = mod('federation/atproto_client');
  return {
    typed: TYPED.map(function (typed) {
      return { typed: typed, target: sp.FederationSp.webfingerTarget(typed) };
    }),
    within: WITHIN.map(function (one) {
      return { issuer: one[0], peer: one[1],
               within: sp.issuerWithin(one[0], one[1]) };
    }),
    signedOut: NAMED.map(function (one) {
      const match = slo.FederationSlo.matcherOf(
        { protocol: 'oidc', sid: one[0], sub: one[1] });
      return { sid: one[0], sub: one[1], held: HELD.map(function (held) {
        return { row: held, is: match(held) };
      }) };
    }),
    proofs: [undefined, [], ['ES256'], ['ES384', 'EdDSA'],
             ['ES384', 'ES256']].map(function (listed) {
      const server = { dpop_signing_alg_values_supported: listed };
      return { listed: listed === undefined ? null : listed,
               problems: ['ES256', 'ES384', 'EdDSA'].map(function (alg) {
                 return { alg: alg, problem:
                   atproto.dpopAlgProblem(server, { alg: alg }) };
               }) };
    })
  };
}

// Every state a line of the picture is drawn in: used and configured, one of
// the two, brokered to a partner in use and to one that is off, disabled,
// enabled and half configured, and a partner that sends signals alone.
const DRAWN = {
  op: Object.assign({}, OIDC, {
    fedName: 'The Partner', fedAuthentications: '9', fedUsers: '3',
    fedLastUser: 'ann', fedLastSeen: '20261201120000Z',
    fedApplicationUse: ['web|4|2|ann|20261201120000Z',
                        'gone|1|1|bob|20261201110000Z',
                        'https://sp.example/a|2|1|cy|20261201100000Z'],
    fedLastError: 'it was <refused> & "noted"' }),
  second: Object.assign({}, OIDC, { fedSignalsEnabled: 'TRUE',
    fedPeer: 'https://a-very-long-partner-name.example.com/with/a/path' }),
  off: Object.assign({}, OIDC, { fedEnabled: 'FALSE' }),
  half: { fedProtocol: 'saml2' },
  signals: { fedProtocol: 'ssf', fedSignalsBearer: 'b',
             fedPeer: 'https://tx.example' },
  asks: { fedRole: 'identity-provider', fedProtocol: 'saml2',
          fedApplication: 'https://sp.example/a', fedPeer: 'urn:sp',
          fedAuthnMechanism: 'federation', fedAuthnRelationship: 'op',
          fedRelease: ['mail', 'cn'] },
  stuck: { fedRole: 'identity-provider', fedProtocol: 'wsfed',
           fedApplication: 'stuck', fedAuthnMechanism: 'federation',
           fedAuthnRelationship: 'off' },
  plain: { fedRole: 'identity-provider', fedProtocol: 'saml11',
           fedPeer: 'plain' },
  magic: { fedRole: 'identity-provider', fedProtocol: 'saml2',
           fedApplication: 'magic', fedAuthnMechanism: 'magic' }
};

const REGISTERED = [
  { identifier: 'web', fields: { appFederationRelationship: ['op'] } },
  { identifier: 'both', fields: { appFederationRelationship:
                                  ['op', 'second'] } },
  { identifier: 'none', fields: {} }
];

const NARROWED = [{}, { role: 'identity-provider' }, { protocol: 'oidc' },
                  { q: 'SP.example' }, { q: 'nothing at all' },
                  { role: 'service-provider', protocol: 'saml2' }];

const STROKE =
  /stroke="[^"]*" stroke-width="[^"]*"( stroke-dasharray="[^"]*")?/g;

function pictures(mod, federation, set) {
  const graphs = mod('federation/federation_graph');
  const diagram = mod('admin-ui/federation_diagram');
  const applications = mod('common/applications');
  const listed = applications.list;
  applications.list = function () { return REGISTERED; };
  const held = new Directory(99);
  federation.setDirectory(held);
  const out = [];
  const drawn = function (mode, asked) {
    const graph = graphs.graph(asked);
    const svg = diagram.render(graph, { links: false, label: 'L' }).svg;
    return {
      mode: mode, asked: asked, realm: graph.realm, counts: graph.counts,
      empty: graph.empty, filtered: graph.filtered,
      relationships: graph.relationships,
      nodes: graph.nodes.map(function (one) {
        return Object.assign({ relationships: [] }, one);
      }),
      edges: graph.edges.map(function (one) {
        return { id: one.id, from: one.from, to: one.to,
                 relation: one.relation, relationship: one.relationship,
                 brokeredTo: one.brokeredTo || '', use: one.use || null };
      }),
      words: (svg.match(/<(title|text)\b[^>]*>[^<]*/g) || [])
        .map(function (one) { return one.replace(/^<[^>]*>/, ''); }).sort(),
      strokes: (svg.match(STROKE) || []).sort()
    };
  };
  set('global.mode', 'development');
  out.push(drawn('development', {}));
  Object.keys(DRAWN).forEach(function (id) {
    held.writeFederation(id, base(Object.assign({ fedId: id, cn: id },
                                                DRAWN[id])));
  });
  ['development', 'product'].forEach(function (mode) {
    set('global.mode', mode);
    NARROWED.forEach(function (asked) { out.push(drawn(mode, asked)); });
  });
  applications.list = listed;
  return { register: Object.keys(DRAWN).map(function (id) {
    return held.readFederation(id).attributes;
  }), applications: REGISTERED, drawn: out };
}

function build(ROOT) {
  const mod = function (name) {
    return require(path.join(ROOT, name));
  };
  mod('common/protocol_stack');
  const federation = mod('federation/federation');
  const links = mod('federation/federation_links');
  const blocks = mod('federation/federation_blocks');
  const map = mod('federation/federation_map');
  const providers = mod('federation/consumer_providers');
  const sp = mod('federation/federation_sp');
  const config = mod('common/config');
  const audit = mod('common/audit');
  const errorCodes = mod('common/error_codes');
  global.Date = StoppedDate;

  const set = function (key, value) {
    const out = config.setOverride(key, value);
    if (!out.ok) {
      throw new Error(key + ': ' + (out.errors || []).join(' '));
    }
  };
  const recorded = [];
  audit.audit = function (row) {
    recorded.push(plain(row));
  };
  audit.failure = function (code, row) {
    recorded.push(Object.assign({ failure: code }, plain(row)));
  };
  const codeOf = function (answer) {
    return errorCodes.codeOf(answer) || '';
  };
  const recordOf = function (fields) {
    return fields && federation.recordFromAttributes(fields);
  };
  const out = { now: NOW, catalogue: providers.catalogue() };

  out.acts = ['development', 'product'].map(function (mode) {
    set('global.mode', mode);
    set('federation.consumerProviders', false);
    const directory = new Directory(9);
    federation.setDirectory(directory);
    const steps = ACTS.map(function (act) {
      recorded.length = 0;
      if (act[0] === 'setting') {
        set(act[1], act[2]);
        return { act: act };
      }
      const answer = act[0] === 'update'
        ? federation.update(act[1], act[2]) : federation[act[0]](act[1]);
      const id = act[0] === 'create' ? act[1].fedId || act[1].id : act[1];
      const row = directory.readFederation(id);
      return { act: act, ok: answer.ok, errors: answer.errors || [],
               code: codeOf(answer), message: answer.message || '',
               missing: (answer.readiness || {}).missing || [],
               recorded: recorded.slice(),
               entry: row && row.attributes };
    });
    return { mode: mode, steps: steps };
  });

  set('federation.consumerProviders', true);
  out.records = [];
  ['development', 'product'].forEach(function (mode) {
    set('global.mode', mode);
    RECORDS.filter(Boolean).forEach(function (fields) {
      const r = recordOf(fields);
      out.records.push({
        mode: mode, fields: fields,
        missing: federation.readinessOf(r).missing,
        usable: federation.isUsable(r),
        policy: federation.encryptionPolicyOf(r),
        encrypts: federation.encrypts(r),
        required: federation.encryptionRequired(r),
        keys: federation.encryptionKeysOf(r).length,
        parts: federation.responseTypeParts(r),
        discovers: federation.discovers(r),
        registers: federation.registers(r),
        webFingers: federation.webFingers(r),
        refreshes: federation.refreshesTokens(r),
        refreshAfter: [federation.refreshAfterSeconds(r, 100),
                       federation.refreshAfterSeconds(r, undefined)],
        asksUserinfo: federation.asksUserinfo(r),
        signals: [federation.signalsEnabled(r),
                  federation.signalsIssuerOf(r),
                  federation.signalsReadinessOf(r).missing],
        cap: federation.provisionCapOf(r),
        idle: federation.provisionIdleMinutesOf(r),
        subjectPolicy: federation.subjectPolicyOf(r),
        option: federation.optionOf(r)
      });
    });
  });

  // Who may be signed in through.
  set('global.mode', 'development');
  const register = new Directory(99);
  federation.setDirectory(register);
  const good = base({ fedProtocol: 'saml2', fedSsoUrl: 'https://x',
                      fedSigningCertificate: 'AA==' });
  const all = {
    good: good,
    off: Object.assign({}, good, { fedEnabled: 'FALSE' }),
    half: Object.assign({}, good, { fedSsoUrl: '' }),
    idp: Object.assign({}, good, { fedRole: 'identity-provider' }),
    signals: Object.assign({}, good, { fedProtocol: 'ssf' })
  };
  Object.keys(all).forEach(function (id) {
    register.writeFederation(id, Object.assign({}, all[id], { fedId: id }));
  });
  out.named = { register: all, asked: ['good', 'off', 'half', 'idp',
                                       'signals', 'gone'].map(function (id) {
    const got = federation.usableServiceProvider(id, 'The thing');
    return { id: id, usable: !!got.relationship, problem: got.problem };
  }), brokers: [
    {}, { fedAuthnMechanism: 'magic' }, { fedAuthnMechanism: 'password' },
    { fedAuthnMechanism: 'federation' },
    { fedAuthnMechanism: 'federation', fedAuthnRelationship: 'good' },
    { fedAuthnMechanism: 'federation', fedAuthnRelationship: 'off' }
  ].map(function (more) {
    const fields = base(Object.assign({ fedRole: 'identity-provider' }, more));
    const got = federation.authenticationFor(recordOf(fields));
    return { fields: fields, answer: got && {
      via: got.via, mechanism: got.mechanism, label: got.label,
      onward: got.onward || '', usable: !!got.relationship,
      problem: got.problem } };
  }) };

  // Links.
  const linker = recordOf(base({ fedProtocol: 'oidc' }));
  out.links = { subjects: SUBJECTS.map(function (subject) {
    return { subject: subject,
             stable: links.stableSubjectOf(linker, { subject: subject }),
             name: links.provisionedName('p', subject),
             fits: links.nameFitsDirectory(
               links.provisionedName('p', subject)),
             parsed: links.parse(subject) };
  }), asked: [
    {}, { relationship: 'gone', subject: 'a' },
    { relationship: 'idp', subject: 'a' },
    { relationship: 'good' }, { relationship: ' good ', subject: ' a ' },
    { relationship: 'good', issuer: 'https://p.example', subject: 'a' },
    { relationship: 'good', issuer: 'https://q.example', subject: 'a' },
    { relationship: 'signals', issuer: 'opaque', subject: 'a' },
    { relationship: 'good', subject: 'a\nb' }
  ].map(function (asked) {
    const got = links.resolveRequest(asked);
    return { asked: asked, ok: got.ok, code: got.code || '',
             why: got.why || '', value: got.value || '',
             issuer: got.issuer || '', subject: got.subject || '' };
  }) };

  // Attributes.
  out.maps = [];
  ['', 'fed-'].forEach(function (prefix) {
    set('federation.usernamePrefix', prefix);
    MAPPERS.forEach(function (fields) {
      BAGS.forEach(function (bag) {
        ['ann', 'urn:uuid:0B1C-AA', ' ann@corp.example '].forEach(
          function (subject) {
            const r = recordOf(Object.assign(base({}), fields));
            const got = map.mapIncoming(r, bag, subject);
            out.maps.push({ fields: fields, bag: bag, subject: subject,
                            prefix: prefix, answer: plain(got),
                            groups: sp.FederationSp.prototype.groupNamesOf
                              .call({ deps: { config: config, log: {
                                debug: function () {} } } }, got) });
          });
      });
    });
  });
  set('federation.usernamePrefix', '');

  // What nothing maps.
  const row = function (name, first, last, refused) {
    return { name: name, first: first, last: last, refused: refused || '' };
  };
  const many = {};
  for (let i = 0; i < 60; i++) {
    many['n' + i] = row('n' + i, 1, 1000 + i % 7);
  }
  const ROWS = [null, { names: {} },
                { names: { a: row('A', 5, 10), b: row('b', 1, 2) } },
                { names: { a: row('a', 3, 10), c: row('c', 0, 9, 'no') } },
                { names: { a: row('a', 7, 20, 'no') } }, { names: many }];
  out.unmapped = { merges: [] };
  ROWS.forEach(function (a) {
    ROWS.forEach(function (b) {
      out.unmapped.merges.push({ mine: a, theirs: b,
        merged: plain(federation.mergeUnmapped(a, b)) });
    });
  });
  federation.recordUnmapped('u', [{ incoming: ' Shoe ' }, { incoming: '' },
                                  { incoming: 'X', refused: 'kept' }]);
  federation.recordUnmapped('u', [{ incoming: 'shoe', refused: 'now' }]);
  out.unmapped.listed = federation.unmappedOf('u');

  // Whose session it is.
  out.decisions = [];
  const directory = new Directory(9);
  directory.people = PEOPLE;
  federation.setDirectory(directory);
  blocks.block('p', 'cut', { event: 'account-disabled' });
  blocks.block('p', 'p~newcomer2', {});
  const deps = Object.assign(sp.FederationSp.defaultDeps(), {
    rbac: { rolesOf: function (name) {
      return { groups: name === 'root' ? [{ role: 'admin' }] : [] };
    } },
    roles: { rolesOf: function (who) {
      return who.name === 'pep' ? ['REMOTE_PEPS'] : [];
    } }
  });
  const relying = new sp.FederationSp(deps);
  ['development', 'product'].forEach(function (mode) {
    set('global.mode', mode);
    ['', 'any-existing', 'link-at-first-sign-in', 'pre-linked',
     'jit-namespaced', 'nonsense'].forEach(function (policy) {
      RULES.forEach(function (rule) {
        ASSERTED.concat([{ subject: 'newcomer2' }]).forEach(function (who) {
          const fields = Object.assign(base({ fedProtocol: 'oidc',
                                              fedSubjectPolicy: policy }),
                                       rule);
          const r = recordOf(fields);
          const result = Object.assign({ issuer: 'https://p.example' }, who);
          const mapped = map.mapIncoming(r, who.bag || {}, who.subject);
          const got = relying.subjectDecision(r, result, mapped);
          out.decisions.push({ mode: mode, fields: fields, asserted: result,
                               answer: plain(got) });
        });
      });
    });
  });
  out.people = PEOPLE;
  set('global.mode', 'development');

  // Providers.
  out.provided = PROVIDED.map(function (one) {
    const profile = providers.profileFor(one[0]);
    const bag = one[1][profile.primary] || {};
    return { provider: one[0], sources: one[1], bag: bag,
             answer: plain(providers.extract(profile, one[1], bag)) };
  });
  const jwt = function (payload) {
    return 'e30.' + Buffer.from(JSON.stringify(payload))
      .toString('base64url') + '.x';
  };
  const tid = '9188040d-6c67-4c5b-b112-36a304b66dad';
  out.issuers = [
    [{ fedPeer: '' }, 'x'], [{ fedPeer: 'https://p' }, 'x'],
    [{ fedPeer: 'https://accounts.google.com', fedProvider: 'google' }, 'x'],
    [{ fedPeer: 'https://g', fedProvider: 'google' }, 'x'],
    [{ fedPeer: 'https://ms/{tenantid}/v2.0', fedAllowedTenants: [tid] },
     jwt({ tid: tid.toUpperCase() })],
    [{ fedPeer: 'https://ms/{tenantid}/v2.0', fedAllowedTenants: [tid] },
     jwt({ tid: tid.replace('9', '8') })],
    [{ fedPeer: 'https://ms/{tenantid}/v2.0', fedAllowedTenants: [''] },
     jwt({})],
    [{ fedPeer: 'https://ms/{tenantid}/v2.0' }, 'junk']
  ].map(function (one) {
    const got = providers.issuersFor(recordOf(one[0]), one[1]);
    return { fields: one[0], token: one[1],
             issuers: got === undefined ? null : [].concat(got) };
  });

  out.patterns = PATTERNS.map(function (one) {
    return { pattern: one[0], value: one[1],
             problem: federation.subjectPatternProblem(one[0]),
             matches: federation.subjectPatternMatches(one[0], one[1]) };
  });

  // The counters.
  const counted = new Directory(9);
  federation.setDirectory(counted);
  counted.writeFederation('p', base({ fedProtocol: 'oidc' }));
  counted.writeFederation('b', base({ fedId: 'b', fedApplication: 'app|one',
    fedRole: 'identity-provider', fedAuthnMechanism: 'federation',
    fedAuthnRelationship: 'p' }));
  counted.writeFederation('c', base({ fedId: 'c', fedApplication: 'two',
    fedRole: 'identity-provider', fedAuthnMechanism: 'federation',
    fedAuthnRelationship: 'p' }));
  out.uses = [['ann', 'app|one'], ['ann', 'app|one'], ['b|ea', 'app|one'],
              ['ann', 'two'], ['ann', ''], ['', 'two']].map(function (one) {
    federation.recordUse('p', { user: one[0], application: one[1] });
    return { user: one[0], application: one[1],
             entry: counted.readFederation('p').attributes,
             listed: federation.applicationUse(federation.get('p')) };
  });
  federation.recordFailure('p', '');
  out.failed = counted.readFederation('p').attributes;
  out.pictures = pictures(mod, federation, set);
  global.Date = RealDate;
  out.relying = relyingRules(mod);
  return out;
}

module.exports = { build: build };
