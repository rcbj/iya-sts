// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: wstrust_jwt_standing.js
//
// ===========================================================================
// A JWT OF THIS SERVICE IS TAKEN AT WS-TRUST ONLY WHILE IT STILL STANDS.
//
// `readOwnJwt()` takes this realm's own JWT — an access token the
// authorization server issued among them — as the requester's credential
// (#519) and inside OnBehalfOf / ActAs (#477). A signature says who issued
// it and nothing about now, so the door asks what every other door that
// takes this realm's access token asks (`common/token_standing.ts`):
//
//   W1. an access token, before anything happens to it, is accepted in all
//       three seats (the control);
//   W2. once revoked, it is refused in all three: as the credential with
//       wst:FailedAuthentication, inside OnBehalfOf and ActAs with
//       wst:InvalidRequest, each STS-WSTRUST-0089;
//   W3. once its person is disabled, the same;
//   W4. a token that does not verify is still believed in development, as
//       before: development verifies nothing it is handed.
//
// AND A ValidateTarget HOLDING ONE IS VALID ONLY WHILE IT STANDS:
//
//   V1. an access token that stands is wst:Status valid (the control);
//   V2. once revoked it is invalid, STS-WSTRUST-0089;
//   V3. once its person is disabled it is invalid, STS-WSTRUST-0089;
//   V4. a JWT that does not verify under the realm's key is invalid,
//       STS-WSTRUST-0091, in development as in product.
//
// AND VALIDATE ANSWERS VALID ONLY FOR A TOKEN IT VERIFIED:
//
//   A1. a SAML 2.0 and a SAML 1.1 assertion this STS issued are valid;
//   A2. one with an attribute changed, one unsigned, an expired one and
//       one another realm's key signed are invalid, STS-WSTRUST-0093;
//   A3. one this realm's key signed under another Issuer, STS-WSTRUST-0094;
//   A4. a revoked one, and one whose person is disabled, STS-WSTRUST-0089;
//   A5. junk text and a BinarySecurityToken of another value type,
//       STS-WSTRUST-0092.
//
//   A6. a revoked SAML 1.1 assertion, one whose SessionIndex names a
//       sign-on session that has ended, and one about a person with no
//       entry, STS-WSTRUST-0089;
//   A7. two assertions, an assertion wrapped inside another's Advice (the
//       shape of a signature-wrapping attack) and an assertion beside a
//       BinarySecurityToken, STS-WSTRUST-0092.
//
// AND A JWT IN A ValidateTarget IS VALID ONLY AS A TOKEN OF THIS ISSUER:
//
//   J1. one this realm's key signed under another `iss`, a Logout Token, a
//       refresh token, one naming no subject (a JARM response's shape) and
//       one typed as a signed introspection response and a jwt_vc_json
//       credential, STS-WSTRUST-0091;
//   J2. an ID Token bound to a DPoP key (`typ: dpop+id_token`) is valid;
//   J3. six documents that name a person and are no token are invalid,
//       and product refuses each as the credential and inside OnBehalfOf
//       and ActAs, STS-WSTRUST-0026.
//
// AND THE ISSUER AND THE REVOCATION REGISTER:
//
//   R1. an assertion carrying the realm's own name is valid presented at
//       another base; one carrying another host's name there is
//       STS-WSTRUST-0094;
//   R2. an assertion revoked, restored and revoked again is invalid, then
//       valid, then invalid;
//   R3. the revocation is kept past the assertion's expiry for the clock
//       skew (`oauth2.clockSkewS`), and dropped after it;
//   R4. with `global.publicBaseUrl` set, an assertion issued inside a
//       request at that base is valid presented in a request at another
//       base; with it cleared, the same assertion there is STS-WSTRUST-0094.
//
// AND AN ASSERTION OF THIS SERVICE IS TAKEN AT WS-TRUST ONLY WHILE IT STANDS:
//
//   S1. a SAML 2.0 assertion this realm signed is accepted as the
//       credential and inside OnBehalfOf and ActAs (the control);
//   S2. once revoked, it is refused in all three, STS-WSTRUST-0089;
//   S3. one whose SessionIndex names a sign-on session is accepted while
//       the session lives, and refused in all three once it has ended;
//   S4. a revoked SAML 1.1 assertion is refused inside OnBehalfOf.
//
// In both modes, through `handleRst()`, in a throwaway realm, for
// `wstrust_jwt_claims.js`'s reason; the realms are removed on a pass and
// kept on a failure, for the post-mortem.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const config = require('../common/config');
const realms = require('../common/realms');
// This line has no `common/http_status`: the two statuses asked.
const HttpStatus = { OK: 200, INTERNAL_SERVER_ERROR: 500 };
require('../common/app');
// The ended-client check the composition root installs (#3426), so this
// file's product rows do not depend on another file having loaded the root.
require('./tools/ended_check');
const applications = require('../common/applications');
const dir = require('../ldap/ldap_server');
const helpers = require('../common/helpers');
const stats = require('../common/admin_stats');
const audit = require('../common/audit');
// Arms `issuance_gate.js`'s decider, the PEP the role gate and the
// delegation questions go to.
require('../xacml/xacml_role_pep');

const log = require('bunyan').createLogger({ name: 'wstrust_jwt_standing',
  level: process.env.LOG_LEVEL || 'info' });

const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
const JWT = 'urn:ietf:params:oauth:token-type:jwt';
const BACK = 'https://ws-back.example';
const FRONT = 'https://ws-front.example';
const AS_BASE = 'https://sts.ws.example';
const IDP = AS_BASE + '/sts';
const PERSON = 'ws-alice';
const CODE = 'STS-WSTRUST-0089';
const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';
// Every throwaway realm a run made beside its own, removed with it.
const extraRealms = [];

function inMode(m, fn) {
  log.debug("Entering inMode(). " + m);
  config.setOverride('global.mode', m);
  try {
    log.debug("Leaving inMode().");
    return fn();
  } finally {
    config.clearOverride('global.mode');
  }
}

function rst(security, appliesTo, body, tokenType) {
  log.debug("Entering rst().");
  log.debug("Leaving rst().");
  return '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ' +
    'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-' +
    'wssecurity-secext-1.0.xsd"><s:Header><wsse:Security>' + security +
    '</wsse:Security></s:Header><s:Body><wst:RequestSecurityToken ' +
    'xmlns:wst="' + WST + '"><wst:RequestType>' + WST + '/Issue' +
    '</wst:RequestType>' + (tokenType ? '<wst:TokenType>' + tokenType +
    '</wst:TokenType>' : '') + '<wsp:AppliesTo xmlns:wsp="http://' +
    'schemas.xmlsoap.org/ws/2004/09/policy"><wsa:EndpointReference ' +
    'xmlns:wsa="http://www.w3.org/2005/08/addressing"><wsa:Address>' +
    appliesTo + '</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>' +
    (body || '') + '</wst:RequestSecurityToken></s:Body></s:Envelope>';
}

function bst(token) {
  log.debug("Entering bst().");
  log.debug("Leaving bst().");
  return '<wsse:BinarySecurityToken ValueType="' + JWT + '">' + token +
    '</wsse:BinarySecurityToken>';
}

// A Validate of `target`, with `security` as the requester's credential.
function validateRst(security, target) {
  log.debug("Entering validateRst().");
  log.debug("Leaving validateRst().");
  return '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ' +
    'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-' +
    'wssecurity-secext-1.0.xsd"><s:Header><wsse:Security>' + security +
    '</wsse:Security></s:Header><s:Body><wst:RequestSecurityToken ' +
    'xmlns:wst="' + WST + '"><wst:RequestType>' + WST + '/Validate' +
    '</wst:RequestType><wst:TokenType>' + WST + '/RSTR/Status' +
    '</wst:TokenType><wst:ValidateTarget>' + target +
    '</wst:ValidateTarget></wst:RequestSecurityToken></s:Body>' +
    '</s:Envelope>';
}

function fixtures(t) {
  log.debug("Entering fixtures().");
  dir.createUser(PERSON, { invent: false });
  const app = function (identifier, fields) {
    log.debug("Entering app().");
    log.debug("Leaving app().");
    return applications.createApplication({ identifier: identifier,
      protocols: ['wstrust'], fields: fields });
  };
  const made = [
    app('ws-back', { wstrustAppliesTo: [BACK] }),
    app('ws-front', { oauthClientId: 'ws-front-client',
                      wstrustAppliesTo: [FRONT],
                      appAllowedToDelegateTo: ['ws-back'],
                      appDelegationSemantics: ['delegation',
                                               'impersonation'] })
  ];
  t.check(made.every(function (one) { return one && one.ok; }),
          'precondition: the applications were created',
          JSON.stringify(made.filter(function (one) { return !one.ok; })));
  log.debug("Leaving fixtures().");
}

// R3's purges, which are asynchronous: collected by seats(), run after it.
const rows3 = [];

function seats(t) {
  log.debug("Entering seats().");
  const wstrust = require('../ws-trust/wstrust');
  const saml2 = require('../saml/saml2');
  const oauth2 = require('../oauth-oidc/oauth2');
  const credentials = require('../common/credentials');
  ['development', 'product'].forEach(function (m) {
    t.log.info('=== ' + m + ' mode ===');
    const ask = function (security, appliesTo, body) {
      log.debug("Entering ask().");
      log.debug("Leaving ask().");
      return inMode(m, function () {
        return wstrust.handleRst(rst(security, appliesTo, body, JWT),
                                 'application/soap+xml', { base: AS_BASE });
      });
    };
    const front = function () {
      log.debug("Entering front().");
      log.debug("Leaving front().");
      return saml2.buildSamlAssertion('ws-front', IDP, 5);
    };
    // An access token as the token endpoint mints one, for the person: one
    // addressed to this IdP for the credential seat, one to the front end
    // for the delegated seats.
    const mint = function (audience) {
      log.debug("Entering mint().");
      const token = inMode(m, function () {
        return oauth2.accessToken(AS_BASE, {
          audience: audience, scope: 'openid', client_id: 'ws-front-client',
          username: PERSON, sub: helpers.subjectForName(PERSON) });
      });
      log.debug("Leaving mint().");
      return String(token);
    };
    const jtiOf = function (token) {
      log.debug("Entering jtiOf().");
      log.debug("Leaving jtiOf().");
      return JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
        .toString('utf8')).jti;
    };
    const three = function () {
      log.debug("Entering three().");
      const own = mint(IDP);
      const theirs = mint(FRONT);
      log.debug("Leaving three().");
      return {
        jtis: [jtiOf(own), jtiOf(theirs)],
        run: function () {
          return [
            ['credential', 'FailedAuthentication', ask(bst(own), FRONT, '')],
            ['OnBehalfOf', 'InvalidRequest',
             ask(front(), BACK, '<wst:OnBehalfOf>' + bst(theirs) +
                 '</wst:OnBehalfOf>')],
            ['ActAs', 'InvalidRequest',
             ask(front(), BACK, '<wst14:ActAs xmlns:wst14="http://docs.' +
                 'oasis-open.org/ws-sx/ws-trust/200802">' + bst(theirs) +
                 '</wst14:ActAs>')]
          ];
        }
      };
    };
    const said = function (r) {
      log.debug("Entering said().");
      log.debug("Leaving said().");
      return r.status + ' ' + r.errorCode + ' ' +
        String(r.body || '').replace(/\s+/g, ' ').slice(0, 300);
    };
    const refused = function (label, row) {
      log.debug("Entering refused().");
      const r = row[2];
      t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR &&
              r.errorCode === CODE &&
              new RegExp('wst:' + row[1] + '<').test(String(r.body)),
              label + ' (' + m + ', ' + row[0] + '). refused: ' + CODE +
              ', wst:' + row[1], said(r));
      log.debug("Leaving refused().");
    };

    // W1 and W2: the control, then revoked.
    const first = three();
    first.run().forEach(function (row) {
      t.check(row[2].status === HttpStatus.OK,
              'W1 (' + m + ', ' + row[0] + '). an access token that stands ' +
              'is accepted', said(row[2]));
    });
    first.jtis.forEach(function (jti) {
      stats.revoke(jti, 'wstrust_jwt_standing');
    });
    first.run().forEach(function (row) {
      refused('W2', row);
    });

    // W3: its person disabled.
    const second = three();
    credentials.setAccountDisabled(PERSON, true);
    try {
      second.run().forEach(function (row) {
        refused('W3', row);
      });
    } finally {
      credentials.setAccountDisabled(PERSON, false);
    }

    // S: a SAML assertion of this realm in the three seats.
    const authn = require('../authn/authn');
    const fakeRes = function () {
      log.debug("Entering fakeRes().");
      const out = { req: null };
      ['set', 'append', 'status', 'type', 'send', 'cookie', 'clearCookie',
       'setHeader'].forEach(function (name) {
        out[name] = function () {
          return out;
        };
      });
      log.debug("Leaving fakeRes().");
      return out;
    };
    const revokeById = function (kind, xml) {
      log.debug("Entering revokeById().");
      const idOf = /(?:\sID|AssertionID)="([^"]+)"/.exec(xml);
      const row = idOf ? stats.issuedArtifactsOfKind(kind)
        .filter(function (one) {
          return one.identifier === idOf[1];
        })[0] : null;
      const done = !!row && stats.revokeArtifact(row, 'wstrust_jwt_standing');
      log.debug("Leaving revokeById(). " + done);
      return done;
    };
    const assertions = function (opts) {
      log.debug("Entering assertions().");
      const own = saml2.buildSamlAssertion(PERSON, IDP, 5, opts);
      const theirs = saml2.buildSamlAssertion(PERSON, FRONT, 5, opts);
      log.debug("Leaving assertions().");
      return {
        xml: [own, theirs],
        run: function () {
          return [
            ['credential', 'FailedAuthentication', ask(own, FRONT, '')],
            ['OnBehalfOf', 'InvalidRequest',
             ask(front(), BACK, '<wst:OnBehalfOf>' + theirs +
                 '</wst:OnBehalfOf>')],
            ['ActAs', 'InvalidRequest',
             ask(front(), BACK, '<wst14:ActAs xmlns:wst14="http://docs.' +
                 'oasis-open.org/ws-sx/ws-trust/200802">' + theirs +
                 '</wst14:ActAs>')]
          ];
        }
      };
    };
    const accepted = function (label, rows) {
      log.debug("Entering accepted().");
      rows.forEach(function (row) {
        t.check(row[2].status === HttpStatus.OK,
                label + ' (' + m + ', ' + row[0] + '). an assertion that ' +
                'stands is accepted', said(row[2]));
      });
      log.debug("Leaving accepted().");
    };
    const firstSaml = assertions({});
    accepted('S1', firstSaml.run());
    t.check(firstSaml.xml.every(function (xml) {
      return revokeById('SAML 2.0', xml);
    }), 'S2 (' + m + '). precondition: both assertions are revoked');
    firstSaml.run().forEach(function (row) {
      refused('S2', row);
    });
    const session = inMode(m, function () {
      return authn.startSession(fakeRes(), PERSON, ['pwd'], '1',
                                'password', {});
    });
    t.check(!!(session && session.id), 'S3 (' + m + '). precondition: a ' +
            'sign-on session was started', JSON.stringify(session &&
              Object.keys(session)));
    const ofSession = assertions({
      sessionIndex: String(session && session.id) });
    accepted('S3', ofSession.run());
    authn.endSessionById(String(session && session.id),
                         'wstrust_jwt_standing', 'admin');
    ofSession.run().forEach(function (row) {
      refused('S3', row);
    });
    const issuedFor = function (tokenType) {
      log.debug("Entering issuedFor().");
      const r = inMode(m, function () {
        return wstrust.handleRst(rst(saml2.buildSamlAssertion(PERSON, IDP, 5),
                                     FRONT, '', tokenType),
                                 'application/soap+xml', { base: AS_BASE });
      });
      const found = /<wst:RequestedSecurityToken>([\s\S]*?)<\/wst:Requested/
        .exec(String(r.body || ''));
      log.debug("Leaving issuedFor().");
      return found ? found[1] : '';
    };
    const oldSaml = issuedFor('http://docs.oasis-open.org/wss/oasis-wss-' +
                              'saml-token-profile-1.1#SAMLV1.1');
    t.check(revokeById('SAML 1.1', oldSaml), 'S4 (' + m + '). ' +
            'precondition: a SAML 1.1 assertion is revoked',
            oldSaml.slice(0, 160));
    refused('S4', ['OnBehalfOf', 'InvalidRequest',
                   ask(front(), BACK, '<wst:OnBehalfOf>' + oldSaml +
                       '</wst:OnBehalfOf>')]);

    // V: a ValidateTarget holding the token.
    const validate = function (token) {
      log.debug("Entering validate().");
      log.debug("Leaving validate().");
      return inMode(m, function () {
        return wstrust.handleRst(validateRst(front(), bst(token)),
                                 'application/soap+xml', { base: AS_BASE });
      });
    };
    const status = function (label, r, valid, code) {
      log.debug("Entering status().");
      const said = String(r.body || '');
      const ok = r.status === HttpStatus.OK && (valid
        ? /status\/valid</.test(said) && !r.errorCode
        : /status\/invalid</.test(said) && r.errorCode === code);
      t.check(ok, label + ' (' + m + '). wst:Status ' +
              (valid ? 'valid' : 'invalid, ' + code),
              r.status + ' ' + r.errorCode + ' ' + (/<wst:Code>[^<]*/
                .exec(said) || [''])[0] + ' ' + (/<wst:Reason>[^<]*/
                .exec(said) || [''])[0]);
      log.debug("Leaving status().");
    };
    const good = mint(FRONT);
    status('V1', validate(good), true, '');
    const gone = mint(FRONT);
    stats.revoke(jtiOf(gone), 'wstrust_jwt_standing');
    status('V2', validate(gone), false, CODE);
    const held = mint(FRONT);
    credentials.setAccountDisabled(PERSON, true);
    try {
      status('V3', validate(held), false, CODE);
    } finally {
      credentials.setAccountDisabled(PERSON, false);
    }
    const bits = mint(FRONT).split('.');
    status('V4', validate(bits[0] + '.' + bits[1] + '.' +
                          Buffer.from('not-a-signature').toString('base64url')),
           false, 'STS-WSTRUST-0091');

    // J: what this realm's key signs that is not a token.
    const signed = function (claims, header) {
      log.debug("Entering signed().");
      const now = Math.floor(Date.now() / 1000);
      const payload = Object.assign({ iss: String(oauth2.issuerOf(AS_BASE)),
        sub: helpers.subjectForName(PERSON), aud: FRONT, iat: now,
        exp: now + 300, jti: 'ws-j-' + process.pid + '-' +
          nodeCrypto.randomBytes(8).toString('hex') }, claims);
      Object.keys(payload).forEach(function (name) {
        if (payload[name] === undefined) {
          delete payload[name];
        }
      });
      log.debug("Leaving signed().");
      return inMode(m, function () {
        return helpers.signJwt(payload, {},
                               header ? { header: header } : undefined);
      });
    };
    status('J1', validate(signed({ iss: 'https://elsewhere.example' })),
           false, 'STS-WSTRUST-0091');
    status('J1', validate(signed({ events: { [LOGOUT_EVENT]: {} },
                                   sid: 'ws-sid' },
      { typ: 'logout+jwt' })), false, 'STS-WSTRUST-0091');
    status('J1', validate(signed({ typ: 'Refresh' })), false,
           'STS-WSTRUST-0091');
    status('J1', validate(signed({ sub: undefined, code: 'ws-code',
                                   state: 'ws-state' })),
           false, 'STS-WSTRUST-0091');
    status('J1', validate(signed({}, { typ: 'token-introspection+jwt' })),
           false, 'STS-WSTRUST-0091');
    status('J1', validate(signed({ vc: {
      '@context': ['https://www.w3.org/2018/credentials/v1'],
      type: ['VerifiableCredential'],
      credentialSubject: { id: 'did:example:ws-alice' } } })), false,
           'STS-WSTRUST-0091');
    status('J2', validate(signed({ cnf: { jkt: 'ws-jkt-' + process.pid },
                                   nonce: 'ws-nonce', azp: FRONT },
                                 { typ: 'dpop+id_token' })), true, '');
    // J3: a document of another kind that names a person is invalid here,
    // and product takes it neither as a credential nor inside OnBehalfOf
    // or ActAs. Development believes any JWT there, so it is not asked.
    const documents = [
      ['a Logout Token', { events: { [LOGOUT_EVENT]: {} }, sid: 'ws-sid' },
        { typ: 'logout+jwt' }],
      ['a Command Token', { command: 'suspend' }, { typ: 'command+jwt' }],
      ['a UserInfo response', { typ: 'UserInfo' }],
      ['a groups endpoint answer', { groups: ['g'], jti: undefined }],
      ['a JWT that names no client', { nonce: 'n' }],
      ['a statement with every member of an ID Token', { azp: FRONT },
        { typ: 'software-statement+jwt' }]
    ];
    documents.forEach(function (one) {
      status('J3 ' + one[0], validate(signed(one[1], one[2])), false,
             'STS-WSTRUST-0091');
      if (m !== 'product') {
        return;
      }
      const own = bst(signed(Object.assign({ aud: IDP }, one[1]), one[2]));
      const theirs = bst(signed(one[1], one[2]));
      [['credential', ask(own, FRONT, '')],
       ['OnBehalfOf', ask(front(), BACK, '<wst:OnBehalfOf>' + theirs +
         '</wst:OnBehalfOf>')],
       ['ActAs', ask(front(), BACK, '<wst14:ActAs xmlns:wst14="http://docs.' +
         'oasis-open.org/ws-sx/ws-trust/200802">' + theirs +
         '</wst14:ActAs>')]].forEach(function (seat) {
        t.check(seat[1].status === HttpStatus.INTERNAL_SERVER_ERROR &&
                seat[1].errorCode === 'STS-WSTRUST-0026',
                'J3 (' + m + '). ' + one[0] + ' as the ' + seat[0] +
                ' is refused, STS-WSTRUST-0026', said(seat[1]));
      });
    });

    // A: SAML assertions, and what is not a token.
    const SAML2 = 'http://docs.oasis-open.org/wss/oasis-wss-saml-token-' +
      'profile-1.1#SAMLV2.0';
    const SAML11 = 'http://docs.oasis-open.org/wss/oasis-wss-saml-token-' +
      'profile-1.1#SAMLV1.1';
    const issued = function (tokenType) {
      log.debug("Entering issued().");
      const r = inMode(m, function () {
        return wstrust.handleRst(rst(saml2.buildSamlAssertion(PERSON, IDP, 5),
                                     FRONT, '', tokenType),
                                 'application/soap+xml', { base: AS_BASE });
      });
      const found = /<wst:RequestedSecurityToken>([\s\S]*?)<\/wst:Requested/
        .exec(String(r.body || ''));
      log.debug("Leaving issued().");
      return found ? found[1] : '';
    };
    const validateXml = function (inner) {
      log.debug("Entering validateXml().");
      log.debug("Leaving validateXml().");
      return inMode(m, function () {
        return wstrust.handleRst(validateRst(front(), inner),
                                 'application/soap+xml', { base: AS_BASE });
      });
    };
    const issuer = String(oauth2.issuerOf(AS_BASE));
    const two = issued(SAML2);
    const eleven = issued(SAML11);
    t.check(/<saml:Assertion/.test(two) && /Assertion/.test(eleven),
            'A0 (' + m + '). precondition: a SAML 2.0 and a SAML 1.1 ' +
            'assertion were issued', two.slice(0, 120) + ' | ' +
            eleven.slice(0, 120));
    status('A1', validateXml(two), true, '');
    status('A1', validateXml(eleven), true, '');
    status('A2', validateXml(two.replace(/IssueInstant="[^"]*"/,
      'IssueInstant="2001-01-01T00:00:00Z"')), false, 'STS-WSTRUST-0093');
    status('A2', validateXml(two.replace(
      /<ds:Signature[\s\S]*<\/ds:Signature>/, '')), false,
           'STS-WSTRUST-0093');
    // Expired: built three hours ago, by the clock the builder reads.
    const realNow = Date.now;
    let expired = '';
    Date.now = function () {
      return realNow() - 3 * 3600 * 1000;
    };
    try {
      expired = saml2.buildSamlAssertion(PERSON, FRONT, 5, { issuer: issuer });
    } finally {
      Date.now = realNow;
    }
    status('A2', validateXml(expired), false, 'STS-WSTRUST-0093');
    const otherId = 'ws-other-' + process.pid;
    const other = realms.create({ id: otherId, name: otherId,
                                  description: 'Created by ' + __filename });
    let foreign = '';
    try {
      foreign = realms.run(other.realm, function () {
        return saml2.buildSamlAssertion(PERSON, FRONT, 5, { issuer: issuer });
      });
    } finally {
      extraRealms.push(otherId);
    }
    status('A2', validateXml(foreign), false, 'STS-WSTRUST-0093');
    status('A3', validateXml(saml2.buildSamlAssertion(PERSON, FRONT, 5,
      { issuer: 'https://elsewhere.example' })), false, 'STS-WSTRUST-0094');
    const revokedOne = issued(SAML2);
    const idOf = /<saml:Assertion[^>]* ID="([^"]+)"/.exec(revokedOne);
    const row = idOf ? stats.issuedArtifactsOfKind('SAML 2.0')
      .filter(function (one) {
        return one.identifier === idOf[1];
      })[0] : null;
    t.check(!!row && stats.revokeArtifact(row, 'wstrust_jwt_standing'),
            'A4 (' + m + '). precondition: the assertion is revoked',
            String(idOf && idOf[1]));
    status('A4', validateXml(revokedOne), false, CODE);
    const disabledOne = issued(SAML2);
    credentials.setAccountDisabled(PERSON, true);
    try {
      status('A4', validateXml(disabledOne), false, CODE);
    } finally {
      credentials.setAccountDisabled(PERSON, false);
    }
    status('A5', validateXml('not a token'), false, 'STS-WSTRUST-0092');
    status('A5', validateXml('<wsse:BinarySecurityToken ValueType="http://' +
      'docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-' +
      'profile-1.0#X509v3">' + Buffer.from('junk').toString('base64') +
      '</wsse:BinarySecurityToken>'), false, 'STS-WSTRUST-0092');

    // A6: a revoked SAML 1.1 assertion, an ended session, nobody's.
    const elevenGone = issued(SAML11);
    t.check(revokeById('SAML 1.1', elevenGone), 'A6 (' + m + '). ' +
            'precondition: a SAML 1.1 assertion is revoked');
    status('A6', validateXml(elevenGone), false, CODE);
    const later = inMode(m, function () {
      return authn.startSession(fakeRes(), PERSON, ['pwd'], '1',
                                'password', {});
    });
    const ofLater = saml2.buildSamlAssertion(PERSON, FRONT, 5,
      { sessionIndex: String(later && later.id), issuer: issuer });
    status('A6', validateXml(ofLater), true, '');
    authn.endSessionById(String(later && later.id), 'wstrust_jwt_standing',
                         'admin');
    status('A6', validateXml(ofLater), false, CODE);
    status('A6', validateXml(saml2.buildSamlAssertion('ws-nobody-' +
      process.pid, FRONT, 5, { issuer: issuer })), false, CODE);
    // A7: more than one token.
    const one = issued(SAML2);
    const another = issued(SAML2);
    status('A7', validateXml(one + another), false, 'STS-WSTRUST-0092');
    const forgedId = 'ws-forged-' + process.pid;
    const wrapped = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:' +
      '2.0:assertion" ID="' + forgedId + '" Version="2.0" IssueInstant="' +
      new Date().toISOString() + '"><saml:Issuer>' + issuer +
      '</saml:Issuer><saml:Subject><saml:NameID>ws-mallory</saml:NameID>' +
      '</saml:Subject><saml:Advice>' + one + '</saml:Advice>' +
      '</saml:Assertion>';
    status('A7', validateXml(wrapped), false, 'STS-WSTRUST-0092');
    status('A7', validateXml(one + bst(good)), false, 'STS-WSTRUST-0092');

    // R1: the realm's own name, at another base.
    const elsewhereBase = function (inner) {
      log.debug("Entering elsewhereBase().");
      log.debug("Leaving elsewhereBase().");
      return inMode(m, function () {
        // The requester's own assertion addressed to this IdP at that base,
        // which is what its credential's audience is held to.
        return wstrust.handleRst(validateRst(saml2.buildSamlAssertion(
          'ws-front', 'https://other.ws.example/sts', 5), inner),
                                 'application/soap+xml',
                                 { base: 'https://other.ws.example' });
      });
    };
    status('R1', elsewhereBase(saml2.buildSamlAssertion(PERSON, FRONT, 5)),
           true, '');
    status('R1', elsewhereBase(saml2.buildSamlAssertion(PERSON, FRONT, 5,
      { issuer: issuer })), false, 'STS-WSTRUST-0094');
    // R4: the pinned base's name, presented in a request at another one.
    // Both requests are ambient (`audit.withSource()`), as they are behind
    // the listener. With `global.publicBaseUrl` set, the name at the
    // ambient request's base is already the pinned one (`baseUrlOf()` pins
    // every base to it), so this row holds with or without `pinnedIssuer()`;
    // that one adds a name only where the management API is advertised on
    // a listener of its own.
    const PINNED = 'https://pinned.ws.example';
    const requestAt = function (base, fn) {
      log.debug("Entering requestAt(). " + base);
      const host = base.replace(/^https?:\/\//, '');
      const req = { protocol: 'https', url: '/sts', originalUrl: '/sts',
                    headers: { host: host }, socket: {},
                    get: function (name) {
                      return String(name).toLowerCase() === 'host'
                        ? host : undefined;
                    } };
      log.debug("Leaving requestAt().");
      return audit.withSource({ req: req }, fn);
    };
    // Each base with the realm's prefix, as `helpers.baseUrlOf()` gives it
    // behind the listener; the rows above pass the bare host.
    const prefix = String(realms.currentPrefix() || '');
    const pinnedAt = PINNED + prefix;
    const otherAt = 'https://other.ws.example' + prefix;
    const presentAt = function (inner) {
      log.debug("Entering presentAt().");
      log.debug("Leaving presentAt().");
      return requestAt(otherAt, function () {
        return inMode(m, function () {
          return wstrust.handleRst(validateRst(saml2.buildSamlAssertion(
            'ws-front', otherAt + '/sts', 5), inner), 'application/soap+xml',
                                   { base: otherAt });
        });
      });
    };
    const pinnedSet = config.setOverride('global.publicBaseUrl', PINNED);
    let pinnedOne = '';
    try {
      t.check(!pinnedSet || pinnedSet.ok !== false, 'R4 (' + m + '). ' +
              'precondition: global.publicBaseUrl is set',
              JSON.stringify(pinnedSet || {}).slice(0, 300));
      pinnedOne = requestAt(pinnedAt, function () {
        const r = inMode(m, function () {
          return wstrust.handleRst(rst(saml2.buildSamlAssertion(PERSON,
            pinnedAt + '/sts', 5), FRONT, '', SAML2), 'application/soap+xml',
                                   { base: pinnedAt });
        });
        const found = /<wst:RequestedSecurityToken>([\s\S]*?)<\/wst:Requested/
          .exec(String(r.body || ''));
        return found ? found[1] : '';
      });
      const pinnedName = String(oauth2.issuerOf(pinnedAt));
      t.check(pinnedOne.indexOf('>' + pinnedName + '</') > 0 &&
              pinnedName !== issuer, 'R4 (' + m + '). precondition: the ' +
              'assertion names the pinned base\'s issuer, ' + pinnedName,
              pinnedOne.slice(0, 300));
      status('R4', presentAt(pinnedOne), true, '');
    } finally {
      config.clearOverride('global.publicBaseUrl');
    }
    status('R4', presentAt(pinnedOne), false, 'STS-WSTRUST-0094');
    // R2: revoked, restored, revoked again.
    const rowOf = function (kind, xml) {
      log.debug("Entering rowOf().");
      const idOf = /(?:\sID|AssertionID)="([^"]+)"/.exec(xml);
      const row = idOf ? stats.issuedArtifactsOfKind(kind)
        .filter(function (one) {
          return one.identifier === idOf[1];
        })[0] : null;
      log.debug("Leaving rowOf().");
      return row || null;
    };
    const again = issued(SAML2);
    const againRow = rowOf('SAML 2.0', again);
    t.check(!!againRow &&
            stats.revokeArtifact(againRow, 'wstrust_jwt_standing'),
            'R2 (' + m + '). precondition: the assertion is revoked');
    status('R2', validateXml(again), false, CODE);
    t.check(stats.restoreArtifact(rowOf('SAML 2.0', again)),
            'R2 (' + m + '). precondition: the revocation is restored');
    status('R2', validateXml(again), true, '');
    t.check(stats.revokeArtifact(rowOf('SAML 2.0', again),
                                 'wstrust_jwt_standing'),
            'R2 (' + m + '). precondition: the assertion is revoked again');
    status('R2', validateXml(again), false, CODE);
    // R3: the clock skew on the register's row.
    const idOfAgain = (/\sID="([^"]+)"/.exec(again) || [])[1] || '';
    const expiresAt = Number(againRow && againRow.expiresAt) || 0;
    const skewMs = Math.max(0, Number(config.value('oauth2.clockSkewS'))) *
      1000;
    t.check(expiresAt > 0 && skewMs > 0, 'R3 (' + m + '). precondition: ' +
            'the assertion has an expiry and the realm a clock skew',
            expiresAt + ' ' + skewMs);
    // The purge walks every realm itself; whether the row is still there is
    // read afterwards in this realm, since a turn of the loop ends it.
    const purgeAt = async function (at, realm) {
      log.debug("Entering purgeAt().");
      await stats.purgeExpiredTokens(at);
      log.debug("Leaving purgeAt().");
      return realms.run(realm, function () {
        return stats.isAssertionRevoked('SAML 2.0', idOfAgain);
      });
    };
    rows3.push({ m: m, purgeAt: purgeAt, expiresAt: expiresAt,
                 skewMs: skewMs });

    // W4: development still believes a token it cannot verify.
    if (m === 'development') {
      const parts = mint(IDP).split('.');
      const forged = parts[0] + '.' + parts[1] + '.' +
        Buffer.from('not-a-signature').toString('base64url');
      const r = ask(bst(forged), FRONT, '');
      t.check(r.status === HttpStatus.OK,
              'W4 (development). a JWT that does not verify is believed, ' +
              'as before', said(r));
    }
  });
  log.debug("Leaving seats().");
}

async function skewRows(t, realm) {
  log.debug("Entering skewRows().");
  // Every "kept" before any "dropped": the two modes' assertions may expire
  // within a second of each other, and a purge past one's skew is past the
  // other's expiry too.
  for (const one of rows3) {
    const within = await one.purgeAt(one.expiresAt + one.skewMs - 1000,
                                     realm);
    t.check(within === true, 'R3 (' + one.m + '). the revocation is kept ' +
            'for the clock skew past the assertion\'s expiry');
  }
  for (const one of rows3) {
    const after = await one.purgeAt(one.expiresAt + one.skewMs + 1000,
                                    realm);
    t.check(after === false, 'R3 (' + one.m + '). and dropped after it');
  }
  log.debug("Leaving skewRows().");
}

async function run(t) {
  log.debug("Entering run().");
  const id = 'ws-' + process.pid;
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug("Leaving run().");
    return undefined;
  }
  const before = t.failures().length;
  try {
    realms.run(made.realm, function () {
      fixtures(t);
      seats(t);
    });
    await skewRows(t, made.realm);
  } finally {
    // Removed on a pass, kept on a failure for the post-mortem.
    const all = [id].concat(extraRealms);
    if (t.failures().length === before) {
      all.forEach(function (one) {
        realms.remove(one);
      });
    } else {
      t.log.warn('the realms ' + JSON.stringify(all) + ' are kept: this ' +
                 'run failed');
    }
  }
  log.debug("Leaving run().");
  return undefined;
}

module.exports = {
  name: 'wstrust_jwt_standing',
  describe: 'a JWT of this service is taken at WS-Trust, as the ' +
            'credential or inside OnBehalfOf / ActAs, only while it still ' +
            'stands: not revoked, its person not disabled; and a ' +
            'ValidateTarget holding one is valid only then',
  run: run
};
