// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: wstrust_jwt_claims.js
//
// ===========================================================================
// THE JWT A WS-TRUST RST ASKS FOR FOLLOWS RFC 9068 AND RFC 8693 IN ITS
// STRUCTURE AND CLAIMS (#476), and nothing else about WS-Trust changes.
//
// rcbj: "follow RFC-9068 and OAuth2 Token Exchange spec for claims in the
// JWT", and only for "response token JWT structure and contents". So, through
// `handleRst()` with `wst:TokenType` urn:ietf:params:oauth:token-type:jwt, in
// both modes:
//
//   J1. a person's own token: `typ: at+jwt`, iss / sub (`urn:uuid:`) / aud
//       (the AppliesTo) / iat / exp (the RSTR's wst:Lifetime) / jti, and NO
//       client_id: a person asking for themselves has no client (the
//       exception `ws-trust/CLAUDE.md` records), and no act;
//   J2. an application's own token: `client_id` its client_id;
//   J3. ActAs: `client_id` the requester, `act` naming it as RFC 8693
//       section 4.1 has it, in this service's OAuth shape (#471): `iss` this
//       token's own, the client named `urn:sts:client:<id>` in product (RFC
//       9700 mode) and bare in development;
//   J4. an ActAs of an ActAs assertion: `act` nests, the current actor
//       outermost, `iss` at every level;
//   J5. OnBehalfOf: `client_id` the requester, no `act`;
//   J6. and the SAML assertion an ActAs asks for is untouched: its
//       Delegation Restriction names the applications by their bare
//       identifiers in both modes.
//
// AND A JWT THIS STS ISSUED IS ACCEPTED INSIDE OnBehalfOf / ActAs (#477):
//
//   K1. a chain in JWTs — a person's own JWT for the front end, ActAs of it
//       for the back end, ActAs of THAT for the last tier — in both modes:
//       the subject carried, `act` nesting, the register consuming each
//       JWT's `jti`; and a SAML assertion asked for with a JWT inside names
//       the JWT's actors in its Delegation Restriction;
//   K2. product refuses a JWT that does not verify, one another issuer
//       signed, an expired one (`wst:ExpiredData`) and one naming nobody,
//       each by its own code; development believes a tampered one, as it
//       believes a NameID.
//
// AND A JWT THIS STS ISSUED IS ACCEPTED AS THE REQUESTER'S CREDENTIAL
// (#519), in the security header, beside a UsernameToken and an assertion:
//
//   R1. a tier's own JWT (issued to it, for itself) authenticates it on an
//       OnBehalfOf for every issued type — the SAML 2.0 and SAML 1.1
//       assertions and the JWT about the person, the JWT's client_id the
//       tier's application, so the requester was read from the JWT;
//   R2. a SAML assertion issued on a JWT credential states PreviousSession;
//   R3. product refuses a JWT credential that does not verify, one another
//       issuer signed, an expired one (`wst:ExpiredData`) and one naming
//       nobody, each by its own code, as FailedAuthentication; development
//       believes a tampered one;
//   R4. a JWT inside OnBehalfOf is not the requester's credential: with
//       nothing in the security header product still refuses
//       (STS-WSTRUST-0009).
//   R5. a JWT that names a key (`cnf`) is accepted in product only on the
//       connection made with the certificate it is bound to;
//
// AND AN APPLICATION AUTHENTICATES AS ITSELF, WITH NO PERSON ENTRY (#519,
// section S; rcbj: no service account beside the application):
//
//   S1. a UsernameToken naming the application, with one of its client
//       secrets, is issued its own JWT: sub its client subject
//       (`urn:sts:client:` in product, bare in development), client_id its
//       own, and no person of its name is made;
//   S2. product refuses a wrong secret with the fault a wrong password gets
//       (STS-WSTRUST-0003); both modes refuse the reserved `invalid`;
//   S3. the application's own JWT, and its own SAML 2.0 and SAML 1.1
//       assertions, authenticate it in the security header on an
//       OnBehalfOf, and the token issued names it as the client;
//   S4. after all of it the directory still holds no person of its name.
//
// AND A TOKEN AS THE CREDENTIAL MUST BE ADDRESSED TO ITS HOLDER OR TO THE
// IdP (#519, section T; rcbj: "A caller's credential AppliesTo element can
// either be the audience registered in the application object or a generic
// audience that references the IdP"):
//
//   T1. product refuses a token about a person addressed to an application
//       (STS-WSTRUST-0032, FailedAuthentication) — the tier holding it is
//       not that person; development accepts it, verifying nothing;
//   T2. an RST whose AppliesTo is the IdP's own name is issued in product
//       (not #496's unregistered AppliesTo), for every name it answers to;
//   T3. and that token is accepted as the person's credential.
//
// AND THE REGISTER'S ROW FOR EACH ACT SAYS WHAT HAPPENED (section N):
//
//   N1. an ActAs act's note says the token issued names who acted — the
//       Delegation Restriction for an assertion, the nested `act` for a
//       JWT (#478; it said no ActAs token carried that);
//   N2. an OnBehalfOf act's note says the token adds nobody;
//   N3. the consumed token's note follows the mode: VERIFIED in product
//       (an assertion's certificate and Conditions, a JWT's key, issuer and
//       exp), NOT verified in development (#479);
//   N4. the row's authorizedBy is in WS-Trust's words: the application the
//       AppliesTo names and the token inside the element, never RFC 8693's
//       "subject token" (#481).
//
// Every JWT verifies with this realm's own key (`helpers.verifyOwnJws()`),
// and its `iss` — and every `act` entry's — is the realm's OAuth issuer at
// the request's base (#480), not `wstrust.issuer`.
// IN PROCESS, in a throwaway realm, for `wstrust_fault_codes.js`'s reason:
// the two modes' answers differ, and a job over HTTP runs in one.
// ===========================================================================

delete process.env.CONFIG_FILE;

// An address compared by parsing it, not searched for as text
// (`protocol/url_match.js`).
const urls = require('./protocol/url_match.js');
const nodeCrypto = require('crypto');

const config = require('../common/config');
const realms = require('../common/realms');
const HttpStatus = require('../common/http_status');
require('../common/app');
// The ended-client check the composition root installs (#3426), so this
// file's product rows do not depend on another file having loaded the root.
require('./tools/ended_check');
const applications = require('../common/applications');
const dir = require('../ldap/ldap_server');
const helpers = require('../common/helpers');
const stats = require('../common/admin_stats');
// Arms `issuance_gate.js`'s decider, the PEP the role gate and the
// delegation questions go to.
require('../xacml/xacml_role_pep');

const log = require('bunyan').createLogger({ name: 'wstrust_jwt_claims',
  level: process.env.LOG_LEVEL || 'info' });

const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
const JWT = 'urn:ietf:params:oauth:token-type:jwt';
const BACK = 'https://wj-back.example';
const FINAL = 'https://wj-final.example';
const FRONT = 'https://wj-front.example';
// The base the RSTs are handed, as the route hands its request's (#480).
const AS_BASE = 'https://sts.wj.example';
// A requester's credential is addressed to this IdP (#519): its WS-Trust
// endpoint at that base, one of the audiences a credential may carry.
const IDP = AS_BASE + '/sts';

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

// An Issue for `appliesTo` asking for `tokenType`, the requester's
// credential in the security header and `body` in the RST.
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

function actAs(inner) {
  log.debug("Entering actAs().");
  log.debug("Leaving actAs().");
  return '<wst14:ActAs xmlns:wst14="http://docs.oasis-open.org/ws-sx/' +
    'ws-trust/200802">' + inner + '</wst14:ActAs>';
}

function onBehalfOf(inner) {
  log.debug("Entering onBehalfOf().");
  log.debug("Leaving onBehalfOf().");
  return '<wst:OnBehalfOf>' + inner + '</wst:OnBehalfOf>';
}

// The JWT out of an RSTR, its header and claims, verified with this realm's
// own key; and the RSTR's wst:Lifetime.
function jwtOf(r) {
  log.debug("Entering jwtOf().");
  const body = String(r && r.body || '');
  const m = /<wsse:BinarySecurityToken[^>]*>([^<]+)<\/wsse:BinarySecurityToken>/
    .exec(body);
  if (!m) {
    log.debug("Leaving jwtOf(). No JWT.");
    return { token: '', header: {}, claims: {}, verified: false,
             expires: NaN, body: body };
  }
  const token = m[1].trim();
  const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64url')
    .toString('utf8'));
  const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
    .toString('utf8'));
  let verified = false;
  try {
    verified = !!helpers.verifyOwnJws(token);
  } catch (e) {
    log.debug("Caught in jwtOf(): " + ((e && e.message) || e));
    verified = false;
  }
  const expires = /<wsu:Expires>([^<]+)<\/wsu:Expires>/.exec(body);
  log.debug("Leaving jwtOf().");
  return { token: token, header: header, claims: claims, verified: verified,
           expires: expires ? Date.parse(expires[1]) : NaN, body: body };
}

function assertionOf(r) {
  log.debug("Entering assertionOf().");
  const m = /<wst:RequestedSecurityToken>([\s\S]*?)<\/wst:RequestedSecurityToken>/
    .exec(String(r && r.body || ''));
  log.debug("Leaving assertionOf().");
  return m ? m[1] : '';
}

function fixtures(t) {
  log.debug("Entering fixtures().");
  ['wj-alice'].forEach(function (name) {
    dir.createUser(name, { invent: false });
  });
  const app = function (identifier, fields) {
    log.debug("Entering app().");
    log.debug("Leaving app().");
    return applications.createApplication({ identifier: identifier,
      protocols: ['wstrust'], fields: fields });
  };
  const made = [
    app('wj-back', { wstrustAppliesTo: [BACK],
                     appAllowedToDelegateTo: ['wj-final'] }),
    app('wj-final', { wstrustAppliesTo: [FINAL] }),
    // A client_id unlike its identifier, so the claim is seen to be the
    // registered client_id and not the entry's name.
    app('wj-front', { oauthClientId: 'wj-front-client',
                      wstrustAppliesTo: [FRONT],
                      appAllowedToDelegateTo: ['wj-back'],
                      appDelegationSemantics: ['delegation',
                                               'impersonation'] })
  ];
  t.check(made.every(function (one) { return one && one.ok; }),
          'precondition: the applications were created',
          JSON.stringify(made.filter(function (one) { return !one.ok; })));
  log.debug("Leaving fixtures().");
}

function inBothModes(t) {
  log.debug("Entering inBothModes().");
  const wstrust = require('../ws-trust/wstrust');
  const saml2 = require('../saml/saml2');
  const signed = function (name, audience) {
    log.debug("Entering signed().");
    log.debug("Leaving signed().");
    return saml2.buildSamlAssertion(name, audience, 5);
  };
  ['development', 'product'].forEach(function (m) {
    t.log.info('=== ' + m + ' mode ===');
    const product = m === 'product';
    const ask = function (requester, appliesTo, body, tokenType) {
      log.debug("Entering ask().");
      log.debug("Leaving ask().");
      return inMode(m, function () {
        return wstrust.handleRst(rst(signed(requester, IDP),
                                     appliesTo, body, tokenType),
                                 'application/soap+xml', { base: AS_BASE });
      });
    };
    // The realm's OAuth issuer at the request's base (#480): what
    // /.well-known/oauth-authorization-server publishes there.
    const issuer = String(require('../oauth-oidc/oauth2').issuerOf(AS_BASE));
    const front = product ? 'urn:sts:client:wj-front-client'
                          : 'wj-front-client';
    const back = product ? 'urn:sts:client:wj-back' : 'wj-back';
    const aliceSub = helpers.subjectForName('wj-alice');

    let r = ask('wj-alice', BACK, '', JWT);
    let j = jwtOf(r);
    t.check(r.status === HttpStatus.OK && j.verified && j.header
      .typ === 'at+jwt' &&
            j.claims.iss === issuer && j.claims.sub === aliceSub &&
            /^urn:uuid:/.test(String(j.claims.sub)) &&
            j.claims.aud === BACK && typeof j.claims.iat === 'number' &&
            typeof j.claims.jti === 'string' && j.claims.jti.length > 0 &&
            Math.abs(j.claims.exp * 1000 - j.expires) <= 2000 &&
            j.claims.client_id === undefined && j.claims.act === undefined,
            'J1 (' + m + '). a person\'s own JWT: typ at+jwt, RFC 9068\'s ' +
            'claims, exp the wst:Lifetime, no client_id (a person has no ' +
            'client) and no act', r.status + ' ' + JSON.stringify(j.header) +
            ' ' + JSON.stringify(j.claims) + ' ' + j.body.slice(0, 300));

    r = ask('wj-front', BACK, '', JWT);
    j = jwtOf(r);
    t.check(r.status === HttpStatus.OK && j.verified &&
            j.claims.client_id === 'wj-front-client' &&
            j.claims.act === undefined,
            'J2 (' + m + '). an application\'s own JWT: client_id its ' +
            'registered client_id', JSON.stringify(j.claims));

    r = ask('wj-front', BACK, actAs(signed('wj-alice', 'wj-front')), JWT);
    j = jwtOf(r);
    t.check(r.status === HttpStatus.OK && j.verified && j.header
      .typ === 'at+jwt' &&
            j.claims.sub === aliceSub && j.claims.aud === BACK &&
            j.claims.client_id === 'wj-front-client' &&
            JSON.stringify(j.claims.act) ===
              JSON.stringify({ sub: front, iss: issuer }),
            'J3 (' + m + '). ActAs: client_id the requester, act {sub: ' +
            front + ', iss}', JSON.stringify(j.claims) + ' ' +
            j.body.slice(0, 300));

    // The first hop as a SAML assertion, then an ActAs of it as a JWT.
    r = ask('wj-front', BACK, actAs(signed('wj-alice', 'wj-front')), '');
    const hop1 = assertionOf(r);
    const named = [];
    const re = /<del:Delegate[^>]*><saml:NameID[^>]*>([^<]+)</g;
    for (let d = re.exec(hop1); d; d = re.exec(hop1)) {
      named.push(d[1]);
    }
    t.check(r.status === HttpStatus.OK && JSON
      .stringify(named) === '["wj-front"]',
            'J6 (' + m + '). the SAML assertion an ActAs asks for is ' +
            'untouched: its Delegation Restriction names the bare ' +
            'identifier', JSON.stringify(named));
    r = ask('wj-back', FINAL, actAs(hop1), JWT);
    j = jwtOf(r);
    t.check(r.status === HttpStatus.OK && j.verified &&
            j.claims.client_id === 'wj-back' &&
            JSON.stringify(j.claims.act) === JSON.stringify(
              { sub: back, iss: issuer, act: { sub: front, iss: issuer } }),
            'J4 (' + m + '). an ActAs of an ActAs assertion: act nests, the ' +
            'current actor outermost, iss at every level',
            JSON.stringify(j.claims.act) + ' ' + j.body.slice(0, 300));

    r = ask('wj-front', BACK, onBehalfOf(signed('wj-alice', 'wj-front')),
            JWT);
    j = jwtOf(r);
    t.check(r.status === HttpStatus.OK && j.verified &&
            j.claims.sub === aliceSub &&
            j.claims.client_id === 'wj-front-client' &&
            j.claims.act === undefined,
            'J5 (' + m + '). OnBehalfOf: client_id the requester and no act',
            JSON.stringify(j.claims) + ' ' + j.body.slice(0, 300));
  });
  log.debug("Leaving inBothModes().");
}

// K. A JWT this STS issued, inside OnBehalfOf / ActAs (#477).
function jwtInside(t) {
  log.debug("Entering jwtInside().");
  const wstrust = require('../ws-trust/wstrust');
  const saml2 = require('../saml/saml2');
  const delegation = require('../common/delegation');
  const signed = function (name, audience) {
    log.debug("Entering signed().");
    log.debug("Leaving signed().");
    return saml2.buildSamlAssertion(name, audience, 5);
  };
  const bst = function (token) {
    log.debug("Entering bst().");
    log.debug("Leaving bst().");
    return '<wsse:BinarySecurityToken ValueType="' + JWT + '">' + token +
      '</wsse:BinarySecurityToken>';
  };
  ['development', 'product'].forEach(function (m) {
    t.log.info('=== K. a JWT inside ActAs, ' + m + ' mode ===');
    const product = m === 'product';
    const ask = function (requester, appliesTo, body, tokenType) {
      log.debug("Entering ask().");
      log.debug("Leaving ask().");
      return inMode(m, function () {
        return wstrust.handleRst(rst(signed(requester, IDP),
                                     appliesTo, body, tokenType),
                                 'application/soap+xml', { base: AS_BASE });
      });
    };
    // The realm's OAuth issuer at the request's base (#480): what
    // /.well-known/oauth-authorization-server publishes there.
    const issuer = String(require('../oauth-oidc/oauth2').issuerOf(AS_BASE));
    const front = product ? 'urn:sts:client:wj-front-client'
                          : 'wj-front-client';
    const back = product ? 'urn:sts:client:wj-back' : 'wj-back';
    const aliceSub = helpers.subjectForName('wj-alice');

    const own = jwtOf(ask('wj-alice', FRONT, '', JWT));
    let r = ask('wj-front', BACK, actAs(bst(own.token)), JWT);
    const hop1 = jwtOf(r);
    const consumed = function (jti) {
      log.debug("Entering consumed().");
      const row = (delegation.list ? delegation.list() : [])
        .filter(function (one) {
          return (one.consumed || []).some(function (c) {
            return c.identifier === jti;
          });
        });
      log.debug("Leaving consumed().");
      return row.length;
    };
    t.check(r.status === HttpStatus.OK && hop1.verified &&
            hop1.claims.sub === aliceSub && hop1.claims.aud === BACK &&
            JSON.stringify(hop1.claims.act) ===
              JSON.stringify({ sub: front, iss: issuer }),
            'K1a (' + m + '). ActAs of a person\'s own JWT: the subject ' +
            'carried, act naming the requester',
            r.status + ' ' + JSON.stringify(hop1.claims) + ' ' +
            hop1.body.slice(0, 400));
    r = ask('wj-back', FINAL, actAs(bst(hop1.token)), JWT);
    const hop2 = jwtOf(r);
    t.check(r.status === HttpStatus.OK && hop2.verified &&
            hop2.claims.sub === aliceSub &&
            JSON.stringify(hop2.claims.act) === JSON.stringify(
              { sub: back, iss: issuer, act: { sub: front, iss: issuer } }),
            'K1b (' + m + '). ActAs of an ActAs JWT: act nests, the JWT\'s ' +
            'actors read back from its act', JSON.stringify(hop2.claims.act) +
            ' ' + hop2.body.slice(0, 400));
    t.check(!delegation.list || consumed(hop1.claims.jti) >= 1,
            'K1c (' + m + '). the register records the JWT\'s jti as what ' +
            'the act consumed', String(hop1.claims.jti));
    r = ask('wj-back', FINAL, actAs(bst(hop1.token)), '');
    const named = [];
    const re = /<del:Delegate[^>]*><saml:NameID[^>]*>([^<]+)</g;
    const xml = assertionOf(r);
    for (let d = re.exec(xml); d; d = re.exec(xml)) {
      named.push(d[1]);
    }
    t.check(r.status === HttpStatus.OK &&
            JSON.stringify(named) === '["wj-front","wj-back"]' &&
            xml.indexOf('<saml:NameID') >= 0,
            'K1d (' + m + '). a SAML assertion asked for with a JWT inside ' +
            'names the JWT\'s actor and the requester, by bare identifier',
            JSON.stringify(named) + ' ' + r.status);

    // Refusals: a tampered JWT, another issuer, an expired one, nobody.
    const parts = own.token.split('.');
    const tamperedClaims = Object.assign({}, own.claims,
                                         { name: 'someone-else' });
    const tampered = parts[0] + '.' + Buffer.from(JSON.stringify(
      tamperedClaims)).toString('base64url') + '.' + parts[2];
    const now = Math.floor(Date.now() / 1000);
    const sign = function (claims) {
      log.debug("Entering sign().");
      log.debug("Leaving sign().");
      return helpers.signJwtAs(claims, 'RS256', null,
        { header: { typ: 'at+jwt' } });
    };
    const base = { sub: aliceSub, aud: FRONT, iat: now, exp: now + 300,
                   jti: 'wj-k2-' + m, iss: issuer };
    const cases = [
      ['K2a', 'a JWT whose signature does not verify', tampered,
       'STS-WSTRUST-0026', 'InvalidRequest'],
      ['K2b', 'a JWT another issuer named',
       sign(Object.assign({}, base, { iss: 'https://elsewhere.example' })),
       'STS-WSTRUST-0026', 'InvalidRequest'],
      ['K2c', 'an expired JWT',
       sign(Object.assign({}, base, { iat: now - 7200, exp: now - 3600 })),
       'STS-WSTRUST-0027', 'ExpiredData'],
      ['K2d', 'a JWT naming nobody this directory holds',
       sign(Object.assign({}, base, {
         sub: 'urn:uuid:00000000-0000-4000-8000-000000000000' })),
       'STS-WSTRUST-0028', 'InvalidRequest']
    ];
    cases.forEach(function (one) {
      r = ask('wj-front', BACK, actAs(bst(one[2])), JWT);
      if (product) {
        t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
          .errorCode === one[3] &&
                new RegExp('wst:' + one[4] + '<').test(String(r.body)),
                one[0] + ' (product). ' + one[1] + ' is refused: ' + one[3] +
                ', wst:' + one[4], r.status + ' ' + r.errorCode + ' ' +
                String(r.body).slice(0, 400));
      } else if (one[0] === 'K2a') {
        t.check(r.status === HttpStatus.OK,
                'K2a (development). a tampered JWT is believed, as a NameID ' +
                'is', r.status + ' ' + String(r.body).slice(0, 300));
      }
    });
  });
  log.debug("Leaving jwtInside().");
}

// M. RFC 8693 section 4.4's `may_act` on a JWT inside OnBehalfOf / ActAs
// (#747). The token exchange refuses, in every mode, a verified subject
// token whose `may_act` names somebody other than the actor; WS-Trust puts
// the same two facts to the same policy rule, the requester in the
// actor's seat. Read only off a token that VERIFIES, as the exchange reads
// it: development believes an unverified JWT's subject and still does not
// take its `may_act` as the subject's word.
function mayActInside(t) {
  log.debug("Entering mayActInside().");
  const wstrust = require('../ws-trust/wstrust');
  const saml2 = require('../saml/saml2');
  const signed = function (name, audience) {
    log.debug("Entering signed().");
    log.debug("Leaving signed().");
    return saml2.buildSamlAssertion(name, audience, 5);
  };
  const bst = function (token) {
    log.debug("Entering bst().");
    log.debug("Leaving bst().");
    return '<wsse:BinarySecurityToken ValueType="' + JWT + '">' + token +
      '</wsse:BinarySecurityToken>';
  };
  const sign = function (claims) {
    log.debug("Entering sign().");
    log.debug("Leaving sign().");
    return helpers.signJwtAs(claims, 'RS256', null,
        { header: { typ: 'at+jwt' } });
  };
  ['development', 'product'].forEach(function (m) {
    t.log.info('=== M. may_act inside OnBehalfOf / ActAs, ' + m + ' ===');
    const ask = function (body, tokenType) {
      log.debug("Entering ask().");
      log.debug("Leaving ask().");
      return inMode(m, function () {
        return wstrust.handleRst(rst(signed('wj-front', IDP), BACK, body,
                                     tokenType),
                                 'application/soap+xml', { base: AS_BASE });
      });
    };
    const issuer = String(require('../oauth-oidc/oauth2').issuerOf(AS_BASE));
    const now = Math.floor(Date.now() / 1000);
    const jwt = function (jti, mayAct) {
      log.debug("Entering jwt().");
      const claims = { sub: helpers.subjectForName('wj-alice'), aud: FRONT,
                       iat: now, exp: now + 300, iss: issuer,
                       jti: 'wj-m-' + m + '-' + jti };
      if (mayAct) {
        claims.may_act = mayAct;
      }
      log.debug("Leaving jwt().");
      return sign(claims);
    };
    const elsewhere = { sub: 'wj-somebody-else' };
    [['ActAs', actAs], ['OnBehalfOf', onBehalfOf]].forEach(function (pair) {
      const via = pair[0];
      const wrap = pair[1];
      [['a JWT', JWT], ['a SAML assertion', '']].forEach(function (asked) {
        let r = ask(wrap(bst(jwt(via + '-1' + asked[1], elsewhere))),
                    asked[1]);
        t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
          .errorCode === 'STS-WSTRUST-0033' &&
                /wst:RequestFailed</.test(String(r.body)),
                'M1 (' + m + ', ' + via + ', ' + asked[0] + '). a JWT ' +
                'whose may_act names somebody other than the requester is ' +
                'refused in every mode: STS-WSTRUST-0033, wst:RequestFailed',
                r.status + ' ' + r.errorCode + ' ' +
                String(r.body).slice(0, 400));
        [['its client_id', { sub: 'wj-front-client' }],
         ['its client subject', { sub: 'urn:sts:client:wj-front-client' }]]
          .forEach(function (named) {
            r = ask(wrap(bst(jwt(via + '-2' + named[0] + asked[1],
                                 named[1]))), asked[1]);
            t.check(r.status === HttpStatus.OK,
                    'M2 (' + m + ', ' + via + ', ' + asked[0] + '). a ' +
                    'may_act naming the requester by ' + named[0] + ' is ' +
                    'accepted', r.status + ' ' + r.errorCode + ' ' +
                    String(r.body).slice(0, 400));
          });
        r = ask(wrap(bst(jwt(via + '-3' + asked[1], null))), asked[1]);
        t.check(r.status === HttpStatus.OK,
                'M3 (' + m + ', ' + via + ', ' + asked[0] + '). a JWT with ' +
                'no may_act is decided as before', r.status + ' ' +
                r.errorCode + ' ' + String(r.body).slice(0, 400));
      });
      // A may_act naming the requester under ANOTHER issuer: the claim's
      // `iss` must match too (`mayActNames()`), and a requester that
      // authenticated with an assertion has no OAuth issuer to match.
      let r = ask(wrap(bst(jwt(via + '-4', { sub: 'wj-front-client',
                                             iss: 'https://other.example' }))),
                  JWT);
      t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
        .errorCode === 'STS-WSTRUST-0033',
              'M4 (' + m + ', ' + via + '). a may_act whose iss is not the ' +
              'actor\'s is refused', r.status + ' ' + r.errorCode);
      // An UNVERIFIED JWT's may_act is nobody's word: development reads the
      // token for its subject and decides without the claim, as the
      // exchange does with a subject_token it cannot verify; product
      // refuses the token itself (STS-WSTRUST-0026).
      const good = jwt(via + '-5', elsewhere).split('.');
      const forged = good[0] + '.' + good[1] + '.' +
        Buffer.from('not-the-signature').toString('base64url');
      r = ask(wrap(bst(forged)), JWT);
      t.check(m === 'product'
        ? (r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
          .errorCode === 'STS-WSTRUST-0026')
        : r.status === HttpStatus.OK,
              'M5 (' + m + ', ' + via + '). an unverified JWT\'s may_act ' +
              'is not read: ' + (m === 'product'
                ? 'the token is refused (STS-WSTRUST-0026)'
                : 'development decides without it'),
              r.status + ' ' + r.errorCode + ' ' +
              String(r.body).slice(0, 300));
    });
    // And a SAML assertion inside the element carries no may_act: unchanged.
    const r = ask(actAs(signed('wj-alice', 'wj-front')), JWT);
    t.check(r.status === HttpStatus.OK,
            'M6 (' + m + '). a SAML assertion inside ActAs is unchanged',
            r.status + ' ' + r.errorCode);
  });
  log.debug("Leaving mayActInside().");
}

// R. A JWT this STS issued, as the requester's credential (#519).
function jwtCredential(t) {
  log.debug("Entering jwtCredential().");
  const wstrust = require('../ws-trust/wstrust');
  const saml2 = require('../saml/saml2');
  const SAML11 = 'http://docs.oasis-open.org/wss/oasis-wss-saml-token-' +
    'profile-1.1#SAMLV1.1';
  const SAML2 = 'http://docs.oasis-open.org/wss/oasis-wss-saml-token-' +
    'profile-1.1#SAMLV2.0';
  const bst = function (token) {
    log.debug("Entering bst().");
    log.debug("Leaving bst().");
    return '<wsse:BinarySecurityToken ValueType="' + JWT + '">' + token +
      '</wsse:BinarySecurityToken>';
  };
  // The tier authenticates as a person entry of its own name, the service
  // account `ws-trust/CLAUDE.md` describes; development may have made it
  // already from an earlier section's sign-in.
  if (!helpers.subjectForName('wj-front')) {
    dir.createUser('wj-front', { invent: false });
  }
  ['development', 'product'].forEach(function (m) {
    t.log.info('=== R. a JWT as the requester\'s credential, ' + m +
               ' mode ===');
    const product = m === 'product';
    const ask = function (security, appliesTo, body, tokenType) {
      log.debug("Entering ask().");
      log.debug("Leaving ask().");
      return inMode(m, function () {
        return wstrust.handleRst(rst(security, appliesTo, body, tokenType),
                                 'application/soap+xml', { base: AS_BASE });
      });
    };
    const issuer = String(require('../oauth-oidc/oauth2').issuerOf(AS_BASE));
    const aliceSub = helpers.subjectForName('wj-alice');
    // The tier's own JWT, for itself (rcbj's decision on #519).
    const own = jwtOf(ask(saml2.buildSamlAssertion('wj-front',
                                                    IDP, 5),
                          FRONT, '', JWT));
    t.check(own.verified &&
            own.claims.sub === helpers.subjectForName('wj-front') &&
            own.claims.aud === FRONT,
            'R0 (' + m + '). precondition: the tier\'s own JWT, about itself ' +
            'and for itself', JSON.stringify(own.claims));
    const about = onBehalfOf(saml2.buildSamlAssertion('wj-alice', 'wj-front',
                                                       5));
    [['SAML 2.0', SAML2], ['SAML 1.1', SAML11], ['JWT', JWT]]
      .forEach(function (kind) {
        const r = ask(bst(own.token), BACK, about, kind[1]);
        const body = String(r.body || '');
        let ok = r.status === HttpStatus.OK;
        if (kind[1] === JWT) {
          const out = jwtOf(r);
          ok = ok && out.verified && out.claims.sub === aliceSub &&
            out.claims.aud === BACK &&
            out.claims.client_id === 'wj-front-client';
        } else {
          ok = ok && body.indexOf('wj-alice') > 0 &&
            urls.namesAddress(body, BACK);
        }
        t.check(ok, 'R1 (' + m + ', ' + kind[0] + '). the tier\'s own JWT ' +
                'in the security header authenticates its OnBehalfOf',
                r.status + ' ' + r.errorCode + ' ' + body.slice(0, 400));
      });
    let r = ask(bst(own.token), FRONT, '', SAML2);
    t.check(r.status === HttpStatus.OK &&
            /classes:PreviousSession</.test(String(r.body)),
            'R2 (' + m + '). a SAML assertion issued on a JWT credential ' +
            'states PreviousSession', String(r.body).slice(0, 400));

    const parts = own.token.split('.');
    const tampered = parts[0] + '.' + Buffer.from(JSON.stringify(
      Object.assign({}, own.claims, { name: 'someone-else' })))
      .toString('base64url') + '.' + parts[2];
    const now = Math.floor(Date.now() / 1000);
    const sign = function (claims) {
      log.debug("Entering sign().");
      log.debug("Leaving sign().");
      return helpers.signJwtAs(claims, 'RS256', null,
        { header: { typ: 'at+jwt' } });
    };
    const base = { sub: own.claims.sub, aud: FRONT, iat: now, exp: now + 300,
                   jti: 'wj-r3-' + m, iss: issuer };
    [['R3a', 'a JWT whose signature does not verify', tampered,
      'STS-WSTRUST-0026', 'FailedAuthentication'],
     ['R3b', 'a JWT another issuer named',
      sign(Object.assign({}, base, { iss: 'https://elsewhere.example' })),
      'STS-WSTRUST-0026', 'FailedAuthentication'],
     ['R3c', 'an expired JWT',
      sign(Object.assign({}, base, { iat: now - 7200, exp: now - 3600 })),
      'STS-WSTRUST-0027', 'ExpiredData'],
     ['R3d', 'a JWT naming nobody this directory holds',
      sign(Object.assign({}, base, {
        sub: 'urn:uuid:00000000-0000-4000-8000-000000000000' })),
      'STS-WSTRUST-0028', 'FailedAuthentication']].forEach(function (one) {
      r = ask(bst(one[2]), BACK, about, JWT);
      if (product) {
        t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
          .errorCode === one[3] &&
                new RegExp('wst:' + one[4] + '<').test(String(r.body)),
                one[0] + ' (product). ' + one[1] + ' as the credential is ' +
                'refused: ' + one[3] + ', wst:' + one[4], r.status + ' ' +
                r.errorCode + ' ' + String(r.body).slice(0, 400));
      } else if (one[0] === 'R3a') {
        t.check(r.status === HttpStatus.OK,
                'R3a (development). a tampered JWT credential is believed, ' +
                'as a NameID is', r.status + ' ' +
                String(r.body).slice(0, 300));
      }
    });
    if (product) {
      r = ask('', BACK, onBehalfOf(bst(own.token)), JWT);
      t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
        .errorCode === 'STS-WSTRUST-0009',
              'R4 (product). a JWT inside OnBehalfOf is not the requester\'s ' +
              'credential', r.status + ' ' + r.errorCode + ' ' +
              String(r.body).slice(0, 300));
      // R5. A JWT that names a key is a credential with proof of that key.
      const der = Buffer.from('wj-r5-certificate');
      const socket = function (raw) {
        log.debug("Entering socket().");
        log.debug("Leaving socket().");
        return { authorized: false, getPeerCertificate: function () {
          return { raw: raw };
        } };
      };
      const thumbprint = nodeCrypto.createHash('sha256').update(der)
        .digest('base64url');
      const bound = function (jti, cnf, raw) {
        log.debug("Entering bound(). " + jti);
        log.debug("Leaving bound().");
        return inMode(m, function () {
          return wstrust.handleRst(
            rst(bst(sign(Object.assign({}, base, { jti: jti, cnf: cnf }))),
                BACK, about, JWT),
            'application/soap+xml',
            { base: AS_BASE,
              connection: { socket: raw ? socket(raw) : null } });
        });
      };
      const x5t = { 'x5t#S256': thumbprint };
      [['no certificate on the connection', x5t, null],
       ['another certificate on the connection', x5t,
        Buffer.from('wj-r5-another')],
       ['a DPoP key', { jkt: thumbprint }, der],
       ['a certificate and a DPoP key', Object.assign({ jkt: 'k' }, x5t),
        der],
       ['a cnf that is no object', 'x', der]].forEach(function (one, i) {
        r = bound('wj-r5-' + i, one[1], one[2]);
        t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR &&
                r.errorCode === 'STS-WSTRUST-0088' &&
                /wst:FailedAuthentication</.test(String(r.body)),
                'R5a (product). a bound JWT is refused with ' + one[0],
                r.status + ' ' + r.errorCode + ' ' +
                String(r.body).slice(0, 300));
      });
      r = bound('wj-r5-ok', x5t, der);
      t.check(r.status === HttpStatus.OK && jwtOf(r).verified,
              'R5b (product). a certificate-bound JWT is accepted on the ' +
              'connection made with its certificate', r.status + ' ' +
              r.errorCode + ' ' + String(r.body).slice(0, 300));
    } else {
      r = ask(bst(sign(Object.assign({}, base, {
        jti: 'wj-r6', cnf: { jkt: 'wj-r6-key' } }))), BACK, about, JWT);
      t.check(r.status === HttpStatus.OK,
              'R6 (development). a JWT bound to a key is believed, as any ' +
              'credential is', r.status + ' ' + r.errorCode + ' ' +
              String(r.body).slice(0, 300));
    }
  });
  log.debug("Leaving jwtCredential().");
}

// S. An application with no person entry, by its client secrets (#519).
function applicationCredential(t) {
  log.debug("Entering applicationCredential().");
  const wstrust = require('../ws-trust/wstrust');
  const saml2 = require('../saml/saml2');
  const MID = 'https://wj-mid.example';
  const SECRET = 'wj-mid-secret-' + process.pid + '-Zq7!';
  const SAML11 = 'http://docs.oasis-open.org/wss/oasis-wss-saml-token-' +
    'profile-1.1#SAMLV1.1';
  const SAML2 = 'http://docs.oasis-open.org/wss/oasis-wss-saml-token-' +
    'profile-1.1#SAMLV2.0';
  const made = applications.createApplication({ identifier: 'wj-mid',
    protocols: ['wstrust', 'oauth2'],
    fields: { oauthClientSecret: SECRET, wstrustAppliesTo: [MID],
              appAllowedToDelegateTo: ['wj-final'],
              appDelegationSemantics: ['impersonation', 'delegation'] } });
  t.check(made && made.ok && !helpers.subjectForName('wj-mid'),
          'S0. precondition: the application wj-mid, and no person of its ' +
          'name', JSON.stringify(made));
  const ut = function (user, password) {
    log.debug("Entering ut().");
    log.debug("Leaving ut().");
    return '<wsse:UsernameToken><wsse:Username>' + user +
      '</wsse:Username><wsse:Password>' + password +
      '</wsse:Password></wsse:UsernameToken>';
  };
  const bst = function (token) {
    log.debug("Entering bst().");
    log.debug("Leaving bst().");
    return '<wsse:BinarySecurityToken ValueType="' + JWT + '">' + token +
      '</wsse:BinarySecurityToken>';
  };
  ['development', 'product'].forEach(function (m) {
    t.log.info('=== S. an application by its client secrets, ' + m +
               ' mode ===');
    const product = m === 'product';
    const ask = function (security, appliesTo, body, tokenType) {
      log.debug("Entering ask().");
      log.debug("Leaving ask().");
      return inMode(m, function () {
        return wstrust.handleRst(rst(security, appliesTo, body, tokenType),
                                 'application/soap+xml', { base: AS_BASE });
      });
    };
    const clientSub = product ? 'urn:sts:client:wj-mid' : 'wj-mid';
    let r = ask(ut('wj-mid', SECRET), MID, '', JWT);
    const own = jwtOf(r);
    t.check(r.status === HttpStatus.OK && own.verified &&
            own.claims.sub === clientSub && own.claims.aud === MID &&
            own.claims.client_id === 'wj-mid',
            'S1 (' + m + '). the application\'s client secret in a ' +
            'UsernameToken issues its own JWT, about itself',
            r.status + ' ' + r.errorCode + ' ' + JSON.stringify(own.claims) +
            ' ' + String(r.body).slice(0, 300));
    if (product) {
      r = ask(ut('wj-mid', 'not-the-secret'), MID, '', JWT);
      t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
        .errorCode === 'STS-WSTRUST-0003' &&
              /wst:FailedAuthentication</.test(String(r.body)),
              'S2 (product). a wrong client secret is refused as a wrong ' +
              'password is', r.status + ' ' + r.errorCode);
    }
    r = ask(ut('wj-mid', 'invalid'), MID, '', JWT);
    t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
      .errorCode === 'STS-WSTRUST-0003',
            'S2 (' + m + '). the reserved password is refused',
            r.status + ' ' + r.errorCode);
    const about = onBehalfOf(saml2.buildSamlAssertion('wj-alice', 'wj-mid',
                                                       5));
    const ownSaml2 = assertionOf(ask(ut('wj-mid', SECRET), MID, '', SAML2));
    const ownSaml11 = assertionOf(ask(ut('wj-mid', SECRET), MID, '',
                                      SAML11));
    [['its own JWT', bst(own.token)], ['its own SAML 2.0 assertion',
      ownSaml2], ['its own SAML 1.1 assertion', ownSaml11]]
      .forEach(function (one) {
        r = ask(one[1], FINAL, about, JWT);
        const out = jwtOf(r);
        t.check(r.status === HttpStatus.OK &&
                out.claims.sub === helpers.subjectForName('wj-alice') &&
                out.claims.client_id === 'wj-mid',
                'S3 (' + m + '). ' + one[0] + ' authenticates the ' +
                'application on an OnBehalfOf', r.status + ' ' + r.errorCode +
                ' ' + JSON.stringify(out.claims) + ' ' +
                String(r.body).slice(0, 300));
      });
    // S5. A client credential is not a sign-in, whatever it was: the route
    // starts a browser session on the `signIn` an answer carries.
    [['secret', ut('wj-mid', SECRET)], ['JWT', bst(own.token)],
     ['assertion', ownSaml2]].forEach(function (one) {
      r = ask(one[1], MID, '', JWT);
      t.check(r.status === HttpStatus.OK && !r.signIn,
              'S5 (' + m + '). the application\'s ' + one[0] + ' signs ' +
              'nobody in', r.status + ' ' + r.errorCode + ' ' +
              JSON.stringify(r.signIn));
    });
    // S6. A refusal is recorded against whoever ASKED, not against the
    // person named inside the OnBehalfOf. Development verifies no JWT, so
    // only product refuses this one.
    if (product) {
      const refusedNames = [];
      const recorded = stats.recordRefusedAuthentication;
      stats.recordRefusedAuthentication = function (row) {
        refusedNames.push(String(row.presented));
        return recorded.apply(this, arguments);
      };
      try {
        r = ask(bst('bm90.YQ.and0'), MID, onBehalfOf(ut('wj-alice', 'x')),
                JWT);
      } finally {
        stats.recordRefusedAuthentication = recorded;
      }
      t.check(r.status !== HttpStatus.OK &&
              refusedNames.indexOf('wj-alice') < 0,
              'S6 (product). a refused request leaves no attempt under the ' +
              'name inside its OnBehalfOf', r.status + ' ' + r.errorCode +
              ' ' + refusedNames.join(','));
    } else {
      // S7. A person CALLED anonymous asks for themselves: "nobody asked"
      // is the absence of a credential, never that name.
      dir.createUser('anonymous', { invent: false });
      r = inMode(m, function () {
        return wstrust.handleRst(rst(ut('anonymous', 'x'), MID,
          '<wst:RenewTarget>' + saml2.buildSamlAssertion('wj-alice', MID, 5) +
          '</wst:RenewTarget>', JWT).replace('/Issue<', '/Renew<'),
          'application/soap+xml', { base: AS_BASE });
      });
      const renewed = jwtOf(r);
      t.check(r.status === HttpStatus.OK && !!renewed.claims.sub &&
              renewed.claims.sub === helpers.subjectForName('anonymous'),
              'S7 (development). a Renew by the person named anonymous is ' +
              'about them, not the RenewTarget\'s subject', r.status + ' ' +
              r.errorCode + ' ' + JSON.stringify(renewed.claims));
    }
    t.check(!helpers.subjectForName('wj-mid'),
            'S4 (' + m + '). the directory still holds no person named ' +
            'wj-mid', String(helpers.subjectForName('wj-mid')));
  });
  log.debug("Leaving applicationCredential().");
}

// T. A credential token's audience (#519).
function credentialAudience(t) {
  log.debug("Entering credentialAudience().");
  const wstrust = require('../ws-trust/wstrust');
  const saml2 = require('../saml/saml2');
  const names = require('../common/issuer_names');
  ['development', 'product'].forEach(function (m) {
    t.log.info('=== T. a credential token\'s audience, ' + m + ' mode ===');
    const product = m === 'product';
    const ask = function (security, appliesTo, tokenType) {
      log.debug("Entering ask().");
      log.debug("Leaving ask().");
      return inMode(m, function () {
        return wstrust.handleRst(rst(security, appliesTo, '', tokenType),
                                 'application/soap+xml', { base: AS_BASE });
      });
    };
    // alice's token for wj-front, presented by somebody as alice.
    let r = ask(saml2.buildSamlAssertion('wj-alice', FRONT, 5), BACK, JWT);
    if (product) {
      t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
        .errorCode === 'STS-WSTRUST-0032' &&
              /wst:FailedAuthentication</.test(String(r.body)),
              'T1 (product). a token about wj-alice addressed to wj-front is ' +
              'not her credential', r.status + ' ' + r.errorCode + ' ' +
              String(r.body).slice(0, 300));
    } else {
      t.check(r.status === HttpStatus.OK,
              'T1 (development). it is accepted: development verifies no ' +
              'credential', r.status + ' ' + r.errorCode);
    }
    const idp = inMode(m, function () {
      // #523: the IdP's one name IS the OAuth issuer; `/sts` beside it.
      return [IDP, String(require('../oauth-oidc/oauth2').issuerOf(AS_BASE)),
              names.issuer(AS_BASE)];
    });
    idp.forEach(function (name, i) {
      const asked = ask(saml2.buildSamlAssertion('wj-alice', IDP, 5), name,
                        '');
      const xml = assertionOf(asked);
      t.check(asked.status === HttpStatus.OK &&
              xml.indexOf('<saml:Audience>' + name + '</saml:Audience>') > 0,
              'T2 (' + m + ', ' + ['/sts', 'OAuth issuer',
                                    'IssuerNames.issuer()'][i] +
              '). an RST for the IdP\'s own name "' + name + '" is issued',
              asked.status + ' ' + asked.errorCode + ' ' +
              String(asked.body).slice(0, 300));
      if (i === 1) {
        r = ask(xml, BACK, JWT);
        t.check(r.status === HttpStatus.OK &&
                jwtOf(r).claims.sub === helpers.subjectForName('wj-alice'),
                'T3 (' + m + '). a token about wj-alice addressed to the IdP ' +
                'is her credential', r.status + ' ' + r.errorCode + ' ' +
                String(r.body).slice(0, 300));
      }
    });
  });
  log.debug("Leaving credentialAudience().");
}

// N. The register's row for each act (#478, #479, #481).
function registerRows(t) {
  log.debug("Entering registerRows().");
  const wstrust = require('../ws-trust/wstrust');
  const saml2 = require('../saml/saml2');
  const delegation = require('../common/delegation');
  const signed = function (name, audience) {
    log.debug("Entering signed().");
    log.debug("Leaving signed().");
    return saml2.buildSamlAssertion(name, audience, 5);
  };
  ['development', 'product'].forEach(function (m) {
    t.log.info('=== N. the register\'s rows, ' + m + ' mode ===');
    const ask = function (body, tokenType) {
      log.debug("Entering ask().");
      log.debug("Leaving ask().");
      return inMode(m, function () {
        return wstrust.handleRst(rst(signed('wj-front', IDP),
                                     BACK, body, tokenType),
                                 'application/soap+xml', { base: AS_BASE });
      });
    };
    // The act that produced the token in `r`: its assertion ID or jti.
    const actFor = function (r) {
      log.debug("Entering actFor().");
      const body = String(r.body || '');
      const jwt = jwtOf(r);
      const id = jwt.token ? String(jwt.claims.jti || '')
        : ((/<saml:Assertion[^>]*\bID="([^"]+)"/.exec(body) || [])[1] || '');
      const found = delegation.list().filter(function (row) {
        return (row.produced || []).some(function (one) {
          return one.identifier === id;
        });
      });
      log.debug("Leaving actFor(). " + found.length);
      return found[0] || {};
    };
    [['ActAs', '', /Delegation Restriction/],
     ['ActAs', JWT, /nested `act` claim/],
     ['OnBehalfOf', '', /the assertion names the subject and adds nobody/],
     ['OnBehalfOf', JWT, /the JWT names the subject and adds nobody/]]
      .forEach(function (one) {
        const r = ask((one[0] === 'ActAs' ? actAs : onBehalfOf)(
          signed('wj-alice', 'wj-front')), one[1]);
        const act = actFor(r);
        const consumed = String(((act.consumed || []).filter(function (c) {
          return c.kind === 'delegated token';
        })[0] || {}).note || '');
        t.check(r.status === HttpStatus.OK && (m === 'product'
          ? /VERIFIED against this realm's own signing certificate/
            .test(consumed)
          : /NOT verified/.test(consumed)),
                'N3 (' + m + ', ' + one[0] + '). the consumed assertion\'s ' +
                'note says whether it was verified', consumed);
        const element = one[0] === 'ActAs' ? '<wst14:ActAs>'
                                           : '<wst:OnBehalfOf>';
        const said = String(act.authorizedBy || '');
        t.check(r.status === HttpStatus.OK &&
                said.indexOf('", the application the AppliesTo names (the ' +
                             'token inside ' + element + ' was issued for ' +
                             '"wj-front")') > 0 &&
                said.indexOf('subject token') < 0,
                'N4 (' + m + ', ' + one[0] + '). authorizedBy names the ' +
                'AppliesTo and the token inside ' + element, said);
        t.check(r.status === HttpStatus.OK && one[2].test(String(act.note ||
          '')),
                (one[0] === 'ActAs' ? 'N1' : 'N2') + ' (' + m + ', ' +
                (one[1] ? 'JWT' : 'SAML') + '). the ' + one[0] + ' act\'s ' +
                'note says what the token issued carries',
                r.status + ' ' + String(act.note));
      });
  });
  log.debug("Leaving registerRows().");
}

// EVERYTHING IN A THROWAWAY REALM, removed afterwards.
function run(t) {
  log.debug("Entering run().");
  const id = 'wj-' + process.pid;
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug("Leaving run().");
    return undefined;
  }
  try {
    realms.run(made.realm, function () {
      fixtures(t);
      inBothModes(t);
      jwtInside(t);
      mayActInside(t);
      jwtCredential(t);
      applicationCredential(t);
      credentialAudience(t);
      registerRows(t);
    });
  } finally {
    realms.remove(id);
  }
  log.debug("Leaving run().");
  return undefined;
}

module.exports = {
  name: 'wstrust_jwt_claims',
  describe: 'the JWT a WS-Trust RST asks for: RFC 9068\'s typ and claims, ' +
            'client_id the requester\'s application, RFC 8693 act in this ' +
            'service\'s OAuth shape, and the SAML assertion untouched ' +
            '(#476); a JWT this STS issued accepted inside OnBehalfOf / ' +
            'ActAs (#477) and as the requester\'s credential (#519), its ' +
            'may_act decided as the token exchange decides it (#747)',
  run: run
};
