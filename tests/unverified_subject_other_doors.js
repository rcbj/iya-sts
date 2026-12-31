// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/unverified_subject_other_doors.js
//
// ===========================================================================
// WHAT THIS SERVICE SIGNS ABOUT SOMEBODY NO VERIFIED TOKEN NAMES SAYS SO, OR
// IS NOT SIGNED, AND NO DOOR SIGNS ANYBODY IN ON IT.
//
// In a CHILD PROCESS, in development, over HTTP, with a second realm that
// trusts the first:
//   1. WS-Trust: a JWT, a SAML 2.0 and a SAML 1.1 token about whoever a token
//      it did not verify names, inside OnBehalfOf, ActAs or RenewTarget or as
//      the requester's own credential, carries `sts_unverified_subject`; the
//      JWT brings no ID Token at the token endpoint, a further hop keeps it,
//      and no session starts;
//   2. a verified token and a UsernameToken are answered as before, and the
//      JWT brings an ID Token;
//   3. a Kerberos token is issued about neither, at `/sts` or by an exchange;
//   4. GNAP reads such an assertion as nobody's;
//   5. a realm that declares the first an assertion issuer brings no ID Token
//      from one, by the RFC 7523 and RFC 7522 grants and by an exchange, and
//      UMA reads no requesting party from one;
//   6. a realm that federates with the first signs nobody in on one;
//   7. a credential issued on such an access token signs nobody in;
//   8. what the SAML 1.1 responder signs for whoever asks without
//      authenticating says so, for each query and again by its id, and the
//      second realm gives no ID Token and no session on it; the SAML 2.0
//      attribute authority says so too, both artifact resolvers sign nothing
//      for them, and an answer to a party that authenticated is as before.
// Each beside the same act on a verified person, which goes on.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'unverified_subject_other_doors',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Runs in the child, so it uses nothing of this file's scope.
function childMain() {
  const ROOT = process.env.USD_ROOT;
  const HttpStatus = require(ROOT + '/common/http_status');
  const MARK = 'sts_unverified_subject';
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const b64u = function (o) {
    return Buffer.from(typeof o === 'string' ? o : JSON.stringify(o), 'utf8')
      .toString('base64url');
  };
  const claimsOf = function (jwt) {
    return JSON.parse(Buffer.from(String(jwt || '.e30').split('.')[1],
                                  'base64url').toString('utf8'));
  };
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const helpers = require(ROOT + '/common/helpers');
    const realms = require(ROOT + '/common/realms');
    const audit = require(ROOT + '/common/audit');
    const applications = require(ROOT + '/common/applications');
    const actions = require(ROOT + '/admin-core/admin_actions');
    const directory = require(ROOT + '/ldap/ldap_server');
    const saml2 = require(ROOT + '/saml/saml2');
    const server = require('http').createServer(
      require(ROOT + '/common/app'));
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const base = 'http://127.0.0.1:' + server.address().port;
    const T = 'urn:ietf:params:oauth:token-type:';
    const GRANT = 'urn:ietf:params:oauth:grant-type:';
    const EXCHANGE = GRANT + 'token-exchange';
    const SECRET = 'usd-confidential-secret-0123456789abcdef';
    const SAML2 = 'http://docs.oasis-open.org/wss/' +
      'oasis-wss-saml-token-profile-1.1#SAMLV2.0';
    const SAML1 = 'http://docs.oasis-open.org/wss/' +
      'oasis-wss-saml-token-profile-1.1#SAMLV1.1';
    const JWT = T + 'jwt';
    const AP_REQ = 'http://docs.oasis-open.org/wss/' +
      'oasis-wss-kerberos-token-profile-1.1#GSS_Kerberosv5_AP_REQ';

    const post = async function (form, realm) {
      const r = await fetch(base + (realm || '') + '/oauth2/token', {
        method: 'POST', body: new URLSearchParams(Object.assign({
          client_id: 'usd-client', client_secret: SECRET }, form)) });
      const text = await r.text();
      let json = {};
      try {
        json = JSON.parse(text);
      } catch (e) {
        json = { unread: e.message };
      }
      return { status: r.status, text: text, json: json };
    };
    const exchange = function (token, type, extra, realm) {
      return post(Object.assign({ grant_type: EXCHANGE, subject_token: token,
        subject_token_type: T + type }, extra || {}), realm);
    };
    const refusals = function (code) {
      return audit.list().filter(function (row) {
        return row.errorCode === code;
      }).length;
    };
    const metadata = async function (realm) {
      return (await fetch(base + realm +
        '/.well-known/openid-configuration')).json();
    };

    const clientOf = function (more) {
      return applications.createApplication({ identifier: 'usd-client',
        protocols: ['oauth2', 'oidc'], fields: Object.assign({
          oauthClientId: 'usd-client', oauthClientSecret: SECRET,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthRedirectUri: ['https://usd-client.example/cb'],
          oauthAllowedScope: ['openid', 'profile'],
          oauthGlobalConsent: ['openid', 'profile'],
          oauthGrantType: ['password', 'refresh_token', EXCHANGE,
            GRANT + 'jwt-bearer', GRANT + 'saml2-bearer'] }, more || {}) });
    };
    config.setOverride('oauth2.consentRequired', false);
    const made = clientOf();
    directory.createUser('usd-alice', { invent: false });
    const alice = helpers.subjectForName('usd-alice');
    note(made && made.ok && /^urn:uuid:/.test(alice), 'precondition: a ' +
         'client and a person', JSON.stringify(made) + alice);
    const own = await post({ grant_type: 'password', username: 'usd-alice',
      password: 'anything', scope: 'openid' });
    const elsewhere = b64u({ alg: 'none', typ: 'JWT' }) + '.' + b64u({
      iss: 'https://elsewhere.example', sub: alice, scope: 'openid',
      name: 'usd-alice', exp: Math.floor(Date.now() / 1000) + 600 }) + '.';
    const marked = (await exchange(elsewhere, 'access_token')).json
      .access_token;
    note(claimsOf(marked)[MARK] === true && !!own.json.access_token,
         'precondition: a token of each kind', own.text.slice(0, 200));

    // --- WS-Trust ------------------------------------------------------------
    const jwtToken = function (token) {
      return '<wsse:BinarySecurityToken ValueType="' + JWT + '">' + token +
        '</wsse:BinarySecurityToken>';
    };
    const PASSWORD = '<wsse:UsernameToken><wsse:Username>usd-client' +
      '</wsse:Username><wsse:Password>' + SECRET + '</wsse:Password>' +
      '</wsse:UsernameToken>';
    const rst = async function (credential, inner, type, to, operation) {
      const r = await fetch(base + '/sts', { method: 'POST',
        headers: { 'content-type': 'application/soap+xml' },
        body: '<s:Envelope xmlns:s="http://www.w3.org/2003/05/' +
          'soap-envelope" xmlns:wsse="http://docs.oasis-open.org/wss/2004/' +
          '01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><s:Header>' +
          '<wsse:Security>' + credential + '</wsse:Security></s:Header>' +
          '<s:Body><wst:RequestSecurityToken xmlns:wst="http://docs.' +
          'oasis-open.org/ws-sx/ws-trust/200512" xmlns:wst14="http://docs.' +
          'oasis-open.org/ws-sx/ws-trust/200802"><wst:RequestType>http://' +
          'docs.oasis-open.org/ws-sx/ws-trust/200512/' +
          (operation || 'Issue') + '</wst:RequestType><wst:TokenType>' +
          type + '</wst:TokenType><wsp:AppliesTo xmlns:wsp="http://schemas.' +
          'xmlsoap.org/ws/2004/09/policy"><wsa:EndpointReference xmlns:wsa=' +
          '"http://www.w3.org/2005/08/addressing"><wsa:Address>' +
          (to || 'https://usd-rp.example') + '</wsa:Address>' +
          '</wsa:EndpointReference></wsp:AppliesTo>' + inner +
          '</wst:RequestSecurityToken></s:Body></s:Envelope>' });
      const text = await r.text();
      const assertion = (/<saml:Assertion[\s\S]*<\/saml:Assertion>/
        .exec(text) || [''])[0];
      const jwt = ((/BinarySecurityToken[^>]*>([^<]+)</.exec(text) || [])[1] ||
                   '').trim();
      return { status: r.status, text: text, cookie:
        String(r.headers.get('set-cookie') || ''), assertion: assertion,
        jwt: assertion ? '' : jwt, token: assertion || jwt,
        says: assertion ? assertion.indexOf('"' + MARK + '"') > 0
          : !!jwt && claimsOf(jwt)[MARK] === true };
    };
    const inside = function (element, token) {
      const prefix = element === 'ActAs' ? 'wst14:' : 'wst:';
      return '<' + prefix + element + '>' + token + '</' + prefix + element +
        '>';
    };
    const unsigned = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:' +
      '2.0:assertion" ID="_usd" Version="2.0"><saml:Issuer>https://' +
      'elsewhere.example</saml:Issuer><saml:Subject><saml:NameID>usd-alice' +
      '</saml:NameID></saml:Subject></saml:Assertion>';
    const signedBefore = await rst(PASSWORD, inside('OnBehalfOf',
      jwtToken(own.json.access_token)), SAML2);
    note(signedBefore.status === HttpStatus.OK && !!signedBefore.assertion &&
         !signedBefore.says, 'precondition: an assertion about a verified ' +
         'person', signedBefore.text.slice(0, 400));
    // What verifies, beside a name it does not say.
    const beside = '<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:' +
      'assertion">usd-alice</saml:NameID>' + (await rst(PASSWORD, '', SAML2))
      .assertion;

    const UNVERIFIED = [['an unsigned assertion', unsigned],
      ['a JWT from elsewhere', jwtToken(elsewhere)],
      ['an access token issued from one', jwtToken(marked)]];
    const issued = {};
    for (const [what, token] of UNVERIFIED) {
      for (const [seat, credential, inner] of [
        ['in OnBehalfOf', PASSWORD, inside('OnBehalfOf', token)],
        ['in ActAs', PASSWORD, inside('ActAs', token)],
        ['as the credential', token, '']]) {
        const n = '1. ' + what + ' ' + seat;
        for (const [form, type] of [['JWT', JWT], ['SAML 2.0', SAML2],
                                    ['SAML 1.1', SAML1]]) {
          const r = await rst(credential, inner, type);
          note(r.status === HttpStatus.OK && r.says, n + ': the ' + form +
               ' token says so', r.status + r.text.slice(-900));
          note(!r.cookie, n + ': and no session, ' + form, r.cookie);
          issued[form] = r;
        }
        const jwt = (await rst(credential, inner, JWT)).jwt;
        for (const type of ['jwt', 'access_token']) {
          const e = await exchange(jwt, type, { scope: 'openid' });
          note(e.status === HttpStatus.OK && !('id_token' in e.json) &&
               claimsOf(e.json.access_token)[MARK] === true &&
               claimsOf(e.json.access_token).sub === alice, n + ': the JWT ' +
               'as ' + type + ' brings no ID Token', e.text.slice(0, 300));
        }
      }
    }
    for (const [form, held] of Object.entries(issued)) {
      const token = held.assertion || jwtToken(held.jwt);
      for (const element of ['OnBehalfOf', 'ActAs']) {
        for (const type of [JWT, SAML2, SAML1]) {
          const r = await rst(PASSWORD, inside(element, token), type);
          note(r.status === HttpStatus.OK && r.says, '1. a further hop ' +
               'keeps it: ' + form + ' in ' + element + ' for ' + type,
               r.status + r.text.slice(-600));
        }
      }
    }
    const named = await rst(PASSWORD, inside('OnBehalfOf', beside), JWT);
    note(named.says, '1. a name beside a signed assertion about somebody ' +
         'else is not verified', named.text.slice(-600));
    const renewed = await rst('', inside('RenewTarget', unsigned), JWT, '',
                              'Renew');
    note(renewed.status === HttpStatus.OK && renewed.says &&
         claimsOf(renewed.jwt).sub === alice, '1. a renewal of an unsigned ' +
         'assertion says so', renewed.text.slice(-600));

    for (const [what, credential, inner] of [
      ['this realm\'s access token in OnBehalfOf', PASSWORD,
       inside('OnBehalfOf', jwtToken(own.json.access_token))],
      ['its assertion in ActAs', PASSWORD,
       inside('ActAs', signedBefore.assertion)],
      ['its access token as the credential',
       jwtToken(own.json.access_token), ''],
      ['its assertion as the credential', signedBefore.assertion, ''],
      ['a UsernameToken', PASSWORD.replace('usd-client', 'usd-alice'), '']]) {
      for (const type of [JWT, SAML2, SAML1]) {
        const r = await rst(credential, inner, type);
        note(r.status === HttpStatus.OK && !!r.token && !r.says &&
             r.text.indexOf(MARK) < 0, '2. ' + what + ': ' + type +
             ' says nothing of it', r.text.slice(-600));
        note(!!r.cookie === !inner, '2. ' + what + ': a session as before',
             r.cookie);
      }
      const jwt = (await rst(credential, inner, JWT)).jwt;
      const e = await exchange(jwt, 'jwt', { scope: 'openid' });
      note(claimsOf(e.json.id_token).sub === alice &&
           !(MARK in claimsOf(e.json.access_token)), '2. ' + what + ': the ' +
           'JWT brings an ID Token', e.text.slice(0, 300));
    }

    // --- Kerberos ------------------------------------------------------------
    config.setOverride('oauth2.tokenExchangeKerberosOutput', true);
    config.setOverride('global.publicBaseUrl', 'https://usd.example');
    for (const [what, token] of [['a token from elsewhere', elsewhere],
      ['one issued from it', marked],
      ['the JWT WS-Trust issued', issued.JWT.jwt]]) {
      const before = refusals('STS-OAUTH-1139');
      const r = await exchange(token, 'access_token', {
        requested_token_type: AP_REQ, audience: 'usd-client' });
      note(r.status === HttpStatus.BAD_REQUEST &&
           r.json.error === 'invalid_request' &&
           refusals('STS-OAUTH-1139') === before + 1, '3. no Kerberos token ' +
           'from ' + what, r.text);
    }
    const ticket = await exchange(own.json.access_token, 'access_token', {
      requested_token_type: AP_REQ, audience: 'usd-client' });
    note(refusals('STS-OAUTH-1139') === 3 &&
         ticket.json.error !== 'invalid_request', '3. a verified token is ' +
         'judged by its target alone', ticket.text);
    config.clearOverride('global.publicBaseUrl');
    const wstrust = require(ROOT + '/ws-trust/wstrust');
    const asked = async function (token) {
      const answer = await wstrust.handleRst('<s:Envelope xmlns:s="http://' +
        'www.w3.org/2003/05/soap-envelope" xmlns:wsse="http://docs.oasis-' +
        'open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">' +
        '<s:Header><wsse:Security>' + PASSWORD + '</wsse:Security>' +
        '</s:Header><s:Body><wst:RequestSecurityToken xmlns:wst="http://' +
        'docs.oasis-open.org/ws-sx/ws-trust/200512"><wst:RequestType>http:' +
        '//docs.oasis-open.org/ws-sx/ws-trust/200512/Issue' +
        '</wst:RequestType><wst:TokenType>' + AP_REQ + '</wst:TokenType>' +
        inside('OnBehalfOf', token) + '</wst:RequestSecurityToken>' +
        '</s:Body></s:Envelope>', 'application/soap+xml', { base: base,
        connection: { socket: { encrypted: true } } });
      return String(answer.errorCode || '');
    };
    config.setOverride('wstrust.issueKerberos', true);
    for (const [what, token] of UNVERIFIED) {
      const code = await asked(token);
      note(code === 'STS-WSTRUST-0095', '3. nor at /sts from ' + what, code);
    }
    const target = await asked(jwtToken(own.json.access_token));
    note(target === 'STS-WSTRUST-0064', '3. at /sts a verified one is ' +
         'judged by its target alone', target);

    // --- GNAP ----------------------------------------------------------------
    const gnap = require(ROOT + '/gnap/gnap_subject');
    for (const [what, format, held, ok] of [
      ['an assertion about a verified person', 'saml2',
       b64u(signedBefore.assertion), true],
      ['one that says it was not', 'saml2',
       b64u(issued['SAML 2.0'].assertion), false],
      ['a JWT that says it was not', 'id_token', issued.JWT.jwt, false]]) {
      const read = gnap.resolveUser({ assertions: [{ format: format,
        value: held }] }, { clientNames: ['https://usd-rp.example'] });
      note(ok ? read.username === 'usd-alice' : read.ok === false &&
           read.errorCode === 'STS-GNAP-0071', '4. GNAP reads ' + what,
           JSON.stringify(read));
    }

    // --- A realm that trusts this one ----------------------------------------
    const here = await metadata('');
    const keys = await (await fetch(here.jwks_uri)).json();
    const certificate = await (await fetch(base + '/sts/cert')).text();
    const RECEIVER = '/realm/usd-b';
    const realm = realms.create({ id: 'usd-b', name: 'usd-b',
                                  description: 'trusts the first' });
    const there = await metadata(RECEIVER);
    const FED = 'usd-fed';
    // /sts issues for an hour, which reads a second longer across a boundary.
    config.setOverride('oauth2.saml2BearerMaxLifetimeS', 3660);
    const ready = realms.run(realms.get('usd-b'), function () {
      directory.createUser('usd-alice', { invent: false });
      const out = [clientOf(), applications.createApplication({
        identifier: 'usd-idp', protocols: ['oauth2'], fields: {
          oauthAssertionIssuer: [here.issuer],
          oauthAssertionJwks: JSON.stringify(keys),
          oauthSamlAssertionIssuer: [here.issuer],
          oauthSamlAssertionSigningCertificate: certificate } })];
      return out;
    });
    const act = function (body) {
      return realms.run(realms.get('usd-b'), function () {
        return actions.federationAction(Object.assign({ id: FED }, body));
      });
    };
    ready.push(await act({ action: 'create', role: 'service-provider',
                           protocol: 'wsfed', peer: here.issuer }));
    for (const [field, value] of [['fedSsoUrl', base + '/wsfed'],
      ['fedSigningCertificate', certificate],
      ['fedAllowUnsolicited', 'on'], ['fedAutocreateUsers', 'on']]) {
      ready.push(await act({ action: 'set', field: field, value: value }));
    }
    ready.push(await act({ action: 'enable' }));
    note(realm.ok && ready.every(function (one) { return one && one.ok; }),
         'precondition: the second realm', JSON.stringify(ready.filter(
           function (one) { return !one || !one.ok; })).slice(0, 600));
    const REAL = inside('OnBehalfOf', jwtToken(own.json.access_token));
    const NOT = inside('OnBehalfOf', jwtToken(elsewhere));
    // A JWT of `/sts` names a subject of the first realm, which is nobody's
    // here: these name the person as an issuer the second declared does.
    const jwtOf = function (unverified, audience) {
      const now = Math.floor(Date.now() / 1000);
      return helpers.signJwt(Object.assign({ iss: here.issuer,
        sub: 'usd-alice', aud: audience, iat: now, exp: now + 200,
        jti: 'usd-' + Math.random() }, unverified ? { [MARK]: true } : {}),
        {});
    };
    const direct = function (unverified) {
      return saml2.buildSamlAssertion('usd-alice', there.token_endpoint, 5, {
        issuer: here.issuer, unverifiedSubject: unverified,
        subjectConfirmation: { recipient: there.token_endpoint } });
    };
    const FORMS = [
      ['the RFC 7523 grant', JWT, function (token) {
        return post({ grant_type: GRANT + 'jwt-bearer', assertion: token,
                      scope: 'openid' }, RECEIVER); }],
      ['an exchange of a JWT', JWT, function (token) {
        return exchange(token, 'jwt', { scope: 'openid' }, RECEIVER); }],
      ['an exchange of a SAML 1.1 assertion', SAML1, function (token) {
        return exchange(b64u(token), 'saml1', { scope: 'openid' },
                        RECEIVER); }],
      ['the RFC 7522 grant', '', function (token) {
        return post({ grant_type: GRANT + 'saml2-bearer',
                      assertion: b64u(token), scope: 'openid' },
                    RECEIVER); }],
      ['an exchange of a SAML 2.0 assertion', '', function (token) {
        return exchange(b64u(token), 'saml2', { scope: 'openid' },
                        RECEIVER); }]];
    for (const [what, type, present] of FORMS) {
      for (const unverified of [false, true]) {
        const token = type === JWT ? jwtOf(unverified, there.token_endpoint)
          : (type ? (await rst(PASSWORD, unverified ? NOT : REAL, type,
            there.token_endpoint)).token : direct(unverified));
        const r = await present(token);
        note(r.status === HttpStatus.OK &&
             ('id_token' in r.json) === !unverified &&
             (claimsOf(r.json.access_token)[MARK] === true) === unverified,
             '5. ' + what + ' in the second realm, ' + (unverified ?
               'not verified: no ID Token' : 'verified: an ID Token'),
             r.status + r.text.slice(0, 300));
      }
    }
    const uma = require(ROOT + '/uma/uma_claims');
    for (const unverified of [false, true]) {
      const token = jwtOf(unverified, 'usd-client');
      const party = await realms.run(realms.get('usd-b'), function () {
        return uma.verifyClaimToken({
          req: { headers: {} }, client: { client_id: 'usd-client' },
          body: { claim_token: token, claim_token_format: 'http://openid.' +
            'net/specs/openid-connect-core-1_0.html#IDToken' } });
      });
      note(!!party === !unverified, '5. UMA, ' + (unverified ? 'not ' : '') +
           'verified: ' + (unverified ? 'nobody' : 'a requesting party'),
           JSON.stringify(party));
    }

    // --- A realm that federates with this one --------------------------------
    const document = await (await fetch(base + RECEIVER +
      '/federation/metadata/' + FED)).text();
    const entityId = (/entityID="([^"]+)"/.exec(document) || [])[1] || '';
    const acs = (/<fed:PassiveRequestorEndpoint>[\s\S]*?<wsa:Address>([^<]+)</
      .exec(document) || [])[1] || '';
    note(!!entityId && !!acs, 'precondition: where the second realm is ' +
         'signed in to', entityId + ' ' + acs);
    for (const type of [SAML1, SAML2]) {
      for (const unverified of [false, true]) {
        const token = (await rst(PASSWORD, unverified ? NOT : REAL, type,
                                 entityId)).token;
        const count = function () {
          return realms.run(realms.get('usd-b'), function () {
            return refusals('STS-FED-0301');
          });
        };
        const before = count();
        const r = await fetch(acs, { method: 'POST', redirect: 'manual',
          body: new URLSearchParams({ wa: 'wsignin1.0',
            wresult: '<t:RequestSecurityTokenResponse xmlns:t="http://' +
              'schemas.xmlsoap.org/ws/2005/02/trust">' +
              '<t:RequestedSecurityToken>' + token +
              '</t:RequestedSecurityToken>' +
              '</t:RequestSecurityTokenResponse>' }) });
        const text = await r.text();
        const cookie = String(r.headers.get('set-cookie') || '');
        const refused = r.status === HttpStatus.UNAUTHORIZED &&
          count() === before + 1;
        note(unverified ? refused && !cookie : !refused && !!cookie &&
             r.status < HttpStatus.BAD_REQUEST, '6. a federated sign-in ' +
             'with ' + type + ', ' + (unverified ? 'not verified: refused'
               : 'verified: a session'), r.status + ' ' + cookie +
             text.replace(/\s+/g, ' ').slice(0, 400));
      }
    }

    // --- A credential --------------------------------------------------------
    const kept = require(ROOT + '/oid4vc/vc_issued');
    const about = Object.assign(claimsOf(own.json.access_token),
                                { scope: 'usd-credential' });
    note(kept.subjectFromToken(about, true, ['usd-credential']) === alice &&
         kept.subjectFromToken(Object.assign({}, about, { [MARK]: true }),
                               true, ['usd-credential']) === '',
         '7. a credential signs in only whoever a verified token named');

    // --- What a responder signs about whoever a request names ----------------
    const ONE = 'urn:oasis:names:tc:SAML:1.0:';
    const TWO = 'urn:oasis:names:tc:SAML:2.0:';
    const NOW = 'IssueInstant="' + new Date().toISOString() + '"';
    const soap = async function (path, body) {
      const r = await fetch(base + path, { method: 'POST',
        headers: { 'content-type': 'text/xml' },
        body: '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/' +
          'envelope/"><s:Body>' + body + '</s:Body></s:Envelope>' });
      const text = await r.text();
      return { text: text, assertion: (/<([a-z0-9]+:)?Assertion[ >][\s\S]*<\/([a-z0-9]+:)?Assertion>/
        .exec(text) || [''])[0] };
    };
    const ask11 = function (inner) {
      return soap('/saml11/responder', '<p:Request xmlns:p="' + ONE +
        'protocol" xmlns:a="' + ONE + 'assertion" MajorVersion="1" ' +
        'MinorVersion="1" RequestID="_u' + Math.random().toString(36)
        .slice(2) + '" ' + NOW + '>' + inner + '</p:Request>');
    };
    const query11 = function (kind, to) {
      return ask11('<p:' + kind + (kind === 'AttributeQuery' ? ' Resource="' +
        to + '"' : '') + '><a:Subject><a:NameIdentifier>usd-alice' +
        '</a:NameIdentifier></a:Subject></p:' + kind + '>');
    };
    const signsIn = async function (token) {
      const r = await fetch(acs, { method: 'POST', redirect: 'manual',
        body: new URLSearchParams({ wa: 'wsignin1.0', wresult:
          '<t:RequestSecurityTokenResponse xmlns:t="http://schemas.xmlsoap.' +
          'org/ws/2005/02/trust"><t:RequestedSecurityToken>' + token +
          '</t:RequestedSecurityToken></t:RequestSecurityTokenResponse>' }) });
      await r.text();
      return !!r.headers.get('set-cookie');
    };
    const marksIt = function (assertion) {
      return assertion.indexOf('"' + MARK + '"') > 0;
    };
    const about8 = await query11('AttributeQuery', there.token_endpoint);
    note(about8.assertion && marksIt(about8.assertion), '8. an AttributeQuery ' +
         'from nobody: the answer says so', about8.text.slice(0, 1500));
    const told = await exchange(b64u(about8.assertion), 'saml1',
                                { scope: 'openid' }, RECEIVER);
    note(!!about8.assertion && !('id_token' in told.json) &&
         (told.status !== HttpStatus.OK ||
          claimsOf(told.json.access_token)[MARK] === true), '8. and it ' +
         'brings no ID Token in the second realm', told.text.slice(0, 400));
    const forFed = await query11('AttributeQuery', entityId);
    note(!!forFed.assertion && !(await signsIn(forFed.assertion)),
         '8. nor a session', forFed.text.slice(0, 400));
    const authentication = await query11('AuthenticationQuery', '');
    note(/AuthenticationStatement/.test(authentication.assertion) &&
         marksIt(authentication.assertion), '8. an AuthenticationQuery from ' +
         'nobody: the answer says so', authentication.text.slice(0, 1500));
    const byId = await ask11('<a:AssertionIDReference>' +
      (/AssertionID="([^"]+)"/.exec(about8.assertion) || [])[1] +
      '</a:AssertionIDReference>');
    note(!!byId.assertion && marksIt(byId.assertion), '8. and it says so ' +
         'when it is asked for by its id', byId.text.slice(0, 600));
    const artifact = await ask11('<p:AssertionArtifact>' + Buffer.concat([
      Buffer.from([0, 1]), Buffer.alloc(40, 7)]).toString('base64') +
      '</p:AssertionArtifact>');
    note(!artifact.assertion, '8. an artifact nobody was given: nothing is ' +
         'signed', artifact.text.slice(0, 600));

    // The SAML 2.0 attribute authority, about a person signed in to the party
    // that is named.
    const authn = require(ROOT + '/authn/authn');
    const PARTY = 'urn:usd:party';
    applications.createApplication({ identifier: PARTY,
      protocols: ['saml2', 'saml11'], fields: { samlEntityId: [PARTY] } });
    const session = authn.sessionsOf('usd-alice')[0];
    session.saml2ServiceProviders = { [PARTY]: { acs: 'https://usd.example/a',
      idpEntityId: 'urn:x', at: Date.now(), nameId: 'usd-alice',
      nameIdFormat: '' } };
    session.saml11RelyingParties = { [PARTY]: { nameId: 'usd-alice',
                                                at: Date.now() } };
    authn.noteSessionChanged(session);
    const query2 = function () {
      return soap('/saml2/aa', '<p:AttributeQuery xmlns:p="' + TWO +
        'protocol" xmlns:a="' + TWO + 'assertion" ID="_u' +
        Math.random().toString(36).slice(2) + '" Version="2.0" ' + NOW +
        '><a:Issuer>' + PARTY + '</a:Issuer><a:Subject><a:NameID>usd-alice' +
        '</a:NameID></a:Subject></p:AttributeQuery>');
    };
    const anonymous = await query2();
    note(marksIt(anonymous.assertion), '8. the SAML 2.0 attribute authority ' +
         'says so to a caller that does not authenticate',
         anonymous.text.slice(-1500));
    const resolved = await soap('/saml2/ars', '<p:ArtifactResolve xmlns:p="' +
      TWO + 'protocol" xmlns:a="' + TWO + 'assertion" ID="_uar" ' +
      'Version="2.0" ' + NOW + '><a:Issuer>' + PARTY + '</a:Issuer>' +
      '<p:Artifact>' + Buffer.concat([Buffer.from([0, 4, 0, 0]),
        Buffer.alloc(40, 7)]).toString('base64') +
      '</p:Artifact></p:ArtifactResolve>');
    note(!resolved.assertion, '8. nor does its artifact resolver',
         resolved.text.slice(0, 600));
    const caller = require(ROOT + '/saml/request_signature');
    const judge = caller.authenticateSoapCaller;
    caller.authenticateSoapCaller = function () {
      return { refuse: false, via: 'test' };
    };
    const mode = require(ROOT + '/common/mode');
    const open = mode.opensTestControls;
    const known = await query2();
    mode.opensTestControls = function () {
      return false;
    };
    const known11 = await query11('AttributeQuery', PARTY);
    mode.opensTestControls = open;
    caller.authenticateSoapCaller = judge;
    note([known, known11].every(function (one) {
      return one.assertion && !marksIt(one.assertion);
    }), '8. a party that authenticated is answered about its session as ' +
        'before', (known.assertion ? '' : known.text) + known11.text);
    realms.run(realms.get('usd-b'), function () {
      config.setOverride('global.mode', 'product');
    });
    const inProduct = await soap(RECEIVER + '/saml11/responder',
      '<p:Request xmlns:p="' + ONE + 'protocol" xmlns:a="' + ONE +
      'assertion" MajorVersion="1" MinorVersion="1" RequestID="_uq" ' + NOW +
      '><p:AttributeQuery Resource="' + PARTY + '"><a:Subject>' +
      '<a:NameIdentifier>usd-alice</a:NameIdentifier></a:Subject>' +
      '</p:AttributeQuery></p:Request>');
    note(!inProduct.assertion, '8. in product nobody is answered without ' +
         'authenticating', inProduct.text.slice(0, 900));
  })().catch(function (e) {
    note(false, 'the child ran to its end', (e && e.stack) || e);
  }).then(function () {
    require('fs').writeFileSync(process.env.USD_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'usd-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { USD_ROOT: ROOT, USD_OUT: out,
    LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal', STS_HTTPS: 'false' });
  delete env.CONFIG_FILE;
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], { cwd: ROOT, env: env,
      encoding: 'utf8', timeout: 240000, maxBuffer: 1 << 28 });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // It died before it reported; the count below says so.
    findings = [];
  }
  fs.rmSync(dir, { recursive: true, force: true });
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  t.check(findings.length >= 170, 'every assertion ran', findings.length +
          ' ' + String(result.stderr || '').slice(-1500));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unverified_subject_other_doors',
  describe: 'what is signed about a subject no verified token names says so ' +
            'or is not signed, and signs nobody in at any door',
  run: run
};
