// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/token_exchange_own_assertion_ended.js
//
// ===========================================================================
// A SAML ASSERTION THIS REALM ISSUED ENDS, AT THE TOKEN EXCHANGE, WITH THE
// APPLICATION IT WAS ISSUED FOR (#3426).
//
// An administrator may declare this realm's own name as an RFC 7522 issuer
// (`oauthSamlAssertionIssuer`) with this realm's own signing certificate, and
// with `oauth2.tokenExchangeAudience` at `any-declared-relying-party` the
// application an assertion was addressed to may exchange it. What this realm
// issued is then held to that application's end as an ID Token is
// (`OAuth2Server.ownAssertionEndedCode()`). Asserted at a real token endpoint
// in a CHILD PROCESS (it flips `global.mode`), in PRODUCT unless said; every
// key pair is made here, the realm's own included (development regenerates
// it on every start):
//   E1. before the application is deleted, its own SAML 2.0 and SAML 1.1
//       assertions are exchanged, and one as an actor_token (the controls);
//   E2. once it is deleted and made again under the same name, a SAML 2.0
//       and a SAML 1.1 assertion issued before are refused (STS-OAUTH-1060),
//       as subject_token and as actor_token, and so is one this realm's key
//       signed under another name declared with its certificate;
//   E3. another issuer's assertion, issued before, is still exchanged;
//   E4. an assertion issued after the application was made again is
//       exchanged, as subject_token and as actor_token;
//   E5. one carrying this realm's name and no IssueInstant is refused, an
//       application that stands notwithstanding;
//   E6. DEVELOPMENT: an assertion of an application whose registration was
//       withdrawn is refused;
//   E7. DEVELOPMENT: an assertion addressed to one application and
//       presented by another client ends with the application it was
//       addressed to, and not with the client presenting it;
//   E8. an assertion of an application deleted and replaced by ANOTHER entry
//       with the same entityID and ACS is refused when that entry presents
//       it, and one issued to the new entry is exchanged;
//   E9. deleting an entry whose entityID is ANOTHER live entry's client_id
//       leaves that entry's access token active and its client served;
//   E10. read as the subject of an identity assertion
//       (`IdentityAssertionIssue.samlClaims()`), E8's assertions are
//       answered the same.
//
// The names this file invents: the people `tos-pat` and `tos-dave`, the
// applications `tos-app`, `tos-client`, `tos-back`, `tos-wd`, `tos-rp`,
// `tos-rp-stays`, `tos-presenter`, `tos-sp1`, `tos-sp2`, `tos-self-idp`,
// `tos-alias-idp`, `tos-saml-idp`, `tos-shared-sp` and `tos-oidc`, the
// issuer name `https://tos-alias.example.invalid`, and the example.invalid
// addresses below.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const os = require('os');
const fs = require('fs');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'token_exchange_own_assertion_ended',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Runs in the child. Stringified, so it may use nothing from this file's
// scope, and — code in a `node -e` child — is exempt from the Entering/Leaving
// rule (root CLAUDE.md, *Code style*).
function childMain() {
  const ROOT = process.env.TOS_ROOT;
  const OUT = process.env.TOS_OUT;
  const http = require('http');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const request = function (port, method, where, form) {
    return new Promise(function (resolve) {
      const body = form ? new URLSearchParams(form).toString() : '';
      const req = http.request({ host: '127.0.0.1', port: port, path: where,
        method: method,
        headers: form ? { 'content-type': 'application/x-www-form-urlencoded',
                          'content-length': Buffer.byteLength(body) } : {} },
      function (res) {
        let text = '';
        res.on('data', function (c) { text += c; });
        res.on('end', function () {
          let json = {};
          try {
            json = JSON.parse(text);
          } catch (e) {
            json = { parseError: e.message };
          }
          resolve({ status: res.statusCode, json: json, text: text });
        });
      });
      req.end(body);
    });
  };
  const claimsOf = function (jwt) {
    return JSON.parse(Buffer.from(String(jwt).split('.')[1], 'base64url')
                            .toString('utf8'));
  };
  const sleep = function (ms) {
    return new Promise(function (r) { setTimeout(r, ms); });
  };

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const applications = require(ROOT + '/common/applications');
    const audit = require(ROOT + '/common/audit');
    const helpers = require(ROOT + '/common/helpers');
    const pki = require(ROOT + '/common/pki');
    const roles = require(ROOT + '/common/roles');
    const dir = require(ROOT + '/ldap/ldap_server');
    const saml2 = require(ROOT + '/saml/saml2');
    const saml11 = require(ROOT + '/saml/saml11');
    const signer = require(ROOT + '/tests/protocol/saml_xmldsig.js');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;

    const discovery = await request(port, 'GET',
                                    '/.well-known/openid-configuration');
    const TOKEN = String(discovery.json.token_endpoint || '');
    const ISSUER = String(discovery.json.issuer || '');
    note(TOKEN && ISSUER, 'precondition: discovery names the token endpoint ' +
         'and the issuer', TOKEN + ' ' + ISSUER);

    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const T = { saml2: 'urn:ietf:params:oauth:token-type:saml2',
                saml1: 'urn:ietf:params:oauth:token-type:saml1' };
    const A_ENTITY = 'https://tos-app.example.invalid/sp';
    const A_ACS = 'https://tos-app.example.invalid/sp/acs';
    const W_ENTITY = 'https://tos-wd.example.invalid/sp';
    const W_ACS = 'https://tos-wd.example.invalid/sp/acs';
    const BACK = 'https://tos-back.example.invalid';
    const R_ENTITY = 'https://tos-rp.example.invalid/sp';
    const STAYS_ENTITY = 'https://tos-rp-stays.example.invalid/sp';
    // One string, a service provider's entityID and another entry's
    // client_id (E9).
    const SHARED = 'https://tos-shared.example.invalid';
    const S_ENTITY = 'https://tos-sp.example.invalid/sp';
    const S_ACS = 'https://tos-sp.example.invalid/sp/acs';
    const SAML_ISS = 'https://tos-saml-idp.example.invalid';
    // Another name for this realm, as a base that is not pinned gives it.
    const ALIAS_ISS = 'https://tos-alias.example.invalid';

    // --- the fixtures, made in DEVELOPMENT.
    if (!pki.hasChain()) {
      await pki.start({});
    }
    ['tos-pat', 'tos-dave'].forEach(function (name) {
      dir.createUser(name, { invent: false });
    });
    const confidential = function (identifier, fields, protocols) {
      return applications.createApplication({ identifier: identifier,
        protocols: protocols || ['oauth2', 'oidc'],
        fields: Object.assign({ oauthClientId: identifier,
          oauthClientSecret: identifier + '-secret-0123456789abcdef0123',
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthGrantType: ['client_credentials', EXCHANGE],
          oauthAllowedScope: ['openid', 'api'] }, fields || {}) });
    };
    // A, a SAML service provider and an OAuth client in one entry: it holds
    // what this realm's identity provider issued it, and exchanges it.
    const makeA = function () {
      return confidential('tos-app', { samlEntityId: [A_ENTITY],
        oauthAudience: [A_ENTITY], samlAssertionConsumerService: [A_ACS] },
      ['oauth2', 'oidc', 'saml2', 'saml11']);
    };
    const firstA = makeA();
    // R, a relying party another client presents an assertion of (E7).
    const makeR = function () {
      return confidential('tos-rp', { samlEntityId: [R_ENTITY] },
                          ['oauth2', 'saml2']);
    };
    makeR();
    // A relying party that stands, and a client that ends, for E7d.
    confidential('tos-rp-stays', { samlEntityId: [STAYS_ENTITY] },
                 ['oauth2', 'saml2']);
    const makePresenter = function () {
      return confidential('tos-presenter');
    };
    makePresenter();
    // S, an entry another entry takes the place of (E8), by entityID, ACS
    // and the audience its client exchanges for.
    const makeS = function (identifier) {
      return confidential(identifier, { samlEntityId: [S_ENTITY],
        oauthAudience: [S_ENTITY], samlAssertionConsumerService: [S_ACS] },
      ['oauth2', 'oidc', 'saml2']);
    };
    makeS('tos-sp1');
    // E9: a service provider, and a separate OAuth client whose client_id
    // is that provider's entityID.
    confidential('tos-shared-sp', { samlEntityId: [SHARED] },
                 ['oauth2', 'saml2']);
    confidential('tos-oidc', { oauthClientId: SHARED });
    const asShared = { client_id: SHARED,
      client_secret: 'tos-oidc-secret-0123456789abcdef0123' };
    const sharedToken = function () {
      return request(port, 'POST', '/oauth2/token', Object.assign({
        grant_type: 'client_credentials', scope: 'api' }, asShared));
    };
    // The exchanging client of the actor cases, which delegates to R.
    confidential('tos-client', { appAllowedToDelegateTo: ['tos-back'] });
    confidential('tos-back', { oauthAudience: [BACK],
                               appAllowedToActOnBehalfOf: ['tos-dave'] });
    roles.write(String(config.value('delegation.actorRole')),
                { users: ['tos-dave'], groups: [] });

    // THIS REALM'S OWN NAME DECLARED AS AN ISSUER, with this realm's own XML
    // signing certificate and one more made here, so that an assertion
    // under the realm's name can be built without an IssueInstant (E5).
    const ownCert = String((helpers.ownXmlSigningCertificates()[0] || {})
      .certPem || '');
    const namePair = await pki.issueSigningKeyPair(undefined,
      { identifier: 'tos-self-idp', purpose: 'saml', keyAlg: 'rsa-3072' });
    const otherPair = await pki.issueSigningKeyPair(undefined,
      { identifier: 'tos-saml-idp', purpose: 'saml', keyAlg: 'rsa-3072' });
    note(ownCert && namePair.ok && otherPair.ok, 'precondition: this ' +
         'realm\'s XML signing certificate, and two RFC 7522 key pairs ' +
         'issued here', JSON.stringify([namePair.errors, otherPair.errors]));
    const selfIdp = applications.createApplication({
      identifier: 'tos-self-idp', protocols: ['oauth2'],
      fields: { oauthSamlAssertionIssuer: [ISSUER],
                oauthSamlAssertionSigningCertificate: ownCert +
                  '\n' + namePair.issued.certificatePem } });
    const otherIdp = applications.createApplication({
      identifier: 'tos-saml-idp', protocols: ['oauth2'],
      fields: { oauthSamlAssertionIssuer: [SAML_ISS],
                oauthSamlAssertionSigningCertificate:
                  otherPair.issued.certificatePem } });
    const aliasIdp = applications.createApplication({
      identifier: 'tos-alias-idp', protocols: ['oauth2'],
      fields: { oauthSamlAssertionIssuer: [ALIAS_ISS],
                oauthSamlAssertionSigningCertificate: ownCert } });
    note(firstA && firstA.ok !== false && selfIdp && selfIdp.ok !== false &&
         otherIdp && otherIdp.ok !== false && aliasIdp &&
         aliasIdp.ok !== false,
         'precondition: the application and both declared issuers are made, ' +
         'the realm\'s own name among them',
         JSON.stringify([firstA, selfIdp, otherIdp]).slice(0, 600));

    const b64u = function (xml) {
      return Buffer.from(String(xml), 'utf8').toString('base64url');
    };
    // An assertion THIS REALM issued: its own builders, its own key. Four
    // minutes, not five: a builder reads the clock twice, and five can come
    // out a millisecond over oauth2.saml2BearerMaxLifetimeS's 300 seconds.
    const own2 = function (subject, audience, recipient, issuer) {
      return b64u(saml2.buildSamlAssertion(subject, audience, 4,
        { issuer: issuer || ISSUER,
          subjectConfirmation: { recipient: recipient } }));
    };
    const own1 = function (subject, audience) {
      return b64u(saml11.buildSaml11Assertion({ subject: subject,
        audience: audience, lifetimeMin: 4, issuer: ISSUER }));
    };
    // An assertion another issuer signed, with the test's builder.
    const signed = function (pair, issuer, subject, audience, recipient,
                             strip) {
      const built = signer.buildAssertion({ issuer: issuer,
        subject: subject, audience: audience, recipient: recipient });
      const xml = strip ? built.xml.replace(/ IssueInstant="[^"]*"/, '')
                        : built.xml;
      const p = pair.issued;
      return signer.b64u(signer.sign({ id: built.id, xml: xml },
                                     p.privateKeyPem, p.certificatePem));
    };
    const as = function (identifier) {
      return { client_id: identifier,
               client_secret: identifier + '-secret-0123456789abcdef0123' };
    };
    const exchange = function (client, token, type, extra) {
      return request(port, 'POST', '/oauth2/token', Object.assign({
        grant_type: EXCHANGE, subject_token: token, subject_token_type: type
      }, as(client), extra || {}));
    };
    const countOf = function (code) {
      return audit.list().filter(function (row) {
        return row.errorCode === code;
      }).length;
    };
    // Refused invalid_request, and the code recorded once more than before.
    const refusedWith = async function (attempt, code) {
      const before = countOf(code);
      const r = await attempt();
      return { r: r, ok: r.status === HttpStatus.BAD_REQUEST &&
        r.json.error === 'invalid_request' && !r.json.access_token &&
        countOf(code) > before };
    };
    const show = function (r) {
      return r.status + ' ' + r.text.slice(0, 400);
    };
    const subOf = function (r) {
      return r.json.access_token ? claimsOf(r.json.access_token).sub : '';
    };
    const actSubOf = function (r) {
      const act = r.json.access_token ? claimsOf(r.json.access_token).act
                                      : null;
      return act ? act.sub : '';
    };
    const patSub = helpers.subjectForName('tos-pat');
    const daveSub = helpers.subjectForName('tos-dave');
    // The actor case: tos-client exchanges another issuer's assertion about
    // tos-pat, with an actor_token about tos-dave, for R.
    const withActor = function (actorToken) {
      return exchange('tos-client', signed(otherPair, SAML_ISS, 'tos-pat',
        TOKEN, TOKEN), T.saml2, { audience: BACK, actor_token: actorToken,
        actor_token_type: T.saml2 });
    };

    config.setOverride('oauth2.consentRequired', false);
    config.setOverride('oauth2.tokenExchangeAudience',
                       'any-declared-relying-party');
    // This realm's own key was made in development, at 2048 bits, and
    // product holds a partner's XML signature and certificate to 3072 unless
    // told otherwise: a realm that declares its own certificate in product
    // lowers those floors or holds a larger key. A line without the settings
    // has no such floors.
    config.setOverride('saml.xmlSignatureMinRsaBits', 2048);
    config.setOverride('keys.peerRsaMinBits', 2048);
    config.setOverride('global.mode', 'product');
    try {
      // --- E1. the controls, and what is kept for after -------------------
      let r = await exchange('tos-app', own2('tos-pat', A_ENTITY, A_ACS),
                             T.saml2);
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E1a. this realm\'s own SAML 2.0 assertion, addressed to the ' +
           'application, is exchanged by it', show(r));
      r = await exchange('tos-app', own1('tos-pat', A_ENTITY), T.saml1);
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E1b. and its own SAML 1.1 assertion', show(r));
      r = await withActor(own2('tos-dave', A_ENTITY, TOKEN));
      note(r.status === HttpStatus.OK && actSubOf(r) === daveSub,
           'E1c. and its own SAML 2.0 assertion as an actor_token, act.sub ' +
           'the person it names', show(r));
      r = await exchange('tos-app', signed(namePair, ISSUER, 'tos-pat',
        A_ENTITY, A_ACS), T.saml2);
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E1d. one under this realm\'s name signed by the other declared ' +
           'certificate is exchanged too', show(r));
      r = await exchange('tos-app', own2('tos-pat', A_ENTITY, A_ACS,
                                         ALIAS_ISS), T.saml2);
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E1e. and one this realm\'s key signed under another name ' +
           'declared with its certificate', show(r));
      const old2 = own2('tos-pat', A_ENTITY, A_ACS);
      const oldAlias = own2('tos-pat', A_ENTITY, A_ACS, ALIAS_ISS);
      // E7's and E8's controls, and what is kept for after.
      // In DEVELOPMENT, which records the delegation policy's answer
      // rather than enforcing it: what E7 pins is whose end is asked, and
      // that is the same in either mode.
      const viaClient = async function (token, presenter) {
        const client = presenter || 'tos-client';
        config.setOverride('global.mode', 'development');
        try {
          return await exchange(client, token, T.saml2,
                                { audience: client });
        } finally {
          config.setOverride('global.mode', 'product');
        }
      };
      r = await viaClient(own2('tos-pat', R_ENTITY, TOKEN));
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E7a. DEVELOPMENT: an assertion addressed to one application is ' +
           'exchanged by another client', show(r));
      r = await exchange('tos-sp1', own2('tos-pat', S_ENTITY, S_ACS),
                         T.saml2);
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E8a. an application\'s own assertion is exchanged by it', show(r));
      const oldR = own2('tos-pat', R_ENTITY, TOKEN);
      const oldStays = own2('tos-pat', STAYS_ENTITY, TOKEN);
      const heldShared = await sharedToken();
      note(heldShared.status === HttpStatus.OK &&
           heldShared.json.access_token, 'precondition: the client whose ' +
           'client_id is the other entry\'s entityID holds an access token',
      show(heldShared));
      const oldS = own2('tos-pat', S_ENTITY, S_ACS);
      const old1 = own1('tos-pat', A_ENTITY);
      const oldActor = own2('tos-dave', A_ENTITY, TOKEN);
      const oldOther = signed(otherPair, SAML_ISS, 'tos-pat', A_ENTITY,
                              A_ACS);

      // --- the application is deleted, and made again ---------------------
      const gone = applications.deleteApplication('tos-app');
      const again = makeA();
      const goneR = applications.deleteApplication('tos-rp');
      const againR = makeR();
      const goneS = applications.deleteApplication('tos-sp1');
      const madeS2 = makeS('tos-sp2');
      const goneShared = applications.deleteApplication('tos-shared-sp');
      note(goneShared && goneShared.ok !== false, 'precondition: the ' +
           'service provider whose entityID is that client_id is deleted',
      JSON.stringify(goneShared).slice(0, 300));
      const goneP = applications.deleteApplication('tos-presenter');
      const againP = makePresenter();
      note([goneR, againR, goneS, madeS2, goneP, againP].every(
        function (one) {
        return one && one.ok !== false;
      }), 'precondition: the relying party and a presenting client are ' +
           'deleted and made again, and the other is deleted and replaced ' +
           'by a new entry',
      JSON.stringify([goneR, againR, goneS, madeS2, goneP, againP])
        .slice(0, 400));
      note(gone && gone.ok !== false && again && again.ok !== false,
           'precondition: the application is deleted and made again under ' +
           'the same name', JSON.stringify([gone, again]).slice(0, 400));
      // An instant stated in seconds is the start of its second: past the
      // second it was made again in, so what is issued next is the new one's.
      await sleep(1100);

      // --- E2. what was issued before is refused --------------------------
      let x = await refusedWith(function () {
        return exchange('tos-app', old2, T.saml2);
      }, 'STS-OAUTH-1060');
      note(x.ok, 'E2a. a SAML 2.0 assertion this realm issued before the ' +
           'application was deleted is refused (1060)', show(x.r));
      x = await refusedWith(function () {
        return exchange('tos-app', old1, T.saml1);
      }, 'STS-OAUTH-1060');
      note(x.ok, 'E2b. and a SAML 1.1 one (1060)', show(x.r));
      x = await refusedWith(function () {
        return withActor(oldActor);
      }, 'STS-OAUTH-1060');
      note(x.ok, 'E2c. and one as the actor_token (1060)', show(x.r));
      x = await refusedWith(function () {
        return exchange('tos-app', oldAlias, T.saml2);
      }, 'STS-OAUTH-1060');
      note(x.ok, 'E2d. and one this realm\'s key signed under another name ' +
           '(1060)', show(x.r));

      // --- E3. another issuer's is untouched ------------------------------
      r = await exchange('tos-app', oldOther, T.saml2);
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E3. another issuer\'s assertion issued before the deletion is ' +
           'still exchanged', show(r));

      // --- E4. what is issued since stands --------------------------------
      r = await exchange('tos-app', own2('tos-pat', A_ENTITY, A_ACS),
                         T.saml2);
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E4a. a SAML 2.0 assertion issued after the application was made ' +
           'again is exchanged', show(r));
      r = await exchange('tos-app', own1('tos-pat', A_ENTITY), T.saml1);
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E4b. and a SAML 1.1 one', show(r));
      r = await withActor(own2('tos-dave', A_ENTITY, TOKEN));
      note(r.status === HttpStatus.OK && actSubOf(r) === daveSub,
           'E4c. and one as the actor_token', show(r));

      // --- E7. the relying party's end, not the presenter's ---------------
      x = await refusedWith(function () {
        return viaClient(oldR);
      }, 'STS-OAUTH-1060');
      note(x.ok, 'E7b. DEVELOPMENT: once the application it was addressed ' +
           'to is deleted ' +
           'and made again, it is refused though the client presenting it ' +
           'stands (1060)', show(x.r));
      r = await viaClient(own2('tos-pat', R_ENTITY, TOKEN));
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E7c. DEVELOPMENT: and one issued to it since is exchanged',
           show(r));
      r = await viaClient(oldStays, 'tos-presenter');
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E7d. DEVELOPMENT: one addressed to an application that stands ' +
           'is exchanged though the client presenting it was deleted and ' +
           'made again since it was issued', show(r));

      // --- E8. another entry under the same entityID ----------------------
      x = await refusedWith(function () {
        return exchange('tos-sp2', oldS, T.saml2);
      }, 'STS-OAUTH-1060');
      note(x.ok, 'E8b. an assertion of a deleted application is refused when ' +
           'another entry with its entityID and ACS presents it (1060)',
      show(x.r));
      r = await exchange('tos-sp2', own2('tos-pat', S_ENTITY, S_ACS),
                         T.saml2);
      note(r.status === HttpStatus.OK && subOf(r) === patSub,
           'E8c. and one issued to that entry since is exchanged', show(r));

      // --- E10. the same, as the subject of an identity assertion --------
      const opened = function (token) {
        return require(ROOT + '/oauth-oidc/identity_assertion_issue')
          .samlClaims({ subjectToken: token, samlIssuer: ISSUER,
            sessionOf: function () {
              return { username: 'tos-pat', authTime: 1, acr: '', amr: [] };
            } }, 'tos-sp2');
      };
      const oldOpened = opened(oldS);
      note(oldOpened.ok === false && oldOpened.ended === true &&
           oldOpened.code === 'STS-OAUTH-1060',
           'E10a. as the subject of an identity assertion it is refused ' +
           'to that entry too (1060)', JSON.stringify(oldOpened));
      const newOpened = opened(own2('tos-pat', S_ENTITY, S_ACS));
      note(newOpened.ok === true && newOpened.claims.sub === patSub,
           'E10b. and one issued to that entry since is taken',
           JSON.stringify(newOpened));

      // --- E9. a namesake client_id is not ended -------------------------
      r = await request(port, 'POST', '/oauth2/introspect', Object.assign({
        token: String(heldShared.json.access_token || '') }, asShared));
      note(r.status === HttpStatus.OK && r.json.active === true,
           'E9a. the access token of a client whose client_id is the deleted ' +
           'entry\'s entityID is still active, and was not revoked', show(r));
      r = await sharedToken();
      note(r.status === HttpStatus.OK && r.json.access_token,
           'E9b. and that client is still issued tokens', show(r));

      // --- E5. no instant, no exchange ------------------------------------
      x = await refusedWith(function () {
        return exchange('tos-app', signed(namePair, ISSUER, 'tos-pat',
          A_ENTITY, A_ACS, true), T.saml2);
      }, 'STS-OAUTH-1060');
      note(x.ok, 'E5. one under this realm\'s name with no IssueInstant is ' +
           'refused (1060), though its application stands', show(x.r));
    } finally {
      config.clearOverride('global.mode');
      config.clearOverride('saml.xmlSignatureMinRsaBits');
      config.clearOverride('keys.peerRsaMinBits');
    }

    // --- E6. DEVELOPMENT: a withdrawn registration ------------------------
    const madeW = confidential('tos-wd', { samlEntityId: [W_ENTITY],
      samlAssertionConsumerService: [W_ACS] },
    ['oauth2', 'oidc', 'saml2']);
    let d = await exchange('tos-wd', own2('tos-pat', W_ENTITY, W_ACS),
                           T.saml2);
    note(madeW && madeW.ok !== false && d.status === HttpStatus.OK &&
         subOf(d) === patSub, 'E6a. DEVELOPMENT: the control, an ' +
         'application\'s own assertion exchanged while it is registered',
         show(d));
    const heldW = own2('tos-pat', W_ENTITY, W_ACS);
    const withdrawn = applications.forgetRegistration('tos-wd');
    note(withdrawn === true, 'precondition: its registration is withdrawn',
         String(withdrawn));
    const y = await refusedWith(function () {
      return exchange('tos-wd', heldW, T.saml2);
    }, 'STS-OAUTH-1060');
    note(y.ok, 'E6b. DEVELOPMENT: once its registration is withdrawn, an ' +
         'assertion this realm issued it before is refused (1060)',
         show(y.r));
    config.clearOverride('oauth2.tokenExchangeAudience');
    config.clearOverride('oauth2.consentRequired');
    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'sts-tos-' + process.pid + '-' +
                                     Date.now() + '.json');
  const env = Object.assign({}, process.env, { TOS_OUT: out, TOS_ROOT: ROOT,
    STS_HTTPS: 'false' });
  delete env.CONFIG_FILE;
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(path.join(__dirname, '..', 'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      cwd: ROOT, env: env, encoding: 'utf8', timeout: 180000,
      maxBuffer: 256 * 1024 * 1024 });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // The child died before writing a report; said below with its status.
    findings = null;
  }
  try {
    fs.rmSync(out, { force: true });
  } catch (e) {
    // A temporary file left behind is not a failed assertion.
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings),
              'the child process reported its findings',
              'status=' + result.status + ' ' +
              String(result.stderr || '').slice(-2000))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'token_exchange_own_assertion_ended',
  describe: 'a SAML assertion this realm issued is refused at the token ' +
            'exchange once its application has ended (#3426)',
  run: run
};
