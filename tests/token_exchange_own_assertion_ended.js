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
//   E11. A NAME GIVEN UP BY AN EDIT ENDS WHAT WAS ISSUED UNDER IT, as a
//       deletion does, at every door that writes an application entry: an
//       assertion issued under an entityID the entry then gives up —
//       through the registry's remove (and an add taking it) and
//       update-fields, an LDAP modify, an LDAP rename whose old RDN was the
//       entityID, a rename out of ou=applications and an LDAP delete — is
//       refused when ANOTHER entry given that entityID presents it, and
//       one issued to that entry since is exchanged (a-g); a WS-Trust
//       AppliesTo and a WS-Federation realm given up end the same way and
//       are registered again when another entry takes them (h-i); a
//       client_id given up ends its token, which another entry listing it
//       then finds inactive (j); a client_id taken by an EDIT after it
//       ended is registered again, so that entry's new token is active
//       (k); an entry with no appIdentifier is filed under its cn RDN, and
//       a rename or a delete of it ends that name (l); an entry moved INTO
//       ou=applications registers its names (m); and, where the tree has
//       it, the identity assertion's SAML subject of the second entry is
//       refused too (n); a client_id in another case than its entry's
//       ends with the entry, so the old token is inactive once an entry is
//       made under that spelling (o), and the end holds for every case of
//       the name (p); and a realm holding applications.tokenEndsMax records
//       of ends takes an administrator's edit over the bound and ends the
//       name, and refuses an anonymous LDAP write that would add one,
//       changing nothing (q); no appIdentifier may be written on an entry
//       nested a level below ou=applications, and one there that carries
//       only an entityID gives it up the same way, and a delete of its
//       parent is refused and ends nothing (r); and an RFC 7592
//       update the directory does not take is not answered as stored (s);
//       and a listed client_id an edit lists only in another case is given
//       up, so its old token is inactive to the entry that lists it next (t).
//
// The names this file invents: the people `tos-pat` and `tos-dave`, the
// applications `tos-app`, `tos-client`, `tos-back`, `tos-wd`, `tos-rp`,
// `tos-rp-stays`, `tos-presenter`, `tos-sp1`, `tos-sp2`, `tos-self-idp`,
// `tos-alias-idp`, `tos-saml-idp`, `tos-shared-sp` and `tos-oidc`, the
// issuer name `https://tos-alias.example.invalid`, and the example.invalid
// addresses below; for E11, the person `tos-admin`, the applications
// `tos-e11-p1` to `tos-e11-p7`, `tos-e11-q1` to `tos-e11-q7`,
// `tos-e11-wst-p`, `tos-e11-wst-q`, `tos-e11-fed-p`, `tos-e11-fed-q`,
// `tos-e11-pc`, `tos-e11-qc`, `tos-e11-pd`, `tos-e11-qd`, `tos-e11-rv`,
// `TOS-E11-RV`, `tos-e11-rd`, `tos-e11-qb`, `tos-e11-rr`,
// `tos-e11-ur`, `tos-e11-px`, `tos-e11-pz`,
// the client_id `Tos-E11-Pay`, `tos-e11-nest`,
// `tos-e11-na` to `tos-e11-nc`, `tos-e11-nx`, `tos-e11-cn`
// (renamed `tos-e11-cn2`), `tos-e11-in-p` and `tos-e11-in`, the client_ids
// `tos-e11-xc` and `tos-e11-xd`, the entityID `urn:tos:e11:five` and the
// `https://tos-e11-*.example.invalid` names.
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

      // --- E11. a name given up by an edit ends what was issued under it ---
      // Every give-up door, each with its own entityID; the entry that
      // takes the name presents what was issued before. The LDAP doors are
      // driven through the handler the socket calls, bound as a person
      // holding Admin Write, in DEVELOPMENT (the protected-field rule binds
      // in both modes, and the attribute policy is product's).
      const ldapNs = require(ROOT + '/ldap/ldap_server');
      const AdminActions = require(ROOT + '/admin-core/admin_actions')
        .AdminActions;
      const actions = new AdminActions(AdminActions.defaultDeps());
      // Made in DEVELOPMENT, as the other people are.
      config.setOverride('global.mode', 'development');
      let adminGrant = null;
      try {
        ldapNs.createUser('tos-admin', { invent: false });
        adminGrant = require(ROOT + '/admin-ui/admin_rbac')
          .grant('tos-admin', 'write', { via: 'test' });
      } finally {
        config.setOverride('global.mode', 'product');
      }
      const adminDn = 'uid=tos-admin,' + ldapNs.usersDn();
      note(adminGrant && adminGrant.ok !== false, 'precondition: Admin ' +
           'Write for the LDAP doors', JSON.stringify(adminGrant));
      const APPS = ldapNs.applicationsDn();
      const ldapOp = async function (operation, shape) {
        config.setOverride('global.mode', 'development');
        try {
          return await Promise.resolve(ldapNs.performOperation(operation,
            Object.assign({ boundDn: adminDn, channel: 'ldaps' }, shape)));
        } finally {
          config.setOverride('global.mode', 'product');
        }
      };
      const ldapAdd = function (dn, attributes) {
        return ldapOp('add', { dn: dn,
          attributes: Object.keys(attributes).map(function (type) {
            return { type: type, values: [].concat(attributes[type]) };
          }) });
      };
      const ldapReplace = function (dn, type, values) {
        return ldapOp('modify', { dn: dn, changes: [{ operation: 'replace',
          modification: { type: type, values: [].concat(values) } }] });
      };
      const dnOf = function (identifier) {
        const v = applications.get(identifier);
        return v && v.dn ? String(v.dn) : '';
      };
      const okOf = function (one) {
        return !!one && one.ok !== false;
      };
      const entity = function (n) {
        return 'https://tos-e11-' + n + '.example.invalid/sp';
      };
      const acs = function (n) {
        return 'https://tos-e11-q' + n + '.example.invalid/sp/acs';
      };
      // The entry that takes a name: a service provider and a client of
      // the exchange, as S is (E8).
      const makeQ = function (n, name) {
        return confidential('tos-e11-q' + n, { samlEntityId: [name],
          oauthAudience: [name], samlAssertionConsumerService: [acs(n)] },
        ['oauth2', 'oidc', 'saml2']);
      };
      const makeP = function (n, name) {
        return applications.createApplication({
          identifier: 'tos-e11-p' + n, protocols: ['saml2'],
          fields: { samlEntityId: [name] } });
      };
      const cases = [];
      // 1. the registry's remove (/admin-api's `remove`).
      cases.push({ n: 1, door: 'the registry\'s remove', name: entity(1),
        give: function () {
          return applications.updateApplication('tos-e11-p1', {
            attribute: 'samlEntityId', mode: 'remove', value: entity(1),
            actor: 'tos-admin' });
        } });
      // 2. the same, the name then taken by an EDIT (/admin-api's `add`) of
      // an entry that stands. A list is never `set` (STS-REG-0008).
      cases.push({ n: 2, door: 'the registry\'s remove, taken by an add',
        name: entity(2), byEdit: true,
        give: function () {
          return applications.updateApplication('tos-e11-p2', {
            attribute: 'samlEntityId', mode: 'remove', value: entity(2),
            actor: 'tos-admin' });
        } });
      // 3. update-fields.
      cases.push({ n: 3, door: 'update-fields', name: entity(3),
        give: function () {
          return actions.updateApplicationFields('tos-e11-p3', { fields: {
            samlEntityId: [entity('3-moved')] } }, null, 'tos-admin');
        } });
      // 4. an LDAP modify.
      cases.push({ n: 4, door: 'an LDAP modify', name: entity(4),
        give: function () {
          return ldapReplace(dnOf('tos-e11-p4'), 'samlEntityId',
                             [entity('4-moved')]);
        } });
      // 5. an LDAP rename within ou=applications whose old RDN was the
      // entityID, with deleteOldRdn.
      const FIVE = 'urn:tos:e11:five';
      cases.push({ n: 5, door: 'an LDAP rename that drops its entityID RDN',
        name: FIVE, viaLdapAdd: true,
        give: function () {
          return ldapOp('modifyDN', { dn: 'samlEntityId=' + FIVE + ',' + APPS,
            newRdn: 'cn=tos-e11-p5', deleteOldRdn: true });
        } });
      // 6. an LDAP rename out of ou=applications.
      cases.push({ n: 6, door: 'an LDAP rename out of ou=applications',
        name: entity(6),
        give: function () {
          return ldapOp('modifyDN', { dn: dnOf('tos-e11-p6'),
            newRdn: 'cn=tos-e11-p6', newSuperior: ldapNs.baseDn() });
        } });
      // 7. an LDAP delete.
      cases.push({ n: 7, door: 'an LDAP delete', name: entity(7),
        give: function () {
          return ldapOp('del', { dn: dnOf('tos-e11-p7') });
        } });
      for (const one of cases) {
        if (one.viaLdapAdd) {
          one.made = await ldapAdd('samlEntityId=' + one.name + ',' + APPS, {
            objectClass: ['top', 'applicationProcess'],
            appIdentifier: 'tos-e11-p' + one.n, samlEntityId: [one.name] });
        } else {
          one.made = makeP(one.n, one.name);
        }
        if (one.byEdit) {
          one.q = confidential('tos-e11-q' + one.n, {
            oauthAudience: [one.name],
            samlAssertionConsumerService: [acs(one.n)] },
          ['oauth2', 'oidc', 'saml2']);
        }
        one.old = own2('tos-pat', one.name, acs(one.n));
      }
      // The SAML subject the identity assertion reads, on a line that has
      // it (its compiled module is beside its source in the image).
      const IdentityAssertionIssue = require('fs').existsSync(ROOT +
        '/oauth-oidc/identity_assertion_issue.js')
        ? require(ROOT + '/oauth-oidc/identity_assertion_issue') : null;
      const oldSubject = own2('tos-pat', entity(1), acs(1));

      // AppliesTo and a WS-Federation realm: the record of ends asked
      // directly, at the instant before the give-up and after the take.
      const WST_NAME = 'https://tos-e11-wst.example.invalid';
      const FED_NAME = 'https://tos-e11-fed.example.invalid';
      const wstP = applications.createApplication({ identifier:
        'tos-e11-wst-p', protocols: ['wstrust'],
        fields: { wstrustAppliesTo: [WST_NAME] } });
      const wstQ = applications.createApplication({ identifier:
        'tos-e11-wst-q', protocols: ['wstrust'], fields: {} });
      const fedP = applications.createApplication({ identifier:
        'tos-e11-fed-p', protocols: ['wsfed'],
        fields: { wsfedRealm: [FED_NAME] } });
      const fedQ = applications.createApplication({ identifier:
        'tos-e11-fed-q', protocols: ['wsfed'], fields: {} });

      // The client_id cases: one given up and then listed by another entry
      // (C), and one taken by an EDIT after its entry was deleted (D).
      const XC = 'tos-e11-xc';
      const XD = 'tos-e11-xd';
      const madeC = confidential('tos-e11-pc', {
        oauthClientId: ['tos-e11-pc', XC] });
      const asXc = function (owner) {
        return { client_id: XC,
          client_secret: owner + '-secret-0123456789abcdef0123' };
      };
      const ccToken = function (form) {
        return request(port, 'POST', '/oauth2/token', Object.assign({
          grant_type: 'client_credentials', scope: 'api' }, form));
      };
      const introspect = function (token, form) {
        return request(port, 'POST', '/oauth2/introspect', Object.assign({
          token: String(token || '') }, form));
      };
      const heldC = await ccToken(asXc('tos-e11-pc'));
      const madeD = confidential('tos-e11-pd', {
        oauthClientId: ['tos-e11-pd', XD] });
      const madeQd = confidential('tos-e11-qd');
      // The client_id in another case (o-p): the directory finds the entry
      // `tos-e11-rv` for `TOS-E11-RV`, and the token carries `TOS-E11-RV`.
      const RV_UPPER = 'TOS-E11-RV';
      const rvSecret = 'tos-e11-rv-secret-0123456789abcdef0123';
      const madeRv = confidential('tos-e11-rv');
      const heldRv = await ccToken({ client_id: RV_UPPER,
        client_secret: rvSecret });
      const madeRd = confidential('tos-e11-rd');
      // The cn-only entry, and the one moved in.
      const CN_NAME = 'https://tos-e11-cn.example.invalid/sp';
      const cnAdded = await ldapAdd('cn=tos-e11-cn,' + APPS, {
        objectClass: ['top', 'applicationProcess'], cn: 'tos-e11-cn',
        samlEntityId: [CN_NAME] });
      const IN_NAME = 'https://tos-e11-in.example.invalid/sp';
      const inP = applications.createApplication({ identifier: 'tos-e11-in-p',
        protocols: ['saml2'], fields: { samlEntityId: [IN_NAME] } });
      const inAdded = await ldapAdd('cn=tos-e11-in,' + ldapNs.baseDn(), {
        objectClass: ['top', 'applicationProcess'], cn: 'tos-e11-in',
        appIdentifier: 'tos-e11-in', samlEntityId: [IN_NAME] });
      note([wstP, wstQ, fedP, fedQ, madeC, madeD, madeQd, inP]
        .every(okOf) && cases.every(function (one) {
        return okOf(one.made) && (!one.byEdit || okOf(one.q));
      }) && heldC.status === HttpStatus.OK && heldC.json.access_token &&
           okOf(cnAdded) && okOf(inAdded) && okOf(madeRv) && okOf(madeRd) &&
           heldRv.status === HttpStatus.OK && heldRv.json.access_token,
      'precondition: the E11 entries are made, and the second client_id ' +
           'and the client_id in another case hold a token',
      JSON.stringify([cases.map(function (one) {
        return one.made;
      }), heldC.status, cnAdded, inAdded]).slice(0, 900));
      await sleep(1100);
      const beforeGive = Date.now();
      await sleep(5);

      // --- the names are given up -----------------------------------------
      for (const one of cases) {
        one.given = await one.give();
      }
      const wstGiven = applications.updateApplication('tos-e11-wst-p', {
        attribute: 'wstrustAppliesTo', mode: 'remove', value: WST_NAME,
        actor: 'tos-admin' });
      const fedGiven = await ldapReplace(dnOf('tos-e11-fed-p'), 'wsfedRealm',
        ['https://tos-e11-fed-moved.example.invalid']);
      const cGiven = applications.updateApplication('tos-e11-pc', {
        attribute: 'oauthClientId', mode: 'remove', value: XC,
        actor: 'tos-admin' });
      const dGone = applications.deleteApplication('tos-e11-pd');
      const cnRenamed = await ldapOp('modifyDN', { dn: 'cn=tos-e11-cn,' + APPS,
        newRdn: 'cn=tos-e11-cn2', deleteOldRdn: true });
      const inGone = applications.deleteApplication('tos-e11-in-p');
      const rvGone = applications.deleteApplication('tos-e11-rv');
      const rdGone = applications.deleteApplication('tos-e11-rd');
      note(cases.every(function (one) {
        return okOf(one.given);
      }) && okOf(wstGiven) && okOf(fedGiven) && okOf(cGiven) &&
           okOf(dGone) && okOf(cnRenamed) && okOf(inGone) &&
           okOf(rvGone) && okOf(rdGone),
      'precondition: every E11 door gives its name up',
      JSON.stringify(cases.map(function (one) {
        return one.given;
      }).concat([wstGiven, fedGiven, cGiven, dGone, cnRenamed, inGone,
        rvGone, rdGone])
        .filter(function (one) {
          return !okOf(one);
        })).slice(0, 900));
      const cnAt = Date.now();
      await sleep(5);
      const cnDeleted = await ldapOp('del', { dn: 'cn=tos-e11-cn2,' + APPS });
      await sleep(5);

      // --- and taken by another entry -------------------------------------
      for (const one of cases) {
        one.taken = one.byEdit
          ? applications.updateApplication('tos-e11-q' + one.n, {
            attribute: 'samlEntityId', mode: 'add', value: one.name,
            actor: 'tos-admin' })
          : makeQ(one.n, one.name);
      }
      const wstTaken = applications.updateApplication('tos-e11-wst-q', {
        attribute: 'wstrustAppliesTo', mode: 'add', value: WST_NAME,
        actor: 'tos-admin' });
      const fedTaken = applications.updateApplication('tos-e11-fed-q', {
        attribute: 'wsfedRealm', mode: 'add', value: FED_NAME,
        actor: 'tos-admin' });
      const madeQc = confidential('tos-e11-qc', {
        oauthClientId: ['tos-e11-qc', XC] });
      const dTaken = applications.updateApplication('tos-e11-qd', {
        attribute: 'oauthClientId', mode: 'add', value: XD,
        actor: 'tos-admin' });
      const inMoved = await ldapOp('modifyDN', {
        dn: 'cn=tos-e11-in,' + ldapNs.baseDn(), newRdn: 'cn=tos-e11-in',
        newSuperior: APPS });
      const madeRvUpper = confidential(RV_UPPER);
      note(cases.every(function (one) {
        return okOf(one.taken);
      }) && okOf(wstTaken) && okOf(fedTaken) && okOf(madeQc) &&
           okOf(dTaken) && okOf(inMoved) && okOf(cnDeleted) &&
           okOf(madeRvUpper),
      'precondition: another entry takes each name',
      JSON.stringify([cases.map(function (one) {
        return one.taken;
      }), wstTaken, fedTaken, madeQc, dTaken, inMoved, cnDeleted,
        madeRvUpper])
        .slice(0, 900));
      const takenAt = Date.now();
      await sleep(1100);

      // --- E11, the entityID at every door --------------------------------
      for (const one of cases) {
        x = await refusedWith(function () {
          return exchange('tos-e11-q' + one.n, one.old, T.saml2);
        }, 'STS-OAUTH-1060');
        r = await exchange('tos-e11-q' + one.n,
                           own2('tos-pat', one.name, acs(one.n)), T.saml2);
        note(x.ok && r.status === HttpStatus.OK && subOf(r) === patSub,
             'E11' + String.fromCharCode(96 + one.n) + '. ' + one.door +
             ': an assertion issued under the entityID before it was given ' +
             'up is refused when the entry that took it presents it (1060), ' +
             'and one issued to that entry since is exchanged',
        show(x.r) + ' | ' + show(r));
      }

      // --- E11h-i. AppliesTo and a WS-Federation realm ----------------------
      note(applications.audienceTokensEnded(WST_NAME, beforeGive) &&
           !applications.audienceTokensEnded(WST_NAME, takenAt + 1),
      'E11h. a WS-Trust AppliesTo given up by an edit ends what was ' +
           'issued under it, and is registered again when another entry ' +
           'takes it by an edit', '');
      note(applications.audienceTokensEnded(FED_NAME, beforeGive) &&
           !applications.audienceTokensEnded(FED_NAME, takenAt + 1),
      'E11i. a WS-Federation realm given up by an LDAP modify ends what was ' +
           'issued under it, and is registered again when another entry ' +
           'takes it', '');

      // --- E11j-k. a client_id --------------------------------------------
      r = await introspect(heldC.json.access_token, asXc('tos-e11-qc'));
      const freshC = await ccToken(asXc('tos-e11-qc'));
      const freshCSeen = await introspect(freshC.json.access_token,
                                          asXc('tos-e11-qc'));
      note(r.status === HttpStatus.OK && r.json.active === false &&
           freshCSeen.json.active === true,
      'E11j. a client_id given up by an edit ends the token issued under ' +
           'it: the entry that lists it since finds it inactive, and its own ' +
           'token is active', show(r) + ' | ' + show(freshCSeen));
      const freshD = await ccToken({ client_id: XD,
        client_secret: 'tos-e11-qd-secret-0123456789abcdef0123' });
      const freshDSeen = await introspect(freshD.json.access_token, {
        client_id: XD,
        client_secret: 'tos-e11-qd-secret-0123456789abcdef0123' });
      note(freshD.status === HttpStatus.OK &&
           freshDSeen.json.active === true,
      'E11k. a client_id taken by an edit after its entry was deleted is ' +
           'registered again: the token issued to that entry since is active',
      show(freshD) + ' | ' + show(freshDSeen));

      // --- E11l-m. an entry with no appIdentifier, and one moved in --------
      note(applications.tokensEnded('tos-e11-cn', beforeGive) &&
           applications.tokensEnded('tos-e11-cn2', cnAt) &&
           applications.audienceTokensEnded(CN_NAME, cnAt),
      'E11l. an entry with no appIdentifier is filed under its cn RDN: a ' +
           'rename ends what was issued under the old cn, and an LDAP ' +
           'delete ends the new one and its entityID', '');
      note(applications.audienceTokensEnded(IN_NAME, beforeGive) &&
           !applications.audienceTokensEnded(IN_NAME, takenAt + 1),
      'E11m. an entry renamed INTO ou=applications registers the entityID ' +
           'it brings, which an earlier entry\'s end still holds for what ' +
           'was issued before', '');

      // --- E11o-p. a client_id in another case -----------------------------
      const asRvUpper = { client_id: RV_UPPER,
        client_secret: RV_UPPER + '-secret-0123456789abcdef0123' };
      r = await introspect(heldRv.json.access_token, asRvUpper);
      const freshRv = await ccToken(asRvUpper);
      const freshRvSeen = await introspect(freshRv.json.access_token,
                                           asRvUpper);
      note(r.status === HttpStatus.OK && r.json.active === false &&
           freshRvSeen.json.active === true,
      'E11o. a token issued under a client_id in another case than its ' +
           'entry\'s ends with the entry: once it is deleted and an entry ' +
           'is made under that spelling, the old token is inactive and the ' +
           'new entry\'s own is active', show(r) + ' | ' + show(freshRvSeen));
      note(applications.tokensEnded('tos-e11-rd', beforeGive) &&
           applications.tokensEnded('TOS-E11-RD', beforeGive) &&
           applications.tokensEnded('Tos-E11-Rd', beforeGive),
      'E11p. the end of a deleted entry holds for its client_id in every ' +
           'case', '');

      // --- E11q. the bound on the record of ends ---------------------------
      // A realm at `applications.tokenEndsMax` takes an administrator's edit
      // over the bound, and it ends the name; a write nobody bound drives (an
      // anonymous LDAP modify) that would drop a name is refused and changes
      // nothing. (No registration update or refresh drops a name: RFC 7592
      // keeps the client_id, and a metadata document names none of them.)
      const QB_NAME = 'https://tos-e11-qb.example.invalid/sp';
      const RR_NAME = 'https://tos-e11-rr.example.invalid/sp';
      const madeQb = applications.createApplication({
        identifier: 'tos-e11-qb', protocols: ['saml2'],
        fields: { samlEntityId: [QB_NAME] } });
      const madeRr = applications.createApplication({
        identifier: 'tos-e11-rr', protocols: ['saml2'],
        fields: { samlEntityId: [RR_NAME] } });
      await sleep(5);
      const beforeQb = Date.now();
      await sleep(5);
      const overBefore = countOf('STS-REG-0393');
      config.setOverride('applications.tokenEndsMax', 1);
      let qbEdit = null;
      let rrAnswer = 'not asked';
      try {
        qbEdit = applications.updateApplication('tos-e11-qb', {
          attribute: 'samlEntityId', mode: 'remove', value: QB_NAME,
          actor: 'tos-admin' });
        rrAnswer = await ldapOp('modify', { dn: dnOf('tos-e11-rr'),
          boundDn: '', changes: [{ operation: 'replace', modification: {
            type: 'samlEntityId',
            values: ['https://tos-e11-rr-moved.example.invalid/sp'] } }] });
      } finally {
        config.clearOverride('applications.tokenEndsMax');
      }
      const rrAfter = JSON.stringify(applications.get('tos-e11-rr') || null);
      const overRows = countOf('STS-REG-0393') - overBefore;
      note(okOf(madeQb) && okOf(qbEdit) && overRows === 1 &&
           applications.audienceTokensEnded(QB_NAME, beforeQb),
      'E11q. a realm holding applications.tokenEndsMax records of ends ' +
           'takes an administrator\'s edit that gives a new name up, over ' +
           'the bound, and the name is ended, with one STS-REG-0393 audit row',
      JSON.stringify([overRows, madeQb, qbEdit]).slice(0, 600));
      note(okOf(madeRr) && !okOf(rrAnswer) &&
           JSON.stringify(rrAnswer).indexOf('ended tokens is full') >= 0 &&
           rrAfter.indexOf(RR_NAME) >= 0 &&
           !applications.audienceTokensEnded(RR_NAME, beforeQb),
      'E11q2. at the bound, an anonymous LDAP modify that would drop an ' +
           'entityID is refused (STS-REG-0392), and nothing changes',
      JSON.stringify(rrAnswer).slice(0, 600));

      // --- E11r. nested entries --------------------------------------------
      // An application is a direct child of ou=applications (#3586): an add
      // or a modify that would put an appIdentifier below one is refused,
      // namingViolation (STS-AGENT-1034), and nothing is stored. An entry
      // there that carries none of an application's own names is still
      // allowed, and the registry reads the whole subtree, so the entityID
      // it carries is given up the same way as one directly beneath: by a
      // rename moving it out, a delete and a modify. A delete of its parent
      // is refused while it has entries beneath it, and ends nothing.
      const NEST = 'cn=tos-e11-nest,' + APPS;
      const nestName = function (x) {
        return 'https://tos-e11-n' + x + '.example.invalid/sp';
      };
      const nestDn = function (x) {
        return 'cn=tos-e11-n' + x + ',' + NEST;
      };
      const NESTED_REFUSAL = 'direct child of ou=applications';
      const nestMade = [await ldapAdd(NEST, {
        objectClass: ['top', 'applicationProcess'], cn: 'tos-e11-nest' })];
      for (const x of ['a', 'b', 'c']) {
        nestMade.push(await ldapAdd(nestDn(x), {
          objectClass: ['top', 'applicationProcess'], cn: 'tos-e11-n' + x,
          samlEntityId: [nestName(x)] }));
      }
      const nestNamed = [
        await ldapAdd(nestDn('x'), {
          objectClass: ['top', 'applicationProcess'], cn: 'tos-e11-nx',
          appIdentifier: 'tos-e11-nx', samlEntityId: [nestName('x')] }),
        await ldapReplace(nestDn('c'), 'appIdentifier', 'tos-e11-nc')];
      note(nestNamed.every(function (one) {
        return !okOf(one) &&
          JSON.stringify(one).indexOf(NESTED_REFUSAL) >= 0;
      }) && !applications.get('tos-e11-nx') &&
           !applications.audienceTokensEnded(nestName('x'), Date.now()),
      'E11r. an add or a modify that would put an appIdentifier on an ' +
           'entry below an application is refused (namingViolation), and ' +
           'nothing is stored',
      JSON.stringify(nestNamed).slice(0, 900));
      await sleep(5);
      const beforeNest = Date.now();
      await sleep(5);
      const parentGone = await ldapOp('del', { dn: NEST });
      const parentEnded = ['a', 'b', 'c'].some(function (x) {
        return applications.audienceTokensEnded(nestName(x), beforeNest);
      });
      const nestGiven = [
        await ldapOp('modifyDN', { dn: nestDn('a'), newRdn: 'cn=tos-e11-na',
          newSuperior: ldapNs.baseDn() }),
        await ldapOp('del', { dn: nestDn('b') }),
        await ldapReplace(nestDn('c'), 'samlEntityId',
          ['https://tos-e11-nc-moved.example.invalid/sp'])];
      note(nestMade.every(okOf) && !okOf(parentGone) && !parentEnded &&
           nestGiven.every(okOf) &&
           ['a', 'b', 'c'].every(function (x) {
             return applications.audienceTokensEnded(nestName(x), beforeNest);
           }),
      'E11r2. an entry below an application that carries an entityID and ' +
           'none of an application\'s own names gives it up like one ' +
           'directly beneath ou=applications: a rename moving it out, a ' +
           'delete and a modify end it, and a delete of the parent is ' +
           'refused while it has entries beneath it and ends nothing',
      JSON.stringify([nestMade, parentGone, parentEnded, nestGiven])
        .slice(0, 900));
      await ldapOp('del', { dn: nestDn('c') });
      await ldapOp('del', { dn: NEST });
      await ldapOp('del', { dn: 'cn=tos-e11-na,' + ldapNs.baseDn() });

      // --- E11s. an RFC 7592 update the directory does not take ------------
      // The directory slot is stubbed to refuse the one write, and put back.
      const madeUr = confidential('tos-e11-ur');
      const installed = applications.directoryInstalled();
      let urAnswer = 'not asked';
      try {
        applications.setDirectory(Object.assign({}, installed, {
          writeApplication: function () {
            return false;
          } }));
        urAnswer = applications.updateRegistration('tos-e11-ur', {
          client_id: 'tos-e11-ur', client_name: 'tos-e11-ur renamed',
          grant_types: ['client_credentials'] }, {});
      } finally {
        applications.setDirectory(installed);
      }
      const urAfter = JSON.stringify(applications.get('tos-e11-ur') || null);
      note(okOf(madeUr) && urAnswer === null &&
           urAfter.indexOf('tos-e11-ur renamed') < 0,
      'E11s. an RFC 7592 update the directory does not take is answered ' +
           'as not stored, and nothing was changed',
      JSON.stringify([madeUr, urAnswer]).slice(0, 600));

      // --- E11t. a listed client_id whose case alone changes ---------------
      // A client_id listed in oauthClientId is matched exactly, so an edit
      // that lists it in another case gives it up: what was issued under the
      // old spelling ends, and another entry listing it later finds that
      // token inactive.
      const PAY = 'Tos-E11-Pay';
      const madePx = confidential('tos-e11-px', {
        oauthClientId: ['tos-e11-px', PAY] });
      const asPay = { client_id: PAY,
        client_secret: 'tos-e11-px-secret-0123456789abcdef0123' };
      const heldPay = await ccToken(asPay);
      await sleep(1100);
      const beforePx = Date.now();
      const pxGiven = await ldapReplace(dnOf('tos-e11-px'), 'oauthClientId',
        ['tos-e11-px', PAY.toLowerCase()]);
      await sleep(5);
      const payGone = await ccToken(asPay);
      const madePz = confidential('tos-e11-pz', {
        oauthClientId: ['tos-e11-pz', PAY] });
      await sleep(1100);
      const asPz = { client_id: 'tos-e11-pz',
        client_secret: 'tos-e11-pz-secret-0123456789abcdef0123' };
      r = await introspect(heldPay.json && heldPay.json.access_token, asPz);
      note(okOf(madePx) && heldPay.status === HttpStatus.OK &&
           okOf(pxGiven) && payGone.status !== HttpStatus.OK &&
           applications.tokensEnded(PAY, beforePx) && okOf(madePz) &&
           r.status === HttpStatus.OK && r.json.active === false,
      'E11t. a listed client_id an edit lists only in another case is given ' +
           'up: its old token is ended, and inactive to the entry that ' +
           'lists it next', JSON.stringify([heldPay.status, pxGiven,
        payGone.status, madePz, show(r)]).slice(0, 900));

      // --- E11n. the identity assertion's SAML subject --------------------
      if (IdentityAssertionIssue &&
          typeof IdentityAssertionIssue.samlClaims === 'function') {
        const sessionOf = function () {
          return { username: 'tos-pat', authTime: 1, acr: '', amr: [] };
        };
        const before = IdentityAssertionIssue.samlClaims({
          subjectToken: oldSubject, samlIssuer: ISSUER,
          sessionOf: sessionOf }, 'tos-e11-q1');
        const since = IdentityAssertionIssue.samlClaims({
          subjectToken: own2('tos-pat', entity(1), acs(1)),
          samlIssuer: ISSUER, sessionOf: sessionOf }, 'tos-e11-q1');
        note(before.ok === false && before.code === 'STS-OAUTH-1060' &&
             since.ok === true,
        'E11n. the identity assertion reads no SAML subject of the second ' +
             'entry issued before the first gave the entityID up (1060), and ' +
             'reads one issued since', JSON.stringify([before, since])
          .slice(0, 600));
      }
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
