// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: wsfed_token_encryption.js
//
// ===========================================================================
// THE WS-FEDERATION TOKEN, ENCRYPTED TO THE RELYING PARTY (#2981).
//
// `ws-federation/wsfed.ts` (`tokenRecipientFor()`, `encryptToken()`) argues
// the rules: a wtrealm whose application entry carries
// `samlEncryptionCertificate` gets its signed token encrypted to it — a SAML
// 2.0 token as `<saml:EncryptedAssertion>`, a SAML 1.1 token as a bare
// `<xenc:EncryptedData>` — under AES-256-GCM and XML Encryption 1.1's
// RSA-OAEP; with none the token goes as it is; a certificate that cannot be
// used refuses the sign-in in product. Held here, in a child process on an
// ephemeral loopback port, over HTTP with a cookie jar, against THIS
// SERVICE'S OWN WS-Federation relying party (`federation/federation_sp.ts`,
// `consumeWsFedResponse()` and `openToken()`) in two trust realms of the
// same process — the interoperation the feature exists for:
//
//   a. the default realm is the identity provider; realm `w2981d`
//      (development) and realm `w2981p` (PRODUCT, whose relationships seal
//      their keys) each hold one WS-Federation relationship to it, whose
//      metadata supplies the wtrealm, the reply address and the encryption
//      certificate the identity provider's application entry is given —
//      since #2993 by CONSUMING that document (`ws-federation/
//      rp_metadata.ts`, the action `POST /admin-api/wsfed/upload-metadata`
//      mirrors), not by copying values out of it;
//   b. for each relying party, a SAML 1.1 token (the default) and a SAML 2.0
//      token (`tokenType=saml2`) arrive ENCRYPTED — an EncryptedData or an
//      EncryptedAssertion under aes256-gcm and rsa-oaep, no assertion in
//      clear — and the relying party decrypts, verifies and signs the person
//      in;
//   c. a relying party with no certificate registered gets the token in
//      clear, which the development relying party accepts and the PRODUCT
//      one refuses (STS-FED-0140);
//   d. an EC (P-256) relationship key is reached by ECDH-ES and signs in;
//   e. a certificate with an Ed25519 key, which XML Encryption here cannot
//      encrypt to, sends the token in clear in development;
//   f. under paranoid PKI mode a certificate that may not encipher is
//      refused in development too (500, STS-WSFED-0033), and no token goes;
//   g. in PRODUCT the Ed25519 certificate refuses the sign-in (500,
//      STS-WSFED-0034) instead of sending the token in clear.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'wsfed_token_encryption',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Run in a child process as a string (`node -e`), so it carries no
// Entering/Leaving pairs: the code style exempts a `node -e` child.
function childMain() {
  const ROOT = process.env.WT_ROOT;
  const OUT = process.env.WT_OUT;
  const http = require('http');
  const nodeCrypto = require('crypto');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  const sleep = function (ms) {
    return new Promise(function (r) { setTimeout(r, ms); });
  };

  function browser(port) {
    const jar = {};
    const go = function (method, urlPath, form) {
      return new Promise(function (resolve) {
        const headers = {};
        if (Object.keys(jar).length) {
          headers.cookie = Object.keys(jar).map(function (k) {
            return k + '=' + jar[k];
          }).join('; ');
        }
        const body = form ? new URLSearchParams(form).toString() : '';
        if (form) {
          headers['content-type'] = 'application/x-www-form-urlencoded';
          headers['content-length'] = Buffer.byteLength(body);
        }
        const req = http.request({ host: '127.0.0.1', port: port,
                                   path: String(urlPath).replace(
                                     /^https?:\/\/[^/]+/, ''),
                                   method: method, headers: headers },
                                 function (res) {
          let text = '';
          (res.headers['set-cookie'] || []).forEach(function (line) {
            const pair = line.split(';')[0];
            const eq = pair.indexOf('=');
            jar[pair.slice(0, eq)] = pair.slice(eq + 1);
          });
          res.on('data', function (c) { text += c; });
          res.on('end', function () {
            resolve({ status: res.statusCode, headers: res.headers,
                      text: text });
          });
        });
        if (form) {
          req.write(body);
        }
        req.end();
      });
    };
    return { go: go, jar: jar };
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const authnScreen = require(ROOT + '/tests/tools/authn_screen');
    const kit = require(ROOT + '/tests/tools/trust_kit');
    const keys = require(ROOT + '/common/crypto_impl/key_material');
    const app = require(ROOT + '/common/app');
    const audit = require(ROOT + '/common/audit');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const keystore = require(ROOT + '/common/keystore');
    const applications = require(ROOT + '/common/applications');
    const authn = require(ROOT + '/authn/authn');
    const actions = require(ROOT + '/admin-core/admin_actions');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const credentials = require(ROOT + '/common/credentials');
    const HttpStatus = require(ROOT + '/common/http_status');

    // A PRODUCT REALM SEALS WHAT IT STORES, and an in-process stack has no
    // key-encryption key: an ephemeral one is offered while the process is
    // still in development, the only time the keystore takes one
    // (`tests/federation_encryption.js`'s arrangement).
    keystore.useEphemeralKek(nodeCrypto.randomBytes(32).toString('hex'));

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;

    // INVENTED FIXTURES: the realms, relationship ids, usernames and
    // addresses below name nothing outside this test.
    const SP_DEV = 'w2981d';
    const SP_PROD = 'w2981p';
    const REL = 'wsfed-idp';
    const REL_EC = 'wsfed-idp-ec';
    const USER = 'wte-alice';
    const RP_PLAIN = 'urn:wsfed-token-encryption:plain';
    const RP_ED = 'urn:wsfed-token-encryption:ed25519';
    const RP_SIGNS = 'urn:wsfed-token-encryption:signs-only';
    const REPLY = 'https://rp.wsfed-token-encryption.example/wsfed';

    const XENC = 'http://www.w3.org/2001/04/xmlenc#';
    const XENC11 = 'http://www.w3.org/2009/xmlenc11#';

    const unescape = function (s) {
      return String(s).replace(/&quot;/g, '"').replace(/&#39;/g, '\'')
        .replace(/&lt;/g, '<').replace(/&gt;/g, '>')
        .replace(/&amp;/g, '&');
    };
    // The section 13.2.2 form: where it posts, and wresult and wctx decoded.
    const formOf = function (r) {
      const action = /<form method="post" action="([^"]*)"/.exec(r.text);
      const field = function (name) {
        const m = new RegExp('<input type="hidden" name="' + name +
                             '" value="([^"]*)"').exec(r.text);
        return m ? unescape(m[1]) : null;
      };
      return { action: action ? unescape(action[1]) : null,
               wresult: field('wresult'), wctx: field('wctx') };
    };
    // A page's text without its head, for a failure's detail.
    const bodyOf = function (r) {
      return String(r.text).replace(/^[\s\S]*?<body[^>]*>/, '')
        .replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0, 500);
    };
    // The audit log is per realm (CLAUDE.md, *Trust realms*): a relying
    // party's refusal is on its own realm's.
    const codeCount = async function (code, realm) {
      await sleep(50);
      const rows = realm
        ? realms.run(realms.get(realm), function () {
          return audit.list();
        })
        : audit.list();
      return rows.filter(function (row) {
        return row.errorCode === code;
      }).length;
    };

    // --- a. the parties ------------------------------------------------------
    const idpMeta = await browser(port).go('GET',
      '/FederationMetadata/2007-06/FederationMetadata.xml');
    const idpEntity = (/entityID="([^"]+)"/.exec(idpMeta.text) || [])[1] ||
      '';
    const idpSigning = ((/<md:KeyDescriptor[^>]*use="signing"[\s\S]*?X509Certificate>([^<]+)</
      .exec(idpMeta.text) || [])[1] || '').replace(/\s+/g, '');
    note(idpMeta.status === HttpStatus.OK && idpEntity && idpSigning,
         'a0. (the identity provider\'s metadata names its issuer and ' +
         'signing certificate)', idpMeta.status + ' ' + idpEntity);

    const relyingParty = async function (realm, product, id, ec) {
      if (!realms.get(realm)) {
        realms.create({ id: realm });
      }
      const inRealm = function (fn) {
        return realms.run(realms.get(realm), fn);
      };
      if (product) {
        // The identity provider here is the default realm in development,
        // which signs with an RSA 2048 key; product verifies XML signatures
        // only from 3072 bits (and registers a peer's certificate only from
        // 3072) and would refuse it. What is tested is the encryption, so
        // this realm takes 2048.
        inRealm(function () {
          config.setOverride('global.mode', 'product');
          config.setOverride('saml.xmlSignatureMinRsaBits', 2048);
          config.setOverride('keys.peerRsaMinBits', 2048);
        });
      }
      const act = function (body) {
        return inRealm(function () {
          return actions.federationAction(body);
        });
      };
      const made = [await act({ action: 'create', id: id,
                                role: 'service-provider', protocol: 'wsfed',
                                peer: idpEntity })];
      for (const [field, value] of [
        ['fedSsoUrl', base + '/wsfed'],
        ['fedSigningCertificate', idpSigning],
        ['fedAllowUnsolicited', 'on'],
        ['fedAutocreateUsers', 'on']]
        .concat(ec ? [['fedEncryptionKeyType', 'ec-p256'],
                      ['fedKeyManagementAlgorithm', 'ecdh-es']] : [])) {
        made.push(await act({ action: 'set', id: id, field: field,
                              value: value }));
      }
      made.push(await act({ action: 'enable', id: id }));
      const meta = await browser(port).go('GET', '/realm/' + realm +
                                          '/federation/metadata/' + id);
      const encryption = (/<md:KeyDescriptor use="encryption">[\s\S]*?<\/md:KeyDescriptor>/
        .exec(meta.text) || [])[0] || '';
      const rp = {
        realm: realm, id: id, product: product,
        ok: made.every(function (one) { return one && one.ok; }),
        errors: made.map(function (one) {
          return one && one.errors;
        }).filter(Boolean),
        entityId: (/entityID="([^"]+)"/.exec(meta.text) || [])[1] || '',
        acs: (/<fed:PassiveRequestorEndpoint>[\s\S]*?<wsa:Address>([^<]+)</
          .exec(meta.text) || [])[1] || '',
        certificate: ((/X509Certificate>([^<]+)</.exec(encryption) || [])[1] ||
                      '').replace(/\s+/g, '')
      };
      // THE IDENTITY PROVIDER READS THAT DOCUMENT (#2993): the application
      // is made with its wtrealm and nothing else, and the relying party's
      // own WS-Federation metadata, consumed through the admin action
      // `POST /admin-api/wsfed/upload-metadata` mirrors, supplies the
      // encryption certificate and the reply address.
      const registered = applications.createApplication({
        identifier: rp.entityId, protocols: ['wsfed'] });
      const consumed = actions.wsfedAction({ action: 'upload-metadata',
        rp: rp.entityId, document: meta.text }, { actor: 'wte-admin' });
      const entry = applications.get(rp.entityId);
      const fields = (entry && entry.fields) || {};
      const held = [].concat(fields.samlEncryptionCertificate || [])[0];
      note(rp.ok && rp.entityId && rp.acs && rp.certificate &&
           registered && registered.ok && consumed && consumed.ok &&
           consumed.certificateUse === 'encryption' &&
           consumed.replyUrlState === 'added' &&
           String(held || '').replace(/\s+/g, '') === rp.certificate &&
           [].concat(fields.wsfedReplyUrl || []).join(' ') === rp.acs,
           'a1. (' + realm + '/' + id + ': the relationship publishes its ' +
           'wtrealm, its reply address and its encryption certificate in ' +
           'its WS-Federation metadata, and the identity provider consumes ' +
           'that document onto the application)',
           JSON.stringify([rp.errors, rp.entityId, rp.acs,
                           registered && registered.errors,
                           consumed && (consumed.errors || consumed.message)])
             .slice(0, 800));
      return rp;
    };
    const devRp = await relyingParty(SP_DEV, false, REL, false);
    const prodRp = await relyingParty(SP_PROD, true, REL, false);
    const ecRp = await relyingParty(SP_DEV, false, REL_EC, true);

    // The person signs in at the identity provider once; every later request
    // rides the session.
    const alice = browser(port);
    const signInUrl = function (rp, extra) {
      return '/wsfed?' + new URLSearchParams(Object.assign({
        wa: 'wsignin1.0', wtrealm: rp.entityId || rp, wreply: rp.acs || REPLY,
        wctx: 'wte' }, extra || {})).toString();
    };
    const first = await alice.go('GET', signInUrl(devRp));
    const at = String(first.headers.location || '');
    const page = await authnScreen.open({ port: port, jar: alice.jar, at: at });
    const posted = await authnScreen.follow({ port: port, jar: alice.jar,
      opened: page, fields: { action: 'login', username: USER,
                              password: 'anything' } });
    const back = String((posted.headers || {}).location || '')
      .replace(/^https?:\/\/[^/]+/, '');
    note(first.status === HttpStatus.SEE_OTHER && back.indexOf('/wsfed?') === 0,
         'a2. (the person signs in at the identity provider and returns to ' +
         'the sign-in request)', first.status + ' ' + back);

    // --- b. both token types, encrypted, to both relying parties ------------
    const deliver = function (rp, form) {
      return browser(port).go('POST', rp.acs, { wa: 'wsignin1.0',
                                                wresult: form.wresult,
                                                wctx: form.wctx || '' });
    };
    // A sign-in that completed is the relying party's "Signed in" page (a
    // relationship with no return address of its own) or a redirect onward
    // with a session cookie; a refusal is an error page.
    const signedIn = function (r) {
      return (r.status === HttpStatus.OK &&
          /<title>Signed in<\/title>/.test(r.text)) ||
        (r.status >= HttpStatus.MULTIPLE_CHOICES &&
         r.status < HttpStatus.BAD_REQUEST &&
         (r.headers['set-cookie'] || []).length > 0);
    };
    for (const rp of [devRp, prodRp]) {
      const label = rp.product ? 'PRODUCT' : 'development';
      for (const [kind, extra] of [['SAML 1.1', {}],
                                   ['SAML 2.0', { tokenType: 'saml2' }]]) {
        const r = await alice.go('GET', signInUrl(rp, extra));
        const form = formOf(r);
        const token = String(form.wresult || '');
        const wanted = kind === 'SAML 2.0'
          ? /<saml:EncryptedAssertion[\s>][\s\S]*<xenc:EncryptedData/
          : /<t:RequestedSecurityToken><xenc:EncryptedData /;
        note(r.status === HttpStatus.OK && form.action === rp.acs &&
             wanted.test(token) &&
             token.indexOf('Algorithm="' + XENC11 + 'aes256-gcm"') >= 0 &&
             token.indexOf('Algorithm="' + XENC11 + 'rsa-oaep"') >= 0 &&
             token.indexOf('Algorithm="' + XENC + 'aes256-cbc"') < 0 &&
             !/<(saml|saml2):Assertion[\s>]/.test(token),
             'b1. ' + kind + ' to the ' + label + ' relying party: the ' +
             'token is ' + (kind === 'SAML 2.0' ? 'an EncryptedAssertion'
                                                : 'a bare EncryptedData') +
             ' under aes256-gcm and rsa-oaep, and no assertion is in clear',
             r.status + ' ' + token.slice(0, 500));
        const answered = await deliver(rp, form);
        note(signedIn(answered),
             'b2. ' + kind + ': the ' + label + ' relying party decrypts ' +
             'it, verifies the signature inside and signs the person in',
             answered.status + ' ' + bodyOf(answered));
      }
    }

    // --- c. no certificate, no encryption ------------------------------------
    const cleared = [devRp, prodRp].map(function (rp) {
      return applications.updateApplication(rp.entityId, {
        attribute: 'samlEncryptionCertificate', mode: 'set', value: '' });
    });
    note(cleared.every(function (one) { return one && one.ok; }),
         'c0. (the two relying parties\' certificates are removed)',
         JSON.stringify(cleared));
    for (const rp of [devRp, prodRp]) {
      const r = await alice.go('GET', signInUrl(rp));
      const form = formOf(r);
      const token = String(form.wresult || '');
      note(r.status === HttpStatus.OK && /<saml:Assertion[\s>]/.test(token) &&
           token.indexOf('EncryptedData') < 0,
           'c1. with no certificate registered the token goes in clear (' +
           (rp.product ? 'PRODUCT' : 'development') + ' relying party)',
           r.status + ' ' + token.slice(0, 300));
      const before = await codeCount('STS-FED-0140', rp.realm);
      const answered = await deliver(rp, form);
      if (rp.product) {
        note(answered.status === HttpStatus.UNAUTHORIZED &&
             !signedIn(answered) &&
             await codeCount('STS-FED-0140', rp.realm) > before,
             'c2. the PRODUCT relying party refuses the plaintext token ' +
             '(STS-FED-0140)', answered.status + ' ' + bodyOf(answered));
      } else {
        note(signedIn(answered),
             'c2. the development relying party accepts it',
             answered.status + ' ' + bodyOf(answered));
      }
    }

    // --- d. an EC key, by ECDH-ES --------------------------------------------
    {
      const r = await alice.go('GET', signInUrl(ecRp, { tokenType: 'saml2' }));
      const form = formOf(r);
      const token = String(form.wresult || '');
      note(r.status === HttpStatus.OK && /EncryptedAssertion/.test(token) &&
           token.indexOf('Algorithm="' + XENC11 + 'ECDH-ES"') >= 0,
           'd1. to an EC P-256 relationship key the content key is agreed ' +
           'by ECDH-ES', r.status + ' ' + token.slice(0, 400));
      note(signedIn(await deliver(ecRp, form)),
           'd2. and the relying party decrypts it and signs the person in');
    }

    // --- e. a key XML Encryption cannot reach, in development ----------------
    const ca = await kit.mint({ cn: 'wte ca', ca: true });
    const edPair = await keys.generateKeyPair('ed25519');
    const edCert = await kit.mint({ cn: 'wte ed25519', issuer: ca,
                                    pair: edPair,
                                    usages: ['keyEncipherment'] });
    const signsOnly = await kit.mint({ cn: 'wte signs only',
                                       usages: ['digitalSignature'] });
    const madeEd = applications.createApplication({ identifier: RP_ED,
      protocols: ['wsfed'], fields: { wsfedReplyUrl: [REPLY],
                                      samlEncryptionCertificate:
                                        edCert.pem } });
    const madeSigns = applications.createApplication({
      identifier: RP_SIGNS, protocols: ['wsfed'],
      fields: { wsfedReplyUrl: [REPLY],
                samlEncryptionCertificate: signsOnly.pem } });
    const madePlain = applications.createApplication({
      identifier: RP_PLAIN, protocols: ['wsfed'],
      fields: { wsfedReplyUrl: [REPLY] } });
    note(madeEd.ok && madeSigns.ok && madePlain.ok,
         'e0. (the Ed25519, the signing-only and the plain relying parties ' +
         'are registered)', JSON.stringify([madeEd.errors, madeSigns.errors,
                                            madePlain.errors]));
    {
      const r = await alice.go('GET', signInUrl(RP_ED));
      const token = String(formOf(r).wresult || '');
      note(r.status === HttpStatus.OK && /<saml:Assertion[\s>]/.test(token) &&
           token.indexOf('EncryptedData') < 0,
           'e1. DEVELOPMENT: a certificate with an Ed25519 key cannot be ' +
           'encrypted to, and the token goes in clear (logged, ' +
           'STS-WSFED-0034)', r.status + ' ' + token.slice(0, 200));
    }

    // --- f. paranoid PKI mode refuses a certificate that may not encipher ---
    config.setOverride('pki.paranoid', 'on');
    try {
      const before = await codeCount('STS-WSFED-0033');
      const r = await alice.go('GET', signInUrl(RP_SIGNS));
      note(r.status === HttpStatus.INTERNAL_SERVER_ERROR &&
           !/name="wresult"/.test(r.text) &&
           await codeCount('STS-WSFED-0033') > before,
           'f1. under paranoid PKI mode a registered certificate that may ' +
           'not encipher refuses the sign-in in development too, and no ' +
           'token goes (500, STS-WSFED-0033)', r.status);
    } finally {
      config.clearOverride('pki.paranoid');
    }

    // --- g. PRODUCT: the same Ed25519 certificate refuses --------------------
    // Product checks passwords and creates nobody because a sign-in named
    // them, so the person is made beforehand with a real one
    // (`tests/wsfed_initiation.js`'s product pass), and single sign-on's
    // question is switched off: what is tested is the token.
    const PERSON_P = 'wte-paula';
    const PASSWORD_P = 'wsfed-token-Encryption-7!' +
      nodeCrypto.randomBytes(6).toString('hex');
    ldap.createUser(PERSON_P, { invent: false, attributes: {
      cn: 'Paula Product', givenName: 'Paula', sn: 'Product',
      mail: 'paula@wsfed-token-encryption.example' } });
    credentials.setPassword(PERSON_P, PASSWORD_P);
    config.setOverride('global.mode', 'product');
    config.setOverride('authn.allowOptionalSecondFactor', 'true');
    config.setOverride('authn.allowOptionalAttestedHardware', 'true');
    config.setOverride('risk.assessSignIns', false);
    config.setOverride('wsfed.ssoConsent', false);
    try {
      const paula = browser(port);
      const startAt = String((await paula.go('GET', signInUrl(RP_PLAIN)))
        .headers.location || '');
      const signed = await authnScreen.submit({ port: port, jar: paula.jar,
        at: startAt, fields: { action: 'login', username: PERSON_P,
                               password: PASSWORD_P } });
      const returned = String(signed.location || '')
        .replace(/^https?:\/\/[^/]+/, '');
      const issued = returned ? await paula.go('GET', returned) : signed;
      const plainToken = String(formOf(issued).wresult || '');
      note(issued.status === HttpStatus.OK &&
           /<saml:Assertion[\s>]/.test(plainToken),
           'g0 (product). (signed in with the real password; a relying ' +
           'party with no certificate still gets its token as it is)',
           signed.next + ' ' + issued.status);
      const before = await codeCount('STS-WSFED-0034');
      const r = await paula.go('GET', signInUrl(RP_ED));
      note(r.status === HttpStatus.INTERNAL_SERVER_ERROR &&
           !/name="wresult"/.test(r.text) &&
           await codeCount('STS-WSFED-0034') > before,
           'g1 (product). the Ed25519 certificate REFUSES the sign-in ' +
           '(500, STS-WSFED-0034) rather than sending the token in clear',
           r.status);
      note(authn.sessionsOf(PERSON_P).every(function (s) {
        return !(s.wsfedRealms && s.wsfedRealms[RP_ED]);
      }), 'g2 (product). and the refused relying party is not recorded on ' +
          'the session');
    } finally {
      config.clearOverride('risk.assessSignIns');
      config.clearOverride('wsfed.ssoConsent');
      config.clearOverride('authn.allowOptionalSecondFactor');
      config.clearOverride('authn.allowOptionalAttestedHardware');
      config.clearOverride('global.mode');
    }

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  const out = path.join(os.tmpdir(), 'wsfed-token-encryption-' + process.pid +
                        '-' + require('crypto').randomBytes(8)
                          .toString('hex') + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', WT_ROOT: ROOT, WT_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // No report: the child died before writing one. Reported below with its
    // exit status and stderr, which is where the reason is.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving inAChild().");
}

async function run(t) {
  log.debug("Entering run().");
  inAChild(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'wsfed_token_encryption',
  describe: 'WS-Federation (#2981): a relying party\'s registered ' +
            'samlEncryptionCertificate encrypts its SAML 1.1 token ' +
            '(EncryptedData) and SAML 2.0 token (EncryptedAssertion), which ' +
            'this service\'s own WS-Federation relying party decrypts in ' +
            'development and product; plaintext with none; ECDH-ES to an EC ' +
            'key; an unusable certificate is plaintext in development and a ' +
            'refusal in product; a paranoid-PKI refusal in both',
  run: run
};
