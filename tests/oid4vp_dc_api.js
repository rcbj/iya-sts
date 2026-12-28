// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/oid4vp_dc_api.js — THE WALLET SIGN-IN THROUGH THE W3C DIGITAL
// CREDENTIALS API (#38's follow-ups, OpenID4VP 1.0 Appendix A).
//
// The relay a plain QR code allows — somebody starts a sign-in in their own
// browser and shows the code to a victim — is what this path answers: the
// browser that asked is the one the answer comes back to, and a wallet on
// another device is reached over a transport that proves proximity to it. So
// the request has to name the origin it may be used from, the answer has to
// come back to the page that asked, and this file is the contract:
//
//   1. the wait page carries a signed `openid4vp-v1-signed` request whose
//      `expected_origins` is this service's origin, whose `response_mode` is
//      `dc_api.jwt`, which carries an encryption key and no response_uri,
//      redirect_uri or state;
//   2. an encrypted answer posted by that page signs the browser in, with the
//      audience `origin:<origin>` the specification requires;
//   3. an answer whose presentation names the Client Identifier as its
//      audience — a direct_post presentation replayed here — is refused;
//   4. an answer sent from another site is refused at `/authn-api`'s door
//      (STS-AUTHN-0326, #574), one from another of this service's origins
//      by the wallet door (STS-VC-0074), as is
//      one posted by another browser (STS-VC-0055), one for a transaction
//      that was already answered (STS-VC-0057), an unencrypted answer to an
//      encrypted request and a wrong protocol (STS-VC-0073);
//   5. an answer with nothing in it says so and points at the same-device
//      link (STS-VC-0081);
//   6. `oid4vp.signInDcApiResponseMode` = `dc_api` asks for an unencrypted
//      answer, and that answer signs in.
//
// In a CHILD PROCESS, for `admin_credential_controls.js`'s reason.
// ===========================================================================

delete process.env.CONFIG_FILE;

const kit = require('./wallet_kit');

const log = require('bunyan').createLogger({ name: 'oid4vp_dc_api',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.WSI_ROOT;
  const OUT = process.env.WSI_OUT;
  const walletKit = require(ROOT + '/tests/wallet_kit');

  walletKit.boot().then(async function (w) {
    const note = w.note;
    const m = w.m;
    try {
      await sections(w, note, m);
    } catch (e) {
      note(false, 'the child ran to the end', e && (e.stack || e.message));
    }
    await w.finish(OUT);
    process.exit(0);
  }).catch(function (e) {
    require('fs').writeFileSync(OUT, JSON.stringify([
      { ok: false, what: 'the child booted', detail: e && e.stack }]));
    process.exit(0);
  });

  async function sections(w, note, m) {
    await w.inRealm(function () {
      w.provision();
      m.ldap.createUser('dc-alice', { invent: false });
    });
    const aliceSub = await w.inRealm(function () {
      return m.helpers.subjectForName('dc-alice');
    });
    // The Client Identifier a sign-in signs under, the audience a holder
    // proves for: x509_hash's since 2026-10-12 (`w.signInAudience()`).
    const clientId = await w.signInAudience();
    const dcAud = 'origin:' + w.origin;

    // ==================================================================
    // 1. THE REQUEST
    // ==================================================================
    const holder = w.holderKey();
    const issued = await w.issue('dc-alice', holder);
    note(!!issued.credential, '0a. a credential is issued to dc-alice',
         issued.error);
    const who = w.browser();
    const one = await w.start(who, w.pendingSignIn());
    const payload = one.dcPayload || {};
    note(one.dcRequest && one.dcRequest.protocol === 'openid4vp-v1-signed' &&
         typeof one.dcRequest.data.request === 'string',
         '1a. the page carries one request for the Digital Credentials API, ' +
         'in the signed protocol (Appendix A.1), as { request: <JWS> }',
         one.dcRequest && one.dcRequest.protocol);
    note(JSON.stringify(payload.expected_origins) ===
           JSON.stringify([w.origin]) &&
         payload.client_id === clientId &&
         payload.response_mode === 'dc_api.jwt' &&
         payload.response_uri === undefined &&
         payload.redirect_uri === undefined &&
         payload.state === undefined,
         '1b. it names this service\'s origin in expected_origins, carries ' +
         'the client_id a signed request must (A.2), and has no ' +
         'response_uri, redirect_uri or state',
         JSON.stringify({ origins: payload.expected_origins,
                          mode: payload.response_mode }));
    const jwks = (payload.client_metadata || {}).jwks || { keys: [] };
    // #82: the X-Wing hybrid (HPKE-10-KE, an AKP key) first and the P-256
    // ECDH-ES key HAIP requires second — `oid4vp.responseEncryptionKeyAlgs`.
    note(jwks.keys.length === 2 && jwks.keys[0].alg === 'HPKE-10-KE' &&
         jwks.keys[0].kty === 'AKP' && jwks.keys[1].alg === 'ECDH-ES' &&
         jwks.keys.every(function (k) {
           return k.use === 'enc' && !!k.kid;
         }) && jwks.keys[0].kid !== jwks.keys[1].kid &&
         JSON.stringify(
           payload.client_metadata.encrypted_response_enc_values_supported)
           === JSON.stringify(['A128GCM', 'A256GCM']),
         '1c. and encryption keys of its own — the X-Wing hybrid first, ' +
         'ECDH-ES second — with the enc values section 8.3 asks for',
         JSON.stringify(jwks.keys.map(function (k) {
           return { alg: k.alg, kty: k.kty, kid: k.kid };
         })));
    note(payload.nonce === one.requestObject.nonce &&
         JSON.stringify(payload.dcql_query) ===
           JSON.stringify(one.requestObject.dcql_query),
         '1d. it is the SAME transaction as the same-device request: one ' +
         'nonce, one query, answered once');

    // ==================================================================
    // 2. AN ANSWER, ENCRYPTED, WITH THE origin: AUDIENCE
    // ==================================================================
    const presentation = w.presentSdJwt(issued.credential, holder,
                                        payload.nonce, dcAud);
    const answered = await w.answerDcApi(who, one, presentation);
    const session = w.sessionOf(who);
    note(answered.status === HttpStatus.SEE_OTHER && session &&
         session.user.username === 'dc-alice' &&
         session.user.sub === aliceSub,
         '2a. the answer the page posts signs that browser in, and nobody ' +
         'else', answered.status + ' ' + answered.code);
    note(answered.headers.location === '/wsi/after',
         '2b. and the request that was waiting carries on',
         answered.headers.location);
    await w.inRealm(function () {
      m.authn.endSessionById(session.id, 'the test, tidying up');
    });
    // AND ENCRYPTED TO THE X-WING KEY (#82): the wallet that can protect the
    // response against a future quantum adversary signs in the same way.
    const hybridWho = w.browser();
    const hybridOne = await w.start(hybridWho, w.pendingSignIn());
    const hybrid = await w.answerDcApi(hybridWho, hybridOne,
      w.presentSdJwt(issued.credential, holder, hybridOne.dcPayload.nonce,
                     dcAud), { keyAlg: 'HPKE-10-KE' });
    const hybridSession = w.sessionOf(hybridWho);
    note(hybrid.status === HttpStatus.SEE_OTHER && !!hybridSession &&
         hybridSession.user.username === 'dc-alice',
         '2c. an answer encrypted to the X-Wing key (HPKE-10-KE, ' +
         'draft-reddy-cose-jose-pqc-hybrid-hpke-11) signs in exactly as the ' +
         'ECDH-ES one does', hybrid.status + ' ' + hybrid.code);
    if (hybridSession) {
      await w.inRealm(function () {
        m.authn.endSessionById(hybridSession.id, 'the test, tidying up');
      });
    }

    // ==================================================================
    // 3. THE AUDIENCE IS THE ORIGIN, NOT THE CLIENT IDENTIFIER
    // ==================================================================
    const wrongAudWho = w.browser();
    const wrongAudOne = await w.start(wrongAudWho, w.pendingSignIn());
    const forClient = w.presentSdJwt(issued.credential, holder,
      wrongAudOne.dcPayload.nonce, clientId);
    const wrongAud = await w.answerDcApi(wrongAudWho, wrongAudOne, forClient);
    note(wrongAud.status === HttpStatus.FORBIDDEN && wrongAud
      .code === 'STS-VC-0061' &&
         !w.sessionOf(wrongAudWho),
         '3a. a presentation whose audience is the Client Identifier — one ' +
         'made for the direct_post path — signs nobody in here: Appendix ' +
         'A.4 fixes the audience at origin:<origin>',
         wrongAud.status + ' ' + wrongAud.code);

    // ==================================================================
    // 4. WHERE THE ANSWER MAY COME FROM
    // ==================================================================
    const otherOriginWho = w.browser();
    const otherOriginOne = await w.start(otherOriginWho, w.pendingSignIn());
    const elsewhere = await w.answerDcApi(otherOriginWho, otherOriginOne,
      w.presentSdJwt(issued.credential, holder,
                     otherOriginOne.dcPayload.nonce, dcAud),
      { origin: 'https://attacker.example' });
    note(elsewhere.status === HttpStatus.FORBIDDEN && elsewhere
      .code === 'STS-AUTHN-0326' &&
         !w.sessionOf(otherOriginWho),
         '4a. an answer sent from another site is refused at /authn-api\'s ' +
         'door, before the transaction is looked at, STS-AUTHN-0326 (#574)',
         elsewhere.status + ' ' + elsewhere.code);
    // AND FROM AN ORIGIN THE DOOR ACCEPTS — another of this service's own —
    // which is not the one the request named in expected_origins: the
    // wallet door's own check, STS-VC-0074.
    const ownOther = await w.inRealm(function () {
      return require(ROOT + '/common/cors').ownOrigins(w.fakeReq(''))
        .filter(function (one) {
          return one !== w.origin;
        })[0] || '';
    });
    note(!!ownOther, '4a-i. this service answers on an origin other than ' +
         'the page\'s (the embedded debugger\'s, a listener\'s)', ownOther);
    if (ownOther) {
      const sibling = await w.answerDcApi(otherOriginWho, otherOriginOne,
        w.presentSdJwt(issued.credential, holder,
                       otherOriginOne.dcPayload.nonce, dcAud),
        { origin: ownOther });
      note(sibling.status === HttpStatus.FORBIDDEN && sibling
        .code === 'STS-VC-0074' &&
           !w.sessionOf(otherOriginWho),
           '4a-ii. an answer from another of this service\'s own origins ' +
           'is refused by the wallet door, STS-VC-0074: the answer belongs ' +
           'to the page on the origin expected_origins names',
           sibling.status + ' ' + sibling.code);
    }
    // A STRANGER holds a session and a token of its own — a sign-in it
    // started — and still is not the browser that started this one.
    const stranger = w.browser();
    await w.start(stranger, w.pendingSignIn());
    const strangerPost = await w.answerDcApi(stranger, otherOriginOne,
      w.presentSdJwt(issued.credential, holder,
                     otherOriginOne.dcPayload.nonce, dcAud));
    note(strangerPost.status === HttpStatus.FORBIDDEN && strangerPost
      .code === 'STS-VC-0055' &&
         !w.sessionOf(stranger),
         '4b. and one posted by a browser that did not start the sign-in is ' +
         'refused, STS-VC-0055 — the binding cookie, exactly as on the wait ' +
         'page', strangerPost.status + ' ' + strangerPost.code);
    const good = await w.answerDcApi(otherOriginWho, otherOriginOne,
      w.presentSdJwt(issued.credential, holder,
                     otherOriginOne.dcPayload.nonce, dcAud));
    // The sign-in replaced the browser's session, so the page's token is
    // the new session's.
    await w.refreshCsrf(otherOriginWho);
    const twice = await w.answerDcApi(otherOriginWho, otherOriginOne,
      w.presentSdJwt(issued.credential, holder,
                     otherOriginOne.dcPayload.nonce, dcAud));
    note(good.status === HttpStatus.SEE_OTHER && twice
      .status === HttpStatus.BAD_REQUEST &&
         twice.code === 'STS-VC-0062',
         '4c. the answer and the session are ONE request here, so a second ' +
         'answer meets the finished sign-in, STS-VC-0062',
         good.status + ' ' + twice.status + ' ' + twice.code);
    // AND A TRANSACTION ANSWERED THE OTHER WAY IS ANSWERED: a direct_post
    // presentation and then a Digital Credentials API answer for the same
    // sign-in is the swap a sign-in must not allow.
    const mixedWho = w.browser();
    const mixedOne = await w.start(mixedWho, w.pendingSignIn());
    await w.respond(mixedOne, w.presentSdJwt(issued.credential, holder,
      mixedOne.requestObject.nonce, clientId), { format: 'dc+sd-jwt' });
    const mixed = await w.answerDcApi(mixedWho, mixedOne,
      w.presentSdJwt(issued.credential, holder, mixedOne.dcPayload.nonce,
                     dcAud));
    note(mixed.status === HttpStatus.BAD_REQUEST && mixed
      .code === 'STS-VC-0057',
         '4c-ii. a sign-in already answered by direct_post refuses a ' +
         'Digital Credentials API answer, STS-VC-0057',
         mixed.status + ' ' + mixed.code);
    const sessionAgain = w.sessionOf(otherOriginWho);
    if (sessionAgain) {
      await w.inRealm(function () {
        m.authn.endSessionById(sessionAgain.id, 'the test, tidying up');
      });
    }

    const clearWho = w.browser();
    const clearOne = await w.start(clearWho, w.pendingSignIn());
    const unencrypted = await w.answerDcApi(clearWho, clearOne,
      w.presentSdJwt(issued.credential, holder, clearOne.dcPayload.nonce,
                     dcAud), { encrypt: false });
    note(unencrypted.status === HttpStatus.BAD_REQUEST && unencrypted
      .code === 'STS-VC-0073' &&
         !w.sessionOf(clearWho),
         '4d. an unencrypted answer to a dc_api.jwt request is refused, ' +
         'STS-VC-0073 — a response mode is not the wallet\'s to choose',
         unencrypted.status + ' ' + unencrypted.code);
    const badProtocolWho = w.browser();
    const badProtocolOne = await w.start(badProtocolWho, w.pendingSignIn());
    const badProtocol = await w.answerDcApi(badProtocolWho, badProtocolOne,
      w.presentSdJwt(issued.credential, holder,
                     badProtocolOne.dcPayload.nonce, dcAud),
      { protocol: 'openid4vp-v1-unsigned' });
    note(badProtocol.status === HttpStatus.BAD_REQUEST && badProtocol
      .code === 'STS-VC-0073',
         '4e. an answer naming another exchange protocol is refused, ' +
         'STS-VC-0073', badProtocol.status + ' ' + badProtocol.code);

    // ==================================================================
    // 5. NOTHING CAME BACK FROM THE BROWSER'S API
    // ==================================================================
    const noScriptWho = w.browser();
    const noScriptOne = await w.start(noScriptWho, w.pendingSignIn());
    const empty = await w.answerDcApi(noScriptWho, noScriptOne, '',
                                      { noResponse: true });
    note(empty.status === HttpStatus.BAD_REQUEST && empty
      .code === 'STS-VC-0081' &&
         empty.json && empty.json.next === 'refused' &&
         /same-device link/.test((empty.json.errors || []).join(' ')),
         '5a. an answer with nothing in it is refused and points at the ' +
         'same-device link, STS-VC-0081', empty.status + ' ' + empty.code);
    const sameDeviceUrl = String((noScriptOne.view || {}).sameDevice || '');
    note(/request_uri=/.test(sameDeviceUrl) && /client_id=/.test(
           sameDeviceUrl),
         '5b. and that link, on the wait page\'s view, is the wallet\'s own ' +
         'address carrying the signed request by reference',
         sameDeviceUrl.slice(0, 90));

    // ==================================================================
    // 6. THE UNENCRYPTED RESPONSE MODE
    // ==================================================================
    await w.inRealm(function () {
      m.config.setOverride('oid4vp.signInDcApiResponseMode', 'dc_api');
    });
    const plainWho = w.browser();
    const plainOne = await w.start(plainWho, w.pendingSignIn());
    note(plainOne.dcPayload.response_mode === 'dc_api' &&
         !(plainOne.dcPayload.client_metadata || {}).jwks,
         '6a. oid4vp.signInDcApiResponseMode dc_api asks for an answer in ' +
         'the clear, and publishes no encryption key',
         plainOne.dcPayload.response_mode);
    const plain = await w.answerDcApi(plainWho, plainOne,
      w.presentSdJwt(issued.credential, holder, plainOne.dcPayload.nonce,
                     dcAud));
    note(plain.status === HttpStatus.SEE_OTHER && w.sessionOf(plainWho),
         '6b. and that answer signs the browser in', plain.status + ' ' +
         plain.code);
    const plainSession = w.sessionOf(plainWho);
    if (plainSession) {
      await w.inRealm(function () {
        m.authn.endSessionById(plainSession.id, 'the test, tidying up');
      });
    }
    await w.inRealm(function () {
      m.config.clearOverride('oid4vp.signInDcApiResponseMode');
    });

    // AND THE OTHER FORMATS COME BACK THIS WAY TOO.
    // The default ask omits ldp_vc (#3486). Name it for this loop.
    await w.inRealm(function () {
      m.config.setOverride('oid4vp.signInFormats',
        'dc+sd-jwt,jwt_vc_json,ldp_vc,mso_mdoc');
    });
    for (const format of ['jwt_vc_json', 'ldp_vc']) {
      const fmtHolder = w.holderKey();
      const fmtCred = await w.issue('dc-alice', fmtHolder,
                                    { format: format });
      const fmtWho = w.browser();
      const fmtOne = await w.start(fmtWho, w.pendingSignIn());
      const fmtPresentation = await w.present(format, fmtCred.credential,
        fmtHolder, fmtOne.dcPayload.nonce, dcAud);
      const fmtAnswer = await w.answerDcApi(fmtWho, fmtOne, fmtPresentation,
                                            { format: format });
      note(fmtAnswer.status === HttpStatus.SEE_OTHER && w.sessionOf(fmtWho),
           '6c[' + format + ']. it answers the Digital Credentials API too, ' +
           'with origin:<origin> as its audience or domain',
           fmtAnswer.status + ' ' + fmtAnswer.code);
      const fmtSession = w.sessionOf(fmtWho);
      if (fmtSession) {
        await w.inRealm(function () {
          m.authn.endSessionById(fmtSession.id, 'the test, tidying up');
        });
      }
    }
  }
}

async function run(t) {
  log.debug("Entering run().");
  // THE OLD DEFAULT, SET EXPLICITLY (#751): 2b holds the redirect with no
  // account ticket on it, a browser with one session.
  kit.inAChild(t, childMain, 'oid4vp-dc-api',
               { STS_AUTHN_MULTIPLE_ACCOUNTS: 'false' });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'oid4vp sign-in over the Digital Credentials API',
  describe: 'a signed openid4vp-v1-signed request naming this origin, an ' +
            'encrypted answer posted by the page that asked, and every way ' +
            'one is refused',
  run: run
};
