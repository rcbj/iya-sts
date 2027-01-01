// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/credential_signing_list.js
//
// ===========================================================================
// A CREDENTIAL IS NEVER SIGNED WITH AN ALGORITHM `keys.signingAlgorithms`
// LEAVES OUT (#2771; rcbj, 2026-12-16).
//
//   1. with no list, a credential is signed ES384, the default;
//   2. with a list that omits it: the credential endpoint answers
//      credential_request_denied (STS-KEYS-0166); the metadata and the list
//      a portal offer chooses from name no unlisted algorithm; the Status
//      List Token is not served and the DID Configuration answers 404, each
//      recorded under the same code; the DID document still publishes the
//      key the credential of 1 is verified with; an ldp_vc credential,
//      which is bbs-2023, is issued where vc.cryptosuites names it and
//      refused (STS-KEYS-0188) once that override is cleared;
//   3. an offer's own choice is asked too, and so is the configured
//      algorithm behind a listed choice, which signs the status list;
//   4. with a listed algorithm configured, everything is signed with it.
//
// In a CHILD PROCESS, for `admin_credential_controls.js`'s reason.
// ===========================================================================

delete process.env.CONFIG_FILE;

const kit = require('./wallet_kit');

const log = require('bunyan').createLogger({ name: 'credential_signing_list',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.WSI_ROOT;
  const OUT = process.env.WSI_OUT;
  const walletKit = require(ROOT + '/tests/wallet_kit');

  walletKit.boot().then(async function (w) {
    try {
      await sections(w, w.note, w.m);
    } catch (e) {
      w.note(false, 'the child ran to the end', e && (e.stack || e.message));
    }
    await w.finish(OUT);
    process.exit(0);
  }).catch(function (e) {
    require('fs').writeFileSync(OUT, JSON.stringify([
      { ok: false, what: 'the child booted', detail: e && e.stack }]));
    process.exit(0);
  });

  function headerOf(jws) {
    return JSON.parse(Buffer.from(String(jws).split('~')[0].split('.')[0],
                                  'base64url').toString('utf8'));
  }

  function brief(r) {
    return r ? r.status + ' ' + r.code + ' ' + String(r.text || '')
      .slice(0, 200) : 'none';
  }

  async function sections(w, note, m) {
    const configs = require(ROOT + '/oid4vc/vc_configs');
    const issuer = require(ROOT + '/oid4vc/vc_issuer');
    const nodeCrypto = require('crypto');
    const CODE = 'STS-KEYS-0166';
    const WHO = 'csl-holder';
    const holder = w.holderKey();
    const set = function (key, value) {
      return w.inRealm(function () {
        m.config.setOverride(key, value);
      });
    };
    await w.inRealm(function () {
      w.provision();
    });

    // --- 1. no list ----------------------------------------------------------
    const before = await w.issue(WHO, holder);
    note(before.credential && headerOf(before.credential).alg === 'ES384',
         '1. with no list a credential is signed ES384, the default',
         before.error);

    // --- 2. a list without it ------------------------------------------------
    await set('keys.signingAlgorithms', 'RS256,ES256');
    const refused = await w.issue(WHO, holder);
    note(!refused.credential && refused.response &&
         refused.response.status === HttpStatus.BAD_REQUEST &&
         refused.response.json.error === 'credential_request_denied' &&
         refused.response.code === CODE,
         '2a. with a list that omits it the credential is refused, ' +
         'credential_request_denied, ' + CODE,
         refused.error || 'a credential was issued');
    const meta = await w.request('GET',
                                 '/.well-known/openid-credential-issuer');
    const supported = (meta.json &&
      meta.json.credential_configurations_supported) || {};
    const offered = await w.inRealm(function () {
      return { plain: configs.vciSigningAlgsFor('IdentityCredential'),
               did: configs.vciSigningAlgsFor('IdentityCredentialDid') };
    });
    note(JSON.stringify(offered.plain.slice().sort()) ===
           JSON.stringify(['ES256', 'RS256']) &&
         JSON.stringify(offered.did) === JSON.stringify(['RS256']) &&
         JSON.stringify((supported.IdentityCredential || {})
           .credential_signing_alg_values_supported) ===
           JSON.stringify(offered.plain),
         '2b. the metadata and a portal offer\'s choices name only listed ' +
         'algorithms', JSON.stringify(offered));
    const list = await w.request('GET', new URL(m.status.tslUri(w.base))
      .pathname);
    note(list.status === HttpStatus.INTERNAL_SERVER_ERROR &&
         list.code === CODE && !/ES384/.test(list.text),
         '2c. the Status List Token is not signed with it either, and the ' +
         'answer does not say why', brief(list));
    const linkage = await w.request('GET',
                                    '/.well-known/did-configuration.json');
    note(linkage.status === HttpStatus.NOT_FOUND && linkage.code === CODE &&
         linkage.json && linkage.json.error === 'not_found',
         '2d. the DID Configuration answers 404', brief(linkage));
    const did = await w.request('GET', '/.well-known/did.json');
    const signed = String(before.credential).split('~')[0].split('.');
    const verifies = ((did.json && did.json.verificationMethod) || [])
      .some(function (one) {
        const jwk = one.publicKeyJwk || {};
        return jwk.crv === 'P-384' && nodeCrypto.verify('sha384',
          Buffer.from(signed[0] + '.' + signed[1], 'ascii'),
          { key: nodeCrypto.createPublicKey({ key: jwk, format: 'jwk' }),
            dsaEncoding: 'ieee-p1363' },
          Buffer.from(signed[2], 'base64url'));
      });
    note(did.status === HttpStatus.OK && verifies,
         '2e. the DID document still publishes the key that verifies a ' +
         'credential issued before the list', brief(did));
    const ldp = await w.issue(WHO, holder, { format: 'ldp_vc' });
    note(!!ldp.credential,
         '2f. an ldp_vc credential, which is bbs-2023, is still issued ' +
         'where vc.cryptosuites names it',
         ldp.error);
    await w.inRealm(function () {
      m.config.clearOverride('vc.cryptosuites');
      m.config.clearOverride('vc.acceptedCryptosuites');
    });
    let bare = '';
    let why = '';
    await w.inRealm(async function () {
      try {
        await issuer.buildCredentialFor('IdentityCredentialLdpVc',
          { given_name: 'A' }, holder.jwk, w.base, '', WHO, '');
        bare = 'issued';
      } catch (e) {
        // mark() stores the code on a symbol, not on `.code`. The child
        // has no logger.
        bare = String(m.errorCodes.codeOf(e) || (e && e.code) || '');
        why = String((e && e.message) || '');
      }
    });
    note(bare === 'STS-KEYS-0188',
         '2g. an ldp_vc is not issued until vc.cryptosuites names bbs-2023',
         bare + (why ? ' ' + why : ''));

    // --- 3. an offer's own choice --------------------------------------------
    const built = async function (chosen) {
      return w.inRealm(async function () {
        try {
          await issuer.buildCredentialFor('IdentityCredential',
            { given_name: 'A' }, holder.jwk, w.base, '', WHO, '', chosen, '');
          return 'issued';
        } catch (e) {
          return String((e && e.code) || (e && e.message) || e) +
            (e && e.credentialRequestDenied ? ' denied' : '');
        }
      });
    };
    const behind = await built('ES256');
    await set('oid4vci.credentialSigningAlgorithm', 'ES256');
    const choice = await built('ES512');
    const listed = await built('RS256');
    note(behind === CODE + ' denied' && choice === CODE + ' denied' &&
         listed === 'issued',
         '3. an unlisted choice is refused, a listed one is refused while ' +
         'the configured algorithm that signs its status list is not ' +
         'listed, and issued once it is',
         JSON.stringify([behind, choice, listed]));

    // --- 4. a listed algorithm -----------------------------------------------
    const after = await w.issue(WHO, holder);
    const listAfter = await w.request('GET', new URL(m.status.tslUri(w.base))
      .pathname);
    const linkAfter = await w.request('GET',
                                      '/.well-known/did-configuration.json');
    note(after.credential && headerOf(after.credential).alg === 'ES256' &&
         listAfter.status === HttpStatus.OK &&
         headerOf(listAfter.text).alg === 'ES256' &&
         linkAfter.status === HttpStatus.OK &&
         headerOf(linkAfter.json.linked_dids[0]).alg === 'ES256',
         '4. with a listed algorithm configured, the credential, the Status ' +
         'List Token and the Domain Linkage Credential are signed with it',
         (after.error || '') + ' ' + brief(listAfter) + ' ' +
         brief(linkAfter));
    await w.inRealm(function () {
      m.config.clearOverride('keys.signingAlgorithms');
      m.config.clearOverride('oid4vci.credentialSigningAlgorithm');
    });
  }
}

async function run(t) {
  log.debug("Entering run().");
  kit.inAChild(t, childMain, 'credential-signing-list');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'credential_signing_list',
  describe: 'a credential, its status list and the Domain Linkage ' +
            'Credential are refused, never signed, with an algorithm ' +
            'keys.signingAlgorithms leaves out (#2771)',
  run: run
};
