// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: preauth_offer_scopes.js
//
// ===========================================================================
// A PRE-AUTHORIZED CODE'S TOKEN CARRIES THE OFFER'S CREDENTIAL SCOPES, AND
// THE CREDENTIAL ENDPOINT ISSUES ONLY A CONFIGURATION THE TOKEN AUTHORIZES,
// IN PRODUCT (#2583, with #2169's offer scopes, on 1.1.x).
//
// The pre-authorized grant minted `identity_credential` whatever the offer
// was for. With #2583's check (a `credential_configuration_id` is issued
// only on a token whose scope carries that configuration's scope) that
// would have refused every offer for the JWT, LDP, DID or mdoc
// configurations, which have scopes of their own. So the grant mints the
// scopes of the offer's configurations, read off the code's record. In a
// child process with the whole stack, in product mode:
//
//   1. an offer redeemed naming no client is issued a token carrying the
//      offered configuration's scope, and the credential issued on it is
//      written to the issued register under the person;
//   2. the scope comes from the OFFER: an offer for another configuration
//      carries that configuration's scope and not the first's, a credential
//      of that configuration is issued on it, and the first configuration
//      is refused on it unknown_credential_configuration (STS-VC-0188);
//   3. a wallet that NAMES a client is that client: one declaring nothing
//      may have the default set (every credential scope of this realm, as
//      1.1.0 has always issued it) and is issued its credential; one
//      declaring a list without the credential scope is narrowed by it, and
//      its token is refused the configuration.
// ===========================================================================

const nodeCrypto = require('crypto');
const kit = require('./wallet_kit');

const log = require('bunyan').createLogger({ name: 'preauth_offer_scopes',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.WSI_ROOT;
  const OUT = process.env.WSI_OUT;
  const STAMP = process.env.POS_STAMP;
  const walletKit = require(ROOT + '/tests/wallet_kit');
  const PRE_AUTH = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';

  walletKit.boot().then(async function (w) {
    try {
      await sections(w);
    } catch (e) {
      w.note(false, 'the child ran to the end', e && (e.stack || e.message));
    }
    try {
      w.m.config.clearOverride('global.mode');
    } catch (e) {
      // Never set: the failure above already says why.
      w.note(true, 'cleanup', e && e.message);
    }
    await w.finish(OUT);
    process.exit(0);
  }).catch(function (e) {
    require('fs').writeFileSync(OUT, JSON.stringify([
      { ok: false, what: 'the child booted', detail: e && e.stack }]));
    process.exit(0);
  });

  async function sections(w) {
    const m = w.m;
    const note = w.note;
    const configs = m.vcConfigs.VCI_CONFIGS;
    const SD = 'IdentityCredential';
    const sdScope = configs[SD].scope;
    // Another configuration with a scope of its own, for section 2: the JWT
    // one, which the kit can issue in the same way.
    const otherId = walletKit.CONFIG_FOR['jwt_vc_json'];
    const otherScope = otherId && configs[otherId]
      ? configs[otherId].scope : '';
    const PERSON = 'pos-holder-' + STAMP;
    m.ldap.createUser(PERSON, { invent: false });
    const subject = m.helpers.subjectForName(PERSON);

    // A redemption of a fresh offer for `configId`, naming `named` if given.
    async function redeem(configId, named, sessionId, meanwhile) {
      const built = await m.realms.run(w.DEFAULT, function () {
        return m.offers.buildCredentialOffer(w.fakeReq(''), [configId],
          'cross-device', { user: m.helpers.userFor(PERSON),
                            sessionId: sessionId || '' });
      });
      if (meanwhile) {
        meanwhile();
      }
      const got = await w.request('POST', '/oauth2/token',
        { form: Object.assign({ grant_type: PRE_AUTH,
          'pre-authorized_code': built.preAuthorizedCode,
          tx_code: built.txCode }, named || {}) });
      const token = got.json && got.json.access_token;
      return { status: got.status, text: got.text, token: token,
               claims: token ? w.decode(token) : {} };
    }
    const words = function (scope) {
      return String(scope || '').split(/\s+/).filter(Boolean);
    };
    const issueOn = async function (token, configId) {
      if (!token) {
        return { error: 'no token' };
      }
      return w.issue(PERSON, w.holderKey('ES256'),
                     { token: token, configId: configId });
    };
    const refusedUnauthorized = function (got) {
      const r = got && got.response;
      return !!r && r.status === 400 && !!r.json &&
             r.json.error === 'unknown_credential_configuration' &&
             r.code === 'STS-VC-0188';
    };

    m.config.setOverride('global.mode', 'product');

    // --- 1. no client named: the offer's scope, and the register row -----
    const first = await redeem(SD);
    note(first.status === 200 &&
         words(first.claims.scope).indexOf(sdScope) >= 0,
         '1a. PRODUCT: a pre-authorized code redeemed naming no client is ' +
         'issued the offered configuration\'s scope (' + sdScope + ')',
         first.status + ' ' + JSON.stringify(first.claims.scope) + ' ' +
         String(first.text).slice(0, 200));
    const before = m.issued.issuancesForSubject(subject).length;
    const issued = await issueOn(first.token, SD);
    const after = m.issued.issuancesForSubject(subject).length;
    note(!!issued.credential && after === before + 1,
         '1b. and the credential issued on it is written to the issued ' +
         'register under the person',
         JSON.stringify([before, after, issued.error || 'issued']));

    // --- 2. the scope is the offer's, never another's ---------------------
    note(!!otherScope && otherScope !== sdScope,
         '2. (a control: ' + otherId + ' has a scope of its own)',
         String(otherScope));
    const second = await redeem(otherId);
    const secondWords = words(second.claims.scope);
    note(second.status === 200 && secondWords.indexOf(otherScope) >= 0 &&
         secondWords.indexOf(sdScope) < 0,
         '2a. PRODUCT: an offer for ' + otherId + ' carries its scope (' +
         otherScope + ') and not ' + sdScope,
         second.status + ' ' + JSON.stringify(second.claims.scope));
    const otherIssued = await issueOn(second.token, otherId);
    note(!!otherIssued.credential,
         '2b. PRODUCT: and a credential of ' + otherId + ' is issued on it ' +
         '(a bare port of #2583 refused this)',
         otherIssued.error || 'issued');
    const crossed = await issueOn(second.token, SD);
    note(!crossed.credential && refusedUnauthorized(crossed),
         '2c. PRODUCT: the same token is refused ' + SD + ', which the offer ' +
         'was not for, unknown_credential_configuration (STS-VC-0188)',
         crossed.error || 'issued');

    // --- 2c. the sign-on session an offer was made on ends with every other -
    const endAll = function () {
      m.config.setOverride('authn.sessionsEndedBefore',
                           String(Date.now() + 1));
    };
    const onSession = await redeem(SD, null, 'pos-session', endAll);
    const onNone = await redeem(SD, null, '', endAll);
    m.config.setOverride('authn.sessionsEndedBefore', '1');
    const later = await redeem(SD, null, 'pos-session');
    m.config.clearOverride('authn.sessionsEndedBefore');
    note(onSession.status === 400 &&
         /invalid_grant/.test(onSession.text) && !onSession.token &&
         onNone.status === 200 && later.status === 200,
         '2c. an offer made on a session is refused once every session was ' +
         'ended; one made on no session, or after it, is redeemed',
         JSON.stringify([onSession.status, onNone.status, later.status]) +
         String(onSession.text).slice(0, 200));

    // --- 3. a wallet that names a client is that client --------------------
    w.provision();
    const named = await redeem(SD, w.client);
    const namedIssued = await issueOn(named.token, SD);
    note(named.status === 200 &&
         words(named.claims.scope).indexOf(sdScope) >= 0 &&
         !!namedIssued.credential,
         '3a. PRODUCT: a wallet naming a client that declares nothing keeps ' +
         'the offer\'s scope (the default set) and is issued its credential',
         named.status + ' ' + JSON.stringify(named.claims.scope) + ' ' +
         (namedIssued.error || 'issued'));
    const NARROW_SECRET = 'pos-narrow-secret-0123456789abcdef';
    m.applications.createApplication({ identifier: 'pos-narrow-' + STAMP,
      protocols: ['oauth2', 'oid4vci'],
      fields: { oauthClientId: 'pos-narrow-' + STAMP,
                oauthClientSecret: NARROW_SECRET,
                oauthTokenEndpointAuthMethod: 'client_secret_post',
                oauthGrantType: [PRE_AUTH],
                oauthAllowedScope: ['openid', 'profile'] } });
    const narrow = await redeem(SD, { client_id: 'pos-narrow-' + STAMP,
                                      client_secret: NARROW_SECRET });
    note(narrow.status === 200 &&
         words(narrow.claims.scope).indexOf(sdScope) < 0,
         '3b. PRODUCT: a wallet naming a client that declares a list ' +
         'without ' + sdScope + ' is narrowed by it',
         narrow.status + ' ' + JSON.stringify(narrow.claims.scope) + ' ' +
         String(narrow.text).slice(0, 200));
    const narrowIssued = await issueOn(narrow.token, SD);
    note(!narrowIssued.credential && refusedUnauthorized(narrowIssued),
         '3c. PRODUCT: and its token is refused the configuration ' +
         '(STS-VC-0188)', narrowIssued.error || 'issued');

    // --- 4. development issues what exists --------------------------------
    m.config.clearOverride('global.mode');
    const devCrossed = await issueOn((await redeem(otherId)).token, SD);
    note(!!devCrossed.credential,
         '4. development: a token for ' + otherId + ' is still issued ' + SD +
         ' (mode.issuesUnauthorizedCredentialConfigurations())',
         devCrossed.error || 'issued');
  }
}

async function run(t) {
  log.debug("Entering run().");
  kit.inAChild(t, childMain, 'preauth-offer-scopes', { POS_STAMP: STAMP });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'preauth_offer_scopes',
  describe: 'OpenID4VCI (#2583, #2169): in product, a pre-authorized ' +
            'code\'s token carries the offer\'s credential scopes, a ' +
            'configuration the token does not authorize is refused ' +
            'STS-VC-0188, and a named client is judged by its declaration',
  run: run
};
