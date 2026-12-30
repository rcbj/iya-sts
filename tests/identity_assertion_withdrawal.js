// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: identity_assertion_withdrawal.js
//
// ===========================================================================
// WHAT TAKES AN IDENTITY ASSERTION'S AUTHORITY BACK (#3513): at the identity
// provider, an account that is disabled is named in no more of them; at the
// server that accepted one, the partner's own signal ends the tokens it
// bought, and only those, and nothing more is redeemed for that person.
//
// In process: the reactions are asked for as `actOn()` asks once the event
// is verified and the policy permitted them. `tests/ssf_transmitters.js`
// holds how an event gets that far.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  const kit = require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js');
  kit.inChild(async function (w) {
    const note = w.note;
    const helpers = w.load('common/helpers');
    const stats = w.load('common/admin_stats');
    const state = w.load('common/account_state');
    const blocks = w.load('federation/federation_blocks');
    const links = w.load('federation/federation_links');
    const Issue = w.load('oauth-oidc/identity_assertion_issue');
    const transmitters = w.load('ssf/ssf_transmitters');
    const RESPONSE = w.load('xacml/xacml_signal_pep').RESPONSE;
    const rx = new transmitters.SsfTransmitters(
      transmitters.SsfTransmitters.defaultDeps());
    const S = w.stamp;
    const alice = 'alice-' + S;
    const bob = 'bob-' + S;
    const desk = w.agent('desk');
    w.delegate(w.alice, desk);
    const partner = function (name) {
      const by = w.outside.issuer('https://' + name + '.' + S + '.example');
      const fed = 'iaw-' + name + '-' + S;
      w.must(w.federation.create({ fedId: fed, fedRole: 'service-provider',
        fedProtocol: 'oidc', fedPeer: by.issuer }), 'the federation ' + name);
      w.register({ name: name, profile: 'id-jag', issuer: by.issuer,
        jwks: JSON.stringify(by.jwks), federation: fed });
      w.federation.writeFederationLink(alice,
        links.linkValue(fed, by.issuer, 'p-' + name), true);
      return { by: by, fed: fed, name: name, record: function () {
        return w.federation.get(fed);
      } };
    };
    const one = partner('one');
    const two = partner('two');
    const jag = function (from) {
      return from.by.sign({ sub: 'p-' + from.name, aud: w.ISSUER,
        client_id: desk.client }, { typ: w.outside.ID_JAG });
    };
    const as = { clientId: desk.client, clientAuthenticated: true };
    let nth = 0;
    // The token the endpoint would issue for the grant.
    const token = function (grant) {
      nth += 1;
      const jti = 'iaw-' + S + '-' + nth;
      const now = Math.floor(Date.now() / 1000);
      helpers.signJwt({ iss: w.ISSUER, sub: helpers.subjectForName(alice),
        aud: w.AUDIENCE, client_id: desk.client, typ: 'Bearer', jti: jti,
        iat: now, exp: now + 600 }, { grant: 'jwt-bearer', username: alice,
        client_id: desk.client, assertedBy: grant && grant.asserted_by });
      return jti;
    };
    const live = function (jti) {
      return !stats.isRevoked(jti);
    };
    const react = function (from, reaction, ctx) {
      return rx.react(from.record(), reaction, 'session-revoked', alice,
        RESPONSE, Object.assign({ jti: 'set-1', sid: '',
          partnerSessions: [], sessionsUnread: false }, ctx || {}));
    };

    const first = await w.accepted('1. one partner\'s assertion', jag(one),
                                   as);
    const second = await w.accepted('1. another\'s', jag(two), as);
    note(first.asserted_by.iss === one.by.issuer &&
      first.asserted_by.sub === 'p-one' &&
      first.asserted_by.relationship === one.fed,
    '1. the grant says whose word it rests on',
    JSON.stringify(first.asserted_by));
    for (const reaction of [RESPONSE.END_PARTNER_SESSIONS,
      RESPONSE.REVOKE_GRANTS, RESPONSE.BLOCK_RELATIONSHIP]) {
      const mine = token(first);
      const other = token(second);
      const own = token(null);
      const done = await react(one, reaction);
      note(done.done === true && done.asserted === 1 && !live(mine),
        '2. ' + reaction + ' ends the token its assertion bought',
        JSON.stringify(done));
      note(live(other) && live(own), '2. ' + reaction + ' ends neither ' +
        'another partner\'s nor the person\'s own');
    }
    const late = token(first);
    const none = await react(one, RESPONSE.END_PARTNER_SESSIONS,
      { before: Date.now() - 60000 });
    note(!none.asserted && live(late), '2. an event answered late leaves ' +
      'what was issued after it came', JSON.stringify(none));

    // The relationship is blocked for the person by now.
    note(!!blocks.blockOf(one.fed, alice), '3. fixture: it is blocked');
    await w.refusedFor('3. another assertion of that partner',
      'STS-AGENT-0994', jag(one), as);
    await w.accepted('3. the other partner\'s', jag(two), as);
    blocks.unblock(one.fed, alice);
    await w.accepted('3. and the first\'s, once unblocked', jag(one), as);

    const issue = function () {
      const now = Math.floor(Date.now() / 1000);
      const RAS = 'https://as.records-' + S + '.example';
      return Issue.issue({ profileId: '', issuer: w.ISSUER,
        clientId: desk.client, clientAuthenticated: true, audiences: [RAS],
        resources: [], scope: w.READ, details: null, dpopJkt: w.JKT,
        subjectToken: helpers.signJwt({ iss: w.ISSUER,
          sub: helpers.subjectForName(bob), aud: desk.client, iat: now,
          exp: now + 600, auth_time: now, jti: 'it-' + S }, { grant: 'test',
          client_id: desk.client }),
        subjectTokenType: 'urn:ietf:params:oauth:token-type:id_token',
        permittedAudiences: [RAS], serverOf: function () {
          return null;
        }, tokenKind: function () {
          return 'id_token';
        }, boundIdTokenRefusal: function () {
          return null;
        }, sessionLive: function () {
          return true;
        } });
    };
    // Somebody the agent works for and is not owned by: with its owner
    // disabled the agent itself would be refused.
    w.delegate(w.bob, desk);
    note(issue().ok === true, '4. an assertion about them is issued');
    w.federation.writeFederationLink(bob,
      links.linkValue(two.fed, two.by.issuer, 'p-bob'), true);
    const his = function () {
      return two.by.sign({ sub: 'p-bob', aud: w.ISSUER,
        client_id: desk.client }, { typ: w.outside.ID_JAG });
    };
    await w.accepted('4. and a partner\'s is redeemed', his(), as);
    const off = state.setDisabled(bob, true, { actor: 'test',
      door: 'test', by: 'a test', reason: 'a test' });
    note(off && off.ok === true, '4. fixture: the account is disabled',
      JSON.stringify(off));
    const refused = issue();
    note(refused.ok === false && refused.error === 'access_denied' &&
      ['STS-AGENT-0995', 'STS-AGENT-0941'].indexOf(refused.code) >= 0,
    '4. and none after that', JSON.stringify(refused));
    await w.refusedFor('4. nor is a partner\'s redeemed', 'STS-AGENT-0994',
      his(), as);
  });
}

module.exports = {
  name: 'identity_assertion_withdrawal',
  describe: 'A partner\'s signal ends the tokens its identity assertions ' +
    'bought, and a disabled account is named in none (#3513)',
  run: kit.child(childMain, 'agk-iaw', 28)
};
