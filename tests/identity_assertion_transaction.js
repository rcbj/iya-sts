// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: identity_assertion_transaction.js
//
// ===========================================================================
// AN IDENTITY ASSERTION THAT CARRIES ONE TRANSACTION (#3028, rcbj
// 2026-12-28). In process.
//
// 1. Issuing (`IdentityAssertionIssue`): one `agent_transaction` entry, from
//    an agent's own client, inside the person's delegation to that agent,
//    is put in the assertion's `authorization_details`. Two entries, an
//    entry of another kind, an ordinary client and an operation the
//    delegation does not cover are refused, and nothing is signed.
// 2. Redeeming (`AgentPlatformGrant.redeem()`): the person is asked, the
//    grant answers `authorization_pending` until they approve, the token
//    then names that operation alone, carries the entry, is not renewed,
//    and the approval is spent once. A denial refuses. An assertion whose
//    claim is not one transaction is refused.
//
// The example is a records service, not the ticket's.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js').inChild(
    async function (w) {
      const note = w.note;
      const helpers = w.load('common/helpers');
      const approvals = w.load('common/agent_approvals');
      const Issue = w.load('oauth-oidc/identity_assertion_issue');
      const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';
      const ID_TOKEN = 'urn:ietf:params:oauth:token-type:id_token';
      const RAS = 'https://payroll-as.agk.test/' + w.stamp;
      const desk = w.agent('desk');
      const plain = 'agk-plain-' + w.stamp;
      w.must(w.load('common/applications').createApplication({
        identifier: plain, protocols: ['oauth2'],
        fields: { oauthClientId: [plain] } }), 'an ordinary client');
      const alice = 'alice-' + w.stamp;
      const row = w.delegate(w.alice, desk, { approval: 'ciba',
        operations: ['read', 'pay'], scopes: [w.READ, w.WRITE] });
      const tx = function (extra) {
        return Object.assign({ type: 'agent_transaction',
          transaction_id: 'inv-' + w.stamp, actions: ['pay'],
          identifier: w.AUDIENCE, payee: 'Acme Ltd', amount: '125.00',
          currency: 'EUR' }, extra || {});
      };

      // --- 1. Issuing.
      const now = Math.floor(Date.now() / 1000);
      const idToken = function (client) {
        return helpers.signJwt({ iss: w.ISSUER,
          sub: helpers.subjectForName(alice), aud: client, iat: now,
          exp: now + 600,
          jti: 'id-' + require('crypto').randomBytes(8).toString('hex') }, {
          grant: 'test', client_id: client });
      };
      const issue = function (client, details) {
        return Issue.issue({ profileId: '', issuer: w.ISSUER,
          clientId: client, clientAuthenticated: true, audiences: [RAS],
          resources: [], scope: w.WRITE, details: details,
          subjectToken: idToken(client), subjectTokenType: ID_TOKEN,
          permittedAudiences: [RAS],
          serverOf: function () {
            return null;
          },
          tokenKind: function () {
            return 'id_token';
          },
          boundIdTokenRefusal: function () {
            return null;
          },
          sessionLive: function () {
            return true;
          } });
      };
      const claimsOf = function (made) {
        return made && made.ok === true ? JSON.parse(Buffer.from(
          made.response.access_token.split('.')[1], 'base64url')
          .toString('utf8')) : {};
      };
      const plainMade = issue(desk.client, null);
      note(plainMade.ok === true &&
        plainMade.response.issued_token_type === ID_JAG &&
        claimsOf(plainMade).authorization_details === undefined,
      '1. an assertion asked for with no transaction carries none',
      JSON.stringify(plainMade).slice(0, 300));
      const carried = issue(desk.client, [tx()]);
      const said = claimsOf(carried);
      note(carried.ok === true && Array.isArray(said.authorization_details) &&
        said.authorization_details.length === 1 &&
        said.authorization_details[0].transaction_id === 'inv-' + w.stamp &&
        said.authorization_details[0].amount === '125.00' &&
        said.aud === RAS && said.client_id === desk.client,
      '1. one transaction the delegation covers is carried as it was asked',
      JSON.stringify(carried).slice(0, 300));
      const refused = function (what, code, made) {
        note(made && made.ok === false && made.code === code &&
          made.error === 'invalid_authorization_details' &&
          !made.response && String(made.sentence).indexOf('STS-') < 0,
        what + ' is refused, and nothing is signed',
        'wanted ' + code + ', got ' + JSON.stringify(made).slice(0, 300));
      };
      refused('1. two transactions', 'STS-AGENT-0909',
        issue(desk.client, [tx(), tx({ transaction_id: 'inv-2' })]));
      refused('1. an entry of another kind', 'STS-AGENT-0909',
        issue(desk.client, [{ type: 'payment_initiation' }]));
      refused('1. an entry missing its amount', 'STS-AGENT-0909',
        issue(desk.client, [tx({ amount: undefined })]));
      refused('1. a transaction an ordinary client asks for',
        'STS-AGENT-0910', issue(plain, [tx()]));
      refused('1. an operation the delegation does not cover',
        'STS-AGENT-0911', issue(desk.client, [tx({ actions: ['close'] })]));
      refused('1. a resource the delegation does not cover',
        'STS-AGENT-0911', issue(desk.client,
          [tx({ identifier: 'https://elsewhere.agk.test/accounts/1' })]));

      // --- 2. Redeeming.
      const issuer = w.outside.issuer('https://login.agk.test/' + w.stamp);
      const FED = 'agk-fed-' + w.stamp;
      w.must(w.federation.create({ fedId: FED, fedRole: 'service-provider',
        fedProtocol: 'oidc', fedPeer: issuer.issuer }), 'the federation');
      w.federation.writeFederationLink('alice-' + w.stamp,
        w.load('federation/federation_links').linkValue(FED, issuer.issuer,
          'person-1'), true);
      w.register({ name: 'Login', profile: 'id-jag', issuer: issuer.issuer,
        jwks: JSON.stringify(issuer.jwks), federation: FED });
      const mine = { clientId: desk.client, clientAuthenticated: true,
                     scope: w.WRITE };
      const jag = function (claims) {
        return issuer.sign(Object.assign({ sub: 'person-1', aud: w.ISSUER,
          client_id: desk.client, scope: w.WRITE,
          authorization_details: [tx()] }, claims || {}),
        { typ: w.outside.ID_JAG });
      };
      const first = await w.refusedFor('2. a transaction nobody has ' +
        'approved yet', approvals.CODE_PENDING || 'STS-AGENT-0492', jag(),
      mine);
      note(first.error === 'authorization_pending',
        '2. as authorization_pending', first.error);
      const waiting = approvals.waitingFor(alice);
      note(waiting.length === 1, '2. the person is asked, once',
        JSON.stringify(waiting).slice(0, 300));
      const again = await w.refusedFor('2. presented again before the ' +
        'answer', 'STS-AGENT-0492', jag(), mine);
      note(again.error === 'authorization_pending' &&
        approvals.waitingFor(alice).length === 1,
      '2. still pending, and nobody is asked twice', again.error);
      const answered = waiting.length ? await approvals.answer(waiting[0].id,
        alice, true, {}) : null;
      note(answered && answered.ok === true, '2. the person approves',
        JSON.stringify(answered).slice(0, 300));
      const got = await w.accepted('2. once approved, it is redeemed',
        jag(), mine);
      note(got && Array.isArray(got.authorization_details) &&
        got.authorization_details.length === 1 &&
        got.authorization_details[0].transaction_id === 'inv-' + w.stamp &&
        JSON.stringify(got.operations) === '["pay"]' &&
        got.withRefresh === false && got.relationshipId === row &&
        got.asks === undefined && got.lifetimeCapS >= 1,
      '2. for that operation alone, carrying the transaction, with no ' +
        'refresh token, on the delegation', JSON.stringify(got));
      const spent = await w.ask(jag(), mine);
      note(spent.ok === false && spent.code === 'STS-AGENT-0495',
        '2. the approval is spent once', JSON.stringify(spent));
      const other = tx({ transaction_id: 'inv-d-' + w.stamp });
      const denied0 = await w.ask(jag({ authorization_details: [other] }),
        mine);
      const asked = approvals.waitingFor(alice);
      if (asked.length) {
        await approvals.answer(asked[0].id, alice, false, {});
      }
      const denied = await w.ask(jag({ authorization_details: [other] }),
        mine);
      note(denied0.error === 'authorization_pending' &&
        denied.ok === false && denied.error === 'access_denied',
      '2. a denied transaction is refused', JSON.stringify(denied));
      await w.refusedFor('2. a claim of two transactions', 'STS-AGENT-0912',
        jag({ authorization_details: [tx(), other] }), mine);
      await w.refusedFor('2. a claim of another kind', 'STS-AGENT-0912',
        jag({ authorization_details: [{ type: 'payment_initiation' }] }),
        mine);
      await w.refusedFor('2. a claim that is not a list', 'STS-AGENT-0912',
        jag({ authorization_details: tx() }), mine);
      await w.refusedFor('2. authorization_details on the request',
        'STS-AGENT-0631', jag(), Object.assign({ details: [tx()] }, mine));
    });
}

module.exports = {
  name: 'identity_assertion_transaction',
  describe: 'An identity assertion carries one transaction, which the ' +
    'person approves when it is redeemed (#3028)',
  run: kit.child(childMain, 'agk-jagtx', 20)
};
