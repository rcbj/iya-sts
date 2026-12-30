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
//    The scope of an operation that needs an approval is carried with the
//    transaction to be approved, and left out without one (#3593). The
//    classes are those of the agent's hosts over the realm's (#3584). Where
//    the operation is at a service behind a gateway, it is the gateway's
//    scope for it, by the realm's word that the gateway leads there.
// 2. Redeeming (`AgentPlatformGrant.redeem()`): the person is asked, the
//    grant answers `authorization_pending` until they approve, the token
//    then names that operation alone, carries the entry, is not renewed,
//    and the approval is spent once. A denial refuses. An assertion whose
//    claim is not one transaction is refused, and so is one that names no
//    transaction on a delegation that asks for an approval (the realm's
//    policy, STS-AGENT-0353, before the grant's own STS-AGENT-0490).
// 3. The spend: two redemptions at once get one token, an assertion is not
//    redeemed twice, an approval is not spent while the delegation is
//    suspended, and an approval that expired is not spent at all.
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
      const issue = function (client, details, extra) {
        return Issue.issue(Object.assign({ profileId: '', issuer: w.ISSUER,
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
          } }, extra || {}));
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

      // A scope that names an operation a person has to approve is carried
      // with the transaction to be approved, where the delegation itself asks
      // for no approval, and is left out without one. Another operation that
      // needs an approval is never carried with it.
      const config = w.load('common/config');
      const teller = w.agent('teller');
      const PURGE = 'records.purge';
      // An address no application here has, so it maps to no server.
      const FILES = 'https://files.agk.test/' + w.stamp;
      w.delegate(w.alice, teller, { approval: 'none',
        operations: [w.READ, w.WRITE, PURGE],
        scopes: [w.READ, w.WRITE, PURGE],
        heldScopes: [w.READ, w.WRITE, PURGE],
        audiences: [w.AUDIENCE, FILES], resources: [w.AUDIENCE, FILES] });
      config.setOverride('agents.operationClasses', [w.READ + '=read',
        w.WRITE + '=consequential', PURGE + '=consequential']);
      const every = { scope: [w.READ, w.WRITE, PURGE].join(' ') };
      const writes = tx({ actions: [w.WRITE] });
      const alone = claimsOf(issue(teller.client, null, every));
      note(alone.scope === w.READ, '1. with no transaction, the scope of an ' +
        'operation that needs an approval is left out',
      JSON.stringify(alone.scope));
      const approvable = claimsOf(issue(teller.client, [writes], every));
      note(approvable.scope === w.READ + ' ' + w.WRITE &&
        approvable.authorization_details.length === 1,
      '1. with one to be approved, its scope is carried, and that of ' +
        'another operation is not', JSON.stringify(approvable));
      const addressed = claimsOf(issue(teller.client,
        [tx({ actions: [w.WRITE], identifier: FILES })],
        Object.assign({ resources: [FILES] }, every)));
      note(addressed.scope === w.READ + ' ' + w.WRITE,
        '1. and so it is where the request names the resource',
      JSON.stringify(addressed));
      const free = claimsOf(issue(teller.client, [tx({ actions: [w.READ] })],
                                  every));
      note(free.scope === w.READ, '1. but not with one that needs no ' +
        'approval', JSON.stringify(free.scope));
      const purging = issue(teller.client, [writes], { scope: PURGE });
      note(purging.ok === false && purging.code === 'STS-AGENT-0942' &&
        !purging.response, '1. a request for another operation\'s scope ' +
        'alone is refused, not issued with no scope',
      JSON.stringify(purging).slice(0, 300));
      // The assertion is for a gateway, an application, and the operation is
      // at the service behind it. The gateway's scope for that operation is
      // carried where the gateway's application lists the service, and no
      // other of the gateway's is.
      const apps = w.load('common/applications');
      const place = function (name) {
        return 'https://' + name + '.agk.test/' + w.stamp + '/';
      };
      const idOf = function (name) {
        return 'agk-' + name + '-' + w.stamp;
      };
      const party = function (name, permissions, extra) {
        w.must(apps.createApplication({ identifier: idOf(name),
          protocols: ['oauth2'], fields: Object.assign({
            oauthClientId: [idOf(name)], oauthAudience: [place(name)],
            oauthPermissionBaseUri: place(name),
            oauthPermission: permissions.map(function (one) {
              return one + '|' + one;
            }) }, extra || {}) }), name);
      };
      const ALL = [w.READ, w.WRITE, PURGE];
      party('ledger', ALL);
      party('silent', [w.READ]);
      party('gateway', ALL, { appAllowedToDelegateTo: [idOf('ledger'),
                                                       idOf('silent')] });
      party('stranger', ALL);
      party('gateway2', ALL, { appAllowedToDelegateTo: [idOf('ledger')] });
      const hop = w.agent('hop');
      const places = ['ledger', 'silent', 'gateway', 'stranger',
        'gateway2'].map(place);
      const at = function (name, one) {
        return place(name) + one;
      };
      const spelt = places.reduce(function (all, one) {
        return all.concat(ALL.map(function (name) {
          return one + name;
        }));
      }, ALL);
      w.delegate(w.alice, hop, { approval: 'none', operations: ALL,
        scopes: spelt, heldScopes: spelt, audiences: places,
        resources: places });
      const through = function (gateway, service, more) {
        return issue(hop.client, [tx({ actions: [w.WRITE],
          identifier: place(service) + 'records-write' })],
        Object.assign({ scope: ALL.map(function (one) {
          return at(gateway, one);
        }).join(' ') }, more || {}));
      };
      const behind = through('gateway', 'ledger');
      note(behind.ok === true &&
        claimsOf(behind).scope === at('gateway', w.WRITE) &&
        claimsOf(behind).authorization_details[0].identifier ===
          place('ledger') + 'records-write',
      '1. for a gateway, the operation at the service behind it: the ' +
        'gateway\'s scope for it is carried, and no other',
      JSON.stringify(behind.ok ? claimsOf(behind) : behind).slice(0, 500));
      // A resource an application here has is mapped to this server.
      const named = function (name, more) {
        return Object.assign({ resources: [place(name)],
          audiences: [w.ISSUER], permittedAudiences: [w.ISSUER] },
        more || {});
      };
      const toGateway = through('gateway', 'ledger', named('gateway'));
      note(toGateway.ok === true &&
        claimsOf(toGateway).scope === at('gateway', w.WRITE),
      '1. and so it is where the request names the gateway as its resource',
      JSON.stringify(toGateway.ok ? claimsOf(toGateway) : toGateway)
        .slice(0, 500));
      const bare = through('gateway', 'ledger', named('gateway',
        { scope: ALL.join(' ') }));
      note(bare.ok === true && claimsOf(bare).scope ===
        w.READ + ' ' + w.WRITE, '1. and where the scopes are asked for by ' +
        'name, with a name the realm classes only as reading',
        JSON.stringify(bare.ok ? claimsOf(bare) : bare).slice(0, 500));
      const direct = through('ledger', 'ledger');
      note(direct.ok === true && claimsOf(direct).scope ===
        at('ledger', w.READ) + ' ' + at('ledger', w.WRITE),
      '1. an agent that asks for the service itself is answered as before',
      JSON.stringify(direct.ok ? claimsOf(direct) : direct).slice(0, 500));
      const beside = through('gateway', 'ledger', { scope:
        [at('gateway', w.WRITE), at('ledger', w.WRITE)].join(' ') });
      note(beside.ok === true && claimsOf(beside).scope ===
        at('ledger', w.WRITE), '1. the service\'s own scope beside the ' +
        'gateway\'s: one approval is for the service alone',
      JSON.stringify(beside.ok ? claimsOf(beside) : beside).slice(0, 500));
      const both2 = { scope: [at('gateway', w.WRITE),
        at('gateway2', w.WRITE)].join(' ') };
      const chosen = through('gateway', 'ledger', named('gateway2', both2));
      note(chosen.ok === true && claimsOf(chosen).scope ===
        at('gateway2', w.WRITE), '1. of two gateways that lead there, the ' +
        'one the request names as its resource',
      JSON.stringify(chosen.ok ? claimsOf(chosen) : chosen).slice(0, 500));
      [['the scopes of two gateways that lead there, and no resource',
        through('gateway', 'ledger', both2)],
      ['a gateway whose application does not list the service',
        through('stranger', 'ledger')],
      ['a service that has no permission of that name',
        through('gateway', 'silent')],
      ['the service asked for, and the operation at the gateway',
        through('ledger', 'gateway')],
      ['another of the gateway\'s operations',
        through('gateway', 'ledger', { scope: at('gateway', PURGE) })],
      ['only the gateway\'s reading', through('gateway', 'ledger',
        { scope: at('gateway', w.READ) })],
      ['the gateway\'s scope with another application as the resource',
        through('gateway', 'ledger', named('stranger'))]
      ].forEach(function (one) {
        note(one[1].ok === false && one[1].code === 'STS-AGENT-0942' &&
          !one[1].response, '1. ' + one[0] + ': refused, not issued with ' +
          'no scope', JSON.stringify(one[1].ok ? claimsOf(one[1]) : one[1])
          .slice(0, 400));
      });
      config.setOverride('agents.neverOperations', [w.WRITE]);
      note(through('gateway', 'ledger').ok === false,
        '1. through a gateway too, one nobody may approve is refused');
      const never = issue(teller.client, [writes], every);
      note(never.ok === false && never.code === 'STS-AGENT-0942' &&
        !never.response,
      '1. and one nobody may approve is refused',
      JSON.stringify(never).slice(0, 300));
      config.clearOverride('agents.neverOperations');
      // The classes are the chain's, not the realm's alone (#3584): the
      // agent's own host classing an operation `read` carries its scope
      // beside the transaction's, and classing one more than `read` leaves
      // its scope out.
      const SECURITY = { standing: ['administrator',
        'security-administrator'], kind: 'person', name: 'agk-security',
      dn: 'uid=agk-security,o=test', keys: ['uid=agk-security,o=test'],
      door: 'admin-api' };
      const hostClasses = function (list) {
        w.must(w.hosts.update(SECURITY, teller.host,
          { operationClasses: list }), 'host classes');
      };
      hostClasses([PURGE + '=read']);
      const hostLax = claimsOf(issue(teller.client, [writes], every));
      note(hostLax.scope === [w.READ, w.WRITE, PURGE].join(' '),
        '1. an operation the agent\'s host classes read is carried with ' +
        'the transaction, though the realm says it needs an approval',
      JSON.stringify(hostLax.scope));
      hostClasses([w.READ + '=consequential']);
      const hostStrict = claimsOf(issue(teller.client, [writes], every));
      note(hostStrict.scope === w.WRITE,
        '1. and one it classes consequential is left out, though the ' +
        'realm says read', JSON.stringify(hostStrict.scope));
      hostClasses([]);
      config.clearOverride('agents.operationClasses');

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
      // The realm's policy refuses either without one (STS-AGENT-0353), as
      // an issuance on a delegation that asks for an approval, before the
      // grant's own refusal (STS-AGENT-0490) is reached.
      const payless = await w.ask(jag({ authorization_details: undefined }),
        mine);
      note(payless.ok === false && payless.code === 'STS-AGENT-0353',
        '2. an assertion that names no transaction, for paying, is refused',
        JSON.stringify(payless));
      const reader = w.agent('reader');
      w.delegate(w.alice, reader, { approval: 'ciba' });
      await w.refusedFor('2. an assertion that names no transaction, for ' +
        'reading on a delegation that asks for an approval,',
      'STS-AGENT-0353', issuer.sign({ sub: 'person-1', aud: w.ISSUER,
        client_id: reader.client, scope: w.READ }, { typ: w.outside.ID_JAG }),
      { clientId: reader.client, clientAuthenticated: true });
      note(approvals.waitingFor(alice).length === 0,
        '2. and nobody is asked', JSON.stringify(approvals.waitingFor(alice)));
      const clerk = w.agent('clerk');
      w.delegate(w.alice, clerk);
      const plainGot = await w.accepted('2. one that names no transaction, ' +
        'on a delegation that asks for none, is redeemed',
      issuer.sign({ sub: 'person-1', aud: w.ISSUER, client_id: clerk.client,
        scope: w.READ }, { typ: w.outside.ID_JAG }),
      { clientId: clerk.client, clientAuthenticated: true });
      note(plainGot && plainGot.authorization_details === undefined &&
        plainGot.asks === undefined, '2. and carries no transaction',
      JSON.stringify(plainGot));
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
      // Where the operation's class asks, and not the delegation: the token
      // has the approved operation's scope. Another operation's, which the
      // registration does not allow here, is not on it.
      config.setOverride('agents.operationClasses', [w.READ + '=read',
        w.WRITE + '=consequential', PURGE + '=consequential']);
      const classed = async function (id, scopes) {
        const assertion = function () {
          return jag({ client_id: teller.client, scope: scopes.join(' '),
            authorization_details: [tx({ transaction_id: id + w.stamp,
              actions: [w.WRITE] })] });
        };
        const who = { clientId: teller.client, clientAuthenticated: true,
                      scope: '' };
        const before = await w.ask(assertion(), who);
        const open = approvals.waitingFor(alice);
        if (open.length) {
          await approvals.answer(open[0].id, alice, true, {});
        }
        return { before: before, after: await w.ask(assertion(), who) };
      };
      const narrow = await classed('class-1-', [w.READ, w.WRITE]);
      note(narrow.before.error === 'authorization_pending' &&
        narrow.after.ok === true &&
        narrow.after.grant.scope === w.READ + ' ' + w.WRITE &&
        JSON.stringify(narrow.after.grant.operations) ===
          JSON.stringify([w.WRITE]),
      '2. a transaction its class asks about is approved, and the token has ' +
        'its scope', JSON.stringify(narrow).slice(0, 900));
      const wide = await classed('class-2-', [w.READ, w.WRITE, PURGE]);
      note(wide.after.ok === true &&
        wide.after.grant.scope === w.READ + ' ' + w.WRITE,
      '2. and not the scope of another operation the assertion names',
      JSON.stringify(wide).slice(0, 900));
      config.clearOverride('agents.operationClasses');
      // For the gateway, and the operation at the service behind it: the
      // person is asked, and the token is the gateway's, for that operation
      // alone.
      config.setOverride('agents.operationClasses', [w.READ + '=read',
        w.WRITE + '=consequential', PURGE + '=consequential']);
      const second = w.outside.issuer('https://login2.agk.test/' + w.stamp);
      w.must(w.federation.create({ fedId: FED + '-2',
        fedRole: 'service-provider', fedProtocol: 'oidc',
        fedPeer: second.issuer }), 'the second federation');
      w.federation.writeFederationLink('alice-' + w.stamp,
        w.load('federation/federation_links').linkValue(FED + '-2',
          second.issuer, 'person-1'), true);
      w.register({ name: 'Login2', profile: 'id-jag', issuer: second.issuer,
        jwks: JSON.stringify(second.jwks), federation: FED + '-2',
        scopes: ALL.map(function (one) {
          return at('gateway', one);
        }), audiences: [place('gateway')] });
      const viaGateway = function () {
        return w.ask(second.sign({ sub: 'person-1', aud: w.ISSUER,
          client_id: hop.client, scope: claimsOf(behind).scope,
          authorization_details: claimsOf(behind).authorization_details },
        { typ: w.outside.ID_JAG }), { clientId: hop.client,
          clientAuthenticated: true, scope: '',
          resources: [place('gateway')] });
      };
      const heldUp = await viaGateway();
      const forHop = approvals.waitingFor(alice);
      if (forHop.length === 1) {
        await approvals.answer(forHop[0].id, alice, true, {});
      }
      const passed = await viaGateway();
      note(heldUp.error === 'authorization_pending' &&
        forHop.length === 1 && passed.ok === true &&
        passed.grant.scope === at('gateway', w.WRITE) &&
        passed.grant.audience === place('gateway') &&
        JSON.stringify(passed.grant.operations) ===
          JSON.stringify([w.WRITE]),
      '2. for a gateway, the operation behind it is approved by the person, ' +
        'and the token is the gateway\'s, for that operation alone',
      JSON.stringify([heldUp, passed]).slice(0, 900));
      config.clearOverride('agents.operationClasses');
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

      // --- 3. The spend.
      // One transaction asked for and approved: the assertion that asked is
      // pending, and the person says yes.
      const approve = async function (id) {
        const one = tx({ transaction_id: id });
        const asking = await w.ask(jag({ authorization_details: [one] }),
          mine);
        const open = approvals.waitingFor(alice);
        const said = open.length === 1
          ? await approvals.answer(open[0].id, alice, true, {}) : null;
        note(asking.error === 'authorization_pending' && said &&
          said.ok === true, '3. fixture: ' + id + ' is approved',
        JSON.stringify(asking) + ' ' + JSON.stringify(open).slice(0, 200));
        return one;
      };
      const both = await approve('inv-both-' + w.stamp);
      const racing = await Promise.all([
        w.ask(jag({ authorization_details: [both] }), mine),
        w.ask(jag({ authorization_details: [both] }), mine)]);
      const won = racing.filter(function (one) {
        return one.ok === true;
      });
      note(won.length === 1 && racing.filter(function (one) {
        return one.ok === false && one.code === 'STS-AGENT-0495';
      }).length === 1, '3. two redemptions at once of one approval get ' +
        'one token, and the other is told it was spent',
      JSON.stringify(racing).slice(0, 600));
      const twice = await approve('inv-twice-' + w.stamp);
      const once = jag({ authorization_details: [twice] });
      await w.accepted('3. an approved assertion is redeemed', once, mine);
      await w.refusedFor('3. the same assertion presented again',
        'STS-AGENT-0618', once, mine);
      await w.refusedFor('3. another assertion for that transaction, once ' +
        'it was spent,', 'STS-AGENT-0495', jag({ authorization_details:
          [twice] }), mine);
      const held = await approve('inv-held-' + w.stamp);
      w.must(w.delegations.suspend(row), 'the delegation is suspended');
      const whileHeld = await w.ask(jag({ authorization_details: [held] }),
        mine);
      note(whileHeld.ok === false, '3. an approved transaction is not ' +
        'redeemed while the delegation is suspended',
      JSON.stringify(whileHeld));
      w.must(w.delegations.resume(row), 'the delegation is resumed');
      // Suspending ended the session the approval was given in.
      await w.refusedFor('3. and once it is resumed, that approval is not ' +
        'spent in another session', 'STS-AGENT-0491',
      jag({ authorization_details: [held] }), mine);
      const late = await approve('inv-late-' + w.stamp);
      const lifetime = Number(w.load('common/config')
        .value('agents.approvalLifetimeS'));
      const realNow = Date.now;
      Date.now = function () {
        return realNow() + (lifetime + 60) * 1000;
      };
      let expired = null;
      try {
        expired = await w.ask(jag({ authorization_details: [late] }), mine);
      } finally {
        Date.now = realNow;
      }
      note(expired && expired.ok === false &&
        expired.code === 'STS-AGENT-0494',
      '3. an approval that expired is not spent', JSON.stringify(expired));
    });
}

module.exports = {
  name: 'identity_assertion_transaction',
  describe: 'An identity assertion carries one transaction, which the ' +
    'person approves when it is redeemed (#3028)',
  run: kit.child(childMain, 'agk-jagtx', 20)
};
