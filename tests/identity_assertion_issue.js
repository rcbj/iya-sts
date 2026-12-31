// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: identity_assertion_issue.js
//
// ===========================================================================
// WHAT AN IDENTITY ASSERTION SAYS, AND WHO GETS ONE (#3513).
//
// ID-JAG -06 as this service issues it: the key it is bound to, the
// identifiers recorded for the server it is for, the sign-in it rests on, and
// the delegation an agent's client needs. And the JWT DPoP grant, which is
// how a bound assertion is presented.
//
// In process, for the module itself: each case is one question of
// `IdentityAssertionIssue.issue()`. Over HTTP it is
// `tests/protocol/sts_agent_idjag.js`.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  const kit = require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js');
  kit.inChild(async function (w) {
    const note = w.note;
    const helpers = w.load('common/helpers');
    const config = w.load('common/config');
    const applications = w.load('common/applications');
    const servers = w.load('oauth-oidc/authorization_servers');
    const Issue = w.load('oauth-oidc/identity_assertion_issue');
    const Grant = w.load('oauth-oidc/dpop_assertion_grant');
    const T = 'urn:ietf:params:oauth:token-type:';
    const RAS = 'https://as.records-' + w.stamp + '.example';
    const alice = 'alice-' + w.stamp;
    const aliceSub = helpers.subjectForName(alice);
    const X5T = 'B'.repeat(43);

    const client = function (name, fields) {
      const id = 'iai-' + name + '-' + w.stamp;
      w.must(applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'], fields: Object.assign({
          oauthClientId: [id] }, fields || {}) }), 'the client ' + name);
      return id;
    };
    const plain = client('plain');
    const pairwise = client('pairwise', { oauthSubjectType: 'pairwise',
      oauthRedirectUri: ['https://pairwise.example/cb'] });
    const party = client('party', { oauthSubjectType: 'pairwise',
      oauthRedirectUri: ['https://party.example/cb'] });

    const token = function (clientId, claims) {
      const now = Math.floor(Date.now() / 1000);
      return helpers.signJwt(Object.assign({ iss: w.ISSUER, sub: aliceSub,
        aud: clientId, iat: now, exp: now + 600, auth_time: now, acr: '1',
        amr: ['pwd'], jti: 'id-' + require('crypto').randomBytes(8)
          .toString('hex') }, claims || {}),
      { grant: 'test', client_id: clientId });
    };
    const ask = function (clientId, extra, claims) {
      return Issue.issue(Object.assign({ profileId: '', issuer: w.ISSUER,
        clientId: clientId, clientAuthenticated: true, audiences: [RAS],
        resources: [], scope: w.READ, details: null, dpopJkt: w.JKT,
        subjectToken: token(clientId, claims),
        subjectTokenType: T + 'id_token', permittedAudiences: [RAS],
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
    const said = function (made) {
      return made && made.ok === true ? JSON.parse(Buffer.from(
        made.response.access_token.split('.')[1], 'base64url')
        .toString('utf8')) : {};
    };
    const refused = function (what, code, error, made) {
      note(made && made.ok === false && made.code === code &&
        made.error === error && !made.response &&
        String(made.sentence).indexOf('STS-') < 0, what + ' is refused',
      'wanted ' + code + ', got ' + JSON.stringify(made).slice(0, 400));
    };
    const record = function (one) {
      return servers.setMember(servers.DEFAULT_ID,
        'identity_assertion_targets',
        one ? [Object.assign({ issuer: RAS }, one)] : null);
    };

    w.must(servers.create({ id: servers.DEFAULT_ID }),
      'the default server has a profile');

    // --- 1. The key.
    let got = said(ask(plain));
    note(got.cnf && got.cnf.jkt === w.JKT && Object.keys(got.cnf).length === 1,
      '1. a DPoP proof binds the assertion to its key', JSON.stringify(got));
    note(got.sub === aliceSub && got.client_id === plain && got.aud === RAS &&
      got.acr === '1' && !!got.auth_time && got.scope === w.READ,
    '1. and it says who, for whom, and how they signed in',
    JSON.stringify(got));
    got = said(ask(plain, { dpopJkt: '' }));
    note(got.sub === aliceSub && got.cnf === undefined,
      '1. with no key, development issues one that names none',
      JSON.stringify(got));
    got = said(ask(plain, { dpopJkt: '', x5t: X5T }));
    note(got.sub === aliceSub && got.cnf === undefined,
      '1. a certificate nobody asked for binds nothing', JSON.stringify(got));
    config.setOverride('oauth2.identityAssertionBinding', 'required');
    refused('1. with the binding required, a request with no key',
      'STS-AGENT-0940', 'invalid_dpop_proof', ask(plain, { dpopJkt: '' }));
    got = said(ask(plain, { dpopJkt: '', x5t: X5T }));
    note(got.cnf && got.cnf['x5t#S256'] === X5T && !got.cnf.jkt,
      '1. and there a certificate binds it', JSON.stringify(got));
    note(record({ binding: 'mtls' }).ok === true, 'fixture: mtls preferred');
    got = said(ask(plain, { x5t: X5T }));
    note(got.cnf && got.cnf['x5t#S256'] === X5T && !got.cnf.jkt,
      '1. of two keys the recorded one is named, never both',
      JSON.stringify(got));
    config.setOverride('oauth2.identityAssertionBinding', 'optional');
    note(said(ask(plain, { dpopJkt: '' })).sub === aliceSub,
      '1. optional turns the requirement off');
    config.clearOverride('oauth2.identityAssertionBinding');

    // --- 2. The identifiers recorded for the server.
    const bad = [[{ issuer: 'not a url' }], [{ issuer: RAS }, { issuer: RAS }],
      [{ issuer: RAS, email: 'yes' }], [{ issuer: RAS, colour: 'red' }],
      [{ issuer: RAS, binding: 'both' }], [{ issuer: RAS, maxAge: -1 }],
      [{ issuer: RAS, claims: ['userPassword'] }],
      [{ issuer: RAS, clients: [{ client: 'a' }] }], { issuer: RAS }];
    bad.forEach(function (value) {
      const out = servers.setMember(servers.DEFAULT_ID,
        'identity_assertion_targets', value);
      note(out.ok === false && w.load('common/error_codes').codeOf(out) ===
        'STS-ADMIN-1160', '2. ' + JSON.stringify(value).slice(0, 80) +
          ' is not stored', JSON.stringify(out).slice(0, 200));
    });
    const kept = record({ clients: [{ client: plain, clientId: 'there-7' }],
      tenant: 'here', audienceTenant: 'there', audienceSubject: 'mail',
      email: true, claims: ['givenName'], aliases: ['urn:example:records'],
      relyingParty: party });
    note(kept.ok === true && JSON.stringify(kept.profile)
      .indexOf('there-7') < 0, '2. a record is stored and not published',
    JSON.stringify(kept).slice(0, 300));
    got = said(ask(plain));
    const mail = alice + '@example.test';
    note(got.client_id === 'there-7' && got.tenant === 'here' &&
      got.aud_tenant === 'there' && got.aud_sub === mail &&
      got.email === mail && got.given_name === 'alice',
    '2. the assertion carries the identifiers recorded',
    JSON.stringify(got));
    const forParty = w.load('oauth-oidc/pairwise_subjects')
      .subjectFor(party, aliceSub);
    note(got.sub === forParty && got.sub !== aliceSub,
      '2. sub is the one that server is told at sign-in', got.sub);
    const signedIn = { sessionOf: function () {
      return { username: alice };
    } };
    got = said(ask(pairwise, signedIn, { sub: w.load(
      'oauth-oidc/pairwise_subjects').subjectFor(pairwise, aliceSub),
    sid: 's-1' }));
    note(got.sub === forParty, '2. and the same whichever client asks',
      JSON.stringify(got));
    got = said(ask(plain, { audiences: ['urn:example:records'] }));
    note(got.aud === RAS, '2. an alias in audience names the same server',
      JSON.stringify(got));
    record(null);
    refused('2. a pairwise client, where no sub is recorded for the server,',
      'STS-AGENT-0943', 'invalid_target', ask(pairwise, signedIn,
        { sub: 'opaque', sid: 's-1' }));
    got = said(ask(plain));
    note(got.email === undefined && got.aud_sub === undefined &&
      got.tenant === undefined, '2. nothing is stated that nobody recorded',
    JSON.stringify(got));

    // --- 3. Resources, and the sign-in.
    record({ resources: [w.AUDIENCE] });
    const defaulted = ask(plain);
    note(defaulted.ok === true ? said(defaulted).resource === w.AUDIENCE
      : defaulted.code === 'STS-AGENT-0905',
    '3. with none asked for, the recorded resources are the ones used',
    JSON.stringify(defaulted).slice(0, 300));
    record({ requireResource: true });
    refused('3. no resource, where one is required,', 'STS-AGENT-0949',
      'invalid_target', ask(plain));
    record({ maxAge: 60, acrValues: ['urn:example:strong'] });
    const old = ask(plain, {}, { auth_time: 1000 });
    refused('3. an old sign-in', 'STS-OAUTH-0504',
      'insufficient_user_authentication', old);
    note(old.extra && old.extra.max_age === 60 && old.extra.acr_values ===
      'urn:example:strong', '3. and the client is told what to ask for',
    JSON.stringify(old));
    record(null);

    // --- 3b. The error each refusal is answered with (#3682): the draft's
    // section 4.3.3 for the audience, and RFC 8693 section 2.2.2 for a
    // subject_token refused for any reason. The codes are unchanged.
    refused('3b. no audience', 'STS-AGENT-0901', 'invalid_request',
      ask(plain, { audiences: [] }));
    refused('3b. two audiences', 'STS-AGENT-0901', 'invalid_request',
      ask(plain, { audiences: [RAS, 'https://another-' + w.stamp +
        '.example'] }));
    refused('3b. the same audience twice, which is two values',
      'STS-AGENT-0901', 'invalid_request',
      ask(plain, { audiences: [RAS, RAS] }));
    refused('3b. a list in one audience value', 'STS-AGENT-0906',
      'invalid_request', ask(plain, { audiences: [RAS + ',' + RAS] }));
    refused('3b. an audience the client may not use stays', 'STS-AGENT-0908',
      'invalid_target', ask(plain, { audiences: ['https://not-listed-' +
        w.stamp + '.example'] }));
    refused('3b. a refresh token this server did not issue',
      'STS-OAUTH-0213', 'invalid_request', ask(plain, {
        subjectToken: 'not-a-refresh-token',
        subjectTokenType: T + 'refresh_token' }));
    refused('3b. an ID Token whose sign-on session has ended',
      'STS-OAUTH-0568', 'invalid_request', ask(plain, {
        sessionLive: function () {
          return false;
        } }, { sid: 'ended-' + w.stamp }));

    // --- 4. An agent's client.
    const desk = w.agent('desk');
    refused('4. an agent nobody delegated to', 'STS-AGENT-0941',
      'access_denied', ask(desk.client));
    const row = w.delegate(w.alice, desk);
    const made = ask(desk.client, { scope: w.READ + ' ' + w.WRITE });
    note(said(made).scope === w.READ && made.response.scope === w.READ,
      '4. a delegation narrows the scopes, and the response says so',
      JSON.stringify(made).slice(0, 300));
    refused('4. a scope the delegation does not hold', 'STS-AGENT-0942',
      'access_denied', ask(desk.client, { scope: w.WRITE }));
    w.must(w.delegations.suspend(row), 'the delegation is suspended');
    refused('4. an agent whose delegation is suspended', 'STS-AGENT-0941',
      'access_denied', ask(desk.client));
    w.must(w.delegations.resume(row), 'the delegation is resumed');
    note(ask(desk.client).ok === true, '4. and not once it is resumed');
    w.must(w.agents.act('suspend', { id: desk.id, reason: 'test' }, 'agk'),
      'the agent is suspended');
    note(ask(desk.client).ok === false, '4. a suspended agent gets none');
    w.revive(desk, row);
    // What removing an agent over SCIM does (`sts_agent_scim_resource.js`).
    const leaver = w.agent('leaver');
    w.delegate(w.alice, leaver);
    note(ask(leaver.client).ok === true, '4. fixture: another agent');
    w.must(w.agents.act('terminate', { id: leaver.id, reason: 'test' },
      'agk'), 'the agent is terminated');
    note(ask(leaver.client).ok === false, '4. a removed agent gets none');
    let asked = null;
    ask(plain, { mayIssue: function (facts) {
      asked = facts;
    } });
    note(asked && asked.username === alice && asked.clientId === plain &&
      asked.scope === w.READ, '4. the issuance policy is asked about the ' +
        'person and the client', JSON.stringify(asked));
    let threw = false;
    try {
      ask(plain, { mayIssue: function () {
        throw new Error('refused');
      } });
    } catch (e) {
      threw = e.message === 'refused';
    }
    note(threw, '4. and its refusal is not swallowed');

    // --- 5. The JWT DPoP grant.
    const BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
    const bound = ask(plain).response.access_token;
    const free = ask(plain, { dpopJkt: '' }).response.access_token;
    const grant = function (type, assertion, jkt) {
      const out = Grant.refusal(type, assertion, jkt);
      return out ? out.code + ' ' + out.error : '';
    };
    [[Grant.GRANT_TYPE, bound, w.JKT, ''],
     [Grant.GRANT_TYPE, bound, '', 'STS-AGENT-0945 invalid_dpop_proof'],
     [Grant.GRANT_TYPE, bound, X5T, 'STS-AGENT-0946 invalid_grant'],
     [Grant.GRANT_TYPE, free, w.JKT, 'STS-AGENT-0946 invalid_grant'],
     [BEARER, bound, w.JKT, 'STS-AGENT-0947 invalid_grant'],
     [BEARER, free, w.JKT, ''], [BEARER, 'nonsense', '', '']
    ].forEach(function (one, i) {
      const out = grant(one[0], one[1], one[2]);
      note(out === one[3], '5. case ' + (i + 1) + ' of the grant and the ' +
        'key: ' + (one[3] || 'goes on'), 'got ' + out);
    });

    const mark = function (typ) {
      return Buffer.from(JSON.stringify({ typ: typ })).toString('base64url') +
        '.' + bound.split('.').slice(1).join('.');
    };
    note(grant(BEARER, mark('oauth-wag+jwt'), w.JKT) === '' &&
      grant(BEARER, mark('JWT'), w.JKT).indexOf('STS-AGENT-0947') === 0,
    '5. a platform\'s workload grant is the one bound grant that jwt-bearer ' +
      'takes');

    // --- 5b. RFC 10092's grant, from an access token.
    const held = function (claims) {
      const now = Math.floor(Date.now() / 1000);
      return helpers.signJwt(Object.assign({ iss: w.ISSUER, sub: aliceSub,
        username: alice, typ: 'Bearer', client_id: 'somebody-else',
        aud: [plain], scope: w.READ, iat: now, exp: now + 600,
        jti: 't-' + require('crypto').randomBytes(8).toString('hex') },
      claims || {}), { grant: 'test', client_id: plain });
    };
    const chain = function (claims, extra) {
      return ask(plain, Object.assign({ grantKind: 'jwt',
        subjectToken: held(claims), subjectTokenType: T + 'access_token',
        tokenKind: function (raw, read) {
          return read.typ === 'Bearer' ? 'access_token' : 'jwt';
        },
        // A Resource Authorization Server's trust is not this grant's.
        serverOf: function () {
          return { trusts: false };
        } }, extra || {}));
    };
    const link = chain();
    note(link.ok === true && link.response.issued_token_type === T + 'jwt' &&
      said(link).aud === RAS && said(link).scope === w.READ,
    '5b. an access token sent to the client is exchanged for one',
    JSON.stringify(link).slice(0, 300));
    const listed = said(link).sts_origin_clients || [];
    note(listed.length === 1 && listed[0].client_id === 'somebody-else' &&
      listed[0].at > 0, '5b. which ends with the client it was sent by ' +
      '(#3426)', JSON.stringify(listed));
    const own5b = chain({ client_id: plain, aud: ['x'] });
    note(own5b.ok === true && said(own5b).sts_origin_clients === undefined,
      '5b. and its own access token brings nobody else',
      JSON.stringify(own5b).slice(0, 300));
    note(JSON.parse(Buffer.from(link.response.access_token.split('.')[0],
      'base64url')).typ === 'authorization-grant+jwt',
    '5b. with a type of its own');
    refused('5b. a scope the token lacks', 'STS-AGENT-1003', 'invalid_scope',
      chain({}, { scope: w.READ + ' ' + w.WRITE }));
    [['another client\'s token', { aud: ['another'] }],
     ['another issuer\'s', { iss: 'https://another.example' }],
     ['one that is no access token', { typ: 'Refresh' }],
     ['one about nobody', { username: '', sub: 'urn:sts:client:x' }],
     ['one bound to a key nobody proved', { client_id: plain,
       cnf: { jkt: X5T } }],
     ['one whose delegation has gone', { relationshipId: 'none' }],
     ['one of a session that is over', { sid: 'over' },
       { sessionLive: function () {
         return false;
       } }]].forEach(function (one) {
      refused('5b. ' + one[0], 'STS-AGENT-1002', 'invalid_request',
        chain(one[1], one[2]));
    });
    refused('5b. nor is one issued for one transaction', 'STS-AGENT-1005',
      'invalid_request', chain({ authorization_details: [{
        type: 'agent_transaction', transaction_id: 't1', actions: ['pay'],
        identifier: 'https://payroll.example/' }] }));
    note(chain({ authorization_details: [{ type: 'other' }] }).ok === true,
      '5b. a detail of another type changes nothing');
    note(chain({ client_id: plain, cnf: { jkt: w.JKT } }).ok === true,
      '5b. and one bound to the key it proved is good');
    refused('5b. nor is an access token the subject of an ID-JAG',
      'STS-AGENT-0902', 'invalid_request',
      chain({}, { grantKind: 'id-jag' }));

    // --- 6. The actor profile.
    const Actor = w.load('oauth-oidc/actor_profile');
    const me = { iss: w.ISSUER, sub: desk.client };
    got = said(ask(desk.client, { actor: { actor: me } }));
    note(got.act === undefined && got.sub_profile === undefined &&
      Actor.metadata(true).entity_profiles_supported === undefined,
    '6. off, nothing about an actor is said', JSON.stringify(got));
    note(JSON.stringify(Actor.introspected({ act: me })) === '{}',
      '6. nor does introspection say that a chain is whole');
    config.setOverride('oauth2.actorProfile', '00');
    const told = Actor.metadata(true).actor_profile_token_exchange;
    const bare = Actor.metadata(false).actor_profile_token_exchange;
    note(told.requested_token_types_supported.join() ===
        [T + 'id-jag', T + 'txn_token'].join() &&
      bare.requested_token_types_supported.join() === T + 'txn_token' &&
      bare.actor_token_types_supported === undefined,
    '6. the metadata lists what names its actors', JSON.stringify(told));
    note(JSON.stringify([{ act: me, sub_profile: 'user' }, {},
      { act: { sub: 'x' } }].map(Actor.introspected)) ===
      '[{"sub_profile":"user","chain_complete":true},{},{}]',
    '6. introspection says that a conforming chain is whole');
    note(Actor.subjectClass({ sub_profile: 'user x-new' }).value ===
        'user x-new' && Actor.subjectClass({}).value === undefined &&
      Actor.subjectClass({ sub_profile: ['user'] }).problem.code ===
        'STS-AGENT-0951',
    '6. a subject\'s class is kept as said, or refused where it is none');
    const own = {
      actorTokenType: T + 'jwt', clientId: desk.client, issuer: w.ISSUER,
      audiences: [w.ISSUER], clientAssertion: '', dpopJkt: w.JKT, x5t: '',
      verifyAssertion: async function () {
        return true;
      },
      tokenProblem: function () {
        return null;
      } };
    const signed = function (claims) {
      const now = Math.floor(Date.now() / 1000);
      return helpers.signJwt(Object.assign({ iss: desk.client,
        sub: desk.client, aud: w.ISSUER, iat: now, exp: now + 60,
        jti: 'a-' + require('crypto').randomBytes(8).toString('hex') },
      claims || {}), { grant: 'test', client_id: desk.client });
    };
    const actor = async function (claims, extra) {
      return Actor.credential(Object.assign({}, own,
        { actorToken: signed(claims) }, extra || {}));
    };
    const good = await actor();
    note(good.actor && good.actor.iss === w.ISSUER &&
      good.actor.sub === desk.client && good.actor.sub_profile === 'ai_agent',
    '6. a client assertion names the agent', JSON.stringify(good));
    got = said(ask(desk.client, { actor: good }));
    note(got.act && got.act.sub === desk.client && got.act.act === undefined &&
      got.sub === aliceSub && got.sub_profile === 'user' &&
      got.client_profile === 'ai_agent',
    '6. and the assertion says it acts for the person', JSON.stringify(got));
    note(said(ask(desk.client)).act === undefined,
      '6. with no actor_token nobody is named, whoever the client is');
    const bearer = { typ: 'Bearer', iss: w.ISSUER, client_id: desk.client };
    const access = { actorTokenType: T + 'access_token' };
    note(!!(await actor(bearer, access)).actor,
      '6. the client\'s own access token names it too');
    // The clients the actor's token descends from (#3426), with those of the
    // subject_token, and refused where they are too many for one token.
    const descends = function (name) {
      return { sts_origin_clients: [{ client_id: name, at: 5 }] };
    };
    const sourced = await actor(Object.assign({}, bearer,
      descends('of-the-actor')), access);
    const both = ask(desk.client, { actor: sourced },
                     descends('of-the-subject'));
    note(both.ok === true && said(both).sts_origin_clients
      .map((one) => one.client_id).sort().join() ===
        'of-the-actor,of-the-subject',
    '6. the assertion descends from what both tokens do',
    JSON.stringify(both).slice(0, 300));
    const crowd = { sts_origin_clients: [] };
    for (let i = 0; i < 16; i += 1) {
      crowd.sts_origin_clients.push({ client_id: 'crowd-' + i, at: 5 });
    }
    refused('6. one that would descend from too many clients',
      'STS-OAUTH-1063', 'invalid_request',
      ask(desk.client, { actor: sourced }, crowd));
    const wrong = [
      ['a delegated token', { act: me }, {}, 'STS-AGENT-0950'],
      ['an assertion that does not verify', {}, {
        verifyAssertion: async function () {
          return false;
        } }, 'STS-AGENT-0950'],
      ['another client\'s assertion', { iss: plain, sub: plain }, {},
        'STS-AGENT-0950'],
      ['an access token declared a jwt', bearer, {}, 'STS-AGENT-0950'],
      ['an access token about a person', Object.assign({}, bearer,
        { sub: aliceSub }), access, 'STS-AGENT-0950'],
      ['an access token bound to another key', Object.assign({}, bearer,
        { cnf: { jkt: X5T } }), access, 'STS-AGENT-0950'],
      ['an unknown type', {}, { actorTokenType: T + 'saml2' },
        'STS-AGENT-0950'],
      ['a client that is no agent\'s', { iss: plain, sub: plain },
        { clientId: plain }, 'STS-AGENT-0952']];
    for (const one of wrong) {
      const out = await actor(one[1], one[2]);
      note(out.problem && out.problem.code === one[3] && !out.actor &&
        out.problem.error === (one[3] === 'STS-AGENT-0952'
          ? 'actor_unauthorized' : 'invalid_request'),
      '6. ' + one[0] + ' is no actor', JSON.stringify(out));
    }
    // A client's own access token ends with its application (#3426).
    w.load('tests/tools/ended_check');
    const left = client('left');
    const theirs = signed({ typ: 'Bearer', iss: w.ISSUER, client_id: left,
                            sub: left });
    const acted = function () {
      return actor({}, Object.assign({ clientId: left,
        actorToken: theirs }, access));
    };
    const chainFrom = token(left);
    note(((await acted()).problem || {}).code === 'STS-AGENT-0952' &&
      ask(left, { subjectToken: chainFrom }).ok === true,
    '6. fixture: a client\'s own tokens are read');
    w.must(applications.deleteApplication(left), 'the client is deleted');
    note(((await acted()).problem || {}).code === 'STS-AGENT-0950',
      '6. and once its application is deleted, its access token is no actor');
    refused('6. nor is its ID Token a subject', 'STS-OAUTH-1060',
      'invalid_request', ask(left, { subjectToken: chainFrom }));
    refused('6. a request whose actor is refused', 'STS-AGENT-0950',
      'invalid_request', ask(desk.client, { actor: await actor({ act: me }) }));
    const before = { iss: 'https://elsewhere.example', sub: 'first',
                     note: 'kept' };
    const nested = Actor.chained(me, before);
    note(nested.act.sub === me.sub && JSON.stringify(nested.act.act) ===
      JSON.stringify(before), '6. a new actor goes outside the chain, which ' +
        'is kept as it was', JSON.stringify(nested));
    note(Actor.chained(me, nested.act).act === nested.act &&
      Actor.chained(null, before).act === before &&
      Actor.chained(null, undefined).act === undefined,
    '6. the actor already outermost, and no actor, leave the chain alone');
    config.setOverride('oauth2.actorChainDepth', 2);
    const third = { iss: w.ISSUER, sub: 'third' };
    note((Actor.chained(third, nested.act).problem || {}).code ===
      'STS-AGENT-0951', '6. a chain past the limit is refused, not cut');
    config.clearOverride('oauth2.actorChainDepth');
    [{ sub: 'x' }, { iss: 'y' }, 'x', null, [],
     { iss: 'y', sub: 'x', act: { sub: 'z' } },
     { iss: 'y', sub: 'x', client_profile: 'ai_agent' },
     { iss: 'y', sub: 'x', sub_profile: ['ai_agent'] }].forEach(
      function (one) {
        note(!!Actor.chainProblem(one), '6. ' + JSON.stringify(one) +
          ' is no chain');
      });
    note(Actor.preAuthorized({ issuer: w.ISSUER, clientId: desk.client,
      agentId: desk.id }, { iss: w.ISSUER, may_act: { sub: desk.client } })
      .sub === desk.client && Actor.preAuthorized({ issuer: w.ISSUER,
      clientId: desk.client, agentId: desk.id }, { iss: w.ISSUER,
      may_act: { iss: 'https://elsewhere.example', sub: desk.client } }) ===
      null, '6. may_act names the client only by its issuer and its id');
    config.clearOverride('oauth2.actorProfile');
  });
}

module.exports = {
  name: 'identity_assertion_issue',
  describe: 'An identity assertion is bound to a key, names the person as ' +
    'its reader knows them, and needs an agent\'s delegation (#3513)',
  run: kit.child(childMain, 'agk-iai', 75)
};
