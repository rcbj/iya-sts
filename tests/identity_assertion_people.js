// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: identity_assertion_people.js
//
// ===========================================================================
// WHAT A RESOURCE AUTHORIZATION SERVER TAKES ONE ISSUER'S WORD FOR (#3513).
// `AgentPlatformGrant.redeem()` in process, with `trusted_issuers.ts`'s rows.
//
// 1. Which rows can be stored, and that one with nothing extra says no more
//    than the issuer and the relationship.
// 2. The person by a SAML name, and by this server's own identifier, only
//    where the row says so, never over a link and never where they disagree.
// 3. A person is created only where the row and the relationship both do.
// 4. An ordinary client, where the row takes one.
// 5. The actor profile: a chain only from an issuer that may assert one, and
//    the chain on the token is the assertion's.
//
// The example is a records service, not the ticket's.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js').inChild(
    async function (w) {
      const note = w.note;
      const issuer = w.outside.issuer('https://login.agk.test/' + w.stamp);
      const desk = w.agent('desk');
      const links = w.load('federation/federation_links');
      const Trusted = w.load('oauth-oidc/trusted_issuers');
      const config = w.load('common/config');
      const helpers = w.load('common/helpers');
      const SAML = 'https://login.agk.test/saml/' + w.stamp;
      const FED = 'iap-oidc-' + w.stamp;
      const FEDSAML = 'iap-saml-' + w.stamp;
      const alice = 'alice-' + w.stamp;
      w.must(w.federation.create({ fedId: FED, fedRole: 'service-provider',
        fedProtocol: 'oidc', fedPeer: issuer.issuer }), 'the federation');
      w.must(w.federation.create({ fedId: FEDSAML,
        fedRole: 'service-provider', fedProtocol: 'saml2', fedPeer: SAML }),
      'the SAML federation');
      w.register({ name: 'Login', profile: 'id-jag', issuer: issuer.issuer,
        jwks: JSON.stringify(issuer.jwks), federation: FED });
      const plain = 'iap-plain-' + w.stamp;
      w.must(w.load('common/applications').createApplication({
        identifier: plain, protocols: ['oauth2'],
        fields: { oauthClientId: [plain] } }), 'an ordinary client');
      w.delegate(w.alice, desk);
      const link = function (name, fed, from, subject) {
        return w.federation.writeFederationLink(name + '-' + w.stamp,
          links.linkValue(fed, from, subject), true);
      };
      const as = function (extra, client) {
        return { clientId: client || desk.client, clientAuthenticated: true,
          resourceAs: { issuers: [Object.assign({ issuer: issuer.issuer,
            federation: FED }, extra || {})] } };
      };
      const jag = function (claims) {
        return issuer.sign(Object.assign({ sub: 'p-1', aud: w.ISSUER,
          client_id: desk.client }, claims || {}),
        { typ: w.outside.ID_JAG });
      };

      // --- 1. The rows.
      const text = function (value) {
        return typeof value === 'string' && value ? value : null;
      };
      const base = { issuer: 'https://a.example', federation: 'f' };
      const full = Object.assign({}, base, { actors: 'chained',
        clients: 'any', audienceSubject: 'mail', provision: true,
        saml: { issuer: 'urn:a', federation: 'g' } });
      note(JSON.stringify(Trusted.stored(full, text)) !== 'null' &&
        Object.keys(full).every(function (key) {
          return JSON.stringify(Trusted.stored(full, text)[key]) ===
            JSON.stringify(full[key]);
        }), '1. a full row is stored as written');
      note(JSON.stringify(Trusted.stored(Object.assign({}, base, {
        actors: 'direct', clients: 'agents', provision: false }), text)) ===
        JSON.stringify(base), '1. a row of defaults says only the issuer');
      [null, 'x', [], { issuer: 'https://a.example' }, { federation: 'f' },
       Object.assign({}, base, { colour: 'red' }),
       Object.assign({}, base, { actors: 'all' }),
       Object.assign({}, base, { clients: true }),
       Object.assign({}, base, { audienceSubject: 'cn' }),
       Object.assign({}, base, { provision: 'yes' }),
       Object.assign({}, base, { saml: { issuer: 'urn:a' } }),
       Object.assign({}, base, { saml: { issuer: 'urn:a', federation: 'g',
         more: 1 } })].forEach(function (row) {
        note(Trusted.stored(row, text) === null, '1. ' + JSON.stringify(row) +
          ' is not stored');
      });

      // --- 2. The person.
      link('alice', FEDSAML, SAML, 'name-1');
      const saml = { saml: { issuer: SAML, federation: FEDSAML } };
      const named = { sub_id: { format: 'saml-nameid', issuer: SAML,
        nameid: 'name-1' } };
      const isAlice = async function (what, claims, extra) {
        const got = await w.accepted('2. ' + what, jag(claims), as(extra));
        note(got && got.user.username === alice, '2. ' + what +
          ' is that person\'s', JSON.stringify(got && got.user));
      };
      const nobody = async function (what, claims, extra) {
        await w.refusedFor('2. ' + what, 'STS-AGENT-0622', jag(claims),
          as(extra));
      };
      await nobody('a SAML name the row does not take', named);
      await isAlice('a linked SAML name', named, saml);
      await nobody('a SAML name of another issuer', { sub_id: Object.assign(
        {}, named.sub_id, { issuer: 'https://other.example' }) }, saml);
      await nobody('a transient SAML name', { sub_id: Object.assign({},
        named.sub_id, { nameid_format:
          'urn:oasis:names:tc:SAML:2.0:nameid-format:transient' }) }, saml);
      await nobody('a subject identifier of another format', { sub_id: {
        format: 'email', email: alice + '@example.test' } }, saml);
      const sub = helpers.subjectForName(alice);
      await nobody('aud_sub the row does not take', { aud_sub: sub });
      await isAlice('aud_sub as this server\'s sub', { aud_sub: sub },
        { audienceSubject: 'sub' });
      await isAlice('aud_sub as the username', { aud_sub: alice },
        { audienceSubject: 'username' });
      await isAlice('aud_sub as the address', { aud_sub: alice +
        '@example.test' }, { audienceSubject: 'mail' });
      await nobody('a username where the row says sub', { aud_sub: alice },
        { audienceSubject: 'sub' });
      await nobody('an address where the row says username', { aud_sub:
        alice + '@example.test' }, { audienceSubject: 'username' });
      await nobody('a DN where the row says username', { aud_sub: w.alice },
        { audienceSubject: 'username' });
      await nobody('two identifiers of two people', Object.assign({
        aud_sub: 'bob-' + w.stamp }, named), Object.assign({
        audienceSubject: 'username' }, saml));
      await nobody('an address beside no identifier', {
        email: alice + '@example.test' }, { audienceSubject: 'mail' });
      link('alice', FED, issuer.issuer, 'p-linked');
      const linked = await w.accepted('2. a linked sub', jag({
        sub: 'p-linked', aud_sub: 'bob-' + w.stamp }),
      as({ audienceSubject: 'username' }));
      note(linked && linked.user.username === alice,
        '2. a link is what decides, whatever aud_sub says');

      // --- 4. An ordinary client. Before 3, which needs one: a person who
      // was just created has delegated to nobody.
      const any = { clients: 'any' };
      const mine = { sub: 'p-linked', client_id: plain };
      await w.refusedFor('4. an ordinary client the row does not take',
        'STS-AGENT-0627', jag(mine), as({}, plain));
      const got = await w.accepted('4. one it takes', jag(mine),
        as(any, plain));
      note(got && got.user.username === alice && !got.sts_agent &&
        got.withRefresh === false && got.scope === w.READ && !got.act &&
        got.asserted_by && got.asserted_by.iss === issuer.issuer &&
        got.asserted_by.sub === 'p-linked',
      '4. gets the person\'s token, no agent\'s, with no refresh token',
      JSON.stringify(got));
      const narrow = await w.accepted('4. an assertion\'s scope limits it',
        jag(Object.assign({ scope: w.READ }, mine)),
        Object.assign(as(any, plain), { scope: w.READ + ' ' + w.WRITE }));
      note(narrow && narrow.scope === w.READ, '4. to what it says',
        JSON.stringify(narrow && narrow.scope));
      await w.refusedFor('4. a scope the assertion does not have',
        'STS-AGENT-0953', jag(Object.assign({ scope: w.READ }, mine)),
        Object.assign(as(any, plain), { scope: w.WRITE }));
      await w.refusedFor('4. a resource the assertion does not have',
        'STS-AGENT-0953', jag(Object.assign({ resource: w.AUDIENCE }, mine)),
        Object.assign(as(any, plain), {
          resources: ['https://elsewhere.example'] }));
      const denied = as(any, plain);
      denied.resourceAs.policy = { deny: true };
      await w.refusedFor('4. one this server\'s policy denies',
        'STS-AGENT-0904', jag(mine), denied);
      await w.refusedFor('4. an assertion that names an actor, with the ' +
        'profile off,', 'STS-AGENT-0623', jag(Object.assign({
          act: { sub: plain } }, mine)), as(any, plain));

      // An assertion this realm issued itself, at another of its named
      // authorization servers: what an ordinary client is issued from it ends
      // with every client it descends from (#3426).
      const OWN = w.ISSUER + '/other';
      const FEDOWN = 'iap-own-' + w.stamp;
      const crypto = w.load('common/crypto');
      w.load('tests/tools/ended_check');
      w.must(w.federation.create({ fedId: FEDOWN,
        fedRole: 'service-provider', fedProtocol: 'oidc',
        fedPeer: OWN }), 'the federation with itself');
      link('alice', FEDOWN, OWN, 'own-1');
      const source = 'iap-source-' + w.stamp;
      w.must(w.load('common/applications').createApplication({
        identifier: source, protocols: ['oauth2'],
        fields: { oauthClientId: [source] } }), 'the source');
      const issuedAt = Date.now();
      const nowS = Math.floor(issuedAt / 1000);
      const mint = function () {
        return helpers.signJwt({ iss: OWN, aud: w.ISSUER, sub: 'own-1',
          client_id: plain, iat: nowS, exp: nowS + 300,
          jti: 'own-' + crypto.randomUuid(),
          sts_origin_clients: [{ client_id: source, at: issuedAt }] },
        undefined, { header: { typ: w.outside.ID_JAG } });
      };
      const { alg, kid } = helpers.peekJoseHeader(mint());
      w.register({ name: 'Itself', profile: 'id-jag', issuer: OWN,
        jwks: JSON.stringify({ keys: [Object.assign({},
          helpers.ownPublicJwkFor(alg).publicJwk, { kid: kid })] }),
        federation: FEDOWN });
      const asOwn = function () {
        return { clientId: plain, clientAuthenticated: true,
          resourceAs: { issuers: [{ issuer: OWN, federation: FEDOWN,
                                    clients: 'any' }] } };
      };
      const ownGrant = await w.accepted('4. this realm\'s own assertion',
        mint(), asOwn());
      const descends = ownGrant && ownGrant.origin_sources
        ? w.load('oauth-oidc/token_origins').from(ownGrant.origin_sources,
          w.load('common/admin_stats')) : [];
      note(descends.some((one) => one.client_id === source &&
                                  one.at === issuedAt) &&
        descends.some((one) => one.client_id === plain),
      '4. hands on its client and what it descends from',
      JSON.stringify(descends));
      note(got && got.origin_sources === undefined,
        '4. and another issuer\'s assertion hands on nothing');
      w.must(w.load('common/applications').deleteApplication(source),
        'the source is deleted');
      await w.refusedFor('4. one that descends from a deleted client',
        'STS-OAUTH-1060', mint(), asOwn());

      // --- 3. A person nobody here is.
      const newcomer = { sub: 'new-1', client_id: plain, email:
        'new-1@example.test', name: 'New One', given_name: 'New',
      family_name: 'One' };
      await w.refusedFor('3. a newcomer where the row creates nobody',
        'STS-AGENT-0622', jag(newcomer), as(any, plain));
      const both = Object.assign({ provision: true }, any);
      w.must(w.federation.update(FED, { field: 'fedAutocreateUsers',
        value: 'FALSE' }),
        'the relationship creates nobody');
      await w.refusedFor('3. a newcomer where the relationship creates ' +
        'nobody', 'STS-AGENT-0622', jag(newcomer), as(both, plain));
      w.must(w.federation.update(FED, { field: 'fedAutocreateUsers',
        value: 'TRUE' }), 'it creates people');
      w.must(w.federation.update(FED, { field: 'fedSubjectPolicy',
        value: 'jit-namespaced' }), 'under a name of their own');
      const made = await w.accepted('3. where both do, one is created',
        jag(newcomer), as(both, plain));
      const again = await w.accepted('3. and found the next time',
        jag(newcomer), as(any, plain));
      note(made && again && made.user.sub === again.user.sub &&
        made.user.username !== alice, '3. as the same person',
      JSON.stringify([made && made.user, again && again.user]));

      // --- 5. The actor profile.
      config.setOverride('oauth2.actorProfile', '00');
      const me = { iss: issuer.issuer, sub: desk.client,
                   sub_profile: 'ai_agent' };
      const acted = await w.accepted('5. an actor by issuer and client',
        jag({ sub: 'p-linked', act: me }), as());
      note(acted && JSON.stringify(acted.act) === JSON.stringify(me) &&
        acted.sts_agent === desk.urn, '5. is on the token as it was stated',
      JSON.stringify(acted && acted.act));
      const chain = Object.assign({}, me, { act: {
        iss: 'https://first.example', sub: 'first', note: 'kept' } });
      await w.refusedFor('5. a chain where the row takes none',
        'STS-AGENT-0623', jag({ sub: 'p-linked', act: chain }), as());
      const kept = await w.accepted('5. and one where it does', jag({
        sub: 'p-linked', act: chain }), as({ actors: 'chained' }));
      note(kept && JSON.stringify(kept.act) === JSON.stringify(chain),
        '5. is carried whole', JSON.stringify(kept && kept.act));
      await w.refusedFor('5. an actor with no issuer', 'STS-AGENT-0951',
        jag({ sub: 'p-linked', act: { sub: desk.client } }), as());
      await w.refusedFor('5. an actor that is the issuer itself',
        'STS-AGENT-0623', jag({ sub: 'p-linked', act: { iss: issuer.issuer,
          sub: issuer.issuer } }), as());
      config.setOverride('oauth2.actorChainDepth', 1);
      await w.refusedFor('5. a chain past the limit', 'STS-AGENT-0951',
        jag({ sub: 'p-linked', act: chain }), as({ actors: 'chained' }));
      config.clearOverride('oauth2.actorChainDepth');
      config.clearOverride('oauth2.actorProfile');
      const off = await w.accepted('5. with the profile off', jag({
        sub: 'p-linked', act: me }), as());
      note(off && off.act && off.act.sub !== desk.client,
        '5. the token names the agent as this server knows it',
        JSON.stringify(off && off.act));
    });
}

module.exports = {
  name: 'identity_assertion_people',
  describe: 'What a Resource Authorization Server takes one issuer\'s word ' +
    'for: the person, the client and the actor (#3513)',
  run: kit.child(childMain, 'agk-iap', 70)
};
