// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: identity_assertion_grant.js
//
// ===========================================================================
// AN IDENTITY ASSERTION AUTHORIZATION GRANT: WHICH ONE IS VALID, AND WHOM IT
// IS ABOUT (#3028, section 20). `AgentPlatformGrant.redeem()` in process.
//
// 1. The person is the one linked to the issuer and the subject, never one
//    found by a name or an address the assertion states.
// 2. It is good for the client it was issued to and no other.
// 3. Its `act` may only name the agent whose client presents it.
// 4. The key it is bound to has to be proven, and it is good once.
// 5. The checks both kinds share: `workload_grant.js` has each of them.
// 6. The person's delegation, the agent and the policy each decide.
// 7. A Resource Authorization Server resolves the person on the federation
//    relationship it configured, and applies its own policy after the realm
//    has permitted the grant. The registration's link is not that person.
//    Protected resource metadata is published only for a resource that
//    server was configured with.
//
// The example is a records service, not the ticket's.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js').inChild(
    async function (w) {
      const note = w.note;
      const HttpStatus = require(process.env.AGK_ROOT +
        '/common/http_status');
      const issuer = w.outside.issuer('https://login.agk.test/' + w.stamp);
      const desk = w.agent('desk');
      const other = w.agent('other');
      const FED = 'agk-fed-' + w.stamp;
      w.must(w.federation.create({ fedId: FED, fedRole: 'service-provider',
        fedProtocol: 'oidc', fedPeer: issuer.issuer }), 'the federation');
      const link = function (name, subject, add, from) {
        return w.federation.writeFederationLink(name + '-' + w.stamp,
          w.load('federation/federation_links').linkValue(FED,
            from || issuer.issuer, subject), add);
      };
      const mine = { clientId: desk.client, clientAuthenticated: true };
      const jag = function (claims, header) {
        return issuer.sign(Object.assign({ sub: 'person-1', aud: w.ISSUER,
          client_id: desk.client }, claims || {}), Object.assign({
          typ: w.outside.ID_JAG }, header || {}));
      };

      await w.refusedFor('0. with no registration a grant',
        'STS-AGENT-0600', jag(), mine);
      const login = w.register({ name: 'Login', profile: 'id-jag',
        issuer: issuer.issuer, jwks: JSON.stringify(issuer.jwks),
        federation: FED });
      const row = w.delegate(w.alice, desk);

      // --- 1. The person.
      for (const sub of ['person-1', 'alice-' + w.stamp, w.alice,
        'alice-' + w.stamp + '@example.test']) {
        const got = await w.refusedFor('1. with nobody linked, the subject "' +
          sub + '"', 'STS-AGENT-0622', jag({ sub: sub,
          email: 'alice-' + w.stamp + '@example.test',
          preferred_username: 'alice-' + w.stamp }), mine);
        note(got.error === 'access_denied', '1. as access denied',
          got.error);
      }
      link('alice', 'person-1', true, 'https://another.agk.test');
      await w.refusedFor('1. a subject linked at another issuer',
        'STS-AGENT-0622', jag(), mine);
      link('alice', 'person-1', true);
      const got = await w.accepted('1. a linked subject\'s grant is valid',
        jag(), mine);
      note(got && got.user.username === 'alice-' + w.stamp &&
        got.subject === 'alice-' + w.stamp && got.actor === desk.urn &&
        got.sts_agent === desk.urn && got.relationshipId === row &&
        got.situation === 'agent-for-person' && got.withRefresh === false &&
        got.scope === w.READ && !!got.act, '1. for that person, by the ' +
        'presenting client\'s agent, on their delegation, with no refresh ' +
        'token', JSON.stringify(got));
      // The home cell of that person is asked before the grant is spent.
      const cells = w.load('common/cell_sessions');
      const confirm = cells.confirmSubject;
      const waits = jag();
      const homes = [];
      for (const one of [['temporarily_unavailable', 503,
        { ok: false, unanswered: true, why: 'silent' }],
      ['access_denied', 400, { ok: false, why: 'disabled' }]]) {
        cells.confirmSubject = async function (realm, who, force) {
          homes.push(who + ' ' + force);
          return one[2];
        };
        const said = await w.refusedFor('1. a grant whose person\'s home ' +
          'cell says "' + one[2].why + '"', 'STS-CELL-0056', waits, mine);
        note(said.error === one[0] && said.status === one[1],
          '1. as ' + one[0], JSON.stringify(said));
      }
      cells.confirmSubject = confirm;
      note(homes.join() === ['alice-' + w.stamp + ' true',
        'alice-' + w.stamp + ' true'].join(), '1. asked about that person, ' +
        'each time', homes.join());
      await w.accepted('1. and the same grant is good once home confirms ' +
        'them', waits, mine);
      // A binding only a workload platform may have, already in the directory.
      const restore = w.stored('AgentPlatform', login.id,
        'stsAgentPlatformBinding', ['none']);
      const unproved = Object.assign({ jkt: '' }, mine);
      await w.refusedFor('1. where the stored registration says no key is ' +
        'needed, a grant with none', 'STS-AGENT-0600', jag(), unproved);
      await w.refusedFor('1. and one with a key', 'STS-AGENT-0600', jag(),
        mine);
      restore();
      await w.refusedFor('1. and put back, one with no key',
        'STS-AGENT-0617', jag(), unproved);
      link('bob', 'person-2', true);
      const before = w.delegations.list
        ? JSON.stringify(w.delegations.delegatorsOf(desk.urn)) : '';
      const alone = await w.refusedFor('1. the grant of a person who ' +
        'delegated nothing', 'STS-AGENT-0398', jag({ sub: 'person-2' }),
      mine);
      note(alone.error === 'access_denied' && (!before ||
        before === JSON.stringify(w.delegations.delegatorsOf(desk.urn))),
      '1. as access denied, and no delegation is made', alone.error);
      link('bob', 'person-1', true);
      if (w.federation.peopleLinkedBy(w.load('federation/federation_links')
        .linkValue(FED, issuer.issuer, 'person-1')).length > 1) {
        await w.refusedFor('1. a subject linked to two people',
          'STS-AGENT-0622', jag(), mine);
      } else {
        note(true, '1. the directory links one subject to one person');
      }
      link('bob', 'person-1', false);

      // --- 2. The client.
      const another = await w.refusedFor('2. a grant another client ' +
        'presents', 'STS-AGENT-0621', jag(), { clientId: other.client,
        clientAuthenticated: true });
      note(another.error === 'invalid_grant' &&
        another.status === HttpStatus.BAD_REQUEST,
        '2. as invalid_grant: an authenticated client the grant was not ' +
        'issued to (section 4.4.1, #3682)', JSON.stringify(another));
      // ID-JAG section 4.4: neither client authentication nor a
      // sender-constrained grant MUST be invalid_client. This server takes
      // no unauthenticated client, bound or not (#3682).
      for (const [what, extra, claims] of [
        ['whose client did not authenticate', { clientId: desk.client },
          {}],
        ['no client presents', {}, {}],
        ['bound to a key, whose client did not authenticate',
          { clientId: desk.client }, { cnf: { jkt: w.JKT } }]]) {
        const unproven = await w.refusedFor('2. a grant ' + what,
          'STS-AGENT-0621', jag(claims), extra);
        note(unproven.error === 'invalid_client' &&
          unproven.status === HttpStatus.UNAUTHORIZED,
          '2. a grant ' + what + ' is invalid_client, 401 (section 4.4, ' +
          '#3682)', JSON.stringify(unproven));
      }
      await w.refusedFor('2. a grant naming no client', 'STS-AGENT-0621',
        jag({ client_id: undefined }), mine);
      await w.refusedFor('2. a grant naming its clients in a list',
        'STS-AGENT-0621', jag({ client_id: [desk.client] }), mine);
      const plain = 'agk-plain-' + w.stamp;
      await w.refusedFor('2. a grant whose client is no agent\'s',
        'STS-AGENT-0627', jag({ client_id: plain }), { clientId: plain,
          clientAuthenticated: true });

      // --- 3. The actor.
      const actors = { 'another client': { sub: other.client },
        'another agent\'s local identifier': { sub: other.urn },
        'its own local identifier': { sub: desk.urn },
        'nobody': {}, 'text': 'x',
        'its client at another issuer': { iss: 'https://another.agk.test',
          sub: desk.client },
        'its client, acting for a prior actor': { sub: desk.client,
          act: { sub: other.client } } };
      for (const what of Object.keys(actors)) {
        await w.refusedFor('3. a grant whose act names ' + what,
          'STS-AGENT-0623', jag({ act: actors[what] }), mine);
      }
      await w.accepted('3. an act naming the presenting client is valid',
        jag({ act: { sub: desk.client } }), mine);
      w.must(w.agents.act('issueCredential', { id: desk.id,
        kind: 'workload', issuer: issuer.issuer, subject: 'desk-9' }, 'agk'),
      'the agent\'s name at the provider');
      await w.accepted('3. and one naming it as the provider does',
        jag({ act: { sub: 'desk-9' } }), mine);

      // --- 4. The key, and once.
      await w.refusedFor('4. a grant bound to another key',
        'STS-AGENT-0617', jag({ cnf: { jkt: 'B'.repeat(43) } }), mine);
      await w.refusedFor('4. a grant with no key proven', 'STS-AGENT-0617',
        jag(), Object.assign({ jkt: '' }, mine));
      const once = jag();
      await w.accepted('4. a grant is valid the first time', once, mine);
      await w.refusedFor('4. and the second time', 'STS-AGENT-0618', once,
        mine);

      // --- 5. The shared checks run for this kind too.
      await w.refusedFor('5. a grant declared as the other kind',
        'STS-AGENT-0600', jag({}, { typ: w.outside.WAG }), mine);
      await w.refusedFor('5. a grant for the token endpoint',
        'STS-AGENT-0615', jag({ aud: w.ISSUER + '/oauth2/token' }), mine);
      await w.refusedFor('5. a grant for two audiences', 'STS-AGENT-0615',
        jag({ aud: [w.ISSUER, 'https://another.agk.test'] }), mine);
      await w.refusedFor('5. a grant whose resource is not text',
        'STS-AGENT-0613', jag({ resource: [1] }), mine);

      // --- 6. What decides.
      await w.refusedFor('6. a scope the person did not delegate',
        'STS-AGENT-0106', jag(), Object.assign({ scope: w.WRITE }, mine));
      w.policy({ refuseRisk: 'LOW' });
      await w.refusedFor('6. a grant the realm\'s policy denies',
        'STS-AGENT-0122', jag(), mine);
      w.policy();
      await w.accepted('6. and it is issued once the policy permits it',
        jag(), mine);
      // Its client is a credential, suspended with it, so nobody is found.
      w.agents.act('suspend', { id: desk.id }, 'agk');
      await w.refusedFor('6. a suspended agent\'s grant',
        'STS-AGENT-0627', jag(), mine);
      w.revive(desk, row);
      const back = w.unlisted('Delegation', row,
        'stsDelegationOperation');
      await w.refusedFor('6. a grant on a delegation that lists no ' +
        'operations', 'STS-AGENT-0420', jag(), mine);
      back();
      await w.accepted('6. and it is issued once the delegation lists them',
        jag(), mine);
      // --- 6b. A resource the assertion itself names is one this server
      // governs, or the grant is invalid_grant (section 4.4.1, #3682).
      const fromClaim = Object.assign({}, mine, { resources: [] });
      await w.accepted('6b. a grant whose resource claim names a resource ' +
        'this server governs is valid', jag({ resource: w.AUDIENCE }),
      fromClaim);
      const ungoverned = await w.refusedFor('6b. a grant whose resource ' +
        'claim names a resource no application maps', 'STS-AGENT-1053',
      jag({ resource: 'https://nobody-' + w.stamp + '.example/' }),
      fromClaim);
      note(ungoverned.error === 'invalid_grant' &&
        ungoverned.status === HttpStatus.BAD_REQUEST,
        '6b. as invalid_grant, not invalid_target', JSON.stringify(ungoverned));

      // --- 7. A Resource Authorization Server does not share the allow.
      const OTHER = 'agk-ras-' + w.stamp;
      w.must(w.federation.create({ fedId: OTHER,
        fedRole: 'service-provider', fedProtocol: 'oidc',
        fedPeer: issuer.issuer }), 'the resource federation');
      const resource = { issuers: [{ issuer: issuer.issuer,
        federation: OTHER }], policy: { scopes: [w.READ] } };
      const wide = w.agent('wide');
      w.delegate(w.alice, wide, { scopes: [w.READ, w.WRITE],
        heldScopes: [w.READ, w.WRITE] });
      const both = w.READ + ' ' + w.WRITE;
      const wideJag = function (claims) {
        return jag(Object.assign({ sub: 'person-wide',
          client_id: wide.client, scope: both }, claims || {}));
      };
      const wideAsk = { clientId: wide.client, clientAuthenticated: true,
        scope: both, resourceAs: resource };
      const onlyPlatform = await w.refusedFor('7. a subject linked only ' +
        'on the registration\'s federation', 'STS-AGENT-0622', jag(),
      Object.assign({ resourceAs: resource }, mine));
      note(onlyPlatform.error === 'access_denied',
        '7. as access denied, not by the mail or the name',
        onlyPlatform.error);
      w.federation.writeFederationLink('alice-' + w.stamp,
        w.load('federation/federation_links').linkValue(OTHER,
          issuer.issuer, 'person-wide'), true);
      const narrowed = await w.accepted('7. the Resource Authorization ' +
        'Server keeps only the scope its own policy names', wideJag(),
      wideAsk);
      note(narrowed && narrowed.scope === w.READ &&
        narrowed.scope.indexOf(w.WRITE) < 0,
      '7. the realm would have allowed both', JSON.stringify(narrowed));
      await w.refusedFor('7. a server that requires a resource refuses an ' +
        'assertion that names none', 'STS-AGENT-1000', wideJag(),
      Object.assign({}, wideAsk, { resourceAs: Object.assign({
        requireResource: true }, resource) }));
      const fallback = await w.accepted('7. and one with a default resource ' +
        'takes it', wideJag(), Object.assign({}, wideAsk, {
        resourceAs: Object.assign({ defaultResource: w.AUDIENCE }, resource) }));
      note(fallback && JSON.stringify(fallback.audiences ||
        fallback.audience || '').indexOf(w.AUDIENCE) >= 0,
      '7. which is then the token\'s audience', JSON.stringify(fallback));
      const denied = await w.refusedFor('7. and another server\'s policy ' +
        'refuses the same person', 'STS-AGENT-0904', wideJag(),
      Object.assign({}, wideAsk, { resourceAs: { issuers: resource.issuers,
        policy: { deny: true } } }));
      note(denied.error === 'access_denied', '7. as access denied',
        denied.error);
      await w.refusedFor('7. an issuer this server did not configure',
        'STS-AGENT-0903', wideJag(), Object.assign({}, wideAsk,
          { resourceAs: { issuers: [{ issuer: 'https://nope.example',
            federation: OTHER }] } }));
      await w.refusedFor('7. a mail address links nobody on this server',
        'STS-AGENT-0622', wideJag({ sub: 'nobody-wide',
          email: 'alice-' + w.stamp + '@example.test',
          name: 'alice-' + w.stamp }), wideAsk);
      const Servers = w.load('oauth-oidc/authorization_servers');
      const serverId = ('ras' + String(w.stamp).replace(/[^a-z0-9]/gi, ''))
        .slice(0, 32);
      const made = Servers.create({ id: serverId, label: 'resource' });
      const trust = 'trust-' + w.stamp;
      const set = made.ok ? Servers.setMember(serverId,
        'resource_authorization', { issuers: [{ issuer: issuer.issuer,
          federation: trust }], policy: { scopes: [w.READ] } }) : made;
      note(made.ok === true && set.ok === true &&
        JSON.stringify(set).indexOf(trust) < 0 &&
        !(set.profile && set.profile.overrides &&
          set.profile.overrides.resource_authorization),
      '7. the trust list is not in the published view',
      JSON.stringify(set).slice(0, 400));
      note(Servers.isResourceAuthorization(serverId) === true &&
        Servers.issuesIdentityAssertion(serverId) === false &&
        Servers.issuesIdentityAssertion('default') === true,
      '7. a Resource Authorization Server redeems, and the default ' +
        'server still issues', '');
      const Grant = w.load('oauth-oidc/agent_platform_grant');
      const idJag = 'urn:ietf:params:oauth:grant-profile:id-jag';
      const off = Grant.grantProfiles(false) || [];
      const on = Grant.grantProfiles(true) || [];
      note(off.indexOf(idJag) < 0 && on.indexOf(idJag) >= 0,
        '7. redemption is advertised only for a Resource Authorization ' +
        'Server', JSON.stringify({ off: off, on: on }));
      const bad = Servers.setMember(serverId, 'resource_authorization',
        'nope');
      note(bad.ok === false && w.load('common/error_codes').codeOf(bad) ===
        'STS-ADMIN-1143', '7. a bad configuration is refused',
      JSON.stringify(bad).slice(0, 300));
      note(Servers.isResourceAuthorization(serverId) === true &&
        Servers.protectedResourceIdentifiers(serverId).length === 0 &&
        JSON.stringify(Servers.get(serverId)).indexOf(trust) < 0,
      '7. a bad configuration publishes no protected resource', '');
      const payroll = 'https://resource.example' +
        (w.load('common/realms').currentPrefix() || '') + '/payroll';
      const base = { issuers: [{ issuer: issuer.issuer, federation: trust }],
        policy: { scopes: [w.READ] } };
      const good = Servers.setMember(serverId, 'resource_authorization',
        Object.assign({}, base, { protectedResources: [{
          resource: payroll, scopes: ['notes.read'], bearerMethods: [],
          resourceName: 'Payroll', authorizationDetailsTypes: [],
          tlsClientCertificateBoundAccessTokens: false,
          dpopBoundAccessTokensRequired: true,
          actorProfileRequired: true }] }));
      const Actors = w.load('oauth-oidc/actor_profile');
      note(Actors.requiredBy([payroll]) === true &&
        Actors.requiredBy([payroll + '/other']) === false,
      '7. a resource can require the actors to be named', '');
      const both1 = Servers.setMember(serverId, 'resource_authorization',
        Object.assign({}, base, { requireResource: true,
          defaultResource: payroll }));
      note(both1.ok === false, '7. a default resource and a required one ' +
        'are not both said', JSON.stringify(both1).slice(0, 300));
      const found = Servers.findProtectedResource(payroll);
      const doc = found ? Servers.protectedResourceDocument(found.entry,
        'https://as.example/ras') : null;
      const shown = JSON.stringify(good) + JSON.stringify(doc) +
        JSON.stringify(Servers.get(serverId));
      note(good.ok === true &&
        Servers.protectedResourceIdentifiers(serverId).length === 1 &&
        Servers.protectedResourceIdentifiers(serverId)[0] === payroll &&
        found && found.profileId === serverId &&
        found.entry.resource === payroll &&
        doc.resource === payroll &&
        doc.authorization_servers.length === 1 &&
        doc.authorization_servers[0] === 'https://as.example/ras' &&
        doc.scopes_supported.length === 1 &&
        doc.scopes_supported[0] === 'notes.read' &&
        doc.resource_name === 'Payroll' &&
        doc.tls_client_certificate_bound_access_tokens === false &&
        doc.dpop_bound_access_tokens_required === true &&
        doc.actor_profile_required === true &&
        doc.bearer_methods_supported === undefined &&
        doc.authorization_details_types_supported === undefined &&
        doc.jwks_uri === undefined && doc.signed_metadata === undefined &&
        Servers.findProtectedResource(payroll + '/other') === null &&
        Servers.resourceAuthorization(serverId).issuers.length === 1 &&
        Servers.issuesIdentityAssertion(serverId) === false &&
        Servers.issuesIdentityAssertion('default') === true &&
        shown.indexOf(trust) < 0 && shown.indexOf(issuer.issuer) < 0 &&
        shown.indexOf(payroll) >= 0 &&
        JSON.stringify(good).indexOf(payroll) < 0 &&
        JSON.stringify(good).indexOf('resource_authorization') < 0,
      '7. the configured resource is the only published document',
      JSON.stringify(doc));
      const codes = w.load('common/error_codes');
      const still = function () {
        const row = Servers.resourceAuthorization(serverId);
        return !!(row && row.protectedResources &&
          row.protectedResources.length === 1 &&
          row.protectedResources[0].resource === payroll);
      };
      const refuse = function (label, value) {
        const answer = Servers.setMember(serverId, 'resource_authorization',
          value);
        note(answer.ok === false && codes.codeOf(answer) ===
          'STS-ADMIN-1144' && still() &&
          JSON.stringify(answer).indexOf('STS-') < 0 &&
          JSON.stringify(answer).indexOf('resource_authorization') < 0,
        label, JSON.stringify(answer).slice(0, 240));
      };
      refuse('7. a resource that is not a URL is refused',
        Object.assign({}, base, { protectedResources: [
          { resource: 'not-a-url' }] }));
      refuse('7. a fragment is refused', Object.assign({}, base, {
        protectedResources: [{ resource: payroll + '#x' }] }));
      refuse('7. a query is refused', Object.assign({}, base, {
        protectedResources: [{ resource: payroll + '?a=1' }] }));
      refuse('7. userinfo is refused', Object.assign({}, base, {
        protectedResources: [{ resource: 'https://user:secret@' +
          'resource.example/payroll' }] }));
      refuse('7. a trailing slash is refused', Object.assign({}, base, {
        protectedResources: [{ resource: payroll + '/' }] }));
      refuse('7. a duplicate in the list is refused',
        Object.assign({}, base, { protectedResources: [
          { resource: payroll }, { resource: payroll }] }));
      refuse('7. the well-known path is not a resource',
        Object.assign({}, base, { protectedResources: [{ resource:
          'https://resource.example' +
          '/.well-known/oauth-protected-resource' }] }));
      refuse('7. a protectedResources value that is not a list is refused',
        Object.assign({}, base, { protectedResources: 'nope' }));
      const otherId = ('rs2' + String(w.stamp).replace(/[^a-z0-9]/gi, ''))
        .slice(0, 32);
      const madeOther = Servers.create({ id: otherId, label: 'second' });
      const owned = madeOther.ok ? Servers.setMember(otherId,
        'resource_authorization', Object.assign({}, base, {
          protectedResources: [{ resource: payroll }] })) : madeOther;
      note(owned.ok === false && codes.codeOf(owned) === 'STS-ADMIN-1144' &&
        still() && Servers.isResourceAuthorization(otherId) === false &&
        JSON.stringify(owned).indexOf(serverId) >= 0 &&
        JSON.stringify(owned).indexOf('resource_authorization') < 0,
      '7. a second server cannot publish the same resource',
      JSON.stringify(owned).slice(0, 240));
      const member = 'protected_resources';
      const blocked = [
        Servers.setMember(serverId, member, ['https://as.example/x']),
        Servers.removeMember(serverId, member),
        Servers.resetMember(serverId, member)];
      note(blocked.every(function (one) {
        return one.ok === false && codes.codeOf(one) === 'STS-ADMIN-1145' &&
          JSON.stringify(one).indexOf('STS-') < 0 &&
          JSON.stringify(one).indexOf('resource_authorization') < 0;
      }) && still() &&
        !(Servers.get(serverId).overrides || {})[member] &&
        (Servers.get(serverId).removed || []).indexOf(member) < 0,
      '7. protected_resources is not a discovery member',
      JSON.stringify(blocked[0]).slice(0, 240));
      const none = Servers.setMember(serverId, 'resource_authorization',
        Object.assign({}, base, { protectedResources: [] }));
      const quiet = JSON.stringify(none);
      note(none.ok === true &&
        Servers.isResourceAuthorization(serverId) === true &&
        Servers.protectedResourceIdentifiers(serverId).length === 0 &&
        !Servers.resourceAuthorization(serverId).protectedResources &&
        quiet.indexOf('resource_authorization') < 0 &&
        quiet.indexOf(payroll) < 0 && quiet.indexOf(trust) < 0 &&
        quiet.indexOf(issuer.issuer) < 0,
      '7. an empty list keeps the role and publishes nothing', quiet);
      const foreign = 'https://evil.example/payroll';
      const held = Servers.setMember(serverId, 'resource_authorization',
        Object.assign({}, base, { protectedResources: [
          { resource: foreign }] }));
      const stored = Servers.resourceAuthorization(serverId);
      note(held.ok === true && stored.issuers[0].issuer === issuer.issuer &&
        stored.protectedResources[0].resource === foreign &&
        JSON.stringify(held).indexOf(foreign) < 0 &&
        JSON.stringify(held).indexOf('resource_authorization') < 0 &&
        JSON.stringify(held).indexOf(trust) < 0,
      '7. a foreign resource is stored and not fetched',
      JSON.stringify(held).slice(0, 240));

      w.delegations.revoke(row);
      const gone = await w.ask(jag(), mine);
      note(gone.ok === false && gone.error === 'access_denied',
        '6. a grant after the delegation was revoked is refused',
      JSON.stringify(gone));
    });
}

module.exports = {
  name: 'identity_assertion_grant',
  describe: 'An identity assertion grant is valid only for its client, its ' +
    'linked person and a proven key (#3028)',
  run: kit.child(childMain, 'agk-jag', 57)
};
