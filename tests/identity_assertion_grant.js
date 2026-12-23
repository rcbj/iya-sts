// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: identity_assertion_grant.js
//
// ===========================================================================
// AN IDENTITY ASSERTION AUTHORIZATION GRANT: WHICH ONE IS VALID, AND WHOM IT
// IS ABOUT (#3028, section 20). `AgentPlatformGrant.gather()` in process.
//
// 1. The person is the one linked to the issuer and the subject, never one
//    found by a name or an address the assertion states.
// 2. It is good for the client it was issued to and no other.
// 3. Its `act` may only name the agent whose client presents it.
// 4. The key it is bound to has to be proven, and it is good once.
// 5. The checks both kinds share: `workload_grant.js` has each of them.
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
      w.register({ name: 'Login', profile: 'id-jag', issuer: issuer.issuer,
        jwks: JSON.stringify(issuer.jwks), federation: FED });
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
      note(got && got.principal.dn === w.alice &&
        got.principal.username === 'alice-' + w.stamp &&
        got.agent.id === desk.urn && got.delegation &&
        got.delegation.id === row && got.host.id === desk.host,
      '1. for that person, the presenting client\'s agent, its host and ' +
      'their delegation', JSON.stringify(got));
      link('bob', 'person-2', true);
      const bob = await w.accepted('1. a person who delegated nothing has a ' +
        'valid grant', jag({ sub: 'person-2' }), mine);
      note(bob && bob.principal.dn === w.bob && bob.delegation === null,
        '1. and no delegation is found or made', JSON.stringify(bob));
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
      await w.refusedFor('2. a grant another client presents',
        'STS-AGENT-0621', jag(), { clientId: other.client,
          clientAuthenticated: true });
      await w.refusedFor('2. a grant no client presents', 'STS-AGENT-0621',
        jag(), {});
      await w.refusedFor('2. a grant naming no client', 'STS-AGENT-0621',
        jag({ client_id: undefined }), mine);
      await w.refusedFor('2. a grant naming its clients in a list',
        'STS-AGENT-0621', jag({ client_id: [desk.client] }), mine);
      const plain = await w.accepted('2. an unauthenticated client\'s grant ' +
        'is valid', jag(), { clientId: desk.client });
      note(plain && plain.client.authenticated === false, '2. and the facts ' +
        'say it did not authenticate', JSON.stringify(plain &&
        plain.client));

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
    });
}

module.exports = {
  name: 'identity_assertion_grant',
  describe: 'An identity assertion grant is valid only for its client, its ' +
    'linked person and a proven key (#3028)',
  run: kit.child(childMain, 'agk-jag', 45)
};
