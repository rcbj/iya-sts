// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_registration.js
//
// ===========================================================================
// AN AGENT REGISTERS ITSELF (#3309): RFC 7591 AND ONE EXTENSION MEMBER
//
// The real endpoint over the real registers, in a process of its own.
//
// 1. Off, which is the default: the member is one nobody knows, and no agent
//    is made.
// 2. On: a publisher's agent is made pending with its client, answers for
//    nobody it named, and asks the sponsor it proposed.
// 3. Who may, and every member that is refused, with nothing stored.
// 4. One instance once, two at the same moment, and the limit.
// 5. The registration access token changes nothing of an agent.
// 6. What fails part way is taken back.
// 7. The same instance at two nodes at once is one agent and one client.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js').inChild(
    async function (w) {
      const http = require('http');
      const nodeCrypto = require('crypto');
      const note = w.note;
      const config = w.load('common/config');
      const applications = w.load('common/applications');
      const agents = w.agents;
      const handover = w.load('common/agent_handover');
      const HttpStatus = w.load('common/http_status');
      const server = http.createServer(w.load('common/app'));
      await new Promise((done) => server.listen(0, '127.0.0.1', done));
      const port = server.address().port;
      const alice = 'alice-' + w.stamp;
      const bob = 'bob-' + w.stamp;

      const request = function (method, path, json, token) {
        return new Promise(function (resolve, reject) {
          const body = json === undefined ? '' : JSON.stringify(json);
          const headers = token ? { authorization: 'Bearer ' + token } : {};
          if (body) {
            headers['content-type'] = 'application/json';
            headers['content-length'] = Buffer.byteLength(body);
          }
          const req = http.request({ host: '127.0.0.1', port: port,
            path: path, method: method, headers: headers }, function (res) {
            let text = '';
            res.on('data', (part) => { text += part; });
            res.on('end', function () {
              let parsed = {};
              try {
                parsed = JSON.parse(text);
              } catch (e) {
                parsed = { unparsed: e.message };
              }
              resolve({ status: res.statusCode, text: text, json: parsed });
            });
          });
          req.on('error', reject);
          req.end(body);
        });
      };

      // A publisher whose statements the realm trusts.
      const ISS = 'https://publisher.agk.test/' + w.stamp;
      const pair = nodeCrypto.generateKeyPairSync('rsa',
        { modulusLength: 3072 });
      const publisher = 'agk-publisher-' + w.stamp;
      w.must(applications.createApplication({ identifier: publisher,
        protocols: ['oauth2'], fields: { oauthClientId: publisher } }),
      'the publisher');
      w.must(applications.updateApplication(publisher, { mode: 'set',
        attribute: 'oauthJwks', value: JSON.stringify({ keys: [
          Object.assign(pair.publicKey.export({ format: 'jwk' }),
            { kid: 'agk', use: 'sig', alg: 'RS256' })] }) }), 'its key');
      w.must(applications.updateApplication(publisher, { mode: 'add',
        attribute: 'oauthSoftwareStatementIssuer', value: ISS }),
      'its issuer');
      const statement = function (claims, key) {
        const part = (one) =>
          Buffer.from(JSON.stringify(one)).toString('base64url');
        const input = part({ alg: 'RS256', kid: 'agk', typ: 'JWT' }) + '.' +
          part(Object.assign({ iss: ISS, software_id: 'agk-software',
            iat: Math.floor(Date.now() / 1000) }, claims));
        return input + '.' + nodeCrypto.sign('sha256', Buffer.from(input),
          key || pair.privateKey).toString('base64url');
      };
      const plain = { redirect_uris: ['https://agent.agk.test/cb'],
                      grant_types: ['authorization_code'] };
      const described = function (more) {
        return Object.assign({ version: '1', name: 'Night assistant',
          purpose: 'Reads the exceptions.' }, more || {});
      };
      const byPublisher = function (member) {
        return request('POST', '/oauth2/register', Object.assign({}, plain,
          { software_statement: statement({ agent_registration: member }) }));
      };
      const byAnyone = function (member) {
        return request('POST', '/oauth2/register', Object.assign({}, plain,
          { agent_registration: member }));
      };
      // Every agent that registered itself, whatever its state.
      const made = function () {
        const rules = w.load('common/agent_governance');
        return agents.holders('steward', rules.keyOf(rules.dnOf(alice)))
          .filter((held) => String(held.createdBy)
            .indexOf('urn:sts:agent-registration:') === 0);
      };
      const idOf = (answer) => String((answer.json.agent_registration || {})
        .agent_id || '').replace('urn:uuid:', '');
      const discovery = async function () {
        return (await request('GET',
          '/.well-known/oauth-authorization-server')).json;
      };
      const refused = async function (what, asked, status, error) {
        const before = made().length;
        const clients = applications.count();
        const got = await asked();
        note(got.status === status && got.json.error === error &&
          !!got.json.error_description && got.text.indexOf('STS-') < 0 &&
          made().length === before && applications.count() === clients,
        what + ' is refused, with no agent and no client',
        got.status + ' ' + got.text.slice(0, 400));
      };

      // An answer without what differs from one registration to the next.
      const shape = function (answer) {
        const out = Object.assign({}, answer.json);
        ['client_id', 'client_secret', 'registration_access_token',
          'registration_client_uri', 'client_id_issued_at',
          'client_secret_expires_at'].forEach(function (name) {
          out[name] = typeof out[name];
        });
        return JSON.stringify([answer.status, out]);
      };

      // --- 1. Off.
      const usual = await request('POST', '/oauth2/register', plain);
      const off = await byPublisher(described());
      note(off.status === HttpStatus.CREATED && !!off.json.client_id &&
        !idOf(off) && made().length === 0,
      '1. off, a client is registered and no agent',
      off.status + ' ' + off.text.slice(0, 400));
      note((await discovery())
        .agent_registration_versions_supported === undefined,
      '1. and the metadata does not offer the extension');

      // --- 2. On.
      config.setOverride('agents.registrationSponsor', alice);
      note(JSON.stringify((await discovery())
        .agent_registration_versions_supported) === '["1"]',
      '2. on, the metadata names the version');
      // The service answers with a member the model lacks and only logs it,
      // so the whole document is held against the model here.
      const named = w.load('oauth-oidc/oauth_model')
        .members('authorization-server-metadata').list
        .map((member) => member.name);
      const unnamed = Object.keys(await discovery())
        .filter((name) => named.indexOf(name) < 0);
      note(named.length > 0 && !unnamed.length,
        '2. and every member of the metadata is in the model',
        unnamed.join(', '));
      const ordinary = await request('POST', '/oauth2/register', plain);
      note(ordinary.status === HttpStatus.CREATED && made().length === 0 &&
        shape(ordinary) === shape(usual),
      '2. a registration without the member is answered as before',
      shape(usual) + ' then ' + shape(ordinary));
      const first = await byPublisher(described({ sponsor: bob,
        operations: ['read'], resources: [w.AUDIENCE] }));
      const id = idOf(first);
      const held = id ? agents.one(id) : null;
      note(first.status === HttpStatus.CREATED && !!held &&
        held.lifecycle === 'pending' &&
        first.json.agent_registration.agent_status === 'pending',
      '2. a publisher\'s agent is registered and pending',
      first.status + ' ' + first.text.slice(0, 500));
      const rules = w.load('common/agent_governance');
      const same = (dn, name) => rules.keyOf(dn) ===
        rules.keyOf(rules.dnOf(name));
      note(!!held && same(held.owner, alice) && same(held.sponsor, alice),
        '2. the realm\'s person answers for it, not the one it named',
        JSON.stringify(held));
      note(!!held && agents.holders('oauth-client', first.json.client_id)
        .some((one) => one.identifier === id), '2. it holds the client');
      const offers = handover.waitingFor(bob);
      note(offers.length === 1 && offers[0].agent.identifier === id,
        '2. the person it named is asked to be its sponsor',
        JSON.stringify(offers));
      const kept = applications.registrationOf(first.json.client_id) || {};
      note(JSON.stringify((kept.agent_registration || {}).operations) ===
        '["read"]' && kept.agent_registration.agent_status === undefined,
      '2. what it asked for stays on the registration, and its state not',
      JSON.stringify(kept.agent_registration));
      const nobody = await byPublisher(described({ sponsor: 'no-such-one' }));
      note(nobody.status === HttpStatus.CREATED && !!idOf(nobody) &&
        nobody.text.indexOf('no such') < 0, '2. a sponsor who does not ' +
        'exist changes nothing in the answer', nobody.text.slice(0, 300));

      // --- 3. Refusals.
      await refused('3. an agent nobody vouches for',
        () => byAnyone(described()),
        HttpStatus.FORBIDDEN, 'access_denied');
      const wrong = {
        'a member that is a text': 'agent',
        'a member that is a list': [described()],
        'no version': { name: 'a', purpose: 'b' },
        'another version': described({ version: '2' }),
        'no name': described({ name: undefined }),
        'an empty purpose': described({ purpose: ' ' }),
        'a control character': described({ name: 'a\u0007b' }),
        'a name too long': described({ name: 'n'.repeat(257) }),
        'operations that are a text': described({ operations: 'read' }),
        'an operation that is a number': described({ operations: [1] }),
        'too many resources': described({ resources:
          Array(65).fill('https://a.test/') }),
        'a member nobody defined': described({ lifecycle: 'active' }),
        'an agent id of its own': described({ agent_id: 'urn:uuid:1' })
      };
      for (const what of Object.keys(wrong)) {
        await refused('3. ' + what, () => byPublisher(wrong[what]),
          HttpStatus.BAD_REQUEST, 'invalid_client_metadata');
      }
      const allow = function (value) {
        const built = w.load('xacml/xacml_templates').build('access-control',
          { agentRegistrants: value }, { name: 'access-control' });
        w.must(w.load('xacml/xacml_store').write('access-control',
          w.load('xacml/xacml_xml').writePolicy(built.policy),
          { enabled: true, isRoot: false }), 'agentRegistrants=' + value);
      };
      allow('none');
      await refused('3. a publisher\'s agent where the policy says none',
        () => byPublisher(described()), HttpStatus.FORBIDDEN, 'access_denied');
      allow('publisher, anyone');
      await refused('3. a sponsor nobody vouches for',
        () => byAnyone(described({ sponsor: bob })), HttpStatus.BAD_REQUEST,
        'invalid_client_metadata');
      await refused('3. an owner nobody vouches for',
        () => byAnyone(described({ owner: bob })), HttpStatus.BAD_REQUEST,
        'invalid_client_metadata');
      // A statement that is not the publisher's own registers nothing, here
      // where the request alone would be enough.
      const other = nodeCrypto.generateKeyPairSync('rsa',
        { modulusLength: 3072 }).privateKey;
      const claims = { agent_registration: described() };
      const stated = (text, more) => () => request('POST',
        '/oauth2/register', Object.assign({}, plain,
          { software_statement: text }, more || {}));
      const parts = statement(claims).split('.');
      parts[1] = Buffer.from(JSON.stringify(Object.assign(JSON.parse(
        Buffer.from(parts[1], 'base64url')), { agent_registration:
        described({ name: 'Altered' }) }))).toString('base64url');
      await refused('3. an altered software statement',
        stated(parts.join('.')), HttpStatus.BAD_REQUEST,
        'invalid_software_statement');
      await refused('3. a statement signed with another key',
        stated(statement(claims, other)), HttpStatus.BAD_REQUEST,
        'invalid_software_statement');
      await refused('3. a statement of an issuer nobody trusts',
        stated(statement(Object.assign({ iss: ISS + '/other' }, claims))),
        HttpStatus.BAD_REQUEST, 'unapproved_software_statement');
      await refused('3. … and one beside the member itself',
        stated(statement(Object.assign({ iss: ISS + '/other' }, claims)),
          claims), HttpStatus.BAD_REQUEST, 'unapproved_software_statement');
      const anyone = await byAnyone(described());
      note(anyone.status === HttpStatus.CREATED && !!idOf(anyone),
        '3. where the policy says anyone, the request alone is enough',
      anyone.text.slice(0, 300));

      // --- 4. One instance, and the limit.
      const one = await byPublisher(described({ instance_id: 'i-1' }));
      note(one.status === HttpStatus.CREATED && !!idOf(one),
        '4. an instance is registered', one.text.slice(0, 300));
      await refused('4. the same instance again',
        () => byPublisher(described({ instance_id: 'i-1' })),
        HttpStatus.BAD_REQUEST, 'invalid_client_metadata');
      const unsigned = await byAnyone(described({ instance_id: 'i-1' }));
      note(unsigned.status === HttpStatus.CREATED &&
        unsigned.json.client_id !== one.json.client_id, '4. an unsigned ' +
        'request does not take a publisher\'s instance',
      unsigned.text.slice(0, 300));
      const before = made().length;
      const clients = applications.count();
      const both = await Promise.all([1, 2].map(() =>
        byPublisher(described({ instance_id: 'i-2' }))));
      note(both.filter((got) => got.status === HttpStatus.CREATED)
        .length === 1 && made().length === before + 1 &&
        applications.count() === clients + 1,
      '4. one instance twice at once is one agent and one client',
      both.map((got) => got.status).join(' '));
      const waiting = () => made().filter((row) =>
        row.lifecycle === 'pending').length;
      config.setOverride('agents.registrationsWaiting', waiting() + 1);
      const last = await byPublisher(described());
      note(last.status === HttpStatus.CREATED, '4. the last place is taken',
        last.text.slice(0, 200));
      await refused('4. one more than may wait',
        () => byPublisher(described()),
        HttpStatus.SERVICE_UNAVAILABLE, 'temporarily_unavailable');
      w.must(agents.act('activate', { id: idOf(last) }, 'agk'),
        'an administrator activates one');
      const freed = await byPublisher(described());
      note(freed.status === HttpStatus.CREATED,
        '4. and its place is free again', freed.text.slice(0, 200));
      config.setOverride('agents.registrationsWaiting', 1000);

      // --- 5. The registration access token.
      const path = '/oauth2/register/' + first.json.client_id;
      const token = first.json.registration_access_token;
      const read = await request('GET', path, undefined, token);
      note(read.status === HttpStatus.OK && idOf(read) === id,
        '5. the client reads its registration',
      read.status + ' ' + read.text.slice(0, 300));
      const put = await request('PUT', path, Object.assign({}, plain, {
        client_id: first.json.client_id,
        agent_registration: described({ owner: bob }) }), token);
      const gone = await request('DELETE', path, undefined, token);
      const sponsored = await request('PUT', path, Object.assign({}, plain, {
        client_id: first.json.client_id, owner: bob, sponsor: bob,
        lifecycle: 'active' }), token);
      const after = agents.one(id);
      note(put.status === HttpStatus.FORBIDDEN &&
        gone.status === HttpStatus.FORBIDDEN &&
        sponsored.status === HttpStatus.FORBIDDEN &&
        after.lifecycle === 'pending' &&
        same(after.owner, alice) && same(after.sponsor, alice) &&
        !!applications.get(first.json.client_id),
      '5. it neither changes nor deletes it, and the agent stays pending',
      put.status + ' ' + gone.status + ' ' + JSON.stringify(after));

      // --- 6. Taken back.
      const AgentRegistration = w.load('common/agent_registration')
        .AgentRegistration;
      const count = made().length;
      const broken = new AgentRegistration({ agents: () => Object.assign(
        Object.create(agents), { act: function (action, body, actor) {
          return action === 'issueCredential' ? { ok: false, errors: ['no'] }
            : agents.act(action, body, actor);
        }, holders: agents.holders }) });
      const clientId = 'agk-broken-' + w.stamp;
      const failed = await broken.make({ clientId: clientId,
        metadata: { agent_registration: described() },
        store: () => applications.register(clientId, Object.assign({
          client_id: clientId }, plain), {}) });
      const rest = made();
      note(failed.ok === false &&
        failed.status === HttpStatus.SERVICE_UNAVAILABLE &&
        !applications.get(clientId) && rest.length === count + 1 &&
        rest.filter((row) => row.createdBy.endsWith(clientId))
          .every((row) => row.lifecycle === 'terminated'),
      '6. what fails part way removes the client and ends the agent',
      JSON.stringify(failed) + ' ' + rest.length + ' of ' + count);
      const unstored = await broken.make({ clientId: clientId + '-2',
        metadata: { agent_registration: described() }, store: () => false });
      note(unstored.ok === false && unstored.status === HttpStatus.BAD_REQUEST,
        '6. a client that is not stored has no agent',
        JSON.stringify(unstored));

      // --- 7. The same instance at two nodes. They share the claim and the
      // store. What the other node wrote reaches this one when it catches
      // up, which it does after it has the claim.
      const reg = w.load('common/agent_registration');
      const lock = w.load('common/registration_lock');
      const was = { persistence: lock.persistence, make: reg.make };
      let arrives = async () => ({ caughtUp: true });
      lock.persistence = () => ({ clusterStore: () => true,
        syncNow: () => arrives(), commitThrough: async () => [] });
      const atBoth = () => byPublisher(described({ instance_id: 'i-nodes' }));
      try {
        // The other node is in the middle of it, and holds the claim.
        let finish = null;
        let there = null;
        await new Promise(function (held) {
          there = lock.withLock('realm', () => new Promise((done) => {
            finish = done;
            held();
          }), 'agents.registration');
          there.then(held);
        });
        w.must({ ok: !!finish }, 'the other node\'s claim');
        await refused('7. one that another node is making now', atBoth,
          HttpStatus.SERVICE_UNAVAILABLE, 'temporarily_unavailable');
        finish({ ok: true });
        await there;

        // Both were accepted before either was made. The other node had the
        // claim first, so what it made arrives here within our own.
        const agentsBefore = made().length;
        const clientsBefore = applications.count();
        const other = new AgentRegistration({
          withLock: (fn) => Promise.resolve(fn({ caughtUp: true })) });
        let parked = null;
        let accepted = null;
        const taken = new Promise((done) => {
          accepted = done;
        });
        reg.make = function (input) {
          return parked ? was.make.call(reg, input)
            : new Promise((done) => {
              parked = { input: input, done: done };
              accepted();
            });
        };
        const theirs = atBoth();
        await Promise.race([taken, theirs]);
        w.must({ ok: !!parked }, 'the other node\'s registration');
        arrives = async function () {
          // What it does takes locks of its own, and they catch up too.
          if (!parked.begun) {
            parked.begun = true;
            parked.made = await other.make(parked.input);
          }
          return { caughtUp: true };
        };
        const ours = await atBoth();
        parked.done(parked.made);
        const won = await theirs;
        note(won.status === HttpStatus.CREATED &&
          ours.status === HttpStatus.BAD_REQUEST &&
          ours.json.error === 'invalid_client_metadata' &&
          !ours.json.client_id && ours.text.indexOf('STS-') < 0,
        '7. of the same instance at two nodes at once, one is registered ' +
          'and the other is refused', won.status + ' ' + ours.status + ' ' +
          ours.text.slice(0, 300));
        const theAgent = agents.one(idOf(won));
        note(made().length === agentsBefore + 1 &&
          applications.count() === clientsBefore + 1 && !!theAgent &&
          theAgent.lifecycle === 'pending' &&
          !!applications.get(won.json.client_id),
        '7. and there is one agent and one client, the first one\'s',
        made().length + ' of ' + agentsBefore + ', ' + applications.count() +
          ' of ' + clientsBefore + ', ' + JSON.stringify(theAgent));
        reg.make = was.make;

        // A node that cannot hear the others decides nothing.
        arrives = async () => ({ caughtUp: false, coordinating: true });
        await refused('7. one at a node that did not catch up',
          () => byPublisher(described()),
          HttpStatus.SERVICE_UNAVAILABLE, 'temporarily_unavailable');
      } finally {
        lock.persistence = was.persistence;
        reg.make = was.make;
      }
      server.close();
    });
}

module.exports = {
  name: 'agent_registration',
  describe: 'An agent registers itself with RFC 7591 and one extension ' +
    'member: a client and a pending agent, or neither (#3309)',
  run: kit.child(childMain, 'agk-self', 45)
};
