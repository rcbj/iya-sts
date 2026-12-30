// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_platforms.js
//
// ===========================================================================
// THE REGISTRATION OF AN AGENT PLATFORM (#3028, section 20)
//
// 1. What a new one is: active, no first use, an entry of the directory.
// 2. Every field that is refused, one at a time, and nothing stored.
// 3. A person answers for a platform.
// 4. One issuer's tenants: one registration matches an assertion, or none.
// 5. What may change, what may not, and the acts.
// 6. The limit on how many there are.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js').inChild(
    async function (w) {
      const note = w.note;
      const platforms = w.platforms;
      const codes = w.load('common/error_codes');
      const issuer = w.outside.issuer('https://platform.agk.test/' + w.stamp);
      const robot = w.agent('robot');
      const good = { name: 'Night', profile: 'wag', issuer: issuer.issuer,
        jwks: JSON.stringify(issuer.jwks), sponsor: 'alice-' + w.stamp,
        host: robot.host, scopes: [w.READ], audiences: [w.AUDIENCE] };
      const act = function (action, body) {
        return platforms.act(action, body, 'agk');
      };
      const refused = function (what, code, got) {
        note(got.ok === false && codes.codeOf(got) === code &&
          got.errors.length > 0 && got.errors.join(' ').indexOf('STS-') < 0,
        what, 'wanted ' + code + ', got ' + codes.codeOf(got) + ' ' +
          JSON.stringify(got));
      };

      // --- 2. Refused, and first, so that nothing is there to clash with.
      const wrong = {
        'no name': { name: '' },
        'an unknown profile': { profile: 'jwt' },
        'an issuer that is not https': { issuer: 'http://p.agk.test' },
        'an issuer with a query': { issuer: 'https://p.agk.test/?a=1' },
        'an issuer that is no URL': { issuer: 'p.agk.test' },
        'a tenant claim with no value': { tenantClaim: 'org' },
        'a tenant read from the subject': { tenantClaim: 'sub',
          tenantValue: 'x' },
        'no keys': { jwks: '' },
        'keys that are no key set': { jwks: '{"keys":"x"}' },
        'a key URL that is not https': { jwks: '',
          jwksUri: 'http://p.agk.test/keys' },
        'no scope': { scopes: [] },
        'no audience': { audiences: [] },
        'a host nobody registered': { host: 'nobody' },
        'no host': { host: '' },
        'first use with no limit': { firstUse: true, operations: ['read'] },
        'first use that lists no operations': { firstUse: true,
          agentLimit: 3 },
        'a limit over the most': { firstUse: true, operations: ['read'],
          agentLimit: 101 },
        'a delegation of ten years': { delegationDays: 3650 },
        'a federation relationship': { federation: 'x' }
      };
      for (const what of Object.keys(wrong)) {
        refused('2. a registration with ' + what + ' is refused',
          'STS-AGENT-0605', act('register',
            Object.assign({}, good, wrong[what])));
      }
      refused('2. an id-jag registration with no federation relationship is ' +
        'refused', 'STS-AGENT-0605', act('register', Object.assign({}, good,
        { profile: 'id-jag', sponsor: '', host: '' })));
      refused('2. an unknown act is refused', 'STS-AGENT-0612',
        act('approve', good));
      note(platforms.list().length === 0, '2. nothing was stored',
        platforms.list().length);

      // Keys, binding and rules (#3517).
      const rule = { claim: 'roles', value: 'reader', scopes: [w.READ] };
      const also = {
        'keys and the issuer\'s metadata': { issuerMetadata: true },
        'metadata that is neither yes nor no': { jwks: '',
          issuerMetadata: 'perhaps' },
        'a binding nobody knows': { binding: 'bearer' },
        'rules that are no list': { rules: '{"claim":"roles"}' },
        'rules that are no JSON': { rules: 'roles=reader' },
        'a rule with no value': { rules: [{ claim: 'roles',
          scopes: [w.READ] }] },
        'a rule with no scope': { rules: [Object.assign({}, rule,
          { scopes: [] })] },
        'a rule about the subject': { rules: [Object.assign({}, rule,
          { claim: 'sub' })] },
        'a rule with a member nobody knows': { rules: [Object.assign({},
          rule, { deny: true })] },
        'thirty-three rules': { rules: Array.from({ length: 33 },
          function (_one, n) {
            return Object.assign({}, rule, { value: 'r' + n });
          }) }
      };
      for (const what of Object.keys(also)) {
        refused('2. a registration with ' + what + ' is refused',
          'STS-AGENT-0605', act('register',
            Object.assign({}, good, also[what])));
      }
      note(platforms.list().length === 0, '2. and nothing of them was stored',
        platforms.list().length);

      // --- 3. The sponsor.
      for (const sponsor of ['', 'nobody-' + w.stamp, robot.urn,
        robot.client]) {
        refused('3. the sponsor "' + sponsor + '" is refused',
          'STS-AGENT-0610', act('register',
            Object.assign({}, good, { sponsor: sponsor })));
      }

      const accounts = w.load('common/account_state');
      const alice = 'alice-' + w.stamp;
      w.must(accounts.setDisabled(alice, true), 'the sponsor is disabled');
      refused('3. a sponsor who cannot sign in is refused',
        'STS-AGENT-0610', act('register', good));
      w.must(accounts.setDisabled(alice, false), 'and enabled');

      // --- 1. What it is.
      const made = act('register', good);
      const p = made.platform || {};
      note(made.ok === true && p.status === 'active' &&
        p.firstUse === false && p.sponsor === w.alice &&
        p.createdBy === 'agk', '1. a registration is active, with no first ' +
        'use and its sponsor\'s entry', JSON.stringify(made));
      note(platforms.list().length === 1 && platforms.get(p.id) &&
        platforms.get(p.id).issuer === issuer.issuer, '1. and is read back ' +
        'from the directory');
      note(platforms.match('wag', { iss: issuer.issuer }) !== null &&
        platforms.match('id-jag', { iss: issuer.issuer }) === null,
      '1. it matches its own kind of assertion only');

      // --- 4. Tenants.
      refused('4. the same issuer again is refused', 'STS-AGENT-0608',
        act('register', good));
      refused('4. a tenant beside a registration with none is refused',
        'STS-AGENT-0608', act('register', Object.assign({}, good,
          { tenantClaim: 'org', tenantValue: 'north' })));
      const shared = Object.assign({}, good, {
        issuer: 'https://shared.agk.test/' + w.stamp, tenantClaim: 'org' });
      const tenant = function (value, claim) {
        return act('register', Object.assign({}, shared,
          { tenantValue: value, tenantClaim: claim || 'org' }));
      };
      w.must(tenant('north'), 'the tenant north');
      w.must(tenant('south'), 'the tenant south');
      refused('4. one tenant twice is refused', 'STS-AGENT-0608',
        tenant('north'));
      refused('4. another tenant claim for one issuer is refused',
        'STS-AGENT-0608', tenant('east', 'team'));
      const matched = platforms.match('wag', { iss: shared.issuer,
        org: 'north' });
      note(matched && matched.tenantValue === 'north' &&
        platforms.match('wag', { iss: shared.issuer }) === null &&
        platforms.match('wag', { iss: shared.issuer, org: ['north'] }) ===
          null, '4. an assertion matches the tenant it names, or none');

      // --- 5. Changes.
      for (const change of [{ issuer: 'https://new.agk.test' },
        { profile: 'id-jag' }, { tenantClaim: 'org', tenantValue: 'x' }]) {
        refused('5. a change of ' + Object.keys(change)[0] + ' is refused',
          'STS-AGENT-0605', act('update',
            Object.assign({ id: p.id }, change)));
      }
      const more = act('update', { id: p.id, scopes: [w.READ, w.WRITE],
        firstUse: true, operations: ['read'], agentLimit: 3 });
      note(more.ok === true && more.platform.scopes.length === 2 &&
        more.platform.name === 'Night' && more.platform.agentLimit === 3 &&
        more.platform.jwks === good.jwks, '5. an update changes what it ' +
        'names and leaves the rest', JSON.stringify(more));
      // As the console sends one field with several values typed in it.
      const typed = act('update', { id: p.id,
        scopes: [w.READ + ' ' + w.WRITE], audiences: w.AUDIENCE + '\n' });
      note(typed.ok === true && typed.platform.scopes.length === 2 &&
        typed.platform.audiences.join() === w.AUDIENCE, '5. several scopes ' +
        'typed in one field are several', JSON.stringify(typed));
      refused('5. a scope that is no text is refused', 'STS-AGENT-0605',
              act('update', { id: p.id, scopes: [7] }));
      const url = act('update', { id: p.id,
        jwksUri: 'https://platform.agk.test/keys' });
      note(url.ok === true && url.platform.jwks === '', '5. a key URL ' +
        'replaces the keys', JSON.stringify(url));
      const bound = act('update', { id: p.id, binding: 'assertion',
        rules: JSON.stringify([rule]) });
      note(p.binding === 'request' && p.issuerMetadata === false &&
        p.rules.length === 0 && bound.ok === true &&
        bound.platform.binding === 'assertion' &&
        bound.platform.rules.length === 1 &&
        bound.platform.rules[0].value === 'reader' &&
        platforms.get(p.id).rules[0].scopes.join() === w.READ,
      '5. who may present an assertion and what its claims allow are ' +
        'changed and read back', JSON.stringify(bound));
      const meta = act('update', { id: p.id, issuerMetadata: true });
      note(meta.ok === true && meta.platform.issuerMetadata === true &&
        meta.platform.jwks === '' && meta.platform.jwksUri === '' &&
        meta.platform.binding === 'assertion', '5. the issuer\'s metadata ' +
        'replaces the keys and their URL', JSON.stringify(meta));
      const keyed = act('update', { id: p.id, jwks: good.jwks });
      note(keyed.ok === true && keyed.platform.issuerMetadata === false &&
        keyed.platform.jwks === good.jwks, '5. and keys replace it',
      JSON.stringify(keyed));
      refused('5. an act on none is refused', 'STS-AGENT-0607',
        act('suspend', { id: 'none' }));
      note(act('suspend', { id: p.id }).platform.status === 'suspended' &&
        platforms.match('wag', { iss: issuer.issuer }) === null, '5. a ' +
        'suspended registration matches nothing');
      note(act('resume', { id: p.id }).platform.status === 'active' &&
        platforms.match('wag', { iss: issuer.issuer }) !== null, '5. and ' +
        'matches again once resumed');
      note(act('remove', { id: p.id }).ok === true &&
        !platforms.get(p.id) &&
        platforms.match('wag', { iss: issuer.issuer }) === null, '5. a ' +
        'removed one is gone');

      // --- 6. The limit.
      let last = { ok: true };
      for (let n = platforms.list().length;
        n < platforms.AgentPlatforms.MAX && last.ok; n++) {
        last = act('register', Object.assign({}, good,
          { issuer: 'https://many.agk.test/' + n }));
      }
      note(last.ok === true, '6. a realm holds as many as its limit',
        JSON.stringify(last));
      refused('6. and no more', 'STS-AGENT-0609', act('register',
        Object.assign({}, good, { issuer: 'https://many.agk.test/more' })));
    });
}

module.exports = {
  name: 'agent_platforms',
  describe: 'An agent platform is registered whole or refused, and matches ' +
    'one assertion issuer and tenant (#3028)',
  run: kit.child(childMain, 'agk-reg', 45)
};
