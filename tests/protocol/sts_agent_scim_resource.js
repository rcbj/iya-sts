// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_scim_resource.js
//
// ===========================================================================
// THE SCIM AGENT RESOURCE (#3028, section 20), OVER HTTP.
//
// 1. Off by default: 501, and not in discovery.
// 2. On: published, and an application holding ADMIN_WRITE registers an
//    agent, which /admin-api/agents then shows.
// 3. scim:write alone changes and reads nothing. The agent's owner changes
//    that agent, and lists none, and no more than the realm's access policy
//    leaves an owner.
// 4. The agent's own client is refused, holding ADMIN_WRITE, on itself and on
//    its owner and sponsor.
// 5. active suspends and resumes, and lifts no restriction; DELETE
//    terminates, and the agent is gone.
// 6. The governance extension (section 23), off by default: the states it
//    writes are the register's acts, one it does not allow is refused, and an
//    owner releases no quarantine.
// 7. No write over SCIM, by an administrator or by an agent, changes what an
//    agent counts as while nobody has assessed it, nor its compromise mark,
//    however the member is spelled.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const door = require('./agent_door_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_scim_resource',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const AGENT = 'urn:ietf:params:scim:schemas:core:2.0:Agent';
const EXT = 'urn:ietf:params:scim:schemas:extension:iya-sts:2.0:Agent';
const GOV = 'urn:ietf:params:scim:schemas:extension:agent:2.0:Governance';
const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
const SCOPE = 'scim:read scim:write';
const MANAGE = 'admin:read admin:write';
const job = kit.counter(log);

function patch(path, value) {
  log.debug('Entering patch(). ' + path);
  log.debug('Leaving patch().');
  return { schemas: [PATCH], Operations: [{ op: 'replace', path: path,
    value: value }] };
}

async function governance(R, admin, steward, id, register) {
  log.debug('Entering governance().');
  const state = function (to, reason) {
    return patch(GOV + ':lifecycleState', reason ?
      { state: to, reason: reason } : { state: to });
  };
  const at = '/Agents/' + id;
  await kit.refusedAs(R.base, 'STS-AGENT-0739', function () {
    return admin('PATCH', at, state('quarantined'));
  }, (r) => r.status === HttpStatus.BAD_REQUEST);
  await R.set('scim.agentGovernance', true);
  const read = await admin('GET', at);
  job.check('6. a restricted agent is active, with that reason', function () {
    const said = read.json[GOV].lifecycleState;
    assert.strictEqual(said.state, 'active', read.text);
    assert.strictEqual(said.reason, 'restricted', read.text);
  });
  const seen = [];
  const answers = [];
  for (const one of [state('quarantined', 'An indicator'), state('active'),
    state('suspended'), state('active')]) {
    answers.push((await admin('PATCH', at, one)).status);
    seen.push((await register()).lifecycle);
    if (seen.length === 1) {
      const released = await steward('PATCH', at, state('suspended'));
      job.check('6. its owner does not release it', function () {
        assert.strictEqual(released.status, HttpStatus.FORBIDDEN,
                           released.text);
      });
    }
  }
  job.check('6. a state is the register\'s act, and one it does not allow ' +
    'is refused', function () {
    assert.deepStrictEqual(seen, ['quarantined', 'quarantined', 'suspended',
      'restricted']);
    assert.strictEqual(answers[1], HttpStatus.BAD_REQUEST, answers.join());
  });
  log.debug('Leaving governance().');
}

// What an agent counts as and its mark are a Security Administrator's, at
// /admin-api. `writers` are the callers, each holding ADMIN_WRITE, and `own`
// the agent that one of them is.
async function riskIsNotHere(R, writers, resource, own) {
  log.debug('Entering riskIsNotHere().');
  const target = await writers.administrator('POST', '/Agents',
    Object.assign({}, resource, { displayName: 'Assessed elsewhere' }));
  assert.strictEqual(target.status, HttpStatus.CREATED, target.text);
  const id = target.json.id;
  const stands = async function (which) {
    const r = await kit.call('GET', R.base + '/admin-api/agent-risk?agent=' +
      which);
    const entry = await kit.call('GET', R.base + '/admin-api/agents?agent=' +
      which);
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    return [r.json.risk.level, r.json.risk.compromised,
            entry.json.agent.unassessedRisk || ''];
  };
  await kit.admin(R.base, '/agents/setUnassessedRisk',
    { id: id, risk: 'refuse' });
  await kit.admin(R.base, '/agent-risk/compromise', { agent: id });
  const before = await stands(id);
  assert.deepStrictEqual(before.slice(0, 2), ['REFUSE', true]);
  const values = { unassessedRisk: 'LOW', stsAgentUnassessedRisk: 'LOW',
    risk: 'LOW', compromised: false, stsAgentCompromised: '' };
  const said = [];
  const born = [];
  for (const who of Object.keys(writers)) {
    const write = writers[who];
    const full = Object.assign({}, resource, values, {
      [EXT]: Object.assign({}, resource[EXT], values) });
    const answers = [['PUT', await write('PUT', '/Agents/' + id, full)]];
    for (const name of Object.keys(values)) {
      for (const path of [name, EXT + ':' + name]) {
        answers.push([path, await write('PATCH', '/Agents/' + id,
          patch(path, values[name]))]);
      }
    }
    answers.push(['no path', await write('PATCH', '/Agents/' + id, {
      schemas: [PATCH], Operations: [{ op: 'replace', value: values }] })]);
    // A new one that would say HIGH of itself, or that it is compromised.
    const made = await write('POST', '/Agents', Object.assign({}, full, {
      displayName: 'Born ' + who, unassessedRisk: 'HIGH', compromised: true,
      stsAgentUnassessedRisk: 'HIGH', stsAgentCompromised: 'TRUE',
      [EXT]: Object.assign({}, full[EXT], { unassessedRisk: 'HIGH',
        compromised: true, stsAgentUnassessedRisk: 'HIGH',
        stsAgentCompromised: 'TRUE' }) }));
    answers.push(['POST', made]);
    if (made.status === HttpStatus.CREATED) {
      born.push([who].concat(await stands(made.json.id)));
    }
    for (const one of answers) {
      const now = await stands(id);
      if (JSON.stringify(now) !== JSON.stringify(before)) {
        said.push(who + ' ' + one[0] + ' ' + one[1].status + ' ' + now);
      }
    }
    log.info(who + ': ' + answers.map((one) => one[0] + ' ' +
      one[1].status).join(', '));
  }
  const mine = await stands(own);
  for (const name of Object.keys(values)) {
    const r = await writers.agent('PATCH', '/Agents/' + own,
      patch(EXT + ':' + name, name === 'compromised' ? true : 'HIGH'));
    const now = await stands(own);
    if (JSON.stringify(now) !== JSON.stringify(mine)) {
      said.push('the agent on itself ' + name + ' ' + r.status + ' ' + now);
    }
  }
  job.check('7. no PUT or PATCH changes what an agent counts as or its ' +
    'mark', function () {
    assert.deepStrictEqual(said, []);
  });
  job.check('7. and one registered over SCIM has the realm\'s, and no mark',
    function () {
      assert.ok(born.some((one) => one[0] === 'administrator'),
        'the administrator registered none');
      born.forEach(function (one) {
        assert.deepStrictEqual(one.slice(1), ['LOW', false, '']);
      });
    });
  log.debug('Leaving riskIsNotHere().');
}

async function test() {
  log.debug('Entering test().');
  const R = await door.realm(root, 'agsc', SCOPE.split(' '));
  const scim = function (token) {
    return function (method, path, body) {
      return kit.call(method, R.base + '/scim/v2' + path, body, {
        authorization: 'Bearer ' + token,
        'Content-Type': 'application/scim+json' });
    };
  };
  const forbidden = function (r) {
    return r.status === HttpStatus.FORBIDDEN;
  };
  const owner = await R.person('owner');
  const sponsor = await R.person('sponsor');
  const other = await R.person('other');
  const provisioner = await R.client('provisioner');
  const plain = await R.client('plain');
  const own = await R.client('agent', {
    oauthAllowedScope: SCOPE.split(' ').concat(MANAGE.split(' ')),
    oauthDelegatedPermission: ['urn:sts:admin-api:admin:read',
      'urn:sts:admin-api:admin:write'] });
  for (const one of [provisioner, own]) {
    await kit.admin(R.base, '/roles/add-member', { role: 'ADMIN_WRITE',
      kind: 'application', member: one });
  }
  const admin = scim(await R.clientToken(provisioner, SCOPE));
  const bare = scim(await R.clientToken(plain, SCOPE));

  const off = await admin('GET', '/Agents');
  const offTypes = await admin('GET', '/ResourceTypes');
  job.check('1. off by default: 501, and not in discovery', function () {
    assert.strictEqual(off.status, HttpStatus.NOT_IMPLEMENTED, off.text);
    assert.strictEqual(offTypes.text.indexOf('Agent'), -1, offTypes.text);
  });
  await R.set('scim.agents', true);
  const type = await admin('GET', '/ResourceTypes/Agent');
  const schema = await admin('GET', '/Schemas/' + AGENT);
  job.check('2. on: the resource type and the schema are published',
    function () {
      assert.strictEqual(type.json.schema, AGENT, type.text);
      assert.strictEqual(schema.status, HttpStatus.OK, schema.text);
    });

  const idOf = async function (username) {
    const r = await admin('GET', '/Users?filter=' + encodeURIComponent(
      'userName eq "' + username + '"'));
    assert.strictEqual(r.json.totalResults, 1, r.text.slice(0, 400));
    return r.json.Resources[0].id;
  };
  const ownerId = await idOf(owner.username);
  const resource = { schemas: [AGENT, EXT], displayName: 'Tour guide',
    active: true, owners: [{ value: ownerId }],
    [EXT]: { sponsor: await idOf(sponsor.username), purpose: 'tours' } };
  await kit.refusedAs(R.base, 'STS-AGENT-0670', function () {
    return bare('POST', '/Agents', resource);
  }, forbidden);
  const made = await admin('POST', '/Agents', resource);
  const id = made.json.id;
  const register = async function () {
    const r = await kit.call('GET', R.base + '/admin-api/agents?agent=' + id);
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
    return r.json.agent;
  };
  const held = await register();
  job.check('2. an administrator registers one, active in the register',
    function () {
      assert.strictEqual(made.status, HttpStatus.CREATED, made.text);
      assert.strictEqual(held.lifecycle, 'active');
      assert.strictEqual(held.owner.toLowerCase(), owner.dn.toLowerCase());
      assert.strictEqual(held.createdBy, provisioner);
    });

  for (const one of [['PATCH', patch('displayName', 'Taken')], ['DELETE'],
    ['PUT', Object.assign({}, resource, { displayName: 'Taken' })]]) {
    await kit.refusedAs(R.base, 'STS-AGENT-0670', function () {
      return bare(one[0], '/Agents/' + id, one[1]);
    }, forbidden);
  }
  const read = await bare('GET', '/Agents/' + id);
  job.check('3. scim:write alone changes and reads nothing', function () {
    assert.ok(forbidden(read), read.text);
  });
  const steward = scim(await R.personToken(owner.username, SCOPE));
  const stranger = scim(await R.personToken(other.username, SCOPE));
  const renamed = await steward('PATCH', '/Agents/' + id,
    patch('displayName', 'By its owner'));
  const listed = await steward('GET', '/Agents');
  const strange = await stranger('PATCH', '/Agents/' + id,
    patch('displayName', 'Taken'));
  job.check('3. its owner changes it and lists none; a stranger does ' +
    'neither', function () {
    assert.strictEqual(renamed.status, HttpStatus.OK, renamed.text);
    assert.ok(forbidden(listed), listed.text.slice(0, 300));
    assert.ok(forbidden(strange), strange.text.slice(0, 300));
  });

  await R.policy('access-control', { ownerAgentActions: 'read, suspend' });
  const narrowed = await steward('PATCH', '/Agents/' + id,
    patch('displayName', 'Against the policy'));
  const still = await steward('GET', '/Agents/' + id);
  await R.policy('access-control', null);
  job.check('3. what the access policy takes from owners, it cannot do',
    function () {
      assert.ok(forbidden(narrowed), narrowed.text.slice(0, 300));
      assert.strictEqual(still.json.displayName, 'By its owner', still.text);
    });

  await kit.admin(R.base, '/agents/issueCredential', { id: id,
    kind: 'oauth-client', ref: own });
  await kit.host(R.base, owner.dn, own);
  const itself = scim(await R.clientToken(own, SCOPE));
  const otherId = await idOf(other.username);
  for (const one of [patch('displayName', 'Mine'),
    patch('owners', [{ value: otherId }]),
    patch(EXT + ':sponsor', otherId)]) {
    await kit.refusedAs(R.base, 'STS-AGENT-0004', function () {
      return itself('PATCH', '/Agents/' + id, one);
    }, forbidden);
  }
  const after = await register();
  job.check('4. an agent changes neither itself nor its owner and sponsor',
    function () {
      assert.strictEqual(after.displayName, 'By its owner');
      assert.strictEqual(after.owner, held.owner);
      assert.strictEqual(after.sponsor, held.sponsor);
    });

  // The management API is the other door an agent's own token opens.
  const manager = await R.clientToken(own, MANAGE, R.base + '/admin-api');
  const manage = function (path, body) {
    return kit.call('POST', R.base + '/admin-api' + path, body,
      { authorization: 'Bearer ' + manager });
  };
  const team = R.id + '-team';
  await kit.admin(R.base, '/groups/create', { group: team,
    members: [other.dn] });
  const dn = other.dn.split(',').slice(2).join(',');
  await kit.refusedAs(R.base, 'STS-AGENT-0680', function () {
    return manage('/users/disable', { user: owner.username });
  }, forbidden);
  await kit.refusedAs(R.base, 'STS-AGENT-0680', function () {
    return itself('PATCH', '/Users/' + ownerId, patch('active', false));
  }, forbidden);
  // A group owns it from here on.
  await kit.admin(R.base, '/agents/update', { id: id,
    owner: 'cn=' + team + ',ou=groups,' + dn });
  for (const one of [['/users/disable', { user: sponsor.username }],
    ['/users/set-mail', { user: other.dn, mail: 'a@example.net' }],
    ['/mfa/require-mfa', { user: other.username }],
    ['/groups/add-member', { group: team, member: own }]]) {
    await kit.refusedAs(R.base, 'STS-AGENT-0680', function () {
      return manage(one[0], one[1]);
    }, forbidden);
  }
  // Over SCIM, the same agent and who is in a group.
  const guests = R.id + '-guests';
  await kit.admin(R.base, '/groups/create', { group: guests,
    members: [other.dn] });
  const groupAt = async function (name) {
    const r = await admin('GET', '/Groups?filter=' + encodeURIComponent(
      'displayName eq "' + name + '"'));
    assert.strictEqual(r.json.totalResults, 1, r.text.slice(0, 400));
    return '/Groups/' + r.json.Resources[0].id;
  };
  const third = await R.person('third');
  const join = { schemas: [PATCH], Operations: [{ op: 'add',
    path: 'members', value: [{ value: await idOf(third.username) }] }] };
  const teamAt = await groupAt(team);
  for (const one of [['PATCH', teamAt, join], ['DELETE', teamAt],
    ['PATCH', '/Users/' + otherId, patch('title', 'Mine')]]) {
    await kit.refusedAs(R.base, 'STS-AGENT-0680', function () {
      return itself(one[0], one[1], one[2]);
    }, forbidden);
  }
  const joined = await itself('PATCH', await groupAt(guests), join);
  job.check('4. nor who is in the group that owns it; it changes who ' +
    'is in another', function () {
    assert.ok([HttpStatus.OK, HttpStatus.NO_CONTENT]
      .indexOf(joined.status) >= 0, joined.text.slice(0, 400));
  });
  const boss = await R.person('boss');
  // Signed in first: an administrator is asked for a second factor, and
  // what a caller holds is read when the write is made.
  const chief = scim(await R.personToken(boss.username, SCOPE));
  await kit.admin(R.base, '/rbac/grant', { username: boss.username,
    role: 'write' });
  const both = [await chief('PATCH', teamAt, join),
    await chief('PATCH', '/Users/' + otherId, patch('title', 'Owner'))];
  job.check('4. a person who is an administrator changes both', function () {
    both.forEach(function (r) {
      assert.ok([HttpStatus.OK, HttpStatus.NO_CONTENT]
        .indexOf(r.status) >= 0, r.text.slice(0, 400));
    });
  });
  // Not `third`, who is in the group that owns the agent by now.
  const fourth = await R.person('fourth');
  const freely = await manage('/users/set-attribute', {
    user: fourth.username, attribute: 'title', value: 'Guide' });
  job.check('4. nor, in the management API, who answers for it; it writes ' +
    'another person', function () {
    assert.strictEqual(freely.status, HttpStatus.OK,
      freely.text.slice(0, 400));
  });

  await riskIsNotHere(R, { administrator: admin, agent: itself }, resource,
    id);

  const seen = [];
  for (const active of [false, true]) {
    await admin('PATCH', '/Agents/' + id, patch('active', active));
    seen.push((await register()).lifecycle);
  }
  await kit.admin(R.base, '/agents/restrict', { id: id });
  for (const active of [true, false, true]) {
    await admin('PATCH', '/Agents/' + id, patch('active', active));
    seen.push((await register()).lifecycle);
  }
  await governance(R, admin, steward, id, register);
  const gone = await admin('DELETE', '/Agents/' + id);
  seen.push((await register()).lifecycle);
  const missing = await admin('GET', '/Agents/' + id);
  job.check('5. active suspends and resumes, DELETE terminates', function () {
    assert.deepStrictEqual(seen, ['suspended', 'active', 'restricted',
      'suspended', 'restricted', 'terminated']);
    assert.strictEqual(gone.status, HttpStatus.NO_CONTENT, gone.text);
    assert.strictEqual(missing.status, HttpStatus.NOT_FOUND, missing.text);
  });
  log.info(job.checks + ' checks passed.');
  log.debug('Leaving test().');
  return R;
}

door.main(log, test);
