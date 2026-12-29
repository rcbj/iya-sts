// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_grant_kit.js
//
// ===========================================================================
// WHAT `workload_grant.js` AND `identity_assertion_grant.js` SHARE (#3028,
// section 20). NOT A TEST ITSELF (`tests/run.js`'s NOT_A_TEST names it).
//
// `child(main, prefix, least)` answers a test's `run`: it starts `main` in a
// process of its own, whose stores nothing else has written to, and reports
// its findings. `world()` is called in that process: a person, an agent with
// a client and a host, a delegation, a federation relationship, an outside
// issuer with its own key, and `refusedFor()`, which asks one question of
// `AgentPlatformGrant.redeem()`. `policy()` writes the realm's agent policy.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'agent_grant_kit',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const ISSUER = 'https://sts.agk.test';

// The environment of a child that writes its findings to `out`.
function environment(out) {
  log.debug('Entering environment().');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/
      .test(key)) {
      clean[key] = process.env[key];
    }
  });
  log.debug('Leaving environment().');
  return Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
    // `read` is the operation these agents run with nobody asked.
    STS_AGENTS_OPERATION_CLASSES: 'read=read',
    AGK_ROOT: ROOT, AGK_OUT: out });
}

function child(main, prefix, least) {
  log.debug('Entering child(). ' + prefix);
  log.debug('Leaving child().');
  return async function run(t) {
    log.debug('Entering run().');
    const out = path.join(os.tmpdir(), prefix + '-' + process.pid + '-' +
      Date.now() + '.json');
    const result = childProcess.spawnSync(process.execPath,
      ['-e', '(' + main.toString() + ')()'], {
        env: environment(out), encoding: 'utf8', timeout: 180000, cwd: ROOT
      });
    let findings = null;
    try {
      findings = JSON.parse(fs.readFileSync(out, 'utf8'));
      fs.unlinkSync(out);
    } catch (e) {
      log.debug('Caught in run(): ' + ((e && e.message) || e));
    }
    if (t.check(Array.isArray(findings) && findings.length >= least,
      'the child process reported every finding',
      'exit ' + result.status + ' ' + (findings || []).length + ' ' +
        String(result.stderr || '').slice(-800)) || findings) {
      findings.forEach(function (one) {
        t.check(one.ok, one.what, one.detail);
      });
    }
    log.debug('Leaving run().');
  };
}

// Runs `body(world)` in the child and writes what it found.
function inChild(body) {
  log.debug('Entering inChild().');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const done = function () {
    fs.writeFileSync(process.env.AGK_OUT, JSON.stringify(findings));
    process.exit(0);
  };
  log.debug('Leaving inChild().');
  return Promise.resolve().then(function () {
    return body(world(note));
  }).then(done, function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    done();
  });
}

function world(note) {
  log.debug('Entering world().');
  require(ROOT + '/common/protocol_stack');
  const load = function (name) {
    return require(ROOT + '/' + name);
  };
  const outside = load('tests/protocol/agent_platform_kit.js');
  const ldap = load('ldap/ldap_server');
  const applications = load('common/applications');
  const agents = load('common/agents');
  const delegations = load('common/agent_delegations');
  const hosts = load('common/agent_hosts');
  const platforms = load('common/agent_platforms');
  const federation = load('federation/federation');
  const Grant = load('oauth-oidc/agent_platform_grant');
  const stamp = Date.now().toString(36);
  const AUDIENCE = 'https://records.example/agk-' + stamp;
  const READ = 'records.read';
  const WRITE = 'records.write';

  const must = function (made, what) {
    note(made && made.ok === true, 'fixture: ' + what,
      JSON.stringify(made).slice(0, 600));
    return made;
  };
  const person = function (name) {
    return ldap.createUser(name + '-' + stamp, { invent: false,
      attributes: { cn: name, givenName: name, sn: 'Agk',
                    mail: name + '-' + stamp + '@example.test' } }).dn;
  };
  const alice = person('alice');
  const bob = person('bob');
  must(applications.createApplication({ identifier: 'agk-tool-' + stamp,
    protocols: ['oauth2'], fields: { oauthClientId: ['agk-tool-' + stamp],
      oauthAudience: [AUDIENCE] } }), 'the resource');
  // An agent, its client and the host bound to that client.
  const agent = function (name) {
    const client = 'agk-' + name + '-' + stamp;
    must(applications.createApplication({ identifier: client,
      protocols: ['oauth2'], fields: { oauthClientId: [client],
        oauthAllowedScope: [READ, WRITE] } }), name + '\'s client');
    const id = must(agents.act('create', { owner: 'alice-' + stamp,
      sponsor: 'alice-' + stamp, purpose: name }, 'agk'),
    'the agent ' + name).agent.id;
    must(agents.act('activate', { id: id }, 'agk'), name + ' is active');
    must(agents.act('issueCredential', { id: id, kind: 'oauth-client',
      ref: client }, 'agk'), name + ' holds its client');
    const host = must(hosts.create({ administrator: true, name: 'agk',
      realm: 'example' }, { displayName: name, owners: [alice],
      clientId: client }), name + '\'s host').host.id;
    return { id: id, urn: 'urn:uuid:' + id, client: client, host: host };
  };
  const delegate = function (from, to, extra) {
    return must(delegations.grant(Object.assign({ delegator: from,
      delegate: to.urn, sponsor: from, scopes: [READ],
      heldScopes: [READ, WRITE], audiences: [AUDIENCE],
      resources: [AUDIENCE], operations: ['read'],
      expiresAt: '2099-01-01T00:00:00Z' },
    extra || {})), 'a delegation').relationship.id;
  };
  const register = function (body) {
    return must(platforms.act('register', Object.assign({
      scopes: [READ, WRITE], audiences: [AUDIENCE] },
    body.firstUse ? { operations: ['read'] } : {}, body), 'agk'),
    'the registration ' + body.name).platform;
  };
  const JKT = 'A'.repeat(43);
  // One request, asked as the token endpoint would ask it.
  const ask = function (assertion, extra) {
    return Grant.redeem(Object.assign({ assertion: assertion,
      issuer: ISSUER, clientId: '', scope: READ,
      resources: [AUDIENCE], jkt: JKT, x5t: '',
      request: null }, extra || {}));
  };
  const refusedFor = async function (what, code, assertion, extra) {
    const got = await ask(assertion, extra);
    note(got.ok === false && got.code === code && !!got.sentence &&
      got.sentence.indexOf('STS-') < 0, what + ' is refused',
    'wanted ' + code + ', got ' + JSON.stringify(got).slice(0, 500));
    return got;
  };
  const accepted = async function (what, assertion, extra) {
    const got = await ask(assertion, extra);
    note(got.ok === true, what, JSON.stringify(got).slice(0, 500));
    return got.grant || null;
  };
  // The realm's `agent-authorization` from its template, with `params`.
  const policy = function (params, enabled) {
    const built = load('xacml/xacml_templates').build('agent-authorization',
      params || {}, { name: 'agent-authorization' });
    const written = load('xacml/xacml_store').write('agent-authorization',
      load('xacml/xacml_xml').writePolicy(built.policy),
      { enabled: enabled !== false, isRoot: false });
    must(written, 'the realm\'s agent policy');
  };
  // An agent that was suspended, as an administrator puts it back: resuming
  // it resumes neither its credentials nor its delegations.
  const revive = function (agent, row) {
    const resumed = must(agents.act('resume', { id: agent.id }, 'agk'),
      'resume');
    resumed.agent.credentials.forEach(function (cred) {
      if (cred.status === 'suspended') {
        must(agents.act('activateCredential', { id: agent.id,
          credential: cred.id }, 'agk'), 'its ' + cred.kind);
      }
    });
    must(delegations.resume(row), 'its delegation');
  };
  // Takes the operations off a stored row, as one written before they were
  // required has none, and answers the way to put them back.
  const unlisted = function (kind, id, attribute) {
    const credentials = load('common/credentials');
    const store = kind === 'AgentPlatform' ? credentials.agentPlatformStore
      : credentials.delegationStore;
    const had = store('list' + kind + 'Entries', []).filter(function (one) {
      return String(one.attributes.cn) === id;
    })[0].attributes;
    const less = Object.keys(had).reduce(function (out, name) {
      return name.toLowerCase() === attribute.toLowerCase() ? out
        : Object.assign(out, { [name]: had[name] });
    }, {});
    const write = function (attributes) {
      return store('write' + kind + 'Entry', [id, attributes]);
    };
    note(Object.keys(less).length === Object.keys(had).length - 1 &&
      write(less) !== false, 'fixture: ' + id + ' lists no operation');
    return function () {
      write(had);
    };
  };
  // Writes one attribute of a stored entry as it is, past the register's own
  // checks, as a directory client or an import could. Answers how to put the
  // entry back.
  const stored = function (kind, id, attribute, values) {
    const store = load('common/credentials').agentPlatformStore;
    const had = store('list' + kind + 'Entries', []).filter(function (one) {
      return String(one.attributes.cn) === id;
    })[0].attributes;
    const write = function (attributes) {
      return store('write' + kind + 'Entry', [id, attributes]);
    };
    const others = Object.keys(had).filter(function (name) {
      return name.toLowerCase() !== attribute.toLowerCase();
    }).reduce(function (out, name) {
      return Object.assign(out, { [name]: had[name] });
    }, {});
    note(write(Object.assign(others, { [attribute]: values })) !== false,
      'fixture: ' + id + ' is written with that ' + attribute);
    return function () {
      write(had);
    };
  };
  log.debug('Leaving world().');
  return { note: note, must: must, load: load, outside: outside,
           stamp: stamp, AUDIENCE: AUDIENCE, READ: READ, WRITE: WRITE,
           JKT: JKT, ISSUER: ISSUER, alice: alice, bob: bob, person: person,
           agent: agent, delegate: delegate, register: register, ask: ask,
           refusedFor: refusedFor, accepted: accepted, agents: agents,
           policy: policy, hosts: hosts, unlisted: unlisted,
           stored: stored,
           revive: revive,
           delegations: delegations, platforms: platforms,
           federation: federation };
}

module.exports = { child: child, inChild: inChild, environment: environment,
                   ROOT: ROOT };
