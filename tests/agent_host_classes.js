// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_host_classes.js
//
// ===========================================================================
// AN AGENT HOST'S OWN OPERATION CLASSES, OVER THE REALM'S (#3584), over the
// real agent register, hosts, delegations, sessions and agent decision, in a
// realm of its own. Every assertion is on what this test made.
//
// 1. The realm's classes alone, for an agent whose host names none.
// 2. A host that names one operation: that operation takes the host's class,
//    a stricter one and a laxer one, and the others keep the realm's.
// 3. A chain across two hosts, the strict one above and then below: either
//    order needs an approval at the issuance that makes the hop, and two lax
//    hosts do not. A call made on the hop reads its own agent's hosts only
//    (rcbj, 2026-12-30, #3689), so the strict host above does not ask there.
// 4. An agent on no host, under a host above, and above one: the realm's
//    class counts for it (`classesFor()`, the walk a door without a question
//    asks), at the issuance; a call on the hop below it is decided by the
//    lax host it runs on (#3689).
// 5. A host whose classes cannot be read refuses (STS-AGENT-1011), and so
//    does one the store does not return.
// 6. The register's checks: the shape (STS-AGENT-1010), a Security
//    Administrator's act, an operator never (STS-AGENT-1012), a string as
//    one entry, an empty list giving the realm's back, two writers merged.
// 7. Two-person approval holds a change of the classes and not their
//    resending.
// 8. The one resolver: no module but `agent_operations.ts` reads the realm's
//    setting, and `ofRealm()` is asked only where the realm's layer is meant.
// 9. (#3589) A host's classes reach only an agent holding a credential on
//    it: asked through a lax host's enforcement point, an agent on no host
//    keeps the realm's class.
// 10. (#3589) Only an ACTIVE credential brings a host's classes: an agent
//    above whose one credential is suspended relaxes nothing.
// 11. (#3589) Pointing a host with classes at another application is the
//    Security Administrator's (STS-AGENT-0514, STS-AGENT-1012), and held.
// 12. (#3589) A name added to a lax host's application later, and a client
//    of it bound to an agent since, take the host's classes only where
//    they ask for more, until a Security Administrator sends them again,
//    which is held.
// 13. (#3589) `classesFor()` takes in the door's host where it is stricter.
// 14. (#3589) The portal offers no operation when the classes cannot be
//    read.
// 15. (#3589) A held class change rests on where the host points, though it
//    has no classes yet: pointing it elsewhere before approval makes the
//    approval stale.
// 16. (#3589) It rests on whom the classes would reach too, and the
//    approver is shown it: an agent bound to a client of the host since
//    makes the approval stale.
// 17. (#3589) Two copies, one with the classes changed and one pointed
//    elsewhere, merge into one copy's classes, application and reach, in
//    either order, and the change dropped is an audit row.
// 18. (#3589) An owner's routine edit, which sends no classes, still needs
//    no Security Administrator after an agent is bound since.
// 19. (#3586) A GNAP client's host: an agent whose credential names an
//    application with no OAuth client id by its identifier, as a GNAP
//    client's does, takes the host's classes once they are set.
// 20. (#3586) A host with classes and no supervisors of its own makes a
//    change of its application's names, and the application's delete, a
//    Security Administrator's act, REFUSED under two-person approval where
//    another administrator could decide it (STS-AGENT-1047, never held, so
//    no approval carries one), naming the host's change first; run on one
//    administrator's word where nobody else could, and with it off.
// 21. (#3586) A client id leaving the application, and the application
//    deleted, keep a strict host's class for the agents it was issued on,
//    as a hold there does; made again, the host is theirs again; a lax
//    host left relaxes nothing.
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const world = require('./tools/agent_authz_world');
const question = require('../common/agent_question');
const operations = require('../common/agent_operations');
const config = require('../common/config');

const log = require('bunyan').createLogger({ name: 'agent_host_classes',
  level: process.env.LOG_LEVEL || 'info' });

// The realm's table for every case: `send` runs alone, `archive` is
// reversible, `wipe` needs an approval.
const REALM = 'read=read,list=read,openid=read,send=read,' +
  'archive=reversible,wipe=consequential';
const OPERATIONS = ['read', 'list', 'send', 'archive', 'wipe'];
const SECURITY = { standing: ['administrator', 'security-administrator'],
  kind: 'person', name: 'the-security-admin', dn: 'uid=sec,o=test',
  keys: ['uid=sec,o=test'], door: 'admin-api' };
const ADMIN = { standing: ['administrator'], kind: 'person',
  name: 'the-admin', dn: 'uid=adm,o=test', keys: ['uid=adm,o=test'],
  door: 'admin-api' };
const STRICT = ['send=consequential'];
const LAX = ['send=read'];

// What the decision says of one operation: whether it runs, and the classes
// it was given.
function asked(k, urn, operation, over) {
  log.debug('Entering asked(). ' + operation);
  const got = world.ask(k, urn, Object.assign({ operation: operation },
    over || {}));
  const words = got && got.facts && Array.isArray(got.facts.classes)
    ? operations.wordsFor(got.facts.classes, operation).sort() : null;
  log.debug('Leaving asked().');
  return { permit: !!(got && got.permit), code: got ? got.code : '',
           words: words, got: got };
}

// What the issuance that makes a hop says of one operation: the whole
// stored chain, as every door that issues gathers it (#3689).
function issued(k, urn, relationshipId, operation) {
  log.debug('Entering issued(). ' + operation);
  const verdicts = require('../xacml/agent_verdicts');
  const about = question.gather({ agentId: urn,
    relationshipId: relationshipId, door: 'oauth', grant: 'token-exchange' });
  const got = verdicts.ask({ action: verdicts.ACTION.ISSUE, about: about,
    questions: [{ operation: operation, resource: world.RESOURCE }] });
  const words = about.ok === true
    ? operations.wordsFor(about.facts.classes, operation).sort() : null;
  log.debug('Leaving issued().');
  return { permit: got.ok === true && !got.dropped.length,
    reason: got.refused ? got.refused.reason : '', words: words };
}

function classes(k, hostId, list) {
  log.debug('Entering classes(). ' + hostId);
  world.must(k.hosts.update(SECURITY, hostId, { operationClasses: list }),
    'host classes');
  log.debug('Leaving classes().');
}

// A chain: the owner to `top`, `top` to `below`; `below` acts on it.
function chain(k, owner, top, below) {
  log.debug('Entering chain().');
  const first = world.grant(k, owner.dn, top.urn, { depth: 2,
    delegates: [below.urn], operations: OPERATIONS });
  const link = world.grant(k, top.urn, below.urn, { parent: first.id,
    sponsor: owner.dn, operations: OPERATIONS });
  world.session(k, below.urn, link.id);
  log.debug('Leaving chain().');
  return link;
}

function realmOnly(t, k) {
  log.debug('Entering realmOnly().');
  t.log.info('=== 1. the realm alone ===');
  const w = world.ready(k, { operations: OPERATIONS });
  const send = asked(k, w.agent.urn, 'send');
  t.check(send.permit && JSON.stringify(send.words) === '["read"]',
    '1. send is the realm\'s read, and runs alone', JSON.stringify(send));
  const wipe = asked(k, w.agent.urn, 'wipe');
  t.check(!wipe.permit && JSON.stringify(wipe.words) === '["consequential"]',
    '1. wipe is the realm\'s consequential, and asks', JSON.stringify(wipe));
  log.debug('Leaving realmOnly().');
  return w;
}

function oneOperation(t, k, w) {
  log.debug('Entering oneOperation().');
  t.log.info('=== 2. a host that names one operation ===');
  classes(k, w.agent.host, STRICT);
  const send = asked(k, w.agent.urn, 'send');
  t.check(!send.permit && JSON.stringify(send.words) === '["consequential"]',
    '2. send takes the host\'s consequential, and asks',
    JSON.stringify(send));
  const archive = asked(k, w.agent.urn, 'archive');
  t.check(archive.permit && JSON.stringify(archive.words) ===
    '["reversible"]', '2. archive keeps the realm\'s reversible',
  JSON.stringify(archive));
  const list = asked(k, w.agent.urn, 'list');
  t.check(list.permit && JSON.stringify(list.words) === '["read"]',
    '2. list keeps the realm\'s read', JSON.stringify(list));
  classes(k, w.agent.host, ['wipe=read']);
  const wipe = asked(k, w.agent.urn, 'wipe');
  t.check(wipe.permit && JSON.stringify(wipe.words) === '["read"]',
    '2. a host\'s class replaces the realm\'s, laxer too',
    JSON.stringify(wipe));
  const back = asked(k, w.agent.urn, 'send');
  t.check(back.permit && JSON.stringify(back.words) === '["read"]',
    '2. an operation it no longer names is the realm\'s again',
    JSON.stringify(back));
  classes(k, w.agent.host, []);
  const none = asked(k, w.agent.urn, 'wipe');
  t.check(!none.permit && JSON.stringify(none.words) === '["consequential"]',
    '2. an empty list gives the realm\'s back', JSON.stringify(none));
  log.debug('Leaving oneOperation().');
}

function acrossHosts(t, k) {
  log.debug('Entering acrossHosts().');
  t.log.info('=== 3. a chain across two hosts ===');
  // [name, above, below, alone at the issuance, alone at a call]
  const orders = [
    ['strict above, lax below', STRICT, LAX, false, true],
    ['lax above, strict below', LAX, STRICT, false, false],
    ['lax above and below', LAX, LAX, true, true]];
  orders.forEach(function (row, i) {
    const owner = world.person(k, 'hc-owner-' + i);
    const top = world.agent(k, owner);
    const below = world.agent(k, owner);
    classes(k, top.host, row[1]);
    classes(k, below.host, row[2]);
    const link = chain(k, owner, top, below);
    const made = issued(k, below.urn, link.id, 'send');
    const strict = made.words && made.words.indexOf('consequential') >= 0;
    t.check(made.permit === row[3] && strict === !row[3],
      '3. ' + row[0] + (row[3] ? ': the issuance runs it alone'
        : ': the issuance needs an approval'), JSON.stringify(made));
    const send = asked(k, below.urn, 'send');
    const asks = send.words && send.words.indexOf('consequential') >= 0;
    t.check(send.permit === row[4] && asks === !row[4],
      '3. ' + row[0] + (row[4] ? ': a call on the hop runs alone'
        : ': a call on the hop needs an approval'), JSON.stringify(send));
  });
  log.debug('Leaving acrossHosts().');
}

function noHost(t, k) {
  log.debug('Entering noHost().');
  t.log.info('=== 4. an agent on no host ===');
  world.must(config.setOverride('agents.operationClasses',
    REALM.replace('send=read', 'send=consequential')), 'classes');
  try {
    const owner = world.person(k, 'hc-bare');
    const hosted = world.agent(k, owner);
    const bare = world.agent(k, owner, { host: false });
    classes(k, hosted.host, LAX);
    const under = chain(k, owner, hosted, bare);
    const words = (one) => operations.wordsFor(one || [], 'send').sort();
    const got = question.classesFor({ relationshipId: under.id });
    t.check(!!got && words(got).indexOf('consequential') >= 0 &&
      words(got).indexOf('read') >= 0,
    '4. on no host under a lax host, the realm\'s class counts too',
    JSON.stringify(got && words(got)));
    const owner2 = world.person(k, 'hc-bare2');
    const bareTop = world.agent(k, owner2, { host: false });
    const hostedBelow = world.agent(k, owner2);
    classes(k, hostedBelow.host, LAX);
    const over = chain(k, owner2, bareTop, hostedBelow);
    const above = question.classesFor({ relationshipId: over.id });
    t.check(!!above && words(above).indexOf('consequential') >= 0,
      '4. an agent on no host above a lax host: the realm\'s counts',
      JSON.stringify(above && words(above)));
    const made = issued(k, hostedBelow.urn, over.id, 'send');
    t.check(!made.permit && made.words.indexOf('consequential') >= 0,
      '4. and the issuance that makes the hop asks a person',
      JSON.stringify(made));
    const decided = asked(k, hostedBelow.urn, 'send');
    t.check(decided.permit && JSON.stringify(decided.words) === '["read"]',
      '4. while a call on the hop has the lax host\'s class it runs on ' +
      '(#3689)', JSON.stringify(decided));
    const alone = question.classesFor({ agentId: hostedBelow.urn });
    t.check(!!alone && JSON.stringify(words(alone)) === '["read"]',
      '4. the lax host alone is the host\'s class',
      JSON.stringify(alone && words(alone)));
  } finally {
    world.must(config.setOverride('agents.operationClasses', REALM),
      'classes');
  }
  log.debug('Leaving noHost().');
}

function unreadable(t, k, w) {
  log.debug('Entering unreadable().');
  t.log.info('=== 5. a host that cannot be read ===');
  const ask = function (change) {
    const deps = k.decision.AgentDecision.defaultDeps();
    const facts = question.AgentQuestion.defaultDeps();
    const real = facts.hosts();
    facts.hosts = function () {
      return Object.assign(Object.create(real), { get: change(real) });
    };
    deps.question = new question.AgentQuestion(facts);
    return world.ask(k, w.agent.urn, { operation: 'list',
      decision: new k.decision.AgentDecision(deps) });
  };
  const bad = ask(function (real) {
    return function (id, counted) {
      const got = real.get(id, counted);
      return got && got.ok ? { ok: true, host: Object.assign({}, got.host,
        { operationClasses: ['send=maybe'] }) } : got;
    };
  });
  t.check(bad && bad.permit === false && bad.code === 'STS-AGENT-1011',
    '5. classes that are not ones refuse (STS-AGENT-1011)',
    JSON.stringify(bad && { permit: bad.permit, code: bad.code }));
  const gone = ask(function () {
    return function () {
      return k.errorCodes.mark({ ok: false, errors: ['No such host.'] },
        'STS-AGENT-0248');
    };
  });
  t.check(gone && gone.permit === false && !!gone.code,
    '5. a host the store does not return refuses',
    JSON.stringify(gone && { permit: gone.permit, code: gone.code }));
  const fine = asked(k, w.agent.urn, 'list');
  t.check(fine.permit, '5. the host itself still answers',
    JSON.stringify(fine));
  log.debug('Leaving unreadable().');
}

function register(t, k, w) {
  log.debug('Entering register().');
  t.log.info('=== 6. the register ===');
  const id = w.agent.host;
  const codeOf = (got) => k.errorCodes.codeOf(got);
  const shapes = [['send=maybe'], ['=read'], [''], 'send', [7],
    { send: 'read' }, Array.from({ length: 65 }, (_, i) => 'op' + i + '=read'),
    ['x'.repeat(1030) + '=read']];
  shapes.forEach(function (one) {
    const got = k.hosts.update(SECURITY, id, { operationClasses: one });
    t.check(got.ok === false && codeOf(got) === 'STS-AGENT-1010',
      '6. refused: ' + JSON.stringify(one).slice(0, 40),
      JSON.stringify(got));
  });
  const one = k.hosts.update(SECURITY, id, { operationClasses: 'Send=READ' });
  t.check(one.ok === true && JSON.stringify(one.host.operationClasses) ===
    '["Send=read"]', '6. a string is one entry', JSON.stringify(one));
  const admin = k.hosts.update(ADMIN, id, { operationClasses: STRICT });
  t.check(admin.ok === false && codeOf(admin) === 'STS-AGENT-0514',
    '6. an administrator who is no Security Administrator is refused',
    JSON.stringify(admin));
  const same = k.hosts.update(ADMIN, id, { operationClasses: ['send=read'],
    displayName: 'renamed' });
  t.check(same.ok === true && same.host.displayName === 'renamed',
    '6. classes sent back as they are are not a change',
    JSON.stringify(same));
  const made = k.hosts.create(ADMIN, { displayName: 'with classes',
    owners: [w.owner.dn], clientId: 'nobody-' + Date.now(),
    operationClasses: STRICT });
  t.check(made.ok === false && codeOf(made) === 'STS-AGENT-0514',
    '6. nor creates a host with them', JSON.stringify(made));
  const operator = world.person(k, 'hc-operator');
  world.must(k.hosts.update(ADMIN, id, { operators: [operator.dn] }),
    'operator');
  const byOperator = k.hosts.update({ name: operator.dn, dn: operator.dn },
    id, { operationClasses: STRICT });
  t.check(byOperator.ok === false &&
    codeOf(byOperator) === 'STS-AGENT-1012',
  '6. an operator never changes them (STS-AGENT-1012)',
  JSON.stringify(byOperator));
  // Two copies of one host, as two nodes hold it: the classes changed on
  // one and the name on the other, merged either way round.
  const Hosts = k.hosts.constructor;
  const row = JSON.parse(JSON.stringify(k.hosts.deps.hosts.get(id)));
  const nodeOf = function () {
    const local = new Hosts(Object.assign({}, Hosts.localStores(),
      { applications: k.hosts.deps.applications }));
    local.deps.hosts.put(row.id, JSON.parse(JSON.stringify(row)));
    return local;
  };
  const here = nodeOf();
  const there = nodeOf();
  const a = here.update(SECURITY, id, { operationClasses: STRICT });
  const b = there.update(ADMIN, id, { displayName: 'second name' });
  t.check(a.ok && b.ok, 'fixture: each copy is changed',
    JSON.stringify([a, b]).slice(0, 400));
  const merge = Hosts.HOST_ROWS.mergeRow;
  const mine = here.deps.hosts.get(id);
  const theirs = there.deps.hosts.get(id);
  const both = [merge(mine, theirs), merge(theirs, mine)];
  t.check(both.every((one) => JSON.stringify(one.operationClasses) ===
    JSON.stringify(STRICT) && one.displayName === 'second name') &&
    JSON.stringify(both[0]) === JSON.stringify(both[1]),
  '6. classes on one copy and a rename on another are both kept',
  JSON.stringify(both.map((one) => [one.operationClasses,
    one.displayName])));
  const old = Object.assign({}, row, { revs: Object.assign({}, row.revs) });
  delete old.operationClasses;
  delete old.revs.operationClasses;
  t.check(Array.isArray(merge(old, old).operationClasses) &&
    merge(old, mine).operationClasses.length === 1,
  '6. a copy stored before #3584 merges as none',
  JSON.stringify(merge(old, mine).operationClasses));
  log.debug('Leaving register().');
}

// An agent ready to act for its owner: a delegation and a session.
function readied(k, owner, it) {
  log.debug('Entering readied().');
  const made = world.grant(k, owner.dn, it.urn, { operations: OPERATIONS });
  world.session(k, it.urn, made.id);
  log.debug('Leaving readied().');
  return made;
}

// A host of an application no agent holds, as an enforcement point\'s.
function pepHost(k, owner, list) {
  log.debug('Entering pepHost().');
  const client = 'hc-pep-' + Date.now() + '-' +
    crypto.randomBytes(3).toString('hex');
  world.application(k, client);
  const id = world.must(k.hosts.create(ADMIN, { displayName: 'pep',
    owners: [owner.dn], clientId: client }), 'pep host').host.id;
  classes(k, id, list);
  log.debug('Leaving pepHost().');
  return { id: id, client: client };
}

function doorOnly(t, k) {
  log.debug('Entering doorOnly().');
  t.log.info('=== 9. a host reaches only its own agents ===');
  const owner = world.person(k, 'hc-door');
  const z = world.agent(k, owner, { host: false });
  readied(k, owner, z);
  const pep = pepHost(k, owner, ['wipe=read']);
  const via = world.ask(k, z.urn, { operation: 'wipe' },
    { kind: 'pep', name: 'a-pep', clientId: pep.client });
  const words = via && via.facts && via.facts.classes
    ? operations.wordsFor(via.facts.classes, 'wipe').sort() : [];
  t.check(!!via && via.permit === false &&
    words.indexOf('consequential') >= 0,
  '9. through a lax host\'s enforcement point, wipe is still the realm\'s ' +
  'consequential for an agent with no credential there',
  JSON.stringify({ permit: via && via.permit, words: words }));
  log.debug('Leaving doorOnly().');
}

function activeOnly(t, k) {
  log.debug('Entering activeOnly().');
  t.log.info('=== 10. only an active credential brings a host ===');
  const owner = world.person(k, 'hc-active');
  const top = world.agent(k, owner);
  const below = world.agent(k, owner);
  classes(k, top.host, ['wipe=read']);
  classes(k, below.host, ['wipe=read']);
  const link = chain(k, owner, top, below);
  const before = question.classesFor({ relationshipId: link.id });
  const wordsOf = (got) => operations.wordsFor(got || [], 'wipe').sort();
  t.check(JSON.stringify(wordsOf(before)) === '["read"]',
    'fixture: two lax hosts make wipe read', JSON.stringify(wordsOf(before)));
  const rows = k.agents.list({ agent: top.id }).agent.credentials;
  const credential = rows.filter((row) => row.ref === top.client).pop();
  world.must(k.agents.act('suspendCredential', { id: top.id,
    credential: credential.id }, 'the-admin'), 'suspend');
  const after = question.classesFor({ relationshipId: link.id });
  t.check(!!after && wordsOf(after).indexOf('consequential') >= 0,
    '10. an agent above whose credential is suspended takes the realm\'s ' +
    'class, not its host\'s', JSON.stringify(wordsOf(after)));
  log.debug('Leaving activeOnly().');
}

function repointed(t, k) {
  log.debug('Entering repointed().');
  t.log.info('=== 11. pointing a host with classes elsewhere ===');
  const owner = world.person(k, 'hc-point');
  const it = world.agent(k, owner);
  classes(k, it.host, ['wipe=read']);
  const other = 'hc-other-' + Date.now();
  world.application(k, other);
  const codeOf = (got) => k.errorCodes.codeOf(got);
  const byAdmin = k.hosts.update(ADMIN, it.host, { clientId: other });
  t.check(byAdmin.ok === false && codeOf(byAdmin) === 'STS-AGENT-0514',
    '11. an administrator who is no Security Administrator is refused',
    JSON.stringify(byAdmin));
  const byApp = k.hosts.update(ADMIN, it.host, { application: other });
  t.check(byApp.ok === false && codeOf(byApp) === 'STS-AGENT-0514',
    '11. by its application too', JSON.stringify(byApp));
  const operator = world.person(k, 'hc-point-op');
  world.must(k.hosts.update(ADMIN, it.host, { operators: [operator.dn] }),
    'operator');
  const byOperator = k.hosts.update({ name: operator.dn, dn: operator.dn },
    it.host, { clientId: other });
  // The act is the Security Administrator's, whom an operator is not.
  t.check(byOperator.ok === false &&
    codeOf(byOperator) === 'STS-AGENT-0514',
  '11. an operator never (STS-AGENT-0514)', JSON.stringify(byOperator));
  const dual = require('../admin-core/dual_control');
  const control = new dual.DualControl(dual.DualControl.defaultDeps());
  const row = control.rowOf('updateAgentHost');
  t.check(row.when({ host: it.host, clientId: other }, {}) &&
    row.when({ host: it.host, application: other }, {}) &&
    !row.when({ host: it.host, application: it.client }, {}),
  '11. pointing it elsewhere is held, and naming its own application is ' +
  'not', '');
  const basis = row.basis({ host: it.host });
  t.check(basis.indexOf(it.client) >= 0,
    '11. what it points at is in what an approval rests on', basis);
  const bySecurity = k.hosts.update(SECURITY, it.host, { clientId: other });
  t.check(bySecurity.ok === true, '11. a Security Administrator may',
    JSON.stringify(bySecurity).slice(0, 300));
  log.debug('Leaving repointed().');
}

function namesAdded(t, k) {
  log.debug('Entering namesAdded().');
  t.log.info('=== 12. names added to a host\'s application later ===');
  const owner = world.person(k, 'hc-names');
  const y = world.agent(k, owner);
  classes(k, y.host, ['wipe=read']);
  const n = world.agent(k, owner, { host: false });
  readied(k, owner, n);
  const wipe = (urn) => asked(k, urn, 'wipe');
  const lone = wipe(n.urn);
  t.check(!lone.permit, 'fixture: on no host, wipe asks',
    JSON.stringify(lone.words));
  // An application's names are its own (#3586): its own application goes
  // before the lax host's takes the name.
  world.must(k.applications.deleteApplication(n.client,
    { actor: 'the-admin' }), 'its own application deleted');
  world.must(k.applications.updateApplication(y.client, {
    attribute: 'oauthClientId', mode: 'add', value: n.client }), 'add');
  t.check(k.hosts.hostForClient(n.client) === y.host,
    'fixture: the added name is on the lax host', '');
  const added = wipe(n.urn);
  t.check(!added.permit && added.words.indexOf('consequential') >= 0,
    '12. a client id added to the application later takes the host\'s ' +
    'laxer class only beside the realm\'s', JSON.stringify(added.words));
  const free = 'hc-free-' + Date.now();
  world.must(k.applications.updateApplication(y.client, {
    attribute: 'oauthClientId', mode: 'add', value: free }), 'add free');
  const m = world.agent(k, owner, { client: false });
  world.must(k.agents.act('issueCredential', { id: m.id,
    kind: 'oauth-client', ref: free }, 'the-admin'), 'bind');
  readied(k, owner, m);
  const bound = wipe(m.urn);
  t.check(!bound.permit && bound.words.indexOf('consequential') >= 0,
    '12. a client of the application bound to an agent since does not ' +
    'relax either', JSON.stringify(bound.words));
  const dual = require('../admin-core/dual_control');
  const control = new dual.DualControl(dual.DualControl.defaultDeps());
  const row = control.rowOf('updateAgentHost');
  t.check(row.when({ host: y.host, operationClasses: ['wipe=read'] }, {}),
    '12. sending the classes again, to take them in, is held', '');
  const byAdmin = k.hosts.update(ADMIN, y.host,
    { operationClasses: ['wipe=read'] });
  t.check(byAdmin.ok === false &&
    k.errorCodes.codeOf(byAdmin) === 'STS-AGENT-0514',
  '12. and is the Security Administrator\'s', JSON.stringify(byAdmin));
  classes(k, y.host, ['wipe=read']);
  const taken = wipe(n.urn);
  const takenToo = wipe(m.urn);
  t.check(taken.permit && takenToo.permit,
    '12. once a Security Administrator sends them again, both are the ' +
    'host\'s', JSON.stringify([taken.words, takenToo.words]));
  t.check(!row.when({ host: y.host, operationClasses: ['wipe=read'] }, {}),
    '12. and sending them again after that is not held', '');
  log.debug('Leaving namesAdded().');
}

function doorClasses(t, k) {
  log.debug('Entering doorClasses().');
  t.log.info('=== 13. classesFor() and the door\'s host ===');
  const owner = world.person(k, 'hc-door2');
  const z = world.agent(k, owner);
  const pep = pepHost(k, owner, STRICT);
  const words = (got) => operations.wordsFor(got || [], 'send').sort();
  const plain = question.classesFor({ agentId: z.urn });
  const door = question.classesFor({ agentId: z.urn, hostIds: [pep.id] });
  const byClient = question.classesFor({ agentId: z.urn,
    clientIds: [pep.client] });
  t.check(JSON.stringify(words(plain)) === '["read"]' &&
    words(door).indexOf('consequential') >= 0 &&
    words(byClient).indexOf('consequential') >= 0,
  '13. a stricter door host counts, named or by its client',
  JSON.stringify([words(plain), words(door), words(byClient)]));
  const laxDoor = question.classesFor({ agentId: z.urn,
    hostIds: [pepHost(k, owner, ['wipe=read']).id] });
  t.check(operations.wordsFor(laxDoor || [], 'wipe')
    .indexOf('consequential') >= 0,
  '13. and a laxer one relaxes nothing',
  JSON.stringify(laxDoor && operations.wordsFor(laxDoor, 'wipe')));
  log.debug('Leaving doorClasses().');
}

function portalUnread(t) {
  log.debug('Entering portalUnread().');
  t.log.info('=== 14. the portal, when the classes cannot be read ===');
  const portal = require('../portal/portal_agent_delegations');
  const deps = portal.PortalAgentDelegations.defaultDeps();
  deps.question = () => ({ classesFor: () => null,
    gather: () => ({ ok: false }) });
  const page = new portal.PortalAgentDelegations(deps);
  const rows = page.offeredOperations({ dn: 'uid=nobody,o=test' },
    'urn:uuid:00000000-0000-4000-8000-000000000000', [], []);
  t.check(Array.isArray(rows) && rows.length === 0,
    '14. no operation is offered on the realm\'s classes alone',
    JSON.stringify(rows));
  log.debug('Leaving portalUnread().');
}

function heldWhole(t, k) {
  log.debug('Entering heldWhole().');
  t.log.info('=== 15-18. what an approval of the classes rests on ===');
  const dual = require('../admin-core/dual_control');
  const control = new dual.DualControl(dual.DualControl.defaultDeps());
  const row = control.rowOf('updateAgentHost');
  const owner = world.person(k, 'hc-whole');
  // 15. Classes held for a host that has none, then the host re-pointed.
  const p = world.agent(k, owner);
  const lax = { host: p.host, operationClasses: ['wipe=read'] };
  t.check(row.when(lax, {}), 'fixture: the classes are held', '');
  const before = row.basis(lax);
  const elsewhere = 'hc-else-' + Date.now();
  world.application(k, elsewhere);
  world.must(k.hosts.update(ADMIN, p.host, { application: elsewhere }),
    'repoint a host with no classes');
  const after = row.basis(lax);
  t.check(before !== after, '15. pointing a host with no classes elsewhere ' +
    'after its classes were held makes the approval stale',
  before + ' | ' + after);
  // 16. Classes held, then a client added and bound to another agent.
  const h = world.agent(k, owner);
  classes(k, h.host, ['wipe=consequential']);
  const change = { host: h.host, operationClasses: ['wipe=read'] };
  const held = row.basis(change);
  const shown = row.describe(change);
  t.check(shown.indexOf(h.client) >= 0 && shown.indexOf(h.id) >= 0,
    '16. the approver is shown whom the classes would reach', shown);
  const free = 'hc-bind-' + Date.now();
  world.must(k.applications.updateApplication(h.client, {
    attribute: 'oauthClientId', mode: 'add', value: free }), 'add');
  const m = world.agent(k, owner, { client: false });
  world.must(k.agents.act('issueCredential', { id: m.id,
    kind: 'oauth-client', ref: free }, 'the-admin'), 'bind');
  const now = row.basis(change);
  t.check(held !== now, '16. an agent bound to a client of the host since ' +
    'the classes were held makes the approval stale', held + ' | ' + now);
  t.check(row.describe(change).indexOf(m.id) >= 0,
    '16. and the approver is shown that agent now', row.describe(change));
  // 18. An owner edit that sends no classes, after that binding.
  const view = world.must(k.hosts.get(h.host), 'host').host;
  const routine = k.hosts.update(ADMIN, h.host, { displayName: 'routine',
    application: view.application, spiffeIds: view.spiffeIds || [],
    roles: view.roles || [] });
  t.check(routine.ok === true && !row.when({ host: h.host,
    displayName: 'routine', application: view.application }, {}),
  '18. a routine edit after a new binding is neither refused nor held',
  JSON.stringify(routine).slice(0, 300));
  // 17. Two copies: classes on one, pointed elsewhere on the other.
  const g = world.agent(k, owner);
  classes(k, g.host, ['wipe=consequential']);
  const y = world.agent(k, owner, { host: false });
  const Hosts = k.hosts.constructor;
  const stored = JSON.parse(JSON.stringify(k.hosts.deps.hosts.get(g.host)));
  const nodeOf = function () {
    const local = new Hosts(Object.assign({}, Hosts.localStores(),
      { applications: k.hosts.deps.applications,
        clientAgent: k.hosts.deps.clientAgent }));
    local.deps.hosts.put(stored.id, JSON.parse(JSON.stringify(stored)));
    return local;
  };
  const a = nodeOf();
  const b = nodeOf();
  const setA = a.update(SECURITY, g.host, { operationClasses: ['wipe=read'] });
  const setB = b.update(SECURITY, g.host, { clientId: y.client });
  t.check(setA.ok && setB.ok, 'fixture: each copy is changed',
    JSON.stringify([setA, setB]).slice(0, 400));
  const merge = Hosts.HOST_ROWS.mergeRow;
  const mine = a.deps.hosts.get(g.host);
  const theirs = b.deps.hosts.get(g.host);
  const auditor = require('../common/audit');
  const realAudit = auditor.audit;
  const rows = [];
  auditor.audit = function (event) {
    rows.push(event);
  };
  let both;
  try {
    both = [merge(mine, theirs), merge(theirs, mine)];
  } finally {
    auditor.audit = realAudit;
  }
  const dropped = rows.filter((one) =>
    one.action === 'agent.host.updated' && one.actor === 'cluster' &&
    one.target === g.host);
  t.check(dropped.length === 2 && dropped.every((one) =>
    one.detail && one.detail.kept && one.detail.dropped &&
    JSON.stringify(one.detail.kept) !== JSON.stringify(one.detail.dropped)),
  '17. the change that was dropped is recorded, once per merge',
  JSON.stringify(rows).slice(0, 400));
  const unit = (one) => JSON.stringify([one.application, one.clientId,
    one.operationClasses, one.classesReach]);
  t.check(both.every((one) => unit(one) === unit(mine) ||
    unit(one) === unit(theirs)) && unit(both[0]) === unit(both[1]),
  '17. the classes, application, client id and reach come from one copy, ' +
  'in either order', JSON.stringify([unit(mine), unit(theirs),
    unit(both[0]), unit(both[1])]));
  t.check(both.every((one) => !(one.application === y.client &&
    JSON.stringify(one.operationClasses) === '["wipe=read"]')),
  '17. never the laxer classes at the application they were not set for',
  JSON.stringify(both.map(unit)));
  log.debug('Leaving heldWhole().');
}

function heldTwice(t, k, w) {
  log.debug('Entering heldTwice().');
  t.log.info('=== 7. two-person approval ===');
  const dual = require('../admin-core/dual_control');
  const control = new dual.DualControl(dual.DualControl.defaultDeps());
  const update = control.rowOf('updateAgentHost');
  const create = control.rowOf('createAgentHost');
  const id = w.agent.host;
  world.must(k.hosts.update(SECURITY, id, { operationClasses: STRICT }),
    'strict');
  const held = (row, body) => !!row && typeof row.when === 'function' &&
    row.when(body, {});
  t.check(held(update, { host: id, operationClasses: ['send=read'] }),
    '7. a change of the classes is held', '');
  t.check(!held(update, { host: id, operationClasses: STRICT }),
    '7. the classes sent back as they are are not', '');
  t.check(!held(update, { host: id, operationClasses: ['SEND=consequential'] }),
    '7. nor in another case', '');
  t.check(held(update, { host: id, operationClasses: ['send=maybe'] }),
    '7. a list that is not one is held, and refused', '');
  t.check(held(create, { displayName: 'x', operationClasses: STRICT }) &&
    !held(create, { displayName: 'x' }) &&
    !held(create, { displayName: 'x', operationClasses: [] }),
  '7. a host created with classes is held, and one without is not', '');
  const strictBasis = update.basis({ host: id });
  world.must(k.hosts.update(SECURITY, id, { operationClasses: [] }),
    'none');
  const bareBasis = update.basis({ host: id });
  t.check(strictBasis.indexOf('send=consequential') >= 0 &&
    bareBasis === '[]',
  '7. the classes are in what an approval rests on, and a host with none ' +
  'is approved on what it was before #3584', strictBasis + ' ' + bareBasis);
  log.debug('Leaving heldTwice().');
}

// The service's own sources, without the tests, the documents and what is
// built.
function sources(dir, out) {
  log.debug('Entering sources().');
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (one) {
    const at = path.join(dir, one.name);
    if (one.isDirectory()) {
      if (['node_modules', 'tests', 'docs', 'node-ldapjs', 'embedded',
        'generated', 'rust', 'sdk', '.git'].indexOf(one.name) < 0) {
        sources(at, out);
      }
    } else if (/\.(ts|js)$/.test(one.name) && !/\.d\.ts$/.test(one.name)) {
      out.push(at);
    }
  });
  log.debug('Leaving sources().');
  return out;
}

function oneResolver(t) {
  log.debug('Entering oneResolver().');
  t.log.info('=== 8. the one resolver ===');
  const root = path.join(__dirname, '..');
  const files = sources(root, []);
  const rel = (one) => path.relative(root, one).replace(/\\/g, '/')
    .replace(/\.js$/, '.ts');
  // A compiled tree has both: the source is what is named.
  const text = (one) => fs.readFileSync(one, 'utf8');
  const setting = files.filter((one) =>
    /['"]agents\.operationClasses['"]/.test(text(one))).map(rel)
    .filter((one, i, all) => all.indexOf(one) === i).sort();
  const allowed = ['common/agent_operations.ts', 'common/config.ts',
    'common/security_operations.ts', 'env/defaults.ts'];
  const stray = setting.filter((one) => allowed.indexOf(one) < 0);
  t.check(setting.indexOf('common/agent_operations.ts') >= 0 &&
    stray.length === 0, '8. only agent_operations.ts reads the setting',
  JSON.stringify(stray));
  // Each of these asks for the realm's layer on purpose, and says so.
  const realmLayer = ['common/agent_accountability.ts',
    'common/agent_operations.ts', 'common/agent_question.ts',
    'common/agent_schemas.ts', 'mgmt-api/agents_api.ts',
    'portal/portal_agent_delegations.ts'];
  const asking = files.filter((one) => /\bofRealm\b/.test(text(one)))
    .map(rel).filter((one, i, all) => all.indexOf(one) === i).sort();
  const others = asking.filter((one) => realmLayer.indexOf(one) < 0);
  t.check(others.length === 0, '8. ofRealm() only where the realm\'s ' +
    'layer is meant', JSON.stringify(others));
  // The doors that narrow a token to one transaction ask the chain's
  // classes (#3589): a direct ofRealm() there fails above, and their one
  // resolver reads the chain.
  t.check(realmLayer.indexOf('oauth-oidc/oauth2.ts') < 0 &&
    realmLayer.indexOf('oauth-oidc/identity_assertion_issue.ts') < 0,
  '8. the token doors are not among those meant to read the realm\'s ' +
  'layer', JSON.stringify(realmLayer));
  const oauth2Text = text(path.join(root, 'oauth-oidc', 'oauth2.ts'));
  const scopesAt = oauth2Text.indexOf('static transactionScopes(');
  const scopesBody = scopesAt < 0 ? '' : oauth2Text.slice(scopesAt,
    oauth2Text.indexOf('\n  }\n', scopesAt));
  t.check(/OAuth2Server\.chainClasses\(relationship, door\)/.test(
    scopesBody) && !/ofRealm/.test(scopesBody),
  '8. transactionScopes() reads the chain\'s classes, with the door',
  scopesBody.slice(0, 200));
  const issueText = text(path.join(root, 'oauth-oidc',
    'identity_assertion_issue.ts'));
  t.check(/transactionScopes\([^;]*clientIds: \[clientId\]/.test(
    issueText), '8. an identity assertion passes its client as the door',
  '');
  const resolvers = files.filter((one) =>
    /classesOf\(\s*(REALM|'realm'|"realm")/.test(text(one))).map(rel)
    .filter((one, i, all) => all.indexOf(one) === i);
  t.check(JSON.stringify(resolvers) === '["common/agent_operations.ts"]',
    '8. no other module builds the realm\'s layer',
    JSON.stringify(resolvers));
  log.debug('Leaving oneResolver().');
}

function pure(t) {
  log.debug('Entering pure().');
  t.log.info('=== 0. the resolver by itself ===');
  const realm = operations.classesOf(operations.REALM,
    ['send=read', 'wipe=consequential']);
  const words = (got, op) => operations.wordsFor(got, op).sort().join();
  const lax = { id: 'h-lax', classes: ['send=read', 'peek=read'] };
  const strict = { id: 'h-strict', classes: ['send=consequential'] };
  const none = { id: 'h-none', classes: [] };
  t.equal(words(operations.forChain([], realm), 'send'), 'read',
    '0. no chain is the realm\'s layer');
  t.equal(words(operations.forChain([[strict]], realm), 'send'),
    'consequential', '0. one host replaces the operation it names');
  t.equal(words(operations.forChain([[strict]], realm), 'wipe'),
    'consequential', '0. and the others are the realm\'s');
  t.equal(words(operations.forChain([[lax], [strict]], realm), 'send'),
    'consequential,read', '0. two hosts: both count');
  t.equal(words(operations.forChain([[strict], [lax]], realm), 'send'),
    'consequential,read', '0. in either order');
  t.equal(words(operations.forChain([[lax], []], realm), 'peek'),
    'read,unclassified', '0. one the realm does not name, on no host, is ' +
    'unclassified there');
  t.equal(words(operations.forChain([[lax, none]], realm), 'peek'),
    'read,unclassified', '0. an agent on two hosts is looked up on each');
  t.equal(words(operations.forChain([[none]], realm), 'nothing'),
    'unclassified', '0. nobody names it');
  let thrown = '';
  try {
    operations.forChain([[{ id: 'h-bad', classes: ['send=maybe'] }]], realm);
  } catch (e) {
    thrown = require('../common/error_codes').codeOf(e);
  }
  t.equal(thrown, 'STS-AGENT-1011', '0. a host\'s bad classes throw, marked');
  t.equal(operations.scopeOperation('peek', { classes:
    operations.forChain([[lax]], realm) }), 'peek',
  '0. a scope a host classes names an operation');
  t.equal(operations.scopeOperation('peek', { classes:
    operations.forChain([], realm) }), '',
  '0. and not where only the realm\'s are asked');
  t.equal(operations.scopeOperation('peek', { classes: null }), 'peek',
    '0. classes that could not be read make every scope one');
  log.debug('Leaving pure().');
}

// A GNAP client's application, with no OAuth client id, on a host of its
// own, and an agent whose credential names it by its identifier, as a GNAP
// client's is (#3586). With `clientId`, the application also registers one,
// and a second agent is bound by it.
function gnapClient(k, owner, clientId) {
  log.debug('Entering gnapClient().');
  const tag = crypto.randomBytes(4).toString('hex');
  const identifier = 'hc-gnap-' + tag;
  const instance = 'hc-inst-' + tag;
  const fields = { gnapInstanceId: [instance] };
  if (clientId) {
    fields.oauthClientId = ['hc-cid-' + tag];
  }
  world.must(k.applications.createApplication({ identifier: identifier,
    kind: 'gnap-client', name: identifier, protocols: ['gnap'],
    fields: fields }), 'the GNAP application');
  const bind = function (ref) {
    const it = world.agent(k, owner, { client: false });
    world.must(k.agents.act('issueCredential', { id: it.id,
      kind: 'oauth-client', ref: ref }, 'the-admin'), 'bind ' + ref);
    readied(k, owner, it);
    return it;
  };
  const byIdentifier = bind(identifier);
  const byClient = clientId ? bind('hc-cid-' + tag) : null;
  const host = world.must(k.hosts.create(ADMIN, { displayName: 'gnap',
    owners: [owner.dn], application: identifier }), 'the GNAP host').host.id;
  log.debug('Leaving gnapClient().');
  return { identifier: identifier, instance: instance, host: host,
           clientId: clientId ? 'hc-cid-' + tag : '',
           byIdentifier: byIdentifier, byClient: byClient };
}

function gnapClasses(t, k) {
  log.debug('Entering gnapClasses().');
  t.log.info('=== 19. a GNAP client\'s host ===');
  const owner = world.person(k, 'hc-gnap-' + Date.now());
  const g = gnapClient(k, owner);
  const wipe = (urn) => asked(k, urn, 'wipe');
  const before = wipe(g.byIdentifier.urn);
  t.check(!before.permit, 'fixture: with no classes on the host, wipe asks',
    JSON.stringify(before.words));
  const byInstance = k.agents.act('issueCredential', {
    id: world.agent(k, owner, { client: false }).id, kind: 'oauth-client',
    ref: g.instance }, 'the-admin');
  t.check(byInstance && byInstance.ok === false, 'fixture: a credential ' +
    'names a GNAP client by its identifier, never by an instance ' +
    'identifier', JSON.stringify(byInstance));
  classes(k, g.host, ['wipe=read']);
  const after = wipe(g.byIdentifier.urn);
  t.check(after.permit && JSON.stringify(after.words) === '["read"]',
    '19. an agent of a GNAP client with no OAuth client id takes its ' +
    'host\'s class', JSON.stringify(after));
  log.debug('Leaving gnapClasses().');
}

function classesHeld(t, k) {
  log.debug('Entering classesHeld().');
  t.log.info('=== 20. a host with classes refuses its application\'s ' +
             'names ===');
  const owner = world.person(k, 'hc-held-' + Date.now());
  const g = gnapClient(k, owner);
  const dual = require('../admin-core/dual_control');
  const control = new dual.DualControl(dual.DualControl.defaultDeps());
  const add = { application: g.identifier, attribute: 'gnapInstanceId',
                mode: 'add', value: 'hc-more-' + Date.now() };
  const forget = { application: g.identifier };
  const rowOf = (id) => control.rowOf(id);
  t.check(!rowOf('addApplicationValue').when(add, {}) &&
    !rowOf('deleteApplication').when(forget, {}), 'fixture: a host with ' +
    'neither supervisors nor classes refuses nothing', '');
  classes(k, g.host, STRICT);
  t.check(JSON.stringify(k.hosts.ownRuleHostsOf(g.identifier, [])) ===
    JSON.stringify([g.host]), '20. the host counts as one with rules of ' +
    'its own', JSON.stringify(k.hosts.ownRuleHostsOf(g.identifier, [])));
  t.check(rowOf('addApplicationValue').when(add, {}) &&
    rowOf('deleteApplication').when(forget, {}) &&
    dual.REFUSED.indexOf(rowOf('addApplicationValue')) >= 0 &&
    dual.REFUSED.indexOf(rowOf('deleteApplication')) >= 0 &&
    dual.HELD.every((one) => one.operationId !== 'addApplicationValue' &&
      one.operationId !== 'deleteApplication'),
  '20. adding an instance identifier to its application, and deleting it, ' +
    'meet rows of REFUSED, and no row of HELD', '');
  const ask = function (operationId, body) {
    return control.hold({ row: rowOf(operationId), operationId: operationId,
      route: '/admin-api/applications/:action', body: body,
      caller: { kind: 'person', name: 'hc-first' },
      authority: 'SECURITY_ADMIN' });
  };
  control.decidersOf = () => ['hc-second'];
  // As product asks: development asks no second administrator (#3670).
  const putBack = require('./dual_control_kit').asksAsProduct();
  let refused;
  let alone;
  try {
    refused = [ask('addApplicationValue', add),
               ask('deleteApplication', forget)];
    control.decidersOf = () => [];
    alone = ask('deleteApplication', forget);
  } finally {
    // Put the predicate back even when ask() throws, so the rest of the
    // in-process run is not left asking as product does.
    putBack();
  }
  t.check(refused.every((one) => one.held === false && one.refused === true &&
    one.code === 'STS-AGENT-1047' &&
    /agent-hosts\/update/.test(String((one.errors || [])[0])) &&
    /second administrator approves/.test(String((one.errors || [])[0]))),
  '20. under two-person approval, with another administrator who could ' +
    'decide, both are refused (STS-AGENT-1047), naming the host\'s change ' +
    'first', JSON.stringify(refused));
  t.check(alone.held === false && !alone.refused &&
    alone.code === 'STS-ADMIN-0976', '20. with nobody else who could decide ' +
    'it, the delete runs on one administrator\'s word', JSON.stringify(alone));
  control.on = () => false;
  t.check(control.heldRowFor({ operationId: 'deleteApplication',
    body: forget }) === null, '20. and with two-person approval off it is ' +
    'neither refused nor held', '');
  log.debug('Leaving classesHeld().');
}

function namesLeft(t, k) {
  log.debug('Entering namesLeft().');
  t.log.info('=== 21. a name leaving the application keeps its classes ===');
  const owner = world.person(k, 'hc-left-' + Date.now());
  const strict = gnapClient(k, owner, true);
  classes(k, strict.host, STRICT);
  const send = (urn) => asked(k, urn, 'send');
  const on = [send(strict.byClient.urn), send(strict.byIdentifier.urn)];
  t.check(on.every((one) => !one.permit &&
    JSON.stringify(one.words) === '["consequential"]'),
  'fixture: on the strict host, send asks', JSON.stringify(on));
  world.must(k.applications.updateApplication(strict.identifier, {
    attribute: 'oauthClientId', mode: 'remove', value: strict.clientId,
    actor: 'the-admin' }), 'the client id taken off');
  t.check(k.hosts.hostsOfClient(strict.clientId).length === 0,
    'fixture: the client id is on no host now', '');
  const left = send(strict.byClient.urn);
  t.check(!left.permit && left.words.indexOf('consequential') >= 0,
    '21. an agent whose client id left the application keeps the strict ' +
    'host\'s class', JSON.stringify(left));
  world.must(k.applications.deleteApplication(strict.identifier,
    { actor: 'the-admin' }), 'the application deleted');
  t.check(k.hosts.hostsOfClient(strict.identifier).length === 0,
    'fixture: its identifier is on no host now', '');
  const gone = send(strict.byIdentifier.urn);
  t.check(!gone.permit && gone.words.indexOf('consequential') >= 0,
    '21. and one whose application was deleted keeps it too',
    JSON.stringify(gone));
  world.must(k.applications.createApplication({
    identifier: strict.identifier, kind: 'gnap-client',
    name: strict.identifier, protocols: ['gnap'] }), 'made again');
  const again = send(strict.byIdentifier.urn);
  t.check(!again.permit && JSON.stringify(again.words) ===
    '["consequential"]', '21. and made again, the host is its own again',
  JSON.stringify(again));
  const lax = gnapClient(k, owner, true);
  classes(k, lax.host, ['wipe=read']);
  world.must(k.applications.updateApplication(lax.identifier, {
    attribute: 'oauthClientId', mode: 'remove', value: lax.clientId,
    actor: 'the-admin' }), 'the lax client id taken off');
  const relaxed = asked(k, lax.byClient.urn, 'wipe');
  t.check(!relaxed.permit && relaxed.words.indexOf('consequential') >= 0,
    '21. and a lax host it has left relaxes nothing',
    JSON.stringify(relaxed));
  log.debug('Leaving namesLeft().');
}

async function run(t) {
  log.debug('Entering run().');
  pure(t);
  oneResolver(t);
  const k = world.registers();
  log.debug('Leaving run().');
  return world.inRealm(k, 'hcl', function () {
    world.must(config.setOverride('agents.operationClasses', REALM),
      'classes');
    const w = realmOnly(t, k);
    oneOperation(t, k, w);
    acrossHosts(t, k);
    noHost(t, k);
    unreadable(t, k, w);
    register(t, k, w);
    heldTwice(t, k, w);
    doorOnly(t, k);
    activeOnly(t, k);
    repointed(t, k);
    namesAdded(t, k);
    doorClasses(t, k);
    portalUnread(t);
    heldWhole(t, k);
    gnapClasses(t, k);
    classesHeld(t, k);
    namesLeft(t, k);
  });
}

module.exports = {
  name: 'agent_host_classes',
  describe: 'an agent host\'s own operation classes replace the realm\'s ' +
            'per operation, the strictest of a chain\'s hosts counts, and ' +
            'every reader asks the one resolver (#3584)',
  run: run
};
