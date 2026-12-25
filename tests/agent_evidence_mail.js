// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_evidence_mail.js
//
// ===========================================================================
// THE WORKLOAD-EVIDENCE LINK (#3028, section 18), in process.
//
// The directory, the register, the administrators' roster, the claim store
// and the audit log are the real modules. Only `mail.send()` is replaced,
// because a process with no relay queues nothing: it keeps what it was
// handed, which is where the token is read, as the person reads it in the
// message. `tests/protocol/sts_agent_workload.js` reads a real one.
//
//  1. An offer goes to a username of the directory, and carries no
//     evidence and no address. The token is in the message alone.
//  2. The addressee has to be the owner (or in the group that owns it), an
//     operator or an administrator, when it is offered and when it is used.
//  3. The person records their own text: one attestation, its digest, its
//     expiry and the audit row, exactly as `attestWorkload` writes them.
//  4. Only that person, once, and one of two at the same time.
//  5. A link past its fifteen minutes is refused by the server's clock.
//  6. Evidence the register refuses does not spend the link.
//  7. A claim that is not answered, and mail that is not queued, refuse.
//  8. The person, the agent and the link are read again once the link is
//     claimed, and a refusal gives the claim back (#3404).
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const administration = require('../common/agent_administration');
const agents = require('../common/agents');
const audit = require('../common/audit');
const mail = require('../common/mail');
const errorCodes = require('../common/error_codes');
const rbac = require('../admin-ui/admin_rbac');
const links = require('../common/agent_evidence_mail');

const log = require('bunyan').createLogger({
  name: 'agent-evidence-mail',
  level: process.env.LOG_LEVEL || 'info'
});

const Links = links.constructor;
const RUN = nodeCrypto.randomBytes(4).toString('hex');
const ADMIN = 'aem-admin-' + RUN;
const DAY = 24 * 60 * 60 * 1000;
const sent = [];

function sha256(text) {
  log.debug('Entering sha256().');
  log.debug('Leaving sha256().');
  return nodeCrypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function person(tag) {
  log.debug('Entering person().');
  const name = 'aem-' + tag + '-' + RUN;
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Ada', sn: tag, cn: 'Ada ' + tag,
    mail: name + '@example.test' } });
  log.debug('Leaving person().');
  return { name: name, dn: String((made && made.dn) || '') };
}

// The person signed in to the portal, as its door describes them.
function asked(who, more) {
  log.debug('Entering asked().');
  log.debug('Leaving asked().');
  return administration.fromPortal(Object.assign({ username: who.name },
    more || {}));
}

// An agent with one SPIFFE credential.
function agentOf(owner, operators, sponsor) {
  log.debug('Entering agentOf().');
  const purpose = 'evidence ' + nodeCrypto.randomBytes(3).toString('hex');
  const made = agents.act('create', { owner: owner.dn,
    sponsor: (sponsor || owner).dn, operators: operators,
    purpose: purpose, displayName: purpose }, ADMIN);
  const id = String((made.agent && made.agent.id) || '');
  agents.act('activate', { id: id }, ADMIN);
  const bound = agents.act('issueCredential', { id: id, kind: 'spiffe',
    ref: 'spiffe://example.test/' + id }, ADMIN);
  const held = ((bound.agent && bound.agent.credentials) || [])[0] || {};
  log.debug('Leaving agentOf().');
  return { id: id, name: purpose, credential: String(held.id || '') };
}

function attestations(agent) {
  log.debug('Entering attestations().');
  const view = agents.list({ agent: agent.id });
  log.debug('Leaving attestations().');
  return view.agent.attestations;
}

function offer(agent, who, extra, using) {
  log.debug('Entering offer().');
  const before = sent.length;
  const out = (using || links).offer(Object.assign({ agentId: agent.id,
    addresseeDn: who.dn }, extra || {}), ADMIN);
  const link = sent.length > before ? sent[sent.length - 1].links.link : '';
  log.debug('Leaving offer().');
  return { out: out, link: link, token: decodeURIComponent(
    link.slice(link.indexOf('#token=') + 7)) };
}

function submit(link, who, agent, over, using) {
  log.debug('Entering submit().');
  log.debug('Leaving submit().');
  return (using || links).submit(Object.assign({ token: link.token,
    caller: asked(who), credential: agent.credential,
    text: 'evidence ' + nodeCrypto.randomBytes(8).toString('hex'),
    expiresAt: new Date(Date.now() + DAY).toISOString() }, over || {}));
}

function refused(t, result, code, what) {
  log.debug('Entering refused().');
  t.check(result && result.ok === false &&
    errorCodes.codeOf(result) === code &&
    JSON.stringify(result).indexOf('STS-') < 0, what,
  errorCodes.codeOf(result || {}) + ' ' + JSON.stringify(result));
  log.debug('Leaving refused().');
}

function offering(t, owner, agent) {
  log.debug('Entering offering().');
  t.log.info('=== 1. what an offer is ===');
  const made = offer(agent, { dn: owner.name });
  const req = sent[sent.length - 1];
  t.check(made.out.ok === true && req.username === owner.name &&
    req.template === 'agent-evidence-link' &&
    JSON.stringify(req).indexOf('@') < 0,
  '1. a link is mailed to a username, and no address is named',
  JSON.stringify([made.out, req.username]));
  t.check(made.link.indexOf('/portal/agent-evidence#token=') === 0 &&
    made.token.length > 40, '1. it opens the portal, token in the fragment',
  made.link.split('=')[0]);
  const row = links.stored(made.out.offerId);
  t.check(row.tokenHash === sha256(made.token) &&
    [row, made.out, audit.list()].every(function (one) {
      return JSON.stringify(one).indexOf(made.token) < 0;
    }), '1. the row holds its hash, and nothing holds the token',
  JSON.stringify(Object.keys(row)));
  const minutes = (row.expiresAt - Date.now()) / 60000;
  t.check(minutes > 14 && minutes <= 15 &&
    row.expiresAt === made.out.expiresAt, '1. for fifteen minutes',
  String(minutes));
  const said = audit.list().filter(function (one) {
    return one.action === 'agent.evidence.offered' &&
      one.target === agent.id;
  });
  t.check(said.length === 1 && said[0].actor === ADMIN &&
    JSON.stringify(said[0]).indexOf(owner.dn) >= 0,
  '1. the audit log says who offered it, and to whom',
  JSON.stringify(said));
  const mailed = sent.length;
  ['address', 'email', 'to', 'mail', 'recipient', 'mailto']
    .forEach(function (key) {
      refused(t, offer(agent, owner, { [key]: '' }).out, 'STS-AGENT-0264',
        '1. `' + key + '` is refused, empty or not');
    });
  ['digest', 'text', 'attestation'].forEach(function (key) {
    refused(t, offer(agent, owner, { [key]: sha256('x') }).out,
      'STS-AGENT-0530', '1. `' + key + '` is the person\'s to say');
  });
  refused(t, offer({ id: '' }, owner).out, 'STS-AGENT-0260',
    '1. an offer names its agent');
  refused(t, offer(agent, { dn: '' }).out, 'STS-AGENT-0262',
    '1. and a person');
  refused(t, offer({ id: 'no-such-agent' }, owner).out, 'STS-AGENT-0005',
    '1. an agent that is not registered is refused');
  t.equal(sent.length, mailed, '1. and none of those was mailed');
  log.debug('Leaving offering().');
}

async function relating(t, owner) {
  log.debug('Entering relating().');
  t.log.info('=== 2. what the addressee is to the agent ===');
  const operator = person('operator');
  const member = person('member');
  const officer = person('officer');
  const stranger = person('stranger');
  const team = 'aem-team-' + RUN;
  ldap.createGroup(team, { members: [member.dn] });
  const group = ldap.groupsOfUser(member.name).groups[0];
  rbac.grant(officer.name, 'write', { via: 'test', actor: ADMIN });
  const agent = agentOf(owner, [operator.dn]);
  const teams = agentOf(group, [], owner);
  refused(t, offer(agent, stranger).out, 'STS-AGENT-0263',
    '2. somebody unrelated is not mailed a link');
  refused(t, offer(agent, stranger, { addresseeRole: 'owner' }).out,
    'STS-AGENT-0263', '2. whatever the request calls them');
  refused(t, offer(agent, { dn: 'aem-nobody' }).out, 'STS-AGENT-0312',
    '2. nor is somebody the directory does not hold');
  refused(t, offer(agent, member).out, 'STS-AGENT-0263',
    '2. nor is a member of a group that owns another agent');
  const roles = [[owner, 'owner', agent], [operator, 'operator', agent],
    [member, 'owner', teams], [officer, 'administrator', agent]];
  for (const [who, role, about] of roles) {
    const link = offer(about, who);
    const seen = links.look({ token: link.token, caller: asked(who) });
    t.check(link.out.ok === true && seen.ok === true && seen.role === role,
      '2. ' + who.name.split('-')[1] + ' is mailed one, as ' + role,
      JSON.stringify([link.out, seen]));
  }
  // What they are is asked again when the link is used.
  const mailedOperator = offer(agent, operator);
  const mailedOfficer = offer(agent, officer);
  agents.act('update', { id: agent.id, operators: [] }, ADMIN);
  rbac.revoke(officer.name, 'write', { via: 'test', actor: ADMIN });
  for (const [who, link] of [[operator, mailedOperator],
    [officer, mailedOfficer]]) {
    refused(t, links.look({ token: link.token, caller: asked(who) }),
      'STS-AGENT-0532', '2. ' + who.name.split('-')[1] +
      ' who is that no longer is shown nothing');
    refused(t, await submit(link, who, agent), 'STS-AGENT-0532',
      '2. and records nothing');
  }
  t.equal(attestations(agent).length, 0, '2. nothing was recorded');
  log.debug('Leaving relating().');
}

async function recording(t, owner) {
  log.debug('Entering recording().');
  t.log.info('=== 3. what is recorded, and 4. once ===');
  const agent = agentOf(owner, []);
  const other = person('other');
  const link = offer(agent, owner);
  const seen = links.look({ token: link.token, caller: asked(owner) });
  t.check(seen.ok === true && seen.agent === agent.id &&
    seen.name === agent.name && seen.credentials.length === 1 &&
    seen.credentials[0].id === agent.credential,
  '3. the page says which agent and which credentials',
  JSON.stringify(seen));
  refused(t, links.look({ token: link.token, caller: asked(other) }),
    'STS-AGENT-0270', '4. to the person it was sent to');
  refused(t, links.look({ token: link.token, caller: asked({ name: '' }) }),
    'STS-AGENT-0270', '4. and not to nobody');
  refused(t, links.look({ token: link.token }),
    'STS-AGENT-0270', '4. nor to a caller no door described');
  refused(t, await submit(link, owner, agent, { caller: asked(owner,
    { claims: { act: { sub: 'somebody' } } }) }), 'STS-AGENT-0521',
  '4. nor to a token somebody else acts with');
  refused(t, await submit(link, other, agent), 'STS-AGENT-0270',
    '4. somebody else holding the link records nothing');
  refused(t, await submit({ token: '' }, owner, agent), 'STS-AGENT-0267',
    '4. no link is refused');
  refused(t, await submit({ token: 'guess' }, owner, agent),
    'STS-AGENT-0268', '4. and so is a guess');
  const text = 'built by our pipeline ' + RUN;
  const until = new Date(Date.now() + 7 * DAY).toISOString();
  const done = await submit(link, owner, agent,
    { text: text, expiresAt: until });
  const held = attestations(agent);
  t.check(done.ok === true && held.length === 1 &&
    held[0].digest === sha256(text) && held[0].expiresAt === until &&
    Date.now() - Date.parse(held[0].presentedAt) < 60000,
  '3. the digest of their text is on the agent', JSON.stringify(held));
  const rows = audit.list().filter(function (one) {
    return one.action === 'agent.attestation' && one.target === agent.id;
  });
  t.check(rows.length === 1 && rows[0].actor === owner.name,
    '3. recorded as theirs in the audit log', JSON.stringify(rows));
  t.check(JSON.stringify([done, held, rows, links.stored(
    link.out.offerId)]).indexOf(text) < 0, '3. and the text is nowhere');
  // The administrative act writes the same record.
  const twin = agentOf(owner, []);
  await agents.act('attestWorkload', { id: twin.id,
    credential: twin.credential, attestation: text + '!',
    expiresAt: until }, ADMIN);
  t.equal(Object.keys(attestations(twin)[0]).sort().join(),
    Object.keys(held[0]).sort().join(),
    '3. the same record `attestWorkload` makes');
  refused(t, await submit(link, owner, agent), 'STS-AGENT-0272',
    '4. a link works once');
  const pair = offer(agent, owner);
  const both = await Promise.all([submit(pair, owner, agent),
    submit(pair, owner, agent)]);
  t.check(both.filter(function (one) {
    return one.ok === true;
  }).length === 1 && attestations(agent).length === 2,
  '4. and for one of two at the same time', JSON.stringify(both));
  log.debug('Leaving recording().');
}

async function keeping(t, owner) {
  log.debug('Entering keeping().');
  t.log.info('=== 5. the expiry, and 6. what does not spend a link ===');
  const agent = agentOf(owner, []);
  let ahead = 0;
  const clock = new Links({ now: function () {
    return Date.now() + ahead;
  } });
  const link = offer(agent, owner);
  ahead = 15 * 60 * 1000 + 1000;
  refused(t, clock.look({ token: link.token, caller: asked(owner) }),
    'STS-AGENT-0269', '5. a link past fifteen minutes is not drawn');
  refused(t, await submit(link, owner, agent, {}, clock),
    'STS-AGENT-0269', '5. and records nothing');
  ahead = 0;
  const wrong = [
    ['no text', { text: '' }, 'STS-AGENT-0009'],
    ['too much text', { text: 'x'.repeat(4097) }, 'STS-AGENT-0009'],
    ['another credential', { credential: 'no-such' }, 'STS-AGENT-0013'],
    ['an expiry that is past', { expiresAt: '2020-01-01T00:00:00Z' },
      'STS-AGENT-0014'],
    ['no expiry', { expiresAt: '' }, 'STS-AGENT-0014']
  ];
  for (const [what, over, code] of wrong) {
    refused(t, await submit(link, owner, agent, over), code,
      '6. ' + what + ' is refused');
  }
  const text = 'said twice ' + RUN;
  const first = await submit(link, owner, agent, { text: text });
  t.check(first.ok === true, '6. and the link still works afterwards',
    JSON.stringify(first));
  const next = offer(agent, owner);
  refused(t, await submit(next, owner, agent, { text: text }),
    'STS-AGENT-0012', '6. text that was recorded before is refused');
  t.check((await submit(next, owner, agent)).ok === true,
    '6. and new text is not');
  const bare = agentOf(owner, []);
  const kept = offer(bare, owner);
  agents.act('revokeCredential', { id: bare.id,
    credential: bare.credential }, ADMIN);
  refused(t, await submit(kept, owner, bare), 'STS-AGENT-0531',
    '6. an agent whose SPIFFE credential was revoked has none to attest');
  refused(t, offer(bare, owner).out, 'STS-AGENT-0531',
    '6. and is not offered a link');
  const over = agentOf(owner, []);
  const late = offer(over, owner);
  agents.act('terminate', { id: over.id }, ADMIN);
  refused(t, await submit(late, owner, over), 'STS-AGENT-0008',
    '6. nor does an agent that was terminated record any');
  log.debug('Leaving keeping().');
}

// The person, the agent and the link are read again once it is claimed.
async function current(t, owner) {
  log.debug('Entering current().');
  t.log.info('=== 8. what is true when it is recorded ===');
  const claims = Links.defaultDeps().claims;
  const heir = person('heir');
  const during = function (change) {
    log.debug('Entering during().');
    const seen = { released: 0 };
    seen.links = new Links({ claims: {
      claim: async function (opts) {
        const got = await claims.claim(opts);
        change();
        return got;
      },
      release: function (handle) {
        seen.released += 1;
        return claims.release(handle);
      }
    } });
    log.debug('Leaving during().');
    return seen;
  };
  const agent = agentOf(owner, []);
  const link = offer(agent, owner);
  const own = function (dn) {
    log.debug('Entering own().');
    const said = agents.act('update', { id: agent.id, owner: dn }, ADMIN);
    t.check(said.ok === true, '8. (another owner)', JSON.stringify(said));
    log.debug('Leaving own().');
  };
  const moved = during(function () {
    own(heir.dn);
  });
  refused(t, await submit(link, owner, agent, {}, moved.links),
    'STS-AGENT-0532', '8. somebody who stopped being the owner while it ' +
    'was claimed records nothing');
  t.check(moved.released === 1 && attestations(agent).length === 0 &&
    links.stored(link.out.offerId).spent === false,
  '8. and the link is not spent');
  own(owner.dn);
  const ended = during(function () {
    agents.act('revokeCredential', { id: agent.id,
      credential: agent.credential }, ADMIN);
  });
  const kept = offer(agent, owner);
  t.check((await submit(link, owner, agent)).ok === true,
    '8. it is used once they are the owner again');
  refused(t, await submit(kept, owner, agent, {}, ended.links),
    'STS-AGENT-0531', '8. nor is evidence recorded for a credential that ' +
    'was revoked meanwhile');
  t.equal(ended.released, 1, '8. and that link is not spent either');
  log.debug('Leaving current().');
}

async function failing(t, owner) {
  log.debug('Entering failing().');
  t.log.info('=== 7. what cannot be known, or sent ===');
  const agent = agentOf(owner, []);
  const link = offer(agent, owner);
  for (const claim of [async function () {
    throw new Error('no store');
  }, async function () {
    return { ok: false, reason: 'unavailable' };
  }]) {
    const unsure = new Links({ claims: { claim: claim } });
    refused(t, await submit(link, owner, agent, {}, unsure),
      'STS-AGENT-0273', '7. a claim that is not answered refuses');
  }
  t.check(attestations(agent).length === 0 &&
    (await submit(link, owner, agent)).ok === true,
  '7. and leaves the link to be used');
  const own = Links.localStore();
  const silent = new Links({ links: own, mail: { send: function () {
    return { ok: false };
  } } });
  refused(t, offer(agent, owner, {}, silent).out, 'STS-AGENT-0300',
    '7. mail that is not queued is said');
  t.equal(own.size(), 0, '7. and leaves no link behind');
  const small = new Links({ links: own, cap: 1 });
  t.check(offer(agent, owner, {}, small).out.ok === true &&
    offer(agent, owner, {}, small).out.ok === false,
  '7. a full list refuses another');
  const later = new Links({ links: own, cap: 1, now: function () {
    return Date.now() + 16 * 60 * 1000;
  } });
  t.check(offer(agent, owner, {}, later).out.ok === true && own.size() === 1,
    '7. and an expired one makes room');
  log.debug('Leaving failing().');
}

async function run(t) {
  log.debug('Entering run().');
  const send = mail.send;
  mail.send = function (req) {
    sent.push(req);
    return { ok: true };
  };
  try {
    const owner = person('owner');
    const agent = agentOf(owner, []);
    t.check(!!owner.dn && !!agent.credential,
      'fixture: an owner, and an agent with a SPIFFE credential',
      JSON.stringify([owner, agent]));
    offering(t, owner, agent);
    await relating(t, owner);
    await recording(t, owner);
    await keeping(t, owner);
    await failing(t, owner);
    await current(t, owner);
  } finally {
    mail.send = send;
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent-evidence-mail',
  describe: 'the workload-evidence link (#3028): who it goes to, whose ' +
    'text it records, and once',
  run: run
};
