// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/agent_delegation_map.js
//
// ---------------------------------------------------------------------------
// AN AI AGENT IS A BOX OF ITS OWN KIND ON THE DELEGATION PICTURE (#3028).
//
// A token exchange names the agent (`urn:uuid:<id>`), and a configured pair
// names the client the agent authenticates as. The picture knew people and
// applications, so an agent was a plain rectangle, or two. Held here:
//
//   1. ONE BOX: the act that names the agent and the act that names its
//      client are one box, the client's, with the agent's name as an alias;
//   2. HOW IT LOOKS: the agent's shape, display name and lifecycle, and a
//      link to its page; the drawing carries the robot's head and no person's;
//   3. A SUSPENDED agent says so on its box;
//   4. AN AGENT WITH NO CLIENT is still an agent;
//   5. ANYBODY ELSE'S `urn:uuid:` is not one, and an application that is no
//      agent's client stays an application;
//   6. A REVOKED CLIENT'S past acts are still the agent's, whose they were;
//   7. the key beside the picture has the agent's row, and says what a
//      later line is;
//   8. with no host row and no id-jag reference, the box says neither;
//   9. exactly one host storing the client's id is a line of the box, and
//      not a second party;
//  10. two hosts storing that client id are not "the" host;
//  11. an id-jag registration alone is not a credential. A workload
//      reference whose platform is that registration is an ID-JAG line of
//      the same box;
//  12. a wag workload, and a workload whose platform is not a registration,
//      are not drawn as an ID-JAG credential.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const applications = require('../common/applications');
const ldap = require('../ldap/ldap_server');
const adminActions = require('../admin-core/admin_actions');
const adminViews = require('../admin-core/admin_views');
const agents = require('../common/agents');
const hosts = require('../common/agent_hosts');
const platforms = require('../common/agent_platforms');
const delegation = require('../common/delegation');
const delegationMap = require('../admin-ui/delegation_map');
const federation = require('../federation/federation');
const realms = require('../common/realms');

const log = require('bunyan').createLogger({ name: 'agent_delegation_map',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const CLIENT = 'adm-client-' + STAMP;
const PLAIN = 'adm-plain-' + STAMP;
const TARGET = 'adm-target-' + STAMP;
const OWNER = 'adm-owner-' + STAMP;
const PERSON = 'adm-person-' + STAMP;
const NAME = 'Assistant ' + STAMP;

function act(name, form) {
  log.debug("Entering act(). " + name);
  const out = agents.act(name, form, ADMIN);
  if (!out.ok) {
    throw new Error('a fixture was refused: ' + JSON.stringify(out));
  }
  log.debug("Leaving act().");
  return out;
}

function agentNamed(name) {
  log.debug("Entering agentNamed().");
  const made = act('create', { owner: OWNER, sponsor: OWNER,
    purpose: 'draws a picture', displayName: name });
  act('activate', { id: made.agent.id });
  log.debug("Leaving agentNamed().");
  return made.agent.id;
}

function record(presented, client) {
  log.debug("Entering record().");
  const kind = delegation.TYPES.find(function (one) {
    return one.type === 'oauth-delegation';
  });
  const row = delegation.record({ protocol: kind.protocol, type: kind.type,
    outcome: delegation.OUTCOMES[0], initial: { presented: PERSON },
    intermediary: { presented: presented, application: client },
    target: { application: TARGET },
    authorizedBy: 'a test', note: 'recorded by a test' });
  log.debug("Leaving record().");
  return row;
}

function must(out, what) {
  log.debug("Entering must(). " + what);
  if (!out || out.ok !== true) {
    throw new Error(what + ': ' + JSON.stringify(out));
  }
  log.debug("Leaving must().");
  return out;
}

function publicJwks() {
  log.debug("Entering publicJwks().");
  const pair = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  log.debug("Leaving publicJwks().");
  return JSON.stringify({ keys: [jwk] });
}

function registerPlatform(body) {
  log.debug("Entering registerPlatform().");
  const made = must(platforms.act('register', body, {
    name: 'the-admin', kind: 'person',
    standing: ['security-administrator']
  }), 'a platform');
  log.debug("Leaving registerPlatform().");
  return made.platform;
}

function workload(agentId, issuer, subject, platformId) {
  log.debug("Entering workload().");
  const who = Object.assign({ platform: platformId }, ADMIN);
  const made = must(agents.act('issueCredential', { id: agentId,
    kind: 'workload', issuer: issuer, subject: subject }, who),
  'a workload reference');
  log.debug("Leaving workload().");
  return made;
}

function credentialOf(id) {
  log.debug("Entering credentialOf().");
  const found = agents.Agents.bundle(agents.one(id).records).credentials
    .find(function (cred) {
      return cred.ref === CLIENT;
    });
  log.debug("Leaving credentialOf().");
  return found;
}

// The boxes of these acts, each with its look, and the drawing.
function picture(rows) {
  log.debug("Entering picture().");
  const graph = delegation.graph(rows);
  const looked = adminViews.delegationLooks(graph, {});
  const acting = graph.nodes.filter(function (node) {
    return node.kind === 'party' && node.roles.intermediary > 0;
  });
  const svg = delegationMap.render(graph, { resolve: looked.resolve,
    labelOf: looked.labelOf }).svg;
  log.debug("Leaving picture().");
  return { acting: acting, svg: svg, looks: acting.map(function (node) {
    return looked.looks[node.id];
  }) };
}

function run(t) {
  log.debug("Entering run().");
  realms.run(realms.DEFAULT_REALM, function () {
    [CLIENT, PLAIN, TARGET].forEach(function (id) {
      adminActions.applicationsAction({ action: 'create', identifier: id,
        'field.oauthClientId': id }, ['oauth2']);
    });
    const ownerEntry = ldap.createUser(OWNER, { invent: false,
      attributes: { cn: OWNER, sn: 'Owner',
        mail: OWNER + '@example.test' } });
    const ownerDn = ownerEntry && ownerEntry.dn;
    const id = agentNamed(NAME);
    act('issueCredential', { id: id, kind: 'oauth-client',
      ref: CLIENT });
    t.check(!!applications.forClientId(CLIENT),
            'precondition: a registered client is the agent\'s');

    const both = [record('urn:uuid:' + id, CLIENT), record(CLIENT, CLIENT)];
    const one = picture(both);
    const look = one.looks[0] || {};
    t.equal(one.acting.length, 1, '1. the agent and its client are one box');
    t.check((one.acting[0].aliases || []).concat(one.acting[0].presented)
      .indexOf('urn:uuid:' + id) >= 0,
            '1. and the box keeps the agent\'s own name',
            JSON.stringify(one.acting[0]));
    t.equal([look.shape, look.label, look.dashed].join(' | '),
            ['agent', NAME, false].join(' | '),
            '2. it is drawn as an agent, under its display name');
    t.check(/^AI agent, active/.test(look.sublabel),
            '2. it says it is an agent and active', look.sublabel);
    t.check(look.href.indexOf('/admin/agents?agent=' + id) === 0,
            '2. it leads to the agent\'s page', look.href);
    t.check(look.title.indexOf('urn:uuid:' + id) >= 0,
            '2. its tooltip names it', look.title);
    const plain = picture([record(PLAIN, PLAIN)]);
    const eyes = function (svg) {
      log.debug("Entering eyes().");
      log.debug("Leaving eyes().");
      return (svg.match(/r="1\.6"/g) || []).length;
    };
    t.equal([eyes(one.svg), eyes(plain.svg)].join(' '), '2 0',
            '2. the robot\'s head is drawn once for the agent and never for ' +
            'an application');

    act('suspend', { id: id, reason: 'a test' });
    t.check(/^AI agent, suspended/.test(picture(both).looks[0].sublabel),
            '3. a suspended agent says so', picture(both).looks[0].sublabel);

    const bare = agentNamed('Bare ' + STAMP);
    const alone = picture([record('urn:uuid:' + bare, '')]).looks[0] || {};
    t.equal([alone.shape, alone.label, alone.dashed].join(' | '),
            ['agent', 'Bare ' + STAMP, false].join(' | '),
            '4. an agent with no client is an agent all the same');

    const other = picture([record('urn:uuid:' + nodeCrypto.randomUUID(),
                                  '')]).looks[0] || {};
    t.check(other.shape && other.shape !== 'agent',
            '5. another urn:uuid: is not an agent', other.shape);
    t.equal((plain.looks[0] || {}).shape, 'application',
            '5. a client no agent holds is an application');

    act('resume', { id: id });
    act('revokeCredential', { id: id, credential: credentialOf(id).id });
    t.equal((picture([record(CLIENT, CLIENT)]).looks[0] || {}).shape,
            'agent', '6. what a client did before it was revoked is still ' +
            'the agent\'s');

    const mapKey = adminViews.delegationMapModel({}).mapKey;
    t.check(mapKey.indexOf('An AI agent.') >= 0,
            '7. the key has the agent\'s row');
    t.check(mapKey.indexOf('ID-JAG credential') >= 0,
            '7. the key says a later line can name an ID-JAG credential');

    const quiet = picture(both).looks[0] || {};
    t.check(quiet.sublabel.indexOf('host:') < 0 &&
            quiet.sublabel.indexOf('ID-JAG:') < 0,
            '8. no host row and no id-jag reference: the box says neither',
            quiet.sublabel);

    const desk = must(hosts.create(ADMIN, { displayName: 'Desk',
      owners: [ownerDn], clientId: CLIENT }), 'the host').host;
    const hosted = picture(both);
    const hostLook = hosted.looks[0] || {};
    t.check(hostLook.sublabel.indexOf('\nhost: Desk') >= 0,
            '9. the box names the one host that stores the client',
            hostLook.sublabel);
    t.check(hostLook.title.indexOf(desk.id) >= 0,
            '9. the tooltip names that host', hostLook.title);
    t.check(hostLook.href.indexOf('/admin/agents?agent=' + id) === 0,
            '9. the box still leads to the agent', hostLook.href);
    t.equal(hosted.acting.length, 1,
            '9. the host is not a second party');
    t.check(hosted.svg.indexOf('host: Desk') >= 0,
            '9. the drawing says the host');
    t.equal((hosted.svg.match(/r="1\.6"/g) || []).length, 2,
            '9. still one robot\'s head');

    const twin = must(hosts.create(ADMIN, { displayName: 'Twin',
      owners: [ownerDn], clientId: 'adm-twin-' + STAMP }), 'the twin').host;
    // create() refuses a second host for one client. Two written at once
    // are what hostForClient treats as no host, and the index is updated
    // by the store's own change.
    hosts.deps.hosts.change(twin.id, function (row) {
      row.clientId = CLIENT;
    });
    const doubled = picture(both).looks[0] || {};
    t.check(doubled.sublabel.indexOf('host:') < 0,
            '10. two hosts storing one client id are not the host',
            doubled.sublabel);
    must(hosts.delete(ADMIN, twin.id), 'the twin is deleted');
    t.check((picture(both).looks[0] || {}).sublabel
      .indexOf('\nhost: Desk') >= 0,
            '10. one host again is the host');

    const rel = 'adm-fed-' + STAMP;
    must(federation.create({ fedId: rel, fedRole: 'service-provider',
      fedProtocol: 'oidc' }), 'the federation relationship');
    const issuer = 'https://idjag.example.test/' + STAMP;
    const idjag = registerPlatform({ name: 'Partner', profile: 'id-jag',
      issuer: issuer, jwks: publicJwks(), scopes: ['openid'],
      audiences: ['https://api.example.test/' + STAMP], federation: rel });
    const before = picture(both).looks[0] || {};
    t.check(before.sublabel.indexOf('ID-JAG:') < 0,
            '11. an id-jag registration alone is not a credential of the ' +
            'agent', before.sublabel);
    workload(id, issuer, 'desk-1', idjag.id);
    const marked = picture(both);
    const jagLook = marked.looks[0] || {};
    t.check(jagLook.sublabel.indexOf('ID-JAG: Partner, active') >= 0,
            '11. the workload reference is an ID-JAG line of the agent',
            jagLook.sublabel);
    t.check(jagLook.title.indexOf(idjag.id) >= 0,
            '11. the tooltip names that registration', jagLook.title);
    t.equal(marked.acting.length, 1,
            '11. the credential is not a second party');
    t.equal(jagLook.shape, 'agent', '11. the box is still the agent');
    t.check(jagLook.sublabel.indexOf('\nhost: Desk') >= 0,
            '11. the host line stays beside it', jagLook.sublabel);

    const wagAgent = agentNamed('Wagon ' + STAMP);
    act('issueCredential', { id: wagAgent, kind: 'oauth-client',
      ref: PLAIN });
    const wagIssuer = 'https://wag.example.test/' + STAMP;
    const wag = registerPlatform({ name: 'Wagon', profile: 'wag',
      issuer: wagIssuer, jwks: publicJwks(), sponsor: OWNER,
      host: desk.id, scopes: ['openid'],
      audiences: ['https://api.example.test/wag-' + STAMP] });
    workload(wagAgent, wagIssuer, 'wagon-1', wag.id);
    const wagon = picture([record('urn:uuid:' + wagAgent, PLAIN)])
      .looks[0] || {};
    t.check(wagon.shape === 'agent' && wagon.sublabel.indexOf('ID-JAG:') < 0,
            '12. a wag workload is not an ID-JAG credential', wagon.sublabel);

    const stray = agentNamed('Stray ' + STAMP);
    workload(stray, 'https://stray.example.test/' + STAMP, 'stray-1',
      'not-a-registration');
    const lost = picture([record('urn:uuid:' + stray, '')]).looks[0] || {};
    t.check(lost.shape === 'agent' && lost.sublabel.indexOf('ID-JAG:') < 0,
            '12. a workload whose platform is not a registration is not ' +
            'an ID-JAG credential', lost.sublabel);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'agents on the delegation map',
  describe: 'an AI agent is one box with its client on the delegation ' +
            'picture, drawn as an agent, named, and linked to its page, ' +
            'with its host and an ID-JAG credential when they are stored',
  run: run
};
