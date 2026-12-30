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
//   1. THE AGENT INSIDE ITS APPLICATION (#3622): the act that names the agent
//      ends on the agent's own box, which is drawn inside the box of its
//      client's application, and the act that names the client ends on the
//      application's box, which is an application;
//   2. HOW IT LOOKS: the agent's shape, display name and lifecycle, and a
//      link to its page; the drawing carries the robot's head and no person's;
//   3. A SUSPENDED agent says so on its box;
//   4. AN AGENT WITH NO CLIENT is still an agent;
//   5. ANYBODY ELSE'S `urn:uuid:` is not one, and an application that is no
//      agent's client stays an application;
//   6. A REVOKED CLIENT'S application still holds the agent whose it was;
//   7. the key beside the picture has the agent's row.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const applications = require('../common/applications');
const ldap = require('../ldap/ldap_server');
const adminActions = require('../admin-core/admin_actions');
const adminViews = require('../admin-core/admin_views');
const agents = require('../common/agents');
const delegation = require('../common/delegation');
const delegationMap = require('../admin-ui/delegation_map');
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
  const drawn = delegationMap.render(graph, { resolve: looked.resolve,
    labelOf: looked.labelOf });
  log.debug("Leaving picture().");
  return { graph: graph, acting: acting, svg: drawn.svg, drawn: drawn,
    all: looked.looks, looks: acting.map(function (node) {
      return looked.looks[node.id];
    }) };
}

// The node an identity is drawn as.
function nodeOf(graph, presented) {
  log.debug("Entering nodeOf().");
  const found = graph.nodes.filter(function (node) {
    return node.presented === presented;
  })[0] || null;
  log.debug("Leaving nodeOf().");
  return found;
}

function run(t) {
  log.debug("Entering run().");
  realms.run(realms.DEFAULT_REALM, function () {
    [CLIENT, PLAIN, TARGET].forEach(function (id) {
      adminActions.applicationsAction({ action: 'create', identifier: id,
        'field.oauthClientId': id }, ['oauth2']);
    });
    ldap.createUser(OWNER, { invent: false, attributes: { cn: OWNER,
      sn: 'Owner', mail: OWNER + '@example.test' } });
    const id = agentNamed(NAME);
    act('issueCredential', { id: id, kind: 'oauth-client',
      ref: CLIENT });
    t.check(!!applications.forClientId(CLIENT),
            'precondition: a registered client is the agent\'s');

    const both = [record('urn:uuid:' + id, CLIENT), record(CLIENT, CLIENT)];
    const one = picture(both);
    const agentNode = nodeOf(one.graph, 'urn:uuid:' + id) || {};
    const appNode = nodeOf(one.graph, CLIENT) || {};
    const look = one.all[agentNode.id] || {};
    t.equal(one.acting.length, 2, '1. the agent and its client are two boxes');
    t.equal(agentNode.parent, appNode.id,
            '1. and the agent\'s box is inside its client\'s application\'s',
            JSON.stringify(one.graph.nodes));
    t.equal((one.all[appNode.id] || {}).shape, 'application',
            '1. which is drawn as an application');
    const boxes = one.drawn.boxes || {};
    const inner = boxes[agentNode.id] || {};
    const outer = boxes[appNode.id] || {};
    t.check(inner.parent === appNode.id &&
            inner.x - inner.width / 2 >= outer.x - outer.width / 2 &&
            inner.x + inner.width / 2 <= outer.x + outer.width / 2 &&
            inner.y - inner.height / 2 >= outer.y - outer.height / 2 &&
            inner.y + inner.height / 2 <= outer.y + outer.height / 2,
            '1. and is drawn inside it', JSON.stringify([inner, outer]));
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
    const paused = picture(both);
    const pausedLook = paused.all[(nodeOf(paused.graph, 'urn:uuid:' + id) ||
                                  {}).id] || {};
    t.check(/^AI agent, suspended/.test(pausedLook.sublabel),
            '3. a suspended agent says so', pausedLook.sublabel);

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
    const revoked = picture([record(CLIENT, CLIENT)]);
    const held = revoked.graph.nodes.filter(function (node) {
      return node.parent === (nodeOf(revoked.graph, CLIENT) || {}).id;
    }).map(function (node) {
      return (revoked.all[node.id] || {}).shape;
    });
    t.equal(held.join(' '), 'agent', '6. the application of a revoked ' +
            'client still holds the agent whose it was');

    t.check(adminViews.delegationMapModel({}).mapKey
      .indexOf('An AI agent.') >= 0, '7. the key has the agent\'s row');
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'agents on the delegation map',
  describe: 'an AI agent is a box inside its client\'s application on the ' +
            'delegation picture, drawn as an agent, named, and linked to ' +
            'its page',
  run: run
};
