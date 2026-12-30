// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/agent_inside_application.js
//
// ---------------------------------------------------------------------------
// AN AGENT IS DRAWN INSIDE ITS APPLICATION'S BOX (#3622).
//
// rcbj, 2026-12-29: "The delegation map has to show the agent within the
// application. It makes no sense that there are separate boxes for the
// application and agent that each have a bunch of lines going in and out
// with no relationship between them." And on the many-agents case: "prepare
// for the possibility that an application may have multiple agents."
//
// The graph (`common/delegation.js`) says which application an agent acts
// through by `parent` on the agent's node, and the drawing
// (`admin-ui/web_delegation_map.ts`, the one copy the console and this
// process both run) puts the agent's box inside that application's. Held
// here, in process, because the cases worth holding are graphs a test has
// to CHOOSE (tests/CLAUDE.md asks that first):
//
//   1. TWO AGENTS ON ONE APPLICATION: each agent's node names the
//      application as its `parent`, and a line naming an agent ends on that
//      agent's own box while a line naming the application ends on the
//      application's;
//   2. AN APPLICATION NO AGENT HOLDS, beside them (the shape of the film's
//      still: an API application next to the agent's), holds no box and is
//      nobody's parent;
//   3. AN AGENT WITH NO APPLICATION is a box of its own, with no parent;
//   4. AN AGENT NO ACT NAMED is still drawn inside the application of the
//      client it holds;
//   5. 1, 2, 5 AND 12 AGENTS in one application: every agent's box is inside
//      the application's, in one row under its name, no two overlap, each
//      agent's line ends on its own box and the application's line on the
//      outer box, outside every agent's;
//   6. A KERBEROS `both` BOX is drawn as it was: the same size, no box
//      inside it, its figure inside its rectangle.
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

const log = require('bunyan').createLogger({ name: 'agent_inside_application',
  level: process.env.LOG_LEVEL || 'info' });

// Invented for this file: the application, its two client ids, the API
// application no agent holds, the target and the owner, each stamped.
const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const APP = 'aia-app-' + STAMP;
const FIRST = 'aia-first-' + STAMP;
const SECOND = 'aia-second-' + STAMP;
const API = 'aia-api-' + STAMP;
const TARGET = 'aia-target-' + STAMP;
const OWNER = 'aia-owner-' + STAMP;
const PERSON = 'aia-person-' + STAMP;

function act(name, form) {
  log.debug("Entering act(). " + name);
  const out = agents.act(name, form, ADMIN);
  if (!out.ok) {
    throw new Error('a fixture was refused: ' + JSON.stringify(out));
  }
  log.debug("Leaving act().");
  return out;
}

// An active agent, holding `client` where one is named.
function agentHolding(name, client) {
  log.debug("Entering agentHolding().");
  const made = act('create', { owner: OWNER, sponsor: OWNER,
    purpose: 'is drawn inside an application', displayName: name });
  act('activate', { id: made.agent.id });
  if (client) {
    act('issueCredential', { id: made.agent.id, kind: 'oauth-client',
      ref: client });
  }
  log.debug("Leaving agentHolding().");
  return made.agent.id;
}

function record(presented, client, target) {
  log.debug("Entering record().");
  const kind = delegation.TYPES.find(function (one) {
    return one.type === 'oauth-delegation';
  });
  const row = delegation.record({ protocol: kind.protocol, type: kind.type,
    outcome: delegation.OUTCOMES[0], initial: { presented: PERSON },
    intermediary: { presented: presented, application: client },
    target: { application: target || TARGET },
    authorizedBy: 'a test', note: 'recorded by a test' });
  log.debug("Leaving record().");
  return row;
}

function picture(rows) {
  log.debug("Entering picture().");
  const graph = delegation.graph(rows);
  const looked = adminViews.delegationLooks(graph, {});
  const drawn = delegationMap.render(graph, { resolve: looked.resolve,
    labelOf: looked.labelOf });
  log.debug("Leaving picture().");
  return { graph: graph, looks: looked.looks, drawn: drawn };
}

function nodeOf(graph, presented) {
  log.debug("Entering nodeOf().");
  const found = graph.nodes.filter(function (node) {
    return node.presented === presented ||
      (node.application === presented && !node.presented);
  })[0] || null;
  log.debug("Leaving nodeOf().");
  return found;
}

// GEOMETRY. Whether one box is inside another, whether two overlap, and
// whether a point is on a box's edge, within the drawing's rounding.
function inside(inner, outer) {
  log.debug("Entering inside().");
  const yes = !!inner && !!outer &&
    inner.x - inner.width / 2 >= outer.x - outer.width / 2 - 0.5 &&
    inner.x + inner.width / 2 <= outer.x + outer.width / 2 + 0.5 &&
    inner.y - inner.height / 2 >= outer.y - outer.height / 2 - 0.5 &&
    inner.y + inner.height / 2 <= outer.y + outer.height / 2 + 0.5;
  log.debug("Leaving inside().");
  return yes;
}

function overlap(a, b) {
  log.debug("Entering overlap().");
  const yes = Math.abs(a.x - b.x) * 2 < a.width + b.width - 0.5 &&
    Math.abs(a.y - b.y) * 2 < a.height + b.height - 0.5;
  log.debug("Leaving overlap().");
  return yes;
}

function onEdge(point, box) {
  log.debug("Entering onEdge().");
  if (!point || !box) {
    log.debug("Leaving onEdge(). Nothing.");
    return false;
  }
  const l = box.x - box.width / 2;
  const r = box.x + box.width / 2;
  const t = box.y - box.height / 2;
  const b = box.y + box.height / 2;
  const within = point.x >= l - 1 && point.x <= r + 1 &&
    point.y >= t - 1 && point.y <= b + 1;
  const near = Math.min(Math.abs(point.x - l), Math.abs(point.x - r),
                        Math.abs(point.y - t), Math.abs(point.y - b));
  log.debug("Leaving onEdge().");
  return within && near <= 1.5;
}

function strictlyIn(point, box) {
  log.debug("Entering strictlyIn().");
  const yes = Math.abs(point.x - box.x) * 2 < box.width - 2 &&
    Math.abs(point.y - box.y) * 2 < box.height - 2;
  log.debug("Leaving strictlyIn().");
  return yes;
}

// The end of a line that is at a node: `from` or `to`.
function endAt(drawn, edge, id) {
  log.debug("Entering endAt().");
  const line = (drawn.lines || {})[edge.id];
  log.debug("Leaving endAt().");
  return !line ? null : edge.from === id ? line.from : line.to;
}

function inTheRegistry(t) {
  log.debug("Entering inTheRegistry().");
  [API, TARGET].forEach(function (id) {
    adminActions.applicationsAction({ action: 'create', identifier: id,
      'field.oauthClientId': id }, ['oauth2']);
  });
  adminActions.applicationsAction({ action: 'create', identifier: APP,
    'field.oauthClientId': FIRST + '\n' + SECOND }, ['oauth2']);
  t.check(!!applications.forClientId(SECOND) &&
          applications.forClientId(SECOND).identifier === APP,
          'precondition: one application registers both client ids');
  ldap.createUser(OWNER, { invent: false, attributes: { cn: OWNER,
    sn: 'Owner', mail: OWNER + '@example.test' } });
  const one = agentHolding('First ' + STAMP, FIRST);
  const two = agentHolding('Second ' + STAMP, SECOND);

  const p = picture([record('urn:uuid:' + one, FIRST),
                     record('urn:uuid:' + two, SECOND),
                     record(FIRST, FIRST, API)]);
  const a = nodeOf(p.graph, 'urn:uuid:' + one) || {};
  const b = nodeOf(p.graph, 'urn:uuid:' + two) || {};
  const app = p.graph.nodes.filter(function (node) {
    return node.application === APP && !/^urn:uuid:/.test(node.presented);
  })[0] || {};
  t.check(!!app.id && !!a.id && !!b.id && a.id !== b.id &&
          a.parent === app.id && b.parent === app.id,
          '1. both agents name the one application as their parent',
          JSON.stringify(p.graph.nodes));
  t.equal([(p.looks[a.id] || {}).shape, (p.looks[b.id] || {}).shape,
           (p.looks[app.id] || {}).shape].join(' '),
          'agent agent application',
          '1. two agents drawn as agents, in an application');
  const boxes = p.drawn.boxes || {};
  t.check(inside(boxes[a.id], boxes[app.id]) &&
          inside(boxes[b.id], boxes[app.id]) &&
          !overlap(boxes[a.id], boxes[b.id]),
          '1. both boxes are inside the application\'s and apart',
          JSON.stringify(boxes));
  // Every line that names an agent ends on that agent's box; every line
  // that names the application on the application's, and in no agent's.
  const ends = [];
  p.graph.edges.forEach(function (edge) {
    [edge.from, edge.to].forEach(function (id) {
      if (id === a.id || id === b.id || id === app.id) {
        ends.push({ id: id, at: endAt(p.drawn, edge, id), edge: edge.id });
      }
    });
  });
  const wrong = ends.filter(function (end) {
    const mine = onEdge(end.at, boxes[end.id]);
    const inAgent = end.id === app.id && end.at &&
      (strictlyIn(end.at, boxes[a.id]) || strictlyIn(end.at, boxes[b.id]));
    return !mine || inAgent;
  });
  t.check(ends.length >= 5 && !wrong.length,
          '1. every line ends on the box it names: ' + ends.length +
          ' ends', JSON.stringify(wrong));
  t.check(ends.some(function (end) {
    return end.id === a.id;
  }) && ends.some(function (end) {
    return end.id === app.id;
  }), '1. the agent has lines of its own and so has the application');

  const api = p.graph.nodes.filter(function (node) {
    return node.application === API;
  })[0] || {};
  t.check(!!api.id && !api.parent && !p.graph.nodes.some(function (node) {
    return node.parent === api.id;
  }), '2. an application no agent holds holds no box and is in none');

  const bare = agentHolding('Bare ' + STAMP, '');
  const alone = picture([record('urn:uuid:' + bare, '')]);
  const lone = nodeOf(alone.graph, 'urn:uuid:' + bare) || {};
  t.equal([(alone.looks[lone.id] || {}).shape, lone.parent || '',
           String(((alone.drawn.boxes || {})[lone.id] || {}).parent)]
            .join(' | '),
          'agent |  | ', '3. an agent with no application is a box of its ' +
          'own');

  const unnamed = picture([record(SECOND, SECOND)]);
  const held = unnamed.graph.nodes.filter(function (node) {
    return node.parent && node.presented === 'urn:uuid:' + two;
  });
  t.equal(held.length, 1, '4. an agent no act named is drawn inside its ' +
          'application all the same', JSON.stringify(unnamed.graph.nodes));
  log.debug("Leaving inTheRegistry().");
}

// A CHOSEN GRAPH, drawn: one application with `count` agents, each with a
// line to the target and one from the issuer, and the application's own
// line to the target. Its looks are stated, as a caller's would be.
function many(count) {
  log.debug("Entering many(). " + count);
  const nodes = [{ id: ' sts', kind: 'sts', roles: {} },
    { id: 'app', kind: 'party', application: 'app', chiefRole: 'intermediary',
      roles: { intermediary: 1 } },
    { id: 'target', kind: 'party', application: 'target',
      chiefRole: 'target', roles: { target: 1 } }];
  const edges = [{ id: 'app>target', from: 'app', to: 'target',
    relation: 'may-delegate', mechanism: 'constrained' }];
  const looks = {
    ' sts': { shape: 'sts', label: 'Iya-STS', sublabel: '' },
    app: { shape: 'application', label: 'The application',
           sublabel: 'application', identifier: 'client_id: app' },
    target: { shape: 'application', label: 'Target',
              sublabel: 'application' }
  };
  for (let i = 0; i < count; i++) {
    const id = 'urn:uuid:agent-' + i;
    nodes.push({ id: id, kind: 'party', presented: id, parent: 'app',
      chiefRole: 'intermediary', roles: { intermediary: 1 } });
    looks[id] = { shape: 'agent', label: 'Agent number ' + i,
                  sublabel: 'AI agent, active' };
    edges.push({ id: id + '>target', from: id, to: 'target',
      relation: 'reaches', acts: 1, issued: 1, produced: [] });
    edges.push({ id: 'sts>' + id, from: ' sts', to: id, relation: 'issued',
      acts: 1, issued: 1, produced: [] });
  }
  const drawn = delegationMap.render({ nodes: nodes, edges: edges }, {
    resolve: function (node) {
      log.debug("Entering resolve().");
      log.debug("Leaving resolve().");
      return looks[node.id];
    } });
  log.debug("Leaving many().");
  return { nodes: nodes, edges: edges, drawn: drawn };
}

function inTheDrawing(t) {
  log.debug("Entering inTheDrawing().");
  [1, 2, 5, 12].forEach(function (count) {
    const p = many(count);
    const boxes = p.drawn.boxes || {};
    const agentIds = p.nodes.filter(function (node) {
      return node.parent;
    }).map(function (node) {
      return node.id;
    });
    const out = boxes.app;
    t.check(!p.drawn.failed && agentIds.every(function (id) {
      return boxes[id] && boxes[id].parent === 'app' &&
        inside(boxes[id], out);
    }), '5. ' + count + ' agent(s) inside the application',
            p.drawn.failed || JSON.stringify(boxes));
    const tops = agentIds.map(function (id) {
      return Math.round(boxes[id].y - boxes[id].height / 2);
    });
    let apart = true;
    agentIds.forEach(function (one, i) {
      agentIds.slice(i + 1).forEach(function (other) {
        apart = apart && !overlap(boxes[one], boxes[other]);
      });
    });
    t.check(apart && tops.every(function (top) {
      return top === tops[0];
    }) && tops[0] > out.y - out.height / 2 + 20,
            '5. ' + count + ' agent(s) in one row under the name, apart',
            JSON.stringify(tops));
    const stray = p.edges.filter(function (edge) {
      const line = (p.drawn.lines || {})[edge.id];
      if (!line) {
        return true;
      }
      if (edge.from === 'app') {
        return !onEdge(line.from, out) || agentIds.some(function (id) {
          return strictlyIn(line.from, boxes[id]);
        });
      }
      const agent = edge.to === 'target' ? edge.from : edge.to;
      return !onEdge(edge.to === 'target' ? line.from : line.to,
                     boxes[agent]);
    });
    t.check(!stray.length, '5. with ' + count + ' agent(s) each line ends ' +
            'on the box it names', JSON.stringify(stray.map(function (edge) {
      return [edge.id, (p.drawn.lines || {})[edge.id]];
    })));
  });

  // THE `both` BOX, alone and beside an application holding an agent.
  const both = { id: 'HTTP/web@EXAMPLE', kind: 'party', key: 'HTTP/web',
    application: 'web', chiefRole: 'intermediary', roles: {} };
  const bothLook = { shape: 'both', label: 'HTTP/web@EXAMPLE',
                     sublabel: 'person + application' };
  const draw = function (withAgents) {
    log.debug("Entering draw().");
    const p = many(withAgents ? 2 : 0);
    const nodes = p.nodes.concat([both]);
    const drawn = delegationMap.render({ nodes: nodes,
      edges: p.edges.concat([{ id: 'both>target', from: both.id,
        to: 'target', relation: 'reaches', acts: 1, issued: 1,
        produced: [] }]) }, {
      resolve: function (node) {
        log.debug("Entering resolve().");
        log.debug("Leaving resolve().");
        return node.id === both.id ? bothLook
          : node.kind === 'sts' ? { shape: 'sts', label: 'Iya-STS' }
          : node.parent ? { shape: 'agent', label: node.id,
                            sublabel: 'AI agent, active' }
          : { shape: 'application', label: node.id };
      } });
    log.debug("Leaving draw().");
    return drawn;
  };
  const plain = draw(false);
  const beside = draw(true);
  const one = (plain.boxes || {})[both.id] || {};
  const two = (beside.boxes || {})[both.id] || {};
  t.check(one.width > 0 && one.height > 0 && one.parent === '' &&
          two.width === one.width && two.height === one.height &&
          two.parent === '',
          '6. a Kerberos both box is the same size, in no box',
          JSON.stringify([one, two]));
  t.check(!Object.keys(beside.boxes || {}).some(function (id) {
    return beside.boxes[id].parent === both.id;
  }) && /<circle cx="[-\d.]+" cy="[-\d.]+" r="(?!1\.6")/.test(beside.svg),
          '6. and it holds no box and still carries its figure');
  log.debug("Leaving inTheDrawing().");
}

function run(t) {
  log.debug("Entering run().");
  realms.run(realms.DEFAULT_REALM, function () {
    inTheRegistry(t);
  });
  inTheDrawing(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'an agent inside its application',
  describe: 'the delegation picture draws each agent inside the box of the ' +
            'application it acts through, with every line on the box it ' +
            'names, for one agent to twelve',
  run: run
};
