// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/object_lifecycles.js
//
// ===========================================================================
// THE PAGE "OBJECT LIFECYCLES" SAYS WHAT THE CODE DOES (#3262).
//
// 1. Every state the code stores for a person's registration, an agent, a
//    delegation, a platform and a device is a box of that object's diagram,
//    and every box that is not "Deleted" is one the code stores.
// 2. An agent's moves are the ones `Agents.NEXT` allows, drawn or in the
//    note, and the page's table has each act.
// 3. The page names every state and every act, embeds every diagram with a
//    text, and is linked from each object's own page.
// 4. The committed diagrams are what the table draws.
//
// The registers are read, never run: nothing here makes an object.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const log = require('bunyan').createLogger({ name: 'object_lifecycles',
  level: process.env.LOG_LEVEL || 'info' });
const agents = require('../common/agents');
const devices = require('../common/devices');
const drawn = require('./tools/lifecycle_diagrams');

const ROOT = path.join(__dirname, '..');
const DOCS = path.join(ROOT, 'docs', 'v1.3.x');

// The object's own page, and the heading here it links to.
const LINKED = {
  'people.md': 'person',
  'self-registration.md': 'self-registration',
  'service-accounts.md': 'service-account',
  'applications.md': 'application',
  'agents.md': 'agent',
  'agent-delegation.md': 'agent-delegation',
  'devices.md': 'device',
  'oidfed.md': 'openid-federation-subordinate'
};

// A state a reader is shown and no entry stores.
const SHOWN = ['superseded'];

function read(rel) {
  log.debug("Entering read().");
  log.debug("Leaving read().");
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

// A TypeScript module's source where the tree has it. The compiled file keeps
// the same literals.
function source(name) {
  log.debug("Entering source().");
  const ts = name + '.ts';
  log.debug("Leaving source().");
  return read(fs.existsSync(path.join(ROOT, ts)) ? ts : name + '.js');
}

// Every word the source stores in, or compares with, a `status`.
function statusWords(text) {
  log.debug("Entering statusWords().");
  const found = new Set();
  const pattern = /\bstatus(?: ===| !==|:| =)\s+'([a-z-]+)'/g;
  let hit = pattern.exec(text);
  while (hit) {
    found.add(hit[1]);
    hit = pattern.exec(text);
  }
  log.debug("Leaving statusWords().");
  return Array.from(found);
}

function same(t, got, wanted, what) {
  log.debug("Entering same().");
  const a = Array.from(got).sort().join(', ');
  const b = Array.from(wanted).sort().join(', ');
  t.check(a === b, what, 'the code: ' + b + '; drawn: ' + a);
  log.debug("Leaving same().");
}

// The boxes of a diagram that are states, not the end of the entry.
function states(name) {
  log.debug("Entering states().");
  log.debug("Leaving states().");
  return Object.keys(drawn.DIAGRAMS[name].boxes).filter(function (id) {
    return id !== 'deleted';
  });
}

function codeHasTheStates(t) {
  log.debug("Entering codeHasTheStates().");
  same(t, states('agent'), agents.Agents.STATES, '1. an agent\'s states');
  same(t, states('device'), devices.Devices.STATUSES,
       '1. a device\'s states');
  same(t, states('delegation'),
       statusWords(source('common/agent_delegations'))
         .filter((one) => SHOWN.indexOf(one) < 0),
       '1. a delegation\'s states');
  const list = /const REGISTRATION_STATUSES = \{([^}]*)\}/
    .exec(read('ldap/ldap_server.js'));
  t.check(!!list, '1. the directory lists a registration\'s states');
  same(t, states('registration'),
       (list ? list[1].match(/'[a-z-]+'/g) || [] : [])
         .map((one) => one.slice(1, -1)),
       '1. a registration\'s states');
  const platforms = /status: action === 'resume' \? '(\w+)' : '(\w+)'/
    .exec(source('common/agent_platforms'));
  t.check(!!platforms, '1. a platform is suspended and resumed in one place');
  same(t, states('platform'), platforms ? platforms.slice(1) : [],
       '1. a platform\'s states');
  log.debug("Leaving codeHasTheStates().");
}

function agentMoves(t, page) {
  log.debug("Entering agentMoves().");
  const NEXT = agents.Agents.NEXT;
  const ENDS = ['expired', 'revoked', 'terminated'];
  const acts = { releaseQuarantine: 'release' };
  const picture = drawn.DIAGRAMS.agent;
  const allowed = new Set();
  Object.keys(NEXT).forEach(function (from) {
    Object.keys(NEXT[from]).forEach(function (act) {
      const to = NEXT[from][act];
      // Between two ends as well: an ended agent goes forward only.
      if ((ENDS.indexOf(from) < 0) === (ENDS.indexOf(to) < 0) &&
          from !== to) {
        allowed.add(from + ' ' + (acts[act] || act) + ' ' + to);
      }
    });
    if (ENDS.indexOf(from) < 0) {
      ENDS.forEach(function (to) {
        t.check(Object.values(NEXT[from]).indexOf(to) >= 0,
                '2. ' + from + ' can end ' + to + ', as the note says');
      });
    } else {
      t.check(Object.values(NEXT[from]).every((to) => ENDS.indexOf(to) >=
        ENDS.indexOf(from)), '2. nothing leads back from ' + from);
    }
  });
  // Said in the diagram's note, and a resume that returns to restricted.
  allowed.delete('active quarantine quarantined');
  allowed.delete('expired terminate terminated');
  allowed.add('suspended resume restricted');
  t.check(/active can also be quarantined/.test(picture.note),
          '2. the note says that an active agent can be quarantined');
  t.check(/an expired agent terminated/.test(picture.note),
          '2. and that an expired one can be terminated');
  same(t, picture.moves.map((one) => one.from + ' ' + one.label + ' ' +
                            one.to), allowed, '2. an agent\'s moves');
  const section = page.split('\n## Agent\n')[1].split('\n## ')[0];
  Object.keys(NEXT).forEach(function (from) {
    Object.keys(NEXT[from]).forEach(function (act) {
      const word = acts[act] || act;
      t.check(new RegExp('\\| [^|]*\\b' + word + '\\b[^|]* \\|')
        .test(section), '2. the table has the act ' + word);
    });
  });
  log.debug("Leaving agentMoves().");
}

function pageHasThem(t, page) {
  log.debug("Entering pageHasThem().");
  const text = page.toLowerCase();
  Object.keys(drawn.DIAGRAMS).forEach(function (name) {
    const one = drawn.DIAGRAMS[name];
    const found = new RegExp('!\\[([^\\]]{20,})\\]\\(lifecycles/' + name +
                             '\\.svg\\)').exec(page);
    t.check(!!found, '3. the page shows ' + name + ' with a text');
    const missing = Object.keys(one.boxes).map((id) => one.boxes[id].label)
      .concat(one.moves.map((each) => each.label))
      .filter((word) => name !== 'kept' &&
              text.indexOf(word.toLowerCase()) < 0);
    t.check(missing.length === 0, '3. the page names every state and act of ' +
            name, missing.join(', '));
  });
  Object.keys(LINKED).forEach(function (file) {
    t.check(read('docs/v1.3.x/' + file)
      .indexOf('(object-lifecycles.md#' + LINKED[file] + ')') >= 0,
    '3. ' + file + ' links to its lifecycle');
  });
  log.debug("Leaving pageHasThem().");
}

function committed(t) {
  log.debug("Entering committed().");
  const names = Object.keys(drawn.DIAGRAMS);
  names.forEach(function (name) {
    const file = path.join(drawn.OUT, name + '.svg');
    t.check(fs.existsSync(file) &&
            fs.readFileSync(file, 'utf8') === drawn.draw(name),
            '4. ' + name + '.svg is what the table draws',
            'run node tests/tools/lifecycle_diagrams.js --write');
  });
  same(t, fs.readdirSync(drawn.OUT), names.map((name) => name + '.svg'),
       '4. there is no other diagram');
  log.debug("Leaving committed().");
}

async function run(t) {
  log.debug("Entering run().");
  const page = fs.readFileSync(path.join(DOCS, 'object-lifecycles.md'),
                               'utf8');
  codeHasTheStates(t);
  agentMoves(t, page);
  pageHasThem(t, page);
  committed(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'object_lifecycles',
  describe: 'the page about object lifecycles says what the code does (#3262)',
  run: run
};
