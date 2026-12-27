#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: lifecycle_diagrams.js
//
// ===========================================================================
// THE DIAGRAMS OF docs/v1.3.x/object-lifecycles.md (#3262).
//
//   node tests/tools/lifecycle_diagrams.js --write
//
// One SVG per kind of directory object, drawn from the table below. The table
// is a statement about the code: `tests/object_lifecycles.js` holds its states
// and its moves to the modules that decide them, the page to its states, and
// the committed SVGs to what is drawn here.
//
// A box's `at` is its place on a grid, [column, row]. A move's `from` and `to`
// name boxes; `label` is the act, and "a or b" is a move either act makes.
// `by` moves the line sideways, so that two moves between the same boxes do not
// lie on each other, and `at` moves its label along it.
// `more` lists the moves that are not drawn: the diagram's `note` says them,
// the page's table has them, and the test holds them like the others.
// `start` is where an object begins and `end` what it does not come back from.
// ===========================================================================

const fs = require('fs');
const path = require('path');
const log = require('bunyan').createLogger({ name: 'lifecycle_diagrams',
  level: process.env.LOG_LEVEL || 'info' });

const OUT = path.join(__dirname, '..', '..', 'docs', 'v1.3.x', 'lifecycles');

const COLUMN = 282;
const ROW = 124;
const WIDTH = 146;
const HEIGHT = 44;
const MARGIN = 28;
const TOP = 58;
const LINE = 15;

// Every directory object with no state of its own.
const KEPT = {
  kept: { label: 'In the directory', at: [0, 0], start: true },
  deleted: { label: 'Deleted', at: [1, 0], end: true }
};

const DIAGRAMS = {
  person: {
    title: 'The lifecycle of a person',
    boxes: {
      waiting: { label: 'Not activated', at: [0, 0], start: true },
      enabled: { label: 'Enabled', at: [1, 0], start: true },
      disabled: { label: 'Disabled', at: [2, 0] },
      deleted: { label: 'Deleted', at: [1, 1], end: true }
    },
    moves: [
      { from: 'waiting', to: 'enabled', label: 'activate' },
      { from: 'enabled', to: 'disabled', by: -10, label: 'disable' },
      { from: 'disabled', to: 'enabled', by: -10, label: 'enable' },
      { from: 'waiting', to: 'deleted', label: 'delete' },
      { from: 'enabled', to: 'deleted', label: 'delete' },
      { from: 'disabled', to: 'deleted', label: 'delete' }
    ],
    more: [
      { from: 'waiting', to: 'disabled', label: 'disable' },
      { from: 'disabled', to: 'waiting', label: 'enable' },
      { from: 'enabled', to: 'waiting', label: 'remove the password' }
    ],
    note: 'Not activated: without a credential. Such a person can also be ' +
          'disabled, and enabled again.'
  },
  registration: {
    title: 'The lifecycle of a self-registration',
    boxes: {
      pending: { label: 'pending', at: [0, 0], start: true },
      'pending-approval': { label: 'pending-approval', at: [1, 0],
                            start: true },
      'pending-verification': { label: 'pending-verification', at: [0, 1],
                                start: true },
      active: { label: 'active', at: [1, 1], start: true },
      inactive: { label: 'inactive', at: [2, 1], start: true },
      rejected: { label: 'rejected', at: [2, 0], end: true }
    },
    moves: [
      { from: 'pending', to: 'pending-approval', label: 'verify' },
      { from: 'pending', to: 'pending-verification', label: 'approve' },
      { from: 'pending', to: 'active', by: -1, at: 0.4,
        label: 'approve or verify' },
      { from: 'pending-approval', to: 'active', label: 'approve' },
      { from: 'pending-verification', to: 'active', label: 'verify' },
      { from: 'inactive', to: 'active', label: 'approve' },
      { from: 'pending-approval', to: 'rejected', label: 'reject' },
      { from: 'inactive', to: 'rejected', label: 'reject' }
    ],
    more: [
      { from: 'pending', to: 'rejected', label: 'reject' },
      { from: 'pending-verification', to: 'rejected', label: 'reject' }
    ],
    note: 'pending is active at once when its other check was met before. ' +
          'pending and pending-verification can also be rejected.'
  },
  application: {
    title: 'The lifecycle of an application',
    boxes: {
      seen: { label: 'Seen', at: [0, 0], start: true },
      registered: { label: 'Registered', at: [1, 0], start: true },
      withdrawn: { label: 'Withdrawn', at: [2, 0] },
      deleted: { label: 'Deleted', at: [1, 1], end: true }
    },
    moves: [
      { from: 'seen', to: 'registered', label: 'register' },
      { from: 'registered', to: 'withdrawn', by: -10, label: 'withdraw' },
      { from: 'withdrawn', to: 'registered', by: -10, label: 'register' },
      { from: 'seen', to: 'deleted', label: 'delete' },
      { from: 'registered', to: 'deleted', label: 'delete' },
      { from: 'withdrawn', to: 'deleted', label: 'delete' }
    ]
  },
  agent: {
    title: 'The lifecycle of an agent',
    boxes: {
      pending: { label: 'pending', at: [0, 0], start: true },
      active: { label: 'active', at: [1, 0] },
      restricted: { label: 'restricted', at: [2, 0] },
      suspended: { label: 'suspended', at: [1, 1] },
      quarantined: { label: 'quarantined', at: [2, 1] },
      expired: { label: 'expired', at: [0, 2], end: true },
      revoked: { label: 'revoked', at: [1, 2], end: true },
      terminated: { label: 'terminated', at: [2, 2], end: true }
    },
    moves: [
      { from: 'pending', to: 'active', label: 'activate' },
      { from: 'active', to: 'restricted', by: -10, label: 'restrict' },
      { from: 'restricted', to: 'active', by: -10, label: 'unrestrict' },
      { from: 'active', to: 'suspended', by: -12, label: 'suspend' },
      { from: 'suspended', to: 'active', by: -12, label: 'resume' },
      { from: 'restricted', to: 'suspended', by: -10, label: 'suspend' },
      { from: 'suspended', to: 'restricted', by: -10, at: 0.64,
        label: 'resume' },
      { from: 'restricted', to: 'quarantined', label: 'quarantine' },
      { from: 'suspended', to: 'quarantined', by: -10,
        label: 'quarantine' },
      { from: 'quarantined', to: 'suspended', by: -10, label: 'release' },
      { from: 'expired', to: 'revoked', label: 'revoke' },
      { from: 'revoked', to: 'terminated', label: 'terminate' }
    ],
    more: [
      { from: 'active', to: 'quarantined', label: 'quarantine' },
      { from: 'expired', to: 'terminated', label: 'terminate' }
    ].concat(...['pending', 'active', 'restricted', 'suspended',
                 'quarantined'].map(function (from) {
      return [{ from: from, to: 'expired', label: 'expire' },
              { from: from, to: 'revoked', label: 'revoke' },
              { from: from, to: 'terminated', label: 'terminate' }];
    })),
    note: 'active can also be quarantined. Every state above can be ' +
          'expired, revoked or terminated, and an expired agent terminated.'
  },
  delegation: {
    title: 'The lifecycle of an agent delegation',
    boxes: {
      active: { label: 'active', at: [0, 0], start: true },
      suspended: { label: 'suspended', at: [1, 0] },
      revoked: { label: 'revoked', at: [0, 1], end: true }
    },
    moves: [
      { from: 'active', to: 'suspended', by: -10, label: 'suspend' },
      { from: 'suspended', to: 'active', by: -10, label: 'resume' },
      { from: 'active', to: 'revoked', label: 'revoke' },
      { from: 'suspended', to: 'revoked', label: 'revoke' }
    ]
  },
  platform: {
    title: 'The lifecycle of an agent platform registration',
    boxes: {
      active: { label: 'active', at: [0, 0], start: true },
      suspended: { label: 'suspended', at: [1, 0] },
      deleted: { label: 'Deleted', at: [0, 1], end: true }
    },
    moves: [
      { from: 'active', to: 'suspended', by: -10, label: 'suspend' },
      { from: 'suspended', to: 'active', by: -10, label: 'resume' },
      { from: 'active', to: 'deleted', label: 'remove' },
      { from: 'suspended', to: 'deleted', label: 'remove' }
    ]
  },
  device: {
    title: 'The lifecycle of a device',
    boxes: {
      active: { label: 'active', at: [0, 0], start: true },
      compromised: { label: 'compromised', at: [1, 0] },
      deleted: { label: 'Deleted', at: [0, 1], end: true }
    },
    moves: [
      { from: 'active', to: 'compromised', by: -10,
        label: 'mark compromised' },
      { from: 'compromised', to: 'active', by: -10, label: 'restore' },
      { from: 'active', to: 'deleted', label: 'remove' },
      { from: 'compromised', to: 'deleted', label: 'remove' }
    ]
  },
  switched: {
    title: 'The lifecycle of an object that is switched on and off',
    boxes: {
      disabled: { label: 'Disabled', at: [0, 0], start: true },
      enabled: { label: 'Enabled', at: [1, 0], start: true },
      deleted: { label: 'Deleted', at: [0, 1], end: true }
    },
    moves: [
      { from: 'disabled', to: 'enabled', by: -10, label: 'enable' },
      { from: 'enabled', to: 'disabled', by: -10, label: 'disable' },
      { from: 'disabled', to: 'deleted', label: 'delete' },
      { from: 'enabled', to: 'deleted', label: 'delete' }
    ]
  },
  subordinate: {
    title: 'The lifecycle of an OpenID Federation subordinate',
    boxes: {
      registered: { label: 'Registered', at: [0, 0], start: true },
      suspended: { label: 'Suspended', at: [1, 0] },
      revoked: { label: 'Revoked', at: [0, 1] }
    },
    moves: [
      { from: 'registered', to: 'suspended', by: -10, label: 'suspend' },
      { from: 'suspended', to: 'registered', by: -10,
        label: 'reinstate' },
      { from: 'registered', to: 'revoked', by: -12, label: 'revoke' },
      { from: 'revoked', to: 'registered', by: -12, label: 'register' },
      { from: 'suspended', to: 'revoked', label: 'revoke' }
    ]
  },
  kept: {
    title: 'The lifecycle of an object with no state of its own',
    boxes: KEPT,
    moves: [{ from: 'kept', to: 'deleted', label: 'delete' }]
  }
};

function esc(text) {
  log.debug("Entering esc().");
  log.debug("Leaving esc().");
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function middle(box) {
  log.debug("Entering middle().");
  log.debug("Leaving middle().");
  return { x: MARGIN + box.at[0] * COLUMN + WIDTH / 2,
           y: TOP + box.at[1] * ROW + HEIGHT / 2 };
}

// Where the line from a box's middle towards (dx, dy) leaves the box.
function border(at, dx, dy) {
  log.debug("Entering border().");
  const k = Math.min(dx ? WIDTH / 2 / Math.abs(dx) : Infinity,
                     dy ? HEIGHT / 2 / Math.abs(dy) : Infinity);
  log.debug("Leaving border().");
  return { x: at.x + dx * k, y: at.y + dy * k };
}

function move(boxes, one) {
  log.debug("Entering move(). " + one.from + " to " + one.to);
  const from = middle(boxes[one.from]);
  const to = middle(boxes[one.to]);
  const length = Math.hypot(to.x - from.x, to.y - from.y);
  const ux = (to.x - from.x) / length;
  const uy = (to.y - from.y) / length;
  const by = one.by || 0;
  // Moved to the left of the way it goes, so a pair lies apart.
  const start = border(from, ux, uy);
  const stop = border(to, -ux, -uy);
  const sx = -uy * by;
  const sy = ux * by;
  let x1 = start.x + sx;
  let y1 = start.y + sy;
  let x2 = stop.x + sx;
  let y2 = stop.y + sy;
  if (Math.abs(ux) > 0.01 && Math.abs(uy) > 0.01 && by) {
    // A slanted line moved sideways is cut at the edge it left through.
    y1 = start.y;
    x1 = start.x - sy * ux / uy + sx;
    y2 = stop.y;
    x2 = stop.x - sy * ux / uy + sx;
  }
  const flat = Math.abs(uy) < 0.01;
  const along = one.at || 0.5;
  const mx = x1 + (x2 - x1) * along;
  const my = y1 + (y2 - y1) * along;
  // Beside a slanted line, on the side it was moved to.
  const falls = ux * uy > 0;
  const right = by ? sx > 0 : !falls;
  const text = flat
    ? { x: mx, y: ux > 0 ? my - 7 : my + 16, anchor: 'middle' }
    : Math.abs(ux) < 0.01
      ? { x: mx + (uy > 0 ? 7 : -7), y: my + 5,
          anchor: uy > 0 ? 'start' : 'end' }
      : { x: mx + (right ? 8 : -8), y: my + (right === falls ? -4 : 14),
          anchor: right ? 'start' : 'end' };
  // The head is drawn, not a marker: not everything that shows an SVG
  // draws those.
  const head = [[0, 0], [-9, 4.5], [-9, -4.5]].map(function (p) {
    return (x2 + ux * p[0] - uy * p[1]).toFixed(1) + ',' +
      (y2 + uy * p[0] + ux * p[1]).toFixed(1);
  }).join(' ');
  log.debug("Leaving move().");
  return '  <line class="line" x1="' + x1.toFixed(1) + '" y1="' +
    y1.toFixed(1) + '" x2="' + x2.toFixed(1) + '" y2="' + y2.toFixed(1) +
    '"/>\n  <polygon class="head" points="' + head +
    '"/>\n  <text class="act" x="' + text.x.toFixed(1) + '" y="' +
    text.y.toFixed(1) + '" text-anchor="' + text.anchor + '">' +
    esc(one.label) + '</text>\n';
}

function draw(name) {
  log.debug("Entering draw(). " + name);
  const one = DIAGRAMS[name];
  const names = Object.keys(one.boxes);
  const columns = Math.max(...names.map((id) => one.boxes[id].at[0])) + 1;
  const rows = Math.max(...names.map((id) => one.boxes[id].at[1])) + 1;
  const width = Math.max(MARGIN * 2 + (columns - 1) * COLUMN + WIDTH, 520);
  const legend = TOP + (rows - 1) * ROW + HEIGHT + 34 + (one.note ? 24 : 0);
  const height = legend + 24;
  const said = one.moves.map(function (each) {
    return one.boxes[each.from].label + ' to ' + one.boxes[each.to].label +
      ': ' + each.label;
  }).join('. ') + '.' + (one.note ? ' ' + one.note : '');
  log.debug("Leaving draw().");
  return '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<!-- SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC ' +
    '-->\n<!-- SPDX-License-Identifier: BUSL-1.1 -->\n' +
    '<!-- Drawn by tests/tools/lifecycle_diagrams.js. -->\n' +
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + width + ' ' +
    height + '" width="' + width + '" height="' + height + '"\n     ' +
    'font-family="Helvetica, Arial, sans-serif" font-size="14" role="img"\n' +
    '     aria-labelledby="title desc">\n  <title id="title">' +
    esc(one.title) + '</title>\n  <desc id="desc">' + esc(said) +
    '</desc>\n  <style>\n' +
    '    .box { fill: #ffffff; stroke: #33475b; stroke-width: 1.5; }\n' +
    '    .start { fill: #e8f0fb; stroke: #1f5fbf; stroke-width: 2; }\n' +
    '    .end { fill: #eceff2; stroke: #33475b; stroke-width: 1.5; ' +
    'stroke-dasharray: 6 4; }\n' +
    '    .name { font-weight: bold; fill: #1b2733; }\n' +
    '    .act, .text { fill: #1b2733; font-size: 13px; }\n' +
    '    .line { stroke: #33475b; stroke-width: 1.5; }\n' +
    '    .head { fill: #33475b; }\n  </style>\n' +
    '  <rect width="' + width + '" height="' + height +
    '" fill="#ffffff"/>\n' +
    '  <text class="name" x="' + MARGIN + '" y="32">' + esc(one.title) +
    '</text>\n' +
    one.moves.map((each) => move(one.boxes, each)).join('') +
    names.map(function (id) {
      const box = one.boxes[id];
      const at = middle(box);
      return '  <rect class="' + (box.end ? 'end' : box.start ? 'start'
        : 'box') + '" x="' + (at.x - WIDTH / 2) + '" y="' +
        (at.y - HEIGHT / 2) + '" width="' + WIDTH + '" height="' + HEIGHT +
        '" rx="6"/>\n  <text class="name" x="' + at.x + '" y="' +
        (at.y + 5) + '" text-anchor="middle">' + esc(box.label) +
        '</text>\n';
    }).join('') +
    (one.note ? '  <text class="text" x="' + MARGIN + '" y="' +
      (legend - LINE - 6) + '">' + esc(one.note) + '</text>\n' : '') +
    '  <rect class="start" x="' + MARGIN + '" y="' + (legend - 11) +
    '" width="20" height="14" rx="3"/>\n  <text class="text" x="' +
    (MARGIN + 27) + '" y="' + (legend + 1) + '">can be the first state' +
    '</text>\n' + (!names.some((id) => one.boxes[id].end) ? ''
    : '  <rect class="end" x="' + (MARGIN + 200) + '" y="' +
    (legend - 11) + '" width="20" height="14" rx="3"/>\n' +
    '  <text class="text" x="' + (MARGIN + 227) + '" y="' + (legend + 1) +
    '">cannot be used again</text>\n') + '</svg>\n';
}

module.exports = { DIAGRAMS: DIAGRAMS, OUT: OUT, draw: draw };

if (require.main === module) {
  if (process.argv[2] !== '--write') {
    process.stderr.write('Use --write to write the diagrams.\n');
    process.exit(2);
  }
  fs.mkdirSync(OUT, { recursive: true });
  Object.keys(DIAGRAMS).forEach(function (name) {
    fs.writeFileSync(path.join(OUT, name + '.svg'), draw(name));
  });
}
