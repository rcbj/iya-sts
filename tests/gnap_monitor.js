// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_monitor.js
//
// ===========================================================================
// EVERY GNAP EVENT THE SERVICE RECORDS IS COUNTED (`gnap/gnap_monitor.ts`).
//
//   A. THE VOCABULARY IS COMPLETE: each event a GNAP module records by name
//      is one of `EVENTS`. An event that is not is dropped with a warning
//      (STS-GNAP-0650), so its number on `/admin/gnap/monitor` is missing and
//      no page says so. `grant.owner_queued` was one: a request waiting for
//      its absent owner was never counted.
//   B. AN EVENT IS COUNTED, on the row of who it is about.
//   C. A ROW STORED BEFORE AN EVENT WAS COUNTED is read with a zero for it,
//      and counts from there: never "not a number", in the row or a total.
//
// IN PROCESS, because A reads the service's own source and C needs a row an
// earlier version stored. The count over HTTP is
// `tests/protocol/sts_gnap_limits.js`'s section 4.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const monitor = require('../gnap/gnap_monitor');
const GnapMonitor = monitor.GnapMonitor;

async function run(t) {
  // --- A -----------------------------------------------------------------
  t.log.info('=== A. every recorded event is in the vocabulary ===');
  const directory = path.join(__dirname, '..', 'gnap');
  const recorded = {};
  fs.readdirSync(directory).filter(function (name) {
    return /\.js$/.test(name);
  }).forEach(function (name) {
    const text = fs.readFileSync(path.join(directory, name), 'utf8');
    // A call may be broken over lines, so the event is the first string
    // of a dotted name after `monitor.record(` or `monitor().record(`.
    const call = /monitor(?:\(\))?\.record\([^;]*?['"]([a-z]+\.[a-z_]+)['"]/g;
    let m = call.exec(text);
    while (m) {
      recorded[m[1]] = name;
      m = call.exec(text);
    }
  });
  const names = Object.keys(recorded);
  t.check(names.length >= 15 && names.indexOf('grant.owner_queued') >= 0,
          'A1. the calls are found in the source', names.length);
  const missing = names.filter(function (name) {
    return !monitor.EVENTS[name];
  });
  t.check(missing.length === 0, 'A2. each is counted', missing.map(
    function (name) {
      return name + ' (' + recorded[name] + ')';
    }).join(', '));

  // --- B -----------------------------------------------------------------
  t.log.info('=== B. an event is counted ===');
  monitor.record('monitor-client-b', 'grant.owner_queued', {});
  monitor.record('monitor-client-b', 'grant.owner_queued', {});
  const b = monitor.snapshot().rows['monitor-client-b'] || {};
  t.check(b.ownerQueued === 2 && b.lastEvent === 'grant.owner_queued',
          'B1. two requests that waited for their owner are two',
          JSON.stringify(b));

  // --- C -----------------------------------------------------------------
  t.log.info('=== C. a row an earlier version stored ===');
  const stored = new Map();
  const old = JSON.parse(JSON.stringify(monitor.snapshot().blank));
  delete old.ownerQueued;
  old.grants = 7;
  stored.set('monitor-client-c', old);
  const own = new GnapMonitor(Object.assign(GnapMonitor.defaultDeps(),
                                            { counters: stored }));
  const before = own.snapshot().rows['monitor-client-c'];
  t.check(before.ownerQueued === 0 && before.grants === 7,
          'C1. it is read with a zero, and keeps what it holds',
          JSON.stringify(before));
  own.record('monitor-client-c', 'grant.owner_queued', {});
  const after = own.snapshot().rows['monitor-client-c'];
  t.check(after.ownerQueued === 1 && after.grants === 7,
          'C2. and counts from there', JSON.stringify(after));
}

module.exports = {
  name: 'gnap_monitor',
  describe: 'every GNAP event the service records is counted, and a row ' +
            'an earlier version stored counts from zero',
  run: run
};
