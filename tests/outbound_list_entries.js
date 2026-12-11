// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/outbound_list_entries.js
//
// `security.outboundAllowedHosts` as `federation/federation_http.ts` reads
// it (#2481):
//
//   A. an IPv6 entry in any spelling — upper case, uncompressed, bracketed,
//      an IPv4-mapped one — names the address the WHATWG parser hands the
//      request, and the host is put in the same spelling;
//   B. `outboundListPermits()` says WHY with a structured `kind`, and
//      `vetHost()` names its refusal from it;
//   C. a risk download's URL setting admits its own host for that download
//      only (#2619): the list itself does not name it, a changed URL is
//      seen at once, and two realms with their own URLs never admit each
//      other's;
//   E. a new product install's list is `private,loopback` (#2587) and
//      development's is `*`, and
//      `security.outboundEmptyMeansAny` is off (an upgraded store is given
//      that marker by upgrade-1.1.0.sql, which tests/postgres_schema.js and
//      tests/mariadb_schema.js hold);
//   F. the marker (#2481): an EMPTY effective list is read as `*` only
//      while it is on, warned once per realm under STS-FED-0254, and a list
//      that names hosts is used as written whatever it says; barrier-started
//      parallel callers in two realms still warn once per realm;
//   D. concurrency: barrier-started parallel `vetHost()` calls in two realms
//      whose risk URLs and lists differ, many rounds, each answered by its
//      own realm's values while those values change between rounds — a
//      download's own host admitted for it, and for no other caller.
//
// The settings and realms are put back however a check goes.

const path = require('path');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');

const log = require('bunyan').createLogger({
  name: 'test-outbound-list-entries',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info'
});

async function run(t) {
  log.debug("Entering run().");
  const config = require(ROOT + '/common/config');
  const realms = require(ROOT + '/common/realms');
  const http = require(ROOT + '/federation/federation_http');
  const FederationHttp = http.FederationHttp;
  const canonical = function (raw) {
    log.debug("Entering canonical().");
    log.debug("Leaving canonical().");
    return FederationHttp.canonicalHost(raw);
  };
  const touched = ['security.outboundAllowedHosts', 'risk.mdsUrl',
    'risk.breachApiUrl', 'devices.androidStatusUrl',
    'security.outboundEmptyMeansAny'];
  const made = [];
  try {
    // ------------------------------------------------------------- E
    config.setOverride('global.mode', 'product');
    let productDefault = null;
    try {
      productDefault = config.value('security.outboundAllowedHosts');
    } finally {
      config.clearOverride('global.mode');
    }
    t.equal([].concat(productDefault || []).join(',').replace(/\s/g, ''),
            'private,loopback',
            'E1. a new product install starts with private,loopback (#2587, ' +
            '#2619)');
    t.equal([].concat(config.value('security.outboundAllowedHosts') || [])
      .join(','), '*', 'E2. development starts with *');
    t.equal(config.value('security.outboundEmptyMeansAny'), false,
            'E3. a new install does not read an empty list as any host');

    // ------------------------------------------------------------- A
    t.equal(canonical('2001:DB8:0:0:0:0:0:1'), '2001:db8::1',
            'A1. an uncompressed upper-case IPv6 entry is compressed');
    t.equal(canonical('[2001:db8::1]'), '2001:db8::1',
            'A2. a bracketed entry loses its brackets');
    t.equal(canonical(' [2001:0db8:0000::0001] '), '2001:db8::1',
            'A3. spaces, brackets and leading zeros all go');
    t.equal(canonical('::ffff:8.8.8.8'), '8.8.8.8',
            'A4. an IPv4-mapped address is its IPv4 (dotted)');
    t.equal(canonical('::FFFF:808:808'), '8.8.8.8',
            'A5. an IPv4-mapped address is its IPv4 (hex)');
    t.equal(canonical('Partner.Example.'), 'partner.example',
            'A6. a name is lower case with no trailing dot');
    t.equal(canonical('.partner.example'), '.partner.example',
            'A7. a leading-dot entry is kept as one');
    t.equal(canonical('2001:db8::zz'), '2001:db8::zz',
            'A8. what does not parse is compared as written');

    // Public IPv6 addresses: 2001:db8::/32 is the documentation range,
    // which the service counts as internal and dials without an entry.
    config.setOverride('security.outboundAllowedHosts',
                       '[2A00:1450:0:0::1], 2a00:1450:0000::0002,::ffff:8.8.4.4');
    t.equal(http.outboundListPermits('2a00:1450::1').ok, true,
            'A9. a bracketed upper-case entry names the parsed host');
    t.equal(http.outboundListPermits('[2a00:1450::2]').ok, true,
            'A10. a host still in brackets matches an unbracketed entry');
    const unnamed = http.outboundListPermits('2a00:1450::3');
    t.equal(unnamed.ok + '/' + unnamed.kind, 'false/public-ip',
            'A11. a public address the list does not name is refused');
    t.equal(http.outboundListPermits('8.8.4.4').ok, true,
            'A12. a mapped entry names the IPv4 address it reaches');
    t.equal(http.outboundListPermits('::ffff:808:404').ok, true,
            'A13. and a mapped host is compared as that address too');
    const dialled = await http.vetHost('2a00:1450::1');
    t.equal(dialled.ok, true,
            'A14. vetHost() dials the address an IPv6 entry names (' +
            (dialled.why || '') + ')');

    // ------------------------------------------------------------- B
    config.setOverride('security.outboundAllowedHosts', 'idp.example.test');
    const kinds = {
      'idp.example.test': ['listed', true],
      'other.example.test': ['unlisted', false],
      '8.8.8.8': ['public-ip', false],
      '10.0.0.1': ['private', true]
    };
    Object.keys(kinds).forEach(function (host) {
      const permit = http.outboundListPermits(host);
      t.equal(permit.kind + '/' + permit.ok,
              kinds[host][0] + '/' + kinds[host][1],
              'B1. ' + host + ' is ' + kinds[host][0]);
    });
    config.setOverride('risk.mdsUrl', 'https://mds.example.test/blob');
    const risk = http.outboundListPermits('mds.example.test');
    t.equal(risk.kind + '/' + risk.ok, 'unlisted/false',
            'B2. the list itself does not name a risk download\'s host ' +
            '(#2619)');
    const ip = await http.vetHost('8.8.8.8');
    t.equal(ip.kind, 'public-ip',
            'B3. vetHost() names an unlisted public IP public-ip');
    const name = await http.vetHost('other.example.test');
    t.equal(name.kind, 'internal',
            'B4. and an unlisted name internal, as before');

    // ------------------------------------------------------------- F
    // An instance of this test's own, whose log records its warnings, so
    // the once-per-realm state is only this test's.
    const warned = [];
    const quiet = function () {
      return undefined;
    };
    const markerDeps = Object.assign(FederationHttp.defaultDeps(), {
      log: { debug: quiet, info: quiet, error: quiet, trace: quiet,
             warn: function (line) {
               warned.push(String(line));
             } }
    });
    const marked = new FederationHttp(markerDeps);
    config.setOverride('security.outboundAllowedHosts', '');
    config.clearOverride('security.outboundEmptyMeansAny');
    const strict = marked.outboundListPermits('partner.example.test');
    t.equal(strict.ok + '/' + strict.kind, 'false/unlisted',
            'F1. without the marker an empty list refuses a host name');
    config.setOverride('security.outboundEmptyMeansAny', true);
    const loose = marked.outboundListPermits('partner.example.test');
    t.equal(loose.ok + '/' + loose.kind, 'true/listed',
            'F2. with the marker an empty list is read as *');
    const looseIp = marked.outboundListPermits('8.8.8.8');
    t.equal(looseIp.ok + '/' + looseIp.kind, 'false/public-ip',
            'F3. and, as *, it still does not name a public IP address');
    marked.outboundListPermits('again.example.test');
    t.check(warned.length === 1 && /STS-FED-0254/.test(warned[0]) &&
            /security\.outboundEmptyMeansAny/.test(warned[0]) &&
            /security\.outboundAllowedHosts/.test(warned[0]),
            'F4. the reading is warned once, under STS-FED-0254, naming ' +
            'both settings', warned.join(' | '));
    config.setOverride('security.outboundAllowedHosts', 'idp.example.test');
    const narrow = marked.outboundListPermits('partner.example.test');
    const named = marked.outboundListPermits('idp.example.test');
    t.equal(narrow.ok + '/' + named.ok, 'false/true',
            'F5. with the marker, a list that names hosts is used as ' +
            'written');
    config.setOverride('security.outboundAllowedHosts', '');
    config.setOverride('security.outboundEmptyMeansAny', false);
    t.equal(marked.outboundListPermits('partner.example.test').ok, false,
            'F6. the marker turned off makes an empty list strict again');
    config.setOverride('security.outboundEmptyMeansAny', true);

    // ------------------------------------------------------------- C
    config.setOverride('security.outboundEmptyMeansAny', false);
    config.setOverride('security.outboundAllowedHosts', 'idp.example.test');
    config.setOverride('risk.mdsUrl', 'https://first.example.test/blob');
    const mds = { ownDownload: 'risk.mdsUrl' };
    t.equal([(await http.vetHost('first.example.test', mds)).ok,
             (await http.vetHost('first.example.test')).ok,
             http.outboundListPermits('first.example.test').ok].join(','),
            'true,false,false',
            'C1. the MDS download admits its own host; another caller, and ' +
            'the list itself, do not');
    config.setOverride('risk.mdsUrl', 'https://second.example.test/blob');
    t.equal([(await http.vetHost('first.example.test', mds)).ok,
             (await http.vetHost('second.example.test', mds)).ok].join(','),
            'false,true',
            'C2. a changed URL is seen at once, the old host no longer ' +
            'admitted');
    config.clearOverride('risk.mdsUrl');
    config.setOverride('security.outboundEmptyMeansAny', true);

    const realmA = realms.create({ id: 'ole-a', name: 'ole-a' });
    const realmB = realms.create({ id: 'ole-b', name: 'ole-b' });
    if (!realmA.ok || !realmB.ok) {
      t.bad('could not create the two realms',
            (realmA.errors || []).concat(realmB.errors || []).join(' '));
      log.debug("Leaving run(). No realms.");
      return;
    }
    made.push('ole-a', 'ole-b');
    realms.setOverride('ole-a', 'risk.mdsUrl', 'https://a.example.test/x');
    realms.setOverride('ole-b', 'risk.mdsUrl', 'https://b.example.test/x');
    realms.setOverride('ole-a', 'security.outboundAllowedHosts',
                       'idp.example.test');
    realms.setOverride('ole-b', 'security.outboundAllowedHosts',
                       'idp.example.test');
    const both = function () {
      return Promise.all([
        http.vetHost('a.example.test', { ownDownload: 'risk.mdsUrl' }),
        http.vetHost('b.example.test', { ownDownload: 'risk.mdsUrl' })
      ]).then(function (answers) {
        return answers.map(function (one) {
          return one.ok;
        });
      });
    };
    const inA = await realms.run(realmA.realm, both);
    const inB = await realms.run(realmB.realm, both);
    t.equal(JSON.stringify([inA, inB]),
            JSON.stringify([[true, false], [false, true]]),
            'C3. each realm admits its own risk URL\'s host, never the ' +
            'other realm\'s');

    // F7. Barrier-started callers in both realms, each realm's own list
    // empty, many rounds: every answer reads the empty list as *, and the
    // warning is said once per realm, however many callers race to it.
    realms.setOverride('ole-a', 'security.outboundAllowedHosts', '');
    realms.setOverride('ole-b', 'security.outboundAllowedHosts', '');
    warned.length = 0;
    let looseWrong = 0;
    for (let round = 0; round < 10; round++) {
      let open = null;
      const gate = new Promise(function (resolve) {
        open = resolve;
      });
      const racers = [];
      for (let i = 0; i < 16; i++) {
        const realm = i % 2 === 0 ? realmA.realm : realmB.realm;
        racers.push(gate.then(function () {
          return realms.run(realm, function () {
            return marked.vetHost('r' + round + '-' + i + '.example.test');
          });
        }).then(function (answer) {
          // Resolution may fail in the test image; a refusal by the LIST
          // is what would be wrong.
          if (!answer.ok && /outboundAllowedHosts/.test(answer.why || '')) {
            looseWrong += 1;
          }
        }));
      }
      open();
      await Promise.all(racers);
    }
    const saidFor = warned.filter(function (line) {
      return /STS-FED-0254/.test(line);
    }).map(function (line) {
      return (/realm "([^"]+)"/.exec(line) || [])[1];
    }).sort();
    t.check(looseWrong === 0 &&
            JSON.stringify(saidFor) === JSON.stringify(['ole-a', 'ole-b']),
            'F7. 160 parallel callers in two realms: none refused by the ' +
            'empty list, and one warning per realm',
            looseWrong + ' ' + JSON.stringify(saidFor));
    config.clearOverride('security.outboundEmptyMeansAny');

    // ------------------------------------------------------------- D
    // Barrier-started callers in both realms, many rounds, with each
    // realm's list and risk URL changed between rounds: every answer must
    // be the one its own realm's values give in that round.
    const ROUNDS = 25;
    const WIDTH = 16;
    let wrong = 0;
    let asked = 0;
    for (let round = 0; round < ROUNDS; round++) {
      const hostA = 'ra' + round + '.example.test';
      const hostB = 'rb' + round + '.example.test';
      realms.setOverride('ole-a', 'risk.mdsUrl',
                         'https://' + hostA + '/x');
      realms.setOverride('ole-b', 'risk.mdsUrl',
                         'https://' + hostB + '/x');
      realms.setOverride('ole-a', 'security.outboundAllowedHosts',
                         'listed-a' + round + '.example.test');
      realms.setOverride('ole-b', 'security.outboundAllowedHosts',
                         'listed-b' + round + '.example.test');
      let release = null;
      const barrier = new Promise(function (resolve) {
        release = resolve;
      });
      const callers = [];
      for (let i = 0; i < WIDTH; i++) {
        const inRealmA = i % 2 === 0;
        const realm = inRealmA ? realmA.realm : realmB.realm;
        const own = inRealmA ? hostA : hostB;
        const other = inRealmA ? hostB : hostA;
        const ownListed = (inRealmA ? 'listed-a' : 'listed-b') + round +
          '.example.test';
        callers.push(barrier.then(function () {
          return realms.run(realm, function () {
            const mdsOwn = { ownDownload: 'risk.mdsUrl' };
            return Promise.all([http.vetHost(own, mdsOwn),
                                http.vetHost(other, mdsOwn),
                                http.vetHost(ownListed),
                                http.vetHost(own)]);
          });
        }).then(function (answers) {
          asked += 4;
          if (!answers[0].ok || answers[1].ok || !answers[2].ok ||
              answers[3].ok) {
            wrong += 1;
          }
        }));
      }
      release();
      await Promise.all(callers);
    }
    t.equal(wrong, 0, 'D1. ' + asked + ' parallel answers in two realms ' +
            'over ' + ROUNDS + ' rounds, each from its own realm\'s values');
  } finally {
    made.forEach(function (id) {
      realms.remove(id);
    });
    touched.forEach(function (key) {
      config.clearOverride(key);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'outbound_list_entries',
  describe: 'security.outboundAllowedHosts entries in one spelling, a ' +
            'structured permit, and a risk download\'s own host admitted ' +
            'for it alone',
  run: run
};
