// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/outbound_internal_groups.js
//
// `security.outboundAllowedHosts` names the internal addresses too (#2587,
// rcbj 2026-12-10: "replace security.blockPrivateAddresses with this new
// outbound filtering mechanism ... it still needs to default to allowing
// private IPs and loopback interface access"):
//
//   P. `parseEntry()`: `*`, the four groups, a CIDR in either family, an
//      address, a name and a domain, and what is malformed; `writeRule()`
//      and the configuration door refuse a malformed entry under
//      STS-FED-0257 and take a good list;
//   L. a literal address in product: the default `private,loopback` dials
//      private and loopback and pins them, refuses link-local and reserved
//      until their group is named, and `*` admits every internal address;
//      a CIDR admits what it holds and nothing beside it, for a public
//      address too, and an IPv4-mapped address is judged as its IPv4; a
//      cloud metadata address is refused whatever the list says;
//   N. a name in product, resolved by a stand-in resolver: EVERY address
//      is judged, so a name answering a public and an unadmitted private
//      address is refused, and admitted it is pinned to the first;
//   S. the deprecated `security.blockPrivateAddresses` on: the rule before
//      #2587 exactly — a private address refused, `internalAllowed` dialled
//      — and STS-FED-0256 once per realm however many callers race to it;
//   M. the 1.1.x marker in product: a list naming no host is `*`, a list
//      naming hosts and no internal address gains every group, a list
//      naming both is used as written;
//   D. development dials an internal address whatever the list says;
//   C. concurrency: barrier-started callers in two realms whose lists admit
//      different groups, many rounds, each answered by its own realm's list
//      while the lists change between rounds.
//
// Product is a stand-in mode on this test's own `FederationHttp`, so the
// process's mode is never changed. The settings and realms are put back
// however a check goes.

const path = require('path');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');

const log = require('bunyan').createLogger({
  name: 'test-outbound-internal-groups',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info'
});

// The names the stand-in resolver answers, and what it answers.
const ANSWERS = {
  'mixed.example.test': ['8.8.8.8', '10.1.1.1'],
  'inside.example.test': ['10.2.2.2', '127.0.0.1'],
  'public.example.test': ['8.8.4.4'],
  'linked.example.test': ['169.254.10.10']
};

/**
 * A stand-in for node's `dns` that answers `ANSWERS` and nothing else.
 *
 * @returns an object with `lookup(host, options, callback)`
 */
function standInDns() {
  log.debug("Entering standInDns().");
  const net = require('net');
  log.debug("Leaving standInDns().");
  return {
    lookup: function (host, options, callback) {
      const found = ANSWERS[String(host).toLowerCase()];
      setImmediate(function () {
        if (!found) {
          const error = new Error('getaddrinfo ENOTFOUND ' + host);
          callback(error);
          return;
        }
        callback(null, found.map(function (address) {
          return { address: address, family: net.isIP(address) };
        }));
      });
    }
  };
}

async function run(t) {
  log.debug("Entering run().");
  const config = require(ROOT + '/common/config');
  const realms = require(ROOT + '/common/realms');
  const realMode = require(ROOT + '/common/mode');
  const http = require(ROOT + '/federation/federation_http');
  const FederationHttp = http.FederationHttp;
  const KEY = 'security.outboundAllowedHosts';
  const touched = [KEY, 'security.outboundEmptyMeansAny'];
  const made = [];

  const warned = [];
  const quiet = function () {
    return undefined;
  };
  const quietLog = { debug: quiet, info: quiet, error: quiet, trace: quiet,
                     warn: function (line) {
                       warned.push(String(line));
                     } };
  // The deprecated switch, as the stand-in mode reads it.
  const switchOn = { value: false };
  const productMode = Object.assign({}, realMode, {
    isProduct: function () {
      return true;
    },
    listsInternalAddresses: function () {
      return true;
    },
    dialsInternalAddresses: function () {
      return !switchOn.value;
    },
    blocksPublicIpEndpoints: function () {
      return true;
    }
  });
  const product = new FederationHttp(Object.assign(
    FederationHttp.defaultDeps(),
    { log: quietLog, dns: standInDns(), mode: productMode }));
  const development = new FederationHttp(Object.assign(
    FederationHttp.defaultDeps(), { log: quietLog, dns: standInDns() }));
  const set = function (value) {
    const answer = config.setOverride(KEY, value);
    if (!answer.ok) {
      t.bad('could not set ' + KEY + ' to ' + value,
            (answer.errors || []).join(' '));
    }
  };
  const verdict = async function (host, options) {
    const answer = await product.vetHost(host, options);
    return answer.ok ? 'ok@' + answer.address : 'no:' + answer.kind;
  };
  try {
    config.clearOverride('security.outboundEmptyMeansAny');

    // ------------------------------------------------------------- P
    const kinds = {
      '*': 'any/true',
      'Private': 'group/true',
      'loopback': 'group/true',
      'link-local': 'group/true',
      'reserved': 'group/true',
      '10.20.0.0/16': 'cidr/true',
      '8.8.8.0/24': 'cidr/false',
      'FD00:1::/48': 'cidr/true',
      '10.0.0.1': 'ip/true',
      '[2A00:1450::1]': 'ip/false',
      'idp.example.test': 'name/false',
      '.partner.example': 'suffix/false',
      'https://idp.example.test': 'problem/false',
      '*.example.test': 'problem/false',
      'idp.example.test:443': 'problem/false',
      '10.0.0.0/33': 'problem/false',
      '10.0.0.0/x': 'problem/false',
      'idp example': 'problem/false',
      '.': 'problem/false'
    };
    const wrongKinds = Object.keys(kinds).filter(function (raw) {
      const one = FederationHttp.parseEntry(raw);
      return one.kind + '/' + one.internal !== kinds[raw];
    });
    t.equal(wrongKinds.join(', '), '',
            'P1. every entry is read as its kind (' +
            Object.keys(kinds).length + ' entries)');
    t.equal(FederationHttp.parseEntry('FD00:1:0::/48').value, 'fd00:1::/48',
            'P2. a CIDR is held in the canonical spelling');
    const refused = FederationHttp.writeRule(KEY,
      ['private', 'idp.example.test:443']);
    t.check(refused && refused.code === 'STS-FED-0257' &&
            /idp\.example\.test:443/.test(refused.problem),
            'P3. writeRule() refuses a malformed entry, naming it, under ' +
            'STS-FED-0257', JSON.stringify(refused));
    t.equal(FederationHttp.writeRule(KEY,
      ['private', 'loopback', '10.0.0.0/8', '.example.test', '*']), null,
            'P4. and takes a list of good entries');
    t.equal(FederationHttp.writeRule('security.other', ['*.x']), null,
            'P5. and asks nothing of another setting');
    t.equal(config.checkWriteCode(KEY, 'private,*.example.test'),
            'STS-FED-0257',
            'P6. the configuration door refuses it under the same code');
    t.equal(config.setOverride(KEY, 'private,*.example.test').ok, false,
            'P7. and nothing is written');

    // ------------------------------------------------------------- L
    set('private,loopback');
    const defaults = {
      '10.0.0.1': 'ok@10.0.0.1',
      '172.16.5.5': 'ok@172.16.5.5',
      '192.168.1.1': 'ok@192.168.1.1',
      '100.64.0.9': 'ok@100.64.0.9',
      'fd12::1': 'ok@fd12::1',
      '127.0.0.1': 'ok@127.0.0.1',
      '::1': 'ok@::1',
      '169.254.10.10': 'no:internal',
      'fe80::1': 'no:internal',
      '192.0.2.5': 'no:internal',
      '0.0.0.0': 'no:internal',
      '8.8.8.8': 'no:public-ip',
      '169.254.169.254': 'no:metadata'
    };
    const seen = [];
    for (const host of Object.keys(defaults)) {
      const got = await verdict(host);
      if (got !== defaults[host]) {
        seen.push(host + ' ' + got);
      }
    }
    t.equal(seen.join('; '), '',
            'L1. the default dials private and loopback, pinned, and ' +
            'refuses link-local, reserved, an unlisted public IP and ' +
            'metadata');
    const permit = product.outboundListPermits('169.254.10.10');
    t.check(!permit.ok && permit.kind === 'internal' &&
            /link-local/.test(permit.why),
            'L2. the refusal names the groups that would admit it',
            permit.why);
    set('private,loopback,link-local,reserved');
    t.equal([await verdict('169.254.10.10'), await verdict('192.0.2.5'),
             await verdict('169.254.169.254')].join(' '),
            'ok@169.254.10.10 ok@192.0.2.5 no:metadata',
            'L3. naming link-local and reserved admits them; metadata ' +
            'stays refused');
    set('*');
    t.equal([await verdict('10.0.0.1'), await verdict('169.254.10.10'),
             await verdict('192.0.2.5'), await verdict('8.8.8.8')].join(' '),
            'ok@10.0.0.1 ok@169.254.10.10 ok@192.0.2.5 no:public-ip',
            'L4. * admits every internal address and no public IP');
    set('10.20.0.0/16,fd00:1::/48,8.8.8.0/24');
    t.equal([await verdict('10.20.3.4'), await verdict('10.21.0.1'),
             await verdict('fd00:1::5'), await verdict('fd00:2::1'),
             await verdict('8.8.8.8'), await verdict('8.8.4.4'),
             await verdict('127.0.0.1')].join(' '),
            'ok@10.20.3.4 no:internal ok@fd00:1::5 no:internal ' +
            'ok@8.8.8.8 no:public-ip no:internal',
            'L5. a CIDR admits what it holds and nothing beside it');
    set('private');
    t.equal(product.admitsAddress('::ffff:10.0.0.1') +
            '/' + product.admitsAddress('::ffff:127.0.0.1'), 'true/false',
            'L6. an IPv4-mapped address is judged as its IPv4');
    set('10.0.0.7');
    t.equal([await verdict('10.0.0.7'), await verdict('10.0.0.8')].join(' '),
            'ok@10.0.0.7 no:internal',
            'L7. an exact internal address admits that address only');

    // ------------------------------------------------------------- N
    set('mixed.example.test,inside.example.test,public.example.test,' +
        'linked.example.test,loopback');
    t.equal([await verdict('mixed.example.test'),
             await verdict('inside.example.test'),
             await verdict('public.example.test'),
             await verdict('unlisted.example.test')].join(' '),
            'no:internal no:internal ok@8.8.4.4 no:internal',
            'N1. one unadmitted internal address refuses the name, though ' +
            'another is public or admitted');
    const mixed = await product.vetHost('mixed.example.test');
    t.check(/10\.1\.1\.1/.test(mixed.why || ''),
            'N2. the refusal names the address it did not admit',
            mixed.why);
    set('mixed.example.test,inside.example.test,linked.example.test,' +
        'private,loopback');
    t.equal([await verdict('mixed.example.test'),
             await verdict('inside.example.test'),
             await verdict('linked.example.test')].join(' '),
            'ok@8.8.8.8 ok@10.2.2.2 no:internal',
            'N3. every address admitted, the name is pinned to the first');
    t.equal(await verdict('inside.example.test', { internalAllowed: true }),
            'ok@10.2.2.2',
            'N4. internalAllowed changes nothing while the list decides');
    set('mixed.example.test,private');
    t.equal(await verdict('inside.example.test', { internalAllowed: true }),
            'no:internal',
            'N5. an administrator\'s destination is held to the list too');

    // ------------------------------------------------------------- S
    switchOn.value = true;
    warned.length = 0;
    set('private,loopback,inside.example.test');
    t.equal([await verdict('10.0.0.1'),
             await verdict('10.0.0.1', { internalAllowed: true }),
             await verdict('inside.example.test'),
             await verdict('inside.example.test',
                           { internalAllowed: true })].join(' '),
            'no:internal ok@10.0.0.1 no:internal ok@10.2.2.2',
            'S1. with the deprecated switch on, the rule before #2587: ' +
            'refused unless internalAllowed, whatever the groups say');
    const realmA = realms.create({ id: 'oig-a', name: 'oig-a' });
    const realmB = realms.create({ id: 'oig-b', name: 'oig-b' });
    if (!realmA.ok || !realmB.ok) {
      t.bad('could not create the two realms',
            (realmA.errors || []).concat(realmB.errors || []).join(' '));
      log.debug("Leaving run(). No realms.");
      return;
    }
    made.push('oig-a', 'oig-b');
    const racers = [];
    let release = null;
    const gate = new Promise(function (resolve) {
      release = resolve;
    });
    for (let i = 0; i < 32; i++) {
      const realm = i % 2 === 0 ? realmA.realm : realmB.realm;
      racers.push(gate.then(function () {
        return realms.run(realm, function () {
          return product.vetHost('10.0.0.' + (i + 1));
        });
      }));
    }
    release();
    await Promise.all(racers);
    const said = warned.filter(function (line) {
      return /STS-FED-0256/.test(line);
    }).map(function (line) {
      return (/realm "([^"]+)"/.exec(line) || [])[1];
    }).sort();
    t.equal(JSON.stringify(said), JSON.stringify(['default', 'oig-a',
                                                  'oig-b']),
            'S2. STS-FED-0256 once per realm, however many callers race');
    switchOn.value = false;

    // ------------------------------------------------------------- M
    config.setOverride('security.outboundEmptyMeansAny', true);
    set('private,loopback');
    t.equal([await verdict('public.example.test'),
             await verdict('169.254.10.10')].join(' '),
            'ok@8.8.4.4 ok@169.254.10.10',
            'M1. with the marker, a list naming no host is read as *');
    set('public.example.test');
    t.equal([await verdict('169.254.10.10'), await verdict('10.0.0.1'),
             await verdict('unlisted.example.test')].join(' '),
            'ok@169.254.10.10 ok@10.0.0.1 no:internal',
            'M2. a list naming hosts and no internal address gains every ' +
            'group, and is otherwise used as written');
    set('public.example.test,private');
    t.equal([await verdict('169.254.10.10'),
             await verdict('10.0.0.1')].join(' '),
            'no:internal ok@10.0.0.1',
            'M3. a list naming both is used as written');
    config.clearOverride('security.outboundEmptyMeansAny');

    // ------------------------------------------------------------- D
    set('public.example.test');
    const dev = await development.vetHost('169.254.10.10');
    const devName = await development.vetHost('10.0.0.1');
    t.equal(dev.ok + '/' + devName.ok + '/' + dev.address, 'true/true/',
            'D1. development dials an internal address unlisted, unpinned');

    // ------------------------------------------------------------- C
    const ROUNDS = 20;
    const WIDTH = 16;
    let wrong = 0;
    let asked = 0;
    for (let round = 0; round < ROUNDS; round++) {
      // Each round swaps which realm admits which group.
      const aList = round % 2 === 0 ? 'private' : 'link-local';
      const bList = round % 2 === 0 ? 'link-local' : 'private';
      realms.setOverride('oig-a', KEY, aList);
      realms.setOverride('oig-b', KEY, bList);
      let open = null;
      const barrier = new Promise(function (resolve) {
        open = resolve;
      });
      const callers = [];
      for (let i = 0; i < WIDTH; i++) {
        const inA = i % 2 === 0;
        const realm = inA ? realmA.realm : realmB.realm;
        const admitsPrivate = (inA ? aList : bList) === 'private';
        callers.push(barrier.then(function () {
          return realms.run(realm, function () {
            return Promise.all([product.vetHost('10.9.' + round + '.' + i),
                                product.vetHost('169.254.' + round + '.' +
                                                (i + 1))]);
          });
        }).then(function (answers) {
          asked += 2;
          if (answers[0].ok !== admitsPrivate ||
              answers[1].ok === admitsPrivate) {
            wrong += 1;
          }
        }));
      }
      open();
      await Promise.all(callers);
    }
    t.equal(wrong, 0, 'C1. ' + asked + ' parallel answers in two realms ' +
            'over ' + ROUNDS + ' rounds, each from its own realm\'s list');
  } finally {
    switchOn.value = false;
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
  name: 'outbound_internal_groups',
  describe: 'security.outboundAllowedHosts names internal addresses: ' +
            'groups, CIDRs, every resolved address judged, the deprecated ' +
            'switch and the 1.1.x marker (#2587)',
  run: run
};
