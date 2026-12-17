// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/cloud_metadata_vetting.js
//
// ===========================================================================
// EVERY CLOUD METADATA ADDRESS, IN EVERY SPELLING, IS REFUSED BEFORE AN
// OUTBOUND REQUEST IN PRODUCT (#2480, ported to 1.1.x).
//
// Product refuses every private and link-local address already, so most of
// the list is caught twice; what this file holds is that the rest is caught
// at all: the Azure WireServer (168.63.129.16, a public address), Tencent's
// metadata name, and an IPv4 address spelled inside an IPv6 one (compatible,
// SIIT-translated, 6to4) that the old mapped-only decoding judged as IPv6.
// In process:
//
//   1. THE LIST: every documented address and name is metadata, in every
//      spelling (brackets, zone id, trailing dot, case, mapped, compatible,
//      SIIT, NAT64, 6to4, the IPv4 shorthands); the AWS DNS resolver, Time
//      Sync, private and public addresses are not.
//   2. `vetHost()` IN PRODUCT: each literal spelling is refused, before any
//      lookup, and so is an internal address spelled compatible, SIIT or
//      6to4; a 6to4 address of a public one is not.
//   3. THE RESOLVED ADDRESS: a name whose resolver answers 168.63.129.16,
//      fd00:ec2::254 or a compatible spelling — alone or beside a public
//      address — is refused; a name answering a public address is pinned to
//      it, and the pinned lookup keeps answering that address whatever the
//      resolver answers later (DNS rebinding).
//   4. DEVELOPMENT keeps the existing rule: nothing is checked or pinned.
//   6. AUDIT EXPORT reads the same list.
//   7. CONCURRENCY: parallel vets of names resolving to metadata and to a
//      public address, started together over many rounds, each get their
//      own verdict (the module holds no state; this keeps it that way).
// ===========================================================================

const path = require('path');
const dns = require('dns');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');
const log = require('bunyan').createLogger({ name: 'cloud_metadata_vetting',
  level: process.env.LOG_LEVEL || 'info' });

// Every documented address and name, and spellings of them.
const METADATA = [
  '169.254.169.254', '[169.254.169.254]', '169.254.169.254.',
  '169.254.170.2', '169.254.170.23', '100.100.100.200', '192.0.0.192',
  '168.63.129.16', 'fd00:ec2::254', '[FD00:EC2::254]',
  'fd00:ec2:0:0:0:0:0:254', 'fd00:0ec2::0254%eth0', '[fd00:ec2::254%25eth0]',
  'fd00:ec2::23', 'fd20:ce::254', '::ffff:169.254.170.2', '::ffff:a9fe:aa02',
  '[::ffff:a9fe:a9fe]', '0:0:0:0:0:ffff:a9fe:a9fe',
  '0:0:0:0:0:FFFF:169.254.169.254', '::169.254.169.254', '::a9fe:a9fe',
  '::ffff:0:a9fe:a9fe', '64:ff9b::a9fe:a9fe', '64:ff9b::169.254.170.2',
  '2002:a9fe:a9fe::1', '::ffff:100.100.100.200', '2852039166', '0xa9fea9fe',
  '0251.0376.0251.0376', '169.254.43518', 'metadata.google.internal',
  'METADATA.GOOGLE.INTERNAL.', 'x.metadata.azure.com',
  'metadata.tencentyun.com', 'instance-data', 'instance-data.ec2.internal'];

const NOT_METADATA = [
  '169.254.169.253', '169.254.169.123', 'fd00:ec2::253', 'fd00:ec2::123',
  '169.254.1.1', '10.0.0.1', '127.0.0.1', '::', '::1', '::ffff:10.0.0.1',
  'fe80::1', '8.8.8.8', 'example.com', '1e100.net', 'deadbeef', '',
  '99999999999', 'metadata.google.internal.example.com'];

// The literals `vetHost()` sees: what a URL's hostname may be after the
// WHATWG parser, plus the spellings a resolver or a caller may hand in.
const LITERALS = [
  '169.254.169.254', '169.254.170.2', '169.254.170.23', '100.100.100.200',
  '192.0.0.192', '168.63.129.16', 'fd00:ec2::254', '[fd00:ec2::254]',
  'fd00:ec2::23', 'fd20:ce::254', '::ffff:a9fe:aa02',
  '[::ffff:169.254.170.2]', '::a9fe:a9fe', '64:ff9b::a9fe:a9fe',
  'fd00:ec2::254%eth0', '169.254.170.2.'];

async function run(t) {
  log.debug("Entering run().");
  const config = require(ROOT + '/common/config');
  const CloudMetadata = require(ROOT + '/common/cloud_metadata');
  const outbound = require(ROOT + '/federation/federation_http');
  const AuditExport = require(ROOT + '/common/audit_export').AuditExport ||
    require(ROOT + '/common/audit_export');

  // 1. The list.
  METADATA.forEach(function (host) {
    t.equal(CloudMetadata.isMetadata(host), true,
            '1: ' + host + ' is a cloud metadata host');
  });
  NOT_METADATA.forEach(function (host) {
    t.equal(CloudMetadata.isMetadata(host), false,
            '1: ' + (host || '(empty)') + ' is not');
  });
  // Every URL spelling the WHATWG parser accepts reaches the same answer.
  ['http://[::ffff:169.254.170.2]/', 'http://0xa9feaa02/',
   'http://169.254.170.2./', 'http://[FD00:EC2:0:0::254]/',
   'http://[::169.254.169.254]/'].forEach(function (raw) {
    t.equal(CloudMetadata.isMetadata(new URL(raw).hostname), true,
            '1: the hostname of ' + raw + ' is metadata');
  });

  const realLookup = dns.lookup;
  // A resolver this file controls: each name answers what `answers` says,
  // and a name answered by a function answers anew on every call.
  const answers = {};
  dns.lookup = function (host, options, callback) {
    const cb = typeof options === 'function' ? options : callback;
    const all = typeof options === 'object' && options && options.all;
    const entry = answers[String(host).toLowerCase()];
    if (!entry) {
      // Every other name (the test server's own 127.0.0.1) is the real
      // resolver's.
      return realLookup.apply(dns, arguments);
    }
    const list = typeof entry === 'function' ? entry() : entry;
    setImmediate(function () {
      const rows = list.map(function (one) {
        return { address: one, family: one.indexOf(':') >= 0 ? 6 : 4 };
      });
      if (all) {
        cb(null, rows);
        return;
      }
      cb(null, rows[0].address, rows[0].family);
    });
  };
  const inProduct = async function (fn) {
    log.debug("Entering inProduct().");
    config.setOverride('global.mode', 'product');
    try {
      log.debug("Leaving inProduct().");
      return await fn();
    } finally {
      config.clearOverride('global.mode');
    }
  };
  try {
    // security.outboundAllowedHosts is left empty, which allows any host,
    // so every refusal below is the address rule's.

    // 2. Literals, refused before any lookup.
    for (const host of LITERALS) {
      const got = await inProduct(function () {
        return outbound.vetHost(host);
      });
      t.equal(got.ok === false && got.kind, 'internal',
              '2: product refuses ' + host + ' (' + got.why + ')');
    }
    const azure = await inProduct(function () {
      return outbound.vetHost('168.63.129.16');
    });
    t.equal(/cloud metadata/.test(azure.why || ''), true,
            '2: the Azure WireServer, a public address, is refused as ' +
            'metadata (' + azure.why + ')');
    // An internal address in the IPv6 spellings that carry an IPv4 one.
    for (const host of ['::7f00:1', '::127.0.0.1', '::ffff:0:a00:1',
                        '2002:7f00:1::1', '2002:a00:1::',
                        '64:ff9b::808:808']) {
      const got = await inProduct(function () {
        return outbound.vetHost(host);
      });
      t.equal(got.ok === false && got.kind, 'internal',
              '2: product refuses ' + host + ' as internal (' + got.why +
              ')');
    }
    const sixToFour = await inProduct(function () {
      return outbound.vetHost('2002:808:808::1');
    });
    t.equal(sixToFour.ok && sixToFour.address, '2002:808:808::1',
            '2: while the 6to4 address of a public one is dialled and ' +
            'pinned');

    // 3. The resolved address.
    answers['ecs.rebind.example.test'] = ['168.63.129.16'];
    answers['imds6.rebind.example.test'] = ['fd00:ec2::254'];
    answers['mapped.rebind.example.test'] = ['::169.254.169.254'];
    answers['mixed.rebind.example.test'] = ['93.184.216.34',
                                            '168.63.129.16'];
    for (const name of ['ecs.rebind.example.test',
                        'imds6.rebind.example.test',
                        'mapped.rebind.example.test',
                        'mixed.rebind.example.test']) {
      const got = await inProduct(function () {
        return outbound.vetHost(name);
      });
      t.equal(got.ok === false && got.kind, 'internal',
              '3: a name resolving to ' + answers[name].join(', ') +
              ' is refused');
    }
    // A metadata NAME is refused by name, whatever it resolves to: here a
    // public address, which the address rules alone would dial.
    answers['metadata.tencentyun.com'] = ['93.184.216.34'];
    const tencent = await inProduct(function () {
      return outbound.vetHost('metadata.tencentyun.com');
    });
    t.equal(tencent.ok === false && /cloud metadata/.test(tencent.why || ''),
            true, '3: metadata.tencentyun.com is refused by name (' +
            tencent.why + ')');
    let flips = 0;
    answers['flip.rebind.example.test'] = function () {
      flips++;
      return flips === 1 ? ['93.184.216.34'] : ['169.254.170.2'];
    };
    const flip = await inProduct(function () {
      return outbound.vetHost('flip.rebind.example.test');
    });
    t.equal(flip.ok && flip.address, '93.184.216.34',
            '3: a name answering a public address is pinned to it');
    const lookup = outbound.pinnedLookup(flip);
    const pinned = await new Promise(function (resolve) {
      lookup('flip.rebind.example.test', {}, function (error, address) {
        resolve(error ? 'error' : address);
      });
    });
    t.equal(pinned, '93.184.216.34',
            '3: and the connection is made to that address');
    t.equal(flips, 1,
            '3: the resolver is not asked again at connect time, so its ' +
            'second answer (169.254.170.2) is never used');

    // 4. Development: the existing rule, nothing checked or pinned.
    const dev = await outbound.vetHost('169.254.170.2');
    t.equal(dev.ok && dev.address === '', true,
            '4: development dials unpinned and checks no address, as for ' +
            '169.254.169.254 before');

    // 6. Audit export reads the same list.
    ['169.254.170.2', 'fd00:ec2::254', '::a9fe:a9fe', '100.100.100.200',
     'metadata.tencentyun.com'].forEach(function (host) {
      t.equal(AuditExport.isMetadata(host), true,
              '6: audit export refuses ' + host);
    });
    t.equal(AuditExport.isMetadata('169.254.169.253'), false,
            '6: and not the Amazon DNS resolver');

    // 7. Concurrency: many rounds of parallel vets, started together.
    for (let i = 0; i < 20; i++) {
      answers['meta' + i + '.par.example.test'] = ['169.254.170.2'];
      answers['priv' + i + '.par.example.test'] = ['93.184.216.' +
                                                    (i + 1)];
    }
    let wrong = 0;
    config.setOverride('global.mode', 'product');
    try {
      for (let round = 0; round < 25; round++) {
        let open = null;
        const barrier = new Promise(function (r) {
          open = r;
        });
        const calls = [];
        for (let i = 0; i < 20; i++) {
          calls.push(barrier.then(function () {
            return outbound.vetHost('meta' + i + '.par.example.test');
          }).then(function (got) {
            if (got.ok !== false || got.kind !== 'internal') {
              wrong++;
            }
          }));
          calls.push(barrier.then(function () {
            return outbound.vetHost('priv' + i + '.par.example.test');
          }).then(function (got) {
            if (!got.ok || got.address !== '93.184.216.' + (i + 1)) {
              wrong++;
            }
          }));
        }
        open();
        await Promise.all(calls);
      }
    } finally {
      config.clearOverride('global.mode');
    }
    t.equal(wrong, 0,
            '7: 1000 parallel vets over 25 rounds each got their own verdict');
  } finally {
    dns.lookup = realLookup;
    config.clearOverride('global.mode');
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'cloud_metadata_vetting',
  describe: 'every cloud metadata address, in every spelling and as a ' +
            'resolved address, is refused in product (#2480)',
  run: run
};
