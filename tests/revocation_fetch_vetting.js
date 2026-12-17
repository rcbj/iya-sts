// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/revocation_fetch_vetting.js
//
// ===========================================================================
// A CRL, OCSP OR LDAP ADDRESS A CERTIFICATE NAMES IS VETTED AND PINNED LIKE
// EVERY OTHER OUTBOUND REQUEST (#2403, ASVS 5.0.0 1.3.6), LENIENTLY IN 1.1.1.
//
// `common/revocation_status.js` dialled those addresses with node's own
// resolver and no address check, so in product a certificate could have this
// service fetch from a loopback or private address that every other outbound
// request refuses. 1.1.1 refuses loopback and cloud metadata, and dials any
// other internal address pinned, with one warning per host. In process,
// against a server this file runs on 127.0.0.1 and counts:
//
//   1. DEVELOPMENT dials 127.0.0.1 and gets the bytes, as before.
//   2. PRODUCT refuses 127.0.0.1, 0.0.0.0 and ::1 for a CRL and an OCSP
//      POST, the server sees no request, and the reason says loopback.
//      2b. An unlisted host at a private address (10.0.0.1) is dialled,
//      pinned to that address, and warned about once over two fetches
//      (STS-PKI-0326, naming pki.revocationInternalHosts and 1.2.0).
//      2c. The once-per-host state is keyed by host AND reason: a name
//      warned about as internal and later refused as loopback is said
//      again, and the same refusal a second time is not.
//   3. PRODUCT dials a host named in `pki.revocationInternalHosts`.
//   4. PRODUCT, A PUBLIC NAME, A STUBBED RESOLVER: the request is made to the
//      NAME with a lookup that answers the address the check saw (pinned),
//      whatever the resolver answers afterwards.
//   5. LDAP: a loopback directory is refused in product before a client is
//      built, and `security.outboundAllowedHosts` still holds for http and
//      https only, as on 1.1.0: an LDAP address it does not list is dialled.
//   6. A HOST IN `pki.revocationInternalHosts` IS NOT EXEMPT FROM THE CLOUD
//      METADATA RULE OR THE PIN (#2480): a listed metadata literal, and a
//      listed name resolving to a metadata address, are refused and the
//      server sees nothing; a listed name resolving to 127.0.0.1 is dialled,
//      pinned to the address checked when the resolver changes its answer.
//   7. `pki.revocationInternalHosts` refuses a whole top-level domain
//      (STS-PKI-0327).
// ===========================================================================

const path = require('path');
const http = require('http');
const dns = require('dns');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');
const log = require('bunyan').createLogger({
  name: 'revocation_fetch_vetting', level: process.env.LOG_LEVEL || 'info' });

async function run(t) {
  log.debug("Entering run().");
  const config = require(ROOT + '/common/config');
  const revocation = require(ROOT + '/common/revocation_status');
  let hits = 0;
  const server = http.createServer(function (req, res) {
    hits++;
    req.resume();
    req.on('end', function () {
      res.writeHead(200, { 'Content-Type': 'application/pkix-crl' });
      res.end(Buffer.from('a-crl'));
    });
  });
  await new Promise(function (r) {
    server.listen(0, '127.0.0.1', r);
  });
  const port = server.address().port;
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
  const realLookup = dns.lookup;
  const realRequest = http.request;
  try {
    // 1. Development, unchanged.
    const dev = await revocation.fetchBytes('http://127.0.0.1:' + port +
                                            '/ca.crl');
    t.equal(dev.ok && String(dev.der), 'a-crl',
            '1: development dials 127.0.0.1 and reads the list');
    t.equal(hits, 1, '1: the server saw that request');

    // 2. Product refuses loopback addresses, for a GET and a POST.
    const before = hits;
    for (const url of ['http://127.0.0.1:' + port + '/ca.crl',
                       'http://0.0.0.0:' + port + '/ca.crl',
                       'http://[::1]:' + port + '/ca.crl']) {
      const got = await inProduct(function () {
        return revocation.fetchBytes(url);
      });
      t.equal(got.ok, false, '2: product refuses ' + url);
      t.equal(/loopback address/.test(got.why || ''),
              true, '2: and says why (' + got.why + ')');
    }
    const ocsp = await inProduct(function () {
      return revocation.fetchBytes('http://127.0.0.1:' + port + '/ocsp',
        { body: Buffer.from([0x30, 0x00]),
          contentType: 'application/ocsp-request' });
    });
    t.equal(ocsp.ok, false, '2: product refuses an OCSP POST to 127.0.0.1');
    t.equal(hits, before, '2: and nothing reached the server');

    // 2b. A private address, unlisted: dialled, pinned, warned once.
    const said = [];
    const realWrite = process.stdout.write;
    process.stdout.write = function (chunk) {
      const text = String(chunk);
      if (/STS-PKI-0326/.test(text) && /10\.0\.0\.1/.test(text)) {
        said.push(text);
      }
      return realWrite.apply(process.stdout, arguments);
    };
    const privateCalls = [];
    http.request = function (options) {
      privateCalls.push(options);
      throw new Error('captured by the test');
    };
    const privateGot = [];
    try {
      for (let i = 0; i < 2; i++) {
        privateGot.push(await inProduct(function () {
          return revocation.fetchBytes('http://10.0.0.1:' + port + '/ca.crl');
        }));
      }
    } finally {
      http.request = realRequest;
      process.stdout.write = realWrite;
    }
    t.equal(privateCalls.length, 2,
            '2b: product dials an unlisted private address, as 1.1.0 did (' +
            privateGot.map(function (one) {
              return one.why;
            }).join('; ') + ')');
    const privatePin = await new Promise(function (resolve) {
      if (!privateCalls[0] || typeof privateCalls[0].lookup !== 'function') {
        resolve(null);
        return;
      }
      privateCalls[0].lookup('10.0.0.1', {}, function (e, address) {
        resolve(address);
      });
    });
    t.equal(privatePin, '10.0.0.1', '2b: pinned to the address checked');
    t.equal(said.length, 1,
            '2b: and warned about ONCE over two fetches, under STS-PKI-0326');
    t.equal(/pki\.revocationInternalHosts/.test(said[0] || '') &&
            /1\.2\.0/.test(said[0] || ''), true,
            '2b: the warning names the setting and 1.2.0 (' +
            String(said[0] || '').slice(0, 300) + ')');

    // 2c. One host, two reasons: each said once.
    const flipped = [];
    let flipAnswer = '10.0.0.2';
    dns.lookup = function (host, options, callback) {
      const cb = typeof options === 'function' ? options : callback;
      if (String(host) !== 'flip.ca.example.test') {
        return realLookup.apply(dns, arguments);
      }
      if (options && options.all) {
        cb(null, [{ address: flipAnswer, family: 4 }]);
        return;
      }
      cb(null, flipAnswer, 4);
    };
    process.stdout.write = function (chunk) {
      const text = String(chunk);
      if (/STS-PKI-0326/.test(text) && /flip\.ca\.example\.test/.test(text)) {
        flipped.push(text);
      }
      return realWrite.apply(process.stdout, arguments);
    };
    http.request = function () {
      throw new Error('captured by the test');
    };
    const flipGot = [];
    try {
      flipGot.push(await inProduct(function () {
        return revocation.fetchBytes('http://flip.ca.example.test:' + port +
                                     '/ca.crl');
      }));
      flipAnswer = '127.0.0.1';
      for (let i = 0; i < 2; i++) {
        flipGot.push(await inProduct(function () {
          return revocation.fetchBytes('http://flip.ca.example.test:' +
                                       port + '/ca.crl');
        }));
      }
    } finally {
      http.request = realRequest;
      process.stdout.write = realWrite;
      dns.lookup = realLookup;
    }
    t.equal(/loopback address/.test(flipGot[1].why || '') &&
            /loopback address/.test(flipGot[2].why || ''), true,
            '2c: the name now resolving to 127.0.0.1 is refused (' +
            flipGot[1].why + ')');
    t.equal(flipped.length, 2,
            '2c: said once as internal and once more as loopback, not a ' +
            'third time');
    t.equal(/internal address/.test(flipped[0] || '') &&
            /loopback address/.test(flipped[1] || ''), true,
            '2c: in that order');

    // 3. The operator's internal hosts.
    config.setOverride('pki.revocationInternalHosts', '127.0.0.1');
    const listed = await inProduct(function () {
      return revocation.fetchBytes('http://127.0.0.1:' + port + '/ca.crl');
    });
    config.clearOverride('pki.revocationInternalHosts');
    t.equal(listed.ok && String(listed.der), 'a-crl',
            '3: a host in pki.revocationInternalHosts is dialled in product');

    // 4. A public name through a stubbed resolver: vetted once, pinned.
    let lookups = 0;
    dns.lookup = function (host, options, callback) {
      lookups++;
      const cb = typeof options === 'function' ? options : callback;
      const answer = lookups === 1 ? '93.184.216.34' : '127.0.0.1';
      if (options && options.all) {
        cb(null, [{ address: answer, family: 4 }]);
        return;
      }
      cb(null, answer, 4);
    };
    let captured = null;
    http.request = function (options) {
      captured = options;
      throw new Error('captured by the test');
    };
    const pub = await inProduct(function () {
      return revocation.fetchBytes('http://crl.public.example/ca.crl');
    });
    http.request = realRequest;
    t.equal(/captured by the test/.test(pub.why || ''), true,
            '4: a public address is dialled in product');
    t.equal(captured && captured.hostname, 'crl.public.example',
            '4: by its name');
    const pinned = await new Promise(function (resolve) {
      if (!captured || typeof captured.lookup !== 'function') {
        resolve(null);
        return;
      }
      captured.lookup('crl.public.example', {}, function (e, address) {
        resolve(address);
      });
    });
    t.equal(pinned, '93.184.216.34',
            '4: with a lookup pinned to the address the check saw');
    t.equal(lookups, 1, '4: the name was resolved once');
    dns.lookup = realLookup;

    // 5. LDAP.
    const want = { allowed: ['certificaterevocationlist'],
                   defaults: ['certificateRevocationList;binary'],
                   what: 'a revocation list' };
    const ldap = await inProduct(function () {
      return revocation.fetchLdap('ldaps://127.0.0.1:636/cn=ca?' +
                                  'certificateRevocationList;binary?base',
                                  want);
    });
    t.equal(ldap.ok, false, '5: product refuses a loopback LDAP directory');
    t.equal(/loopback address/.test(ldap.why || ''),
            true, '5: for its address (' + ldap.why + ')');
    // The directory is the test's HTTP server, so the TLS handshake fails
    // at once: what matters is that it was dialled, not refused by name.
    config.setOverride('security.outboundAllowedHosts', 'crl.example');
    const listedOut = await revocation.fetchLdap(
      'ldaps://127.0.0.1:' + port + '/cn=ca?' +
      'certificateRevocationList;binary?base', want);
    config.clearOverride('security.outboundAllowedHosts');
    t.equal(/outboundAllowedHosts/.test(listedOut.why || ''), false,
            '5: security.outboundAllowedHosts is not asked of an LDAP ' +
            'address, as on 1.1.0 (' + listedOut.why + ')');

    // 6. A listed host is exempt from the private-address rule only.
    config.setOverride('pki.revocationInternalHosts',
                       '169.254.170.2,.ca.example.test');
    const before6 = hits;
    const metaLiteral = await inProduct(function () {
      return revocation.fetchBytes('http://169.254.170.2/ca.crl');
    });
    t.equal(metaLiteral.ok === false &&
            /cloud metadata/.test(metaLiteral.why || ''), true,
            '6: a listed metadata literal is refused in product (' +
            metaLiteral.why + ')');
    let answer6 = function () {
      return '169.254.170.2';
    };
    let lookups6 = 0;
    dns.lookup = function (host, options, callback) {
      const cb = typeof options === 'function' ? options : callback;
      if (!/\.ca\.example\.test$/.test(String(host))) {
        return realLookup.apply(dns, arguments);
      }
      lookups6++;
      const address = answer6();
      if (options && options.all) {
        cb(null, [{ address: address, family: 4 }]);
        return;
      }
      cb(null, address, 4);
    };
    const metaNamed = await inProduct(function () {
      return revocation.fetchBytes('http://crl.ca.example.test:' + port +
                                   '/ca.crl');
    });
    t.equal(metaNamed.ok === false &&
            /cloud metadata/.test(metaNamed.why || ''), true,
            '6: a listed name resolving to 169.254.170.2 is refused (' +
            metaNamed.why + ')');
    t.equal(hits, before6, '6: and nothing reached the server');
    lookups6 = 0;
    answer6 = function () {
      return lookups6 === 1 ? '127.0.0.1' : '169.254.170.2';
    };
    const listedName = await inProduct(function () {
      return revocation.fetchBytes('http://crl.ca.example.test:' + port +
                                   '/ca.crl');
    });
    t.equal(listedName.ok && String(listedName.der), 'a-crl',
            '6: a listed name resolving to 127.0.0.1 is dialled in product');
    t.equal(lookups6, 1,
            '6: pinned to the address checked: the resolver was not asked ' +
            'again, so its second answer (169.254.170.2) was never used');
    dns.lookup = realLookup;
    config.clearOverride('pki.revocationInternalHosts');

    // 7. A whole top-level domain cannot be exempted.
    const bare = config.setOverride('pki.revocationInternalHosts',
                                    'ok.example,.internal');
    t.check(bare && bare.ok === false,
            '7: a leading-dot entry of one label is refused',
            JSON.stringify(bare));
    const twoLabels = config.setOverride('pki.revocationInternalHosts',
                                         '.pki.example.internal');
    t.check(!twoLabels || twoLabels.ok !== false,
            '7: a domain of two labels is taken', JSON.stringify(twoLabels));
    config.clearOverride('pki.revocationInternalHosts');
  } finally {
    dns.lookup = realLookup;
    http.request = realRequest;
    config.clearOverride('global.mode');
    config.clearOverride('pki.revocationInternalHosts');
    config.clearOverride('security.outboundAllowedHosts');
    // The shared agent keeps a socket alive; close it with the server.
    server.closeAllConnections();
    await new Promise(function (r) {
      server.close(r);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'revocation_fetch_vetting',
  describe: 'CRL, OCSP and LDAP revocation addresses are vetted and pinned ' +
            'in product (#2403, #2480)',
  run: run
};
