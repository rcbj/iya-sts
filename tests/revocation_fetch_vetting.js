// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/revocation_fetch_vetting.js
//
// ===========================================================================
// A CRL, OCSP OR LDAP ADDRESS A CERTIFICATE NAMES IS VETTED AND PINNED LIKE
// EVERY OTHER OUTBOUND REQUEST (#2403, ASVS 5.0.0 1.3.6).
//
// `common/revocation_status.js` dialled those addresses with node's own
// resolver and no address check, so in product a certificate could have this
// service fetch from a loopback or private address that every other outbound
// request refuses. In process, against a server this file runs on 127.0.0.1
// and counts:
//
//   1. DEVELOPMENT dials 127.0.0.1 and gets the bytes, as before.
//   2. PRODUCT refuses 127.0.0.1, 10.0.0.1 and ::1 for a CRL and an OCSP
//      POST, the server sees no request, and the reason names the address.
//   3. PRODUCT dials a host named in `pki.revocationInternalHosts`.
//   4. PRODUCT, A PUBLIC NAME, A STUBBED RESOLVER: the request is made to the
//      NAME with a lookup that answers the address the check saw (pinned),
//      whatever the resolver answers afterwards.
//   5. LDAP: an internal directory is refused in product before a client is
//      built, and `security.outboundAllowedHosts` now holds for ldap too.
//   6. `pki.revocationInternalHosts` refuses a whole top-level domain.
// ===========================================================================

const path = require('path');
const http = require('http');
const dns = require('dns');
const HttpStatus = require('../common/http_status');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');
const log = require('bunyan').createLogger({ name: 'revocation_fetch_vetting',
  level: process.env.LOG_LEVEL || 'info' });

async function run(t) {
  log.debug("Entering run().");
  const config = require(ROOT + '/common/config');
  const revocation = require(ROOT + '/common/revocation_status');
  let hits = 0;
  const server = http.createServer(function (req, res) {
    hits++;
    req.resume();
    req.on('end', function () {
      res.writeHead(HttpStatus.OK, { 'Content-Type': 'application/pkix-crl' });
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

    // 2. Product dials a private address under the default list, and
    // refuses one when security.outboundAllowedHosts admits no internal
    // address (#2587). A literal public IP is refused before any
    // connection.
    const before = hits;
    const dialled = await inProduct(function () {
      return revocation.fetchBytes('http://127.0.0.1:' + port + '/ca.crl');
    });
    t.equal(dialled.ok && String(dialled.der), 'a-crl',
            '2: product dials 127.0.0.1 by default');
    t.equal(hits, before + 1, '2: and the server saw it');
    config.setOverride('security.outboundAllowedHosts', 'crl.example');
    const beforeBlocked = hits;
    for (const url of ['http://127.0.0.1:' + port + '/ca.crl',
                       'http://10.0.0.1:' + port + '/ca.crl',
                       'http://[::1]:' + port + '/ca.crl']) {
      const got = await inProduct(function () {
        return revocation.fetchBytes(url);
      });
      t.equal(got.ok, false, '2: product refuses ' + url +
              ' when the list admits no internal address');
      t.equal(/loopback, private, link-local or reserved/.test(got.why || ''),
              true, '2: and says why (' + got.why + ')');
    }
    const ocsp = await inProduct(function () {
      return revocation.fetchBytes('http://127.0.0.1:' + port + '/ocsp',
        { body: Buffer.from([0x30, 0x00]),
          contentType: 'application/ocsp-request' });
    });
    t.equal(ocsp.ok, false,
            '2: product refuses an OCSP POST to 127.0.0.1 when the ' +
            'list admits no internal address');
    const publicCrl = await inProduct(function () {
      return revocation.fetchBytes('http://8.8.8.8/ca.crl');
    });
    t.equal(publicCrl.ok, false, '2: product refuses a literal public IP');
    t.equal(/public IP/.test(publicCrl.why || ''), true,
            '2: and says why (' + publicCrl.why + ')');
    t.equal(hits, beforeBlocked,
            '2: a blocked private address and a public IP reach nothing');

    // 3. The operator's internal hosts, still dialled while the list
    // admits no internal address.
    config.setOverride('pki.revocationInternalHosts', '127.0.0.1');
    const listed = await inProduct(function () {
      return revocation.fetchBytes('http://127.0.0.1:' + port + '/ca.crl');
    });
    config.clearOverride('pki.revocationInternalHosts');
    config.clearOverride('security.outboundAllowedHosts');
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
    config.setOverride('security.outboundAllowedHosts',
                       'crl.public.example');
    const pub = await inProduct(function () {
      return revocation.fetchBytes('http://crl.public.example/ca.crl');
    });
    config.clearOverride('security.outboundAllowedHosts');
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

    // 5. LDAP, with a list that admits no internal address.
    const want = { allowed: ['certificaterevocationlist'],
                   defaults: ['certificateRevocationList;binary'],
                   what: 'a revocation list' };
    config.setOverride('security.outboundAllowedHosts', 'crl.example');
    const ldap = await inProduct(function () {
      return revocation.fetchLdap('ldaps://127.0.0.1:636/cn=ca?' +
                                  'certificateRevocationList;binary?base',
                                  want);
    });
    config.clearOverride('security.outboundAllowedHosts');
    t.equal(ldap.ok, false, '5: product refuses an internal LDAP directory');
    t.equal(/loopback, private, link-local or reserved/.test(ldap.why || ''),
            true, '5: for its address (' + ldap.why + ')');
    config.setOverride('security.outboundAllowedHosts', 'crl.example');
    const listedOut = await revocation.fetchLdap(
      'ldaps://elsewhere.example:636/cn=ca', want);
    config.clearOverride('security.outboundAllowedHosts');
    t.equal(/outboundAllowedHosts/.test(listedOut.why || ''), true,
            '5: security.outboundAllowedHosts holds for an LDAP address');
    config.setOverride('security.outboundAllowedHosts', '');
    const emptyList = await revocation.fetchLdap(
      'ldaps://crl.example:636/cn=ca', want);
    config.clearOverride('security.outboundAllowedHosts');
    t.equal(/outboundAllowedHosts/.test(emptyList.why || ''), true,
            '5: an empty security.outboundAllowedHosts blocks an LDAP ' +
            'address');

    // 6. A whole top-level domain cannot be exempted.
    const bare = config.setOverride('pki.revocationInternalHosts',
                                    'ok.example,.internal');
    t.check(bare && bare.ok === false,
            '6: a leading-dot entry of one label is refused',
            JSON.stringify(bare));
    const twoLabels = config.setOverride('pki.revocationInternalHosts',
                                         '.pki.example.internal');
    t.check(!twoLabels || twoLabels.ok !== false,
            '6: a domain of two labels is taken', JSON.stringify(twoLabels));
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
            'in product (#2403)',
  run: run
};
