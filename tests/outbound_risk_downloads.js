// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/outbound_risk_downloads.js
//
// THE THREE RISK DOWNLOADS ASK THE OUTBOUND LIST LIKE EVERY OTHER CALL
// (#2619, ASVS 5.0.0 13.2.4 and 13.2.5). Until #2619 the hosts of
// `devices.androidStatusUrl`, `risk.mdsUrl` and `risk.breachApiUrl` were
// dialled whether or not `security.outboundAllowedHosts` named them, and
// a private address they resolved to was dialled unadmitted. Now, for each
// of the three:
//
//   D. the product default names its host, so a new product install still
//      dials it, pinned to the address that was checked;
//   R. a list an administrator wrote that leaves the host out refuses it,
//      no request is made, and the caller says so under its own code: the
//      two scheduler jobs FAIL (STS-RISK-0046, STS-RISK-0027), and the
//      password screen sets the password unscreened (STS-AUTHN-0224);
//   L. the same list with the host added dials it again;
//   I. a host that resolves to a private address is dialled only when the
//      list admits that address too, and is then pinned to it;
//   M. under the 1.1.x marker the product default still reads as `*`, so
//      an upgraded install that wrote nothing dials what it did.
//
// Product is a stand-in mode on this test's own `FederationHttp`, with a
// stand-in resolver and a stand-in https transport that records every
// request and answers 200, so nothing leaves the process and the
// process's mode is never changed; the product default is read in
// product and written back as a list. The settings are put back however a
// check goes.

const path = require('path');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');

const log = require('bunyan').createLogger({
  name: 'test-outbound-risk-downloads',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info'
});

// What the stand-in resolver answers.
const ANSWERS = {
  'android.googleapis.com': ['142.250.72.10'],
  'mds3.fidoalliance.org': ['104.18.20.30'],
  'api.pwnedpasswords.com': ['104.17.40.50'],
  'status.inside.test': ['10.9.8.7']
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
          callback(new Error('getaddrinfo ENOTFOUND ' + host));
          return;
        }
        callback(null, found.map(function (address) {
          return { address: address, family: net.isIP(address) };
        }));
      });
    }
  };
}

/**
 * A stand-in https transport: records each request's host and the address
 * it was pinned to, and answers 200 with an empty JSON object.
 *
 * @param asked - where each request is recorded
 * @returns an object with `request(options, onResponse)`
 */
function standInHttps(asked) {
  log.debug("Entering standInHttps().");
  const EventEmitter = require('events');
  log.debug("Leaving standInHttps().");
  return {
    request: function (options, onResponse) {
      const one = { host: String(options.hostname), pinned: '' };
      asked.push(one);
      if (typeof options.lookup === 'function') {
        options.lookup(options.hostname, {}, function (error, address) {
          one.pinned = error ? '' : String(address);
        });
      }
      const request = {
        on: function () {
          return request;
        },
        setTimeout: function () {
          return request;
        },
        write: function () {
          return true;
        },
        destroy: function () {
          return request;
        },
        end: function () {
          setImmediate(function () {
            const response = new EventEmitter();
            response.statusCode = 200;
            response.headers = { 'content-type': 'application/json' };
            response.destroy = function () {
              return response;
            };
            onResponse(response);
            response.emit('data', Buffer.from('{}'));
            response.emit('end');
          });
        }
      };
      return request;
    }
  };
}

async function run(t) {
  log.debug("Entering run().");
  const config = require(ROOT + '/common/config');
  const realMode = require(ROOT + '/common/mode');
  const errorCodes = require(ROOT + '/common/error_codes');
  const http = require(ROOT + '/federation/federation_http');
  const datasets = require(ROOT + '/risk/risk_datasets');
  const breached = require(ROOT + '/common/breached_passwords');
  const FederationHttp = http.FederationHttp;
  const KEY = 'security.outboundAllowedHosts';
  const touched = [KEY, 'security.outboundEmptyMeansAny', 'risk.mdsUrl',
    'devices.androidStatusUrl', 'risk.breachApiUrl', 'global.mode',
    'risk.breachCheck'];

  const quiet = function () {
    return undefined;
  };
  const warned = [];
  const recordingLog = { debug: quiet, info: quiet, error: quiet,
                         trace: quiet,
                         warn: function (line) {
                           warned.push(String(line));
                         } };
  const productMode = Object.assign({}, realMode, {
    isProduct: function () {
      return true;
    },
    verifiesCredentials: function () {
      return true;
    },
    listsInternalAddresses: function () {
      return true;
    },
    dialsInternalAddresses: function () {
      return false;
    },
    blocksPublicIpEndpoints: function () {
      return true;
    }
  });
  const asked = [];
  const fh = new FederationHttp(Object.assign(FederationHttp.defaultDeps(), {
    log: recordingLog, dns: standInDns(), https: standInHttps(asked),
    mode: productMode }));
  const set = function (key, value) {
    log.debug("Entering set(). " + key);
    const answer = config.setOverride(key, value);
    if (!answer.ok) {
      t.bad('could not set ' + key + ' to ' + value,
            (answer.errors || []).join(' '));
    }
    log.debug("Leaving set().");
  };
  const viaHttp = function () {
    log.debug("Entering viaHttp().");
    log.debug("Leaving viaHttp().");
    return fh;
  };
  const jobs = new datasets.RiskDatasets(Object.assign(
    datasets.RiskDatasets.defaultDeps(), { log: recordingLog,
                                           federationHttp: viaHttp }));
  const screener = new breached.BreachedPasswords(Object.assign(
    breached.BreachedPasswords.defaultDeps(), {
      log: recordingLog,
      mode: function () {
        return productMode;
      },
      fetch: function (url, opts) {
        return fh.fetchPublished(url, opts);
      } }));

  // The three downloads: what each dials, and what its caller does when
  // the list refuses it.
  const DOWNLOADS = [
    { name: 'the Android attestation status list',
      setting: 'devices.androidStatusUrl',
      url: 'https://android.googleapis.com/attestation/status',
      host: 'android.googleapis.com',
      refusedByCaller: async function () {
        log.debug("Entering refusedByCaller().");
        let caught = null;
        try {
          await jobs.refreshAndroidStatus();
        } catch (e) {
          log.debug("Caught in refusedByCaller(): " +
                    ((e && e.message) || e));
          caught = e;
        }
        log.debug("Leaving refusedByCaller().");
        return { code: caught ? errorCodes.codeOf(caught) : '',
                 why: caught ? caught.message : '', expected: 'STS-RISK-0046',
                 how: 'the devices.android-status-refresh job fails' };
      } },
    { name: 'the FIDO MDS3 BLOB',
      setting: 'risk.mdsUrl',
      url: 'https://mds3.fidoalliance.org/',
      host: 'mds3.fidoalliance.org',
      refusedByCaller: async function () {
        log.debug("Entering refusedByCaller().");
        let caught = null;
        try {
          await jobs.refreshMds();
        } catch (e) {
          log.debug("Caught in refusedByCaller(): " +
                    ((e && e.message) || e));
          caught = e;
        }
        log.debug("Leaving refusedByCaller().");
        return { code: caught ? errorCodes.codeOf(caught) : '',
                 why: caught ? caught.message : '', expected: 'STS-RISK-0027',
                 how: 'the risk.mds-refresh job fails' };
      } },
    { name: 'the Pwned Passwords range API',
      setting: 'risk.breachApiUrl',
      url: 'https://api.pwnedpasswords.com/range/',
      host: 'api.pwnedpasswords.com',
      refusedByCaller: async function () {
        log.debug("Entering refusedByCaller().");
        breached.forget();
        warned.length = 0;
        // The suite's images turn the screen off (no suite dials the
        // internet); this one dials nothing either.
        set('risk.breachCheck', 'on');
        const answer = await screener.screen('outbound-risk-' + Date.now() +
                                             '-' + Math.random());
        const line = warned.filter(function (one) {
          return /STS-AUTHN-0224/.test(one);
        })[0] || '';
        log.debug("Leaving refusedByCaller().");
        return { code: answer.checked === false && line ? 'STS-AUTHN-0224' :
                   '',
                 why: line, expected: 'STS-AUTHN-0224',
                 how: 'the password is set unscreened, and said' };
      } }
  ];

  try {
    config.clearOverride('security.outboundEmptyMeansAny');
    set('global.mode', 'product');
    let productDefault = '';
    try {
      productDefault = [].concat(config.value(KEY) || []).join(',');
    } finally {
      config.clearOverride('global.mode');
    }
    t.equal(productDefault.replace(/\s/g, ''),
            'private,loopback,android.googleapis.com,' +
            'api.pwnedpasswords.com,mds3.fidoalliance.org',
            'D0. the product default names the three download hosts ' +
            'after private and loopback');
    t.equal(config.OUTBOUND_DEFAULT_HOSTS.join(','),
            'android.googleapis.com,api.pwnedpasswords.com,' +
            'mds3.fidoalliance.org',
            'D0b. and config.js says which they are, in one place');

    for (const one of DOWNLOADS) {
      set(one.setting, one.url);

      // D. The product default.
      set(KEY, productDefault);
      asked.length = 0;
      const byDefault = await fh.fetchPublished(one.url);
      t.check(byDefault.ok && asked.length === 1 &&
              asked[0].host === one.host &&
              asked[0].pinned === ANSWERS[one.host][0],
              'D. ' + one.name + ': the product default dials ' + one.host +
              ', pinned', JSON.stringify({ byDefault: byDefault.why,
                                           asked: asked }));

      // R. A written list that leaves it out.
      set(KEY, 'private,loopback,idp.example.test');
      asked.length = 0;
      const refused = await fh.fetchPublished(one.url);
      t.check(!refused.ok && asked.length === 0 &&
              /security\.outboundAllowedHosts/.test(refused.why),
              'R1. ' + one.name + ': a list without ' + one.host +
              ' refuses it, naming the setting, and dials nothing',
              JSON.stringify(refused));
      const permit = fh.outboundListPermits(one.host);
      t.equal(permit.ok + '/' + permit.kind, 'false/unlisted',
              'R2. ' + one.name + ': refused as unlisted, not exempt');
      asked.length = 0;
      const caller = await one.refusedByCaller();
      t.check(caller.code === caller.expected && asked.length === 0 &&
              /outboundAllowedHosts/.test(caller.why),
              'R3. ' + one.name + ': ' + caller.how + ' under ' +
              caller.expected + ', and the reason names the list',
              JSON.stringify(caller));

      // L. The same list, with the host added.
      set(KEY, 'private,loopback,idp.example.test,' + one.host);
      asked.length = 0;
      const listed = await fh.fetchPublished(one.url);
      t.check(listed.ok && asked.length === 1 && asked[0].host === one.host,
              'L. ' + one.name + ': listed, ' + one.host + ' is dialled ' +
              'again', JSON.stringify(listed));

      // I. An address inside: the name listed is not enough.
      const inside = one.url.replace(one.host, 'status.inside.test');
      set(one.setting, inside);
      set(KEY, 'status.inside.test');
      asked.length = 0;
      const unadmitted = await fh.fetchPublished(inside);
      t.check(!unadmitted.ok && unadmitted.kind === 'internal' &&
              asked.length === 0,
              'I1. ' + one.name + ': a listed name that resolves to a ' +
              'private address the list does not admit is refused',
              JSON.stringify(unadmitted));
      set(KEY, 'status.inside.test,10.9.0.0/16');
      asked.length = 0;
      const admitted = await fh.fetchPublished(inside);
      t.check(admitted.ok && asked.length === 1 &&
              asked[0].pinned === '10.9.8.7',
              'I2. ' + one.name + ': with its address admitted it is ' +
              'dialled, pinned to that address',
              JSON.stringify({ admitted: admitted.why, asked: asked }));
      config.clearOverride(one.setting);
    }

    // M. The 1.1.x marker reads the product default as `*`.
    set(KEY, productDefault);
    set('security.outboundEmptyMeansAny', true);
    const upgraded = fh.outboundListPermits('partner.example.test');
    t.equal(upgraded.ok, true,
            'M1. under the 1.1.x marker the product default, naming only ' +
            'its own hosts, is still read as * (an upgraded install that ' +
            'wrote nothing dials what it did)');
    set(KEY, 'partner.example.test,private');
    t.equal(fh.outboundListPermits('android.googleapis.com').ok, false,
            'M2. and a list an administrator wrote is used as written, ' +
            'as 1.1.x used it');
  } finally {
    touched.forEach(function (key) {
      config.clearOverride(key);
    });
    breached.forget();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'outbound_risk_downloads',
  describe: 'the Android status list, the FIDO MDS3 BLOB and the Pwned ' +
            'Passwords API ask security.outboundAllowedHosts like every ' +
            'other outbound call (#2619)',
  run: run
};
