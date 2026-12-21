// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/outbound_risk_downloads.js
//
// EACH RISK DOWNLOAD'S URL SETTING ADMITS ITS OWN HOST, FOR THAT DOWNLOAD
// ONLY (#2619, ASVS 5.0.0 13.2.4 and 13.2.5; rcbj's option A). Until #2619
// the hosts of `devices.androidStatusUrl`, `risk.mdsUrl` and
// `risk.breachApiUrl` were dialled by ANY caller whether or not
// `security.outboundAllowedHosts` named them, and a private address they
// resolved to was dialled unadmitted. Now each of the three callers names
// its own setting (`fetchPublished()`'s `ownDownload`) and, for each:
//
//   D. the product default is `private,loopback` again, naming no host;
//   A. a written list that leaves the host out still lets THE DOWNLOAD
//      dial it, pinned to the address that was checked;
//   O. another caller dialling the same host — no purpose, another
//      download's purpose, or a setting that is not one of the three —
//      still needs the list, and dials nothing;
//   I. a configured URL whose host resolves to a private address is
//      refused until the list admits that address, under the caller's own
//      code (the two jobs FAIL, STS-RISK-0046 and STS-RISK-0027; the
//      password screen sets the password unscreened, STS-AUTHN-0224), and
//      is then dialled pinned to it;
//   C. a cleared URL admits nothing and makes no request.
//
// Product is a stand-in mode on this test's own `FederationHttp`, with a
// stand-in resolver and a stand-in https transport that records every
// request and answers 200, so nothing leaves the process and the
// process's mode is never changed. The settings are put back however a
// check goes.

const path = require('path');
const HttpStatus = require('../common/http_status');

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
            response.statusCode = HttpStatus.OK;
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
        const answer = await screener.screen('outbound-risk-' +
          require('crypto').randomBytes(12).toString('hex'));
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

  // Runs the caller itself, catching what a job throws; for the screen
  // the warning line stands in for the code.
  const throughCaller = async function (one) {
    log.debug("Entering throughCaller().");
    const caller = await one.refusedByCaller();
    log.debug("Leaving throughCaller().");
    return caller;
  };

  try {
    config.clearOverride('security.outboundEmptyMeansAny');
    set('global.mode', 'product');
    let productDefault = '';
    try {
      productDefault = [].concat(config.value(KEY) || []).join(',');
    } finally {
      config.clearOverride('global.mode');
    }
    t.equal(productDefault.replace(/\s/g, ''), 'private,loopback',
            'D. the product default is private,loopback, naming no host');
    t.equal(FederationHttp.OWN_DOWNLOAD_SETTINGS.join(','),
            'devices.androidStatusUrl,risk.mdsUrl,risk.breachApiUrl',
            'D2. exactly three settings admit their own host');
    t.equal(fh.ownDownloadHost('federation.outbound') + '|' +
            fh.ownDownloadHost(''), '|',
            'D3. any other setting admits nothing');

    const WRITTEN = 'private,loopback,idp.example.test';
    for (const one of DOWNLOADS) {
      set(one.setting, one.url);
      set(KEY, WRITTEN);
      t.equal(fh.ownDownloadHost(one.setting), one.host,
              'A0. ' + one.setting + ' admits ' + one.host);

      // A. The download itself, under a list that leaves its host out.
      asked.length = 0;
      const own = await fh.fetchPublished(one.url,
                                          { ownDownload: one.setting });
      t.check(own.ok && asked.length === 1 && asked[0].host === one.host &&
              asked[0].pinned === ANSWERS[one.host][0],
              'A1. ' + one.name + ': with a list that does not name ' +
              one.host + ' (' + WRITTEN + ') the download dials it, pinned',
              JSON.stringify({ own: own.why, asked: asked }));
      asked.length = 0;
      const viaCaller = await throughCaller(one);
      t.check(asked.length === 1 && asked[0].host === one.host &&
              viaCaller.code !== viaCaller.expected,
              'A2. ' + one.name + ': its caller passes its purpose and ' +
              'is not refused by the list',
              JSON.stringify({ viaCaller: viaCaller, asked: asked }));

      // O. Any other caller to the same host.
      asked.length = 0;
      const other = await fh.fetchPublished(one.url);
      t.check(!other.ok && asked.length === 0 &&
              /security\.outboundAllowedHosts/.test(other.why),
              'O1. ' + one.name + ': another caller dialling ' + one.host +
              ' with no purpose is refused by the list, and dials nothing',
              JSON.stringify(other));
      const otherDownload = DOWNLOADS.filter(function (x) {
        return x !== one;
      })[0];
      const borrowed = await fh.fetchPublished(one.url,
        { ownDownload: otherDownload.setting });
      const unknown = await fh.fetchPublished(one.url,
        { ownDownload: 'federation.outbound' });
      t.check(!borrowed.ok && !unknown.ok && asked.length === 0,
              'O2. ' + one.name + ': another download\'s purpose, or a ' +
              'setting that is not one of the three, admits nothing',
              JSON.stringify({ borrowed: borrowed, unknown: unknown }));
      const permit = fh.outboundListPermits(one.host);
      t.equal(permit.ok + '/' + permit.kind, 'false/unlisted',
              'O3. ' + one.name + ': the list itself still does not name ' +
              one.host);

      // I. A configured URL that resolves inside.
      const inside = one.url.replace(one.host, 'status.inside.test');
      set(one.setting, inside);
      set(KEY, 'loopback,idp.example.test');
      asked.length = 0;
      const unadmitted = await fh.fetchPublished(inside,
                                                 { ownDownload: one.setting });
      t.check(!unadmitted.ok && unadmitted.kind === 'internal' &&
              asked.length === 0,
              'I1. ' + one.name + ': its own host resolving to a private ' +
              'address the list does not admit is refused',
              JSON.stringify(unadmitted));
      asked.length = 0;
      const refused = await throughCaller(one);
      t.check(refused.code === refused.expected && asked.length === 0,
              'I2. ' + one.name + ': ' + refused.how + ' under ' +
              refused.expected, JSON.stringify(refused));
      set(KEY, 'loopback,idp.example.test,10.9.0.0/16');
      asked.length = 0;
      const admitted = await fh.fetchPublished(inside,
                                               { ownDownload: one.setting });
      t.check(admitted.ok && asked.length === 1 &&
              asked[0].pinned === '10.9.8.7',
              'I3. ' + one.name + ': with its address admitted it is ' +
              'dialled, pinned to that address',
              JSON.stringify({ admitted: admitted.why, asked: asked }));

      // C. Cleared, nothing is admitted and nothing is dialled.
      set(one.setting, '');
      set(KEY, WRITTEN);
      t.equal(fh.ownDownloadHost(one.setting), '',
              'C1. ' + one.name + ': a cleared URL admits no host');
      asked.length = 0;
      await throughCaller(one);
      const stale = await fh.fetchPublished(one.url,
                                            { ownDownload: one.setting });
      t.check(asked.length === 0 && !stale.ok,
              'C2. ' + one.name + ': cleared, the download makes no ' +
              'request, and its old host is no longer admitted',
              JSON.stringify({ stale: stale, asked: asked }));
      config.clearOverride(one.setting);
    }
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
            'Passwords API each admit their own URL setting\'s host for ' +
            'their own download only (#2619)',
  run: run
};
