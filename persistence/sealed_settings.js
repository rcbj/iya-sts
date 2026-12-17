// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence/sealed_settings.js
//
// ===========================================================================
// A SECRET SETTING IS SEALED WHERE IT IS WRITTEN DOWN (#222, 2026-10-01).
//
// A setting changed while the service runs is saved — the service-wide ones
// in `sts_appconfig`, a realm's in `sts_realms.overrides` — and most of them
// are not secrets. The ones marked `secret: true` in `common/config.js` are;
// of those, the only one that is also changeable while running (and so ever
// saved) is `scim.digestPassword`, the HTTP Digest password every SCIM
// username shares. It was written in the clear, beside the other settings.
//
// **SEALED AT THE DRIVER'S DOOR AND NOWHERE ELSE.** `persistence.js` saves
// settings as a DELTA against a shadow of what it last wrote, comparing
// values; a sealed value is a fresh ciphertext every time, so sealing before
// the comparison would make every flush a change. So the values this module
// sees are plaintext on the way in, and it seals them in a COPY handed to the
// driver; on the way out of the driver it opens them. Every reader of a
// setting — the in-memory configuration, the console, `/admin-api/config` —
// sees what it always saw.
//
// **WHERE NOTHING DURABLE SEALS, NOTHING IS SEALED** (development mode, or a
// key that dies with the process): a value sealed under such a key would be
// garbage at the next start. The label is `setting-secret`, and the value is
// sealed under the realm's data key for that class (`''` for the service's).
// A value read back that does not open is dropped with STS-STORE-0071 rather
// than handed to the service as ciphertext: the setting falls back to its
// configured default, which an operator can see and set again.
// ===========================================================================

const bunyan = require('bunyan');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');

const log = bunyan.createLogger({ name: 'sts-sealed-settings' });

const LABEL = 'setting-secret';

// The keys of the settings sealed at rest: secret AND saved.
let secretKeys = null;

function secretSettingKeys() {
  log.debug("Entering secretSettingKeys().");
  if (!secretKeys) {
    secretKeys = new Set(config.SETTINGS.filter(function (row) {
      return !!row.secret && !!row.runtime;
    }).map(function (row) {
      return row.key;
    }));
  }
  log.debug("Leaving secretSettingKeys().");
  return secretKeys;
}

function keystore() {
  log.debug("Entering keystore().");
  log.debug("Leaving keystore().");
  return require('../common/keystore');
}

// Whether values written now are sealed: a durable key-encryption key.
function sealing() {
  log.debug("Entering sealing().");
  const ks = keystore();
  log.debug("Leaving sealing().");
  return ks.persists() && ks.sealed();
}

// A copy of a `{ key: raw }` map with every secret setting's value sealed.
function sealMap(map, realmId) {
  log.debug("Entering sealMap().");
  const out = {};
  const keys = secretSettingKeys();
  const seal = sealing();
  Object.keys(map || {}).forEach(function (key) {
    const value = map[key];
    if (seal && keys.has(key) && typeof value === 'string' && value !== '' &&
        !require('../common/crypto').isEncryptedWithKek(value)) {
      const ks = keystore();
      const sealed = ks.seal(value, LABEL, undefined,
                             { realm: realmId || '' });
      // A REFUSED SEAL (ASVS 5.0.0 11.3.4: no encryptions held under the
      // data key) REFUSES THE WRITE. Writing the null would put nothing
      // over the operator's secret in the store, and every other node would
      // take the nothing; so the save throws (STS-KEYS-0245), the flush
      // fails and is retried, the request that wrote it is answered 503,
      // and the stored value is unchanged.
      if (sealed === null || sealed === undefined) {
        const refused = typeof ks.sealWasRefused === 'function' &&
          ks.sealWasRefused();
        throw new Error(errorCodes.tag('STS-KEYS-0245') + 'the secret ' +
                        'setting ' + key + ' was not saved: ' +
                        (refused ? 'its data key has no encryptions held ' +
                                   'here'
                                 : 'it could not be sealed') +
                        '; the stored value is unchanged');
      }
      out[key] = sealed;
    } else {
      out[key] = value;
    }
  });
  log.debug("Leaving sealMap().");
  return out;
}

// A copy of a `{ key: raw }` map with every sealed value opened. A value that
// does not open is left out (see the header).
function openMap(map, where) {
  log.debug("Entering openMap().");
  if (!map || typeof map !== 'object') {
    log.debug("Leaving openMap(). Nothing.");
    return map;
  }
  const out = {};
  const crypto = require('../common/crypto');
  Object.keys(map).forEach(function (key) {
    const value = map[key];
    if (typeof value === 'string' && crypto.isEncryptedWithKek(value)) {
      const opened = keystore().open(value, LABEL);
      if (opened === null || opened === undefined) {
        log.error(errorCodes.tag('STS-STORE-0071') + 'persistence: the ' +
                  'saved value of ' + key + ' (' + where + ') is sealed and ' +
                  'did not open; it is ignored, and the setting has its ' +
                  'configured value until it is set again.');
        return;
      }
      out[key] = opened;
    } else {
      out[key] = value;
    }
  });
  log.debug("Leaving openMap().");
  return out;
}

// THE DATA KEY ANOTHER PROCESS MADE A MOMENT AGO (2026-11-10). The first
// seal of a realm's `setting-secret` class makes its data key there, and
// every other process — another node, another worker — first meets that key
// in the value it is reading. `open()` is synchronous and answers null for a
// key it does not hold, so `openMap()` alone dropped the value (STS-STORE-0071)
// on every process but the writer's, and the setting fell back to its
// configured value there until somebody set it again: run 14's cluster mode
// set `scim.digestPassword` on one node and was refused its reset on the
// other ("no runtime override to reset"). The writer commits the data-key
// row before the settings row (`common/keystore.js`, applyStoredChange), so
// a FRESH read of the data-key rows adopts it; three reads, half a second
// apart, cover a row still committing. Only then is a value that does not
// open dropped.
function unheld(map) {
  log.debug("Entering unheld().");
  const ks = keystore();
  const crypto = require('../common/crypto');
  const out = Object.keys(map || {}).some(function (key) {
    const value = map[key];
    return typeof value === 'string' && crypto.isEncryptedWithKek(value) &&
      typeof ks.namesUnheldDek === 'function' && ks.namesUnheldDek(value);
  });
  log.debug("Leaving unheld(). " + out);
  return out;
}

async function adoptDataKeysFor(maps) {
  log.debug("Entering adoptDataKeysFor().");
  const ks = keystore();
  for (let tries = 0; tries < 3 && maps.some(unheld); tries += 1) {
    if (tries > 0) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 500);
      });
    }
    try {
      await ks.refreshDekRows({ fresh: true });
    } catch (e) {
      log.debug("Caught in adoptDataKeysFor(): " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving adoptDataKeysFor().");
}

/**
 * The service settings' arguments of a save, sealed: the whole map and the
 * delta's `set` and `live`. Throws as `sealMap()` does.
 *
 * @param map - the whole map (none is an empty one)
 * @param delta - the delta, or null
 * @returns `{ map, delta }`, new objects; the caller's are not changed
 */
function sealOverridesArgs(map, delta) {
  log.debug("Entering sealOverridesArgs().");
  const sealedDelta = delta
    ? Object.assign({}, delta, { set: sealMap(delta.set, ''),
                                 live: sealMap(delta.live, '') })
    : delta;
  const sealedMap = sealMap(map, '');
  log.debug("Leaving sealOverridesArgs().");
  return { map: sealedMap, delta: sealedDelta };
}

/**
 * A realms save's arguments, sealed: each row's overrides and each upsert's
 * row and `set`, under that realm's data key. Throws as `sealMap()` does.
 *
 * @param rows - the realm rows
 * @param delta - the delta, or null
 * @returns `{ rows, delta }`, new objects; the caller's are not changed
 */
function sealRealmsArgs(rows, delta) {
  log.debug("Entering sealRealmsArgs().");
  const sealRow = function (row) {
    return row ? Object.assign({}, row, {
      overrides: sealMap(row.overrides, row.id) }) : row;
  };
  const sealedDelta = delta && Array.isArray(delta.upserts)
    ? Object.assign({}, delta, {
      upserts: delta.upserts.map(function (one) {
        return Object.assign({}, one, {
          row: sealRow(one.row),
          set: sealMap(one.set, one.row && one.row.id) });
      }) })
    : delta;
  const sealedRows = Array.isArray(rows) ? rows.map(sealRow) : rows;
  log.debug("Leaving sealRealmsArgs().");
  return { rows: sealedRows, delta: sealedDelta };
}

/**
 * Wraps a persistence driver's four settings methods, and `saveTogether()`,
 * so that secret settings are sealed on the way in and opened on the way
 * out. The driver is changed in place and returned.
 *
 * @param driver - the driver `persistence.js` opened
 * @returns the same driver
 */
function wrap(driver) {
  log.debug("Entering wrap().");
  if (!driver || driver.__sealedSettings) {
    log.debug("Leaving wrap(). Nothing to do.");
    return driver;
  }
  const saveOverrides = driver.saveOverrides;
  const loadOverrides = driver.loadOverrides;
  const saveRealms = driver.saveRealms;
  const loadRealms = driver.loadRealms;
  if (typeof saveOverrides === 'function') {
    driver.saveOverrides = function (map, delta) {
      log.debug("Entering sealed saveOverrides().");
      let sealed = null;
      try {
        sealed = sealOverridesArgs(map, delta);
      } catch (e) {
        // A refused seal (`sealMap()`) is the save's failure, answered as
        // a rejection like any other a driver gives.
        log.debug("Caught in sealed saveOverrides(): " +
                  ((e && e.message) || e));
        log.debug("Leaving sealed saveOverrides(). Not sealed.");
        return Promise.reject(e);
      }
      log.debug("Leaving sealed saveOverrides().");
      return saveOverrides.call(driver, sealed.map, sealed.delta);
    };
  }
  if (typeof loadOverrides === 'function') {
    driver.loadOverrides = function () {
      log.debug("Entering sealed loadOverrides().");
      log.debug("Leaving sealed loadOverrides().");
      return Promise.resolve(loadOverrides.apply(driver, arguments))
        .then(function (saved) {
          return adoptDataKeysFor([saved]).then(function () {
            return saved ? openMap(saved, 'the service settings') : saved;
          });
        });
    };
  }
  if (typeof saveRealms === 'function') {
    driver.saveRealms = function (rows, delta) {
      log.debug("Entering sealed saveRealms().");
      let sealed = null;
      try {
        sealed = sealRealmsArgs(rows || [], delta);
      } catch (e) {
        // A refused seal (`sealMap()`) is the save's failure, answered as
        // a rejection like any other a driver gives.
        log.debug("Caught in sealed saveRealms(): " +
                  ((e && e.message) || e));
        log.debug("Leaving sealed saveRealms(). Not sealed.");
        return Promise.reject(e);
      }
      log.debug("Leaving sealed saveRealms().");
      return saveRealms.call(driver, sealed.rows, sealed.delta);
    };
  }
  // THE FIFTH WAY IN (#1590 P4a review): `saveTogether()` writes the realms
  // and the settings in the directory's transaction, so it is sealed the
  // same way, or a flush that held a secret setting and a directory write
  // wrote the secret in the clear.
  const saveTogether = driver.saveTogether;
  if (typeof saveTogether === 'function') {
    driver.saveTogether = function (plan) {
      log.debug("Entering sealed saveTogether().");
      const p = plan || {};
      let sealedPlan = null;
      try {
        const realmsArgs = p.realms
          ? sealRealmsArgs(p.realms.rows, p.realms.delta) : null;
        const overridesArgs = p.overrides
          ? sealOverridesArgs(p.overrides.map, p.overrides.delta) : null;
        sealedPlan = Object.assign({}, p, {
          realms: realmsArgs ? Object.assign({}, p.realms, {
            rows: realmsArgs.rows, delta: realmsArgs.delta }) : p.realms,
          overrides: overridesArgs ? Object.assign({}, p.overrides, {
            map: overridesArgs.map, delta: overridesArgs.delta })
            : p.overrides
        });
      } catch (e) {
        // A refused seal is the save's failure, as for the other two.
        log.debug("Caught in sealed saveTogether(): " +
                  ((e && e.message) || e));
        log.debug("Leaving sealed saveTogether(). Not sealed.");
        return Promise.reject(e);
      }
      log.debug("Leaving sealed saveTogether().");
      return saveTogether.call(driver, sealedPlan);
    };
  }
  if (typeof loadRealms === 'function') {
    driver.loadRealms = function () {
      log.debug("Entering sealed loadRealms().");
      log.debug("Leaving sealed loadRealms().");
      return Promise.resolve(loadRealms.apply(driver, arguments))
        .then(function (rows) {
          return adoptDataKeysFor(Array.isArray(rows) ? rows.map(
            function (row) {
              return (row && row.overrides) || {};
            }) : []).then(function () {
            return rows;
          });
        })
        .then(function (rows) {
          return Array.isArray(rows) ? rows.map(function (row) {
            return row ? Object.assign({}, row, {
              overrides: openMap(row.overrides || {}, 'the realm "' +
                                 row.id + '"') }) : row;
          }) : rows;
        });
    };
  }
  Object.defineProperty(driver, '__sealedSettings', { value: true });
  log.debug("Leaving wrap().");
  return driver;
}

module.exports = {
  wrap: wrap,
  LABEL: LABEL,
  secretSettingKeys: secretSettingKeys,
  sealMap: sealMap,
  openMap: openMap
};
