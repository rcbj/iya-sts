// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: common/xml_rsa_grandfathered.js
//
// ===========================================================================
// PARTNER KEYS UNDER THE XML RSA FLOOR THAT WERE REGISTERED BEFORE IT (#2404).
//
// rcbj's decision on the review of #2408: `saml.xmlSignatureMinRsaBits` is
// 3072 in product from #2461 (it was 2048 from 1.2.0), and a partner whose
// key was ALREADY registered under the floor keeps verifying for one release
// line, 1.2.x, with a warning. A key registered afterwards is refused as
// before (STS-KEYS-0256). So this module answers one question for
// `common/crypto.js` — was this key registered before the floor — and keeps
// the record that answers it.
//
// **TWO GENERATIONS, SO THE FIRST PASS IS NOT REOPENED.** The first pass
// records keys under 2048 bits and then writes `@recorded`. Raising the live
// floor does not clear that mark, so a second pass records keys under 3072
// bits (2048-bit keys that were legal, and anything the first pass already
// held) under `@recorded-3072`, with its own cursor and its own claim.
// A realm created after this code is marked empty for both. A realm whose
// first pass already finished runs only the second. The second pass also
// records stored `oauthJwks` and `oauthAssertionJwks`; an unstored
// `jwks_uri` is a new key. JOSE and certificates waive a recorded key only
// when it is still at least 2048 bits.
//
// **"BEFORE THE UPGRADE" MEANS "BEFORE THE JOB'S FIRST RUN IN THE REALM".**
// `saml.xml-rsa-grandfather` (cluster, realm scope) reads what the realm
// holds and writes the digests of the RSA keys under 2048 bits, with the
// date, then a mark; once the mark is there the job is off in that realm
// for good, so a key registered later is never recorded. **A realm CREATED
// on 1.2.0 or later is marked empty at its creation** (`realms.onCreate()`,
// not for a realm restored or replicated, which existed before), so it
// grandfathers nothing (the review's S3).
//
// **WHAT IS READ** (the review's B2): every application's
// `samlSigningCertificate`, `samlSpMetadataSigningCertificate`,
// `oauthSamlAssertionSigningCertificate` (an RFC 7522 issuer) and stored
// `userCertificate`; every federation relationship's
// `fedSigningCertificate`; the realm's SAML metadata trust anchors
// (`saml2.metadataTrustAnchors`, or the `saml-metadata-signer` truststore
// assigned in its place); and every person's stored `userCertificate`
// (WS-Trust signers, #521).
//
// **TWO STORES, BY TIER** (the review's B3). The partners that are
// configuration — applications, federation relationships, trust anchors —
// are global-tier (`saml.xmlRsaGrandfathered`), with a global mark: every
// cell reads the same applications. People are a cell's, and their names
// may not go into the global tier (`persistence/tiers.js`), so a person's
// key is recorded in a cell-tier store (`saml.xmlRsaGrandfatheredPeople`),
// with a mark PER CELL: each cell scans its own people, and one cell's mark
// stops nobody else's scan. The global step may run in two cells at once,
// since the job runs in every cell; both read the same global entries and
// write the same digests and partners, so the record converges.
//
// **WHY STORES, NOT THE EXEMPT LIST.** `saml.xmlSignatureRsaExemptKeys` is an
// operator's setting and outlives the release; what is recorded here is
// machine-written and ends with the release. And a setting cannot be per
// realm here: the default realm's settings are every realm's defaults, so
// its list and its mark would be inherited by every realm not yet recorded.
//
// **DURABLE OR NOT AT ALL.** A minted store persists only where minted state
// does (`persistence/persistence_minted.js`'s `enabled()`: product on a
// database store, or a development pool with an ephemeral key). Elsewhere —
// memory, ldif, a lone development process — the mark would be lost at the
// next restart and the job would then record keys registered since, so the
// job does not run there (`offReason()`); development has no floor, and an
// ldif store in product grandfathers nothing (its operator uses the exempt
// list).
//
// **TWO NODES AT ONCE PRODUCE ONE RECORD.** Each step claims
// `saml.xml-rsa-grandfather.global` or `.people` for its realm
// (`cluster/cluster_claims.js`), reads its mark again after the claim and
// after every await, and writes the rows and the mark in one turn of the
// event loop. The people scan is PAGED (`passkeyScanAsync()`'s cursor read,
// 500 people a page) and stops at `SCAN_BUDGET_MS`, well inside the claim;
// what it found is kept and the next run carries on from the cursor, and
// the mark is written only when the scan is done.
//
// **HOW IT ENDS.** `saml.xmlSignatureRsaHonourGrandfathered` is off by
// default since 1.3.0 (it was on through 1.2.x). `crypto.js` reads it
// beside the record. Turn it on, or add each key's digest to the exempt
// list, to keep those keys verifying. The console names every partner and
// the exact value to
// paste (`/admin/saml2`, `/admin/federation`; the mode page names the
// applications, relationships and anchors and only counts people).
// ===========================================================================

const realms = require('./realms');
const errorCodes = require('./error_codes');
const stsCrypto = require('./crypto');

const log = require('bunyan').createLogger({
  name: 'sts-xml-rsa-grandfathered',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info'
});

// The job's id.
const JOB = 'saml.xml-rsa-grandfather';
// How often a realm that has not been recorded is tried.
const EVERY_MS = 5 * 60 * 1000;
// The size every key is held to here, whatever the realm's floor says now.
// The first generation is the floor 1.2.0 set. The second is the 3072-bit
// floor (#2461). A realm in development records the same keys, so switching
// it to product later keeps what it had. Each generation has its own mark
// and cursor, so finishing the first does not skip the second.
const GEN_2048 = {
  floor: 2048, mark: '@recorded', cursor: '@cursor',
  claim: 'global', peopleClaim: 'people', jwks: false
};
const GEN_3072 = {
  floor: 3072, mark: '@recorded-3072', cursor: '@cursor-3072',
  claim: 'global-3072', peopleClaim: 'people-3072', jwks: true
};
const FLOOR_BITS = GEN_2048.floor;
// The row that says the first store was recorded (and its scan's cursor,
// `GEN_2048.cursor`). A digest is 64 hex characters, so no key can be either.
// The second generation's names are reserved the same way.
const MARK = GEN_2048.mark;

function isMarkKey(key) {
  log.debug("Entering isMarkKey().");
  const reserved = key === GEN_2048.mark || key === GEN_2048.cursor ||
    key === GEN_3072.mark || key === GEN_3072.cursor;
  log.debug("Leaving isMarkKey(). " + reserved);
  return reserved;
}

function markRow(target, mark) {
  log.debug("Entering markRow().");
  const row = target.get(mark) || null;
  log.debug("Leaving markRow().");
  return row && row.at ? row : null;
}
// How long a step's claim is held, and how long the people scan reads
// before it stops for this run.
const CommonProperties = require('./properties');
const CLAIM_MS = CommonProperties.CLAIM_MS;
const SCAN_BUDGET_MS = CommonProperties.SCAN_BUDGET_MS;
const SCAN_PAGE = CommonProperties.SCAN_PAGE;
// The stored-certificate attribute, as the directory holds it.
const PERSON_CERTIFICATE_NAMES = ['usercertificate', 'usercertificate;binary'];

// Global tier: application, federation and anchor partners.
const store = realms.map({ persist: 'saml.xmlRsaGrandfathered' });
// Cell tier: people.
const peopleStore = realms.map({ persist: 'saml.xmlRsaGrandfatheredPeople' });

let installed = false;

/**
 * Says whether the ambient realm's record that would hold a key of this
 * size is still to be made (#2479): the first pass's marks for a key under
 * 2048 bits, the 3072-bit pass's for a larger one, and every mark when the
 * size is not known. Only where minted state persists (`durableHere()`):
 * elsewhere no record is ever made, and "not yet" would mean "always".
 *
 * @param bits - the key's modulus length, or 0 when not known
 * @returns true while the record is pending
 */
function recordPending(bits) {
  log.debug("Entering recordPending().");
  if (!durableHere()) {
    log.debug("Leaving recordPending(). Not durable.");
    return false;
  }
  const size = Number(bits) || 0;
  const generations = size > 0 && size < GEN_2048.floor ? [GEN_2048]
    : (size > 0 ? [GEN_3072] : [GEN_2048, GEN_3072]);
  const pending = generations.some(function (spec) {
    return !markRow(store, spec.mark) || !markRow(peopleStore, spec.mark);
  });
  log.debug("Leaving recordPending(). " + pending);
  return pending;
}

/**
 * Says whether a key digest was grandfathered in the ambient realm; with a
 * partner, whether it was grandfathered for that one partner (what a
 * registration asks).
 *
 * A VERIFICATION (no partner) IN A REALM WHOSE RECORD IS NOT MADE YET IS
 * HONOURED (#2479). The record is the scheduler job's, run once per realm
 * after an upgrade; until it has run, every key that will be in it is
 * absent, and refusing them would break every partner of an upgraded
 * installation for the minutes (or, with the job switched off, the days)
 * before it runs. A registration is never helped by this: it asks with a
 * partner, and a new partner's key under the floor stays refused
 * (STS-KEYS-0256).
 *
 * @param thumbprint - the lowercase hex SHA-256 of the SubjectPublicKeyInfo
 * @param partner - `{ kind, name }`, or null for any partner
 * @param bits - the key's modulus length, when the caller knows it
 * @returns true when it was, or when a verification's record is pending
 */
function isGrandfathered(thumbprint, partner, bits) {
  log.debug("Entering isGrandfathered().");
  const key = String(thumbprint || '').toLowerCase();
  const rows = [store.get(key), peopleStore.get(key)].filter(function (row) {
    return !!(row && row.thumbprint);
  });
  const held = partner
    ? rows.some(function (row) {
      return (row.partners || []).some(function (one) {
        return one.kind === partner.kind &&
          String(one.name) === String(partner.name);
      });
    })
    : rows.length > 0 || recordPending(bits);
  log.debug("Leaving isGrandfathered(). " + held);
  return held;
}

/**
 * The ambient realm's global mark: when its configuration was recorded and
 * how many keys, or null when it has not been.
 *
 * @returns `{ at, count }` or null
 */
function recorded() {
  log.debug("Entering recorded().");
  const mark = markRow(store, MARK);
  log.debug("Leaving recorded().");
  return mark;
}

/**
 * This cell's mark for the ambient realm's people, or null.
 *
 * @returns `{ at, count }` or null
 */
function recordedPeople() {
  log.debug("Entering recordedPeople().");
  const mark = markRow(peopleStore, MARK);
  log.debug("Leaving recordedPeople().");
  return mark;
}

/**
 * Says whether a record made here would survive a restart: minted state
 * persists in this process.
 *
 * @returns true when it would
 */
function durableHere() {
  log.debug("Entering durableHere().");
  let durable = false;
  try {
    durable = !!require('../persistence/persistence_minted').enabled();
  } catch (e) {
    log.debug("Caught in durableHere(): " + ((e && e.message) || e));
    durable = false;
  }
  log.debug("Leaving durableHere(). " + durable);
  return durable;
}

/**
 * Adds one certificate to the rows being built, when its key is RSA under
 * the floor.
 *
 * @param rows - the rows by digest
 * @param certificate - the certificate, PEM or base64 DER
 * @param partner - `{ kind, name }`
 * @param floor - the generation's floor; the first pass when omitted
 */
function consider(rows, certificate, partner, floor) {
  log.debug("Entering consider().");
  const text = String(certificate || '').trim();
  const limit = floor || FLOOR_BITS;
  if (!text) {
    log.debug("Leaving consider(). Empty.");
    return;
  }
  const facts = stsCrypto.xmlRsaKeyFacts(text);
  if (!facts || !(facts.bits > 0) || facts.bits >= limit) {
    log.debug("Leaving consider(). Not under the floor.");
    return;
  }
  const row = rows.get(facts.thumbprint) ||
    { thumbprint: facts.thumbprint, bits: facts.bits, partners: [] };
  if (!row.partners.some(function (one) {
    return one.kind === partner.kind && one.name === partner.name;
  })) {
    row.partners.push(partner);
  }
  rows.set(facts.thumbprint, row);
  log.debug("Leaving consider(). Under the floor.");
}

/**
 * The values of the named attributes in a raw attribute map, as text.
 *
 * @param attributes - the entry's attributes
 * @param names - the spellings to read, lower case
 * @returns the values
 */
function valuesOf(attributes, names) {
  log.debug("Entering valuesOf().");
  const out = [];
  Object.keys(attributes || {}).forEach(function (name) {
    if (names.indexOf(String(name).toLowerCase()) < 0) {
      return;
    }
    [].concat(attributes[name] || []).forEach(function (value) {
      out.push(Buffer.isBuffer(value) ? value.toString('base64')
                                      : String(value));
    });
  });
  log.debug("Leaving valuesOf().");
  return out;
}

/**
 * Adds the RSA keys of a stored JWKS that are under the floor. A set that
 * is not JSON is skipped: it signs nothing until it parses.
 *
 * @param rows - the rows by digest
 * @param text - the JWKS, a `{ keys }` object or a bare array
 * @param partner - `{ kind, name }`
 * @param floor - the generation's floor
 */
function considerJwkSet(rows, text, partner, floor) {
  log.debug("Entering considerJwkSet().");
  const raw = String(text || '').trim();
  if (!raw) {
    log.debug("Leaving considerJwkSet(). Empty.");
    return;
  }
  let parsed = null;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in considerJwkSet(): " + ((e && e.message) || e));
    log.debug("Leaving considerJwkSet(). Not JSON.");
    return;
  }
  const keys = Array.isArray(parsed) ? parsed
    : (parsed && Array.isArray(parsed.keys) ? parsed.keys : []);
  keys.forEach(function (jwk) {
    if (!jwk || jwk.kty !== 'RSA') {
      return;
    }
    let key = null;
    try {
      key = stsCrypto.publicKeyFromJwk(jwk);
    } catch (e) {
      log.debug("Caught in considerJwkSet(): " + ((e && e.message) || e));
      return;
    }
    const bits = Number((key.asymmetricKeyDetails || {}).modulusLength || 0);
    if (!(bits > 0) || bits >= floor) {
      return;
    }
    const thumbprint = stsCrypto.xmlRsaThumbprint(key);
    const row = rows.get(thumbprint) ||
      { thumbprint: thumbprint, bits: bits, partners: [] };
    if (!row.partners.some(function (one) {
      return one.kind === partner.kind && one.name === partner.name;
    })) {
      row.partners.push(partner);
    }
    rows.set(thumbprint, row);
  });
  log.debug("Leaving considerJwkSet().");
}

/**
 * Reads the ambient realm's configured XML signers — applications,
 * federation relationships, SAML metadata trust anchors — and answers the
 * RSA keys under the generation's floor, by digest. Stored JWKS are read
 * only for the 3072-bit pass, so a realm that has not run the first pass
 * yet still records the same certificate set it always did.
 *
 * @param generation - the pass; the 2048-bit one when omitted
 * @returns a Map of digest to `{ thumbprint, bits, partners }`
 */
function collectConfigured(generation) {
  log.debug("Entering collectConfigured().");
  const spec = generation || GEN_2048;
  const rows = new Map();
  const applications = require('./applications');
  applications.xmlSigningCertificatesOfRealm().forEach(function (one) {
    consider(rows, one.value, { kind: 'application', name: one.identifier },
             spec.floor);
  });
  if (spec.jwks) {
    applications.storedJwksOfRealm().forEach(function (one) {
      considerJwkSet(rows, one.value,
                     { kind: 'application', name: one.identifier }, spec.floor);
    });
  }
  const federation = require('../federation/federation');
  federation.list().forEach(function (record) {
    consider(rows, record.fedSigningCertificate,
             { kind: 'federation', name: String(record.fedId || '') },
             spec.floor);
  });
  let anchors = [];
  try {
    anchors = require('../saml/sp_metadata').realmAnchorValues() || [];
  } catch (e) {
    // A realm whose anchors cannot be read records the rest; the anchor is
    // then refused (STS-SAML-0124 says so where it is used).
    log.debug("Caught in collectConfigured(): " + ((e && e.message) || e));
    anchors = [];
  }
  anchors.forEach(function (value, i) {
    consider(rows, value, { kind: 'anchor',
                            name: 'SAML metadata trust anchor ' + (i + 1) },
             spec.floor);
  });
  log.debug("Leaving collectConfigured(). " + rows.size + " key(s).");
  return rows;
}

/**
 * Writes the rows a step found into a store, merging the partners of a key
 * already recorded there.
 *
 * @param target - the store
 * @param rows - the rows by digest
 * @param at - when
 */
function writeRows(target, rows, at) {
  log.debug("Entering writeRows().");
  rows.forEach(function (row, thumbprint) {
    const held = target.get(thumbprint);
    const partners = (held && held.partners ? held.partners : []).slice();
    row.partners.forEach(function (one) {
      if (!partners.some(function (p) {
        return p.kind === one.kind && p.name === one.name;
      })) {
        partners.push(one);
      }
    });
    target.set(thumbprint, { at: (held && held.at) || at,
                             thumbprint: thumbprint, bits: row.bits,
                             partners: partners });
  });
  log.debug("Leaving writeRows().");
}

/**
 * Takes a step's claim for the ambient realm.
 *
 * @param step - `global` or `people`
 * @returns a promise of the claim's answer
 */
function claimStep(step) {
  log.debug("Entering claimStep(). " + step);
  const claims = require('../cluster/cluster_claims');
  const realmId = String(realms.currentId() || realms.DEFAULT_ID);
  log.debug("Leaving claimStep().");
  return claims.claim({ scope: JOB + '.' + step, value: realmId,
                        ttlMs: CLAIM_MS });
}

/**
 * Gives a step's claim back, never rejecting.
 *
 * @param won - the claim's answer
 * @returns a promise
 */
function releaseStep(won) {
  log.debug("Entering releaseStep().");
  const claims = require('../cluster/cluster_claims');
  log.debug("Leaving releaseStep().");
  return Promise.resolve(claims.release(won.handle)).catch(function (err) {
    log.debug("Caught in releaseStep(): " + ((err && err.message) || err));
  });
}

/**
 * The partners and sizes a warning names. The 3072-bit pass names only keys
 * of at least 2048 bits: a smaller key was already named by the first pass,
 * and naming it again would log the same code twice for one key.
 *
 * @param rows - the rows this step wrote
 * @param generation - the pass
 * @returns the rows the warning lists
 */
function notableRows(rows, generation) {
  log.debug("Entering notableRows().");
  const listed = generation.mark === GEN_2048.mark
    ? Array.from(rows.values())
    : Array.from(rows.values()).filter(function (row) {
      return row.bits >= GEN_2048.floor;
    });
  log.debug("Leaving notableRows(). " + listed.length);
  return listed;
}

/**
 * The global step: the realm's configured signers, once per generation.
 *
 * @param realmId - for the log
 * @param generation - the pass; the 2048-bit one when omitted
 * @returns a promise of `{ recorded, count }`, `{ already }` or `{ busy }`
 */
async function recordConfigured(realmId, generation) {
  log.debug("Entering recordConfigured().");
  const spec = generation || GEN_2048;
  const held = function () {
    log.debug("Entering held().");
    log.debug("Leaving held().");
    return markRow(store, spec.mark);
  };
  if (held()) {
    log.debug("Leaving recordConfigured(). Already.");
    return { already: true, count: held().count };
  }
  const won = await claimStep(spec.claim);
  if (!won || !won.ok) {
    log.debug("Leaving recordConfigured(). Busy.");
    return { busy: true };
  }
  try {
    if (held()) {
      log.debug("Leaving recordConfigured(). Recorded meanwhile.");
      return { already: true, count: held().count };
    }
    const rows = collectConfigured(spec);
    const at = new Date().toISOString();
    writeRows(store, rows, at);
    store.set(spec.mark, { at: at, count: rows.size });
    const listed = notableRows(rows, spec);
    if (listed.length) {
      const when = spec.mark === GEN_2048.mark
        ? 'under 2048 bits were registered in realm ' + realmId +
          ' before 1.2.0'
        : 'of at least 2048 and under 3072 bits were registered in realm ' +
          realmId + ' before the 3072-bit floor';
      log.warn(errorCodes.tag('STS-SAML-0122') + 'saml: ' + listed.length +
               ' configured RSA key(s) ' + when + ' and keep verifying XML ' +
               'signatures through 1.2.x (' + listed.map(function (row) {
                 return row.partners.map(function (one) {
                   return one.kind + ' ' + one.name;
                 }).join(', ') + ': ' + row.bits + ' bits, ' + row.thumbprint;
               }).join('; ') + '). They stop verifying in 1.3.0 unless ' +
               'added to saml.xmlSignatureRsaExemptKeys.');
    }
    log.debug("Leaving recordConfigured(). " + rows.size);
    return { recorded: true, count: rows.size, at: at };
  } finally {
    await releaseStep(won);
  }
}

/**
 * The people step: this cell's people's stored certificates, paged from a
 * cursor and stopped at a budget; the mark only when the scan is done.
 *
 * @param realmId - for the log
 * @param generation - the pass; the 2048-bit one when omitted
 * @returns a promise of `{ recorded, count }`, `{ partial }`, `{ already }`
 *   or `{ busy }`
 */
async function recordPeople(realmId, generation) {
  log.debug("Entering recordPeople().");
  const spec = generation || GEN_2048;
  const held = function () {
    log.debug("Entering held().");
    log.debug("Leaving held().");
    return markRow(peopleStore, spec.mark);
  };
  if (held()) {
    log.debug("Leaving recordPeople(). Already.");
    return { already: true, count: held().count };
  }
  const won = await claimStep(spec.peopleClaim);
  if (!won || !won.ok) {
    log.debug("Leaving recordPeople(). Busy.");
    return { busy: true };
  }
  try {
    const ldap = require('../ldap/ldap_server');
    const deadline = Date.now() + SCAN_BUDGET_MS;
    let done = typeof ldap.passkeyScanAsync !== 'function';
    let found = 0;
    for (const attribute of PERSON_CERTIFICATE_NAMES) {
      if (done) {
        break;
      }
      const cursorRow = peopleStore.get(spec.cursor) || {};
      if (cursorRow.done && cursorRow.done[attribute]) {
        continue;
      }
      let after = String((cursorRow.after || {})[attribute] || '');
      let finished = false;
      while (!finished && Date.now() < deadline) {
        if (held()) {
          log.debug("Leaving recordPeople(). Recorded meanwhile.");
          return { already: true, count: held().count };
        }
        const rows = new Map();
        const page = await ldap.passkeyScanAsync({
          attribute: attribute, after: after, readLimit: SCAN_PAGE,
          wanted: SCAN_PAGE + 1,
          rowOf: function (stored) {
            return { id: stored.dn, stored: stored };
          },
          accept: function (row) {
            const attrs = row.stored.attributes || {};
            const name = String((attrs.uid || [])[0] || row.stored.dn);
            valuesOf(attrs, PERSON_CERTIFICATE_NAMES).forEach(function (v) {
              consider(rows, v, { kind: 'person', name: name }, spec.floor);
            });
            return false;
          }
        });
        if (held()) {
          log.debug("Leaving recordPeople(). Recorded meanwhile.");
          return { already: true, count: held().count };
        }
        writeRows(peopleStore, rows, new Date().toISOString());
        found += rows.size;
        after = String(page.next || after);
        finished = !!page.done || !page.read;
        const next = Object.assign({ after: {}, done: {} },
                                   peopleStore.get(spec.cursor) || {});
        next.after = Object.assign({}, next.after, { [attribute]: after });
        next.done = Object.assign({}, next.done,
                                  finished ? { [attribute]: true } : {});
        peopleStore.set(spec.cursor, next);
      }
      if (!finished) {
        log.debug("Leaving recordPeople(). Budget spent.");
        return { partial: true, count: found };
      }
    }
    let count = 0;
    let notable = 0;
    peopleStore.forEach(function (row, key) {
      if (!isMarkKey(key) && row && row.thumbprint) {
        count += 1;
        if (spec.mark === GEN_2048.mark || row.bits >= GEN_2048.floor) {
          notable += 1;
        }
      }
    });
    const at = new Date().toISOString();
    peopleStore.delete(spec.cursor);
    peopleStore.set(spec.mark, { at: at, count: count });
    if (spec.mark === GEN_2048.mark ? count : notable) {
      // The people are COUNTED, never named, in a line every log sink gets.
      // The second pass counts only keys the first pass did not already
      // warn about.
      const warned = spec.mark === GEN_2048.mark ? count : notable;
      const when = spec.mark === GEN_2048.mark
        ? 'under 2048 bits stored on people in realm ' + realmId +
          ' were registered before 1.2.0'
        : 'of at least 2048 and under 3072 bits stored on people in realm ' +
          realmId + ' were registered before the 3072-bit floor';
      log.warn(errorCodes.tag('STS-SAML-0122') + 'saml: ' + warned + ' RSA ' +
               'key(s) ' + when + ' and keep verifying XML signatures ' +
               'through 1.2.x; /admin/users shows each person\'s.');
    }
    log.debug("Leaving recordPeople(). " + count);
    return { recorded: true, count: count, at: at };
  } finally {
    await releaseStep(won);
  }
}

/**
 * Records the ambient realm's keys under the floor, once per store. Safe
 * to call from two processes at once: a claim per step decides which
 * records, and each mark is read again before anything is written.
 *
 * @param options - `{ anywhere }`: record even where the record is not
 *   durable (a test, or an operator who knows)
 * @returns a promise of `{ recorded, count, people, already, busy, off }`
 */
async function recordOnce(options) {
  log.debug("Entering recordOnce().");
  const realmId = String(realms.currentId() || realms.DEFAULT_ID);
  if (!(options && options.anywhere) && !durableHere()) {
    log.debug("Leaving recordOnce(). Not durable here.");
    return { off: true };
  }
  let configured;
  let people;
  let configured3072;
  let people3072;
  try {
    configured = await recordConfigured(realmId, GEN_2048);
    people = await recordPeople(realmId, GEN_2048);
    configured3072 = await recordConfigured(realmId, GEN_3072);
    people3072 = await recordPeople(realmId, GEN_3072);
  } catch (e) {
    log.error(errorCodes.tag('STS-SAML-0123') + 'saml: the record of RSA ' +
              'keys registered under the XML signature floor could not be ' +
              'made in realm ' + realmId + ' (' + ((e && e.message) || e) +
              '); the next run tries again.');
    log.debug("Leaving recordOnce(). Failed.");
    throw e;
  }
  const out = {
    recorded: !!(configured.recorded || people.recorded ||
                 configured3072.recorded || people3072.recorded),
    already: !!(configured.already && people.already &&
                configured3072.already && people3072.already),
    busy: !!(configured.busy || people.busy ||
             configured3072.busy || people3072.busy),
    partial: !!(people.partial || people3072.partial),
    count: Number(configured.count || 0) + Number(people.count || 0),
    configured: configured, people: people
  };
  const second = Number(configured3072.count || 0) +
    Number(people3072.count || 0);
  if (out.recorded && !out.count && !second && !out.partial) {
    log.info('saml: no RSA key under 3072 bits is registered in realm ' +
             realmId + ', so none is grandfathered.');
  }
  log.debug("Leaving recordOnce(). " + out.count + " key(s).");
  return out;
}

/**
 * Marks a realm made on this release as recorded and empty, so it
 * grandfathers nothing (the review of #2408's S3). Not for a realm restored
 * from the store or replicated from another process, which existed before.
 *
 * @param id - the realm
 * @param realm - the realm record
 * @param origin - `{ restored, replicated }`
 */
function markNewRealm(id, realm, origin) {
  log.debug("Entering markNewRealm(). id=" + id);
  if (origin && (origin.restored || origin.replicated)) {
    log.debug("Leaving markNewRealm(). It existed before.");
    return;
  }
  realms.run(realm, function () {
    const at = new Date().toISOString();
    [GEN_2048, GEN_3072].forEach(function (spec) {
      if (!markRow(store, spec.mark)) {
        store.set(spec.mark, { at: at, count: 0, created: true });
      }
      if (!markRow(peopleStore, spec.mark)) {
        peopleStore.set(spec.mark, { at: at, count: 0, created: true });
      }
    });
  });
  log.debug("Leaving markNewRealm().");
}

/**
 * What the console and the API draw: the ambient realm's grandfathered
 * keys, each with the partners that registered it and the value to paste
 * into `saml.xmlSignatureRsaExemptKeys` to keep it.
 *
 * @param kind - `application`, `federation`, `anchor` or `person` to narrow
 *   to, or empty for every configured key (people are counted, not listed)
 * @returns `{ recordedAt, honoured, keys, people }`
 */
function view(kind) {
  log.debug("Entering view().");
  const config = require('./config');
  const mark = recorded();
  const keys = [];
  const source = kind === 'person' ? peopleStore : store;
  source.forEach(function (row, key) {
    if (isMarkKey(key) || !row || !row.thumbprint) {
      return;
    }
    const partners = (row.partners || []).filter(function (one) {
      return !kind || one.kind === kind;
    });
    if (!partners.length) {
      return;
    }
    keys.push({ thumbprint: String(row.thumbprint), bits: Number(row.bits),
                partners: partners.map(function (one) {
                  return { kind: String(one.kind), name: String(one.name) };
                }),
                exemptValue: String(row.thumbprint) });
  });
  keys.sort(function (a, b) {
    return a.thumbprint < b.thumbprint ? -1 : (a.thumbprint > b.thumbprint
      ? 1 : 0);
  });
  let people = 0;
  peopleStore.forEach(function (row, key) {
    if (!isMarkKey(key) && row && row.thumbprint) {
      people += 1;
    }
  });
  log.debug("Leaving view(). " + keys.length + " key(s).");
  return {
    recordedAt: mark ? String(mark.at) : '',
    honoured: config.value('saml.xmlSignatureRsaHonourGrandfathered') !==
      false,
    keys: keys,
    people: people
  };
}

/**
 * Why the job is off in a realm: recorded already, or a record would not
 * survive a restart here.
 *
 * @param realmId - the realm
 * @returns the reason, or ''
 */
function offReason(realmId) {
  log.debug("Entering offReason().");
  if (!durableHere()) {
    log.debug("Leaving offReason(). Not durable.");
    return 'minted state does not persist in this process, so a record ' +
           'would be made again after a restart; nothing is grandfathered';
  }
  const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
  const marks = realms.run(realm, function () {
    return {
      configured: recorded(), people: recordedPeople(),
      configured3072: markRow(store, GEN_3072.mark),
      people3072: markRow(peopleStore, GEN_3072.mark)
    };
  });
  log.debug("Leaving offReason().");
  return marks.configured && marks.people &&
         marks.configured3072 && marks.people3072
    ? 'recorded on ' + marks.configured3072.at + ' (' +
      (Number(marks.configured.count) + Number(marks.people.count)) +
      ' key(s) under 2048, and the 3072-bit pass on ' +
      marks.configured3072.at + ')' : '';
}

/**
 * Says at a start what an exempt list from the appconfig file or the
 * environment holds that is not a key digest (STS-KEYS-0257; the review of
 * #2408's N4): no door's write rule saw it.
 */
function reportExemptList() {
  log.debug("Entering reportExemptList().");
  const bad = stsCrypto.xmlRsaExemptKeysMalformed();
  if (bad.length) {
    log.warn(errorCodes.tag('STS-KEYS-0257') + 'saml: ' + bad.length +
             ' entr' + (bad.length === 1 ? 'y' : 'ies') + ' of ' +
             'saml.xmlSignatureRsaExemptKeys, as configured, ' +
             (bad.length === 1 ? 'is' : 'are') + ' not the 64-hex SHA-256 ' +
             'of a SubjectPublicKeyInfo and exempt' +
             (bad.length === 1 ? 's' : '') + ' nothing.');
  }
  log.debug("Leaving reportExemptList().");
}

/**
 * Registers the job and reports the exempt list. Called from
 * `common/protocol_stack.ts`.
 *
 * @param schedulerInstance - a scheduler to register with (a test's)
 * @returns true when the job was registered here
 */
function install(schedulerInstance) {
  log.debug("Entering install().");
  const scheduler = schedulerInstance || require('../cluster/scheduler');
  if (installed && !schedulerInstance) {
    log.debug("Leaving install(). Installed.");
    return false;
  }
  if (!schedulerInstance) {
    reportExemptList();
  }
  if (scheduler.job(JOB)) {
    installed = true;
    log.debug("Leaving install(). Registered elsewhere.");
    return false;
  }
  scheduler.register({
    id: JOB,
    title: 'XML signature keys under the RSA floor recorded',
    describe: 'Once per realm, records the RSA keys under 3072 bits that ' +
              'its SAML applications, federation partners and stored ' +
              'certificates hold, so they keep verifying XML signatures ' +
              'through 1.2.x while saml.xmlSignatureRsaHonourGrandfathered ' +
              'is on; off once the realm is recorded (#2404).',
    owner: 'common/xml_rsa_grandfathered.js',
    kind: 'cluster', scope: 'realm',
    everyMs: function () {
      return EVERY_MS;
    },
    off: function (realmId) {
      return offReason(realmId);
    },
    manual: true,
    run: function () {
      return recordOnce().then(function (done) {
        return Object.assign({}, done, {
          summary: done.off ? 'not durable here'
            : (done.already ? 'already recorded'
              : (done.busy ? 'another process is recording'
                : (done.partial ? 'people scan continues next run'
                  : done.count + ' key(s) grandfathered')))
        });
      });
    }
  });
  // Set after the registration, never before (`cluster/CLAUDE.md`).
  installed = true;
  log.debug("Leaving install().");
  return true;
}

stsCrypto.setXmlRsaGrandfathered(isGrandfathered);
// At load, not at install: every process loads this module (at 18-core), and
// a realm one of them creates is marked by the process that creates it.
realms.onCreate(markNewRealm);

module.exports = {
  JOB: JOB,
  FLOOR_BITS: FLOOR_BITS,
  isGrandfathered: isGrandfathered,
  recordPending: recordPending,
  recorded: recorded,
  recordedPeople: recordedPeople,
  recordOnce: recordOnce,
  markNewRealm: markNewRealm,
  view: view,
  install: install
};
