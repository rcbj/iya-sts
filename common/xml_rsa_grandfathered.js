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
// 2048 in product from 1.2.0, and a partner whose key was ALREADY registered
// under it keeps verifying for one release line, 1.2.x, with a warning. A
// key registered afterwards is refused as before (STS-KEYS-0256). So this
// module answers one question for `common/crypto.js` — was this key
// registered before the floor — and keeps the record that answers it.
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
// **HOW IT ENDS.** `saml.xmlSignatureRsaHonourGrandfathered` (on, per realm)
// is what `crypto.js` reads beside the record; 1.3.0 turns its default off,
// and the release note says to add each key's digest to the exempt list
// before then. The console names every partner and the exact value to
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
// The size every key is held to here, whatever the realm's floor says now:
// the floor 1.2.0 sets in product. A realm in development records the same
// keys, so switching it to product later keeps what it had.
const FLOOR_BITS = 2048;
// The row that says a store was recorded, and the people scan's cursor. A
// digest is 64 hex characters, so no key can be either.
const MARK = '@recorded';
const CURSOR = '@cursor';
// How long a step's claim is held, and how long the people scan reads
// before it stops for this run.
const CLAIM_MS = 10 * 60 * 1000;
const SCAN_BUDGET_MS = 2 * 60 * 1000;
const SCAN_PAGE = 500;
// The stored-certificate attribute, as the directory holds it.
const PERSON_CERTIFICATE_NAMES = ['usercertificate', 'usercertificate;binary'];

// Global tier: application, federation and anchor partners.
const store = realms.map({ persist: 'saml.xmlRsaGrandfathered' });
// Cell tier: people.
const peopleStore = realms.map({ persist: 'saml.xmlRsaGrandfatheredPeople' });

let installed = false;

/**
 * Says whether a key digest was grandfathered in the ambient realm; with a
 * partner, whether it was grandfathered for that one partner (what a
 * registration asks).
 *
 * @param thumbprint - the lowercase hex SHA-256 of the SubjectPublicKeyInfo
 * @param partner - `{ kind, name }`, or null for any partner
 * @returns true when it was
 */
function isGrandfathered(thumbprint, partner) {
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
    : rows.length > 0;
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
  const mark = store.get(MARK) || null;
  log.debug("Leaving recorded().");
  return mark && mark.at ? mark : null;
}

/**
 * This cell's mark for the ambient realm's people, or null.
 *
 * @returns `{ at, count }` or null
 */
function recordedPeople() {
  log.debug("Entering recordedPeople().");
  const mark = peopleStore.get(MARK) || null;
  log.debug("Leaving recordedPeople().");
  return mark && mark.at ? mark : null;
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
 */
function consider(rows, certificate, partner) {
  log.debug("Entering consider().");
  const text = String(certificate || '').trim();
  if (!text) {
    log.debug("Leaving consider(). Empty.");
    return;
  }
  const facts = stsCrypto.xmlRsaKeyFacts(text);
  if (!facts || !(facts.bits > 0) || facts.bits >= FLOOR_BITS) {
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
 * Reads the ambient realm's configured XML signers — applications,
 * federation relationships, SAML metadata trust anchors — and answers the
 * RSA keys under the floor, by digest.
 *
 * @returns a Map of digest to `{ thumbprint, bits, partners }`
 */
function collectConfigured() {
  log.debug("Entering collectConfigured().");
  const rows = new Map();
  const applications = require('./applications');
  applications.xmlSigningCertificatesOfRealm().forEach(function (one) {
    consider(rows, one.value, { kind: 'application', name: one.identifier });
  });
  const federation = require('../federation/federation');
  federation.list().forEach(function (record) {
    consider(rows, record.fedSigningCertificate,
             { kind: 'federation', name: String(record.fedId || '') });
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
                            name: 'SAML metadata trust anchor ' + (i + 1) });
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
 * The global step: the realm's configured signers, once.
 *
 * @param realmId - for the log
 * @returns a promise of `{ recorded, count }`, `{ already }` or `{ busy }`
 */
async function recordConfigured(realmId) {
  log.debug("Entering recordConfigured().");
  if (recorded()) {
    log.debug("Leaving recordConfigured(). Already.");
    return { already: true, count: recorded().count };
  }
  const won = await claimStep('global');
  if (!won || !won.ok) {
    log.debug("Leaving recordConfigured(). Busy.");
    return { busy: true };
  }
  try {
    if (recorded()) {
      log.debug("Leaving recordConfigured(). Recorded meanwhile.");
      return { already: true, count: recorded().count };
    }
    const rows = collectConfigured();
    const at = new Date().toISOString();
    writeRows(store, rows, at);
    store.set(MARK, { at: at, count: rows.size });
    if (rows.size) {
      log.warn(errorCodes.tag('STS-SAML-0122') + 'saml: ' + rows.size +
               ' configured RSA key(s) under 2048 bits were registered in ' +
               'realm ' + realmId + ' before 1.2.0 and keep verifying XML ' +
               'signatures through 1.2.x (' + Array.from(rows.values())
                 .map(function (row) {
                   return row.partners.map(function (one) {
                     return one.kind + ' ' + one.name;
                   }).join(', ') + ': ' + row.bits + ' bits, ' +
                     row.thumbprint;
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
 * @returns a promise of `{ recorded, count }`, `{ partial }`, `{ already }`
 *   or `{ busy }`
 */
async function recordPeople(realmId) {
  log.debug("Entering recordPeople().");
  if (recordedPeople()) {
    log.debug("Leaving recordPeople(). Already.");
    return { already: true, count: recordedPeople().count };
  }
  const won = await claimStep('people');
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
      const cursorRow = peopleStore.get(CURSOR) || {};
      if (cursorRow.done && cursorRow.done[attribute]) {
        continue;
      }
      let after = String((cursorRow.after || {})[attribute] || '');
      let finished = false;
      while (!finished && Date.now() < deadline) {
        if (recordedPeople()) {
          log.debug("Leaving recordPeople(). Recorded meanwhile.");
          return { already: true, count: recordedPeople().count };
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
              consider(rows, v, { kind: 'person', name: name });
            });
            return false;
          }
        });
        if (recordedPeople()) {
          log.debug("Leaving recordPeople(). Recorded meanwhile.");
          return { already: true, count: recordedPeople().count };
        }
        writeRows(peopleStore, rows, new Date().toISOString());
        found += rows.size;
        after = String(page.next || after);
        finished = !!page.done || !page.read;
        const next = Object.assign({ after: {}, done: {} },
                                   peopleStore.get(CURSOR) || {});
        next.after = Object.assign({}, next.after, { [attribute]: after });
        next.done = Object.assign({}, next.done,
                                  finished ? { [attribute]: true } : {});
        peopleStore.set(CURSOR, next);
      }
      if (!finished) {
        log.debug("Leaving recordPeople(). Budget spent.");
        return { partial: true, count: found };
      }
    }
    let count = 0;
    peopleStore.forEach(function (row, key) {
      if (key !== MARK && key !== CURSOR && row && row.thumbprint) {
        count += 1;
      }
    });
    const at = new Date().toISOString();
    peopleStore.delete(CURSOR);
    peopleStore.set(MARK, { at: at, count: count });
    if (count) {
      // The people are COUNTED, never named, in a line every log sink gets.
      log.warn(errorCodes.tag('STS-SAML-0122') + 'saml: ' + count + ' RSA ' +
               'key(s) under 2048 bits stored on people in realm ' + realmId +
               ' were registered before 1.2.0 and keep verifying XML ' +
               'signatures through 1.2.x; /admin/users shows each person\'s.');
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
  try {
    configured = await recordConfigured(realmId);
    people = await recordPeople(realmId);
  } catch (e) {
    log.error(errorCodes.tag('STS-SAML-0123') + 'saml: the record of RSA ' +
              'keys registered under the XML signature floor could not be ' +
              'made in realm ' + realmId + ' (' + ((e && e.message) || e) +
              '); the next run tries again.');
    log.debug("Leaving recordOnce(). Failed.");
    throw e;
  }
  const out = {
    recorded: !!(configured.recorded || people.recorded),
    already: !!(configured.already && people.already),
    busy: !!(configured.busy || people.busy),
    partial: !!people.partial,
    count: Number(configured.count || 0) + Number(people.count || 0),
    configured: configured, people: people
  };
  if (out.recorded && !out.count && !out.partial) {
    log.info('saml: no RSA key under 2048 bits is registered in realm ' +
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
    if (!recorded()) {
      store.set(MARK, { at: at, count: 0, created: true });
    }
    if (!recordedPeople()) {
      peopleStore.set(MARK, { at: at, count: 0, created: true });
    }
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
    if (key === MARK || key === CURSOR || !row || !row.thumbprint) {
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
    if (key !== MARK && key !== CURSOR && row && row.thumbprint) {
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
    return { configured: recorded(), people: recordedPeople() };
  });
  log.debug("Leaving offReason().");
  return marks.configured && marks.people
    ? 'recorded on ' + marks.configured.at + ' (' +
      (Number(marks.configured.count) + Number(marks.people.count)) +
      ' key(s) grandfathered)' : '';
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
    describe: 'Once per realm, records the RSA keys under 2048 bits that ' +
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
  recorded: recorded,
  recordedPeople: recordedPeople,
  recordOnce: recordOnce,
  markNewRealm: markNewRealm,
  view: view,
  install: install
};
