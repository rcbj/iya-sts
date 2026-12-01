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
// **THE RECORD IS MADE ONCE PER REALM, BY A SCHEDULER JOB, NOT AT A REQUEST.**
// `saml.xml-rsa-grandfather` (cluster, realm scope) reads what the realm has
// registered — every application's `samlSigningCertificate`,
// `samlSpMetadataSigningCertificate` and stored `userCertificate`, every
// federation relationship's `fedSigningCertificate`, and every person's
// stored `userCertificate` (WS-Trust signers, #521), the last through the
// directory's holder read, paged and off the event loop — and writes the
// digests of the RSA keys under 2048 bits, with the date, then a mark. Once
// the mark is there the job is off in that realm for good, so a key
// registered later is never recorded. A realm created after the upgrade is
// recorded by its first run, which finds whatever it holds then.
//
// **WHY A STORE OF ITS OWN, NOT THE EXEMPT LIST.** `saml.xmlSignatureRsa-
// ExemptKeys` is an operator's setting and is meant to outlive the release;
// what is recorded here is machine-written and ends with the release. Two
// owners of one value would make an operator's paste look like the
// machine's and the machine's look like a decision somebody made. And a
// setting cannot be per realm here: the default realm's settings are every
// realm's defaults, so the default realm's list and its mark would be
// inherited by every realm that had not run yet. A `realms.map()` is per
// realm at its declaration, persisted and replicated like every minted store
// (`saml.xmlRsaGrandfathered`), and survives a restart where minted state
// does.
//
// **TWO NODES AT ONCE PRODUCE ONE RECORD.** A run claims
// `saml.xml-rsa-grandfather` for its realm (`cluster/cluster_claims.js`),
// reads the mark again after the claim and after every await, and writes the
// rows and the mark in one turn of the event loop. The scheduler's own claim
// already runs a cluster job on one node a slot; the second claim is what
// holds when the step is called directly (a test, a Run now beside a slot).
// A run that fails gives its claim back so the next run can try.
//
// **HOW IT ENDS.** `saml.xmlSignatureRsaHonourGrandfathered` (on, per realm)
// is what `crypto.js` reads beside the record; 1.3.0 turns its default off,
// and the release note says to add each key's digest to the exempt list
// before then. The console names every key and the exact value to paste:
// `/admin/saml2`, `/admin/federation` and the mode requirements page, from
// `view()`.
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
// The row that says the realm was recorded. A digest is 64 hex characters,
// so no key can be this.
const MARK = '@recorded';
// How long a run's claim is held.
const CLAIM_MS = 10 * 60 * 1000;

const store = realms.map({ persist: 'saml.xmlRsaGrandfathered' });

let installed = false;

/**
 * Says whether a key digest was grandfathered in the ambient realm.
 *
 * @param thumbprint - the lowercase hex SHA-256 of the SubjectPublicKeyInfo
 * @returns true when it was
 */
function isGrandfathered(thumbprint) {
  log.debug("Entering isGrandfathered().");
  const row = store.get(String(thumbprint || '').toLowerCase());
  log.debug("Leaving isGrandfathered().");
  return !!(row && row.thumbprint);
}

/**
 * The ambient realm's mark: when it was recorded and how many keys, or
 * null when it has not been.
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
 * The values of an attribute in a raw attribute map, as an array.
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
 * Reads every XML signing certificate the ambient realm has registered and
 * answers the RSA keys under the floor, by digest.
 *
 * @returns a promise of a Map of digest to `{ thumbprint, bits, partners }`
 */
async function collect() {
  log.debug("Entering collect().");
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
  const ldap = require('../ldap/ldap_server');
  // A stored certificate is written as `userCertificate;binary` and an LDAP
  // client may write the plain name, and the holder index is per attribute,
  // so each name is asked for its own holders.
  const names = ['usercertificate', 'usercertificate;binary'];
  if (typeof ldap.holdersAsync === 'function') {
    for (const name of names) {
      const people = await ldap.holdersAsync('person', name, [name]);
      (people || []).forEach(function (holder) {
        valuesOf(holder.attributes, names).forEach(function (value) {
          consider(rows, value, { kind: 'person', name: String(holder.id) });
        });
      });
    }
  }
  log.debug("Leaving collect(). " + rows.size + " key(s).");
  return rows;
}

/**
 * Records the ambient realm's keys under the floor, once. Safe to call from
 * two processes at once: a claim decides which records, and the mark is
 * read again before anything is written.
 *
 * @returns a promise of `{ recorded, count, already, busy }`
 */
async function recordOnce() {
  log.debug("Entering recordOnce().");
  if (recorded()) {
    log.debug("Leaving recordOnce(). Already.");
    return { already: true, count: recorded().count };
  }
  const claims = require('../cluster/cluster_claims');
  const realmId = String(realms.currentId() || realms.DEFAULT_ID);
  const won = await claims.claim({ scope: JOB, value: realmId,
                                   ttlMs: CLAIM_MS });
  if (!won || !won.ok) {
    log.debug("Leaving recordOnce(). Another process is recording.");
    return { busy: true, reason: (won && won.reason) || 'used' };
  }
  let rows;
  try {
    if (recorded()) {
      log.debug("Leaving recordOnce(). Recorded meanwhile.");
      return { already: true, count: recorded().count };
    }
    rows = await collect();
  } catch (e) {
    log.error(errorCodes.tag('STS-SAML-0123') + 'saml: the record of RSA ' +
              'keys registered under the XML signature floor could not be ' +
              'made in realm ' + realmId + ' (' + ((e && e.message) || e) +
              '); the next run tries again.');
    await claims.release(won.handle).catch(function (err) {
      log.debug("Caught in recordOnce(): " + ((err && err.message) || err));
    });
    log.debug("Leaving recordOnce(). Failed.");
    throw e;
  }
  if (recorded()) {
    log.debug("Leaving recordOnce(). Recorded meanwhile.");
    return { already: true, count: recorded().count };
  }
  const at = new Date().toISOString();
  rows.forEach(function (row, thumbprint) {
    store.set(thumbprint, Object.assign({ at: at }, row));
  });
  store.set(MARK, { at: at, count: rows.size });
  // The mark now decides; the claim is given back so that a record taken
  // away by hand can be made again by the next run.
  await claims.release(won.handle).catch(function (err) {
    log.debug("Caught in recordOnce(): " + ((err && err.message) || err));
  });
  if (rows.size) {
    log.warn(errorCodes.tag('STS-SAML-0122') + 'saml: ' + rows.size +
             ' RSA key(s) under 2048 bits were registered in realm ' +
             realmId + ' before 1.2.0 and keep verifying XML signatures ' +
             'through 1.2.x (' + Array.from(rows.values()).map(function (row) {
               return row.partners.map(function (one) {
                 return one.kind + ' ' + one.name;
               }).join(', ') + ': ' + row.bits + ' bits, ' + row.thumbprint;
             }).join('; ') + '). They stop verifying in 1.3.0 unless added ' +
             'to saml.xmlSignatureRsaExemptKeys.');
  } else {
    log.info('saml: no RSA key under 2048 bits is registered in realm ' +
             realmId + ', so none is grandfathered.');
  }
  log.debug("Leaving recordOnce(). " + rows.size + " key(s).");
  return { recorded: true, count: rows.size, at: at };
}

/**
 * What the console and the API draw: the ambient realm's grandfathered
 * keys, each with the partners that registered it and the value to paste
 * into `saml.xmlSignatureRsaExemptKeys` to keep it.
 *
 * @param kind - `application`, `federation` or `person` to narrow to, or
 *   empty for every key
 * @returns `{ recordedAt, honoured, keys }`
 */
function view(kind) {
  log.debug("Entering view().");
  const config = require('./config');
  const mark = recorded();
  const keys = [];
  store.forEach(function (row, key) {
    if (key === MARK || !row || !row.thumbprint) {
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
  log.debug("Leaving view(). " + keys.length + " key(s).");
  return {
    recordedAt: mark ? String(mark.at) : '',
    honoured: config.value('saml.xmlSignatureRsaHonourGrandfathered') !==
      false,
    keys: keys
  };
}

/**
 * Why the job is off in a realm: recorded already.
 *
 * @param realmId - the realm
 * @returns the reason, or ''
 */
function offReason(realmId) {
  log.debug("Entering offReason().");
  const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
  const mark = realms.run(realm, function () {
    return recorded();
  });
  log.debug("Leaving offReason().");
  return mark ? 'recorded on ' + mark.at + ' (' + mark.count +
                ' key(s) grandfathered)' : '';
}

/**
 * Registers the job. Called from `common/protocol_stack.ts`.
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
          summary: done.already ? 'already recorded'
            : (done.busy ? 'another process is recording'
              : done.count + ' key(s) grandfathered')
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

module.exports = {
  JOB: JOB,
  FLOOR_BITS: FLOOR_BITS,
  isGrandfathered: isGrandfathered,
  recorded: recorded,
  recordOnce: recordOnce,
  view: view,
  install: install
};
